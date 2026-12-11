//! Nested devShell environment guard (`--clean-dev-env` + `IN_NIX_SHELL` warning)
//! and cached `nix print-dev-env` helpers.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use nixi_core::error::{NixiError, Result};
use nixi_core::nixbase32::hex_encode;
use nixi_core::paths::NixiPaths;
use sha2::{Digest, Sha256};

/// Single-line stderr warning emitted when entering a devShell while `IN_NIX_SHELL` is already set.
pub const NESTED_SHELL_WARNING: &str = "nixi: warning: entering a nested devShell while IN_NIX_SHELL is already set; pass --clean-dev-env to scrub outer compiler/linker env vars";

/// Returns `true` if `key` is an outer compiler/linker/Cargo environment variable that should be
/// scrubbed when `--clean-dev-env` is requested.
#[must_use]
pub fn is_outer_dev_env_var(key: &str) -> bool {
    matches!(
        key,
        "RUSTFLAGS"
            | "CARGO_ENCODED_RUSTFLAGS"
            | "CC"
            | "CXX"
            | "CFLAGS"
            | "CXXFLAGS"
            | "RUST_MIN_STACK"
    ) || (key.starts_with("CARGO_TARGET_") && key.ends_with("_RUSTFLAGS"))
        || key.starts_with("CARGO_PROFILE_")
}

/// Removes outer compiler/linker/Cargo environment variables from `env_pairs` in place.
pub fn scrub_outer_dev_env(env_pairs: &mut Vec<(OsString, OsString)>) {
    env_pairs.retain(|(k, _)| k.to_str().is_none_or(|s| !is_outer_dev_env_var(s)));
}

/// Returns `true` if `IN_NIX_SHELL` is present and non-empty in `env_pairs`.
#[must_use]
pub fn is_in_nix_shell(env_pairs: &[(OsString, OsString)]) -> bool {
    env_pairs
        .iter()
        .any(|(k, v)| k == "IN_NIX_SHELL" && !v.is_empty())
}

/// Result of inspecting a wrapped `nix` command for `nix develop` nested-shell guard flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NixDevelopGuard {
    /// `true` when the command invokes `nix develop`.
    pub is_nix_develop: bool,
    /// `true` when `--clean-dev-env` was passed before `--` / `-c` / `--command`.
    pub clean_dev_env: bool,
    /// `true` when `-Q` or `--quiet` was passed before `--` / `-c` / `--command`.
    pub quiet: bool,
    /// Effective `argv` with `--clean-dev-env` stripped (since upstream `nix develop` does not know it).
    pub filtered_argv: Vec<OsString>,
}

/// Inspects `argv` for `nix develop` invocations, stripping `--clean-dev-env` so upstream Nix
/// does not reject it and recording whether quiet mode was requested.
#[must_use]
pub fn inspect_nix_develop_args(cmd_name: &str, argv: &[OsString]) -> NixDevelopGuard {
    if cmd_name != "nix" {
        return NixDevelopGuard {
            is_nix_develop: false,
            clean_dev_env: false,
            quiet: false,
            filtered_argv: argv.to_vec(),
        };
    }

    // Locate the first subcommand token (skipping leading global flags before `develop`).
    let mut subcmd_idx: Option<usize> = None;
    let mut idx = 1;
    while idx < argv.len() {
        let Some(s) = argv[idx].to_str() else {
            idx += 1;
            continue;
        };
        if s == "--" {
            break;
        }
        if !s.starts_with('-') {
            subcmd_idx = Some(idx);
            break;
        }
        idx += 1;
    }

    let is_develop = subcmd_idx.is_some_and(|i| argv[i] == "develop");
    if !is_develop {
        return NixDevelopGuard {
            is_nix_develop: false,
            clean_dev_env: false,
            quiet: false,
            filtered_argv: argv.to_vec(),
        };
    }

    let mut clean_dev_env = false;
    let mut quiet = false;
    let mut filtered = Vec::with_capacity(argv.len());
    let mut after_command = false;

    for (i, arg) in argv.iter().enumerate() {
        if i == 0 || after_command {
            filtered.push(arg.clone());
            continue;
        }
        match arg.to_str() {
            Some("--clean-dev-env") => {
                clean_dev_env = true;
            }
            Some("-Q" | "--quiet") => {
                quiet = true;
                filtered.push(arg.clone());
            }
            Some("--" | "-c" | "--command") => {
                after_command = true;
                filtered.push(arg.clone());
            }
            _ => filtered.push(arg.clone()),
        }
    }

    NixDevelopGuard {
        is_nix_develop: true,
        clean_dev_env,
        quiet,
        filtered_argv: filtered,
    }
}

/// Resolves the dev-env cache directory: `$XDG_CACHE_HOME/nixi` if `XDG_CACHE_HOME` is an
/// absolute path, otherwise `<home_dir>/.cache/nixi`.
pub fn resolve_dev_env_cache_dir(
    xdg_cache_home: Option<&OsString>,
    home_dir: Option<&Path>,
) -> Result<PathBuf> {
    if let Some(raw) = xdg_cache_home
        && !raw.is_empty()
    {
        let p = PathBuf::from(raw);
        if p.is_absolute() {
            return Ok(p.join("nixi"));
        }
    }
    let home = home_dir.ok_or_else(|| {
        NixiError::general("HOME is not set; cannot determine dev-env cache directory")
    })?;
    Ok(home.join(".cache").join("nixi"))
}

/// Extracts the local directory referenced by `flake_ref` (e.g. `.#formal`, `./sub#dev`,
/// `path:/abs/repo#shell`), if it resolves to an existing directory on disk.
#[must_use]
pub fn resolve_local_flake_dir(flake_ref: &str, cwd: &Path) -> Option<PathBuf> {
    let base = flake_ref.split('#').next().unwrap_or(flake_ref);
    let stripped = base.strip_prefix("path:").unwrap_or(base);
    let candidate = if stripped.is_empty() {
        cwd.to_path_buf()
    } else {
        let p = Path::new(stripped);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            cwd.join(p)
        }
    };
    candidate.is_dir().then_some(candidate)
}

/// Computes the deterministic SHA-256 cache key for `nixi dev-exec`:
/// `sha256(flake.nix + flake.lock + flake_ref + nix_version + current_arch)` with length-prefixed
/// framing to prevent concatenation ambiguity.
#[must_use]
pub fn compute_dev_env_cache_key(
    flake_dir: Option<&Path>,
    flake_ref: &str,
    nix_version: &str,
    arch: &str,
) -> String {
    let flake_nix = flake_dir
        .and_then(|d| fs::read(d.join("flake.nix")).ok())
        .unwrap_or_default();
    let flake_lock = flake_dir
        .and_then(|d| fs::read(d.join("flake.lock")).ok())
        .unwrap_or_default();

    let mut hasher = Sha256::new();
    hash_field(&mut hasher, &flake_nix);
    hash_field(&mut hasher, &flake_lock);
    hash_field(&mut hasher, flake_ref.as_bytes());
    hash_field(&mut hasher, nix_version.as_bytes());
    hash_field(&mut hasher, arch.as_bytes());
    hex_encode(&hasher.finalize())
}

fn hash_field(hasher: &mut Sha256, data: &[u8]) {
    hasher.update((data.len() as u64).to_le_bytes());
    hasher.update(data);
}

/// Extracts all `/nix/store/...` paths referenced in `PATH=...` assignments inside a
/// `nix print-dev-env` script.
#[must_use]
pub fn extract_path_store_entries(script: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in script.lines() {
        let trimmed = line.trim();
        let rhs = trimmed
            .strip_prefix("export PATH=")
            .or_else(|| trimmed.strip_prefix("PATH="));
        let Some(raw_rhs) = rhs else {
            continue;
        };
        let cleaned = raw_rhs
            .trim()
            .trim_end_matches(';')
            .trim()
            .trim_matches('\'')
            .trim_matches('"');
        for entry in cleaned.split(':') {
            let candidate = entry.trim().trim_matches('\'').trim_matches('"');
            if candidate.starts_with("/nix/store/") && !out.iter().any(|e| e == candidate) {
                out.push(candidate.to_string());
            }
        }
    }
    out
}

/// Verifies that every `/nix/store/...` path referenced in the cached script's `PATH` exists on
/// disk (checking `/nix/store/...` directly when `use_host_store` is `true`, otherwise translating
/// `/nix/store/<rest>` into `$NIXI_HOME/store/<rest>`).
#[must_use]
pub fn cached_dev_env_paths_exist(script: &str, paths: &NixiPaths, use_host_store: bool) -> bool {
    let entries = extract_path_store_entries(script);
    for entry in entries {
        let Some(rel) = entry.strip_prefix("/nix/store/") else {
            continue;
        };
        let target = if use_host_store {
            PathBuf::from(&entry)
        } else {
            paths.store_dir().join(rel)
        };
        if !target.exists() {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os_vec(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn scrubs_only_outer_compiler_and_cargo_env_vars() {
        let mut env = vec![
            (OsString::from("PATH"), OsString::from("/usr/bin")),
            (OsString::from("HOME"), OsString::from("/home/u")),
            (OsString::from("IN_NIX_SHELL"), OsString::from("impure")),
            (
                OsString::from("RUSTFLAGS"),
                OsString::from("-C opt-level=3"),
            ),
            (
                OsString::from("CARGO_ENCODED_RUSTFLAGS"),
                OsString::from("-C\x1flink-arg=-fuse-ld=mold"),
            ),
            (
                OsString::from("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS"),
                OsString::from("-C link-arg=-fuse-ld=mold"),
            ),
            (
                OsString::from("CARGO_PROFILE_RELEASE_LTO"),
                OsString::from("true"),
            ),
            (OsString::from("CC"), OsString::from("clang")),
            (OsString::from("CXX"), OsString::from("clang++")),
            (OsString::from("CFLAGS"), OsString::from("-O2")),
            (OsString::from("CXXFLAGS"), OsString::from("-O2")),
            (OsString::from("RUST_MIN_STACK"), OsString::from("16777216")),
            (
                OsString::from("CARGO_HOME"),
                OsString::from("/home/u/.cargo"),
            ),
        ];

        assert!(is_in_nix_shell(&env));
        scrub_outer_dev_env(&mut env);

        let keys: Vec<String> = env
            .iter()
            .map(|(k, _)| k.to_string_lossy().into_owned())
            .collect();
        assert_eq!(keys, vec!["PATH", "HOME", "IN_NIX_SHELL", "CARGO_HOME"]);
    }

    #[test]
    fn inspects_nix_develop_args_and_strips_clean_dev_env_before_command() {
        let g = inspect_nix_develop_args(
            "nix",
            &os_vec(&[
                "nix",
                "develop",
                "--clean-dev-env",
                ".#formal",
                "--command",
                "echo",
                "--clean-dev-env",
            ]),
        );
        assert!(g.is_nix_develop);
        assert!(g.clean_dev_env);
        assert!(!g.quiet);
        // The `--clean-dev-env` after `--command` belongs to the inner command and is preserved.
        assert_eq!(
            g.filtered_argv,
            os_vec(&[
                "nix",
                "develop",
                ".#formal",
                "--command",
                "echo",
                "--clean-dev-env"
            ])
        );

        let q = inspect_nix_develop_args("nix", &os_vec(&["nix", "develop", "-Q", ".#default"]));
        assert!(q.is_nix_develop);
        assert!(!q.clean_dev_env);
        assert!(q.quiet);

        let non_dev = inspect_nix_develop_args("nix", &os_vec(&["nix", "eval", "--expr", "1+1"]));
        assert!(!non_dev.is_nix_develop);
    }

    #[test]
    fn cache_key_changes_when_flake_files_ref_version_or_arch_change() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join("flake.nix"), b"{ outputs = _: {}; }").unwrap();
        fs::write(tmp.path().join("flake.lock"), b"{\"version\":7}").unwrap();

        let k1 = compute_dev_env_cache_key(Some(tmp.path()), ".#default", "2.36.0", "x86_64");
        let k2 = compute_dev_env_cache_key(Some(tmp.path()), ".#formal", "2.36.0", "x86_64");
        let k3 = compute_dev_env_cache_key(Some(tmp.path()), ".#default", "2.37.0", "x86_64");
        let k4 = compute_dev_env_cache_key(Some(tmp.path()), ".#default", "2.36.0", "aarch64");
        assert_ne!(k1, k2);
        assert_ne!(k1, k3);
        assert_ne!(k1, k4);

        fs::write(tmp.path().join("flake.lock"), b"{\"version\":8}").unwrap();
        let k5 = compute_dev_env_cache_key(Some(tmp.path()), ".#default", "2.36.0", "x86_64");
        assert_ne!(k1, k5);
    }

    #[test]
    fn validates_cached_store_paths_against_nixi_home_store() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = NixiPaths::new(tmp.path().to_path_buf());
        let bin_dir = paths.store_dir().join("abc123-tool/bin");
        fs::create_dir_all(&bin_dir).unwrap();

        let script = "PATH='/nix/store/abc123-tool/bin:/usr/bin'\nexport PATH\n";
        assert_eq!(
            extract_path_store_entries(script),
            vec!["/nix/store/abc123-tool/bin"]
        );
        assert!(cached_dev_env_paths_exist(script, &paths, false));

        fs::remove_dir_all(&bin_dir).unwrap();
        assert!(!cached_dev_env_paths_exist(script, &paths, false));
    }
}
