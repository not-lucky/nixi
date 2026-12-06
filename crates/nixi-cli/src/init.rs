//! `nixi init` and `nixi uninstall` lifecycle management (`specs/09-cli-and-lifecycle.md` §2).

use std::ffi::OsString;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use nixi_core::diag::{Diag, writeln_pipe_safe};
use nixi_core::env::EnvConfig;
use nixi_core::error::{NixiError, Result};
use nixi_core::nix_cmds::NIX_SHIM_COMMANDS;
use nixi_core::paths::NixiPaths;
use nixi_platform::fs::{atomic_symlink, atomic_write_file, stat_dev_ino};
use nixi_platform::locks::{DEFAULT_LOCK_TIMEOUT, FileLock};
use nixi_store::bootstrap::ensure_bootstrapped;
use nixi_store::profile::cleanup_profile_shims;

use crate::payload;

const FENCE_START: &str = "# >>> nixi init >>>";
const FENCE_END: &str = "# <<< nixi init <<<";

/// Resolves the host `PATH` shim directory (`$XDG_BIN_HOME` or `~/.local/bin`).
///
/// Fails with exit code `2` (usage) if `XDG_BIN_HOME` is non-empty and relative,
/// matching `NIXI_HOME` path validation rather than silently ignoring user input.
pub fn resolve_shim_dir(cfg: &EnvConfig, xdg_bin_home: Option<&OsString>) -> Result<PathBuf> {
    if let Some(xdg) = xdg_bin_home
        && !xdg.is_empty()
    {
        let p = PathBuf::from(xdg);
        if !p.is_absolute() {
            return Err(NixiError::usage(format!(
                "XDG_BIN_HOME must be an absolute path (got '{}')",
                p.display()
            )));
        }
        return Ok(p);
    }
    let home = cfg.home_dir.as_ref().ok_or_else(|| {
        NixiError::general("HOME is not set; cannot determine ~/.local/bin shim directory")
            .with_tip("set HOME or XDG_BIN_HOME")
    })?;
    Ok(home.join(".local").join("bin"))
}

/// Runs `nixi init`:
/// 1. Executes cold bootstrap if not yet initialized.
/// 2. Installs `nixi` into `~/.local/bin/nixi` (atomic rename, skipping self-overwrite).
/// 3. Creates symlinks for the 8 `nix*` commands (preserving non-nixi conflicts unless `force` is
///    set, and failing non-zero if the core `nix` shim itself is blocked without `force`).
/// 4. Integrates `PATH` with zero-RC-edit priority (Fish `conf.d`, fenced POSIX RC blocks).
pub fn run_init(
    cfg: &EnvConfig,
    paths: &NixiPaths,
    force: bool,
    stdout: &mut dyn Write,
    diag: &mut Diag<'_>,
) -> Result<()> {
    // Step 1: Cold bootstrap first (specs/09 §2 step 1).
    ensure_bootstrapped(paths, payload::PAYLOAD_BYTES, payload::meta(), diag)?;

    let shim_dir = resolve_shim_dir(cfg, std::env::var_os("XDG_BIN_HOME").as_ref())?;
    fs::create_dir_all(&shim_dir).map_err(|e| {
        NixiError::general(format!(
            "failed to create shim directory '{}'",
            shim_dir.display()
        ))
        .with_detail(e.to_string())
    })?;
    let _ = fs::set_permissions(&shim_dir, fs::Permissions::from_mode(0o755));

    // Step 2: Install `nixi` binary into shim_dir/nixi (avoiding ETXTBSY self-overwrite).
    let dest_bin = shim_dir.join("nixi");
    let current_exe = std::env::current_exe().map_err(|e| {
        NixiError::general("failed to locate running nixi executable").with_detail(e.to_string())
    })?;

    if stat_dev_ino(&current_exe) != stat_dev_ino(&dest_bin) {
        let exe_bytes = fs::read(&current_exe).map_err(|e| {
            NixiError::general(format!(
                "failed to read running executable '{}'",
                current_exe.display()
            ))
            .with_detail(e.to_string())
        })?;
        atomic_write_file(&dest_bin, &exe_bytes, 0o755, false).map_err(|e| {
            NixiError::general(format!("failed to install '{}'", dest_bin.display()))
                .with_detail(e.to_string())
        })?;
    }

    // Warn on NixOS / existing system nix on PATH (specs/04 §6, 09 §2).
    if Path::new("/run/current-system/sw/bin/nix").exists() {
        diag.notice(
            "nixi: note: system Nix (/run/current-system/sw/bin/nix) is already present; \
             nixi will pass through to host /nix by default unless NIXI_HOME is explicitly set.",
        );
    }

    // Step 3: Create the 8 transparent `nix*` symlinks pointing to `nixi`.
    let mut created = 0usize;
    let mut core_nix_blocked = false;
    for cmd in NIX_SHIM_COMMANDS {
        let link_path = shim_dir.join(cmd);
        match fs::symlink_metadata(&link_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() && is_nixi_shim(&link_path) {
                    continue;
                }
                if force {
                    atomic_symlink(Path::new("nixi"), &link_path).map_err(|e| {
                        NixiError::general(format!(
                            "failed to replace shim '{}'",
                            link_path.display()
                        ))
                        .with_detail(e.to_string())
                    })?;
                    created += 1;
                } else {
                    if cmd == "nix" {
                        core_nix_blocked = true;
                    }
                    diag.notice(&format!(
                        "nixi: warning: '{}' already exists and is not managed by nixi; skipping",
                        link_path.display()
                    ));
                }
            }
            Err(_) => {
                symlink("nixi", &link_path).map_err(|e| {
                    NixiError::general(format!("failed to create shim '{}'", link_path.display()))
                        .with_detail(e.to_string())
                })?;
                created += 1;
            }
        }
    }
    if core_nix_blocked {
        return Err(NixiError::general(format!(
            "cannot create core 'nix' shim at '{}': file already exists and is not managed by nixi",
            shim_dir.join("nix").display()
        ))
        .with_tip("remove the conflicting file or re-run with 'nixi init --force'"));
    }

    // Step 4: Zero-RC-edit PATH integration.
    let path_env = std::env::var_os("PATH");
    let already_on_path = is_dir_on_path(&shim_dir, path_env.as_ref());
    let mut rc_edited: Vec<PathBuf> = Vec::new();
    if !already_on_path && let Some(home) = cfg.home_dir.as_deref() {
        rc_edited =
            ensure_path_in_shell_configs(home, &shim_dir, std::env::var("SHELL").ok().as_deref())?;
    }

    let _ = writeln_pipe_safe(
        stdout,
        &format!(
            "Initialized nixi in '{}' ({} new shim(s) in '{}').",
            paths.root().display(),
            created,
            shim_dir.display()
        ),
    );
    if !rc_edited.is_empty() {
        let list: Vec<String> = rc_edited.iter().map(|p| p.display().to_string()).collect();
        let _ = writeln_pipe_safe(
            stdout,
            &format!(
                "Added '{}' to PATH in: {}. Restart your shell to activate.",
                shim_dir.display(),
                list.join(", ")
            ),
        );
    }
    Ok(())
}

/// Runs `nixi uninstall`: removes only nixi-managed shims, PATH edits, and `~/.local/bin/nixi`,
/// preserving `$NIXI_HOME`.
pub fn run_uninstall(
    cfg: &EnvConfig,
    paths: &NixiPaths,
    stdout: &mut dyn Write,
    diag: &mut Diag<'_>,
) -> Result<()> {
    // Acquire engine.lock only if $NIXI_HOME/locks already exists (never recreate deleted NIXI_HOME).
    let _engine_lock = if paths.locks_dir().is_dir() {
        Some(FileLock::acquire(
            &paths.engine_lock(),
            DEFAULT_LOCK_TIMEOUT,
            || {},
        )?)
    } else {
        None
    };

    let shim_dir = resolve_shim_dir(cfg, std::env::var_os("XDG_BIN_HOME").as_ref())?;

    // Remove only symlinks verified to point to `nixi` (never delete colliding user binaries).
    let mut removed_shims = 0usize;
    for cmd in NIX_SHIM_COMMANDS {
        let link_path = shim_dir.join(cmd);
        if is_nixi_shim(&link_path) {
            fs::remove_file(&link_path).map_err(|e| {
                NixiError::general(format!("failed to remove shim '{}'", link_path.display()))
                    .with_detail(e.to_string())
            })?;
            removed_shims += 1;
        }
    }

    // Remove verified nixi-managed profile shims listed in state/profile-manifest.
    let bin_path = shim_dir.join("nixi");
    if let Ok(removed_profile) = cleanup_profile_shims(paths, &shim_dir, &bin_path) {
        removed_shims += removed_profile;
    }

    // Remove shell PATH modifications.
    if let Some(home) = cfg.home_dir.as_deref() {
        remove_path_from_shell_configs(home, diag)?;
    }

    // Unlink `~/.local/bin/nixi` if present.
    let bin_path = shim_dir.join("nixi");
    if bin_path.symlink_metadata().is_ok() {
        fs::remove_file(&bin_path).map_err(|e| {
            NixiError::general(format!("failed to remove '{}'", bin_path.display()))
                .with_detail(e.to_string())
        })?;
    }

    let _ = writeln_pipe_safe(
        stdout,
        &format!("Removed {removed_shims} nixi shim(s) and shell PATH configuration."),
    );
    let _ = writeln_pipe_safe(
        stdout,
        &format!(
            "Preserved Nix store at '{}'. To reclaim disk space, run: rm -rf '{}'",
            paths.root().display(),
            paths.root().display()
        ),
    );
    Ok(())
}

/// Returns `true` if `path` is a symlink pointing to `nixi` (relative `"nixi"` or ending in `/nixi`).
#[must_use]
pub fn is_nixi_shim(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.file_type().is_symlink() {
        return false;
    }
    let Ok(target) = fs::read_link(path) else {
        return false;
    };
    target == Path::new("nixi") || target.file_name().is_some_and(|n| n == "nixi")
}

/// Returns `true` if `dir` is already present in `path_env`.
#[must_use]
pub fn is_dir_on_path(dir: &Path, path_env: Option<&OsString>) -> bool {
    let Some(path_val) = path_env else {
        return false;
    };
    let dir_canon = fs::canonicalize(dir).ok();
    for entry in std::env::split_paths(path_val) {
        if entry == dir {
            return true;
        }
        if let Some(ref dc) = dir_canon
            && let Ok(ec) = fs::canonicalize(&entry)
            && &ec == dc
        {
            return true;
        }
    }
    false
}

/// Adds `shim_dir` to Fish `conf.d/nixi.fish` and/or fenced Bash/Zsh/POSIX RC files.
pub fn ensure_path_in_shell_configs(
    home: &Path,
    shim_dir: &Path,
    shell_env: Option<&str>,
) -> Result<Vec<PathBuf>> {
    let mut edited = Vec::new();

    // Fish: standalone conf.d file (never mutates config.fish).
    let fish_dir = home.join(".config").join("fish");
    let is_fish_shell = shell_env.is_some_and(|s| s.ends_with("/fish") || s == "fish");
    if fish_dir.is_dir() || is_fish_shell {
        let fish_conf = fish_dir.join("conf.d").join("nixi.fish");
        let content = format!(
            "# Managed by nixi init\nfish_add_path --prepend '{}'\n",
            shim_dir.display()
        );
        atomic_write_file(&fish_conf, content.as_bytes(), 0o644, true).map_err(|e| {
            NixiError::general(format!("failed to write '{}'", fish_conf.display()))
                .with_detail(e.to_string())
        })?;
        edited.push(fish_conf);
    }

    // Bash / Zsh / POSIX: fenced block in existing RC files (or ~/.profile if none exist).
    let block = render_fenced_block(shim_dir);
    let candidates = [
        home.join(".bashrc"),
        home.join(".zshrc"),
        home.join(".profile"),
    ];
    let existing: Vec<PathBuf> = candidates
        .iter()
        .filter(|p| p.symlink_metadata().is_ok())
        .cloned()
        .collect();

    let targets = if existing.is_empty() && !is_fish_shell {
        vec![home.join(".profile")]
    } else {
        existing
    };

    for rc in targets {
        let orig = fs::read_to_string(&rc).unwrap_or_default();
        let mode = fs::metadata(&rc)
            .map(|m| m.permissions().mode() & 0o777)
            .unwrap_or(0o644);
        let updated = upsert_fenced_block(&orig, &block);
        if updated != orig {
            atomic_write_file(&rc, updated.as_bytes(), mode, true).map_err(|e| {
                NixiError::general(format!("failed to update '{}'", rc.display()))
                    .with_detail(e.to_string())
            })?;
            edited.push(rc);
        }
    }

    Ok(edited)
}

fn remove_path_from_shell_configs(home: &Path, diag: &mut Diag<'_>) -> Result<()> {
    let fish_conf = home
        .join(".config")
        .join("fish")
        .join("conf.d")
        .join("nixi.fish");
    if fish_conf.exists() {
        fs::remove_file(&fish_conf).map_err(|e| {
            NixiError::general(format!("failed to remove '{}'", fish_conf.display()))
                .with_detail(e.to_string())
        })?;
    }

    for name in [".bashrc", ".zshrc", ".profile"] {
        let rc = home.join(name);
        let Ok(orig) = fs::read_to_string(&rc) else {
            continue;
        };
        let Some(stripped) = strip_fenced_block(&orig) else {
            continue;
        };
        if stripped != orig {
            let mode = fs::metadata(&rc)
                .map(|m| m.permissions().mode() & 0o777)
                .unwrap_or(0o644);
            atomic_write_file(&rc, stripped.as_bytes(), mode, true).map_err(|e| {
                NixiError::general(format!("failed to clean '{}'", rc.display()))
                    .with_detail(e.to_string())
            })?;
            diag.info(&format!("removed nixi PATH block from '{}'", rc.display()));
        }
    }
    Ok(())
}

fn render_fenced_block(shim_dir: &Path) -> String {
    format!(
        "{FENCE_START}\nexport PATH=\"{}:$PATH\"\n{FENCE_END}\n",
        shim_dir.display()
    )
}

/// Inserts or replaces the fenced `nixi init` block idempotently.
#[must_use]
pub fn upsert_fenced_block(existing: &str, block: &str) -> String {
    if let Some(stripped) = strip_fenced_block(existing) {
        let mut out = stripped;
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(block);
        return out;
    }
    let mut out = existing.to_string();
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(block);
    out
}

/// Strips strictly the `# >>> nixi init >>>` ... `# <<< nixi init <<<` block ONLY when both
/// markers exist in order (`specs/09` §2).
#[must_use]
pub fn strip_fenced_block(content: &str) -> Option<String> {
    let start_idx = content.find(FENCE_START)?;
    let end_marker_rel = content[start_idx..].find(FENCE_END)?;
    let after_end_marker = start_idx + end_marker_rel + FENCE_END.len();
    let end_idx = if content[after_end_marker..].starts_with('\n') {
        after_end_marker + 1
    } else {
        after_end_marker
    };

    let mut out = String::with_capacity(content.len());
    out.push_str(&content[..start_idx]);
    out.push_str(&content[end_idx..]);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fenced_block_upsert_and_strip_are_idempotent() {
        let orig = "# user bashrc\nexport EDITOR=vim\n";
        let block = render_fenced_block(Path::new("/home/alice/.local/bin"));

        let once = upsert_fenced_block(orig, &block);
        let twice = upsert_fenced_block(&once, &block);
        assert_eq!(once, twice);
        assert!(once.contains(FENCE_START));
        assert!(once.contains(FENCE_END));

        let removed = strip_fenced_block(&once).unwrap();
        assert_eq!(removed, orig);

        // Missing end marker must never strip anything.
        let malformed = "# keep\n# >>> nixi init >>>\nexport PATH=foo\n";
        assert_eq!(strip_fenced_block(malformed), None);
    }

    #[test]
    fn shell_config_edits_preserve_dotfile_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let dotfiles = home.join("dotfiles");
        fs::create_dir_all(&dotfiles).unwrap();
        let real_bashrc = dotfiles.join("bashrc");
        fs::write(&real_bashrc, b"# stow managed\n").unwrap();
        let link_bashrc = home.join(".bashrc");
        symlink(&real_bashrc, &link_bashrc).unwrap();

        let shim_dir = home.join(".local/bin");
        ensure_path_in_shell_configs(home, &shim_dir, Some("/bin/bash")).unwrap();

        assert!(
            fs::symlink_metadata(&link_bashrc)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        let updated = fs::read_to_string(&real_bashrc).unwrap();
        assert!(updated.contains(FENCE_START));
    }

    #[test]
    fn resolve_shim_dir_rejects_relative_xdg_bin_home() {
        let cfg = EnvConfig {
            nixi_home: PathBuf::from("/tmp/nixi"),
            nixi_home_explicit: true,
            engine_override: None,
            debug: nixi_core::env::DebugLevel::Quiet,
            home_dir: Some(PathBuf::from("/home/alice")),
        };
        let rel = OsString::from("relative/bin");
        let err = resolve_shim_dir(&cfg, Some(&rel)).unwrap_err();
        assert_eq!(err.exit_code(), nixi_core::exit_code::USAGE);

        let abs = OsString::from("/opt/custom/bin");
        assert_eq!(
            resolve_shim_dir(&cfg, Some(&abs)).unwrap(),
            PathBuf::from("/opt/custom/bin")
        );
    }
}
