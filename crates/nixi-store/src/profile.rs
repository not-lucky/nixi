//! Profile command detection, host-side symlink resolution, and profile shim synchronizer
//! (`specs/03` §3, `specs/09` §1–§3).

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use nixi_core::error::{NixiError, Result};
use nixi_core::nix_cmds::NIX_SHIM_COMMANDS;
use nixi_core::paths::NixiPaths;
use nixi_platform::fs::{atomic_symlink, atomic_write_file};
use nixi_platform::locks::{DEFAULT_LOCK_TIMEOUT, FileLock};

const MAX_SYMLINK_HOPS: usize = 40;

/// Summary of changes applied by [`sync_profile_shims`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProfileSyncReport {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub skipped_collisions: Vec<String>,
    pub managed_count: usize,
}

/// Drift summary reported by `nixi doctor` (`specs/09` §3.5).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProfileDriftReport {
    pub missing_shims: Vec<String>,
    pub stale_shims: Vec<String>,
    pub user_collisions: Vec<String>,
}

impl ProfileDriftReport {
    /// Returns `true` when there is no missing or stale profile shim drift.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.missing_shims.is_empty() && self.stale_shims.is_empty()
    }
}

/// Returns `true` when `cmd_name` + `argv` represents a profile-mutating Nix invocation that
/// requires post-execution profile shim synchronization (`specs/03` §3).
///
/// Matches:
/// - `nix [flags...] profile [flags...] add|install|remove|upgrade|rollback|wipe-history`
/// - `nix-env` with `-i`/`-e`/`-u`/`-G`/`-S` (including combined short flags like `-iA`) or
///   `--install`/`--uninstall`/`--upgrade`/`--rollback`/`--switch-generation`/`--switch-profile`
///   before `--`.
#[must_use]
pub fn is_mutating_profile_command(cmd_name: &str, argv: &[OsString]) -> bool {
    match cmd_name {
        "nix" => is_mutating_nix_profile(argv),
        "nix-env" => is_mutating_nix_env(argv),
        _ => false,
    }
}

fn is_mutating_nix_profile(argv: &[OsString]) -> bool {
    let mut i = 1usize;
    let mut saw_profile = false;
    while i < argv.len() {
        let arg = argv[i].to_string_lossy();
        if arg == "--" {
            break;
        }
        if arg == "--option" {
            // `--option <name> <value>` consumes two following arguments.
            i += 3;
            continue;
        }
        if matches!(
            arg.as_ref(),
            "-I" | "--store"
                | "--eval-store"
                | "--profile"
                | "--extra-experimental-features"
                | "--experimental-features"
                | "--file"
                | "-f"
                | "--log-format"
                | "--inputs-from"
                | "--override-input"
        ) {
            i += 2;
            continue;
        }
        if arg.starts_with('-') {
            i += 1;
            continue;
        }
        if !saw_profile {
            if arg == "profile" {
                saw_profile = true;
                i += 1;
                continue;
            }
            return false;
        }
        return matches!(
            arg.as_ref(),
            "add" | "install" | "remove" | "upgrade" | "rollback" | "wipe-history"
        );
    }
    false
}

fn is_mutating_nix_env(argv: &[OsString]) -> bool {
    for raw in argv.iter().skip(1) {
        let arg = raw.to_string_lossy();
        if arg == "--" {
            break;
        }
        if let Some(long) = arg.strip_prefix("--") {
            let name = long.split('=').next().unwrap_or(long);
            if matches!(
                name,
                "install"
                    | "uninstall"
                    | "upgrade"
                    | "rollback"
                    | "switch-generation"
                    | "switch-profile"
            ) {
                return true;
            }
        } else if let Some(short) = arg.strip_prefix('-')
            && !short.is_empty()
            && short
                .chars()
                .any(|c| matches!(c, 'i' | 'e' | 'u' | 'G' | 'S'))
        {
            return true;
        }
    }
    false
}

/// Resolves a profile path on the host filesystem, translating `/nix/store/` -> `$NIXI_HOME/store/`
/// and `/nix/var/` -> `$NIXI_HOME/var/` at every symlink hop when `translate_nix_prefix` is `true`
/// (i.e., whenever NOT running in host-`/nix` passthrough mode).
#[must_use]
pub fn resolve_host_profile_path(
    path: &Path,
    paths: &NixiPaths,
    translate_nix_prefix: bool,
) -> Option<PathBuf> {
    use std::collections::VecDeque;
    use std::path::Component;

    let mut queue: VecDeque<std::ffi::OsString> = VecDeque::new();
    let mut current = PathBuf::new();
    let translated_init = translate_prefix(path, paths, translate_nix_prefix);

    for comp in translated_init.components() {
        match comp {
            Component::RootDir => current = PathBuf::from("/"),
            Component::CurDir => {}
            Component::ParentDir => {
                queue.push_back(OsString::from(".."));
            }
            Component::Normal(c) => queue.push_back(c.to_os_string()),
            Component::Prefix(_) => {}
        }
    }

    let mut hops = 0usize;
    while let Some(part) = queue.pop_front() {
        if part == ".." {
            current.pop();
            continue;
        }
        current.push(&part);
        current = translate_prefix(&current, paths, translate_nix_prefix);

        let meta = fs::symlink_metadata(&current).ok()?;
        if meta.file_type().is_symlink() {
            hops += 1;
            if hops > MAX_SYMLINK_HOPS {
                return None;
            }
            let target = fs::read_link(&current).ok()?;
            let translated_target = translate_prefix(&target, paths, translate_nix_prefix);
            let mut prefix_comps: Vec<OsString> = Vec::new();
            if translated_target.is_absolute() {
                current = PathBuf::from("/");
            } else {
                current.pop();
            }
            for c in translated_target.components() {
                match c {
                    Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
                    Component::ParentDir => prefix_comps.push(OsString::from("..")),
                    Component::Normal(s) => prefix_comps.push(s.to_os_string()),
                }
            }
            for c in prefix_comps.into_iter().rev() {
                queue.push_front(c);
            }
        }
    }

    if current.exists() {
        Some(current)
    } else {
        None
    }
}

fn translate_prefix(path: &Path, paths: &NixiPaths, translate_nix_prefix: bool) -> PathBuf {
    if !translate_nix_prefix {
        return path.to_path_buf();
    }
    if let Ok(rel) = path.strip_prefix("/nix/store") {
        return paths.store_dir().join(rel);
    }
    if let Ok(rel) = path.strip_prefix("/nix/var") {
        return paths.var_dir().join(rel);
    }
    path.to_path_buf()
}

/// Discovers sorted executable regular binary names in `~/.nix-profile/bin` (falling back to
/// `~/.local/state/nix/profile/bin` when `~/.nix-profile` is absent), excluding `nixi` and the
/// 8 core `nix*` commands.
#[must_use]
pub fn discover_profile_binaries(
    paths: &NixiPaths,
    home_dir: &Path,
    translate_nix_prefix: bool,
) -> Vec<String> {
    let candidates = [
        home_dir.join(".nix-profile").join("bin"),
        home_dir
            .join(".local")
            .join("state")
            .join("nix")
            .join("profile")
            .join("bin"),
    ];

    let mut bin_dir: Option<PathBuf> = None;
    for cand in &candidates {
        if let Some(resolved) = resolve_host_profile_path(cand, paths, translate_nix_prefix)
            && resolved.is_dir()
        {
            bin_dir = Some(resolved);
            break;
        }
    }

    let Some(dir) = bin_dir else {
        return Vec::new();
    };
    let Ok(entries) = fs::read_dir(&dir) else {
        return Vec::new();
    };

    let mut names = BTreeSet::new();
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(name) = fname.to_str() else {
            continue;
        };
        if name.is_empty()
            || name == "nixi"
            || NIX_SHIM_COMMANDS.contains(&name)
            || name.contains('/')
            || name.contains('\0')
        {
            continue;
        }
        let Some(resolved) = resolve_host_profile_path(&entry.path(), paths, translate_nix_prefix)
        else {
            continue;
        };
        let Ok(meta) = fs::metadata(&resolved) else {
            continue;
        };
        if meta.is_file() && (meta.permissions().mode() & 0o111) != 0 {
            names.insert(name.to_string());
        }
    }

    names.into_iter().collect()
}

/// Returns `true` iff `shim_path` is a symlink pointing to `nixi_bin` (verified via canonical path).
#[must_use]
pub fn is_nixi_shim(shim_path: &Path, nixi_bin: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(shim_path) else {
        return false;
    };
    if !meta.file_type().is_symlink() {
        return false;
    }
    let Ok(target) = fs::read_link(shim_path) else {
        return false;
    };
    let resolved_target = if target.is_absolute() {
        target
    } else {
        shim_path
            .parent()
            .unwrap_or_else(|| Path::new("/"))
            .join(target)
    };
    if resolved_target == nixi_bin {
        return true;
    }
    match (
        fs::canonicalize(&resolved_target),
        fs::canonicalize(nixi_bin),
    ) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// Reads the managed profile shim manifest from `$NIXI_HOME/state/profile-manifest`.
#[must_use]
pub fn read_profile_manifest(paths: &NixiPaths) -> Vec<String> {
    let Ok(text) = fs::read_to_string(paths.profile_manifest()) else {
        return Vec::new();
    };
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

/// Returns `true` if `bin_name` is listed in `$NIXI_HOME/state/profile-manifest`.
#[must_use]
pub fn is_managed_profile_binary(paths: &NixiPaths, bin_name: &str) -> bool {
    read_profile_manifest(paths)
        .iter()
        .any(|entry| entry == bin_name)
}

/// Synchronizes host-callable symlinks in `shim_dir` with `~/.nix-profile/bin` under
/// `$NIXI_HOME/locks/profile-sync.lock` (`specs/09` §3).
///
/// Never overwrites non-`nixi` user binaries and only deletes stale entries verified via
/// [`is_nixi_shim`].
pub fn sync_profile_shims(
    paths: &NixiPaths,
    home_dir: &Path,
    shim_dir: &Path,
    nixi_bin: &Path,
    translate_nix_prefix: bool,
) -> Result<ProfileSyncReport> {
    fs::create_dir_all(paths.locks_dir()).map_err(|e| {
        NixiError::general(format!(
            "failed to create locks dir '{}': {e}",
            paths.locks_dir().display()
        ))
    })?;
    fs::create_dir_all(paths.state_dir()).map_err(|e| {
        NixiError::general(format!(
            "failed to create state dir '{}': {e}",
            paths.state_dir().display()
        ))
    })?;
    fs::create_dir_all(shim_dir).map_err(|e| {
        NixiError::general(format!(
            "failed to create shim dir '{}': {e}",
            shim_dir.display()
        ))
    })?;

    let _lock = FileLock::acquire(&paths.profile_sync_lock(), DEFAULT_LOCK_TIMEOUT, || {})?;

    let prev_manifest: BTreeSet<String> = read_profile_manifest(paths).into_iter().collect();
    let desired_bins: BTreeSet<String> =
        discover_profile_binaries(paths, home_dir, translate_nix_prefix)
            .into_iter()
            .collect();

    let mut report = ProfileSyncReport::default();
    let mut new_manifest = BTreeSet::new();

    for name in &desired_bins {
        let shim_path = shim_dir.join(name);
        if fs::symlink_metadata(&shim_path).is_ok() {
            if is_nixi_shim(&shim_path, nixi_bin) {
                new_manifest.insert(name.clone());
            } else {
                report.skipped_collisions.push(name.clone());
            }
        } else {
            atomic_symlink(nixi_bin, &shim_path).map_err(|e| {
                NixiError::general(format!(
                    "failed to create profile shim '{}': {e}",
                    shim_path.display()
                ))
            })?;
            report.added.push(name.clone());
            new_manifest.insert(name.clone());
        }
    }

    for old_name in &prev_manifest {
        if !desired_bins.contains(old_name) {
            let shim_path = shim_dir.join(old_name);
            if is_nixi_shim(&shim_path, nixi_bin) {
                let _ = fs::remove_file(&shim_path);
                report.removed.push(old_name.clone());
            }
        }
    }

    let mut manifest_text = String::new();
    for name in &new_manifest {
        manifest_text.push_str(name);
        manifest_text.push('\n');
    }
    atomic_write_file(
        &paths.profile_manifest(),
        manifest_text.as_bytes(),
        0o644,
        false,
    )
    .map_err(|e| {
        NixiError::general(format!(
            "failed to write profile manifest '{}': {e}",
            paths.profile_manifest().display()
        ))
    })?;
    report.managed_count = new_manifest.len();

    Ok(report)
}

/// Removes all verified `nixi`-managed profile shims recorded in `state/profile-manifest`
/// (used by `nixi uninstall`).
pub fn cleanup_profile_shims(paths: &NixiPaths, shim_dir: &Path, nixi_bin: &Path) -> Result<usize> {
    let _lock = if paths.locks_dir().is_dir() {
        Some(FileLock::acquire(
            &paths.profile_sync_lock(),
            DEFAULT_LOCK_TIMEOUT,
            || {},
        )?)
    } else {
        None
    };

    let manifest = read_profile_manifest(paths);
    let mut removed = 0usize;
    for name in &manifest {
        let shim_path = shim_dir.join(name);
        if is_nixi_shim(&shim_path, nixi_bin) && fs::remove_file(&shim_path).is_ok() {
            removed += 1;
        }
    }
    let _ = fs::remove_file(paths.profile_manifest());
    Ok(removed)
}

/// Computes read-only profile shim drift for `nixi doctor` (`specs/09` §3.5).
#[must_use]
pub fn check_profile_drift(
    paths: &NixiPaths,
    home_dir: &Path,
    shim_dir: &Path,
    nixi_bin: &Path,
    translate_nix_prefix: bool,
) -> ProfileDriftReport {
    let desired: BTreeSet<String> =
        discover_profile_binaries(paths, home_dir, translate_nix_prefix)
            .into_iter()
            .collect();
    let manifest: BTreeSet<String> = read_profile_manifest(paths).into_iter().collect();

    let mut report = ProfileDriftReport::default();

    for name in &desired {
        let shim_path = shim_dir.join(name);
        if fs::symlink_metadata(&shim_path).is_ok() {
            if !is_nixi_shim(&shim_path, nixi_bin) {
                report.user_collisions.push(name.clone());
            }
        } else {
            report.missing_shims.push(name.clone());
        }
    }

    for name in &manifest {
        if !desired.contains(name) {
            let shim_path = shim_dir.join(name);
            if is_nixi_shim(&shim_path, nixi_bin) {
                report.stale_shims.push(name.clone());
            }
        }
    }

    report
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    fn os_vec(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn detects_mutating_profile_commands_accurately() {
        assert!(is_mutating_profile_command(
            "nix",
            &os_vec(&["nix", "profile", "add", "nixpkgs#jq"])
        ));
        assert!(is_mutating_profile_command(
            "nix",
            &os_vec(&[
                "nix",
                "--option",
                "max-jobs",
                "4",
                "profile",
                "install",
                "nixpkgs#rg"
            ])
        ));
        assert!(is_mutating_profile_command(
            "nix",
            &os_vec(&["nix", "profile", "remove", "0"])
        ));
        assert!(is_mutating_profile_command(
            "nix",
            &os_vec(&["nix", "profile", "wipe-history"])
        ));
        assert!(!is_mutating_profile_command(
            "nix",
            &os_vec(&["nix", "profile", "list"])
        ));
        assert!(!is_mutating_profile_command(
            "nix",
            &os_vec(&["nix", "build", "nixpkgs#hello"])
        ));

        assert!(is_mutating_profile_command(
            "nix-env",
            &os_vec(&["nix-env", "-iA", "nixpkgs.jq"])
        ));
        assert!(is_mutating_profile_command(
            "nix-env",
            &os_vec(&["nix-env", "-S", "/tmp/p"])
        ));
        assert!(is_mutating_profile_command(
            "nix-env",
            &os_vec(&["nix-env", "--rollback"])
        ));
        assert!(!is_mutating_profile_command(
            "nix-env",
            &os_vec(&["nix-env", "-q"])
        ));
        assert!(!is_mutating_profile_command(
            "nix-env",
            &os_vec(&["nix-env", "--", "-i"])
        ));
    }

    #[test]
    fn syncs_shims_respects_user_collisions_and_detects_drift() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let shim_dir = home.join(".local/bin");
        let nixi_home = home.join(".nixi");
        let paths = NixiPaths::new(nixi_home);
        fs::create_dir_all(&shim_dir).unwrap();

        let nixi_bin = shim_dir.join("nixi");
        fs::write(&nixi_bin, b"nixi").unwrap();

        // Pre-existing user binary `jq` must never be overwritten.
        let user_jq = shim_dir.join("jq");
        fs::write(&user_jq, b"user-jq").unwrap();

        // Create simulated store binary under $NIXI_HOME/store/abc-pkg/bin/{hello,jq}
        let store_bin = paths.store_dir().join("abc-pkg/bin");
        fs::create_dir_all(&store_bin).unwrap();
        for name in ["hello", "jq"] {
            let p = store_bin.join(name);
            fs::write(&p, b"#!/bin/sh\n").unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        }
        // ~/.nix-profile -> /nix/store/abc-pkg (exercises host-side /nix/store translation)
        symlink("/nix/store/abc-pkg", home.join(".nix-profile")).unwrap();

        let report = sync_profile_shims(&paths, &home, &shim_dir, &nixi_bin, true).unwrap();
        assert_eq!(report.added, vec!["hello".to_string()]);
        assert_eq!(report.skipped_collisions, vec!["jq".to_string()]);
        assert_eq!(fs::read(&user_jq).unwrap(), b"user-jq");
        assert!(is_nixi_shim(&shim_dir.join("hello"), &nixi_bin));
        assert!(is_managed_profile_binary(&paths, "hello"));
        assert!(!is_managed_profile_binary(&paths, "jq"));

        // Drift check is clean now (user collision reported separately, not missing/stale).
        let drift = check_profile_drift(&paths, &home, &shim_dir, &nixi_bin, true);
        assert!(drift.is_clean());
        assert_eq!(drift.user_collisions, vec!["jq".to_string()]);

        // Remove `hello` from profile -> drift detects stale shim -> sync cleans it up.
        fs::remove_file(store_bin.join("hello")).unwrap();
        let drift2 = check_profile_drift(&paths, &home, &shim_dir, &nixi_bin, true);
        assert_eq!(drift2.stale_shims, vec!["hello".to_string()]);

        let report2 = sync_profile_shims(&paths, &home, &shim_dir, &nixi_bin, true).unwrap();
        assert_eq!(report2.removed, vec!["hello".to_string()]);
        assert!(fs::symlink_metadata(shim_dir.join("hello")).is_err());
        assert_eq!(fs::read(&user_jq).unwrap(), b"user-jq");
    }
}
