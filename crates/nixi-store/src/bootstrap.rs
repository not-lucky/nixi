//! Lock-free warm-path & atomic cold-path bootstrap (`specs/02-architecture.md` §7).

use std::fs;
use std::io::Read;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use nixi_core::diag::Diag;
use nixi_core::error::{NixiError, Result};
use nixi_core::nix_cmds::{NIX_INTERNAL_BIN_HELPERS, NIX_SHIM_COMMANDS};
use nixi_core::paths::NixiPaths;
use nixi_platform::fs::{
    atomic_symlink, atomic_write_file, ensure_dir_with_mode, fsync_dir, hostname, is_noexec,
    is_pid_alive,
};
use nixi_platform::locks::{DEFAULT_LOCK_TIMEOUT, FileLock};

use crate::archive::{ExtractLimits, StagingGuard, extract_tar_gz_hardened};
use crate::config::{DEFAULT_FLAKE_REGISTRY_JSON, render_nix_conf};

static STAGING_SEQ: AtomicU64 = AtomicU64::new(0);

/// Metadata describing an embedded runtime payload.
#[derive(Debug, Clone, Copy)]
pub struct PayloadMeta<'a> {
    /// Hex SHA-256 digest of the compressed runtime payload.
    pub payload_sha256: &'a str,
    /// Build identifier used for the lock-free `.ready-<build-id>` warm sentinel.
    pub build_id: &'a str,
}

/// Fast lock-free check for whether `$NIXI_HOME` is already bootstrapped for `build_id`.
#[must_use]
pub fn is_bootstrapped(paths: &NixiPaths, build_id: &str) -> bool {
    paths.ready_sentinel(build_id).is_file()
}

/// Ensures `$NIXI_HOME` is bootstrapped using an in-memory `.tar.gz` payload slice.
///
/// Warm invocations perform only a single `stat(2)` on `.ready-<build-id>` with zero locking.
/// Cold invocations acquire `locks/bootstrap.lock`, sweep dead staging dirs, extract atomically,
/// and publish `runtime/current` + `etc/nix.conf` + `.ready-<build-id>`.
pub fn ensure_bootstrapped(
    paths: &NixiPaths,
    payload_bytes: &[u8],
    meta: PayloadMeta<'_>,
    diag: &mut Diag<'_>,
) -> Result<bool> {
    if is_bootstrapped(paths, meta.build_id) {
        return Ok(false);
    }
    ensure_bootstrapped_from_reader(paths, payload_bytes, meta, diag)
}

/// Streaming variant of [`ensure_bootstrapped`] accepting any [`Read`] source.
///
/// Used both by production bootstrap and by deterministic `SIGKILL` recovery tests
/// (which supply a pipe-backed reader without adding test hooks to the production binary).
pub fn ensure_bootstrapped_from_reader<R: Read>(
    paths: &NixiPaths,
    payload_reader: R,
    meta: PayloadMeta<'_>,
    diag: &mut Diag<'_>,
) -> Result<bool> {
    if is_bootstrapped(paths, meta.build_id) {
        return Ok(false);
    }

    // 1. Validate $NIXI_HOME is not mounted noexec (specs/01 §7).
    if is_noexec(paths.root()).unwrap_or(false) {
        return Err(NixiError::general(format!(
            "NIXI_HOME '{}' is on a filesystem mounted 'noexec'",
            paths.root().display()
        ))
        .with_tip("set NIXI_HOME to a directory on an executable filesystem"));
    }

    // 2. Ensure base directory layout exists (run/ strictly 0700).
    for dir in [
        paths.store_dir(),
        paths.var_dir(),
        paths.var_dir().join("nix"),
        paths.nix_compat_dir(),
        paths.etc_dir(),
        paths.runtime_dir(),
        paths.locks_dir(),
        paths.state_dir(),
    ] {
        fs::create_dir_all(&dir).map_err(|e| {
            NixiError::general(format!("failed to create directory '{}'", dir.display()))
                .with_detail(e.to_string())
        })?;
    }
    ensure_dir_with_mode(&paths.run_dir(), 0o700).map_err(|e| {
        NixiError::general(format!(
            "failed to create runtime socket dir '{}'",
            paths.run_dir().display()
        ))
        .with_detail(e.to_string())
    })?;
    ensure_dir_with_mode(&paths.run_mnt_dir(), 0o700).map_err(|e| {
        NixiError::general(format!(
            "failed to create mount dir '{}'",
            paths.run_mnt_dir().display()
        ))
        .with_detail(e.to_string())
    })?;

    // Compatibility symlinks for Nix local-root queries (specs/02 §3).
    atomic_symlink(Path::new("../store"), &paths.nix_store_link()).map_err(|e| {
        NixiError::general("failed to create nix/store compatibility symlink")
            .with_detail(e.to_string())
    })?;
    atomic_symlink(Path::new("../var"), &paths.nix_var_link()).map_err(|e| {
        NixiError::general("failed to create nix/var compatibility symlink")
            .with_detail(e.to_string())
    })?;

    // 3. Acquire exclusive bootstrap lock (emitting 1-second contention notice once).
    let _lock = FileLock::acquire(&paths.bootstrap_lock(), DEFAULT_LOCK_TIMEOUT, || {
        diag.notice("nixi: Waiting for another nixi process to finish initializing...");
    })?;

    // 4. Re-check warm sentinel in case a concurrent process finished while we waited.
    if is_bootstrapped(paths, meta.build_id) {
        return Ok(false);
    }

    diag.info("starting cold bootstrap into NIXI_HOME");

    // 5. Sweep stale staging directories left by crashed/SIGKILL'd processes.
    let swept = sweep_stale_staging_dirs(&paths.runtime_dir());
    if swept > 0 {
        diag.info(&format!(
            "swept {swept} stale bootstrap staging director(y/ies)"
        ));
    }

    // 6. Create isolated 0700 staging dir on the same filesystem as runtime/<sha256>.
    let my_host = hostname();
    let my_pid = std::process::id();
    let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
    let staging_dir = paths
        .runtime_dir()
        .join(format!(".staging-{my_host}-{my_pid}-{seq}"));
    ensure_dir_with_mode(&staging_dir, 0o700).map_err(|e| {
        NixiError::general(format!(
            "failed to create staging directory '{}'",
            staging_dir.display()
        ))
        .with_detail(e.to_string())
    })?;

    let mut guard = StagingGuard::new(staging_dir.clone());

    // 7. Extract payload with full archive security hardening.
    extract_tar_gz_hardened(payload_reader, &staging_dir, ExtractLimits::default())?;

    // 8. Ensure multicall symlinks for all 7 legacy nix-* commands & internal helpers exist in staging.
    ensure_multicall_symlinks(&staging_dir)?;

    // 8b. Materialize embedded default `nix bundle` flake (`specs/08` §1).
    let bundler_dir = staging_dir.join("bundler");
    fs::create_dir_all(&bundler_dir).map_err(|e| {
        NixiError::general(format!(
            "failed to create bundler dir '{}'",
            bundler_dir.display()
        ))
        .with_detail(e.to_string())
    })?;
    atomic_write_file(
        &bundler_dir.join("flake.nix"),
        crate::bundler::BUNDLER_FLAKE_NIX.as_bytes(),
        0o644,
        false,
    )
    .map_err(|e| {
        NixiError::general("failed to write embedded bundler flake.nix").with_detail(e.to_string())
    })?;

    let _ = fsync_dir(&staging_dir);

    // 9. Atomically rename staging -> runtime/<payload-sha256> (handling prior post-rename crash).
    let final_runtime_dir = paths.runtime_payload_dir(meta.payload_sha256);
    if final_runtime_dir.exists() {
        // Prior run crashed after renaming into place but before writing .ready-<build-id>;
        // keep the existing complete runtime tree and let StagingGuard clean up our redundant copy.
        diag.trace("target runtime directory already exists; reusing existing extracted tree");
    } else {
        fs::rename(&staging_dir, &final_runtime_dir).map_err(|e| {
            NixiError::general(format!(
                "failed to atomically install runtime '{}'",
                final_runtime_dir.display()
            ))
            .with_detail(e.to_string())
        })?;
        guard.disarm();
        let _ = fsync_dir(&paths.runtime_dir());
    }

    // 10. Atomically swap runtime/current -> <payload-sha256>.
    atomic_symlink(Path::new(meta.payload_sha256), &paths.runtime_current()).map_err(|e| {
        NixiError::general("failed to update runtime/current symlink").with_detail(e.to_string())
    })?;

    // 11. Atomically write etc/nix.conf and etc/flake-registry.json (preserving bundled registry if extracted).
    let nix_conf_content = render_nix_conf(paths);
    atomic_write_file(&paths.nix_conf(), nix_conf_content.as_bytes(), 0o644, false).map_err(
        |e| NixiError::general("failed to write etc/nix.conf").with_detail(e.to_string()),
    )?;

    let bundled_registry = final_runtime_dir.join("etc").join("flake-registry.json");
    let registry_bytes = fs::read(&bundled_registry)
        .unwrap_or_else(|_| DEFAULT_FLAKE_REGISTRY_JSON.as_bytes().to_vec());
    atomic_write_file(&paths.flake_registry(), &registry_bytes, 0o644, false).map_err(|e| {
        NixiError::general("failed to write etc/flake-registry.json").with_detail(e.to_string())
    })?;

    // 12. Atomically publish lock-free warm-path sentinel.
    atomic_write_file(
        &paths.ready_sentinel(meta.build_id),
        format!("{}\n", meta.payload_sha256).as_bytes(),
        0o644,
        false,
    )
    .map_err(|e| {
        NixiError::general("failed to write bootstrap ready sentinel").with_detail(e.to_string())
    })?;

    diag.info("cold bootstrap completed");
    Ok(true)
}

/// Creates multicall symlinks inside `<staging>/bin/` and `<staging>/libexec/nix/` when `bin/nix` exists.
fn ensure_multicall_symlinks(staging_dir: &Path) -> Result<()> {
    let bin_dir = staging_dir.join("bin");
    let nix_bin = bin_dir.join("nix");
    if !nix_bin.exists() {
        return Ok(());
    }

    for cmd in NIX_SHIM_COMMANDS
        .iter()
        .copied()
        .filter(|c| *c != "nix")
        .chain(NIX_INTERNAL_BIN_HELPERS.iter().copied())
    {
        let link = bin_dir.join(cmd);
        if link.symlink_metadata().is_err() {
            symlink("nix", &link).map_err(|e| {
                NixiError::general(format!("failed to create multicall symlink '{cmd}'"))
                    .with_detail(e.to_string())
            })?;
        }
    }

    let libexec_nix = staging_dir.join("libexec").join("nix");
    fs::create_dir_all(&libexec_nix).map_err(|e| {
        NixiError::general("failed to create libexec/nix directory").with_detail(e.to_string())
    })?;
    let build_remote = libexec_nix.join("build-remote");
    if build_remote.symlink_metadata().is_err() {
        symlink("../../bin/nix", &build_remote).map_err(|e| {
            NixiError::general("failed to create build-remote symlink").with_detail(e.to_string())
        })?;
    }

    Ok(())
}

/// Removes `.staging-<host>-<pid>-*` (and legacy `.staging-<pid>-*`) directories whose owner PID is dead.
pub fn sweep_stale_staging_dirs(runtime_dir: &Path) -> usize {
    let my_host = hostname();
    let Ok(entries) = fs::read_dir(runtime_dir) else {
        return 0;
    };
    let mut swept = 0;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Some(rest) = name_str.strip_prefix(".staging-") else {
            continue;
        };
        if is_staging_entry_stale(rest, &my_host) {
            let path = entry.path();
            let _ = fs::remove_dir_all(&path);
            swept += 1;
        }
    }
    swept
}

fn is_staging_entry_stale(rest: &str, my_host: &str) -> bool {
    // Format 1: `<hostname>-<pid>-<seq>`
    if let Some(after_host) = rest.strip_prefix(my_host).and_then(|s| s.strip_prefix('-'))
        && let Some(pid_part) = after_host.split('-').next()
        && let Ok(pid) = pid_part.parse::<i32>()
    {
        return !is_pid_alive(pid);
    }
    // Format 2: `<pid>-<seq>` (local fallback)
    if let Some(pid_part) = rest.split('-').next()
        && let Ok(pid) = pid_part.parse::<i32>()
    {
        return !is_pid_alive(pid);
    }
    false
}

#[cfg(test)]
mod tests {
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use nixi_core::env::DebugLevel;
    use tar::{Builder, Header};

    use super::*;

    fn minimal_payload() -> Vec<u8> {
        let enc = GzEncoder::new(Vec::new(), Compression::fast());
        let mut b = Builder::new(enc);

        let mut h = Header::new_gnu();
        h.set_size(12);
        h.set_mode(0o755);
        b.append_data(&mut h, "bin/nix", &b"#!/bin/true\n"[..])
            .unwrap();

        let mut ca = Header::new_gnu();
        ca.set_size(4);
        ca.set_mode(0o644);
        b.append_data(&mut ca, "ca-bundle.crt", &b"pem\n"[..])
            .unwrap();

        b.into_inner().unwrap().finish().unwrap()
    }

    #[test]
    fn cold_bootstrap_creates_layout_symlinks_and_warm_sentinel() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = NixiPaths::new(tmp.path().join("nixi"));
        let payload = minimal_payload();
        let meta = PayloadMeta {
            payload_sha256: "0123456789abcdef",
            build_id: "test-build-1",
        };
        let mut stderr = Vec::new();
        let mut diag = Diag::new(DebugLevel::Info, &mut stderr);

        // Cold run extracts.
        assert!(ensure_bootstrapped(&paths, &payload, meta, &mut diag).unwrap());
        assert!(is_bootstrapped(&paths, meta.build_id));
        assert!(paths.runtime_bin("nix").is_file());
        assert!(
            paths
                .runtime_bin("nix-shell")
                .symlink_metadata()
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(
            paths
                .runtime_libexec_nix_dir()
                .join("build-remote")
                .symlink_metadata()
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(paths.nix_conf().is_file());
        assert!(paths.flake_registry().is_file());

        // Warm run is a lock-free no-op.
        assert!(!ensure_bootstrapped(&paths, &payload, meta, &mut diag).unwrap());
    }

    #[test]
    fn sweeps_dead_staging_dir_and_keeps_live_staging_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let rt = tmp.path().join("runtime");
        fs::create_dir_all(&rt).unwrap();
        let host = hostname();
        let dead = rt.join(format!(".staging-{host}-999999-0"));
        let live = rt.join(format!(".staging-{host}-{}-0", std::process::id()));
        fs::create_dir_all(&dead).unwrap();
        fs::create_dir_all(&live).unwrap();

        let swept = sweep_stale_staging_dirs(&rt);
        assert_eq!(swept, 1);
        assert!(!dead.exists());
        assert!(live.exists());
    }
}
