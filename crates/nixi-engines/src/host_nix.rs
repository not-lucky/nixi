//! Host `/nix` and NixOS interoperability (`specs/04-engine-linux.md` §6).
//!
//! `nixi` never mounts `overlayfs` over an existing host `/nix/store`. When `NIXI_HOME` is not
//! explicitly set and a working host `/nix` installation is detected, `nixi` passes through
//! cleanly to the host store.

use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};

use nixi_core::diag::Diag;
use nixi_core::error::NixiError;
use nixi_core::paths::NixiPaths;
use nixi_platform::fs::stat_dev_ino;
use nixi_platform::process::{exec_replace, format_envp};

const NIXOS_MARKER: &str = "/etc/NIXOS";
const HOST_NIX_STORE: &str = "/nix/store";
const HOST_DAEMON_SOCKET: &str = "/nix/var/nix/daemon-socket/socket";
const HOST_NIX_DB: &str = "/nix/var/nix/db/db.sqlite";

/// Result of probing the host system for an existing `/nix` installation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostNixStatus {
    pub is_nixos: bool,
    pub host_store_present: bool,
    pub daemon_socket_accessible: bool,
    pub db_writable: bool,
}

impl HostNixStatus {
    /// Returns `true` when host `/nix` passthrough is viable (`specs/04` §6).
    #[must_use]
    pub const fn passthrough_available(&self) -> bool {
        self.is_nixos
            || (self.host_store_present && (self.daemon_socket_accessible || self.db_writable))
    }
}

/// Probes whether the host already has NixOS or a working `/nix` store.
#[must_use]
pub fn detect_host_nix() -> HostNixStatus {
    let is_nixos = Path::new(NIXOS_MARKER).exists();
    let host_store_present = Path::new(HOST_NIX_STORE).is_dir();
    let daemon_socket_accessible = Path::new(HOST_DAEMON_SOCKET).exists();
    let db_writable = OpenOptions::new().write(true).open(HOST_NIX_DB).is_ok();

    HostNixStatus {
        is_nixos,
        host_store_present,
        daemon_socket_accessible,
        db_writable,
    }
}

/// Searches `PATH` for an external host `cmd` binary, skipping any candidate that resolves
/// to `self_exe` (by canonical path or `(st_dev, st_ino)`) to prevent infinite self-`execve` loops.
#[must_use]
pub fn find_host_nix_binary(
    cmd: &str,
    path_env: Option<&OsString>,
    self_exe: Option<&Path>,
) -> Option<PathBuf> {
    let path_val = path_env?;
    let self_canon = self_exe.and_then(|p| fs::canonicalize(p).ok());
    let self_dev_ino = self_exe.and_then(stat_dev_ino);

    for dir in std::env::split_paths(path_val) {
        let candidate = dir.join(cmd);
        if !candidate.is_file() {
            continue;
        }
        if let Some(ref sc) = self_canon
            && let Ok(cand_canon) = fs::canonicalize(&candidate)
            && &cand_canon == sc
        {
            continue;
        }
        if let Some(sdi) = self_dev_ino
            && stat_dev_ino(&candidate) == Some(sdi)
        {
            continue;
        }
        return Some(candidate);
    }
    None
}

/// Executes a Nix command via clean host `/nix` passthrough (never mounting `overlayfs`).
pub fn exec_host_passthrough(
    status: &HostNixStatus,
    paths: &NixiPaths,
    cmd_name: &str,
    argv: &[OsString],
    base_env: &[(OsString, OsString)],
    diag: &mut Diag<'_>,
) -> NixiError {
    let self_exe = std::env::current_exe().ok();
    let path_env = base_env.iter().find(|(k, _)| k == "PATH").map(|(_, v)| v);

    let program = find_host_nix_binary(cmd_name, path_env, self_exe.as_deref())
        .unwrap_or_else(|| paths.runtime_bin(cmd_name));

    let mut env = base_env.to_vec();
    if status.daemon_socket_accessible && !env.iter().any(|(k, _)| k == "NIX_REMOTE") {
        env.push((OsString::from("NIX_REMOTE"), OsString::from("daemon")));
    }

    diag.info(&format!(
        "host /nix detected; passing through directly to '{}'",
        program.display()
    ));

    let envp = format_envp(&env);
    exec_replace(&program, argv, &envp)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    #[test]
    fn find_host_nix_binary_skips_self_symlink_to_prevent_loop() {
        let tmp = tempfile::tempdir().unwrap();
        let shim_dir = tmp.path().join("shim");
        let sys_dir = tmp.path().join("sys");
        fs::create_dir_all(&shim_dir).unwrap();
        fs::create_dir_all(&sys_dir).unwrap();

        let self_bin = shim_dir.join("nixi");
        fs::write(&self_bin, b"nixi").unwrap();
        let self_shim = shim_dir.join("nix");
        symlink(&self_bin, &self_shim).unwrap();

        let real_nix = sys_dir.join("nix");
        fs::write(&real_nix, b"real-nix").unwrap();

        let path_env = OsString::from(format!("{}:{}", shim_dir.display(), sys_dir.display()));
        let found = find_host_nix_binary("nix", Some(&path_env), Some(&self_bin)).unwrap();
        assert_eq!(found, real_nix);
    }
}
