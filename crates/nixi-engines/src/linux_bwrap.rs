//! Tier 2 Linux engine: host `/usr/bin/bwrap` (`specs/04-engine-linux.md` §3).
//!
//! `nixi` deliberately never bundles its own `bwrap`; Tier 2 probes only the host-installed
//! `/usr/bin/bwrap` (which carries Ubuntu 24.04 AppArmor or HPC setuid-root privileges).

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use nixi_core::diag::Diag;
use nixi_core::error::NixiError;
use nixi_core::paths::NixiPaths;
use nixi_platform::fs::stat_dev_ino;
use nixi_platform::process::{exec_replace, format_envp, run_command_with_timeout};

use crate::linux_ns::PROBE_TIMEOUT;

/// Canonical path to host-installed Bubblewrap (`specs/04` §3).
pub const HOST_BWRAP_PATH: &str = "/usr/bin/bwrap";

/// Outcome of probing host `/usr/bin/bwrap`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BwrapProbeResult {
    pub available: bool,
    pub reason: Option<String>,
}

/// Probes host `/usr/bin/bwrap` with a strict 3-second timeout.
#[must_use]
pub fn probe_bwrap() -> BwrapProbeResult {
    let bwrap = Path::new(HOST_BWRAP_PATH);
    if !bwrap.is_file() {
        return BwrapProbeResult {
            available: false,
            reason: Some("host /usr/bin/bwrap is not installed".to_string()),
        };
    }

    let true_bin = if Path::new("/bin/true").exists() {
        "/bin/true"
    } else {
        "/usr/bin/true"
    };

    let mut cmd = Command::new(bwrap);
    cmd.args(["--ro-bind", "/", "/", "--", true_bin]);

    match run_command_with_timeout(&mut cmd, PROBE_TIMEOUT) {
        Ok(out) if out.success() => BwrapProbeResult {
            available: true,
            reason: None,
        },
        Ok(out) if out.timed_out => BwrapProbeResult {
            available: false,
            reason: Some("host /usr/bin/bwrap probe timed out after 3s".to_string()),
        },
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            BwrapProbeResult {
                available: false,
                reason: Some(if stderr.is_empty() {
                    "host /usr/bin/bwrap failed to create user namespace".to_string()
                } else {
                    stderr
                }),
            }
        }
        Err(err) => BwrapProbeResult {
            available: false,
            reason: Some(err.message().to_string()),
        },
    }
}

/// Builds the direct `argv` array for `/usr/bin/bwrap` mirroring `/` + `/nix/{store,var}`.
///
/// Uses `--dev-bind /dev /dev` (preserving device nodes) and `--dev-bind /proc /proc`
/// (avoiding `EPERM` inside Docker/Podman containers with masked `/proc` entries).
#[must_use]
pub fn build_bwrap_argv(
    paths: &NixiPaths,
    program: &Path,
    user_args: &[OsString],
) -> Vec<OsString> {
    let mut args: Vec<OsString> = Vec::with_capacity(64 + user_args.len());
    args.push(OsString::from(HOST_BWRAP_PATH));

    if let Ok(entries) = fs::read_dir("/") {
        for entry in entries.flatten() {
            let name = entry.file_name();
            if name == "nix" {
                continue;
            }
            let src = PathBuf::from("/").join(&name);
            let Ok(meta) = fs::symlink_metadata(&src) else {
                continue;
            };
            let ft = meta.file_type();
            if ft.is_symlink() {
                if let Ok(target) = fs::read_link(&src) {
                    args.push(OsString::from("--symlink"));
                    args.push(target.into_os_string());
                    args.push(src.into_os_string());
                }
            } else if name == "dev" || name == "proc" {
                args.push(OsString::from("--dev-bind"));
                args.push(src.as_os_str().to_os_string());
                args.push(src.into_os_string());
            } else if ft.is_dir() || ft.is_file() {
                // Use --bind-try so inaccessible host dirs like /root don't abort startup.
                args.push(OsString::from("--bind-try"));
                args.push(src.as_os_str().to_os_string());
                args.push(src.into_os_string());
            }
        }
    }

    // Bind isolated $NIXI_HOME/{store,var} to /nix/{store,var}.
    args.push(OsString::from("--dir"));
    args.push(OsString::from("/nix"));
    args.push(OsString::from("--bind"));
    args.push(paths.store_dir().into_os_string());
    args.push(OsString::from("/nix/store"));
    args.push(OsString::from("--bind"));
    args.push(paths.var_dir().into_os_string());
    args.push(OsString::from("/nix/var"));

    // Mask host nscd sockets if present.
    for sock in ["/var/run/nscd/socket", "/run/nscd/socket"] {
        if Path::new(sock).exists() {
            args.push(OsString::from("--ro-bind-try"));
            args.push(OsString::from("/dev/null"));
            args.push(OsString::from(sock));
        }
    }

    // Option terminator `--` before target command (specs/01 §4).
    args.push(OsString::from("--"));
    args.push(program.as_os_str().to_os_string());
    args.extend(user_args.iter().cloned());
    args
}

/// Executes `program` inside host `/usr/bin/bwrap` via direct `execve`.
pub fn exec_in_bwrap(
    paths: &NixiPaths,
    program: &Path,
    argv: &[OsString],
    mut env_pairs: Vec<(OsString, OsString)>,
    diag: &mut Diag<'_>,
) -> NixiError {
    if let Some((dev, ino)) = stat_dev_ino(&paths.store_dir()) {
        env_pairs.retain(|(k, _)| k != "NIXI_MOUNT_ID");
        env_pairs.push((
            OsString::from("NIXI_MOUNT_ID"),
            OsString::from(format!("{dev}:{ino}")),
        ));
    }

    let user_args = argv.get(1..).unwrap_or(&[]);
    let bwrap_argv = build_bwrap_argv(paths, program, user_args);
    diag.info("launching Nix via Tier 2 host /usr/bin/bwrap");

    let envp = format_envp(&env_pairs);
    exec_replace(Path::new(HOST_BWRAP_PATH), &bwrap_argv, &envp)
}
