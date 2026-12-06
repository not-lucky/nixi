//! Tier 4 Linux engine: bundled static `proot` (`ptrace` path virtualization) (`specs/04` §5).

use std::ffi::OsString;
use std::path::Path;
use std::process::Command;

use nixi_core::diag::Diag;
use nixi_core::error::NixiError;
use nixi_core::paths::NixiPaths;
use nixi_platform::fs::stat_dev_ino;
use nixi_platform::process::{exec_replace, format_envp, run_command_with_timeout};

use crate::linux_ns::PROBE_TIMEOUT;

/// Outcome of probing bundled static `proot` (including `PROOT_NO_SECCOMP` auto-probe).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProotProbeResult {
    pub available: bool,
    pub no_seccomp: bool,
    pub reason: Option<String>,
}

/// Probes bundled `$NIXI_HOME/runtime/current/bin/proot` with a 3-second timeout,
/// retrying automatically with `PROOT_NO_SECCOMP=1` if seccomp fails (`specs/04` §5).
#[must_use]
pub fn probe_proot(paths: &NixiPaths) -> ProotProbeResult {
    let proot_bin = paths.runtime_bin("proot");
    if !proot_bin.is_file() {
        return ProotProbeResult {
            available: false,
            no_seccomp: false,
            reason: Some("bundled proot binary is not extracted yet".to_string()),
        };
    }

    let true_bin = if Path::new("/bin/true").exists() {
        "/bin/true"
    } else {
        "/usr/bin/true"
    };

    let _ = nixi_platform::fs::ensure_dir_with_mode(&paths.run_dir(), 0o700);
    let bind_store = format!("{}:/nix/store", paths.store_dir().display());
    for no_seccomp in [false, true] {
        let mut cmd = Command::new(&proot_bin);
        cmd.env("PROOT_TMP_DIR", paths.run_dir())
            .arg("-b")
            .arg(&bind_store)
            .arg(true_bin);
        if no_seccomp {
            cmd.env("PROOT_NO_SECCOMP", "1");
        }
        match run_command_with_timeout(&mut cmd, PROBE_TIMEOUT) {
            Ok(out) if out.success() => {
                return ProotProbeResult {
                    available: true,
                    no_seccomp,
                    reason: None,
                };
            }
            Ok(out) if out.timed_out => {
                if no_seccomp {
                    return ProotProbeResult {
                        available: false,
                        no_seccomp: true,
                        reason: Some("bundled proot probe timed out after 3s".to_string()),
                    };
                }
            }
            Ok(out) => {
                if no_seccomp {
                    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    return ProotProbeResult {
                        available: false,
                        no_seccomp: true,
                        reason: Some(if stderr.is_empty() {
                            "proot ptrace virtualization is blocked by seccomp or yama.ptrace_scope"
                                .to_string()
                        } else {
                            stderr
                        }),
                    };
                }
            }
            Err(err) => {
                if no_seccomp {
                    return ProotProbeResult {
                        available: false,
                        no_seccomp: true,
                        reason: Some(err.message().to_string()),
                    };
                }
            }
        }
    }

    ProotProbeResult {
        available: false,
        no_seccomp: true,
        reason: Some("proot probe failed".to_string()),
    }
}

/// Executes `program` under bundled static `proot` via direct `execve`.
pub fn exec_in_proot(
    paths: &NixiPaths,
    program: &Path,
    argv: &[OsString],
    mut env_pairs: Vec<(OsString, OsString)>,
    no_seccomp: bool,
    diag: &mut Diag<'_>,
) -> NixiError {
    let proot_bin = paths.runtime_bin("proot");

    let _ = nixi_platform::fs::ensure_dir_with_mode(&paths.run_dir(), 0o700);
    env_pairs.retain(|(k, _)| k != "PROOT_TMP_DIR");
    env_pairs.push((
        OsString::from("PROOT_TMP_DIR"),
        paths.run_dir().into_os_string(),
    ));
    if no_seccomp {
        env_pairs.retain(|(k, _)| k != "PROOT_NO_SECCOMP");
        env_pairs.push((OsString::from("PROOT_NO_SECCOMP"), OsString::from("1")));
    }
    if let Some((dev, ino)) = stat_dev_ino(&paths.store_dir()) {
        env_pairs.retain(|(k, _)| k != "NIXI_MOUNT_ID");
        env_pairs.push((
            OsString::from("NIXI_MOUNT_ID"),
            OsString::from(format!("{dev}:{ino}")),
        ));
    }

    let mut proot_argv: Vec<OsString> = Vec::with_capacity(8 + argv.len());
    proot_argv.push(proot_bin.as_os_str().to_os_string());
    proot_argv.push(OsString::from("-b"));
    proot_argv.push(OsString::from(format!(
        "{}:/nix/store",
        paths.store_dir().display()
    )));
    proot_argv.push(OsString::from("-b"));
    proot_argv.push(OsString::from(format!(
        "{}:/nix/var",
        paths.var_dir().display()
    )));
    proot_argv.push(program.as_os_str().to_os_string());
    if let Some(rest) = argv.get(1..) {
        proot_argv.extend(rest.iter().cloned());
    }

    diag.info(&format!(
        "launching Nix via Tier 4 bundled proot (PROOT_NO_SECCOMP={})",
        if no_seccomp { 1 } else { 0 }
    ));

    let envp = format_envp(&env_pairs);
    exec_replace(&proot_bin, &proot_argv, &envp)
}
