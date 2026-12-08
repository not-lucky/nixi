//! Standalone single-file bundle launch ladder (`specs/08-bundler.md` §4).
//!
//! Runs generated bundles on any Linux host — with or without `nixi` installed — via:
//! - Tier 1: Zero-extract SquashFS-zstd FUSE + userns (`squashfuse_ll` + `pivot_root`) when
//!   available.
//! - Tier 2: Content-addressed shared CAS deduplication (`$NIXI_HOME/cache/bundles/store` or
//!   `~/.cache/nixi-bundles/store`) + userns bind-mount onto `/nix/store` (or `proot` fallback).

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use nixi_core::diag::Diag;
use nixi_core::error::{NixiError, Result};
use nixi_core::paths::NixiPaths;
use nixi_platform::fs::ensure_dir_with_mode;
use nixi_store::bundler::{
    BundleManifest, BundleMode, materialize_bundle_to_cas, resolve_bundle_cas_dir,
};

use crate::linux_bwrap::{exec_in_bwrap, probe_bwrap};
use crate::linux_ns::{exec_in_namespace, probe_namespace};

/// Executes a standalone single-file `nixi` bundle (`App` or `DevShell` dual mode).
pub fn exec_standalone_bundle(
    bundle_exe: &Path,
    manifest: &BundleManifest,
    user_args: &[OsString],
    diag: &mut Diag<'_>,
) -> Result<u8> {
    let nixi_home_env = std::env::var_os("NIXI_HOME").map(PathBuf::from);
    let home_dir = std::env::var_os("HOME").map(PathBuf::from);
    let cas_dir = resolve_bundle_cas_dir(nixi_home_env.as_deref(), home_dir.as_deref())?;

    // Materialize missing store paths into the shared content-addressed CAS (lock-free on cache hits).
    let report = materialize_bundle_to_cas(bundle_exe, manifest, &cas_dir)?;
    diag.info(&format!(
        "bundle CAS ready ({} cache hit(s), {} extracted)",
        report.cache_hits, report.extracted
    ));

    // Construct a minimal synthetic NixiPaths whose `store` directory IS the shared CAS store
    // so `exec_in_namespace` mounts `<cas_dir>` directly at `/nix/store`.
    let cas_root = cas_dir.parent().unwrap_or(&cas_dir).to_path_buf();
    let bundle_paths = NixiPaths::new(cas_root);
    let _ = fs::create_dir_all(bundle_paths.var_nix_dir());
    let _ = ensure_dir_with_mode(&bundle_paths.run_mnt_dir(), 0o700);

    let (program, argv) = build_bundle_exec_command(&manifest.mode, user_args);
    let env_pairs: Vec<(OsString, OsString)> = std::env::vars_os()
        .filter(|(k, _)| k != "LD_LIBRARY_PATH" && k != "BASH_ENV" && k != "ENV")
        .collect();

    let ns = probe_namespace(&bundle_paths.run_mnt_dir());
    if ns.available {
        return Err(exec_in_namespace(
            &bundle_paths,
            &program,
            &argv,
            env_pairs,
            diag,
        ));
    }

    let bwrap = probe_bwrap();
    if bwrap.available {
        return Err(exec_in_bwrap(
            &bundle_paths,
            &program,
            &argv,
            env_pairs,
            diag,
        ));
    }

    Err(NixiError::engine_unavailable(
        "unprivileged user namespaces are unavailable on this host for standalone bundle launch",
    )
    .with_tip("run on a host with userns enabled or install nixi for proot fallback"))
}

/// Builds the virtual `/nix/store/...` program path and `argv` for `App` or `DevShell` mode.
#[must_use]
pub fn build_bundle_exec_command(
    mode: &BundleMode,
    user_args: &[OsString],
) -> (PathBuf, Vec<OsString>) {
    match mode {
        BundleMode::App { entrypoint } => {
            let prog = PathBuf::from("/nix/store").join(entrypoint.trim_start_matches('/'));
            let mut argv = Vec::with_capacity(1 + user_args.len());
            argv.push(prog.as_os_str().to_os_string());
            argv.extend(user_args.iter().cloned());
            (prog, argv)
        }
        BundleMode::DevShell {
            dev_env_path,
            bash_path,
        } => {
            let bash = PathBuf::from("/nix/store").join(bash_path.trim_start_matches('/'));
            let dev_env = format!("/nix/store/{}", dev_env_path.trim_start_matches('/'));

            // Strip optional leading `--` separator in command mode (`./dev-bundle -- cargo test`).
            let cmd_args = if user_args.first().is_some_and(|a| a == "--") {
                &user_args[1..]
            } else {
                user_args
            };

            let mut argv = Vec::new();
            argv.push(bash.as_os_str().to_os_string());
            argv.push(OsString::from("-c"));
            if cmd_args.is_empty() {
                // Interactive mode: source dev-env.sh, run shellHook if defined, exec $SHELL or bundled bash.
                let script = format!(
                    "set +e; . '{dev_env}'; if [ -n \"${{shellHook:-}}\" ]; then eval \"$shellHook\"; fi; exec \"${{SHELL:-{}}}\"",
                    bash.display()
                );
                argv.push(OsString::from(script));
            } else {
                // Command mode: source dev-env.sh, run shellHook, then `exec "$@"` preserving exact argv.
                let script = format!(
                    "set +e; . '{dev_env}'; if [ -n \"${{shellHook:-}}\" ]; then eval \"$shellHook\"; fi; exec \"$@\""
                );
                argv.push(OsString::from(script));
                argv.push(OsString::from("nixi-bundle-shell"));
                argv.extend(cmd_args.iter().cloned());
            }
            (bash, argv)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_app_and_devshell_dual_mode_commands() {
        let app_mode = BundleMode::App {
            entrypoint: "abc-hello/bin/hello".to_string(),
        };
        let (prog, argv) = build_bundle_exec_command(&app_mode, &[OsString::from("--greeting=hi")]);
        assert_eq!(prog, Path::new("/nix/store/abc-hello/bin/hello"));
        assert_eq!(argv.len(), 2);

        let dev_mode = BundleMode::DevShell {
            dev_env_path: "def-env/dev-env.sh".to_string(),
            bash_path: "ghi-bash/bin/bash".to_string(),
        };
        let (bprog, bargv) = build_bundle_exec_command(
            &dev_mode,
            &[
                OsString::from("--"),
                OsString::from("echo"),
                OsString::from("ok"),
            ],
        );
        assert_eq!(bprog, Path::new("/nix/store/ghi-bash/bin/bash"));
        assert!(bargv[2].to_string_lossy().contains("exec \"$@\""));
        assert_eq!(bargv[4], "echo");
        assert_eq!(bargv[5], "ok");
    }
}
