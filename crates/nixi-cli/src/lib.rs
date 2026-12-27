#![deny(unsafe_code)]
//! CLI dispatch, `nixi init`, `nixi uninstall`, `nixi doctor`, `nixi update`, profile shim
//! synchronization, and embedded payload wiring.

pub mod dev_exec;
pub mod dispatch;
pub mod doctor;
pub mod gc;
pub mod init;
pub mod parallel;
pub mod payload;

use std::ffi::OsString;
use std::io::{self, Write};

use nixi_core::diag::{Diag, writeln_pipe_safe};
use nixi_core::env::{DebugLevel, EnvConfig};
use nixi_core::exit_code;
use nixi_core::internal::{INTERNAL_EXEC_DIRECT_ARG, INTERNAL_PROBE_NS_ARG};
use nixi_core::nixbase32::hex_encode;
use nixi_core::paths::NixiPaths;
use nixi_engines::agent::AgentServer;
use nixi_engines::bundle_launch::exec_standalone_bundle;
use nixi_engines::ladder::{
    exec_nix_command_with_env, exec_profile_binary, is_host_passthrough_active,
    try_nested_short_circuit_with_env,
};
use nixi_engines::linux_ns::run_internal_probe;
use nixi_platform::network::resolve_ca_bundle;
use nixi_platform::process::run_supervised_child;
use nixi_platform::signals;
use nixi_store::bootstrap::ensure_bootstrapped;
use nixi_store::bundler::{inject_default_bundler_arg, read_bundle_manifest};
use nixi_store::dev_env::{
    NESTED_SHELL_WARNING, inspect_nix_develop_args, is_in_nix_shell, scrub_outer_dev_env,
};
use nixi_store::profile::{
    is_managed_profile_binary, is_mutating_profile_command, sync_profile_shims,
};
use nixi_store::self_update::{SelfUpdateOptions, SelfUpdateOutcome, run_self_update};
use nixi_store::update::{UpdateOptions, UpdateOutcome, run_atomic_update};
use sha2::{Digest, Sha256};

use crate::dev_exec::{DevExecArgs, run_dev_exec};
use crate::dispatch::{Action, parse_argv, parse_cli_args, usage_text};
use crate::doctor::run_doctor_with_format;
use crate::gc::{GcArgs, run_gc};
use crate::init::{resolve_shim_dir, run_init, run_uninstall};

/// Runs `nixi` using the current process arguments and environment, returning a `u8` exit code.
pub fn run_from_process_env() -> u8 {
    signals::install_handlers();
    let argv: Vec<OsString> = std::env::args_os().collect();
    let mut stdout = io::stdout();
    let mut stderr = io::stderr();
    run(&argv, &mut stdout, &mut stderr)
}

/// Top-level testable CLI runner.
pub fn run(argv: &[OsString], stdout: &mut dyn Write, stderr: &mut dyn Write) -> u8 {
    // Standalone single-file bundle fast check (skip when running internal ns probe child).
    let is_internal_probe = argv.get(1).is_some_and(|a| a == INTERNAL_PROBE_NS_ARG);
    if !is_internal_probe
        && let Ok(exe) = std::env::current_exe()
        && let Ok(Some((_, manifest))) = read_bundle_manifest(&exe)
    {
        let mut diag = Diag::new(DebugLevel::Quiet, stderr);
        let user_args = argv.get(1..).unwrap_or(&[]);
        return match exec_standalone_bundle(&exe, &manifest, user_args, &mut diag) {
            Ok(code) => code,
            Err(err) => {
                let _ = writeln_pipe_safe(stderr, &err.format_for_stderr(DebugLevel::Quiet));
                err.exit_code()
            }
        };
    }

    let action = match parse_argv(argv) {
        Ok(a) => a,
        Err(err) => {
            let _ = writeln_pipe_safe(stderr, &err.format_for_stderr(DebugLevel::Quiet));
            return err.exit_code();
        }
    };

    if let Action::ProfileOrCli { basename, argv } = action {
        if let Ok(cfg) = EnvConfig::from_process_env() {
            let paths = NixiPaths::new(cfg.nixi_home.clone());
            if is_managed_profile_binary(&paths, &basename) {
                let mut diag = Diag::new(cfg.debug, stderr);
                if let Err(err) =
                    ensure_bootstrapped(&paths, payload::PAYLOAD_BYTES, payload::meta(), &mut diag)
                {
                    let _ = writeln_pipe_safe(stderr, &err.format_for_stderr(cfg.debug));
                    return err.exit_code();
                }
                return match exec_profile_binary(
                    &cfg,
                    &paths,
                    payload::BUILD_ID,
                    &basename,
                    &argv,
                    &mut diag,
                ) {
                    Ok(code) => code,
                    Err(err) => {
                        let _ = writeln_pipe_safe(stderr, &err.format_for_stderr(cfg.debug));
                        err.exit_code()
                    }
                };
            }
        }
        // Not a managed profile binary: fall through to standard `nixi` CLI parsing
        // (supports downloaded binaries like `./nixi-x86_64-linux init`).
        let cli_action = match parse_cli_args(&argv) {
            Ok(a) => a,
            Err(err) => {
                let _ = writeln_pipe_safe(stderr, &err.format_for_stderr(DebugLevel::Quiet));
                return err.exit_code();
            }
        };
        return dispatch_action(cli_action, stdout, stderr);
    }

    dispatch_action(action, stdout, stderr)
}

fn dispatch_action(action: Action, stdout: &mut dyn Write, stderr: &mut dyn Write) -> u8 {
    match action {
        Action::ProfileOrCli { .. } => exit_code::USAGE,
        Action::Help => {
            let _ = writeln_pipe_safe(stdout, usage_text());
            exit_code::OK
        }
        Action::Version => {
            let _ = writeln_pipe_safe(
                stdout,
                &format!(
                    "nixi {} (embedded nix {})",
                    env!("CARGO_PKG_VERSION"),
                    payload::EMBEDDED_NIX_VERSION
                ),
            );
            exit_code::OK
        }
        Action::InternalNsProbe { mnt_dir } => match run_internal_probe(&mnt_dir) {
            Ok(true) => {
                let _ = writeln_pipe_safe(stdout, "ok:nested");
                exit_code::OK
            }
            Ok(false) => {
                let _ = writeln_pipe_safe(stdout, "ok:nonested");
                exit_code::OK
            }
            Err(err) => {
                let _ = writeln_pipe_safe(stderr, err.message());
                err.exit_code()
            }
        },
        Action::InternalAbiCheck => run_internal_abi_check(stderr),
        Action::InternalAgent { bind_addr, token } => match AgentServer::start(&bind_addr, token) {
            Ok(server) => {
                let _ = writeln_pipe_safe(stdout, &server.addr().to_string());
                loop {
                    std::thread::sleep(std::time::Duration::from_secs(3600));
                }
            }
            Err(err) => {
                let _ = writeln_pipe_safe(stderr, &err.format_for_stderr(DebugLevel::Quiet));
                err.exit_code()
            }
        },
        Action::InternalBootstrap => {
            let cfg = match EnvConfig::from_process_env() {
                Ok(c) => c,
                Err(err) => {
                    let _ = writeln_pipe_safe(stderr, &err.format_for_stderr(DebugLevel::Quiet));
                    return err.exit_code();
                }
            };
            let paths = NixiPaths::new(cfg.nixi_home.clone());
            let mut diag = Diag::new(cfg.debug, stderr);
            match ensure_bootstrapped(&paths, payload::PAYLOAD_BYTES, payload::meta(), &mut diag) {
                Ok(_) => exit_code::OK,
                Err(err) => {
                    let _ = writeln_pipe_safe(stderr, &err.format_for_stderr(cfg.debug));
                    err.exit_code()
                }
            }
        }
        Action::InternalExecDirect {
            cmd_name,
            argv: nix_argv,
        } => run_nix_direct(&cmd_name, &nix_argv, stderr),
        Action::Init { force } => {
            let cfg = match EnvConfig::from_process_env() {
                Ok(c) => c,
                Err(err) => {
                    let _ = writeln_pipe_safe(stderr, &err.format_for_stderr(DebugLevel::Quiet));
                    return err.exit_code();
                }
            };
            let paths = NixiPaths::new(cfg.nixi_home.clone());
            let mut diag = Diag::new(cfg.debug, stderr);
            match run_init(&cfg, &paths, force, stdout, &mut diag) {
                Ok(()) => exit_code::OK,
                Err(err) => {
                    let _ = writeln_pipe_safe(stderr, &err.format_for_stderr(cfg.debug));
                    err.exit_code()
                }
            }
        }
        Action::Uninstall => {
            let cfg = match EnvConfig::from_process_env() {
                Ok(c) => c,
                Err(err) => {
                    let _ = writeln_pipe_safe(stderr, &err.format_for_stderr(DebugLevel::Quiet));
                    return err.exit_code();
                }
            };
            let paths = NixiPaths::new(cfg.nixi_home.clone());
            let mut diag = Diag::new(cfg.debug, stderr);
            match run_uninstall(&cfg, &paths, stdout, &mut diag) {
                Ok(()) => exit_code::OK,
                Err(err) => {
                    let _ = writeln_pipe_safe(stderr, &err.format_for_stderr(cfg.debug));
                    err.exit_code()
                }
            }
        }
        Action::Doctor { json } => {
            let cfg = match EnvConfig::from_process_env() {
                Ok(c) => c,
                Err(err) => {
                    let _ = writeln_pipe_safe(stderr, &err.format_for_stderr(DebugLevel::Quiet));
                    return err.exit_code();
                }
            };
            let paths = NixiPaths::new(cfg.nixi_home.clone());
            run_doctor_with_format(&cfg, &paths, json, stdout)
        }
        Action::Update => {
            let cfg = match EnvConfig::from_process_env() {
                Ok(c) => c,
                Err(err) => {
                    let _ = writeln_pipe_safe(stderr, &err.format_for_stderr(DebugLevel::Quiet));
                    return err.exit_code();
                }
            };
            let paths = NixiPaths::new(cfg.nixi_home.clone());
            let current_exe = match std::env::current_exe() {
                Ok(p) => p,
                Err(e) => {
                    let _ = writeln_pipe_safe(
                        stderr,
                        &format!("nixi: failed to locate current executable: {e}"),
                    );
                    return exit_code::GENERAL;
                }
            };
            let fallback_ca = paths.fallback_ca_bundle();
            let ca_bundle = resolve_ca_bundle(Some(&fallback_ca));
            let opts = UpdateOptions::production(current_exe, cfg.nixi_home.clone(), ca_bundle);
            match run_atomic_update(&opts) {
                Ok(UpdateOutcome::AlreadyUpToDate { version }) => {
                    let _ = writeln_pipe_safe(
                        stdout,
                        &format!("nixi v{version} is already up to date."),
                    );
                    exit_code::OK
                }
                Ok(UpdateOutcome::Updated {
                    from_version,
                    to_version,
                }) => {
                    let _ = writeln_pipe_safe(
                        stdout,
                        &format!("Updated nixi from v{from_version} to v{to_version}."),
                    );
                    exit_code::OK
                }
                Err(err) => {
                    let _ = writeln_pipe_safe(stderr, &err.format_for_stderr(cfg.debug));
                    err.exit_code()
                }
            }
        }
        Action::SelfUpdate { check } => {
            let cfg = match EnvConfig::from_process_env() {
                Ok(c) => c,
                Err(err) => {
                    let _ = writeln_pipe_safe(stderr, &err.format_for_stderr(DebugLevel::Quiet));
                    return err.exit_code();
                }
            };
            let paths = NixiPaths::new(cfg.nixi_home.clone());
            let current_exe = match std::env::current_exe() {
                Ok(p) => p,
                Err(e) => {
                    let _ = writeln_pipe_safe(
                        stderr,
                        &format!("nixi: failed to locate current executable: {e}"),
                    );
                    return exit_code::GENERAL;
                }
            };
            let fallback_ca = paths.fallback_ca_bundle();
            let ca_bundle = resolve_ca_bundle(Some(&fallback_ca));
            let opts = SelfUpdateOptions::production(current_exe, ca_bundle, check);
            match run_self_update(&opts) {
                Ok(SelfUpdateOutcome::AlreadyUpToDate {
                    current_version,
                    latest_version,
                }) => {
                    let _ = writeln_pipe_safe(
                        stdout,
                        &format!(
                            "nixi v{current_version} is already up to date (latest: v{latest_version})."
                        ),
                    );
                    exit_code::OK
                }
                Ok(SelfUpdateOutcome::UpdateAvailable {
                    current_version,
                    latest_version,
                    asset_name,
                }) => {
                    let _ = writeln_pipe_safe(
                        stdout,
                        &format!(
                            "Update available: nixi v{current_version} -> v{latest_version} ({asset_name})"
                        ),
                    );
                    exit_code::OK
                }
                Ok(SelfUpdateOutcome::Updated {
                    from_version,
                    to_version,
                    verified_checksum,
                }) => {
                    let suffix = if verified_checksum {
                        " (SHA-256 verified)"
                    } else {
                        ""
                    };
                    let _ = writeln_pipe_safe(
                        stdout,
                        &format!("Updated nixi from v{from_version} to v{to_version}{suffix}."),
                    );
                    exit_code::OK
                }
                Err(err) => {
                    let _ = writeln_pipe_safe(stderr, &err.format_for_stderr(cfg.debug));
                    err.exit_code()
                }
            }
        }
        Action::Gc {
            keep_flakes,
            dry_run,
            json,
            verbose,
        } => {
            let cfg = match EnvConfig::from_process_env() {
                Ok(c) => c,
                Err(err) => {
                    let _ = writeln_pipe_safe(stderr, &err.format_for_stderr(DebugLevel::Quiet));
                    return err.exit_code();
                }
            };
            let paths = NixiPaths::new(cfg.nixi_home.clone());
            let args = GcArgs {
                keep_flakes,
                dry_run,
                json,
                verbose,
            };
            match run_gc(&cfg, &paths, &args, stdout, stderr) {
                Ok(code) => code,
                Err(err) => {
                    let _ = writeln_pipe_safe(stderr, &err.format_for_stderr(cfg.debug));
                    err.exit_code()
                }
            }
        }
        Action::DevExec {
            flake_refs,
            warm,
            refresh,
            clean_dev_env,
            quiet,
            command,
        } => {
            let cfg = match EnvConfig::from_process_env() {
                Ok(c) => c,
                Err(err) => {
                    let _ = writeln_pipe_safe(stderr, &err.format_for_stderr(DebugLevel::Quiet));
                    return err.exit_code();
                }
            };
            let paths = NixiPaths::new(cfg.nixi_home.clone());
            let args = DevExecArgs {
                flake_refs,
                warm,
                refresh,
                clean_dev_env,
                quiet,
                command,
            };
            match run_dev_exec(&cfg, &paths, &args, stdout, stderr) {
                Ok(code) => code,
                Err(err) => {
                    let _ = writeln_pipe_safe(stderr, &err.format_for_stderr(cfg.debug));
                    err.exit_code()
                }
            }
        }
        Action::NixCommand {
            cmd_name,
            argv: nix_argv,
        } => {
            // Check mutating profile commands BEFORE try_nested_short_circuit so profile shim
            // synchronization still runs even when invoked inside a nix develop / nix-shell subshell.
            if is_mutating_profile_command(&cmd_name, &nix_argv) {
                return run_supervised_profile_mutation(&cmd_name, &nix_argv, stderr);
            }
            run_nix_direct(&cmd_name, &nix_argv, stderr)
        }
    }
}

fn run_nix_direct(cmd_name: &str, nix_argv: &[OsString], stderr: &mut dyn Write) -> u8 {
    let cfg = match EnvConfig::from_process_env() {
        Ok(c) => c,
        Err(err) => {
            let _ = writeln_pipe_safe(stderr, &err.format_for_stderr(DebugLevel::Quiet));
            return err.exit_code();
        }
    };
    let paths = NixiPaths::new(cfg.nixi_home.clone());

    let dev_guard = inspect_nix_develop_args(cmd_name, nix_argv);
    let mut base_env: Vec<(OsString, OsString)> = std::env::vars_os().collect();
    if dev_guard.is_nix_develop {
        if dev_guard.clean_dev_env {
            scrub_outer_dev_env(&mut base_env);
        } else if !dev_guard.quiet && is_in_nix_shell(&base_env) {
            let _ = writeln_pipe_safe(stderr, NESTED_SHELL_WARNING);
        }
    }
    let guarded_argv = if dev_guard.is_nix_develop {
        dev_guard.filtered_argv.as_slice()
    } else {
        nix_argv
    };

    // Fast nested-invocation short-circuit before bootstrap or env collection (<1ms).
    if let Some(err) = try_nested_short_circuit_with_env(&paths, cmd_name, guarded_argv, &base_env)
    {
        let _ = writeln_pipe_safe(stderr, &err.format_for_stderr(cfg.debug));
        return err.exit_code();
    }

    let mut diag = Diag::new(cfg.debug, stderr);
    if let Err(err) =
        ensure_bootstrapped(&paths, payload::PAYLOAD_BYTES, payload::meta(), &mut diag)
    {
        let _ = writeln_pipe_safe(stderr, &err.format_for_stderr(cfg.debug));
        return err.exit_code();
    }

    // Drop-in default `--bundler` injection for `nix bundle` (preserving explicit `--bundler`).
    let injected_bundle_argv =
        inject_default_bundler_arg(cmd_name, guarded_argv, &paths.bundler_dir());
    let effective_argv = injected_bundle_argv.as_deref().unwrap_or(guarded_argv);

    match exec_nix_command_with_env(
        &cfg,
        &paths,
        payload::BUILD_ID,
        cmd_name,
        effective_argv,
        &base_env,
        &mut diag,
    ) {
        Ok(code) => code,
        Err(err) => {
            let _ = writeln_pipe_safe(stderr, &err.format_for_stderr(cfg.debug));
            err.exit_code()
        }
    }
}

fn run_supervised_profile_mutation(
    cmd_name: &str,
    nix_argv: &[OsString],
    stderr: &mut dyn Write,
) -> u8 {
    let cfg = match EnvConfig::from_process_env() {
        Ok(c) => c,
        Err(err) => {
            let _ = writeln_pipe_safe(stderr, &err.format_for_stderr(DebugLevel::Quiet));
            return err.exit_code();
        }
    };
    let paths = NixiPaths::new(cfg.nixi_home.clone());

    let current_exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(_) => return run_nix_direct(cmd_name, nix_argv, stderr),
    };

    let mut child_argv = Vec::with_capacity(nix_argv.len() + 2);
    child_argv.push(OsString::from("nixi"));
    child_argv.push(OsString::from(INTERNAL_EXEC_DIRECT_ARG));
    child_argv.push(OsString::from(cmd_name));
    child_argv.extend(nix_argv.iter().skip(1).cloned());

    let env_pairs: Vec<(OsString, OsString)> = std::env::vars_os().collect();
    let child_code = match run_supervised_child(&current_exe, &child_argv, &env_pairs) {
        Ok(code) => code,
        Err(err) => {
            let _ = writeln_pipe_safe(stderr, &err.format_for_stderr(cfg.debug));
            return err.exit_code();
        }
    };

    // Synchronize ~/.nix-profile/bin shims on host PATH after profile mutation completes.
    if let Some(home_dir) = cfg.home_dir.as_deref()
        && let Ok(shim_dir) = resolve_shim_dir(&cfg, std::env::var_os("XDG_BIN_HOME").as_ref())
    {
        let nixi_bin = shim_dir.join("nixi");
        let target_bin = if nixi_bin.exists() {
            nixi_bin
        } else {
            current_exe
        };
        let translate_nix = !is_host_passthrough_active(&cfg);
        match sync_profile_shims(&paths, home_dir, &shim_dir, &target_bin, translate_nix) {
            Ok(report) => {
                for collision in &report.skipped_collisions {
                    let _ = writeln_pipe_safe(
                        stderr,
                        &format!(
                            "nixi: warning: '{}' already exists in '{}' and is not managed by nixi; skipping profile shim",
                            collision,
                            shim_dir.display()
                        ),
                    );
                }
            }
            Err(err) => {
                let mut diag = Diag::new(cfg.debug, stderr);
                diag.info(&format!("profile shim sync skipped: {err}"));
            }
        }
    }

    child_code
}

fn run_internal_abi_check(stderr: &mut dyn Write) -> u8 {
    let bytes = payload::PAYLOAD_BYTES;
    if !bytes.is_empty() {
        if bytes.len() < 2 || bytes[0] != 0x1f || bytes[1] != 0x8b {
            let _ = writeln_pipe_safe(stderr, "embedded payload missing gzip magic header");
            return exit_code::SECURITY;
        }
        let actual = hex_encode(&Sha256::digest(bytes));
        if !payload::PAYLOAD_SHA256.is_empty() && actual != payload::PAYLOAD_SHA256 {
            let _ = writeln_pipe_safe(stderr, "embedded payload SHA-256 mismatch");
            return exit_code::SECURITY;
        }
    }
    exit_code::OK
}
