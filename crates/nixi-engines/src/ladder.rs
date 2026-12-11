//! Linux rootless engine ladder (`namespace` -> `bwrap` -> `rewrite` -> `proot`),
//! nested short-circuit, profile binary execution, and deduplicated fallback notices.

use std::ffi::OsString;
use std::fs;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};

use nixi_core::diag::Diag;
use nixi_core::env::{DebugLevel, EngineKind, EnvConfig};
use nixi_core::error::{NixiError, Result};
use nixi_core::paths::NixiPaths;
use nixi_platform::fs::{session_id, stat_dev_ino};
use nixi_platform::locks::{DEFAULT_LOCK_TIMEOUT, FileLock};
use nixi_platform::network::{
    discover_host_ca_bundle, has_non_loopback_network_interface, resolve_ca_bundle,
};
use nixi_platform::process::{exec_replace, format_envp};
use nixi_store::config::{SandboxMode, apply_loopback_net_workaround, build_nix_env};

use crate::host_nix::{detect_host_nix, exec_host_passthrough};
use crate::linux_bwrap::{exec_in_bwrap, probe_bwrap};
use crate::linux_ns::{exec_in_namespace, probe_namespace};
use crate::linux_proot::{exec_in_proot, probe_proot};
use crate::linux_rewrite::{
    RewriteExecOutcome, exec_nix_rewrite, exec_profile_binary_rewrite, probe_rewrite,
    probe_rewrite_locked,
};
use crate::probe_cache::{CachedEngine, HostFingerprint, read_valid_cache, write_cache};

/// Fast nested-invocation short-circuit (`specs/02` §6 Phase 2 & §8).
///
/// Checks `NIXI_MOUNT_ID` lazily before any engine probing or `engine.bin` reads.
/// Matches against **both** `stat("/nix/store")` and `stat("$NIXI_HOME/store")` so an inner
/// invocation overriding `NIXI_HOME` never silently executes against the outer store.
///
/// Returns `Some(NixiError)` only if short-circuit matched and `execve` failed; returns `None`
/// when not inside a matching namespace/proot environment.
pub fn try_nested_short_circuit(
    paths: &NixiPaths,
    cmd_name: &str,
    argv: &[OsString],
) -> Option<NixiError> {
    let base_env: Vec<(OsString, OsString)> = std::env::vars_os().collect();
    try_nested_short_circuit_with_env(paths, cmd_name, argv, &base_env)
}

/// Variant of [`try_nested_short_circuit`] that uses caller-supplied `base_env` (e.g. after
/// `--clean-dev-env` scrubbing).
pub fn try_nested_short_circuit_with_env(
    paths: &NixiPaths,
    cmd_name: &str,
    argv: &[OsString],
    base_env: &[(OsString, OsString)],
) -> Option<NixiError> {
    if !is_matching_nested_mount(paths) {
        return None;
    }

    let program = paths.runtime_bin(cmd_name);
    if !program.is_file() {
        return None;
    }

    let env_pairs: Vec<(OsString, OsString)> = base_env
        .iter()
        .filter(|(k, _)| k != "BASH_ENV" && k != "ENV")
        .cloned()
        .collect();
    let envp = format_envp(&env_pairs);
    Some(exec_replace(&program, argv, &envp))
}

/// Returns `true` iff `NIXI_MOUNT_ID` matches both active `/nix/store` and `$NIXI_HOME/store`.
#[must_use]
pub fn is_matching_nested_mount(paths: &NixiPaths) -> bool {
    let Some(mount_id) = std::env::var("NIXI_MOUNT_ID").ok() else {
        return false;
    };
    let Some((want_dev, want_ino)) = parse_dev_ino(&mount_id) else {
        return false;
    };

    let Some(active_nix) = stat_dev_ino(Path::new("/nix/store")) else {
        return false;
    };
    let Some(target_store) = stat_dev_ino(&paths.store_dir()) else {
        return false;
    };
    active_nix == (want_dev, want_ino) && target_store == (want_dev, want_ino)
}

fn parse_dev_ino(s: &str) -> Option<(u64, u64)> {
    let (d, i) = s.split_once(':')?;
    Some((d.parse().ok()?, i.parse().ok()?))
}

/// Returns `true` if host `/nix` passthrough is active for `cfg`.
#[must_use]
pub fn is_host_passthrough_active(cfg: &EnvConfig) -> bool {
    !cfg.nixi_home_explicit
        && cfg.engine_override.is_none()
        && detect_host_nix().passthrough_available()
}

/// Resolves the active Linux engine (honoring `NIXI_ENGINE` hard-fail and `state/engine.bin` cache)
/// and executes `cmd_name` (either via in-place `execve` or supervised `rewrite` execution).
pub fn exec_nix_command(
    cfg: &EnvConfig,
    paths: &NixiPaths,
    build_id: &str,
    cmd_name: &str,
    argv: &[OsString],
    diag: &mut Diag<'_>,
) -> Result<u8> {
    let base_env: Vec<(OsString, OsString)> = std::env::vars_os().collect();
    exec_nix_command_with_env(cfg, paths, build_id, cmd_name, argv, &base_env, diag)
}

/// Variant of [`exec_nix_command`] that uses caller-supplied `base_env` (e.g. after
/// `--clean-dev-env` scrubbing).
pub fn exec_nix_command_with_env(
    cfg: &EnvConfig,
    paths: &NixiPaths,
    build_id: &str,
    cmd_name: &str,
    argv: &[OsString],
    base_env: &[(OsString, OsString)],
    diag: &mut Diag<'_>,
) -> Result<u8> {
    // 1. Nested-invocation short-circuit (<1ms).
    if let Some(err) = try_nested_short_circuit_with_env(paths, cmd_name, argv, base_env) {
        return Err(err);
    }

    // 2. Host `/nix` & NixOS clean passthrough when `NIXI_HOME` was NOT explicitly set and no engine forced.
    let host_nix = detect_host_nix();
    if !cfg.nixi_home_explicit && cfg.engine_override.is_none() && host_nix.passthrough_available()
    {
        return Err(exec_host_passthrough(
            &host_nix, paths, cmd_name, argv, base_env, diag,
        ));
    }

    if cfg.nixi_home_explicit && host_nix.is_nixos {
        emit_once_per_session(
            paths,
            cfg.debug,
            diag,
            "nixi: NIXI_HOME is set explicitly; using isolated store (host NixOS dynamically linked binaries outside NIXI_HOME/store are not reachable inside this session).",
        );
    }

    // 3. Determine active engine (forced override vs warm probe cache vs cold ladder probe).
    let selected = resolve_engine(cfg, paths, build_id, diag)?;

    // 4. Resolve per-invocation CA bundle (`NIX_SSL_CERT_FILE` / `SSL_CERT_FILE` always override cache).
    let fallback_ca = paths.fallback_ca_bundle();
    let ca_bundle = resolve_ca_bundle(
        selected
            .discovered_ca_bundle
            .as_deref()
            .or(Some(fallback_ca.as_path())),
    );

    let sandbox_mode = match selected.engine {
        EngineKind::Namespace if selected.nested_userns => SandboxMode::Relaxed,
        _ => SandboxMode::False,
    };

    let mut env_pairs = build_nix_env(
        paths,
        cfg.home_dir.as_deref(),
        ca_bundle.as_deref(),
        sandbox_mode,
        None,
        base_env,
    );
    if !has_non_loopback_network_interface() {
        apply_loopback_net_workaround(&mut env_pairs);
    }

    let program = paths.runtime_bin(cmd_name);
    match selected.engine {
        EngineKind::Namespace => Err(exec_in_namespace(paths, &program, argv, env_pairs, diag)),
        EngineKind::Bwrap => Err(exec_in_bwrap(paths, &program, argv, env_pairs, diag)),
        EngineKind::Rewrite => {
            let allow_fallback = cfg.engine_override.is_none();
            match exec_nix_rewrite(
                paths,
                cfg.home_dir.as_deref(),
                ca_bundle.as_deref(),
                cmd_name,
                argv,
                env_pairs.clone(),
                allow_fallback,
                diag,
            )? {
                RewriteExecOutcome::Exited(code) => Ok(code),
                RewriteExecOutcome::NeedsLocalBuildFallback => {
                    if !allow_fallback {
                        return Err(NixiError::engine_unavailable(
                            "NIXI_ENGINE=rewrite cannot run uncached local builds (max-jobs = 0)",
                        )
                        .with_tip(
                            "unset NIXI_ENGINE to allow automatic fallback to proot for local builds",
                        ));
                    }
                    let proot = probe_proot(paths);
                    if !proot.available {
                        return Err(NixiError::engine_unavailable(format!(
                            "uncached local build requires proot fallback, which is unavailable: {}",
                            proot.reason.unwrap_or_else(|| "probe failed".to_string())
                        )));
                    }
                    emit_fallback_once(
                        paths,
                        cfg.debug,
                        diag,
                        "uncached local build in rewrite mode",
                        "proot",
                        "cached packages continue using native rewrite mode",
                    );
                    Err(exec_in_proot(
                        paths,
                        &program,
                        argv,
                        env_pairs,
                        proot.no_seccomp,
                        diag,
                    ))
                }
                RewriteExecOutcome::SlotUnavailable(reason) => {
                    if !allow_fallback {
                        return Err(NixiError::engine_unavailable(format!(
                            "NIXI_ENGINE=rewrite slot unavailable: {reason}"
                        )));
                    }
                    let proot = probe_proot(paths);
                    if !proot.available {
                        return Err(NixiError::engine_unavailable(format!(
                            "rewrite slot unavailable ({reason}) and proot fallback failed: {}",
                            proot.reason.unwrap_or_else(|| "probe failed".to_string())
                        )));
                    }
                    emit_fallback_once(
                        paths,
                        cfg.debug,
                        diag,
                        &reason,
                        "proot",
                        "run 'nixi doctor' to inspect /tmp rewrite slot status",
                    );
                    Err(exec_in_proot(
                        paths,
                        &program,
                        argv,
                        env_pairs,
                        proot.no_seccomp,
                        diag,
                    ))
                }
            }
        }
        EngineKind::Proot => Err(exec_in_proot(
            paths,
            &program,
            argv,
            env_pairs,
            selected.proot_no_seccomp,
            diag,
        )),
        EngineKind::Vm | EngineKind::Wsl => Err(NixiError::engine_unavailable(format!(
            "engine '{}' is only supported on macOS/Windows hosts, not native Linux",
            selected.engine.as_str()
        ))
        .with_tip("unset NIXI_ENGINE or choose namespace, bwrap, rewrite, or proot")),
    }
}

/// Executes a managed `~/.nix-profile/bin/<bin_name>` binary directly under the active engine
/// without injecting internal `libexec/nix` helpers into `PATH` (`specs/09` §3).
pub fn exec_profile_binary(
    cfg: &EnvConfig,
    paths: &NixiPaths,
    build_id: &str,
    bin_name: &str,
    argv: &[OsString],
    diag: &mut Diag<'_>,
) -> Result<u8> {
    let home_dir = cfg
        .home_dir
        .as_deref()
        .ok_or_else(|| NixiError::general("HOME is not set; cannot locate ~/.nix-profile/bin"))?;
    let base_env: Vec<(OsString, OsString)> = std::env::vars_os().collect();

    // 1. Nested-invocation short-circuit (<1ms).
    if is_matching_nested_mount(paths) {
        let target = locate_profile_bin_virtual(home_dir, bin_name);
        let envp = format_envp(&base_env);
        return Err(exec_replace(&target, argv, &envp));
    }

    // 2. Host `/nix` passthrough.
    if is_host_passthrough_active(cfg) {
        let target = locate_profile_bin_virtual(home_dir, bin_name);
        let envp = format_envp(&base_env);
        return Err(exec_replace(&target, argv, &envp));
    }

    // Strip host LD_LIBRARY_PATH (ABI clashes) and BASH_ENV/ENV (which hijack PWD inside
    // Nixpkgs bash wrappers like gcc-wrapper), without polluting PATH with libexec/nix helpers.
    let clean_env: Vec<(OsString, OsString)> = base_env
        .into_iter()
        .filter(|(k, _)| k != "LD_LIBRARY_PATH" && k != "BASH_ENV" && k != "ENV")
        .collect();

    // 3. Resolve active engine.
    let selected = resolve_engine(cfg, paths, build_id, diag)?;
    if selected.engine == EngineKind::Rewrite {
        return Err(exec_profile_binary_rewrite(
            paths, home_dir, bin_name, argv, &clean_env,
        ));
    }
    let target = locate_profile_bin_virtual(home_dir, bin_name);

    match selected.engine {
        EngineKind::Namespace => Err(exec_in_namespace(paths, &target, argv, clean_env, diag)),
        EngineKind::Bwrap => Err(exec_in_bwrap(paths, &target, argv, clean_env, diag)),
        EngineKind::Proot => Err(exec_in_proot(
            paths,
            &target,
            argv,
            clean_env,
            selected.proot_no_seccomp,
            diag,
        )),
        EngineKind::Rewrite => unreachable!(),
        EngineKind::Vm | EngineKind::Wsl => Err(NixiError::engine_unavailable(format!(
            "engine '{}' is not applicable on native Linux hosts",
            selected.engine.as_str()
        ))),
    }
}

/// Executes an arbitrary host binary (e.g. `bash` for `nixi dev-exec`) with `/nix/store`
/// mounted via the active Linux engine, skipping Nix evaluation overhead.
pub fn exec_command_in_store(
    cfg: &EnvConfig,
    paths: &NixiPaths,
    build_id: &str,
    program: &Path,
    argv: &[OsString],
    base_env: &[(OsString, OsString)],
    diag: &mut Diag<'_>,
) -> Result<u8> {
    if is_matching_nested_mount(paths) || is_host_passthrough_active(cfg) {
        let envp = format_envp(base_env);
        return Err(exec_replace(program, argv, &envp));
    }

    let clean_env: Vec<(OsString, OsString)> = base_env
        .iter()
        .filter(|(k, _)| k != "LD_LIBRARY_PATH" && k != "BASH_ENV" && k != "ENV")
        .cloned()
        .collect();

    let selected = resolve_engine(cfg, paths, build_id, diag)?;
    match selected.engine {
        EngineKind::Namespace => Err(exec_in_namespace(paths, program, argv, clean_env, diag)),
        EngineKind::Bwrap => Err(exec_in_bwrap(paths, program, argv, clean_env, diag)),
        EngineKind::Proot => Err(exec_in_proot(
            paths,
            program,
            argv,
            clean_env,
            selected.proot_no_seccomp,
            diag,
        )),
        EngineKind::Rewrite => {
            let proot = probe_proot(paths);
            if proot.available {
                Err(exec_in_proot(
                    paths,
                    program,
                    argv,
                    clean_env,
                    proot.no_seccomp,
                    diag,
                ))
            } else {
                let envp = format_envp(&clean_env);
                Err(exec_replace(program, argv, &envp))
            }
        }
        EngineKind::Vm | EngineKind::Wsl => Err(NixiError::engine_unavailable(format!(
            "engine '{}' is not applicable on native Linux hosts",
            selected.engine.as_str()
        ))),
    }
}

fn locate_profile_bin_virtual(home_dir: &Path, bin_name: &str) -> PathBuf {
    let primary = home_dir.join(".nix-profile").join("bin").join(bin_name);
    if fs::symlink_metadata(home_dir.join(".nix-profile")).is_ok() {
        return primary;
    }
    home_dir.join(".local/state/nix/profile/bin").join(bin_name)
}

/// Resolves which engine to use, enforcing `NIXI_ENGINE` hard-fail semantics (`specs/02` §4).
fn resolve_engine(
    cfg: &EnvConfig,
    paths: &NixiPaths,
    build_id: &str,
    diag: &mut Diag<'_>,
) -> Result<CachedEngine> {
    let fp = HostFingerprint::current(build_id);

    // Explicit NIXI_ENGINE override: hard-fail (exit 3) if unavailable, never fall back.
    if let Some(forced) = cfg.engine_override {
        return probe_forced_engine(forced, paths, fp, diag);
    }

    // Warm probe cache hit (lock-free read).
    if let Some(cached) = read_valid_cache(&paths.engine_cache_file(), &fp) {
        diag.info(&format!(
            "selected cached engine: {}",
            cached.engine.as_str()
        ));
        return Ok(cached);
    }

    // Cold probe under `locks/engine.lock`.
    let lock = FileLock::acquire(&paths.engine_lock(), DEFAULT_LOCK_TIMEOUT, || {})?;

    // Re-check cache after acquiring lock.
    if let Some(cached) = read_valid_cache(&paths.engine_cache_file(), &fp) {
        return Ok(cached);
    }

    let discovered_ca = discover_host_ca_bundle(Some(&paths.fallback_ca_bundle()));

    // Tier 1: Native Linux user+mount namespaces.
    let ns = probe_namespace(&paths.run_mnt_dir());
    if ns.available {
        let entry = CachedEngine {
            engine: EngineKind::Namespace,
            proot_no_seccomp: false,
            nested_userns: ns.nested_userns,
            discovered_ca_bundle: discovered_ca,
            fingerprint: fp,
        };
        let _ = write_cache(&paths.engine_cache_file(), &entry);
        diag.info("selected engine: namespace (Tier 1)");
        return Ok(entry);
    }

    let ns_reason = ns
        .reason
        .unwrap_or_else(|| "unprivileged user namespaces are restricted on this host".to_string());

    // Tier 2: Host `/usr/bin/bwrap`.
    let bwrap = probe_bwrap();
    if bwrap.available {
        let entry = CachedEngine {
            engine: EngineKind::Bwrap,
            proot_no_seccomp: false,
            nested_userns: false,
            discovered_ca_bundle: discovered_ca,
            fingerprint: fp,
        };
        let _ = write_cache(&paths.engine_cache_file(), &entry);
        emit_fallback_once(
            paths,
            cfg.debug,
            diag,
            &ns_reason,
            "host bwrap",
            "run 'nixi doctor' to inspect namespace restrictions",
        );
        return Ok(entry);
    }

    // Tier 3: `/tmp/nXXXX` rewrite engine (zero proot syscall overhead for cached packages).
    let rewrite = probe_rewrite_locked(paths, &lock);
    if rewrite.available {
        let entry = CachedEngine {
            engine: EngineKind::Rewrite,
            proot_no_seccomp: false,
            nested_userns: false,
            discovered_ca_bundle: discovered_ca,
            fingerprint: fp,
        };
        let _ = write_cache(&paths.engine_cache_file(), &entry);
        emit_fallback_once(
            paths,
            cfg.debug,
            diag,
            &ns_reason,
            "rewrite",
            "cached packages run natively; uncached local builds automatically fall back to proot",
        );
        return Ok(entry);
    }

    // Tier 4: Bundled static `proot`.
    let proot = probe_proot(paths);
    if proot.available {
        let entry = CachedEngine {
            engine: EngineKind::Proot,
            proot_no_seccomp: proot.no_seccomp,
            nested_userns: false,
            discovered_ca_bundle: discovered_ca,
            fingerprint: fp,
        };
        let _ = write_cache(&paths.engine_cache_file(), &entry);
        emit_fallback_once(
            paths,
            cfg.debug,
            diag,
            &ns_reason,
            "proot",
            "install the system bwrap AppArmor profile or run 'nixi doctor' for details",
        );
        return Ok(entry);
    }

    Err(NixiError::engine_unavailable(
        "no viable Linux execution engine is available on this host (namespace, bwrap, rewrite, and proot all failed)",
    )
    .with_tip("run 'nixi doctor' to inspect host userns, AppArmor, /tmp, and ptrace restrictions"))
}

fn probe_forced_engine(
    forced: EngineKind,
    paths: &NixiPaths,
    fp: HostFingerprint,
    diag: &mut Diag<'_>,
) -> Result<CachedEngine> {
    let discovered_ca = discover_host_ca_bundle(Some(&paths.fallback_ca_bundle()));
    match forced {
        EngineKind::Namespace => {
            let res = probe_namespace(&paths.run_mnt_dir());
            if res.available {
                diag.info("forced engine: namespace");
                Ok(CachedEngine {
                    engine: EngineKind::Namespace,
                    proot_no_seccomp: false,
                    nested_userns: res.nested_userns,
                    discovered_ca_bundle: discovered_ca,
                    fingerprint: fp,
                })
            } else {
                Err(NixiError::engine_unavailable(format!(
                    "requested NIXI_ENGINE=namespace is unavailable: {}",
                    res.reason.unwrap_or_else(|| "probe failed".to_string())
                ))
                .with_tip("unset NIXI_ENGINE for automatic fallback or run 'nixi doctor'"))
            }
        }
        EngineKind::Bwrap => {
            let res = probe_bwrap();
            if res.available {
                diag.info("forced engine: bwrap");
                Ok(CachedEngine {
                    engine: EngineKind::Bwrap,
                    proot_no_seccomp: false,
                    nested_userns: false,
                    discovered_ca_bundle: discovered_ca,
                    fingerprint: fp,
                })
            } else {
                Err(NixiError::engine_unavailable(format!(
                    "requested NIXI_ENGINE=bwrap is unavailable: {}",
                    res.reason.unwrap_or_else(|| "probe failed".to_string())
                ))
                .with_tip("install host /usr/bin/bwrap or unset NIXI_ENGINE for auto-probe"))
            }
        }
        EngineKind::Rewrite => {
            let res = probe_rewrite(paths);
            if res.available {
                diag.info("forced engine: rewrite");
                Ok(CachedEngine {
                    engine: EngineKind::Rewrite,
                    proot_no_seccomp: false,
                    nested_userns: false,
                    discovered_ca_bundle: discovered_ca,
                    fingerprint: fp,
                })
            } else {
                Err(NixiError::engine_unavailable(format!(
                    "requested NIXI_ENGINE=rewrite is unavailable: {}",
                    res.reason.unwrap_or_else(|| "probe failed".to_string())
                ))
                .with_tip("check /tmp sticky-bit and rewrite-slot status with 'nixi doctor'"))
            }
        }
        EngineKind::Proot => {
            let res = probe_proot(paths);
            if res.available {
                diag.info("forced engine: proot");
                Ok(CachedEngine {
                    engine: EngineKind::Proot,
                    proot_no_seccomp: res.no_seccomp,
                    nested_userns: false,
                    discovered_ca_bundle: discovered_ca,
                    fingerprint: fp,
                })
            } else {
                Err(NixiError::engine_unavailable(format!(
                    "requested NIXI_ENGINE=proot is unavailable: {}",
                    res.reason.unwrap_or_else(|| "probe failed".to_string())
                ))
                .with_tip("check ptrace/seccomp restrictions with 'nixi doctor'"))
            }
        }
        EngineKind::Vm | EngineKind::Wsl => Err(NixiError::engine_unavailable(format!(
            "requested NIXI_ENGINE={} is not available on Linux hosts",
            forced.as_str()
        ))
        .with_tip("unset NIXI_ENGINE for automatic Linux engine selection (namespace, bwrap, rewrite, proot)")),
    }
}

fn emit_fallback_once(
    paths: &NixiPaths,
    debug: DebugLevel,
    diag: &mut Diag<'_>,
    blocked: &str,
    chosen: &str,
    tip: &str,
) {
    if debug == DebugLevel::Quiet && !std::io::stderr().is_terminal() {
        return;
    }
    let marker = paths.fallback_notice_marker(session_id());
    if debug == DebugLevel::Quiet && marker.exists() {
        return;
    }
    let _ = fs::create_dir_all(paths.run_dir());
    let _ = fs::write(&marker, b"1");
    diag.fallback_notice(blocked, chosen, tip);
}

fn emit_once_per_session(paths: &NixiPaths, debug: DebugLevel, diag: &mut Diag<'_>, msg: &str) {
    if debug == DebugLevel::Quiet && !std::io::stderr().is_terminal() {
        return;
    }
    let marker = paths.run_dir().join(format!("nixos-iso-{}", session_id()));
    if debug == DebugLevel::Quiet && marker.exists() {
        return;
    }
    let _ = fs::create_dir_all(paths.run_dir());
    let _ = fs::write(&marker, b"1");
    diag.notice(msg);
}
