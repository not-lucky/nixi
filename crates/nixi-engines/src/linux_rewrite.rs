//! Tier 3 Linux engine: `/tmp/nXXXX` symlink + authenticated local NAR rewriting proxy
//! (`specs/01` §5, `03` §4, `04` §4).
//!
//! Runs cached packages with native Linux performance (zero `proot` syscall overhead) and
//! transparently signals fallback to `proot` when a squatted slot or uncached local build
//! (`max-jobs = 0`) is encountered.

use std::ffi::OsString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use nixi_core::blake3::hash as blake3_hash;
use nixi_core::diag::Diag;
use nixi_core::error::{NixiError, Result};
use nixi_core::nixbase32::percent_encode_query_value as percent_encode_query;
use nixi_core::paths::NixiPaths;
use nixi_platform::fs::{
    atomic_symlink, atomic_write_file, canonicalize_with_ancestor, geteuid, verify_sticky_tmp_dir,
};
use nixi_platform::locks::{DEFAULT_LOCK_TIMEOUT, FileLock};
use nixi_platform::process::{
    exec_replace, format_envp, run_command_with_timeout, run_supervised_child_with_stderr_scan,
};
use nixi_store::config::{
    apply_rewrite_env_overrides, load_upstream_cache_config, scrub_rewrite_env_for_user_exec,
};
use nixi_store::profile::resolve_host_profile_path;
use nixi_store::rewrite_proxy::{DEFAULT_MAX_NAR_BYTES, RewriteProxy, RewriteProxyConfig};

const BASE62: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const MAX_SLOT_ATTEMPTS: u32 = 64;

/// Status of the fixed-width 10-byte `/tmp/nXXXX` rewrite symlink slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RewriteSlotStatus {
    Ready { slot: PathBuf, prefix: [u8; 10] },
    Squatted { slot: PathBuf, reason: String },
    Unavailable { reason: String },
}

/// Outcome of probing Tier 3 `rewrite` availability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RewriteProbeResult {
    pub available: bool,
    pub slot: Option<PathBuf>,
    pub reason: Option<String>,
}

/// Outcome of executing a `nix*` command under the `rewrite` engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RewriteExecOutcome {
    Exited(u8),
    NeedsLocalBuildFallback,
    SlotUnavailable(String),
}

/// Computes the deterministic 10-byte `/tmp/nXXXX` prefix from `uid`, `canonical_nixi_home`,
/// and probe `attempt` (`0..64`) using pure-Rust BLAKE3 + base-62 encoding (`specs/01` §5).
#[must_use]
pub fn derive_rewrite_slot_prefix(uid: u32, canonical_nixi_home: &Path, attempt: u32) -> [u8; 10] {
    let home_bytes = canonical_nixi_home.as_os_str().as_bytes();
    let mut input = Vec::with_capacity(4 + home_bytes.len() + 5);
    input.extend_from_slice(&uid.to_le_bytes());
    input.extend_from_slice(home_bytes);
    if attempt > 0 {
        input.push(b':');
        input.extend_from_slice(&attempt.to_le_bytes());
    }
    let digest = blake3_hash(&input);
    let mut prefix = *b"/tmp/n0000";
    for i in 0..4 {
        prefix[6 + i] = BASE62[(digest[i] as usize) % 62];
    }
    prefix
}

/// Validates and ensures the persisted `/tmp/nXXXX` rewrite slot using an already-held
/// `locks/engine.lock` witness (prevents `flock`/NFS self-deadlock inside `resolve_engine()`).
pub fn ensure_rewrite_slot_locked(
    paths: &NixiPaths,
    _engine_lock: &FileLock,
) -> Result<RewriteSlotStatus> {
    ensure_rewrite_slot_inner(paths)
}

/// Fast-path slot check: verifies an existing persisted `/tmp/nXXXX` slot lock-free (`<0.2ms`),
/// acquiring `locks/engine.lock` only on cold derivation or slot recreation.
pub fn ensure_rewrite_slot(paths: &NixiPaths) -> Result<RewriteSlotStatus> {
    if verify_sticky_tmp_dir(Path::new("/tmp")).is_err() {
        return Ok(RewriteSlotStatus::Unavailable {
            reason: "/tmp failed root/owner + sticky-bit safety verification".to_string(),
        });
    }

    if let Some((slot, prefix)) = read_persisted_slot(paths)
        && let Ok(store_canon) = fs::canonicalize(paths.store_dir())
        && is_valid_owned_slot(&slot, &store_canon)
    {
        return Ok(RewriteSlotStatus::Ready { slot, prefix });
    }

    fs::create_dir_all(paths.locks_dir()).map_err(|e| {
        NixiError::general(format!(
            "failed to create locks dir '{}': {e}",
            paths.locks_dir().display()
        ))
    })?;
    let lock = FileLock::acquire(&paths.engine_lock(), DEFAULT_LOCK_TIMEOUT, || {})?;
    ensure_rewrite_slot_locked(paths, &lock)
}

/// Probes Tier 3 `rewrite` availability using an already-held `locks/engine.lock`.
#[must_use]
pub fn probe_rewrite_locked(paths: &NixiPaths, engine_lock: &FileLock) -> RewriteProbeResult {
    match ensure_rewrite_slot_locked(paths, engine_lock) {
        Ok(RewriteSlotStatus::Ready { slot, .. }) => RewriteProbeResult {
            available: true,
            slot: Some(slot),
            reason: None,
        },
        Ok(RewriteSlotStatus::Squatted { slot, reason }) => RewriteProbeResult {
            available: false,
            slot: Some(slot),
            reason: Some(reason),
        },
        Ok(RewriteSlotStatus::Unavailable { reason }) => RewriteProbeResult {
            available: false,
            slot: None,
            reason: Some(reason),
        },
        Err(e) => RewriteProbeResult {
            available: false,
            slot: None,
            reason: Some(e.to_string()),
        },
    }
}

/// Standalone Tier 3 `rewrite` probe (for `nixi doctor` or forced `NIXI_ENGINE=rewrite`).
#[must_use]
pub fn probe_rewrite(paths: &NixiPaths) -> RewriteProbeResult {
    match ensure_rewrite_slot(paths) {
        Ok(RewriteSlotStatus::Ready { slot, .. }) => RewriteProbeResult {
            available: true,
            slot: Some(slot),
            reason: None,
        },
        Ok(RewriteSlotStatus::Squatted { slot, reason }) => RewriteProbeResult {
            available: false,
            slot: Some(slot),
            reason: Some(reason),
        },
        Ok(RewriteSlotStatus::Unavailable { reason }) => RewriteProbeResult {
            available: false,
            slot: None,
            reason: Some(reason),
        },
        Err(e) => RewriteProbeResult {
            available: false,
            slot: None,
            reason: Some(e.to_string()),
        },
    }
}

fn ensure_rewrite_slot_inner(paths: &NixiPaths) -> Result<RewriteSlotStatus> {
    if let Err(e) = verify_sticky_tmp_dir(Path::new("/tmp")) {
        return Ok(RewriteSlotStatus::Unavailable {
            reason: e.to_string(),
        });
    }

    fs::create_dir_all(paths.store_dir()).map_err(|e| {
        NixiError::general(format!(
            "failed to create store dir '{}': {e}",
            paths.store_dir().display()
        ))
    })?;
    fs::create_dir_all(paths.state_dir()).map_err(|e| {
        NixiError::general(format!(
            "failed to create state dir '{}': {e}",
            paths.state_dir().display()
        ))
    })?;

    let store_canon = canonicalize_with_ancestor(&paths.store_dir())?;
    let home_canon = canonicalize_with_ancestor(paths.root())?;

    // If a slot was previously persisted in `state/rewrite-slot`, NEVER drift to a different slot!
    if let Some((slot, prefix)) = read_persisted_slot(paths) {
        if is_valid_owned_slot(&slot, &store_canon) {
            return Ok(RewriteSlotStatus::Ready { slot, prefix });
        }
        match fs::symlink_metadata(&slot) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if let Err(err) = symlink(&store_canon, &slot) {
                    return Ok(RewriteSlotStatus::Squatted {
                        slot,
                        reason: format!("failed to recreate persisted rewrite slot: {err}"),
                    });
                }
                return Ok(RewriteSlotStatus::Ready { slot, prefix });
            }
            Ok(meta) => {
                let uid = geteuid();
                return Ok(RewriteSlotStatus::Squatted {
                    slot: slot.clone(),
                    reason: format!(
                        "persisted rewrite slot '{}' is squatted or modified (owner uid={}, expected uid={uid})",
                        slot.display(),
                        meta.uid()
                    ),
                });
            }
            Err(e) => {
                return Ok(RewriteSlotStatus::Unavailable {
                    reason: format!("failed to stat persisted rewrite slot: {e}"),
                });
            }
        }
    }

    // Cold derivation: deterministic probing up to MAX_SLOT_ATTEMPTS.
    let uid = geteuid();
    for attempt in 0..MAX_SLOT_ATTEMPTS {
        let prefix = derive_rewrite_slot_prefix(uid, &home_canon, attempt);
        let Ok(slot_str) = std::str::from_utf8(&prefix) else {
            continue;
        };
        let slot = PathBuf::from(slot_str);

        if is_valid_owned_slot(&slot, &store_canon) {
            atomic_write_file(
                &paths.rewrite_slot_file(),
                format!("{slot_str}\n").as_bytes(),
                0o644,
                false,
            )
            .map_err(|e| NixiError::general(format!("failed to persist rewrite-slot: {e}")))?;
            return Ok(RewriteSlotStatus::Ready { slot, prefix });
        }

        match symlink(&store_canon, &slot) {
            Ok(()) => {
                atomic_write_file(
                    &paths.rewrite_slot_file(),
                    format!("{slot_str}\n").as_bytes(),
                    0o644,
                    false,
                )
                .map_err(|e| NixiError::general(format!("failed to persist rewrite-slot: {e}")))?;
                return Ok(RewriteSlotStatus::Ready { slot, prefix });
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Ok(RewriteSlotStatus::Unavailable {
                    reason: format!("failed to create rewrite slot '{}': {e}", slot.display()),
                });
            }
        }
    }

    Ok(RewriteSlotStatus::Squatted {
        slot: PathBuf::from("/tmp/nXXXX"),
        reason: "all 64 deterministic /tmp/nXXXX rewrite slots are occupied".to_string(),
    })
}

fn read_persisted_slot(paths: &NixiPaths) -> Option<(PathBuf, [u8; 10])> {
    let text = fs::read_to_string(paths.rewrite_slot_file()).ok()?;
    let trimmed = text.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() != 10 || !bytes.starts_with(b"/tmp/n") {
        return None;
    }
    let mut prefix = [0u8; 10];
    prefix.copy_from_slice(bytes);
    Some((PathBuf::from(trimmed), prefix))
}

fn is_valid_owned_slot(slot: &Path, expected_store_canon: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(slot) else {
        return false;
    };
    if !meta.file_type().is_symlink() || meta.uid() != geteuid() {
        return false;
    }
    let Ok(target) = fs::read_link(slot) else {
        return false;
    };
    if target == expected_store_canon {
        return true;
    }
    fs::canonicalize(&target)
        .map(|c| c == expected_store_canon)
        .unwrap_or(false)
}

/// Fast `<5ms` direct execution of a managed profile binary under `rewrite` mode (zero proxy).
pub fn exec_profile_binary_rewrite(
    paths: &NixiPaths,
    home_dir: &Path,
    bin_name: &str,
    argv: &[OsString],
    base_env: &[(OsString, OsString)],
) -> NixiError {
    let (slot, _) = match ensure_rewrite_slot(paths) {
        Ok(RewriteSlotStatus::Ready { slot, prefix }) => (slot, prefix),
        Ok(RewriteSlotStatus::Squatted { reason, .. })
        | Ok(RewriteSlotStatus::Unavailable { reason }) => {
            return NixiError::engine_unavailable(reason);
        }
        Err(e) => return e,
    };

    let candidates = [
        home_dir.join(".nix-profile").join("bin").join(bin_name),
        home_dir.join(".local/state/nix/profile/bin").join(bin_name),
    ];

    let mut host_bin: Option<PathBuf> = None;
    for cand in &candidates {
        if let Some(resolved) = resolve_host_profile_path(cand, paths, true)
            && resolved.is_file()
        {
            host_bin = Some(resolved);
            break;
        }
    }

    let Some(resolved) = host_bin else {
        return NixiError::general(format!(
            "profile binary '{bin_name}' not found under ~/.nix-profile/bin"
        ));
    };

    // Translate $NIXI_HOME/store/<rest> -> /tmp/nXXXX/<rest> when inside the managed store.
    let store_canon = fs::canonicalize(paths.store_dir()).unwrap_or_else(|_| paths.store_dir());
    let exec_path = if let Ok(rel) = resolved.strip_prefix(&store_canon) {
        slot.join(rel)
    } else if let Ok(rel) = resolved.strip_prefix(paths.store_dir()) {
        slot.join(rel)
    } else {
        resolved
    };

    let envp = format_envp(base_env);
    exec_replace(&exec_path, argv, &envp)
}

/// Executes a `nix*` command under the Linux `rewrite` engine (`specs/03` §4).
#[allow(clippy::too_many_arguments)]
pub fn exec_nix_rewrite(
    paths: &NixiPaths,
    home_dir: Option<&Path>,
    ca_bundle: Option<&Path>,
    cmd_name: &str,
    argv: &[OsString],
    mut env_pairs: Vec<(OsString, OsString)>,
    _allow_fallback: bool,
    diag: &mut Diag<'_>,
) -> Result<RewriteExecOutcome> {
    let (slot, prefix) = match ensure_rewrite_slot(paths)? {
        RewriteSlotStatus::Ready { slot, prefix } => (slot, prefix),
        RewriteSlotStatus::Squatted { reason, .. } | RewriteSlotStatus::Unavailable { reason } => {
            return Ok(RewriteExecOutcome::SlotUnavailable(reason));
        }
    };

    fs::create_dir_all(paths.var_nix_dir()).map_err(|e| {
        NixiError::general(format!(
            "failed to create '{}': {e}",
            paths.var_nix_dir().display()
        ))
    })?;
    fs::create_dir_all(paths.var_log_nix_dir()).map_err(|e| {
        NixiError::general(format!(
            "failed to create '{}': {e}",
            paths.var_log_nix_dir().display()
        ))
    })?;

    let upstream_cfg = load_upstream_cache_config(paths, home_dir, &env_pairs);
    let mut proxy = RewriteProxy::start(RewriteProxyConfig {
        target_prefix: prefix,
        staging_dir: paths.run_dir(),
        upstreams: upstream_cfg.substituters,
        trusted_public_keys: upstream_cfg.trusted_public_keys,
        ca_bundle: ca_bundle.map(Path::to_path_buf),
        max_nar_bytes: DEFAULT_MAX_NAR_BYTES,
    })?;

    let slot_str = std::str::from_utf8(&prefix).unwrap_or("/tmp/n0000");
    let real_store_canon =
        canonicalize_with_ancestor(&paths.store_dir()).unwrap_or_else(|_| paths.store_dir());
    let real_enc = percent_encode_query(real_store_canon.as_os_str().as_bytes());
    let state_enc = percent_encode_query(paths.var_nix_dir().as_os_str().as_bytes());
    let log_enc = percent_encode_query(paths.var_log_nix_dir().as_os_str().as_bytes());
    let nix_remote =
        format!("local?store=/nix/store&real={real_enc}&state={state_enc}&log={log_enc}");

    let rewrite_nix_config = format!(
        "substitute = true\n\
         substituters = {}\n\
         extra-substituters =\n\
         accept-flake-config = false\n\
         trusted-public-keys = {}\n\
         require-sigs = true\n\
         sandbox = false\n\
         max-jobs = 0\n",
        proxy.substituter_url(),
        proxy.trusted_public_key()
    );

    apply_rewrite_env_overrides(&mut env_pairs, &nix_remote, &rewrite_nix_config);
    diag.info(&format!(
        "rewrite engine active (slot={slot_str}, proxy=127.0.0.1:{})",
        proxy.port()
    ));

    let program = paths.runtime_bin(cmd_name);

    // Handle `nix run` and `nix shell` direct bridging (`specs/03` §4).
    if cmd_name == "nix"
        && let Some(sub) = first_nix_subcommand(argv)
    {
        if sub == "run" {
            return run_bridged_nix_run(&program, argv, env_pairs, slot_str, &mut proxy);
        }
        if sub == "shell" {
            return run_bridged_nix_shell(&program, argv, env_pairs, slot_str, &mut proxy);
        }
    }

    let (exit_code, matched_pattern) = run_supervised_child_with_stderr_scan(
        &program,
        argv,
        &env_pairs,
        is_local_build_disabled_line,
    )?;

    proxy.shutdown();

    if matched_pattern {
        return Ok(RewriteExecOutcome::NeedsLocalBuildFallback);
    }

    // Rewrite `./result*` (or `-o`/`--out-link`) symlinks for `nix build` / `nix-build`.
    if exit_code == 0 && is_build_command(cmd_name, argv) {
        rewrite_build_result_symlinks(argv, &slot);
    }

    Ok(RewriteExecOutcome::Exited(exit_code))
}

fn is_local_build_disabled_line(stripped_line: &str) -> bool {
    stripped_line.contains("local builds are disabled")
        || stripped_line.contains("Unable to start any build")
        || stripped_line.contains("cannot read directory \"/nix/store/")
}

fn first_nix_subcommand(argv: &[OsString]) -> Option<&str> {
    for raw in argv.iter().skip(1) {
        let s = raw.to_str()?;
        if s == "--" {
            return None;
        }
        if !s.starts_with('-') {
            return Some(s);
        }
    }
    None
}

fn is_build_command(cmd_name: &str, argv: &[OsString]) -> bool {
    cmd_name == "nix-build" || (cmd_name == "nix" && first_nix_subcommand(argv) == Some("build"))
}

fn rewrite_build_result_symlinks(argv: &[OsString], slot: &Path) {
    let mut out_prefix = PathBuf::from("result");
    let mut i = 1usize;
    while i < argv.len() {
        let arg = argv[i].to_string_lossy();
        if (arg == "-o" || arg == "--out-link")
            && let Some(next) = argv.get(i + 1)
        {
            out_prefix = PathBuf::from(next);
            i += 2;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--out-link=") {
            out_prefix = PathBuf::from(val);
        }
        i += 1;
    }

    // Check exact out_prefix plus `<out_prefix>-*` siblings in the same directory.
    let parent = out_prefix
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let base = out_prefix
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "result".to_string());

    let Ok(entries) = fs::read_dir(parent) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str != base && !name_str.starts_with(&format!("{base}-")) {
            continue;
        }
        let path = entry.path();
        if let Ok(target) = fs::read_link(&path)
            && let Ok(rel) = target.strip_prefix("/nix/store")
        {
            let _ = atomic_symlink(&slot.join(rel), &path);
        }
    }
}

fn run_bridged_nix_run(
    nix_program: &Path,
    argv: &[OsString],
    mut env_pairs: Vec<(OsString, OsString)>,
    slot_str: &str,
    proxy: &mut RewriteProxy,
) -> Result<RewriteExecOutcome> {
    // Parse `nix run <installable> [-- args...]`
    let Some(run_idx) = argv.iter().position(|a| a == "run") else {
        return Ok(RewriteExecOutcome::NeedsLocalBuildFallback);
    };
    let tail = &argv[run_idx + 1..];
    let sep = tail.iter().position(|a| a == "--");
    let (before_sep, user_args) = match sep {
        Some(idx) => (&tail[..idx], &tail[idx + 1..]),
        None => (tail, &[][..]),
    };
    let Some(installable) = before_sep
        .iter()
        .find(|a| !a.to_string_lossy().starts_with('-'))
    else {
        return Ok(RewriteExecOutcome::NeedsLocalBuildFallback);
    };

    let mut build_cmd = Command::new(nix_program);
    build_cmd
        .args(["build", "--no-link", "--print-out-paths"])
        .arg(installable)
        .env_clear();
    for (k, v) in &env_pairs {
        build_cmd.env(k, v);
    }

    let out = run_command_with_timeout(&mut build_cmd, Duration::from_secs(300))?;
    proxy.shutdown();

    let stderr_str =
        nixi_platform::process::strip_ansi_escapes(&String::from_utf8_lossy(&out.stderr));
    if !out.success() {
        if is_local_build_disabled_line(&stderr_str) {
            return Ok(RewriteExecOutcome::NeedsLocalBuildFallback);
        }
        eprint!("{}", String::from_utf8_lossy(&out.stderr));
        return Ok(RewriteExecOutcome::Exited(
            u8::try_from(out.status_code.unwrap_or(1)).unwrap_or(1),
        ));
    }

    let store_out = String::from_utf8_lossy(&out.stdout)
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    let translated_out = translate_store_path_to_slot(&store_out, slot_str);
    let bin_dir = PathBuf::from(&translated_out).join("bin");
    let Some(bin_path) = pick_single_executable(&bin_dir) else {
        return Ok(RewriteExecOutcome::NeedsLocalBuildFallback);
    };

    scrub_rewrite_env_for_user_exec(&mut env_pairs);
    let mut exec_argv = Vec::with_capacity(1 + user_args.len());
    exec_argv.push(bin_path.as_os_str().to_os_string());
    exec_argv.extend(user_args.iter().cloned());
    let envp = format_envp(&env_pairs);
    Err(exec_replace(&bin_path, &exec_argv, &envp))
}

fn run_bridged_nix_shell(
    nix_program: &Path,
    argv: &[OsString],
    mut env_pairs: Vec<(OsString, OsString)>,
    slot_str: &str,
    proxy: &mut RewriteProxy,
) -> Result<RewriteExecOutcome> {
    let Some(shell_idx) = argv.iter().position(|a| a == "shell") else {
        return Ok(RewriteExecOutcome::NeedsLocalBuildFallback);
    };
    let tail = &argv[shell_idx + 1..];
    let mut installables: Vec<OsString> = Vec::new();
    let mut cmd_exec: Vec<OsString> = Vec::new();
    let mut i = 0usize;
    while i < tail.len() {
        let s = tail[i].to_string_lossy();
        if s == "-c" || s == "--command" {
            cmd_exec.extend(tail[i + 1..].iter().cloned());
            break;
        }
        if !s.starts_with('-') {
            installables.push(tail[i].clone());
        }
        i += 1;
    }
    if installables.is_empty() {
        return Ok(RewriteExecOutcome::NeedsLocalBuildFallback);
    }

    let mut build_cmd = Command::new(nix_program);
    build_cmd
        .args(["build", "--no-link", "--print-out-paths"])
        .args(&installables)
        .env_clear();
    for (k, v) in &env_pairs {
        build_cmd.env(k, v);
    }

    let out = run_command_with_timeout(&mut build_cmd, Duration::from_secs(300))?;
    proxy.shutdown();

    let stderr_str =
        nixi_platform::process::strip_ansi_escapes(&String::from_utf8_lossy(&out.stderr));
    if !out.success() {
        if is_local_build_disabled_line(&stderr_str) {
            return Ok(RewriteExecOutcome::NeedsLocalBuildFallback);
        }
        eprint!("{}", String::from_utf8_lossy(&out.stderr));
        return Ok(RewriteExecOutcome::Exited(
            u8::try_from(out.status_code.unwrap_or(1)).unwrap_or(1),
        ));
    }

    let mut extra_bins = OsString::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let p = line.trim();
        if p.is_empty() {
            continue;
        }
        let bin = PathBuf::from(translate_store_path_to_slot(p, slot_str)).join("bin");
        if bin.is_dir() {
            if !extra_bins.is_empty() {
                extra_bins.push(":");
            }
            extra_bins.push(bin.as_os_str());
        }
    }

    scrub_rewrite_env_for_user_exec(&mut env_pairs);
    if !extra_bins.is_empty() {
        if let Some((_, path_val)) = env_pairs.iter_mut().find(|(k, _)| k == "PATH") {
            let mut merged = extra_bins;
            merged.push(":");
            merged.push(&*path_val);
            *path_val = merged;
        } else {
            env_pairs.push((OsString::from("PATH"), extra_bins));
        }
    }

    let envp = format_envp(&env_pairs);
    if let Some(first) = cmd_exec.first() {
        let prog = resolve_in_env_path(first, &env_pairs).unwrap_or_else(|| PathBuf::from(first));
        Err(exec_replace(&prog, &cmd_exec, &envp))
    } else {
        let shell = env_pairs
            .iter()
            .find(|(k, _)| k == "SHELL")
            .map(|(_, v)| PathBuf::from(v))
            .unwrap_or_else(|| PathBuf::from("/bin/sh"));
        let sh_argv = [shell.as_os_str().to_os_string()];
        Err(exec_replace(&shell, &sh_argv, &envp))
    }
}

fn translate_store_path_to_slot(path: &str, slot_str: &str) -> String {
    if let Some(rest) = path.strip_prefix("/nix/store") {
        format!("{slot_str}{rest}")
    } else {
        path.to_string()
    }
}

fn pick_single_executable(bin_dir: &Path) -> Option<PathBuf> {
    let entries = fs::read_dir(bin_dir).ok()?;
    let mut bins: Vec<PathBuf> = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if let Ok(meta) = fs::metadata(&p)
            && meta.is_file()
            && (meta.permissions().mode() & 0o111) != 0
        {
            bins.push(p);
        }
    }
    bins.sort();
    bins.into_iter().next()
}

fn resolve_in_env_path(cmd: &OsString, env: &[(OsString, OsString)]) -> Option<PathBuf> {
    let cmd_path = Path::new(cmd);
    if cmd_path.components().count() > 1 {
        return Some(cmd_path.to_path_buf());
    }
    let path_val = env.iter().find(|(k, _)| k == "PATH")?.1.to_string_lossy();
    for dir in path_val.split(':') {
        if dir.is_empty() {
            continue;
        }
        let cand = Path::new(dir).join(cmd);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derives_fixed_10_byte_base62_slot_across_uids() {
        let home = Path::new("/home/alice/.nixi");
        for uid in [0u32, 501, 1000, 204_812, 4_294_967_294] {
            let prefix = derive_rewrite_slot_prefix(uid, home, 0);
            assert_eq!(prefix.len(), 10);
            assert_eq!(&prefix[..6], b"/tmp/n");
            for &b in &prefix[6..] {
                assert!(BASE62.contains(&b), "non-base62 char: {b}");
            }
            // Deterministic across calls
            assert_eq!(prefix, derive_rewrite_slot_prefix(uid, home, 0));
            // Distinct on collision attempt 1
            assert_ne!(prefix, derive_rewrite_slot_prefix(uid, home, 1));
        }
    }

    #[test]
    fn persisted_slot_refuses_drift_when_squatted() {
        let dir = tempfile::tempdir().unwrap();
        let paths = NixiPaths::new(dir.path().join(".nixi"));
        fs::create_dir_all(paths.store_dir()).unwrap();
        fs::create_dir_all(paths.state_dir()).unwrap();

        // Create a real slot first via ensure_rewrite_slot.
        let status = ensure_rewrite_slot(&paths).unwrap();
        let slot = match status {
            RewriteSlotStatus::Ready { slot, .. } => slot,
            other => panic!("expected Ready, got {other:?}"),
        };
        assert!(paths.rewrite_slot_file().is_file());

        // Replace slot with a regular file (simulating squat/tamper).
        fs::remove_file(&slot).unwrap();
        fs::write(&slot, b"squatter").unwrap();

        let status2 = ensure_rewrite_slot(&paths).unwrap();
        assert!(
            matches!(status2, RewriteSlotStatus::Squatted { .. }),
            "expected Squatted, got {status2:?}"
        );

        let _ = fs::remove_file(&slot);
    }
}
