//! Safe flake-aware Nix store garbage collection (`nixi gc [--keep-flake <ref>...] [--dry-run] [--json] [--verbose]`).

use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use nixi_core::diag::{Diag, writeln_pipe_safe};
use nixi_core::env::EnvConfig;
use nixi_core::error::{NixiError, Result};
use nixi_core::nixbase32::hex_encode;
use nixi_core::paths::NixiPaths;
use nixi_engines::ladder::{is_host_passthrough_active, is_matching_nested_mount};
use nixi_platform::fs::{atomic_write_file, dir_size_bytes, disk_free_bytes};
use nixi_platform::process::exit_status_to_u8;
use nixi_store::bootstrap::ensure_bootstrapped;
use nixi_store::dev_env::resolve_local_flake_dir;
use sha2::{Digest, Sha256};

use crate::parallel::map_bounded;
use crate::payload;

/// Parsed arguments for `nixi gc`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcArgs {
    pub keep_flakes: Vec<String>,
    pub dry_run: bool,
    pub json: bool,
    pub verbose: bool,
}

/// Structured summary of a `nixi gc` invocation (used by `--json`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcReport {
    pub dry_run: bool,
    pub reclaimed_bytes: u64,
    pub reclaimed_paths: usize,
    pub pinned_roots: Vec<String>,
    pub stale_gcroots_removed: Vec<String>,
    pub stale_temproots_swept: usize,
    pub disk_free_bytes: Option<u64>,
}

/// Resolves the effective list of flake references to pin before GC.
///
/// Defaults to `[".#default"]` when `requested` is empty and `cwd/flake.nix` exists.
#[must_use]
pub fn resolve_effective_keep_flakes(requested: &[String], cwd: &Path) -> Vec<String> {
    if !requested.is_empty() {
        return requested.to_vec();
    }
    if cwd.join("flake.nix").is_file() {
        return vec![".#default".to_string()];
    }
    Vec::new()
}

/// Computes the deterministic `<repo-hash>-<shell>` GC root filename stem and optional canonical
/// repo directory for `flake_ref`.
#[must_use]
pub fn gcroot_stem(flake_ref: &str, cwd: &Path) -> (String, Option<PathBuf>) {
    let (base, raw_shell) = match flake_ref.split_once('#') {
        Some((b, s)) if !s.is_empty() => (b, s),
        Some((b, _)) => (b, "default"),
        None => (flake_ref, "default"),
    };

    let local_dir =
        resolve_local_flake_dir(flake_ref, cwd).map(|d| fs::canonicalize(&d).unwrap_or(d));
    let hash_input = match &local_dir {
        Some(dir) => dir.to_string_lossy().into_owned(),
        None => base.to_string(),
    };
    let digest = hex_encode(&Sha256::digest(hash_input.as_bytes()));
    let repo_hash = &digest[..12];

    let shell: String = raw_shell
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let shell_name = if shell.is_empty() { "default" } else { &shell };

    (format!("{repo_hash}-{shell_name}"), local_dir)
}

/// Finds and (unless `dry_run`) removes stale GC roots in `gcroots_dir` whose recorded `.origin`
/// repository directory no longer exists on disk.
///
/// Reads `gcroots_dir` once into memory so stale `.origin` files and their matching profile links
/// are deleted in linear time with respect to directory entry count.
#[must_use]
pub fn sweep_stale_gcroots(gcroots_dir: &Path, dry_run: bool) -> Vec<String> {
    let Ok(read_dir) = fs::read_dir(gcroots_dir) else {
        return Vec::new();
    };
    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    for entry in read_dir.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        entries.push((name.to_string(), path));
    }

    let mut stale_stems: HashSet<String> = HashSet::new();
    let mut live_stems: HashSet<String> = HashSet::new();
    let mut stale_list: Vec<String> = Vec::new();

    for (name, path) in &entries {
        let Some(stem) = name.strip_suffix(".origin") else {
            continue;
        };
        let Ok(origin_raw) = fs::read_to_string(path) else {
            continue;
        };
        let origin_path = Path::new(origin_raw.trim());
        if origin_path.is_dir() {
            live_stems.insert(stem.to_string());
            continue;
        }
        stale_stems.insert(stem.to_string());
        stale_list.push(stem.to_string());
        if !dry_run {
            let _ = fs::remove_file(path);
        }
    }

    if !dry_run && !stale_stems.is_empty() {
        for (name, path) in &entries {
            if name.ends_with(".origin") || live_stems.contains(name.as_str()) {
                continue;
            }
            if matches_stale_stem(name, &stale_stems) {
                let _ = fs::remove_file(path);
            }
        }
    }

    stale_list.sort();
    stale_list
}

fn matches_stale_stem(name: &str, stale_stems: &HashSet<String>) -> bool {
    if stale_stems.contains(name) {
        return true;
    }
    for (idx, _) in name.match_indices('-') {
        if stale_stems.contains(&name[..idx]) {
            return true;
        }
    }
    false
}

/// Formats a byte count as a human-readable IEC unit string (e.g. `1.25 GiB`, `42.00 MiB`).
#[must_use]
pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.2} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.2} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

/// Returns `true` if `line` is Nix's per-file stale temporary root removal notice
/// (e.g. `removing stale temporary roots file '/nix/var/nix/temproots/...'`).
#[must_use]
pub fn is_stale_temproot_line(line: &str) -> bool {
    let trimmed = line.trim();
    let body = trimmed.strip_prefix("warning:").map_or(trimmed, str::trim);
    body.starts_with("removing stale temporary roots file ")
}

/// Filters stale temporary root lines out of `nix store gc` output unless `verbose` is enabled.
///
/// Returns `(filtered_output, swept_temproots_count)`.
#[must_use]
pub fn filter_gc_temproot_lines(raw: &str, verbose: bool) -> (String, usize) {
    let mut swept = 0usize;
    let mut kept = String::with_capacity(if verbose { raw.len() } else { 0 });
    for line in raw.lines() {
        if is_stale_temproot_line(line) {
            swept += 1;
            if verbose {
                kept.push_str(line);
                kept.push('\n');
            }
        } else {
            kept.push_str(line);
            kept.push('\n');
        }
    }
    (kept, swept)
}

/// Extracts the number of deleted store paths reported by `nix store gc` output, falling back
/// to `fallback_delta` (computed from store directory entry counts before vs. after GC).
#[must_use]
pub fn count_reclaimed_paths(stdout: &str, stderr: &str, fallback_delta: usize) -> usize {
    let mut deleting_lines = 0usize;
    for text in [stdout, stderr] {
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("deleting '/nix/store/")
                || trimmed.starts_with("deleting \"/nix/store/")
            {
                deleting_lines += 1;
            }
            for marker in [" store paths deleted,", " store path deleted,"] {
                if let Some(prefix) = trimmed.strip_suffix(marker)
                    && let Ok(n) = prefix.trim().parse::<usize>()
                {
                    return n;
                }
                if let Some((before, _)) = trimmed.split_once(marker)
                    && let Ok(n) = before.trim().parse::<usize>()
                {
                    return n;
                }
            }
        }
    }
    if deleting_lines > 0 {
        deleting_lines
    } else {
        fallback_delta
    }
}

/// Parses reclaimed bytes from a `nix store gc` summary line such as
/// `3 store paths deleted, 1.25 MiB freed`.
///
/// Supports `B`/`byte`/`bytes`, binary IEC units (`KiB`, `MiB`, `GiB`, `TiB`, `PiB`), and decimal
/// SI units (`kB`/`KB`, `MB`, `GB`, `TB`, `PB`).
///
/// Note: parsed Nix GC byte summaries reflect Nix's reported unit precision (for example, two
/// decimal places in `MiB`/`GiB`) rather than exact hardlink-deduplicated byte totals.
#[must_use]
pub fn parse_reclaimed_bytes(stdout: &str, stderr: &str) -> Option<u64> {
    for text in [stdout, stderr] {
        for line in text.lines() {
            let trimmed = line.trim();
            let after_deleted = trimmed
                .split_once(" store paths deleted,")
                .or_else(|| trimmed.split_once(" store path deleted,"))
                .map(|(_, after)| after.trim());
            let Some(after) = after_deleted else {
                continue;
            };
            let Some(size_part) = after.strip_suffix("freed").map(str::trim) else {
                continue;
            };
            if let Some(bytes) = parse_size_to_bytes(size_part) {
                return Some(bytes);
            }
        }
    }
    None
}

fn parse_size_to_bytes(input: &str) -> Option<u64> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }
    let split_idx = trimmed
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(trimmed.len());
    let num_str = &trimmed[..split_idx];
    let unit = trimmed[split_idx..].trim();
    if num_str.is_empty() {
        return None;
    }

    let multiplier: f64 = match unit {
        "" | "B" | "b" | "byte" | "bytes" => {
            if !num_str.contains('.') {
                return num_str.parse::<u64>().ok();
            }
            1.0
        }
        "KiB" | "kib" => 1024.0,
        "MiB" | "mib" => 1024.0 * 1024.0,
        "GiB" | "gib" => 1024.0 * 1024.0 * 1024.0,
        "TiB" | "tib" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        "PiB" | "pib" => 1024.0 * 1024.0 * 1024.0 * 1024.0 * 1024.0,
        "kB" | "KB" | "kb" => 1_000.0,
        "MB" | "mb" => 1_000_000.0,
        "GB" | "gb" => 1_000_000_000.0,
        "TB" | "tb" => 1_000_000_000_000.0,
        "PB" | "pb" => 1_000_000_000_000_000.0,
        _ => return None,
    };

    let value: f64 = num_str.parse().ok()?;
    if !value.is_finite() || value < 0.0 {
        return None;
    }
    let bytes = (value * multiplier).round();
    if !bytes.is_finite() || bytes < 0.0 {
        return None;
    }
    if bytes >= u64::MAX as f64 {
        return Some(u64::MAX);
    }
    Some(bytes as u64)
}

/// Resolves reclaimed bytes for a live `nix store gc` run without walking the Nix store.
///
/// 1. When `reclaimed_paths == 0`, returns `0` immediately.
/// 2. When `nix store gc` reports a freed-space summary, returns the parsed byte count (which
///    reflects Nix's reported unit precision rather than exact hardlink-deduplicated byte totals).
/// 3. Otherwise, falls back to the O(1) `disk_free_bytes` delta (`free_after - free_before`).
#[must_use]
pub fn resolve_reclaimed_bytes(
    stdout: &str,
    stderr: &str,
    reclaimed_paths: usize,
    free_before: Option<u64>,
    free_after: Option<u64>,
) -> u64 {
    if reclaimed_paths == 0 {
        return 0;
    }
    if let Some(parsed) = parse_reclaimed_bytes(stdout, stderr) {
        return parsed;
    }
    match (free_before, free_after) {
        (Some(before), Some(after)) => after.saturating_sub(before),
        _ => 0,
    }
}

/// Formats a [`GcReport`] as a pretty-printed JSON object.
#[must_use]
pub fn format_gc_json(report: &GcReport) -> String {
    let pinned: Vec<String> = report.pinned_roots.iter().map(|s| json_str(s)).collect();
    let stale: Vec<String> = report
        .stale_gcroots_removed
        .iter()
        .map(|s| json_str(s))
        .collect();
    let disk_free = report
        .disk_free_bytes
        .map_or_else(|| "null".to_string(), |b| b.to_string());

    format!(
        "{{\n  \"dry_run\": {},\n  \"reclaimed_bytes\": {},\n  \"reclaimed_paths\": {},\n  \"pinned_roots\": [{}],\n  \"stale_gcroots_removed\": [{}],\n  \"stale_temproots_swept\": {},\n  \"disk_free_bytes\": {}\n}}",
        report.dry_run,
        report.reclaimed_bytes,
        report.reclaimed_paths,
        pinned.join(", "),
        stale.join(", "),
        report.stale_temproots_swept,
        disk_free,
    )
}

fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

struct PinJob<'a> {
    flake_ref: &'a str,
    profile_path: PathBuf,
}

struct PinEntry<'a> {
    flake_ref: &'a str,
    stem: String,
    origin_dir: Option<PathBuf>,
    profile_path: PathBuf,
    job_idx: usize,
}

enum PinStatus {
    Success,
    Failed,
    SpawnError(Option<NixiError>),
}

struct PinOutcome {
    stderr: Vec<u8>,
    status: PinStatus,
}

fn run_pin_gc_root(current_exe: &Path, job: &PinJob<'_>) -> PinOutcome {
    let mut cmd = Command::new(current_exe);
    cmd.args([
        OsString::from("nix"),
        OsString::from("develop"),
        OsString::from(job.flake_ref),
        OsString::from("--profile"),
        job.profile_path.as_os_str().to_os_string(),
        OsString::from("--command"),
        OsString::from("true"),
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::piped());

    let output = match cmd.output() {
        Ok(out) => out,
        Err(e) => {
            return PinOutcome {
                stderr: Vec::new(),
                status: PinStatus::SpawnError(Some(
                    NixiError::general(format!("failed to pin GC root for '{}'", job.flake_ref))
                        .with_detail(e.to_string()),
                )),
            };
        }
    };
    if !output.status.success() {
        return PinOutcome {
            stderr: output.stderr,
            status: PinStatus::Failed,
        };
    }
    PinOutcome {
        stderr: output.stderr,
        status: PinStatus::Success,
    }
}

fn count_dir_entries(dir: &Path) -> usize {
    fs::read_dir(dir).map(|it| it.count()).unwrap_or(0)
}

/// Runs `nixi gc [--keep-flake <ref>...] [--dry-run] [--json] [--verbose]`.
pub fn run_gc(
    cfg: &EnvConfig,
    paths: &NixiPaths,
    args: &GcArgs,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> Result<u8> {
    let mut diag = Diag::new(cfg.debug, stderr);
    ensure_bootstrapped(paths, payload::PAYLOAD_BYTES, payload::meta(), &mut diag)?;

    let cwd = std::env::current_dir().map_err(|e| {
        NixiError::general("failed to determine current working directory")
            .with_detail(e.to_string())
    })?;
    let effective_keep = resolve_effective_keep_flakes(&args.keep_flakes, &cwd);
    let gcroots_dir = paths.gcroots_dir();

    // 1. Clean (or report on dry-run) stale GC roots for deleted repos.
    let stale = sweep_stale_gcroots(&gcroots_dir, args.dry_run);
    if !args.json && !stale.is_empty() {
        if args.dry_run {
            let _ = writeln_pipe_safe(
                stdout,
                &format!(
                    "Dry-run: would remove {} stale GC root(s): {}",
                    stale.len(),
                    stale.join(", ")
                ),
            );
        } else {
            let _ = writeln_pipe_safe(
                stdout,
                &format!(
                    "Removed {} stale GC root(s): {}",
                    stale.len(),
                    stale.join(", ")
                ),
            );
        }
    }

    let current_exe = std::env::current_exe().map_err(|e| {
        NixiError::general("failed to locate current nixi executable").with_detail(e.to_string())
    })?;

    // 2. Pin requested (or default cwd) flake devShells as indirect GC roots.
    if !effective_keep.is_empty() {
        if args.dry_run {
            if !args.json {
                let _ = writeln_pipe_safe(
                    stdout,
                    &format!(
                        "Dry-run: would pin GC root(s) for: {}",
                        effective_keep.join(", ")
                    ),
                );
            }
        } else {
            fs::create_dir_all(&gcroots_dir).map_err(|e| {
                NixiError::general(format!(
                    "failed to create GC roots directory '{}'",
                    gcroots_dir.display()
                ))
                .with_detail(e.to_string())
            })?;
            let mut pin_entries = Vec::with_capacity(effective_keep.len());
            let mut unique_jobs: Vec<PinJob<'_>> = Vec::new();
            let mut job_index_by_stem: HashMap<String, usize> = HashMap::new();
            for flake_ref in &effective_keep {
                let (stem, origin_dir) = gcroot_stem(flake_ref, &cwd);
                let profile_path = gcroots_dir.join(&stem);
                let job_idx = if let Some(&existing_idx) = job_index_by_stem.get(&stem) {
                    existing_idx
                } else {
                    let idx = unique_jobs.len();
                    job_index_by_stem.insert(stem.clone(), idx);
                    unique_jobs.push(PinJob {
                        flake_ref,
                        profile_path: profile_path.clone(),
                    });
                    idx
                };
                pin_entries.push(PinEntry {
                    flake_ref,
                    stem,
                    origin_dir,
                    profile_path,
                    job_idx,
                });
            }

            let mut outcomes = map_bounded(&unique_jobs, |job| run_pin_gc_root(&current_exe, job));

            // Abort before `nix store gc` if any pin failed, reporting the first failure in
            // original `effective_keep` order.
            for entry in &pin_entries {
                let Some(outcome) = outcomes.get_mut(entry.job_idx) else {
                    return Err(NixiError::general(format!(
                        "missing pin outcome for '{}'",
                        entry.flake_ref
                    )));
                };
                match &mut outcome.status {
                    PinStatus::Success => {}
                    PinStatus::Failed => {
                        if !outcome.stderr.is_empty() {
                            let _ = stderr.write_all(&outcome.stderr);
                            outcome.stderr.clear();
                        }
                        return Err(NixiError::general(format!(
                            "failed to pin GC root for '{}' (aborting GC to protect active devShells)",
                            entry.flake_ref
                        )));
                    }
                    PinStatus::SpawnError(err) => {
                        return Err(err.take().unwrap_or_else(|| {
                            NixiError::general(format!(
                                "failed to pin GC root for '{}'",
                                entry.flake_ref
                            ))
                        }));
                    }
                }
            }

            let mut written_origins = vec![false; unique_jobs.len()];
            for entry in &pin_entries {
                if !args.json
                    && let Some(outcome) = outcomes.get_mut(entry.job_idx)
                    && !outcome.stderr.is_empty()
                {
                    let _ = stderr.write_all(&outcome.stderr);
                    outcome.stderr.clear();
                }
                if let Some(dir) = &entry.origin_dir
                    && let Some(written) = written_origins.get_mut(entry.job_idx)
                    && !*written
                {
                    let origin_file = gcroots_dir.join(format!("{}.origin", entry.stem));
                    let content = format!("{}\n", dir.display());
                    let _ = atomic_write_file(&origin_file, content.as_bytes(), 0o600, false);
                    *written = true;
                }
                if !args.json {
                    let _ = writeln_pipe_safe(
                        stdout,
                        &format!(
                            "Pinned GC root '{}' -> {}",
                            entry.flake_ref,
                            entry.profile_path.display()
                        ),
                    );
                }
            }
        }
    }

    // 3. Execute `nix store gc` (or `--dry-run`) and report freed/reclaimable bytes + free space.
    let use_host_store = is_matching_nested_mount(paths) || is_host_passthrough_active(cfg);
    if args.dry_run {
        let output = Command::new(&current_exe)
            .args(["nix", "store", "gc", "--dry-run"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .map_err(|e| {
                NixiError::general("failed to run 'nix store gc --dry-run'")
                    .with_detail(e.to_string())
            })?;
        let stderr_raw = String::from_utf8_lossy(&output.stderr);
        let (filtered_err, swept_err) = filter_gc_temproot_lines(&stderr_raw, args.verbose);
        let stdout_raw = String::from_utf8_lossy(&output.stdout);
        let (filtered_out, swept_out) = filter_gc_temproot_lines(&stdout_raw, args.verbose);
        let swept_temproots = swept_err + swept_out;

        if !output.status.success() {
            if !filtered_err.is_empty() {
                let _ = stderr.write_all(filtered_err.as_bytes());
            }
            return Ok(exit_status_to_u8(output.status));
        }

        let (path_count, reclaimable) = sum_store_paths_bytes(&filtered_out, paths, use_host_store);
        let free_bytes = disk_free_bytes(paths.root()).ok();

        if args.json {
            let report = GcReport {
                dry_run: true,
                reclaimed_bytes: reclaimable,
                reclaimed_paths: path_count,
                pinned_roots: effective_keep,
                stale_gcroots_removed: stale,
                stale_temproots_swept: swept_temproots,
                disk_free_bytes: free_bytes,
            };
            let _ = writeln_pipe_safe(stdout, &format_gc_json(&report));
            return Ok(0);
        }

        if !filtered_err.is_empty() {
            let _ = stderr.write_all(filtered_err.as_bytes());
        }
        if !args.verbose && swept_temproots > 0 {
            let _ = writeln_pipe_safe(
                stderr,
                &format!("Swept {swept_temproots} stale temproot(s)."),
            );
        }
        let free_str = free_bytes
            .map(format_bytes)
            .unwrap_or_else(|| "unknown".to_string());
        let _ = writeln_pipe_safe(
            stdout,
            &format!(
                "GC dry-run: {} ({reclaimable} bytes) reclaimable across {path_count} store path(s); {free_str} free on disk.",
                format_bytes(reclaimable)
            ),
        );
        return Ok(0);
    }

    let free_before = disk_free_bytes(paths.root()).ok();
    let entries_before = count_dir_entries(&paths.store_dir());
    let output = Command::new(&current_exe)
        .args(["nix", "store", "gc"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| {
            NixiError::general("failed to run 'nix store gc'").with_detail(e.to_string())
        })?;
    let stderr_raw = String::from_utf8_lossy(&output.stderr);
    let (filtered_err, swept_err) = filter_gc_temproot_lines(&stderr_raw, args.verbose);
    let stdout_raw = String::from_utf8_lossy(&output.stdout);
    let (filtered_out, swept_out) = filter_gc_temproot_lines(&stdout_raw, args.verbose);
    let swept_temproots = swept_err + swept_out;

    if !output.status.success() {
        if !filtered_err.is_empty() {
            let _ = stderr.write_all(filtered_err.as_bytes());
        }
        return Ok(exit_status_to_u8(output.status));
    }

    let entries_after = count_dir_entries(&paths.store_dir());
    let reclaimed_paths = count_reclaimed_paths(
        &filtered_out,
        &filtered_err,
        entries_before.saturating_sub(entries_after),
    );
    let free_bytes = disk_free_bytes(paths.root()).ok();
    let freed = resolve_reclaimed_bytes(
        &filtered_out,
        &filtered_err,
        reclaimed_paths,
        free_before,
        free_bytes,
    );

    if args.json {
        let report = GcReport {
            dry_run: false,
            reclaimed_bytes: freed,
            reclaimed_paths,
            pinned_roots: effective_keep,
            stale_gcroots_removed: stale,
            stale_temproots_swept: swept_temproots,
            disk_free_bytes: free_bytes,
        };
        let _ = writeln_pipe_safe(stdout, &format_gc_json(&report));
        return Ok(0);
    }

    if !filtered_out.is_empty() {
        let _ = stdout.write_all(filtered_out.as_bytes());
    }
    if !filtered_err.is_empty() {
        let _ = stderr.write_all(filtered_err.as_bytes());
    }
    if !args.verbose && swept_temproots > 0 {
        let _ = writeln_pipe_safe(
            stderr,
            &format!("Swept {swept_temproots} stale temproot(s)."),
        );
    }
    let free_str = free_bytes
        .map(format_bytes)
        .unwrap_or_else(|| "unknown".to_string());
    let _ = writeln_pipe_safe(
        stdout,
        &format!(
            "GC complete: freed {} ({freed} bytes); {free_str} free on disk.",
            format_bytes(freed)
        ),
    );
    Ok(0)
}

fn sum_store_paths_bytes(output: &str, paths: &NixiPaths, use_host_store: bool) -> (usize, u64) {
    let mut count = 0usize;
    let mut total = 0u64;
    for line in output.lines() {
        let trimmed = line.trim();
        let Some(rel) = trimmed.strip_prefix("/nix/store/") else {
            continue;
        };
        if rel.is_empty() {
            continue;
        }
        count += 1;
        let on_disk = if use_host_store {
            PathBuf::from(trimmed)
        } else {
            paths.store_dir().join(rel)
        };
        total = total.saturating_add(dir_size_bytes(&on_disk));
    }
    (count, total)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    #[test]
    fn resolves_default_keep_flake_only_when_flake_nix_exists() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(resolve_effective_keep_flakes(&[], tmp.path()).is_empty());

        fs::write(tmp.path().join("flake.nix"), b"{}").unwrap();
        assert_eq!(
            resolve_effective_keep_flakes(&[], tmp.path()),
            vec![".#default"]
        );
        assert_eq!(
            resolve_effective_keep_flakes(&[".#formal".to_string()], tmp.path()),
            vec![".#formal"]
        );
    }

    #[test]
    fn sweeps_stale_gcroots_only_for_deleted_repos() {
        let tmp = tempfile::tempdir().unwrap();
        let gcroots = tmp.path().join("gcroots");
        let live_repo = tmp.path().join("live-repo");
        let dead_repo = tmp.path().join("dead-repo");
        fs::create_dir_all(&gcroots).unwrap();
        fs::create_dir_all(&live_repo).unwrap();

        fs::write(
            gcroots.join("aaaa11112222-default.origin"),
            format!("{}\n", live_repo.display()),
        )
        .unwrap();
        symlink("/nix/store/live", gcroots.join("aaaa11112222-default")).unwrap();

        fs::write(
            gcroots.join("bbbb33334444-formal.origin"),
            format!("{}\n", dead_repo.display()),
        )
        .unwrap();
        symlink("/nix/store/dead", gcroots.join("bbbb33334444-formal")).unwrap();
        symlink(
            "/nix/store/dead",
            gcroots.join("bbbb33334444-formal-1-link"),
        )
        .unwrap();

        // Dry-run identifies stale root without deleting anything.
        let dry = sweep_stale_gcroots(&gcroots, true);
        assert_eq!(dry, vec!["bbbb33334444-formal"]);
        assert!(gcroots.join("bbbb33334444-formal.origin").exists());

        // Live sweep removes dead repo's origin and profile links, preserving live repo.
        let cleaned = sweep_stale_gcroots(&gcroots, false);
        assert_eq!(cleaned, vec!["bbbb33334444-formal"]);
        assert!(!gcroots.join("bbbb33334444-formal.origin").exists());
        assert!(fs::symlink_metadata(gcroots.join("bbbb33334444-formal")).is_err());
        assert!(fs::symlink_metadata(gcroots.join("bbbb33334444-formal-1-link")).is_err());
        assert!(gcroots.join("aaaa11112222-default.origin").exists());
        assert!(fs::symlink_metadata(gcroots.join("aaaa11112222-default")).is_ok());
    }

    #[test]
    fn formats_bytes_human_readably() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(2048), "2.00 KiB");
        assert_eq!(format_bytes(5 * 1024 * 1024), "5.00 MiB");
        assert_eq!(format_bytes(3 * 1024 * 1024 * 1024), "3.00 GiB");
    }

    #[test]
    fn collapses_stale_temproot_lines_unless_verbose() {
        let mut raw = String::new();
        for i in 0..205 {
            raw.push_str(&format!(
                "removing stale temporary roots file \"/nix/var/nix/temproots/{i}\"\n"
            ));
        }
        raw.push_str("finding garbage collector roots...\n");
        raw.push_str("warning: removing stale temporary roots file '/nix/var/nix/temproots/999'\n");

        let (quiet_out, quiet_count) = filter_gc_temproot_lines(&raw, false);
        assert_eq!(quiet_count, 206);
        assert_eq!(quiet_out, "finding garbage collector roots...\n");

        let (verbose_out, verbose_count) = filter_gc_temproot_lines(&raw, true);
        assert_eq!(verbose_count, 206);
        assert_eq!(verbose_out.lines().count(), 207);
    }

    #[test]
    fn formats_gc_json_with_expected_fields() {
        let report = GcReport {
            dry_run: true,
            reclaimed_bytes: 4096,
            reclaimed_paths: 2,
            pinned_roots: vec![".#ci".to_string(), ".#formal".to_string()],
            stale_gcroots_removed: vec!["deadbeef0000-default".to_string()],
            stale_temproots_swept: 200,
            disk_free_bytes: Some(1_048_576),
        };
        let json = format_gc_json(&report);
        assert!(json.contains("\"dry_run\": true"));
        assert!(json.contains("\"reclaimed_bytes\": 4096"));
        assert!(json.contains("\"reclaimed_paths\": 2"));
        assert!(json.contains("\"pinned_roots\": [\".#ci\", \".#formal\"]"));
        assert!(json.contains("\"stale_gcroots_removed\": [\"deadbeef0000-default\"]"));
        assert!(json.contains("\"stale_temproots_swept\": 200"));
        assert!(json.contains("\"disk_free_bytes\": 1048576"));
    }

    #[test]
    fn counts_reclaimed_paths_from_nix_output_or_fallback() {
        assert_eq!(
            count_reclaimed_paths("", "deleting '/nix/store/a'\ndeleting '/nix/store/b'\n", 0),
            2
        );
        assert_eq!(
            count_reclaimed_paths("3 store paths deleted, 1.25 MiB freed\n", "", 0),
            3
        );
        assert_eq!(count_reclaimed_paths("", "", 5), 5);
    }

    #[test]
    fn parses_reclaimed_bytes_across_binary_and_decimal_units() {
        assert_eq!(
            parse_reclaimed_bytes("0 store paths deleted, 0.00 MiB freed\n", ""),
            Some(0)
        );
        assert_eq!(
            parse_reclaimed_bytes("1 store path deleted, 512 B freed\n", ""),
            Some(512)
        );
        assert_eq!(
            parse_reclaimed_bytes("1 store paths deleted, 4096 bytes freed\n", ""),
            Some(4096)
        );
        assert_eq!(
            parse_reclaimed_bytes("2 store paths deleted, 2.00 KiB freed\n", ""),
            Some(2048)
        );
        assert_eq!(
            parse_reclaimed_bytes("3 store paths deleted, 1.25 MiB freed\n", ""),
            Some(1_310_720)
        );
        assert_eq!(
            parse_reclaimed_bytes("", "4 store paths deleted, 1.50 GiB freed\n"),
            Some(1_610_612_736)
        );
        assert_eq!(
            parse_reclaimed_bytes("5 store paths deleted, 2.50 TiB freed\n", ""),
            Some(2_748_779_069_440)
        );
        // Decimal SI units
        assert_eq!(
            parse_reclaimed_bytes("1 store paths deleted, 1.5 kB freed\n", ""),
            Some(1_500)
        );
        assert_eq!(
            parse_reclaimed_bytes("1 store paths deleted, 2.5 KB freed\n", ""),
            Some(2_500)
        );
        assert_eq!(
            parse_reclaimed_bytes("1 store paths deleted, 3.25 MB freed\n", ""),
            Some(3_250_000)
        );
        assert_eq!(
            parse_reclaimed_bytes("1 store paths deleted, 1.50 GB freed\n", ""),
            Some(1_500_000_000)
        );
        assert_eq!(
            parse_reclaimed_bytes("1 store paths deleted, 2.0 TB freed\n", ""),
            Some(2_000_000_000_000)
        );
        // Missing or unrecognized summary returns None
        assert_eq!(parse_reclaimed_bytes("", ""), None);
        assert_eq!(
            parse_reclaimed_bytes("deleting '/nix/store/abc'\n", ""),
            None
        );
        assert_eq!(
            parse_reclaimed_bytes("1 store paths deleted, 5.00 Frobs freed\n", ""),
            None
        );
    }

    #[test]
    fn resolves_reclaimed_bytes_for_zero_parsed_and_fallback_cases() {
        // Zero deleted paths immediately reports 0 without using fallback delta.
        assert_eq!(
            resolve_reclaimed_bytes(
                "0 store paths deleted, 99.00 MiB freed\n",
                "",
                0,
                Some(100),
                Some(5000),
            ),
            0
        );
        // Parsed Nix summary takes precedence over disk_free_bytes delta.
        assert_eq!(
            resolve_reclaimed_bytes(
                "1 store paths deleted, 2.00 KiB freed\n",
                "",
                1,
                Some(1000),
                Some(9000),
            ),
            2048
        );
        // Missing byte summary falls back to O(1) disk_free_bytes delta.
        assert_eq!(
            resolve_reclaimed_bytes(
                "",
                "deleting '/nix/store/a'\n",
                1,
                Some(10_000),
                Some(14_096),
            ),
            4096
        );
        // Saturates to 0 if free space decreased due to concurrent disk activity.
        assert_eq!(
            resolve_reclaimed_bytes("", "", 1, Some(14_096), Some(10_000)),
            0
        );
        // Missing disk_free_bytes returns 0 cleanly.
        assert_eq!(resolve_reclaimed_bytes("", "", 1, None, Some(10_000)), 0);
    }

    #[test]
    fn sweeps_many_stale_gcroots_and_profile_links_without_touching_live_roots() {
        let tmp = tempfile::tempdir().unwrap();
        let gcroots = tmp.path().join("gcroots");
        let live_repo = tmp.path().join("live-repo");
        fs::create_dir_all(&gcroots).unwrap();
        fs::create_dir_all(&live_repo).unwrap();

        // Seed 5 live roots with multiple profile link generations.
        for i in 0..5 {
            let stem = format!("aaaa0000000{i}-default");
            fs::write(
                gcroots.join(format!("{stem}.origin")),
                format!("{}\n", live_repo.display()),
            )
            .unwrap();
            symlink("/nix/store/live", gcroots.join(&stem)).unwrap();
            symlink("/nix/store/live", gcroots.join(format!("{stem}-1-link"))).unwrap();
        }

        // Seed a live root whose stem shares a hyphenated prefix with a stale stem.
        let stale_prefix_stem = "cccc00000000-dev";
        let live_longer_stem = "cccc00000000-dev-extra";
        fs::write(
            gcroots.join(format!("{stale_prefix_stem}.origin")),
            format!("{}\n", tmp.path().join("gone-prefix").display()),
        )
        .unwrap();
        symlink("/nix/store/dead", gcroots.join(stale_prefix_stem)).unwrap();
        symlink(
            "/nix/store/dead",
            gcroots.join(format!("{stale_prefix_stem}-1-link")),
        )
        .unwrap();
        fs::write(
            gcroots.join(format!("{live_longer_stem}.origin")),
            format!("{}\n", live_repo.display()),
        )
        .unwrap();
        symlink("/nix/store/live", gcroots.join(live_longer_stem)).unwrap();

        // Seed 100 stale roots, each with an .origin file and 3 profile links.
        for i in 0..100 {
            let stem = format!("bbbb{i:08}-shell");
            let dead_repo = tmp.path().join(format!("dead-repo-{i}"));
            fs::write(
                gcroots.join(format!("{stem}.origin")),
                format!("{}\n", dead_repo.display()),
            )
            .unwrap();
            symlink("/nix/store/dead", gcroots.join(&stem)).unwrap();
            symlink("/nix/store/dead", gcroots.join(format!("{stem}-1-link"))).unwrap();
            symlink("/nix/store/dead", gcroots.join(format!("{stem}-2-link"))).unwrap();
        }

        let removed = sweep_stale_gcroots(&gcroots, false);
        assert_eq!(removed.len(), 101);

        // All stale .origin files and profile links must be gone.
        assert!(!gcroots.join(format!("{stale_prefix_stem}.origin")).exists());
        assert!(fs::symlink_metadata(gcroots.join(stale_prefix_stem)).is_err());
        assert!(fs::symlink_metadata(gcroots.join(format!("{stale_prefix_stem}-1-link"))).is_err());
        for i in 0..100 {
            let stem = format!("bbbb{i:08}-shell");
            assert!(!gcroots.join(format!("{stem}.origin")).exists());
            assert!(fs::symlink_metadata(gcroots.join(&stem)).is_err());
            assert!(fs::symlink_metadata(gcroots.join(format!("{stem}-1-link"))).is_err());
            assert!(fs::symlink_metadata(gcroots.join(format!("{stem}-2-link"))).is_err());
        }

        // All live roots (including the longer-prefix one) must remain intact.
        assert!(gcroots.join(format!("{live_longer_stem}.origin")).exists());
        assert!(fs::symlink_metadata(gcroots.join(live_longer_stem)).is_ok());
        for i in 0..5 {
            let stem = format!("aaaa0000000{i}-default");
            assert!(gcroots.join(format!("{stem}.origin")).exists());
            assert!(fs::symlink_metadata(gcroots.join(&stem)).is_ok());
            assert!(fs::symlink_metadata(gcroots.join(format!("{stem}-1-link"))).is_ok());
        }
    }
}
