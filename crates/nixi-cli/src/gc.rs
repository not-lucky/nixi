//! Safe flake-aware Nix store garbage collection (`nixi gc [--keep-flake <ref>...] [--dry-run] [--json] [--verbose]`).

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
#[must_use]
pub fn sweep_stale_gcroots(gcroots_dir: &Path, dry_run: bool) -> Vec<String> {
    let Ok(entries) = fs::read_dir(gcroots_dir) else {
        return Vec::new();
    };
    let mut stale_stems = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(stem) = name.strip_suffix(".origin") else {
            continue;
        };
        let Ok(origin_raw) = fs::read_to_string(&path) else {
            continue;
        };
        let origin_path = Path::new(origin_raw.trim());
        if origin_path.is_dir() {
            continue;
        }
        stale_stems.push(stem.to_string());
        if !dry_run {
            let _ = fs::remove_file(&path);
            remove_profile_links_for_stem(gcroots_dir, stem);
        }
    }
    stale_stems.sort();
    stale_stems
}

fn remove_profile_links_for_stem(gcroots_dir: &Path, stem: &str) {
    let prefix = format!("{stem}-");
    let Ok(entries) = fs::read_dir(gcroots_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if name == stem || name.starts_with(&prefix) {
            let _ = fs::remove_file(entry.path());
        }
    }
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
            if let Some(prefix) = trimmed.strip_suffix(" store paths deleted,")
                && let Ok(n) = prefix.trim().parse::<usize>()
            {
                return n;
            }
            if let Some((before, _)) = trimmed.split_once(" store paths deleted,")
                && let Ok(n) = before.trim().parse::<usize>()
            {
                return n;
            }
        }
    }
    if deleting_lines > 0 {
        deleting_lines
    } else {
        fallback_delta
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
            for flake_ref in &effective_keep {
                let (stem, origin_dir) = gcroot_stem(flake_ref, &cwd);
                let profile_path = gcroots_dir.join(&stem);
                let mut cmd = Command::new(&current_exe);
                cmd.args([
                    OsString::from("nix"),
                    OsString::from("develop"),
                    OsString::from(flake_ref),
                    OsString::from("--profile"),
                    profile_path.as_os_str().to_os_string(),
                    OsString::from("--command"),
                    OsString::from("true"),
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(if args.json {
                    Stdio::piped()
                } else {
                    Stdio::inherit()
                });
                let output = cmd.output().map_err(|e| {
                    NixiError::general(format!("failed to pin GC root for '{flake_ref}'"))
                        .with_detail(e.to_string())
                })?;
                if !output.status.success() {
                    if args.json && !output.stderr.is_empty() {
                        let _ = stderr.write_all(&output.stderr);
                    }
                    return Err(NixiError::general(format!(
                        "failed to pin GC root for '{flake_ref}' (aborting GC to protect active devShells)"
                    )));
                }
                if let Some(dir) = origin_dir {
                    let origin_file = gcroots_dir.join(format!("{stem}.origin"));
                    let content = format!("{}\n", dir.display());
                    let _ = atomic_write_file(&origin_file, content.as_bytes(), 0o600, false);
                }
                if !args.json {
                    let _ = writeln_pipe_safe(
                        stdout,
                        &format!(
                            "Pinned GC root '{}' -> {}",
                            flake_ref,
                            profile_path.display()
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

    let store_before = dir_size_bytes(&paths.store_dir());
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

    let store_after = dir_size_bytes(&paths.store_dir());
    let entries_after = count_dir_entries(&paths.store_dir());
    let freed = store_before.saturating_sub(store_after);
    let reclaimed_paths = count_reclaimed_paths(
        &filtered_out,
        &filtered_err,
        entries_before.saturating_sub(entries_after),
    );
    let free_bytes = disk_free_bytes(paths.root()).ok();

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
}
