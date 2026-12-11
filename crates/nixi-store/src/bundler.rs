//! Drop-in upgraded `nix bundle` bundler: default `--bundler` injection, `mkShell` capture &
//! sanitization, single-file bundle format (SquashFS-zstd / tar-gzip), and content-addressed
//! shared CAS deduplication (`specs/08-bundler.md`).

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use flate2::Compression;
use flate2::write::GzEncoder;
use nixi_core::error::{NixiError, Result};
use nixi_core::nixbase32::{hex_decode, hex_encode};
use nixi_platform::fs::{atomic_write_file, ensure_dir_with_mode};
use nixi_platform::locks::{DEFAULT_LOCK_TIMEOUT, FileLock};
use sha2::{Digest, Sha256};

use crate::archive::{ExtractLimits, extract_tar_gz_hardened};
use crate::narinfo::constant_time_eq;

/// Fixed 8-byte magic header in the 32-byte bundle EOF trailer (`specs/08` §3).
pub const BUNDLE_TRAILER_MAGIC: &[u8; 8] = b"NIXIBND1";
/// Fixed EOF trailer size in bytes.
pub const BUNDLE_TRAILER_LEN: usize = 32;
const MAX_BUNDLE_MANIFEST_BYTES: usize = 4 * 1024 * 1024;

/// Embedded default bundler flake materialized at `$NIXI_HOME/runtime/current/bundler/flake.nix`
/// (`specs/08` §1).
pub const BUNDLER_FLAKE_NIX: &str = r#"{
  description = "nixi upgraded single-file bundler (App + mkShell, SquashFS-zstd / shared CAS)";

  outputs = { self }: {
    bundlers.x86_64-linux.default = drv: drv;
    bundlers.aarch64-linux.default = drv: drv;
  };
}
"#;

/// Ephemeral host environment variables stripped/guarded when capturing `mkShell` `dev-env.sh`
/// (`specs/08` §2).
const SANITIZED_HOST_VARS: [&str; 9] = [
    "TMPDIR",
    "TEMP",
    "HOME",
    "PWD",
    "NIX_BUILD_TOP",
    "SHLVL",
    "SHELL",
    "USER",
    "LOGNAME",
];

/// Archive payload encoding embedded inside a single-file `nixi` bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BundleArchiveFormat {
    /// Canonical zero-extract SquashFS with zstd compression (`mksquashfs -comp zstd`).
    SquashFsZstd,
    /// Universal pure-Rust tar+gzip fallback when `mksquashfs` is not installed.
    TarGz,
}

impl BundleArchiveFormat {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SquashFsZstd => "squashfs-zstd",
            Self::TarGz => "tar-gzip",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "squashfs-zstd" => Ok(Self::SquashFsZstd),
            "tar-gzip" => Ok(Self::TarGz),
            other => Err(NixiError::security(format!(
                "unsupported bundle archive format '{other}'"
            ))),
        }
    }
}

/// Runtime launch mode recorded in the bundle manifest (`specs/08` §2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BundleMode {
    /// Standard application binary (path relative to `/nix/store/`, e.g. `<hash>-hello/bin/hello`).
    App { entrypoint: String },
    /// `mkShell` / `devShell` dual-mode environment (interactive or `./bundle -- <cmd>`).
    DevShell {
        dev_env_path: String,
        bash_path: String,
    },
}

/// Single store path entry in [`BundleManifest`] with its deterministic tree SHA-256 digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleStoreEntry {
    pub name: String,
    pub sha256: [u8; 32],
}

/// Parsed 32-byte EOF bundle trailer (`specs/08` §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BundleTrailer {
    pub manifest_offset: u64,
    pub manifest_len: u64,
    pub archive_offset: u64,
}

/// Self-describing bundle manifest embedded before the 32-byte EOF trailer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleManifest {
    pub format_version: u32,
    pub archive_format: BundleArchiveFormat,
    pub archive_offset: u64,
    pub archive_len: u64,
    pub mode: BundleMode,
    pub store_paths: Vec<BundleStoreEntry>,
}

/// Summary of content-addressed CAS materialization (`specs/08` §4 Tier 2).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CasMaterializeReport {
    pub cache_hits: usize,
    pub extracted: usize,
}

/// Inspects `argv` for a `nix bundle` invocation (stopping at `--`) and injects
/// `--bundler path:<bundler_dir>` immediately after `bundle` iff the user did NOT already pass
/// `--bundler` or `--bundler=...` (`specs/08` §1).
///
/// Returns `Some(rewritten_argv)` if injection occurred, or `None` if `argv` should be left untouched.
#[must_use]
pub fn inject_default_bundler_arg(
    cmd_name: &str,
    argv: &[OsString],
    bundler_dir: &Path,
) -> Option<Vec<OsString>> {
    if cmd_name != "nix" {
        return None;
    }

    let mut bundle_idx: Option<usize> = None;
    let mut i = 1usize;
    while i < argv.len() {
        let s = argv[i].to_string_lossy();
        if s == "--" {
            break;
        }
        if s == "--option" {
            i += 3;
            continue;
        }
        if matches!(
            s.as_ref(),
            "-I" | "--store"
                | "--eval-store"
                | "--extra-experimental-features"
                | "--experimental-features"
                | "--file"
                | "-f"
        ) {
            i += 2;
            continue;
        }
        if s.starts_with('-') {
            i += 1;
            continue;
        }
        if s == "bundle" {
            bundle_idx = Some(i);
        }
        break;
    }

    let b_idx = bundle_idx?;

    // Check if `--bundler` or `--bundler=...` already appears before `--`.
    for raw in argv.iter().skip(b_idx + 1) {
        let s = raw.to_string_lossy();
        if s == "--" {
            break;
        }
        if s == "--bundler" || s.starts_with("--bundler=") {
            return None;
        }
    }

    let mut out = Vec::with_capacity(argv.len() + 2);
    out.extend_from_slice(&argv[..=b_idx]);
    out.push(OsString::from("--bundler"));
    out.push(OsString::from(format!("path:{}", bundler_dir.display())));
    out.extend_from_slice(&argv[b_idx + 1..]);
    Some(out)
}

/// Sanitizes captured `nix print-dev-env` output by stripping/guarding ephemeral host variables
/// (`TMPDIR`, `TEMP`, `HOME`, `PWD`, `NIX_BUILD_TOP`, `SHLVL`, `SHELL`, `USER`, `LOGNAME`) so
/// bundled `mkShell` environments inherit the target host's runtime environment (`specs/08` §2).
#[must_use]
pub fn sanitize_dev_env_script(raw_dev_env: &str) -> String {
    let mut out = String::with_capacity(raw_dev_env.len());
    for line in raw_dev_env.lines() {
        if is_sanitized_host_var_line(line.trim_start()) {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// Zero-allocation check for assignments or `unset` targeting ephemeral host variables.
fn is_sanitized_host_var_line(trimmed: &str) -> bool {
    if let Some(rest) = trimmed.strip_prefix("unset ") {
        return SANITIZED_HOST_VARS.iter().any(|var| rest.starts_with(var));
    }
    let after_kw = trimmed
        .strip_prefix("export ")
        .or_else(|| trimmed.strip_prefix("declare -x "))
        .or_else(|| trimmed.strip_prefix("declare -- "))
        .unwrap_or(trimmed);
    SANITIZED_HOST_VARS.iter().any(|var| {
        after_kw
            .strip_prefix(var)
            .is_some_and(|tail| tail.starts_with('='))
    })
}

/// Scans raw bytes (e.g., `dev-env.sh` or `shellHook`) for all `/nix/store/<32-nixbase32>-<name>`
/// store path basenames (`specs/08` §2).
#[must_use]
pub fn scan_store_references(bytes: &[u8]) -> BTreeSet<String> {
    const PREFIX: &[u8] = b"/nix/store/";
    let mut refs = BTreeSet::new();
    let mut i = 0usize;
    while i + PREFIX.len() + 34 <= bytes.len() {
        let search_end = bytes.len() - (PREFIX.len() + 33);
        let Some(rel) = bytes[i..search_end].iter().position(|&b| b == b'/') else {
            break;
        };
        i += rel;
        if &bytes[i..i + PREFIX.len()] == PREFIX {
            let start = i + PREFIX.len();
            let hash_slice = &bytes[start..start + 32];
            let hash_ok = hash_slice.iter().all(|&b| {
                matches!(b, b'0'..=b'9' | b'a'..=b'z') && !matches!(b, b'e' | b'o' | b'u' | b't')
            });
            if hash_ok && bytes[start + 32] == b'-' {
                let mut end = start + 33;
                while end < bytes.len()
                    && matches!(
                        bytes[end],
                        b'0'..=b'9' | b'a'..=b'z' | b'A'..=b'Z' | b'+' | b'-' | b'.' | b'_' | b'?' | b'='
                    )
                {
                    end += 1;
                }
                if end > start + 33
                    && let Ok(name) = std::str::from_utf8(&bytes[start..end])
                {
                    refs.insert(name.to_string());
                }
                i = end;
                continue;
            }
        }
        i += 1;
    }
    refs
}

/// Computes a deterministic SHA-256 digest over a store path (regular file, symlink, or sorted
/// directory tree) for content-addressed CAS integrity verification (`specs/08` §4).
pub fn hash_store_path_tree(path: &Path) -> Result<[u8; 32]> {
    let mut hasher = Sha256::new();
    hash_node(path, Path::new(""), &mut hasher)?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&hasher.finalize());
    Ok(out)
}

fn hash_node(abs: &Path, rel: &Path, hasher: &mut Sha256) -> Result<()> {
    let meta = fs::symlink_metadata(abs).map_err(|e| {
        NixiError::general(format!(
            "failed to stat store path '{}': {e}",
            abs.display()
        ))
    })?;
    hasher.update(rel.to_string_lossy().as_bytes());
    hasher.update([0u8]);

    if meta.file_type().is_symlink() {
        hasher.update(b"L");
        let target = fs::read_link(abs).map_err(|e| {
            NixiError::general(format!("failed to read symlink '{}': {e}", abs.display()))
        })?;
        hasher.update(target.to_string_lossy().as_bytes());
        hasher.update([0u8]);
    } else if meta.is_file() {
        hasher.update(b"F");
        let exec = u8::from((meta.permissions().mode() & 0o111) != 0);
        hasher.update([exec]);
        let mut f = File::open(abs)
            .map_err(|e| NixiError::general(format!("failed to open '{}': {e}", abs.display())))?;
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = f
                .read(&mut buf)
                .map_err(|e| NixiError::general(format!("read failed: {e}")))?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
    } else if meta.is_dir() {
        hasher.update(b"D");
        let mut entries: Vec<_> = fs::read_dir(abs)
            .map_err(|e| {
                NixiError::general(format!("failed to read dir '{}': {e}", abs.display()))
            })?
            .flatten()
            .collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let child_rel = rel.join(entry.file_name());
            hash_node(&entry.path(), &child_rel, hasher)?;
        }
    }
    Ok(())
}

/// Assembles a standalone single-file executable bundle (`specs/08` §3):
/// `[launcher stub][archive][JSON manifest][32-byte trailer]`.
pub fn build_single_file_bundle(
    launcher_stub: &Path,
    store_root: &Path,
    store_path_names: &[String],
    mode: BundleMode,
    output_path: &Path,
) -> Result<BundleManifest> {
    if store_path_names.is_empty() {
        return Err(NixiError::usage(
            "cannot build bundle with zero store paths",
        ));
    }

    let mut entries = Vec::with_capacity(store_path_names.len());
    for name in store_path_names {
        validate_store_basename(name)?;
        let full = store_root.join(name);
        if fs::symlink_metadata(&full).is_err() {
            return Err(NixiError::general(format!(
                "store path '{}' does not exist in '{}'",
                name,
                store_root.display()
            )));
        }
        let sha256 = hash_store_path_tree(&full)?;
        entries.push(BundleStoreEntry {
            name: name.clone(),
            sha256,
        });
    }

    let stub_bytes = fs::read(launcher_stub).map_err(|e| {
        NixiError::general(format!(
            "failed to read bundle launcher stub '{}': {e}",
            launcher_stub.display()
        ))
    })?;
    let archive_offset = stub_bytes.len() as u64;

    // Prefer SquashFS-zstd when `mksquashfs` is available; fall back to pure-Rust tar+gzip.
    let (archive_format, archive_bytes) = build_bundle_archive(store_root, store_path_names)?;
    let archive_len = archive_bytes.len() as u64;

    let manifest = BundleManifest {
        format_version: 1,
        archive_format,
        archive_offset,
        archive_len,
        mode,
        store_paths: entries,
    };
    let manifest_json = render_manifest_json(&manifest);
    let manifest_offset = archive_offset + archive_len;
    let manifest_len = manifest_json.len() as u64;

    let mut trailer = [0u8; BUNDLE_TRAILER_LEN];
    trailer[0..8].copy_from_slice(BUNDLE_TRAILER_MAGIC);
    trailer[8..16].copy_from_slice(&manifest_offset.to_le_bytes());
    trailer[16..24].copy_from_slice(&manifest_len.to_le_bytes());
    trailer[24..32].copy_from_slice(&archive_offset.to_le_bytes());

    let mut combined =
        Vec::with_capacity(stub_bytes.len() + archive_bytes.len() + manifest_json.len() + 32);
    combined.extend_from_slice(&stub_bytes);
    combined.extend_from_slice(&archive_bytes);
    combined.extend_from_slice(manifest_json.as_bytes());
    combined.extend_from_slice(&trailer);

    atomic_write_file(output_path, &combined, 0o755, false).map_err(|e| {
        NixiError::general(format!(
            "failed to write single-file bundle '{}': {e}",
            output_path.display()
        ))
    })?;

    Ok(manifest)
}

fn build_bundle_archive(
    store_root: &Path,
    store_path_names: &[String],
) -> Result<(BundleArchiveFormat, Vec<u8>)> {
    // Check if `mksquashfs` is available on PATH to emit canonical SquashFS-zstd (`specs/08` §3).
    if let Ok(status) = Command::new("mksquashfs").arg("-version").output()
        && status.status.success()
    {
        let tmp_out = store_root
            .parent()
            .unwrap_or(store_root)
            .join(format!(".nixi-sqfs-{}.img", std::process::id()));
        let _ = fs::remove_file(&tmp_out);
        let mut cmd = Command::new("mksquashfs");
        for name in store_path_names {
            cmd.arg(store_root.join(name));
        }
        cmd.arg(&tmp_out)
            .args(["-comp", "zstd", "-noappend", "-quiet", "-keep-as-directory"]);
        if let Ok(out) = cmd.output()
            && out.status.success()
            && let Ok(bytes) = fs::read(&tmp_out)
        {
            let _ = fs::remove_file(&tmp_out);
            return Ok((BundleArchiveFormat::SquashFsZstd, bytes));
        }
        let _ = fs::remove_file(&tmp_out);
    }

    // Universal pure-Rust tar+gzip fallback (zero external binary requirement).
    let enc = GzEncoder::new(Vec::new(), Compression::fast());
    let mut tar = tar::Builder::new(enc);
    tar.follow_symlinks(false);
    for name in store_path_names {
        let src = store_root.join(name);
        let meta = fs::symlink_metadata(&src)
            .map_err(|e| NixiError::general(format!("failed to stat '{}': {e}", src.display())))?;
        if meta.is_dir() {
            tar.append_dir_all(name, &src).map_err(|e| {
                NixiError::general(format!("failed to archive dir '{}': {e}", src.display()))
            })?;
        } else {
            tar.append_path_with_name(&src, name).map_err(|e| {
                NixiError::general(format!("failed to archive '{}': {e}", src.display()))
            })?;
        }
    }
    let enc = tar
        .into_inner()
        .map_err(|e| NixiError::general(format!("tar finalize failed: {e}")))?;
    let gz_bytes = enc
        .finish()
        .map_err(|e| NixiError::general(format!("gzip finalize failed: {e}")))?;
    Ok((BundleArchiveFormat::TarGz, gz_bytes))
}

/// Fast O(1) check for a `NIXIBND1` 32-byte EOF trailer on `exe_path`.
///
/// Returns `Ok(None)` immediately (`<0.05ms`) for normal `nixi` binaries without a bundle trailer.
pub fn read_bundle_manifest(exe_path: &Path) -> Result<Option<(BundleTrailer, BundleManifest)>> {
    let mut f = File::open(exe_path).map_err(|e| {
        NixiError::general(format!(
            "failed to open executable '{}': {e}",
            exe_path.display()
        ))
    })?;
    let file_len = f
        .metadata()
        .map_err(|e| NixiError::general(format!("failed to stat executable: {e}")))?
        .len();
    if file_len < BUNDLE_TRAILER_LEN as u64 {
        return Ok(None);
    }

    f.seek(SeekFrom::End(-(BUNDLE_TRAILER_LEN as i64)))
        .map_err(|e| NixiError::general(format!("bundle trailer seek failed: {e}")))?;
    let mut trailer_buf = [0u8; BUNDLE_TRAILER_LEN];
    f.read_exact(&mut trailer_buf)
        .map_err(|e| NixiError::general(format!("bundle trailer read failed: {e}")))?;

    if &trailer_buf[0..8] != BUNDLE_TRAILER_MAGIC {
        return Ok(None);
    }

    let manifest_offset = u64::from_le_bytes(
        trailer_buf[8..16]
            .try_into()
            .map_err(|_| NixiError::security("trailer slice error"))?,
    );
    let manifest_len = u64::from_le_bytes(
        trailer_buf[16..24]
            .try_into()
            .map_err(|_| NixiError::security("trailer slice error"))?,
    );
    let archive_offset = u64::from_le_bytes(
        trailer_buf[24..32]
            .try_into()
            .map_err(|_| NixiError::security("trailer slice error"))?,
    );

    if manifest_len == 0
        || manifest_len > MAX_BUNDLE_MANIFEST_BYTES as u64
        || manifest_offset.saturating_add(manifest_len) > file_len - BUNDLE_TRAILER_LEN as u64
    {
        return Err(NixiError::security("corrupted bundle manifest bounds"));
    }

    f.seek(SeekFrom::Start(manifest_offset))
        .map_err(|e| NixiError::general(format!("manifest seek failed: {e}")))?;
    let len_usize = usize::try_from(manifest_len)
        .map_err(|_| NixiError::security("manifest length overflow"))?;
    let mut manifest_bytes = vec![0u8; len_usize];
    f.read_exact(&mut manifest_bytes)
        .map_err(|e| NixiError::general(format!("manifest read failed: {e}")))?;
    let manifest_str = std::str::from_utf8(&manifest_bytes)
        .map_err(|_| NixiError::security("bundle manifest is not valid UTF-8"))?;
    let manifest = parse_manifest_json(manifest_str)?;

    Ok(Some((
        BundleTrailer {
            manifest_offset,
            manifest_len,
            archive_offset,
        },
        manifest,
    )))
}

/// Resolves the shared content-addressed bundle CAS directory (`specs/08` §4 Tier 2):
/// - `$NIXI_HOME/cache/bundles/store` when `NIXI_HOME` is set or `$HOME/.nixi` exists.
/// - `~/.cache/nixi-bundles/store` on standalone target hosts where `nixi` is not installed.
pub fn resolve_bundle_cas_dir(
    nixi_home_env: Option<&Path>,
    home_dir: Option<&Path>,
) -> Result<PathBuf> {
    if let Some(nh) = nixi_home_env {
        return Ok(nh.join("cache").join("bundles").join("store"));
    }
    let home = home_dir.ok_or_else(|| {
        NixiError::general("HOME is not set; cannot locate bundle CAS cache directory")
    })?;
    let dot_nixi = home.join(".nixi");
    if dot_nixi.is_dir() {
        return Ok(dot_nixi.join("cache").join("bundles").join("store"));
    }
    Ok(home.join(".cache").join("nixi-bundles").join("store"))
}

/// Materializes all store paths from a bundle into the shared content-addressed CAS directory
/// (`specs/08` §4 Tier 2), reusing already-cached paths lock-free and verifying per-path SHA-256
/// digests before atomic `rename(2)` into place.
pub fn materialize_bundle_to_cas(
    bundle_exe: &Path,
    manifest: &BundleManifest,
    cas_dir: &Path,
) -> Result<CasMaterializeReport> {
    ensure_dir_with_mode(cas_dir, 0o755).map_err(|e| {
        NixiError::general(format!(
            "failed to create bundle CAS dir '{}': {e}",
            cas_dir.display()
        ))
    })?;

    let mut report = CasMaterializeReport::default();
    let mut missing: Vec<&BundleStoreEntry> = Vec::new();
    for entry in &manifest.store_paths {
        validate_store_basename(&entry.name)?;
        if cas_dir.join(&entry.name).exists() {
            report.cache_hits += 1;
        } else {
            missing.push(entry);
        }
    }

    if missing.is_empty() {
        return Ok(report);
    }

    // Extract bundle archive into a private 0700 sibling staging directory on the CAS filesystem.
    let staging_root = cas_dir.join(format!(".staging-bundle-{}", std::process::id()));
    let _ = fs::remove_dir_all(&staging_root);
    ensure_dir_with_mode(&staging_root, 0o700).map_err(|e| {
        NixiError::general(format!(
            "failed to create bundle staging dir '{}': {e}",
            staging_root.display()
        ))
    })?;

    let extract_res = extract_bundle_archive(bundle_exe, manifest, &staging_root);
    if let Err(e) = extract_res {
        let _ = fs::remove_dir_all(&staging_root);
        return Err(e);
    }

    for entry in missing {
        let lock_path = cas_dir.join(format!(".{}.lock", entry.name));
        let _lock = FileLock::acquire(&lock_path, DEFAULT_LOCK_TIMEOUT, || {})?;
        let dest = cas_dir.join(&entry.name);
        if dest.exists() {
            report.cache_hits += 1;
            continue;
        }

        let staged_entry = staging_root.join(&entry.name);
        if fs::symlink_metadata(&staged_entry).is_err() {
            let _ = fs::remove_dir_all(&staging_root);
            return Err(NixiError::security(format!(
                "bundle archive missing manifest store path '{}'",
                entry.name
            )));
        }

        let actual_sha = hash_store_path_tree(&staged_entry)?;
        if !constant_time_eq(&actual_sha, &entry.sha256) {
            let _ = fs::remove_dir_all(&staging_root);
            return Err(NixiError::security(format!(
                "bundle store path '{}' failed SHA-256 verification",
                entry.name
            )));
        }

        fs::rename(&staged_entry, &dest).map_err(|e| {
            NixiError::general(format!(
                "failed to install CAS store path '{}': {e}",
                dest.display()
            ))
        })?;
        report.extracted += 1;
    }

    let _ = fs::remove_dir_all(&staging_root);
    Ok(report)
}

fn extract_bundle_archive(
    bundle_exe: &Path,
    manifest: &BundleManifest,
    dest_dir: &Path,
) -> Result<()> {
    let mut f = File::open(bundle_exe)
        .map_err(|e| NixiError::general(format!("failed to open bundle: {e}")))?;
    f.seek(SeekFrom::Start(manifest.archive_offset))
        .map_err(|e| NixiError::general(format!("bundle archive seek failed: {e}")))?;

    match manifest.archive_format {
        BundleArchiveFormat::TarGz => {
            let limited = f.take(manifest.archive_len);
            extract_tar_gz_hardened(limited, dest_dir, ExtractLimits::default()).map(|_| ())
        }
        BundleArchiveFormat::SquashFsZstd => {
            // Write SquashFS slice to a temp file and invoke `unsquashfs` when falling back to CAS.
            let img_path = dest_dir.join(".bundle.sqfs");
            let mut img = File::create(&img_path)
                .map_err(|e| NixiError::general(format!("failed to stage sqfs image: {e}")))?;
            let mut limited = f.take(manifest.archive_len);
            std::io::copy(&mut limited, &mut img)
                .map_err(|e| NixiError::general(format!("failed to copy sqfs image: {e}")))?;
            drop(img);

            let out = Command::new("unsquashfs")
                .args(["-f", "-no-progress", "-d"])
                .arg(dest_dir)
                .arg(&img_path)
                .output()
                .map_err(|e| {
                    NixiError::general(format!(
                        "unsquashfs unavailable for SquashFS CAS extraction: {e}"
                    ))
                })?;
            let _ = fs::remove_file(&img_path);
            if !out.status.success() {
                return Err(NixiError::general(format!(
                    "unsquashfs failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                )));
            }
            Ok(())
        }
    }
}

fn validate_store_basename(name: &str) -> Result<()> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        return Err(NixiError::security(format!(
            "invalid store path basename in bundle manifest: '{name}'"
        )));
    }
    Ok(())
}

fn render_manifest_json(m: &BundleManifest) -> String {
    let mut s = String::new();
    s.push_str("{\n");
    s.push_str(&format!("  \"format_version\": {},\n", m.format_version));
    s.push_str(&format!(
        "  \"archive_format\": \"{}\",\n",
        m.archive_format.as_str()
    ));
    s.push_str(&format!("  \"archive_offset\": {},\n", m.archive_offset));
    s.push_str(&format!("  \"archive_len\": {},\n", m.archive_len));
    match &m.mode {
        BundleMode::App { entrypoint } => {
            s.push_str("  \"mode\": \"app\",\n");
            s.push_str(&format!(
                "  \"entrypoint\": \"{}\",\n",
                escape_json_str(entrypoint)
            ));
        }
        BundleMode::DevShell {
            dev_env_path,
            bash_path,
        } => {
            s.push_str("  \"mode\": \"devshell\",\n");
            s.push_str(&format!(
                "  \"dev_env_path\": \"{}\",\n",
                escape_json_str(dev_env_path)
            ));
            s.push_str(&format!(
                "  \"bash_path\": \"{}\",\n",
                escape_json_str(bash_path)
            ));
        }
    }
    s.push_str("  \"store_paths\": [\n");
    for (i, entry) in m.store_paths.iter().enumerate() {
        let comma = if i + 1 < m.store_paths.len() { "," } else { "" };
        s.push_str(&format!(
            "    {{\"name\": \"{}\", \"sha256\": \"{}\"}}{comma}\n",
            escape_json_str(&entry.name),
            hex_encode(&entry.sha256)
        ));
    }
    s.push_str("  ]\n}\n");
    s
}

fn escape_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

/// Parses the JSON manifest produced by [`render_manifest_json`].
fn parse_manifest_json(input: &str) -> Result<BundleManifest> {
    let mut format_version: Option<u32> = None;
    let mut archive_format: Option<BundleArchiveFormat> = None;
    let mut archive_offset: Option<u64> = None;
    let mut archive_len: Option<u64> = None;
    let mut mode_str: Option<String> = None;
    let mut entrypoint: Option<String> = None;
    let mut dev_env_path: Option<String> = None;
    let mut bash_path: Option<String> = None;
    let mut store_paths: Vec<BundleStoreEntry> = Vec::new();

    for raw in input.lines() {
        let line = raw.trim().trim_end_matches(',');
        if let Some(rest) = line.strip_prefix("\"format_version\":") {
            format_version = rest.trim().parse::<u32>().ok();
        } else if let Some(rest) = line.strip_prefix("\"archive_format\":") {
            archive_format = Some(BundleArchiveFormat::parse(unquote_json(rest.trim())?)?);
        } else if let Some(rest) = line.strip_prefix("\"archive_offset\":") {
            archive_offset = rest.trim().parse::<u64>().ok();
        } else if let Some(rest) = line.strip_prefix("\"archive_len\":") {
            archive_len = rest.trim().parse::<u64>().ok();
        } else if let Some(rest) = line.strip_prefix("\"mode\":") {
            mode_str = Some(unquote_json(rest.trim())?.to_string());
        } else if let Some(rest) = line.strip_prefix("\"entrypoint\":") {
            entrypoint = Some(unquote_json(rest.trim())?.to_string());
        } else if let Some(rest) = line.strip_prefix("\"dev_env_path\":") {
            dev_env_path = Some(unquote_json(rest.trim())?.to_string());
        } else if let Some(rest) = line.strip_prefix("\"bash_path\":") {
            bash_path = Some(unquote_json(rest.trim())?.to_string());
        } else if line.starts_with("{\"name\":") {
            let inner = line.trim_start_matches('{').trim_end_matches('}');
            let (left, right) = inner
                .split_once(", \"sha256\":")
                .ok_or_else(|| NixiError::security("malformed store_paths entry"))?;
            let name = unquote_json(
                left.trim()
                    .strip_prefix("\"name\":")
                    .ok_or_else(|| NixiError::security("missing name in store_paths"))?
                    .trim(),
            )?
            .to_string();
            let sha_hex = unquote_json(right.trim())?;
            let sha_vec = hex_decode(sha_hex)
                .ok_or_else(|| NixiError::security("invalid hex sha256 in bundle manifest"))?;
            if sha_vec.len() != 32 {
                return Err(NixiError::security("bundle manifest sha256 length != 32"));
            }
            let mut sha256 = [0u8; 32];
            sha256.copy_from_slice(&sha_vec);
            store_paths.push(BundleStoreEntry { name, sha256 });
        }
    }

    let mode = match mode_str.as_deref() {
        Some("app") => BundleMode::App {
            entrypoint: entrypoint
                .ok_or_else(|| NixiError::security("bundle manifest missing entrypoint"))?,
        },
        Some("devshell") => BundleMode::DevShell {
            dev_env_path: dev_env_path
                .ok_or_else(|| NixiError::security("bundle manifest missing dev_env_path"))?,
            bash_path: bash_path
                .ok_or_else(|| NixiError::security("bundle manifest missing bash_path"))?,
        },
        _ => return Err(NixiError::security("bundle manifest missing/invalid mode")),
    };

    Ok(BundleManifest {
        format_version: format_version
            .ok_or_else(|| NixiError::security("bundle manifest missing format_version"))?,
        archive_format: archive_format
            .ok_or_else(|| NixiError::security("bundle manifest missing archive_format"))?,
        archive_offset: archive_offset
            .ok_or_else(|| NixiError::security("bundle manifest missing archive_offset"))?,
        archive_len: archive_len
            .ok_or_else(|| NixiError::security("bundle manifest missing archive_len"))?,
        mode,
        store_paths,
    })
}

fn unquote_json(s: &str) -> Result<&str> {
    s.strip_prefix('"')
        .and_then(|r| r.strip_suffix('"'))
        .ok_or_else(|| NixiError::security(format!("expected quoted JSON string, got '{s}'")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os_vec(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn injects_default_bundler_and_preserves_explicit_override() {
        let bundler_dir = Path::new("/home/alice/.nixi/runtime/current/bundler");
        let injected = inject_default_bundler_arg(
            "nix",
            &os_vec(&["nix", "bundle", "nixpkgs#hello"]),
            bundler_dir,
        )
        .unwrap();
        assert_eq!(
            injected,
            os_vec(&[
                "nix",
                "bundle",
                "--bundler",
                "path:/home/alice/.nixi/runtime/current/bundler",
                "nixpkgs#hello"
            ])
        );

        // Explicit --bundler override must be preserved untouched.
        assert!(
            inject_default_bundler_arg(
                "nix",
                &os_vec(&[
                    "nix",
                    "bundle",
                    "--bundler",
                    "github:NixOS/bundlers",
                    "nixpkgs#hello"
                ]),
                bundler_dir,
            )
            .is_none()
        );
        assert!(
            inject_default_bundler_arg(
                "nix",
                &os_vec(&["nix", "build", "nixpkgs#hello"]),
                bundler_dir,
            )
            .is_none()
        );
    }

    #[test]
    fn sanitizes_dev_env_and_scans_store_references() {
        let raw = "\
HOME='/home/builder'\n\
TMPDIR='/tmp/nix-build-1'\n\
PATH='/nix/store/00000000000000000000000000000000-coreutils-9.5/bin:/nix/store/11111111111111111111111111111111-bash-5.2/bin'\n\
export USER='builder'\n\
MY_APP_FLAG='1'\n";
        let clean = sanitize_dev_env_script(raw);
        assert!(!clean.contains("HOME="));
        assert!(!clean.contains("TMPDIR="));
        assert!(!clean.contains("USER="));
        assert!(clean.contains("MY_APP_FLAG='1'"));

        let refs = scan_store_references(clean.as_bytes());
        assert!(refs.contains("00000000000000000000000000000000-coreutils-9.5"));
        assert!(refs.contains("11111111111111111111111111111111-bash-5.2"));
    }

    #[test]
    fn builds_bundle_reads_trailer_and_deduplicates_shared_cas() {
        let dir = tempfile::tempdir().unwrap();
        let stub = dir.path().join("stub");
        fs::write(&stub, b"FAKE_STUB_BINARY").unwrap();

        let store = dir.path().join("store");
        let shared_pkg = store.join("00000000000000000000000000000000-shared-lib");
        let app1_pkg = store.join("11111111111111111111111111111111-app1");
        let app2_pkg = store.join("22222222222222222222222222222222-app2");
        fs::create_dir_all(shared_pkg.join("lib")).unwrap();
        fs::create_dir_all(app1_pkg.join("bin")).unwrap();
        fs::create_dir_all(app2_pkg.join("bin")).unwrap();
        fs::write(shared_pkg.join("lib/libfoo.so"), b"shared-elf").unwrap();
        fs::write(app1_pkg.join("bin/app1"), b"#!/bin/sh\necho app1\n").unwrap();
        fs::write(app2_pkg.join("bin/app2"), b"#!/bin/sh\necho app2\n").unwrap();

        let b1_path = dir.path().join("bundle1");
        let b2_path = dir.path().join("bundle2");

        build_single_file_bundle(
            &stub,
            &store,
            &[
                "00000000000000000000000000000000-shared-lib".to_string(),
                "11111111111111111111111111111111-app1".to_string(),
            ],
            BundleMode::App {
                entrypoint: "11111111111111111111111111111111-app1/bin/app1".to_string(),
            },
            &b1_path,
        )
        .unwrap();

        build_single_file_bundle(
            &stub,
            &store,
            &[
                "00000000000000000000000000000000-shared-lib".to_string(),
                "22222222222222222222222222222222-app2".to_string(),
            ],
            BundleMode::App {
                entrypoint: "22222222222222222222222222222222-app2/bin/app2".to_string(),
            },
            &b2_path,
        )
        .unwrap();

        // Plain stub has no trailer.
        assert!(read_bundle_manifest(&stub).unwrap().is_none());

        let (_, m1) = read_bundle_manifest(&b1_path).unwrap().unwrap();
        let (_, m2) = read_bundle_manifest(&b2_path).unwrap().unwrap();

        let cas = dir.path().join("cas");
        let r1 = materialize_bundle_to_cas(&b1_path, &m1, &cas).unwrap();
        assert_eq!(r1.cache_hits, 0);
        assert_eq!(r1.extracted, 2);

        // Second bundle reuses `shared-lib` directly from CAS without re-extracting!
        let r2 = materialize_bundle_to_cas(&b2_path, &m2, &cas).unwrap();
        assert_eq!(r2.cache_hits, 1);
        assert_eq!(r2.extracted, 1);
    }

    #[test]
    fn sanitize_dev_env_respects_var_boundaries_and_shell_forms() {
        let raw = "\
HOME='/home/builder'\n\
HOME_DIR='/keep/home_dir'\n\
export TMPDIR='/tmp/nix-build'\n\
declare -x SHELL='/bin/sh'\n\
declare -- PWD='/build'\n\
  LOGNAME='builder'\n\
unset USER\n\
USER_AGENT='nixi/0.5'\n\
SHELL_NAME='bash'\n";
        let clean = sanitize_dev_env_script(raw);
        assert!(!clean.contains("HOME='/home/builder'"));
        assert!(!clean.contains("TMPDIR="));
        assert!(!clean.contains("SHELL='/bin/sh'"));
        assert!(!clean.contains("PWD="));
        assert!(!clean.contains("LOGNAME="));
        assert!(!clean.contains("unset USER"));
        assert!(clean.contains("HOME_DIR='/keep/home_dir'"));
        assert!(clean.contains("USER_AGENT='nixi/0.5'"));
        assert!(clean.contains("SHELL_NAME='bash'"));

        // Store reference scanner ignores short hashes and invalid nixbase32 chars (e/o/u/t).
        let refs = scan_store_references(
            b"/nix/store/short-pkg /nix/store/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee-bad /nix/store/0123456789abcdfghijklmnpqrsvwxyz-good-1.0/bin",
        );
        assert_eq!(refs.len(), 1);
        assert!(refs.contains("0123456789abcdfghijklmnpqrsvwxyz-good-1.0"));
    }
}
