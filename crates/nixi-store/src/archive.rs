//! Hardened streaming `.tar.gz` archive extraction (`specs/01-security-and-invariants.md` §3).

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Component, Path, PathBuf};

use flate2::read::GzDecoder;
use nixi_core::error::{NixiError, Result};
use nixi_platform::signals;
use tar::{Archive, EntryType};

/// Default uncompressed byte ceiling per bootstrap archive: 4 GiB (`specs/01` §3.5).
pub const DEFAULT_MAX_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Default maximum entry count per bootstrap archive: 500,000 (`specs/01` §3.5).
pub const DEFAULT_MAX_ENTRIES: usize = 500_000;

/// Streaming decompression and entry-count limits enforced during extraction.
#[derive(Debug, Clone, Copy)]
pub struct ExtractLimits {
    pub max_bytes: u64,
    pub max_entries: usize,
}

impl Default for ExtractLimits {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_BYTES,
            max_entries: DEFAULT_MAX_ENTRIES,
        }
    }
}

/// RAII guard that removes a staging directory on drop unless disarmed after atomic rename.
pub struct StagingGuard {
    path: Option<PathBuf>,
}

impl StagingGuard {
    /// Wraps `path` so it is deleted automatically if extraction fails or is interrupted.
    #[must_use]
    pub fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    /// Disarms automatic cleanup after the staging directory has been atomically renamed.
    pub fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for StagingGuard {
    fn drop(&mut self) {
        if let Some(dir) = self.path.take() {
            // Ensure owner-writable permissions before removal in case any subdir was chmodded.
            let _ = make_tree_removable(&dir);
            let _ = fs::remove_dir_all(&dir);
        }
    }
}

fn make_tree_removable(dir: &Path) -> io::Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                let _ = make_tree_removable(&p);
            }
        }
    }
    Ok(())
}

/// Byte-counting stream wrapper that aborts decompression immediately if `max_bytes` is exceeded.
struct LimitedReader<R> {
    inner: R,
    read_bytes: u64,
    max_bytes: u64,
    exceeded: bool,
}

impl<R: Read> LimitedReader<R> {
    fn new(inner: R, max_bytes: u64) -> Self {
        Self {
            inner,
            read_bytes: 0,
            max_bytes,
            exceeded: false,
        }
    }
}

impl<R: Read> Read for LimitedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if signals::is_interrupted() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "interrupted by signal during extraction",
            ));
        }
        let n = self.inner.read(buf)?;
        self.read_bytes = self.read_bytes.saturating_add(n as u64);
        if self.read_bytes > self.max_bytes {
            self.exceeded = true;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "decompression bomb limit exceeded",
            ));
        }
        Ok(n)
    }
}

/// Validates and normalizes an archive entry path, rejecting traversal, NUL, absolute, and drive prefixes.
fn validate_rel_path(raw: &Path) -> Result<PathBuf> {
    let raw_bytes = std::os::unix::ffi::OsStrExt::as_bytes(raw.as_os_str());
    if raw_bytes.contains(&0) {
        return Err(NixiError::security("archive entry path contains NUL byte"));
    }
    if raw_bytes.starts_with(b"/") || raw_bytes.starts_with(b"\\") {
        return Err(NixiError::security(format!(
            "archive entry has absolute path: '{}'",
            raw.display()
        )));
    }
    if raw_bytes.len() >= 2 && raw_bytes[0].is_ascii_alphabetic() && raw_bytes[1] == b':' {
        return Err(NixiError::security(format!(
            "archive entry has Windows drive prefix: '{}'",
            raw.display()
        )));
    }

    let mut clean = PathBuf::new();
    for comp in raw.components() {
        match comp {
            Component::Normal(part) => clean.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(NixiError::security(format!(
                    "archive entry attempts path traversal: '{}'",
                    raw.display()
                )));
            }
        }
    }
    Ok(clean)
}

/// Rejects any extraction path where an intermediate ancestor inside `root` is a symlink.
fn ensure_no_symlink_ancestors(root: &Path, rel: &Path) -> Result<()> {
    let mut cur = root.to_path_buf();
    let components: Vec<_> = rel.components().collect();
    if components.len() <= 1 {
        return Ok(());
    }
    for comp in &components[..components.len() - 1] {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(NixiError::security(format!(
                        "archive entry traverses symlink parent: '{}'",
                        rel.display()
                    )));
                }
                if !meta.file_type().is_dir() {
                    return Err(NixiError::security(format!(
                        "archive entry parent is not a directory: '{}'",
                        rel.display()
                    )));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&cur).map_err(|err| {
                    NixiError::general(format!("failed to create dir '{}'", cur.display()))
                        .with_detail(err.to_string())
                })?;
                fs::set_permissions(&cur, fs::Permissions::from_mode(0o700)).map_err(|err| {
                    NixiError::general(format!("failed to set mode on '{}'", cur.display()))
                        .with_detail(err.to_string())
                })?;
            }
            Err(e) => {
                return Err(NixiError::general(format!(
                    "failed to stat parent '{}'",
                    cur.display()
                ))
                .with_detail(e.to_string()));
            }
        }
    }
    Ok(())
}

/// Lexically resolves `target` relative to `entry_rel`'s parent and verifies it stays inside the root.
fn validate_link_target(entry_rel: &Path, target: &Path, is_hardlink: bool) -> Result<()> {
    let target_bytes = std::os::unix::ffi::OsStrExt::as_bytes(target.as_os_str());
    if target_bytes.contains(&0) {
        return Err(NixiError::security("archive link target contains NUL byte"));
    }
    if target_bytes.starts_with(b"/") || target_bytes.starts_with(b"\\") {
        return Err(NixiError::security(format!(
            "archive link target escapes extraction root (absolute): '{}'",
            target.display()
        )));
    }
    if target_bytes.len() >= 2 && target_bytes[0].is_ascii_alphabetic() && target_bytes[1] == b':' {
        return Err(NixiError::security(format!(
            "archive link target has drive prefix: '{}'",
            target.display()
        )));
    }

    let mut depth: isize = if is_hardlink {
        0
    } else {
        entry_rel
            .parent()
            .map(|p| p.components().count() as isize)
            .unwrap_or(0)
    };

    for comp in target.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(_) => depth += 1,
            Component::ParentDir => {
                depth -= 1;
                if depth < 0 {
                    return Err(NixiError::security(format!(
                        "archive link target escapes extraction root: '{}' -> '{}'",
                        entry_rel.display(),
                        target.display()
                    )));
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(NixiError::security(format!(
                    "archive link target escapes extraction root: '{}'",
                    target.display()
                )));
            }
        }
    }
    Ok(())
}

fn top_level_component(rel_path: &Path) -> Option<&str> {
    match rel_path.components().next()? {
        Component::Normal(part) => part.to_str(),
        _ => None,
    }
}

/// Extracts a `.tar.gz` stream into `staging_root` enforcing all `specs/01` §3 security invariants.
///
/// The caller should wrap `staging_root` in [`StagingGuard`] so partial extractions are removed
/// on error or signal interruption. Individual extracted files are not `fsync`ed; callers handle
/// publication durability (such as directory `fsync_dir` and atomic `rename(2)`).
pub fn extract_tar_gz_hardened<R: Read>(
    reader: R,
    staging_root: &Path,
    limits: ExtractLimits,
) -> Result<usize> {
    extract_tar_gz_hardened_filtered(reader, staging_root, limits, None)
}

/// Extracts a `.tar.gz` stream into `staging_root` enforcing all `specs/01` §3 security invariants,
/// optionally restricting disk extraction to entries whose top-level path component is present in
/// `top_level_allowlist`.
///
/// Decompression byte limits, entry count limits, path traversal checks, symlink/hardlink checks,
/// and special-file bans are enforced on every archive entry, including skipped entries. When
/// `top_level_allowlist` is `Some`, hardlinks inside an extracted store path must also target a
/// path within that same top-level store path.
pub fn extract_tar_gz_hardened_filtered<R: Read>(
    reader: R,
    staging_root: &Path,
    limits: ExtractLimits,
    top_level_allowlist: Option<&BTreeSet<String>>,
) -> Result<usize> {
    let gz = GzDecoder::new(reader);
    let limited = LimitedReader::new(gz, limits.max_bytes);
    let mut archive = Archive::new(limited);

    let mut entry_count: usize = 0;
    let mut deferred_dir_modes: Vec<(PathBuf, u32)> = Vec::new();

    let entries = archive.entries().map_err(|e| {
        NixiError::security("failed to read archive entries").with_detail(e.to_string())
    })?;

    for entry_res in entries {
        if signals::is_interrupted() {
            return Err(NixiError::general(
                "interrupted by signal during archive extraction",
            ));
        }

        let mut entry = entry_res.map_err(|e| {
            NixiError::security("corrupt or over-limit archive stream").with_detail(e.to_string())
        })?;

        entry_count += 1;
        if entry_count > limits.max_entries {
            return Err(NixiError::security(format!(
                "archive exceeds maximum entry count ({})",
                limits.max_entries
            )));
        }

        let raw_path = entry
            .path()
            .map_err(|e| {
                NixiError::security("invalid archive entry path").with_detail(e.to_string())
            })?
            .into_owned();
        let rel_path = validate_rel_path(&raw_path)?;
        if rel_path.as_os_str().is_empty() {
            continue;
        }

        let entry_top = top_level_component(&rel_path);
        let should_extract = match top_level_allowlist {
            None => true,
            Some(allowlist) => entry_top.is_some_and(|name| allowlist.contains(name)),
        };

        let entry_type = entry.header().entry_type();
        // Strip setuid (04000), setgid (02000), and sticky (01000) bits per specs/01 §3.4.
        let safe_mode = entry.header().mode().unwrap_or(0o644) & 0o0777;

        if !should_extract {
            match entry_type {
                EntryType::Directory => {}
                EntryType::Regular | EntryType::Continuous => {
                    // Drain through LimitedReader so decompression bomb ceilings still apply
                    // without creating files, writing bytes, or calling fsync on disk.
                    io::copy(&mut entry, &mut io::sink()).map_err(|e| {
                        if e.kind() == io::ErrorKind::InvalidData {
                            NixiError::security("archive exceeded decompression byte limit")
                                .with_detail(e.to_string())
                        } else {
                            NixiError::general(format!("failed to scan '{}'", rel_path.display()))
                                .with_detail(e.to_string())
                        }
                    })?;
                }
                EntryType::Symlink => {
                    let target = entry
                        .link_name()
                        .map_err(|e| {
                            NixiError::security("invalid symlink target").with_detail(e.to_string())
                        })?
                        .ok_or_else(|| NixiError::security("symlink entry missing target"))?
                        .into_owned();
                    validate_link_target(&rel_path, &target, false)?;
                }
                EntryType::Link => {
                    let target = entry
                        .link_name()
                        .map_err(|e| {
                            NixiError::security("invalid hardlink target")
                                .with_detail(e.to_string())
                        })?
                        .ok_or_else(|| NixiError::security("hardlink entry missing target"))?
                        .into_owned();
                    let clean_target = validate_rel_path(&target)?;
                    validate_link_target(&rel_path, &clean_target, true)?;
                }
                EntryType::Char | EntryType::Block | EntryType::Fifo => {
                    return Err(NixiError::security(format!(
                        "archive contains forbidden special file '{}'",
                        rel_path.display()
                    )));
                }
                EntryType::XGlobalHeader
                | EntryType::XHeader
                | EntryType::GNULongName
                | EntryType::GNULongLink => {}
                _ => {
                    return Err(NixiError::security(format!(
                        "archive contains unsupported entry type for '{}'",
                        rel_path.display()
                    )));
                }
            }
            continue;
        }

        ensure_no_symlink_ancestors(staging_root, &rel_path)?;
        let dest = staging_root.join(&rel_path);

        match entry_type {
            EntryType::Directory => {
                if let Ok(meta) = fs::symlink_metadata(&dest)
                    && meta.file_type().is_symlink()
                {
                    return Err(NixiError::security(format!(
                        "archive directory collides with symlink: '{}'",
                        rel_path.display()
                    )));
                }
                fs::create_dir_all(&dest).map_err(|e| {
                    NixiError::general(format!("failed to create directory '{}'", dest.display()))
                        .with_detail(e.to_string())
                })?;
                // Keep writable during extraction; apply final masked mode bottom-up afterwards.
                fs::set_permissions(&dest, fs::Permissions::from_mode(0o700)).map_err(|e| {
                    NixiError::general(format!("failed to set mode on '{}'", dest.display()))
                        .with_detail(e.to_string())
                })?;
                deferred_dir_modes.push((dest, safe_mode));
            }
            EntryType::Regular | EntryType::Continuous => {
                if let Ok(meta) = fs::symlink_metadata(&dest)
                    && meta.file_type().is_symlink()
                {
                    return Err(NixiError::security(format!(
                        "archive file overwrites symlink: '{}'",
                        rel_path.display()
                    )));
                }
                let mut out_file = File::create(&dest).map_err(|e| {
                    NixiError::general(format!("failed to create file '{}'", dest.display()))
                        .with_detail(e.to_string())
                })?;
                io::copy(&mut entry, &mut out_file).map_err(|e| {
                    if e.kind() == io::ErrorKind::InvalidData {
                        NixiError::security("archive exceeded decompression byte limit")
                            .with_detail(e.to_string())
                    } else {
                        NixiError::general(format!("failed to extract '{}'", rel_path.display()))
                            .with_detail(e.to_string())
                    }
                })?;
                drop(out_file);
                fs::set_permissions(&dest, fs::Permissions::from_mode(safe_mode)).map_err(|e| {
                    NixiError::general(format!("failed to set mode on '{}'", dest.display()))
                        .with_detail(e.to_string())
                })?;
            }
            EntryType::Symlink => {
                let target = entry
                    .link_name()
                    .map_err(|e| {
                        NixiError::security("invalid symlink target").with_detail(e.to_string())
                    })?
                    .ok_or_else(|| NixiError::security("symlink entry missing target"))?
                    .into_owned();
                validate_link_target(&rel_path, &target, false)?;
                if dest.symlink_metadata().is_ok() {
                    let _ = fs::remove_file(&dest);
                }
                symlink(&target, &dest).map_err(|e| {
                    NixiError::general(format!("failed to create symlink '{}'", dest.display()))
                        .with_detail(e.to_string())
                })?;
            }
            EntryType::Link => {
                let target = entry
                    .link_name()
                    .map_err(|e| {
                        NixiError::security("invalid hardlink target").with_detail(e.to_string())
                    })?
                    .ok_or_else(|| NixiError::security("hardlink entry missing target"))?
                    .into_owned();
                let clean_target = validate_rel_path(&target)?;
                validate_link_target(&rel_path, &clean_target, true)?;
                if top_level_allowlist.is_some() && top_level_component(&clean_target) != entry_top
                {
                    return Err(NixiError::security(format!(
                        "archive hardlink escapes extracted store path: '{}' -> '{}'",
                        rel_path.display(),
                        clean_target.display()
                    )));
                }
                ensure_no_symlink_ancestors(staging_root, &clean_target)?;
                let target_full = staging_root.join(&clean_target);
                fs::hard_link(&target_full, &dest).map_err(|e| {
                    NixiError::general(format!("failed to create hardlink '{}'", dest.display()))
                        .with_detail(e.to_string())
                })?;
            }
            EntryType::Char | EntryType::Block | EntryType::Fifo => {
                return Err(NixiError::security(format!(
                    "archive contains forbidden special file '{}'",
                    rel_path.display()
                )));
            }
            EntryType::XGlobalHeader
            | EntryType::XHeader
            | EntryType::GNULongName
            | EntryType::GNULongLink => {}
            _ => {
                return Err(NixiError::security(format!(
                    "archive contains unsupported entry type for '{}'",
                    rel_path.display()
                )));
            }
        }
    }

    // Apply directory permissions bottom-up (deepest first) so 0555 dirs never block child extraction.
    deferred_dir_modes.sort_by_key(|a| std::cmp::Reverse(a.0.components().count()));
    for (dir_path, mode) in deferred_dir_modes {
        fs::set_permissions(&dir_path, fs::Permissions::from_mode(mode)).map_err(|e| {
            NixiError::general(format!(
                "failed to apply directory mode on '{}'",
                dir_path.display()
            ))
            .with_detail(e.to_string())
        })?;
    }

    Ok(entry_count)
}

#[cfg(test)]
mod tests {
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use nixi_core::exit_code;
    use tar::{Builder, Header};

    use super::*;

    fn build_tar_gz<F>(f: F) -> Vec<u8>
    where
        F: FnOnce(&mut Builder<GzEncoder<Vec<u8>>>),
    {
        let enc = GzEncoder::new(Vec::new(), Compression::fast());
        let mut builder = Builder::new(enc);
        f(&mut builder);
        let enc = builder.into_inner().unwrap();
        enc.finish().unwrap()
    }

    #[test]
    fn rejects_zip_slip_and_absolute_paths() {
        let tar_bytes = build_tar_gz(|b| {
            let mut h = Header::new_gnu();
            h.set_size(4);
            h.set_mode(0o644);
            h.set_cksum();
            // Write raw header path directly to bypass tar::Builder's safety check.
            let name = b"../evil.txt";
            h.as_gnu_mut().unwrap().name[..name.len()].copy_from_slice(name);
            h.set_cksum();
            b.append(&h, &b"data"[..]).unwrap();
        });
        let tmp = tempfile::tempdir().unwrap();
        let err = extract_tar_gz_hardened(&tar_bytes[..], tmp.path(), ExtractLimits::default())
            .unwrap_err();
        assert_eq!(err.exit_code(), exit_code::SECURITY);
    }

    #[test]
    fn rejects_escaping_symlink_and_parent_symlink_traversal() {
        let escaping = build_tar_gz(|b| {
            let mut h = Header::new_gnu();
            h.set_entry_type(EntryType::Symlink);
            h.set_size(0);
            b.append_link(&mut h, "bin/bad", "../../etc/passwd")
                .unwrap();
        });
        let tmp = tempfile::tempdir().unwrap();
        let err = extract_tar_gz_hardened(&escaping[..], tmp.path(), ExtractLimits::default())
            .unwrap_err();
        assert_eq!(err.exit_code(), exit_code::SECURITY);

        // Parent symlink traversal: create `sub -> real`, then extract `sub/file`.
        let parent_sym = build_tar_gz(|b| {
            let mut d = Header::new_gnu();
            d.set_entry_type(EntryType::Directory);
            d.set_size(0);
            d.set_mode(0o755);
            b.append_data(&mut d, "real", &[][..]).unwrap();

            let mut s = Header::new_gnu();
            s.set_entry_type(EntryType::Symlink);
            s.set_size(0);
            b.append_link(&mut s, "sub", "real").unwrap();

            let mut f = Header::new_gnu();
            f.set_size(2);
            f.set_mode(0o644);
            b.append_data(&mut f, "sub/file", &b"hi"[..]).unwrap();
        });
        let tmp2 = tempfile::tempdir().unwrap();
        let err2 = extract_tar_gz_hardened(&parent_sym[..], tmp2.path(), ExtractLimits::default())
            .unwrap_err();
        assert_eq!(err2.exit_code(), exit_code::SECURITY);
    }

    #[test]
    fn strips_setuid_and_rejects_fifo_and_handles_readonly_dir() {
        let archive = build_tar_gz(|b| {
            let mut d = Header::new_gnu();
            d.set_entry_type(EntryType::Directory);
            d.set_size(0);
            d.set_mode(0o555);
            b.append_data(&mut d, "rodir", &[][..]).unwrap();

            let mut f = Header::new_gnu();
            f.set_size(3);
            f.set_mode(0o4755); // setuid
            b.append_data(&mut f, "rodir/bin", &b"elf"[..]).unwrap();
        });
        let tmp = tempfile::tempdir().unwrap();
        let count =
            extract_tar_gz_hardened(&archive[..], tmp.path(), ExtractLimits::default()).unwrap();
        assert_eq!(count, 2);
        let file_mode = fs::metadata(tmp.path().join("rodir/bin"))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(file_mode, 0o0755);
        // Restore writable mode so tempdir cleanup succeeds.
        fs::set_permissions(tmp.path().join("rodir"), fs::Permissions::from_mode(0o700)).unwrap();

        let fifo_archive = build_tar_gz(|b| {
            let mut h = Header::new_gnu();
            h.set_entry_type(EntryType::Fifo);
            h.set_size(0);
            h.set_mode(0o644);
            b.append_data(&mut h, "pipe", &[][..]).unwrap();
        });
        let tmp2 = tempfile::tempdir().unwrap();
        let err = extract_tar_gz_hardened(&fifo_archive[..], tmp2.path(), ExtractLimits::default())
            .unwrap_err();
        assert_eq!(err.exit_code(), exit_code::SECURITY);
    }

    #[test]
    fn enforces_byte_and_entry_bomb_ceilings() {
        let big = build_tar_gz(|b| {
            let data = vec![b'A'; 4096];
            let mut f = Header::new_gnu();
            f.set_size(data.len() as u64);
            f.set_mode(0o644);
            b.append_data(&mut f, "blob", &data[..]).unwrap();
        });
        let tmp = tempfile::tempdir().unwrap();
        let err = extract_tar_gz_hardened(
            &big[..],
            tmp.path(),
            ExtractLimits {
                max_bytes: 1024,
                max_entries: 100,
            },
        )
        .unwrap_err();
        assert_eq!(err.exit_code(), exit_code::SECURITY);

        let many = build_tar_gz(|b| {
            for i in 0..5 {
                let mut f = Header::new_gnu();
                f.set_size(1);
                f.set_mode(0o644);
                b.append_data(&mut f, format!("f{i}"), &b"x"[..]).unwrap();
            }
        });
        let tmp2 = tempfile::tempdir().unwrap();
        let err2 = extract_tar_gz_hardened(
            &many[..],
            tmp2.path(),
            ExtractLimits {
                max_bytes: 1024 * 1024,
                max_entries: 3,
            },
        )
        .unwrap_err();
        assert_eq!(err2.exit_code(), exit_code::SECURITY);
    }

    #[test]
    fn filtered_extraction_stages_only_allowlisted_paths_and_enforces_security() {
        use std::os::unix::fs::MetadataExt;

        let archive = build_tar_gz(|b| {
            let mut d1 = Header::new_gnu();
            d1.set_entry_type(EntryType::Directory);
            d1.set_size(0);
            d1.set_mode(0o755);
            b.append_data(&mut d1, "cached-pkg", &[][..]).unwrap();

            let mut f1 = Header::new_gnu();
            f1.set_size(12);
            f1.set_mode(0o644);
            b.append_data(&mut f1, "cached-pkg/libfoo.so", &b"cached-bytes"[..])
                .unwrap();

            let mut d2 = Header::new_gnu();
            d2.set_entry_type(EntryType::Directory);
            d2.set_size(0);
            d2.set_mode(0o555);
            b.append_data(&mut d2, "missing-pkg", &[][..]).unwrap();

            let mut f2 = Header::new_gnu();
            f2.set_size(7);
            f2.set_mode(0o755);
            b.append_data(&mut f2, "missing-pkg/app", &b"run-app"[..])
                .unwrap();

            // Intra-store-path hardlink inside the allowlisted store path must succeed.
            let mut hl = Header::new_gnu();
            hl.set_entry_type(EntryType::Link);
            hl.set_size(0);
            b.append_link(&mut hl, "missing-pkg/app-link", "missing-pkg/app")
                .unwrap();
        });

        let allowlist = BTreeSet::from(["missing-pkg".to_string()]);
        let tmp = tempfile::tempdir().unwrap();
        let count = extract_tar_gz_hardened_filtered(
            &archive[..],
            tmp.path(),
            ExtractLimits::default(),
            Some(&allowlist),
        )
        .unwrap();
        assert_eq!(count, 5);
        assert!(!tmp.path().join("cached-pkg").exists());
        assert_eq!(
            fs::read(tmp.path().join("missing-pkg/app")).unwrap(),
            b"run-app"
        );
        let main_ino = fs::metadata(tmp.path().join("missing-pkg/app"))
            .unwrap()
            .ino();
        let link_ino = fs::metadata(tmp.path().join("missing-pkg/app-link"))
            .unwrap()
            .ino();
        assert_eq!(main_ino, link_ino);
        // Restore writable mode so tempdir cleanup succeeds.
        fs::set_permissions(
            tmp.path().join("missing-pkg"),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();

        // Decompression byte limit must still be enforced on skipped entries.
        let big_skipped = build_tar_gz(|b| {
            let data = vec![b'Z'; 4096];
            let mut f = Header::new_gnu();
            f.set_size(data.len() as u64);
            f.set_mode(0o644);
            b.append_data(&mut f, "cached-pkg/huge", &data[..]).unwrap();
        });
        let tmp_bomb = tempfile::tempdir().unwrap();
        let err = extract_tar_gz_hardened_filtered(
            &big_skipped[..],
            tmp_bomb.path(),
            ExtractLimits {
                max_bytes: 1024,
                max_entries: 100,
            },
            Some(&allowlist),
        )
        .unwrap_err();
        assert_eq!(err.exit_code(), exit_code::SECURITY);

        // Entry count limit must still be enforced across skipped entries.
        let many_skipped = build_tar_gz(|b| {
            for i in 0..5 {
                let mut f = Header::new_gnu();
                f.set_size(1);
                f.set_mode(0o644);
                b.append_data(&mut f, format!("cached-pkg/f{i}"), &b"x"[..])
                    .unwrap();
            }
        });
        let err_entries = extract_tar_gz_hardened_filtered(
            &many_skipped[..],
            tmp_bomb.path(),
            ExtractLimits {
                max_bytes: 1024 * 1024,
                max_entries: 3,
            },
            Some(&allowlist),
        )
        .unwrap_err();
        assert_eq!(err_entries.exit_code(), exit_code::SECURITY);

        // Escaping symlink and forbidden special file on skipped entries must still be rejected.
        let bad_symlink = build_tar_gz(|b| {
            let mut s = Header::new_gnu();
            s.set_entry_type(EntryType::Symlink);
            s.set_size(0);
            b.append_link(&mut s, "cached-pkg/evil", "../../etc/passwd")
                .unwrap();
        });
        let err_sym = extract_tar_gz_hardened_filtered(
            &bad_symlink[..],
            tmp_bomb.path(),
            ExtractLimits::default(),
            Some(&allowlist),
        )
        .unwrap_err();
        assert_eq!(err_sym.exit_code(), exit_code::SECURITY);

        let bad_fifo = build_tar_gz(|b| {
            let mut h = Header::new_gnu();
            h.set_entry_type(EntryType::Fifo);
            h.set_size(0);
            h.set_mode(0o644);
            b.append_data(&mut h, "cached-pkg/pipe", &[][..]).unwrap();
        });
        let err_fifo = extract_tar_gz_hardened_filtered(
            &bad_fifo[..],
            tmp_bomb.path(),
            ExtractLimits::default(),
            Some(&allowlist),
        )
        .unwrap_err();
        assert_eq!(err_fifo.exit_code(), exit_code::SECURITY);
    }

    #[test]
    fn filtered_extraction_rejects_cross_store_path_or_skipped_hardlink() {
        let to_skipped = build_tar_gz(|b| {
            let mut f = Header::new_gnu();
            f.set_size(4);
            f.set_mode(0o644);
            b.append_data(&mut f, "cached-pkg/lib.so", &b"data"[..])
                .unwrap();

            let mut hl = Header::new_gnu();
            hl.set_entry_type(EntryType::Link);
            hl.set_size(0);
            b.append_link(&mut hl, "missing-pkg/escape", "cached-pkg/lib.so")
                .unwrap();
        });
        let allowlist = BTreeSet::from(["missing-pkg".to_string()]);
        let tmp = tempfile::tempdir().unwrap();
        let err = extract_tar_gz_hardened_filtered(
            &to_skipped[..],
            tmp.path(),
            ExtractLimits::default(),
            Some(&allowlist),
        )
        .unwrap_err();
        assert_eq!(err.exit_code(), exit_code::SECURITY);

        // Even when both top-level store paths are allowlisted, a hardlink must stay inside its own store path.
        let cross_allowed = build_tar_gz(|b| {
            let mut f = Header::new_gnu();
            f.set_size(4);
            f.set_mode(0o644);
            b.append_data(&mut f, "pkg-a/file", &b"data"[..]).unwrap();

            let mut hl = Header::new_gnu();
            hl.set_entry_type(EntryType::Link);
            hl.set_size(0);
            b.append_link(&mut hl, "pkg-b/link", "pkg-a/file").unwrap();
        });
        let both = BTreeSet::from(["pkg-a".to_string(), "pkg-b".to_string()]);
        let tmp2 = tempfile::tempdir().unwrap();
        let err2 = extract_tar_gz_hardened_filtered(
            &cross_allowed[..],
            tmp2.path(),
            ExtractLimits::default(),
            Some(&both),
        )
        .unwrap_err();
        assert_eq!(err2.exit_code(), exit_code::SECURITY);
    }

    #[test]
    fn extracts_many_regular_files_with_contents_and_masked_modes() {
        const FILE_COUNT: usize = 120;
        let raw_modes = [0o4755u32, 0o2644, 0o1750, 0o0640, 0o0755];

        let archive = build_tar_gz(|b| {
            for i in 0..FILE_COUNT {
                let body = format!("payload-{i:04}-{}", "a".repeat((i % 17) * 16));
                let mut h = Header::new_gnu();
                h.set_size(body.len() as u64);
                h.set_mode(raw_modes[i % raw_modes.len()]);
                h.set_cksum();
                b.append_data(
                    &mut h,
                    format!("sub_{}/file_{i:04}.txt", i % 6),
                    body.as_bytes(),
                )
                .unwrap();
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let count =
            extract_tar_gz_hardened(&archive[..], tmp.path(), ExtractLimits::default()).unwrap();
        assert_eq!(count, FILE_COUNT);

        for i in 0..FILE_COUNT {
            let path = tmp.path().join(format!("sub_{}/file_{i:04}.txt", i % 6));
            let expected_body = format!("payload-{i:04}-{}", "a".repeat((i % 17) * 16));
            let actual_body = fs::read_to_string(&path).unwrap();
            assert_eq!(actual_body, expected_body);

            let actual_mode = fs::metadata(&path).unwrap().permissions().mode() & 0o7777;
            let expected_mode = raw_modes[i % raw_modes.len()] & 0o0777;
            assert_eq!(actual_mode, expected_mode);
        }
    }
}
