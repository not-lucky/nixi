//! Atomic filesystem operations, symlink-preserving writes, and Linux filesystem probes.

use std::collections::HashSet;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use nixi_core::error::{NixiError, Result};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[allow(unsafe_code)] // Scoped strictly to statvfs(2), kill(2), getsid(2), and geteuid(2).
mod sys {
    use std::ffi::CString;
    use std::mem::MaybeUninit;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    /// Queries `statvfs(2)` for `path`.
    pub fn statvfs_path(path: &Path) -> std::io::Result<libc::statvfs> {
        let c_path = CString::new(path.as_os_str().as_bytes())
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        let mut buf = MaybeUninit::<libc::statvfs>::uninit();
        // SAFETY: `c_path` is a NUL-terminated C string alive for the call, and `buf` is a valid
        // writable `MaybeUninit<libc::statvfs>` pointer.
        let rc = unsafe { libc::statvfs(c_path.as_ptr(), buf.as_mut_ptr()) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `statvfs` returned `0`, guaranteeing the kernel initialized `buf`.
        Ok(unsafe { buf.assume_init() })
    }

    /// Returns `true` if `pid` exists (or belongs to another user returning `EPERM`).
    #[must_use]
    pub fn is_pid_alive(pid: i32) -> bool {
        if pid <= 0 {
            return false;
        }
        // SAFETY: `kill(pid, 0)` performs only existence/permission checking and sends no signal.
        let rc = unsafe { libc::kill(pid, 0) };
        if rc == 0 {
            return true;
        }
        matches!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EPERM)
        )
    }

    /// Returns the current process session ID (`getsid(0)`).
    #[must_use]
    pub fn session_id() -> i32 {
        // SAFETY: `getsid(0)` queries the calling process's own session ID with no pointer args.
        unsafe { libc::getsid(0) }
    }

    /// Returns the effective user ID (`geteuid(2)`).
    #[must_use]
    pub fn geteuid() -> u32 {
        // SAFETY: `geteuid(2)` is always safe and has no preconditions.
        unsafe { libc::geteuid() }
    }
}

pub use sys::{geteuid, is_pid_alive, session_id};

/// Verifies that a parent directory (default `/tmp`) is safe for the 10-byte `/tmp/nXXXX` symlink
/// (`specs/03` §4): canonicalizes via `realpath`, verifies via `lstat` that it is a directory
/// owned by `root` (`uid == 0`) or `geteuid()`, and when group- or world-writable (`mode & 0o022 != 0`),
/// verifies the sticky bit (`0o1000`) is set.
pub fn verify_sticky_tmp_dir(tmp_path: &Path) -> Result<PathBuf> {
    let resolved = fs::canonicalize(tmp_path).map_err(|e| {
        NixiError::engine_unavailable(format!(
            "cannot resolve '{}' for rewrite engine",
            tmp_path.display()
        ))
        .with_detail(e.to_string())
    })?;
    let meta = fs::symlink_metadata(&resolved).map_err(|e| {
        NixiError::engine_unavailable(format!(
            "cannot lstat '{}' for rewrite engine",
            resolved.display()
        ))
        .with_detail(e.to_string())
    })?;
    if !meta.file_type().is_dir() {
        return Err(NixiError::engine_unavailable(format!(
            "'{}' is not a directory",
            resolved.display()
        )));
    }
    let euid = geteuid();
    if meta.uid() != 0 && meta.uid() != euid {
        return Err(NixiError::engine_unavailable(format!(
            "'{}' is owned by untrusted uid {} (expected root or uid {euid})",
            resolved.display(),
            meta.uid()
        )));
    }
    let mode = meta.mode();
    if (mode & 0o022) != 0 && (mode & 0o1000) == 0 {
        return Err(NixiError::engine_unavailable(format!(
            "'{}' is group/world-writable without sticky bit (mode {:o})",
            resolved.display(),
            mode & 0o7777
        )));
    }
    Ok(resolved)
}

/// Returns the local hostname from `/proc/sys/kernel/hostname` (or `"localhost"` fallback).
#[must_use]
pub fn hostname() -> String {
    fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "localhost".to_string())
}

/// Returns `(st_dev, st_ino)` for `path` following symlinks.
#[must_use]
pub fn stat_dev_ino(path: &Path) -> Option<(u64, u64)> {
    let meta = fs::metadata(path).ok()?;
    Some((meta.dev(), meta.ino()))
}

/// Returns `(st_dev, st_ino)` for `path` without following symlinks (`lstat`).
#[must_use]
pub fn lstat_dev_ino(path: &Path) -> Option<(u64, u64)> {
    let meta = fs::symlink_metadata(path).ok()?;
    Some((meta.dev(), meta.ino()))
}

/// Returns `true` if `path`'s filesystem is mounted with `noexec` (`ST_NOEXEC`).
pub fn is_noexec(path: &Path) -> io::Result<bool> {
    let existing = nearest_existing_ancestor(path)?;
    let st = sys::statvfs_path(&existing)?;
    // Linux `ST_NOEXEC` is 8 (0x0008), matching `MS_NOEXEC` across glibc and musl.
    Ok((st.f_flag & libc::ST_NOEXEC) != 0)
}

/// Returns available bytes for unprivileged users on `path`'s filesystem.
pub fn disk_free_bytes(path: &Path) -> io::Result<u64> {
    let existing = nearest_existing_ancestor(path)?;
    let st = sys::statvfs_path(&existing)?;
    Ok((st.f_bavail as u64).saturating_mul(st.f_frsize as u64))
}

/// Recursively computes the total logical byte size of files under `path` without following
/// symlinks, deduplicating hardlinked inodes (`(st_dev, st_ino)`).
///
/// Returns `0` if `path` does not exist or cannot be read.
#[must_use]
pub fn dir_size_bytes(path: &Path) -> u64 {
    let Ok(root_meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if !root_meta.file_type().is_dir() {
        return if root_meta.file_type().is_file() {
            root_meta.len()
        } else {
            0
        };
    }

    let mut total: u64 = 0;
    let mut seen_inodes: HashSet<(u64, u64)> = HashSet::new();
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            let ft = meta.file_type();
            if ft.is_dir() {
                stack.push(entry.path());
            } else if ft.is_file() {
                if meta.nlink() > 1 && !seen_inodes.insert((meta.dev(), meta.ino())) {
                    continue;
                }
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

/// Walks upward from `path` until an existing ancestor directory is found.
pub fn nearest_existing_ancestor(path: &Path) -> io::Result<PathBuf> {
    let mut cur = path.to_path_buf();
    loop {
        if cur.exists() {
            return Ok(cur);
        }
        if !cur.pop() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("no existing ancestor for {}", path.display()),
            ));
        }
    }
}

/// Canonicalizes `path` by resolving its nearest existing ancestor and re-appending missing tail components.
pub fn canonicalize_with_ancestor(path: &Path) -> Result<PathBuf> {
    let mut missing = Vec::new();
    let mut cur = path.to_path_buf();
    while !cur.exists() {
        let Some(name) = cur.file_name() else {
            return Err(NixiError::general(format!(
                "cannot resolve path '{}'",
                path.display()
            )));
        };
        missing.push(name.to_os_string());
        if !cur.pop() {
            return Err(NixiError::general(format!(
                "cannot resolve ancestor of '{}'",
                path.display()
            )));
        }
    }
    let mut canonical = fs::canonicalize(&cur).map_err(|e| {
        NixiError::general(format!("cannot canonicalize '{}'", cur.display()))
            .with_detail(e.to_string())
    })?;
    for comp in missing.into_iter().rev() {
        canonical.push(comp);
    }
    Ok(canonical)
}

/// Calls `fsync(2)` on a directory path so renames/unlinks inside it are durable.
pub fn fsync_dir(dir: &Path) -> io::Result<()> {
    let f = File::open(dir)?;
    // Ignore EINVAL/EROFS on special filesystems (e.g. tmpfs) that do not support directory fsync.
    match f.sync_all() {
        Ok(()) => Ok(()),
        Err(e) if matches!(e.raw_os_error(), Some(libc::EINVAL | libc::EROFS)) => Ok(()),
        Err(e) => Err(e),
    }
}

/// Atomically writes to `path` via a sibling temp file + `fsync` + `rename(2)` by passing the
/// freshly created temporary [`File`] (`0o600`) to `writer`.
///
/// If `writer` returns an error (or any durability/rename step fails), the sibling temporary file
/// is removed before returning the error.
///
/// When `follow_symlink_target` is `true` and `path` is an existing symlink (e.g., Stow or
/// Home Manager managed dotfiles), writes atomically to the resolved symlink target so the
/// symlink itself is preserved.
pub fn atomic_write_with<T, F>(
    path: &Path,
    mode: u32,
    follow_symlink_target: bool,
    writer: F,
) -> io::Result<T>
where
    F: FnOnce(&mut File) -> io::Result<T>,
{
    let target = if follow_symlink_target
        && fs::symlink_metadata(path)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
    {
        fs::canonicalize(path)?
    } else {
        path.to_path_buf()
    };

    let parent = target.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("path has no parent directory: {}", target.display()),
        )
    })?;
    fs::create_dir_all(parent)?;

    let pid = std::process::id();
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let tmp_path = parent.join(format!(".{file_name}.nixi-tmp.{pid}.{seq}"));

    let write_result = (|| -> io::Result<T> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)?;
        let out = writer(&mut f)?;
        f.sync_all()?;
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode))?;
        fs::rename(&tmp_path, &target)?;
        fsync_dir(parent)?;
        Ok(out)
    })();

    if write_result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_result
}

/// Atomically writes `data` to `path` via a sibling temp file + `fsync` + `rename(2)`.
///
/// When `follow_symlink_target` is `true` and `path` is an existing symlink (e.g., Stow or
/// Home Manager managed dotfiles), writes atomically to the resolved symlink target so the
/// symlink itself is preserved.
pub fn atomic_write_file(
    path: &Path,
    data: &[u8],
    mode: u32,
    follow_symlink_target: bool,
) -> io::Result<()> {
    atomic_write_with(path, mode, follow_symlink_target, |f| f.write_all(data))
}

/// Atomically creates or replaces a symlink at `link_path` pointing to `target`.
pub fn atomic_symlink(target: &Path, link_path: &Path) -> io::Result<()> {
    let parent = link_path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("symlink path has no parent: {}", link_path.display()),
        )
    })?;
    fs::create_dir_all(parent)?;

    let pid = std::process::id();
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let name = link_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("link");
    let tmp_link = parent.join(format!(".{name}.nixi-sym.{pid}.{seq}"));

    symlink(target, &tmp_link)?;
    if let Err(err) = fs::rename(&tmp_link, link_path) {
        let _ = fs::remove_file(&tmp_link);
        return Err(err);
    }
    fsync_dir(parent)?;
    Ok(())
}

/// Creates a directory with explicit Unix mode (e.g., `0o700` for `$NIXI_HOME/run`).
pub fn ensure_dir_with_mode(path: &Path, mode: u32) -> io::Result<()> {
    fs::create_dir_all(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}

/// Converts a path into a NUL-terminated [`CString`].
pub fn path_to_cstring(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_write_preserves_dotfile_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let real_rc = tmp.path().join("real_bashrc");
        let link_rc = tmp.path().join(".bashrc");
        fs::write(&real_rc, b"# original\n").unwrap();
        symlink(&real_rc, &link_rc).unwrap();

        atomic_write_file(&link_rc, b"# updated\n", 0o644, true).unwrap();

        assert!(
            fs::symlink_metadata(&link_rc)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read_to_string(&real_rc).unwrap(), "# updated\n");
    }

    #[test]
    fn atomic_symlink_replaces_existing_link() {
        let tmp = tempfile::tempdir().unwrap();
        let link = tmp.path().join("current");
        atomic_symlink(Path::new("v1"), &link).unwrap();
        assert_eq!(fs::read_link(&link).unwrap(), Path::new("v1"));

        atomic_symlink(Path::new("v2"), &link).unwrap();
        assert_eq!(fs::read_link(&link).unwrap(), Path::new("v2"));
    }

    #[test]
    fn pid_alive_and_disk_free_and_sticky_tmp_work() {
        let self_pid = std::process::id() as i32;
        assert!(is_pid_alive(self_pid));
        assert!(!is_pid_alive(-1));
        assert!(disk_free_bytes(Path::new("/")).unwrap() > 0);
        assert!(session_id() > 0);
        assert!(verify_sticky_tmp_dir(Path::new("/tmp")).is_ok());

        // A world-writable directory without sticky bit must be rejected.
        let tmp = tempfile::tempdir().unwrap();
        let unsafe_dir = tmp.path().join("unsafe-tmp");
        fs::create_dir(&unsafe_dir).unwrap();
        fs::set_permissions(&unsafe_dir, fs::Permissions::from_mode(0o777)).unwrap();
        // Depending on umask/perms, explicitly set 0o777 and verify rejection.
        if (fs::symlink_metadata(&unsafe_dir).unwrap().mode() & 0o022) != 0 {
            assert!(verify_sticky_tmp_dir(&unsafe_dir).is_err());
        }
    }

    #[test]
    fn dir_size_bytes_sums_nested_files_and_deduplicates_hardlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let sub = tmp.path().join("sub");
        fs::create_dir(&sub).unwrap();
        let f1 = sub.join("a.bin");
        fs::write(&f1, vec![0u8; 1024]).unwrap();
        let f2 = sub.join("b.bin");
        fs::write(&f2, vec![1u8; 512]).unwrap();
        // Hardlink to f1 must not be double-counted.
        let hard = tmp.path().join("a-hard.bin");
        fs::hard_link(&f1, &hard).unwrap();
        // Symlink to f2 must not be followed.
        let sym = tmp.path().join("b-sym.bin");
        symlink(&f2, &sym).unwrap();

        assert_eq!(dir_size_bytes(tmp.path()), 1536);
        assert_eq!(dir_size_bytes(&tmp.path().join("missing")), 0);
    }

    #[test]
    fn atomic_write_with_streams_sets_mode_and_cleans_up_on_error() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("out.bin");

        let written = atomic_write_with(&target, 0o755, false, |f| {
            f.write_all(b"part1-")?;
            f.write_all(b"part2")?;
            Ok(11usize)
        })
        .unwrap();
        assert_eq!(written, 11);
        assert_eq!(fs::read(&target).unwrap(), b"part1-part2");
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o755
        );

        // On closure failure, existing target must remain untouched and no temp file may linger.
        let err = atomic_write_with(&target, 0o600, false, |f| {
            f.write_all(b"corrupt")?;
            Err::<(), _>(io::Error::other("simulated write failure"))
        })
        .unwrap_err();
        assert!(err.to_string().contains("simulated write failure"));
        assert_eq!(fs::read(&target).unwrap(), b"part1-part2");
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o755
        );

        let entries: Vec<_> = fs::read_dir(tmp.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(entries, vec![std::ffi::OsString::from("out.bin")]);
    }
}
