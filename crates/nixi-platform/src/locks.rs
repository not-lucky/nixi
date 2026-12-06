//! Single-threaded exclusive locking (`flock(2)` on local FS, atomic `link(2)` fallback on NFS).
//!
//! Deliberately spawns zero threads and uses zero `SIGALRM` timers so `unshare(CLONE_NEWUSER)`
//! and parallel `cargo test` never suffer thread/signal interference.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nixi_core::error::{NixiError, Result};

use crate::fs::{hostname, is_pid_alive};
use crate::signals;

/// Default maximum wait time when acquiring a contended lock (`AGENTS.md` §3 bounded I/O).
pub const DEFAULT_LOCK_TIMEOUT: Duration = Duration::from_secs(120);
/// Elapsed wait threshold before emitting a one-time contention notice (`specs/02` §7).
pub const CONTENTION_NOTICE_DELAY: Duration = Duration::from_secs(1);
/// Age threshold (seconds) before reclaiming a foreign-host NFS lockfile.
const FOREIGN_NFS_STALE_SECS: u64 = 300;
/// Linux `NFS_SUPER_MAGIC`.
const NFS_SUPER_MAGIC: u64 = 0x6969;

static NFS_LOCK_SEQ: AtomicU64 = AtomicU64::new(0);

#[allow(unsafe_code)] // Scoped strictly to flock(2), statfs(2), and poll(2).
mod sys {
    use std::ffi::CString;
    use std::mem::MaybeUninit;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::RawFd;
    use std::path::Path;

    /// Returns `true` if `path` resides on an NFS mount (`f_type == NFS_SUPER_MAGIC`).
    pub fn is_nfs(path: &Path) -> bool {
        let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
            return false;
        };
        let mut buf = MaybeUninit::<libc::statfs>::uninit();
        // SAFETY: `c_path` is a NUL-terminated string alive for the call and `buf` is valid writable memory.
        let rc = unsafe { libc::statfs(c_path.as_ptr(), buf.as_mut_ptr()) };
        if rc != 0 {
            return false;
        }
        // SAFETY: `statfs` returned 0, guaranteeing the kernel initialized `buf`.
        let st = unsafe { buf.assume_init() };
        (st.f_type as u64) == super::NFS_SUPER_MAGIC
    }

    /// Attempts a non-blocking exclusive `flock(2)`. Returns `Ok(true)` if acquired, `Ok(false)` on `EWOULDBLOCK`.
    pub fn try_flock_exclusive(fd: RawFd) -> std::io::Result<bool> {
        // SAFETY: `fd` is an open file descriptor owned by the caller's `File`.
        let rc = unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            return Ok(true);
        }
        let err = std::io::Error::last_os_error();
        if matches!(err.raw_os_error(), Some(libc::EWOULDBLOCK)) {
            return Ok(false);
        }
        Err(err)
    }

    /// Sleeps up to `millis` ms via `poll(2)`, waking immediately on `EINTR` (e.g. `SIGINT`/`SIGTERM`).
    pub fn poll_wait_ms(millis: i32) {
        // SAFETY: `poll(NULL, 0, timeout)` is standard POSIX when `nfds == 0`.
        unsafe {
            libc::poll(std::ptr::null_mut(), 0, millis);
        }
    }
}

/// RAII exclusive lock guard supporting both `flock(2)` and NFS `link(2)` lockfiles.
pub struct FileLock {
    kind: LockKind,
}

enum LockKind {
    Flock { _file: File },
    Nfs { lock_path: PathBuf },
}

impl FileLock {
    /// Acquires an exclusive lock at `lock_path` with bounded timeout and optional 1-second contention notice.
    pub fn acquire<F>(lock_path: &Path, timeout: Duration, on_contended: F) -> Result<Self>
    where
        F: FnMut(),
    {
        let parent = lock_path.parent().ok_or_else(|| {
            NixiError::general(format!("invalid lock path '{}'", lock_path.display()))
        })?;
        fs::create_dir_all(parent).map_err(|e| {
            NixiError::general(format!(
                "failed to create lock directory '{}'",
                parent.display()
            ))
            .with_detail(e.to_string())
        })?;

        if sys::is_nfs(parent) {
            Self::acquire_nfs(lock_path, timeout, on_contended)
        } else {
            Self::acquire_flock(lock_path, timeout, on_contended)
        }
    }

    /// Acquires an exclusive `flock(2)` lock using a single-threaded non-blocking `poll` backoff loop.
    fn acquire_flock<F>(lock_path: &Path, timeout: Duration, mut on_contended: F) -> Result<Self>
    where
        F: FnMut(),
    {
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .open(lock_path)
            .map_err(|e| {
                NixiError::general(format!(
                    "failed to open lock file '{}'",
                    lock_path.display()
                ))
                .with_detail(e.to_string())
            })?;

        let start = Instant::now();
        let mut notified = false;
        let mut backoff_ms: i32 = 1;

        loop {
            if signals::is_interrupted() {
                return Err(NixiError::general("interrupted while waiting for lock"));
            }
            match sys::try_flock_exclusive(file.as_raw_fd()) {
                Ok(true) => {
                    return Ok(Self {
                        kind: LockKind::Flock { _file: file },
                    });
                }
                Ok(false) => {
                    let elapsed = start.elapsed();
                    if !notified && elapsed >= CONTENTION_NOTICE_DELAY {
                        notified = true;
                        on_contended();
                    }
                    if elapsed >= timeout {
                        return Err(NixiError::general(format!(
                            "timed out waiting for lock '{}'",
                            lock_path.display()
                        ))
                        .with_tip("run 'nixi doctor' to check for stuck nixi processes"));
                    }
                    sys::poll_wait_ms(backoff_ms);
                    backoff_ms = (backoff_ms * 2).min(50);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    return Err(NixiError::general(format!(
                        "failed to lock '{}'",
                        lock_path.display()
                    ))
                    .with_detail(e.to_string()));
                }
            }
        }
    }

    /// Acquires a race-free NFS lockfile via temp-file write + `fsync` + atomic `link(2)`.
    ///
    /// Public so unit tests can exercise NFS lock acquisition and stale-lock reclamation directly
    /// on local filesystems without requiring an NFS mount.
    pub fn acquire_nfs<F>(lock_path: &Path, timeout: Duration, mut on_contended: F) -> Result<Self>
    where
        F: FnMut(),
    {
        let parent = lock_path.parent().ok_or_else(|| {
            NixiError::general(format!("invalid lock path '{}'", lock_path.display()))
        })?;
        fs::create_dir_all(parent).map_err(|e| {
            NixiError::general(format!(
                "failed to create lock directory '{}'",
                parent.display()
            ))
            .with_detail(e.to_string())
        })?;

        let my_pid = std::process::id();
        let my_host = hostname();
        let start = Instant::now();
        let mut notified = false;
        let mut backoff_ms: i32 = 2;

        loop {
            if signals::is_interrupted() {
                return Err(NixiError::general("interrupted while waiting for NFS lock"));
            }

            let seq = NFS_LOCK_SEQ.fetch_add(1, Ordering::Relaxed);
            let now_secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let tmp_path = parent.join(format!(".nfs-lock.{my_pid}.{seq}"));

            let write_res = (|| -> std::io::Result<()> {
                let mut f = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&tmp_path)?;
                writeln!(f, "{my_pid}\n{my_host}\n{now_secs}")?;
                f.sync_all()?;
                Ok(())
            })();

            if let Err(e) = write_res {
                let _ = fs::remove_file(&tmp_path);
                return Err(NixiError::general(format!(
                    "failed to stage NFS lock '{}'",
                    lock_path.display()
                ))
                .with_detail(e.to_string()));
            }

            let link_res = fs::hard_link(&tmp_path, lock_path);
            let _ = fs::remove_file(&tmp_path);

            match link_res {
                Ok(()) => {
                    return Ok(Self {
                        kind: LockKind::Nfs {
                            lock_path: lock_path.to_path_buf(),
                        },
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    if is_nfs_lock_stale(lock_path, &my_host, now_secs) {
                        // Atomic rename-aside avoids double-unlink TOCTOU between two reclaimers.
                        let reclaim_path = parent.join(format!(".nfs-reclaim.{my_pid}.{seq}"));
                        if fs::rename(lock_path, &reclaim_path).is_ok() {
                            let _ = fs::remove_file(&reclaim_path);
                            continue;
                        }
                    }
                    let elapsed = start.elapsed();
                    if !notified && elapsed >= CONTENTION_NOTICE_DELAY {
                        notified = true;
                        on_contended();
                    }
                    if elapsed >= timeout {
                        return Err(NixiError::general(format!(
                            "timed out waiting for NFS lock '{}'",
                            lock_path.display()
                        ))
                        .with_tip("run 'nixi doctor' to inspect stale lock files"));
                    }
                    sys::poll_wait_ms(backoff_ms);
                    backoff_ms = (backoff_ms * 2).min(50);
                }
                Err(e) => {
                    return Err(NixiError::general(format!(
                        "failed to link NFS lock '{}'",
                        lock_path.display()
                    ))
                    .with_detail(e.to_string()));
                }
            }
        }
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        if let LockKind::Nfs { lock_path } = &self.kind {
            let _ = fs::remove_file(lock_path);
        }
        // For `LockKind::Flock`, closing `_file` automatically releases the kernel flock(2).
    }
}

/// Checks whether an existing NFS lockfile belongs to a dead local PID or an expired foreign host.
fn is_nfs_lock_stale(lock_path: &Path, my_host: &str, now_secs: u64) -> bool {
    let Ok(content) = fs::read_to_string(lock_path) else {
        return false;
    };
    let mut lines = content.lines();
    let Some(pid_str) = lines.next() else {
        return false;
    };
    let Some(host) = lines.next() else {
        return false;
    };
    let ts: u64 = lines.next().and_then(|s| s.parse().ok()).unwrap_or(0);

    if host == my_host {
        if let Ok(pid) = pid_str.parse::<i32>() {
            return !is_pid_alive(pid);
        }
        return false;
    }
    now_secs.saturating_sub(ts) > FOREIGN_NFS_STALE_SECS
}

/// Inspects a lockfile path and returns `true` if it appears to be actively held by another process.
pub fn is_lock_held(lock_path: &Path) -> bool {
    let Ok(file) = OpenOptions::new().read(true).write(true).open(lock_path) else {
        return false;
    };
    matches!(sys::try_flock_exclusive(file.as_raw_fd()), Ok(false))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flock_mutual_exclusion_and_timeout() {
        let tmp = tempfile::tempdir().unwrap();
        let lock_path = tmp.path().join("test.lock");

        let guard = FileLock::acquire(&lock_path, Duration::from_secs(1), || {}).unwrap();
        assert!(is_lock_held(&lock_path));

        let err = FileLock::acquire(&lock_path, Duration::from_millis(20), || {}).err();
        assert!(err.is_some());

        drop(guard);
        assert!(!is_lock_held(&lock_path));
        let _reacquired = FileLock::acquire(&lock_path, Duration::from_secs(1), || {}).unwrap();
    }

    #[test]
    fn nfs_lock_reclaims_dead_pid_and_blocks_live_pid() {
        let tmp = tempfile::tempdir().unwrap();
        let lock_path = tmp.path().join("nfs.lock");
        let host = hostname();

        // Simulate a stale lockfile from a dead PID on the same host.
        fs::write(&lock_path, format!("999999\n{host}\n1\n")).unwrap();
        let guard = FileLock::acquire_nfs(&lock_path, Duration::from_secs(1), || {}).unwrap();

        // While live guard holds the lock, a second acquire times out cleanly.
        let contended = FileLock::acquire_nfs(&lock_path, Duration::from_millis(25), || {}).err();
        assert!(contended.is_some());

        drop(guard);
        assert!(!lock_path.exists());
    }
}
