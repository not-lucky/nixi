//! Safe direct `execve` replacement, bounded-timeout probe execution, and TTY-safe supervised
//! child execution (`specs/01` §4, §8).

use std::collections::VecDeque;
use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use nixi_core::error::{NixiError, Result};
use nixi_core::exit_code;

use crate::signals;

/// Maximum bytes retained per stream (`stdout` head, `stderr` tail) in [`BoundedOutput`].
const MAX_CAPTURED_BYTES: usize = 64 * 1024;

/// Captured output of a bounded subprocess invocation.
#[derive(Debug, Clone)]
pub struct BoundedOutput {
    pub status_code: Option<i32>,
    pub signal: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub timed_out: bool,
}

impl BoundedOutput {
    /// Returns `true` if the process exited with status `0` and did not time out.
    #[must_use]
    pub const fn success(&self) -> bool {
        !self.timed_out && matches!(self.status_code, Some(0))
    }
}

#[allow(unsafe_code)] // Scoped strictly to execve(2), setpgid(2), kill(2), fcntl(2), and poll(2).
mod sys {
    use std::ffi::{CString, OsString};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    use nixi_core::error::NixiError;

    /// Replaces the current process image via `execve(2)`, preserving `argv[0]` verbatim.
    ///
    /// Returns only on failure.
    pub fn exec_replace(program: &Path, argv: &[OsString], envp: &[OsString]) -> NixiError {
        let Ok(c_prog) = CString::new(program.as_os_str().as_bytes()) else {
            return NixiError::general("program path contains interior NUL byte");
        };

        let mut c_argv = Vec::with_capacity(argv.len());
        for arg in argv {
            match CString::new(arg.as_bytes()) {
                Ok(s) => c_argv.push(s),
                Err(_) => return NixiError::usage("argument contains interior NUL byte"),
            }
        }
        let mut argv_ptrs: Vec<*const libc::c_char> = c_argv.iter().map(|s| s.as_ptr()).collect();
        argv_ptrs.push(std::ptr::null());

        let mut c_envp = Vec::with_capacity(envp.len());
        for entry in envp {
            match CString::new(entry.as_bytes()) {
                Ok(s) => c_envp.push(s),
                Err(_) => {
                    return NixiError::general("environment entry contains interior NUL byte");
                }
            }
        }
        let mut envp_ptrs: Vec<*const libc::c_char> = c_envp.iter().map(|s| s.as_ptr()).collect();
        envp_ptrs.push(std::ptr::null());

        // SAFETY: `c_prog`, `c_argv`, and `c_envp` remain alive for the entire duration of
        // `libc::execve`; both `argv_ptrs` and `envp_ptrs` are NULL-terminated arrays of valid
        // NUL-terminated C strings.
        unsafe {
            libc::execve(c_prog.as_ptr(), argv_ptrs.as_ptr(), envp_ptrs.as_ptr());
        }
        let err = std::io::Error::last_os_error();
        NixiError::general(format!("failed to execute '{}'", program.display()))
            .with_detail(err.to_string())
    }

    /// Places the calling child process in its own process group (called inside `pre_exec`).
    pub fn set_own_pgid() -> std::io::Result<()> {
        // SAFETY: `setpgid(0, 0)` is async-signal-safe and assigns the child its own PGID.
        let rc = unsafe { libc::setpgid(0, 0) };
        if rc == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }

    /// Sends `SIGKILL` to an entire process group (`-pgid`).
    pub fn kill_pgid(pgid: i32) {
        if pgid > 0 {
            // SAFETY: `pgid > 0`, so `-pgid` targets only the spawned child process group.
            unsafe {
                libc::kill(-pgid, libc::SIGKILL);
            }
        }
    }

    /// Enables `O_NONBLOCK` on an open file descriptor via `fcntl(2)`.
    pub fn set_nonblocking(fd: libc::c_int) -> std::io::Result<()> {
        // SAFETY: `fd` is a valid open file descriptor borrowed from a live pipe handle;
        // `F_GETFL` takes no additional arguments.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `fd` is valid and `flags | O_NONBLOCK` preserves all existing status flags.
        let rc = unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
        if rc < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    /// Multiplexes `fds` via `poll(2)` up to `timeout_ms` milliseconds.
    pub fn poll_fds(fds: &mut [libc::pollfd], timeout_ms: i32) -> std::io::Result<usize> {
        let ptr = if fds.is_empty() {
            std::ptr::null_mut()
        } else {
            fds.as_mut_ptr()
        };
        let nfds = fds.len() as libc::nfds_t;
        // SAFETY: `ptr` is valid for `nfds` `libc::pollfd` entries, or NULL when `nfds == 0`,
        // which is valid POSIX `poll(2)`.
        let rc = unsafe { libc::poll(ptr, nfds, timeout_ms) };
        if rc < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(rc as usize)
        }
    }
}

pub use sys::exec_replace;

/// Ring-like tail buffer that retains only the most recent `cap` bytes.
struct TailBuffer {
    cap: usize,
    buf: VecDeque<u8>,
}

impl TailBuffer {
    fn new(cap: usize) -> Self {
        Self {
            cap,
            buf: VecDeque::new(),
        }
    }

    fn push_slice(&mut self, data: &[u8]) {
        if self.cap == 0 || data.is_empty() {
            return;
        }
        if data.len() >= self.cap {
            self.buf.clear();
            self.buf.extend(&data[data.len() - self.cap..]);
        } else {
            let overflow = (self.buf.len() + data.len()).saturating_sub(self.cap);
            if overflow > 0 {
                self.buf.drain(..overflow);
            }
            self.buf.extend(data);
        }
    }

    fn into_vec(self) -> Vec<u8> {
        Vec::from(self.buf)
    }
}

fn push_bounded_head(buf: &mut Vec<u8>, data: &[u8], cap: usize) {
    let remaining = cap.saturating_sub(buf.len());
    if remaining > 0 {
        let take = remaining.min(data.len());
        buf.extend_from_slice(&data[..take]);
    }
}

enum DrainOutcome {
    Pending,
    Closed,
}

fn drain_nonblocking<R: Read, F: FnMut(&[u8])>(
    reader: &mut R,
    scratch: &mut [u8],
    mut on_bytes: F,
) -> DrainOutcome {
    loop {
        match reader.read(scratch) {
            Ok(0) => return DrainOutcome::Closed,
            Ok(n) => on_bytes(&scratch[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return DrainOutcome::Pending,
            Err(_) => return DrainOutcome::Closed,
        }
    }
}

fn duration_to_poll_ms(remaining: Duration) -> i32 {
    if remaining.is_zero() {
        return 0;
    }
    let ms = remaining.as_millis();
    if ms == 0 {
        1
    } else {
        i32::try_from(ms).unwrap_or(i32::MAX)
    }
}

fn kill_and_reap(child: &mut Child, pgid: i32) -> Option<ExitStatus> {
    sys::kill_pgid(pgid);
    let _ = child.kill();
    loop {
        match child.wait() {
            Ok(status) => return Some(status),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
}

/// Spawns `cmd` in its own process group and enforces a hard wall-clock `timeout`.
///
/// Concurrently drains piped `stdout` (head-bounded at 64 KiB) and `stderr` (tail-bounded at
/// 64 KiB) in a single-threaded non-blocking `poll(2)` loop to avoid 64 KiB pipe deadlocks and
/// wake immediately on fast subprocess exit. On timeout, sends `SIGKILL` to the child's entire
/// process group and reaps it cleanly.
#[allow(unsafe_code)] // Required only for `CommandExt::pre_exec` calling async-signal-safe `setpgid(0, 0)`.
pub fn run_command_with_timeout(cmd: &mut Command, timeout: Duration) -> Result<BoundedOutput> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    // SAFETY: The closure calls only `setpgid(0, 0)`, which is POSIX async-signal-safe,
    // performs zero allocations, and cannot panic.
    unsafe {
        cmd.pre_exec(sys::set_own_pgid);
    }

    let mut child = cmd.spawn().map_err(|e| {
        NixiError::general("failed to spawn probe subprocess").with_detail(e.to_string())
    })?;
    let pgid = child.id() as i32;
    let start = Instant::now();

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();

    if let Some(ref out) = stdout_pipe
        && let Err(e) = sys::set_nonblocking(out.as_raw_fd())
    {
        let _ = kill_and_reap(&mut child, pgid);
        return Err(
            NixiError::general("failed to configure non-blocking stdout pipe")
                .with_detail(e.to_string()),
        );
    }
    if let Some(ref err) = stderr_pipe
        && let Err(e) = sys::set_nonblocking(err.as_raw_fd())
    {
        let _ = kill_and_reap(&mut child, pgid);
        return Err(
            NixiError::general("failed to configure non-blocking stderr pipe")
                .with_detail(e.to_string()),
        );
    }

    let mut stdout = Vec::new();
    let mut stderr = TailBuffer::new(MAX_CAPTURED_BYTES);
    let mut scratch = [0u8; 8192];
    let mut timed_out = false;
    let mut status: Option<ExitStatus> = None;

    while stdout_pipe.is_some() || stderr_pipe.is_some() {
        let remaining = timeout.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            drop(stdout_pipe.take());
            drop(stderr_pipe.take());
            status = kill_and_reap(&mut child, pgid);
            timed_out = true;
            break;
        }

        let mut fds = [
            libc::pollfd {
                fd: -1,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: -1,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let mut nfds = 0usize;
        let mut stdout_idx = None;
        let mut stderr_idx = None;

        if let Some(ref out) = stdout_pipe {
            fds[nfds].fd = out.as_raw_fd();
            stdout_idx = Some(nfds);
            nfds += 1;
        }
        if let Some(ref err) = stderr_pipe {
            fds[nfds].fd = err.as_raw_fd();
            stderr_idx = Some(nfds);
            nfds += 1;
        }

        let ready = match sys::poll_fds(&mut fds[..nfds], duration_to_poll_ms(remaining)) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                drop(stdout_pipe.take());
                drop(stderr_pipe.take());
                let _ = kill_and_reap(&mut child, pgid);
                return Err(NixiError::general("failed polling probe subprocess pipes")
                    .with_detail(e.to_string()));
            }
        };

        if ready == 0 {
            continue;
        }

        if let Some(idx) = stdout_idx {
            let revents = fds[idx].revents;
            if revents & libc::POLLNVAL != 0 {
                stdout_pipe = None;
            } else if revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0
                && let Some(ref mut out) = stdout_pipe
                && matches!(
                    drain_nonblocking(out, &mut scratch, |chunk| {
                        push_bounded_head(&mut stdout, chunk, MAX_CAPTURED_BYTES);
                    }),
                    DrainOutcome::Closed
                )
            {
                stdout_pipe = None;
            }
        }

        if let Some(idx) = stderr_idx {
            let revents = fds[idx].revents;
            if revents & libc::POLLNVAL != 0 {
                stderr_pipe = None;
            } else if revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0
                && let Some(ref mut err) = stderr_pipe
                && matches!(
                    drain_nonblocking(err, &mut scratch, |chunk| {
                        stderr.push_slice(chunk);
                    }),
                    DrainOutcome::Closed
                )
            {
                stderr_pipe = None;
            }
        }
    }

    if !timed_out {
        let mut backoff_ms = 1i32;
        loop {
            match child.try_wait() {
                Ok(Some(s)) => {
                    status = Some(s);
                    break;
                }
                Ok(None) => {
                    let remaining = timeout.saturating_sub(start.elapsed());
                    if remaining.is_zero() {
                        status = kill_and_reap(&mut child, pgid);
                        timed_out = true;
                        break;
                    }
                    let wait_ms = duration_to_poll_ms(remaining).min(backoff_ms);
                    let _ = sys::poll_fds(&mut [], wait_ms);
                    backoff_ms = (backoff_ms * 2).min(20);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    let _ = kill_and_reap(&mut child, pgid);
                    return Err(NixiError::general("failed waiting for probe subprocess")
                        .with_detail(e.to_string()));
                }
            }
        }
    }

    Ok(BoundedOutput {
        status_code: status.and_then(|s| s.code()),
        signal: status.and_then(|s| s.signal()),
        stdout,
        stderr: stderr.into_vec(),
        timed_out,
    })
}

/// Converts a child [`ExitStatus`] into `nixi`'s `u8` exit code (`128 + sig` on Unix signal).
#[must_use]
pub fn exit_status_to_u8(status: ExitStatus) -> u8 {
    if let Some(code) = status.code() {
        code as u8
    } else if let Some(sig) = status.signal() {
        exit_code::from_signal(sig)
    } else {
        exit_code::GENERAL
    }
}

/// Runs a supervised child inheriting `stdin`, `stdout`, `stderr`, and the foreground TTY.
///
/// Forwards `SIGINT`/`SIGTERM` via `ACTIVE_CHILD_PID` (without calling `setpgid(0, 0)`, so
/// interactive TTY job control never receives `SIGTTIN`/`SIGTTOU`).
pub fn run_supervised_child(
    program: &Path,
    argv: &[OsString],
    env_pairs: &[(OsString, OsString)],
) -> Result<u8> {
    let mut cmd = Command::new(program);
    if let Some(arg0) = argv.first() {
        cmd.arg0(arg0);
    }
    if let Some(rest) = argv.get(1..) {
        cmd.args(rest);
    }
    cmd.env_clear();
    for (k, v) in env_pairs {
        cmd.env(k, v);
    }
    cmd.stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());

    let mut child = cmd.spawn().map_err(|e| {
        NixiError::general(format!("failed to spawn '{}'", program.display()))
            .with_detail(e.to_string())
    })?;
    signals::set_active_child_pid(child.id() as i32);

    let status = loop {
        match child.wait() {
            Ok(s) => break s,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                signals::set_active_child_pid(0);
                return Err(NixiError::general("failed waiting for child process")
                    .with_detail(e.to_string()));
            }
        }
    };
    signals::set_active_child_pid(0);
    Ok(exit_status_to_u8(status))
}

/// Runs a supervised child inheriting `stdin`/`stdout` while concurrently pumping `stderr`
/// (preventing 64 KiB pipe deadlocks) and checking `should_suppress(&ansi_stripped_stderr)`.
///
/// If the child fails and `should_suppress` returns `true` (e.g., `max-jobs = 0` triggering
/// transparent `proot` fallback), the buffered `stderr` is suppressed; otherwise it is written
/// verbatim to host `stderr`.
pub fn run_supervised_child_with_stderr_scan<F>(
    program: &Path,
    argv: &[OsString],
    env_pairs: &[(OsString, OsString)],
    should_suppress: F,
) -> Result<(u8, bool)>
where
    F: FnOnce(&str) -> bool,
{
    let mut cmd = Command::new(program);
    if let Some(arg0) = argv.first() {
        cmd.arg0(arg0);
    }
    if let Some(rest) = argv.get(1..) {
        cmd.args(rest);
    }
    cmd.env_clear();
    for (k, v) in env_pairs {
        cmd.env(k, v);
    }
    cmd.stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().map_err(|e| {
        NixiError::general(format!("failed to spawn '{}'", program.display()))
            .with_detail(e.to_string())
    })?;
    signals::set_active_child_pid(child.id() as i32);

    // Concurrent stderr pump prevents pipe deadlock if child emits >64 KiB on stderr.
    let stderr_pipe = child.stderr.take();
    let pump = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(pipe) = stderr_pipe {
            let _ = pipe.take(4 * 1024 * 1024).read_to_end(&mut buf);
        }
        buf
    });

    let status = loop {
        match child.wait() {
            Ok(s) => break s,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                signals::set_active_child_pid(0);
                let _ = pump.join();
                return Err(NixiError::general("failed waiting for child process")
                    .with_detail(e.to_string()));
            }
        }
    };
    signals::set_active_child_pid(0);

    let raw_stderr = pump.join().unwrap_or_default();
    let code = exit_status_to_u8(status);
    let stripped = strip_ansi_escapes(&String::from_utf8_lossy(&raw_stderr));
    let matched = code != 0 && should_suppress(&stripped);

    if !matched && !raw_stderr.is_empty() {
        let _ = io::stderr().write_all(&raw_stderr);
    }

    Ok((code, matched))
}

/// Strips ANSI CSI escape sequences (e.g. `\x1b[31;1m`, `\x1b[0m`) from `input`.
#[must_use]
pub fn strip_ansi_escapes(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for next in chars.by_ref() {
                if ('@'..='~').contains(&next) {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Converts a list of `(key, value)` environment pairs into `KEY=VALUE` `OsString` entries for `execve`.
#[must_use]
pub fn format_envp(entries: &[(OsString, OsString)]) -> Vec<OsString> {
    entries
        .iter()
        .map(|(k, v)| {
            let mut s = OsString::with_capacity(k.len() + 1 + v.len());
            s.push(k);
            s.push("=");
            s.push(v);
            s
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_command_succeeds_and_enforces_timeout() {
        let mut ok_cmd = Command::new("/bin/true");
        let out = run_command_with_timeout(&mut ok_cmd, Duration::from_secs(3)).unwrap();
        assert!(out.success());

        let mut slow_cmd = Command::new("/bin/sleep");
        slow_cmd.arg("10");
        let out = run_command_with_timeout(&mut slow_cmd, Duration::from_millis(60)).unwrap();
        assert!(out.timed_out);
        assert!(!out.success());
    }

    #[test]
    fn drains_large_stdout_and_stderr_without_deadlock_and_retains_stderr_tail() {
        let mut cmd = Command::new("/bin/sh");
        cmd.args([
            "-c",
            "printf 'HEAD_STDOUT\\n'; \
             dd if=/dev/zero bs=4096 count=64 2>/dev/null; \
             printf 'HEAD_STDERR\\n' >&2; \
             { dd if=/dev/zero bs=4096 count=64 2>/dev/null; } >&2; \
             printf '\\nTAIL_STDERR_SENTINEL\\n' >&2",
        ]);

        let start = Instant::now();
        let out = run_command_with_timeout(&mut cmd, Duration::from_secs(2)).unwrap();
        let elapsed = start.elapsed();

        assert!(
            out.success(),
            "expected success, got status={:?} signal={:?} timed_out={}",
            out.status_code,
            out.signal,
            out.timed_out
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "large output took too long: {elapsed:?}"
        );
        assert_eq!(out.stdout.len(), MAX_CAPTURED_BYTES);
        assert!(out.stdout.starts_with(b"HEAD_STDOUT\n"));
        assert_eq!(out.stderr.len(), MAX_CAPTURED_BYTES);
        assert!(
            out.stderr.ends_with(b"\nTAIL_STDERR_SENTINEL\n"),
            "expected stderr tail sentinel to be preserved"
        );
    }

    #[test]
    fn fast_child_completes_without_polling_overshoot() {
        // Warm up binary/page cache once before measuring.
        let mut warm = Command::new("/bin/true");
        let _ = run_command_with_timeout(&mut warm, Duration::from_secs(2)).unwrap();

        let mut durations = Vec::with_capacity(5);
        for _ in 0..5 {
            let mut cmd = Command::new("/bin/true");
            let start = Instant::now();
            let out = run_command_with_timeout(&mut cmd, Duration::from_secs(2)).unwrap();
            let elapsed = start.elapsed();
            assert!(out.success());
            durations.push(elapsed);
        }
        durations.sort();
        let median = durations[durations.len() / 2];
        assert!(
            median < Duration::from_millis(10),
            "expected fast child median < 10ms without poll sleep overshoot, got {median:?} (samples: {durations:?})"
        );
    }

    #[test]
    fn child_closing_pipes_early_completes_and_enforces_timeout() {
        let mut ok_cmd = Command::new("/bin/sh");
        ok_cmd.args(["-c", "exec 1>&- 2>&-; sleep 0.03; exit 0"]);
        let out = run_command_with_timeout(&mut ok_cmd, Duration::from_secs(2)).unwrap();
        assert!(out.success());
        assert!(!out.timed_out);

        let mut slow_cmd = Command::new("/bin/sh");
        slow_cmd.args(["-c", "exec 1>&- 2>&-; sleep 10"]);
        let start = Instant::now();
        let out = run_command_with_timeout(&mut slow_cmd, Duration::from_millis(80)).unwrap();
        let elapsed = start.elapsed();
        assert!(out.timed_out);
        assert!(!out.success());
        assert!(
            elapsed < Duration::from_secs(1),
            "early-close timeout took too long: {elapsed:?}"
        );
    }

    #[test]
    fn hung_grandchild_holding_pipes_is_killed_at_deadline() {
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "sleep 30 & echo $!; exit 0"]);

        let start = Instant::now();
        let out = run_command_with_timeout(&mut cmd, Duration::from_millis(100)).unwrap();
        let elapsed = start.elapsed();

        assert!(out.timed_out);
        assert!(!out.success());
        assert!(
            elapsed < Duration::from_secs(1),
            "grandchild timeout took too long: {elapsed:?}"
        );

        let pid_str = String::from_utf8_lossy(&out.stdout);
        let grandchild_pid: i32 = pid_str
            .trim()
            .parse()
            .expect("expected grandchild pid on stdout");

        let wait_start = Instant::now();
        while crate::fs::is_pid_alive(grandchild_pid)
            && wait_start.elapsed() < Duration::from_secs(1)
        {
            thread::sleep(Duration::from_millis(5));
        }
        assert!(
            !crate::fs::is_pid_alive(grandchild_pid),
            "grandchild process {grandchild_pid} should not remain alive after timeout"
        );
    }

    #[test]
    fn strips_nix_ansi_escapes_cleanly() {
        let raw = "\x1b[31;1mlocal builds are disabled\x1b[0m (max-jobs = 0)";
        assert_eq!(
            strip_ansi_escapes(raw),
            "local builds are disabled (max-jobs = 0)"
        );
    }
}
