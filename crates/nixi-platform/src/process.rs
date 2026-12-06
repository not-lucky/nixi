//! Safe direct `execve` replacement, bounded-timeout probe execution, and TTY-safe supervised
//! child execution (`specs/01` §4, §8).

use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use nixi_core::error::{NixiError, Result};
use nixi_core::exit_code;

use crate::signals;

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

#[allow(unsafe_code)] // Scoped strictly to execve(2), setpgid(2), kill(2), and poll(2).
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

    /// Short `poll(2)` wait used while polling a child process before its timeout expires.
    pub fn poll_ms(ms: i32) {
        // SAFETY: `poll(NULL, 0, ms)` is valid POSIX when `nfds == 0`.
        unsafe {
            libc::poll(std::ptr::null_mut(), 0, ms);
        }
    }
}

pub use sys::exec_replace;

/// Spawns `cmd` in its own process group and enforces a hard wall-clock `timeout`.
///
/// On timeout, sends `SIGKILL` to the child's entire process group and reaps it cleanly.
/// Single-threaded (no extra threads spawned).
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
    let mut backoff_ms = 1;

    let (status, timed_out) = loop {
        match child.try_wait() {
            Ok(Some(status)) => break (Some(status), false),
            Ok(None) => {
                if start.elapsed() >= timeout {
                    sys::kill_pgid(pgid);
                    let _ = child.kill();
                    let status = child.wait().ok();
                    break (status, true);
                }
                sys::poll_ms(backoff_ms);
                backoff_ms = (backoff_ms * 2).min(20);
            }
            Err(e) => {
                sys::kill_pgid(pgid);
                let _ = child.wait();
                return Err(NixiError::general("failed waiting for probe subprocess")
                    .with_detail(e.to_string()));
            }
        }
    };

    let mut stdout = Vec::new();
    if let Some(out) = child.stdout.take() {
        let _ = out.take(64 * 1024).read_to_end(&mut stdout);
    }
    let mut stderr = Vec::new();
    if let Some(err) = child.stderr.take() {
        let _ = err.take(64 * 1024).read_to_end(&mut stderr);
    }

    Ok(BoundedOutput {
        status_code: status.and_then(|s| s.code()),
        signal: status.and_then(|s| s.signal()),
        stdout,
        stderr,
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
    fn strips_nix_ansi_escapes_cleanly() {
        let raw = "\x1b[31;1mlocal builds are disabled\x1b[0m (max-jobs = 0)";
        assert_eq!(
            strip_ansi_escapes(raw),
            "local builds are disabled (max-jobs = 0)"
        );
    }
}
