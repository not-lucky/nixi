//! Async-signal-safe `SIGINT`/`SIGTERM` handling (`specs/01-security-and-invariants.md` §8).

#[allow(unsafe_code)] // Scoped strictly to POSIX sigaction(2) and async-signal-safe kill(2).
mod sys {
    use std::sync::Once;
    use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};

    static INSTALLED: Once = Once::new();
    static INTERRUPTED: AtomicBool = AtomicBool::new(false);
    static ACTIVE_CHILD_PGID: AtomicI32 = AtomicI32::new(0);
    static ACTIVE_CHILD_PID: AtomicI32 = AtomicI32::new(0);

    /// Async-signal-safe handler: touches only lock-free atomics and `libc::kill`.
    extern "C" fn handle_signal(sig: libc::c_int) {
        INTERRUPTED.store(true, Ordering::SeqCst);
        let pgid = ACTIVE_CHILD_PGID.load(Ordering::SeqCst);
        if pgid > 0 {
            // SAFETY: `libc::kill` is POSIX async-signal-safe; `-pgid` is a valid negative PGID
            // because `pgid > 0` and `i32::MIN` cannot be reached.
            unsafe {
                libc::kill(-pgid, sig);
            }
        }
        let pid = ACTIVE_CHILD_PID.load(Ordering::SeqCst);
        if pid > 0 {
            // SAFETY: `libc::kill` is POSIX async-signal-safe; `pid > 0` targets only the
            // supervised child without disturbing the foreground terminal process group.
            unsafe {
                libc::kill(pid, sig);
            }
        }
    }

    /// Installs `SIGINT` and `SIGTERM` handlers once with `SA_RESTART` cleared so blocking
    /// syscalls return `EINTR` immediately on interruption.
    pub fn install_handlers() {
        INSTALLED.call_once(|| {
            let mut action = std::mem::MaybeUninit::<libc::sigaction>::zeroed();
            // SAFETY: Zeroed `sigaction` is a valid initial C struct before populating fields.
            let action_ptr = action.as_mut_ptr();
            // SAFETY: `action_ptr` points to valid writable stack memory of `libc::sigaction`.
            unsafe {
                (*action_ptr).sa_sigaction = handle_signal as *const () as usize;
                // Deliberately 0 (no SA_RESTART) so blocking syscalls return EINTR.
                (*action_ptr).sa_flags = 0;
                libc::sigemptyset(&raw mut (*action_ptr).sa_mask);
            }
            // SAFETY: `action` is fully initialized above.
            let sa = unsafe { action.assume_init() };
            for sig in [libc::SIGINT, libc::SIGTERM] {
                // SAFETY: `sa` is a valid `sigaction` with an async-signal-safe handler;
                // null `oldact` is explicitly permitted by POSIX `sigaction(2)`.
                unsafe {
                    libc::sigaction(sig, &raw const sa, std::ptr::null_mut());
                }
            }
        });
    }

    /// Returns `true` if `SIGINT` or `SIGTERM` has been received.
    #[must_use]
    pub fn is_interrupted() -> bool {
        INTERRUPTED.load(Ordering::SeqCst)
    }

    /// Clears the interruption flag (intended for test isolation).
    pub fn clear_interrupted() {
        INTERRUPTED.store(false, Ordering::SeqCst);
    }

    /// Registers an active non-TTY child process group ID to receive forwarded `SIGINT`/`SIGTERM`,
    /// or `0` to unregister.
    pub fn set_active_child_pgid(pgid: i32) {
        ACTIVE_CHILD_PGID.store(pgid.max(0), Ordering::SeqCst);
    }

    /// Registers an active TTY-inheriting supervised child PID to receive forwarded signals,
    /// or `0` to unregister.
    pub fn set_active_child_pid(pid: i32) {
        ACTIVE_CHILD_PID.store(pid.max(0), Ordering::SeqCst);
    }
}

pub use sys::{
    clear_interrupted, install_handlers, is_interrupted, set_active_child_pgid,
    set_active_child_pid,
};
