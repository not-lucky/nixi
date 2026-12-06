//! Process exit code contract for `nixi` (`specs/02-architecture.md` §5).

use std::process::ExitCode;

/// Success.
pub const OK: u8 = 0;
/// General runtime, I/O, or operational failure.
pub const GENERAL: u8 = 1;
/// Invalid CLI usage or invalid `NIXI_*` environment variable value.
pub const USAGE: u8 = 2;
/// Requested `NIXI_ENGINE` unavailable or no viable engine available on host.
pub const ENGINE_UNAVAILABLE: u8 = 3;
/// Cryptographic verification, strict TLS, or security invariant failure.
pub const SECURITY: u8 = 4;

/// Converts a raw Unix signal number to the POSIX shell exit code (`128 + signal`).
#[must_use]
pub fn from_signal(signal: i32) -> u8 {
    let clamped = signal.clamp(1, 127) as u8;
    128u8.saturating_add(clamped)
}

/// Converts a `u8` status code into [`std::process::ExitCode`].
pub fn to_exit_code(code: u8) -> ExitCode {
    ExitCode::from(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signal_exit_codes_follow_posix_convention() {
        assert_eq!(from_signal(2), 130); // SIGINT
        assert_eq!(from_signal(9), 137); // SIGKILL
        assert_eq!(from_signal(15), 143); // SIGTERM
    }
}
