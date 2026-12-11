//! Plain-English domain errors with exit code mapping and debug-gated internal causes.

use std::fmt;

use crate::env::DebugLevel;
use crate::exit_code;

/// Structured error returned by `nixi` operations.
///
/// Normal user-facing rendering prints only `message` and an optional actionable `tip`.
/// Internal diagnostic details (`detail`) are surfaced only at [`DebugLevel::Trace`].
#[derive(Debug, Clone, PartialEq, Eq)]
struct NixiErrorInner {
    message: String,
    tip: Option<String>,
    detail: Option<String>,
    code: u8,
}

/// Boxed to keep `size_of::<NixiError>() == 8` so every `Result<T>` stays compact on the stack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NixiError(Box<NixiErrorInner>);

impl NixiError {
    fn new(code: u8, message: String) -> Self {
        Self(Box::new(NixiErrorInner {
            message,
            tip: None,
            detail: None,
            code,
        }))
    }

    /// Creates a general operational error (exit code `1`).
    #[must_use]
    pub fn general(message: impl Into<String>) -> Self {
        Self::new(exit_code::GENERAL, message.into())
    }

    /// Creates an invalid CLI usage or environment variable error (exit code `2`).
    #[must_use]
    pub fn usage(message: impl Into<String>) -> Self {
        Self::new(exit_code::USAGE, message.into())
    }

    /// Creates an engine unavailability error (exit code `3`).
    #[must_use]
    pub fn engine_unavailable(message: impl Into<String>) -> Self {
        Self::new(exit_code::ENGINE_UNAVAILABLE, message.into())
    }

    /// Creates a cryptographic, TLS, or security invariant error (exit code `4`).
    #[must_use]
    pub fn security(message: impl Into<String>) -> Self {
        Self::new(exit_code::SECURITY, message.into())
    }

    /// Attaches one actionable remediation tip for the user.
    #[must_use]
    pub fn with_tip(mut self, tip: impl Into<String>) -> Self {
        self.0.tip = Some(tip.into());
        self
    }

    /// Attaches an internal diagnostic cause shown only when `NIXI_DEBUG=2`.
    #[must_use]
    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.0.detail = Some(detail.into());
        self
    }

    /// Returns the `nixi` exit code associated with this error.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        self.0.code
    }

    /// Returns the plain-English user message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.0.message
    }

    /// Formats the error for `stderr` respecting `debug_level`.
    #[must_use]
    pub fn format_for_stderr(&self, debug_level: DebugLevel) -> String {
        let mut out = format!("nixi: error: {}", self.0.message);
        if let Some(tip) = &self.0.tip {
            out.push_str("\nnixi: tip: ");
            out.push_str(tip);
        }
        if debug_level == DebugLevel::Trace
            && let Some(detail) = &self.0.detail
        {
            out.push_str("\nnixi: debug: ");
            out.push_str(detail);
        }
        out
    }
}

impl fmt::Display for NixiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0.message)
    }
}

impl std::error::Error for NixiError {}

/// Convenience result alias used across `nixi` crates.
pub type Result<T> = std::result::Result<T, NixiError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trace_detail_hidden_at_quiet_and_info() {
        let err = NixiError::general("failed to extract payload")
            .with_tip("check disk space")
            .with_detail("io::ErrorKind::StorageFull at /internal/path");

        let quiet = err.format_for_stderr(DebugLevel::Quiet);
        assert!(quiet.contains("failed to extract payload"));
        assert!(quiet.contains("check disk space"));
        assert!(!quiet.contains("/internal/path"));

        let trace = err.format_for_stderr(DebugLevel::Trace);
        assert!(trace.contains("/internal/path"));
    }

    #[test]
    fn nixi_error_is_pointer_sized_and_maps_exit_codes() {
        assert_eq!(
            std::mem::size_of::<NixiError>(),
            std::mem::size_of::<usize>()
        );
        assert_eq!(
            std::mem::size_of::<Result<u64>>(),
            2 * std::mem::size_of::<usize>()
        );
        assert_eq!(NixiError::general("g").exit_code(), exit_code::GENERAL);
        assert_eq!(NixiError::usage("u").exit_code(), exit_code::USAGE);
        assert_eq!(
            NixiError::engine_unavailable("e").exit_code(),
            exit_code::ENGINE_UNAVAILABLE
        );
        assert_eq!(NixiError::security("s").exit_code(), exit_code::SECURITY);
        assert_eq!(NixiError::general("plain").to_string(), "plain");
    }
}
