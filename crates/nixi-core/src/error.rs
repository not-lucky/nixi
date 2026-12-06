//! Plain-English domain errors with exit code mapping and debug-gated internal causes.

use std::fmt;

use crate::env::DebugLevel;
use crate::exit_code;

/// Structured error returned by `nixi` operations.
///
/// Normal user-facing rendering prints only `message` and an optional actionable `tip`.
/// Internal diagnostic details (`detail`) are surfaced only at [`DebugLevel::Trace`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NixiError {
    code: u8,
    message: String,
    tip: Option<String>,
    detail: Option<String>,
}

impl NixiError {
    /// Creates a general operational error (exit code `1`).
    #[must_use]
    pub fn general(message: impl Into<String>) -> Self {
        Self {
            code: exit_code::GENERAL,
            message: message.into(),
            tip: None,
            detail: None,
        }
    }

    /// Creates an invalid CLI usage or environment variable error (exit code `2`).
    #[must_use]
    pub fn usage(message: impl Into<String>) -> Self {
        Self {
            code: exit_code::USAGE,
            message: message.into(),
            tip: None,
            detail: None,
        }
    }

    /// Creates an engine unavailability error (exit code `3`).
    #[must_use]
    pub fn engine_unavailable(message: impl Into<String>) -> Self {
        Self {
            code: exit_code::ENGINE_UNAVAILABLE,
            message: message.into(),
            tip: None,
            detail: None,
        }
    }

    /// Creates a cryptographic, TLS, or security invariant error (exit code `4`).
    #[must_use]
    pub fn security(message: impl Into<String>) -> Self {
        Self {
            code: exit_code::SECURITY,
            message: message.into(),
            tip: None,
            detail: None,
        }
    }

    /// Attaches one actionable remediation tip for the user.
    #[must_use]
    pub fn with_tip(mut self, tip: impl Into<String>) -> Self {
        self.tip = Some(tip.into());
        self
    }

    /// Attaches an internal diagnostic cause shown only when `NIXI_DEBUG=2`.
    #[must_use]
    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    /// Returns the `nixi` exit code associated with this error.
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        self.code
    }

    /// Returns the plain-English user message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Formats the error for `stderr` respecting `debug_level`.
    #[must_use]
    pub fn format_for_stderr(&self, debug_level: DebugLevel) -> String {
        let mut out = format!("nixi: error: {}", self.message);
        if let Some(tip) = &self.tip {
            out.push_str("\nnixi: tip: ");
            out.push_str(tip);
        }
        if debug_level == DebugLevel::Trace
            && let Some(detail) = &self.detail
        {
            out.push_str("\nnixi: debug: ");
            out.push_str(detail);
        }
        out
    }
}

impl fmt::Display for NixiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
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
}
