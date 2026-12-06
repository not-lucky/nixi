//! `stderr`-only diagnostic formatting and BrokenPipe-safe writers (`specs/02-architecture.md` §5).

use std::io::{self, Write};

use crate::env::DebugLevel;

/// Writes a line to `writer`, silently ignoring `BrokenPipe` so piped commands never panic.
pub fn writeln_pipe_safe(writer: &mut dyn Write, line: &str) -> io::Result<()> {
    match writeln!(writer, "{line}") {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        Err(err) => Err(err),
    }
}

/// Formats the canonical 3-part `stderr` fallback notice (`specs/02-architecture.md` §5).
#[must_use]
pub fn format_fallback_notice(blocked: &str, chosen: &str, tip: &str) -> String {
    format!("nixi: {blocked}. Falling back to {chosen}.\nnixi: tip: {tip}")
}

/// Diagnostic logger that writes exclusively to a `stderr`-bound sink.
pub struct Diag<'a> {
    level: DebugLevel,
    stderr: &'a mut dyn Write,
}

impl<'a> Diag<'a> {
    /// Creates a new diagnostic logger writing to `stderr`.
    pub fn new(level: DebugLevel, stderr: &'a mut dyn Write) -> Self {
        Self { level, stderr }
    }

    /// Returns the configured [`DebugLevel`].
    #[must_use]
    pub const fn level(&self) -> DebugLevel {
        self.level
    }

    /// Emits an unconditional notice to `stderr`.
    pub fn notice(&mut self, msg: &str) {
        let _ = writeln_pipe_safe(self.stderr, msg);
    }

    /// Emits a `NIXI_DEBUG>=1` informational message to `stderr`.
    pub fn info(&mut self, msg: &str) {
        if self.level >= DebugLevel::Info {
            let _ = writeln_pipe_safe(self.stderr, &format!("nixi: info: {msg}"));
        }
    }

    /// Emits a `NIXI_DEBUG=2` trace message to `stderr`.
    pub fn trace(&mut self, msg: &str) {
        if self.level >= DebugLevel::Trace {
            let _ = writeln_pipe_safe(self.stderr, &format!("nixi: trace: {msg}"));
        }
    }

    /// Emits the 3-part fallback notice to `stderr`.
    pub fn fallback_notice(&mut self, blocked: &str, chosen: &str, tip: &str) {
        let formatted = format_fallback_notice(blocked, chosen, tip);
        self.notice(&formatted);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_by_debug_level() {
        let mut buf = Vec::new();
        {
            let mut d = Diag::new(DebugLevel::Quiet, &mut buf);
            d.info("hidden info");
            d.trace("hidden trace");
            d.notice("always shown");
        }
        let s = String::from_utf8(buf).unwrap();
        assert!(!s.contains("hidden info"));
        assert!(!s.contains("hidden trace"));
        assert!(s.contains("always shown"));
    }

    #[test]
    fn formats_three_part_fallback_notice() {
        let msg = format_fallback_notice(
            "Ubuntu AppArmor restricts unprivileged user namespaces",
            "proot",
            "run 'nixi doctor' for remediation details",
        );
        assert!(msg.contains("Ubuntu AppArmor"));
        assert!(msg.contains("Falling back to proot"));
        assert!(msg.contains("nixi: tip:"));
    }
}
