//! Strict boundary validation for `nixi` environment variables (`specs/01` §7, `specs/02` §4).

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use crate::error::{NixiError, Result};

/// Supported Linux rootless execution backends in Milestone 2 (`v0.5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum EngineKind {
    /// Tier 1: In-process Linux user + mount namespaces (`unshare` + `pivot_root`).
    Namespace = 1,
    /// Tier 2: Host system `/usr/bin/bwrap`.
    Bwrap = 2,
    /// Tier 3: Full-NAR 10-byte `/tmp/nXXXX` binary path rewriting + local substituter proxy.
    Rewrite = 3,
    /// Tier 4: Bundled static `proot` (`ptrace` path virtualization).
    Proot = 4,
    /// Micro-VM backend (macOS Virtualization.framework / Windows WHPX or TCG).
    Vm = 5,
    /// Windows WSL2 dedicated `nixi` distro backend.
    Wsl = 6,
}

impl EngineKind {
    /// Parses an exact case-sensitive `NIXI_ENGINE` string.
    pub fn parse(raw: &str) -> Result<Self> {
        match raw {
            "namespace" => Ok(Self::Namespace),
            "bwrap" => Ok(Self::Bwrap),
            "rewrite" => Ok(Self::Rewrite),
            "proot" => Ok(Self::Proot),
            "vm" => Ok(Self::Vm),
            "wsl" => Ok(Self::Wsl),
            _ => Err(NixiError::usage(format!(
                "invalid NIXI_ENGINE value '{raw}'; valid values are: namespace, bwrap, rewrite, proot, vm, wsl"
            ))),
        }
    }

    /// Returns the canonical `NIXI_ENGINE` name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Namespace => "namespace",
            Self::Bwrap => "bwrap",
            Self::Rewrite => "rewrite",
            Self::Proot => "proot",
            Self::Vm => "vm",
            Self::Wsl => "wsl",
        }
    }

    /// Decodes a persisted binary tag from `state/engine.bin`.
    #[must_use]
    pub const fn from_u8(tag: u8) -> Option<Self> {
        match tag {
            1 => Some(Self::Namespace),
            2 => Some(Self::Bwrap),
            3 => Some(Self::Rewrite),
            4 => Some(Self::Proot),
            5 => Some(Self::Vm),
            6 => Some(Self::Wsl),
            _ => None,
        }
    }
}

/// Verbosity level controlled by `NIXI_DEBUG={0,1,2}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum DebugLevel {
    /// `0`: Quiet normal operation.
    #[default]
    Quiet = 0,
    /// `1`: Engine selection, probe outcomes, and fallback decisions on `stderr`.
    Info = 1,
    /// `2`: Full redacted trace including sanitized argv, mounts, and internal causes.
    Trace = 2,
}

impl DebugLevel {
    /// Parses an exact `NIXI_DEBUG` value (`0`, `1`, or `2`).
    pub fn parse(raw: &str) -> Result<Self> {
        match raw {
            "0" => Ok(Self::Quiet),
            "1" => Ok(Self::Info),
            "2" => Ok(Self::Trace),
            _ => Err(NixiError::usage(format!(
                "invalid NIXI_DEBUG value '{raw}'; valid values are: 0, 1, 2"
            ))),
        }
    }
}

/// Validated runtime configuration parsed once at the process boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvConfig {
    /// Validated absolute `$NIXI_HOME` directory path.
    pub nixi_home: PathBuf,
    /// `true` when `NIXI_HOME` was explicitly set by the user (disables host `/nix` passthrough).
    pub nixi_home_explicit: bool,
    /// Explicit `NIXI_ENGINE` override, or `None` for automatic ladder probing.
    pub engine_override: Option<EngineKind>,
    /// Validated `NIXI_DEBUG` level.
    pub debug: DebugLevel,
    /// User's `$HOME` directory if available.
    pub home_dir: Option<PathBuf>,
}

impl EnvConfig {
    /// Parses and validates `NIXI_HOME`, `NIXI_ENGINE`, and `NIXI_DEBUG` from the process environment.
    pub fn from_process_env() -> Result<Self> {
        Self::from_env_lookup(|key| std::env::var_os(key))
    }

    /// Parses and validates configuration using an injectable environment lookup (for deterministic tests).
    pub fn from_env_lookup<F>(get: F) -> Result<Self>
    where
        F: Fn(&str) -> Option<OsString>,
    {
        let home_dir = get("HOME").filter(|v| !v.is_empty()).map(PathBuf::from);

        let debug = match get("NIXI_DEBUG") {
            None => DebugLevel::Quiet,
            Some(val) => {
                let s = val.to_str().ok_or_else(|| {
                    NixiError::usage("NIXI_DEBUG must be valid UTF-8 (0, 1, or 2)")
                })?;
                DebugLevel::parse(s)?
            }
        };

        let engine_override = match get("NIXI_ENGINE") {
            None => None,
            Some(val) => {
                let s = val.to_str().ok_or_else(|| {
                    NixiError::usage(
                        "NIXI_ENGINE must be valid UTF-8 (namespace, bwrap, rewrite, or proot)",
                    )
                })?;
                Some(EngineKind::parse(s)?)
            }
        };

        let (nixi_home, nixi_home_explicit) = match get("NIXI_HOME") {
            Some(raw) => (validate_nixi_home(&raw, home_dir.as_deref())?, true),
            None => {
                let home = home_dir.as_ref().ok_or_else(|| {
                    NixiError::usage("HOME is not set and NIXI_HOME is unset")
                        .with_tip("set NIXI_HOME to an absolute directory path")
                })?;
                let default_home = home.join(".nixi");
                validate_nixi_home(default_home.as_os_str(), Some(home.as_path()))?;
                (default_home, false)
            }
        };

        Ok(Self {
            nixi_home,
            nixi_home_explicit,
            engine_override,
            debug,
            home_dir,
        })
    }
}

/// Validates `NIXI_HOME` per `specs/01` §7 and prevents `proot -b` (`:`) and `nix.conf` (`\n`/`\r`) injection.
pub fn validate_nixi_home(raw: &OsStr, home_dir: Option<&Path>) -> Result<PathBuf> {
    let bytes = raw.as_bytes();
    if bytes.is_empty() {
        return Err(NixiError::usage("NIXI_HOME must not be empty"));
    }
    if bytes.contains(&0) {
        return Err(NixiError::usage("NIXI_HOME must not contain NUL bytes"));
    }
    if bytes.contains(&b'\n') || bytes.contains(&b'\r') {
        return Err(NixiError::usage(
            "NIXI_HOME must not contain newline characters",
        ));
    }
    if bytes.contains(&b':') {
        return Err(NixiError::usage(
            "NIXI_HOME must not contain ':' (conflicts with proot bind-mount syntax)",
        ));
    }

    let expanded = if bytes == b"~" {
        let home = home_dir
            .ok_or_else(|| NixiError::usage("NIXI_HOME uses '~' expansion, but HOME is not set"))?;
        home.to_path_buf()
    } else if let Some(rest) = bytes.strip_prefix(b"~/") {
        let home = home_dir.ok_or_else(|| {
            NixiError::usage("NIXI_HOME uses '~/' expansion, but HOME is not set")
        })?;
        home.join(OsStr::from_bytes(rest))
    } else if bytes.starts_with(b"~") {
        return Err(NixiError::usage(
            "NIXI_HOME does not support '~user' expansion; provide an absolute path",
        ));
    } else {
        PathBuf::from(raw)
    };

    if !expanded.is_absolute() {
        return Err(NixiError::usage(
            "NIXI_HOME must be an absolute path (after '~' expansion)",
        ));
    }

    Ok(expanded)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn lookup(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> {
        let map: HashMap<String, OsString> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), OsString::from(v)))
            .collect();
        move |k: &str| map.get(k).cloned()
    }

    #[test]
    fn defaults_to_home_dot_nixi() {
        let cfg = EnvConfig::from_env_lookup(lookup(&[("HOME", "/home/alice")])).unwrap();
        assert_eq!(cfg.nixi_home, PathBuf::from("/home/alice/.nixi"));
        assert!(!cfg.nixi_home_explicit);
        assert_eq!(cfg.engine_override, None);
        assert_eq!(cfg.debug, DebugLevel::Quiet);
    }

    #[test]
    fn expands_tilde_in_nixi_home() {
        let cfg = EnvConfig::from_env_lookup(lookup(&[
            ("HOME", "/home/alice"),
            ("NIXI_HOME", "~/custom-nixi"),
        ]))
        .unwrap();
        assert_eq!(cfg.nixi_home, PathBuf::from("/home/alice/custom-nixi"));
        assert!(cfg.nixi_home_explicit);
    }

    #[test]
    fn allows_spaces_in_absolute_nixi_home() {
        let cfg = EnvConfig::from_env_lookup(lookup(&[
            ("HOME", "/home/alice"),
            ("NIXI_HOME", "/tmp/my nixi home"),
        ]))
        .unwrap();
        assert_eq!(cfg.nixi_home, PathBuf::from("/tmp/my nixi home"));
    }

    #[test]
    fn rejects_invalid_nixi_home_values() {
        for bad in [
            "",
            "relative/path",
            "./nixi",
            "~bob/nixi",
            "/tmp/a:b",
            "/tmp/a\nb",
        ] {
            let err =
                EnvConfig::from_env_lookup(lookup(&[("HOME", "/home/alice"), ("NIXI_HOME", bad)]))
                    .unwrap_err();
            assert_eq!(err.exit_code(), crate::exit_code::USAGE, "input: {bad:?}");
        }

        let with_nul = OsStr::from_bytes(b"/tmp/bad\0path");
        let err = validate_nixi_home(with_nul, Some(Path::new("/home/alice"))).unwrap_err();
        assert_eq!(err.exit_code(), crate::exit_code::USAGE);
    }

    #[test]
    fn validates_nixi_engine_case_sensitively() {
        assert_eq!(
            EngineKind::parse("namespace").unwrap(),
            EngineKind::Namespace
        );
        assert_eq!(EngineKind::parse("bwrap").unwrap(), EngineKind::Bwrap);
        assert_eq!(EngineKind::parse("rewrite").unwrap(), EngineKind::Rewrite);
        assert_eq!(EngineKind::parse("proot").unwrap(), EngineKind::Proot);

        assert_eq!(EngineKind::parse("vm").unwrap(), EngineKind::Vm);
        assert_eq!(EngineKind::parse("wsl").unwrap(), EngineKind::Wsl);

        for bad in ["", "NAMESPACE", "REWRITE", "VM", "WSL", "docker", "remote"] {
            let err = EngineKind::parse(bad).unwrap_err();
            assert_eq!(err.exit_code(), crate::exit_code::USAGE);
        }
    }

    #[test]
    fn validates_nixi_debug() {
        assert_eq!(DebugLevel::parse("0").unwrap(), DebugLevel::Quiet);
        assert_eq!(DebugLevel::parse("1").unwrap(), DebugLevel::Info);
        assert_eq!(DebugLevel::parse("2").unwrap(), DebugLevel::Trace);

        for bad in ["", "3", "-1", "true", "debug"] {
            let err = DebugLevel::parse(bad).unwrap_err();
            assert_eq!(err.exit_code(), crate::exit_code::USAGE);
        }
    }
}
