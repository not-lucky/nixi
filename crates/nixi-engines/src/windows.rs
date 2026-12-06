//! Windows three-tier rootless engine architecture (`specs/06-engine-windows.md`):
//! - Tier 1: Dedicated `nixi` WSL2 distro (`wsl`) with `/etc/wsl.conf` (`appendWindowsPath = false`),
//!   `wslrelay` loopback + 256-bit CSPRNG token (user-only DACL), and `wsl.exe` pipe fallback.
//! - Tier 2: WHPX (`WinHvPlatform.dll`) Linux micro-VM (`vm`) with user-only DACL Named Pipe
//!   (`\\.\pipe\nixi-<user-sid>-<home-hash>`, `PIPE_REJECT_REMOTE_CLIENTS`).
//! - Tier 3: Rootless user-space QEMU TCG fallback with 3-part `stderr` performance notice.
//! - Windows `.old` rename self-update dance and atomic `.exe` shim re-sync helpers.

use std::path::{Path, PathBuf};

use nixi_core::blake3::hash as blake3_hash;
use nixi_core::env::EngineKind;
use nixi_core::nixbase32::hex_encode;

/// Dedicated WSL2 distribution name managed by `nixi` (`specs/06` §2).
pub const NIXI_WSL_DISTRO_NAME: &str = "nixi";

/// Tuned `/etc/wsl.conf` embedded in the dedicated `nixi` WSL2 distro (`specs/06` §2).
pub const NIXI_WSL_CONF: &str = "[interop]\nappendWindowsPath = false\n";

/// Selected Windows execution backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowsBackend {
    /// Tier 1: Dedicated `nixi` WSL2 distro.
    Wsl2,
    /// Tier 2: WHPX (`WinHvPlatform.dll`) Linux micro-VM.
    WhpxVm,
    /// Tier 3: Rootless user-space QEMU TCG lightweight VM fallback.
    UserSpaceTcgVm,
}

/// Capabilities observed on a Windows host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowsHostCapabilities {
    pub wsl2_available: bool,
    pub whpx_available: bool,
    pub tcg_available: bool,
}

/// Parsed entry from `wsl.exe --list --verbose` (invoked with `WSL_UTF8=1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WslDistroInfo {
    pub name: String,
    pub state: String,
    pub version: u8,
    pub is_default: bool,
}

/// Selects the active Windows backend according to `specs/06` §1.
#[must_use]
pub fn select_windows_backend(
    caps: WindowsHostCapabilities,
    engine_override: Option<EngineKind>,
) -> Option<WindowsBackend> {
    if let Some(forced) = engine_override {
        return match forced {
            EngineKind::Wsl if caps.wsl2_available => Some(WindowsBackend::Wsl2),
            EngineKind::Vm if caps.whpx_available => Some(WindowsBackend::WhpxVm),
            EngineKind::Vm if caps.tcg_available => Some(WindowsBackend::UserSpaceTcgVm),
            _ => None,
        };
    }
    if caps.wsl2_available {
        return Some(WindowsBackend::Wsl2);
    }
    if caps.whpx_available {
        return Some(WindowsBackend::WhpxVm);
    }
    if caps.tcg_available {
        return Some(WindowsBackend::UserSpaceTcgVm);
    }
    None
}

/// Parses UTF-8 output of `wsl.exe --list --verbose` (`WSL_UTF8=1`).
#[must_use]
pub fn parse_wsl_list_verbose(stdout: &str) -> Vec<WslDistroInfo> {
    let mut distros = Vec::new();
    for (idx, raw) in stdout.lines().enumerate() {
        let cleaned = raw.trim().trim_start_matches('\u{feff}');
        if cleaned.is_empty() || idx == 0 && cleaned.starts_with("NAME") {
            continue;
        }
        let (is_default, rest) = if let Some(r) = cleaned.strip_prefix('*') {
            (true, r.trim())
        } else {
            (false, cleaned)
        };
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.len() >= 3
            && let Ok(version) = parts[2].parse::<u8>()
        {
            distros.push(WslDistroInfo {
                name: parts[0].to_string(),
                state: parts[1].to_string(),
                version,
                is_default,
            });
        }
    }
    distros
}

/// Returns `true` if the dedicated `nixi` WSL2 distro is already imported at version 2.
#[must_use]
pub fn has_nixi_wsl2_distro(distros: &[WslDistroInfo]) -> bool {
    distros
        .iter()
        .any(|d| d.name == NIXI_WSL_DISTRO_NAME && d.version == 2)
}

/// Builds the `wsl.exe` argument vector to import the dedicated `nixi` WSL2 distro (`specs/06` §2).
#[must_use]
pub fn build_wsl_import_args(distro_dir: &Path, rootfs_tar: &Path) -> Vec<String> {
    vec![
        "--import".to_string(),
        NIXI_WSL_DISTRO_NAME.to_string(),
        distro_dir.display().to_string(),
        rootfs_tar.display().to_string(),
        "--version".to_string(),
        "2".to_string(),
    ]
}

/// Derives the deterministic user-only DACL Windows Named Pipe path for WHPX/TCG micro-VM IPC:
/// `\\.\pipe\nixi-<user-sid>-<home-hash>` (`specs/06` §3).
#[must_use]
pub fn windows_vm_named_pipe_path(user_sid: &str, nixi_home: &str) -> String {
    let h = blake3_hash(nixi_home.as_bytes());
    let short_hash = hex_encode(&h[..8]);
    format!(r"\\.\pipe\nixi-{user_sid}-{short_hash}")
}

/// Returns the 3-part `stderr` fallback notice emitted when Windows Tier 3 TCG emulation is active
/// (`specs/06` §4).
#[must_use]
pub const fn tcg_fallback_notice() -> (&'static str, &'static str, &'static str) {
    (
        "WSL2 and WHPX hypervisor are unavailable on this Windows host",
        "rootless user-space VM (QEMU TCG, ~10x-30x slower than native)",
        "enable WSL2 ('wsl --install') or set NIXI_REMOTE for native build performance",
    )
}

/// Computes the `.old` backup and `.new` staging paths for the Windows locked-executable
/// `nixi update` rename dance (`specs/09` §4, `ROADMAP.md` v1.0).
#[must_use]
pub fn windows_update_swap_paths(current_exe: &Path) -> (PathBuf, PathBuf) {
    let mut old_name = current_exe.as_os_str().to_os_string();
    old_name.push(".old");
    let mut new_name = current_exe.as_os_str().to_os_string();
    new_name.push(".new");
    (PathBuf::from(old_name), PathBuf::from(new_name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_wsl_list_and_selects_windows_tiers() {
        let sample = "\
  NAME      STATE           VERSION\r\n\
* Ubuntu    Running         2\r\n\
  nixi      Stopped         2\r\n";
        let distros = parse_wsl_list_verbose(sample);
        assert_eq!(distros.len(), 2);
        assert!(distros[0].is_default);
        assert!(has_nixi_wsl2_distro(&distros));

        let all = WindowsHostCapabilities {
            wsl2_available: true,
            whpx_available: true,
            tcg_available: true,
        };
        assert_eq!(
            select_windows_backend(all, None),
            Some(WindowsBackend::Wsl2)
        );
        assert_eq!(
            select_windows_backend(all, Some(EngineKind::Vm)),
            Some(WindowsBackend::WhpxVm)
        );
        let locked = WindowsHostCapabilities {
            wsl2_available: false,
            whpx_available: false,
            tcg_available: true,
        };
        assert_eq!(
            select_windows_backend(locked, None),
            Some(WindowsBackend::UserSpaceTcgVm)
        );
        assert!(
            windows_vm_named_pipe_path("S-1-5-21-1001", r"C:\Users\alice\.nixi")
                .starts_with(r"\\.\pipe\nixi-S-1-5-21-1001-")
        );
        let (old_p, new_p) = windows_update_swap_paths(Path::new(r"C:\bin\nixi.exe"));
        assert!(old_p.to_string_lossy().ends_with("nixi.exe.old"));
        assert!(new_p.to_string_lossy().ends_with("nixi.exe.new"));
    }
}
