//! macOS two-tier rootless engine architecture (`specs/05-engine-macos.md`):
//! - Tier 1: Native Mach-O rewriting (`rewrite`) with in-process `CS_ADHOC` signing and
//!   mandatory atomic `rename(2)` for XNU `vnode` code-signature cache invalidation.
//! - Tier 2: Silent `Virtualization.framework` Linux micro-VM (`vm`) with `ext4` `/nix/store`,
//!   VirtioFS workspace mount, `vsock` `nixi-agent`, 60 s idle pause / `<500ms` wake, and
//!   Darwin-only target mismatch diagnostics.
//! - Host `/nix` APFS volume daemon passthrough.

use std::ffi::OsString;
use std::path::Path;
use std::time::Duration;

use nixi_core::env::EngineKind;

/// macOS host Nix daemon socket path on APFS `/nix` volumes (`specs/05` §5).
pub const MACOS_HOST_NIX_DAEMON_SOCKET: &str = "/nix/var/nix/daemon-socket/socket";
/// macOS `/private/tmp` canonical directory checked for sticky-bit safety (`specs/05` §2).
pub const MACOS_PRIVATE_TMP: &str = "/private/tmp";
/// Idle duration before pausing the `Virtualization.framework` micro-VM (`specs/05` §4).
pub const MACOS_VM_IDLE_PAUSE: Duration = Duration::from_secs(60);
/// Extended idle duration before shutting down the micro-VM.
pub const MACOS_VM_IDLE_SHUTDOWN: Duration = Duration::from_secs(30 * 60);
/// Cold boot timeout budget (`specs/01` §8).
pub const MACOS_VM_COLD_BOOT_TIMEOUT: Duration = Duration::from_secs(20);

/// Selected macOS execution backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacOsBackend {
    /// Clean passthrough to an existing host `/nix` APFS volume + daemon.
    HostApfsPassthrough,
    /// Tier 1 native Mach-O rewriting + `CS_ADHOC` in-process signing.
    NativeRewrite,
    /// Tier 2 silent `Virtualization.framework` Linux micro-VM.
    VirtualizationVm,
}

/// Capabilities observed on a macOS host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MacOsHostCapabilities {
    pub host_nix_apfs_present: bool,
    pub private_tmp_sticky_ok: bool,
    pub rewrite_slot_ok: bool,
    pub virtualization_supported: bool,
}

/// Lifecycle state machine for the silent macOS `Virtualization.framework` micro-VM (`specs/05` §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmLifecycleState {
    Stopped,
    Running { active_clients: usize },
    Paused,
}

/// Transition action emitted by [`VmLifecycleState::evaluate_idle`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmLifecycleAction {
    None,
    /// Reclaim guest RAM via `VZVirtioTraditionalMemoryBalloonDevice` and call `VZVirtualMachine.pause()`.
    BalloonAndPause,
    /// Cleanly shut down the VM after 30 minutes idle.
    Shutdown,
}

impl VmLifecycleState {
    /// Evaluates idle timeouts against `idle_for` and returns the required transition.
    #[must_use]
    pub fn evaluate_idle(self, idle_for: Duration) -> VmLifecycleAction {
        match self {
            Self::Running { active_clients: 0 } if idle_for >= MACOS_VM_IDLE_PAUSE => {
                VmLifecycleAction::BalloonAndPause
            }
            Self::Paused if idle_for >= MACOS_VM_IDLE_SHUTDOWN => VmLifecycleAction::Shutdown,
            _ => VmLifecycleAction::None,
        }
    }
}

/// Selects the active macOS backend according to `specs/05` §1, §3, and §5.
#[must_use]
pub fn select_macos_backend(
    caps: MacOsHostCapabilities,
    nixi_home_explicit: bool,
    engine_override: Option<EngineKind>,
    linux_target_requested: bool,
) -> Option<MacOsBackend> {
    if !nixi_home_explicit && engine_override.is_none() && caps.host_nix_apfs_present {
        return Some(MacOsBackend::HostApfsPassthrough);
    }

    if let Some(forced) = engine_override {
        return match forced {
            EngineKind::Rewrite if caps.private_tmp_sticky_ok && caps.rewrite_slot_ok => {
                Some(MacOsBackend::NativeRewrite)
            }
            EngineKind::Vm if caps.virtualization_supported => Some(MacOsBackend::VirtualizationVm),
            _ => None,
        };
    }

    if !linux_target_requested && caps.private_tmp_sticky_ok && caps.rewrite_slot_ok {
        return Some(MacOsBackend::NativeRewrite);
    }
    if caps.virtualization_supported {
        return Some(MacOsBackend::VirtualizationVm);
    }
    None
}

/// Detects whether a Nix invocation explicitly requests a `*-linux` target (triggering Tier 2 `vm`
/// on macOS per `specs/05` §3 trigger 5).
#[must_use]
pub fn requests_linux_target(argv: &[OsString]) -> bool {
    argv.iter().any(|a| {
        let s = a.to_string_lossy();
        s.contains("x86_64-linux") || s.contains("aarch64-linux")
    })
}

/// Detects a `*-darwin`-only target requested while running inside the Tier 2 Linux micro-VM
/// and returns the plain-English diagnostic required by `specs/05` §3.
#[must_use]
pub fn detect_darwin_target_mismatch(argv: &[OsString]) -> Option<String> {
    let darwin_arg = argv.iter().find(|a| {
        let s = a.to_string_lossy();
        s.contains("aarch64-darwin") || s.contains("x86_64-darwin")
    })?;
    Some(format!(
        "nixi: target '{}' requires macOS (Darwin), but the active Tier 2 Linux micro-VM builds *-linux targets. \
         Run 'nixi doctor' to inspect why native macOS rewrite mode was bypassed.",
        darwin_arg.to_string_lossy()
    ))
}

/// Returns `true` if a host macOS APFS `/nix` daemon socket is present.
#[must_use]
pub fn detect_macos_host_apfs_nix() -> bool {
    Path::new("/nix/store").is_dir() && Path::new(MACOS_HOST_NIX_DAEMON_SOCKET).exists()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selects_macos_tiers_and_evaluates_vm_idle_lifecycle() {
        let full = MacOsHostCapabilities {
            host_nix_apfs_present: false,
            private_tmp_sticky_ok: true,
            rewrite_slot_ok: true,
            virtualization_supported: true,
        };
        assert_eq!(
            select_macos_backend(full, false, None, false),
            Some(MacOsBackend::NativeRewrite)
        );
        // Linux target routes directly to Tier 2 Virtualization.framework micro-VM.
        assert_eq!(
            select_macos_backend(full, false, None, true),
            Some(MacOsBackend::VirtualizationVm)
        );
        // Host APFS /nix passes through unless NIXI_HOME is explicit.
        let with_host = MacOsHostCapabilities {
            host_nix_apfs_present: true,
            ..full
        };
        assert_eq!(
            select_macos_backend(with_host, false, None, false),
            Some(MacOsBackend::HostApfsPassthrough)
        );
        assert_eq!(
            select_macos_backend(with_host, true, None, false),
            Some(MacOsBackend::NativeRewrite)
        );

        // Idle lifecycle transitions.
        assert_eq!(
            VmLifecycleState::Running { active_clients: 1 }.evaluate_idle(Duration::from_secs(120)),
            VmLifecycleAction::None
        );
        assert_eq!(
            VmLifecycleState::Running { active_clients: 0 }.evaluate_idle(Duration::from_secs(60)),
            VmLifecycleAction::BalloonAndPause
        );
        assert_eq!(
            VmLifecycleState::Paused.evaluate_idle(Duration::from_secs(1800)),
            VmLifecycleAction::Shutdown
        );

        // Darwin-only mismatch diagnostic.
        let diag = detect_darwin_target_mismatch(&[
            OsString::from("nix"),
            OsString::from("build"),
            OsString::from(".#packages.aarch64-darwin.default"),
        ]);
        assert!(diag.is_some());
        assert!(requests_linux_target(&[OsString::from(
            ".#packages.aarch64-linux.app"
        )]));
    }
}
