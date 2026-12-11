//! Unified `$NIXI_HOME` directory layout (`specs/02-architecture.md` §3).

use std::path::{Path, PathBuf};

/// Canonical paths derived from a validated `$NIXI_HOME` root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NixiPaths {
    root: PathBuf,
}

impl NixiPaths {
    /// Creates a new [`NixiPaths`] anchored at a validated absolute `$NIXI_HOME`.
    #[must_use]
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    /// Returns `$NIXI_HOME`.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Returns `$NIXI_HOME/store`.
    #[must_use]
    pub fn store_dir(&self) -> PathBuf {
        self.root.join("store")
    }

    /// Returns `$NIXI_HOME/var`.
    #[must_use]
    pub fn var_dir(&self) -> PathBuf {
        self.root.join("var")
    }

    /// Returns `$NIXI_HOME/var/nix`.
    #[must_use]
    pub fn var_nix_dir(&self) -> PathBuf {
        self.var_dir().join("nix")
    }

    /// Returns `$NIXI_HOME/var/log/nix`.
    #[must_use]
    pub fn var_log_nix_dir(&self) -> PathBuf {
        self.var_dir().join("log").join("nix")
    }

    /// Returns `$NIXI_HOME/nix`.
    #[must_use]
    pub fn nix_compat_dir(&self) -> PathBuf {
        self.root.join("nix")
    }

    /// Returns `$NIXI_HOME/nix/store` compatibility symlink path.
    #[must_use]
    pub fn nix_store_link(&self) -> PathBuf {
        self.nix_compat_dir().join("store")
    }

    /// Returns `$NIXI_HOME/nix/var` compatibility symlink path.
    #[must_use]
    pub fn nix_var_link(&self) -> PathBuf {
        self.nix_compat_dir().join("var")
    }

    /// Returns `$NIXI_HOME/etc`.
    #[must_use]
    pub fn etc_dir(&self) -> PathBuf {
        self.root.join("etc")
    }

    /// Returns `$NIXI_HOME/etc/nix.conf`.
    #[must_use]
    pub fn nix_conf(&self) -> PathBuf {
        self.etc_dir().join("nix.conf")
    }

    /// Returns `$NIXI_HOME/etc/flake-registry.json`.
    #[must_use]
    pub fn flake_registry(&self) -> PathBuf {
        self.etc_dir().join("flake-registry.json")
    }

    /// Returns `$NIXI_HOME/runtime`.
    #[must_use]
    pub fn runtime_dir(&self) -> PathBuf {
        self.root.join("runtime")
    }

    /// Returns `$NIXI_HOME/runtime/<payload-sha256>`.
    #[must_use]
    pub fn runtime_payload_dir(&self, payload_sha256: &str) -> PathBuf {
        self.runtime_dir().join(payload_sha256)
    }

    /// Returns `$NIXI_HOME/runtime/current`.
    #[must_use]
    pub fn runtime_current(&self) -> PathBuf {
        self.runtime_dir().join("current")
    }

    /// Returns `$NIXI_HOME/runtime/current/bin`.
    #[must_use]
    pub fn runtime_bin_dir(&self) -> PathBuf {
        self.runtime_current().join("bin")
    }

    /// Returns `$NIXI_HOME/runtime/current/libexec/nix`.
    #[must_use]
    pub fn runtime_libexec_nix_dir(&self) -> PathBuf {
        self.runtime_current().join("libexec").join("nix")
    }

    /// Returns `$NIXI_HOME/runtime/current/bin/<cmd>`.
    #[must_use]
    pub fn runtime_bin(&self, cmd: &str) -> PathBuf {
        self.runtime_bin_dir().join(cmd)
    }

    /// Returns `$NIXI_HOME/runtime/current/ca-bundle.crt`.
    #[must_use]
    pub fn fallback_ca_bundle(&self) -> PathBuf {
        self.runtime_current().join("ca-bundle.crt")
    }

    /// Returns `$NIXI_HOME/run` (`0700` runtime directory).
    #[must_use]
    pub fn run_dir(&self) -> PathBuf {
        self.root.join("run")
    }

    /// Returns `$NIXI_HOME/run/mnt` (`tmpfs` mountpoint for Tier 1 `namespace`).
    #[must_use]
    pub fn run_mnt_dir(&self) -> PathBuf {
        self.run_dir().join("mnt")
    }

    /// Returns `$NIXI_HOME/run/notice-<sid>` session deduplication marker.
    #[must_use]
    pub fn fallback_notice_marker(&self, session_id: i32) -> PathBuf {
        self.run_dir().join(format!("notice-{session_id}"))
    }

    /// Returns `$NIXI_HOME/locks`.
    #[must_use]
    pub fn locks_dir(&self) -> PathBuf {
        self.root.join("locks")
    }

    /// Returns `$NIXI_HOME/locks/bootstrap.lock`.
    #[must_use]
    pub fn bootstrap_lock(&self) -> PathBuf {
        self.locks_dir().join("bootstrap.lock")
    }

    /// Returns `$NIXI_HOME/locks/engine.lock`.
    #[must_use]
    pub fn engine_lock(&self) -> PathBuf {
        self.locks_dir().join("engine.lock")
    }

    /// Returns `$NIXI_HOME/locks/profile-sync.lock`.
    #[must_use]
    pub fn profile_sync_lock(&self) -> PathBuf {
        self.locks_dir().join("profile-sync.lock")
    }

    /// Returns `$NIXI_HOME/gcroots` (indirect flake GC roots managed by `nixi gc`).
    #[must_use]
    pub fn gcroots_dir(&self) -> PathBuf {
        self.root.join("gcroots")
    }

    /// Returns `$NIXI_HOME/state`.
    #[must_use]
    pub fn state_dir(&self) -> PathBuf {
        self.root.join("state")
    }

    /// Returns `$NIXI_HOME/state/engine.bin`.
    #[must_use]
    pub fn engine_cache_file(&self) -> PathBuf {
        self.state_dir().join("engine.bin")
    }

    /// Returns `$NIXI_HOME/state/profile-manifest`.
    #[must_use]
    pub fn profile_manifest(&self) -> PathBuf {
        self.state_dir().join("profile-manifest")
    }

    /// Returns `$NIXI_HOME/state/rewrite-slot`.
    #[must_use]
    pub fn rewrite_slot_file(&self) -> PathBuf {
        self.state_dir().join("rewrite-slot")
    }

    /// Returns `$NIXI_HOME/state/.ready-<build-id>`.
    #[must_use]
    pub fn ready_sentinel(&self, build_id: &str) -> PathBuf {
        self.state_dir().join(format!(".ready-{build_id}"))
    }

    /// Returns `$NIXI_HOME/runtime/current/bundler` (embedded `nix bundle` flake, `specs/08` §1).
    #[must_use]
    pub fn bundler_dir(&self) -> PathBuf {
        self.runtime_current().join("bundler")
    }

    /// Returns `$NIXI_HOME/cache/bundles/store` (shared bundle CAS store, `specs/08` §4).
    #[must_use]
    pub fn bundle_cas_store(&self) -> PathBuf {
        self.root.join("cache").join("bundles").join("store")
    }

    /// Returns `$NIXI_HOME/vm` (macOS/Windows micro-VM state, `specs/05` §4, `06` §3).
    #[must_use]
    pub fn vm_dir(&self) -> PathBuf {
        self.root.join("vm")
    }

    /// Returns `$NIXI_HOME/vm/store.img` (guest ext4 Nix store image).
    #[must_use]
    pub fn vm_store_img(&self) -> PathBuf {
        self.vm_dir().join("store.img")
    }

    /// Returns `$NIXI_HOME/distro` (Windows dedicated WSL2 `nixi` distro directory, `specs/06` §2).
    #[must_use]
    pub fn wsl_distro_dir(&self) -> PathBuf {
        self.root.join("distro")
    }

    /// Returns `$NIXI_HOME/run/wsl-agent.token` (user-only DACL WSL2 agent token, `specs/06` §2).
    #[must_use]
    pub fn wsl_agent_token(&self) -> PathBuf {
        self.run_dir().join("wsl-agent.token")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derives_canonical_layout() {
        let p = NixiPaths::new(PathBuf::from("/home/alice/.nixi"));
        assert_eq!(p.store_dir(), Path::new("/home/alice/.nixi/store"));
        assert_eq!(p.var_dir(), Path::new("/home/alice/.nixi/var"));
        assert_eq!(
            p.var_log_nix_dir(),
            Path::new("/home/alice/.nixi/var/log/nix")
        );
        assert_eq!(p.nix_conf(), Path::new("/home/alice/.nixi/etc/nix.conf"));
        assert_eq!(
            p.profile_sync_lock(),
            Path::new("/home/alice/.nixi/locks/profile-sync.lock")
        );
        assert_eq!(
            p.profile_manifest(),
            Path::new("/home/alice/.nixi/state/profile-manifest")
        );
        assert_eq!(
            p.rewrite_slot_file(),
            Path::new("/home/alice/.nixi/state/rewrite-slot")
        );
        assert_eq!(
            p.runtime_bin("nix-shell"),
            Path::new("/home/alice/.nixi/runtime/current/bin/nix-shell")
        );
        assert_eq!(
            p.ready_sentinel("abc123"),
            Path::new("/home/alice/.nixi/state/.ready-abc123")
        );
    }
}
