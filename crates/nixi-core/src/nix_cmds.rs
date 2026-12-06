//! Canonical Nix CLI command surface managed by `nixi` (`specs/03-nix-compatibility.md` §1).

/// The 8 transparent `nix*` commands exposed on the user's host `PATH` by `nixi init`.
pub const NIX_SHIM_COMMANDS: [&str; 8] = [
    "nix",
    "nix-shell",
    "nix-build",
    "nix-instantiate",
    "nix-env",
    "nix-channel",
    "nix-store",
    "nix-collect-garbage",
];

/// Internal Nix multicall helper symlinks placed inside `$NIXI_HOME/runtime/current/bin/`.
pub const NIX_INTERNAL_BIN_HELPERS: [&str; 4] = [
    "nix-daemon",
    "nix-copy-closure",
    "nix-hash",
    "nix-prefetch-url",
];

/// Returns `true` if `name` is one of the 8 transparent Nix CLI commands.
#[must_use]
pub fn is_nix_command(name: &str) -> bool {
    NIX_SHIM_COMMANDS.contains(&name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_all_eight_shims() {
        assert_eq!(NIX_SHIM_COMMANDS.len(), 8);
        for cmd in NIX_SHIM_COMMANDS {
            assert!(is_nix_command(cmd));
        }
        assert!(!is_nix_command("nixi"));
        assert!(!is_nix_command("nix-daemon"));
    }
}
