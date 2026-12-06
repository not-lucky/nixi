//! Hidden internal CLI flags shared across crates (never exposed in `--help`).

/// Internal Tier 1 namespace capability probe child (`--__nixi-internal-probe-ns <mnt_dir>`).
pub const INTERNAL_PROBE_NS_ARG: &str = "--__nixi-internal-probe-ns";
/// Internal direct Nix execution child used by mutating profile command supervision.
pub const INTERNAL_EXEC_DIRECT_ARG: &str = "--__nixi-internal-exec-direct";
/// Internal pre-swap ABI & embedded payload integrity smoke check (`nixi update`).
pub const INTERNAL_ABI_CHECK_ARG: &str = "--__nixi-internal-abi-check";
/// Internal post-swap payload bootstrap trigger (`nixi update`).
pub const INTERNAL_BOOTSTRAP_ARG: &str = "--__nixi-internal-bootstrap";
/// Internal guest `nixi-agent` server (`--__nixi-internal-agent <bind-addr> <token-hex>`).
pub const INTERNAL_AGENT_ARG: &str = "--__nixi-internal-agent";
/// Internal single-file bundle assembler (`--__nixi-internal-bundle-build ...`).
pub const INTERNAL_BUNDLE_BUILD_ARG: &str = "--__nixi-internal-bundle-build";
