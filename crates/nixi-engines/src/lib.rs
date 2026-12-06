#![deny(unsafe_code)]
//! Rootless execution engines: Linux (`namespace`, `bwrap`, `rewrite`, `proot`), host `/nix`
//! passthrough, macOS (`rewrite` + `Virtualization.framework` `vm`), Windows (`wsl` + `vm`),
//! authenticated `nixi-agent`, standalone `nix bundle` launcher, and probe caching.

pub mod agent;
pub mod bundle_launch;
pub mod host_nix;
pub mod ladder;
pub mod linux_bwrap;
pub mod linux_ns;
pub mod linux_proot;
pub mod linux_rewrite;
pub mod macos;
pub mod probe_cache;
pub mod windows;
