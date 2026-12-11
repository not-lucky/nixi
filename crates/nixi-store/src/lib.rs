#![deny(unsafe_code)]
//! Hardened archive extraction, atomic cold bootstrap, Nix configuration, rewrite proxy,
//! profile shim synchronization, atomic self-update, Mach-O ad-hoc signing, and `nix bundle`.

pub mod archive;
pub mod bootstrap;
pub mod bundler;
pub mod config;
pub mod dev_env;
pub mod macho_sign;
pub mod nar;
pub mod narinfo;
pub mod profile;
pub mod rewrite_proxy;
pub mod self_update;
pub mod update;
