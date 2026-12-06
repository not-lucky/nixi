#![deny(unsafe_code)]
//! Low-level Linux platform primitives: locking, atomic filesystem ops, signals, TLS network probes, and process exec.

pub mod fs;
pub mod locks;
pub mod network;
pub mod process;
pub mod signals;
