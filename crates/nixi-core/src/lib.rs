#![deny(unsafe_code)]
//! Core domain types, boundary validation, canonical paths, redaction, and exit codes for `nixi`.

pub mod agent_proto;
pub mod blake3;
pub mod diag;
pub mod env;
pub mod error;
pub mod exit_code;
pub mod internal;
pub mod nix_cmds;
pub mod nixbase32;
pub mod paths;
pub mod redact;
pub mod winpath;
