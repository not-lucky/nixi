//! `argv[0]` & subcommand dispatch (`specs/09-cli-and-lifecycle.md` §1).

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use nixi_core::error::{NixiError, Result};
use nixi_core::internal::{
    INTERNAL_ABI_CHECK_ARG, INTERNAL_AGENT_ARG, INTERNAL_BOOTSTRAP_ARG, INTERNAL_EXEC_DIRECT_ARG,
    INTERNAL_PROBE_NS_ARG,
};
use nixi_core::nix_cmds::is_nix_command;
use nixi_core::nixbase32::hex_decode;
use nixi_core::winpath::strip_exe_suffix;

/// Resolved top-level action for a `nixi` process invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Transparent or portable Nix command invocation (`argv[0]` preserved verbatim).
    NixCommand {
        cmd_name: String,
        argv: Vec<OsString>,
    },
    /// Invoked via an `argv[0]` basename other than `nixi` and the 8 `nix*` commands.
    ///
    /// Resolved in `lib.rs` against `$NIXI_HOME/state/profile-manifest`: if listed, dispatches
    /// the managed profile binary; otherwise falls back to [`parse_cli_args`] (so downloaded
    /// binaries like `./nixi-x86_64-linux init` work identically).
    ProfileOrCli {
        basename: String,
        argv: Vec<OsString>,
    },
    /// `nixi init [--force]`
    Init { force: bool },
    /// `nixi uninstall`
    Uninstall,
    /// `nixi doctor [--json]`
    Doctor { json: bool },
    /// `nixi update`
    Update,
    /// `nixi self-update [--check]`
    SelfUpdate { check: bool },
    /// `nixi gc [--keep-flake <ref>...] [--dry-run] [--json] [--verbose]`
    Gc {
        keep_flakes: Vec<String>,
        dry_run: bool,
        json: bool,
        verbose: bool,
    },
    /// `nixi dev-exec [--refresh] [--clean-dev-env] [-q|--quiet] <flake-ref> -- <cmd...>`
    /// or `nixi dev-exec --warm [--refresh] [--clean-dev-env] [-q|--quiet] <flake-ref>...`
    DevExec {
        flake_refs: Vec<String>,
        warm: bool,
        refresh: bool,
        clean_dev_env: bool,
        quiet: bool,
        command: Vec<OsString>,
    },
    /// `nixi --version` / `-V`
    Version,
    /// `nixi --help` / `-h` / empty `argv`
    Help,
    /// Hidden internal Tier 1 namespace probe child (`--__nixi-internal-probe-ns <mnt_dir>`).
    InternalNsProbe { mnt_dir: PathBuf },
    /// Hidden internal direct-exec child used by supervised profile-mutating commands.
    InternalExecDirect {
        cmd_name: String,
        argv: Vec<OsString>,
    },
    /// Hidden internal pre-swap ABI & payload integrity smoke check (`nixi update`).
    InternalAbiCheck,
    /// Hidden internal post-swap payload bootstrap (`nixi update`).
    InternalBootstrap,
    /// Hidden internal guest `nixi-agent` server (`--__nixi-internal-agent <addr> <token-hex>`).
    InternalAgent { bind_addr: String, token: [u8; 32] },
}

/// Pure `argv` dispatcher (zero filesystem or env I/O) in exact `specs/09` §1 priority order.
pub fn parse_argv(argv: &[OsString]) -> Result<Action> {
    let argv0_raw = argv
        .first()
        .and_then(|s| Path::new(s).file_name())
        .and_then(|n| n.to_str())
        .unwrap_or("nixi");
    let argv0_basename = strip_exe_suffix(argv0_raw);

    // Step 1: Transparent symlink invocation for any of the 8 Nix commands.
    if is_nix_command(argv0_basename) {
        return Ok(Action::NixCommand {
            cmd_name: argv0_basename.to_string(),
            argv: argv.to_vec(),
        });
    }

    // Step 2: Any other basename could be a managed profile binary shim OR a renamed binary
    // like `./nixi-x86_64-linux`. Defer manifest lookup to `lib.rs` to keep `parse_argv` pure.
    if argv0_basename != "nixi" {
        return Ok(Action::ProfileOrCli {
            basename: argv0_basename.to_string(),
            argv: argv.to_vec(),
        });
    }

    parse_cli_args(argv)
}

/// Parses `nixi` CLI arguments (subcommands, portable mode, and hidden internal hooks).
pub fn parse_cli_args(argv: &[OsString]) -> Result<Action> {
    let Some(arg1) = argv.get(1) else {
        return Ok(Action::Help);
    };
    let Some(arg1_str) = arg1.to_str() else {
        return Err(NixiError::usage(
            "unknown subcommand; run 'nixi --help' for usage",
        ));
    };

    if arg1_str == INTERNAL_PROBE_NS_ARG {
        let mnt_dir = argv
            .get(2)
            .map(PathBuf::from)
            .ok_or_else(|| NixiError::usage("missing mount directory for internal probe"))?;
        return Ok(Action::InternalNsProbe { mnt_dir });
    }

    if arg1_str == INTERNAL_EXEC_DIRECT_ARG {
        let cmd_name = argv
            .get(2)
            .and_then(|s| s.to_str())
            .filter(|s| is_nix_command(s))
            .ok_or_else(|| NixiError::usage("missing or invalid command for internal exec"))?
            .to_string();
        return Ok(Action::InternalExecDirect {
            cmd_name,
            argv: argv[2..].to_vec(),
        });
    }

    if arg1_str == INTERNAL_ABI_CHECK_ARG {
        return Ok(Action::InternalAbiCheck);
    }

    if arg1_str == INTERNAL_BOOTSTRAP_ARG {
        return Ok(Action::InternalBootstrap);
    }

    if arg1_str == INTERNAL_AGENT_ARG {
        let bind_addr = argv
            .get(2)
            .and_then(|s| s.to_str())
            .ok_or_else(|| NixiError::usage("missing bind address for internal agent"))?
            .to_string();
        let tok_hex = argv
            .get(3)
            .and_then(|s| s.to_str())
            .ok_or_else(|| NixiError::usage("missing auth token for internal agent"))?;
        let tok_vec = hex_decode(tok_hex)
            .filter(|v| v.len() == 32)
            .ok_or_else(|| NixiError::security("invalid 64-hex auth token for internal agent"))?;
        let mut token = [0u8; 32];
        token.copy_from_slice(&tok_vec);
        return Ok(Action::InternalAgent { bind_addr, token });
    }

    if is_nix_command(arg1_str) {
        // Portable mode: shift argv[1..] so argv[1] becomes argv[0] for Nix multicall dispatch.
        return Ok(Action::NixCommand {
            cmd_name: arg1_str.to_string(),
            argv: argv[1..].to_vec(),
        });
    }

    match arg1_str {
        "init" => match argv.get(2).and_then(|a| a.to_str()) {
            None => Ok(Action::Init { force: false }),
            Some("--force") if argv.len() == 3 => Ok(Action::Init { force: true }),
            _ => Err(NixiError::usage(
                "'nixi init' accepts only optional '--force'",
            )),
        },
        "uninstall" => {
            if argv.len() > 2 {
                return Err(NixiError::usage(
                    "'nixi uninstall' does not accept extra arguments",
                ));
            }
            Ok(Action::Uninstall)
        }
        "doctor" => match argv.get(2).and_then(|a| a.to_str()) {
            None => Ok(Action::Doctor { json: false }),
            Some("--json") if argv.len() == 3 => Ok(Action::Doctor { json: true }),
            _ => Err(NixiError::usage(
                "'nixi doctor' accepts only optional '--json'",
            )),
        },
        "update" => {
            if argv.len() > 2 {
                return Err(NixiError::usage(
                    "'nixi update' does not accept extra arguments",
                ));
            }
            Ok(Action::Update)
        }
        "self-update" => match argv.get(2).and_then(|a| a.to_str()) {
            None => Ok(Action::SelfUpdate { check: false }),
            Some("--check") if argv.len() == 3 => Ok(Action::SelfUpdate { check: true }),
            _ => Err(NixiError::usage(
                "'nixi self-update' accepts only optional '--check'",
            )),
        },
        "dev-exec" => parse_dev_exec_args(&argv[2..]),
        "gc" => parse_gc_args(&argv[2..]),
        "--version" | "-V" => Ok(Action::Version),
        "--help" | "-h" => Ok(Action::Help),
        other => Err(NixiError::usage(format!(
            "unknown command '{other}'; run 'nixi --help' for usage"
        ))),
    }
}

fn parse_dev_exec_args(args: &[OsString]) -> Result<Action> {
    let mut warm = false;
    let mut refresh = false;
    let mut clean_dev_env = false;
    let mut quiet = false;
    let mut flake_refs: Vec<String> = Vec::new();
    let mut cmd_start: Option<usize> = None;

    for (idx, arg) in args.iter().enumerate() {
        if arg == "--" {
            cmd_start = Some(idx + 1);
            break;
        }
        let Some(s) = arg.to_str() else {
            return Err(NixiError::usage(
                "'nixi dev-exec' flake reference must be valid UTF-8",
            ));
        };
        match s {
            "--warm" => warm = true,
            "--refresh" => refresh = true,
            "--clean-dev-env" => clean_dev_env = true,
            "-q" | "--quiet" => quiet = true,
            flag if flag.starts_with('-') => {
                return Err(NixiError::usage(format!(
                    "unknown option '{flag}' for 'nixi dev-exec'"
                )));
            }
            val => {
                flake_refs.push(val.to_string());
            }
        }
    }

    if flake_refs.is_empty() {
        return Err(NixiError::usage(
            "usage: nixi dev-exec [--refresh] [--clean-dev-env] [-q|--quiet] <flake-ref> -- <cmd...> | nixi dev-exec --warm <flake-ref>...",
        ));
    }

    if warm {
        if cmd_start.is_some() {
            return Err(NixiError::usage(
                "'nixi dev-exec --warm' does not accept '-- <cmd...>'",
            ));
        }
        return Ok(Action::DevExec {
            flake_refs,
            warm: true,
            refresh,
            clean_dev_env,
            quiet,
            command: Vec::new(),
        });
    }

    if flake_refs.len() > 1 {
        return Err(NixiError::usage(
            "'nixi dev-exec' expects a single <flake-ref> followed by '-- <cmd...>' (use '--warm' to pre-warm multiple flake refs)",
        ));
    }
    let Some(start) = cmd_start else {
        return Err(NixiError::usage(
            "missing '-- <cmd...>' separator in 'nixi dev-exec'",
        ));
    };
    let command = args[start..].to_vec();
    if command.is_empty() {
        return Err(NixiError::usage(
            "missing command after '--' in 'nixi dev-exec'",
        ));
    }

    Ok(Action::DevExec {
        flake_refs,
        warm: false,
        refresh,
        clean_dev_env,
        quiet,
        command,
    })
}

fn parse_gc_args(args: &[OsString]) -> Result<Action> {
    let mut keep_flakes = Vec::new();
    let mut dry_run = false;
    let mut json = false;
    let mut verbose = false;
    let mut idx = 0;

    while idx < args.len() {
        let Some(s) = args[idx].to_str() else {
            return Err(NixiError::usage("'nixi gc' arguments must be valid UTF-8"));
        };
        if s == "--dry-run" {
            dry_run = true;
            idx += 1;
        } else if s == "--json" {
            json = true;
            idx += 1;
        } else if s == "--verbose" || s == "-v" {
            verbose = true;
            idx += 1;
        } else if s == "--keep-flake" {
            let Some(val) = args.get(idx + 1).and_then(|a| a.to_str()) else {
                return Err(NixiError::usage(
                    "'--keep-flake' requires a <flake-ref> value",
                ));
            };
            if val.is_empty() {
                return Err(NixiError::usage("'--keep-flake' value must not be empty"));
            }
            keep_flakes.push(val.to_string());
            idx += 2;
        } else if let Some(val) = s.strip_prefix("--keep-flake=") {
            if val.is_empty() {
                return Err(NixiError::usage("'--keep-flake=' value must not be empty"));
            }
            keep_flakes.push(val.to_string());
            idx += 1;
        } else {
            return Err(NixiError::usage(format!(
                "unknown argument '{s}' for 'nixi gc'"
            )));
        }
    }

    Ok(Action::Gc {
        keep_flakes,
        dry_run,
        json,
        verbose,
    })
}

/// Concise plain-English usage text (`specs/09` §1).
#[must_use]
pub fn usage_text() -> &'static str {
    "\
nixi — rootless, zero-install Nix launcher

USAGE:
  nixi init [--force]        Install transparent nix* shims on PATH (--force replaces conflicts)
  nixi uninstall             Remove nix* shims and PATH edits (preserves NIXI_HOME)
  nixi doctor [--json]       Diagnose Linux engines, profile shims, TLS/proxy, and runtime health
  nixi update                Verify and atomically self-update nixi and its bundled Nix runtime
  nixi self-update [--check] Check or atomically update nixi from the latest GitHub release
  nixi dev-exec [opts] <ref> -- <cmd...>  Run <cmd...> inside a cached flake devShell
  nixi dev-exec --warm <ref>...           Pre-populate cached devShell scripts for flake refs
  nixi gc [--keep-flake <ref>...] [--dry-run] [--json] [--verbose]  Pin active flake roots and GC store
  nixi <nix-cmd> [args...]   Portable mode without installing (e.g. ./nixi nix eval --expr '1+1')
  nixi --version | -V        Print nixi and embedded Nix versions
  nixi --help    | -h        Show this help message

ENVIRONMENT:
  NIXI_HOME                  Relocate store, runtime, and state (default: ~/.nixi)
  NIXI_ENGINE                Force backend: namespace | bwrap | rewrite | proot | vm | wsl (hard-fails if unavailable)
  NIXI_DEBUG                 Diagnostics verbosity: 0 (quiet) | 1 (info) | 2 (redacted trace)
"
}

#[cfg(test)]
mod tests {
    use nixi_core::exit_code;

    use super::*;

    fn os(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn dispatches_symlink_portable_profile_and_internal_actions() {
        assert_eq!(
            parse_argv(&os(&["/home/u/.local/bin/nix-shell", "-p", "git"])).unwrap(),
            Action::NixCommand {
                cmd_name: "nix-shell".to_string(),
                argv: os(&["/home/u/.local/bin/nix-shell", "-p", "git"]),
            }
        );

        assert_eq!(
            parse_argv(&os(&["./nixi", "nix", "eval", "--expr", "1+1"])).unwrap(),
            Action::NixCommand {
                cmd_name: "nix".to_string(),
                argv: os(&["nix", "eval", "--expr", "1+1"]),
            }
        );

        // Non-nixi basename defers to ProfileOrCli (and falls through to CLI via parse_cli_args).
        assert_eq!(
            parse_argv(&os(&["./nixi-x86_64-linux", "init"])).unwrap(),
            Action::ProfileOrCli {
                basename: "nixi-x86_64-linux".to_string(),
                argv: os(&["./nixi-x86_64-linux", "init"]),
            }
        );
        assert_eq!(
            parse_cli_args(&os(&["./nixi-x86_64-linux", "init"])).unwrap(),
            Action::Init { force: false }
        );
        assert_eq!(
            parse_cli_args(&os(&["nixi", "init", "--force"])).unwrap(),
            Action::Init { force: true }
        );
        let init_err = parse_cli_args(&os(&["nixi", "init", "--bogus"])).unwrap_err();
        assert_eq!(init_err.exit_code(), exit_code::USAGE);

        assert_eq!(parse_argv(&os(&["nixi"])).unwrap(), Action::Help);
        assert_eq!(parse_argv(&os(&["nixi", "-V"])).unwrap(), Action::Version);
        assert_eq!(
            parse_argv(&os(&["nixi", "doctor"])).unwrap(),
            Action::Doctor { json: false }
        );
        assert_eq!(
            parse_argv(&os(&["nixi", "doctor", "--json"])).unwrap(),
            Action::Doctor { json: true }
        );
        let doc_err = parse_argv(&os(&["nixi", "doctor", "--bogus"])).unwrap_err();
        assert_eq!(doc_err.exit_code(), exit_code::USAGE);
        assert_eq!(
            parse_argv(&os(&["nixi", "update"])).unwrap(),
            Action::Update
        );
        assert_eq!(
            parse_argv(&os(&["nixi", "self-update"])).unwrap(),
            Action::SelfUpdate { check: false }
        );
        assert_eq!(
            parse_argv(&os(&["nixi", "self-update", "--check"])).unwrap(),
            Action::SelfUpdate { check: true }
        );
        assert_eq!(
            parse_argv(&os(&["nixi", "self-update", "--bogus"]))
                .unwrap_err()
                .exit_code(),
            exit_code::USAGE
        );
        assert_eq!(
            parse_argv(&os(&["nixi", INTERNAL_ABI_CHECK_ARG])).unwrap(),
            Action::InternalAbiCheck
        );
        assert_eq!(
            parse_argv(&os(&["nixi", INTERNAL_BOOTSTRAP_ARG])).unwrap(),
            Action::InternalBootstrap
        );

        assert_eq!(
            parse_argv(&os(&[
                "nixi",
                "dev-exec",
                "--refresh",
                "--clean-dev-env",
                ".#formal",
                "--",
                "cargo",
                "test"
            ]))
            .unwrap(),
            Action::DevExec {
                flake_refs: vec![".#formal".to_string()],
                warm: false,
                refresh: true,
                clean_dev_env: true,
                quiet: false,
                command: os(&["cargo", "test"]),
            }
        );
        assert_eq!(
            parse_argv(&os(&["nixi", "dev-exec", "--warm", ".#ci", ".#formal",])).unwrap(),
            Action::DevExec {
                flake_refs: vec![".#ci".to_string(), ".#formal".to_string()],
                warm: true,
                refresh: false,
                clean_dev_env: false,
                quiet: false,
                command: Vec::new(),
            }
        );
        assert_eq!(
            parse_argv(&os(&["nixi", "dev-exec", "--warm", ".#ci", "--", "true"]))
                .unwrap_err()
                .exit_code(),
            exit_code::USAGE
        );
        assert_eq!(
            parse_argv(&os(&["nixi", "dev-exec", ".#formal"]))
                .unwrap_err()
                .exit_code(),
            exit_code::USAGE
        );
        assert_eq!(
            parse_argv(&os(&["nixi", "dev-exec", ".#formal", "--"]))
                .unwrap_err()
                .exit_code(),
            exit_code::USAGE
        );

        assert_eq!(
            parse_argv(&os(&[
                "nixi",
                "gc",
                "--keep-flake",
                ".#default",
                "--keep-flake=.#formal",
                "--dry-run",
                "--json",
                "--verbose"
            ]))
            .unwrap(),
            Action::Gc {
                keep_flakes: vec![".#default".to_string(), ".#formal".to_string()],
                dry_run: true,
                json: true,
                verbose: true,
            }
        );
        assert_eq!(
            parse_argv(&os(&["nixi", "gc", "--keep-flake"]))
                .unwrap_err()
                .exit_code(),
            exit_code::USAGE
        );

        let err = parse_argv(&os(&["nixi", "bogus"])).unwrap_err();
        assert_eq!(err.exit_code(), exit_code::USAGE);
    }
}
