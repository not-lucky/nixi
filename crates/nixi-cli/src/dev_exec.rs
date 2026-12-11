//! Cached devShell execution (`nixi dev-exec [--refresh] [--clean-dev-env] [-q|--quiet] <flake-ref> -- <cmd...>`)
//! and cache pre-warming (`nixi dev-exec --warm [--refresh] [--clean-dev-env] [-q|--quiet] <flake-ref>...`).

use std::ffi::OsString;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use nixi_core::diag::{Diag, writeln_pipe_safe};
use nixi_core::env::EnvConfig;
use nixi_core::error::{NixiError, Result};
use nixi_core::paths::NixiPaths;
use nixi_engines::ladder::{
    exec_command_in_store, is_host_passthrough_active, is_matching_nested_mount,
};
use nixi_platform::fs::atomic_write_file;
use nixi_platform::process::exit_status_to_u8;
use nixi_store::bootstrap::ensure_bootstrapped;
use nixi_store::dev_env::{
    NESTED_SHELL_WARNING, cached_dev_env_paths_exist, compute_dev_env_cache_key, is_in_nix_shell,
    resolve_dev_env_cache_dir, resolve_local_flake_dir, scrub_outer_dev_env,
};

use crate::payload;

/// Parsed arguments for `nixi dev-exec`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevExecArgs {
    pub flake_refs: Vec<String>,
    pub warm: bool,
    pub refresh: bool,
    pub clean_dev_env: bool,
    pub quiet: bool,
    pub command: Vec<OsString>,
}

enum CacheResolution {
    Hit(PathBuf),
    Warmed(PathBuf),
    CommandFailed(u8),
}

struct DevEnvCacheCtx<'a> {
    cfg: &'a EnvConfig,
    paths: &'a NixiPaths,
    base_env: &'a [(OsString, OsString)],
    cwd: &'a Path,
    cache_dir: &'a Path,
    bootstrapped: bool,
}

impl DevEnvCacheCtx<'_> {
    fn ensure_cached(
        &mut self,
        flake_ref: &str,
        refresh: bool,
        diag: &mut Diag<'_>,
    ) -> Result<CacheResolution> {
        let flake_dir = resolve_local_flake_dir(flake_ref, self.cwd);
        let key = compute_dev_env_cache_key(
            flake_dir.as_deref(),
            flake_ref,
            payload::EMBEDDED_NIX_VERSION,
            std::env::consts::ARCH,
        );
        let cache_file = self.cache_dir.join(format!("dev-env-{key}.sh"));

        let use_host_store =
            is_matching_nested_mount(self.paths) || is_host_passthrough_active(self.cfg);
        let cache_hit = if refresh {
            false
        } else {
            fs::read_to_string(&cache_file)
                .ok()
                .filter(|s| !s.is_empty())
                .is_some_and(|script| {
                    cached_dev_env_paths_exist(&script, self.paths, use_host_store)
                })
        };

        if cache_hit {
            diag.info(&format!("dev-exec cache hit: {}", cache_file.display()));
            return Ok(CacheResolution::Hit(cache_file));
        }

        diag.info(&format!(
            "dev-exec cache miss for '{flake_ref}'; running nix print-dev-env"
        ));
        if !self.bootstrapped {
            ensure_bootstrapped(self.paths, payload::PAYLOAD_BYTES, payload::meta(), diag)?;
            self.bootstrapped = true;
        }
        let current_exe = std::env::current_exe().map_err(|e| {
            NixiError::general("failed to locate current nixi executable")
                .with_detail(e.to_string())
        })?;
        let mut cmd = Command::new(&current_exe);
        cmd.args(["nix", "print-dev-env", "--no-warn-dirty", flake_ref])
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        for (k, v) in self.base_env {
            cmd.env(k, v);
        }
        let output = cmd.output().map_err(|e| {
            NixiError::general("failed to invoke 'nix print-dev-env'").with_detail(e.to_string())
        })?;
        if !output.status.success() {
            return Ok(CacheResolution::CommandFailed(exit_status_to_u8(
                output.status,
            )));
        }
        if output.stdout.is_empty() {
            return Err(NixiError::general(format!(
                "'nix print-dev-env {flake_ref}' produced empty output"
            )));
        }
        atomic_write_file(&cache_file, &output.stdout, 0o600, false).map_err(|e| {
            NixiError::general(format!(
                "failed to write cached dev-env '{}'",
                cache_file.display()
            ))
            .with_detail(e.to_string())
        })?;
        Ok(CacheResolution::Warmed(cache_file))
    }
}

/// Runs `nixi dev-exec` (either pre-warming one or more flake refs via `--warm`, or executing
/// `args.command` inside the cached devShell script via `bash`).
pub fn run_dev_exec(
    cfg: &EnvConfig,
    paths: &NixiPaths,
    args: &DevExecArgs,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> Result<u8> {
    let mut base_env: Vec<(OsString, OsString)> = std::env::vars_os().collect();
    if args.clean_dev_env {
        scrub_outer_dev_env(&mut base_env);
    } else if !args.warm && !args.quiet && is_in_nix_shell(&base_env) {
        let _ = writeln_pipe_safe(stderr, NESTED_SHELL_WARNING);
    }

    let cwd = std::env::current_dir().map_err(|e| {
        NixiError::general("failed to determine current working directory")
            .with_detail(e.to_string())
    })?;
    let cache_dir = resolve_dev_env_cache_dir(
        std::env::var_os("XDG_CACHE_HOME").as_ref(),
        cfg.home_dir.as_deref(),
    )?;

    let mut diag = Diag::new(cfg.debug, stderr);
    let mut cache_ctx = DevEnvCacheCtx {
        cfg,
        paths,
        base_env: &base_env,
        cwd: &cwd,
        cache_dir: &cache_dir,
        bootstrapped: false,
    };

    if args.warm {
        for flake_ref in &args.flake_refs {
            match cache_ctx.ensure_cached(flake_ref, args.refresh, &mut diag)? {
                CacheResolution::Hit(_) => {
                    if !args.quiet {
                        let _ = writeln_pipe_safe(
                            stdout,
                            &format!("dev-exec warm: {flake_ref} (cached)"),
                        );
                    }
                }
                CacheResolution::Warmed(_) => {
                    if !args.quiet {
                        let _ = writeln_pipe_safe(
                            stdout,
                            &format!("dev-exec warm: {flake_ref} (warmed)"),
                        );
                    }
                }
                CacheResolution::CommandFailed(code) => return Ok(code),
            }
        }
        return Ok(0);
    }

    let flake_ref = args.flake_refs.first().ok_or_else(|| {
        NixiError::usage(
            "usage: nixi dev-exec [--refresh] [--clean-dev-env] [-q|--quiet] <flake-ref> -- <cmd...>",
        )
    })?;
    let cache_file = match cache_ctx.ensure_cached(flake_ref, args.refresh, &mut diag)? {
        CacheResolution::Hit(p) | CacheResolution::Warmed(p) => p,
        CacheResolution::CommandFailed(code) => return Ok(code),
    };

    let bash_path = resolve_bash(&base_env)?;
    let mut bash_argv = Vec::with_capacity(args.command.len() + 5);
    bash_argv.push(OsString::from("bash"));
    bash_argv.push(OsString::from("-c"));
    bash_argv.push(OsString::from("source \"$1\" && shift && exec \"$@\""));
    bash_argv.push(OsString::from("--"));
    bash_argv.push(cache_file.into_os_string());
    bash_argv.extend(args.command.iter().cloned());

    exec_command_in_store(
        cfg,
        paths,
        payload::BUILD_ID,
        &bash_path,
        &bash_argv,
        &base_env,
        &mut diag,
    )
}

fn resolve_bash(env_pairs: &[(OsString, OsString)]) -> Result<PathBuf> {
    for candidate in ["/bin/bash", "/usr/bin/bash"] {
        let p = Path::new(candidate);
        if p.is_file() {
            return Ok(p.to_path_buf());
        }
    }
    if let Some((_, path_val)) = env_pairs.iter().find(|(k, _)| k == "PATH") {
        for dir in std::env::split_paths(path_val) {
            let cand = dir.join("bash");
            if cand.is_file() {
                return Ok(cand);
            }
        }
    }
    Err(NixiError::general(
        "could not locate 'bash' on host PATH for 'nixi dev-exec'",
    ))
}
