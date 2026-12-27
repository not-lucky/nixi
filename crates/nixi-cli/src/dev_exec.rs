//! Cached devShell execution (`nixi dev-exec [--refresh] [--clean-dev-env] [-q|--quiet] <flake-ref> -- <cmd...>`)
//! and cache pre-warming (`nixi dev-exec --warm [--refresh] [--clean-dev-env] [-q|--quiet] <flake-ref>...`).

use std::collections::HashMap;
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

use crate::parallel::map_bounded;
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

enum WarmTarget {
    Hit,
    Miss(usize),
}

struct WarmMiss<'a> {
    flake_ref: &'a str,
    cache_file: PathBuf,
}

enum WarmMissStatus {
    Warmed,
    CommandFailed(u8),
    Error(Option<NixiError>),
}

struct WarmMissOutcome {
    stderr: Vec<u8>,
    status: WarmMissStatus,
}

fn resolve_cache_file(cache_dir: &Path, cwd: &Path, flake_ref: &str) -> PathBuf {
    let flake_dir = resolve_local_flake_dir(flake_ref, cwd);
    let key = compute_dev_env_cache_key(
        flake_dir.as_deref(),
        flake_ref,
        payload::EMBEDDED_NIX_VERSION,
        std::env::consts::ARCH,
    );
    cache_dir.join(format!("dev-env-{key}.sh"))
}

fn is_cache_hit(cache_file: &Path, paths: &NixiPaths, use_host_store: bool) -> bool {
    fs::read_to_string(cache_file)
        .ok()
        .filter(|s| !s.is_empty())
        .is_some_and(|script| cached_dev_env_paths_exist(&script, paths, use_host_store))
}

fn run_warm_miss(
    current_exe: &Path,
    base_env: &[(OsString, OsString)],
    miss: &WarmMiss<'_>,
) -> WarmMissOutcome {
    let mut cmd = Command::new(current_exe);
    cmd.args(["nix", "print-dev-env", "--no-warn-dirty", miss.flake_ref])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in base_env {
        cmd.env(k, v);
    }
    let output = match cmd.output() {
        Ok(out) => out,
        Err(e) => {
            return WarmMissOutcome {
                stderr: Vec::new(),
                status: WarmMissStatus::Error(Some(
                    NixiError::general("failed to invoke 'nix print-dev-env'")
                        .with_detail(e.to_string()),
                )),
            };
        }
    };
    if !output.status.success() {
        return WarmMissOutcome {
            stderr: output.stderr,
            status: WarmMissStatus::CommandFailed(exit_status_to_u8(output.status)),
        };
    }
    if output.stdout.is_empty() {
        return WarmMissOutcome {
            stderr: output.stderr,
            status: WarmMissStatus::Error(Some(NixiError::general(format!(
                "'nix print-dev-env {}' produced empty output",
                miss.flake_ref
            )))),
        };
    }
    if let Err(e) = atomic_write_file(&miss.cache_file, &output.stdout, 0o600, false) {
        return WarmMissOutcome {
            stderr: output.stderr,
            status: WarmMissStatus::Error(Some(
                NixiError::general(format!(
                    "failed to write cached dev-env '{}'",
                    miss.cache_file.display()
                ))
                .with_detail(e.to_string()),
            )),
        };
    }
    WarmMissOutcome {
        stderr: output.stderr,
        status: WarmMissStatus::Warmed,
    }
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
        let cache_file = resolve_cache_file(self.cache_dir, self.cwd, flake_ref);

        let use_host_store =
            is_matching_nested_mount(self.paths) || is_host_passthrough_active(self.cfg);
        let cache_hit = !refresh && is_cache_hit(&cache_file, self.paths, use_host_store);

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

    if args.warm {
        let use_host_store = is_matching_nested_mount(paths) || is_host_passthrough_active(cfg);
        let mut targets = Vec::with_capacity(args.flake_refs.len());
        let mut unique_misses: Vec<WarmMiss<'_>> = Vec::new();
        let mut miss_index_by_path: HashMap<PathBuf, usize> = HashMap::new();

        {
            let mut diag = Diag::new(cfg.debug, stderr);
            for flake_ref in &args.flake_refs {
                let cache_file = resolve_cache_file(&cache_dir, &cwd, flake_ref);
                if !args.refresh && is_cache_hit(&cache_file, paths, use_host_store) {
                    diag.info(&format!("dev-exec cache hit: {}", cache_file.display()));
                    targets.push(WarmTarget::Hit);
                    continue;
                }
                let miss_idx = if let Some(&existing_idx) = miss_index_by_path.get(&cache_file) {
                    existing_idx
                } else {
                    diag.info(&format!(
                        "dev-exec cache miss for '{flake_ref}'; running nix print-dev-env"
                    ));
                    let idx = unique_misses.len();
                    miss_index_by_path.insert(cache_file.clone(), idx);
                    unique_misses.push(WarmMiss {
                        flake_ref,
                        cache_file,
                    });
                    idx
                };
                targets.push(WarmTarget::Miss(miss_idx));
            }

            if !unique_misses.is_empty() {
                ensure_bootstrapped(paths, payload::PAYLOAD_BYTES, payload::meta(), &mut diag)?;
            }
        }

        let mut miss_outcomes = if unique_misses.is_empty() {
            Vec::new()
        } else {
            let current_exe = std::env::current_exe().map_err(|e| {
                NixiError::general("failed to locate current nixi executable")
                    .with_detail(e.to_string())
            })?;
            map_bounded(&unique_misses, |miss| {
                run_warm_miss(&current_exe, &base_env, miss)
            })
        };

        for (flake_ref, target) in args.flake_refs.iter().zip(targets) {
            match target {
                WarmTarget::Hit => {
                    if !args.quiet {
                        let _ = writeln_pipe_safe(
                            stdout,
                            &format!("dev-exec warm: {flake_ref} (cached)"),
                        );
                    }
                }
                WarmTarget::Miss(miss_idx) => {
                    let Some(outcome) = miss_outcomes.get_mut(miss_idx) else {
                        return Err(NixiError::general(format!(
                            "missing warm outcome for '{flake_ref}'"
                        )));
                    };
                    if !outcome.stderr.is_empty() {
                        let _ = stderr.write_all(&outcome.stderr);
                        outcome.stderr.clear();
                    }
                    match &mut outcome.status {
                        WarmMissStatus::Warmed => {
                            if !args.quiet {
                                let _ = writeln_pipe_safe(
                                    stdout,
                                    &format!("dev-exec warm: {flake_ref} (warmed)"),
                                );
                            }
                        }
                        WarmMissStatus::CommandFailed(code) => return Ok(*code),
                        WarmMissStatus::Error(err) => {
                            return Err(err.take().unwrap_or_else(|| {
                                NixiError::general(format!(
                                    "failed to warm dev-env for '{flake_ref}'"
                                ))
                            }));
                        }
                    }
                }
            }
        }
        return Ok(0);
    }

    let mut diag = Diag::new(cfg.debug, stderr);
    let mut cache_ctx = DevEnvCacheCtx {
        cfg,
        paths,
        base_env: &base_env,
        cwd: &cwd,
        cache_dir: &cache_dir,
        bootstrapped: false,
    };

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
