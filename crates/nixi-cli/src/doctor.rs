//! Plain-English Linux diagnostics (`nixi doctor`, `specs/09-cli-and-lifecycle.md` §3).

use std::fs;
use std::io::Write;
use std::os::unix::fs::MetadataExt;

use nixi_core::diag::writeln_pipe_safe;
use nixi_core::env::EnvConfig;
use nixi_core::exit_code;
use nixi_core::paths::NixiPaths;
use nixi_core::redact::redact_url;
use nixi_engines::host_nix::detect_host_nix;
use nixi_engines::ladder::is_host_passthrough_active;
use nixi_engines::linux_bwrap::probe_bwrap;
use nixi_engines::linux_ns::probe_namespace;
use nixi_engines::linux_proot::probe_proot;
use nixi_engines::linux_rewrite::probe_rewrite;
use nixi_platform::fs::{disk_free_bytes, is_noexec};
use nixi_platform::locks::is_lock_held;
use nixi_platform::network::{
    DOCTOR_HTTP_TIMEOUT, HttpsProbeOutcome, ProxyEnv, probe_https_head, resolve_ca_bundle,
};
use nixi_store::bootstrap::is_bootstrapped;
use nixi_store::profile::check_profile_drift;

use crate::init::resolve_shim_dir;
use crate::payload;

/// Default binary cache endpoint probed by `nixi doctor` (`specs/09` §3.4).
pub const CACHE_NIXOS_URL: &str = "https://cache.nixos.org/nix-cache-info";
const TWO_GIB: u64 = 2 * 1024 * 1024 * 1024;

/// Runs `nixi doctor` probing `CACHE_NIXOS_URL` and writing plain-English diagnostics to `stdout`.
///
/// Exit codes:
/// - `0`: Healthy (including offline/DNS unreachable, reported cleanly).
/// - `3`: No viable execution engine available on this host.
/// - `4`: Strict TLS certificate/MITM verification failure.
pub fn run_doctor(cfg: &EnvConfig, paths: &NixiPaths, stdout: &mut dyn Write) -> u8 {
    run_doctor_with_url(cfg, paths, CACHE_NIXOS_URL, stdout)
}

/// Testable entry point allowing hermetic local HTTPS servers to be probed instead of `cache.nixos.org`.
pub fn run_doctor_with_url(
    cfg: &EnvConfig,
    paths: &NixiPaths,
    probe_url: &str,
    stdout: &mut dyn Write,
) -> u8 {
    let mut out = |line: &str| {
        let _ = writeln_pipe_safe(stdout, line);
    };

    out("nixi doctor");
    out("===========");

    // 1. Runtime & Environment.
    let bootstrapped = is_bootstrapped(paths, payload::BUILD_ID);
    out(&format!(
        "Version:        nixi {} (embedded nix {})",
        env!("CARGO_PKG_VERSION"),
        payload::EMBEDDED_NIX_VERSION
    ));
    out(&format!(
        "NIXI_HOME:      {} ({}, {})",
        paths.root().display(),
        if cfg.nixi_home_explicit {
            "explicit"
        } else {
            "default"
        },
        if bootstrapped {
            "bootstrapped"
        } else {
            "not bootstrapped yet"
        }
    ));

    match disk_free_bytes(paths.root()) {
        Ok(free) => {
            let gib = free as f64 / (1024.0 * 1024.0 * 1024.0);
            if free < TWO_GIB {
                out(&format!(
                    "Disk space:     {gib:.2} GiB free (WARNING: <2 GiB)"
                ));
            } else {
                out(&format!("Disk space:     {gib:.2} GiB free (ok)"));
            }
        }
        Err(_) => out("Disk space:     unable to query"),
    }

    match is_noexec(paths.root()) {
        Ok(true) => out("Filesystem:     WARNING: NIXI_HOME is mounted 'noexec'"),
        Ok(false) => out("Filesystem:     executable (ok)"),
        Err(_) => out("Filesystem:     unable to probe noexec"),
    }

    let boot_held = is_lock_held(&paths.bootstrap_lock());
    let eng_held = is_lock_held(&paths.engine_lock());
    out(&format!(
        "Locks:          bootstrap.lock={}, engine.lock={}",
        if boot_held { "busy" } else { "idle" },
        if eng_held { "busy" } else { "idle" }
    ));

    out(&format!(
        "Overrides:      NIXI_ENGINE={}, NIXI_DEBUG={}",
        cfg.engine_override.map_or("auto", |e| e.as_str()),
        cfg.debug as u8
    ));

    // 2. Linux Engine Ladder Probes (each bounded to 3 s).
    out("");
    out("Linux Engine Probes:");

    let host_nix = detect_host_nix();
    out(&format!(
        "  Host /nix:    {} (NixOS={})",
        if host_nix.passthrough_available() {
            "detected (passthrough available)"
        } else {
            "not present"
        },
        if host_nix.is_nixos { "yes" } else { "no" }
    ));

    let max_userns = read_sysctl("/proc/sys/user/max_user_namespaces");
    let unpriv_clone = read_sysctl("/proc/sys/kernel/unprivileged_userns_clone");
    let apparmor_userns = read_sysctl("/proc/sys/kernel/apparmor_restrict_unprivileged_userns");
    let ptrace_scope = read_sysctl("/proc/sys/kernel/yama/ptrace_scope");
    let seccomp_mode = read_proc_status_field("Seccomp");

    out(&format!(
        "  Kernel:       max_user_namespaces={}, unprivileged_userns_clone={}, apparmor_restrict_unprivileged_userns={}",
        max_userns.as_deref().unwrap_or("n/a"),
        unpriv_clone.as_deref().unwrap_or("n/a"),
        apparmor_userns.as_deref().unwrap_or("n/a")
    ));
    out(&format!(
        "  Security:     Seccomp={}, yama.ptrace_scope={}, /tmp sticky={}",
        seccomp_mode.as_deref().unwrap_or("n/a"),
        ptrace_scope.as_deref().unwrap_or("n/a"),
        if check_tmp_sticky() {
            "ok"
        } else {
            "unverified"
        }
    ));

    let ns = probe_namespace(&paths.run_mnt_dir());
    out(&format!(
        "  Tier 1 (namespace): {}",
        if ns.available {
            if ns.nested_userns {
                "available (nested userns supported)"
            } else {
                "available (nested userns restricted; sandbox=false)"
            }
        } else {
            ns.reason.as_deref().unwrap_or("unavailable")
        }
    ));

    let bwrap = probe_bwrap();
    out(&format!(
        "  Tier 2 (bwrap):     {}",
        if bwrap.available {
            "available (/usr/bin/bwrap)"
        } else {
            bwrap.reason.as_deref().unwrap_or("unavailable")
        }
    ));

    let rewrite = probe_rewrite(paths);
    out(&format!(
        "  Tier 3 (rewrite):   {}",
        if rewrite.available {
            rewrite.slot.as_ref().map_or_else(
                || "available".to_string(),
                |s| format!("available ({})", s.display()),
            )
        } else {
            rewrite
                .reason
                .as_deref()
                .unwrap_or("unavailable")
                .to_string()
        }
    ));

    let proot = if bootstrapped {
        probe_proot(paths)
    } else {
        nixi_engines::linux_proot::ProotProbeResult {
            available: false,
            no_seccomp: false,
            reason: Some("not extracted yet (run 'nixi init' or any nix command)".to_string()),
        }
    };
    out(&format!(
        "  Tier 4 (proot):     {}",
        if proot.available {
            if proot.no_seccomp {
                "available (PROOT_NO_SECCOMP=1)"
            } else {
                "available"
            }
        } else {
            proot.reason.as_deref().unwrap_or("unavailable")
        }
    ));

    // 3. Active Backend & Actionable Tip.
    let (active_engine, tip, engine_ok) = if !cfg.nixi_home_explicit
        && host_nix.passthrough_available()
    {
        ("host /nix passthrough", None, true)
    } else if ns.available {
        ("namespace (Tier 1)", None, true)
    } else if bwrap.available {
        (
            "bwrap (Tier 2)",
            if apparmor_userns.as_deref() == Some("1") {
                Some(
                    "Ubuntu AppArmor restricts unconfined userns; /usr/bin/bwrap is active with full native performance.",
                )
            } else {
                None
            },
            true,
        )
    } else if rewrite.available {
        (
            "rewrite (Tier 3)",
            Some(
                "Cached packages run natively via /tmp/nXXXX; uncached local builds automatically fall back to proot.",
            ),
            true,
        )
    } else if proot.available {
        (
            "proot (Tier 4)",
            if apparmor_userns.as_deref() == Some("1") {
                Some(
                    "Ubuntu AppArmor restricts unprivileged userns; install bubblewrap with its AppArmor profile (/etc/apparmor.d/bwrap) for native speed.",
                )
            } else {
                Some(
                    "Enable unprivileged user namespaces or install /usr/bin/bwrap for native speed.",
                )
            },
            true,
        )
    } else if !bootstrapped {
        (
            "uninitialized (proot not yet extracted)",
            Some("Run 'nixi init' or './nixi nix --version' to extract the bundled runtime."),
            true,
        )
    } else {
        (
            "none",
            Some("All local Linux engines are blocked by host kernel/AppArmor/seccomp settings."),
            false,
        )
    };

    out("");
    out(&format!("Active backend: {active_engine}"));
    if let Some(t) = tip {
        out(&format!("Tip:            {t}"));
    }

    // 3b. Profile Shim Drift Check (`specs/09` §3.5).
    if let Some(home) = cfg.home_dir.as_deref()
        && let Ok(shim_dir) = resolve_shim_dir(cfg, std::env::var_os("XDG_BIN_HOME").as_ref())
    {
        let nixi_bin = shim_dir.join("nixi");
        let drift = check_profile_drift(
            paths,
            home,
            &shim_dir,
            &nixi_bin,
            !is_host_passthrough_active(cfg),
        );
        out("");
        out("Profile Shims:");
        if drift.is_clean() && drift.user_collisions.is_empty() {
            out("  Status:       clean (in sync with ~/.nix-profile/bin)");
        } else {
            if !drift.missing_shims.is_empty() {
                out(&format!(
                    "  Missing:      {} (run 'nix profile upgrade' or reinstall to resync)",
                    drift.missing_shims.join(", ")
                ));
            }
            if !drift.stale_shims.is_empty() {
                out(&format!("  Stale:        {}", drift.stale_shims.join(", ")));
            }
            if !drift.user_collisions.is_empty() {
                out(&format!(
                    "  Collisions:   {} (existing host binaries preserved)",
                    drift.user_collisions.join(", ")
                ));
            }
        }
    }

    // 4. Network, Proxy & Binary Cache (5 s strict-TLS HEAD probe).
    out("");
    out("Network & Binary Cache:");
    let proxy = ProxyEnv::from_env();
    let proxy_summary = proxy
        .https_proxy
        .as_deref()
        .or(proxy.http_proxy.as_deref())
        .or(proxy.all_proxy.as_deref())
        .map(redact_url);
    out(&format!(
        "  Proxy:        {}",
        proxy_summary.as_deref().unwrap_or("none")
    ));

    let fallback_ca = paths.fallback_ca_bundle();
    let ca_bundle = resolve_ca_bundle(Some(&fallback_ca));
    out(&format!(
        "  CA bundle:    {}",
        ca_bundle
            .as_ref()
            .map_or_else(|| "none found".to_string(), |p| p.display().to_string())
    ));

    let tls_outcome = probe_https_head(probe_url, ca_bundle.as_deref(), DOCTOR_HTTP_TIMEOUT);
    let mut status_code = if engine_ok {
        exit_code::OK
    } else {
        exit_code::ENGINE_UNAVAILABLE
    };

    match tls_outcome {
        HttpsProbeOutcome::Reachable { status } => {
            out(&format!(
                "  Cache probe:  reachable (HTTP {status}, strict TLS verified)"
            ));
        }
        HttpsProbeOutcome::OfflineOrDns(msg) => {
            out(&format!("  Cache probe:  offline / unreachable ({msg})"));
        }
        HttpsProbeOutcome::TlsVerificationFailed(msg) => {
            out(&format!("  Cache probe:  TLS VERIFICATION FAILED ({msg})"));
            out(
                "  Tip:          If behind a corporate proxy, set SSL_CERT_FILE=/path/to/corp-ca.pem.",
            );
            status_code = exit_code::SECURITY;
        }
    }

    status_code
}

fn read_sysctl(path: &str) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}

fn read_proc_status_field(key: &str) -> Option<String> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some((k, v)) = line.split_once(':')
            && k.trim() == key
        {
            return Some(v.trim().to_string());
        }
    }
    None
}

fn check_tmp_sticky() -> bool {
    let Ok(meta) = fs::symlink_metadata("/tmp") else {
        return false;
    };
    let uid = meta.uid();
    let mode = meta.mode();
    let owner_ok = uid == 0;
    let sticky_ok = (mode & 0o0022) == 0 || (mode & 0o1000) != 0;
    owner_ok && sticky_ok
}
