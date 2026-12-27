//! Plain-English and JSON Linux diagnostics (`nixi doctor [--json]`, `specs/09-cli-and-lifecycle.md` §3).

use std::fmt::Write as _;
use std::fs;
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use nixi_core::diag::writeln_pipe_safe;
use nixi_core::env::EnvConfig;
use nixi_core::exit_code;
use nixi_core::paths::NixiPaths;
use nixi_core::redact::redact_url;
use nixi_engines::host_nix::detect_host_nix;
use nixi_engines::ladder::is_host_passthrough_active;
use nixi_engines::linux_bwrap::probe_bwrap;
use nixi_engines::linux_ns::probe_namespace;
use nixi_engines::linux_proot::{ProotProbeResult, probe_proot};
use nixi_engines::linux_rewrite::probe_rewrite;
use nixi_platform::fs::{dir_size_bytes, disk_free_bytes, is_noexec};
use nixi_platform::locks::is_lock_held;
use nixi_platform::network::{
    DOCTOR_HTTP_TIMEOUT, HttpsProbeOutcome, ProxyEnv, probe_https_head, resolve_ca_bundle,
};
use nixi_store::bootstrap::is_bootstrapped;
use nixi_store::profile::{ProfileDriftReport, check_profile_drift};

use crate::init::resolve_shim_dir;
use crate::payload;

/// Default binary cache endpoint probed by `nixi doctor` (`specs/09` §3.4).
pub const CACHE_NIXOS_URL: &str = "https://cache.nixos.org/nix-cache-info";
const TWO_GIB: u64 = 2 * 1024 * 1024 * 1024;

/// Structured probe snapshot shared between plain-English text and `--json` renderers.
#[derive(Debug)]
struct DoctorReport {
    version: &'static str,
    embedded_nix_version: &'static str,
    nixi_home: String,
    nixi_home_explicit: bool,
    bootstrapped: bool,
    store_bytes: u64,
    disk_free_bytes: Option<u64>,
    nixi_home_noexec: Option<bool>,
    tmp_noexec: Option<bool>,
    tmp_sticky: bool,
    bootstrap_lock_busy: bool,
    engine_lock_busy: bool,
    engine_override: &'static str,
    debug_level: u8,
    host_nix_passthrough: bool,
    is_nixos: bool,
    max_user_namespaces: Option<String>,
    unprivileged_userns_clone: Option<String>,
    apparmor_restrict_unprivileged_userns: Option<String>,
    seccomp_mode: Option<String>,
    ptrace_scope: Option<String>,
    ns_available: bool,
    ns_detail: String,
    bwrap_available: bool,
    bwrap_detail: String,
    rewrite_available: bool,
    rewrite_detail: String,
    proot_available: bool,
    proot_detail: String,
    active_backend: &'static str,
    tip: Option<&'static str>,
    profile_drift: Option<ProfileDriftReport>,
    proxy_redacted: Option<String>,
    ca_bundle: Option<String>,
    probe_url: String,
    cache_probe_status: &'static str,
    cache_probe_http_status: Option<u16>,
    cache_probe_detail: Option<String>,
    exit_code: u8,
}

/// Runs `nixi doctor` probing `CACHE_NIXOS_URL` and writing plain-English diagnostics to `stdout`.
///
/// Exit codes:
/// - `0`: Healthy (including offline/DNS unreachable, reported cleanly).
/// - `3`: No viable execution engine available on this host.
/// - `4`: Strict TLS certificate/MITM verification failure.
pub fn run_doctor(cfg: &EnvConfig, paths: &NixiPaths, stdout: &mut dyn Write) -> u8 {
    run_doctor_with_url_and_format(cfg, paths, CACHE_NIXOS_URL, false, stdout)
}

/// Runs `nixi doctor` probing `CACHE_NIXOS_URL` in either plain-English text or `--json` format.
pub fn run_doctor_with_format(
    cfg: &EnvConfig,
    paths: &NixiPaths,
    json: bool,
    stdout: &mut dyn Write,
) -> u8 {
    run_doctor_with_url_and_format(cfg, paths, CACHE_NIXOS_URL, json, stdout)
}

/// Testable entry point allowing hermetic local HTTPS servers to be probed instead of `cache.nixos.org`.
pub fn run_doctor_with_url(
    cfg: &EnvConfig,
    paths: &NixiPaths,
    probe_url: &str,
    stdout: &mut dyn Write,
) -> u8 {
    run_doctor_with_url_and_format(cfg, paths, probe_url, false, stdout)
}

/// Testable entry point supporting both custom probe URLs and plain-text vs JSON rendering.
pub fn run_doctor_with_url_and_format(
    cfg: &EnvConfig,
    paths: &NixiPaths,
    probe_url: &str,
    json: bool,
    stdout: &mut dyn Write,
) -> u8 {
    let report = collect_doctor_report(cfg, paths, probe_url, json);
    if json {
        render_doctor_json(&report, stdout);
    } else {
        render_doctor_text(&report, stdout);
    }
    report.exit_code
}

/// Executes all local environment, engine ladder, profile drift, and strict-TLS cache probes once.
///
/// Only walks `$NIXI_HOME/store` via `dir_size_bytes` when `compute_store_size` is `true`
/// (i.e. `--json` mode), keeping plain-text `nixi doctor` constant-time regardless of store size.
fn collect_doctor_report(
    cfg: &EnvConfig,
    paths: &NixiPaths,
    probe_url: &str,
    compute_store_size: bool,
) -> DoctorReport {
    let bootstrapped = is_bootstrapped(paths, payload::BUILD_ID);
    let store_bytes = if compute_store_size {
        dir_size_bytes(&paths.store_dir())
    } else {
        0
    };
    let disk_free = disk_free_bytes(paths.root()).ok();
    let nixi_home_noexec = is_noexec(paths.root()).ok();
    let tmp_noexec = is_noexec(Path::new("/tmp")).ok();
    let tmp_sticky = check_tmp_sticky();
    let bootstrap_lock_busy = is_lock_held(&paths.bootstrap_lock());
    let engine_lock_busy = is_lock_held(&paths.engine_lock());

    let host_nix = detect_host_nix();
    let max_user_namespaces = read_sysctl("/proc/sys/user/max_user_namespaces");
    let unprivileged_userns_clone = read_sysctl("/proc/sys/kernel/unprivileged_userns_clone");
    let apparmor_restrict_unprivileged_userns =
        read_sysctl("/proc/sys/kernel/apparmor_restrict_unprivileged_userns");
    let ptrace_scope = read_sysctl("/proc/sys/kernel/yama/ptrace_scope");
    let seccomp_mode = read_proc_status_field("Seccomp");

    let ns = probe_namespace(&paths.run_mnt_dir());
    let ns_detail = if ns.available {
        if ns.nested_userns {
            "available (nested userns supported)".to_string()
        } else {
            "available (nested userns restricted; sandbox=false)".to_string()
        }
    } else {
        ns.reason.as_deref().unwrap_or("unavailable").to_string()
    };

    let bwrap = probe_bwrap();
    let bwrap_detail = if bwrap.available {
        "available (/usr/bin/bwrap)".to_string()
    } else {
        bwrap.reason.as_deref().unwrap_or("unavailable").to_string()
    };

    let rewrite = probe_rewrite(paths);
    let rewrite_detail = if rewrite.available {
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
    };

    let proot = if bootstrapped {
        probe_proot(paths)
    } else {
        ProotProbeResult {
            available: false,
            no_seccomp: false,
            reason: Some("not extracted yet (run 'nixi init' or any nix command)".to_string()),
        }
    };
    let proot_detail = if proot.available {
        if proot.no_seccomp {
            "available (PROOT_NO_SECCOMP=1)".to_string()
        } else {
            "available".to_string()
        }
    } else {
        proot.reason.as_deref().unwrap_or("unavailable").to_string()
    };

    let (active_backend, tip, engine_ok) = if !cfg.nixi_home_explicit
        && host_nix.passthrough_available()
    {
        ("host /nix passthrough", None, true)
    } else if ns.available {
        ("namespace (Tier 1)", None, true)
    } else if bwrap.available {
        (
            "bwrap (Tier 2)",
            if apparmor_restrict_unprivileged_userns.as_deref() == Some("1") {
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
            if apparmor_restrict_unprivileged_userns.as_deref() == Some("1") {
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

    let profile_drift = cfg.home_dir.as_deref().and_then(|home| {
        let shim_dir = resolve_shim_dir(cfg, std::env::var_os("XDG_BIN_HOME").as_ref()).ok()?;
        let nixi_bin = shim_dir.join("nixi");
        Some(check_profile_drift(
            paths,
            home,
            &shim_dir,
            &nixi_bin,
            !is_host_passthrough_active(cfg),
        ))
    });

    let proxy = ProxyEnv::from_env();
    let proxy_redacted = proxy
        .https_proxy
        .as_deref()
        .or(proxy.http_proxy.as_deref())
        .or(proxy.all_proxy.as_deref())
        .map(redact_url);

    let fallback_ca = paths.fallback_ca_bundle();
    let ca_bundle = resolve_ca_bundle(Some(&fallback_ca));
    let tls_outcome = probe_https_head(probe_url, ca_bundle.as_deref(), DOCTOR_HTTP_TIMEOUT);

    let mut status_code = if engine_ok {
        exit_code::OK
    } else {
        exit_code::ENGINE_UNAVAILABLE
    };
    let (cache_probe_status, cache_probe_http_status, cache_probe_detail) = match tls_outcome {
        HttpsProbeOutcome::Reachable { status } => ("reachable", Some(status), None),
        HttpsProbeOutcome::OfflineOrDns(msg) => ("offline", None, Some(msg)),
        HttpsProbeOutcome::TlsVerificationFailed(msg) => {
            status_code = exit_code::SECURITY;
            ("tls_error", None, Some(msg))
        }
    };

    DoctorReport {
        version: env!("CARGO_PKG_VERSION"),
        embedded_nix_version: payload::EMBEDDED_NIX_VERSION,
        nixi_home: paths.root().display().to_string(),
        nixi_home_explicit: cfg.nixi_home_explicit,
        bootstrapped,
        store_bytes,
        disk_free_bytes: disk_free,
        nixi_home_noexec,
        tmp_noexec,
        tmp_sticky,
        bootstrap_lock_busy,
        engine_lock_busy,
        engine_override: cfg.engine_override.map_or("auto", |e| e.as_str()),
        debug_level: cfg.debug as u8,
        host_nix_passthrough: host_nix.passthrough_available(),
        is_nixos: host_nix.is_nixos,
        max_user_namespaces,
        unprivileged_userns_clone,
        apparmor_restrict_unprivileged_userns,
        seccomp_mode,
        ptrace_scope,
        ns_available: ns.available,
        ns_detail,
        bwrap_available: bwrap.available,
        bwrap_detail,
        rewrite_available: rewrite.available,
        rewrite_detail,
        proot_available: proot.available,
        proot_detail,
        active_backend,
        tip,
        profile_drift,
        proxy_redacted,
        ca_bundle: ca_bundle.map(|p| p.display().to_string()),
        probe_url: probe_url.to_string(),
        cache_probe_status,
        cache_probe_http_status,
        cache_probe_detail,
        exit_code: status_code,
    }
}

/// Renders [`DoctorReport`] as human-readable plain-English diagnostics.
fn render_doctor_text(r: &DoctorReport, stdout: &mut dyn Write) {
    let mut out = |line: &str| {
        let _ = writeln_pipe_safe(stdout, line);
    };

    out("nixi doctor");
    out("===========");

    out(&format!(
        "Version:        nixi {} (embedded nix {})",
        r.version, r.embedded_nix_version
    ));
    out(&format!(
        "NIXI_HOME:      {} ({}, {})",
        r.nixi_home,
        if r.nixi_home_explicit {
            "explicit"
        } else {
            "default"
        },
        if r.bootstrapped {
            "bootstrapped"
        } else {
            "not bootstrapped yet"
        }
    ));

    match r.disk_free_bytes {
        Some(free) => {
            let gib = free as f64 / (1024.0 * 1024.0 * 1024.0);
            if free < TWO_GIB {
                out(&format!(
                    "Disk space:     {gib:.2} GiB free (WARNING: <2 GiB)"
                ));
            } else {
                out(&format!("Disk space:     {gib:.2} GiB free (ok)"));
            }
        }
        None => out("Disk space:     unable to query"),
    }

    match r.nixi_home_noexec {
        Some(true) => out("Filesystem:     WARNING: NIXI_HOME is mounted 'noexec'"),
        Some(false) => out("Filesystem:     executable (ok)"),
        None => out("Filesystem:     unable to probe noexec"),
    }

    out(&format!(
        "Locks:          bootstrap.lock={}, engine.lock={}",
        if r.bootstrap_lock_busy {
            "busy"
        } else {
            "idle"
        },
        if r.engine_lock_busy { "busy" } else { "idle" }
    ));

    out(&format!(
        "Overrides:      NIXI_ENGINE={}, NIXI_DEBUG={}",
        r.engine_override, r.debug_level
    ));

    out("");
    out("Linux Engine Probes:");
    out(&format!(
        "  Host /nix:    {} (NixOS={})",
        if r.host_nix_passthrough {
            "detected (passthrough available)"
        } else {
            "not present"
        },
        if r.is_nixos { "yes" } else { "no" }
    ));
    out(&format!(
        "  Kernel:       max_user_namespaces={}, unprivileged_userns_clone={}, apparmor_restrict_unprivileged_userns={}",
        r.max_user_namespaces.as_deref().unwrap_or("n/a"),
        r.unprivileged_userns_clone.as_deref().unwrap_or("n/a"),
        r.apparmor_restrict_unprivileged_userns
            .as_deref()
            .unwrap_or("n/a")
    ));
    out(&format!(
        "  Security:     Seccomp={}, yama.ptrace_scope={}, /tmp sticky={}, /tmp noexec={}",
        r.seccomp_mode.as_deref().unwrap_or("n/a"),
        r.ptrace_scope.as_deref().unwrap_or("n/a"),
        if r.tmp_sticky { "ok" } else { "unverified" },
        match r.tmp_noexec {
            Some(true) => "yes",
            Some(false) => "no",
            None => "unknown",
        }
    ));
    if r.tmp_noexec == Some(true) {
        out(
            "  Note:         /tmp is mounted 'noexec'; build tools inside 'nix develop' may need TMPDIR/GOTMPDIR redirected off /tmp.",
        );
    }

    out(&format!("  Tier 1 (namespace): {}", r.ns_detail));
    out(&format!("  Tier 2 (bwrap):     {}", r.bwrap_detail));
    out(&format!("  Tier 3 (rewrite):   {}", r.rewrite_detail));
    out(&format!("  Tier 4 (proot):     {}", r.proot_detail));

    out("");
    out(&format!("Active backend: {}", r.active_backend));
    if let Some(t) = r.tip {
        out(&format!("Tip:            {t}"));
    }

    if let Some(drift) = &r.profile_drift {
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

    out("");
    out("Network & Binary Cache:");
    out(&format!(
        "  Proxy:        {}",
        r.proxy_redacted.as_deref().unwrap_or("none")
    ));
    out(&format!(
        "  CA bundle:    {}",
        r.ca_bundle.as_deref().unwrap_or("none found")
    ));
    match r.cache_probe_status {
        "reachable" => {
            let code = r.cache_probe_http_status.unwrap_or(200);
            out(&format!(
                "  Cache probe:  reachable (HTTP {code}, strict TLS verified)"
            ));
        }
        "offline" => {
            let msg = r.cache_probe_detail.as_deref().unwrap_or("unreachable");
            out(&format!("  Cache probe:  offline / unreachable ({msg})"));
        }
        _ => {
            let msg = r
                .cache_probe_detail
                .as_deref()
                .unwrap_or("certificate verification failed");
            out(&format!("  Cache probe:  TLS VERIFICATION FAILED ({msg})"));
            out(
                "  Tip:          If behind a corporate proxy, set SSL_CERT_FILE=/path/to/corp-ca.pem.",
            );
        }
    }
}

/// Renders [`DoctorReport`] as pretty-printed JSON without external serialization dependencies.
fn render_doctor_json(r: &DoctorReport, stdout: &mut dyn Write) {
    let json = format_doctor_json(r);
    let _ = writeln_pipe_safe(stdout, &json);
}

fn format_doctor_json(r: &DoctorReport) -> String {
    let mut s = String::with_capacity(1024);
    let _ = writeln!(s, "{{");
    let _ = writeln!(s, "  \"version\": {},", json_str(r.version));
    let _ = writeln!(
        s,
        "  \"nix_version\": {},",
        json_str(r.embedded_nix_version)
    );
    let _ = writeln!(
        s,
        "  \"embedded_nix_version\": {},",
        json_str(r.embedded_nix_version)
    );
    let _ = writeln!(s, "  \"nixi_home\": {},", json_str(&r.nixi_home));
    let _ = writeln!(s, "  \"nixi_home_explicit\": {},", r.nixi_home_explicit);
    let _ = writeln!(s, "  \"bootstrapped\": {},", r.bootstrapped);
    let _ = writeln!(s, "  \"store_bytes\": {},", r.store_bytes);
    let _ = writeln!(
        s,
        "  \"disk_free_bytes\": {},",
        json_opt_u64(r.disk_free_bytes)
    );
    let _ = writeln!(
        s,
        "  \"nixi_home_noexec\": {},",
        json_opt_bool(r.nixi_home_noexec)
    );
    let _ = writeln!(s, "  \"tmp_noexec\": {},", json_opt_bool(r.tmp_noexec));
    let _ = writeln!(s, "  \"tmp_sticky\": {},", r.tmp_sticky);
    let _ = writeln!(
        s,
        "  \"locks\": {{ \"bootstrap_busy\": {}, \"engine_busy\": {} }},",
        r.bootstrap_lock_busy, r.engine_lock_busy
    );
    let _ = writeln!(
        s,
        "  \"overrides\": {{ \"nixi_engine\": {}, \"nixi_debug\": {} }},",
        json_str(r.engine_override),
        r.debug_level
    );
    let _ = writeln!(
        s,
        "  \"host_nix\": {{ \"passthrough_available\": {}, \"is_nixos\": {} }},",
        r.host_nix_passthrough, r.is_nixos
    );
    let _ = writeln!(s, "  \"engines\": {{");
    let _ = writeln!(
        s,
        "    \"namespace\": {{ \"available\": {}, \"detail\": {} }},",
        r.ns_available,
        json_str(&r.ns_detail)
    );
    let _ = writeln!(
        s,
        "    \"bwrap\": {{ \"available\": {}, \"detail\": {} }},",
        r.bwrap_available,
        json_str(&r.bwrap_detail)
    );
    let _ = writeln!(
        s,
        "    \"rewrite\": {{ \"available\": {}, \"detail\": {} }},",
        r.rewrite_available,
        json_str(&r.rewrite_detail)
    );
    let _ = writeln!(
        s,
        "    \"proot\": {{ \"available\": {}, \"detail\": {} }}",
        r.proot_available,
        json_str(&r.proot_detail)
    );
    let _ = writeln!(s, "  }},");
    let _ = writeln!(s, "  \"tiers\": [");
    let _ = writeln!(
        s,
        "    {{ \"tier\": 1, \"name\": \"namespace\", \"available\": {}, \"detail\": {} }},",
        r.ns_available,
        json_str(&r.ns_detail)
    );
    let _ = writeln!(
        s,
        "    {{ \"tier\": 2, \"name\": \"bwrap\", \"available\": {}, \"detail\": {} }},",
        r.bwrap_available,
        json_str(&r.bwrap_detail)
    );
    let _ = writeln!(
        s,
        "    {{ \"tier\": 3, \"name\": \"rewrite\", \"available\": {}, \"detail\": {} }},",
        r.rewrite_available,
        json_str(&r.rewrite_detail)
    );
    let _ = writeln!(
        s,
        "    {{ \"tier\": 4, \"name\": \"proot\", \"available\": {}, \"detail\": {} }}",
        r.proot_available,
        json_str(&r.proot_detail)
    );
    let _ = writeln!(s, "  ],");
    let _ = writeln!(s, "  \"active_backend\": {},", json_str(r.active_backend));
    let _ = writeln!(s, "  \"tip\": {},", json_opt_str(r.tip));

    let shims_clean = r
        .profile_drift
        .as_ref()
        .map(|d| d.is_clean() && d.user_collisions.is_empty());
    let _ = writeln!(s, "  \"shims_clean\": {},", json_opt_bool(shims_clean));

    if let Some(drift) = &r.profile_drift {
        let _ = writeln!(
            s,
            "  \"profile_shims\": {{ \"clean\": {}, \"missing\": {}, \"stale\": {}, \"collisions\": {} }},",
            drift.is_clean() && drift.user_collisions.is_empty(),
            json_str_array(&drift.missing_shims),
            json_str_array(&drift.stale_shims),
            json_str_array(&drift.user_collisions),
        );
    } else {
        let _ = writeln!(s, "  \"profile_shims\": null,");
    }

    let cache_reachable = r.cache_probe_status == "reachable";
    let _ = writeln!(s, "  \"cache_reachable\": {},", cache_reachable);

    let _ = writeln!(s, "  \"network\": {{");
    let _ = writeln!(
        s,
        "    \"proxy\": {},",
        json_opt_str(r.proxy_redacted.as_deref())
    );
    let _ = writeln!(
        s,
        "    \"ca_bundle\": {},",
        json_opt_str(r.ca_bundle.as_deref())
    );
    let _ = writeln!(s, "    \"probe_url\": {},", json_str(&r.probe_url));
    let _ = writeln!(s, "    \"status\": {},", json_str(r.cache_probe_status));
    let _ = writeln!(
        s,
        "    \"http_status\": {},",
        json_opt_u64(r.cache_probe_http_status.map(u64::from))
    );
    let _ = writeln!(
        s,
        "    \"detail\": {}",
        json_opt_str(r.cache_probe_detail.as_deref())
    );
    let _ = writeln!(s, "  }},");
    let _ = writeln!(s, "  \"exit_code\": {}", r.exit_code);
    s.push('}');
    s
}

/// Formats `input` as a JSON string literal with RFC 8259 escaping.
fn json_str(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('"');
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json_opt_str(v: Option<&str>) -> String {
    v.map_or_else(|| "null".to_string(), json_str)
}

fn json_opt_bool(v: Option<bool>) -> &'static str {
    match v {
        Some(true) => "true",
        Some(false) => "false",
        None => "null",
    }
}

fn json_opt_u64(v: Option<u64>) -> String {
    v.map_or_else(|| "null".to_string(), |n| n.to_string())
}

fn json_str_array(items: &[String]) -> String {
    let mut out = String::from("[");
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str(&json_str(item));
    }
    out.push(']');
    out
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_str_escapes_control_chars_quotes_and_backslashes() {
        assert_eq!(json_str("a\"b\\c\n\t\x01"), "\"a\\\"b\\\\c\\n\\t\\u0001\"");
    }

    #[test]
    fn format_doctor_json_emits_expected_fields() {
        let report = DoctorReport {
            version: "0.5.0",
            embedded_nix_version: "2.36.0",
            nixi_home: "/home/alice/.nixi".to_string(),
            nixi_home_explicit: false,
            bootstrapped: true,
            store_bytes: 8192,
            disk_free_bytes: Some(42),
            nixi_home_noexec: Some(false),
            tmp_noexec: Some(true),
            tmp_sticky: true,
            bootstrap_lock_busy: false,
            engine_lock_busy: false,
            engine_override: "auto",
            debug_level: 0,
            host_nix_passthrough: false,
            is_nixos: false,
            max_user_namespaces: Some("31691".to_string()),
            unprivileged_userns_clone: None,
            apparmor_restrict_unprivileged_userns: None,
            seccomp_mode: Some("0".to_string()),
            ptrace_scope: Some("1".to_string()),
            ns_available: true,
            ns_detail: "available".to_string(),
            bwrap_available: false,
            bwrap_detail: "missing".to_string(),
            rewrite_available: true,
            rewrite_detail: "available".to_string(),
            proot_available: true,
            proot_detail: "available".to_string(),
            active_backend: "namespace (Tier 1)",
            tip: None,
            profile_drift: None,
            proxy_redacted: None,
            ca_bundle: Some("/etc/ssl/certs/ca-certificates.crt".to_string()),
            probe_url: CACHE_NIXOS_URL.to_string(),
            cache_probe_status: "reachable",
            cache_probe_http_status: Some(200),
            cache_probe_detail: None,
            exit_code: exit_code::OK,
        };
        let rendered = format_doctor_json(&report);
        assert!(rendered.contains("\"nix_version\": \"2.36.0\""));
        assert!(rendered.contains("\"store_bytes\": 8192"));
        assert!(rendered.contains("\"disk_free_bytes\": 42"));
        assert!(rendered.contains("\"tiers\": ["));
        assert!(rendered.contains("\"tier\": 1, \"name\": \"namespace\", \"available\": true"));
        assert!(rendered.contains("\"tier\": 4, \"name\": \"proot\", \"available\": true"));
        assert!(rendered.contains("\"shims_clean\": null"));
        assert!(rendered.contains("\"cache_reachable\": true"));
        assert!(rendered.contains("\"tmp_noexec\": true"));
        assert!(rendered.contains("\"active_backend\": \"namespace (Tier 1)\""));
        assert!(rendered.contains("\"http_status\": 200"));
        assert!(rendered.contains("\"exit_code\": 0"));
    }

    #[test]
    fn collect_doctor_report_skips_store_walk_unless_requested() {
        let tmp = tempfile::tempdir().unwrap();
        let nixi_home = tmp.path().join("nixi-home");
        let store_dir = nixi_home.join("store");
        fs::create_dir_all(&store_dir).unwrap();
        fs::write(store_dir.join("sample-a"), vec![b'a'; 1500]).unwrap();
        fs::write(store_dir.join("sample-b"), vec![b'b'; 2596]).unwrap();

        let paths = NixiPaths::new(nixi_home.clone());
        let cfg = EnvConfig {
            nixi_home,
            nixi_home_explicit: true,
            home_dir: None,
            engine_override: None,
            debug: nixi_core::env::DebugLevel::Quiet,
        };
        let probe_url = "https://127.0.0.1:1/nix-cache-info";

        let text_report = collect_doctor_report(&cfg, &paths, probe_url, false);
        assert_eq!(text_report.store_bytes, 0);

        let json_report = collect_doctor_report(&cfg, &paths, probe_url, true);
        assert_eq!(json_report.store_bytes, 4096);
    }
}
