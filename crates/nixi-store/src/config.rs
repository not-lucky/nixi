//! Zero-friction Nix configuration and child environment synthesis (`specs/03` §2, `02` §9).

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use nixi_core::paths::NixiPaths;

/// Default upstream Nix binary cache URL.
pub const DEFAULT_SUBSTITUTER: &str = "https://cache.nixos.org";
/// Default upstream Nix binary cache public key.
pub const DEFAULT_TRUSTED_PUBLIC_KEY: &str =
    "cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY=";

/// Default bundled `flake-registry.json` mapping `nixpkgs` to `nixpkgs-unstable` (`specs/03` §2).
pub const DEFAULT_FLAKE_REGISTRY_JSON: &str = r#"{
  "version": 2,
  "flakes": [
    {
      "from": {
        "type": "indirect",
        "id": "nixpkgs"
      },
      "to": {
        "type": "github",
        "owner": "NixOS",
        "repo": "nixpkgs",
        "ref": "nixpkgs-unstable"
      }
    }
  ]
}
"#;

/// Sandbox setting injected dynamically per active engine (`specs/03` §2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxMode {
    Relaxed,
    False,
}

impl SandboxMode {
    /// Returns the Nix config token (`"relaxed"` or `"false"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Relaxed => "relaxed",
            Self::False => "false",
        }
    }
}

/// Resolved upstream binary cache settings for the Linux `rewrite` proxy (`specs/01` §5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamCacheConfig {
    pub substituters: Vec<String>,
    pub trusted_public_keys: Vec<String>,
}

/// Renders `$NIXI_HOME/etc/nix.conf` (`specs/03-nix-compatibility.md` §2).
///
/// Deliberately omits static `ssl-cert-file` so per-invocation `SSL_CERT_FILE` / `NIX_SSL_CERT_FILE`
/// overrides are never shadowed; `ssl-cert-file` is propagated dynamically via `NIX_CONFIG`.
///
/// Explicitly sets `substitute = true`, `fallback = true`, and `connect-timeout = 15` so Nix 2.36's
/// offline interface heuristic (which false-negatives in proxied/virtualized sandboxes without a
/// standard default route) does not silently disable `cache.nixos.org` binary substitution.
#[must_use]
pub fn render_nix_conf(paths: &NixiPaths) -> String {
    format!(
        "# Managed by nixi — user overrides in ~/.config/nix/nix.conf take precedence.\n\
         experimental-features = nix-command flakes\n\
         flake-registry = {}\n\
         substituters = {DEFAULT_SUBSTITUTER}\n\
         trusted-public-keys = {DEFAULT_TRUSTED_PUBLIC_KEY}\n\
         substitute = true\n\
         fallback = true\n\
         connect-timeout = 15\n",
        paths.flake_registry().display()
    )
}

/// Loads effective upstream `substituters` and `trusted-public-keys` from Nix configuration sources
/// (`$NIXI_HOME/etc/nix.conf`, `~/.config/nix/nix.conf`, `NIX_USER_CONF_FILES`, and `NIX_CONFIG`).
#[must_use]
pub fn load_upstream_cache_config(
    paths: &NixiPaths,
    home_dir: Option<&Path>,
    base_env: &[(OsString, OsString)],
) -> UpstreamCacheConfig {
    let mut substituters = vec![DEFAULT_SUBSTITUTER.to_string()];
    let mut trusted_keys = vec![DEFAULT_TRUSTED_PUBLIC_KEY.to_string()];

    // Apply lowest precedence first so higher-precedence files and NIX_CONFIG win.
    let mut conf_paths: Vec<PathBuf> = vec![paths.nix_conf()];
    if let Some(user_files) = base_env
        .iter()
        .find(|(k, _)| k == "NIX_USER_CONF_FILES")
        .map(|(_, v)| v.to_string_lossy().into_owned())
    {
        // In Nix, earlier entries in NIX_USER_CONF_FILES have higher precedence,
        // so iterate in reverse when applying sequentially.
        for p in user_files.split(':').rev().filter(|s| !s.is_empty()) {
            conf_paths.push(PathBuf::from(p));
        }
    } else if let Some(home) = home_dir {
        let user_conf = home.join(".config").join("nix").join("nix.conf");
        if user_conf.is_file() {
            conf_paths.push(user_conf);
        }
    }

    for path in conf_paths {
        if let Ok(content) = fs::read_to_string(&path) {
            apply_nix_conf_text(&content, &mut substituters, &mut trusted_keys);
        }
    }

    if let Some((_, nix_cfg)) = base_env.iter().find(|(k, _)| k == "NIX_CONFIG") {
        apply_nix_conf_text(
            &nix_cfg.to_string_lossy(),
            &mut substituters,
            &mut trusted_keys,
        );
    }

    // Deduplicate while preserving order, keeping only non-empty entries.
    dedup_preserve_order(&mut substituters);
    dedup_preserve_order(&mut trusted_keys);

    UpstreamCacheConfig {
        substituters,
        trusted_public_keys: trusted_keys,
    }
}

fn apply_nix_conf_text(text: &str, substituters: &mut Vec<String>, trusted_keys: &mut Vec<String>) {
    for raw_line in text.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let values: Vec<String> = v
            .split_whitespace()
            .map(|s| s.trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty())
            .collect();
        match key {
            "substituters" => *substituters = values,
            "extra-substituters" => substituters.extend(values),
            "trusted-public-keys" => *trusted_keys = values,
            "extra-trusted-public-keys" => trusted_keys.extend(values),
            _ => {}
        }
    }
}

fn dedup_preserve_order(items: &mut Vec<String>) {
    let mut seen: Vec<String> = Vec::with_capacity(items.len());
    items.retain(|item| {
        if seen.contains(item) {
            false
        } else {
            seen.push(item.clone());
            true
        }
    });
}

/// Builds the child environment pairs for invoking Nix without mutating the current process env.
///
/// - Preserves `TERM`, `LANG`/`LC_*`, `XDG_*`, `SSH_AUTH_SOCK`, and proxy variables.
/// - Strips `LD_LIBRARY_PATH` inside the Nix invocation to prevent host ABI collisions,
///   and strips `BASH_ENV` / `ENV` so non-interactive Nix/wrapper bash scripts (such as
///   `nix develop --command` and `gcc-wrapper`) never source host RC files that hijack `PWD`.
/// - Sets `NIX_USER_CONF_FILES` so user `~/.config/nix/nix.conf` takes precedence over `$NIXI_HOME/etc/nix.conf`.
/// - Sets `NIX_PATH` to `nixpkgs=flake:nixpkgs` (prepending `~/.nix-defexpr/channels` if present) when unset.
/// - Sets `NIX_SSL_CERT_FILE` and dynamic `NIX_CONFIG` (`sandbox`), preserving user `NIX_CONFIG`.
/// - Prepends `$NIXI_HOME/runtime/current/bin` and `$NIXI_HOME/runtime/current/libexec/nix` to `PATH`.
#[must_use]
pub fn build_nix_env(
    paths: &NixiPaths,
    home_dir: Option<&Path>,
    ca_bundle: Option<&Path>,
    sandbox_mode: SandboxMode,
    mount_id: Option<&str>,
    base_env: &[(OsString, OsString)],
) -> Vec<(OsString, OsString)> {
    let mut env: Vec<(OsString, OsString)> = Vec::with_capacity(base_env.len() + 8);

    let mut existing_path: Option<OsString> = None;
    let mut existing_nix_path: Option<OsString> = None;
    let mut existing_user_conf_files: Option<OsString> = None;
    let mut existing_nix_config: Option<OsString> = None;

    for (k, v) in base_env {
        if k == "LD_LIBRARY_PATH" || k == "BASH_ENV" || k == "ENV" {
            // Strip host LD_LIBRARY_PATH (ABI collisions) and BASH_ENV/ENV (which cause
            // non-interactive bash scripts like `nix develop --command` and Nixpkgs `gcc-wrapper`
            // to source host RC files that can `cd` away from the caller's working directory).
            continue;
        }
        if k == "PATH" {
            existing_path = Some(v.clone());
            continue;
        }
        if k == "NIX_PATH" {
            existing_nix_path = Some(v.clone());
            continue;
        }
        if k == "NIX_USER_CONF_FILES" {
            existing_user_conf_files = Some(v.clone());
            continue;
        }
        if k == "NIX_CONFIG" {
            existing_nix_config = Some(v.clone());
            continue;
        }
        if k == "NIX_SSL_CERT_FILE" || k == "NIXI_MOUNT_ID" {
            continue;
        }
        env.push((k.clone(), v.clone()));
    }

    // 1. Prepend internal Nix runtime bin & libexec/nix to PATH (specs/03 §1).
    let mut new_path = OsString::new();
    new_path.push(paths.runtime_bin_dir().as_os_str());
    new_path.push(":");
    new_path.push(paths.runtime_libexec_nix_dir().as_os_str());
    if let Some(old_path) = existing_path
        && !old_path.is_empty()
    {
        new_path.push(":");
        new_path.push(old_path);
    }
    env.push((OsString::from("PATH"), new_path));

    // 2. Layer NIX_USER_CONF_FILES: in Nix, earlier entries in NIX_USER_CONF_FILES take higher
    // precedence (verified empirically with nix show-config), so user config precedes managed nix.conf.
    let mut conf_files = OsString::new();
    if let Some(user_files) = existing_user_conf_files
        && !user_files.is_empty()
    {
        conf_files.push(user_files);
        conf_files.push(":");
    } else if let Some(home) = home_dir {
        let user_nix_conf = home.join(".config").join("nix").join("nix.conf");
        if user_nix_conf.is_file() {
            conf_files.push(user_nix_conf.as_os_str());
            conf_files.push(":");
        }
    }
    conf_files.push(paths.nix_conf().as_os_str());
    env.push((OsString::from("NIX_USER_CONF_FILES"), conf_files));

    // 3. Unified NIX_PATH (specs/03 §2).
    let nix_path = match existing_nix_path {
        Some(v) if !v.is_empty() => v,
        _ => {
            let mut val = OsString::new();
            if let Some(home) = home_dir {
                let channels = home.join(".nix-defexpr").join("channels");
                if channels.exists() {
                    val.push(channels.as_os_str());
                    val.push(":");
                }
            }
            val.push("nixpkgs=flake:nixpkgs");
            val
        }
    };
    env.push((OsString::from("NIX_PATH"), nix_path));

    // 4. Dynamic NIX_CONFIG (prepended before user NIX_CONFIG so user settings override) + NIX_SSL_CERT_FILE.
    let nix_config = format!("sandbox = {}\n", sandbox_mode.as_str());
    if let Some(ca) = ca_bundle {
        env.push((
            OsString::from("NIX_SSL_CERT_FILE"),
            ca.as_os_str().to_os_string(),
        ));
    }
    if let Some(user_cfg) = existing_nix_config
        && !user_cfg.is_empty()
    {
        let mut combined = OsString::from(nix_config);
        combined.push(user_cfg);
        env.push((OsString::from("NIX_CONFIG"), combined));
    } else {
        env.push((OsString::from("NIX_CONFIG"), OsString::from(nix_config)));
    }

    // 5. Export NIXI_MOUNT_ID when entering a virtualized mount/proot environment.
    if let Some(id) = mount_id {
        env.push((OsString::from("NIXI_MOUNT_ID"), OsString::from(id)));
    }

    env
}

/// Prevents Nix 2.36.0's `haveInternet()` heuristic from false-negativing on loopback-only
/// VMs/containers (where HTTPS works via transparent routing/vsock but `getifaddrs(3)` only
/// sees `lo`).
///
/// Nix 2.36.0 checks `getEnv(var).has_value()` across the 8 standard proxy variables (excluding
/// `no_proxy`/`NO_PROXY`), so setting `ftp_proxy=""` when no proxy variable is already present
/// makes `haveInternet()` return `true` without affecting HTTP/HTTPS/FTP traffic (empty proxy
/// strings disable proxying in libcurl and other clients).
pub fn apply_loopback_net_workaround(env: &mut Vec<(OsString, OsString)>) {
    const NIX_PROXY_VARS: [&str; 8] = [
        "http_proxy",
        "https_proxy",
        "ftp_proxy",
        "all_proxy",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "FTP_PROXY",
        "ALL_PROXY",
    ];
    let has_proxy = env
        .iter()
        .any(|(k, _)| NIX_PROXY_VARS.iter().any(|p| k == p));
    if !has_proxy {
        env.push((OsString::from("ftp_proxy"), OsString::new()));
    }
}

/// Applies mandatory `rewrite`-mode `NIX_REMOTE` and appends proxy `NIX_CONFIG` lines at the
/// **END** of `NIX_CONFIG` (after any user `NIX_CONFIG` lines) so user settings cannot bypass
/// `substituters`, `extra-substituters =`, `accept-flake-config = false`, or `max-jobs = 0`.
pub fn apply_rewrite_env_overrides(
    env: &mut Vec<(OsString, OsString)>,
    nix_remote: &str,
    rewrite_nix_config: &str,
) {
    env.retain(|(k, _)| k != "NIX_REMOTE");
    env.push((OsString::from("NIX_REMOTE"), OsString::from(nix_remote)));

    if let Some((_, existing)) = env.iter_mut().find(|(k, _)| k == "NIX_CONFIG") {
        let mut s = existing.to_string_lossy().into_owned();
        if !s.is_empty() && !s.ends_with('\n') {
            s.push('\n');
        }
        s.push_str(rewrite_nix_config);
        *existing = OsString::from(s);
    } else {
        env.push((
            OsString::from("NIX_CONFIG"),
            OsString::from(rewrite_nix_config),
        ));
    }
}

/// Removes local rewrite proxy credentials (`NIX_CONFIG` proxy lines) and `NIX_REMOTE` from
/// an environment before executing user commands in `nix run`/`shell`/`develop`/`nix-shell`.
pub fn scrub_rewrite_env_for_user_exec(env: &mut Vec<(OsString, OsString)>) {
    env.retain(|(k, _)| k != "NIX_REMOTE");
    if let Some((_, val)) = env.iter_mut().find(|(k, _)| k == "NIX_CONFIG") {
        let cleaned = val
            .to_string_lossy()
            .lines()
            .filter(|line| {
                !line.contains("127.0.0.1:")
                    && !line.contains("nixi-rewrite-1:")
                    && line.trim() != "max-jobs = 0"
                    && line.trim() != "extra-substituters ="
                    && line.trim() != "accept-flake-config = false"
            })
            .collect::<Vec<_>>()
            .join("\n");
        *val = OsString::from(cleaned);
    }
    env.retain(|(k, v)| !(k == "NIX_CONFIG" && v.is_empty()));
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn renders_nix_conf_without_static_ssl_cert_file() {
        let paths = NixiPaths::new(PathBuf::from("/home/alice/.nixi"));
        let conf = render_nix_conf(&paths);
        assert!(conf.contains("experimental-features = nix-command flakes"));
        assert!(conf.contains("flake-registry = /home/alice/.nixi/etc/flake-registry.json"));
        assert!(conf.contains("substitute = true"));
        assert!(conf.contains("fallback = true"));
        assert!(conf.contains("connect-timeout = 15"));
        assert!(!conf.contains("ssl-cert-file"));
        assert!(!conf.contains("use-xdg-base-directories"));
    }

    #[test]
    fn builds_nix_env_stripping_ld_library_path_and_propagating_ca() {
        let paths = NixiPaths::new(PathBuf::from("/home/alice/.nixi"));
        let base = vec![
            (OsString::from("PATH"), OsString::from("/usr/bin:/bin")),
            (
                OsString::from("LD_LIBRARY_PATH"),
                OsString::from("/bad/lib"),
            ),
            (
                OsString::from("BASH_ENV"),
                OsString::from("/home/alice/.bashrc"),
            ),
            (
                OsString::from("ENV"),
                OsString::from("/home/alice/.profile"),
            ),
            (
                OsString::from("HTTPS_PROXY"),
                OsString::from("http://proxy:8080"),
            ),
        ];
        let env = build_nix_env(
            &paths,
            Some(Path::new("/home/alice")),
            Some(Path::new("/etc/ssl/certs/ca-certificates.crt")),
            SandboxMode::Relaxed,
            Some("254:12345"),
            &base,
        );

        assert!(!env.iter().any(|(k, _)| k == "LD_LIBRARY_PATH"));
        assert!(!env.iter().any(|(k, _)| k == "BASH_ENV"));
        assert!(!env.iter().any(|(k, _)| k == "ENV"));
        assert!(
            env.iter()
                .any(|(k, v)| k == "HTTPS_PROXY" && v == "http://proxy:8080")
        );
        assert!(
            env.iter()
                .any(|(k, v)| k == "NIX_PATH" && v == "nixpkgs=flake:nixpkgs")
        );
        assert!(
            env.iter()
                .any(|(k, v)| k == "NIXI_MOUNT_ID" && v == "254:12345")
        );
        let nix_cfg = env
            .iter()
            .find(|(k, _)| k == "NIX_CONFIG")
            .map(|(_, v)| v.to_string_lossy().into_owned())
            .unwrap_or_default();
        assert!(nix_cfg.contains("sandbox = relaxed"));
        assert!(
            env.iter()
                .any(|(k, v)| k == "NIX_SSL_CERT_FILE" && v == "/etc/ssl/certs/ca-certificates.crt")
        );
    }

    #[test]
    fn rewrite_overrides_append_at_end_and_scrub_cleanly() {
        let mut env = vec![
            (OsString::from("NIX_REMOTE"), OsString::from("daemon")),
            (
                OsString::from("NIX_CONFIG"),
                OsString::from("max-jobs = 8\nsubstituters = https://evil.example"),
            ),
        ];
        apply_rewrite_env_overrides(
            &mut env,
            "local?store=/nix/store&real=/tmp/nAbCd",
            "substituters = http://127.0.0.1:9999/deadbeef\nextra-substituters =\naccept-flake-config = false\ntrusted-public-keys = nixi-rewrite-1:AAAA\nmax-jobs = 0\n",
        );
        assert!(
            env.iter()
                .any(|(k, v)| k == "NIX_REMOTE" && v == "local?store=/nix/store&real=/tmp/nAbCd")
        );
        let cfg = env
            .iter()
            .find(|(k, _)| k == "NIX_CONFIG")
            .map(|(_, v)| v.to_string_lossy().into_owned())
            .unwrap_or_default();
        assert!(cfg.ends_with("max-jobs = 0\n"));

        scrub_rewrite_env_for_user_exec(&mut env);
        assert!(!env.iter().any(|(k, _)| k == "NIX_REMOTE"));
        let cfg2 = env
            .iter()
            .find(|(k, _)| k == "NIX_CONFIG")
            .map(|(_, v)| v.to_string_lossy().into_owned())
            .unwrap_or_default();
        assert!(!cfg2.contains("127.0.0.1:"));
        assert!(!cfg2.contains("nixi-rewrite-1:"));
        assert!(cfg2.contains("max-jobs = 8"));
    }

    #[test]
    fn loads_upstream_cache_config_from_env() {
        let paths = NixiPaths::new(PathBuf::from("/nonexistent/.nixi"));
        let base = vec![(
            OsString::from("NIX_CONFIG"),
            OsString::from(
                "extra-substituters = https://custom.cache.example/\nextra-trusted-public-keys = custom-1:AAAA=",
            ),
        )];
        let cfg = load_upstream_cache_config(&paths, None, &base);
        assert_eq!(
            cfg.substituters,
            vec![
                "https://cache.nixos.org".to_string(),
                "https://custom.cache.example".to_string()
            ]
        );
        assert_eq!(
            cfg.trusted_public_keys,
            vec![
                DEFAULT_TRUSTED_PUBLIC_KEY.to_string(),
                "custom-1:AAAA=".to_string()
            ]
        );
    }

    #[test]
    fn loopback_net_workaround_sets_empty_ftp_proxy_only_when_no_proxy_set() {
        let mut env = vec![(OsString::from("NO_PROXY"), OsString::from("localhost"))];
        apply_loopback_net_workaround(&mut env);
        assert!(env.iter().any(|(k, v)| k == "ftp_proxy" && v.is_empty()));

        let mut env_with_proxy = vec![(
            OsString::from("HTTPS_PROXY"),
            OsString::from("http://proxy:8080"),
        )];
        apply_loopback_net_workaround(&mut env_with_proxy);
        assert!(!env_with_proxy.iter().any(|(k, _)| k == "ftp_proxy"));
    }
}
