//! Secret redaction for `NIXI_DEBUG` and `nixi doctor` (`specs/01-security-and-invariants.md` §6).

/// Replacement marker inserted in place of redacted secret values.
pub const REDACTED: &str = "<redacted>";

/// Returns `true` if an environment variable name matches a sensitive secret pattern.
///
/// Matching is case-insensitive per `specs/01-security-and-invariants.md` §6.
#[must_use]
pub fn is_sensitive_env_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    upper.contains("_TOKEN")
        || upper.contains("_SECRET")
        || upper.contains("_KEY")
        || upper.contains("_PASSWORD")
        || upper.contains("_PASS")
        || upper.contains("CREDENTIAL")
        || upper.starts_with("AWS_")
        || upper.starts_with("GITHUB_")
        || upper.starts_with("GITLAB_")
        || upper == "NPM_TOKEN"
        || upper == "CARGO_REGISTRY_TOKEN"
        || upper == "NETRC"
}

/// Redacts URL userinfo (`scheme://user:pass@host` -> `scheme://<redacted>@host`) AND
/// local loopback substituter proxy bearer tokens (`http://127.0.0.1:<port>/<64-hex-token>`).
#[must_use]
pub fn redact_url(input: &str) -> String {
    let Some(scheme_end) = input.find("://") else {
        return input.to_string();
    };
    let after_scheme = scheme_end + 3;
    let authority_end = input[after_scheme..]
        .find(['/', '?', '#'])
        .map_or(input.len(), |idx| after_scheme + idx);
    let authority = &input[after_scheme..authority_end];

    let mut out = String::with_capacity(input.len());
    out.push_str(&input[..after_scheme]);
    if let Some(at_pos) = authority.rfind('@') {
        out.push_str(REDACTED);
        out.push('@');
        out.push_str(&authority[at_pos + 1..]);
    } else {
        out.push_str(authority);
    }

    let tail = &input[authority_end..];
    // Redact 64-hex-char session bearer token in local loopback proxy URLs (specs/01 §5–§6).
    if authority.starts_with("127.0.0.1:")
        && let Some(after_slash) = tail.strip_prefix('/')
    {
        let seg_end = after_slash.find('/').unwrap_or(after_slash.len());
        let first_seg = &after_slash[..seg_end];
        if first_seg.len() == 64 && first_seg.bytes().all(|b| b.is_ascii_hexdigit()) {
            out.push('/');
            out.push_str(REDACTED);
            out.push_str(&after_slash[seg_end..]);
            return out;
        }
    }

    out.push_str(tail);
    out
}

/// Redacts an environment variable value based on its key name and URL/Nix-config contents.
#[must_use]
pub fn redact_env_value(name: &str, value: &str) -> String {
    if is_sensitive_env_name(name) {
        return REDACTED.to_string();
    }
    let upper = name.to_ascii_uppercase();
    if upper == "NIX_CONFIG" {
        return redact_nix_config(value);
    }
    if upper.ends_with("_PROXY") || value.contains("://") {
        return redact_url(value);
    }
    value.to_string()
}

/// Redacts `access-tokens`, `extra-access-tokens`, `netrc-file`, and credentialed/token URLs
/// in `nix.conf` or `NIX_CONFIG`.
#[must_use]
pub fn redact_nix_config(content: &str) -> String {
    content
        .lines()
        .map(redact_nix_conf_line)
        .collect::<Vec<_>>()
        .join("\n")
}

/// Redacts a single `nix.conf` / `NIX_CONFIG` line if it carries secrets or credentialed URLs.
#[must_use]
pub fn redact_nix_conf_line(line: &str) -> String {
    let trimmed = line.trim_start();
    if trimmed.starts_with('#') || trimmed.is_empty() {
        return line.to_string();
    }
    if let Some((key, val)) = line.split_once('=') {
        let key_norm = key.trim().to_ascii_lowercase();
        if matches!(
            key_norm.as_str(),
            "access-tokens" | "extra-access-tokens" | "netrc-file"
        ) {
            return format!("{key}= {REDACTED}");
        }
        if val.contains("://") {
            let redacted_tokens: Vec<String> = val.split_whitespace().map(redact_url).collect();
            return format!("{key}= {}", redacted_tokens.join(" "));
        }
    }
    line.to_string()
}

/// Redacts sensitive CLI arguments (e.g., `--access-tokens`, `--option access-tokens <val>`, URLs).
#[must_use]
pub fn redact_argv(args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut idx = 0;
    while idx < args.len() {
        let arg = &args[idx];
        let lower = arg.to_ascii_lowercase();
        if lower == "--access-tokens" || lower == "--extra-access-tokens" || lower == "--netrc-file"
        {
            out.push(arg.clone());
            if idx + 1 < args.len() {
                out.push(REDACTED.to_string());
                idx += 2;
                continue;
            }
        } else if lower.starts_with("--access-tokens=")
            || lower.starts_with("--extra-access-tokens=")
            || lower.starts_with("--netrc-file=")
        {
            if let Some((flag, _)) = arg.split_once('=') {
                out.push(format!("{flag}={REDACTED}"));
                idx += 1;
                continue;
            }
        } else if lower == "--option" && idx + 2 < args.len() {
            let opt_name = args[idx + 1].to_ascii_lowercase();
            if matches!(
                opt_name.as_str(),
                "access-tokens" | "extra-access-tokens" | "netrc-file"
            ) {
                out.push(arg.clone());
                out.push(args[idx + 1].clone());
                out.push(REDACTED.to_string());
                idx += 3;
                continue;
            }
        }
        out.push(redact_url(arg));
        idx += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_sensitive_env_vars_case_insensitively() {
        for key in [
            "GITHUB_TOKEN",
            "github_token",
            "AWS_SECRET_ACCESS_KEY",
            "AWS_SESSION_TOKEN",
            "GITLAB_CI_TOKEN",
            "DB_PASSWORD",
            "SMTP_PASS",
            "MY_CREDENTIAL_FILE",
            "NPM_TOKEN",
            "CARGO_REGISTRY_TOKEN",
            "NETRC",
        ] {
            assert_eq!(redact_env_value(key, "super-secret"), REDACTED, "key={key}");
        }
        assert_eq!(redact_env_value("TERM", "xterm-256color"), "xterm-256color");
    }

    #[test]
    fn redacts_proxy_token_urls_and_local_substituter_bearer_token() {
        assert_eq!(
            redact_env_value("HTTPS_PROXY", "http://alice:s3cr3t@proxy.corp:8080"),
            "http://<redacted>@proxy.corp:8080"
        );
        assert_eq!(
            redact_url("https://ghp_123456@github.com/org/repo.git"),
            "https://<redacted>@github.com/org/repo.git"
        );
        let tok = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert_eq!(
            redact_url(&format!("http://127.0.0.1:43210/{tok}/nix-cache-info")),
            "http://127.0.0.1:43210/<redacted>/nix-cache-info"
        );
    }

    #[test]
    fn redacts_nix_conf_and_argv_secrets() {
        let conf = "experimental-features = flakes\naccess-tokens = github.com=ghp_abc\nnetrc-file = /home/u/.netrc\n";
        let scrubbed = redact_nix_config(conf);
        assert!(scrubbed.contains("experimental-features = flakes"));
        assert!(!scrubbed.contains("ghp_abc"));
        assert!(!scrubbed.contains("/home/u/.netrc"));

        let args: Vec<String> = vec![
            "nix",
            "--option",
            "access-tokens",
            "github.com=ghp_secret",
            "--access-tokens=ghp_inline",
            "eval",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let redacted = redact_argv(&args);
        assert!(!redacted.iter().any(|a| a.contains("ghp_")));
        assert_eq!(redacted[3], REDACTED);
        assert_eq!(redacted[4], "--access-tokens=<redacted>");
    }
}
