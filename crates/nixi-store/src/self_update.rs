//! GitHub Releases in-place self-update (`nixi self-update [--check]`).
//!
//! Queries the GitHub Releases API over strict TLS, compares `tag_name` against the compiled-in
//! version, optionally verifies the published `SHA256SUMS.txt` digest, and atomically replaces
//! the running binary via sibling temp file + `chmod 0755` + `rename(2)`.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::time::Duration;

use nixi_core::error::{NixiError, Result};
use nixi_core::nixbase32::hex_decode;
use nixi_platform::fs::fsync_dir;
use nixi_platform::network::{
    HttpsGetError, UPDATE_DOWNLOAD_IDLE_TIMEOUT, UPDATE_MANIFEST_TIMEOUT, https_get_bytes,
    https_get_stream,
};
use sha2::{Digest, Sha256};

use crate::narinfo::constant_time_eq;

/// Default GitHub Releases API endpoint for `nixi self-update`.
pub const GITHUB_LATEST_RELEASE_URL: &str =
    "https://api.github.com/repos/not-lucky/nixi/releases/latest";

const MAX_API_JSON_BYTES: usize = 2 * 1024 * 1024;
const MAX_CHECKSUM_BYTES: usize = 256 * 1024;
const MAX_BINARY_BYTES: u64 = 256 * 1024 * 1024;

/// Configuration for `nixi self-update [--check]`.
#[derive(Debug, Clone)]
pub struct SelfUpdateOptions {
    pub api_url: String,
    pub current_version: String,
    pub arch: String,
    pub current_exe_path: PathBuf,
    pub ca_bundle: Option<PathBuf>,
    pub check_only: bool,
    pub timeout_api: Duration,
    pub timeout_download_idle: Duration,
}

impl SelfUpdateOptions {
    /// Builds default production options targeting GitHub Releases for the running binary.
    #[must_use]
    pub fn production(
        current_exe_path: PathBuf,
        ca_bundle: Option<PathBuf>,
        check_only: bool,
    ) -> Self {
        Self {
            api_url: GITHUB_LATEST_RELEASE_URL.to_string(),
            current_version: env!("CARGO_PKG_VERSION").to_string(),
            arch: std::env::consts::ARCH.to_string(),
            current_exe_path,
            ca_bundle,
            check_only,
            timeout_api: UPDATE_MANIFEST_TIMEOUT,
            timeout_download_idle: UPDATE_DOWNLOAD_IDLE_TIMEOUT,
        }
    }
}

/// Outcome of `nixi self-update [--check]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelfUpdateOutcome {
    AlreadyUpToDate {
        current_version: String,
        latest_version: String,
    },
    UpdateAvailable {
        current_version: String,
        latest_version: String,
        asset_name: String,
    },
    Updated {
        from_version: String,
        to_version: String,
        verified_checksum: bool,
    },
}

/// Minimal parsed GitHub Release metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitHubRelease {
    pub tag_name: String,
    pub assets: Vec<GitHubAsset>,
}

/// Minimal parsed GitHub Release asset entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitHubAsset {
    pub name: String,
    pub browser_download_url: String,
}

/// Executes `nixi self-update [--check]` over strict TLS.
pub fn run_self_update(opts: &SelfUpdateOptions) -> Result<SelfUpdateOutcome> {
    let api_bytes = https_get_bytes(
        &opts.api_url,
        opts.ca_bundle.as_deref(),
        opts.timeout_api,
        opts.timeout_api,
        MAX_API_JSON_BYTES,
    )
    .map_err(map_https_err)?;

    let api_str = std::str::from_utf8(&api_bytes)
        .map_err(|_| NixiError::general("GitHub release API response is not valid UTF-8"))?;
    let release = parse_github_release_json(api_str)?;

    let current_ver = parse_tag_semver(&opts.current_version)?;
    let latest_ver = parse_tag_semver(&release.tag_name)?;
    let latest_clean = strip_v_prefix(&release.tag_name).to_string();
    let current_clean = strip_v_prefix(&opts.current_version).to_string();

    if latest_ver <= current_ver {
        return Ok(SelfUpdateOutcome::AlreadyUpToDate {
            current_version: current_clean,
            latest_version: latest_clean,
        });
    }

    let asset_name = format!("nixi-{}-linux", opts.arch);
    let binary_asset = release
        .assets
        .iter()
        .find(|a| a.name == asset_name)
        .ok_or_else(|| {
            NixiError::general(format!(
                "release '{}' does not contain asset '{asset_name}'",
                release.tag_name
            ))
        })?;

    if opts.check_only {
        return Ok(SelfUpdateOutcome::UpdateAvailable {
            current_version: current_clean,
            latest_version: latest_clean,
            asset_name,
        });
    }

    if !binary_asset.browser_download_url.starts_with("https://") {
        return Err(NixiError::security(
            "release asset download URL must use https://",
        ));
    }

    // Verify checksum if a checksum asset is published alongside the release.
    let expected_sha256 = fetch_optional_checksum(&release.assets, &asset_name, opts)?;

    let parent = opts.current_exe_path.parent().ok_or_else(|| {
        NixiError::general(format!(
            "executable '{}' has no parent directory",
            opts.current_exe_path.display()
        ))
    })?;
    let temp_path = parent.join(format!(".nixi-self-update.{}.tmp", std::process::id()));
    let _ = fs::remove_file(&temp_path);

    let swap_result = (|| -> Result<()> {
        let mut stream = https_get_stream(
            &binary_asset.browser_download_url,
            opts.ca_bundle.as_deref(),
            opts.timeout_api,
            opts.timeout_download_idle,
        )
        .map_err(map_https_err)?;

        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o700)
            .open(&temp_path)
            .map_err(|e| {
                NixiError::general(format!(
                    "failed to create sibling staging file '{}'",
                    temp_path.display()
                ))
                .with_detail(e.to_string())
            })?;

        let mut hasher = Sha256::new();
        let mut total = 0u64;
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = stream.read(&mut buf).map_err(|e| {
                NixiError::general("error downloading release binary").with_detail(e.to_string())
            })?;
            if n == 0 {
                break;
            }
            total = total.saturating_add(n as u64);
            if total > MAX_BINARY_BYTES {
                return Err(NixiError::security(
                    "downloaded release binary exceeds 256 MiB safety limit",
                ));
            }
            hasher.update(&buf[..n]);
            file.write_all(&buf[..n]).map_err(|e| {
                NixiError::general("failed writing release binary").with_detail(e.to_string())
            })?;
        }
        if total == 0 {
            return Err(NixiError::security(
                "downloaded release binary is empty (0 bytes)",
            ));
        }

        let actual_digest: [u8; 32] = hasher.finalize().into();
        if let Some(expected) = expected_sha256
            && !constant_time_eq(&actual_digest, &expected)
        {
            return Err(NixiError::security(format!(
                "SHA-256 checksum mismatch for release asset '{asset_name}'"
            )));
        }

        file.sync_all().map_err(|e| {
            NixiError::general("failed syncing staged release binary").with_detail(e.to_string())
        })?;
        drop(file);

        fs::set_permissions(&temp_path, fs::Permissions::from_mode(0o755)).map_err(|e| {
            NixiError::general("failed setting executable permissions on updated binary")
                .with_detail(e.to_string())
        })?;
        fs::rename(&temp_path, &opts.current_exe_path).map_err(|e| {
            NixiError::general(format!(
                "failed atomically replacing '{}'",
                opts.current_exe_path.display()
            ))
            .with_detail(e.to_string())
        })?;
        let _ = fsync_dir(parent);
        Ok(())
    })();

    if let Err(err) = swap_result {
        let _ = fs::remove_file(&temp_path);
        return Err(err);
    }

    Ok(SelfUpdateOutcome::Updated {
        from_version: current_clean,
        to_version: latest_clean,
        verified_checksum: expected_sha256.is_some(),
    })
}

fn fetch_optional_checksum(
    assets: &[GitHubAsset],
    asset_name: &str,
    opts: &SelfUpdateOptions,
) -> Result<Option<[u8; 32]>> {
    let candidates = [
        "SHA256SUMS.txt".to_string(),
        format!("SHA256SUMS-{}.txt", opts.arch),
        format!("{asset_name}.sha256"),
    ];
    let Some(checksum_asset) = candidates
        .iter()
        .find_map(|name| assets.iter().find(|a| a.name == *name))
    else {
        return Ok(None);
    };

    if !checksum_asset.browser_download_url.starts_with("https://") {
        return Err(NixiError::security(
            "release checksum asset URL must use https://",
        ));
    }

    let bytes = https_get_bytes(
        &checksum_asset.browser_download_url,
        opts.ca_bundle.as_deref(),
        opts.timeout_api,
        opts.timeout_api,
        MAX_CHECKSUM_BYTES,
    )
    .map_err(map_https_err)?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| NixiError::security("release checksum file is not valid UTF-8"))?;
    let digest = parse_sha256sums_for_asset(text, asset_name).ok_or_else(|| {
        NixiError::security(format!(
            "checksum file '{}' does not contain a valid SHA-256 entry for '{asset_name}'",
            checksum_asset.name
        ))
    })?;
    Ok(Some(digest))
}

/// Parses a `sha256sum` file (or single-hash `.sha256` file) for `asset_name`.
#[must_use]
pub fn parse_sha256sums_for_asset(content: &str, asset_name: &str) -> Option<[u8; 32]> {
    let lines: Vec<&str> = content
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.len() == 1 && !lines[0].contains(char::is_whitespace) {
        return decode_sha256_hex(lines[0]);
    }
    for line in lines {
        let mut parts = line.split_whitespace();
        let hex = parts.next()?;
        let raw_name = parts.next()?;
        let name = raw_name.trim_start_matches('*');
        if name == asset_name || name.ends_with(&format!("/{asset_name}")) {
            return decode_sha256_hex(hex);
        }
    }
    None
}

fn decode_sha256_hex(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex_decode(hex)?;
    if bytes.len() != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Some(out)
}

fn strip_v_prefix(tag: &str) -> &str {
    tag.trim()
        .strip_prefix('v')
        .or_else(|| tag.trim().strip_prefix('V'))
        .unwrap_or(tag.trim())
}

/// Parses a release tag (e.g. `v0.6.0` or `0.5.1`) into `(major, minor, patch)`.
pub fn parse_tag_semver(tag: &str) -> Result<(u64, u64, u64)> {
    let core = strip_v_prefix(tag).split(['-', '+']).next().unwrap_or("");
    let mut parts = core.split('.');
    let major = parts
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(|| NixiError::general(format!("invalid release version tag '{tag}'")))?;
    let minor = parts
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(|| NixiError::general(format!("invalid release version tag '{tag}'")))?;
    let patch = parts
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(|| NixiError::general(format!("invalid release version tag '{tag}'")))?;
    if parts.next().is_some() {
        return Err(NixiError::general(format!(
            "invalid release version tag '{tag}'"
        )));
    }
    Ok((major, minor, patch))
}

fn map_https_err(err: HttpsGetError) -> NixiError {
    match err {
        HttpsGetError::TlsVerificationFailed(m) => NixiError::security(m),
        HttpsGetError::Timeout(m) | HttpsGetError::Network(m) => NixiError::general(m),
        HttpsGetError::HttpStatus(code) => {
            NixiError::general(format!("GitHub release request failed with HTTP {code}"))
        }
    }
}

/// Minimal pure-Rust RFC 8259 JSON parser extracting `tag_name` and `assets[].{name, browser_download_url}`
/// from a GitHub Releases API response.
pub fn parse_github_release_json(input: &str) -> Result<GitHubRelease> {
    let mut p = JsonCursor::new(input);
    p.skip_ws();
    p.expect_byte(b'{')?;
    let mut tag_name: Option<String> = None;
    let mut assets: Vec<GitHubAsset> = Vec::new();

    p.skip_ws();
    if p.peek() == Some(b'}') {
        p.pos += 1;
    } else {
        loop {
            p.skip_ws();
            let key = p.parse_string()?;
            p.skip_ws();
            p.expect_byte(b':')?;
            p.skip_ws();
            match key.as_str() {
                "tag_name" => tag_name = Some(p.parse_string()?),
                "assets" => assets = p.parse_assets_array()?,
                _ => p.skip_value()?,
            }
            p.skip_ws();
            match p.peek() {
                Some(b',') => p.pos += 1,
                Some(b'}') => {
                    p.pos += 1;
                    break;
                }
                _ => {
                    return Err(NixiError::general(
                        "malformed JSON object in GitHub release response",
                    ));
                }
            }
        }
    }

    p.skip_ws();
    if p.peek().is_some() {
        return Err(NixiError::general(
            "unexpected trailing content in GitHub release JSON",
        ));
    }

    let tag_name = tag_name
        .ok_or_else(|| NixiError::general("GitHub release response is missing 'tag_name'"))?;
    Ok(GitHubRelease { tag_name, assets })
}

struct JsonCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonCursor<'a> {
    const fn new(s: &'a str) -> Self {
        Self {
            bytes: s.as_bytes(),
            pos: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos += 1;
        }
    }

    fn expect_byte(&mut self, b: u8) -> Result<()> {
        if self.peek() == Some(b) {
            self.pos += 1;
            Ok(())
        } else {
            Err(NixiError::general(format!(
                "malformed JSON in GitHub release response (expected '{}')",
                b as char
            )))
        }
    }

    fn parse_string(&mut self) -> Result<String> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while let Some(b) = self.peek() {
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let Some(esc) = self.peek() else {
                        return Err(NixiError::general("unterminated JSON escape"));
                    };
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let Some(hex_slice) = self.bytes.get(self.pos..self.pos + 4) else {
                                return Err(NixiError::general("truncated \\uXXXX escape in JSON"));
                            };
                            self.pos += 4;
                            let hex_str = std::str::from_utf8(hex_slice)
                                .map_err(|_| NixiError::general("invalid \\uXXXX escape"))?;
                            let code = u32::from_str_radix(hex_str, 16)
                                .map_err(|_| NixiError::general("invalid \\uXXXX hex"))?;
                            if let Some(ch) = char::from_u32(code) {
                                out.push(ch);
                            }
                        }
                        _ => return Err(NixiError::general("unsupported JSON escape sequence")),
                    }
                }
                _ => {
                    // Preserve multi-byte UTF-8 sequences directly.
                    let start = self.pos - 1;
                    let tail = &self.bytes[start..];
                    let ch = std::str::from_utf8(tail)
                        .ok()
                        .and_then(|s| s.chars().next())
                        .ok_or_else(|| NixiError::general("invalid UTF-8 in JSON string"))?;
                    out.push(ch);
                    self.pos = start + ch.len_utf8();
                }
            }
        }
        Err(NixiError::general("unterminated JSON string"))
    }

    fn parse_assets_array(&mut self) -> Result<Vec<GitHubAsset>> {
        self.expect_byte(b'[')?;
        let mut assets = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(assets);
        }
        loop {
            self.skip_ws();
            if let Some(asset) = self.parse_asset_object()? {
                assets.push(asset);
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(NixiError::general(
                        "malformed 'assets' array in GitHub release response",
                    ));
                }
            }
        }
        Ok(assets)
    }

    fn parse_asset_object(&mut self) -> Result<Option<GitHubAsset>> {
        self.expect_byte(b'{')?;
        let mut name: Option<String> = None;
        let mut url: Option<String> = None;
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(None);
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            self.expect_byte(b':')?;
            self.skip_ws();
            match key.as_str() {
                "name" => name = Some(self.parse_string()?),
                "browser_download_url" => url = Some(self.parse_string()?),
                _ => self.skip_value()?,
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(NixiError::general(
                        "malformed asset object in GitHub release response",
                    ));
                }
            }
        }
        Ok(name.zip(url).map(|(n, u)| GitHubAsset {
            name: n,
            browser_download_url: u,
        }))
    }

    fn skip_value(&mut self) -> Result<()> {
        self.skip_ws();
        match self.peek() {
            Some(b'"') => {
                let _ = self.parse_string()?;
                Ok(())
            }
            Some(b'{') => {
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Ok(());
                }
                loop {
                    self.skip_ws();
                    let _ = self.parse_string()?;
                    self.skip_ws();
                    self.expect_byte(b':')?;
                    self.skip_value()?;
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            return Ok(());
                        }
                        _ => return Err(NixiError::general("malformed nested JSON object")),
                    }
                }
            }
            Some(b'[') => {
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Ok(());
                }
                loop {
                    self.skip_value()?;
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            return Ok(());
                        }
                        _ => return Err(NixiError::general("malformed nested JSON array")),
                    }
                }
            }
            Some(b't') => self.expect_literal(b"true"),
            Some(b'f') => self.expect_literal(b"false"),
            Some(b'n') => self.expect_literal(b"null"),
            Some(b'-' | b'0'..=b'9') => {
                while matches!(
                    self.peek(),
                    Some(b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9')
                ) {
                    self.pos += 1;
                }
                Ok(())
            }
            _ => Err(NixiError::general("unexpected token in JSON value")),
        }
    }

    fn expect_literal(&mut self, lit: &[u8]) -> Result<()> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(NixiError::general("invalid JSON literal"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_github_release_json_and_ignores_extra_fields() {
        let raw = r#"{
            "id": 12345,
            "tag_name": "v0.6.0",
            "draft": false,
            "author": { "login": "not-lucky", "roles": ["owner"] },
            "body": "Release notes with \"quotes\" and\nnewlines",
            "assets": [
                {
                    "id": 1,
                    "name": "nixi-x86_64-linux",
                    "size": 19000000,
                    "browser_download_url": "https://github.com/not-lucky/nixi/releases/download/v0.6.0/nixi-x86_64-linux"
                },
                {
                    "id": 2,
                    "name": "SHA256SUMS.txt",
                    "browser_download_url": "https://github.com/not-lucky/nixi/releases/download/v0.6.0/SHA256SUMS.txt"
                }
            ]
        }"#;
        let rel = parse_github_release_json(raw).unwrap();
        assert_eq!(rel.tag_name, "v0.6.0");
        assert_eq!(rel.assets.len(), 2);
        assert_eq!(rel.assets[0].name, "nixi-x86_64-linux");
        assert_eq!(rel.assets[1].name, "SHA256SUMS.txt");
    }

    #[test]
    fn parses_tag_semver_and_sha256sums() {
        assert_eq!(parse_tag_semver("v0.6.0").unwrap(), (0, 6, 0));
        assert_eq!(parse_tag_semver("0.5.1").unwrap(), (0, 5, 1));
        assert!(parse_tag_semver("v0.6.0").unwrap() > parse_tag_semver("0.5.1").unwrap());
        assert!(parse_tag_semver("not-a-ver").is_err());

        let hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let sums = format!(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  nixi-aarch64-linux\n{hex}  nixi-x86_64-linux\n"
        );
        let parsed = parse_sha256sums_for_asset(&sums, "nixi-x86_64-linux").unwrap();
        assert_eq!(parsed[0], 0x01);
        assert_eq!(parsed[31], 0xef);
        assert!(parse_sha256sums_for_asset(&sums, "nixi-riscv64-linux").is_none());
    }

    #[test]
    fn github_release_json_handles_escapes_and_rejects_malformed() {
        let raw = r#"{
            "tag_name": "v0.\u0037.0",
            "prerelease": false,
            "published_at": null,
            "score": -1.5e+2,
            "assets": [
                {
                    "name": "nixi-x86_64-linux",
                    "browser_download_url": "https:\/\/example.com\/nixi-x86_64-linux"
                }
            ]
        }"#;
        let rel = parse_github_release_json(raw).unwrap();
        assert_eq!(rel.tag_name, "v0.7.0");
        assert_eq!(
            rel.assets[0].browser_download_url,
            "https://example.com/nixi-x86_64-linux"
        );

        assert!(parse_github_release_json(r#"{"assets": []}"#).is_err());
        assert!(parse_github_release_json(r#"{"tag_name": "v0.7.0"} trailing"#).is_err());
        assert!(parse_github_release_json(r#"{"tag_name": "\u12"}"#).is_err());
    }

    #[test]
    fn semver_and_sha256sum_edge_cases() {
        assert_eq!(parse_tag_semver("V1.2.3-rc.1+build.5").unwrap(), (1, 2, 3));
        assert!(parse_tag_semver("1.2").is_err());
        assert!(parse_tag_semver("1.2.3.4").is_err());

        let hex = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
        // Binary mode (`*filename`) and path prefix (`dist/filename`) and bare single-hash file.
        let bin_mode = format!("{hex} *nixi-x86_64-linux\n");
        assert!(parse_sha256sums_for_asset(&bin_mode, "nixi-x86_64-linux").is_some());
        let with_dir = format!("{hex}  dist/nixi-x86_64-linux\n");
        assert!(parse_sha256sums_for_asset(&with_dir, "nixi-x86_64-linux").is_some());
        let single_hash = format!("{hex}\n");
        assert!(parse_sha256sums_for_asset(&single_hash, "nixi-x86_64-linux").is_some());
    }
}
