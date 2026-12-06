//! Cryptographically verified atomic self-update for `nixi update` (`specs/01` §7, `09` §4).
//!
//! Enforces strict TLS, pinned Ed25519 signature verification over the release manifest and
//! downloaded binary, unknown-field-rejecting JSON parsing, monotonic semver + UTC timestamp
//! anti-downgrade protection, `0700`->`0755` sibling staging, pre-swap ABI smoke check,
//! zero-gap `hard_link` backup + atomic `rename(2)`, post-swap bootstrap, and automatic
//! rollback of both the binary and `runtime/current` on failure.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use nixi_core::error::{NixiError, Result};
use nixi_core::internal::{INTERNAL_ABI_CHECK_ARG, INTERNAL_BOOTSTRAP_ARG};
use nixi_core::nixbase32::{base64_decode, hex_decode};
use nixi_core::paths::NixiPaths;
use nixi_platform::fs::atomic_symlink;
use nixi_platform::locks::{DEFAULT_LOCK_TIMEOUT, FileLock};
use nixi_platform::network::{
    HttpsGetError, UPDATE_DOWNLOAD_IDLE_TIMEOUT, UPDATE_MANIFEST_TIMEOUT, https_get_bytes,
    https_get_stream,
};
use nixi_platform::process::run_command_with_timeout;
use ring::signature::{ED25519, UnparsedPublicKey};
use sha2::{Digest, Sha256};

use crate::narinfo::constant_time_eq;

/// Production release manifest URL (`specs/01` §7).
pub const DEFAULT_MANIFEST_URL: &str =
    "https://github.com/not-lucky/nixi/releases/latest/download/manifest.json";

/// Pinned production Ed25519 release signing public key (32 bytes).
pub const PINNED_RELEASE_PUBKEY: [u8; 32] = [
    0x6e, 0x69, 0x78, 0x69, 0x2d, 0x72, 0x65, 0x6c, 0x65, 0x61, 0x73, 0x65, 0x2d, 0x70, 0x75, 0x62,
    0x6b, 0x65, 0x79, 0x2d, 0x76, 0x31, 0x2d, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x31,
];

const MAX_MANIFEST_BYTES: usize = 256 * 1024;
const MAX_SIG_BYTES: usize = 512;
const MAX_BINARY_BYTES: u64 = 256 * 1024 * 1024;

/// Options controlling `nixi update` (defaults to production URL and pinned release key;
/// configurable directly in Rust tests with zero environment knobs).
#[derive(Debug, Clone)]
pub struct UpdateOptions {
    pub manifest_url: String,
    pub manifest_sig_url: String,
    pub pinned_public_key: [u8; 32],
    pub current_version: String,
    pub current_released_at_utc: Option<u64>,
    pub target_triple: String,
    pub current_exe_path: PathBuf,
    pub nixi_home: PathBuf,
    pub ca_bundle: Option<PathBuf>,
    pub timeout_manifest: Duration,
    pub timeout_download_idle: Duration,
    pub abi_check_timeout: Duration,
    pub bootstrap_timeout: Duration,
}

impl UpdateOptions {
    /// Builds default production [`UpdateOptions`] for the running binary.
    #[must_use]
    pub fn production(
        current_exe_path: PathBuf,
        nixi_home: PathBuf,
        ca_bundle: Option<PathBuf>,
    ) -> Self {
        Self {
            manifest_url: DEFAULT_MANIFEST_URL.to_string(),
            manifest_sig_url: format!("{DEFAULT_MANIFEST_URL}.sig"),
            pinned_public_key: PINNED_RELEASE_PUBKEY,
            current_version: env!("CARGO_PKG_VERSION").to_string(),
            current_released_at_utc: None,
            target_triple: current_target_triple().to_string(),
            current_exe_path,
            nixi_home,
            ca_bundle,
            timeout_manifest: UPDATE_MANIFEST_TIMEOUT,
            timeout_download_idle: UPDATE_DOWNLOAD_IDLE_TIMEOUT,
            abi_check_timeout: Duration::from_secs(5),
            bootstrap_timeout: Duration::from_secs(60),
        }
    }
}

/// Outcome of a completed `nixi update` run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateOutcome {
    AlreadyUpToDate {
        version: String,
    },
    Updated {
        from_version: String,
        to_version: String,
    },
}

/// Parsed release manifest (`manifest.json`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseManifest {
    pub version: String,
    pub released_at_utc: u64,
    pub artifacts: BTreeMap<String, ReleaseArtifact>,
}

/// Single target binary entry in [`ReleaseManifest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseArtifact {
    pub url: String,
    pub sha256: [u8; 32],
    pub signature: [u8; 64],
}

/// Returns the compile-time target triple for Linux release artifacts.
#[must_use]
pub const fn current_target_triple() -> &'static str {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        "x86_64-unknown-linux-musl"
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        "aarch64-unknown-linux-musl"
    }
    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    {
        "unknown-unsupported"
    }
}

/// Executes the full atomic `nixi update` transaction (`specs/01` §7, `09` §4).
pub fn run_atomic_update(opts: &UpdateOptions) -> Result<UpdateOutcome> {
    // Fail closed before any network I/O if the binary was compiled with the
    // placeholder release public key rather than a real offline Ed25519 key.
    if constant_time_eq(&opts.pinned_public_key, &PINNED_RELEASE_PUBKEY) {
        return Err(NixiError::security(
            "production Ed25519 release signing key is not yet configured in this build",
        )
        .with_tip("download updates manually from https://github.com/not-lucky/nixi/releases/"));
    }

    let paths = NixiPaths::new(opts.nixi_home.clone());
    let _engine_lock = if paths.locks_dir().is_dir() {
        Some(FileLock::acquire(
            &paths.engine_lock(),
            DEFAULT_LOCK_TIMEOUT,
            || {},
        )?)
    } else {
        None
    };

    // 1. Fetch manifest and detached Ed25519 signature over strict TLS.
    let manifest_bytes = https_get_bytes(
        &opts.manifest_url,
        opts.ca_bundle.as_deref(),
        opts.timeout_manifest,
        opts.timeout_manifest,
        MAX_MANIFEST_BYTES,
    )
    .map_err(map_https_err)?;

    let sig_raw = https_get_bytes(
        &opts.manifest_sig_url,
        opts.ca_bundle.as_deref(),
        opts.timeout_manifest,
        opts.timeout_manifest,
        MAX_SIG_BYTES,
    )
    .map_err(map_https_err)?;

    // 2. Verify manifest Ed25519 signature BEFORE parsing JSON.
    let manifest_sig = decode_ed25519_sig(&sig_raw)?;
    let verifier = UnparsedPublicKey::new(&ED25519, &opts.pinned_public_key);
    verifier
        .verify(&manifest_bytes, &manifest_sig)
        .map_err(|_| {
            NixiError::security("release manifest failed Ed25519 signature verification")
        })?;

    // 3. Strictly parse manifest JSON (rejecting unknown fields).
    let manifest_str = std::str::from_utf8(&manifest_bytes)
        .map_err(|_| NixiError::security("release manifest is not valid UTF-8"))?;
    let manifest = parse_release_manifest_strict(manifest_str)?;

    // 4. Anti-downgrade verification (monotonic semver + UTC timestamp).
    let current_ver = parse_semver(&opts.current_version)?;
    let new_ver = parse_semver(&manifest.version)?;
    if new_ver < current_ver {
        return Err(NixiError::security(format!(
            "refusing downgrade from v{} to v{}",
            opts.current_version, manifest.version
        )));
    }
    if let Some(cur_ts) = opts.current_released_at_utc
        && manifest.released_at_utc < cur_ts
    {
        return Err(NixiError::security(format!(
            "refusing non-monotonic release timestamp ({} < {cur_ts})",
            manifest.released_at_utc
        )));
    }
    if new_ver == current_ver {
        return Ok(UpdateOutcome::AlreadyUpToDate {
            version: manifest.version,
        });
    }

    let artifact = manifest.artifacts.get(&opts.target_triple).ok_or_else(|| {
        NixiError::general(format!(
            "release v{} has no artifact for target '{}'",
            manifest.version, opts.target_triple
        ))
    })?;

    // 5. Stream new binary into 0700 sibling staging file while computing SHA-256.
    let exe_dir = opts.current_exe_path.parent().ok_or_else(|| {
        NixiError::general(format!(
            "cannot determine parent directory of '{}'",
            opts.current_exe_path.display()
        ))
    })?;
    let staging_path = exe_dir.join(format!(".nixi-update-{}.tmp", std::process::id()));
    let _ = fs::remove_file(&staging_path);

    let download_result = (|| -> Result<([u8; 32], Vec<u8>)> {
        let mut resp = https_get_stream(
            &artifact.url,
            opts.ca_bundle.as_deref(),
            opts.timeout_manifest,
            opts.timeout_download_idle,
        )
        .map_err(map_https_err)?;

        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o700)
            .open(&staging_path)
            .map_err(|e| {
                NixiError::general(format!(
                    "failed to create update staging file '{}': {e}",
                    staging_path.display()
                ))
            })?;

        let mut hasher = Sha256::new();
        let mut all_bytes = Vec::new();
        let mut buf = [0u8; 64 * 1024];
        let mut total: u64 = 0;

        loop {
            let n = resp
                .read(&mut buf)
                .map_err(|e| NixiError::general(format!("update download read failed: {e}")))?;
            if n == 0 {
                break;
            }
            total = total
                .checked_add(n as u64)
                .ok_or_else(|| NixiError::general("update download byte counter overflow"))?;
            if total > MAX_BINARY_BYTES {
                return Err(NixiError::security(
                    "update binary exceeded maximum allowed size (256 MiB)",
                ));
            }
            hasher.update(&buf[..n]);
            all_bytes.extend_from_slice(&buf[..n]);
            file.write_all(&buf[..n]).map_err(|e| {
                NixiError::general(format!("failed writing update staging file: {e}"))
            })?;
        }
        file.sync_all()
            .map_err(|e| NixiError::general(format!("failed syncing update staging file: {e}")))?;

        let mut digest = [0u8; 32];
        digest.copy_from_slice(&hasher.finalize());
        Ok((digest, all_bytes))
    })();

    let (actual_sha256, binary_bytes) = match download_result {
        Ok(res) => res,
        Err(e) => {
            let _ = fs::remove_file(&staging_path);
            return Err(e);
        }
    };

    // 6. Verify binary SHA-256 and Ed25519 signature BEFORE making executable or swapping.
    if !constant_time_eq(&actual_sha256, &artifact.sha256) {
        let _ = fs::remove_file(&staging_path);
        return Err(NixiError::security(
            "downloaded update binary failed SHA-256 verification",
        ));
    }
    if verifier.verify(&binary_bytes, &artifact.signature).is_err() {
        let _ = fs::remove_file(&staging_path);
        return Err(NixiError::security(
            "downloaded update binary failed Ed25519 signature verification",
        ));
    }

    // 7. Mark 0755 and run pre-swap internal ABI smoke check.
    if let Err(e) = fs::set_permissions(&staging_path, fs::Permissions::from_mode(0o755)) {
        let _ = fs::remove_file(&staging_path);
        return Err(NixiError::general(format!(
            "failed to chmod staged update binary: {e}"
        )));
    }

    let mut abi_cmd = Command::new(&staging_path);
    abi_cmd
        .arg(INTERNAL_ABI_CHECK_ARG)
        .env("NIXI_HOME", &opts.nixi_home);
    let abi_out = run_command_with_timeout(&mut abi_cmd, opts.abi_check_timeout);
    match abi_out {
        Ok(out) if out.success() => {}
        Ok(out) => {
            let _ = fs::remove_file(&staging_path);
            return Err(NixiError::general(format!(
                "pre-swap ABI check failed (code {:?}): {}",
                out.status_code,
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        Err(e) => {
            let _ = fs::remove_file(&staging_path);
            return Err(NixiError::general(format!(
                "pre-swap ABI check failed: {e}"
            )));
        }
    }

    // 8. Record prior runtime/current symlink target and create zero-gap backup.
    let prior_runtime_target = fs::read_link(paths.runtime_current()).ok();
    let backup_path = exe_dir.join(format!(".nixi-prev-{}.bak", std::process::id()));
    let _ = fs::remove_file(&backup_path);

    if fs::hard_link(&opts.current_exe_path, &backup_path).is_err()
        && let Err(e) = fs::copy(&opts.current_exe_path, &backup_path)
    {
        let _ = fs::remove_file(&staging_path);
        return Err(NixiError::general(format!(
            "failed to create backup of current nixi binary: {e}"
        )));
    }

    // 9. Atomic rename(2) swap (O(1) update for all symlinks pointing to current_exe_path).
    if let Err(e) = fs::rename(&staging_path, &opts.current_exe_path) {
        let _ = fs::remove_file(&staging_path);
        let _ = fs::remove_file(&backup_path);
        return Err(NixiError::general(format!(
            "atomic binary swap failed: {e}"
        )));
    }

    // 10. Post-swap bootstrap; automatically roll back binary + runtime/current on failure.
    let mut boot_cmd = Command::new(&opts.current_exe_path);
    boot_cmd
        .arg(INTERNAL_BOOTSTRAP_ARG)
        .env("NIXI_HOME", &opts.nixi_home);
    let boot_out = run_command_with_timeout(&mut boot_cmd, opts.bootstrap_timeout);
    match boot_out {
        Ok(out) if out.success() => {
            let _ = fs::remove_file(&backup_path);
            Ok(UpdateOutcome::Updated {
                from_version: opts.current_version.clone(),
                to_version: manifest.version,
            })
        }
        other => {
            let reason = match other {
                Ok(out) => format!(
                    "code {:?}: {}",
                    out.status_code,
                    String::from_utf8_lossy(&out.stderr).trim()
                ),
                Err(e) => e.to_string(),
            };
            // Roll back binary and runtime/current symlink target atomically.
            let _ = fs::rename(&backup_path, &opts.current_exe_path);
            if let Some(prev_target) = prior_runtime_target {
                let _ = atomic_symlink(&prev_target, &paths.runtime_current());
            }
            Err(NixiError::general(format!(
                "post-swap bootstrap failed ({reason}); rolled back to v{}",
                opts.current_version
            )))
        }
    }
}

fn map_https_err(err: HttpsGetError) -> NixiError {
    match err {
        HttpsGetError::TlsVerificationFailed(msg) => NixiError::security(msg),
        HttpsGetError::Timeout(msg) | HttpsGetError::Network(msg) => NixiError::general(msg),
        HttpsGetError::HttpStatus(code) => {
            NixiError::general(format!("update server returned HTTP {code}"))
        }
    }
}

fn decode_ed25519_sig(raw: &[u8]) -> Result<[u8; 64]> {
    if raw.len() == 64 {
        let mut out = [0u8; 64];
        out.copy_from_slice(raw);
        return Ok(out);
    }
    let text = std::str::from_utf8(raw)
        .map_err(|_| {
            NixiError::security("manifest signature is neither 64 raw bytes nor UTF-8 base64")
        })?
        .trim();
    let decoded = base64_decode(text)
        .ok_or_else(|| NixiError::security("manifest signature is invalid base64"))?;
    if decoded.len() != 64 {
        return Err(NixiError::security(format!(
            "manifest signature decoded to {} bytes (expected 64)",
            decoded.len()
        )));
    }
    let mut out = [0u8; 64];
    out.copy_from_slice(&decoded);
    Ok(out)
}

/// Parses a `MAJOR.MINOR.PATCH` semver string into a comparable tuple.
pub fn parse_semver(s: &str) -> Result<(u64, u64, u64)> {
    let trimmed = s.strip_prefix('v').unwrap_or(s);
    let mut parts = trimmed.split('.');
    let major = parts
        .next()
        .and_then(|p| p.parse::<u64>().ok())
        .ok_or_else(|| NixiError::security(format!("invalid semver '{s}'")))?;
    let minor = parts
        .next()
        .and_then(|p| p.parse::<u64>().ok())
        .ok_or_else(|| NixiError::security(format!("invalid semver '{s}'")))?;
    let patch = parts
        .next()
        .and_then(|p| p.parse::<u64>().ok())
        .ok_or_else(|| NixiError::security(format!("invalid semver '{s}'")))?;
    if parts.next().is_some() {
        return Err(NixiError::security(format!("invalid semver '{s}'")));
    }
    Ok((major, minor, patch))
}

/// Strictly parses `manifest.json`, rejecting any unknown field, non-HTTPS artifact URL,
/// invalid SHA-256 hex, or invalid Ed25519 signature encoding.
pub fn parse_release_manifest_strict(input: &str) -> Result<ReleaseManifest> {
    let mut p = JsonParser::new(input);
    let root = p.parse_object()?;
    p.skip_ws();
    if !p.is_eof() {
        return Err(NixiError::security("trailing data after manifest JSON"));
    }

    let mut version: Option<String> = None;
    let mut released_at_utc: Option<u64> = None;
    let mut artifacts: Option<BTreeMap<String, ReleaseArtifact>> = None;

    for (k, v) in root {
        match k.as_str() {
            "version" => {
                let s = v.into_string("version")?;
                let _ = parse_semver(&s)?;
                version = Some(s);
            }
            "released_at_utc" => {
                released_at_utc = Some(v.into_u64("released_at_utc")?);
            }
            "artifacts" => {
                let map_obj = v.into_object("artifacts")?;
                let mut parsed = BTreeMap::new();
                for (target, art_val) in map_obj {
                    let art_obj = art_val.into_object("artifact")?;
                    let mut url: Option<String> = None;
                    let mut sha256: Option<[u8; 32]> = None;
                    let mut signature: Option<[u8; 64]> = None;

                    for (ak, av) in art_obj {
                        match ak.as_str() {
                            "url" => {
                                let u = av.into_string("artifact.url")?;
                                if !u.starts_with("https://") {
                                    return Err(NixiError::security(format!(
                                        "artifact URL must use https://: '{u}'"
                                    )));
                                }
                                url = Some(u);
                            }
                            "sha256" => {
                                let h = av.into_string("artifact.sha256")?;
                                if h.len() != 64 {
                                    return Err(NixiError::security(
                                        "artifact.sha256 must be 64 hex chars",
                                    ));
                                }
                                let bytes = hex_decode(&h).ok_or_else(|| {
                                    NixiError::security("artifact.sha256 is not valid hex")
                                })?;
                                let mut arr = [0u8; 32];
                                arr.copy_from_slice(&bytes);
                                sha256 = Some(arr);
                            }
                            "signature" => {
                                let s = av.into_string("artifact.signature")?;
                                signature = Some(decode_ed25519_sig(s.as_bytes())?);
                            }
                            unknown => {
                                return Err(NixiError::security(format!(
                                    "unknown field '{unknown}' in manifest artifact"
                                )));
                            }
                        }
                    }

                    parsed.insert(
                        target,
                        ReleaseArtifact {
                            url: url.ok_or_else(|| {
                                NixiError::security("manifest artifact missing 'url'")
                            })?,
                            sha256: sha256.ok_or_else(|| {
                                NixiError::security("manifest artifact missing 'sha256'")
                            })?,
                            signature: signature.ok_or_else(|| {
                                NixiError::security("manifest artifact missing 'signature'")
                            })?,
                        },
                    );
                }
                artifacts = Some(parsed);
            }
            unknown => {
                return Err(NixiError::security(format!(
                    "unknown top-level field '{unknown}' in release manifest"
                )));
            }
        }
    }

    Ok(ReleaseManifest {
        version: version
            .ok_or_else(|| NixiError::security("release manifest missing 'version'"))?,
        released_at_utc: released_at_utc
            .ok_or_else(|| NixiError::security("release manifest missing 'released_at_utc'"))?,
        artifacts: artifacts
            .ok_or_else(|| NixiError::security("release manifest missing 'artifacts'"))?,
    })
}

enum JsonVal {
    Str(String),
    Num(u64),
    Obj(Vec<(String, JsonVal)>),
}

impl JsonVal {
    fn into_string(self, field: &str) -> Result<String> {
        match self {
            Self::Str(s) => Ok(s),
            _ => Err(NixiError::security(format!(
                "manifest field '{field}' must be a string"
            ))),
        }
    }

    fn into_u64(self, field: &str) -> Result<u64> {
        match self {
            Self::Num(n) => Ok(n),
            _ => Err(NixiError::security(format!(
                "manifest field '{field}' must be a non-negative integer"
            ))),
        }
    }

    fn into_object(self, field: &str) -> Result<Vec<(String, JsonVal)>> {
        match self {
            Self::Obj(o) => Ok(o),
            _ => Err(NixiError::security(format!(
                "manifest field '{field}' must be an object"
            ))),
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    const fn new(s: &'a str) -> Self {
        Self {
            bytes: s.as_bytes(),
            pos: 0,
        }
    }

    const fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next_byte(&mut self) -> Result<u8> {
        let b = self
            .bytes
            .get(self.pos)
            .copied()
            .ok_or_else(|| NixiError::security("unexpected EOF in manifest JSON"))?;
        self.pos += 1;
        Ok(b)
    }

    fn parse_value(&mut self) -> Result<JsonVal> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => Ok(JsonVal::Obj(self.parse_object()?)),
            Some(b'"') => Ok(JsonVal::Str(self.parse_string()?)),
            Some(b'0'..=b'9') => Ok(JsonVal::Num(self.parse_u64()?)),
            _ => Err(NixiError::security("unexpected token in manifest JSON")),
        }
    }

    fn parse_object(&mut self) -> Result<Vec<(String, JsonVal)>> {
        self.skip_ws();
        if self.next_byte()? != b'{' {
            return Err(NixiError::security("expected '{' in manifest JSON"));
        }
        let mut entries = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(entries);
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.next_byte()? != b':' {
                return Err(NixiError::security("expected ':' in manifest JSON"));
            }
            let val = self.parse_value()?;
            if entries.iter().any(|(k, _): &(String, JsonVal)| k == &key) {
                return Err(NixiError::security(format!(
                    "duplicate key '{key}' in manifest JSON"
                )));
            }
            entries.push((key, val));
            self.skip_ws();
            match self.next_byte()? {
                b',' => continue,
                b'}' => break,
                _ => return Err(NixiError::security("expected ',' or '}' in manifest JSON")),
            }
        }
        Ok(entries)
    }

    fn parse_string(&mut self) -> Result<String> {
        if self.next_byte()? != b'"' {
            return Err(NixiError::security("expected '\"' in manifest JSON"));
        }
        let mut out = String::new();
        loop {
            let b = self.next_byte()?;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self.next_byte()?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        _ => {
                            return Err(NixiError::security(
                                "unsupported escape sequence in manifest JSON",
                            ));
                        }
                    }
                }
                c if c < 0x20 => {
                    return Err(NixiError::security("control byte in manifest JSON string"));
                }
                c => out.push(c as char),
            }
        }
    }

    fn parse_u64(&mut self) -> Result<u64> {
        let start = self.pos;
        while let Some(b'0'..=b'9') = self.peek() {
            self.pos += 1;
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| NixiError::security("invalid integer in manifest JSON"))?;
        slice
            .parse::<u64>()
            .map_err(|_| NixiError::security("integer overflow in manifest JSON"))
    }
}

#[cfg(test)]
mod tests {
    use nixi_core::nixbase32::base64_encode;

    use super::*;

    #[test]
    fn strict_manifest_parser_rejects_unknown_fields_and_http_urls() {
        let sig_b64 = base64_encode(&[0x11u8; 64]);
        let sha_hex = "a".repeat(64);
        let valid = format!(
            r#"{{
              "version": "0.5.0",
              "released_at_utc": 1764979200,
              "artifacts": {{
                "x86_64-unknown-linux-musl": {{
                  "url": "https://example.com/nixi",
                  "sha256": "{sha_hex}",
                  "signature": "{sig_b64}"
                }}
              }}
            }}"#
        );
        let parsed = parse_release_manifest_strict(&valid).unwrap();
        assert_eq!(parsed.version, "0.5.0");
        assert_eq!(parsed.released_at_utc, 1_764_979_200);
        assert!(parsed.artifacts.contains_key("x86_64-unknown-linux-musl"));

        // Unknown top-level field must fail.
        let unknown = valid.replace(
            r#""version": "0.5.0","#,
            r#""version": "0.5.0", "extra": "nope","#,
        );
        assert!(parse_release_manifest_strict(&unknown).is_err());

        // Non-HTTPS URL must fail.
        let http_url = valid.replace("https://example.com/nixi", "http://example.com/nixi");
        assert!(parse_release_manifest_strict(&http_url).is_err());

        // Bad SHA-256 length must fail.
        let bad_sha = valid.replace(&sha_hex, "abcd");
        assert!(parse_release_manifest_strict(&bad_sha).is_err());
    }

    #[test]
    fn production_placeholder_pubkey_fails_fast_without_network() {
        let opts = UpdateOptions::production(
            PathBuf::from("/tmp/nixi"),
            PathBuf::from("/tmp/nixi-home"),
            None,
        );
        let err = run_atomic_update(&opts).unwrap_err();
        assert_eq!(err.exit_code(), nixi_core::exit_code::SECURITY);
        assert!(err.to_string().contains("signing key"));
    }
}
