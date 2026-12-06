//! Nix `.narinfo` parser, Ed25519 signature verifier, and ephemeral session re-signer (`specs/01` §5).

use nixi_core::error::{NixiError, Result};
use nixi_core::nixbase32::{
    base64_decode, base64_encode, decode_nixbase32, encode_nixbase32, hex_decode,
};
use ring::rand::SystemRandom;
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};

/// Key name used by the ephemeral per-session rewrite proxy signer.
pub const SESSION_KEY_NAME: &str = "nixi-rewrite-1";

/// Parsed Nix `.narinfo` metadata record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarInfo {
    pub store_path: String,
    pub url: String,
    pub compression: String,
    pub file_hash: Option<String>,
    pub file_size: Option<u64>,
    pub nar_hash: String,
    pub nar_size: u64,
    pub references: Vec<String>,
    pub deriver: Option<String>,
    pub system: Option<String>,
    pub sigs: Vec<String>,
    pub ca: Option<String>,
}

/// Ephemeral in-memory Ed25519 key pair used to sign rewritten `.narinfo` responses.
pub struct SessionSigningKey {
    key_pair: Ed25519KeyPair,
    trusted_public_key: String,
}

impl SessionSigningKey {
    /// Generates a fresh in-memory Ed25519 key pair using OS CSPRNG.
    pub fn generate() -> Result<Self> {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| NixiError::general("failed to generate ephemeral Ed25519 signing key"))?;
        let key_pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
            .map_err(|_| NixiError::general("failed to load generated Ed25519 signing key"))?;
        let pub_b64 = base64_encode(key_pair.public_key().as_ref());
        Ok(Self {
            key_pair,
            trusted_public_key: format!("{SESSION_KEY_NAME}:{pub_b64}"),
        })
    }

    /// Returns the Nix `trusted-public-keys` entry (`nixi-rewrite-1:<base64>`).
    #[must_use]
    pub fn trusted_public_key(&self) -> &str {
        &self.trusted_public_key
    }

    /// Signs a Nix `.narinfo` fingerprint and returns `nixi-rewrite-1:<base64>`.
    #[must_use]
    pub fn sign_fingerprint(&self, fingerprint: &str) -> String {
        let sig = self.key_pair.sign(fingerprint.as_bytes());
        format!("{SESSION_KEY_NAME}:{}", base64_encode(sig.as_ref()))
    }
}

/// Parses raw `.narinfo` text into a structured [`NarInfo`].
pub fn parse_narinfo(text: &str) -> Result<NarInfo> {
    let mut store_path: Option<String> = None;
    let mut url: Option<String> = None;
    let mut compression: Option<String> = None;
    let mut file_hash: Option<String> = None;
    let mut file_size: Option<u64> = None;
    let mut nar_hash: Option<String> = None;
    let mut nar_size: Option<u64> = None;
    let mut references: Vec<String> = Vec::new();
    let mut deriver: Option<String> = None;
    let mut system: Option<String> = None;
    let mut sigs: Vec<String> = Vec::new();
    let mut ca: Option<String> = None;

    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err(NixiError::general(format!(
                "malformed narinfo line: '{line}'"
            )));
        };
        let key = k.trim();
        let val = v.trim();
        match key {
            "StorePath" => store_path = Some(val.to_string()),
            "URL" => url = Some(val.to_string()),
            "Compression" => compression = Some(val.to_string()),
            "FileHash" => file_hash = Some(val.to_string()),
            "FileSize" => {
                file_size =
                    Some(val.parse::<u64>().map_err(|e| {
                        NixiError::general(format!("invalid FileSize '{val}': {e}"))
                    })?);
            }
            "NarHash" => nar_hash = Some(val.to_string()),
            "NarSize" => {
                nar_size =
                    Some(val.parse::<u64>().map_err(|e| {
                        NixiError::general(format!("invalid NarSize '{val}': {e}"))
                    })?);
            }
            "References" => {
                references = val
                    .split_whitespace()
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
                    .collect();
            }
            "Deriver" => {
                if !val.is_empty() {
                    deriver = Some(val.to_string());
                }
            }
            "System" => {
                if !val.is_empty() {
                    system = Some(val.to_string());
                }
            }
            "Sig" => {
                if !val.is_empty() {
                    sigs.push(val.to_string());
                }
            }
            "CA" if !val.is_empty() => ca = Some(val.to_string()),
            _ => {}
        }
    }

    let store_path = store_path.ok_or_else(|| NixiError::general("narinfo missing StorePath"))?;
    if !store_path.starts_with("/nix/store/") {
        return Err(NixiError::general(format!(
            "narinfo StorePath does not start with /nix/store/: '{store_path}'"
        )));
    }
    let url = url.ok_or_else(|| NixiError::general("narinfo missing URL"))?;
    let nar_hash = nar_hash.ok_or_else(|| NixiError::general("narinfo missing NarHash"))?;
    let nar_size = nar_size.ok_or_else(|| NixiError::general("narinfo missing NarSize"))?;

    Ok(NarInfo {
        store_path,
        url,
        compression: compression.unwrap_or_else(|| "bzip2".to_string()),
        file_hash,
        file_size,
        nar_hash,
        nar_size,
        references,
        deriver,
        system,
        sigs,
        ca,
    })
}

impl NarInfo {
    /// Computes the exact Nix Ed25519 signature fingerprint:
    /// `1;<StorePath>;<NarHash>;<NarSize>;<Refs>` where `<Refs>` is comma-separated full store paths.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        let refs = self
            .references
            .iter()
            .map(|r| {
                if r.starts_with("/nix/store/") {
                    r.clone()
                } else {
                    format!("/nix/store/{r}")
                }
            })
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "1;{};{};{};{}",
            self.store_path, self.nar_hash, self.nar_size, refs
        )
    }

    /// Verifies that at least one `Sig:` line in this `.narinfo` is a valid Ed25519 signature
    /// from one of `trusted_public_keys` (`<key-name>:<base64-pubkey>`).
    pub fn verify_signature(&self, trusted_public_keys: &[String]) -> Result<()> {
        if self.sigs.is_empty() {
            return Err(NixiError::security("upstream narinfo has no Sig lines"));
        }
        let fp = self.fingerprint();
        let fp_bytes = fp.as_bytes();

        for sig_entry in &self.sigs {
            let Some((sig_key_name, sig_b64)) = sig_entry.split_once(':') else {
                continue;
            };
            let Some(sig_bytes) = base64_decode(sig_b64) else {
                continue;
            };
            if sig_bytes.len() != 64 {
                continue;
            }
            for trusted in trusted_public_keys {
                let Some((key_name, pub_b64)) = trusted.split_once(':') else {
                    continue;
                };
                if key_name != sig_key_name {
                    continue;
                }
                let Some(pub_bytes) = base64_decode(pub_b64) else {
                    continue;
                };
                if pub_bytes.len() != 32 {
                    continue;
                }
                let verifier = UnparsedPublicKey::new(&ED25519, &pub_bytes);
                if verifier.verify(fp_bytes, &sig_bytes).is_ok() {
                    return Ok(());
                }
            }
        }

        Err(NixiError::security(format!(
            "upstream narinfo for '{}' failed Ed25519 signature verification against trusted-public-keys",
            self.store_path
        )))
    }

    /// Verifies that the streamed pre-rewrite NAR's SHA-256 digest and byte size match `NarHash`
    /// and `NarSize` from the signed `.narinfo`.
    pub fn verify_nar_hash(&self, actual_sha256: &[u8; 32], actual_size: u64) -> Result<()> {
        if actual_size != self.nar_size {
            return Err(NixiError::security(format!(
                "NAR size mismatch for '{}': expected {}, got {actual_size}",
                self.store_path, self.nar_size
            )));
        }
        let expected = parse_nix_sha256(&self.nar_hash)?;
        if !constant_time_eq(&expected, actual_sha256) {
            return Err(NixiError::security(format!(
                "NAR SHA-256 mismatch for '{}'",
                self.store_path
            )));
        }
        Ok(())
    }

    /// Renders a rewritten `.narinfo` for loopback serving (`Compression: none`, `CA:` stripped,
    /// `FileHash`/`FileSize`/`NarHash`/`NarSize` updated, and `Sig:` replaced with `signer`).
    #[must_use]
    pub fn render_rewritten(
        &self,
        store_hash: &str,
        rewritten_sha256: &[u8; 32],
        rewritten_size: u64,
        signer: &SessionSigningKey,
    ) -> String {
        let new_nar_hash = format!("sha256:{}", encode_nixbase32(rewritten_sha256));
        let rewritten_info = Self {
            store_path: self.store_path.clone(),
            url: format!("nar/{store_hash}.nar"),
            compression: "none".to_string(),
            file_hash: Some(new_nar_hash.clone()),
            file_size: Some(rewritten_size),
            nar_hash: new_nar_hash.clone(),
            nar_size: rewritten_size,
            references: self.references.clone(),
            deriver: self.deriver.clone(),
            system: self.system.clone(),
            sigs: Vec::new(),
            ca: None,
        };
        let sig = signer.sign_fingerprint(&rewritten_info.fingerprint());

        let mut out = String::new();
        out.push_str("StorePath: ");
        out.push_str(&rewritten_info.store_path);
        out.push('\n');
        out.push_str("URL: ");
        out.push_str(&rewritten_info.url);
        out.push('\n');
        out.push_str("Compression: none\n");
        out.push_str("FileHash: ");
        out.push_str(&new_nar_hash);
        out.push('\n');
        out.push_str(&format!("FileSize: {rewritten_size}\n"));
        out.push_str("NarHash: ");
        out.push_str(&new_nar_hash);
        out.push('\n');
        out.push_str(&format!("NarSize: {rewritten_size}\n"));
        if !rewritten_info.references.is_empty() {
            out.push_str("References: ");
            out.push_str(&rewritten_info.references.join(" "));
            out.push('\n');
        }
        if let Some(deriver) = &rewritten_info.deriver {
            out.push_str("Deriver: ");
            out.push_str(deriver);
            out.push('\n');
        }
        if let Some(system) = &rewritten_info.system {
            out.push_str("System: ");
            out.push_str(system);
            out.push('\n');
        }
        out.push_str("Sig: ");
        out.push_str(&sig);
        out.push('\n');
        out
    }
}

/// Parses a Nix SHA-256 hash string in `sha256:<nixbase32>`, `sha256:<hex>`, or `sha256-<sri>` format.
/// Constant-time byte-slice equality comparison.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

pub fn parse_nix_sha256(s: &str) -> Result<[u8; 32]> {
    if let Some(rest) = s.strip_prefix("sha256:") {
        if rest.len() == 64 {
            let decoded = hex_decode(rest)
                .ok_or_else(|| NixiError::security("invalid hex SHA-256 in NarHash"))?;
            if decoded.len() != 32 {
                return Err(NixiError::security("invalid hex SHA-256 length in NarHash"));
            }
            let mut out = [0u8; 32];
            out.copy_from_slice(&decoded);
            return Ok(out);
        }
        let decoded = decode_nixbase32(rest)
            .ok_or_else(|| NixiError::security("invalid nixbase32 SHA-256 in NarHash"))?;
        if decoded.len() != 32 {
            return Err(NixiError::security(format!(
                "invalid nixbase32 SHA-256 length ({} bytes)",
                decoded.len()
            )));
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&decoded);
        return Ok(out);
    }
    if let Some(rest) = s.strip_prefix("sha256-") {
        let decoded = base64_decode(rest)
            .ok_or_else(|| NixiError::security("invalid SRI base64 SHA-256 in NarHash"))?;
        if decoded.len() != 32 {
            return Err(NixiError::security(format!(
                "invalid SRI SHA-256 length ({} bytes)",
                decoded.len()
            )));
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&decoded);
        return Ok(out);
    }
    Err(NixiError::security(format!(
        "unsupported NarHash algorithm or format: '{s}'"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_and_resigns_narinfo_stripping_ca() {
        let upstream_signer = SessionSigningKey::generate().unwrap();
        let hash = [0x42u8; 32];
        let nar_hash = format!("sha256:{}", encode_nixbase32(&hash));
        let store_path = "/nix/store/00000000000000000000000000000000-hello";
        let fp = format!(
            "1;{store_path};{nar_hash};128;/nix/store/11111111111111111111111111111111-glibc"
        );
        let sig = upstream_signer.sign_fingerprint(&fp);

        let raw = format!(
            "StorePath: {store_path}\n\
             URL: nar/abc.nar.xz\n\
             Compression: xz\n\
             FileHash: {nar_hash}\n\
             FileSize: 64\n\
             NarHash: {nar_hash}\n\
             NarSize: 128\n\
             References: 11111111111111111111111111111111-glibc\n\
             CA: fixed:r:sha256:0000\n\
             Sig: {sig}\n"
        );

        let parsed = parse_narinfo(&raw).unwrap();
        parsed
            .verify_signature(&[upstream_signer.trusted_public_key().to_string()])
            .unwrap();
        parsed.verify_nar_hash(&hash, 128).unwrap();

        // Tampered NarSize must fail signature verification.
        let mut tampered = parsed.clone();
        tampered.nar_size = 129;
        assert!(
            tampered
                .verify_signature(&[upstream_signer.trusted_public_key().to_string()])
                .is_err()
        );

        // Rewritten narinfo must strip CA, use Compression: none, and verify under session key.
        let session_signer = SessionSigningKey::generate().unwrap();
        let new_hash = [0x99u8; 32];
        let rendered = parsed.render_rewritten(
            "00000000000000000000000000000000",
            &new_hash,
            128,
            &session_signer,
        );
        assert!(!rendered.contains("CA:"));
        assert!(rendered.contains("Compression: none"));
        assert!(rendered.contains("URL: nar/00000000000000000000000000000000.nar"));

        let reparsed = parse_narinfo(&rendered).unwrap();
        reparsed
            .verify_signature(&[session_signer.trusted_public_key().to_string()])
            .unwrap();
        reparsed.verify_nar_hash(&new_hash, 128).unwrap();
    }
}
