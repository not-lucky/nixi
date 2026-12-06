//! Compact binary engine probe cache (`$NIXI_HOME/state/engine.bin`, `specs/04-engine-linux.md` §8).

use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use nixi_core::env::EngineKind;
use nixi_core::error::{NixiError, Result};
use nixi_platform::fs::atomic_write_file;
use sha2::{Digest, Sha256};

const MAGIC: [u8; 4] = *b"NXE1";
const FORMAT_VERSION: u16 = 1;
const FLAG_PROOT_NO_SECCOMP: u8 = 1 << 0;
const FLAG_NESTED_USERNS: u8 = 1 << 1;
const MAX_CACHE_BYTES: usize = 4096;

/// Runtime environment fingerprint used to invalidate `state/engine.bin` on reboot,
/// container migration, mount-namespace change, or `nixi` rebuild/update.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostFingerprint {
    pub boot_id: [u8; 36],
    pub cgroup_hash: [u8; 32],
    pub mnt_ns_ino: u64,
    pub build_id_hash: [u8; 32],
}

impl HostFingerprint {
    /// Collects the current host fingerprint for `build_id`.
    #[must_use]
    pub fn current(build_id: &str) -> Self {
        let mut boot_id = [0u8; 36];
        if let Ok(raw) = fs::read_to_string("/proc/sys/kernel/random/boot_id") {
            let trimmed = raw.trim().as_bytes();
            let len = trimmed.len().min(36);
            boot_id[..len].copy_from_slice(&trimmed[..len]);
        }

        let cgroup_bytes = fs::read("/proc/self/cgroup").unwrap_or_default();
        let cgroup_hash: [u8; 32] = Sha256::digest(&cgroup_bytes).into();

        let mnt_ns_ino = fs::metadata("/proc/self/ns/mnt")
            .map(|m| m.ino())
            .unwrap_or(0);

        let build_id_hash: [u8; 32] = Sha256::digest(build_id.as_bytes()).into();

        Self {
            boot_id,
            cgroup_hash,
            mnt_ns_ino,
            build_id_hash,
        }
    }
}

/// Cached engine probe result persisted in `$NIXI_HOME/state/engine.bin`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedEngine {
    pub engine: EngineKind,
    pub proot_no_seccomp: bool,
    pub nested_userns: bool,
    pub discovered_ca_bundle: Option<PathBuf>,
    pub fingerprint: HostFingerprint,
}

impl CachedEngine {
    /// Serializes this entry with a trailing SHA-256 integrity digest.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let ca_bytes = self
            .discovered_ca_bundle
            .as_ref()
            .and_then(|p| p.to_str())
            .map(str::as_bytes)
            .unwrap_or(&[]);
        let ca_len = ca_bytes.len().min(u16::MAX as usize) as u16;

        let mut flags: u8 = 0;
        if self.proot_no_seccomp {
            flags |= FLAG_PROOT_NO_SECCOMP;
        }
        if self.nested_userns {
            flags |= FLAG_NESTED_USERNS;
        }

        let mut buf = Vec::with_capacity(128 + ca_len as usize + 32);
        buf.extend_from_slice(&MAGIC);
        buf.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
        buf.push(self.engine as u8);
        buf.push(flags);
        buf.extend_from_slice(&self.fingerprint.mnt_ns_ino.to_le_bytes());
        buf.extend_from_slice(&self.fingerprint.boot_id);
        buf.extend_from_slice(&self.fingerprint.cgroup_hash);
        buf.extend_from_slice(&self.fingerprint.build_id_hash);
        buf.extend_from_slice(&ca_len.to_le_bytes());
        buf.extend_from_slice(&ca_bytes[..ca_len as usize]);

        let digest: [u8; 32] = Sha256::digest(&buf).into();
        buf.extend_from_slice(&digest);
        buf
    }

    /// Decodes and integrity-checks a serialized `engine.bin` buffer.
    #[must_use]
    pub fn decode(data: &[u8]) -> Option<Self> {
        // Minimum: 4 (magic) + 2 (ver) + 1 (engine) + 1 (flags) + 8 (ino) + 36 (boot) + 32 (cg) + 32 (build) + 2 (ca_len) + 32 (sha256) = 150
        const HEADER_LEN: usize = 4 + 2 + 1 + 1 + 8 + 36 + 32 + 32 + 2;
        if data.len() < HEADER_LEN + 32 {
            return None;
        }
        let body_len = data.len() - 32;
        let (body, trailer) = data.split_at(body_len);
        let expected_digest: [u8; 32] = Sha256::digest(body).into();
        if trailer != expected_digest {
            return None;
        }

        if body[0..4] != MAGIC {
            return None;
        }
        let version = u16::from_le_bytes([body[4], body[5]]);
        if version != FORMAT_VERSION {
            return None;
        }
        let engine = EngineKind::from_u8(body[6])?;
        let flags = body[7];
        let mnt_ns_ino = u64::from_le_bytes(body[8..16].try_into().ok()?);

        let mut boot_id = [0u8; 36];
        boot_id.copy_from_slice(&body[16..52]);
        let mut cgroup_hash = [0u8; 32];
        cgroup_hash.copy_from_slice(&body[52..84]);
        let mut build_id_hash = [0u8; 32];
        build_id_hash.copy_from_slice(&body[84..116]);

        let ca_len = u16::from_le_bytes([body[116], body[117]]) as usize;
        if body.len() != HEADER_LEN + ca_len {
            return None;
        }
        let discovered_ca_bundle = if ca_len == 0 {
            None
        } else {
            let ca_str = std::str::from_utf8(&body[HEADER_LEN..]).ok()?;
            Some(PathBuf::from(ca_str))
        };

        Some(Self {
            engine,
            proot_no_seccomp: (flags & FLAG_PROOT_NO_SECCOMP) != 0,
            nested_userns: (flags & FLAG_NESTED_USERNS) != 0,
            discovered_ca_bundle,
            fingerprint: HostFingerprint {
                boot_id,
                cgroup_hash,
                mnt_ns_ino,
                build_id_hash,
            },
        })
    }
}

/// Reads `$NIXI_HOME/state/engine.bin` into a stack buffer and verifies its fingerprint.
#[must_use]
pub fn read_valid_cache(cache_path: &Path, expected: &HostFingerprint) -> Option<CachedEngine> {
    let mut file = File::open(cache_path).ok()?;
    let mut stack_buf = [0u8; MAX_CACHE_BYTES];
    let mut total = 0;
    loop {
        let n = file.read(&mut stack_buf[total..]).ok()?;
        if n == 0 {
            break;
        }
        total += n;
        if total == MAX_CACHE_BYTES {
            return None;
        }
    }
    let decoded = CachedEngine::decode(&stack_buf[..total])?;
    if &decoded.fingerprint == expected {
        Some(decoded)
    } else {
        None
    }
}

/// Atomically writes `$NIXI_HOME/state/engine.bin`.
pub fn write_cache(cache_path: &Path, entry: &CachedEngine) -> Result<()> {
    let bytes = entry.encode();
    atomic_write_file(cache_path, &bytes, 0o644, false).map_err(|e| {
        NixiError::general(format!(
            "failed to write engine probe cache '{}'",
            cache_path.display()
        ))
        .with_detail(e.to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_invalidates_on_fingerprint_or_corruption() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("engine.bin");
        let fp = HostFingerprint::current("build-v0.1");
        let entry = CachedEngine {
            engine: EngineKind::Namespace,
            proot_no_seccomp: false,
            nested_userns: true,
            discovered_ca_bundle: Some(PathBuf::from("/etc/ssl/certs/ca-certificates.crt")),
            fingerprint: fp.clone(),
        };

        write_cache(&path, &entry).unwrap();
        assert_eq!(read_valid_cache(&path, &fp), Some(entry.clone()));

        // Fingerprint mismatch (different build ID) invalidates cache.
        let other_fp = HostFingerprint::current("build-v0.2");
        assert_eq!(read_valid_cache(&path, &other_fp), None);

        // Corrupting a byte fails checksum cleanly.
        let mut raw = fs::read(&path).unwrap();
        raw[10] ^= 0xFF;
        fs::write(&path, raw).unwrap();
        assert_eq!(read_valid_cache(&path, &fp), None);
    }
}
