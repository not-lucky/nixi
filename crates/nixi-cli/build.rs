//! Zero-dependency build script for embedding the runtime payload archive into `nixi`.
//!
//! - Uses only `std` (zero `[build-dependencies]`), avoiding duplicate host compilation of
//!   `tar`, `flate2`, `sha2`, and `rustix` during cross-compilation.
//! - In `release` profile, fails the build loudly if `NIXI_PAYLOAD_PATH` is unset or missing.
//! - In `debug`/`test` builds when `NIXI_PAYLOAD_PATH` is unset, synthesizes a deterministic
//!   valid `.tar.gz` test payload in `OUT_DIR` using pure stdlib ustar + stored-block gzip.

use std::env;
use std::error::Error;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

const DEFAULT_TEST_REGISTRY: &[u8] = br#"{
  "version": 2,
  "flakes": [
    {
      "from": { "type": "indirect", "id": "nixpkgs" },
      "to": { "type": "github", "owner": "NixOS", "repo": "nixpkgs", "ref": "nixpkgs-unstable" }
    }
  ]
}
"#;

const TEST_NIX_STUB: &[u8] = b"#!/bin/sh\necho \"nixi-test-stub:$0:$*\"\n";

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo::rerun-if-env-changed=NIXI_PAYLOAD_PATH");
    println!("cargo::rerun-if-env-changed=NIXI_EMBEDDED_NIX_VERSION");

    let out_dir = PathBuf::from(env::var("OUT_DIR")?);
    let profile = env::var("PROFILE").unwrap_or_else(|_| "debug".to_string());
    let pkg_version = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.5.0".to_string());

    let (payload_path, nix_version) = match env::var("NIXI_PAYLOAD_PATH") {
        Ok(raw) if !raw.is_empty() => {
            let p = PathBuf::from(&raw);
            println!("cargo::rerun-if-changed={}", p.display());
            if !p.is_file() {
                return Err(format!(
                    "NIXI_PAYLOAD_PATH '{}' does not exist or is not a file",
                    p.display()
                )
                .into());
            }
            let ver = env::var("NIXI_EMBEDDED_NIX_VERSION")
                .ok()
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| "unknown".to_string());
            (p, ver)
        }
        _ => {
            if profile == "release" || profile == "release-dist" {
                return Err(
                    "release builds require NIXI_PAYLOAD_PATH to point to a verified runtime payload archive; \
                     run scripts/build-payload.sh first"
                        .into(),
                );
            }
            let test_archive = out_dir.join("test-payload.tar.gz");
            build_deterministic_test_payload(&test_archive)?;
            (test_archive, "test-stub".to_string())
        }
    };

    let bytes = fs::read(&payload_path)?;
    let sha_hex = hex_lower(&sha256(&bytes));
    let build_id = format!("{pkg_version}-{}", &sha_hex[..12]);

    let meta_rs = out_dir.join("payload_meta.rs");
    let mut f = File::create(&meta_rs)?;
    writeln!(
        f,
        "pub static PAYLOAD_BYTES: &[u8] = include_bytes!({:?});",
        payload_path.to_string_lossy()
    )?;
    writeln!(f, "pub const PAYLOAD_SHA256: &str = {sha_hex:?};")?;
    writeln!(f, "pub const BUILD_ID: &str = {build_id:?};")?;
    writeln!(f, "pub const EMBEDDED_NIX_VERSION: &str = {nix_version:?};")?;
    Ok(())
}

/// Builds a minimal deterministic `.tar.gz` archive using pure stdlib ustar + RFC 1952 stored gzip.
fn build_deterministic_test_payload(dest: &Path) -> Result<(), Box<dyn Error>> {
    let mut tar_buf = Vec::new();
    append_ustar_entry(&mut tar_buf, "bin/nix", 0o755, TEST_NIX_STUB);
    append_ustar_entry(
        &mut tar_buf,
        "etc/flake-registry.json",
        0o644,
        DEFAULT_TEST_REGISTRY,
    );
    append_ustar_entry(&mut tar_buf, "ca-bundle.crt", 0o644, b"");
    // Two 512-byte zero blocks terminate a POSIX tar archive.
    tar_buf.resize(tar_buf.len() + 1024, 0);

    let gz_bytes = gzip_stored(&tar_buf);
    fs::write(dest, gz_bytes)?;
    Ok(())
}

fn append_ustar_entry(out: &mut Vec<u8>, name: &str, mode: u32, data: &[u8]) {
    let mut hdr = [0u8; 512];
    let name_bytes = name.as_bytes();
    hdr[..name_bytes.len()].copy_from_slice(name_bytes);
    write_octal(&mut hdr[100..108], mode as u64);
    write_octal(&mut hdr[108..116], 0);
    write_octal(&mut hdr[116..124], 0);
    write_octal(&mut hdr[124..136], data.len() as u64);
    write_octal(&mut hdr[136..148], 0);
    // Checksum field filled with spaces during checksum calculation.
    hdr[148..156].fill(b' ');
    hdr[156] = b'0'; // Regular file
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");

    let cksum: u32 = hdr.iter().map(|&b| b as u32).sum();
    write_octal(&mut hdr[148..155], cksum as u64);
    hdr[155] = b' ';

    out.extend_from_slice(&hdr);
    out.extend_from_slice(data);
    let rem = data.len() % 512;
    if rem != 0 {
        out.resize(out.len() + (512 - rem), 0);
    }
}

fn write_octal(dst: &mut [u8], mut val: u64) {
    let n = dst.len();
    dst[n - 1] = 0;
    for i in (0..n - 1).rev() {
        dst[i] = b'0' + (val & 7) as u8;
        val >>= 3;
    }
}

/// Wraps `data` in a valid RFC 1952 gzip stream using uncompressed DEFLATE stored blocks (`BTYPE=00`).
fn gzip_stored(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 32);
    // Gzip header: ID1, ID2, CM=8 (deflate), FLG=0, MTIME=0, XFL=0, OS=3 (Unix)
    out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0x03]);

    let mut pos = 0;
    while pos < data.len() || pos == 0 {
        let end = (pos + 65535).min(data.len());
        let is_final = end == data.len();
        let chunk = &data[pos..end];
        let len = chunk.len() as u16;
        let nlen = !len;
        out.push(if is_final { 0x01 } else { 0x00 });
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&nlen.to_le_bytes());
        out.extend_from_slice(chunk);
        pos = end;
        if is_final {
            break;
        }
    }

    let crc = crc32_ieee(data);
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Pure-stdlib FIPS 180-4 SHA-256 for build-time payload hashing.
fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for block in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }

        for (slot, delta) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(delta);
        }
    }

    let mut digest = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        digest[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    digest
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
