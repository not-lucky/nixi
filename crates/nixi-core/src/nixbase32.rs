//! Nix base32 (`nixbase32`), standard base64, hex, and URI query percent-encoding helpers.

use std::borrow::Cow;

/// Nix base32 alphabet (32 chars, omitting `e`, `o`, `u`, `t`).
const NIX_B32_CHARS: &[u8; 32] = b"0123456789abcdfghijklmnpqrsvwxyz";

const NIX_B32_DECODE: [u8; 256] = {
    let mut table = [0xffu8; 256];
    let mut i = 0;
    while i < 32 {
        table[NIX_B32_CHARS[i] as usize] = i as u8;
        i += 1;
    }
    table
};

const B64_DECODE: [u8; 256] = {
    let mut table = [0xffu8; 256];
    let mut i = 0u8;
    while i < 26 {
        table[(b'A' + i) as usize] = i;
        table[(b'a' + i) as usize] = i + 26;
        i += 1;
    }
    let mut d = 0u8;
    while d < 10 {
        table[(b'0' + d) as usize] = d + 52;
        d += 1;
    }
    table[b'+' as usize] = 62;
    table[b'/' as usize] = 63;
    table
};

/// Encodes `bytes` into Nix's canonical base32 representation (MSB-first over reversed bytes).
///
/// For a 32-byte SHA-256 digest, produces a 52-character string matching `nix hash to-base32`.
#[must_use]
pub fn encode_nixbase32(bytes: &[u8]) -> String {
    let out_len = (bytes.len() * 8).div_ceil(5);
    let mut out = String::with_capacity(out_len);
    for n in (0..out_len).rev() {
        let b = n * 5;
        let i = b / 8;
        let j = b % 8;
        let mut c = bytes[i] >> j;
        if i + 1 < bytes.len() && j > 3 {
            c |= bytes[i + 1] << (8 - j);
        }
        out.push(NIX_B32_CHARS[(c & 0x1f) as usize] as char);
    }
    out
}

/// Decodes a Nix base32 string into raw bytes. Returns `None` on invalid characters or overflow.
#[must_use]
pub fn decode_nixbase32(input: &str) -> Option<Vec<u8>> {
    let out_len = (input.len() * 5) / 8;
    let mut out = vec![0u8; out_len];
    let bytes = input.as_bytes();
    for (n, &ch) in bytes.iter().rev().enumerate() {
        let digit = NIX_B32_DECODE[ch as usize];
        if digit == 0xff {
            return None;
        }
        let b = n * 5;
        let i = b / 8;
        let j = b % 8;
        if i >= out_len {
            if digit != 0 {
                return None;
            }
            continue;
        }
        out[i] |= digit << j;
        if j > 0 {
            let spill = digit >> (8 - j);
            if spill != 0 {
                if i + 1 >= out_len {
                    return None;
                }
                out[i + 1] |= spill;
            }
        }
    }
    Some(out)
}

/// Encodes `bytes` as lowercase hexadecimal.
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decodes a hexadecimal string into raw bytes.
#[must_use]
pub fn hex_decode(input: &str) -> Option<Vec<u8>> {
    if !input.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(input.len() / 2);
    for pair in input.as_bytes().as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Standard RFC 4648 base64 encoder (with `=` padding).
#[must_use]
pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// Standard RFC 4648 base64 decoder.
#[must_use]
pub fn base64_decode(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    let raw: Cow<'_, [u8]> = if bytes.iter().any(u8::is_ascii_whitespace) {
        Cow::Owned(
            bytes
                .iter()
                .copied()
                .filter(|b| !b.is_ascii_whitespace())
                .collect(),
        )
    } else {
        Cow::Borrowed(bytes)
    };
    if !raw.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity((raw.len() / 4) * 3);
    for chunk in raw.as_chunks::<4>().0 {
        let v0 = b64_val(chunk[0])?;
        let v1 = b64_val(chunk[1])?;
        out.push((v0 << 2) | (v1 >> 4));
        if chunk[2] != b'=' {
            let v2 = b64_val(chunk[2])?;
            out.push((v1 << 4) | (v2 >> 2));
            if chunk[3] != b'=' {
                let v3 = b64_val(chunk[3])?;
                out.push((v2 << 6) | v3);
            }
        } else if chunk[3] != b'=' {
            return None;
        }
    }
    Some(out)
}

#[inline]
fn b64_val(b: u8) -> Option<u8> {
    let v = B64_DECODE[b as usize];
    (v != 0xff).then_some(v)
}

/// Percent-encodes bytes for safe inclusion in a Nix store URI query parameter (`NIX_REMOTE=local?...`).
#[must_use]
pub fn percent_encode_query_value(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nixbase32_matches_known_sha256_empty_vector() {
        // SHA-256("") = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
        // Nix base32 of SHA-256("") = 0mdqa9w1p6cmli6976v4wi0sw9r4p5prkj7lzfd1877wk11c9c73
        let empty_sha =
            hex_decode("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855").unwrap();
        let b32 = encode_nixbase32(&empty_sha);
        assert_eq!(b32, "0mdqa9w1p6cmli6976v4wi0sw9r4p5prkj7lzfd1877wk11c9c73");
        assert_eq!(decode_nixbase32(&b32).unwrap(), empty_sha);
    }

    #[test]
    fn base64_and_percent_encoding_round_trip() {
        let sample = b"hello nixi!";
        let enc = base64_encode(sample);
        assert_eq!(enc, "aGVsbG8gbml4aSE=");
        assert_eq!(base64_decode(&enc).unwrap(), sample);

        assert_eq!(
            percent_encode_query_value(b"/tmp/my dir&a=b%1#x"),
            "/tmp/my%20dir%26a%3Db%251%23x"
        );
    }

    #[test]
    fn deterministic_round_trip_across_lengths_0_to_64() {
        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next_byte = || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            (seed >> 56) as u8
        };

        for len in 0..=64 {
            let data: Vec<u8> = (0..len).map(|_| next_byte()).collect();

            let b32 = encode_nixbase32(&data);
            assert_eq!(decode_nixbase32(&b32).unwrap(), data, "nixbase32 len={len}");

            let hex = hex_encode(&data);
            assert_eq!(hex_decode(&hex).unwrap(), data, "hex len={len}");

            let b64 = base64_encode(&data);
            assert_eq!(base64_decode(&b64).unwrap(), data, "base64 len={len}");

            // Also verify whitespace-tolerant slow path in base64_decode.
            let spaced = format!(" {b64}\r\n\t ");
            assert_eq!(
                base64_decode(&spaced).unwrap(),
                data,
                "base64 spaced len={len}"
            );
        }
    }

    #[test]
    fn rejects_invalid_encodings() {
        // Nix base32 omits e, o, u, t and is lowercase-only.
        for bad in ["e", "o", "u", "t", "A", "0!"] {
            assert!(decode_nixbase32(bad).is_none(), "expected reject for {bad}");
        }
        // Hex rejects odd length and non-hex chars.
        assert!(hex_decode("abc").is_none());
        assert!(hex_decode("zz").is_none());
        // Base64 rejects bad lengths, invalid chars, and malformed padding.
        for bad in ["abc", "====", "ab=c", "a!=="] {
            assert!(base64_decode(bad).is_none(), "expected reject for {bad}");
        }
    }
}
