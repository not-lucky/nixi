//! Streaming Nix Archive (NAR) parser, 10-byte prefix rewriter, and re-serializer (`specs/01` §5).
//!
//! Rewrites every 10-byte `/nix/store` occurrence inside regular file contents using a 9-byte
//! sliding overlap across chunks, validates symlink targets (rejecting relative escapes above
//! the NAR root and absolute `/nix/store` escapes outside the target prefix), and computes both
//! the pre-rewrite and post-rewrite SHA-256 hashes and byte sizes in a single streaming pass.

use std::io::{Read, Write};

use nixi_core::error::{NixiError, Result};
use sha2::{Digest, Sha256};

const NIX_STORE_PREFIX: &[u8; 10] = b"/nix/store";
const MAX_NAR_DEPTH: usize = 256;
const MAX_TOKEN_LEN: usize = 64 * 1024;
const STREAM_BUF_SIZE: usize = 64 * 1024;

/// Summary hashes and byte counts from a single streaming NAR rewrite pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarRewriteStats {
    pub orig_sha256: [u8; 32],
    pub orig_size: u64,
    pub rewritten_sha256: [u8; 32],
    pub rewritten_size: u64,
}

struct HashingReader<R> {
    inner: R,
    hasher: Sha256,
    total: u64,
    max_bytes: u64,
}

impl<R: Read> HashingReader<R> {
    fn new(inner: R, max_bytes: u64) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            total: 0,
            max_bytes,
        }
    }

    fn read_exact_checked(&mut self, buf: &mut [u8]) -> Result<()> {
        let mut offset = 0usize;
        while offset < buf.len() {
            let n = self
                .inner
                .read(&mut buf[offset..])
                .map_err(|e| NixiError::general(format!("NAR read failed: {e}")))?;
            if n == 0 {
                return Err(NixiError::general("unexpected EOF while parsing NAR"));
            }
            self.total = self
                .total
                .checked_add(n as u64)
                .ok_or_else(|| NixiError::general("NAR byte counter overflow"))?;
            if self.total > self.max_bytes {
                return Err(NixiError::general(format!(
                    "NAR exceeded maximum allowed size of {} bytes",
                    self.max_bytes
                )));
            }
            self.hasher.update(&buf[offset..offset + n]);
            offset += n;
        }
        Ok(())
    }

    fn read_u64_le(&mut self) -> Result<u64> {
        let mut buf = [0u8; 8];
        self.read_exact_checked(&mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }

    fn read_padding(&mut self, len: u64) -> Result<()> {
        let pad = padding_len(len);
        if pad > 0 {
            let mut buf = [0u8; 8];
            self.read_exact_checked(&mut buf[..pad])?;
            if buf[..pad].iter().any(|&b| b != 0) {
                return Err(NixiError::general("non-zero NAR padding bytes"));
            }
        }
        Ok(())
    }

    fn read_token(&mut self) -> Result<Vec<u8>> {
        let len = self.read_u64_le()?;
        if len > MAX_TOKEN_LEN as u64 {
            return Err(NixiError::general(format!(
                "NAR metadata token exceeds limit ({len} bytes)"
            )));
        }
        let len_usize =
            usize::try_from(len).map_err(|_| NixiError::general("NAR token length overflow"))?;
        let mut buf = vec![0u8; len_usize];
        self.read_exact_checked(&mut buf)?;
        self.read_padding(len)?;
        Ok(buf)
    }

    fn expect_token(&mut self, expected: &[u8]) -> Result<()> {
        let len = self.read_u64_le()?;
        if len != expected.len() as u64 {
            return Err(NixiError::general(format!(
                "unexpected NAR token (expected '{}')",
                String::from_utf8_lossy(expected)
            )));
        }
        if expected.len() <= 32 {
            let mut stack_buf = [0u8; 32];
            let slice = &mut stack_buf[..expected.len()];
            self.read_exact_checked(slice)?;
            self.read_padding(len)?;
            if slice != expected {
                return Err(NixiError::general(format!(
                    "unexpected NAR token (expected '{}')",
                    String::from_utf8_lossy(expected)
                )));
            }
            return Ok(());
        }
        let mut heap_buf = vec![0u8; expected.len()];
        self.read_exact_checked(&mut heap_buf)?;
        self.read_padding(len)?;
        if heap_buf.as_slice() != expected {
            return Err(NixiError::general(format!(
                "unexpected NAR token (expected '{}')",
                String::from_utf8_lossy(expected)
            )));
        }
        Ok(())
    }

    fn verify_eof(&mut self) -> Result<()> {
        let mut extra = [0u8; 1];
        let n = self
            .inner
            .read(&mut extra)
            .map_err(|e| NixiError::general(format!("NAR trailing read failed: {e}")))?;
        if n != 0 {
            return Err(NixiError::general("trailing bytes after NAR root node"));
        }
        Ok(())
    }

    fn finalize(self) -> ([u8; 32], u64) {
        let digest = self.hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        (out, self.total)
    }
}

struct HashingWriter<W> {
    inner: W,
    hasher: Sha256,
    total: u64,
}

impl<W: Write> HashingWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            total: 0,
        }
    }

    fn write_all_checked(&mut self, buf: &[u8]) -> Result<()> {
        self.inner
            .write_all(buf)
            .map_err(|e| NixiError::general(format!("NAR write failed: {e}")))?;
        self.hasher.update(buf);
        self.total = self
            .total
            .checked_add(buf.len() as u64)
            .ok_or_else(|| NixiError::general("NAR output byte counter overflow"))?;
        Ok(())
    }

    fn write_u64_le(&mut self, n: u64) -> Result<()> {
        self.write_all_checked(&n.to_le_bytes())
    }

    fn write_padding(&mut self, len: u64) -> Result<()> {
        let pad = padding_len(len);
        if pad > 0 {
            const ZEROS: [u8; 8] = [0u8; 8];
            self.write_all_checked(&ZEROS[..pad])?;
        }
        Ok(())
    }

    fn write_token(&mut self, bytes: &[u8]) -> Result<()> {
        self.write_u64_le(bytes.len() as u64)?;
        self.write_all_checked(bytes)?;
        self.write_padding(bytes.len() as u64)
    }

    fn finalize(mut self) -> Result<([u8; 32], u64)> {
        self.inner
            .flush()
            .map_err(|e| NixiError::general(format!("NAR output flush failed: {e}")))?;
        let digest = self.hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        Ok((out, self.total))
    }
}

const fn padding_len(len: u64) -> usize {
    ((8 - (len % 8)) % 8) as usize
}

/// Streams a Nix Archive (NAR) from `reader` to `writer`, rewriting every 10-byte `/nix/store`
/// occurrence inside regular files and symlinks to `target_prefix` (e.g. `b"/tmp/nAbCd"`).
///
/// Enforces `max_bytes` on the uncompressed input stream and validates all entry names and
/// symlink targets against directory traversal escapes.
pub fn rewrite_nar_stream<R: Read, W: Write>(
    mut reader: R,
    mut writer: W,
    target_prefix: &[u8; 10],
    max_bytes: u64,
) -> Result<NarRewriteStats> {
    rewrite_nar_stream_inner(&mut reader, &mut writer, target_prefix, max_bytes)
}

/// Non-generic core avoids monomorphizing the full NAR state machine for every `(R, W)` pair.
fn rewrite_nar_stream_inner(
    reader: &mut dyn Read,
    writer: &mut dyn Write,
    target_prefix: &[u8; 10],
    max_bytes: u64,
) -> Result<NarRewriteStats> {
    if !target_prefix.starts_with(b"/") {
        return Err(NixiError::general(
            "NAR rewrite target prefix must be an absolute 10-byte path",
        ));
    }
    let mut hr = HashingReader::new(reader, max_bytes);
    let mut hw = HashingWriter::new(writer);
    let mut scratch = vec![0u8; STREAM_BUF_SIZE + 9];

    hr.expect_token(b"nix-archive-1")?;
    hw.write_token(b"nix-archive-1")?;

    rewrite_node(&mut hr, &mut hw, target_prefix, &mut scratch, 0)?;
    hr.verify_eof()?;

    let (orig_sha256, orig_size) = hr.finalize();
    let (rewritten_sha256, rewritten_size) = hw.finalize()?;
    Ok(NarRewriteStats {
        orig_sha256,
        orig_size,
        rewritten_sha256,
        rewritten_size,
    })
}

fn rewrite_node(
    hr: &mut HashingReader<&mut dyn Read>,
    hw: &mut HashingWriter<&mut dyn Write>,
    target_prefix: &[u8; 10],
    scratch: &mut [u8],
    depth: usize,
) -> Result<()> {
    if depth > MAX_NAR_DEPTH {
        return Err(NixiError::general(
            "NAR directory nesting exceeds maximum depth",
        ));
    }

    hr.expect_token(b"(")?;
    hw.write_token(b"(")?;
    hr.expect_token(b"type")?;
    hw.write_token(b"type")?;

    let node_type = hr.read_token()?;
    hw.write_token(&node_type)?;

    match node_type.as_slice() {
        b"regular" => rewrite_regular(hr, hw, target_prefix, scratch),
        b"symlink" => rewrite_symlink(hr, hw, target_prefix, depth),
        b"directory" => rewrite_directory(hr, hw, target_prefix, scratch, depth),
        _ => Err(NixiError::general(format!(
            "unsupported NAR node type '{}'",
            String::from_utf8_lossy(&node_type)
        ))),
    }
}

fn rewrite_regular(
    hr: &mut HashingReader<&mut dyn Read>,
    hw: &mut HashingWriter<&mut dyn Write>,
    target_prefix: &[u8; 10],
    scratch: &mut [u8],
) -> Result<()> {
    let mut next = hr.read_token()?;
    if next == b"executable" {
        hw.write_token(b"executable")?;
        hr.expect_token(b"")?;
        hw.write_token(b"")?;
        next = hr.read_token()?;
    }
    if next != b"contents" {
        return Err(NixiError::general(
            "expected 'contents' in NAR regular node",
        ));
    }
    hw.write_token(b"contents")?;

    let content_len = hr.read_u64_le()?;
    hw.write_u64_le(content_len)?;

    stream_rewrite_bytes(hr, hw, content_len, target_prefix, scratch)?;

    hr.read_padding(content_len)?;
    hw.write_padding(content_len)?;
    hr.expect_token(b")")?;
    hw.write_token(b")")
}

/// Streams `remaining` bytes from `hr` to `hw`, replacing every 10-byte `/nix/store` occurrence
/// with `target_prefix` while carrying a 9-byte sliding overlap across chunk boundaries.
fn stream_rewrite_bytes(
    hr: &mut HashingReader<&mut dyn Read>,
    hw: &mut HashingWriter<&mut dyn Write>,
    mut remaining: u64,
    target_prefix: &[u8; 10],
    buf: &mut [u8],
) -> Result<()> {
    let mut carry_len = 0usize;

    while remaining > 0 {
        let to_read = usize::try_from(remaining.min(STREAM_BUF_SIZE as u64))
            .map_err(|_| NixiError::general("chunk size overflow"))?;
        hr.read_exact_checked(&mut buf[carry_len..carry_len + to_read])?;
        remaining -= to_read as u64;

        let total_len = carry_len + to_read;
        let window = &mut buf[..total_len];

        // Jump directly to candidate '/' bytes so LLVM vectorizes scanning across non-matching spans.
        let mut i = 0usize;
        while i + 10 <= window.len() {
            let search_end = window.len() - 9;
            let Some(rel) = window[i..search_end].iter().position(|&b| b == b'/') else {
                break;
            };
            i += rel;
            if &window[i..i + 10] == NIX_STORE_PREFIX {
                window[i..i + 10].copy_from_slice(target_prefix);
                i += 10;
            } else {
                i += 1;
            }
        }

        // Keep up to 9 trailing bytes as overlap for the next chunk if more data remains.
        if remaining > 0 && total_len > 9 {
            let flush_len = total_len - 9;
            hw.write_all_checked(&window[..flush_len])?;
            buf.copy_within(flush_len..total_len, 0);
            carry_len = 9;
        } else if remaining == 0 {
            hw.write_all_checked(window)?;
            carry_len = 0;
        } else {
            carry_len = total_len;
        }
    }

    if carry_len > 0 {
        hw.write_all_checked(&buf[..carry_len])?;
    }
    Ok(())
}

fn rewrite_symlink(
    hr: &mut HashingReader<&mut dyn Read>,
    hw: &mut HashingWriter<&mut dyn Write>,
    target_prefix: &[u8; 10],
    depth: usize,
) -> Result<()> {
    hr.expect_token(b"target")?;
    hw.write_token(b"target")?;

    let target = hr.read_token()?;
    let rewritten = rewrite_and_validate_symlink_target(&target, target_prefix, depth)?;
    hw.write_token(&rewritten)?;

    hr.expect_token(b")")?;
    hw.write_token(b")")
}

/// Validates and rewrites a NAR symlink target (`specs/01` §5):
/// - Relative targets must remain lexically within the NAR root (no `..` escape above root).
/// - Absolute `/nix/store` targets are rewritten to `target_prefix` and verified to remain
///   lexically strictly within `target_prefix` (no `..` escape outside `/tmp/nXXXX`).
pub fn rewrite_and_validate_symlink_target(
    target: &[u8],
    target_prefix: &[u8; 10],
    depth: usize,
) -> Result<Vec<u8>> {
    if target.is_empty() || target.contains(&0) {
        return Err(NixiError::general(
            "invalid empty or NUL NAR symlink target",
        ));
    }

    if target[0] != b'/' {
        // Relative symlink: depth 0 is the NAR root itself; entries inside root dir have depth >= 1.
        // Parent directory of the symlink is at level `depth.saturating_sub(1)`.
        let mut level: isize = isize::try_from(depth.saturating_sub(1))
            .map_err(|_| NixiError::general("symlink depth overflow"))?;
        for comp in target.split(|&b| b == b'/') {
            match comp {
                b"" | b"." => {}
                b".." => {
                    level -= 1;
                    if level < 0 {
                        return Err(NixiError::general(format!(
                            "NAR relative symlink escapes archive root: '{}'",
                            String::from_utf8_lossy(target)
                        )));
                    }
                }
                _ => level += 1,
            }
        }
        return Ok(target.to_vec());
    }

    // Absolute symlink: if it targets /nix/store or /nix/store/..., rewrite prefix and verify containment.
    if target == NIX_STORE_PREFIX || target.starts_with(b"/nix/store/") {
        let mut rewritten = Vec::with_capacity(target.len());
        rewritten.extend_from_slice(target_prefix);
        rewritten.extend_from_slice(&target[10..]);

        // Lexically normalize to ensure `..` cannot escape `target_prefix`.
        let mut normalized: Vec<&[u8]> = Vec::new();
        for comp in rewritten.split(|&b| b == b'/') {
            match comp {
                b"" | b"." => {}
                b".." => {
                    if normalized.pop().is_none() {
                        return Err(NixiError::general("NAR symlink escapes root"));
                    }
                }
                c => normalized.push(c),
            }
        }
        let prefix_parts: Vec<&[u8]> = target_prefix
            .split(|&b| b == b'/')
            .filter(|c| !c.is_empty())
            .collect();
        if normalized.len() < prefix_parts.len()
            || normalized[..prefix_parts.len()] != prefix_parts[..]
        {
            return Err(NixiError::general(format!(
                "NAR absolute symlink escapes rewritten store prefix: '{}'",
                String::from_utf8_lossy(target)
            )));
        }
        return Ok(rewritten);
    }

    Ok(target.to_vec())
}

fn rewrite_directory(
    hr: &mut HashingReader<&mut dyn Read>,
    hw: &mut HashingWriter<&mut dyn Write>,
    target_prefix: &[u8; 10],
    scratch: &mut [u8],
    depth: usize,
) -> Result<()> {
    let mut prev_name: Option<Vec<u8>> = None;
    loop {
        let tok = hr.read_token()?;
        if tok == b")" {
            hw.write_token(b")")?;
            return Ok(());
        }
        if tok != b"entry" {
            return Err(NixiError::general(
                "expected 'entry' or ')' in NAR directory node",
            ));
        }
        hw.write_token(b"entry")?;
        hr.expect_token(b"(")?;
        hw.write_token(b"(")?;
        hr.expect_token(b"name")?;
        hw.write_token(b"name")?;

        let name = hr.read_token()?;
        validate_entry_name(&name, prev_name.as_deref())?;
        hw.write_token(&name)?;
        prev_name = Some(name);

        hr.expect_token(b"node")?;
        hw.write_token(b"node")?;
        rewrite_node(hr, hw, target_prefix, scratch, depth + 1)?;

        hr.expect_token(b")")?;
        hw.write_token(b")")?;
    }
}

fn validate_entry_name(name: &[u8], prev_name: Option<&[u8]>) -> Result<()> {
    if name.is_empty() || name == b"." || name == b".." || name.contains(&b'/') || name.contains(&0)
    {
        return Err(NixiError::general(format!(
            "invalid NAR directory entry name '{}'",
            String::from_utf8_lossy(name)
        )));
    }
    if let Some(prev) = prev_name
        && name <= prev
    {
        return Err(NixiError::general(
            "NAR directory entries are not strictly sorted",
        ));
    }
    Ok(())
}

/// Helper for constructing valid NAR archives (used in tests and fixtures).
pub struct NarBuilder {
    buf: Vec<u8>,
}

impl NarBuilder {
    /// Writes a single regular file NAR.
    #[must_use]
    pub fn single_regular(executable: bool, contents: &[u8]) -> Vec<u8> {
        let mut b = Self { buf: Vec::new() };
        b.token(b"nix-archive-1");
        b.regular_node(executable, contents);
        b.buf
    }

    /// Writes a directory NAR with `(name, NarEntry)` pairs (caller must provide sorted names).
    #[must_use]
    pub fn directory(entries: &[(&[u8], NarTestEntry<'_>)]) -> Vec<u8> {
        let mut b = Self { buf: Vec::new() };
        b.token(b"nix-archive-1");
        b.dir_node(entries);
        b.buf
    }

    fn token(&mut self, bytes: &[u8]) {
        self.buf
            .extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        self.buf.extend_from_slice(bytes);
        let pad = padding_len(bytes.len() as u64);
        self.buf.extend_from_slice(&[0u8; 8][..pad]);
    }

    fn regular_node(&mut self, executable: bool, contents: &[u8]) {
        self.token(b"(");
        self.token(b"type");
        self.token(b"regular");
        if executable {
            self.token(b"executable");
            self.token(b"");
        }
        self.token(b"contents");
        self.token(contents);
        self.token(b")");
    }

    fn symlink_node(&mut self, target: &[u8]) {
        self.token(b"(");
        self.token(b"type");
        self.token(b"symlink");
        self.token(b"target");
        self.token(target);
        self.token(b")");
    }

    fn dir_node(&mut self, entries: &[(&[u8], NarTestEntry<'_>)]) {
        self.token(b"(");
        self.token(b"type");
        self.token(b"directory");
        for (name, entry) in entries {
            self.token(b"entry");
            self.token(b"(");
            self.token(b"name");
            self.token(name);
            self.token(b"node");
            match entry {
                NarTestEntry::Regular {
                    executable,
                    contents,
                } => self.regular_node(*executable, contents),
                NarTestEntry::Symlink(target) => self.symlink_node(target),
                NarTestEntry::Directory(sub) => self.dir_node(sub),
            }
            self.token(b")");
        }
        self.token(b")");
    }
}

/// Entry descriptor for `NarBuilder::directory`.
pub enum NarTestEntry<'a> {
    Regular {
        executable: bool,
        contents: &'a [u8],
    },
    Symlink(&'a [u8]),
    Directory(&'a [(&'a [u8], NarTestEntry<'a>)]),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrites_prefix_split_across_chunk_boundary() {
        // Place "/nix/store" right across the 64 KiB boundary so sliding overlap is exercised.
        let mut payload = vec![b'A'; STREAM_BUF_SIZE - 4];
        payload.extend_from_slice(b"/nix/store/00000000000000000000000000000000-hello/bin/hello");
        payload.extend_from_slice(&[b'B'; 128]);

        let nar = NarBuilder::single_regular(true, &payload);
        let mut out = Vec::new();
        let stats =
            rewrite_nar_stream(nar.as_slice(), &mut out, b"/tmp/nAbCd", 1024 * 1024).unwrap();

        assert_eq!(stats.orig_size, nar.len() as u64);
        assert_eq!(stats.rewritten_size, out.len() as u64);
        assert_eq!(nar.len(), out.len());
        assert_ne!(stats.orig_sha256, stats.rewritten_sha256);
        assert!(
            out.windows(10).all(|w| w != b"/nix/store"),
            "rewritten NAR must not retain /nix/store"
        );
        assert!(
            out.windows(16).any(|w| w == b"/tmp/nAbCd/00000"),
            "rewritten NAR must contain /tmp/nAbCd/00000"
        );
    }

    #[test]
    fn validates_relative_and_absolute_symlinks() {
        let valid_dir = NarBuilder::directory(&[
            (
                b"bin",
                NarTestEntry::Directory(&[
                    (b"abs", NarTestEntry::Symlink(b"/nix/store/abc-foo/bin/foo")),
                    (b"rel", NarTestEntry::Symlink(b"../lib/foo.so")),
                ]),
            ),
            (
                b"lib",
                NarTestEntry::Directory(&[(
                    b"foo.so",
                    NarTestEntry::Regular {
                        executable: false,
                        contents: b"elf:/nix/store/abc-foo",
                    },
                )]),
            ),
        ]);
        let mut out = Vec::new();
        rewrite_nar_stream(valid_dir.as_slice(), &mut out, b"/tmp/n9zA1", 1024 * 1024).unwrap();
        assert!(out.windows(18).any(|w| w == b"/tmp/n9zA1/abc-foo"));

        // Relative escape above NAR root must be rejected.
        let escape_rel =
            NarBuilder::directory(&[(b"bad", NarTestEntry::Symlink(b"../../etc/passwd"))]);
        assert!(
            rewrite_nar_stream(
                escape_rel.as_slice(),
                &mut Vec::new(),
                b"/tmp/n9zA1",
                1024 * 1024
            )
            .is_err()
        );

        // Absolute /nix/store symlink escaping via `..` must be rejected.
        let escape_abs = NarBuilder::directory(&[(
            b"bad",
            NarTestEntry::Symlink(b"/nix/store/../../../etc/passwd"),
        )]);
        assert!(
            rewrite_nar_stream(
                escape_abs.as_slice(),
                &mut Vec::new(),
                b"/tmp/n9zA1",
                1024 * 1024
            )
            .is_err()
        );
    }

    #[test]
    fn rewrites_prefix_at_every_chunk_boundary_offset() {
        let target = b"/tmp/n1234";
        for offset in 1..=10 {
            let mut payload = vec![b'x'; STREAM_BUF_SIZE - offset];
            payload.extend_from_slice(
                b"/nix/store/00000000000000000000000000000000-split-test/bin/tool",
            );
            payload.extend_from_slice(b"tail/nix/store/11111111111111111111111111111111-end");

            let nar = NarBuilder::single_regular(false, &payload);
            let mut out = Vec::new();
            let stats = rewrite_nar_stream(nar.as_slice(), &mut out, target, 1024 * 1024).unwrap();

            assert_eq!(stats.orig_size, nar.len() as u64);
            assert_eq!(stats.rewritten_size, out.len() as u64);
            assert!(
                out.windows(10).all(|w| w != b"/nix/store"),
                "offset={offset} left /nix/store unrewritten"
            );
            assert!(
                out.windows(20).any(|w| w == b"/tmp/n1234/000000000"),
                "offset={offset} missing first rewritten store path"
            );
            assert!(
                out.windows(20).any(|w| w == b"/tmp/n1234/111111111"),
                "offset={offset} missing second rewritten store path"
            );
        }
    }

    #[test]
    fn rejects_non_zero_padding_and_unsorted_directory_entries() {
        // Regular file with 3-byte contents has 5 padding bytes; corrupting one must fail.
        let mut nar = NarBuilder::single_regular(false, b"abc");
        let last_non_close = nar.len() - 16 - 1; // padding byte right before final `)` token
        nar[last_non_close] = 0x01;
        assert!(
            rewrite_nar_stream(nar.as_slice(), &mut Vec::new(), b"/tmp/n1234", 1024 * 1024)
                .is_err()
        );

        // Unsorted directory entries must be rejected.
        let unsorted = NarBuilder::directory(&[
            (
                b"z_file",
                NarTestEntry::Regular {
                    executable: false,
                    contents: b"1",
                },
            ),
            (
                b"a_file",
                NarTestEntry::Regular {
                    executable: false,
                    contents: b"2",
                },
            ),
        ]);
        assert!(
            rewrite_nar_stream(
                unsorted.as_slice(),
                &mut Vec::new(),
                b"/tmp/n1234",
                1024 * 1024
            )
            .is_err()
        );
    }
}
