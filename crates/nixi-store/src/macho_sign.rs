//! In-process Mach-O 64-bit & Fat/Universal `CS_ADHOC` code signer and verifier (`specs/05` §2).
//!
//! Computes valid Apple `CS_SUPERBLOB` + `CS_CODEDIRECTORY` (version `0x20400`, SHA-256, 4 KiB
//! code pages, `CS_ADHOC`) without invoking `/usr/bin/codesign`, and provides atomic sibling-temp
//! `rename(2)` writing to allocate a fresh XNU `vnode` so AMFI never kills rewritten binaries.

use std::path::Path;

use nixi_core::error::{NixiError, Result};
use nixi_platform::fs::atomic_write_file;
use sha2::{Digest, Sha256};

const MH_MAGIC_64: u32 = 0xfeed_facf;
const FAT_MAGIC: u32 = 0xcafe_babe;
const LC_SEGMENT_64: u32 = 0x19;
const LC_CODE_SIGNATURE: u32 = 0x1d;
const MH_EXECUTE: u32 = 0x2;

const CSMAGIC_EMBEDDED_SIGNATURE: u32 = 0xfade_0cc0;
const CSMAGIC_CODEDIRECTORY: u32 = 0xfade_0c02;
const CSSLOT_CODEDIRECTORY: u32 = 0;
const CS_ADHOC: u32 = 0x0002;
const CS_HASHTYPE_SHA256: u8 = 2;
const CS_EXECSEG_MAIN_BINARY: u64 = 0x1;
const PAGE_SHIFT: u8 = 12; // 4096 bytes
const PAGE_SIZE: usize = 1 << PAGE_SHIFT;
const ARM64_VM_PAGE: u64 = 16 * 1024;
const CD_VERSION: u32 = 0x0002_0400;
const CD_HEADER_SIZE: usize = 88; // version 0x20400 fixed header fields

/// Returns `true` if `bytes` begins with a 64-bit Mach-O (`MH_MAGIC_64`) or Fat (`FAT_MAGIC`) header.
#[must_use]
pub fn is_macho_binary(bytes: &[u8]) -> bool {
    if bytes.len() < 4 {
        return false;
    }
    let le = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let be = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    le == MH_MAGIC_64 || be == FAT_MAGIC
}

/// Ad-hoc signs a single-arch 64-bit Mach-O or Fat/Universal Mach-O binary in memory with
/// SHA-256 4 KiB page hashes (`CS_ADHOC`).
pub fn sign_macho_adhoc(bytes: &[u8], identifier: &str) -> Result<Vec<u8>> {
    if bytes.len() < 8 {
        return Err(NixiError::general("Mach-O input too short"));
    }
    let be = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    if be == FAT_MAGIC {
        return sign_fat_macho_adhoc(bytes, identifier);
    }
    let le = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    if le == MH_MAGIC_64 {
        return sign_macho64_slice(bytes, identifier);
    }
    Err(NixiError::general("unsupported Mach-O magic header"))
}

/// Writes a signed Mach-O binary via sibling temp file + atomic `rename(2)` so XNU allocates
/// a fresh `vnode` and invalidates any cached AMFI code-signature state (`specs/05` §2).
pub fn write_signed_macho_atomic(path: &Path, signed_bytes: &[u8], mode: u32) -> Result<()> {
    atomic_write_file(path, signed_bytes, mode, false).map_err(|e| {
        NixiError::general(format!(
            "failed atomic Mach-O write to '{}': {e}",
            path.display()
        ))
    })
}

/// Verifies every 4 KiB SHA-256 page hash inside a `CS_ADHOC`-signed Mach-O 64-bit or Fat binary.
pub fn verify_macho_adhoc_signature(bytes: &[u8]) -> Result<()> {
    if bytes.len() < 8 {
        return Err(NixiError::security("Mach-O input too short to verify"));
    }
    let be = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    if be == FAT_MAGIC {
        let nfat = read_be_u32(bytes, 4)? as usize;
        if nfat == 0 || nfat > 16 {
            return Err(NixiError::security("invalid Mach-O fat slice count"));
        }
        for i in 0..nfat {
            let off = 8 + i * 20;
            let slice_off = read_be_u32(bytes, off + 8)? as usize;
            let slice_size = read_be_u32(bytes, off + 12)? as usize;
            let end = slice_off
                .checked_add(slice_size)
                .ok_or_else(|| NixiError::security("fat slice range overflow"))?;
            if end > bytes.len() {
                return Err(NixiError::security("fat slice exceeds binary bounds"));
            }
            verify_macho64_slice(&bytes[slice_off..end])?;
        }
        return Ok(());
    }
    verify_macho64_slice(bytes)
}

fn sign_fat_macho_adhoc(bytes: &[u8], identifier: &str) -> Result<Vec<u8>> {
    let nfat = read_be_u32(bytes, 4)? as usize;
    if nfat == 0 || nfat > 16 {
        return Err(NixiError::general("invalid Mach-O fat slice count"));
    }
    let header_end = 8 + nfat * 20;
    if header_end > bytes.len() {
        return Err(NixiError::general("truncated Mach-O fat header"));
    }

    struct FatEntry {
        cputype: u32,
        cpusubtype: u32,
        align: u32,
        signed_slice: Vec<u8>,
    }

    let mut entries = Vec::with_capacity(nfat);
    for i in 0..nfat {
        let off = 8 + i * 20;
        let cputype = read_be_u32(bytes, off)?;
        let cpusubtype = read_be_u32(bytes, off + 4)?;
        let slice_off = read_be_u32(bytes, off + 8)? as usize;
        let slice_size = read_be_u32(bytes, off + 12)? as usize;
        let align = read_be_u32(bytes, off + 16)?.min(16);
        let end = slice_off
            .checked_add(slice_size)
            .ok_or_else(|| NixiError::general("fat slice offset overflow"))?;
        if end > bytes.len() {
            return Err(NixiError::general("fat slice out of bounds"));
        }
        let signed_slice = sign_macho64_slice(&bytes[slice_off..end], identifier)?;
        entries.push(FatEntry {
            cputype,
            cpusubtype,
            align,
            signed_slice,
        });
    }

    let mut out = vec![0u8; header_end];
    out[0..4].copy_from_slice(&FAT_MAGIC.to_be_bytes());
    out[4..8].copy_from_slice(&(nfat as u32).to_be_bytes());

    for (i, entry) in entries.iter().enumerate() {
        let align_bytes = 1usize << entry.align;
        let aligned_off = align_up(out.len(), align_bytes);
        out.resize(aligned_off, 0);
        out.extend_from_slice(&entry.signed_slice);

        let hdr_off = 8 + i * 20;
        out[hdr_off..hdr_off + 4].copy_from_slice(&entry.cputype.to_be_bytes());
        out[hdr_off + 4..hdr_off + 8].copy_from_slice(&entry.cpusubtype.to_be_bytes());
        out[hdr_off + 8..hdr_off + 12].copy_from_slice(&(aligned_off as u32).to_be_bytes());
        out[hdr_off + 12..hdr_off + 16]
            .copy_from_slice(&(entry.signed_slice.len() as u32).to_be_bytes());
        out[hdr_off + 16..hdr_off + 20].copy_from_slice(&entry.align.to_be_bytes());
    }

    Ok(out)
}

fn sign_macho64_slice(slice: &[u8], identifier: &str) -> Result<Vec<u8>> {
    if slice.len() < 32 {
        return Err(NixiError::general("Mach-O 64-bit header truncated"));
    }
    let magic = read_le_u32(slice, 0)?;
    if magic != MH_MAGIC_64 {
        return Err(NixiError::general("expected 64-bit little-endian Mach-O"));
    }
    let filetype = read_le_u32(slice, 12)?;
    let ncmds = read_le_u32(slice, 16)? as usize;
    let sizeofcmds = read_le_u32(slice, 20)? as usize;
    let cmds_end = 32usize
        .checked_add(sizeofcmds)
        .ok_or_else(|| NixiError::general("Mach-O sizeofcmds overflow"))?;
    if cmds_end > slice.len() {
        return Err(NixiError::general("Mach-O load commands exceed file size"));
    }

    let mut linkedit_cmd_off: Option<usize> = None;
    let mut linkedit_fileoff: u64 = 0;
    let mut text_fileoff: u64 = 0;
    let mut text_filesize: u64 = 0;
    let mut sig_cmd_off: Option<usize> = None;
    let mut existing_sig_off: Option<usize> = None;
    let mut earliest_data_off: usize = slice.len();

    let mut pos = 32usize;
    for _ in 0..ncmds {
        if pos + 8 > cmds_end {
            return Err(NixiError::general("truncated Mach-O load command"));
        }
        let cmd = read_le_u32(slice, pos)?;
        let cmdsize = read_le_u32(slice, pos + 4)? as usize;
        if cmdsize < 8 || pos + cmdsize > cmds_end {
            return Err(NixiError::general("invalid Mach-O load command size"));
        }

        if cmd == LC_SEGMENT_64 && cmdsize >= 72 {
            let segname = &slice[pos + 8..pos + 24];
            let fileoff = read_le_u64(slice, pos + 40)?;
            let filesize = read_le_u64(slice, pos + 48)?;
            let nsects = read_le_u32(slice, pos + 64)? as usize;
            if segname.starts_with(b"__LINKEDIT\0") {
                linkedit_cmd_off = Some(pos);
                linkedit_fileoff = fileoff;
            } else if segname.starts_with(b"__TEXT\0") {
                text_fileoff = fileoff;
                text_filesize = filesize;
            }
            // Track earliest section file offset to ensure header padding when adding LC_CODE_SIGNATURE.
            for s in 0..nsects {
                let soff = pos + 72 + s * 80;
                if soff + 52 <= pos + cmdsize {
                    let sect_fileoff = read_le_u32(slice, soff + 48)? as usize;
                    if sect_fileoff > 0 && sect_fileoff < earliest_data_off {
                        earliest_data_off = sect_fileoff;
                    }
                }
            }
        } else if cmd == LC_CODE_SIGNATURE && cmdsize >= 16 {
            sig_cmd_off = Some(pos);
            existing_sig_off = Some(read_le_u32(slice, pos + 8)? as usize);
        }

        pos += cmdsize;
    }

    let code_limit = match existing_sig_off {
        Some(off) if off >= cmds_end && off <= slice.len() => align_up(off, 16),
        _ => align_up(slice.len(), 16),
    };

    let mut out = slice[..code_limit.min(slice.len())].to_vec();
    out.resize(code_limit, 0);

    // Ensure LC_CODE_SIGNATURE exists (update in place or append into header padding).
    let sig_lc_pos = if let Some(off) = sig_cmd_off {
        off
    } else {
        if cmds_end + 16 > earliest_data_off || cmds_end + 16 > out.len() {
            return Err(NixiError::general(
                "insufficient Mach-O header padding to insert LC_CODE_SIGNATURE",
            ));
        }
        out[16..20].copy_from_slice(&((ncmds as u32) + 1).to_le_bytes());
        out[20..24].copy_from_slice(&((sizeofcmds as u32) + 16).to_le_bytes());
        out[cmds_end..cmds_end + 4].copy_from_slice(&LC_CODE_SIGNATURE.to_le_bytes());
        out[cmds_end + 4..cmds_end + 8].copy_from_slice(&16u32.to_le_bytes());
        cmds_end
    };

    // Pre-compute SuperBlob size so we can patch LC_CODE_SIGNATURE and __LINKEDIT BEFORE hashing!
    let ident_bytes = format!("{identifier}\0").into_bytes();
    let n_code_slots = code_limit.div_ceil(PAGE_SIZE);
    let cd_len = CD_HEADER_SIZE + ident_bytes.len() + n_code_slots * 32;
    let superblob_len = 12 + 8 + cd_len;

    out[sig_lc_pos + 8..sig_lc_pos + 12].copy_from_slice(&(code_limit as u32).to_le_bytes());
    out[sig_lc_pos + 12..sig_lc_pos + 16].copy_from_slice(&(superblob_len as u32).to_le_bytes());

    if let Some(le_pos) = linkedit_cmd_off {
        let new_file_end = (code_limit + superblob_len) as u64;
        let new_filesize = new_file_end.saturating_sub(linkedit_fileoff);
        let new_vmsize = align_up_u64(new_filesize, ARM64_VM_PAGE);
        out[le_pos + 32..le_pos + 40].copy_from_slice(&new_vmsize.to_le_bytes());
        out[le_pos + 48..le_pos + 56].copy_from_slice(&new_filesize.to_le_bytes());
    }

    // Hash every 4 KiB page over the finalized pre-signature bytes [0..code_limit].
    let exec_flags = if filetype == MH_EXECUTE {
        CS_EXECSEG_MAIN_BINARY
    } else {
        0
    };
    let superblob = build_superblob(
        &out[..code_limit],
        &ident_bytes,
        text_fileoff,
        text_filesize,
        exec_flags,
    );
    debug_assert_eq!(superblob.len(), superblob_len);

    out.extend_from_slice(&superblob);
    Ok(out)
}

fn build_superblob(
    code_bytes: &[u8],
    ident_nul: &[u8],
    exec_seg_base: u64,
    exec_seg_limit: u64,
    exec_seg_flags: u64,
) -> Vec<u8> {
    let n_code_slots = code_bytes.len().div_ceil(PAGE_SIZE);
    let ident_offset = CD_HEADER_SIZE as u32;
    let hash_offset = (CD_HEADER_SIZE + ident_nul.len()) as u32;
    let cd_len = (CD_HEADER_SIZE + ident_nul.len() + n_code_slots * 32) as u32;
    let total_len = 12 + 8 + cd_len;

    let mut blob = Vec::with_capacity(total_len as usize);
    // CS_SuperBlob (big-endian)
    blob.extend_from_slice(&CSMAGIC_EMBEDDED_SIGNATURE.to_be_bytes());
    blob.extend_from_slice(&total_len.to_be_bytes());
    blob.extend_from_slice(&1u32.to_be_bytes()); // count = 1
    // CS_BlobIndex
    blob.extend_from_slice(&CSSLOT_CODEDIRECTORY.to_be_bytes());
    blob.extend_from_slice(&20u32.to_be_bytes()); // offset = 20

    // CS_CodeDirectory (version 0x20400, 88 bytes fixed header)
    blob.extend_from_slice(&CSMAGIC_CODEDIRECTORY.to_be_bytes()); // 0..4
    blob.extend_from_slice(&cd_len.to_be_bytes()); // 4..8
    blob.extend_from_slice(&CD_VERSION.to_be_bytes()); // 8..12
    blob.extend_from_slice(&CS_ADHOC.to_be_bytes()); // 12..16
    blob.extend_from_slice(&hash_offset.to_be_bytes()); // 16..20
    blob.extend_from_slice(&ident_offset.to_be_bytes()); // 20..24
    blob.extend_from_slice(&0u32.to_be_bytes()); // 24..28 nSpecialSlots
    blob.extend_from_slice(&(n_code_slots as u32).to_be_bytes()); // 28..32 nCodeSlots
    blob.extend_from_slice(&(code_bytes.len() as u32).to_be_bytes()); // 32..36 codeLimit
    blob.push(32); // 36 hashSize (SHA-256)
    blob.push(CS_HASHTYPE_SHA256); // 37 hashType
    blob.push(0); // 38 platform
    blob.push(PAGE_SHIFT); // 39 pageSize (log2 = 12)
    blob.extend_from_slice(&0u32.to_be_bytes()); // 40..44 spare2
    blob.extend_from_slice(&0u32.to_be_bytes()); // 44..48 scatterOffset
    blob.extend_from_slice(&0u32.to_be_bytes()); // 48..52 teamOffset
    blob.extend_from_slice(&0u32.to_be_bytes()); // 52..56 spare3
    blob.extend_from_slice(&0u64.to_be_bytes()); // 56..64 codeLimit64
    blob.extend_from_slice(&exec_seg_base.to_be_bytes()); // 64..72
    blob.extend_from_slice(&exec_seg_limit.to_be_bytes()); // 72..80
    blob.extend_from_slice(&exec_seg_flags.to_be_bytes()); // 80..88

    blob.extend_from_slice(ident_nul);
    for page in code_bytes.chunks(PAGE_SIZE) {
        let digest = Sha256::digest(page);
        blob.extend_from_slice(&digest);
    }

    blob
}

fn verify_macho64_slice(slice: &[u8]) -> Result<()> {
    if slice.len() < 32 || read_le_u32(slice, 0)? != MH_MAGIC_64 {
        return Err(NixiError::security("invalid Mach-O 64-bit header"));
    }
    let ncmds = read_le_u32(slice, 16)? as usize;
    let sizeofcmds = read_le_u32(slice, 20)? as usize;
    let cmds_end = 32 + sizeofcmds;
    if cmds_end > slice.len() {
        return Err(NixiError::security("Mach-O load commands truncated"));
    }

    let mut sig_range: Option<(usize, usize)> = None;
    let mut pos = 32usize;
    for _ in 0..ncmds {
        let cmd = read_le_u32(slice, pos)?;
        let cmdsize = read_le_u32(slice, pos + 4)? as usize;
        if cmd == LC_CODE_SIGNATURE && cmdsize >= 16 {
            let off = read_le_u32(slice, pos + 8)? as usize;
            let len = read_le_u32(slice, pos + 12)? as usize;
            sig_range = Some((off, len));
            break;
        }
        pos += cmdsize;
    }

    let (sig_off, sig_len) =
        sig_range.ok_or_else(|| NixiError::security("Mach-O missing LC_CODE_SIGNATURE"))?;
    let sig_end = sig_off
        .checked_add(sig_len)
        .ok_or_else(|| NixiError::security("Mach-O signature range overflow"))?;
    if sig_end > slice.len() {
        return Err(NixiError::security("Mach-O signature extends past EOF"));
    }
    let sb = &slice[sig_off..sig_end];
    if read_be_u32(sb, 0)? != CSMAGIC_EMBEDDED_SIGNATURE {
        return Err(NixiError::security("invalid CS_SUPERBLOB magic"));
    }
    let count = read_be_u32(sb, 8)? as usize;
    let mut cd_off: Option<usize> = None;
    for i in 0..count {
        let idx = 12 + i * 8;
        if read_be_u32(sb, idx)? == CSSLOT_CODEDIRECTORY {
            cd_off = Some(read_be_u32(sb, idx + 4)? as usize);
            break;
        }
    }
    let cd_start = cd_off.ok_or_else(|| NixiError::security("missing CS_CODEDIRECTORY slot"))?;
    if cd_start + CD_HEADER_SIZE > sb.len() {
        return Err(NixiError::security("truncated CS_CODEDIRECTORY"));
    }
    let cd = &sb[cd_start..];
    if read_be_u32(cd, 0)? != CSMAGIC_CODEDIRECTORY {
        return Err(NixiError::security("invalid CS_CODEDIRECTORY magic"));
    }
    let flags = read_be_u32(cd, 12)?;
    if (flags & CS_ADHOC) == 0 {
        return Err(NixiError::security("CodeDirectory missing CS_ADHOC flag"));
    }
    let hash_off = read_be_u32(cd, 16)? as usize;
    let n_code_slots = read_be_u32(cd, 28)? as usize;
    let code_limit = read_be_u32(cd, 32)? as usize;
    if cd[36] != 32 || cd[37] != CS_HASHTYPE_SHA256 || cd[39] != PAGE_SHIFT {
        return Err(NixiError::security(
            "unexpected CodeDirectory hash parameters",
        ));
    }
    if code_limit > sig_off {
        return Err(NixiError::security(
            "CodeDirectory codeLimit exceeds signature offset",
        ));
    }
    let code_bytes = &slice[..code_limit];
    if n_code_slots != code_bytes.len().div_ceil(PAGE_SIZE) {
        return Err(NixiError::security("CodeDirectory slot count mismatch"));
    }
    for (slot_idx, page) in code_bytes.chunks(PAGE_SIZE).enumerate() {
        let h_start = hash_off + slot_idx * 32;
        if h_start + 32 > cd.len() {
            return Err(NixiError::security("CodeDirectory page hashes truncated"));
        }
        let expected = Sha256::digest(page);
        if cd[h_start..h_start + 32] != expected[..] {
            return Err(NixiError::security(format!(
                "Mach-O code page {slot_idx} SHA-256 mismatch"
            )));
        }
    }
    Ok(())
}

const fn align_up(n: usize, align: usize) -> usize {
    (n + align - 1) & !(align - 1)
}

const fn align_up_u64(n: u64, align: u64) -> u64 {
    (n + align - 1) & !(align - 1)
}

fn read_le_u32(b: &[u8], off: usize) -> Result<u32> {
    let s = b
        .get(off..off + 4)
        .ok_or_else(|| NixiError::general("Mach-O u32 read out of bounds"))?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_le_u64(b: &[u8], off: usize) -> Result<u64> {
    let s = b
        .get(off..off + 8)
        .ok_or_else(|| NixiError::general("Mach-O u64 read out of bounds"))?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn read_be_u32(b: &[u8], off: usize) -> Result<u32> {
    let s = b
        .get(off..off + 4)
        .ok_or_else(|| NixiError::general("Mach-O BE u32 read out of bounds"))?;
    Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Constructs a minimal valid 64-bit Mach-O executable with __TEXT and __LINKEDIT segments.
    fn build_synthetic_macho64(payload_len: usize) -> Vec<u8> {
        let total = 4096 + payload_len;
        let mut buf = vec![0u8; total];
        // Mach-O 64-bit header (32 bytes)
        buf[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
        buf[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes()); // CPU_TYPE_ARM64
        buf[12..16].copy_from_slice(&MH_EXECUTE.to_le_bytes());
        buf[16..20].copy_from_slice(&2u32.to_le_bytes()); // ncmds = 2
        buf[20..24].copy_from_slice(&144u32.to_le_bytes()); // 2 * 72

        // LC_SEGMENT_64 __TEXT at offset 32 (72 bytes)
        let t = 32;
        buf[t..t + 4].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
        buf[t + 4..t + 8].copy_from_slice(&72u32.to_le_bytes());
        buf[t + 8..t + 14].copy_from_slice(b"__TEXT");
        buf[t + 32..t + 40].copy_from_slice(&4096u64.to_le_bytes()); // vmsize
        buf[t + 40..t + 48].copy_from_slice(&0u64.to_le_bytes()); // fileoff
        buf[t + 48..t + 56].copy_from_slice(&4096u64.to_le_bytes()); // filesize

        // LC_SEGMENT_64 __LINKEDIT at offset 104 (72 bytes)
        let l = 104;
        buf[l..l + 4].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
        buf[l + 4..l + 8].copy_from_slice(&72u32.to_le_bytes());
        buf[l + 8..l + 18].copy_from_slice(b"__LINKEDIT");
        buf[l + 40..l + 48].copy_from_slice(&4096u64.to_le_bytes()); // fileoff
        buf[l + 48..l + 56].copy_from_slice(&(payload_len as u64).to_le_bytes()); // filesize

        // Embed a simulated rewritten path inside __LINKEDIT
        let marker = b"/tmp/nAbCd/00000000000000000000000000000000-hello";
        buf[4096..4096 + marker.len()].copy_from_slice(marker);
        buf
    }

    #[test]
    fn signs_and_verifies_single_arch_and_fat_macho_binaries() {
        let single = build_synthetic_macho64(2048);
        assert!(is_macho_binary(&single));

        let signed = sign_macho_adhoc(&single, "hello-arm64").unwrap();
        verify_macho_adhoc_signature(&signed).unwrap();

        // Re-signing an already-signed Mach-O must replace LC_CODE_SIGNATURE cleanly.
        let resigned = sign_macho_adhoc(&signed, "hello-arm64").unwrap();
        verify_macho_adhoc_signature(&resigned).unwrap();

        // Tampering a single code byte must fail page-hash verification.
        let mut tampered = signed.clone();
        tampered[4100] ^= 0xFF;
        assert!(verify_macho_adhoc_signature(&tampered).is_err());

        // Build a 2-slice Fat/Universal binary (arm64 + x86_64) and sign both slices.
        let s1 = build_synthetic_macho64(1024);
        let s2 = build_synthetic_macho64(3072);
        let off1 = 4096usize;
        let off2 = align_up(off1 + s1.len(), 4096);
        let mut fat = vec![0u8; off2 + s2.len()];
        fat[0..4].copy_from_slice(&FAT_MAGIC.to_be_bytes());
        fat[4..8].copy_from_slice(&2u32.to_be_bytes());
        // Slice 0: arm64
        fat[8..12].copy_from_slice(&0x0100_000cu32.to_be_bytes());
        fat[16..20].copy_from_slice(&(off1 as u32).to_be_bytes());
        fat[20..24].copy_from_slice(&(s1.len() as u32).to_be_bytes());
        fat[24..28].copy_from_slice(&12u32.to_be_bytes());
        // Slice 1: x86_64
        fat[28..32].copy_from_slice(&0x0100_0007u32.to_be_bytes());
        fat[36..40].copy_from_slice(&(off2 as u32).to_be_bytes());
        fat[40..44].copy_from_slice(&(s2.len() as u32).to_be_bytes());
        fat[44..48].copy_from_slice(&12u32.to_be_bytes());
        fat[off1..off1 + s1.len()].copy_from_slice(&s1);
        fat[off2..off2 + s2.len()].copy_from_slice(&s2);

        let signed_fat = sign_macho_adhoc(&fat, "hello-universal").unwrap();
        verify_macho_adhoc_signature(&signed_fat).unwrap();
    }
}
