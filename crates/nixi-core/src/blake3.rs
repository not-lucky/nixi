//! Pure-Rust BLAKE3 hash function for deterministic 10-byte `/tmp/nXXXX` slot derivation (`specs/03` §4).
//!
//! Implements the full BLAKE3 specification (single-chunk and multi-chunk `>1024` bytes) with zero
//! external dependencies and zero `unsafe` code.

const IV: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];

const MSG_PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

const CHUNK_START: u32 = 1 << 0;
const CHUNK_END: u32 = 1 << 1;
const PARENT: u32 = 1 << 2;
const ROOT: u32 = 1 << 3;

const BLOCK_LEN: usize = 64;
const CHUNK_LEN: usize = 1024;

#[inline]
fn g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}

fn round(state: &mut [u32; 16], m: &[u32; 16]) {
    g(state, 0, 4, 8, 12, m[0], m[1]);
    g(state, 1, 5, 9, 13, m[2], m[3]);
    g(state, 2, 6, 10, 14, m[4], m[5]);
    g(state, 3, 7, 11, 15, m[6], m[7]);
    g(state, 0, 5, 10, 15, m[8], m[9]);
    g(state, 1, 6, 11, 12, m[10], m[11]);
    g(state, 2, 7, 8, 13, m[12], m[13]);
    g(state, 3, 4, 9, 14, m[14], m[15]);
}

fn permute(m: &mut [u32; 16]) {
    let mut permuted = [0u32; 16];
    for i in 0..16 {
        permuted[i] = m[MSG_PERMUTATION[i]];
    }
    *m = permuted;
}

fn compress(
    cv: &[u32; 8],
    block_words: &[u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 16] {
    let mut state = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        IV[0],
        IV[1],
        IV[2],
        IV[3],
        counter as u32,
        (counter >> 32) as u32,
        block_len,
        flags,
    ];
    let mut block = *block_words;
    round(&mut state, &block);
    permute(&mut block);
    round(&mut state, &block);
    permute(&mut block);
    round(&mut state, &block);
    permute(&mut block);
    round(&mut state, &block);
    permute(&mut block);
    round(&mut state, &block);
    permute(&mut block);
    round(&mut state, &block);
    permute(&mut block);
    round(&mut state, &block);

    for i in 0..8 {
        state[i] ^= state[i + 8];
        state[i + 8] ^= cv[i];
    }
    state
}

fn first_8_words(out: [u32; 16]) -> [u32; 8] {
    [
        out[0], out[1], out[2], out[3], out[4], out[5], out[6], out[7],
    ]
}

fn words_from_le_bytes(block: &[u8; 64]) -> [u32; 16] {
    let mut out = [0u32; 16];
    for (i, slot) in out.iter_mut().enumerate() {
        let o = i * 4;
        *slot = u32::from_le_bytes([block[o], block[o + 1], block[o + 2], block[o + 3]]);
    }
    out
}

struct Output {
    input_cv: [u32; 8],
    block_words: [u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
}

impl Output {
    fn chaining_value(&self) -> [u32; 8] {
        first_8_words(compress(
            &self.input_cv,
            &self.block_words,
            self.counter,
            self.block_len,
            self.flags,
        ))
    }

    fn root_hash(&self) -> [u8; 32] {
        let words = compress(
            &self.input_cv,
            &self.block_words,
            0,
            self.block_len,
            self.flags | ROOT,
        );
        let mut out = [0u8; 32];
        for i in 0..8 {
            out[i * 4..i * 4 + 4].copy_from_slice(&words[i].to_le_bytes());
        }
        out
    }
}

fn parent_output(left_cv: [u32; 8], right_cv: [u32; 8]) -> Output {
    let mut block_words = [0u32; 16];
    block_words[..8].copy_from_slice(&left_cv);
    block_words[8..].copy_from_slice(&right_cv);
    Output {
        input_cv: IV,
        block_words,
        counter: 0,
        block_len: BLOCK_LEN as u32,
        flags: PARENT,
    }
}

fn chunk_output(chunk: &[u8], chunk_counter: u64) -> Output {
    let mut cv = IV;
    if chunk.is_empty() {
        return Output {
            input_cv: cv,
            block_words: [0u32; 16],
            counter: chunk_counter,
            block_len: 0,
            flags: CHUNK_START | CHUNK_END,
        };
    }

    let num_blocks = chunk.len().div_ceil(BLOCK_LEN);
    let mut pos = 0;
    for blk_idx in 0..num_blocks {
        let end = (pos + BLOCK_LEN).min(chunk.len());
        let slice = &chunk[pos..end];
        let mut block = [0u8; BLOCK_LEN];
        block[..slice.len()].copy_from_slice(slice);
        let words = words_from_le_bytes(&block);

        let mut flags = 0;
        if blk_idx == 0 {
            flags |= CHUNK_START;
        }
        if blk_idx + 1 == num_blocks {
            flags |= CHUNK_END;
            return Output {
                input_cv: cv,
                block_words: words,
                counter: chunk_counter,
                block_len: slice.len() as u32,
                flags,
            };
        }
        cv = first_8_words(compress(
            &cv,
            &words,
            chunk_counter,
            BLOCK_LEN as u32,
            flags,
        ));
        pos = end;
    }

    // Unreachable because `chunk` is non-empty (`num_blocks >= 1`).
    Output {
        input_cv: cv,
        block_words: [0u32; 16],
        counter: chunk_counter,
        block_len: 0,
        flags: CHUNK_START | CHUNK_END,
    }
}

/// Computes the standard 32-byte BLAKE3 digest of `input`.
#[must_use]
pub fn hash(input: &[u8]) -> [u8; 32] {
    if input.len() <= CHUNK_LEN {
        return chunk_output(input, 0).root_hash();
    }

    let mut cv_stack: Vec<[u32; 8]> = Vec::new();
    let mut chunk_counter: u64 = 0;
    let mut pos = 0;

    while input.len() - pos > CHUNK_LEN {
        let out = chunk_output(&input[pos..pos + CHUNK_LEN], chunk_counter);
        let mut new_cv = out.chaining_value();
        chunk_counter += 1;
        let mut total_chunks = chunk_counter;
        while total_chunks & 1 == 0 {
            if let Some(left) = cv_stack.pop() {
                new_cv = parent_output(left, new_cv).chaining_value();
            }
            total_chunks >>= 1;
        }
        cv_stack.push(new_cv);
        pos += CHUNK_LEN;
    }

    let mut out = chunk_output(&input[pos..], chunk_counter);
    while let Some(left) = cv_stack.pop() {
        out = parent_output(left, out.chaining_value());
    }
    out.root_hash()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nixbase32::hex_encode;

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    #[test]
    fn matches_official_blake3_test_vectors() {
        // Official BLAKE3 test vectors from https://github.com/BLAKE3-team/BLAKE3/blob/master/test_vectors/test_vectors.json
        assert_eq!(
            hex_encode(&hash(&pattern(0))),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
        assert_eq!(
            hex_encode(&hash(&pattern(64))),
            "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98"
        );
        assert_eq!(
            hex_encode(&hash(&pattern(1024))),
            "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7"
        );
        // Multi-chunk (>1024 bytes): 2048 bytes and 3072 bytes (3 chunks)
        assert_eq!(
            hex_encode(&hash(&pattern(2048))),
            "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a"
        );
        assert_eq!(
            hex_encode(&hash(&pattern(3072))),
            "b98cb0ff3623be03326b373de6b9095218513e64f1ee2edd2525c7ad1e5cffd2"
        );
    }
}
