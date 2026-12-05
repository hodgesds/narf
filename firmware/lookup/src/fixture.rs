//! Test-vector builders, shared by this crate's host tests and the kernel
//! tests in `narf-firmware` and `narf-drivers-gpu`. Nothing in the loader
//! calls them.
//!
//! The frames built here use only Raw and RLE blocks (RFC 8878 §3.1.1.2.2),
//! which any conforming decoder accepts. Frames with compressed blocks come
//! from the reference `zstd` CLI: see `fixtures/gen.py`.

use alloc::vec::Vec;

use crate::xxh64;

const WORDS: [&[u8]; 16] = [
    b"narf",
    b"firmware",
    b"phoenix",
    b"psp",
    b"dmcub",
    b"gfx",
    b"0x",
    b"ring",
    b"\n",
    b" ",
    b"toc",
    b"mes",
    b"vcn",
    b"sdma",
    b"rlc",
    b"imu",
];

/// Deterministic, compressible, non-trivial bytes: the generator behind the
/// committed `.zst` fixtures (`fixtures/gen.py` is the same algorithm).
pub fn synthetic(len: usize, seed: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 8);
    let mut state = seed;
    while out.len() < len {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let r = state >> 16;
        if r & 31 == 0 {
            out.push(r as u8);
        } else {
            out.extend_from_slice(WORDS[(r & 15) as usize]);
        }
    }
    out.truncate(len);
    out
}

fn header(content_size: u64, checksum: bool) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&crate::zstd::MAGIC.to_le_bytes());
    // Single segment, so the window is the content size and no
    // Window_Descriptor follows.
    let check = if checksum { 0x04 } else { 0 };
    if content_size < 256 {
        out.push(0x20 | check);
        out.push(content_size as u8);
    } else if content_size < 65_536 + 256 {
        out.push(0x60 | check);
        out.extend_from_slice(&((content_size - 256) as u16).to_le_bytes());
    } else if content_size <= u64::from(u32::MAX) {
        out.push(0xA0 | check);
        out.extend_from_slice(&(content_size as u32).to_le_bytes());
    } else {
        out.push(0xE0 | check);
        out.extend_from_slice(&content_size.to_le_bytes());
    }
    out
}

fn block_header(last: bool, kind: u32, size: usize) -> [u8; 3] {
    let word = u32::from(last) | (kind << 1) | ((size as u32) << 3);
    let bytes = word.to_le_bytes();
    [bytes[0], bytes[1], bytes[2]]
}

/// A single-segment frame holding `payload` in Raw blocks, with the
/// content size declared and a content checksum.
pub fn stored_frame(payload: &[u8]) -> Vec<u8> {
    let mut out = header(payload.len() as u64, true);
    // Block_Maximum_Size: min(window = content size, 128 KiB).
    let mut chunks = payload.chunks(128 * 1024).peekable();
    if chunks.peek().is_none() {
        out.extend_from_slice(&block_header(true, 0, 0));
    }
    while let Some(chunk) = chunks.next() {
        out.extend_from_slice(&block_header(chunks.peek().is_none(), 0, chunk.len()));
        out.extend_from_slice(chunk);
    }
    out.extend_from_slice(&(xxh64(payload, 0) as u32).to_le_bytes());
    out
}

/// A single-segment frame that declares `declared` content bytes but holds
/// one RLE block of `actual` copies of `byte`, without a checksum. With
/// `declared == actual` it is a valid frame; otherwise it lies about its size.
pub fn rle_frame(declared: u64, byte: u8, actual: usize) -> Vec<u8> {
    let mut out = header(declared, false);
    out.extend_from_slice(&block_header(true, 1, actual));
    out.push(byte);
    out
}

/// A skippable frame (RFC 8878 §3.1.2) carrying `len` zero bytes.
pub fn skippable_frame(len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0x184D_2A53u32.to_le_bytes());
    out.extend_from_slice(&(len as u32).to_le_bytes());
    out.resize(out.len() + len, 0);
    out
}
