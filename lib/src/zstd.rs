// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! A look at the literals of a zstd frame before it is decoded.
//!
//! No block of a frame may decode to more than the frame's window or 128 KiB,
//! whichever is smaller (RFC 8878, `Block_Maximum_Size`). The `ruzstd` crate
//! holds the sequences of a compressed block and the other kinds of block to
//! that, but not the literals.

/// `ZSTD_BLOCKSIZE_MAX`.
const BLOCK_MAX: u64 = 128 * 1024;

/// Whether no compressed block of `frame`, whose window is `window` bytes,
/// has more literals than a block may decode to (`ZSTD_decodeLiteralsBlock`).
/// Looks at the block headers and at nothing else, and stops where the frame
/// is cut short: refusing that, and anything else that is wrong with it, is
/// the decoder's part.
pub fn literals_fit(frame: &[u8], window: u64) -> bool {
    let limit = window.min(BLOCK_MAX);
    let Some(&descriptor) = frame.get(4) else {
        return true;
    };
    // The frame header (RFC 8878 section 3.1.1.1).
    let single_segment = descriptor & 0x20 != 0;
    let content_size = match descriptor >> 6 {
        0 => usize::from(single_segment),
        1 => 2,
        2 => 4,
        _ => 8,
    };
    let mut at = 5
        + usize::from(!single_segment)
        + [0usize, 1, 2, 4][usize::from(descriptor & 3)]
        + content_size;
    while let Some(&[a, b, c]) = frame.get(at..at + 3) {
        // The block header (section 3.1.1.2).
        let header = u32::from_le_bytes([a, b, c, 0]);
        let kind = (header >> 1) & 3;
        at += 3;
        if kind == 2 && literals(&frame[at..]) > limit {
            return false;
        }
        if header & 1 != 0 {
            break;
        }
        // A repeated byte is there once.
        at += if kind == 1 { 1 } else { (header >> 3) as usize };
    }
    true
}

/// `Regenerated_Size` of the literals section that `block` begins with
/// (section 3.1.1.3.1.1).
fn literals(block: &[u8]) -> u64 {
    let mut bytes = [0u8; 4];
    for (to, from) in bytes.iter_mut().take(3).zip(block) {
        *to = *from;
    }
    let header = u32::from_le_bytes(bytes);
    let size = match ((header & 3) < 2, (header >> 2) & 3) {
        // As they are, or one repeated byte.
        (true, 0 | 2) => (header >> 3) & 0x1F,
        (true, 1) => (header >> 4) & 0xFFF,
        (true, _) => (header >> 4) & 0xF_FFFF,
        // Huffman coded.
        (false, 0 | 1) => (header >> 4) & 0x3FF,
        (false, 2) => (header >> 4) & 0x3FFF,
        (false, _) => (header >> 4) & 0x3_FFFF,
    };
    u64::from(size)
}
