// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! exFAT Up-case Table.
//!
//! Clean-room. The up-case table is an array of u16 entries indexed
//! by input UTF-16 code unit; the value at each index is the
//! upper-cased form of that code unit. exFAT requires a per-volume
//! table because the Unicode case folding rules vary by volume
//! creation tool, so on-disk hashes (§7.6.8 NameHash) are only
//! reproducible by reading the volume's own table.
//!
//! References:
//! - exFAT file system specification (Microsoft, 2019),
//!   §7.2 Up-case Table Directory Entry.
//!   §7.2.5.1 RecommendedUpcaseTable — sample uncompressed table
//!   showing the value at each input code unit.
//!   §7.2.5.2 Compression — runs of N "identity" entries can be
//!   replaced by the magic value `0xFFFF` followed by a u16 run
//!   count (the omitted entries map each input → input).
//!   <https://learn.microsoft.com/en-us/windows/win32/fileio/exfat-specification>

use alloc::vec;
use alloc::vec::Vec;

use super::upcase_table::DEFAULT_UPCASE;

/// Longest up-case table stream (§7.2.5): one uncompressed u16 for each of
/// the 0x10000 code units.
pub const MAX_STREAM_BYTES: u64 = 0x10000 * 2;

/// In-memory up-case table — `table[c as usize]` is the upper-case
/// form of code unit `c`. Constructed by decompressing the on-disk
/// stream (§7.2.5.2).
#[derive(Debug, Clone)]
pub struct UpcaseTable {
    table: Vec<u16>,
}

impl UpcaseTable {
    /// `exfat_load_default_upcase_table`: the recommended table, for a volume
    /// whose own is missing or does not verify.
    pub fn recommended() -> Self {
        let mut table = Decoder::new();
        table.feed(DEFAULT_UPCASE.iter().copied());
        table.finish()
    }

    /// The table of a stream as read from the volume, if it verifies (Linux
    /// `exfat_load_upcase_table`): it describes every code unit, and the
    /// §7.2.3 checksum of the bytes that do so is `checksum`. What follows
    /// them is not looked at.
    pub fn load(stream: &[u8], checksum: u32) -> Option<Self> {
        let mut table = Decoder::new();
        let used = table.feed(units(stream)) * 2;
        (table.index >= 0xFFFF && upcase_checksum(&stream[..used]) == checksum)
            .then(|| table.finish())
    }

    /// A table that maps the ASCII letters only.
    pub fn ascii_fallback() -> Self {
        let mut table = vec![0u16; 0x10000];
        for (i, slot) in table.iter_mut().enumerate() {
            *slot = if i < 0x80 && (i as u8).is_ascii_lowercase() {
                (i as u8 - b'a' + b'A') as u16
            } else {
                i as u16
            };
        }
        Self { table }
    }

    /// Decompress the on-disk up-case table per §7.2.5.2. The
    /// stream is a flat run of u16 values; whenever the value
    /// `0xFFFF` appears, the *next* u16 is a run count, and that
    /// many output positions are the identity (input == output).
    /// Returns an in-memory table sized to `0x10000` (one slot per
    /// possible u16 input).
    ///
    /// Verifies nothing: a mount takes a volume's table from
    /// [`Self::load`]. Code units that the stream does not describe map to
    /// themselves.
    pub fn decompress(stream: &[u8]) -> Self {
        let mut table = Decoder::new();
        table.feed(units(stream));
        table.finish()
    }

    /// Upper-case a single UTF-16 code unit via lookup.
    pub fn upcase_char(&self, c: u16) -> u16 {
        self.table[c as usize]
    }

    /// Upper-case a UTF-16 string into a freshly allocated `Vec`.
    pub fn upcase(&self, s: &[u16]) -> Vec<u16> {
        s.iter().map(|&c| self.upcase_char(c)).collect()
    }

    /// Case-insensitive equality on two UTF-16 strings, both
    /// up-cased through this table per §7.4 lookup semantics.
    pub fn equal_ignoring_case(&self, a: &[u16], b: &[u16]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        for (x, y) in a.iter().zip(b.iter()) {
            if self.upcase_char(*x) != self.upcase_char(*y) {
                return false;
            }
        }
        true
    }
}

/// The u16 values of an on-disk stream.
fn units(stream: &[u8]) -> impl Iterator<Item = u16> + '_ {
    stream
        .chunks_exact(2)
        .map(|unit| u16::from_le_bytes([unit[0], unit[1]]))
}

/// A table being decompressed (§7.2.5.2).
struct Decoder {
    /// The identity, except for what the stream has mapped so far.
    table: Vec<u16>,
    /// The code unit that the next value is for.
    index: usize,
}

impl Decoder {
    fn new() -> Self {
        Self {
            table: (0..=0xFFFF).collect(),
            index: 0,
        }
    }

    /// Take values until the table is complete or the stream ends. Returns
    /// how many were taken.
    fn feed(&mut self, values: impl Iterator<Item = u16>) -> usize {
        let mut taken = 0;
        let mut skip = false;
        for value in values {
            if self.index > 0xFFFF {
                break;
            }
            taken += 1;
            if skip {
                // A run of code units that map to themselves.
                self.index += usize::from(value);
                skip = false;
            } else if value == 0xFFFF && self.index != 0xFFFF {
                skip = true;
            } else {
                // `exfat_toupper`: 0 stands for no mapping.
                if value != 0 {
                    self.table[self.index] = value;
                }
                self.index += 1;
            }
        }
        taken
    }

    fn finish(self) -> UpcaseTable {
        UpcaseTable { table: self.table }
    }
}

/// Up-case-table checksum per §7.2.3. Treats the on-disk stream as
/// a byte sequence and rotates-right then sums each byte:
///
///   checksum = ((checksum & 1) << 31) | (checksum >> 1);
///   checksum += byte;
///
/// The same algorithm appears in §7.1.4 for the volume-flags
/// checksum and is the canonical Microsoft 32-bit rotate-add. Used
/// both for verification on mount and for re-computation on write.
pub fn upcase_checksum(bytes: &[u8]) -> u32 {
    let mut sum: u32 = 0;
    for &b in bytes {
        sum = ((sum & 1) << 31)
            .wrapping_add(sum >> 1)
            .wrapping_add(b as u32);
    }
    sum
}
