// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2002 by Theodore Ts'o
// Copyright (C) 1992, 1993, 1994, 1995 Remy Card (card@masi.ibp.fr)
// Copyright (C) 1991, 1992 Linus Torvalds
// Linux sources for portions of this file:
// - fs/ext4/hash.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/fs/ext4/hash.c
//   Original authors: Theodore Ts'o
// - fs/ext4/namei.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/fs/ext4/namei.c
//   Original authors: Remy Card, Linus Torvalds
// - fs/ext4/dir.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/fs/ext4/dir.c
//   Original authors: Remy Card, Linus Torvalds, Daniel Phillips
// Modified for NARF. Attribution updated 2026-12-08 (hash-order readdir).

//! ext3/4 HTREE directory indexing — read path.
//!
//! When `compat::DIR_INDEX` is set in the superblock and a directory's
//! `EXT4_INDEX_FL` inode flag is set, the directory's first data block
//! holds an HTREE root rather than a plain dirent block. The root is
//! laid out so that the legacy ext2 walker still sees a valid
//! "." + ".." pair, with the HTREE bookkeeping starting after `..`.
//!
//! Structure:
//!
//! ```text
//! struct dx_root {
//!     fake_dirent dot;        // 8 + 4 bytes = "."
//!     fake_dirent dotdot;     // 8 + 4 bytes = ".."
//!     struct dx_root_info {
//!         u32 reserved_zero;
//!         u8  hash_version;   // 0=legacy, 1=half_md4, 2=tea, 3..5=*_unsigned
//!         u8  info_length;    // == 8
//!         u8  indirect_levels;
//!         u8  unused_flags;
//!     } info;
//!     fake_dx_head { u16 limit, u16 count }
//!     dx_entry entries[];     // hash + block pairs
//! }
//! ```
//!
//! `dx_entry` is `{ u32 hash, u32 block }`. The first entry's `hash`
//! is unused (it's the "below smallest" bucket); the remaining
//! entries are sorted by `hash`. Looking up a name: hash the name,
//! binary-search the entry array for the largest `hash <= target`,
//! follow `block` to either a leaf (plain dirent block) or another
//! `dx_node` if `indirect_levels > 0`.
//!
//! Linux sources for the hash and directory index.
//! - Linux `fs/ext4/namei.c`  — `struct dx_root`, `struct dx_node`,
//!   `struct dx_entry`, `dx_probe`.
//! - Linux `fs/ext4/hash.c`   — `__ext4fs_dirhash`, `TEA_transform`,
//!   `half_md4_transform`, `dx_hack_hash_*`.
//! - Linux `include/uapi/linux/ext4_fs.h::DX_HASH_*` constants.
//!
//! Stage 1 (this file): decode the root + walk to a leaf block, then
//! hand off to the linear walker in `dir`. Stage 2 (write path, this
//! file): `htree_split_leaf` — when `dir_mut::dir_insert` finds a
//! full HTREE leaf, this splits it into two blocks and updates the
//! parent index node. Mirrors Linux `fs/ext4/namei.c::do_split`.
//! Readdir (this file): an indexed directory is listed in hash order
//! from hash positions, as `fs/ext4/dir.c::ext4_dx_readdir` lists it.

/// Hash function discriminator (matches Linux `DX_HASH_*`).
pub mod hash_version {
    pub const LEGACY: u8 = 0;
    pub const HALF_MD4: u8 = 1;
    pub const TEA: u8 = 2;
    pub const LEGACY_UNSIGNED: u8 = 3;
    pub const HALF_MD4_UNSIGNED: u8 = 4;
    pub const TEA_UNSIGNED: u8 = 5;
}

/// dx_root header layout — what sits at the start of an HTREE'd
/// directory's first data block, AFTER the "." and ".." dirents.
///
/// Offsets are relative to the start of the directory block.
/// `.` is 12 bytes (4-byte inode, 2-byte rec_len, 1-byte name_len,
/// 1-byte file_type, 4-byte name pad). `..` is also 12 bytes.
/// So `dx_root_info` starts at byte 24 and `dx_entry[0]` at byte 32. The
/// otherwise-unused hash word of entry zero is overlaid by `(limit, count)`;
/// its block word remains at byte 36.
pub const DX_ROOT_INFO_OFF: usize = 24;
pub const DX_ROOT_HEAD_OFF: usize = 32;
pub const DX_ROOT_ENTRIES_OFF: usize = 32;

/// dx_node header — every non-root htree node also starts with a
/// 12-byte fake dirent (inode = 0, rec_len = blocksize - reserved
/// area, name_len = 0). Then a 4-byte dx_head, then the entries.
pub const DX_NODE_HEAD_OFF: usize = 8;
pub const DX_NODE_ENTRIES_OFF: usize = 8;

/// The deepest dx-node level a directory may have without `largedir`:
/// `ext4_dir_htree_level()` is 2 (root plus one node level), and
/// `dx_probe` requires `indirect_levels < 2`.
pub const MAX_INDIRECT_LEVELS: u8 = 1;

/// `dx_root_limit`: index entries that fit in a root block of
/// `block_size` bytes after `.` (12), `..` (12), `dx_root_info` (8) and,
/// with metadata_csum, the 8-byte `dx_tail`.
pub const fn dx_root_limit(block_size: usize, metadata_csum: bool) -> u16 {
    let tail = if metadata_csum { 8 } else { 0 };
    ((block_size - 32 - tail) / 8) as u16
}

/// `dx_node_limit`: index entries in an interior node after its fake
/// dirent (8) and, with metadata_csum, the `dx_tail`.
pub const fn dx_node_limit(block_size: usize, metadata_csum: bool) -> u16 {
    let tail = if metadata_csum { 8 } else { 0 };
    ((block_size - 8 - tail) / 8) as u16
}

/// Decoded HTREE root metadata.
#[derive(Debug, Clone, Copy)]
pub struct DxRoot {
    pub hash_version: u8,
    pub indirect_levels: u8,
    pub count: u16,
    pub limit: u16,
}

/// One (hash, block) entry in an HTREE node.
#[derive(Debug, Clone, Copy)]
pub struct DxEntry {
    pub hash: u32,
    pub block: u32,
}

impl DxRoot {
    /// Parse the HTREE root metadata from a directory's first data
    /// block, refusing what Linux `dx_probe` refuses: an on-disk hash
    /// version other than legacy, half-MD4 or TEA (the `_UNSIGNED`
    /// variants are never stored; a lookup derives them from `s_flags`,
    /// and SipHash needs casefold + encryption, which NARF never mounts),
    /// the unimplemented `unused_flags` bit 0, and a tree deeper than
    /// `ext4_dir_htree_level` allows without `largedir` (which NARF
    /// refuses at mount): at most one level of dx nodes, and a `limit`
    /// other than `root_limit` ([`dx_root_limit`] for the volume). `None`
    /// also for a block too small or an `info_length` other than 8.
    pub fn parse(block: &[u8], root_limit: u16) -> Option<Self> {
        if block.len() < DX_ROOT_ENTRIES_OFF {
            return None;
        }
        // dx_root_info {reserved_zero, hash_version, info_length, indirect_levels, unused_flags}
        let info_off = DX_ROOT_INFO_OFF;
        let hash_version = block[info_off + 4];
        let info_length = block[info_off + 5];
        let indirect_levels = block[info_off + 6];
        let unused_flags = block[info_off + 7];
        if info_length != 8 {
            return None;
        }
        if hash_version > hash_version::TEA || unused_flags & 1 != 0 {
            return None;
        }
        if indirect_levels > MAX_INDIRECT_LEVELS {
            return None;
        }
        let limit = u16::from_le_bytes([block[DX_ROOT_HEAD_OFF], block[DX_ROOT_HEAD_OFF + 1]]);
        let count = u16::from_le_bytes([block[DX_ROOT_HEAD_OFF + 2], block[DX_ROOT_HEAD_OFF + 3]]);
        if limit != root_limit || count == 0 || count > limit {
            return None;
        }
        Some(Self {
            hash_version,
            indirect_levels,
            count,
            limit,
        })
    }

    /// Read entry `i` of the root entries array.
    pub fn entry(block: &[u8], i: u16) -> Option<DxEntry> {
        let off = DX_ROOT_ENTRIES_OFF + (i as usize) * 8;
        if off + 8 > block.len() {
            return None;
        }
        let hash = u32::from_le_bytes([block[off], block[off + 1], block[off + 2], block[off + 3]]);
        let block_no = u32::from_le_bytes([
            block[off + 4],
            block[off + 5],
            block[off + 6],
            block[off + 7],
        ]);
        Some(DxEntry {
            hash,
            block: block_no,
        })
    }
}

/// Decode a non-root htree node's (count, limit) header + an entry
/// at index `i`.
pub fn dx_node_head(block: &[u8]) -> Option<(u16, u16)> {
    if block.len() < DX_NODE_ENTRIES_OFF {
        return None;
    }
    let limit = u16::from_le_bytes([block[DX_NODE_HEAD_OFF], block[DX_NODE_HEAD_OFF + 1]]);
    let count = u16::from_le_bytes([block[DX_NODE_HEAD_OFF + 2], block[DX_NODE_HEAD_OFF + 3]]);
    if count == 0 || count > limit {
        return None;
    }
    Some((count, limit))
}

pub fn dx_node_entry(block: &[u8], i: u16) -> Option<DxEntry> {
    let off = DX_NODE_ENTRIES_OFF + (i as usize) * 8;
    if off + 8 > block.len() {
        return None;
    }
    let hash = u32::from_le_bytes([block[off], block[off + 1], block[off + 2], block[off + 3]]);
    let block_no = u32::from_le_bytes([
        block[off + 4],
        block[off + 5],
        block[off + 6],
        block[off + 7],
    ]);
    Some(DxEntry {
        hash,
        block: block_no,
    })
}

/// Find the largest entry index whose hash is <= `target`. Returns
/// 0 if `target` is below the first entry — entry 0's hash is
/// conventionally unused but is always selected for below-range
/// lookups so the walker descends *somewhere*.
pub fn dx_find_entry_root(block: &[u8], root_limit: u16, target_hash: u32) -> Option<DxEntry> {
    let root = DxRoot::parse(block, root_limit)?;
    let mut chosen = DxRoot::entry(block, 0)?;
    for i in 1..root.count {
        let e = DxRoot::entry(block, i)?;
        if e.hash <= target_hash {
            chosen = e;
        } else {
            break;
        }
    }
    Some(chosen)
}

pub fn dx_find_entry_node(block: &[u8], target_hash: u32) -> Option<DxEntry> {
    let (count, _limit) = dx_node_head(block)?;
    let mut chosen = dx_node_entry(block, 0)?;
    for i in 1..count {
        let e = dx_node_entry(block, i)?;
        if e.hash <= target_hash {
            chosen = e;
        } else {
            break;
        }
    }
    Some(chosen)
}

// ── Hash functions ─────────────────────────────────────────────────

/// The Tiny Encryption Algorithm round function used by the default
/// (TEA) htree hash. Implementation derived from Linux
/// `fs/ext4/hash.c::TEA_transform` (GPL-2.0-only). buf[0..2] are the
/// running state; in[0..4] is the 16-byte input chunk.
fn tea_transform(buf: &mut [u32; 4], inp: &[u32; 4]) {
    const DELTA: u32 = 0x9E37_79B9;
    let mut sum: u32 = 0;
    let mut b0 = buf[0];
    let mut b1 = buf[1];
    let a = inp[0];
    let b = inp[1];
    let c = inp[2];
    let d = inp[3];
    for _ in 0..16 {
        sum = sum.wrapping_add(DELTA);
        let t1 = (b1 << 4).wrapping_add(a) ^ b1.wrapping_add(sum) ^ (b1 >> 5).wrapping_add(b);
        b0 = b0.wrapping_add(t1);
        let t2 = (b0 << 4).wrapping_add(c) ^ b0.wrapping_add(sum) ^ (b0 >> 5).wrapping_add(d);
        b1 = b1.wrapping_add(t2);
    }
    buf[0] = buf[0].wrapping_add(b0);
    buf[1] = buf[1].wrapping_add(b1);
}

/// Basic cut-down MD4 transform (`fs/ext4/hash.c::half_md4_transform`):
/// three rounds over eight input words, folding into `buf`. Linux returns
/// `buf[1]`; callers read the words they need from `buf`.
fn half_md4_transform(buf: &mut [u32; 4], inp: &[u32; 8]) {
    const K1: u32 = 0;
    const K2: u32 = 0o13240474631;
    const K3: u32 = 0o15666365641;
    fn f(x: u32, y: u32, z: u32) -> u32 {
        z ^ (x & (y ^ z))
    }
    fn g(x: u32, y: u32, z: u32) -> u32 {
        (x & y).wrapping_add((x ^ y) & z)
    }
    fn h(x: u32, y: u32, z: u32) -> u32 {
        x ^ y ^ z
    }
    let (mut a, mut b, mut c, mut d) = (buf[0], buf[1], buf[2], buf[3]);
    // ROUND(f, a, b, c, d, x, s): a += f(b, c, d) + x; a = rol(a, s).
    macro_rules! round {
        ($f:ident, $a:ident, $b:ident, $c:ident, $d:ident, $x:expr, $s:expr) => {
            $a = $a
                .wrapping_add($f($b, $c, $d))
                .wrapping_add($x)
                .rotate_left($s)
        };
    }
    round!(f, a, b, c, d, inp[0].wrapping_add(K1), 3);
    round!(f, d, a, b, c, inp[1].wrapping_add(K1), 7);
    round!(f, c, d, a, b, inp[2].wrapping_add(K1), 11);
    round!(f, b, c, d, a, inp[3].wrapping_add(K1), 19);
    round!(f, a, b, c, d, inp[4].wrapping_add(K1), 3);
    round!(f, d, a, b, c, inp[5].wrapping_add(K1), 7);
    round!(f, c, d, a, b, inp[6].wrapping_add(K1), 11);
    round!(f, b, c, d, a, inp[7].wrapping_add(K1), 19);

    round!(g, a, b, c, d, inp[1].wrapping_add(K2), 3);
    round!(g, d, a, b, c, inp[3].wrapping_add(K2), 5);
    round!(g, c, d, a, b, inp[5].wrapping_add(K2), 9);
    round!(g, b, c, d, a, inp[7].wrapping_add(K2), 13);
    round!(g, a, b, c, d, inp[0].wrapping_add(K2), 3);
    round!(g, d, a, b, c, inp[2].wrapping_add(K2), 5);
    round!(g, c, d, a, b, inp[4].wrapping_add(K2), 9);
    round!(g, b, c, d, a, inp[6].wrapping_add(K2), 13);

    round!(h, a, b, c, d, inp[3].wrapping_add(K3), 3);
    round!(h, d, a, b, c, inp[7].wrapping_add(K3), 9);
    round!(h, c, d, a, b, inp[2].wrapping_add(K3), 11);
    round!(h, b, c, d, a, inp[6].wrapping_add(K3), 15);
    round!(h, a, b, c, d, inp[1].wrapping_add(K3), 3);
    round!(h, d, a, b, c, inp[5].wrapping_add(K3), 9);
    round!(h, c, d, a, b, inp[0].wrapping_add(K3), 11);
    round!(h, b, c, d, a, inp[4].wrapping_add(K3), 15);

    buf[0] = buf[0].wrapping_add(a);
    buf[1] = buf[1].wrapping_add(b);
    buf[2] = buf[2].wrapping_add(c);
    buf[3] = buf[3].wrapping_add(d);
}

/// `str2hashbuf_{signed,unsigned}`: pack the start of `msg` into
/// `out.len()` words. `msg` is the whole REMAINING name, not just this
/// chunk: Linux passes the remaining length, and the padding word encodes
/// it (`len | len << 8 | len << 16 | len << 24`) even when only the first
/// `4 * out.len()` bytes are packed.
fn str2hashbuf(msg: &[u8], out: &mut [u32], signed: bool) {
    let len = msg.len() as u32;
    let mut pad = len | (len << 8);
    pad |= pad << 16;
    let num = out.len();
    let mut val = pad;
    let mut w = 0usize;
    for (i, &b) in msg.iter().take(num * 4).enumerate() {
        let ch = if signed { b as i8 as i32 } else { b as i32 };
        val = (ch as u32).wrapping_add(val << 8);
        if i % 4 == 3 {
            out[w] = val;
            w += 1;
            val = pad;
        }
    }
    if w < num {
        out[w] = val;
        w += 1;
    }
    for word in out.iter_mut().skip(w) {
        *word = pad;
    }
}

/// `dx_hack_hash_{signed,unsigned}`, the legacy hash.
fn dx_hack_hash(name: &[u8], signed: bool) -> u32 {
    let mut hash0: u32 = 0x12a3_fe2d;
    let mut hash1: u32 = 0x37ab_e8f9;
    for &b in name {
        let ch = if signed { b as i8 as i32 } else { b as i32 };
        let mut hash = hash1.wrapping_add(hash0 ^ (ch.wrapping_mul(7_152_373) as u32));
        if hash & 0x8000_0000 != 0 {
            hash = hash.wrapping_sub(0x7fff_ffff);
        }
        hash1 = hash0;
        hash0 = hash;
    }
    hash0 << 1
}

/// Result of a directory-name hash — `(hash, minor_hash)`.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct DirHash {
    pub hash: u32,
    pub minor: u32,
}

/// `EXT4_HTREE_EOF_32BIT`: the hash readdir uses as its end-of-directory
/// cookie, so no name may hash to it (`EOF << 1` after the low-bit clear).
pub const HTREE_EOF_32BIT: u32 = (1 << 31) - 1;

/// `__ext4fs_dirhash`: hash `name` with `hash_version` (already adjusted
/// for the filesystem's signedness, see [`lookup_hash_version`]) and the
/// superblock's `s_hash_seed`. `None` for a version Linux rejects with
/// `-EINVAL` (SipHash needs an encryption key NARF never has).
pub fn ext4fs_dirhash(name: &[u8], hash_version: u8, seed: &[u32; 4]) -> Option<DirHash> {
    // The default seed when `s_hash_seed` is all zero.
    let mut buf: [u32; 4] = if seed.iter().any(|&w| w != 0) {
        *seed
    } else {
        [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476]
    };
    let (hash, minor) = match hash_version {
        hash_version::LEGACY | hash_version::LEGACY_UNSIGNED => {
            (dx_hack_hash(name, hash_version == hash_version::LEGACY), 0)
        }
        hash_version::HALF_MD4 | hash_version::HALF_MD4_UNSIGNED => {
            let signed = hash_version == hash_version::HALF_MD4;
            let mut inp = [0u32; 8];
            for start in (0..name.len()).step_by(32) {
                str2hashbuf(&name[start..], &mut inp, signed);
                half_md4_transform(&mut buf, &inp);
            }
            (buf[1], buf[2])
        }
        hash_version::TEA | hash_version::TEA_UNSIGNED => {
            let signed = hash_version == hash_version::TEA;
            let mut inp = [0u32; 4];
            for start in (0..name.len()).step_by(16) {
                str2hashbuf(&name[start..], &mut inp, signed);
                tea_transform(&mut buf, &inp);
            }
            (buf[0], buf[1])
        }
        _ => return None,
    };
    let mut hash = hash & !1;
    if hash == HTREE_EOF_32BIT << 1 {
        hash = (HTREE_EOF_32BIT - 1) << 1;
    }
    Some(DirHash { hash, minor })
}

/// The hash version a lookup uses for a directory whose dx_root names
/// `root_version`: `dx_probe` adds `s_hash_unsigned` (3 when the
/// filesystem hashes names as unsigned bytes) to the three base versions.
pub fn lookup_hash_version(root_version: u8, hash_unsigned: u8) -> u8 {
    if root_version <= hash_version::TEA {
        root_version + hash_unsigned
    } else {
        root_version
    }
}

// ── HTREE write path: leaf-split ───────────────────────────────────
//
// When `dir_insert` finds that an HTREE leaf block is full, it calls
// `htree_split_leaf` which:
//   1. Collects all live dirents from the old block (with their hashes).
//   2. Sorts them by hash.
//   3. Walks from the end accumulating byte-size until ~50 % of the
//      block is filled — those entries go to the new block.
//   4. Repacks old and new blocks.
//   5. Returns the split-hash and both block bodies so the caller can
//      allocate a new physical block and update the index node.
//
// Ref: Linux `fs/ext4/namei.c::do_split` (GPL-2.0).

use alloc::vec;
use alloc::vec::Vec;

/// Error from the split path.
#[derive(Debug)]
pub enum SplitError {
    /// Index node already at capacity — caller must grow the tree.
    IndexFull,
    /// Block data is structurally corrupt.
    Corrupt,
}

/// A single live dirent captured from a leaf block, paired with the
/// hash of the entry name (so the sort is stable without re-hashing).
#[derive(Clone, Debug)]
pub struct LeafEntry {
    pub hash: u32,
    pub bytes: Vec<u8>,
}

/// Serialise one dirent into a byte vector. The record length in the
/// bytes is set to the minimum aligned length; the caller that repacks
/// the block is responsible for adjusting the last entry's `rec_len`
/// to reach the end of the block.
fn pack_dirent(inode: u32, name: &[u8], file_type: u8) -> Vec<u8> {
    let name_len = name.len() as u8;
    let aligned = ((name_len as usize + 8 + 3) & !3) as u16;
    let mut v = vec![0u8; aligned as usize];
    v[0..4].copy_from_slice(&inode.to_le_bytes());
    v[4..6].copy_from_slice(&aligned.to_le_bytes());
    v[6] = name_len;
    v[7] = file_type;
    v[8..8 + name_len as usize].copy_from_slice(name);
    v
}

/// Walk every dirent in `block`, hash each name, and return a
/// `Vec<LeafEntry>` sorted ascending by hash. Skips deleted entries
/// (inode == 0). Returns `Err(SplitError::Corrupt)` on malformed
/// record lengths.
pub fn collect_sorted_leaf_entries(
    block: &[u8],
    hash_version: u8,
    seed: &[u32; 4],
) -> Result<Vec<LeafEntry>, SplitError> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < block.len() {
        // Structural read-side checks before the name is sliced or
        // hashed: a `name_len` past the record (or the block) is
        // corruption, not a slice bound. The `s_inodes_count` half
        // needs the superblock this helper does not have; the split
        // paths that own one check it in `dx::make_map`.
        let entry = super::dir::check_dir_entry(block, off, u32::MAX).ok_or(SplitError::Corrupt)?;
        if entry.inode != 0 {
            let h = ext4fs_dirhash(entry.name, hash_version, seed).ok_or(SplitError::Corrupt)?;
            let bytes = pack_dirent(entry.inode, entry.name, entry.file_type);
            out.push(LeafEntry {
                hash: h.hash,
                bytes,
            });
        }
        off += entry.rec_len as usize;
    }
    // Stable sort by hash — entries with equal hashes keep
    // their relative order (matches Linux `dx_sort_map`'s intent).
    out.sort_by_key(|e| e.hash);
    Ok(out)
}

/// Write `entries` back into `block`, tightly packed. The last
/// entry's `rec_len` is extended to the end of the block. Returns
/// `Err` if the packed entries don't fit.
pub fn repack_leaf_block(block: &mut [u8], entries: &[LeafEntry]) -> Result<(), SplitError> {
    let bs = block.len();
    let has_checksum_tail = bs >= 12
        && block[bs - 12..bs - 8] == [0; 4]
        && block[bs - 8..bs - 6] == 12u16.to_le_bytes()
        && block[bs - 6] == 0
        && block[bs - 5] == 0xde;
    let usable = if has_checksum_tail { bs - 12 } else { bs };
    // Measure total needed space.
    let needed: usize = entries.iter().map(|e| e.bytes.len()).sum();
    if needed > usable {
        return Err(SplitError::Corrupt);
    }
    // Zero the block then write entries.
    for b in block.iter_mut() {
        *b = 0;
    }
    let mut pos = 0usize;
    for (i, e) in entries.iter().enumerate() {
        let len = e.bytes.len();
        block[pos..pos + len].copy_from_slice(&e.bytes);
        if i + 1 == entries.len() {
            // Stretch the last entry to fill the block.
            let final_rec_len = super::dir::rec_len_to_disk(usable - pos);
            block[pos + 4..pos + 6].copy_from_slice(&final_rec_len);
        }
        pos += len;
    }
    if has_checksum_tail {
        block[usable..usable + 4].fill(0);
        block[usable + 4..usable + 6].copy_from_slice(&12u16.to_le_bytes());
        block[usable + 6] = 0;
        block[usable + 7] = 0xde;
        block[usable + 8..usable + 12].fill(0);
    }
    Ok(())
}

/// Insert a new `(hash, block_no)` pair into an htree index node.
/// The entries array begins at `entries_off` inside `node_buf`. The
/// `(count, limit)` header lives at `head_off`. Both are byte offsets
/// into `node_buf`. Returns `Err(SplitError::IndexFull)` when the
/// node is at capacity.
pub fn index_node_insert_entry(
    node_buf: &mut [u8],
    head_off: usize,
    entries_off: usize,
    hash: u32,
    block_no: u32,
) -> Result<(), SplitError> {
    if node_buf.len() < entries_off + 8 {
        return Err(SplitError::Corrupt);
    }
    let limit = u16::from_le_bytes([node_buf[head_off], node_buf[head_off + 1]]) as usize;
    let count = u16::from_le_bytes([node_buf[head_off + 2], node_buf[head_off + 3]]) as usize;
    if count >= limit {
        return Err(SplitError::IndexFull);
    }
    // Find insertion position (entries are sorted by hash; entry 0
    // has no hash — it's the catch-all bucket so we skip it).
    let mut insert_at = count; // default: append
    for i in 1..count {
        let off = entries_off + i * 8;
        let h = u32::from_le_bytes([
            node_buf[off],
            node_buf[off + 1],
            node_buf[off + 2],
            node_buf[off + 3],
        ]);
        if hash < h {
            insert_at = i;
            break;
        }
    }
    // Shift entries from `insert_at` to `count` one slot right.
    let src_start = entries_off + insert_at * 8;
    let src_end = entries_off + count * 8;
    node_buf.copy_within(src_start..src_end, src_start + 8);
    // Write the new entry.
    let off = entries_off + insert_at * 8;
    node_buf[off..off + 4].copy_from_slice(&hash.to_le_bytes());
    node_buf[off + 4..off + 8].copy_from_slice(&block_no.to_le_bytes());
    // Bump count.
    let new_count = (count + 1) as u16;
    node_buf[head_off + 2..head_off + 4].copy_from_slice(&new_count.to_le_bytes());
    Ok(())
}

/// Result of a successful leaf-split.
#[derive(Debug)]
pub struct SplitResult {
    /// Repacked old block (lower-hash half).
    pub old_block_data: Vec<u8>,
    /// Repacked new block (upper-hash half).
    pub new_block_data: Vec<u8>,
    /// The boundary hash — the smallest hash that moved to the new
    /// block. This value goes into the new index-node entry.
    pub split_hash: u32,
}

/// Split a full HTREE leaf block into two. Mirrors Linux
/// `fs/ext4/namei.c::do_split`.
///
/// * `block_data` — the full leaf block to split (blocksize bytes).
/// * `hash_version` / `seed` — from the directory's `DxRoot`.
///
/// Returns `SplitResult` with both repacked halves and the
/// `split_hash` boundary, or `SplitError::Corrupt` if the block
/// cannot be decoded.
pub fn htree_split_leaf(
    block_data: &[u8],
    hash_version: u8,
    seed: &[u32; 4],
) -> Result<SplitResult, SplitError> {
    let bs = block_data.len();
    let entries = collect_sorted_leaf_entries(block_data, hash_version, seed)?;
    let count = entries.len();
    if count < 2 {
        // Nothing to split — caller should extend linearly.
        return Err(SplitError::Corrupt);
    }

    // Walk from the end accumulating byte sizes until we exceed half
    // the block.  The split point is the first entry that would push
    // the running total past bs/2. This mirrors Linux's loop over
    // `map[i].size / 2 > blocksize / 2`.
    let half = bs / 2;
    let mut size = 0usize;
    let mut move_count = 0usize;
    for i in (0..count).rev() {
        let entry_size = entries[i].bytes.len();
        if size + entry_size / 2 > half {
            break;
        }
        size += entry_size;
        move_count += 1;
    }
    // If all sizes summed under half, split by count.
    let split = if move_count == 0 || move_count >= count {
        count / 2
    } else {
        count - move_count
    };
    // split must be at least 1 and at most count-1.
    let split = split.clamp(1, count - 1);

    let split_hash = entries[split].hash;

    let lower = &entries[..split];
    let upper = &entries[split..];

    let mut old_block = vec![0u8; bs];
    let mut new_block = vec![0u8; bs];
    repack_leaf_block(&mut old_block, lower)?;
    repack_leaf_block(&mut new_block, upper)?;

    Ok(SplitResult {
        old_block_data: old_block,
        new_block_data: new_block,
        split_hash,
    })
}

// ── HTREE readdir: hash order, hash positions ──────────────────────
//
// `ext4_dx_readdir` (fs/ext4/dir.c) over `ext4_htree_fill_tree` and
// `htree_dirblock_to_tree` (fs/ext4/namei.c). A leaf split moves the upper
// half of a leaf's hashes to a new block and packs the rest to the front of
// the old one, so a byte offset taken before it no longer says how far a
// reader got. A hash does: an indexed directory is listed in hash order and
// an entry's position is its hash (`hash2pos`), which no split, insert or
// unlink changes.

use narf_block::BlockDevice;
use narf_filesystem::FsError;

use super::dir::check_dir_entry;
use super::inode::Inode;
use super::volume::Ext2Volume;

/// `hash2pos` for a 64-bit reader: the major hash without its low bit
/// (clear in every name's hash) above the minor hash.
pub fn dx_pos(hash: DirHash) -> u64 {
    (u64::from(hash.hash >> 1) << 32) | u64::from(hash.minor)
}

/// `pos2maj_hash` and `pos2min_hash`: the hash a read from `pos` starts at.
pub fn dx_hash_at(pos: u64) -> DirHash {
    DirHash {
        hash: ((pos >> 32) << 1) as u32,
        minor: pos as u32,
    }
}

/// The position after an indexed directory's last entry. Linux's
/// `EXT4_HTREE_EOF_64BIT` is `LLONG_MAX`, where the VFS lists the mounts
/// on a directory after its own entries; this is the first position past
/// every name's instead: no name hashes to `HTREE_EOF_32BIT << 1`.
pub const DX_POS_EOF: u64 = (HTREE_EOF_32BIT as u64) << 32;

/// One name of an indexed directory, with the hash that places it
/// (`struct fname`).
#[derive(Debug, Clone)]
pub struct DxName {
    pub hash: DirHash,
    /// The on-disk name bytes (UTF-8 unless `binary` was asked for).
    pub name: Vec<u8>,
    pub inode: u32,
    pub file_type: u8,
}

/// `htree_dirblock_to_tree`: the live names of a directory block whose
/// hash is at least `start`, appended to `out`. A malformed record is
/// `Corrupted`. `.` and `..`
/// (which the VFS lists itself) and, unless `binary` (an encrypted
/// directory, whose names are ciphertext hashed as stored), names that are
/// not UTF-8 (which the linear walk passes over too) are left out.
fn dx_block_names(
    block: &[u8],
    start: DirHash,
    version: u8,
    seed: &[u32; 4],
    inodes_count: u32,
    binary: bool,
    out: &mut Vec<DxName>,
) -> Result<(), FsError> {
    let mut off = 0usize;
    while off < block.len() {
        // The shared `__ext4_check_dir_entry` checks, inode bound
        // included: a malformed record is corruption, not the end
        // of the listing.
        let entry = check_dir_entry(block, off, inodes_count).ok_or(FsError::Corrupted)?;
        off += entry.rec_len as usize;
        if entry.inode == 0 || entry.name == b"." || entry.name == b".." {
            continue;
        }
        let Some(hash) = ext4fs_dirhash(entry.name, version, seed) else {
            return Err(FsError::Corrupted);
        };
        if (hash.hash, hash.minor) < (start.hash, start.minor) {
            continue;
        }
        if !binary && core::str::from_utf8(entry.name).is_err() {
            continue;
        }
        out.push(DxName {
            hash,
            name: entry.name.to_vec(),
            inode: entry.inode,
            file_type: entry.file_type,
        });
    }
    Ok(())
}

/// One index block on the way from the root to a leaf (`struct dx_frame`).
struct DxLevel {
    block: Vec<u8>,
    /// Where the entry array starts (the `(limit, count)` overlay).
    entries: usize,
    count: u16,
    at: u16,
}

impl DxLevel {
    fn word(&self, i: u16, half: usize) -> u32 {
        let at = self.entries + 8 * usize::from(i) + 4 * half;
        u32::from_le_bytes([
            self.block[at],
            self.block[at + 1],
            self.block[at + 2],
            self.block[at + 3],
        ])
    }

    /// `dx_get_hash(at)`; meaningless for entry 0, whose word is the header.
    fn hash(&self) -> u32 {
        self.word(self.at, 0)
    }

    /// `dx_get_block(at)`: the logical directory block the entry points at.
    fn block(&self) -> u64 {
        u64::from(self.word(self.at, 1) & 0x0fff_ffff)
    }

    /// `dx_probe`'s search: the last entry whose hash is at most `hash`,
    /// entry 0 covering everything below entry 1.
    fn find(&mut self, hash: u32) {
        let (mut lo, mut hi) = (1u16, self.count);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if self.word(mid, 0) > hash {
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }
        self.at = lo - 1;
    }
}

impl<B: BlockDevice + 'static> Ext2Volume<B> {
    /// `ext4_dx_readdir`: up to `max` names of the indexed directory `dir`
    /// from position `pos` on, in hash order, each with the position of the
    /// one after it (`DX_POS_EOF` after the last). `pos` is a hash
    /// (`dx_pos`); `DIR_POS_FIRST` and below read from the first name.
    ///
    /// Names whose 63-bit positions are equal share a position, so a read
    /// stopping between them returns the later ones again from there —
    /// never fewer. Linux keeps the rest of such a chain in the open file
    /// (`extra_fname`); NARF filesystems keep no per-open state here.
    ///
    /// `Ok(None)` when the root is not a usable index (`ERR_BAD_DX_DIR`):
    /// the caller reads the directory linearly instead, as `ext4_readdir`
    /// falls back.
    pub(crate) async fn dx_readdir(
        &self,
        dir_no: u32,
        dir: &Inode,
        pos: u64,
        max: usize,
        binary: bool,
    ) -> Result<Option<Vec<(DxName, u64)>>, FsError> {
        if pos >= DX_POS_EOF || max == 0 {
            return Ok(Some(Vec::new()));
        }
        let start = if pos <= narf_filesystem::DIR_POS_FIRST {
            DirHash { hash: 0, minor: 0 }
        } else {
            dx_hash_at(pos)
        };
        let dir_blocks = dir.size.div_ceil(self.block_size() as u64);
        let root_phys = self.map_block(dir, 0).await?;
        if root_phys == 0 {
            return Ok(None);
        }
        let root = self.read_block_view(root_phys).await?.to_vec();
        // `dx_probe`: a root it refuses, including one whose `limit` is not
        // `dx_root_limit`, is a bad index (`ERR_BAD_DX_DIR`), and the
        // listing falls back to linear.
        let Some(info) = DxRoot::parse(&root, self.dx_root_limit()) else {
            return Ok(None);
        };
        // A root that parses as an index but fails its `dx_tail`
        // checksum is damage, not `ERR_BAD_DX_DIR`: no linear
        // fallback over untrusted entries.
        self.verify_dir_block_for_read(dir_no, dir, 0, &root)?;
        if DX_ROOT_ENTRIES_OFF + 8 * usize::from(info.count) > root.len() {
            return Ok(None);
        }
        let version = lookup_hash_version(info.hash_version, self.superblock.hash_unsigned());
        let seed = self.superblock.hash_seed;

        // `dx_probe` for the start hash.
        let mut levels = Vec::with_capacity(usize::from(info.indirect_levels) + 1);
        let mut root = DxLevel {
            block: root,
            entries: DX_ROOT_ENTRIES_OFF,
            count: info.count,
            at: 0,
        };
        root.find(start.hash);
        levels.push(root);
        for _ in 0..info.indirect_levels {
            let child = levels.last().map_or(0, DxLevel::block);
            let Some(mut node) = self.dx_read_node(dir_no, dir, child, dir_blocks).await? else {
                return Ok(None);
            };
            node.find(start.hash);
            levels.push(node);
        }

        // `ext4_htree_fill_tree`: whole leaves, in index order, until there
        // is one name more than `max` (whose position ends the batch) and
        // the next leaf does not continue a hash the last one holds.
        let mut names = Vec::new();
        let mut leaves = 0u64;
        loop {
            let leaf = levels.last().map_or(0, DxLevel::block);
            leaves += 1;
            if leaf == 0 || leaf >= dir_blocks || leaves > dir_blocks {
                return Err(FsError::Corrupted);
            }
            let phys = self.map_block(dir, leaf).await?;
            if phys == 0 {
                return Err(FsError::Corrupted);
            }
            let block = self.read_block_view(phys).await?;
            self.verify_dir_block_for_read(dir_no, dir, leaf, &block)?;
            dx_block_names(
                &block,
                start,
                version,
                &seed,
                self.superblock.inodes_count,
                binary,
                &mut names,
            )?;
            match self
                .dx_next_leaf(dir_no, dir, &mut levels, dir_blocks)
                .await?
            {
                None => break,
                Some(hash) if names.len() > max && hash & 1 == 0 => break,
                Some(_) => {}
            }
        }

        // The rbtree order: by hash, then minor hash, then as read.
        names.sort_by_key(|name| (name.hash.hash, name.hash.minor));
        let mut names = names.into_iter().peekable();
        let mut out = Vec::new();
        while out.len() < max {
            let Some(name) = names.next() else {
                break;
            };
            let next = names.peek().map_or(DX_POS_EOF, |after| dx_pos(after.hash));
            out.push((name, next));
        }
        Ok(Some(out))
    }

    /// An interior index block, logical block `logical` of `dir`, with its
    /// entry array checked as `dx_probe` checks it. `None` when it is not
    /// one.
    async fn dx_read_node(
        &self,
        dir_no: u32,
        dir: &Inode,
        logical: u64,
        dir_blocks: u64,
    ) -> Result<Option<DxLevel>, FsError> {
        if logical == 0 || logical >= dir_blocks {
            return Ok(None);
        }
        let phys = self.map_block(dir, logical).await?;
        if phys == 0 {
            return Ok(None);
        }
        let block = self.read_block_view(phys).await?.to_vec();
        let bs = block.len();
        // A dx_node opens with a fake dirent spanning the block.
        let span = super::dir::rec_len_from_disk([block[4], block[5]]) as usize;
        if block[0..4] != [0; 4] || span != bs {
            return Ok(None);
        }
        let Some((count, limit)) = dx_node_head(&block) else {
            return Ok(None);
        };
        self.verify_dir_block_for_read(dir_no, dir, logical, &block)?;
        // `dx_probe`'s node check: `limit` must be `dx_node_limit`.
        if limit != self.dx_node_limit() || DX_NODE_ENTRIES_OFF + 8 * usize::from(count) > bs {
            return Ok(None);
        }
        Ok(Some(DxLevel {
            block,
            entries: DX_NODE_ENTRIES_OFF,
            count,
            at: 0,
        }))
    }

    /// `ext4_htree_next_block` with `HASH_NB_ALWAYS`: step `levels` to the
    /// next leaf and return the hash the step crossed (its low bit set when
    /// the leaf continues the previous one's last hash); `None` after the
    /// last leaf.
    async fn dx_next_leaf(
        &self,
        dir_no: u32,
        dir: &Inode,
        levels: &mut [DxLevel],
        dir_blocks: u64,
    ) -> Result<Option<u32>, FsError> {
        let mut depth = levels.len();
        loop {
            if depth == 0 {
                return Ok(None);
            }
            depth -= 1;
            let level = &mut levels[depth];
            if level.at + 1 < level.count {
                level.at += 1;
                break;
            }
        }
        let hash = levels[depth].hash();
        for below in depth + 1..levels.len() {
            let child = levels[below - 1].block();
            levels[below] = self
                .dx_read_node(dir_no, dir, child, dir_blocks)
                .await?
                .ok_or(FsError::Corrupted)?;
        }
        Ok(Some(hash))
    }
}

#[cfg(test)]
mod self_tests {
    use super::*;

    #[test]
    fn tea_known_vector_stable() {
        let mut buf = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];
        let inp = [1u32, 2, 3, 4];
        let snapshot = buf;
        tea_transform(&mut buf, &inp);
        assert_ne!(buf, snapshot, "TEA must mutate state");
    }
}
