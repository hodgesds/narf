// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2006-2008 Nokia Corporation.
// Linux sources for portions of this file:
// - fs/ubifs/ubifs-media.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/fs/ubifs/ubifs-media.h
// - fs/ubifs/key.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/fs/ubifs/key.h
// - fs/ubifs/io.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/fs/ubifs/io.c
//   Original authors: Artem Bityutskiy, Adrian Hunter
// Modified for NARF (Rust rewrite). 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! The UBIFS on-flash format (`ubifs-media.h`), its keys (`key.h`) and
//! the node check every read goes through (`ubifs_check_node`).
//!
//! Every node starts with a 24-byte common header: magic, a CRC-32 of
//! everything after the CRC field, a sequence number, the node length
//! and the node type. Nodes are 8-byte aligned in a LEB; empty flash
//! is 0xFF.

use narf_drivers_storage_mtd::ubi::media::crc32;

/// `UBIFS_NODE_MAGIC`.
pub const UBIFS_NODE_MAGIC: u32 = 0x0610_1831;
/// `UBIFS_SUPER_MAGIC`, what `statfs` reports.
pub const UBIFS_SUPER_MAGIC: u64 = 0x2405_1905;
/// `UBIFS_FORMAT_VERSION`: the newest format this driver reads.
pub const UBIFS_FORMAT_VERSION: u32 = 5;
/// `UBIFS_RO_COMPAT_VERSION`.
pub const UBIFS_RO_COMPAT_VERSION: u32 = 0;
/// `UBIFS_CRC32_INIT`.
pub const UBIFS_CRC32_INIT: u32 = 0xFFFF_FFFF;

/// `UBIFS_MIN_LEB_SZ`.
pub const UBIFS_MIN_LEB_SZ: u32 = 15 * 1024;
/// `UBIFS_BLOCK_SIZE`: the data block every data node covers.
pub const UBIFS_BLOCK_SIZE: u32 = 4096;
/// `UBIFS_BLOCK_SHIFT`.
pub const UBIFS_BLOCK_SHIFT: u32 = 12;
/// `UBIFS_PADDING_BYTE`.
pub const UBIFS_PADDING_BYTE: u8 = 0xCE;
/// `UBIFS_MAX_NLEN`.
pub const UBIFS_MAX_NLEN: usize = 255;
/// `UBIFS_MAX_JHEADS`.
pub const UBIFS_MAX_JHEADS: u32 = 1;
/// `NONDATA_JHEADS_CNT`: the GC and base heads.
pub const NONDATA_JHEADS_CNT: u32 = 2;
/// `UBIFS_SK_LEN`: a simple key's length.
pub const UBIFS_SK_LEN: usize = 8;
/// `UBIFS_MAX_KEY_LEN`: room for a key in a node.
pub const UBIFS_MAX_KEY_LEN: usize = 16;
/// `UBIFS_ROOT_INO`.
pub const UBIFS_ROOT_INO: u32 = 1;
/// `UBIFS_FIRST_INO`: the first inode number for user files.
pub const UBIFS_FIRST_INO: u32 = 64;
/// `UBIFS_MAX_HMAC_LEN`.
pub const UBIFS_MAX_HMAC_LEN: usize = 64;
/// `SQNUM_WATERMARK`: a sequence number past this ends the
/// filesystem's life.
pub const SQNUM_WATERMARK: u64 = 0xFFFF_FFFF_FF00_0000;
/// `INUM_WATERMARK`.
pub const INUM_WATERMARK: u64 = 0xFFFF_FF00;
/// `XATTR_LIST_MAX`.
pub const XATTR_LIST_MAX: u32 = 65536;

/// The fixed LEBs at the start of a volume.
pub const UBIFS_SB_LNUM: u32 = 0;
pub const UBIFS_MST_LNUM: u32 = 1;
pub const UBIFS_LOG_LNUM: u32 = 3;
pub const UBIFS_SB_LEBS: u32 = 1;
pub const UBIFS_MST_LEBS: u32 = 2;
/// Minimum sizes of each area (`UBIFS_MIN_*`).
pub const UBIFS_MIN_LOG_LEBS: u32 = 2;
pub const UBIFS_MIN_LPT_LEBS: u32 = 2;
pub const UBIFS_MIN_ORPH_LEBS: u32 = 1;
pub const UBIFS_MIN_MAIN_LEBS: u32 = 9;
pub const UBIFS_MIN_BUD_LEBS: u32 = 3;
pub const UBIFS_MIN_FANOUT: u32 = 3;
/// `UBIFS_MIN_LEB_CNT`.
pub const UBIFS_MIN_LEB_CNT: u32 = UBIFS_SB_LEBS
    + UBIFS_MST_LEBS
    + UBIFS_MIN_LOG_LEBS
    + UBIFS_MIN_LPT_LEBS
    + UBIFS_MIN_ORPH_LEBS
    + UBIFS_MIN_MAIN_LEBS;
/// `DEFAULT_LSAVE_CNT`.
pub const DEFAULT_LSAVE_CNT: u32 = 256;
/// `MIN_INDEX_LEBS`.
pub const MIN_INDEX_LEBS: u32 = 2;

/// `UBIFS_LPT_*`: the LEB-properties tree's packing.
pub const UBIFS_LPT_FANOUT: u32 = 4;
pub const UBIFS_LPT_FANOUT_SHIFT: u32 = 2;
pub const UBIFS_LPT_CRC_BITS: u32 = 16;
pub const UBIFS_LPT_TYPE_BITS: u32 = 4;

/// Key hash functions (`UBIFS_KEY_HASH_*`).
pub const UBIFS_KEY_HASH_R5: u8 = 0;
pub const UBIFS_KEY_HASH_TEST: u8 = 1;
/// `UBIFS_SIMPLE_KEY_FMT`.
pub const UBIFS_SIMPLE_KEY_FMT: u8 = 0;

/// Compressors (`UBIFS_COMPR_*`).
pub const UBIFS_COMPR_NONE: u16 = 0;
pub const UBIFS_COMPR_LZO: u16 = 1;
pub const UBIFS_COMPR_ZLIB: u16 = 2;
pub const UBIFS_COMPR_ZSTD: u16 = 3;
pub const UBIFS_COMPR_TYPES_CNT: u16 = 4;

/// Superblock flags (`UBIFS_FLG_*`).
pub const UBIFS_FLG_BIGLPT: u32 = 0x02;
pub const UBIFS_FLG_SPACE_FIXUP: u32 = 0x04;
pub const UBIFS_FLG_DOUBLE_HASH: u32 = 0x08;
pub const UBIFS_FLG_ENCRYPTION: u32 = 0x10;
pub const UBIFS_FLG_AUTHENTICATION: u32 = 0x20;
pub const UBIFS_FLG_MASK: u32 = UBIFS_FLG_BIGLPT
    | UBIFS_FLG_SPACE_FIXUP
    | UBIFS_FLG_DOUBLE_HASH
    | UBIFS_FLG_ENCRYPTION
    | UBIFS_FLG_AUTHENTICATION;

/// Master node flags (`UBIFS_MST_*`).
pub const UBIFS_MST_DIRTY: u32 = 1;
pub const UBIFS_MST_NO_ORPHS: u32 = 2;
pub const UBIFS_MST_RCVRY: u32 = 4;

/// Inode flags (`UBIFS_*_FL`).
pub const UBIFS_COMPR_FL: u32 = 0x01;
pub const UBIFS_SYNC_FL: u32 = 0x02;
pub const UBIFS_IMMUTABLE_FL: u32 = 0x04;
pub const UBIFS_APPEND_FL: u32 = 0x08;
pub const UBIFS_DIRSYNC_FL: u32 = 0x10;
pub const UBIFS_XATTR_FL: u32 = 0x20;
pub const UBIFS_CRYPT_FL: u32 = 0x40;

/// `UBIFS_XATTR_NAME_ENCRYPTION_CONTEXT`: the extended attribute an
/// encrypted inode keeps its fscrypt context in.
pub const UBIFS_XATTR_NAME_ENCRYPTION_CONTEXT: &[u8] = b"c";
/// `UBIFS_CIPHER_BLOCK_SIZE`: an encrypted data node's data is padded to
/// a multiple of this (`FSCRYPT_CONTENTS_ALIGNMENT`).
pub const UBIFS_CIPHER_BLOCK_SIZE: usize = 16;

/// Inode types in directory entries (`UBIFS_ITYPE_*`).
pub const UBIFS_ITYPE_REG: u8 = 0;
pub const UBIFS_ITYPE_DIR: u8 = 1;
pub const UBIFS_ITYPE_LNK: u8 = 2;
pub const UBIFS_ITYPE_BLK: u8 = 3;
pub const UBIFS_ITYPE_CHR: u8 = 4;
pub const UBIFS_ITYPE_FIFO: u8 = 5;
pub const UBIFS_ITYPE_SOCK: u8 = 6;
pub const UBIFS_ITYPES_CNT: u8 = 7;

/// Journal heads.
pub const GCHD: u32 = 0;
pub const BASEHD: u32 = 1;
pub const DATAHD: u32 = 2;

/// Node group types (`UBIFS_*_NODE_GROUP`).
pub const UBIFS_NO_NODE_GROUP: u8 = 0;
pub const UBIFS_IN_NODE_GROUP: u8 = 1;
pub const UBIFS_LAST_OF_NODE_GROUP: u8 = 2;

/// Node types (`UBIFS_*_NODE`).
pub const UBIFS_INO_NODE: u8 = 0;
pub const UBIFS_DATA_NODE: u8 = 1;
pub const UBIFS_DENT_NODE: u8 = 2;
pub const UBIFS_XENT_NODE: u8 = 3;
pub const UBIFS_TRUN_NODE: u8 = 4;
pub const UBIFS_PAD_NODE: u8 = 5;
pub const UBIFS_SB_NODE: u8 = 6;
pub const UBIFS_MST_NODE: u8 = 7;
pub const UBIFS_REF_NODE: u8 = 8;
pub const UBIFS_IDX_NODE: u8 = 9;
pub const UBIFS_CS_NODE: u8 = 10;
pub const UBIFS_ORPH_NODE: u8 = 11;
pub const UBIFS_AUTH_NODE: u8 = 12;
pub const UBIFS_SIG_NODE: u8 = 13;
pub const UBIFS_NODE_TYPES_CNT: u8 = 14;

/// Node sizes (`UBIFS_*_NODE_SZ`), as `sizeof` gives them.
pub const UBIFS_CH_SZ: usize = 24;
pub const UBIFS_INO_NODE_SZ: usize = 160;
pub const UBIFS_DATA_NODE_SZ: usize = 48;
pub const UBIFS_DENT_NODE_SZ: usize = 56;
pub const UBIFS_TRUN_NODE_SZ: usize = 56;
pub const UBIFS_PAD_NODE_SZ: usize = 28;
pub const UBIFS_SB_NODE_SZ: usize = 4096;
pub const UBIFS_MST_NODE_SZ: usize = 512;
pub const UBIFS_REF_NODE_SZ: usize = 64;
pub const UBIFS_IDX_NODE_SZ: usize = 28;
pub const UBIFS_CS_NODE_SZ: usize = 32;
pub const UBIFS_ORPH_NODE_SZ: usize = 32;
pub const UBIFS_AUTH_NODE_SZ: usize = 24;
pub const UBIFS_SIG_NODE_SZ: usize = 64;
pub const UBIFS_BRANCH_SZ: usize = 12;
/// `UBIFS_MAX_INO_DATA`.
pub const UBIFS_MAX_INO_DATA: usize = UBIFS_BLOCK_SIZE as usize;
pub const UBIFS_MAX_DATA_NODE_SZ: usize = UBIFS_DATA_NODE_SZ + UBIFS_BLOCK_SIZE as usize;
pub const UBIFS_MAX_INO_NODE_SZ: usize = UBIFS_INO_NODE_SZ + UBIFS_MAX_INO_DATA;
pub const UBIFS_MAX_DENT_NODE_SZ: usize = UBIFS_DENT_NODE_SZ + UBIFS_MAX_NLEN + 1;
pub const UBIFS_MAX_XENT_NODE_SZ: usize = UBIFS_MAX_DENT_NODE_SZ;
/// `UBIFS_MAX_NODE_SZ`.
pub const UBIFS_MAX_NODE_SZ: usize = UBIFS_MAX_INO_NODE_SZ;

/// Field offsets inside `struct ubifs_ino_node`.
pub mod ino {
    pub const KEY: usize = 24;
    pub const CREAT_SQNUM: usize = 40;
    pub const SIZE: usize = 48;
    pub const ATIME_SEC: usize = 56;
    pub const CTIME_SEC: usize = 64;
    pub const MTIME_SEC: usize = 72;
    pub const ATIME_NSEC: usize = 80;
    pub const CTIME_NSEC: usize = 84;
    pub const MTIME_NSEC: usize = 88;
    pub const NLINK: usize = 92;
    pub const UID: usize = 96;
    pub const GID: usize = 100;
    pub const MODE: usize = 104;
    pub const FLAGS: usize = 108;
    pub const DATA_LEN: usize = 112;
    pub const XATTR_CNT: usize = 116;
    pub const XATTR_SIZE: usize = 120;
    pub const XATTR_NAMES: usize = 128;
    pub const COMPR_TYPE: usize = 132;
    pub const DATA: usize = 160;
}

/// Field offsets inside `struct ubifs_dent_node`.
pub mod dent {
    pub const KEY: usize = 24;
    pub const INUM: usize = 40;
    pub const TYPE: usize = 49;
    pub const NLEN: usize = 50;
    pub const COOKIE: usize = 52;
    pub const NAME: usize = 56;
}

/// Field offsets inside `struct ubifs_data_node`.
pub mod data {
    pub const KEY: usize = 24;
    pub const SIZE: usize = 40;
    pub const COMPR_TYPE: usize = 44;
    /// The compressed length of an encrypted node's data, before padding.
    pub const COMPR_SIZE: usize = 46;
    pub const DATA: usize = 48;
}

/// Field offsets inside `struct ubifs_trun_node`.
pub mod trun {
    pub const INUM: usize = 24;
    pub const OLD_SIZE: usize = 40;
    pub const NEW_SIZE: usize = 48;
}

/// Field offsets inside `struct ubifs_sb_node`.
pub mod sb {
    pub const KEY_HASH: usize = 26;
    pub const KEY_FMT: usize = 27;
    pub const FLAGS: usize = 28;
    pub const MIN_IO_SIZE: usize = 32;
    pub const LEB_SIZE: usize = 36;
    pub const LEB_CNT: usize = 40;
    pub const MAX_LEB_CNT: usize = 44;
    pub const MAX_BUD_BYTES: usize = 48;
    pub const LOG_LEBS: usize = 56;
    pub const LPT_LEBS: usize = 60;
    pub const ORPH_LEBS: usize = 64;
    pub const JHEAD_CNT: usize = 68;
    pub const FANOUT: usize = 72;
    pub const LSAVE_CNT: usize = 76;
    pub const FMT_VERSION: usize = 80;
    pub const DEFAULT_COMPR: usize = 84;
    pub const RP_UID: usize = 88;
    pub const RP_GID: usize = 92;
    pub const RP_SIZE: usize = 96;
    pub const TIME_GRAN: usize = 104;
    pub const UUID: usize = 108;
    pub const RO_COMPAT_VERSION: usize = 124;
}

/// Field offsets inside `struct ubifs_mst_node`.
pub mod mst {
    pub const HIGHEST_INUM: usize = 24;
    pub const CMT_NO: usize = 32;
    pub const FLAGS: usize = 40;
    pub const LOG_LNUM: usize = 44;
    pub const ROOT_LNUM: usize = 48;
    pub const ROOT_OFFS: usize = 52;
    pub const ROOT_LEN: usize = 56;
    pub const GC_LNUM: usize = 60;
    pub const IHEAD_LNUM: usize = 64;
    pub const IHEAD_OFFS: usize = 68;
    pub const INDEX_SIZE: usize = 72;
    pub const TOTAL_FREE: usize = 80;
    pub const TOTAL_DIRTY: usize = 88;
    pub const TOTAL_USED: usize = 96;
    pub const TOTAL_DEAD: usize = 104;
    pub const TOTAL_DARK: usize = 112;
    pub const LPT_LNUM: usize = 120;
    pub const LPT_OFFS: usize = 124;
    pub const NHEAD_LNUM: usize = 128;
    pub const NHEAD_OFFS: usize = 132;
    pub const LTAB_LNUM: usize = 136;
    pub const LTAB_OFFS: usize = 140;
    pub const LSAVE_LNUM: usize = 144;
    pub const LSAVE_OFFS: usize = 148;
    pub const LSCAN_LNUM: usize = 152;
    pub const EMPTY_LEBS: usize = 156;
    pub const IDX_LEBS: usize = 160;
    pub const LEB_CNT: usize = 164;
    pub const HMAC: usize = 296;
}

/// Field offsets inside `struct ubifs_ref_node`.
pub mod refn {
    pub const LNUM: usize = 24;
    pub const OFFS: usize = 28;
    pub const JHEAD: usize = 32;
}

/// Field offsets inside `struct ubifs_idx_node`.
pub mod idx {
    pub const CHILD_CNT: usize = 24;
    pub const LEVEL: usize = 26;
    pub const BRANCHES: usize = 28;
}

pub fn le16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

pub fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

pub fn le64(b: &[u8], at: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[at..at + 8]);
    u64::from_le_bytes(a)
}

/// `ALIGN(x, a)` for a power-of-two `a`.
pub const fn align(x: u32, a: u32) -> u32 {
    (x + a - 1) & !(a - 1)
}

/// `fls()`: the 1-based index of the highest set bit, 0 for 0.
pub const fn fls(x: u32) -> u32 {
    32 - x.leading_zeros()
}

/// The common header of a node (`struct ubifs_ch`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Ch {
    pub magic: u32,
    pub crc: u32,
    pub sqnum: u64,
    pub len: u32,
    pub node_type: u8,
    pub group_type: u8,
}

impl Ch {
    /// Read the header at the start of `buf` (at least 24 bytes).
    pub fn parse(buf: &[u8]) -> Self {
        Self {
            magic: le32(buf, 0),
            crc: le32(buf, 4),
            sqnum: le64(buf, 8),
            len: le32(buf, 16),
            node_type: buf[20],
            group_type: buf[21],
        }
    }
}

/// The node's CRC as `ubifs_check_node` computes it: CRC-32 of
/// everything after the CRC field.
pub fn node_crc(node: &[u8]) -> u32 {
    crc32(UBIFS_CRC32_INIT, &node[8..])
}

// Key types (`enum key_type`), stored in the top 3 bits of the second
// key word. `UBIFS_TRUN_KEY` exists only in the replay list.
pub const UBIFS_INO_KEY: u32 = 0;
pub const UBIFS_DATA_KEY: u32 = 1;
pub const UBIFS_DENT_KEY: u32 = 2;
pub const UBIFS_XENT_KEY: u32 = 3;
pub const UBIFS_TRUN_KEY: u32 = 4;
/// `UBIFS_S_KEY_BLOCK_BITS` and `UBIFS_S_KEY_BLOCK_BITS`.
pub const UBIFS_S_KEY_BLOCK_BITS: u32 = 29;
/// `UBIFS_S_KEY_BLOCK_MASK` and `UBIFS_S_KEY_HASH_MASK`.
pub const UBIFS_S_KEY_BLOCK_MASK: u32 = 0x1FFF_FFFF;
pub const UBIFS_S_KEY_HASH_MASK: u32 = UBIFS_S_KEY_BLOCK_MASK;

/// A simple-format key (`union ubifs_key`): the inode number, and the
/// key type over a 29-bit name hash or block number. Keys order as
/// `keys_cmp` orders them: by inode number, then by the second word.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Key {
    pub inum: u32,
    pub v: u32,
}

impl Key {
    /// `ino_key_init`.
    pub const fn ino(inum: u32) -> Self {
        Self {
            inum,
            v: UBIFS_INO_KEY << UBIFS_S_KEY_BLOCK_BITS,
        }
    }

    /// `data_key_init`.
    pub const fn data(inum: u32, block: u32) -> Self {
        Self {
            inum,
            v: (block & UBIFS_S_KEY_BLOCK_MASK) | (UBIFS_DATA_KEY << UBIFS_S_KEY_BLOCK_BITS),
        }
    }

    /// `dent_key_init_hash`.
    pub const fn dent(inum: u32, hash: u32) -> Self {
        Self {
            inum,
            v: (hash & UBIFS_S_KEY_HASH_MASK) | (UBIFS_DENT_KEY << UBIFS_S_KEY_BLOCK_BITS),
        }
    }

    /// `xent_key_init` from a hash.
    pub const fn xent(inum: u32, hash: u32) -> Self {
        Self {
            inum,
            v: (hash & UBIFS_S_KEY_HASH_MASK) | (UBIFS_XENT_KEY << UBIFS_S_KEY_BLOCK_BITS),
        }
    }

    /// `trun_key_init`.
    pub const fn trun(inum: u32) -> Self {
        Self {
            inum,
            v: UBIFS_TRUN_KEY << UBIFS_S_KEY_BLOCK_BITS,
        }
    }

    /// `lowest_ino_key`.
    pub const fn lowest(inum: u32) -> Self {
        Self { inum, v: 0 }
    }

    /// `highest_ino_key`.
    pub const fn highest(inum: u32) -> Self {
        Self {
            inum,
            v: 0xFFFF_FFFF,
        }
    }

    /// `key_type`.
    pub const fn key_type(&self) -> u32 {
        self.v >> UBIFS_S_KEY_BLOCK_BITS
    }

    /// `key_hash` / `key_block`: the low 29 bits.
    pub const fn low(&self) -> u32 {
        self.v & UBIFS_S_KEY_BLOCK_MASK
    }

    /// `is_hash_key`: a directory or extended-attribute entry.
    pub const fn is_hash(&self) -> bool {
        matches!(self.key_type(), UBIFS_DENT_KEY | UBIFS_XENT_KEY)
    }

    /// `key_read`: a simple key from its 8 on-flash bytes.
    pub fn read(b: &[u8]) -> Self {
        Self {
            inum: le32(b, 0),
            v: le32(b, 4),
        }
    }

    /// `key_write`: the key as a node stores it (16 bytes, zero-padded).
    pub fn to_bytes(self) -> [u8; UBIFS_MAX_KEY_LEN] {
        let mut b = [0u8; UBIFS_MAX_KEY_LEN];
        b[..4].copy_from_slice(&self.inum.to_le_bytes());
        b[4..8].copy_from_slice(&self.v.to_le_bytes());
        b
    }
}

/// `key_mask_hash`: 29 bits, and never 0, 1 or 2, which `readdir` uses
/// for ".", ".." and the end of the directory.
pub const fn key_mask_hash(hash: u32) -> u32 {
    let h = hash & UBIFS_S_KEY_HASH_MASK;
    if h <= 2 {
        h + 3
    } else {
        h
    }
}

/// `key_r5_hash`: the R5 hash of reiserfs, over signed chars.
pub fn key_r5_hash(s: &[u8]) -> u32 {
    let mut a: u32 = 0;
    for &b in s {
        let c = b as i8 as i32;
        a = a.wrapping_add((c << 4) as u32);
        a = a.wrapping_add((c >> 4) as u32);
        a = a.wrapping_mul(11);
    }
    key_mask_hash(a)
}

/// `key_test_hash`: the first four bytes of the name, for testing.
pub fn key_test_hash(s: &[u8]) -> u32 {
    let mut b = [0u8; 4];
    let n = s.len().min(4);
    b[..n].copy_from_slice(&s[..n]);
    key_mask_hash(u32::from_le_bytes(b))
}

/// The key hash a superblock names.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum KeyHash {
    R5,
    Test,
}

impl KeyHash {
    pub fn hash(self, name: &[u8]) -> u32 {
        match self {
            KeyHash::R5 => key_r5_hash(name),
            KeyHash::Test => key_test_hash(name),
        }
    }
}

/// The length limits `ubifs_check_node` holds each node type to
/// (`c->ranges`): a fixed length, or a `[min, max]` range.
#[derive(Copy, Clone, Debug, Default)]
pub struct Range {
    pub len: u32,
    pub min_len: u32,
    pub max_len: u32,
}

/// `init_constants_early` and `init_constants_sb`: the length ranges.
/// `idx_min` and `idx_max` are `ubifs_idx_node_sz` for one child and
/// for a full node, once the superblock is read.
pub fn node_ranges(
    leb_size: u32,
    idx_min: u32,
    idx_max: u32,
) -> [Range; UBIFS_NODE_TYPES_CNT as usize] {
    let fixed = |len: usize| Range {
        len: len as u32,
        ..Range::default()
    };
    let span = |min: usize, max: usize| Range {
        len: 0,
        min_len: min as u32,
        max_len: max as u32,
    };
    let mut r = [Range::default(); UBIFS_NODE_TYPES_CNT as usize];
    r[UBIFS_PAD_NODE as usize] = fixed(UBIFS_PAD_NODE_SZ);
    r[UBIFS_SB_NODE as usize] = fixed(UBIFS_SB_NODE_SZ);
    r[UBIFS_MST_NODE as usize] = fixed(UBIFS_MST_NODE_SZ);
    r[UBIFS_REF_NODE as usize] = fixed(UBIFS_REF_NODE_SZ);
    r[UBIFS_TRUN_NODE as usize] = fixed(UBIFS_TRUN_NODE_SZ);
    r[UBIFS_CS_NODE as usize] = fixed(UBIFS_CS_NODE_SZ);
    r[UBIFS_AUTH_NODE as usize] = span(UBIFS_AUTH_NODE_SZ, UBIFS_AUTH_NODE_SZ + UBIFS_MAX_HMAC_LEN);
    r[UBIFS_SIG_NODE as usize] = span(UBIFS_SIG_NODE_SZ, leb_size as usize - UBIFS_SB_NODE_SZ);
    r[UBIFS_INO_NODE as usize] = span(UBIFS_INO_NODE_SZ, UBIFS_MAX_INO_NODE_SZ);
    r[UBIFS_ORPH_NODE as usize] = span(UBIFS_ORPH_NODE_SZ + 8, leb_size as usize);
    r[UBIFS_DENT_NODE as usize] = span(UBIFS_DENT_NODE_SZ, UBIFS_MAX_DENT_NODE_SZ);
    r[UBIFS_XENT_NODE as usize] = span(UBIFS_XENT_NODE_SZ_MIN, UBIFS_MAX_XENT_NODE_SZ);
    r[UBIFS_DATA_NODE as usize] = span(UBIFS_DATA_NODE_SZ, UBIFS_MAX_DATA_NODE_SZ);
    r[UBIFS_IDX_NODE as usize] = span(idx_min as usize, idx_max as usize);
    r
}

/// `UBIFS_XENT_NODE_SZ` (the same structure as a directory entry).
const UBIFS_XENT_NODE_SZ_MIN: usize = UBIFS_DENT_NODE_SZ;

/// Why `ubifs_check_node` refused a node.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CheckError {
    /// Bad magic or CRC: `-EUCLEAN`.
    Unclean,
    /// Bad type or length: `-EINVAL`.
    Invalid,
}

/// `ubifs_check_node`: magic, type, length for the type, and CRC.
/// `buf` starts at the node and runs to the end of the LEB; `offs` is
/// the node's offset in its LEB.
pub fn check_node(
    ranges: &[Range; UBIFS_NODE_TYPES_CNT as usize],
    leb_size: u32,
    buf: &[u8],
    offs: u32,
) -> Result<(), CheckError> {
    if buf.len() < UBIFS_CH_SZ {
        return Err(CheckError::Invalid);
    }
    let ch = Ch::parse(buf);
    if ch.magic != UBIFS_NODE_MAGIC {
        return Err(CheckError::Unclean);
    }
    if ch.node_type >= UBIFS_NODE_TYPES_CNT {
        return Err(CheckError::Invalid);
    }
    let node_len = ch.len;
    if u64::from(node_len) + u64::from(offs) > u64::from(leb_size) {
        return Err(CheckError::Invalid);
    }
    let r = ranges[ch.node_type as usize];
    if r.max_len == 0 {
        if node_len != r.len {
            return Err(CheckError::Invalid);
        }
    } else if node_len < r.min_len || node_len > r.max_len {
        return Err(CheckError::Invalid);
    }
    if (node_len as usize) > buf.len() {
        return Err(CheckError::Invalid);
    }
    if node_crc(&buf[..node_len as usize]) != ch.crc {
        return Err(CheckError::Unclean);
    }
    Ok(())
}

/// `new_encode_dev`.
pub const fn new_encode_dev(major: u32, minor: u32) -> u32 {
    (minor & 0xff) | (major << 8) | ((minor & !0xff) << 12)
}

/// `new_decode_dev`, as `(major, minor)`.
pub const fn new_decode_dev(dev: u32) -> (u32, u32) {
    ((dev & 0xfff00) >> 8, (dev & 0xff) | ((dev >> 12) & 0xfff00))
}

/// `huge_decode_dev`: the 64-bit form, whose low 32 bits are
/// `new_encode_dev` of the device.
pub const fn huge_decode_dev(dev: u64) -> (u32, u32) {
    new_decode_dev(dev as u32)
}
