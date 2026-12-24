// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! ext2 superblock layout.
//!
//! Sources:
//! - Card, Ts'o, Tweedie. _Design and Implementation of the Second
//!   Extended Filesystem_, §"Physical Layout".
//!   <https://web.mit.edu/tytso/www/linux/ext2intro.html>
//! - Rusling, _The Second Extended File System: Internal Layout_,
//!   §"Superblock".
//! - OSDev Wiki, "Ext2 — Superblock":
//!   <https://wiki.osdev.org/Ext2#Superblock>
//!
//! No Linux/GRUB/e2fsprogs source was consulted; the field offsets
//! below come from the OSDev wiki + Rusling cross-check.

use super::group_desc::GroupDesc;
use super::EXT2_SUPER_MAGIC;

// ── Feature-flag constants (ext2/3/4 §1.1.2 in the e2fsprogs spec) ──

/// `s_feature_compat` bits — we tolerate any bit set here; the
/// driver ignores compat features it doesn't implement.
pub mod compat {
    pub const DIR_PREALLOC: u32 = 0x0001;
    pub const IMAGIC_INODES: u32 = 0x0002;
    /// HAS_JOURNAL — turns an ext2 volume into ext3.
    pub const HAS_JOURNAL: u32 = 0x0004;
    pub const EXT_ATTR: u32 = 0x0008;
    pub const RESIZE_INODE: u32 = 0x0010;
    pub const DIR_INDEX: u32 = 0x0020;
    pub const ORPHAN_FILE: u32 = 0x1000;
    /// `COMPAT_STABLE_INODES`: inode numbers never change (no shrinking),
    /// which fscrypt's IV_INO_LBLK_* policies rely on.
    pub const STABLE_INODES: u32 = 0x0800;
    /// `COMPAT_SPARSE_SUPER2`: superblock backups only in the two groups
    /// `s_backup_bgs` names.
    pub const SPARSE_SUPER2: u32 = 0x0200;
}

/// `s_feature_incompat` bits — if any unknown bit is set the
/// driver MUST refuse to mount (per the ext4 spec contract).
pub mod incompat {
    pub const COMPRESSION: u32 = 0x0001;
    pub const FILETYPE: u32 = 0x0002;
    pub const RECOVER: u32 = 0x0004;
    pub const JOURNAL_DEV: u32 = 0x0008;
    pub const META_BG: u32 = 0x0010;
    /// HAS_EXTENTS — file blocks via extent trees instead of
    /// indirect blocks. ext4-defining.
    pub const EXTENTS: u32 = 0x0040;
    /// 64BIT — block counts span more than 32 bits; group
    /// descriptors are 64 bytes.
    pub const SIXTYFOURBIT: u32 = 0x0080;
    pub const MMP: u32 = 0x0100;
    pub const FLEX_BG: u32 = 0x0200;
    pub const EA_INODE: u32 = 0x0400;
    pub const DIRDATA: u32 = 0x1000;
    pub const CSUM_SEED: u32 = 0x2000;
    pub const LARGEDIR: u32 = 0x4000;
    pub const INLINE_DATA: u32 = 0x8000;
    pub const ENCRYPT: u32 = 0x1_0000;
    pub const CASEFOLD: u32 = 0x2_0000;

    /// What this driver actually knows how to handle. Any bit set
    /// in the superblock that ISN'T in this mask means we refuse to
    /// mount (the volume uses a feature we'd misinterpret).
    // `CSUM_SEED` alters only the checksum seed; the mount path validates
    // that seed and mounts metadata-checksummed volumes read-only until all
    // metadata writers can regenerate their checksums.
    // `ENCRYPT` is fscrypt: encrypted inodes carry `EXT4_ENCRYPT_FL` and a
    // context xattr; everything else on disk is unchanged.
    pub const SUPPORTED: u32 =
        FILETYPE | EXTENTS | SIXTYFOURBIT | FLEX_BG | RECOVER | CSUM_SEED | ENCRYPT;
}

/// `s_feature_ro_compat` bits — if any unknown bit is set the
/// driver MUST refuse RW mounts but MAY allow RO mounts.
pub mod ro_compat {
    pub const SPARSE_SUPER: u32 = 0x0001;
    pub const LARGE_FILE: u32 = 0x0002;
    pub const BTREE_DIR: u32 = 0x0004;
    pub const HUGE_FILE: u32 = 0x0008;
    pub const GDT_CSUM: u32 = 0x0010;
    pub const DIR_NLINK: u32 = 0x0020;
    pub const EXTRA_ISIZE: u32 = 0x0040;
    pub const QUOTA: u32 = 0x0100;
    pub const BIGALLOC: u32 = 0x0200;
    pub const METADATA_CSUM: u32 = 0x0400;
    pub const READONLY: u32 = 0x1000;
    pub const PROJECT: u32 = 0x2000;
    pub const VERITY: u32 = 0x8000;
    /// The orphan file contains entries that must be replayed before a writer
    /// can safely reuse inodes or blocks.
    pub const ORPHAN_PRESENT: u32 = 0x1_0000;

    /// Features whose write-side layout this driver preserves. `GDT_CSUM`
    /// alone still uses CRC16, which is not implemented; metadata_csum
    /// supersedes it with CRC32C and is checked separately below.
    pub const WRITE_SUPPORTED: u32 =
        SPARSE_SUPER | LARGE_FILE | HUGE_FILE | GDT_CSUM | DIR_NLINK | EXTRA_ISIZE | METADATA_CSUM;

    /// `EXT4_FEATURE_RO_COMPAT_SUPP`: the features Linux knows. A bit
    /// outside it makes Linux refuse a read-write mount (EINVAL); a bit
    /// inside it but outside [`WRITE_SUPPORTED`] is one Linux writes and
    /// NARF does not.
    pub const LINUX_SUPPORTED: u32 = SPARSE_SUPER
        | LARGE_FILE
        | GDT_CSUM
        | DIR_NLINK
        | EXTRA_ISIZE
        | BTREE_DIR
        | HUGE_FILE
        | BIGALLOC
        | METADATA_CSUM
        | QUOTA
        | PROJECT
        | VERITY
        | ORPHAN_PRESENT;
}

/// What flavour of the ext family a superblock represents. Driver
/// dispatch (extent vs indirect-block reads, journal replay vs none,
/// etc.) keys on this.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ExtFlavour {
    /// Original ext2 — no journal, indirect-block addressing.
    Ext2,
    /// ext2 + journaling (`HAS_JOURNAL` compat flag, no extents).
    Ext3,
    /// ext3 + extents (the `EXTENTS` incompat flag is set, or 64BIT,
    /// or any other ext4-only incompat feature).
    Ext4,
}

/// Errors during feature inspection.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FeatureError {
    /// `s_feature_incompat` has a bit set we don't recognise; the
    /// volume uses a feature we'd misinterpret if we mounted.
    UnsupportedIncompat(u32),
}

/// Decoded ext2 superblock — the subset of fields this driver
/// actually uses. We deliberately do _not_ use `#[repr(C, packed)]`
/// for the full 1024-byte super-block because we only need a dozen
/// fields and reading them with `u32::from_le_bytes` is cheaper /
/// less unsafe than a full layout struct.
#[derive(Debug, Copy, Clone)]
pub struct Superblock {
    /// `s_inodes_count` — total inodes in the volume.
    pub inodes_count: u32,
    /// `s_blocks_count` — total blocks in the volume.
    pub blocks_count: u32,
    /// `s_first_data_block` — block number of group 0's superblock.
    /// Equals 1 on 1-KiB block volumes (the boot sector + superblock
    /// share block 0 only on >= 2-KiB-block volumes); equals 0 on
    /// 2 KiB / 4 KiB block volumes (superblock starts at byte 1024 of
    /// block 0). The block-group descriptor table sits in the block
    /// _after_ this one.
    pub first_data_block: u32,
    /// `s_log_block_size` — block size = 1024 << s_log_block_size.
    pub log_block_size: u32,
    /// `s_blocks_per_group`.
    pub blocks_per_group: u32,
    /// `s_inodes_per_group`.
    pub inodes_per_group: u32,
    /// `s_magic` — must be `0xEF53` for a valid ext2 volume.
    pub magic: u16,
    /// `s_rev_level` — 0 = good-old, 1 = dynamic. Determines whether
    /// `s_inode_size` is meaningful.
    pub rev_level: u32,
    /// `s_inode_size` — bytes per inode. Fixed at 128 on rev-0
    /// volumes; on rev-1 the field is meaningful and may be 256+.
    pub inode_size: u16,
    /// `s_feature_compat` (byte 92) — backwards-compatible features.
    /// `HAS_JOURNAL` here distinguishes ext3+ from ext2.
    pub feature_compat: u32,
    /// `s_feature_incompat` (byte 96) — features the driver MUST
    /// understand. Any bit outside [`incompat::SUPPORTED`] forces
    /// us to refuse the mount.
    pub feature_incompat: u32,
    /// `s_feature_ro_compat` (byte 100) — bits the driver MUST
    /// understand to write to the volume. Read-only mounts MAY
    /// proceed when unknown bits are set.
    pub feature_ro_compat: u32,
    /// `s_blocks_count_hi` (byte 336, ext4 64BIT only). When the
    /// 64BIT incompat bit is set, the effective block count is
    /// `(blocks_count_hi << 32) | blocks_count`.
    pub blocks_count_hi: u32,
    /// `s_desc_size` (byte 254) — bytes per group descriptor. 32
    /// for ext2/3, 64 for ext4 with 64BIT. Zero on legacy SBs.
    pub desc_size: u16,
    /// `s_state` (byte 58) — 1 = EXT2_VALID_FS (clean), 0 = unclean
    /// (the kernel set it to zero on mount and didn't get a chance
    /// to set it back to one before the system went away). Drives
    /// the journal-replay decision at mount time.
    pub state: u16,
    /// `s_journal_inum` (byte 224, rev-1+) — inode number that
    /// holds the journal file (typically 8). Used together with
    /// `compat::HAS_JOURNAL` to locate the JBD2 journal for replay.
    pub journal_inum: u32,
    /// `s_uuid` (offset 104). Used to derive the metadata checksum seed on
    /// ext4 filesystems that do not set `csum_seed`.
    pub uuid: [u8; 16],
    /// `s_checksum_seed` (offset 624). Meaningful only with
    /// `INCOMPAT_CSUM_SEED`.
    pub checksum_seed: u32,
    /// `s_hash_seed` (offset 236). The four-word secret used by ext3/4
    /// HTREE directory name hashes.
    pub hash_seed: [u32; 4],
    /// `s_want_extra_isize` (offset 350). Fresh ext4 inodes reserve this many
    /// bytes beyond the original 128-byte body for checksum/timestamp fields.
    pub want_extra_isize: u16,
    /// `s_min_extra_isize` (offset 348). Every inode has at least this many
    /// extra bytes; Linux rejects the mount when it (or
    /// `s_want_extra_isize`) exceeds `s_inode_size - 128` (audit row S9).
    pub min_extra_isize: u16,
    /// `s_orphan_file_inum` (offset 640), when `COMPAT_ORPHAN_FILE`
    /// is enabled.
    pub orphan_file_inum: u32,
    /// `s_def_hash_version` (offset 252): the hash a newly indexed
    /// directory gets (`make_indexed_dir`).
    pub def_hash_version: u8,
    /// `s_flags` (offset 352): `EXT2_FLAGS_{SIGNED,UNSIGNED}_HASH` and
    /// `EXT2_FLAGS_TEST_FILESYS`.
    pub flags: u32,
    /// `s_errors` (offset 0x3c): what to do when an error is detected
    /// ([`EXT4_ERRORS_CONTINUE`] and friends).
    pub errors: u16,
    /// `s_last_orphan` (offset 0xe8): head of the pre-orphan-file list of
    /// inodes still to be released. Nonzero after a crash on a volume
    /// without `orphan_file`.
    pub last_orphan: u32,
    /// `s_first_ino` (offset 0x54, rev 1+): the first non-reserved inode.
    pub first_ino_field: u32,
    /// `s_reserved_gdt_blocks` (offset 0xce): descriptor-table growth room
    /// after each superblock copy.
    pub reserved_gdt_blocks: u16,
    /// `s_backup_bgs` (offset 0x24c): the two backup groups under
    /// `sparse_super2`.
    pub backup_bgs: [u32; 2],
}

/// `s_errors`: keep going after an error.
pub const EXT4_ERRORS_CONTINUE: u16 = 1;
/// `s_errors`: remount read-only after an error.
pub const EXT4_ERRORS_RO: u16 = 2;
/// `s_errors`: panic after an error.
pub const EXT4_ERRORS_PANIC: u16 = 3;

/// `s_flags` bit: directory names hash as signed chars.
pub const EXT2_FLAGS_SIGNED_HASH: u32 = 0x0001;
/// `s_flags` bit: directory names hash as unsigned chars.
pub const EXT2_FLAGS_UNSIGNED_HASH: u32 = 0x0002;

/// `s_state` value meaning "filesystem was unmounted cleanly".
/// Linux `include/uapi/linux/ext2_fs.h::EXT2_VALID_FS`.
pub const EXT2_VALID_FS: u16 = 0x0001;
/// `s_state` "filesystem has errors detected". Mostly informational
/// for the mount path — we still trigger journal replay.
pub const EXT2_ERROR_FS: u16 = 0x0002;

/// `EXT4_MAX_BLOCK_LOG_SIZE - EXT4_MIN_BLOCK_LOG_SIZE` (Linux
/// `fs/ext4/super.c::ext4_load_super`): the largest `s_log_block_size`
/// Linux mounts. Block size is `1024 << s_log_block_size`, so this caps
/// it at 64 KiB — and keeps `block_size()`'s shift in range.
pub const MAX_LOG_BLOCK_SIZE: u32 = 6;
/// `EXT4_GOOD_OLD_INODE_SIZE` — the inode size of a rev-0 volume, and
/// the minimum of a rev-1 volume.
pub const GOOD_OLD_INODE_SIZE: u16 = 128;
/// `EXT4_GOOD_OLD_FIRST_INO` — the first non-reserved inode.
pub const GOOD_OLD_FIRST_INO: u32 = 11;
/// `EXT4_MIN_DESC_SIZE_64BIT` — smallest group-descriptor size with 64BIT.
pub const MIN_DESC_SIZE_64BIT: u16 = 64;
/// `EXT4_MAX_DESC_SIZE` (`EXT4_MIN_BLOCK_SIZE`) — largest group-descriptor
/// size. A descriptor never spans more than one (minimum-size) block,
/// which is also what keeps `gdt_blocks`' `block_size / desc_size`
/// divisor nonzero (audit row M3).
pub const MAX_DESC_SIZE: u16 = 1024;

/// Why a superblock's geometry was refused at mount.
///
/// One variant per audit row (cluster A, rows S1–S9 + M3), mirroring the
/// EINVAL rejections in Linux v7.3 `fs/ext4/super.c` (`ext4_load_super`,
/// `ext4_inode_info_init`, `ext4_block_group_meta_init`,
/// `ext4_check_geometry`). The mount path maps every variant to
/// `FsError::InvalidData` (EINVAL).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GeometryError {
    /// S3: `s_log_block_size > 6` (`ext4_load_super`).
    BadLogBlockSize(u32),
    /// S8: rev-1 `s_first_ino < 11` (`ext4_inode_info_init`).
    BadFirstIno(u32),
    /// S7: rev-1 `s_inode_size` is < 128, not a power of two, or larger
    /// than the block size (`ext4_inode_info_init`).
    BadInodeSize(u16),
    /// S9: with `EXTRA_ISIZE`, `s_want_extra_isize` or
    /// `s_min_extra_isize` exceeds `s_inode_size - 128`
    /// (`ext4_inode_info_init`).
    BadExtraIsize { want: u16, min: u16, max: u16 },
    /// S6: with 64BIT, `s_desc_size` is < 64, > 1024, or not a power of
    /// two (`ext4_block_group_meta_init`).
    BadDescSize(u16),
    /// S1: `s_blocks_per_group == 0` (`ext4_block_group_meta_init`).
    BlocksPerGroupZero,
    /// `s_blocks_per_group` is more than one block's worth of bits
    /// (`ext4_handle_clustersize`); a `bigalloc` bitmap counts clusters.
    BlocksPerGroupTooLarge(u32),
    /// S2: `s_inodes_per_group` is zero, below one block's worth of
    /// inodes, above one block bitmap's worth, or misaligned
    /// (`ext4_block_group_meta_init`).
    BadInodesPerGroup(u32),
    /// S4: `s_blocks_count` exceeds the device (`ext4_check_geometry`).
    BlocksCountExceedsDevice,
    /// S4: `s_first_data_block >= s_blocks_count` (`ext4_check_geometry`).
    FirstDataBlockBeyondEnd,
    /// S4: `s_first_data_block == 0` with a 1 KiB block size
    /// (`ext4_check_geometry`).
    FirstDataBlockZero,
    /// S4: the group count exceeds `(1 << 32) - desc_per_block`
    /// (`ext4_check_geometry`).
    GroupCountTooLarge(u64),
    /// S4 (adjacent check in the same `ext4_check_geometry`): `s_inodes_count
    /// != groups * s_inodes_per_group`.
    InodesCountMismatch {
        inodes_count: u32,
        groups_times_ipg: u64,
    },
}

/// Why a group descriptor was refused at mount.
///
/// One variant per failure in Linux v7.3 `fs/ext4/super.c`
/// (`ext4_check_descriptors`): a bitmap or inode table overlapping the
/// superblock or the group-descriptor table, or lying outside its own
/// group. The mount path maps every variant to `FsError::InvalidData`
/// (EINVAL) (audit cluster G, row M1).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DescriptorError {
    /// M1: `bg_block_bitmap` is the superblock block.
    BlockBitmapOverlapsSuperblock { group: u32, block: u64 },
    /// M1: `bg_block_bitmap` lies in the descriptor table.
    BlockBitmapOverlapsGdt { group: u32, block: u64 },
    /// M1: `bg_block_bitmap` is outside its group.
    BlockBitmapOutsideGroup { group: u32, block: u64 },
    /// M1: `bg_inode_bitmap` is the superblock block.
    InodeBitmapOverlapsSuperblock { group: u32, block: u64 },
    /// M1: `bg_inode_bitmap` lies in the descriptor table.
    InodeBitmapOverlapsGdt { group: u32, block: u64 },
    /// M1: `bg_inode_bitmap` is outside its group.
    InodeBitmapOutsideGroup { group: u32, block: u64 },
    /// M1: `bg_inode_table` is the superblock block.
    InodeTableOverlapsSuperblock { group: u32, block: u64 },
    /// M1: `bg_inode_table` lies in the descriptor table.
    InodeTableOverlapsGdt { group: u32, block: u64 },
    /// M1: `bg_inode_table` starts outside its group, or its
    /// `s_itb_per_group`-block span runs past the group's last block.
    InodeTableOutsideGroup { group: u32, block: u64 },
}

impl Superblock {
    /// Decode a superblock from a 1024-byte (or larger) buffer
    /// containing the superblock's bytes starting at byte 0.
    /// Returns `None` if the magic is wrong.
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < 96 {
            return None;
        }
        let magic = u16::from_le_bytes([buf[56], buf[57]]);
        if magic != EXT2_SUPER_MAGIC {
            return None;
        }

        let inodes_count = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let blocks_count = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let first_data_block = u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]);
        let log_block_size = u32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]);
        let blocks_per_group = u32::from_le_bytes([buf[32], buf[33], buf[34], buf[35]]);
        let inodes_per_group = u32::from_le_bytes([buf[40], buf[41], buf[42], buf[43]]);
        let rev_level = u32::from_le_bytes([buf[76], buf[77], buf[78], buf[79]]);
        let inode_size = if rev_level >= 1 && buf.len() >= 90 {
            u16::from_le_bytes([buf[88], buf[89]])
        } else {
            128
        };
        // Feature flags + ext4 extensions live in the rev-1 dynamic
        // tail of the superblock (bytes 84+). On rev-0 volumes
        // they're all zero so reading conservatively works.
        let feature_compat = if buf.len() >= 96 {
            u32::from_le_bytes([buf[92], buf[93], buf[94], buf[95]])
        } else {
            0
        };
        let feature_incompat = if buf.len() >= 100 {
            u32::from_le_bytes([buf[96], buf[97], buf[98], buf[99]])
        } else {
            0
        };
        let feature_ro_compat = if buf.len() >= 104 {
            u32::from_le_bytes([buf[100], buf[101], buf[102], buf[103]])
        } else {
            0
        };
        let desc_size = if buf.len() >= 256 {
            u16::from_le_bytes([buf[254], buf[255]])
        } else {
            0
        };
        // s_blocks_count_hi is in the 64-bit-only extended section
        // (byte 336). Reading only when present + when 64BIT bit
        // says it's meaningful.
        let blocks_count_hi = if buf.len() >= 340 && feature_incompat & incompat::SIXTYFOURBIT != 0
        {
            u32::from_le_bytes([buf[336], buf[337], buf[338], buf[339]])
        } else {
            0
        };
        // s_state (byte 58) — present even on rev-0 superblocks.
        let state = if buf.len() >= 60 {
            u16::from_le_bytes([buf[58], buf[59]])
        } else {
            0
        };
        // s_journal_inum (byte 224) lives in the rev-1 dynamic
        // tail. Zero on rev-0 / non-journaled volumes.
        let journal_inum = if buf.len() >= 228 {
            u32::from_le_bytes([buf[224], buf[225], buf[226], buf[227]])
        } else {
            0
        };
        let uuid = if buf.len() >= 120 {
            buf[104..120].try_into().expect("checked UUID bounds")
        } else {
            [0; 16]
        };
        let checksum_seed = if buf.len() >= 628 {
            u32::from_le_bytes([buf[624], buf[625], buf[626], buf[627]])
        } else {
            0
        };
        let hash_seed = if buf.len() >= 252 {
            core::array::from_fn(|i| {
                let off = 236 + i * 4;
                u32::from_le_bytes(buf[off..off + 4].try_into().expect("checked hash seed"))
            })
        } else {
            [0; 4]
        };
        let want_extra_isize = if buf.len() >= 352 {
            u16::from_le_bytes([buf[350], buf[351]])
        } else {
            0
        };
        let min_extra_isize = if buf.len() >= 350 {
            u16::from_le_bytes([buf[348], buf[349]])
        } else {
            0
        };
        let orphan_file_inum = if buf.len() >= 644 {
            u32::from_le_bytes([buf[640], buf[641], buf[642], buf[643]])
        } else {
            0
        };
        let def_hash_version = if buf.len() > 252 { buf[252] } else { 0 };
        let errors = if buf.len() >= 0x3e {
            u16::from_le_bytes([buf[0x3c], buf[0x3d]])
        } else {
            0
        };
        let first_ino_field = if buf.len() >= 0x58 {
            u32::from_le_bytes([buf[0x54], buf[0x55], buf[0x56], buf[0x57]])
        } else {
            0
        };
        let reserved_gdt_blocks = if buf.len() >= 0xd0 {
            u16::from_le_bytes([buf[0xce], buf[0xcf]])
        } else {
            0
        };
        let backup_bgs = if buf.len() >= 0x254 {
            [
                u32::from_le_bytes([buf[0x24c], buf[0x24d], buf[0x24e], buf[0x24f]]),
                u32::from_le_bytes([buf[0x250], buf[0x251], buf[0x252], buf[0x253]]),
            ]
        } else {
            [0; 2]
        };
        let last_orphan = if buf.len() >= 0xec {
            u32::from_le_bytes([buf[0xe8], buf[0xe9], buf[0xea], buf[0xeb]])
        } else {
            0
        };
        let flags = if buf.len() >= 356 {
            u32::from_le_bytes([buf[352], buf[353], buf[354], buf[355]])
        } else {
            0
        };

        Some(Self {
            inodes_count,
            blocks_count,
            first_data_block,
            log_block_size,
            blocks_per_group,
            inodes_per_group,
            magic,
            rev_level,
            inode_size,
            feature_compat,
            feature_incompat,
            feature_ro_compat,
            blocks_count_hi,
            desc_size,
            state,
            journal_inum,
            uuid,
            checksum_seed,
            hash_seed,
            want_extra_isize,
            min_extra_isize,
            orphan_file_inum,
            def_hash_version,
            flags,
            errors,
            last_orphan,
            first_ino_field,
            reserved_gdt_blocks,
            backup_bgs,
        })
    }

    /// `s_hash_unsigned` (`ext4_hash_info_init`): 3 when directory names
    /// hash as unsigned bytes, else 0. With neither `s_flags` bit set,
    /// Linux uses the platform's `char` signedness: signed on x86_64,
    /// unsigned on aarch64 (and records that choice on a read-write
    /// mount).
    pub fn hash_unsigned(&self) -> u8 {
        if self.flags & EXT2_FLAGS_UNSIGNED_HASH != 0 {
            3
        } else if self.flags & EXT2_FLAGS_SIGNED_HASH != 0 {
            0
        } else if core::ffi::c_char::MIN == 0 {
            3
        } else {
            0
        }
    }

    /// True iff `s_state` indicates a clean unmount (== EXT2_VALID_FS).
    /// Unclean volumes (state == 0) need journal replay before their
    /// metadata can be trusted.
    pub fn is_clean(&self) -> bool {
        self.state & EXT2_VALID_FS != 0
    }

    /// True iff the volume carries a JBD2 journal (HAS_JOURNAL compat
    /// bit set AND `s_journal_inum` is non-zero).
    pub fn has_journal(&self) -> bool {
        self.feature_compat & compat::HAS_JOURNAL != 0 && self.journal_inum != 0
    }

    /// True when ext4 metadata blocks carry CRC32C checksums.
    pub fn has_metadata_csum(&self) -> bool {
        self.feature_ro_compat & ro_compat::METADATA_CSUM != 0
    }

    /// True when ext4 supplies `s_checksum_seed` instead of deriving the
    /// metadata checksum seed from `s_uuid`.
    pub fn uses_csum_seed(&self) -> bool {
        self.feature_incompat & incompat::CSUM_SEED != 0
    }

    /// Whether all feature flags and dynamic recovery state permit direct
    /// metadata writes by this driver.
    ///
    /// NARF does not yet commit JBD2 transactions, replay the orphan file, or
    /// generate legacy `gdt_csum` CRC16 values. Such volumes remain readable
    /// but are mounted read-only until Linux/e2fsck leaves them clean or the
    /// missing writer is implemented.
    pub fn write_features_supported(&self) -> bool {
        let unknown_ro = self.feature_ro_compat & !ro_compat::WRITE_SUPPORTED;
        let needs_journal_recovery = self.feature_incompat & incompat::RECOVER != 0;
        let needs_orphan_recovery = self.feature_ro_compat & ro_compat::ORPHAN_PRESENT != 0;
        let legacy_gdt_csum =
            self.feature_ro_compat & ro_compat::GDT_CSUM != 0 && !self.has_metadata_csum();
        unknown_ro == 0 && !needs_journal_recovery && !needs_orphan_recovery && !legacy_gdt_csum
    }

    /// Classify the volume's flavour. Tracks ext-family evolution:
    /// HAS_JOURNAL bit promotes ext2 → ext3; any ext4-only incompat
    /// bit (EXTENTS / 64BIT / FLEX_BG / etc.) promotes further to ext4.
    pub fn flavour(&self) -> ExtFlavour {
        const EXT4_INCOMPAT_MASK: u32 = incompat::EXTENTS
            | incompat::SIXTYFOURBIT
            | incompat::FLEX_BG
            | incompat::EA_INODE
            | incompat::INLINE_DATA
            | incompat::LARGEDIR;
        if self.feature_incompat & EXT4_INCOMPAT_MASK != 0 {
            ExtFlavour::Ext4
        } else if self.feature_compat & compat::HAS_JOURNAL != 0 {
            ExtFlavour::Ext3
        } else {
            ExtFlavour::Ext2
        }
    }

    /// Verify the driver supports every `feature_incompat` bit set.
    /// Returns `UnsupportedIncompat(unknown_bits)` if not.
    /// Mount paths gate on this — refusing rather than corrupting.
    pub fn check_incompat_features(&self) -> Result<(), FeatureError> {
        let unknown = self.feature_incompat & !incompat::SUPPORTED;
        if unknown != 0 {
            return Err(FeatureError::UnsupportedIncompat(unknown));
        }
        Ok(())
    }

    /// Validate the decoded geometry the way Linux does at mount, before
    /// any of it is used in a division or an allocation.
    ///
    /// Mirrors, in Linux's order, `ext4_load_super` (S3),
    /// `ext4_inode_info_init` (S8, S7, S9), `ext4_block_group_meta_init`
    /// (S6, S1, S2) and `ext4_check_geometry` (S4). `device_capacity_blocks`
    /// and `device_logical_block_size` are the backing device's size in its
    /// own logical blocks; a zero capacity skips the device-size check,
    /// matching Linux's `if (blocks_count && ...)` guard.
    ///
    /// Callers must run this before `block_size()`, `block_group_count()`
    /// or any other geometry consumer: those assume validated geometry and
    /// divide by its fields unchecked. A corrupt superblock is EINVAL here,
    /// never a mount-time panic (audit cluster A, rows S1–S9 + M3).
    pub fn check_geometry(
        &self,
        device_capacity_blocks: u64,
        device_logical_block_size: u32,
    ) -> Result<(), GeometryError> {
        // S3 first: every later step calls `block_size()`, whose shift is
        // only in range once `log_block_size <= 6`.
        if self.log_block_size > MAX_LOG_BLOCK_SIZE {
            return Err(GeometryError::BadLogBlockSize(self.log_block_size));
        }
        let bs = self.block_size();

        // S8, S7, S9 — Linux `ext4_inode_info_init`; rev-0 volumes force
        // the good-old values in `parse`, so only rev-1+ is checked here.
        if self.rev_level != 0 {
            if self.first_ino_field < GOOD_OLD_FIRST_INO {
                return Err(GeometryError::BadFirstIno(self.first_ino_field));
            }
            if self.inode_size < GOOD_OLD_INODE_SIZE
                || !self.inode_size.is_power_of_two()
                || u32::from(self.inode_size) > bs
            {
                return Err(GeometryError::BadInodeSize(self.inode_size));
            }
        }
        // S9 — gated exactly as Linux gates it: only when the inode is
        // larger than the good-old body AND the volume claims EXTRA_ISIZE.
        // Without the feature Linux ignores the fields entirely.
        if self.inode_size > GOOD_OLD_INODE_SIZE
            && self.feature_ro_compat & ro_compat::EXTRA_ISIZE != 0
        {
            let max = self.inode_size - GOOD_OLD_INODE_SIZE;
            if self.want_extra_isize > max || self.min_extra_isize > max {
                return Err(GeometryError::BadExtraIsize {
                    want: self.want_extra_isize,
                    min: self.min_extra_isize,
                    max,
                });
            }
        }

        // S6 — Linux `ext4_block_group_meta_init`. Without 64BIT the
        // descriptor size is forced to 32 (see `effective_desc_size`), so
        // the field is only meaningful — and only checked — with 64BIT.
        // The 1024 cap is also what keeps `gdt_blocks`' `block_size /
        // desc_size` divisor nonzero (M3): `desc_size <= 1024 <= bs`.
        if self.feature_incompat & incompat::SIXTYFOURBIT != 0
            && (self.desc_size < MIN_DESC_SIZE_64BIT
                || self.desc_size > MAX_DESC_SIZE
                || !self.desc_size.is_power_of_two())
        {
            return Err(GeometryError::BadDescSize(self.desc_size));
        }

        // S1 + S2 — Linux `ext4_block_group_meta_init`. `inodes_per_block`
        // is nonzero here: S7 already bounded `inode_size <= block_size`.
        if self.blocks_per_group == 0 {
            return Err(GeometryError::BlocksPerGroupZero);
        }
        if self.feature_ro_compat & ro_compat::BIGALLOC == 0 && self.blocks_per_group > bs * 8 {
            return Err(GeometryError::BlocksPerGroupTooLarge(self.blocks_per_group));
        }
        let inodes_per_block = bs / u32::from(self.inode_size);
        if self.inodes_per_group < inodes_per_block
            || self.inodes_per_group > bs * 8
            || self.inodes_per_group % 8 != 0
            || self.inodes_per_group % inodes_per_block != 0
        {
            return Err(GeometryError::BadInodesPerGroup(self.inodes_per_group));
        }

        // S4 — Linux `ext4_check_geometry`.
        let total = self.total_blocks();
        let device_fs_blocks = if device_capacity_blocks == 0 {
            0
        } else {
            let blocks = (device_capacity_blocks as u128 * u128::from(device_logical_block_size))
                / u128::from(bs);
            u64::try_from(blocks).unwrap_or(u64::MAX)
        };
        if device_fs_blocks != 0 && total > device_fs_blocks {
            return Err(GeometryError::BlocksCountExceedsDevice);
        }
        if u64::from(self.first_data_block) >= total {
            return Err(GeometryError::FirstDataBlockBeyondEnd);
        }
        if self.first_data_block == 0 && self.log_block_size == 0 {
            return Err(GeometryError::FirstDataBlockZero);
        }
        // Group count in u128: `total + blocks_per_group` can overflow u64
        // when a corrupt superblock claims near-2^64 blocks.
        let groups = (total as u128 - u128::from(self.first_data_block))
            .div_ceil(u128::from(self.blocks_per_group));
        let desc_per_block = u128::from(bs) / u128::from(self.effective_desc_size() as u64);
        if groups > ((1u128 << 32) - desc_per_block) {
            return Err(GeometryError::GroupCountTooLarge(
                u64::try_from(groups).unwrap_or(u64::MAX),
            ));
        }
        // Bounded above by 2^32 - 1, so this and the product below fit u64.
        let groups_u64 = groups as u64;
        if u64::from(self.inodes_count) != groups_u64 * u64::from(self.inodes_per_group) {
            return Err(GeometryError::InodesCountMismatch {
                inodes_count: self.inodes_count,
                groups_times_ipg: groups_u64 * u64::from(self.inodes_per_group),
            });
        }
        Ok(())
    }

    /// Validate every group descriptor's geometry the way Linux does at
    /// mount (Linux v7.3 `fs/ext4/super.c::ext4_check_descriptors`):
    /// each group's block bitmap, inode bitmap and inode table lie inside
    /// the group and do not overlap the superblock or the group-descriptor
    /// table. The mount path maps every variant to `FsError::InvalidData`
    /// (EINVAL); a corrupt descriptor is a clean mount refusal, never a
    /// panic (audit cluster G, row M1).
    ///
    /// Callers must run [`Self::check_geometry`] first: this divides by
    /// `blocks_per_group` and uses [`Self::block_group_count`], both of
    /// which assume validated geometry, and relies on S2's guarantee that
    /// `inodes_per_group` is a whole number of inode-table blocks.
    ///
    /// Bounds, grounded in Linux v7.3 `ext4_check_descriptors`:
    /// - `first_block` starts at `s_first_data_block` and advances by
    ///   `s_blocks_per_group` per group — except with FLEX_BG, where
    ///   every group's `last_block` is `blocks_count - 1` and
    ///   `first_block` never advances (flex-bg groups share one metadata
    ///   pool, so "inside its group" is the whole volume).
    /// - `last_block` is `first_block + blocks_per_group - 1`, except
    ///   for the last group, whose end is `blocks_count - 1`.
    /// - The superblock block is `s_first_data_block` itself: block 1 on
    ///   a 1 KiB-block volume, block 0 otherwise — the superblock sits in
    ///   the first data block in both layouts.
    /// - The descriptor table starts at `s_first_data_block + 1` and
    ///   spans `div_ceil(groups * desc_size, block_size)` blocks
    ///   (`ext4_bg_num_gdb(sb, 0)` for a non-meta_bg volume, which is
    ///   all this driver mounts).
    /// - The inode table spans `s_itb_per_group =
    ///   inodes_per_group * inode_size / block_size` blocks.
    ///
    /// Deliberate deviation: Linux only *fails* a superblock/GDT overlap
    /// on a read-write mount and merely logs it on a read-only one; NARF
    /// rejects unconditionally, matching its other mount-time geometry
    /// checks (`check_geometry` likewise refuses outright). The checksum
    /// half of `ext4_check_descriptors` is not repeated here — the mount
    /// path already verifies every descriptor checksum while parsing.
    pub fn check_descriptors(&self, descs: &[GroupDesc]) -> Result<(), DescriptorError> {
        let bs = u64::from(self.block_size());
        let groups = u64::from(self.block_group_count());
        let flex_bg = self.feature_incompat & incompat::FLEX_BG != 0;
        // Inode-table blocks per group; exact by S2 (`inodes_per_group`
        // is a whole number of `block_size / inode_size`-inode blocks).
        let itb_per_group = u64::from(self.inodes_per_group) * u64::from(self.inode_size) / bs;
        // The superblock block, and the last block of the descriptor
        // table. `groups * desc_size` fits u64: `check_geometry` bounds
        // the group count below 2^32 and `desc_size` at 1024.
        let sb_block = u64::from(self.first_data_block);
        let gdt_blocks = (groups * u64::from(self.effective_desc_size() as u32)).div_ceil(bs);
        let last_bg_block = sb_block + gdt_blocks;

        let mut first_block = sb_block;
        for (i, gd) in descs.iter().enumerate() {
            let group = i as u32;
            let last_block = if flex_bg || u64::from(group) + 1 >= groups {
                self.total_blocks() - 1
            } else {
                first_block + u64::from(self.blocks_per_group) - 1
            };

            // Block bitmap: not the superblock, not the descriptor
            // table, inside the group.
            if gd.block_bitmap == sb_block {
                return Err(DescriptorError::BlockBitmapOverlapsSuperblock {
                    group,
                    block: gd.block_bitmap,
                });
            }
            if gd.block_bitmap > sb_block && gd.block_bitmap <= last_bg_block {
                return Err(DescriptorError::BlockBitmapOverlapsGdt {
                    group,
                    block: gd.block_bitmap,
                });
            }
            if gd.block_bitmap < first_block || gd.block_bitmap > last_block {
                return Err(DescriptorError::BlockBitmapOutsideGroup {
                    group,
                    block: gd.block_bitmap,
                });
            }

            // Inode bitmap: same three checks.
            if gd.inode_bitmap == sb_block {
                return Err(DescriptorError::InodeBitmapOverlapsSuperblock {
                    group,
                    block: gd.inode_bitmap,
                });
            }
            if gd.inode_bitmap > sb_block && gd.inode_bitmap <= last_bg_block {
                return Err(DescriptorError::InodeBitmapOverlapsGdt {
                    group,
                    block: gd.inode_bitmap,
                });
            }
            if gd.inode_bitmap < first_block || gd.inode_bitmap > last_block {
                return Err(DescriptorError::InodeBitmapOutsideGroup {
                    group,
                    block: gd.inode_bitmap,
                });
            }

            // Inode table: not the superblock, not the descriptor
            // table, and the whole `itb_per_group`-block span inside
            // the group. The span end is computed in u128: the table
            // start is attacker-controlled and near-`u64::MAX` plus the
            // span would overflow u64.
            if gd.inode_table == sb_block {
                return Err(DescriptorError::InodeTableOverlapsSuperblock {
                    group,
                    block: gd.inode_table,
                });
            }
            if gd.inode_table > sb_block && gd.inode_table <= last_bg_block {
                return Err(DescriptorError::InodeTableOverlapsGdt {
                    group,
                    block: gd.inode_table,
                });
            }
            if gd.inode_table < first_block
                || u128::from(gd.inode_table) + u128::from(itb_per_group) - 1
                    > u128::from(last_block)
            {
                return Err(DescriptorError::InodeTableOutsideGroup {
                    group,
                    block: gd.inode_table,
                });
            }

            if !flex_bg {
                first_block += u64::from(self.blocks_per_group);
            }
        }
        Ok(())
    }

    /// True iff the volume uses extent trees (vs ext2's indirect
    /// block pointers). Inode 0x80 i_flags carries a per-file
    /// extents bit too, but the volume-wide
    /// `feature_incompat::EXTENTS` is what tells the driver to even
    /// look at the eh_magic header.
    pub fn uses_extents(&self) -> bool {
        self.feature_incompat & incompat::EXTENTS != 0
    }

    /// Effective 64-bit block count. On 32-bit (ext2/3) volumes the
    /// high half is zero so this returns just `blocks_count`.
    pub fn total_blocks(&self) -> u64 {
        ((self.blocks_count_hi as u64) << 32) | self.blocks_count as u64
    }

    /// Effective group-descriptor size in bytes. 32 on ext2/3,
    /// 64 on ext4 with 64BIT. Falls back to 32 when `desc_size`
    /// is zero on a legacy superblock.
    pub fn effective_desc_size(&self) -> usize {
        if self.feature_incompat & incompat::SIXTYFOURBIT != 0 && self.desc_size >= 64 {
            self.desc_size as usize
        } else {
            32
        }
    }

    /// Block size in bytes — `1024 << s_log_block_size`. The minimum
    /// is 1024 (with `s_log_block_size == 0`).
    pub fn block_size(&self) -> u32 {
        1024u32 << self.log_block_size
    }

    /// Number of block groups in the volume, as `ext4_fill_super` computes
    /// it: `DIV_ROUND_UP(blocks_count - first_data_block, blocks_per_group)`.
    /// Group 0 starts at `s_first_data_block` (1 on a 1 KiB-block volume),
    /// so counting from block 0 could add a group that does not exist.
    ///
    /// Divides by `blocks_per_group` unchecked: callers must have run
    /// [`Self::check_geometry`] first (the mount path does, in
    /// `read_geometry`, before any use of this). After validation the
    /// count is below 2^32, so the `as u32` truncation is exact.
    pub fn block_group_count(&self) -> u32 {
        self.total_blocks()
            .saturating_sub(self.first_data_block as u64)
            .div_ceil(self.blocks_per_group as u64) as u32
    }

    /// Bytes per inode — for rev-0 volumes this is fixed at 128;
    /// rev-1+ uses the explicit `s_inode_size`.
    pub fn inode_size_bytes(&self) -> usize {
        self.inode_size as usize
    }

    /// `s_want_extra_isize` as `ext4_fill_super` works it out: the size of the
    /// fields after the first 128 bytes that Linux knows, or more if the volume
    /// asks for it. 0 for 128-byte inodes.
    pub fn new_extra_isize(&self) -> u16 {
        const KNOWN: u16 = 32;
        if self.inode_size <= GOOD_OLD_INODE_SIZE {
            0
        } else if self.feature_ro_compat & ro_compat::EXTRA_ISIZE != 0 {
            KNOWN.max(self.want_extra_isize).max(self.min_extra_isize)
        } else {
            KNOWN
        }
    }

    /// First non-reserved inode number for fresh allocations
    /// (`EXT4_FIRST_INO`): `EXT4_GOOD_OLD_FIRST_INO` (11) on a rev-0
    /// volume, `s_first_ino` otherwise.
    pub fn first_ino(&self) -> u32 {
        if self.rev_level == 0 || self.first_ino_field == 0 {
            11
        } else {
            self.first_ino_field
        }
    }
}
