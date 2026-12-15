// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Pure ext4 superblock codec, compiled in both builds.
//!
//! This is the leaf the loadable `ext4.ko` mount path validates
//! with: magic, the EXTENTS incompat bit that defines ext4, the
//! supported-incompat mask, and the geometry/statfs fields. Field
//! offsets mirror `narf-drivers-fs-ext2::superblock::Superblock::
//! parse` (the built-in full decoder) — the built-in
//! `superblock::validate` runs this codec first, so the two
//! decoders cannot silently drift on the fields both read.
//!
//! References: Linux `fs/ext4/super.c::ext4_fill_super` (feature
//! gating), `include/uapi/linux/ext4_fs.h` (magic, feature bits).

/// ext family magic (`s_magic`, byte 56).
pub const EXT4_SUPER_MAGIC: u16 = 0xEF53;
/// `s_feature_incompat::EXTENTS` — ext4-defining.
pub const INCOMPAT_EXTENTS: u32 = 0x0040;
/// `s_feature_incompat::64BIT`.
pub const INCOMPAT_64BIT: u32 = 0x0080;
/// Incompat bits the driver implements (mirrors
/// `narf-drivers-fs-ext2::superblock::incompat::SUPPORTED`:
/// FILETYPE | RECOVER | EXTENTS | 64BIT | FLEX_BG | CSUM_SEED).
/// Any other incompat bit refuses the mount, read-only included —
/// the ext4 contract, not a module limitation.
pub const INCOMPAT_SUPPORTED: u32 = 0x0002 | 0x0004 | 0x0040 | 0x0080 | 0x0200 | 0x2000;
/// Largest `s_log_block_size` Linux mounts (64 KiB blocks).
pub const MAX_LOG_BLOCK_SIZE: u32 = 6;
/// Superblock offset from device start, always 1024 bytes.
pub const SUPERBLOCK_OFFSET: usize = 1024;
/// Superblock size on disk.
pub const SUPERBLOCK_LEN: usize = 1024;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CodecError {
    /// Buffer too short or magic wrong: not an ext-family volume.
    BadMagic,
    /// EXTENTS clear: ext2/ext3 flavour, not ext4.
    NotExt4,
    /// Unknown incompat bits (the offending mask).
    UnsupportedIncompat(u32),
    /// Geometry a mount must refuse (log block size, per-group 0).
    BadGeometry,
}

/// The superblock fields the module mount/statfs path needs.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Ext4Superblock {
    pub inodes_count: u32,
    pub free_inodes_count: u32,
    /// Total blocks, 64BIT-aware (`s_blocks_count_hi` at byte 336).
    pub blocks_count: u64,
    /// `s_free_blocks_count` low word (byte 12). The high word is
    /// not decoded in this slice, so statfs free-blocks on a
    /// >2^32-block volume understates; blocks_count is exact.
    pub free_blocks_count_lo: u32,
    pub log_block_size: u32,
    pub blocks_per_group: u32,
    pub inodes_per_group: u32,
    pub feature_incompat: u32,
    pub feature_ro_compat: u32,
    /// `s_state`: 1 = clean. A read-only mount of an unclean
    /// volume proceeds without journal replay (Linux ro behaviour
    /// without `noload` replays only when writable); the state is
    /// recorded so the caller can log it.
    pub state: u16,
}

impl Ext4Superblock {
    pub fn block_size(&self) -> u64 {
        1024u64 << self.log_block_size
    }

    /// Decode + validate from the superblock's first byte.
    pub fn parse(buf: &[u8]) -> Result<Self, CodecError> {
        if buf.len() < 104 {
            return Err(CodecError::BadMagic);
        }
        let u32le =
            |off: usize| u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]);
        if u16::from_le_bytes([buf[56], buf[57]]) != EXT4_SUPER_MAGIC {
            return Err(CodecError::BadMagic);
        }
        let feature_incompat = u32le(96);
        if feature_incompat & INCOMPAT_EXTENTS == 0 {
            return Err(CodecError::NotExt4);
        }
        let unknown = feature_incompat & !INCOMPAT_SUPPORTED;
        if unknown != 0 {
            return Err(CodecError::UnsupportedIncompat(unknown));
        }
        let log_block_size = u32le(24);
        let blocks_per_group = u32le(32);
        let inodes_per_group = u32le(40);
        if log_block_size > MAX_LOG_BLOCK_SIZE || blocks_per_group == 0 || inodes_per_group == 0 {
            return Err(CodecError::BadGeometry);
        }
        let blocks_lo = u64::from(u32le(4));
        let blocks_hi = if feature_incompat & INCOMPAT_64BIT != 0 && buf.len() >= 340 {
            u64::from(u32le(336))
        } else {
            0
        };
        Ok(Self {
            inodes_count: u32le(0),
            free_inodes_count: u32le(16),
            blocks_count: blocks_lo | (blocks_hi << 32),
            free_blocks_count_lo: u32le(12),
            log_block_size,
            blocks_per_group,
            inodes_per_group,
            feature_incompat,
            feature_ro_compat: u32le(100),
            state: u16::from_le_bytes([buf[58], buf[59]]),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn modelled_sb() -> [u8; 1024] {
        let mut sb = [0u8; 1024];
        let put = |sb: &mut [u8; 1024], off: usize, v: u32| {
            sb[off..off + 4].copy_from_slice(&v.to_le_bytes());
        };
        put(&mut sb, 0, 65536); // inodes
        put(&mut sb, 4, 262144); // blocks lo
        put(&mut sb, 12, 100000); // free blocks
        put(&mut sb, 16, 60000); // free inodes
        put(&mut sb, 24, 2); // 4 KiB blocks
        put(&mut sb, 32, 32768);
        put(&mut sb, 40, 8192);
        sb[56..58].copy_from_slice(&EXT4_SUPER_MAGIC.to_le_bytes());
        sb[58..60].copy_from_slice(&1u16.to_le_bytes());
        put(&mut sb, 96, INCOMPAT_EXTENTS | 0x0002);
        sb
    }

    #[test]
    fn parse_modelled_ext4() {
        let sb = Ext4Superblock::parse(&modelled_sb()).expect("ext4");
        assert_eq!(sb.block_size(), 4096);
        assert_eq!(sb.blocks_count, 262144);
        assert_eq!(sb.free_inodes_count, 60000);
    }

    #[test]
    fn refuses_non_ext4_and_unknown_incompat() {
        let mut sb = modelled_sb();
        sb[96..100].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(Ext4Superblock::parse(&sb), Err(CodecError::NotExt4));
        let mut sb = modelled_sb();
        sb[96..100].copy_from_slice(&(INCOMPAT_EXTENTS | 0x8000).to_le_bytes());
        assert_eq!(
            Ext4Superblock::parse(&sb),
            Err(CodecError::UnsupportedIncompat(0x8000))
        );
        let mut sb = modelled_sb();
        sb[56] = 0;
        assert_eq!(Ext4Superblock::parse(&sb), Err(CodecError::BadMagic));
    }

    #[test]
    fn blocks_count_64bit() {
        let mut sb = modelled_sb();
        sb[96..100].copy_from_slice(&(INCOMPAT_EXTENTS | INCOMPAT_64BIT).to_le_bytes());
        sb[336..340].copy_from_slice(&3u32.to_le_bytes());
        let parsed = Ext4Superblock::parse(&sb).expect("64bit");
        assert_eq!(parsed.blocks_count, (3u64 << 32) | 262144);
    }
}
