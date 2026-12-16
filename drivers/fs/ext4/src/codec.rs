// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Pure ext4 on-disk codec, compiled in both builds.
//!
//! This is the leaf the loadable `ext4.ko` mount/read path
//! validates and decodes with: superblock magic, the EXTENTS
//! incompat bit that defines ext4, the supported-incompat mask,
//! geometry/statfs fields, and the read-only node decoders
//! (group descriptor, inode, extent tree node, directory entry)
//! the module consumer's lookup/readdir/read callbacks walk.
//! Field offsets mirror the built-in full decoders in
//! `narf-drivers-fs-ext2` (`superblock`/`group_desc`/`inode`/
//! `extent`/`dir`) — the built-in `superblock::validate` runs
//! this codec first, so the two cannot silently drift on the
//! fields both read. Everything here is pure byte decoding: no
//! allocation, no I/O, host-testable.
//!
//! References: Linux `fs/ext4/super.c::ext4_fill_super` (feature
//! gating), `include/uapi/linux/ext4_fs.h` (magic, feature bits).

/// ext family magic (`s_magic`, byte 56).
pub const EXT4_SUPER_MAGIC: u16 = 0xEF53;
/// `s_feature_incompat::EXTENTS` — ext4-defining.
pub const INCOMPAT_EXTENTS: u32 = 0x0040;
/// `s_feature_incompat::FILETYPE` — directory records carry a
/// `file_type` byte (the layout `check_dir_entry` decodes).
pub const INCOMPAT_FILETYPE: u32 = 0x0002;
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
/// `s_feature_ro_compat::BIGALLOC`: extent lengths count clusters,
/// not blocks. The read-only module consumer refuses such volumes
/// at mount rather than misreading every extent; the built-in
/// decoder is unaffected (this constant only names the bit).
pub const RO_COMPAT_BIGALLOC: u32 = 0x0200;
/// `i_flags::EXT4_EXTENTS_FL` — `i_block` holds an extent root.
pub const I_FLAG_EXTENTS: u32 = 0x0008_0000;
/// `i_flags::EXT4_INLINE_DATA_FL` — data inline in the inode.
/// The INLINE_DATA incompat bit is outside
/// [`INCOMPAT_SUPPORTED`], so a volume using it never mounts;
/// the per-inode bit is still refused on read (corrupt image).
pub const I_FLAG_INLINE_DATA: u32 = 0x1000_0000;
/// Root directory inode (`EXT4_ROOT_INO`).
pub const ROOT_INO: u32 = 2;
/// Extent header magic (`eh_magic`).
pub const EXTENT_MAGIC: u16 = 0xF30A;
/// `EXT4_MAX_EXTENT_DEPTH`.
pub const MAX_EXTENT_DEPTH: u16 = 5;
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
    /// `s_first_data_block` (byte 20): 1 on 1 KiB-block volumes,
    /// else 0. The group descriptor table starts one block later.
    pub first_data_block: u32,
    /// `s_rev_level` (byte 76).
    pub rev_level: u32,
    /// Bytes per inode: `s_inode_size` (byte 88) on rev-1
    /// volumes, the fixed 128 on rev-0.
    pub inode_size: u16,
    /// `s_desc_size` (byte 254), raw; see
    /// [`Self::effective_desc_size`].
    pub desc_size: u16,
    pub feature_compat: u32,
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

    /// Group descriptor stride: `s_desc_size` when 64BIT makes it
    /// meaningful (and sane), else the ext2/3 32. Mirrors
    /// `Superblock::effective_desc_size` in the ext2 sibling.
    pub fn effective_desc_size(&self) -> usize {
        if self.feature_incompat & INCOMPAT_64BIT != 0 && self.desc_size >= 64 {
            self.desc_size as usize
        } else {
            32
        }
    }

    /// Block groups in the volume.
    pub fn group_count(&self) -> u64 {
        let data = self
            .blocks_count
            .saturating_sub(u64::from(self.first_data_block));
        data.div_ceil(u64::from(self.blocks_per_group.max(1)))
    }

    /// First block of the group descriptor table.
    pub fn gdt_start_block(&self) -> u64 {
        u64::from(self.first_data_block) + 1
    }

    /// Geometry the read-only module consumer additionally
    /// requires before it will serve paths, beyond [`Self::parse`]
    /// (whose verdict the built-in path shares and which must not
    /// grow module-only refusals): block size the consumer's
    /// fixed buffers hold, a sane inode/descriptor stride, a
    /// first-data-block inside the volume, FILETYPE directory
    /// records, and no BIGALLOC (cluster-counted extents). `Err(())` = refuse the mount
    /// `-EINVAL`, honestly, instead of misreading the volume.
    pub fn check_ro_geometry(&self, max_block_size: u64) -> Result<(), ()> {
        let bs = self.block_size();
        if bs > max_block_size
            || self.feature_incompat & INCOMPAT_FILETYPE == 0
            || self.feature_ro_compat & RO_COMPAT_BIGALLOC != 0
            || u64::from(self.first_data_block) >= self.blocks_count
            || self.blocks_count > (1u64 << 48)
            || u64::from(self.inodes_per_group) > bs * 8
            || (self.log_block_size == 0 && self.first_data_block == 0)
            || self.inodes_count == 0
        {
            return Err(());
        }
        if self.rev_level != 0
            && (self.inode_size < 128
                || !self.inode_size.is_power_of_two()
                || u64::from(self.inode_size) > bs)
        {
            return Err(());
        }
        if self.feature_incompat & INCOMPAT_64BIT != 0
            && (self.desc_size < 64 || self.desc_size > 1024 || !self.desc_size.is_power_of_two())
        {
            return Err(());
        }
        Ok(())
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
        let rev_level = if buf.len() >= 80 { u32le(76) } else { 0 };
        Ok(Self {
            inodes_count: u32le(0),
            free_inodes_count: u32le(16),
            blocks_count: blocks_lo | (blocks_hi << 32),
            free_blocks_count_lo: u32le(12),
            log_block_size,
            blocks_per_group,
            inodes_per_group,
            first_data_block: u32le(20),
            rev_level,
            inode_size: if rev_level >= 1 && buf.len() >= 90 {
                u16::from_le_bytes([buf[88], buf[89]])
            } else {
                128
            },
            desc_size: if buf.len() >= 256 {
                u16::from_le_bytes([buf[254], buf[255]])
            } else {
                0
            },
            feature_compat: u32le(92),
            feature_incompat,
            feature_ro_compat: u32le(100),
            state: u16::from_le_bytes([buf[58], buf[59]]),
        })
    }
}

fn rd16(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}
fn rd32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

/// The group-descriptor fields the read path needs: where the
/// group's inode table starts. Offsets mirror
/// `narf-drivers-fs-ext2::group_desc::GroupDesc::parse_sized`
/// (`bg_inode_table` at 8, `_hi` at 40 with a 64-byte descriptor).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct GroupDesc {
    pub inode_table: u64,
}

impl GroupDesc {
    pub fn parse(buf: &[u8], desc_size: usize) -> Option<Self> {
        if desc_size < 32 || buf.len() < desc_size {
            return None;
        }
        let lo = u64::from(rd32(buf, 8));
        let hi = if desc_size >= 64 {
            u64::from(rd32(buf, 40)) << 32
        } else {
            0
        };
        Some(Self {
            inode_table: lo | hi,
        })
    }
}

/// Node kind the phase-2a ABI reports (Linux `d_type`:
/// `DT_REG` 8, `DT_DIR` 4, `DT_LNK` 10). Other `i_mode` types
/// (device, fifo, socket) have no node-ops kind in this slice:
/// lookup refuses them `-EIO`-class rather than misreporting
/// them as regular files — a stated phase-2b remainder.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum NodeKind {
    File,
    Dir,
    Symlink,
}

impl NodeKind {
    pub fn d_type(self) -> u32 {
        match self {
            Self::File => 8,
            Self::Dir => 4,
            Self::Symlink => 10,
        }
    }
    /// Kind from a directory entry's `file_type` byte (ext4
    /// on-disk values 1/2/7, NOT `d_type`). `None` for
    /// unknown/other: the caller falls back to reading the
    /// inode, never guesses.
    pub fn from_dir_file_type(file_type: u8) -> Option<Self> {
        match file_type {
            1 => Some(Self::File),
            2 => Some(Self::Dir),
            7 => Some(Self::Symlink),
            _ => None,
        }
    }
}

/// Decoded inode subset the read path needs. Offsets mirror
/// `narf-drivers-fs-ext2::inode::Inode::parse`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Inode {
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    /// `i_size_lo | i_size_high << 32` (byte 108).
    pub size: u64,
    pub links_count: u16,
    /// `i_blocks` low word, 512-byte sectors (byte 28).
    pub blocks_lo: u32,
    pub flags: u32,
    /// `i_file_acl` (+ high halfword at 118): external xattr
    /// block, for the fast-symlink sector accounting.
    pub file_acl: u64,
    /// `i_block[60]` raw: extent root, indirect pointers, or a
    /// fast symlink's target text.
    pub i_block: [u8; 60],
}

impl Inode {
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < 128 {
            return None;
        }
        let mut i_block = [0u8; 60];
        i_block.copy_from_slice(&buf[40..100]);
        Some(Self {
            mode: rd16(buf, 0),
            uid: u32::from(rd16(buf, 2)) | (u32::from(rd16(buf, 120)) << 16),
            gid: u32::from(rd16(buf, 24)) | (u32::from(rd16(buf, 122)) << 16),
            size: u64::from(rd32(buf, 4)) | (u64::from(rd32(buf, 108)) << 32),
            links_count: rd16(buf, 26),
            blocks_lo: rd32(buf, 28),
            flags: rd32(buf, 32),
            file_acl: u64::from(rd32(buf, 104)) | (u64::from(rd16(buf, 118)) << 32),
            i_block,
        })
    }

    pub fn kind(&self) -> Option<NodeKind> {
        match self.mode & 0xF000 {
            0x8000 => Some(NodeKind::File),
            0x4000 => Some(NodeKind::Dir),
            0xA000 => Some(NodeKind::Symlink),
            _ => None,
        }
    }

    pub fn perms(&self) -> u32 {
        u32::from(self.mode & 0o7777)
    }

    pub fn uses_extents(&self) -> bool {
        self.flags & I_FLAG_EXTENTS != 0
    }

    /// Linux `ext4_inode_is_fast_symlink` (non-`ea_inode` arm,
    /// as the ext2 sibling decodes it): target text lives in
    /// `i_block`, no data blocks. `ea_inode` is outside the
    /// supported incompat mask, so that arm cannot occur.
    pub fn is_fast_symlink(&self, block_size: u64) -> bool {
        if self.kind() != Some(NodeKind::Symlink) || self.flags & I_FLAG_INLINE_DATA != 0 {
            return false;
        }
        let ea_sectors = if self.file_acl != 0 {
            (block_size >> 9) as u32
        } else {
            0
        };
        self.blocks_lo.wrapping_sub(ea_sectors) == 0
    }

    /// Indirect-block pointer `idx` of `i_block` (non-extent
    /// inodes: 12 direct + single/double/triple).
    pub fn block_ptr(&self, idx: usize) -> u32 {
        rd32(&self.i_block, idx * 4)
    }
}

/// One extent-tree node header (12 bytes).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ExtentHeader {
    pub entries: u16,
    pub max: u16,
    pub depth: u16,
}

impl ExtentHeader {
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < 12 || rd16(buf, 0) != EXTENT_MAGIC {
            return None;
        }
        Some(Self {
            entries: rd16(buf, 2),
            max: rd16(buf, 4),
            depth: rd16(buf, 6),
        })
    }
}

/// What one extent node says about a logical block.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ExtentLookup {
    /// Mapped; `uninitialized` extents read as zeros.
    Mapped { physical: u64, uninitialized: bool },
    /// No extent covers it: a hole, reads as zeros.
    Hole,
    /// Descend into this child extent block.
    Deeper { child_block: u64 },
    /// Malformed node: refuse, never mismap.
    Corrupt,
}

/// Resolve `logical` against one extent node held in `buf`
/// (`buf` is the inode's 60-byte `i_block` for the root, a full
/// filesystem block below it). Validation mirrors the ext2
/// sibling's extent walker: entries within capacity and buffer,
/// strictly increasing keys, non-zero lengths, physical range
/// inside the volume. A leaf extent of exactly 32768 blocks is
/// initialized; `ee_len > 32768` is uninitialized with real
/// length `ee_len - 32768` (`EXT_INIT_MAX_LEN`).
pub fn extent_lookup(buf: &[u8], logical: u32, blocks_count: u64) -> ExtentLookup {
    let Some(hdr) = ExtentHeader::parse(buf) else {
        return ExtentLookup::Corrupt;
    };
    let entries = usize::from(hdr.entries);
    if hdr.entries > hdr.max
        || hdr.depth > MAX_EXTENT_DEPTH
        || 12 + entries * 12 > buf.len()
        || (hdr.depth > 0 && entries == 0)
    {
        return ExtentLookup::Corrupt;
    }
    let mut prev_key: Option<u32> = None;
    if hdr.depth == 0 {
        for i in 0..entries {
            let e = &buf[12 + i * 12..24 + i * 12];
            let ee_block = rd32(e, 0);
            let raw_len = rd16(e, 4);
            if raw_len == 0 || prev_key.is_some_and(|p| ee_block <= p) {
                return ExtentLookup::Corrupt;
            }
            prev_key = Some(ee_block);
            let uninitialized = raw_len > 0x8000;
            let len = u64::from(if uninitialized {
                raw_len - 0x8000
            } else {
                raw_len
            });
            let physical = (u64::from(rd16(e, 6)) << 32) | u64::from(rd32(e, 8));
            if physical == 0 || physical + len > blocks_count {
                return ExtentLookup::Corrupt;
            }
            if logical >= ee_block && u64::from(logical) < u64::from(ee_block) + len {
                return ExtentLookup::Mapped {
                    physical: physical + u64::from(logical - ee_block),
                    uninitialized,
                };
            }
        }
        ExtentLookup::Hole
    } else {
        // Index node: descend into the last entry whose key is
        // <= logical; before the first key is a hole.
        let mut chosen: Option<u64> = None;
        for i in 0..entries {
            let e = &buf[12 + i * 12..24 + i * 12];
            let ei_block = rd32(e, 0);
            if prev_key.is_some_and(|p| ei_block <= p) {
                return ExtentLookup::Corrupt;
            }
            prev_key = Some(ei_block);
            let leaf = u64::from(rd32(e, 4)) | (u64::from(rd16(e, 8)) << 32);
            if leaf == 0 || leaf >= blocks_count {
                return ExtentLookup::Corrupt;
            }
            if ei_block <= logical {
                chosen = Some(leaf);
            }
        }
        match chosen {
            Some(child_block) => ExtentLookup::Deeper { child_block },
            None => ExtentLookup::Hole,
        }
    }
}

/// One validated directory record.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DirEntry<'a> {
    pub inode: u32,
    pub rec_len: u16,
    pub file_type: u8,
    pub name: &'a [u8],
}

/// Validate + decode the record at `buf[off..]`, mirroring Linux
/// `__ext4_check_dir_entry` as the ext2 sibling's
/// `check_dir_entry` does: header inside the block, `rec_len`
/// at least the minimal record, multiple of 4, record inside
/// the block, live entries named with an inode in range.
/// Deleted slots and the metadata_csum checksum tail pass
/// (inode 0), as in Linux.
pub fn check_dir_entry(buf: &[u8], off: usize, inodes_count: u32) -> Option<DirEntry<'_>> {
    let rest = buf.get(off..)?;
    if rest.len() < 8 {
        return None;
    }
    let inode = rd32(rest, 0);
    let rec_len = rd16(rest, 4);
    let name_len = rest[6];
    let minimal = ((u16::from(name_len) + 8 + 3) & !3).max(12);
    if rec_len < minimal || rec_len % 4 != 0 || usize::from(rec_len) > rest.len() {
        return None;
    }
    if inode != 0 && (name_len == 0 || inode > inodes_count) {
        return None;
    }
    Some(DirEntry {
        inode,
        rec_len,
        file_type: rest[7],
        name: &rest[8..8 + usize::from(name_len)],
    })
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

    #[test]
    fn ro_geometry_gates() {
        let mut raw = modelled_sb();
        raw[76..80].copy_from_slice(&1u32.to_le_bytes()); // rev 1
        raw[88..90].copy_from_slice(&256u16.to_le_bytes()); // inode size
        let sb = Ext4Superblock::parse(&raw).expect("ext4");
        assert_eq!(sb.inode_size, 256);
        assert_eq!(sb.effective_desc_size(), 32);
        assert_eq!(sb.gdt_start_block(), 1);
        assert_eq!(sb.group_count(), 8);
        assert!(sb.check_ro_geometry(4096).is_ok());
        // Block size past the consumer's buffers, and BIGALLOC,
        // refuse rather than misread.
        assert!(sb.check_ro_geometry(1024).is_err());
        let mut raw = raw;
        raw[100..104].copy_from_slice(&RO_COMPAT_BIGALLOC.to_le_bytes());
        let sb = Ext4Superblock::parse(&raw).expect("ext4");
        assert!(sb.check_ro_geometry(4096).is_err());
    }

    #[test]
    fn group_desc_and_inode_decode() {
        let mut desc = [0u8; 64];
        desc[8..12].copy_from_slice(&100u32.to_le_bytes());
        desc[40..44].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(
            GroupDesc::parse(&desc, 64).expect("desc").inode_table,
            (2u64 << 32) | 100
        );
        assert_eq!(GroupDesc::parse(&desc, 32).expect("desc").inode_table, 100);

        let mut raw = [0u8; 256];
        raw[0..2].copy_from_slice(&0o100644u16.to_le_bytes());
        raw[2..4].copy_from_slice(&1000u16.to_le_bytes());
        raw[4..8].copy_from_slice(&12345u32.to_le_bytes());
        raw[24..26].copy_from_slice(&100u16.to_le_bytes());
        raw[26..28].copy_from_slice(&1u16.to_le_bytes());
        raw[32..36].copy_from_slice(&I_FLAG_EXTENTS.to_le_bytes());
        raw[108..112].copy_from_slice(&1u32.to_le_bytes()); // size hi
        let inode = Inode::parse(&raw).expect("inode");
        assert_eq!(inode.kind(), Some(NodeKind::File));
        assert_eq!(inode.perms(), 0o644);
        assert_eq!(inode.uid, 1000);
        assert_eq!(inode.size, (1u64 << 32) | 12345);
        assert!(inode.uses_extents());
    }

    fn extent_root(entries: &[(u32, u16, u64)], depth: u16) -> [u8; 60] {
        let mut buf = [0u8; 60];
        buf[0..2].copy_from_slice(&EXTENT_MAGIC.to_le_bytes());
        buf[2..4].copy_from_slice(&(entries.len() as u16).to_le_bytes());
        buf[4..6].copy_from_slice(&4u16.to_le_bytes());
        buf[6..8].copy_from_slice(&depth.to_le_bytes());
        for (i, &(logical, len, physical)) in entries.iter().enumerate() {
            let e = 12 + i * 12;
            buf[e..e + 4].copy_from_slice(&logical.to_le_bytes());
            if depth == 0 {
                buf[e + 4..e + 6].copy_from_slice(&len.to_le_bytes());
                buf[e + 6..e + 8].copy_from_slice(&((physical >> 32) as u16).to_le_bytes());
                buf[e + 8..e + 12].copy_from_slice(&(physical as u32).to_le_bytes());
            } else {
                buf[e + 4..e + 8].copy_from_slice(&(physical as u32).to_le_bytes());
                buf[e + 8..e + 10].copy_from_slice(&((physical >> 32) as u16).to_le_bytes());
            }
        }
        buf
    }

    #[test]
    fn extent_leaf_hole_uninit_and_corrupt() {
        // [0..4)->100, hole, [8..10) uninitialized ->200.
        let root = extent_root(&[(0, 4, 100), (8, 0x8002, 200)], 0);
        assert_eq!(
            extent_lookup(&root, 3, 1000),
            ExtentLookup::Mapped {
                physical: 103,
                uninitialized: false
            }
        );
        assert_eq!(extent_lookup(&root, 5, 1000), ExtentLookup::Hole);
        assert_eq!(
            extent_lookup(&root, 9, 1000),
            ExtentLookup::Mapped {
                physical: 201,
                uninitialized: true
            }
        );
        // Exactly 32768 is initialized, not uninitialized.
        let root = extent_root(&[(0, 32768, 100)], 0);
        assert_eq!(
            extent_lookup(&root, 0, 1 << 20),
            ExtentLookup::Mapped {
                physical: 100,
                uninitialized: false
            }
        );
        // Out-of-volume physical range and bad magic corrupt.
        let root = extent_root(&[(0, 4, 999)], 0);
        assert_eq!(extent_lookup(&root, 0, 1000), ExtentLookup::Corrupt);
        let mut root = extent_root(&[(0, 4, 100)], 0);
        root[0] = 0;
        assert_eq!(extent_lookup(&root, 0, 1000), ExtentLookup::Corrupt);
    }

    #[test]
    fn extent_index_descent() {
        let root = extent_root(&[(0, 0, 50), (16, 0, 60)], 1);
        assert_eq!(
            extent_lookup(&root, 20, 1000),
            ExtentLookup::Deeper { child_block: 60 }
        );
        assert_eq!(
            extent_lookup(&root, 0, 1000),
            ExtentLookup::Deeper { child_block: 50 }
        );
    }

    #[test]
    fn dir_entry_validation() {
        let mut block = [0u8; 64];
        // Live entry "hi" -> inode 12, file, rec_len 12; then a
        // deleted slot tiling the rest.
        block[0..4].copy_from_slice(&12u32.to_le_bytes());
        block[4..6].copy_from_slice(&12u16.to_le_bytes());
        block[6] = 2;
        block[7] = 1;
        block[8..10].copy_from_slice(b"hi");
        block[16..18].copy_from_slice(&52u16.to_le_bytes());
        let entry = check_dir_entry(&block, 0, 100).expect("entry");
        assert_eq!(entry.inode, 12);
        assert_eq!(entry.name, b"hi");
        assert_eq!(
            NodeKind::from_dir_file_type(entry.file_type),
            Some(NodeKind::File)
        );
        let deleted = check_dir_entry(&block, 12, 100).expect("deleted");
        assert_eq!(deleted.inode, 0);
        // Inode past s_inodes_count, and a rec_len that does not
        // tile, both refuse.
        assert!(check_dir_entry(&block, 0, 11).is_none());
        block[4..6].copy_from_slice(&10u16.to_le_bytes());
        assert!(check_dir_entry(&block, 0, 100).is_none());
    }

    #[test]
    fn fast_symlink_detection() {
        let mut raw = [0u8; 128];
        raw[0..2].copy_from_slice(&0o120777u16.to_le_bytes());
        raw[4..8].copy_from_slice(&3u32.to_le_bytes());
        raw[40..43].copy_from_slice(b"etc");
        let inode = Inode::parse(&raw).expect("inode");
        assert!(inode.is_fast_symlink(4096));
        assert_eq!(&inode.i_block[..3], b"etc");
        raw[28..32].copy_from_slice(&8u32.to_le_bytes()); // i_blocks
        let inode = Inode::parse(&raw).expect("inode");
        assert!(!inode.is_fast_symlink(4096));
    }
}
