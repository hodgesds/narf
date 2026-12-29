// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! ext2 directory mutation surface — create / mkdir / unlink / rmdir
//! / rename / hardlink / symlink, built on top of the splice helpers in
//! `dir::splice` and the block / inode allocators in `volume`.
//!
//! Splits cleanly from `volume.rs` to keep the read-side / mount-side
//! surface there from ballooning. All methods take `&Ext2Volume<B>`
//! and drive the disk through the existing `authoritative_inode` (the
//! cached inode when a node is live — a deferred writeback inode is ahead
//! of the disk copy, and starting from the disk copy would write the stale
//! size/block map back over it) / `write_inode`
//! / `write_inode_data` / `truncate_inode` helpers.
//!
//! Sources (post-relicense — NARF is GPL-2.0+ as of 2026-05-20):
//! - Linux `fs/ext2/dir.c`  — `ext2_add_link`, `ext2_delete_entry`,
//!   `ext2_make_empty`, `ext2_empty_dir`.
//! - Linux `fs/ext2/namei.c` — `ext2_create`, `ext2_mkdir`,
//!   `ext2_unlink`, `ext2_rmdir`, `ext2_link`, `ext2_symlink`,
//!   `ext2_rename`.
//! - OSDev Wiki, "Ext2 — Directory Entry" — wire format reference.

use alloc::vec;
use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbArc;

use narf_block::BlockDevice;
use narf_filesystem::{FsError, NewDirAttrs};

use super::dir::{check_dir_entry, ftype, rec_len_from_disk, splice};
use super::htree::{self, DxRoot};
use super::inode::{
    Inode, InodeTime, S_IFBLK, S_IFCHR, S_IFDIR, S_IFIFO, S_IFLNK, S_IFMT, S_IFREG, S_IFSOCK,
};
use super::metadata_csum;
use super::node::Ext2Node;
use super::superblock::compat;
use super::volume::Ext2Volume;

/// What kind of dirent type byte to write for a given inode mode.
fn ftype_for_mode(mode: u16) -> u8 {
    match mode & S_IFMT {
        S_IFDIR => ftype::DIR,
        S_IFREG => ftype::REGULAR,
        S_IFLNK => ftype::SYMLINK,
        S_IFSOCK => ftype::SOCK,
        S_IFCHR => ftype::CHRDEV,
        S_IFBLK => ftype::BLKDEV,
        S_IFIFO => ftype::FIFO,
        _ => ftype::UNKNOWN,
    }
}

/// Whether the record that directory block `block` opens with spans all of
/// it, as the fake one of a `dx_node` does.
fn first_record_fills(block: &[u8]) -> bool {
    rec_len_from_disk([block[4], block[5]]) as usize == block.len()
}

/// What a rename does besides moving the name.
#[derive(Clone, Copy, Debug)]
pub(crate) struct RenameOpts {
    /// `RENAME_NOREPLACE`.
    pub(crate) noreplace: bool,
    /// `RENAME_WHITEOUT`: the user and group of the whiteout.
    pub(crate) whiteout: Option<(u32, u32)>,
}

/// One name of an exchange, and what it names.
struct ExchangeSide<'a> {
    dir_no: u32,
    dir: Inode,
    name: &'a [u8],
    ino: u32,
    inode: Inode,
}

/// `EXT4_LINK_MAX`.
const EXT4_LINK_MAX: u16 = 65000;

/// `ext4_inc_count`: a directory past `EXT4_LINK_MAX` links (possible only
/// with `dir_nlink` on an indexed directory) counts 1, meaning "many", and
/// stays 1.
fn inc_count(inode: &mut Inode) {
    inode.links_count = inode.links_count.saturating_add(1);
    if inode.is_htree() && (inode.links_count > EXT4_LINK_MAX || inode.links_count == 2) {
        inode.links_count = 1;
    }
}

/// `ext4_dec_count`: a directory at 1 ("many") or 2 keeps its count.
fn dec_count(inode: &mut Inode) {
    if !inode.is_dir() || inode.links_count > 2 {
        inode.links_count = inode.links_count.saturating_sub(1);
    }
}

impl<B: BlockDevice + 'static> Ext2Volume<B> {
    fn add_directory_checksum_tail(&self, block: &mut [u8]) -> Result<(), FsError> {
        if !self.superblock.has_metadata_csum() {
            return Ok(());
        }
        let tail = block.len().checked_sub(12).ok_or(FsError::InvalidData)?;
        block[tail..tail + 4].fill(0);
        block[tail + 4..tail + 6].copy_from_slice(&12u16.to_le_bytes());
        block[tail + 6] = 0;
        block[tail + 7] = 0xde;
        block[tail + 8..tail + 12].fill(0);
        Ok(())
    }

    fn verify_directory_block_for_write(
        &self,
        inode_no: u32,
        inode: &Inode,
        block: &[u8],
    ) -> Result<(), FsError> {
        if metadata_csum::verify_directory_block_checksum(
            &self.superblock,
            inode_no,
            inode.generation,
            block,
        ) {
            Ok(())
        } else {
            Err(FsError::InvalidData)
        }
    }

    async fn write_directory_block(
        &self,
        inode_no: u32,
        inode: &Inode,
        physical: u64,
        block: &mut [u8],
    ) -> Result<(), FsError> {
        if metadata_csum::write_directory_block_checksum(
            &self.superblock,
            inode_no,
            inode.generation,
            block,
        )
        .is_none()
            && self.superblock.has_metadata_csum()
        {
            return Err(FsError::InvalidData);
        }
        self.write_block(physical, block).await
    }

    fn verify_htree_block_for_write(
        &self,
        inode_no: u32,
        inode: &Inode,
        block: &[u8],
    ) -> Result<(), FsError> {
        if metadata_csum::verify_htree_block_checksum(
            &self.superblock,
            inode_no,
            inode.generation,
            block,
        ) {
            Ok(())
        } else {
            Err(FsError::InvalidData)
        }
    }

    /// Verify a directory block's checksum on a READ path, as Linux
    /// `ext4_readdir` / `ext4_find_entry` do before trusting its
    /// entries (`ext4_dirblock_csum_verify`): a bit-flipped block
    /// with valid structure is `BadChecksum`, never silently read.
    /// Index blocks carry a `dx_tail` instead of the dirent tail, so
    /// an indexed directory's root (logical 0, dx-root shape) and
    /// interior nodes (a fake dirent spanning the block) verify as
    /// HTREE blocks; every other block — leaves and linear
    /// directories — verifies as a classic directory block. Without
    /// metadata_csum there is nothing to verify.
    pub(crate) fn verify_dir_block_for_read(
        &self,
        dir_no: u32,
        dir: &Inode,
        logical: u64,
        block: &[u8],
    ) -> Result<(), FsError> {
        if !self.superblock.has_metadata_csum() {
            return Ok(());
        }
        let dx_root_shape = block.len() >= 32
            && u16::from_le_bytes([block[4], block[5]]) == 12
            && usize::from(u16::from_le_bytes([block[16], block[17]])) == block.len() - 12
            && block[24..28] == [0; 4]
            && block[29] == 8;
        let dx_node_shape = block.len() >= 8 && block[0..4] == [0; 4] && first_record_fills(block);
        let ok = if dir.is_htree() && ((logical == 0 && dx_root_shape) || dx_node_shape) {
            metadata_csum::verify_htree_block_checksum(
                &self.superblock,
                dir_no,
                dir.generation,
                block,
            )
        } else {
            metadata_csum::verify_directory_block_checksum(
                &self.superblock,
                dir_no,
                dir.generation,
                block,
            )
        };
        if ok {
            Ok(())
        } else {
            Err(FsError::BadChecksum)
        }
    }

    /// Check the `rmdir` emptiness invariant one retained folio-backed block
    /// at a time. Directory entries never cross filesystem-block boundaries,
    /// so flattening the entire inode is both unnecessary and harmful for
    /// large desktop directories.
    pub(crate) async fn dir_is_empty(&self, dir_no: u32, inode: &Inode) -> Result<bool, FsError> {
        let size = inode.size as usize;
        let block_size = self.block_size();
        let mut base = 0usize;
        while base < size {
            let logical = (base / block_size) as u64;
            let valid = core::cmp::min(block_size, size - base);
            let physical = self.map_block(inode, logical).await?;
            if physical == 0 {
                return Ok(false);
            }
            let block = self.read_block_view(physical).await?;
            self.verify_dir_block_for_read(dir_no, inode, logical, &block)?;
            // A corrupt record is corruption, not emptiness: an
            // over-long `rec_len` must not make a non-empty
            // directory look empty to rmdir.
            match splice::is_dir_empty(&block[..valid], self.superblock.inodes_count) {
                Ok(true) => {}
                Ok(false) => return Ok(false),
                Err(()) => return Err(FsError::Corrupted),
            }
            base += valid;
        }
        Ok(true)
    }

    /// Look up `name` in `parent_inode`, returning `(inode_no,
    /// file_type)`. Returns `NotFound` if the name is absent.
    ///
    /// `__ext4_find_entry`: an indexed directory is searched through its
    /// index ([`Self::dx_find`]): the leaf `dx_probe` chooses for the
    /// name's hash and the leaves continuing that hash, nothing else, so a
    /// lookup reads the index depth plus one leaf, not the directory. What
    /// Linux reports as a bad index (`ERR_BAD_DX_DIR`, also a damaged record
    /// in a searched leaf) is logged and the directory is scanned linearly,
    /// as Linux falls back; a failed block read, checksum, or a block
    /// outside the directory fails the lookup. `.` and `..` are looked for
    /// in the first block only, where they always are.
    pub(crate) async fn dir_lookup(
        &self,
        dir_no: u32,
        parent_inode: &Inode,
        name: &[u8],
    ) -> Result<(u32, u8), FsError> {
        let dots = name == b"." || name == b"..";
        if !dots
            && parent_inode.is_htree()
            && self.superblock.feature_compat & compat::DIR_INDEX != 0
        {
            match self.dx_find(dir_no, parent_inode, name).await {
                Ok(Some(hit)) => return Ok((hit.inode, hit.file_type)),
                Ok(None) => return Err(FsError::NotFound),
                Err(DxLookupError::BadDxDir(why)) => Self::warn_bad_dx_dir(dir_no, why),
                Err(DxLookupError::Fail(e)) => return Err(e),
            }
        }
        let size = if dots {
            core::cmp::min(parent_inode.size as usize, self.block_size())
        } else {
            parent_inode.size as usize
        };
        let block_size = self.block_size();
        let mut base = 0usize;
        while base < size {
            let logical = (base / block_size) as u64;
            let valid = core::cmp::min(block_size, size - base);
            let physical = self.map_block(parent_inode, logical).await?;
            if physical == 0 {
                base += valid;
                continue;
            }
            let block = self.read_block_view(physical).await?;
            // The block checksum is verified before any entry in it
            // is trusted, and each record then passes the shared
            // `__ext4_check_dir_entry` checks (alignment, minimal
            // `rec_len`, name bounds, inode within `s_inodes_count`)
            // before it can match: a corrupt block is `Corrupted`
            // (EFSCORRUPTED) or `BadChecksum`, never a mis-walk to a
            // garbage name or an out-of-range inode.
            self.verify_dir_block_for_read(dir_no, parent_inode, logical, &block)?;
            let buf = &block[..valid];
            let mut off = 0usize;
            while off < valid {
                let entry = check_dir_entry(buf, off, self.superblock.inodes_count)
                    .ok_or(FsError::Corrupted)?;
                if entry.inode != 0 && entry.name == name {
                    return Ok((entry.inode, entry.file_type));
                }
                off += entry.rec_len as usize;
            }
            base += valid;
        }
        Err(FsError::NotFound)
    }

    /// `dx_root_limit` for this volume ([`htree::dx_root_limit`]).
    pub(crate) fn dx_root_limit(&self) -> u16 {
        htree::dx_root_limit(self.block_size(), self.superblock.has_metadata_csum())
    }

    /// `dx_node_limit` for this volume ([`htree::dx_node_limit`]).
    pub(crate) fn dx_node_limit(&self) -> u16 {
        htree::dx_node_limit(self.block_size(), self.superblock.has_metadata_csum())
    }

    /// Write an index block (root or node) with its `dx_tail` checksum.
    async fn write_dx_block(
        &self,
        inode_no: u32,
        inode: &Inode,
        physical: u64,
        block: &mut [u8],
    ) -> Result<(), FsError> {
        if self.superblock.has_metadata_csum()
            && metadata_csum::write_htree_block_checksum(
                &self.superblock,
                inode_no,
                inode.generation,
                block,
            )
            .is_none()
        {
            return Err(FsError::Corrupted);
        }
        self.write_block(physical, block).await
    }

    /// `dx_probe`: walk the index from the root to the leaf that holds
    /// `hash`, validating each level as Linux does (hash version, depth,
    /// `limit` against the computed limit, `count`, block numbers inside the
    /// directory, the `dx_tail` checksum). Structural damage is
    /// `Corrupted` (EFSCORRUPTED), a checksum failure `BadChecksum`.
    async fn dx_probe(
        &self,
        dir_no: u32,
        dir: &Inode,
        name: &[u8],
    ) -> Result<(alloc::vec::Vec<DxFrame>, u32, u8), FsError> {
        let bs = self.block_size();
        let dir_blocks = (dir.size as usize).div_ceil(bs) as u64;
        let root_phys = self.map_block(dir, 0).await?;
        if root_phys == 0 {
            return Err(FsError::Corrupted);
        }
        let mut root = vec![0u8; bs];
        self.read_block(root_phys, &mut root).await?;
        if self
            .verify_htree_block_for_write(dir_no, dir, &root)
            .is_err()
        {
            return Err(FsError::BadChecksum);
        }
        let info = DxRoot::parse(&root, self.dx_root_limit()).ok_or(FsError::Corrupted)?;
        let version =
            htree::lookup_hash_version(info.hash_version, self.superblock.hash_unsigned());
        let hash = htree::ext4fs_dirhash(name, version, &self.superblock.hash_seed)
            .ok_or(FsError::Corrupted)?
            .hash;
        let mut frames = alloc::vec::Vec::with_capacity(2);
        let at = dx::find(&root, htree::DX_ROOT_ENTRIES_OFF, hash).ok_or(FsError::Corrupted)?;
        frames.push(DxFrame {
            physical: root_phys,
            block: root,
            entries: htree::DX_ROOT_ENTRIES_OFF,
            at,
        });
        for _ in 0..info.indirect_levels {
            let parent = frames.last().expect("root frame");
            let child = u64::from(dx::block_of(&parent.block, parent.entries, parent.at));
            if child == 0 || child >= dir_blocks {
                return Err(FsError::Corrupted);
            }
            let phys = self.map_block(dir, child).await?;
            if phys == 0 {
                return Err(FsError::Corrupted);
            }
            let mut node = vec![0u8; bs];
            self.read_block(phys, &mut node).await?;
            // A dx_node opens with a fake dirent spanning the block.
            if node[0..4] != [0; 4] || !first_record_fills(&node) {
                return Err(FsError::Corrupted);
            }
            if self
                .verify_htree_block_for_write(dir_no, dir, &node)
                .is_err()
            {
                return Err(FsError::BadChecksum);
            }
            if dx::limit(&node, htree::DX_NODE_ENTRIES_OFF) != self.dx_node_limit() {
                return Err(FsError::Corrupted);
            }
            let at = dx::find(&node, htree::DX_NODE_ENTRIES_OFF, hash).ok_or(FsError::Corrupted)?;
            frames.push(DxFrame {
                physical: phys,
                block: node,
                entries: htree::DX_NODE_ENTRIES_OFF,
                at,
            });
        }
        let leaf = frames.last().expect("frame");
        let leaf_block = u64::from(dx::block_of(&leaf.block, leaf.entries, leaf.at));
        if leaf_block == 0 || leaf_block >= dir_blocks {
            return Err(FsError::Corrupted);
        }
        Ok((frames, hash, version))
    }

    /// `ext4_read_dirblock(dir, logical, INDEX)` for a lookup: an index
    /// block (the root at 0, a node elsewhere) inside the directory, not a
    /// hole, a node opening with its fake dirent, its `dx_tail` checksum
    /// good. Any failure fails the lookup.
    async fn dx_read_index(
        &self,
        dir_no: u32,
        dir: &Inode,
        logical: u64,
    ) -> Result<alloc::vec::Vec<u8>, DxLookupError> {
        let bs = self.block_size();
        if logical >= (dir.size as usize).div_ceil(bs) as u64 {
            return Err(DxLookupError::Fail(FsError::Corrupted));
        }
        let phys = self
            .map_block(dir, logical)
            .await
            .map_err(DxLookupError::Fail)?;
        if phys == 0 {
            return Err(DxLookupError::Fail(FsError::Corrupted));
        }
        let mut block = vec![0u8; bs];
        self.read_block(phys, &mut block)
            .await
            .map_err(DxLookupError::Fail)?;
        // A dx node opens with a fake dirent spanning the block
        // ("directory leaf block found instead of index block").
        if logical != 0 && !first_record_fills(&block) {
            return Err(DxLookupError::Fail(FsError::Corrupted));
        }
        if self
            .verify_htree_block_for_write(dir_no, dir, &block)
            .is_err()
        {
            return Err(DxLookupError::Fail(FsError::BadChecksum));
        }
        Ok(block)
    }

    /// `dx_probe` as `ext4_dx_find_entry` runs it for a lookup: walk the
    /// index from the root to the leaf that would hold `name`, keeping the
    /// walk for [`Self::dx_next_lookup_leaf`]. What Linux reports as a bad index
    /// (`ERR_BAD_DX_DIR`: an unknown hash version, unused flag, too many
    /// levels, a `limit` other than the computed one, a `count` of zero or
    /// past the limit, a block that points back up the walk) is
    /// [`DxLookupError::BadDxDir`], after which Linux falls back to a linear
    /// scan. What `ext4_read_dirblock` fails (a block past `i_size`, a
    /// hole, a dx node without its fake dirent, a `dx_tail` checksum) fails
    /// the lookup.
    async fn dx_probe_lookup(
        &self,
        dir_no: u32,
        dir: &Inode,
        name: &[u8],
    ) -> Result<DxPath, DxLookupError> {
        let root = self.dx_read_index(dir_no, dir, 0).await?;
        let info = DxRoot::parse(&root, self.dx_root_limit())
            .ok_or(DxLookupError::BadDxDir("bad dx root"))?;
        let version =
            htree::lookup_hash_version(info.hash_version, self.superblock.hash_unsigned());
        let hash = htree::ext4fs_dirhash(name, version, &self.superblock.hash_seed)
            .ok_or(DxLookupError::BadDxDir("unhashable name"))?
            .hash;
        let mut seen = [0u32; 1 + htree::MAX_INDIRECT_LEVELS as usize];
        let mut path = DxPath {
            frames: alloc::vec::Vec::with_capacity(1 + usize::from(info.indirect_levels)),
            hash,
        };
        let mut block = root;
        let mut entries = htree::DX_ROOT_ENTRIES_OFF;
        let mut level = 0usize;
        loop {
            let at = dx::find(&block, entries, hash)
                .ok_or(DxLookupError::BadDxDir("dx entry count beyond limit"))?;
            let next = dx::block_of(&block, entries, at);
            if seen[..=level].contains(&next) {
                return Err(DxLookupError::BadDxDir("dx entry tree cycle"));
            }
            path.frames.push(DxPathFrame { block, entries, at });
            if level == usize::from(info.indirect_levels) {
                return Ok(path);
            }
            level += 1;
            seen[level] = next;
            block = self.dx_read_index(dir_no, dir, u64::from(next)).await?;
            entries = htree::DX_NODE_ENTRIES_OFF;
            if dx::limit(&block, entries) != self.dx_node_limit() {
                return Err(DxLookupError::BadDxDir("dx node limit"));
            }
        }
    }

    /// A dx node read below the probe path, checked as `dx_probe` checks
    /// the nodes on it: its `limit` is `dx_node_limit`, its `count` is
    /// neither zero nor past the limit. (`ext4_htree_next_block` reads
    /// such a node without checking it; stepping through a bad count
    /// would index past the block.)
    fn dx_node_checked(&self, block: &[u8]) -> Result<(), DxLookupError> {
        let entries = htree::DX_NODE_ENTRIES_OFF;
        let limit = dx::limit(block, entries);
        let count = dx::count(block, entries);
        if limit != self.dx_node_limit() {
            return Err(DxLookupError::BadDxDir("dx node limit"));
        }
        if count == 0 || count > limit || entries + 8 * usize::from(count) > block.len() {
            return Err(DxLookupError::BadDxDir("dx entry count beyond limit"));
        }
        Ok(())
    }

    /// `ext4_htree_next_block` for a lookup: step `path` to the next leaf
    /// when that leaf's index hash continues the name's hash (a run of
    /// equal hashes split across leaves sets the low bit of the next
    /// leaf's hash), reading the index nodes below the level that stepped.
    /// `false` when the next leaf starts a different hash, or there is
    /// none. (Readdir steps to every leaf: `htree.rs`'s `dx_next_leaf`.)
    async fn dx_next_lookup_leaf(
        &self,
        dir_no: u32,
        dir: &Inode,
        path: &mut DxPath,
    ) -> Result<bool, DxLookupError> {
        let mut level = path.frames.len() - 1;
        let mut below = 0usize;
        loop {
            let frame = &mut path.frames[level];
            frame.at += 1;
            if frame.at < dx::count(&frame.block, frame.entries) {
                break;
            }
            if level == 0 {
                return Ok(false);
            }
            below += 1;
            level -= 1;
        }
        let frame = &path.frames[level];
        let next_hash = dx::hash_of(&frame.block, frame.entries, frame.at);
        if path.hash & 1 == 0 && next_hash & !1 != path.hash {
            return Ok(false);
        }
        while below > 0 {
            let frame = &path.frames[level];
            let child = dx::block_of(&frame.block, frame.entries, frame.at);
            let block = self.dx_read_index(dir_no, dir, u64::from(child)).await?;
            self.dx_node_checked(&block)?;
            level += 1;
            path.frames[level] = DxPathFrame {
                block,
                entries: htree::DX_NODE_ENTRIES_OFF,
                at: 0,
            };
            below -= 1;
        }
        Ok(true)
    }

    /// `search_dirblock` of leaf `logical` for `name`, read as
    /// `ext4_read_dirblock(dir, logical, DIRENT_HTREE)` reads it: a block
    /// past `i_size`, a hole, a failed read or checksum fails the lookup; a
    /// record that fails `__ext4_check_dir_entry` is `ERR_BAD_DX_DIR`, and
    /// the lookup falls back to the linear scan.
    async fn dx_search_leaf(
        &self,
        dir_no: u32,
        dir: &Inode,
        logical: u32,
        name: &[u8],
    ) -> Result<Option<DxHit>, DxLookupError> {
        let bs = self.block_size();
        let size = dir.size as usize;
        let logical = u64::from(logical);
        let base = logical as usize * bs;
        if base >= size {
            return Err(DxLookupError::Fail(FsError::Corrupted));
        }
        let physical = self
            .map_block(dir, logical)
            .await
            .map_err(DxLookupError::Fail)?;
        if physical == 0 {
            return Err(DxLookupError::Fail(FsError::Corrupted));
        }
        let block = self
            .read_block_view(physical)
            .await
            .map_err(DxLookupError::Fail)?;
        self.verify_dir_block_for_read(dir_no, dir, logical, &block)
            .map_err(DxLookupError::Fail)?;
        let buf = &block[..core::cmp::min(bs, size - base)];
        let mut off = 0usize;
        while off < buf.len() {
            let entry = check_dir_entry(buf, off, self.superblock.inodes_count)
                .ok_or(DxLookupError::BadDxDir("bad entry in an indexed leaf"))?;
            if entry.inode != 0 && entry.name == name {
                return Ok(Some(DxHit {
                    logical,
                    off,
                    inode: entry.inode,
                    file_type: entry.file_type,
                }));
            }
            off += entry.rec_len as usize;
        }
        Ok(None)
    }

    /// `ext4_dx_find_entry`: search the leaf `dx_probe` chooses for
    /// `name`'s hash, then each following leaf whose index hash continues
    /// it, and nothing else: `None` is the name's absence. O(index depth +
    /// collision run) blocks, not the directory's size.
    async fn dx_find(
        &self,
        dir_no: u32,
        dir: &Inode,
        name: &[u8],
    ) -> Result<Option<DxHit>, DxLookupError> {
        let mut path = self.dx_probe_lookup(dir_no, dir, name).await?;
        loop {
            if let Some(hit) = self.dx_search_leaf(dir_no, dir, path.leaf(), name).await? {
                return Ok(Some(hit));
            }
            if !self.dx_next_lookup_leaf(dir_no, dir, &mut path).await? {
                return Ok(None);
            }
        }
    }

    /// Linux's `dx_probe` warning before a lookup falls back to the linear
    /// scan (`ERR_BAD_DX_DIR`).
    fn warn_bad_dx_dir(dir_no: u32, why: &str) {
        use core::fmt::Write as _;
        let _ = writeln!(
            narf_console::Writer,
            "EXT4-fs warning: inode #{}: {}; corrupt directory, running e2fsck is recommended",
            dir_no,
            why
        );
    }

    /// Append one block to directory `dir` (`ext4_append`): map it, grow
    /// `i_size`, and return its logical and physical numbers. The inode is
    /// not written; the caller does that once the block's contents are on
    /// the device.
    async fn dir_append_block(&self, dir_no: u32, dir: &mut Inode) -> Result<(u64, u64), FsError> {
        let bs = self.block_size() as u64;
        let logical = dir.size.div_ceil(bs);
        let physical = self.map_block_alloc(dir_no, dir, logical).await?;
        dir.size = (logical + 1) * bs;
        Ok((logical, physical))
    }

    /// `ext4_dx_add_entry`: insert into an indexed directory, splitting the
    /// target leaf (`do_split`), a full index node, or adding the second
    /// index level, as Linux does.
    ///
    /// Without a journal every split keeps this order: write the new block,
    /// write the inode that maps it, write the one index block that makes it
    /// reachable (the commit), then shorten the old block. A crash before
    /// the commit leaves a block nothing indexes; a crash after it leaves
    /// entries present twice. Either is what e2fsck repairs; no entry is
    /// ever unreachable. An error after a block was allocated is recorded
    /// with `fs_error`.
    ///
    /// LINUX-GAP: a full one-block linear directory grows linearly; it is
    /// not converted to an index (`make_indexed_dir`).
    async fn dir_insert_htree(
        &self,
        parent_inode_no: u32,
        parent_inode: &mut Inode,
        name: &[u8],
        target_inode_no: u32,
        file_type: u8,
    ) -> Result<(), FsError> {
        let bs = self.block_size();
        // At most two index splits (node, then root) precede the leaf split.
        for _ in 0..3 {
            let (mut frames, hash, version) =
                self.dx_probe(parent_inode_no, parent_inode, name).await?;
            let last = frames.len() - 1;
            let leaf_logical = u64::from(dx::block_of(
                &frames[last].block,
                frames[last].entries,
                frames[last].at,
            ));
            let leaf_phys = self.map_block(parent_inode, leaf_logical).await?;
            if leaf_phys == 0 {
                return Err(FsError::Corrupted);
            }
            let mut leaf = vec![0u8; bs];
            self.read_block(leaf_phys, &mut leaf).await?;
            if self
                .verify_directory_block_for_write(parent_inode_no, parent_inode, &leaf)
                .is_err()
            {
                return Err(FsError::BadChecksum);
            }
            match splice::insert_entry(&mut leaf, target_inode_no, name, file_type) {
                splice::InsertResult::Ok { .. } => {
                    return self
                        .write_directory_block(parent_inode_no, parent_inode, leaf_phys, &mut leaf)
                        .await;
                }
                // `ext4_find_dest_de`: -EEXIST.
                splice::InsertResult::Exists => return Err(FsError::Busy),
                splice::InsertResult::Corrupt => return Err(FsError::Corrupted),
                splice::InsertResult::NoRoom => {}
            }
            let full = {
                let f = &frames[last];
                dx::count(&f.block, f.entries) == dx::limit(&f.block, f.entries)
            };
            if !full {
                return self
                    .dx_split_leaf(
                        parent_inode_no,
                        parent_inode,
                        &mut frames[last],
                        (leaf_phys, leaf),
                        (hash, version),
                        (name, target_inode_no, file_type),
                    )
                    .await;
            }
            self.dx_split_index(parent_inode_no, parent_inode, &mut frames)
                .await?;
        }
        Err(FsError::Corrupted)
    }

    /// `do_split`: move the upper half (by hash) of a full leaf into a new
    /// block, index it from `frame`, then insert the new name into the half
    /// its hash belongs to.
    async fn dx_split_leaf(
        &self,
        dir_no: u32,
        dir: &mut Inode,
        frame: &mut DxFrame,
        (leaf_phys, leaf): (u64, alloc::vec::Vec<u8>),
        (hash, version): (u32, u8),
        (name, target, file_type): (&[u8], u32, u8),
    ) -> Result<(), FsError> {
        let bs = self.block_size();
        let csum_tail = if self.superblock.has_metadata_csum() {
            12
        } else {
            0
        };
        let map = dx::make_map(
            &leaf,
            bs - csum_tail,
            version,
            &self.superblock.hash_seed,
            self.superblock.inodes_count,
        )
        .ok_or(FsError::Corrupted)?;
        let split = dx::split_point(&map, bs);
        if split == 0 || split >= map.len() {
            return Err(FsError::Corrupted);
        }
        let hash2 = map[split].hash;
        let continued = u32::from(hash2 == map[split - 1].hash);

        let saved = *dir;
        let (new_logical, new_phys) = self.dir_append_block(dir_no, dir).await?;
        let mut upper = dx::pack(&leaf, &map[split..], bs, csum_tail);
        let mut lower = dx::pack(&leaf, &map[..split], bs, csum_tail);
        if csum_tail != 0 {
            self.add_directory_checksum_tail(&mut upper)?;
            self.add_directory_checksum_tail(&mut lower)?;
        }
        // New block, then the inode that maps it: before the commit, a
        // failure can still be undone.
        let staged = async {
            self.write_directory_block(dir_no, dir, new_phys, &mut upper)
                .await?;
            self.write_inode(dir_no, dir).await
        }
        .await;
        if let Err(error) = staged {
            let _ = self.free_block(new_phys).await;
            *dir = saved;
            let _ = self.write_inode(dir_no, dir).await;
            return Err(error);
        }
        // The commit: index the new block.
        dx::insert_after(
            &mut frame.block,
            frame.entries,
            frame.at,
            hash2 + continued,
            new_logical as u32,
        );
        let committed = async {
            self.write_dx_block(dir_no, dir, frame.physical, &mut frame.block)
                .await?;
            self.write_directory_block(dir_no, dir, leaf_phys, &mut lower)
                .await?;
            let (dest_phys, dest) = if hash >= hash2 {
                (new_phys, &mut upper)
            } else {
                (leaf_phys, &mut lower)
            };
            match splice::insert_entry(dest, target, name, file_type) {
                splice::InsertResult::Ok { .. } => {}
                // `ext4_find_dest_de`: -EEXIST.
                splice::InsertResult::Exists => return Err(FsError::Busy),
                _ => return Err(FsError::Corrupted),
            }
            self.write_directory_block(dir_no, dir, dest_phys, dest)
                .await
        }
        .await;
        if let Err(error) = &committed {
            if !matches!(error, FsError::InvalidPath) {
                self.fs_error(super::volume::sb_state::ErrorSite {
                    func: "dx_split_leaf",
                    ino: dir_no,
                    block: leaf_phys,
                    errno: narf_lib::errno::EIO,
                })
                .await;
            }
        }
        committed
    }

    /// The index level `frames.last()` is full: split it into two nodes
    /// (when its parent has room), or move the root's entries into a new
    /// node and make the root point at it (`indirect_levels` 0 → 1). A
    /// tree at its maximum depth whose root is full is ENOSPC, before any
    /// write, as in Linux.
    async fn dx_split_index(
        &self,
        dir_no: u32,
        dir: &mut Inode,
        frames: &mut [DxFrame],
    ) -> Result<(), FsError> {
        let levels = frames.len();
        let parent_has_room = levels == 2 && {
            let root = &frames[0];
            dx::count(&root.block, root.entries) < dx::limit(&root.block, root.entries)
        };
        if levels == 1 + usize::from(htree::MAX_INDIRECT_LEVELS) && !parent_has_room {
            return Err(FsError::NoSpace);
        }
        let bs = self.block_size();
        let node_limit = self.dx_node_limit();
        let saved = *dir;
        let (new_logical, new_phys) = self.dir_append_block(dir_no, dir).await?;
        let full = frames.last().expect("frame");
        let icount = dx::count(&full.block, full.entries);
        let moved_from = if parent_has_room { icount / 2 } else { 0 };
        let mut node = dx::new_node(bs, node_limit);
        dx::copy_entries(&full.block, full.entries, moved_from, icount, &mut node);
        let staged = async {
            self.write_dx_block(dir_no, dir, new_phys, &mut node)
                .await?;
            self.write_inode(dir_no, dir).await
        }
        .await;
        if let Err(error) = staged {
            let _ = self.free_block(new_phys).await;
            *dir = saved;
            let _ = self.write_inode(dir_no, dir).await;
            return Err(error);
        }
        let committed = if parent_has_room {
            // Split a full node: the root gains an entry for the new one,
            // then the old node keeps its lower half.
            let hash2 = dx::hash_of(&frames[1].block, frames[1].entries, moved_from);
            let (root, rest) = frames.split_at_mut(1);
            let root = &mut root[0];
            dx::insert_after(
                &mut root.block,
                root.entries,
                root.at,
                hash2,
                new_logical as u32,
            );
            let old = &mut rest[0];
            async {
                self.write_dx_block(dir_no, dir, root.physical, &mut root.block)
                    .await?;
                dx::set_count(&mut old.block, old.entries, moved_from);
                self.write_dx_block(dir_no, dir, old.physical, &mut old.block)
                    .await
            }
            .await
        } else {
            // Add a level: the root's entries move to the new node and the
            // root indexes only it.
            let root = &mut frames[0];
            dx::set_count(&mut root.block, root.entries, 1);
            dx::set_block(&mut root.block, root.entries, 0, new_logical as u32);
            root.block[htree::DX_ROOT_INFO_OFF + 6] += 1;
            self.write_dx_block(dir_no, dir, root.physical, &mut root.block)
                .await
        };
        if committed.is_err() {
            self.fs_error(super::volume::sb_state::ErrorSite {
                func: "dx_split_index",
                ino: dir_no,
                block: new_phys,
                errno: narf_lib::errno::EIO,
            })
            .await;
        }
        committed
    }

    pub(crate) async fn dir_insert(
        &self,
        parent_inode_no: u32,
        parent_inode: &mut Inode,
        name: &[u8],
        target_inode_no: u32,
        target_mode: u16,
    ) -> Result<(), FsError> {
        if name.is_empty() || name.len() > 255 {
            return Err(FsError::InvalidPath);
        }
        // A leaf split or a new block changes where entries are: readers
        // of this directory read again (`volume/dir_seq.rs`).
        let _change = self.dir_change(parent_inode_no);
        // A directory removed while open (`IS_DEADDIR`: `S_DEAD`, which
        // `vfs_rmdir` sets in memory; its node is marked orphaned): ENOENT.
        if self
            .icache_get(parent_inode_no)
            .is_some_and(|node| node.is_orphaned())
        {
            return Err(FsError::NotFound);
        }
        let bs = self.block_size();
        let blocks = (parent_inode.size as usize).div_ceil(bs);
        let file_type =
            if self.superblock.feature_incompat & super::superblock::incompat::FILETYPE != 0 {
                ftype_for_mode(target_mode)
            } else {
                ftype::UNKNOWN
            };

        // Determine whether HTREE is active on this directory.
        // Two conditions must both hold:
        //   (a) The superblock has compat::DIR_INDEX set.
        //   (b) The inode has I_FLAGS_INDEX set.
        let htree_active =
            self.superblock.feature_compat & compat::DIR_INDEX != 0 && parent_inode.is_htree();
        if htree_active {
            return self
                .dir_insert_htree(
                    parent_inode_no,
                    parent_inode,
                    name,
                    target_inode_no,
                    file_type,
                )
                .await;
        }

        // Try each existing block.
        for i in 0..blocks {
            let phys = self.map_block(parent_inode, i as u64).await?;
            if phys == 0 {
                continue;
            }
            let mut blockbuf = vec![0u8; bs];
            self.read_block(phys, &mut blockbuf).await?;
            self.verify_directory_block_for_write(parent_inode_no, parent_inode, &blockbuf)?;
            match splice::insert_entry(&mut blockbuf, target_inode_no, name, file_type) {
                splice::InsertResult::Ok { .. } => {
                    self.write_directory_block(parent_inode_no, parent_inode, phys, &mut blockbuf)
                        .await?;
                    return Ok(());
                }
                // `ext4_find_dest_de`: -EEXIST.
                splice::InsertResult::Exists => {
                    return Err(FsError::Busy);
                }
                splice::InsertResult::Corrupt => {
                    return Err(FsError::Io(narf_block::BlockError::IOError));
                }
                splice::InsertResult::NoRoom => {
                    // Try next block.
                }
            }
        }

        // No existing block had room — extend the directory by one
        // block. Allocate, seed with a single record, write, then
        // bump the parent's i_size. `map_block_alloc` already counted the
        // new block (and any index block) in i_blocks.
        let new_logical = blocks as u64;
        let phys = self
            .map_block_alloc(parent_inode_no, parent_inode, new_logical)
            .await?;
        let mut blockbuf = vec![0u8; bs];
        // Single record filling the whole block.
        let rec_len = if self.superblock.has_metadata_csum() {
            self.add_directory_checksum_tail(&mut blockbuf)?;
            bs - 12
        } else {
            bs
        };
        blockbuf[0..4].copy_from_slice(&target_inode_no.to_le_bytes());
        blockbuf[4..6].copy_from_slice(&super::dir::rec_len_to_disk(rec_len));
        blockbuf[6] = name.len() as u8;
        blockbuf[7] = file_type;
        blockbuf[8..8 + name.len()].copy_from_slice(name);
        self.write_directory_block(parent_inode_no, parent_inode, phys, &mut blockbuf)
            .await?;
        // Update parent inode bookkeeping.
        parent_inode.size += bs as u64;
        self.write_inode(parent_inode_no, parent_inode).await
    }

    /// Find and delete an entry by name from `parent_inode`. Walks
    /// each directory block until the name is located, then calls
    /// `splice::delete_entry` to merge it with its predecessor.
    /// Returns the deleted entry's (inode, file_type) so the caller
    /// can drop the link count.
    pub(crate) async fn dir_delete(
        &self,
        parent_inode_no: u32,
        parent_inode: &mut Inode,
        name: &[u8],
    ) -> Result<(u32, u8), FsError> {
        let _change = self.dir_change(parent_inode_no);
        let (phys, mut blockbuf, off, inode, file_type) =
            self.dir_locate(parent_inode_no, parent_inode, name).await?;
        self.authoritative_inode(inode).await?.check_removable()?;
        splice::delete_entry(&mut blockbuf, off).map_err(|_| FsError::Corrupted)?;
        self.write_directory_block(parent_inode_no, parent_inode, phys, &mut blockbuf)
            .await?;
        Ok((inode, file_type))
    }

    /// `ext4_setent`: point `name`'s existing dirent at `inode_no`, in
    /// place. The name never stops existing, so a crash during a rename
    /// that replaces it leaves it naming the old inode or the new one.
    async fn dir_setent(
        &self,
        dir_no: u32,
        dir: &Inode,
        name: &[u8],
        inode_no: u32,
        mode: u16,
    ) -> Result<(), FsError> {
        let _change = self.dir_change(dir_no);
        let (phys, mut blockbuf, off, _, _) = self.dir_locate(dir_no, dir, name).await?;
        blockbuf[off..off + 4].copy_from_slice(&inode_no.to_le_bytes());
        if self.superblock.feature_incompat & super::superblock::incompat::FILETYPE != 0 {
            blockbuf[off + 7] = ftype_for_mode(mode);
        }
        self.write_directory_block(dir_no, dir, phys, &mut blockbuf)
            .await
    }

    /// Find `name`'s dirent for a change: its block (physical number and
    /// bytes, checked for writing), the dirent's offset, inode and type.
    ///
    /// An indexed directory is searched through its index as a lookup is
    /// ([`Self::dx_find`]; `ext4_find_entry` serves both). A bad index
    /// falls back to scanning the leaves in order, as does a directory
    /// without one. The index blocks of an HTREE hold no names: the root's
    /// index hides inside `..`, and an interior node opens with a fake
    /// dirent spanning the block, so both are skipped at any depth.
    async fn dir_locate(
        &self,
        dir_no: u32,
        dir: &Inode,
        name: &[u8],
    ) -> Result<(u64, alloc::vec::Vec<u8>, usize, u32, u8), FsError> {
        let bs = self.block_size();
        let blocks = (dir.size as usize).div_ceil(bs);
        let indexed = dir.is_htree();
        if indexed && self.superblock.feature_compat & compat::DIR_INDEX != 0 {
            match self.dx_find(dir_no, dir, name).await {
                Ok(Some(hit)) => {
                    let phys = self.map_block(dir, hit.logical).await?;
                    let mut blockbuf = vec![0u8; bs];
                    self.read_block(phys, &mut blockbuf).await?;
                    self.verify_directory_block_for_write(dir_no, dir, &blockbuf)?;
                    // Read again for writing under the same update lock as
                    // the search: the record is where the search found it.
                    return match check_dir_entry(&blockbuf, hit.off, self.superblock.inodes_count) {
                        Some(entry) if entry.inode == hit.inode && entry.name == name => {
                            Ok((phys, blockbuf, hit.off, hit.inode, hit.file_type))
                        }
                        _ => Err(FsError::Corrupted),
                    };
                }
                Ok(None) => return Err(FsError::NotFound),
                Err(DxLookupError::BadDxDir(why)) => Self::warn_bad_dx_dir(dir_no, why),
                Err(DxLookupError::Fail(e)) => return Err(e),
            }
        }
        let first_leaf = if indexed {
            let root_phys = self.map_block(dir, 0).await?;
            if root_phys == 0 {
                return Err(FsError::Corrupted);
            }
            let mut root = vec![0u8; bs];
            self.read_block(root_phys, &mut root).await?;
            if self
                .verify_htree_block_for_write(dir_no, dir, &root)
                .is_err()
            {
                return Err(FsError::BadChecksum);
            }
            DxRoot::parse(&root, self.dx_root_limit()).ok_or(FsError::Corrupted)?;
            1
        } else {
            0
        };
        for i in first_leaf..blocks {
            let phys = self.map_block(dir, i as u64).await?;
            if phys == 0 {
                continue;
            }
            let mut blockbuf = vec![0u8; bs];
            self.read_block(phys, &mut blockbuf).await?;
            if indexed && blockbuf[0..4] == [0; 4] && first_record_fills(&blockbuf) {
                // An interior index node: its `dx_tail` checksum is
                // verified before it is passed over, like the root's.
                self.verify_dir_block_for_read(dir_no, dir, i as u64, &blockbuf)?;
                continue;
            }
            self.verify_directory_block_for_write(dir_no, dir, &blockbuf)?;
            let mut off = 0usize;
            while off < blockbuf.len() {
                let entry = check_dir_entry(&blockbuf, off, self.superblock.inodes_count)
                    .ok_or(FsError::Corrupted)?;
                if entry.inode != 0 && entry.name == name {
                    let (inode, file_type) = (entry.inode, entry.file_type);
                    return Ok((phys, blockbuf, off, inode, file_type));
                }
                off += entry.rec_len as usize;
            }
        }
        Err(FsError::NotFound)
    }

    /// Roll back an inode written but never linked (`discard_new_inode`):
    /// the slot is cleared first, so nothing maps the data block when it is
    /// freed.
    async fn discard_new_inode(&self, ino: u32, data_block: Option<u64>) {
        let _ = self.free_inode(ino).await;
        if let Some(block) = data_block {
            let _ = self.free_block(block).await;
        }
    }

    /// `filename_create`'s EEXIST, decided again under the update lock the
    /// caller holds. The VFS looks the name up before it calls in, but
    /// holds nothing across the call as Linux holds the parent's
    /// `i_rwsem`, so another task may have added the name since. Every
    /// directory change holds the update lock, so the answer stands until
    /// the new name is in. Without it the insert saw a duplicate only in
    /// the block it wrote: one in another block got a second dirent.
    /// `Busy` is the "exists" every VFS create path reports as EEXIST.
    async fn check_name_free(&self, dir_no: u32, dir: &Inode, name: &[u8]) -> Result<(), FsError> {
        match self.dir_lookup(dir_no, dir, name).await {
            Ok(_) => Err(FsError::Busy),
            Err(FsError::NotFound) => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// `EXT4_DIR_LINK_MAX`: `dir` cannot take another subdirectory. At
    /// `EXT4_LINK_MAX` links it is full, unless `dir_nlink` lets an indexed
    /// directory go on with a link count of 1.
    fn dir_link_max(&self, dir: &Inode) -> bool {
        dir.links_count >= EXT4_LINK_MAX
            && !(self.superblock.feature_ro_compat & super::superblock::ro_compat::DIR_NLINK != 0
                && dir.is_htree())
    }

    /// Create a regular file inode + directory entry.
    pub async fn dir_create_regular(
        &self,
        parent_inode_no: u32,
        name: &[u8],
        mode: u16,
    ) -> Result<u32, FsError> {
        self.dir_create_leaf(parent_inode_no, name, Inode::new_regular(mode), 0, 0, None)
            .await
            .map(|node| node.inode_no)
    }

    /// Publish a regular file or pathname socket with its final type and
    /// ownership. Only a regular file needs a block map. With `crypt_ctx`
    /// the inode is encrypted (`EXT4_ENCRYPT_FL` and that fscrypt context),
    /// and `name` is already the encrypted on-disk name.
    pub(crate) async fn dir_create_leaf(
        &self,
        parent_inode_no: u32,
        name: &[u8],
        new_inode: Inode,
        uid: u32,
        gid: u32,
        crypt_ctx: Option<&[u8]>,
    ) -> Result<TcbArc<Ext2Node<B>>, FsError> {
        self.retry_alloc(|| {
            self.try_dir_create_leaf(parent_inode_no, name, new_inode, uid, gid, crypt_ctx)
        })
        .await
    }

    async fn try_dir_create_leaf(
        &self,
        parent_inode_no: u32,
        name: &[u8],
        mut new_inode: Inode,
        uid: u32,
        gid: u32,
        crypt_ctx: Option<&[u8]>,
    ) -> Result<TcbArc<Ext2Node<B>>, FsError> {
        let _update = self.lock_inode_updates().await?;
        let mut parent_inode = self.authoritative_inode(parent_inode_no).await?;
        if !parent_inode.is_dir() {
            return Err(FsError::InvalidPath);
        }
        parent_inode.check_not_immutable()?;
        self.check_name_free(parent_inode_no, &parent_inode, name)
            .await?;
        let now = self.current_time();
        let new_ino = self.alloc_inode().await?;
        if new_inode.is_regular() {
            self.init_extent_root(&mut new_inode);
        }
        new_inode.uid = uid;
        new_inode.gid = gid;
        new_inode.set_atime(now);
        new_inode.touch_ctime_mtime(now);
        self.stamp_new_inode(&mut new_inode, &parent_inode, now);
        if crypt_ctx.is_some() {
            new_inode.flags |= super::volume::fscrypt::EXT4_ENCRYPT_FL;
        }
        if let Err(error) = self.write_new_inode(new_ino, &new_inode).await {
            let _ = self.abort_inode_allocation(new_ino).await;
            return Err(error);
        }
        if let Err(error) = self.store_new_crypt_context(new_ino, crypt_ctx).await {
            self.drop_new_crypt_context(new_ino, crypt_ctx).await;
            let _ = self.free_inode(new_ino).await;
            return Err(error);
        }
        if let Err(e) = self
            .dir_insert(
                parent_inode_no,
                &mut parent_inode,
                name,
                new_ino,
                new_inode.mode,
            )
            .await
        {
            self.drop_new_crypt_context(new_ino, crypt_ctx).await;
            let _ = self.free_inode(new_ino).await;
            return Err(e);
        }
        // Parent directory mtime + ctime change because its dirent list
        // was modified.
        parent_inode.touch_ctime_mtime(now);
        self.write_inode(parent_inode_no, &parent_inode).await?;
        // Before `inode_update_lock` goes: an unlink of the new name must
        // find the inode held.
        self.iget(new_ino).await
    }

    /// `ext4_tmpfile`: a new regular file with no link, recorded as an orphan
    /// in the same transaction. Its directory `dir_no` does not change. With
    /// `crypt_ctx` it is encrypted, as in [`Self::dir_create_leaf`].
    pub(crate) async fn create_tmpfile(
        &self,
        dir_no: u32,
        inode: Inode,
        owner: (u32, u32),
        crypt_ctx: Option<&[u8]>,
    ) -> Result<TcbArc<Ext2Node<B>>, FsError> {
        self.retry_alloc(|| self.try_create_tmpfile(dir_no, inode, owner, crypt_ctx))
            .await
    }

    async fn try_create_tmpfile(
        &self,
        dir_no: u32,
        mut inode: Inode,
        (uid, gid): (u32, u32),
        crypt_ctx: Option<&[u8]>,
    ) -> Result<TcbArc<Ext2Node<B>>, FsError> {
        let _update = self.lock_inode_updates().await?;
        let dir = self.authoritative_inode(dir_no).await?;
        // `__ext4_new_inode`: "if (!dir || !dir->i_nlink) return -EPERM".
        if dir.links_count == 0 {
            return Err(FsError::OperationNotPermitted);
        }
        dir.check_not_immutable()?;
        let now = self.current_time();
        let ino = self.alloc_inode().await?;
        self.init_extent_root(&mut inode);
        inode.links_count = 0;
        inode.uid = uid;
        inode.gid = gid;
        inode.set_atime(now);
        inode.touch_ctime_mtime(now);
        self.stamp_new_inode(&mut inode, &dir, now);
        if crypt_ctx.is_some() {
            inode.flags |= super::volume::fscrypt::EXT4_ENCRYPT_FL;
        }
        // First the orphan record, whose list goes through the inode's
        // `i_dtime`.
        let mut written = false;
        let made = async {
            self.orphan_add(ino, &mut inode).await?;
            self.write_new_inode(ino, &inode).await?;
            written = true;
            self.store_new_crypt_context(ino, crypt_ctx).await?;
            self.read_inode(ino).await
        }
        .await;
        match made {
            Ok(inode) => {
                // Still under the update lock: nothing else knows the inode.
                let node = self.iget_with(ino, inode);
                node.mark_orphaned();
                node.linkable
                    .store(true, core::sync::atomic::Ordering::Release);
                Ok(node)
            }
            Err(error) => {
                let _ = self.orphan_del(ino, &mut inode).await;
                // The slot has a former owner's bytes until it is written.
                if written {
                    self.drop_new_crypt_context(ino, crypt_ctx).await;
                }
                let _ = self.abort_inode_allocation(ino).await;
                Err(error)
            }
        }
    }

    /// Create a fresh subdirectory inode, seed it with `.` and `..`,
    /// add the parent dirent, and bump parent's link count for the
    /// `..` back-link.
    pub async fn dir_create_directory(
        &self,
        parent_inode_no: u32,
        name: &[u8],
        mode: u16,
    ) -> Result<u32, FsError> {
        let attrs = NewDirAttrs {
            perms: mode,
            uid: 0,
            gid: 0,
        };
        self.dir_create_directory_crypt(parent_inode_no, name, attrs, None)
            .await
            .map(|node| node.inode_no)
    }

    /// [`Self::dir_create_directory`] for an encrypted directory: `name`
    /// is the on-disk (encrypted) name and `crypt_ctx` the new
    /// directory's fscrypt context. It is born with `attrs`.
    pub(crate) async fn dir_create_directory_crypt(
        &self,
        parent_inode_no: u32,
        name: &[u8],
        attrs: NewDirAttrs,
        crypt_ctx: Option<&[u8]>,
    ) -> Result<TcbArc<Ext2Node<B>>, FsError> {
        self.retry_alloc(|| {
            self.try_dir_create_directory_crypt(parent_inode_no, name, attrs, crypt_ctx)
        })
        .await
    }

    async fn try_dir_create_directory_crypt(
        &self,
        parent_inode_no: u32,
        name: &[u8],
        attrs: NewDirAttrs,
        crypt_ctx: Option<&[u8]>,
    ) -> Result<TcbArc<Ext2Node<B>>, FsError> {
        let _update = self.lock_inode_updates().await?;
        let now = self.current_time();
        let bs = self.block_size();
        let parent = self.authoritative_inode(parent_inode_no).await?;
        if !parent.is_dir() {
            return Err(FsError::InvalidPath);
        }
        parent.check_not_immutable()?;
        // `filename_create`'s EEXIST precedes `ext4_mkdir`'s EMLINK.
        self.check_name_free(parent_inode_no, &parent, name).await?;
        // `ext4_mkdir`: a parent at its link limit takes no subdirectory.
        if self.dir_link_max(&parent) {
            return Err(FsError::TooManyLinks);
        }
        // Allocate the inode + a data block.
        let new_ino = self.alloc_inode().await?;
        let mut new_inode = Inode::new_directory(attrs.perms);
        new_inode.uid = attrs.uid;
        new_inode.gid = attrs.gid;
        new_inode.set_atime(now);
        new_inode.touch_ctime_mtime(now);
        self.stamp_new_inode(&mut new_inode, &parent, now);
        // Allocate the first data block to hold "." and "..": through an
        // extent tree on an ext4 volume (`ext4_new_inode` gives directories
        // one), otherwise as the block map's first direct pointer.
        let first_block = if self.init_extent_root(&mut new_inode) {
            self.map_block_alloc(new_ino, &mut new_inode, 0).await
        } else {
            self.alloc_block().await.inspect(|&b| {
                new_inode.block[0] = b as u32;
                new_inode.blocks = bs as u64 / 512;
            })
        };
        let data_block = match first_block {
            Ok(b) => b,
            Err(e) => {
                let _ = self.abort_inode_allocation(new_ino).await;
                return Err(e);
            }
        };
        new_inode.size = bs as u64;
        // Write "." + ".." into the data block.
        let mut blockbuf = vec![0u8; bs];
        splice::make_empty_dir(&mut blockbuf, new_ino, parent_inode_no);
        if self.superblock.has_metadata_csum() {
            let dotdot = super::dir::rec_len_for(1) as usize;
            let rec_len = super::dir::rec_len_to_disk(bs - dotdot - 12);
            blockbuf[dotdot + 4..dotdot + 6].copy_from_slice(&rec_len);
            self.add_directory_checksum_tail(&mut blockbuf)?;
        }
        if let Err(e) = self
            .write_directory_block(new_ino, &new_inode, data_block, &mut blockbuf)
            .await
        {
            let _ = self.free_block(data_block).await;
            let _ = self.abort_inode_allocation(new_ino).await;
            return Err(e);
        }
        if crypt_ctx.is_some() {
            new_inode.flags |= super::volume::fscrypt::EXT4_ENCRYPT_FL;
        }
        // Persist the new dir inode.
        if let Err(error) = self.write_new_inode(new_ino, &new_inode).await {
            let _ = self.free_block(data_block).await;
            let _ = self.abort_inode_allocation(new_ino).await;
            return Err(error);
        }
        if let Err(error) = self.store_new_crypt_context(new_ino, crypt_ctx).await {
            self.drop_new_crypt_context(new_ino, crypt_ctx).await;
            let _ = self.free_inode(new_ino).await;
            let _ = self.free_block(data_block).await;
            return Err(error);
        }
        // `bg_used_dirs_count` before the dirent commit (#3586):
        // bumping it after the parent link left a crash window
        // where the directory exists but its group count denies
        // it. Count-first leaves at worst a count one high for a
        // directory that never landed, and the insert failure path
        // rolls it back.
        if let Err(e) = self.note_dir_count_delta(new_ino, 1).await {
            self.drop_new_crypt_context(new_ino, crypt_ctx).await;
            let _ = self.free_inode(new_ino).await;
            let _ = self.free_block(data_block).await;
            return Err(e);
        }
        // Splice into the parent: the dirent is the commit. Before it, the
        // inode is cleared first, so nothing maps the block it frees.
        let mut parent_inode = match self.authoritative_inode(parent_inode_no).await {
            Ok(inode) => inode,
            Err(e) => {
                let _ = self.note_dir_count_delta(new_ino, -1).await;
                self.drop_new_crypt_context(new_ino, crypt_ctx).await;
                let _ = self.free_inode(new_ino).await;
                let _ = self.free_block(data_block).await;
                return Err(e);
            }
        };
        if let Err(e) = self
            .dir_insert(
                parent_inode_no,
                &mut parent_inode,
                name,
                new_ino,
                new_inode.mode,
            )
            .await
        {
            let _ = self.note_dir_count_delta(new_ino, -1).await;
            self.drop_new_crypt_context(new_ino, crypt_ctx).await;
            let _ = self.free_inode(new_ino).await;
            let _ = self.free_block(data_block).await;
            return Err(e);
        }
        // `ext4_inc_count`: the new ".." links the parent.
        inc_count(&mut parent_inode);
        parent_inode.touch_ctime_mtime(now);
        self.write_inode(parent_inode_no, &parent_inode).await?;
        // Before `inode_update_lock` goes: an unlink of the new name must
        // find the inode held.
        self.iget(new_ino).await
    }

    /// Remove a file dirent. Decrements the target's link count; if
    /// it drops to zero, frees its blocks + inode slot.
    pub async fn dir_unlink(&self, parent_inode_no: u32, name: &[u8]) -> Result<(), FsError> {
        let _update = self.lock_inode_updates().await?;
        let now = self.current_time();
        let mut parent_inode = self.authoritative_inode(parent_inode_no).await?;
        if !parent_inode.is_dir() {
            return Err(FsError::InvalidPath);
        }
        // `may_delete`, now that nothing can change the flags. `dir_delete`
        // asks the file.
        parent_inode.check_removable()?;
        let (target_ino, _ft) = self
            .dir_delete(parent_inode_no, &mut parent_inode, name)
            .await?;
        // Drop the target's link count; if it reaches zero, free.
        let mut target = self.authoritative_inode(target_ino).await?;
        if target.is_dir() {
            // Caller should have used dir_rmdir for directories.
            // Restore the dirent to avoid corrupting the FS.
            self.dir_insert(
                parent_inode_no,
                &mut parent_inode,
                name,
                target_ino,
                target.mode,
            )
            .await?;
            return Err(FsError::InvalidPath);
        }
        target.links_count = target.links_count.saturating_sub(1);
        // ctime changes on link-count decrease (POSIX); mtime/ctime of
        // the parent changes because its dirent list was modified.
        target.touch_ctime(now);
        parent_inode.touch_ctime_mtime(now);
        self.write_inode(parent_inode_no, &parent_inode).await?;
        if target.links_count == 0 {
            self.release_unlinked(target_ino, &mut target).await?;
        } else {
            self.write_inode(target_ino, &target).await?;
        }
        Ok(())
    }

    /// Remove an empty subdirectory. Refuses if non-empty. Frees both
    /// the data blocks and the inode regardless of the link count
    /// (rmdir invalidates the slot — `.` and `..` are removed
    /// implicitly when the block is freed).
    pub async fn dir_rmdir(&self, parent_inode_no: u32, name: &[u8]) -> Result<(), FsError> {
        let _update = self.lock_inode_updates().await?;
        let now = self.current_time();
        let mut parent_inode = self.authoritative_inode(parent_inode_no).await?;
        if !parent_inode.is_dir() {
            return Err(FsError::InvalidPath);
        }
        // Look up the target without deleting yet.
        let (target_ino, _ft) = self
            .dir_lookup(parent_inode_no, &parent_inode, name)
            .await?;
        if target_ino == 0 || name == b"." || name == b".." {
            return Err(FsError::InvalidPath);
        }
        let mut target = self.authoritative_inode(target_ino).await?;
        if !target.is_dir() {
            return Err(FsError::InvalidPath);
        }
        parent_inode.check_removable()?;
        target.check_removable()?;
        // Empty check.
        if !self.dir_is_empty(target_ino, &target).await? {
            return Err(FsError::Busy);
        }
        // Delete the dirent, free data blocks + inode, drop parent's
        // links_count for the ".." back-link.
        let _ = self
            .dir_delete(parent_inode_no, &mut parent_inode, name)
            .await?;
        dec_count(&mut parent_inode);
        parent_inode.touch_ctime_mtime(now);
        let counted = self.write_inode(parent_inode_no, &parent_inode).await;
        // `ext4_rmdir`: `clear_nlink`, `i_size = 0`, and the inode on the
        // orphan record while it is open (a process's cwd); its blocks and
        // the inode go with the last reference. Unlinked before its blocks
        // go, so the inode written with them gone is never a live directory
        // with no blocks. Last, since a release that fails can stop writing.
        target.links_count = 0;
        target.size = 0;
        let released = self.release_unlinked(target_ino, &mut target).await;
        counted.and(released)
    }

    /// Hardlink an existing inode under a new name. Increments link
    /// count. Forbidden for directories (Linux rejects hardlinks to
    /// dirs to prevent cycles).
    pub async fn dir_hardlink(
        &self,
        parent_inode_no: u32,
        name: &[u8],
        target_ino: u32,
    ) -> Result<(), FsError> {
        self.retry_alloc(|| self.try_dir_hardlink(parent_inode_no, name, target_ino))
            .await
    }

    async fn try_dir_hardlink(
        &self,
        parent_inode_no: u32,
        name: &[u8],
        target_ino: u32,
    ) -> Result<(), FsError> {
        let _update = self.lock_inode_updates().await?;
        let now = self.current_time();
        let mut parent_inode = self.authoritative_inode(parent_inode_no).await?;
        if !parent_inode.is_dir() {
            return Err(FsError::InvalidPath);
        }
        let mut target = self.authoritative_inode(target_ino).await?;
        if target.is_dir() {
            return Err(FsError::InvalidPath);
        }
        // "A link to an append-only or immutable file cannot be created."
        parent_inode.check_not_immutable()?;
        target.check_removable()?;
        // `vfs_link`: ENOENT for an inode whose last name is gone, but not
        // for one of `O_TMPFILE` that never had one.
        let unnamed = target.links_count == 0;
        let node = self.icache_get(target_ino);
        if unnamed
            && !node
                .as_ref()
                .is_some_and(|node| node.linkable.load(core::sync::atomic::Ordering::Acquire))
        {
            return Err(FsError::NotFound);
        }
        // `link(2)` onto an existing name is EEXIST (`filename_create`).
        self.check_name_free(parent_inode_no, &parent_inode, name)
            .await?;
        // `ext4_link`.
        if target.links_count >= EXT4_LINK_MAX {
            return Err(FsError::TooManyLinks);
        }
        // The count goes up on disk before the name exists: a crash in
        // between leaves a count one too high (e2fsck lowers it), never a
        // name the count does not cover, which a later unlink would free
        // from under.
        let before = target;
        target.links_count += 1;
        // A live node may carry dirty data a commit skipped while
        // the inode was unlinked (`write_ordered_data`): linking it
        // again makes that data reachable, so this transaction
        // orders it before the link can commit.
        if let Some(node) = &node {
            node.queue_ordered();
        }
        // ctime changes on the target (link count changed); parent
        // dir's mtime + ctime change because its dirent list grew.
        target.touch_ctime(now);
        self.write_inode(target_ino, &target).await?;
        if let Err(error) = self
            .dir_insert(
                parent_inode_no,
                &mut parent_inode,
                name,
                target_ino,
                target.mode,
            )
            .await
        {
            let _ = self.write_inode(target_ino, &before).await;
            return Err(error);
        }
        // `ext4_link`: "this can happen only for tmpfile being linked the
        // first time", `ext4_orphan_del`.
        if unnamed {
            // The entry is there: the inode stays, whatever fails from here on.
            if let Some(node) = &node {
                node.mark_linked();
            }
            self.orphan_del(target_ino, &mut target).await?;
            self.write_inode(target_ino, &target).await?;
        }
        parent_inode.touch_ctime_mtime(now);
        self.write_inode(parent_inode_no, &parent_inode).await?;
        Ok(())
    }

    /// Rename `old_name` in `old_parent_inode_no` to `new_name` in
    /// `new_parent_inode_no` (Linux `fs/ext4/namei.c::ext4_rename`),
    /// replacing an existing `new_name`. With `noreplace`
    /// (`RENAME_NOREPLACE`) an existing `new_name` is `AlreadyExists`
    /// (EEXIST) instead, decided under the update lock as `do_renameat2`
    /// decides it with both parents locked: the VFS's own unlocked look
    /// cannot see a name created after it.
    ///
    /// Cross-directory moves of directories adjust link counts on both
    /// parents and rewrite the target's `..` entry.
    pub async fn dir_rename(
        &self,
        old_parent_inode_no: u32,
        old_name: &[u8],
        new_parent_inode_no: u32,
        new_name: &[u8],
        noreplace: bool,
    ) -> Result<(), FsError> {
        let opts = RenameOpts {
            noreplace,
            whiteout: None,
        };
        self.dir_rename_with(
            (old_parent_inode_no, old_name),
            (new_parent_inode_no, new_name),
            opts,
        )
        .await
    }

    /// [`Self::dir_rename`] with every flag of [`RenameOpts`]. Each name comes
    /// with the inode number of its directory.
    pub(crate) async fn dir_rename_with(
        &self,
        old: (u32, &[u8]),
        new: (u32, &[u8]),
        opts: RenameOpts,
    ) -> Result<(), FsError> {
        self.retry_alloc(|| self.try_dir_rename(old, new, opts))
            .await
    }

    /// `ext4_whiteout_for_rename`: a whiteout `owner`'s, in the directory
    /// `parent`, which no name leads to yet.
    async fn new_whiteout(
        &self,
        parent: &Inode,
        owner: (u32, u32),
        now: InodeTime,
    ) -> Result<u32, FsError> {
        let ino = self.alloc_inode().await?;
        let mut inode = Inode::new_whiteout();
        (inode.uid, inode.gid) = owner;
        inode.set_atime(now);
        inode.touch_ctime_mtime(now);
        self.stamp_new_inode(&mut inode, parent, now);
        if let Err(error) = self.write_new_inode(ino, &inode).await {
            let _ = self.abort_inode_allocation(ino).await;
            return Err(error);
        }
        Ok(ino)
    }

    /// Leave `whiteout` under `name`, whose inode `moved` has another name by
    /// now. If that fails the name goes back to `moved` (`ext4_resetent`) and
    /// the whiteout goes. A name that cannot be written back may be of either
    /// on disk, so both inodes stay.
    async fn leave_whiteout(
        &self,
        dir_no: u32,
        dir: &Inode,
        name: &[u8],
        whiteout: u32,
        moved: (u32, u16),
    ) -> Result<(), FsError> {
        let left = self.dir_setent(dir_no, dir, name, whiteout, S_IFCHR).await;
        if left.is_err() {
            let (ino, mode) = moved;
            if self.dir_setent(dir_no, dir, name, ino, mode).await.is_ok() {
                self.discard_new_inode(whiteout, None).await;
            }
        }
        left
    }

    async fn try_dir_rename(
        &self,
        (old_parent_inode_no, old_name): (u32, &[u8]),
        (new_parent_inode_no, new_name): (u32, &[u8]),
        RenameOpts {
            noreplace,
            whiteout,
        }: RenameOpts,
    ) -> Result<(), FsError> {
        let _update = self.lock_inode_updates().await?;
        let now = self.current_time();
        // Look up the source so we know what to splice into the dest.
        let old_parent = self.authoritative_inode(old_parent_inode_no).await?;
        if !old_parent.is_dir() {
            return Err(FsError::InvalidPath);
        }
        let (target_ino, _ft) = self
            .dir_lookup(old_parent_inode_no, &old_parent, old_name)
            .await?;
        let mut target = self.authoritative_inode(target_ino).await?;
        let is_dir = target.is_dir();

        let new_parent_probe = if old_parent_inode_no == new_parent_inode_no {
            old_parent
        } else {
            self.authoritative_inode(new_parent_inode_no).await?
        };
        if !new_parent_probe.is_dir() {
            return Err(FsError::InvalidPath);
        }
        // `may_create_dentry`: a removed directory (`IS_DEADDIR`) takes no name.
        if new_parent_probe.links_count == 0 {
            return Err(FsError::NotFound);
        }
        // `lock_rename`'s trap, as the tree is now that no other rename can
        // change it: the VFS compared the two paths with nothing held.
        if is_dir
            && old_parent_inode_no != new_parent_inode_no
            && self.is_in_subtree(new_parent_inode_no, target_ino).await?
        {
            return Err(FsError::InvalidPath);
        }
        old_parent.check_removable()?;
        target.check_removable()?;
        new_parent_probe.check_not_immutable()?;
        // An existing destination is REPLACED, not rejected. POSIX and
        // Linux both require plain rename(2) to swap the name atomically;
        // only renameat2(RENAME_NOREPLACE) refuses.
        //
        // This is Qt QSaveFile's every-write path: write a temp beside the
        // target, then rename it ONTO the existing target. Refusing broke
        // every KConfig/KSycoca write on the ext2 rootfs.
        let victim = match self
            .dir_lookup(new_parent_inode_no, &new_parent_probe, new_name)
            .await
        {
            // `do_renameat2` refuses before `vfs_rename`'s same-inode
            // no-op: a name onto itself, or onto another of its links, is
            // EEXIST too.
            Ok(_) if noreplace => return Err(FsError::AlreadyExists),
            Ok((victim_ino, _)) => {
                // Renaming a name onto ITSELF is a documented no-op that
                // must leave the file intact.
                if victim_ino == target_ino {
                    return Ok(());
                }
                let victim_inode = self.authoritative_inode(victim_ino).await?;
                new_parent_probe.check_removable()?;
                victim_inode.check_removable()?;
                // `ext4_rename`: a directory may only be replaced when it is
                // empty (`ext4_empty_dir` → -ENOTEMPTY, which `rename_errno`
                // maps from `Busy`). Checked before any dirent changes so a
                // refused rename leaves both directories untouched.
                if victim_inode.is_dir() && !self.dir_is_empty(victim_ino, &victim_inode).await? {
                    return Err(FsError::Busy);
                }
                Some((victim_ino, victim_inode))
            }
            Err(FsError::NotFound) => {
                // A directory moving to a new parent adds a link there.
                if is_dir
                    && old_parent_inode_no != new_parent_inode_no
                    && self.dir_link_max(&new_parent_probe)
                {
                    return Err(FsError::TooManyLinks);
                }
                None
            }
            Err(error) => return Err(error),
        };

        // "Do this before adding a new entry": what can run out runs out here.
        let whiteout = match whiteout {
            Some(owner) => Some(self.new_whiteout(&old_parent, owner, now).await?),
            None => None,
        };

        // Count the new name before it exists (#3586): between the
        // insert below and the old name's deletion the inode has two
        // names, and an I/O error (or a non-journaled crash) in that
        // window must leave the count one HIGH — e2fsck trims it —
        // never one low, which would free a still-named inode at the
        // next unlink. Rolled back if the insert itself fails.
        target.links_count = target.links_count.saturating_add(1);
        target.touch_ctime(now);
        if let Err(error) = self.write_inode(target_ino, &target).await {
            if let Some(whiteout) = whiteout {
                self.discard_new_inode(whiteout, None).await;
            }
            return Err(error);
        }
        // The new name: the victim's dirent repointed in place
        // (`ext4_setent`), so the name exists throughout and a crash leaves
        // it naming the old inode or the new one; or a new dirent.
        let mut new_parent = self.authoritative_inode(new_parent_inode_no).await?;
        let inserted = if victim.is_some() {
            self.dir_setent(
                new_parent_inode_no,
                &new_parent,
                new_name,
                target_ino,
                target.mode,
            )
            .await
        } else {
            self.dir_insert(
                new_parent_inode_no,
                &mut new_parent,
                new_name,
                target_ino,
                target.mode,
            )
            .await
        };
        if let Err(error) = inserted {
            target.links_count = target.links_count.saturating_sub(1);
            let _ = self.write_inode(target_ino, &target).await;
            if let Some(whiteout) = whiteout {
                self.discard_new_inode(whiteout, None).await;
            }
            return Err(error);
        }
        // Then the old name goes, or gets the whiteout. Re-read: the insert
        // may have changed the directory (old == new), and the write funnel
        // kept the cached inode identical to what it wrote.
        let mut old_parent = self.authoritative_inode(old_parent_inode_no).await?;
        if let Some(whiteout) = whiteout {
            let moved = (target_ino, target.mode);
            self.leave_whiteout(old_parent_inode_no, &old_parent, old_name, whiteout, moved)
                .await?;
        } else {
            self.dir_delete(old_parent_inode_no, &mut old_parent, old_name)
                .await?;
        }
        // The old name is gone: drop the count taken for the new one.
        // A failure here leaves the count one high, the safe side.
        target.links_count = target.links_count.saturating_sub(1);
        self.write_inode(target_ino, &target).await?;
        old_parent.touch_ctime_mtime(now);
        self.write_inode(old_parent_inode_no, &old_parent).await?;

        // The replaced inode loses its name. When that was its last, it is
        // released once the rename is complete, as `iput` follows
        // `ext4_rename`: a release that fails can stop writing.
        let replaced = victim.is_some();
        let mut released = None;
        if let Some((victim_ino, mut victim_inode)) = victim {
            if victim_inode.is_dir() {
                // Released as `dir_rmdir` releases (`clear_nlink`, then
                // `ext4_orphan_add` while it is open).
                victim_inode.links_count = 0;
                victim_inode.touch_ctime(now);
                released = Some((victim_ino, victim_inode));
            } else {
                // As dir_unlink does: drop a link, and free the blocks +
                // inode when the last one goes. Skipping this would leak
                // the overwritten file's blocks on every config save.
                victim_inode.links_count = victim_inode.links_count.saturating_sub(1);
                victim_inode.touch_ctime(now);
                if victim_inode.links_count == 0 {
                    released = Some((victim_ino, victim_inode));
                } else {
                    self.write_inode(victim_ino, &victim_inode).await?;
                }
            }
        }

        let finished = async {
            if is_dir {
                // `ext4_rename_dir_finish`: the moved directory's ".." names its
                // new parent.
                if old_parent_inode_no != new_parent_inode_no {
                    self.set_dotdot(target_ino, new_parent_inode_no).await?;
                }
                // `ext4_dec_count(old.dir)`, and `ext4_inc_count(new.dir)` unless
                // the directory replaced one (whose ".." link it takes over).
                let mut op = self.authoritative_inode(old_parent_inode_no).await?;
                dec_count(&mut op);
                op.touch_ctime(now);
                self.write_inode(old_parent_inode_no, &op).await?;
                if !replaced {
                    let mut np = self.authoritative_inode(new_parent_inode_no).await?;
                    inc_count(&mut np);
                    self.write_inode(new_parent_inode_no, &np).await?;
                }
            }
            if old_parent_inode_no != new_parent_inode_no {
                let mut np = self.authoritative_inode(new_parent_inode_no).await?;
                np.touch_ctime_mtime(now);
                self.write_inode(new_parent_inode_no, &np).await?;
            }
            Ok(())
        }
        .await;
        let Some((victim_ino, mut victim_inode)) = released else {
            return finished;
        };
        let released = self.release_unlinked(victim_ino, &mut victim_inode).await;
        finished.and(released)
    }

    /// `renameat2(RENAME_EXCHANGE)` (Linux `fs/ext4/namei.c::ext4_cross_rename`):
    /// each name, given with the inode number of its directory, comes to lead
    /// to what the other one led to. Directories that change their parent get
    /// their `..` rewritten, and a directory for something else moves one link
    /// from the one parent to the other.
    ///
    /// All of it is in one journal transaction. Without a journal the inode
    /// that has two names for a moment is counted with both, so a crash leaves
    /// a count that is too high at worst.
    pub(crate) async fn dir_exchange(
        &self,
        old: (u32, &[u8]),
        new: (u32, &[u8]),
    ) -> Result<(), FsError> {
        let _update = self.lock_inode_updates().await?;
        let now = self.current_time();
        let old = self.exchange_side(old).await?;
        let new = self.exchange_side(new).await?;
        // `vfs_rename`: "source == target".
        if old.ino == new.ino {
            return Ok(());
        }
        for side in [&old, &new] {
            side.dir.check_removable()?;
            side.inode.check_removable()?;
        }
        let cross = old.dir_no != new.dir_no;
        if cross {
            self.check_exchanged_dir(&old, new.dir_no).await?;
            self.check_exchanged_dir(&new, old.dir_no).await?;
        }
        // "Other than the special case of overwriting a directory, parents'
        // nlink only needs to be modified if this is a cross directory rename."
        let (old_is_dir, new_is_dir) = (old.inode.is_dir(), new.inode.is_dir());
        let old_gains = cross && new_is_dir && !old_is_dir;
        let new_gains = cross && old_is_dir && !new_is_dir;
        if (old_gains && self.dir_link_max(&old.dir)) || (new_gains && self.dir_link_max(&new.dir))
        {
            return Err(FsError::TooManyLinks);
        }

        let mut moved = old.inode;
        moved.links_count = moved.links_count.saturating_add(1);
        moved.touch_ctime(now);
        self.write_inode(old.ino, &moved).await?;
        self.exchange_names(&old, &new).await?;
        // The names are swapped. What fails from here on leaves a count that
        // is too high, or a `..` that e2fsck corrects.
        moved.links_count = old.inode.links_count;
        self.write_inode(old.ino, &moved).await?;
        let mut moved = new.inode;
        moved.touch_ctime(now);
        self.write_inode(new.ino, &moved).await?;

        // `ext4_rename_dir_finish`, `ext4_update_dir_count`.
        if cross && old_is_dir {
            self.set_dotdot(old.ino, new.dir_no).await?;
        }
        if cross && new_is_dir {
            self.set_dotdot(new.ino, old.dir_no).await?;
        }
        let mut dir = old.dir;
        dir.touch_ctime_mtime(now);
        if old_gains {
            inc_count(&mut dir);
        } else if new_gains {
            dec_count(&mut dir);
        }
        self.write_inode(old.dir_no, &dir).await?;
        if cross {
            let mut dir = new.dir;
            dir.touch_ctime_mtime(now);
            if new_gains {
                inc_count(&mut dir);
            } else if old_gains {
                dec_count(&mut dir);
            }
            self.write_inode(new.dir_no, &dir).await?;
        }
        Ok(())
    }

    /// Look up one name of an exchange. The caller holds the update lock.
    async fn exchange_side<'a>(
        &self,
        (dir_no, name): (u32, &'a [u8]),
    ) -> Result<ExchangeSide<'a>, FsError> {
        let dir = self.authoritative_inode(dir_no).await?;
        if !dir.is_dir() {
            return Err(FsError::InvalidPath);
        }
        let (ino, _) = self.dir_lookup(dir_no, &dir, name).await?;
        let inode = self.authoritative_inode(ino).await?;
        Ok(ExchangeSide {
            dir_no,
            dir,
            name,
            ino,
            inode,
        })
    }

    /// Whether what `side` names may go to directory `into`: a directory not
    /// below itself (`lock_rename`'s trap), and only with a `..` that names the
    /// parent it has (`ext4_rename_dir_prepare`).
    async fn check_exchanged_dir(&self, side: &ExchangeSide<'_>, into: u32) -> Result<(), FsError> {
        if !side.inode.is_dir() {
            return Ok(());
        }
        if self.is_in_subtree(into, side.ino).await? {
            return Err(FsError::InvalidPath);
        }
        match self.dir_lookup(side.ino, &side.inode, b"..").await {
            Ok((parent, _)) if parent == side.dir_no => Ok(()),
            Ok(_) | Err(FsError::NotFound) => Err(FsError::Corrupted),
            Err(error) => Err(error),
        }
    }

    /// Point the two dirents at each other's inode, in place. `old`'s inode is
    /// counted with both names on entry. If the second dirent cannot be
    /// written the first one goes back, and with it the count.
    async fn exchange_names(
        &self,
        old: &ExchangeSide<'_>,
        new: &ExchangeSide<'_>,
    ) -> Result<(), FsError> {
        let first = self
            .dir_setent(new.dir_no, &new.dir, new.name, old.ino, old.inode.mode)
            .await;
        let failed = match first {
            Ok(()) => {
                let second = self
                    .dir_setent(old.dir_no, &old.dir, old.name, new.ino, new.inode.mode)
                    .await;
                let Err(error) = second else {
                    return Ok(());
                };
                self.dir_setent(new.dir_no, &new.dir, new.name, new.ino, new.inode.mode)
                    .await
                    .map_err(|_| error)?;
                error
            }
            Err(error) => error,
        };
        let _ = self.write_inode(old.ino, &old.inode).await;
        Err(failed)
    }

    /// Whether directory `dir_no` is `top` or below it, by its chain of "..".
    /// The caller holds the update lock, so the chain stays as it is.
    #[inline(never)]
    async fn is_in_subtree(&self, dir_no: u32, top: u32) -> Result<bool, FsError> {
        let mut at = dir_no;
        // A chain that comes back to `seen` never reaches the root (Brent).
        let (mut seen, mut steps, mut limit) = (at, 0u32, 1u32);
        while at != top {
            if at == crate::EXT2_ROOT_INO {
                return Ok(false);
            }
            let dir = self.authoritative_inode(at).await?;
            if !dir.is_dir() {
                return Err(FsError::Corrupted);
            }
            at = match self.dir_lookup(at, &dir, b"..").await {
                Ok((up, _)) => up,
                Err(FsError::NotFound) => return Err(FsError::Corrupted),
                Err(error) => return Err(error),
            };
            if at == seen {
                return Err(FsError::Corrupted);
            }
            steps += 1;
            if steps == limit {
                (seen, steps, limit) = (at, 0, limit.saturating_mul(2));
            }
        }
        Ok(true)
    }

    /// Point directory `dir_no`'s ".." at `parent`. It is the second entry
    /// of the first block, which for an indexed directory is the dx root:
    /// that block carries a `dx_tail` checksum, not a dirent tail.
    async fn set_dotdot(&self, dir_no: u32, parent: u32) -> Result<(), FsError> {
        let _change = self.dir_change(dir_no);
        let dir = self.authoritative_inode(dir_no).await?;
        let phys = self.map_block(&dir, 0).await?;
        if phys == 0 {
            return Err(FsError::Corrupted);
        }
        let mut blockbuf = vec![0u8; self.block_size()];
        self.read_block(phys, &mut blockbuf).await?;
        let indexed = dir.is_htree();
        let checked = if indexed {
            self.verify_htree_block_for_write(dir_no, &dir, &blockbuf)
        } else {
            self.verify_directory_block_for_write(dir_no, &dir, &blockbuf)
        };
        if checked.is_err() {
            return Err(FsError::BadChecksum);
        }
        // "." and ".." must be well-formed records before ".."'s
        // inode is rewritten: an unchecked `rec_len` for "." would
        // aim the write into the middle of some other record.
        let dot_entry = check_dir_entry(&blockbuf, 0, self.superblock.inodes_count)
            .ok_or(FsError::Corrupted)?;
        let dot = dot_entry.rec_len as usize;
        let dotdot_entry = check_dir_entry(&blockbuf, dot, self.superblock.inodes_count)
            .ok_or(FsError::Corrupted)?;
        if dot_entry.name != b"." || dotdot_entry.name != b".." {
            return Err(FsError::Corrupted);
        }
        blockbuf[dot..dot + 4].copy_from_slice(&parent.to_le_bytes());
        if indexed {
            self.write_dx_block(dir_no, &dir, phys, &mut blockbuf).await
        } else {
            self.write_directory_block(dir_no, &dir, phys, &mut blockbuf)
                .await
        }
    }

    /// Create a symlink. A target that fits in the inode's 60-byte
    /// `i_block` area together with its NUL — at most 59 bytes — is stored
    /// there ("fast symlink"); a longer one gets a data block. That is
    /// `ext4_symlink`'s `disk_link.len > EXT4_N_BLOCKS * 4` test, where
    /// `disk_link.len` counts the NUL: e2fsck rejects a fast symlink of
    /// 60 bytes.
    pub async fn dir_create_symlink(
        &self,
        parent_inode_no: u32,
        name: &[u8],
        target: &[u8],
    ) -> Result<u32, FsError> {
        self.dir_create_symlink_crypt(parent_inode_no, name, target, (0, 0), None)
            .await
            .map(|node| node.inode_no)
    }

    /// [`Self::dir_create_symlink`] for an encrypted symlink: `name` is
    /// the on-disk name, `crypt_ctx` the link's fscrypt context, and
    /// `target` the plaintext, encrypted once the inode number its IVs may
    /// need exists (`fscrypt_encrypt_symlink`). The link is born `owner`'s.
    pub(crate) async fn dir_create_symlink_crypt(
        &self,
        parent_inode_no: u32,
        name: &[u8],
        target: &[u8],
        owner: (u32, u32),
        crypt_ctx: Option<&[u8]>,
    ) -> Result<TcbArc<Ext2Node<B>>, FsError> {
        self.retry_alloc(|| {
            self.try_dir_create_symlink_crypt(parent_inode_no, name, target, owner, crypt_ctx)
        })
        .await
    }

    async fn try_dir_create_symlink_crypt(
        &self,
        parent_inode_no: u32,
        name: &[u8],
        target: &[u8],
        (uid, gid): (u32, u32),
        crypt_ctx: Option<&[u8]>,
    ) -> Result<TcbArc<Ext2Node<B>>, FsError> {
        let _update = self.lock_inode_updates().await?;
        let now = self.current_time();
        if target.is_empty() {
            return Err(FsError::InvalidPath);
        }
        let mut parent_inode = self.authoritative_inode(parent_inode_no).await?;
        if !parent_inode.is_dir() {
            return Err(FsError::InvalidPath);
        }
        parent_inode.check_not_immutable()?;
        // `filename_create`'s EEXIST precedes `ext4_symlink`'s checks.
        self.check_name_free(parent_inode_no, &parent_inode, name)
            .await?;
        // `fscrypt_prepare_symlink`, before any inode exists: the target and
        // its NUL must fit in one block (-ENAMETOOLONG); encrypted, its
        // padded ciphertext with the length prefix and NUL must.
        let fits = match crypt_ctx {
            None => target.len() < self.block_size(),
            Some(ctx) => self.encrypted_symlink_fits(ctx, target.len())?,
        };
        if !fits {
            return Err(FsError::NameTooLong);
        }
        // Allocate the inode.
        let new_ino = self.alloc_inode().await?;
        let encrypted;
        let target = match crypt_ctx {
            None => target,
            Some(ctx) => match self.encrypt_symlink_target(new_ino, ctx, target) {
                Ok(body) => {
                    encrypted = body;
                    &encrypted[..]
                }
                Err(error) => {
                    let _ = self.abort_inode_allocation(new_ino).await;
                    return Err(error);
                }
            },
        };
        let mut new_inode = Inode::new_symlink(0o777);
        new_inode.uid = uid;
        new_inode.gid = gid;
        if crypt_ctx.is_some() {
            new_inode.flags |= super::volume::fscrypt::EXT4_ENCRYPT_FL;
        }
        new_inode.set_atime(now);
        new_inode.touch_ctime_mtime(now);
        self.stamp_new_inode(&mut new_inode, &parent_inode, now);
        new_inode.size = target.len() as u64;
        // The data block of a slow symlink, for rollback.
        let mut slow_block: Option<u64> = None;

        if target.len() < 60 {
            // Fast symlink — pack target bytes into block[].
            let mut bytes = [0u8; 60];
            bytes[..target.len()].copy_from_slice(target);
            for i in 0..super::inode::I_BLOCK_LEN {
                let off = i * 4;
                new_inode.block[i] = u32::from_le_bytes([
                    bytes[off],
                    bytes[off + 1],
                    bytes[off + 2],
                    bytes[off + 3],
                ]);
            }
            new_inode.blocks = 0;
        } else {
            // Slow symlink — store target in a data block.
            let bs = self.block_size();
            // `ext4_symlink`: a slow symlink is extent-mapped on an ext4
            // volume, block-mapped otherwise.
            let first_block = if self.init_extent_root(&mut new_inode) {
                self.map_block_alloc(new_ino, &mut new_inode, 0).await
            } else {
                self.alloc_block().await.inspect(|&b| {
                    new_inode.block[0] = b as u32;
                    new_inode.blocks = bs as u64 / 512;
                })
            };
            let data_block = match first_block {
                Ok(b) => b,
                Err(e) => {
                    let _ = self.abort_inode_allocation(new_ino).await;
                    return Err(e);
                }
            };
            let mut buf = vec![0u8; bs];
            buf[..target.len()].copy_from_slice(target);
            if let Err(error) = self.write_block(data_block, &buf).await {
                let _ = self.free_block(data_block).await;
                let _ = self.abort_inode_allocation(new_ino).await;
                return Err(error);
            }
            slow_block = Some(data_block);
        }
        if let Err(error) = self.write_new_inode(new_ino, &new_inode).await {
            if let Some(block) = slow_block {
                let _ = self.free_block(block).await;
            }
            let _ = self.abort_inode_allocation(new_ino).await;
            return Err(error);
        }
        if let Err(error) = self.store_new_crypt_context(new_ino, crypt_ctx).await {
            self.drop_new_crypt_context(new_ino, crypt_ctx).await;
            self.discard_new_inode(new_ino, slow_block).await;
            return Err(error);
        }
        // The dirent is the commit; before it, the inode is cleared, then
        // a slow symlink's block is freed (it leaked before).
        if let Err(e) = self
            .dir_insert(
                parent_inode_no,
                &mut parent_inode,
                name,
                new_ino,
                new_inode.mode,
            )
            .await
        {
            self.drop_new_crypt_context(new_ino, crypt_ctx).await;
            self.discard_new_inode(new_ino, slow_block).await;
            return Err(e);
        }
        // Parent directory mtime + ctime change because its dirent list
        // was modified.
        parent_inode.touch_ctime_mtime(now);
        self.write_inode(parent_inode_no, &parent_inode).await?;
        // Before `inode_update_lock` goes: an unlink of the new name must
        // find the inode held.
        self.iget(new_ino).await
    }

    /// Read the textual target of a symlink. For fast symlinks the
    /// bytes come from `i_block`; for slow symlinks the first data
    /// block is read.
    pub async fn read_symlink_target(&self, inode: &Inode) -> Result<Vec<u8>, FsError> {
        self.read_symlink_body(inode, true).await
    }

    /// The stored body of a symlink, `i_size` bytes. With `cut_nul` it
    /// ends at the first NUL as the VFS reads a C string; an encrypted
    /// link's body (`le16 len ‖ ciphertext`) is binary and read whole.
    pub(crate) async fn read_symlink_body(
        &self,
        inode: &Inode,
        cut_nul: bool,
    ) -> Result<Vec<u8>, FsError> {
        if !inode.is_symlink() {
            return Err(FsError::InvalidPath);
        }
        let len = inode.size as usize;
        if len == 0 {
            return Ok(Vec::new());
        }
        if len <= 60 && inode.is_fast_symlink(self.block_size() as u32) {
            // Fast — pull from block[] serialised as 60 bytes.
            let mut bytes = [0u8; 60];
            for i in 0..super::inode::I_BLOCK_LEN {
                let off = i * 4;
                bytes[off..off + 4].copy_from_slice(&inode.block[i].to_le_bytes());
            }
            return Ok(bytes[..len].to_vec());
        }
        // Slow — single data block, found through the inode's mapping: an
        // ext4 slow symlink is extent-mapped, so `i_block[0]` holds the
        // extent header, not a block number (`ext4_get_link` reads logical
        // block 0 through `ext4_bread`). Reading it as a pointer returned
        // garbage for every link target longer than 60 bytes on a
        // Linux-made ext4 volume.
        //
        // `ext4_get_link`: a slow symlink with no block 0 is corrupt ("bad
        // symlink"), and the target is cut where `nd_terminate_link` cuts
        // it: at `i_size`, at most `blocksize - 1` bytes (an `i_size` past
        // that is not refused, Linux truncates), and at the first NUL,
        // since the VFS reads it as a C string.
        let bs = self.block_size();
        let phys = self.map_block(inode, 0).await?;
        if phys == 0 {
            return Err(FsError::Corrupted);
        }
        let mut buf = vec![0u8; bs];
        self.read_block(phys, &mut buf).await?;
        let target = &buf[..len.min(bs - 1)];
        let end = if cut_nul {
            target.iter().position(|&b| b == 0).unwrap_or(target.len())
        } else {
            target.len()
        };
        Ok(target[..end].to_vec())
    }
}

/// How a lookup's `dx_probe` failed.
#[derive(Debug)]
pub(crate) enum DxLookupError {
    /// `ERR_BAD_DX_DIR`: the index is damaged; Linux warns and falls back
    /// to a linear scan.
    BadDxDir(&'static str),
    /// The lookup fails with this error.
    Fail(FsError),
}

/// A lookup's `dx_probe` walk (`struct dx_frame frames[]`), kept so
/// [`Ext2Volume::dx_next_lookup_leaf`] can step to a continuing leaf.
struct DxPath {
    /// Root first, the frame naming the leaf last.
    frames: alloc::vec::Vec<DxPathFrame>,
    /// The name's hash, low bit clear.
    hash: u32,
}

/// One index block of a [`DxPath`]: its bytes, where its entries start,
/// and the entry the walk is at (`frame->at`).
struct DxPathFrame {
    block: alloc::vec::Vec<u8>,
    entries: usize,
    at: u16,
}

impl DxPath {
    /// The leaf the walk is at.
    fn leaf(&self) -> u32 {
        let frame = self.frames.last().expect("a dx walk has a root frame");
        dx::block_of(&frame.block, frame.entries, frame.at)
    }
}

/// Where [`Ext2Volume::dx_find`] found a name: the leaf's logical block,
/// the record's offset in it, and the record's inode and file type.
#[derive(Clone, Copy, Debug)]
struct DxHit {
    logical: u64,
    off: usize,
    inode: u32,
    file_type: u8,
}

/// One level of a `dx_probe` walk: an index block (root or node), where its
/// entries start, and the entry the hash chose (`frame->at`).
struct DxFrame {
    physical: u64,
    block: alloc::vec::Vec<u8>,
    entries: usize,
    at: u16,
}

/// The dx index block layout (`fs/ext4/namei.c`). Entry `i` sits at
/// `entries + 8 * i` as `{ u32 hash, u32 block }`; entry 0's hash word is
/// the `(limit, count)` header. Linux keeps the top four bits of a block
/// number reserved (`dx_get_block`).
mod dx {
    use alloc::vec;
    use alloc::vec::Vec;

    use super::super::dir::{rec_len_for, rec_len_to_disk};
    use super::super::htree;

    fn u16_at(b: &[u8], at: usize) -> u16 {
        u16::from_le_bytes([b[at], b[at + 1]])
    }

    fn u32_at(b: &[u8], at: usize) -> u32 {
        u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
    }

    pub fn limit(b: &[u8], entries: usize) -> u16 {
        u16_at(b, entries)
    }

    pub fn count(b: &[u8], entries: usize) -> u16 {
        u16_at(b, entries + 2)
    }

    pub fn set_count(b: &mut [u8], entries: usize, count: u16) {
        b[entries + 2..entries + 4].copy_from_slice(&count.to_le_bytes());
    }

    pub fn hash_of(b: &[u8], entries: usize, i: u16) -> u32 {
        u32_at(b, entries + 8 * usize::from(i))
    }

    pub fn block_of(b: &[u8], entries: usize, i: u16) -> u32 {
        u32_at(b, entries + 8 * usize::from(i) + 4) & 0x0fff_ffff
    }

    pub fn set_block(b: &mut [u8], entries: usize, i: u16, block: u32) {
        let at = entries + 8 * usize::from(i) + 4;
        b[at..at + 4].copy_from_slice(&block.to_le_bytes());
    }

    /// `dx_probe`'s binary search: the last entry whose hash is at most
    /// `hash` (entry 0 covers everything below entry 1). `None` for a
    /// count that is zero or past the limit.
    pub fn find(b: &[u8], entries: usize, hash: u32) -> Option<u16> {
        let count = count(b, entries);
        if count == 0 || count > limit(b, entries) || entries + 8 * usize::from(count) > b.len() {
            return None;
        }
        let (mut p, mut q) = (1i32, i32::from(count) - 1);
        while p <= q {
            let m = p + (q - p) / 2;
            if hash_of(b, entries, m as u16) > hash {
                q = m - 1;
            } else {
                p = m + 1;
            }
        }
        Some((p - 1) as u16)
    }

    /// `dx_insert_block`: a new entry `(hash, block)` right after `at`.
    pub fn insert_after(b: &mut [u8], entries: usize, at: u16, hash: u32, block: u32) {
        let count = usize::from(count(b, entries));
        let from = entries + 8 * (usize::from(at) + 1);
        let end = entries + 8 * count;
        b.copy_within(from..end, from + 8);
        b[from..from + 4].copy_from_slice(&hash.to_le_bytes());
        b[from + 4..from + 8].copy_from_slice(&block.to_le_bytes());
        set_count(b, entries, (count + 1) as u16);
    }

    /// An empty `dx_node`: a fake dirent spanning the block, then the
    /// `(limit, count)` header.
    pub fn new_node(bs: usize, limit: u16) -> Vec<u8> {
        let mut b = vec![0u8; bs];
        b[4..6].copy_from_slice(&rec_len_to_disk(bs));
        b[htree::DX_NODE_ENTRIES_OFF..htree::DX_NODE_ENTRIES_OFF + 2]
            .copy_from_slice(&limit.to_le_bytes());
        b
    }

    /// Entries `from..to` of `src` become entries `0..` of the node `dst`
    /// (whose own entry-0 hash word stays its header).
    pub fn copy_entries(src: &[u8], src_entries: usize, from: u16, to: u16, dst: &mut [u8]) {
        let off = htree::DX_NODE_ENTRIES_OFF;
        for (k, i) in (from..to).enumerate() {
            let k = k as u16;
            if k != 0 {
                let at = off + 8 * usize::from(k);
                dst[at..at + 4].copy_from_slice(&hash_of(src, src_entries, i).to_le_bytes());
            }
            set_block(dst, off, k, block_of(src, src_entries, i));
        }
        set_count(dst, off, to - from);
    }

    /// One live dirent of a leaf (`struct dx_map_entry`).
    #[derive(Copy, Clone)]
    pub struct MapEntry {
        pub hash: u32,
        pub offset: usize,
        /// The record's `rec_len`, slack included.
        pub size: usize,
    }

    /// `dx_make_map`: every live entry of `leaf[..usable]` with its hash,
    /// sorted by hash. `None` for a malformed record.
    pub fn make_map(
        leaf: &[u8],
        usable: usize,
        version: u8,
        seed: &[u32; 4],
        inodes_count: u32,
    ) -> Option<Vec<MapEntry>> {
        let mut map = Vec::new();
        let mut off = 0usize;
        while off < usable {
            // The shared read-side checks, inode bound included: a
            // corrupt leaf must not be repacked into two leaves.
            let entry = super::super::dir::check_dir_entry(&leaf[..usable], off, inodes_count)?;
            if entry.inode != 0 {
                let hash = htree::ext4fs_dirhash(entry.name, version, seed)?.hash;
                map.push(MapEntry {
                    hash,
                    offset: off,
                    size: entry.rec_len as usize,
                });
            }
            off += entry.rec_len as usize;
        }
        map.sort_by_key(|e| e.hash);
        Some(map)
    }

    /// `do_split`'s split point: from the highest hash down, the entries
    /// whose sizes fit in half a block move; if they all would, split by
    /// count instead.
    pub fn split_point(map: &[MapEntry], bs: usize) -> usize {
        let mut size = 0usize;
        for (moved, e) in map.iter().rev().enumerate() {
            if size + e.size / 2 > bs / 2 {
                return map.len() - moved;
            }
            size += e.size;
        }
        map.len() / 2
    }

    /// `dx_move_dirents` / `dx_pack_dirents`: the given entries of `leaf`,
    /// packed at their minimal record length, the last one spanning to the
    /// checksum tail.
    pub fn pack(leaf: &[u8], entries: &[MapEntry], bs: usize, csum_tail: usize) -> Vec<u8> {
        let mut out = vec![0u8; bs];
        let mut pos = 0usize;
        for (i, e) in entries.iter().enumerate() {
            let name_len = leaf[e.offset + 6];
            let len = usize::from(rec_len_for(name_len));
            out[pos..pos + 8 + usize::from(name_len)]
                .copy_from_slice(&leaf[e.offset..e.offset + 8 + usize::from(name_len)]);
            let rec_len = if i + 1 == entries.len() {
                bs - csum_tail - pos
            } else {
                len
            };
            out[pos + 4..pos + 6].copy_from_slice(&rec_len_to_disk(rec_len));
            pos += len;
        }
        out
    }
}
