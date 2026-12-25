// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) Qu Wenruo 2017.  All rights reserved.
// Linux sources for portions of this file:
// - fs/btrfs/tree-checker.c (GPL-2.0-only)
// Written for NARF, 2026-12-25, after that file, from memory of it and not from
// a copy, so no revision is given: which fields of which item are compared with
// what (check_leaf_item and the function it calls for each key type). Decoding
// by byte offset, and reporting one reason instead of a line on the console,
// are NARF's own.

//! What the items of a tree block say, checked before anything uses them
//! (Linux `fs/btrfs/tree-checker.c`).
//!
//! A checksum says that a block is as somebody wrote it, not that what was
//! written makes sense. [`check_block`] runs on every tree block read from a
//! device before it goes into a cache, and on every one before it is written,
//! so the code that decodes an item meets only items whose sizes, alignments,
//! types and references are possible. An item of a type that is not known here
//! is left alone, as in Linux.

use crate::btree;
use crate::format::{self, le16, le32, le64, BtrfsKey};

mod space;
pub(crate) use space::check_sys_chunks;

/// Why a block was refused.
pub(crate) type Reason = &'static str;
type Check = Result<(), Reason>;

/// What of the filesystem the checks go by.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    pub(crate) sectorsize: u32,
    /// Bytes of one checksum of the filesystem's algorithm.
    pub(crate) csum_size: usize,
    /// `btrfs_super_block.incompat_flags`.
    pub(crate) incompat: u64,
    /// The newest generation an item may carry: the committed one and one, for
    /// the running transaction and its log.
    pub(crate) max_generation: u64,
}

impl Limits {
    /// The limits a superblock gives. A checksum type that is not known has no
    /// size and so no valid checksum item.
    pub(crate) fn of(sb: &format::Superblock) -> Self {
        Limits {
            sectorsize: sb.sectorsize,
            csum_size: crate::checksum::size(sb.csum_type).unwrap_or(0),
            incompat: sb.incompat_flags,
            max_generation: sb.generation.saturating_add(1),
        }
    }

    fn sector(&self) -> u64 {
        u64::from(self.sectorsize.max(1))
    }

    fn aligned(&self, value: u64) -> bool {
        value % self.sector() == 0
    }

    fn generation(&self, generation: u64) -> Check {
        ensure(
            generation <= self.max_generation,
            "a generation of the future",
        )
    }
}

fn ensure(holds: bool, reason: Reason) -> Check {
    if holds {
        Ok(())
    } else {
        Err(reason)
    }
}

/// One item of a leaf with the one before it.
struct Item<'a> {
    owner: u64,
    key: BtrfsKey,
    body: &'a [u8],
    prev: Option<(BtrfsKey, &'a [u8])>,
    nodesize: usize,
}

impl<'a> Item<'a> {
    fn u16(&self, at: usize) -> Result<u16, Reason> {
        le16(self.body, at).map_err(|_| "an item that ends early")
    }

    fn u32(&self, at: usize) -> Result<u32, Reason> {
        le32(self.body, at).map_err(|_| "an item that ends early")
    }

    fn u64(&self, at: usize) -> Result<u64, Reason> {
        le64(self.body, at).map_err(|_| "an item that ends early")
    }

    fn size(&self, want: usize, reason: Reason) -> Check {
        ensure(self.body.len() == want, reason)
    }

    /// The item before this one, if it has the same object and type.
    fn twin(&self) -> Option<(BtrfsKey, &'a [u8])> {
        self.prev.filter(|(prev, _)| {
            prev.objectid == self.key.objectid && prev.item_type == self.key.item_type
        })
    }
}

/// `btrfs_is_fstree`: the id of a subvolume, the top level's among them. Those
/// with bits from 48 on are quota groups.
pub(crate) fn is_fstree(id: u64) -> bool {
    id == format::FS_TREE_OBJECTID
        || (id >= format::FIRST_FREE_OBJECTID && i64::try_from(id).is_ok() && id >> 48 == 0)
}

/// `BTRFS_TREE_RELOC_OBJECTID`.
const TREE_RELOC_OBJECTID: u64 = (-8i64) as u64;
/// `BTRFS_DATA_RELOC_TREE_OBJECTID`.
const DATA_RELOC_TREE_OBJECTID: u64 = (-9i64) as u64;
/// `BTRFS_FREE_INO_OBJECTID`.
const FREE_INO_OBJECTID: u64 = (-12i64) as u64;
/// `BTRFS_HEADER_FLAG_WRITTEN`.
const HEADER_FLAG_WRITTEN: u64 = 1;
/// `BTRFS_HEADER_FLAG_RELOC`.
const HEADER_FLAG_RELOC: u64 = 1 << 1;
const HDR_FLAGS: usize = 56;
const HDR_OWNER: usize = 88;
/// `BTRFS_MAX_LEVEL`.
const MAX_LEVEL: u8 = 8;
/// `BTRFS_NAME_LEN`, and `XATTR_NAME_MAX`.
const NAME_LEN: usize = 255;
/// `sizeof(struct btrfs_dir_item)`.
const DIR_ITEM_SIZE: usize = 30;

/// `__btrfs_check_leaf` and `__btrfs_check_node`: the structure of the block
/// ([`btree::check_node`]), that it was written whole, that a tree which is
/// never empty is not, and every item of a leaf.
pub(crate) fn check_block(buf: &[u8], limits: &Limits) -> Check {
    btree::check_node(buf, limits.sectorsize).map_err(|_| "a damaged structure")?;
    let short = |_| "a header that ends early";
    let flags = le64(buf, HDR_FLAGS).map_err(short)?;
    ensure(
        flags & HEADER_FLAG_WRITTEN != 0,
        "a block without the written flag",
    )?;
    if btree::level(buf).map_err(short)? > 0 {
        return Ok(());
    }
    let owner = le64(buf, HDR_OWNER).map_err(short)?;
    let n = btree::nritems(buf).map_err(short)? as usize;
    if n == 0 {
        let never_empty = [
            0,
            format::ROOT_TREE_OBJECTID,
            format::EXTENT_TREE_OBJECTID,
            format::CHUNK_TREE_OBJECTID,
            format::DEV_TREE_OBJECTID,
            format::FS_TREE_OBJECTID,
            DATA_RELOC_TREE_OBJECTID,
        ];
        // A relocation tree has the owner of the subvolume it is made from.
        return ensure(
            flags & HEADER_FLAG_RELOC != 0 || !never_empty.contains(&owner),
            "an empty leaf of a tree that is never empty",
        );
    }
    let mut prev = None;
    for slot in 0..n {
        let key = btree::leaf_item_key(buf, slot).map_err(short)?;
        let body = btree::leaf_item_data(buf, slot).map_err(short)?;
        check_item(
            &Item {
                owner,
                key,
                body,
                prev,
                nodesize: buf.len(),
            },
            limits,
        )?;
        prev = Some((key, body));
    }
    Ok(())
}

/// `check_leaf_item`.
fn check_item(item: &Item<'_>, limits: &Limits) -> Check {
    match item.key.item_type {
        format::INODE_ITEM_KEY => check_inode(item, limits),
        format::INODE_REF_KEY => check_inode_ref(item, 10, 8),
        format::INODE_EXTREF_KEY => check_inode_ref(item, 18, 16),
        format::DIR_ITEM_KEY | format::DIR_INDEX_KEY | format::XATTR_ITEM_KEY => check_dir(item),
        crate::orphans::ORPHAN_ITEM_KEY => {
            ensure(
                item.key.objectid == crate::orphans::ORPHAN_OBJECTID,
                "an orphan item under another object",
            )?;
            item.size(0, "an orphan item with a body")
        }
        format::EXTENT_DATA_KEY => check_extent_data(item, limits),
        format::EXTENT_CSUM_KEY => check_csum(item, limits),
        format::ROOT_ITEM_KEY => check_root(item, limits),
        _ => space::check(item, limits),
    }
}

/// `check_prev_ino`: in a subvolume every item of an inode follows one of the
/// same inode, its inode item the first. A log has items of its own.
fn check_prev_ino(item: &Item<'_>) -> Check {
    ensure(
        !is_fstree(item.owner)
            || item
                .prev
                .is_none_or(|(prev, _)| prev.objectid == item.key.objectid),
        "an item without its inode",
    )
}

/// `check_inode_key`: a key that names an inode.
fn check_inode_key(key: &BtrfsKey) -> Check {
    ensure(
        (format::FIRST_FREE_OBJECTID..=format::LAST_FREE_OBJECTID).contains(&key.objectid)
            || key.objectid == format::ROOT_TREE_DIR_OBJECTID
            || key.objectid == FREE_INO_OBJECTID,
        "an inode number out of range",
    )?;
    ensure(key.offset == 0, "an inode key with an offset")
}

/// `check_root_key`: a key that names a tree, of a root item or in a directory
/// entry.
fn check_root_key(key: &BtrfsKey, is_root_item: bool) -> Check {
    if is_root_item && key.objectid == TREE_RELOC_OBJECTID {
        ensure(is_fstree(key.offset), "a relocation tree of no subvolume")?;
    }
    ensure(key.objectid != 0, "a tree with the id 0")?;
    ensure(
        is_root_item || is_fstree(key.objectid),
        "a directory entry of a tree that is no subvolume",
    )
}

/// `check_inode_item`.
fn check_inode(item: &Item<'_>, limits: &Limits) -> Check {
    /// `S_IFMT` and the twelve bits below it.
    const MODE_MASK: u32 = 0o177_777;
    /// `BTRFS_INODE_FLAG_MASK`, and `BTRFS_INODE_RO_VERITY` in the upper half.
    const FLAG_MASK: u64 = 0xfff | (1 << 31) | (1 << 32);
    check_inode_key(&item.key)?;
    item.size(160, "an inode item of another size")?;
    limits.generation(item.u64(0)?)?;
    limits.generation(item.u64(8)?)?;
    let mode = item.u32(52)?;
    ensure(mode & !MODE_MASK == 0, "unknown bits in a mode")?;
    ensure(
        matches!(
            mode & 0o170_000,
            0o010_000 | 0o020_000 | 0o040_000 | 0o060_000 | 0o100_000 | 0o120_000 | 0o140_000
        ),
        "a mode without a file type",
    )?;
    ensure(
        mode & 0o170_000 != 0o040_000 || item.u32(40)? <= 1,
        "a directory with several links",
    )?;
    ensure(item.u64(64)? & !FLAG_MASK == 0, "unknown inode flags")
}

/// `check_inode_ref` and `check_inode_extref`: names, each after a head of
/// `head` bytes that has its length at `len_at`.
fn check_inode_ref(item: &Item<'_>, head: usize, len_at: usize) -> Check {
    check_prev_ino(item)?;
    ensure(item.body.len() > head, "a reference without a name")?;
    let mut at = 0;
    while at < item.body.len() {
        ensure(at + head <= item.body.len(), "a reference that ends early")?;
        at += head + usize::from(item.u16(at + len_at)?);
        ensure(at <= item.body.len(), "a reference that ends early")?;
    }
    Ok(())
}

/// `check_dir_item`, for directory entries and xattrs.
fn check_dir(item: &Item<'_>) -> Check {
    check_prev_ino(item)?;
    let xattrs = item.key.item_type == format::XATTR_ITEM_KEY;
    // `BTRFS_MAX_XATTR_SIZE`.
    let room = item
        .nodesize
        .saturating_sub(btree::HEADER_SIZE + format::DISK_KEY_SIZE + 8 + DIR_ITEM_SIZE);
    let mut at = 0;
    while at < item.body.len() {
        ensure(
            at + DIR_ITEM_SIZE <= item.body.len(),
            "a directory entry that ends early",
        )?;
        let location =
            BtrfsKey::decode(item.body, at).map_err(|_| "a directory entry that ends early")?;
        match location.item_type {
            _ if xattrs => ensure(
                location == BtrfsKey::new(0, 0, 0),
                "an xattr with a location",
            )?,
            format::ROOT_ITEM_KEY => check_root_key(&location, false)?,
            format::INODE_ITEM_KEY => check_inode_key(&location)?,
            _ => return Err("a directory entry of neither an inode nor a subvolume"),
        }
        let data_len = usize::from(item.u16(at + 25)?);
        let name_len = usize::from(item.u16(at + 27)?);
        let kind = item.body[at + 29];
        ensure(
            (format::FT_REG_FILE..=format::FT_XATTR).contains(&kind)
                && xattrs == (kind == format::FT_XATTR),
            "a directory entry of a wrong type",
        )?;
        ensure(
            name_len <= NAME_LEN && name_len + data_len <= room,
            "a name or value that is too long",
        )?;
        ensure(data_len == 0 || xattrs, "a directory entry with a value")?;
        let name = at + DIR_ITEM_SIZE;
        at = name + name_len + data_len;
        ensure(at <= item.body.len(), "a directory entry that ends early")?;
        ensure(
            item.key.item_type == format::DIR_INDEX_KEY
                || item.key.offset
                    == u64::from(crate::checksum::name_hash(
                        &item.body[name..name + name_len],
                    )),
            "a name under another name's hash",
        )?;
    }
    Ok(())
}

/// `file_extent_end`: the first byte after the extent. An inline one goes to
/// the end of its sector.
fn extent_data_end(key: &BtrfsKey, body: &[u8], limits: &Limits) -> Result<u64, Reason> {
    let short = |_| "a file extent that ends early";
    let len = if body.get(20) == Some(&format::FILE_EXTENT_INLINE) {
        le64(body, 8)
            .map_err(short)?
            .checked_next_multiple_of(limits.sector())
    } else {
        Some(le64(body, 45).map_err(short)?)
    };
    len.and_then(|len| key.offset.checked_add(len))
        .ok_or("a file extent past the largest offset")
}

/// `check_extent_data_item`.
fn check_extent_data(item: &Item<'_>, limits: &Limits) -> Check {
    /// `BTRFS_FILE_EXTENT_INLINE_DATA_START`.
    const INLINE_DATA: usize = 21;
    ensure(
        limits.aligned(item.key.offset),
        "a file extent between sectors",
    )?;
    check_prev_ino(item)?;
    ensure(
        item.body.len() >= INLINE_DATA,
        "a file extent that ends early",
    )?;
    let (compression, encryption, kind) = (item.body[16], item.body[17], item.body[20]);
    ensure(
        kind <= format::FILE_EXTENT_PREALLOC,
        "a file extent of an unknown type",
    )?;
    ensure(
        compression <= format::COMPRESS_ZSTD,
        "a file extent of an unknown compression",
    )?;
    ensure(encryption == 0, "an encrypted file extent")?;
    if kind == format::FILE_EXTENT_INLINE {
        ensure(
            item.key.offset == 0,
            "an inline extent that is not the first",
        )?;
        return ensure(
            compression != format::COMPRESS_NONE
                || (item.body.len() - INLINE_DATA) as u64 == item.u64(8)?,
            "an inline extent of another size",
        );
    }
    item.size(53, "a file extent of another size")?;
    for at in [8, 21, 29, 37, 45] {
        ensure(
            limits.aligned(item.u64(at)?),
            "a file extent that is not of whole sectors",
        )?;
    }
    extent_data_end(&item.key, item.body, limits)?;
    if let Some((prev, body)) = item.twin() {
        ensure(
            extent_data_end(&prev, body, limits)? <= item.key.offset,
            "overlapping file extents",
        )?;
    }
    Ok(())
}

/// `check_csum_item`.
fn check_csum(item: &Item<'_>, limits: &Limits) -> Check {
    ensure(
        item.key.objectid == format::EXTENT_CSUM_OBJECTID,
        "a checksum item under another object",
    )?;
    ensure(
        limits.aligned(item.key.offset),
        "a checksum item between sectors",
    )?;
    ensure(
        limits.csum_size != 0 && item.body.len() % limits.csum_size == 0,
        "a checksum item with part of a checksum",
    )?;
    if let Some((prev, body)) = item.twin() {
        let sectors = (body.len() / limits.csum_size) as u64;
        ensure(
            sectors
                .checked_mul(limits.sector())
                .and_then(|len| prev.offset.checked_add(len))
                .is_some_and(|end| end <= item.key.offset),
            "overlapping checksum items",
        )?;
    }
    Ok(())
}

/// `check_root_item`.
fn check_root(item: &Item<'_>, limits: &Limits) -> Check {
    /// `sizeof(struct btrfs_root_item)`, and that before the second generation.
    const SIZE: usize = 439;
    const OLD_SIZE: usize = 239;
    check_root_key(&item.key, true)?;
    ensure(
        matches!(item.body.len(), SIZE | OLD_SIZE),
        "a root item of another size",
    )?;
    limits.generation(item.u64(160)?)?;
    limits.generation(item.u64(200)?)?; // last_snapshot
    if item.body.len() == SIZE {
        limits.generation(item.u64(239)?)?;
    }
    ensure(limits.aligned(item.u64(176)?), "a root between sectors")?;
    let (drop_level, level) = (item.body[237], item.body[238]);
    ensure(
        level < MAX_LEVEL && drop_level < MAX_LEVEL,
        "a root of an impossible level",
    )?;
    ensure(
        item.u64(220)? == 0 || drop_level != 0,
        "a deletion that has got to a leaf",
    )?;
    ensure(
        item.u64(208)? & !(format::ROOT_SUBVOL_RDONLY | format::ROOT_SUBVOL_DEAD) == 0,
        "unknown root flags",
    )
}
