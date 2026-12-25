// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) Qu Wenruo 2017.  All rights reserved.
// Linux sources for portions of this file:
// - fs/btrfs/tree-checker.c (GPL-2.0-only)
// Written for NARF, 2026-12-25, after that file, from memory of it and not from
// a copy, so no revision is given: which fields of which item are compared with
// what.

//! The items that say where space is and who holds it: chunks, devices,
//! block groups, extents with their references, and free space.

use narf_filesystem::FsError;

use super::{ensure, is_fstree, Check, Item, Limits, DATA_RELOC_TREE_OBJECTID, MAX_LEVEL};
use crate::backref::{
    inline_ref_shape, RefKind, BLOCK_FLAG_FULL_BACKREF, EXTENT_DATA_REF_KEY, EXTENT_OWNER_REF_KEY,
    SHARED_BLOCK_REF_KEY, SHARED_DATA_REF_KEY, TREE_BLOCK_REF_KEY,
};
use crate::format::{self, le16, le32, le64};
use crate::rw_gate::{EXTENT_FLAG_DATA, EXTENT_FLAG_TREE_BLOCK};

/// `BTRFS_RAID_STRIPE_KEY`.
const RAID_STRIPE_KEY: u8 = 230;
/// `BTRFS_FEATURE_INCOMPAT_RAID_STRIPE_TREE`.
const INCOMPAT_RAID_STRIPE_TREE: u64 = 1 << 14;
/// `BTRFS_STRIPE_LEN`.
const STRIPE_LEN: u64 = 64 * 1024;
/// `sizeof(struct btrfs_chunk)` without its stripes, and of one stripe.
const CHUNK_HEAD: usize = 48;
const STRIPE_SIZE: usize = 32;
/// `sizeof(struct btrfs_extent_data_ref)`.
const DATA_REF_SIZE: usize = 28;
/// `BTRFS_BLOCK_GROUP_TYPE_MASK`.
const TYPE_MASK: u64 =
    format::BLOCK_GROUP_DATA | format::BLOCK_GROUP_SYSTEM | format::BLOCK_GROUP_METADATA;
/// `BTRFS_FREE_SPACE_USING_BITMAPS`.
const FREE_SPACE_USING_BITMAPS: u32 = 1;

/// The rest of `check_leaf_item`.
pub(super) fn check(item: &Item<'_>, limits: &Limits) -> Check {
    match item.key.item_type {
        format::CHUNK_ITEM_KEY => check_chunk_item(item, limits),
        format::DEV_ITEM_KEY => check_dev(item),
        format::DEV_EXTENT_KEY => check_dev_extent(item, limits),
        format::BLOCK_GROUP_ITEM_KEY => check_block_group(item),
        format::EXTENT_ITEM_KEY | format::METADATA_ITEM_KEY => check_extent(item, limits),
        TREE_BLOCK_REF_KEY | SHARED_BLOCK_REF_KEY | SHARED_DATA_REF_KEY => {
            check_keyed_ref(item, limits)
        }
        EXTENT_DATA_REF_KEY => check_keyed_data_ref(item, limits),
        format::FREE_SPACE_INFO_KEY => check_free_space_info(item, limits),
        format::FREE_SPACE_EXTENT_KEY | format::FREE_SPACE_BITMAP_KEY => {
            check_free_space(item, limits)
        }
        RAID_STRIPE_KEY => check_raid_stripe(item, limits),
        _ => Ok(()),
    }
}

/// `check_leaf_chunk_item`.
fn check_chunk_item(item: &Item<'_>, limits: &Limits) -> Check {
    ensure(
        item.key.objectid == format::FIRST_CHUNK_TREE_OBJECTID,
        "a chunk under another object",
    )?;
    ensure(
        item.body.len() >= CHUNK_HEAD + STRIPE_SIZE,
        "a chunk that ends early",
    )?;
    ensure(
        item.body.len() == CHUNK_HEAD + STRIPE_SIZE * usize::from(item.u16(44)?),
        "a chunk of another size than its stripes",
    )?;
    check_chunk(item.key.offset, item.body, limits)
}

/// `btrfs_check_chunk_valid`: the chunk item `chunk` that begins at `logical`,
/// from the chunk tree or the superblock.
fn check_chunk(logical: u64, chunk: &[u8], limits: &Limits) -> Check {
    let short = |_| "a chunk that ends early";
    let length = le64(chunk, 0).map_err(short)?;
    let stripe_len = le64(chunk, 16).map_err(short)?;
    let kind = le64(chunk, 24).map_err(short)?;
    let sector_size = le32(chunk, 40).map_err(short)?;
    let stripes = le16(chunk, 44).map_err(short)?;
    let sub_stripes = le16(chunk, 46).map_err(short)?;
    ensure(
        stripes != 0 && chunk.len() >= CHUNK_HEAD + STRIPE_SIZE * usize::from(stripes),
        "a chunk without its stripes",
    )?;
    ensure(
        limits.aligned(logical) && length != 0 && limits.aligned(length),
        "a chunk that is not of whole sectors",
    )?;
    ensure(
        logical.checked_add(length).is_some(),
        "a chunk past the largest address",
    )?;
    ensure(
        sector_size == limits.sectorsize,
        "a chunk of another sector size",
    )?;
    ensure(stripe_len == STRIPE_LEN, "a chunk of another stripe length")?;
    ensure(
        length < STRIPE_LEN * u64::from(u32::MAX),
        "a chunk that is too long",
    )?;
    let (types, profile) = (kind & TYPE_MASK, kind & format::BLOCK_GROUP_PROFILE_MASK);
    ensure(kind == types | profile, "a chunk of an unknown type")?;
    ensure(
        profile.count_ones() <= 1,
        "a chunk with more than one profile",
    )?;
    ensure(types != 0, "a chunk without a type")?;
    ensure(
        types & format::BLOCK_GROUP_SYSTEM == 0 || types == format::BLOCK_GROUP_SYSTEM,
        "a system chunk of another type too",
    )?;
    ensure(
        limits.incompat & format::INCOMPAT_MIXED_GROUPS != 0
            || types != format::BLOCK_GROUP_METADATA | format::BLOCK_GROUP_DATA,
        "a mixed chunk in a filesystem without them",
    )?;
    ensure(
        match profile {
            0 => stripes == 1,
            format::BLOCK_GROUP_DUP | format::BLOCK_GROUP_RAID1 => stripes == 2,
            format::BLOCK_GROUP_RAID1C3 => stripes == 3,
            format::BLOCK_GROUP_RAID1C4 => stripes == 4,
            format::BLOCK_GROUP_RAID10 => sub_stripes == 2 && stripes % 2 == 0,
            format::BLOCK_GROUP_RAID5 => stripes >= 2,
            format::BLOCK_GROUP_RAID6 => stripes >= 3,
            _ => true, // RAID0
        },
        "a chunk with a wrong number of stripes for its profile",
    )
}

/// `validate_sys_chunk_array`: every chunk of a superblock's `sys_chunk_array`
/// is a valid system chunk.
pub(crate) fn check_sys_chunks(sb: &format::Superblock) -> Result<(), FsError> {
    let limits = Limits::of(sb);
    crate::chunk::for_each_sys_chunk(&sb.sys_chunk_array, |logical, chunk| {
        let system = le64(chunk, 24)? & format::BLOCK_GROUP_SYSTEM != 0;
        if !system || check_chunk(logical, chunk, &limits).is_err() {
            return Err(FsError::InvalidData);
        }
        Ok(())
    })
}

/// `check_dev_item`.
fn check_dev(item: &Item<'_>) -> Check {
    ensure(
        item.key.objectid == format::DEV_ITEMS_OBJECTID,
        "a device under another object",
    )?;
    item.size(98, "a device item of another size")?;
    ensure(
        item.u64(0)? == item.key.offset,
        "a device item under another device's id",
    )?;
    ensure(
        item.u64(16)? <= item.u64(8)?,
        "a device with more in use than it has",
    )
}

/// `check_dev_extent_item`.
fn check_dev_extent(item: &Item<'_>, limits: &Limits) -> Check {
    item.size(48, "a device extent of another size")?;
    ensure(
        item.u64(0)? == format::CHUNK_TREE_OBJECTID
            && item.u64(8)? == format::FIRST_CHUNK_TREE_OBJECTID,
        "a device extent of another tree than the chunk tree",
    )?;
    ensure(
        limits.aligned(item.key.offset)
            && limits.aligned(item.u64(16)?)
            && limits.aligned(item.u64(24)?),
        "a device extent that is not of whole sectors",
    )?;
    if let Some((prev, body)) = item.twin() {
        let end = le64(body, 24)
            .ok()
            .and_then(|len| prev.offset.checked_add(len));
        ensure(
            end.is_some_and(|end| end <= item.key.offset),
            "overlapping device extents",
        )?;
    }
    Ok(())
}

/// `check_block_group_item`.
fn check_block_group(item: &Item<'_>) -> Check {
    ensure(item.key.offset != 0, "a block group without a length")?;
    item.size(24, "a block group item of another size")?;
    ensure(
        item.u64(8)? == format::FIRST_CHUNK_TREE_OBJECTID,
        "a block group of another object than the chunks'",
    )?;
    ensure(
        item.u64(0)? <= item.key.offset,
        "a block group with more in use than it has",
    )?;
    let flags = item.u64(16)?;
    ensure(
        (flags & format::BLOCK_GROUP_PROFILE_MASK).count_ones() <= 1,
        "a block group with more than one profile",
    )?;
    ensure(
        matches!(
            flags & TYPE_MASK,
            format::BLOCK_GROUP_DATA
                | format::BLOCK_GROUP_METADATA
                | format::BLOCK_GROUP_SYSTEM
                | MIXED
        ),
        "a block group of an unknown type",
    )
}

/// The type of a block group for data and metadata.
const MIXED: u64 = format::BLOCK_GROUP_DATA | format::BLOCK_GROUP_METADATA;

/// What a reference of a file extent says (`btrfs_extent_data_ref` at `at` of
/// `body`): `is_valid_dref_root` and the rest that `check_extent_item` and
/// `check_extent_data_ref` ask of one.
fn check_data_ref(body: &[u8], at: usize, limits: &Limits) -> Check {
    let short = |_| "a data reference that ends early";
    let root = le64(body, at).map_err(short)?;
    ensure(
        // The trees of the relocation and of the old free-space cache's files.
        is_fstree(root) || root == DATA_RELOC_TREE_OBJECTID || root == format::ROOT_TREE_OBJECTID,
        "a data reference of a tree without files",
    )?;
    ensure(
        (format::FIRST_FREE_OBJECTID..=format::LAST_FREE_OBJECTID)
            .contains(&le64(body, at + 8).map_err(short)?),
        "a data reference of no inode",
    )?;
    ensure(
        limits.aligned(le64(body, at + 16).map_err(short)?),
        "a data reference between sectors",
    )?;
    ensure(
        le32(body, at + 24).map_err(short)? != 0,
        "a data reference with a count of 0",
    )
}

/// `check_extent_item`, for data extents and tree blocks.
fn check_extent(item: &Item<'_>, limits: &Limits) -> Check {
    /// `sizeof(struct btrfs_extent_item)`, and of `btrfs_tree_block_info`.
    const HEAD: usize = 24;
    const BLOCK_INFO: usize = format::DISK_KEY_SIZE + 1;
    let skinny = item.key.item_type == format::METADATA_ITEM_KEY;
    ensure(
        !skinny || limits.incompat & format::INCOMPAT_SKINNY_METADATA != 0,
        "a skinny extent item in a filesystem without them",
    )?;
    ensure(
        limits.aligned(item.key.objectid),
        "an extent between sectors",
    )?;
    ensure(
        !skinny || item.key.offset < u64::from(MAX_LEVEL),
        "a tree block of an impossible level",
    )?;
    ensure(item.body.len() >= HEAD, "an extent item that ends early")?;
    let total = item.u64(0)?;
    limits.generation(item.u64(8)?)?;
    let flags = item.u64(16)?;
    let is_block = flags & EXTENT_FLAG_TREE_BLOCK != 0;
    ensure(
        is_block != (flags & EXTENT_FLAG_DATA != 0),
        "an extent of neither data nor a tree block",
    )?;
    let mut at = HEAD;
    if is_block {
        ensure(
            skinny || item.key.offset == item.nodesize as u64,
            "a tree block of another length",
        )?;
        if !skinny {
            at += BLOCK_INFO;
            ensure(
                item.body
                    .get(at - 1)
                    .is_some_and(|&level| level < MAX_LEVEL),
                "a tree block of an impossible level",
            )?;
        }
    } else {
        ensure(!skinny, "a data extent under a tree block's key")?;
        ensure(
            limits.aligned(item.key.offset),
            "a data extent that is not of whole sectors",
        )?;
        ensure(
            flags & BLOCK_FLAG_FULL_BACKREF == 0,
            "a data extent with a tree block's flag",
        )?;
    }

    // The references are in order: by type, those of one type from the highest
    // down.
    let mut counted = 0u64;
    let mut last: Option<(u8, u64)> = None;
    while at < item.body.len() {
        let (size, count) = inline_ref_shape(item.body, at)
            .map_err(|_| "an inline reference of an unknown type or that ends early")?;
        let kind = item.body[at];
        let mut order = item.u64(at + 1)?;
        match kind {
            SHARED_BLOCK_REF_KEY | SHARED_DATA_REF_KEY => {
                ensure(limits.aligned(order), "a parent between sectors")?;
                ensure(count != 0, "a shared reference with a count of 0")?;
            }
            EXTENT_DATA_REF_KEY => {
                check_data_ref(item.body, at + 1, limits)?;
                order = RefKind::data_hash(order, item.u64(at + 9)?, item.u64(at + 17)?);
            }
            // A tree's id, for which any value will do.
            TREE_BLOCK_REF_KEY | EXTENT_OWNER_REF_KEY => {}
            _ => return Err("an inline reference of an unknown type"),
        }
        ensure(
            last.is_none_or(|(before, above)| before < kind || (before == kind && order <= above)),
            "inline references out of order",
        )?;
        last = Some((kind, order));
        counted = counted
            .checked_add(count)
            .ok_or("more references than can be counted")?;
        at += size;
    }
    ensure(at == item.body.len(), "an extent item that ends early")?;
    ensure(
        counted <= total,
        "more inline references than the extent has",
    )?;

    if let Some((prev, _)) = item.prev {
        let len = match prev.item_type {
            format::METADATA_ITEM_KEY => item.nodesize as u64,
            format::EXTENT_ITEM_KEY => prev.offset,
            _ => return Ok(()),
        };
        ensure(
            prev.objectid
                .checked_add(len)
                .is_some_and(|end| end <= item.key.objectid),
            "overlapping extents",
        )?;
    }
    Ok(())
}

/// `check_simple_keyed_refs`.
fn check_keyed_ref(item: &Item<'_>, limits: &Limits) -> Check {
    let is_data = item.key.item_type == SHARED_DATA_REF_KEY;
    item.size(
        if is_data { 4 } else { 0 },
        "a reference item of another size",
    )?;
    ensure(
        limits.aligned(item.key.objectid),
        "a reference to between sectors",
    )?;
    ensure(
        item.key.item_type == TREE_BLOCK_REF_KEY || limits.aligned(item.key.offset),
        "a parent between sectors",
    )
}

/// `check_extent_data_ref`.
fn check_keyed_data_ref(item: &Item<'_>, limits: &Limits) -> Check {
    ensure(
        !item.body.is_empty() && item.body.len() % DATA_REF_SIZE == 0,
        "a data reference item of another size",
    )?;
    ensure(
        limits.aligned(item.key.objectid),
        "a reference to between sectors",
    )?;
    for at in (0..item.body.len()).step_by(DATA_REF_SIZE) {
        check_data_ref(item.body, at, limits)?;
    }
    Ok(())
}

/// The range a key of the free-space tree is for: whole sectors, and one that
/// ends.
fn check_free_space_key(item: &Item<'_>, limits: &Limits) -> Result<u64, super::Reason> {
    ensure(
        limits.aligned(item.key.objectid) && limits.aligned(item.key.offset),
        "free space that is not of whole sectors",
    )?;
    item.key
        .objectid
        .checked_add(item.key.offset)
        .ok_or("free space past the largest address")
}

/// `check_free_space_info`.
fn check_free_space_info(item: &Item<'_>, limits: &Limits) -> Check {
    check_free_space_key(item, limits)?;
    item.size(8, "a free-space info of another size")?;
    ensure(
        item.u32(4)? & !FREE_SPACE_USING_BITMAPS == 0,
        "unknown flags of a free-space info",
    )?;
    ensure(
        u64::from(item.u32(0)?) <= item.key.offset / limits.sector(),
        "more free extents than sectors",
    )
}

/// `check_free_space_extent` and `check_free_space_bitmap`: a range of the
/// block group whose info came before it, of the form that names, after the
/// one before.
fn check_free_space(item: &Item<'_>, limits: &Limits) -> Check {
    let end = check_free_space_key(item, limits)?;
    ensure(item.key.offset != 0, "free space without a length")?;
    let bitmap = item.key.item_type == format::FREE_SPACE_BITMAP_KEY;
    let bits = item.key.offset / limits.sector();
    ensure(
        item.body.len() as u64 == if bitmap { bits.div_ceil(8) } else { 0 },
        "a free-space item of another size",
    )?;
    let Some((prev, body)) = item.prev else {
        return Ok(());
    };
    // Checked itself just before: neither the sum nor the read can fail.
    let prev_end = prev.objectid.saturating_add(prev.offset);
    if prev.item_type == format::FREE_SPACE_INFO_KEY {
        ensure(
            item.key.objectid >= prev.objectid && end <= prev_end,
            "free space outside its block group",
        )?;
        let bitmaps = le32(body, 4).unwrap_or(0) & FREE_SPACE_USING_BITMAPS != 0;
        return ensure(
            bitmap == bitmaps,
            "free space of another form than its block group's",
        );
    }
    ensure(
        prev.item_type == item.key.item_type,
        "free space in two forms",
    )?;
    ensure(prev_end <= item.key.objectid, "overlapping free space")
}

/// `check_raid_stripe_extent`.
fn check_raid_stripe(item: &Item<'_>, limits: &Limits) -> Check {
    /// `sizeof(struct btrfs_raid_stride)`.
    const STRIDE: usize = 16;
    ensure(
        limits.aligned(item.key.objectid),
        "a stripe extent between sectors",
    )?;
    ensure(
        limits.incompat & INCOMPAT_RAID_STRIPE_TREE != 0,
        "a stripe extent in a filesystem without them",
    )?;
    ensure(
        !item.body.is_empty() && item.body.len() % STRIDE == 0,
        "a stripe extent of another size",
    )
}
