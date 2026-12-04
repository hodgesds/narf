// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Root tree: locating subvolume tree roots.
//!
//! The root tree (superblock `root`) maps a tree's objectid to a `ROOT_ITEM`
//! (`struct btrfs_root_item`) whose `bytenr`/`level` give that tree's on-disk
//! root node. The same decoder locates selected subvolume, CSUM, and EXTENT
//! roots for the read/write paths.

use narf_block::BlockDevice;
use narf_filesystem::FsError;

use crate::btree;
use crate::format::{self, le64, BtrfsKey};
use crate::volume::BtrfsVolume;

// Offsets within `struct btrfs_root_item` (which begins with a 160-byte
// `btrfs_inode_item`).
const ROOT_ITEM_BYTENR: usize = 176;
pub(crate) const ROOT_ITEM_FLAGS: usize = 208;
const ROOT_ITEM_LEVEL: usize = 238;
/// Minimum decodable `btrfs_root_item` size (through the `level` byte).
const ROOT_ITEM_MIN: usize = ROOT_ITEM_LEVEL + 1;

/// Decode a `ROOT_ITEM` body into `(root_node_logical, level)`.
fn decode_root_item(body: &[u8]) -> Result<(u64, u8), FsError> {
    if body.len() < ROOT_ITEM_MIN {
        return Err(FsError::InvalidData);
    }
    Ok((le64(body, ROOT_ITEM_BYTENR)?, body[ROOT_ITEM_LEVEL]))
}

/// Find a tree root and its root-item flags. Subvolume mounts use the flags to
/// preserve Linux's read-only snapshot bit while allowing ordinary writable
/// subvolumes to use the COW writer.
pub async fn find_root_with_flags<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    root_tree: u64,
    objectid: u64,
) -> Result<(u64, u8, u64), FsError> {
    // Root items are keyed (objectid, ROOT_ITEM_KEY, offset); the live root of a
    // tree is the first such item in key order.
    let start = BtrfsKey::new(objectid, format::ROOT_ITEM_KEY, 0);
    // A lock-free caller's root tree can be freed and reused by a commit
    // while it reads (every commit re-packs the root tree): the parent
    // checks then fail. Retry from the live root tree in that case only.
    let mut root_tree = root_tree;
    let mut attempt = 0;
    let cursor = loop {
        match btree::Cursor::seek(vol, root_tree, &start).await {
            Err(FsError::InvalidData) if attempt < 4 && vol.root_tree_root().0 != root_tree => {
                root_tree = vol.root_tree_root().0;
                attempt += 1;
            }
            other => break other?,
        }
    };
    match cursor.current()? {
        Some((key, body)) if key.objectid == objectid && key.item_type == format::ROOT_ITEM_KEY => {
            let (bytenr, level) = decode_root_item(body)?;
            Ok((bytenr, level, le64(body, ROOT_ITEM_FLAGS)?))
        }
        _ => Err(FsError::NotFound),
    }
}

/// `btrfs_root_item.bytes_used`: the bytes of tree blocks the tree occupies,
/// as last recorded (Linux `btrfs_root_used`).
const ROOT_ITEM_BYTES_USED: usize = 192;

/// The `(level, bytes_used)` of tree `objectid`'s root item. Returns
/// `NotFound` if absent.
pub(crate) async fn find_root_usage<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    root_tree: u64,
    objectid: u64,
) -> Result<(u8, u64), FsError> {
    let start = BtrfsKey::new(objectid, format::ROOT_ITEM_KEY, 0);
    let cursor = btree::Cursor::seek(vol, root_tree, &start).await?;
    match cursor.current()? {
        Some((key, body)) if key.objectid == objectid && key.item_type == format::ROOT_ITEM_KEY => {
            let (_, level) = decode_root_item(body)?;
            Ok((level, le64(body, ROOT_ITEM_BYTES_USED)?))
        }
        _ => Err(FsError::NotFound),
    }
}

/// Find the tree root `(logical, level)` for `objectid` in the root tree rooted
/// at logical `root_tree`. Returns `NotFound` if absent.
pub async fn find_root<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    root_tree: u64,
    objectid: u64,
) -> Result<(u64, u8), FsError> {
    let (bytenr, level, _) = find_root_with_flags(vol, root_tree, objectid).await?;
    Ok((bytenr, level))
}

/// Locate the top-level FS_TREE (objectid 5) root `(logical, level)`.
pub async fn find_fs_tree<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    root_tree: u64,
) -> Result<(u64, u8), FsError> {
    find_root(vol, root_tree, format::FS_TREE_OBJECTID).await
}
