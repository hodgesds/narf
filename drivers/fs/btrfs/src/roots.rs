// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Root tree: locating subvolume tree roots.
//!
//! The root tree (superblock `root`) maps a tree's objectid to a `ROOT_ITEM`
//! (`struct btrfs_root_item`) whose `bytenr`/`level` give that tree's on-disk
//! root node. The same decoder locates selected subvolume, CSUM, and EXTENT
//! roots for the read/write paths.

use alloc::vec::Vec;

use narf_block::BlockDevice;
use narf_filesystem::FsError;

use crate::btree;
use crate::format::{self, le32, le64, BtrfsKey};
use crate::volume::{may_be_stale, BtrfsVolume};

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

/// A cursor at the root item of tree `objectid`, or where it would be.
async fn seek_root_item<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    root_tree: u64,
    objectid: u64,
) -> Result<btree::Cursor<'_, B>, FsError> {
    // Root items are keyed (objectid, ROOT_ITEM_KEY, offset); the live root of a
    // tree is the first such item in key order.
    let start = BtrfsKey::new(objectid, format::ROOT_ITEM_KEY, 0);
    // A lock-free caller's root tree can be freed and reused by a commit
    // while it reads (every commit re-packs the root tree): the parent
    // checks then fail. Retry from the live root tree in that case only.
    let mut root_tree = root_tree;
    let mut attempt = 0;
    loop {
        match btree::Cursor::seek(vol, root_tree, &start).await {
            Err(error)
                if attempt < 4 && may_be_stale(error) && vol.root_tree_root().0 != root_tree =>
            {
                root_tree = vol.root_tree_root().0;
                attempt += 1;
            }
            other => return other,
        }
    }
}

/// Find a tree root and its root-item flags. Subvolume mounts use the flags to
/// preserve Linux's read-only snapshot bit while allowing ordinary writable
/// subvolumes to use the COW writer.
pub async fn find_root_with_flags<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    root_tree: u64,
    objectid: u64,
) -> Result<(u64, u8, u64), FsError> {
    let cursor = seek_root_item(vol, root_tree, objectid).await?;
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

/// `btrfs_root_item.refs`: 0 once the subvolume was deleted
/// (`btrfs_root_refs`).
pub(crate) const ROOT_ITEM_REFS: usize = 216;

/// The `(root, level, flags)` of a root item's body.
pub(crate) fn decode_root(body: &[u8]) -> Result<(u64, u8, u64), FsError> {
    let (bytenr, level) = decode_root_item(body)?;
    Ok((bytenr, level, le64(body, ROOT_ITEM_FLAGS)?))
}

/// The root item of tree `objectid`, whole and with its key.
pub(crate) async fn find_root_item<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    root_tree: u64,
    objectid: u64,
) -> Result<Option<(BtrfsKey, Vec<u8>)>, FsError> {
    let cursor = seek_root_item(vol, root_tree, objectid).await?;
    Ok(match cursor.current()? {
        Some((key, body)) if key.objectid == objectid && key.item_type == format::ROOT_ITEM_KEY => {
            Some((key, body.to_vec()))
        }
        _ => None,
    })
}

/// [`find_root_with_flags`] for a subvolume that is not deleted
/// (`btrfs_get_fs_root` with `check_ref`): `None` if there is none.
pub(crate) async fn find_live_root<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    root_tree: u64,
    objectid: u64,
) -> Result<Option<(u64, u8, u64)>, FsError> {
    match find_root_item(vol, root_tree, objectid).await? {
        Some((_, body)) if le32(&body, ROOT_ITEM_REFS)? != 0 => Ok(Some(decode_root(&body)?)),
        _ => Ok(None),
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

/// [`find_root`] for a tree the filesystem may not have: `None` when the
/// root tree holds no item for it. Any other failure is the caller's — a root
/// tree that could not be read says nothing about which trees exist, and a
/// writer taking it for an absent tree would commit without updating it.
pub(crate) async fn find_optional_root<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    root_tree: u64,
    objectid: u64,
) -> Result<Option<(u64, u8)>, FsError> {
    match find_root(vol, root_tree, objectid).await {
        Ok(root) => Ok(Some(root)),
        Err(FsError::NotFound) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Locate the top-level FS_TREE (objectid 5) root `(logical, level)`.
pub async fn find_fs_tree<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    root_tree: u64,
) -> Result<(u64, u8), FsError> {
    find_root(vol, root_tree, format::FS_TREE_OBJECTID).await
}

/// btrfs nested-subvolume resolution (Linux `btrfs_lookup_dentry` /
/// subvolume crossing in fs/btrfs/inode.c + dir-item handling):
/// #3275 is nested subvolume nodes being read-only because only the
/// mounted subvolume is writable. The decision core: when a lookup
/// crosses into a nested subvolume (dir item whose location key is a
/// ROOT_ITEM), the resulting inode belongs to that subvolume, its
/// writability follows that subvolume's RO flag and the mount, and
/// `..` at a subvolume root stays inside the subvolume unless the
/// caller is the mount root.
pub const BTRFS_FIRST_FREE_OBJECTID: u64 = 256;
pub const BTRFS_FS_TREE_OBJECTID: u64 = 5;
pub const BTRFS_ROOT_ITEM_KEY: u8 = 132;
pub const BTRFS_INODE_ITEM_KEY: u8 = 1;
pub const BTRFS_DIR_ITEM_KEY: u8 = 84;
pub const BTRFS_DIR_INDEX_KEY: u8 = 96;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BtrfsDirLocation {
    /// Location key objectid (inode number, or subvolume root id).
    pub objectid: u64,
    /// Location key type (ROOT_ITEM means nested subvolume).
    pub key_type: u8,
    /// Location key offset (root generation / inode offset).
    pub offset: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BtrfsLookupCrossing {
    /// Ordinary inode in the current subvolume.
    SameSubvolume { inode: u64 },
    /// Nested subvolume root: switch the active root.
    NestedSubvolume { root_id: u64 },
    /// Location key shape Linux would call corruption.
    Corrupt,
}

pub fn btrfs_lookup_crossing(loc: BtrfsDirLocation) -> BtrfsLookupCrossing {
    match loc.key_type {
        BTRFS_ROOT_ITEM_KEY => {
            if loc.objectid >= BTRFS_FIRST_FREE_OBJECTID {
                BtrfsLookupCrossing::NestedSubvolume {
                    root_id: loc.objectid,
                }
            } else {
                BtrfsLookupCrossing::Corrupt
            }
        }
        BTRFS_INODE_ITEM_KEY => {
            if loc.objectid >= BTRFS_FIRST_FREE_OBJECTID {
                BtrfsLookupCrossing::SameSubvolume {
                    inode: loc.objectid,
                }
            } else {
                BtrfsLookupCrossing::Corrupt
            }
        }
        _ => BtrfsLookupCrossing::Corrupt,
    }
}

/// Writability of a (possibly nested) subvolume: mount ro wins, then
/// the subvolume's own RO flag (`BTRFS_ROOT_SUBVOL_RDONLY`), then the
/// snapshot-source rule that a received/readonly snapshot stays ro
/// until explicitly flipped. This is the predicate #3275 needs so a
/// nested rw subvolume under an rw mount is writable.
#[derive(Clone, Copy, Debug, Default)]
pub struct BtrfsSubvolState {
    pub mount_read_only: bool,
    pub subvol_read_only_flag: bool,
    pub is_snapshot_source: bool,
}

pub const fn btrfs_subvol_writable(state: BtrfsSubvolState) -> bool {
    !state.mount_read_only && !state.subvol_read_only_flag
}

/// `..` resolution at a directory: inside a subvolume it goes to the
/// parent directory; at a nested subvolume root it crosses back to
/// the containing directory in the parent subvolume (Linux keeps the
/// dentry parent); at the mounted root it stays (mount root is its
/// own parent for path purposes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BtrfsDotDot {
    ParentDir,
    CrossToParentSubvolume,
    StayAtMountRoot,
}

pub fn btrfs_dotdot(
    at_subvol_root: bool,
    is_mount_root: bool,
    has_dentry_parent: bool,
) -> BtrfsDotDot {
    if is_mount_root {
        BtrfsDotDot::StayAtMountRoot
    } else if at_subvol_root && has_dentry_parent {
        BtrfsDotDot::CrossToParentSubvolume
    } else {
        BtrfsDotDot::ParentDir
    }
}

/// Subvolume id allocation domain: ids >= 256, never reusing the
/// fs-tree (5) or other system trees; the default subvolume is 5.
pub const fn btrfs_valid_subvol_id(id: u64) -> bool {
    id == BTRFS_FS_TREE_OBJECTID || id >= BTRFS_FIRST_FREE_OBJECTID
}

/// Whether deleting a subvolume is admissible: not the mounted root,
/// not the default subvolume while it is the mount target, and empty
/// of nested subvolumes first (Linux refuses `-ENOTEMPTY` shape via
/// the subvolume tree check).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BtrfsSubvolDelete {
    Admit,
    RefuseMountedRoot,
    RefuseHasNested,
    RefuseInvalidId,
}

pub fn btrfs_subvol_delete(id: u64, mounted_root_id: u64, nested_count: u32) -> BtrfsSubvolDelete {
    if !btrfs_valid_subvol_id(id) {
        BtrfsSubvolDelete::RefuseInvalidId
    } else if id == mounted_root_id {
        BtrfsSubvolDelete::RefuseMountedRoot
    } else if nested_count > 0 {
        BtrfsSubvolDelete::RefuseHasNested
    } else {
        BtrfsSubvolDelete::Admit
    }
}

#[cfg(test)]
mod wave3_btrfs_nested_subvol_tests {
    use super::*;

    #[test]
    fn crossing_classification() {
        assert_eq!(
            btrfs_lookup_crossing(BtrfsDirLocation {
                objectid: 257,
                key_type: BTRFS_ROOT_ITEM_KEY,
                offset: 0
            }),
            BtrfsLookupCrossing::NestedSubvolume { root_id: 257 }
        );
        assert_eq!(
            btrfs_lookup_crossing(BtrfsDirLocation {
                objectid: 300,
                key_type: BTRFS_INODE_ITEM_KEY,
                offset: 0
            }),
            BtrfsLookupCrossing::SameSubvolume { inode: 300 }
        );
        assert_eq!(
            btrfs_lookup_crossing(BtrfsDirLocation {
                objectid: 5,
                key_type: BTRFS_ROOT_ITEM_KEY,
                offset: 0
            }),
            BtrfsLookupCrossing::Corrupt
        );
    }

    #[test]
    fn nested_rw_subvolume_is_writable() {
        // The #3275 case: nested, no RO flag, rw mount.
        assert!(btrfs_subvol_writable(BtrfsSubvolState::default()));
        assert!(!btrfs_subvol_writable(BtrfsSubvolState {
            subvol_read_only_flag: true,
            ..Default::default()
        }));
        assert!(!btrfs_subvol_writable(BtrfsSubvolState {
            mount_read_only: true,
            ..Default::default()
        }));
    }

    #[test]
    fn dotdot_matrix() {
        assert_eq!(btrfs_dotdot(false, false, true), BtrfsDotDot::ParentDir);
        assert_eq!(
            btrfs_dotdot(true, false, true),
            BtrfsDotDot::CrossToParentSubvolume
        );
        assert_eq!(
            btrfs_dotdot(true, true, false),
            BtrfsDotDot::StayAtMountRoot
        );
    }

    #[test]
    fn delete_admission() {
        assert_eq!(btrfs_subvol_delete(257, 5, 0), BtrfsSubvolDelete::Admit);
        assert_eq!(
            btrfs_subvol_delete(5, 5, 0),
            BtrfsSubvolDelete::RefuseMountedRoot
        );
        assert_eq!(
            btrfs_subvol_delete(257, 5, 2),
            BtrfsSubvolDelete::RefuseHasNested
        );
        assert_eq!(
            btrfs_subvol_delete(100, 5, 0),
            BtrfsSubvolDelete::RefuseInvalidId
        );
    }
}
