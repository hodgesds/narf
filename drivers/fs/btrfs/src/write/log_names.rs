// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2007, 2008 Oracle.  All rights reserved.
// Linux sources for portions of this file:
// - fs/btrfs/tree-log.c, fs/btrfs/inode.c, fs/btrfs/inode-item.c (GPL-2.0-only)
// Written for NARF, 2026-12-25, after those files, from memory of them and not
// from a copy, so no revision is given: the names of an inode
// (count_inode_refs, count_inode_extrefs, btrfs_find_name_in_backref,
// btrfs_insert_inode_ref, btrfs_insert_inode_extref, btrfs_del_inode_ref) and
// the two ends of a link (btrfs_add_link, unlink_inode_for_log_replay), on item
// bodies instead of extent buffers.

//! Names as log replay handles them: the items a directory entry consists of
//! (`DIR_ITEM`, `DIR_INDEX`, `INODE_REF` or `INODE_EXTREF`, the directory's
//! size), added and removed together. A name is a string of bytes here.
//!
//! No link count changes: replay counts the names of every inode it touched
//! once all of them are in place (`fixup_inode_link_counts`).

use alloc::vec::Vec;

use narf_block::BlockDevice;
use narf_filesystem::FsError;

use super::log_replay::{dir_type, stage};
use super::tree_log::{inode_ref_names, INODE_MODE, INODE_SIZE, INODE_TRANSID};
use super::{batch_gen, dir_item_body, inode_ref, touch_times, Edit};
use crate::btree;
use crate::checksum::{crc32c, name_hash};
use crate::format::{self, le16, le32, le64, BtrfsKey};
use crate::volume::BtrfsVolume;

/// Bytes of a `btrfs_dir_item` before its name.
const DIR_ITEM_HEAD: usize = format::DISK_KEY_SIZE + 13;
/// Bytes of a `btrfs_inode_extref` before its name.
const EXTREF_HEAD: usize = 18;
/// `sizeof(struct btrfs_item)`.
const LEAF_ITEM_SIZE: usize = format::DISK_KEY_SIZE + 8;

/// One name of an inode: the directory that has it, and where.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct NameRef<'a> {
    pub(super) parent: u64,
    pub(super) index: u64,
    pub(super) name: &'a [u8],
}

/// Linux `btrfs_extref_hash`: the key offset of an extended reference.
fn extref_hash(parent: u64, name: &[u8]) -> u64 {
    // The parent seeds the CRC, cut to its width.
    u64::from(crc32c(parent as u32, name))
}

/// The names in an `INODE_REF` or `INODE_EXTREF` item.
pub(super) fn names_of<'a>(key: &BtrfsKey, body: &'a [u8]) -> Result<Vec<NameRef<'a>>, FsError> {
    if key.item_type == format::INODE_REF_KEY {
        return Ok(inode_ref_names(body)?
            .into_iter()
            .map(|(index, name)| NameRef {
                parent: key.offset,
                index,
                name,
            })
            .collect());
    }
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < body.len() {
        let start = pos + EXTREF_HEAD;
        let end = start + usize::from(le16(body, pos + 16)?);
        out.push(NameRef {
            parent: le64(body, pos)?,
            index: le64(body, pos + 8)?,
            name: body.get(start..end).ok_or(FsError::InvalidData)?,
        });
        pos = end;
    }
    Ok(out)
}

/// The body of an `INODE_REF` or `INODE_EXTREF` item with `names`.
pub(super) fn refs_body(item_type: u8, names: &[NameRef<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    for name in names {
        if item_type == format::INODE_EXTREF_KEY {
            out.extend_from_slice(&name.parent.to_le_bytes());
        }
        out.extend_from_slice(&inode_ref(name.index, name.name));
    }
    out
}

/// One entry of a `DIR_ITEM` or `DIR_INDEX` item.
#[derive(Clone, Copy, Debug)]
pub(super) struct Entry<'a> {
    pub(super) location: BtrfsKey,
    pub(super) ftype: u8,
    pub(super) name: &'a [u8],
    /// The entry as it stands in the item.
    record: &'a [u8],
}

/// The entries of a `DIR_ITEM` or `DIR_INDEX` item.
pub(super) fn entries(body: &[u8]) -> Result<Vec<Entry<'_>>, FsError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < body.len() {
        let data = usize::from(le16(body, pos + format::DISK_KEY_SIZE + 8)?);
        let len = usize::from(le16(body, pos + format::DISK_KEY_SIZE + 10)?);
        let name = pos + DIR_ITEM_HEAD;
        let end = name + len + data;
        let record = body.get(pos..end).ok_or(FsError::InvalidData)?;
        out.push(Entry {
            location: BtrfsKey::decode(body, pos)?,
            ftype: record[DIR_ITEM_HEAD - 1],
            name: &body[name..name + len],
            record,
        });
        pos = end;
    }
    Ok(out)
}

/// The one entry of a `DIR_INDEX` item.
pub(super) fn index_entry(body: &[u8]) -> Result<Entry<'_>, FsError> {
    match entries(body)?.as_slice() {
        [entry] => Ok(*entry),
        _ => Err(FsError::InvalidData),
    }
}

pub(super) fn dir_index_key(dir: u64, index: u64) -> BtrfsKey {
    BtrfsKey::new(dir, format::DIR_INDEX_KEY, index)
}

pub(super) fn dir_item_key(dir: u64, name: &[u8]) -> BtrfsKey {
    BtrfsKey::new(dir, format::DIR_ITEM_KEY, u64::from(name_hash(name)))
}

/// The two items that can hold the reference of inode `ino` to its name
/// `name` in `parent`: the `INODE_REF` and the `INODE_EXTREF`.
pub(super) fn ref_keys(ino: u64, parent: u64, name: &[u8]) -> [BtrfsKey; 2] {
    [
        BtrfsKey::new(ino, format::INODE_REF_KEY, parent),
        BtrfsKey::new(ino, format::INODE_EXTREF_KEY, extref_hash(parent, name)),
    ]
}

/// The current body of `key` in the subvolume `vol` is a view of.
pub(super) async fn item<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    key: &BtrfsKey,
) -> Result<Option<Vec<u8>>, FsError> {
    let (fs_root, _) = vol.fs_tree_root();
    btree::find_item(vol, fs_root, key).await
}

/// The inode item of `ino`, if the subvolume has the inode.
pub(super) async fn inode<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    ino: u64,
) -> Result<Option<Vec<u8>>, FsError> {
    item(vol, &BtrfsKey::new(ino, format::INODE_ITEM_KEY, 0)).await
}

/// The entry named `name` of directory `dir`: what it names, and its type.
pub(super) async fn lookup<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    dir: u64,
    name: &[u8],
) -> Result<Option<(BtrfsKey, u8)>, FsError> {
    let Some(bucket) = item(vol, &dir_item_key(dir, name)).await? else {
        return Ok(None);
    };
    Ok(entries(&bucket)?
        .iter()
        .find(|entry| entry.name == name)
        .map(|entry| (entry.location, entry.ftype)))
}

/// The largest item a leaf takes.
fn max_item<B: BlockDevice + 'static>(vol: &BtrfsVolume<B>) -> usize {
    vol.nodesize() - btree::HEADER_SIZE - LEAF_ITEM_SIZE
}

/// What an edit leaves of an item: nothing is no item.
fn put(key: BtrfsKey, body: Vec<u8>) -> Edit {
    if body.is_empty() {
        Edit::Delete(key)
    } else {
        Edit::Upsert(key, body)
    }
}

/// Take the name `name` of directory `dir` from inode `ino`
/// (`__btrfs_unlink_inode`): its entry under both keys, the reference in the
/// inode, and its share of the directory's size. The index is the one the
/// reference gives, or `index` where the caller knows it. Parts that are not
/// there are passed over; the directory's size only counts a name that was.
pub(super) async fn unlink<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    dir: u64,
    ino: u64,
    name: &[u8],
    index: Option<u64>,
) -> Result<(), FsError> {
    let gen = batch_gen(vol).await?;
    let mut edits: Vec<Edit> = Vec::new();
    let is_it =
        |entry: &Entry<'_>| entry.name == name && entry.location.objectid == ino && is_inode(entry);

    let bucket_key = dir_item_key(dir, name);
    let mut found = false;
    if let Some(bucket) = item(vol, &bucket_key).await? {
        let mut left = Vec::with_capacity(bucket.len());
        for entry in entries(&bucket)? {
            if is_it(&entry) {
                found = true;
            } else {
                left.extend_from_slice(entry.record);
            }
        }
        if found {
            edits.push(put(bucket_key, left));
        }
    }

    // The reference is in the parent's `INODE_REF`, or in an extended one,
    // and says at which index the directory has the name.
    let mut indexes: Vec<u64> = index.into_iter().collect();
    for key in ref_keys(ino, dir, name) {
        let Some(body) = item(vol, &key).await? else {
            continue;
        };
        let names = names_of(&key, &body)?;
        let left: Vec<NameRef<'_>> = names
            .iter()
            .filter(|one| one.parent != dir || one.name != name)
            .copied()
            .collect();
        if left.len() != names.len() {
            for one in &names {
                if one.parent == dir && one.name == name && !indexes.contains(&one.index) {
                    indexes.push(one.index);
                }
            }
            edits.push(put(key, refs_body(key.item_type, &left)));
        }
    }
    for index in indexes {
        let key = dir_index_key(dir, index);
        if let Some(body) = item(vol, &key).await? {
            if is_it(&index_entry(&body)?) {
                found = true;
                edits.push(Edit::Delete(key));
            }
        }
    }

    if found {
        if let Some(mut parent) = inode(vol, dir).await? {
            let size = le64(&parent, INODE_SIZE)?.saturating_sub(2 * name.len() as u64);
            parent[INODE_SIZE..INODE_SIZE + 8].copy_from_slice(&size.to_le_bytes());
            parent[INODE_TRANSID..INODE_TRANSID + 8].copy_from_slice(&gen.to_le_bytes());
            touch_times(&mut parent, true);
            edits.push(Edit::Upsert(
                BtrfsKey::new(dir, format::INODE_ITEM_KEY, 0),
                parent,
            ));
        }
    }
    stage(vol, &edits).await
}

/// Whether an entry names an inode of its own subvolume.
pub(super) fn is_inode(entry: &Entry<'_>) -> bool {
    entry.location.item_type == format::INODE_ITEM_KEY
}

/// How [`link`] ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Linked {
    Added,
    /// The directory has the name or the index already (`-EEXIST`).
    Exists,
    /// There is no such inode (`-ENOENT`).
    NoInode,
}

/// Give inode `ino` the name `name` at `index` of directory `dir`
/// (`btrfs_add_link`), with its reference in the inode if `backref`. The
/// times of the directory are the log's to set, not this link's.
pub(super) async fn link<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    at: NameRef<'_>,
    ino: u64,
    backref: bool,
) -> Result<Linked, FsError> {
    let NameRef {
        parent: dir,
        index,
        name,
    } = at;
    let Some(child) = inode(vol, ino).await? else {
        return Ok(Linked::NoInode);
    };
    let mut parent = inode(vol, dir).await?.ok_or(FsError::InvalidData)?;
    let gen = batch_gen(vol).await?;
    let max = max_item(vol);
    let entry = dir_item_body(ino, gen, dir_type(le32(&child, INODE_MODE)?), name);
    let mut edits: Vec<Edit> = Vec::new();

    let bucket_key = dir_item_key(dir, name);
    let mut bucket = item(vol, &bucket_key).await?.unwrap_or_default();
    if entries(&bucket)?.iter().any(|entry| entry.name == name) {
        return Ok(Linked::Exists);
    }
    let index_key = dir_index_key(dir, index);
    if item(vol, &index_key).await?.is_some() {
        return Ok(Linked::Exists);
    }
    bucket.extend_from_slice(&entry);
    if bucket.len() > max {
        return Err(FsError::InvalidData);
    }
    edits.push(Edit::Upsert(bucket_key, bucket));
    edits.push(Edit::Upsert(index_key, entry));

    if backref {
        // `btrfs_insert_inode_ref`: with the parent's other names, or, when
        // those fill the leaf, as an extended reference.
        let [mut key, extended] = ref_keys(ino, dir, name);
        let mut body = item(vol, &key).await?.unwrap_or_default();
        if names_of(&key, &body)?.iter().any(|one| one.name == name) {
            return Ok(Linked::Exists);
        }
        body.extend_from_slice(&refs_body(key.item_type, &[at]));
        if body.len() > max {
            if vol.superblock().incompat_flags & format::INCOMPAT_EXTENDED_IREF == 0 {
                return Err(FsError::InvalidData);
            }
            key = extended;
            body = item(vol, &key).await?.unwrap_or_default();
            body.extend_from_slice(&refs_body(key.item_type, &[at]));
            if body.len() > max {
                return Err(FsError::InvalidData);
            }
        }
        edits.push(Edit::Upsert(key, body));
    }

    // The directory grows by the name, counted twice.
    let size = le64(&parent, INODE_SIZE)?
        .checked_add(2 * name.len() as u64)
        .ok_or(FsError::InvalidData)?;
    parent[INODE_SIZE..INODE_SIZE + 8].copy_from_slice(&size.to_le_bytes());
    parent[INODE_TRANSID..INODE_TRANSID + 8].copy_from_slice(&gen.to_le_bytes());
    edits.push(Edit::Upsert(
        BtrfsKey::new(dir, format::INODE_ITEM_KEY, 0),
        parent,
    ));
    stage(vol, &edits).await?;
    Ok(Linked::Added)
}
