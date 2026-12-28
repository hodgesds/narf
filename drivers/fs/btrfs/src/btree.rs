// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Generic btrfs B-tree engine: node decoding, key search, ordered iteration.
//!
//! btrfs stores every object (chunks, roots, inodes, dir entries, file extents)
//! as items in copy-on-write B-trees keyed by `(objectid, type, offset)`. A node
//! is a `nodesize` block beginning with a `btrfs_header`; internal nodes hold
//! `(key, blockptr)` pairs pointing at child nodes (by logical address), leaves
//! hold `(key, offset, size)` items whose bodies live in the node's data area.
//!
//! This module provides pure decoders (unit-tested against hand-built nodes) and
//! an async [`Cursor`] that walks the tree in key order, descending through the
//! chunk map via [`BtrfsVolume::read_node`]. It is read-only; the COW write path
//! builds on the same decoders in `write.rs`.

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_block::BlockDevice;
use narf_filesystem::FsError;

use crate::format::{le32, le64, BtrfsKey, DISK_KEY_SIZE};
use crate::volume::{BtrfsVolume, DAMAGED};

/// Size of `struct btrfs_header` (csum..level inclusive).
pub const HEADER_SIZE: usize = 101;
/// On-disk size of one leaf `struct btrfs_item` (key + offset + size).
const LEAF_ITEM_SIZE: usize = DISK_KEY_SIZE + 8;
/// On-disk size of one internal `struct btrfs_key_ptr` (key + blockptr + gen).
const KEY_PTR_SIZE: usize = DISK_KEY_SIZE + 16;
/// `BTRFS_MAX_LEVEL`: hard cap on tree depth, used as a descent guard.
const MAX_LEVEL: usize = 8;

// ── Header / item accessors (pure) ─────────────────────────────────

/// Number of items (leaf) or child pointers (internal) in a node.
pub fn nritems(buf: &[u8]) -> Result<u32, FsError> {
    le32(buf, 96)
}

/// Node level: 0 is a leaf, >0 an internal node.
pub fn level(buf: &[u8]) -> Result<u8, FsError> {
    buf.get(100).copied().ok_or(FsError::InvalidData)
}

/// Key of leaf item `i`.
pub fn leaf_item_key(buf: &[u8], i: usize) -> Result<BtrfsKey, FsError> {
    let off = HEADER_SIZE
        .checked_add(i.checked_mul(LEAF_ITEM_SIZE).ok_or(FsError::InvalidData)?)
        .ok_or(FsError::InvalidData)?;
    BtrfsKey::decode(buf, off)
}

/// `(data_offset, data_size)` of leaf item `i`. `data_offset` is relative to
/// the end of the header.
pub fn leaf_item_span(buf: &[u8], i: usize) -> Result<(usize, usize), FsError> {
    let base = HEADER_SIZE + i * LEAF_ITEM_SIZE;
    let off = le32(buf, base + DISK_KEY_SIZE)? as usize;
    let size = le32(buf, base + DISK_KEY_SIZE + 4)? as usize;
    Ok((off, size))
}

/// Body bytes of leaf item `i`.
pub fn leaf_item_data(buf: &[u8], i: usize) -> Result<&[u8], FsError> {
    let (off, size) = leaf_item_span(buf, i)?;
    let start = HEADER_SIZE.checked_add(off).ok_or(FsError::InvalidData)?;
    let end = start.checked_add(size).ok_or(FsError::InvalidData)?;
    buf.get(start..end).ok_or(FsError::InvalidData)
}

/// Key of internal child pointer `i`.
pub fn internal_key(buf: &[u8], i: usize) -> Result<BtrfsKey, FsError> {
    let off = HEADER_SIZE
        .checked_add(i.checked_mul(KEY_PTR_SIZE).ok_or(FsError::InvalidData)?)
        .ok_or(FsError::InvalidData)?;
    BtrfsKey::decode(buf, off)
}

/// Logical address of internal child pointer `i`.
pub fn internal_blockptr(buf: &[u8], i: usize) -> Result<u64, FsError> {
    let off = HEADER_SIZE + i * KEY_PTR_SIZE + DISK_KEY_SIZE;
    le64(buf, off)
}

/// Generation recorded in internal child pointer `i` (`btrfs_key_ptr::generation`).
pub fn internal_ptr_gen(buf: &[u8], i: usize) -> Result<u64, FsError> {
    let off = HEADER_SIZE + i * KEY_PTR_SIZE + DISK_KEY_SIZE + 8;
    le64(buf, off)
}

/// The structure of a node by itself (`btrfs_check_node`, `btrfs_check_leaf`):
/// what every walk and every search in it relies on. A checksum only says that
/// the block is as somebody wrote it.
///
/// * the items or child pointers fit the node, and a node with children has one;
/// * keys strictly increase;
/// * a child's address is a multiple of the sector size and not 0;
/// * the first body of a leaf ends where the node does, each next one where the
///   one before begins, and none reaches into the item table.
///
/// What the items say is for [`crate::tree_checker::check_block`], which begins
/// with this.
pub(crate) fn check_node(buf: &[u8], sectorsize: u32) -> Result<(), FsError> {
    let n = nritems(buf)? as usize;
    let level = level(buf)?;
    if usize::from(level) >= MAX_LEVEL {
        return Err(FsError::InvalidData);
    }
    let area = buf
        .len()
        .checked_sub(HEADER_SIZE)
        .ok_or(FsError::InvalidData)?;
    let fits = if level > 0 {
        (1..=area / KEY_PTR_SIZE).contains(&n)
    } else {
        n <= area / LEAF_ITEM_SIZE
    };
    if !fits {
        return Err(FsError::InvalidData);
    }
    let table_end = n * LEAF_ITEM_SIZE;
    let mut last = None;
    let mut body_end = area;
    for slot in 0..n {
        let key = if level > 0 {
            let child = internal_blockptr(buf, slot)?;
            if child == 0 || child % u64::from(sectorsize.max(1)) != 0 {
                return Err(FsError::InvalidData);
            }
            internal_key(buf, slot)?
        } else {
            let (offset, size) = leaf_item_span(buf, slot)?;
            if offset < table_end || offset.checked_add(size) != Some(body_end) {
                return Err(FsError::InvalidData);
            }
            body_end = offset;
            leaf_item_key(buf, slot)?
        };
        if last.is_some_and(|last| last >= key) {
            return Err(FsError::InvalidData);
        }
        last = Some(key);
    }
    Ok(())
}

/// Linux `verify_parent_transid` + `btrfs_verify_level_key`: the child a
/// parent pointer leads to must carry the generation the pointer records, sit
/// exactly one level below the parent, belong to a tree that the parent may
/// belong to, and begin with the pointer's key.
///
/// A lock-free reader descending a tree it sampled before a commit can reach a
/// block that commit freed and a later one reused; the block's own bytenr and
/// checksum are then perfectly valid, and only these cross-checks against the
/// parent reveal that it now belongs to another tree. A mismatch is reported
/// as `EIO` (`volume::DAMAGED`), and readers retry from the current root.
pub fn verify_child(parent: &[u8], slot: usize, child: &[u8]) -> Result<(), FsError> {
    let want_gen = internal_ptr_gen(parent, slot)?;
    if le64(child, 80)? != want_gen {
        return Err(DAMAGED);
    }
    // `btrfs_check_eb_owner`: a tree has blocks of its own only, a subvolume
    // also those that another one wrote and it shares.
    let (owner, parent_owner) = (le64(child, 88)?, le64(parent, 88)?);
    let shared =
        crate::tree_checker::is_fstree(owner) && crate::tree_checker::is_fstree(parent_owner);
    if owner != parent_owner && !shared {
        return Err(DAMAGED);
    }
    let parent_level = level(parent)?;
    if parent_level == 0 || level(child)? != parent_level - 1 {
        return Err(DAMAGED);
    }
    // The parent has a first key for it, so it must have an item: only the root
    // of a tree may be empty.
    if nritems(child)? == 0 {
        return Err(DAMAGED);
    }
    let first = if level(child)? == 0 {
        leaf_item_key(child, 0)?
    } else {
        internal_key(child, 0)?
    };
    if first != internal_key(parent, slot)? {
        return Err(DAMAGED);
    }
    Ok(())
}

/// Read the child at `slot` of internal node `parent`, verified by
/// [`verify_child`].
pub async fn read_child<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    parent: &[u8],
    slot: usize,
) -> Result<Vec<u8>, FsError> {
    read_child_shared(vol, parent, slot)
        .await
        .map(|child| (*child).clone())
}

/// [`read_child`] without copying the node out of the cache: every walker
/// here only reads the nodes on its path, and a copy per node visited was a
/// `nodesize` allocation and memcpy for each level of each lookup.
pub(crate) async fn read_child_shared<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    parent: &[u8],
    slot: usize,
) -> Result<Arc<Vec<u8>>, FsError> {
    let check = |child: &[u8]| verify_child(parent, slot, child).is_ok();
    let child = vol
        .read_node_expecting(internal_blockptr(parent, slot)?, Some(&check))
        .await?;
    verify_child(parent, slot, &child)?;
    Ok(child)
}

/// First leaf slot whose key is `>= target` (an insertion point in `0..=n`).
pub fn leaf_lower_bound(buf: &[u8], n: usize, target: &BtrfsKey) -> Result<usize, FsError> {
    let (mut lo, mut hi) = (0usize, n);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if leaf_item_key(buf, mid)? < *target {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    Ok(lo)
}

/// Internal child slot to descend into when searching for `target`: the last
/// pointer whose key is `<= target`, clamped to slot 0.
pub fn internal_child_slot(buf: &[u8], n: usize, target: &BtrfsKey) -> Result<usize, FsError> {
    // First slot with key > target.
    let (mut lo, mut hi) = (0usize, n);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if internal_key(buf, mid)? <= *target {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    Ok(lo.saturating_sub(1))
}

// ── Cursor ─────────────────────────────────────────────────────────

/// The `(key, body)` items of one leaf, in key order.
pub(crate) type LeafItems = Vec<(BtrfsKey, Vec<u8>)>;

/// Ordered read cursor over one B-tree. Holds the nodes along the current
/// root-to-leaf path (shared with the node cache, never copied) so iteration
/// survives across `await` points.
#[derive(Debug)]
pub struct Cursor<'v, B: BlockDevice + 'static> {
    vol: &'v BtrfsVolume<B>,
    /// `(node, slot)` from root (index 0) to the current leaf (last).
    /// Internal entries' `slot` is the descended child index; the leaf entry's
    /// `slot` is the current item index.
    path: Vec<(Arc<Vec<u8>>, usize)>,
}

impl<'v, B: BlockDevice + 'static> Cursor<'v, B> {
    /// Position a cursor at the first item with key `>= target` in the tree
    /// rooted at logical `root`.
    pub async fn seek(
        vol: &'v BtrfsVolume<B>,
        root: u64,
        target: &BtrfsKey,
    ) -> Result<Cursor<'v, B>, FsError> {
        let mut path: Vec<(Arc<Vec<u8>>, usize)> = Vec::new();
        let mut buf = vol.read_node_shared(root).await?;
        for _ in 0..=MAX_LEVEL {
            let n = nritems(&buf)? as usize;
            if level(&buf)? == 0 {
                let slot = leaf_lower_bound(&buf, n, target)?;
                path.push((buf, slot));
                let mut cursor = Cursor { vol, path };
                if slot >= n {
                    cursor.advance_to_next_leaf().await?;
                }
                return Ok(cursor);
            }
            if n == 0 {
                return Err(FsError::InvalidData);
            }
            let slot = internal_child_slot(&buf, n, target)?;
            let next = read_child_shared(vol, &buf, slot).await?;
            path.push((buf, slot));
            buf = next;
        }
        Err(FsError::InvalidData)
    }

    /// The item the cursor currently points at, or `None` if exhausted.
    pub fn current(&self) -> Result<Option<(BtrfsKey, &[u8])>, FsError> {
        let Some((buf, slot)) = self.path.last() else {
            return Ok(None);
        };
        let n = nritems(buf)? as usize;
        if *slot >= n {
            return Ok(None);
        }
        Ok(Some((
            leaf_item_key(buf, *slot)?,
            leaf_item_data(buf, *slot)?,
        )))
    }

    /// Every `(key, body)` of the leaf the cursor is in, and the cursor's
    /// slot in it; `None` if exhausted. For callers that work a leaf at a
    /// time ([`Self::next_leaf`]).
    pub(crate) fn leaf(&self) -> Result<Option<(LeafItems, usize)>, FsError> {
        let Some((buf, slot)) = self.path.last() else {
            return Ok(None);
        };
        let n = nritems(buf)? as usize;
        let items = (0..n)
            .map(|i| Ok((leaf_item_key(buf, i)?, leaf_item_data(buf, i)?.to_vec())))
            .collect::<Result<_, FsError>>()?;
        Ok(Some((items, *slot)))
    }

    /// The generation in the header of the leaf the cursor is in (the
    /// transaction that last wrote it); `None` if exhausted.
    pub(crate) fn leaf_generation(&self) -> Result<Option<u64>, FsError> {
        match self.path.last() {
            Some((buf, _)) => Ok(Some(le64(buf, 80)?)),
            None => Ok(None),
        }
    }

    /// Move to the first item of the next leaf (exhausted if there is none).
    pub(crate) async fn next_leaf(&mut self) -> Result<(), FsError> {
        if self.path.is_empty() {
            return Ok(());
        }
        self.advance_to_next_leaf().await
    }

    /// Advance to the next item in key order.
    pub async fn advance(&mut self) -> Result<(), FsError> {
        let (buf, slot) = self.path.last_mut().ok_or(FsError::InvalidData)?;
        let n = nritems(buf)? as usize;
        if *slot + 1 < n {
            *slot += 1;
            Ok(())
        } else {
            self.advance_to_next_leaf().await
        }
    }

    /// Climb to the nearest ancestor with an unvisited child subtree, then
    /// descend to its leftmost leaf. Leaves the path empty (exhausted) if none.
    ///
    /// The next leaf begins above the last key of this one. Two neighbours
    /// whose keys overlap would each pass [`check_node`] and [`verify_child`];
    /// refused, no walk meets a leaf twice, and it ends after as many steps as
    /// the tree has blocks.
    async fn advance_to_next_leaf(&mut self) -> Result<(), FsError> {
        let last = match self.path.last() {
            Some((leaf, _)) => match nritems(leaf)? as usize {
                0 => None,
                n => Some(leaf_item_key(leaf, n - 1)?),
            },
            None => None,
        };
        loop {
            self.path.pop();
            let idx = self.path.len();
            if idx == 0 {
                return Ok(());
            }
            let (n, slot) = {
                let (buf, slot) = &self.path[idx - 1];
                (nritems(buf)? as usize, *slot)
            };
            if slot + 1 >= n {
                continue;
            }
            let mut cbuf = {
                let (buf, _) = &self.path[idx - 1];
                read_child_shared(self.vol, buf, slot + 1).await?
            };
            self.path[idx - 1].1 = slot + 1;
            // Descend to the leftmost leaf of the sibling subtree.
            for _ in 0..=MAX_LEVEL {
                if level(&cbuf)? == 0 {
                    if last >= Some(leaf_item_key(&cbuf, 0)?) {
                        return Err(FsError::InvalidData);
                    }
                    self.path.push((cbuf, 0));
                    return Ok(());
                }
                if nritems(&cbuf)? == 0 {
                    return Err(FsError::InvalidData);
                }
                let next = read_child_shared(self.vol, &cbuf, 0).await?;
                self.path.push((cbuf, 0));
                cbuf = next;
            }
            return Err(FsError::InvalidData);
        }
    }
}

// ── Convenience queries ────────────────────────────────────────────

/// Return the body of the item exactly matching `key`, or `None`.
pub async fn find_item<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    root: u64,
    key: &BtrfsKey,
) -> Result<Option<Vec<u8>>, FsError> {
    let cursor = Cursor::seek(vol, root, key).await?;
    match cursor.current()? {
        Some((k, data)) if k == *key => Ok(Some(data.to_vec())),
        _ => Ok(None),
    }
}

/// Whether the tree rooted at `root` holds an item with exactly `key`:
/// [`find_item`] without copying a node or the item out of the cache.
pub(crate) async fn contains_key<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    root: u64,
    key: &BtrfsKey,
) -> Result<bool, FsError> {
    let mut node = vol.read_node_shared(root).await?;
    for _ in 0..=MAX_LEVEL {
        let n = nritems(&node)? as usize;
        if level(&node)? == 0 {
            let slot = leaf_lower_bound(&node, n, key)?;
            return Ok(slot < n && leaf_item_key(&node, slot)? == *key);
        }
        if n == 0 {
            return Err(FsError::InvalidData);
        }
        let slot = internal_child_slot(&node, n, key)?;
        let check = |child: &[u8]| verify_child(&node, slot, child).is_ok();
        let child = vol
            .read_node_expecting(internal_blockptr(&node, slot)?, Some(&check))
            .await?;
        verify_child(&node, slot, &child)?;
        node = child;
    }
    Err(FsError::InvalidData)
}

/// The `(key, body)` of the greatest item whose key is strictly less than
/// `ceiling`, or `None` if the tree has no item before it. Descends to where
/// `ceiling` would sit, then — if that leaf holds nothing below it — backtracks to
/// the previous sibling subtree and takes its rightmost item. `O(log N)`; used to
/// find the highest inode number and the highest `DIR_INDEX` of a directory
/// without scanning the tree.
pub async fn last_before<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    root: u64,
    ceiling: &BtrfsKey,
) -> Result<Option<(BtrfsKey, Vec<u8>)>, FsError> {
    // Descend, remembering each internal node and the child slot taken.
    let mut path: Vec<(Arc<Vec<u8>>, usize)> = Vec::new();
    let mut buf = vol.read_node_shared(root).await?;
    let leaf = loop {
        if level(&buf)? == 0 {
            break buf;
        }
        let n = nritems(&buf)? as usize;
        if n == 0 {
            return Err(FsError::InvalidData);
        }
        let slot = internal_child_slot(&buf, n, ceiling)?;
        let next = read_child_shared(vol, &buf, slot).await?;
        path.push((buf, slot));
        buf = next;
    };
    // The last slot in this leaf with key < ceiling, if any.
    let n = nritems(&leaf)? as usize;
    let lb = leaf_lower_bound(&leaf, n, ceiling)?; // first slot with key >= ceiling
    if lb > 0 {
        let slot = lb - 1;
        return Ok(Some((
            leaf_item_key(&leaf, slot)?,
            leaf_item_data(&leaf, slot)?.to_vec(),
        )));
    }
    // Nothing here precedes `ceiling`: drop to the previous sibling subtree and
    // take its rightmost leaf item (that whole subtree is entirely < ceiling).
    while let Some((buf, slot)) = path.pop() {
        if slot == 0 {
            continue;
        }
        let mut cbuf = read_child_shared(vol, &buf, slot - 1).await?;
        let last_leaf = loop {
            let cn = nritems(&cbuf)? as usize;
            if cn == 0 {
                return Err(FsError::InvalidData);
            }
            if level(&cbuf)? == 0 {
                break cbuf;
            }
            cbuf = read_child_shared(vol, &cbuf, cn - 1).await?;
        };
        let cn = nritems(&last_leaf)? as usize;
        return Ok(Some((
            leaf_item_key(&last_leaf, cn - 1)?,
            leaf_item_data(&last_leaf, cn - 1)?.to_vec(),
        )));
    }
    Ok(None)
}

/// Collect `(key, body)` for every item with the given `objectid` and
/// `item_type`, in key order. Used for readdir (`DIR_INDEX`) and file-extent
/// (`EXTENT_DATA`) scans.
pub async fn collect_for<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    root: u64,
    objectid: u64,
    item_type: u8,
) -> Result<Vec<(BtrfsKey, Vec<u8>)>, FsError> {
    let start = BtrfsKey::new(objectid, item_type, 0);
    let mut cursor = Cursor::seek(vol, root, &start).await?;
    let mut out = Vec::new();
    while let Some((key, data)) = cursor.current()? {
        if key.objectid != objectid || key.item_type != item_type {
            break;
        }
        out.push((key, data.to_vec()));
        cursor.advance().await?;
    }
    Ok(out)
}

/// Up to `max` items of `objectid`/`item_type` whose key offset is at least
/// `from`, in key order, and whether more such items follow them. readdir's
/// `DIR_INDEX` walk from `ctx->pos` (Linux `btrfs_real_readdir` seeks to
/// `(ino, DIR_INDEX, ctx->pos)`).
pub async fn collect_range<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    root: u64,
    objectid: u64,
    item_type: u8,
    from: u64,
    max: usize,
) -> Result<(Vec<(BtrfsKey, Vec<u8>)>, bool), FsError> {
    let start = BtrfsKey::new(objectid, item_type, from);
    let mut cursor = Cursor::seek(vol, root, &start).await?;
    let mut out = Vec::new();
    while let Some((key, data)) = cursor.current()? {
        if key.objectid != objectid || key.item_type != item_type {
            break;
        }
        if out.len() == max {
            return Ok((out, true));
        }
        out.push((key, data.to_vec()));
        cursor.advance().await?;
    }
    Ok((out, false))
}
