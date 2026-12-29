// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! ext4 extent-tree WRITE path: allocate a block for a logical block that
//! is a hole (or inside an uninitialized extent), and free a whole tree.
//!
//! The read side (`map_block_extents`) already walked extent trees; the
//! write side answered `Unsupported` for anything that needed a new
//! mapping, which the syscall layer reports as -EINVAL. So every file an
//! ext4 volume created with `EXT4_EXTENTS_FL` — i.e. every regular file and
//! directory Linux ever made on it — could be overwritten in place but
//! never grown, truncated or unlinked on NARF. `/var/log/wtmp` is one such
//! file: glibc's `updwtmpx` appends a 384-byte record, the write failed
//! -EINVAL, and systemd-update-utmp reported "Failed to write utmp record:
//! Invalid argument".
//!
//! Linux references (`fs/ext4/extents.c`):
//! - `ext4_ext_map_blocks` — allocate for a hole; convert an unwritten
//!   extent when written (`ext4_ext_handle_unwritten_extents` ->
//!   `ext4_split_convert_extents`), which splits it into up to three.
//! - `ext4_ext_try_to_merge` / `ext4_can_extents_be_merged` — a block that
//!   is new or just became written joins the extents next to it that map
//!   the same run of blocks in the same state (up to `EXT_INIT_MAX_LEN`).
//! - `ext4_ext_grow_indepth` — a full in-inode root moves into a new leaf
//!   block and becomes a one-entry index.
//! - `ext4_ext_split` / `ext4_ext_create_new_leaf` — a full leaf below the
//!   root gets a sibling, indexed from the parent.
//! - `EXT4_GET_BLOCKS_METADATA_NOFAIL` — a change to blocks a file already
//!   has takes its tree blocks from the reserve (`s_resv_clusters`).
//! - `ext4_ext_remove_space` — truncate-to-zero frees every extent and
//!   every index/leaf block, and leaves an empty depth-0 root.
//! - `ext4_ext_correct_indexes` — an index key follows its child's first
//!   extent.
//!
//! LINUX-GAP: a leaf split needs room in its parent; a tree whose root
//! index is full (four leaf blocks of 340 extents each at 4 KiB) answers
//! `NoSpace` rather than growing a second index level. Allocation is goal
//! directed (next block after the previous extent) but has no mballoc
//! preallocation, so a fragmented volume produces more extents.

use alloc::vec;
use alloc::vec::Vec;

use narf_block::BlockDevice;
use narf_filesystem::FsError;

use super::super::extent::{
    check_node, ExtentHeader, ExtentIndex, ExtentLeaf, NodeLimits, EXT4_EXTENT_MAGIC,
    MAX_EXTENT_DEPTH, ROOT_MAX_ENTRIES,
};
use super::super::inode::Inode;
use super::free_list::FreeList;
use super::sb_state::ErrorSite;
use super::{metadata_csum, Ext2Volume, Reserve};

/// `EXT_INIT_MAX_LEN`.
pub(super) const EXT_INIT_MAX_LEN: u16 = 32768;
/// `EXT_UNWRITTEN_MAX_LEN`.
const EXT_UNWRITTEN_MAX_LEN: u16 = EXT_INIT_MAX_LEN - 1;
/// Root node capacity inside `i_block` (60 bytes - 12-byte header).
pub(super) const ROOT_MAX: u16 = ROOT_MAX_ENTRIES;
/// `EXT4_MAX_EXTENT_DEPTH`.
const MAX_DEPTH: u16 = MAX_EXTENT_DEPTH;

/// `EFSCORRUPTED`.
fn corrupt() -> FsError {
    FsError::Corrupted
}

pub(super) fn root_bytes(inode: &Inode) -> Vec<u8> {
    let mut out = vec![0u8; 60];
    for (i, b) in inode.block.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&b.to_le_bytes());
    }
    out
}

pub(super) fn store_root(inode: &mut Inode, bytes: &[u8]) {
    for (i, slot) in inode.block.iter_mut().enumerate() {
        *slot = u32::from_le_bytes([
            bytes[i * 4],
            bytes[i * 4 + 1],
            bytes[i * 4 + 2],
            bytes[i * 4 + 3],
        ]);
    }
}

fn write_header(out: &mut [u8], entries: u16, max: u16, depth: u16) {
    out[0..2].copy_from_slice(&EXT4_EXTENT_MAGIC.to_le_bytes());
    out[2..4].copy_from_slice(&entries.to_le_bytes());
    out[4..6].copy_from_slice(&max.to_le_bytes());
    out[6..8].copy_from_slice(&depth.to_le_bytes());
    // eh_generation is unused by ext4; keep whatever was there.
}

fn encode_leaf(out: &mut [u8], off: usize, e: &ExtentLeaf) {
    out[off..off + 4].copy_from_slice(&e.logical.to_le_bytes());
    let raw = if e.is_uninitialized {
        e.len + EXT_INIT_MAX_LEN
    } else {
        e.len
    };
    out[off + 4..off + 6].copy_from_slice(&raw.to_le_bytes());
    out[off + 6..off + 8].copy_from_slice(&((e.physical >> 32) as u16).to_le_bytes());
    out[off + 8..off + 12].copy_from_slice(&(e.physical as u32).to_le_bytes());
}

fn encode_index(out: &mut [u8], off: usize, idx: &ExtentIndex) {
    out[off..off + 4].copy_from_slice(&idx.logical.to_le_bytes());
    out[off + 4..off + 8].copy_from_slice(&(idx.leaf as u32).to_le_bytes());
    out[off + 8..off + 10].copy_from_slice(&((idx.leaf >> 32) as u16).to_le_bytes());
    out[off + 10..off + 12].copy_from_slice(&0u16.to_le_bytes());
}

/// Zero a node's entry area (everything after the 12-byte header) before it
/// is re-encoded with fewer entries, so no stale entry survives past
/// `eh_entries`. A non-root block keeps its trailing `ext4_extent_tail`,
/// which `write_extent_node` recomputes.
fn clear_entries(node: &mut [u8]) {
    let end = if node.len() > 60 {
        node.len() - 4
    } else {
        node.len()
    };
    node[12..end].iter_mut().for_each(|b| *b = 0);
}

fn decode_leaves(node: &[u8], hdr: &ExtentHeader) -> Result<Vec<ExtentLeaf>, FsError> {
    let n = hdr.entries as usize;
    if 12 + n * 12 > node.len() {
        return Err(corrupt());
    }
    (0..n)
        .map(|i| ExtentLeaf::parse(&node[12 + i * 12..24 + i * 12]).ok_or_else(corrupt))
        .collect()
}

fn decode_indexes(node: &[u8], hdr: &ExtentHeader) -> Result<Vec<ExtentIndex>, FsError> {
    let n = hdr.entries as usize;
    if 12 + n * 12 > node.len() {
        return Err(corrupt());
    }
    (0..n)
        .map(|i| ExtentIndex::parse(&node[12 + i * 12..24 + i * 12]).ok_or_else(corrupt))
        .collect()
}

/// `ext4_ext_try_to_merge`: join entry `i` with the ones after it, then with
/// the one before it, where both map one run of blocks in one state
/// (`ext4_can_extents_be_merged`).
fn merge_at(entries: &mut Vec<ExtentLeaf>, i: usize) {
    let join = |entries: &mut Vec<ExtentLeaf>, i: usize| {
        let (Some(&a), Some(&b)) = (entries.get(i), entries.get(i + 1)) else {
            return false;
        };
        let max = if a.is_uninitialized {
            EXT_UNWRITTEN_MAX_LEN
        } else {
            EXT_INIT_MAX_LEN
        };
        let len = u32::from(a.len) + u32::from(b.len);
        let joins = a.is_uninitialized == b.is_uninitialized
            && u64::from(a.logical) + u64::from(a.len) == u64::from(b.logical)
            && a.physical + u64::from(a.len) == b.physical
            && len <= u32::from(max);
        if joins {
            entries[i].len = len as u16;
            entries.remove(i + 1);
        }
        joins
    };
    while join(entries, i) {}
    if let Some(before) = i.checked_sub(1) {
        join(entries, before);
    }
}

/// One past the last logical block an extent can map.
const LOGICAL_END: u64 = 1 << 32;

/// The children of an index node (none for a leaf) whose range reaches past
/// logical block `from`, each with the end of its range and its depth.
/// `node_end` is the end of the node's own range.
fn children_past(
    node: &[u8],
    hdr: &ExtentHeader,
    from: u32,
    node_end: u64,
) -> Result<Vec<(ExtentIndex, u64, u16)>, FsError> {
    if hdr.is_leaf() {
        return Ok(Vec::new());
    }
    let indexes = decode_indexes(node, hdr)?;
    let ends = indexes.iter().skip(1).map(|next| u64::from(next.logical));
    Ok(indexes
        .iter()
        .copied()
        .zip(ends.chain([node_end]))
        .filter(|(_, end)| *end > u64::from(from))
        .map(|(idx, end)| (idx, end, hdr.depth - 1))
        .collect())
}

/// A node's `eh_max`: its capacity.
fn node_max(node: &[u8]) -> u16 {
    u16::from_le_bytes([node[4], node[5]])
}

/// A node's `eh_entries`.
fn node_count(node: &[u8]) -> u16 {
    u16::from_le_bytes([node[2], node[3]])
}

/// The key of a node's first entry (leaf or index: both start with it).
fn first_key(node: &[u8]) -> u32 {
    u32::from_le_bytes([node[12], node[13], node[14], node[15]])
}

/// A leaf node of `len` bytes holding `entries`, the rest zeroed (the tail
/// checksum is written with the block).
pub(super) fn leaf_node(len: usize, max: u16, entries: &[ExtentLeaf]) -> Vec<u8> {
    let mut out = vec![0u8; len];
    write_header(&mut out, entries.len() as u16, max, 0);
    for (i, e) in entries.iter().enumerate() {
        encode_leaf(&mut out, 12 + i * 12, e);
    }
    out
}

/// An index node of `len` bytes at `depth` holding `entries`.
pub(super) fn index_node(len: usize, max: u16, depth: u16, entries: &[ExtentIndex]) -> Vec<u8> {
    let mut out = vec![0u8; len];
    write_header(&mut out, entries.len() as u16, max, depth);
    for (i, idx) in entries.iter().enumerate() {
        encode_index(&mut out, 12 + i * 12, idx);
    }
    out
}

/// `ext4_ext_correct_indexes`, in memory: from the node at `from` upward,
/// each parent's key for the path's child becomes the child's first key,
/// continuing while the child is its parent's first entry. Returns the
/// highest level changed (`from` when none above it was).
fn fix_keys(path: &mut [PathNode], from: usize) -> usize {
    let mut top = from;
    let mut k = from;
    while k > 0 {
        if node_count(&path[k].bytes) == 0 {
            break;
        }
        let key = first_key(&path[k].bytes);
        let slot = path[k].slot_in_parent;
        let off = 12 + slot * 12;
        let parent = &mut path[k - 1].bytes;
        if parent[off..off + 4] == key.to_le_bytes() {
            break;
        }
        parent[off..off + 4].copy_from_slice(&key.to_le_bytes());
        top = k - 1;
        if slot != 0 {
            break;
        }
        k -= 1;
    }
    top
}

/// The errno an extent-tree failure is recorded with.
pub(crate) fn fs_errno(error: &FsError) -> i64 {
    use narf_lib::errno::{EBADMSG, EIO, ENOSPC, EUCLEAN};
    match error {
        FsError::Corrupted => EUCLEAN,
        FsError::BadChecksum => EBADMSG,
        FsError::NoSpace => ENOSPC,
        _ => EIO,
    }
}

/// One node on the root-to-leaf path: `block == 0` is the in-inode root.
struct PathNode {
    block: u64,
    bytes: Vec<u8>,
    /// Index (in the parent) of the entry that points here.
    slot_in_parent: usize,
}

impl<B: BlockDevice + 'static> Ext2Volume<B> {
    /// Leaf entries per non-root extent block (`ext4_ext_space_block`).
    pub(super) fn extent_block_max(&self) -> u16 {
        ((self.block_size() - 12) / 12) as u16
    }

    /// The bounds [`check_node`] holds
    /// every extent node of this volume to.
    /// What `__ext4_ext_check` measures inode `ino`'s extent nodes against,
    /// with the system zone as built at mount.
    pub(super) fn extent_limits(&self, ino: u32) -> NodeLimits {
        NodeLimits {
            first_data: u64::from(self.superblock.first_data_block),
            total: self.superblock.total_blocks(),
            block_max: self.extent_block_max(),
            zone: self.system_zone.lock().clone(),
            ino,
        }
    }

    /// Write a non-root extent node with its `ext4_extent_tail` checksum.
    pub(super) async fn write_extent_node(
        &self,
        inode_no: u32,
        inode: &Inode,
        block: u64,
        bytes: &mut [u8],
    ) -> Result<(), FsError> {
        let _ = metadata_csum::write_extent_block_checksum(
            &self.superblock,
            inode_no,
            inode.generation,
            bytes,
        );
        self.write_block(block, bytes).await?;
        self.note_block_map(inode_no);
        Ok(())
    }

    /// Allocate a block at or after `goal` in `goal`'s group, falling back
    /// to the first free block anywhere (`ext4_ext_find_goal` + allocator).
    pub(super) fn alloc_block_near(
        &self,
        goal: u64,
        reserve: Reserve,
    ) -> impl core::future::Future<Output = Result<u64, FsError>> + '_ {
        narf_memory::context::nofs(self.alloc_block_near_in_scope(goal, reserve))
    }

    /// [`Self::alloc_block_near`], with reclaim kept out of filesystems.
    async fn alloc_block_near_in_scope(&self, goal: u64, reserve: Reserve) -> Result<u64, FsError> {
        let _allocation = self.allocation_lock.lock().await;
        self.alloc_block_locked(Some(goal), reserve).await
    }

    /// File data: zeros for a new or unwritten block, straight to the
    /// device ([`Self::write_data_range`]).
    async fn zero_block(&self, block: u64) -> Result<(), FsError> {
        self.zero_fresh_block(block).await
    }

    /// `__ext4_ext_check` for one node: magic, the expected depth, an
    /// `eh_max` the node can hold, `eh_entries` within it, no empty index,
    /// entries in order and inside the filesystem, a first key equal to the
    /// parent's index key, and below the root the tail checksum. Structural
    /// damage is EFSCORRUPTED (`Corrupted`), a bad checksum EFSBADCRC
    /// (`BadChecksum`).
    fn check_extent_node(
        &self,
        inode_no: u32,
        inode: &Inode,
        bytes: &[u8],
        depth: u16,
        parent_key: Option<u32>,
    ) -> Result<ExtentHeader, FsError> {
        let is_root = parent_key.is_none();
        let hdr = check_node(bytes, depth, parent_key, &self.extent_limits(inode_no))
            .ok_or(FsError::Corrupted)?;
        if !is_root
            && !metadata_csum::verify_extent_block_checksum(
                &self.superblock,
                inode_no,
                inode.generation,
                bytes,
            )
        {
            return Err(FsError::BadChecksum);
        }
        Ok(hdr)
    }

    /// Descend from the root to the leaf that covers (or would hold)
    /// `logical` (`ext4_find_extent`), checking every node on the way. A
    /// write never starts from a node that fails the check; the failure is
    /// recorded with `fs_error`, as `ext4_error_inode_err` records it.
    async fn extent_path(
        &self,
        inode_no: u32,
        inode: &Inode,
        logical: u32,
    ) -> Result<Vec<PathNode>, FsError> {
        let walked = self.extent_path_checked(inode_no, inode, logical).await;
        if let Err((error, block)) = &walked {
            if matches!(error, FsError::Corrupted | FsError::BadChecksum) {
                self.fs_error(ErrorSite {
                    func: "ext4_find_extent",
                    ino: inode_no,
                    block: *block,
                    errno: fs_errno(error),
                })
                .await;
            }
        }
        walked.map_err(|(error, _)| error)
    }

    async fn extent_path_checked(
        &self,
        inode_no: u32,
        inode: &Inode,
        logical: u32,
    ) -> Result<Vec<PathNode>, (FsError, u64)> {
        let root = root_bytes(inode);
        let depth = ExtentHeader::parse(&root)
            .ok_or((FsError::Corrupted, 0))?
            .depth;
        let hdr = self
            .check_extent_node(inode_no, inode, &root, depth, None)
            .map_err(|e| (e, 0))?;
        let mut path = vec![PathNode {
            block: 0,
            bytes: root,
            slot_in_parent: 0,
        }];
        let mut hdr = hdr;
        for child_depth in (0..depth).rev() {
            let node = &path.last().expect("root").bytes;
            let indexes = decode_indexes(node, &hdr).map_err(|e| (e, 0))?;
            // `ext4_ext_binsearch_idx`: the last index whose key <= logical,
            // or the first one when logical precedes them all.
            let slot = indexes
                .iter()
                .rposition(|idx| idx.logical <= logical)
                .unwrap_or(0);
            let idx = indexes[slot];
            let mut child = vec![0u8; self.block_size()];
            self.read_block(idx.leaf, &mut child)
                .await
                .map_err(|e| (e, idx.leaf))?;
            hdr = self
                .check_extent_node(inode_no, inode, &child, child_depth, Some(idx.logical))
                .map_err(|e| (e, idx.leaf))?;
            path.push(PathNode {
                block: idx.leaf,
                bytes: child,
                slot_in_parent: slot,
            });
        }
        Ok(path)
    }

    /// Read the child node `idx` of a node at depth `depth + 1` and check
    /// it as [`Self::extent_path`] checks each node it descends to
    /// (`read_extent_tree_block`), before its entries are freed or moved.
    /// `end` is where the child's range ends: the key after `idx`, or its
    /// parent's own end. A walk of the whole tree visits no block twice: the
    /// depth falls by one per level, and siblings hold disjoint ranges.
    async fn extent_child(
        &self,
        inode_no: u32,
        inode: &Inode,
        idx: &ExtentIndex,
        end: u64,
        depth: u16,
    ) -> Result<(Vec<u8>, ExtentHeader), FsError> {
        let mut child = vec![0u8; self.block_size()];
        self.read_block(idx.leaf, &mut child).await?;
        let checked = self
            .check_extent_node(inode_no, inode, &child, depth, Some(idx.logical))
            .and_then(|hdr| {
                let last = match hdr.entries {
                    0 => return Ok(hdr),
                    n => &child[usize::from(n) * 12..][..12],
                };
                let stop = if hdr.is_leaf() {
                    ExtentLeaf::parse(last).map(|e| u64::from(e.logical) + u64::from(e.len))
                } else {
                    ExtentIndex::parse(last).map(|i| u64::from(i.logical) + 1)
                };
                stop.filter(|&stop| stop <= end).ok_or_else(corrupt)?;
                Ok(hdr)
            });
        let hdr = self.record_bad_node(inode_no, idx.leaf, checked).await?;
        Ok((child, hdr))
    }

    /// Check the root node as [`Self::extent_child`] checks the others.
    async fn extent_root(
        &self,
        inode_no: u32,
        inode: &Inode,
    ) -> Result<(Vec<u8>, ExtentHeader), FsError> {
        let root = root_bytes(inode);
        let checked = ExtentHeader::parse(&root)
            .ok_or(FsError::Corrupted)
            .and_then(|hdr| self.check_extent_node(inode_no, inode, &root, hdr.depth, None));
        let hdr = self.record_bad_node(inode_no, 0, checked).await?;
        Ok((root, hdr))
    }

    /// `ext4_error_inode_err` for a node [`Self::check_extent_node`] refused.
    async fn record_bad_node<T>(
        &self,
        inode_no: u32,
        block: u64,
        checked: Result<T, FsError>,
    ) -> Result<T, FsError> {
        if let Err(error) = &checked {
            self.fs_error(ErrorSite {
                func: "__ext4_ext_check",
                ino: inode_no,
                block,
                errno: fs_errno(error),
            })
            .await;
        }
        checked
    }

    /// Free blocks nothing on disk refers to yet (the rollback before a
    /// commit write). A failure leaves the block allocated: a leak e2fsck
    /// reclaims, never a double use.
    pub(super) async fn discard_blocks(&self, blocks: &[u64]) {
        for &block in blocks {
            let _ = self.free_block(block).await;
        }
    }

    /// After the commit write: an error is recorded (`ext4_std_error`), and
    /// the inode, which already counts the new blocks, is still written.
    async fn extent_committed(
        &self,
        inode_no: u32,
        inode: &Inode,
        block: u64,
        result: Result<(), FsError>,
    ) -> Result<(), FsError> {
        if let Err(error) = &result {
            self.fs_error(ErrorSite {
                func: "ext4_ext_insert_extent",
                ino: inode_no,
                block,
                errno: fs_errno(error),
            })
            .await;
            let _ = self.write_inode(inode_no, inode).await;
        }
        result
    }

    /// The root in `inode` goes with tree blocks that are written already:
    /// reads that hold no lock start from it from now on. The caller writes
    /// the inode.
    fn publish_map(&self, inode_no: u32, inode: &Inode) {
        if let Some(node) = self.icache_get(inode_no) {
            node.set_cached_map(inode);
        }
    }

    /// Write one path node: a block with its tail checksum, or the root
    /// into the in-memory inode.
    async fn write_path_node(
        &self,
        inode_no: u32,
        inode: &mut Inode,
        node: &mut PathNode,
    ) -> Result<(), FsError> {
        if node.block == 0 {
            store_root(inode, &node.bytes);
            self.publish_map(inode_no, inode);
            Ok(())
        } else {
            self.write_extent_node(inode_no, inode, node.block, &mut node.bytes)
                .await
        }
    }

    /// Store `entries` into the path's leaf (`ext4_ext_insert_extent`),
    /// growing the tree when they no longer fit: a sibling leaf indexed from
    /// the deepest index level with room, with new index nodes for every
    /// full level below it (`ext4_ext_split`), or, when every level is full,
    /// one more level under the root first (`ext4_ext_grow_indepth`). Any
    /// depth up to `EXT4_MAX_EXTENT_DEPTH`.
    ///
    /// `fresh` is a data block the caller allocated for this change; it is
    /// counted in `i_blocks` only once the change lands, and freed with the
    /// tree blocks when it does not.
    ///
    /// Without a journal the writes keep one order. Every block is
    /// allocated first. The new nodes are written, then the one node that
    /// makes them reachable (the commit), then the old nodes lose what
    /// moved, then index keys above are corrected. Before the commit a
    /// failure frees what was allocated and leaves `inode` as it was. After
    /// it, a crash leaves entries reachable twice, which e2fsck repairs, and
    /// an error is recorded with `fs_error`. A root change below the commit
    /// is written with the inode before the old nodes shrink. The caller
    /// writes the inode afterwards as before.
    async fn store_leaf(
        &self,
        inode_no: u32,
        inode: &mut Inode,
        mut path: Vec<PathNode>,
        entries: Vec<ExtentLeaf>,
        fresh: Option<u64>,
    ) -> Result<(), FsError> {
        let _change = self.map_change(inode_no).await;
        let spb = (self.block_size() / 512) as u32;
        let fresh_count = u32::from(fresh.is_some());
        let fresh_blocks: Vec<u64> = fresh.into_iter().collect();
        // `EXT4_GET_BLOCKS_METADATA_NOFAIL`: a change to blocks the file
        // already has must not fail for want of a tree block.
        let reserve = match fresh {
            Some(_) => Reserve::Keep,
            None => Reserve::Use,
        };
        let mut saved = *inode;
        let leaf_i = path.len() - 1;
        let leaf_max = node_max(&path[leaf_i].bytes);

        if entries.len() <= usize::from(leaf_max) {
            let len = path[leaf_i].bytes.len();
            path[leaf_i].bytes = leaf_node(len, leaf_max, &entries);
            inode.blocks = inode.blocks.saturating_add(u64::from(fresh_count * spb));
            if leaf_i == 0 {
                store_root(inode, &path[0].bytes);
                return Ok(());
            }
            let top = fix_keys(&mut path, leaf_i);
            let leaf_block = path[leaf_i].block;
            // The leaf write is the commit; the keys above follow it.
            let result = async {
                for k in (top..=leaf_i).rev() {
                    self.write_path_node(inode_no, inode, &mut path[k]).await?;
                }
                Ok::<(), FsError>(())
            }
            .await;
            return self
                .extent_committed(inode_no, inode, leaf_block, result)
                .await;
        }

        // The deepest index level with a free slot (`EXT_HAS_FREE_INDEX`).
        let mut at = (0..leaf_i)
            .rev()
            .find(|&k| node_count(&path[k].bytes) < node_max(&path[k].bytes));
        if at.is_none() {
            if leaf_i >= usize::from(MAX_DEPTH) {
                self.discard_blocks(&fresh_blocks).await;
                return Err(FsError::NoSpace);
            }
            let bs = self.block_size();
            let root_hdr = ExtentHeader::parse(&path[0].bytes).ok_or(FsError::Corrupted)?;
            // `ext4_ext_grow_indepth`: prepend the new node to the old first
            // child, or place it by the data.
            let goal = if leaf_i == 0 {
                entries.first().map_or(0, |e| e.physical)
            } else {
                path[1].block.saturating_sub(1)
            };
            let grown = match self.alloc_block_near(goal, reserve).await {
                Ok(block) => block,
                Err(error) => {
                    self.discard_blocks(&fresh_blocks).await;
                    return Err(error);
                }
            };
            let mut node = if leaf_i == 0 {
                // A full in-inode leaf: everything, the new entries too,
                // fits in one block leaf.
                leaf_node(bs, self.extent_block_max(), &entries)
            } else {
                let indexes = decode_indexes(&path[0].bytes, &root_hdr)?;
                index_node(bs, self.extent_block_max(), root_hdr.depth, &indexes)
            };
            if let Err(error) = self
                .write_extent_node(inode_no, inode, grown, &mut node)
                .await
            {
                self.discard_blocks(&[grown]).await;
                self.discard_blocks(&fresh_blocks).await;
                return Err(error);
            }
            let key = if leaf_i == 0 {
                entries.first().map_or(0, |e| e.logical)
            } else {
                first_key(&path[0].bytes)
            };
            let root = index_node(
                60,
                ROOT_MAX,
                root_hdr.depth + 1,
                &[ExtentIndex {
                    logical: key,
                    leaf: grown,
                }],
            );
            store_root(inode, &root);
            inode.blocks = inode.blocks.saturating_add(u64::from(spb));
            if leaf_i == 0 {
                // The caller's inode write commits.
                inode.blocks = inode.blocks.saturating_add(u64::from(fresh_count * spb));
                return Ok(());
            }
            // A deeper copy of the same tree: commit it on its own.
            if let Err(error) = self.write_inode(inode_no, inode).await {
                self.discard_blocks(&fresh_blocks).await;
                return self
                    .extent_committed(inode_no, inode, grown, Err(error))
                    .await;
            }
            saved = *inode;
            path[0].bytes = root;
            path.insert(
                1,
                PathNode {
                    block: grown,
                    bytes: node,
                    slot_in_parent: 0,
                },
            );
            at = Some(1);
        }
        let at = at.expect("an index level with room");
        let leaf_i = path.len() - 1;
        let bs = self.block_size();
        let block_max = self.extent_block_max();

        // `ext4_ext_split`: entries move to a new leaf; every full index
        // level between it and `at` gets a new node holding the new child
        // and the entries right of the path. A file growing at its end
        // leaves the old leaf full. Anywhere else the leaf is halved, so
        // that the next change near by finds room in either.
        let old_end = ExtentHeader::parse(&path[leaf_i].bytes)
            .ok_or(FsError::Corrupted)
            .and_then(|hdr| decode_leaves(&path[leaf_i].bytes, &hdr))?
            .last()
            .map_or(0, |e| u64::from(e.logical) + u64::from(e.len));
        let full = usize::from(leaf_max);
        let keep = if u64::from(entries[full].logical) >= old_end {
            full
        } else {
            entries.len() / 2
        };
        let (keep, moved) = entries.split_at(keep);
        let border = moved[0].logical;
        let mut blocks = Vec::with_capacity(leaf_i - at);
        for _ in at..leaf_i {
            match self.alloc_block_near(moved[0].physical, reserve).await {
                Ok(block) => blocks.push(block),
                Err(error) => {
                    self.discard_blocks(&blocks).await;
                    self.discard_blocks(&fresh_blocks).await;
                    *inode = saved;
                    return Err(error);
                }
            }
        }
        let mut new_nodes = Vec::with_capacity(blocks.len());
        new_nodes.push((blocks[0], leaf_node(bs, block_max, moved)));
        let mut child = blocks[0];
        for k in (at + 1..leaf_i).rev() {
            let hdr = ExtentHeader::parse(&path[k].bytes).ok_or(FsError::Corrupted)?;
            let indexes = decode_indexes(&path[k].bytes, &hdr)?;
            let slot = path[k + 1].slot_in_parent;
            let mut right = vec![ExtentIndex {
                logical: border,
                leaf: child,
            }];
            right.extend_from_slice(&indexes[slot + 1..]);
            let block = blocks[leaf_i - k];
            new_nodes.push((block, index_node(bs, block_max, hdr.depth, &right)));
            let len = path[k].bytes.len();
            path[k].bytes = index_node(len, hdr.max, hdr.depth, &indexes[..=slot]);
            child = block;
        }
        let len = path[leaf_i].bytes.len();
        path[leaf_i].bytes = leaf_node(len, leaf_max, keep);
        {
            let hdr = ExtentHeader::parse(&path[at].bytes).ok_or(FsError::Corrupted)?;
            let mut indexes = decode_indexes(&path[at].bytes, &hdr)?;
            let slot = path[at + 1].slot_in_parent;
            indexes.insert(
                slot + 1,
                ExtentIndex {
                    logical: border,
                    leaf: child,
                },
            );
            let len = path[at].bytes.len();
            path[at].bytes = index_node(len, hdr.max, hdr.depth, &indexes);
        }
        let top = fix_keys(&mut path, leaf_i);

        for (block, node) in new_nodes.iter_mut() {
            if let Err(error) = self.write_extent_node(inode_no, inode, *block, node).await {
                self.discard_blocks(&blocks).await;
                self.discard_blocks(&fresh_blocks).await;
                *inode = saved;
                return Err(error);
            }
        }
        inode.blocks = inode
            .blocks
            .saturating_add(u64::from((blocks.len() as u32 + fresh_count) * spb));
        let commit_block = path[at].block;
        // Entries leave the old nodes.
        let _move = self.map_move(inode_no).await;
        let result = async {
            self.write_path_node(inode_no, inode, &mut path[at]).await?;
            if at == 0 {
                self.write_inode(inode_no, inode).await?;
            }
            for node in &mut path[at + 1..=leaf_i] {
                self.write_path_node(inode_no, inode, node).await?;
            }
            for k in (top..at).rev() {
                self.write_path_node(inode_no, inode, &mut path[k]).await?;
            }
            Ok::<(), FsError>(())
        }
        .await;
        self.extent_committed(inode_no, inode, commit_block, result)
            .await
    }

    /// `ext4_ext_map_blocks(..., EXT4_GET_BLOCKS_CREATE)` for one block:
    /// the physical block now backing `logical`, allocating (zero-filled)
    /// or converting an unwritten extent as needed.
    pub(super) async fn extent_map_alloc(
        &self,
        inode_no: u32,
        inode: &mut Inode,
        logical: u64,
    ) -> Result<u64, FsError> {
        let logical = u32::try_from(logical)
            .map_err(|_| FsError::Io(narf_block::BlockError::InvalidRange))?;
        let path = self.extent_path(inode_no, inode, logical).await?;
        let leaf = &path.last().ok_or_else(corrupt)?.bytes;
        let hdr = ExtentHeader::parse(leaf).ok_or_else(corrupt)?;
        let mut entries = decode_leaves(leaf, &hdr)?;
        if let Some(i) = entries.iter().position(|e| e.covers(logical)) {
            let e = entries[i];
            let phys = e.translate(logical).ok_or_else(corrupt)?;
            if !e.is_uninitialized {
                return Ok(phys);
            }
            // Writing into an unwritten extent: split it into
            // [unwritten before][written block][unwritten after].
            let mut repl = Vec::with_capacity(3);
            if logical > e.logical {
                repl.push(ExtentLeaf {
                    logical: e.logical,
                    len: (logical - e.logical) as u16,
                    is_uninitialized: true,
                    physical: e.physical,
                });
            }
            repl.push(ExtentLeaf {
                logical,
                len: 1,
                is_uninitialized: false,
                physical: phys,
            });
            let after = (e.logical + e.len as u32) - logical - 1;
            if after > 0 {
                repl.push(ExtentLeaf {
                    logical: logical + 1,
                    len: after as u16,
                    is_uninitialized: true,
                    physical: phys + 1,
                });
            }
            let written = i + usize::from(logical > e.logical);
            entries.splice(i..=i, repl);
            merge_at(&mut entries, written);
            // Its old contents are "unwritten": what a partial write does
            // not cover must read back as zeros.
            self.zero_block(phys).await?;
            self.store_leaf(inode_no, inode, path, entries, None)
                .await?;
            return Ok(phys);
        }
        let prev = entries.iter().rposition(|e| e.logical < logical);
        let goal = prev.map_or(0, |p| {
            entries[p].physical + (logical - entries[p].logical) as u64
        });
        let block = self.alloc_block_near(goal, Reserve::Keep).await?;
        if let Err(error) = self.zero_block(block).await {
            self.discard_blocks(&[block]).await;
            return Err(error);
        }
        let at = prev.map_or(0, |p| p + 1);
        entries.insert(
            at,
            ExtentLeaf {
                logical,
                len: 1,
                is_uninitialized: false,
                physical: block,
            },
        );
        merge_at(&mut entries, at);
        self.store_leaf(inode_no, inode, path, entries, Some(block))
            .await?;
        Ok(block)
    }

    /// `ext4_new_inode` on a volume with the extents feature: a new regular
    /// file, directory or slow symlink maps its data through an extent tree,
    /// starting from an empty depth-0 root (`ext4_ext_tree_init`). A fast
    /// symlink keeps its target inline instead (`ext4_symlink` clears the
    /// flag). On a volume without the feature nothing changes: the inode
    /// keeps the classic block map. Returns whether the root was installed.
    pub(crate) fn init_extent_root(&self, inode: &mut Inode) -> bool {
        if !self.superblock.uses_extents() {
            return false;
        }
        inode.flags |= super::super::inode::I_FLAGS_EXTENTS;
        let mut root = vec![0u8; 60];
        write_header(&mut root, 0, ROOT_MAX, 0);
        store_root(inode, &root);
        true
    }

    /// `ext4_alloc_file_blocks(..., EXT4_GET_BLOCKS_CREATE_UNWRIT_EXT)` for
    /// one block: map a hole at `logical` as an UNWRITTEN extent, which reads
    /// back as zeros until written, so the block needs no zeroing. A mapped
    /// block (written or not) is left alone. A new block physically and
    /// logically adjacent to an unwritten extent extends it
    /// (`ext4_can_extents_be_merged`). Returns whether a block was allocated.
    pub(super) async fn extent_prealloc(
        &self,
        inode_no: u32,
        inode: &mut Inode,
        logical: u64,
    ) -> Result<bool, FsError> {
        let logical = u32::try_from(logical)
            .map_err(|_| FsError::Io(narf_block::BlockError::InvalidRange))?;
        let path = self.extent_path(inode_no, inode, logical).await?;
        let leaf = &path.last().ok_or_else(corrupt)?.bytes;
        let hdr = ExtentHeader::parse(leaf).ok_or_else(corrupt)?;
        let mut entries = decode_leaves(leaf, &hdr)?;
        if entries.iter().any(|e| e.covers(logical)) {
            return Ok(false);
        }
        let prev = entries.iter().rposition(|e| e.logical < logical);
        let goal = prev.map_or(0, |p| {
            entries[p].physical + (logical - entries[p].logical) as u64
        });
        let block = self.alloc_block_near(goal, Reserve::Keep).await?;
        let at = prev.map_or(0, |p| p + 1);
        entries.insert(
            at,
            ExtentLeaf {
                logical,
                len: 1,
                is_uninitialized: true,
                physical: block,
            },
        );
        merge_at(&mut entries, at);
        self.store_leaf(inode_no, inode, path, entries, Some(block))
            .await?;
        Ok(true)
    }

    /// `ext4_alloc_file_blocks(..., EXT4_GET_BLOCKS_CONVERT_UNWRITTEN)` over
    /// logical `first..end`: every WRITTEN extent there becomes unwritten, so
    /// it reads back as zeros while keeping its blocks. An extent crossing an
    /// edge is split at it, and a converted piece merges with an unwritten,
    /// physically contiguous neighbour in the same leaf, so a large range
    /// does not fragment block by block. Holes are left alone (the caller
    /// preallocates them first).
    pub(super) async fn extent_convert_to_unwritten(
        &self,
        inode_no: u32,
        inode: &mut Inode,
        first: u32,
        end: u64,
    ) -> Result<(), FsError> {
        let mut logical = u64::from(first);
        while logical < end {
            let l32 = u32::try_from(logical)
                .map_err(|_| FsError::Io(narf_block::BlockError::InvalidRange))?;
            let path = self.extent_path(inode_no, inode, l32).await?;
            let leaf = &path.last().ok_or_else(corrupt)?.bytes;
            let hdr = ExtentHeader::parse(leaf).ok_or_else(corrupt)?;
            let mut entries = decode_leaves(leaf, &hdr)?;
            let Some(i) = entries.iter().position(|e| e.covers(l32)) else {
                // A hole: skip to the next extent in this leaf, if any.
                logical = entries
                    .iter()
                    .map(|e| u64::from(e.logical))
                    .find(|&s| s > logical)
                    .unwrap_or(logical + 1)
                    .min(end);
                continue;
            };
            let e = entries[i];
            let e_end = u64::from(e.logical) + u64::from(e.len);
            if e.is_uninitialized {
                logical = e_end;
                continue;
            }
            // [e.logical, mid_lo) written | [mid_lo, mid_hi) unwritten |
            // [mid_hi, e_end) written.
            let mid_lo = logical;
            let mid_hi = e_end
                .min(end)
                .min(mid_lo + u64::from(EXT_UNWRITTEN_MAX_LEN));
            let at = |l: u64| e.physical + (l - u64::from(e.logical));
            let mut repl = Vec::with_capacity(3);
            if mid_lo > u64::from(e.logical) {
                repl.push(ExtentLeaf {
                    len: (mid_lo - u64::from(e.logical)) as u16,
                    ..e
                });
            }
            let mut mid = ExtentLeaf {
                logical: mid_lo as u32,
                len: (mid_hi - mid_lo) as u16,
                is_uninitialized: true,
                physical: at(mid_lo),
            };
            let mut start = i;
            // `ext4_ext_try_to_merge` backwards into an unwritten neighbour.
            if repl.is_empty() && i > 0 {
                let prev = entries[i - 1];
                if prev.is_uninitialized
                    && prev.logical + u32::from(prev.len) == mid.logical
                    && prev.physical + u64::from(prev.len) == mid.physical
                    && u32::from(prev.len) + u32::from(mid.len) <= u32::from(EXT_UNWRITTEN_MAX_LEN)
                {
                    mid = ExtentLeaf {
                        len: prev.len + mid.len,
                        ..prev
                    };
                    start = i - 1;
                }
            }
            let mut stop = i;
            if mid_hi < e_end {
                repl.push(mid);
                repl.push(ExtentLeaf {
                    logical: mid_hi as u32,
                    len: (e_end - mid_hi) as u16,
                    is_uninitialized: false,
                    physical: at(mid_hi),
                });
            } else {
                // ...and forwards into an unwritten successor.
                if let Some(next) = entries.get(i + 1).copied() {
                    if next.is_uninitialized
                        && mid.logical + u32::from(mid.len) == next.logical
                        && mid.physical + u64::from(mid.len) == next.physical
                        && u32::from(mid.len) + u32::from(next.len)
                            <= u32::from(EXT_UNWRITTEN_MAX_LEN)
                    {
                        mid.len += next.len;
                        stop = i + 1;
                    }
                }
                repl.push(mid);
            }
            entries.splice(start..=stop, repl);
            self.store_leaf(inode_no, inode, path, entries, None)
                .await?;
            logical = mid_hi;
        }
        Ok(())
    }

    /// `ext4_split_extent_at(..., EXT4_GET_BLOCKS_SPLIT_NOMERGE)`: if an
    /// extent maps both `at - 1` and `at`, make `at` the first block of an
    /// extent of its own (same state, written or not). Through `store_leaf`,
    /// which grows the tree when the leaf is full.
    pub(super) async fn extent_split_at(
        &self,
        inode_no: u32,
        inode: &mut Inode,
        at: u32,
    ) -> Result<(), FsError> {
        if at == 0 {
            return Ok(());
        }
        let path = self.extent_path(inode_no, inode, at).await?;
        let leaf = &path.last().ok_or_else(corrupt)?.bytes;
        let hdr = ExtentHeader::parse(leaf).ok_or_else(corrupt)?;
        let mut entries = decode_leaves(leaf, &hdr)?;
        let Some(i) = entries.iter().position(|e| e.logical < at && e.covers(at)) else {
            return Ok(());
        };
        let e = entries[i];
        let head = (at - e.logical) as u16;
        entries[i].len = head;
        entries.insert(
            i + 1,
            ExtentLeaf {
                logical: at,
                len: e.len - head,
                is_uninitialized: e.is_uninitialized,
                physical: e.physical + u64::from(head),
            },
        );
        self.store_leaf(inode_no, inode, path, entries, None).await
    }

    /// `ext4_ext_shift_extents`: move every extent starting at logical
    /// `from` or beyond by `delta` blocks (left for COLLAPSE_RANGE, right for
    /// INSERT_RANGE), index keys with them. The caller guarantees the moved
    /// extents land on no other mapping (the collapsed range was removed;
    /// an inserted range starts an extent of its own). Entry counts never
    /// change, so every node is rewritten in place.
    pub(super) async fn extent_shift(
        &self,
        inode_no: u32,
        inode: &mut Inode,
        from: u32,
        delta: i64,
    ) -> Result<(), FsError> {
        let (mut root, hdr) = self.extent_root(inode_no, inode).await?;
        // Every node that will move is checked before the first is written:
        // a refusal half-way would leave keys that no longer match.
        // So is that the last extent still ends inside the 32-bit logical
        // space (`EXT_MAX_BLOCKS`), which blocks allocated past EOF can
        // leave no room for.
        let fits = |node: &[u8], hdr: &ExtentHeader| -> Result<bool, FsError> {
            if !hdr.is_leaf() {
                return Ok(true);
            }
            let last = decode_leaves(node, hdr)?.pop();
            let end = last.map_or(0, |e| i64::from(e.logical) + i64::from(e.len));
            Ok(end + delta <= i64::from(u32::MAX))
        };
        let mut fit = fits(&root, &hdr)?;
        let mut stack = children_past(&root, &hdr, from, LOGICAL_END)?;
        while let Some((idx, end, depth)) = stack.pop() {
            let (node, hdr) = self.extent_child(inode_no, inode, &idx, end, depth).await?;
            fit &= fits(&node, &hdr)?;
            stack.extend(children_past(&node, &hdr, from, end)?);
        }
        if !fit {
            return Err(FsError::InvalidData);
        }
        let _change = self.map_move(inode_no).await;
        self.extent_shift_node(inode_no, *inode, (&mut root, hdr), from, delta, LOGICAL_END)
            .await?;
        store_root(inode, &root);
        self.publish_map(inode_no, inode);
        Ok(())
    }

    fn extent_shift_node<'a>(
        &'a self,
        inode_no: u32,
        inode: Inode,
        (node, hdr): (&'a mut [u8], ExtentHeader),
        from: u32,
        delta: i64,
        end: u64,
    ) -> super::TreeFuture<'a, ()> {
        alloc::boxed::Box::pin(async move {
            let moved = |logical: u32| -> Result<u32, FsError> {
                u32::try_from(i64::from(logical) + delta).map_err(|_| corrupt())
            };
            if hdr.is_leaf() {
                let mut entries = decode_leaves(node, &hdr)?;
                for e in entries.iter_mut().filter(|e| e.logical >= from) {
                    e.logical = moved(e.logical)?;
                }
                for (i, e) in entries.iter().enumerate() {
                    encode_leaf(node, 12 + i * 12, e);
                }
                return Ok(());
            }
            let mut indexes = decode_indexes(node, &hdr)?;
            for k in 0..indexes.len() {
                // A child may hold extents at `from` or beyond only if the
                // next key (its range's end) lies past `from`.
                let hi = indexes.get(k + 1).map_or(end, |n| u64::from(n.logical));
                if hi > u64::from(from) {
                    let (mut child, child_hdr) = self
                        .extent_child(inode_no, &inode, &indexes[k], hi, hdr.depth - 1)
                        .await?;
                    self.extent_shift_node(
                        inode_no,
                        inode,
                        (&mut child, child_hdr),
                        from,
                        delta,
                        hi,
                    )
                    .await?;
                    self.write_extent_node(inode_no, &inode, indexes[k].leaf, &mut child)
                        .await?;
                }
            }
            for idx in indexes.iter_mut().filter(|idx| idx.logical >= from) {
                idx.logical = moved(idx.logical)?;
            }
            for (i, idx) in indexes.iter().enumerate() {
                encode_index(node, 12 + i * 12, idx);
            }
            Ok(())
        })
    }

    /// The extents of a tree that is no more than its root, `None` for any
    /// other.
    pub(super) async fn root_extents(
        &self,
        inode_no: u32,
        inode: &Inode,
    ) -> Result<Option<Vec<ExtentLeaf>>, FsError> {
        let (root, hdr) = self.extent_root(inode_no, inode).await?;
        if !hdr.is_leaf() {
            return Ok(None);
        }
        decode_leaves(&root, &hdr).map(Some)
    }

    /// The last extent that starts below logical `stop`: its first block and
    /// the block after its last, which can lie past `stop`. `None` when there
    /// is none. A leaf that holds no extent there although its key is below
    /// `stop` counts as one block at that key, so a caller going backwards
    /// passes it, and removes it if it is empty.
    pub(super) async fn extent_before(
        &self,
        inode_no: u32,
        inode: &Inode,
        stop: u64,
    ) -> Result<Option<(u64, u64)>, FsError> {
        let Some(at) = stop.checked_sub(1) else {
            return Ok(None);
        };
        // Nothing is mapped at or past 2^32.
        let at = u32::try_from(at).unwrap_or(u32::MAX);
        let path = self.extent_path(inode_no, inode, at).await?;
        let leaf = &path.last().ok_or_else(corrupt)?.bytes;
        let hdr = ExtentHeader::parse(leaf).ok_or_else(corrupt)?;
        let entries = decode_leaves(leaf, &hdr)?;
        if let Some(e) = entries.iter().rfind(|e| e.logical <= at) {
            let head = u64::from(e.logical);
            return Ok(Some((head, head + u64::from(e.len))));
        }
        let Some(above) = path.len().checked_sub(2).map(|k| &path[k].bytes) else {
            return Ok(None);
        };
        let hdr = ExtentHeader::parse(above).ok_or_else(corrupt)?;
        let slot = path[path.len() - 1].slot_in_parent;
        let key = decode_indexes(above, &hdr)?.get(slot).map(|i| i.logical);
        Ok(key
            .filter(|&key| key <= at)
            .map(|key| (u64::from(key), u64::from(key) + 1)))
    }

    /// `ext4_ext_remove_space(inode, first, end - 1)`: free every block
    /// mapped at logical `first..end` (`end = u64::MAX` for "to the end of
    /// the file"). An extent wholly inside the range is freed, one crossing
    /// an edge is trimmed to stop there, and one spanning the whole range is
    /// split in two around it. A subtree left with no entries is freed with
    /// its node block, and an index key follows its child's first extent
    /// (`ext4_ext_correct_indexes`). A root left empty becomes an empty
    /// depth-0 leaf, as Linux leaves it. Returns the number of 512-byte
    /// sectors released; the caller writes the inode.
    pub(super) async fn extent_free_range(
        &self,
        inode_no: u32,
        inode: &mut Inode,
        first: u32,
        end: u64,
        deferred: &mut FreeList,
    ) -> Result<u32, FsError> {
        if end <= u64::from(first) {
            return Ok(0);
        }
        // The one extent that can contain the whole range is split first:
        // that is the only case that ADDS an entry, and `store_leaf` grows
        // the tree for it. Everything after only removes or shortens.
        let mut freed = self
            .extent_split_around(inode_no, inode, first, end, deferred)
            .await?;
        let (mut root, hdr) = self.extent_root(inode_no, inode).await?;
        let (entries, sub, _) = self
            .extent_trim_node(
                inode_no,
                *inode,
                (&mut root, hdr),
                (first, end),
                LOGICAL_END,
                deferred,
            )
            .await?;
        freed = freed.saturating_add(sub);
        if entries == 0 {
            root.iter_mut().for_each(|b| *b = 0);
            write_header(&mut root, 0, ROOT_MAX, 0);
        }
        store_root(inode, &root);
        Ok(freed)
    }

    /// If one extent maps both `first - 1` and `end`, replace it with the
    /// part before `first` and the part from `end`, freeing the blocks in
    /// between. Returns the sectors released.
    async fn extent_split_around(
        &self,
        inode_no: u32,
        inode: &mut Inode,
        first: u32,
        end: u64,
        deferred: &mut FreeList,
    ) -> Result<u32, FsError> {
        let Ok(end32) = u32::try_from(end) else {
            return Ok(0); // nothing maps past the 32-bit logical space
        };
        if first == 0 {
            return Ok(0);
        }
        let path = self.extent_path(inode_no, inode, first).await?;
        let leaf = &path.last().ok_or_else(corrupt)?.bytes;
        let hdr = ExtentHeader::parse(leaf).ok_or_else(corrupt)?;
        let mut entries = decode_leaves(leaf, &hdr)?;
        let Some(i) = entries
            .iter()
            .position(|e| e.logical < first && u64::from(e.logical) + u64::from(e.len) > end)
        else {
            return Ok(0);
        };
        let e = entries[i];
        let spb = (self.block_size() / 512) as u32;
        let head = (first - e.logical) as u16;
        let skip = (end32 - e.logical) as u16;
        let tail = ExtentLeaf {
            logical: end32,
            len: e.len - skip,
            is_uninitialized: e.is_uninitialized,
            physical: e.physical + u64::from(skip),
        };
        entries[i].len = head;
        entries.insert(i + 1, tail);
        self.store_leaf(inode_no, inode, path, entries, None)
            .await?;
        // The blocks between are free once no extent maps them.
        deferred.push_run(e.physical + u64::from(head), u64::from(skip - head));
        Ok(u32::from(skip - head).saturating_mul(spb))
    }

    /// Trim one node (`node`, already read and checked) of the logical blocks in
    /// `first..end`, writing back every child it keeps. Returns the node's
    /// remaining entry count, the sectors freed beneath it, and the first
    /// logical block it still maps (for the parent's index key). The node
    /// itself is rewritten in `node`; the caller stores it. Never adds an
    /// entry: a range strictly inside one extent was split beforehand.
    fn extent_trim_node<'a>(
        &'a self,
        inode_no: u32,
        inode: Inode,
        (node, hdr): (&'a mut [u8], ExtentHeader),
        (first, end): (u32, u64),
        node_end: u64,
        deferred: &'a mut FreeList,
    ) -> super::TreeFuture<'a, (usize, u32, Option<u32>)> {
        alloc::boxed::Box::pin(async move {
            let spb = (self.block_size() / 512) as u32;
            let first64 = u64::from(first);
            let mut freed = 0u32;
            if hdr.is_leaf() {
                let mut kept = Vec::new();
                for mut e in decode_leaves(node, &hdr)? {
                    let start = u64::from(e.logical);
                    let stop = start + u64::from(e.len);
                    if stop <= first64 || start >= end {
                        kept.push(e);
                        continue;
                    }
                    // Blocks [lo, hi) of this extent (relative) go.
                    let lo = first64.saturating_sub(start);
                    let hi = (end.min(stop)) - start;
                    deferred.push_run(e.physical + lo, hi - lo);
                    freed = freed.saturating_add(((hi - lo) as u32).saturating_mul(spb));
                    if lo > 0 {
                        // Keeps its head (the split case was handled first,
                        // so nothing of it survives past `end`).
                        e.len = lo as u16;
                        kept.push(e);
                    } else if hi < u64::from(e.len) {
                        // Keeps its tail, which now starts at `end`.
                        e.logical += hi as u32;
                        e.physical += hi;
                        e.len -= hi as u16;
                        kept.push(e);
                    }
                }
                clear_entries(node);
                write_header(node, kept.len() as u16, hdr.max, 0);
                for (i, e) in kept.iter().enumerate() {
                    encode_leaf(node, 12 + i * 12, e);
                }
                let head = kept.first().map(|e| e.logical);
                return Ok((kept.len(), freed, head));
            }
            let indexes = decode_indexes(node, &hdr)?;
            let mut kept = Vec::new();
            for (k, mut idx) in indexes.iter().copied().enumerate() {
                // The child maps [idx.logical, next key); the last child
                // runs to the end of its parent's range.
                let lo = u64::from(idx.logical);
                let hi = indexes
                    .get(k + 1)
                    .map_or(node_end, |n| u64::from(n.logical));
                if hi <= first64 || lo >= end {
                    kept.push(idx);
                    continue;
                }
                if lo >= first64 && hi <= end {
                    // The whole subtree lies inside the range.
                    freed = freed.saturating_add(
                        self.extent_free_subtree(
                            inode_no,
                            &inode,
                            (idx, hi, hdr.depth - 1),
                            &mut *deferred,
                        )
                        .await?,
                    );
                    continue;
                }
                let (mut child, child_hdr) = self
                    .extent_child(inode_no, &inode, &idx, hi, hdr.depth - 1)
                    .await?;
                let (left, sub, head) = self
                    .extent_trim_node(
                        inode_no,
                        inode,
                        (&mut child, child_hdr),
                        (first, end),
                        hi,
                        &mut *deferred,
                    )
                    .await?;
                freed = freed.saturating_add(sub);
                if left == 0 {
                    deferred.push(idx.leaf);
                    freed = freed.saturating_add(spb);
                } else {
                    self.write_extent_node(inode_no, &inode, idx.leaf, &mut child)
                        .await?;
                    if let Some(head) = head {
                        idx.logical = head;
                    }
                    kept.push(idx);
                }
            }
            clear_entries(node);
            write_header(node, kept.len() as u16, hdr.max, hdr.depth);
            for (i, idx) in kept.iter().enumerate() {
                encode_index(node, 12 + i * 12, idx);
            }
            let head = kept.first().map(|idx| idx.logical);
            Ok((kept.len(), freed, head))
        })
    }

    /// Free the subtree that an index entry names, given with the end of
    /// its range and its node's depth: every extent's blocks and every tree
    /// block in it. Returns the number of 512-byte sectors released.
    async fn extent_free_subtree(
        &self,
        inode_no: u32,
        inode: &Inode,
        subtree: (ExtentIndex, u64, u16),
        deferred: &mut FreeList,
    ) -> Result<u32, FsError> {
        let spb = (self.block_size() / 512) as u32;
        let mut freed = 0u32;
        // Depth-first over index entries, each node read as it is reached.
        let mut stack = vec![subtree];
        while let Some((idx, end, depth)) = stack.pop() {
            let (node, hdr) = self.extent_child(inode_no, inode, &idx, end, depth).await?;
            if hdr.is_leaf() {
                for e in decode_leaves(&node, &hdr)? {
                    deferred.push_run(e.physical, u64::from(e.len));
                    freed = freed.saturating_add(u32::from(e.len).saturating_mul(spb));
                }
            } else {
                stack.extend(children_past(&node, &hdr, 0, end)?);
            }
            deferred.push(idx.leaf);
            freed = freed.saturating_add(spb);
        }
        Ok(freed)
    }
}

/// ext2/ext4 writeback batch planner (#3276; Linux
/// `ext4_writepages` / mpage allocation clustering): allocating
/// folios (delayed allocation) need the inode lock and journal
/// credits; non-allocating folios (already mapped) can write under
/// no inode lock. Mixing them in one batch under the lock is the
/// concurrency defect; the planner splits a folio run into
/// allocating and non-allocating batches with credit estimates.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WritebackFolio {
    pub index: u64,
    /// Delayed allocation: no block mapped yet.
    pub allocating: bool,
    pub dirty: bool,
    pub writeback: bool,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WritebackBatchKind {
    Allocating,
    NonAllocating,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WritebackBatch {
    pub kind: WritebackBatchKind,
    pub first_index: u64,
    pub folio_count: u32,
    /// Journal credits the batch needs (allocating only).
    pub credits: u64,
    /// Whether the inode lock must be held for this batch.
    pub needs_inode_lock: bool,
}

/// Credits per allocating folio: bitmap + group descriptor +
/// extent/inode block, matching the orphan-split accounting shape.
#[cfg(test)]
pub const WRITEBACK_CREDITS_PER_ALLOC_FOLIO: u64 = 3;

/// Plan the first batch from a folio slice (sorted by index):
/// consecutive dirty, not-under-writeback folios of the same
/// allocating class, capped by `max_batch`. Clean or in-flight
/// folios break the batch.
#[cfg(test)]
pub fn writeback_plan_batch(folios: &[WritebackFolio], max_batch: u32) -> Option<WritebackBatch> {
    let first = folios.iter().find(|f| f.dirty && !f.writeback)?;
    let kind = if first.allocating {
        WritebackBatchKind::Allocating
    } else {
        WritebackBatchKind::NonAllocating
    };
    let mut count = 0u32;
    let mut expected = first.index;
    for folio in folios.iter().skip_while(|f| f.index != first.index) {
        if !folio.dirty || folio.writeback || folio.index != expected {
            break;
        }
        let folio_kind = if folio.allocating {
            WritebackBatchKind::Allocating
        } else {
            WritebackBatchKind::NonAllocating
        };
        if folio_kind != kind || count >= max_batch.max(1) {
            break;
        }
        count += 1;
        expected += 1;
    }
    Some(WritebackBatch {
        kind,
        first_index: first.index,
        folio_count: count,
        credits: if kind == WritebackBatchKind::Allocating {
            u64::from(count) * WRITEBACK_CREDITS_PER_ALLOC_FOLIO
        } else {
            0
        },
        needs_inode_lock: kind == WritebackBatchKind::Allocating,
    })
}

/// Whole-run batch count, for the caller to decide whether the
/// inode lock is needed at all for this writeback pass.
#[cfg(test)]
pub fn writeback_batch_count(folios: &[WritebackFolio], max_batch: u32) -> u32 {
    let mut remaining: &[WritebackFolio] = folios;
    let mut batches = 0;
    while let Some(batch) = writeback_plan_batch(remaining, max_batch) {
        batches += 1;
        let end = batch.first_index + u64::from(batch.folio_count);
        let advance = remaining
            .iter()
            .position(|f| f.index >= end)
            .unwrap_or(remaining.len());
        remaining = &remaining[advance..];
        if remaining.is_empty() {
            break;
        }
    }
    batches
}

/// Whether any folio in the run needs allocation (and therefore
/// the inode lock + journal transaction) this pass.
#[cfg(test)]
pub fn writeback_needs_allocation(folios: &[WritebackFolio]) -> bool {
    folios
        .iter()
        .any(|f| f.dirty && !f.writeback && f.allocating)
}

/// Cluster size decision: allocation clustering groups folios into
/// one extent allocation; the cluster is bounded by the extent
/// tree's contiguous run and the journal credit budget.
#[cfg(test)]
pub fn writeback_cluster_folios(contiguous_folios: u32, credit_budget: u64) -> u32 {
    let by_credits = (credit_budget / WRITEBACK_CREDITS_PER_ALLOC_FOLIO) as u32;
    contiguous_folios.min(by_credits.max(1))
}

#[cfg(test)]
mod wave3_ext2_writeback_batch_tests {
    use super::*;

    fn folio(index: u64, allocating: bool) -> WritebackFolio {
        WritebackFolio {
            index,
            allocating,
            dirty: true,
            writeback: false,
        }
    }

    #[test]
    fn batches_split_on_allocating_class() {
        let folios = [
            folio(0, false),
            folio(1, false),
            folio(2, true),
            folio(3, true),
        ];
        let batch = writeback_plan_batch(&folios, 16).unwrap();
        assert_eq!(batch.kind, WritebackBatchKind::NonAllocating);
        assert_eq!(batch.folio_count, 2);
        assert!(!batch.needs_inode_lock);
        assert_eq!(writeback_batch_count(&folios, 16), 2);
        assert!(writeback_needs_allocation(&folios));
    }

    #[test]
    fn allocating_batch_credits_and_lock() {
        let folios = [folio(5, true), folio(6, true), folio(7, true)];
        let batch = writeback_plan_batch(&folios, 16).unwrap();
        assert_eq!(batch.credits, 9);
        assert!(batch.needs_inode_lock);
        assert_eq!(batch.first_index, 5);
    }

    #[test]
    fn clean_and_inflight_break_batches() {
        let mut folios = [folio(0, false), folio(1, false), folio(2, false)];
        folios[1].writeback = true;
        let batch = writeback_plan_batch(&folios, 16).unwrap();
        assert_eq!(batch.folio_count, 1);
        let clean = [WritebackFolio {
            dirty: false,
            ..folio(0, false)
        }];
        assert_eq!(writeback_plan_batch(&clean, 16), None);
    }

    #[test]
    fn cluster_bounded_by_credits() {
        assert_eq!(writeback_cluster_folios(100, 30), 10);
        assert_eq!(writeback_cluster_folios(5, 300), 5);
        assert_eq!(writeback_cluster_folios(5, 0), 1);
    }
}
