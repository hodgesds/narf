// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: 2026 NARF contributors
// Linux kernel credits: fs/ext4/migrate.c (`ext4_ext_migrate` and
// `ext4_ind_migrate`), in Linux 6.8; see LICENSES.md#linux-kernel-credits.

//! `chattr +e` and `chattr -e`: a file's map moves between a block map and an
//! extent tree. Its data stays where it is.
//!
//! LINUX-GAP: `EXT4_IOC_MIGRATE`, the older way to ask for the first, is not
//! there.

use alloc::vec;
use alloc::vec::Vec;

use narf_block::BlockDevice;
use narf_filesystem::FsError;

use super::super::extent::{ExtentIndex, ExtentLeaf};
use super::super::inode::{Inode, I_BLOCK_LEN, I_FLAGS_EXTENTS, I_FLAGS_INLINE_DATA, N_DIRECT};
use super::extent_write::{index_node, leaf_node, store_root, EXT_INIT_MAX_LEN, ROOT_MAX};
use super::free_list::FreeList;
use super::{Ext2Volume, Reserve};

/// What a block map leads to.
struct BlockMap {
    extents: Vec<ExtentLeaf>,
    /// Its indirect blocks, and how many they are.
    indirect: FreeList,
    indirect_count: u64,
}

impl<B: BlockDevice + 'static> Ext2Volume<B> {
    /// `ext4_ext_migrate`. The caller holds `inode_update_lock` and has written
    /// `inode`.
    ///
    /// The new tree is written before the inode leads to it, and the indirect
    /// blocks are free after that. A crash meanwhile leaves the file as it was,
    /// or as it will be, and at worst blocks that `e2fsck` finds in no file.
    pub(crate) async fn migrate_to_extents(
        &self,
        inode_no: u32,
        inode: &mut Inode,
    ) -> Result<(), FsError> {
        if !self.superblock.uses_extents()
            || inode.uses_extents()
            || inode.flags & I_FLAGS_INLINE_DATA != 0
        {
            return Err(FsError::InvalidData);
        }
        // Lookups in a directory look at this one only.
        let _entries = inode.is_dir().then(|| self.dir_change(inode_no));
        let (map, nodes, root) = loop {
            let map = self.read_block_map(inode).await?;
            let mut nodes = Vec::new();
            let root = match self
                .write_extent_tree(inode_no, inode, &map.extents, &mut nodes)
                .await
            {
                Ok(root) => root,
                Err(error) => {
                    self.discard_blocks(&nodes).await;
                    return Err(error);
                }
            };
            // A commit writes the pages that were stored to through a mapping,
            // and one of those can be in a hole. `ext4_ext_swap_inode_data`
            // looks for that too (`EXT4_STATE_EXT_MIGRATE`), and gives up.
            let now = self.authoritative_inode(inode_no).await?;
            let moved = (now.block, now.blocks) != (inode.block, inode.blocks);
            *inode = now;
            if !moved {
                break (map, nodes, root);
            }
            // The next nodes can need the room of these.
            self.discard_blocks(&nodes).await;
            self.journal_commit().await?;
            *inode = self.authoritative_inode(inode_no).await?;
        };
        let change = self.map_move(inode_no);
        let sectors = (self.block_size() / 512) as u64;
        inode.blocks = (inode.blocks + nodes.len() as u64 * sectors)
            .saturating_sub(map.indirect_count * sectors);
        inode.flags |= I_FLAGS_EXTENTS;
        store_root(inode, &root);
        self.write_inode(inode_no, inode).await?;
        drop(change);
        for (start, len) in map.indirect.into_runs() {
            self.free_run(start, len).await?;
            // They can be in more groups than one transaction has room for.
            if self.journal_due() {
                self.journal_commit().await?;
            }
        }
        Ok(())
    }

    /// The extents that a block map amounts to, in order.
    async fn read_block_map(&self, inode: &Inode) -> Result<BlockMap, FsError> {
        // A map that leads in circles has more blocks than the inode counts.
        let mut left = inode.blocks / (self.block_size() / 512) as u64;
        left = left.min(self.superblock.total_blocks());
        let mut map = BlockMap {
            extents: Vec::new(),
            indirect: FreeList::default(),
            indirect_count: 0,
        };
        let mut logical = 0u64;
        // What is still to be looked at, the next one last: a block, and how
        // many levels of indirect blocks it is above the data.
        let level = |slot: usize| (slot + 1).saturating_sub(N_DIRECT) as u32;
        let mut stack: Vec<(u32, u32)> = (0..I_BLOCK_LEN)
            .rev()
            .map(|slot| (inode.block[slot], level(slot)))
            .collect();
        while let Some((block, level)) = stack.pop() {
            if block == 0 {
                logical += (self.pointers_per_block() as u64).saturating_pow(level);
                continue;
            }
            let physical = u64::from(block);
            self.check_mapped_block(inode, physical).await?;
            left = left.checked_sub(1).ok_or(FsError::Corrupted)?;
            if level == 0 {
                let at = u32::try_from(logical).map_err(|_| FsError::OperationNotSupported)?;
                logical += 1;
                match map.extents.last_mut() {
                    Some(last)
                        if last.logical + u32::from(last.len) == at
                            && last.physical + u64::from(last.len) == physical
                            && last.len < EXT_INIT_MAX_LEN =>
                    {
                        last.len += 1;
                    }
                    _ => {
                        let room = map.extents.try_reserve(1);
                        room.map_err(|_| FsError::OutOfMemory)?;
                        map.extents.push(ExtentLeaf {
                            logical: at,
                            len: 1,
                            is_uninitialized: false,
                            physical,
                        });
                    }
                }
                continue;
            }
            map.indirect.push(physical);
            map.indirect_count += 1;
            let mut words = vec![0u8; self.block_size()];
            self.read_block(physical, &mut words).await?;
            stack.extend(words.rchunks_exact(4).map(|word| {
                (
                    u32::from_le_bytes([word[0], word[1], word[2], word[3]]),
                    level - 1,
                )
            }));
        }
        Ok(map)
    }

    /// Write the blocks of a tree that holds `extents`, and return its root.
    /// `nodes` gets every block that was allocated for it, after a failure too.
    async fn write_extent_tree(
        &self,
        inode_no: u32,
        inode: &Inode,
        extents: &[ExtentLeaf],
        nodes: &mut Vec<u64>,
    ) -> Result<Vec<u8>, FsError> {
        const ROOT_LEN: usize = I_BLOCK_LEN * 4;
        let max = self.extent_block_max();
        let len = self.block_size();
        if extents.len() <= usize::from(ROOT_MAX) {
            return Ok(leaf_node(ROOT_LEN, ROOT_MAX, extents));
        }
        let mut children = Vec::new();
        for entries in extents.chunks(usize::from(max)) {
            let mut node = leaf_node(len, max, entries);
            children.push(ExtentIndex {
                logical: entries[0].logical,
                leaf: self
                    .add_tree_node(inode_no, inode, entries[0].physical, &mut node, nodes)
                    .await?,
            });
        }
        let mut depth = 1;
        while children.len() > usize::from(ROOT_MAX) {
            let mut parents = Vec::new();
            for entries in children.chunks(usize::from(max)) {
                let mut node = index_node(len, max, depth, entries);
                parents.push(ExtentIndex {
                    logical: entries[0].logical,
                    leaf: self
                        .add_tree_node(inode_no, inode, entries[0].leaf, &mut node, nodes)
                        .await?,
                });
            }
            children = parents;
            depth += 1;
        }
        Ok(index_node(ROOT_LEN, ROOT_MAX, depth, &children))
    }

    /// Give a node of a tree that nothing leads to yet a block near `goal`.
    async fn add_tree_node(
        &self,
        inode_no: u32,
        inode: &Inode,
        goal: u64,
        node: &mut [u8],
        nodes: &mut Vec<u64>,
    ) -> Result<u64, FsError> {
        let block = self.alloc_block_near(goal, Reserve::Keep).await?;
        nodes.push(block);
        self.write_extent_node(inode_no, inode, block, node).await?;
        // A large tree does not fit in one transaction.
        if self.journal_due() {
            self.journal_commit().await?;
        }
        Ok(block)
    }

    /// `ext4_ind_migrate`: only for a file whose blocks the twelve pointers in
    /// the inode can hold. The caller holds `inode_update_lock`.
    pub(crate) async fn migrate_to_block_map(
        &self,
        inode_no: u32,
        inode: &mut Inode,
    ) -> Result<(), FsError> {
        if !self.extent_mapped(inode) {
            return Err(FsError::InvalidData);
        }
        let mut block = [0u32; I_BLOCK_LEN];
        if self.superblock.total_blocks() > u64::from(u32::MAX) {
            return Err(FsError::OperationNotSupported);
        }
        match self.root_extents(inode_no, inode).await?.as_deref() {
            Some([]) => {}
            Some([extent])
                if !extent.is_uninitialized
                    && u64::from(extent.logical) + u64::from(extent.len) <= N_DIRECT as u64 =>
            {
                for at in 0..u32::from(extent.len) {
                    block[(extent.logical + at) as usize] = extent.physical as u32 + at;
                }
            }
            _ => return Err(FsError::OperationNotSupported),
        }
        let _entries = inode.is_dir().then(|| self.dir_change(inode_no));
        let _change = self.map_move(inode_no);
        inode.flags &= !I_FLAGS_EXTENTS;
        inode.block = block;
        self.write_inode(inode_no, inode).await
    }
}
