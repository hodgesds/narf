// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2006-2008 Nokia Corporation.
// Linux sources for portions of this file:
// - fs/ubifs/tnc.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/fs/ubifs/tnc.c
// - fs/ubifs/tnc_misc.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/fs/ubifs/tnc_misc.c
//   Original authors: Adrian Hunter, Artem Bityutskiy
// Modified for NARF (Rust rewrite). 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! The index ("tree node cache"): where on flash the node for each key
//! is.
//!
//! LINUX-GAP: Linux keeps the on-flash B+ tree and reads its index
//! nodes on demand (`znode`s, with a shrinker). A read-only mount here
//! reads every index node once at mount (`tnc_read_znode`'s checks on
//! each) and keeps the leaves in a sorted map, then applies the journal
//! on top. Memory grows with the number of nodes in the filesystem.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use narf_filesystem::FsError;

use crate::format::*;
use crate::scan::Media;

/// Where a leaf node is (`struct ubifs_zbranch` at level 0).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Leaf {
    pub lnum: u32,
    pub offs: u32,
    pub len: u32,
}

/// The node type a key's leaf must be (`key_type_to_node_type`).
pub fn leaf_type(key: &Key) -> u8 {
    match key.key_type() {
        UBIFS_INO_KEY => UBIFS_INO_NODE,
        UBIFS_DATA_KEY => UBIFS_DATA_NODE,
        UBIFS_DENT_KEY => UBIFS_DENT_NODE,
        _ => UBIFS_XENT_NODE,
    }
}

/// The index: each key's leaves. Only directory and extended-attribute
/// entries can have more than one (names whose hashes collide).
#[derive(Debug, Default)]
pub struct Tnc {
    pub map: BTreeMap<Key, Vec<Leaf>>,
}

impl Tnc {
    /// Read the on-flash index under the root branch the master node
    /// gives (`ubifs_load_znode` over the whole tree).
    pub fn load(media: &Media, root: Leaf, fanout: u32, main_first: u32) -> Result<Self, FsError> {
        let mut tnc = Tnc::default();
        // (branch, level the parent expects or `None` at the root,
        // smallest key the parent's branch allows)
        let mut stack: Vec<(Leaf, Option<u16>)> = Vec::new();
        stack.push((root, None));
        // Every node of the index, leaves included, has its own place in the
        // main area: one that names more bytes than that has names a node
        // twice, or loops. This also bounds the map.
        let main_bytes =
            u64::from(media.leb_cnt.saturating_sub(main_first)) * u64::from(media.leb_size);
        let mut named_bytes = u64::from(root.len).next_multiple_of(8);
        while let Some((br, want_level)) = stack.pop() {
            let node = media.read_node(UBIFS_IDX_NODE, br.len, br.lnum, br.offs)?;
            let child_cnt = u32::from(le16(&node, idx::CHILD_CNT));
            let level = le16(&node, idx::LEVEL);
            // `read_znode`'s checks.
            if child_cnt == 0 || child_cnt > fanout || level > 64 {
                return Err(FsError::InvalidData);
            }
            if let Some(w) = want_level {
                if level != w {
                    return Err(FsError::InvalidData);
                }
            }
            let bsz = UBIFS_BRANCH_SZ + UBIFS_SK_LEN;
            if UBIFS_IDX_NODE_SZ + bsz * child_cnt as usize > node.len() {
                return Err(FsError::InvalidData);
            }
            let mut prev: Option<Key> = None;
            for i in 0..child_cnt as usize {
                let b = &node[UBIFS_IDX_NODE_SZ + i * bsz..];
                let child = Leaf {
                    lnum: le32(b, 0),
                    offs: le32(b, 4),
                    len: le32(b, 8),
                };
                let key = Key::read(&b[12..20]);
                if child.lnum < main_first
                    || child.lnum >= media.leb_cnt
                    || child.offs & 7 != 0
                    || u64::from(child.offs) + u64::from(child.len) > u64::from(media.leb_size)
                {
                    return Err(FsError::InvalidData);
                }
                named_bytes += u64::from(child.len).next_multiple_of(8);
                if named_bytes > main_bytes {
                    return Err(FsError::InvalidData);
                }
                let kt = key.key_type();
                if kt > UBIFS_XENT_KEY {
                    return Err(FsError::InvalidData);
                }
                // Keys must not go down; equal keys are allowed only
                // for colliding names.
                if let Some(p) = prev {
                    if key < p || (key == p && !key.is_hash()) {
                        return Err(FsError::InvalidData);
                    }
                }
                prev = Some(key);
                if level == 0 {
                    let r = media.ranges[leaf_type(&key) as usize];
                    let (min, max) = if r.max_len == 0 {
                        (r.len, r.len)
                    } else {
                        (r.min_len, r.max_len)
                    };
                    if child.len < min || child.len > max {
                        return Err(FsError::InvalidData);
                    }
                    tnc.map.entry(key).or_default().push(child);
                } else {
                    stack.push((child, Some(level - 1)));
                }
            }
        }
        Ok(tnc)
    }

    /// `ubifs_tnc_add`: the one leaf of a non-hashed key.
    pub fn add(&mut self, key: Key, leaf: Leaf) {
        let v = self.map.entry(key).or_default();
        v.clear();
        v.push(leaf);
    }

    /// `ubifs_tnc_remove`.
    pub fn remove(&mut self, key: &Key) {
        self.map.remove(key);
    }

    /// `ubifs_tnc_remove_range`: every key in `[from, to]`.
    pub fn remove_range(&mut self, from: Key, to: Key) {
        if from > to {
            return;
        }
        let doomed: Vec<Key> = self.map.range(from..=to).map(|(k, _)| *k).collect();
        for k in doomed {
            self.map.remove(&k);
        }
    }

    /// The first leaf of `key`.
    pub fn lookup(&self, key: &Key) -> Option<Leaf> {
        self.map.get(key).and_then(|v| v.first().copied())
    }

    /// Every leaf of `key`.
    pub fn leaves(&self, key: &Key) -> &[Leaf] {
        self.map.get(key).map(Vec::as_slice).unwrap_or(&[])
    }
}
