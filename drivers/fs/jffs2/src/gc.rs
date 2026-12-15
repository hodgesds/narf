// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2001-2007 Red Hat, Inc.
// Linux sources for portions of this file:
// - fs/jffs2/gc.c (GPL-2.0-or-later, see fs/jffs2/LICENCE)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/fs/jffs2/gc.c
//   Original author: David Woodhouse
// Modified for NARF (Rust rewrite). 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! Garbage collection (`jffs2_garbage_collect_pass`).
//!
//! One pass empties one eraseblock: every node in it that is still
//! needed is copied to the block being written, then the block is erased
//! and gets a fresh cleanmarker. Nodes that are wholly in use are copied
//! byte for byte, keeping their version (`jffs2_garbage_collect_pristine`);
//! a data node only partly in use is rewritten with just its live ranges
//! and a new version (`jffs2_garbage_collect_dnode`). A deletion dirent
//! is dropped once no older dirent of that name survives elsewhere
//! (`jffs2_garbage_collect_deletion_dirent`).
//!
//! Linux runs passes from a kernel thread and from writers that run out
//! of space; NARF runs them only from writers (LINUX-GAP: no background
//! `jffs2_gcd_mtd` thread).

use alloc::vec::Vec;

use narf_filesystem::FsError;

use crate::compr;
use crate::format::*;
use crate::fs::*;

/// Every this many passes, collect a clean block so data that never
/// changes still moves (`jffs2_find_gc_block` does this by chance).
const WEAR_LEVEL_EVERY: u64 = 64;

impl Jffs2 {
    /// `jffs2_find_gc_block`.
    fn gc_victim(&mut self) -> Option<usize> {
        self.gc_passes += 1;
        let candidates = || {
            self.blocks
                .iter()
                .enumerate()
                .filter(|(b, blk)| blk.state == BlockState::InUse && Some(*b) != self.nextblock)
        };
        if self.gc_passes % WEAR_LEVEL_EVERY == 0 && self.free_block_count() >= 2 {
            let start = (self.gc_passes / WEAR_LEVEL_EVERY) as usize % self.blocks.len();
            let clean: Vec<usize> = candidates().map(|(b, _)| b).collect();
            if let Some(&b) = clean.iter().find(|&&b| b >= start).or(clean.first()) {
                return Some(b);
            }
        }
        candidates()
            .map(|(b, blk)| (blk.write_ptr - blk.used, b))
            .filter(|(dirt, _)| *dirt > 0)
            .max_by_key(|(dirt, b)| (*dirt, core::cmp::Reverse(*b)))
            .map(|(_, b)| b)
    }

    /// One pass: empty and erase one block.
    pub(crate) fn gc_pass(&mut self) -> Result<(), FsError> {
        let b = self.gc_victim().ok_or(FsError::NoSpace)?;
        let live: Vec<(u32, Raw)> = self.blocks[b]
            .nodes
            .iter()
            .filter(|(_, r)| r.live && r.kind != RawKind::Cleanmarker)
            .map(|(o, r)| (*o, *r))
            .collect();
        for (ofs, raw) in live {
            // An earlier move in this pass may already have released it.
            if !self.blocks[b].nodes.get(&ofs).is_some_and(|r| r.live) {
                continue;
            }
            match raw.kind {
                RawKind::Data => self.gc_data(ofs, raw)?,
                RawKind::Dirent => self.gc_dirent(ofs, raw)?,
                RawKind::Other => self.gc_pristine(ofs, raw)?,
                RawKind::Cleanmarker => {}
            }
        }
        if self.blocks[b].used > UNKNOWN_NODE_SIZE as u32 {
            // Something could not be moved; leave the block alone.
            return Err(FsError::Io(narf_block::BlockError::IOError));
        }
        // An erase failure files the block as bad, which still frees the
        // writer from it.
        let _ = self.erase_block(b);
        Ok(())
    }

    /// `jffs2_garbage_collect_pristine`: copy the node byte for byte.
    fn gc_pristine(&mut self, ofs: u32, raw: Raw) -> Result<(), FsError> {
        let mut bytes = alloc::vec![0u8; raw.len as usize];
        self.read_flash(ofs, &mut bytes)?;
        self.do_reserve(raw.len)?;
        let new = self.commit(&bytes, raw.kind, raw.owner)?;
        self.retarget_raw(ofs, new);
        Ok(())
    }

    fn gc_data(&mut self, ofs: u32, raw: Raw) -> Result<(), FsError> {
        let ino = raw.owner;
        let Some(inode) = self.inodes.get(&ino) else {
            self.obsolete_raw(ofs);
            return Ok(());
        };
        let Some(dn) = inode.dnodes.get(&ofs).copied() else {
            self.obsolete_raw(ofs);
            return Ok(());
        };
        let is_attrs = inode.attrs.is_some_and(|a| a.node == ofs);
        let ranges: Vec<(u32, u32)> = inode
            .frags
            .iter()
            .filter(|(_, f)| f.node == ofs)
            .map(|(&s, f)| (s, f.len))
            .collect();
        let covered: u64 = ranges.iter().map(|&(_, l)| u64::from(l)).sum();
        if is_attrs || covered == u64::from(dn.dsize) {
            return self.gc_pristine(ofs, raw);
        }
        // `jffs2_garbage_collect_dnode` / `_hole`: rewrite the live
        // ranges with the inode's current attributes.
        let data = if dn.compr == JFFS2_COMPR_ZERO {
            None
        } else {
            Some(self.node_data(ino, ofs)?)
        };
        for (start, len) in ranges {
            let mut done = 0u32;
            while done < len {
                let pos = start + done;
                self.do_reserve(RAW_INODE_SIZE as u32 + (len - done).min(128))?;
                let room = self.sector_size
                    - self.blocks[self.nextblock.ok_or(FsError::NoSpace)?].write_ptr
                    - RAW_INODE_SIZE as u32;
                let mut ri = self.raw_inode(ino);
                ri.offset = pos;
                let payload;
                match &data {
                    None => {
                        ri.compr = JFFS2_COMPR_ZERO;
                        ri.dsize = len - done;
                        payload = Vec::new();
                    }
                    Some(d) => {
                        let page_left = PAGE_SIZE - (pos % PAGE_SIZE);
                        let chunk = (len - done).min(room).min(self.max_chunk).min(page_left);
                        let src = (pos - dn.offset) as usize;
                        let (c, p, consumed) =
                            compr::compress(self.compr, &d[src..src + chunk as usize]);
                        ri.compr = c;
                        ri.dsize = consumed as u32;
                        payload = p;
                    }
                }
                ri.csize = payload.len() as u32;
                ri.data_crc = crc32(0, &payload);
                let bytes = ri.encode(&payload);
                let new = self.commit(&bytes, RawKind::Data, ino)?;
                self.apply_inode_node(new, &ri, payload.len() as u32);
                done += ri.dsize;
            }
        }
        Ok(())
    }

    fn gc_dirent(&mut self, ofs: u32, raw: Raw) -> Result<(), FsError> {
        let dir = raw.owner;
        let found = self.inodes.get(&dir).and_then(|d| {
            d.dents
                .iter()
                .find(|(_, e)| e.node == ofs)
                .map(|(n, e)| (n.clone(), *e))
        });
        let Some((name, dent)) = found else {
            self.obsolete_raw(ofs);
            return Ok(());
        };
        if dent.ino == 0 && !self.older_dirent_survives(dir, &name, ofs) {
            // "Deletion dirent \"%s\" not needed any more".
            if let Some(d) = self.inodes.get_mut(&dir) {
                d.dents.remove(&name);
            }
            self.obsolete_raw(ofs);
            return Ok(());
        }
        self.gc_pristine(ofs, raw)
    }

    /// Whether an obsolete dirent called `name` in `dir`, in a block other
    /// than `ofs`'s, still reads as a valid dirent on flash: if one does,
    /// a scan would bring it back without the deletion dirent.
    fn older_dirent_survives(&self, dir: u32, name: &[u8], ofs: u32) -> bool {
        let Some(d) = self.inodes.get(&dir) else {
            return false;
        };
        let here = self.block_of(ofs);
        let len = RAW_DIRENT_SIZE + name.len();
        let mut buf = alloc::vec![0u8; len];
        for &stale in &d.stale_dents {
            if self.block_of(stale) == here {
                continue;
            }
            if self.read_flash(stale, &mut buf).is_err() {
                // "Read error ... while checking for deletion dirent": be
                // safe and keep it.
                return true;
            }
            let hdr = NodeHeader::decode(&buf);
            if hdr.nodetype != JFFS2_NODETYPE_DIRENT {
                continue;
            }
            if let Some(rd) = RawDirent::decode(&buf, hdr.totlen) {
                if rd.pino == dir && rd.name == name {
                    return true;
                }
            }
        }
        false
    }
}
