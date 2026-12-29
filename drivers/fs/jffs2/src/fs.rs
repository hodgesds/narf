// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2001-2007 Red Hat, Inc.
// Linux sources for portions of this file:
// - fs/jffs2/nodelist.c (GPL-2.0-or-later, see fs/jffs2/LICENCE)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/fs/jffs2/nodelist.c
// - fs/jffs2/nodemgmt.c (GPL-2.0-or-later, see fs/jffs2/LICENCE)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/fs/jffs2/nodemgmt.c
// - fs/jffs2/read.c (GPL-2.0-or-later, see fs/jffs2/LICENCE)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/fs/jffs2/read.c
//   Original author: David Woodhouse
// Modified for NARF (Rust rewrite). 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! The in-memory filesystem (`struct jffs2_sb_info` and the inode
//! caches hanging off it).
//!
//! Linux keeps a raw node reference for every node on flash, an inode
//! cache per inode number, and builds a fragment tree when an inode is
//! read. NARF builds every inode at mount: each inode keeps its live
//! data nodes, the fragment map those nodes produce (file range to the
//! node whose data is current there), its directory entries, and the
//! attributes of its newest node. Each eraseblock keeps its live nodes
//! by offset, so garbage collection can walk a block and move what is
//! still needed.
//!
//! A node becomes obsolete when nothing references it any more: a data
//! node whose ranges were all overwritten or truncated away, a dirent
//! replaced by a newer one of the same name. Its space turns dirty and
//! its node type loses `JFFS2_NODE_ACCURATE` on flash, as
//! `jffs2_mark_node_obsolete` does on NOR. Obsolete dirents stay listed
//! until their block is erased: a deletion dirent may only be dropped
//! once no older dirent of the same name survives anywhere
//! (`jffs2_garbage_collect_deletion_dirent`).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use narf_drivers_storage_mtd::{MtdError, MtdInfo};
use narf_filesystem::FsError;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_map::TcbChunks;

use crate::compr::{self, ComprMode};
use crate::format::*;
use crate::scan::kill_inode;

/// State of one eraseblock (`jffs2_eraseblock` and the list it is on).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BlockState {
    /// Erased, with a cleanmarker (`free_list`).
    Free,
    /// Needs an erase before it can be written (`erase_pending_list`).
    ErasePending,
    /// Holds nodes (`clean_list`, `dirty_list`, `very_dirty_list`, or
    /// `nextblock`).
    InUse,
    /// Erase or cleanmarker write failed (`bad_list`).
    Bad,
}

/// What a raw node on flash is.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RawKind {
    Cleanmarker,
    /// An inode node; `owner` is its inode.
    Data,
    /// A dirent; `owner` is its parent directory.
    Dirent,
    /// A node NARF keeps but does not interpret (xattr, xref,
    /// `RWCOMPAT_COPY`); copied verbatim by garbage collection.
    Other,
}

/// `struct jffs2_raw_node_ref`.
#[derive(Copy, Clone, Debug)]
pub struct Raw {
    /// Padded length on flash.
    pub len: u32,
    pub kind: RawKind,
    pub owner: u32,
    /// `false` for an obsolete dirent kept until its block is erased.
    pub live: bool,
}

/// One `readdir` entry: `(name, ino, mode, version)`.
pub type ReaddirItem = (Vec<u8>, u32, u32, u32);

/// `struct jffs2_eraseblock`.
#[derive(Clone, Debug)]
pub struct Block {
    pub state: BlockState,
    /// Bytes from the block start that are written (the rest is free).
    pub write_ptr: u32,
    /// Bytes of live nodes.
    pub used: u32,
    /// Nodes by absolute flash offset.
    pub nodes: BTreeMap<u32, Raw>,
}

impl Block {
    fn empty(state: BlockState) -> Self {
        Self {
            state,
            write_ptr: 0,
            used: 0,
            nodes: BTreeMap::new(),
        }
    }
}

/// One live inode node (`struct jffs2_full_dnode`).
#[derive(Copy, Clone, Debug)]
pub struct DataNode {
    pub version: u32,
    pub offset: u32,
    pub dsize: u32,
    pub csize: u32,
    pub compr: u8,
    pub data_crc: u32,
    /// Fragments that point at this node.
    pub refs: u32,
}

/// Attributes from an inode's newest node.
#[derive(Copy, Clone, Debug, Default)]
pub struct Attrs {
    pub version: u32,
    /// Flash offset of the node they came from.
    pub node: u32,
    pub mode: u32,
    pub uid: u16,
    pub gid: u16,
    pub isize: u32,
    pub atime: u32,
    pub mtime: u32,
    pub ctime: u32,
}

/// `struct jffs2_node_frag`: a file range whose data is in `node`.
#[derive(Copy, Clone, Debug)]
pub struct Frag {
    pub len: u32,
    pub node: u32,
}

/// `struct jffs2_full_dirent`.
#[derive(Copy, Clone, Debug)]
pub struct Dent {
    /// Target inode, 0 for a deletion dirent.
    pub ino: u32,
    pub dtype: u8,
    pub version: u32,
    pub node: u32,
    pub mctime: u32,
}

/// `struct jffs2_inode_info` together with its `jffs2_inode_cache`.
#[derive(Clone, Debug, Default)]
pub struct Inode {
    pub ino: u32,
    pub highest_version: u32,
    /// `None` only for a root directory that has no node on flash yet.
    pub attrs: Option<Attrs>,
    pub dnodes: BTreeMap<u32, DataNode>,
    /// File offset to fragment; regular files only.
    pub frags: BTreeMap<u32, Frag>,
    /// Name to newest dirent (including deletion dirents).
    pub dents: BTreeMap<Vec<u8>, Dent>,
    /// Obsolete dirents of this directory still on flash.
    pub stale_dents: BTreeSet<u32>,
    /// Dirents that link to this inode (directories: 1 while linked). 0 is
    /// an inode that was removed while it is open ([`OpenInode`]), or the
    /// root.
    pub nlink: u32,
    /// Parent of a directory.
    pub parent: u32,
    /// (version, mctime) of the newest dirent written in this directory.
    pub mctime: (u32, u32),
}

impl Inode {
    pub(crate) fn new(ino: u32) -> Self {
        Self {
            ino,
            ..Self::default()
        }
    }

    pub fn mode(&self) -> u32 {
        match self.attrs {
            Some(a) => a.mode,
            // `jffs2_do_read_inode_internal`: a root with children but no
            // node of its own gets "S_IFDIR | S_IRUGO | S_IWUSR | S_IXUGO".
            None => S_IFDIR | 0o755,
        }
    }

    pub fn is_dir(&self) -> bool {
        self.mode() & S_IFMT == S_IFDIR
    }

    pub fn is_reg(&self) -> bool {
        self.mode() & S_IFMT == S_IFREG
    }

    /// Symlinks and device nodes keep their whole payload in the newest
    /// node (`f->metadata`), not in a fragment tree.
    pub fn has_inline_data(&self) -> bool {
        matches!(self.mode() & S_IFMT, S_IFLNK | S_IFCHR | S_IFBLK)
    }

    pub fn isize(&self) -> u32 {
        self.attrs.map_or(0, |a| a.isize)
    }
}

/// Held by whatever has an inode open. An inode that lost its last link while
/// something does goes when nothing does any more (`jffs2_evict_inode`).
#[derive(Debug)]
pub(crate) struct OpenInode {
    ino: u32,
    /// Its last link went.
    removed: AtomicBool,
    all: Arc<OpenInodes>,
}

impl Drop for OpenInode {
    /// Dropping cannot wait for the filesystem, so whoever locks it next
    /// deletes the inode ([`Jffs2::evict_removed`]).
    fn drop(&mut self) {
        if self.removed.load(Ordering::Acquire) {
            self.all.closed.lock().push(self.ino);
        }
    }
}

/// The inodes that something has open.
#[derive(Debug)]
pub(crate) struct OpenInodes {
    by_ino: IrqSafeSpinLock<BTreeMap<u32, Weak<OpenInode>>>,
    /// Those that were removed, and then closed.
    closed: IrqSafeSpinLock<TcbChunks<u32>>,
    /// How many were removed and are still there (`s_remove_count`).
    removed: AtomicUsize,
}

impl OpenInodes {
    fn new() -> Self {
        Self {
            by_ino: IrqSafeSpinLock::new(BTreeMap::new()),
            closed: IrqSafeSpinLock::new(TcbChunks::new()),
            removed: AtomicUsize::new(0),
        }
    }

    /// Open inode `ino`, which is there: the caller has the filesystem locked,
    /// or means the root.
    pub(crate) fn open(self: &Arc<Self>, ino: u32) -> Arc<OpenInode> {
        let mut by_ino = self.by_ino.lock();
        if let Some(open) = by_ino.get(&ino).and_then(Weak::upgrade) {
            return open;
        }
        if by_ino.len() >= 256 && by_ino.len().is_power_of_two() {
            by_ino.retain(|_, open| open.strong_count() != 0);
        }
        let open = Arc::new(OpenInode {
            ino,
            removed: AtomicBool::new(false),
            all: Arc::clone(self),
        });
        by_ino.insert(ino, Arc::downgrade(&open));
        open
    }

    /// Whether an inode that lost its last link is still there.
    pub(crate) fn any_removed(&self) -> bool {
        self.removed.load(Ordering::Acquire) != 0
    }
}

/// What `getattr` reports (`jffs2_iget`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Stat {
    pub ino: u32,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub nlink: u32,
    pub atime: u32,
    pub mtime: u32,
    pub ctime: u32,
    /// `(major, minor)` of a device node.
    pub rdev: (u32, u32),
}

/// Capacity, as `jffs2_statfs` sees it.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    pub flash_size: u64,
    pub free: u64,
    pub dirty: u64,
    pub used: u64,
    pub free_blocks: u32,
    pub bad_blocks: u32,
    /// `avail` before the page shift: dirty + free less the write reserve.
    pub avail: u64,
}

/// Mount-time options.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Options {
    pub read_only: bool,
    pub compr: ComprMode,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            read_only: false,
            compr: ComprMode::Priority,
        }
    }
}

/// How much free space a reservation may dip into
/// (`ALLOC_NORMAL` / `ALLOC_DELETION` / `ALLOC_GC`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Prio {
    Normal,
    Deletion,
    Gc,
}

/// `struct jffs2_sb_info`.
#[derive(Debug)]
pub struct Jffs2 {
    pub(crate) mtd: Arc<MtdInfo>,
    pub(crate) sector_size: u32,
    pub(crate) nr_blocks: u32,
    pub(crate) blocks: Vec<Block>,
    pub(crate) inodes: BTreeMap<u32, Inode>,
    pub(crate) highest_ino: u32,
    pub(crate) nextblock: Option<usize>,
    /// Where the search for the next free block starts, so new blocks are
    /// taken in rotation (Linux appends erased blocks to the free list's
    /// tail).
    pub(crate) next_free_hint: usize,
    pub(crate) read_only: bool,
    /// The medium can be written by this driver (NOR-like, writable).
    pub(crate) can_write: bool,
    pub(crate) compr: ComprMode,
    pub(crate) resv_blocks_write: u32,
    pub(crate) resv_blocks_deletion: u32,
    pub(crate) gc_passes: u64,
    /// Largest uncompressed payload of one node.
    pub(crate) max_chunk: u32,
    /// One decompressed node: (flash offset, data).
    pub(crate) cache: Option<(u32, Vec<u8>)>,
    pub(crate) open: Arc<OpenInodes>,
}

pub(crate) fn mtd_err(e: MtdError) -> FsError {
    match e {
        MtdError::ReadOnly => FsError::ReadOnly,
        MtdError::NoSpace => FsError::NoSpace,
        MtdError::NoDevice => FsError::NoDevice,
        _ => FsError::Io(narf_block::BlockError::IOError),
    }
}

pub(crate) fn eio() -> FsError {
    FsError::Io(narf_block::BlockError::IOError)
}

/// Most data one node expands to. Linux `kmalloc`s the whole node to read it
/// (`jffs2_read_dnode`), which fails with `-ENOMEM` above `KMALLOC_MAX_SIZE`,
/// 4 MiB with 4 KiB pages; what it writes is never more than a page.
const MAX_NODE_DATA: u32 = 4 << 20;

impl Jffs2 {
    /// A filesystem with every block in `state`, before a scan fills it.
    pub(crate) fn blank(mtd: Arc<MtdInfo>, opts: Options) -> Result<Self, FsError> {
        let sector_size = mtd.erasesize();
        let size = mtd.size();
        if sector_size < PAGE_SIZE || size < u64::from(sector_size) {
            return Err(FsError::InvalidData);
        }
        let nr_blocks = (size / u64::from(sector_size)) as u32;
        // `jffs2_do_mount_fs`: "Too few erase blocks (%d)".
        if nr_blocks < 5 {
            return Err(FsError::InvalidData);
        }
        if u64::from(nr_blocks) * u64::from(sector_size) > u64::from(u32::MAX) {
            return Err(FsError::InvalidData);
        }
        // NARF writes JFFS2 only where a node can be programmed in place
        // at any 4-byte offset and obsoleted by clearing one bit: NOR,
        // DataFlash-like and RAM devices. NAND needs the write buffer and
        // OOB cleanmarkers (`wbuf.c`), which are not ported.
        let can_write = mtd.is_writeable() && mtd.writesize() <= 1 && !mtd.mtd_type().is_nand();
        if !opts.read_only && !can_write {
            return Err(FsError::ReadOnly);
        }
        let flash_size = nr_blocks * sector_size;
        // `jffs2_calc_trigger_levels`.
        let resv_blocks_deletion = 2;
        let mut size = flash_size / 50;
        size += nr_blocks * 100;
        size += sector_size - 1;
        let resv_blocks_write = resv_blocks_deletion + size / sector_size;
        let max_chunk =
            PAGE_SIZE.min((sector_size - UNKNOWN_NODE_SIZE as u32 - RAW_INODE_SIZE as u32) & !3);
        Ok(Self {
            mtd,
            sector_size,
            nr_blocks,
            blocks: (0..nr_blocks)
                .map(|_| Block::empty(BlockState::ErasePending))
                .collect(),
            inodes: BTreeMap::new(),
            highest_ino: 1,
            nextblock: None,
            next_free_hint: 0,
            read_only: opts.read_only,
            can_write,
            compr: opts.compr,
            resv_blocks_write,
            resv_blocks_deletion,
            gc_passes: 0,
            max_chunk,
            cache: None,
            open: Arc::new(OpenInodes::new()),
        })
    }

    // ── Removed inodes ────────────────────────────────────────────

    /// The last link of `ino` went: delete it, now or when nothing has it open
    /// any more. A mount deletes one that is left then.
    pub(crate) fn remove_inode(&mut self, ino: u32) {
        let open = self.open.by_ino.lock().remove(&ino);
        let Some(open) = open.and_then(|open| open.upgrade()) else {
            kill_inode(self, ino);
            return;
        };
        self.open.removed.fetch_add(1, Ordering::AcqRel);
        open.removed.store(true, Ordering::Release);
        drop(open);
        self.evict_removed();
    }

    /// Delete the inodes that were removed and are not open any more. On a
    /// read-only mount they wait.
    pub(crate) fn evict_removed(&mut self) {
        if self.read_only {
            return;
        }
        let closed = core::mem::take(&mut *self.open.closed.lock());
        for ino in closed {
            kill_inode(self, ino);
            self.open.removed.fetch_sub(1, Ordering::AcqRel);
        }
    }

    /// Whether `ino` is a directory that was removed while it is open
    /// (`IS_DEADDIR`).
    pub(crate) fn is_dead_dir(&self, ino: u32) -> bool {
        ino != 1 && (self.inodes.get(&ino)).is_some_and(|i| i.is_dir() && i.nlink == 0)
    }

    pub(crate) fn block_of(&self, ofs: u32) -> usize {
        (ofs / self.sector_size) as usize
    }

    pub(crate) fn block_start(&self, b: usize) -> u32 {
        b as u32 * self.sector_size
    }

    pub(crate) fn read_flash(&self, ofs: u32, buf: &mut [u8]) -> Result<(), FsError> {
        // NOR has no ECC; a failed read is an I/O error. Corrupted data is
        // caught by the node CRCs instead.
        self.mtd
            .read(u64::from(ofs), buf)
            .map(|_| ())
            .map_err(mtd_err)
    }

    // ── Accounting ────────────────────────────────────────────────

    /// Blocks that can be opened for writing without GC
    /// (`nr_free_blocks + nr_erasing_blocks`).
    pub(crate) fn free_block_count(&self) -> u32 {
        self.blocks
            .iter()
            .filter(|b| matches!(b.state, BlockState::Free | BlockState::ErasePending))
            .count() as u32
    }

    /// Dirty bytes in blocks GC could collect.
    pub(crate) fn collectable_dirty(&self) -> u64 {
        self.blocks
            .iter()
            .enumerate()
            .filter(|(i, b)| b.state == BlockState::InUse && Some(*i) != self.nextblock)
            .map(|(_, b)| u64::from(b.write_ptr - b.used))
            .sum()
    }

    pub fn usage(&self) -> Usage {
        let mut u = Usage {
            flash_size: u64::from(self.nr_blocks) * u64::from(self.sector_size),
            ..Usage::default()
        };
        for b in &self.blocks {
            match b.state {
                BlockState::Bad => u.bad_blocks += 1,
                BlockState::ErasePending => {
                    u.free += u64::from(self.sector_size);
                    u.free_blocks += 1;
                }
                BlockState::Free | BlockState::InUse => {
                    if b.state == BlockState::Free {
                        u.free_blocks += 1;
                    }
                    u.used += u64::from(b.used);
                    u.dirty += u64::from(b.write_ptr - b.used);
                    u.free += u64::from(self.sector_size - b.write_ptr);
                }
            }
        }
        let resv = u64::from(self.resv_blocks_write) * u64::from(self.sector_size);
        u.avail = (u.dirty + u.free).saturating_sub(resv);
        u
    }

    // ── Raw node references ───────────────────────────────────────

    /// `jffs2_link_node_ref`: account a live node.
    pub(crate) fn link_raw(&mut self, ofs: u32, len: u32, kind: RawKind, owner: u32) {
        let b = self.block_of(ofs);
        let blk = &mut self.blocks[b];
        blk.used += len;
        blk.nodes.insert(
            ofs,
            Raw {
                len,
                kind,
                owner,
                live: true,
            },
        );
    }

    /// `jffs2_mark_node_obsolete`.
    pub(crate) fn obsolete_raw(&mut self, ofs: u32) {
        let b = self.block_of(ofs);
        let Some(raw) = self.blocks[b].nodes.get(&ofs).copied() else {
            return;
        };
        if !raw.live {
            return;
        }
        self.blocks[b].used -= raw.len;
        if self.cache.as_ref().is_some_and(|(o, _)| *o == ofs) {
            self.cache = None;
        }
        let nodetype = match raw.kind {
            RawKind::Dirent => {
                // Kept until the block is erased so a deletion dirent can
                // tell whether an older same-named dirent survives.
                if let Some(r) = self.blocks[b].nodes.get_mut(&ofs) {
                    r.live = false;
                }
                if let Some(dir) = self.inodes.get_mut(&raw.owner) {
                    dir.stale_dents.insert(ofs);
                }
                Some(JFFS2_NODETYPE_DIRENT)
            }
            RawKind::Data => {
                self.blocks[b].nodes.remove(&ofs);
                Some(JFFS2_NODETYPE_INODE)
            }
            RawKind::Cleanmarker | RawKind::Other => {
                self.blocks[b].nodes.remove(&ofs);
                None
            }
        };
        // On NOR the node type is overwritten with its ACCURATE bit
        // cleared, so a later scan skips the node outright.
        if let Some(t) = nodetype {
            if !self.read_only && self.can_write {
                let marked = t & !JFFS2_NODE_ACCURATE;
                let _ = self.mtd.write(u64::from(ofs) + 2, &marked.to_le_bytes());
            }
        }
    }

    /// Move a live raw reference after a verbatim copy.
    pub(crate) fn retarget_raw(&mut self, old: u32, new: u32) {
        let Some(raw) = self.blocks[self.block_of(old)].nodes.get(&old).copied() else {
            return;
        };
        match raw.kind {
            RawKind::Data => {
                if let Some(inode) = self.inodes.get_mut(&raw.owner) {
                    if let Some(dn) = inode.dnodes.remove(&old) {
                        inode.dnodes.insert(new, dn);
                    }
                    for f in inode.frags.values_mut() {
                        if f.node == old {
                            f.node = new;
                        }
                    }
                    if let Some(a) = inode.attrs.as_mut() {
                        if a.node == old {
                            a.node = new;
                        }
                    }
                }
            }
            RawKind::Dirent => {
                if let Some(dir) = self.inodes.get_mut(&raw.owner) {
                    for d in dir.dents.values_mut() {
                        if d.node == old {
                            d.node = new;
                        }
                    }
                }
            }
            RawKind::Cleanmarker | RawKind::Other => {}
        }
        self.obsolete_raw(old);
    }

    // ── Fragments (`nodelist.c`) ──────────────────────────────────

    /// `jffs2_add_full_dnode_to_inode`: make `[start, start+len)` of `ino`
    /// come from `node`. Returns the nodes that lost a fragment.
    pub(crate) fn insert_frag(&mut self, ino: u32, start: u32, len: u32, node: u32) {
        let Some(inode) = self.inodes.get_mut(&ino) else {
            return;
        };
        let end = start.saturating_add(len);
        let mut losers = Vec::new();
        cut_range(inode, start, end, &mut losers);
        // A length from the flash that would pass the end of the 32-bit file
        // space is cut to it, so `start + len` never overflows.
        let len = end - start;
        if len > 0 {
            inode.frags.insert(start, Frag { len, node });
            if let Some(dn) = inode.dnodes.get_mut(&node) {
                dn.refs += 1;
            }
        }
        self.release_nodes(ino, &losers);
    }

    /// `jffs2_truncate_fragtree`: drop everything at and past `size`.
    pub(crate) fn truncate_frags(&mut self, ino: u32, size: u32) {
        let Some(inode) = self.inodes.get_mut(&ino) else {
            return;
        };
        let mut losers = Vec::new();
        cut_range(inode, size, u32::MAX, &mut losers);
        self.release_nodes(ino, &losers);
    }

    /// Obsolete each node in `nodes` that no fragment and no attribute
    /// record needs any more.
    pub(crate) fn release_nodes(&mut self, ino: u32, nodes: &[u32]) {
        let mut dead = Vec::new();
        if let Some(inode) = self.inodes.get_mut(&ino) {
            let meta = inode.attrs.map(|a| a.node);
            for &n in nodes {
                if Some(n) == meta {
                    continue;
                }
                if inode.dnodes.get(&n).is_some_and(|d| d.refs == 0) {
                    inode.dnodes.remove(&n);
                    dead.push(n);
                }
            }
        }
        for n in dead {
            self.obsolete_raw(n);
        }
    }

    /// Install the attributes of a newly written (or newer) node and
    /// release the node that held them before.
    pub(crate) fn set_attrs(&mut self, ino: u32, attrs: Attrs) {
        let Some(inode) = self.inodes.get_mut(&ino) else {
            return;
        };
        let old = inode.attrs.replace(attrs).map(|a| a.node);
        if let Some(old) = old {
            if old != attrs.node {
                self.release_nodes(ino, &[old]);
            }
        }
    }

    pub(crate) fn bump_version(&mut self, ino: u32) -> u32 {
        let inode = self.inodes.entry(ino).or_insert_with(|| Inode::new(ino));
        inode.highest_version = inode.highest_version.wrapping_add(1);
        inode.highest_version
    }

    // ── Reading ───────────────────────────────────────────────────

    /// `jffs2_read_dnode`: the whole decompressed payload of a data node.
    pub(crate) fn node_data(&mut self, ino: u32, ofs: u32) -> Result<Vec<u8>, FsError> {
        if let Some((o, d)) = &self.cache {
            if *o == ofs {
                return Ok(d.clone());
            }
        }
        let dn = *self
            .inodes
            .get(&ino)
            .and_then(|i| i.dnodes.get(&ofs))
            .ok_or_else(eio)?;
        if dn.dsize > MAX_NODE_DATA {
            return Err(FsError::OutOfMemory);
        }
        let mut out = alloc::vec![0u8; dn.dsize as usize];
        if dn.compr != JFFS2_COMPR_ZERO {
            let mut raw = alloc::vec![0u8; dn.csize as usize];
            self.read_flash(ofs + RAW_INODE_SIZE as u32, &mut raw)?;
            if crc32(0, &raw) != dn.data_crc {
                return Err(eio());
            }
            compr::decompress(dn.compr, &raw, &mut out).map_err(|_| eio())?;
        }
        self.cache = Some((ofs, out.clone()));
        Ok(out)
    }

    /// `jffs2_read_inode_range`: copy file bytes at `offset` into `buf`,
    /// returning how many there were before end of file.
    pub fn read(&mut self, ino: u32, offset: u64, buf: &mut [u8]) -> Result<usize, FsError> {
        let inode = self.inodes.get(&ino).ok_or(FsError::NotFound)?;
        if inode.is_dir() {
            return Err(FsError::IsADirectory);
        }
        if inode.has_inline_data() {
            let data = self.inline_data(ino)?;
            let start = (offset as usize).min(data.len());
            let n = buf.len().min(data.len() - start);
            buf[..n].copy_from_slice(&data[start..start + n]);
            return Ok(n);
        }
        let size = u64::from(inode.isize());
        if offset >= size || buf.is_empty() {
            return Ok(0);
        }
        let n = buf.len().min((size - offset) as usize);
        let start = offset as u32;
        let end = start + n as u32;
        buf[..n].fill(0);
        let mut pieces = Vec::new();
        if let Some((&k, f)) = inode.frags.range(..=start).next_back() {
            if k + f.len > start {
                pieces.push((k, *f));
            }
        }
        for (&k, f) in inode.frags.range(start.saturating_add(1)..end) {
            pieces.push((k, *f));
        }
        for (k, f) in pieces {
            let Some(dn) = self.inodes[&ino].dnodes.get(&f.node).copied() else {
                return Err(eio());
            };
            let lo = k.max(start);
            let hi = (k + f.len).min(end);
            let src = (lo - dn.offset) as usize;
            let len = (hi - lo) as usize;
            if dn.compr == JFFS2_COMPR_ZERO {
                // A hole of any size: `buf` already reads as zeros.
                continue;
            }
            let data = self.node_data(ino, f.node)?;
            if src + len > data.len() {
                return Err(eio());
            }
            buf[(lo - start) as usize..(lo - start) as usize + len]
                .copy_from_slice(&data[src..src + len]);
        }
        Ok(n)
    }

    /// The payload of a symlink or device node.
    pub fn inline_data(&mut self, ino: u32) -> Result<Vec<u8>, FsError> {
        let node = self
            .inodes
            .get(&ino)
            .and_then(|i| i.attrs)
            .map(|a| a.node)
            .ok_or(FsError::NotFound)?;
        self.node_data(ino, node)
    }

    pub fn stat(&mut self, ino: u32) -> Option<Stat> {
        let inode = self.inodes.get(&ino)?;
        let a = inode.attrs.unwrap_or_default();
        let mode = inode.mode();
        let (mut mtime, mut ctime) = (a.mtime, a.ctime);
        let nlink = if inode.is_dir() {
            // `jffs2_iget`: 2, plus one per subdirectory, plus one more
            // for the root "for some reason".
            // "The times in the latest_node are actually older than mctime
            // in the latest dirent. Cheat."
            if inode.mctime.0 > a.version || inode.attrs.is_none() {
                mtime = inode.mctime.1;
                ctime = inode.mctime.1;
            }
            let subdirs = inode
                .dents
                .values()
                .filter(|d| d.ino != 0 && d.dtype == DT_DIR)
                .count() as u32;
            if self.is_dead_dir(ino) {
                0
            } else {
                2 + subdirs + u32::from(ino == 1)
            }
        } else {
            inode.nlink
        };
        let size = if inode.has_inline_data() {
            u64::from(inode.dnodes.get(&a.node).map_or(0, |d| d.dsize))
        } else if inode.is_reg() {
            u64::from(a.isize)
        } else {
            0
        };
        let is_dev = matches!(mode & S_IFMT, S_IFCHR | S_IFBLK);
        let mut st = Stat {
            ino,
            mode,
            uid: u32::from(a.uid),
            gid: u32::from(a.gid),
            size,
            nlink,
            atime: a.atime,
            mtime,
            ctime,
            rdev: (0, 0),
        };
        if is_dev {
            st.size = 0;
            if let Ok(d) = self.inline_data(ino) {
                st.rdev = decode_dev(&d);
            }
        }
        Some(st)
    }

    /// `jffs2_lookup`: the inode and dirent type of `name` in `dir`.
    pub fn lookup(&self, dir: u32, name: &[u8]) -> Option<(u32, u8)> {
        let d = self.inodes.get(&dir)?.dents.get(name)?;
        (d.ino != 0 && self.inodes.contains_key(&d.ino)).then_some((d.ino, d.dtype))
    }

    /// `jffs2_readdir`: the live entries of `dir` as
    /// `(name, ino, mode, version)`, oldest first. A version names an
    /// entry for good (renaming or relinking a name writes a new one), so
    /// it serves as the `readdir` position; Linux counts list entries
    /// instead, which shifts when an entry is removed mid-listing.
    pub fn readdir(&self, dir: u32) -> Option<Vec<ReaddirItem>> {
        if self.is_dead_dir(dir) {
            return None;
        }
        let inode = self.inodes.get(&dir)?;
        let mut out: Vec<_> = inode
            .dents
            .iter()
            .filter(|(_, d)| d.ino != 0)
            .filter_map(|(n, d)| {
                Some((n.clone(), d.ino, self.inodes.get(&d.ino)?.mode(), d.version))
            })
            .collect();
        out.sort_by_key(|e| e.3);
        Some(out)
    }

    /// Parent of a directory (`..`).
    pub fn parent(&self, dir: u32) -> u32 {
        match self.inodes.get(&dir) {
            Some(i) if i.parent != 0 => i.parent,
            _ => 1,
        }
    }
}

/// Remove `[start, end)` from the fragment map, keeping the parts of
/// overlapping fragments outside it. Pushes each node that lost a
/// fragment to `losers`.
fn cut_range(inode: &mut Inode, start: u32, end: u32, losers: &mut Vec<u32>) {
    if start >= end {
        return;
    }
    let mut hits = Vec::new();
    for (&k, f) in inode.frags.range(..end).rev() {
        if k.saturating_add(f.len) <= start {
            break;
        }
        hits.push((k, *f));
    }
    for (k, f) in hits {
        inode.frags.remove(&k);
        let fend = k + f.len;
        let mut pieces = 0;
        if k < start {
            inode.frags.insert(
                k,
                Frag {
                    len: start - k,
                    node: f.node,
                },
            );
            pieces += 1;
        }
        if fend > end {
            inode.frags.insert(
                end,
                Frag {
                    len: fend - end,
                    node: f.node,
                },
            );
            pieces += 1;
        }
        if let Some(dn) = inode.dnodes.get_mut(&f.node) {
            dn.refs = dn.refs + pieces - 1;
        }
        if pieces == 0 {
            losers.push(f.node);
        }
    }
}
