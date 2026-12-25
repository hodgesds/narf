// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2001-2007 Red Hat, Inc.
// Linux sources for portions of this file:
// - fs/jffs2/nodemgmt.c (GPL-2.0-or-later, see fs/jffs2/LICENCE)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/fs/jffs2/nodemgmt.c
// - fs/jffs2/write.c (GPL-2.0-or-later, see fs/jffs2/LICENCE)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/fs/jffs2/write.c
// - fs/jffs2/dir.c (GPL-2.0-or-later, see fs/jffs2/LICENCE)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/fs/jffs2/dir.c
// - fs/jffs2/fs.c (GPL-2.0-or-later, see fs/jffs2/LICENCE)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/fs/jffs2/fs.c
//   Original author: David Woodhouse
// Modified for NARF (Rust rewrite). 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! Writing: space reservation, node writes, file data and the namespace
//! operations.
//!
//! Every change is a new node with a higher version than the nodes it
//! replaces, written before anything that depends on it, so a power cut
//! leaves either the old or the new state on flash. Space is reserved
//! before a version is taken, because reserving may run garbage
//! collection, and collection gives the nodes it rewrites new versions.

use alloc::vec::Vec;

use narf_filesystem::FsError;

use crate::compr;
use crate::format::*;
use crate::fs::*;
use crate::scan::kill_inode;

/// `JFFS2_MIN_DATA_LEN`: do not start a data node with less room.
const MIN_DATA_LEN: u32 = 128;

/// `JFFS2_NOW()`, in seconds.
pub(crate) fn now() -> u32 {
    narf_time::now_wall().secs as u32
}

/// Attribute changes (`struct iattr`).
#[derive(Copy, Clone, Debug, Default)]
pub struct SetAttr {
    pub perms: Option<u32>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub size: Option<u64>,
    pub atime: Option<u32>,
    pub mtime: Option<u32>,
}

/// What a new inode holds besides its attributes.
#[derive(Copy, Clone, Debug)]
pub enum NewKind<'a> {
    File,
    Dir,
    Symlink(&'a [u8]),
    /// A device, FIFO or socket: the full mode type and, for a device,
    /// `(major, minor)`.
    Special(u32, (u32, u32)),
}

/// An id as a node holds it. One that needs more than 16 bits is refused:
/// cut, it would name another user or group.
fn disk_id(id: u32) -> Result<u16, FsError> {
    u16::try_from(id).map_err(|_| FsError::Overflow)
}

impl Jffs2 {
    fn check_rw(&self) -> Result<(), FsError> {
        if self.read_only {
            Err(FsError::ReadOnly)
        } else {
            Ok(())
        }
    }

    /// Free space left in the block writes go to.
    fn room(&self) -> u32 {
        self.nextblock
            .map_or(0, |b| self.sector_size - self.blocks[b].write_ptr)
    }

    // ── Space (`nodemgmt.c`) ──────────────────────────────────────

    /// `jffs2_reserve_space`: make sure `len` bytes can be written,
    /// collecting garbage first unless that would eat into the blocks
    /// kept back for deletions and for collection itself.
    pub(crate) fn reserve(&mut self, len: u32, prio: Prio) -> Result<(), FsError> {
        let len = pad(len);
        if len > self.sector_size - UNKNOWN_NODE_SIZE as u32 {
            return Err(FsError::InvalidData);
        }
        if prio != Prio::Gc {
            let needed = match prio {
                Prio::Deletion => self.resv_blocks_deletion,
                _ => self.resv_blocks_write,
            };
            // `c->nospc_dirty_size`.
            let nospc_dirty = u64::from(self.sector_size)
                + u64::from(self.nr_blocks) * u64::from(self.sector_size) / 100;
            let mut passes = 0;
            while self.free_block_count() < needed {
                let deletion_ok =
                    prio == Prio::Deletion && self.free_block_count() >= self.resv_blocks_deletion;
                let dirty = self.collectable_dirty();
                let avail =
                    dirty + u64::from(self.free_block_count()) * u64::from(self.sector_size);
                if dirty < nospc_dirty || avail / u64::from(self.sector_size) <= u64::from(needed) {
                    if deletion_ok {
                        break;
                    }
                    return Err(FsError::NoSpace);
                }
                passes += 1;
                if passes > 2 * self.nr_blocks || self.gc_pass().is_err() {
                    if deletion_ok {
                        break;
                    }
                    return Err(FsError::NoSpace);
                }
            }
        }
        self.do_reserve(len)
    }

    /// `jffs2_do_reserve_space`: room for `len` in the current block, or
    /// open the next one. Never collects garbage.
    pub(crate) fn do_reserve(&mut self, len: u32) -> Result<(), FsError> {
        let len = pad(len);
        if self.room() >= len {
            return Ok(());
        }
        if let Some(b) = self.nextblock.take() {
            // "Skip the end of this block and file it as having some dirty
            // space".
            self.blocks[b].write_ptr = self.sector_size;
        }
        let b = self.open_block()?;
        self.nextblock = Some(b);
        if self.room() < len {
            return Err(FsError::NoSpace);
        }
        Ok(())
    }

    /// `jffs2_find_nextblock`: a free block, erasing one first if none is
    /// ready. Blocks are taken in rotation so wear spreads.
    fn open_block(&mut self) -> Result<usize, FsError> {
        let n = self.blocks.len();
        for want in [BlockState::Free, BlockState::ErasePending] {
            for i in 0..n {
                let b = (self.next_free_hint + i) % n;
                if self.blocks[b].state != want {
                    continue;
                }
                if want == BlockState::ErasePending && self.erase_block(b).is_err() {
                    continue;
                }
                if self.blocks[b].state != BlockState::Free {
                    continue;
                }
                self.blocks[b].state = BlockState::InUse;
                self.next_free_hint = (b + 1) % n;
                return Ok(b);
            }
        }
        Err(FsError::NoSpace)
    }

    /// `jffs2_erase_block` and `jffs2_mark_erased_block`: erase, write
    /// the cleanmarker, and file the block as free. A failure files it as
    /// bad.
    pub(crate) fn erase_block(&mut self, b: usize) -> Result<(), FsError> {
        let start = self.block_start(b);
        let old = core::mem::take(&mut self.blocks[b].nodes);
        for (ofs, raw) in &old {
            if raw.kind == RawKind::Dirent {
                if let Some(dir) = self.inodes.get_mut(&raw.owner) {
                    dir.stale_dents.remove(ofs);
                }
            }
        }
        if self
            .cache
            .as_ref()
            .is_some_and(|(o, _)| self.block_of(*o) == b)
        {
            self.cache = None;
        }
        self.blocks[b].used = 0;
        self.blocks[b].write_ptr = 0;
        let res = self
            .mtd
            .erase(u64::from(start), u64::from(self.sector_size))
            .map_err(mtd_err)
            .and_then(|()| {
                self.mtd
                    .write(u64::from(start), &cleanmarker())
                    .map(|_| ())
                    .map_err(mtd_err)
            });
        match res {
            Ok(()) => {
                self.blocks[b].state = BlockState::Free;
                self.blocks[b].write_ptr = UNKNOWN_NODE_SIZE as u32;
                self.link_raw(start, UNKNOWN_NODE_SIZE as u32, RawKind::Cleanmarker, 0);
                Ok(())
            }
            Err(e) => {
                // "Erase at 0x%08x failed... Refiling" / the cleanmarker
                // write failed: `jffs2_erase_failed` files it as bad.
                self.blocks[b].state = BlockState::Bad;
                Err(e)
            }
        }
    }

    /// Write a reserved node at the current block, retrying once in fresh
    /// space after a write error (`jffs2_write_dnode`'s retry, which uses
    /// `jffs2_reserve_space_gc` so no collection runs in between).
    /// Returns the node's flash offset.
    pub(crate) fn commit(
        &mut self,
        bytes: &[u8],
        kind: RawKind,
        owner: u32,
    ) -> Result<u32, FsError> {
        let len = bytes.len() as u32;
        let mut retried = false;
        loop {
            self.do_reserve(len)?;
            let b = self.nextblock.ok_or(FsError::NoSpace)?;
            let ofs = self.block_start(b) + self.blocks[b].write_ptr;
            // The space is used either way; on failure it is dirt.
            self.blocks[b].write_ptr += len;
            match self.mtd.write(u64::from(ofs), bytes) {
                Ok(_) => {
                    self.link_raw(ofs, len, kind, owner);
                    return Ok(ofs);
                }
                Err(e) if retried => return Err(mtd_err(e)),
                Err(_) => {
                    // "Error writing node... Not marking the space at
                    // 0x%08x as dirty because the flash driver returned
                    // retlen zero": NARF files it dirty and moves on.
                    retried = true;
                    if let Some(b) = self.nextblock.take() {
                        self.blocks[b].write_ptr = self.sector_size;
                    }
                }
            }
        }
    }

    /// The `jffs2_raw_inode` for `ino` as it is now, with a new version.
    pub(crate) fn raw_inode(&mut self, ino: u32) -> RawInode {
        let a = self
            .inodes
            .get(&ino)
            .and_then(|i| i.attrs)
            .unwrap_or(Attrs {
                mode: S_IFDIR | 0o755,
                ..Attrs::default()
            });
        RawInode {
            ino,
            version: self.bump_version(ino),
            mode: a.mode,
            uid: a.uid,
            gid: a.gid,
            isize: a.isize,
            atime: a.atime,
            mtime: a.mtime,
            ctime: a.ctime,
            ..RawInode::default()
        }
    }

    /// Account a written inode node: it becomes the inode's attribute
    /// node, and its data (if any) is laid over the file.
    pub(crate) fn apply_inode_node(&mut self, ofs: u32, ri: &RawInode, data_len: u32) {
        let reg;
        {
            let Some(inode) = self.inodes.get_mut(&ri.ino) else {
                return;
            };
            inode.dnodes.insert(
                ofs,
                DataNode {
                    version: ri.version,
                    offset: ri.offset,
                    dsize: ri.dsize,
                    csize: data_len,
                    compr: ri.compr,
                    data_crc: ri.data_crc,
                    refs: 0,
                },
            );
            reg = ri.mode & S_IFMT == S_IFREG;
        }
        self.set_attrs(
            ri.ino,
            Attrs {
                version: ri.version,
                node: ofs,
                mode: ri.mode,
                uid: ri.uid,
                gid: ri.gid,
                isize: ri.isize,
                atime: ri.atime,
                mtime: ri.mtime,
                ctime: ri.ctime,
            },
        );
        if reg {
            if ri.dsize > 0 {
                self.insert_frag(ri.ino, ri.offset, ri.dsize, ofs);
            }
            self.truncate_frags(ri.ino, ri.isize);
        }
    }

    /// Encode, write and account an inode node.
    fn put_inode_node(&mut self, mut ri: RawInode, data: &[u8]) -> Result<u32, FsError> {
        ri.csize = data.len() as u32;
        ri.data_crc = crc32(0, data);
        let bytes = ri.encode(data);
        let ofs = self.commit(&bytes, RawKind::Data, ri.ino)?;
        self.apply_inode_node(ofs, &ri, data.len() as u32);
        Ok(ofs)
    }

    // ── File data (`jffs2_write_inode_range`) ─────────────────────

    /// Write `data` at `offset` of regular file `ino`. Returns the bytes
    /// written, which is less than asked only when space ran out after
    /// some were.
    pub fn write(&mut self, ino: u32, offset: u64, data: &[u8]) -> Result<usize, FsError> {
        self.check_rw()?;
        let inode = self.inodes.get(&ino).ok_or(FsError::NotFound)?;
        if inode.is_dir() {
            return Err(FsError::IsADirectory);
        }
        if !inode.is_reg() {
            return Err(FsError::InvalidPath);
        }
        let end = offset
            .checked_add(data.len() as u64)
            .filter(|&e| e <= u64::from(u32::MAX))
            .ok_or(FsError::FileTooLarge)?;
        if data.is_empty() {
            return Ok(0);
        }
        let isize = u64::from(inode.isize());
        if offset > isize {
            // `jffs2_write_begin`: "Make new hole frag from old EOF to new
            // page", so nothing cut by an earlier truncate reappears.
            self.write_hole(ino, isize as u32, offset as u32)?;
        }
        let mut done = 0usize;
        while (offset as usize + done) < end as usize {
            let pos = offset as u32 + done as u32;
            let remaining = data.len() - done;
            let want = (remaining as u32).min(MIN_DATA_LEN);
            if let Err(e) = self.reserve(RAW_INODE_SIZE as u32 + want, Prio::Normal) {
                return if done > 0 { Ok(done) } else { Err(e) };
            }
            let room = self.room() - RAW_INODE_SIZE as u32;
            let page_left = PAGE_SIZE - (pos % PAGE_SIZE);
            let chunk = (remaining as u32)
                .min(room)
                .min(self.max_chunk)
                .min(page_left) as usize;
            let input = &data[done..done + chunk];
            let (compr, payload, consumed) = compr::compress(self.compr, input);
            let t = now();
            let mut ri = self.raw_inode(ino);
            ri.isize = ri.isize.max(pos + consumed as u32);
            ri.mtime = t;
            ri.ctime = t;
            ri.offset = pos;
            ri.dsize = consumed as u32;
            ri.compr = compr;
            if let Err(e) = self.put_inode_node(ri, &payload) {
                return if done > 0 { Ok(done) } else { Err(e) };
            }
            done += consumed;
        }
        Ok(done)
    }

    /// A `JFFS2_COMPR_ZERO` node making `[from, to)` read as zeros and
    /// the file `to` bytes long.
    fn write_hole(&mut self, ino: u32, from: u32, to: u32) -> Result<(), FsError> {
        self.reserve(RAW_INODE_SIZE as u32, Prio::Normal)?;
        let t = now();
        let mut ri = self.raw_inode(ino);
        ri.isize = to;
        ri.mtime = t;
        ri.ctime = t;
        ri.offset = from;
        ri.dsize = to - from;
        ri.compr = JFFS2_COMPR_ZERO;
        self.put_inode_node(ri, &[])?;
        Ok(())
    }

    /// `jffs2_do_setattr`.
    pub fn setattr(&mut self, ino: u32, attr: SetAttr) -> Result<(), FsError> {
        self.check_rw()?;
        let uid = attr.uid.map(disk_id).transpose()?;
        let gid = attr.gid.map(disk_id).transpose()?;
        let inode = self.inodes.get(&ino).ok_or(FsError::NotFound)?;
        let mode = inode.mode();
        let old_size = inode.isize();
        if let Some(size) = attr.size {
            if mode & S_IFMT == S_IFDIR {
                return Err(FsError::IsADirectory);
            }
            if mode & S_IFMT != S_IFREG {
                return Err(FsError::InvalidPath);
            }
            if size > u64::from(u32::MAX) {
                return Err(FsError::FileTooLarge);
            }
        }
        // Symlinks and devices carry their payload in every node.
        let mdata = if inode.has_inline_data() {
            self.inline_data(ino)?
        } else {
            Vec::new()
        };
        self.reserve(RAW_INODE_SIZE as u32 + mdata.len() as u32, Prio::Normal)?;
        let t = now();
        let mut ri = self.raw_inode(ino);
        if let Some(p) = attr.perms {
            ri.mode = (mode & S_IFMT) | (p & 0o7777);
        }
        if let Some(u) = uid {
            ri.uid = u;
        }
        if let Some(g) = gid {
            ri.gid = g;
        }
        if let Some(a) = attr.atime {
            ri.atime = a;
        }
        if let Some(m) = attr.mtime {
            ri.mtime = m;
        }
        ri.ctime = t;
        ri.compr = JFFS2_COMPR_NONE;
        ri.dsize = mdata.len() as u32;
        if let Some(size) = attr.size {
            let size = size as u32;
            ri.isize = size;
            if size > old_size {
                // "It's an extension. Make it a hole node".
                ri.compr = JFFS2_COMPR_ZERO;
                ri.offset = old_size;
                ri.dsize = size - old_size;
                if attr.mtime.is_none() {
                    ri.mtime = t;
                }
            } else if size < old_size && attr.mtime.is_none() {
                ri.mtime = t;
            }
        }
        self.put_inode_node(ri, &mdata)?;
        Ok(())
    }

    /// Truncate or extend regular file `ino`.
    pub fn truncate(&mut self, ino: u32, size: u64) -> Result<(), FsError> {
        self.setattr(
            ino,
            SetAttr {
                size: Some(size),
                ..SetAttr::default()
            },
        )
    }

    // ── Namespace (`dir.c`, `write.c`) ────────────────────────────

    fn check_name(name: &[u8]) -> Result<(), FsError> {
        if name.is_empty()
            || name == b"."
            || name == b".."
            || name.contains(&b'/')
            || name.contains(&0)
        {
            return Err(FsError::InvalidPath);
        }
        if name.len() > JFFS2_MAX_NAME_LEN {
            return Err(FsError::NameTooLong);
        }
        Ok(())
    }

    fn dir_mut(&mut self, dir: u32) -> Result<&mut Inode, FsError> {
        match self.inodes.get_mut(&dir) {
            Some(i) if i.is_dir() => Ok(i),
            Some(_) => Err(FsError::InvalidPath),
            None => Err(FsError::NotFound),
        }
    }

    /// `jffs2_write_dirent` plus `jffs2_add_fd_to_list`: point `name` in
    /// `dir` at `ino` (0 deletes it). Returns the inode the name pointed
    /// at before, if any.
    fn put_dirent(
        &mut self,
        dir: u32,
        name: &[u8],
        ino: u32,
        dtype: u8,
        prio: Prio,
    ) -> Result<Option<u32>, FsError> {
        self.reserve((RAW_DIRENT_SIZE + name.len()) as u32, prio)?;
        let version = self.bump_version(dir);
        let t = now();
        let rd = RawDirent {
            pino: dir,
            version,
            ino,
            mctime: t,
            dtype,
            name: name.to_vec(),
        };
        let ofs = self.commit(&rd.encode(), RawKind::Dirent, dir)?;
        let old = {
            let d = self.dir_mut(dir)?;
            d.mctime = (version, t);
            d.dents.insert(
                name.to_vec(),
                Dent {
                    ino,
                    dtype,
                    version,
                    node: ofs,
                    mctime: t,
                },
            )
        };
        let prev = old.map(|o| {
            self.obsolete_raw(o.node);
            o.ino
        });
        Ok(prev.filter(|&i| i != 0))
    }

    /// `jffs2_do_create` / `jffs2_mkdir` / `jffs2_symlink` /
    /// `jffs2_mknod`: write the new inode's node, then its dirent.
    pub fn create(
        &mut self,
        dir: u32,
        name: &[u8],
        kind: NewKind<'_>,
        perms: u32,
        uid: u32,
        gid: u32,
    ) -> Result<u32, FsError> {
        self.check_rw()?;
        Self::check_name(name)?;
        self.dir_mut(dir)?;
        if self.lookup(dir, name).is_some() {
            return Err(FsError::AlreadyExists);
        }
        let (uid, gid) = (disk_id(uid)?, disk_id(gid)?);
        let (mode, data): (u32, Vec<u8>) = match kind {
            NewKind::File => (S_IFREG, Vec::new()),
            NewKind::Dir => (S_IFDIR, Vec::new()),
            NewKind::Symlink(t) => {
                // `jffs2_symlink`: "FIXME: If you care. We'd need to use
                // frags for the target if it grows much more than this".
                if t.is_empty() || t.len() > 254 {
                    return Err(FsError::NameTooLong);
                }
                (S_IFLNK, t.to_vec())
            }
            NewKind::Special(m, (maj, min)) => {
                let m = m & S_IFMT;
                let d = if matches!(m, S_IFCHR | S_IFBLK) {
                    new_encode_dev(maj, min).to_le_bytes().to_vec()
                } else {
                    Vec::new()
                };
                (m, d)
            }
        };
        self.reserve(RAW_INODE_SIZE as u32 + data.len() as u32, Prio::Normal)?;
        let ino = self.highest_ino.checked_add(1).ok_or(FsError::NoSpace)?;
        self.highest_ino = ino;
        let mut inode = Inode::new(ino);
        inode.nlink = 1;
        inode.parent = dir;
        self.inodes.insert(ino, inode);
        let t = now();
        let mut ri = self.raw_inode(ino);
        ri.mode = mode | (perms & 0o7777);
        ri.uid = uid;
        ri.gid = gid;
        ri.isize = data.len() as u32;
        ri.atime = t;
        ri.mtime = t;
        ri.ctime = t;
        ri.dsize = data.len() as u32;
        ri.compr = JFFS2_COMPR_NONE;
        if let Err(e) = self.put_inode_node(ri, &data) {
            self.inodes.remove(&ino);
            return Err(e);
        }
        let dtype = mode_to_dtype(mode);
        if let Err(e) = self.put_dirent(dir, name, ino, dtype, Prio::Normal) {
            // The inode's node is on flash with no link; the next mount
            // deletes it, as Linux's does.
            kill_inode(self, ino);
            return Err(e);
        }
        Ok(ino)
    }

    /// `jffs2_link`.
    pub fn link(&mut self, dir: u32, name: &[u8], ino: u32) -> Result<(), FsError> {
        self.check_rw()?;
        Self::check_name(name)?;
        self.dir_mut(dir)?;
        let target = self.inodes.get(&ino).ok_or(FsError::NotFound)?;
        if target.is_dir() {
            return Err(FsError::OperationNotPermitted);
        }
        let dtype = mode_to_dtype(target.mode());
        if self.lookup(dir, name).is_some() {
            return Err(FsError::AlreadyExists);
        }
        self.put_dirent(dir, name, ino, dtype, Prio::Normal)?;
        if let Some(i) = self.inodes.get_mut(&ino) {
            i.nlink += 1;
        }
        Ok(())
    }

    /// Drop one link to `ino`, deleting the inode with its last link.
    /// LINUX-GAP: Linux keeps an unlinked inode until its last opener
    /// closes it; NARF deletes it now.
    fn drop_link(&mut self, ino: u32) {
        let dead = match self.inodes.get_mut(&ino) {
            Some(i) if i.is_dir() => true,
            Some(i) => {
                i.nlink = i.nlink.saturating_sub(1);
                i.nlink == 0
            }
            None => false,
        };
        if dead {
            kill_inode(self, ino);
        }
    }

    /// `jffs2_unlink` / `jffs2_rmdir` (`jffs2_do_unlink`).
    pub fn unlink(&mut self, dir: u32, name: &[u8], want_dir: bool) -> Result<(), FsError> {
        self.check_rw()?;
        self.dir_mut(dir)?;
        let (ino, _) = self.lookup(dir, name).ok_or(FsError::NotFound)?;
        let target = &self.inodes[&ino];
        match (want_dir, target.is_dir()) {
            (false, true) => return Err(FsError::IsADirectory),
            (true, false) => return Err(FsError::InvalidPath),
            (true, true) if target.dents.values().any(|d| d.ino != 0) => return Err(FsError::Busy),
            _ => {}
        }
        self.put_dirent(dir, name, 0, DT_UNKNOWN, Prio::Deletion)?;
        self.drop_link(ino);
        Ok(())
    }

    /// `jffs2_rename`: link the new name, then delete the old one.
    pub fn rename(
        &mut self,
        odir: u32,
        oname: &[u8],
        ndir: u32,
        nname: &[u8],
        noreplace: bool,
    ) -> Result<(), FsError> {
        self.check_rw()?;
        Self::check_name(nname)?;
        self.dir_mut(odir)?;
        self.dir_mut(ndir)?;
        let (ino, _) = self.lookup(odir, oname).ok_or(FsError::NotFound)?;
        if odir == ndir && oname == nname {
            return Ok(());
        }
        let src_dir = self.inodes[&ino].is_dir();
        if src_dir {
            // A directory may not move below itself.
            let mut p = ndir;
            loop {
                if p == ino {
                    return Err(FsError::InvalidPath);
                }
                if p == 1 {
                    break;
                }
                let next = self.parent(p);
                if next == p {
                    break;
                }
                p = next;
            }
        }
        if let Some((victim, _)) = self.lookup(ndir, nname) {
            if noreplace {
                return Err(FsError::AlreadyExists);
            }
            if victim == ino {
                // Two links to one file: POSIX says do nothing.
                return Ok(());
            }
            let v = &self.inodes[&victim];
            match (src_dir, v.is_dir()) {
                (true, false) => return Err(FsError::InvalidPath),
                (false, true) => return Err(FsError::IsADirectory),
                (true, true) if v.dents.values().any(|d| d.ino != 0) => return Err(FsError::Busy),
                _ => {}
            }
        }
        let dtype = mode_to_dtype(self.inodes[&ino].mode());
        let victim = self.put_dirent(ndir, nname, ino, dtype, Prio::Normal)?;
        if let Some(v) = victim {
            self.drop_link(v);
        }
        if src_dir {
            if let Some(i) = self.inodes.get_mut(&ino) {
                i.parent = ndir;
            }
        } else if let Some(i) = self.inodes.get_mut(&ino) {
            // Both names count until the old one is gone.
            i.nlink += 1;
        }
        // "Oh shit. We really ought to make a single node which can do
        // both atomically": a failure here leaves both names.
        self.put_dirent(odir, oname, 0, DT_UNKNOWN, Prio::Deletion)?;
        if !src_dir {
            if let Some(i) = self.inodes.get_mut(&ino) {
                i.nlink = i.nlink.saturating_sub(1);
            }
        }
        Ok(())
    }
}
