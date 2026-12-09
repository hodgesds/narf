// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! MINIX VFS node — `DirOps` / `FileOps` impls.
//!
//! Clean-room. Directory walk and file read trace back to:
//! - Tanenbaum, *Operating Systems: Design and Implementation*
//!   (1st ed., Ch. 5) — fixed-size dir entries; zone indexing.
//! - Tanenbaum & Bos, *Modern Operating Systems* (4th ed.), §4.6 —
//!   V2/V3 inode + triple-indirect.
//!
//! Write paths (`create`, `mkdir`, `unlink`, `rmdir`, `write`,
//! `truncate`, `symlink`, `rename`) trace to Linux
//! `fs/minix/{namei.c,bitmap.c,inode.c}`. The on-disk format is
//! identical to mkfs.minix's V3 output (see `tests::build_minix3_image`).
//!
//! Per-node we hold the inode number and a handle to the volume's
//! shared inode cell for it (one cached decode per inode number,
//! shared by every open, so `stat` is synchronous and a mutation
//! through one open is visible to all the others).

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_block::BlockDevice;
use narf_filesystem::{DirEntry, DirOps, FileOps, FileType, FsError, FsFuture, Mode, Stat};

use super::dir::{clear_entry, find_entry, DirEntry as MxDirEntry};
use super::inode::{mode, Inode};
use super::volume::MinixVolume;

#[derive(Debug)]
pub struct MinixNode<B: BlockDevice> {
    pub volume: Arc<MinixVolume<B>>,
    pub ino: u32,
    /// The volume's shared cell holding this inode's cached decode
    /// (see `MinixVolume::inode_cell`). Every node minted for the
    /// same inode reads and publishes through the one cell, so a
    /// write or truncate through any open is what every other open
    /// observes. (The per-node private copy this replaces was never
    /// revalidated, so cross-open size changes were invisible —
    /// #962.) The cell starts empty for a node constructed without
    /// a fresh decode (e.g. the volume root); the first async op
    /// fills it.
    inode: Arc<crate::volume::InodeCell>,
    /// This inode's volume-anchored `MAP_SHARED` identity, resolved
    /// once from the volume's anchor table (see
    /// `MinixVolume::mmap_anchor`). Every node minted for the same
    /// inode shares the one anchor.
    mmap_anchor: narf_lib::sync::OnceLock<Arc<crate::volume::MmapAnchor>>,
}

impl<B: BlockDevice + 'static> MinixNode<B> {
    pub fn new(volume: Arc<MinixVolume<B>>, ino: u32) -> Self {
        let inode = volume.inode_cell(ino);
        Self {
            volume,
            ino,
            inode,
            mmap_anchor: narf_lib::sync::OnceLock::new(),
        }
    }

    pub fn new_with_inode(volume: Arc<MinixVolume<B>>, ino: u32, decoded: Inode) -> Self {
        // The decode seeds the shared cell only if it is empty; a
        // cell another open already filled holds the current state
        // and wins over a decode made moments ago (see
        // `InodeCell::seed`).
        let inode = volume.inode_cell_seeded(ino, decoded);
        Self {
            volume,
            ino,
            inode,
            mmap_anchor: narf_lib::sync::OnceLock::new(),
        }
    }

    /// Get a copy of the inode, lazily reading it if needed. The
    /// lazy fill publishes into the shared cell, so whichever open
    /// reads first populates it for all of them.
    async fn ensure_inode(&self) -> Result<Inode, FsError> {
        if let Some(i) = self.inode.get() {
            return Ok(i);
        }
        let i = self.volume.read_inode(self.ino).await?;
        self.inode.store(i);
        Ok(i)
    }

    fn stat_for(&self, inode: &Inode) -> Stat {
        let block_size = self.volume.sb.block_size as u64;
        Stat {
            size: inode.size as u64,
            blocks: (inode.size as u64).div_ceil(block_size),
            mode: Mode {
                file_type: if inode.is_dir() {
                    FileType::Dir
                } else if inode.is_symlink() {
                    FileType::Symlink
                } else {
                    FileType::File
                },
                perms: inode.mode & 0o777,
            },
            // `Stat` carries monotonic cycles; encode the wall-clock ns
            // (the raw on-disk SECONDS used to go in unconverted). The
            // exact value travels in `InodeAttrs::mtime_ns`.
            mtime_cycles: narf_time::ns_to_cycles(inode.mtime_ns()),
        }
    }

    /// Device plus exact atime/ctime/mtime from the cached inode. Every
    /// node except a not-yet-read one carries its inode; an uncached node
    /// reports device only and the stat path falls back to `Stat`.
    fn attrs(&self) -> narf_filesystem::InodeAttrs {
        let inode = self.inode.get();
        narf_filesystem::InodeAttrs {
            dev: self.volume.dev,
            atime_ns: inode.map_or(0, |i| i.atime_ns()),
            ctime_ns: inode.map_or(0, |i| i.ctime_ns()),
            mtime_ns: inode.map_or(0, |i| i.mtime_ns()),
            ..Default::default()
        }
    }

    /// Read every populated `(name, ino)` entry of this directory.
    async fn read_entries(&self) -> Result<Vec<(String, u32)>, FsError> {
        let inode = self.ensure_inode().await?;
        if !inode.is_dir() {
            return Err(FsError::InvalidPath);
        }
        let bytes = self.volume.read_dir_bytes(&inode).await?;
        let entries = super::dir::DirEntry::decode_all(self.volume.sb.name_len, &bytes);
        Ok(entries
            .into_iter()
            .map(|e| (e.name, e.ino as u32))
            .collect())
    }

    /// Append (or fill the first empty slot of) a directory entry
    /// in `dir_inode`'s body. Caller passes the current body bytes
    /// in `bytes`; the body is rewritten in place.
    async fn append_dir_entry(
        &self,
        dir_inode: &mut Inode,
        bytes: &mut Vec<u8>,
        ino: u16,
        name: &str,
    ) -> Result<(), FsError> {
        let nl = self.volume.sb.name_len;
        let entry_sz = nl.entry_size();
        if name.len() > nl.bytes() {
            return Err(FsError::InvalidPath);
        }
        // Find a hole (ino == 0 slot) or extend.
        let mut placed_off: Option<usize> = None;
        let mut off = 0usize;
        while off + entry_sz <= bytes.len() {
            let ino_val = u16::from_le_bytes([bytes[off], bytes[off + 1]]);
            if ino_val == 0 {
                placed_off = Some(off);
                break;
            }
            off += entry_sz;
        }
        let entry = MxDirEntry {
            ino,
            name: alloc::string::String::from(name),
        };
        match placed_off {
            Some(off) => {
                entry.encode(nl, bytes, off);
                self.volume.write_file(dir_inode, 0, bytes).await?;
            }
            None => {
                // Append a fresh entry.
                let mut new_entry = alloc::vec![0u8; entry_sz];
                entry.encode(nl, &mut new_entry, 0);
                let write_off = bytes.len() as u64;
                self.volume
                    .write_file(dir_inode, write_off, &new_entry)
                    .await?;
                bytes.extend_from_slice(&new_entry);
            }
        }
        Ok(())
    }
}

impl<B: BlockDevice + 'static> FileOps for MinixNode<B> {
    /// `minix_iget`: `inode->i_uid = (uid_t)raw_inode->i_uid; i_gid =
    /// (gid_t)raw_inode->i_gid`. minix is a Unix filesystem — it HAS owners
    /// on disk, in every version — and the trait default reported root for
    /// every file on the volume, so `ls -l` showed one owner and a
    /// permission check against the real one could never succeed.
    fn owners(&self) -> (u32, u32) {
        match self.inode.get() {
            Some(inode) => (u32::from(inode.uid), u32::from(inode.gid)),
            // Not read yet: the stat path reads the inode first, so this is
            // only reachable for a node nothing has looked at.
            None => (0, 0),
        }
    }

    /// `st_ino`: the on-disk inode number, as Linux's `minix_iget` uses it
    /// (the root is `MINIX_ROOT_INO` = 1).
    fn ino(&self) -> u64 {
        u64::from(self.ino)
    }

    fn inode_attrs(&self) -> narf_filesystem::InodeAttrs {
        self.attrs()
    }

    /// Stored file data: no `.poll`, so `epoll_ctl` refuses it. Decided per
    /// inode — a FIFO or device node living in this filesystem dispatches
    /// elsewhere on open and stays pollable. See `fs_inode_can_poll`.
    fn can_poll(&self) -> bool {
        narf_filesystem::fs_inode_can_poll(self.stat().mode.file_type)
    }

    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            let inode = self.ensure_inode().await?;
            if inode.is_dir() {
                return Err(FsError::InvalidPath);
            }
            self.volume.read_file(&inode, offset, buf).await
        })
    }

    fn write<'a>(&'a self, offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            let mut inode = self.ensure_inode().await?;
            if inode.is_dir() {
                return Err(FsError::InvalidPath);
            }
            // Bump before the bytes move: a partial write that ends in
            // an error must still invalidate retained cache pages.
            self.volume.bump_cache_generation(self.ino);
            let n = self.volume.write_file(&mut inode, offset, buf).await?;
            self.volume.write_inode(self.ino, &inode).await?;
            self.inode.store(inode);
            Ok(n)
        })
    }

    fn stat(&self) -> Stat {
        // If we don't have a cached inode, return a placeholder.
        // The async stat returns the real value.
        match self.inode.get() {
            Some(i) => self.stat_for(&i),
            None => Stat {
                size: 0,
                blocks: 0,
                mode: Mode::FILE_RO,
                mtime_cycles: 0,
            },
        }
    }

    fn stat_async<'a>(&'a self) -> FsFuture<'a, Stat> {
        Box::pin(async move {
            let inode = self.ensure_inode().await?;
            Ok(self.stat_for(&inode))
        })
    }

    fn truncate<'a>(&'a self, len: u64) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let mut inode = self.ensure_inode().await?;
            if inode.is_dir() {
                return Err(FsError::InvalidPath);
            }
            self.volume.bump_cache_generation(self.ino);
            if len < u64::from(inode.size) {
                // Publish the new EOF in the cached inode, then revoke
                // every installed PTE past it before any zone is retired —
                // the ordering ext2's truncate uses. Without the revoke,
                // an already-mapped page keeps serving its frame instead
                // of faulting SIGBUS.
                let mut published = inode;
                published.size = len as u32;
                self.inode.store(published);
                if let Err(error) = narf_filesystem::unmap_mapping_range(self, len) {
                    self.inode.store(inode);
                    return Err(error);
                }
            }
            if len == 0 {
                self.volume.truncate_inode(&mut inode).await?;
            } else if (len as u32) <= inode.size {
                // Shrink (#844) — release every zone past the new
                // EOF and zero the partial tail zone, so a later
                // regrow reads zeros instead of resurrecting the
                // pre-shrink bytes the zones used to hold. The new
                // size is committed by the `write_inode` below,
                // last: on a shrink error, restore the cached inode
                // to the pre-truncate copy (the unmap-failure path
                // above does the same) and leave the on-disk inode
                // claiming the old size with its zones still
                // allocated — `truncate_shrink`'s phase order
                // guarantees that state is consistent.
                let mut working = inode;
                if let Err(error) = self
                    .volume
                    .truncate_shrink(self.ino, &mut working, len)
                    .await
                {
                    self.inode.store(inode);
                    return Err(error);
                }
                inode = working;
                inode.size = len as u32;
            } else {
                // Grow — write zero-fill is implicit via map_block
                // (uninitialised zones read as zero). Just update
                // size; no allocation needed for sparse growth.
                inode.size = len as u32;
            }
            self.volume.write_inode(self.ino, &inode).await?;
            self.inode.store(inode);
            Ok(())
        })
    }

    /// Generic-fallback mmap opt-in for regular files: this file's
    /// bytes change only through `write`, `truncate` and a final
    /// `unlink` (link count reaching zero), and each of those bumps
    /// the volume generation keyed by this inode number — see
    /// `MinixVolume::cache_generations`. Every node minted for the
    /// same inode reports the same value, so a mutation through any
    /// one open invalidates pages retained through any other. A node
    /// whose inode was never read, and any non-regular file, stays
    /// on the conservative `None` behaviour.
    fn mmap_cache_generation(&self) -> Option<u64> {
        match self.inode.get() {
            Some(inode) if inode.is_reg() => Some(self.volume.cache_generation(self.ino)),
            _ => None,
        }
    }

    /// The shared-page cache key for this file: the volume anchor for
    /// its inode number (the btrfs construction), stable across
    /// opens, so retained pages are keyed by the inode and not by
    /// whichever node object an open happened to mint. (Rename keeps
    /// the inode number, so a renamed file keeps its identity —
    /// the same file under a new name, as on Linux.)
    fn mmap_backing_identity(&self) -> usize {
        let anchor = self
            .mmap_anchor
            .get_or_init(|| self.volume.mmap_anchor(self.ino));
        Arc::as_ptr(anchor) as usize
    }
}

impl<B: BlockDevice + 'static> DirOps for MinixNode<B> {
    /// The directory's own on-disk mode, not the VFS's fixed 0755.
    fn dir_mode(&self) -> u16 {
        match self.inode.get() {
            Some(inode) => inode.mode & 0o777,
            None => 0o755,
        }
    }

    /// As [`FileOps::owners`]: the on-disk ids.
    fn dir_owners(&self) -> (u32, u32) {
        match self.inode.get() {
            Some(inode) => (u32::from(inode.uid), u32::from(inode.gid)),
            None => (0, 0),
        }
    }

    /// `st_ino`: the on-disk inode number, as Linux's `minix_iget` uses it
    /// (the root is `MINIX_ROOT_INO` = 1).
    fn ino(&self) -> u64 {
        u64::from(self.ino)
    }

    fn inode_attrs(&self) -> narf_filesystem::InodeAttrs {
        self.attrs()
    }

    /// The directory's on-disk `i_mtime` (V1: `i_time`), whole seconds.
    /// Without it every MINIX directory stat'd as the epoch.
    fn dir_mtime_ns(&self) -> u64 {
        self.inode.get().map_or(0, |i| i.mtime_ns())
    }

    fn dcache_identity(&self) -> (usize, u64, u64) {
        (
            Arc::as_ptr(&self.volume) as *const () as usize,
            0,
            u64::from(self.ino),
        )
    }

    fn rcu_walkable(&self) -> bool {
        true
    }

    fn lookup(&self, _name: &str) -> Option<Arc<dyn FileOps>> {
        // MINIX lookups are inherently async (block reads). VFS
        // prefers `lookup_async` automatically.
        None
    }

    // No synchronous answer: `lookup`'s `None` is not proof of absence, so
    // the fallible forms say so and the VFS caches nothing from them.
    fn try_lookup(&self, _name: &str) -> Result<Arc<dyn FileOps>, FsError> {
        Err(FsError::Unsupported)
    }

    fn try_lookup_dir(&self, _name: &str) -> Result<Arc<dyn DirOps>, FsError> {
        Err(FsError::Unsupported)
    }

    fn lookup_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, Arc<dyn FileOps>> {
        Box::pin(async move {
            let entries = self.read_entries().await?;
            for (n, ino) in entries {
                if n == name {
                    let child = self.volume.read_inode(ino).await?;
                    return Ok(
                        Arc::new(MinixNode::new_with_inode(self.volume.clone(), ino, child))
                            as Arc<dyn FileOps>,
                    );
                }
            }
            Err(FsError::NotFound)
        })
    }

    fn lookup_dir(&self, _name: &str) -> Option<Arc<dyn DirOps>> {
        None
    }

    fn lookup_dir_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, Arc<dyn DirOps>> {
        Box::pin(async move {
            let entries = self.read_entries().await?;
            for (n, ino) in entries {
                if n == name {
                    let child = self.volume.read_inode(ino).await?;
                    if child.mode & mode::IFMT != mode::IFDIR {
                        return Err(FsError::InvalidPath);
                    }
                    return Ok(
                        Arc::new(MinixNode::new_with_inode(self.volume.clone(), ino, child))
                            as Arc<dyn DirOps>,
                    );
                }
            }
            Err(FsError::NotFound)
        })
    }

    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        // Disk-backed FS — sync iteration is unsupported. Use
        // `enumerate_async`.
        Box::new(core::iter::empty())
    }

    fn enumerate(&self, _cursor: usize, _max: usize) -> Vec<(String, FileType)> {
        Vec::new()
    }

    fn enumerate_async<'a>(
        &'a self,
        cursor: usize,
        max: usize,
    ) -> FsFuture<'a, Vec<(String, FileType)>> {
        Box::pin(async move {
            let entries = self.read_entries().await?;
            let mut out = Vec::new();
            for (i, (name, ino)) in entries.into_iter().enumerate() {
                if i < cursor {
                    continue;
                }
                if out.len() >= max {
                    break;
                }
                // We need the file type for the entry; read the
                // inode to learn it. (MINIX does NOT store the type
                // in the directory entry, unlike ext4.)
                let child = self.volume.read_inode(ino).await?;
                let ft = if child.is_dir() {
                    FileType::Dir
                } else if child.is_symlink() {
                    FileType::Symlink
                } else {
                    FileType::File
                };
                out.push((name, ft));
            }
            Ok(out)
        })
    }

    /// `minix_readdir`: an entry's position is the byte offset of its slot,
    /// rounded up to a slot boundary, and its `next` the offset of the slot
    /// after it (`ctx->pos += chi->s_dirsize`). Unlink zeroes the slot in
    /// place and create fills the first free one, so no live entry moves.
    /// `DIR_POS_FIRST` reads from slot 0 (the on-disk `.` and `..`, which
    /// the VFS passes over).
    fn readdir_async<'a>(
        &'a self,
        pos: u64,
        max: usize,
    ) -> FsFuture<'a, Vec<narf_filesystem::ReaddirEntry>> {
        Box::pin(async move {
            let inode = self.ensure_inode().await?;
            if !inode.is_dir() {
                return Err(FsError::InvalidPath);
            }
            let nl = self.volume.sb.name_len;
            let entry_sz = nl.entry_size() as u64;
            let from = if pos <= narf_filesystem::DIR_POS_FIRST {
                0
            } else {
                pos.div_ceil(entry_sz).saturating_mul(entry_sz)
            };
            let bytes = self.volume.read_dir_bytes(&inode).await?;
            let mut out = Vec::new();
            let mut off = from;
            while out.len() < max && off.saturating_add(entry_sz) <= bytes.len() as u64 {
                let slot = off as usize;
                off += entry_sz;
                let Some(entry) = MxDirEntry::decode(nl, &bytes, slot) else {
                    continue;
                };
                // MINIX keeps no type in the entry; the inode has it.
                let child = self.volume.read_inode(entry.ino as u32).await?;
                let file_type = if child.is_dir() {
                    FileType::Dir
                } else if child.is_symlink() {
                    FileType::Symlink
                } else {
                    FileType::File
                };
                out.push(narf_filesystem::ReaddirEntry {
                    name: entry.name,
                    file_type,
                    next: off,
                });
            }
            Ok(out)
        })
    }

    fn create<'a>(&'a self, name: &'a str) -> FsFuture<'a, Arc<dyn FileOps>> {
        Box::pin(async move {
            let _path_mutation = narf_filesystem::begin_path_mutation(self, &[name]);
            if name.is_empty() || name.contains('/') || name == "." || name == ".." {
                return Err(FsError::InvalidPath);
            }
            let mut dir_inode = self.ensure_inode().await?;
            if !dir_inode.is_dir() {
                return Err(FsError::InvalidPath);
            }
            // Refuse duplicate.
            let mut bytes = self.volume.read_dir_bytes(&dir_inode).await?;
            if find_entry(self.volume.sb.name_len, &bytes, name).is_some() {
                return Err(FsError::Busy);
            }
            // Allocate inode + initialise as a regular file.
            let new_ino = self.volume.alloc_inode().await?;
            let file_inode = Inode::new_regular(0o644, dir_inode.mtime);
            self.volume.write_inode(new_ino, &file_inode).await?;
            // The inode number may be recycled from a freed file:
            // issue the new file's instance generation now, so pages
            // the previous tenant left in the shared page cache can
            // never validate against this file.
            self.volume.bump_cache_generation(new_ino);
            // Append entry to the directory body.
            self.append_dir_entry(&mut dir_inode, &mut bytes, new_ino as u16, name)
                .await?;
            self.volume.write_inode(self.ino, &dir_inode).await?;
            self.inode.store(dir_inode);
            Ok(Arc::new(MinixNode::new_with_inode(
                self.volume.clone(),
                new_ino,
                file_inode,
            )) as Arc<dyn FileOps>)
        })
    }

    fn mkdir<'a>(&'a self, name: &'a str) -> FsFuture<'a, Arc<dyn DirOps>> {
        Box::pin(async move {
            let _path_mutation = narf_filesystem::begin_path_mutation(self, &[name]);
            if name.is_empty() || name.contains('/') || name == "." || name == ".." {
                return Err(FsError::InvalidPath);
            }
            let mut dir_inode = self.ensure_inode().await?;
            if !dir_inode.is_dir() {
                return Err(FsError::InvalidPath);
            }
            let mut bytes = self.volume.read_dir_bytes(&dir_inode).await?;
            if find_entry(self.volume.sb.name_len, &bytes, name).is_some() {
                return Err(FsError::Busy);
            }
            let new_ino = self.volume.alloc_inode().await?;
            let mut child_inode = Inode::new_directory(0o755, dir_inode.mtime);
            // Build the "." and ".." entries into a fresh zone.
            let nl = self.volume.sb.name_len;
            let entry_sz = nl.entry_size();
            let zs = self.volume.sb.zone_size() as usize;
            let mut child_bytes = alloc::vec![0u8; zs];
            MxDirEntry {
                ino: new_ino as u16,
                name: alloc::string::String::from("."),
            }
            .encode(nl, &mut child_bytes, 0);
            MxDirEntry {
                ino: self.ino as u16,
                name: alloc::string::String::from(".."),
            }
            .encode(nl, &mut child_bytes, entry_sz);
            let body_size = 2 * entry_sz;
            // Write into the child directory.
            self.volume
                .write_file(&mut child_inode, 0, &child_bytes[..body_size])
                .await?;
            self.volume.write_inode(new_ino, &child_inode).await?;
            // Append entry in the parent. Bumps parent nlinks by 1
            // (the child's ".." references parent).
            self.append_dir_entry(&mut dir_inode, &mut bytes, new_ino as u16, name)
                .await?;
            dir_inode.nlinks = dir_inode.nlinks.saturating_add(1);
            self.volume.write_inode(self.ino, &dir_inode).await?;
            self.inode.store(dir_inode);
            Ok(Arc::new(MinixNode::new_with_inode(
                self.volume.clone(),
                new_ino,
                child_inode,
            )) as Arc<dyn DirOps>)
        })
    }

    fn unlink<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let _path_mutation = narf_filesystem::begin_path_mutation(self, &[name]);
            if name == "." || name == ".." || name.is_empty() {
                return Err(FsError::InvalidPath);
            }
            let mut dir_inode = self.ensure_inode().await?;
            let mut bytes = self.volume.read_dir_bytes(&dir_inode).await?;
            let off = find_entry(self.volume.sb.name_len, &bytes, name).ok_or(FsError::NotFound)?;
            let entry = MxDirEntry::decode(self.volume.sb.name_len, &bytes, off)
                .ok_or(FsError::NotFound)?;
            let mut victim = self.volume.read_inode(entry.ino as u32).await?;
            if victim.is_dir() {
                return Err(FsError::InvalidPath);
            }
            victim.nlinks = victim.nlinks.saturating_sub(1);
            if victim.nlinks == 0 {
                // The inode's zones are about to be released under
                // any node still holding the file open: its retained
                // cache pages no longer describe what a read through
                // that node would return.
                self.volume.bump_cache_generation(entry.ino as u32);
                self.volume.truncate_inode(&mut victim).await?;
                self.volume.free_inode(entry.ino as u32).await?;
            } else {
                self.volume.write_inode(entry.ino as u32, &victim).await?;
            }
            // Clear directory slot in place. We don't compact — Linux
            // doesn't either; future inserts reuse the hole.
            clear_entry(self.volume.sb.name_len, &mut bytes, off);
            // Rewrite the directory body up to its original size.
            self.volume.write_file(&mut dir_inode, 0, &bytes).await?;
            self.volume.write_inode(self.ino, &dir_inode).await?;
            self.inode.store(dir_inode);
            Ok(())
        })
    }

    fn rmdir<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let _path_mutation = narf_filesystem::begin_path_mutation(self, &[name]);
            if name == "." || name == ".." || name.is_empty() {
                return Err(FsError::InvalidPath);
            }
            let mut dir_inode = self.ensure_inode().await?;
            let mut bytes = self.volume.read_dir_bytes(&dir_inode).await?;
            let off = find_entry(self.volume.sb.name_len, &bytes, name).ok_or(FsError::NotFound)?;
            let entry = MxDirEntry::decode(self.volume.sb.name_len, &bytes, off)
                .ok_or(FsError::NotFound)?;
            let mut victim = self.volume.read_inode(entry.ino as u32).await?;
            if !victim.is_dir() {
                return Err(FsError::InvalidPath);
            }
            // Refuse non-empty (more than just "." and "..").
            let child_bytes = self.volume.read_dir_bytes(&victim).await?;
            let entries = super::dir::DirEntry::decode_all(self.volume.sb.name_len, &child_bytes);
            let user_count = entries
                .iter()
                .filter(|e| e.name != "." && e.name != "..")
                .count();
            if user_count != 0 {
                return Err(FsError::Busy);
            }
            self.volume.truncate_inode(&mut victim).await?;
            self.volume.free_inode(entry.ino as u32).await?;
            clear_entry(self.volume.sb.name_len, &mut bytes, off);
            self.volume.write_file(&mut dir_inode, 0, &bytes).await?;
            dir_inode.nlinks = dir_inode.nlinks.saturating_sub(1);
            self.volume.write_inode(self.ino, &dir_inode).await?;
            self.inode.store(dir_inode);
            Ok(())
        })
    }

    fn symlink<'a>(&'a self, name: &'a str, target: &'a str) -> FsFuture<'a, Arc<dyn FileOps>> {
        Box::pin(async move {
            let _path_mutation = narf_filesystem::begin_path_mutation(self, &[name]);
            if name.is_empty() || name.contains('/') || name == "." || name == ".." {
                return Err(FsError::InvalidPath);
            }
            let mut dir_inode = self.ensure_inode().await?;
            if !dir_inode.is_dir() {
                return Err(FsError::InvalidPath);
            }
            let mut bytes = self.volume.read_dir_bytes(&dir_inode).await?;
            if find_entry(self.volume.sb.name_len, &bytes, name).is_some() {
                return Err(FsError::Busy);
            }
            let new_ino = self.volume.alloc_inode().await?;
            let mut link_inode = Inode::new_symlink(dir_inode.mtime);
            // Persist the target text as the symlink body.
            self.volume
                .write_file(&mut link_inode, 0, target.as_bytes())
                .await?;
            self.volume.write_inode(new_ino, &link_inode).await?;
            self.append_dir_entry(&mut dir_inode, &mut bytes, new_ino as u16, name)
                .await?;
            self.volume.write_inode(self.ino, &dir_inode).await?;
            self.inode.store(dir_inode);
            Ok(Arc::new(MinixNode::new_with_inode(
                self.volume.clone(),
                new_ino,
                link_inode,
            )) as Arc<dyn FileOps>)
        })
    }

    fn rename<'a>(&'a self, old_name: &'a str, new_name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let _path_mutation = narf_filesystem::begin_path_mutation(self, &[old_name, new_name]);
            if old_name.is_empty()
                || new_name.is_empty()
                || old_name == "."
                || old_name == ".."
                || new_name == "."
                || new_name == ".."
            {
                return Err(FsError::InvalidPath);
            }
            let mut dir_inode = self.ensure_inode().await?;
            let mut bytes = self.volume.read_dir_bytes(&dir_inode).await?;
            let old_off =
                find_entry(self.volume.sb.name_len, &bytes, old_name).ok_or(FsError::NotFound)?;
            let old_entry = MxDirEntry::decode(self.volume.sb.name_len, &bytes, old_off)
                .ok_or(FsError::NotFound)?;
            // Refuse if new_name already exists. Linux replaces, but
            // we keep semantics simple.
            if find_entry(self.volume.sb.name_len, &bytes, new_name).is_some() {
                return Err(FsError::Busy);
            }
            // Length check on the new name.
            if new_name.len() > self.volume.sb.name_len.bytes() {
                return Err(FsError::InvalidPath);
            }
            // Overwrite old slot's name in place — same inode number.
            let new_entry = MxDirEntry {
                ino: old_entry.ino,
                name: alloc::string::String::from(new_name),
            };
            new_entry.encode(self.volume.sb.name_len, &mut bytes, old_off);
            self.volume.write_file(&mut dir_inode, 0, &bytes).await?;
            self.volume.write_inode(self.ino, &dir_inode).await?;
            self.inode.store(dir_inode);
            Ok(())
        })
    }
}
