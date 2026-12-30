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
//! `truncate`, `symlink`, `rename`/`rename_to` with replacement and
//! cross-directory moves, hard `link`/`link_to`, `mknod`, and the
//! `chmod`/`chown`/`utimens` metadata hooks) trace to Linux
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
use narf_filesystem::{
    DirEntry, DirOps, FileOps, FileType, FsError, FsFuture, Mode, NewDirAttrs, Stat,
};

use super::dir::{clear_entry, find_entry, DirEntry as MxDirEntry};
use super::inode::{mode, Inode};
use super::volume::MinixVolume;
use narf_lib::tcb_arena::TcbArc;

#[derive(Debug)]
pub struct MinixNode<B: BlockDevice> {
    pub volume: TcbArc<MinixVolume<B>>,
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
    pub fn new(volume: TcbArc<MinixVolume<B>>, ino: u32) -> Self {
        let inode = volume.inode_cell(ino);
        Self {
            volume,
            ino,
            inode,
            mmap_anchor: narf_lib::sync::OnceLock::new(),
        }
    }

    pub fn new_with_inode(volume: TcbArc<MinixVolume<B>>, ino: u32, decoded: Inode) -> Self {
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
            if i.mode == 0 && self.inode.is_orphaned() {
                // The unmount freed it.
                return Err(FsError::NotFound);
            }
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
                file_type: Self::file_type_of(inode),
                perms: inode.mode & 0o7777,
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
            nlink: inode.map_or(0, |i| u32::from(i.nlinks)),
            dev: self.volume.dev,
            atime_ns: inode.map_or(0, |i| i.atime_ns().into()),
            ctime_ns: inode.map_or(0, |i| i.ctime_ns().into()),
            mtime_ns: inode.map_or(0, |i| i.mtime_ns().into()),
            has_times: inode.is_some(),
            tracked: inode.is_some(),
            ..Default::default()
        }
    }

    /// This directory's inode, to look at its names or change them. One that
    /// was removed while it is open has none any more (`IS_DEADDIR`).
    async fn live_dir(&self) -> Result<Inode, FsError> {
        let inode = self.ensure_inode().await?;
        if !inode.is_dir() {
            return Err(FsError::InvalidPath);
        }
        if self.inode.is_orphaned() {
            return Err(FsError::NotFound);
        }
        Ok(inode)
    }

    /// [`Self::live_dir`] of the directory `ino`.
    async fn other_dir(&self, ino: u32) -> Result<Inode, FsError> {
        MinixNode::new(self.volume.clone(), ino).live_dir().await
    }

    /// Read every populated `(name, ino)` entry of this directory.
    async fn read_entries(&self) -> Result<Vec<(String, u32)>, FsError> {
        let inode = self.live_dir().await?;
        let bytes = self.volume.read_dir_bytes(&inode).await?;
        let entries = super::dir::DirEntry::decode_all(self.volume.sb.name_len, &bytes);
        Ok(entries
            .into_iter()
            .map(|e| (e.name, e.ino as u32))
            .collect())
    }

    /// The VFS file type of an on-disk inode. MINIX stores the full
    /// POSIX `S_IF*` set in `i_mode`; device/FIFO/socket inodes a
    /// peer (or `mknod` here) created must not stat as regular
    /// files.
    fn file_type_of(inode: &Inode) -> FileType {
        match inode.mode & mode::IFMT {
            mode::IFDIR => FileType::Dir,
            mode::IFLNK => FileType::Symlink,
            mode::IFCHR => FileType::Special,
            mode::IFBLK => FileType::Block,
            mode::IFIFO => FileType::Fifo,
            mode::IFSOCK => FileType::Socket,
            _ => FileType::File,
        }
    }

    /// Current wall-clock seconds (`current_time`), clamped to
    /// the on-disk u32 (0 before the clock is calibrated), as ext2's
    /// `now_secs`.
    fn now_secs() -> u32 {
        let wall = narf_time::now_wall();
        if wall.secs <= 0 {
            0
        } else {
            wall.secs.min(u32::MAX as i64) as u32
        }
    }

    /// `inode_set_mtime_to_ts(inode, inode_set_ctime_current(inode))`: the
    /// data changed, or for a directory its names. The caller writes `inode`.
    fn modified(inode: &mut Inode) {
        inode.mtime = Self::now_secs();
        inode.ctime = inode.mtime;
    }

    /// `generic_update_time`, for files and directories alike.
    fn read_is_due(&self, relatime: bool) -> bool {
        self.inode.get().is_some_and(|inode| {
            narf_filesystem::atime::needs_update(
                relatime,
                inode.atime_ns().into(),
                inode.mtime_ns().into(),
                inode.ctime_ns().into(),
                i128::from(Self::now_secs()) * 1_000_000_000,
            )
        })
    }

    async fn sync_inode(&self, data_only: bool) -> Result<(), FsError> {
        if !data_only {
            let _update = self.volume.lock_updates().await;
            self.volume.write_if_read(&self.inode).await?;
        }
        self.volume.flush().await
    }

    /// Whether directory `ino` holds anything besides `.`/`..`.
    async fn dir_is_empty(&self, inode: &Inode) -> Result<bool, FsError> {
        let bytes = self.volume.read_dir_bytes(inode).await?;
        let entries = super::dir::DirEntry::decode_all(self.volume.sb.name_len, &bytes);
        Ok(entries.iter().all(|e| e.name == "." || e.name == ".."))
    }

    /// Drop one link from `ino` (`inode_dec_link_count`), after its name is
    /// gone. An inode without a link is freed when nobody has it open any
    /// more. A directory has one name, and is empty: its `.` goes with it.
    async fn drop_link(&self, ino: u32) -> Result<(), FsError> {
        let mut victim = self.volume.current_inode(ino).await?;
        victim.nlinks = if victim.is_dir() {
            // `shrink_dcache_parent`: a name that was looked up in it holds
            // its node.
            let dir = MinixNode::new(self.volume.clone(), ino);
            drop(narf_filesystem::begin_path_mutation(&dir, &[]));
            0
        } else {
            victim.nlinks.saturating_sub(1)
        };
        victim.ctime = Self::now_secs();
        self.volume.write_inode(ino, &victim).await?;
        if victim.nlinks == 0 {
            self.volume.bump_cache_generation(ino);
            self.volume.orphan_inode(ino, victim).await;
        }
        Ok(())
    }

    /// Refuse moving directory `moved_ino` into itself or one of
    /// its own descendants: walk `..` from `new_parent` to the
    /// root (whose `..` is itself). Linux's VFS checks ancestry
    /// before `minix_rename`, but the filesystem must not build a
    /// cycle if it is reached directly.
    async fn check_not_own_subtree(&self, moved_ino: u32, new_parent: u32) -> Result<(), FsError> {
        let mut cur = new_parent;
        for _ in 0..1024 {
            if cur == moved_ino {
                return Err(FsError::InvalidPath);
            }
            let inode = self.volume.read_inode(cur).await?;
            let bytes = self.volume.read_dir_bytes(&inode).await?;
            let Some(off) = find_entry(self.volume.sb.name_len, &bytes, "..") else {
                return Ok(());
            };
            let Some(entry) = MxDirEntry::decode(self.volume.sb.name_len, &bytes, off) else {
                return Ok(());
            };
            let parent = u32::from(entry.ino);
            if parent == cur {
                return Ok(());
            }
            cur = parent;
        }
        Err(FsError::InvalidPath)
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
        Self::modified(dir_inode);
        Ok(())
    }

    /// `minix_lookup`, which every new name goes through: one that the format
    /// has no room for is refused before anything is written.
    fn check_name_len(&self, name: &str) -> Result<(), FsError> {
        if name.len() > self.volume.sb.name_len.bytes() {
            return Err(FsError::NameTooLong);
        }
        Ok(())
    }

    /// `add_nondir`, and the same steps of `minix_mkdir` and `minix_symlink`:
    /// write the new inode `ino` with its contents and give it its name. If that
    /// fails there is no inode either (`inode_dec_link_count`, `iput`).
    async fn add_new_inode(
        &self,
        dir_inode: &mut Inode,
        dir_bytes: &mut Vec<u8>,
        name: &str,
        ino: u32,
        inode: &mut Inode,
        contents: &[u8],
    ) -> Result<(), FsError> {
        let mut added = Ok(());
        if !contents.is_empty() {
            added = self.volume.write_file(inode, 0, contents).await.map(|_| ());
        }
        if added.is_ok() {
            added = self.volume.write_inode(ino, inode).await;
        }
        // The inode number may be recycled from a freed file: issue the new
        // file's instance generation now, so pages the previous tenant left in
        // the shared page cache can never validate against this file.
        self.volume.bump_cache_generation(ino);
        if added.is_ok() {
            added = self
                .append_dir_entry(dir_inode, dir_bytes, ino as u16, name)
                .await;
        }
        if added.is_err() {
            // A device inode has its number where a zone would be.
            let ifmt = inode.mode & mode::IFMT;
            if ifmt != mode::IFCHR && ifmt != mode::IFBLK {
                let _ = self.volume.truncate_inode(inode).await;
            }
            let _ = self.volume.free_inode(ino).await;
        }
        added
    }

    /// Place `ino` under `name` in a directory body already in
    /// memory: reuse the first free slot or extend the body. The
    /// caller writes the body back.
    fn place_entry(&self, bytes: &mut Vec<u8>, ino: u32, name: &str) {
        let nl = self.volume.sb.name_len;
        let entry_sz = nl.entry_size();
        let entry = MxDirEntry {
            ino: ino as u16,
            name: String::from(name),
        };
        let mut off = 0usize;
        while off + entry_sz <= bytes.len() {
            if bytes[off] == 0 && bytes[off + 1] == 0 {
                entry.encode(nl, bytes, off);
                return;
            }
            off += entry_sz;
        }
        let start = bytes.len();
        bytes.resize(start + entry_sz, 0);
        entry.encode(nl, bytes, start);
    }

    /// `minix_rename`: move `old_name` from this directory to
    /// `new_name` in directory `new_parent` (same volume), with
    /// Linux replacement semantics and `renameat2` flags
    /// (`RENAME_NOREPLACE` / `RENAME_EXCHANGE`; `RENAME_WHITEOUT`
    /// is refused, as on ext2). A replaced victim loses its link
    /// (an empty directory only, when the moved entry is a
    /// directory); a moved directory's `..` and both parents' link
    /// counts are rebalanced on a cross-directory move.
    async fn rename_entry(
        &self,
        old_name: &str,
        new_parent: u32,
        new_name: &str,
        flags: u32,
    ) -> Result<(), FsError> {
        const RENAME_NOREPLACE: u32 = 1;
        const RENAME_EXCHANGE: u32 = 2;
        if flags & !(RENAME_NOREPLACE | RENAME_EXCHANGE) != 0 {
            return Err(FsError::Unsupported);
        }
        if flags == RENAME_NOREPLACE | RENAME_EXCHANGE {
            return Err(FsError::InvalidData);
        }
        for name in [old_name, new_name] {
            if name.is_empty() || name.contains('/') || name == "." || name == ".." {
                return Err(FsError::InvalidPath);
            }
            self.check_name_len(name)?;
        }
        let nl = self.volume.sb.name_len;
        let same_dir = new_parent == self.ino;
        if same_dir && old_name == new_name {
            return Ok(());
        }
        let _update = self.volume.lock_updates().await;
        let mut old_dir = self.live_dir().await?;
        let mut old_bytes = self.volume.read_dir_bytes(&old_dir).await?;
        let old_off = find_entry(nl, &old_bytes, old_name).ok_or(FsError::NotFound)?;
        let moved_ino = u32::from(
            MxDirEntry::decode(nl, &old_bytes, old_off)
                .ok_or(FsError::NotFound)?
                .ino,
        );
        let moved = self.volume.read_inode(moved_ino).await?;

        let mut new_dir = if same_dir {
            old_dir
        } else {
            self.other_dir(new_parent).await?
        };
        let mut new_bytes = if same_dir {
            Vec::new()
        } else {
            self.volume.read_dir_bytes(&new_dir).await?
        };
        let target_bytes: &[u8] = if same_dir { &old_bytes } else { &new_bytes };
        let victim_off = find_entry(nl, target_bytes, new_name);
        let victim_ino = victim_off
            .and_then(|off| MxDirEntry::decode(nl, target_bytes, off).map(|e| u32::from(e.ino)));

        if flags & RENAME_EXCHANGE != 0 {
            let victim_ino = victim_ino.ok_or(FsError::NotFound)?;
            if victim_ino == moved_ino {
                return Ok(());
            }
            let victim = self.volume.read_inode(victim_ino).await?;
            if moved.is_dir() && !same_dir {
                self.check_not_own_subtree(moved_ino, new_parent).await?;
            }
            if victim.is_dir() && !same_dir {
                self.check_not_own_subtree(victim_ino, self.ino).await?;
            }
            // `vfs_rename`: a directory that changes places with another
            // kind of file takes the link of its `..` along.
            let gains_link = match (moved.is_dir(), victim.is_dir()) {
                (true, false) => new_dir.nlinks,
                (false, true) => old_dir.nlinks,
                _ => 0,
            };
            if !same_dir && gains_link >= self.volume.max_links() {
                return Err(FsError::TooManyLinks);
            }
            // Swap the two slots' inode numbers; names stay put.
            let victim_off = victim_off.ok_or(FsError::NotFound)?;
            if same_dir {
                MxDirEntry {
                    ino: victim_ino as u16,
                    name: String::from(old_name),
                }
                .encode(nl, &mut old_bytes, old_off);
                MxDirEntry {
                    ino: moved_ino as u16,
                    name: String::from(new_name),
                }
                .encode(nl, &mut old_bytes, victim_off);
                self.volume.write_file(&mut old_dir, 0, &old_bytes).await?;
                Self::modified(&mut old_dir);
                self.volume.write_inode(self.ino, &old_dir).await?;
                self.inode.store(old_dir);
            } else {
                MxDirEntry {
                    ino: victim_ino as u16,
                    name: String::from(old_name),
                }
                .encode(nl, &mut old_bytes, old_off);
                MxDirEntry {
                    ino: moved_ino as u16,
                    name: String::from(new_name),
                }
                .encode(nl, &mut new_bytes, victim_off);
                self.volume.write_file(&mut old_dir, 0, &old_bytes).await?;
                self.volume.write_file(&mut new_dir, 0, &new_bytes).await?;
                Self::modified(&mut old_dir);
                Self::modified(&mut new_dir);
                self.volume.write_inode(self.ino, &old_dir).await?;
                self.volume.write_inode(new_parent, &new_dir).await?;
                self.inode.store(old_dir);
                // Each exchanged directory's `..` now names its new
                // parent; parent link counts are unchanged (each
                // parent trades one `..` for another only when both
                // entries are directories — a directory exchanged
                // with a file moves one `..` between parents).
                if moved.is_dir() {
                    self.repoint_dotdot(moved_ino, new_parent).await?;
                    if !victim.is_dir() {
                        self.adjust_dir_nlinks(self.ino, -1).await?;
                        self.adjust_dir_nlinks(new_parent, 1).await?;
                    }
                }
                if victim.is_dir() {
                    self.repoint_dotdot(victim_ino, self.ino).await?;
                    if !moved.is_dir() {
                        self.adjust_dir_nlinks(new_parent, -1).await?;
                        self.adjust_dir_nlinks(self.ino, 1).await?;
                    }
                }
            }
            return Ok(());
        }

        if let Some(victim_ino) = victim_ino {
            if victim_ino == moved_ino {
                // Two names for one inode: rename is a no-op and
                // both names survive (Linux `vfs_rename`).
                return Ok(());
            }
            if flags & RENAME_NOREPLACE != 0 {
                return Err(FsError::AlreadyExists);
            }
            let victim = self.volume.read_inode(victim_ino).await?;
            if moved.is_dir() != victim.is_dir() {
                return Err(FsError::InvalidPath);
            }
            if victim.is_dir() && !self.dir_is_empty(&victim).await? {
                return Err(FsError::Busy);
            }
        }
        if moved.is_dir() && !same_dir {
            self.check_not_own_subtree(moved_ino, new_parent).await?;
            if victim_ino.is_none() && new_dir.nlinks >= self.volume.max_links() {
                return Err(FsError::TooManyLinks);
            }
        }

        // Directory bodies first: the new name exists before the
        // old one goes, so a crash mid-rename leaves the entry
        // reachable under at least one name.
        if same_dir {
            match victim_off {
                Some(off) => MxDirEntry {
                    ino: moved_ino as u16,
                    name: String::from(new_name),
                }
                .encode(nl, &mut old_bytes, off),
                None => self.place_entry(&mut old_bytes, moved_ino, new_name),
            }
            clear_entry(nl, &mut old_bytes, old_off);
            self.volume.write_file(&mut old_dir, 0, &old_bytes).await?;
            Self::modified(&mut old_dir);
            self.volume.write_inode(self.ino, &old_dir).await?;
            self.inode.store(old_dir);
        } else {
            match victim_off {
                Some(off) => MxDirEntry {
                    ino: moved_ino as u16,
                    name: String::from(new_name),
                }
                .encode(nl, &mut new_bytes, off),
                None => self.place_entry(&mut new_bytes, moved_ino, new_name),
            }
            self.volume.write_file(&mut new_dir, 0, &new_bytes).await?;
            clear_entry(nl, &mut old_bytes, old_off);
            self.volume.write_file(&mut old_dir, 0, &old_bytes).await?;
            if moved.is_dir() {
                self.repoint_dotdot(moved_ino, new_parent).await?;
                old_dir.nlinks = old_dir.nlinks.saturating_sub(1);
                new_dir.nlinks = new_dir.nlinks.saturating_add(1);
            }
            Self::modified(&mut old_dir);
            Self::modified(&mut new_dir);
            self.volume.write_inode(self.ino, &old_dir).await?;
            self.volume.write_inode(new_parent, &new_dir).await?;
            self.inode.store(old_dir);
        }
        if let Some(victim_ino) = victim_ino {
            let victim = self.volume.read_inode(victim_ino).await?;
            if victim.is_dir() {
                // The victim's `.` was its second link; its `..`
                // also held the target parent's count up.
                self.drop_link(victim_ino).await?;
                self.adjust_dir_nlinks(new_parent, -1).await?;
            } else {
                self.drop_link(victim_ino).await?;
            }
        }
        Ok(())
    }

    /// Point directory `ino`'s `..` entry at `parent`.
    async fn repoint_dotdot(&self, ino: u32, parent: u32) -> Result<(), FsError> {
        let mut inode = self.volume.read_inode(ino).await?;
        let mut bytes = self.volume.read_dir_bytes(&inode).await?;
        let nl = self.volume.sb.name_len;
        if let Some(off) = find_entry(nl, &bytes, "..") {
            MxDirEntry {
                ino: parent as u16,
                name: String::from(".."),
            }
            .encode(nl, &mut bytes, off);
            self.volume.write_file(&mut inode, 0, &bytes).await?;
            // `minix_set_link`.
            Self::modified(&mut inode);
            self.volume.write_inode(ino, &inode).await?;
        }
        Ok(())
    }

    /// Add `delta` to a directory's link count and persist it.
    async fn adjust_dir_nlinks(&self, ino: u32, delta: i32) -> Result<(), FsError> {
        let mut inode = self.volume.read_inode(ino).await?;
        inode.nlinks = if delta >= 0 {
            inode.nlinks.saturating_add(delta as u16)
        } else {
            inode.nlinks.saturating_sub((-delta) as u16)
        };
        self.volume.write_inode(ino, &inode).await
    }

    /// `minix_link`: give the inode named `old_name` here a second
    /// name `new_name` in directory `new_parent` (same volume).
    /// Directories cannot be hard-linked (`EPERM`).
    async fn hardlink_into(
        &self,
        old_name: &str,
        new_parent: u32,
        new_name: &str,
    ) -> Result<(), FsError> {
        for name in [old_name, new_name] {
            if name.is_empty() || name.contains('/') || name == "." || name == ".." {
                return Err(FsError::InvalidPath);
            }
        }
        self.check_name_len(new_name)?;
        let nl = self.volume.sb.name_len;
        let _update = self.volume.lock_updates().await;
        let old_dir = self.live_dir().await?;
        let old_bytes = self.volume.read_dir_bytes(&old_dir).await?;
        let old_off = find_entry(nl, &old_bytes, old_name).ok_or(FsError::NotFound)?;
        let target_ino = u32::from(
            MxDirEntry::decode(nl, &old_bytes, old_off)
                .ok_or(FsError::NotFound)?
                .ino,
        );
        let target = self.volume.current_inode(target_ino).await?;
        if target.is_dir() {
            return Err(FsError::OperationNotPermitted);
        }
        let new_dir = if new_parent == self.ino {
            old_dir
        } else {
            self.other_dir(new_parent).await?
        };
        let new_bytes = if new_parent == self.ino {
            old_bytes
        } else {
            self.volume.read_dir_bytes(&new_dir).await?
        };
        if find_entry(nl, &new_bytes, new_name).is_some() {
            return Err(FsError::AlreadyExists);
        }
        self.add_name(
            (target_ino, target),
            (new_parent, new_dir),
            new_bytes,
            new_name,
        )
        .await
    }

    /// Give inode `target` one more link, `name` in directory `dir`, whose
    /// contents `bytes` are and which has no such name. The caller holds the
    /// volume's update lock.
    async fn add_name(
        &self,
        (ino, mut target): (u32, Inode),
        (dir_ino, mut dir): (u32, Inode),
        mut bytes: Vec<u8>,
        name: &str,
    ) -> Result<(), FsError> {
        // Count first, then name it: a crash between leaves an
        // unreferenced link count, never a name pointing at an
        // inode a later unlink could free under it.
        if target.nlinks >= self.volume.max_links() {
            return Err(FsError::TooManyLinks);
        }
        let before = target;
        target.nlinks += 1;
        target.ctime = Self::now_secs();
        self.volume.write_inode(ino, &target).await?;
        self.place_entry(&mut bytes, ino, name);
        let written = self.volume.write_file(&mut dir, 0, &bytes).await;
        if matches!(written, Err(FsError::NoSpace)) {
            // The directory got no zone for the entry, so there is none.
            let _ = self.volume.write_inode(ino, &before).await;
        }
        written?;
        Self::modified(&mut dir);
        self.volume.write_inode(dir_ino, &dir).await?;
        if dir_ino == self.ino {
            self.inode.store(dir);
        }
        Ok(())
    }

    /// `linkat(2)` of the open file `source` of this volume.
    async fn link_open(&self, source: &Self, name: &str) -> Result<(), FsError> {
        if name.is_empty() || name.contains('/') || name == "." || name == ".." {
            return Err(FsError::InvalidPath);
        }
        self.check_name_len(name)?;
        let _update = self.volume.lock_updates().await;
        let target = source.ensure_inode().await?;
        if target.is_dir() {
            return Err(FsError::OperationNotPermitted);
        }
        // A file whose names are gone gets no other; one of `O_TMPFILE` never
        // had one.
        let unnamed = target.nlinks == 0;
        if unnamed && !source.inode.is_linkable() {
            return Err(FsError::NotFound);
        }
        let dir = self.live_dir().await?;
        let bytes = self.volume.read_dir_bytes(&dir).await?;
        if find_entry(self.volume.sb.name_len, &bytes, name).is_some() {
            return Err(FsError::Busy);
        }
        let added = self
            .add_name((source.ino, target), (self.ino, dir), bytes, name)
            .await;
        // Also where writing the directory failed half-way: its entry may be on
        // the disk, and the count was not taken back.
        if unnamed && source.inode.get().is_some_and(|inode| inode.nlinks != 0) {
            self.volume.keep_named(&source.inode);
        }
        added
    }

    /// A regular file without a name, which is freed when nothing has it open
    /// unless [`Self::link_open`] gave it one. This directory does not change.
    async fn create_unnamed(
        &self,
        perms: u16,
        (uid, gid): (u32, u32),
    ) -> Result<TcbArc<dyn FileOps>, FsError> {
        let _update = self.volume.lock_updates().await;
        if !self.ensure_inode().await?.is_dir() {
            return Err(FsError::InvalidPath);
        }
        let (uid, gid) = self.disk_ids(uid, gid).ok_or(FsError::Overflow)?;
        let ino = self.volume.alloc_inode().await?;
        let mut inode = Inode::new_regular(perms, Self::now_secs());
        inode.nlinks = 0;
        inode.uid = uid;
        inode.gid = gid;
        // As in `add_new_inode`: the number may have been another file's.
        self.volume.bump_cache_generation(ino);
        if let Err(error) = self.volume.write_inode(ino, &inode).await {
            let _ = self.volume.free_inode(ino).await;
            return Err(error);
        }
        let node = MinixNode::new_with_inode(self.volume.clone(), ino, inode);
        self.volume.hold_unnamed(&node.inode);
        Ok(TcbArc::new(node) as TcbArc<dyn FileOps>)
    }

    /// The owner as an inode of this volume holds it, if it can.
    fn disk_ids(&self, uid: u32, gid: u32) -> Option<(u16, u16)> {
        let gid = u16::try_from(gid).ok()?;
        if self.volume.sb.version == super::MinixVersion::V1 && gid > u16::from(u8::MAX) {
            return None;
        }
        Some((u16::try_from(uid).ok()?, gid))
    }

    /// `minix_setattr` ownership half: persist uid/gid, killing
    /// setuid/setgid on non-directories as Linux chown does, and
    /// stamp `i_ctime`. MINIX ids are 16-bit (V1 gid is 8-bit);
    /// an id the format cannot hold is refused rather than
    /// truncated into a different owner.
    async fn apply_owners(&self, uid: u32, gid: u32) -> Result<(), FsError> {
        let (uid, gid) = self.disk_ids(uid, gid).ok_or(FsError::Overflow)?;
        let _update = self.volume.lock_updates().await;
        let mut inode = self.ensure_inode().await?;
        inode.uid = uid;
        inode.gid = gid;
        if !inode.is_dir() {
            inode.mode &= !0o6000;
        }
        inode.ctime = Self::now_secs();
        self.volume.write_inode(self.ino, &inode).await
    }

    /// `minix_setattr` mode half: replace the low 12 bits, keep
    /// the type bits, stamp `i_ctime`.
    async fn apply_perms(&self, perms: u16) -> Result<(), FsError> {
        let _update = self.volume.lock_updates().await;
        let mut inode = self.ensure_inode().await?;
        inode.mode = (inode.mode & mode::IFMT) | (perms & 0o7777);
        inode.ctime = Self::now_secs();
        self.volume.write_inode(self.ino, &inode).await
    }

    /// `utimensat` on a whole-second format: store atime/mtime
    /// truncated to seconds (V1's single `i_time` takes the mtime,
    /// as `minix_V1_iget` reports it for all three), stamp ctime.
    async fn apply_times(
        &self,
        atime_ns: Option<narf_filesystem::WallNs>,
        mtime_ns: Option<narf_filesystem::WallNs>,
    ) -> Result<(), FsError> {
        // `s_time_min` 0, `s_time_max` U32_MAX (`minix_fill_super`).
        let secs = |ns: narf_filesystem::WallNs| {
            let (secs, _) = narf_filesystem::wall_ns_split(ns);
            secs.clamp(0, i64::from(u32::MAX)) as u32
        };
        let _update = self.volume.lock_updates().await;
        let mut inode = self.ensure_inode().await?;
        if let Some(ns) = atime_ns {
            inode.atime = secs(ns);
            self.inode.forget_read();
        }
        if let Some(ns) = mtime_ns {
            inode.mtime = secs(ns);
        }
        inode.ctime = Self::now_secs();
        self.volume.write_inode(self.ino, &inode).await
    }

    /// Create a special inode (device/FIFO/socket) named `name`:
    /// the shared body of `mknod` and pathname-socket creation.
    async fn create_special(
        &self,
        name: &str,
        ifmt: u16,
        perms: u16,
        rdev: u32,
        (uid, gid): (u32, u32),
    ) -> Result<TcbArc<dyn FileOps>, FsError> {
        if name.is_empty() || name.contains('/') || name == "." || name == ".." {
            return Err(FsError::InvalidPath);
        }
        self.check_name_len(name)?;
        let _update = self.volume.lock_updates().await;
        let mut dir_inode = self.live_dir().await?;
        let mut bytes = self.volume.read_dir_bytes(&dir_inode).await?;
        if find_entry(self.volume.sb.name_len, &bytes, name).is_some() {
            return Err(FsError::AlreadyExists);
        }
        let (uid, gid) = self.disk_ids(uid, gid).ok_or(FsError::Overflow)?;
        let new_ino = self.volume.alloc_inode().await?;
        let mut inode = Inode::new_special(ifmt, perms, rdev, Self::now_secs());
        inode.uid = uid;
        inode.gid = gid;
        self.add_new_inode(&mut dir_inode, &mut bytes, name, new_ino, &mut inode, &[])
            .await?;
        self.volume.write_inode(self.ino, &dir_inode).await?;
        self.inode.store(dir_inode);
        Ok(TcbArc::new(MinixNode::new_with_inode(
            self.volume.clone(),
            new_ino,
            inode,
        )) as TcbArc<dyn FileOps>)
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

    fn set_owners<'a>(&'a self, uid: u32, gid: u32) -> FsFuture<'a, ()> {
        Box::pin(async move { self.apply_owners(uid, gid).await })
    }

    fn set_perms<'a>(&'a self, perms: u16) -> FsFuture<'a, ()> {
        Box::pin(async move { self.apply_perms(perms).await })
    }

    fn set_times_async<'a>(
        &'a self,
        atime_ns: Option<narf_filesystem::WallNs>,
        mtime_ns: Option<narf_filesystem::WallNs>,
    ) -> FsFuture<'a, ()> {
        Box::pin(async move { self.apply_times(atime_ns, mtime_ns).await })
    }

    fn atime_needs_update(&self, relatime: bool) -> bool {
        self.read_is_due(relatime)
    }

    fn update_atime(&self) {
        self.volume.inode_read(&self.inode, Self::now_secs());
    }

    /// `st_rdev` for a device inode: `i_zone[0]` (see
    /// `Inode::new_special`).
    fn rdev(&self) -> u64 {
        match self.inode.get() {
            Some(inode) if matches!(inode.mode & mode::IFMT, mode::IFCHR | mode::IFBLK) => {
                u64::from(inode.zones[0])
            }
            _ => 0,
        }
    }

    /// `st_ino`: the on-disk inode number, as Linux's `minix_iget` uses it
    /// (the root is `MINIX_ROOT_INO` = 1).
    fn ino(&self) -> u64 {
        u64::from(self.ino)
    }

    /// The number of a removed file is used again after its last close, when
    /// nothing has this cell any more.
    fn inode_key(&self) -> narf_filesystem::InodeKey {
        use narf_filesystem::InodeKey;
        InodeKey {
            dev: 0,
            space: InodeKey::stand_in([Arc::as_ptr(&self.inode) as usize as u64, 0, 0]),
            ino: u64::from(self.ino),
        }
    }

    fn inode_attrs(&self) -> narf_filesystem::InodeAttrs {
        self.attrs()
    }

    fn forbid_first_link(&self) {
        self.inode.forbid_link();
    }

    /// For [`DirOps::link_node`], which has to know its own files.
    fn as_any(&self) -> Option<&dyn core::any::Any> {
        Some(self)
    }

    /// Stored file data: no `.poll`, so `epoll_ctl` refuses it. Decided per
    /// inode — a FIFO or device node living in this filesystem dispatches
    /// elsewhere on open and stays pollable. See `fs_inode_can_poll`.
    fn can_poll(&self) -> bool {
        narf_filesystem::fs_inode_can_poll(self.stat().mode.file_type)
    }

    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            let _reading = self.volume.lock_reads().await;
            let inode = self.ensure_inode().await?;
            if inode.is_dir() {
                return Err(FsError::InvalidPath);
            }
            self.volume.read_file(&inode, offset, buf).await
        })
    }

    fn write<'a>(&'a self, offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            let _update = self.volume.lock_updates().await;
            let mut inode = self.ensure_inode().await?;
            if inode.is_dir() {
                return Err(FsError::InvalidPath);
            }
            if buf.is_empty() {
                return Ok(0);
            }
            // `generic_write_checks_count`: at or past `s_maxbytes` is EFBIG,
            // and a write crossing it is cut short there.
            let max = u64::from(self.volume.sb.max_size);
            if offset >= max {
                return Err(FsError::FileTooLarge);
            }
            let buf = &buf[..(buf.len() as u64).min(max - offset) as usize];
            // Bump before the bytes move: a partial write that ends in
            // an error must still invalidate retained cache pages.
            self.volume.bump_cache_generation(self.ino);
            Self::modified(&mut inode);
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
            let _reading = self.volume.lock_reads().await;
            let inode = self.ensure_inode().await?;
            Ok(self.stat_for(&inode))
        })
    }

    /// `generic_file_fsync`: a write goes to the device before it returns, so
    /// what is left is the time of the last read and the device's cache.
    fn fsync<'a>(&'a self, data_only: bool) -> FsFuture<'a, ()> {
        Box::pin(self.sync_inode(data_only))
    }

    fn syncfs<'a>(&'a self) -> FsFuture<'a, ()> {
        Box::pin(self.volume.sync())
    }

    fn truncate<'a>(&'a self, len: u64) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let update = self.volume.lock_updates().await;
            let mut inode = self.ensure_inode().await?;
            if inode.is_dir() {
                return Err(FsError::InvalidPath);
            }
            // `inode_newsize_ok`: growing past `s_maxbytes` is EFBIG.
            if len > u64::from(inode.size) && len > u64::from(self.volume.sb.max_size) {
                return Err(FsError::FileTooLarge);
            }
            self.volume.bump_cache_generation(self.ino);
            let _update = if len < u64::from(inode.size) {
                // Publish the new EOF in the cached inode, then revoke
                // every installed PTE past it before any zone is retired —
                // the ordering ext2's truncate uses. Without the revoke,
                // an already-mapped page keeps serving its frame instead
                // of faulting SIGBUS. The fault or the writeback of such a
                // page may wait for the lock, so it is let go meanwhile.
                let old_size = inode.size;
                let mut published = inode;
                published.size = len as u32;
                self.inode.store(published);
                drop(update);
                let revoked = narf_filesystem::unmap_mapping_range(self, len);
                let update = self.volume.lock_updates().await;
                // The size is still the old one, but for a write that made
                // the file longer in between.
                inode = self.ensure_inode().await?;
                if inode.size <= len as u32 {
                    inode.size = old_size;
                }
                if let Err(error) = revoked {
                    self.volume.write_inode(self.ino, &inode).await?;
                    return Err(error);
                }
                update
            } else {
                update
            };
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
            Self::modified(&mut inode);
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
            Some(inode) => inode.mode & 0o7777,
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

    fn set_dir_times_async<'a>(
        &'a self,
        atime_ns: Option<narf_filesystem::WallNs>,
        mtime_ns: Option<narf_filesystem::WallNs>,
    ) -> FsFuture<'a, ()> {
        FileOps::set_times_async(self, atime_ns, mtime_ns)
    }

    fn dir_atime_needs_update(&self, relatime: bool) -> bool {
        self.read_is_due(relatime)
    }

    fn update_dir_atime(&self) {
        self.volume.inode_read(&self.inode, Self::now_secs());
    }

    fn set_dir_mode_async<'a>(&'a self, perms: u16) -> FsFuture<'a, ()> {
        Box::pin(async move { self.apply_perms(perms).await })
    }

    fn set_dir_owners_async<'a>(&'a self, uid: u32, gid: u32) -> FsFuture<'a, ()> {
        Box::pin(async move { self.apply_owners(uid, gid).await })
    }

    /// `st_ino`: the on-disk inode number, as Linux's `minix_iget` uses it
    /// (the root is `MINIX_ROOT_INO` = 1).
    fn ino(&self) -> u64 {
        u64::from(self.ino)
    }

    /// The number of a removed file is used again after its last close, when
    /// nothing has this cell any more.
    fn inode_key(&self) -> narf_filesystem::InodeKey {
        use narf_filesystem::InodeKey;
        InodeKey {
            dev: 0,
            space: InodeKey::stand_in([Arc::as_ptr(&self.inode) as usize as u64, 0, 0]),
            ino: u64::from(self.ino),
        }
    }

    fn inode_attrs(&self) -> narf_filesystem::InodeAttrs {
        self.attrs()
    }

    fn fsync<'a>(&'a self, data_only: bool) -> FsFuture<'a, ()> {
        Box::pin(self.sync_inode(data_only))
    }

    fn syncfs<'a>(&'a self) -> FsFuture<'a, ()> {
        Box::pin(self.volume.sync())
    }

    /// The directory's on-disk `i_mtime` (V1: `i_time`), whole seconds.
    /// Without it every MINIX directory stat'd as the epoch.
    fn dir_mtime_ns(&self) -> narf_filesystem::WallNs {
        self.inode.get().map_or(0, |i| i.mtime_ns().into())
    }

    fn dcache_identity(&self) -> (usize, u64, u64) {
        (
            TcbArc::as_ptr(&self.volume) as *const () as usize,
            0,
            u64::from(self.ino),
        )
    }

    fn rcu_walkable(&self) -> bool {
        true
    }

    fn lookup(&self, _name: &str) -> Option<TcbArc<dyn FileOps>> {
        // MINIX lookups are inherently async (block reads). VFS
        // prefers `lookup_async` automatically.
        None
    }

    // No synchronous answer: `lookup`'s `None` is not proof of absence, so
    // the fallible forms say so and the VFS caches nothing from them.
    fn try_lookup(&self, _name: &str) -> Result<TcbArc<dyn FileOps>, FsError> {
        Err(FsError::Unsupported)
    }

    fn try_lookup_dir(&self, _name: &str) -> Result<TcbArc<dyn DirOps>, FsError> {
        Err(FsError::Unsupported)
    }

    fn lookup_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            let _reading = self.volume.lock_reads().await;
            let entries = self.read_entries().await?;
            for (n, ino) in entries {
                if n == name {
                    let child = self.volume.read_inode(ino).await?;
                    return Ok(TcbArc::new(MinixNode::new_with_inode(
                        self.volume.clone(),
                        ino,
                        child,
                    )) as TcbArc<dyn FileOps>);
                }
            }
            Err(FsError::NotFound)
        })
    }

    fn lookup_dir(&self, _name: &str) -> Option<TcbArc<dyn DirOps>> {
        None
    }

    fn lookup_dir_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        Box::pin(async move {
            let _reading = self.volume.lock_reads().await;
            let entries = self.read_entries().await?;
            for (n, ino) in entries {
                if n == name {
                    let child = self.volume.read_inode(ino).await?;
                    if child.mode & mode::IFMT != mode::IFDIR {
                        return Err(FsError::InvalidPath);
                    }
                    return Ok(TcbArc::new(MinixNode::new_with_inode(
                        self.volume.clone(),
                        ino,
                        child,
                    )) as TcbArc<dyn DirOps>);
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
            let _reading = self.volume.lock_reads().await;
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
                let ft = Self::file_type_of(&child);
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
            let _reading = self.volume.lock_reads().await;
            let inode = self.live_dir().await?;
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
                let file_type = Self::file_type_of(&child);
                out.push(narf_filesystem::ReaddirEntry {
                    name: entry.name,
                    file_type,
                    next: off,
                });
            }
            Ok(out)
        })
    }

    fn create<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        self.create_with_attrs(name, 0o644, 0, 0)
    }

    /// `minix_create`: the inode is written with its owner and mode before a
    /// directory entry names it. An owner that the format cannot hold is
    /// refused, as in [`Self::apply_owners`].
    fn create_with_attrs<'a>(
        &'a self,
        name: &'a str,
        perms: u16,
        uid: u32,
        gid: u32,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            let _path_mutation = narf_filesystem::begin_path_mutation(self, &[name]);
            if name.is_empty() || name.contains('/') || name == "." || name == ".." {
                return Err(FsError::InvalidPath);
            }
            self.check_name_len(name)?;
            let _update = self.volume.lock_updates().await;
            let mut dir_inode = self.live_dir().await?;
            // Refuse duplicate.
            let mut bytes = self.volume.read_dir_bytes(&dir_inode).await?;
            if find_entry(self.volume.sb.name_len, &bytes, name).is_some() {
                return Err(FsError::Busy);
            }
            let (uid, gid) = self.disk_ids(uid, gid).ok_or(FsError::Overflow)?;
            // Allocate inode + initialise as a regular file.
            let new_ino = self.volume.alloc_inode().await?;
            let mut file_inode = Inode::new_regular(perms, Self::now_secs());
            file_inode.uid = uid;
            file_inode.gid = gid;
            self.add_new_inode(
                &mut dir_inode,
                &mut bytes,
                name,
                new_ino,
                &mut file_inode,
                &[],
            )
            .await?;
            self.volume.write_inode(self.ino, &dir_inode).await?;
            self.inode.store(dir_inode);
            Ok(TcbArc::new(MinixNode::new_with_inode(
                self.volume.clone(),
                new_ino,
                file_inode,
            )) as TcbArc<dyn FileOps>)
        })
    }

    fn mkdir<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        let attrs = NewDirAttrs {
            perms: 0o755,
            uid: 0,
            gid: 0,
        };
        self.mkdir_with_attrs(name, attrs)
    }

    /// `minix_mkdir`, as [`Self::create_with_attrs`] with the owner and mode.
    fn mkdir_with_attrs<'a>(
        &'a self,
        name: &'a str,
        attrs: NewDirAttrs,
    ) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        Box::pin(async move {
            let _path_mutation = narf_filesystem::begin_path_mutation(self, &[name]);
            if name.is_empty() || name.contains('/') || name == "." || name == ".." {
                return Err(FsError::InvalidPath);
            }
            self.check_name_len(name)?;
            let _update = self.volume.lock_updates().await;
            let mut dir_inode = self.live_dir().await?;
            let mut bytes = self.volume.read_dir_bytes(&dir_inode).await?;
            if find_entry(self.volume.sb.name_len, &bytes, name).is_some() {
                return Err(FsError::Busy);
            }
            if dir_inode.nlinks >= self.volume.max_links() {
                return Err(FsError::TooManyLinks);
            }
            let (uid, gid) = self
                .disk_ids(attrs.uid, attrs.gid)
                .ok_or(FsError::Overflow)?;
            let new_ino = self.volume.alloc_inode().await?;
            let mut child_inode = Inode::new_directory(attrs.perms, Self::now_secs());
            child_inode.uid = uid;
            child_inode.gid = gid;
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
            // The entry in the parent bumps its nlinks by 1 (the child's ".."
            // references parent).
            self.add_new_inode(
                &mut dir_inode,
                &mut bytes,
                name,
                new_ino,
                &mut child_inode,
                &child_bytes[..body_size],
            )
            .await?;
            dir_inode.nlinks = dir_inode.nlinks.saturating_add(1);
            self.volume.write_inode(self.ino, &dir_inode).await?;
            self.inode.store(dir_inode);
            Ok(TcbArc::new(MinixNode::new_with_inode(
                self.volume.clone(),
                new_ino,
                child_inode,
            )) as TcbArc<dyn DirOps>)
        })
    }

    fn unlink<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let _path_mutation = narf_filesystem::begin_path_mutation(self, &[name]);
            if name == "." || name == ".." || name.is_empty() {
                return Err(FsError::InvalidPath);
            }
            let _update = self.volume.lock_updates().await;
            let mut dir_inode = self.live_dir().await?;
            let mut bytes = self.volume.read_dir_bytes(&dir_inode).await?;
            let off = find_entry(self.volume.sb.name_len, &bytes, name).ok_or(FsError::NotFound)?;
            let entry = MxDirEntry::decode(self.volume.sb.name_len, &bytes, off)
                .ok_or(FsError::NotFound)?;
            if self.volume.read_inode(entry.ino as u32).await?.is_dir() {
                return Err(FsError::InvalidPath);
            }
            // `minix_delete_entry`, before the inode loses its link: a name
            // must never lead to an inode that is free. The slot is
            // cleared in place. We don't compact — Linux doesn't
            // either; future inserts reuse the hole.
            clear_entry(self.volume.sb.name_len, &mut bytes, off);
            // Rewrite the directory body up to its original size.
            self.volume.write_file(&mut dir_inode, 0, &bytes).await?;
            Self::modified(&mut dir_inode);
            self.volume.write_inode(self.ino, &dir_inode).await?;
            self.drop_link(entry.ino as u32).await
        })
    }

    fn rmdir<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let _path_mutation = narf_filesystem::begin_path_mutation(self, &[name]);
            if name == "." || name == ".." || name.is_empty() {
                return Err(FsError::InvalidPath);
            }
            let _update = self.volume.lock_updates().await;
            let mut dir_inode = self.live_dir().await?;
            let mut bytes = self.volume.read_dir_bytes(&dir_inode).await?;
            let off = find_entry(self.volume.sb.name_len, &bytes, name).ok_or(FsError::NotFound)?;
            let entry = MxDirEntry::decode(self.volume.sb.name_len, &bytes, off)
                .ok_or(FsError::NotFound)?;
            let victim = self.volume.read_inode(entry.ino as u32).await?;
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
            clear_entry(self.volume.sb.name_len, &mut bytes, off);
            self.volume.write_file(&mut dir_inode, 0, &bytes).await?;
            Self::modified(&mut dir_inode);
            dir_inode.nlinks = dir_inode.nlinks.saturating_sub(1);
            self.volume.write_inode(self.ino, &dir_inode).await?;
            self.drop_link(entry.ino as u32).await
        })
    }

    fn symlink<'a>(&'a self, name: &'a str, target: &'a str) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        self.symlink_with_owner(name, target, 0, 0)
    }

    /// `minix_symlink`, as [`Self::create_with_attrs`] with the owner.
    fn symlink_with_owner<'a>(
        &'a self,
        name: &'a str,
        target: &'a str,
        uid: u32,
        gid: u32,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            let _path_mutation = narf_filesystem::begin_path_mutation(self, &[name]);
            if name.is_empty() || name.contains('/') || name == "." || name == ".." {
                return Err(FsError::InvalidPath);
            }
            self.check_name_len(name)?;
            let _update = self.volume.lock_updates().await;
            let mut dir_inode = self.live_dir().await?;
            let mut bytes = self.volume.read_dir_bytes(&dir_inode).await?;
            if find_entry(self.volume.sb.name_len, &bytes, name).is_some() {
                return Err(FsError::Busy);
            }
            // The target and its NUL fit into one block.
            if target.len() >= self.volume.sb.block_size as usize {
                return Err(FsError::NameTooLong);
            }
            let (uid, gid) = self.disk_ids(uid, gid).ok_or(FsError::Overflow)?;
            let new_ino = self.volume.alloc_inode().await?;
            let mut link_inode = Inode::new_symlink(Self::now_secs());
            link_inode.uid = uid;
            link_inode.gid = gid;
            // The target text is the symlink's body.
            self.add_new_inode(
                &mut dir_inode,
                &mut bytes,
                name,
                new_ino,
                &mut link_inode,
                target.as_bytes(),
            )
            .await?;
            self.volume.write_inode(self.ino, &dir_inode).await?;
            self.inode.store(dir_inode);
            Ok(TcbArc::new(MinixNode::new_with_inode(
                self.volume.clone(),
                new_ino,
                link_inode,
            )) as TcbArc<dyn FileOps>)
        })
    }

    fn rename<'a>(&'a self, old_name: &'a str, new_name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let _path_mutation = narf_filesystem::begin_path_mutation(self, &[old_name, new_name]);
            self.rename_entry(old_name, self.ino, new_name, 0).await
        })
    }

    fn supports_exchange(&self) -> bool {
        true
    }

    /// Cross-directory `renameat2` on this volume. A target
    /// directory of another filesystem is refused (the VFS answers
    /// EXDEV before here); identity is the volume pointer plus
    /// inode number `dcache_identity` already publishes.
    fn rename_to<'a>(
        &'a self,
        old_name: &'a str,
        new_dir: &'a dyn DirOps,
        new_name: &'a str,
        flags: u32,
    ) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let (volume_id, _, new_parent) = new_dir.dcache_identity();
            if volume_id != TcbArc::as_ptr(&self.volume) as *const () as usize {
                return Err(FsError::CrossDevice);
            }
            let new_parent = u32::try_from(new_parent).map_err(|_| FsError::InvalidData)?;
            let _old_mutation = narf_filesystem::begin_path_mutation(self, &[old_name]);
            let _new_mutation = narf_filesystem::begin_path_mutation(new_dir, &[new_name]);
            self.rename_entry(old_name, new_parent, new_name, flags)
                .await
        })
    }

    fn link<'a>(&'a self, old_name: &'a str, new_name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let _path_mutation = narf_filesystem::begin_path_mutation(self, &[new_name]);
            self.hardlink_into(old_name, self.ino, new_name).await
        })
    }

    fn link_to<'a>(
        &'a self,
        old_name: &'a str,
        new_dir: &'a dyn DirOps,
        new_name: &'a str,
    ) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let (volume_id, _, new_parent) = new_dir.dcache_identity();
            if volume_id != TcbArc::as_ptr(&self.volume) as *const () as usize {
                return Err(FsError::CrossDevice);
            }
            let new_parent = u32::try_from(new_parent).map_err(|_| FsError::InvalidData)?;
            let _path_mutation = narf_filesystem::begin_path_mutation(new_dir, &[new_name]);
            self.hardlink_into(old_name, new_parent, new_name).await
        })
    }

    /// `linkat(2)` of an open file.
    fn link_node<'a>(&'a self, name: &'a str, node: TcbArc<dyn FileOps>) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let source = node
                .as_any()
                .and_then(|any| any.downcast_ref::<MinixNode<B>>())
                .filter(|source| TcbArc::ptr_eq(&source.volume, &self.volume))
                .ok_or(FsError::CrossDevice)?;
            let _path_mutation = narf_filesystem::begin_path_mutation(self, &[name]);
            self.link_open(source, name).await
        })
    }

    fn supports_tmpfile(&self) -> bool {
        true
    }

    /// `O_TMPFILE`. The format has no record of a file without a name: after
    /// a crash its inode stays allocated, for `fsck.minix` to find.
    fn tmpfile<'a>(&'a self, mode: u32, uid: u32, gid: u32) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            let perms = (mode & 0o7777) as u16;
            self.create_unnamed(perms, (uid, gid)).await
        })
    }

    /// `minix_mknod`: character/block device and FIFO inodes, the
    /// device number in `i_zone[0]`.
    fn mknod<'a>(
        &'a self,
        name: &'a str,
        file_type: FileType,
        rdev: u64,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        self.mknod_with_attrs(name, file_type, rdev, 0o600, 0, 0)
    }

    fn mknod_with_attrs<'a>(
        &'a self,
        name: &'a str,
        file_type: FileType,
        rdev: u64,
        perms: u16,
        uid: u32,
        gid: u32,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            let _path_mutation = narf_filesystem::begin_path_mutation(self, &[name]);
            let ifmt = match file_type {
                FileType::Special => mode::IFCHR,
                FileType::Block => mode::IFBLK,
                FileType::Fifo => mode::IFIFO,
                FileType::Socket => mode::IFSOCK,
                _ => return Err(FsError::InvalidData),
            };
            let rdev = u32::try_from(rdev).map_err(|_| FsError::InvalidData)?;
            self.create_special(name, ifmt, perms, rdev, (uid, gid))
                .await
        })
    }

    fn create_socket<'a>(&'a self, name: &'a str, perms: u16) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        self.create_socket_with_attrs(name, perms, 0, 0)
    }

    fn create_socket_with_attrs<'a>(
        &'a self,
        name: &'a str,
        perms: u16,
        uid: u32,
        gid: u32,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        self.mknod_with_attrs(name, FileType::Socket, 0, perms, uid, gid)
    }
}
