// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2006-2008 Nokia Corporation.
// Linux sources for portions of this file:
// - fs/ubifs/dir.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/fs/ubifs/dir.c
// - fs/ubifs/file.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/fs/ubifs/file.c
// - fs/ubifs/xattr.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/fs/ubifs/xattr.c
//   Original authors: Artem Bityutskiy, Adrian Hunter
// Modified for NARF (Rust rewrite). 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! The VFS face of a UBIFS mount: one [`UbifsNode`] per looked-up
//! inode, serving both [`FileOps`] and [`DirOps`].
//!
//! A read-only mount never changes after it is made, so each node holds
//! its inode as read and nothing takes a lock.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_filesystem::{
    DirEntry, DirOps, FileOps, FileType, FsError, FsFuture, InodeAttrs, Mode, ReaddirEntry, Stat,
};

use crate::format::*;
use crate::fs::*;
use crate::UbifsVolume;

/// One inode as the VFS sees it.
pub struct UbifsNode {
    vol: Arc<UbifsVolume>,
    inode: Inode,
}

impl core::fmt::Debug for UbifsNode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UbifsNode")
            .field("ino", &self.inode.inum)
            .finish()
    }
}

fn file_type(mode: u32) -> FileType {
    match mode & S_IFMT {
        S_IFDIR => FileType::Dir,
        S_IFLNK => FileType::Symlink,
        S_IFCHR => FileType::Special,
        S_IFBLK => FileType::Block,
        S_IFIFO => FileType::Fifo,
        S_IFSOCK => FileType::Socket,
        _ => FileType::File,
    }
}

/// A directory entry's type (`ubifs_get_d_type`).
fn itype_file_type(t: u8) -> FileType {
    match t {
        UBIFS_ITYPE_DIR => FileType::Dir,
        UBIFS_ITYPE_LNK => FileType::Symlink,
        UBIFS_ITYPE_BLK => FileType::Block,
        UBIFS_ITYPE_CHR => FileType::Special,
        UBIFS_ITYPE_FIFO => FileType::Fifo,
        UBIFS_ITYPE_SOCK => FileType::Socket,
        _ => FileType::File,
    }
}

/// A timestamp in nanoseconds; times before 1970 read as 1970.
fn ts_ns((sec, nsec): (i64, u32)) -> u64 {
    if sec < 0 {
        return 0;
    }
    (sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(u64::from(nsec))
}

impl UbifsNode {
    pub(crate) fn new(vol: Arc<UbifsVolume>, inode: Inode) -> Arc<Self> {
        Arc::new(Self { vol, inode })
    }

    fn fs(&self) -> &Ubifs {
        &self.vol.fs
    }

    fn is_dir(&self) -> bool {
        self.inode.mode & S_IFMT == S_IFDIR
    }

    /// `ubifs_lookup`, then `ubifs_iget` of what it found.
    fn child(&self, name: &str) -> Result<Arc<Self>, FsError> {
        if !self.is_dir() {
            return Err(FsError::InvalidPath);
        }
        let (inum, _) = self.fs().lookup(self.inode.inum, name.as_bytes())?;
        let inode = self.fs().iget(inum)?;
        Ok(Self::new(self.vol.clone(), inode))
    }

    fn child_dir(&self, name: &str) -> Result<Arc<dyn DirOps>, FsError> {
        let c = self.child(name)?;
        if !c.is_dir() {
            return Err(FsError::InvalidPath);
        }
        Ok(c as Arc<dyn DirOps>)
    }

    fn attrs(&self) -> InodeAttrs {
        InodeAttrs {
            nlink: self.inode.nlink,
            dev: self.vol.dev,
            atime_ns: ts_ns(self.inode.atime),
            ctime_ns: ts_ns(self.inode.ctime),
            mtime_ns: ts_ns(self.inode.mtime),
            tracked: true,
        }
    }

    /// `ubifs_xattr_get`. LINUX-GAP: no ACL or security-label handlers,
    /// so every name is looked up as it is given.
    fn xattr_get(&self, name: &str) -> Result<Vec<u8>, FsError> {
        self.fs().xattr_get(self.inode.inum, name.as_bytes())
    }

    fn xattr_list(&self) -> Result<Vec<u8>, FsError> {
        self.fs().xattr_list(self.inode.inum)
    }

    /// The directory's entries, in the order `ubifs_readdir` gives them.
    fn entries(&self) -> Result<Vec<Dirent>, FsError> {
        if !self.is_dir() {
            return Err(FsError::InvalidPath);
        }
        self.fs().entries(self.inode.inum, false)
    }
}

impl FileOps for UbifsNode {
    fn owners(&self) -> (u32, u32) {
        (self.inode.uid, self.inode.gid)
    }

    fn ino(&self) -> u64 {
        u64::from(self.inode.inum)
    }

    fn inode_attrs(&self) -> InodeAttrs {
        self.attrs()
    }

    fn can_poll(&self) -> bool {
        narf_filesystem::fs_inode_can_poll(file_type(self.inode.mode))
    }

    fn rdev(&self) -> u64 {
        let (major, minor) = self.inode.rdev();
        u64::from(new_encode_dev(major, minor))
    }

    /// `ubifs_read_folio` / `ubifs_get_link`: file data, or a
    /// symlink's target.
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            match self.fs().read(&self.inode, offset, buf) {
                Err(FsError::IsADirectory) => Err(FsError::InvalidPath),
                r => r,
            }
        })
    }

    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Err(FsError::ReadOnly) })
    }

    fn stat(&self) -> Stat {
        Stat {
            size: self.inode.size,
            blocks: self.inode.size.div_ceil(512),
            mode: Mode {
                file_type: file_type(self.inode.mode),
                perms: (self.inode.mode & 0o7777) as u16,
            },
            mtime_cycles: narf_time::ns_to_cycles(ts_ns(self.inode.mtime)),
        }
    }

    fn get_xattr<'a>(&'a self, name: &'a str) -> FsFuture<'a, Vec<u8>> {
        Box::pin(async move { self.xattr_get(name) })
    }

    fn list_xattr<'a>(&'a self) -> FsFuture<'a, Vec<u8>> {
        Box::pin(async move { self.xattr_list() })
    }

    fn fsync<'a>(&'a self, _data_only: bool) -> FsFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
}

impl DirOps for UbifsNode {
    fn ino(&self) -> u64 {
        u64::from(self.inode.inum)
    }

    fn dcache_identity(&self) -> (usize, u64, u64) {
        (
            Arc::as_ptr(&self.vol) as *const () as usize,
            0,
            u64::from(self.inode.inum),
        )
    }

    fn dir_mode(&self) -> u16 {
        (self.inode.mode & 0o7777) as u16
    }

    fn dir_owners(&self) -> (u32, u32) {
        (self.inode.uid, self.inode.gid)
    }

    fn dir_mtime_ns(&self) -> u64 {
        ts_ns(self.inode.mtime)
    }

    fn inode_attrs(&self) -> InodeAttrs {
        self.attrs()
    }

    fn lookup(&self, name: &str) -> Option<Arc<dyn FileOps>> {
        self.try_lookup(name).ok()
    }

    fn try_lookup(&self, name: &str) -> Result<Arc<dyn FileOps>, FsError> {
        Ok(self.child(name)? as Arc<dyn FileOps>)
    }

    fn try_lookup_dir(&self, name: &str) -> Result<Arc<dyn DirOps>, FsError> {
        self.child_dir(name)
    }

    fn lookup_dir(&self, name: &str) -> Option<Arc<dyn DirOps>> {
        self.child_dir(name).ok()
    }

    fn lookup_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, Arc<dyn FileOps>> {
        Box::pin(async move { Ok(self.child(name)? as Arc<dyn FileOps>) })
    }

    fn lookup_dir_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, Arc<dyn DirOps>> {
        Box::pin(async move { self.child_dir(name) })
    }

    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        Box::new(core::iter::empty())
    }

    fn enumerate_async<'a>(
        &'a self,
        cursor: usize,
        max: usize,
    ) -> FsFuture<'a, Vec<(String, FileType)>> {
        Box::pin(async move {
            Ok(self
                .entries()?
                .into_iter()
                .skip(cursor)
                .take(max)
                .map(|e| {
                    (
                        String::from_utf8_lossy(&e.name).into_owned(),
                        itype_file_type(e.itype),
                    )
                })
                .collect())
        })
    }

    /// `ubifs_readdir`. An entry's position is its name hash (always
    /// above `DIR_POS_FIRST`), shifted to make room for names whose
    /// hashes collide.
    fn readdir_async<'a>(&'a self, pos: u64, max: usize) -> FsFuture<'a, Vec<ReaddirEntry>> {
        Box::pin(async move {
            let from = pos.max(narf_filesystem::DIR_POS_FIRST);
            Ok(self
                .entries()?
                .into_iter()
                .filter(|e| e.pos > from)
                .take(max)
                .map(|e| ReaddirEntry {
                    name: String::from_utf8_lossy(&e.name).into_owned(),
                    file_type: itype_file_type(e.itype),
                    next: e.pos,
                })
                .collect())
        })
    }

    fn get_xattr<'a>(&'a self, name: &'a str) -> FsFuture<'a, Vec<u8>> {
        Box::pin(async move { self.xattr_get(name) })
    }

    fn list_xattr<'a>(&'a self) -> FsFuture<'a, Vec<u8>> {
        Box::pin(async move { self.xattr_list() })
    }

    fn as_any(&self) -> Option<&dyn core::any::Any> {
        Some(self)
    }

    fn fsync<'a>(&'a self, _data_only: bool) -> FsFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
}
