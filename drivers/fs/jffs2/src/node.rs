// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2001-2007 Red Hat, Inc.
// Linux sources for portions of this file:
// - fs/jffs2/dir.c (GPL-2.0-or-later, see fs/jffs2/LICENCE)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/fs/jffs2/dir.c
// - fs/jffs2/file.c (GPL-2.0-or-later, see fs/jffs2/LICENCE)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/fs/jffs2/file.c
// - fs/jffs2/fs.c (GPL-2.0-or-later, see fs/jffs2/LICENCE)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/fs/jffs2/fs.c
//   Original author: David Woodhouse
// Modified for NARF (Rust rewrite). 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! The VFS face of a JFFS2 mount: one [`Jffs2Node`] per looked-up inode,
//! serving both [`FileOps`] and [`DirOps`].
//!
//! The whole filesystem is in memory after mount, behind one async
//! mutex (Linux's `c->alloc_sem` plus each inode's `f->sem`). The
//! synchronous VFS hooks take it only when it is free; while a writer
//! holds it they answer from the node's last snapshot.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_filesystem::{
    DirEntry, DirOps, FileOps, FileType, FsError, FsFuture, InodeAttrs, Mode, NewDirAttrs,
    ReaddirEntry, Stat,
};
use narf_lib::sync::IrqSafeSpinLock;

use crate::format::*;
use crate::fs::{OpenInode, Stat as JStat};
use crate::write::{NewKind, SetAttr};
use crate::Jffs2Volume;
use narf_lib::tcb_arena::TcbArc;

/// One inode as the VFS sees it.
pub struct Jffs2Node {
    /// Before `vol`, which can go with it.
    _open: Arc<OpenInode>,
    vol: TcbArc<Jffs2Volume>,
    ino: u32,
    /// The inode as last read, for the synchronous hooks.
    snap: IrqSafeSpinLock<JStat>,
}

impl core::fmt::Debug for Jffs2Node {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Jffs2Node").field("ino", &self.ino).finish()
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

fn secs_ns(s: u32) -> u64 {
    u64::from(s) * 1_000_000_000
}

/// `s_time_min` 0 and `s_time_max` U32_MAX (`jffs2_do_fill_super`): a time
/// outside them is clamped, as `timestamp_truncate` does.
fn ns_secs(ns: narf_filesystem::WallNs) -> u32 {
    let (secs, _) = narf_filesystem::wall_ns_split(ns);
    secs.clamp(0, i64::from(u32::MAX)) as u32
}

/// A userspace `dev_t` (glibc's packing) as `(major, minor)`.
fn split_dev(dev: u64) -> (u32, u32) {
    let major = ((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff);
    let minor = (dev & 0xff) | ((dev >> 12) & !0xff);
    (major as u32, minor as u32)
}

impl Jffs2Node {
    /// A node for `ino`, which is there: the caller has the filesystem locked,
    /// or means the root.
    pub(crate) fn new(vol: TcbArc<Jffs2Volume>, ino: u32, st: JStat) -> TcbArc<Self> {
        TcbArc::new(Self {
            _open: vol.open.open(ino),
            vol,
            ino,
            snap: IrqSafeSpinLock::new(st),
        })
    }

    /// The inode now if the filesystem is free, else the last snapshot.
    fn current(&self) -> JStat {
        if let Some(mut fs) = self.vol.fs.try_lock() {
            if let Some(st) = fs.stat(self.ino) {
                *self.snap.lock() = st;
                return st;
            }
        }
        *self.snap.lock()
    }

    async fn refresh(&self) -> Result<JStat, FsError> {
        let mut fs = self.vol.lock_fs().await;
        let st = fs.stat(self.ino).ok_or(FsError::NotFound)?;
        *self.snap.lock() = st;
        Ok(st)
    }

    fn vfs_stat(st: &JStat) -> Stat {
        Stat {
            size: st.size,
            blocks: st.size.div_ceil(512),
            mode: Mode {
                file_type: file_type(st.mode),
                perms: (st.mode & 0o7777) as u16,
            },
            mtime_cycles: narf_time::ns_to_cycles(secs_ns(st.mtime)),
        }
    }

    fn attrs_of(&self, st: &JStat) -> InodeAttrs {
        InodeAttrs {
            nlink: st.nlink,
            dev: self.vol.dev,
            atime_ns: secs_ns(st.atime).into(),
            ctime_ns: secs_ns(st.ctime).into(),
            mtime_ns: secs_ns(st.mtime).into(),
            has_times: true,
            tracked: true,
            ..Default::default()
        }
    }

    /// A node for `ino`, read under the held lock.
    fn child(&self, fs: &mut crate::fs::Jffs2, ino: u32) -> Result<TcbArc<Self>, FsError> {
        let st = fs.stat(ino).ok_or(FsError::NotFound)?;
        Ok(Self::new(self.vol.clone(), ino, st))
    }

    fn name_bytes(name: &str) -> &[u8] {
        name.as_bytes()
    }

    async fn setattr(&self, attr: SetAttr) -> Result<(), FsError> {
        let mut fs = self.vol.lock_fs().await;
        fs.setattr(self.ino, attr)?;
        if let Some(st) = fs.stat(self.ino) {
            *self.snap.lock() = st;
        }
        Ok(())
    }

    async fn create_node(
        &self,
        name: &str,
        kind: NewKind<'_>,
        perms: u32,
        uid: u32,
        gid: u32,
    ) -> Result<TcbArc<Self>, FsError> {
        let _path_mutation = narf_filesystem::begin_path_mutation(self, &[name]);
        let mut fs = self.vol.lock_fs().await;
        let ino = fs.create(self.ino, Self::name_bytes(name), kind, perms, uid, gid)?;
        self.child(&mut fs, ino)
    }

    /// The JFFS2 node behind a `DirOps` of the same mount.
    fn same_mount<'a>(&self, dir: &'a dyn DirOps) -> Result<&'a Jffs2Node, FsError> {
        let other = dir
            .as_any()
            .and_then(|a| a.downcast_ref::<Jffs2Node>())
            .ok_or(FsError::CrossDevice)?;
        if !TcbArc::ptr_eq(&self.vol, &other.vol) {
            return Err(FsError::CrossDevice);
        }
        Ok(other)
    }
}

impl FileOps for Jffs2Node {
    fn owners(&self) -> (u32, u32) {
        let st = self.current();
        (st.uid, st.gid)
    }

    fn ino(&self) -> u64 {
        u64::from(self.ino)
    }

    fn inode_attrs(&self) -> InodeAttrs {
        let st = self.current();
        self.attrs_of(&st)
    }

    fn can_poll(&self) -> bool {
        narf_filesystem::fs_inode_can_poll(file_type(self.current().mode))
    }

    fn rdev(&self) -> u64 {
        let (major, minor) = self.current().rdev;
        u64::from(new_encode_dev(major, minor))
    }

    /// `jffs2_read_folio` / `jffs2_get_link`: file data, or a symlink's
    /// target.
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            let mut fs = self.vol.lock_fs().await;
            match fs.read(self.ino, offset, buf) {
                Err(FsError::IsADirectory) => Err(FsError::InvalidPath),
                r => r,
            }
        })
    }

    fn write<'a>(&'a self, offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            let mut fs = self.vol.lock_fs().await;
            let n = match fs.write(self.ino, offset, buf) {
                Err(FsError::IsADirectory) => return Err(FsError::InvalidPath),
                r => r?,
            };
            if let Some(st) = fs.stat(self.ino) {
                *self.snap.lock() = st;
            }
            Ok(n)
        })
    }

    fn stat(&self) -> Stat {
        Self::vfs_stat(&self.current())
    }

    fn stat_async<'a>(&'a self) -> FsFuture<'a, Stat> {
        Box::pin(async move { Ok(Self::vfs_stat(&self.refresh().await?)) })
    }

    fn truncate<'a>(&'a self, len: u64) -> FsFuture<'a, ()> {
        Box::pin(async move {
            if len < self.current().size {
                narf_filesystem::unmap_mapping_range(self, len)?;
            }
            self.setattr(SetAttr {
                size: Some(len),
                ..SetAttr::default()
            })
            .await
        })
    }

    fn set_owners<'a>(&'a self, uid: u32, gid: u32) -> FsFuture<'a, ()> {
        Box::pin(async move {
            self.setattr(SetAttr {
                uid: (uid != u32::MAX).then_some(uid),
                gid: (gid != u32::MAX).then_some(gid),
                ..SetAttr::default()
            })
            .await
        })
    }

    fn set_perms<'a>(&'a self, perms: u16) -> FsFuture<'a, ()> {
        Box::pin(async move {
            self.setattr(SetAttr {
                perms: Some(u32::from(perms)),
                ..SetAttr::default()
            })
            .await
        })
    }

    fn set_times(
        &self,
        atime_ns: Option<narf_filesystem::WallNs>,
        mtime_ns: Option<narf_filesystem::WallNs>,
    ) -> Result<(), FsError> {
        let mut fs = self.vol.fs.try_lock().ok_or(FsError::WouldBlock)?;
        fs.setattr(
            self.ino,
            SetAttr {
                atime: atime_ns.map(ns_secs),
                mtime: mtime_ns.map(ns_secs),
                ..SetAttr::default()
            },
        )?;
        if let Some(st) = fs.stat(self.ino) {
            *self.snap.lock() = st;
        }
        Ok(())
    }

    fn set_times_async<'a>(
        &'a self,
        atime_ns: Option<narf_filesystem::WallNs>,
        mtime_ns: Option<narf_filesystem::WallNs>,
    ) -> FsFuture<'a, ()> {
        Box::pin(async move {
            self.setattr(SetAttr {
                atime: atime_ns.map(ns_secs),
                mtime: mtime_ns.map(ns_secs),
                ..SetAttr::default()
            })
            .await
        })
    }

    /// Every write goes straight to flash (LINUX-GAP: no NAND write
    /// buffer to flush), so there is nothing to sync.
    fn fsync<'a>(&'a self, _data_only: bool) -> FsFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
}

impl DirOps for Jffs2Node {
    fn ino(&self) -> u64 {
        u64::from(self.ino)
    }

    fn dcache_identity(&self) -> (usize, u64, u64) {
        (
            TcbArc::as_ptr(&self.vol) as *const () as usize,
            0,
            u64::from(self.ino),
        )
    }

    fn dir_mode(&self) -> u16 {
        (self.current().mode & 0o7777) as u16
    }

    fn set_dir_times_async<'a>(
        &'a self,
        atime_ns: Option<narf_filesystem::WallNs>,
        mtime_ns: Option<narf_filesystem::WallNs>,
    ) -> FsFuture<'a, ()> {
        FileOps::set_times_async(self, atime_ns, mtime_ns)
    }

    fn set_dir_mode_async<'a>(&'a self, perms: u16) -> FsFuture<'a, ()> {
        Box::pin(async move {
            self.setattr(SetAttr {
                perms: Some(u32::from(perms)),
                ..SetAttr::default()
            })
            .await
        })
    }

    fn dir_owners(&self) -> (u32, u32) {
        let st = self.current();
        (st.uid, st.gid)
    }

    fn set_dir_owners_async<'a>(&'a self, uid: u32, gid: u32) -> FsFuture<'a, ()> {
        FileOps::set_owners(self, uid, gid)
    }

    fn dir_mtime_ns(&self) -> narf_filesystem::WallNs {
        secs_ns(self.current().mtime).into()
    }

    fn inode_attrs(&self) -> InodeAttrs {
        let st = self.current();
        self.attrs_of(&st)
    }

    fn lookup(&self, name: &str) -> Option<TcbArc<dyn FileOps>> {
        self.try_lookup(name).ok()
    }

    /// Answered only when the filesystem is free; a busy one says
    /// `Unsupported`, so the VFS waits on [`Self::lookup_async`].
    fn try_lookup(&self, name: &str) -> Result<TcbArc<dyn FileOps>, FsError> {
        let mut fs = self.vol.fs.try_lock().ok_or(FsError::Unsupported)?;
        let (ino, _) = fs
            .lookup(self.ino, name.as_bytes())
            .ok_or(FsError::NotFound)?;
        Ok(self.child(&mut fs, ino)? as TcbArc<dyn FileOps>)
    }

    fn try_lookup_dir(&self, name: &str) -> Result<TcbArc<dyn DirOps>, FsError> {
        let mut fs = self.vol.fs.try_lock().ok_or(FsError::Unsupported)?;
        let (ino, _) = fs
            .lookup(self.ino, name.as_bytes())
            .ok_or(FsError::NotFound)?;
        let child = self.child(&mut fs, ino)?;
        if child.snap.lock().mode & S_IFMT != S_IFDIR {
            return Err(FsError::InvalidPath);
        }
        Ok(child as TcbArc<dyn DirOps>)
    }

    fn lookup_dir(&self, name: &str) -> Option<TcbArc<dyn DirOps>> {
        self.try_lookup_dir(name).ok()
    }

    fn lookup_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            let mut fs = self.vol.lock_fs().await;
            let (ino, _) = fs
                .lookup(self.ino, name.as_bytes())
                .ok_or(FsError::NotFound)?;
            Ok(self.child(&mut fs, ino)? as TcbArc<dyn FileOps>)
        })
    }

    fn lookup_dir_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        Box::pin(async move {
            let mut fs = self.vol.lock_fs().await;
            let (ino, _) = fs
                .lookup(self.ino, name.as_bytes())
                .ok_or(FsError::NotFound)?;
            let child = self.child(&mut fs, ino)?;
            if child.snap.lock().mode & S_IFMT != S_IFDIR {
                return Err(FsError::InvalidPath);
            }
            Ok(child as TcbArc<dyn DirOps>)
        })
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
            let fs = self.vol.lock_fs().await;
            let list = fs.readdir(self.ino).ok_or(FsError::NotFound)?;
            Ok(list
                .into_iter()
                .skip(cursor)
                .take(max)
                .map(|(n, _, mode, _)| (String::from_utf8_lossy(&n).into_owned(), file_type(mode)))
                .collect())
        })
    }

    /// `jffs2_readdir`. An entry's position is its dirent version plus
    /// two, past `DIR_POS_FIRST`.
    fn readdir_async<'a>(&'a self, pos: u64, max: usize) -> FsFuture<'a, Vec<ReaddirEntry>> {
        Box::pin(async move {
            let fs = self.vol.lock_fs().await;
            let list = fs.readdir(self.ino).ok_or(FsError::NotFound)?;
            let from = pos.max(narf_filesystem::DIR_POS_FIRST);
            Ok(list
                .into_iter()
                .map(|(n, _, mode, v)| (n, mode, u64::from(v) + narf_filesystem::DIR_POS_FIRST))
                .filter(|&(_, _, at)| at > from)
                .take(max)
                .map(|(n, mode, at)| ReaddirEntry {
                    name: String::from_utf8_lossy(&n).into_owned(),
                    file_type: file_type(mode),
                    next: at,
                })
                .collect())
        })
    }

    fn create<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            Ok(self.create_node(name, NewKind::File, 0o644, 0, 0).await? as TcbArc<dyn FileOps>)
        })
    }

    fn create_with_attrs<'a>(
        &'a self,
        name: &'a str,
        perms: u16,
        uid: u32,
        gid: u32,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            Ok(self
                .create_node(name, NewKind::File, u32::from(perms), uid, gid)
                .await? as TcbArc<dyn FileOps>)
        })
    }

    fn create_socket<'a>(&'a self, name: &'a str, perms: u16) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            Ok(self
                .create_node(
                    name,
                    NewKind::Special(S_IFSOCK, (0, 0)),
                    u32::from(perms),
                    0,
                    0,
                )
                .await? as TcbArc<dyn FileOps>)
        })
    }

    fn create_socket_with_attrs<'a>(
        &'a self,
        name: &'a str,
        perms: u16,
        uid: u32,
        gid: u32,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            Ok(self
                .create_node(
                    name,
                    NewKind::Special(S_IFSOCK, (0, 0)),
                    u32::from(perms),
                    uid,
                    gid,
                )
                .await? as TcbArc<dyn FileOps>)
        })
    }

    /// `jffs2_mknod`.
    fn mknod<'a>(
        &'a self,
        name: &'a str,
        ft: FileType,
        rdev: u64,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        self.mknod_with_attrs(name, ft, rdev, 0o600, 0, 0)
    }

    fn mknod_with_attrs<'a>(
        &'a self,
        name: &'a str,
        ft: FileType,
        rdev: u64,
        perms: u16,
        uid: u32,
        gid: u32,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            let mode = match ft {
                FileType::Special => S_IFCHR,
                FileType::Block => S_IFBLK,
                FileType::Fifo => S_IFIFO,
                FileType::Socket => S_IFSOCK,
                _ => return Err(FsError::Unsupported),
            };
            let kind = NewKind::Special(mode, split_dev(rdev));
            let made = self.create_node(name, kind, u32::from(perms), uid, gid);
            Ok(made.await? as TcbArc<dyn FileOps>)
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

    fn mkdir_with_attrs<'a>(
        &'a self,
        name: &'a str,
        attrs: NewDirAttrs,
    ) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        Box::pin(async move {
            let perms = u32::from(attrs.perms);
            let made = self.create_node(name, NewKind::Dir, perms, attrs.uid, attrs.gid);
            Ok(made.await? as TcbArc<dyn DirOps>)
        })
    }

    fn symlink<'a>(&'a self, name: &'a str, target: &'a str) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        self.symlink_with_owner(name, target, 0, 0)
    }

    fn symlink_with_owner<'a>(
        &'a self,
        name: &'a str,
        target: &'a str,
        uid: u32,
        gid: u32,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            Ok(self
                .create_node(name, NewKind::Symlink(target.as_bytes()), 0o777, uid, gid)
                .await? as TcbArc<dyn FileOps>)
        })
    }

    fn unlink<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let _path_mutation = narf_filesystem::begin_path_mutation(self, &[name]);
            let mut fs = self.vol.lock_fs().await;
            fs.unlink(self.ino, name.as_bytes(), false)
        })
    }

    fn rmdir<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let _path_mutation = narf_filesystem::begin_path_mutation(self, &[name]);
            let mut fs = self.vol.lock_fs().await;
            fs.unlink(self.ino, name.as_bytes(), true)
        })
    }

    fn rename<'a>(&'a self, old_name: &'a str, new_name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let _path_mutation = narf_filesystem::begin_path_mutation(self, &[old_name, new_name]);
            let mut fs = self.vol.lock_fs().await;
            fs.rename(
                self.ino,
                old_name.as_bytes(),
                self.ino,
                new_name.as_bytes(),
                false,
            )
        })
    }

    /// `jffs2_rename`; of the flags only `RENAME_NOREPLACE` is supported,
    /// as on Linux.
    fn rename_to<'a>(
        &'a self,
        old_name: &'a str,
        new_dir: &'a dyn DirOps,
        new_name: &'a str,
        flags: u32,
    ) -> FsFuture<'a, ()> {
        Box::pin(async move {
            const RENAME_NOREPLACE: u32 = 1;
            if flags & !RENAME_NOREPLACE != 0 {
                return Err(FsError::Unsupported);
            }
            let dest = self.same_mount(new_dir)?;
            let _src = narf_filesystem::begin_path_mutation(self, &[old_name]);
            let _dst = narf_filesystem::begin_path_mutation(dest, &[new_name]);
            let mut fs = self.vol.lock_fs().await;
            fs.rename(
                self.ino,
                old_name.as_bytes(),
                dest.ino,
                new_name.as_bytes(),
                flags & RENAME_NOREPLACE != 0,
            )
        })
    }

    fn link<'a>(&'a self, old_name: &'a str, new_name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let _path_mutation = narf_filesystem::begin_path_mutation(self, &[new_name]);
            let mut fs = self.vol.lock_fs().await;
            let (ino, _) = fs
                .lookup(self.ino, old_name.as_bytes())
                .ok_or(FsError::NotFound)?;
            fs.link(self.ino, new_name.as_bytes(), ino)
        })
    }

    fn link_to<'a>(
        &'a self,
        old_name: &'a str,
        new_dir: &'a dyn DirOps,
        new_name: &'a str,
    ) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let dest = self.same_mount(new_dir)?;
            let _path_mutation = narf_filesystem::begin_path_mutation(dest, &[new_name]);
            let mut fs = self.vol.lock_fs().await;
            let (ino, _) = fs
                .lookup(self.ino, old_name.as_bytes())
                .ok_or(FsError::NotFound)?;
            fs.link(dest.ino, new_name.as_bytes(), ino)
        })
    }

    fn as_any(&self) -> Option<&dyn core::any::Any> {
        Some(self)
    }

    fn fsync<'a>(&'a self, _data_only: bool) -> FsFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
}
