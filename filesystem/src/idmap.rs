// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! ID-mapped mounts (Linux `fs/mnt_idmapping.c`,
//! `Documentation/filesystems/idmappings.rst`).
//!
//! A mount made with `MOUNT_ATTR_IDMAP` shows its filesystem's owners through
//! an [`IdMap`]: what belongs to one id on disk belongs to another in the
//! mount, for `stat`, for permission checks, and for what is created or
//! chowned there. Linux passes the mount's `mnt_idmap` to every inode
//! operation. NARF's operations are reached from the mount's root, so the
//! mapping sits there: [`IdmappedFs`] wraps the filesystem, and whatever is
//! looked up through it is wrapped as well ([`IdmappedDir`],
//! [`IdmappedFile`]). Everything above the filesystem then sees and passes
//! only the mount's ids (`vfsuid_t`), everything in it only its own.
//!
//! An id the mapping leaves out is [`INVALID_ID`] in the mount: nobody owns
//! it, no capability reaches it, and the inode cannot be written.
//!
//! The wrappers forward every method, including `as_any` and the identities
//! ([`DirOps::dcache_identity`], [`FileOps::mmap_backing_identity`]): a file
//! is the same file through every mount of it. **A method added to one of the
//! traits, [`IoctlContext`] included, has to be forwarded here too.**
//!
//! LINUX-GAP: an access list entry for an id the mapping leaves out is left
//! out of the list. It matches nobody either way, but Linux shows it with id
//! -1, and lets a new file inherit it.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use narf_lib::tcb_arena::TcbArc;

use crate::posix_acl::{
    PosixAcl, ACL_GROUP, ACL_USER, XATTR_NAME_POSIX_ACL_ACCESS, XATTR_NAME_POSIX_ACL_DEFAULT,
};
use crate::{
    fifo, pipe_buffer, writeback, CacheStat, DirEntry, DirOps, DirStream, DrmFence, FileLock,
    FileOps, FileType, FsDqBlk, FsDqInfo, FsError, FsFuture, FsInstance, FsIoctlReply,
    FsMappingRange, FsQuotaInherit, FsStat, FsStatx, InodeAttrs, InodeKey, InstallFdError,
    IoctlContext, MessageOps, MmapBacking, MmapLifetime, MmapVmFlags, ModeCheck, NewDirAttrs,
    NewTimes, OpenedFile, PrivatePfnMap, QuotaKind, ReadOptions, ReaddirEntry, RemoteMm,
    ReservedFd, ServedCreate, Stat, StatSync, UserIo, WallNs, WriteOptions,
};

/// `INVALID_UID` / `INVALID_GID`: the owner of an inode whose own id has no
/// counterpart in the mount.
pub const INVALID_ID: u32 = u32::MAX;

const S_ISGID: u16 = 0o2000;

/// `XATTR_NAME_CAPS`, and the sizes and revisions of its value
/// (`struct vfs_ns_cap_data`).
const XATTR_NAME_CAPS: &str = "security.capability";
const XATTR_CAPS_SZ_2: usize = 20;
const XATTR_CAPS_SZ_3: usize = 24;
const VFS_CAP_REVISION_MASK: u32 = 0xFF00_0000;
const VFS_CAP_REVISION_2: u32 = 0x0200_0000;
const VFS_CAP_REVISION_3: u32 = 0x0300_0000;

/// One run of ids: the `count` from `fs` on in the filesystem are those from
/// `mount` on in the mount.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdRange {
    pub fs: u32,
    pub mount: u32,
    pub count: u32,
}

/// `struct mnt_idmap`.
#[derive(Debug, PartialEq, Eq)]
pub struct IdMap {
    uid: Vec<IdRange>,
    gid: Vec<IdRange>,
}

/// `id` moved from the run of `ranges` it is in, by its position there.
fn translate(
    ranges: &[IdRange],
    id: u32,
    from: fn(&IdRange) -> u32,
    to: fn(&IdRange) -> u32,
) -> Option<u32> {
    if id == INVALID_ID {
        return None;
    }
    ranges.iter().find_map(|range| {
        let at = id.checked_sub(from(range))?;
        (at < range.count)
            .then(|| to(range).checked_add(at))
            .flatten()
    })
}

impl IdMap {
    pub fn new(uid: Vec<IdRange>, gid: Vec<IdRange>) -> Arc<Self> {
        Arc::new(Self { uid, gid })
    }

    /// `make_vfsuid`.
    pub fn uid_in(&self, uid: u32) -> u32 {
        translate(&self.uid, uid, |range| range.fs, |range| range.mount).unwrap_or(INVALID_ID)
    }

    /// `make_vfsgid`.
    pub fn gid_in(&self, gid: u32) -> u32 {
        translate(&self.gid, gid, |range| range.fs, |range| range.mount).unwrap_or(INVALID_ID)
    }

    /// `from_vfsuid`.
    pub fn uid_from(&self, uid: u32) -> Option<u32> {
        translate(&self.uid, uid, |range| range.mount, |range| range.fs)
    }

    /// `from_vfsgid`.
    pub fn gid_from(&self, gid: u32) -> Option<u32> {
        translate(&self.gid, gid, |range| range.mount, |range| range.fs)
    }

    /// An inode's owners as the mount shows them (`i_uid_into_vfsuid`,
    /// `i_gid_into_vfsgid`).
    fn owners_in(&self, (uid, gid): (u32, u32)) -> (u32, u32) {
        (self.uid_in(uid), self.gid_in(gid))
    }

    /// The owners an inode gets for the mount's `uid` and `gid`. `EOVERFLOW`
    /// where one has no counterpart (`notify_change`, `fsuidgid_has_mapping`).
    fn owners_from(&self, uid: u32, gid: u32) -> Result<(u32, u32), FsError> {
        self.uid_from(uid)
            .zip(self.gid_from(gid))
            .ok_or(FsError::Overflow)
    }

    /// `notify_change` on an inode with these owners: "Don't allow
    /// modifications of files with invalid uids or gids unless those uids &
    /// gids are being made valid."
    fn check_owned(&self, owners: (u32, u32)) -> Result<(), FsError> {
        if crate::has_unmapped_id(self.owners_in(owners)) {
            return Err(FsError::Overflow);
        }
        Ok(())
    }

    /// An access list with the mount's ids. One that does not decode is left
    /// for whoever reads it to refuse.
    fn acl_in(&self, value: Vec<u8>) -> Vec<u8> {
        let Ok(Some(mut acl)) = PosixAcl::from_xattr(&value) else {
            return value;
        };
        acl.entries.retain_mut(|entry| {
            match entry.tag {
                ACL_USER => entry.id = self.uid_in(entry.id),
                ACL_GROUP => entry.id = self.gid_in(entry.id),
                _ => return true,
            }
            entry.id != INVALID_ID
        });
        acl.to_xattr()
    }

    /// The access list to store for one with the mount's ids
    /// (`vfs_set_acl_idmapped_mnt`). `posix_acl_valid` refuses an id without a
    /// counterpart.
    fn acl_from(&self, value: &[u8]) -> Result<Vec<u8>, FsError> {
        if value.is_empty() {
            return Ok(Vec::new());
        }
        let Some(mut acl) = PosixAcl::from_xattr(value)? else {
            return Ok(value.to_vec());
        };
        for entry in &mut acl.entries {
            let id = match entry.tag {
                ACL_USER => self.uid_from(entry.id),
                ACL_GROUP => self.gid_from(entry.id),
                _ => continue,
            };
            entry.id = id.ok_or(FsError::InvalidData)?;
        }
        Ok(acl.to_xattr())
    }

    /// File capabilities with the mount's root id. The old form without one
    /// means root on the filesystem, who may be someone else in the mount
    /// (`get_vfs_caps_from_disk`, `cap_inode_getsecurity`).
    fn caps_in(&self, value: Vec<u8>) -> Vec<u8> {
        match caps_root(&value) {
            Some(root) => {
                let mapped = self.uid_in(root);
                if mapped == root {
                    return value;
                }
                caps_with_root(&value, mapped)
            }
            None => value,
        }
    }

    /// `cap_convert_nscap`.
    fn caps_from(&self, value: &[u8]) -> Result<Vec<u8>, FsError> {
        let Some(root) = caps_root(value) else {
            return Ok(value.to_vec());
        };
        let root = self.uid_from(root).ok_or(FsError::InvalidData)?;
        Ok(caps_with_root(value, root))
    }

    fn xattr_in(&self, name: &str, value: Vec<u8>) -> Vec<u8> {
        match name {
            XATTR_NAME_POSIX_ACL_ACCESS | XATTR_NAME_POSIX_ACL_DEFAULT => self.acl_in(value),
            XATTR_NAME_CAPS => self.caps_in(value),
            _ => value,
        }
    }

    fn xattr_from(&self, name: &str, value: &[u8]) -> Result<Vec<u8>, FsError> {
        match name {
            XATTR_NAME_POSIX_ACL_ACCESS | XATTR_NAME_POSIX_ACL_DEFAULT => self.acl_from(value),
            XATTR_NAME_CAPS => self.caps_from(value),
            _ => Ok(value.to_vec()),
        }
    }

    /// The mode of an inode with these owners after an access list was set, one
    /// that had the mode `before` and has `after` now: `S_ISGID` stays only for
    /// a caller in the group, or capable over it (`posix_acl_update_mode`). The
    /// filesystem asked as well, but with its own ids.
    fn setgid_after_acl(&self, owners: (u32, u32), before: u16, after: u16) -> u16 {
        let (uid, gid) = self.owners_in(owners);
        if before & S_ISGID != 0 && crate::caller_in_group_or_capable(uid, gid) {
            after | S_ISGID
        } else {
            after & !S_ISGID
        }
    }

    fn dir(self: &Arc<Self>, inner: TcbArc<dyn DirOps>) -> TcbArc<dyn DirOps> {
        TcbArc::new(IdmappedDir {
            inner,
            map: Arc::clone(self),
        })
    }

    fn file(self: &Arc<Self>, inner: TcbArc<dyn FileOps>) -> TcbArc<dyn FileOps> {
        TcbArc::new(IdmappedFile {
            inner,
            map: Arc::clone(self),
        })
    }
}

/// The user a `security.capability` value belongs to; `None` for a value that
/// is not one this maps.
pub fn caps_root(value: &[u8]) -> Option<u32> {
    let word = |at: usize| Some(u32::from_le_bytes(value.get(at..at + 4)?.try_into().ok()?));
    match (value.len(), word(0)? & VFS_CAP_REVISION_MASK) {
        (XATTR_CAPS_SZ_2, VFS_CAP_REVISION_2) => Some(0),
        (XATTR_CAPS_SZ_3, VFS_CAP_REVISION_3) => word(XATTR_CAPS_SZ_2),
        _ => None,
    }
}

/// `value`, one with a [`caps_root`], as revision 3 for the user `root`.
pub fn caps_with_root(value: &[u8], root: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(XATTR_CAPS_SZ_3);
    out.extend_from_slice(&value[..XATTR_CAPS_SZ_2]);
    // The revision is the top byte of the first, little-endian, word.
    out[3] = (VFS_CAP_REVISION_3 >> 24) as u8;
    out.extend_from_slice(&root.to_le_bytes());
    out
}

/// `value`, one with a [`caps_root`], as revision 2, which names no user.
pub fn caps_without_root(value: &[u8]) -> Vec<u8> {
    let mut out = value[..XATTR_CAPS_SZ_2].to_vec();
    out[3] = (VFS_CAP_REVISION_2 >> 24) as u8;
    out
}

/// A filesystem as an ID-mapped mount shows it.
pub struct IdmappedFs {
    inner: TcbArc<dyn FsInstance>,
    map: Arc<IdMap>,
}

impl IdmappedFs {
    /// Mount `fs` with `map`, in place of any it has.
    pub fn mapped(fs: &TcbArc<dyn FsInstance>, map: Arc<IdMap>) -> TcbArc<dyn FsInstance> {
        TcbArc::new(Self {
            inner: Self::unmapped(fs),
            map,
        })
    }

    /// `fs` without an ID mapping.
    pub fn unmapped(fs: &TcbArc<dyn FsInstance>) -> TcbArc<dyn FsInstance> {
        fs.idmapped()
            .map_or_else(|| TcbArc::clone(fs), |(inner, _)| inner)
    }
}

struct IdmappedDir {
    inner: TcbArc<dyn DirOps>,
    map: Arc<IdMap>,
}

impl IdmappedDir {
    fn dir(&self, inner: TcbArc<dyn DirOps>) -> TcbArc<dyn DirOps> {
        self.map.dir(inner)
    }

    fn file(&self, inner: TcbArc<dyn FileOps>) -> TcbArc<dyn FileOps> {
        self.map.file(inner)
    }
}

struct IdmappedFile {
    inner: TcbArc<dyn FileOps>,
    map: Arc<IdMap>,
}

impl DirOps for IdmappedDir {
    fn fs_stack_depth(&self) -> u32 {
        self.inner.fs_stack_depth()
    }

    fn can_own(&self, uid: u32, gid: u32) -> bool {
        self.map
            .owners_from(uid, gid)
            .is_ok_and(|(uid, gid)| self.inner.can_own(uid, gid))
    }

    fn admits_caller(&self) -> bool {
        self.inner.admits_caller()
    }

    fn mode_check(&self) -> ModeCheck {
        self.inner.mode_check()
    }

    fn dir_attrs_due(&self, mask: u32, sync: StatSync) -> bool {
        self.inner.dir_attrs_due(mask, sync)
    }

    fn refresh_mode<'a>(&'a self) -> FsFuture<'a, ()> {
        self.inner.refresh_mode()
    }

    fn dir_allow_utime(&self) -> u16 {
        self.inner.dir_allow_utime()
    }

    fn dir_access<'a>(&'a self, mask: u32, real_ids: bool) -> FsFuture<'a, ()> {
        self.inner.dir_access(mask, real_ids)
    }

    fn ino(&self) -> u64 {
        self.inner.ino()
    }

    fn dcache_identity(&self) -> (usize, u64, u64) {
        self.inner.dcache_identity()
    }

    fn inode_key(&self) -> InodeKey {
        self.inner.inode_key()
    }

    fn rcu_walkable(&self) -> bool {
        self.inner.rcu_walkable()
    }

    fn dcache_case_insensitive(&self) -> bool {
        self.inner.dcache_case_insensitive()
    }

    fn lookup(&self, name: &str) -> Option<TcbArc<dyn FileOps>> {
        self.inner.lookup(name).map(|file| self.file(file))
    }

    fn lookup_dir(&self, name: &str) -> Option<TcbArc<dyn DirOps>> {
        self.inner.lookup_dir(name).map(|dir| self.dir(dir))
    }

    fn try_lookup(&self, name: &str) -> Result<TcbArc<dyn FileOps>, FsError> {
        Ok(self.file(self.inner.try_lookup(name)?))
    }

    fn try_lookup_dir(&self, name: &str) -> Result<TcbArc<dyn DirOps>, FsError> {
        Ok(self.dir(self.inner.try_lookup_dir(name)?))
    }

    fn entry_ino(&self, name: &str) -> Option<u64> {
        self.inner.entry_ino(name)
    }

    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        self.inner.iter()
    }

    fn enumerate(
        &self,
        cursor: usize,
        max: usize,
    ) -> alloc::vec::Vec<(alloc::string::String, FileType)> {
        self.inner.enumerate(cursor, max)
    }

    fn lookup_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move { Ok(self.file(self.inner.lookup_async(name).await?)) })
    }

    fn lookup_dir_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        Box::pin(async move { Ok(self.dir(self.inner.lookup_dir_async(name).await?)) })
    }

    fn enumerate_async<'a>(
        &'a self,
        cursor: usize,
        max: usize,
    ) -> FsFuture<'a, alloc::vec::Vec<(alloc::string::String, FileType)>> {
        self.inner.enumerate_async(cursor, max)
    }

    fn readdir_async<'a>(&'a self, pos: u64, max: usize) -> FsFuture<'a, Vec<ReaddirEntry>> {
        self.inner.readdir_async(pos, max)
    }

    fn open_dir<'a>(&'a self, flags: u32) -> Option<FsFuture<'a, TcbArc<dyn DirOps>>> {
        let opened = self.inner.open_dir(flags)?;
        Some(Box::pin(async move { Ok(self.dir(opened.await?)) }))
    }

    fn unopened(&self) -> Option<TcbArc<dyn DirOps>> {
        Some(self.dir(self.inner.unopened()?))
    }

    fn positioned(&self) -> bool {
        self.inner.positioned()
    }

    fn readdir_stream_async<'a>(
        &'a self,
        stream: &'a DirStream,
        pos: u64,
        max: usize,
    ) -> FsFuture<'a, Vec<ReaddirEntry>> {
        self.inner.readdir_stream_async(stream, pos, max)
    }

    fn dir_mode(&self) -> u16 {
        self.inner.dir_mode()
    }

    fn set_dir_mode(&self, perms: u16) {
        self.inner.set_dir_mode(perms)
    }

    fn set_dir_mode_async<'a>(&'a self, perms: u16) -> FsFuture<'a, ()> {
        Box::pin(async move {
            self.map.check_owned(self.inner.dir_owners())?;
            self.inner.set_dir_mode_async(perms).await
        })
    }

    fn set_dir_times_async<'a>(
        &'a self,
        atime_ns: Option<WallNs>,
        mtime_ns: Option<WallNs>,
    ) -> FsFuture<'a, ()> {
        Box::pin(async move {
            self.map.check_owned(self.inner.dir_owners())?;
            self.inner.set_dir_times_async(atime_ns, mtime_ns).await
        })
    }

    fn set_new_dir_times<'a>(&'a self, times: NewTimes) -> FsFuture<'a, ()> {
        Box::pin(async move {
            self.map.check_owned(self.inner.dir_owners())?;
            self.inner.set_new_dir_times(times).await
        })
    }

    fn dir_owners(&self) -> (u32, u32) {
        self.map.owners_in(self.inner.dir_owners())
    }

    fn set_dir_owners(&self, uid: u32, gid: u32) {
        if let Ok((uid, gid)) = self.map.owners_from(uid, gid) {
            self.inner.set_dir_owners(uid, gid);
        }
    }

    fn set_dir_owners_async<'a>(&'a self, uid: u32, gid: u32) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let (uid, gid) = self.map.owners_from(uid, gid)?;
            self.inner.set_dir_owners_async(uid, gid).await
        })
    }

    fn fsync<'a>(&'a self, data_only: bool) -> FsFuture<'a, ()> {
        self.inner.fsync(data_only)
    }

    fn syncfs<'a>(&'a self) -> FsFuture<'a, ()> {
        self.inner.syncfs()
    }

    fn ioctl_async<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        input: &'a [u8],
        out_size: usize,
    ) -> FsFuture<'a, FsIoctlReply> {
        self.inner.ioctl_async_scoped(cmd, arg, input, out_size)
    }

    fn ioctl_new_dir_async<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        input: &'a [u8],
        attrs: NewDirAttrs,
    ) -> FsFuture<'a, FsIoctlReply> {
        Box::pin(async move {
            let (uid, gid) = self.map.owners_from(attrs.uid, attrs.gid)?;
            let attrs = NewDirAttrs { uid, gid, ..attrs };
            self.inner
                .ioctl_new_dir_async_scoped(cmd, arg, input, attrs)
                .await
        })
    }

    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        self.inner.ioctl_domain()
    }

    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        context: &'a dyn IoctlContext,
    ) -> FsFuture<'a, u64> {
        Box::pin(async move {
            let context = IdmappedContext {
                inner: context,
                map: &self.map,
            };
            self.inner.ioctl_user_scoped(cmd, arg, &context).await
        })
    }

    fn snapshot_async<'a>(
        &'a self,
        source: TcbArc<dyn DirOps>,
        name: &'a str,
        readonly: bool,
    ) -> FsFuture<'a, ()> {
        self.inner.snapshot_async(source, name, readonly)
    }

    fn snapshot_with_quota_async<'a>(
        &'a self,
        source: TcbArc<dyn DirOps>,
        name: &'a str,
        readonly: bool,
        quota: FsQuotaInherit,
    ) -> FsFuture<'a, ()> {
        self.inner
            .snapshot_with_quota_async(source, name, readonly, quota)
    }

    fn unlink<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        self.inner.unlink(name)
    }

    fn create<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move { Ok(self.file(self.inner.create(name).await?)) })
    }

    fn create_with_attrs<'a>(
        &'a self,
        name: &'a str,
        perms: u16,
        uid: u32,
        gid: u32,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            let (uid, gid) = self.map.owners_from(uid, gid)?;
            Ok(self.file(self.inner.create_with_attrs(name, perms, uid, gid).await?))
        })
    }

    fn create_served<'a>(
        &'a self,
        what: ServedCreate<'a>,
        mode: u16,
    ) -> Option<FsFuture<'a, TcbArc<dyn FileOps>>> {
        let made = self.inner.create_served(what, mode)?;
        Some(Box::pin(async move { Ok(self.file(made.await?)) }))
    }

    fn create_socket<'a>(&'a self, name: &'a str, perms: u16) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move { Ok(self.file(self.inner.create_socket(name, perms).await?)) })
    }

    fn create_socket_with_attrs<'a>(
        &'a self,
        name: &'a str,
        perms: u16,
        uid: u32,
        gid: u32,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            let (uid, gid) = self.map.owners_from(uid, gid)?;
            Ok(self.file(
                self.inner
                    .create_socket_with_attrs(name, perms, uid, gid)
                    .await?,
            ))
        })
    }

    fn mknod<'a>(
        &'a self,
        name: &'a str,
        file_type: FileType,
        rdev: u64,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move { Ok(self.file(self.inner.mknod(name, file_type, rdev).await?)) })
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
            let (uid, gid) = self.map.owners_from(uid, gid)?;
            let made = (self.inner).mknod_with_attrs(name, file_type, rdev, perms, uid, gid);
            Ok(self.file(made.await?))
        })
    }

    fn mkdir<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        Box::pin(async move { Ok(self.dir(self.inner.mkdir(name).await?)) })
    }

    fn mkdir_with_attrs<'a>(
        &'a self,
        name: &'a str,
        attrs: NewDirAttrs,
    ) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        Box::pin(async move {
            let (uid, gid) = self.map.owners_from(attrs.uid, attrs.gid)?;
            let attrs = NewDirAttrs { uid, gid, ..attrs };
            Ok(self.dir(self.inner.mkdir_with_attrs(name, attrs).await?))
        })
    }

    fn mkdir_with_mode<'a>(
        &'a self,
        name: &'a str,
        mode: u16,
        umask: u16,
    ) -> Option<FsFuture<'a, TcbArc<dyn DirOps>>> {
        let made = self.inner.mkdir_with_mode(name, mode, umask)?;
        Some(Box::pin(async move { Ok(self.dir(made.await?)) }))
    }

    fn rmdir<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        self.inner.rmdir(name)
    }

    fn symlink<'a>(&'a self, name: &'a str, target: &'a str) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move { Ok(self.file(self.inner.symlink(name, target).await?)) })
    }

    fn symlink_with_owner<'a>(
        &'a self,
        name: &'a str,
        target: &'a str,
        uid: u32,
        gid: u32,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            let (uid, gid) = self.map.owners_from(uid, gid)?;
            let made = self.inner.symlink_with_owner(name, target, uid, gid);
            Ok(self.file(made.await?))
        })
    }

    fn rename<'a>(&'a self, old_name: &'a str, new_name: &'a str) -> FsFuture<'a, ()> {
        self.inner.rename(old_name, new_name)
    }

    fn rename_to<'a>(
        &'a self,
        old_name: &'a str,
        new_dir: &'a dyn DirOps,
        new_name: &'a str,
        flags: u32,
    ) -> FsFuture<'a, ()> {
        self.inner.rename_to(old_name, new_dir, new_name, flags)
    }

    fn rename_whiteout<'a>(
        &'a self,
        old_name: &'a str,
        new_dir: &'a dyn DirOps,
        new_name: &'a str,
        noreplace: bool,
        (uid, gid): (u32, u32),
    ) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let owner = self.map.owners_from(uid, gid)?;
            self.inner
                .rename_whiteout(old_name, new_dir, new_name, noreplace, owner)
                .await
        })
    }

    fn link<'a>(&'a self, old_name: &'a str, new_name: &'a str) -> FsFuture<'a, ()> {
        self.inner.link(old_name, new_name)
    }

    fn link_to<'a>(
        &'a self,
        old_name: &'a str,
        new_dir: &'a dyn DirOps,
        new_name: &'a str,
    ) -> FsFuture<'a, ()> {
        self.inner.link_to(old_name, new_dir, new_name)
    }

    fn as_any(&self) -> Option<&dyn core::any::Any> {
        self.inner.as_any()
    }

    fn check_open_child<'a>(&'a self, child: &'a dyn FileOps) -> Option<FsFuture<'a, ()>> {
        self.inner.check_open_child(child)
    }

    fn link_node<'a>(&'a self, name: &'a str, node: TcbArc<dyn FileOps>) -> FsFuture<'a, ()> {
        self.inner.link_node(name, node)
    }

    fn tmpfile<'a>(&'a self, mode: u32, uid: u32, gid: u32) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            let (uid, gid) = self.map.owners_from(uid, gid)?;
            Ok(self.file(self.inner.tmpfile(mode, uid, gid).await?))
        })
    }

    fn supports_exchange(&self) -> bool {
        self.inner.supports_exchange()
    }

    fn supports_tmpfile(&self) -> bool {
        self.inner.supports_tmpfile()
    }

    fn access_acl_present(&self) -> Option<bool> {
        self.inner.access_acl_present()
    }

    fn default_acl(&self) -> Option<Vec<u8>> {
        self.inner.default_acl().map(|acl| self.map.acl_in(acl))
    }

    fn dir_mtime_ns(&self) -> WallNs {
        self.inner.dir_mtime_ns()
    }

    fn dir_inode_flags(&self) -> u32 {
        self.inner.dir_inode_flags()
    }

    fn dir_fileattr_get<'a>(&'a self, fsx: bool) -> FsFuture<'a, crate::FileAttr> {
        self.inner.dir_fileattr_get(fsx)
    }

    fn dir_fileattr_set<'a>(&'a self, attr: crate::FileAttr) -> FsFuture<'a, ()> {
        self.inner.dir_fileattr_set(attr)
    }

    // "Atime updates will likely cause i_uid and i_gid to be written back
    // improprely if their true value is unknown to the vfs."
    fn dir_atime_needs_update(&self, relatime: bool) -> bool {
        !crate::has_unmapped_id(self.dir_owners()) && self.inner.dir_atime_needs_update(relatime)
    }

    fn update_dir_atime(&self) {
        self.inner.update_dir_atime()
    }

    fn inode_attrs(&self) -> InodeAttrs {
        self.inner.inode_attrs()
    }

    fn set_xattr<'a>(&'a self, name: &'a str, value: &'a [u8], flags: u32) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let value = self.map.xattr_from(name, value)?;
            let before = self.inner.dir_mode();
            self.inner.set_xattr(name, &value, flags).await?;
            if name == XATTR_NAME_POSIX_ACL_ACCESS {
                let after = self.inner.dir_mode();
                let perms = (self.map).setgid_after_acl(self.inner.dir_owners(), before, after);
                if perms != after {
                    self.inner.set_dir_mode_async(perms).await?;
                }
            }
            Ok(())
        })
    }

    fn get_xattr<'a>(&'a self, name: &'a str) -> FsFuture<'a, Vec<u8>> {
        Box::pin(async move {
            let value = self.inner.get_xattr(name).await?;
            Ok(self.map.xattr_in(name, value))
        })
    }

    fn list_xattr<'a>(&'a self) -> FsFuture<'a, Vec<u8>> {
        self.inner.list_xattr()
    }

    fn remove_xattr<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        self.inner.remove_xattr(name)
    }
}

impl FileOps for IdmappedFile {
    fn fs_stack_depth(&self) -> u32 {
        self.inner.fs_stack_depth()
    }

    fn unmapped(&self) -> Option<TcbArc<dyn FileOps>> {
        Some(TcbArc::clone(&self.inner))
    }

    fn admits_caller(&self) -> bool {
        self.inner.admits_caller()
    }

    fn setattr_forced(&self) -> bool {
        self.inner.setattr_forced()
    }

    fn access_acl_present(&self) -> Option<bool> {
        self.inner.access_acl_present()
    }

    fn signal_eventfd(&self) -> bool {
        self.inner.signal_eventfd()
    }

    fn hardware_clock(&self) -> Option<Arc<dyn narf_time::phc::HardwareClock>> {
        self.inner.hardware_clock()
    }

    fn ptp_clock(&self) -> Option<narf_time::phc::ClockHandle> {
        self.inner.ptp_clock()
    }

    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        self.inner.read(offset, buf)
    }

    fn read_with_options<'a>(
        &'a self,
        offset: u64,
        buf: &'a mut [u8],
        options: ReadOptions,
    ) -> FsFuture<'a, usize> {
        self.inner.read_with_options(offset, buf, options)
    }

    fn write<'a>(&'a self, offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        self.inner.write(offset, buf)
    }

    fn write_with_options<'a>(
        &'a self,
        offset: u64,
        buf: &'a [u8],
        options: WriteOptions,
    ) -> FsFuture<'a, usize> {
        self.inner.write_with_options(offset, buf, options)
    }

    fn write_refers_to(&self, buf: &[u8]) -> Option<(u64, usize)> {
        self.inner.write_refers_to(buf)
    }

    fn write_referring<'a>(&'a self, buf: &'a [u8], referred: &'a [u8]) -> FsFuture<'a, usize> {
        self.inner.write_referring(buf, referred)
    }

    fn sync_io(&self) -> bool {
        self.inner.sync_io()
    }

    fn read_now(&self, buf: &mut [u8]) -> Result<usize, FsError> {
        self.inner.read_now(buf)
    }

    fn write_now(&self, buf: &[u8]) -> Result<usize, FsError> {
        self.inner.write_now(buf)
    }

    fn arm_write_now(
        &self,
        id: u64,
        buf: &[u8],
        waker: &core::task::Waker,
    ) -> Option<core::task::Poll<u32>> {
        self.inner.arm_write_now(id, buf, waker)
    }

    fn write_hardware_led(&self, buf: &[u8]) -> Result<usize, FsError> {
        self.inner.write_hardware_led(buf)
    }

    fn stat(&self) -> Stat {
        self.inner.stat()
    }

    fn set_times(&self, atime_ns: Option<WallNs>, mtime_ns: Option<WallNs>) -> Result<(), FsError> {
        self.map.check_owned(self.inner.owners())?;
        self.inner.set_times(atime_ns, mtime_ns)
    }

    fn set_times_async<'a>(
        &'a self,
        atime_ns: Option<WallNs>,
        mtime_ns: Option<WallNs>,
    ) -> FsFuture<'a, ()> {
        Box::pin(async move {
            self.map.check_owned(self.inner.owners())?;
            self.inner.set_times_async(atime_ns, mtime_ns).await
        })
    }

    fn set_new_times<'a>(&'a self, times: NewTimes) -> FsFuture<'a, ()> {
        Box::pin(async move {
            self.map.check_owned(self.inner.owners())?;
            self.inner.set_new_times(times).await
        })
    }

    fn attrs_due(&self, mask: u32, sync: StatSync) -> bool {
        self.inner.attrs_due(mask, sync)
    }

    fn refresh_attrs<'a>(&'a self) -> FsFuture<'a, ()> {
        self.inner.refresh_attrs()
    }

    fn allow_utime(&self) -> u16 {
        self.inner.allow_utime()
    }

    fn ino(&self) -> u64 {
        self.inner.ino()
    }

    fn internal_name(&self) -> Option<alloc::string::String> {
        self.inner.internal_name()
    }

    fn anon_name(&self) -> Option<&'static str> {
        self.inner.anon_name()
    }

    fn show_fdinfo(&self, out: &mut alloc::string::String) {
        self.inner.show_fdinfo(out)
    }

    fn refresh_mode<'a>(&'a self) -> Option<FsFuture<'a, ()>> {
        self.inner.refresh_mode()
    }

    fn stat_async<'a>(&'a self) -> FsFuture<'a, Stat> {
        self.inner.stat_async()
    }

    fn statx_async<'a>(&'a self, flags: u32, mask: u32) -> FsFuture<'a, FsStatx> {
        Box::pin(async move {
            let mut stat = self.inner.statx_async(flags, mask).await?;
            (stat.uid, stat.gid) = self.map.owners_in((stat.uid, stat.gid));
            Ok(stat)
        })
    }

    fn truncate<'a>(&'a self, len: u64) -> FsFuture<'a, ()> {
        self.inner.truncate(len)
    }

    fn owners(&self) -> (u32, u32) {
        self.map.owners_in(self.inner.owners())
    }

    fn set_owners<'a>(&'a self, uid: u32, gid: u32) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let (uid, gid) = self.map.owners_from(uid, gid)?;
            self.inner.set_owners(uid, gid).await
        })
    }

    fn set_perms<'a>(&'a self, perms: u16) -> FsFuture<'a, ()> {
        Box::pin(async move {
            self.map.check_owned(self.inner.owners())?;
            self.inner.set_perms(perms).await
        })
    }

    fn flush<'a>(&'a self, lock_owner: u64) -> FsFuture<'a, ()> {
        self.inner.flush(lock_owner)
    }

    fn has_flush(&self) -> bool {
        self.inner.has_flush()
    }

    fn fsync<'a>(&'a self, data_only: bool) -> FsFuture<'a, ()> {
        self.inner.fsync(data_only)
    }

    fn fsync_range<'a>(&'a self, start: u64, end: u64, data_only: bool) -> FsFuture<'a, ()> {
        self.inner.fsync_range(start, end, data_only)
    }

    fn sync_file_range<'a>(&'a self, start: u64, end: u64, flags: u32) -> FsFuture<'a, ()> {
        self.inner.sync_file_range(start, end, flags)
    }

    fn syncfs<'a>(&'a self) -> FsFuture<'a, ()> {
        self.inner.syncfs()
    }

    fn set_xattr<'a>(&'a self, name: &'a str, value: &'a [u8], flags: u32) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let value = self.map.xattr_from(name, value)?;
            let before = self.inner.stat().mode.perms;
            self.inner.set_xattr(name, &value, flags).await?;
            if name == XATTR_NAME_POSIX_ACL_ACCESS {
                let after = self.inner.stat().mode.perms;
                let perms = (self.map).setgid_after_acl(self.inner.owners(), before, after);
                if perms != after {
                    self.inner.set_perms(perms).await?;
                }
            }
            Ok(())
        })
    }

    fn get_xattr<'a>(&'a self, name: &'a str) -> FsFuture<'a, Vec<u8>> {
        Box::pin(async move {
            let value = self.inner.get_xattr(name).await?;
            Ok(self.map.xattr_in(name, value))
        })
    }

    fn list_xattr<'a>(&'a self) -> FsFuture<'a, Vec<u8>> {
        self.inner.list_xattr()
    }

    fn remove_xattr<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        self.inner.remove_xattr(name)
    }

    fn cachestat_range(&self, first: u64, last: u64) -> Option<CacheStat> {
        self.inner.cachestat_range(first, last)
    }

    fn inode_flags(&self) -> u32 {
        self.inner.inode_flags()
    }

    fn set_inode_flags(&self, flags: u32) -> Result<(), FsError> {
        self.inner.set_inode_flags(flags)
    }

    fn fileattr_get<'a>(&'a self, fsx: bool) -> FsFuture<'a, crate::FileAttr> {
        self.inner.fileattr_get(fsx)
    }

    fn fileattr_set<'a>(&'a self, attr: crate::FileAttr) -> FsFuture<'a, ()> {
        self.inner.fileattr_set(attr)
    }

    // "Atime updates will likely cause i_uid and i_gid to be written back
    // improprely if their true value is unknown to the vfs."
    fn atime_needs_update(&self, relatime: bool) -> bool {
        !crate::has_unmapped_id(self.owners()) && self.inner.atime_needs_update(relatime)
    }

    fn update_atime(&self) {
        self.inner.update_atime()
    }

    fn inode_attrs(&self) -> InodeAttrs {
        self.inner.inode_attrs()
    }

    fn access<'a>(&'a self, mask: u32, real_ids: bool) -> FsFuture<'a, ()> {
        self.inner.access(mask, real_ids)
    }

    fn forbid_first_link(&self) {
        self.inner.forbid_first_link()
    }

    fn get_lock<'a>(&'a self, owner: u64, lock: FileLock) -> FsFuture<'a, FileLock> {
        self.inner.get_lock(owner, lock)
    }

    fn set_lock<'a>(&'a self, owner: u64, lock: FileLock, wait: bool) -> FsFuture<'a, ()> {
        self.inner.set_lock(owner, lock, wait)
    }

    fn fallocate_modes(&self) -> u32 {
        self.inner.fallocate_modes()
    }

    fn fallocate<'a>(&'a self, mode: u32, offset: u64, len: u64) -> FsFuture<'a, ()> {
        self.inner.fallocate(mode, offset, len)
    }

    fn supports_dontcache(&self) -> bool {
        self.inner.supports_dontcache()
    }

    fn drop_behind<'a>(&'a self, offset: u64, len: u64) -> FsFuture<'a, ()> {
        self.inner.drop_behind(offset, len)
    }

    fn seek<'a>(&'a self, offset: u64, whence: u32) -> FsFuture<'a, u64> {
        self.inner.seek(offset, whence)
    }

    fn seek_end<'a>(&'a self) -> FsFuture<'a, u64> {
        self.inner.seek_end()
    }

    fn llseek(&self, offset: i64, whence: u32) -> Option<Result<u64, i64>> {
        self.inner.llseek(offset, whence)
    }

    fn llseek_pos(&self, offset: i64, whence: u32, pos: u64) -> Option<Result<u64, i64>> {
        self.inner.llseek_pos(offset, whence, pos)
    }

    fn unsigned_offsets(&self) -> bool {
        self.inner.unsigned_offsets()
    }

    fn copy_file_range_to<'a>(
        &'a self,
        off_in: u64,
        out: &'a dyn FileOps,
        off_out: u64,
        len: u64,
        flags: u64,
    ) -> FsFuture<'a, u64> {
        self.inner
            .copy_file_range_to(off_in, out, off_out, len, flags)
    }

    fn bmap<'a>(&'a self, block: u64, block_size: u32) -> FsFuture<'a, u64> {
        self.inner.bmap(block, block_size)
    }

    fn swap_device(&self) -> Option<TcbArc<dyn narf_block::BlockDeviceSync>> {
        self.inner.swap_device()
    }

    fn block_limits(&self) -> Option<crate::block_node::BlockLimits> {
        self.inner.block_limits()
    }

    fn pin_blocks<'a>(&'a self) -> FsFuture<'a, ()> {
        self.inner.pin_blocks()
    }

    fn unpin_blocks(&self) {
        self.inner.unpin_blocks()
    }

    fn setup_mapping<'a>(
        &'a self,
        file_offset: u64,
        len: u64,
        flags: u64,
        memory_offset: u64,
    ) -> FsFuture<'a, ()> {
        self.inner
            .setup_mapping(file_offset, len, flags, memory_offset)
    }

    fn remove_mappings<'a>(&'a self, ranges: &'a [FsMappingRange]) -> FsFuture<'a, ()> {
        self.inner.remove_mappings(ranges)
    }

    fn poll_readiness(&self) -> u32 {
        self.inner.poll_readiness()
    }

    fn poll_readiness_at(&self, offset: u64) -> u32 {
        self.inner.poll_readiness_at(offset)
    }

    fn poll_readiness_for(&self, offset: u64, interest: u32) -> u32 {
        self.inner.poll_readiness_for(offset, interest)
    }

    fn with_readiness(&self, f: &mut dyn FnMut(&narf_lib::readiness::Readiness)) -> bool {
        self.inner.with_readiness(f)
    }

    fn arm_readiness(
        &self,
        task_id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<core::task::Poll<u32>> {
        self.inner.arm_readiness(task_id, interest, waker)
    }

    fn arm_readiness_exclusive(
        &self,
        task_id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<core::task::Poll<u32>> {
        self.inner.arm_readiness_exclusive(task_id, interest, waker)
    }

    fn arm_readiness_persistent(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<u32> {
        self.inner.arm_readiness_persistent(id, interest, waker)
    }

    fn arm_readiness_persistent_exclusive(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<u32> {
        self.inner
            .arm_readiness_persistent_exclusive(id, interest, waker)
    }

    fn disarm_readiness(&self, task_id: u64) -> bool {
        self.inner.disarm_readiness(task_id)
    }

    fn fasync_sets_owner(&self) -> bool {
        self.inner.fasync_sets_owner()
    }

    fn acknowledge_poll_readiness(&self, readiness: u32) -> u32 {
        self.inner.acknowledge_poll_readiness(readiness)
    }

    fn poll_deadline(&self) -> Option<u64> {
        self.inner.poll_deadline()
    }

    fn readiness_notifies(&self) -> bool {
        self.inner.readiness_notifies()
    }

    fn poll_requires_rescan(&self) -> bool {
        self.inner.poll_requires_rescan()
    }

    fn ioctl(&self, cmd: u32, arg: usize) -> Result<u64, FsError> {
        // Legacy sync dispatch enters the forwarded instance domain
        // directly; `ioctl_user_scoped` is the async entry.
        let _instance_scope = crate::ioctl_domain::enter_instance(self.inner.ioctl_domain());
        self.inner.ioctl(cmd, arg)
    }

    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        self.inner.ioctl_domain()
    }

    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        context: &'a dyn IoctlContext,
    ) -> FsFuture<'a, u64> {
        Box::pin(async move {
            let context = IdmappedContext {
                inner: context,
                map: &self.map,
            };
            self.inner.ioctl_user_scoped(cmd, arg, &context).await
        })
    }

    fn ioctl_async<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        input: &'a [u8],
        out_size: usize,
    ) -> FsFuture<'a, FsIoctlReply> {
        self.inner.ioctl_async_scoped(cmd, arg, input, out_size)
    }

    fn mmap_frames(&self, offset: u64, len: usize) -> Result<alloc::vec::Vec<u64>, FsError> {
        self.inner.mmap_frames(offset, len)
    }

    fn validate_mmap(
        &self,
        offset: u64,
        len: usize,
        prot: u32,
        flags: u32,
    ) -> Result<u32, FsError> {
        self.inner.validate_mmap(offset, len, prot, flags)
    }

    fn mmap_max_prot(&self, offset: u64) -> u32 {
        self.inner.mmap_max_prot(offset)
    }

    fn mmap_shared_max_prot(&self, offset: u64, prot: u32) -> u32 {
        self.inner.mmap_shared_max_prot(offset, prot)
    }

    fn mmap_backing(&self, offset: u64, len: usize) -> Result<MmapBacking, FsError> {
        self.inner.mmap_backing(offset, len)
    }

    fn mmap_shared_backing(
        &self,
        offset: u64,
        len: usize,
        prot: u32,
    ) -> Result<MmapBacking, FsError> {
        self.inner.mmap_shared_backing(offset, len, prot)
    }

    fn mmap_private_pfn(&self, offset: u64) -> Option<PrivatePfnMap> {
        self.inner.mmap_private_pfn(offset)
    }

    fn mmap_vm_flags(&self, offset: u64) -> MmapVmFlags {
        self.inner.mmap_vm_flags(offset)
    }

    fn chooses_mmap_address(&self) -> bool {
        self.inner.chooses_mmap_address()
    }

    fn mmap_object(&self, offset: u64, len: usize) -> Option<Result<crate::MmapObject, FsError>> {
        self.inner.mmap_object(offset, len)
    }

    fn mmap_published(&self, lifetime: Option<&Arc<dyn MmapLifetime>>) {
        self.inner.mmap_published(lifetime)
    }

    fn mmap_is_ram(&self) -> bool {
        self.inner.mmap_is_ram()
    }

    fn mmap_is_bpf_ram(&self) -> bool {
        self.inner.mmap_is_bpf_ram()
    }

    fn is_shmem(&self) -> bool {
        self.inner.is_shmem()
    }

    fn with_shared_policy(&self, f: &mut dyn FnMut(&narf_memory::SharedPolicy)) -> bool {
        self.inner.with_shared_policy(f)
    }

    fn supports_mmap_fault(&self) -> bool {
        self.inner.supports_mmap_fault()
    }

    fn mmap_pinned_file(&self, _own: TcbArc<dyn FileOps>) -> TcbArc<dyn FileOps> {
        // The mapping needs no owners.
        self.inner.mmap_pinned_file(TcbArc::clone(&self.inner))
    }

    fn prepare_shared_writable_mmap<'a>(&'a self) -> Option<FsFuture<'a, ()>> {
        self.inner.prepare_shared_writable_mmap()
    }

    fn prepare_shared_mmap<'a>(&'a self, offset: u64, len: usize) -> Option<FsFuture<'a, ()>> {
        self.inner.prepare_shared_mmap(offset, len)
    }

    fn dma_buf_vmap<'a>(&'a self) -> Option<FsFuture<'a, Arc<dyn crate::dma_buf::DmaBufVmap>>> {
        self.inner.dma_buf_vmap()
    }

    fn mmap_backing_identity(&self) -> usize {
        self.inner.mmap_backing_identity()
    }

    fn splice_read_page(
        &self,
        offset: u64,
        max: usize,
    ) -> Result<Option<pipe_buffer::SplicePage>, FsError> {
        self.inner.splice_read_page(offset, max)
    }

    fn mmap_lifetime(&self, offset: u64, len: usize) -> Option<alloc::sync::Arc<dyn MmapLifetime>> {
        self.inner.mmap_lifetime(offset, len)
    }

    fn mmap_fault_policy(&self) -> crate::MmapFaultPolicy {
        self.inner.mmap_fault_policy()
    }

    fn mmap_fault_async<'a>(&'a self, offset: u64) -> FsFuture<'a, u64> {
        self.inner.mmap_fault_async(offset)
    }

    fn mmap_fault(&self, offset: u64) -> Result<u64, FsError> {
        self.inner.mmap_fault(offset)
    }

    fn mmap_cache_generation(&self) -> Option<u64> {
        self.inner.mmap_cache_generation()
    }

    fn as_pty_master_id(&self) -> Option<u32> {
        self.inner.as_pty_master_id()
    }

    fn as_drm_card_index(&self) -> Option<u32> {
        self.inner.as_drm_card_index()
    }

    fn as_drm_render_index(&self) -> Option<u32> {
        self.inner.as_drm_render_index()
    }

    fn drm_take_out_fences(&self) -> alloc::vec::Vec<(u64, u64)> {
        self.inner.drm_take_out_fences()
    }

    fn drm_execbuf_fence(&self) -> Option<TcbArc<dyn DrmFence>> {
        self.inner.drm_execbuf_fence()
    }

    fn drm_execbuf_context(&self, ring_idx: u32) -> Option<u64> {
        self.inner.drm_execbuf_context(ring_idx)
    }

    fn as_prime_gem_handle(&self) -> Option<u32> {
        self.inner.as_prime_gem_handle()
    }

    fn drm_prime_export_file(&self, gem_handle: u32) -> Result<TcbArc<dyn FileOps>, FsError> {
        self.inner.drm_prime_export_file(gem_handle)
    }

    fn drm_prime_import_file(&self, dmabuf: &TcbArc<dyn FileOps>) -> Result<u32, FsError> {
        self.inner.drm_prime_import_file(dmabuf)
    }

    fn tty_id(&self) -> Option<u32> {
        self.inner.tty_id()
    }

    fn tty_fg_pgrp(&self) -> Option<u64> {
        self.inner.tty_fg_pgrp()
    }

    fn tty_session(&self) -> Option<u64> {
        self.inner.tty_session()
    }

    fn set_tty_fg_pgrp(&self, pgrp: u64) -> bool {
        self.inner.set_tty_fg_pgrp(pgrp)
    }

    fn tty_acquire_controlling(&self, arg: usize, readable: bool) -> Result<bool, FsError> {
        self.inner.tty_acquire_controlling(arg, readable)
    }

    fn tty_write_lock(&self) -> Option<crate::devfs_pty::PtyWriter<'_>> {
        self.inner.tty_write_lock()
    }

    fn tty_redirect(&self) -> Option<TcbArc<dyn FileOps>> {
        self.inner.tty_redirect()
    }

    fn tty_hung_up(&self) -> bool {
        self.inner.tty_hung_up()
    }

    fn tty_tostop(&self) -> bool {
        self.inner.tty_tostop()
    }

    fn as_dir(&self) -> Option<TcbArc<dyn DirOps>> {
        self.inner.as_dir().map(|dir| self.map.dir(dir))
    }

    fn rdev(&self) -> u64 {
        self.inner.rdev()
    }

    fn write_should_block(&self) -> bool {
        self.inner.write_should_block()
    }

    fn pipe_capacity(&self) -> Option<usize> {
        self.inner.pipe_capacity()
    }

    fn is_stream(&self) -> bool {
        self.inner.is_stream()
    }

    fn block_on_input(&self) -> bool {
        self.inner.block_on_input()
    }

    fn nonblock_read_eagain(&self) -> bool {
        self.inner.nonblock_read_eagain()
    }

    fn pidfd_target_pid(&self) -> Option<u64> {
        self.inner.pidfd_target_pid()
    }

    fn is_ptmx_clone(&self) -> bool {
        self.inner.is_ptmx_clone()
    }

    fn open_instance(&self) -> Option<TcbArc<dyn FileOps>> {
        self.inner.open_instance().map(|file| self.map.file(file))
    }

    fn open_instance_checked(&self, write: bool) -> Result<Option<TcbArc<dyn FileOps>>, FsError> {
        let file = self.inner.open_instance_checked(write)?;
        Ok(file.map(|file| self.map.file(file)))
    }

    fn open_with(
        &self,
        flags: u32,
        context: &dyn IoctlContext,
    ) -> Result<Option<TcbArc<dyn FileOps>>, FsError> {
        let context = IdmappedContext {
            inner: context,
            map: &self.map,
        };
        let file = self.inner.open_with(flags, &context)?;
        Ok(file.map(|file| self.map.file(file)))
    }

    fn open_file<'a>(
        &'a self,
        flags: u32,
        made: bool,
    ) -> Option<FsFuture<'a, TcbArc<dyn FileOps>>> {
        let opened = self.inner.open_file(flags, made)?;
        Some(Box::pin(async move { Ok(self.map.file(opened.await?)) }))
    }

    fn truncated_by_open(&self) -> bool {
        self.inner.truncated_by_open()
    }

    fn unopened(&self) -> Option<TcbArc<dyn FileOps>> {
        Some(self.map.file(self.inner.unopened()?))
    }

    fn status_flags_changed(&self, flags: u32, mask: u32) {
        self.inner.status_flags_changed(flags, mask)
    }

    fn positioned(&self) -> bool {
        self.inner.positioned()
    }

    fn read_ahead_pages(&self) -> Option<u32> {
        self.inner.read_ahead_pages()
    }

    fn read_ahead<'a>(&'a self, offset: u64, len: u64, needed: u64) -> FsFuture<'a, ()> {
        self.inner.read_ahead(offset, len, needed)
    }

    fn kills_suidgid(&self) -> bool {
        self.inner.kills_suidgid()
    }

    fn user_io(&self) -> Option<&dyn UserIo> {
        self.inner.user_io()
    }

    fn message_ops(&self) -> Option<&dyn MessageOps> {
        self.inner.message_ops()
    }

    fn fifo_shared(&self) -> Option<Arc<fifo::FifoShared>> {
        self.inner.fifo_shared()
    }

    fn mq_queue_id(&self) -> Option<u64> {
        self.inner.mq_queue_id()
    }

    fn inotify_instance(&self) -> Option<u64> {
        self.inner.inotify_instance()
    }

    fn fanotify_instance(&self) -> Option<u64> {
        self.inner.fanotify_instance()
    }

    fn inode_key(&self) -> InodeKey {
        self.inner.inode_key()
    }

    fn fs_context_id(&self) -> Option<u64> {
        self.inner.fs_context_id()
    }

    fn mount_object_id(&self) -> Option<u64> {
        self.inner.mount_object_id()
    }

    fn pipe_peek(&self, max: usize) -> Option<alloc::vec::Vec<u8>> {
        self.inner.pipe_peek(max)
    }

    fn as_any(&self) -> Option<&dyn core::any::Any> {
        self.inner.as_any()
    }

    fn can_poll(&self) -> bool {
        self.inner.can_poll()
    }
}

impl fmt::Debug for IdmappedFs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdmappedFs")
            .field("map", &self.map)
            .finish_non_exhaustive()
    }
}

/// The caller of an ioctl, asked about owners by a filesystem that knows only
/// its own ids.
struct IdmappedContext<'a> {
    inner: &'a dyn IoctlContext,
    map: &'a IdMap,
}

impl IoctlContext for IdmappedContext<'_> {
    fn want_write(&self) -> Result<(), FsError> {
        self.inner.want_write()
    }

    fn inode_owner_or_capable(&self, uid: u32, gid: u32) -> bool {
        let (uid, gid) = self.map.owners_in((uid, gid));
        self.inner.inode_owner_or_capable(uid, gid)
    }

    fn read(&self, address: u64, destination: &mut [u8]) -> Result<(), FsError> {
        self.inner.read(address, destination)
    }

    fn write(&self, address: u64, source: &[u8]) -> Result<(), FsError> {
        self.inner.write(address, source)
    }

    fn read_u64_acquire(&self, address: u64) -> Result<u64, FsError> {
        self.inner.read_u64_acquire(address)
    }

    fn write_u64_release(&self, address: u64, value: u64) -> Result<(), FsError> {
        self.inner.write_u64_release(address, value)
    }

    fn nonblocking(&self) -> bool {
        self.inner.nonblocking()
    }

    fn in_compat_syscall(&self) -> bool {
        self.inner.in_compat_syscall()
    }

    fn writable(&self) -> bool {
        self.inner.writable()
    }

    fn capable(&self, cap: u32) -> bool {
        self.inner.capable(cap)
    }

    fn fsuid(&self) -> Option<u32> {
        self.inner.fsuid()
    }

    fn euid(&self) -> Option<u32> {
        self.inner.euid()
    }

    fn uid(&self) -> Option<u32> {
        self.inner.uid()
    }

    fn in_egroup(&self, gid: u32) -> bool {
        self.inner.in_egroup(gid)
    }

    fn make_kuid(&self, uid: u32) -> Option<u32> {
        self.inner.make_kuid(uid)
    }

    fn make_kgid(&self, gid: u32) -> Option<u32> {
        self.inner.make_kgid(gid)
    }

    fn net_ns(&self) -> Option<Arc<dyn crate::NetNs>> {
        self.inner.net_ns()
    }

    fn net_ns_by_id(&self, id: u64) -> Option<Arc<dyn crate::NetNs>> {
        self.inner.net_ns_by_id(id)
    }

    fn install_net_ns(&self, id: u64) -> Result<i32, FsError> {
        self.inner.install_net_ns(id)
    }

    fn pin_user_pages(
        &self,
        address: u64,
        pages: u64,
        writable: bool,
    ) -> Result<Vec<narf_memory::address_space::UserPagePin>, FsError> {
        self.inner.pin_user_pages(address, pages, writable)
    }

    fn mmu_interval_notifier(
        &self,
        address: u64,
        length: u64,
        ops: Arc<dyn narf_memory::mmu_notifier::MmuIntervalNotifierOps>,
    ) -> Result<narf_memory::mmu_notifier::MmuIntervalNotifier, FsError> {
        self.inner.mmu_interval_notifier(address, length, ops)
    }

    fn address_space_identity(&self) -> Option<u64> {
        self.inner.address_space_identity()
    }

    fn next_mapped(&self, start: u64, end: u64) -> Option<u64> {
        self.inner.next_mapped(start, end)
    }

    fn remote_mm(&self) -> Option<Arc<dyn RemoteMm>> {
        self.inner.remote_mm()
    }

    fn file(&self, fd: i32) -> Result<TcbArc<dyn FileOps>, FsError> {
        self.inner.file(fd)
    }

    fn file_opened(&self, fd: i32) -> Result<OpenedFile, FsError> {
        self.inner.file_opened(fd)
    }

    fn process_id(&self) -> u32 {
        self.inner.process_id()
    }

    fn sync_file_fences(&self, fd: i32) -> Option<Vec<TcbArc<dyn DrmFence>>> {
        self.inner.sync_file_fences(fd)
    }

    fn install_sync_file(
        &self,
        fences: Vec<TcbArc<dyn DrmFence>>,
        report: &mut dyn FnMut(i32) -> Result<(), FsError>,
    ) -> Result<i32, InstallFdError> {
        self.inner.install_sync_file(fences, report)
    }

    fn restart_after(&self, repoll_ns: u64) -> bool {
        self.inner.restart_after(repoll_ns)
    }

    fn restart_on(
        &self,
        repoll_ns: u64,
        make_hint: &mut dyn FnMut() -> Option<FsFuture<'static, bool>>,
    ) -> bool {
        self.inner.restart_on(repoll_ns, make_hint)
    }

    fn install_file(&self, file: TcbArc<dyn FileOps>, cloexec: bool) -> Result<i32, FsError> {
        self.inner.install_file(file, cloexec)
    }

    fn reserve_fd(&self, cloexec: bool) -> Result<Box<dyn ReservedFd>, FsError> {
        self.inner.reserve_fd(cloexec)
    }

    fn install_file_flags(
        &self,
        file: TcbArc<dyn FileOps>,
        cloexec: bool,
        status_flags: u32,
    ) -> Result<i32, FsError> {
        self.inner.install_file_flags(file, cloexec, status_flags)
    }
}

impl FsInstance for IdmappedFs {
    fn idmapped(&self) -> Option<(TcbArc<dyn FsInstance>, Arc<IdMap>)> {
        Some((TcbArc::clone(&self.inner), Arc::clone(&self.map)))
    }

    fn root(&self) -> TcbArc<dyn DirOps> {
        self.map.dir(self.inner.root())
    }

    fn name(&self) -> &str {
        self.inner.name()
    }

    fn owner_module(&self) -> Option<u64> {
        self.inner.owner_module()
    }

    fn backing_identity(&self) -> usize {
        self.inner.backing_identity()
    }

    fn inode_identity(&self) -> usize {
        self.inner.inode_identity()
    }

    fn superblock_identity(&self) -> (usize, u64) {
        self.inner.superblock_identity()
    }

    fn always_read_only(&self) -> bool {
        self.inner.always_read_only()
    }

    fn root_file(&self) -> Option<TcbArc<dyn FileOps>> {
        self.inner.root_file().map(|file| self.map.file(file))
    }

    fn show_options(&self) -> String {
        self.inner.show_options()
    }

    fn bdi(&self) -> Option<TcbArc<writeback::BackingDevInfo>> {
        self.inner.bdi()
    }

    fn kill_sb(&self) {
        self.inner.kill_sb()
    }

    fn put_super(&self) -> Vec<TcbArc<crate::SuperActive>> {
        self.inner.put_super()
    }

    fn show_devname(&self) -> Option<String> {
        self.inner.show_devname()
    }

    fn show_root(&self) -> String {
        self.inner.show_root()
    }

    fn fs_type(&self) -> &str {
        self.inner.fs_type()
    }

    fn finds_by_handle(&self) -> bool {
        self.inner.finds_by_handle()
    }

    fn looks_up_handles(&self) -> bool {
        self.inner.looks_up_handles()
    }

    fn magic(&self) -> u64 {
        self.inner.magic()
    }

    fn statfs_fsid(&self) -> Option<u64> {
        self.inner.statfs_fsid()
    }

    fn root_parent_ino<'a>(&'a self) -> FsFuture<'a, u64> {
        self.inner.root_parent_ino()
    }
    fn root_parent<'a>(&'a self) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        self.inner.root_parent()
    }

    fn statfs<'a>(&'a self) -> FsFuture<'a, FsStat> {
        self.inner.statfs()
    }

    fn reconfigure(&self, options: &str) -> Result<(), FsError> {
        self.inner.reconfigure(options)
    }

    fn reconfigure_sb(&self, sb_flags: u64, sb_mask: u64, options: &str) -> Result<(), FsError> {
        self.inner.reconfigure_sb(sb_flags, sb_mask, options)
    }

    fn reconfigure_sb_async<'a>(
        &'a self,
        sb_flags: u64,
        sb_mask: u64,
        options: &'a str,
    ) -> FsFuture<'a, ()> {
        self.inner.reconfigure_sb_async(sb_flags, sb_mask, options)
    }

    fn quota_on(&self, kind: QuotaKind) -> Result<(), FsError> {
        self.inner.quota_on(kind)
    }

    fn quota_off(&self, kind: QuotaKind) -> Result<(), FsError> {
        self.inner.quota_off(kind)
    }

    fn quota_get(&self, kind: QuotaKind, id: u32) -> Result<FsDqBlk, FsError> {
        self.inner.quota_get(kind, id)
    }

    fn quota_get_next(&self, kind: QuotaKind, id: u32) -> Result<(u32, FsDqBlk), FsError> {
        self.inner.quota_get_next(kind, id)
    }

    fn quota_set(&self, kind: QuotaKind, id: u32, blk: &FsDqBlk) -> Result<(), FsError> {
        self.inner.quota_set(kind, id, blk)
    }

    fn quota_get_info(&self, kind: QuotaKind) -> Result<FsDqInfo, FsError> {
        self.inner.quota_get_info(kind)
    }

    fn quota_set_info(&self, kind: QuotaKind, info: &FsDqInfo) -> Result<(), FsError> {
        self.inner.quota_set_info(kind, info)
    }

    fn quota_sync(&self) -> Result<(), FsError> {
        self.inner.quota_sync()
    }
}
