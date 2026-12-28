// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2006-2008 Nokia Corporation.
// Copyright (C) 2006, 2007 University of Szeged, Hungary
// Linux sources for portions of this file:
// - fs/ubifs/dir.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/fs/ubifs/dir.c
// - fs/ubifs/file.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/fs/ubifs/file.c
// - fs/ubifs/xattr.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/fs/ubifs/xattr.c
//   Original authors: Artem Bityutskiy, Adrian Hunter
// - fs/ubifs/crypto.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/fs/ubifs/crypto.c
//   Original authors: not named in the file (no copyright or author notice)
// - fs/ubifs/ioctl.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/fs/ubifs/ioctl.c
//   Original authors: Zoltan Sogor, Artem Bityutskiy, Adrian Hunter
// Modified for NARF (Rust rewrite). 2026-12-15. fscrypt on UBIFS (encrypted
// lookup and readdir, symlinks, the permitted-context check, the fscrypt
// ioctls) follows dir.c, file.c, crypto.c and ioctl.c; attribution updated
// 2026-12-16. The licence is GPL-2.0-only, as the Linux files it derives
// from are.
// Related Linux source (v7.3-rc4): fs/crypto/policy.c
// (`fscrypt_has_permitted_context`), fs/crypto/hooks.c (`fscrypt_get_symlink`,
// `fscrypt_symlink_getattr`), Documentation/filesystems/fscrypt.rst.
// Linux kernel credits: see LICENSES.md.

//! The VFS face of a UBIFS mount: one [`UbifsNode`] per looked-up
//! inode, serving both [`FileOps`] and [`DirOps`].
//!
//! A read-only mount never changes after it is made, so each node holds
//! its inode as read; the only state a node gains is its fscrypt key.
//!
//! An encrypted directory (`UBIFS_CRYPT_FL`, its context in the hidden
//! extended attribute "c") lists and resolves plaintext names once its
//! key is added, no-key names before: short ones carry the ciphertext,
//! long ones only the name hash and cookie (`ubifs_tnc_lookup_dh`). A
//! locked regular file cannot be opened (`ENOKEY`); an encrypted
//! symlink reads as its no-key name. Directories and symlinks under an
//! encrypted directory must share its policy (`EPERM` to look up), and so
//! must a regular file opened through one (`EPERM` to open,
//! [`DirOps::check_open_child`]). The fscrypt
//! ioctls work as on a read-only Linux mount: setting a policy is
//! `EROFS`, `FS_IOC_GET_ENCRYPTION_PWSALT` is `ENOTTY`.

use narf_lib::tcb_arena::TcbWeak;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;

use narf_filesystem::fscrypt::ioctl::{self as fsioctl, FscryptInode};
use narf_filesystem::fscrypt::{
    fname, Context, FsParams, InodeKey, InodeKind, Keyring, MasterKey, Policy, Setup,
};
use narf_filesystem::{
    DirEntry, DirOps, FileOps, FileType, FsError, FsFuture, InodeAttrs, IoctlContext, Mode,
    ReaddirEntry, Stat,
};
use narf_lib::sync::IrqSafeSpinLock;

use crate::format::*;
use crate::fs::*;
use crate::UbifsVolume;
use narf_lib::tcb_arena::TcbArc;

/// One inode as the VFS sees it.
pub struct UbifsNode {
    vol: TcbArc<UbifsVolume>,
    inode: Inode,
    self_weak: TcbWeak<UbifsNode>,
    /// The fscrypt key, once the inode is unlocked (`i_crypt_info`).
    crypt: IrqSafeSpinLock<Option<Arc<InodeKey>>>,
}

/// An inode's encryption state.
enum Crypt {
    Plain,
    Locked,
    Unlocked(Arc<InodeKey>),
}

/// `NAME_MAX`: the longest name a lookup encrypts.
const NAME_MAX: usize = 255;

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

/// A timestamp in nanoseconds.
fn ts_ns((sec, nsec): (i64, u32)) -> narf_filesystem::WallNs {
    narf_filesystem::wall_ns(sec, nsec)
}

impl UbifsNode {
    pub(crate) fn new(vol: TcbArc<UbifsVolume>, inode: Inode) -> TcbArc<Self> {
        TcbArc::new_cyclic(|weak| Self {
            vol,
            inode,
            self_weak: weak.clone(),
            crypt: IrqSafeSpinLock::new(None),
        })
    }

    /// `IS_ENCRYPTED` (`UBIFS_CRYPT_FL`).
    fn is_encrypted(&self) -> bool {
        self.inode.flags & UBIFS_CRYPT_FL != 0
    }

    fn crypt_kind(&self) -> InodeKind {
        match self.inode.mode & S_IFMT {
            S_IFDIR => InodeKind::Directory,
            S_IFLNK => InodeKind::Symlink,
            _ => InodeKind::Regular,
        }
    }

    /// `fscrypt_get_encryption_info`: unlock the inode if its key is
    /// present. A missing or unusable context is `EINVAL`.
    fn crypt_state(&self) -> Result<Crypt, FsError> {
        if !self.is_encrypted() {
            return Ok(Crypt::Plain);
        }
        if let Some(key) = self.crypt.lock().clone() {
            return Ok(Crypt::Unlocked(key));
        }
        let raw = match self.fs().crypt_context(self.inode.inum) {
            Err(FsError::NoData) => return Err(FsError::InvalidData),
            other => other?,
        };
        let ctx = Context::parse(&raw)?;
        let setup = InodeKey::setup(
            &self.vol.fscrypt,
            &ctx,
            u64::from(self.inode.inum),
            self.crypt_kind(),
            &self.vol.fscrypt_params(),
            &self.fs().uuid,
            false,
        )?;
        Ok(match setup {
            Setup::Unlocked(key) => {
                let key = self.crypt.lock().get_or_insert(key).clone();
                self.vol.track_unlocked(self.self_weak.clone());
                Crypt::Unlocked(key)
            }
            Setup::Locked => Crypt::Locked,
        })
    }

    /// Whether `mk` unlocked this inode.
    pub(crate) fn fscrypt_uses(&self, mk: &Arc<MasterKey>) -> bool {
        self.crypt
            .lock()
            .as_ref()
            .is_some_and(|key| Arc::ptr_eq(&key.master, mk))
    }

    /// Lock this inode if `mk` unlocked it: its key goes (the inode is
    /// evicted, `fscrypt_put_encryption_info`).
    pub(crate) fn fscrypt_lock(&self, mk: &Arc<MasterKey>) {
        let key = {
            let mut crypt = self.crypt.lock();
            if crypt
                .as_ref()
                .is_some_and(|key| Arc::ptr_eq(&key.master, mk))
            {
                crypt.take()
            } else {
                None
            }
        };
        drop(key);
    }

    /// `fscrypt_prepare_lookup`, then `ubifs_tnc_lookup_nm` by the
    /// on-flash (ciphertext) name, or `ubifs_tnc_lookup_dh` by the hash
    /// and cookie of a long no-key name.
    fn find(&self, name: &[u8]) -> Result<(u32, u8), FsError> {
        let fs = self.fs();
        let dir = self.inode.inum;
        match self.crypt_state()? {
            Crypt::Plain => fs.lookup(dir, name),
            Crypt::Unlocked(key) => {
                let len = key
                    .encrypted_name_len(name.len(), NAME_MAX)
                    .ok_or(FsError::NameTooLong)?;
                fs.lookup(dir, &key.encrypt_name(name, len)?)
            }
            Crypt::Locked => {
                let nokey = fname::decode_nokey_name(name).ok_or(FsError::NotFound)?;
                match nokey.disk_name {
                    Some(ct) => fs.lookup(dir, &ct),
                    None if nokey.hash & !UBIFS_S_KEY_HASH_MASK != 0 => Err(FsError::NotFound),
                    None => fs.lookup_dh(dir, nokey.hash, nokey.minor),
                }
            }
        }
    }

    /// `fscrypt_has_permitted_context(self, child)`: under an encrypted
    /// directory, a regular file, directory or symlink must be encrypted
    /// with the directory's policy. The policies come from the two
    /// contexts, so neither key is needed; two contexts fscrypt does not
    /// recognize are allowed, any other failure to read one is not.
    fn permits(&self, child: &Self) -> bool {
        if !matches!(child.inode.mode & S_IFMT, S_IFREG | S_IFDIR | S_IFLNK) {
            return true;
        }
        if !self.is_encrypted() {
            return true;
        }
        if !child.is_encrypted() {
            return false;
        }
        let policy = |inum: u32| -> Result<Policy, FsError> {
            Context::parse(&self.fs().crypt_context(inum)?).map(|c| c.policy)
        };
        match (policy(self.inode.inum), policy(child.inode.inum)) {
            (Err(FsError::InvalidData), Err(FsError::InvalidData)) => true,
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        }
    }

    /// `fscrypt_get_symlink`: an encrypted symlink's target, its no-key
    /// name without the key.
    fn symlink_target(&self) -> Result<Vec<u8>, FsError> {
        let data = &self.inode.data;
        let ct = fname::symlink_ciphertext(data, data.len()).ok_or(FsError::Corrupted)?;
        match self.crypt_state()? {
            Crypt::Unlocked(key) => {
                let plain = key.decrypt_name(ct)?;
                if plain.is_empty() {
                    return Err(FsError::Corrupted);
                }
                Ok(plain)
            }
            _ => Ok(fname::nokey_name(0, 0, ct).into_bytes()),
        }
    }

    /// The fscrypt ioctls (`ubifs_ioctl`); `Unsupported` for any other.
    fn fscrypt_ioctl<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        context: &'a dyn IoctlContext,
    ) -> FsFuture<'a, u64> {
        Box::pin(async move {
            // `ubifs_enable_encryption` before the policy is looked at:
            // a filesystem without the flag cannot gain it read-only.
            if cmd == fsioctl::FS_IOC_SET_ENCRYPTION_POLICY && !self.fs().encrypted {
                return Err(FsError::ReadOnly);
            }
            fsioctl::ioctl(self, cmd, arg, context)
                .await
                .unwrap_or(Err(FsError::Unsupported))
        })
    }

    fn fs(&self) -> &Ubifs {
        &self.vol.fs
    }

    fn is_dir(&self) -> bool {
        self.inode.mode & S_IFMT == S_IFDIR
    }

    /// `ubifs_lookup`, then `ubifs_iget` of what it found.
    fn child(&self, name: &str) -> Result<TcbArc<Self>, FsError> {
        if !self.is_dir() {
            return Err(FsError::InvalidPath);
        }
        let (inum, _) = self.find(name.as_bytes())?;
        let inode = self.fs().iget(inum)?;
        let child = Self::new(self.vol.clone(), inode);
        if matches!(child.inode.mode & S_IFMT, S_IFDIR | S_IFLNK) && !self.permits(&child) {
            // "Inconsistent encryption contexts". A regular file is
            // checked when it is opened (`check_open_child`).
            return Err(FsError::OperationNotPermitted);
        }
        Ok(child)
    }

    /// `fscrypt_file_open` for `child` opened through this directory: a
    /// regular file's own key first (`fscrypt_require_key`, `ENOKEY`),
    /// then the permitted-context check (`EPERM`).
    fn file_open_check(&self, child: &Self) -> Result<(), FsError> {
        if child.inode.mode & S_IFMT != S_IFREG {
            return Ok(());
        }
        if let Crypt::Locked = child.crypt_state()? {
            return Err(FsError::NoKey);
        }
        if self.permits(child) {
            Ok(())
        } else {
            Err(FsError::OperationNotPermitted)
        }
    }

    fn child_dir(&self, name: &str) -> Result<TcbArc<dyn DirOps>, FsError> {
        let c = self.child(name)?;
        if !c.is_dir() {
            return Err(FsError::InvalidPath);
        }
        Ok(c as TcbArc<dyn DirOps>)
    }

    fn attrs(&self) -> InodeAttrs {
        InodeAttrs {
            nlink: self.inode.nlink,
            dev: self.vol.dev,
            atime_ns: ts_ns(self.inode.atime),
            ctime_ns: ts_ns(self.inode.ctime),
            mtime_ns: ts_ns(self.inode.mtime),
            has_times: true,
            tracked: true,
            flags: Some(self.flags()),
            // `ubifs_getattr`.
            statx_flags: narf_filesystem::FS_APPEND_FL
                | narf_filesystem::FS_COMPR_FL
                | narf_filesystem::FS_ENCRYPT_FL
                | narf_filesystem::FS_IMMUTABLE_FL,
        }
    }

    /// `ubifs2ioctl`.
    fn flags(&self) -> u32 {
        [
            (UBIFS_COMPR_FL, narf_filesystem::FS_COMPR_FL),
            (UBIFS_SYNC_FL, narf_filesystem::FS_SYNC_FL),
            (UBIFS_IMMUTABLE_FL, narf_filesystem::FS_IMMUTABLE_FL),
            (UBIFS_APPEND_FL, narf_filesystem::FS_APPEND_FL),
            (UBIFS_DIRSYNC_FL, narf_filesystem::FS_DIRSYNC_FL),
            (UBIFS_CRYPT_FL, narf_filesystem::FS_ENCRYPT_FL),
        ]
        .into_iter()
        .filter(|(flag, _)| self.inode.flags & flag != 0)
        .fold(0, |out, (_, flag)| out | flag)
    }

    /// `ubifs_xattr_get`. LINUX-GAP: no ACL or security-label handlers,
    /// so every name is looked up as it is given. The fscrypt context
    /// "c" has no namespace prefix, so the VFS gives no handler for it
    /// (`EOPNOTSUPP`).
    fn xattr_get(&self, name: &str) -> Result<Vec<u8>, FsError> {
        if name.as_bytes() == UBIFS_XATTR_NAME_ENCRYPTION_CONTEXT {
            return Err(FsError::OperationNotSupported);
        }
        self.fs().xattr_get(self.inode.inum, name.as_bytes())
    }

    fn xattr_list(&self) -> Result<Vec<u8>, FsError> {
        self.fs().xattr_list(self.inode.inum)
    }

    /// The directory's entries, in the order `ubifs_readdir` gives them;
    /// an encrypted directory's names decrypted, or as no-key names
    /// (`fscrypt_fname_disk_to_usr` with the entry's hash and cookie).
    fn entries(&self) -> Result<Vec<Dirent>, FsError> {
        if !self.is_dir() {
            return Err(FsError::InvalidPath);
        }
        let mut entries = self.fs().entries(self.inode.inum, false)?;
        match self.crypt_state()? {
            Crypt::Plain => {}
            Crypt::Unlocked(key) => {
                for e in &mut entries {
                    e.name = key.decrypt_name(&e.name)?;
                }
            }
            Crypt::Locked => {
                for e in &mut entries {
                    e.name = fname::nokey_name(e.hash, e.cookie, &e.name).into_bytes();
                }
            }
        }
        Ok(entries)
    }
}

impl FileOps for UbifsNode {
    fn inode_flags(&self) -> u32 {
        self.flags()
    }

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
            let key = match self.inode.mode & S_IFMT {
                S_IFLNK if self.is_encrypted() => {
                    let target = self.symlink_target()?;
                    let at = (offset as usize).min(target.len());
                    let n = buf.len().min(target.len() - at);
                    buf[..n].copy_from_slice(&target[at..at + n]);
                    return Ok(n);
                }
                S_IFREG if self.is_encrypted() => match self.crypt_state()? {
                    Crypt::Unlocked(key) => Some(key),
                    _ => return Err(FsError::NoKey),
                },
                _ => None,
            };
            match self
                .fs()
                .read_with_key(&self.inode, offset, buf, key.as_deref())
            {
                Err(FsError::IsADirectory) => Err(FsError::InvalidPath),
                r => r,
            }
        })
    }

    /// `fscrypt_file_open`: a locked regular file cannot be opened.
    fn open_instance_checked(&self, _write: bool) -> Result<Option<TcbArc<dyn FileOps>>, FsError> {
        if self.inode.mode & S_IFMT == S_IFREG && self.is_encrypted() {
            if let Crypt::Locked = self.crypt_state()? {
                return Err(FsError::NoKey);
            }
        }
        Ok(None)
    }

    /// Explicit FRAME declaration: filesystem metadata/page cache are shared FRAME state; fscrypt nests KEYS itself. Retained
    /// allocations are shared-heap and FRAME-reachable from
    /// every scope; see `ioctl_domain` module docs.
    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::FRAME
    }
    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        context: &'a dyn IoctlContext,
    ) -> FsFuture<'a, u64> {
        self.fscrypt_ioctl(cmd, arg, context)
    }

    /// For a directory's [`DirOps::check_open_child`] to find its own node.
    fn as_any(&self) -> Option<&dyn core::any::Any> {
        Some(self)
    }

    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Err(FsError::ReadOnly) })
    }

    fn stat(&self) -> Stat {
        // `fscrypt_symlink_getattr`: an encrypted symlink's size is its
        // target's as read.
        let size = if self.inode.mode & S_IFMT == S_IFLNK && self.is_encrypted() {
            self.symlink_target()
                .map_or(self.inode.size, |t| t.len() as u64)
        } else {
            self.inode.size
        };
        Stat {
            size,
            blocks: self.inode.size.div_ceil(512),
            mode: Mode {
                file_type: file_type(self.inode.mode),
                perms: (self.inode.mode & 0o7777) as u16,
            },
            mtime_cycles: narf_filesystem::wall_ns_to_cycles(ts_ns(self.inode.mtime)),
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
    fn dir_inode_flags(&self) -> u32 {
        self.flags()
    }

    fn ino(&self) -> u64 {
        u64::from(self.inode.inum)
    }

    /// `fscrypt_file_open` against this directory (`ubifs_file_operations`
    /// `.open`): only an encrypted directory checks, and only a file of
    /// this volume.
    fn check_open_child<'a>(&'a self, child: &'a dyn FileOps) -> Option<FsFuture<'a, ()>> {
        if !self.is_encrypted() {
            return None;
        }
        let child = child.as_any()?.downcast_ref::<UbifsNode>()?;
        if !TcbArc::ptr_eq(&child.vol, &self.vol) {
            return None;
        }
        Some(Box::pin(async move { self.file_open_check(child) }))
    }

    fn dcache_identity(&self) -> (usize, u64, u64) {
        (
            TcbArc::as_ptr(&self.vol) as *const () as usize,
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

    fn dir_mtime_ns(&self) -> narf_filesystem::WallNs {
        ts_ns(self.inode.mtime)
    }

    fn inode_attrs(&self) -> InodeAttrs {
        self.attrs()
    }

    fn lookup(&self, name: &str) -> Option<TcbArc<dyn FileOps>> {
        self.try_lookup(name).ok()
    }

    fn try_lookup(&self, name: &str) -> Result<TcbArc<dyn FileOps>, FsError> {
        Ok(self.child(name)? as TcbArc<dyn FileOps>)
    }

    fn try_lookup_dir(&self, name: &str) -> Result<TcbArc<dyn DirOps>, FsError> {
        self.child_dir(name)
    }

    fn lookup_dir(&self, name: &str) -> Option<TcbArc<dyn DirOps>> {
        self.child_dir(name).ok()
    }

    fn lookup_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move { Ok(self.child(name)? as TcbArc<dyn FileOps>) })
    }

    fn lookup_dir_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn DirOps>> {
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

    /// Explicit FRAME declaration: filesystem metadata/page cache are shared FRAME state; fscrypt nests KEYS itself. Retained
    /// allocations are shared-heap and FRAME-reachable from
    /// every scope; see `ioctl_domain` module docs.
    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::FRAME
    }
    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        context: &'a dyn IoctlContext,
    ) -> FsFuture<'a, u64> {
        self.fscrypt_ioctl(cmd, arg, context)
    }

    fn fsync<'a>(&'a self, _data_only: bool) -> FsFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
}

/// fscrypt on a read-only UBIFS: policies are read from the "c"
/// extended attribute; nothing is written.
impl FscryptInode for UbifsNode {
    fn keyring(&self) -> &Keyring {
        &self.vol.fscrypt
    }

    /// The kernel is built with fscrypt; UBIFS's ioctls do not look at
    /// the superblock flag except to set a policy.
    fn encryption_enabled(&self) -> bool {
        true
    }

    fn read_only(&self) -> bool {
        true
    }

    fn is_dir(&self) -> bool {
        self.inode.mode & S_IFMT == S_IFDIR
    }

    fn owner(&self) -> (u32, u32) {
        (self.inode.uid, self.inode.gid)
    }

    fn fs_params(&self) -> FsParams {
        self.vol.fscrypt_params()
    }

    fn is_encrypted(&self) -> bool {
        UbifsNode::is_encrypted(self)
    }

    fn get_context(&self) -> FsFuture<'_, Vec<u8>> {
        Box::pin(async move { self.fs().crypt_context(self.inode.inum) })
    }

    fn empty_dir(&self) -> FsFuture<'_, bool> {
        Box::pin(async move { Ok(self.fs().entries(self.inode.inum, false)?.is_empty()) })
    }

    fn set_context(&self, _ctx: Vec<u8>) -> FsFuture<'_, ()> {
        Box::pin(async { Err(FsError::ReadOnly) })
    }

    fn lock_files<'a>(&'a self, mk: &'a Arc<MasterKey>) -> FsFuture<'a, ()> {
        Box::pin(self.vol.fscrypt_lock_files(mk))
    }
}
