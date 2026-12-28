// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! securityfs — `/sys/kernel/security` (`mount -t securityfs`).
//!
//! Linux's securityfs (`security/inode.c`) is one superblock
//! (`get_tree_single`) whose files are created by the security subsystems
//! that own them: `security/inode.c::securityfs_init` adds `lsm`, the TPM
//! core adds `tpm0/binary_bios_measurements`
//! (`drivers/char/tpm/eventlog/common.c::tpm_bios_log_setup`), IMA adds
//! `ima/`, and so on. NARF keeps that shape: this module is only the
//! filesystem and a content registry ([`create_file`] /
//! [`remove_file`], Linux `securityfs_create_file` / `securityfs_remove`);
//! every file in it is registered by the crate that owns the state it
//! serves, so a mount never shows a file no NARF authority backs.
//!
//! Registered today:
//! - `lsm` — by `narf-userspace`'s `lsm` module, the authority
//!   `lsm_list_modules(2)` answers from.
//! - `tpm0/binary_bios_measurements` — by the TPM sysfs bridge
//!   (`narf-drivers-tpm`), the same bytes as the class-device node, present
//!   only while the measurement log is non-empty.
//!
//! The tree is one level deep (root files and directories of files), which
//! is all the Linux consumers here need. Every mount shows the same tree,
//! as every Linux securityfs mount is the one superblock.

use narf_lib::tcb_arena::TcbArc;
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use narf_lib::tcb_arena::TcbVec;

use narf_lib::sync::IrqSafeSpinLock;

use crate::sysfs::BinAttrRead;
use crate::{DirEntry, DirOps, FileOps, FileType, FsError, FsFuture, Mode, Stat};

/// One securityfs file: Linux `securityfs_create_file`'s `mode` and
/// `fops->read`, plus an existence predicate.
#[derive(Clone)]
pub struct SecurityFsFile {
    /// Permission bits (`mode & S_IALLUGO`). The file is root-owned, as
    /// every securityfs inode is.
    pub mode: u16,
    /// Copy the bytes at `offset` into `buf` and return how many; 0 at or
    /// past end of file. The sysfs binary-attribute shape, so a node served
    /// in both trees can share one closure.
    pub read: BinAttrRead,
    /// Whether the file exists right now; `None` means always. Linux
    /// creates some securityfs files only when their backing state exists
    /// (`tpm_bios_log_setup` returns without creating `tpm0/` when no event
    /// log was found); a provider whose state appears after registration
    /// answers here instead. A directory whose files are all absent is
    /// absent too.
    pub present: Option<fn() -> bool>,
}

impl core::fmt::Debug for SecurityFsFile {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SecurityFsFile")
            .field("mode", &self.mode)
            .field("conditional", &self.present.is_some())
            .finish_non_exhaustive()
    }
}

impl SecurityFsFile {
    fn is_present(&self) -> bool {
        self.present.is_none_or(|present| present())
    }
}

/// A registered file: where it lives, its inode number, its contents.
#[derive(Clone, Debug)]
struct Entry {
    dir: Option<&'static str>,
    name: &'static str,
    ino: u64,
    file: SecurityFsFile,
}

/// The content registry: files in registration order, and the inode
/// number of every directory that holds at least one of them.
#[derive(Debug)]
struct Registry {
    files: TcbVec<Entry>,
    dirs: TcbVec<(&'static str, u64)>,
}

static REGISTRY: IrqSafeSpinLock<Registry> = IrqSafeSpinLock::new(Registry {
    files: TcbVec::new(),
    dirs: TcbVec::new(),
});

// Inode identity. `securityfs_fill_super` is `simple_fill_super`, whose
// root is inode 1; every created entry takes a `get_next_ino()` number
// (`securityfs_create_dentry`). NARF numbers entries from 2 upward on
// first registration and keeps the number when a file is re-registered.
const SECURITYFS_ROOT_INO: u64 = 1;
static NEXT_INO: AtomicU64 = AtomicU64::new(SECURITYFS_ROOT_INO + 1);
static SECURITYFS_DEV: crate::inode_id::LazyAnonDev = crate::inode_id::LazyAnonDev::new();

fn alloc_ino() -> u64 {
    NEXT_INO.fetch_add(1, Ordering::Relaxed)
}

fn securityfs_attrs() -> crate::InodeAttrs {
    crate::InodeAttrs {
        dev: SECURITYFS_DEV.get(),
        ..Default::default()
    }
}

/// The superblock half of every securityfs inode's dcache identity.
fn superblock_id() -> usize {
    &SECURITYFS_DEV as *const crate::inode_id::LazyAnonDev as usize
}

fn valid_name(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains('/') && !name.contains('\0')
}

/// `securityfs_create_file(name, mode, parent, …)`: publish `file` as
/// `/sys/kernel/security/<name>` (`dir` `None`) or
/// `/sys/kernel/security/<dir>/<name>` in every securityfs mount; the
/// directory exists while it holds a present file
/// (`securityfs_create_dir`).
///
/// Re-registering the same path replaces the contents and keeps the
/// inode number, so a provider may register from an initcall that runs
/// more than once. A name that is not one path component is
/// `InvalidData`; a root file named like a directory in use, or a
/// directory named like a root file, is `AlreadyExists`.
pub fn create_file(
    dir: Option<&'static str>,
    name: &'static str,
    file: SecurityFsFile,
) -> Result<(), FsError> {
    if !valid_name(name) || dir.is_some_and(|d| !valid_name(d)) {
        return Err(FsError::InvalidData);
    }
    let mut reg = REGISTRY.lock();
    if let Some(entry) = reg
        .files
        .iter_mut()
        .find(|e| e.dir == dir && e.name == name)
    {
        entry.file = file;
        return Ok(());
    }
    let clash = match dir {
        None => reg.dirs.iter().any(|(d, _)| *d == name),
        Some(d) => reg.files.iter().any(|e| e.dir.is_none() && e.name == d),
    };
    if clash {
        return Err(FsError::AlreadyExists);
    }
    if let Some(d) = dir {
        if !reg.dirs.iter().any(|(taken, _)| *taken == d) {
            let ino = alloc_ino();
            reg.dirs.push((d, ino));
        }
    }
    let ino = alloc_ino();
    reg.files.push(Entry {
        dir,
        name,
        ino,
        file,
    });
    Ok(())
}

/// `securityfs_remove` of one file; nothing if it is absent. A directory
/// left with no files goes with it.
pub fn remove_file(dir: Option<&str>, name: &str) {
    let mut reg = REGISTRY.lock();
    reg.files.retain(|e| !(e.dir == dir && e.name == name));
    let Registry { files, dirs } = &mut *reg;
    dirs.retain(|(d, _)| files.iter().any(|e| e.dir == Some(*d)));
}

/// Clone the registry out so no provider callback runs under its lock
/// (a `present`/`read` closure takes its owner's locks).
fn snapshot() -> (TcbVec<Entry>, TcbVec<(&'static str, u64)>) {
    let reg = REGISTRY.lock();
    (reg.files.clone(), reg.dirs.clone())
}

/// The present files in `dir` (`None`: the root), in registration order.
fn present_files(dir: Option<&str>) -> TcbVec<Entry> {
    let (files, _) = snapshot();
    files
        .into_iter()
        .filter(|e| e.dir == dir && e.file.is_present())
        .collect()
}

/// The directories holding at least one present file, with their inode
/// numbers.
fn present_dirs() -> TcbVec<(&'static str, u64)> {
    let (files, dirs) = snapshot();
    dirs.into_iter()
        .filter(|(d, _)| {
            files
                .iter()
                .any(|e| e.dir == Some(*d) && e.file.is_present())
        })
        .collect()
}

fn lookup_file(dir: Option<&str>, name: &str) -> Option<TcbArc<dyn FileOps>> {
    present_files(dir)
        .into_iter()
        .find(|e| e.name == name)
        .map(|e| {
            TcbArc::new(SecurityFsNode {
                ino: e.ino,
                file: e.file,
            }) as TcbArc<dyn FileOps>
        })
}

/// The securityfs instance mounted at `/sys/kernel/security`.
#[derive(Debug, Default)]
pub struct SecurityFs;

impl SecurityFs {
    /// A securityfs mount. Instances are interchangeable: all of them show
    /// the one registry, as every Linux securityfs mount is one superblock.
    pub fn new() -> Self {
        SecurityFs
    }
}

impl crate::FsInstance for SecurityFs {
    fn root(&self) -> TcbArc<dyn DirOps> {
        TcbArc::new(SecurityRoot)
    }
    fn name(&self) -> &str {
        "securityfs"
    }
    fn inode_identity(&self) -> usize {
        crate::shared_inodes::SECURITYFS
    }
}

/// `/sys/kernel/security`: the present root files, then the present
/// directories.
#[derive(Debug)]
struct SecurityRoot;

impl DirOps for SecurityRoot {
    fn ino(&self) -> u64 {
        SECURITYFS_ROOT_INO
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        securityfs_attrs()
    }
    fn dcache_identity(&self) -> (usize, u64, u64) {
        (superblock_id(), 0, SECURITYFS_ROOT_INO)
    }
    fn lookup(&self, name: &str) -> Option<TcbArc<dyn FileOps>> {
        lookup_file(None, name)
    }
    fn lookup_dir(&self, name: &str) -> Option<TcbArc<dyn DirOps>> {
        present_dirs()
            .into_iter()
            .find(|(d, _)| *d == name)
            .map(|(name, ino)| TcbArc::new(SecurityDir { name, ino }) as TcbArc<dyn DirOps>)
    }
    fn entry_ino(&self, name: &str) -> Option<u64> {
        present_files(None)
            .iter()
            .find(|e| e.name == name)
            .map(|e| e.ino)
            .or_else(|| {
                present_dirs()
                    .iter()
                    .find(|(d, _)| *d == name)
                    .map(|(_, ino)| *ino)
            })
    }
    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        let mut entries: Vec<DirEntry> = present_files(None)
            .into_iter()
            .map(|e| DirEntry {
                name: e.name.into(),
                file_type: FileType::File,
            })
            .collect();
        entries.extend(present_dirs().into_iter().map(|(d, _)| DirEntry {
            name: d.into(),
            file_type: FileType::Dir,
        }));
        Box::new(entries.into_iter())
    }
}

/// `/sys/kernel/security/<name>`: the present files registered under it.
#[derive(Debug)]
struct SecurityDir {
    name: &'static str,
    ino: u64,
}

impl DirOps for SecurityDir {
    fn ino(&self) -> u64 {
        self.ino
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        securityfs_attrs()
    }
    fn dcache_identity(&self) -> (usize, u64, u64) {
        (superblock_id(), 0, self.ino)
    }
    fn lookup(&self, name: &str) -> Option<TcbArc<dyn FileOps>> {
        lookup_file(Some(self.name), name)
    }
    fn entry_ino(&self, name: &str) -> Option<u64> {
        present_files(Some(self.name))
            .iter()
            .find(|e| e.name == name)
            .map(|e| e.ino)
    }
    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        let entries: Vec<DirEntry> = present_files(Some(self.name))
            .into_iter()
            .map(|e| DirEntry {
                name: e.name.into(),
                file_type: FileType::File,
            })
            .collect();
        Box::new(entries.into_iter())
    }
}

/// One registered file. Reads go to the provider on every call (the
/// provider snapshots its own state); writes fail as Linux fails a write
/// to a file without `->write`.
#[derive(Debug)]
struct SecurityFsNode {
    ino: u64,
    file: SecurityFsFile,
}

impl FileOps for SecurityFsNode {
    fn ino(&self) -> u64 {
        self.ino
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        securityfs_attrs()
    }
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let offset = usize::try_from(offset).unwrap_or(usize::MAX);
        let n = (self.file.read)(offset, buf).min(buf.len());
        Box::pin(async move { Ok(n) })
    }
    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        // No securityfs file NARF registers has a `->write`; Linux's
        // `vfs_write` answers EINVAL when `FMODE_CAN_WRITE` is clear.
        Box::pin(async { Err(FsError::InvalidData) })
    }
    fn stat(&self) -> Stat {
        // `securityfs_create_dentry` never sets `i_size`: every file
        // stats as 0 bytes and is read to EOF.
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: FileType::File,
                perms: self.file.mode,
            },
            mtime_cycles: 0,
        }
    }
}

/// Copy `src[offset..]` into `buf` — Linux `simple_read_from_buffer` for
/// a provider that renders its whole file per read.
pub fn read_from_buffer(src: &[u8], offset: usize, buf: &mut [u8]) -> usize {
    if offset >= src.len() {
        return 0;
    }
    let n = core::cmp::min(buf.len(), src.len() - offset);
    buf[..n].copy_from_slice(&src[offset..offset + n]);
    n
}
