// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: fs/pstore/inode.c

//! The `pstore` filesystem: one read-only file per saved record.
//!
//! There is one superblock (`get_tree_single`): every mount shows the same
//! files, read from the backend when the first one is made. Unlinking a file
//! erases its record. Under `narf.disks=root-ro`, which promises that no
//! persistent storage is written, the mount is read-only and records stay.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::Ordering;

use narf_lib::mutex::Mutex;
use narf_lib::sync::IrqSafeSpinLock;

use super::efi::{self, EfiVars};
use super::{may_write, Record, DEFAULT_KMSG_BYTES, KMSG_BYTES, RECORD_SIZE, REGISTERED};
use crate::fsopts::kstrtouint;
use crate::inode_id::{alloc_anon_dev, get_next_ino};
use crate::{
    DirEntry, DirOps, FileOps, FileType, FsError, FsFuture, FsInstance, InodeAttrs, Mode,
    MountRequest, ReaddirEntry, Stat, WallNs, DIR_POS_FIRST,
};
use narf_lib::tcb_arena::{TcbArc, TcbWeak};

/// `pstore_sb`: the superblock while it is mounted.
static SUPERBLOCK: IrqSafeSpinLock<Option<TcbWeak<PstoreFs>>> = IrqSafeSpinLock::new(None);

/// The `pstore` superblock (`pstore_get_tree`), made by the first mount.
pub(crate) fn mount(request: &MountRequest<'_>) -> Result<TcbArc<dyn FsInstance>, FsError> {
    if let Some(mounted) = SUPERBLOCK.lock().as_ref().and_then(TcbWeak::upgrade) {
        return Ok(mounted);
    }
    set_options(request.options);
    let vars = REGISTERED
        .load(Ordering::Acquire)
        .then(|| Box::new(efi::Firmware) as Box<dyn EfiVars>);
    let new = TcbArc::new(PstoreFs::new(vars, !may_write()));
    let mut superblock = SUPERBLOCK.lock();
    if let Some(mounted) = superblock.as_ref().and_then(TcbWeak::upgrade) {
        return Ok(mounted);
    }
    *superblock = Some(TcbArc::downgrade(&new));
    Ok(new)
}

/// `pstore_parse_param`: `kmsg_bytes=` sets how much a dump saves. Linux has
/// always passed over a bad value, and any other option.
fn set_options(options: &str) {
    if let Some(bytes) = kmsg_bytes_option(options) {
        KMSG_BYTES.store(bytes, Ordering::Relaxed);
    }
}

pub(super) fn kmsg_bytes_option(options: &str) -> Option<u32> {
    options
        .rsplit(',')
        .find_map(|option| kstrtouint(option.strip_prefix("kmsg_bytes=")?, 0))
}

fn now_ns() -> WallNs {
    narf_time::now_wall().as_nanos()
}

/// One record's file.
struct Entry {
    name: String,
    /// The variable to erase.
    variable: String,
    data: Vec<u8>,
    ino: u64,
    /// Where a listing resumes after it. It does not change when another
    /// entry goes.
    next: u64,
    /// When the filesystem read the record.
    atime_ns: WallNs,
    mtime_ns: WallNs,
    /// The time it was unlinked.
    unlinked_ns: IrqSafeSpinLock<Option<WallNs>>,
}

struct Inner {
    /// `None` without a backend.
    vars: Mutex<Option<Box<dyn EfiVars>>>,
    entries: IrqSafeSpinLock<Vec<Arc<Entry>>>,
    dev: u64,
    root_ino: u64,
    made_ns: WallNs,
    /// The directory's mtime and ctime.
    changed_ns: IrqSafeSpinLock<WallNs>,
    read_only: bool,
}

/// The mounted `pstore` filesystem.
pub(super) struct PstoreFs {
    inner: Arc<Inner>,
}

impl fmt::Debug for PstoreFs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PstoreFs")
            .field("entries", &self.inner.entries.lock().len())
            .field("read_only", &self.inner.read_only)
            .finish_non_exhaustive()
    }
}

impl PstoreFs {
    /// `pstore_fill_super`: a file for every record in `vars`.
    pub(super) fn new(mut vars: Option<Box<dyn EfiVars>>, read_only: bool) -> Self {
        let record_size = RECORD_SIZE.load(Ordering::Relaxed) as usize;
        let records = vars
            .as_deref_mut()
            .map(|vars| efi::read_all(vars, record_size))
            .unwrap_or_default();
        let made_ns = now_ns();
        let entries = records
            .into_iter()
            .zip(DIR_POS_FIRST + 1..)
            .map(|(record, next)| Arc::new(Entry::new(record, next, made_ns)))
            .collect();
        Self {
            inner: Arc::new(Inner {
                vars: Mutex::new(vars),
                entries: IrqSafeSpinLock::new(entries),
                dev: alloc_anon_dev(),
                root_ino: get_next_ino(),
                made_ns,
                changed_ns: IrqSafeSpinLock::new(made_ns),
                read_only,
            }),
        }
    }
}

impl Entry {
    /// `pstore_mkfile`: the file is as old as its record.
    fn new(record: Record, next: u64, made_ns: WallNs) -> Self {
        let mtime_ns = match record.time {
            0 => made_ns,
            secs => WallNs::from(secs) * 1_000_000_000,
        };
        Self {
            name: record.file_name(),
            variable: record.variable,
            data: record.data,
            ino: get_next_ino(),
            next,
            atime_ns: made_ns,
            mtime_ns,
            unlinked_ns: IrqSafeSpinLock::new(None),
        }
    }
}

impl FsInstance for PstoreFs {
    fn root(&self) -> TcbArc<dyn DirOps> {
        TcbArc::new(PstoreRoot {
            inner: self.inner.clone(),
        })
    }

    fn name(&self) -> &str {
        "pstore"
    }

    /// `pstore_get_tree`.
    fn superblock_identity(&self) -> (usize, u64) {
        crate::single_superblock::PSTORE
    }

    fn always_read_only(&self) -> bool {
        self.inner.read_only
    }

    fn show_options(&self) -> String {
        match KMSG_BYTES.load(Ordering::Relaxed) {
            DEFAULT_KMSG_BYTES => String::new(),
            bytes => format!(",kmsg_bytes={bytes}"),
        }
    }

    fn reconfigure(&self, options: &str) -> Result<(), FsError> {
        set_options(options);
        Ok(())
    }
}

struct PstoreRoot {
    inner: Arc<Inner>,
}

impl DirOps for PstoreRoot {
    fn ino(&self) -> u64 {
        self.inner.root_ino
    }

    fn dcache_identity(&self) -> (usize, u64, u64) {
        (Arc::as_ptr(&self.inner) as usize, 0, self.inner.root_ino)
    }

    fn dir_mode(&self) -> u16 {
        0o750
    }

    fn dir_mtime_ns(&self) -> WallNs {
        *self.inner.changed_ns.lock()
    }

    fn inode_attrs(&self) -> InodeAttrs {
        let changed_ns = *self.inner.changed_ns.lock();
        InodeAttrs {
            nlink: 2,
            dev: self.inner.dev,
            atime_ns: self.inner.made_ns,
            ctime_ns: changed_ns,
            mtime_ns: changed_ns,
            has_times: true,
            tracked: true,
            flags: None,
            statx_flags: 0,
        }
    }

    fn lookup(&self, name: &str) -> Option<TcbArc<dyn FileOps>> {
        let entries = self.inner.entries.lock();
        let entry = entries.iter().find(|entry| entry.name == name)?.clone();
        Some(TcbArc::new(PstoreFile {
            entry,
            dev: self.inner.dev,
        }))
    }

    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        // The names are not static: `enumerate` lists them.
        Box::new(core::iter::empty())
    }

    fn enumerate(&self, cursor: usize, max: usize) -> Vec<(String, FileType)> {
        (self.inner.entries.lock().iter())
            .skip(cursor)
            .take(max)
            .map(|entry| (entry.name.clone(), FileType::File))
            .collect()
    }

    fn readdir_async<'a>(&'a self, pos: u64, max: usize) -> FsFuture<'a, Vec<ReaddirEntry>> {
        Box::pin(async move {
            Ok((self.inner.entries.lock().iter())
                .filter(|entry| entry.next > pos)
                .take(max)
                .map(|entry| ReaddirEntry {
                    name: entry.name.clone(),
                    file_type: FileType::File,
                    next: entry.next,
                })
                .collect())
        })
    }

    fn entry_ino(&self, name: &str) -> Option<u64> {
        let entries = self.inner.entries.lock();
        entries.iter().find(|e| e.name == name).map(|e| e.ino)
    }

    /// A directory without `->create`.
    fn create<'a>(&'a self, _name: &'a str) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async { Err(FsError::PermissionDenied) })
    }

    /// `pstore_unlink`: erase the record. As on Linux the file goes even when
    /// the firmware refuses, and is back after the next mount.
    fn unlink<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move {
            if self.inner.read_only {
                return Err(FsError::ReadOnly);
            }
            let entry = {
                let _path_mutation = crate::begin_path_mutation(self, &[name]);
                let mut entries = self.inner.entries.lock();
                let at = (entries.iter().position(|entry| entry.name == name))
                    .ok_or(FsError::NotFound)?;
                entries.remove(at)
            };
            if let Some(vars) = self.inner.vars.lock().await.as_deref_mut() {
                let _ = vars.erase(&entry.variable);
            }
            let now = now_ns();
            *entry.unlinked_ns.lock() = Some(now);
            *self.inner.changed_ns.lock() = now;
            Ok(())
        })
    }
}

struct PstoreFile {
    entry: Arc<Entry>,
    dev: u64,
}

impl FileOps for PstoreFile {
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            let data = usize::try_from(offset)
                .ok()
                .and_then(|offset| self.entry.data.get(offset..))
                .unwrap_or(&[]);
            let len = data.len().min(buf.len());
            buf[..len].copy_from_slice(&data[..len]);
            Ok(len)
        })
    }

    /// `EINVAL`: the file has no `->write`.
    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Err(FsError::InvalidData) })
    }

    fn stat(&self) -> Stat {
        Stat {
            size: self.entry.data.len() as u64,
            blocks: 0,
            mode: Mode {
                file_type: FileType::File,
                perms: 0o444,
            },
            mtime_cycles: 0,
        }
    }

    fn ino(&self) -> u64 {
        self.entry.ino
    }

    fn inode_attrs(&self) -> InodeAttrs {
        let unlinked_ns = *self.entry.unlinked_ns.lock();
        InodeAttrs {
            nlink: u32::from(unlinked_ns.is_none()),
            dev: self.dev,
            atime_ns: self.entry.atime_ns,
            ctime_ns: unlinked_ns.unwrap_or(self.entry.mtime_ns),
            mtime_ns: self.entry.mtime_ns,
            has_times: true,
            tracked: true,
            flags: None,
            statx_flags: 0,
        }
    }
}
