// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Listing a directory: from the server, with the attributes of what is in it
//! where that pays, and from what an earlier listing left in the page cache. A
//! port of `fs/fuse/readdir.c`.
//!
//! Modified 2026-12-25: one read goes on until it has as many entries as the
//! caller asked for, and a name is kept by the connection in place of a dentry.

use narf_lib::tcb_arena::TcbArc;
use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cell::Cell;
use core::future::Future;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use core::task::{Context, Waker};

use narf_lib::mutex::MutexGuard;
use narf_lib::sync::IrqSafeSpinLock;

use super::open::{O_EXCL, O_NOCTTY, O_TRUNC};
use super::{FuseConnection, FuseDir, FuseInode, EIO, PAGE, STATX_ATIME, STATX_MTIME};
use crate::fuse::*;
use crate::page_cache::CacheFolio;
use crate::{FileType, FsError, ReaddirEntry, DIR_POS_FIRST, DIR_POS_MAX, PAGE_SIZE};

/// What a directory's inode has beside that of a file.
pub(super) struct DirState {
    /// Something here was looked up by name, so that whoever lists it may want
    /// attributes (`FUSE_I_ADVISE_RDPLUS`).
    advised: AtomicBool,
    /// This node's attributes came with a listing, and nobody has used them yet
    /// (`FUSE_I_INIT_RDPLUS`). Any node has this.
    listed: AtomicBool,
    /// `i_version`: how often a name was made or removed here.
    changes: AtomicU64,
    names: IrqSafeSpinLock<CachedNames>,
}

impl Default for DirState {
    fn default() -> Self {
        Self {
            advised: AtomicBool::new(false),
            listed: AtomicBool::new(false),
            changes: AtomicU64::new(0),
            names: IrqSafeSpinLock::new(CachedNames::default()),
        }
    }
}

/// `fi->rdc`: the listing in the page cache, as `struct fuse_dirent` records of
/// which none goes past the end of a page.
#[derive(Default)]
struct CachedNames {
    /// It is all there.
    cached: bool,
    size: u64,
    /// The position after the last record.
    pos: u64,
    /// Changes when the listing starts anew.
    version: u64,
    /// The directory as of the first record: its `mtime` and
    /// [`DirState::changes`].
    mtime: (u64, u32),
    changes: u64,
}

impl CachedNames {
    /// `fuse_rdc_reset`.
    fn reset(&mut self) {
        self.cached = false;
        self.version += 1;
        self.size = 0;
        self.pos = 0;
    }
}

/// Where an open directory is in the listing (`ff->readdir`).
#[derive(Copy, Clone, Default)]
struct CacheRead {
    pos: u64,
    at: u64,
    version: u64,
}

/// An open directory as the server knows it. Going, it is released
/// (`fuse_dir_release`).
pub(super) struct FuseDirHandle {
    inode: TcbArc<FuseInode>,
    /// `None`: the server has no open directories (`fc->no_opendir`), and reads
    /// pass 0.
    fh: Option<u64>,
    /// `FOPEN_*`.
    open_flags: u32,
    flags: u32,
    read: IrqSafeSpinLock<CacheRead>,
}

impl FuseDirHandle {
    pub(super) fn fh(&self) -> u64 {
        self.fh.unwrap_or(0)
    }

    pub(super) fn positioned(&self) -> bool {
        self.open_flags & (FOPEN_NONSEEKABLE | FOPEN_STREAM) == 0
    }

    fn release_body(&self, fh: u64) -> Vec<u8> {
        pod_as_bytes(&FuseReleaseIn {
            fh,
            flags: self.flags,
            ..Default::default()
        })
    }
}

impl Drop for FuseDirHandle {
    fn drop(&mut self) {
        let conn = &self.inode.conn;
        // Enqueued, not awaited (`Drop` cannot), as a file's.
        if let Some(fh) = self.fh.filter(|_| conn.is_connected()) {
            conn.submit_background_noreply(
                FuseOpcode::ReleaseDir,
                self.inode.nodeid,
                &self.release_body(fh),
            );
        }
    }
}

fn dirent_type(type_: u32) -> FileType {
    // The high bits of `st_mode`, `DT_*`.
    match type_ {
        1 => FileType::Fifo,
        2 => FileType::Special,
        4 => FileType::Dir,
        6 => FileType::Block,
        10 => FileType::Symlink,
        12 => FileType::Socket,
        _ => FileType::File,
    }
}

fn emitted(dirent: &FuseDirent, name: &[u8]) -> ReaddirEntry {
    ReaddirEntry {
        name: String::from_utf8_lossy(name).into_owned(),
        file_type: dirent_type(dirent.type_),
        next: dirent.off.saturating_add(DIR_POS_FIRST).min(DIR_POS_MAX),
    }
}

impl FuseDir {
    /// Up to `max` entries of the open directory `handle` from position `pos` on
    /// (`fuse_readdir`), repeated until there are so many, or no more. The
    /// server's stream starts at 0 where the VFS has given `.` and `..` already,
    /// so the offset sent is `pos` less `DIR_POS_FIRST`, and an entry's `next` is
    /// the offset that the server gave it and that. The server's own `.` and `..`
    /// are for the VFS to pass over.
    pub(super) async fn read_dir_at(
        &self,
        handle: &FuseDirHandle,
        pos: u64,
        max: usize,
    ) -> Result<Vec<ReaddirEntry>, FsError> {
        let mut out = Vec::new();
        if pos >= DIR_POS_MAX {
            return Ok(out);
        }
        let inode = &self.inode;
        inode.check_good()?;
        let caches = handle.open_flags & FOPEN_CACHE_DIR != 0;
        let mut offset = pos - pos.min(DIR_POS_FIRST);
        // A cookie names one place in the server's stream; an answer that repeats
        // one (a server that ignores the offset it was sent) ends the read
        // instead of returning the same entries forever.
        let mut seen = BTreeSet::new();
        'answers: while out.len() < max {
            if caches {
                if offset == 0
                    && self.conn.has(FuseInitFlag::AutoInvalData)
                    && inode.outdated(STATX_MTIME, crate::StatSync::AsStat)
                {
                    inode.getattr(None).await?;
                }
                let most = max - out.len();
                if let Some(names) = inode.cached_names(handle, offset, most) {
                    let Some((last, _)) = names.last() else {
                        break;
                    };
                    offset = last.off;
                    out.extend(names.iter().map(|(dirent, name)| emitted(dirent, name)));
                    continue;
                }
            }
            let plus = self.lists_attributes(offset);
            let (changes, version) = (self.conn.entry_changes(), self.conn.attr_version());
            let data = self.ask_for_names(handle, plus, offset, max).await?;
            if data.is_empty() && caches {
                inode.names_end(offset);
            }
            let front = match plus {
                true => FUSE_DIRENTPLUS_HEADER_LEN,
                false => FUSE_DIRENT_HEADER_LEN,
            };
            let mut rest = &data[..];
            let mut parsed = 0usize;
            let mut over = false;
            while rest.len() >= front {
                let (dirent, entry) = if plus {
                    let both: FuseDirentPlus = pod_from_bytes(rest).ok_or(EIO)?;
                    (both.dirent, Some(both.entry_out))
                } else {
                    (pod_from_bytes::<FuseDirent>(rest).ok_or(EIO)?, None)
                };
                if dirent.namelen == 0 || dirent.namelen > self.conn.name_max() {
                    return Err(EIO);
                }
                let end = front + dirent.namelen as usize;
                let Some(name) = rest.get(front..end) else {
                    break;
                };
                if name.contains(&b'/') {
                    return Err(EIO);
                }
                // The rest of an answer is for the names alone.
                over |= out.len() >= max || !seen.insert(dirent.off);
                if !over {
                    if caches {
                        inode.cache_name(offset, &dirent, name);
                    }
                    out.push(emitted(&dirent, name));
                    offset = dirent.off;
                    parsed += 1;
                }
                if let Some(entry) = entry {
                    self.link_listed(&entry, name, changes, version);
                }
                rest = rest.get(fuse_dirent_align(end)..).unwrap_or(&[]);
            }
            if parsed == 0 || (over && out.len() < max) {
                break 'answers;
            }
        }
        Ok(out)
    }

    /// `fuse_use_readdirplus`.
    fn lists_attributes(&self, offset: u64) -> bool {
        let conn = &self.conn;
        conn.has(FuseInitFlag::DoReaddirplus)
            && (!conn.has(FuseInitFlag::ReaddirplusAuto)
                || self.inode.dir.advised.swap(false, Ordering::Relaxed)
                || offset == 0)
    }

    /// `fuse_readdir_uncached`, up to the answer.
    async fn ask_for_names(
        &self,
        handle: &FuseDirHandle,
        plus: bool,
        offset: u64,
        max: usize,
    ) -> Result<Vec<u8>, FsError> {
        let most = usize::from(self.conn.max_pages()) * PAGE_SIZE;
        let size = max.saturating_mul(FUSE_DIRENT_HEADER_LEN + FUSE_DIRENT_ALIGN);
        let body = pod_as_bytes(&FuseReadIn {
            fh: handle.fh(),
            offset,
            size: size.clamp(PAGE_SIZE, most) as u32,
            flags: handle.flags,
            ..Default::default()
        });
        let opcode = match plus {
            true => FuseOpcode::ReadDirPlus,
            false => FuseOpcode::ReadDir,
        };
        let _lock = self.inode.lock_names().await?;
        let data = self.conn.request(opcode, self.nodeid, body).await;
        self.inode.outdate(STATX_ATIME);
        data
    }

    /// `fuse_direntplus_link`: keep what the server said of `name`, for which it
    /// counts as looked up, or tell it that nobody does.
    fn link_listed(&self, entry: &FuseEntryOut, name: &[u8], changes: u64, version: u64) {
        // Without a node the server had nothing to say. `.` and `..` do not
        // count.
        if entry.nodeid == 0 || name == b"." || name == b".." {
            return;
        }
        let node = self.conn.accept(entry, None, version);
        let (Ok(name), Ok(node)) = (core::str::from_utf8(name), &node) else {
            if node.is_err() {
                let body = pod_as_bytes(&FuseForgetIn { nlookup: 1 });
                (self.conn).submit_noreply(FuseOpcode::Forget, entry.nodeid, &body);
            }
            return;
        };
        if self.conn.has(FuseInitFlag::ReaddirplusAuto) {
            node.dir.listed.store(true, Ordering::Relaxed);
        }
        let valid = FuseConnection::valid_until(entry.entry_valid, entry.entry_valid_nsec);
        self.inode.remember(name, Some(node), valid, Some(changes));
    }

    /// `fuse_dir_open`, with these flags of open(2).
    pub(super) async fn open_handle(&self, flags: u32) -> Result<FuseDirHandle, FsError> {
        const ENOSYS: i32 = 38;
        let inode = &self.inode;
        inode.check_good()?;
        let mut sent = flags & !(O_EXCL | O_NOCTTY);
        if !self.conn.has(FuseInitFlag::AtomicOTrunc) {
            sent &= !O_TRUNC;
        }
        let mut handle = FuseDirHandle {
            inode: TcbArc::clone(inode),
            fh: None,
            open_flags: FOPEN_KEEP_CACHE | FOPEN_CACHE_DIR,
            flags: sent,
            read: IrqSafeSpinLock::new(CacheRead::default()),
        };
        if self.conn.no_opendir.load(Ordering::Acquire) {
            return Ok(handle);
        }
        let body = pod_as_bytes(&FuseOpenIn {
            flags: sent,
            open_flags: 0,
        });
        let reply = (self.conn)
            .exchange(FuseOpcode::OpenDir, self.nodeid, &body)
            .await?;
        if reply.error == -ENOSYS {
            self.conn.no_opendir.store(true, Ordering::Release);
            return Ok(handle);
        }
        let open: FuseOpenOut = pod_from_bytes(&reply.into_result()?).ok_or(EIO)?;
        handle.fh = Some(open.fh);
        handle.open_flags = open.open_flags;
        if open.open_flags & FOPEN_KEEP_CACHE == 0 {
            inode.invalidate(0, u64::MAX);
        }
        Ok(handle)
    }

    /// Release a directory that nobody has open but the caller, and wait for it.
    pub(super) async fn release_handle(&self, mut handle: FuseDirHandle) -> Result<(), FsError> {
        let Some(fh) = handle.fh.take() else {
            return Ok(());
        };
        let body = handle.release_body(fh);
        self.conn
            .request(FuseOpcode::ReleaseDir, self.nodeid, body)
            .await
            .map(|_| ())
    }
}

impl FuseInode {
    /// `fuse_lock_inode`: a server without `FUSE_PARALLEL_DIROPS` gets one
    /// FUSE_LOOKUP or FUSE_READDIR of a directory at a time.
    pub(super) async fn lock_names(&self) -> Result<Option<MutexGuard<'_, ()>>, FsError> {
        if self.conn.has(FuseInitFlag::ParallelDirops) {
            return Ok(None);
        }
        let lock = crate::killable::killable(self.changes.lock()).await;
        lock.map(Some).ok_or(FsError::Interrupted)
    }

    /// `fuse_advise_use_readdirplus`.
    pub(super) fn advise_attributes(&self) {
        self.dir.advised.store(true, Ordering::Relaxed);
    }

    /// Whether this is the first use of attributes that came with a listing.
    pub(super) fn was_listed(&self) -> bool {
        self.dir.listed.swap(false, Ordering::Relaxed)
    }

    /// `inode_maybe_inc_iversion`: what this directory has changed.
    pub(super) fn names_changed(&self) {
        self.dir.changes.fetch_add(1, Ordering::Relaxed);
    }

    /// `fuse_add_dirent_to_cache`: `dirent` comes after position `pos`.
    fn cache_name(&self, pos: u64, dirent: &FuseDirent, name: &[u8]) {
        let len = fuse_dirent_align(FUSE_DIRENT_HEADER_LEN + name.len());
        let (version, at) = {
            let names = self.dir.names.lock();
            if names.cached || names.pos != pos || len > PAGE_SIZE {
                return;
            }
            let room = PAGE - names.size % PAGE;
            let skipped = if len as u64 > room { room } else { 0 };
            (names.version, names.size + skipped)
        };
        let mut record = pod_as_bytes(dirent);
        record.extend_from_slice(name);
        record.resize(len, 0);
        let pages = self.mapping();
        let (page, start) = (at / PAGE, (at % PAGE) as usize);
        match pages.lookup(page) {
            Some(folio) => {
                if start == 0 {
                    // Of an earlier listing.
                    folio.zero(0, PAGE_SIZE);
                }
                folio.write(start, &record);
            }
            None if start == 0 => {
                let filled = Cell::new(false);
                let fill = pages.get_or_fill(page, |mut folio: CacheFolio| {
                    folio[..len].copy_from_slice(&record);
                    filled.set(true);
                    core::future::ready(Ok(folio))
                });
                // This does not wait, unless for another listing.
                let mut fill = core::pin::pin!(fill);
                let _ = fill.as_mut().poll(&mut Context::from_waker(Waker::noop()));
                if !filled.get() {
                    return;
                }
            }
            // The page went, and the listing with it.
            None => return,
        }
        let mut names = self.dir.names.lock();
        if names.version == version && names.pos == pos && !names.cached {
            names.size = at + len as u64;
            names.pos = dirent.off;
        }
    }

    /// `fuse_readdir_cache_end`: there is nothing after position `pos`.
    fn names_end(&self, pos: u64) {
        let mut names = self.dir.names.lock();
        if names.pos == pos {
            names.cached = true;
        }
    }

    /// `fuse_readdir_cached`: at most `max` entries after position `offset`,
    /// none at the end. `None` if the server has to be asked.
    fn cached_names(
        &self,
        handle: &FuseDirHandle,
        mut offset: u64,
        max: usize,
    ) -> Option<Vec<(FuseDirent, Vec<u8>)>> {
        let mut read = *handle.read.lock();
        if read.pos != offset {
            read = CacheRead::default();
        }
        let mtime = {
            let known = self.known.lock();
            (known.attr.mtime, known.attr.mtimensec)
        };
        let changes = self.dir.changes.load(Ordering::Relaxed);
        let from_start = offset == 0;
        let mut out = Vec::new();
        let mut head = [0u8; FUSE_DIRENT_HEADER_LEN];
        loop {
            let (size, version) = {
                let mut names = self.dir.names.lock();
                if names.cached && from_start && (names.mtime, names.changes) != (mtime, changes) {
                    names.reset();
                }
                if !names.cached {
                    if from_start && names.size == 0 {
                        names.mtime = mtime;
                        names.changes = changes;
                    }
                    return None;
                }
                if read.version != names.version {
                    if !out.is_empty() {
                        // What is there is right, and the next read starts anew.
                        break;
                    }
                    read = CacheRead::default();
                }
                read.version = names.version;
                (names.size, names.version)
            };
            let index = read.at / PAGE;
            let end = size.min((index + 1) * PAGE);
            if read.at >= end {
                // The end, or a position that the listing does not have.
                if read.pos != offset {
                    return None;
                }
                break;
            }
            let Some(folio) = self.mapping().lookup(index) else {
                let mut names = self.dir.names.lock();
                if names.version == version {
                    names.reset();
                }
                return None;
            };
            while read.at + (FUSE_DIRENT_HEADER_LEN as u64) <= end {
                let start = (read.at % PAGE) as usize;
                folio.read(start, &mut head);
                let dirent: FuseDirent = pod_from_bytes(&head)?;
                if dirent.namelen == 0 {
                    break;
                }
                let name_at = start + FUSE_DIRENT_HEADER_LEN;
                let len = dirent.namelen as usize;
                let next = read.at + fuse_dirent_align(FUSE_DIRENT_HEADER_LEN + len) as u64;
                if name_at + len > PAGE_SIZE || next > end {
                    return None;
                }
                if read.pos == offset {
                    if out.len() == max {
                        *handle.read.lock() = read;
                        return Some(out);
                    }
                    let mut name = alloc::vec![0u8; len];
                    folio.read(name_at, &mut name);
                    out.push((dirent, name));
                    offset = dirent.off;
                }
                read.pos = dirent.off;
                read.at = next;
            }
            if end % PAGE == 0 {
                read.at = end;
            } else if read.pos != offset {
                return None;
            } else {
                break;
            }
        }
        *handle.read.lock() = read;
        Some(out)
    }
}
