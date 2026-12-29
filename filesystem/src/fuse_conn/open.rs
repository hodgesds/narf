// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Open files as the server knows them (`struct fuse_file`), and what they allow
//! for each other: a port of `fuse_open`, `fuse_release` and `fs/fuse/iomode.c`.
//!
//! Modified 2026-12-25: a file that is closed queues its FUSE_RELEASE, and
//! waits for the writes in progress end with a fatal signal.

use alloc::boxed::Box;
use core::sync::atomic::{AtomicU32, Ordering};
use narf_lib::tcb_arena::TcbArc;

use super::request::BackgroundEnd;
use super::writeback::LastWrite;
use super::{
    caller_provider, FuseBacking, FuseConnection, FuseInode, FuseRequestContext, EIO, STATX_MODSIZE,
};
use crate::fuse::*;
use crate::FsError;

/// Flags of open(2), as they are on the wire.
const O_ACCMODE: u32 = 0o3;
pub(super) const O_RDWR: u32 = 0o2;
const O_CREAT: u32 = 0o100;
pub(super) const O_APPEND: u32 = 0o2000;
pub(super) const O_EXCL: u32 = 0o200;
pub(super) const O_NOCTTY: u32 = 0o400;
pub(super) const O_TRUNC: u32 = 0o1000;
#[cfg(target_arch = "aarch64")]
pub(super) const O_DIRECT: u32 = 0o200000;
#[cfg(not(target_arch = "aarch64"))]
pub(super) const O_DIRECT: u32 = 0o40000;
/// `force_o_largefile`, for what the kernel opens itself.
#[cfg(target_arch = "aarch64")]
pub(super) const O_LARGEFILE: u32 = 0o400000;
#[cfg(not(target_arch = "aarch64"))]
pub(super) const O_LARGEFILE: u32 = 0o100000;

/// `FOPEN_PASSTHROUGH_MASK`: what may go with [`FOPEN_PASSTHROUGH`].
const PASSTHROUGH_MASK: u32 =
    FOPEN_PASSTHROUGH | FOPEN_DIRECT_IO | FOPEN_PARALLEL_DIRECT_WRITES | FOPEN_NOFLUSH;

/// Who uses an inode, and how (`fuse_inode::iocachectr` and `fb`).
#[derive(Default)]
pub(super) struct IoUse {
    /// The open files that use the page cache, or, below 0, the uses that forbid
    /// that: a direct write beside others, or a file on a backing.
    pub(super) users: i64,
    /// How many of those are direct writes.
    pub(super) parallel: u32,
    /// `FUSE_I_CACHE_IO_MODE`: a file uses the page cache or waits for that, and
    /// no more direct writes go on beside each other.
    pub(super) cached: bool,
    /// The backing that every file open on the inode has to have.
    pub(super) backing: Option<TcbArc<FuseBacking>>,
}

/// `ff->iomode`.
#[derive(Copy, Clone, PartialEq, Eq)]
enum IoMode {
    None,
    Cached,
    Uncached,
}

/// `struct fuse_file`: what FUSE_OPEN or FUSE_CREATE gave. Going, it is
/// released.
pub(super) struct FuseHandle {
    pub(super) inode: TcbArc<FuseInode>,
    pub(super) fh: u64,
    /// `FOPEN_*`.
    pub(super) open_flags: u32,
    /// `f_flags`.
    flags: AtomicU32,
    /// The server has no open files (`fc->no_open`), and wants no release.
    unknown: bool,
    /// It was truncated with the open.
    pub(super) truncated: bool,
    pub(super) backing: Option<TcbArc<FuseBacking>>,
    io: narf_lib::sync::IrqSafeSpinLock<IoMode>,
    /// The last use left something to be written.
    pub(super) last: narf_lib::sync::IrqSafeSpinLock<Option<LastWrite>>,
}

impl Drop for FuseHandle {
    /// `fuse_file_release`, whose request is nobody's.
    fn drop(&mut self) {
        let last = self.last.lock().take();
        let mode = *self.io.lock();
        self.inode.io_release(mode);
        if self.unknown || !self.inode.conn.is_connected() {
            return;
        }
        let body = pod_as_bytes(&FuseReleaseIn {
            fh: self.fh,
            flags: self.flags(),
            release_flags: 0,
            lock_owner: 0,
        });
        let end = last.map(|last| -> BackgroundEnd { Box::new(move |_| drop(last)) });
        self.inode.conn.submit_background(
            FuseRequestContext::default(),
            FuseOpcode::Release,
            self.inode.nodeid,
            &[&body],
            end,
        );
    }
}

impl FuseHandle {
    pub(super) fn flags(&self) -> u32 {
        self.flags.load(Ordering::Relaxed)
    }

    /// `setfl` changed `f_flags`.
    pub(super) fn set_flags(&self, changed: u32, mask: u32) {
        let new = (self.flags() & !mask) | (changed & mask);
        self.flags.store(new, Ordering::Relaxed);
    }

    pub(super) fn writable(&self) -> bool {
        self.flags() & O_ACCMODE != 0
    }

    pub(super) fn has(&self, open_flag: u32) -> bool {
        self.open_flags & open_flag != 0
    }
}

/// `capable(CAP_FSETID)`.
pub(super) fn caller_keeps_suidgid() -> bool {
    caller_provider().is_none_or(|provider| (provider.keeps_suidgid)())
}

/// `current->files`, for the server to know whose record locks count.
pub(super) fn caller_lock_owner() -> u64 {
    caller_provider().map_or(0, |provider| (provider.lock_owner)())
}

impl FuseConnection {
    pub(super) fn has(&self, flag: FuseInitFlag) -> bool {
        self.negotiated_flags() & flag as u64 != 0
    }
}

impl FuseInode {
    /// `fuse_open`: open the node with these flags of open(2).
    pub(super) async fn open(
        self: &TcbArc<Self>,
        flags: u32,
    ) -> Result<TcbArc<FuseHandle>, FsError> {
        const ENOSYS: i32 = 38;
        self.check_good()?;
        let conn = &self.conn;
        // The server cuts the file off with the open: what it does not have yet is
        // not to come after that.
        let cuts = flags & O_TRUNC != 0
            && conn.has(FuseInitFlag::AtomicOTrunc)
            && conn.has(FuseInitFlag::WritebackCache);
        let (mut _lock, mut _no_writes) = (None, None);
        if cuts {
            _lock = Some(self.lock().await?);
            _no_writes = Some(self.hold_page_writes().await?);
        }
        let mut answer = None;
        if !conn.no_open.load(Ordering::Acquire) {
            // `fuse_send_open`.
            let mut sent = flags & !(O_CREAT | O_EXCL | O_NOCTTY);
            if !conn.has(FuseInitFlag::AtomicOTrunc) {
                sent &= !O_TRUNC;
            }
            let kill = conn.has(FuseInitFlag::HandleKillprivV2)
                && sent & O_TRUNC != 0
                && !caller_keeps_suidgid();
            let body = pod_as_bytes(&FuseOpenIn {
                flags: sent,
                open_flags: if kill { FUSE_OPEN_KILL_SUIDGID } else { 0 },
            });
            let reply = conn.exchange(FuseOpcode::Open, self.nodeid, &body).await?;
            if reply.error == -ENOSYS {
                conn.no_open.store(true, Ordering::Release);
            } else {
                answer = Some(pod_from_bytes(&reply.into_result()?).ok_or(EIO)?);
            }
        }
        self.opened(flags, answer).await
    }

    /// `fuse_finish_open`, and what `fuse_open` and `fuse_create_open` do after
    /// it: the server opened the node, or it has no open files (`None`).
    pub(super) async fn opened(
        self: &TcbArc<Self>,
        flags: u32,
        answer: Option<FuseOpenOut>,
    ) -> Result<TcbArc<FuseHandle>, FsError> {
        let truncated = flags & O_TRUNC != 0 && self.conn.has(FuseInitFlag::AtomicOTrunc);
        let open = answer.unwrap_or(FuseOpenOut {
            open_flags: FOPEN_KEEP_CACHE,
            ..Default::default()
        });
        let mut handle = FuseHandle {
            inode: TcbArc::clone(self),
            fh: open.fh,
            open_flags: open.open_flags,
            // `do_dentry_open` takes these off again.
            flags: AtomicU32::new(flags & !(O_CREAT | O_EXCL | O_NOCTTY | O_TRUNC)),
            unknown: answer.is_none(),
            truncated,
            backing: None,
            io: narf_lib::sync::IrqSafeSpinLock::new(IoMode::None),
            last: narf_lib::sync::IrqSafeSpinLock::new(None),
        };
        if answer.is_some() {
            // A server that opens the file in a mode that does not go with those
            // open already made a mistake, and the open fails for it.
            match self.io_open(&mut handle, &open).await {
                Ok(()) => {}
                Err(FsError::Interrupted) => return Err(FsError::Interrupted),
                Err(_) => return Err(EIO),
            }
        }
        if truncated {
            // `fuse_truncate_update_attr`.
            let mut known = self.known.lock();
            known.version = self.conn.next_attr_version();
            known.resized = known.version;
            known.attr.size = 0;
            known.stale |= STATX_MODSIZE;
            drop(known);
            self.resized(0);
            self.touch();
        } else if !handle.has(FOPEN_KEEP_CACHE) {
            self.invalidate(0, u64::MAX);
        }
        let handle = TcbArc::new(handle);
        if handle.writable() {
            // `fuse_link_write_file`.
            let mut writers = narf_lib::sync::lock_with_spare(|| self.writers.lock(), 1);
            writers.retain(|writer| writer.strong_count() != 0);
            writers.push(TcbArc::downgrade(&handle));
        }
        Ok(handle)
    }

    /// `fuse_file_io_open`.
    async fn io_open(&self, handle: &mut FuseHandle, open: &FuseOpenOut) -> Result<(), FsError> {
        let passthrough = handle.has(FOPEN_PASSTHROUGH);
        if self.io.lock().backing.is_some() && !passthrough {
            return Err(FsError::InvalidData);
        }
        if !handle.has(FOPEN_DIRECT_IO) {
            handle.open_flags &= !FOPEN_PARALLEL_DIRECT_WRITES;
        }
        if passthrough {
            // `fuse_file_passthrough_open`.
            if handle.open_flags & !PASSTHROUGH_MASK != 0 {
                return Err(FsError::InvalidData);
            }
            let backing = self.conn.backing_for_open(open)?;
            let backing = backing.ok_or(FsError::InvalidData)?;
            self.start_uncached(Some(&backing))?;
            handle.backing = Some(backing);
            *handle.io.lock() = IoMode::Uncached;
            return Ok(());
        }
        if handle.has(FOPEN_DIRECT_IO) {
            return Ok(());
        }
        self.io_use_cache(handle).await
    }

    /// `fuse_file_cached_io_open`: `handle` uses the page cache from here on.
    /// That waits for the direct writes that go on side by side.
    pub(super) async fn io_use_cache(&self, handle: &FuseHandle) -> Result<(), FsError> {
        if handle.unknown {
            return Ok(());
        }
        loop {
            {
                let mut io = self.io.lock();
                if io.backing.is_some() {
                    // In passthrough by now.
                    return Err(FsError::Busy);
                }
                let mut mode = handle.io.lock();
                if *mode == IoMode::Cached {
                    return Ok(());
                }
                io.cached = true;
                if io.users >= 0 {
                    io.users += 1;
                    *mode = IoMode::Cached;
                    return Ok(());
                }
            }
            let ready = || {
                let io = self.io.lock();
                io.users >= 0 || io.backing.is_some()
            };
            let waited = self.conn.wait_until(&self.io_wait, &ready).await;
            if waited.is_err() {
                let mut io = self.io.lock();
                io.cached = io.users > 0;
            }
            waited?;
        }
    }

    /// `fuse_inode_uncached_io_start`: something bypasses the page cache, which
    /// no file open uses then: a direct write, or a file on `backing`.
    pub(super) fn start_uncached(
        &self,
        backing: Option<&TcbArc<FuseBacking>>,
    ) -> Result<(), FsError> {
        let mut io = self.io.lock();
        let other =
            |old: &TcbArc<FuseBacking>| backing.is_some_and(|new| !TcbArc::ptr_eq(old, new));
        if io.users > 0 || io.backing.as_ref().is_some_and(other) {
            return Err(FsError::Busy);
        }
        io.users -= 1;
        if io.backing.is_none() {
            io.backing = backing.cloned();
        }
        Ok(())
    }

    /// [`Self::start_uncached`] for a direct write that others go on beside.
    pub(super) fn start_parallel(&self) -> bool {
        let started = self.start_uncached(None).is_ok();
        if started {
            self.io.lock().parallel += 1;
        }
        started
    }

    pub(super) fn end_parallel(&self) {
        self.io.lock().parallel -= 1;
        self.end_uncached();
        self.io_wait.wake(crate::POLL_IN);
    }

    /// `fuse_inode_uncached_io_end`.
    pub(super) fn end_uncached(&self) {
        let gone = {
            let mut io = self.io.lock();
            io.users += 1;
            match io.users {
                0 => io.backing.take(),
                _ => return,
            }
        };
        drop(gone);
        self.io_wait.wake(crate::POLL_IN);
    }

    /// `fuse_file_io_release`.
    fn io_release(&self, mode: IoMode) {
        match mode {
            IoMode::None => {}
            IoMode::Cached => {
                let mut io = self.io.lock();
                io.users -= 1;
                io.cached = io.users > 0;
            }
            IoMode::Uncached => self.end_uncached(),
        }
    }
}
