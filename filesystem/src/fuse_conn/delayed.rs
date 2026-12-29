// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `FUSE_WRITEBACK_CACHE`: a write ends in the page cache, and the server gets
//! the data later. The size and the times of change of a regular file are then
//! the kernel's, whatever the server says of them. A port of `fuse_write_begin`,
//! `fuse_write_end`, `fuse_get_cache_mask`, `fuse_flush_times` and
//! `fuse_update_ctime` from `fs/fuse/{file,inode,dir}.c`.
//!
//! Modified 2026-12-25: the limit of a mount's dirty pages is kept here, by those
//! who write, and new times are sent in the background unless somebody syncs.

use alloc::boxed::Box;
use core::sync::atomic::Ordering;
use narf_lib::tcb_arena::TcbArc;

use super::open::caller_keeps_suidgid;
use super::{
    errno_to_fs_error, FuseConnection, FuseHandle, FuseInode, FuseRequestContext, PAGE,
    STATX_CTIME, STATX_MODE, STATX_SIZE,
};
use crate::fuse::*;
use crate::page_cache::{wait_for_folio, CacheFolio};
use crate::writeback::{
    self, dirty_throttle, WbReason, WbStat, WbSyncMode, WritebackControl, I_DIRTY_SYNC,
};
use crate::{FsError, PAGE_SIZE};

impl FuseConnection {
    /// `current_time`: now, as exactly as the server keeps times (`time_gran`).
    pub(super) fn now(&self) -> (u64, u32) {
        let (secs, nanos) = crate::wall_ns_split(narf_time::now_wall().as_nanos());
        let grain = self.time_gran.load(Ordering::Relaxed).max(1);
        (secs as u64, nanos - nanos % grain)
    }
}

impl FuseInode {
    /// Whether the size and the times of change are kept here
    /// (`fuse_get_cache_mask`).
    pub(super) fn keeps_size(&self) -> bool {
        self.format == S_IFREG && self.conn.has(FuseInitFlag::WritebackCache)
    }

    /// `file_update_time`: the data changes. Without FUSE_WRITEBACK_CACHE the
    /// server sees to that.
    pub(super) fn touch(&self) {
        if !self.keeps_size() {
            return;
        }
        let (secs, nanos) = self.conn.now();
        {
            let mut known = self.known.lock();
            (known.attr.mtime, known.attr.mtimensec) = (secs, nanos);
            (known.attr.ctime, known.attr.ctimensec) = (secs, nanos);
        }
        if let Some(host) = self.mapping().host() {
            host.mark_dirty(I_DIRTY_SYNC);
        }
    }

    /// `fuse_update_ctime`: something else of the inode changed on the server.
    pub(super) fn touch_ctime(&self) {
        self.outdate(STATX_CTIME);
        if self.keeps_size() {
            let (secs, nanos) = self.conn.now();
            {
                let mut known = self.known.lock();
                (known.attr.ctime, known.attr.ctimensec) = (secs, nanos);
            }
            self.send_times();
        }
    }

    /// What `fuse_flush_times` tells the server.
    fn times(&self) -> FuseSetattrIn {
        let attr = self.attr();
        let mut input = FuseSetattrIn {
            valid: FATTR_MTIME,
            mtime: attr.mtime,
            mtimensec: attr.mtimensec,
            ..Default::default()
        };
        if self.conn.negotiated_minor() >= 23 {
            input.valid |= FATTR_CTIME;
            (input.ctime, input.ctimensec) = (attr.ctime, attr.ctimensec);
        }
        if let Some(writer) = self.writer() {
            input.valid |= FATTR_FH;
            input.fh = writer.fh;
        }
        input
    }

    /// `fuse_flush_times`, without waiting for the server.
    fn send_times(&self) {
        let host = self.host().cloned();
        self.conn.submit_background(
            FuseRequestContext::default(),
            FuseOpcode::Setattr,
            self.nodeid,
            &[&pod_as_bytes(&self.times())],
            Some(Box::new(move |answer| {
                if let (Some(host), Err(error)) = (host, answer) {
                    host.set_error(errno_to_fs_error(error));
                }
            })),
        );
    }

    /// `fuse_write_inode`.
    pub(super) async fn write_times(&self, wbc: &WritebackControl) -> Result<(), FsError> {
        if !self.keeps_size() {
            return Ok(());
        }
        if wbc.sync_mode == WbSyncMode::None {
            self.send_times();
            return Ok(());
        }
        let body = pod_as_bytes(&self.times());
        (self.conn)
            .request(FuseOpcode::Setattr, self.nodeid, body)
            .await
            .map(|_| ())
    }

    /// What `fuse_do_setattr` does before a request where the size and the times
    /// are kept here: the times to set are of this clock, and the server has all
    /// data before its attributes change.
    pub(super) async fn prepare_setattr(&self, input: &mut FuseSetattrIn) -> Result<(), FsError> {
        let (secs, nanos) = self.conn.now();
        let sized = input.valid & FATTR_SIZE != 0;
        let touched = input.valid & FATTR_MTIME_NOW != 0;
        if touched || (sized && input.size != self.size()) {
            input.valid = (input.valid | FATTR_MTIME) & !FATTR_MTIME_NOW;
            (input.mtime, input.mtimensec) = (secs, nanos);
        }
        input.valid |= FATTR_CTIME;
        (input.ctime, input.ctimensec) = (secs, nanos);
        if !sized && !touched {
            if let Some(host) = self.host() {
                let written = crate::killable::killable(writeback::write_inode_now(host, true));
                written.await.ok_or(FsError::Interrupted)??;
            }
        }
        Ok(())
    }

    /// And after it: `attr` is what the server answered to `input`.
    pub(super) fn finish_setattr(&self, input: &FuseSetattrIn, attr: &FuseAttr) {
        let old_size = {
            let mut known = self.known.lock();
            if input.valid & FATTR_MTIME != 0 {
                (known.attr.mtime, known.attr.mtimensec) = (input.mtime, input.mtimensec);
            }
            (known.attr.ctime, known.attr.ctimensec) = (input.ctime, input.ctimensec);
            match input.valid & FATTR_SIZE {
                0 => attr.size,
                _ => core::mem::replace(&mut known.attr.size, attr.size),
            }
        };
        if old_size != attr.size {
            self.resized(attr.size);
            self.invalidate(0, u64::MAX);
        }
    }

    /// `balance_dirty_pages` with `BDI_CAP_STRICTLIMIT` and the `max_ratio` of 1%
    /// that `fuse_bdi_init` sets: a server that does not take its data holds up
    /// who writes to it, and not the rest of the system. `written` more bytes are
    /// dirty.
    async fn balance_dirty(&self, written: usize) -> Result<(), FsError> {
        /// The limits are looked at after so many bytes.
        const LOOK_AFTER: usize = 8 * PAGE_SIZE;
        let Some(host) = self.host() else {
            return Ok(());
        };
        let conn = &self.conn;
        let bdi = host.bdi();
        let balanced = dirty_throttle::balance_dirty_pages_ratelimited(host);
        crate::killable::killable(balanced)
            .await
            .ok_or(FsError::Interrupted)?;
        if conn.unbalanced.fetch_add(written, Ordering::Relaxed) + written < LOOK_AFTER {
            return Ok(());
        }
        conn.unbalanced.store(0, Ordering::Relaxed);
        let owed = || bdi.stat_sum(WbStat::Reclaimable) + bdi.stat_sum(WbStat::Writeback);
        let (_, dirty) = dirty_throttle::global_dirty_limits();
        let most = (dirty / 100).max(conn.max_pages().into());
        loop {
            let now = owed();
            if now <= most || !conn.is_connected() {
                return Ok(());
            }
            writeback::filemap_flush_range(host, 0, u64::MAX).await?;
            bdi.start_writeback(WbReason::Background);
            let fewer = || owed() < now || !conn.is_connected();
            let written = conn.wait_until(&conn.written_wait, &fewer);
            // No longer than `MAX_PAUSE` at a time: while other requests fill the
            // background no write starts, and so none ends either.
            let deadline = narf_time::Deadline::after_ms(200);
            if let Ok(ended) = narf_time::timeout(deadline, written).await {
                ended?;
            }
        }
    }
}

impl FuseHandle {
    /// Whether a write may end in the page cache (`fuse_cache_write_iter`). One
    /// that takes the set-user-ID bit away goes to a server that does that.
    pub(super) async fn delays_writes(&self) -> Result<bool, FsError> {
        let inode = &self.inode;
        if !inode.keeps_size() {
            return Ok(false);
        }
        if inode.outdated(STATX_SIZE | STATX_MODE, crate::StatSync::AsStat) {
            inode.getattr(Some(self.fh)).await?;
        }
        let mode = inode.attr().mode;
        // `setattr_should_drop_suidgid`.
        let drops = mode & 0o4000 != 0 || mode & 0o2010 == 0o2010;
        let kills = inode.conn.has(FuseInitFlag::HandleKillprivV2);
        Ok(!(drops && kills && !caller_keeps_suidgid()))
    }

    /// `generic_perform_write`.
    pub(super) async fn write_delayed(
        self: &TcbArc<Self>,
        offset: u64,
        buf: &[u8],
    ) -> Result<usize, FsError> {
        let mut done = 0;
        while done < buf.len() {
            let at = offset + done as u64;
            let room = PAGE_SIZE - (at % PAGE) as usize;
            let piece = &buf[done..buf.len().min(done + room)];
            match self.write_page(at, piece).await {
                Ok(()) => done += piece.len(),
                Err(error) if done == 0 => return Err(error),
                Err(_) => break,
            }
        }
        // What is written is, even if the wait ends early.
        let _ = self.inode.balance_dirty(done).await;
        Ok(done)
    }

    /// `fuse_write_begin` and `fuse_write_end`: `piece` goes to `offset`, within
    /// one page. The rest of the page is the server's, or zeroes past the end.
    async fn write_page(self: &TcbArc<Self>, offset: u64, piece: &[u8]) -> Result<(), FsError> {
        let inode = &self.inode;
        let pages = inode.mapping();
        let page = offset / PAGE;
        let start = (offset % PAGE) as usize;
        let mut waits = narf_memory::reclaim::PageWaits::default();
        loop {
            let known = piece.len() == PAGE_SIZE || inode.size() <= page * PAGE;
            let folio = if known {
                let fresh = |mut folio: CacheFolio| {
                    folio[start..start + piece.len()].copy_from_slice(piece);
                    core::future::ready(Ok(folio))
                };
                crate::killable::killable(pages.get_or_fill(page, fresh))
                    .await
                    .ok_or(FsError::Interrupted)?
            } else {
                self.page(page, (page + 1) * PAGE).await
            };
            let folio = match folio {
                Ok(folio) if folio.published() => folio,
                Ok(_) => continue,
                Err(FsError::OutOfMemory) if wait_for_folio(&mut waits) => continue,
                Err(error) => return Err(error),
            };
            // Not while the server has older data of it on its way.
            crate::killable::killable(pages.wait_writeback_range(page, page + 1))
                .await
                .ok_or(FsError::Interrupted)?;
            folio.write(start, piece);
            inode.grow(offset, piece.len() as u64);
            // The page may have been invalidated since, and read again.
            if pages.mark_folio_dirty(&folio) {
                return Ok(());
            }
        }
    }
}
