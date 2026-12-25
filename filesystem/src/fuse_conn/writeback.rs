// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What the page cache has that the server does not have yet: how it gets there
//! (`fuse_writepages`, `fuse_set_nowrite`), who waits for that (`fuse_fsync`,
//! `fuse_flush`), and the mappings that such data comes from (`fuse_file_mmap`).
//! A port of the writeback half of `fs/fuse/file.c`.
//!
//! Modified 2026-12-25: the last use of a mapping starts its writeback and does
//! not wait for it, and a wait for the server ends with a fatal signal.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;

use super::request::encode_front;
use super::{
    answer_sizes, errno_to_fs_error, request_context, FuseConnection, FuseHandle, FuseInode,
    FuseRequestContext, EIO, PAGE, STATX_BLOCKS, STATX_CTIME, STATX_MTIME,
};
use crate::fuse::*;
use crate::page_cache::WritebackFolio;
use crate::writeback::{self, InodeWritebackOps, WbInode, WbSyncMode, WritebackControl, I_DIRTY};
use crate::{FsError, FsFuture, PAGE_SIZE};

/// Successive pages that one FUSE_WRITE brings to the server
/// (`struct fuse_writepage_args`).
struct PagesWrite {
    /// Stays open until the answer.
    handle: Arc<FuseHandle>,
    folios: Vec<WritebackFolio>,
    /// Empty, with room for the request: once the pages are taken on nothing can
    /// fail here any more.
    message: Vec<u8>,
}

/// The writes of an inode's pages (`fi->writectr`, `fi->queued_writes`).
#[derive(Default)]
pub(super) struct PageWrites {
    in_flight: u32,
    /// `FUSE_NOWRITE`: none starts now, for the size is about to change.
    held: bool,
    queued: Vec<PagesWrite>,
}

/// While this is there, no page is on its way to the server.
pub(super) struct NoPageWrites<'a>(&'a FuseInode);

impl Drop for NoPageWrites<'_> {
    /// `fuse_release_nowrite`.
    fn drop(&mut self) {
        let queued = {
            let mut writes = self.0.page_writes.lock();
            writes.held = false;
            let queued = core::mem::take(&mut writes.queued);
            writes.in_flight += queued.len() as u32;
            queued
        };
        for write in queued {
            self.0.submit_pages(write);
        }
    }
}

/// The writes that the last use of a file left to a task of the kernel's
/// ([`FuseHandle::last_use`]).
#[derive(Default)]
pub(super) struct LastWrites {
    going_on: usize,
    /// The filesystem is mounted no more, and its connection ends with the last
    /// of them.
    unmounted: bool,
}

/// One of them, with the file it goes through.
pub(super) struct LastWrite(Arc<FuseHandle>);

impl LastWrite {
    pub(super) fn new(handle: Arc<FuseHandle>) -> Self {
        handle.inode.conn.last_writes.lock().going_on += 1;
        Self(handle)
    }
}

impl Drop for LastWrite {
    fn drop(&mut self) {
        let conn = &self.0.inode.conn;
        let ends = {
            let mut last = conn.last_writes.lock();
            last.going_on -= 1;
            last.going_on == 0 && last.unmounted
        };
        if ends {
            conn.end();
        }
    }
}

impl FuseConnection {
    /// `fuse_conn_destroy`, for the last superblock. In Linux a file whose last
    /// mapping is still being written back keeps its mount: here the connection
    /// stays until the server has that data, or is gone.
    pub(super) fn unmounted(&self) {
        let ends = {
            let mut last = self.last_writes.lock();
            last.unmounted = true;
            last.going_on == 0
        };
        if ends {
            self.end();
        }
    }

    pub(super) fn is_unmounted(&self) -> bool {
        self.last_writes.lock().unmounted
    }

    fn end(&self) {
        self.send_destroy();
        self.disconnect();
        self.clear_entries();
    }
}

impl FuseInode {
    /// The writeback state of the inode, if it has a page cache.
    pub(super) fn host(&self) -> Option<&Arc<WbInode>> {
        self.pages.get()?.host()
    }

    /// `fuse_write_file_get`: a file that is open for writing.
    pub(super) fn writer(&self) -> Option<Arc<FuseHandle>> {
        let mut writers = self.writers.lock();
        writers.retain(|writer| writer.strong_count() != 0);
        writers.iter().find_map(|writer| writer.upgrade())
    }

    /// `fuse_flush_writepages`. Where there is no memory for the request the pages
    /// are dirty again, as `folio_redirty_for_writepage` leaves them.
    fn send_pages(
        &self,
        handle: &Arc<FuseHandle>,
        folios: Vec<WritebackFolio>,
    ) -> Result<(), FsError> {
        let front = core::mem::size_of::<FuseInHeader>() + core::mem::size_of::<FuseWriteIn>();
        let mut message = Vec::new();
        message
            .try_reserve_exact(front + folios.len() * PAGE_SIZE)
            .map_err(|_| FsError::OutOfMemory)?;
        let write = PagesWrite {
            handle: Arc::clone(handle),
            folios,
            message,
        };
        {
            let mut writes = self.page_writes.lock();
            if writes.held {
                writes.queued.push(write);
                return Ok(());
            }
            writes.in_flight += 1;
        }
        self.submit_pages(write);
        Ok(())
    }

    /// `fuse_send_writepage`: no more than the file has now.
    fn submit_pages(&self, write: PagesWrite) {
        let PagesWrite {
            handle,
            folios,
            mut message,
        } = write;
        let offset = folios.first().map_or(0, WritebackFolio::page) * PAGE;
        let len = (folios.len() as u64 * PAGE).min(self.size().saturating_sub(offset)) as usize;
        if len == 0 {
            // It was cut off.
            self.pages_written(folios, Ok(()));
            return;
        }
        let input = pod_as_bytes(&FuseWriteIn {
            fh: handle.fh,
            offset,
            size: len as u32,
            write_flags: FUSE_WRITE_CACHE,
            ..Default::default()
        });
        encode_front(
            &mut message,
            FuseRequestContext::default(),
            FuseOpcode::Write,
            self.conn.alloc_unique(),
            self.nodeid,
            input.len() + len,
        );
        message.extend_from_slice(&input);
        let front = message.len();
        message.resize(front + len, 0);
        for (folio, part) in folios.iter().zip(message[front..].chunks_mut(PAGE_SIZE)) {
            folio.folio(0).read(0, part);
        }
        self.conn.submit_message(
            message,
            answer_sizes(FuseOpcode::Write, &input),
            Some(Box::new(move |answer| {
                let result = match answer {
                    Ok(body) => match pod_from_bytes::<FuseWriteOut>(&body) {
                        Some(out) if out.size as usize == len => Ok(()),
                        _ => Err(EIO),
                    },
                    Err(error) => Err(errno_to_fs_error(error)),
                };
                handle.inode.pages_written(folios, result);
            })),
        );
    }

    /// `fuse_writepage_end`. An error is for the next fsync or close.
    fn pages_written(&self, folios: Vec<WritebackFolio>, result: Result<(), FsError>) {
        for folio in folios {
            folio.end(result);
        }
        self.outdate(STATX_MTIME | STATX_CTIME | STATX_BLOCKS);
        self.page_writes.lock().in_flight -= 1;
        self.page_wait.wake(crate::POLL_IN);
        self.conn.written_wait.wake(crate::POLL_IN);
    }

    /// `fuse_set_nowrite`, by the holder of the inode's lock: the pages on their
    /// way arrive, and others wait.
    pub(super) async fn hold_page_writes(&self) -> Result<NoPageWrites<'_>, FsError> {
        self.page_writes.lock().held = true;
        let held = NoPageWrites(self);
        let arrived = || self.page_writes.lock().in_flight == 0;
        if !arrived() {
            self.conn.wait_until(&self.page_wait, &arrived).await?;
        }
        Ok(held)
    }

    /// `fuse_writeback_range`: the server has what the page cache has of the
    /// `len` bytes from `offset` on.
    pub(super) async fn write_back(&self, offset: u64, len: u64) -> Result<(), FsError> {
        let Some(host) = self.host() else {
            return Ok(());
        };
        let last = offset.saturating_add(len).saturating_sub(1);
        crate::killable::killable(writeback::filemap_write_and_wait_range(host, offset, last))
            .await
            .ok_or(FsError::Interrupted)?
    }

    /// `write_inode_now`, and `filemap_check_errors` for what failed before.
    async fn write_all(&self) -> Result<(), FsError> {
        let Some(host) = self.host() else {
            return Ok(());
        };
        crate::killable::killable(writeback::write_inode_now(host, true))
            .await
            .ok_or(FsError::Interrupted)??;
        host.check_errors()
    }
}

impl InodeWritebackOps for FuseInode {
    /// `fuse_writepages`. The requests go on in the background: this waits for
    /// no answer, but for a page that is on its way already if all are wanted.
    fn writepages<'a>(&'a self, wbc: &'a mut WritebackControl) -> FsFuture<'a, ()> {
        Box::pin(async move {
            if wbc.sync_mode == WbSyncMode::None && self.conn.is_congested() {
                return Ok(());
            }
            // The pages of an inode that is not used any more go nowhere, and must
            // not stay dirty for that.
            let handle = self.writer().filter(|_| !self.is_bad());
            let most = usize::from(self.conn.max_pages());
            let most = most.min(self.conn.max_write() as usize / PAGE_SIZE).max(1);
            let mut iter = self.mapping().writeback_iter();
            let mut error = Ok(());
            let mut folios: Vec<WritebackFolio> = Vec::new();
            while let Some(folio) = iter.next(wbc, &mut error).await {
                let Some(handle) = &handle else {
                    // Nobody has the file open to write to the server with.
                    error = Err(EIO);
                    folio.end(error);
                    self.conn.written_wait.wake(crate::POLL_IN);
                    continue;
                };
                let next = folios
                    .first()
                    .map(|first| first.page() + folios.len() as u64);
                if folios.len() == most || next.is_some_and(|next| next != folio.page()) {
                    let sent = self.send_pages(handle, core::mem::take(&mut folios));
                    error = error.and(sent);
                }
                folios.push(folio);
            }
            if let Some(handle) = handle.filter(|_| !folios.is_empty()) {
                let sent = self.send_pages(&handle, folios);
                error = error.and(sent);
            }
            error
        })
    }

    fn write_inode<'a>(&'a self, wbc: &'a WritebackControl) -> FsFuture<'a, ()> {
        Box::pin(self.write_times(wbc))
    }

    /// `fuse_page_mkwrite`.
    fn note_mapped_store(&self) {
        self.touch();
    }
}

impl FuseHandle {
    /// `fuse_fsync`, for the bytes `start..=end`.
    pub(super) async fn fsync(&self, start: u64, end: u64, data_only: bool) -> Result<(), FsError> {
        let inode = &self.inode;
        inode.check_good()?;
        let _lock = inode.lock().await?;
        if let Some(host) = inode.host() {
            let len = (end - start).saturating_add(1);
            inode.write_back(start, len).await?;
            drop(inode.hold_page_writes().await?);
            host.check_errors()?;
            writeback::sync_inode_metadata(host, true).await?;
        }
        let body = pod_as_bytes(&FuseFsyncIn {
            fh: self.fh,
            fsync_flags: if data_only { FUSE_FSYNC_FDATASYNC } else { 0 },
            padding: 0,
        });
        let conn = &inode.conn;
        conn.request_optional(
            request_context(),
            &conn.no_fsync,
            FuseOpcode::Fsync,
            inode.nodeid,
            body,
        )
        .await
    }

    /// `fuse_flush`: a descriptor of the file was closed, by the owner
    /// `lock_owner` of record locks, which the server drops.
    pub(super) async fn flush(&self, lock_owner: u64) -> Result<(), FsError> {
        let inode = &self.inode;
        inode.check_good()?;
        inode.write_all().await?;
        let delays = inode.conn.has(FuseInitFlag::WritebackCache);
        if self.has(FOPEN_NOFLUSH) && !delays {
            return Ok(());
        }
        let body = pod_as_bytes(&FuseFlushIn {
            fh: self.fh,
            lock_owner,
            ..Default::default()
        });
        let conn = &inode.conn;
        conn.request_optional(
            request_context(),
            &conn.no_flush,
            FuseOpcode::Flush,
            inode.nodeid,
            body,
        )
        .await?;
        if delays {
            inode.outdate(STATX_BLOCKS);
        }
        Ok(())
    }

    /// Whether [`Self::flush`] has something to do.
    pub(super) fn needs_flush(&self) -> bool {
        let conn = &self.inode.conn;
        let asked = (!self.has(FOPEN_NOFLUSH) || conn.has(FuseInitFlag::WritebackCache))
            && !conn.no_flush.load(core::sync::atomic::Ordering::Acquire);
        asked || self.inode.host().is_some_and(|host| host.owes_sync())
    }

    /// `fuse_file_mmap`, as far as it refuses: a file on a backing is mapped as
    /// that, and no other maps an inode that has one. With FOPEN_DIRECT_IO the
    /// server has to agree to a mapping that others see.
    pub(super) fn may_map(&self, shared: bool, write: bool) -> Result<(), FsError> {
        if let Some(backing) = &self.backing {
            return match shared && write && !backing.writable {
                true => Err(FsError::PermissionDenied),
                false => Ok(()),
            };
        }
        let direct = self.has(FOPEN_DIRECT_IO)
            && shared
            && self.inode.conn.negotiated_flags() & FUSE_DIRECT_IO_ALLOW_MMAP == 0;
        match direct || self.inode.io.lock().backing.is_some() {
            true => Err(FsError::NoDevice),
            false => Ok(()),
        }
    }

    /// The rest of `fuse_file_mmap` for a shared mapping: a file that bypasses
    /// the page cache uses it from now on, and what is there is out of date.
    pub(super) async fn map_shared(&self) -> Result<(), FsError> {
        if self.has(FOPEN_DIRECT_IO) && self.backing.is_none() {
            self.inode.write_back(0, u64::MAX).await?;
            self.inode.invalidate(0, u64::MAX);
            self.inode.io_use_cache(self).await?;
        }
        Ok(())
    }

    /// `filemap_fault`: the page at `offset`, for a mapping of `anchor`, with
    /// some around it.
    pub(super) async fn fault(
        self: &Arc<Self>,
        offset: u64,
        anchor: usize,
    ) -> Result<u64, FsError> {
        let inode = &self.inode;
        inode.check_good()?;
        let pages = inode.mapping();
        let page = offset / PAGE;
        if pages.lookup(page).is_none() && offset < inode.size() {
            // `do_sync_mmap_readahead`.
            let around = &inode.conn.readahead_pages;
            let around = u64::from(around.load(core::sync::atomic::Ordering::Acquire)).max(1);
            let first = page.saturating_sub(around / 2);
            self.read_ahead(first * PAGE, around * PAGE, offset + PAGE)
                .await?;
        }
        loop {
            if offset % PAGE != 0 || offset >= inode.size() {
                return Err(FsError::InvalidData);
            }
            let folio = self.page(page, offset + PAGE).await?;
            // The answer may have ended before the page.
            if folio.published() && offset < inode.size() {
                return Ok(pages.mmap_frame(&folio, anchor));
            }
        }
    }

    /// `fuse_vma_close`, and what `fuse_release` leaves to it: the last use of
    /// the file went, and what was stored through a mapping of it is still here.
    pub(super) fn last_use(self: Arc<Self>) {
        let dirty = |host: &&Arc<WbInode>| host.state() & I_DIRTY != 0;
        let Some(host) = self.inode.host().filter(dirty).cloned() else {
            return;
        };
        if self.writable() && self.inode.conn.is_connected() {
            let last = LastWrite::new(self);
            narf_scheduler::spawn(async move {
                // It is recorded for whoever has the file open.
                let _ = writeback::write_inode_now(&host, true).await;
                drop(last);
            });
        }
    }
}
