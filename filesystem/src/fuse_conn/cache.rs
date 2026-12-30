// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Reading a file: through the page cache, which the server fills
//! (`fuse_cache_read_iter`, `fuse_read_folio`, `fuse_readahead`), or around it
//! (`fuse_direct_io`). A port of the reading half of `fs/fuse/file.c`.
//!
//! Modified 2026-12-25: what to read ahead is asked for by the caller, which
//! has the state of the open file (`FileOps::read_ahead`), and a page is filled
//! by a ticket of the page cache in place of a locked folio.

use alloc::boxed::Box;
use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbArc;

use super::open::{caller_lock_owner, O_DIRECT};
use super::{
    request_context, FuseConnection, FuseHandle, FuseInode, MAX_FILE_SIZE, PAGE, STATX_ATIME,
    STATX_SIZE,
};
use crate::fuse::*;
use crate::page_cache::{CacheFolio, FileFolio, PageFills};
use crate::{FsError, PAGE_SIZE};

/// `VM_READAHEAD_PAGES`: what a mount reads ahead at most.
pub(super) const READAHEAD_PAGES: u32 = 32;

impl FuseConnection {
    /// `min(fc->max_read, fc->max_pages << PAGE_SHIFT)`: the most that one
    /// FUSE_READ asks for.
    pub(super) fn max_read(&self) -> usize {
        let pages = usize::from(self.max_pages()) * PAGE_SIZE;
        let option = self.access.get().and_then(|access| access.options.max_read);
        option.map_or(pages, |most| pages.min(most.max(4096) as usize))
    }
}

impl FuseHandle {
    /// `fuse_read_args_fill`, for a `lock_owner` if there is one.
    fn read_request(&self, offset: u64, size: usize, lock_owner: Option<u64>) -> Vec<u8> {
        pod_as_bytes(&FuseReadIn {
            fh: self.fh,
            offset,
            size: size as u32,
            read_flags: lock_owner.map_or(0, |_| FUSE_READ_LOCKOWNER),
            lock_owner: lock_owner.unwrap_or(0),
            flags: self.flags(),
            padding: 0,
        })
    }

    /// `fuse_file_read_iter`.
    pub(super) async fn read(
        self: &TcbArc<Self>,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, FsError> {
        // `rw_verify_area` keeps the end below this.
        let len = (buf.len() as u64).min(MAX_FILE_SIZE.saturating_sub(offset)) as usize;
        let buf = &mut buf[..len];
        if buf.is_empty() {
            return Ok(0);
        }
        let inode = &self.inode;
        inode.check_good()?;
        // FOPEN_DIRECT_IO overrides FOPEN_PASSTHROUGH.
        if self.has(FOPEN_DIRECT_IO) {
            // A mapping may have stored something there.
            inode.write_back(offset, len as u64).await?;
            return self.read_direct(offset, buf).await;
        }
        if let Some(backing) = &self.backing {
            let read = backing.read(offset, buf).await;
            inode.outdate(STATX_ATIME);
            return read;
        }
        // A server that has changes found by looking is asked before every read,
        // any other one before a read past the end, which may have moved.
        let end = offset + buf.len() as u64;
        if (inode.conn.has(FuseInitFlag::AutoInvalData) || end > inode.size())
            && inode.outdated(STATX_SIZE, crate::StatSync::AsStat)
        {
            inode.getattr(Some(self.fh)).await?;
        }
        if self.flags() & O_DIRECT == 0 {
            return self.read_cached(offset, buf).await;
        }
        // `generic_file_read_iter`, `fuse_direct_IO`.
        inode.write_back(offset, len as u64).await?;
        if offset >= inode.size() {
            return Ok(0);
        }
        let read = self.read_direct(offset, buf).await?;
        let next = offset + read as u64;
        if read == buf.len() || next >= inode.size() {
            return Ok(read);
        }
        let rest = self.read_cached(next, &mut buf[read..]).await;
        match rest {
            Err(error) if read == 0 => Err(error),
            rest => Ok(read + rest.unwrap_or(0)),
        }
    }

    /// `filemap_read`.
    async fn read_cached(
        self: &TcbArc<Self>,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, FsError> {
        let inode = &self.inode;
        let end = offset + buf.len() as u64;
        let mut done = 0;
        while done < buf.len() {
            let at = offset + done as u64;
            if at >= inode.size() {
                break;
            }
            let folio = match self.page(at / PAGE, end).await {
                Ok(folio) => folio,
                Err(error) if done == 0 => return Err(error),
                Err(_) => break,
            };
            // The size counts as of after the page was filled: an answer that
            // ended early moved it.
            let rest = inode.size().saturating_sub(at);
            let start = (at % PAGE) as usize;
            let piece = (buf.len() - done).min(PAGE_SIZE - start);
            let piece = (piece as u64).min(rest) as usize;
            if piece == 0 {
                break;
            }
            folio.read(start, &mut buf[done..done + piece]);
            done += piece;
        }
        Ok(done)
    }

    /// `filemap_get_pages`: the page `page`, which the server is asked for if it
    /// is not here, with the others missing that a read up to `end` needs.
    pub(super) async fn page(
        self: &TcbArc<Self>,
        page: u64,
        end: u64,
    ) -> Result<FileFolio, FsError> {
        let pages = self.inode.mapping();
        if let Some(folio) = pages.lookup(page) {
            return Ok(folio);
        }
        self.read_ahead(page * PAGE, end - page * PAGE, end).await?;
        // Whoever fills it, a fatal signal ends the wait.
        let folio = pages.get_or_fill(page, |folio| self.read_folio(page, folio));
        crate::killable::killable(folio)
            .await
            .ok_or(FsError::Interrupted)?
    }

    /// `fuse_write_begin`, for a write to a part of the page `page`: the server is asked for
    /// it if it is not here.
    pub(super) async fn page_to_write(
        self: &TcbArc<Self>,
        page: u64,
    ) -> Result<FileFolio, FsError> {
        let pages = self.inode.mapping();
        let folio = pages.get_or_fill_to_write(page, |folio| self.read_folio(page, folio));
        crate::killable::killable(folio)
            .await
            .ok_or(FsError::Interrupted)?
    }

    /// `fuse_do_readfolio`.
    async fn read_folio(&self, page: u64, mut folio: CacheFolio) -> Result<CacheFolio, FsError> {
        let inode = &self.inode;
        let offset = page * PAGE;
        let size = PAGE.min(MAX_FILE_SIZE - offset) as usize;
        let body = self.read_request(offset, size, None);
        let version = inode.conn.attr_version();
        let answer = (inode.conn)
            .request(FuseOpcode::Read, inode.nodeid, body)
            .await?;
        if answer.len() < size {
            inode.ends_early(offset + answer.len() as u64, version);
        }
        inode.outdate(STATX_ATIME);
        folio[..answer.len()].copy_from_slice(&answer);
        Ok(folio)
    }

    /// `fuse_readahead`: ask the server for the pages of `len` bytes from
    /// `offset` on that are not here, as far as the file goes. The caller itself
    /// needs those before `needed`; the others are left out while the server has
    /// much to do.
    pub(super) async fn read_ahead(
        self: &TcbArc<Self>,
        offset: u64,
        len: u64,
        needed: u64,
    ) -> Result<(), FsError> {
        let inode = &self.inode;
        let conn = &inode.conn;
        let end = offset.saturating_add(len).min(inode.size()).div_ceil(PAGE);
        let needed = needed.div_ceil(PAGE);
        let most = conn.max_read() / PAGE_SIZE;
        let mut page = offset / PAGE;
        while page < end {
            if page >= needed && conn.is_congested() {
                break;
            }
            if conn.has(FuseInitFlag::AsyncRead) {
                conn.admit_background().await?;
            }
            let Some(fills) = inode.mapping().start_fills(page, end, most) else {
                break;
            };
            page = fills.end();
            let start = fills.first() * PAGE;
            let size = (fills.size() as u64).min(MAX_FILE_SIZE - start) as usize;
            let body = self.read_request(start, size, None);
            let version = conn.attr_version();
            if conn.has(FuseInitFlag::AsyncRead) {
                // The file stays open until the answer.
                let handle = TcbArc::clone(self);
                conn.submit_background(
                    request_context(),
                    FuseOpcode::Read,
                    inode.nodeid,
                    &[&body],
                    Some(Box::new(move |answer| {
                        if let Ok(data) = answer {
                            handle.inode.filled(fills, &data, version);
                        }
                    })),
                );
            } else {
                let reply = conn.exchange(FuseOpcode::Read, inode.nodeid, &body).await?;
                // An error is for whoever needs the page, and asks for it again.
                if reply.error == 0 {
                    inode.filled(fills, &reply.body, version);
                }
            }
        }
        Ok(())
    }

    /// `fuse_direct_io`: from the server into the caller's buffer.
    async fn read_direct(&self, offset: u64, buf: &mut [u8]) -> Result<usize, FsError> {
        let inode = &self.inode;
        let lock_owner = caller_lock_owner();
        let most = inode.conn.max_read();
        if inode.conn.has(FuseInitFlag::AsyncDio) && buf.len() > most {
            let bodies: Vec<Vec<u8>> = buf
                .chunks(most)
                .enumerate()
                .map(|(index, piece)| {
                    self.read_request(
                        offset + (index * most) as u64,
                        piece.len(),
                        Some(lock_owner),
                    )
                })
                .collect();
            let answers = inode
                .conn
                .parallel_requests(FuseOpcode::Read, inode.nodeid, bodies)
                .await;
            let mut done = 0;
            let mut failed = Ok(0);
            for (piece, answer) in buf.chunks_mut(most).zip(answers) {
                match answer {
                    Ok(data) => {
                        let taken = data.len().min(piece.len());
                        piece[..taken].copy_from_slice(&data[..taken]);
                        done += taken;
                        if taken < piece.len() {
                            break;
                        }
                    }
                    Err(error) => {
                        failed = Err(error);
                        break;
                    }
                }
            }
            inode.outdate(STATX_ATIME);
            return if done != 0 { Ok(done) } else { failed };
        }
        let mut done = 0;
        let mut failed = Ok(0);
        for piece in buf.chunks_mut(most) {
            let body = self.read_request(offset + done as u64, piece.len(), Some(lock_owner));
            let answer = (inode.conn)
                .request(FuseOpcode::Read, inode.nodeid, body)
                .await;
            let data = match answer {
                Ok(data) => data,
                Err(error) => {
                    failed = Err(error);
                    break;
                }
            };
            piece[..data.len()].copy_from_slice(&data);
            done += data.len();
            if data.len() < piece.len() {
                break;
            }
        }
        inode.outdate(STATX_ATIME);
        if done != 0 {
            return Ok(done);
        }
        failed
    }
}

impl FuseInode {
    /// `fuse_readpages_end`.
    fn filled(&self, fills: PageFills, data: &[u8], version: u64) {
        if data.len() < fills.size() {
            self.ends_early(fills.first() * PAGE + data.len() as u64, version);
        }
        self.outdate(STATX_ATIME);
        fills.publish(data);
    }

    /// `fuse_short_read`: the server had data up to `end` alone, so the file ends
    /// there, unless something is known of it since it had `version`.
    fn ends_early(&self, end: u64, version: u64) {
        if self.keeps_size() {
            // There is a hole: what is behind it did not reach the server yet.
            return;
        }
        let mut known = self.known.lock();
        if version >= known.version.max(known.taken) && end < known.attr.size && !known.unstable {
            known.version = self.conn.next_attr_version();
            known.resized = known.version;
            known.attr.size = end;
        }
    }
}
