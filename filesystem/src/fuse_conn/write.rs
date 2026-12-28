// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Changing a file: writes through the page cache (`fuse_perform_write`) and
//! around it (`fuse_direct_io`), another size, fallocate and copies. A port of
//! the writing half of `fs/fuse/file.c`.
//!
//! Modified 2026-12-25: a page that is written before it is known whole is held
//! by a fill ticket of the page cache in place of a locked folio, and a wait for
//! another writer ends with a fatal signal.

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_lib::mutex::SharedMutexGuard;

use super::open::{caller_keeps_suidgid, caller_lock_owner, O_APPEND, O_DIRECT};
use super::{FuseConnection, FuseHandle, FuseInode, EIO, MAX_FILE_SIZE, PAGE, STATX_MODSIZE};
use crate::fuse::*;
use crate::killable::killable;
use crate::page_cache::PageFills;
use crate::{FsError, PAGE_SIZE};

/// `linux/falloc.h`.
const FALLOC_FL_KEEP_SIZE: u32 = 0x01;
const FALLOC_FL_PUNCH_HOLE: u32 = 0x02;
const FALLOC_FL_ZERO_RANGE: u32 = 0x10;

/// A direct write that others may go on beside (`fuse_dio_lock` with a shared
/// lock).
struct Beside<'a>(&'a FuseInode);

impl Drop for Beside<'_> {
    fn drop(&mut self) {
        self.0.end_parallel();
    }
}

/// What a direct write holds while it goes on.
enum DirectLock<'a> {
    Alone { _guard: SharedMutexGuard<'a, ()> },
    Beside { _guard: Beside<'a> },
}

/// `FUSE_I_SIZE_UNSTABLE`: while this is held the size is about to change, and an
/// answer about the attributes does not count.
struct SizeUnstable<'a>(&'a FuseInode);

impl Drop for SizeUnstable<'_> {
    fn drop(&mut self) {
        self.0.known.lock().unstable = false;
    }
}

/// The part of `data`, which goes to `offset`, that is in the page `page`, and
/// where in the page.
fn part_in(page: u64, offset: u64, data: &[u8]) -> (usize, &[u8]) {
    let start = (page * PAGE).max(offset);
    let end = ((page + 1) * PAGE).min(offset + data.len() as u64);
    let part = &data[(start - offset) as usize..(end - offset) as usize];
    ((start % PAGE) as usize, part)
}

impl FuseConnection {
    /// The most that one FUSE_WRITE takes to `offset`: `max_write`, in as many
    /// pages as a request may have (`fuse_wr_pages`).
    fn max_write_at(&self, offset: u64) -> usize {
        let pages = usize::from(self.max_pages()) * PAGE_SIZE;
        (pages - (offset % PAGE) as usize).min(self.max_write() as usize)
    }
}

impl FuseHandle {
    /// `fuse_send_write`: write `data` at `offset`. Returns how much of it the
    /// server took.
    async fn send_write(
        &self,
        offset: u64,
        data: &[u8],
        write_flags: u32,
        lock_owner: Option<u64>,
        sync_flags: u32,
    ) -> Result<usize, FsError> {
        let inode = &self.inode;
        let mut body = pod_as_bytes(&FuseWriteIn {
            fh: self.fh,
            offset,
            size: data.len() as u32,
            write_flags: write_flags | lock_owner.map_or(0, |_| FUSE_WRITE_LOCKOWNER),
            lock_owner: lock_owner.unwrap_or(0),
            flags: self.flags() | sync_flags,
            padding: 0,
        });
        body.extend_from_slice(data);
        let reply = (inode.conn)
            .request(FuseOpcode::Write, inode.nodeid, body)
            .await?;
        let out: FuseWriteOut = pod_from_bytes(&reply).ok_or(EIO)?;
        match out.size as usize {
            taken if taken <= data.len() => Ok(taken),
            _ => Err(EIO),
        }
    }

    /// `fuse_file_write_iter`.
    pub(super) async fn write(
        self: &Arc<Self>,
        offset: u64,
        buf: &[u8],
        sync_flags: u32,
    ) -> Result<usize, FsError> {
        let inode = &self.inode;
        let len = (buf.len() as u64).min(MAX_FILE_SIZE.saturating_sub(offset)) as usize;
        let buf = &buf[..len];
        if buf.is_empty() {
            return Ok(0);
        }
        inode.check_good()?;
        let end = offset + len as u64;
        if self.has(FOPEN_DIRECT_IO) {
            let _lock = inode.lock_for_direct_write(self, end).await?;
            // A mapping may have stored something there.
            inode.write_back(offset, len as u64).await?;
            let written = self.write_direct(offset, buf, sync_flags).await;
            inode.grow(offset, *written.as_ref().unwrap_or(&0) as u64);
            return written;
        }
        let delays = self.backing.is_none() && self.delays_writes().await?;
        let _lock = inode.lock().await?;
        if let Some(backing) = &self.backing {
            let written = backing.write(offset, buf).await?;
            inode.grow(offset, written as u64);
            return Ok(written);
        }
        inode.touch();
        if self.flags() & O_DIRECT == 0 {
            return match delays {
                true => self.write_delayed(offset, buf).await,
                false => self.write_through(offset, buf, sync_flags).await,
            };
        }
        // `generic_file_direct_write`, `fuse_direct_IO`.
        inode.write_back(offset, len as u64).await?;
        let written = match self.write_direct(offset, buf, sync_flags).await {
            Ok(written) => written,
            Err(error) => {
                if end > inode.size() {
                    // `fuse_do_truncate`: the server may have made room.
                    let size = inode.size();
                    let _ = inode.set_size(size, Some(self.fh)).await;
                }
                return Err(error);
            }
        };
        let next = offset + written as u64;
        inode.grow(offset, written as u64);
        if written == buf.len() {
            return Ok(written);
        }
        // `direct_write_fallback`.
        match self.write_through(next, &buf[written..], sync_flags).await {
            Err(error) if written == 0 => Err(error),
            rest => Ok(written + rest.unwrap_or(0)),
        }
    }

    /// `fuse_perform_write`: the page cache has the data as soon as the server
    /// has it.
    async fn write_through(
        &self,
        offset: u64,
        buf: &[u8],
        sync_flags: u32,
    ) -> Result<usize, FsError> {
        let inode = &self.inode;
        let conn = &inode.conn;
        let extends = offset + buf.len() as u64 > inode.size();
        let _unstable = extends.then(|| inode.size_changes());
        let mut done = 0;
        let mut failed = EIO;
        while done < buf.len() {
            let at = offset + done as u64;
            let most = match conn.has(FuseInitFlag::BigWrites) {
                true => conn.max_write_at(at),
                false => PAGE_SIZE - (at % PAGE) as usize,
            };
            let piece = &buf[done..buf.len().min(done + most)];
            match self.write_pages(at, piece, sync_flags).await {
                Ok(taken) => {
                    done += taken;
                    if taken < piece.len() {
                        break;
                    }
                }
                Err(error) => {
                    failed = error;
                    break;
                }
            }
        }
        inode.grow(offset, done as u64);
        match done {
            0 => Err(failed),
            done => Ok(done),
        }
    }

    /// `fuse_fill_write_pages` and `fuse_send_write_pages`: one request. A page
    /// that is not in the page cache gets there if `data` has all of it. Readers
    /// of it wait for the end of the request in any case.
    async fn write_pages(
        &self,
        offset: u64,
        data: &[u8],
        sync_flags: u32,
    ) -> Result<usize, FsError> {
        let inode = &self.inode;
        let pages = inode.mapping();
        let end = offset + data.len() as u64;
        let mut page = offset / PAGE;
        let mut fills: Vec<PageFills> = Vec::new();
        let mut absent: Vec<u64> = Vec::new();
        let mut killed = false;
        while page * PAGE < end {
            if let Some(folio) = pages.lookup(page) {
                let (start, part) = part_in(page, offset, data);
                folio.write(start, part);
            } else if let Some(fill) = pages.start_fills(page, page + 1, 1) {
                fills.push(fill);
            } else {
                match killable(pages.wait_fill(page)).await {
                    // Somebody read it meanwhile.
                    Some(filled) if filled || pages.lookup(page).is_some() => continue,
                    Some(_) => absent.push(page),
                    None => {
                        killed = true;
                        break;
                    }
                }
            }
            page += 1;
        }
        // Not while the server has older data of the pages on its way.
        let arrived = pages.wait_writeback_range(offset / PAGE, end.div_ceil(PAGE));
        let taken = if killed || killable(arrived).await.is_none() {
            Err(FsError::Interrupted)
        } else {
            let kills = inode.conn.has(FuseInitFlag::HandleKillprivV2) && !caller_keeps_suidgid();
            let flags = if kills { FUSE_WRITE_KILL_SUIDGID } else { 0 };
            self.send_write(offset, data, flags, None, sync_flags).await
        };
        let written = *taken.as_ref().unwrap_or(&0);
        for fill in fills {
            let at = fill.first() * PAGE;
            if at >= offset && at + PAGE <= offset + written as u64 {
                let (_, whole) = part_in(fill.first(), offset, data);
                fill.publish(whole);
            }
        }
        for page in absent {
            inode.invalidate(page * PAGE, PAGE);
        }
        if written < data.len() {
            // What the server did not take is not in the file.
            let from = offset + written as u64;
            inode.invalidate(from, end - from);
        }
        taken
    }

    /// `fuse_direct_io`: from the caller's buffer to the server. The page cache
    /// has nothing of the range afterwards.
    async fn write_direct(
        &self,
        offset: u64,
        buf: &[u8],
        sync_flags: u32,
    ) -> Result<usize, FsError> {
        let inode = &self.inode;
        let conn = &inode.conn;
        let lock_owner = caller_lock_owner();
        let flags = match caller_keeps_suidgid() {
            true => 0,
            false => FUSE_WRITE_KILL_SUIDGID,
        };
        let most = (conn.max_write() as usize).min(usize::from(conn.max_pages()) * PAGE_SIZE);
        inode.invalidate(offset, buf.len() as u64);
        if conn.has(FuseInitFlag::AsyncDio) && buf.len() > most {
            let bodies: Vec<Vec<u8>> = buf
                .chunks(most)
                .enumerate()
                .map(|(index, piece)| {
                    let mut body = pod_as_bytes(&FuseWriteIn {
                        fh: self.fh,
                        offset: offset + (index * most) as u64,
                        size: piece.len() as u32,
                        write_flags: flags | FUSE_WRITE_LOCKOWNER,
                        lock_owner,
                        flags: self.flags() | sync_flags,
                        padding: 0,
                    });
                    body.extend_from_slice(piece);
                    body
                })
                .collect();
            let answers = conn
                .parallel_requests(FuseOpcode::Write, inode.nodeid, bodies)
                .await;
            let mut done = 0;
            let mut failed = Ok(0);
            for (piece, answer) in buf.chunks(most).zip(answers) {
                match answer.and_then(|reply| {
                    pod_from_bytes::<FuseWriteOut>(&reply)
                        .map(|out| out.size as usize)
                        .filter(|taken| *taken <= piece.len())
                        .ok_or(EIO)
                }) {
                    Ok(taken) => {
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
            inode.invalidate(offset, buf.len() as u64);
            inode.outdate(STATX_MODSIZE);
            return match done {
                0 => failed,
                done => Ok(done),
            };
        }
        let mut done = 0;
        let mut failed = Ok(0);
        for piece in buf.chunks(most) {
            let at = offset + done as u64;
            match self
                .send_write(at, piece, flags, Some(lock_owner), sync_flags)
                .await
            {
                Ok(taken) => {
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
        // Somebody may have read a page of it meanwhile.
        inode.invalidate(offset, buf.len() as u64);
        inode.outdate(STATX_MODSIZE);
        match done {
            0 => failed,
            done => Ok(done),
        }
    }

    /// `fuse_file_fallocate`.
    pub(super) async fn fallocate(&self, mode: u32, offset: u64, len: u64) -> Result<(), FsError> {
        const PUNCHES: u32 = FALLOC_FL_PUNCH_HOLE | FALLOC_FL_ZERO_RANGE;
        // The others move what is behind the range.
        if mode & !(FALLOC_FL_KEEP_SIZE | PUNCHES) != 0 {
            return Err(FsError::Unsupported);
        }
        let inode = &self.inode;
        let conn = &inode.conn;
        let _lock = inode.lock().await?;
        if mode & PUNCHES != 0 {
            inode.write_back(offset, len).await?;
            drop(inode.hold_page_writes().await?);
        }
        let extends = mode & FALLOC_FL_KEEP_SIZE == 0;
        let _unstable = extends.then(|| inode.size_changes());
        inode.touch();
        let body = pod_as_bytes(&FuseFallocateIn {
            fh: self.fh,
            offset,
            length: len,
            mode,
            padding: 0,
        });
        conn.request_if_there(FuseOpcode::Fallocate, inode.nodeid, body)
            .await?;
        if extends {
            inode.grow(offset, len);
        }
        if mode & PUNCHES != 0 {
            inode.zero_range(offset, len);
        }
        inode.outdate(STATX_MODSIZE);
        Ok(())
    }

    /// `__fuse_copy_file_range`: the server copies `len` bytes from here to
    /// another file of the connection. Returns how many it did.
    pub(super) async fn copy_to(
        &self,
        offset: u64,
        out: &Self,
        offset_out: u64,
        len: u64,
        flags: u64,
    ) -> Result<u64, FsError> {
        let target = &out.inode;
        let conn = &target.conn;
        self.inode.write_back(offset, len).await?;
        let _lock = target.lock().await?;
        target.write_back(offset_out, len).await?;
        target.touch();
        let mut input = FuseCopyFileRangeIn {
            fh_in: self.fh,
            off_in: offset,
            nodeid_out: target.nodeid,
            fh_out: out.fh,
            off_out: offset_out,
            len,
            flags,
        };
        let ask = |opcode: FuseOpcode, input: FuseCopyFileRangeIn| {
            conn.request_if_there(opcode, self.inode.nodeid, pod_as_bytes(&input))
        };
        let copied = match ask(FuseOpcode::CopyFileRange64, input).await {
            Ok(reply) => {
                pod_from_bytes::<FuseCopyFileRangeOut>(&reply)
                    .ok_or(EIO)?
                    .bytes_copied
            }
            Err(FsError::Unsupported) => {
                // The older operation answers with 32 bits.
                input.len = len.min(u64::from(u32::MAX) & !(PAGE - 1));
                let reply = ask(FuseOpcode::CopyFileRange, input).await?;
                let out: FuseWriteOut = pod_from_bytes(&reply).ok_or(EIO)?;
                u64::from(out.size)
            }
            Err(error) => return Err(error),
        };
        if copied > len {
            return Err(EIO);
        }
        if let Some(pages) = target.pages.get() {
            let end = offset_out.saturating_add(copied);
            pages.truncate_range(offset_out / PAGE, end.div_ceil(PAGE));
        }
        target.grow(offset_out, copied);
        self.inode.outdate(super::STATX_ATIME);
        Ok(copied)
    }
}

impl FuseInode {
    /// `inode_lock`: nobody else changes the file. The direct writes that go on
    /// beside each other end first.
    pub(super) async fn lock(&self) -> Result<SharedMutexGuard<'_, ()>, FsError> {
        let guard = killable(self.changes.lock())
            .await
            .ok_or(FsError::Interrupted)?;
        let alone = || self.io.lock().parallel == 0;
        if !alone() {
            self.conn.wait_until(&self.io_wait, &alone).await?;
        }
        Ok(guard)
    }

    /// `fuse_dio_lock`: a write up to `end`, which goes on beside others if the
    /// server takes them so, unless it appends to the file or makes it longer, or
    /// a file is open that uses the page cache.
    async fn lock_for_direct_write(
        &self,
        handle: &FuseHandle,
        end: u64,
    ) -> Result<DirectLock<'_>, FsError> {
        let shares = handle.has(FOPEN_PARALLEL_DIRECT_WRITES)
            && handle.flags() & O_APPEND == 0
            && !self.io.lock().cached;
        if shares && end <= self.size() {
            let guard = killable(self.changes.lock())
                .await
                .ok_or(FsError::Interrupted)?;
            // Both may have changed during the wait.
            if end <= self.size() && self.start_parallel() {
                drop(guard);
                return Ok(DirectLock::Beside {
                    _guard: Beside(self),
                });
            }
        }
        Ok(DirectLock::Alone {
            _guard: self.lock().await?,
        })
    }

    fn size_changes(&self) -> SizeUnstable<'_> {
        self.known.lock().unstable = true;
        SizeUnstable(self)
    }

    /// `fuse_do_setattr` with a new size, by the holder of the lock.
    async fn set_size(&self, size: u64, fh: Option<u64>) -> Result<(), FsError> {
        let _unstable = self.size_changes();
        let input = FuseSetattrIn {
            valid: FATTR_SIZE,
            size,
            ..Default::default()
        };
        self.setattr(input, fh).await
    }

    /// `do_truncate`.
    pub(super) async fn resize(&self, size: u64, fh: Option<u64>) -> Result<(), FsError> {
        let _lock = self.lock().await?;
        let _no_writes = self.hold_page_writes().await?;
        self.set_size(size, fh).await
    }

    /// `truncate_pagecache_range`: the `len` bytes from `offset` on are zeroes
    /// now.
    fn zero_range(&self, offset: u64, len: u64) {
        let Some(pages) = self.pages.get() else {
            return;
        };
        let end = offset.saturating_add(len);
        let (first, last) = (offset.div_ceil(PAGE), end / PAGE);
        // The pages at the ends keep the rest of what they have.
        let start = (offset % PAGE) as usize;
        let tail = (end % PAGE) as usize;
        let mut edges = [(offset / PAGE, start, PAGE_SIZE), (last, 0, tail)];
        if offset / PAGE == last {
            edges = [(last, start, tail), (last, 0, 0)];
        }
        for (page, from, to) in edges {
            if (from == 0 && to == PAGE_SIZE) || from >= to {
                continue;
            }
            match pages.lookup(page) {
                Some(folio) => folio.zero(from, to - from),
                // It may be on its way, as it was.
                None => self.invalidate(page * PAGE, PAGE),
            }
        }
        pages.truncate_range(first, last);
    }
}
