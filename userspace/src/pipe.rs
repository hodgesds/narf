// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Anonymous pipe(2) file-ops.
//!
//! Backs a pair of fd-table entries with a shared ring of page buffers.
//! The file-op futures expose try-style results; the syscall layer parks a
//! blocking caller on the shared durable readiness cell and re-executes the
//! syscall when its peer changes the pipe state.
//!
//! Why not `narf-ipc::Ring<u8, N>`? `Ring`'s `Producer`/`Consumer`
//! halves are `!Sync`, but `FileOps: Send + Sync` — and the same
//! pipe-half is shared between parent and child after `fork`. A per-pipe
//! sleepable mutex serializes payload ownership; a short publication lock
//! serializes readiness updates without covering payload copies or I/O.
//!
//! Closure semantics: the read-side `FileOps::read` returns 0 (EOF)
//! when the buffer is empty AND the writer side has been dropped;
//! a 0-byte read with the writer still alive means "try again later"
//! (POSIX would return EAGAIN here for a non-blocking fd). The
//! writer side never EOFs; `write` on a closed reader returns
//! `FsError::BrokenPipe`, which the Linux syscall layer translates to
//! SIGPIPE plus `EPIPE`.

use crate::errno::*;
use alloc::boxed::Box;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_filesystem::{FileOps, FsFuture, Mode, Stat};
use narf_lib::sync::IrqSafeSpinLock;

/// POSIX `PIPE_BUF` (Linux `include/linux/limits.h`): writes of at most
/// this many bytes are ATOMIC — `fs/pipe.c::pipe_write` refuses to split
/// them across a partial buffer ("We must still wake up any pending
/// writers... but only do an atomic write if buf is small enough"), so a
/// short-on-room write of ≤ PIPE_BUF bytes writes NOTHING and blocks
/// (or EAGAINs for O_NONBLOCK) until the whole payload fits.
const PIPE_BUF: usize = 4096;

/// Linux `FIONREAD` / `TIOCINQ`: write the immediately readable byte
/// count as an `int` through the ioctl argument pointer.
const FIONREAD: u32 = 0x541B;

use narf_filesystem::{pipe_buffer::PipeBufs, pipe_queue as queue};

fn lock_queue(queue: &queue::Queue) -> queue::Guard<'_> {
    // The common uncontended case needs no task waker or future bridge.
    // Contention still takes the same sleepable mutex through lock_async.
    if let Some(guard) = queue.try_lock() {
        return guard;
    }
    // Avoid parking for a short resident-page copy on a peer CPU. The queue
    // limits this to one spinner and 32 pauses, respecting queued sleepers.
    if let Some(guard) = queue.try_lock_optimistic() {
        return guard;
    }
    crate::handlers::poll_blocking(queue.lock_async())
        .expect("pipe mutex acquisition requires a runnable task context")
}

pub(crate) enum Endpoint<'a> {
    Read(&'a PipeRead),
    Write(&'a PipeWrite),
    Named(&'a narf_filesystem::fifo::FifoHandle),
}

impl<'a> Endpoint<'a> {
    pub(crate) fn from_file(ops: &'a dyn FileOps) -> Option<Self> {
        let any = ops.as_any()?;
        if let Some(read) = any.downcast_ref::<PipeRead>() {
            return Some(Self::Read(read));
        }
        if let Some(write) = any.downcast_ref::<PipeWrite>() {
            return Some(Self::Write(write));
        }
        any.downcast_ref::<narf_filesystem::fifo::FifoHandle>()
            .map(Self::Named)
    }
    fn queue(&self) -> &queue::Queue {
        match self {
            Self::Read(read) => &read.shared.queue,
            Self::Write(write) => &write.shared.queue,
            Self::Named(fifo) => fifo.shared().queue(),
        }
    }
    fn writer_closed(&self) -> bool {
        match self {
            Self::Read(read) => read.shared.writer_closed.load(Ordering::Acquire),
            Self::Write(write) => write.shared.writer_closed.load(Ordering::Acquire),
            Self::Named(fifo) => fifo.shared().writer_count() == 0,
        }
    }
    fn reader_closed(&self) -> bool {
        match self {
            Self::Read(read) => read.shared.reader_closed.load(Ordering::Acquire),
            Self::Write(write) => write.shared.reader_closed.load(Ordering::Acquire),
            Self::Named(fifo) => fifo.shared().reader_count() == 0,
        }
    }
    /// Publish one completed transfer with Linux's wake rules
    /// ([`queue::Transfer`]); called after the payload mutex is released.
    fn publish(&self, transfer: queue::Transfer) {
        match self {
            Self::Read(read) => read.shared.publish_transfer(transfer),
            Self::Write(write) => write.shared.publish_transfer(transfer),
            Self::Named(fifo) => fifo.shared().publish_transfer(transfer),
        }
    }
    /// A blocked reader (`reading`) or writer is leaving its park for a
    /// signal restart without transferring anything. Linux's exclusive waiter
    /// cannot do that: `prepare_to_wait_event` makes a waiter selected by a
    /// wakeup consume the condition it was woken for, and its transfer then
    /// passes the baton (`wake_next_reader`/`wake_next_writer`). Here the
    /// restarting task may have been the one waiter a transfer selected, so it
    /// relays the wakeup to the next exclusive waiter on its side while that
    /// side can still make progress; otherwise a second blocked reader could
    /// sleep with data queued.
    pub(crate) fn pass_on_wakeup(&self, reading: bool) {
        let (len, full) = self.queue().snapshot();
        let transfer = if reading {
            if len == 0 {
                return;
            }
            queue::Transfer::read(false, false, true)
        } else {
            if full {
                return;
            }
            queue::Transfer::write(false, false, true)
        };
        self.publish(transfer);
    }
    /// The pipe a blocking read or write sleeps on with the task's own wait
    /// entry (`handlers::park_on_wait_entry`): Linux
    /// `wait_event_interruptible_exclusive` on `rd_wait` / `wr_wait`. A named
    /// FIFO keeps its keyed registration, which carries the open-rendezvous
    /// rules of `FifoHandle::arm_data`.
    pub(crate) fn wait_owner(&self) -> Option<Arc<dyn narf_lib::readiness::ReadinessOwner>> {
        match self {
            Self::Read(read) => Some(read.shared.clone()),
            Self::Write(write) => Some(write.shared.clone()),
            Self::Named(_) => None,
        }
    }
    fn packetized(&self) -> bool {
        match self {
            Self::Read(_) => false,
            Self::Write(write) => write.packetized.load(Ordering::Acquire),
            Self::Named(fifo) => fifo.packetized(),
        }
    }
}

/// One transactional raw iterator write, retaining a committed prefix across
/// a blocking syscall's capacity wait. `slept` is Linux's `wake_next_writer`:
/// the caller blocked for room earlier in this syscall.
/// # Safety
/// On success the callback initializes every requested destination byte and
/// accesses only that range, without reading uninitialized bytes or retaining
/// a pointer beyond the call. Errors leave that callback's range unpublished.
pub(crate) unsafe fn write_from_raw_iter(
    output: &Endpoint<'_>,
    len: usize,
    slept: bool,
    copy: impl FnMut(usize, *mut u8, usize) -> Result<(), u64>,
) -> Result<(usize, bool), u64> {
    let mut q = lock_queue(output.queue());
    if output.reader_closed() {
        return Err(EPIPE as u64);
    }
    let was_empty = q.is_empty();
    // SAFETY: forwarded complete-initialization contract from the caller.
    let n = unsafe { q.write_with_raw(len, output.packetized(), copy) }?;
    let full = q.is_full();
    drop(q);
    if n != 0 {
        output.publish(queue::Transfer::write(was_empty, full, slept));
    }
    Ok((n, full))
}

/// One-shot pipe read for callers that may have re-executed after a park and
/// so cannot tell whether they slept (vmsplice): relay conservatively.
pub(crate) fn read_to_iter(
    ops: &dyn FileOps,
    len: usize,
    discard_packets: bool,
    copy: impl FnMut(usize, *const u8, usize) -> Result<(), u64>,
) -> Result<usize, u64> {
    let input = Endpoint::from_file(ops).ok_or(EBADF as u64)?;
    read_endpoint(&input, len, discard_packets, true, copy)
}

/// Read a stable prefix through `copy`. `slept` is Linux's
/// `wake_next_reader`: the caller blocked for data earlier in this syscall.
pub(crate) fn read_endpoint(
    input: &Endpoint<'_>,
    len: usize,
    discard_packets: bool,
    slept: bool,
    mut copy: impl FnMut(usize, *const u8, usize) -> Result<(), u64>,
) -> Result<usize, u64> {
    let mut q = lock_queue(input.queue());
    if q.is_empty() {
        return if input.writer_closed() {
            Ok(0)
        } else {
            Err(EAGAIN as u64)
        };
    }
    let was_full = q.is_full();
    let mut total = 0;
    while total < len && !q.is_empty() {
        let (buffer_len, packet) = q.front_info().unwrap();
        let n = buffer_len.min(len - total);
        if let Err(errno) = q.with_front_raw(n, |ptr, count| copy(total, ptr, count)) {
            if total == 0 {
                return Err(errno);
            }
            break;
        }
        q.commit(if packet && discard_packets {
            buffer_len
        } else {
            n
        });
        total += n;
        if packet && discard_packets {
            break;
        }
    }
    let freed_room = was_full && !q.is_full();
    let now_empty = q.is_empty();
    drop(q);
    if total != 0 {
        input.publish(queue::Transfer::read(freed_room, now_empty, slept));
    }
    Ok(total)
}

/// All anonymous/named combinations use the same ordered two-queue operation.
pub(crate) fn transfer(
    input: &dyn FileOps,
    output: &dyn FileOps,
    max: usize,
    duplicate: bool,
) -> Option<Result<usize, narf_filesystem::FsError>> {
    use narf_filesystem::FsError;
    let input = Endpoint::from_file(input)?;
    let output = Endpoint::from_file(output)?;
    let source = input.queue();
    let destination = output.queue();
    if core::ptr::eq(source, destination) {
        return Some(Err(FsError::InvalidData));
    }
    let (mut src, mut dst) = if (source as *const _ as usize) < (destination as *const _ as usize) {
        let src = lock_queue(source);
        (src, lock_queue(destination))
    } else {
        let dst = lock_queue(destination);
        (lock_queue(source), dst)
    };
    if src.is_empty() && !input.writer_closed() {
        return Some(Err(FsError::WouldBlock));
    }
    if output.reader_closed() {
        return Some(Err(FsError::BrokenPipe));
    }
    if dst.is_full() {
        return Some(Err(FsError::WouldBlock));
    }
    let src_was_full = src.is_full();
    let dst_was_empty = dst.is_empty();
    let n = if duplicate {
        src.copy_prefix_to(&mut dst, max)
    } else {
        src.move_prefix_to(&mut dst, max)
    }
    .map_err(|_| FsError::OutOfMemory);
    let n = match n {
        Ok(n) => n,
        Err(error) => return Some(Err(error)),
    };
    let src_freed = src_was_full && !src.is_full();
    let src_empty = src.is_empty();
    let dst_full = dst.is_full();
    drop(dst);
    drop(src);
    if n != 0 {
        // splice/tee may have re-executed after a park: relay conservatively.
        if !duplicate {
            input.publish(queue::Transfer::read(src_freed, src_empty, true));
        }
        output.publish(queue::Transfer::write(dst_was_empty, dst_full, true));
    }
    Some(Ok(n))
}

pub(crate) fn resize(ops: &dyn FileOps, arg: u32) -> Option<Result<usize, u64>> {
    let endpoint = Endpoint::from_file(ops)?;
    Some((|| {
        if arg > 1u32 << 31 {
            return Err(EINVAL as u64);
        }
        let requested = (arg as usize).max(PIPE_BUF).next_power_of_two();
        if requested > narf_filesystem::procfs::sys_fs::pipe_max_size() as usize {
            return Err(EPERM as u64);
        }
        let slots = requested / PIPE_BUF;
        let memory = narf_memory::KernelCharge::waiting(
            narf_memory::kmem::KernelItem::SlabUnreclaimable,
            PipeBufs::array_bytes(slots),
        )
        .ok_or(ENOMEM as u64)?;
        lock_queue(endpoint.queue()).resize(slots, memory)?;
        endpoint.publish(queue::Transfer::RESIZED);
        Ok(requested)
    })())
}

pub(crate) fn is_pipe(ops: &dyn FileOps) -> bool {
    Endpoint::from_file(ops).is_some()
}

pub(crate) fn vmsplice_into(
    ops: &dyn FileOps,
    address_space: Option<&narf_memory::AddressSpace>,
    base: u64,
    len: usize,
) -> Result<Result<usize, narf_filesystem::FsError>, u64> {
    let endpoint = Endpoint::from_file(ops).ok_or(EBADF as u64)?;
    let mut q = lock_queue(endpoint.queue());
    if endpoint.reader_closed() {
        return Ok(Err(narf_filesystem::FsError::BrokenPipe));
    }
    let was_empty = q.is_empty();
    #[cfg(feature = "kernel-test")]
    if crate::handlers::kernel_buf_scope::active() {
        let n = q.write_unmerged(len, |offset, dst| {
            // SAFETY: explicitly scoped kernel-test scratch buffers only.
            unsafe { crate::handlers::copy_from_user(dst, base + offset as u64) }
        })?;
        let full = q.is_full();
        drop(q);
        if n != 0 {
            endpoint.publish(queue::Transfer::write(was_empty, full, true));
        }
        return Ok(Ok(n));
    }
    let address_space = address_space.ok_or(EFAULT as u64)?;
    let mut total = 0;
    while total < len && !q.is_full() {
        let address = base + total as u64;
        let offset = (address & 4095) as usize;
        let count = (len - total).min(4096 - offset);
        let result = (|| {
            // Fault in the page before looking up and retaining its current
            // backing under the memory subsystem's ownership lock. A racing
            // unmap is revalidated by get_user_page, never by stale metadata.
            let mut probe = [0u8];
            // SAFETY: the complete iovec passed access_ok; guarded touch may
            // return EFAULT after a concurrent protection/mapping change.
            unsafe { crate::handlers::copy_from_user(&mut probe, address) }?;
            let pin = address_space
                .get_user_page(narf_memory::VirtAddr::new(address))
                .ok_or(EFAULT as u64)?;
            q.push_pinned(pin, offset, count)
        })();
        if let Err(errno) = result {
            if total == 0 {
                return Err(errno);
            }
            break;
        }
        total += count;
    }
    let full = q.is_full();
    drop(q);
    if total != 0 {
        // vmsplice may have re-executed after a park: relay conservatively.
        endpoint.publish(queue::Transfer::write(was_empty, full, true));
    }
    Ok(Ok(total))
}

pub(crate) fn splice_to_sink(
    input: &dyn FileOps,
    max: usize,
    mut write: impl FnMut(&[u8]) -> Result<usize, narf_filesystem::FsError>,
) -> Result<usize, narf_filesystem::FsError> {
    use narf_filesystem::FsError;
    let input = Endpoint::from_file(input).ok_or(FsError::InvalidData)?;
    let mut q = lock_queue(input.queue());
    if q.is_empty() {
        return if input.writer_closed() {
            Ok(0)
        } else {
            Err(FsError::WouldBlock)
        };
    }
    let was_full = q.is_full();
    let mut total = 0;
    while total < max && !q.is_empty() {
        let offered = q.front_len(max - total);
        let n = match q.with_front(offered, &mut write) {
            Ok(n) if n <= offered => n,
            Ok(_) if total == 0 => return Err(FsError::InvalidData),
            Err(error) if total == 0 => return Err(error),
            _ => break,
        };
        q.commit(n);
        total += n;
        if n < offered {
            break;
        }
    }
    let freed_room = was_full && !q.is_full();
    let now_empty = q.is_empty();
    drop(q);
    if total != 0 {
        // splice may have re-executed after a park: relay conservatively.
        input.publish(queue::Transfer::read(freed_room, now_empty, true));
    }
    Ok(total)
}

/// `splice_to_socket`: `send` up to `len` bytes of the pipe `input`, those of 16 buffers as
/// one message. It is told with each whether another one follows at once, or that `more` says
/// so.
pub(crate) fn splice_to_socket(
    input: &dyn FileOps,
    len: usize,
    more: bool,
    mut send: impl FnMut(&[u8], bool) -> Result<usize, narf_filesystem::FsError>,
) -> Result<usize, narf_filesystem::FsError> {
    use narf_filesystem::FsError;
    const BUFFERS: usize = 16;
    let input = Endpoint::from_file(input).ok_or(FsError::InvalidData)?;
    let mut q = lock_queue(input.queue());
    if q.is_empty() {
        return if input.writer_closed() {
            Ok(0)
        } else {
            Err(FsError::WouldBlock)
        };
    }
    let was_full = q.is_full();
    let mut message = alloc::vec::Vec::new();
    let mut total = 0;
    let mut ended = Ok(0);
    while total < len && !q.is_empty() {
        let (size, behind) = q.front_span(BUFFERS, len - total);
        let more = more || (behind && size < len - total);
        ended = if q.front_len(size) == size {
            q.with_front(size, |bytes| send(bytes, more))
        } else {
            message.clear();
            if message.try_reserve_exact(size).is_ok() {
                message.resize(size, 0);
                q.copy_out(0, &mut message);
                send(&message, more)
            } else {
                Err(FsError::OutOfMemory)
            }
        };
        let Ok(sent) = ended else {
            break;
        };
        let sent = sent.min(size);
        q.commit(sent);
        total += sent;
        if sent < size {
            break;
        }
    }
    let freed_room = was_full && !q.is_full();
    let now_empty = q.is_empty();
    drop(q);
    if total == 0 {
        return ended;
    }
    // splice may have re-executed after a park: relay conservatively.
    input.publish(queue::Transfer::read(freed_room, now_empty, true));
    Ok(total)
}

/// Retain native file pages, or read a buffered provider directly into fresh
/// nonmergeable pipe pages (Linux's copy_splice_read fallback).
pub(crate) fn splice_from_source(
    input: &dyn FileOps,
    offset: u64,
    output: &dyn FileOps,
    max: usize,
) -> Result<usize, narf_filesystem::FsError> {
    use narf_filesystem::FsError;
    let output = Endpoint::from_file(output).ok_or(FsError::InvalidData)?;
    let mut q = lock_queue(output.queue());
    if output.reader_closed() {
        return Err(FsError::BrokenPipe);
    }
    if q.is_full() {
        return Err(FsError::WouldBlock);
    }
    let was_empty = q.is_empty();
    let mut total = 0;
    while total < max && !q.is_full() {
        let result = match input.splice_read_page(offset + total as u64, max - total) {
            Ok(Some(page)) if page.byte_len() <= max - total => {
                q.push_file_page(page).map_err(|_| FsError::OutOfMemory)
            }
            Ok(Some(_)) => Err(FsError::InvalidData),
            Ok(None) => break,
            Err(FsError::Unsupported) => {
                let mut actor_error = None;
                let result = q.fill_from(max - total, |within, bytes| {
                    crate::handlers::poll_blocking(
                        input.read(offset + total as u64 + within as u64, bytes),
                    )
                    .unwrap_or(Err(FsError::WouldBlock))
                    .map_err(|error| {
                        actor_error = Some(error);
                        5
                    })
                });
                result.map_err(|errno| {
                    actor_error.unwrap_or(if errno == 12 {
                        FsError::OutOfMemory
                    } else {
                        FsError::InvalidData
                    })
                })
            }
            Err(error) => Err(error),
        };
        match result {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(error) if total == 0 => return Err(error),
            Err(_) => break,
        }
    }
    let full = q.is_full();
    drop(q);
    if total != 0 {
        // splice may have re-executed after a park: relay conservatively.
        output.publish(queue::Transfer::write(was_empty, full, true));
    }
    Ok(total)
}

/// Shared mutable state between the read+write halves: the byte
/// queue plus a "writer dropped" flag. The `closed_*` flags let
/// either half observe the peer-side close from the read/write
/// future without holding the queue lock.
#[derive(Debug)]
struct PipeShared {
    /// The pipe's pipefs inode, shared by both ends (`create_pipe_files`
    /// makes one inode and two files on it): both ends fstat to the same
    /// `(st_dev, st_ino)`, distinct from every other pipe.
    id: narf_filesystem::inode_id::InodeId,
    queue: queue::Queue,
    publish: IrqSafeSpinLock<()>,
    /// Set when the write half is dropped. The read half observes
    /// this to flip empty-read from "try again" to EOF.
    writer_closed: AtomicBool,
    /// Set when the read half is dropped. The write half observes
    /// this and reports `BrokenPipe` to the syscall layer.
    reader_closed: AtomicBool,
    /// Durable readiness cell shared by both halves — the SOLE readiness
    /// mechanism (there is no edge token). One cell carries the union of both
    /// views: POLL_IN (queue non-empty), POLL_OUT (room), POLL_HUP (writer gone),
    /// POLL_ERR (reader gone). The read fd arms POLL_IN|POLL_HUP, the write fd
    /// arms POLL_OUT|POLL_ERR (the poll/epoll layer folds ERR|HUP into every arm
    /// interest); `set` wakes each waiter on its own rising bits, and a
    /// transfer's wake event (see [`PipeShared::publish_transfer`]) fires the
    /// wait-queue for the changed direction so an EPOLLET consumer re-fires
    /// even at the same level once `poll_usage` is set.
    readiness: narf_lib::readiness::Readiness,
    /// Readiness publication is lazy. An untouched pipe has no possible
    /// waiter, so taking the readiness spinlock on every empty/full edge only
    /// maintains state nobody can observe. The first readiness accessor sets
    /// this while holding `publish`, publishes a current snapshot, and leaves it
    /// set forever; subsequent queue mutations then maintain and wake the
    /// durable cell normally.
    readiness_active: AtomicBool,
    /// Linux `pipe_inode_info::poll_usage`: once a persistent poll/epoll
    /// registration exists, same-level I/O events must continue firing.
    poll_usage: AtomicBool,
    /// `alloc_pipe_info`: the memory cgroup of the task that made it.
    _memory: narf_memory::KernelCharge,
}

/// Whether the memory cgroup of the task has room for a new pipe and its two files, asked
/// before anything of it is made. The error is that of `create_pipe_files`: without a pipe it
/// is `ENFILE`, and without a file `ENOMEM`.
pub(crate) fn room_for_pipe(task: u64) -> Result<(), i64> {
    const BYTES: u64 = size_of::<PipeShared>() as u64 + PipeBufs::NEW_ARRAY_BYTES;
    if !narf_memory::kmem::charge_first(BYTES) {
        return Err(ENFILE);
    }
    if !crate::fd::room_to_open(task, 2) {
        return Err(ENOMEM);
    }
    Ok(())
}

/// A blocked reader or writer queues its own wait entry on the pipe's cell.
/// The first waiter starts the lazily maintained cell, as every other
/// readiness accessor does.
impl narf_lib::readiness::ReadinessOwner for PipeShared {
    fn readiness(&self) -> &narf_lib::readiness::Readiness {
        self.activate_readiness();
        &self.readiness
    }
}

impl PipeShared {
    fn capacity(&self) -> usize {
        self.queue.capacity()
    }

    /// Start maintaining the durable readiness cell on first use. Taking the
    /// publication lock orders activation against transfer/close publication.
    /// Earlier completed mutations are included in the atomic queue snapshot;
    /// a mutation completing later sees the active flag and republishes.
    fn activate_readiness(&self) {
        if self.readiness_active.load(Ordering::Acquire) {
            return;
        }
        let mut wakes = narf_scheduler::SyncWakes::new();
        let _publish = self.publish.lock();
        if !self.readiness_active.swap(true, Ordering::AcqRel) {
            let (add, clear) = self.level();
            queue::publish(
                &self.readiness,
                add,
                clear,
                queue::Transfer::LEVEL,
                self.poll_usage.load(Ordering::Acquire),
                &mut wakes,
            );
        }
    }

    /// The durable level as `(add, clear)`, from the current queue occupancy
    /// and the peer-close flags: POLL_IN (queue non-empty), POLL_OUT (a free
    /// buffer slot), POLL_HUP (writer gone), POLL_ERR (reader gone) — exactly
    /// the union of `PipeRead::poll_readiness` and `PipeWrite::poll_readiness`.
    fn level(&self) -> (u32, u32) {
        use narf_filesystem::{POLL_ERR, POLL_HUP, POLL_IN, POLL_OUT};
        let (len, full) = self.queue.snapshot();
        let mut add = 0u32;
        if len > 0 {
            add |= POLL_IN;
        }
        // Room is a buffer question as well as a byte one — a packet pipe
        // holding 16 short records is full at a few dozen bytes, and reporting
        // POLL_OUT there would spin a writer that can never make progress.
        if !full {
            add |= POLL_OUT;
        }
        if self.writer_closed.load(Ordering::Acquire) {
            add |= POLL_HUP;
        }
        if self.reader_closed.load(Ordering::Acquire) {
            add |= POLL_ERR;
        }
        (add, (POLL_IN | POLL_OUT | POLL_HUP | POLL_ERR) & !add)
    }

    /// Publish one completed transfer with Linux's wake rules (see
    /// [`queue::Transfer`]). A transfer that crossed no empty/full edge, on a
    /// pipe nobody polls, by a caller that did not sleep, makes no wake call
    /// in Linux; here it takes no lock either. Every level change is an edge
    /// whose owner publishes after it, re-sampling the latest snapshot under
    /// the publication lock, so a delayed older transfer cannot overwrite a
    /// newer state.
    fn publish_transfer(&self, transfer: queue::Transfer) {
        let poll_usage = self.poll_usage.load(Ordering::Acquire);
        if transfer.is_silent(poll_usage) {
            return;
        }
        // Dropped, and the peer woken, after the lock.
        let mut wakes = narf_scheduler::SyncWakes::new();
        let _publish = self.publish.lock();
        // Serialize the inactive decision with first activation too: either
        // activation samples this completed mutation, or we see it active and
        // publish. An early return outside the lock permits both to miss.
        if !self.readiness_active.load(Ordering::Acquire) {
            return;
        }
        let (add, clear) = self.level();
        queue::publish(
            &self.readiness,
            add,
            clear,
            transfer,
            poll_usage,
            &mut wakes,
        );
    }

    /// Publish the terminal level after the last reader or writer closed and
    /// wake every sleeper, Linux `wake_up_interruptible_all` in `pipe_release`.
    fn publish_close(&self) {
        let _publish = self.publish.lock();
        if !self.readiness_active.load(Ordering::Acquire) {
            return;
        }
        let (add, clear) = self.level();
        self.readiness.set_wake_all(add, clear);
    }
}

/// Read end of a pipe.
pub struct PipeRead {
    shared: Arc<PipeShared>,
}

/// Write end of a pipe.
pub struct PipeWrite {
    shared: Arc<PipeShared>,
    /// `filp->f_flags & O_DIRECT`, consulted per write by
    /// `fs/pipe.c::is_packetized`. Linux keeps it on the open file
    /// description, which is exactly the lifetime of this object: `pipe2`
    /// gives O_DIRECT to the WRITE file only
    /// (`O_WRONLY | (flags & (O_NONBLOCK | O_DIRECT))` in
    /// `create_pipe_files`, while the read file gets only O_NONBLOCK), every
    /// `dup` shares it, and `fcntl(F_SETFL)` can flip it for later writes.
    packetized: AtomicBool,
}

/// Result classes needed by the read-end `vmsplice(2)` transaction.  The
/// user-copy errno is kept intact so the syscall layer can distinguish an
/// invalid range (`EINVAL`) from an inaccessible one (`EFAULT`).
pub(crate) enum VmspliceDrainError {
    WouldBlock,
    User(u64),
}

impl core::fmt::Debug for PipeRead {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PipeRead").finish_non_exhaustive()
    }
}

impl core::fmt::Debug for PipeWrite {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PipeWrite").finish_non_exhaustive()
    }
}

/// Allocate a new pipe pair. Both halves share a single
/// `Arc<PipeShared>`; dropping either flips the corresponding
/// `*_closed` flag for the peer to observe.
pub fn pipe_pair() -> (TcbArc<PipeRead>, TcbArc<PipeWrite>) {
    pipe_pair_flags(false)
}

/// Allocate a pipe pair whose write end is in packet mode when `packetized`
/// (`pipe2(O_DIRECT)`).
pub fn pipe_pair_flags(packetized: bool) -> (TcbArc<PipeRead>, TcbArc<PipeWrite>) {
    let shared = Arc::new(PipeShared {
        id: narf_filesystem::inode_id::PseudoFs::Pipe.new_inode(),
        queue: queue::Queue::new(PipeBufs::new()),
        publish: IrqSafeSpinLock::new(()),
        writer_closed: AtomicBool::new(false),
        reader_closed: AtomicBool::new(false),
        // Fresh pipe: empty (not readable), has room (writable), both ends open.
        readiness: narf_lib::readiness::Readiness::new(narf_filesystem::POLL_OUT),
        readiness_active: AtomicBool::new(false),
        poll_usage: AtomicBool::new(false),
        _memory: narf_memory::KernelCharge::current_anyway(size_of::<PipeShared>() as u64),
    });
    (
        TcbArc::new(PipeRead {
            shared: shared.clone(),
        }),
        TcbArc::new(PipeWrite {
            shared,
            packetized: AtomicBool::new(packetized),
        }),
    )
}

impl PipeWrite {
    /// Mirror `fcntl(F_SETFL, O_DIRECT)` onto the pipe. Linux re-reads
    /// `filp->f_flags` on every `pipe_write`, so toggling O_DIRECT changes the
    /// framing of subsequent writes without disturbing records already queued.
    pub(crate) fn set_packetized(&self, packetized: bool) {
        self.packetized.store(packetized, Ordering::Release);
    }

    /// Deliver EOF to the reader while keeping this write end open (Linux
    /// `wait_for_dump_helpers`' `pipe->writers--`): the reader's next read
    /// returns 0 once the ring drains, exactly as if the last writer had
    /// closed — but the end itself stays alive so the caller can wait for
    /// the reader to close (`POLL_ERR` on this end's readiness cell) instead
    /// of exiting. The only caller is the core dumper's
    /// `core_pipe_limit` wait; nothing must write through this end after
    /// this call (a later write would land in a ring the reader has
    /// already seen EOF on).
    pub(crate) fn shutdown_write(&self) {
        self.shared.writer_closed.store(true, Ordering::Release);
        // Same publication as `PipeWrite::drop`: latch POLL_HUP and wake a
        // reader parked on POLL_IN|POLL_HUP so it runs read()→0=EOF.
        self.shared.publish_close();
        narf_net::readiness::bump_generation();
    }

    /// Linux-shaped `write(2)` path. Reader/room checks precede user access,
    /// and writes larger than `PIPE_BUF` are copied and committed one page at
    /// a time. Thus a closed reader wins over a bad source (`EPIPE`), a full
    /// nonblocking pipe wins over it (`EAGAIN` in the syscall layer), a fault
    /// before progress is `EFAULT`, and a fault after progress returns the
    /// committed short count just like `fs/pipe.c::anon_pipe_write`.
    pub(crate) fn write_from_user(
        &self,
        src_uptr: u64,
        len: usize,
    ) -> Result<Result<usize, narf_filesystem::FsError>, u64> {
        let packet = self.packetized.load(Ordering::Acquire);
        self.copy_from_user_into_pipe(src_uptr, len, packet)
    }

    fn copy_from_user_into_pipe(
        &self,
        src_uptr: u64,
        len: usize,
        packet: bool,
    ) -> Result<Result<usize, narf_filesystem::FsError>, u64> {
        if self.shared.reader_closed.load(Ordering::Acquire) {
            return Ok(Err(narf_filesystem::FsError::BrokenPipe));
        }
        let mut q = lock_queue(&self.shared.queue);
        // Recheck the durable close flag after waiting for the payload mutex.
        // A later close may linearize after this write's peer check.
        if self.shared.reader_closed.load(Ordering::Acquire) {
            return Ok(Err(narf_filesystem::FsError::BrokenPipe));
        }
        let was_empty = q.is_empty();
        let written = q.write_with(len, packet, |offset, dst| {
            // SAFETY: guarded user copy; the buffer is published only after
            // the complete page fragment has been copied successfully.
            unsafe { crate::handlers::copy_from_user(dst, src_uptr + offset as u64) }
        })?;
        let new_full = q.is_full();
        drop(q);
        if written != 0 {
            // Callers re-execute after a park, so they cannot tell whether
            // they slept: relay conservatively.
            self.shared
                .publish_transfer(queue::Transfer::write(was_empty, new_full, true));
        }
        Ok(Ok(written))
    }

    async fn try_write(&self, buf: &[u8]) -> Result<usize, narf_filesystem::FsError> {
        // The syscall layer turns this into SIGPIPE plus -EPIPE.
        if self.shared.reader_closed.load(Ordering::Acquire) {
            return Err(narf_filesystem::FsError::BrokenPipe);
        }
        let mut q = self.shared.queue.lock_async().await;
        // Close does not need the payload mutex. Recheck its durable flag
        // after acquiring the mutex, before accepting any bytes.
        if self.shared.reader_closed.load(Ordering::Acquire) {
            return Err(narf_filesystem::FsError::BrokenPipe);
        }
        let packet = self.packetized.load(Ordering::Acquire);
        let was_empty = q.is_empty();
        let n = q
            .write_with(buf.len(), packet, |offset, dst| {
                dst.copy_from_slice(&buf[offset..offset + dst.len()]);
                Ok(())
            })
            .map_err(|_| narf_filesystem::FsError::OutOfMemory)?;
        let new_full = q.is_full();
        drop(q);
        if n != 0 {
            self.shared
                .publish_transfer(queue::Transfer::write(was_empty, new_full, true));
            // A legacy generation-parked waiter (`park_reexecute_on_io`) needs
            // the global generation to advance on the same edges as before.
            if was_empty || new_full || self.shared.poll_usage.load(Ordering::Acquire) {
                narf_net::readiness::bump_generation();
            }
        }
        Ok(n)
    }
}

impl PipeRead {
    pub(crate) fn shares_pipe_with(&self, write: &PipeWrite) -> bool {
        Arc::ptr_eq(&self.shared, &write.shared)
    }

    /// Linux-shaped `read(2)` path: copy the stable queue prefix directly to
    /// user memory and advance the pipe one page-sized buffer at a time. A
    /// fault before progress is `EFAULT`; a fault after a committed buffer
    /// returns the short count, matching `fs/pipe.c::anon_pipe_read`.
    pub(crate) fn read_direct_to_user(
        &self,
        dst: u64,
        max: usize,
    ) -> Result<usize, VmspliceDrainError> {
        self.copy_direct_to_user(dst, max, true)
    }

    /// Copy a pipe prefix directly into user memory, committing one
    /// Linux-sized pipe buffer after each successful guarded copy.
    ///
    /// `discard_packets` selects read(2)'s packet-tail discard. Splice actors
    /// pass false: Linux advances a partially copied pipe buffer and leaves its
    /// tail queued, even when the buffer carries `PIPE_BUF_FLAG_PACKET`.
    fn copy_direct_to_user(
        &self,
        dst: u64,
        max: usize,
        discard_packets: bool,
    ) -> Result<usize, VmspliceDrainError> {
        let mut copied = 0usize;
        self.drain_to_user(max, discard_packets, |bytes| {
            // SAFETY: caller validated the range; guarded copy handles a
            // protection change while the immutable page is retained.
            unsafe { crate::handlers::copy_to_user(dst + copied as u64, bytes) }?;
            copied += bytes.len();
            Ok(())
        })
    }

    /// Copy the current pipe prefix to `dst`, consuming it only after the
    /// guarded user copy succeeds.  Keeping the queue lock across the copy is
    /// deliberate: another reader must not consume or reorder the prefix
    /// between observation and commit.  A failed copy leaves every byte in
    /// the pipe, matching Linux's pipe-to-user splice actor.
    pub(crate) fn vmsplice_to_user(
        &self,
        dst: u64,
        max: usize,
    ) -> Result<usize, VmspliceDrainError> {
        // sys_vmsplice imported and validated the complete destination before
        // pipe lookup, preserving Linux's errno order. The direct copies still
        // catch a racing unmap before committing the affected pipe buffer.
        read_to_iter(self, max, false, |offset, src, len| {
            // SAFETY: the pipe retains this source; vmsplice imported dst.
            unsafe { crate::handlers::copy_raw_to_user(dst + offset as u64, src, len) }
        })
        .map_err(|errno| {
            if errno == EAGAIN as u64 {
                VmspliceDrainError::WouldBlock
            } else {
                VmspliceDrainError::User(errno)
            }
        })
    }

    /// Transactional pipe read used by read/readv/vmsplice: copy a stable
    /// prefix through `copy`, and consume it only after the complete guarded
    /// user-copy succeeds for each page buffer. A fault in a later iovec
    /// retains the currently faulting buffer; earlier complete buffers remain
    /// consumed and are reported as partial progress.
    pub(crate) fn read_to_user(
        &self,
        max: usize,
        copy: impl FnMut(&[u8]) -> Result<(), u64>,
    ) -> Result<usize, VmspliceDrainError> {
        self.drain_to_user(max, true, copy)
    }

    /// [`Self::read_to_user`] with the packet-retire rule made explicit:
    /// `discard_packets` is read(2)'s `buf->len = 0`, which drops the tail of a
    /// packet too large for the caller's buffer. Splice actors clear it.
    fn drain_to_user(
        &self,
        max: usize,
        discard_packets: bool,
        mut copy: impl FnMut(&[u8]) -> Result<(), u64>,
    ) -> Result<usize, VmspliceDrainError> {
        let mut q = lock_queue(&self.shared.queue);
        if q.is_empty() {
            return if self.shared.writer_closed.load(Ordering::Acquire) {
                Ok(0)
            } else {
                Err(VmspliceDrainError::WouldBlock)
            };
        }
        let was_full = q.is_full();
        let mut copied = 0;
        while copied < max && !q.is_empty() {
            let packet = q.front_info().unwrap().1;
            let n = q.front_len(max - copied);
            if let Err(errno) = q.with_front(n, &mut copy) {
                if copied == 0 {
                    return Err(VmspliceDrainError::User(errno));
                }
                break;
            }
            let consumed = if discard_packets && packet {
                q.front_info().unwrap().0
            } else {
                n
            };
            q.commit(consumed);
            copied += n;
            if discard_packets && packet {
                break;
            }
        }
        let freed_room = was_full && !q.is_full();
        let now_empty = q.is_empty();
        drop(q);
        if copied != 0 {
            // Callers re-execute after a park, so they cannot tell whether
            // they slept: relay conservatively.
            self.shared
                .publish_transfer(queue::Transfer::read(freed_room, now_empty, true));
        }
        Ok(copied)
    }
}

impl Drop for PipeRead {
    fn drop(&mut self) {
        // The fd-table holds an `TcbArc<dyn FileOps>` per slot, so this
        // Drop only fires when the *last* `TcbArc<PipeRead>` (across
        // every dup'd fd in every task) goes away — at that point
        // there are no readers left and the writer should observe
        // EOF on its side.
        self.shared.reader_closed.store(true, Ordering::Release);
        // Latch POLL_ERR into the durable cell after publishing closure — wakes
        // a writer parked on POLL_OUT|POLL_ERR, even on a full pipe.
        self.shared.publish_close();
        narf_net::readiness::bump_generation();
    }
}

impl Drop for PipeWrite {
    fn drop(&mut self) {
        // Same Arc-counted reasoning as PipeRead::drop — only flips
        // when every writer fd has been closed.
        self.shared.writer_closed.store(true, Ordering::Release);
        // Latch POLL_HUP into the durable cell after publishing closure — wakes
        // a reader parked on POLL_IN|POLL_HUP so it runs read()→0=EOF.
        self.shared.publish_close();
        narf_net::readiness::bump_generation();
    }
}

impl FileOps for PipeRead {
    fn ino(&self) -> u64 {
        self.shared.id.ino
    }

    fn inode_attrs(&self) -> narf_filesystem::InodeAttrs {
        narf_filesystem::InodeAttrs {
            dev: self.shared.id.dev,
            ..Default::default()
        }
    }

    fn read<'a>(&'a self, _offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            let mut q = self.shared.queue.lock_async().await;
            let avail = q.len();
            if avail == 0 {
                // Empty: "writer still open" is would-block, "writer gone" is
                // a real EOF. Linux `fs/pipe.c::pipe_read` makes exactly this
                // split (-EAGAIN vs 0).
                //
                // Deciding it HERE, under the same lock that observed the
                // empty queue, is what makes it race-free. The previous
                // arrangement returned Ok(0) and made the syscall layer
                // re-classify it in a separate lock acquisition, so a writer
                // landing in between could turn arrived data into a spurious
                // EOF. One atomic decision removes the ambiguity.
                return if self.shared.writer_closed.load(Ordering::Acquire) {
                    Ok(0)
                } else {
                    Err(narf_filesystem::FsError::WouldBlock)
                };
            }
            let was_full = q.is_full();
            let (n, consumed) = q.read_span(buf.len());
            q.copy_out(0, &mut buf[..n]);
            q.commit(consumed);
            let freed_room = was_full && !q.is_full();
            let now_empty = q.is_empty();
            drop(q);
            if n != 0 {
                // Draining can clear POLL_IN (queue now empty) and set POLL_OUT
                // (room freed); publish so a writer parked on this pipe's
                // readiness cell wakes, and bump the global notify generation so
                // a writer parked via `park_reexecute_on_io` (armed on that
                // generation, not the cell) re-runs instead of sleeping out its
                // deadline. Generic callers cannot tell whether they slept.
                self.shared
                    .publish_transfer(queue::Transfer::read(freed_room, now_empty, true));
                narf_net::readiness::bump_generation();
            }
            Ok(n)
        })
    }

    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        // Writing the read end: Linux fails this with EBADF from the
        // FMODE_WRITE check in `fs/read_write.c::vfs_write` — the pipe
        // read end is opened O_RDONLY. Returning Ok(0) here (the old
        // behaviour) made writers loop forever on a fd that can never
        // make progress.
        Box::pin(async move { Err(narf_filesystem::FsError::BadFd) })
    }

    fn stat(&self) -> Stat {
        // An anonymous pipe fstats as a FIFO: `fs/pipe.c::create_pipe_files`
        // creates the pipefs inode with `S_IFIFO | S_IRUSR | S_IWUSR`, and
        // pipefs never updates i_size, so st_size is always 0 (FIONREAD is
        // the sanctioned way to count queued bytes). Reporting S_IFREG here
        // was not cosmetic: GNU coreutils ≥ 9 `cat` switches to its
        // copy_file_range path when `S_ISREG(fstat(stdin))` holds, which on
        // a pipe stdin turned every `cat < pipe > file` into an instant
        // zero-byte "EOF" (the Fedora xkbcomp keymap-capture failure).
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: narf_filesystem::FileType::Fifo,
                perms: 0o600,
            },
            mtime_cycles: 0,
        }
    }

    /// Explicit FRAME declaration: pipe state is shared FRAME core (splice, poll/epoll, both ends). Retained
    /// allocations are shared-heap and FRAME-reachable from
    /// every scope; see `ioctl_domain` module docs.
    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::FRAME
    }
    fn ioctl(&self, cmd: u32, arg: usize) -> Result<u64, narf_filesystem::FsError> {
        if cmd != FIONREAD {
            return Err(narf_filesystem::FsError::Unsupported);
        }
        let bytes = (self.shared.queue.snapshot().0 as i32).to_le_bytes();
        // SAFETY: `copy_to_user` validates the destination through the SMAP
        // window; FIONREAD writes one Linux `int`.
        if unsafe { crate::handlers::copy_to_user(arg as u64, &bytes) }.is_err() {
            return Err(narf_filesystem::FsError::InvalidData);
        }
        Ok(0)
    }

    fn poll_readiness(&self) -> u32 {
        // `fs/pipe.c::pipe_poll`, read side: EPOLLIN only while data is
        // queued; EPOLLHUP once the last writer is gone (both may be set —
        // an EOF'd pipe with residual data reports EPOLLIN | EPOLLHUP).
        // The old mask granted a bare POLLIN for "empty + writer gone",
        // hiding the hangup from callers that branch on POLLHUP. poll(2)/
        // select(2)/epoll all deliver HUP regardless of the requested
        // event set, so an EOF still terminates a POLLIN wait.
        let mut mask = 0;
        if self.shared.queue.snapshot().0 != 0 {
            mask |= narf_filesystem::POLL_IN;
        }
        if self.shared.writer_closed.load(Ordering::Acquire) {
            mask |= narf_filesystem::POLL_HUP;
        }
        mask
    }

    fn readiness_notifies(&self) -> bool {
        true
    }

    fn with_readiness(&self, f: &mut dyn FnMut(&narf_lib::readiness::Readiness)) -> bool {
        // The shared cell reaches both halves; a read fd's poller arms it with
        // POLL_IN|POLL_HUP (the poll/epoll layer folds HUP in), and a peer write
        // or close fires exactly this waiter. Its first observer reconciles the
        // lazily-maintained cell before returning it.
        self.shared.activate_readiness();
        f(&self.shared.readiness);
        true
    }

    fn arm_readiness(
        &self,
        task_id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<core::task::Poll<u32>> {
        // A plain poll()/select waiter — not just epoll's persistent arm — marks
        // the pipe poll-observed, as Linux `pipe_poll` sets `poll_usage` for
        // every poll/select/epoll caller. Same-level transfers then keep firing
        // the wait-queue event (see `PipeShared::publish_transfer`). Losing that
        // was the fish fd_monitor self-pipe hang: fish parks in poll() on the
        // notify read end while only its iothread writes it, and without the
        // event it stalled at startup until a SIGINT broke the poll.
        self.shared.poll_usage.store(true, Ordering::Release);
        self.shared.activate_readiness();
        Some(self.shared.readiness.arm(task_id, interest, waker))
    }

    fn arm_readiness_exclusive(
        &self,
        task_id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<core::task::Poll<u32>> {
        // A blocking read/write/splice parked on this pipe (Linux
        // `wait_event_interruptible_exclusive`) is not a poll observer: Linux
        // sets `poll_usage` only in `pipe_poll`. Its wake comes from the
        // empty/full edge, or from a woken peer's relay (`wake_next_*`).
        self.shared.activate_readiness();
        Some(
            self.shared
                .readiness
                .arm_exclusive(task_id, interest, waker),
        )
    }

    fn arm_readiness_persistent(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<u32> {
        self.shared.poll_usage.store(true, Ordering::Release);
        self.shared.activate_readiness();
        Some(self.shared.readiness.arm_persistent(id, interest, waker))
    }

    fn arm_readiness_persistent_exclusive(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<u32> {
        self.shared.poll_usage.store(true, Ordering::Release);
        self.shared.activate_readiness();
        Some(
            self.shared
                .readiness
                .arm_persistent_exclusive(id, interest, waker),
        )
    }

    fn is_stream(&self) -> bool {
        // A pipe is a non-seekable byte stream: reject it as a `sendfile(2)`
        // source (EINVAL) so busybox `cat` (which sendfiles pipe→file) falls
        // back to a read()/write() loop. The sendfile fast path's copy core
        // treats a transient empty read on a still-open pipe as EOF, silently
        // truncating to 0 bytes; the read() loop parks correctly instead.
        true
    }

    fn pipe_peek(&self, max: usize) -> Option<alloc::vec::Vec<u8>> {
        let q = lock_queue(&self.shared.queue);
        // Copy the front bytes without consuming them — tee(2) duplicates pipe
        // data, leaving the source readable. `read_span` bounds the copy to one
        // record, matching `fs/splice.c::tee` duplicating whole buffers.
        //
        // LINUX-GAP: tee/splice into another pipe carry the payload but not the
        // PACKET flag, because this interface hands the destination a plain
        // byte slice that its own write path re-frames. Linux copies the
        // `pipe_buffer` flags across, so a teed packet stays a packet on the
        // far side; here it takes the destination's framing. One call still
        // copies at most one packet, so the records are not run together —
        // only the flag that marks them as records is lost.
        let (n, _) = q.read_span(max);
        let mut bytes = alloc::vec![0; n];
        q.copy_out(0, &mut bytes);
        Some(bytes)
    }

    fn pipe_capacity(&self) -> Option<usize> {
        Some(self.shared.capacity())
    }

    fn as_any(&self) -> Option<&dyn core::any::Any> {
        Some(self)
    }
}

impl FileOps for PipeWrite {
    fn ino(&self) -> u64 {
        self.shared.id.ino
    }

    fn inode_attrs(&self) -> narf_filesystem::InodeAttrs {
        narf_filesystem::InodeAttrs {
            dev: self.shared.id.dev,
            ..Default::default()
        }
    }

    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        // Reading the write end: EBADF on Linux (`fs/read_write.c::vfs_read`
        // FMODE_READ check — the pipe write end is opened O_WRONLY). The
        // old Ok(0) here masqueraded as a clean EOF.
        Box::pin(async move { Err(narf_filesystem::FsError::BadFd) })
    }

    fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { self.try_write(buf).await })
    }

    fn stat(&self) -> Stat {
        // Same shape as the read end: S_IFIFO, zero size — see
        // `PipeRead::stat` (fs/pipe.c::create_pipe_files).
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: narf_filesystem::FileType::Fifo,
                perms: 0o600,
            },
            mtime_cycles: 0,
        }
    }

    /// Explicit FRAME declaration: pipe state is shared FRAME core (splice, poll/epoll, both ends). Retained
    /// allocations are shared-heap and FRAME-reachable from
    /// every scope; see `ioctl_domain` module docs.
    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::FRAME
    }
    fn ioctl(&self, cmd: u32, arg: usize) -> Result<u64, narf_filesystem::FsError> {
        if cmd != FIONREAD {
            return Err(narf_filesystem::FsError::Unsupported);
        }
        let bytes = (self.shared.queue.snapshot().0 as i32).to_le_bytes();
        // Linux accepts FIONREAD on either pipe end and reports the shared
        // unread-byte count.
        // SAFETY: `copy_to_user` validates the destination through the SMAP
        // window; FIONREAD writes one Linux `int`.
        if unsafe { crate::handlers::copy_to_user(arg as u64, &bytes) }.is_err() {
            return Err(narf_filesystem::FsError::InvalidData);
        }
        Ok(0)
    }

    fn poll_readiness(&self) -> u32 {
        // `fs/pipe.c::pipe_poll`, write side: EPOLLOUT while the buffer has
        // room; EPOLLERR once the last reader is gone. The old mask granted
        // POLLOUT on reader-close (instead of POLLERR), so a poller never
        // saw the error condition Linux reports.
        let mut mask = 0;
        if !self.shared.queue.snapshot().1 {
            mask |= narf_filesystem::POLL_OUT;
        }
        if self.shared.reader_closed.load(Ordering::Acquire) {
            mask |= narf_filesystem::POLL_ERR;
        }
        mask
    }

    fn readiness_notifies(&self) -> bool {
        true
    }

    fn with_readiness(&self, f: &mut dyn FnMut(&narf_lib::readiness::Readiness)) -> bool {
        // Same shared cell as the read half; a write fd's poller arms it with
        // POLL_OUT|POLL_ERR (the poll/epoll layer folds ERR in), so a peer read
        // (room frees) or a reader close (POLL_ERR) fires exactly this waiter.
        self.shared.activate_readiness();
        f(&self.shared.readiness);
        true
    }

    fn arm_readiness(
        &self,
        task_id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<core::task::Poll<u32>> {
        // A plain poll()/select waiter — not just epoll's persistent arm — marks
        // the pipe poll-observed, as Linux `pipe_poll` sets `poll_usage` for
        // every poll/select/epoll caller. Same-level transfers then keep firing
        // the wait-queue event (see `PipeShared::publish_transfer`). Losing that
        // was the fish fd_monitor self-pipe hang: fish parks in poll() on the
        // notify read end while only its iothread writes it, and without the
        // event it stalled at startup until a SIGINT broke the poll.
        self.shared.poll_usage.store(true, Ordering::Release);
        self.shared.activate_readiness();
        Some(self.shared.readiness.arm(task_id, interest, waker))
    }

    fn arm_readiness_exclusive(
        &self,
        task_id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<core::task::Poll<u32>> {
        // A blocking read/write/splice parked on this pipe (Linux
        // `wait_event_interruptible_exclusive`) is not a poll observer: Linux
        // sets `poll_usage` only in `pipe_poll`. Its wake comes from the
        // empty/full edge, or from a woken peer's relay (`wake_next_*`).
        self.shared.activate_readiness();
        Some(
            self.shared
                .readiness
                .arm_exclusive(task_id, interest, waker),
        )
    }

    fn arm_readiness_persistent(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<u32> {
        self.shared.poll_usage.store(true, Ordering::Release);
        self.shared.activate_readiness();
        Some(self.shared.readiness.arm_persistent(id, interest, waker))
    }

    fn arm_readiness_persistent_exclusive(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<u32> {
        self.shared.poll_usage.store(true, Ordering::Release);
        self.shared.activate_readiness();
        Some(
            self.shared
                .readiness
                .arm_persistent_exclusive(id, interest, waker),
        )
    }

    fn write_should_block(&self) -> bool {
        // A full-pipe write returns 0; block the writer (POSIX blocking write
        // waits for room) as long as a reader is still open. When the reader
        // has closed, write() returns BrokenPipe rather than 0, so this is
        // only consulted while the reader is present.
        !self.shared.reader_closed.load(Ordering::Acquire)
    }

    fn is_stream(&self) -> bool {
        // Same non-seekable-stream marker as the read end: `lseek(2)` on
        // either pipe end is ESPIPE (pipefifo_fops has no .llseek).
        true
    }

    fn pipe_capacity(&self) -> Option<usize> {
        Some(self.shared.capacity())
    }

    fn as_any(&self) -> Option<&dyn core::any::Any> {
        // `fcntl(F_SETFL, O_DIRECT)` downcasts through this to retarget packet
        // mode; without it the flag would be recorded in the fd's status flags
        // and never reach the write path.
        Some(self)
    }
}

/// Linux `fs/pipe.c` wake rules on the `read(2)`/`write(2)` entry points.
mod wake_tests {
    use super::*;
    use alloc::task::Wake;
    use core::sync::atomic::AtomicU32;
    use core::task::{Poll, Waker};
    use narf_filesystem::{POLL_ERR, POLL_HUP, POLL_IN, POLL_OUT};
    use narf_kernel_test::{kernel_test_in, TestResult};

    struct CountWake(AtomicU32);
    impl Wake for CountWake {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn counter() -> (Arc<CountWake>, Waker) {
        let count = Arc::new(CountWake(AtomicU32::new(0)));
        (count.clone(), Waker::from(count))
    }

    fn wakes(count: &CountWake) -> u32 {
        count.0.load(Ordering::Relaxed)
    }

    fn write(pipe: &PipeWrite, bytes: &[u8], slept: bool) -> Result<usize, u64> {
        write_end(&Endpoint::Write(pipe), bytes, slept)
    }

    fn write_end(end: &Endpoint<'_>, bytes: &[u8], slept: bool) -> Result<usize, u64> {
        let copy = |offset: usize, dst: *mut u8, len: usize| {
            // SAFETY: the pipe hands out `len` writable bytes at `dst`, and
            // `offset + len` never exceeds the requested `bytes.len()`.
            unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr().add(offset), dst, len) };
            Ok(())
        };
        // SAFETY: `copy` initializes exactly the requested range and retains
        // no pointer beyond the call.
        unsafe { write_from_raw_iter(end, bytes.len(), slept, copy) }.map(|(n, _)| n)
    }

    fn read(pipe: &PipeRead, max: usize, slept: bool) -> Result<usize, u64> {
        read_endpoint(&Endpoint::Read(pipe), max, true, slept, |_, _, _| Ok(()))
    }

    /// `anon_pipe_write` wakes readers only `if (was_empty || pipe->poll_usage)`
    /// and a blocking read never sets `poll_usage`. Streaming writes into a
    /// non-empty pipe therefore make no wake call, so the writer keeps the CPU
    /// and fills the ring instead of handing off per message.
    fn smoke_pipe_write_wakes_blocked_reader_only_on_empty_edge() -> TestResult {
        let (r, w) = pipe_pair();
        let (reader, waker) = counter();
        if r.arm_readiness_exclusive(0x91_0001, POLL_IN | POLL_HUP, &waker) != Some(Poll::Pending) {
            return TestResult::Fail("empty pipe did not park a blocking reader");
        }
        if r.shared.poll_usage.load(Ordering::Acquire) {
            return TestResult::Fail(
                "a blocking reader set poll_usage; Linux sets it only in pipe_poll",
            );
        }
        if write(&w, &[1; 64], false) != Ok(64) || wakes(&reader) != 1 {
            return TestResult::Fail(
                "a write to an empty pipe did not wake the blocked reader once",
            );
        }
        let seq = r.shared.readiness.seq();
        for _ in 0..8 {
            if write(&w, &[2; 64], false) != Ok(64) {
                return TestResult::Fail("streaming write failed");
            }
        }
        r.disarm_readiness(0x91_0001);
        if wakes(&reader) != 1 || r.shared.readiness.seq() != seq {
            return TestResult::Fail("writes to a non-empty pipe issued wakeups");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "userspace/pipe",
        smoke_pipe_write_wakes_blocked_reader_only_on_empty_edge
    );

    /// A blocked reader waits with its own entry (`Endpoint::wait_owner`):
    /// Linux `wait_event_interruptible_exclusive`, whose entry the wake
    /// removes (`autoremove_wake_function`). One write wakes one reader, a
    /// reader that slept passes the wake on, and a woken reader is no longer
    /// queued on the pipe.
    fn smoke_pipe_blocked_reader_waits_with_its_own_entry() -> TestResult {
        use narf_lib::readiness::WaitNode;
        let (r, w) = pipe_pair();
        let Some(owner) = Endpoint::Read(&r).wait_owner() else {
            return TestResult::Fail("an anonymous pipe has no wait owner");
        };
        let interest = POLL_IN | POLL_HUP;
        let (first, first_waker) = counter();
        let (second, second_waker) = counter();
        let a = alloc::boxed::Box::pin(WaitNode::new());
        let b = alloc::boxed::Box::pin(WaitNode::new());
        if a.as_ref()
            .prepare(owner.clone(), 0x91_0101, interest, true, first_waker)
            .is_ready()
            || b.as_ref()
                .prepare(owner.clone(), 0x91_0102, interest, true, second_waker)
                .is_ready()
        {
            return TestResult::Fail("empty pipe did not queue a blocking reader");
        }
        if r.shared.poll_usage.load(Ordering::Acquire) {
            return TestResult::Fail("a blocking reader set poll_usage");
        }
        if write(&w, &[1; 8], false) != Ok(8) || wakes(&first) != 1 || wakes(&second) != 0 {
            return TestResult::Fail(
                "a write to an empty pipe did not wake only the oldest reader",
            );
        }
        if a.is_queued() || !b.is_queued() {
            return TestResult::Fail("the wake did not take the selected entry off the pipe");
        }
        // The woken reader takes part of the data and, having slept, passes
        // the wake on (`wake_next_reader`).
        if read(&r, 4, true) != Ok(4) || wakes(&second) != 1 || b.is_queued() {
            return TestResult::Fail("a reader that slept did not pass the wake on");
        }
        if r.shared.readiness.has_waiters() {
            return TestResult::Fail("woken readers are still queued on the pipe");
        }
        // The last writer's close wakes a queued entry too.
        let (third, third_waker) = counter();
        if read(&r, 4, true) != Ok(4)
            || a.as_ref()
                .prepare(owner, 0x91_0101, interest, true, third_waker)
                .is_ready()
        {
            return TestResult::Fail("drained pipe did not queue a blocking reader");
        }
        drop(w);
        if wakes(&third) != 1 || a.is_queued() {
            return TestResult::Fail("the last writer's close did not wake the queued reader");
        }
        a.finish();
        b.finish();
        TestResult::Pass
    }
    kernel_test_in!(
        "userspace/pipe",
        smoke_pipe_blocked_reader_waits_with_its_own_entry
    );

    /// `anon_pipe_read` sets `wake_writer` only when it retires a buffer of a
    /// full ring; consuming part of a buffer frees no slot.
    fn smoke_pipe_read_wakes_blocked_writer_only_when_room_freed() -> TestResult {
        let (r, w) = pipe_pair();
        let page = [7u8; 4096];
        for _ in 0..16 {
            if write(&w, &page, false) != Ok(4096) {
                return TestResult::Fail("filling the pipe failed");
            }
        }
        let (writer, waker) = counter();
        if w.arm_readiness_exclusive(0x91_0002, POLL_OUT | POLL_ERR, &waker) != Some(Poll::Pending)
        {
            return TestResult::Fail("a full pipe did not park a blocking writer");
        }
        if read(&r, 100, false) != Ok(100) || wakes(&writer) != 0 {
            return TestResult::Fail("a partial-buffer read woke the writer of a still-full pipe");
        }
        if read(&r, 4096 - 100, false) != Ok(4096 - 100) || wakes(&writer) != 1 {
            return TestResult::Fail(
                "freeing a slot of a full pipe did not wake the blocked writer",
            );
        }
        let seq = w.shared.readiness.seq();
        if read(&r, 4096, false) != Ok(4096) {
            return TestResult::Fail("draining a buffer failed");
        }
        w.disarm_readiness(0x91_0002);
        if wakes(&writer) != 1 || w.shared.readiness.seq() != seq {
            return TestResult::Fail("a read from a pipe that was not full issued a wakeup");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "userspace/pipe",
        smoke_pipe_read_wakes_blocked_writer_only_when_room_freed
    );

    /// `pipe_poll` sets `poll_usage`; afterwards every write notifies, which
    /// EPOLLET consumers rely on for same-level arrivals.
    fn smoke_pipe_poll_observer_sees_same_level_writes() -> TestResult {
        let (r, w) = pipe_pair();
        let (observer, waker) = counter();
        let _ = r.arm_readiness_persistent(0x91_0003, POLL_IN, &waker);
        if !r.shared.poll_usage.load(Ordering::Acquire) {
            return TestResult::Fail("an epoll registration did not set poll_usage");
        }
        if write(&w, &[1; 64], false) != Ok(64) || wakes(&observer) != 1 {
            return TestResult::Fail("epoll missed the first pipe write");
        }
        if write(&w, &[2; 64], false) != Ok(64) || wakes(&observer) != 2 {
            return TestResult::Fail("epoll missed a same-level pipe write");
        }
        r.disarm_readiness(0x91_0003);
        TestResult::Pass
    }
    kernel_test_in!(
        "userspace/pipe",
        smoke_pipe_poll_observer_sees_same_level_writes
    );

    /// `wake_next_reader`: only a reader woken from the exclusive wait passes
    /// the baton, and only while data remains.
    fn smoke_pipe_woken_reader_relays_to_next_blocked_reader() -> TestResult {
        let (r, w) = pipe_pair();
        let (first, first_waker) = counter();
        let (second, second_waker) = counter();
        for (id, waker) in [(0x91_0004, &first_waker), (0x91_0005, &second_waker)] {
            if r.arm_readiness_exclusive(id, POLL_IN | POLL_HUP, waker) != Some(Poll::Pending) {
                return TestResult::Fail("empty pipe did not park both readers");
            }
        }
        let result = 'checks: {
            if write(&w, &[1; 256], false) != Ok(256) || wakes(&first) != 1 || wakes(&second) != 0 {
                break 'checks TestResult::Fail(
                    "one write to an empty pipe must wake exactly one reader",
                );
            }
            if read(&r, 64, false) != Ok(64) || wakes(&second) != 0 {
                break 'checks TestResult::Fail("a reader that never slept relayed a wakeup");
            }
            if read(&r, 64, true) != Ok(64) || wakes(&second) != 1 {
                break 'checks TestResult::Fail(
                    "a woken reader that left data did not wake the next reader",
                );
            }
            TestResult::Pass
        };
        r.disarm_readiness(0x91_0004);
        r.disarm_readiness(0x91_0005);
        result
    }
    kernel_test_in!(
        "userspace/pipe",
        smoke_pipe_woken_reader_relays_to_next_blocked_reader
    );

    /// `wake_next_writer`: a writer woken for room passes the baton when room
    /// remains after its write.
    fn smoke_pipe_woken_writer_relays_to_next_blocked_writer() -> TestResult {
        let (r, w) = pipe_pair();
        let page = [9u8; 4096];
        for _ in 0..16 {
            if write(&w, &page, false) != Ok(4096) {
                return TestResult::Fail("filling the pipe failed");
            }
        }
        let (first, first_waker) = counter();
        let (second, second_waker) = counter();
        for (id, waker) in [(0x91_0006, &first_waker), (0x91_0007, &second_waker)] {
            if w.arm_readiness_exclusive(id, POLL_OUT | POLL_ERR, waker) != Some(Poll::Pending) {
                return TestResult::Fail("a full pipe did not park both writers");
            }
        }
        let result = 'checks: {
            if read(&r, 3 * 4096, false) != Ok(3 * 4096)
                || wakes(&first) != 1
                || wakes(&second) != 0
            {
                break 'checks TestResult::Fail(
                    "freeing room must wake exactly one blocked writer",
                );
            }
            if write(&w, &page, false) != Ok(4096) || wakes(&second) != 0 {
                break 'checks TestResult::Fail("a writer that never slept relayed a wakeup");
            }
            if write(&w, &page, true) != Ok(4096) || wakes(&second) != 1 {
                break 'checks TestResult::Fail(
                    "a woken writer that left room did not wake the next writer",
                );
            }
            TestResult::Pass
        };
        w.disarm_readiness(0x91_0006);
        w.disarm_readiness(0x91_0007);
        result
    }
    kernel_test_in!(
        "userspace/pipe",
        smoke_pipe_woken_writer_relays_to_next_blocked_writer
    );

    /// A reader selected by a write that restarts for a signal instead of
    /// reading must hand the wakeup to the next blocked reader.
    fn smoke_pipe_abandoned_wakeup_passes_to_next_reader() -> TestResult {
        let (r, w) = pipe_pair();
        let (first, first_waker) = counter();
        let (second, second_waker) = counter();
        for (id, waker) in [(0x91_0008, &first_waker), (0x91_0009, &second_waker)] {
            if r.arm_readiness_exclusive(id, POLL_IN | POLL_HUP, waker) != Some(Poll::Pending) {
                return TestResult::Fail("empty pipe did not park both readers");
            }
        }
        let result = 'checks: {
            if write(&w, &[1; 64], false) != Ok(64) || wakes(&first) != 1 || wakes(&second) != 0 {
                break 'checks TestResult::Fail("one write must wake exactly one reader");
            }
            // The selected reader leaves its park (`park_reexecute_on_fd` disarms it)
            // and restarts for a signal without reading.
            r.disarm_readiness(0x91_0008);
            Endpoint::Read(&r).pass_on_wakeup(true);
            if wakes(&second) != 1 {
                break 'checks TestResult::Fail(
                    "an abandoned wakeup stranded the next blocked reader",
                );
            }
            TestResult::Pass
        };
        r.disarm_readiness(0x91_0009);
        result
    }
    kernel_test_in!(
        "userspace/pipe",
        smoke_pipe_abandoned_wakeup_passes_to_next_reader
    );

    /// #3111: a write to an empty pipe routes the blocked reader through the
    /// scheduler's synchronous handoff, so the ping-pong pair is co-located
    /// instead of kicked remotely. The proof is the exact-cell urgent hint
    /// the handoff publishes on the waker's CPU — a plain wake publishes
    /// none — plus the wake itself. The waiter id is the reader's task id,
    /// so `wake_urgent_task` sees exactly what a real blocked reader
    /// presents (`park_reexecute_on_fd` arms with `current_task_id()`).
    fn smoke_pipe_empty_edge_write_takes_sync_handoff() -> TestResult {
        narf_scheduler::__reset_queues_for_test();
        let cpu = narf_lib::percpu::current_cpu();
        const TID: u64 = 0x91_1001;
        let (r, w) = pipe_pair();
        let waker =
            narf_scheduler::__make_waker_for_test(narf_scheduler::TaskId(TID), cpu as u32, true);
        let probe = waker.clone();
        let result = 'checks: {
            if r.arm_readiness_exclusive(TID, POLL_IN | POLL_HUP, &waker) != Some(Poll::Pending) {
                break 'checks TestResult::Fail("empty pipe did not park a blocking reader");
            }
            if write(&w, &[1; 64], false) != Ok(64) {
                break 'checks TestResult::Fail("write to an empty pipe failed");
            }
            if narf_scheduler::__waker_flag_for_test(&probe) != Some(true) {
                break 'checks TestResult::Fail("edge write did not publish the wake");
            }
            let Some(hint) = narf_scheduler::__take_urgent_wake_waker_for_test(cpu) else {
                break 'checks TestResult::Fail("edge write published no sync handoff");
            };
            if !hint.will_wake(&probe) {
                break 'checks TestResult::Fail("sync handoff names a different waiter");
            }
            if narf_scheduler::__take_urgent_wake_waker_for_test(cpu).is_some() {
                break 'checks TestResult::Fail("sync handoff was not one-shot");
            }
            TestResult::Pass
        };
        r.disarm_readiness(TID);
        narf_scheduler::__reset_queues_for_test();
        result
    }
    kernel_test_in!(
        "userspace/pipe",
        smoke_pipe_empty_edge_write_takes_sync_handoff
    );

    /// The blocked peer is woken after the locks of the pipe, with interrupts
    /// enabled: with them masked the scheduler looks for no idle CPU for it,
    /// where Linux `pipe_write` and `pipe_read` do (`select_task_rq`). A named
    /// FIFO does the same.
    fn smoke_pipe_wakes_the_peer_after_its_locks() -> TestResult {
        if !narf_arch::interrupts_enabled() {
            return TestResult::Skip("needs interrupts enabled");
        }
        #[derive(Default)]
        struct Seen {
            open: AtomicU32,
            masked: AtomicU32,
        }
        impl Wake for Seen {
            fn wake(self: Arc<Self>) {
                self.wake_by_ref();
            }
            fn wake_by_ref(self: &Arc<Self>) {
                let count = if narf_arch::interrupts_enabled() {
                    &self.open
                } else {
                    &self.masked
                };
                count.fetch_add(1, Ordering::Relaxed);
            }
        }
        let seen = Arc::new(Seen::default());
        let waker = Waker::from(seen.clone());
        let woken = || {
            (
                seen.open.load(Ordering::Relaxed),
                seen.masked.load(Ordering::Relaxed),
            )
        };
        let (r, w) = pipe_pair();
        if r.arm_readiness_exclusive(0x91_0201, POLL_IN | POLL_HUP, &waker) != Some(Poll::Pending) {
            return TestResult::Fail("empty pipe did not park a blocking reader");
        }
        let wrote = write(&w, &[1; 64], false);
        r.disarm_readiness(0x91_0201);
        if wrote != Ok(64) || woken() != (1, 0) {
            return TestResult::Fail("a write woke its reader under the locks of the pipe");
        }
        let fifo = narf_filesystem::fifo::FifoHandle::open(
            narf_filesystem::fifo::FifoShared::for_inode(),
            0,
            0o600,
            0,
            0,
            true,
            true,
        );
        if fifo.arm_readiness_exclusive(0x91_0202, POLL_IN, &waker) != Some(Poll::Pending) {
            return TestResult::Fail("empty FIFO did not park a blocking reader");
        }
        let wrote = write_end(&Endpoint::Named(&fifo), &[1; 64], false);
        fifo.disarm_readiness(0x91_0202);
        if wrote != Ok(64) || woken() != (2, 0) {
            return TestResult::Fail("a write woke its reader under the locks of the FIFO");
        }
        // The reader that was woken leaves data and wakes the next one.
        let (r, w) = pipe_pair();
        for id in [0x91_0203, 0x91_0204] {
            if r.arm_readiness_exclusive(id, POLL_IN | POLL_HUP, &waker) != Some(Poll::Pending) {
                return TestResult::Fail("empty pipe did not park both readers");
            }
        }
        let wrote = write(&w, &[1; 64], false);
        let left = read(&r, 32, true);
        r.disarm_readiness(0x91_0203);
        r.disarm_readiness(0x91_0204);
        if wrote != Ok(64) || left != Ok(32) || woken() != (4, 0) {
            return TestResult::Fail("a reader woke the next one under the locks of the pipe");
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/pipe", smoke_pipe_wakes_the_peer_after_its_locks);

    /// A relay is a synchronous wake too: Linux `anon_pipe_read` wakes the next
    /// reader with `wake_up_interruptible_sync_poll`, like the peer. This test
    /// used to expect a plain wake, which was issued under the locks of the
    /// pipe and so left the next reader behind a busy CPU. The first reader's
    /// foreign waker also proves a non-scheduler waker never takes the sync
    /// path.
    fn smoke_pipe_relay_takes_sync_handoff() -> TestResult {
        narf_scheduler::__reset_queues_for_test();
        let cpu = narf_lib::percpu::current_cpu();
        const TID: u64 = 0x91_1002;
        let (r, w) = pipe_pair();
        let (first, first_waker) = counter();
        let second_waker =
            narf_scheduler::__make_waker_for_test(narf_scheduler::TaskId(TID), cpu as u32, true);
        let probe = second_waker.clone();
        let result = 'checks: {
            for (id, waker) in [(0x91_0004, &first_waker), (TID, &second_waker)] {
                if r.arm_readiness_exclusive(id, POLL_IN | POLL_HUP, waker) != Some(Poll::Pending) {
                    break 'checks TestResult::Fail("empty pipe did not park both readers");
                }
            }
            if write(&w, &[1; 256], false) != Ok(256) || wakes(&first) != 1 {
                break 'checks TestResult::Fail(
                    "one write to an empty pipe must wake exactly one reader",
                );
            }
            if narf_scheduler::__take_urgent_wake_waker_for_test(cpu).is_some() {
                break 'checks TestResult::Fail("a foreign waker took the sync handoff");
            }
            if read(&r, 64, false) != Ok(64) {
                break 'checks TestResult::Fail("a reader that never slept relayed a wakeup");
            }
            if narf_scheduler::__waker_flag_for_test(&probe) != Some(false) {
                break 'checks TestResult::Fail("an unread relay woke the next reader early");
            }
            if read(&r, 64, true) != Ok(64) {
                break 'checks TestResult::Fail("a woken reader that left data did not relay");
            }
            if narf_scheduler::__waker_flag_for_test(&probe) != Some(true) {
                break 'checks TestResult::Fail("the relay did not wake the next reader");
            }
            if !narf_scheduler::__take_urgent_wake_waker_for_test(cpu)
                .is_some_and(|hint| hint.will_wake(&probe))
            {
                break 'checks TestResult::Fail("the relay was not a synchronous wake");
            }
            TestResult::Pass
        };
        r.disarm_readiness(0x91_0004);
        r.disarm_readiness(TID);
        narf_scheduler::__reset_queues_for_test();
        result
    }
    kernel_test_in!("userspace/pipe", smoke_pipe_relay_takes_sync_handoff);

    /// #2710: the sync handoff must not ask the writer to yield. The old
    /// per-small-write urgent handoff forced a switch per message
    /// (stress-ng --pipe: 1,792,380 context switches for 896,600 messages);
    /// `wake_urgent_task` records no preemption request, while
    /// `wake_preempt_task` does — the control below proves this harness
    /// can observe the difference, and skips when it cannot (own-stack
    /// preemption not live here), so the assertion is never vacuous.
    fn smoke_pipe_edge_write_requests_no_preemption() -> TestResult {
        narf_scheduler::__reset_queues_for_test();
        let cpu = narf_lib::percpu::current_cpu();
        const TID: u64 = 0x91_1003;
        let (r, w) = pipe_pair();
        let waker =
            narf_scheduler::__make_waker_for_test(narf_scheduler::TaskId(TID), cpu as u32, true);
        // Drain any leftover request so the assertion below reads only this wake.
        let _ = narf_scheduler::stackful::__take_urgent_wake_preempt_for_test(cpu);
        let result = 'checks: {
            if r.arm_readiness_exclusive(TID, POLL_IN | POLL_HUP, &waker) != Some(Poll::Pending) {
                break 'checks TestResult::Fail("empty pipe did not park a blocking reader");
            }
            if write(&w, &[1; 64], false) != Ok(64) {
                break 'checks TestResult::Fail("write to an empty pipe failed");
            }
            if narf_scheduler::stackful::__take_urgent_wake_preempt_for_test(cpu) {
                break 'checks TestResult::Fail(
                    "edge write requested a preemption (2710 regression)",
                );
            }
            // Control: the same wake through `wake_preempt_task` DOES
            // request one — proving this harness can observe the difference.
            let control = narf_scheduler::__make_waker_for_test(
                narf_scheduler::TaskId(TID + 1),
                cpu as u32,
                true,
            );
            narf_scheduler::wake_preempt_task(control, TID + 1);
            if !narf_scheduler::stackful::__take_urgent_wake_preempt_for_test(cpu) {
                break 'checks TestResult::Skip("urgent preemption not observable in this harness");
            }
            TestResult::Pass
        };
        r.disarm_readiness(TID);
        narf_scheduler::__reset_queues_for_test();
        result
    }
    kernel_test_in!(
        "userspace/pipe",
        smoke_pipe_edge_write_requests_no_preemption
    );
}
