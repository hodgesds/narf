// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Asynchronous submission queues behind registry devices (Linux blk-mq's
//! `request_queue` + `queue_limits`, reduced to what a driver must expose).
//!
//! A [`crate::BlockDeviceSync`] device is what the registry holds, and the
//! [`crate::SyncBlock`] adapter is how filesystems reach it as an async
//! [`crate::BlockDevice`]. Without this module every `SyncBlock::submit`
//! performs the transfer synchronously inside `submit` itself and hands back
//! an already-complete future: one request per device at a time, the
//! submitting CPU held for the device round trip. A driver with a real
//! queued data path (NVMe I/O queues, a virtqueue with many descriptors in
//! flight) publishes a [`BlockQueue`] through
//! [`crate::BlockDeviceSync::queue`]; `SyncBlock` then submits through it and
//! returns a *pending* future, so N callers have N commands at the device.
//!
//! The trait is object-safe (boxed futures) because registry devices are
//! `TcbArc<dyn BlockDeviceSync>`; wrappers that window (partitions) or gate
//! (disk policy) a device forward the queue through [`OffsetQueue`] and
//! their own guard so every layer keeps its contract on the async path too.

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicU64, Ordering};
use core::task::{Context, Poll};

use crate::sg::SgRequest;
use crate::{BlockCompletion, BlockError, BlockOp, BlockRequest, CancelResult, LbaRange};

/// Boxed completion future of one request.
pub type BoxedCompletion = Pin<Box<dyn Future<Output = BlockCompletion> + Send + 'static>>;
/// Boxed future of a queue-wide operation (flush).
pub type BoxedResult = Pin<Box<dyn Future<Output = Result<(), BlockError>> + Send + 'static>>;
/// Boxed future of a cancellation.
pub type BoxedCancel = Pin<Box<dyn Future<Output = CancelResult> + Send + 'static>>;

/// What one request may ask of the queue (Linux `struct queue_limits`,
/// the fields a submitter must respect). A request outside these limits is
/// refused with [`BlockError::InvalidRange`] rather than silently split.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct QueueLimits {
    /// Logical block size in bytes.
    pub logical_block_size: u32,
    /// Largest transfer one request may carry, in bytes
    /// (`max_hw_sectors_kb`): NVMe MDTS, a virtqueue's descriptor budget.
    pub max_transfer_bytes: u32,
    /// Most scatter-gather segments one request may carry
    /// (`max_segments`). 1 for a device that takes one contiguous buffer.
    pub max_segments: u32,
    /// Largest single segment in bytes (`max_segment_size`).
    pub max_segment_bytes: u32,
    /// Required alignment of every segment's device address and length
    /// (`dma_alignment + 1`): 4 for NVMe PRPs, 1 for virtio.
    pub dma_alignment: u32,
    /// Requests the queue set can hold at once (`nr_requests` — the sum
    /// of the hardware queues' tags).
    pub queue_depth: u32,
    /// Hardware queues behind the device (`nr_hw_queues`).
    pub nr_queues: u32,
}

/// An asynchronous submission queue set (blk-mq hardware queues) a registry
/// device exposes. Every method is non-blocking at the call: the returned
/// future carries the wait.
///
/// Contract (shared with [`crate::BlockDevice`]): a future that returns
/// `Poll::Pending` registers the supplied waker with the state that can make
/// progress and is woken by the completion, the device's removal or reset,
/// or released queue capacity. Dropping a submission future before it
/// resolves *requests* cancellation; the request's resources (tag, DMA
/// mappings, descriptor memory) are released only on its terminal
/// completion, never by the drop (AGENTS.md invariant 7).
pub trait BlockQueue: Send + Sync {
    /// The queue's limits.
    fn limits(&self) -> QueueLimits;
    /// Submit `req`; the future resolves with its completion.
    fn submit(&self, req: BlockRequest) -> BoxedCompletion;
    /// Drain the device's volatile write cache (Linux `REQ_PREFLUSH`).
    /// On the staged queued path the flush is sequenced behind the
    /// dispatch stage: it is issued to the driver only after every
    /// write submitted before it that was still queued has been
    /// dispatched. It covers the writes completed before it.
    fn flush(&self) -> BoxedResult;
    /// Cancel the in-flight request carrying kernel tag `tag`.
    fn cancel(&self, tag: u64) -> BoxedCancel;
    /// Requests currently at the device (diagnostic; the queued-submission
    /// smokes assert it exceeds one under concurrent submitters).
    fn in_flight(&self) -> usize;
    /// Submit a scatter-gather request that already conforms to
    /// [`Self::limits`] — callers go through [`crate::split_to_limits`],
    /// which splits an oversized one first. The default refuses.
    fn submit_sg(&self, req: SgRequest) -> BoxedCompletion {
        ready_completion(req.user_tag, Err(BlockError::InvalidRange))
    }
    /// Whether [`Self::submit_sg`] carries requests (the default refuses
    /// them). The block layer splits and merges requests only for a queue
    /// that does: the pieces travel as scatter-gather requests.
    fn supports_sg(&self) -> bool {
        false
    }
    /// Deallocate `range` (Linux `REQ_OP_DISCARD`). No data moves, so there
    /// is no buffer and no transfer limit: the queue issues as many commands
    /// as the range takes. Like every other request it waits in the returned
    /// future, not on the submitting CPU. The default refuses.
    fn discard(&self, range: LbaRange) -> BoxedResult {
        let _ = range;
        ready_result(Err(BlockError::InvalidRange))
    }
    /// Whether [`Self::discard`] carries requests (the default refuses
    /// them). It describes the queue, not the device: a device that cannot
    /// deallocate fails the request, and says so beforehand through
    /// [`crate::BlockDeviceSync::supports_trim`].
    fn supports_discard(&self) -> bool {
        false
    }
}

/// [`BlockQueue::submit_sg`] through the block layer's splitter: the entry
/// every submitter uses.
pub fn submit_sg(q: &dyn BlockQueue, req: SgRequest) -> BoxedCompletion {
    let limits = q.limits();
    crate::sg::split_to_limits(req, &limits, &|child| q.submit_sg(child))
}

/// A window `[start, start + len)` LBAs onto `inner`, for partitions.
/// Requests are range-checked against the window and shifted; everything
/// else forwards.
pub struct OffsetQueue {
    inner: Arc<dyn BlockQueue>,
    start: u64,
    /// Shared with the partition, which may be resized.
    len: Arc<AtomicU64>,
}

impl core::fmt::Debug for OffsetQueue {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OffsetQueue")
            .field("start", &self.start)
            .field("len", &self.len())
            .finish_non_exhaustive()
    }
}

impl OffsetQueue {
    pub fn new(inner: Arc<dyn BlockQueue>, start: u64, len: u64) -> Arc<Self> {
        Self::resizable(inner, start, Arc::new(AtomicU64::new(len)))
    }

    /// A window whose length its owner may change.
    pub fn resizable(inner: Arc<dyn BlockQueue>, start: u64, len: Arc<AtomicU64>) -> Arc<Self> {
        Arc::new(Self { inner, start, len })
    }

    fn len(&self) -> u64 {
        self.len.load(Ordering::Acquire)
    }
}

/// An already-known completion, for a request refused before dispatch.
pub fn ready_completion(user_tag: u64, result: Result<(), BlockError>) -> BoxedCompletion {
    Box::pin(core::future::ready(BlockCompletion {
        tag: 0,
        user_tag,
        result,
    }))
}

/// [`ready_completion`] for a queue-wide operation or a discard.
pub fn ready_result(result: Result<(), BlockError>) -> BoxedResult {
    Box::pin(core::future::ready(result))
}

impl BlockQueue for OffsetQueue {
    fn limits(&self) -> QueueLimits {
        self.inner.limits()
    }
    fn submit(&self, mut req: BlockRequest) -> BoxedCompletion {
        let end = req.lba.checked_add(req.blocks as u64);
        if end.is_none_or(|end| end > self.len()) {
            return ready_completion(req.user_tag, Err(BlockError::InvalidRange));
        }
        req.lba += self.start;
        self.inner.submit(req)
    }
    fn flush(&self) -> BoxedResult {
        self.inner.flush()
    }
    fn cancel(&self, tag: u64) -> BoxedCancel {
        self.inner.cancel(tag)
    }
    fn in_flight(&self) -> usize {
        self.inner.in_flight()
    }
    fn submit_sg(&self, mut req: SgRequest) -> BoxedCompletion {
        let end = req.lba.checked_add(req.blocks as u64);
        if end.is_none_or(|end| end > self.len()) {
            return ready_completion(req.user_tag, Err(BlockError::InvalidRange));
        }
        req.lba += self.start;
        self.inner.submit_sg(req)
    }
    fn supports_sg(&self) -> bool {
        self.inner.supports_sg()
    }
    fn discard(&self, range: LbaRange) -> BoxedResult {
        let end = range.start.checked_add(range.blocks);
        if end.is_none_or(|end| end > self.len()) {
            return ready_result(Err(BlockError::InvalidRange));
        }
        self.inner.discard(LbaRange {
            start: self.start + range.start,
            blocks: range.blocks,
        })
    }
    fn supports_discard(&self) -> bool {
        self.inner.supports_discard()
    }
}

/// Whether `op` changes media contents (a policy guard refuses these on a
/// read-only device; a flush does not count — it drains a cache).
pub fn op_writes(op: BlockOp) -> bool {
    matches!(
        op,
        BlockOp::Write { .. } | BlockOp::WriteZeroes | BlockOp::Trim
    )
}

/// The future [`crate::SyncBlock::submit`] returns: either a completion
/// computed synchronously (the device has no queue, or the request was
/// refused before dispatch) or a queued submission still in flight.
///
/// A task that waits on a queued submission is in I/O wait (Linux
/// `submit_bio_wait` → `io_schedule`): it counts in `procs_blocked`, and its
/// CPU's idle time while it waits is iowait.
pub enum SyncSubmit {
    Ready(Option<BlockCompletion>),
    Queued(narf_lib::kstat::IoWaitFuture<BoxedCompletion>),
}

impl SyncSubmit {
    /// A submission in flight at the device's queue.
    pub fn queued(completion: BoxedCompletion) -> Self {
        Self::Queued(narf_lib::kstat::IoWaitFuture::new(completion))
    }
}

impl core::fmt::Debug for SyncSubmit {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            SyncSubmit::Ready(c) => f.debug_tuple("Ready").field(c).finish(),
            SyncSubmit::Queued(_) => f.debug_tuple("Queued").finish_non_exhaustive(),
        }
    }
}

impl Future for SyncSubmit {
    type Output = BlockCompletion;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<BlockCompletion> {
        // SAFETY: `Ready` holds only `Unpin` data and `Queued` holds a pinned
        // box that is polled in place; neither variant is moved out of the
        // pinned enum.
        let this = unsafe { self.get_unchecked_mut() };
        // Memory may have to be written to this very device to be free.
        let _scope = narf_memory::context::MemallocScope::noio();
        match this {
            SyncSubmit::Ready(c) => Poll::Ready(c.take().expect("SyncSubmit polled after Ready")),
            SyncSubmit::Queued(f) => Pin::new(f).poll(cx),
        }
    }
}

/// The future [`crate::SyncBlock::flush_result`] returns. A wait on a queued
/// flush is I/O wait, as for [`SyncSubmit`].
pub enum SyncFlush {
    Ready(Option<Result<(), BlockError>>),
    Queued(narf_lib::kstat::IoWaitFuture<BoxedResult>),
}

impl SyncFlush {
    /// A flush in flight at the device's queue.
    pub fn queued(flush: BoxedResult) -> Self {
        Self::Queued(narf_lib::kstat::IoWaitFuture::new(flush))
    }
}

impl core::fmt::Debug for SyncFlush {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            SyncFlush::Ready(c) => f.debug_tuple("Ready").field(c).finish(),
            SyncFlush::Queued(_) => f.debug_tuple("Queued").finish_non_exhaustive(),
        }
    }
}

impl Future for SyncFlush {
    type Output = Result<(), BlockError>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // SAFETY: as for `SyncSubmit`.
        let this = unsafe { self.get_unchecked_mut() };
        let _scope = narf_memory::context::MemallocScope::noio();
        match this {
            SyncFlush::Ready(c) => Poll::Ready(c.take().expect("SyncFlush polled after Ready")),
            SyncFlush::Queued(f) => Pin::new(f).poll(cx),
        }
    }
}
