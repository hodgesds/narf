// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux blk-mq submission path: block/blk-mq.c (blk_mq_submit_bio,
// blk_add_rq_to_plug, blk_mq_get_tag), block/blk-merge.c
// (blk_attempt_plug_merge, blk_bio_list_merge, blk_try_merge,
// ll_back_merge_fn), block/blk-core.c (blk_start_plug, blk_finish_plug).
// Linux kernel credits: see LICENSES.md.

//! The queued path's software stage: what sits between a registry
//! consumer's [`crate::BlockQueue::submit`] and the driver's queue (Linux
//! blk-mq's bio splitting, plugging, merging and tag allocation, with no
//! elevator).
//!
//! * **Splitting** — a read or write larger than the disk's `max_sectors`
//!   is cut into children (`bio_split_rw`), a discard larger than
//!   `max_discard_sectors` on discard-granule boundaries
//!   (`bio_split_discard`); children are never merged (`REQ_NOMERGE`).
//! * **Tags** — each hardware queue lets at most `nr_requests` requests be
//!   at the device (`blk_mq_get_tag`). A submitter that finds none free
//!   waits in that queue's FIFO; its future returns `Pending` and is woken
//!   when a completion frees a tag and dispatches it (AGENTS.md invariant 8:
//!   SQ-full blocks via waker). A submitting CPU maps to hardware queue
//!   `cpu % nr_hw_queues`.
//! * **Merging** (`nomerges` != 2) — a submission physically adjacent to a
//!   request still waiting in its hardware queue (the eight most recent,
//!   `blk_bio_list_merge`) or to the tail of its task's plug
//!   (`blk_attempt_plug_merge`) joins it as a back or front merge, up to
//!   `max_sectors` and `max_segments`. The merged request reaches the
//!   device as one scatter-gather command over every part's pages; each
//!   part's future completes with the merged request's result. A merge is
//!   counted in the disk's `merged` statistics, the merged request once.
//! * **Plugging** — [`Plug`] (`blk_start_plug` / `blk_finish_plug`) holds a
//!   task's submissions back so neighbours can merge; they go out when the
//!   plug ends, when 32 requests or a 128 KiB request are plugged
//!   (`blk_add_rq_to_plug`), or as soon as one of them is waited on (Linux
//!   flushes the plug when its task sleeps).
//!
//! A tag goes back when its request's completion is observed — the
//! submission future polled to completion, or dropped. Every NARF submitter
//! awaits what it submits; one that parks an in-flight future unpolled keeps
//! its tag until it polls it.
//!
//! Merging and splitting a data request need its payload as pages: a DMA
//! buffer is described by its frames, which is only its device address when
//! no IOMMU translates it, and only a queue that takes scatter-gather
//! requests ([`crate::BlockQueue::supports_sg`]) can carry the result. A
//! request that cannot be re-described goes to the device whole.
//!
//! * **Flush** — a flush is sequenced behind the stage ([`FlushBarrier`],
//!   Linux `REQ_PREFLUSH`): every plug is flushed and the flush is issued
//!   to the driver only once every request queued in the stage before it
//!   (plugged or waiting on a tag) has been dispatched. Requests already
//!   at the device were submitted before the flush, so the device's flush
//!   orders against them; the barrier does not wait for their completions
//!   to be observed, which only their submitters' futures can do.
//! * **Completion CPU** (`rq_affinity`) — a request remembers the CPU it
//!   was submitted on (`rq->mq_ctx->cpu`). NARF finishes a request in the
//!   submitting task, so the CPU a completion's wake runs that task on is
//!   the CPU the completion work runs on: 2 (`QUEUE_FLAG_SAME_FORCE`) the
//!   submitting CPU, 0 the CPU the completion fired on (the interrupt's),
//!   through `narf_scheduler::wake_on` ([`completion_cpu`], after
//!   `blk_mq_complete_need_ipi`). 1 (`QUEUE_FLAG_SAME_COMP`, the default) is
//!   the executor's ordinary wake placement: the task's CPU, which is the
//!   submitting CPU unless the task has moved, or an idle CPU sharing its
//!   cache.
//!
//! Lock order: `Stage::st` → `Entry::st` → `WakeList::wakers`. No lock is
//! held across a driver call or a poll.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};

use narf_capabilities::{Cap, Read, Write};
use narf_io::sg::PageList;
use narf_io::DmaBuffer;
use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::PhysAddr;

use crate::knobs::QueueKnobs;
use crate::queue::{ready_completion, BlockQueue, BoxedCompletion};
use crate::sg::SgRequest;
use crate::stats::{Accounting, Operation, Transfer};
use crate::{BlockCompletion, BlockError, BlockOp, BlockRequest, QosHint};

const PAGE: usize = 4096;
/// Linux `BLK_MAX_REQUEST_COUNT`: plugged requests before a flush.
pub const PLUG_MAX_REQUESTS: usize = 32;
/// Linux `BLK_PLUG_FLUSH_SIZE`: a plugged request this large flushes.
pub const PLUG_FLUSH_BYTES: u64 = 128 * 1024;
/// `blk_bio_list_merge`'s stop count.
const MERGE_SCAN: usize = 8;

// ── payloads ─────────────────────────────────────────────────────

/// Where one part of a request's payload lives.
#[derive(Clone)]
enum Payload {
    /// No data moves (discard, write-zeroes); the cap is the request's
    /// buffer field, carried for the driver interface.
    None(Cap<DmaBuffer, Read>),
    /// Bytes of a contiguous DMA buffer from `offset`.
    Buffer {
        cap: Cap<DmaBuffer, Read>,
        buf: Arc<DmaBuffer>,
        offset: usize,
    },
    /// Bytes of a page list from `offset`.
    Pages {
        cap: Cap<PageList, Read>,
        list: Arc<PageList>,
        offset: usize,
    },
}

/// One contiguous run of a request's payload.
#[derive(Clone)]
struct Piece {
    payload: Payload,
    bytes: usize,
}

/// What keeps a re-described payload's frames allocated.
enum Keep {
    // Held for their `Drop` only.
    #[allow(dead_code)]
    Buffer(Arc<DmaBuffer>),
    #[allow(dead_code)]
    Pages(Arc<PageList>),
}

impl Piece {
    fn offset(&self) -> usize {
        match &self.payload {
            Payload::None(_) => 0,
            Payload::Buffer { offset, .. } | Payload::Pages { offset, .. } => *offset,
        }
    }

    /// Offset of the first byte within its page.
    fn head(&self) -> usize {
        self.offset() % PAGE
    }

    fn ends_on_page(&self) -> bool {
        (self.head() + self.bytes) % PAGE == 0
    }

    fn pages(&self) -> usize {
        (self.head() + self.bytes).div_ceil(PAGE)
    }

    /// The byte range `at .. at + bytes` of this piece.
    fn slice(&self, at: usize, bytes: usize) -> Piece {
        let payload = match &self.payload {
            Payload::None(cap) => Payload::None(*cap),
            Payload::Buffer { cap, buf, offset } => Payload::Buffer {
                cap: *cap,
                buf: buf.clone(),
                offset: offset + at,
            },
            Payload::Pages { cap, list, offset } => Payload::Pages {
                cap: *cap,
                list: list.clone(),
                offset: offset + at,
            },
        };
        Piece { payload, bytes }
    }

    /// The domain the payload's memory belongs to.
    fn domain(&self) -> Option<DomainId> {
        match &self.payload {
            Payload::None(_) => None,
            Payload::Buffer { buf, .. } => Some(buf.domain()),
            Payload::Pages { list, .. } => Some(list.domain()),
        }
    }

    /// The frames under this piece, when their physical addresses are what
    /// the device is given (no IOMMU translation, cacheable direct-map
    /// memory). `None` otherwise: the piece cannot be re-described.
    fn frames(&self) -> Option<Vec<PhysAddr>> {
        let first = self.offset() / PAGE;
        let n = self.pages();
        match &self.payload {
            Payload::None(_) => None,
            Payload::Buffer { buf, .. } => {
                if buf.iommu_domain_id().is_some()
                    || buf.is_pool_backed()
                    || buf.coherency() != narf_io::Coherency::Coherent
                    || self.offset() + self.bytes > buf.len()
                {
                    return None;
                }
                let base = buf.phys_addr().raw() & !(PAGE as u64 - 1);
                Some(
                    (0..n)
                        .map(|i| PhysAddr::new(base + ((first + i) * PAGE) as u64))
                        .collect(),
                )
            }
            Payload::Pages { list, .. } => {
                let mut out = Vec::with_capacity(n);
                for i in first..first + n {
                    let page = list.page(i)?;
                    if list.dma_addr(i)? != page.raw() {
                        return None;
                    }
                    out.push(page);
                }
                Some(out)
            }
        }
    }

    fn convertible(&self) -> bool {
        self.frames().is_some()
    }

    /// Whether a byte range of this piece can be issued on its own: any
    /// page list can (a scatter-gather request takes an offset), a buffer
    /// only when its frames can be re-described.
    fn sliceable(&self) -> bool {
        match self.payload {
            Payload::None(_) | Payload::Pages { .. } => true,
            Payload::Buffer { .. } => self.convertible(),
        }
    }

    fn keep(&self) -> Option<Keep> {
        match &self.payload {
            Payload::None(_) => None,
            Payload::Buffer { buf, .. } => Some(Keep::Buffer(buf.clone())),
            Payload::Pages { list, .. } => Some(Keep::Pages(list.clone())),
        }
    }
}

/// A request in the stage.
struct Req {
    op: BlockOp,
    lba: u64,
    blocks: u32,
    qos: QosHint,
    user_tag: u64,
    /// The payload in LBA order (one piece unless merged).
    pieces: Vec<Piece>,
    /// Never merged with (`REQ_NOMERGE`: a split child, a FUA write).
    nomerge: bool,
}

impl Req {
    fn bytes(&self) -> usize {
        self.pieces.iter().map(|p| p.bytes).sum()
    }

    fn data(&self) -> bool {
        matches!(self.op, BlockOp::Read | BlockOp::Write { .. })
    }
}

/// Issue `req` to `inner`: as the request it was submitted as when it is
/// one piece from its start, else as one scatter-gather request over a
/// page list built from its pieces. Returns the completion and the cap of
/// a list built here (revoked when the request ends).
fn issue(inner: &Arc<dyn BlockQueue>, req: Req) -> (BoxedCompletion, Option<Cap<PageList, Write>>) {
    let user_tag = req.user_tag;
    if let [piece] = req.pieces.as_slice() {
        match &piece.payload {
            Payload::None(cap) | Payload::Buffer { cap, offset: 0, .. } => {
                let r = BlockRequest {
                    op: req.op,
                    lba: req.lba,
                    blocks: req.blocks,
                    buffer: *cap,
                    qos: req.qos,
                    user_tag,
                };
                return (inner.submit(r), None);
            }
            Payload::Pages { cap, offset, .. } => {
                let r = SgRequest {
                    op: req.op,
                    lba: req.lba,
                    blocks: req.blocks,
                    pages: *cap,
                    offset: *offset,
                    qos: req.qos,
                    user_tag,
                };
                return (crate::queue::submit_sg(&**inner, r), None);
            }
            Payload::Buffer { .. } => {}
        }
    }
    if !req.data() {
        // Merged no-data requests (never built today: discards do not
        // merge) carry the first piece's cap.
        let Some(Payload::None(cap)) = req.pieces.first().map(|p| p.payload.clone()) else {
            return (
                ready_completion(user_tag, Err(BlockError::InvalidRange)),
                None,
            );
        };
        let r = BlockRequest {
            op: req.op,
            lba: req.lba,
            blocks: req.blocks,
            buffer: cap,
            qos: req.qos,
            user_tag,
        };
        return (inner.submit(r), None);
    }
    // Re-describe the pieces as one page list.
    let head = req.pieces.first().map_or(0, Piece::head);
    let mut frames = Vec::new();
    let mut keep = Vec::new();
    let mut domain = None;
    for piece in &req.pieces {
        let Some(f) = piece.frames() else {
            return (
                ready_completion(user_tag, Err(BlockError::InvalidRange)),
                None,
            );
        };
        frames.extend(f);
        keep.extend(piece.keep());
        domain = domain.or(piece.domain());
    }
    let total = req.bytes();
    let list = match PageList::new(frames, head + total, domain.unwrap_or(DomainId::FRAME)) {
        Ok(list) => list.with_owner(Box::new(keep)),
        Err(_) => {
            return (
                ready_completion(user_tag, Err(BlockError::InvalidRange)),
                None,
            )
        }
    };
    let cap = narf_io::register_pages_with_cap(list);
    let Ok(pages) = cap.derive::<Read>() else {
        narf_io::unregister_pages(cap);
        return (
            ready_completion(user_tag, Err(BlockError::PermissionDenied)),
            None,
        );
    };
    let r = SgRequest {
        op: req.op,
        lba: req.lba,
        blocks: req.blocks,
        pages,
        offset: head,
        qos: req.qos,
        user_tag,
    };
    (crate::queue::submit_sg(&**inner, r), Some(cap))
}

// ── tags and in-flight requests ──────────────────────────────────

/// One tag of a hardware queue, returned (and the queue kicked) on drop.
struct Tag {
    knobs: Arc<QueueKnobs>,
    hctx: usize,
    /// The tag's number in its hardware queue (`rq->tag`).
    num: u32,
}

impl Drop for Tag {
    fn drop(&mut self) {
        self.knobs.stage.release(self.hctx, self.num, &self.knobs);
    }
}

/// A request at the device: its completion, tag and accounting.
struct Inflight {
    fut: BoxedCompletion,
    tag: Option<Tag>,
    io: Option<Transfer>,
    list: Option<Cap<PageList, Write>>,
    knobs: Arc<QueueKnobs>,
}

impl Inflight {
    fn start(
        inner: &Arc<dyn BlockQueue>,
        req: Req,
        tag: Tag,
        io: Transfer,
        knobs: &Arc<QueueKnobs>,
    ) -> Self {
        let (fut, list) = issue(inner, req);
        Self {
            fut,
            tag: Some(tag),
            io: Some(io),
            list,
            knobs: knobs.clone(),
        }
    }

    fn poll_done(&mut self, cx: &mut Context<'_>) -> Poll<BlockCompletion> {
        let Poll::Ready(c) = self.fut.as_mut().poll(cx) else {
            return Poll::Pending;
        };
        if let Some(io) = self.io.take() {
            io.complete(c.result.is_ok());
        }
        if let Some(cap) = self.list.take() {
            narf_io::unregister_pages(cap);
        }
        self.knobs.note_completion();
        // Return the tag last: it may dispatch the next request.
        drop(self.tag.take());
        Poll::Ready(c)
    }
}

impl Drop for Inflight {
    fn drop(&mut self) {
        if let Some(cap) = self.list.take() {
            narf_io::unregister_pages(cap);
        }
    }
}

/// The future of a request that got a tag at submission.
struct InflightFuture {
    inflight: Inflight,
    /// The submitting CPU.
    cpu: u32,
    /// The waker the request is polled with while `rq_affinity` is not 1.
    wake: Option<Arc<CompletionWake>>,
}

impl Future for InflightFuture {
    type Output = BlockCompletion;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<BlockCompletion> {
        let this = self.get_mut();
        if this.inflight.knobs.rq_affinity() == 1 {
            return this.inflight.poll_done(cx);
        }
        let knobs = &this.inflight.knobs;
        let wake = this.wake.get_or_insert_with(|| {
            Arc::new(CompletionWake {
                waker: IrqSafeSpinLock::new(None),
                cpu: this.cpu,
                knobs: knobs.clone(),
            })
        });
        {
            let mut w = wake.waker.lock();
            if !w.as_ref().is_some_and(|old| old.will_wake(cx.waker())) {
                *w = Some(cx.waker().clone());
            }
        }
        let waker = Waker::from(wake.clone());
        this.inflight.poll_done(&mut Context::from_waker(&waker))
    }
}

/// Where a completion's wake should run the submitting task
/// (`blk_mq_complete_need_ipi` with `rq_affinity` 0 / 2): 2 the submitting
/// CPU while it is online, else the completing CPU; 0 the completing CPU.
/// `None` for 1: the executor's own placement.
pub(crate) fn completion_cpu(
    rq_affinity: u8,
    submit_cpu: u32,
    completing_cpu: u32,
    online: impl Fn(u32) -> bool,
) -> Option<u32> {
    match rq_affinity {
        2 if online(submit_cpu) => Some(submit_cpu),
        0 | 2 => Some(completing_cpu),
        _ => None,
    }
}

/// Wake `waker` for a request submitted on `submit_cpu` that completed on
/// this CPU, per the queue's `rq_affinity`.
fn complete_wake(waker: &Waker, knobs: &QueueKnobs, submit_cpu: u32) {
    let here = narf_lib::percpu::current_cpu() as u32;
    match completion_cpu(
        knobs.rq_affinity(),
        submit_cpu,
        here,
        narf_lib::smp::is_online,
    ) {
        Some(cpu) => narf_scheduler::wake_on(waker, cpu),
        None => waker.wake_by_ref(),
    }
}

/// The waker a request with `rq_affinity` 0 or 2 is polled with: the
/// device's completion lands here and wakes the submitter per
/// [`completion_cpu`].
struct CompletionWake {
    waker: IrqSafeSpinLock<Option<Waker>>,
    cpu: u32,
    knobs: Arc<QueueKnobs>,
}

impl alloc::task::Wake for CompletionWake {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        let waker = self.waker.lock().clone();
        if let Some(waker) = waker {
            complete_wake(&waker, &self.knobs, self.cpu);
        }
    }
}

// ── queued requests ──────────────────────────────────────────────

/// The wakers of an entry's parts; also the waker its in-flight request is
/// polled with, so the device's completion wakes every part (per the
/// queue's `rq_affinity`, toward the CPU the request was submitted on).
struct WakeList {
    wakers: IrqSafeSpinLock<Vec<Option<Waker>>>,
    epoch: AtomicU64,
    /// The CPU the entry's request was submitted on (a merged submission
    /// completes with the request it joined).
    cpu: u32,
    knobs: Arc<QueueKnobs>,
}

impl WakeList {
    fn set(&self, idx: usize, waker: Option<&Waker>) {
        let mut w = self.wakers.lock();
        if w.len() <= idx {
            w.resize(idx + 1, None);
        }
        match (&mut w[idx], waker) {
            (Some(old), Some(new)) if old.will_wake(new) => {}
            (slot, new) => *slot = new.cloned(),
        }
    }

    fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    fn wake_all(&self) {
        self.epoch.fetch_add(1, Ordering::AcqRel);
        for w in self.wakers.lock().iter().flatten() {
            w.wake_by_ref();
        }
    }

    /// The device completed the request: wake every part per
    /// `rq_affinity`.
    fn complete(&self) {
        if self.knobs.rq_affinity() == 1 {
            return self.wake_all();
        }
        self.epoch.fetch_add(1, Ordering::AcqRel);
        for w in self.wakers.lock().iter().flatten() {
            complete_wake(w, &self.knobs, self.cpu);
        }
    }
}

impl alloc::task::Wake for WakeList {
    fn wake(self: Arc<Self>) {
        self.complete();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.complete();
    }
}

enum Phase {
    /// In a plug list or a hardware queue's FIFO.
    Queued(Req),
    /// Being sent to the device: taken off its list, not yet submitted.
    Dispatching,
    /// At the device; `None` while a part is polling it.
    Running(Option<Inflight>),
    Done {
        tag: u64,
        result: Result<(), BlockError>,
    },
}

/// One original submission of an entry.
struct Part {
    user_tag: u64,
    alive: bool,
    done: bool,
}

struct EntryState {
    phase: Phase,
    parts: Vec<Part>,
}

/// A request that waits (for its plug or a tag) before it is dispatched,
/// shared by every submission merged into it.
struct Entry {
    hctx: usize,
    /// Requests merge only with requests of the same registration (its
    /// guard's `DevId`): one LBA space, one write gate.
    key: u64,
    inner: Arc<dyn BlockQueue>,
    accounting: Accounting,
    knobs: Arc<QueueKnobs>,
    lbs: u32,
    st: IrqSafeSpinLock<EntryState>,
    wake: Arc<WakeList>,
}

impl Entry {
    fn new(path: &Path<'_>, hctx: usize, req: Req) -> Arc<Self> {
        let user_tag = req.user_tag;
        Arc::new(Self {
            hctx,
            key: path.key,
            inner: path.inner.clone(),
            accounting: path.accounting.clone(),
            knobs: path.knobs.clone(),
            lbs: path.lbs(),
            st: IrqSafeSpinLock::new(EntryState {
                phase: Phase::Queued(req),
                parts: alloc::vec![Part {
                    user_tag,
                    alive: true,
                    done: false,
                }],
            }),
            wake: Arc::new(WakeList {
                wakers: IrqSafeSpinLock::new(Vec::new()),
                epoch: AtomicU64::new(0),
                cpu: narf_lib::percpu::current_cpu() as u32,
                knobs: path.knobs.clone(),
            }),
        })
    }

    /// Still waiting in the stage for a submitter that is still there.
    /// A queued entry whose parts all went away is withdrawn and never
    /// dispatched, so it holds up no flush.
    fn still_queued(&self) -> bool {
        let st = self.st.lock();
        matches!(st.phase, Phase::Queued(_) | Phase::Dispatching)
            && st.parts.iter().any(|p| p.alive)
    }

    /// The bytes the entry's request carries while queued.
    fn queued_bytes(&self) -> u64 {
        match &self.st.lock().phase {
            Phase::Queued(r) => r.bytes() as u64,
            _ => 0,
        }
    }

    /// Merge `new` into this queued request if it may (`blk_try_merge` +
    /// `ll_back_merge_fn` / `ll_front_merge_fn`). Returns the part index.
    fn try_merge(&self, new: &Req, key: u64) -> Option<usize> {
        if self.key != key || new.nomerge || !new.data() || !self.inner.supports_sg() {
            return None;
        }
        let mut st = self.st.lock();
        let Phase::Queued(req) = &mut st.phase else {
            return None;
        };
        if req.nomerge || req.op != new.op {
            return None;
        }
        let back = req.lba.checked_add(u64::from(req.blocks)) == Some(new.lba);
        let front = new.lba.checked_add(u64::from(new.blocks)) == Some(req.lba);
        if !back && !front {
            return None;
        }
        let blocks = req.blocks.checked_add(new.blocks)?;
        let lbs_sectors = (self.lbs / 512).max(1);
        if u64::from(blocks) * u64::from(lbs_sectors) > u64::from(self.knobs.max_sectors()) {
            return None;
        }
        let pages: usize = req.pieces.iter().chain(&new.pieces).map(Piece::pages).sum();
        if pages > self.knobs.max_segments() as usize {
            return None;
        }
        let (first, second) = if back {
            (req.pieces.last()?, new.pieces.first()?)
        } else {
            (new.pieces.last()?, req.pieces.first()?)
        };
        // Pages join only at page boundaries, over identity-mapped memory
        // of one domain.
        if !first.ends_on_page()
            || second.head() != 0
            || first.domain() != second.domain()
            || !req.pieces.iter().chain(&new.pieces).all(Piece::convertible)
        {
            return None;
        }
        if back {
            req.pieces.extend(new.pieces.iter().cloned());
        } else {
            let mut pieces = new.pieces.clone();
            pieces.append(&mut req.pieces);
            req.pieces = pieces;
            req.lba = new.lba;
        }
        req.blocks = blocks;
        let idx = st.parts.len();
        st.parts.push(Part {
            user_tag: new.user_tag,
            alive: true,
            done: false,
        });
        Some(idx)
    }

    /// Send this entry's request to the device; the caller holds a tag on
    /// its hardware queue for it.
    fn dispatch(self: &Arc<Self>, tag: Tag) {
        let req = {
            let mut st = self.st.lock();
            if !st.parts.iter().any(|p| p.alive) {
                // Every submitter went away while it waited.
                st.phase = Phase::Done {
                    tag: 0,
                    result: Err(BlockError::Cancelled),
                };
                drop(st);
                self.knobs.stage.wake_flush_waiters();
                return;
            }
            match core::mem::replace(&mut st.phase, Phase::Dispatching) {
                Phase::Queued(req) => req,
                other => {
                    st.phase = other;
                    return;
                }
            }
        };
        let op: Operation = req.op.into();
        let io = self.accounting.start_request(op, req.bytes() as u64);
        let inflight = Inflight::start(&self.inner, req, tag, io, &self.knobs);
        self.st.lock().phase = Phase::Running(Some(inflight));
        self.wake.wake_all();
        // A flush sequenced behind this entry may now go out.
        self.knobs.stage.wake_flush_waiters();
    }
}

/// The future of one submission that waited (or was merged).
struct PartFuture {
    entry: Arc<Entry>,
    idx: usize,
    finished: bool,
}

impl Future for PartFuture {
    type Output = BlockCompletion;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<BlockCompletion> {
        let this = self.get_mut();
        let entry = this.entry.clone();
        entry.wake.set(this.idx, Some(cx.waker()));
        loop {
            let mut st = entry.st.lock();
            match &mut st.phase {
                Phase::Done { tag, result } => {
                    let (tag, result) = (*tag, *result);
                    let part = &mut st.parts[this.idx];
                    part.done = true;
                    let user_tag = part.user_tag;
                    drop(st);
                    this.finished = true;
                    entry.wake.set(this.idx, None);
                    return Poll::Ready(BlockCompletion {
                        tag,
                        user_tag,
                        result,
                    });
                }
                Phase::Queued(_) | Phase::Dispatching => {
                    drop(st);
                    // Waiting on a plugged request flushes its plug, as a
                    // task that sleeps flushes its own.
                    if entry.knobs.stage.flush_plug_of(&entry, &entry.knobs) {
                        continue;
                    }
                    return Poll::Pending;
                }
                Phase::Running(slot) => {
                    // Another part is polling it and will wake us.
                    let Some(mut inflight) = slot.take() else {
                        return Poll::Pending;
                    };
                    let epoch = entry.wake.epoch();
                    drop(st);
                    let waker = Waker::from(entry.wake.clone());
                    let mut icx = Context::from_waker(&waker);
                    match inflight.poll_done(&mut icx) {
                        Poll::Ready(c) => {
                            entry.st.lock().phase = Phase::Done {
                                tag: c.tag,
                                result: c.result,
                            };
                            drop(inflight);
                            entry.wake.wake_all();
                            continue;
                        }
                        Poll::Pending => {
                            entry.st.lock().phase = Phase::Running(Some(inflight));
                            if entry.wake.epoch() != epoch {
                                // Woken while we held it: poll again.
                                continue;
                            }
                            return Poll::Pending;
                        }
                    }
                }
            }
        }
    }
}

impl Drop for PartFuture {
    /// Dropping a part requests cancellation of its submission. The
    /// request goes on for the parts still waiting; when none is left a
    /// queued request is withdrawn and a running one dropped (which
    /// requests its cancellation at the driver).
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        self.entry.wake.set(self.idx, None);
        let (withdraw, running) = {
            let mut st = self.entry.st.lock();
            st.parts[self.idx].alive = false;
            let gone = st.parts.iter().all(|p| !p.alive || p.done);
            match &mut st.phase {
                Phase::Queued(_) if gone => (true, None),
                Phase::Running(slot) if gone => (false, slot.take()),
                _ => (false, None),
            }
        };
        if withdraw {
            self.entry.knobs.stage.withdraw(&self.entry);
        }
        drop(running);
    }
}

// ── the stage ────────────────────────────────────────────────────

#[derive(Default)]
struct Hctx {
    /// Tags in use.
    busy: u32,
    /// Which tags are in use, bit `n` for tag `n` (`bitmap_tags`).
    tags: Vec<u64>,
    /// Requests waiting for a tag, oldest first.
    waiting: VecDeque<Arc<Entry>>,
}

impl Hctx {
    /// Take the lowest free tag. Only called below `nr_requests` in use,
    /// so the number is below it too.
    fn take_tag(&mut self) -> u32 {
        let word = match self.tags.iter().position(|w| *w != u64::MAX) {
            Some(i) => i,
            None => {
                self.tags.push(0);
                self.tags.len() - 1
            }
        };
        let bit = self.tags[word].trailing_ones();
        self.tags[word] |= 1 << bit;
        self.busy += 1;
        word as u32 * 64 + bit
    }

    /// Return tag `num`.
    fn put_tag(&mut self, num: u32) {
        if let Some(w) = self.tags.get_mut(num as usize / 64) {
            *w &= !(1 << (num % 64));
        }
        self.busy = self.busy.saturating_sub(1);
    }
}

/// One hardware queue's tags, for `/sys/kernel/debug/block/<disk>/hctxN/`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HctxTags {
    /// Tags in use.
    pub busy: u32,
    /// Bit `n` set while tag `n` is in use.
    pub bitmap: Vec<u64>,
    /// Requests waiting for a tag.
    pub waiting: usize,
}

/// One task's plug.
struct PlugList {
    task: u64,
    depth: u32,
    entries: Vec<Arc<Entry>>,
}

#[derive(Default)]
struct StageState {
    hctx: Vec<Hctx>,
    plugs: Vec<PlugList>,
    /// Flushes waiting for the stage to drain ahead of them.
    flush_waiters: Vec<Waker>,
}

/// Per-disk software stage. Lives in the disk's [`QueueKnobs`].
pub(crate) struct Stage {
    st: IrqSafeSpinLock<StageState>,
    /// Flushes waiting on the stage, so a dispatch with none waiting
    /// need not take the lock to wake nobody.
    flush_waiting: AtomicUsize,
}

impl core::fmt::Debug for Stage {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Stage").finish_non_exhaustive()
    }
}

impl Stage {
    pub(crate) const fn new() -> Self {
        Self {
            st: IrqSafeSpinLock::new(StageState {
                hctx: Vec::new(),
                plugs: Vec::new(),
                flush_waiters: Vec::new(),
            }),
            flush_waiting: AtomicUsize::new(0),
        }
    }

    /// Tags in use on each hardware queue, and requests waiting for one.
    pub(crate) fn snapshot(&self) -> Vec<(u32, usize)> {
        self.st
            .lock()
            .hctx
            .iter()
            .map(|h| (h.busy, h.waiting.len()))
            .collect()
    }

    /// Each hardware queue's tags (none before the first request).
    pub(crate) fn hctx_tags(&self) -> Vec<HctxTags> {
        self.st
            .lock()
            .hctx
            .iter()
            .map(|h| HctxTags {
                busy: h.busy,
                bitmap: h.tags.clone(),
                waiting: h.waiting.len(),
            })
            .collect()
    }

    /// Return tag `num` of `hctx` and dispatch what waits for it.
    fn release(&self, hctx: usize, num: u32, knobs: &QueueKnobs) {
        if let Some(h) = self.st.lock().hctx.get_mut(hctx) {
            h.put_tag(num);
        }
        self.kick(hctx, knobs);
    }

    /// Dispatch waiting requests of `hctx` while it has free tags.
    fn kick(&self, hctx: usize, knobs: &QueueKnobs) {
        loop {
            let entry = {
                let mut st = self.st.lock();
                let limit = knobs.nr_requests().max(1);
                let Some(h) = st.hctx.get_mut(hctx) else {
                    return;
                };
                if h.busy >= limit {
                    return;
                }
                let Some(entry) = h.waiting.pop_front() else {
                    return;
                };
                (entry, h.take_tag())
            };
            let (entry, num) = entry;
            let tag = Tag {
                knobs: entry.knobs.clone(),
                hctx,
                num,
            };
            entry.dispatch(tag);
        }
    }

    /// Kick every hardware queue (after `nr_requests` grew).
    pub(crate) fn kick_all(&self, knobs: &QueueKnobs) {
        let n = self.st.lock().hctx.len();
        for h in 0..n {
            self.kick(h, knobs);
        }
    }

    /// Move a plug's requests to their hardware queues and kick them.
    fn flush_entries(&self, entries: Vec<Arc<Entry>>, knobs: &QueueKnobs) {
        if entries.is_empty() {
            return;
        }
        let mut touched = Vec::new();
        {
            let mut st = self.st.lock();
            for e in entries {
                if !touched.contains(&e.hctx) {
                    touched.push(e.hctx);
                }
                if let Some(h) = st.hctx.get_mut(e.hctx) {
                    h.waiting.push_back(e);
                }
            }
        }
        for h in touched {
            self.kick(h, knobs);
        }
    }

    /// Flush the plug holding `entry`, if one does. Returns whether it did.
    fn flush_plug_of(&self, entry: &Arc<Entry>, knobs: &QueueKnobs) -> bool {
        let entries = {
            let mut st = self.st.lock();
            let Some(plug) = st
                .plugs
                .iter_mut()
                .find(|p| p.entries.iter().any(|e| Arc::ptr_eq(e, entry)))
            else {
                return false;
            };
            core::mem::take(&mut plug.entries)
        };
        self.flush_entries(entries, knobs);
        true
    }

    /// Take a queued entry whose submitters all went away off its list.
    fn withdraw(&self, entry: &Arc<Entry>) {
        {
            let mut st = self.st.lock();
            for plug in st.plugs.iter_mut() {
                plug.entries.retain(|e| !Arc::ptr_eq(e, entry));
            }
            if let Some(h) = st.hctx.get_mut(entry.hctx) {
                h.waiting.retain(|e| !Arc::ptr_eq(e, entry));
            }
        }
        // The entry will never be dispatched; a flush behind it may go.
        self.wake_flush_waiters();
    }

    /// Sequence a flush behind everything now in the stage: flush every
    /// task's plug into its hardware queue and kick them all, and return
    /// the barrier that resolves once every request queued at this point
    /// has been dispatched to the driver. Requests submitted after this
    /// call are not the flush's to order and do not hold it up.
    pub(crate) fn flush_barrier(&self, knobs: &Arc<QueueKnobs>) -> FlushBarrier {
        let (entries, touched) = {
            let mut st = self.st.lock();
            let mut entries = Vec::new();
            let mut touched = Vec::new();
            for (i, h) in st.hctx.iter().enumerate() {
                if !h.waiting.is_empty() {
                    touched.push(i);
                }
                entries.extend(h.waiting.iter().cloned());
            }
            let mut plugged = Vec::new();
            for plug in st.plugs.iter_mut() {
                plugged.append(&mut plug.entries);
            }
            for e in plugged {
                if !touched.contains(&e.hctx) {
                    touched.push(e.hctx);
                }
                entries.push(e.clone());
                if st.hctx.len() <= e.hctx {
                    st.hctx.resize_with(e.hctx + 1, Hctx::default);
                }
                st.hctx[e.hctx].waiting.push_back(e);
            }
            (entries, touched)
        };
        for h in touched {
            self.kick(h, knobs);
        }
        FlushBarrier {
            knobs: knobs.clone(),
            entries,
        }
    }

    /// Wake every flush waiting on the stage; each re-checks its barrier.
    fn wake_flush_waiters(&self) {
        if self.flush_waiting.load(Ordering::SeqCst) == 0 {
            return;
        }
        let waiters = {
            let mut st = self.st.lock();
            self.flush_waiting.store(0, Ordering::SeqCst);
            core::mem::take(&mut st.flush_waiters)
        };
        for w in waiters {
            w.wake();
        }
    }
}

/// A flush's place behind the stage: resolves once every request that
/// was plugged or waiting on a tag when the flush was submitted has been
/// dispatched to the driver, so the flush command is submitted after
/// them all (Linux `REQ_PREFLUSH`). In-flight requests need no wait:
/// they reached the driver before the flush was submitted.
pub(crate) struct FlushBarrier {
    knobs: Arc<QueueKnobs>,
    entries: Vec<Arc<Entry>>,
}

impl FlushBarrier {
    /// Every request ahead of the flush has left the stage.
    pub(crate) fn dispatched(&self) -> bool {
        self.entries.iter().all(|e| !e.still_queued())
    }

    /// [`Self::dispatched`], waited for on this CPU (the synchronous
    /// flush): tick the sleep pumps so the tasks whose completions free
    /// the tags the queued requests wait on can run.
    pub(crate) fn wait_sync(&self) {
        while !self.dispatched() {
            narf_scheduler::sleep_pumps::run();
            core::hint::spin_loop();
        }
    }
}

impl Future for FlushBarrier {
    type Output = ();
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        // Register before checking: a dispatch between the check and the
        // registration would otherwise wake nobody.
        {
            let stage = &self.knobs.stage;
            let mut st = stage.st.lock();
            if !st.flush_waiters.iter().any(|w| w.will_wake(cx.waker())) {
                st.flush_waiters.push(cx.waker().clone());
                stage.flush_waiting.fetch_add(1, Ordering::SeqCst);
            }
        }
        if self.dispatched() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

/// A task's plug on one disk (Linux `blk_start_plug` … `blk_finish_plug`):
/// while it lives, that task's queued submissions to the disk are held
/// back and merged with each other. Plugs nest; the outermost one's end
/// sends them.
pub struct Plug {
    knobs: Arc<QueueKnobs>,
    task: u64,
}

impl core::fmt::Debug for Plug {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Plug").field("task", &self.task).finish()
    }
}

impl Plug {
    pub(crate) fn start(knobs: Arc<QueueKnobs>) -> Self {
        let task = narf_scheduler::current_task_id().raw();
        {
            let mut st = knobs.stage.st.lock();
            match st.plugs.iter_mut().find(|p| p.task == task) {
                Some(plug) => plug.depth += 1,
                None => st.plugs.push(PlugList {
                    task,
                    depth: 1,
                    entries: Vec::new(),
                }),
            }
        }
        Self { knobs, task }
    }

    /// Requests this task holds plugged.
    pub fn plugged(&self) -> usize {
        self.knobs
            .stage
            .st
            .lock()
            .plugs
            .iter()
            .find(|p| p.task == self.task)
            .map_or(0, |p| p.entries.len())
    }

    /// `blk_finish_plug`.
    pub fn finish(self) {}
}

impl Drop for Plug {
    fn drop(&mut self) {
        let entries = {
            let mut st = self.knobs.stage.st.lock();
            let Some(pos) = st.plugs.iter().position(|p| p.task == self.task) else {
                return;
            };
            st.plugs[pos].depth -= 1;
            if st.plugs[pos].depth > 0 {
                return;
            }
            st.plugs.swap_remove(pos).entries
        };
        self.knobs.stage.flush_entries(entries, &self.knobs);
    }
}

// ── submission ───────────────────────────────────────────────────

/// Join the completions of a split request's children.
fn join(children: Vec<BoxedCompletion>, user_tag: u64) -> BoxedCompletion {
    if children.len() == 1 {
        return children.into_iter().next().expect("one child");
    }
    crate::sg::join_children(children, user_tag)
}

/// Where requests from this path go: the disk's knobs and stage, the
/// queue below, the accounting of the registration submitting.
pub(crate) struct Path<'a> {
    pub knobs: &'a Arc<QueueKnobs>,
    pub inner: &'a Arc<dyn BlockQueue>,
    pub accounting: &'a Accounting,
    /// The submitting registration (its guard's `DevId`).
    pub key: u64,
    /// First 512-byte sector of the submitting window on the disk.
    pub start_sector: u64,
}

impl Path<'_> {
    fn lbs(&self) -> u32 {
        self.knobs.logical_block_sectors() * 512
    }

    /// A [`BlockRequest`] through the stage.
    pub(crate) fn submit(&self, mut req: BlockRequest) -> BoxedCompletion {
        let user_tag = req.user_tag;
        if self.knobs.cache_disabled() {
            // `submit_bio_noacct`: no write cache, no FUA.
            if let BlockOp::Write { fua: true } = req.op {
                req.op = BlockOp::Write { fua: false };
            }
        }
        let lbs = self.lbs();
        let bytes = req.blocks as usize * lbs as usize;
        let payload = match req.op {
            BlockOp::Read | BlockOp::Write { .. } => match narf_io::resolve_cap(&req.buffer) {
                Some(buf) => Payload::Buffer {
                    cap: req.buffer,
                    buf,
                    offset: 0,
                },
                None => return ready_completion(user_tag, Err(BlockError::PermissionDenied)),
            },
            BlockOp::Trim | BlockOp::WriteZeroes => Payload::None(req.buffer),
        };
        self.submit_req(Req {
            op: req.op,
            lba: req.lba,
            blocks: req.blocks,
            qos: req.qos,
            user_tag,
            nomerge: matches!(req.op, BlockOp::Write { fua: true }),
            pieces: alloc::vec![Piece { payload, bytes }],
        })
    }

    /// An [`SgRequest`] through the stage.
    pub(crate) fn submit_sg(&self, mut req: SgRequest) -> BoxedCompletion {
        let user_tag = req.user_tag;
        if self.knobs.cache_disabled() {
            if let BlockOp::Write { fua: true } = req.op {
                req.op = BlockOp::Write { fua: false };
            }
        }
        let Some(list) = req.resolve() else {
            return ready_completion(user_tag, Err(BlockError::PermissionDenied));
        };
        let bytes = req.blocks as usize * self.lbs() as usize;
        self.submit_req(Req {
            op: req.op,
            lba: req.lba,
            blocks: req.blocks,
            qos: req.qos,
            user_tag,
            nomerge: matches!(req.op, BlockOp::Write { fua: true }),
            pieces: alloc::vec![Piece {
                payload: Payload::Pages {
                    cap: req.pages,
                    list,
                    offset: req.offset,
                },
                bytes,
            }],
        })
    }

    /// Split `req` to the disk's limits, then queue each piece.
    fn submit_req(&self, req: Req) -> BoxedCompletion {
        let lbs_sectors = self.knobs.logical_block_sectors();
        let sector = self.start_sector + req.lba * u64::from(lbs_sectors);
        let total = u64::from(req.blocks) * u64::from(lbs_sectors);
        let lengths = match req.op {
            BlockOp::Trim => crate::knobs::split_discard(
                sector,
                total,
                self.knobs.max_discard_sectors(),
                self.knobs.discard_granularity_sectors(),
                lbs_sectors * 512,
            ),
            BlockOp::Read | BlockOp::Write { .. } => crate::knobs::split_rw(
                sector,
                total,
                self.knobs.max_sectors(),
                self.knobs.physical_block_sectors(),
                lbs_sectors,
            ),
            BlockOp::WriteZeroes => alloc::vec![total],
        };
        let splittable = lengths.len() > 1
            && lengths.iter().all(|n| n % u64::from(lbs_sectors) == 0)
            && (!req.data()
                || (self.inner.supports_sg() && req.pieces.iter().all(Piece::sliceable)));
        if !splittable {
            return self.queue(req);
        }
        let piece = req.pieces[0].clone();
        let lbs = self.lbs() as usize;
        let mut children = Vec::with_capacity(lengths.len());
        let mut lba = req.lba;
        let mut at = 0usize;
        for n in lengths {
            let blocks = (n / u64::from(lbs_sectors)) as u32;
            let bytes = if req.data() { blocks as usize * lbs } else { 0 };
            children.push(self.queue(Req {
                op: req.op,
                lba,
                blocks,
                qos: req.qos,
                user_tag: req.user_tag,
                nomerge: true,
                pieces: alloc::vec![piece.slice(at, bytes)],
            }));
            lba += u64::from(blocks);
            at += bytes;
        }
        join(children, req.user_tag)
    }

    /// Queue one request: merge it, plug it, issue it, or make it wait.
    fn queue(&self, req: Req) -> BoxedCompletion {
        let op: Operation = req.op.into();
        let bytes = req.bytes() as u64;
        self.accounting.charge(op, bytes);
        let knobs = self.knobs;
        let stage = &knobs.stage;
        let merges = knobs.nomerges() != 2;
        let task = narf_scheduler::current_task_id().raw();
        let nr_hw = knobs.nr_hw_queues() as usize;
        let cpu = narf_lib::percpu::current_cpu();
        let hctx = cpu % nr_hw;
        let mut st = stage.st.lock();
        if st.hctx.len() < nr_hw {
            st.hctx.resize_with(nr_hw, Hctx::default);
        }
        // 1. The task is plugged: merge with the plug's tail or join it.
        if let Some(plug) = st.plugs.iter_mut().find(|p| p.task == task) {
            if merges {
                if let Some(last) = plug.entries.last() {
                    if let Some(idx) = last.try_merge(&req, self.key) {
                        let entry = last.clone();
                        drop(st);
                        self.accounting.note_merge(op);
                        return part(entry, idx);
                    }
                }
            }
            // `blk_add_rq_to_plug`: a full plug, or a large last request,
            // goes out before this one joins.
            let flush = plug.entries.len() >= PLUG_MAX_REQUESTS
                || plug
                    .entries
                    .last()
                    .is_some_and(|e| e.queued_bytes() >= PLUG_FLUSH_BYTES);
            let flushed = if flush {
                core::mem::take(&mut plug.entries)
            } else {
                Vec::new()
            };
            let entry = Entry::new(self, hctx, req);
            plug.entries.push(entry.clone());
            drop(st);
            stage.flush_entries(flushed, knobs);
            return part(entry, 0);
        }
        // 2. Merge with a request still waiting on this hardware queue.
        if merges {
            let found = st.hctx[hctx]
                .waiting
                .iter()
                .rev()
                .take(MERGE_SCAN)
                .find_map(|e| e.try_merge(&req, self.key).map(|idx| (e.clone(), idx)));
            if let Some((entry, idx)) = found {
                drop(st);
                self.accounting.note_merge(op);
                return part(entry, idx);
            }
        }
        // 3. A free tag and nobody ahead: issue now.
        let h = &mut st.hctx[hctx];
        if h.waiting.is_empty() && h.busy < knobs.nr_requests().max(1) {
            let num = h.take_tag();
            drop(st);
            let tag = Tag {
                knobs: knobs.clone(),
                hctx,
                num,
            };
            let io = self.accounting.start_request(op, bytes);
            return Box::pin(InflightFuture {
                inflight: Inflight::start(self.inner, req, tag, io, knobs),
                cpu: cpu as u32,
                wake: None,
            });
        }
        // 4. Wait for a tag.
        let entry = Entry::new(self, hctx, req);
        h.waiting.push_back(entry.clone());
        drop(st);
        stage.kick(hctx, knobs);
        part(entry, 0)
    }
}

fn part(entry: Arc<Entry>, idx: usize) -> BoxedCompletion {
    Box::pin(PartFuture {
        entry,
        idx,
        finished: false,
    })
}
