// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux blk-mq submission path: block/blk-mq.c (blk_mq_submit_bio,
// blk_add_rq_to_plug, blk_mq_get_tag), block/blk-merge.c
// (blk_attempt_plug_merge, blk_bio_list_merge, blk_try_merge,
// ll_back_merge_fn), block/blk-core.c (blk_start_plug, blk_finish_plug).
// Linux kernel credits: see LICENSES.md.

//! The queued path's software stage: what sits between a registry
//! consumer's [`crate::BlockQueue::submit`] and the driver's queue (Linux
//! blk-mq's bio splitting, plugging, merging and tag allocation) and, for a
//! disk that has one, the I/O scheduler ([`crate::mq_deadline`]).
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
//! * **Scheduler** — with one, `nr_requests` counts the scheduler tags of a
//!   hardware queue, and the device has as many tags as it can take. A
//!   submission waits in the FIFO for a scheduler tag, then in the scheduler,
//!   which is one for the whole disk, until a device tag of any hardware
//!   queue is free and it is that request's turn. Every request goes this
//!   way, but the synchronous calls and [`crate::BlockQueue::discard`], which
//!   do not come through this stage. A scheduler can be changed at any
//!   time: what is queued goes over in order of arrival, and a request at the
//!   device returns its device tag as before ([`Stage::set_scheduler`]).
//! * **Merging** (`nomerges` != 2) — a submission physically adjacent to a
//!   request still waiting in its hardware queue (the eight most recent,
//!   `blk_bio_list_merge`) or to the tail of its task's plug
//!   (`blk_attempt_plug_merge`) joins it as a back or front merge, up to
//!   `max_sectors` and `max_segments`. The merged request reaches the
//!   device as one scatter-gather command over every part's pages; each
//!   part's future completes with the merged request's result. A merge is
//!   counted in the disk's `merged` statistics, the merged request once.
//!   Requests of different I/O priority do not merge. With a scheduler its
//!   requests next to the submission come first (`elv_merge`), at the front
//!   only with `front_merges`.
//! * **Plugging** — [`Plug`] (`blk_start_plug` / `blk_finish_plug`) holds a
//!   task's submissions back so neighbours can merge; they go out when the
//!   plug ends, when 32 requests or a 128 KiB request are plugged
//!   (`blk_add_rq_to_plug`), or as soon as one of them is waited on (Linux
//!   flushes the plug when its task sleeps).
//!
//! A driver's future sends its request to the device when it is first
//! polled, and only another poll tells that it is done. The stage does both
//! itself, so that requests reach the device in the order chosen here and
//! their tags come back though their submitters do not run: it polls one as
//! it dispatches it, and those the driver has woken whenever it looks for more
//! to dispatch ([`Stage::kick`]), for which a completion queues work on
//! `kblockd` while requests wait or if no submitter would look, and in 3 ms
//! in case the submitter does not. A driver without an interrupt wakes a
//! request as it is polled, to be polled again; that is left to the submitter
//! and to one work, for nobody who submits is to wait for it.
//!
//! Merging and splitting a data request need its payload as pages: a DMA
//! buffer is described by its frames, which is only its device address when
//! no IOMMU translates it, and only a queue that takes scatter-gather
//! requests ([`crate::BlockQueue::supports_sg`]) can carry the result. A
//! request that cannot be re-described goes to the device whole.
//!
//! * **Flush** — a flush is sequenced behind the stage ([`FlushBarrier`],
//!   Linux `REQ_PREFLUSH`): every plug is flushed and the flush is issued
//!   to the driver only once every write queued in the stage before it
//!   (plugged, waiting on a tag or in the scheduler) has been dispatched;
//!   the scheduler lets those go before all others. Requests at the device
//!   are not waited for: a device's flush covers what it has completed, so a
//!   submitter that wants its write on the medium awaits that first.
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
//! LINUX-GAP: `stat` and `inflight` count a request from its dispatch, not
//! from its submission, so the time in the scheduler is not part of its
//! latency. A request may take a device tag of any hardware queue, where
//! Linux binds it to its submitter's. A plugged request is merged with those
//! of its plug only, not when it goes to the scheduler
//! (`blk_mq_sched_try_insert_merge`). What waits is dispatched by the CPU
//! that finds a tag free, not one of its hardware queue's.
//!
//! Lock order: `Stage::st` → `Entry::st` → `WakeList::wakers`. No lock is
//! held across a driver call or a poll, and no wake, allocation or
//! waker drop runs under `WakeList::wakers` (snapshot-clone, unlock,
//! then wake): the scheduler and allocator locks a wake reaches
//! never nest inside it.

use alloc::boxed::Box;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};
use narf_lib::tcb_arena::{TcbDeque, TcbVec};
use narf_lib::tcb_map::TcbChunks;

use narf_capabilities::{Cap, Read, Write};
use narf_io::sg::PageList;
use narf_io::DmaBuffer;
use narf_lib::id::DomainId;
use narf_lib::percpu::MAX_CPUS;
use narf_lib::shared_alloc::SharedAllocScope;
use narf_lib::sync::{shared_box, with_shared_alloc, IrqSafeSpinLock, OnceLock};
use narf_memory::PhysAddr;
use narf_scheduler::workqueue::{self, DelayedWork, WorkFn, WorkRef, WorkStruct, Workqueue};

use crate::knobs::QueueKnobs;
use crate::mq_deadline::{Deadline, Dir, Prio, SchedState, Tunable};
use crate::queue::{ready_completion, BlockQueue, BoxedCompletion};
use crate::sg::SgRequest;
use crate::stats::{Accounting, Operation, Transfer};
use crate::{BlockCompletion, BlockError, BlockOp, BlockRequest, QosHint};

const PAGE: usize = 4096;
/// Linux `BLK_MAX_REQUEST_COUNT`: plugged requests before a flush.
pub const PLUG_MAX_REQUESTS: usize = 32;
/// Linux `BLK_PLUG_FLUSH_SIZE`: a plugged request this large flushes.
pub const PLUG_FLUSH_BYTES: u64 = 128 * 1024;
/// Linux `BLK_MQ_BUDGET_DELAY`: milliseconds until a scheduler that holds
/// requests back is asked again.
const RERUN_MS: u64 = 3;
/// Requests one [`Stage::kick`] dispatches before it leaves the rest to
/// `kblockd`. Linux goes by the time (`blk_mq_do_dispatch_sched`).
const RUN_MAX: usize = 256;
/// Requests woken by their drivers that a stage keeps in mind one by one.
const WOKEN_MAX: usize = 256;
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
    /// `bio->bi_ioprio`.
    ioprio: u16,
    user_tag: u64,
    /// The payload in LBA order (one piece unless merged).
    /// Shared memory, like the whole [`Entry`]: see [`Req::one_piece`].
    pieces: Vec<Piece>,
    /// Never merged with (`REQ_NOMERGE`: a split child, a FUA write).
    nomerge: bool,
}

impl Req {
    /// [`Self::pieces`] of a request that is not merged.
    fn one_piece(piece: Piece) -> Vec<Piece> {
        with_shared_alloc(|| alloc::vec![piece])
    }

    fn bytes(&self) -> usize {
        self.pieces.iter().map(|p| p.bytes).sum()
    }

    fn data(&self) -> bool {
        matches!(self.op, BlockOp::Read | BlockOp::Write { .. })
    }

    /// `rq_data_dir`.
    fn dir(&self) -> Dir {
        match self.op {
            BlockOp::Read => Dir::Read,
            _ => Dir::Write,
        }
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
    // Dropped by whoever lets go of the list last.
    let mut keep = with_shared_alloc(|| Vec::with_capacity(req.pieces.len()));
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
        Ok(list) => list.with_owner(with_shared_alloc(|| Box::new(keep))),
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

/// A scheduler tag (`rq->internal_tag`): room in the scheduler, given back
/// when the request is done.
struct SchedTag {
    /// The [`StageState::epoch`] it belongs to.
    epoch: u64,
    hctx: usize,
    num: u32,
    prio: Prio,
}

/// A request in the scheduler.
struct SchedReq {
    entry: Arc<Entry>,
    tag: SchedTag,
}

/// One tag of a hardware queue, returned (and the queue kicked) on drop.
struct Tag {
    knobs: Arc<QueueKnobs>,
    hctx: usize,
    /// The tag's number in its hardware queue (`rq->tag`).
    num: u32,
    /// The request came through the scheduler.
    sched: Option<SchedTag>,
    /// Dispatch what waits once the tag is back.
    kick: bool,
}

impl Tag {
    /// Return the tag from within a dispatch, which goes on by itself.
    fn put(mut self) {
        self.kick = false;
    }
}

impl Drop for Tag {
    fn drop(&mut self) {
        let knobs = self.knobs.clone();
        knobs.stage.release(self, &knobs);
    }
}

/// A request at the device: its completion, tag and accounting. Whoever
/// sees it done takes the tag out and returns it, last: that may dispatch the
/// next request.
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

// ── requests in the stage ────────────────────────────────────────

/// The wakers of an entry's parts; also the waker its in-flight request is
/// polled with, so the device's completion wakes every part (per the
/// queue's `rq_affinity`, toward the CPU the request was submitted on).
struct WakeList {
    wakers: IrqSafeSpinLock<Vec<Option<Waker>>>,
    /// The driver has woken this since the request was last polled.
    woken: AtomicBool,
    /// The driver wakes this at every poll.
    restless: AtomicBool,
    /// [`Entry::drive`] has the request, and looks at `woken` afterwards.
    driven: AtomicBool,
    /// Hardware queue and tag of the request at the device.
    slot: AtomicU64,
    /// The CPU the entry's request was submitted on (a merged submission
    /// completes with the request it joined).
    cpu: u32,
    knobs: Arc<QueueKnobs>,
}

impl WakeList {
    fn set(&self, idx: usize, waker: Option<&Waker>) {
        // Clone the incoming waker and pre-grow the list outside the
        // lock: neither an allocation nor the replaced waker's drop
        // (a possible free) may run under `wakers`, whose wake path
        // reaches the scheduler and the allocator. The grow path
        // re-checks under the lock; a racing `set` that grew first
        // just leaves the spare buffer to drop here, unlocked.
        let mut incoming = waker.cloned();
        let spare = {
            let w = self.wakers.lock();
            if w.len() > idx {
                None
            } else {
                Some(w.capacity())
            }
        };
        if let Some(capacity) = spare {
            if capacity > idx {
                // Capacity suffices; only the length needs extending,
                // which allocates nothing.
                let mut w = self.wakers.lock();
                if w.len() <= idx {
                    w.resize(idx + 1, None);
                }
            } else {
                let mut grown: Vec<Option<Waker>> =
                    with_shared_alloc(|| Vec::with_capacity(idx + 1));
                let mut w = self.wakers.lock();
                if w.len() <= idx {
                    if w.capacity() > idx {
                        w.resize(idx + 1, None);
                    } else {
                        grown.append(&mut w);
                        grown.resize(idx + 1, None);
                        // Swap, not assign: the old buffer leaves in
                        // `grown` and drops after the guard (reverse
                        // declaration order), so its free also runs
                        // unlocked.
                        core::mem::swap(&mut *w, &mut grown);
                    }
                }
            }
        }
        let old = {
            let mut w = self.wakers.lock();
            match (&w[idx], &incoming) {
                (Some(old), Some(new)) if old.will_wake(new) => None,
                _ => core::mem::replace(&mut w[idx], incoming.take()),
            }
        };
        // Replaced (or redundant) wakers drop unlocked.
        drop(old);
        drop(incoming);
    }

    /// Wake every part per `rq_affinity`, but for `but`, whose task is here.
    /// Returns whether any waits.
    ///
    /// The wakers are snapshot-cloned under the lock and woken after
    /// dropping it: `complete_wake` reaches the scheduler (and, on
    /// the `wake_on` path, an IPI), which may allocate — none of
    /// that nests inside `wakers`. The snapshot buffer is sized
    /// outside the lock so cloning into it allocates nothing under
    /// it either; a list that grew in between retries with a bigger
    /// buffer. Registered originals stay in the list, so dropping
    /// the clones after the wakes is refcount-only.
    fn wake_parts(&self, but: Option<usize>) -> bool {
        let mut snapshot: Vec<Waker> = Vec::new();
        loop {
            let len = self.wakers.lock().len();
            if snapshot.capacity() < len {
                snapshot = Vec::with_capacity(len);
            }
            let wakers = self.wakers.lock();
            if wakers.len() > snapshot.capacity() {
                continue;
            }
            snapshot.extend(
                wakers
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| Some(*i) != but)
                    .filter_map(|(_, w)| w.clone()),
            );
            break;
        }
        let any = !snapshot.is_empty();
        for waker in &snapshot {
            complete_wake(waker, &self.knobs, self.cpu);
        }
        any
    }

    /// The device completed the request, or can take it now. Often in an
    /// interrupt.
    fn complete(&self) {
        let news = !self.woken.swap(true, Ordering::SeqCst);
        if !self.driven.load(Ordering::SeqCst) {
            self.look_soon(news);
        }
    }

    /// Have the request polled: it was woken, for the first time if `news`.
    fn look_soon(&self, news: bool) {
        let stage = &self.knobs.stage;
        let restless = self.restless.load(Ordering::SeqCst);
        if restless {
            stage.restless.store(true, Ordering::SeqCst);
        } else if news {
            stage.note_woken(self.slot.load(Ordering::Relaxed));
        }
        let watched = self.wake_parts(None);
        // Until it is polled the driver keeps what the request holds there,
        // which another may wait for, in the stage or in the driver.
        match (stage.backlog.load(Ordering::SeqCst), restless) {
            (true, true) => stage.poll_soon(),
            (true, false) => stage.kick_soon(),
            (false, false) if !watched => stage.kick_soon(),
            // The submitter looks, or nobody is in need of it: make sure in a
            // while.
            (false, _) => stage.kick_later(),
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
    /// At the device; `None` while a part or the stage is polling it.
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
    /// First 512-byte sector of the registration on the disk.
    start_sector: u64,
    /// Not a read: a flush waits for it.
    writes: bool,
    /// A flush waits for it: it goes before all others.
    urgent: AtomicBool,
    st: IrqSafeSpinLock<EntryState>,
    wake: Arc<WakeList>,
}

impl Entry {
    fn new(path: &Path<'_>, hctx: usize, req: Req) -> Arc<Self> {
        let user_tag = req.user_tag;
        // Shared: a task of any protection domain submits it, and the block
        // workers and the device's completion go through it.
        with_shared_alloc(|| {
            Arc::new(Self {
                hctx,
                key: path.key,
                inner: path.inner.clone(),
                accounting: path.accounting.clone(),
                knobs: path.knobs.clone(),
                lbs: path.lbs(),
                start_sector: path.start_sector,
                writes: req.dir() == Dir::Write,
                urgent: AtomicBool::new(false),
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
                    woken: AtomicBool::new(false),
                    restless: AtomicBool::new(false),
                    driven: AtomicBool::new(false),
                    slot: AtomicU64::new(0),
                    cpu: narf_lib::percpu::current_cpu() as u32,
                    knobs: path.knobs.clone(),
                }),
            })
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

    /// What the scheduler goes by: class, direction and first sector of the
    /// queued request.
    fn order(&self) -> Option<(Prio, Dir, u64)> {
        match &self.st.lock().phase {
            Phase::Queued(r) => Some((
                Prio::of(r.ioprio),
                r.dir(),
                self.start_sector + r.lba * u64::from((self.lbs / 512).max(1)),
            )),
            _ => None,
        }
    }

    /// Merge `new` into this queued request if it may (`blk_try_merge` +
    /// `ll_back_merge_fn` / `ll_front_merge_fn`). Returns the part index and
    /// whether `new` went in front.
    fn try_merge(&self, new: &Req, key: u64) -> Option<(usize, bool)> {
        if self.key != key || new.nomerge || !new.data() || !self.inner.supports_sg() {
            return None;
        }
        let mut st = self.st.lock();
        let Phase::Queued(req) = &mut st.phase else {
            return None;
        };
        if req.nomerge || req.op != new.op || req.ioprio != new.ioprio {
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
        // Shared, as in `Self::new`.
        with_shared_alloc(|| {
            if back {
                req.pieces.extend(new.pieces.iter().cloned());
            } else {
                let mut pieces = new.pieces.clone();
                pieces.append(&mut req.pieces);
                req.pieces = pieces;
            }
        });
        if !back {
            req.lba = new.lba;
        }
        req.blocks = blocks;
        let idx = st.parts.len();
        let part = Part {
            user_tag: new.user_tag,
            alive: true,
            done: false,
        };
        // Shared, as in `Self::new`.
        with_shared_alloc(|| st.parts.push(part));
        Some((idx, !back))
    }

    /// Send this entry's request to the device with `tag`, which comes back
    /// if the request is over already.
    fn dispatch(&self, tag: Tag) -> Option<Tag> {
        // Whoever finds the tag free issues the request, and others poll and
        // drop it: what the driver allocates for it is shared.
        let _shared = SharedAllocScope::enter();
        let req = {
            let mut st = self.st.lock();
            if !st.parts.iter().any(|p| p.alive) {
                // Every submitter went away while it waited.
                let done = Phase::Done {
                    tag: 0,
                    result: Err(BlockError::Cancelled),
                };
                let req = core::mem::replace(&mut st.phase, done);
                drop(st);
                // Its buffers may go with it.
                drop(req);
                self.knobs.stage.wake_flush_waiters();
                return Some(tag);
            }
            match core::mem::replace(&mut st.phase, Phase::Dispatching) {
                Phase::Queued(req) => req,
                other => {
                    st.phase = other;
                    return Some(tag);
                }
            }
        };
        let op: Operation = req.op.into();
        let io = self.accounting.start_request(op, req.bytes() as u64);
        let inflight = Inflight::start(&self.inner, req, tag, io, &self.knobs);
        let over = self.drive(inflight, None);
        self.wake.wake_parts(None);
        // A flush sequenced behind this entry may now go out.
        self.knobs.stage.wake_flush_waiters();
        over
    }

    /// Poll the request at the device, new or taken out of
    /// [`Phase::Running`], for part `by` if for one. If it is over, its tag
    /// comes back.
    fn drive(&self, mut inflight: Inflight, by: Option<usize>) -> Option<Tag> {
        let _shared = SharedAllocScope::enter();
        let waker = Waker::from(self.wake.clone());
        // Once more if it is woken while it is out here, where nobody else can
        // poll it, unless that is what it always does.
        for again in [!self.wake.restless.load(Ordering::SeqCst), false] {
            self.wake.driven.store(true, Ordering::SeqCst);
            self.wake.woken.store(false, Ordering::SeqCst);
            if let Poll::Ready(c) = inflight.poll_done(&mut Context::from_waker(&waker)) {
                let tag = inflight.tag.take();
                drop(inflight);
                self.st.lock().phase = Phase::Done {
                    tag: c.tag,
                    result: c.result,
                };
                self.wake.wake_parts(by);
                return tag;
            }
            let mut st = self.st.lock();
            if st.parts.iter().all(|p| !p.alive || p.done) {
                // Every submitter went away meanwhile: cancel it.
                st.phase = Phase::Done {
                    tag: 0,
                    result: Err(BlockError::Cancelled),
                };
                drop(st);
                return inflight.tag.take();
            }
            st.phase = Phase::Running(Some(inflight));
            // Whoever wakes it from here on sees to it.
            self.wake.driven.store(false, Ordering::SeqCst);
            if !self.wake.woken.load(Ordering::SeqCst) {
                return None;
            }
            if !again {
                break;
            }
            let Phase::Running(slot) = &mut st.phase else {
                return None;
            };
            inflight = slot.take()?;
        }
        // It asks for another poll at every one. It gets them from those who
        // wait for it, in their own time.
        self.wake.restless.store(true, Ordering::SeqCst);
        self.wake.look_soon(true);
        None
    }

    /// Poll the request if it is at the device and nobody else does.
    fn reap(&self) -> Option<Tag> {
        let inflight = match &mut self.st.lock().phase {
            Phase::Running(slot) => slot.take()?,
            _ => return None,
        };
        self.drive(inflight, None)
    }
}

/// The future of one submission.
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
                    // Another one is polling it and will wake us.
                    let Some(inflight) = slot.take() else {
                        return Poll::Pending;
                    };
                    drop(st);
                    let Some(tag) = entry.drive(inflight, Some(this.idx)) else {
                        return Poll::Pending;
                    };
                    drop(tag);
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
        let _shared = SharedAllocScope::enter();
        drop(running);
    }
}

// ── the stage ────────────────────────────────────────────────────

/// Numbered tags (`struct blk_mq_tags`).
#[derive(Default)]
struct Tags {
    /// Tags in use.
    busy: u32,
    /// Which tags are in use, bit `n` for tag `n` (`bitmap_tags`).
    words: TcbVec<u64>,
}

impl Tags {
    /// The lowest free tag.
    fn lowest(&self) -> u32 {
        let full = self.words.iter().take_while(|w| **w == u64::MAX).count();
        let bit = self.words.get(full).map_or(0, |w| w.trailing_ones());
        full as u32 * 64 + bit
    }

    /// Take the lowest free tag. Only called below the limit in use, so the
    /// number is below it too.
    fn take(&mut self) -> u32 {
        let num = self.lowest();
        let word = num as usize / 64;
        if self.words.len() <= word {
            self.words.resize(word + 1, 0);
        }
        self.words[word] |= 1 << (num % 64);
        self.busy += 1;
        num
    }

    /// Return tag `num`.
    fn put(&mut self, num: u32) {
        if let Some(w) = self.words.get_mut(num as usize / 64) {
            *w &= !(1 << (num % 64));
        }
        self.busy = self.busy.saturating_sub(1);
    }
}

#[derive(Default)]
struct Hctx {
    /// The device's.
    tags: Tags,
    /// The scheduler's, if there is one.
    sched_tags: Tags,
    /// Requests waiting for a tag, the scheduler's if there is one, oldest
    /// first.
    waiting: TcbDeque<Arc<Entry>>,
    /// The requests at the device, by tag (`tags->rqs`).
    running: TcbVec<Option<Arc<Entry>>>,
}

impl Hctx {
    /// Take a tag of the device for `entry` in this hardware queue, `hctx`.
    fn start(&mut self, hctx: usize, entry: &Arc<Entry>) -> u32 {
        let num = self.tags.take();
        let at = num as usize;
        if self.running.len() <= at {
            self.running.resize(at + 1, None);
        }
        self.running[at] = Some(entry.clone());
        let slot = ((hctx as u64) << 32) | u64::from(num);
        entry.wake.slot.store(slot, Ordering::Relaxed);
        num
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
    /// Scheduler tags in use, and which.
    pub sched_busy: u32,
    pub sched_bitmap: Vec<u64>,
}

/// One task's plug.
struct PlugList {
    task: u64,
    depth: u32,
    entries: TcbVec<Arc<Entry>>,
}

#[derive(Default)]
struct StageState {
    hctx: TcbVec<Hctx>,
    plugs: TcbVec<PlugList>,
    /// Flushes waiting for the stage to drain ahead of them.
    flush_waiters: TcbChunks<Waker>,
    /// `q->elevator`: mq-deadline, or none.
    sched: Option<Box<Deadline<SchedReq>>>,
    /// Counts the changes of `sched`. A tag of an earlier one is void.
    epoch: u64,
}

/// A request to send to the device: its hardware queue and tag there, and
/// its scheduler tag.
type Picked = (Arc<Entry>, usize, u32, Option<SchedTag>);

impl StageState {
    /// The request to go to the device next: one that waits on `hctx`, or
    /// with `all` on any hardware queue; with a scheduler the one it chooses.
    fn pick(&mut self, hctx: usize, all: bool, knobs: &QueueKnobs) -> Option<Picked> {
        let others = if all { self.hctx.len() } else { 0 };
        let mut queues = core::iter::once(hctx).chain(0..others);
        if self.sched.is_some() {
            let now = narf_time::monotonic_ns() / 1_000_000;
            queues.for_each(|i| self.admit(i, knobs, now));
            self.pick_scheduled(hctx, now, knobs.queue_depth().max(1))
        } else {
            let limit = knobs.nr_requests().max(1);
            queues.find_map(|i| self.pick_fifo(i, limit))
        }
    }

    /// The longest waiting request of `hctx`, if there is a tag for it.
    fn pick_fifo(&mut self, hctx: usize, limit: u32) -> Option<Picked> {
        let h = self.hctx.get_mut(hctx)?;
        if h.tags.busy >= limit {
            return None;
        }
        let entry = h.waiting.pop_front()?;
        let num = h.start(hctx, &entry);
        Some((entry, hctx, num, None))
    }

    /// Move requests of `hctx` that wait for a scheduler tag into the
    /// scheduler (`blk_mq_get_tag` for `__blk_mq_alloc_requests`,
    /// `dd_insert_request`).
    fn admit(&mut self, hctx: usize, knobs: &QueueKnobs, now: u64) {
        let (Some(sched), Some(h)) = (self.sched.as_mut(), self.hctx.get_mut(hctx)) else {
            return;
        };
        let limit = knobs.nr_requests().max(1);
        // `dd_limit_depth`: of the writes, only so many.
        let writes = limit.min(sched.tunable(Tunable::AsyncDepth, limit).max(1) as u32);
        let mut at = 0;
        while h.sched_tags.busy < limit {
            let Some(entry) = h.waiting.get(at) else {
                return;
            };
            let Some((prio, dir, sector)) = entry.order() else {
                let mut index = 0;
                h.waiting.retain(|_| {
                    let keep = index != at;
                    index += 1;
                    keep
                });
                continue;
            };
            let urgent = entry.urgent.load(Ordering::Relaxed);
            let below = if dir == Dir::Read || urgent {
                limit
            } else {
                writes
            };
            if h.sched_tags.lowest() >= below {
                at += 1;
                continue;
            }
            let entry = {
                let mut taken = None;
                let mut index = 0;
                let mut kept = TcbDeque::new();
                while let Some(waiting) = h.waiting.pop_front() {
                    if index == at {
                        taken = Some(waiting);
                    } else {
                        kept.push_back(waiting);
                    }
                    index += 1;
                }
                h.waiting = kept;
                taken
            };
            if let Some(entry) = entry {
                let tag = SchedTag {
                    epoch: self.epoch,
                    hctx,
                    num: h.sched_tags.take(),
                    prio,
                };
                let req = SchedReq { entry, tag };
                if urgent {
                    sched.insert_head(req, prio);
                } else {
                    sched.insert(req, prio, dir, sector, now);
                }
            }
        }
    }

    /// A hardware queue where the device has a tag left, of `limit`; `hctx`
    /// first.
    fn free_tag(&self, hctx: usize, limit: u32) -> Option<usize> {
        core::iter::once(hctx)
            .chain(0..self.hctx.len())
            .find(|i| self.hctx.get(*i).is_some_and(|h| h.tags.busy < limit))
    }

    /// The scheduler's choice, if the device has a tag for it.
    fn pick_scheduled(&mut self, hctx: usize, now: u64, limit: u32) -> Option<Picked> {
        let free = self.free_tag(hctx, limit)?;
        let SchedReq { entry, tag } = self.sched.as_mut()?.dispatch(now)?;
        let num = self.hctx[free].start(free, &entry);
        Some((entry, free, num, Some(tag)))
    }

    /// Whether requests wait for a tag or in the scheduler.
    fn backlog(&self) -> bool {
        self.sched.as_ref().is_some_and(|s| !s.is_empty())
            || self.hctx.iter().any(|h| !h.waiting.is_empty())
    }

    /// The scheduler holds requests though the device has tags left: a class
    /// waits for a higher one.
    fn held_back(&self, limit: u32) -> bool {
        self.sched.as_ref().is_some_and(|s| !s.is_empty()) && self.free_tag(0, limit).is_some()
    }

    /// A request that came through the scheduler is done.
    fn put_sched_tag(&mut self, tag: SchedTag) {
        if tag.epoch != self.epoch {
            return;
        }
        if let Some(sched) = self.sched.as_mut() {
            sched.completed(tag.prio);
        }
        if let Some(h) = self.hctx.get_mut(tag.hctx) {
            h.sched_tags.put(tag.num);
        }
    }
}

// ── kblockd ──────────────────────────────────────────────────────

/// Linux `kblockd_workqueue`; made with the first request.
static KBLOCKD: OnceLock<&'static Workqueue> = OnceLock::new();
/// The one [`POLL`] runs on: any CPU, beside other tasks and not before them,
/// and one at a time, as it queues itself while it runs.
static KBLOCKD_POLL: OnceLock<&'static Workqueue> = OnceLock::new();
/// `blk_mq_run_work_fn`, for the disks whose [`Stage::run`] is set. One for
/// each CPU, so that one that is slow to run its own holds up no other.
///
/// Built-in domain scoping (#4011 S4): the kblockd works declare
/// DRIVER_1 ("block"). The audit: a run picks requests off the
/// stage's FRAME-heap queues and polls the driver's completion
/// future once per dispatch — built-in NVMe/SCSI/virtio-blk/NBD
/// queues, no module `BlockQueue` in tree — touching the driver's
/// own MMIO and DMA rings (coherent buffers are not CPU-domain
/// tagged) and the request payload pages the submitter handed over.
/// Completions wake submitters; they do not poll them inline.
/// Layered queues nest their own scope where they have one
/// (dm-crypt enters KEYS inside this scope). What a driver allocates
/// for a request, in its `submit` or a later poll, is shared
/// ([`Entry::dispatch`], [`Entry::drive`]). No foreign tagged
/// heap, private slot or confined BPF window is on the path; a
/// poll returns `Pending` rather than sleeping, so the scope's
/// preemption pin spans one bounded dispatch pass (`RUN_MAX`).
static RUN: [WorkStruct; MAX_CPUS] =
    [const { WorkStruct::new_in_domain(WorkFn::Sync(run_queues), DomainId::DRIVER_1) }; MAX_CPUS];
/// The same, later (`blk_mq_delay_run_hw_queues`), for those whose
/// [`Stage::later`] is set, and with their restless requests.
static RERUN: DelayedWork =
    DelayedWork::new_in_domain(WorkFn::Sync(rerun_queues), false, DomainId::DRIVER_1);
/// For the disks with [`Stage::restless`] requests. One for all, since it is
/// queued again and again while there are any.
static POLL: WorkStruct = WorkStruct::new_in_domain(WorkFn::Sync(poll_queues), DomainId::DRIVER_1);
/// The disks that had a request. Fixed storage, never a heap
/// buffer: a stage is listed from the submit path (syscall, or a
/// layered queue in KEYS) and walked by the DRIVER_1 kblockd work,
/// so a buffer grown by the submitter would sit in its keyed slab
/// for kblockd to fault on (the shared-allocation sweep). Past
/// the cap a stage is not listed and its kicks find no work —
/// the cap is far past any machine's disk count.
pub const MAX_STAGES: usize = 256;
static STAGES: IrqSafeSpinLock<[Option<Weak<QueueKnobs>>; MAX_STAGES]> =
    IrqSafeSpinLock::new([const { None }; MAX_STAGES]);

fn run_queues(_: WorkRef) {
    for_stages(false, |stage| &stage.run);
}

fn rerun_queues(_: WorkRef) {
    for_stages(true, |stage| &stage.later);
}

fn poll_queues(_: WorkRef) {
    for_stages(true, |stage| &stage.restless);
}

/// Kick the stages that have `flag` set, and clear it. With `restless` their
/// restless requests are polled.
fn for_stages(restless: bool, flag: fn(&Stage) -> &AtomicBool) {
    let mut disks = Vec::new();
    {
        let mut stages = STAGES.lock();
        for slot in stages.iter_mut() {
            match slot.as_ref().and_then(Weak::upgrade) {
                Some(disk) => disks.push(disk),
                None => *slot = None,
            }
        }
    }
    for knobs in disks {
        if flag(&knobs.stage).swap(false, Ordering::SeqCst) {
            knobs.stage.run_queue(0, true, restless, &knobs);
        }
    }
}

/// Take back the work this CPU has queued, which a test that drops the
/// workers would leave pending for good.
pub(crate) fn __cancel_work_for_test() {
    workqueue::cancel_work_sync_blocking(&RUN[narf_lib::percpu::current_cpu()]);
    workqueue::cancel_delayed_work_sync_blocking(&RERUN);
    workqueue::cancel_work_sync_blocking(&POLL);
}

/// Per-disk software stage. Lives in the disk's [`QueueKnobs`].
pub(crate) struct Stage {
    st: IrqSafeSpinLock<StageState>,
    /// Flushes waiting on the stage, so a dispatch with none waiting
    /// need not take the lock to wake nobody.
    flush_waiting: AtomicUsize,
    /// Requests wait here. Set with the lock held, before a kick.
    backlog: AtomicBool,
    /// A driver has woken a request ([`WakeList::woken`]).
    woken: AtomicBool,
    /// Which ones ([`WakeList::slot`]). When it is full the others are looked
    /// for: this is filled in interrupts, and never grows.
    woken_slots: IrqSafeSpinLock<TcbVec<u64>>,
    /// Requests at the device are to be polled again and again
    /// ([`WakeList::restless`]).
    restless: AtomicBool,
    /// [`run_queues`] is to kick this one.
    run: AtomicBool,
    /// [`rerun_queues`] is to.
    later: AtomicBool,
    /// This one is in [`STAGES`].
    listed: AtomicBool,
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
                hctx: TcbVec::new(),
                plugs: TcbVec::new(),
                flush_waiters: TcbChunks::new(),
                sched: None,
                epoch: 0,
            }),
            flush_waiting: AtomicUsize::new(0),
            backlog: AtomicBool::new(false),
            woken: AtomicBool::new(false),
            woken_slots: IrqSafeSpinLock::new(TcbVec::new()),
            restless: AtomicBool::new(false),
            run: AtomicBool::new(false),
            later: AtomicBool::new(false),
            listed: AtomicBool::new(false),
        }
    }

    /// Have [`run_queues`] know this stage, `knobs`'s.
    fn list(&self, knobs: &Arc<QueueKnobs>) {
        if self.listed.load(Ordering::Acquire) {
            return;
        }
        let _ = KBLOCKD.get_or_init(|| {
            workqueue::alloc_workqueue(
                "kblockd",
                workqueue::WQ_MEM_RECLAIM | workqueue::WQ_HIGHPRI,
                0,
            )
        });
        let _ = KBLOCKD_POLL.get_or_init(|| {
            workqueue::alloc_ordered_workqueue("kblockd_poll", workqueue::WQ_MEM_RECLAIM)
        });
        self.woken_slots.lock().reserve(WOKEN_MAX);
        let mut stages = STAGES.lock();
        if !self.listed.load(Ordering::Acquire) {
            for slot in stages.iter_mut() {
                if slot.as_ref().is_some_and(|w| w.strong_count() == 0) {
                    *slot = None;
                }
            }
            if let Some(slot) = stages.iter_mut().find(|slot| slot.is_none()) {
                *slot = Some(Arc::downgrade(knobs));
                self.listed.store(true, Ordering::Release);
            }
        }
    }

    /// A driver has woken the request in `slot`. The next kick sees it. Often
    /// in an interrupt.
    fn note_woken(&self, slot: u64) {
        let mut slots = self.woken_slots.lock();
        if slots.len() < slots.capacity().min(WOKEN_MAX) {
            slots.push(slot);
        }
        drop(slots);
        self.woken.store(true, Ordering::SeqCst);
    }

    /// Have the restless requests polled, and kick this stage.
    fn poll_soon(&self) {
        if let Some(wq) = KBLOCKD_POLL.get() {
            // SAFETY: the work is a static.
            unsafe { workqueue::queue_work(wq, &POLL) };
        }
    }

    /// Have `kblockd` kick this stage.
    fn kick_soon(&self) {
        self.run.store(true, Ordering::SeqCst);
        if let Some(wq) = KBLOCKD.get() {
            let work = &RUN[narf_lib::percpu::current_cpu()];
            // SAFETY: the work is a static.
            unsafe { workqueue::queue_work(wq, work) };
        }
    }

    /// Kick this stage again in [`RERUN_MS`].
    fn kick_later(&self) {
        self.later.store(true, Ordering::SeqCst);
        if let Some(wq) = KBLOCKD.get() {
            let delay = narf_time::timer::msecs_to_jiffies(RERUN_MS);
            // SAFETY: the delayed work is a static.
            unsafe { workqueue::queue_delayed_work(wq, &RERUN, delay) };
        }
    }

    /// Tags in use on each hardware queue, and requests waiting for one.
    pub(crate) fn snapshot(&self) -> Vec<(u32, usize)> {
        self.st
            .lock()
            .hctx
            .iter()
            .map(|h| (h.tags.busy, h.waiting.len()))
            .collect()
    }

    /// Each hardware queue's tags (none before the first request).
    pub(crate) fn hctx_tags(&self) -> Vec<HctxTags> {
        self.st
            .lock()
            .hctx
            .iter()
            .map(|h| HctxTags {
                busy: h.tags.busy,
                bitmap: h.tags.words.iter().copied().collect(),
                waiting: h.waiting.len(),
                sched_busy: h.sched_tags.busy,
                sched_bitmap: h.sched_tags.words.iter().copied().collect(),
            })
            .collect()
    }

    /// Whether the disk has an I/O scheduler, by its state then.
    pub(crate) fn sched_state(&self) -> Option<SchedState> {
        self.st.lock().sched.as_ref().map(|s| s.state())
    }

    /// A setting of the scheduler, if there is one.
    pub(crate) fn tunable(&self, which: Tunable, nr_requests: u32) -> Option<i32> {
        let st = self.st.lock();
        st.sched.as_ref().map(|s| s.tunable(which, nr_requests))
    }

    /// Change it. False without a scheduler.
    pub(crate) fn set_tunable(&self, which: Tunable, value: i32, knobs: &QueueKnobs) -> bool {
        let set = match self.st.lock().sched.as_mut() {
            Some(sched) => {
                sched.set_tunable(which, value);
                true
            }
            None => false,
        };
        // More room for writes, perhaps.
        self.kick_all(knobs);
        set
    }

    /// Have `set` change `nr_requests` while the scheduler stays the one it
    /// is. `set` tells whether it did.
    pub(crate) fn update_depth<E>(&self, set: impl FnOnce() -> Result<bool, E>) -> Result<(), E> {
        let mut st = self.st.lock();
        if set()? {
            if let Some(sched) = st.sched.as_mut() {
                sched.depth_updated();
            }
        }
        Ok(())
    }

    /// `elevator_switch`, `elevator_disable`: give the disk mq-deadline, or
    /// take it away. Linux freezes the queue for it, that is waits for every
    /// request to finish. Here the ones at the device stay there and the queued
    /// ones move over. `changed` runs under the
    /// stage's lock.
    pub(crate) fn set_scheduler(&self, on: bool, knobs: &QueueKnobs, changed: impl FnOnce()) {
        let new = on.then(|| shared_box(Deadline::new()));
        {
            let mut st = self.st.lock();
            if st.sched.is_some() == on {
                return;
            }
            let old = core::mem::replace(&mut st.sched, new);
            st.epoch += 1;
            for h in &mut st.hctx {
                h.sched_tags = Tags::default();
            }
            changed();
            for req in old
                .map_or_else(Vec::new, |old| old.into_requests())
                .into_iter()
                .rev()
            {
                // Ahead of those that had no scheduler tag yet.
                self.backlog.store(true, Ordering::SeqCst);
                if let Some(h) = st.hctx.get_mut(req.entry.hctx) {
                    h.waiting.push_front(req.entry);
                }
            }
        }
        self.kick_all(knobs);
    }

    /// Return `tag`, and the request's scheduler tag, and dispatch what waits
    /// for them.
    fn release(&self, tag: &mut Tag, knobs: &QueueKnobs) {
        let sched = tag.sched.take();
        let also = sched.as_ref().map(|t| t.hctx).filter(|h| *h != tag.hctx);
        let entry = {
            let mut st = self.st.lock();
            let entry = st.hctx.get_mut(tag.hctx).and_then(|h| {
                h.tags.put(tag.num);
                h.running.get_mut(tag.num as usize)?.take()
            });
            if let Some(sched) = sched {
                st.put_sched_tag(sched);
            }
            entry
        };
        // Perhaps the last reference, and to the knobs: not under their lock.
        drop(entry);
        // One that comes to wait after this finds the tag itself.
        if !tag.kick || !self.backlog.load(Ordering::SeqCst) {
            return;
        }
        self.kick(tag.hctx, knobs);
        if let Some(hctx) = also {
            self.kick(hctx, knobs);
        }
    }

    /// Poll the requests that their drivers have woken, though their
    /// submitters have not looked, and with `restless` once also those that
    /// their drivers always wake. Returns whether any gave its tag back.
    fn reap(&self, restless: bool) -> bool {
        let mut woken: Vec<Arc<Entry>> = Vec::new();
        let all = |e: &&Arc<Entry>| {
            if e.wake.restless.load(Ordering::SeqCst) {
                restless
            } else {
                e.wake.woken.load(Ordering::SeqCst)
            }
        };
        if self.woken.swap(false, Ordering::SeqCst) || restless {
            // Copied and emptied, not taken: `note_woken`, in interrupts, only
            // fills what room the buffer has.
            let mut slots: Vec<u64> = Vec::with_capacity(WOKEN_MAX);
            let full = {
                let mut noted = self.woken_slots.lock();
                let full = noted.len() >= noted.capacity().min(WOKEN_MAX);
                if !full {
                    slots.extend_from_slice(noted.as_slice());
                }
                noted.clear();
                full
            };
            let st = self.st.lock();
            if restless || full {
                let running = st.hctx.iter().flat_map(|h| h.running.iter().flatten());
                woken.extend(running.filter(all).cloned());
            } else {
                let entry = |slot: &u64| {
                    let hctx = st.hctx.get((slot >> 32) as usize)?;
                    hctx.running.get(*slot as u32 as usize)?.as_ref()
                };
                woken.extend(slots.iter().filter_map(entry).filter(all).cloned());
            }
        }
        let mut any = false;
        for tag in woken.iter().filter_map(|e| e.reap()) {
            tag.put();
            any = true;
        }
        any
    }

    /// `blk_mq_run_hw_queue`: dispatch waiting requests of `hctx` while it
    /// has free tags; with a scheduler, those it chooses while any hardware
    /// queue has.
    fn kick(&self, hctx: usize, knobs: &QueueKnobs) {
        self.run_queue(hctx, false, false, knobs);
    }

    /// `blk_mq_run_hw_queues`. This one polls restless requests too.
    pub(crate) fn kick_all(&self, knobs: &QueueKnobs) {
        let restless = self.restless.load(Ordering::SeqCst);
        self.run_queue(0, true, restless, knobs);
    }

    fn run_queue(&self, hctx: usize, mut all: bool, restless: bool, knobs: &QueueKnobs) {
        all |= self.reap(restless);
        let mut looked_again = false;
        for _ in 0..RUN_MAX {
            let (picked, held_back) = {
                let mut st = self.st.lock();
                let picked = st.pick(hctx, all, knobs);
                let mut held_back = false;
                if picked.is_none() && self.backlog.load(Ordering::SeqCst) {
                    self.backlog.store(st.backlog(), Ordering::SeqCst);
                    held_back = st.held_back(knobs.queue_depth().max(1));
                }
                (picked, held_back)
            };
            let Some((entry, hctx, num, sched)) = picked else {
                // Woken since: whoever did it may have found no backlog yet.
                if !self.backlog.load(Ordering::SeqCst) {
                    return;
                }
                if self.woken.load(Ordering::SeqCst) {
                    if looked_again {
                        return self.kick_soon();
                    }
                    looked_again = true;
                    all |= self.reap(false);
                    continue;
                }
                if self.restless.load(Ordering::SeqCst) {
                    self.poll_soon();
                }
                if held_back {
                    self.kick_later();
                }
                return;
            };
            let tag = Tag {
                knobs: entry.knobs.clone(),
                hctx,
                num,
                sched,
                kick: true,
            };
            if let Some(tag) = entry.dispatch(tag) {
                // Over already. Its scheduler tag may be another queue's.
                tag.put();
                all = true;
            }
        }
        self.kick_soon();
    }

    /// Move a plug's requests to their hardware queues and kick them.
    fn flush_entries(&self, entries: TcbVec<Arc<Entry>>, knobs: &QueueKnobs) {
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
            self.backlog.store(true, Ordering::SeqCst);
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
        let scheduled = {
            let mut st = self.st.lock();
            if entry.still_queued() {
                // Another submission joined it meanwhile, under this lock.
                return;
            }
            for plug in st.plugs.iter_mut() {
                plug.entries.retain(|e| !Arc::ptr_eq(e, entry));
            }
            if let Some(h) = st.hctx.get_mut(entry.hctx) {
                h.waiting.retain(|e| !Arc::ptr_eq(e, entry));
            }
            let req = st
                .sched
                .as_mut()
                .and_then(|s| s.withdraw(|r| Arc::ptr_eq(&r.entry, entry)));
            let scheduled = req.is_some();
            if let Some(req) = req {
                st.put_sched_tag(req.tag);
            }
            scheduled
        };
        // The entry will never be dispatched; a flush behind it may go.
        self.wake_flush_waiters();
        if scheduled {
            // So may one that waits for its scheduler tag.
            self.kick(entry.hctx, &entry.knobs);
        }
    }

    /// Sequence a flush behind every write now in the stage: flush every
    /// task's plug into its hardware queue, have the scheduler let the writes
    /// go before all else, kick the queues, and return the barrier that
    /// resolves once every write queued at this point has been dispatched to
    /// the driver. Requests submitted after this call are not the flush's to
    /// order and do not hold it up.
    pub(crate) fn flush_barrier(&self, knobs: &Arc<QueueKnobs>) -> FlushBarrier {
        let entries = {
            let mut st = self.st.lock();
            let mut plugged = narf_lib::tcb_arena::TcbVec::new();
            for plug in st.plugs.iter_mut() {
                plugged.append(&mut plug.entries);
            }
            for e in plugged {
                if st.hctx.len() <= e.hctx {
                    while st.hctx.len() < e.hctx + 1 {
                        st.hctx.push(Hctx::default());
                    }
                }
                st.hctx[e.hctx].waiting.push_back(e);
                self.backlog.store(true, Ordering::SeqCst);
            }
            if let Some(sched) = st.sched.as_mut() {
                sched.expedite_writes();
            }
            let queued = st.hctx.iter().flat_map(|h| &h.waiting);
            let scheduled = st.sched.iter().flat_map(|s| s.iter().map(|r| &r.entry));
            let entries: Vec<Arc<Entry>> = queued
                .chain(scheduled)
                .filter(|e| e.writes)
                .cloned()
                .collect();
            for e in &entries {
                e.urgent.store(true, Ordering::Relaxed);
            }
            entries
        };
        if self.backlog.load(Ordering::SeqCst) {
            self.kick_all(knobs);
        }
        FlushBarrier {
            knobs: knobs.clone(),
            entries: entries.into(),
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

/// A flush's place behind the stage: resolves once every write that was
/// plugged, waiting on a tag or in the scheduler when the flush was submitted
/// has been dispatched to the driver, so the flush command is submitted after
/// them all. Neither Linux nor a device promises that much: a flush covers the
/// writes completed before it was submitted, not those at the device.
pub(crate) struct FlushBarrier {
    knobs: Arc<QueueKnobs>,
    entries: TcbVec<Arc<Entry>>,
}

impl FlushBarrier {
    /// Every request ahead of the flush has left the stage.
    pub(crate) fn dispatched(&self) -> bool {
        self.entries.iter().all(|e| !e.still_queued())
    }

    /// [`Self::dispatched`], waited for on this CPU (the synchronous
    /// flush): finish what the device has completed, whose tags the queued
    /// requests wait on, and tick the sleep pumps, for other tasks' sake.
    pub(crate) fn wait_sync(&self) {
        while !self.dispatched() {
            self.knobs.run_hw_queues();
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
                    entries: TcbVec::new(),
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
            ioprio: current_ioprio(),
            user_tag,
            nomerge: matches!(req.op, BlockOp::Write { fua: true }),
            pieces: Req::one_piece(Piece { payload, bytes }),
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
            ioprio: current_ioprio(),
            user_tag,
            nomerge: matches!(req.op, BlockOp::Write { fua: true }),
            pieces: Req::one_piece(Piece {
                payload: Payload::Pages {
                    cap: req.pages,
                    list,
                    offset: req.offset,
                },
                bytes,
            }),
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
                ioprio: req.ioprio,
                user_tag: req.user_tag,
                nomerge: true,
                pieces: Req::one_piece(piece.slice(at, bytes)),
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
        stage.list(knobs);
        let mut st = stage.st.lock();
        if st.hctx.len() < nr_hw {
            while st.hctx.len() < nr_hw {
                st.hctx.push(Hctx::default());
            }
            if st.hctx.len() > nr_hw {
                st.hctx.truncate(nr_hw);
            }
        }
        // 1. The task is plugged: merge with the plug's tail or join it.
        if let Some(plug) = st.plugs.iter_mut().find(|p| p.task == task) {
            if merges {
                if let Some(last) = plug.entries.last() {
                    if let Some((idx, _)) = last.try_merge(&req, self.key) {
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
                narf_lib::tcb_arena::TcbVec::new()
            };
            let entry = Entry::new(self, hctx, req);
            plug.entries.push(entry.clone());
            drop(st);
            stage.flush_entries(flushed, knobs);
            return part(entry, 0);
        }
        // 2. Merge with a request in the scheduler, or with one still waiting
        // on this hardware queue.
        if merges {
            let join = |e: &Arc<Entry>| {
                e.try_merge(&req, self.key)
                    .map(|(idx, front)| ((e.clone(), idx), front))
            };
            let lbs_sectors = u64::from(knobs.logical_block_sectors());
            let in_sched = st.sched.as_mut().and_then(|sched| {
                sched.merge(
                    Prio::of(req.ioprio),
                    req.dir(),
                    self.start_sector + req.lba * lbs_sectors,
                    u64::from(req.blocks) * lbs_sectors,
                    knobs.nomerges() == 1,
                    |r| join(&r.entry),
                )
            });
            let found = in_sched.or_else(|| {
                let waiting = &st.hctx[hctx].waiting;
                let mut last = waiting.iter().rev().take(MERGE_SCAN);
                last.find_map(|e| join(e).map(|(found, _)| found))
            });
            if let Some((entry, idx)) = found {
                drop(st);
                self.accounting.note_merge(op);
                return part(entry, idx);
            }
        }
        let entry = Entry::new(self, hctx, req);
        let scheduled = st.sched.is_some();
        let h = &mut st.hctx[hctx];
        // 3. A free tag, nobody ahead and no scheduler to ask: issue now.
        if !scheduled && h.waiting.is_empty() && h.tags.busy < knobs.nr_requests().max(1) {
            let num = h.start(hctx, &entry);
            drop(st);
            let tag = Tag {
                knobs: knobs.clone(),
                hctx,
                num,
                sched: None,
                kick: true,
            };
            drop(entry.dispatch(tag));
            return part(entry, 0);
        }
        // 4. Wait for a tag, or for the scheduler to choose it.
        h.waiting.push_back(entry.clone());
        stage.backlog.store(true, Ordering::SeqCst);
        drop(st);
        stage.kick(hctx, knobs);
        part(entry, 0)
    }
}

/// The I/O priority of the submitting task (`get_current_ioprio`), from
/// [`install_ioprio`]; the default is that of a task of nice 0.
fn current_ioprio() -> u16 {
    /// `IOPRIO_PRIO_VALUE(IOPRIO_CLASS_BE, IOPRIO_BE_NORM)`.
    const NORMAL: u16 = (2 << 13) | 4;
    IOPRIO.get().map_or(NORMAL, |of_task| of_task())
}

/// `fn() -> ioprio` of the calling task.
type IoprioLookup = fn() -> u16;

static IOPRIO: OnceLock<IoprioLookup> = OnceLock::new();

/// Install what knows the tasks' I/O priorities (`ioprio_set`).
pub fn install_ioprio(lookup: IoprioLookup) {
    let _ = IOPRIO.set(lookup);
}

/// A stage that was reaped still has room for the wakes that come next, in
/// interrupts, where it cannot grow. Without it, a wake was not noted and the
/// next kick found nothing to poll.
fn smoke_block_reap_keeps_room_for_wakes() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let stage = Stage::new();
    // As `Stage::list` does with a disk's first request.
    stage.woken_slots.lock().reserve(WOKEN_MAX);
    for round in 0..3u64 {
        stage.note_woken(round);
        if stage.woken_slots.lock().as_slice() != [round] {
            return TestResult::Fail("a wake after a reap was not noted");
        }
        stage.reap(false);
        if !stage.woken_slots.lock().is_empty() {
            return TestResult::Fail("a reap left what it had looked at");
        }
    }
    // More than there is room for: the rest are looked for.
    for slot in 0..WOKEN_MAX as u64 + 8 {
        stage.note_woken(slot);
    }
    if stage.woken_slots.lock().len() != WOKEN_MAX {
        return TestResult::Fail("the noted wakes grew past their buffer");
    }
    stage.reap(false);
    if stage.woken_slots.lock().capacity() < WOKEN_MAX {
        return TestResult::Fail("a reap gave the buffer away");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("block/queue-knobs", smoke_block_reap_keeps_room_for_wakes);

fn part(entry: Arc<Entry>, idx: usize) -> BoxedCompletion {
    Box::pin(PartFuture {
        entry,
        idx,
        finished: false,
    })
}
