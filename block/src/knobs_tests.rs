// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smokes for the request-queue knobs ([`crate::knobs`]) and the queued
//! path's software stage ([`crate::dispatch`]), against a fake disk that
//! records every request it is given and completes queued ones when told.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};
use narf_lib::tcb_arena::TcbArc;

use narf_capabilities::{Cap, Read};
use narf_io::DmaBuffer;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;

use crate::knobs::{split_discard, split_rw, Feature, QueueKnobs, Scheduler};
use crate::mq_deadline::Tunable;
use crate::queue::{BlockQueue, BoxedCancel, BoxedCompletion, BoxedResult, QueueLimits};
use crate::registry::{BlockCaps, BlockDeviceSync, BlockIoError, RegisteredBlockDevice};
use crate::topology::BlockTopology;
use crate::{
    BlockCompletion, BlockError, BlockOp, BlockRequest, CancelResult, LbaRange, QosHint, SgRequest,
};

/// What the fake device was asked to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Seen {
    Read(u64, u64),
    Write(u64, u64),
    WriteFua(u64, u64),
    Trim(u64, u64),
    Flush,
    /// A queued request: op, LBA, blocks, scatter-gather.
    Queued(BlockOp, u64, u32, bool),
    /// A queued discard: LBA, blocks.
    Discard(u64, u64),
}

/// One queued request the fake holds until the test completes it.
struct Held {
    done: AtomicBool,
    waker: IrqSafeSpinLock<Option<Waker>>,
}

impl Held {
    fn complete(&self) {
        self.done.store(true, Ordering::Release);
        let w = self.waker.lock().take();
        if let Some(w) = w {
            w.wake();
        }
    }
}

struct HeldFuture {
    /// Wake at every poll, as a queue without an interrupt does.
    restless: bool,
    /// The submitting CPU, and the polls there.
    cpu: usize,
    polls: Arc<AtomicUsize>,
    held: Arc<Held>,
    user_tag: u64,
    /// The request, until it is polled, for a queue that is `lazy`.
    unsent: Option<(Seen, Arc<Device>)>,
}

impl Future for HeldFuture {
    type Output = BlockCompletion;
    fn poll(mut self: core::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<BlockCompletion> {
        if let Some((seen, device)) = self.unsent.take() {
            device.take(seen, &self.held);
        }
        if narf_lib::percpu::current_cpu() == self.cpu {
            self.polls.fetch_add(1, Ordering::Relaxed);
        }
        *self.held.waker.lock() = Some(cx.waker().clone());
        if self.held.done.load(Ordering::Acquire) {
            return Poll::Ready(BlockCompletion {
                tag: 1,
                user_tag: self.user_tag,
                result: Ok(()),
            });
        }
        if self.restless {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }
}

/// What has come to the fake disk.
struct Device {
    seen: IrqSafeSpinLock<Vec<Seen>>,
    held: IrqSafeSpinLock<Vec<Arc<Held>>>,
}

impl Device {
    fn take(&self, seen: Seen, held: &Arc<Held>) {
        self.seen.lock().push(seen);
        self.held.lock().push(held.clone());
    }
}

/// The fake disk's submission queue.
struct FakeQueue {
    depth: u32,
    device: Arc<Device>,
    /// The frames of each scatter-gather request's payload, in order.
    frames: IrqSafeSpinLock<Vec<Vec<u64>>>,
    /// Hold queued requests until completed (else complete at once).
    hold: AtomicBool,
    /// Take a request only when its future is polled, as real drivers do.
    lazy: AtomicBool,
    restless: AtomicBool,
    /// The CPU the test runs on, and the polls of the requests' futures there.
    cpu: usize,
    polls: Arc<AtomicUsize>,
}

impl FakeQueue {
    fn new(depth: u32) -> Arc<Self> {
        Arc::new(Self {
            depth,
            device: Arc::new(Device {
                seen: IrqSafeSpinLock::new(Vec::new()),
                held: IrqSafeSpinLock::new(Vec::new()),
            }),
            frames: IrqSafeSpinLock::new(Vec::new()),
            hold: AtomicBool::new(false),
            lazy: AtomicBool::new(false),
            restless: AtomicBool::new(false),
            cpu: narf_lib::percpu::current_cpu(),
            polls: Arc::new(AtomicUsize::new(0)),
        })
    }

    fn record(&self, seen: Seen, user_tag: u64) -> BoxedCompletion {
        let held = Arc::new(Held {
            done: AtomicBool::new(!self.hold.load(Ordering::Relaxed)),
            waker: IrqSafeSpinLock::new(None),
        });
        let unsent = if self.lazy.load(Ordering::Relaxed) {
            Some((seen, self.device.clone()))
        } else {
            self.device.take(seen, &held);
            None
        };
        alloc::boxed::Box::pin(HeldFuture {
            restless: self.restless.load(Ordering::Relaxed),
            cpu: self.cpu,
            polls: self.polls.clone(),
            held,
            user_tag,
            unsent,
        })
    }

    fn seen(&self) -> Vec<Seen> {
        self.device.seen.lock().clone()
    }

    fn queued(&self) -> usize {
        self.device
            .seen
            .lock()
            .iter()
            .filter(|s| matches!(s, Seen::Queued(..)))
            .count()
    }

    fn complete(&self, i: usize) {
        let held = self.device.held.lock().get(i).cloned();
        if let Some(h) = held {
            h.complete();
        }
    }

    fn complete_all(&self) {
        let held: Vec<_> = self.device.held.lock().clone();
        for h in held {
            h.complete();
        }
    }
}

impl BlockQueue for FakeQueue {
    fn limits(&self) -> QueueLimits {
        QueueLimits {
            logical_block_size: 512,
            max_transfer_bytes: 256 * 1024,
            max_segments: 64,
            max_segment_bytes: 256 * 1024,
            dma_alignment: 4,
            queue_depth: self.depth,
            nr_queues: 1,
        }
    }
    fn submit(&self, req: BlockRequest) -> BoxedCompletion {
        self.record(
            Seen::Queued(req.op, req.lba, req.blocks, false),
            req.user_tag,
        )
    }
    fn flush(&self) -> BoxedResult {
        self.device.seen.lock().push(Seen::Flush);
        alloc::boxed::Box::pin(core::future::ready(Ok(())))
    }
    fn cancel(&self, _tag: u64) -> BoxedCancel {
        alloc::boxed::Box::pin(core::future::ready(CancelResult::Completed))
    }
    fn in_flight(&self) -> usize {
        self.device
            .held
            .lock()
            .iter()
            .filter(|h| !h.done.load(Ordering::Relaxed))
            .count()
    }
    fn submit_sg(&self, req: SgRequest) -> BoxedCompletion {
        let Some(list) = req.resolve() else {
            return crate::queue::ready_completion(req.user_tag, Err(BlockError::PermissionDenied));
        };
        let bytes = req.blocks as usize * 512;
        let first = req.offset / 4096;
        let last = (req.offset + bytes).div_ceil(4096);
        let frames = (first..last)
            .filter_map(|i| list.page(i).map(|p| p.raw()))
            .collect();
        self.frames.lock().push(frames);
        self.record(
            Seen::Queued(req.op, req.lba, req.blocks, true),
            req.user_tag,
        )
    }
    fn supports_sg(&self) -> bool {
        true
    }
    fn discard(&self, range: LbaRange) -> BoxedResult {
        let f = self.record(Seen::Discard(range.start, range.blocks), 0);
        alloc::boxed::Box::pin(async move { f.await.result })
    }
    fn supports_discard(&self) -> bool {
        true
    }
}

/// A disk with a volatile cache, native FUA, discard and a queue.
struct FakeDisk {
    q: Arc<FakeQueue>,
    topo: BlockTopology,
}

impl core::fmt::Debug for FakeDisk {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FakeDisk").finish_non_exhaustive()
    }
}

impl BlockDeviceSync for FakeDisk {
    fn lba_size(&self) -> u32 {
        512
    }
    fn capacity(&self) -> u64 {
        1 << 20
    }
    fn read(&self, lba: u64, n: u16, _out: &mut [u8]) -> Result<(), BlockIoError> {
        self.q.device.seen.lock().push(Seen::Read(lba, n.into()));
        Ok(())
    }
    fn write(&self, lba: u64, n: u16, _data: &[u8]) -> Result<(), BlockIoError> {
        self.q.device.seen.lock().push(Seen::Write(lba, n.into()));
        Ok(())
    }
    fn write_fua(&self, lba: u64, n: u16, _data: &[u8]) -> Result<(), BlockIoError> {
        self.q
            .device
            .seen
            .lock()
            .push(Seen::WriteFua(lba, n.into()));
        Ok(())
    }
    fn flush(&self) -> Result<(), BlockIoError> {
        self.q.device.seen.lock().push(Seen::Flush);
        Ok(())
    }
    fn has_real_flush(&self) -> bool {
        true
    }
    fn capabilities(&self) -> BlockCaps {
        BlockCaps {
            volatile_cache: true,
            fua: true,
        }
    }
    fn supports_trim(&self) -> bool {
        true
    }
    fn trim(&self, lba: u64, n: u64) -> Result<(), BlockIoError> {
        self.q.device.seen.lock().push(Seen::Trim(lba, n));
        Ok(())
    }
    fn topology(&self) -> BlockTopology {
        self.topo
    }
    fn queue(&self) -> Option<Arc<dyn BlockQueue>> {
        Some(self.q.clone())
    }
}

/// Everything a smoke gets: the fake's queue, the registered entry (its
/// guard is `entry.dev`) and the disk's knobs, ready.
struct Rig {
    q: Arc<FakeQueue>,
    entry: RegisteredBlockDevice,
    knobs: Arc<QueueKnobs>,
}

impl Rig {
    fn guard(&self) -> &TcbArc<dyn BlockDeviceSync> {
        &self.entry.dev
    }
    /// The guard's queued path.
    fn queue(&self) -> Option<Arc<dyn BlockQueue>> {
        self.guard().queue()
    }
    fn stat(&self, field: usize) -> u64 {
        self.entry.stats.linux_fields()[field]
    }
}

/// Register a fake disk `name` without a scheduler, run `f`, and put the
/// registry back.
fn with_disk(
    name: &'static str,
    depth: u32,
    topo: BlockTopology,
    f: impl FnOnce(&Rig) -> Result<(), &'static str>,
) -> TestResult {
    with_scheduled_disk(name, depth, topo, |rig| {
        rig.knobs.set_scheduler(Scheduler::None);
        f(rig)
    })
}

/// [`with_disk`], but with the scheduler such a disk starts with.
fn with_scheduled_disk(
    name: &'static str,
    depth: u32,
    topo: BlockTopology,
    f: impl FnOnce(&Rig) -> Result<(), &'static str>,
) -> TestResult {
    use crate::disk_policy::{DiskPolicy, __set_policy_for_test};
    crate::dispatch::__cancel_work_for_test();
    let snap = crate::registry::__snapshot_for_test();
    crate::registry::__reset_for_test();
    __set_policy_for_test(Some(DiskPolicy::All));
    let q = FakeQueue::new(depth);
    crate::registry::register_block_device(name, TcbArc::new(FakeDisk { q: q.clone(), topo }));
    let result = (|| {
        let entry = crate::registry::block_devices()
            .into_iter()
            .find(|e| e.name == name)
            .ok_or("fake disk not registered")?;
        let knobs = crate::knobs::knobs_of(name).ok_or("no knobs")?;
        if !knobs.ready() {
            return Err("knobs did not take their defaults");
        }
        f(&Rig { q, entry, knobs })
    })();
    crate::dispatch::__cancel_work_for_test();
    __set_policy_for_test(None);
    crate::registry::__restore_for_test(snap);
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}

/// The cap a test buffer is unregistered through.
type Owner = Cap<DmaBuffer, narf_capabilities::Write>;

/// A physically contiguous buffer of `pages` pages: its read cap, its
/// first frame, and the write cap that unregisters it.
fn buffer(pages: usize) -> Option<(Cap<DmaBuffer, Read>, u64, Owner)> {
    let buf = narf_io::alloc_coherent(pages * 4096, DomainId::DRIVER_0).ok()?;
    let phys = buf.phys_addr().raw();
    let cap = narf_io::register_with_cap(buf);
    let read = cap.derive::<Read>().ok()?;
    Some((read, phys, cap))
}

fn request(op: BlockOp, lba: u64, blocks: u32, buffer: Cap<DmaBuffer, Read>) -> BlockRequest {
    BlockRequest {
        op,
        lba,
        blocks,
        buffer,
        qos: QosHint::Throughput,
        user_tag: lba,
    }
}

/// Counts its wakes.
struct Count(AtomicUsize);

impl alloc::task::Wake for Count {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

fn waker() -> (Arc<Count>, Waker) {
    let count = Arc::new(Count(AtomicUsize::new(0)));
    (count.clone(), Waker::from(count))
}

fn poll(f: &mut BoxedCompletion, w: &Waker) -> Option<BlockCompletion> {
    match f.as_mut().poll(&mut Context::from_waker(w)) {
        Poll::Ready(c) => Some(c),
        Poll::Pending => None,
    }
}

/// Poll every future not yet done; true once all are, each with `Ok`.
fn drain(futs: &mut [(BoxedCompletion, Waker)], done: &mut [bool]) -> bool {
    let mut ok = true;
    for ((f, w), d) in futs.iter_mut().zip(done.iter_mut()) {
        if *d {
            continue;
        }
        match poll(f, w) {
            Some(c) => {
                *d = true;
                ok &= c.result.is_ok();
            }
            None => ok = false,
        }
    }
    ok && done.iter().all(|d| *d)
}

fn topo() -> BlockTopology {
    BlockTopology {
        max_discard_sectors: 1024,
        discard_granularity: 4096,
        ..Default::default()
    }
}

// ── Splitting ─────────────────────────────────────────────────────

fn smoke_block_knobs_split_math() -> TestResult {
    // `bio_split_rw`: at most max_sectors, ending on a physical block.
    if split_rw(0, 40, 16, 1, 1) != [16, 16, 8]
        || split_rw(7, 40, 16, 8, 1) != [9, 16, 15]
        || split_rw(0, 10, 16, 1, 1) != [10]
        || !split_rw(0, 0, 16, 1, 1).is_empty()
    {
        return TestResult::Fail("read/write split differs from get_max_io_size");
    }
    // `__bio_split_discard`: at most max_discard, cut on granules.
    if split_discard(3, 40, 16, 8, 512) != [13, 16, 11]
        || split_discard(0, 32, 16, 8, 512) != [16, 16]
        || split_discard(0, 40, 0, 8, 512) != [40]
        || split_discard(0, 40, 20, 8, 512) != [16, 16, 8]
    {
        return TestResult::Fail("discard split differs from __bio_split_discard");
    }
    TestResult::Pass
}
kernel_test_in!("block/queue-knobs", smoke_block_knobs_split_math);

fn smoke_block_knobs_sync_split() -> TestResult {
    with_disk("kq-sync0", 4, topo(), |rig| {
        let g = rig.guard();
        rig.knobs
            .set_max_sectors_kb(8)
            .map_err(|_| "max_sectors_kb 8 refused")?;
        let mut buf = alloc::vec![0u8; 40 * 512];
        g.read(0, 40, &mut buf).map_err(|_| "read failed")?;
        g.write(100, 40, &buf).map_err(|_| "write failed")?;
        if rig.q.seen()
            != [
                Seen::Read(0, 16),
                Seen::Read(16, 16),
                Seen::Read(32, 8),
                Seen::Write(100, 16),
                Seen::Write(116, 16),
                Seen::Write(132, 8),
            ]
        {
            return Err("sync reads and writes must split at max_sectors_kb");
        }
        // Each piece is a request of its own in the statistics.
        if rig.stat(0) != 3 || rig.stat(2) != 40 || rig.stat(4) != 3 {
            return Err("split pieces must be counted as requests");
        }
        // A short buffer fails the piece that does not fit, never reads
        // past it.
        if g.read(0, 40, &mut buf[..20 * 512]) != Err(BlockIoError::BufferTooSmall) {
            return Err("a short buffer must fail");
        }
        rig.q.device.seen.lock().clear();
        // Discards split at discard_max_bytes on 4 KiB granules.
        rig.knobs
            .set_discard_max_bytes(1000)
            .err()
            .ok_or("discard_max_bytes must be a granule multiple")?;
        rig.knobs
            .set_discard_max_bytes(8192)
            .map_err(|_| "8192 refused")?;
        g.trim(3, 40).map_err(|_| "trim failed")?;
        if rig.q.seen() != [Seen::Trim(3, 13), Seen::Trim(16, 16), Seen::Trim(32, 11)] {
            return Err("discards must split at discard_max_bytes on granules");
        }
        rig.knobs
            .set_discard_max_bytes(0)
            .map_err(|_| "0 refused")?;
        if g.trim(0, 8).is_ok() || rig.q.seen().len() != 3 {
            return Err("discard_max_bytes 0 must turn discard off");
        }
        Ok(())
    })
}
kernel_test_in!("block/queue-knobs", smoke_block_knobs_sync_split);

fn smoke_block_knobs_queued_split() -> TestResult {
    with_disk("kq-split0", 8, topo(), |rig| {
        rig.knobs
            .set_max_sectors_kb(8)
            .map_err(|_| "max_sectors_kb 8 refused")?;
        let q = rig.queue().ok_or("no queue")?;
        let (cap, phys, owner) = buffer(5).ok_or("buffer allocation failed")?;
        let (_, w) = waker();
        let mut f = q.submit(request(BlockOp::Read, 0, 40, cap));
        let done = poll(&mut f, &w);
        let seen = rig.q.seen();
        let frames = rig.q.frames.lock().clone();
        narf_io::unregister(owner);
        if done.is_none_or(|c| c.result.is_err()) {
            return Err("the split request did not complete");
        }
        if seen
            != [
                Seen::Queued(BlockOp::Read, 0, 16, false),
                Seen::Queued(BlockOp::Read, 16, 16, true),
                Seen::Queued(BlockOp::Read, 32, 8, true),
            ]
        {
            return Err("a queued read must split at max_sectors_kb");
        }
        if frames
            != [
                alloc::vec![phys + 8192, phys + 12288],
                alloc::vec![phys + 16384],
            ]
        {
            return Err("split children must carry their own pages");
        }
        if rig.stat(0) != 3 {
            return Err("each child is a request");
        }
        Ok(())
    })
}
kernel_test_in!("block/queue-knobs", smoke_block_knobs_queued_split);

/// A filesystem's discard goes to the device's queue and the caller waits
/// for it in the future: `SyncBlock::discard` used to call the synchronous
/// `trim`, which holds the CPU for the device round trip. The pieces are the
/// sync path's, one at the device at a time, each counted as a discard.
fn smoke_block_discard_waits_in_the_queue() -> TestResult {
    use crate::disk_policy::{DiskPolicy, __set_policy_for_test};
    use crate::queue::OffsetQueue;
    use crate::BlockDevice as _;
    with_disk("kq-discard0", 8, topo(), |rig| {
        rig.knobs
            .set_discard_max_bytes(8192)
            .map_err(|_| "8192 refused")?;
        let (wakes, w) = waker();
        let mut cx = Context::from_waker(&w);
        let dev = crate::SyncBlock::new(rig.guard().clone());
        let pieces = [(3, 13), (16, 16), (32, 11)];
        rig.q.hold.store(true, Ordering::Relaxed);
        let mut discard = alloc::boxed::Box::pin(dev.discard(LbaRange {
            start: 3,
            blocks: 40,
        }));
        for (i, _) in pieces.iter().enumerate() {
            if discard.as_mut().poll(&mut cx).is_ready() {
                return Err("a discard finished before the device completed it");
            }
            let want: Vec<Seen> = pieces[..=i]
                .iter()
                .map(|&(lba, n)| Seen::Discard(lba, n))
                .collect();
            if rig.q.seen() != want {
                return Err("a discard must go out in discard_max_bytes pieces, one at a time");
            }
            rig.q.complete(i);
            if wakes.0.load(Ordering::Relaxed) != i + 1 {
                return Err("the device's completion did not wake the discard");
            }
        }
        if discard.as_mut().poll(&mut cx).is_pending() {
            return Err("the discard did not finish with its last piece");
        }
        drop(discard);
        if rig.stat(11) != 3 || rig.stat(13) != 40 {
            return Err("every piece must count as a discard request");
        }

        // A partition's window is checked and shifted, as for a write.
        rig.q.hold.store(false, Ordering::Relaxed);
        rig.q.device.seen.lock().clear();
        let window = OffsetQueue::new(rig.q.clone(), 100, 50);
        let mut result = |start, blocks| {
            let mut f = window.discard(LbaRange { start, blocks });
            match f.as_mut().poll(&mut cx) {
                Poll::Ready(r) => Some(r),
                Poll::Pending => None,
            }
        };
        if result(10, 5) != Some(Ok(())) || rig.q.seen() != [Seen::Discard(110, 5)] {
            return Err("a window must shift a discard");
        }
        if result(48, 3) != Some(Err(BlockError::InvalidRange))
            || result(u64::MAX, 2) != Some(Err(BlockError::InvalidRange))
            || rig.q.seen().len() != 1
        {
            return Err("a discard outside the window must not reach the device");
        }

        // Refused where a write is, and when `discard_max_bytes` is 0.
        let q = rig.queue().ok_or("no queue")?;
        let mut refused = |q: &Arc<dyn BlockQueue>| {
            let mut f = q.discard(LbaRange {
                start: 0,
                blocks: 8,
            });
            match f.as_mut().poll(&mut cx) {
                Poll::Ready(r) => r.err(),
                Poll::Pending => None,
            }
        };
        __set_policy_for_test(Some(DiskPolicy::RootRo));
        let read_only = refused(&q);
        __set_policy_for_test(Some(DiskPolicy::All));
        rig.knobs
            .set_discard_max_bytes(0)
            .map_err(|_| "0 refused")?;
        let turned_off = refused(&q);
        if read_only != Some(BlockError::PermissionDenied)
            || turned_off != Some(BlockError::IOError)
            || rig.q.seen().len() != 1
        {
            return Err("a refused discard must not reach the device");
        }
        Ok(())
    })
}
kernel_test_in!("block/queue-knobs", smoke_block_discard_waits_in_the_queue);

// ── write_cache, iostats, add_random, rotational ──────────────────

fn smoke_block_knobs_write_through() -> TestResult {
    with_disk("kq-wc0", 4, topo(), |rig| {
        let g = rig.guard();
        let buf = alloc::vec![0u8; 4096];
        rig.knobs.set_write_cache_disabled(true);
        g.flush().map_err(|_| "flush failed")?;
        g.write_fua(0, 8, &buf).map_err(|_| "fua write failed")?;
        let q = rig.queue().ok_or("no queue")?;
        let (_, w) = waker();
        let mut flush = q.flush();
        if !matches!(
            flush.as_mut().poll(&mut Context::from_waker(&w)),
            Poll::Ready(Ok(()))
        ) {
            return Err("a write-through flush completes at once");
        }
        let (cap, _, owner) = buffer(1).ok_or("buffer allocation failed")?;
        let mut f = q.submit(request(BlockOp::Write { fua: true }, 8, 8, cap));
        let done = poll(&mut f, &w);
        if done.is_none() {
            narf_io::unregister(owner);
            return Err("the write did not complete");
        }
        if rig.q.seen()
            != [
                Seen::Write(0, 8),
                Seen::Queued(BlockOp::Write { fua: false }, 8, 8, false),
            ]
            || rig.stat(15) != 0
        {
            narf_io::unregister(owner);
            return Err("write through must drop flushes and FUA");
        }
        rig.knobs.set_write_cache_disabled(false);
        g.flush().map_err(|_| "flush failed")?;
        g.write_fua(0, 8, &buf).map_err(|_| "fua write failed")?;
        let mut f = q.submit(request(BlockOp::Write { fua: true }, 8, 8, cap));
        let _ = poll(&mut f, &w);
        narf_io::unregister(owner);
        if rig.q.seen()[2..]
            != [
                Seen::Flush,
                Seen::WriteFua(0, 8),
                Seen::Queued(BlockOp::Write { fua: true }, 8, 8, false),
            ]
        {
            return Err("write back must pass flushes and FUA through");
        }
        Ok(())
    })
}
kernel_test_in!("block/queue-knobs", smoke_block_knobs_write_through);

fn smoke_block_knobs_iostats_gate() -> TestResult {
    with_disk("kq-stat0", 4, topo(), |rig| {
        let g = rig.guard();
        let mut buf = alloc::vec![0u8; 4096];
        rig.knobs.set_feature(Feature::IoStats, false);
        g.read(0, 8, &mut buf).map_err(|_| "read failed")?;
        let q = rig.queue().ok_or("no queue")?;
        let (cap, _, owner) = buffer(1).ok_or("buffer allocation failed")?;
        let (_, w) = waker();
        let mut f = q.submit(request(BlockOp::Read, 8, 8, cap));
        let quiet = poll(&mut f, &w).is_some() && rig.stat(0) == 0 && rig.stat(2) == 0;
        rig.knobs.set_feature(Feature::IoStats, true);
        let counted = g.read(0, 8, &mut buf).is_ok() && {
            let mut f = q.submit(request(BlockOp::Read, 8, 8, cap));
            poll(&mut f, &w).is_some()
        };
        narf_io::unregister(owner);
        if !quiet {
            return Err("iostats 0 must stop the disk counters");
        }
        if !counted || rig.stat(0) != 2 || rig.stat(2) != 16 {
            return Err("iostats 1 must count again");
        }
        Ok(())
    })
}
kernel_test_in!("block/queue-knobs", smoke_block_knobs_iostats_gate);

static RANDOM_EVENTS: AtomicU32 = AtomicU32::new(0);
static RANDOM_NUM: AtomicU32 = AtomicU32::new(0);

fn count_random(num: u32, _cycles: u64) {
    if num == RANDOM_NUM.load(Ordering::Relaxed) {
        RANDOM_EVENTS.fetch_add(1, Ordering::Relaxed);
    }
}

fn smoke_block_knobs_add_random_and_rotational() -> TestResult {
    let rotating = BlockTopology {
        rotational: true,
        add_random: true,
        ..topo()
    };
    with_disk("kq-rand0", 4, rotating, |rig| {
        let g = rig.guard();
        if !rig.knobs.add_random() || !rig.knobs.rotational() || !g.topology().rotational {
            return Err("a rotating disk starts rotational with add_random");
        }
        RANDOM_NUM.store(0x100 + rig.entry.disk as u32, Ordering::Relaxed);
        RANDOM_EVENTS.store(0, Ordering::Relaxed);
        let previous = crate::knobs::install_disk_randomness(Some(count_random));
        let mut buf = alloc::vec![0u8; 4096];
        let _ = g.read(0, 8, &mut buf);
        let on = RANDOM_EVENTS.load(Ordering::Relaxed);
        rig.knobs.set_feature(Feature::AddRandom, false);
        let _ = g.read(0, 8, &mut buf);
        let off = RANDOM_EVENTS.load(Ordering::Relaxed);
        crate::knobs::install_disk_randomness(previous);
        if on != 1 || off != 1 {
            return Err("add_random must gate the entropy input");
        }
        rig.knobs.set_feature(Feature::Rotational, false);
        if g.topology().rotational {
            return Err("the rotational knob must reach the topology");
        }
        Ok(())
    })
}
kernel_test_in!(
    "block/queue-knobs",
    smoke_block_knobs_add_random_and_rotational
);

// ── Tags ──────────────────────────────────────────────────────────

fn smoke_block_knobs_tag_limit_blocks() -> TestResult {
    with_disk("kq-tag0", 4, topo(), |rig| {
        if rig.knobs.nr_requests() != 4
            || rig.knobs.set_nr_requests(8).is_ok()
            || rig.knobs.set_nr_requests(4).is_err()
        {
            return Err("nr_requests starts at the tag depth and stays within it");
        }
        rig.q.hold.store(true, Ordering::Relaxed);
        let q = rig.queue().ok_or("no queue")?;
        let mut caps = Vec::new();
        let mut futs = Vec::new();
        let mut counts = Vec::new();
        for i in 0..5u64 {
            let (cap, _, owner) = buffer(1).ok_or("buffer allocation failed")?;
            caps.push(owner);
            let (count, w) = waker();
            let mut f = q.submit(request(BlockOp::Read, i * 100, 8, cap));
            if poll(&mut f, &w).is_some() {
                return Err("a held request completed");
            }
            futs.push((f, w));
            counts.push(count);
        }
        let blocked = rig.q.queued() == 4 && rig.knobs.tag_snapshot() == [(4, 1)];
        // Tags 0-3 are in use (`rq->tag`), the fifth has none.
        let numbered = rig.knobs.hctx_tags()
            == [crate::dispatch::HctxTags {
                busy: 4,
                bitmap: alloc::vec![0b1111],
                waiting: 1,
                ..Default::default()
            }];
        // The device finishes the first request; its completion frees the
        // tag and the fifth goes out, waking its submitter.
        rig.q.complete(0);
        let first = {
            let (f, w) = &mut futs[0];
            poll(f, w).is_some()
        };
        let released = rig.q.queued() == 5 && counts[4].0.load(Ordering::Relaxed) > 0;
        // The fifth took the lowest free tag, the one just returned.
        let reused = rig.knobs.hctx_tags()[0].bitmap == [0b1111];
        rig.q.complete_all();
        let mut done = [first, false, false, false, false];
        let all = drain(&mut futs, &mut done);
        let idle = rig.knobs.tag_snapshot() == [(0, 0)] && rig.knobs.hctx_tags()[0].bitmap == [0];
        for c in caps {
            narf_io::unregister(c);
        }
        if !blocked {
            return Err("the fifth submitter must wait for a tag");
        }
        if !first || !released {
            return Err("a completion must hand its tag to the waiting request");
        }
        if !numbered || !reused {
            return Err("tags are numbered lowest-free per hardware queue");
        }
        if !all || !idle {
            return Err("every request must complete and return its tag");
        }
        Ok(())
    })
}
kernel_test_in!("block/queue-knobs", smoke_block_knobs_tag_limit_blocks);

// ── Merging ───────────────────────────────────────────────────────

/// Submissions in flight, each with the waker it is polled with.
type Futs = Vec<(BoxedCompletion, Waker)>;

/// Fill all four tags, then queue reads at LBA 8, 0 and 16 behind them.
/// Returns (futures, buffer owners, first frames of the three reads).
fn queue_behind_full_tags(
    rig: &Rig,
    q: &Arc<dyn BlockQueue>,
) -> Result<(Futs, Vec<Owner>, Vec<u64>), &'static str> {
    rig.q.hold.store(true, Ordering::Relaxed);
    let mut futs = Vec::new();
    let mut owners = Vec::new();
    let mut frames = Vec::new();
    for lba in [1000u64, 2000, 3000, 4000, 8, 0, 16] {
        let (cap, phys, owner) = buffer(1).ok_or("buffer allocation failed")?;
        owners.push(owner);
        if lba < 1000 {
            frames.push(phys);
        }
        let (_, w) = waker();
        let mut f = q.submit(request(BlockOp::Read, lba, 8, cap));
        if poll(&mut f, &w).is_some() {
            return Err("a held request completed");
        }
        futs.push((f, w));
    }
    Ok((futs, owners, frames))
}

fn smoke_block_knobs_merge_waiting() -> TestResult {
    with_disk("kq-merge0", 4, topo(), |rig| {
        let q = rig.queue().ok_or("no queue")?;
        let (mut futs, owners, frames) = queue_behind_full_tags(rig, &q)?;
        // LBA 0 front-merged and LBA 16 back-merged into LBA 8.
        let merged_count = rig.stat(1);
        let waiting = rig.knobs.tag_snapshot();
        rig.q.complete(0);
        let first = {
            let (f, w) = &mut futs[0];
            poll(f, w).is_some()
        };
        let seen = rig.q.seen();
        let sg = rig.q.frames.lock().clone();
        rig.q.complete_all();
        let mut done = [first, false, false, false, false, false, false];
        let all = drain(&mut futs, &mut done);
        let reads = rig.stat(0);
        for o in owners {
            narf_io::unregister(o);
        }
        if merged_count != 2 || waiting != [(4, 1)] {
            return Err("adjacent waiting reads must merge into one request");
        }
        if seen.last() != Some(&Seen::Queued(BlockOp::Read, 0, 24, true))
            || sg != [alloc::vec![frames[1], frames[0], frames[2]]]
        {
            return Err("the merged request must carry every part's pages in LBA order");
        }
        if !all || reads != 5 {
            return Err("each merged part completes; the device saw five reads");
        }
        Ok(())
    })
}
kernel_test_in!("block/queue-knobs", smoke_block_knobs_merge_waiting);

fn smoke_block_knobs_nomerges() -> TestResult {
    with_disk("kq-nomerge0", 4, topo(), |rig| {
        rig.knobs.set_nomerges(2);
        let q = rig.queue().ok_or("no queue")?;
        let (mut futs, owners, _) = queue_behind_full_tags(rig, &q)?;
        let waiting = rig.knobs.tag_snapshot();
        // Each completion hands its tag on; keep completing until all ran.
        let mut done = [false; 7];
        let mut all = false;
        for _ in 0..8 {
            rig.q.complete_all();
            all = drain(&mut futs, &mut done);
            if all {
                break;
            }
        }
        let merged = rig.stat(1);
        let queued = rig.q.queued();
        for o in owners {
            narf_io::unregister(o);
        }
        if merged != 0 || waiting != [(4, 3)] || queued != 7 || !all {
            return Err("nomerges 2 must keep every request apart");
        }
        Ok(())
    })
}
kernel_test_in!("block/queue-knobs", smoke_block_knobs_nomerges);

fn smoke_block_knobs_plug_merges() -> TestResult {
    with_disk("kq-plug0", 4, topo(), |rig| {
        let q = rig.queue().ok_or("no queue")?;
        let plug = rig.knobs.plug();
        let mut futs = Vec::new();
        let mut owners = Vec::new();
        for lba in [0u64, 8, 16] {
            let (cap, _, owner) = buffer(1).ok_or("buffer allocation failed")?;
            owners.push(owner);
            futs.push(q.submit(request(BlockOp::Write { fua: false }, lba, 8, cap)));
        }
        let held_back = rig.q.queued() == 0 && plug.plugged() == 1;
        drop(plug);
        let seen = rig.q.seen();
        let (_, w) = waker();
        let all = futs
            .iter_mut()
            .all(|f| poll(f, &w).is_some_and(|c| c.result.is_ok()));
        // Waiting on a plugged request sends it: the plug of a task that
        // sleeps is flushed.
        let plug = rig.knobs.plug();
        let (cap, _, owner) = buffer(1).ok_or("buffer allocation failed")?;
        owners.push(owner);
        let mut f = q.submit(request(BlockOp::Read, 64, 8, cap));
        let flushed = poll(&mut f, &w).is_some();
        drop(plug);
        let merged = rig.stat(5);
        let writes = rig.stat(4);
        for o in owners {
            narf_io::unregister(o);
        }
        if !held_back {
            return Err("a plug must hold its task's requests back, merged");
        }
        if seen != [Seen::Queued(BlockOp::Write { fua: false }, 0, 24, true)] || merged != 2 {
            return Err("ending the plug must send one merged write");
        }
        if !all || writes != 1 {
            return Err("every plugged part must complete");
        }
        if !flushed {
            return Err("polling a plugged request must flush the plug");
        }
        Ok(())
    })
}
kernel_test_in!("block/queue-knobs", smoke_block_knobs_plug_merges);

// ── Flush sequencing ──────────────────────────────────────────────

/// A flush must not overtake writes still in the stage (`REQ_PREFLUSH`):
/// plugged writes are dispatched ahead of it, on both the queued and the
/// synchronous flush.
fn smoke_block_flush_behind_plug() -> TestResult {
    with_disk("kq-flushplug", 4, topo(), |rig| {
        let q = rig.queue().ok_or("no queue")?;
        let (cap, _, owner) = buffer(1).ok_or("buffer allocation failed")?;
        let (_, w) = waker();
        let plug = rig.knobs.plug();
        let mut f = q.submit(request(BlockOp::Write { fua: false }, 0, 8, cap));
        let held_back = rig.q.seen().is_empty() && plug.plugged() == 1;
        let mut flush = q.flush();
        let flushed = matches!(
            flush.as_mut().poll(&mut Context::from_waker(&w)),
            Poll::Ready(Ok(()))
        );
        let queued_order = rig.q.seen()
            == [
                Seen::Queued(BlockOp::Write { fua: false }, 0, 8, false),
                Seen::Flush,
            ];
        let write_done = poll(&mut f, &w).is_some_and(|c| c.result.is_ok());
        // The synchronous flush drains the plug the same way.
        let mut f = q.submit(request(BlockOp::Write { fua: false }, 100, 8, cap));
        let sync_held_back = rig.q.seen().len() == 2 && plug.plugged() == 1;
        let sync_flushed = rig.guard().flush().is_ok();
        let sync_order = rig.q.seen()[2..]
            == [
                Seen::Queued(BlockOp::Write { fua: false }, 100, 8, false),
                Seen::Flush,
            ];
        let sync_write_done = poll(&mut f, &w).is_some_and(|c| c.result.is_ok());
        drop(plug);
        narf_io::unregister(owner);
        if !held_back || !sync_held_back {
            return Err("a plug must hold its task's writes back");
        }
        if !flushed || !queued_order || !write_done {
            return Err("a queued flush must dispatch plugged writes ahead of it");
        }
        if !sync_flushed || !sync_order || !sync_write_done {
            return Err("a synchronous flush must dispatch plugged writes ahead of it");
        }
        Ok(())
    })
}
kernel_test_in!("block/queue-knobs", smoke_block_flush_behind_plug);

/// A flush waits behind a write waiting on a tag: it is issued only
/// once that write has been dispatched, and is woken when it is.
fn smoke_block_flush_behind_tag_wait() -> TestResult {
    with_disk("kq-flushtag", 1, topo(), |rig| {
        rig.q.hold.store(true, Ordering::Relaxed);
        let q = rig.queue().ok_or("no queue")?;
        let (cap, _, owner) = buffer(1).ok_or("buffer allocation failed")?;
        let (_, w) = waker();
        let mut first = q.submit(request(BlockOp::Write { fua: false }, 0, 8, cap));
        let mut waiting = q.submit(request(BlockOp::Write { fua: false }, 100, 8, cap));
        let (flush_wakes, fw) = waker();
        let mut flush = q.flush();
        let held = matches!(
            flush.as_mut().poll(&mut Context::from_waker(&fw)),
            Poll::Pending
        ) && rig.q.seen() == [Seen::Queued(BlockOp::Write { fua: false }, 0, 8, false)];
        // Completing the first write frees the tag; the waiting write is
        // dispatched and the flush is woken behind it.
        rig.q.complete(0);
        let first_done = poll(&mut first, &w).is_some_and(|c| c.result.is_ok());
        let woken = flush_wakes.0.load(Ordering::Relaxed) > 0;
        let flushed = matches!(
            flush.as_mut().poll(&mut Context::from_waker(&fw)),
            Poll::Ready(Ok(()))
        );
        let order = rig.q.seen()
            == [
                Seen::Queued(BlockOp::Write { fua: false }, 0, 8, false),
                Seen::Queued(BlockOp::Write { fua: false }, 100, 8, false),
                Seen::Flush,
            ];
        rig.q.complete_all();
        let waiting_done = poll(&mut waiting, &w).is_some_and(|c| c.result.is_ok());
        narf_io::unregister(owner);
        if !held {
            return Err("a flush must wait behind a write waiting on a tag");
        }
        if !first_done || !woken || !flushed || !order || !waiting_done {
            return Err("the flush must go out once the waiting write is dispatched");
        }
        Ok(())
    })
}
kernel_test_in!("block/queue-knobs", smoke_block_flush_behind_tag_wait);

// ── Completion CPU (rq_affinity) ──────────────────────────────────

/// `blk_mq_complete_need_ipi`'s choice: 2 the submitting CPU (the
/// completing one once it is offline), 0 the completing CPU, 1 the
/// executor's own placement.
fn smoke_block_rq_affinity_choice() -> TestResult {
    use crate::dispatch::completion_cpu;
    let online = |cpu: u32| cpu != 7;
    let cases = [
        (2u8, 3u32, 5u32, Some(3u32)),
        (2, 5, 5, Some(5)),
        (2, 7, 5, Some(5)),
        (0, 3, 5, Some(5)),
        (1, 3, 5, None),
    ];
    for (aff, submit, here, want) in cases {
        if completion_cpu(aff, submit, here, online) != want {
            return TestResult::Fail("rq_affinity completion CPU choice");
        }
    }
    TestResult::Pass
}
kernel_test_in!("block/queue-knobs", smoke_block_rq_affinity_choice);

/// The executor task whose waker the completion smoke polls with: parks
/// until `PARKER_DONE`, publishing its waker.
static PARKER_WAKER: IrqSafeSpinLock<Option<Waker>> = IrqSafeSpinLock::new(None);
static PARKER_DONE: AtomicBool = AtomicBool::new(false);

struct Parker;

impl Future for Parker {
    type Output = ();
    fn poll(self: core::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if PARKER_DONE.load(Ordering::Acquire) {
            return Poll::Ready(());
        }
        *PARKER_WAKER.lock() = Some(cx.waker().clone());
        Poll::Pending
    }
}

/// `CallFn` completing a held request on the CPU it runs on.
fn complete_held_here(arg: u64) -> u64 {
    // SAFETY: the smoke keeps this `Held` alive until the call returns.
    unsafe { &*(arg as *const Held) }.complete();
    0
}

/// Complete held request `i` on `cpu` (IPI context there).
fn complete_on(rig: &Rig, i: usize, cpu: u32) -> Result<(), &'static str> {
    let held = rig
        .q
        .device
        .held
        .lock()
        .get(i)
        .cloned()
        .ok_or("no held request")?;
    narf_lib::smp_call::call_on_cpu(cpu, complete_held_here, Arc::as_ptr(&held) as u64)
        .map(|_| ())
        .map_err(|_| "cross-CPU completion call failed")
}

/// A request submitted on this CPU and completed on another: with
/// `rq_affinity` 2 its wake asks the executor for the submitting CPU, with
/// 0 for the completing one, both for a request that went straight out and
/// for one that waited for a tag; with 1 nothing is asked.
fn smoke_block_rq_affinity_completion_cpu() -> TestResult {
    let me = narf_lib::percpu::current_cpu() as u32;
    let Some(other) = narf_lib::smp::online_bitmap().without(me as usize).first() else {
        return TestResult::Skip("needs a second online CPU");
    };
    let other = other as u32;
    PARKER_DONE.store(false, Ordering::Release);
    *PARKER_WAKER.lock() = None;
    let spec = narf_scheduler::TaskSpec {
        affinity: narf_scheduler::Affinity::pinned(narf_scheduler::CpuId(me)),
        ..narf_scheduler::TaskSpec::kernel_any()
    };
    narf_scheduler::spawn_with_spec(Parker, spec);
    narf_scheduler::poll_one_round();
    let Some(task) = PARKER_WAKER.lock().clone() else {
        return TestResult::Fail("the parked task published no waker");
    };
    let result = with_disk("kq-rqaff", 1, topo(), |rig| {
        rig.q.hold.store(true, Ordering::Relaxed);
        let q = rig.queue().ok_or("no queue")?;
        let mut owners = Vec::new();
        let mut submit = |lba: u64| -> Result<BoxedCompletion, &'static str> {
            let (cap, _, owner) = buffer(1).ok_or("buffer allocation failed")?;
            owners.push(owner);
            let mut f = q.submit(request(BlockOp::Read, lba, 8, cap));
            if poll(&mut f, &task).is_some() {
                return Err("a held request completed");
            }
            Ok(f)
        };
        let mut out = Ok(());
        // Straight to the device: requests 0, 1, 2.
        for (i, (aff, want)) in [(2u8, Some(me)), (0, Some(other)), (1, None)]
            .into_iter()
            .enumerate()
        {
            rig.knobs.set_rq_affinity(u32::from(aff));
            let mut f = submit(i as u64 * 100)?;
            let _ = narf_scheduler::__test_take_wake_cpu(&task);
            complete_on(rig, i, other)?;
            let asked = narf_scheduler::__test_take_wake_cpu(&task);
            if !finishes(&mut f, &task) {
                out = Err("a completed request did not finish");
            } else if asked != want {
                out = Err("an issued request's completion asked for the wrong CPU");
            }
        }
        // One tag: request 3 goes out, request 4 waits and is dispatched
        // when 3 completes, then completes on the other CPU.
        rig.knobs.set_rq_affinity(2);
        let mut first = submit(300)?;
        let mut waiting = submit(400)?;
        rig.q.complete(3);
        if !finishes(&mut first, &task) || poll(&mut waiting, &task).is_some() {
            out = Err("the waiting request was not dispatched");
        }
        let _ = narf_scheduler::__test_take_wake_cpu(&task);
        complete_on(rig, 4, other)?;
        let asked = narf_scheduler::__test_take_wake_cpu(&task);
        if !finishes(&mut waiting, &task) {
            out = Err("the waited request did not finish");
        } else if asked != Some(me) {
            out = Err("a waited request's completion did not ask for the submitting CPU");
        }
        for o in owners {
            narf_io::unregister(o);
        }
        out
    });
    PARKER_DONE.store(true, Ordering::Release);
    task.wake();
    narf_scheduler::poll_one_round();
    result
}
kernel_test_in!("block/queue-knobs", smoke_block_rq_affinity_completion_cpu);

// ── The I/O scheduler ─────────────────────────────────────────────

/// Run executor rounds until `done`, for two seconds at most.
fn rounds_until(done: impl Fn() -> bool) -> bool {
    let end = narf_time::monotonic_ns() + 2_000_000_000;
    while narf_time::monotonic_ns() < end {
        if done() {
            return true;
        }
        narf_scheduler::poll_one_round();
    }
    done()
}

/// Whether `f`, which is done at the device, is ready: at once, or when
/// another CPU's worker that looks at it is through.
fn finishes(f: &mut BoxedCompletion, w: &Waker) -> bool {
    let end = narf_time::monotonic_ns() + 2_000_000_000;
    while poll(f, w).is_none() {
        if narf_time::monotonic_ns() >= end {
            return false;
        }
        core::hint::spin_loop();
    }
    true
}

/// Requests submitted to a rig that holds them at the device.
struct Submitted {
    q: Arc<dyn BlockQueue>,
    futs: Futs,
    done: Vec<bool>,
    owners: Vec<Owner>,
}

impl Submitted {
    fn new(rig: &Rig) -> Result<Self, &'static str> {
        rig.q.hold.store(true, Ordering::Relaxed);
        Ok(Self {
            q: rig.queue().ok_or("no queue")?,
            futs: Vec::new(),
            done: Vec::new(),
            owners: Vec::new(),
        })
    }

    /// Submit eight blocks at `lba`.
    fn submit(&mut self, op: BlockOp, lba: u64) -> Result<(), &'static str> {
        let (cap, _, owner) = buffer(1).ok_or("buffer allocation failed")?;
        self.owners.push(owner);
        let (_, w) = waker();
        self.futs.push((self.q.submit(request(op, lba, 8, cap)), w));
        self.done.push(false);
        Ok(())
    }

    /// Complete the requests at the device, in the order they came there,
    /// until all are done.
    fn finish(&mut self, rig: &Rig) -> bool {
        // For two seconds at most: another CPU's worker may have one just
        // when it is polled here.
        let end = narf_time::monotonic_ns() + 2_000_000_000;
        let mut i = 0;
        loop {
            rig.q.complete(i % self.futs.len());
            if drain(&mut self.futs, &mut self.done) {
                return true;
            }
            i += 1;
            if narf_time::monotonic_ns() >= end {
                return false;
            }
        }
    }
}

impl Drop for Submitted {
    fn drop(&mut self) {
        self.futs.clear();
        for owner in self.owners.drain(..) {
            narf_io::unregister(owner);
        }
    }
}

const WRITE: BlockOp = BlockOp::Write { fua: false };

fn smoke_block_sched_orders_requests() -> TestResult {
    with_scheduled_disk("kq-sched0", 1, topo(), |rig| {
        // One hardware queue: mq-deadline, with twice the device's tags.
        if rig.knobs.scheduler() != Some(Scheduler::MqDeadline)
            || rig.knobs.nr_requests() != 2
            || rig.knobs.device_tags() != 1
            || rig.knobs.set_nr_requests(2049).is_ok()
            || rig.knobs.set_nr_requests(8).is_err()
        {
            return Err("the scheduler a disk starts with");
        }
        let mut all = Submitted::new(rig)?;
        for (op, lba) in [
            (BlockOp::Read, 500),
            (BlockOp::Read, 900),
            (BlockOp::Read, 700),
            (WRITE, 50),
            (BlockOp::Read, 600),
            (BlockOp::Read, 608),
            (BlockOp::Read, 592),
        ] {
            all.submit(op, lba)?;
        }
        // The first is at the device, the last two are merged, one at the
        // end and one in front.
        let tags = &rig.knobs.hctx_tags()[0];
        if (tags.busy, tags.waiting, tags.sched_busy) != (1, 0, 5) || rig.stat(1) != 2 {
            return Err("requests in the scheduler");
        }
        if !all.finish(rig) {
            return Err("a scheduled request did not finish");
        }
        if rig.q.seen()
            != [
                Seen::Queued(BlockOp::Read, 500, 8, false),
                Seen::Queued(BlockOp::Read, 592, 24, true),
                Seen::Queued(BlockOp::Read, 700, 8, false),
                Seen::Queued(BlockOp::Read, 900, 8, false),
                Seen::Queued(WRITE, 50, 8, false),
            ]
        {
            return Err("requests must reach the device in the scheduler's order");
        }
        let tags = &rig.knobs.hctx_tags()[0];
        if (tags.busy, tags.sched_busy) != (0, 0)
            || rig.knobs.sched_state().is_none_or(|s| s.queued != [0; 3])
        {
            return Err("every request must return its tags");
        }
        Ok(())
    })
}
kernel_test_in!("block/queue-knobs", smoke_block_sched_orders_requests);

/// `nr_requests` and `async_depth` limit what the scheduler holds, and a
/// change of scheduler loses nothing.
fn smoke_block_sched_tags_and_switch() -> TestResult {
    with_scheduled_disk("kq-sched1", 1, topo(), |rig| {
        rig.knobs.set_nr_requests(8).map_err(|_| "nr_requests 8")?;
        rig.knobs
            .set_sched_tunable(Tunable::AsyncDepth, 2)
            .map_err(|_| "async_depth 2")?;
        let mut all = Submitted::new(rig)?;
        for lba in [100, 200, 300, 400] {
            all.submit(WRITE, lba)?;
        }
        all.submit(BlockOp::Read, 500)?;
        // Two writes, and a read past the two others.
        let tags = &rig.knobs.hctx_tags()[0];
        if (tags.sched_busy, tags.waiting) != (3, 2) || tags.sched_bitmap != [0b111] {
            return Err("async_depth must limit writes only");
        }
        let nr = rig.knobs.nr_requests();
        rig.knobs.set_scheduler(Scheduler::None);
        if nr != 8
            || rig.knobs.tag_snapshot() != [(1, 4)]
            || rig.knobs.nr_requests() != 1
            || rig.knobs.sched_state().is_some()
            || rig.knobs.set_sched_tunable(Tunable::AsyncDepth, 2).is_ok()
        {
            return Err("without the scheduler its requests wait in the queue");
        }
        // The next goes out as it came.
        rig.q.complete(0);
        if drain(&mut all.futs, &mut all.done)
            || rig.q.seen().last() != Some(&Seen::Queued(WRITE, 200, 8, false))
        {
            return Err("order of the requests the scheduler gave back");
        }
        rig.knobs.set_scheduler(Scheduler::MqDeadline);
        let tags = &rig.knobs.hctx_tags()[0];
        if (tags.busy, tags.sched_busy, tags.waiting) != (1, 2, 1) {
            return Err("the scheduler takes over what is queued");
        }
        if !all.finish(rig) || rig.q.queued() != 5 {
            return Err("a request got lost between schedulers");
        }
        let tags = &rig.knobs.hctx_tags()[0];
        if (tags.busy, tags.sched_busy, tags.waiting) != (0, 0, 0) {
            return Err("every request must return its tags");
        }
        Ok(())
    })
}
kernel_test_in!("block/queue-knobs", smoke_block_sched_tags_and_switch);

/// The stage sends the requests and takes them back by itself, whichever
/// future is waited for: here none is, until all are done.
fn smoke_block_sched_needs_no_submitter() -> TestResult {
    with_scheduled_disk("kq-sched3", 1, topo(), |rig| {
        rig.q.lazy.store(true, Ordering::Relaxed);
        rig.knobs.set_nr_requests(8).map_err(|_| "nr_requests 8")?;
        let mut all = Submitted::new(rig)?;
        for lba in [500, 900, 700, 600] {
            all.submit(BlockOp::Read, lba)?;
        }
        for i in 0..4 {
            // `kblockd`'s worker is a task of this CPU.
            if !rounds_until(|| rig.q.queued() > i) || rig.q.queued() != i + 1 {
                return Err("a completion must have the next request sent");
            }
            rig.q.complete(i);
        }
        let read = |lba| Seen::Queued(BlockOp::Read, lba, 8, false);
        if rig.q.seen() != [500, 600, 700, 900].map(read) {
            return Err("requests must reach the device in the scheduler's order");
        }
        if !drain(&mut all.futs, &mut all.done) {
            return Err("every future must see its request done");
        }
        let tags = &rig.knobs.hctx_tags()[0];
        if (tags.busy, tags.sched_busy, tags.waiting) != (0, 0, 0) {
            return Err("every request must return its tags");
        }
        Ok(())
    })
}
kernel_test_in!("block/queue-knobs", smoke_block_sched_needs_no_submitter);

/// A request that is done gives back what it holds in the driver though its
/// submitter has not looked, and though nothing waits in the stage.
fn smoke_block_unwatched_request_is_finished() -> TestResult {
    with_disk("kq-unwatched", 4, topo(), |rig| {
        let mut all = Submitted::new(rig)?;
        let taken = || rounds_until(|| rig.knobs.tag_snapshot() == [(0, 0)]);
        all.submit(BlockOp::Read, 100)?;
        rig.q.complete(0);
        if !taken() {
            return Err("a completion that nobody waits for must be taken");
        }
        // Also if the submitter has looked once, and does not come back.
        all.submit(BlockOp::Read, 200)?;
        let _ = drain(&mut all.futs, &mut all.done);
        rig.q.complete(1);
        if !taken() {
            return Err("a completion that nobody comes for must be taken");
        }
        if !drain(&mut all.futs, &mut all.done) {
            return Err("the submitter must see it later");
        }
        Ok(())
    })
}
kernel_test_in!(
    "block/queue-knobs",
    smoke_block_unwatched_request_is_finished
);

/// A queue without an interrupt wakes a request at each poll: submitting must
/// not wait for it, with a scheduler or without.
fn smoke_block_sched_polled_queue() -> TestResult {
    for scheduler in [Scheduler::MqDeadline, Scheduler::None] {
        let result = with_scheduled_disk("kq-sched4", 4, topo(), |rig| {
            rig.knobs.set_scheduler(scheduler);
            rig.q.restless.store(true, Ordering::Relaxed);
            let mut all = Submitted::new(rig)?;
            for lba in [100, 300, 500, 700, 900, 1100] {
                all.submit(BlockOp::Read, lba)?;
            }
            // Two for each of the four at the device, whoever came later.
            if rig.q.polls.load(Ordering::Relaxed) > 8 {
                return Err("a submission must not poll for the device");
            }
            if !all.finish(rig) || rig.q.queued() != 6 {
                return Err("a polled request did not finish");
            }
            Ok(())
        });
        if !matches!(result, TestResult::Pass) {
            return result;
        }
    }
    TestResult::Pass
}
kernel_test_in!("block/queue-knobs", smoke_block_sched_polled_queue);

/// A flush waits for the writes in the scheduler, which go before all else,
/// and a submission given up leaves it.
fn smoke_block_sched_flush_and_cancel() -> TestResult {
    with_scheduled_disk("kq-sched2", 1, topo(), |rig| {
        rig.knobs.set_nr_requests(8).map_err(|_| "nr_requests 8")?;
        let mut all = Submitted::new(rig)?;
        all.submit(WRITE, 100)?;
        all.submit(WRITE, 200)?;
        all.submit(BlockOp::Read, 50)?;
        all.submit(WRITE, 60)?;
        // Without the flush, the read would be next after the batch of writes
        // from 100 on.
        let (_, w) = waker();
        let mut flush = all.q.flush();
        let held = flush
            .as_mut()
            .poll(&mut Context::from_waker(&w))
            .is_pending();
        drop(all.futs.remove(1));
        all.done.remove(1);
        let tags = &rig.knobs.hctx_tags()[0];
        let withdrawn = (tags.sched_busy, tags.waiting) == (3, 0);
        rig.q.complete(0);
        let first = drain(&mut all.futs, &mut all.done);
        let flushed = flush.as_mut().poll(&mut Context::from_waker(&w)).is_ready();
        let seen = rig.q.seen();
        if !held || !withdrawn || first {
            return Err("a flush must wait for the scheduler's writes");
        }
        if !flushed
            || seen
                != [
                    Seen::Queued(WRITE, 100, 8, false),
                    Seen::Queued(WRITE, 60, 8, false),
                    Seen::Flush,
                ]
        {
            return Err("the flush goes out behind them, and before the read");
        }
        if !all.finish(rig) {
            return Err("the other requests did not finish");
        }
        Ok(())
    })
}
kernel_test_in!("block/queue-knobs", smoke_block_sched_flush_and_cancel);
