// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Kernel smokes for background writeback (`crate::writeback`).
//!
//! A small filesystem stands in for a real one: each inode's node buffers
//! `write` in a [`FileMapping`] built over its [`WbInode`] and implements
//! `->writepages` with the canonical [`FileMapping::writeback_iter`] loop
//! onto a "disk" that counts what reaches it. The tests then check what
//! Linux promises: `write` does no device I/O; the flusher writes an inode
//! once it is older than `dirty_expire_centisecs`, when dirty memory passes
//! the background threshold, and when reclaim or `sync` asks; a dirtier over
//! the dirty limit sleeps; `fsync`, `sync` and unmount leave nothing behind;
//! and the `/proc/sys/vm` knobs decide all of it.

extern crate alloc;

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};
use narf_lib::tcb_arena::TcbArc;
use narf_lib::tcb_arena::TcbWeak;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_time::timer::{jiffies, HZ};

use crate::page_cache::{self, FileFolio, FileMapping, PageCache, WritebackFolio, PAGE_SIZE};
use crate::writeback::dirty_throttle::{self, balance_dirty_pages_ratelimited, KnobSnapshot};
use crate::writeback::{
    self, BackingDevInfo, InodeWritebackOps, NodeStat, WbInode, WbReason, WbStat, WbSyncMode,
    WritebackControl, I_DIRTY, I_DIRTY_PAGES, I_DIRTY_SYNC,
};
use crate::{FsError, FsFuture};

const PAGE: u64 = PAGE_SIZE as u64;

/// Poll `fut` once. Everything here completes in one poll unless it has to
/// wait for a timer (a throttled dirtier).
fn poll<F: Future>(fut: F) -> Option<F::Output> {
    let mut fut = core::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(value) => Some(value),
        Poll::Pending => None,
    }
}

/// Poll a future the test holds and drives in turn with another one — a
/// flusher pass and a sync pass interleaved by hand, each polled again
/// after the other has moved.
fn poll_mut<F: Future>(fut: &mut core::pin::Pin<&mut F>) -> Option<F::Output> {
    let mut cx = Context::from_waker(Waker::noop());
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(value) => Some(value),
        Poll::Pending => None,
    }
}

/// Online CPUs other than this one that really came up.
fn peers() -> Vec<usize> {
    let me = narf_lib::percpu::current_cpu();
    let live = narf_lib::smp::ever_online_bitmap() & narf_lib::smp::online_bitmap();
    live.without(me).iter().collect()
}

/// A [`narf_scheduler::TaskSpec`] that runs only on `cpu`.
fn pinned(cpu: usize) -> narf_scheduler::TaskSpec {
    narf_scheduler::TaskSpec {
        affinity: narf_scheduler::Affinity::pinned(narf_scheduler::CpuId(cpu as u32)),
        ..narf_scheduler::TaskSpec::kernel_any()
    }
}

/// Spin until `done` or `ns` nanoseconds pass.
fn wait_until(ns: u64, mut done: impl FnMut() -> bool) -> bool {
    let deadline = narf_time::monotonic_ns().saturating_add(ns);
    loop {
        // This CPU may run masked, and a peer may wait for its answer.
        narf_lib::sync::service_masked_spin();
        if done() {
            return true;
        }
        if narf_time::monotonic_ns() >= deadline {
            return false;
        }
        core::hint::spin_loop();
    }
}

/// What one peer run in `smoke_writeback_mkclean_seen_by_second_cpu`
/// reports back to the driving CPU.
struct MkcleanPeer {
    failed: IrqSafeSpinLock<Option<&'static str>>,
    done: AtomicBool,
}

impl MkcleanPeer {
    fn new() -> Self {
        Self {
            failed: IrqSafeSpinLock::new(None),
            done: AtomicBool::new(false),
        }
    }

    fn finish(&self, outcome: Result<(), &'static str>) {
        if let Err(why) = outcome {
            *self.failed.lock() = Some(why);
        }
        self.done.store(true, Ordering::Release);
    }
}

/// The device under the test filesystem.
struct Disk {
    /// The first byte of each page that was written: `(ino, page)`.
    pages: IrqSafeSpinLock<BTreeMap<(u64, u64), u8>>,
    /// Pages written.
    writes: AtomicUsize,
    /// `->write_inode` calls.
    inode_writes: AtomicUsize,
    /// Fail every page write with EIO.
    fail: AtomicBool,
    /// Fail every `->write_inode` with EIO.
    fail_inode: AtomicBool,
}

impl Disk {
    fn writes(&self) -> usize {
        self.writes.load(Ordering::Acquire)
    }

    fn page(&self, ino: u64, page: u64) -> Option<u8> {
        self.pages.lock().get(&(ino, page)).copied()
    }

    fn write(&self, ino: u64, folio: &WritebackFolio) -> Result<(), FsError> {
        if self.fail.load(Ordering::Acquire) {
            return Err(FsError::Io(narf_block::BlockError::IOError));
        }
        for index in 0..folio.pages() {
            let mut byte = [0u8; 1];
            folio.folio(index).read(0, &mut byte);
            self.pages
                .lock()
                .insert((ino, folio.page() + index as u64), byte[0]);
            self.writes.fetch_add(1, Ordering::AcqRel);
        }
        Ok(())
    }
}

/// One mounted test filesystem: its writeback context, its page cache, its
/// disk. Dropping it unmounts, and puts the dirty knobs back.
struct Fixture {
    bdi: TcbArc<BackingDevInfo>,
    cache: TcbArc<PageCache>,
    disk: TcbArc<Disk>,
    knobs: KnobSnapshot,
    /// Dirty and writeback pages in the system when the fixture was made:
    /// thresholds are set relative to it, so other filesystems' pages do
    /// not decide the outcome.
    base: u64,
}

impl Fixture {
    fn new(name: &str) -> Self {
        let knobs = dirty_throttle::__knobs_for_test();
        dirty_throttle::__reset_current_task_throttle();
        let bdi = BackingDevInfo::register(name);
        let cache = TcbArc::new(PageCache::new());
        cache.attach_bdi(&bdi);
        let base = writeback::node_page_state_snapshot(NodeStat::FileDirty)
            + writeback::node_page_state_snapshot(NodeStat::Writeback);
        Self {
            bdi,
            cache,
            disk: TcbArc::new(Disk {
                pages: IrqSafeSpinLock::new(BTreeMap::new()),
                writes: AtomicUsize::new(0),
                inode_writes: AtomicUsize::new(0),
                fail: AtomicBool::new(false),
                fail_inode: AtomicBool::new(false),
            }),
            knobs,
            base,
        }
    }

    /// Set the background and dirty thresholds to `background` and `dirty`
    /// pages above what was dirty when the fixture was made.
    fn set_limits(&self, background: u64, dirty: u64) -> bool {
        dirty_throttle::set_dirty_background_bytes((self.base + background) * PAGE).is_ok()
            && dirty_throttle::set_dirty_bytes((self.base + dirty) * PAGE).is_ok()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // What a failed test left dirty is let go with the superblock.
        self.bdi.unregister();
        dirty_throttle::__restore_knobs_for_test(self.knobs);
        dirty_throttle::__reset_current_task_throttle();
    }
}

/// An in-memory inode of the test filesystem.
struct Node {
    ino: u64,
    mapping: FileMapping,
    wb: TcbArc<WbInode>,
    disk: TcbArc<Disk>,
}

impl Node {
    fn new(fx: &Fixture, ino: u64) -> TcbArc<Self> {
        TcbArc::new_cyclic(|weak: &TcbWeak<Self>| {
            let ops: TcbWeak<dyn InodeWritebackOps> = weak.clone();
            let wb = WbInode::new(&fx.bdi, fx.cache.clone(), 0, ino, ops);
            Self {
                ino,
                mapping: FileMapping::with_host(wb.clone()),
                wb,
                disk: fx.disk.clone(),
            }
        })
    }

    /// The cached page `page`, a hole (zeros) when it was not resident.
    fn folio(&self, page: u64) -> Option<FileFolio> {
        poll(
            self.mapping
                .get_or_fill(page, |folio| async move { Ok(folio) }),
        )?
        .ok()
    }

    /// `write(2)` of `byte` at the start of `page`: into the page cache,
    /// marked dirty, and nothing else.
    fn write(&self, page: u64, byte: u8) -> bool {
        let Some(folio) = self.folio(page) else {
            return false;
        };
        folio.write(0, &[byte]);
        self.mapping.mark_dirty(page)
    }

    fn write_pages(&self, mut pages: core::ops::Range<u64>, byte: u8) -> bool {
        pages.all(|page| self.write(page, byte))
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.wb.evict();
    }
}

impl InodeWritebackOps for Node {
    fn writepages<'a>(&'a self, wbc: &'a mut WritebackControl) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let mut iter = self.mapping.writeback_iter();
            let mut error = Ok(());
            while let Some(folio) = iter.next(wbc, &mut error).await {
                error = self.disk.write(self.ino, &folio);
                folio.end(error);
            }
            error
        })
    }

    fn write_inode<'a>(&'a self, _wbc: &'a WritebackControl) -> FsFuture<'a, ()> {
        self.disk.inode_writes.fetch_add(1, Ordering::AcqRel);
        let fail = self.disk.fail_inode.load(Ordering::Acquire);
        Box::pin(async move {
            if fail {
                Err(FsError::Io(narf_block::BlockError::IOError))
            } else {
                Ok(())
            }
        })
    }

    /// A store through a mapping moved the file's times (`page_mkwrite` →
    /// `file_update_time`): like ext2, dirty the inode so `->write_inode`
    /// persists them.
    fn note_mapped_store(&self) {
        self.wb.mark_dirty(I_DIRTY_SYNC);
    }
}

/// An inode whose `->writepages` the test drives by hand: stalled, then
/// making no progress, then writing for real.
struct GatedNode {
    ino: u64,
    mapping: FileMapping,
    wb: TcbArc<WbInode>,
    disk: TcbArc<Disk>,
    /// 0 stalls `writepages`, 1 returns without writing, 2 writes, 3
    /// stalls with a folio under writeback. Changed only by
    /// [`GatedNode::set_gate`], which wakes a stalled pass.
    gate: AtomicU8,
    /// The pass stalled at the gate (`wait_event`'s queue entry).
    waiter: IrqSafeSpinLock<Option<Waker>>,
    /// A pass has entered `writepages` (for the unregister-wait test).
    entered: AtomicBool,
}

impl GatedNode {
    fn new(fx: &Fixture, ino: u64) -> TcbArc<Self> {
        TcbArc::new_cyclic(|weak: &TcbWeak<Self>| {
            let ops: TcbWeak<dyn InodeWritebackOps> = weak.clone();
            let wb = WbInode::new(&fx.bdi, fx.cache.clone(), 0, ino, ops);
            Self {
                ino,
                mapping: FileMapping::with_host(wb.clone()),
                wb,
                disk: fx.disk.clone(),
                gate: AtomicU8::new(0),
                waiter: IrqSafeSpinLock::new(None),
                entered: AtomicBool::new(false),
            }
        })
    }

    /// Move the gate and wake the pass stalled at it (`wake_up`). A pass
    /// on the writeback workqueue is only polled again when woken: a gate
    /// that just flipped the flag left the worker parked for good.
    fn set_gate(&self, state: u8) {
        self.gate.store(state, Ordering::Release);
        let waiter = self.waiter.lock().take();
        if let Some(waiter) = waiter {
            waiter.wake();
        }
    }

    /// `wait_event(gate != stalled)`: register first, then re-check, so a
    /// [`Self::set_gate`] between the two still wakes this pass.
    fn poll_gate(&self, cx: &mut Context<'_>, stalled: u8) -> Poll<()> {
        if self.gate.load(Ordering::Acquire) != stalled {
            return Poll::Ready(());
        }
        let replaced = {
            let mut waiter = self.waiter.lock();
            if waiter.as_ref().is_some_and(|w| w.will_wake(cx.waker())) {
                None
            } else {
                waiter.replace(cx.waker().clone())
            }
        };
        drop(replaced);
        if self.gate.load(Ordering::Acquire) != stalled {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }

    /// `write(2)` of `byte` at the start of `page`: into the page cache,
    /// marked dirty, and nothing else.
    fn write(&self, page: u64, byte: u8) -> bool {
        let Some(folio) = self.folio(page) else {
            return false;
        };
        folio.write(0, &[byte]);
        self.mapping.mark_dirty(page)
    }

    /// The cached page `page`, a hole (zeros) when it was not resident.
    fn folio(&self, page: u64) -> Option<FileFolio> {
        poll(
            self.mapping
                .get_or_fill(page, |folio| async move { Ok(folio) }),
        )?
        .ok()
    }
}

impl Drop for GatedNode {
    fn drop(&mut self) {
        self.wb.evict();
    }
}

/// Opens the gate when dropped. A test whose pass runs on the writeback
/// workqueue holds one, so failing early with the pass stalled lets it
/// finish instead of leaving its worker parked: every later
/// `run_until_empty` then waited on that worker forever.
struct OpenGateOnExit<'a>(&'a GatedNode);

impl Drop for OpenGateOnExit<'_> {
    fn drop(&mut self) {
        self.0.set_gate(2);
    }
}

impl InodeWritebackOps for GatedNode {
    fn writepages<'a>(&'a self, wbc: &'a mut WritebackControl) -> FsFuture<'a, ()> {
        Box::pin(async move {
            self.entered.store(true, Ordering::Release);
            // Wait for the test to open the gate. Each poll re-checks the
            // flag, so a manual re-poll resumes this future (most tests
            // drive the passes by hand with a no-op waker); a pass on the
            // workqueue is woken by `set_gate`.
            core::future::poll_fn(|cx| self.poll_gate(cx, 0)).await;
            if self.gate.load(Ordering::Acquire) == 1 {
                // No progress: the folio stays dirty and nothing reaches
                // the disk — a filesystem whose folios were all busy.
                return Ok(());
            }
            let mut iter = self.mapping.writeback_iter();
            let mut error = Ok(());
            while let Some(folio) = iter.next(wbc, &mut error).await {
                if self.gate.load(Ordering::Acquire) == 3 {
                    // Stall with the folio under writeback: the test
                    // truncates the page away underneath the in-flight
                    // write, which must still complete.
                    core::future::poll_fn(|cx| self.poll_gate(cx, 3)).await;
                }
                error = self.disk.write(self.ino, &folio);
                folio.end(error);
            }
            error
        })
    }

    fn write_inode<'a>(&'a self, _wbc: &'a WritebackControl) -> FsFuture<'a, ()> {
        self.disk.inode_writes.fetch_add(1, Ordering::AcqRel);
        Box::pin(async { Ok(()) })
    }
}

/// An inode whose `->writepages` always fails with `OutOfMemory` and
/// counts the calls, for the retry cap.
struct OomNode {
    mapping: FileMapping,
    wb: TcbArc<WbInode>,
    calls: AtomicU32,
}

impl OomNode {
    fn new(fx: &Fixture, ino: u64) -> TcbArc<Self> {
        TcbArc::new_cyclic(|weak: &TcbWeak<Self>| {
            let ops: TcbWeak<dyn InodeWritebackOps> = weak.clone();
            let wb = WbInode::new(&fx.bdi, fx.cache.clone(), 0, ino, ops);
            Self {
                mapping: FileMapping::with_host(wb.clone()),
                wb,
                calls: AtomicU32::new(0),
            }
        })
    }

    /// The cached page `page`, a hole (zeros) when it was not resident.
    fn folio(&self, page: u64) -> Option<FileFolio> {
        poll(
            self.mapping
                .get_or_fill(page, |folio| async move { Ok(folio) }),
        )?
        .ok()
    }

    /// `write(2)` of `byte` at the start of `page`: into the page cache,
    /// marked dirty, and nothing else.
    fn write(&self, page: u64, byte: u8) -> bool {
        let Some(folio) = self.folio(page) else {
            return false;
        };
        folio.write(0, &[byte]);
        self.mapping.mark_dirty(page)
    }
}

impl Drop for OomNode {
    fn drop(&mut self) {
        self.wb.evict();
    }
}

impl InodeWritebackOps for OomNode {
    fn writepages<'a>(&'a self, _wbc: &'a mut WritebackControl) -> FsFuture<'a, ()> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        Box::pin(async { Err(FsError::OutOfMemory) })
    }

    fn write_inode<'a>(&'a self, _wbc: &'a WritebackControl) -> FsFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
}

/// `write` copies into the page cache and returns: the pages and the inode
/// are dirty, the inode is queued for the flusher, the flusher's timer is
/// armed — and the device saw nothing.
fn smoke_writeback_write_does_no_device_io() -> TestResult {
    let fx = Fixture::new("wb-test-write");
    let node = Node::new(&fx, 1);
    let dirtied = fx.bdi.stat_sum(WbStat::Dirtied);
    if !node.write_pages(0..8, 0xA1) {
        return TestResult::Fail("could not write to the page cache");
    }
    if fx.disk.writes() != 0 {
        return TestResult::Fail("write reached the device");
    }
    if node.wb.state() & I_DIRTY_PAGES == 0 || !node.wb.__on_io_list() {
        return TestResult::Fail("a written inode is not on the dirty list");
    }
    if !node.wb.mapping_tagged_dirty() || node.wb.mapping_tagged_writeback() {
        return TestResult::Fail("the written pages are not tagged dirty");
    }
    if fx.bdi.stat_sum(WbStat::Reclaimable) != 8 || fx.bdi.stat_sum(WbStat::Dirtied) != dirtied + 8
    {
        return TestResult::Fail("the dirty pages are not accounted to the device");
    }
    if !fx.bdi.has_dirty_io() || !fx.bdi.flusher_pending() {
        return TestResult::Fail("the first dirty inode did not arm the flusher");
    }
    // Writing the same pages again dirties nothing new.
    if !node.write_pages(0..8, 0xA2) || fx.bdi.stat_sum(WbStat::Reclaimable) != 8 {
        return TestResult::Fail("a redirtied page was accounted twice");
    }
    // The data is only in memory until something writes it back.
    poll(writeback::sync_inodes_sb(&fx.bdi));
    if fx.disk.writes() != 8 || fx.disk.page(1, 7) != Some(0xA2) {
        return TestResult::Fail("sync did not write the pages");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/writeback",
    smoke_writeback_write_does_no_device_io
);

/// The periodic pass leaves an inode alone until it has been dirty for
/// `dirty_expire_centisecs`, then writes it, takes it off the lists and
/// lets its node go.
fn smoke_writeback_periodic_pass_writes_expired_inodes() -> TestResult {
    let fx = Fixture::new("wb-test-expire");
    let node = Node::new(&fx, 1);
    // A short writeback interval, so a backdated `last_old_flush` makes the
    // periodic pass due however early in the boot this runs.
    if !fx.set_limits(1 << 19, 1 << 20)
        || dirty_throttle::set_dirty_writeback_interval(1).is_err()
        || dirty_throttle::set_dirty_expire_interval(3000).is_err()
    {
        return TestResult::Fail("could not set the knobs");
    }
    if !node.write_pages(0..4, 0xB1) {
        return TestResult::Fail("could not write to the page cache");
    }
    fx.bdi.__expire_periodic_timer();
    if poll(fx.bdi.__flusher_pass()).is_none() || fx.disk.writes() != 0 {
        return TestResult::Fail("the periodic pass wrote an inode that had not expired");
    }
    // Thirty seconds and a bit later.
    node.wb.__age(30 * HZ + 1);
    fx.bdi.__expire_periodic_timer();
    if poll(fx.bdi.__flusher_pass()) != Some(4) || fx.disk.writes() != 4 {
        return TestResult::Fail("the periodic pass did not write the expired inode");
    }
    if node.wb.state() & I_DIRTY != 0 || node.wb.__on_io_list() || fx.bdi.has_dirty_io() {
        return TestResult::Fail("a written inode stayed on the dirty lists");
    }
    if fx.bdi.stat_sum(WbStat::Reclaimable) != 0 || fx.bdi.stat_sum(WbStat::Writeback) != 0 {
        return TestResult::Fail("written pages are still accounted dirty");
    }
    if TcbArc::strong_count(&node) != 1 {
        return TestResult::Fail("a clean inode still holds its node");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/writeback",
    smoke_writeback_periodic_pass_writes_expired_inodes
);

/// A dirtier that takes dirty memory over the background threshold starts
/// the flusher and is not made to wait; the flusher then writes although
/// nothing has expired.
fn smoke_writeback_background_threshold_kicks_flusher() -> TestResult {
    let fx = Fixture::new("wb-test-background");
    let node = Node::new(&fx, 1);
    // Under the threshold: the flusher has nothing to do yet. (Enough pages
    // that the batched per-CPU counters cannot hide them.) A device that has
    // written nothing yet has no share of the background threshold, only the
    // ramp-up floor of an eighth of the room left under it
    // (`__wb_calc_thresh`): (8192 - 512) / 8 = 960 pages hold the 512, where
    // a 4096-page threshold left 448 and the device was already over.
    if !fx.set_limits(8192, 1 << 20) || !node.write_pages(0..512, 0xC1) {
        return TestResult::Fail("could not set up the dirty pages");
    }
    if poll(fx.bdi.__flusher_pass()) != Some(0) || fx.disk.writes() != 0 {
        return TestResult::Fail("the flusher wrote under the background threshold");
    }
    // Over it.
    if !fx.set_limits(8, 1 << 20) {
        return TestResult::Fail("could not lower dirty_background_bytes");
    }
    if poll(balance_dirty_pages_ratelimited(&node.wb)).is_none() {
        return TestResult::Fail("a dirtier under the dirty limit was made to wait");
    }
    if !fx.bdi.flusher_pending() && fx.disk.writes() == 0 {
        return TestResult::Fail("passing the background threshold did not start the flusher");
    }
    poll(fx.bdi.__flusher_pass());
    poll(writeback::sync_inodes_sb(&fx.bdi));
    if fx.disk.writes() != 512 {
        return TestResult::Fail("background writeback did not write the dirty pages");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/writeback",
    smoke_writeback_background_threshold_kicks_flusher
);

/// Over the dirty limit `balance_dirty_pages` puts the dirtier to sleep
/// (and has the flusher running); once the limit is raised the same
/// dirtier goes straight through.
fn smoke_writeback_dirtier_throttles_over_dirty_limit() -> TestResult {
    let fx = Fixture::new("wb-test-throttle");
    let node = Node::new(&fx, 1);
    if !fx.set_limits(8, 16) || !node.write_pages(0..512, 0xD1) {
        return TestResult::Fail("could not set up the dirty pages");
    }
    // One poll: a throttled dirtier is asleep on a timer.
    if poll(balance_dirty_pages_ratelimited(&node.wb)).is_some() {
        return TestResult::Fail("a dirtier over dirty_bytes was not throttled");
    }
    if fx.disk.writes() != 0 {
        return TestResult::Fail("the throttled dirtier did the writeback itself");
    }
    if !fx.bdi.flusher_pending() {
        return TestResult::Fail("the throttled dirtier did not start the flusher");
    }
    // The knob is live: with room again nobody waits.
    if !fx.set_limits(1 << 19, 1 << 20) {
        return TestResult::Fail("could not raise dirty_bytes");
    }
    dirty_throttle::__reset_current_task_throttle();
    if !node.write_pages(512..576, 0xD2) {
        return TestResult::Fail("could not write to the page cache");
    }
    if poll(balance_dirty_pages_ratelimited(&node.wb)).is_none() {
        return TestResult::Fail("a dirtier under the raised limit was throttled");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/writeback",
    smoke_writeback_dirtier_throttles_over_dirty_limit
);

/// The per-task throttle state is per task: two tasks that hash to the
/// same slot of the old fixed table (1001 and 1145 both landed on slot
/// 166) no longer share accounting, and a task's slot is released when
/// it exits, so the next task to claim it starts fresh.
fn smoke_writeback_throttle_state_is_per_task() -> TestResult {
    use crate::killable::{replace_kill_hooks, KillHooks};
    use dirty_throttle::{release_task_throttle, task_account_dirtied};

    // 1001 and 1145 collide under the old hash (`(id * golden) >> 56`):
    // both landed on slot 166, so on the old code the second task's
    // dirtied pages landed in the first task's counters.
    static TASK_A_HOOKS: KillHooks = KillHooks {
        current: || 1001,
        pending: |_| false,
        interrupted: |_| false,
        freezing: || false,
        interruptible: |_| {},
        arm: |_, _| {},
        disarm: |_| {},
        owner: || 0,
    };
    static TASK_B_HOOKS: KillHooks = KillHooks {
        current: || 1145,
        pending: |_| false,
        interrupted: |_| false,
        freezing: || false,
        interruptible: |_| {},
        arm: |_, _| {},
        disarm: |_| {},
        owner: || 0,
    };
    let previous = replace_kill_hooks(Some(&TASK_A_HOOKS));
    let result = (|| -> Result<(), &'static str> {
        task_account_dirtied(10);
        if dirty_throttle::__task_throttle_for_test().0 != 10 {
            return Err("task A's dirtied pages did not land in its slot");
        }
        replace_kill_hooks(Some(&TASK_B_HOOKS));
        task_account_dirtied(5);
        if dirty_throttle::__task_throttle_for_test().0 != 5 {
            return Err("task B's dirtied pages did not land in its own slot");
        }
        replace_kill_hooks(Some(&TASK_A_HOOKS));
        if dirty_throttle::__task_throttle_for_test().0 != 10 {
            return Err("task B's dirtying leaked into task A's slot");
        }
        // Exit releases A's slot: a fresh claim starts from the defaults.
        release_task_throttle(1001);
        let (dirtied, pause, when) = dirty_throttle::__task_throttle_for_test();
        if dirtied != 0 || when != 0 || pause <= 0 {
            return Err("releasing task A did not reset its slot");
        }
        // Leave nothing for the next test: release B too, and put the
        // per-CPU ratelimit back.
        release_task_throttle(1145);
        dirty_throttle::__reset_current_task_throttle();
        replace_kill_hooks(Some(&TASK_B_HOOKS));
        dirty_throttle::__reset_current_task_throttle();
        Ok(())
    })();
    replace_kill_hooks(previous);
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "filesystem/writeback",
    smoke_writeback_throttle_state_is_per_task
);

/// Throttle shares are per device: with one device holding all the
/// recent writeout, its background threshold is (nearly) the whole
/// global one while the other device's is the floor — so the same dirt
/// on each device flushes one and not the other.
fn smoke_writeback_throttle_shares_are_per_device() -> TestResult {
    let fx1 = Fixture::new("wb-test-multi-bdi-1");
    let fx2 = Fixture::new("wb-test-multi-bdi-2");
    if !fx1.set_limits(100, 200) || dirty_throttle::set_dirty_expire_interval(30000).is_err() {
        return TestResult::Fail("could not set the dirty limits");
    }
    // Seed device 1's share: all the recent writeout is its own. (1024
    // pages, not a handful: the share is a fraction of the global
    // completions, and anything earlier in the boot contributes to the
    // denominator — the seed has to dominate it.)
    let seed = Node::new(&fx1, 1);
    if !seed.write_pages(0..1024, 0xA1)
        || poll(writeback::sync_inodes_sb(&fx1.bdi)).is_none()
        || fx1.disk.writes() != 1024
    {
        return TestResult::Fail("could not seed device 1's writeout share");
    }
    // The same dirt on each device: 12 pages, global dirty 24 — under
    // the background threshold of 100, so only the per-device line
    // decides.
    let node1 = Node::new(&fx1, 2);
    let node2 = Node::new(&fx2, 1);
    if !node1.write_pages(0..12, 0xA2) || !node2.write_pages(0..12, 0xA3) {
        return TestResult::Fail("could not dirty the pages");
    }
    // The background check reads the global dirty count cheaply, off by up
    // to a batch per CPU — more than these 24 pages, and enough to move
    // device 2's floor ((100 - dirty) / 8) past its 12. Fold it exact.
    writeback::__fold_node_stats();
    if dirty_throttle::wb_over_bg_thresh(&fx1.bdi) {
        return TestResult::Fail("the device holding the share is over its background threshold");
    }
    if !dirty_throttle::wb_over_bg_thresh(&fx2.bdi) {
        return TestResult::Fail("the device without a share is not over its background threshold");
    }
    // And the flusher agrees: one pass writes device 2's pages and leaves
    // device 1's dirty.
    if poll(fx1.bdi.__flusher_pass()).is_none() || poll(fx2.bdi.__flusher_pass()).is_none() {
        return TestResult::Fail("a flusher pass had to wait");
    }
    if fx2.disk.writes() != 12 {
        return TestResult::Fail("the flusher did not write the device without a share");
    }
    if fx1.disk.writes() != 1024 || node1.wb.state() & I_DIRTY == 0 {
        return TestResult::Fail("the flusher wrote the device holding the share");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/writeback",
    smoke_writeback_throttle_shares_are_per_device
);

/// `fsync` over a range (`filemap_write_and_wait_range`) writes exactly the
/// dirty pages of the range and leaves the rest dirty.
fn smoke_writeback_fsync_range_writes_and_waits() -> TestResult {
    let fx = Fixture::new("wb-test-fsync");
    let node = Node::new(&fx, 7);
    if !node.write_pages(0..8, 0xE1) {
        return TestResult::Fail("could not write to the page cache");
    }
    let synced = poll(writeback::filemap_write_and_wait_range(
        &node.wb,
        2 * PAGE,
        4 * PAGE - 1,
    ));
    if synced != Some(Ok(())) || fx.disk.writes() != 2 {
        return TestResult::Fail("fsync of two pages did not write two pages");
    }
    if fx.disk.page(7, 2) != Some(0xE1) || fx.disk.page(7, 3) != Some(0xE1) {
        return TestResult::Fail("fsync wrote the wrong pages");
    }
    if fx.disk.page(7, 1).is_some() || fx.disk.page(7, 4).is_some() {
        return TestResult::Fail("fsync wrote pages outside its range");
    }
    if fx.bdi.stat_sum(WbStat::Reclaimable) != 6 {
        return TestResult::Fail("pages outside the fsync range are no longer dirty");
    }
    let synced = poll(writeback::filemap_write_and_wait_range(
        &node.wb,
        0,
        u64::MAX,
    ));
    if synced != Some(Ok(())) || fx.disk.writes() != 8 || node.wb.mapping_tagged_dirty() {
        return TestResult::Fail("fsync of the file left dirty pages");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/writeback",
    smoke_writeback_fsync_range_writes_and_waits
);

/// An `O_SYNC` write does not return before its bytes are on disk: the
/// range write stalls while the device is gated, and only completes — data
/// and inode — once the gate opens. (The `filemap_write_and_wait_range`
/// half is covered by the test above; this one covers the wait itself and
/// the inode half `O_SYNC` owes.)
fn smoke_writeback_osync_write_waits_for_disk() -> TestResult {
    let fx = Fixture::new("wb-test-osync");
    let gated = GatedNode::new(&fx, 1);
    if !gated.write(0, 0x95) {
        return TestResult::Fail("could not write to the page cache");
    }
    gated.wb.mark_dirty(I_DIRTY_SYNC);
    // The range write stalls while the gate is shut: an O_SYNC write
    // started now must not return.
    let mut write = core::pin::pin!(writeback::filemap_write_and_wait_range(
        &gated.wb,
        0,
        PAGE - 1,
    ));
    if poll_mut(&mut write).is_some() {
        return TestResult::Fail("an O_SYNC write returned while the device was gated");
    }
    if fx.disk.page(1, 0).is_some() {
        return TestResult::Fail("the gated device saw the byte before the gate opened");
    }
    // Open the gate: the write completes, data on disk.
    gated.set_gate(2);
    if poll_mut(&mut write) != Some(Ok(())) {
        return TestResult::Fail("the O_SYNC write did not complete once the gate opened");
    }
    if fx.disk.page(1, 0) != Some(0x95) {
        return TestResult::Fail("the O_SYNC write did not put the byte on disk");
    }
    // And the inode half: `O_SYNC` owes the inode too.
    if poll(writeback::sync_inode_metadata(&gated.wb, true)) != Some(Ok(()))
        || fx.disk.inode_writes.load(Ordering::Acquire) != 1
    {
        return TestResult::Fail("the O_SYNC write did not persist the inode");
    }
    if gated.wb.state() & I_DIRTY != 0 {
        return TestResult::Fail("the O_SYNC write left the inode dirty");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/writeback",
    smoke_writeback_osync_write_waits_for_disk
);

/// `sync_file_range`: `WRITE` alone starts writeback of the range, the
/// three flags together are an integrity write of it, and neither touches
/// the inode.
fn smoke_writeback_sync_file_range_writes_the_range() -> TestResult {
    let fx = Fixture::new("wb-test-sfr");
    let node = Node::new(&fx, 3);
    if !node.write_pages(0..6, 0xE5) {
        return TestResult::Fail("could not write to the page cache");
    }
    node.wb.mark_dirty(I_DIRTY_SYNC);
    let wrote = poll(writeback::sync_file_range(
        &node.wb,
        0,
        2 * PAGE - 1,
        writeback::SYNC_FILE_RANGE_WRITE,
    ));
    if wrote != Some(Ok(())) || fx.disk.writes() != 2 {
        return TestResult::Fail("SYNC_FILE_RANGE_WRITE did not write its range");
    }
    let all = writeback::SYNC_FILE_RANGE_WAIT_BEFORE
        | writeback::SYNC_FILE_RANGE_WRITE
        | writeback::SYNC_FILE_RANGE_WAIT_AFTER;
    let wrote = poll(writeback::sync_file_range(
        &node.wb,
        4 * PAGE,
        6 * PAGE - 1,
        all,
    ));
    if wrote != Some(Ok(())) || fx.disk.writes() != 4 || fx.disk.page(3, 5) != Some(0xE5) {
        return TestResult::Fail("write-and-wait did not write its range");
    }
    if fx.disk.inode_writes.load(Ordering::Acquire) != 0 {
        return TestResult::Fail("sync_file_range wrote the inode");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/writeback",
    smoke_writeback_sync_file_range_writes_the_range
);

/// `sync`/`syncfs` (`writeback_inodes_sb` + `sync_inodes_sb`) write every
/// dirty page of every inode of the superblock and the dirty inodes
/// themselves; `sync(2)`'s wake reaches the device's flusher first.
fn smoke_writeback_sync_writes_every_inode() -> TestResult {
    let fx = Fixture::new("wb-test-sync");
    let nodes: Vec<TcbArc<Node>> = (1..=3).map(|ino| Node::new(&fx, ino)).collect();
    for (index, node) in nodes.iter().enumerate() {
        if !node.write_pages(0..5, 0xF0 + index as u8) {
            return TestResult::Fail("could not write to the page cache");
        }
    }
    // An inode dirty without a dirty page (a timestamp).
    let attr_only = Node::new(&fx, 9);
    attr_only.wb.mark_dirty(I_DIRTY_SYNC);
    writeback::wakeup_flusher_threads(WbReason::Sync);
    if !fx.bdi.flusher_pending() {
        return TestResult::Fail("sync did not wake the device's flusher");
    }
    if poll(writeback::writeback_inodes_sb(&fx.bdi, WbReason::Sync)).is_none()
        || poll(writeback::sync_inodes_sb(&fx.bdi)).is_none()
    {
        return TestResult::Fail("sync of an idle device had to wait");
    }
    if fx.disk.writes() != 15 {
        return TestResult::Fail("sync did not write every dirty page");
    }
    for (index, node) in nodes.iter().enumerate() {
        if fx.disk.page(node.ino, 4) != Some(0xF0 + index as u8) || node.wb.state() & I_DIRTY != 0 {
            return TestResult::Fail("sync left an inode dirty");
        }
    }
    if fx.disk.inode_writes.load(Ordering::Acquire) != 1 || attr_only.wb.state() & I_DIRTY != 0 {
        return TestResult::Fail("sync did not write the dirty inode");
    }
    if fx.bdi.has_dirty_io() || fx.bdi.__listed_inodes() != 0 {
        return TestResult::Fail("sync left inodes on the writeback lists");
    }
    if fx.bdi.check_errors().is_err() {
        return TestResult::Fail("a clean sync reported a write error");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/writeback",
    smoke_writeback_sync_writes_every_inode
);

/// A flusher pass and a sync pass on the same device never interleave:
/// the flusher redirtying an inode (its `writepages` made no progress)
/// must not stamp it past the sync's cutoff and hide data dirtied before
/// the sync from that sync (Linux: one `wb_writeback_work` at a time on
/// the `wb` work list). The stamp only happens when a newer inode sits on
/// `b_dirty`, so the test dirties a second inode after the first.
fn smoke_writeback_sync_does_not_miss_flusher_redirty() -> TestResult {
    let fx = Fixture::new("wb-test-sync-redirty");
    let gated = GatedNode::new(&fx, 1);
    let plain = Node::new(&fx, 2);
    if !fx.set_limits(1 << 19, 1 << 20)
        || dirty_throttle::set_dirty_expire_interval(0).is_err()
        || !gated.write(0, 0x71)
    {
        return TestResult::Fail("could not set up the dirty page");
    }
    // The periodic pass takes everything at once.
    fx.bdi.__expire_periodic_timer();
    // Spin until `jiffies` is past `mark + 1`: a stamp taken after this
    // is strictly later than anything stamped at `mark`.
    let advance = |mark: u64| -> bool {
        let end = narf_time::monotonic_ns() + 5_000_000_000;
        while jiffies() <= mark + 1 && narf_time::monotonic_ns() < end {
            core::hint::spin_loop();
        }
        jiffies() > mark + 1
    };
    // Stall `writepages` and start the flusher's pass: it takes the gated
    // inode and waits in `writepages`.
    let mut flusher = core::pin::pin!(fx.bdi.__flusher_pass());
    if poll_mut(&mut flusher).is_some() {
        return TestResult::Fail("a stalled flusher pass completed");
    }
    // A second inode, dirtied strictly after the first, so it sits on
    // `b_dirty` newer than the gated one when the flusher redirties it.
    if !advance(jiffies()) || !plain.write(0, 0x72) {
        return TestResult::Fail("could not set up the newer dirty inode");
    }
    // Start the sync pass. It must not run ahead of the flusher: its
    // cutoff is taken now, before the flusher redirties anything.
    let mut sync = core::pin::pin!(writeback::sync_inodes_sb(&fx.bdi));
    if poll_mut(&mut sync).is_some() {
        return TestResult::Fail("a sync pass completed while the flusher held the inode");
    }
    // Let the flusher's redirty land after the sync's cutoff.
    if !advance(jiffies()) {
        return TestResult::Fail("jiffies did not advance past the sync cutoff");
    }
    // The flusher's `writepages` makes no progress: it redirties the
    // gated inode, stamped with the current time — past the sync's
    // cutoff, because the plain inode on `b_dirty` is newer than it.
    gated.set_gate(1);
    if poll_mut(&mut flusher) != Some(0) {
        return TestResult::Fail("the flusher pass did not finish with no progress");
    }
    if fx.disk.writes() != 0 {
        return TestResult::Fail("the flusher wrote a page it made no progress on");
    }
    // Now let the sync's `writepages` write for real. Both inodes were
    // dirty before the sync began, so the sync must write both.
    gated.set_gate(2);
    if poll_mut(&mut sync).is_none() {
        return TestResult::Fail("sync of an idle device had to wait");
    }
    if fx.disk.writes() != 2 || fx.disk.page(1, 0) != Some(0x71) || fx.disk.page(2, 0) != Some(0x72)
    {
        return TestResult::Fail("sync missed data dirtied before it began");
    }
    if gated.wb.state() & I_DIRTY != 0 || plain.wb.state() & I_DIRTY != 0 {
        return TestResult::Fail("sync left an inode dirty");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/writeback",
    smoke_writeback_sync_does_not_miss_flusher_redirty
);

/// A dropped direct-writeback future must not hide data from a concurrent
/// sync: `write_inode_now` on an inode, dropped half-way, leaves the inode
/// for another turn (`b_more_io`) without re-stamping it, so the sync whose
/// cutoff predates the drop still writes it. (Linux has no such exit — a
/// kernel thread always returns from `writeback_single_inode`.)
fn smoke_writeback_sync_does_not_miss_dropped_direct_writeback() -> TestResult {
    let fx = Fixture::new("wb-test-sync-drop");
    let gated = GatedNode::new(&fx, 1);
    let plain = Node::new(&fx, 2);
    if !fx.set_limits(1 << 19, 1 << 20) || !gated.write(0, 0x71) {
        return TestResult::Fail("could not set up the dirty page");
    }
    // Spin until `jiffies` is past `mark + 1`: a stamp taken after this
    // is strictly later than anything stamped at `mark`.
    let advance = |mark: u64| -> bool {
        let end = narf_time::monotonic_ns() + 5_000_000_000;
        while jiffies() <= mark + 1 && narf_time::monotonic_ns() < end {
            core::hint::spin_loop();
        }
        jiffies() > mark + 1
    };
    // Start direct writeback and stall it in `writepages`: the guard is
    // armed and `I_SYNC` is set.
    // Boxed, not `pin!`: dropping a `Pin<&mut _>` is a no-op, so the
    // `drop(direct)` below only ends the guard's life if the future
    // itself is owned — and the guard's exit is what this test is about.
    let mut direct = Box::pin(writeback::write_inode_now(&gated.wb, true));
    if poll_mut(&mut direct.as_mut()).is_some() {
        return TestResult::Fail("a stalled direct writeback completed");
    }
    // A second inode, dirtied strictly after the first, so it sits on
    // `b_dirty` newer than the gated one when the drop would redirty it.
    if !advance(jiffies()) || !plain.write(0, 0x72) {
        return TestResult::Fail("could not set up the newer dirty inode");
    }
    // Start the sync pass. It must not run ahead of the direct writeback:
    // its cutoff is taken now, before anything is dropped.
    let mut sync = core::pin::pin!(writeback::sync_inodes_sb(&fx.bdi));
    if poll_mut(&mut sync).is_some() {
        return TestResult::Fail("a sync pass completed while the inode was under writeback");
    }
    // Let the drop land after the sync's cutoff.
    if !advance(jiffies()) {
        return TestResult::Fail("jiffies did not advance past the sync cutoff");
    }
    // Drop the direct writeback half-way: the guard's exit must not
    // re-stamp the gated inode past the sync's cutoff.
    drop(direct);
    // Now let the sync's `writepages` write for real. Both inodes were
    // dirty before the sync began, so the sync must write both.
    gated.set_gate(2);
    if poll_mut(&mut sync).is_none() {
        return TestResult::Fail("sync of an idle device had to wait");
    }
    if fx.disk.writes() != 2 || fx.disk.page(1, 0) != Some(0x71) || fx.disk.page(2, 0) != Some(0x72)
    {
        return TestResult::Fail("sync missed data dirtied before it began");
    }
    if gated.wb.state() & I_DIRTY != 0 || plain.wb.state() & I_DIRTY != 0 {
        return TestResult::Fail("sync left an inode dirty");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/writeback",
    smoke_writeback_sync_does_not_miss_dropped_direct_writeback
);

/// A store through a shared mapping survives a sync: the byte reaches the
/// device and the inode's times with it — the `sync` half of mmap-store
/// durability, where the test above only covers the
/// `filemap_write_and_wait_range` half.
fn smoke_writeback_mmap_store_survives_sync() -> TestResult {
    let fx = Fixture::new("wb-test-mmap-sync");
    let node = Node::new(&fx, 1);
    let Some(folio) = node.folio(0) else {
        return TestResult::Fail("could not fill the page");
    };
    let phys = node.mapping.mmap_frame(&folio, 0x5eed_0001);
    let result = (|| {
        if !page_cache::mapped_folio_write_fault(phys) {
            return Err("the store to a mapped page was not taken");
        }
        folio.write(0, &[0x93]);
        if fx.disk.page(1, 0).is_some() {
            return Err("a mapped store reached the device before any sync");
        }
        if poll(writeback::sync_inodes_sb(&fx.bdi)).is_none() {
            return Err("sync of an idle device had to wait");
        }
        if fx.disk.page(1, 0) != Some(0x93) {
            return Err("sync did not write the stored byte");
        }
        if fx.disk.inode_writes.load(Ordering::Acquire) != 1 {
            return Err("sync did not persist the inode the store dirtied");
        }
        if node.wb.state() & I_DIRTY != 0 {
            return Err("sync left the inode dirty");
        }
        // A second sync writes nothing more.
        let writes = fx.disk.writes();
        poll(writeback::sync_inodes_sb(&fx.bdi));
        if fx.disk.writes() != writes {
            return Err("a clean sync wrote again");
        }
        Ok(())
    })();
    page_cache::release_mapped_folio(phys);
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "filesystem/writeback",
    smoke_writeback_mmap_store_survives_sync
);

/// Reclaim has a mapped page taken out of the mappings, by its file and its place there.
/// One with a store that is not written stays in the cache until it is written.
fn smoke_writeback_mapped_page_goes_once_written() -> TestResult {
    const ANCHOR: usize = 0x5eed_0002;
    static ASKED: IrqSafeSpinLock<Option<(usize, u64, u64)>> = IrqSafeSpinLock::new(None);
    fn unmap(anchor: usize, pages: &[(u64, u64)]) {
        for &(offset, phys) in pages {
            // Others may be reclaimed meanwhile, and faulted in again.
            if anchor == ANCHOR {
                *ASKED.lock() = Some((anchor, offset, phys));
                page_cache::release_mapped_folio(phys);
            }
        }
    }

    let fx = Fixture::new("wb-test-mapped-reclaim");
    page_cache::register_for_reclaim(&fx.cache);
    let node = Node::new(&fx, 1);
    let Some(folio) = node.folio(0) else {
        return TestResult::Fail("could not fill the page");
    };
    let phys = node.mapping.mmap_frame(&folio, ANCHOR);
    drop(folio);
    let (first, last) = (page_cache::PageKey::FIRST, page_cache::PageKey::LAST);
    let reclaim = || fx.cache.__reclaim_for_test(first, last);
    let before = page_cache::__swap_unmap_hook(Some(unmap));
    let stored = page_cache::mapped_folio_write_fault(phys);
    let while_dirty = (reclaim(), fx.cache.len(), ASKED.lock().take());
    let synced = poll(writeback::sync_inodes_sb(&fx.bdi)).is_some();
    let once_written = (reclaim(), fx.cache.len(), ASKED.lock().take());
    page_cache::__swap_unmap_hook(before);
    if while_dirty.2 != Some((ANCHOR, 0, phys)) {
        page_cache::release_mapped_folio(phys);
        return TestResult::Fail("reclaim did not have the mapped page unmapped");
    }
    if !stored || while_dirty.0 != 0 || while_dirty.1 != 1 {
        return TestResult::Fail("reclaim took a page with an unwritten store");
    }
    if !synced || once_written != (1, 0, None) {
        return TestResult::Fail("reclaim left the page once it was written");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/writeback",
    smoke_writeback_mapped_page_goes_once_written
);

/// Truncate under writeback: the filesystem must not free or reuse the
/// blocks of a folio under writeback, and a page truncated away while its
/// write is in flight is still written once — the write owns its bytes
/// through the folio, the truncation only drops the cache slot.
fn smoke_writeback_truncate_under_writeback_waits_out_the_write() -> TestResult {
    let fx = Fixture::new("wb-test-truncate-wb");
    let gated = GatedNode::new(&fx, 1);
    if dirty_throttle::set_dirty_expire_interval(0).is_err() || !gated.write(0, 0x71) {
        return TestResult::Fail("could not set up the dirty page");
    }
    // The flusher's periodic pass, with everything expired, takes the inode
    // (one dirty page is nowhere near the background threshold).
    fx.bdi.__expire_periodic_timer();
    // Stall the flusher with the folio under writeback.
    gated.set_gate(3);
    let mut flusher = core::pin::pin!(fx.bdi.__flusher_pass());
    if poll_mut(&mut flusher).is_some() {
        return TestResult::Fail("a stalled flusher pass completed");
    }
    if !gated.wb.mapping_tagged_writeback() {
        return TestResult::Fail("the flusher did not hand out the folio before stalling");
    }
    // Truncate the page away underneath the in-flight write.
    if gated.mapping.remove_range(0, 1) != 1 {
        return TestResult::Fail("truncate did not drop the page under writeback");
    }
    // Let the write finish: the byte still reaches the device, the page
    // stays gone, and the writeback accounting balances.
    gated.set_gate(2);
    if poll_mut(&mut flusher).is_none() {
        return TestResult::Fail("the flusher did not finish after the truncate");
    }
    if fx.disk.writes() != 1 || fx.disk.page(1, 0) != Some(0x71) {
        return TestResult::Fail("the in-flight write did not reach the device");
    }
    if gated.mapping.drop_clean_range(0, 1) != 0 {
        return TestResult::Fail("the truncated page is still in the cache");
    }
    if fx.bdi.stat_sum(WbStat::Writeback) != 0 || fx.bdi.stat_sum(WbStat::Reclaimable) != 0 {
        return TestResult::Fail("writeback accounting leaked across the truncate");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/writeback",
    smoke_writeback_truncate_under_writeback_waits_out_the_write
);

/// Dirtied during writeback is not lost: a page dirtied while the
/// flusher is stalled on the inode's first page is picked up by the
/// same pass — the writeback iterator re-scans the dirty tags on each
/// step — and the inode comes out clean.
fn smoke_writeback_mark_dirty_during_writeback_is_not_lost() -> TestResult {
    let fx = Fixture::new("wb-test-mark-dirty-wb");
    let gated = GatedNode::new(&fx, 1);
    if dirty_throttle::set_dirty_expire_interval(0).is_err() || !gated.write(0, 0x96) {
        return TestResult::Fail("could not set up the dirty page");
    }
    // The flusher's periodic pass, with everything expired, takes the inode
    // (one dirty page is nowhere near the background threshold).
    fx.bdi.__expire_periodic_timer();
    // Stall the flusher with the first folio under writeback.
    gated.set_gate(3);
    let mut flusher = core::pin::pin!(fx.bdi.__flusher_pass());
    if poll_mut(&mut flusher).is_some() {
        return TestResult::Fail("a stalled flusher pass completed");
    }
    if !gated.wb.mapping_tagged_writeback() {
        return TestResult::Fail("the flusher did not hand out the folio before stalling");
    }
    // Dirty a second page underneath the in-flight write.
    if !gated.write(1, 0x97) {
        return TestResult::Fail("could not dirty the second page");
    }
    // Let the write finish: one pass writes both pages.
    gated.set_gate(2);
    if poll_mut(&mut flusher).is_none() {
        return TestResult::Fail("the flusher did not finish after the gate opened");
    }
    if fx.disk.writes() != 2 || fx.disk.page(1, 0) != Some(0x96) || fx.disk.page(1, 1) != Some(0x97)
    {
        return TestResult::Fail("the flusher missed the page dirtied during writeback");
    }
    if gated.wb.state() & I_DIRTY != 0 {
        return TestResult::Fail("the flusher left the inode dirty");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/writeback",
    smoke_writeback_mark_dirty_during_writeback_is_not_lost
);

/// Unmount: the dirty inode outlives its last user reference (writeback
/// holds the node), the final sync writes it, and unregistering the device
/// leaves nothing listed and no flusher armed.
fn smoke_writeback_unmount_persists_and_lets_go() -> TestResult {
    let fx = Fixture::new("wb-test-umount");
    let node = Node::new(&fx, 1);
    if !node.write_pages(0..3, 0x11) {
        return TestResult::Fail("could not write to the page cache");
    }
    // The last close.
    let weak = TcbArc::downgrade(&node);
    drop(node);
    if weak.upgrade().is_none() {
        return TestResult::Fail("a dirty inode was evicted with its data unwritten");
    }
    // `generic_shutdown_super`: sync, then the device goes.
    poll(writeback::sync_inodes_sb(&fx.bdi));
    if fx.disk.writes() != 3 || fx.disk.page(1, 2) != Some(0x11) {
        return TestResult::Fail("unmount did not write the dirty pages");
    }
    if weak.upgrade().is_some() {
        return TestResult::Fail("a clean inode nobody uses was kept");
    }
    // An inode whose writes fail stays dirty; the device going lets it go.
    let stuck = Node::new(&fx, 2);
    if !stuck.write_pages(0..2, 0x22) {
        return TestResult::Fail("could not write to the page cache");
    }
    stuck.wb.mark_dirty(I_DIRTY_SYNC);
    fx.bdi.unregister();
    if fx.bdi.__listed_inodes() != 0
        || fx.bdi.has_dirty_io()
        || fx.bdi.flusher_pending()
        || TcbArc::strong_count(&stuck) != 1
    {
        return TestResult::Fail("an unregistered device still holds inodes");
    }
    // Nothing is queued for a device that is gone.
    let late = Node::new(&fx, 3);
    late.wb.mark_dirty(I_DIRTY_SYNC);
    if late.wb.__on_io_list() || fx.bdi.flusher_pending() {
        return TestResult::Fail("an inode was queued on an unregistered device");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/writeback",
    smoke_writeback_unmount_persists_and_lets_go
);

/// Unmount waits for the flusher: `unregister_and_wait` stays pending
/// while a pass is stalled inside `writepages` on the workqueue, and
/// returns only after the pass has written the dirty page.
fn smoke_writeback_unregister_waits_for_the_flusher() -> TestResult {
    let fx = Fixture::new("wb-test-unregister-wait");
    let gated = GatedNode::new(&fx, 1);
    let _open = OpenGateOnExit(&gated);
    if !gated.write(0, 0x71) {
        return TestResult::Fail("could not set up the dirty page");
    }
    // Stall the flusher's pass inside `writepages`, on the workqueue.
    fx.bdi.start_writeback(WbReason::Sync);
    let end = narf_time::monotonic_ns() + 5_000_000_000;
    while !gated.entered.load(Ordering::Acquire) && narf_time::monotonic_ns() < end {
        let _ = narf_scheduler::poll_one_round();
        core::hint::spin_loop();
    }
    if !gated.entered.load(Ordering::Acquire) {
        return TestResult::Fail("the flusher did not start on the workqueue");
    }
    // Unmount waits: the wait must stay pending while the pass is stalled.
    let mut wait = core::pin::pin!(fx.bdi.unregister_and_wait());
    if poll_mut(&mut wait).is_some() {
        return TestResult::Fail("unmount returned while the flusher was still writing");
    }
    // Let the pass write for real, then the wait must finish.
    gated.set_gate(2);
    let end = narf_time::monotonic_ns() + 5_000_000_000;
    while poll_mut(&mut wait).is_none() {
        if narf_time::monotonic_ns() >= end {
            return TestResult::Fail("unmount did not return after the flusher finished");
        }
        let _ = narf_scheduler::poll_one_round();
    }
    if fx.disk.writes() != 1 || fx.disk.page(1, 0) != Some(0x71) {
        return TestResult::Fail("the waited-out pass did not write the dirty page");
    }
    if fx.bdi.__listed_inodes() != 0 || fx.bdi.has_dirty_io() {
        return TestResult::Fail("unregister left inodes listed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/writeback",
    smoke_writeback_unregister_waits_for_the_flusher
);

/// Reclaim that cannot free enough wakes the flushers
/// (`wakeup_flusher_threads(WB_REASON_VMSCAN)`), and the pass that follows
/// writes everything, expired or not.
fn smoke_writeback_reclaim_wakes_flusher() -> TestResult {
    let fx = Fixture::new("wb-test-reclaim");
    let node = Node::new(&fx, 1);
    if !fx.set_limits(1 << 19, 1 << 20) || !node.write_pages(0..16, 0x31) {
        return TestResult::Fail("could not set up the dirty pages");
    }
    if poll(fx.bdi.__flusher_pass()) != Some(0) {
        return TestResult::Fail("the flusher wrote with nothing asking it to");
    }
    // What `narf_memory::reclaim::try_to_free` calls when it falls short.
    narf_memory::reclaim::wake_flushers();
    if !fx.bdi.flusher_pending() {
        return TestResult::Fail("reclaim did not wake the flusher");
    }
    if poll(fx.bdi.__flusher_pass()) != Some(16) || fx.disk.writes() != 16 {
        return TestResult::Fail("the flusher did not write what reclaim asked for");
    }
    // Clean again, the pages are reclaim's to take.
    if node.wb.mapping_tagged_dirty() || node.mapping.drop_clean_range(0, 16) != 16 {
        return TestResult::Fail("written pages could not be reclaimed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/writeback",
    smoke_writeback_reclaim_wakes_flusher
);

/// The work item itself: asked to write, the flusher runs on the writeback
/// workqueue with nobody calling it by hand.
fn smoke_writeback_flusher_runs_on_workqueue() -> TestResult {
    let fx = Fixture::new("wb-test-workqueue");
    let node = Node::new(&fx, 1);
    if !node.write_pages(0..16, 0x41) {
        return TestResult::Fail("could not write to the page cache");
    }
    fx.bdi.start_writeback(WbReason::Sync);
    // The flusher is a work item: run executor rounds (its worker) until it
    // has written, as the workqueue's own tests do.
    let end = narf_time::monotonic_ns() + 5_000_000_000;
    while fx.disk.writes() < 16 && narf_time::monotonic_ns() < end {
        let _ = narf_scheduler::poll_one_round();
        core::hint::spin_loop();
    }
    if fx.disk.writes() != 16 {
        return TestResult::Fail("the flusher work did not write the dirty pages");
    }
    poll(writeback::sync_inodes_sb(&fx.bdi));
    if node.wb.state() & I_DIRTY != 0 {
        return TestResult::Fail("the flusher left the inode dirty");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/writeback",
    smoke_writeback_flusher_runs_on_workqueue
);

/// The `/proc/sys/vm` dirty knobs: ratio and bytes exclude each other, bad
/// values are refused, the thresholds follow them, a shorter
/// `dirty_expire_centisecs` makes the periodic pass write sooner, and
/// `dirty_writeback_centisecs = 0` turns the periodic pass off.
fn smoke_writeback_knobs_are_live() -> TestResult {
    let fx = Fixture::new("wb-test-knobs");
    if dirty_throttle::set_dirty_bytes(64 * PAGE).is_err()
        || dirty_throttle::dirty_ratio() != 0
        || dirty_throttle::set_dirty_background_bytes(16 * PAGE).is_err()
        || dirty_throttle::dirty_background_ratio() != 0
    {
        return TestResult::Fail("setting the byte limits did not retire the ratios");
    }
    if dirty_throttle::global_dirty_limits() != (16, 64) {
        return TestResult::Fail("the thresholds do not follow the byte limits");
    }
    if dirty_throttle::set_dirty_ratio(20).is_err()
        || dirty_throttle::dirty_bytes() != 0
        || dirty_throttle::set_dirty_background_ratio(10).is_err()
        || dirty_throttle::dirty_background_bytes() != 0
    {
        return TestResult::Fail("setting the ratios did not retire the byte limits");
    }
    let (background, dirty) = dirty_throttle::global_dirty_limits();
    if background == 0 || background >= dirty {
        return TestResult::Fail("the ratio thresholds are not ordered");
    }
    if dirty_throttle::set_dirty_ratio(101).is_ok()
        || dirty_throttle::set_dirty_bytes(PAGE).is_ok()
        || dirty_throttle::set_dirty_background_bytes(0).is_ok()
    {
        return TestResult::Fail("an out-of-range limit was accepted");
    }
    // A freshly dirtied inode: young at the default thirty seconds, due
    // at once when the expiry is zero.
    let node = Node::new(&fx, 1);
    if !fx.set_limits(1 << 19, 1 << 20)
        || dirty_throttle::set_dirty_writeback_interval(1).is_err()
        || dirty_throttle::set_dirty_expire_interval(3000).is_err()
        || !node.write_pages(0..4, 0x51)
    {
        return TestResult::Fail("could not set up the dirty pages");
    }
    fx.bdi.__expire_periodic_timer();
    if poll(fx.bdi.__flusher_pass()) != Some(0) {
        return TestResult::Fail("an inode younger than dirty_expire_centisecs was written");
    }
    if dirty_throttle::set_dirty_expire_interval(0).is_err() {
        return TestResult::Fail("could not set dirty_expire_centisecs");
    }
    fx.bdi.__expire_periodic_timer();
    if poll(fx.bdi.__flusher_pass()) != Some(4) {
        return TestResult::Fail("lowering dirty_expire_centisecs did not expire the inode");
    }
    // `dirty_writeback_centisecs = 0`: no periodic pass at all.
    if dirty_throttle::set_dirty_writeback_interval(0).is_err() {
        return TestResult::Fail("could not disable periodic writeback");
    }
    // The change woke the flusher; let that pass.
    poll(fx.bdi.__flusher_pass());
    let written = fx.disk.writes();
    let late = Node::new(&fx, 2);
    if !late.write_pages(0..4, 0x52) {
        return TestResult::Fail("could not write to the page cache");
    }
    fx.bdi.__expire_periodic_timer();
    if poll(fx.bdi.__flusher_pass()) != Some(0) || fx.disk.writes() != written {
        return TestResult::Fail("periodic writeback ran with dirty_writeback_centisecs = 0");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/writeback", smoke_writeback_knobs_are_live);

/// A memory-cleaning pass stops at `nr_to_write` and a cyclic one resumes
/// where the last stopped; a folio redirtied while it was being written is
/// written again.
fn smoke_writeback_iter_honours_the_control() -> TestResult {
    let fx = Fixture::new("wb-test-iter");
    let node = Node::new(&fx, 1);
    if !node.write_pages(0..8, 0x61) {
        return TestResult::Fail("could not write to the page cache");
    }
    let mut wbc = WritebackControl::flush_range(0, u64::MAX);
    wbc.range_cyclic = true;
    wbc.nr_to_write = 3;
    if poll(writeback::filemap_fdatawrite_wbc(&node.wb, &mut wbc)) != Some(Ok(())) {
        return TestResult::Fail("a bounded pass failed");
    }
    if fx.disk.writes() != 3 || wbc.nr_to_write != 0 || fx.disk.page(1, 3).is_some() {
        return TestResult::Fail("the pass did not stop at nr_to_write");
    }
    wbc.nr_to_write = 3;
    poll(writeback::filemap_fdatawrite_wbc(&node.wb, &mut wbc));
    if fx.disk.writes() != 6 || fx.disk.page(1, 5) != Some(0x61) || fx.disk.page(1, 6).is_some() {
        return TestResult::Fail("the cyclic pass did not resume where it stopped");
    }
    // A range pass writes only its range, whatever is dirty outside it.
    let mut wbc = WritebackControl::flush_range(7 * PAGE, 8 * PAGE - 1);
    poll(writeback::filemap_fdatawrite_wbc(&node.wb, &mut wbc));
    if fx.disk.writes() != 7 || fx.disk.page(1, 7) != Some(0x61) || fx.disk.page(1, 6).is_some() {
        return TestResult::Fail("a range pass wrote outside its range");
    }
    // A write that lands while the folio is under writeback is not lost.
    let mut wbc = WritebackControl::sync_range(0, u64::MAX);
    if wbc.sync_mode != WbSyncMode::All {
        return TestResult::Fail("sync_range is not an integrity pass");
    }
    let mut iter = node.mapping.writeback_iter();
    let mut error = Ok(());
    let Some(Some(folio)) = poll(iter.next(&mut wbc, &mut error)) else {
        return TestResult::Fail("the last dirty folio was not handed out");
    };
    if folio.page() != 6 || !node.wb.mapping_tagged_writeback() {
        return TestResult::Fail("the folio handed out is not under writeback");
    }
    if !node.write(6, 0x62) {
        return TestResult::Fail("could not write to a folio under writeback");
    }
    folio.end(Ok(()));
    if node.wb.mapping_tagged_writeback() || !node.wb.mapping_tagged_dirty() {
        return TestResult::Fail("a folio redirtied under writeback ended clean");
    }
    poll(writeback::sync_inodes_sb(&fx.bdi));
    if fx.disk.page(1, 6) != Some(0x62) {
        return TestResult::Fail("the write made under writeback never reached the device");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/writeback",
    smoke_writeback_iter_honours_the_control
);

/// A folio that a sync has tagged, and another pass takes and cannot write,
/// is still written by that sync.
fn smoke_writeback_redirtied_folio_stays_tagged() -> TestResult {
    let fx = Fixture::new("wb-test-towrite");
    let node = Node::new(&fx, 1);
    if !node.write_pages(0..2, 0x61) {
        return TestResult::Fail("could not write to the page cache");
    }
    let mut sync = WritebackControl::sync_range(0, u64::MAX);
    let mut iter = node.mapping.writeback_iter();
    let mut error = Ok(());
    let Some(Some(first)) = poll(iter.next(&mut sync, &mut error)) else {
        return TestResult::Fail("the sync found nothing to write");
    };
    let mut flush = WritebackControl::flush_range(PAGE, 2 * PAGE - 1);
    let mut other = node.mapping.writeback_iter();
    let mut other_error = Ok(());
    let Some(Some(second)) = poll(other.next(&mut flush, &mut other_error)) else {
        return TestResult::Fail("the other pass found nothing to write");
    };
    second.redirty(&mut flush);
    first.end(Ok(()));
    match poll(iter.next(&mut sync, &mut error)) {
        Some(Some(folio)) if folio.page() == 1 => folio.end(Ok(())),
        _ => return TestResult::Fail("the sync passed over a folio it had tagged"),
    }
    if !matches!(poll(iter.next(&mut sync, &mut error)), Some(None)) || error.is_err() {
        return TestResult::Fail("the sync did not end after its folios");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/writeback",
    smoke_writeback_redirtied_folio_stays_tagged
);

/// A failed write is recorded on the mapping and on the superblock, each
/// reported once (`fsync`, `syncfs`), and the folio is not left dirty to be
/// retried for ever.
fn smoke_writeback_error_is_reported_once() -> TestResult {
    let fx = Fixture::new("wb-test-error");
    let node = Node::new(&fx, 1);
    if !node.write_pages(0..1, 0x71) {
        return TestResult::Fail("could not write to the page cache");
    }
    fx.disk.fail.store(true, Ordering::Release);
    poll(writeback::writeback_inodes_sb(&fx.bdi, WbReason::Sync));
    if node.wb.mapping_tagged_dirty() || node.wb.mapping_tagged_writeback() {
        return TestResult::Fail("a folio whose write failed stayed dirty");
    }
    fx.disk.fail.store(false, Ordering::Release);
    let io = Err(FsError::Io(narf_block::BlockError::IOError));
    if poll(writeback::filemap_write_and_wait_range(
        &node.wb,
        0,
        u64::MAX,
    )) != Some(io)
    {
        return TestResult::Fail("fsync did not report the background write error");
    }
    if poll(writeback::filemap_write_and_wait_range(
        &node.wb,
        0,
        u64::MAX,
    )) != Some(Ok(()))
    {
        return TestResult::Fail("the write error was reported twice");
    }
    if fx.bdi.check_errors() != io || fx.bdi.check_errors().is_err() {
        return TestResult::Fail("syncfs did not report the write error exactly once");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/writeback",
    smoke_writeback_error_is_reported_once
);

/// A failed `->write_inode` in a background pass keeps the inode dirty
/// and records the error for `fsync`/`syncfs`, exactly as a failed page
/// write does. Clearing the dirty state let the pass lose a deferred
/// inode and a later `fsync` report success over metadata that never
/// reached the device.
fn smoke_writeback_inode_error_is_kept_dirty_and_reported() -> TestResult {
    let fx = Fixture::new("wb-test-inode-error");
    let node = Node::new(&fx, 1);
    node.note_mapped_store();
    fx.disk.fail_inode.store(true, Ordering::Release);
    poll(writeback::writeback_inodes_sb(&fx.bdi, WbReason::Sync));
    if fx.disk.inode_writes.load(Ordering::Acquire) != 1 {
        return TestResult::Fail("the background pass did not try to write the inode");
    }
    if node.wb.state() & I_DIRTY == 0 {
        return TestResult::Fail("a failed write_inode left the inode clean");
    }
    let io = Err(FsError::Io(narf_block::BlockError::IOError));
    if node.wb.check_errors() != io || node.wb.check_errors().is_err() {
        return TestResult::Fail("fsync did not report the inode write error exactly once");
    }
    if fx.bdi.check_errors() != io || fx.bdi.check_errors().is_err() {
        return TestResult::Fail("syncfs did not report the inode write error exactly once");
    }
    // Still dirty, so the next sync retries the inode write itself.
    fx.disk.fail_inode.store(false, Ordering::Release);
    if poll(writeback::sync_inode_metadata(&node.wb, true)) != Some(Ok(())) {
        return TestResult::Fail("the retried inode write failed");
    }
    if fx.disk.inode_writes.load(Ordering::Acquire) != 2 || node.wb.state() & I_DIRTY != 0 {
        return TestResult::Fail("the inode was not rewritten and cleaned by the retry");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/writeback",
    smoke_writeback_inode_error_is_kept_dirty_and_reported
);

/// An integrity writeback that keeps hitting `OutOfMemory` gives up after
/// a bounded number of retries instead of looping for ever, and the error
/// is recorded on the mapping so the sync that waited reports it.
fn smoke_writeback_oom_retries_are_capped() -> TestResult {
    let fx = Fixture::new("wb-test-oom-cap");
    let node = OomNode::new(&fx, 1);
    if !node.write(0, 0x71) {
        return TestResult::Fail("could not set up the dirty page");
    }
    let mut write = core::pin::pin!(writeback::write_inode_now(&node.wb, true));
    let end = narf_time::monotonic_ns() + 10_000_000_000;
    let result = loop {
        if let Some(result) = poll_mut(&mut write) {
            break result;
        }
        if narf_time::monotonic_ns() >= end {
            return TestResult::Fail("an out-of-memory write did not give up");
        }
        let _ = narf_scheduler::poll_one_round();
    };
    if result != Err(FsError::OutOfMemory) {
        return TestResult::Fail("an out-of-memory write did not report OutOfMemory");
    }
    if node.calls.load(Ordering::Acquire) != writeback::MAX_OOM_RETRIES + 1 {
        return TestResult::Fail("an out-of-memory write was retried without a cap");
    }
    if node.wb.check_errors() != Err(FsError::OutOfMemory) {
        return TestResult::Fail("the capped out-of-memory error was not recorded on the mapping");
    }
    if node.wb.check_errors() != Ok(()) {
        return TestResult::Fail("the out-of-memory error was reported twice");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/writeback",
    smoke_writeback_oom_retries_are_capped
);

/// Writeback keeps a dirty linked inode's node, but not an unlinked one's:
/// that is evicted at its last reference and its pages are never written.
fn smoke_writeback_unlinked_inode_is_not_kept() -> TestResult {
    let fx = Fixture::new("wb-test-unlink");
    let node = Node::new(&fx, 1);
    if !node.write_pages(0..4, 0x81) {
        return TestResult::Fail("could not write to the page cache");
    }
    if TcbArc::strong_count(&node) != 2 {
        return TestResult::Fail("a dirty inode is not held for writeback");
    }
    node.wb.clear_nlink();
    if TcbArc::strong_count(&node) != 1 {
        return TestResult::Fail("an unlinked inode is still held for writeback");
    }
    // A name for it (`linkat` of an `O_TMPFILE` file), and gone again.
    node.wb.restore_nlink();
    if TcbArc::strong_count(&node) != 2 {
        return TestResult::Fail("a dirty inode that got a link is not held for writeback");
    }
    node.wb.clear_nlink();
    drop(node);
    if fx.bdi.__listed_inodes() != 0 || fx.bdi.stat_sum(WbStat::Reclaimable) != 0 {
        return TestResult::Fail("an evicted inode left dirty state behind");
    }
    poll(writeback::sync_inodes_sb(&fx.bdi));
    if fx.disk.writes() != 0 {
        return TestResult::Fail("the pages of a deleted file were written");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/writeback",
    smoke_writeback_unlinked_inode_is_not_kept
);

/// A page that leaves the cache under a mapping is taken out of the mapping, and
/// takes no store until then: the access is made again, on the page that the file
/// has by that time. So no store goes to a page that nobody writes back.
fn smoke_writeback_mapped_page_outside_the_cache_takes_no_store() -> TestResult {
    const ANCHOR: usize = 0x5eed_0002;
    static UNMAPPED: AtomicUsize = AtomicUsize::new(0);
    fn unmap(anchor: usize, pages: &[(u64, u64)]) {
        if anchor == ANCHOR && pages.iter().any(|&(offset, _)| offset == 0) {
            UNMAPPED.fetch_add(1, Ordering::AcqRel);
        }
    }

    UNMAPPED.store(0, Ordering::Release);
    let fx = Fixture::new("wb-test-orphan");
    let node = Node::new(&fx, 1);
    let Some(folio) = node.folio(0) else {
        return TestResult::Fail("could not fill the page");
    };
    let before = page_cache::__swap_unmap_hook(Some(unmap));
    let phys = node.mapping.mmap_frame(&folio, ANCHOR);
    let result = (|| {
        if node.mapping.invalidate_range(0, 1) != 1 || UNMAPPED.load(Ordering::Acquire) == 0 {
            return Err("an invalidated page stayed in the mapping");
        }
        // The mapping of this test is still there: a fault between the two.
        if !page_cache::mapped_folio_write_fault(phys) {
            return Err("a store that is to be made again was refused");
        }
        if page_cache::mapped_folio_write_enabled(phys) != Some(false) {
            return Err("a page outside the cache can be stored to");
        }
        // Who faulted does not wait for the work item, which may have come first.
        page_cache::unmap_left_pages();
        if !wait_until(2_000_000_000, || UNMAPPED.load(Ordering::Acquire) >= 2) {
            return Err("a page that a store found outside the cache stayed in the mapping");
        }
        if node.mapping.mmap_cached_frame(&folio, ANCHOR).is_some() {
            return Err("a page outside the cache was mapped again");
        }
        if node.wb.state() & I_DIRTY != 0 || node.mapping.mark_folio_dirty(&folio) {
            return Err("a page outside the cache made the inode dirty");
        }
        let Some(fresh) = node.folio(0) else {
            return Err("could not fill the page again");
        };
        if node.mapping.mark_folio_dirty(&folio) || !node.mapping.mark_folio_dirty(&fresh) {
            return Err("the page that took the place of another was taken for it");
        }
        Ok(())
    })();
    page_cache::release_mapped_folio(phys);
    page_cache::__swap_unmap_hook(before);
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "filesystem/writeback",
    smoke_writeback_mapped_page_outside_the_cache_takes_no_store
);

/// A page handed to a shared mapping is writable only while dirty: the
/// first store is reported and dirties page and inode (`page_mkwrite`),
/// writeback makes the page read-only again (`folio_mkclean`), and a second
/// store is written back too.
fn smoke_writeback_mapped_page_dirties_on_store() -> TestResult {
    let fx = Fixture::new("wb-test-mmap");
    let node = Node::new(&fx, 1);
    let Some(folio) = node.folio(0) else {
        return TestResult::Fail("could not fill the page");
    };
    let phys = node.mapping.mmap_frame(&folio, 0x5eed_0000);
    let result = (|| {
        if page_cache::mapped_folio_write_enabled(phys) != Some(false) {
            return Err("a clean mapped page is writable");
        }
        if node.wb.state() & I_DIRTY != 0 || fx.bdi.has_dirty_io() {
            return Err("mapping a page dirtied it");
        }
        for byte in [0x91u8, 0x92] {
            // The store: the write-protect fault, then the store itself.
            if !page_cache::mapped_folio_write_fault(phys) {
                return Err("the store to a mapped page was not taken");
            }
            if page_cache::mapped_folio_write_enabled(phys) != Some(true) {
                return Err("a dirty mapped page is not writable");
            }
            folio.write(0, &[byte]);
            if node.wb.state() & I_DIRTY_PAGES == 0 || !node.wb.__on_io_list() {
                return Err("a store through a mapping did not dirty the inode");
            }
            let synced = poll(writeback::filemap_write_and_wait_range(
                &node.wb,
                0,
                u64::MAX,
            ));
            if synced != Some(Ok(())) || fx.disk.page(1, 0) != Some(byte) {
                return Err("the stored byte did not reach the device");
            }
            if page_cache::mapped_folio_write_enabled(phys) != Some(false) {
                return Err("a written page is still writable through its mapping");
            }
        }
        // Clean and mapped: nothing more is written.
        poll(writeback::sync_inodes_sb(&fx.bdi));
        if fx.disk.writes() != 2 {
            return Err("a mapped page nobody stored to was written");
        }
        Ok(())
    })();
    page_cache::release_mapped_folio(phys);
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "filesystem/writeback",
    smoke_writeback_mapped_page_dirties_on_store
);

/// Writeback's mkclean, seen from a second CPU: the peer stores through
/// the mapping on its CPU (faulting and dirtying, as a writable mapping
/// does), this CPU writes the page back, and the peer's next store must
/// fault again — the page is read-only on that CPU too — and dirty the
/// page again.
///
/// This checks the mkclean state change is visible cross-CPU and the
/// fault path works when taken there. It does not check the PTE/TLB
/// shootdown itself: no real address space maps the page here, so
/// `write_protect_pages` has no PTE to reinstall; the shootdown half is
/// covered by `interrupts/tlb_smp`.
fn smoke_writeback_mkclean_seen_by_second_cpu() -> TestResult {
    let Some(&cpu) = peers().first() else {
        return TestResult::Skip("needs a second CPU");
    };
    let fx = Fixture::new("wb-test-mkclean-smp");
    let node = Node::new(&fx, 1);
    let Some(folio) = node.folio(0) else {
        return TestResult::Fail("could not fill the page");
    };
    let phys = node.mapping.mmap_frame(&folio, 0x5eed_0000);
    let result = (|| {
        if page_cache::mapped_folio_write_enabled(phys) != Some(false) {
            return Err("a clean mapped page is writable");
        }
        // The peer's first store, on its CPU: faults and dirties.
        let first = Arc::new(MkcleanPeer::new());
        let peer = Arc::clone(&first);
        let stored = folio.clone();
        narf_scheduler::spawn_with_spec(
            async move {
                let outcome = (|| {
                    if narf_lib::percpu::current_cpu() != cpu {
                        return Err("the first store did not run on the peer CPU");
                    }
                    if !page_cache::mapped_folio_write_fault(phys) {
                        return Err("the peer's first store was not taken");
                    }
                    if page_cache::mapped_folio_write_enabled(phys) != Some(true) {
                        return Err("a dirty mapped page is not writable on the peer");
                    }
                    stored.write(0, &[0x91]);
                    Ok(())
                })();
                peer.finish(outcome);
            },
            pinned(cpu),
        );
        if !wait_until(2_000_000_000, || first.done.load(Ordering::Acquire)) {
            return Err("the peer never stored through the mapping");
        }
        if let Some(why) = *first.failed.lock() {
            return Err(why);
        }
        // This CPU writes the page back: mkclean clears the dirty flag.
        let synced = poll(writeback::filemap_write_and_wait_range(
            &node.wb,
            0,
            u64::MAX,
        ));
        if synced != Some(Ok(())) || fx.disk.page(1, 0) != Some(0x91) {
            return Err("the stored byte did not reach the device");
        }
        if page_cache::mapped_folio_write_enabled(phys) != Some(false) {
            return Err("a written page is still writable");
        }
        // The peer's next store, on its CPU: the page is read-only there
        // too, so it faults again and dirties the page again.
        let second = Arc::new(MkcleanPeer::new());
        let peer = Arc::clone(&second);
        let stored = folio.clone();
        narf_scheduler::spawn_with_spec(
            async move {
                let outcome = (|| {
                    if narf_lib::percpu::current_cpu() != cpu {
                        return Err("the second store did not run on the peer CPU");
                    }
                    if page_cache::mapped_folio_write_enabled(phys) != Some(false) {
                        return Err("a written page is still writable on the peer");
                    }
                    if !page_cache::mapped_folio_write_fault(phys) {
                        return Err("the peer's store after mkclean was not taken");
                    }
                    if page_cache::mapped_folio_write_enabled(phys) != Some(true) {
                        return Err("a re-dirtied page is not writable on the peer");
                    }
                    stored.write(0, &[0x92]);
                    Ok(())
                })();
                peer.finish(outcome);
            },
            pinned(cpu),
        );
        if !wait_until(2_000_000_000, || second.done.load(Ordering::Acquire)) {
            return Err("the peer never stored after the writeback");
        }
        if let Some(why) = *second.failed.lock() {
            return Err(why);
        }
        // The re-dirtied byte reaches the device on the next writeback.
        let synced = poll(writeback::filemap_write_and_wait_range(
            &node.wb,
            0,
            u64::MAX,
        ));
        if synced != Some(Ok(())) || fx.disk.page(1, 0) != Some(0x92) {
            return Err("the re-dirtied byte did not reach the device");
        }
        if page_cache::mapped_folio_write_enabled(phys) != Some(false) {
            return Err("a written page is still writable through its mapping");
        }
        Ok(())
    })();
    page_cache::release_mapped_folio(phys);
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "filesystem/writeback",
    smoke_writeback_mkclean_seen_by_second_cpu
);
