// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Registry I/O accounting used by Linux diskstats and sysfs.
//!
//! A request is counted when it is dispatched to the device and while its
//! queue's `iostats` knob is on (Linux `blk_account_io_start` sets
//! `RQF_IO_STAT` only when `blk_queue_io_stat`); one that started while the
//! knob was off is never counted, even if the knob comes back on before it
//! completes. A request merged into another counts as a merge of that one
//! (`blk_account_io_merge_bio`), not as a request of its own.
//!
//! A task is charged for the reads it submits, whatever becomes of them and
//! whatever `iostats` says (`task_io_account_read` in `submit_bio`). It is not
//! charged for writes here: whoever submits those is often only writing back
//! what another task wrote. The page cache charges the task that dirties a
//! page, and a writer without a page cache charges itself
//! ([`account_write`]).
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, Ordering};
use narf_lib::shared_alloc::shared_future;
use narf_lib::sync::{shared_arc, IrqSafeSpinLock, OnceLock};

use crate::{BlockOp, BoxedCompletion};

/// The storage traffic a user process caused (`task_struct::ioac`).
#[derive(Debug, Default)]
pub struct ProcessStorageIo {
    group: Option<Arc<ProcessStorageIo>>,
    read_bytes: AtomicU64,
    write_bytes: AtomicU64,
    /// Dirty page-cache bytes this process caused to never reach disk, by
    /// truncating or evicting them before writeback (Linux
    /// `cancelled_write_bytes`). Charged to the process doing the
    /// truncation, per folio, at the page granularity Linux uses — the
    /// page cache records dirtiness, not the dirtier.
    cancelled_write_bytes: AtomicU64,
}

impl ProcessStorageIo {
    /// A thread owns its counters and retains the process total for late completions.
    pub fn for_thread(group: Arc<Self>) -> Self {
        Self {
            group: Some(group),
            ..Self::default()
        }
    }

    fn each(&self, mut update: impl FnMut(&Self)) {
        update(self);
        if let Some(group) = &self.group {
            update(group);
        }
    }

    /// Read and written bytes.
    pub fn bytes(&self) -> (u64, u64) {
        (
            self.read_bytes.load(Ordering::Relaxed),
            self.write_bytes.load(Ordering::Relaxed),
        )
    }

    /// Bytes cancelled before writeback (see the field doc).
    pub fn cancelled_write_bytes(&self) -> u64 {
        self.cancelled_write_bytes.load(Ordering::Relaxed)
    }

    /// Add `bytes` to the cancelled counter. Saturates like the
    /// task-layer character counters rather than wrapping.
    pub fn add_cancelled_write_bytes(&self, bytes: u64) {
        self.each(|owner| {
            let _ = owner.cancelled_write_bytes.fetch_update(
                Ordering::Relaxed,
                Ordering::Relaxed,
                |value| Some(value.saturating_add(bytes)),
            );
        });
    }
}

type Submitter = fn() -> Option<Arc<ProcessStorageIo>>;
static SUBMITTER: OnceLock<Submitter> = OnceLock::new();

/// Install the task layer's lookup for the submitting process. Kernel
/// workers without a user owner contribute only to device statistics.
pub fn install_submitter(lookup: fn() -> Option<Arc<ProcessStorageIo>>) {
    let _ = SUBMITTER.set(lookup);
}

/// The storage accumulator of the process submitting on this task, if
/// the task layer installed its lookup and this task has an owner.
/// Filesystem code that drops dirty pages before writeback (page-cache
/// truncation) charges the cancellation here, without going through the
/// task table.
pub fn current_submitter() -> Option<Arc<ProcessStorageIo>> {
    SUBMITTER.get().and_then(|lookup| lookup())
}

/// `PGPGIN` and `PGPGOUT`: sectors that were read from and written to all disks.
static SECTORS_IN: AtomicU64 = AtomicU64::new(0);
static SECTORS_OUT: AtomicU64 = AtomicU64::new(0);

/// KiB that were read from disks since boot, and KiB that were written to them, as
/// `/proc/vmstat` has them.
pub fn paged_kb() -> (u64, u64) {
    let kb = |sectors: &AtomicU64| sectors.load(Ordering::Relaxed) / 2;
    (kb(&SECTORS_IN), kb(&SECTORS_OUT))
}

/// `task_io_account_read`: the calling task submits a read of `bytes`, or asks
/// a file server for them.
pub fn account_read(bytes: u64) {
    if let Some(owner) = current_submitter() {
        owner.each(|c| {
            c.read_bytes.fetch_add(bytes, Ordering::Relaxed);
        });
    }
}

/// `task_io_account_write`: the calling task dirtied `bytes` of a page cache,
/// or writes them to a disk without one.
pub fn account_write(bytes: u64) {
    if let Some(owner) = current_submitter() {
        owner.each(|c| {
            c.write_bytes.fetch_add(bytes, Ordering::Relaxed);
        });
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Operation {
    Read,
    Write,
    Discard,
    Flush,
}

impl Operation {
    /// Linux `op_is_write`: 0 for reads, 1 for every operation that
    /// writes (data writes, discards, flushes).
    fn direction(self) -> usize {
        match self {
            Self::Read => 0,
            Self::Write | Self::Discard | Self::Flush => 1,
        }
    }
}

impl From<BlockOp> for Operation {
    fn from(op: BlockOp) -> Self {
        match op {
            BlockOp::Read => Self::Read,
            BlockOp::Write { .. } | BlockOp::WriteZeroes => Self::Write,
            BlockOp::Trim => Self::Discard,
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct Counts {
    completed: u64,
    /// Submissions merged into a request already queued (`merges[]`).
    merged: u64,
    bytes: u64,
    ns: u64,
}

#[derive(Clone, Copy, Debug, Default)]
struct State {
    ops: [Counts; 4],
    in_flight: u64,
    /// `in_flight` split by data direction, as Linux `part_inflight_show`
    /// splits it: reads, then everything that writes (writes, discards,
    /// flushes — `op_is_write`).
    in_flight_rw: [u64; 2],
    last_ns: u64,
    busy_ns: u64,
    weighted_ns: u64,
}

impl State {
    fn advance(&mut self, now: u64) {
        let elapsed = now.saturating_sub(self.last_ns);
        self.last_ns = now.max(self.last_ns);
        if self.in_flight != 0 {
            self.busy_ns = self.busy_ns.wrapping_add(elapsed);
            self.weighted_ns = self
                .weighted_ns
                .wrapping_add(elapsed.wrapping_mul(self.in_flight));
        }
    }
}

/// Cumulative counters for one registration, reset when the device is replaced
/// or its driver asks ([`DiskStats::reset`]).
#[derive(Debug)]
pub struct DiskStats(IrqSafeSpinLock<State>);

impl DiskStats {
    pub(crate) fn new() -> Self {
        Self(IrqSafeSpinLock::new(State::default()))
    }

    /// `part_stat_set_all(part, 0)`: count from zero again. Requests in flight
    /// stay counted.
    pub fn reset(&self) {
        let mut state = self.0.lock();
        *state = State {
            in_flight: state.in_flight,
            in_flight_rw: state.in_flight_rw,
            last_ns: state.last_ns,
            ..State::default()
        };
    }

    /// The 17 Linux block stat fields in ABI order. Sectors are always 512 bytes.
    pub fn linux_fields(&self) -> [u64; 17] {
        let s = {
            let mut state = self.0.lock();
            state.advance(narf_time::monotonic_ns());
            *state
        };
        let [r, w, d, f] = s.ops;
        let ms = |ns: u64| ns / 1_000_000;
        [
            r.completed,
            r.merged,
            r.bytes / 512,
            ms(r.ns),
            w.completed,
            w.merged,
            w.bytes / 512,
            ms(w.ns),
            s.in_flight,
            ms(s.busy_ns),
            ms(s.weighted_ns),
            d.completed,
            d.merged,
            d.bytes / 512,
            ms(d.ns),
            f.completed,
            ms(f.ns),
        ]
    }

    /// Requests in flight by direction — `[reads, writes]`, where
    /// discards and flushes count as writes (Linux `part_inflight_show`,
    /// `/sys/block/<disk>/inflight`).
    pub fn inflight_rw(&self) -> [u64; 2] {
        self.0.lock().in_flight_rw
    }
}

#[derive(Clone)]
pub(crate) struct Accounting {
    pub(crate) local: Arc<DiskStats>,
    charge_submitter: bool,
    // A scanned partition normally translates directly to the raw disk,
    // bypassing the whole-disk guard. Mirror these transfers to that disk.
    pub(crate) raw_parent: Option<Arc<DiskStats>>,
    /// The disk's queue knobs: `iostats` gates the disk counters.
    pub(crate) knobs: Option<Arc<crate::knobs::QueueKnobs>>,
}

impl Accounting {
    pub(crate) fn new(charge_submitter: bool) -> Self {
        Self {
            local: shared_arc(DiskStats::new()),
            raw_parent: None,
            charge_submitter,
            knobs: None,
        }
    }

    fn each(&self, mut f: impl FnMut(&mut State)) {
        f(&mut self.local.0.lock());
        if let Some(parent) = &self.raw_parent {
            f(&mut parent.0.lock());
        }
    }

    /// Whether new requests are counted (`blk_queue_io_stat`).
    fn counting(&self) -> bool {
        self.knobs.as_ref().is_none_or(|k| k.iostats())
    }

    /// The calling task submits `bytes` of `op` (`submit_bio`).
    pub(crate) fn charge(&self, op: Operation, bytes: u64) {
        if !self.charge_submitter {
            return;
        }
        match op {
            Operation::Read => {
                account_read(bytes);
                SECTORS_IN.fetch_add(bytes / 512, Ordering::Relaxed);
            }
            Operation::Write => {
                SECTORS_OUT.fetch_add(bytes / 512, Ordering::Relaxed);
            }
            Operation::Discard | Operation::Flush => {}
        }
    }

    /// A submission of `op` carrying `bytes` that goes to the device at once.
    pub(crate) fn start(&self, op: Operation, bytes: u64) -> Transfer {
        self.charge(op, bytes);
        self.start_request(op, bytes)
    }

    /// One request dispatched to the device.
    pub(crate) fn start_request(&self, op: Operation, bytes: u64) -> Transfer {
        let start_ns = narf_time::monotonic_ns();
        let counted = self.counting();
        if counted {
            self.each(|s| {
                s.advance(start_ns);
                s.in_flight += 1;
                s.in_flight_rw[op.direction()] += 1;
            });
        }
        Transfer {
            accounting: self.clone(),
            op,
            bytes,
            start_ns,
            succeeded: false,
            counted,
        }
    }

    /// A submission of `op` was merged into a queued request.
    pub(crate) fn note_merge(&self, op: Operation) {
        if self.counting() {
            self.each(|s| {
                let c = &mut s.ops[op as usize];
                c.merged = c.merged.wrapping_add(1);
            });
        }
    }
}

pub(crate) struct Transfer {
    accounting: Accounting,
    op: Operation,
    bytes: u64,
    start_ns: u64,
    succeeded: bool,
    /// Started while `iostats` was on: the disk counters track it.
    counted: bool,
}

impl Transfer {
    /// End the request with its outcome (dropping it records it).
    pub(crate) fn complete(mut self, succeeded: bool) {
        self.succeeded = succeeded;
    }

    pub(crate) fn finish<T, E>(mut self, result: Result<T, E>) -> Result<T, E> {
        self.succeeded = result.is_ok();
        result
    }

    /// The driver's `future`, accounted: polled and dropped with allocations
    /// shared, as [`crate::disk_policy::PolicyGuard`] has it.
    pub(crate) fn completion(mut self, future: BoxedCompletion) -> BoxedCompletion {
        shared_future(async move {
            let completion = future.await;
            self.succeeded = completion.result.is_ok();
            drop(self);
            completion
        })
    }
}

impl Drop for Transfer {
    fn drop(&mut self) {
        if !self.counted {
            return;
        }
        let end = narf_time::monotonic_ns();
        let direction = self.op.direction();
        self.accounting.each(|s| {
            s.advance(end);
            s.in_flight -= 1;
            s.in_flight_rw[direction] -= 1;
            let op = &mut s.ops[self.op as usize];
            op.ns = op.ns.wrapping_add(end.saturating_sub(self.start_ns));
            if self.succeeded {
                op.completed = op.completed.wrapping_add(1);
                op.bytes = op.bytes.wrapping_add(self.bytes);
            }
        });
    }
}

fn smoke_overlapping_and_dropped_transfers() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let accounting = Accounting::new(true);
    let a = accounting.start(Operation::Read, 16 * 512);
    let b = accounting.start(Operation::Write, 8 * 512);
    if accounting.local.linux_fields()[8] != 2 {
        return TestResult::Fail("two outstanding transfers");
    }
    drop(b.completion(crate::queue::ready_completion(1, Ok(()))));
    let completion =
        narf_scheduler::block_on_spin(a.completion(crate::queue::ready_completion(2, Ok(()))));
    let fields = accounting.local.linux_fields();
    if completion.user_tag != 2
        || fields[0] != 1
        || fields[2] != 16
        || fields[4] != 0
        || fields[6] != 0
        || fields[8] != 0
    {
        return TestResult::Fail("an unobserved completion cannot report a successful transfer");
    }
    let mut state = State {
        in_flight: 2,
        last_ns: 50,
        ..State::default()
    };
    state.advance(70);
    state.in_flight -= 1;
    state.advance(100);
    if state.busy_ns != 50 || state.weighted_ns != 70 {
        return TestResult::Fail(
            "account overlapping busy intervals once and weight by queue depth",
        );
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("block/stats", smoke_overlapping_and_dropped_transfers);
