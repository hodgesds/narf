// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux block/blk-cgroup.c (blkcg_bio_issue_init, blk_cgroup_bio_start),
// block/blk-throttle.c (blk_throtl_bio, tg_may_dispatch).
// Linux kernel credits: see LICENSES.md.

//! cgroup-v2 `io` controller seam (feature `cgroup`).
//!
//! The cgroupfs `io` controller (`narf_filesystem::cgroupfs::io`) installs
//! one hook here the first time an `io` state is created. Every request a
//! registered device's guard ([`crate::disk_policy::PolicyGuard`]) or its
//! queue sends to the driver is first offered to the hook with the
//! submitting task, the device it is charged to, its direction and size.
//! The hook charges it to `io.stat` along the task's cgroup chain and
//! answers how long `io.max` holds it back; the guard then waits that long
//! before the request goes to the device (`blk_throtl_bio`).
//!
//! ## What a request is charged to
//!
//! Linux accounts a cgroup's I/O per whole disk (`io.stat` and `io.max`
//! name disks, never partitions). The registry gives each guard its
//! *unit*: the registration's own name for a whole disk and for a device
//! of its own (a device-mapper or encrypted view, which Linux also lists
//! as a disk), the disk's name for a partition window straight on the raw
//! driver, and none for a window on the guarded disk, whose requests the
//! disk's guard charges when they reach it. A request is therefore
//! charged once per disk it passes through, as a bio is in Linux.
//!
//! ## Attribution
//!
//! The hook runs in the submitting task's context: when the guard is
//! entered, or, for a queued request, when it is submitted, before its
//! future is awaited. The controller charges the process the running task
//! belongs to; requests issued with no owning process (writeback and
//! other kernel-internal I/O) are neither charged nor throttled. Linux
//! charges writeback to the cgroup that dirtied the page (cgroup
//! writeback), which NARF does not track.

use core::sync::atomic::{AtomicUsize, Ordering};

/// Direction of a request as the io controller sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IoDir {
    /// A data read (`rbytes`/`rios`; `rbps`/`riops`).
    Read,
    /// A data write or write-zeroes (`wbytes`/`wios`; `wbps`/`wiops`).
    Write,
    /// A discard (`dbytes`/`dios`). `io.max` limits it as a write, as
    /// blk-throttle does (`op_is_write`).
    Discard,
}

/// Hook signature: `(unit, dir, bytes) -> delay_ns`, called in the
/// submitting task's context. `unit` is the registry name of the disk the
/// request is charged to. The answer is how many nanoseconds the request
/// waits before it may go to the device (0: at once).
pub type IoCgroupHook = fn(unit: &'static str, dir: IoDir, bytes: u64) -> u64;

/// Installed hook, as a `fn` pointer round-tripped through `usize`
/// (`0` = not installed).
static IO_CGROUP_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Install the cgroup-v2 `io` hook. Called by the cgroupfs `io`
/// controller (lazily, from its first `new_state`). Last writer wins;
/// storing the same pointer twice is harmless.
pub fn install_cgroup_io_hook(h: IoCgroupHook) {
    IO_CGROUP_HOOK.store(h as usize, Ordering::Release);
}

/// Charge a request of `bytes` in `dir` on `unit` to the running task's
/// cgroup and return how long `io.max` holds it back, in nanoseconds.
/// No hook or no unit: nothing is charged and nothing waits.
pub(crate) fn charge(unit: Option<&'static str>, dir: IoDir, bytes: u64) -> u64 {
    let Some(unit) = unit else {
        return 0;
    };
    let ptr = IO_CGROUP_HOOK.load(Ordering::Acquire);
    if ptr == 0 {
        return 0;
    }
    // SAFETY: `ptr` is non-zero and was stored by `install_cgroup_io_hook`
    // from an `IoCgroupHook`; a fn pointer round-trips through `usize`
    // unchanged, so this is the same live function with the same signature.
    let f: IoCgroupHook = unsafe { core::mem::transmute::<usize, IoCgroupHook>(ptr) };
    f(unit, dir, bytes)
}

/// The direction of a queued request's operation.
pub(crate) fn dir_of(op: crate::BlockOp) -> IoDir {
    match op {
        crate::BlockOp::Read => IoDir::Read,
        crate::BlockOp::Write { .. } | crate::BlockOp::WriteZeroes => IoDir::Write,
        crate::BlockOp::Trim => IoDir::Discard,
    }
}

/// Hold the calling task back for `delay_ns` before a synchronous request
/// goes to the device. Interrupts deliverable and not in a handler: the
/// task yields its CPU to the executor between checks, as a contended
/// driver gate does, so other tasks run while it waits. Otherwise (a
/// caller with interrupts masked, the kernel-test harness) it waits on
/// this CPU with the sleep pumps ticking.
pub(crate) fn wait_sync(delay_ns: u64) {
    if delay_ns == 0 {
        return;
    }
    let until = narf_time::monotonic_ns().saturating_add(delay_ns);
    while narf_time::monotonic_ns() < until {
        let yielded = narf_arch::interrupts_enabled()
            && !narf_lib::context::in_irq()
            && narf_scheduler::cooperative_yield();
        if !yielded {
            narf_scheduler::sleep_pumps::run();
            core::hint::spin_loop();
        }
    }
}

/// A registered device's queue as a cgroup member sees it: each request is
/// charged when it is submitted and, when `io.max` holds it back, goes to
/// the queue underneath only after that long (`throtl_pending_timer_fn`
/// dispatching a throttled bio). A request not held back is submitted at
/// once, so it keeps its place in the stage behind it.
pub(crate) struct CgroupQueue {
    inner: alloc::sync::Arc<dyn crate::BlockQueue>,
    unit: &'static str,
    /// Bytes per block of the requests submitted here.
    lba_size: u64,
}

impl CgroupQueue {
    pub(crate) fn new(
        inner: alloc::sync::Arc<dyn crate::BlockQueue>,
        unit: &'static str,
        lba_size: u32,
    ) -> Self {
        Self {
            inner,
            unit,
            lba_size: u64::from(lba_size),
        }
    }

    fn bytes(&self, blocks: u64) -> u64 {
        blocks.saturating_mul(self.lba_size)
    }

    /// `submit` now, or after `delay_ns` on a timer.
    fn after<T: Send + 'static>(
        &self,
        delay_ns: u64,
        go: impl FnOnce(
                &dyn crate::BlockQueue,
            )
                -> core::pin::Pin<alloc::boxed::Box<dyn core::future::Future<Output = T> + Send>>
            + Send
            + 'static,
    ) -> core::pin::Pin<alloc::boxed::Box<dyn core::future::Future<Output = T> + Send>> {
        if delay_ns == 0 {
            return go(&*self.inner);
        }
        let inner = self.inner.clone();
        alloc::boxed::Box::pin(async move {
            narf_time::sleep_ns(delay_ns).await;
            go(&*inner).await
        })
    }
}

impl core::fmt::Debug for CgroupQueue {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CgroupQueue")
            .field("unit", &self.unit)
            .finish_non_exhaustive()
    }
}

impl crate::BlockQueue for CgroupQueue {
    fn limits(&self) -> crate::QueueLimits {
        self.inner.limits()
    }
    fn submit(&self, req: crate::BlockRequest) -> crate::BoxedCompletion {
        let bytes = self.bytes(req.blocks.into());
        let delay = charge(Some(self.unit), dir_of(req.op), bytes);
        self.after(delay, move |q| q.submit(req))
    }
    fn submit_sg(&self, req: crate::SgRequest) -> crate::BoxedCompletion {
        let bytes = self.bytes(req.blocks.into());
        let delay = charge(Some(self.unit), dir_of(req.op), bytes);
        self.after(delay, move |q| q.submit_sg(req))
    }
    fn supports_sg(&self) -> bool {
        self.inner.supports_sg()
    }
    /// Carries no data: not charged, never held back.
    fn flush(&self) -> crate::BoxedResult {
        self.inner.flush()
    }
    fn cancel(&self, tag: u64) -> crate::BoxedCancel {
        self.inner.cancel(tag)
    }
    fn in_flight(&self) -> usize {
        self.inner.in_flight()
    }
    fn discard(&self, range: crate::LbaRange) -> crate::BoxedResult {
        let bytes = self.bytes(range.blocks);
        let delay = charge(Some(self.unit), IoDir::Discard, bytes);
        self.after(delay, move |q| q.discard(range))
    }
    fn supports_discard(&self) -> bool {
        self.inner.supports_discard()
    }
}
