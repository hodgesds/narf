// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The per-address-space VMA lock, and its exclusion against swap I/O.
//!
//! Linux takes `mmap_lock` for read around a swap-in fault, and swap-out
//! holds the folio lock and the page-table lock, so `mprotect`, `munmap`,
//! `mremap` and `fork` sleep until the page they meet has settled. Here a
//! VMA operation runs inside interrupts-off spinlocks and cannot sleep on a
//! page it finds mid-transfer, so its caller waits *before* it takes the
//! first of them:
//!
//! - a swap-out or swap-in batch registers itself with
//!   [`VmaLock::begin_swap_transition`] before it marks its first page and
//!   stays registered until every page has settled;
//! - [`VmaLock::quiesce_swap`] announces a writer and waits for the
//!   registered batches to finish. While a writer is announced no new batch
//!   starts: a fault waits, and reclaim leaves the pages for its next pass.
//!   Batches are bounded, so the writer always gets in;
//! - [`VmaLock::lock`] announces a writer too, but never waits for a batch,
//!   because its callers may hold other spinlocks. An operation that was not
//!   preceded by `quiesce_swap` can therefore find pages in transit, and
//!   refuses the range.
//!
//! The announcement and the registration are a store-then-load on each side
//! (both sequentially consistent), so at least one of the two sees the other.

use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

use narf_lib::sync::{IrqSafeSpinLock, IrqSafeSpinLockGuard};

/// Let other tasks run for a moment; the argument counts the calls of one
/// wait, so that a long one can sleep instead of yielding. `false` when the
/// caller is not a task that can, in which case it did nothing.
pub type VmaWaitHook = fn(u32) -> bool;

static WAIT_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Install the hook that waits for swap I/O.
pub fn install_vma_wait_hook(hook: VmaWaitHook) {
    WAIT_HOOK.store(hook as usize, Ordering::Release);
}

/// How long a caller that is not a task waits for the batches in flight, in
/// spin-loop hints. One of them may belong to a task this CPU can only get
/// back to once the caller returns, so the wait must end; the operation then
/// refuses the pages still in transit.
const NO_TASK_SPINS: u32 = 1 << 14;

/// Let the owner of a swap transition run, for the `attempt`th time in this
/// wait. Returns whether the caller is a task, and so may wait for as long as
/// it takes. The caller holds no spinlock.
pub(super) fn pause(attempt: u32) -> bool {
    let raw = WAIT_HOOK.load(Ordering::Acquire);
    if raw != 0 {
        // SAFETY: only `VmaWaitHook` function pointers are stored.
        let hook: VmaWaitHook = unsafe { core::mem::transmute(raw) };
        if hook(attempt) {
            return true;
        }
    }
    // The batch may be waiting for this CPU to acknowledge its shootdown.
    narf_lib::sync::service_masked_work();
    core::hint::spin_loop();
    false
}

/// See the module documentation.
#[derive(Debug)]
pub(super) struct VmaLock {
    lock: IrqSafeSpinLock<()>,
    /// VMA operations holding the lock or waiting for it.
    writers: AtomicU32,
    /// Swap batches with pages in transit.
    transitions: AtomicU32,
}

impl VmaLock {
    pub(super) const fn new() -> Self {
        Self {
            lock: IrqSafeSpinLock::new(()),
            writers: AtomicU32::new(0),
            transitions: AtomicU32::new(0),
        }
    }

    /// Keep swap batches out until the guard is dropped, and wait for those
    /// in flight, or, if the caller is not a task, for [`NO_TASK_SPINS`].
    pub(super) fn quiesce_swap(&self) -> SwapQuiesced<'_> {
        self.writers.fetch_add(1, Ordering::SeqCst);
        let quiesced = SwapQuiesced { owner: self };
        let mut attempt = 0;
        while self.transitions.load(Ordering::SeqCst) != 0 {
            if !pause(attempt) && attempt >= NO_TASK_SPINS {
                break;
            }
            attempt = attempt.saturating_add(1);
        }
        quiesced
    }

    /// Begin a VMA operation.
    pub(super) fn lock(&self) -> VmaLockGuard<'_> {
        self.writers.fetch_add(1, Ordering::SeqCst);
        VmaLockGuard {
            owner: self,
            _guard: self.lock.lock(),
        }
    }

    /// Whether a VMA operation runs or waits, so that no batch may start.
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    pub(super) fn excludes_swap(&self) -> bool {
        self.writers.load(Ordering::SeqCst) != 0
    }

    /// Register a swap batch, or `None` while a VMA operation runs or waits.
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    pub(super) fn begin_swap_transition(&self) -> Option<SwapTransition<'_>> {
        if self.excludes_swap() {
            return None;
        }
        self.transitions.fetch_add(1, Ordering::SeqCst);
        // Deregisters again if it is dropped below.
        let transition = SwapTransition { owner: self };
        (!self.excludes_swap()).then_some(transition)
    }
}

/// A running VMA operation.
#[derive(Debug)]
pub(super) struct VmaLockGuard<'a> {
    owner: &'a VmaLock,
    _guard: IrqSafeSpinLockGuard<'a, ()>,
}

impl Drop for VmaLockGuard<'_> {
    fn drop(&mut self) {
        // The operation's changes are published, so a batch may start now,
        // before the spinlock itself is released just after this.
        self.owner.writers.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Swap batches are kept out, see
/// [`AddressSpace::quiesce_swap`](super::AddressSpace::quiesce_swap).
#[derive(Debug)]
#[must_use = "swap batches may start again once this is dropped"]
pub struct SwapQuiesced<'a> {
    owner: &'a VmaLock,
}

impl Drop for SwapQuiesced<'_> {
    fn drop(&mut self) {
        self.owner.writers.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A registered swap batch: hold it until no page is left in transit.
#[derive(Debug)]
pub(super) struct SwapTransition<'a> {
    owner: &'a VmaLock,
}

impl Drop for SwapTransition<'_> {
    fn drop(&mut self) {
        self.owner.transitions.fetch_sub(1, Ordering::SeqCst);
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// A batch and a VMA operation exclude each other in both orders, and
    /// neither the lock nor a caller that cannot sleep waits for ever.
    fn smoke_vma_lock_excludes_swap_batches() -> TestResult {
        let vma = VmaLock::new();
        let Some(batch) = vma.begin_swap_transition() else {
            return TestResult::Fail("an idle address space refused a batch");
        };
        // Batches do not exclude one another.
        match vma.begin_swap_transition() {
            Some(second) => drop(second),
            None => return TestResult::Fail("two batches excluded each other"),
        }
        // Both return although the batch is still in flight.
        drop(vma.lock());
        drop(vma.quiesce_swap());
        drop(batch);
        {
            let _guard = vma.lock();
            if vma.begin_swap_transition().is_some() {
                return TestResult::Fail("a batch started inside a VMA operation");
            }
            if vma.transitions.load(Ordering::SeqCst) != 0 {
                return TestResult::Fail("a refused batch stayed registered");
            }
        }
        {
            let _quiesced = vma.quiesce_swap();
            drop(vma.lock());
            if vma.begin_swap_transition().is_some() {
                return TestResult::Fail("a batch started while swap was quiesced");
            }
        }
        if vma.writers.load(Ordering::SeqCst) != 0 || vma.begin_swap_transition().is_none() {
            return TestResult::Fail("a finished VMA operation still blocks batches");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/swap", smoke_vma_lock_excludes_swap_batches);
}
