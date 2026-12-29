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
//! - [`VmaLock::quiesce_swap`] announces a quiescer and waits for the
//!   registered batches to finish. While one is announced no new batch
//!   starts: a fault waits, and reclaim leaves the pages for its next pass.
//!   Batches are bounded, so the quiescer always gets in; and it first gives
//!   way for a while to a fault that has been kept waiting for long, so that
//!   threads which keep changing mappings do not starve one that only reads;
//! - [`VmaLock::lock`] neither waits nor announces anything, because its
//!   callers may hold other spinlocks. An operation that was not preceded by
//!   `quiesce_swap` can find pages in transit, and refuses the range.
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
pub(crate) const NO_TASK_SPINS: u32 = 1 << 14;

/// Attempts after which a waiting fault counts as starved.
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
const STARVED_AFTER: u32 = 32;
/// Attempts a quiescer gives way to starved faults for. By then the hook has
/// both sleeping, and a starved fault looks several times in between.
const GIVE_WAY: u32 = 24;

/// Let the owner of a swap transition run, for the `attempt`th time in this
/// wait. Returns whether the caller is a task, and so may wait for as long as
/// it takes. The caller holds no spinlock.
pub(crate) fn pause(attempt: u32) -> bool {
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
    /// Holders of a [`SwapQuiesced`], and callers waiting for one.
    quiescers: AtomicU32,
    /// Faults that have waited for long; see [`GIVE_WAY`].
    starved: AtomicU32,
    /// Swap batches with pages in transit.
    transitions: AtomicU32,
}

impl VmaLock {
    pub(super) const fn new() -> Self {
        Self {
            lock: IrqSafeSpinLock::new(()),
            quiescers: AtomicU32::new(0),
            starved: AtomicU32::new(0),
            transitions: AtomicU32::new(0),
        }
    }

    /// Keep swap batches out until the guard is dropped, and wait for those
    /// in flight, or, if the caller is not a task, for [`NO_TASK_SPINS`].
    pub(super) fn quiesce_swap(&self) -> SwapQuiesced<'_> {
        let mut attempt = 0;
        while attempt < GIVE_WAY && self.starved.load(Ordering::Relaxed) != 0 && pause(attempt) {
            attempt += 1;
        }
        self.quiescers.fetch_add(1, Ordering::SeqCst);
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
    pub(super) fn lock(&self) -> IrqSafeSpinLockGuard<'_, ()> {
        self.lock.lock()
    }

    /// Test-only: whether a VMA operation is on now.
    #[cfg(all(feature = "kernel-test", target_arch = "x86_64"))]
    pub(super) fn is_held(&self) -> bool {
        self.lock.try_lock().is_none()
    }

    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    fn excludes_swap(&self) -> bool {
        self.quiescers.load(Ordering::SeqCst) != 0
    }

    /// Register a swap batch, or `None` while swap is quiesced.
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

/// Swap batches are kept out, see
/// [`AddressSpace::quiesce_swap`](super::AddressSpace::quiesce_swap).
#[derive(Debug)]
#[must_use = "swap batches may start again once this is dropped"]
pub struct SwapQuiesced<'a> {
    owner: &'a VmaLock,
}

impl Drop for SwapQuiesced<'_> {
    fn drop(&mut self) {
        self.owner.quiescers.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A fault that waits for a page in transit, or for a quiescer.
#[cfg(target_arch = "x86_64")]
#[derive(Debug)]
pub(super) struct SwapWait<'a> {
    owner: &'a VmaLock,
    attempt: u32,
    /// Pauses in which the caller could not let anything else run.
    spins: u32,
}

#[cfg(target_arch = "x86_64")]
impl<'a> SwapWait<'a> {
    pub(super) fn new(owner: &'a VmaLock) -> Self {
        Self {
            owner,
            attempt: 0,
            spins: 0,
        }
    }

    /// Whether a caller that cannot sleep has waited for long enough.
    pub(super) fn gave_up(&self) -> bool {
        self.spins >= NO_TASK_SPINS
    }

    /// [`pause`] once. The caller holds no spinlock.
    pub(super) fn pause(&mut self) -> bool {
        let paused = pause(self.attempt);
        if !paused {
            self.spins += 1;
        }
        if self.attempt < STARVED_AFTER {
            self.attempt += 1;
            if self.attempt == STARVED_AFTER {
                self.owner.starved.fetch_add(1, Ordering::Relaxed);
            }
        }
        paused
    }
}

#[cfg(target_arch = "x86_64")]
impl Drop for SwapWait<'_> {
    fn drop(&mut self) {
        if self.attempt == STARVED_AFTER {
            self.owner.starved.fetch_sub(1, Ordering::Relaxed);
        }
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

    /// Batches and a quiescer exclude each other in both orders, the lock
    /// itself excludes neither, and a caller that cannot sleep does not wait
    /// for ever.
    fn smoke_vma_lock_excludes_swap_batches() -> TestResult {
        let vma = VmaLock::new();
        let Some(batch) = vma.begin_swap_transition() else {
            return TestResult::Fail("an idle address space refused a batch");
        };
        // Batches do not exclude one another, nor does the lock exclude one.
        let second = {
            let _guard = vma.lock();
            vma.begin_swap_transition()
        };
        if second.is_none() {
            return TestResult::Fail("a batch was refused with nothing quiesced");
        }
        drop(second);
        // Returns although the first batch is still in flight.
        drop(vma.quiesce_swap());
        drop(batch);
        {
            let _quiesced = vma.quiesce_swap();
            if vma.begin_swap_transition().is_some() {
                return TestResult::Fail("a batch started while swap was quiesced");
            }
            if vma.transitions.load(Ordering::SeqCst) != 0 {
                return TestResult::Fail("a refused batch stayed registered");
            }
        }
        #[cfg(target_arch = "x86_64")]
        {
            let mut wait = SwapWait::new(&vma);
            for _ in 0..STARVED_AFTER + 1 {
                wait.pause();
            }
            if vma.starved.load(Ordering::Relaxed) != 1 {
                return TestResult::Fail("a long wait is not counted once");
            }
        }
        if vma.quiescers.load(Ordering::SeqCst) != 0
            || vma.starved.load(Ordering::Relaxed) != 0
            || vma.begin_swap_transition().is_none()
        {
            return TestResult::Fail("something still blocks batches");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/swap", smoke_vma_lock_excludes_swap_batches);
}
