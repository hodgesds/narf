// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The per-address-space VMA lock, and its exclusion against swap I/O.
//!
//! Linux takes `mmap_lock` for read around a swap-in fault, and swap-out
//! holds the folio lock and the page-table lock, so `mprotect`, `munmap`,
//! `mremap` and `fork` sleep until the page they meet has settled. Here a
//! VMA operation runs inside an interrupts-off spinlock and cannot sleep on
//! a page it finds mid-transfer, so it waits *before* it takes the lock:
//!
//! - a swap-out or swap-in batch registers itself with
//!   [`VmaLock::begin_swap_transition`] before it marks its first page and
//!   stays registered until every page has settled;
//! - [`VmaLock::lock`] announces a writer, waits for the registered batches
//!   to finish, then takes the spinlock. While a writer is announced no new
//!   batch starts: a fault retries its instruction, and reclaim leaves the
//!   pages for its next pass. Batches are bounded, so the writer always gets
//!   in.
//!
//! The announcement and the registration are a store-then-load on each side
//! (both sequentially consistent), so at least one of the two sees the other.

use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

use narf_lib::sync::{IrqSafeSpinLock, IrqSafeSpinLockGuard};

/// Give the CPU to another task for a moment. `false` when the caller is not
/// a task that can, in which case it did nothing.
pub type VmaWaitHook = fn() -> bool;

static WAIT_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Install the hook a VMA operation waits for swap I/O with.
pub fn install_vma_wait_hook(hook: VmaWaitHook) {
    WAIT_HOOK.store(hook as usize, Ordering::Release);
}

/// How long a caller that is not a task waits for the batches in flight, in
/// spin-loop hints. One of them may belong to a task this CPU can only get
/// back to once the caller returns, so the wait must end; the operation then
/// refuses the pages still in transit.
const NO_TASK_SPINS: u32 = 1 << 14;

/// Let the owner of a swap transition run. Returns whether the caller is a
/// task, and so may wait for as long as it takes.
pub(super) fn pause() -> bool {
    let raw = WAIT_HOOK.load(Ordering::Acquire);
    if raw != 0 {
        // SAFETY: only `VmaWaitHook` function pointers are stored.
        let hook: VmaWaitHook = unsafe { core::mem::transmute(raw) };
        if hook() {
            return true;
        }
    }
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

    /// Begin a VMA operation with no page of the address space in transit
    /// to or from swap, or, for a caller that cannot wait, after
    /// [`NO_TASK_SPINS`].
    pub(super) fn lock(&self) -> VmaLockGuard<'_> {
        self.writers.fetch_add(1, Ordering::SeqCst);
        let mut spins = 0;
        while self.transitions.load(Ordering::SeqCst) != 0 {
            if !pause() {
                spins += 1;
                if spins == NO_TASK_SPINS {
                    break;
                }
            }
        }
        VmaLockGuard {
            owner: self,
            _guard: self.lock.lock(),
        }
    }

    /// Register a swap batch, or `None` while a VMA operation runs or waits.
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    pub(super) fn begin_swap_transition(&self) -> Option<SwapTransition<'_>> {
        self.transitions.fetch_add(1, Ordering::SeqCst);
        // Deregisters again if it is dropped below.
        let transition = SwapTransition { owner: self };
        (self.writers.load(Ordering::SeqCst) == 0).then_some(transition)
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

    /// A batch and a VMA operation exclude each other in both orders, and a
    /// caller that cannot wait still gets the lock.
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
        if vma.writers.load(Ordering::SeqCst) != 0 || vma.begin_swap_transition().is_none() {
            return TestResult::Fail("a finished VMA operation still blocks batches");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/swap", smoke_vma_lock_excludes_swap_batches);
}
