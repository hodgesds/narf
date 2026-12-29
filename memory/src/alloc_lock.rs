// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: mm/page_alloc.c (rmqueue_buddy, ALLOC_NOLOCK),
// mm/slub.c (get_from_partial_node, alloc_from_new_slab).

//! The locks that an allocation takes where it may not sleep.
//!
//! Such an allocation has a caller who holds a spin lock or runs in an
//! interrupt, and it fails only when there is no memory. So it waits for a lock
//! that another CPU holds, however long that CPU takes: a hypervisor can stop
//! one for milliseconds in the middle of a section. The wait ends, because a
//! holder of an [`AllocLock`] has interrupts masked and takes no other lock but
//! one after it in a fixed order, allocates nothing and waits for no CPU.
//!
//! One wait would have no end, that for a lock of this very CPU. Interrupts are
//! masked under the lock, so nothing but an NMI, an exception or a panic can
//! ask for memory on top of a holder. A CPU therefore counts the locks that it
//! has or is about to take. Where that is not zero, [`AllocLock::lock_atomic`]
//! takes the lock only if it is free (Linux `ALLOC_NOLOCK`).

use core::ops::{Deref, DerefMut};

use narf_lib::sync::{IrqSafeSpinLock, IrqSafeSpinLockGuard, IrqsMasked};

/// How often a panicking CPU looks at a held lock. The other CPUs may have been
/// stopped, one of them with the lock.
const PANIC_TRIES: u32 = 4096;

/// How many [`AllocLock`]s a CPU has or is taking. Changed by that CPU alone.
#[cfg(all(not(test), target_os = "none"))]
mod count {
    use core::sync::atomic::{AtomicU32, Ordering};
    use narf_lib::percpu::{current_cpu, MAX_CPUS};

    /// A cache line of its own, since every slow path of its CPU writes it.
    #[repr(align(64))]
    struct Count(AtomicU32);

    static COUNT: [Count; MAX_CPUS] = [const { Count(AtomicU32::new(0)) }; MAX_CPUS];

    pub(super) fn get() -> u32 {
        COUNT[current_cpu()].0.load(Ordering::Relaxed)
    }
    /// An NMI between the load and the store leaves the count as it was.
    pub(super) fn set(count: u32) {
        COUNT[current_cpu()].0.store(count, Ordering::Relaxed);
    }
}

/// On a host every thread runs on "CPU 0", so this crate's tests count by
/// thread.
#[cfg(test)]
mod count {
    extern crate std;
    std::thread_local!(static COUNT: core::cell::Cell<u32> = const { core::cell::Cell::new(0) });

    pub(super) fn get() -> u32 {
        COUNT.get()
    }
    pub(super) fn set(count: u32) {
        COUNT.set(count);
    }
}

/// A program on a host has no interrupts, so no holder is asked on top.
#[cfg(all(not(test), not(target_os = "none")))]
mod count {
    pub(super) fn get() -> u32 {
        0
    }
    pub(super) fn set(_count: u32) {}
}

/// This CPU has an [`AllocLock`] or is taking one, from before the lock is its
/// own until after it is not. Interrupts are masked as long.
struct Inside {
    _irqs: IrqsMasked,
}

impl Inside {
    #[inline]
    fn enter(irqs: IrqsMasked) -> Self {
        count::set(count::get() + 1);
        // An NMI on this CPU must not find the lock taken and the count at zero.
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        Self { _irqs: irqs }
    }
}

impl Drop for Inside {
    #[inline]
    fn drop(&mut self) {
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        count::set(count::get().saturating_sub(1));
    }
}

/// An [`IrqSafeSpinLock`] that an allocation which may not sleep can take. See
/// the module documentation for what a holder may do.
pub(crate) struct AllocLock<T>(IrqSafeSpinLock<T>);

impl<T> AllocLock<T> {
    #[track_caller]
    pub(crate) const fn new(data: T) -> Self {
        Self(IrqSafeSpinLock::new(data))
    }

    /// Wait for the lock. For a caller that nothing interrupted while this CPU
    /// had it.
    #[inline]
    #[track_caller]
    pub(crate) fn lock(&self) -> AllocGuard<'_, T> {
        self.lock_nested(0)
    }

    /// [`Self::lock`] with another one held. See
    /// [`IrqSafeSpinLock::lock_nested`].
    #[inline]
    #[track_caller]
    pub(crate) fn lock_nested(&self, nest: u8) -> AllocGuard<'_, T> {
        self.wait(IrqsMasked::mask(), nest)
    }

    #[inline]
    #[track_caller]
    fn wait(&self, irqs: IrqsMasked, nest: u8) -> AllocGuard<'_, T> {
        let inside = Inside::enter(irqs);
        AllocGuard {
            guard: self.0.lock_nested(nest),
            _inside: inside,
        }
    }

    /// The lock if it is free.
    #[inline]
    #[track_caller]
    pub(crate) fn try_lock(&self) -> Option<AllocGuard<'_, T>> {
        let inside = Inside::enter(IrqsMasked::mask());
        Some(AllocGuard {
            guard: self.0.try_lock()?,
            _inside: inside,
        })
    }

    /// The lock for an allocation that may come from anywhere, an NMI and a
    /// panic included. It waits for another CPU, and is `None` only where a
    /// wait could be for this CPU or for one that a panic stopped.
    #[inline]
    #[track_caller]
    pub(crate) fn lock_atomic(&self) -> Option<AllocGuard<'_, T>> {
        let irqs = IrqsMasked::mask();
        let tries = if count::get() != 0 {
            1
        } else if narf_lib::panic_cpu::on_this_cpu() {
            PANIC_TRIES
        } else {
            return Some(self.wait(irqs, 0));
        };
        // Each guard below puts back the state that it finds.
        drop(irqs);
        for _ in 0..tries {
            if let Some(guard) = self.try_lock() {
                return Some(guard);
            }
            core::hint::spin_loop();
        }
        None
    }
}

/// Holds an [`AllocLock`].
pub(crate) struct AllocGuard<'a, T> {
    // Dropped in this order: the lock is free before the count says so.
    guard: IrqSafeSpinLockGuard<'a, T>,
    _inside: Inside,
}

impl<T> Deref for AllocGuard<'_, T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &T {
        &self.guard
    }
}

impl<T> DerefMut for AllocGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        &mut self.guard
    }
}

pub(crate) mod tests {
    use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_lib::percpu::current_cpu;
    use narf_lib::smp_call::{call_on_cpu, CallFn};
    use narf_lib::sync::{__test_swap_lock_spin_hook, without_interrupts};

    use super::{count, AllocLock};

    /// What an asker answers when it was called on top of a CPU that is inside
    /// a lock already, where it must not wait. It is asked again.
    pub(crate) const ASK_AGAIN: u64 = u64::MAX;
    /// What it answers when it did not get what it asked for.
    pub(crate) const REFUSED: u64 = 0;

    /// Looks at the lock before its holder lets go, by the 256 that a waiter
    /// takes between two calls of the hook: 16384, where it was given up after
    /// 4096 once.
    const LONG_WAIT: u32 = 64;

    static ASKER: AtomicUsize = AtomicUsize::new(0);
    static HOLDER: AtomicUsize = AtomicUsize::new(0);
    static ROUNDS: AtomicU32 = AtomicU32::new(0);
    /// Address of the holder's `&mut dyn FnMut()`, 0 once it was called.
    static LET_GO: AtomicUsize = AtomicUsize::new(0);

    /// The asker counts how long it has waited, and the holder lets go when that
    /// is long enough.
    fn hook() {
        let me = current_cpu() + 1;
        if ASKER.load(Ordering::Acquire) == me {
            ROUNDS.fetch_add(1, Ordering::AcqRel);
        }
        if HOLDER.load(Ordering::Acquire) == me && ROUNDS.load(Ordering::Acquire) >= LONG_WAIT {
            let let_go = LET_GO.swap(0, Ordering::AcqRel);
            if let_go != 0 {
                // SAFETY: `asked_while_held` stored it on this CPU, from a frame
                // that is still in the call that ran this hook, and uses it
                // nowhere else meanwhile.
                let let_go = unsafe { &mut *(let_go as *mut &mut dyn FnMut()) };
                let_go();
            }
        }
    }

    /// Whether an allocation may wait on this CPU. An asker looks here first.
    pub(crate) fn may_wait() -> bool {
        count::get() == 0
    }

    /// `ask` on `cpu`, while this one holds what `take` returns until `ask` has
    /// waited for long. Its answer, or `None` if `cpu` did not take the call.
    fn asked_while_held<G>(cpu: u32, take: &impl Fn() -> G, ask: CallFn, arg: u64) -> Option<u64> {
        without_interrupts(|| {
            let mut held = Some(take());
            let mut let_go = || drop(held.take());
            let mut let_go: &mut dyn FnMut() = &mut let_go;
            ROUNDS.store(0, Ordering::Release);
            LET_GO.store(
                core::ptr::from_mut(&mut let_go).cast::<()>() as usize,
                Ordering::Release,
            );
            HOLDER.store(current_cpu() + 1, Ordering::Release);
            ASKER.store(cpu as usize + 1, Ordering::Release);
            let previous = __test_swap_lock_spin_hook(Some(hook));
            let answer = call_on_cpu(cpu, ask, arg);
            let _ = __test_swap_lock_spin_hook(previous);
            HOLDER.store(0, Ordering::Release);
            ASKER.store(0, Ordering::Release);
            LET_GO.store(0, Ordering::Release);
            answer.ok()
        })
    }

    /// Have another CPU run `ask` with `take`'s lock held here for longer than
    /// an allocation used to wait. What it got, for the caller to give back.
    pub(crate) fn got_by_waiting<G>(
        take: impl Fn() -> G,
        ask: CallFn,
        arg: u64,
    ) -> Result<u64, TestResult> {
        const TIMES: u32 = 1000;
        for cpu in narf_lib::smp::online_bitmap().iter() {
            for _ in 0..TIMES {
                if cpu == current_cpu() {
                    break;
                }
                match asked_while_held(cpu as u32, &take, ask, arg) {
                    Some(ASK_AGAIN) => core::hint::spin_loop(),
                    Some(REFUSED) => {
                        return Err(TestResult::Fail(
                            "an allocation gave up on a lock that another CPU held for long",
                        ))
                    }
                    Some(_) if ROUNDS.load(Ordering::Acquire) < LONG_WAIT => {
                        return Err(TestResult::Fail("the allocation did not need the lock"))
                    }
                    Some(got) => return Ok(got),
                    None => break,
                }
            }
        }
        Err(TestResult::Skip("no other CPU took the call"))
    }

    /// On top of a holder an allocation gets what is free and fails for the
    /// rest: it can neither hang nor be kept from memory that nobody holds.
    fn a_holder_is_not_waited_for_on_its_own_cpu() -> TestResult {
        static HELD: AllocLock<u32> = AllocLock::new(1);
        static FREE: AllocLock<u32> = AllocLock::new(2);

        without_interrupts(|| {
            let before = count::get();
            let held = HELD.lock();
            if HELD.lock_atomic().is_some() {
                return TestResult::Fail("one lock was taken twice");
            }
            if FREE.lock_atomic().is_none_or(|free| *free != 2) {
                return TestResult::Fail("a free lock was refused to a CPU that has another");
            }
            drop(held);
            if HELD.lock_atomic().is_none_or(|held| *held != 1) {
                return TestResult::Fail("a lock was refused after its holder let go");
            }
            if count::get() != before {
                return TestResult::Fail("a CPU that let go still counts as a holder");
            }
            TestResult::Pass
        })
    }
    kernel_test_in!("memory", a_holder_is_not_waited_for_on_its_own_cpu);
}

#[cfg(test)]
mod host_tests {
    extern crate std;
    use super::AllocLock;

    #[test]
    fn an_atomic_caller_waits_for_another_holder() {
        static LOCK: AllocLock<u32> = AllocLock::new(0);
        let (held, wait) = std::sync::mpsc::channel();
        let holder = std::thread::spawn(move || {
            let mut guard = LOCK.lock();
            held.send(()).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(50));
            *guard = 1;
        });
        wait.recv().unwrap();
        assert_eq!(LOCK.lock_atomic().map(|guard| *guard), Some(1));
        holder.join().unwrap();
    }
}
