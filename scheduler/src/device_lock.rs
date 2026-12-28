// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! A lock to hold while a device works: [`DeviceLock`].
//!
//! Linux takes a `struct mutex` for the length of a flash erase, an SD
//! command or a codec access. A spin lock is wrong there. An
//! `IrqSafeSpinLock` masks interrupts on the holder's CPU for the whole
//! command and on every CPU that waits, so timers, RCU and TLB shootdowns
//! stop, and a holder that sleeps under it deadlocks. The async
//! `narf_lib::mutex::Mutex` is wrong for the synchronous paths: whoever finds
//! it taken outside a poll can only spin, and if the holder is a task that was
//! descheduled on that very CPU it never runs again.
//!
//! A `DeviceLock` leaves interrupts as they are, for the holder and for those
//! who wait, and its holder keeps the CPU: nothing preempts it, and no task
//! is polled on top of one of its waits ([`KeepCpu`]). So the holder always
//! runs, whoever spins for the lock is on another CPU, and the lock may be
//! taken from a system call, from inside a poll and from a wait nested in
//! either. The price is that the holder's waits are busy ones
//! (`responsive_spin_until`, `block_on_any`): it must not yield, and the guard
//! is not `Send`, so no spawned future can keep it across an `.await`. A device
//! whose driver sleeps between steps wants `narf_lib::mutex::Mutex`.
//!
//! Interrupt handlers may only [`DeviceLock::try_lock`]. They, sleep pumps and
//! timer callbacks run on top of whoever waits on their CPU, which may be the
//! holder: see [`DeviceLock::lock_unless_here`].

use core::cell::UnsafeCell;
use core::fmt;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicU32, Ordering};

use crate::sleep_pumps::{block_nested, NestedBlock};
use crate::{preempt_count, preempt_disable, PreemptGuard};

/// Held with a lock that others spin for across a device's command: no task is
/// polled on top of a wait of its holder, and none takes the CPU over from
/// it. Either could want the lock, and as long as it spins on this CPU the
/// holder does not go on.
#[derive(Debug)]
pub struct KeepCpu {
    // Dropped in this order: the nested block is counted on the CPU that the
    // preempt guard keeps the caller on.
    _nested: NestedBlock,
    _preempt: PreemptGuard,
}

impl KeepCpu {
    /// Before the lock is tried, so that there is no moment without.
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        let preempt = preempt_disable();
        Self {
            _nested: block_nested(),
            _preempt: preempt,
        }
    }
}

/// Let other tasks run on this CPU. False if there are none to give way to,
/// or the caller has something that keeps the CPU: [`KeepCpu`], a spin lock,
/// an RCU read section, or an interrupt it serves.
#[track_caller]
pub fn give_way() -> bool {
    preempt_count() == 0
        && !narf_lib::context::in_irq()
        && narf_rcu::reader_nesting() == 0
        && narf_lib::sync::irq_safe_locks_held().unwrap_or(0) == 0
        && crate::cooperative_yield()
}

/// One step of a wait for a lock whose holder is on another CPU, or is a task
/// that this one may give way to.
pub(crate) fn wait_step(spins: &mut u32) {
    core::hint::spin_loop();
    *spins = spins.wrapping_add(1);
    if *spins & 0xFF == 0 {
        // The caller may have interrupts off, and then takes no TLB-shootdown
        // IPI; the holder may be the one who waits for its acknowledgement.
        narf_lib::sync::service_masked_spin();
        give_way();
    }
}

/// A lock to hold while a device works. See the module documentation.
pub struct DeviceLock<T: ?Sized> {
    /// The holder's CPU, and 1. 0 while the lock is free.
    holder: AtomicU32,
    data: UnsafeCell<T>,
}

/// A [`DeviceLock`] that guards hardware state rather than a value: a request
/// slot, a register window.
pub type DeviceGate = DeviceLock<()>;

// SAFETY: the lock gives out `T` to one holder at a time, on whatever CPU, so
// `T: Send` is what sharing it takes, as for `narf_lib::mutex::Mutex`.
unsafe impl<T: ?Sized + Send> Send for DeviceLock<T> {}
// SAFETY: as above.
unsafe impl<T: ?Sized + Send> Sync for DeviceLock<T> {}

impl<T> DeviceLock<T> {
    pub const fn new(data: T) -> Self {
        Self {
            holder: AtomicU32::new(0),
            data: UnsafeCell::new(data),
        }
    }

    pub fn into_inner(self) -> T {
        self.data.into_inner()
    }
}

impl<T: ?Sized> DeviceLock<T> {
    /// The lock, or the CPU mark of who has it, and this CPU's.
    fn attempt(&self) -> Result<DeviceGuard<'_, T>, (u32, u32)> {
        let cpu = KeepCpu::new();
        let mark = narf_lib::percpu::current_cpu() as u32 + 1;
        match self
            .holder
            .compare_exchange(0, mark, Ordering::Acquire, Ordering::Relaxed)
        {
            Ok(_) => Ok(DeviceGuard {
                lock: self,
                _cpu: cpu,
            }),
            Err(holder) => Err((holder, mark)),
        }
    }

    /// Take the lock, waiting for its holder. Interrupts stay as the caller has
    /// them.
    ///
    /// # Panics
    ///
    /// When this CPU has the lock already. The holder does not leave its CPU,
    /// so the caller is the holder, or runs on top of it, and would wait for
    /// itself.
    #[track_caller]
    pub fn lock(&self) -> DeviceGuard<'_, T> {
        match self.lock_unless_here() {
            Some(guard) => guard,
            None => panic!("DeviceLock taken again on the CPU of its holder"),
        }
    }

    /// [`Self::lock`] for a caller that may run on top of the holder, as a sleep
    /// pump or a timer callback does: `None` if this CPU has the lock already.
    pub fn lock_unless_here(&self) -> Option<DeviceGuard<'_, T>> {
        let mut spins = 0;
        loop {
            match self.attempt() {
                Ok(guard) => return Some(guard),
                Err((holder, mark)) if holder == mark => return None,
                Err(_) => wait_step(&mut spins),
            }
        }
    }

    /// Take the lock if it is free.
    pub fn try_lock(&self) -> Option<DeviceGuard<'_, T>> {
        self.attempt().ok()
    }

    /// [`Self::lock`] for a task that would rather let others run than spin
    /// while another CPU has the lock.
    pub async fn lock_async(&self) -> DeviceGuard<'_, T> {
        loop {
            if let Some(guard) = self.try_lock() {
                return guard;
            }
            crate::yield_now().await;
        }
    }

    /// Whether someone has the lock right now.
    pub fn is_locked(&self) -> bool {
        self.holder.load(Ordering::Acquire) != 0
    }

    /// The value, by an exclusive borrow. No one else can have the lock.
    pub fn get_mut(&mut self) -> &mut T {
        self.data.get_mut()
    }
}

impl<T: Default> Default for DeviceLock<T> {
    fn default() -> Self {
        Self::new(T::default())
    }
}

impl<T: ?Sized> fmt::Debug for DeviceLock<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceLock")
            .field("locked", &self.is_locked())
            .finish_non_exhaustive()
    }
}

/// Holds a [`DeviceLock`], and with it the CPU.
#[must_use = "dropping the guard releases the lock"]
pub struct DeviceGuard<'a, T: ?Sized> {
    lock: &'a DeviceLock<T>,
    // Dropped after `drop` below has released the lock.
    _cpu: KeepCpu,
}

impl<T: ?Sized> Deref for DeviceGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        // SAFETY: the guard's holder is the only one with the lock.
        unsafe { &*self.lock.data.get() }
    }
}

impl<T: ?Sized> DerefMut for DeviceGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: as above.
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T: ?Sized> Drop for DeviceGuard<'_, T> {
    fn drop(&mut self) {
        self.lock.holder.store(0, Ordering::Release);
    }
}

impl<T: ?Sized + fmt::Debug> fmt::Debug for DeviceGuard<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// The holder keeps its CPU and its interrupts, and everyone else out.
    fn smoke_device_lock_holder_keeps_the_cpu() -> TestResult {
        static LOCK: DeviceLock<u32> = DeviceLock::new(1);
        let depth = preempt_count();
        let blocked = crate::sleep_pumps::nested_blocked();
        let irqs = narf_arch::interrupts_enabled();
        {
            let mut guard = LOCK.lock();
            *guard += 1;
            if LOCK.try_lock().is_some() || !LOCK.is_locked() {
                return TestResult::Fail("a second holder was let in");
            }
            // As a pump that ran in one of the holder's waits would.
            if LOCK.lock_unless_here().is_some() {
                return TestResult::Fail("the holder's CPU was let in again");
            }
            if preempt_count() != depth + 1 || !crate::sleep_pumps::nested_blocked() {
                return TestResult::Fail(
                    "the holder can be preempted, or have a task polled on it",
                );
            }
            if narf_arch::interrupts_enabled() != irqs {
                return TestResult::Fail("the lock changed the interrupt state");
            }
            if narf_lib::context::atomic_reason()
                .is_some_and(|r| matches!(r, narf_lib::context::AtomicReason::SpinlocksHeld(_)))
            {
                return TestResult::Fail("the lock counts as a spin lock");
            }
            if give_way() {
                return TestResult::Fail("the holder gave its CPU away");
            }
        }
        if LOCK.is_locked()
            || preempt_count() != depth
            || crate::sleep_pumps::nested_blocked() != blocked
        {
            return TestResult::Fail("the release left something behind");
        }
        match LOCK.try_lock().map(|value| *value) {
            Some(2) => TestResult::Pass,
            _ => TestResult::Fail("the value was lost, or the lock is still taken"),
        }
    }
    kernel_test_in!(
        "scheduler/device_lock",
        smoke_device_lock_holder_keeps_the_cpu
    );

    /// A waiter with interrupts masked services TLB shootdowns while it spins.
    /// A desktop VM wedged without: one CPU spun for the GPU's gate with
    /// interrupts off, and the gate's holder waited in `shoot_request_mask` for
    /// that CPU's acknowledgement.
    ///
    /// Another CPU has the lock, and the spin-wait hook lets it go, so `lock`
    /// returns only by running the hook.
    fn smoke_device_lock_masked_waiter_services_shootdowns() -> TestResult {
        static LOCK: DeviceGate = DeviceGate::new(());
        static CALLS: AtomicU32 = AtomicU32::new(0);
        fn release_hook() {
            CALLS.fetch_add(1, Ordering::Relaxed);
            LOCK.holder.store(0, Ordering::Release);
        }
        CALLS.store(0, Ordering::Relaxed);
        LOCK.holder.store(u32::MAX, Ordering::Release);
        let previous = narf_lib::sync::__test_swap_lock_spin_hook(Some(release_hook));
        narf_lib::sync::without_interrupts(|| drop(LOCK.lock()));
        let _ = narf_lib::sync::__test_swap_lock_spin_hook(previous);
        LOCK.holder.store(0, Ordering::Release);
        if CALLS.load(Ordering::Relaxed) == 0 {
            return TestResult::Fail("a masked waiter did not service pending shootdowns");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/device_lock",
        smoke_device_lock_masked_waiter_services_shootdowns
    );

    /// `block_on_any` drives a future from inside a poll, where `block_on`
    /// panics, and outside one.
    fn smoke_block_on_any_in_and_out_of_a_poll() -> TestResult {
        static INSIDE: AtomicU32 = AtomicU32::new(0);
        async fn answer() -> u32 {
            for _ in 0..3 {
                crate::yield_now().await;
            }
            7
        }
        INSIDE.store(0, Ordering::Relaxed);
        if crate::block_on_any(answer()) != 7 {
            return TestResult::Fail("the bridge lost the result outside a poll");
        }
        crate::__reset_queues_for_test();
        crate::spawn(async {
            // As a driver's synchronous callback does, called by a task.
            INSIDE.store(crate::block_on_any(answer()), Ordering::Relaxed);
        });
        crate::run_until_empty();
        if INSIDE.load(Ordering::Relaxed) != 7 {
            return TestResult::Fail("the bridge did not finish inside a poll");
        }
        // A holder of a device lock may use it too.
        static LOCK: DeviceGate = DeviceGate::new(());
        let guard = LOCK.lock();
        let held = crate::block_on_any(answer());
        drop(guard);
        if held != 7 {
            return TestResult::Fail("the bridge did not finish under a device lock");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/device_lock",
        smoke_block_on_any_in_and_out_of_a_poll
    );
}
