// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Locks to hold while a device works: [`DeviceLock`] and [`SleepingLock`].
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
//! is not `Send`, so no spawned future can keep it across an `.await`. Where the
//! holder may sleep, as one that evaluates ACPI methods does, take a
//! [`SleepingLock`].
//!
//! Interrupt handlers may only [`DeviceLock::try_lock`]. They, sleep pumps and
//! timer callbacks run on top of whoever waits on their CPU, which may be the
//! holder: see [`DeviceLock::lock_unless_here`].

use core::cell::UnsafeCell;
use core::fmt;
use core::future::Future;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicU32, Ordering};
use core::task::{Context, Poll, Waker};

use narf_lib::lockdep::{self, HeldSleeping, LockMap};
use narf_lib::mutex::{Mutex, MutexGuard};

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

/// Whether other tasks may run in the middle of what the caller does. Not if it
/// has something that keeps the CPU: [`KeepCpu`], a spin lock, an RCU read
/// section, or an interrupt it serves.
pub(crate) fn may_run_others() -> bool {
    preempt_count() == 0
        && !narf_lib::context::in_irq()
        && narf_rcu::reader_nesting() == 0
        && narf_lib::sync::irq_safe_locks_held().unwrap_or(0) == 0
}

/// Let other tasks run on this CPU. False if there are none to give way to,
/// or the caller has something that keeps the CPU: [`KeepCpu`], a spin lock,
/// an RCU read section, or an interrupt it serves.
#[track_caller]
pub fn give_way() -> bool {
    may_run_others() && crate::cooperative_yield()
}

/// One step of a wait for a lock whose holder may sleep. The holder may be on
/// another CPU, or a task of this one that cannot go on before the caller lets
/// it. For a lock that is not a [`SleepingLock`]; its holder needs a
/// [`HolderMark`] or a [`NestedBlock`] to be found.
pub fn wait_for_holder() {
    if !give_way() && !crate::poll_lock_holders() {
        // A handler that waits runs nothing else.
        if !narf_lib::context::in_irq() {
            crate::bridge_pump();
        }
        narf_lib::sync::service_masked_spin();
        core::hint::spin_loop();
    }
}

/// The caller has a lock that others wait for with [`wait_for_holder`], and may
/// sleep with it. Unlike a [`NestedBlock`] it lets tasks be polled on top of the
/// holder's waits, for a holder that waits for work of theirs.
#[must_use = "a waiter cannot let the holder go on once this is dropped"]
#[derive(Debug)]
pub struct HolderMark {
    /// `KernelTask::lock_holds`, or `None` for the executor's stack, which is
    /// never switched out.
    count: Option<core::ptr::NonNull<AtomicU32>>,
}

impl HolderMark {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        narf_lib::sync::without_interrupts(|| {
            let count = crate::stackful::current_lock_holds();
            if let Some(count) = count {
                // SAFETY: the count of the task that runs here.
                unsafe { count.as_ref() }.fetch_add(1, Ordering::AcqRel);
            }
            Self { count }
        })
    }
}

impl Drop for HolderMark {
    fn drop(&mut self) {
        if let Some(count) = self.count {
            // SAFETY: freed with its task, and the mark, which is not `Send`, is
            // dropped by that task.
            unsafe { count.as_ref() }.fetch_sub(1, Ordering::AcqRel);
        }
    }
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
    map: LockMap,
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
    #[track_caller]
    pub const fn new(data: T) -> Self {
        Self {
            map: LockMap::new(),
            holder: AtomicU32::new(0),
            data: UnsafeCell::new(data),
        }
    }

    pub fn into_inner(self) -> T {
        self.data.into_inner()
    }
}

impl<T: ?Sized> DeviceLock<T> {
    /// The lock, or the CPU mark of who has it, and this CPU's. `waited` is
    /// whether the caller waits for it.
    #[track_caller]
    fn attempt(&self, nest: u8, waited: bool) -> Result<DeviceGuard<'_, T>, (u32, u32)> {
        let cpu = KeepCpu::new();
        let mark = narf_lib::percpu::current_cpu() as u32 + 1;
        match self
            .holder
            .compare_exchange(0, mark, Ordering::Acquire, Ordering::Relaxed)
        {
            Ok(_) => {
                lockdep::taken(&self.map, nest, waited);
                Ok(DeviceGuard {
                    lock: self,
                    _cpu: cpu,
                })
            }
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
        self.lock_nested(0)
    }

    /// [`Self::lock`] for one of a chain of locks made at the same place, each
    /// taken with the one before it held, as a clock's and its parent's. The caller
    /// says with this that the chain has no circles ([`narf_lib::lockdep`]).
    #[track_caller]
    pub fn lock_chained(&self) -> DeviceGuard<'_, T> {
        self.lock_nested(lockdep::chained(&self.map))
    }

    #[track_caller]
    fn lock_nested(&self, nest: u8) -> DeviceGuard<'_, T> {
        match self.wait_unless_here(nest) {
            Some(guard) => guard,
            None => panic!("DeviceLock taken again on the CPU of its holder"),
        }
    }

    /// [`Self::lock`] for a caller that may run on top of the holder, as a sleep
    /// pump or a timer callback does: `None` if this CPU has the lock already.
    #[track_caller]
    pub fn lock_unless_here(&self) -> Option<DeviceGuard<'_, T>> {
        self.wait_unless_here(0)
    }

    #[track_caller]
    fn wait_unless_here(&self, nest: u8) -> Option<DeviceGuard<'_, T>> {
        if !lockdep::holds(&self.map) {
            lockdep::before(&self.map, nest);
        }
        let mut spins = 0;
        loop {
            match self.attempt(nest, true) {
                Ok(guard) => return Some(guard),
                Err((holder, mark)) if holder == mark => return None,
                Err(_) => wait_step(&mut spins),
            }
        }
    }

    /// Take the lock if it is free.
    #[track_caller]
    pub fn try_lock(&self) -> Option<DeviceGuard<'_, T>> {
        self.attempt(0, false).ok()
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
    #[track_caller]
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
        lockdep::release(&self.lock.map, false);
    }
}

impl<T: ?Sized + fmt::Debug> fmt::Debug for DeviceGuard<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

/// A lock for synchronous callers whose holder may sleep: a conversation with
/// firmware through ACPI methods, which wait for interrupts or give their CPU
/// away. A Linux `struct mutex` taken with `mutex_lock`.
///
/// Whoever waits for it gives its CPU away too, since the holder may be a task
/// of the same one. A task with a stack of its own is switched out. A plain
/// kernel task, which is polled on the executor's stack, polls the holder
/// itself. No task is polled on top of the holder ([`NestedBlock`]), on whatever
/// CPU it goes on after it slept. So the lock is not for a caller that keeps the
/// CPU, nor for an interrupt handler. Unlike with a [`DeviceLock`], a holder that
/// takes it again waits for ever, and is found out only by a kernel that checks
/// the order of locks ([`narf_lib::lockdep`]).
pub struct SleepingLock<T: ?Sized> {
    map: LockMap,
    mutex: Mutex<T>,
}

impl<T> SleepingLock<T> {
    #[track_caller]
    pub const fn new(data: T) -> Self {
        Self {
            map: LockMap::new(),
            mutex: Mutex::new(data),
        }
    }
}

impl<T: ?Sized> SleepingLock<T> {
    #[track_caller]
    fn guard<'a>(&'a self, data: MutexGuard<'a, T>, waited: bool) -> SleepingGuard<'a, T> {
        SleepingGuard {
            data,
            _held: crate::lock_order::taken(&self.map, 0, waited),
            _nested: block_nested(),
        }
    }

    /// Take the lock, waiting for its holder.
    #[track_caller]
    pub fn lock(&self) -> SleepingGuard<'_, T> {
        crate::lock_order::before(&self.map, 0);
        if let Some(data) = self.mutex.try_lock() {
            return self.guard(data, true);
        }
        let mut turn = core::pin::pin!(self.mutex.lock());
        // Polled again after each step, so nothing has to wake it.
        let mut ctx = Context::from_waker(Waker::noop());
        loop {
            if let Poll::Ready(data) = turn.as_mut().poll(&mut ctx) {
                return self.guard(data, true);
            }
            wait_for_holder();
        }
    }

    /// Take the lock if it is free.
    #[track_caller]
    pub fn try_lock(&self) -> Option<SleepingGuard<'_, T>> {
        let data = self.mutex.try_lock()?;
        Some(self.guard(data, false))
    }

    /// Take the lock, waiting for its holder no longer than until `deadline`.
    #[track_caller]
    pub fn lock_until(&self, deadline: narf_time::Deadline) -> Option<SleepingGuard<'_, T>> {
        loop {
            // Looked at before the attempt, so that the last one is after it.
            let late = deadline.expired();
            let guard = self.try_lock();
            if guard.is_some() || late {
                return guard;
            }
            wait_for_holder();
        }
    }
}

impl<T: ?Sized> fmt::Debug for SleepingLock<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SleepingLock").finish_non_exhaustive()
    }
}

/// Holds a [`SleepingLock`].
#[must_use = "dropping the guard releases the lock"]
pub struct SleepingGuard<'a, T: ?Sized> {
    data: MutexGuard<'a, T>,
    _held: HeldSleeping<'a>,
    _nested: NestedBlock,
}

impl<T: ?Sized> Deref for SleepingGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.data
    }
}

impl<T: ?Sized> DerefMut for SleepingGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.data
    }
}

impl<T: ?Sized> fmt::Debug for SleepingGuard<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SleepingGuard").finish_non_exhaustive()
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

    /// The holder of a sleeping lock may sleep, which no spin lock and no
    /// `DeviceLock` lets it, and has no task polled on top of it.
    fn smoke_sleeping_lock_holder_may_sleep() -> TestResult {
        static LOCK: SleepingLock<u32> = SleepingLock::new(1);
        let depth = preempt_count();
        let blocked = crate::sleep_pumps::nested_blocked();
        {
            let mut guard = LOCK.lock();
            if preempt_count() != depth || !narf_lib::context::may_sleep() {
                return TestResult::Fail("the holder may not sleep");
            }
            if !crate::sleep_pumps::nested_blocked() {
                return TestResult::Fail("a task may be polled on top of the holder");
            }
            if LOCK.try_lock().is_some()
                || LOCK.lock_until(narf_time::Deadline::after_ms(1)).is_some()
            {
                return TestResult::Fail("a second holder was let in");
            }
            crate::block_on_any(async {
                for _ in 0..3 {
                    crate::yield_now().await;
                }
            });
            *guard += 1;
        }
        if crate::sleep_pumps::nested_blocked() != blocked {
            return TestResult::Fail("the release left something behind");
        }
        if *LOCK.lock() != 2 {
            return TestResult::Fail("the value was lost");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/device_lock",
        smoke_sleeping_lock_holder_may_sleep
    );

    /// A holder that sleeps is switched out, and a plain kernel task of the same
    /// CPU that waits for the lock without giving its poll back lets it go on.
    /// The holder is once a kernel task and once a user program's, which no
    /// other wait polls. On one CPU the waiter waited for ever.
    fn smoke_sleeping_lock_waiter_lets_the_holder_go_on() -> TestResult {
        static LOCK: SleepingLock<u32> = SleepingLock::new(0);
        static HELD: AtomicU32 = AtomicU32::new(0);
        static WANTED: AtomicU32 = AtomicU32::new(0);
        static GOT: AtomicU32 = AtomicU32::new(0);
        /// Has the lock over a few switches, the last after somebody wants it.
        async fn holder() {
            let mut guard = LOCK.lock();
            HELD.store(1, Ordering::Release);
            let deadline = narf_time::Deadline::after_ms(2_000);
            while WANTED.load(Ordering::Acquire) == 0 && !deadline.expired() {
                give_way();
            }
            for _ in 0..3 {
                give_way();
            }
            *guard += 1;
        }
        async fn waiter() {
            while HELD.load(Ordering::Acquire) == 0 {
                crate::yield_now().await;
            }
            WANTED.store(1, Ordering::Release);
            let guard = LOCK.lock_until(narf_time::Deadline::after_ms(2_000));
            GOT.store(guard.map_or(u32::MAX, |value| *value), Ordering::Release);
        }
        for user in [false, true] {
            HELD.store(0, Ordering::Release);
            WANTED.store(0, Ordering::Release);
            GOT.store(0, Ordering::Release);
            *LOCK.lock() = 0;
            crate::__reset_queues_for_test();
            if user {
                // SAFETY: paging is live in the kernel-test environment.
                let Ok(space) = (unsafe { narf_memory::AddressSpace::new_for_user() }) else {
                    return TestResult::Fail("no address space for the holder");
                };
                crate::spawn_user(
                    crate::alloc_task_id(),
                    holder(),
                    crate::TaskSpec::unthrottled(),
                    alloc::sync::Arc::new(space),
                );
            } else {
                crate::spawn_stackful(holder());
            }
            crate::spawn(waiter());
            crate::run_until_empty();
            match (GOT.load(Ordering::Acquire), user) {
                (1, _) => {}
                (_, false) => return TestResult::Fail("a kernel task that held it did not go on"),
                (_, true) => return TestResult::Fail("a program that held it did not go on"),
            }
            if crate::sleep_pumps::nested_blocked() || LOCK.try_lock().is_none() {
                return TestResult::Fail("the holder left something behind");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/device_lock",
        smoke_sleeping_lock_waiter_lets_the_holder_go_on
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
