// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The order of the locks whose holders may sleep, for [`narf_lib::lockdep`].
//!
//! A spin lock is held by a CPU, which has a list of them. A sleeping lock is
//! held by a stack: its holder may go on on another CPU. The list is part of the
//! task that has the stack, as Linux keeps it in `task_struct::held_locks`, or of
//! the CPU for the executor's own stack, which never leaves it.
//!
//! [`SleepingLock`](crate::device_lock::SleepingLock) does this itself. A lock
//! made of an owner word calls [`before`] when it is about to wait, and keeps
//! what [`taken`] returns for as long as it is held. All of it is empty in a
//! kernel that does not check ([`narf_lib::lockdep::CHECKED`]).

use narf_lib::lockdep::{self, HeldSleeping, LockMap, SleepingStack};
use narf_memory::slowpath::ReclaimClass;

/// Of the executor's stack, per CPU.
static EXECUTOR: [SleepingStack; narf_lib::percpu::MAX_CPUS] =
    [const { SleepingStack::new() }; narf_lib::percpu::MAX_CPUS];

/// The list of the caller's stack.
fn own() -> &'static SleepingStack {
    narf_lib::sync::without_interrupts(|| match crate::stackful::current_sleeping_locks() {
        // SAFETY: a part of the task whose stack this runs on, which outlives
        // every frame of it. No caller here keeps it for longer.
        Some(list) => unsafe { list.as_ref() },
        None => &EXECUTOR[narf_lib::percpu::current_cpu()],
    })
}

/// The caller is about to wait for a lock whose holder may sleep. `nest` tells it
/// from a held one of its class, as in [`lockdep::before`].
///
/// # Panics
///
/// In a checked kernel, if this stack holds the lock already.
#[inline]
#[track_caller]
pub fn before(map: &LockMap, nest: u8) {
    if lockdep::CHECKED {
        lockdep::before_sleeping(own(), map, nest);
    }
}

/// The nesting level for the next of a chain of locks made at one place, each
/// taken with the one before it held ([`lockdep::chained`]).
#[inline]
pub fn chained(map: &LockMap) -> u8 {
    if lockdep::CHECKED {
        lockdep::chained_sleeping(own(), map)
    } else {
        0
    }
}

/// The caller has the lock until it drops the result, on the same stack. `waited`
/// is whether it called [`before`].
#[inline]
#[track_caller]
pub fn taken(map: &LockMap, nest: u8, waited: bool) -> HeldSleeping<'_> {
    let list = if lockdep::CHECKED {
        own()
    } else {
        &EXECUTOR[0]
    };
    // SAFETY: the list of the caller's stack, a part of its task or a static.
    unsafe { lockdep::taken_sleeping(list, map, nest, waited) }
}

/// What reclaim is in the order of locks (`__fs_reclaim_map`): every pass that may enter
/// a filesystem holds it, and every allocation that could begin one takes it for a
/// moment ([`narf_memory::slowpath`]). So whoever allocates with a lock held that reclaim
/// takes is found out, whether memory is short or not.
static FS_RECLAIM: LockMap = LockMap::new();

/// The class for [`narf_memory::slowpath::install_reclaim_class`].
pub static RECLAIM_CLASS: ReclaimClass = ReclaimClass {
    hold: in_reclaim,
    touch: might_reclaim,
};

fn in_reclaim(work: &mut dyn FnMut()) {
    // Whoever keeps the CPU does not wait for memory. A stack that reclaims already may
    // have polled a task on top, which is not in the middle of that.
    if !crate::device_lock::may_run_others() || chained(&FS_RECLAIM) != 0 {
        return work();
    }
    before(&FS_RECLAIM, 0);
    let held = taken(&FS_RECLAIM, 0, true);
    work();
    drop(held);
}

fn might_reclaim() {
    if lockdep::any_sleeping(own()) {
        in_reclaim(&mut || {});
    }
}

mod tests {
    use core::sync::atomic::{AtomicU32, Ordering};

    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_lib::lockdep::{take_report, CHECKED};

    use crate::device_lock::{give_way, DeviceGate, SleepingLock};

    /// Sleeping locks and device locks have an order too.
    fn smoke_lock_order_of_sleeping_locks() -> TestResult {
        static FIRST: SleepingLock<()> = SleepingLock::new(());
        static SECOND: SleepingLock<()> = SleepingLock::new(());
        static ONE: DeviceGate = DeviceGate::new(());
        static OTHER: DeviceGate = DeviceGate::new(());
        if !CHECKED {
            return TestResult::Skip("this kernel does not check the order of locks");
        }
        for _ in 0..2 {
            let first = FIRST.lock();
            let second = SECOND.lock();
            drop(first);
            drop(second);
            let one = ONE.lock();
            let other = OTHER.lock();
            drop(one);
            drop(other);
        }
        if take_report().is_some() {
            return TestResult::Fail("a proper order was reported");
        }
        let second = SECOND.lock();
        drop(FIRST.lock());
        drop(second);
        if take_report().is_none() {
            return TestResult::Fail("two sleeping locks were taken the other way round unseen");
        }
        let other = OTHER.lock();
        drop(ONE.lock());
        drop(other);
        if take_report().is_none() {
            return TestResult::Fail("two device locks were taken the other way round unseen");
        }
        // What a holder that keeps the CPU waits for has to go on without it.
        let one = ONE.lock();
        drop(FIRST.lock());
        drop(one);
        if take_report().is_none() {
            return TestResult::Fail("a sleeping lock was waited for with a device lock held");
        }
        TestResult::Pass
    }
    kernel_test_in!("scheduler/lock_order", smoke_lock_order_of_sleeping_locks);

    /// A lock that reclaim takes is not held by who allocates, unless a scope keeps
    /// reclaim out of filesystems.
    fn smoke_lock_order_of_reclaim() -> TestResult {
        use narf_memory::context::MemallocScope;
        use narf_memory::slowpath::as_reclaim;

        static OF_RECLAIM: SleepingLock<()> = SleepingLock::new(());
        static OF_A_CALLER: SleepingLock<()> = SleepingLock::new(());
        if !CHECKED {
            return TestResult::Skip("this kernel does not check the order of locks");
        }
        if !crate::device_lock::may_run_others() {
            return TestResult::Skip("the tests keep the CPU");
        }
        narf_memory::slowpath::install_reclaim_class(&super::RECLAIM_CLASS);
        let allocate = || drop(core::hint::black_box(alloc::boxed::Box::new([0u8; 64])));
        as_reclaim(true, || drop(OF_RECLAIM.lock()));
        let held = OF_A_CALLER.lock();
        allocate();
        drop(held);
        let held = OF_RECLAIM.lock();
        let scope = MemallocScope::nofs();
        allocate();
        drop(scope);
        if take_report().is_some() {
            return TestResult::Fail("an allocation that reclaim cannot wait for was reported");
        }
        allocate();
        drop(held);
        if take_report().is_none() {
            return TestResult::Fail("memory was asked for with a lock of reclaim held, unseen");
        }
        TestResult::Pass
    }
    kernel_test_in!("scheduler/lock_order", smoke_lock_order_of_reclaim);

    /// A sleeping holder's lock is its own and not its CPU's: what another task
    /// takes there meanwhile is not ordered after it.
    fn smoke_lock_order_list_goes_with_the_task() -> TestResult {
        static HELD: SleepingLock<()> = SleepingLock::new(());
        static TAKEN: SleepingLock<()> = SleepingLock::new(());
        static STEP: AtomicU32 = AtomicU32::new(0);
        async fn holder() {
            let guard = HELD.lock();
            STEP.store(1, Ordering::Release);
            let deadline = narf_time::Deadline::after_ms(2_000);
            while STEP.load(Ordering::Acquire) == 1 && !deadline.expired() {
                give_way();
            }
            drop(guard);
        }
        async fn other() {
            while STEP.load(Ordering::Acquire) == 0 {
                crate::yield_now().await;
            }
            drop(TAKEN.lock());
            STEP.store(2, Ordering::Release);
        }
        if !CHECKED {
            return TestResult::Skip("this kernel does not check the order of locks");
        }
        STEP.store(0, Ordering::Release);
        crate::__reset_queues_for_test();
        crate::spawn_stackful(holder());
        crate::spawn_stackful(other());
        crate::run_until_empty();
        if STEP.load(Ordering::Acquire) != 2 {
            return TestResult::Fail("the other task did not run while the holder slept");
        }
        let taken = TAKEN.lock();
        drop(HELD.lock());
        drop(taken);
        if take_report().is_some() {
            return TestResult::Fail("a lock was ordered after one that another task held");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/lock_order",
        smoke_lock_order_list_goes_with_the_task
    );
}
