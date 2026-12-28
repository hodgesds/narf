// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What the kernel keeps for a loadable module's callback: which module runs,
//! and what of the CPU it asked to keep.
//!
//! It belongs to the stack the callback runs on, as Linux keeps such things in
//! `task_struct`. A callback that sleeps leaves its CPU and may go on on another
//! one. Kept per CPU, the module's id stayed behind: whatever ran there next
//! passed for the module, and the module itself passed for the kernel. A task
//! with a stack of its own has the state with it (`KernelTask::callback`). The
//! executor's own stack never leaves its CPU, so its state is that CPU's. The
//! module ids are in [`narf_arch::ModuleContext`], which the scheduler carries
//! over a switch and an interrupt starts without.

use core::ptr::NonNull;
use core::sync::atomic::{AtomicU32, Ordering};

use crate::sleep_pumps::NestedBlock;

/// What the callback on one stack keeps of its CPU.
#[derive(Debug)]
pub(crate) struct CallbackState {
    /// Levels of [`pin`] not undone yet.
    pins: AtomicU32,
    /// Levels of [`hold`] not undone yet.
    holds: AtomicU32,
}

impl CallbackState {
    pub(crate) const fn new() -> Self {
        Self {
            pins: AtomicU32::new(0),
            holds: AtomicU32::new(0),
        }
    }
}

/// The state of the executor's stack, per CPU.
static EXECUTOR: [CallbackState; narf_lib::percpu::MAX_CPUS] =
    [const { CallbackState::new() }; narf_lib::percpu::MAX_CPUS];

/// Which module something is done for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owner {
    /// The one whose init function runs.
    Init,
    /// The one whose callback runs.
    Callback,
}

/// Run `f` on the state of the caller's stack. Interrupts are masked, so that
/// the caller is still on the CPU whose current task it looks up.
fn with_state<R>(f: impl FnOnce(&CallbackState) -> R) -> R {
    narf_lib::sync::without_interrupts(|| {
        let state = crate::stackful::current_callback_state().unwrap_or_else(|| {
            let cpu = narf_lib::percpu::current_cpu().min(narf_lib::percpu::MAX_CPUS - 1);
            NonNull::from(&EXECUTOR[cpu])
        });
        // SAFETY: a static, or a field of the task that runs here.
        f(unsafe { state.as_ref() })
    })
}

/// The module `which` names for the caller's stack, 0 for the kernel.
pub fn owner(which: Owner) -> u64 {
    let context = narf_arch::module_context();
    match which {
        Owner::Init => context.init,
        Owner::Callback => context.callback,
    }
}

/// Replace it, and return the one before, for the caller to put back.
pub fn swap_owner(which: Owner, id: u64) -> u64 {
    match which {
        Owner::Init => narf_arch::swap_module_init(id),
        Owner::Callback => narf_arch::swap_module_callback(id),
    }
}

/// Tasks polled in the middle of a callback's wait run on its stack and are not
/// the module. Until this is dropped the stack is the kernel's.
#[derive(Debug)]
pub(crate) struct KernelMeanwhile(narf_arch::ModuleContext);

impl KernelMeanwhile {
    pub(crate) fn new() -> Self {
        Self(narf_arch::replace_module_context(
            narf_arch::ModuleContext::default(),
        ))
    }
}

impl Drop for KernelMeanwhile {
    fn drop(&mut self) {
        let _ = narf_arch::replace_module_context(self.0);
    }
}

/// Keep the caller's CPU for it, as a module that takes a spin lock needs (Linux
/// `preempt_disable`). Calls nest.
pub fn pin() {
    narf_lib::sync::without_interrupts(|| {
        crate::stackful::plain_lock_preempt(true);
        with_state(|state| state.pins.fetch_add(1, Ordering::AcqRel));
    });
}

/// Undo one [`pin`]. False if there is none: a module cannot undo what the
/// kernel did.
pub fn unpin() -> bool {
    narf_lib::sync::without_interrupts(|| {
        let had = with_state(|state| take_one(&state.pins));
        if had {
            crate::stackful::plain_lock_preempt(false);
        }
        had
    })
}

/// The caller has a lock that others wait for by sleeping. As with
/// [`SleepingLock`](crate::device_lock::SleepingLock), no task is polled on top
/// of its waits, and a waiter of the same CPU lets it go on. Calls nest.
pub fn hold() {
    with_state(|state| state.holds.fetch_add(1, Ordering::AcqRel));
    // Counted for the same stack. `unhold` ends it.
    core::mem::forget(crate::sleep_pumps::block_nested());
}

/// Undo one [`hold`]. False if there is none.
pub fn unhold() -> bool {
    let had = with_state(|state| take_one(&state.holds));
    if had {
        // SAFETY: `hold` left one block of this stack, and counted it.
        drop(unsafe { NestedBlock::taken_here() });
    }
    had
}

fn take_one(count: &AtomicU32) -> bool {
    count
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
        .is_ok()
}

/// What a callback has asked to keep.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Kept {
    pins: u32,
    holds: u32,
}

/// What the caller's stack keeps now.
pub fn kept() -> Kept {
    with_state(|state| Kept {
        pins: state.pins.load(Ordering::Acquire),
        holds: state.holds.load(Ordering::Acquire),
    })
}

/// Give back what was kept since `before`: a callback that returned, or was
/// abandoned at a fault, has nothing left to keep it for. False if there was
/// nothing.
pub fn give_back(before: Kept) -> bool {
    let mut any = false;
    while kept().holds > before.holds {
        any |= unhold();
    }
    while kept().pins > before.pins {
        any |= unpin();
    }
    any
}

mod tests {
    use super::*;
    use core::sync::atomic::{AtomicBool, AtomicU64};
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// A callback's module is its stack's: another task of the CPU does not pass
    /// for it while it sleeps, and it does not pass for the kernel afterwards.
    fn smoke_callback_owner_goes_with_its_task() -> TestResult {
        static ASLEEP: AtomicBool = AtomicBool::new(false);
        static SEEN: AtomicU64 = AtomicU64::new(u64::MAX);
        static KEPT: AtomicU64 = AtomicU64::new(0);
        const MODULE: u64 = 0x4d4f_4400;
        ASLEEP.store(false, Ordering::Release);
        SEEN.store(u64::MAX, Ordering::Release);
        KEPT.store(0, Ordering::Release);
        crate::__reset_queues_for_test();
        crate::spawn_stackful(async {
            let before = swap_owner(Owner::Callback, MODULE);
            ASLEEP.store(true, Ordering::Release);
            for _ in 0..4 {
                crate::cooperative_yield();
            }
            KEPT.store(swap_owner(Owner::Callback, before), Ordering::Release);
        });
        crate::spawn_stackful(async {
            for _ in 0..4 {
                if ASLEEP.load(Ordering::Acquire) {
                    SEEN.store(owner(Owner::Callback), Ordering::Release);
                    break;
                }
                crate::cooperative_yield();
            }
        });
        crate::run_until_empty();
        if SEEN.load(Ordering::Acquire) != 0 {
            return TestResult::Fail("another task passed for the module");
        }
        if KEPT.load(Ordering::Acquire) != MODULE {
            return TestResult::Fail("the callback lost its module");
        }
        if owner(Owner::Callback) != 0 {
            return TestResult::Fail("the callback's module stayed on the CPU");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/callback_state",
        smoke_callback_owner_goes_with_its_task
    );

    /// What a callback keeps is counted, given back with it, and nothing that is
    /// the kernel's can be given back through it.
    fn smoke_callback_gives_back_what_it_kept() -> TestResult {
        let depth = crate::preempt_count();
        let before = kept();
        let kernel_pin = crate::preempt_disable();
        if unpin() || unhold() {
            return TestResult::Fail("a module undid what it had not done");
        }
        pin();
        pin();
        hold();
        if crate::preempt_count() != depth + 3 || !crate::sleep_pumps::nested_blocked() {
            return TestResult::Fail("the callback does not keep its CPU");
        }
        if !unpin() || !give_back(before) || give_back(before) {
            return TestResult::Fail("not all was given back, or some twice");
        }
        if crate::preempt_count() != depth + 1 || kept() != before {
            return TestResult::Fail("the callback left something behind");
        }
        drop(kernel_pin);
        if crate::preempt_count() != depth || crate::sleep_pumps::nested_blocked() {
            return TestResult::Fail("the CPU is still kept");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/callback_state",
        smoke_callback_gives_back_what_it_kept
    );
}
