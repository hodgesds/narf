// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The registers of a page fault, for the software events that count it once it
//! is resolved: Linux `mm_account_fault` (`mm/memory.c`) hands them and the
//! address to `perf_sw_event`.
//!
//! Resolving a fault can sleep, and the task can go on elsewhere, so what the
//! trap handler interrupted is kept with the task meanwhile and not with a CPU.

use core::sync::atomic::{AtomicPtr, AtomicU64, Ordering};
use narf_interrupts::InterruptedUserState;
use narf_linux_perf_uapi::{PERF_COUNT_SW_PAGE_FAULTS_MAJ, PERF_COUNT_SW_PAGE_FAULTS_MIN};

/// The fault that a task resolves now. Only the task itself looks at its own.
#[derive(Debug)]
pub(crate) struct ServedFault {
    /// On the task's kernel stack, or null for none.
    state: AtomicPtr<InterruptedUserState>,
    address: AtomicU64,
}

impl ServedFault {
    pub(crate) const fn new() -> Self {
        Self {
            state: AtomicPtr::new(core::ptr::null_mut()),
            address: AtomicU64::new(0),
        }
    }

    fn get(&self) -> (*mut InterruptedUserState, u64) {
        (
            self.state.load(Ordering::Relaxed),
            self.address.load(Ordering::Relaxed),
        )
    }

    fn set(&self, (state, address): (*mut InterruptedUserState, u64)) {
        self.state.store(state, Ordering::Relaxed);
        self.address.store(address, Ordering::Relaxed);
    }
}

/// Run `serve`, which resolves the page fault of the running task at `address`
/// that interrupted `state`, and may sleep.
pub fn with_fault<R>(state: &InterruptedUserState, address: u64, serve: impl FnOnce() -> R) -> R {
    let now = (core::ptr::from_ref(state).cast_mut(), address);
    let before = crate::task::with_running_task(|task| {
        let before = task.served_fault.get();
        task.served_fault.set(now);
        before
    });
    let result = serve();
    if let Some(before) = before {
        // Resolving this one may have been part of resolving another.
        let _ = crate::task::with_running_task(|task| task.served_fault.set(before));
    }
    result
}

/// Run `note`, which counts the software event `config` of the task `task`, with
/// the registers and the address of the fault that it is about. `false`, and
/// nothing is run, for another event and where they are known already.
pub(super) fn with_registers(task: u64, config: u64, note: impl FnOnce()) -> bool {
    if !matches!(
        config,
        PERF_COUNT_SW_PAGE_FAULTS_MIN | PERF_COUNT_SW_PAGE_FAULTS_MAJ
    ) || narf_interrupts::interrupted_state().is_some()
    {
        return false;
    }
    let served = crate::task::with_running_task(|running| {
        if running.tid == task {
            running.served_fault.get()
        } else {
            (core::ptr::null_mut(), 0)
        }
    });
    let Some((state, address)) = served else {
        return false;
    };
    // SAFETY: not null only while `with_fault` runs further up on this task's
    // stack, and its caller has lent it the state for as long.
    let Some(state) = (unsafe { state.as_ref() }) else {
        return false;
    };
    note_at(state, address, note);
    true
}

/// Run `note` as the trap handler would have at the fault.
fn note_at(state: &InterruptedUserState, address: u64, note: impl FnOnce()) {
    narf_interrupts::with_interrupted_state(state.ip, Some(state), || {
        narf_lib::perf::with_event_address(address, note);
    });
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// An occurrence noted for a fault has the fault's mode and address, and
    /// nothing of it is left afterwards.
    fn smoke_perf_served_fault() -> TestResult {
        use crate::perf_event::swevent::mode_of;
        for user in [true, false] {
            let state = InterruptedUserState {
                user,
                abi: 1,
                ip: 0x40_0000,
                sp: 0,
                regs: [0; 34],
            };
            let mut seen = None;
            note_at(&state, 0x7000, || {
                seen = Some((
                    mode_of(PERF_COUNT_SW_PAGE_FAULTS_MAJ),
                    narf_interrupts::interrupted_ip(),
                    narf_lib::perf::event_address(),
                ));
            });
            if seen != Some((Some(user), 0x40_0000, 0x7000)) {
                return TestResult::Fail("a resolved fault has not the registers of the fault");
            }
        }
        let fault = ServedFault::new();
        let none = fault.get();
        fault.set((core::ptr::dangling_mut(), 0x7000));
        let some = fault.get();
        fault.set(none);
        if !none.0.is_null() || some.0.is_null() || some.1 != 0x7000 || fault.get() != none {
            return TestResult::Fail("a task does not keep the fault that it resolves");
        }
        TestResult::Pass
    }
    kernel_test_in!("syscall_abi/perf", smoke_perf_served_fault);
}
