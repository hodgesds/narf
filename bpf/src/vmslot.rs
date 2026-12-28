// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Where the interpreter has its state for a perf event program.
//!
//! Such a program runs where a counter overflowed, on x86 in an NMI, and there is
//! little stack: less than a few copies of a [`Vm`] take, with its registers, call
//! frames and staged record. So each CPU has room for one here. A program that has
//! native code needs none of it.
//!
//! One is enough: a CPU runs no second program of an event or a tracepoint
//! meanwhile (`bpf_prog_active`, [`crate::perf::activate`]).

use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_lib::percpu::current_cpu;
use narf_lib::sync::OnceLock;

use crate::interp::{drive, Outcome, Vm};

#[repr(align(64))]
struct Slot {
    /// A program has it.
    taken: AtomicBool,
    vm: UnsafeCell<MaybeUninit<Vm<'static>>>,
}

// SAFETY: only the CPU that a slot is of looks into it, and there only the run
// that has `taken` it.
unsafe impl Sync for Slot {}
// SAFETY: slots move only while they are made, with nothing in them.
unsafe impl Send for Slot {}

/// By CPU, for all that can run.
static SLOTS: OnceLock<Vec<Slot>> = OnceLock::new();

/// Make the slots, unless they are there. `false` when there is no memory. For the
/// load of a program.
pub(crate) fn ensure() -> bool {
    if SLOTS.get().is_some() {
        return true;
    }
    let cpus = narf_lib::smp::cpu_id_bound();
    let mut slots = Vec::new();
    if slots.try_reserve_exact(cpus).is_err() {
        return false;
    }
    slots.resize_with(cpus, || Slot {
        taken: AtomicBool::new(false),
        vm: UnsafeCell::new(MaybeUninit::uninit()),
    });
    // Those that another load made meanwhile are as good.
    let _ = SLOTS.set(slots);
    true
}

/// Interpret the program that `build` makes the state for, with the state in this
/// CPU's slot. `None` if `build` makes none, or if another program has the slot.
/// For any context; the caller stays on its CPU.
pub(crate) fn run<'a>(build: impl FnOnce() -> Option<Vm<'a>>) -> Option<Outcome> {
    let slot = SLOTS.get()?.get(current_cpu())?;
    if slot.taken.swap(true, Ordering::Acquire) {
        return None;
    }
    let vm = slot.vm.get().cast::<Vm<'a>>();
    // SAFETY: this CPU's slot, which is taken for this run. A lifetime makes no
    // difference to the size of a `Vm`.
    let made = unsafe { place(vm, build) };
    let outcome = made.then(|| {
        // SAFETY: `place` has put it there, and it is this run's alone.
        let outcome = crate::domain::run_guarded(|| drive(unsafe { &mut *vm }.run())).unwrap_or(
            crate::interp::Outcome::Trapped(crate::interp::Trap::DomainFault { at: 0 }),
        );
        // SAFETY: as above, and nothing looks at it after this.
        unsafe { core::ptr::drop_in_place(vm) };
        outcome
    });
    slot.taken.store(false, Ordering::Release);
    outcome
}

/// Put what `build` makes at `to`, if it makes something. A function of its own,
/// so that the stack that this takes is free again when the program runs.
///
/// # Safety
/// `to` has room for a `Vm`, and nothing else uses it.
#[inline(never)]
unsafe fn place<'a>(to: *mut Vm<'a>, build: impl FnOnce() -> Option<Vm<'a>>) -> bool {
    let Some(vm) = build() else {
        return false;
    };
    // SAFETY: the caller's contract.
    unsafe { to.write(vm) };
    true
}
