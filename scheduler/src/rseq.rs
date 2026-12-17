// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The scheduler's half of restartable sequences: Linux v7.1
//! `task_struct::rseq.event` (`include/linux/rseq_types.h`) and the hooks
//! that set it, `rseq_sched_switch_event` (context switch),
//! `rseq_sched_set_ids_changed` (migration, a new mm_cid) and
//! `rseq_note_user_irq_entry` (interrupt or exception entry from user mode).
//!
//! The registration itself (address, length, signature, cached ids) and the
//! work on the way back to user mode belong to `narf_userspace::rseq`. This
//! word is what that path tests: one load when nothing is pending, as Linux
//! tests `TIF_RSEQ`.
//!
//! A task's word is written only by the CPU it is current on, or about to be
//! installed on, with interrupts masked: the switch path, the trap entry,
//! the membarrier IPI, and the task itself in a masked section. The creating
//! task writes a new task's word before it can run. So plain loads and
//! stores suffice, as Linux's are plain stores.

use core::sync::atomic::{AtomicU8, Ordering};

use crate::cputime::TaskCputime;

/// `rseq_event::sched_switch`: the task went through a context switch that
/// needs handling before it returns to user mode.
pub const SCHED_SWITCH: u8 = 1 << 0;
/// `rseq_event::ids_changed`: its CPU, node or mm_cid changed.
pub const IDS_CHANGED: u8 = 1 << 1;
/// `rseq_event::user_irq`: it entered the kernel through an interrupt or an
/// exception from user mode, not a system call.
pub const USER_IRQ: u8 = 1 << 2;
/// `rseq_event::events`: what each return to user mode starts from clear.
pub const EVENTS: u8 = SCHED_SWITCH | IDS_CHANGED | USER_IRQ;
/// `rseq_event::has_rseq == 1`: registered with the original 32-byte area.
pub const HAS_V1: u8 = 1 << 3;
/// `rseq_event::has_rseq == 2`: registered with the extended area
/// (`RSEQ_ABI V2`), which updates ids only when they change.
pub const HAS_V2: u8 = 1 << 4;
/// Any registration.
pub const HAS_RSEQ: u8 = HAS_V1 | HAS_V2;

/// A task's event word.
#[derive(Debug)]
pub struct Events(AtomicU8);

impl Events {
    pub const fn new() -> Self {
        Self(AtomicU8::new(0))
    }

    #[inline]
    pub fn load(&self) -> u8 {
        self.0.load(Ordering::Relaxed)
    }

    #[inline]
    fn store(&self, value: u8) {
        self.0.store(value, Ordering::Relaxed);
    }

    /// `rseq.event.has_rseq`: 0, 1 or 2.
    #[inline]
    pub fn version(&self) -> u8 {
        version_of(self.load())
    }

    /// `rseq_sched_switch_event` for the task arriving on a CPU, after
    /// `rseq_sched_set_ids_changed` when it `moved` there.
    #[inline]
    pub(crate) fn switch_in(&self, switched: bool, moved: bool) {
        let mut ev = self.load();
        if ev & HAS_RSEQ == 0 {
            return;
        }
        if moved {
            ev |= IDS_CHANGED;
        }
        if switched {
            if ev & HAS_V2 != 0 {
                // "Only apply the user_irq optimization for RSEQ ABI V2
                // registrations."
                if ev & (USER_IRQ | IDS_CHANGED) != 0 {
                    ev |= SCHED_SWITCH;
                }
            } else {
                ev |= IDS_CHANGED | SCHED_SWITCH;
            }
        }
        self.store(ev);
    }

    /// `rseq_sched_set_ids_changed`.
    #[inline]
    pub(crate) fn set_ids_changed(&self) {
        let ev = self.load();
        if ev & HAS_RSEQ != 0 {
            self.store(ev | IDS_CHANGED);
        }
    }
}

impl Default for Events {
    fn default() -> Self {
        Self::new()
    }
}

#[inline]
const fn version_of(ev: u8) -> u8 {
    if ev & HAS_V2 != 0 {
        2
    } else if ev & HAS_V1 != 0 {
        1
    } else {
        0
    }
}

/// Run `f` on the running task's accounting record, with interrupts masked
/// by the caller.
#[inline]
fn with_current<R>(f: impl FnOnce(&TaskCputime) -> R) -> Option<R> {
    // SAFETY: the running task's record lives while it runs, and the caller
    // keeps it running here by masking interrupts.
    unsafe { crate::cputime::current_task().as_ref() }.map(f)
}

/// `rseq_note_user_irq_entry`: the running task entered the kernel from
/// user mode through an interrupt or exception.
///
/// # Safety
/// Interrupts masked, at a trap entry from user mode, before anything can
/// switch the task.
#[inline]
pub unsafe fn note_user_irq() {
    with_current(|t| {
        let ev = t.rseq.load();
        if ev & HAS_RSEQ != 0 && ev & USER_IRQ == 0 {
            t.rseq.store(ev | USER_IRQ);
        }
    });
}

/// The running task's word, with interrupts masked by the caller: the
/// return-to-user test.
#[inline]
pub fn current_events() -> u8 {
    with_current(|t| t.rseq.load()).unwrap_or(0)
}

/// Clear the running task's events (`rseq_event::events = 0`), with
/// interrupts masked by the caller.
#[inline]
pub fn clear_current_events() {
    with_current(|t| t.rseq.store(t.rseq.load() & !EVENTS));
}

/// Whether `t` must do its return-to-user work (`rseq_event::sched_switch`;
/// a registration is implied, as the word has it only with one).
#[inline]
pub fn pending(t: &TaskCputime) -> bool {
    t.rseq.load() & SCHED_SWITCH != 0
}

/// Take `t`'s switch events for its return to user mode: `sched_switch` and
/// `ids_changed` are cleared, `user_irq` and the registration kept, as
/// `rseq_slowpath_update_usr` keeps them. Returns the word as it was.
///
/// The task's own CPU with interrupts masked, as for every writer below.
#[inline]
pub fn take(t: &TaskCputime) -> u8 {
    let ev = t.rseq.load();
    t.rseq.store(ev & !(SCHED_SWITCH | IDS_CHANGED));
    ev
}

/// `rseq_event::events = 0` for `t`.
#[inline]
pub fn clear_events(t: &TaskCputime) {
    let ev = t.rseq.load();
    if ev & EVENTS != 0 {
        t.rseq.store(ev & !EVENTS);
    }
}

/// `task_mm_cid`; a task outside any address space's CIDs reports its CPU,
/// Linux's value without `CONFIG_SCHED_MM_CID`.
#[inline]
pub fn mm_cid_of(t: &TaskCputime) -> u32 {
    if t.mm_cid.active() {
        t.mm_cid.get()
    } else {
        t.cpu_load()
    }
}

/// `rseq_force_update`: a registration, a legacy signal delivery, a failed
/// exec.
#[inline]
pub fn force_update(t: &TaskCputime) {
    let ev = t.rseq.load();
    if ev & HAS_RSEQ != 0 {
        t.rseq.store(ev | IDS_CHANGED | SCHED_SWITCH);
    }
}

/// `has_rseq = version` and `rseq_force_update()`, as `rseq_register` ends.
#[inline]
pub fn register(t: &TaskCputime, version: u8) {
    let has = match version {
        2 => HAS_V2,
        1 => HAS_V1,
        _ => 0,
    };
    let keep = t.rseq.load() & USER_IRQ;
    t.rseq.store(if has != 0 {
        keep | has | IDS_CHANGED | SCHED_SWITCH
    } else {
        0
    });
}

/// `rseq_reset`'s part of the word: no registration, no events.
#[inline]
pub fn reset(t: &TaskCputime) {
    t.rseq.store(0);
}

/// Set `t`'s whole word: `rseq_fork` copies the parent's into the child
/// before the child can run.
#[inline]
pub fn set(t: &TaskCputime, word: u8) {
    t.rseq.store(word);
}

/// `ipi_rseq` (`kernel/sched/membarrier.c`), on the CPU the IPI landed on,
/// for the running task if it uses the concurrency ids at `mm` (an
/// `Arc::as_ptr` of its address space's [`crate::mm_cid::MmCid`], which
/// stands for the address space). Linux picks the CPUs whose
/// `rq->curr->mm` is the caller's and then acts on whatever runs there;
/// the check here, made when the IPI lands, leaves alone a task of another
/// address space switched in meanwhile. A
/// [`narf_lib::smp_call::CallFn`]; returns 0.
pub fn membarrier_ipi(mm: u64) -> u64 {
    // The caller's stores are visible to the task before it resumes
    // (`smp_mb()` in `ipi_rseq`).
    core::sync::atomic::fence(Ordering::SeqCst);
    narf_lib::sync::without_interrupts(|| with_current(|t| ipi_event(t, mm)));
    0
}

/// `ipi_rseq`'s event for `t`, if it is in `mm`: a V2 registration is
/// handled as a switch would be (`rseq_sched_switch_event`), a legacy one
/// is forced to update. `t`'s own CPU with interrupts masked.
fn ipi_event(t: &TaskCputime, mm: u64) {
    if t.mm_cid.mm_ptr() as u64 != mm {
        return;
    }
    let ev = t.rseq.load();
    if ev & HAS_V2 != 0 {
        if ev & (USER_IRQ | IDS_CHANGED) != 0 {
            t.rseq.store(ev | SCHED_SWITCH);
        }
    } else if ev & HAS_V1 != 0 {
        t.rseq.store(ev | IDS_CHANGED | SCHED_SWITCH);
    }
}

/// Test-only: `t`'s word after a switch in.
#[doc(hidden)]
pub fn __test_switch_in(t: &TaskCputime, switched: bool, moved: bool) -> u8 {
    t.rseq.switch_in(switched, moved);
    t.rseq.load()
}

mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// `rseq_sched_switch_event`: a legacy registration updates its ids at
    /// every switch, the V2 ABI only after an interrupt from user mode or a
    /// changed id, and a task without one is left alone.
    fn smoke_rseq_switch_event_by_abi_version() -> TestResult {
        let t = TaskCputime::new();
        let cases: [(u8, bool, bool, u8); 8] = [
            (0, true, true, 0),
            (HAS_V1, true, false, HAS_V1 | IDS_CHANGED | SCHED_SWITCH),
            (HAS_V1, false, false, HAS_V1),
            (HAS_V2, true, false, HAS_V2),
            (
                HAS_V2 | USER_IRQ,
                true,
                false,
                HAS_V2 | USER_IRQ | SCHED_SWITCH,
            ),
            (HAS_V2, true, true, HAS_V2 | IDS_CHANGED | SCHED_SWITCH),
            (HAS_V2, false, true, HAS_V2 | IDS_CHANGED),
            // A CID handed over at the switch (`mm_cid_update_task_cid`).
            (
                HAS_V2 | IDS_CHANGED,
                true,
                false,
                HAS_V2 | IDS_CHANGED | SCHED_SWITCH,
            ),
        ];
        for (word, switched, moved, want) in cases {
            set(&t, word);
            if __test_switch_in(&t, switched, moved) != want {
                return TestResult::Fail("switch event differs from rseq_sched_switch_event");
            }
        }
        set(&t, HAS_V2);
        if t.rseq.version() != 2 {
            return TestResult::Fail("HAS_V2 is ABI version 2");
        }
        TestResult::Pass
    }
    kernel_test_in!("scheduler/rseq", smoke_rseq_switch_event_by_abi_version);

    /// `ipi_rseq` acts only on a task of the address space the membarrier
    /// names, as a switch would for V2 and as a forced update for legacy.
    fn smoke_rseq_membarrier_ipi_event() -> TestResult {
        use alloc::sync::Arc;
        let t = Arc::new(TaskCputime::new());
        let mm = crate::mm_cid::MmCid::new(narf_lib::cpumask::CpuMask::first_n(
            narf_lib::percpu::MAX_CPUS,
        ));
        let other = crate::mm_cid::MmCid::new(narf_lib::cpumask::CpuMask::single(0));
        crate::mm_cid::attach(&t, &mm);
        let here = Arc::as_ptr(&mm) as u64;
        let cases: [(u8, u64, u8); 5] = [
            (HAS_V1, Arc::as_ptr(&other) as u64, HAS_V1),
            (HAS_V1, here, HAS_V1 | IDS_CHANGED | SCHED_SWITCH),
            (HAS_V2, here, HAS_V2),
            (HAS_V2 | USER_IRQ, here, HAS_V2 | USER_IRQ | SCHED_SWITCH),
            (0, here, 0),
        ];
        let mut outcome = TestResult::Pass;
        for (word, target, want) in cases {
            set(&t, word);
            narf_lib::sync::without_interrupts(|| ipi_event(&t, target));
            if t.rseq.load() != want {
                outcome = TestResult::Fail("the membarrier event differs from ipi_rseq's");
                break;
            }
        }
        crate::mm_cid::detach(&t);
        outcome
    }
    kernel_test_in!("scheduler/rseq", smoke_rseq_membarrier_ipi_event);
}
