// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2008 Linutronix GmbH, Thomas Gleixner <tglx@kernel.org>
// Copyright (C) 2008-2009 Red Hat, Inc., Ingo Molnar
// Copyright (C) 2008-2009 Red Hat, Inc., Peter Zijlstra
// Linux sources for portions of this file:
// - arch/x86/events/core.c (`x86_pmu_event_mapped`, `x86_pmu_event_unmapped`,
//   `perf_clear_dirty_counters`)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/arch/x86/events/core.c
// - arch/x86/mm/tlb.c (`cr4_update_pce_mm`, `cr4_update_pce`,
//   `switch_mm_irqs_off`) (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/arch/x86/mm/tlb.c
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-11: the per-mm `perf_rdpmc_allowed` count is
// kept by address-space identity, the switch hook stands in for
// `switch_mm_irqs_off`, and the CPUs running an address space are found
// through the scheduler instead of `mm_cpumask`.

//! `RDPMC` from user mode on x86: the core PMU's `pmu->event_mapped` and
//! `pmu->event_unmapped`, and the CR4.PCE they govern.
//!
//! Every mapping of a ring whose event reads its counter from user space
//! (`PERF_EVENT_FLAG_USER_READ_CNT`) counts towards its address space's
//! `perf_rdpmc_allowed`. While that is not zero, a CPU running the address
//! space has CR4.PCE set, so `RDPMC` at CPL3 reads a counter instead of
//! raising #GP: on the 0 -> 1 and 1 -> 0 transitions every CPU running it is
//! interrupted to re-decide (`on_each_cpu_mask(mm_cpumask(mm),
//! cr4_update_pce)`), and every task switch re-decides for the address space
//! switched to (`cr4_update_pce_mm` in `switch_mm_irqs_off`), first zeroing
//! the counters other events left (`perf_clear_dirty_counters`).

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use narf_lib::percpu::MAX_CPUS;
use narf_lib::sync::IrqSafeSpinLock;

/// CR4.PCE: `RDPMC` is legal at any CPL (SDM Vol. 3 §2.5).
const CR4_PCE: u64 = narf_arch::x86_64::cr::CR4_PCE;

/// `mm->context.perf_rdpmc_allowed` of every address space where it is not
/// zero, as (address-space identity, count).
static ALLOWED: IrqSafeSpinLock<Vec<(u64, u64)>> = IrqSafeSpinLock::new(Vec::new());
/// `ALLOWED.len()`, for the switch hook's unlocked first look.
static ALLOWED_MMS: AtomicUsize = AtomicUsize::new(0);
/// Bumped, under `ALLOWED`, whenever a count drops to zero. An interrupt
/// that set PCE for an address space whose count dropped meanwhile clears it
/// again (see [`set_on_cpu`]).
static DROPS: AtomicU64 = AtomicU64::new(0);
/// The address space CR4.PCE is set for on each CPU, 0 while it is clear.
static PCE_MM: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

/// `atomic_inc_return(&mm->context.perf_rdpmc_allowed) == 1`. A new entry
/// must fit in `allowed`'s capacity.
fn count_up(allowed: &mut Vec<(u64, u64)>, mm: u64) -> bool {
    if let Some(entry) = allowed.iter_mut().find(|entry| entry.0 == mm) {
        entry.1 += 1;
        return false;
    }
    debug_assert!(allowed.len() < allowed.capacity());
    allowed.push((mm, 1));
    true
}

/// `atomic_dec_and_test(&mm->context.perf_rdpmc_allowed)`.
fn count_down(allowed: &mut Vec<(u64, u64)>, mm: u64) -> bool {
    let Some(at) = allowed.iter().position(|entry| entry.0 == mm) else {
        debug_assert!(false, "perf_rdpmc_allowed underflow");
        return false;
    };
    allowed[at].1 -= 1;
    if allowed[at].1 != 0 {
        return false;
    }
    allowed.swap_remove(at);
    true
}

/// `x86_pmu_event_mapped` for a mapping of a user-read event's ring in the
/// address space `mm`.
pub(super) fn event_mapped(mm: u64) {
    let (first, drops) = loop {
        let mut allowed = ALLOWED.lock();
        if allowed.len() < allowed.capacity() || allowed.iter().any(|entry| entry.0 == mm) {
            let first = count_up(&mut allowed, mm);
            ALLOWED_MMS.store(allowed.len(), Ordering::Release);
            break (first, DROPS.load(Ordering::SeqCst));
        }
        // Grow outside the lock, which masks interrupts.
        let want = allowed.len().saturating_mul(2).max(4);
        drop(allowed);
        let mut grown = Vec::with_capacity(want);
        let mut allowed = ALLOWED.lock();
        if grown.capacity() > allowed.len() {
            grown.extend_from_slice(&allowed);
            core::mem::swap(&mut *allowed, &mut grown);
        }
        drop(allowed);
        drop(grown);
    };
    // Linux relies on mmap_lock to keep a second mapping in the same mm from
    // returning to user space before the first one's IPIs set PCE. Deciding
    // for this CPU on every mapping does that here.
    update_local();
    if first {
        set_on_running_cpus(mm, drops);
    }
}

/// `x86_pmu_event_unmapped`: the mapping in `mm` is gone.
pub(super) fn event_unmapped(mm: u64) {
    let last = {
        let mut allowed = ALLOWED.lock();
        let last = count_down(&mut allowed, mm);
        if last {
            DROPS.fetch_add(1, Ordering::SeqCst);
        }
        ALLOWED_MMS.store(allowed.len(), Ordering::Release);
        last
    };
    if !last {
        return;
    }
    // Every CPU that set PCE for `mm`. One deciding for it at this moment
    // holds `ALLOWED`, and so stored `PCE_MM` before the count dropped; one
    // that set it from an interrupt sees `DROPS` move.
    for cpu in narf_lib::smp::online_bitmap().iter() {
        if PCE_MM
            .get(cpu)
            .is_some_and(|set| set.load(Ordering::SeqCst) == mm)
        {
            let _ = narf_lib::smp_call::call_on_cpu(cpu as u32, clear_on_cpu, mm);
        }
    }
}

/// A task switched in on this CPU (`switch_mm_irqs_off` ->
/// `cr4_update_pce_mm`):
/// PCE set or cleared for the address space this CPU runs now.
pub(super) fn switch_in() {
    let cpu = narf_lib::percpu::current_cpu();
    if ALLOWED_MMS.load(Ordering::Acquire) == 0
        && PCE_MM
            .get(cpu)
            .is_none_or(|set| set.load(Ordering::Relaxed) == 0)
    {
        return;
    }
    update_local();
}

/// `execve` replaced the address space of the task on this CPU: the new one
/// has no mapping yet, so PCE goes (`exec_mmap` -> `switch_mm_irqs_off`).
pub(super) fn exec() {
    let cpu = narf_lib::percpu::current_cpu();
    if PCE_MM
        .get(cpu)
        .is_none_or(|set| set.load(Ordering::Relaxed) == 0)
    {
        return;
    }
    narf_lib::sync::without_interrupts(|| {
        // SAFETY: CPL0 with interrupts masked on the CPU whose CR4 changes.
        unsafe { set_pce(narf_lib::percpu::current_cpu(), 0) };
    });
}

/// The identity of the address space this CPU runs, 0 for none.
fn running_mm() -> u64 {
    narf_scheduler::current_address_space().map_or(0, |space| space.identity())
}

/// `cr4_update_pce_mm(this_cpu_read(cpu_tlbstate.loaded_mm))`.
fn update_local() {
    let mm = running_mm();
    let allowed = ALLOWED.lock();
    let set = mm != 0 && allowed.iter().any(|entry| entry.0 == mm);
    // SAFETY: CPL0; the lock masks interrupts, and holding it orders this
    // decision against a count dropping to zero (see `event_unmapped`).
    unsafe { set_pce(narf_lib::percpu::current_cpu(), if set { mm } else { 0 }) };
    drop(allowed);
}

/// Interrupt every other CPU running `mm` to set PCE: the
/// `on_each_cpu_mask(mm_cpumask(mm), cr4_update_pce, NULL, 1)` of a count
/// going to 1. `drops` is [`DROPS`] when it did.
fn set_on_running_cpus(mm: u64, drops: u64) {
    let this = narf_lib::percpu::current_cpu();
    for cpu in narf_lib::smp::online_bitmap().iter() {
        if cpu == this {
            continue;
        }
        let task = narf_scheduler::dbg_cpu_current_task(cpu);
        if task == 0 {
            continue;
        }
        let runs_mm = narf_scheduler::address_space_of_running(narf_scheduler::TaskId(task))
            .is_some_and(|space| space.identity() == mm);
        if !runs_mm {
            continue;
        }
        let call = SetCall { task, mm, drops };
        // A CPU that does not take the call decides at its next switch.
        let _ =
            narf_lib::smp_call::call_on_cpu(cpu as u32, set_on_cpu, &call as *const SetCall as u64);
    }
}

/// What [`set_on_cpu`] is to do: set PCE for `mm` if `task` still runs
/// there and no count dropped to zero since `drops`.
struct SetCall {
    task: u64,
    mm: u64,
    drops: u64,
}

/// `cr4_update_pce` on a CPU found running the address space.
fn set_on_cpu(arg: u64) -> u64 {
    // SAFETY: `set_on_running_cpus` passes the address of a `SetCall` it
    // keeps alive until this call has returned or been withdrawn unrun.
    let call = unsafe { &*(arg as *const SetCall) };
    if narf_scheduler::current_task_id().raw() != call.task {
        return 0;
    }
    let cpu = narf_lib::percpu::current_cpu();
    // SAFETY: CPL0; cross-CPU calls run with interrupts masked.
    unsafe { set_pce(cpu, call.mm) };
    // `PCE_MM` was stored before this load and the dropper bumps `DROPS`
    // before it reads `PCE_MM`: one of the two sees the other.
    if DROPS.load(Ordering::SeqCst) != call.drops {
        // SAFETY: as above. The next switch decides again.
        unsafe { set_pce(cpu, 0) };
    }
    0
}

/// `cr4_update_pce` on a CPU that set PCE for an address space whose count
/// has dropped to zero.
fn clear_on_cpu(mm: u64) -> u64 {
    let cpu = narf_lib::percpu::current_cpu();
    if PCE_MM
        .get(cpu)
        .is_some_and(|set| set.load(Ordering::SeqCst) == mm)
    {
        // SAFETY: CPL0; cross-CPU calls run with interrupts masked.
        unsafe { set_pce(cpu, 0) };
    }
    0
}

/// Set CR4.PCE for `mm` on `cpu`, or clear it for 0: the
/// `cr4_set_bits_irqsoff(X86_CR4_PCE)` arm of `cr4_update_pce_mm`, after
/// `perf_clear_dirty_counters` when the address space is a new one here,
/// and its `cr4_clear_bits_irqsoff` arm.
///
/// # Safety
/// CPL0 on `cpu`, with interrupts masked.
unsafe fn set_pce(cpu: usize, mm: u64) {
    let Some(slot) = PCE_MM.get(cpu) else {
        return;
    };
    // SAFETY: CPL0 (caller).
    let cr4 = unsafe { narf_arch::x86_64::cr::read_cr4() };
    if mm != 0 {
        if slot.load(Ordering::Relaxed) != mm {
            // SAFETY: CPL0 with interrupts masked (caller).
            unsafe { narf_arch::x86_64::pmu::clear_dirty_counters() };
        }
        slot.store(mm, Ordering::SeqCst);
        if cr4 & CR4_PCE == 0 {
            // SAFETY: only PCE changes, a bit every x86-64 CPU defines; the
            // entry code's cached CR4 tests only PKS and PCIDE, which are
            // the same on every CPU.
            unsafe { narf_arch::x86_64::cr::write_cr4(cr4 | CR4_PCE) };
        }
    } else {
        if cr4 & CR4_PCE != 0 {
            // SAFETY: as above.
            unsafe { narf_arch::x86_64::cr::write_cr4(cr4 & !CR4_PCE) };
        }
        slot.store(0, Ordering::SeqCst);
    }
}

/// `perf_rdpmc_allowed` of `mm`, for tests.
pub(super) fn allowed_count(mm: u64) -> u64 {
    ALLOWED
        .lock()
        .iter()
        .find(|entry| entry.0 == mm)
        .map_or(0, |entry| entry.1)
}

/// Whether CR4.PCE is set on this CPU, and for which address space this
/// module set it. For tests.
pub(super) fn local_pce() -> (bool, u64) {
    narf_lib::sync::without_interrupts(|| {
        let cpu = narf_lib::percpu::current_cpu();
        // SAFETY: CPL0.
        let cr4 = unsafe { narf_arch::x86_64::cr::read_cr4() };
        (
            cr4 & CR4_PCE != 0,
            PCE_MM.get(cpu).map_or(0, |set| set.load(Ordering::SeqCst)),
        )
    })
}

/// Set (`mm != 0`) or clear PCE on this CPU directly, for tests.
pub(super) fn set_local_pce(mm: u64) {
    narf_lib::sync::without_interrupts(|| {
        // SAFETY: CPL0 with interrupts masked on this CPU.
        unsafe { set_pce(narf_lib::percpu::current_cpu(), mm) };
    });
}

use narf_kernel_test::{kernel_test_in, TestResult};

/// `perf_rdpmc_allowed` goes up with each mapping and down with each unmap,
/// per address space, and its entry goes at zero.
fn smoke_perf_rdpmc_allowed_counts() -> TestResult {
    let mut allowed = Vec::with_capacity(4);
    let ok = count_up(&mut allowed, 7)
        && !count_up(&mut allowed, 7)
        && count_up(&mut allowed, 9)
        && !count_down(&mut allowed, 7)
        && count_down(&mut allowed, 7)
        && allowed == [(9, 1)]
        && count_down(&mut allowed, 9)
        && allowed.is_empty();
    if !ok {
        return TestResult::Fail("perf_rdpmc_allowed transitions");
    }
    TestResult::Pass
}
kernel_test_in!("userspace/perf_rdpmc", smoke_perf_rdpmc_allowed_counts);

/// CR4.PCE set for an address space stays while one of its mappings is
/// left and goes with the last; a switch to, or an exec into, an address
/// space with no mapping clears it.
fn smoke_perf_rdpmc_pce_follows_mappings() -> TestResult {
    // An identity no address space has: this CPU never runs it.
    const MM: u64 = u64::MAX - 0x5ce;
    event_mapped(MM);
    event_mapped(MM);
    let counted = allowed_count(MM);
    set_local_pce(MM);
    let set = local_pce();
    event_unmapped(MM);
    let one_left = local_pce();
    event_unmapped(MM);
    let none_left = local_pce();
    let gone = allowed_count(MM);
    set_local_pce(MM);
    switch_in();
    let switched = local_pce();
    set_local_pce(MM);
    exec();
    let execed = local_pce();
    if counted != 2 || gone != 0 {
        return TestResult::Fail("perf_rdpmc_allowed did not count the mappings");
    }
    if set != (true, MM) || one_left != (true, MM) {
        return TestResult::Fail("PCE did not stay while a mapping was left");
    }
    if none_left != (false, 0) {
        return TestResult::Fail("the last unmap left PCE set");
    }
    if switched != (false, 0) || execed != (false, 0) {
        return TestResult::Fail(
            "PCE outlived a switch or exec to an address space without a ring",
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/perf_rdpmc",
    smoke_perf_rdpmc_pce_follows_mappings
);
