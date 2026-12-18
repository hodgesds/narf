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
// kept by address-space identity in a table the switch hook reads without a
// lock, the switch hook stands in for `switch_mm_irqs_off`, and the CPUs that
// load or last decided for an address space stand in for `mm_cpumask`.

//! `RDPMC` from user mode on x86: the core PMU's `pmu->event_mapped` and
//! `pmu->event_unmapped`, the cpu PMU's `rdpmc` attribute, and the CR4.PCE
//! they govern.
//!
//! Every mapping of a ring whose event reads its counter from user space
//! (`PERF_EVENT_FLAG_USER_READ_CNT`) counts towards its address space's
//! `perf_rdpmc_allowed`. While that is not zero (or while the `rdpmc`
//! attribute is 2), a CPU running the address space has CR4.PCE set, so
//! `RDPMC` at CPL3 reads a counter instead of raising #GP.
//!
//! * A task switch to another address space re-decides
//!   (`switch_mm_irqs_off` -> `cr4_update_pce_mm`), first zeroing the
//!   counters other events left (`perf_clear_dirty_counters`). A switch
//!   within one address space reads two per-CPU words and decides nothing,
//!   as `switch_mm_irqs_off` does nothing when `prev == next`.
//! * A count going 0 -> 1 or 1 -> 0 interrupts every CPU that has the
//!   address space loaded or last decided for it, and waits for each to
//!   re-decide (`on_each_cpu_mask(mm_cpumask(mm), cr4_update_pce, NULL, 1)`),
//!   so no CPU keeps PCE for an address space whose count is zero.
//!
//! The counts live in an RCU-published table sorted by identity, so the
//! switch path reads one with a QSBR pin and an atomic load instead of a
//! lock, like `atomic_read(&mm->context.perf_rdpmc_allowed)`.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicU8, AtomicUsize, Ordering};
use narf_lib::percpu::MAX_CPUS;

/// CR4.PCE: `RDPMC` is legal at any CPL (SDM Vol. 3 §2.5).
const CR4_PCE: u64 = narf_arch::x86_64::cr::CR4_PCE;

/// `X86_USER_RDPMC_NEVER_ENABLE`: user `RDPMC` always faults.
pub(super) const RDPMC_NEVER: u8 = 0;
/// `X86_USER_RDPMC_CONDITIONAL_ENABLE`: allowed while the address space maps
/// a user-read event's ring (the default).
pub(super) const RDPMC_CONDITIONAL: u8 = 1;
/// `X86_USER_RDPMC_ALWAYS_ENABLE`: allowed everywhere.
pub(super) const RDPMC_ALWAYS: u8 = 2;

/// `x86_pmu.attr_rdpmc`, the cpu PMU's `rdpmc` sysfs attribute.
static MODE: AtomicU8 = AtomicU8::new(RDPMC_CONDITIONAL);

/// One address space's `mm->context.perf_rdpmc_allowed`. Shared by every
/// table that lists the address space, so a count changes in place.
#[derive(Debug)]
struct MmCount {
    mm: u64,
    allowed: AtomicU64,
}

/// The address spaces that have mapped a user-read ring and are still live,
/// sorted by identity. Replaced as a whole (copy, then publish) when one is
/// added or dies; the counts in it change in place.
static TABLE: narf_rcu::Atomic<Vec<Arc<MmCount>>> = narf_rcu::Atomic::null();
/// Address spaces whose count is not zero.
static ALLOWED_MMS: AtomicUsize = AtomicUsize::new(0);
/// The address space each CPU last decided CR4.PCE for (0 before its first
/// decision). With the address space published as active there, the set of
/// CPUs a count change must reach.
static DECIDED: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

/// Where `mm` is, or would be inserted, in a table.
fn position(table: &[Arc<MmCount>], mm: u64) -> Result<usize, usize> {
    table.binary_search_by_key(&mm, |entry| entry.mm)
}

/// `table` with an entry for `mm` (a new one at count 0 if it had none).
fn with_entry(table: &[Arc<MmCount>], mm: u64) -> Vec<Arc<MmCount>> {
    let mut next = Vec::with_capacity(table.len() + 1);
    next.extend(table.iter().cloned());
    if let Err(at) = position(table, mm) {
        next.insert(
            at,
            Arc::new(MmCount {
                mm,
                allowed: AtomicU64::new(0),
            }),
        );
    }
    next
}

/// `table` without `mm`'s entry.
fn without_entry(table: &[Arc<MmCount>], mm: u64) -> Vec<Arc<MmCount>> {
    table
        .iter()
        .filter(|entry| entry.mm != mm)
        .cloned()
        .collect()
}

/// Publish `make(current)` in place of the current table, unless `make`
/// declines by returning `None`. Lock-free: a writer that loses a race
/// rebuilds from the table that beat it.
fn rebuild(make: impl Fn(&[Arc<MmCount>]) -> Option<Vec<Arc<MmCount>>>) {
    loop {
        let guard = narf_rcu::pin();
        let current = TABLE.load(&guard);
        let Some(next) = make(current.as_ref().map_or(&[][..], |table| &table[..])) else {
            return;
        };
        if TABLE
            .compare_and_set(current, narf_rcu::Owned::new(next), &guard)
            .is_ok()
        {
            return;
        }
    }
}

/// `mm`'s count, if the table lists it, for `f`.
fn with_count<R>(mm: u64, f: impl FnOnce(&AtomicU64) -> R) -> Option<R> {
    let guard = narf_rcu::pin();
    let current = TABLE.load(&guard);
    let table = current.as_ref()?;
    let at = position(table, mm).ok()?;
    Some(f(&table[at].allowed))
}

/// `x86_pmu_event_mapped` for a mapping of a user-read event's ring in the
/// address space `mm`.
pub(super) fn event_mapped(mm: u64) {
    loop {
        // `atomic_inc_return(&mm->context.perf_rdpmc_allowed) == 1`.
        if let Some(first) = with_count(mm, |count| count.fetch_add(1, Ordering::SeqCst) == 0) {
            if first {
                count_changed(mm, true);
            }
            return;
        }
        // An address space maps its first ring: list it. `mm` is live (its
        // task is mapping), so `mm_dropped` cannot remove it meanwhile.
        rebuild(|table| position(table, mm).is_err().then(|| with_entry(table, mm)));
    }
}

/// `x86_pmu_event_unmapped`: the mapping in `mm` is gone.
pub(super) fn event_unmapped(mm: u64) {
    // `atomic_dec_and_test(&mm->context.perf_rdpmc_allowed)`. The entry is
    // gone if the address space died first; that dropped the count already.
    let last = with_count(mm, |count| {
        count
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok_and(|n| n == 1)
    });
    if last == Some(true) {
        count_changed(mm, false);
    }
}

/// The address space `mm` died: drop its entry. A ring mapping can outlive
/// the address space's last translations by a few instructions of its
/// teardown; a count still held then is dropped here instead.
pub(super) fn mm_dropped(mm: u64) {
    if with_count(mm, |_| ()).is_none() {
        return;
    }
    if with_count(mm, |count| count.swap(0, Ordering::SeqCst) != 0) == Some(true) {
        count_changed(mm, false);
    }
    rebuild(|table| {
        position(table, mm)
            .is_ok()
            .then(|| without_entry(table, mm))
    });
}

/// `mm`'s count went 0 -> 1 (`up`) or 1 -> 0: have every CPU that loads it
/// or last decided for it decide again, and wait for each. The count change
/// was a SeqCst read-modify-write and each decision stores [`DECIDED`]
/// (SeqCst) before reading the count, so a CPU this scan misses reads the
/// new count itself. When the first count anywhere goes up, CPUs that took
/// the shortcut in [`switch_in`] may have decided nothing, so all of them
/// are asked.
fn count_changed(mm: u64, up: bool) {
    let everyone = if up {
        let first = ALLOWED_MMS.fetch_add(1, Ordering::SeqCst) == 0;
        if first {
            super::refresh_switch_hold();
        }
        first
    } else {
        if ALLOWED_MMS.fetch_sub(1, Ordering::SeqCst) == 1 {
            super::refresh_switch_hold();
        }
        false
    };
    for cpu in narf_lib::smp::online_bitmap().iter() {
        let holds = everyone
            || narf_scheduler::active_user_as_identity(cpu) == mm
            || DECIDED
                .get(cpu)
                .is_some_and(|decided| decided.load(Ordering::SeqCst) == mm);
        if holds {
            update_on(cpu);
        }
    }
}

/// `on_each_cpu(cr4_update_pce, NULL, 1)`, for a change of the `rdpmc`
/// attribute.
fn update_everywhere() {
    for cpu in narf_lib::smp::online_bitmap().iter() {
        update_on(cpu);
    }
}

/// Run `cr4_update_pce` on `cpu` and wait for it, as `wait == 1` does. A
/// call that timed out is sent again: a CPU spinning with interrupts masked
/// still serves calls from its lock-spin paths.
fn update_on(cpu: usize) {
    while let Err(narf_lib::smp_call::CallError::Timeout) =
        narf_lib::smp_call::call_on_cpu(cpu as u32, update_on_cpu, 0)
    {}
}

/// Whether some address space's count is not zero.
pub(super) fn any_allowed() -> bool {
    ALLOWED_MMS.load(Ordering::SeqCst) != 0
}

/// Whether no address space can have CR4.PCE now, so a switch need not
/// decide. Unordered: a count or mode change that this misses interrupts
/// every CPU after it lands (see [`count_changed`], [`set_mode`]).
fn nothing_allowed() -> bool {
    match MODE.load(Ordering::Relaxed) {
        RDPMC_NEVER => true,
        RDPMC_CONDITIONAL => ALLOWED_MMS.load(Ordering::Relaxed) == 0,
        _ => false,
    }
}

/// A task switched in on this CPU (`switch_mm_irqs_off` ->
/// `cr4_update_pce_mm`): decide again if the address space changed.
pub(super) fn switch_in() {
    let cpu = narf_lib::percpu::current_cpu();
    let Some(decided) = DECIDED.get(cpu) else {
        return;
    };
    let mm = narf_scheduler::active_user_as_identity(cpu);
    if mm == 0 || nothing_allowed() || decided.load(Ordering::Relaxed) == mm {
        return;
    }
    narf_lib::sync::without_interrupts(|| {
        // SAFETY: CPL0 with interrupts masked; `current_cpu` cannot change.
        unsafe { decide(narf_lib::percpu::current_cpu(), mm) };
    });
}

/// `execve` loaded the fresh address space `mm` on this CPU
/// (`exec_mmap` -> `switch_mm_irqs_off`).
pub(super) fn exec(mm: u64) {
    if nothing_allowed()
        && !narf_lib::sync::without_interrupts(|| {
            // SAFETY: CPL0.
            let cr4 = unsafe { narf_arch::x86_64::cr::read_cr4() };
            cr4 & CR4_PCE != 0
        })
    {
        return;
    }
    narf_lib::sync::without_interrupts(|| {
        // SAFETY: CPL0 with interrupts masked; `current_cpu` cannot change.
        unsafe { decide(narf_lib::percpu::current_cpu(), mm) };
    });
}

/// `cr4_update_pce`: decide again for the address space this CPU has
/// loaded, or the one it last decided for while it has none published.
/// A cross-CPU call: interrupts are masked, nothing here locks or allocates.
fn update_on_cpu(_: u64) -> u64 {
    let cpu = narf_lib::percpu::current_cpu();
    let mut mm = narf_scheduler::active_user_as_identity(cpu);
    if mm == 0 {
        mm = DECIDED
            .get(cpu)
            .map_or(0, |decided| decided.load(Ordering::Relaxed));
    }
    // SAFETY: CPL0; cross-CPU calls run with interrupts masked.
    unsafe { decide(cpu, mm) };
    0
}

/// `cr4_update_pce_mm(mm)` on `cpu`: CR4.PCE set (after
/// `perf_clear_dirty_counters`) when the `rdpmc` attribute is 2, or it is 1
/// and `mm`'s count is not zero; cleared otherwise.
///
/// # Safety
/// CPL0 on `cpu`, with interrupts masked.
unsafe fn decide(cpu: usize, mm: u64) {
    let Some(decided) = DECIDED.get(cpu) else {
        return;
    };
    // Store-then-load against a count change's update-then-scan.
    decided.store(mm, Ordering::SeqCst);
    let allowed = match MODE.load(Ordering::SeqCst) {
        RDPMC_NEVER => false,
        RDPMC_CONDITIONAL => {
            ALLOWED_MMS.load(Ordering::SeqCst) != 0
                && with_count(mm, |count| count.load(Ordering::SeqCst) != 0) == Some(true)
        }
        _ => true,
    };
    // SAFETY: CPL0 (caller).
    let cr4 = unsafe { narf_arch::x86_64::cr::read_cr4() };
    if allowed {
        // SAFETY: CPL0 with interrupts masked (caller).
        unsafe { narf_arch::x86_64::pmu::clear_dirty_counters() };
        if cr4 & CR4_PCE == 0 {
            // SAFETY: only PCE changes, a bit every x86-64 CPU defines; the
            // entry code's cached CR4 tests only PKS and PCIDE, which are
            // the same on every CPU.
            unsafe { narf_arch::x86_64::cr::write_cr4(cr4 | CR4_PCE) };
        }
    } else if cr4 & CR4_PCE != 0 {
        // SAFETY: as above.
        unsafe { narf_arch::x86_64::cr::write_cr4(cr4 & !CR4_PCE) };
    }
}

/// `x86_pmu.attr_rdpmc`.
pub(super) fn mode() -> u8 {
    MODE.load(Ordering::Acquire)
}

/// `set_attr_rdpmc` after its parsing: a new `rdpmc` value. Every CPU decides
/// again when it changes (`on_each_cpu(cr4_update_pce, NULL, 1)`).
pub(super) fn set_mode(mode: u8) {
    // Concurrent writers need no `rdpmc_mutex`: each change asks every CPU,
    // and each decision reads the value stored last.
    if MODE.swap(mode, Ordering::SeqCst) != mode {
        update_everywhere();
    }
}

/// `perf_rdpmc_allowed` of `mm`, for tests.
pub(super) fn allowed_count(mm: u64) -> u64 {
    with_count(mm, |count| count.load(Ordering::SeqCst)).unwrap_or(0)
}

/// Whether CR4.PCE is set on this CPU, and the address space it last
/// decided for. For tests.
pub(super) fn local_pce() -> (bool, u64) {
    narf_lib::sync::without_interrupts(|| {
        let cpu = narf_lib::percpu::current_cpu();
        // SAFETY: CPL0.
        let cr4 = unsafe { narf_arch::x86_64::cr::read_cr4() };
        (
            cr4 & CR4_PCE != 0,
            DECIDED
                .get(cpu)
                .map_or(0, |decided| decided.load(Ordering::SeqCst)),
        )
    })
}

/// Decide on this CPU as a switch to `mm` would, for tests.
pub(super) fn decide_local(mm: u64) {
    narf_lib::sync::without_interrupts(|| {
        // SAFETY: CPL0 with interrupts masked on this CPU.
        unsafe { decide(narf_lib::percpu::current_cpu(), mm) };
    });
}

use narf_kernel_test::{kernel_test_in, TestResult};

/// The table lists each address space once, sorted, shares an entry's count
/// between the tables before and after a rebuild, and loses an entry only
/// when its address space dies.
fn smoke_perf_rdpmc_table() -> TestResult {
    let one = with_entry(&[], 9);
    let two = with_entry(&one, 7);
    let same = with_entry(&two, 9);
    if two.iter().map(|entry| entry.mm).collect::<Vec<_>>() != [7, 9] || same.len() != 2 {
        return TestResult::Fail("table entries out of order or repeated");
    }
    two[1].allowed.fetch_add(1, Ordering::SeqCst);
    if one[0].allowed.load(Ordering::SeqCst) != 1 || same[1].allowed.load(Ordering::SeqCst) != 1 {
        return TestResult::Fail("a rebuild copied a count instead of sharing it");
    }
    let left = without_entry(&same, 9);
    if left.len() != 1 || left[0].mm != 7 || position(&left, 9).is_ok() {
        return TestResult::Fail("dropping an address space kept its entry");
    }
    TestResult::Pass
}
kernel_test_in!("userspace/perf_rdpmc", smoke_perf_rdpmc_table);

/// `perf_rdpmc_allowed` goes up with each mapping and down with each unmap;
/// CR4.PCE decided for an address space stays while one of its mappings is
/// left and goes with the last, from the interrupt the last unmap sends; a
/// switch to or an exec into an address space with no mapping clears it;
/// the entry goes with the address space.
fn smoke_perf_rdpmc_pce_follows_mappings() -> TestResult {
    // An identity no address space has: this CPU never loads it.
    const MM: u64 = u64::MAX - 0x5ce;
    const OTHER: u64 = MM - 1;
    if mode() != RDPMC_CONDITIONAL {
        return TestResult::Skip("rdpmc attribute is not 1");
    }
    event_mapped(MM);
    event_mapped(MM);
    let counted = allowed_count(MM);
    decide_local(MM);
    let set = local_pce();
    event_unmapped(MM);
    let one_left = local_pce();
    event_unmapped(MM);
    let none_left = local_pce();
    let gone = allowed_count(MM);
    event_mapped(MM);
    decide_local(MM);
    decide_local(OTHER);
    let switched = local_pce();
    decide_local(MM);
    exec(OTHER);
    let execed = local_pce();
    mm_dropped(MM);
    let dropped = with_count(MM, |_| ()).is_none() && allowed_count(MM) == 0;
    let cleared = local_pce();
    decide_local(0);
    if counted != 2 || gone != 0 {
        return TestResult::Fail("perf_rdpmc_allowed did not count the mappings");
    }
    if set != (true, MM) || one_left != (true, MM) {
        return TestResult::Fail("PCE did not stay while a mapping was left");
    }
    if none_left != (false, MM) {
        return TestResult::Fail("the last unmap left PCE set");
    }
    if switched != (false, OTHER) || execed != (false, OTHER) {
        return TestResult::Fail(
            "PCE outlived a switch or exec to an address space without a ring",
        );
    }
    if !dropped || cleared.0 {
        return TestResult::Fail("a dead address space kept its entry or PCE");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/perf_rdpmc",
    smoke_perf_rdpmc_pce_follows_mappings
);

/// The `rdpmc` attribute: 0 clears PCE even for an address space with a
/// ring, 2 sets it for one without, and 1 goes back to the count.
fn smoke_perf_rdpmc_mode() -> TestResult {
    const MM: u64 = u64::MAX - 0x5cf;
    let before = mode();
    if before != RDPMC_CONDITIONAL {
        return TestResult::Skip("rdpmc attribute is not 1");
    }
    event_mapped(MM);
    decide_local(MM);
    set_mode(RDPMC_NEVER);
    let never = local_pce().0;
    event_unmapped(MM);
    set_mode(RDPMC_ALWAYS);
    let always = local_pce().0;
    set_mode(RDPMC_CONDITIONAL);
    decide_local(MM);
    let conditional = local_pce().0;
    mm_dropped(MM);
    decide_local(0);
    if never || !always || conditional {
        return TestResult::Fail("CR4.PCE did not follow the rdpmc attribute");
    }
    TestResult::Pass
}
kernel_test_in!("userspace/perf_rdpmc", smoke_perf_rdpmc_mode);

/// perf fixed-function counter enable decision (#3357; Intel SDM
/// IA32_FIXED_CTR_CTRL + Linux `intel_pmu_enable_fixed`): fixed
/// counter 0 is INST_RETIRED.ANY, 1 is CPU_CLK_UNHALTED.CORE, 2 is
/// CPU_CLK_UNHALTED.REF_TSC. The #3357 symptom — instructions
/// exactly 0 while cycles count — is the shape of an event allocated
/// to fixed counter 0 whose enable bits (EN0 + PMI0 + ring-level)
/// were never set, or whose count is never folded. This decision
/// core computes the CTRL value and the fold rule in one place.
#[cfg(any(test, feature = "kernel-test"))]
pub const FIXED_CTR_INST_RETIRED: u32 = 0;
#[cfg(any(test, feature = "kernel-test"))]
pub const FIXED_CTR_CPU_CLK_CORE: u32 = 1;
#[cfg(any(test, feature = "kernel-test"))]
pub const FIXED_CTR_CPU_CLK_REF: u32 = 2;
#[cfg(any(test, feature = "kernel-test"))]
pub const FIXED_CTR_COUNT: u32 = 3;

/// Per-counter CTRL nibble: bit0 enable ring>0 (user), bit1 enable
/// ring0 (kernel), bit2 anythread, bit3 PMI enable.
#[cfg(any(test, feature = "kernel-test"))]
pub const FIXED_CTRL_USER: u64 = 1 << 0;
#[cfg(any(test, feature = "kernel-test"))]
pub const FIXED_CTRL_KERNEL: u64 = 1 << 1;
#[cfg(any(test, feature = "kernel-test"))]
pub const FIXED_CTRL_ANYTHREAD: u64 = 1 << 2;
#[cfg(any(test, feature = "kernel-test"))]
pub const FIXED_CTRL_PMI: u64 = 1 << 3;

#[derive(Clone, Copy, Debug, Default)]
#[cfg(any(test, feature = "kernel-test"))]
pub struct FixedCounterRequest {
    pub counter: u32,
    pub exclude_user: bool,
    pub exclude_kernel: bool,
    pub sampling: bool,
    pub anythread: bool,
}

/// CTRL nibble for one fixed counter; `None` for a counter index
/// the CPU does not have (CPUID Fn0A EDX fixed count).
#[cfg(any(test, feature = "kernel-test"))]
pub fn fixed_ctr_ctrl_nibble(req: FixedCounterRequest, fixed_present: u32) -> Option<u64> {
    if req.counter >= fixed_present.min(FIXED_CTR_COUNT) {
        return None;
    }
    let mut nibble = 0u64;
    if !req.exclude_user {
        nibble |= FIXED_CTRL_USER;
    }
    if !req.exclude_kernel {
        nibble |= FIXED_CTRL_KERNEL;
    }
    if req.anythread {
        nibble |= FIXED_CTRL_ANYTHREAD;
    }
    if req.sampling {
        nibble |= FIXED_CTRL_PMI;
    }
    Some(nibble)
}

/// Whole IA32_FIXED_CTR_CTRL value from per-counter nibbles.
#[cfg(any(test, feature = "kernel-test"))]
pub fn fixed_ctr_ctrl_value(nibbles: [u64; 3]) -> u64 {
    nibbles[0] | (nibbles[1] << 4) | (nibbles[2] << 8)
}

/// Whether an event may use a fixed counter: only the three
/// architectural events, and only when the counter exists. Anything
/// else must take a general-purpose counter — silently dropping it
/// is the instructions=0 failure mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg(any(test, feature = "kernel-test"))]
pub enum FixedCounterAllocation {
    Fixed(u32),
    GeneralPurpose,
    RefuseNoCounter,
}

#[cfg(any(test, feature = "kernel-test"))]
pub fn fixed_counter_allocation(
    event_select: u32,
    fixed_present: u32,
    gp_available: bool,
) -> FixedCounterAllocation {
    let fixed = match event_select {
        0x00C0 => Some(FIXED_CTR_INST_RETIRED),
        0x003C => Some(FIXED_CTR_CPU_CLK_CORE),
        0x013C => Some(FIXED_CTR_CPU_CLK_REF),
        _ => None,
    };
    match fixed {
        Some(counter) if counter < fixed_present => FixedCounterAllocation::Fixed(counter),
        _ if gp_available => FixedCounterAllocation::GeneralPurpose,
        _ => FixedCounterAllocation::RefuseNoCounter,
    }
}

/// Count folding: fixed counters are 48-bit; the delta between reads
/// must be masked before accumulating, or a wrap reads as a huge
/// negative jump. A zero delta with the counter enabled and the task
/// running is the #3357 red flag, named here so diagnostics can
/// assert on it instead of reporting 0 silently.
#[cfg(any(test, feature = "kernel-test"))]
pub const FIXED_CTR_MASK: u64 = (1 << 48) - 1;

#[cfg(any(test, feature = "kernel-test"))]
pub const fn fixed_ctr_delta(previous: u64, current: u64) -> u64 {
    current.wrapping_sub(previous) & FIXED_CTR_MASK
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg(any(test, feature = "kernel-test"))]
pub enum FixedCtrHealth {
    Counting,
    /// Enabled, task ran, delta zero: enable or fold path broken.
    EnabledButZero,
    Disabled,
}

#[cfg(any(test, feature = "kernel-test"))]
pub fn fixed_ctr_health(enabled: bool, task_ran: bool, delta: u64) -> FixedCtrHealth {
    if !enabled {
        FixedCtrHealth::Disabled
    } else if task_ran && delta == 0 {
        FixedCtrHealth::EnabledButZero
    } else {
        FixedCtrHealth::Counting
    }
}

/// RDPMC index encoding: fixed counters are read with ECX bit30 set
/// plus the counter index; GP counters use the plain index.
#[cfg(any(test, feature = "kernel-test"))]
pub const fn rdpmc_index_fixed(counter: u32) -> u32 {
    (1 << 30) | counter
}

#[cfg(any(test, feature = "kernel-test"))]
pub const fn rdpmc_index_gp(counter: u32) -> u32 {
    counter
}

#[cfg(test)]
mod wave3_perf_fixed_counter_tests {
    use super::*;

    #[test]
    fn ctrl_nibble_and_value() {
        let req = FixedCounterRequest {
            counter: 0,
            exclude_user: false,
            exclude_kernel: false,
            sampling: true,
            anythread: false,
        };
        let nibble = fixed_ctr_ctrl_nibble(req, 3).unwrap();
        assert_eq!(nibble, FIXED_CTRL_USER | FIXED_CTRL_KERNEL | FIXED_CTRL_PMI);
        assert_eq!(fixed_ctr_ctrl_value([nibble, 0, 0]), nibble);
        assert_eq!(fixed_ctr_ctrl_nibble(req, 0), None);
    }

    #[test]
    fn allocation_never_drops_instructions() {
        assert_eq!(
            fixed_counter_allocation(0x00C0, 3, false),
            FixedCounterAllocation::Fixed(0)
        );
        // No fixed counters: fall back to GP, never drop.
        assert_eq!(
            fixed_counter_allocation(0x00C0, 0, true),
            FixedCounterAllocation::GeneralPurpose
        );
        assert_eq!(
            fixed_counter_allocation(0x00C0, 0, false),
            FixedCounterAllocation::RefuseNoCounter
        );
    }

    #[test]
    fn delta_masking_and_health() {
        assert_eq!(fixed_ctr_delta(100, 250), 150);
        assert_eq!(fixed_ctr_delta(FIXED_CTR_MASK - 9, 10), 20);
        assert_eq!(
            fixed_ctr_health(true, true, 0),
            FixedCtrHealth::EnabledButZero
        );
        assert_eq!(fixed_ctr_health(true, true, 5), FixedCtrHealth::Counting);
        assert_eq!(fixed_ctr_health(false, true, 0), FixedCtrHealth::Disabled);
    }

    #[test]
    fn rdpmc_indices() {
        assert_eq!(rdpmc_index_fixed(0), 1 << 30);
        assert_eq!(rdpmc_index_gp(2), 2);
    }
}
