// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Sampling counters by slot, for the perf core's rate control and throttling.
//!
//! Slot 0 is the cycle counter, slot N + 1 is PMEVCNTRn (n = N). The calls mirror
//! those of the x86_64 backend (`x86_64/pmu_sampling.rs`). All are for a
//! counter of the current CPU, with interrupts masked or from the PMU
//! interrupt.
//!
//! Linux references (GPL-2.0-or-later): `armv8pmu_start`, `armv8pmu_stop` and
//! `armv8pmu_handle_irq` in `drivers/perf/arm_pmuv3.c`, `armpmu_start`,
//! `armpmu_stop` and `armpmu_event_set_period` in `drivers/perf/arm_pmu.c`.

use core::sync::atomic::{AtomicU64, Ordering};

use super::super::sysreg;
use super::{
    select_programmable, CYCLE_BIT, LOADED_PERIOD, MAX_CPUS, PERIOD, PROGRAMMABLE_LOADED_PERIOD,
    PROGRAMMABLE_PERIOD,
};

/// `ARMV8_PMU_PMCR_E`: all counters enabled.
const PMCR_E: u64 = 1;
/// The slots the perf core uses: the cycle counter and seven event counters.
const SLOTS: usize = 8;

/// What the counter of each slot counted in the stretches that are over.
static COUNTED: [[AtomicU64; SLOTS]; MAX_CPUS] =
    [const { [const { AtomicU64::new(0) }; SLOTS] }; MAX_CPUS];

fn enable_bit(slot: usize) -> u64 {
    match slot.checked_sub(1) {
        None => CYCLE_BIT,
        Some(idx) => 1 << idx,
    }
}

/// The period of the next stretch and that of the running one.
fn periods(cpu: usize, slot: usize) -> Option<(&'static AtomicU64, &'static AtomicU64)> {
    if slot >= SLOTS {
        return None;
    }
    match slot.checked_sub(1) {
        None => Some((PERIOD.get(cpu)?, LOADED_PERIOD.get(cpu)?)),
        Some(idx) => Some((
            PROGRAMMABLE_PERIOD.get(cpu)?.get(idx)?,
            PROGRAMMABLE_LOADED_PERIOD.get(cpu)?.get(idx)?,
        )),
    }
}

/// The events counted since the counter of `slot` was last loaded.
fn consumed(slot: usize, loaded: u64) -> u64 {
    match slot.checked_sub(1) {
        None => {
            // SAFETY: reading the current CPU's cycle counter at EL1.
            let raw = unsafe { sysreg::read_pmccntr_el0() };
            raw.wrapping_add(loaded)
        }
        Some(idx) => {
            // SAFETY: the slot is an event counter in use on this CPU, so it
            // is implemented; nothing else selects a counter meanwhile.
            let raw = unsafe {
                select_programmable(idx as u8);
                sysreg::read_pmxevcntr_el0()
            };
            u64::from((raw as u32).wrapping_add(loaded as u32))
        }
    }
}

/// `armv8pmu_stop`: every counter of this CPU stands still until
/// [`enable_all`] gets the returned value.
pub fn disable_all() -> u64 {
    // SAFETY: PMCR_EL0 of the current CPU, whose PMU the perf core uses.
    unsafe {
        let pmcr = sysreg::read_pmcr_el0();
        sysreg::write_pmcr_el0(pmcr & !PMCR_E);
        pmcr & PMCR_E
    }
}

/// `armv8pmu_start`: undo [`disable_all`].
pub fn enable_all(control: u64) {
    if control != 0 {
        // SAFETY: as in `disable_all`.
        unsafe {
            let pmcr = sysreg::read_pmcr_el0();
            sysreg::write_pmcr_el0(pmcr | PMCR_E);
        }
    }
}

/// Run `f`, which writes counter registers, in an interrupt handler.
pub fn in_interrupt<T>(f: impl FnOnce() -> T) -> T {
    f()
}

/// `pmu->stop(event, 0)`: the counter of `slot` stands still.
pub fn stop_slot(slot: usize) {
    if slot < SLOTS {
        // SAFETY: clears the enable of one counter of the current CPU.
        unsafe { sysreg::write_pmcntenclr_el0(enable_bit(slot)) };
    }
}

/// `pmu->start(event, 0)` after [`stop_slot`].
pub fn start_slot(slot: usize) {
    if slot < SLOTS {
        // SAFETY: sets the enable of one counter of the current CPU that an
        // event owns.
        unsafe { sysreg::write_pmcntenset_el0(enable_bit(slot)) };
    }
}

/// The interrupt handler loaded the counter of `slot` again after a stretch of
/// `counted` events.
pub fn note_overflow(cpu: usize, slot: usize, counted: u64) {
    if let Some(total) = COUNTED.get(cpu).and_then(|slots| slots.get(slot)) {
        total.fetch_add(counted, Ordering::Relaxed);
    }
}

/// Everything the counter of `slot` on the current CPU `cpu` has counted. Only
/// differences between two values mean anything.
pub fn slot_count(cpu: usize, slot: usize) -> u64 {
    let (Some((_, loaded)), Some(total)) = (
        periods(cpu, slot),
        COUNTED.get(cpu).and_then(|slots| slots.get(slot)),
    ) else {
        return 0;
    };
    let loaded = loaded.load(Ordering::Acquire);
    let running = if loaded == 0 {
        0
    } else {
        consumed(slot, loaded)
    };
    total.load(Ordering::Relaxed).wrapping_add(running)
}

/// `hwc->sample_period` of `slot` on `cpu`.
pub fn slot_period(cpu: usize, slot: usize) -> u64 {
    periods(cpu, slot).map_or(0, |(period, _)| period.load(Ordering::Acquire))
}

/// `hwc->last_period` of `slot` on `cpu`: the period that is running.
pub fn slot_last_period(cpu: usize, slot: usize) -> u64 {
    periods(cpu, slot).map_or(0, |(_, loaded)| loaded.load(Ordering::Acquire))
}

/// `arm_pmu_event_max_period`: an event counter holds 32 bits.
fn cap_period(slot: usize, period: u64) -> u64 {
    if slot == 0 {
        period
    } else {
        period.min(u64::from(u32::MAX))
    }
}

/// The end of `perf_adjust_period`: `slot` samples every `period` events from
/// its next overflow on, or from now on when what is left to that one is more
/// than eight times as long.
pub fn set_slot_period(slot: usize, period: u64) {
    let cpu = narf_lib::percpu::current_cpu();
    let Some((next, loaded)) = periods(cpu, slot) else {
        return;
    };
    let period = cap_period(slot, period);
    next.store(period, Ordering::Release);
    let loaded = loaded.load(Ordering::Acquire);
    if loaded != 0 && loaded.saturating_sub(consumed(slot, loaded)) > period.saturating_mul(8) {
        load(cpu, slot, period);
    }
}

/// `__perf_event_period` for the counter of `slot` on this CPU: the running
/// period is off and the next starts now, `period` events long if given. A
/// counter that [`stop_slot`] stopped goes on. Returns false when the slot
/// does not sample.
pub fn restart_slot(slot: usize, period: Option<u64>) -> bool {
    let cpu = narf_lib::percpu::current_cpu();
    let Some((next, loaded)) = periods(cpu, slot) else {
        return false;
    };
    if loaded.load(Ordering::Acquire) == 0 {
        return false;
    }
    if let Some(period) = period {
        next.store(cap_period(slot, period), Ordering::Release);
    }
    load(cpu, slot, next.load(Ordering::Acquire));
    start_slot(slot);
    true
}

/// Load the counter of `slot` for a stretch of `period` events, standing still
/// meanwhile.
fn load(cpu: usize, slot: usize, period: u64) {
    let Some((_, loaded)) = periods(cpu, slot) else {
        return;
    };
    let bit = enable_bit(slot);
    // SAFETY: the counter belongs to an event on the current CPU; its enable
    // is put back as it was.
    unsafe {
        let enabled = sysreg::read_pmcntenset_el0() & bit;
        sysreg::write_pmcntenclr_el0(bit);
        note_overflow(cpu, slot, consumed(slot, loaded.load(Ordering::Acquire)));
        if slot == 0 {
            sysreg::write_pmccntr_el0(0u64.wrapping_sub(period));
        } else {
            select_programmable((slot - 1) as u8);
            sysreg::write_pmxevcntr_el0(u64::from(0u32.wrapping_sub(period as u32)));
        }
        loaded.store(period, Ordering::Release);
        if enabled != 0 {
            sysreg::write_pmcntenset_el0(bit);
        }
    }
}
