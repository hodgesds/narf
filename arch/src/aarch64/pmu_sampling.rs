// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: 2012 ARM Limited
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for this file (Linux 7.3, GPL-2.0-only):
// - drivers/perf/arm_pmu.c, drivers/perf/arm_pmuv3.c
//   Original author: Will Deacon <will.deacon@arm.com>
// Rewritten in Rust for NARF, 2026-12-24.
// Linux kernel credits: see LICENSES.md.

//! The counters of this CPU by slot, for the perf core's rate control and
//! throttling.
//!
//! The slot of a counter is its number ([`Counter::sample_slot`]). The calls
//! mirror those of the x86_64 backend (`x86_64/pmu_sampling.rs`), and work on
//! the same counters, counts and periods as the rest of [`super`]. All are for
//! the current CPU, with interrupts masked or from the PMU interrupt, but for
//! the reads that take a CPU. A slot that no event has is left alone, and so is
//! every slot of a CPU without a PMU, whose registers do not exist: a software
//! clock can throttle its group there too.
//!
//! [`Counter::sample_slot`]: super::Counter::sample_slot

use core::sync::atomic::Ordering;

use narf_lib::percpu::current_cpu;

use super::{cpu_pmu, valid_period, CounterState, CpuPmu, LEAVING, OWNED, RUNNING, SAMPLING};

/// The counter of `slot` on this CPU, while an event has it.
fn own_counter(slot: usize) -> Option<(&'static CpuPmu, u8, &'static CounterState)> {
    let pmu = cpu_pmu(current_cpu())?;
    let state = pmu.counters.get(slot)?;
    (state.flags.load(Ordering::Acquire) & OWNED != 0).then_some((pmu, slot as u8, state))
}

/// The state of the counter of `slot` on `cpu`.
fn counter_of(cpu: usize, slot: usize) -> Option<&'static CounterState> {
    cpu_pmu(cpu)?.counters.get(slot)
}

/// `perf_pmu_disable` (`armv8pmu_stop`): every counter of this CPU stands still
/// until [`enable_all`] gets the returned value.
pub fn disable_all() -> u64 {
    cpu_pmu(current_cpu()).map_or(0, |pmu| u64::from(pmu.stop_all()))
}

/// `perf_pmu_enable` (`armpmu_enable`): undo [`disable_all`]. Inside another
/// one, whose value was 0, the counters stay off.
pub fn enable_all(control: u64) {
    if control == 0 {
        return;
    }
    if let Some(pmu) = cpu_pmu(current_cpu()) {
        if pmu.used.load(Ordering::Acquire) != 0 {
            pmu.resume_all();
        }
    }
}

/// Run `f`, which writes counter registers, in an interrupt handler.
pub fn in_interrupt<T>(f: impl FnOnce() -> T) -> T {
    f()
}

/// `pmu->stop(event, 0)`: the counter of `slot`, whose event samples or not,
/// stands still until [`start_slot`], with its count and what is left of its
/// period up to date.
pub fn stop_slot(slot: usize) {
    if let Some((pmu, idx, _)) = own_counter(slot) {
        pmu.stop(idx);
    }
}

/// `pmu->start(event, 0)` after [`stop_slot`]: the counter goes on with what is
/// left of its period, or with the next one if that is over.
pub fn start_slot(slot: usize) {
    let Some((pmu, idx, state)) = own_counter(slot) else {
        return;
    };
    let flags = state.flags.load(Ordering::Acquire);
    if flags & (RUNNING | LEAVING) == 0 {
        pmu.start(idx);
        pmu.programmed(flags);
    }
}

/// Everything the event on the counter of `slot` on `cpu` has counted there:
/// up to now on this CPU, and up to the last overflow or stop on another.
pub fn slot_count(cpu: usize, slot: usize) -> u64 {
    if cpu == current_cpu() {
        if let Some((pmu, idx, state)) = own_counter(slot) {
            if state.flags.load(Ordering::Relaxed) & RUNNING != 0 {
                pmu.update(idx);
            }
        }
    }
    counter_of(cpu, slot).map_or(0, |state| state.count.load(Ordering::Acquire))
}

/// `hwc->sample_period` of `slot` on `cpu`.
pub fn slot_period(cpu: usize, slot: usize) -> u64 {
    counter_of(cpu, slot).map_or(0, |state| state.period.load(Ordering::Acquire))
}

/// `hwc->last_period` of `slot` on `cpu`: the period that is running.
pub fn slot_last_period(cpu: usize, slot: usize) -> u64 {
    counter_of(cpu, slot).map_or(0, |state| state.last_period.load(Ordering::Acquire))
}

/// The end of `perf_adjust_period`: `slot` samples every `period` events from
/// its next overflow on, or from now on when what is left to that one is more
/// than eight times as long.
pub fn set_slot_period(slot: usize, period: u64) {
    let Some((pmu, idx, state)) = own_counter(slot) else {
        return;
    };
    let period = valid_period(period);
    state.period.store(period, Ordering::Release);
    if state.left.load(Ordering::Relaxed) as i64 > (period as i64).saturating_mul(8) {
        begin_period(pmu, idx, state);
    }
}

/// `__perf_event_period` for the counter of `slot`: the running period is off
/// and the next starts now, `period` events long if given. A counter that
/// [`stop_slot`] stopped goes on. Returns false when the slot does not sample,
/// or when its event is about to leave it.
pub fn restart_slot(slot: usize, period: Option<u64>) -> bool {
    let Some((pmu, idx, state)) = own_counter(slot) else {
        return false;
    };
    let flags = state.flags.load(Ordering::Acquire);
    if flags & SAMPLING == 0 || flags & LEAVING != 0 {
        return false;
    }
    if let Some(period) = period {
        state.period.store(valid_period(period), Ordering::Release);
    }
    begin_period(pmu, idx, state);
    start_slot(slot);
    true
}

/// Nothing is left of the running period of the counter `idx`. One that runs
/// begins the next now, and any other when it is started.
fn begin_period(pmu: &CpuPmu, idx: u8, state: &CounterState) {
    let flags = state.flags.load(Ordering::Acquire);
    pmu.stop(idx);
    state.left.store(0, Ordering::Relaxed);
    if flags & RUNNING != 0 {
        pmu.start(idx);
        pmu.programmed(flags);
    }
}
