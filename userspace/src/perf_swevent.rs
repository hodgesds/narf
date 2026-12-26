// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Sampling on what the kernel does itself: page faults, context switches,
//! migrations, alignment faults and cgroup switches.
//!
//! The caller has found an event that an occurrence is for and counted it. Here
//! it is decided whether the occurrence is one the event takes at all
//! ([`excluded`]) and whether it ends a period ([`sample`]). The sample is
//! staged like that of a counter's overflow.
//!
//! # Linux references (GPL-2.0-or-later), `kernel/events/core.c`
//!
//! - `perf_exclude_event`, `perf_swevent_event`, `perf_swevent_overflow`,
//!   `perf_sw_event_sched`

use super::{bpf, capture_sample, queue_sample_drain, rate, Overflows, PerfEventFile};
use super::{Needs, SAMPLE_CPU_SLOTS};
use core::sync::atomic::Ordering;
use narf_linux_perf_uapi::{
    PerfEventAttr, PERF_ATTR_FLAG_EXCLUDE_KERNEL, PERF_ATTR_FLAG_EXCLUDE_USER,
    PERF_COUNT_SW_CGROUP_SWITCHES, PERF_COUNT_SW_CONTEXT_SWITCHES, PERF_COUNT_SW_CPU_MIGRATIONS,
    PERF_SAMPLE_PERIOD, PERF_SAMPLE_REGS_ABI_64,
};

/// Whether the event `config` happens in the scheduler, which hands
/// `perf_swevent_event` its own registers (`perf_fetch_caller_regs`).
pub(super) const fn in_scheduler(config: u64) -> bool {
    matches!(
        config,
        PERF_COUNT_SW_CONTEXT_SWITCHES
            | PERF_COUNT_SW_CPU_MIGRATIONS
            | PERF_COUNT_SW_CGROUP_SWITCHES
    )
}

/// Which mode an occurrence of `config`, now on this CPU, is of: user mode if a
/// program's own instruction caused it. `None` when that is not known.
pub(super) fn mode_of(config: u64) -> Option<bool> {
    if in_scheduler(config) {
        return Some(false);
    }
    narf_interrupts::interrupted_state().map(|state| state.user)
}

/// `perf_exclude_event`: whether an event with `attr` does not take what
/// happens in this mode.
pub(super) fn excluded(attr: &PerfEventAttr, user: Option<bool>) -> bool {
    match user {
        Some(true) => attr.flags & PERF_ATTR_FLAG_EXCLUDE_USER != 0,
        Some(false) => attr.flags & PERF_ATTR_FLAG_EXCLUDE_KERNEL != 0,
        None => false,
    }
}

/// `perf_swevent_event` for one occurrence of what the sampling event `event`
/// counts, which happened to `task` on this CPU, `cpu`. The registers are those
/// of the trap being handled, and `addr` is the address that it is about.
pub(super) fn sample(event: &PerfEventFile, task: u64, cpu: usize, addr: u64) {
    let every = event.attr.sample_type & PERF_SAMPLE_PERIOD != 0;
    let now = narf_time::local_clock();
    let (samples, period) = event.swevent_meter.lock().hit(now, 1, every);
    if samples == 0 {
        return;
    }
    let mut needs = Needs::of(&event.attr);
    if narf_scheduler::current_task_id().raw() != task {
        // The address space of the next task is in place already.
        needs = needs.without_user();
    }
    // perf_fetch_caller_regs, with no frame pointer to go on from.
    let here = super::note_task_sw_event as fn(u64, usize, u64) as usize as u64;
    let kernel = narf_interrupts::InterruptedUserState {
        user: false,
        abi: PERF_SAMPLE_REGS_ABI_64,
        ip: here,
        sp: 0,
        regs: [0; 34],
    };
    let at_site = |body: &dyn Fn() -> bool| {
        if in_scheduler(event.attr.config) {
            narf_interrupts::with_interrupted_state(here, Some(&kernel), body)
        } else {
            body()
        }
    };
    for _ in 0..samples {
        if !at_site(&|| bpf::allows(event.id, period, None, addr)) {
            continue;
        }
        // __perf_event_overflow: "if (event_limit && atomic_dec_and_test(
        // &event->event_limit)) { ... perf_event_disable_inatomic(event); }"
        let spent = event.with_budget(rate::take_from_budget);
        let mut overflow = Overflows::new();
        overflow.counters = 1;
        overflow.spent = u32::from(spent);
        overflow.periods[0] = period;
        overflow.addr = addr;
        overflow.task = Some(task);
        let clock = Some((event.id, needs, event.clock));
        let staged = at_site(&|| capture_sample(cpu, &overflow, clock, None, Some(event)));
        if spent {
            if staged {
                // The drain, which finds the end of the budget with the sample,
                // has the rest of the group follow.
                event.stop_counting();
            } else {
                // With no sample for the drain, nothing would disable the event:
                // the next one is the last.
                event.with_budget(|limit| limit.fetch_add(1, Ordering::AcqRel));
            }
            break;
        }
    }
    queue_sample_drain(cpu.min(SAMPLE_CPU_SLOTS - 1));
}

/// The mode an occurrence has to be of, for each pair of exclusions.
fn smoke_perf_swevent_exclusions_match_linux() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let attr = |flags: u64| PerfEventAttr {
        flags,
        ..PerfEventAttr::default()
    };
    let (user, kernel) = (PERF_ATTR_FLAG_EXCLUDE_USER, PERF_ATTR_FLAG_EXCLUDE_KERNEL);
    for (flags, mode, expected) in [
        (0, Some(true), false),
        (0, Some(false), false),
        (user, Some(true), true),
        (user, Some(false), false),
        (kernel, Some(true), false),
        (kernel, Some(false), true),
        (user | kernel, Some(true), true),
        (user | kernel, None, false),
    ] {
        if excluded(&attr(flags), mode) != expected {
            return TestResult::Fail("a software event took the wrong mode");
        }
    }
    if mode_of(PERF_COUNT_SW_CONTEXT_SWITCHES) != Some(false) {
        return TestResult::Fail("a context switch is not the kernel's");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "syscall_abi/perf_swevent",
    smoke_perf_swevent_exclusions_match_linux
);
