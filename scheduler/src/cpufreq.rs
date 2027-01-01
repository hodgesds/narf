// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2016, Intel Corporation
// Linux sources for portions of this file:
// - kernel/sched/cpufreq.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/kernel/sched/cpufreq.c
//   Original author: Rafael J. Wysocki
// - kernel/sched/cpufreq_schedutil.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/kernel/sched/cpufreq_schedutil.c
//   Original author: Rafael J. Wysocki
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-28. cpufreq_add_update_util_hook,
// cpufreq_update_util and sugov_get_util are adapted from those files. One hook
// serves all CPUs.

//! What a cpufreq governor gets from the scheduler: when to look at a CPU
//! ([`set_update_hook`], Linux `cpufreq_update_util`) and how much performance
//! the CPU needs ([`cpu_need`], Linux `sugov_get_util`).
//!
//! The governors are in `narf_power::cpufreq_policy`. Without one that follows
//! the load every place that would call the hook does one relaxed load.

use core::sync::atomic::{AtomicUsize, Ordering};

use crate::affinity::CpuId;

#[cfg(feature = "kernel-test")]
mod tests;

/// Who follows the load. 0: nobody.
static UPDATE_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Have `f` called for a CPU whose utilisation may have changed: in its tick, as
/// a task is put into its queue, and as another task comes to run on it (Linux
/// `cpufreq_add_update_util_hook`). `None` ends that.
///
/// `f` runs in any context, also in hard interrupt context and under locks of the
/// scheduler, and for any CPU, not only the one that it runs on. It may not wake a
/// task, allocate, or take a lock under which one of those happens.
pub fn set_update_hook(f: Option<fn(CpuId)>) {
    UPDATE_HOOK.store(f.map_or(0, |f| f as usize), Ordering::Release);
    // What the queues count for it.
    crate::energy::rebuild();
}

/// Whether somebody follows the load.
#[inline]
pub(crate) fn used() -> bool {
    UPDATE_HOOK.load(Ordering::Relaxed) != 0
}

/// Linux `cpufreq_update_util`: the utilisation of `cpu` may have changed.
#[inline]
pub(crate) fn update(cpu: usize) {
    if used() {
        call_hook(cpu);
    }
}

#[cold]
#[inline(never)]
fn call_hook(cpu: usize) {
    let hook = UPDATE_HOOK.load(Ordering::Acquire);
    if hook == 0 {
        return;
    }
    // SAFETY: the only value but 0 is a function of this type, from
    // `set_update_hook`.
    let f = unsafe { core::mem::transmute::<usize, fn(CpuId)>(hook) };
    f(CpuId(cpu as u32));
}

/// How much performance a CPU needs, in its own capacity (`struct sugov_cpu`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CpuNeed {
    /// What it should get (`sg_cpu->util`).
    pub perf: u64,
    /// What it needs at least (`bw_min`).
    pub min: u64,
}

/// Linux `sugov_get_util`: how much performance `cpu` needs, by its load, its
/// deadline tasks and the clamps of its tasks, and no less than `boost`. All in
/// units of the CPU's capacity.
///
/// `target` is what the scheduling policy asks for in place of the load
/// (`scx_cpuperf_target` while `scx_switched_all`), if it asks for anything.
#[inline(never)]
pub fn cpu_need(cpu: usize, target: Option<u64>, boost: u64) -> CpuNeed {
    use crate::energy::{cpu_use, effective_perf, effective_util, performance_hints};
    let scale = u64::from(crate::cpu_capacity::cpu_capacity(cpu as u32));
    let used = cpu_use(cpu, narf_time::now_cycles());
    let fair = target.unwrap_or_else(|| {
        // `cpu_util_cfs_boost`: a CPU for which tasks wait is short of time.
        let usage = &used.usage;
        usage
            .util
            .max(usage.runnable)
            .max(usage.estimate)
            .min(scale)
    });
    let util = effective_util(fair, &used.usage, scale).max(boost);
    let (min, max) = performance_hints(&used, scale, crate::uclamp::used());
    CpuNeed {
        perf: effective_perf(util, min, max),
        min,
    }
}

/// Linux `cpu_bw_dl`: what the deadline tasks of `cpu` are promised.
pub fn deadline_bandwidth(cpu: usize) -> u64 {
    u64::from(crate::deadline::running_bandwidth(cpu))
}
