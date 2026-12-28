// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smokes for what a governor gets: when it is called, and how much performance a
//! CPU needs.

use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::percpu::{current_cpu, MAX_CPUS};

/// How often [`count`] was called for this CPU.
static CALLS: AtomicUsize = AtomicUsize::new(0);
static WATCHED: AtomicUsize = AtomicUsize::new(usize::MAX);

fn count(cpu: CpuId) {
    if cpu.0 as usize == WATCHED.load(Ordering::Relaxed) {
        CALLS.fetch_add(1, Ordering::Relaxed);
    }
}

/// Without a governor again, whatever happened.
struct Restore;

impl Drop for Restore {
    fn drop(&mut self) {
        set_update_hook(None);
        WATCHED.store(usize::MAX, Ordering::Relaxed);
    }
}

/// `cpufreq_add_update_util_hook`: the governor is called in the tick and as a task
/// is put into the queue. A machine without one counts nothing for it.
fn smoke_sched_cpufreq_hook() -> TestResult {
    if used() {
        return TestResult::Skip("a governor of this machine follows the load");
    }
    if crate::energy::counts_tasks() != crate::energy::enabled() {
        return TestResult::Fail("tasks are counted for a governor that is not there");
    }
    let _restore = Restore;
    let this = current_cpu();
    let grew = |what: &dyn Fn()| {
        let before = CALLS.load(Ordering::Relaxed);
        what();
        CALLS.load(Ordering::Relaxed) != before
    };
    let enqueue = || {
        let spec = crate::TaskSpec {
            affinity: crate::Affinity::pinned(CpuId(this as u32)),
            ..crate::TaskSpec::kernel_any()
        };
        crate::spawn_with_spec(async {}, spec);
    };
    WATCHED.store(this, Ordering::Relaxed);
    if grew(&crate::cputime::load_tick) || grew(&enqueue) {
        return TestResult::Fail("a hook that is not set is called");
    }
    set_update_hook(Some(count));
    if !crate::energy::counts_tasks() {
        return TestResult::Fail("the governor does not see the tasks that can run");
    }
    if !grew(&crate::cputime::load_tick) {
        return TestResult::Fail("the tick does not call the governor");
    }
    if !grew(&enqueue) {
        return TestResult::Fail("an enqueue does not call the governor");
    }
    set_update_hook(None);
    if grew(&crate::cputime::load_tick) || crate::energy::counts_tasks() != crate::energy::enabled()
    {
        return TestResult::Fail("the governor is not gone");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/cpufreq", smoke_sched_cpufreq_hook);

/// `sugov_get_util` and `sugov_effective_cpu_perf` for a CPU that no machine has, so
/// that only what is asked for counts.
fn smoke_sched_cpufreq_need_as_linux() -> TestResult {
    let cpu = MAX_CPUS - 1;
    let need = |target, boost| cpu_need(cpu, target, boost);
    // (what the policy asks for, boost) -> what the CPU should get: a quarter more,
    // up to what it has.
    let cases = [
        (None, 0, 0),
        (Some(400), 0, 500),
        (Some(819), 0, 1023),
        (Some(820), 0, 1024),
        (Some(1024), 0, 1024),
        (Some(400), 600, 750),
        (Some(400), 200, 500),
        (None, 128, 160),
    ];
    for (target, boost, perf) in cases {
        if need(target, boost) != (CpuNeed { perf, min: 0 }) {
            return TestResult::Fail("a CPU gets another performance than in Linux");
        }
    }
    if deadline_bandwidth(cpu) != 0 {
        return TestResult::Fail("a CPU without tasks has promised something");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/cpufreq", smoke_sched_cpufreq_need_as_linux);
