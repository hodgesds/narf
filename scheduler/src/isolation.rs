// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! CPUs isolated from load balancing: those of `isolated` cpuset
//! partitions.
//!
//! Linux gives each CPU of an isolated partition a null scheduling domain
//! (`partition_sched_domains` with `isolated_cpus` left out), so the load
//! balancer neither pulls work onto it nor takes work off it; tasks get
//! there only by their affinity. Here that means the idle steal, the idle
//! puller kicks, active balance and realtime pull all leave these CPUs out,
//! as thief and as victim, and fork and exec placement neither picks them nor
//! moves a task away from one. Placement by affinity is unchanged: a task whose
//! cpuset is the partition still runs on its CPUs.
//!
//! Kernel tasks that may run anywhere, the workers of unbound workqueues among
//! them, stay on the other CPUs (Linux `housekeeping_cpumask(HK_TYPE_DOMAIN)`):
//! a change of the set moves them. Those bound to a CPU keep it.
//!
//! The cpuset controller publishes the set ([`set_isolated_cpus`]);
//! `cpuset.cpus.isolated` reads it back.

use core::sync::atomic::{AtomicBool, Ordering};

use narf_lib::cpumask::{AtomicCpuMask, CpuMask};

use crate::affinity::CpuSet;

static ISOLATED: AtomicCpuMask = AtomicCpuMask::new();
/// Whether any CPU is isolated: the balance paths' one load when none is.
static ANY: AtomicBool = AtomicBool::new(false);

/// Replace the isolated set (`isolated_cpus`), and move the unbound kernel
/// tasks off its CPUs or back (`housekeeping_update`).
pub fn set_isolated_cpus(mask: &CpuMask) {
    let changed = isolated_cpus() != *mask;
    for cpu in 0..narf_lib::percpu::MAX_CPUS {
        ISOLATED.assign(cpu, mask.contains(cpu), Ordering::Release);
    }
    ANY.store(!mask.is_empty(), Ordering::Release);
    if changed {
        crate::energy::cpus_changed();
        crate::update_unbound_kernel_tasks();
    }
}

/// Linux `housekeeping_cpumask(HK_TYPE_DOMAIN)`: the CPUs for kernel tasks
/// that are bound to none. All of them when no other is online.
pub(crate) fn housekeeping_cpus() -> CpuSet {
    let isolated = isolated_cpus();
    if isolated.is_empty() {
        return CpuSet::ALL;
    }
    let rest = CpuSet::from_mask(CpuMask::FULL.and_not(&isolated));
    if rest.intersection(crate::online_cpu_set()).is_empty() {
        CpuSet::ALL
    } else {
        rest
    }
}

/// The CPUs isolated from load balancing.
pub fn isolated_cpus() -> CpuMask {
    if ANY.load(Ordering::Acquire) {
        ISOLATED.load(Ordering::Acquire)
    } else {
        CpuMask::EMPTY
    }
}

/// Whether `cpu` is isolated from load balancing.
#[inline]
pub fn is_isolated(cpu: usize) -> bool {
    ANY.load(Ordering::Acquire) && ISOLATED.contains(cpu, Ordering::Acquire)
}

/// `mask` without the isolated CPUs: the CPUs a balance pass may use.
#[inline]
pub(crate) fn balanced(mask: CpuMask) -> CpuMask {
    if ANY.load(Ordering::Acquire) {
        mask.and_not(&ISOLATED.load(Ordering::Acquire))
    } else {
        mask
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_lib::cpumask::CpuMask;

    use super::{is_isolated, isolated_cpus, set_isolated_cpus};
    use crate::affinity::{CpuId, CpuSet};
    use crate::{Priority, SchedClass};

    /// An isolated CPU takes no part in balancing: it steals nothing and
    /// pulls no realtime task, and fork placement passes it over unless the
    /// task may run nowhere else.
    fn smoke_isolated_cpu_leaves_balancing() -> TestResult {
        let online = crate::online_cpu_set().mask();
        let Some(cpu) = online.last().filter(|_| online.count() >= 2) else {
            return TestResult::Skip("needs two online CPUs");
        };
        set_isolated_cpus(&CpuMask::single(cpu));
        let result = (|| {
            if !is_isolated(cpu) || isolated_cpus() != CpuMask::single(cpu) {
                return TestResult::Fail("the isolated set did not read back");
            }
            if crate::try_steal_one(cpu) {
                return TestResult::Fail("an isolated CPU stole a task");
            }
            if crate::rt_pull_victim(cpu, SchedClass::Default, Priority::default()).is_some() {
                return TestResult::Fail("an isolated CPU pulled a realtime task");
            }
            for _ in 0..16 {
                if crate::select_fork_cpu(CpuSet::from_mask(online), CpuId(cpu as u32))
                    == Some(CpuId(cpu as u32))
                {
                    return TestResult::Fail("fork placement chose an isolated CPU");
                }
            }
            let only = CpuSet::from_mask(CpuMask::single(cpu));
            if crate::select_fork_cpu(only, CpuId(0)) != Some(CpuId(cpu as u32)) {
                return TestResult::Fail("a task confined to an isolated CPU was not placed there");
            }
            TestResult::Pass
        })();
        set_isolated_cpus(&CpuMask::EMPTY);
        if is_isolated(cpu) || !isolated_cpus().is_empty() {
            return TestResult::Fail("clearing the isolated set left a CPU isolated");
        }
        result
    }
    kernel_test_in!("scheduler/isolation", smoke_isolated_cpu_leaves_balancing);

    /// `kthreads_update_housekeeping` and
    /// `workqueue_unbound_housekeeping_update`: kernel tasks that may run
    /// anywhere, workers among them, leave a CPU when it becomes isolated and
    /// start elsewhere; those bound to it stay. The bound ones and the workers
    /// refuse a new affinity from user space (`PF_NO_SETAFFINITY`).
    fn smoke_isolated_cpu_sheds_unbound_kernel_tasks() -> TestResult {
        use crate::{Affinity, TaskSpec};

        let online = crate::online_cpu_set().mask();
        let Some(cpu) = online.last().filter(|_| online.count() >= 2) else {
            return TestResult::Skip("needs two online CPUs");
        };
        let isolated = CpuId(cpu as u32);
        crate::__reset_queues_for_test();
        let spawn = |affinity| {
            crate::spawn_with_spec(
                core::future::pending::<()>(),
                TaskSpec {
                    affinity,
                    ..TaskSpec::kernel_any()
                },
            )
        };
        let before = spawn(Affinity::any());
        let worker = crate::spawn_worker(core::future::pending::<()>(), TaskSpec::kernel_any());
        let bound = spawn(Affinity::pinned(isolated));
        set_isolated_cpus(&CpuMask::single(cpu));
        // A wish for the isolated CPU counts for nothing either.
        let during = spawn(Affinity {
            allowed: CpuSet::ALL,
            preferred: Some(isolated),
        });
        let rest = Some(CpuSet::from_mask(CpuMask::FULL.without(cpu)));
        let masks = [before, during, worker, bound].map(crate::task_affinity);
        let fixed = [before, during, worker, bound].map(crate::task_affinity_is_bound);
        set_isolated_cpus(&CpuMask::EMPTY);
        let after = [before, during, worker, bound].map(crate::task_affinity);
        // The kernel itself may move a bound task (an interrupt thread).
        let moved = crate::set_task_affinity(bound, CpuSet::single(CpuId(0))).is_ok()
            && crate::task_affinity(bound) == Some(CpuSet::single(CpuId(0)));
        crate::__reset_queues_for_test();

        if masks != [rest, rest, rest, Some(CpuSet::single(isolated))] {
            return TestResult::Fail("isolating a CPU left an unbound kernel task on it");
        }
        if fixed != [false, false, true, true] {
            return TestResult::Fail("only workers and bound kernel tasks have a fixed affinity");
        }
        let all = Some(CpuSet::ALL);
        if after != [all, all, all, Some(CpuSet::single(isolated))] {
            return TestResult::Fail("unbound kernel tasks did not get the CPU back");
        }
        if !moved {
            return TestResult::Fail("the kernel could not move a bound task");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/isolation",
        smoke_isolated_cpu_sheds_unbound_kernel_tasks
    );

    /// Kernel tasks spawned on an isolated CPU are spread over the others, not
    /// all put on the lowest one.
    fn smoke_isolated_cpu_spreads_the_kernel_tasks_it_spawns() -> TestResult {
        use core::sync::atomic::Ordering;

        use crate::policy::{cpu_state, CpuState, __test_set_cpu_state};
        use crate::{Affinity, TaskSpec};

        let me = narf_lib::percpu::current_cpu();
        crate::__reset_queues_for_test();
        // Without real other CPUs, pretend that there are two.
        let fake = !narf_lib::smp::any_ap_ever_online();
        let states = [1, 2].map(|cpu| cpu_state(CpuId(cpu)));
        if fake {
            for cpu in [1, 2] {
                narf_lib::smp::__test_fake_online(cpu);
                __test_set_cpu_state(CpuId(cpu), CpuState::Active);
            }
        }
        let others = crate::schedulable_cpu_bits(CpuSet::ALL).without(me);
        let stealing = crate::STEAL_ENABLED.swap(true, Ordering::AcqRel);
        set_isolated_cpus(&CpuMask::single(me));
        // What registration leaves of `TaskSpec::kernel_any`.
        let spec = TaskSpec {
            affinity: Affinity {
                allowed: CpuSet::from_mask(CpuMask::FULL.without(me)),
                preferred: None,
            },
            ..TaskSpec::kernel_any()
        };
        let mut chosen = CpuMask::EMPTY;
        if others.count() >= 2 {
            for _ in 0..others.count() {
                chosen.set(crate::target_cpu(&spec));
            }
        }
        set_isolated_cpus(&CpuMask::EMPTY);
        crate::STEAL_ENABLED.store(stealing, Ordering::Release);
        if fake {
            for (cpu, state) in [1, 2].into_iter().zip(states) {
                narf_lib::smp::mark_offline(cpu);
                __test_set_cpu_state(CpuId(cpu), state);
            }
        }
        crate::__reset_queues_for_test();

        if others.count() < 2 {
            return TestResult::Skip("needs two CPUs besides the isolated one");
        }
        if chosen.contains(me) {
            return TestResult::Fail("a kernel task started on an isolated CPU");
        }
        if chosen.count() < 2 {
            return TestResult::Fail("an isolated CPU put all its kernel tasks on one other CPU");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/isolation",
        smoke_isolated_cpu_spreads_the_kernel_tasks_it_spawns
    );
}
