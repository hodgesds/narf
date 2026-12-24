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
//! The cpuset controller publishes the set ([`set_isolated_cpus`]);
//! `cpuset.cpus.isolated` reads it back.

use core::sync::atomic::{AtomicBool, Ordering};

use narf_lib::cpumask::{AtomicCpuMask, CpuMask};

static ISOLATED: AtomicCpuMask = AtomicCpuMask::new();
/// Whether any CPU is isolated: the balance paths' one load when none is.
static ANY: AtomicBool = AtomicBool::new(false);

/// Replace the isolated set (`isolated_cpus`).
pub fn set_isolated_cpus(mask: &CpuMask) {
    for cpu in 0..narf_lib::percpu::MAX_CPUS {
        ISOLATED.assign(cpu, mask.contains(cpu), Ordering::Release);
    }
    ANY.store(!mask.is_empty(), Ordering::Release);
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
}
