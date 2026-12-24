// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - kernel/events/core.c (GPL-2.0)
// - arch/x86/events/amd/uncore.c (GPL-2.0-only)
//   Derived work from Linux v7.3
// Modified for NARF, 2026-12-24. That one online CPU counts for all that share
// a PMU, and which one, is adapted from perf_event_setup_cpumask and
// amd_uncore_ctx_init; the domains come from NARF's CPU topology.

//! Which CPUs share a PMU (`enum perf_pmu_scope`), and which of them counts for
//! the others.

use narf_arch::x86_64::cache_topology::{
    cpu_amd_die_node, cpu_caches, cpu_cluster_id, cpu_core_id, CacheKind, CpuCache,
};
use narf_arch::x86_64::topology::{discover, LevelKind};
use narf_lib::cpumask::CpuMask;
use narf_lib::sync::OnceLock;

/// What a PMU is one of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Scope {
    /// `PERF_PMU_SCOPE_CORE`
    Core,
    /// `PERF_PMU_SCOPE_CLUSTER`
    Cluster,
    /// `PERF_PMU_SCOPE_DIE`
    Die,
    /// `PERF_PMU_SCOPE_PKG`
    Package,
    /// `per_cpu_llc_id`
    LastCache,
    /// `topology_amd_node_id`
    AmdNode,
}

/// Where the numbers of a die and of a package begin in an APIC ID.
struct Shifts {
    die: u32,
    package: u32,
}

/// `topo_set_ids`. A CPU that does not say has one package.
fn shifts() -> &'static Shifts {
    static SHIFTS: OnceLock<Shifts> = OnceLock::new();
    SHIFTS.get_or_init(|| {
        let layout = discover();
        let last = |below: fn(LevelKind) -> bool| {
            (layout.levels.iter().flatten())
                .filter(|level| below(level.kind))
                .map(|level| u32::from(level.apic_shift))
                .next_back()
        };
        let package = last(|_| true).unwrap_or(31);
        let die = last(|kind| {
            matches!(
                kind,
                LevelKind::Smt | LevelKind::Core | LevelKind::Module | LevelKind::Tile
            )
        });
        Shifts {
            die: die.unwrap_or(package),
            package,
        }
    })
}

/// The last cache of `cpu` that has data in it.
fn last_cache(cpu: usize) -> Option<&'static CpuCache> {
    (cpu_caches(cpu).iter())
        .filter(|cache| cache.geometry.kind != CacheKind::Instruction)
        .max_by_key(|cache| cache.geometry.level)
}

impl Scope {
    /// Whether the CPUs `a` and `b` share a PMU of this scope.
    pub(super) fn shared(self, a: usize, b: usize) -> bool {
        let apic = |cpu: usize| narf_interrupts::apic_id_of_cpu(cpu).unwrap_or(0);
        let same_package = || apic(a) >> shifts().package == apic(b) >> shifts().package;
        let same = |a: Option<u32>, b: Option<u32>| a.is_some() && a == b;
        a == b
            || match self {
                Self::Core => same(cpu_core_id(a), cpu_core_id(b)),
                Self::Cluster => same(cpu_cluster_id(a), cpu_cluster_id(b)),
                Self::Die => apic(a) >> shifts().die == apic(b) >> shifts().die,
                Self::Package => same_package(),
                Self::LastCache => match (last_cache(a), last_cache(b)) {
                    (Some(a), Some(b)) => a.shares_with(b),
                    _ => same_package(),
                },
                Self::AmdNode => match (cpu_amd_die_node(a), cpu_amd_die_node(b)) {
                    (Some(a), Some(b)) => a == b,
                    _ => same_package(),
                },
            }
    }

    /// The online CPU that counts for `cpu`: the first that shares the PMU.
    pub(super) fn counting_cpu(self, cpu: usize) -> usize {
        first_sharing(
            cpu,
            |other| narf_lib::smp::is_online(other as u32),
            |other| self.shared(cpu, other),
        )
    }

    /// A number for the PMU that `cpu` shares, the same whatever CPUs are
    /// online: its first CPU.
    pub(super) fn instance(self, cpu: usize) -> usize {
        first_sharing(cpu, |_| true, |other| self.shared(cpu, other))
    }

    /// The CPUs whose number is that of a PMU ([`Self::instance`]).
    pub(super) fn instances(self) -> impl Iterator<Item = usize> {
        (0..narf_lib::smp::cpu_id_bound()).filter(move |&cpu| self.instance(cpu) == cpu)
    }

    /// The CPUs that count (`perf_scope_cpumask`).
    pub(super) fn cpumask(self) -> CpuMask {
        let mut mask = CpuMask::EMPTY;
        for cpu in narf_lib::smp::online_bitmap().iter() {
            if self.counting_cpu(cpu) == cpu {
                mask.set(cpu);
            }
        }
        mask
    }
}

/// The first CPU up to `cpu` that is `there` and `shares` the PMU of `cpu`,
/// which itself always does.
fn first_sharing(
    cpu: usize,
    there: impl Fn(usize) -> bool,
    shares: impl Fn(usize) -> bool,
) -> usize {
    (0..cpu)
        .find(|&other| there(other) && shares(other))
        .unwrap_or(cpu)
}

/// `topology_max_dies_per_package() > 1`.
pub(super) fn several_dies() -> bool {
    shifts().die != shifts().package
        && (1..narf_lib::smp::cpu_id_bound())
            .any(|cpu| Scope::Package.shared(0, cpu) && !Scope::Die.shared(0, cpu))
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_perf_pmu_scopes() -> TestResult {
        // CPUs 0 to 3 and 4 to 7 share, 0 and 4 are off.
        let shares = |cpu: usize| move |other: usize| other / 4 == cpu / 4;
        let there = |cpu: usize| cpu % 4 != 0;
        if first_sharing(3, there, shares(3)) != 1
            || first_sharing(6, there, shares(6)) != 5
            || first_sharing(6, |_| true, shares(6)) != 4
            || first_sharing(0, there, shares(0)) != 0
        {
            return TestResult::Fail("the CPU that counts for the others");
        }
        // Every online CPU has one that counts for it, whatever the machine.
        for scope in [
            Scope::Core,
            Scope::Cluster,
            Scope::Die,
            Scope::Package,
            Scope::LastCache,
            Scope::AmdNode,
        ] {
            let mask = scope.cpumask();
            for cpu in narf_lib::smp::online_bitmap().iter() {
                let counting = scope.counting_cpu(cpu);
                if !mask.contains(counting)
                    || !scope.shared(cpu, counting)
                    || scope.instance(cpu) > counting
                {
                    return TestResult::Fail("a CPU without one that counts for it");
                }
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/perf_pmus", smoke_perf_pmu_scopes);
}
