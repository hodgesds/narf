// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Core-PMU identity on hybrid Intel parts (Linux arch/x86/events/core.c
//! `init_hw_perf_events` hybrid registration and intel/core.c
//! `intel_pmu_init_hybrid` / `init_hybrid_pmu`).
//!
//! A non-hybrid part registers one core PMU, `cpu`, as `PERF_TYPE_RAW`
//! (4). A hybrid part (Alder Lake and later) registers `cpu_core` as
//! `PERF_TYPE_RAW` and `cpu_atom` with a dynamic type, each covering only
//! the CPUs of its core type (`hybrid_pmu->supported_cpus`), and both with
//! `PERF_PMU_CAP_EXTENDED_HW_TYPE`: a `PERF_TYPE_HARDWARE` or
//! `PERF_TYPE_HW_CACHE` config carries the target PMU type in bits 63:32
//! (`perf_init_event`).
//!
//! This module is the contract the sysfs export (`filesystem`), the
//! hardware counter layer (`pmu`) and the perf_event core (`userspace`)
//! share: which core PMUs exist, their names, types and CPUs, how an
//! attr's type/config selects one, and the resolved form of an event.
//! The topology is a pure function of the per-CPU core types so it can
//! be tested without hybrid hardware.

use narf_lib::percpu::{CpuType, MAX_CPUS};

/// `PERF_TYPE_HARDWARE`.
pub const PERF_TYPE_HARDWARE: u32 = 0;
/// `PERF_TYPE_HW_CACHE`.
pub const PERF_TYPE_HW_CACHE: u32 = 3;
/// `PERF_TYPE_RAW`: the type of `cpu` (non-hybrid) and of `cpu_core`.
pub const PERF_TYPE_RAW: u32 = 4;
/// `PERF_TYPE_MAX`: the first dynamically allocated PMU type.
pub const PERF_TYPE_MAX: u32 = 6;
/// The dynamic type NARF gives `cpu_atom`. Linux allocates it from the
/// PMU idr in registration order (>= `PERF_TYPE_MAX`); perf reads it from
/// sysfs, so only uniqueness matters. 6 and 7 are left for the next
/// dynamic PMUs NARF already reserves (breakpoint is 5).
pub const PERF_TYPE_CPU_ATOM: u32 = 8;
/// `PERF_HW_EVENT_MASK`: the config bits of a legacy hardware or cache
/// event below the extended type.
pub const PERF_HW_EVENT_MASK: u64 = 0xffff_ffff;
/// `PERF_PMU_TYPE_SHIFT`.
pub const PERF_PMU_TYPE_SHIFT: u32 = 32;

/// A core PMU.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum CorePmu {
    /// The single core PMU of a non-hybrid part.
    Cpu,
    /// The P-core PMU of a hybrid part (Golden Cove / Raptor Cove).
    Core,
    /// The E-core PMU of a hybrid part (Gracemont / Crestmont).
    Atom,
}

impl CorePmu {
    /// The sysfs name under /sys/bus/event_source/devices.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Cpu => "cpu",
            Self::Core => "cpu_core",
            Self::Atom => "cpu_atom",
        }
    }

    /// The perf_event_attr type of this PMU.
    pub const fn type_id(self) -> u32 {
        match self {
            Self::Cpu | Self::Core => PERF_TYPE_RAW,
            Self::Atom => PERF_TYPE_CPU_ATOM,
        }
    }
}

/// The core PMUs of a hybrid part, in sysfs registration order.
const HYBRID_PMUS: [CorePmu; 2] = [CorePmu::Core, CorePmu::Atom];
/// The core PMU of a non-hybrid part.
const PLAIN_PMUS: [CorePmu; 1] = [CorePmu::Cpu];

/// Which core PMUs exist and which CPU belongs to which.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Topology {
    /// `true` when both a P-core and an E-core are present.
    pub hybrid: bool,
    /// Logical CPUs described (`cpu_pmu[..cpus]`).
    pub cpus: usize,
    /// Per logical CPU (index = logical id), its core PMU.
    pub cpu_pmu: [CorePmu; MAX_CPUS],
}

impl Topology {
    /// The core PMUs in sysfs registration order: `cpu_core` then
    /// `cpu_atom` on a hybrid part, otherwise `cpu`.
    pub fn pmus(&self) -> &'static [CorePmu] {
        if self.hybrid {
            &HYBRID_PMUS
        } else {
            &PLAIN_PMUS
        }
    }

    /// The core PMU of logical CPU `cpu`.
    pub fn pmu_of_cpu(&self, cpu: usize) -> Option<CorePmu> {
        self.cpu_pmu[..self.cpus].get(cpu).copied()
    }

    /// The CPUs a core PMU covers (`supported_cpus`).
    pub fn cpus_of(&self, pmu: CorePmu) -> narf_lib::cpumask::CpuMask {
        self.cpu_pmu[..self.cpus]
            .iter()
            .enumerate()
            .filter(|&(_, &owner)| owner == pmu)
            .map(|(cpu, _)| cpu)
            .collect()
    }

    /// The core PMU registered with `type_id`, if any.
    pub fn pmu_by_type(&self, type_id: u32) -> Option<CorePmu> {
        self.pmus()
            .iter()
            .copied()
            .find(|pmu| pmu.type_id() == type_id)
    }

    /// Linux `perf_init_event`: the core PMU and the config a hardware,
    /// cache or raw attr names. For `PERF_TYPE_HARDWARE` and
    /// `PERF_TYPE_HW_CACHE` an extended type in config bits 63:32 selects
    /// the PMU (0 means `PERF_TYPE_RAW`, i.e. `cpu_core` or `cpu`), and the
    /// config is masked to `PERF_HW_EVENT_MASK`; an extended type no core
    /// PMU has is `ENOENT`. A raw attr's type is the PMU type itself.
    /// Other types are not core-PMU events (`None`).
    pub fn route(&self, type_: u32, config: u64) -> Option<Result<(CorePmu, u64), ResolveError>> {
        match type_ {
            PERF_TYPE_HARDWARE | PERF_TYPE_HW_CACHE => {
                let extended = (config >> PERF_PMU_TYPE_SHIFT) as u32;
                let pmu_type = if extended == 0 {
                    PERF_TYPE_RAW
                } else {
                    extended
                };
                Some(
                    self.pmu_by_type(pmu_type)
                        .map(|pmu| (pmu, config & PERF_HW_EVENT_MASK))
                        .ok_or(ResolveError::NoEnt),
                )
            }
            _ => self.pmu_by_type(type_).map(|pmu| Ok((pmu, config))),
        }
    }

    /// Linux `x86_pmu_event_init` / `intel_pmu_filter`: whether an event
    /// of `pmu` may count on `cpu`.
    pub fn counts_on(&self, pmu: CorePmu, cpu: usize) -> bool {
        self.pmu_of_cpu(cpu) == Some(pmu)
    }
}

/// The topology of `types` (index = logical CPU). A part is hybrid only
/// on Intel with at least one P-core and one E-core (`X86_FEATURE_HYBRID_CPU`
/// plus `intel_pmu_init_hybrid`); otherwise every CPU is `cpu`.
pub fn topology_from(types: &[CpuType], intel: bool) -> Topology {
    let types = &types[..types.len().min(MAX_CPUS)];
    let has = |wanted| types.contains(&wanted);
    let hybrid = intel && has(CpuType::Core) && has(CpuType::Atom);
    let mut cpu_pmu = [CorePmu::Cpu; MAX_CPUS];
    for (slot, &ty) in cpu_pmu.iter_mut().zip(types) {
        *slot = match (hybrid, ty) {
            (false, _) => CorePmu::Cpu,
            (true, CpuType::Atom) => CorePmu::Atom,
            // A hybrid CPU whose type was never recorded is treated as the
            // big core, which owns PERF_TYPE_RAW.
            (true, _) => CorePmu::Core,
        };
    }
    Topology {
        hybrid,
        cpus: types.len(),
        cpu_pmu,
    }
}

/// The topology of the running system, from the per-CPU core types
/// recorded at bring-up (`narf_lib::percpu::cpu_type`).
pub fn topology() -> Topology {
    let count = (narf_lib::smp::cpu_count().max(1) as usize).min(MAX_CPUS);
    let mut types = [CpuType::Unknown; MAX_CPUS];
    for (cpu, slot) in types[..count].iter_mut().enumerate() {
        *slot = narf_lib::percpu::cpu_type(cpu as u32);
    }
    let intel = super::microcode::vendor() == super::microcode::Vendor::Intel;
    topology_from(&types[..count], intel)
}

/// Why an attr names no countable event, as Linux reports it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ResolveError {
    /// `-ENOENT`: the PMU does not have this event (a 0 table entry, an
    /// extended type no PMU has, a CPU the PMU does not cover).
    NoEnt,
    /// `-EINVAL`: the event is malformed or invalid on this PMU (a -1
    /// cache table entry, an out-of-range cache config, reserved bits).
    Inval,
    /// `-EOPNOTSUPP`: valid, but not implemented here.
    OpNotSupp,
}

/// Where a resolved event may be counted (Linux `struct event_constraint`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CounterClass {
    /// Any general-purpose counter in `gp_mask` (bit N = PMC N), or the
    /// fixed counter `fixed` when one is given and free.
    Counter { gp_mask: u16, fixed: Option<u8> },
    /// Only fixed counter 3 (TOPDOWN.SLOTS), as the slots group leader.
    Slots,
    /// A PERF_METRICS field (0 retiring, 1 bad-spec, 2 fe-bound,
    /// 3 be-bound, 4 heavy-ops, 5 br-mispredict, 6 fetch-lat,
    /// 7 mem-bound), read through the slots leader.
    Metric(u8),
}

/// A core-PMU event resolved for programming.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct HwEvent {
    /// The PMU whose CPUs count it.
    pub pmu: CorePmu,
    /// IA32_PERFEVTSELx bits: event, umask, edge, inv, cmask (masked to
    /// `X86_RAW_EVENT_MASK`; USR/OS/INT/EN are set by the counter layer).
    pub evtsel: u64,
    /// Linux `extra_regs` value (e.g. `offcore_rsp` for MSR_OFFCORE_RSP_x).
    pub extra: u64,
    /// Where it may be counted.
    pub class: CounterClass,
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn i3_1220p() -> [CpuType; 12] {
        let mut types = [CpuType::Atom; 12];
        types[..4].fill(CpuType::Core);
        types
    }

    fn hybrid_topology_splits_cpus_and_types() -> TestResult {
        let topo = topology_from(&i3_1220p(), true);
        if !topo.hybrid
            || topo.pmus() != [CorePmu::Core, CorePmu::Atom]
            || topo.cpus_of(CorePmu::Core) != narf_lib::cpumask::CpuMask::from_u64(0x00f)
            || topo.cpus_of(CorePmu::Atom) != narf_lib::cpumask::CpuMask::from_u64(0xff0)
            || topo.pmu_by_type(4) != Some(CorePmu::Core)
            || topo.pmu_by_type(PERF_TYPE_CPU_ATOM) != Some(CorePmu::Atom)
            || topo.pmu_by_type(5).is_some()
            || !topo.counts_on(CorePmu::Atom, 7)
            || topo.counts_on(CorePmu::Atom, 1)
        {
            return TestResult::Fail("hybrid cpu_core/cpu_atom split");
        }
        let plain = topology_from(&[CpuType::Unknown; 4], true);
        let amd = topology_from(&i3_1220p(), false);
        if plain.hybrid
            || plain.pmus() != [CorePmu::Cpu]
            || plain.cpus_of(CorePmu::Cpu) != narf_lib::cpumask::CpuMask::from_u64(0xf)
            || amd.hybrid
        {
            return TestResult::Fail("non-hybrid parts have one cpu PMU");
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/x86_64/pmu", hybrid_topology_splits_cpus_and_types);

    /// perf_init_event: the extended type selects the PMU, 0 is
    /// PERF_TYPE_RAW, an unknown one is ENOENT; raw attrs name the PMU type.
    fn extended_type_routes_like_perf_init_event() -> TestResult {
        let topo = topology_from(&i3_1220p(), true);
        let atom = u64::from(PERF_TYPE_CPU_ATOM) << 32;
        let cases = [
            (topo.route(0, 0), Some(Ok((CorePmu::Core, 0)))),
            (topo.route(0, atom | 1), Some(Ok((CorePmu::Atom, 1)))),
            (
                topo.route(3, (4 << 32) | 0x10002),
                Some(Ok((CorePmu::Core, 0x10002))),
            ),
            (topo.route(0, 9 << 32), Some(Err(ResolveError::NoEnt))),
            (
                topo.route(PERF_TYPE_CPU_ATOM, 0x3c),
                Some(Ok((CorePmu::Atom, 0x3c))),
            ),
            (topo.route(4, 0x3c), Some(Ok((CorePmu::Core, 0x3c)))),
            (topo.route(1, 0), None),
        ];
        if cases.iter().any(|(got, want)| got != want) {
            return TestResult::Fail("hybrid type/config routing");
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/x86_64/pmu", extended_type_routes_like_perf_init_event);
}
