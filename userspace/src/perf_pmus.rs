// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - kernel/events/core.c (GPL-2.0)
//   Derived work from Linux v7.3
// Modified for NARF, 2026-12-24. How an event finds the PMU that its type
// names (perf_init_event, perf_try_init_event) is adapted from that file.

//! The PMUs that register with [`narf_lib::perf_pmu`], and the events that
//! `perf_event_open` finds one of them for.

use narf_lib::perf_pmu::{self, Pmu, PmuCaps, PmuContext, PmuDescription};

use super::sched::FlexibleSchedIn;
use super::*;

#[cfg(target_arch = "x86_64")]
#[path = "perf_pmus_x86.rs"]
mod x86;
#[cfg(target_arch = "x86_64")]
pub(super) use x86::{check_group, check_period, forward_precise, init_event, ExtraEvent};

/// The type of a registered PMU, 0 before it registers.
struct PmuType(AtomicU32);

impl PmuType {
    const fn new() -> Self {
        Self(AtomicU32::new(0))
    }

    fn is(&self, type_: u32) -> bool {
        type_ != 0 && self.0.load(Ordering::Acquire) == type_
    }

    /// `perf_pmu_register`.
    fn register(&self, description: PmuDescription) -> Arc<Pmu> {
        let pmu = perf_pmu::register(description);
        self.0.store(pmu.type_id(), Ordering::Release);
        narf_filesystem::publish_perf_pmu(&pmu);
        pmu
    }
}

/// `perf_cpu_clock`.
static CPU_CLOCK: PmuType = PmuType::new();
/// `perf_task_clock`.
static TASK_CLOCK: PmuType = PmuType::new();

/// `perf_event_init` and the `device_initcall`s of the PMU drivers: register
/// every PMU that this machine has besides those of its CPUs. Once, when all
/// CPUs are up.
pub fn register_perf_pmus() {
    for (pmu, name) in [(&CPU_CLOCK, "cpu_clock"), (&TASK_CLOCK, "task_clock")] {
        let _ = pmu.register(PmuDescription {
            name: name.into(),
            context: PmuContext::Software,
            caps: PmuCaps::default(),
            attrs: Vec::new(),
            groups: &[],
            cpumask: None,
        });
    }
    #[cfg(target_arch = "x86_64")]
    x86::register_pmus();
}

/// `cpu_clock_event_init`, `task_clock_event_init`: an event of the PMU
/// `cpu_clock` or `task_clock` is the software event of that name, and there
/// is no other of theirs (`ENOENT`).
pub(super) fn resolve_clock(attr: &mut PerfEventAttr) -> Result<(), i64> {
    for (pmu, config) in [
        (&CPU_CLOCK, PERF_COUNT_SW_CPU_CLOCK),
        (&TASK_CLOCK, PERF_COUNT_SW_TASK_CLOCK),
    ] {
        if pmu.is(attr.type_) {
            if attr.config != config {
                return Err(ENOENT);
            }
            attr.type_ = PERF_TYPE_SOFTWARE;
        }
    }
    Ok(())
}

/// Whether `perf_init_event` finds a PMU for `attr.type`: one of the fixed
/// types, `kprobe` and `uprobe`, a core PMU of a hybrid part, or one that is
/// registered. An event of any other type is `ENOENT`.
pub(super) fn type_exists(type_: u32) -> bool {
    #[cfg(target_arch = "x86_64")]
    if narf_arch::x86_64::pmu_hybrid::topology()
        .pmu_by_type(type_)
        .is_some()
    {
        return true;
    }
    type_ < perf_pmu::PERF_TYPE_MAX
        || perf_pmu::PROBE_TYPES.contains(&type_)
        || perf_pmu::find(type_).is_some()
}

/// The walk of a context's flexible groups, of each PMU for itself
/// (`struct perf_event_pmu_context`): a PMU without a free counter does not keep
/// the groups of another waiting.
pub(super) struct FlexiblePmus {
    /// By the type of the PMU, `None` for the CPU's own. More PMUs than fit
    /// share the last.
    merges: [Option<(Option<u32>, FlexibleSchedIn)>; 16],
}

impl FlexiblePmus {
    pub(super) const fn new() -> Self {
        Self { merges: [None; 16] }
    }

    /// The walk of the PMU `type_`.
    pub(super) fn of(&mut self, type_: Option<u32>) -> &mut FlexibleSchedIn {
        let last = self.merges.len() - 1;
        let at = (self.merges.iter())
            .position(|merge| merge.is_none_or(|(known, _)| known == type_))
            .unwrap_or(last);
        &mut self.merges[at]
            .get_or_insert((type_, FlexibleSchedIn::new()))
            .1
    }

    /// Whether some group of some PMU waits for its turn.
    pub(super) fn rotate_necessary(&self) -> bool {
        (self.merges.iter().flatten()).any(|(_, merge)| merge.rotate_necessary)
    }
}

/// `pmu->hrtimer_interval_ms` of the core PMU of `cpu`, in ns.
pub(super) fn mux_interval_ns(cpu: usize) -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        use narf_arch::x86_64::pmu_hybrid::{topology, CorePmu};
        // Most machines have only CPUs of one type, and need no look at the
        // others.
        if u32::try_from(cpu)
            .is_ok_and(|cpu| narf_lib::percpu::cpu_type(cpu) == narf_lib::percpu::CpuType::Atom)
            && topology().pmu_of_cpu(cpu) == Some(CorePmu::Atom)
        {
            return perf_pmu::ATOM_MUX_INTERVAL.ns();
        }
    }
    let _ = cpu;
    perf_pmu::CORE_MUX_INTERVAL.ns()
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// pmu_groups_sched_in: `can_add_hw` is of each PMU for itself.
    fn smoke_perf_flexible_groups_by_pmu() -> TestResult {
        let mut merges = FlexiblePmus::new();
        if !merges.of(None).visit(|| true)
            || merges.of(None).visit(|| false)
            || merges.of(None).visit(|| true)
        {
            return TestResult::Fail("a PMU that is full takes another group");
        }
        if !merges.of(Some(20)).visit(|| true) || !merges.rotate_necessary() {
            return TestResult::Fail("a full PMU keeps another one's groups waiting");
        }
        // More PMUs than there is room for still get a walk.
        for type_ in 0..64 {
            let _ = merges.of(Some(100 + type_)).visit(|| true);
        }
        if merges.of(None).visit(|| true) {
            return TestResult::Fail("a full PMU was forgotten");
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/perf_pmus", smoke_perf_flexible_groups_by_pmu);

    /// The clocks' own PMUs take their one event and no other.
    fn smoke_perf_clock_pmus() -> TestResult {
        register_perf_pmus();
        for (pmu, config, other) in [
            (
                &CPU_CLOCK,
                PERF_COUNT_SW_CPU_CLOCK,
                PERF_COUNT_SW_TASK_CLOCK,
            ),
            (
                &TASK_CLOCK,
                PERF_COUNT_SW_TASK_CLOCK,
                PERF_COUNT_SW_CPU_CLOCK,
            ),
        ] {
            let type_ = pmu.0.load(Ordering::Acquire);
            let mut attr = PerfEventAttr {
                type_,
                config,
                ..PerfEventAttr::default()
            };
            if !type_exists(type_)
                || resolve_clock(&mut attr).is_err()
                || attr.type_ != PERF_TYPE_SOFTWARE
                || attr.config != config
            {
                return TestResult::Fail("a clock PMU did not take its event");
            }
            let mut attr = PerfEventAttr {
                type_,
                config: other,
                ..PerfEventAttr::default()
            };
            if resolve_clock(&mut attr) != Err(ENOENT) {
                return TestResult::Fail("a clock PMU took another event");
            }
        }
        let mut hardware = PerfEventAttr::default();
        if resolve_clock(&mut hardware).is_err() || hardware.type_ != PERF_TYPE_HARDWARE {
            return TestResult::Fail("an event of another PMU was changed");
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/perf_pmus", smoke_perf_clock_pmus);

    /// idr_find(&pmu_idr, type): the fixed types and the registered ones.
    fn smoke_perf_unknown_pmu_type() -> TestResult {
        if (0..perf_pmu::PERF_TYPE_MAX).any(|type_| !type_exists(type_)) {
            return TestResult::Fail("a fixed PMU type is unknown");
        }
        if type_exists(9999) || type_exists(u32::MAX) {
            return TestResult::Fail("a type that no PMU has was found");
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/perf_pmus", smoke_perf_unknown_pmu_type);
}
