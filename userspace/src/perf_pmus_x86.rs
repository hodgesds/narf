// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - arch/x86/events/msr.c (GPL-2.0)
// - kernel/events/core.c (GPL-2.0)
//   Derived work from Linux v7.3
// Modified for NARF, 2026-12-24. The PMUs' names, attributes and event_init
// functions are adapted from the drivers, the checks for every PMU alike from
// the perf core.

//! The PMUs of an x86 machine besides those of its CPUs' cores: which there
//! are, what user space sees of them, and what `perf_event_open` makes of their
//! events. The registers are [`narf_arch::x86_64::pmu_extra`]'s.

use alloc::string::String;
use alloc::vec;

use narf_arch::x86_64::pmu_extra::{self, MsrEvent};
use narf_lib::perf_pmu::{self, Pmu, PmuAttr, PmuCaps, PmuContext, PmuDescription};
use narf_linux_perf_uapi::PERF_ATTR_FLAG_EXCLUDE_HOST;

use super::super::*;

/// The `event_init` of a registered PMU.
#[derive(Clone, Copy, Debug)]
enum Driver {
    Msr,
}

static DRIVERS: IrqSafeSpinLock<Vec<(Arc<Pmu>, Driver)>> = IrqSafeSpinLock::new(Vec::new());

/// `event->pmu` and `event->hw` of an event of a registered PMU.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ExtraEvent {
    /// `pmu->type`.
    pub(crate) type_id: u32,
    pub(crate) context: PmuContext,
    /// `event->cpu`, which the PMU may have changed.
    pub(crate) cpu: i32,
    pub(crate) hw: pmu_extra::ExtraEvent,
}

/// `perf_pmu_register`, and the driver that answers for the PMU.
fn register(driver: Driver, description: PmuDescription) {
    let pmu = perf_pmu::register(description);
    narf_filesystem::publish_perf_pmu(&pmu);
    let mut drivers = DRIVERS.lock();
    if drivers
        .iter()
        .all(|(known, _)| known.type_id() != pmu.type_id())
    {
        drivers.push((pmu, driver));
    }
}

/// The drivers' `device_initcall`s, in the order of
/// `arch/x86/events/Makefile`.
pub(super) fn register_pmus() {
    register_msr();
}

/// `msr_init`.
fn register_msr() {
    let mut attrs = vec![
        PmuAttr::format("event", "config:0-63"),
        PmuAttr::event("tsc", "event=0x00"),
    ];
    for (event, attr) in [
        (MsrEvent::Aperf, PmuAttr::event("aperf", "event=0x01")),
        (MsrEvent::Mperf, PmuAttr::event("mperf", "event=0x02")),
        (MsrEvent::Pperf, PmuAttr::event("pperf", "event=0x03")),
        (MsrEvent::Smi, PmuAttr::event("smi", "event=0x04")),
        (MsrEvent::Ptsc, PmuAttr::event("ptsc", "event=0x05")),
        (MsrEvent::Irperf, PmuAttr::event("irperf", "event=0x06")),
    ] {
        if event.present() {
            attrs.push(attr);
        }
    }
    if MsrEvent::ThermalMargin.present() {
        attrs.extend([
            PmuAttr::event("cpu_thermal_margin", "event=0x07"),
            PmuAttr::event("cpu_thermal_margin.snapshot", "1"),
            PmuAttr::event("cpu_thermal_margin.unit", "C"),
        ]);
    }
    register(
        Driver::Msr,
        PmuDescription {
            name: String::from("msr"),
            context: PmuContext::Software,
            caps: PmuCaps {
                no_interrupt: true,
                no_exclude: true,
            },
            attrs,
            groups: &["events", "format"],
            cpumask: None,
        },
    );
}

/// `event_has_any_exclude_flag`.
const ANY_EXCLUDE: u64 = PERF_ATTR_FLAG_EXCLUDE_USER
    | PERF_ATTR_FLAG_EXCLUDE_KERNEL
    | PERF_ATTR_FLAG_EXCLUDE_HV
    | PERF_ATTR_FLAG_EXCLUDE_IDLE
    | PERF_ATTR_FLAG_EXCLUDE_HOST
    | PERF_ATTR_FLAG_EXCLUDE_GUEST;

/// `perf_try_init_event` and what `perf_event_alloc` and the open check once
/// the PMU is known, for an event of a registered PMU: `None` if the type is
/// not one of theirs. `cpu` is the event's, `cpu_context` whether it is for all
/// that the CPU does and not for a task or a cgroup.
pub(crate) fn init_event(
    attr: &PerfEventAttr,
    cpu: i32,
    cpu_context: bool,
) -> Option<Result<ExtraEvent, i64>> {
    let (pmu, driver) = (DRIVERS.lock().iter())
        .find(|(pmu, _)| pmu.type_id() == attr.type_)
        .cloned()?;
    Some(event_init(driver, attr, cpu).and_then(|(hw, cpu)| {
        check_pmu(pmu.context(), pmu.caps(), attr, cpu_context)?;
        Ok(ExtraEvent {
            type_id: pmu.type_id(),
            context: pmu.context(),
            cpu,
            hw,
        })
    }))
}

/// `pmu->event_init`: what the event counts, and `event->cpu`.
fn event_init(
    driver: Driver,
    attr: &PerfEventAttr,
    cpu: i32,
) -> Result<(pmu_extra::ExtraEvent, i32), i64> {
    match driver {
        Driver::Msr => {
            msr_event_init(attr).map(|event| (pmu_extra::ExtraEvent::Free(event.counter()), cpu))
        }
    }
}

/// `msr_event_init`.
fn msr_event_init(attr: &PerfEventAttr) -> Result<MsrEvent, i64> {
    // "no sampling"
    if attr.sample_period_or_freq != 0 {
        return Err(EINVAL);
    }
    MsrEvent::from_config(attr.config)
        .filter(|event| event.present())
        .ok_or(EINVAL)
}

/// The checks that every PMU's events go through after `event_init`.
fn check_pmu(
    context: PmuContext,
    caps: PmuCaps,
    attr: &PerfEventAttr,
    cpu_context: bool,
) -> Result<(), i64> {
    if caps.no_exclude && attr.flags & ANY_EXCLUDE != 0 {
        return Err(EINVAL);
    }
    // "Disallow uncore-task events. Similarly, disallow uncore-cgroup events".
    if context == PmuContext::Uncore && !cpu_context {
        return Err(EINVAL);
    }
    if caps.no_interrupt && attr.sample_period_or_freq != 0 {
        return Err(EOPNOTSUPP);
    }
    Ok(())
}

impl PerfEventFile {
    /// `event->pmu_ctx->pmu`'s type for an event that has to win a counter, a
    /// core PMU's being `PERF_TYPE_RAW` whatever kind of core. `None` for an
    /// event of a PMU in the software context.
    fn hardware_type(&self) -> Option<u32> {
        match self.extra_event {
            Some(extra) if extra.context == PmuContext::Software => None,
            Some(extra) => Some(extra.type_id),
            None => self.core_event.map(|_| PERF_TYPE_RAW),
        }
    }

    /// [`Self::event_sched_in`] for an event of a registered PMU.
    pub(in crate::perf_event) fn extra_sched_in(
        &self,
        cpu: usize,
        extra: &ExtraEvent,
        now: u64,
    ) -> bool {
        if !self.enabled.load(Ordering::Acquire)
            || !sched::event_filter_match(self.target_cpu, &CpuMask::FULL, cpu)
        {
            return true;
        }
        let mut state = self.sched.lock();
        if state.slots[cpu].is_some()
            || !state.covers(cpu)
            || cpu != narf_lib::percpu::current_cpu()
        {
            return true;
        }
        // SAFETY: the scheduler and the mux timer run this at CPL0 on the
        // current CPU, which owns the counter; the lock masks interrupts.
        let Ok(counter) = (unsafe { narf_arch::x86_64::pmu::alloc_extra(&extra.hw) }) else {
            return false;
        };
        // SAFETY: a counter of this CPU that was allocated just now.
        let prev = unsafe { narf_arch::x86_64::pmu::read(&counter) };
        state.install(
            cpu,
            Slot {
                counter,
                prev,
                metric: None,
            },
            now,
        );
        self.userpage_after_switch(&state, now);
        true
    }

    /// `hw.prev_count` of `slot`: where the part of the count begins that is
    /// not in [`Self::count_accumulated`] yet.
    pub(in crate::perf_event) fn slot_prev(&self, slot: &Slot<ArchCounter>) -> u64 {
        if slot.counter.shows_count() {
            self.count_accumulated.load(Ordering::Acquire)
        } else {
            slot.prev
        }
    }
}

/// "Don't allow group of multiple hw events from different pmus": a new event
/// of a registered PMU (`extra`) or, with `core`, of a core one, and the group
/// it joins.
pub(in crate::perf_event) fn check_group(
    extra: Option<&ExtraEvent>,
    core: bool,
    leader: Option<&PerfEventFile>,
) -> Result<(), i64> {
    let own = match extra {
        Some(extra) if extra.context == PmuContext::Software => return Ok(()),
        Some(extra) => extra.type_id,
        None if core => PERF_TYPE_RAW,
        None => return Ok(()),
    };
    let Some(leader) = leader else {
        return Ok(());
    };
    let other = |event: &PerfEventFile| event.hardware_type().is_some_and(|type_| type_ != own);
    let members = leader.member_files();
    if other(leader) || (members.iter()).filter_map(as_perf_event).any(other) {
        return Err(EINVAL);
    }
    Ok(())
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn attr(config: u64) -> PerfEventAttr {
        PerfEventAttr {
            config,
            ..PerfEventAttr::default()
        }
    }

    /// msr_event_init: a known event that this CPU has, and no sampling.
    fn smoke_perf_msr_event_init() -> TestResult {
        if msr_event_init(&attr(0)) != Ok(MsrEvent::Tsc) {
            return TestResult::Fail("msr/tsc/ was refused");
        }
        if msr_event_init(&attr(8)) != Err(EINVAL) || msr_event_init(&attr(1 << 32)) != Err(EINVAL)
        {
            return TestResult::Fail("an msr event that there is not was taken");
        }
        for event in MsrEvent::ALL {
            let taken = msr_event_init(&attr(event as u64)).is_ok();
            if taken != event.present() {
                return TestResult::Fail("an msr event is offered and refused, or the reverse");
            }
        }
        let sampling = PerfEventAttr {
            sample_period_or_freq: 1000,
            ..attr(0)
        };
        if msr_event_init(&sampling) != Err(EINVAL) {
            return TestResult::Fail("a sampling msr event was not EINVAL");
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/perf_pmus", smoke_perf_msr_event_init);

    /// The checks of the perf core: an uncore event is for a CPU, no exclude_*
    /// without the PMU's support, no sampling without an interrupt.
    fn smoke_perf_pmu_context_rules() -> TestResult {
        let free = PmuCaps::default();
        let strict = PmuCaps {
            no_interrupt: true,
            no_exclude: true,
        };
        let plain = attr(0);
        let sampling = PerfEventAttr {
            sample_period_or_freq: 1,
            ..plain
        };
        for flag in [
            PERF_ATTR_FLAG_EXCLUDE_USER,
            PERF_ATTR_FLAG_EXCLUDE_KERNEL,
            PERF_ATTR_FLAG_EXCLUDE_HV,
            PERF_ATTR_FLAG_EXCLUDE_IDLE,
            PERF_ATTR_FLAG_EXCLUDE_HOST,
            PERF_ATTR_FLAG_EXCLUDE_GUEST,
        ] {
            let excluding = PerfEventAttr {
                flags: flag,
                ..plain
            };
            if check_pmu(PmuContext::Software, strict, &excluding, true) != Err(EINVAL)
                || check_pmu(PmuContext::Software, free, &excluding, true) != Ok(())
            {
                return TestResult::Fail("PERF_PMU_CAP_NO_EXCLUDE");
            }
        }
        if check_pmu(PmuContext::Uncore, strict, &plain, true) != Ok(())
            || check_pmu(PmuContext::Uncore, strict, &plain, false) != Err(EINVAL)
            || check_pmu(PmuContext::Hardware, strict, &plain, false) != Ok(())
        {
            return TestResult::Fail("an uncore event of a task, or one refused to a CPU");
        }
        if check_pmu(PmuContext::Hardware, strict, &sampling, true) != Err(EOPNOTSUPP)
            || check_pmu(PmuContext::Hardware, free, &sampling, true) != Ok(())
        {
            return TestResult::Fail("PERF_PMU_CAP_NO_INTERRUPT");
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/perf_pmus", smoke_perf_pmu_context_rules);
}
