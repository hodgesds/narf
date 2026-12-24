// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - arch/x86/events/msr.c (GPL-2.0)
// - arch/x86/events/probe.c (GPL-2.0)
// - arch/x86/events/rapl.c (GPL-2.0-only)
//   Derived work from Linux v7.3
// Modified for NARF, 2026-12-24. The registers behind the `msr` PMU, how their
// values become counts, and the probe for them are adapted from those files.

//! What events of the PMUs besides the core ones hold while they count, and the
//! registers that count by themselves.
//!
//! An event of such a PMU has a [`super::pmu::PmuCounter`] like any other, of
//! the kind [`super::pmu::CounterKind::Extra`]. This module says how to get,
//! read and give back what is behind it.

use super::cpuid::cpuid;
use super::msr::{rdmsr_or_gp_nested, wrmsr_or_gp_nested};
use super::pmu::PmuError;
use super::pmu_ibs::{self, IbsEvent, IbsUnit};
use super::pmu_uncore::{self, UncoreCounter, UncoreEvent};

/// CPUID leaf `leaf`, all zeroes when the CPU has none.
pub(super) fn cpuid_or_zero(leaf: u32, subleaf: u32) -> (u32, u32, u32, u32) {
    // SAFETY: leaves 0 and 0x8000_0000 are defined on every CPU in long mode.
    let max = unsafe { cpuid(leaf & 0x8000_0000, 0) }.0;
    if leaf > max {
        return (0, 0, 0, 0);
    }
    // SAFETY: the leaf is in the range that the CPU reports.
    unsafe { cpuid(leaf, subleaf) }
}

/// Read a register of a PMU, 0 if the CPU refuses. Safe in an interrupt.
pub(super) fn read_msr(msr: u32) -> u64 {
    rdmsr_or_gp_nested(msr).unwrap_or(0)
}

/// Write a register of a PMU. Safe in an interrupt.
pub(super) fn write_msr(msr: u32, value: u64) {
    let _ = wrmsr_or_gp_nested(msr, value);
}

/// `perf_msr_probe` for one register: whether this CPU has it. "Virt sucks; you
/// cannot tell if a R/O MSR is present", so it is read; unless `zero`, one
/// whose bits `mask` read 0 counts as absent.
pub fn probe_msr(msr: u32, mask: u64, zero: bool) -> bool {
    rdmsr_or_gp_nested(msr).is_ok_and(|value| zero || value & mask != 0)
}

/// Where a register that counts by itself is.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FreeSource {
    Tsc,
    Msr(u32),
}

/// What two readings of such a register say.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FreeUnit {
    /// It has 64 bits.
    Full,
    /// Its low 32 bits count (`MSR_SMI_COUNT`).
    Low32,
    /// IA32_THERM_STATUS: the count is the margin it shows now.
    ThermalMargin,
    /// An energy register: its low 32 bits count units that are
    /// `1 << shift` times the 2^-32 J of the event's count (`rapl_scale`).
    Energy { shift: u8 },
}

/// A register that counts whether an event looks or not.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FreeCounter {
    pub source: FreeSource,
    pub unit: FreeUnit,
}

impl FreeCounter {
    fn read(&self) -> u64 {
        match self.source {
            FreeSource::Tsc => super::tsc::rdtsc(),
            FreeSource::Msr(msr) => read_msr(msr),
        }
    }

    /// `msr_event_update`: what the count goes up by from the reading `prev` to
    /// `now`. For [`FreeUnit::ThermalMargin`] `prev` is the count itself.
    pub const fn delta(&self, prev: u64, now: u64) -> u64 {
        match self.unit {
            FreeUnit::Full => now.wrapping_sub(prev),
            FreeUnit::Low32 => now.wrapping_sub(prev) as i32 as u64,
            FreeUnit::ThermalMargin => thermal_margin(now).wrapping_sub(prev),
            // rapl_event_update: "not all hw sign-extends above the physical
            // width of the count".
            FreeUnit::Energy { shift } => ((now.wrapping_sub(prev) as i32 as i64) << shift) as u64,
        }
    }
}

/// The most events that a [`FreeEvents`] has numbers for.
const FREE_EVENTS: usize = 8;

/// The events that a PMU of such registers has on this machine, by number
/// (`attr.config`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FreeEvents([Option<FreeCounter>; FREE_EVENTS]);

impl FreeEvents {
    pub const NONE: Self = Self([None; FREE_EVENTS]);

    pub fn set(&mut self, number: usize, counter: FreeCounter) {
        if let Some(event) = self.0.get_mut(number) {
            *event = Some(counter);
        }
    }

    pub fn get(&self, number: u64) -> Option<FreeCounter> {
        *self.0.get(usize::try_from(number).ok()?)?
    }

    pub fn is_empty(&self) -> bool {
        self.0.iter().all(Option::is_none)
    }
}

/// "If valid, extract digital readout, otherwise set to -1".
const fn thermal_margin(status: u64) -> u64 {
    if status & (1 << 31) != 0 {
        (status >> 16) & 0x3f
    } else {
        u64::MAX
    }
}

/// What an event of an extra PMU counts, from the open on.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ExtraEvent {
    Free(FreeCounter),
    Ibs(IbsEvent),
    Uncore(UncoreEvent),
}

impl ExtraEvent {
    /// Whether the counter can wrap between two looks at it that nobody asks
    /// for, so that something has to look every now and then.
    pub const fn wraps(&self) -> bool {
        matches!(
            self,
            Self::Free(FreeCounter {
                unit: FreeUnit::Energy { .. },
                ..
            }) | Self::Uncore(_)
        )
    }
}

/// What such an event has while it counts.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ExtraCounter {
    Free(FreeCounter),
    /// A unit that samples, once it is armed.
    Ibs(IbsUnit),
    Uncore(UncoreCounter),
}

impl ExtraCounter {
    /// `pmu->add` on this CPU: the counter runs, but for a sampling one, which
    /// has to be armed.
    pub(super) fn get(event: &ExtraEvent) -> Result<Self, PmuError> {
        match event {
            ExtraEvent::Free(counter) => Ok(Self::Free(*counter)),
            ExtraEvent::Ibs(event) => pmu_ibs::take(event).map(Self::Ibs),
            ExtraEvent::Uncore(event) => pmu_uncore::take(event).map(Self::Uncore),
        }
    }

    /// `pmu->del` on the CPU of [`Self::get`].
    pub(super) fn put(self) {
        match self {
            Self::Free(_) => {}
            Self::Ibs(unit) => pmu_ibs::give_back(unit),
            Self::Uncore(counter) => pmu_uncore::give_back(counter),
        }
    }

    pub(super) fn read(&self) -> u64 {
        match self {
            Self::Free(counter) => counter.read(),
            // Its count is in memory, as every sampling counter's.
            Self::Ibs(_) => 0,
            Self::Uncore(counter) => counter.read(),
        }
    }

    pub(super) fn delta(&self, prev: u64, now: u64) -> u64 {
        match self {
            Self::Free(counter) => counter.delta(prev, now),
            Self::Ibs(_) => now.wrapping_sub(prev),
            Self::Uncore(counter) => counter.delta(prev, now),
        }
    }

    /// The reading that the next one is after, once `now` has been counted.
    pub(super) fn rebase(&self, now: u64) -> u64 {
        match self {
            Self::Uncore(counter) => counter.rebase(now),
            Self::Free(_) | Self::Ibs(_) => now,
        }
    }

    /// Whether a reading is the count itself and not a point to count from.
    pub(super) fn shows_count(&self) -> bool {
        matches!(
            self,
            Self::Free(FreeCounter {
                unit: FreeUnit::ThermalMargin,
                ..
            })
        )
    }
}

const MSR_IA32_MPERF: u32 = 0x0000_00e7;
const MSR_IA32_APERF: u32 = 0x0000_00e8;
const MSR_PPERF: u32 = 0x0000_064e;
const MSR_SMI_COUNT: u32 = 0x0000_0034;
const MSR_F15H_PTSC: u32 = 0xc001_0280;
const MSR_F17H_IRPERF: u32 = 0xc000_00e9;
const MSR_IA32_THERM_STATUS: u32 = 0x0000_019c;

/// The events of the `msr` PMU, by `attr.config`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MsrEvent {
    Tsc,
    Aperf,
    Mperf,
    Pperf,
    Smi,
    Ptsc,
    Irperf,
    ThermalMargin,
}

impl MsrEvent {
    pub const ALL: [Self; 8] = [
        Self::Tsc,
        Self::Aperf,
        Self::Mperf,
        Self::Pperf,
        Self::Smi,
        Self::Ptsc,
        Self::Irperf,
        Self::ThermalMargin,
    ];

    /// The event with this `attr.config`, on whatever CPU.
    pub fn from_config(config: u64) -> Option<Self> {
        Self::ALL.get(usize::try_from(config).ok()?).copied()
    }

    pub const fn counter(self) -> FreeCounter {
        let (source, unit) = match self {
            Self::Tsc => (FreeSource::Tsc, FreeUnit::Full),
            Self::Aperf => (FreeSource::Msr(MSR_IA32_APERF), FreeUnit::Full),
            Self::Mperf => (FreeSource::Msr(MSR_IA32_MPERF), FreeUnit::Full),
            Self::Pperf => (FreeSource::Msr(MSR_PPERF), FreeUnit::Full),
            Self::Smi => (FreeSource::Msr(MSR_SMI_COUNT), FreeUnit::Low32),
            Self::Ptsc => (FreeSource::Msr(MSR_F15H_PTSC), FreeUnit::Full),
            Self::Irperf => (FreeSource::Msr(MSR_F17H_IRPERF), FreeUnit::Full),
            Self::ThermalMargin => (
                FreeSource::Msr(MSR_IA32_THERM_STATUS),
                FreeUnit::ThermalMargin,
            ),
        };
        FreeCounter { source, unit }
    }

    /// Whether this machine has the event (`msr_init`): the CPU says so, where
    /// it has a word for it, and the register can be read.
    pub fn present(self) -> bool {
        let named = match self {
            // boot_cpu_has(X86_FEATURE_TSC) is a given in long mode.
            Self::Tsc => return true,
            // X86_FEATURE_APERFMPERF
            Self::Aperf | Self::Mperf => cpuid_or_zero(6, 0).2 & 1 != 0,
            // X86_FEATURE_DTHERM
            Self::ThermalMargin => cpuid_or_zero(6, 0).0 & 1 != 0,
            // X86_FEATURE_PTSC
            Self::Ptsc => cpuid_or_zero(0x8000_0001, 0).2 & (1 << 27) != 0,
            // X86_FEATURE_IRPERF, which init_amd_zen1 clears for erratum 1054,
            // "Instructions Retired Performance Counter May Be Inaccurate"
            Self::Irperf => {
                let model = super::pmu_events::PmuModel::current();
                let erratum_1054 = model.family == 0x17 && model.model < 0x30;
                cpuid_or_zero(0x8000_0008, 0).1 & (1 << 1) != 0 && !erratum_1054
            }
            Self::Pperf | Self::Smi => {
                super::microcode::vendor() == super::microcode::Vendor::Intel
            }
        };
        let FreeSource::Msr(msr) = self.counter().source else {
            return named;
        };
        named && probe_msr(msr, u64::MAX, true)
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// msr_event_update: the SMI count has 32 bits, and the thermal margin is
    /// the reading itself, -1 when it is not valid.
    fn smoke_msr_event_deltas() -> TestResult {
        let smi = MsrEvent::Smi.counter();
        let tsc = MsrEvent::Tsc.counter();
        let margin = MsrEvent::ThermalMargin.counter();
        if smi.delta(0xffff_fffe, 3) != 5 || tsc.delta(u64::MAX, 4) != 5 {
            return TestResult::Fail("a counter that wrapped lost its count");
        }
        // From any count to what the register shows.
        for count in [0u64, 17, u64::MAX] {
            let shown = count.wrapping_add(margin.delta(count, 0x8800_0000 | (42 << 16)));
            let invalid = count.wrapping_add(margin.delta(count, 42 << 16));
            if shown != 42 || invalid != u64::MAX {
                return TestResult::Fail("the thermal margin is not what the register shows");
            }
        }
        // 2^-16 J a unit, over the end of the 32 bits.
        let energy = FreeUnit::Energy { shift: 16 };
        let energy = FreeCounter {
            source: FreeSource::Tsc,
            unit: energy,
        };
        if energy.delta(0xffff_fffe, 3) != 5 << 16 || energy.delta(7, 7) != 0 {
            return TestResult::Fail("an energy register's units are not 2^-32 J");
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/pmu_extra", smoke_msr_event_deltas);

    fn smoke_free_event_numbers() -> TestResult {
        let mut events = FreeEvents::NONE;
        let counter = MsrEvent::Tsc.counter();
        if !events.is_empty() {
            return TestResult::Fail("no events are some");
        }
        events.set(2, counter);
        events.set(FREE_EVENTS, counter);
        if events.is_empty()
            || events.get(2) != Some(counter)
            || events.get(1).is_some()
            || events.get(FREE_EVENTS as u64).is_some()
            || events.get(u64::MAX).is_some()
        {
            return TestResult::Fail("an event is not found by its number alone");
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/pmu_extra", smoke_free_event_numbers);

    /// `enum perf_msr_id`.
    fn smoke_msr_event_ids() -> TestResult {
        let ok = MsrEvent::from_config(0) == Some(MsrEvent::Tsc)
            && MsrEvent::from_config(4) == Some(MsrEvent::Smi)
            && MsrEvent::from_config(6) == Some(MsrEvent::Irperf)
            && MsrEvent::from_config(7) == Some(MsrEvent::ThermalMargin)
            && MsrEvent::from_config(8).is_none()
            && MsrEvent::from_config(u64::MAX).is_none();
        if !ok {
            return TestResult::Fail("an msr event has the wrong number");
        }
        let counter = ExtraCounter::Free(MsrEvent::Tsc.counter());
        let first = counter.read();
        if counter.read() < first || counter.shows_count() {
            return TestResult::Fail("the TSC event does not count");
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/pmu_extra", smoke_msr_event_ids);
}
