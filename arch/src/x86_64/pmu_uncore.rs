// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - arch/x86/events/amd/uncore.c (GPL-2.0-only)
//   Copyright (C) 2013 Advanced Micro Devices, Inc., Jacob Shin
//   Derived work from Linux v7.3
// Modified for NARF, 2026-12-24. Finding the counters, their registers, the
// event selects and reading the counters are adapted from that file. Which
// counters are taken is kept for each of the units and not in the PMU.

//! AMD's counters outside the cores: of the data fabric or northbridge
//! (`amd_df`, `amd_nb`), of the last cache (`amd_l3`, `amd_l2`) and of the memory
//! controllers (`amd_umc_*`).
//!
//! All CPUs of a node, or of a cache, reach the same registers, and the perf core
//! has one of them use these. They have no interrupt here; somebody has to look at
//! them before they wrap.

use core::sync::atomic::{AtomicU64, Ordering};

use narf_lib::percpu::MAX_CPUS;

use super::pmu::PmuError;
use super::pmu_events::PmuModel;
use super::pmu_extra::{cpuid_or_zero, read_msr, write_msr};

const MSR_F16H_L2I_PERF_CTL: u32 = 0xc001_0230;
const MSR_F15H_NB_PERF_CTL: u32 = 0xc001_0240;
const MSR_F19H_UMC_PERF_CTL: u32 = 0xc001_0800;

/// `ARCH_PERFMON_EVENTSEL_ENABLE`.
const EVENTSEL_ENABLE: u64 = 1 << 22;
/// `AMD64_PERFMON_V2_ENABLE_UMC`.
const ENABLE_UMC: u64 = 1 << 31;
/// `AMD64_RAW_EVENT_MASK_NB`.
const RAW_EVENT_MASK_NB: u64 = 0xf_0000_ffff;
/// `AMD64_PERFMON_V2_RAW_EVENT_MASK_NB`.
const V2_RAW_EVENT_MASK_NB: u64 = 0x3f_0f00_ffff;
/// `AMD64_PERFMON_V2_RAW_EVENT_MASK_UMC`.
const V2_RAW_EVENT_MASK_UMC: u64 = 0x3ff;

/// `AMD64_L3_*_MASK`.
const L3_COREID_MASK: u64 = 0x7 << 42;
const L3_EN_ALL_SLICES: u64 = 1 << 46;
const L3_EN_ALL_CORES: u64 = 1 << 47;
const L3_SLICE_MASK: u64 = 0xf << 48;
const L3_SLICEID_MASK: u64 = 0x7 << 48;
const L3_THREAD_MASK: u64 = 0xff << 56;
const L3_F19H_THREAD_MASK: u64 = 0x3 << 56;

/// The bit of a memory controller's counter that says it is half full.
const UMC_HALF: u64 = 1 << 47;

/// What the counters belong to.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum UncoreUnit {
    /// The data fabric, or before family 17h the northbridge.
    Fabric,
    /// The L3 cache, or before family 17h the L2 cache.
    LastCache,
    /// The memory controllers.
    Memory,
}

/// The counters of one uncore PMU: `count` from `first` on, of those of the unit.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct UncorePmu {
    pub unit: UncoreUnit,
    pub first: u8,
    pub count: u8,
}

/// The counters outside the cores that this CPU can reach.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Uncore {
    pub family: u8,
    /// `pmu_version >= 2`
    pub version2: bool,
    fabric: u8,
    last_cache: u8,
    memory: u8,
    /// The memory controllers in use, a bit each.
    controllers: u32,
}

/// An event as `event_init` leaves it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct UncoreEvent {
    pmu: UncorePmu,
    /// `hwc->config`
    config: u64,
    /// Which of the machine's units of this kind, below [`MAX_CPUS`].
    instance: u16,
}

/// A counter that counts such an event.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct UncoreCounter {
    unit: UncoreUnit,
    index: u8,
    config: u64,
    instance: u16,
}

/// The counters of each unit that events have, a bit each.
static TAKEN: [[AtomicU64; MAX_CPUS]; 3] = [const { [const { AtomicU64::new(0) }; MAX_CPUS] }; 3];

/// `amd_uncore_init` and the units' `scan`: `None` on another CPU than AMD's or
/// one without topology extensions.
pub fn init() -> Option<Uncore> {
    let model = PmuModel::current();
    if !model.amd {
        return None;
    }
    let features = cpuid_or_zero(0x8000_0001, 0).2;
    let (perfmon, counters, controllers, _) = cpuid_or_zero(0x8000_0022, 0);
    Uncore::from_cpuid(model.family, features, perfmon, counters, controllers)
}

impl Uncore {
    /// From CPUID 0x8000_0001 ECX (`features`) and 0x8000_0022.
    pub fn from_cpuid(
        family: u8,
        features: u32,
        perfmon: u32,
        counters: u32,
        controllers: u32,
    ) -> Option<Self> {
        const TOPOEXT: u32 = 1 << 22;
        const PERFCTR_NB: u32 = 1 << 24;
        const PERFCTR_LLC: u32 = 1 << 28;
        const PERFMON_V2: u32 = 1 << 0;
        if features & TOPOEXT == 0 {
            return None;
        }
        let version2 = perfmon & PERFMON_V2 != 0;
        let fabric = match (features & PERFCTR_NB != 0, version2) {
            (false, _) => 0,
            // NUM_COUNTERS_NB
            (true, false) => 4,
            // num_df_pmc
            (true, true) => ((counters >> 10) & 0x3f) as u8,
        };
        let last_cache = match (features & PERFCTR_LLC != 0, family >= 0x17) {
            (false, _) => 0,
            // NUM_COUNTERS_L3, NUM_COUNTERS_L2
            (true, true) => 6,
            (true, false) => 4,
        };
        Some(Self {
            family,
            version2,
            fabric,
            last_cache,
            // num_umc_pmc
            memory: if version2 {
                ((counters >> 16) & 0x3f) as u8
            } else {
                0
            },
            controllers: if version2 { controllers } else { 0 },
        })
    }

    /// `amd_df`, or `amd_nb`.
    pub fn fabric(&self) -> Option<UncorePmu> {
        self.whole(UncoreUnit::Fabric, self.fabric)
    }

    /// `amd_l3`, or `amd_l2`.
    pub fn last_cache(&self) -> Option<UncorePmu> {
        self.whole(UncoreUnit::LastCache, self.last_cache)
    }

    fn whole(&self, unit: UncoreUnit, count: u8) -> Option<UncorePmu> {
        (count != 0).then_some(UncorePmu {
            unit,
            first: 0,
            count,
        })
    }

    /// The memory controllers of a node, which share its counters evenly
    /// (`amd_uncore_umc_ctx_init`).
    pub fn memory_controllers(&self) -> impl Iterator<Item = UncorePmu> {
        let controllers = self.controllers.count_ones() as u8;
        let count = self.memory.checked_div(controllers).unwrap_or(0);
        (0..controllers).map(move |index| UncorePmu {
            unit: UncoreUnit::Memory,
            first: index * count,
            count,
        })
    }

    /// `amd_uncore_df_event_init`, `_l3_`, `_umc_`: the event of `pmu` for
    /// `attr.config`, on the unit `instance`.
    pub fn event(&self, pmu: UncorePmu, config: u64, instance: usize) -> UncoreEvent {
        let config = match pmu.unit {
            UncoreUnit::Fabric if self.version2 => config & V2_RAW_EVENT_MASK_NB,
            UncoreUnit::Fabric => config & RAW_EVENT_MASK_NB,
            UncoreUnit::LastCache => last_cache_config(self.family, config),
            UncoreUnit::Memory => config & V2_RAW_EVENT_MASK_UMC,
        };
        UncoreEvent {
            pmu,
            config,
            instance: instance.min(MAX_CPUS - 1) as u16,
        }
    }
}

/// `amd_uncore_l3_event_init`: "SliceMask and ThreadMask need to be set for
/// certain L3 events. For other events, the two fields do not affect the count."
fn last_cache_config(family: u8, config: u64) -> u64 {
    let or_all = |mask: u64| match config & mask {
        0 => mask,
        some => some,
    };
    let mask = if family < 0x17 {
        0
    } else if family <= 0x18 {
        or_all(L3_SLICE_MASK) | or_all(L3_THREAD_MASK)
    } else if config & L3_F19H_THREAD_MASK == 0 {
        // "If the user doesn't specify a ThreadMask, they're not trying to count
        // core 0, so we enable all cores & threads."
        L3_F19H_THREAD_MASK | L3_EN_ALL_SLICES | L3_EN_ALL_CORES
    } else {
        config
            & (L3_F19H_THREAD_MASK
                | L3_SLICEID_MASK
                | L3_EN_ALL_CORES
                | L3_EN_ALL_SLICES
                | L3_COREID_MASK)
    };
    (config & RAW_EVENT_MASK_NB) | mask
}

/// `amd_uncore_add`: the first free counter of the event's PMU, from 0 on.
/// Interrupts masked, on a CPU that reaches the event's unit.
pub(super) fn take(event: &UncoreEvent) -> Result<UncoreCounter, PmuError> {
    let taken = &TAKEN[event.pmu.unit as usize][usize::from(event.instance)];
    let index = (event.pmu.first..event.pmu.first + event.pmu.count)
        .filter(|&index| index < 64)
        .find(|&index| taken.fetch_or(1 << index, Ordering::AcqRel) & (1 << index) == 0)
        .ok_or(PmuError::NoFreeCounter)?;
    let counter = UncoreCounter {
        unit: event.pmu.unit,
        index,
        config: event.config,
        instance: event.instance,
    };
    // amd_uncore_start
    write_msr(counter.count_msr(), 0);
    write_msr(counter.control_msr(), counter.config | counter.enable());
    Ok(counter)
}

/// `amd_uncore_del`, after the last reading.
pub(super) fn give_back(counter: UncoreCounter) {
    write_msr(counter.control_msr(), counter.config);
    TAKEN[counter.unit as usize][usize::from(counter.instance)]
        .fetch_and(!(1 << counter.index), Ordering::AcqRel);
}

impl UncoreCounter {
    const fn control_msr(&self) -> u32 {
        let base = match self.unit {
            UncoreUnit::Fabric => MSR_F15H_NB_PERF_CTL,
            UncoreUnit::LastCache => MSR_F16H_L2I_PERF_CTL,
            UncoreUnit::Memory => MSR_F19H_UMC_PERF_CTL,
        };
        base + 2 * self.index as u32
    }

    const fn count_msr(&self) -> u32 {
        self.control_msr() + 1
    }

    const fn enable(&self) -> u64 {
        match self.unit {
            UncoreUnit::Fabric | UncoreUnit::LastCache => EVENTSEL_ENABLE,
            UncoreUnit::Memory => ENABLE_UMC,
        }
    }

    pub(super) fn read(&self) -> u64 {
        read_msr(self.count_msr())
    }

    /// `amd_uncore_read`, `amd_uncore_umc_read`: what the reading `now` adds
    /// after `prev`.
    pub(super) const fn delta(&self, prev: u64, now: u64) -> u64 {
        let shift = match self.unit {
            UncoreUnit::Fabric | UncoreUnit::LastCache => 16,
            UncoreUnit::Memory => 17,
        };
        ((now << shift).wrapping_sub(prev << shift) as i64 >> shift) as u64
    }

    /// `amd_uncore_umc_read`: "UMC counters saturate and set the Overflow bit
    /// (bit 48) on overflow. Since they do not roll over, proactively reset the
    /// corresponding PERF_CTR when bit 47 is set". Returns what the next reading
    /// is after, `now` having been counted.
    pub(super) fn rebase(&self, now: u64) -> u64 {
        if self.unit == UncoreUnit::Memory && now & UMC_HALF != 0 {
            write_msr(self.count_msr(), 0);
            return 0;
        }
        now
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    const FEATURES: u32 = (1 << 22) | (1 << 24) | (1 << 28);

    /// amd_uncore_*_ctx_scan and _init.
    fn uncore_units() -> TestResult {
        // Family 19h with PerfMonV2: 6 core, 16 LBR, 16 fabric and 8 memory
        // counters, two memory controllers.
        let counters = 6 | (16 << 4) | (16 << 10) | (8 << 16);
        let Some(zen4) = Uncore::from_cpuid(0x19, FEATURES, 1, counters, 0b101) else {
            return TestResult::Fail("Zen 4 has no uncore counters");
        };
        let mut memory = zen4.memory_controllers();
        let (first, second) = (memory.next(), memory.next());
        if zen4.fabric().map(|pmu| pmu.count) != Some(16)
            || zen4.last_cache().map(|pmu| pmu.count) != Some(6)
            || first.map(|pmu| (pmu.first, pmu.count)) != Some((0, 4))
            || second.map(|pmu| (pmu.first, pmu.count)) != Some((4, 4))
            || memory.next().is_some()
        {
            return TestResult::Fail("Zen 4's uncore counters");
        }
        let Some(zen2) = Uncore::from_cpuid(0x17, FEATURES, 0, 0, 0) else {
            return TestResult::Fail("Zen 2 has no uncore counters");
        };
        if zen2.fabric().map(|pmu| pmu.count) != Some(4) || zen2.memory_controllers().count() != 0 {
            return TestResult::Fail("Zen 2's uncore counters");
        }
        let none = Uncore::from_cpuid(0x19, 1 << 22, 0, 0, 0);
        if Uncore::from_cpuid(0x19, FEATURES & !(1 << 22), 1, counters, 1).is_some()
            || none.is_none_or(|none| none.fabric().is_some() || none.last_cache().is_some())
        {
            return TestResult::Fail("counters that CPUID does not have");
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/pmu_uncore", uncore_units);

    /// The configs of the events, and which registers they are for.
    fn uncore_events() -> TestResult {
        // l3_lookup_state.all_l3_req_typs, without and with a thread mask.
        let request = 0xff04;
        let one_thread = request | (1 << 56) | (2 << 42) | (1 << 59);
        if last_cache_config(0x19, request) != request | (3 << 56) | (1 << 46) | (1 << 47)
            || last_cache_config(0x19, one_thread) != request | (1 << 56) | (2 << 42)
            || last_cache_config(0x17, request) != request | (0xf << 48) | (0xff << 56)
            || last_cache_config(0x17, request | (1 << 48)) != request | (1 << 48) | (0xff << 56)
            || last_cache_config(0x16, request | (1 << 56)) != request
        {
            return TestResult::Fail("the slices and threads of an L3 event");
        }
        let counter = |unit, index| UncoreCounter {
            unit,
            index,
            config: 0,
            instance: 0,
        };
        if counter(UncoreUnit::Fabric, 3).control_msr() != 0xc001_0246
            || counter(UncoreUnit::LastCache, 0).count_msr() != 0xc001_0231
            || counter(UncoreUnit::Memory, 5).control_msr() != 0xc001_080a
        {
            return TestResult::Fail("the registers of an uncore counter");
        }
        // 48 bits, and 47 where the counter is set back.
        let fabric = counter(UncoreUnit::Fabric, 0);
        let memory = counter(UncoreUnit::Memory, 0);
        if fabric.delta((1 << 48) - 2, 3) != 5
            || memory.delta((1 << 47) - 2, (1 << 47) + 3) != 5
            || fabric.rebase(1 << 47) != 1 << 47
            || memory.rebase(7) != 7
        {
            return TestResult::Fail("the count between two readings");
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/pmu_uncore", uncore_events);
}
