//! Event tables of the Intel core PMUs (Linux arch/x86/events/intel/core.c
//! `intel_perfmon_event_map`, the per-uarch `*_hw_cache_event_ids` /
//! `*_hw_cache_extra_regs`, `intel_pmu_hw_config`). Each resolver turns an
//! attr's config, already routed to a core PMU by
//! [`super::pmu_hybrid::Topology::route`], into an [`HwEvent`] or the
//! error Linux reports.

use super::pmu_hybrid::{CorePmu, CounterClass, HwEvent, ResolveError};

/// `X86_RAW_EVENT_MASK`: event, umask, edge, inv, cmask.
pub const X86_RAW_EVENT_MASK: u64 = 0xff84_ffff;

/// Every general-purpose counter.
const ANY_GP: u16 = 0xffff;

fn counter(pmu: CorePmu, evtsel: u64) -> HwEvent {
    HwEvent {
        pmu,
        evtsel,
        extra: 0,
        class: CounterClass::Counter {
            gp_mask: ANY_GP,
            fixed: None,
        },
    }
}

/// `PERF_TYPE_HARDWARE` event `id` (`enum perf_hw_id`) on `pmu`.
pub fn resolve_hardware(pmu: CorePmu, id: u64) -> Result<HwEvent, ResolveError> {
    let evtsel = match id {
        0 => 0x003c, // CPU_CYCLES
        1 => 0x00c0, // INSTRUCTIONS
        2 => 0x4f2e, // CACHE_REFERENCES
        3 => 0x412e, // CACHE_MISSES
        4 => 0x00c4, // BRANCH_INSTRUCTIONS
        5 => 0x00c5, // BRANCH_MISSES
        6..=9 => return Err(ResolveError::NoEnt),
        _ => return Err(ResolveError::Inval),
    };
    Ok(counter(pmu, evtsel))
}

/// `PERF_TYPE_HW_CACHE` config (`id | op << 8 | result << 16`) on `pmu`.
pub fn resolve_cache(pmu: CorePmu, config: u64) -> Result<HwEvent, ResolveError> {
    let (id, op, result) = (config & 0xff, (config >> 8) & 0xff, (config >> 16) & 0xff);
    if id >= 7 || op >= 3 || result >= 2 || config >> 24 != 0 {
        return Err(ResolveError::Inval);
    }
    match (id, op, result) {
        (2, 0, 0) => Ok(counter(pmu, 0x4f2e)), // LL read access
        (2, 0, 1) => Ok(counter(pmu, 0x412e)), // LL read miss
        _ => Err(ResolveError::OpNotSupp),
    }
}

/// A raw (`PERF_TYPE_RAW` or dynamic core-PMU type) config on `pmu`.
pub fn resolve_raw(
    pmu: CorePmu,
    config: u64,
    config1: u64,
    config2: u64,
) -> Result<HwEvent, ResolveError> {
    if config1 != 0 || config2 != 0 {
        return Err(ResolveError::OpNotSupp);
    }
    Ok(counter(pmu, config & X86_RAW_EVENT_MASK))
}
