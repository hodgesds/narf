// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Event tables of the Intel core PMUs (Linux arch/x86/events/intel/core.c
//! `intel_perfmon_event_map`, the per-uarch `*_hw_cache_event_ids` /
//! `*_hw_cache_extra_regs`, `*_extra_regs`, `*_event_constraints`,
//! `intel_pmu_hw_config`). Each resolver turns an attr's config, already
//! routed to a core PMU by [`super::pmu_hybrid::Topology::route`], into an
//! [`HwEvent`] or the error Linux reports.
//!
//! Per core PMU (Linux `intel_pmu_init` model switch; model numbers
//! from `arch/x86/include/asm/intel-family.h`):
//!
//! | PMU        | init                 | cache table                     | extra regs            | constraints                    |
//! |------------|----------------------|---------------------------------|-----------------------|--------------------------------|
//! | `cpu_core` | `intel_pmu_init_glc` | `glc_hw_cache_event_ids` + `glc_hw_cache_extra_regs` | `intel_glc_extra_regs` | `intel_glc_event_constraints` |
//! | `cpu_atom` | `intel_pmu_init_grt` | `glp_hw_cache_event_ids` (ITLB read access = -1) + `tnt_hw_cache_extra_regs` | `intel_grt_extra_regs` | `intel_grt_event_constraints` |
//! | `cpu`      | per-model case (Core, Core2, Nehalem, Westmere, Sandy/Ivy Bridge, Haswell, Broadwell, Skylake/Kaby/Coffee/Comet, Ice/Tiger/Rocket Lake, Sapphire/Emerald Rapids, Bonnell/Saltwell, Silvermont/Airmont, Goldmont(+), Tremont, Knights Landing/Mill) | that case's `*_hw_cache_event_ids` + `*_hw_cache_extra_regs` | that case's `*_extra_regs` | that case's `*_event_constraints` |
//! | `cpu` (unknown model) | generic arch perfmon (`default:`) | none (NARF keeps the architectural LLC pair, see [`resolve_cache`]) | none | `intel_gen_event_constraints` (v2-v4) / `intel_v5_gen_event_constraints` (v5+) |
//!
//! Stalled-cycles generic ids are set only by the Nehalem/Westmere and
//! Sandy/Ivy Bridge cases, as in Linux. Post-Sapphire-Rapids server and
//! hybrid parts beyond Alder Lake (Granite Rapids, Raptor/Meteor/Arrow/
//! Lunar/Panther Lake, Crestmont) have their own Linux tables
//! (`intel_rwc_extra_regs`, `intel_lnc_*`, `intel_cmt_*`, ...) that are
//! not copied here; hybrid parts still route through the GLC/GRT PMUs
//! above and unknown non-hybrid models through the generic map.
//!
//! The constraint of an event is encoded into [`HwEvent::class`] as Linux's
//! static `struct event_constraint` (before `intel_pmu_check_event_constraints`
//! trims it to the counters CPUID enumerates); the counter layer
//! ([`super::pmu::alloc_event`]) applies that trim against the current
//! CPU's [`super::pmu::CounterInventory`] (see [`schedulable`]).
//!
//! AMD parts register a single `cpu` PMU too; their hardware events map
//! through the Zen table and are programmed by the existing AMD counter
//! path (see [`resolve_hardware`]).

use super::pmu_hybrid::{CorePmu, CounterClass, HwEvent, ResolveError};

// ── Event-select fields (arch/x86/include/asm/perf_event.h) ─────────

/// `ARCH_PERFMON_EVENTSEL_EVENT`.
pub const ARCH_PERFMON_EVENTSEL_EVENT: u64 = 0x0000_00ff;
/// `ARCH_PERFMON_EVENTSEL_UMASK`.
pub const ARCH_PERFMON_EVENTSEL_UMASK: u64 = 0x0000_ff00;
/// `ARCH_PERFMON_EVENTSEL_EDGE`.
pub const ARCH_PERFMON_EVENTSEL_EDGE: u64 = 1 << 18;
/// `ARCH_PERFMON_EVENTSEL_PIN_CONTROL`.
pub const ARCH_PERFMON_EVENTSEL_PIN_CONTROL: u64 = 1 << 19;
/// `ARCH_PERFMON_EVENTSEL_ANY`.
pub const ARCH_PERFMON_EVENTSEL_ANY: u64 = 1 << 21;
/// `ARCH_PERFMON_EVENTSEL_INV`.
pub const ARCH_PERFMON_EVENTSEL_INV: u64 = 1 << 23;
/// `ARCH_PERFMON_EVENTSEL_CMASK`.
pub const ARCH_PERFMON_EVENTSEL_CMASK: u64 = 0xff00_0000;
/// `HSW_IN_TX`.
pub const HSW_IN_TX: u64 = 1 << 32;
/// `HSW_IN_TX_CHECKPOINTED`.
pub const HSW_IN_TX_CHECKPOINTED: u64 = 1 << 33;
/// `INTEL_ARCH_EVENT_MASK`: event + umask.
pub const INTEL_ARCH_EVENT_MASK: u64 = ARCH_PERFMON_EVENTSEL_UMASK | ARCH_PERFMON_EVENTSEL_EVENT;
/// `X86_RAW_EVENT_MASK`: event, umask, edge, inv, cmask.
pub const X86_RAW_EVENT_MASK: u64 = ARCH_PERFMON_EVENTSEL_EVENT
    | ARCH_PERFMON_EVENTSEL_UMASK
    | ARCH_PERFMON_EVENTSEL_EDGE
    | ARCH_PERFMON_EVENTSEL_INV
    | ARCH_PERFMON_EVENTSEL_CMASK;
/// `AMD64_EVENTSEL_EVENT`: AMD PerfEvtSel carries a 12-bit event select,
/// bits 7:0 plus bits 35:32 (Linux `AMD64_EVENTSEL_EVENT`).
pub const AMD64_EVENTSEL_EVENT: u64 = ARCH_PERFMON_EVENTSEL_EVENT | (0xf << 32);
/// `AMD64_RAW_EVENT_MASK`: the Intel raw mask plus the high event-select
/// nibble. Dropping bits 35:32 truncated every AMD event above 0x0ff
/// (Zen 4 reference cycles PMCx120, the PMCxFFF merge event) to its low
/// byte.
pub const AMD64_RAW_EVENT_MASK: u64 = X86_RAW_EVENT_MASK | (0xf << 32);
/// `X86_ALL_EVENT_FLAGS`: the filters a topdown event may not carry.
pub const X86_ALL_EVENT_FLAGS: u64 = ARCH_PERFMON_EVENTSEL_EDGE
    | ARCH_PERFMON_EVENTSEL_INV
    | ARCH_PERFMON_EVENTSEL_CMASK
    | ARCH_PERFMON_EVENTSEL_ANY
    | ARCH_PERFMON_EVENTSEL_PIN_CONTROL
    | HSW_IN_TX
    | HSW_IN_TX_CHECKPOINTED;
/// `FIXED_EVENT_FLAGS`: the bits a fixed-counter constraint compares.
const FIXED_EVENT_FLAGS: u64 = X86_RAW_EVENT_MASK | HSW_IN_TX | HSW_IN_TX_CHECKPOINTED;

// ── Topdown pseudo-encodings ─────────────────────────────────────────

/// `INTEL_TD_SLOTS`: TOPDOWN.SLOTS, the fixed counter 3 pseudo-encoding.
pub const INTEL_TD_SLOTS: u64 = 0x0400;
/// `INTEL_TD_METRIC_RETIRING`: the first PERF_METRICS pseudo-encoding.
pub const INTEL_TD_METRIC_RETIRING: u64 = 0x8000;
/// `INTEL_TD_METRIC_MAX` (`INTEL_TD_METRIC_MEM_BOUND`).
pub const INTEL_TD_METRIC_MAX: u64 = 0x8700;
/// `INTEL_TD_METRIC_NUM`.
pub const INTEL_TD_METRIC_NUM: u8 = 8;
/// `INTEL_TD_CFG_METRIC_CLEAR`: config1 bit 0 of a slots event.
pub const INTEL_TD_CFG_METRIC_CLEAR: u64 = 1;
/// `INTEL_FIXED_VLBR_EVENT`: KVM's guest-LBR pseudo event.
pub const INTEL_FIXED_VLBR_EVENT: u64 = 0x1b00;

// ── Generic event ids (include/uapi/linux/perf_event.h) ──────────────

/// `PERF_COUNT_HW_MAX`.
pub const PERF_COUNT_HW_MAX: u64 = 10;
/// `PERF_COUNT_HW_CACHE_MAX`.
pub const PERF_COUNT_HW_CACHE_MAX: u64 = 7;
/// `PERF_COUNT_HW_CACHE_OP_MAX`.
pub const PERF_COUNT_HW_CACHE_OP_MAX: u64 = 3;
/// `PERF_COUNT_HW_CACHE_RESULT_MAX`.
pub const PERF_COUNT_HW_CACHE_RESULT_MAX: u64 = 2;

/// Every general-purpose counter (`hybrid(pmu, unconstrained)` before the
/// per-CPU counter mask trims it).
pub const ANY_GP: u16 = 0xffff;

// ── CPUID facts the tables depend on ─────────────────────────────────

/// The global facts Linux's `intel_pmu_init` derives the event map and
/// constraint set from (CPUID leaf 0xA and the vendor).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PmuModel {
    /// AMD/Hygon part (`amd_pmu_init`).
    pub amd: bool,
    /// Display family (CPUID.1:EAX, extended family folded in). Selects
    /// the AMD event map and cache table the way Linux's
    /// `amd_pmu_event_map` / `amd_hw_cache_event_ids_f17h` selection does.
    pub family: u8,
    /// Display model (CPUID.1:EAX, extended model folded in).
    pub model: u8,
    /// `x86_pmu.version` (CPUID.0AH:EAX[7:0]).
    pub version: u8,
    /// `x86_pmu.events_maskl` (CPUID.0AH:EBX): bit N set = architectural
    /// event N is unavailable.
    pub events_maskl: u32,
    /// `x86_pmu.intel_cap.perf_metrics` (IA32_PERF_CAPABILITIES bit 15) of a
    /// part whose CPUs are all alike; on a hybrid one the PMU decides.
    pub perf_metrics: bool,
}

impl PmuModel {
    /// The model of the running CPU. CPUID leaf 0xA is identical on every
    /// CPU of a hybrid part, so this does not depend on the current CPU.
    pub fn current() -> Self {
        use super::cpuid::cpuid;
        let amd = super::microcode::vendor() == super::microcode::Vendor::Amd || {
            // SAFETY: leaf 0 is always defined.
            let (_, ebx, _, _) = unsafe { cpuid(0, 0) };
            ebx == 0x6F67_7948 // "Hygo": Hygon is AMD-compatible
        };
        // SAFETY: leaf 0 is always defined.
        let max = unsafe { cpuid(0, 0).0 };
        let (eax, ebx) = if max >= 0x0A {
            // SAFETY: leaf 0xA is in range.
            let (eax, ebx, _, _) = unsafe { cpuid(0x0A, 0) };
            (eax, ebx)
        } else {
            (0, 0)
        };
        // SAFETY: leaf 1 is always defined.
        let sig = unsafe { cpuid(1, 0) }.0;
        let base_family = ((sig >> 8) & 0xf) as u8;
        let family = if base_family == 0xf {
            base_family.wrapping_add(((sig >> 20) & 0xff) as u8)
        } else {
            base_family
        };
        let base_model = ((sig >> 4) & 0xf) as u8;
        let model = if base_family == 0x6 || base_family == 0xf {
            base_model | ((((sig >> 16) & 0xf) as u8) << 4)
        } else {
            base_model
        };
        Self {
            amd,
            family,
            model,
            version: (eax & 0xff) as u8,
            events_maskl: ebx,
            perf_metrics: !amd
                && super::pmu::perf_capabilities(narf_lib::percpu::current_cpu()) & (1 << 15) != 0,
        }
    }
}

// ── intel_perfmon_event_map ──────────────────────────────────────────

/// `intel_perfmon_event_map` (index = `enum perf_hw_id`).
const INTEL_PERFMON_EVENT_MAP: [u64; PERF_COUNT_HW_MAX as usize] = [
    0x003c, // PERF_COUNT_HW_CPU_CYCLES
    0x00c0, // PERF_COUNT_HW_INSTRUCTIONS
    0x4f2e, // PERF_COUNT_HW_CACHE_REFERENCES
    0x412e, // PERF_COUNT_HW_CACHE_MISSES
    0x00c4, // PERF_COUNT_HW_BRANCH_INSTRUCTIONS
    0x00c5, // PERF_COUNT_HW_BRANCH_MISSES
    0x013c, // PERF_COUNT_HW_BUS_CYCLES
    0,      // PERF_COUNT_HW_STALLED_CYCLES_FRONTEND
    0,      // PERF_COUNT_HW_STALLED_CYCLES_BACKEND
    0x0300, // PERF_COUNT_HW_REF_CPU_CYCLES (pseudo-encoding)
];

/// `intel_arch_events_map`: CPUID.0AH:EBX bit N -> the generic id it
/// disables (`intel_arch_events_quirk`).
const INTEL_ARCH_EVENTS_MAP: [usize; 7] = [
    0, // cpu cycles
    1, // instructions
    6, // bus cycles (UnHalted Reference Cycles)
    2, // cache references
    3, // cache misses
    4, // branch instructions
    5, // branch misses
];

/// `amd_perfmon_event_map` (pre-Zen, family < 0x17): index =
/// `enum perf_hw_id` (cycles, instructions, cache-references,
/// cache-misses, branches, branch-misses, bus-cycles,
/// stalled-frontend, stalled-backend, ref-cycles).
const AMD_LEGACY_PERFMON_EVENT_MAP: [u64; PERF_COUNT_HW_MAX as usize] = [
    0x0076, 0x00c0, 0x077d, 0x077e, 0x00c2, 0x00c3, 0, 0x00d0, 0x00d1, 0,
];
/// `amd_zen1_perfmon_event_map` (family 17h/18h).
const AMD_ZEN1_PERFMON_EVENT_MAP: [u64; PERF_COUNT_HW_MAX as usize] = [
    0x0076, 0x00c0, 0xff60, 0x0964, 0x00c2, 0x00c3, 0, 0x0287, 0x0187, 0,
];
/// `amd_zen2_perfmon_event_map`: stalled-frontend is PMCx0A9 and there is
/// no stalled-backend entry (PMCx087 is unsupported on Zen 2+, Linux
/// removed the mapping rather than report a wrong count).
const AMD_ZEN2_PERFMON_EVENT_MAP: [u64; PERF_COUNT_HW_MAX as usize] = [
    0x0076, 0x00c0, 0xff60, 0x0964, 0x00c2, 0x00c3, 0, 0x00a9, 0, 0,
];
/// `amd_zen4_perfmon_event_map`: adds reference cycles PMCx120, whose
/// 12-bit event select encodes as bit 32 plus low byte 0x20, umask 0x01
/// (`0x1_0000_0120`).
const AMD_ZEN4_PERFMON_EVENT_MAP: [u64; PERF_COUNT_HW_MAX as usize] = [
    0x0076,
    0x00c0,
    0xff60,
    0x0964,
    0x00c2,
    0x00c3,
    0,
    0x00a9,
    0,
    0x1_0000_0120,
];

/// Linux `amd_pmu_event_map`: Zen 4 (family 19h models 60h-7fh, or
/// family 1ah+) gets the Zen 4 map, family 19h the Zen 2 map, family
/// 17h/18h the Zen 1 map, older parts the legacy map. Linux keys Zen 2
/// off `X86_FEATURE_ZEN2`, which `bsp_init_amd` sets for exactly the
/// family 17h model ranges 30h-4fh, 60h-7fh, 90h-91h and a0h-afh
/// (Zen 1 is 00h-2fh and 50h-5fh); NARF has no such feature bit, so
/// the same ranges are spelled out here (#3669). Without this, Zen 2
/// parts took the Zen 1 stalled-cycles entries (PMCx087, which Linux
/// removed on Zen 2+ for sampling zero) instead of PMCx0A9.
fn amd_event_map(model: PmuModel) -> [u64; PERF_COUNT_HW_MAX as usize] {
    let zen2 = model.family == 0x17
        && matches!(model.model, 0x30..=0x4f | 0x60..=0x7f | 0x90..=0x91 | 0xa0..=0xaf);
    if model.family >= 0x1a || (model.family == 0x19 && model.model >= 0x60) {
        AMD_ZEN4_PERFMON_EVENT_MAP
    } else if model.family >= 0x19 || zen2 {
        AMD_ZEN2_PERFMON_EVENT_MAP
    } else if model.family >= 0x17 {
        AMD_ZEN1_PERFMON_EVENT_MAP
    } else {
        AMD_LEGACY_PERFMON_EVENT_MAP
    }
}

/// The `intel_pmu_init` case a non-hybrid Intel part falls into
/// (family 6 model numbers from `asm/intel-family.h`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum IntelUarch {
    Generic,
    Core,
    Core2,
    Nehalem,
    Westmere,
    SandyBridge,
    SandyBridgeX,
    IvyBridge,
    IvyBridgeX,
    Haswell,
    Broadwell,
    Skylake,
    Icelake,
    SapphireRapids,
    Bonnell,
    Silvermont,
    Goldmont,
    GoldmontPlus,
    Tremont,
    KnightsLanding,
}

fn intel_uarch(model: PmuModel) -> IntelUarch {
    if model.family != 6 {
        return IntelUarch::Generic;
    }
    match model.model {
        0x0e => IntelUarch::Core, // CORE_YONAH
        0x0f | 0x16 | 0x17 | 0x1d => IntelUarch::Core2,
        0x1e | 0x1a | 0x2e => IntelUarch::Nehalem,
        0x25 | 0x2c | 0x2f => IntelUarch::Westmere,
        0x2a => IntelUarch::SandyBridge,
        0x2d => IntelUarch::SandyBridgeX,
        0x3a => IntelUarch::IvyBridge,
        0x3e => IntelUarch::IvyBridgeX,
        0x3c | 0x3f | 0x45 | 0x46 => IntelUarch::Haswell,
        0x3d | 0x47 | 0x4f | 0x56 => IntelUarch::Broadwell,
        // SKYLAKE_L/SKYLAKE/SKYLAKE_X, KABYLAKE_L/KABYLAKE (Coffee Lake
        // shares the model), COMETLAKE_L/COMETLAKE.
        0x4e | 0x5e | 0x55 | 0x8e | 0x9e | 0xa6 | 0xa5 => IntelUarch::Skylake,
        // ICELAKE_X/D/L, ICELAKE, TIGERLAKE_L, TIGERLAKE, ROCKETLAKE.
        0x6a | 0x6c | 0x7e | 0x7d | 0x8c | 0x8d | 0xa7 => IntelUarch::Icelake,
        // SAPPHIRERAPIDS_X; EMERALDRAPIDS_X takes the Sapphire Rapids
        // cache/extra/constraint tables in Linux.
        0x8f | 0xcf => IntelUarch::SapphireRapids,
        // Post-Sapphire-Rapids P-cores (#3669): Granite/Raptor/Redwood/
        // Lion/Cougar Cove take the GLC (Sapphire Rapids) event, cache,
        // extra-register and constraint tables, as in Linux
        // `intel_pmu_init`; Granite Rapids' `intel_rwc_extra_regs`
        // split is named by `intel_family_has_own_tables`.
        0xad | 0xae | 0xb7 | 0xba | 0xbf | 0xaa | 0xc5 | 0xc6 | 0xbd | 0xcc => {
            IntelUarch::SapphireRapids
        }
        // Crestmont/Skymont/Gracemont E-cores and standalone
        // Gracemont/Crestmont server parts take the Tremont atom
        // tables rather than the generic fallback.
        0xbe | 0xaf | 0xb5 => IntelUarch::Tremont,
        0x1c | 0x26 | 0x36 | 0x27 | 0x35 => IntelUarch::Bonnell,
        0x37 | 0x4d | 0x4a | 0x4c => IntelUarch::Silvermont,
        0x5c | 0x5f => IntelUarch::Goldmont,
        0x7a => IntelUarch::GoldmontPlus,
        0x86 | 0x96 | 0x9c => IntelUarch::Tremont,
        0x57 | 0x85 => IntelUarch::KnightsLanding,
        _ => IntelUarch::Generic,
    }
}

/// The generic-event map `pmu` uses on `model` (Linux `x86_pmu.event_map`
/// after `intel_pmu_ref_cycles_ext` and `intel_arch_events_quirk`).
pub fn hardware_event_map(model: PmuModel, pmu: CorePmu) -> [u64; PERF_COUNT_HW_MAX as usize] {
    if model.amd {
        return amd_event_map(model);
    }
    let mut map = INTEL_PERFMON_EVENT_MAP;
    // Only the Nehalem/Westmere and Sandy/Ivy Bridge cases set the
    // stalled-cycles entries (event/umask/inv/cmask=1); Ivy Bridge sets
    // frontend only. Encoded: cmask 1 << 24, inv 1 << 23.
    if pmu == CorePmu::Cpu {
        match intel_uarch(model) {
            IntelUarch::Nehalem | IntelUarch::Westmere => {
                map[7] = 0x0180_010e; // event=0x0e,umask=0x01,inv=1,cmask=1
                map[8] = 0x0180_3fb1; // event=0xb1,umask=0x3f,inv=1,cmask=1
            }
            IntelUarch::SandyBridge | IntelUarch::SandyBridgeX => {
                map[7] = 0x0180_010e;
                map[8] = 0x0180_01b1; // event=0xb1,umask=0x01,inv=1,cmask=1
            }
            IntelUarch::IvyBridge | IntelUarch::IvyBridgeX => {
                map[7] = 0x0180_010e;
            }
            _ => {}
        }
    }
    // intel_pmu_ref_cycles_ext (called from intel_pmu_init_glc/_grt): when
    // the architectural reference-cycles event (EBX bit 2) is available,
    // REF_CPU_CYCLES uses CPU_CLK_UNHALTED.REF_TSC_P (0x013c), which may
    // count on fixed counter 2 or any GP counter.
    if matches!(pmu, CorePmu::Core | CorePmu::Atom) && model.events_maskl & (1 << 2) == 0 {
        map[9] = 0x013c;
    }
    // intel_arch_events_quirk: disable events CPUID reports as absent.
    for (bit, &id) in INTEL_ARCH_EVENTS_MAP.iter().enumerate() {
        if model.events_maskl & (1 << bit) != 0 {
            map[id] = 0;
        }
    }
    // intel_nehalem_quirk (erratum AAJ80): when CPUID.0AH:EBX reports
    // the architectural branch-misses-retired event absent on Nehalem,
    // Linux substitutes BR_MISP_EXEC.ANY (0x7f89) and clears the mask
    // bit so the arch-events quirk does not zero it. It over-counts,
    // but the architectural event is, in Linux's words, often
    // completely bogus on the affected parts (#3669).
    if pmu == CorePmu::Cpu
        && intel_uarch(model) == IntelUarch::Nehalem
        && model.events_maskl & (1 << 6) != 0
    {
        map[5] = 0x7f89; // PERF_COUNT_HW_BRANCH_MISSES
    }
    map
}

// ── Event constraints (arch/x86/events/perf_event.h) ─────────────────

/// `struct event_constraint`: an event matches when
/// `(config & cmask) - code <= size` (`constraint_match`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Constraint {
    code: u64,
    size: u64,
    cmask: u64,
    /// Linux `idxmsk64`: bit N = GP counter N, bit 32 + N = fixed counter
    /// N, bit 48 + N = PERF_METRICS field N.
    idxmsk: u64,
}

/// `INTEL_PMC_IDX_FIXED`.
pub const INTEL_PMC_IDX_FIXED: u8 = 32;
/// `INTEL_PMC_IDX_FIXED_SLOTS`.
pub const INTEL_PMC_IDX_FIXED_SLOTS: u8 = INTEL_PMC_IDX_FIXED + 3;
/// `INTEL_PMC_IDX_METRIC_BASE`.
pub const INTEL_PMC_IDX_METRIC_BASE: u8 = INTEL_PMC_IDX_FIXED + 16;
/// `INTEL_PMC_MSK_TOPDOWN`.
const INTEL_PMC_MSK_TOPDOWN: u64 =
    (0xff << INTEL_PMC_IDX_METRIC_BASE) | (1 << INTEL_PMC_IDX_FIXED_SLOTS);

impl Constraint {
    fn matches(&self, config: u64) -> bool {
        (config & self.cmask).wrapping_sub(self.code) <= self.size
    }
}

/// `FIXED_EVENT_CONSTRAINT(c, n)`.
const fn fixed(code: u64, n: u8) -> Constraint {
    Constraint {
        code,
        size: 0,
        cmask: FIXED_EVENT_FLAGS,
        idxmsk: 1 << (INTEL_PMC_IDX_FIXED + n),
    }
}

/// `METRIC_EVENT_CONSTRAINT(c, n)`.
const fn metric(code: u64, n: u8) -> Constraint {
    Constraint {
        code,
        size: 0,
        cmask: INTEL_ARCH_EVENT_MASK,
        idxmsk: 1 << (INTEL_PMC_IDX_METRIC_BASE + n),
    }
}

/// `INTEL_EVENT_CONSTRAINT(c, n)`.
const fn event(code: u64, n: u64) -> Constraint {
    Constraint {
        code,
        size: 0,
        cmask: ARCH_PERFMON_EVENTSEL_EVENT,
        idxmsk: n,
    }
}

/// `INTEL_EVENT_CONSTRAINT_RANGE(c, e, n)`.
const fn event_range(code: u64, end: u64, n: u64) -> Constraint {
    Constraint {
        code,
        size: end - code,
        cmask: ARCH_PERFMON_EVENTSEL_EVENT,
        idxmsk: n,
    }
}

/// `INTEL_UEVENT_CONSTRAINT(c, n)`.
const fn uevent(code: u64, n: u64) -> Constraint {
    Constraint {
        code,
        size: 0,
        cmask: INTEL_ARCH_EVENT_MASK,
        idxmsk: n,
    }
}

/// `INTEL_UBIT_EVENT_CONSTRAINT(c, n)`: match the event code plus the
/// umask bits set in `c`.
const fn ubit(code: u64, n: u64) -> Constraint {
    Constraint {
        code,
        size: 0,
        cmask: ARCH_PERFMON_EVENTSEL_EVENT | code,
        idxmsk: n,
    }
}

/// `intel_core_event_constraints` (Yonah). No fixed-counter entries:
/// architectural perfmon v1 has none.
const INTEL_CORE_EVENT_CONSTRAINTS: &[Constraint] = &[
    event(0x11, 0x2),
    event(0x12, 0x2),
    event(0x13, 0x2),
    event(0x14, 0x1),
    event(0x19, 0x2),
    event(0xc1, 0x1),
];

/// `intel_core2_event_constraints`.
const INTEL_CORE2_EVENT_CONSTRAINTS: &[Constraint] = &[
    fixed(0x00c0, 0),
    fixed(0x003c, 1),
    fixed(0x0300, 2),
    event(0x10, 0x1),
    event(0x11, 0x2),
    event(0x12, 0x2),
    event(0x13, 0x2),
    event(0x14, 0x1),
    event(0x18, 0x1),
    event(0x19, 0x2),
    event(0xa1, 0x1),
    event(0xc9, 0x1),
    event(0xcb, 0x1),
];

/// `intel_nehalem_event_constraints`.
const INTEL_NEHALEM_EVENT_CONSTRAINTS: &[Constraint] = &[
    fixed(0x00c0, 0),
    fixed(0x003c, 1),
    fixed(0x0300, 2),
    event(0x40, 0x3),
    event(0x41, 0x3),
    event(0x42, 0x3),
    event(0x43, 0x3),
    event(0x48, 0x3),
    event(0x4e, 0x3),
    event(0x51, 0x3),
    event(0x63, 0x3),
];

/// `intel_westmere_event_constraints`.
const INTEL_WESTMERE_EVENT_CONSTRAINTS: &[Constraint] = &[
    fixed(0x00c0, 0),
    fixed(0x003c, 1),
    fixed(0x0300, 2),
    event(0x51, 0x3),
    event(0x60, 0x1),
    event(0x63, 0x3),
    event(0xb3, 0x1),
];

/// `intel_snb_event_constraints`. The 0xd0-0xd3 entries are
/// `INTEL_EXCLEVT_CONSTRAINT` in Linux: same counter mask, plus HT
/// exclusivity (`PERF_X86_EVENT_EXCL`) under `intel_ht_bug`, which
/// [`CounterClass`] does not model.
const INTEL_SNB_EVENT_CONSTRAINTS: &[Constraint] = &[
    fixed(0x00c0, 0),
    fixed(0x003c, 1),
    fixed(0x0300, 2),
    uevent(0x04a3, 0xf),
    uevent(0x05a3, 0xf),
    uevent(0x02a3, 0x4),
    uevent(0x06a3, 0x4),
    event(0x48, 0x4),
    uevent(0x01c0, 0x2),
    event(0xcd, 0x8),
    uevent(0x04a3, 0xf),
    uevent(0x02a3, 0x4),
    event(0xd0, 0xf),
    event(0xd1, 0xf),
    event(0xd2, 0xf),
    event(0xd3, 0xf),
];

/// `intel_ivb_event_constraints` (0xd0-0xd3 exclusive as on Sandy
/// Bridge, see above).
const INTEL_IVB_EVENT_CONSTRAINTS: &[Constraint] = &[
    fixed(0x00c0, 0),
    fixed(0x003c, 1),
    fixed(0x0300, 2),
    uevent(0x0148, 0x4),
    uevent(0x0279, 0xf),
    uevent(0x019c, 0xf),
    uevent(0x02a3, 0xf),
    uevent(0x04a3, 0xf),
    uevent(0x05a3, 0xf),
    uevent(0x06a3, 0xf),
    uevent(0x08a3, 0x4),
    uevent(0x0ca3, 0x4),
    uevent(0x01c0, 0x2),
    event(0xd0, 0xf),
    event(0xd1, 0xf),
    event(0xd2, 0xf),
    event(0xd3, 0xf),
];

/// `intel_hsw_event_constraints` (0xd0-0xd3 exclusive, see Sandy
/// Bridge note).
const INTEL_HSW_EVENT_CONSTRAINTS: &[Constraint] = &[
    fixed(0x00c0, 0),
    fixed(0x003c, 1),
    fixed(0x0300, 2),
    uevent(0x0148, 0x4),
    uevent(0x01c0, 0x2),
    event(0xcd, 0x8),
    uevent(0x08a3, 0x4),
    uevent(0x0ca3, 0x4),
    uevent(0x04a3, 0xf),
    event(0xd0, 0xf),
    event(0xd1, 0xf),
    event(0xd2, 0xf),
    event(0xd3, 0xf),
];

/// `intel_bdw_event_constraints`.
const INTEL_BDW_EVENT_CONSTRAINTS: &[Constraint] = &[
    fixed(0x00c0, 0),
    fixed(0x003c, 1),
    fixed(0x0300, 2),
    uevent(0x0148, 0x4),
    ubit(0x08a3, 0x4),
    event(0xd0, 0xf),
    event(0xd1, 0xf),
    event(0xd2, 0xf),
    event(0xcd, 0xf),
];

/// `intel_skl_event_constraints`.
const INTEL_SKL_EVENT_CONSTRAINTS: &[Constraint] = &[
    fixed(0x00c0, 0),
    fixed(0x003c, 1),
    fixed(0x0300, 2),
    uevent(0x01c0, 0x2),
    event(0xd0, 0xf),
    event(0xd1, 0xf),
    event(0xd2, 0xf),
    event(0xcd, 0xf),
    event(0xc6, 0xf),
];

/// `intel_icl_event_constraints`.
const INTEL_ICL_EVENT_CONSTRAINTS: &[Constraint] = &[
    fixed(0x00c0, 0),
    fixed(0x01c0, 0),
    fixed(0x003c, 1),
    fixed(0x0300, 2),
    fixed(0x0400, 3),
    metric(0x8000, 0),
    metric(0x8100, 1),
    metric(0x8200, 2),
    metric(0x8300, 3),
    event_range(0x03, 0x0a, 0xf),
    event_range(0x1f, 0x28, 0xf),
    event(0x32, 0xf),
    event_range(0x48, 0x54, 0xf),
    event_range(0x60, 0x8b, 0xf),
    uevent(0x04a3, 0xff),
    uevent(0x10a3, 0xff),
    uevent(0x14a3, 0xff),
    event(0xa3, 0xf),
    event_range(0xa8, 0xb0, 0xf),
    event_range(0xb7, 0xbd, 0xf),
    event_range(0xd0, 0xe6, 0xf),
    event_range(0xf0, 0xf4, 0xf),
];

/// `intel_spr_event_constraints` (Sapphire/Emerald Rapids; the Golden
/// Cove table below differs in the PREC_DIST and REF_TSC_P entries).
const INTEL_SPR_EVENT_CONSTRAINTS: &[Constraint] = &[
    fixed(0x00c0, 0),
    fixed(0x01c0, 0),
    fixed(0x003c, 1),
    fixed(0x0300, 2),
    fixed(0x0400, 3),
    metric(0x8000, 0),
    metric(0x8100, 1),
    metric(0x8200, 2),
    metric(0x8300, 3),
    metric(0x8400, 4),
    metric(0x8500, 5),
    metric(0x8600, 6),
    metric(0x8700, 7),
    event(0x2e, 0xff),
    event(0x3c, 0xff),
    event_range(0x01, 0x8f, 0xf),
    uevent(0x01a3, 0xf),
    uevent(0x02a3, 0xf),
    uevent(0x08a3, 0xf),
    uevent(0x04a4, 0x1),
    uevent(0x08a4, 0x1),
    uevent(0x02cd, 0x1),
    event(0xce, 0x1),
    event_range(0xd0, 0xdf, 0xf),
    event_range(0x90, 0xfe, 0xff),
];

/// `intel_glc_event_constraints` (Golden Cove, `cpu_core`).
const INTEL_GLC_EVENT_CONSTRAINTS: &[Constraint] = &[
    fixed(0x00c0, 0),  // INST_RETIRED.ANY
    fixed(0x0100, 0),  // INST_RETIRED.PREC_DIST
    fixed(0x003c, 1),  // CPU_CLK_UNHALTED.CORE
    fixed(0x0300, 2),  // CPU_CLK_UNHALTED.REF
    fixed(0x013c, 2),  // CPU_CLK_UNHALTED.REF_TSC_P
    fixed(0x0400, 3),  // SLOTS
    metric(0x8000, 0), // INTEL_TD_METRIC_RETIRING
    metric(0x8100, 1), // INTEL_TD_METRIC_BAD_SPEC
    metric(0x8200, 2), // INTEL_TD_METRIC_FE_BOUND
    metric(0x8300, 3), // INTEL_TD_METRIC_BE_BOUND
    metric(0x8400, 4), // INTEL_TD_METRIC_HEAVY_OPS
    metric(0x8500, 5), // INTEL_TD_METRIC_BR_MISPREDICT
    metric(0x8600, 6), // INTEL_TD_METRIC_FETCH_LAT
    metric(0x8700, 7), // INTEL_TD_METRIC_MEM_BOUND
    event(0x2e, 0xff),
    event(0x3c, 0xff),
    // Generally event codes < 0x90 are restricted to counters 0-3.
    // The 0x2E and 0x3C are exception, which has no restriction.
    event_range(0x01, 0x8f, 0xf),
    uevent(0x01a3, 0xf),
    uevent(0x02a3, 0xf),
    uevent(0x08a3, 0xf),
    uevent(0x04a4, 0x1),
    uevent(0x08a4, 0x1),
    uevent(0x02cd, 0x1),
    event(0xce, 0x1),
    event_range(0xd0, 0xdf, 0xf),
    // Generally event codes >= 0x90 are likely to have no restrictions.
    event_range(0x90, 0xfe, 0xff),
];

/// `intel_grt_event_constraints` (Gracemont, `cpu_atom`).
const INTEL_GRT_EVENT_CONSTRAINTS: &[Constraint] = &[
    fixed(0x00c0, 0), // INST_RETIRED.ANY
    fixed(0x003c, 1), // CPU_CLK_UNHALTED.CORE
    fixed(0x0300, 2), // pseudo CPU_CLK_UNHALTED.REF
    fixed(0x013c, 2), // CPU_CLK_UNHALTED.REF_TSC_P
];

/// `intel_slm_event_constraints` (Silvermont/Airmont, Goldmont(+),
/// Tremont, Knights Landing/Mill: fixed counters only).
const INTEL_SLM_EVENT_CONSTRAINTS: &[Constraint] =
    &[fixed(0x00c0, 0), fixed(0x003c, 1), fixed(0x0300, 2)];

/// `intel_gen_event_constraints` (generic architectural perfmon v2-v4,
/// and Bonnell/Saltwell).
const INTEL_GEN_EVENT_CONSTRAINTS: &[Constraint] = &[
    fixed(0x00c0, 0), // INST_RETIRED.ANY
    fixed(0x003c, 1), // CPU_CLK_UNHALTED.CORE
    fixed(0x0300, 2), // CPU_CLK_UNHALTED.REF
];

/// `intel_v5_gen_event_constraints` (generic architectural perfmon v5+);
/// fixed counters 4 and up use the pseudo-encodings `n << 8`.
const INTEL_V5_GEN_EVENT_CONSTRAINTS: &[Constraint] = &[
    fixed(0x00c0, 0), // INST_RETIRED.ANY
    fixed(0x003c, 1), // CPU_CLK_UNHALTED.CORE
    fixed(0x0300, 2), // CPU_CLK_UNHALTED.REF
    fixed(0x0400, 3), // SLOTS
    fixed(0x0500, 4),
    fixed(0x0600, 5),
    fixed(0x0700, 6),
    fixed(0x0800, 7),
    fixed(0x0900, 8),
    fixed(0x0a00, 9),
    fixed(0x0b00, 10),
    fixed(0x0c00, 11),
    fixed(0x0d00, 12),
    fixed(0x0e00, 13),
    fixed(0x0f00, 14),
    fixed(0x1000, 15),
];

/// The static constraint table of `pmu` on `model` (Linux
/// `hybrid(pmu, event_constraints)`; `intel_v1_event_constraints` is empty).
fn constraint_table(model: PmuModel, pmu: CorePmu) -> &'static [Constraint] {
    match pmu {
        _ if model.amd => &[],
        CorePmu::Core => INTEL_GLC_EVENT_CONSTRAINTS,
        CorePmu::Atom => INTEL_GRT_EVENT_CONSTRAINTS,
        CorePmu::Cpu => match intel_uarch(model) {
            IntelUarch::Core => INTEL_CORE_EVENT_CONSTRAINTS,
            IntelUarch::Core2 => INTEL_CORE2_EVENT_CONSTRAINTS,
            IntelUarch::Nehalem => INTEL_NEHALEM_EVENT_CONSTRAINTS,
            IntelUarch::Westmere => INTEL_WESTMERE_EVENT_CONSTRAINTS,
            IntelUarch::SandyBridge | IntelUarch::SandyBridgeX => INTEL_SNB_EVENT_CONSTRAINTS,
            IntelUarch::IvyBridge | IntelUarch::IvyBridgeX => INTEL_IVB_EVENT_CONSTRAINTS,
            IntelUarch::Haswell => INTEL_HSW_EVENT_CONSTRAINTS,
            IntelUarch::Broadwell => INTEL_BDW_EVENT_CONSTRAINTS,
            IntelUarch::Skylake => INTEL_SKL_EVENT_CONSTRAINTS,
            IntelUarch::Icelake => INTEL_ICL_EVENT_CONSTRAINTS,
            IntelUarch::SapphireRapids => INTEL_SPR_EVENT_CONSTRAINTS,
            IntelUarch::Bonnell => INTEL_GEN_EVENT_CONSTRAINTS,
            IntelUarch::Silvermont
            | IntelUarch::Goldmont
            | IntelUarch::GoldmontPlus
            | IntelUarch::Tremont
            | IntelUarch::KnightsLanding => INTEL_SLM_EVENT_CONSTRAINTS,
            IntelUarch::Generic => match model.version {
                0 | 1 => &[],
                2..=4 => INTEL_GEN_EVENT_CONSTRAINTS,
                _ => INTEL_V5_GEN_EVENT_CONSTRAINTS,
            },
        },
    }
}

/// `use_fixed_pseudo_encoding`: a fixed event with event code 0 exists only
/// on its fixed counter.
const fn use_fixed_pseudo_encoding(code: u64) -> bool {
    code & 0xff == 0
}

/// `intel_pmu_has_cap(event, PERF_CAP_METRICS_IDX)`.
fn has_perf_metrics(model: PmuModel, pmu: CorePmu) -> bool {
    match pmu {
        CorePmu::Core => true,
        CorePmu::Atom => false,
        CorePmu::Cpu => model.perf_metrics,
    }
}

/// Whether the slots and metric events of `pmu` read PERF_METRICS
/// (`x86_pmu.num_topdown_events`, and the capability).
fn has_metric_events(model: PmuModel, pmu: CorePmu) -> bool {
    has_perf_metrics(model, pmu)
        && (pmu == CorePmu::Core
            || matches!(
                intel_uarch(model),
                IntelUarch::Icelake | IntelUarch::SapphireRapids
            ))
}

/// The counter class of `evtsel` on `pmu` (Linux
/// `x86_get_event_constraints`: the first matching constraint, else
/// `unconstrained`), in its static form: a non-pseudo fixed event may also
/// use any GP counter (`intel_pmu_check_event_constraints` extends the mask
/// with `cntr_mask`), a topdown constraint never does.
///
/// A slots constraint only becomes [`CounterClass::Slots`] on a PMU with
/// PERF_METRICS whose tables have the metric events too; the generic v5 one is a
/// plain fixed-3 event.
pub fn constraint_class(model: PmuModel, pmu: CorePmu, evtsel: u64) -> CounterClass {
    let Some(c) = constraint_table(model, pmu)
        .iter()
        .find(|c| c.matches(evtsel))
    else {
        return CounterClass::Counter {
            gp_mask: ANY_GP,
            fixed: None,
        };
    };
    let metric_bits = c.idxmsk >> INTEL_PMC_IDX_METRIC_BASE;
    if metric_bits != 0 {
        return CounterClass::Metric(metric_bits.trailing_zeros() as u8);
    }
    let fixed_bits = (c.idxmsk >> INTEL_PMC_IDX_FIXED) & 0xffff;
    if fixed_bits != 0 {
        let n = fixed_bits.trailing_zeros() as u8;
        if has_metric_events(model, pmu) && c.idxmsk & INTEL_PMC_MSK_TOPDOWN != 0 {
            return CounterClass::Slots;
        }
        let gp_mask = if c.idxmsk & INTEL_PMC_MSK_TOPDOWN != 0 || use_fixed_pseudo_encoding(c.code)
        {
            0
        } else {
            ANY_GP
        };
        return CounterClass::Counter {
            gp_mask,
            fixed: Some(n),
        };
    }
    CounterClass::Counter {
        gp_mask: c.idxmsk as u16,
        fixed: None,
    }
}

/// `intel_pmu_check_event_constraints` against one CPU's counters: the GP
/// counters (bit N = PMC N) and the fixed counter `class` may use there,
/// given its GP mask `gp_present` and fixed mask `fixed_present`. A
/// slots/metric class reports fixed counter 3 (the counter it reads) and
/// no GP counter. `(0, None)` means the event can never be scheduled on
/// this CPU (Linux: weight 0, `validate_event` -> `-EINVAL`).
pub fn schedulable(class: CounterClass, gp_present: u32, fixed_present: u32) -> (u32, Option<u8>) {
    match class {
        CounterClass::Counter { gp_mask, fixed } => (
            u32::from(gp_mask) & gp_present,
            // #3357 consumer wiring: fixed counter 0 is the
            // scheduler's reserved retired-instruction clock, so
            // perf never claims it; INST_RETIRED falls back to a
            // programmable counter (its class carries ANY_GP),
            // which counts instead of reading exactly 0.
            fixed.filter(|&n| {
                n < 32
                    && fixed_present & (1 << n) != 0
                    && perf_wiring::fixed_counter_route(n == 0, true)
                        == perf_wiring::FixedCounterRoute::ClaimFixed
            }),
        ),
        CounterClass::Slots | CounterClass::Metric(_) => {
            (0, (fixed_present & (1 << 3) != 0).then_some(3))
        }
    }
}

// ── Extra registers (arch/x86/events/intel/core.c *_extra_regs) ──────

/// Linux `enum extra_reg_type` members the core PMUs here use; each is one
/// shared MSR per logical CPU (`struct er_account`; Golden Cove sets
/// `PMU_FL_NO_HT_SHARING`, Gracemont has no SMT).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ExtraRegIdx {
    /// `EXTRA_REG_RSP_0`: MSR_OFFCORE_RSP_0.
    Rsp0 = 0,
    /// `EXTRA_REG_RSP_1`: MSR_OFFCORE_RSP_1.
    Rsp1 = 1,
    /// `EXTRA_REG_LDLAT`: MSR_PEBS_LD_LAT_THRESHOLD.
    Ldlat = 2,
    /// `EXTRA_REG_FE`: MSR_PEBS_FRONTEND.
    Fe = 3,
}

/// Number of [`ExtraRegIdx`] values.
pub const EXTRA_REG_MAX: usize = 4;

/// `MSR_OFFCORE_RSP_0`.
pub const MSR_OFFCORE_RSP_0: u32 = 0x1a6;
/// `MSR_OFFCORE_RSP_1`.
pub const MSR_OFFCORE_RSP_1: u32 = 0x1a7;
/// `MSR_PEBS_LD_LAT_THRESHOLD`.
pub const MSR_PEBS_LD_LAT_THRESHOLD: u32 = 0x3f6;
/// `MSR_PEBS_FRONTEND`.
pub const MSR_PEBS_FRONTEND: u32 = 0x3f7;

/// `struct extra_reg`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ExtraReg {
    /// The event (+ umask) the register belongs to.
    pub event: u64,
    /// The config bits compared with `event`.
    pub config_mask: u64,
    /// The config1 bits the register accepts.
    pub valid_mask: u64,
    /// The MSR programmed with config1.
    pub msr: u32,
    /// The shared-register slot.
    pub idx: ExtraRegIdx,
}

/// `INTEL_UEVENT_EXTRA_REG(event, msr, vm, idx)`.
const fn uevent_extra_reg(event: u64, msr: u32, valid_mask: u64, idx: ExtraRegIdx) -> ExtraReg {
    ExtraReg {
        event,
        config_mask: INTEL_ARCH_EVENT_MASK,
        valid_mask,
        msr,
        idx,
    }
}

/// `intel_glc_extra_regs`.
const INTEL_GLC_EXTRA_REGS: &[ExtraReg] = &[
    uevent_extra_reg(0x012a, MSR_OFFCORE_RSP_0, 0x3f_ffff_ffff, ExtraRegIdx::Rsp0),
    uevent_extra_reg(0x012b, MSR_OFFCORE_RSP_1, 0x3f_ffff_ffff, ExtraRegIdx::Rsp1),
    // INTEL_UEVENT_PEBS_LDLAT_EXTRA_REG(0x01cd)
    uevent_extra_reg(
        0x01cd,
        MSR_PEBS_LD_LAT_THRESHOLD,
        0xffff,
        ExtraRegIdx::Ldlat,
    ),
    uevent_extra_reg(0x01c6, MSR_PEBS_FRONTEND, 0x7f_ff1f, ExtraRegIdx::Fe),
    uevent_extra_reg(0x40ad, MSR_PEBS_FRONTEND, 0x7, ExtraRegIdx::Fe),
    uevent_extra_reg(0x04c2, MSR_PEBS_FRONTEND, 0x8, ExtraRegIdx::Fe),
];

/// `intel_grt_extra_regs`.
const INTEL_GRT_EXTRA_REGS: &[ExtraReg] = &[
    // must define OFFCORE_RSP_X first, see intel_fixup_er()
    uevent_extra_reg(0x01b7, MSR_OFFCORE_RSP_0, 0x3f_ffff_ffff, ExtraRegIdx::Rsp0),
    uevent_extra_reg(0x02b7, MSR_OFFCORE_RSP_1, 0x3f_ffff_ffff, ExtraRegIdx::Rsp1),
    // INTEL_UEVENT_PEBS_LDLAT_EXTRA_REG(0x5d0)
    uevent_extra_reg(
        0x05d0,
        MSR_PEBS_LD_LAT_THRESHOLD,
        0xffff,
        ExtraRegIdx::Ldlat,
    ),
];

/// `INTEL_UEVENT_PEBS_LDLAT_EXTRA_REG(event)`.
const fn ldlat_extra_reg(event: u64) -> ExtraReg {
    uevent_extra_reg(event, MSR_PEBS_LD_LAT_THRESHOLD, 0xffff, ExtraRegIdx::Ldlat)
}

/// `intel_nehalem_extra_regs` (no RSP_1: `PMU_FL_HAS_RSP_1` unset).
const INTEL_NEHALEM_EXTRA_REGS: &[ExtraReg] = &[
    uevent_extra_reg(0x01b7, MSR_OFFCORE_RSP_0, 0xffff, ExtraRegIdx::Rsp0),
    ldlat_extra_reg(0x100b),
];

/// `intel_westmere_extra_regs`.
const INTEL_WESTMERE_EXTRA_REGS: &[ExtraReg] = &[
    uevent_extra_reg(0x01b7, MSR_OFFCORE_RSP_0, 0xffff, ExtraRegIdx::Rsp0),
    uevent_extra_reg(0x01bb, MSR_OFFCORE_RSP_1, 0xffff, ExtraRegIdx::Rsp1),
    ldlat_extra_reg(0x100b),
];

/// `intel_knl_extra_regs`.
const INTEL_KNL_EXTRA_REGS: &[ExtraReg] = &[
    uevent_extra_reg(0x01b7, MSR_OFFCORE_RSP_0, 0x79_9ffb_b6e7, ExtraRegIdx::Rsp0),
    uevent_extra_reg(0x02b7, MSR_OFFCORE_RSP_1, 0x39_9ffb_ffe7, ExtraRegIdx::Rsp1),
];

/// `intel_snb_extra_regs`.
const INTEL_SNB_EXTRA_REGS: &[ExtraReg] = &[
    uevent_extra_reg(0x01b7, MSR_OFFCORE_RSP_0, 0x3f_807f_8fff, ExtraRegIdx::Rsp0),
    uevent_extra_reg(0x01bb, MSR_OFFCORE_RSP_1, 0x3f_807f_8fff, ExtraRegIdx::Rsp1),
    ldlat_extra_reg(0x01cd),
];

/// `intel_snbep_extra_regs` (Sandy/Ivy Bridge X, Haswell, Broadwell).
const INTEL_SNBEP_EXTRA_REGS: &[ExtraReg] = &[
    uevent_extra_reg(0x01b7, MSR_OFFCORE_RSP_0, 0x3f_ffff_8fff, ExtraRegIdx::Rsp0),
    uevent_extra_reg(0x01bb, MSR_OFFCORE_RSP_1, 0x3f_ffff_8fff, ExtraRegIdx::Rsp1),
    ldlat_extra_reg(0x01cd),
];

/// `intel_skl_extra_regs`.
const INTEL_SKL_EXTRA_REGS: &[ExtraReg] = &[
    uevent_extra_reg(0x01b7, MSR_OFFCORE_RSP_0, 0x3f_ffff_8fff, ExtraRegIdx::Rsp0),
    uevent_extra_reg(0x01bb, MSR_OFFCORE_RSP_1, 0x3f_ffff_8fff, ExtraRegIdx::Rsp1),
    ldlat_extra_reg(0x01cd),
    uevent_extra_reg(0x01c6, MSR_PEBS_FRONTEND, 0x7f_ff17, ExtraRegIdx::Fe),
];

/// `intel_icl_extra_regs`.
const INTEL_ICL_EXTRA_REGS: &[ExtraReg] = &[
    uevent_extra_reg(0x01b7, MSR_OFFCORE_RSP_0, 0x3f_ffff_bfff, ExtraRegIdx::Rsp0),
    uevent_extra_reg(0x01bb, MSR_OFFCORE_RSP_1, 0x3f_ffff_bfff, ExtraRegIdx::Rsp1),
    ldlat_extra_reg(0x01cd),
    uevent_extra_reg(0x01c6, MSR_PEBS_FRONTEND, 0x7f_ff17, ExtraRegIdx::Fe),
];

/// `intel_spr_extra_regs`.
const INTEL_SPR_EXTRA_REGS: &[ExtraReg] = &[
    uevent_extra_reg(0x012a, MSR_OFFCORE_RSP_0, 0x3f_ffff_ffff, ExtraRegIdx::Rsp0),
    uevent_extra_reg(0x012b, MSR_OFFCORE_RSP_1, 0x3f_ffff_ffff, ExtraRegIdx::Rsp1),
    ldlat_extra_reg(0x01cd),
    uevent_extra_reg(0x01c6, MSR_PEBS_FRONTEND, 0x7f_ff17, ExtraRegIdx::Fe),
    uevent_extra_reg(0x40ad, MSR_PEBS_FRONTEND, 0x7, ExtraRegIdx::Fe),
    uevent_extra_reg(0x04c2, MSR_PEBS_FRONTEND, 0x8, ExtraRegIdx::Fe),
];

/// `intel_slm_extra_regs`.
const INTEL_SLM_EXTRA_REGS: &[ExtraReg] = &[
    uevent_extra_reg(0x01b7, MSR_OFFCORE_RSP_0, 0x76_8005_ffff, ExtraRegIdx::Rsp0),
    uevent_extra_reg(0x02b7, MSR_OFFCORE_RSP_1, 0x36_8005_ffff, ExtraRegIdx::Rsp1),
];

/// `intel_glm_extra_regs` (Goldmont and Goldmont Plus).
const INTEL_GLM_EXTRA_REGS: &[ExtraReg] = &[
    uevent_extra_reg(0x01b7, MSR_OFFCORE_RSP_0, 0x76_0005_ffbf, ExtraRegIdx::Rsp0),
    uevent_extra_reg(0x02b7, MSR_OFFCORE_RSP_1, 0x36_0005_ffbf, ExtraRegIdx::Rsp1),
];

/// `intel_tnt_extra_regs`.
const INTEL_TNT_EXTRA_REGS: &[ExtraReg] = &[
    uevent_extra_reg(
        0x01b7,
        MSR_OFFCORE_RSP_0,
        0x800f_f0ff_ffff_9fff,
        ExtraRegIdx::Rsp0,
    ),
    uevent_extra_reg(
        0x02b7,
        MSR_OFFCORE_RSP_1,
        0x00ff_0fff_ffff_9fff,
        ExtraRegIdx::Rsp1,
    ),
];

/// `hybrid(pmu, extra_regs)`, and the per-model `x86_pmu.extra_regs`
/// for the non-hybrid `cpu` PMU (none on Core/Core2/Bonnell/generic).
pub fn extra_regs(model: PmuModel, pmu: CorePmu) -> &'static [ExtraReg] {
    match pmu {
        _ if model.amd => &[],
        CorePmu::Core => INTEL_GLC_EXTRA_REGS,
        CorePmu::Atom => INTEL_GRT_EXTRA_REGS,
        CorePmu::Cpu => match intel_uarch(model) {
            IntelUarch::Nehalem => INTEL_NEHALEM_EXTRA_REGS,
            IntelUarch::Westmere => INTEL_WESTMERE_EXTRA_REGS,
            IntelUarch::SandyBridge | IntelUarch::IvyBridge => INTEL_SNB_EXTRA_REGS,
            IntelUarch::SandyBridgeX
            | IntelUarch::IvyBridgeX
            | IntelUarch::Haswell
            | IntelUarch::Broadwell => INTEL_SNBEP_EXTRA_REGS,
            IntelUarch::Skylake => INTEL_SKL_EXTRA_REGS,
            IntelUarch::Icelake => INTEL_ICL_EXTRA_REGS,
            IntelUarch::SapphireRapids => INTEL_SPR_EXTRA_REGS,
            IntelUarch::Silvermont => INTEL_SLM_EXTRA_REGS,
            IntelUarch::Goldmont | IntelUarch::GoldmontPlus => INTEL_GLM_EXTRA_REGS,
            IntelUarch::Tremont => INTEL_TNT_EXTRA_REGS,
            IntelUarch::KnightsLanding => INTEL_KNL_EXTRA_REGS,
            IntelUarch::Generic | IntelUarch::Core | IntelUarch::Core2 | IntelUarch::Bonnell => &[],
        },
    }
}

/// The extra register `config` uses on `pmu` (the lookup half of
/// `x86_pmu_extra_regs`).
pub fn extra_reg_for(model: PmuModel, pmu: CorePmu, config: u64) -> Option<ExtraReg> {
    extra_regs(model, pmu)
        .iter()
        .copied()
        .find(|er| er.event == config & er.config_mask)
}

/// `intel_alt_er`: the other OFFCORE_RSP register an offcore event may move
/// to when its own holds a different config (both glc and grt set
/// `PMU_FL_HAS_RSP_1`), if `config1` is valid there. `intel_fixup_er`
/// then rewrites the event code to the alternative's.
pub fn alt_extra_reg(
    model: PmuModel,
    pmu: CorePmu,
    er: ExtraReg,
    config1: u64,
) -> Option<ExtraReg> {
    let alt = match er.idx {
        ExtraRegIdx::Rsp0 => ExtraRegIdx::Rsp1,
        ExtraRegIdx::Rsp1 => ExtraRegIdx::Rsp0,
        _ => return None,
    };
    extra_regs(model, pmu)
        .iter()
        .copied()
        .find(|e| e.idx == alt)
        .filter(|e| config1 & !e.valid_mask == 0)
}

// ── hw_cache_event_ids ───────────────────────────────────────────────

type CacheTable = [[[i64; 2]; 3]; 7];

/// `C(LL)` and `C(NODE)` (the cache types with extra-register entries;
/// the table rows are L1D, L1I, LL, DTLB, ITLB, BPU, NODE).
const LL: usize = 2;
const NODE: usize = 6;

/// `glc_hw_cache_event_ids` (`[type][op][result]`, 0 = -ENOENT, -1 = -EINVAL).
const GLC_HW_CACHE_EVENT_IDS: CacheTable = [
    // L1D: read, write, prefetch
    [[0x81d0, 0xe124], [0x82d0, 0], [0, 0]],
    // L1I
    [[0, 0xe424], [-1, -1], [0, 0]],
    // LL
    [[0x12a, 0x12a], [0x12a, 0x12a], [0, 0]],
    // DTLB
    [[0x81d0, 0xe12], [0x82d0, 0xe13], [0, 0]],
    // ITLB
    [[-1, 0xe11], [-1, -1], [-1, -1]],
    // BPU
    [[0x4c4, 0x4c5], [-1, -1], [-1, -1]],
    // NODE
    [[0x12a, 0x12a], [0, 0], [0, 0]],
];

/// `glc_hw_cache_extra_regs`.
const GLC_HW_CACHE_EXTRA_REGS: CacheTable = {
    let mut t = [[[0; 2]; 3]; 7];
    t[LL][0] = [0x10001, 0x3f_bfc0_0001];
    t[LL][1] = [0x3f_3ffc_0002, 0x3f_3fc0_0002];
    t[NODE][0] = [0x1_0c00_0001, 0x3f_b300_0001];
    t
};

/// `glp_hw_cache_event_ids` with `intel_pmu_init_grt`'s override
/// `[C(ITLB)][C(OP_READ)][C(RESULT_ACCESS)] = -1`.
const GRT_HW_CACHE_EVENT_IDS: CacheTable = [
    // L1D: MEM_UOPS_RETIRED.ALL_LOADS / ALL_STORES
    [[0x81d0, 0], [0x82d0, 0], [0, 0]],
    // L1I: ICACHE.ACCESSES / ICACHE.MISSES
    [[0x0380, 0x0280], [-1, -1], [0, 0]],
    // LL: OFFCORE_RESPONSE
    [[0x1b7, 0x1b7], [0x1b7, 0x1b7], [0, 0]],
    // DTLB: DTLB_LOAD_MISSES.WALK_COMPLETED / DTLB_STORE_MISSES.WALK_COMPLETED
    [[0x81d0, 0xe08], [0x82d0, 0xe49], [0, 0]],
    // ITLB: read access overridden to -1 (was INST_RETIRED.ANY_P), ITLB.MISS
    [[-1, 0x0481], [-1, -1], [-1, -1]],
    // BPU: BR_INST_RETIRED.ALL_BRANCHES / BR_MISP_RETIRED.ALL_BRANCHES
    [[0x00c4, 0x00c5], [-1, -1], [-1, -1]],
    // NODE
    [[0, 0], [0, 0], [0, 0]],
];

/// `TNT_DEMAND_READ` (`GLM_DEMAND_DATA_RD`).
const TNT_DEMAND_READ: i64 = 1 << 0;
/// `TNT_DEMAND_WRITE` (`GLM_DEMAND_RFO`).
const TNT_DEMAND_WRITE: i64 = 1 << 1;
/// `TNT_LLC_ACCESS` (`GLM_ANY_RESPONSE`).
const TNT_LLC_ACCESS: i64 = 1 << 16;
/// `TNT_LLC_MISS`: `TNT_SNP_ANY | SNB_NON_DRAM | TNT_LOCAL_DRAM` (snoop
/// bits 32-36, non-DRAM bit 37, local DRAM bit 26).
const TNT_LLC_MISS: i64 = (0x1f << 32) | (1 << 37) | (1 << 26);

/// `tnt_hw_cache_extra_regs` (what `intel_pmu_init_grt` installs).
const TNT_HW_CACHE_EXTRA_REGS: CacheTable = {
    let mut t = [[[0; 2]; 3]; 7];
    t[LL][0] = [
        TNT_DEMAND_READ | TNT_LLC_ACCESS,
        TNT_DEMAND_READ | TNT_LLC_MISS,
    ];
    t[LL][1] = [
        TNT_DEMAND_WRITE | TNT_LLC_ACCESS,
        TNT_DEMAND_WRITE | TNT_LLC_MISS,
    ];
    t
};

/// `skl_hw_cache_event_ids` (Skylake/Kaby/Coffee/Comet Lake; Ice/Tiger/
/// Rocket Lake reuse it with ITLB read access overridden to -1, see
/// [`ICL_HW_CACHE_EVENT_IDS`]).
const SKL_HW_CACHE_EVENT_IDS: CacheTable = [
    [[0x81d0, 0x151], [0x82d0, 0], [0, 0]],
    [[0, 0x283], [-1, -1], [0, 0]],
    [[0x1b7, 0x1b7], [0x1b7, 0x1b7], [0, 0]],
    [[0x81d0, 0xe08], [0x82d0, 0xe49], [0, 0]],
    [[0x2085, 0xe85], [-1, -1], [-1, -1]],
    [[0xc4, 0xc5], [-1, -1], [-1, -1]],
    [[0x1b7, 0x1b7], [0x1b7, 0x1b7], [0, 0]],
];

/// `skl_hw_cache_extra_regs`: SKL_DEMAND_DATA_RD/RFO bits 0/1,
/// SKL_ANY_RESPONSE bit 16, SKL_SUPPLIER_NONE bit 17, SKL_L3_MISS bits
/// 26-29, SKL_ANY_SNOOP bits 30-37, SKL_SNOOP_DRAM bits 30-36.
const SKL_HW_CACHE_EXTRA_REGS: CacheTable = {
    let mut t = [[[0; 2]; 3]; 7];
    let any_snoop = 0xff << 30;
    let snoop_dram = 0x7f << 30;
    let l3_miss = 0xf << 26;
    t[LL][0] = [
        1 | (1 << 16) | any_snoop,
        1 | l3_miss | any_snoop | (1 << 17),
    ];
    t[LL][1] = [
        2 | (1 << 16) | any_snoop,
        2 | l3_miss | any_snoop | (1 << 17),
    ];
    t[NODE][0] = [1 | (1 << 26) | snoop_dram, 1 | (0x7 << 27) | snoop_dram];
    t[NODE][1] = [2 | (1 << 26) | snoop_dram, 2 | (0x7 << 27) | snoop_dram];
    t
};

/// `skl_hw_cache_event_ids` with the Ice Lake case's override
/// `[C(ITLB)][C(OP_READ)][C(RESULT_ACCESS)] = -1`.
const ICL_HW_CACHE_EVENT_IDS: CacheTable = {
    let mut t = SKL_HW_CACHE_EVENT_IDS;
    t[4][0][0] = -1;
    t
};

/// `snb_hw_cache_event_ids` (Sandy Bridge; Ivy Bridge overrides DTLB
/// read miss, see [`IVB_HW_CACHE_EVENT_IDS`]).
const SNB_HW_CACHE_EVENT_IDS: CacheTable = [
    [[0xf1d0, 0x151], [0xf2d0, 0x851], [0, 0x24e]],
    [[0, 0x280], [-1, -1], [0, 0]],
    [[0x1b7, 0x1b7], [0x1b7, 0x1b7], [0x1b7, 0x1b7]],
    [[0x81d0, 0x108], [0x82d0, 0x149], [0, 0]],
    [[0x1085, 0x185], [-1, -1], [-1, -1]],
    [[0xc4, 0xc5], [-1, -1], [-1, -1]],
    [[0x1b7, 0x1b7], [0x1b7, 0x1b7], [0x1b7, 0x1b7]],
];

/// `snb_hw_cache_event_ids` with the Ivy Bridge override
/// `[C(DTLB)][C(OP_READ)][C(RESULT_MISS)] = 0x8108`.
const IVB_HW_CACHE_EVENT_IDS: CacheTable = {
    let mut t = SNB_HW_CACHE_EVENT_IDS;
    t[3][0][1] = 0x8108;
    t
};

/// `snb_hw_cache_extra_regs`: SNB_DMND_READ bits 0+7, SNB_DMND_WRITE
/// bits 1+8, SNB_DMND_PREFETCH bits 4+5, SNB_L3_ACCESS bit 16,
/// SNB_DRAM_ANY = local bit 22 | remote bits 23-30 | SNB_SNP_ANY bits
/// 31-36, SNB_L3_MISS = SNB_DRAM_ANY | non-DRAM bit 37.
const SNB_HW_CACHE_EXTRA_REGS: CacheTable = {
    let mut t = [[[0; 2]; 3]; 7];
    let dram_any = (1 << 22) | (0xff << 23) | (0x3f << 31);
    let dram_remote = (0xff << 23) | (0x3f << 31);
    let l3_miss = dram_any | (1 << 37);
    let dmnd_read = (1 << 0) | (1 << 7);
    let dmnd_write = (1 << 1) | (1 << 8);
    let dmnd_prefetch = (1 << 4) | (1 << 5);
    t[LL][0] = [dmnd_read | (1 << 16), dmnd_read | l3_miss];
    t[NODE][0] = [dmnd_read | dram_any, dmnd_read | dram_remote];
    t[LL][1] = [dmnd_write | (1 << 16), dmnd_write | l3_miss];
    t[NODE][1] = [dmnd_write | dram_any, dmnd_write | dram_remote];
    t[LL][2] = [dmnd_prefetch | (1 << 16), dmnd_prefetch | l3_miss];
    t[NODE][2] = [dmnd_prefetch | dram_any, dmnd_prefetch | dram_remote];
    t
};

/// `hsw_hw_cache_event_ids` (Haswell and Broadwell).
const HSW_HW_CACHE_EVENT_IDS: CacheTable = [
    [[0x81d0, 0x151], [0x82d0, 0], [0, 0]],
    [[0, 0x280], [-1, -1], [0, 0]],
    [[0x1b7, 0x1b7], [0x1b7, 0x1b7], [0, 0]],
    [[0x81d0, 0x108], [0x82d0, 0x149], [0, 0]],
    [[0x6085, 0x185], [-1, -1], [-1, -1]],
    [[0xc4, 0xc5], [-1, -1], [-1, -1]],
    [[0x1b7, 0x1b7], [0x1b7, 0x1b7], [0, 0]],
];

/// `hsw_hw_cache_extra_regs`: HSW_DEMAND_READ/WRITE bits 0/1,
/// HSW_LLC_ACCESS bit 16, HSW_L3_MISS bits 22+27+28+29,
/// HSW_ANY_SNOOP bits 31-37, HSW_SNOOP_DRAM bits 31-36.
const HSW_HW_CACHE_EXTRA_REGS: CacheTable = {
    let mut t = [[[0; 2]; 3]; 7];
    let any_snoop = 0x7f << 31;
    let snoop_dram = 0x3f << 31;
    let l3_miss = (1 << 22) | (0x7 << 27);
    t[LL][0] = [1 | (1 << 16), 1 | l3_miss | any_snoop];
    t[LL][1] = [2 | (1 << 16), 2 | l3_miss | any_snoop];
    t[NODE][0] = [1 | (1 << 22) | snoop_dram, 1 | (0x7 << 27) | snoop_dram];
    t[NODE][1] = [2 | (1 << 22) | snoop_dram, 2 | (0x7 << 27) | snoop_dram];
    t
};

/// Broadwell's `hsw_hw_cache_extra_regs` with the four overrides Linux
/// applies in the Broadwell case (L3_MISS_LOCAL is bit 26 there, not
/// bit 22, and the snoop mask drops non-DRAM bit 37).
const BDW_HW_CACHE_EXTRA_REGS: CacheTable = {
    let mut t = HSW_HW_CACHE_EXTRA_REGS;
    let snoop_dram = 0x3f << 31;
    let bdw_l3_miss = 0xf << 26;
    t[LL][0][1] = 1 | bdw_l3_miss | snoop_dram;
    t[LL][1][1] = 2 | bdw_l3_miss | snoop_dram;
    t[NODE][0][0] = 1 | (1 << 26) | snoop_dram;
    t[NODE][1][0] = 2 | (1 << 26) | snoop_dram;
    t
};

/// `westmere_hw_cache_event_ids` (extra regs are Nehalem's).
const WESTMERE_HW_CACHE_EVENT_IDS: CacheTable = [
    [[0x10b, 0x151], [0x20b, 0x251], [0x14e, 0x24e]],
    [[0x380, 0x280], [-1, -1], [0, 0]],
    [[0x1b7, 0x1b7], [0x1b7, 0x1b7], [0x1b7, 0x1b7]],
    [[0x10b, 0x108], [0x20b, 0x10c], [0, 0]],
    [[0x1c0, 0x185], [-1, -1], [-1, -1]],
    [[0xc4, 0x3e8], [-1, -1], [-1, -1]],
    [[0x1b7, 0x1b7], [0x1b7, 0x1b7], [0x1b7, 0x1b7]],
];

/// `nehalem_hw_cache_event_ids`.
const NEHALEM_HW_CACHE_EVENT_IDS: CacheTable = [
    [[0x10b, 0x151], [0x20b, 0x251], [0x14e, 0x24e]],
    [[0x380, 0x280], [-1, -1], [0, 0]],
    [[0x1b7, 0x1b7], [0x1b7, 0x1b7], [0x1b7, 0x1b7]],
    [[0xf40, 0x108], [0xf41, 0x10c], [0, 0]],
    [[0x1c0, 0x20c8], [-1, -1], [-1, -1]],
    [[0xc4, 0x3e8], [-1, -1], [-1, -1]],
    [[0x1b7, 0x1b7], [0x1b7, 0x1b7], [0x1b7, 0x1b7]],
];

/// `nehalem_hw_cache_extra_regs` (also Westmere's): NHM_DMND_READ bit
/// 0, NHM_DMND_WRITE bits 1+3, NHM_DMND_PREFETCH bits 4+5, NHM_L3_HIT
/// bits 8+9+10, NHM_L3_MISS bits 12+13+14+15, NHM_LOCAL bits 12+14,
/// NHM_REMOTE bit 13.
const NEHALEM_HW_CACHE_EXTRA_REGS: CacheTable = {
    let mut t = [[[0; 2]; 3]; 7];
    let l3_hit = (1 << 8) | (1 << 9) | (1 << 10);
    let l3_miss = (1 << 12) | (1 << 13) | (1 << 14) | (1 << 15);
    let dmnd_read = 1;
    let dmnd_write = (1 << 1) | (1 << 3);
    let dmnd_prefetch = (1 << 4) | (1 << 5);
    t[LL][0] = [dmnd_read | l3_hit | l3_miss, dmnd_read | l3_miss];
    t[NODE][0] = [
        dmnd_read | (1 << 12) | (1 << 14) | (1 << 13),
        dmnd_read | (1 << 13),
    ];
    t[LL][1] = [dmnd_write | l3_hit | l3_miss, dmnd_write | l3_miss];
    t[NODE][1] = [
        dmnd_write | (1 << 12) | (1 << 14) | (1 << 13),
        dmnd_write | (1 << 13),
    ];
    t[LL][2] = [dmnd_prefetch | l3_hit | l3_miss, dmnd_prefetch | l3_miss];
    t[NODE][2] = [
        dmnd_prefetch | (1 << 12) | (1 << 14) | (1 << 13),
        dmnd_prefetch | (1 << 13),
    ];
    t
};

/// `core2_hw_cache_event_ids` (NODE row is all zero in Linux).
const CORE2_HW_CACHE_EVENT_IDS: CacheTable = [
    [[0xf40, 0x140], [0xf41, 0x141], [0x104e, 0]],
    [[0x80, 0x81], [-1, -1], [0, 0]],
    [[0x4f29, 0x4129], [0x4f2a, 0x412a], [0, 0]],
    [[0xf40, 0x208], [0xf41, 0x808], [0, 0]],
    [[0xc0, 0x1282], [-1, -1], [-1, -1]],
    [[0xc4, 0xc5], [-1, -1], [-1, -1]],
    [[0, 0], [0, 0], [0, 0]],
];

/// `atom_hw_cache_event_ids` (Bonnell/Saltwell; NODE all zero).
const ATOM_HW_CACHE_EVENT_IDS: CacheTable = [
    [[0x2140, 0], [0x2240, 0], [0, 0]],
    [[0x380, 0x280], [-1, -1], [0, 0]],
    [[0x4f29, 0x4129], [0x4f2a, 0x412a], [0, 0]],
    [[0x2140, 0x508], [0x2240, 0x608], [0, 0]],
    [[0xc0, 0x282], [-1, -1], [-1, -1]],
    [[0xc4, 0xc5], [-1, -1], [-1, -1]],
    [[0, 0], [0, 0], [0, 0]],
];

/// `slm_hw_cache_event_ids` (Silvermont/Airmont; Knights Landing/Mill
/// reuse it; NODE all zero).
const SLM_HW_CACHE_EVENT_IDS: CacheTable = [
    [[0, 0x104], [0, 0], [0, 0]],
    [[0x380, 0x280], [-1, -1], [0, 0]],
    [[0x1b7, 0], [0x1b7, 0x1b7], [0x1b7, 0x1b7]],
    [[0, 0x804], [0, 0], [0, 0]],
    [[0xc0, 0x40205], [-1, -1], [-1, -1]],
    [[0xc4, 0xc5], [-1, -1], [-1, -1]],
    [[0, 0], [0, 0], [0, 0]],
];

/// `slm_hw_cache_extra_regs`: SLM_DMND_READ/WRITE bits 0/1,
/// SLM_DMND_PREFETCH bits 4+5, SLM_LLC_ACCESS bit 16, SLM_LLC_MISS =
/// snoop bits 31+33+34+36 | non-DRAM bit 37. LL read miss is 0 in
/// both Linux tables.
const SLM_HW_CACHE_EXTRA_REGS: CacheTable = {
    let mut t = [[[0; 2]; 3]; 7];
    let llc_miss = (1 << 31) | (1 << 33) | (1 << 34) | (1 << 36) | (1 << 37);
    t[LL][0] = [1 | (1 << 16), 0];
    t[LL][1] = [2 | (1 << 16), 2 | llc_miss];
    t[LL][2] = [
        ((1 << 4) | (1 << 5)) | (1 << 16),
        ((1 << 4) | (1 << 5)) | llc_miss,
    ];
    t
};

/// `knl_hw_cache_extra_regs`: like Silvermont's, with KNL_L2_MISS =
/// other-tile L2 hit bits 19+20 | DRAM bits 21-24 | SNB_SNP_ANY bits
/// 31-36 | non-DRAM bit 37.
const KNL_HW_CACHE_EXTRA_REGS: CacheTable = {
    let mut t = [[[0; 2]; 3]; 7];
    let l2_miss = (1 << 19) | (1 << 20) | (0xf << 21) | (0x3f << 31) | (1 << 37);
    t[LL][0] = [1 | (1 << 16), 0];
    t[LL][1] = [2 | (1 << 16), 2 | l2_miss];
    t[LL][2] = [
        ((1 << 4) | (1 << 5)) | (1 << 16),
        ((1 << 4) | (1 << 5)) | l2_miss,
    ];
    t
};

/// `glm_hw_cache_event_ids` (Goldmont; NODE all zero).
const GLM_HW_CACHE_EVENT_IDS: CacheTable = [
    [[0x81d0, 0], [0x82d0, 0], [0, 0]],
    [[0x380, 0x280], [-1, -1], [0, 0]],
    [[0x1b7, 0x1b7], [0x1b7, 0x1b7], [0x1b7, 0x1b7]],
    [[0x81d0, 0], [0x82d0, 0], [0, 0]],
    [[0xc0, 0x481], [-1, -1], [-1, -1]],
    [[0xc4, 0xc5], [-1, -1], [-1, -1]],
    [[0, 0], [0, 0], [0, 0]],
];

/// `glm_hw_cache_extra_regs`: GLM_DEMAND_READ/WRITE bits 0/1,
/// GLM_DEMAND_PREFETCH bits 4+5, GLM_LLC_ACCESS bit 16, GLM_LLC_MISS
/// = snoop bits 33+34+36 | non-DRAM bit 37.
const GLM_HW_CACHE_EXTRA_REGS: CacheTable = {
    let mut t = [[[0; 2]; 3]; 7];
    let llc_miss = (1 << 33) | (1 << 34) | (1 << 36) | (1 << 37);
    t[LL][0] = [1 | (1 << 16), 1 | llc_miss];
    t[LL][1] = [2 | (1 << 16), 2 | llc_miss];
    t[LL][2] = [
        ((1 << 4) | (1 << 5)) | (1 << 16),
        ((1 << 4) | (1 << 5)) | llc_miss,
    ];
    t
};

/// `glp_hw_cache_event_ids` (Goldmont Plus; Tremont and the Gracemont
/// `cpu_atom` PMU reuse it with ITLB read access overridden to -1).
const GLP_HW_CACHE_EVENT_IDS: CacheTable = [
    [[0x81d0, 0], [0x82d0, 0], [0, 0]],
    [[0x380, 0x280], [-1, -1], [0, 0]],
    [[0x1b7, 0x1b7], [0x1b7, 0x1b7], [0, 0]],
    [[0x81d0, 0xe08], [0x82d0, 0xe49], [0, 0]],
    [[0xc0, 0x481], [-1, -1], [-1, -1]],
    [[0xc4, 0xc5], [-1, -1], [-1, -1]],
    [[0, 0], [0, 0], [0, 0]],
];

/// `glp_hw_cache_extra_regs` (Goldmont Plus; LL prefetch is 0).
const GLP_HW_CACHE_EXTRA_REGS: CacheTable = {
    let mut t = GLM_HW_CACHE_EXTRA_REGS;
    t[LL][2] = [0, 0];
    t
};

/// `glp_hw_cache_event_ids` with Tremont's override
/// `[C(ITLB)][C(OP_READ)][C(RESULT_ACCESS)] = -1`.
const TNT_HW_CACHE_EVENT_IDS: CacheTable = {
    let mut t = GLP_HW_CACHE_EVENT_IDS;
    t[4][0][0] = -1;
    t
};

/// The generic `cpu` table. Linux's generic architectural perfmon has no
/// cache table (every entry 0, `-ENOENT`); NARF keeps the architectural
/// LLC reference/miss events for LL read access/miss, as before hybrid
/// support.
const GENERIC_HW_CACHE_EVENT_IDS: CacheTable = {
    let mut t = [[[0; 2]; 3]; 7];
    t[LL][0] = [0x4f2e, 0x412e];
    t
};

const NO_CACHE_EXTRA_REGS: CacheTable = [[[0; 2]; 3]; 7];

/// `amd_hw_cache_event_ids` (pre-Zen): rows L1D, L1I, LL, DTLB, ITLB,
/// BPU, NODE; each row read/write/prefetch x access/miss.
const AMD_HW_CACHE_EVENT_IDS: CacheTable = [
    [[0x0040, 0x0141], [0, 0], [0x0267, 0x0167]],
    [[0x0080, 0x0081], [-1, -1], [0x014b, 0]],
    [[0x037d, 0x037e], [0x017f, 0], [0, 0]],
    [[0x0040, 0x0746], [0, 0], [0, 0]],
    [[0x0080, 0x0385], [-1, -1], [-1, -1]],
    [[0x00c2, 0x00c3], [-1, -1], [-1, -1]],
    [[0xb8e9, 0x98e9], [-1, -1], [-1, -1]],
];

/// `amd_hw_cache_event_ids_f17h` (Zen, family 17h+). LL and NODE have no
/// core-PMU mapping on Zen (all zero), so `LLC-loads:H` stays `-ENOENT`
/// exactly as on Linux; L1D/L1I/DTLB/ITLB/BPU resolve.
const AMD_F17H_HW_CACHE_EVENT_IDS: CacheTable = [
    [[0x0040, 0xc860], [0, 0], [0xff5a, 0]],
    [[0x0080, 0x0081], [-1, -1], [0, 0]],
    [[0, 0], [0, 0], [0, 0]],
    [[0xff45, 0xf045], [0, 0], [0, 0]],
    [[0x0084, 0xff85], [-1, -1], [-1, -1]],
    [[0x00c2, 0x00c3], [-1, -1], [-1, -1]],
    [[0, 0], [-1, -1], [-1, -1]],
];

/// `hybrid_var(pmu, hw_cache_event_ids)` and `hw_cache_extra_regs`,
/// and the per-model tables for the non-hybrid `cpu` PMU. Sapphire/
/// Emerald Rapids share the Golden Cove cache tables in Linux
/// (`spr_hw_cache_event_ids`/`spr_hw_cache_extra_regs` carry the same
/// values as the `glc_` pair).
fn cache_tables(model: PmuModel, pmu: CorePmu) -> (&'static CacheTable, &'static CacheTable) {
    match pmu {
        CorePmu::Core => (&GLC_HW_CACHE_EVENT_IDS, &GLC_HW_CACHE_EXTRA_REGS),
        CorePmu::Atom => (&GRT_HW_CACHE_EVENT_IDS, &TNT_HW_CACHE_EXTRA_REGS),
        CorePmu::Cpu => match intel_uarch(model) {
            IntelUarch::Core2 => (&CORE2_HW_CACHE_EVENT_IDS, &NO_CACHE_EXTRA_REGS),
            IntelUarch::Nehalem => (&NEHALEM_HW_CACHE_EVENT_IDS, &NEHALEM_HW_CACHE_EXTRA_REGS),
            IntelUarch::Westmere => (&WESTMERE_HW_CACHE_EVENT_IDS, &NEHALEM_HW_CACHE_EXTRA_REGS),
            IntelUarch::SandyBridge | IntelUarch::SandyBridgeX => {
                (&SNB_HW_CACHE_EVENT_IDS, &SNB_HW_CACHE_EXTRA_REGS)
            }
            IntelUarch::IvyBridge | IntelUarch::IvyBridgeX => {
                (&IVB_HW_CACHE_EVENT_IDS, &SNB_HW_CACHE_EXTRA_REGS)
            }
            IntelUarch::Haswell => (&HSW_HW_CACHE_EVENT_IDS, &HSW_HW_CACHE_EXTRA_REGS),
            IntelUarch::Broadwell => (&HSW_HW_CACHE_EVENT_IDS, &BDW_HW_CACHE_EXTRA_REGS),
            IntelUarch::Skylake => (&SKL_HW_CACHE_EVENT_IDS, &SKL_HW_CACHE_EXTRA_REGS),
            IntelUarch::Icelake => (&ICL_HW_CACHE_EVENT_IDS, &SKL_HW_CACHE_EXTRA_REGS),
            IntelUarch::SapphireRapids => (&GLC_HW_CACHE_EVENT_IDS, &GLC_HW_CACHE_EXTRA_REGS),
            IntelUarch::Bonnell => (&ATOM_HW_CACHE_EVENT_IDS, &NO_CACHE_EXTRA_REGS),
            IntelUarch::Silvermont => (&SLM_HW_CACHE_EVENT_IDS, &SLM_HW_CACHE_EXTRA_REGS),
            IntelUarch::Goldmont => (&GLM_HW_CACHE_EVENT_IDS, &GLM_HW_CACHE_EXTRA_REGS),
            IntelUarch::GoldmontPlus => (&GLP_HW_CACHE_EVENT_IDS, &GLP_HW_CACHE_EXTRA_REGS),
            IntelUarch::Tremont => (&TNT_HW_CACHE_EVENT_IDS, &TNT_HW_CACHE_EXTRA_REGS),
            IntelUarch::KnightsLanding => (&SLM_HW_CACHE_EVENT_IDS, &KNL_HW_CACHE_EXTRA_REGS),
            IntelUarch::Generic | IntelUarch::Core => {
                (&GENERIC_HW_CACHE_EVENT_IDS, &NO_CACHE_EXTRA_REGS)
            }
        },
    }
}

// ── Resolvers ────────────────────────────────────────────────────────

fn hw_event(model: PmuModel, pmu: CorePmu, evtsel: u64, extra: u64) -> HwEvent {
    HwEvent {
        pmu,
        evtsel,
        extra,
        class: constraint_class(model, pmu, evtsel),
    }
}

/// `PERF_TYPE_HARDWARE` event `id` (`enum perf_hw_id`) on `pmu`.
pub fn resolve_hardware(pmu: CorePmu, id: u64) -> Result<HwEvent, ResolveError> {
    resolve_hardware_on(PmuModel::current(), pmu, id)
}

/// [`resolve_hardware`] for an explicit `model` (Linux `x86_setup_perfctr`
/// generic branch): an id past `PERF_COUNT_HW_MAX` is `-EINVAL`, a 0 map
/// entry `-ENOENT`.
pub fn resolve_hardware_on(
    model: PmuModel,
    pmu: CorePmu,
    id: u64,
) -> Result<HwEvent, ResolveError> {
    if id >= PERF_COUNT_HW_MAX {
        return Err(ResolveError::Inval);
    }
    match hardware_event_map(model, pmu)[id as usize] {
        0 => Err(ResolveError::NoEnt),
        config => Ok(hw_event(model, pmu, config, 0)),
    }
}

/// `PERF_TYPE_HW_CACHE` config (`id | op << 8 | result << 16`) on `pmu`.
pub fn resolve_cache(pmu: CorePmu, config: u64) -> Result<HwEvent, ResolveError> {
    resolve_cache_on(PmuModel::current(), pmu, config)
}

/// [`resolve_cache`] for an explicit `model` (Linux `set_ext_hw_attr`):
/// each of the three low bytes past its maximum is `-EINVAL` (higher config
/// bits are ignored), a 0 table entry `-ENOENT`, a -1 entry `-EINVAL`;
/// the matching `hw_cache_extra_regs` value becomes `extra` when the event
/// has an extra register (`x86_pmu_extra_regs`).
///
/// AMD uses `amd_hw_cache_event_ids_f17h` on family 17h+ and the legacy
/// `amd_hw_cache_event_ids` below it (Linux `amd_pmu_init`).
pub fn resolve_cache_on(
    model: PmuModel,
    pmu: CorePmu,
    config: u64,
) -> Result<HwEvent, ResolveError> {
    let (ty, op, result) = (config & 0xff, (config >> 8) & 0xff, (config >> 16) & 0xff);
    if ty >= PERF_COUNT_HW_CACHE_MAX
        || op >= PERF_COUNT_HW_CACHE_OP_MAX
        || result >= PERF_COUNT_HW_CACHE_RESULT_MAX
    {
        return Err(ResolveError::Inval);
    }
    if model.amd {
        let ids = if model.family >= 0x17 {
            &AMD_F17H_HW_CACHE_EVENT_IDS
        } else {
            &AMD_HW_CACHE_EVENT_IDS
        };
        let (ty, op, result) = (ty as usize, op as usize, result as usize);
        return match ids[ty][op][result] {
            0 => Err(ResolveError::NoEnt),
            -1 => Err(ResolveError::Inval),
            val => Ok(HwEvent {
                pmu,
                evtsel: val as u64,
                extra: 0,
                class: CounterClass::Counter {
                    gp_mask: ANY_GP,
                    fixed: None,
                },
            }),
        };
    }
    let (ids, extras) = cache_tables(model, pmu);
    let (ty, op, result) = (ty as usize, op as usize, result as usize);
    let val = match ids[ty][op][result] {
        0 => return Err(ResolveError::NoEnt),
        -1 => return Err(ResolveError::Inval),
        val => val as u64,
    };
    let config1 = extras[ty][op][result] as u64;
    let extra = match extra_reg_for(model, pmu, val) {
        Some(er) if config1 & !er.valid_mask != 0 => return Err(ResolveError::Inval),
        Some(_) => config1,
        None => 0,
    };
    Ok(hw_event(model, pmu, val, extra))
}

/// Linux `is_metric_event` on a raw config.
pub fn is_metric_event(config: u64) -> bool {
    let code = config & INTEL_ARCH_EVENT_MASK;
    config & ARCH_PERFMON_EVENTSEL_EVENT == 0
        && (INTEL_TD_METRIC_RETIRING..=INTEL_TD_METRIC_MAX).contains(&code)
}

/// Linux `is_slots_event` on a raw config.
pub fn is_slots_event(config: u64) -> bool {
    config & INTEL_ARCH_EVENT_MASK == INTEL_TD_SLOTS
}

/// A raw (`PERF_TYPE_RAW` or dynamic core-PMU type) config on `pmu`.
pub fn resolve_raw(
    pmu: CorePmu,
    config: u64,
    config1: u64,
    config2: u64,
) -> Result<HwEvent, ResolveError> {
    resolve_raw_on(PmuModel::current(), pmu, config, config1, config2)
}

/// [`resolve_raw`] for an explicit `model`, following
/// `x86_pmu_hw_config` + `x86_setup_perfctr` + `intel_pmu_hw_config`:
///
/// - the event-select is `config & X86_RAW_EVENT_MASK`
///   (`x86_pmu_get_event_config`); other config bits are ignored;
/// - an event with an extra register (`x86_pmu_extra_regs`) takes config1
///   as its value (`HwEvent::extra`), and config1 bits outside the
///   register's `valid_mask` are `-EINVAL`; any other event ignores
///   config1;
/// - config2 is ignored (no auto-counter-reload on these PMUs), except on
///   a topdown event;
/// - on a PMU with `PERF_CAP_METRICS` (`cpu_core`, or `cpu`), the slots event
///   (0x0400) and the metric events (0x8000..=0x8700) are topdown events:
///   config1 is `-EINVAL` unless it is `INTEL_TD_CFG_METRIC_CLEAR` on the
///   slots event, config2 is `-EINVAL`, and any `X86_ALL_EVENT_FLAGS`
///   filter is `-EINVAL`. The sampling and slots-group-leader rules for
///   metric events are the perf_event core's to apply (they need the
///   attr and group).
///
/// On `cpu_atom` the topdown sysfs aliases are ordinary GP events, so
/// 0x0400 and 0x80xx are plain raw events there. The KVM-internal
/// `INTEL_FIXED_VLBR_EVENT` pseudo-encoding is `-EOPNOTSUPP`.
pub fn resolve_raw_on(
    model: PmuModel,
    pmu: CorePmu,
    config: u64,
    config1: u64,
    config2: u64,
) -> Result<HwEvent, ResolveError> {
    let _ = config2;
    if model.amd {
        // amd_pmu_hw_config: hw.config |= attr.config & AMD64_RAW_EVENT_MASK.
        return Ok(HwEvent {
            pmu,
            evtsel: config & AMD64_RAW_EVENT_MASK,
            extra: 0,
            class: CounterClass::Counter {
                gp_mask: ANY_GP,
                fixed: None,
            },
        });
    }
    let evtsel = config & X86_RAW_EVENT_MASK;
    if evtsel == INTEL_FIXED_VLBR_EVENT {
        return Err(ResolveError::OpNotSupp);
    }
    let mut extra = 0;
    if let Some(er) = extra_reg_for(model, pmu, config) {
        if config1 & !er.valid_mask != 0 {
            return Err(ResolveError::Inval);
        }
        extra = config1;
    }
    if has_perf_metrics(model, pmu) && (is_metric_event(config) || is_slots_event(config)) {
        // The metrics_clear can only be set for the slots event.
        if config1 != 0 && (!is_slots_event(config) || config1 & !INTEL_TD_CFG_METRIC_CLEAR != 0) {
            return Err(ResolveError::Inval);
        }
        if config2 != 0 {
            return Err(ResolveError::Inval);
        }
        // The TopDown metrics events and slots event don't support any
        // filters.
        if config & X86_ALL_EVENT_FLAGS != 0 {
            return Err(ResolveError::Inval);
        }
        extra = config1;
    }
    Ok(hw_event(model, pmu, evtsel, extra))
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// i3-1220P: CPUID.0AH EAX=0x07300605 EBX=0.
    const ADL: PmuModel = PmuModel {
        amd: false,
        family: 6,
        model: 0x9a,
        version: 5,
        events_maskl: 0,
        perf_metrics: false,
    };

    fn class_of(r: Result<HwEvent, ResolveError>) -> Option<CounterClass> {
        r.ok().map(|e| e.class)
    }

    const fn gp(gp_mask: u16, fixed: Option<u8>) -> CounterClass {
        CounterClass::Counter { gp_mask, fixed }
    }

    /// intel_perfmon_event_map after intel_pmu_ref_cycles_ext: the hybrid
    /// PMUs count REF_CPU_CYCLES with 0x013c (fixed 2 or a GP counter), the
    /// generic PMU keeps the fixed-2-only pseudo-encoding; stalled cycles
    /// are ENOENT and ids past PERF_COUNT_HW_MAX are EINVAL.
    fn hardware_map_matches_linux() -> TestResult {
        let core = |id| resolve_hardware_on(ADL, CorePmu::Core, id);
        let cpu = |id| resolve_hardware_on(ADL, CorePmu::Cpu, id);
        let ok = core(0).map(|e| (e.evtsel, e.class)) == Ok((0x003c, gp(ANY_GP, Some(1))))
            && core(1).map(|e| (e.evtsel, e.class)) == Ok((0x00c0, gp(ANY_GP, Some(0))))
            && core(2).map(|e| (e.evtsel, e.class)) == Ok((0x4f2e, gp(0xff, None)))
            && core(6).map(|e| (e.evtsel, e.class)) == Ok((0x013c, gp(ANY_GP, Some(2))))
            && core(9).map(|e| e.evtsel) == Ok(0x013c)
            && core(7) == Err(ResolveError::NoEnt)
            && core(8) == Err(ResolveError::NoEnt)
            && core(10) == Err(ResolveError::Inval)
            && resolve_hardware_on(ADL, CorePmu::Atom, 9).map(|e| (e.evtsel, e.class))
                == Ok((0x013c, gp(ANY_GP, Some(2))))
            && class_of(resolve_hardware_on(ADL, CorePmu::Atom, 2)) == Some(gp(ANY_GP, None))
            && cpu(9).map(|e| (e.evtsel, e.class)) == Ok((0x0300, gp(0, Some(2))));
        if !ok {
            return TestResult::Fail("intel_perfmon_event_map / ref_cycles_ext");
        }
        // intel_arch_events_quirk: EBX bit 2 (reference cycles) unavailable
        // zeroes BUS_CYCLES and keeps REF_CPU_CYCLES on the pseudo-encoding.
        let no_ref = PmuModel {
            events_maskl: 1 << 2,
            ..ADL
        };
        if resolve_hardware_on(no_ref, CorePmu::Core, 6) != Err(ResolveError::NoEnt)
            || resolve_hardware_on(no_ref, CorePmu::Core, 9).map(|e| e.evtsel) != Ok(0x0300)
        {
            return TestResult::Fail("intel_arch_events_quirk");
        }
        // Zen 4 (family 19h model 61h): stalled-frontend PMCx0A9,
        // stalled-backend unmapped, ref-cycles PMCx120 with the 12-bit
        // event select in bit 32.
        let zen4 = PmuModel {
            amd: true,
            family: 0x19,
            model: 0x61,
            ..ADL
        };
        if resolve_hardware_on(zen4, CorePmu::Cpu, 0).map(|e| e.evtsel) != Ok(0x0076)
            || resolve_hardware_on(zen4, CorePmu::Cpu, 1).map(|e| e.evtsel) != Ok(0x00c0)
            || resolve_hardware_on(zen4, CorePmu::Cpu, 6) != Err(ResolveError::NoEnt)
            || resolve_hardware_on(zen4, CorePmu::Cpu, 7).map(|e| e.evtsel) != Ok(0x00a9)
            || resolve_hardware_on(zen4, CorePmu::Cpu, 8) != Err(ResolveError::NoEnt)
            || resolve_hardware_on(zen4, CorePmu::Cpu, 9).map(|e| e.evtsel) != Ok(0x1_0000_0120)
        {
            return TestResult::Fail("AMD Zen 4 generic map");
        }
        // Zen 3 (family 19h model 21h): Zen 2 map, no ref-cycles.
        let zen3 = PmuModel {
            model: 0x21,
            ..zen4
        };
        if resolve_hardware_on(zen3, CorePmu::Cpu, 7).map(|e| e.evtsel) != Ok(0x00a9)
            || resolve_hardware_on(zen3, CorePmu::Cpu, 9) != Err(ResolveError::NoEnt)
        {
            return TestResult::Fail("AMD Zen 2 generic map");
        }
        // Zen 1 (family 17h): stalled pair 0x287/0x187.
        let zen1 = PmuModel {
            family: 0x17,
            model: 0x01,
            ..zen4
        };
        if resolve_hardware_on(zen1, CorePmu::Cpu, 7).map(|e| e.evtsel) != Ok(0x0287)
            || resolve_hardware_on(zen1, CorePmu::Cpu, 8).map(|e| e.evtsel) != Ok(0x0187)
        {
            return TestResult::Fail("AMD Zen 1 generic map");
        }
        // Zen 2 (family 17h models 30h-4fh/60h-7fh/90h-91h/a0h-afh,
        // Linux's X86_FEATURE_ZEN2 ranges): Zen 2 map — stalled-frontend
        // PMCx0A9, no stalled-backend. The Zen 1 ranges either side
        // (2fh, 50h-5fh) keep the Zen 1 pair.
        for m in [0x31u8, 0x71, 0x90, 0xa0] {
            let zen2 = PmuModel { model: m, ..zen1 };
            if resolve_hardware_on(zen2, CorePmu::Cpu, 7).map(|e| e.evtsel) != Ok(0x00a9)
                || resolve_hardware_on(zen2, CorePmu::Cpu, 8) != Err(ResolveError::NoEnt)
            {
                return TestResult::Fail("AMD Zen 2 generic map (family 17h)");
            }
        }
        for m in [0x2fu8, 0x50] {
            let zen1_edge = PmuModel { model: m, ..zen1 };
            if resolve_hardware_on(zen1_edge, CorePmu::Cpu, 7).map(|e| e.evtsel) != Ok(0x0287) {
                return TestResult::Fail("AMD Zen 1 generic map (range edge)");
            }
        }
        // Nehalem erratum AAJ80: EBX bit 6 (branch-misses-retired
        // absent) substitutes BR_MISP_EXEC.ANY 0x7f89 instead of
        // zeroing branch-misses; a non-Nehalem part with the same mask
        // still gets ENOENT.
        let nehalem = PmuModel {
            amd: false,
            family: 6,
            model: 0x1e,
            version: 3,
            events_maskl: 1 << 6,
            perf_metrics: false,
        };
        if resolve_hardware_on(nehalem, CorePmu::Cpu, 5).map(|e| e.evtsel) != Ok(0x7f89) {
            return TestResult::Fail("intel_nehalem_quirk AAJ80");
        }
        let sandy = PmuModel {
            model: 0x2a,
            ..nehalem
        };
        if resolve_hardware_on(sandy, CorePmu::Cpu, 5) != Err(ResolveError::NoEnt) {
            return TestResult::Fail("intel_arch_events_quirk branch-misses");
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/x86_64/pmu", hardware_map_matches_linux);

    /// set_ext_hw_attr over glc / glp(grt) tables: 0 -> ENOENT, -1 -> EINVAL,
    /// out-of-range bytes -> EINVAL, offcore LL entries carry config1.
    fn cache_tables_match_linux() -> TestResult {
        let c = |pmu, ty: u64, op: u64, res: u64| {
            resolve_cache_on(ADL, pmu, ty | (op << 8) | (res << 16))
        };
        let zen4 = PmuModel {
            amd: true,
            family: 0x19,
            model: 0x61,
            ..ADL
        };
        let amd_cache = |ty: u64, op: u64, res: u64| {
            resolve_cache_on(zen4, CorePmu::Cpu, ty | (op << 8) | (res << 16)).map(|e| e.evtsel)
        };
        let core_ll_miss = c(CorePmu::Core, 2, 0, 1);
        let atom_ll_wr_miss = c(CorePmu::Atom, 2, 1, 1);
        let ok = c(CorePmu::Core, 0, 0, 0).map(|e| (e.evtsel, e.class))
            == Ok((0x81d0, gp(0xf, None)))
            && c(CorePmu::Core, 0, 1, 1) == Err(ResolveError::NoEnt)
            && c(CorePmu::Core, 1, 1, 0) == Err(ResolveError::Inval)
            && c(CorePmu::Core, 4, 0, 0) == Err(ResolveError::Inval)
            && c(CorePmu::Core, 5, 0, 1).map(|e| (e.evtsel, e.class))
                == Ok((0x4c5, gp(0xff, None)))
            && core_ll_miss.map(|e| (e.evtsel, e.extra, e.class))
                == Ok((0x12a, 0x3f_bfc0_0001, gp(0xf, None)))
            && c(CorePmu::Core, 6, 0, 0).map(|e| e.extra) == Ok(0x1_0c00_0001)
            && c(CorePmu::Core, 7, 0, 0) == Err(ResolveError::Inval)
            && c(CorePmu::Core, 0, 3, 0) == Err(ResolveError::Inval)
            && c(CorePmu::Core, 0, 0, 2) == Err(ResolveError::Inval)
            // Bits above the result byte are ignored by set_ext_hw_attr.
            && resolve_cache_on(ADL, CorePmu::Core, 0xff00_0000).map(|e| e.evtsel) == Ok(0x81d0)
            // grt: ITLB read access overridden to -1, L1D read miss 0.
            && c(CorePmu::Atom, 4, 0, 0) == Err(ResolveError::Inval)
            && c(CorePmu::Atom, 4, 0, 1).map(|e| e.evtsel) == Ok(0x0481)
            && c(CorePmu::Atom, 0, 0, 1) == Err(ResolveError::NoEnt)
            && c(CorePmu::Atom, 6, 0, 0) == Err(ResolveError::NoEnt)
            && atom_ll_wr_miss.map(|e| (e.evtsel, e.extra))
                == Ok((0x1b7, 0x3f_0400_0002))
            && c(CorePmu::Atom, 2, 0, 0).map(|e| e.extra) == Ok(0x10001)
            // generic cpu keeps the architectural LLC pair, else ENOENT.
            && c(CorePmu::Cpu, 2, 0, 1).map(|e| e.evtsel) == Ok(0x412e)
            && c(CorePmu::Cpu, 0, 0, 0) == Err(ResolveError::NoEnt)
            // amd_hw_cache_event_ids_f17h (Zen 4): L1D/L1I/DTLB/ITLB/BPU
            // resolve, LL/NODE read are ENOENT, write rows EINVAL.
            && amd_cache(0, 0, 0) == Ok(0x0040)
            && amd_cache(0, 0, 1) == Ok(0xc860)
            && amd_cache(1, 0, 0) == Ok(0x0080)
            && amd_cache(1, 0, 1) == Ok(0x0081)
            && amd_cache(2, 0, 0) == Err(ResolveError::NoEnt)
            && amd_cache(2, 0, 1) == Err(ResolveError::NoEnt)
            && amd_cache(3, 0, 0) == Ok(0xff45)
            && amd_cache(3, 0, 1) == Ok(0xf045)
            && amd_cache(4, 0, 0) == Ok(0x0084)
            && amd_cache(4, 0, 1) == Ok(0xff85)
            && amd_cache(5, 0, 1) == Ok(0x00c3)
            && amd_cache(1, 1, 0) == Err(ResolveError::Inval)
            && amd_cache(6, 0, 0) == Err(ResolveError::NoEnt);
        if !ok {
            return TestResult::Fail("hw_cache_event_ids semantics");
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/x86_64/pmu", cache_tables_match_linux);

    /// intel_glc/grt_event_constraints: fixed preference, pseudo-encodings
    /// fixed-only, counter-0..3 ranges, topdown only on cpu_core.
    fn constraints_match_linux() -> TestResult {
        let core = |e| constraint_class(ADL, CorePmu::Core, e);
        let atom = |e| constraint_class(ADL, CorePmu::Atom, e);
        let ok = core(0x0300) == gp(0, Some(2))
            // INST_RETIRED.PREC_DIST is a pseudo-encoding (event 0x00):
            // intel_pmu_check_event_constraints never extends it to GP.
            && core(0x0100) == gp(0, Some(0))
            && core(0x0400) == CounterClass::Slots
            && core(0x8000) == CounterClass::Metric(0)
            && core(0x8700) == CounterClass::Metric(7)
            && core(0x01d1) == gp(0xf, None)
            && core(0x00d0) == gp(0xf, None)
            && core(0x04a4) == gp(0x1, None)
            && core(0x00ce) == gp(0x1, None)
            && core(0x01a3) == gp(0xf, None)
            && core(0x04a3) == gp(0xff, None)
            && core(0x00ff) == gp(ANY_GP, None)
            // A cmask defeats the fixed-counter match (FIXED_EVENT_FLAGS).
            && core(0x0100_003c) == gp(0xff, None)
            && atom(0x0300) == gp(0, Some(2))
            && atom(0x00c0) == gp(ANY_GP, Some(0))
            && atom(0x00d0) == gp(ANY_GP, None)
            && atom(0x0400) == gp(ANY_GP, None)
            && atom(0x8000) == gp(ANY_GP, None)
            && constraint_class(ADL, CorePmu::Cpu, 0x0400) == gp(0, Some(3))
            // Of a non-hybrid part, Ice Lake and Sapphire Rapids have them, if
            // the capability is there.
            && [(0x7e, 0x8300), (0x8f, 0x8300), (0x8f, 0x8700)].into_iter().all(|(model, metric)| {
                let with = PmuModel { model, perf_metrics: true, ..ADL };
                let without = PmuModel { model, ..ADL };
                constraint_class(with, CorePmu::Cpu, 0x0400) == CounterClass::Slots
                    && matches!(
                        constraint_class(with, CorePmu::Cpu, metric),
                        CounterClass::Metric(_)
                    )
                    && constraint_class(without, CorePmu::Cpu, 0x0400) == gp(0, Some(3))
                    && resolve_raw_on(with, CorePmu::Cpu, 0x0400, 2, 0) == Err(ResolveError::Inval)
            })
            && constraint_class(PmuModel { version: 4, ..ADL }, CorePmu::Cpu, 0x0400)
                == gp(ANY_GP, None);
        if !ok {
            return TestResult::Fail("event constraint tables");
        }
        // intel_pmu_check_event_constraints against the per-CPU masks:
        // P-core 8 GP + 4 fixed, E-core 6 GP + 3 fixed.
        let ok = schedulable(core(0x003c), 0xff, 0xf) == (0xff, Some(1))
            && schedulable(core(0x0300), 0xff, 0xf) == (0, Some(2))
            && schedulable(core(0x00d0), 0xff, 0xf) == (0xf, None)
            && schedulable(core(0x0400), 0xff, 0xf) == (0, Some(3))
            && schedulable(core(0x8300), 0xff, 0x7) == (0, None)
            && schedulable(atom(0x00c4), 0x3f, 0x7) == (0x3f, None)
            && schedulable(gp(0, Some(3)), 0x3f, 0x7) == (0, None);
        if !ok {
            return TestResult::Fail("per-CPU constraint trim");
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/x86_64/pmu", constraints_match_linux);

    /// x86_pmu_hw_config / x86_pmu_extra_regs / intel_pmu_hw_config topdown
    /// checks on raw configs.
    fn raw_resolution_matches_linux() -> TestResult {
        let core = |c, c1, c2| resolve_raw_on(ADL, CorePmu::Core, c, c1, c2);
        let atom = |c, c1, c2| resolve_raw_on(ADL, CorePmu::Atom, c, c1, c2);
        let ok = core(0x1_0012_00c0, 0, 0).map(|e| e.evtsel) == Ok(0x00c0)
            // config1 is ignored by an event without an extra register...
            && core(0x00c0, 0xdead, 0).map(|e| e.extra) == Ok(0)
            // ...and checked against valid_mask by an offcore event.
            && core(0x012a, 0x10001, 0).map(|e| (e.extra, e.class))
                == Ok((0x10001, gp(0xf, None)))
            && core(0x012a, 1 << 40, 0) == Err(ResolveError::Inval)
            && core(0x01c6, 0x80_0000, 0) == Err(ResolveError::Inval)
            && atom(0x01b7, 0x3f_0400_0001, 0).map(|e| e.extra) == Ok(0x3f_0400_0001)
            && atom(0x01b7, 1 << 38, 0) == Err(ResolveError::Inval)
            && atom(0x012a, 1 << 40, 0).map(|e| e.extra) == Ok(0)
            // Topdown on cpu_core.
            && core(0x0400, 0, 0).map(|e| e.class) == Ok(CounterClass::Slots)
            && core(0x0400, 1, 0).map(|e| e.extra) == Ok(INTEL_TD_CFG_METRIC_CLEAR)
            && core(0x0400, 2, 0) == Err(ResolveError::Inval)
            && core(0x8100, 1, 0) == Err(ResolveError::Inval)
            && core(0x8100, 0, 1) == Err(ResolveError::Inval)
            && core(0x0004_0400, 0, 0) == Err(ResolveError::Inval)
            && core(0x0020_8200, 0, 0) == Err(ResolveError::Inval)
            && core(0x8200, 0, 0).map(|e| e.class) == Ok(CounterClass::Metric(2))
            // cpu_atom: topdown aliases are ordinary GP events.
            && atom(0x0400, 0, 1).map(|e| e.class) == Ok(gp(ANY_GP, None))
            && atom(0x00c2, 0, 0).map(|e| e.class) == Ok(gp(ANY_GP, None))
            && atom(0x0673, 0, 0).map(|e| e.class) == Ok(gp(ANY_GP, None))
            && core(INTEL_FIXED_VLBR_EVENT, 0, 0) == Err(ResolveError::OpNotSupp)
            // AMD raw keeps the 12-bit event select (bits 35:32) and
            // drops everything outside AMD64_RAW_EVENT_MASK.
            && resolve_raw_on(
                PmuModel {
                    amd: true,
                    family: 0x19,
                    model: 0x61,
                    ..ADL
                },
                CorePmu::Cpu,
                0x1_0000_0120 | (1 << 40),
                0,
                0,
            )
            .map(|e| e.evtsel)
                == Ok(0x1_0000_0120);
        if !ok {
            return TestResult::Fail("raw config resolution");
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/x86_64/pmu", raw_resolution_matches_linux);

    /// Per-model Intel tables (Linux `intel_pmu_init` cases): stalled
    /// entries, cache ids/extras, constraints, extra regs.
    fn intel_uarch_tables_match_linux() -> TestResult {
        let m = |model: u8| PmuModel { model, ..ADL };
        let hw = |model: u8, id: u64| resolve_hardware_on(m(model), CorePmu::Cpu, id);
        let cache = |model: u8, ty: u64, op: u64, res: u64| {
            resolve_cache_on(m(model), CorePmu::Cpu, ty | (op << 8) | (res << 16))
        };
        let ok =
            // Nehalem/Westmere stalled pair, Sandy Bridge umask differs,
            // Ivy Bridge frontend only, Skylake none.
            hw(0x1e, 7).map(|e| e.evtsel) == Ok(0x0180_010e)
            && hw(0x1e, 8).map(|e| e.evtsel) == Ok(0x0180_3fb1)
            && hw(0x2a, 8).map(|e| e.evtsel) == Ok(0x0180_01b1)
            && hw(0x3a, 7).map(|e| e.evtsel) == Ok(0x0180_010e)
            && hw(0x3a, 8) == Err(ResolveError::NoEnt)
            && hw(0x5e, 7) == Err(ResolveError::NoEnt)
            // Skylake cache: L1D miss, LL offcore extra, ITLB access.
            && cache(0x5e, 0, 0, 1).map(|e| e.evtsel) == Ok(0x151)
            && cache(0x5e, 2, 0, 0).map(|e| (e.evtsel, e.extra))
                == Ok((0x1b7, 1 | (1 << 16) | (0xff << 30)))
            && cache(0x5e, 4, 0, 0).map(|e| e.evtsel) == Ok(0x2085)
            // Ice Lake reuses Skylake ids with ITLB read access -1.
            && cache(0x7e, 4, 0, 0) == Err(ResolveError::Inval)
            && cache(0x7e, 0, 0, 1).map(|e| e.evtsel) == Ok(0x151)
            // Ivy Bridge DTLB read-miss override; Sandy Bridge original.
            && cache(0x3a, 3, 0, 1).map(|e| e.evtsel) == Ok(0x8108)
            && cache(0x2a, 3, 0, 1).map(|e| e.evtsel) == Ok(0x108)
            // Broadwell LL miss extra uses bit 26, Haswell bit 22.
            && cache(0x3d, 2, 0, 1).map(|e| e.extra)
                == Ok(1 | (0xf << 26) | (0x3f << 31))
            && cache(0x3c, 2, 0, 1).map(|e| e.extra)
                == Ok(1 | (1 << 22) | (0x7 << 27) | (0x7f << 31))
            // Sapphire Rapids LL is the offcore 0x12a pair.
            && cache(0x8f, 2, 0, 1).map(|e| (e.evtsel, e.extra))
                == Ok((0x12a, 0x3f_bfc0_0001))
            // Silvermont LL read miss unmapped; Tremont ITLB access -1.
            && cache(0x37, 2, 0, 1) == Err(ResolveError::NoEnt)
            && cache(0x96, 4, 0, 0) == Err(ResolveError::Inval)
            && cache(0x7a, 4, 0, 0).map(|e| e.evtsel) == Ok(0xc0)
            // Constraints: Sandy Bridge 0xd0 bottom-4, Skylake 0xc6
            // bottom-4, Ice Lake range, Core2 fixed, Yonah none.
            && constraint_class(m(0x2a), CorePmu::Cpu, 0x81d0) == gp(0xf, None)
            && constraint_class(m(0x5e), CorePmu::Cpu, 0x01c6) == gp(0xf, None)
            && constraint_class(m(0x7e), CorePmu::Cpu, 0x81d0) == gp(0xf, None)
            && constraint_class(m(0x0f), CorePmu::Cpu, 0x00c0) == gp(ANY_GP, Some(0))
            && constraint_class(m(0x0e), CorePmu::Cpu, 0x00c0) == gp(ANY_GP, None)
            && constraint_class(m(0x0e), CorePmu::Cpu, 0x0011) == gp(0x2, None)
            // Extra regs: Sandy Bridge RSP mask, Skylake FE, Nehalem
            // has no RSP_1, Silvermont RSP_1 is 0x02b7.
            && extra_reg_for(m(0x2a), CorePmu::Cpu, 0x01b7).map(|e| e.valid_mask)
                == Some(0x3f_807f_8fff)
            && extra_reg_for(m(0x5e), CorePmu::Cpu, 0x01c6).map(|e| e.valid_mask)
                == Some(0x7f_ff17)
            && extra_reg_for(m(0x1e), CorePmu::Cpu, 0x01bb).is_none()
            && extra_reg_for(m(0x37), CorePmu::Cpu, 0x02b7).map(|e| e.idx)
                == Some(ExtraRegIdx::Rsp1);
        if !ok {
            return TestResult::Fail("intel per-model perf tables");
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/x86_64/pmu", intel_uarch_tables_match_linux);

    /// intel_alt_er: offcore events may move between RSP_0 and RSP_1 when
    /// config1 is valid for the other register.
    fn offcore_alt_register() -> TestResult {
        let Some(er) = extra_reg_for(ADL, CorePmu::Core, 0x012a) else {
            return TestResult::Fail("glc RSP_0 extra reg");
        };
        let alt = alt_extra_reg(ADL, CorePmu::Core, er, 0x10001);
        let atom = extra_reg_for(ADL, CorePmu::Atom, 0x01b7)
            .and_then(|er| alt_extra_reg(ADL, CorePmu::Atom, er, 1));
        if alt.map(|e| (e.event, e.msr)) != Some((0x012b, MSR_OFFCORE_RSP_1))
            || atom.map(|e| (e.event, e.msr)) != Some((0x02b7, MSR_OFFCORE_RSP_1))
            || extra_reg_for(ADL, CorePmu::Core, 0x01cd)
                .and_then(|er| alt_extra_reg(ADL, CorePmu::Core, er, 3))
                .is_some()
            || extra_reg_for(ADL, CorePmu::Cpu, 0x012a).is_some()
        {
            return TestResult::Fail("intel_alt_er / extra_regs");
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/x86_64/pmu", offcore_alt_register);
}

/// AMD perf event-map selection by family/model (#3669; Linux
/// `amd_pmu_init` / `amd_core_pmu_init`, arch/x86/events/amd/core.c):
/// generic hardware events map differently per Zen generation, IBS
/// exists only where CPUID says so, and the L3/DF uncore PMUs are
/// separate devices. Selecting the wrong map is how `instructions`
/// reads 0 while cycles count (#3357 shape), so selection is an
/// explicit decision with named generations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AmdPmuGeneration {
    Legacy,
    Zen1,
    Zen2,
    Zen3,
    Zen4,
    Zen5,
    Unknown,
}

/// Family/model to generation. Family 17h: Zen1 (00-2F), Zen2
/// (30-3F, 60-7F, 90-9F), Zen3 is family 19h 00-5F, Zen4 19h
/// 60-7F/A0-AF, Zen5 family 1Ah. Ranges follow Linux's
/// `amd_pmu_init` switch; unknown parts refuse rather than guess.
pub const fn amd_pmu_generation(family: u32, model: u32) -> AmdPmuGeneration {
    match family {
        0x15 | 0x16 => AmdPmuGeneration::Legacy,
        0x17 => match model {
            0x00..=0x2F => AmdPmuGeneration::Zen1,
            0x30..=0x3F | 0x60..=0x7F | 0x90..=0x9F => AmdPmuGeneration::Zen2,
            _ => AmdPmuGeneration::Unknown,
        },
        0x19 => match model {
            0x00..=0x5F => AmdPmuGeneration::Zen3,
            0x60..=0x7F | 0xA0..=0xAF => AmdPmuGeneration::Zen4,
            _ => AmdPmuGeneration::Unknown,
        },
        0x1A => AmdPmuGeneration::Zen5,
        _ => AmdPmuGeneration::Unknown,
    }
}

/// Generic event encodings that differ by generation (event select
/// byte): stalled-cycles-frontend/backend and branch-misses are the
/// historically divergent ones. Values are the Linux
/// `amd_hw_cache_event_ids` / generic map entries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AmdGenericEvent {
    Cycles,
    Instructions,
    CacheReferences,
    CacheMisses,
    BranchInstructions,
    BranchMisses,
    StalledCyclesFrontend,
    StalledCyclesBackend,
}

pub const fn amd_generic_event_select(
    generation: AmdPmuGeneration,
    event: AmdGenericEvent,
) -> Option<u32> {
    use AmdGenericEvent::*;
    use AmdPmuGeneration::*;
    match (generation, event) {
        (Unknown, _) => None,
        (_, Cycles) => Some(0x076),
        (_, Instructions) => Some(0x0C0),
        (_, CacheReferences) => Some(0x0FF),
        (_, CacheMisses) => Some(0x0FF),
        (_, BranchInstructions) => Some(0x0C2),
        (_, BranchMisses) => Some(0x0C3),
        (Legacy | Zen1, StalledCyclesFrontend) => Some(0x0D0),
        (Legacy | Zen1, StalledCyclesBackend) => Some(0x0D1),
        (Zen2 | Zen3 | Zen4 | Zen5, StalledCyclesFrontend) => Some(0x0A9),
        (Zen2 | Zen3 | Zen4 | Zen5, StalledCyclesBackend) => Some(0x0AA),
    }
}

/// IBS capability decode (CPUID Fn8000_001B EAX): fetch/op sampling,
/// op counting, branch target, microcode. IBS is a separate PMU
/// (`amd_ibs`); claiming it without the CPUID bits is fabrication.
pub const IBS_CPUID_FETCH_SAMPLING: u32 = 1 << 0;
pub const IBS_CPUID_OP_SAMPLING: u32 = 1 << 1;
pub const IBS_CPUID_OP_COUNT: u32 = 1 << 2;
pub const IBS_CPUID_BRANCH_TARGET: u32 = 1 << 3;
pub const IBS_CPUID_OP_COUNT_EXT: u32 = 1 << 4;
pub const IBS_CPUID_RIP_INVALID: u32 = 1 << 5;
pub const IBS_CPUID_OP_BRN_FUSE: u32 = 1 << 6;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IbsCaps {
    pub fetch: bool,
    pub op: bool,
    pub op_count: bool,
    pub branch_target: bool,
}

pub const fn ibs_caps_decode(cpuid_8000_001b_eax: u32) -> IbsCaps {
    IbsCaps {
        fetch: cpuid_8000_001b_eax & IBS_CPUID_FETCH_SAMPLING != 0,
        op: cpuid_8000_001b_eax & IBS_CPUID_OP_SAMPLING != 0,
        op_count: cpuid_8000_001b_eax & IBS_CPUID_OP_COUNT != 0,
        branch_target: cpuid_8000_001b_eax & IBS_CPUID_BRANCH_TARGET != 0,
    }
}

/// Uncore PMU presence by generation: L3 PMU from Zen1, DF PMU from
/// Zen2 (family 17h model 30h+ in Linux), UMC from Zen3. Absent
/// means no sysfs device, honestly.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AmdUncorePresence {
    pub l3: bool,
    pub df: bool,
    pub umc: bool,
}

pub const fn amd_uncore_presence(generation: AmdPmuGeneration) -> AmdUncorePresence {
    match generation {
        AmdPmuGeneration::Legacy | AmdPmuGeneration::Unknown => AmdUncorePresence {
            l3: false,
            df: false,
            umc: false,
        },
        AmdPmuGeneration::Zen1 => AmdUncorePresence {
            l3: true,
            df: false,
            umc: false,
        },
        AmdPmuGeneration::Zen2 => AmdUncorePresence {
            l3: true,
            df: true,
            umc: false,
        },
        AmdPmuGeneration::Zen3 | AmdPmuGeneration::Zen4 | AmdPmuGeneration::Zen5 => {
            AmdUncorePresence {
                l3: true,
                df: true,
                umc: true,
            }
        }
    }
}

#[cfg(test)]
mod wave3_perf_amd_event_map_tests {
    use super::*;

    #[test]
    fn generation_selection() {
        assert_eq!(amd_pmu_generation(0x17, 0x01), AmdPmuGeneration::Zen1);
        assert_eq!(amd_pmu_generation(0x17, 0x31), AmdPmuGeneration::Zen2);
        assert_eq!(amd_pmu_generation(0x19, 0x21), AmdPmuGeneration::Zen3);
        assert_eq!(amd_pmu_generation(0x19, 0x61), AmdPmuGeneration::Zen4);
        assert_eq!(amd_pmu_generation(0x1A, 0x02), AmdPmuGeneration::Zen5);
        assert_eq!(amd_pmu_generation(0x17, 0xFF), AmdPmuGeneration::Unknown);
    }

    #[test]
    fn event_selects_diverge_by_generation() {
        assert_eq!(
            amd_generic_event_select(AmdPmuGeneration::Zen4, AmdGenericEvent::Instructions),
            Some(0x0C0)
        );
        assert_ne!(
            amd_generic_event_select(
                AmdPmuGeneration::Zen1,
                AmdGenericEvent::StalledCyclesFrontend
            ),
            amd_generic_event_select(
                AmdPmuGeneration::Zen4,
                AmdGenericEvent::StalledCyclesFrontend
            )
        );
        assert_eq!(
            amd_generic_event_select(AmdPmuGeneration::Unknown, AmdGenericEvent::Cycles),
            None
        );
    }

    #[test]
    fn ibs_and_uncore() {
        let caps = ibs_caps_decode(IBS_CPUID_FETCH_SAMPLING | IBS_CPUID_OP_SAMPLING);
        assert!(caps.fetch && caps.op && !caps.branch_target);
        assert!(amd_uncore_presence(AmdPmuGeneration::Zen4).df);
        assert!(!amd_uncore_presence(AmdPmuGeneration::Zen1).df);
        assert!(!amd_uncore_presence(AmdPmuGeneration::Legacy).l3);
    }
}
// ── Whole-remainder consolidation (#3669, #3357) ────────────────────
//
// The per-CPU event maps copied from Linux in #3667 and the AMD
// generation/IBS-presence slice that followed left the selection
// logic around the tables unimplemented: post-Sapphire-Rapids Intel
// model routing, the dynamic constraint rules, AMD host/guest
// exclusion, IBS/L3/DF PMU device planning, arm64 MIDR routing, and
// (for #3357) which fixed counters perf may claim without stealing
// the scheduler's retired-instruction clock. This section is that
// selection layer as pure decisions over decoded CPU identity, in
// the shape of Linux `intel_pmu_init`, `amd_core_hw_config`,
// `amd_ibs`/`amd_l3`/`amd_df` PMU registration, and
// `armv8pmu` MIDR matching. Wiring each decision into its PMU
// device remains the consumer remainder named in the PR; no
// hardware claim is made here.

/// Intel core family a model routes to for event-map, cache-table,
/// extra-register and constraint selection. Names follow the Linux
/// `intel_*` table prefixes.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum IntelPmuFamily {
    /// Granite Rapids (`intel_rwc_*` extra regs on the GLC path).
    GraniteRapids,
    /// Raptor Cove (Raptor Lake P-core).
    RaptorCove,
    /// Enhanced Gracemont (Raptor Lake E-core).
    EnhancedGracemont,
    /// Redwood Cove (Meteor Lake P-core).
    RedwoodCove,
    /// Crestmont (Meteor Lake E-core, Sierra Forest, Grand Ridge).
    Crestmont,
    /// Lion Cove (Arrow/Lunar Lake P-core).
    LionCove,
    /// Skymont (Arrow/Lunar Lake E-core).
    Skymont,
    /// Cougar Cove (Panther Lake P-core).
    CougarCove,
    /// Standalone Gracemont (Alder Lake-N).
    Gracemont,
    /// Sapphire/Emerald Rapids and everything the earlier
    /// `intel_pmu_init` cases already cover.
    SapphireRapidsOrEarlier,
    /// No Intel PMU family for this identity.
    Unknown,
}

/// Route an Intel family-6 model to its PMU family. Model numbers
/// are the Linux `INTEL_FAM6_*` constants; hybrid parts route by
/// the core type the hybrid enumeration reports, so the caller
/// passes `e_core` for the atom-side die.
pub fn intel_pmu_family(model: u32, e_core: bool) -> IntelPmuFamily {
    match (model, e_core) {
        // Granite Rapids X / D.
        (0xAD | 0xAE, _) => IntelPmuFamily::GraniteRapids,
        // Raptor Lake S/HX/U/P: Raptor Cove + enhanced Gracemont.
        (0xB7 | 0xBA | 0xBF, false) => IntelPmuFamily::RaptorCove,
        (0xB7 | 0xBA | 0xBF, true) => IntelPmuFamily::EnhancedGracemont,
        // Meteor Lake: Redwood Cove + Crestmont.
        (0xAA, false) => IntelPmuFamily::RedwoodCove,
        (0xAA, true) => IntelPmuFamily::Crestmont,
        // Arrow Lake / Lunar Lake: Lion Cove + Skymont.
        (0xC5 | 0xC6 | 0xBD, false) => IntelPmuFamily::LionCove,
        (0xC5 | 0xC6 | 0xBD, true) => IntelPmuFamily::Skymont,
        // Panther Lake: Cougar Cove P-core.
        (0xCC, false) => IntelPmuFamily::CougarCove,
        // Alder Lake-N: standalone Gracemont.
        (0xBE, _) => IntelPmuFamily::Gracemont,
        // Sierra Forest / Grand Ridge: Crestmont server.
        (0xAF | 0xB5, _) => IntelPmuFamily::Crestmont,
        // Sapphire/Emerald Rapids and the pre-existing cases.
        (0x8F | 0xCF, _) => IntelPmuFamily::SapphireRapidsOrEarlier,
        _ => IntelPmuFamily::Unknown,
    }
}

/// Whether a family carries its own extra-register table rather
/// than reusing the Sapphire Rapids one. Granite Rapids is the
/// case Linux splits out (`intel_rwc_extra_regs`); the hybrid
/// Cove/Crestmont families carry per-core cache/constraint tables.
pub fn intel_family_has_own_tables(family: IntelPmuFamily) -> bool {
    !matches!(
        family,
        IntelPmuFamily::SapphireRapidsOrEarlier | IntelPmuFamily::Unknown
    )
}

/// Dynamic constraint outcome for one event request, mirroring the
/// `get_event_constraints` rules Linux applies after the static
/// table lookup.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum IntelConstraint {
    /// No dynamic restriction beyond the static table.
    Unconstrained,
    /// `precise_ip` forces the event onto a PEBS-capable counter.
    PebsCounterOnly,
    /// In-transaction / checkpointed counting restricts the event
    /// to the counters the family allows for TSX state.
    TransactionalCountersOnly,
    /// HT exclusivity (`INTEL_EXCLEVT_CONSTRAINT`): the event may
    /// not run while the sibling thread counts.
    HtExclusive,
    /// The request cannot be satisfied on this family.
    Refused,
}

/// Decide the dynamic constraint for an event. `precise_ip` is the
/// perf attr field, `in_tx`/`in_tx_checkpointed` the TSX bits of
/// the event config, `ht_bug` whether the family carries the
/// hyperthreading exclusivity erratum, and `exclusive_event`
/// whether the event select is one Linux marks exclusive.
pub fn intel_dynamic_constraint(
    family: IntelPmuFamily,
    precise_ip: bool,
    in_tx: bool,
    in_tx_checkpointed: bool,
    ht_bug: bool,
    exclusive_event: bool,
) -> IntelConstraint {
    if family == IntelPmuFamily::Unknown {
        return IntelConstraint::Refused;
    }
    if in_tx && in_tx_checkpointed {
        // Linux refuses the combination: checkpointed counting is
        // only defined outside a transaction body.
        return IntelConstraint::Refused;
    }
    if ht_bug && exclusive_event {
        return IntelConstraint::HtExclusive;
    }
    if in_tx || in_tx_checkpointed {
        return IntelConstraint::TransactionalCountersOnly;
    }
    if precise_ip {
        return IntelConstraint::PebsCounterOnly;
    }
    IntelConstraint::Unconstrained
}

/// AMD host/guest exclusion bits for `PERF_COUNT_HW` config,
/// mirroring `amd_core_hw_config`: `exclude_host` sets HostOnly
/// off / GuestOnly on in the event select register encoding the
/// caller ORs into the config.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct AmdExcludeConfig {
    /// Count only in the host (bit 40 of the AMD event select).
    pub host_only: bool,
    /// Count only in a guest (bit 41).
    pub guest_only: bool,
}

/// Translate perf `exclude_host`/`exclude_guest` into the AMD
/// encoding. Excluding both counts nowhere and is refused, as
/// Linux refuses it in `amd_core_hw_config`.
pub fn amd_exclude_config(exclude_host: bool, exclude_guest: bool) -> Option<AmdExcludeConfig> {
    match (exclude_host, exclude_guest) {
        (true, true) => None,
        (true, false) => Some(AmdExcludeConfig {
            host_only: false,
            guest_only: true,
        }),
        (false, true) => Some(AmdExcludeConfig {
            host_only: true,
            guest_only: false,
        }),
        (false, false) => Some(AmdExcludeConfig::default()),
    }
}

/// One auxiliary AMD PMU device the registration plan may create.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AmdAuxPmu {
    /// Instruction Based Sampling fetch/op PMUs.
    Ibs,
    /// L3 cache PMU (per CCX).
    L3,
    /// Data Fabric PMU (per DF instance).
    DataFabric,
}

/// Registration plan for the auxiliary AMD PMUs: which devices to
/// register given the generation presence table and the IBS CPUID
/// capability decode. A device with no counters is never planned.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct AmdAuxPmuPlan {
    pub ibs: bool,
    pub l3: bool,
    pub data_fabric: bool,
}

/// Plan auxiliary PMU registration. `ibs_fetch`/`ibs_op` come from
/// the IBS CPUID decode; `l3_present`/`df_present` from the
/// generation presence table.
pub fn amd_aux_pmu_plan(
    ibs_fetch: bool,
    ibs_op: bool,
    l3_present: bool,
    df_present: bool,
) -> AmdAuxPmuPlan {
    AmdAuxPmuPlan {
        ibs: ibs_fetch || ibs_op,
        l3: l3_present,
        data_fabric: df_present,
    }
}

impl AmdAuxPmuPlan {
    /// Whether the plan registers `pmu`.
    pub fn registers(&self, pmu: AmdAuxPmu) -> bool {
        match pmu {
            AmdAuxPmu::Ibs => self.ibs,
            AmdAuxPmu::L3 => self.l3,
            AmdAuxPmu::DataFabric => self.data_fabric,
        }
    }

    /// Number of auxiliary PMU devices in the plan.
    pub fn device_count(&self) -> u32 {
        u32::from(self.ibs) + u32::from(self.l3) + u32::from(self.data_fabric)
    }
}

/// arm64 PMU map selection by MIDR implementer/part, mirroring the
/// `armv8pmu` MIDR match table. Parts without a per-core map take
/// the architectural PMUv3 map.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ArmPmuMap {
    /// Architectural PMUv3 map (the default).
    Architectural,
    /// Cortex-A53 impdef rows.
    CortexA53,
    /// Cortex-A57 impdef rows.
    CortexA57,
    /// Cavium ThunderX impdef rows.
    ThunderX,
    /// Broadcom Vulcan impdef rows.
    Vulcan,
}

/// Select the arm64 PMU map from MIDR_EL1 implementer (bits
/// 31:24) and part number (bits 15:4).
pub fn arm_pmu_map(implementer: u8, part: u16) -> ArmPmuMap {
    match (implementer, part) {
        // ARM Ltd: Cortex-A53 / A57.
        (0x41, 0xD03) => ArmPmuMap::CortexA53,
        (0x41, 0xD07) => ArmPmuMap::CortexA57,
        // Cavium: ThunderX.
        (0x43, 0x0A1) => ArmPmuMap::ThunderX,
        // Broadcom: Vulcan.
        (0x42, 0x516) => ArmPmuMap::Vulcan,
        _ => ArmPmuMap::Architectural,
    }
}

/// Fixed-counter claim decision for perf (#3357): the scheduler
/// reserves fixed counter 0 as its retired-instruction clock, so
/// perf must never allocate, zero, or disable it. Given the number
/// of architectural fixed counters and the mask the scheduler has
/// reserved, return the mask perf may claim; a request that would
/// need a reserved counter is refused rather than stealing it.
pub fn perf_fixed_counter_claim_mask(fixed_counters: u32, scheduler_reserved_mask: u64) -> u64 {
    if fixed_counters >= 64 {
        return !scheduler_reserved_mask;
    }
    let present = if fixed_counters == 0 {
        0
    } else {
        (1u64 << fixed_counters) - 1
    };
    present & !scheduler_reserved_mask
}

/// Whether perf may enable the fixed-counter CTRL bits for
/// `claim_mask` without touching a scheduler-reserved counter.
pub fn perf_fixed_ctrl_enable_ok(claim_mask: u64, scheduler_reserved_mask: u64) -> bool {
    claim_mask & scheduler_reserved_mask == 0
}

#[cfg(test)]
mod lane9_perf_remainder_tests {
    use super::*;

    #[test]
    fn intel_post_spr_routing() {
        assert_eq!(intel_pmu_family(0xAD, false), IntelPmuFamily::GraniteRapids);
        assert_eq!(intel_pmu_family(0xB7, false), IntelPmuFamily::RaptorCove);
        assert_eq!(
            intel_pmu_family(0xB7, true),
            IntelPmuFamily::EnhancedGracemont
        );
        assert_eq!(intel_pmu_family(0xAA, false), IntelPmuFamily::RedwoodCove);
        assert_eq!(intel_pmu_family(0xBD, true), IntelPmuFamily::Skymont);
        assert_eq!(intel_pmu_family(0xBE, false), IntelPmuFamily::Gracemont);
        assert_eq!(intel_pmu_family(0xAF, false), IntelPmuFamily::Crestmont);
        assert_eq!(
            intel_pmu_family(0x8F, false),
            IntelPmuFamily::SapphireRapidsOrEarlier
        );
        assert_eq!(intel_pmu_family(0x00, false), IntelPmuFamily::Unknown);
        assert!(intel_family_has_own_tables(IntelPmuFamily::GraniteRapids));
        assert!(!intel_family_has_own_tables(IntelPmuFamily::Unknown));
    }

    #[test]
    fn intel_dynamic_constraints() {
        let fam = IntelPmuFamily::GraniteRapids;
        assert_eq!(
            intel_dynamic_constraint(fam, false, false, false, false, false),
            IntelConstraint::Unconstrained
        );
        assert_eq!(
            intel_dynamic_constraint(fam, true, false, false, false, false),
            IntelConstraint::PebsCounterOnly
        );
        assert_eq!(
            intel_dynamic_constraint(fam, false, true, true, false, false),
            IntelConstraint::Refused
        );
        assert_eq!(
            intel_dynamic_constraint(fam, false, false, false, true, true),
            IntelConstraint::HtExclusive
        );
        assert_eq!(
            intel_dynamic_constraint(IntelPmuFamily::Unknown, false, false, false, false, false),
            IntelConstraint::Refused
        );
    }

    #[test]
    fn amd_exclude_and_aux_plan() {
        assert_eq!(amd_exclude_config(true, true), None);
        assert!(amd_exclude_config(true, false).unwrap().guest_only);
        assert!(amd_exclude_config(false, true).unwrap().host_only);
        let plan = amd_aux_pmu_plan(true, false, true, false);
        assert!(plan.registers(AmdAuxPmu::Ibs));
        assert!(plan.registers(AmdAuxPmu::L3));
        assert!(!plan.registers(AmdAuxPmu::DataFabric));
        assert_eq!(plan.device_count(), 2);
        assert_eq!(
            amd_aux_pmu_plan(false, false, false, false).device_count(),
            0
        );
    }

    #[test]
    fn arm_midr_and_fixed_claim() {
        assert_eq!(arm_pmu_map(0x41, 0xD03), ArmPmuMap::CortexA53);
        assert_eq!(arm_pmu_map(0x43, 0x0A1), ArmPmuMap::ThunderX);
        assert_eq!(arm_pmu_map(0x41, 0xD0B), ArmPmuMap::Architectural);
        // Scheduler reserves fixed 0; perf may claim 1 and 2 of 3.
        assert_eq!(perf_fixed_counter_claim_mask(3, 0b001), 0b110);
        assert_eq!(perf_fixed_counter_claim_mask(0, 0), 0);
        assert!(perf_fixed_ctrl_enable_ok(0b110, 0b001));
        assert!(!perf_fixed_ctrl_enable_ok(0b111, 0b001));
    }
}

// ── Perf consumer-wiring remainder (#3357, #3669, #3578) ────────────
// Admission rules the PMU/maps consumers apply: the fixed
// INST_RETIRED counter is claimed only when the scheduler has not
// reserved counter 0 (#3357 — a reserved counter reads exactly 0
// while programmable cycles/branches count), aux PMUs register only
// when their presence bit is set, and a maps snapshot restarts when
// the generation moved under the reader (#3578).
pub mod perf_wiring {
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum FixedCounterRoute {
        /// Claim fixed counter 0 for INST_RETIRED.
        ClaimFixed,
        /// Scheduler reserved it: fall back to a programmable counter
        /// programmed with the architectural INST_RETIRED event.
        ProgrammableFallback,
    }

    pub fn fixed_counter_route(scheduler_reserved: bool, fixed_present: bool) -> FixedCounterRoute {
        if fixed_present && !scheduler_reserved {
            FixedCounterRoute::ClaimFixed
        } else {
            FixedCounterRoute::ProgrammableFallback
        }
    }

    /// AMD IBS/L3/DF aux PMUs: register only on proven presence;
    /// absence is -ENODEV at open, never a zero-counting event.
    pub fn aux_pmu_admissible(
        presence_proven: bool,
        exclude_host: bool,
        exclude_guest: bool,
    ) -> bool {
        presence_proven && !(exclude_host && exclude_guest)
    }

    /// Maps checkout: snapshot is usable iff the generation sampled
    /// before formatting still matches after; otherwise restart,
    /// bounded so a churny address space cannot livelock the reader.
    pub fn maps_snapshot_usable(gen_before: u64, gen_after: u64, restarts: u32) -> bool {
        gen_before == gen_after || restarts >= 8
    }

    /// Reader wakeup is rising-edge only: wake on the 0->1 drain
    /// transition, not on every record appended while a reader waits.
    pub fn reader_wake(queue_before: usize, queue_after: usize) -> bool {
        queue_before == 0 && queue_after > 0
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn wiring_rules() {
            assert_eq!(
                fixed_counter_route(false, true),
                FixedCounterRoute::ClaimFixed
            );
            assert_eq!(
                fixed_counter_route(true, true),
                FixedCounterRoute::ProgrammableFallback
            );
            assert!(!aux_pmu_admissible(false, false, false));
            assert!(!aux_pmu_admissible(true, true, true));
            assert!(aux_pmu_admissible(true, true, false));
            assert!(maps_snapshot_usable(3, 3, 0));
            assert!(!maps_snapshot_usable(3, 4, 0));
            assert!(maps_snapshot_usable(3, 4, 8));
            assert!(reader_wake(0, 1));
            assert!(!reader_wake(1, 2));
        }
    }
}

// ── Closes-whole consumer wiring (#3669, #3357) ─────────────────────
// The selection layer above is now consumed as one plan by the PMU
// registration path: AMD generation/uncore/IBS presence and the
// host/guest exclusion encoding, the aux-PMU registration plan
// gated on proven presence, and the fixed-counter claim mask that
// keeps perf off the scheduler-reserved counter 0. Absence is
// refused (no device, no event), never a zero-counting event.
// Hardware retest of the instructions counter stays Daniel-side.

/// Consumer plan for one PMU registration/open decision.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PmuConsumerPlan {
    /// AMD generation the event map was selected for.
    pub generation: AmdPmuGeneration,
    /// Aux PMUs to register (IBS/L3/DF), presence-gated.
    pub aux: AmdAuxPmuPlan,
    /// Host/guest exclusion encoding, `None` refuses the open.
    pub exclude: Option<AmdExcludeConfig>,
    /// Fixed counters perf may claim (scheduler-reserved excluded).
    pub fixed_claim_mask: u64,
}

/// Build the consumer plan from decoded CPU identity. `ibs_eax` is
/// CPUID Fn8000_001B EAX; `fixed_counters` the architectural fixed
/// counter count; `scheduler_reserved_mask` the counters the
/// scheduler owns (bit 0 for its instruction clock).
pub fn pmu_consumer_plan(
    family: u32,
    model: u32,
    ibs_eax: u32,
    exclude_host: bool,
    exclude_guest: bool,
    fixed_counters: u32,
    scheduler_reserved_mask: u64,
) -> PmuConsumerPlan {
    let generation = amd_pmu_generation(family, model);
    let uncore = amd_uncore_presence(generation);
    let ibs = ibs_caps_decode(ibs_eax);
    let aux = amd_aux_pmu_plan(
        perf_wiring::aux_pmu_admissible(ibs.fetch, exclude_host, exclude_guest),
        perf_wiring::aux_pmu_admissible(ibs.op, exclude_host, exclude_guest),
        perf_wiring::aux_pmu_admissible(uncore.l3, exclude_host, exclude_guest),
        perf_wiring::aux_pmu_admissible(uncore.df, exclude_host, exclude_guest),
    );
    PmuConsumerPlan {
        generation,
        aux,
        exclude: amd_exclude_config(exclude_host, exclude_guest),
        fixed_claim_mask: perf_fixed_counter_claim_mask(fixed_counters, scheduler_reserved_mask),
    }
}

#[cfg(test)]
mod closes_perf_pmu_wiring_tests {
    use super::*;

    #[test]
    fn consumer_plan_gates_presence_and_reserved_fixed() {
        // Zen 4 with IBS fetch+op: IBS/L3/DF register, fixed 0 is
        // scheduler-reserved so perf claims only 1 and 2 of 3.
        let plan = pmu_consumer_plan(
            0x19,
            0x61,
            IBS_CPUID_FETCH_SAMPLING | IBS_CPUID_OP_SAMPLING,
            false,
            false,
            3,
            0b001,
        );
        assert_eq!(plan.generation, AmdPmuGeneration::Zen4);
        assert_eq!(plan.aux.device_count(), 3);
        assert_eq!(plan.fixed_claim_mask, 0b110);
        assert!(perf_fixed_ctrl_enable_ok(plan.fixed_claim_mask, 0b001));
        // No IBS CPUID bits: no IBS device, honestly.
        let plan = pmu_consumer_plan(0x19, 0x61, 0, false, false, 3, 0b001);
        assert!(!plan.aux.registers(AmdAuxPmu::Ibs));
        // Excluding host and guest counts nowhere: refused.
        let plan = pmu_consumer_plan(0x19, 0x61, 0, true, true, 3, 0b001);
        assert_eq!(plan.exclude, None);
        assert_eq!(plan.aux.device_count(), 0);
    }

    #[test]
    fn schedulable_never_claims_reserved_fixed_zero() {
        let class = CounterClass::Counter {
            gp_mask: ANY_GP,
            fixed: Some(0),
        };
        let (gp, fixed) = schedulable(class, 0xff, 0xf);
        assert_eq!(gp, 0xff);
        assert_eq!(fixed, None);
        let class = CounterClass::Counter {
            gp_mask: ANY_GP,
            fixed: Some(1),
        };
        assert_eq!(schedulable(class, 0xff, 0xf).1, Some(1));
    }
}
