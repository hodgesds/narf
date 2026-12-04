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
//! Per core PMU (Alder Lake / Raptor Lake, `intel_pmu_init` case
//! `INTEL_ALDERLAKE*`):
//!
//! | PMU        | init                 | cache table                     | extra regs            | constraints                    |
//! |------------|----------------------|---------------------------------|-----------------------|--------------------------------|
//! | `cpu_core` | `intel_pmu_init_glc` | `glc_hw_cache_event_ids` + `glc_hw_cache_extra_regs` | `intel_glc_extra_regs` | `intel_glc_event_constraints` |
//! | `cpu_atom` | `intel_pmu_init_grt` | `glp_hw_cache_event_ids` (ITLB read access = -1) + `tnt_hw_cache_extra_regs` | `intel_grt_extra_regs` | `intel_grt_event_constraints` |
//! | `cpu`      | generic arch perfmon (`default:`) | none (NARF keeps the architectural LLC pair, see [`resolve_cache`]) | none | `intel_gen_event_constraints` (v2-v4) / `intel_v5_gen_event_constraints` (v5+) |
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
    /// AMD/Hygon part (`amd_pmu_init`); every other field is unused.
    pub amd: bool,
    /// `x86_pmu.version` (CPUID.0AH:EAX[7:0]).
    pub version: u8,
    /// `x86_pmu.events_maskl` (CPUID.0AH:EBX): bit N set = architectural
    /// event N is unavailable.
    pub events_maskl: u32,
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
        Self {
            amd,
            version: (eax & 0xff) as u8,
            events_maskl: ebx,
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

/// `amd_zen1/2_perfmon_event_map` ids 0..=5 (identical across Zen
/// generations); NARF leaves the generation-specific stalled-cycles and
/// reference-cycles entries unmapped.
const AMD_ZEN_PERFMON_EVENT_MAP: [u64; PERF_COUNT_HW_MAX as usize] =
    [0x0076, 0x00c0, 0xff60, 0x0964, 0x00c2, 0x00c3, 0, 0, 0, 0];

/// The generic-event map `pmu` uses on `model` (Linux `x86_pmu.event_map`
/// after `intel_pmu_ref_cycles_ext` and `intel_arch_events_quirk`).
pub fn hardware_event_map(model: PmuModel, pmu: CorePmu) -> [u64; PERF_COUNT_HW_MAX as usize] {
    if model.amd {
        return AMD_ZEN_PERFMON_EVENT_MAP;
    }
    let mut map = INTEL_PERFMON_EVENT_MAP;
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

/// `intel_gen_event_constraints` (generic architectural perfmon v2-v4).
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
        CorePmu::Cpu => match model.version {
            0 | 1 => &[],
            2..=4 => INTEL_GEN_EVENT_CONSTRAINTS,
            _ => INTEL_V5_GEN_EVENT_CONSTRAINTS,
        },
    }
}

/// `use_fixed_pseudo_encoding`: a fixed event with event code 0 exists only
/// on its fixed counter.
const fn use_fixed_pseudo_encoding(code: u64) -> bool {
    code & 0xff == 0
}

/// The counter class of `evtsel` on `pmu` (Linux
/// `x86_get_event_constraints`: the first matching constraint, else
/// `unconstrained`), in its static form: a non-pseudo fixed event may also
/// use any GP counter (`intel_pmu_check_event_constraints` extends the mask
/// with `cntr_mask`), a topdown constraint never does.
///
/// Slots and metric constraints only become [`CounterClass::Slots`] /
/// [`CounterClass::Metric`] on `cpu_core`, the one core PMU with
/// PERF_METRICS; the generic v5 slots constraint is a plain fixed-3 event.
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
        if pmu == CorePmu::Core && c.idxmsk & INTEL_PMC_MSK_TOPDOWN != 0 {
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
            fixed.filter(|&n| n < 32 && fixed_present & (1 << n) != 0),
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

/// `hybrid(pmu, extra_regs)`; the generic `cpu` PMU has none.
pub fn extra_regs(model: PmuModel, pmu: CorePmu) -> &'static [ExtraReg] {
    match pmu {
        _ if model.amd => &[],
        CorePmu::Core => INTEL_GLC_EXTRA_REGS,
        CorePmu::Atom => INTEL_GRT_EXTRA_REGS,
        CorePmu::Cpu => &[],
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

/// `hybrid_var(pmu, hw_cache_event_ids)` and `hw_cache_extra_regs`.
fn cache_tables(pmu: CorePmu) -> (&'static CacheTable, &'static CacheTable) {
    match pmu {
        CorePmu::Core => (&GLC_HW_CACHE_EVENT_IDS, &GLC_HW_CACHE_EXTRA_REGS),
        CorePmu::Atom => (&GRT_HW_CACHE_EVENT_IDS, &TNT_HW_CACHE_EXTRA_REGS),
        CorePmu::Cpu => (&GENERIC_HW_CACHE_EVENT_IDS, &NO_CACHE_EXTRA_REGS),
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
/// AMD cache events are not mapped here (`-EOPNOTSUPP`).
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
        return Err(ResolveError::OpNotSupp);
    }
    let (ids, extras) = cache_tables(pmu);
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
/// - on `cpu_core` (the PMU with `PERF_CAP_METRICS`), the slots event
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
    let evtsel = config & X86_RAW_EVENT_MASK;
    if model.amd {
        return Ok(HwEvent {
            pmu,
            evtsel,
            extra: 0,
            class: CounterClass::Counter {
                gp_mask: ANY_GP,
                fixed: None,
            },
        });
    }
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
    if pmu == CorePmu::Core && (is_metric_event(config) || is_slots_event(config)) {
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
        version: 5,
        events_maskl: 0,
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
        let amd = PmuModel { amd: true, ..ADL };
        if resolve_hardware_on(amd, CorePmu::Cpu, 0).map(|e| e.evtsel) != Ok(0x0076)
            || resolve_hardware_on(amd, CorePmu::Cpu, 6) != Err(ResolveError::NoEnt)
        {
            return TestResult::Fail("AMD Zen generic map");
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
            && c(CorePmu::Cpu, 0, 0, 0) == Err(ResolveError::NoEnt);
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
            && core(INTEL_FIXED_VLBR_EVENT, 0, 0) == Err(ResolveError::OpNotSupp);
        if !ok {
            return TestResult::Fail("raw config resolution");
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/x86_64/pmu", raw_resolution_matches_linux);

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
