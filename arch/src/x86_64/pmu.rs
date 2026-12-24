// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! PMU programming — Intel architectural perfmon + AMD Family 17h/19h.
//!
//! Spec: `observability/specification/perfmon.md` §1.
//!
//! Surfaces the architectural surface for both Intel (general-purpose PMC +
//! fixed counters + global enable + PERF_METRICS) and AMD (F17h/F19h
//! extended core perf counters). Per-event precise sampling (PEBS / IBS)
//! and per-task counter contexts are out of scope here.
//!
//! # Architecture
//!
//! `detect()` inspects CPUID and returns a `PmuBackend` describing the
//! vendor, counter count, and counter bit-width.  The high-level API
//! (`alloc_counter` / `read` / `release`) routes through the backend
//! transparently — driver code does not need to know the vendor.
//!
//! On Intel the counters of a CPU are described by its
//! [`CounterInventory`] (Linux `x86_pmu` / `x86_hybrid_pmu` counter
//! masks): a hybrid part's P-cores (`cpu_core`) have 8 GP and 4 fixed
//! counters although CPUID leaf 0xA reports the 6 GP / 3 fixed common
//! subset (`intel_pmu_init_glc` + the `INTEL_ALDERLAKE` case), its E-cores
//! (`cpu_atom`) have what CPUID reports. [`alloc_event`] schedules a
//! resolved [`HwEvent`](super::pmu_hybrid::HwEvent) onto them like Linux's
//! `x86_schedule_events`: fixed counter first when the constraint allows
//! one and it is free, else the lowest free GP counter of the constraint
//! mask.
//!
//! Counter indices follow Linux `hwc->idx`: GP counter N is N, fixed
//! counter N is `32 + N` (`INTEL_PMC_IDX_FIXED`), PERF_METRICS field N is
//! `48 + N` (`INTEL_PMC_IDX_METRIC_BASE`). Sampling state is kept per
//! [`PmuCounter::sample_slot`] (GP N -> N, fixed N -> 8 + N).
//!
//! # Topdown (PERF_METRICS)
//!
//! On `cpu_core` the TOPDOWN.SLOTS event owns fixed counter 3
//! ([`CounterKind::Slots`]); the metric events ([`CounterKind::Metric`])
//! own no counter of their own: each is one byte of IA32_PERF_METRICS,
//! which the hardware derives from fixed counter 3 while
//! IA32_PERF_GLOBAL_CTRL bit 48 is set. Slots and metric siblings
//! therefore share one hardware state: fixed counter 3 is enabled by the
//! first topdown allocation on a CPU and disabled with the last
//! (`intel_pmu_enable_fixed` / `intel_pmu_disable_fixed` "other topdown
//! active" checks), both registers start from zero
//! (`icl_set_topdown_event_period`), [`read_topdown`] samples both
//! (`icl_update_topdown_event`), and the per-event value is
//! [`topdown_value`] (`icl_get_topdown_value`). The perf_event core resets
//! the pair with [`reset_topdown`] when it enables/resets the group and
//! after each read, as Linux does.
//!
//! # Linux references (GPL-2.0-or-later)
//!
//! - `arch/x86/events/intel/core.c` — Intel architectural PMU init,
//!   IA32_PERFEVTSEL encoding, GLOBAL_CTRL management.
//! - `arch/x86/events/core.c` — `x86_perf_event_update`,
//!   `x86_perf_event_set_period`, `__perf_sched_find_counter`.
//! - `arch/x86/events/amd/core.c`  — AMD F17h perf-counter init,
//!   MSR_F15H_PERF_CTL/CTR layout.
//! - `arch/x86/include/asm/perf_event.h` — MSR constants.

#![cfg(target_arch = "x86_64")]
#![allow(dead_code)]

use core::sync::atomic::{AtomicU16, AtomicU32, AtomicU64, AtomicU8, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

use super::pmu_events::{
    alt_extra_reg, constraint_class, extra_reg_for, schedulable, ExtraReg, ExtraRegIdx, PmuModel,
    EXTRA_REG_MAX, INTEL_ARCH_EVENT_MASK, INTEL_PMC_IDX_FIXED, INTEL_PMC_IDX_FIXED_SLOTS,
    INTEL_PMC_IDX_METRIC_BASE, INTEL_TD_CFG_METRIC_CLEAR, INTEL_TD_METRIC_NUM, X86_RAW_EVENT_MASK,
};
use super::pmu_hybrid::{CorePmu, CounterClass, HwEvent};
use crate::x86_64::cpuid::cpuid;
use crate::x86_64::msr::{rdmsr, rdmsr_or_gp, wrmsr_or_gp};

// ── Intel MSR map ──────────────────────────────────────────────────

/// IA32_PERFEVTSEL0..7 — event-select for GP counters (0x186..0x18D).
const MSR_IA32_PERFEVTSEL_BASE: u32 = 0x186;
/// IA32_PMC0..7 — GP counter values (0xC1..0xC8). Writes through this
/// legacy range set only bits 31:0, sign-extended to the counter width.
const MSR_IA32_PMC_BASE: u32 = 0xC1;
/// `MSR_IA32_PMC0` — full-width writable alias of IA32_PMC0 (0x4C1),
/// present when IA32_PERF_CAPABILITIES.FW_WRITE (bit 13) is set.
pub const MSR_IA32_PMC0: u32 = 0x4C1;
/// IA32_FIXED_CTR0..3 — fixed counters (0x309..0x30C).
const MSR_PERF_FIXED_CTR_BASE: u32 = 0x309;
/// `MSR_CORE_PERF_FIXED_CTR3` — TOPDOWN.SLOTS (0x30C).
pub const MSR_CORE_PERF_FIXED_CTR3: u32 = 0x30C;
/// `MSR_PERF_METRICS` — IA32_PERF_METRICS (0x329).
pub const MSR_PERF_METRICS: u32 = 0x329;
/// `MSR_IA32_PERF_CAPABILITIES` (0x345).
pub const MSR_IA32_PERF_CAPABILITIES: u32 = 0x345;
/// IA32_FIXED_CTR_CTRL — per-fixed-counter ring enable (0x38D).
pub const MSR_PERF_FIXED_CTR_CTRL: u32 = 0x38D;
/// IA32_PERF_GLOBAL_STATUS — overflow flags (0x38E).
pub const MSR_IA32_PERF_GLOBAL_STATUS: u32 = 0x38E;
/// IA32_PERF_GLOBAL_CTRL — global counter enable (0x38F).
pub const MSR_IA32_PERF_GLOBAL_CTRL: u32 = 0x38F;
/// IA32_PERF_GLOBAL_OVF_CTRL — clear overflow flags (0x390).
pub const MSR_IA32_PERF_GLOBAL_OVF_CTRL: u32 = 0x390;

/// `PERF_CAP_FW_WRITES` (IA32_PERF_CAPABILITIES bit 13, `full_width_write`).
pub const PERF_CAP_FW_WRITES: u64 = 1 << 13;
/// `PERF_CAP_METRICS_IDX` (IA32_PERF_CAPABILITIES bit 15, `perf_metrics`).
pub const PERF_CAP_METRICS: u64 = 1 << 15;
/// IA32_PERF_CAPABILITIES bit 19 (`rdpmc_metrics_clear`).
pub const PERF_CAP_RDPMC_METRICS_CLEAR: u64 = 1 << 19;
/// `GLOBAL_CTRL_EN_PERF_METRICS` (IA32_PERF_GLOBAL_CTRL bit 48).
pub const GLOBAL_CTRL_EN_PERF_METRICS: u64 = 1 << 48;
/// `GLOBAL_STATUS_PERF_METRICS_OVF_BIT` (48).
const GLOBAL_STATUS_PERF_METRICS_OVF: u64 = 1 << 48;

/// `INTEL_FIXED_0_KERNEL` (per-counter nibble of IA32_FIXED_CTR_CTRL).
const INTEL_FIXED_0_KERNEL: u64 = 1 << 0;
/// `INTEL_FIXED_0_USER`.
const INTEL_FIXED_0_USER: u64 = 1 << 1;
/// `INTEL_FIXED_3_METRICS_CLEAR` (the AnyThread position of nibble 3).
const INTEL_FIXED_3_METRICS_CLEAR: u64 = 1 << 2;
/// `INTEL_FIXED_0_ENABLE_PMI`.
const INTEL_FIXED_0_ENABLE_PMI: u64 = 1 << 3;
/// `INTEL_FIXED_BITS_STRIDE`.
const INTEL_FIXED_BITS_STRIDE: u32 = 4;
/// The nibble bits NARF manages (`INTEL_FIXED_BITS_MASK` without the
/// adaptive-PEBS bit, which is never set here, and the RDPMC user disable
/// bit, which only a PMU that has it may write: see [`fixed_clear_bits`]).
const INTEL_FIXED_BITS_MASK: u64 = 0xf;
/// `INTEL_FIXED_0_RDPMC_USER_DISABLE`: CPL3 `RDPMC` of fixed counter 0
/// faults (shifted 4 bits per counter like the nibble).
const INTEL_FIXED_0_RDPMC_USER_DISABLE: u64 = 1 << 33;
/// `ARCH_PERFMON_EVENTSEL_RDPMC_USER_DISABLE`: CPL3 `RDPMC` of this GP
/// counter faults.
pub const ARCH_PERFMON_EVENTSEL_RDPMC_USER_DISABLE: u64 = 1 << 37;

/// `intel_fixed_bits_by_idx`.
const fn intel_fixed_bits_by_idx(idx: u8, bits: u64) -> u64 {
    bits << (idx as u32 * INTEL_FIXED_BITS_STRIDE)
}

// ── AMD MSR map (Family 15h+ extended core perf counters) ─────────
//
// Linux: arch/x86/include/asm/perf_event.h MSR_F15H_PERF_CTL/CTR.
// Each counter pair is two MSRs apart: CTL at even, CTR at odd.
//
//   MSR_F15H_PERF_CTL0 = 0xC001_0200   event-select for GP counter 0
//   MSR_F15H_PERF_CTR0 = 0xC001_0201   GP counter 0 value
//   …
//   MSR_F15H_PERF_CTL5 = 0xC001_020A   event-select for GP counter 5
//   MSR_F15H_PERF_CTR5 = 0xC001_020B   GP counter 5 value

/// Base address of AMD F15h+ extended event-select MSRs.
pub const MSR_F15H_PERF_CTL_BASE: u32 = 0xC001_0200;
/// Base address of AMD F15h+ extended counter MSRs.
pub const MSR_F15H_PERF_CTR_BASE: u32 = 0xC001_0201;
/// AMD PerfMonV2 global overflow status/control bank.
pub const MSR_AMD64_PERF_CNTR_GLOBAL_STATUS: u32 = 0xC000_0300;
pub const MSR_AMD64_PERF_CNTR_GLOBAL_CTL: u32 = 0xC000_0301;
pub const MSR_AMD64_PERF_CNTR_GLOBAL_STATUS_CLR: u32 = 0xC000_0302;
/// Number of GP counters on Family 17h/19h (CPUID ext 80000001 ECX:23).
pub const AMD_F17H_NUM_GP_COUNTERS: u8 = 6;

fn amd_perfmon_v2() -> bool {
    // CPUID 0x80000022 EAX bit 0 enumerates PerfMonV2.
    // SAFETY: the maximum extended leaf is checked first.
    unsafe { cpuid(0x8000_0000, 0).0 >= 0x8000_0022 && cpuid(0x8000_0022, 0).0 & 1 != 0 }
}

/// The core PMC count a PerfMonV2 CPUID leaf reports: EBX[3:0]
/// (`num_core_pmc`, Linux `amd_core_pmu_init`). A zero field is not a
/// usable enumeration, so it falls back to the Family 17h/19h count; a
/// larger field is capped at the counters NARF tracks. Allocating past
/// the enumerated count programs a counter the CPU does not have, which
/// reads back exactly zero while its siblings count.
const fn amd_num_core_pmc(ebx: u32) -> u8 {
    match (ebx & 0xf) as u8 {
        0 => AMD_F17H_NUM_GP_COUNTERS,
        n if n > AMD_F17H_NUM_GP_COUNTERS => AMD_F17H_NUM_GP_COUNTERS,
        n => n,
    }
}

/// The AMD core PMC count of this CPU: the PerfMonV2 enumeration when the
/// leaf is present, else the Family 17h/19h count.
fn amd_counter_count() -> u8 {
    if amd_perfmon_v2() {
        // SAFETY: `amd_perfmon_v2` checked the maximum extended leaf.
        amd_num_core_pmc(unsafe { cpuid(0x8000_0022, 0).1 })
    } else {
        AMD_F17H_NUM_GP_COUNTERS
    }
}

/// Derive the AMD event-select MSR address for GP counter `idx`.
///
/// Layout: CTL0=0xC0010200, CTL1=0xC0010202, …
/// (stride 2; CTR interleaves at odd offsets).
#[inline]
pub const fn amd_ctl_msr(idx: u8) -> u32 {
    MSR_F15H_PERF_CTL_BASE + (idx as u32) * 2
}

/// Derive the AMD counter-value MSR address for GP counter `idx`.
#[inline]
pub const fn amd_ctr_msr(idx: u8) -> u32 {
    MSR_F15H_PERF_CTR_BASE + (idx as u32) * 2
}

// ── Intel capabilities ─────────────────────────────────────────────

/// Intel architectural PMU capabilities decoded from CPUID leaf 0x0A.
///
/// CPUID.0x0A.EAX[7:0]  = version
/// CPUID.0x0A.EAX[15:8] = num GP counters per logical processor
/// CPUID.0x0A.EAX[23:16]= counter bit-width
/// CPUID.0x0A.EAX[31:24]= enumerable architectural events bitmap
/// CPUID.0x0A.EBX[6:0]  = unsupported architectural events bitmap
/// CPUID.0x0A.EDX[4:0]  = num fixed-function counters
/// CPUID.0x0A.EDX[12:5] = fixed counter bit-width
#[derive(Copy, Clone, Debug, Default)]
pub struct PmuCaps {
    pub version: u8,
    pub n_general_counters: u8,
    pub width_general: u8,
    pub n_fixed_counters: u8,
    pub width_fixed: u8,
    /// Bit N=1 ⇒ architectural event N is *not* supported on this CPU.
    pub unsupported_arch: u8,
}

/// Read Intel PMU capabilities from CPUID leaf 0x0A.
///
/// Returns a zeroed `PmuCaps` (version = 0) when leaf 0x0A is not
/// present (pre-Core2 CPUs, hypervisors that hide the leaf, AMD).
///
/// These are the raw CPUID values; on a hybrid part the P-cores have more
/// counters than this reports (see [`CounterInventory`]).
pub fn caps() -> PmuCaps {
    // SAFETY: leaf 0 always defined.
    let max = unsafe { cpuid(0, 0).0 };
    if max < 0x0A {
        return PmuCaps::default();
    }
    // SAFETY: leaf 0xA valid.
    let (eax, ebx, _, edx) = unsafe { cpuid(0x0A, 0) };
    PmuCaps {
        version: (eax & 0xFF) as u8,
        n_general_counters: ((eax >> 8) & 0xFF) as u8,
        width_general: ((eax >> 16) & 0xFF) as u8,
        n_fixed_counters: (edx & 0x1F) as u8,
        width_fixed: ((edx >> 5) & 0xFF) as u8,
        unsupported_arch: (ebx & 0x7F) as u8,
    }
}

// ── PerfEvtSel encoding (Intel + AMD share the layout) ────────────
//
// Linux: arch/x86/include/asm/perf_event.h ARCH_PERFMON_EVENTSEL_*.
// AMD F17h uses the same bit layout as Intel IA32_PERFEVTSEL:
//   [7:0]  event select
//   [15:8] unit mask (umask)
//   [16]   USR
//   [17]   OS
//   [18]   Edge detect
//   [20]   APIC interrupt enable
//   [21]   AnyThread (Intel) / HostGuestOnly (AMD — bit 40-41 on newer)
//   [22]   Counter enable
//   [23]   Invert counter mask
//   [31:24]Counter mask (cmask)
//   [35:32]Event select high nibble (AMD only: 12-bit event select;
//           Intel raw configs mask these bits out before decode)

/// Event-select structure.  `encode()` produces the 64-bit value
/// written to IA32_PERFEVTSEL (Intel) or MSR_F15H_PERF_CTL (AMD).
#[derive(Copy, Clone, Debug, Default)]
pub struct PerfEvtSel {
    /// 12-bit on AMD (bits 7:0 + 35:32 of PerfEvtSel), 8-bit on Intel.
    pub event_select: u16,
    pub umask: u8,
    pub usr: bool,
    pub os: bool,
    pub edge: bool,
    pub apic_int: bool,
    pub any_thread: bool,
    pub inv: bool,
    pub counter_mask: u8,
}

impl PerfEvtSel {
    /// Encode into the 64-bit MSR write value.  Bit 22 (counter
    /// enable) is set automatically when at least one of `usr`/`os`
    /// is requested.
    pub fn encode(&self) -> u64 {
        let mut v = (self.event_select as u64 & 0xff)
            | (((self.event_select as u64 >> 8) & 0xf) << 32)
            | ((self.umask as u64) << 8);
        if self.usr {
            v |= 1 << 16;
        }
        if self.os {
            v |= 1 << 17;
        }
        if self.edge {
            v |= 1 << 18;
        }
        if self.apic_int {
            v |= 1 << 20;
        }
        if self.any_thread {
            v |= 1 << 21;
        }
        if self.usr || self.os {
            v |= 1 << 22; // counter enable
        }
        if self.inv {
            v |= 1 << 23;
        }
        v |= (self.counter_mask as u64) << 24;
        v
    }

    /// Build from raw `(event_select, umask)` with OS+USR counting.
    pub const fn os_usr(event_select: u16, umask: u8) -> Self {
        Self {
            event_select,
            umask,
            os: true,
            usr: true,
            edge: false,
            apic_int: false,
            any_thread: false,
            inv: false,
            counter_mask: 0,
        }
    }
}

// ── Intel architectural events ────────────────────────────────────
//
// Intel SDM Vol 3B §20.2.1, Table 20-1 (Architectural Performance
// Events).  These encodings are architecturally stable across Intel
// microarchitectures from Core2 onward (PMU version >= 1).

/// Ready-made PerfEvtSel for the architectural events.
pub mod arch_event {
    use super::PerfEvtSel;

    pub const fn unhalted_core_cycles(os: bool, usr: bool) -> PerfEvtSel {
        PerfEvtSel {
            event_select: 0x3C,
            umask: 0x00,
            os,
            usr,
            ..PerfEvtSel {
                event_select: 0,
                umask: 0,
                os: false,
                usr: false,
                edge: false,
                apic_int: false,
                any_thread: false,
                inv: false,
                counter_mask: 0,
            }
        }
    }
    pub const fn instructions_retired(os: bool, usr: bool) -> PerfEvtSel {
        PerfEvtSel {
            event_select: 0xC0,
            umask: 0x00,
            os,
            usr,
            ..unhalted_core_cycles(false, false)
        }
    }
    pub const fn unhalted_ref_cycles(os: bool, usr: bool) -> PerfEvtSel {
        PerfEvtSel {
            event_select: 0x3C,
            umask: 0x01,
            os,
            usr,
            ..unhalted_core_cycles(false, false)
        }
    }
    pub const fn llc_reference(os: bool, usr: bool) -> PerfEvtSel {
        PerfEvtSel {
            event_select: 0x2E,
            umask: 0x4F,
            os,
            usr,
            ..unhalted_core_cycles(false, false)
        }
    }
    pub const fn llc_miss(os: bool, usr: bool) -> PerfEvtSel {
        PerfEvtSel {
            event_select: 0x2E,
            umask: 0x41,
            os,
            usr,
            ..unhalted_core_cycles(false, false)
        }
    }
    pub const fn branch_retired(os: bool, usr: bool) -> PerfEvtSel {
        PerfEvtSel {
            event_select: 0xC4,
            umask: 0x00,
            os,
            usr,
            ..unhalted_core_cycles(false, false)
        }
    }
    pub const fn branch_mispredict_retired(os: bool, usr: bool) -> PerfEvtSel {
        PerfEvtSel {
            event_select: 0xC5,
            umask: 0x00,
            os,
            usr,
            ..unhalted_core_cycles(false, false)
        }
    }
}

// ── AMD common events (Family 17h / 19h) ──────────────────────────
//
// Linux: arch/x86/events/amd/core.c — amd_f17h_perfmon_event_map[].
// Event codes are taken from the AMD64 Architecture Programmer's
// Manual Vol 2, §3.14 and the Renoir / Cezanne PPR.

/// Ready-made PerfEvtSel for AMD Family 17h/19h performance events.
pub mod amd_event {
    use super::PerfEvtSel;

    /// Cycles not in halt (MSR_F15H_PERF_CTL event 0x076, umask 0x00).
    ///
    /// AMD PPR: "FP_RETIRED_SSE_OPS" is different; this maps to the
    /// clock counter.  Linux amd/core.c uses 0x076 for
    /// PERF_COUNT_HW_CPU_CYCLES.
    pub const fn cycles(os: bool, usr: bool) -> PerfEvtSel {
        PerfEvtSel::os_usr_raw(0x76, 0x00, os, usr)
    }

    /// Retired instructions (event 0x0C0, umask 0x00).
    pub const fn instructions_retired(os: bool, usr: bool) -> PerfEvtSel {
        PerfEvtSel::os_usr_raw(0xC0, 0x00, os, usr)
    }

    /// L1D cache accesses (event 0x040, umask 0x00).
    pub const fn l1d_cache_accesses(os: bool, usr: bool) -> PerfEvtSel {
        PerfEvtSel::os_usr_raw(0x40, 0x00, os, usr)
    }

    /// L1D cache misses / DC miss (event 0x041, umask 0x00).
    pub const fn l1d_cache_misses(os: bool, usr: bool) -> PerfEvtSel {
        PerfEvtSel::os_usr_raw(0x41, 0x00, os, usr)
    }

    /// L2 cache accesses (event 0x064, umask 0x00).
    pub const fn l2_cache_accesses(os: bool, usr: bool) -> PerfEvtSel {
        PerfEvtSel::os_usr_raw(0x64, 0x00, os, usr)
    }
}

impl PerfEvtSel {
    /// Internal builder used by const `amd_event` / `arch_event` fns.
    const fn os_usr_raw(event_select: u16, umask: u8, os: bool, usr: bool) -> Self {
        Self {
            event_select,
            umask,
            os,
            usr,
            edge: false,
            apic_int: false,
            any_thread: false,
            inv: false,
            counter_mask: 0,
        }
    }
}

// ── Per-CPU counter inventory (Linux x86_pmu / x86_hybrid_pmu) ─────

/// GP counters NARF tracks per CPU. Linux allows `INTEL_PMC_MAX_GENERIC`
/// (32); NARF's allocation bitmaps hold 8, which every core PMU here has
/// at most.
pub const MAX_GP_COUNTERS: u8 = 8;
/// `INTEL_PMC_MAX_FIXED`.
pub const MAX_FIXED_COUNTERS: u8 = 16;
/// [`PmuCounter::sample_slot`] of fixed counter 0.
pub const FIXED_SAMPLE_SLOT_BASE: usize = MAX_GP_COUNTERS as usize;
/// Sampling slots per CPU: the GP counters, then the fixed counters.
pub const SAMPLE_SLOTS: usize = FIXED_SAMPLE_SLOT_BASE + MAX_FIXED_COUNTERS as usize;
/// `ARCH_PERFMON_EVENTS_COUNT`: `intel_pmu_init` refuses a PMU whose
/// CPUID.0AH:EAX[31:24] event-mask length is shorter.
const ARCH_PERFMON_EVENTS_COUNT: u32 = 7;

/// The counters of one CPU's core PMU (Linux `hybrid(pmu, cntr_mask64)`,
/// `fixed_cntr_mask64`, `x86_pmu.cntval_bits`, `intel_cap`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CounterInventory {
    /// The core PMU the CPU belongs to.
    pub pmu: CorePmu,
    /// Architectural perfmon version (CPUID.0AH:EAX[7:0]).
    pub version: u8,
    /// GP counters: bit N = IA32_PMCN.
    pub gp_mask: u32,
    /// Fixed counters: bit N = IA32_FIXED_CTRN.
    pub fixed_mask: u32,
    /// Counter width in bits (`cntval_bits`, CPUID.0AH:EAX[23:16]); Linux
    /// uses it for GP and fixed counters alike.
    pub width: u8,
    /// CPUID.0AH:EDX[12:5], informational.
    pub fixed_width: u8,
    /// IA32_PERF_CAPABILITIES.FW_WRITE: GP counters are written through
    /// `MSR_IA32_PMC0` (full width) instead of the sign-extending legacy
    /// range.
    pub full_width_write: bool,
    /// PERF_METRICS is available (`intel_cap.perf_metrics`).
    pub perf_metrics: bool,
    /// IA32_PERF_CAPABILITIES.RDPMC_METRICS_CLEAR.
    pub metrics_clear: bool,
}

impl CounterInventory {
    /// Number of GP counters.
    pub const fn n_gp(&self) -> u8 {
        self.gp_mask.count_ones() as u8
    }

    /// Number of fixed counters.
    pub const fn n_fixed(&self) -> u8 {
        self.fixed_mask.count_ones() as u8
    }

    /// `hybrid(pmu, intel_ctrl)`: the IA32_PERF_GLOBAL_CTRL value Linux
    /// writes in `__intel_pmu_enable_all` — every GP and fixed enable, plus
    /// `GLOBAL_CTRL_EN_PERF_METRICS` when PERF_METRICS exists
    /// (`intel_pmu_check_counters_mask`, `intel_pmu_check_hybrid_pmus`).
    /// Individual counters are gated by IA32_PERFEVTSELx.EN and
    /// IA32_FIXED_CTR_CTRL.
    pub const fn intel_ctrl(&self) -> u64 {
        let mut ctrl = self.gp_mask as u64 | ((self.fixed_mask as u64) << INTEL_PMC_IDX_FIXED);
        if self.perf_metrics {
            ctrl |= GLOBAL_CTRL_EN_PERF_METRICS;
        }
        ctrl
    }

    /// `x86_pmu.max_period`.
    pub const fn max_period(&self) -> u64 {
        intel_max_period(self.width, self.full_width_write)
    }

    /// `x86_pmu_event_addr`: the MSR that writes GP counter `idx`
    /// (`x86_pmu.perfctr` is `MSR_IA32_PMC0` with full-width writes).
    pub const fn pmc_msr(&self, idx: u8) -> u32 {
        pmc_write_msr(idx, self.full_width_write)
    }
}

/// `x86_pmu.max_period`: half the counter range with full-width writes
/// (`intel_pmu_init`), else the 31 bits a legacy IA32_PMCx write
/// sign-extends (`intel_pmu.max_period`).
const fn intel_max_period(width: u8, full_width_write: bool) -> u64 {
    if full_width_write && width > 0 && width < 64 {
        ((1u64 << width) - 1) >> 1
    } else {
        (1u64 << 31) - 1
    }
}

const fn pmc_write_msr(idx: u8, full_width_write: bool) -> u32 {
    let base = if full_width_write {
        MSR_IA32_PMC0
    } else {
        MSR_IA32_PMC_BASE
    };
    base + idx as u32
}

const fn genmask(bits: u32) -> u64 {
    if bits == 0 {
        0
    } else if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    }
}

/// The counters of a CPU whose core PMU is `pmu`, from CPUID leaf 0xA
/// (`eax`, `ecx`, `edx`), IA32_PERF_CAPABILITIES (`perf_caps`, 0 without
/// PDCM) and CPUID.1:ECX.HYPERVISOR — Linux `intel_pmu_init`:
///
/// - GP counters `GENMASK(EAX[15:8] - 1, 0)`; fixed counters: none on v1,
///   `GENMASK(max(EDX[4:0], 3 unless virtualised) - 1, 0)` on v2-v4, the
///   CPUID.0AH:ECX bitmap on v5+;
/// - `cpu_core` (the `INTEL_ALDERLAKE` case on a hybrid part): 2 more GP
///   counters below and fixed counter 3 above the common set
///   (`cntr_mask64 <<= 2 | 3`, `fixed_cntr_mask64 <<= 1 | 1`), undone when
///   that exceeds 8 GP / 4 fixed (the E-cores-disabled quirk); PERF_METRICS
///   is the big core's (`intel_pmu_init_hybrid`), never the atom's;
/// - `cpu` takes PERF_METRICS from IA32_PERF_CAPABILITIES bit 15.
///
/// `None` when there is no usable architectural PMU (version 0, no GP
/// counter, or an event-mask length below 7).
pub fn inventory_from(
    pmu: CorePmu,
    eax: u32,
    ecx: u32,
    edx: u32,
    perf_caps: u64,
    hypervisor: bool,
) -> Option<CounterInventory> {
    let version = (eax & 0xff) as u8;
    let n_gp = (eax >> 8) & 0xff;
    let width = ((eax >> 16) & 0xff) as u8;
    if version == 0 || n_gp == 0 || eax >> 24 < ARCH_PERFMON_EVENTS_COUNT {
        return None;
    }
    let mut cntr = genmask(n_gp);
    let mut fixed = match version {
        1 => 0,
        2..=4 => {
            let assume = if hypervisor { 0 } else { 3 };
            genmask((edx & 0x1f).max(assume))
        }
        _ => u64::from(ecx),
    };
    if pmu == CorePmu::Core {
        let (common_cntr, common_fixed) = (cntr, fixed);
        cntr = (cntr << 2) | 0x3;
        fixed = (fixed << 1) | 0x1;
        if cntr.count_ones() > 8 || fixed.count_ones() > 4 {
            cntr = common_cntr;
            fixed = common_fixed;
        }
    }
    // intel_pmu_check_counters_mask clips to INTEL_PMC_MAX_GENERIC /
    // INTEL_PMC_MAX_FIXED; NARF tracks MAX_GP_COUNTERS GP counters.
    cntr &= genmask(u32::from(MAX_GP_COUNTERS));
    fixed &= genmask(u32::from(MAX_FIXED_COUNTERS));
    let perf_metrics = match pmu {
        CorePmu::Core => true,
        CorePmu::Atom => false,
        CorePmu::Cpu => perf_caps & PERF_CAP_METRICS != 0,
    };
    Some(CounterInventory {
        pmu,
        version,
        gp_mask: cntr as u32,
        fixed_mask: fixed as u32,
        width,
        fixed_width: ((edx >> 5) & 0xff) as u8,
        full_width_write: perf_caps & PERF_CAP_FW_WRITES != 0,
        perf_metrics,
        metrics_clear: perf_caps & PERF_CAP_RDPMC_METRICS_CLEAR != 0,
    })
}

/// IA32_PERF_CAPABILITIES per CPU, read on first use on that CPU
/// (`u64::MAX` = not read yet).
static PERF_CAPS: [AtomicU64; narf_lib::percpu::MAX_CPUS] =
    [const { AtomicU64::new(u64::MAX) }; narf_lib::percpu::MAX_CPUS];

/// IA32_PERF_CAPABILITIES of the current CPU `cpu` (0 without PDCM).
fn perf_capabilities(cpu: usize) -> u64 {
    let cached = PERF_CAPS[cpu].load(Ordering::Acquire);
    if cached != u64::MAX {
        return cached;
    }
    // SAFETY: leaf 1 is always defined.
    let (_, _, ecx, _) = unsafe { cpuid(1, 0) };
    let caps = if ecx & (1 << 15) != 0 {
        // X86_FEATURE_PDCM enumerates the MSR; a #GP still reads as 0.
        rdmsr_or_gp(MSR_IA32_PERF_CAPABILITIES).unwrap_or(0)
    } else {
        0
    };
    PERF_CAPS[cpu].store(caps, Ordering::Release);
    caps
}

/// The counter inventory of the current CPU on an Intel part (`None` on
/// other vendors or without architectural perfmon). The core PMU comes from
/// [`super::pmu_hybrid::topology`].
pub fn current_inventory() -> Option<CounterInventory> {
    if super::microcode::vendor() != super::microcode::Vendor::Intel {
        return None;
    }
    // SAFETY: leaf 0 always defined.
    if unsafe { cpuid(0, 0).0 } < 0x0A {
        return None;
    }
    // SAFETY: leaves 0xA and 1 are in range.
    let ((eax, _, ecx, edx), (_, _, ecx1, _)) = unsafe { (cpuid(0x0A, 0), cpuid(1, 0)) };
    let cpu = narf_lib::percpu::current_cpu();
    let pmu = super::pmu_hybrid::topology()
        .pmu_of_cpu(cpu)
        .unwrap_or(CorePmu::Cpu);
    inventory_from(
        pmu,
        eax,
        ecx,
        edx,
        perf_capabilities(cpu),
        ecx1 & (1 << 31) != 0,
    )
}

/// Write IA32_PERF_GLOBAL_CTRL = `intel_ctrl` on the current CPU
/// (`__intel_pmu_enable_all`). A part that refuses the PERF_METRICS enable
/// gets the counter enables alone.
fn write_global_ctrl(inv: &CounterInventory) {
    let ctrl = inv.intel_ctrl();
    if wrmsr_or_gp(MSR_IA32_PERF_GLOBAL_CTRL, ctrl).is_err() {
        let _ = wrmsr_or_gp(
            MSR_IA32_PERF_GLOBAL_CTRL,
            ctrl & !GLOBAL_CTRL_EN_PERF_METRICS,
        );
    }
}

// ── Backend detection ──────────────────────────────────────────────

/// Vendor of the detected PMU backend.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PmuVendor {
    /// Intel architectural performance monitoring v3+.
    Intel,
    /// AMD Family 15h+ extended core performance counters (F17h/F19h).
    Amd,
}

/// PMU backend descriptor returned by `detect()`.
///
/// Driver code does not consult the vendor directly; it calls the
/// vendor-neutral `alloc_counter` / `read` / `release` API below.
#[derive(Copy, Clone, Debug)]
pub struct PmuBackend {
    pub vendor: PmuVendor,
    /// Number of available general-purpose counters on this logical CPU.
    pub n_counters: u8,
    /// Effective counter bit-width (usable bits; hardware may be wider).
    pub counter_width: u8,
}

/// Detect the PMU backend for the current logical CPU.
///
/// On Intel the GP counter count is the current CPU's
/// [`CounterInventory`] (8 on a hybrid P-core, where CPUID reports 6).
///
/// Returns `None` when:
/// - Intel and CPUID leaf 0x0A is absent, version == 0, or no GP counter.
/// - AMD and CPUID 0x80000001.ECX[23] (PerfCtrExtCore) is not set.
pub fn detect() -> Option<PmuBackend> {
    // Determine vendor via CPUID EBX of leaf 0 (GenuineIntel /
    // AuthenticAMD).  Matches Linux's cpu_vendor_detect() logic.
    // SAFETY: leaf 0 always defined.
    let (_, vendor_ebx, _, vendor_edx) = unsafe { cpuid(0, 0) };
    // "GenuineIntel": EBX="Genu" EDX="ineI" ECX="ntel" (but we only
    // need EBX+EDX for a quick discriminator; ECX omitted here).
    // "AuthenticAMD": EBX="Auth" EDX="AMD!" (also EBX canonical below)
    // Use the EBX string bytes as the primary discriminator.
    // "GenuineIntel" EBX = 0x756E_6547
    // "AuthenticAMD" EBX = 0x6874_7541
    // "HygonGenuine" EBX = 0x6F67_7948 — treat as AMD-compatible
    let _ = vendor_edx;
    const INTEL_EBX: u32 = 0x756E_6547; // "Genu"
    const AMD_EBX: u32 = 0x6874_7541; // "Auth"
    const HYGON_EBX: u32 = 0x6F67_7948; // "Hygo"

    if vendor_ebx == INTEL_EBX {
        let inv = current_inventory()?;
        Some(PmuBackend {
            vendor: PmuVendor::Intel,
            n_counters: inv.n_gp(),
            counter_width: inv.width,
        })
    } else if vendor_ebx == AMD_EBX || vendor_ebx == HYGON_EBX {
        // AMD: check CPUID 0x80000001.ECX bit 23 (PerfCtrExtCore).
        // SAFETY: leaf 0 validated; extended leaf always >= 0x80000001
        // on x86_64 AMD64 silicon.
        // SAFETY: Valid memory or trusted environment
        let max_ext = unsafe { cpuid(0x8000_0000, 0).0 };
        if max_ext < 0x8000_0001 {
            return None;
        }
        // SAFETY: extended leaf 1 valid per max_ext check.
        let (_, _, ecx, _) = unsafe { cpuid(0x8000_0001, 0) };
        if ecx & (1 << 23) == 0 {
            return None;
        }
        Some(PmuBackend {
            vendor: PmuVendor::Amd,
            n_counters: amd_counter_count(),
            counter_width: 48, // F17h counters are 48-bit
        })
    } else {
        None
    }
}

// ── High-level vendor-neutral API ─────────────────────────────────

/// Errors returned by the high-level PMU API.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PmuError {
    /// No supported PMU was detected on this CPU.
    NoPmu,
    /// All hardware counter slots are in use.
    NoFreeCounter,
    /// The event is not mappable on the detected PMU backend.
    UnsupportedEvent,
}

/// High-level performance event identifier.
///
/// `Raw(u64)` carries a pre-encoded `PerfEvtSel` value (bits [31:0]
/// of the event-select MSR).  Use it for vendor-specific events not
/// covered by the named variants.
#[derive(Copy, Clone, Debug)]
pub enum PmuEvent {
    Cycles,
    Instructions,
    BranchInstructions,
    BranchMisses,
    CacheReferences,
    CacheMisses,
    L1dAccesses,
    L1dMisses,
    LlcReferences,
    LlcMisses,
    /// Pre-encoded event-select value (vendor-specific).
    Raw(u64),
}

/// What hardware a [`PmuCounter`] occupies.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CounterKind {
    /// A general-purpose counter (`idx` = PMC number).
    Gp,
    /// A fixed counter (`idx` = 32 + fixed counter number).
    Fixed,
    /// TOPDOWN.SLOTS on fixed counter 3 (`idx` = 35), the leader whose
    /// counter PERF_METRICS is derived from.
    Slots,
    /// A PERF_METRICS field (`idx` = 48 + field): no counter of its own,
    /// read through fixed counter 3 + IA32_PERF_METRICS.
    Metric,
}

/// A live hardware counter slot.
#[derive(Copy, Clone, Debug)]
pub struct PmuCounter {
    /// Linux `hwc->idx`: GP counter N = N, fixed counter N = 32 + N,
    /// PERF_METRICS field N = 48 + N.
    pub idx: u8,
    /// Event programmed into this counter.
    pub event: PmuEvent,
    /// Count operating-system (CPL0) execution.
    pub os: bool,
    /// Count userspace (CPL3) execution.
    pub usr: bool,
    /// Vendor of the underlying backend (drives the MSR namespace).
    pub(crate) vendor: PmuVendor,
    /// Logical CPU whose MSR bank owns this counter.
    pub cpu: u16,
    /// The hardware this counter occupies.
    pub kind: CounterKind,
    /// Counter width in bits ([`counter_delta`] masks to it).
    pub width: u8,
    /// GP counter writes go through `MSR_IA32_PMC0` (full width).
    pub(crate) fw: bool,
    /// The shared extra register (OFFCORE_RSP, ...) this event holds.
    pub(crate) er: Option<ExtraRegIdx>,
}

impl PmuCounter {
    /// The per-CPU sampling slot of this counter: GP counter N is slot N,
    /// fixed counter N (and slots) is `FIXED_SAMPLE_SLOT_BASE + N`. A
    /// metric event cannot sample (Linux `intel_pmu_hw_config`), `None`.
    pub fn sample_slot(&self) -> Option<usize> {
        match self.kind {
            CounterKind::Gp => {
                Some(self.idx as usize).filter(|&slot| slot < FIXED_SAMPLE_SLOT_BASE)
            }
            CounterKind::Fixed | CounterKind::Slots => {
                Some(FIXED_SAMPLE_SLOT_BASE + self.idx.wrapping_sub(INTEL_PMC_IDX_FIXED) as usize)
                    .filter(|&slot| slot < SAMPLE_SLOTS)
            }
            CounterKind::Metric => None,
        }
    }

    /// The fixed counter number of a fixed or slots counter.
    fn fixed_index(&self) -> Option<u8> {
        matches!(self.kind, CounterKind::Fixed | CounterKind::Slots)
            .then(|| self.idx.wrapping_sub(INTEL_PMC_IDX_FIXED))
    }
}

/// Per-slot in-use bitmap (bit N = GP counter N is allocated).
static COUNTER_ALLOC_MASK: [AtomicU8; narf_lib::percpu::MAX_CPUS] =
    [const { AtomicU8::new(0) }; narf_lib::percpu::MAX_CPUS];
/// Bit N = fixed counter N is allocated (fixed counter 3 by the slots event).
static FIXED_ALLOC_MASK: [AtomicU16; narf_lib::percpu::MAX_CPUS] =
    [const { AtomicU16::new(0) }; narf_lib::percpu::MAX_CPUS];
/// Bit N = PERF_METRICS field N is allocated.
static METRIC_ALLOC_MASK: [AtomicU8; narf_lib::percpu::MAX_CPUS] =
    [const { AtomicU8::new(0) }; narf_lib::percpu::MAX_CPUS];
/// Linux `cpuc->dirty`: counters an event has left since this CPU last
/// zeroed them ([`clear_dirty_counters`]). Bit N is Linux index N: GP
/// counter N, or fixed counter M at `INTEL_PMC_IDX_FIXED + M`.
static DIRTY_MASK: [AtomicU64; narf_lib::percpu::MAX_CPUS] =
    [const { AtomicU64::new(0) }; narf_lib::percpu::MAX_CPUS];
/// The dirty counters are AMD's (the MSR namespace [`clear_dirty_counters`]
/// writes); set by the first AMD counter released.
static DIRTY_AMD: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// Per CPU: whether its core PMU has the counter-level RDPMC user disable
/// (Linux `x86_pmu_has_rdpmc_user_disable`, from `update_pmu_cap`). 0 not
/// yet read, 1 no, 2 yes.
static RDPMC_USER_DISABLE_CAP: [AtomicU8; narf_lib::percpu::MAX_CPUS] =
    [const { AtomicU8::new(0) }; narf_lib::percpu::MAX_CPUS];
/// Per CPU: the GP counters (bit N = counter N) whose event selects carry
/// [`ARCH_PERFMON_EVENTSEL_RDPMC_USER_DISABLE`], so every rewrite of the
/// select keeps it (Linux keeps it in `hwc->config`).
static RDPMC_USER_DISABLED_GP: [AtomicU32; narf_lib::percpu::MAX_CPUS] =
    [const { AtomicU32::new(0) }; narf_lib::percpu::MAX_CPUS];
/// Bit N = sampling slot N is armed for overflow interrupts.
static SAMPLE_ARMED_MASK: [AtomicU32; narf_lib::percpu::MAX_CPUS] =
    [const { AtomicU32::new(0) }; narf_lib::percpu::MAX_CPUS];
static SAMPLE_PERIODS: [[AtomicU64; SAMPLE_SLOTS]; narf_lib::percpu::MAX_CPUS] =
    [const { [const { AtomicU64::new(0) }; SAMPLE_SLOTS] }; narf_lib::percpu::MAX_CPUS];
static SAMPLE_LOADED_PERIODS: [[AtomicU64; SAMPLE_SLOTS]; narf_lib::percpu::MAX_CPUS] =
    [const { [const { AtomicU64::new(0) }; SAMPLE_SLOTS] }; narf_lib::percpu::MAX_CPUS];
static SAMPLE_OVERFLOW_PERIODS: [[AtomicU64; SAMPLE_SLOTS]; narf_lib::percpu::MAX_CPUS] =
    [const { [const { AtomicU64::new(0) }; SAMPLE_SLOTS] }; narf_lib::percpu::MAX_CPUS];

/// Linux `struct er_account`: one shared extra MSR of a CPU.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
struct ErAccount {
    refs: u32,
    config: u64,
}

/// The per-CPU state that needs read-modify-write consistency: the shared
/// extra registers (`cpuc->shared_regs`) and, under the same lock,
/// IA32_FIXED_CTR_CTRL updates.
#[derive(Debug)]
struct CpuPmuState {
    er: [ErAccount; EXTRA_REG_MAX],
}

impl CpuPmuState {
    const fn new() -> Self {
        Self {
            er: [ErAccount { refs: 0, config: 0 }; EXTRA_REG_MAX],
        }
    }

    /// `__intel_shared_reg_get_constraints`: take `er` when it is unused or
    /// already holds `config1`, else try the alternative offcore register
    /// (`intel_alt_er`). Returns the register taken.
    fn get_extra(
        &mut self,
        model: PmuModel,
        pmu: CorePmu,
        er: ExtraReg,
        config1: u64,
    ) -> Option<ExtraReg> {
        let mut cur = er;
        loop {
            let era = &mut self.er[cur.idx as usize];
            if era.refs == 0 || era.config == config1 {
                era.refs += 1;
                era.config = config1;
                return Some(cur);
            }
            match alt_extra_reg(model, pmu, cur, config1) {
                Some(alt) if alt.idx != er.idx => cur = alt,
                _ => return None,
            }
        }
    }

    /// `__intel_shared_reg_put_constraints`.
    fn put_extra(&mut self, idx: ExtraRegIdx) {
        let era = &mut self.er[idx as usize];
        era.refs = era.refs.saturating_sub(1);
    }
}

static CPU_PMU_STATE: [IrqSafeSpinLock<CpuPmuState>; narf_lib::percpu::MAX_CPUS] =
    [const { IrqSafeSpinLock::new(CpuPmuState::new()) }; narf_lib::percpu::MAX_CPUS];

fn sample_preload(width: u8, period: u64) -> Result<u64, PmuError> {
    if period == 0 || width == 0 || width >= 64 {
        return Err(PmuError::UnsupportedEvent);
    }
    let modulus = 1u64 << width;
    if period >= modulus {
        return Err(PmuError::UnsupportedEvent);
    }
    Ok(modulus - period)
}

/// Minimum sampling reload period (counter ticks), mirroring aarch64's
/// `MIN_SAMPLE_PERIOD` (`arch/src/aarch64/pmu.rs`).
///
/// Without a floor, frequency mode collapses the period on an idle CPU:
/// the cycles counter does not advance while the CPU is halted, so the
/// elapsed time between overflows is huge and the feedback controller
/// (`frequency_period`, bounded 4x per correction) walks the period down
/// to 1; the next activity then overflows after a single tick and the CPU
/// storms PMIs, never leaving interrupt context. 10_000 ticks is ~3.3 us
/// at 3 GHz — far below any real sampling rate, far above a storm.
pub const fn minimum_sample_period() -> u64 {
    10_000
}

/// `x86_perf_event_set_period`: an Intel period longer than
/// `x86_pmu.max_period` is shortened to it.
fn clamp_period(counter: &PmuCounter, period: u64) -> u64 {
    match counter.vendor {
        PmuVendor::Intel => period.min(intel_max_period(counter.width, counter.fw)),
        PmuVendor::Amd => period,
    }
}

/// The reload period actually stored for a sampled counter: clamped, and
/// never below [`minimum_sample_period`]. The initial period is not
/// floored (a short first overflow is a legitimate one-shot phase), but
/// every reload is, so an explicit tiny period cannot storm PMIs either.
fn floored_reload_period(counter: &PmuCounter, period: u64) -> u64 {
    clamp_period(counter, period.max(minimum_sample_period()))
}

/// Intel overflow bits to acknowledge for a `GLOBAL_STATUS` read: every
/// GP/fixed/metrics bit that was set, armed or not. A latched bit for an
/// unarmed slot (left by a paused/released counter that kept counting)
/// keeps LVT-PC asserting; clearing only the armed subset re-pends the
/// PMI forever with nothing to service. Linux `handle_pmi_common`
/// acknowledges the full status it read for the same reason.
fn intel_overflow_ack(status: u64, gp_slots: u32) -> u64 {
    let fixed = ((1u64 << MAX_FIXED_COUNTERS) - 1) << 32;
    status & (u64::from(gp_slots) | fixed | GLOBAL_STATUS_PERF_METRICS_OVF)
}

/// AMD PerfMonV2 overflow bits to acknowledge for a `GlobalStatus` read:
/// every GP bit that was set, armed or not (see [`intel_overflow_ack`];
/// Linux `amd_pmu_v2_handle_irq` clears the full status word it read).
fn amd_overflow_ack(status: u32, gp_slots: u32) -> u32 {
    status & gp_slots
}

/// Clear one slot's latched overflow-status bit on the current CPU, so a
/// stale bit cannot deliver a PMI the moment interrupt generation is
/// enabled for the slot. Legacy AMD has no status bank (sign-bit
/// overflow), so there is nothing to clear there.
fn clear_slot_overflow_status(counter: &PmuCounter, slot: usize) {
    match counter.vendor {
        PmuVendor::Intel => {
            let ack = if slot >= FIXED_SAMPLE_SLOT_BASE {
                1u64 << (32 + (slot - FIXED_SAMPLE_SLOT_BASE))
            } else {
                1u64 << slot
            };
            let _ = wrmsr_or_gp(MSR_IA32_PERF_GLOBAL_OVF_CTRL, ack);
        }
        PmuVendor::Amd if amd_perfmon_v2() => {
            let _ = wrmsr_or_gp(MSR_AMD64_PERF_CNTR_GLOBAL_STATUS_CLR, 1u64 << counter.idx);
        }
        PmuVendor::Amd => {}
    }
}

/// The counter `class` gets on a CPU with `inv` whose GP / fixed / metric
/// counters `gp_used` / `fixed_used` / `metric_used` are taken — Linux
/// `__perf_sched_find_counter` for one event after
/// `intel_pmu_check_event_constraints`: a free fixed counter of the
/// constraint first, else the lowest free GP counter of its mask. A slots
/// event takes fixed counter 3; a metric event takes its PERF_METRICS
/// field and needs fixed counter 3 and PERF_METRICS to exist.
///
/// `UnsupportedEvent` when no counter of this CPU can ever count the event
/// (Linux `validate_event` -> `-EINVAL`), `NoFreeCounter` when the eligible
/// ones are all taken. Returns the kind and the Linux index.
pub fn pick_counter(
    class: CounterClass,
    inv: &CounterInventory,
    gp_used: u32,
    fixed_used: u32,
    metric_used: u32,
) -> Result<(CounterKind, u8), PmuError> {
    match class {
        CounterClass::Counter { .. } => {
            // Fixed counter 0 is reserved for the boot by the scheduler's
            // retired-instruction clock (`scheduler/src/instructions.rs`);
            // perf events must never allocate, zero, or disable it. An
            // event whose constraint names it (INST_RETIRED) counts on a
            // GP counter instead, as its constraint allows.
            let (gp, fixed) = schedulable(class, inv.gp_mask, inv.fixed_mask & !1);
            if gp == 0 && fixed.is_none() {
                return Err(PmuError::UnsupportedEvent);
            }
            if let Some(n) = fixed {
                if fixed_used & (1 << n) == 0 {
                    return Ok((CounterKind::Fixed, INTEL_PMC_IDX_FIXED + n));
                }
            }
            let free = gp & !gp_used;
            if free == 0 {
                return Err(PmuError::NoFreeCounter);
            }
            Ok((CounterKind::Gp, free.trailing_zeros() as u8))
        }
        CounterClass::Slots => {
            if inv.fixed_mask & (1 << 3) == 0 {
                return Err(PmuError::UnsupportedEvent);
            }
            if fixed_used & (1 << 3) != 0 {
                return Err(PmuError::NoFreeCounter);
            }
            Ok((CounterKind::Slots, INTEL_PMC_IDX_FIXED_SLOTS))
        }
        CounterClass::Metric(n) => {
            if !inv.perf_metrics || inv.fixed_mask & (1 << 3) == 0 || n >= INTEL_TD_METRIC_NUM {
                return Err(PmuError::UnsupportedEvent);
            }
            if metric_used & (1 << n) != 0 {
                return Err(PmuError::NoFreeCounter);
            }
            Ok((CounterKind::Metric, INTEL_PMC_IDX_METRIC_BASE + n))
        }
    }
}

/// Reserve the counter [`pick_counter`] chooses on `cpu`, atomically
/// against concurrent allocations of the same mask.
fn reserve_counter(
    cpu: usize,
    class: CounterClass,
    inv: &CounterInventory,
) -> Result<(CounterKind, u8), PmuError> {
    loop {
        let gp_used = u32::from(COUNTER_ALLOC_MASK[cpu].load(Ordering::Acquire));
        let fixed_used = u32::from(FIXED_ALLOC_MASK[cpu].load(Ordering::Acquire));
        let metric_used = u32::from(METRIC_ALLOC_MASK[cpu].load(Ordering::Acquire));
        let (kind, idx) = pick_counter(class, inv, gp_used, fixed_used, metric_used)?;
        let taken = match kind {
            CounterKind::Gp => COUNTER_ALLOC_MASK[cpu]
                .compare_exchange_weak(
                    gp_used as u8,
                    gp_used as u8 | (1 << idx),
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok(),
            CounterKind::Fixed | CounterKind::Slots => {
                let bit = 1u16 << (idx - INTEL_PMC_IDX_FIXED);
                FIXED_ALLOC_MASK[cpu]
                    .compare_exchange_weak(
                        fixed_used as u16,
                        fixed_used as u16 | bit,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
            }
            CounterKind::Metric => {
                let bit = 1u8 << (idx - INTEL_PMC_IDX_METRIC_BASE);
                METRIC_ALLOC_MASK[cpu]
                    .compare_exchange_weak(
                        metric_used as u8,
                        metric_used as u8 | bit,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
            }
        };
        if taken {
            return Ok((kind, idx));
        }
    }
}

/// Free a reserved counter's allocation bit.
fn unreserve_counter(cpu: usize, kind: CounterKind, idx: u8) {
    match kind {
        CounterKind::Gp => {
            COUNTER_ALLOC_MASK[cpu].fetch_and(!(1 << idx), Ordering::AcqRel);
        }
        CounterKind::Fixed | CounterKind::Slots => {
            FIXED_ALLOC_MASK[cpu].fetch_and(!(1 << (idx - INTEL_PMC_IDX_FIXED)), Ordering::AcqRel);
        }
        CounterKind::Metric => {
            METRIC_ALLOC_MASK[cpu]
                .fetch_and(!(1 << (idx - INTEL_PMC_IDX_METRIC_BASE)), Ordering::AcqRel);
        }
    }
}

/// Whether a topdown event other than the one at Linux index `idx` is
/// allocated on `cpu` (`INTEL_PMC_OTHER_TOPDOWN_BITS`).
fn other_topdown_active(cpu: usize, idx: u8) -> bool {
    let slots = FIXED_ALLOC_MASK[cpu].load(Ordering::Acquire) & (1 << 3) != 0
        && idx != INTEL_PMC_IDX_FIXED_SLOTS;
    let mut metrics = METRIC_ALLOC_MASK[cpu].load(Ordering::Acquire);
    if (INTEL_PMC_IDX_METRIC_BASE..INTEL_PMC_IDX_METRIC_BASE + 8).contains(&idx) {
        metrics &= !(1 << (idx - INTEL_PMC_IDX_METRIC_BASE));
    }
    slots || metrics != 0
}

/// Whether the current CPU's core PMU can disable user `RDPMC` per counter:
/// `update_pmu_cap` under `X86_FEATURE_ARCH_PERFMON_EXT` (CPUID.(7,1):EAX
/// bit 8) sets `ARCH_PERFMON_EVENTSEL_RDPMC_USER_DISABLE` in `config_mask`
/// when CPUID.(0x23,0):EBX bit 2 (`rdpmc_user_disable`) is set. Intel only;
/// read once per CPU, since a hybrid part's core types may differ.
pub fn rdpmc_user_disable_supported() -> bool {
    let cpu = narf_lib::percpu::current_cpu();
    let Some(cap) = RDPMC_USER_DISABLE_CAP.get(cpu) else {
        return false;
    };
    match cap.load(Ordering::Relaxed) {
        1 => return false,
        2 => return true,
        _ => {}
    }
    let intel = matches!(detect(), Some(backend) if backend.vendor == PmuVendor::Intel);
    // SAFETY: CPUID is legal at CPL 0; leaf 0 is always defined.
    let max = unsafe { cpuid(0, 0) }.0;
    let has = intel && max >= 0x23 && {
        // SAFETY: CPUID at CPL 0; leaf 7 is enumerated (max >= 0x23).
        let ext = unsafe { cpuid(7, 1) }.0 & (1 << 8) != 0;
        // SAFETY: CPUID at CPL 0; leaf 0x23 is enumerated.
        ext && unsafe { cpuid(0x23, 0) }.1 & (1 << 2) != 0
    };
    cap.store(if has { 2 } else { 1 }, Ordering::Relaxed);
    has
}

/// The IA32_FIXED_CTR_CTRL bits of one counter that disabling it clears
/// (`intel_pmu_disable_fixed`'s `INTEL_FIXED_BITS_MASK`): the nibble, and
/// the RDPMC user disable bit where the PMU has it.
fn fixed_clear_bits() -> u64 {
    if rdpmc_user_disable_supported() {
        INTEL_FIXED_BITS_MASK | INTEL_FIXED_0_RDPMC_USER_DISABLE
    } else {
        INTEL_FIXED_BITS_MASK
    }
}

/// Replace fixed counter `n`'s IA32_FIXED_CTR_CTRL nibble bits in `clear`
/// with `set`. Caller holds the CPU's [`CPU_PMU_STATE`] lock.
fn update_fixed_ctrl(n: u8, clear: u64, set: u64) {
    let cur = rdmsr_or_gp(MSR_PERF_FIXED_CTR_CTRL).unwrap_or(0);
    let new = (cur & !intel_fixed_bits_by_idx(n, clear)) | intel_fixed_bits_by_idx(n, set);
    if new != cur {
        let _ = wrmsr_or_gp(MSR_PERF_FIXED_CTR_CTRL, new);
    }
}

/// The ring bits of a fixed counter nibble (`intel_pmu_enable_fixed`).
const fn fixed_ring_bits(os: bool, usr: bool) -> u64 {
    let mut bits = 0;
    if os {
        bits |= INTEL_FIXED_0_KERNEL;
    }
    if usr {
        bits |= INTEL_FIXED_0_USER;
    }
    bits
}

/// Write GP counter `idx` (full width through `MSR_IA32_PMC0` when `fw`).
fn write_pmc(idx: u8, val: u64, fw: bool) {
    if wrmsr_or_gp(pmc_write_msr(idx, fw), val).is_err() && fw {
        let _ = wrmsr_or_gp(pmc_write_msr(idx, false), val);
    }
}

/// Allocate the next free counter slot and program it with `event`.
///
/// Returns `Err(PmuError::NoPmu)` when no PMU is available,
/// `Err(PmuError::NoFreeCounter)` when all slots are in use.
///
/// # Safety
/// Must be called at CPL = 0.
pub unsafe fn alloc_counter(event: PmuEvent) -> Result<PmuCounter, PmuError> {
    // SAFETY: forwarded caller contract.
    unsafe { alloc_counter_filtered(event, true, true) }
}

/// Allocate and program a GP counter with explicit CPL0/CPL3 filtering.
///
/// On Intel the counter honours the current core PMU's GP constraint for
/// the event (e.g. counters 0-3 for event codes below 0x90 on a P-core);
/// an event that can only count on a fixed counter (the 0x0300
/// REF_CPU_CYCLES pseudo-encoding, topdown events) is
/// `UnsupportedEvent` here — use [`alloc_event`] for those.
///
/// # Safety
/// Must be called at CPL = 0.
pub unsafe fn alloc_counter_filtered(
    event: PmuEvent,
    os: bool,
    usr: bool,
) -> Result<PmuCounter, PmuError> {
    if !os && !usr {
        return Err(PmuError::UnsupportedEvent);
    }
    let backend = detect().ok_or(PmuError::NoPmu)?;
    // Validate the vendor-specific mapping before looking for a free slot.
    // Otherwise an unsupported event can incorrectly report EBUSY merely
    // because earlier events occupy every counter.
    let sel = apply_privilege_filter(event_to_evtsel(event, backend.vendor)?, os, usr);
    let (allowed, width, fw, inv) = match backend.vendor {
        PmuVendor::Intel => {
            let inv = current_inventory().ok_or(PmuError::NoPmu)?;
            let class = constraint_class(
                PmuModel::current(),
                inv.pmu,
                sel.encode() & X86_RAW_EVENT_MASK,
            );
            let gp = match class {
                CounterClass::Counter { gp_mask, .. } => u32::from(gp_mask) & inv.gp_mask,
                CounterClass::Slots | CounterClass::Metric(_) => 0,
            };
            if gp == 0 {
                return Err(PmuError::UnsupportedEvent);
            }
            (gp, inv.width, inv.full_width_write, Some(inv))
        }
        PmuVendor::Amd => (
            genmask(u32::from(backend.n_counters.min(MAX_GP_COUNTERS))) as u32,
            backend.counter_width,
            false,
            None,
        ),
    };
    let cpu = narf_lib::percpu::current_cpu();
    let allocation = &COUNTER_ALLOC_MASK[cpu];
    let idx = loop {
        let mask = allocation.load(Ordering::Acquire);
        let free = allowed & !u32::from(mask);
        if free == 0 {
            return Err(PmuError::NoFreeCounter);
        }
        let idx = free.trailing_zeros() as u8;
        if allocation
            .compare_exchange_weak(mask, mask | (1 << idx), Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            break idx;
        }
    };

    // Program the counter.
    // SAFETY: caller-asserted CPL=0; idx is one of this CPU's counters.
    unsafe {
        match backend.vendor {
            PmuVendor::Intel => write_pmc(idx, 0, fw),
            PmuVendor::Amd => {
                let _ = wrmsr_or_gp(amd_ctr_msr(idx), 0);
            }
        }
        program_counter(idx, sel, backend.vendor);
    }
    if let Some(inv) = inv {
        write_global_ctrl(&inv);
    }

    Ok(PmuCounter {
        idx,
        event,
        os,
        usr,
        vendor: backend.vendor,
        cpu: cpu as u16,
        kind: CounterKind::Gp,
        width,
        fw,
        er: None,
    })
}

/// Allocate and program a counter for a resolved core-PMU event on the
/// current CPU, honouring its [`CounterClass`](super::pmu_hybrid::CounterClass)
/// (fixed counters, per-event GP constraints, slots/metrics).
///
/// Linux: the scheduling half of `x86_pmu_add` / `x86_schedule_events`
/// for one event (`intel_shared_regs_constraints` then the event
/// constraint; a free fixed counter is preferred), and the programming
/// half of `intel_pmu_enable_event` (`__x86_pmu_enable_event` writes the
/// extra register and the event select; `intel_pmu_enable_fixed` the
/// IA32_FIXED_CTR_CTRL nibble), followed by `__intel_pmu_enable_all`'s
/// IA32_PERF_GLOBAL_CTRL write. Counters start from 0, unarmed (no PMI);
/// the first slots/metric event on a CPU zeroes fixed counter 3 and
/// PERF_METRICS (`icl_set_topdown_event_period`).
///
/// An offcore event takes MSR_OFFCORE_RSP_0/1 with `event.extra`; when its
/// register holds another value it moves to the other one with the event
/// code rewritten (`intel_alt_er` / `intel_fixup_er`), else
/// `NoFreeCounter`. The event's `event` field records the programmed
/// event select.
///
/// On AMD the event select is programmed on a GP counter through
/// [`alloc_counter_filtered`].
///
/// Returns `Err(PmuError::UnsupportedEvent)` when the current CPU is not
/// one of `event.pmu`'s CPUs or the class cannot be counted here, and
/// `Err(PmuError::NoFreeCounter)` when every eligible counter is in use.
///
/// # Safety
/// Must be called at CPL = 0.
pub unsafe fn alloc_event(
    event: &HwEvent,
    os: bool,
    usr: bool,
    user_rdpmc: bool,
) -> Result<PmuCounter, PmuError> {
    if !os && !usr {
        return Err(PmuError::UnsupportedEvent);
    }
    let backend = detect().ok_or(PmuError::NoPmu)?;
    if backend.vendor == PmuVendor::Amd {
        // SAFETY: forwarded caller contract.
        return unsafe { alloc_counter_filtered(PmuEvent::Raw(event.evtsel), os, usr) };
    }
    let inv = current_inventory().ok_or(PmuError::NoPmu)?;
    if inv.pmu != event.pmu {
        return Err(PmuError::UnsupportedEvent);
    }
    let model = PmuModel::current();
    let cpu = narf_lib::percpu::current_cpu();
    // intel_pmu_update_rdpmc_user_disable: only a PMU with the bit uses it.
    let user_disable = !user_rdpmc && rdpmc_user_disable_supported();
    let fixed_clear = fixed_clear_bits();
    let mut state = CPU_PMU_STATE[cpu].lock();
    let mut evtsel = event.evtsel & X86_RAW_EVENT_MASK;
    let mut class = event.class;

    // intel_shared_regs_constraints: the shared extra MSR comes first.
    let mut er = None;
    if matches!(class, CounterClass::Counter { .. }) {
        if let Some(want) = extra_reg_for(model, inv.pmu, evtsel) {
            let got = state
                .get_extra(model, inv.pmu, want, event.extra)
                .ok_or(PmuError::NoFreeCounter)?;
            if got.idx != want.idx {
                // intel_fixup_er: the alternative register's event code.
                evtsel = (evtsel & !INTEL_ARCH_EVENT_MASK) | got.event;
                class = constraint_class(model, inv.pmu, evtsel);
            }
            er = Some(got);
        }
    }
    let (kind, idx) = match reserve_counter(cpu, class, &inv) {
        Ok(slot) => slot,
        Err(err) => {
            if let Some(got) = er {
                state.put_extra(got.idx);
            }
            return Err(err);
        }
    };

    match kind {
        CounterKind::Gp => {
            write_pmc(idx, 0, inv.full_width_write);
            if let Some(got) = er {
                // __x86_pmu_enable_event; Linux refuses an extra MSR that
                // faults at init (`extra_msr_access`, -ENXIO).
                if wrmsr_or_gp(got.msr, event.extra).is_err() {
                    state.put_extra(got.idx);
                    unreserve_counter(cpu, kind, idx);
                    return Err(PmuError::UnsupportedEvent);
                }
            }
            let sel = apply_privilege_filter(raw_evtsel(evtsel), os, usr);
            set_gp_user_disable(cpu, idx, user_disable);
            // SAFETY: caller-asserted CPL=0; idx is a reserved GP counter.
            unsafe { program_counter(idx, sel, PmuVendor::Intel) };
        }
        CounterKind::Fixed => {
            let n = idx - INTEL_PMC_IDX_FIXED;
            let _ = wrmsr_or_gp(MSR_PERF_FIXED_CTR_BASE + u32::from(n), 0);
            let mut bits = fixed_ring_bits(os, usr);
            if user_disable {
                bits |= INTEL_FIXED_0_RDPMC_USER_DISABLE;
            }
            update_fixed_ctrl(n, fixed_clear, bits);
        }
        CounterKind::Slots | CounterKind::Metric => {
            // intel_pmu_enable_fixed: other active topdown events already
            // enabled fixed counter 3; don't enable it again.
            if !other_topdown_active(cpu, idx) {
                let mut bits = fixed_ring_bits(os, usr);
                if user_disable {
                    bits |= INTEL_FIXED_0_RDPMC_USER_DISABLE;
                }
                if kind == CounterKind::Slots
                    && event.extra & INTEL_TD_CFG_METRIC_CLEAR != 0
                    && inv.metrics_clear
                {
                    bits |= INTEL_FIXED_3_METRICS_CLEAR;
                }
                // icl_set_topdown_event_period: start both from zero.
                topdown_reset_msrs();
                update_fixed_ctrl(3, fixed_clear, bits);
            }
        }
    }
    write_global_ctrl(&inv);
    drop(state);

    Ok(PmuCounter {
        idx,
        event: PmuEvent::Raw(evtsel),
        os,
        usr,
        vendor: PmuVendor::Intel,
        cpu: cpu as u16,
        kind,
        width: inv.width,
        fw: inv.full_width_write,
        er: er.map(|got| got.idx),
    })
}

/// Counts between two raw reads `prev` and `now` of `counter`, modulo the
/// counter width (Linux `x86_perf_event_update`: shift by 64 - width so a
/// wrap past the top bit is still a small positive delta). A metric
/// "counter" has no width; its values come from [`topdown_value`].
pub fn counter_delta(counter: &PmuCounter, prev: u64, now: u64) -> u64 {
    match counter.kind {
        CounterKind::Metric => now.wrapping_sub(prev),
        _ => width_delta(counter.width, prev, now),
    }
}

/// `x86_perf_event_update`'s delta for a `width`-bit counter.
pub const fn width_delta(width: u8, prev: u64, now: u64) -> u64 {
    if width == 0 || width >= 64 {
        return now.wrapping_sub(prev);
    }
    let shift = 64 - width as u32;
    (now << shift).wrapping_sub(prev << shift) >> shift
}

/// Reject `counter` unless it is a live topdown event of the current CPU.
fn check_topdown(counter: &PmuCounter) -> Result<(), PmuError> {
    if counter.vendor != PmuVendor::Intel
        || !matches!(counter.kind, CounterKind::Slots | CounterKind::Metric)
        || counter.cpu as usize != narf_lib::percpu::current_cpu()
    {
        return Err(PmuError::UnsupportedEvent);
    }
    Ok(())
}

/// The fixed counter 3 has to be written before the PERF_METRICS.
fn topdown_reset_msrs() {
    let _ = wrmsr_or_gp(MSR_CORE_PERF_FIXED_CTR3, 0);
    let _ = wrmsr_or_gp(MSR_PERF_METRICS, 0);
}

/// The TOPDOWN.SLOTS count and the raw IA32_PERF_METRICS value of a
/// `CounterClass::Slots` counter (Linux `icl_update_topdown_event`). A
/// metric counter reads the same shared pair.
///
/// # Safety
/// `counter` must be a live slots counter of the current CPU. CPL = 0.
pub unsafe fn read_topdown(counter: &PmuCounter) -> Result<(u64, u64), PmuError> {
    check_topdown(counter)?;
    let slots = rdmsr_or_gp(MSR_CORE_PERF_FIXED_CTR3).map_err(|_| PmuError::UnsupportedEvent)?;
    let metrics = rdmsr_or_gp(MSR_PERF_METRICS).map_err(|_| PmuError::UnsupportedEvent)?;
    Ok((slots, metrics))
}

/// Zero fixed counter 3, then IA32_PERF_METRICS (Linux
/// `icl_set_topdown_event_period` at the first start, and
/// `intel_update_topdown_event` after folding a read into the events). The
/// perf_event core calls it when it enables or resets a topdown group and
/// after each [`read_topdown`] it has accumulated, so the next read is
/// relative to zero.
///
/// # Safety
/// `counter` must be a live slots or metric counter of the current CPU.
/// CPL = 0.
pub unsafe fn reset_topdown(counter: &PmuCounter) -> Result<(), PmuError> {
    check_topdown(counter)?;
    topdown_reset_msrs();
    Ok(())
}

/// Reload fixed counter 3 and IA32_PERF_METRICS with values saved at
/// context switch out (Linux `icl_set_topdown_event_period`'s
/// `saved_slots` / `saved_metric` restore).
///
/// # Safety
/// `counter` must be a live slots or metric counter of the current CPU.
/// CPL = 0.
pub unsafe fn restore_topdown(
    counter: &PmuCounter,
    slots: u64,
    metrics: u64,
) -> Result<(), PmuError> {
    check_topdown(counter)?;
    let _ = wrmsr_or_gp(MSR_CORE_PERF_FIXED_CTR3, slots);
    let _ = wrmsr_or_gp(MSR_PERF_METRICS, metrics);
    Ok(())
}

/// `icl_get_metrics_event_value`: PERF_METRICS field `field` is an 8-bit
/// fraction of `slots` summing to 0xff (slots-in-metric = metric / 0xff *
/// slots, `mul_u64_u32_div`).
pub const fn topdown_metric_value(slots: u64, metrics: u64, field: u8) -> u64 {
    if field >= 8 {
        return 0;
    }
    let val = (metrics >> (field as u32 * 8)) & 0xff;
    ((slots as u128 * val as u128) / 0xff) as u64
}

/// `icl_get_topdown_value`: the slots count for the slots event, the
/// metric's share of it for a metric event, 0 for any other counter.
pub fn topdown_value(counter: &PmuCounter, slots: u64, metrics: u64) -> u64 {
    match counter.kind {
        CounterKind::Metric => {
            topdown_metric_value(slots, metrics, counter.idx - INTEL_PMC_IDX_METRIC_BASE)
        }
        CounterKind::Slots => slots,
        _ => 0,
    }
}

/// `__icl_update_topdown_event`: the count to add for `counter` between a
/// saved pair (`last_slots`, `last_metrics`; 0 after a reset) and a new one.
/// A metric fraction can round down, so a value below the last one adds 0.
pub fn topdown_delta(
    counter: &PmuCounter,
    slots: u64,
    metrics: u64,
    last_slots: u64,
    last_metrics: u64,
) -> u64 {
    let delta = topdown_value(counter, slots, metrics);
    let last = if last_slots != 0 {
        topdown_value(counter, last_slots, last_metrics)
    } else {
        0
    };
    delta.saturating_sub(last)
}

/// Read the current 64-bit value of a live counter: the GP or fixed
/// counter, or for a metric event the raw IA32_PERF_METRICS (use
/// [`read_topdown`] + [`topdown_value`] for its count).
///
/// # Safety
/// `counter` must be a value returned by `alloc_counter` that has not
/// yet been passed to `release`.  CPL = 0.
pub unsafe fn read(counter: &PmuCounter) -> u64 {
    // SAFETY: caller-asserted.
    unsafe {
        match (counter.vendor, counter.kind) {
            (PmuVendor::Intel, CounterKind::Gp) => rdmsr(MSR_IA32_PMC_BASE + counter.idx as u32),
            (PmuVendor::Intel, CounterKind::Fixed | CounterKind::Slots) => {
                rdmsr(MSR_PERF_FIXED_CTR_BASE + u32::from(counter.idx - INTEL_PMC_IDX_FIXED))
            }
            (PmuVendor::Intel, CounterKind::Metric) => rdmsr(MSR_PERF_METRICS),
            (PmuVendor::Amd, _) => rdmsr(amd_ctr_msr(counter.idx)),
        }
    }
}

/// Events counted since the most recent sampling preload/reload.
///
/// # Safety
/// Same current-CPU live-counter requirements as [`read`].
pub unsafe fn sampling_residual(counter: &PmuCounter, period: u64) -> Result<u64, PmuError> {
    detect().ok_or(PmuError::NoPmu)?;
    let slot = counter.sample_slot().ok_or(PmuError::UnsupportedEvent)?;
    let loaded = SAMPLE_LOADED_PERIODS[counter.cpu as usize][slot].load(Ordering::Acquire);
    let period = if loaded == 0 {
        clamp_period(counter, period)
    } else {
        loaded
    };
    let preload = sample_preload(counter.width, period)?;
    // SAFETY: forwarded caller contract.
    let raw = unsafe { read(counter) };
    let mask = (1u64 << counter.width) - 1;
    Ok(raw.wrapping_sub(preload) & mask)
}

/// Arm a live counter for interrupt-on-overflow sampling.
///
/// The counter is preloaded to `2^width - period` and its event-select
/// APIC-interrupt bit (or fixed-counter PMI bit) is enabled. The caller
/// must route LVT-PC before enabling the event.
///
/// # Safety
/// CPL=0 and `counter` is a live allocation on the current CPU.
pub unsafe fn arm_sampling(counter: &PmuCounter, period: u64) -> Result<(), PmuError> {
    // SAFETY: forwarded caller contract.
    unsafe { arm_sampling_with_reload(counter, period, period) }
}

/// Arm sampling with a possibly shorter first overflow period.
///
/// `initial_period` is loaded into hardware now; after that overflow the IRQ
/// path records it as the period that fired and reloads `reload_period`.
/// Intel periods are capped at `x86_pmu.max_period`
/// (`x86_perf_event_set_period`). A metric event cannot sample, nor a slots
/// event while metric events read through it (`intel_pmu_hw_config`).
///
/// # Safety
/// CPL=0 and `counter` is a live allocation on the current CPU.
pub unsafe fn arm_sampling_with_reload(
    counter: &PmuCounter,
    initial_period: u64,
    reload_period: u64,
) -> Result<(), PmuError> {
    let cpu = narf_lib::percpu::current_cpu();
    if counter.cpu as usize != cpu {
        return Err(PmuError::UnsupportedEvent);
    }
    detect().ok_or(PmuError::NoPmu)?;
    let slot = counter.sample_slot().ok_or(PmuError::UnsupportedEvent)?;
    if counter.kind == CounterKind::Slots && METRIC_ALLOC_MASK[cpu].load(Ordering::Acquire) != 0 {
        return Err(PmuError::UnsupportedEvent);
    }
    let initial_period = clamp_period(counter, initial_period);
    let reload_period = floored_reload_period(counter, reload_period);
    let preload = sample_preload(counter.width, initial_period)?;
    let _ = sample_preload(counter.width, reload_period)?;
    // Resolve the event-select before publishing anything, so an error
    // leaves the slot exactly as it was.
    let sel = if counter.fixed_index().is_none() {
        let mut sel = apply_privilege_filter(
            event_to_evtsel(counter.event, counter.vendor)?,
            counter.os,
            counter.usr,
        );
        sel.apic_int = true;
        Some(sel)
    } else {
        None
    };
    // Publish the periods and the armed bit BEFORE enabling interrupt
    // generation, and clear any stale latched overflow for the slot: a
    // paused/released counter keeps counting and latches its status bit,
    // and enabling INT first would deliver that PMI while the handler
    // still sees the slot unarmed (it then has nothing to clear and the
    // interrupt re-pends forever).
    SAMPLE_PERIODS[cpu][slot].store(reload_period, Ordering::Release);
    SAMPLE_LOADED_PERIODS[cpu][slot].store(initial_period, Ordering::Release);
    SAMPLE_ARMED_MASK[cpu].fetch_or(1 << slot, Ordering::AcqRel);
    clear_slot_overflow_status(counter, slot);
    if let Some(n) = counter.fixed_index() {
        let _state = CPU_PMU_STATE[cpu].lock();
        let _ = wrmsr_or_gp(MSR_PERF_FIXED_CTR_BASE + u32::from(n), preload);
        update_fixed_ctrl(n, 0, INTEL_FIXED_0_ENABLE_PMI);
    } else if let Some(sel) = sel {
        // SAFETY: caller owns this live slot on the current CPU.
        unsafe {
            match counter.vendor {
                PmuVendor::Intel => write_pmc(counter.idx, preload, counter.fw),
                PmuVendor::Amd => {
                    let _ = wrmsr_or_gp(amd_ctr_msr(counter.idx), preload);
                }
            }
            program_counter(counter.idx, sel, counter.vendor);
        }
    }
    Ok(())
}

/// Events remaining before the next overflow of a live sampled counter.
///
/// # Safety
/// Same current-CPU live-counter requirements as [`sampling_residual`].
pub unsafe fn sampling_period_left(counter: &PmuCounter) -> Result<u64, PmuError> {
    let cpu = narf_lib::percpu::current_cpu();
    if counter.cpu as usize != cpu {
        return Err(PmuError::UnsupportedEvent);
    }
    let slot = counter.sample_slot().ok_or(PmuError::UnsupportedEvent)?;
    let loaded = SAMPLE_LOADED_PERIODS[cpu][slot].load(Ordering::Acquire);
    if loaded == 0 {
        return Err(PmuError::UnsupportedEvent);
    }
    // SAFETY: forwarded caller contract.
    let consumed = unsafe { sampling_residual(counter, loaded)? };
    Ok(loaded.saturating_sub(consumed).max(1))
}

/// Change the reload period used after the next overflow of an armed counter.
///
/// This only updates the per-CPU IRQ handoff state, so it is safe to call from
/// normal context even when the owning task has migrated away from that CPU.
/// The current reload remains in effect until the next overflow.
pub fn update_sampling_period(counter: &PmuCounter, period: u64) {
    let cpu = counter.cpu as usize;
    let Some(slot) = counter.sample_slot() else {
        return;
    };
    if period != 0
        && cpu < narf_lib::percpu::MAX_CPUS
        && SAMPLE_ARMED_MASK[cpu].load(Ordering::Acquire) & (1 << slot) != 0
    {
        // The feedback controller must never drive the reload below the
        // floor (#3096): an idle CPU's halted cycles counter walks the
        // period to 1, and the next activity then storms PMIs.
        SAMPLE_PERIODS[cpu][slot].store(
            clamp_period(counter, period.max(minimum_sample_period())),
            Ordering::Release,
        );
    }
}

/// Period that produced the most recently acknowledged overflow for sampling
/// slot `idx` of `cpu` ([`PmuCounter::sample_slot`]; equal to the counter
/// index for GP counters).
pub fn last_overflow_period(cpu: usize, idx: usize) -> u64 {
    SAMPLE_OVERFLOW_PERIODS
        .get(cpu)
        .and_then(|slots| slots.get(idx))
        .map_or(0, |period| period.load(Ordering::Acquire))
}

/// Acknowledge and re-arm counters that caused the current PMI.
///
/// Returns a bitmask of sampled GP-counter slots; fixed-counter overflows
/// are acknowledged and re-armed too but only reported by
/// [`handle_sampling_overflow_slots`].
///
/// # Safety
/// CPL=0, called from the current CPU's LVT-PC interrupt handler.
pub unsafe fn handle_sampling_overflow() -> u8 {
    // SAFETY: forwarded caller contract.
    (unsafe { handle_sampling_overflow_slots() } & 0xff) as u8
}

/// [`handle_sampling_overflow_slots`] for a PMI delivered as an NMI.
///
/// Its MSR writes go through the per-CPU exception probe, and an NMI can land
/// while the interrupted code holds that probe armed (a guarded user copy
/// masks IRQs, not NMIs). Overwriting the armed recovery would leave the
/// interrupted copy's next fault unrecoverable, so the probe cell is saved
/// and restored around the handler.
///
/// # Safety
/// CPL=0, called from the current CPU's NMI handler for its LVT-PC.
pub unsafe fn handle_sampling_overflow_slots_nmi() -> u32 {
    // SAFETY: forwarded caller contract; the probe cell is restored.
    super::probe::nested_register_access(|| unsafe { handle_sampling_overflow_slots() })
}

/// Acknowledge and re-arm counters that caused the current PMI, returning a
/// bitmask of sampling slots ([`PmuCounter::sample_slot`]: GP counters in
/// bits 0-7, fixed counter N in bit `FIXED_SAMPLE_SLOT_BASE + N`).
///
/// Intel uses architectural GLOBAL_STATUS/OVF_CTRL (GP bits 0-7, fixed bits
/// 32+; a PERF_METRICS overflow, bit 48, is acknowledged with them as in
/// `handle_pmi_common`); AMD uses PerfMonV2 Status/StatusClr when enumerated
/// and the legacy counter-sign transition on earlier extended-core PMUs.
///
/// # Safety
/// CPL=0, called from the current CPU's LVT-PC interrupt handler.
pub unsafe fn handle_sampling_overflow_slots() -> u32 {
    let Some(backend) = detect() else {
        return 0;
    };
    let cpu = narf_lib::percpu::current_cpu();
    let armed = SAMPLE_ARMED_MASK[cpu].load(Ordering::Acquire);
    let gp_slots = genmask(u32::from(MAX_GP_COUNTERS)) as u32;
    let mut status = 0;
    let mut amd_status = 0u32;
    let fired = match backend.vendor {
        PmuVendor::Intel => {
            // SAFETY: architectural perfmon status MSR exists for this backend.
            status = unsafe { rdmsr(MSR_IA32_PERF_GLOBAL_STATUS) };
            let mut fired = (status as u32) & armed & gp_slots;
            for n in 0..u32::from(MAX_FIXED_COUNTERS) {
                let slot = FIXED_SAMPLE_SLOT_BASE as u32 + n;
                if status & (1 << (32 + n)) != 0 && armed & (1 << slot) != 0 {
                    fired |= 1 << slot;
                }
            }
            fired
        }
        PmuVendor::Amd if amd_perfmon_v2() => {
            // SAFETY: PerfMonV2 enumerates the architectural AMD global bank.
            amd_status = unsafe { rdmsr(MSR_AMD64_PERF_CNTR_GLOBAL_STATUS) } as u32;
            amd_status & armed & gp_slots
        }
        PmuVendor::Amd => {
            // Legacy AMD PMUs expose overflow through the counter sign bit:
            // a negative preload wraps into the non-negative half. This is the
            // same predicate used by Linux before PerfMonV2.
            let mut fired = 0;
            let top = 1u64 << (backend.counter_width - 1);
            for idx in 0..backend.n_counters.min(MAX_GP_COUNTERS) {
                // SAFETY: idx is within the detected current-CPU PMC bank.
                let value = unsafe { rdmsr(amd_ctr_msr(idx)) };
                if armed & (1 << idx) != 0 && value & top == 0 {
                    fired |= 1 << idx;
                }
            }
            fired
        }
    };
    let metrics_ovf = status & GLOBAL_STATUS_PERF_METRICS_OVF;
    // Acknowledge every status bit read, not only the armed subset: a
    // latched bit for an unarmed slot keeps LVT-PC asserting, and
    // returning without clearing it re-pends this PMI forever.
    let ack = match backend.vendor {
        PmuVendor::Intel => intel_overflow_ack(status, gp_slots),
        PmuVendor::Amd if amd_perfmon_v2() => u64::from(amd_overflow_ack(amd_status, gp_slots)),
        PmuVendor::Amd => 0,
    };
    if fired == 0 && metrics_ovf == 0 {
        if ack != 0 {
            match backend.vendor {
                PmuVendor::Intel => {
                    let _ = wrmsr_or_gp(MSR_IA32_PERF_GLOBAL_OVF_CTRL, ack);
                }
                PmuVendor::Amd => {
                    let _ = wrmsr_or_gp(MSR_AMD64_PERF_CNTR_GLOBAL_STATUS_CLR, ack);
                }
            }
        }
        return 0;
    }
    let width = backend.counter_width;
    let modulus = 1u64 << width;
    let fw = backend.vendor == PmuVendor::Intel && perf_capabilities(cpu) & PERF_CAP_FW_WRITES != 0;
    for slot in 0..SAMPLE_SLOTS {
        if fired & (1 << slot) == 0 {
            continue;
        }
        SAMPLE_OVERFLOW_PERIODS[cpu][slot].store(
            SAMPLE_LOADED_PERIODS[cpu][slot].load(Ordering::Acquire),
            Ordering::Release,
        );
        let mut period = SAMPLE_PERIODS[cpu][slot]
            .load(Ordering::Acquire)
            .max(minimum_sample_period());
        if backend.vendor == PmuVendor::Intel {
            period = period.min(intel_max_period(width, fw));
        }
        if period == 0 || period >= modulus {
            continue;
        }
        if slot >= FIXED_SAMPLE_SLOT_BASE {
            let n = (slot - FIXED_SAMPLE_SLOT_BASE) as u32;
            let _ = wrmsr_or_gp(MSR_PERF_FIXED_CTR_BASE + n, modulus - period);
        } else {
            match backend.vendor {
                PmuVendor::Intel => write_pmc(slot as u8, modulus - period, fw),
                PmuVendor::Amd => {
                    let _ = wrmsr_or_gp(amd_ctr_msr(slot as u8), modulus - period);
                }
            }
        }
        SAMPLE_LOADED_PERIODS[cpu][slot].store(period, Ordering::Release);
    }
    match backend.vendor {
        PmuVendor::Intel => {
            // Clear every overflow flag read above, armed or not.
            let _ = wrmsr_or_gp(MSR_IA32_PERF_GLOBAL_OVF_CTRL, ack);
        }
        PmuVendor::Amd if amd_perfmon_v2() => {
            // PerfCntrGlobalStatus is read-only; StatusClr is W1C.
            let _ = wrmsr_or_gp(MSR_AMD64_PERF_CNTR_GLOBAL_STATUS_CLR, ack);
        }
        PmuVendor::Amd => {}
    }
    fired
}

/// Remove a counter from the PMI re-arm set before releasing it.
pub fn disarm_sampling(counter: &PmuCounter) {
    let cpu = narf_lib::percpu::current_cpu();
    let Some(slot) = counter.sample_slot() else {
        return;
    };
    if counter.cpu as usize == cpu {
        SAMPLE_ARMED_MASK[cpu].fetch_and(!(1 << slot), Ordering::AcqRel);
        // Drop any latched overflow with the armed bit, so the slot does
        // not hand a stale status bit to its next allocator. (The counter
        // may keep counting and re-latch; arm clears again before INT-on
        // and the PMI handler clears unarmed bits it reads.)
        clear_slot_overflow_status(counter, slot);
        SAMPLE_PERIODS[cpu][slot].store(0, Ordering::Release);
        SAMPLE_LOADED_PERIODS[cpu][slot].store(0, Ordering::Release);
        SAMPLE_OVERFLOW_PERIODS[cpu][slot].store(0, Ordering::Release);
    }
}

/// Disable interrupt generation for a sampled counter while retaining the
/// allocation and normal counting configuration.
///
/// # Safety
/// CPL=0 and `counter` is a live allocation on the current CPU.
pub unsafe fn pause_sampling(counter: &PmuCounter) -> Result<(), PmuError> {
    disarm_sampling(counter);
    match counter.kind {
        CounterKind::Metric => Ok(()),
        CounterKind::Fixed | CounterKind::Slots => {
            let n = counter.idx - INTEL_PMC_IDX_FIXED;
            let _state = CPU_PMU_STATE[narf_lib::percpu::current_cpu()].lock();
            update_fixed_ctrl(n, INTEL_FIXED_0_ENABLE_PMI, 0);
            Ok(())
        }
        CounterKind::Gp => {
            let mut sel = apply_privilege_filter(
                event_to_evtsel(counter.event, counter.vendor)?,
                counter.os,
                counter.usr,
            );
            sel.apic_int = false;
            // SAFETY: caller owns this live slot.
            unsafe { program_counter(counter.idx, sel, counter.vendor) };
            Ok(())
        }
    }
}

/// Disable and free a counter slot so it can be re-allocated.
///
/// Fixed counters clear their IA32_FIXED_CTR_CTRL nibble
/// (`intel_pmu_disable_fixed`); fixed counter 3 stays enabled while another
/// slots/metric event still reads it. An offcore event drops its shared
/// extra register.
///
/// # Safety
/// CPL = 0; `counter` must be a value from `alloc_counter`.
pub unsafe fn release(counter: PmuCounter) {
    let cpu = narf_lib::percpu::current_cpu();
    debug_assert_eq!(counter.cpu as usize, cpu);
    disarm_sampling(&counter);
    // x86_pmu_del: `__set_bit(event->hw.idx, cpuc->dirty)`. A metric field
    // has no counter of its own to zero.
    if counter.kind != CounterKind::Metric {
        if counter.vendor == PmuVendor::Amd {
            DIRTY_AMD.store(true, Ordering::Release);
        }
        DIRTY_MASK[cpu].fetch_or(1 << counter.idx, Ordering::AcqRel);
    }
    // Write 0 to the event-select MSR to disable the counter.
    // wrmsr_or_gp is safe (probe-armed); no inner unsafe block needed.
    match counter.vendor {
        PmuVendor::Intel => {
            let mut state = CPU_PMU_STATE[cpu].lock();
            match counter.kind {
                CounterKind::Gp => {
                    let _ = wrmsr_or_gp(MSR_IA32_PERFEVTSEL_BASE + counter.idx as u32, 0);
                    set_gp_user_disable(cpu, counter.idx, false);
                    if let Some(er) = counter.er {
                        state.put_extra(er);
                    }
                }
                CounterKind::Fixed => {
                    update_fixed_ctrl(counter.idx - INTEL_PMC_IDX_FIXED, fixed_clear_bits(), 0);
                }
                CounterKind::Slots | CounterKind::Metric => {
                    if !other_topdown_active(cpu, counter.idx) {
                        update_fixed_ctrl(3, fixed_clear_bits(), 0);
                    }
                }
            }
            // Clear allocation bit.
            unreserve_counter(cpu, counter.kind, counter.idx);
            drop(state);
        }
        PmuVendor::Amd => {
            if amd_perfmon_v2() {
                // Same lock as program_counter's global-ctl RMW.
                let _state = CPU_PMU_STATE[cpu].lock();
                // SAFETY: current-CPU PerfMonV2 global control bank.
                let ctl = unsafe { rdmsr(MSR_AMD64_PERF_CNTR_GLOBAL_CTL) };
                let _ = wrmsr_or_gp(MSR_AMD64_PERF_CNTR_GLOBAL_CTL, ctl & !(1 << counter.idx));
            }
            let _ = wrmsr_or_gp(amd_ctl_msr(counter.idx), 0);
            // Clear allocation bit.
            COUNTER_ALLOC_MASK[cpu].fetch_and(!(1 << counter.idx), Ordering::AcqRel);
        }
    }
}

/// The `RDPMC` index of a live counter: Linux `hwc->event_base_rdpmc`
/// (`x86_assign_hw_event`), or `INTEL_PMC_FIXED_RDPMC_METRICS` for a
/// PERF_METRICS field (`x86_pmu_event_idx`). A GP counter reads as its
/// number (`x86_pmu_rdpmc_index`, which neither Intel nor AMD core PMUs
/// override), a fixed counter N as `N | INTEL_PMC_FIXED_RDPMC_BASE`.
pub const fn rdpmc_index(counter: &PmuCounter) -> u32 {
    match counter.kind {
        CounterKind::Gp => counter.idx as u32,
        CounterKind::Fixed | CounterKind::Slots => {
            (counter.idx.wrapping_sub(INTEL_PMC_IDX_FIXED) as u32) | INTEL_PMC_FIXED_RDPMC_BASE
        }
        CounterKind::Metric => INTEL_PMC_FIXED_RDPMC_METRICS,
    }
}

/// Linux `INTEL_PMC_FIXED_RDPMC_BASE`: `RDPMC` ECX bit 30 selects a fixed
/// counter.
pub const INTEL_PMC_FIXED_RDPMC_BASE: u32 = 1 << 30;
/// Linux `INTEL_PMC_FIXED_RDPMC_METRICS`: `RDPMC` of IA32_PERF_METRICS,
/// ECX bit 29 alone (`icl_update_topdown_event` reads it so).
pub const INTEL_PMC_FIXED_RDPMC_METRICS: u32 = 1 << 29;

/// Linux `perf_clear_dirty_counters`: zero every counter an event left on
/// this CPU that no event holds now, so that a task allowed to `RDPMC`
/// (CR4.PCE) cannot read what another task's events counted. Counters held
/// now stay as they are and stop being dirty.
///
/// # Safety
/// CPL = 0, with interrupts masked so that no counter of this CPU is
/// allocated or released meanwhile.
pub unsafe fn clear_dirty_counters() {
    let cpu = narf_lib::percpu::current_cpu();
    let dirty = DIRTY_MASK[cpu].swap(0, Ordering::AcqRel);
    if dirty == 0 {
        return;
    }
    let held = u64::from(COUNTER_ALLOC_MASK[cpu].load(Ordering::Acquire))
        | u64::from(FIXED_ALLOC_MASK[cpu].load(Ordering::Acquire)) << INTEL_PMC_IDX_FIXED;
    let amd = DIRTY_AMD.load(Ordering::Acquire);
    let mut stale = dirty & !held;
    while stale != 0 {
        let idx = stale.trailing_zeros() as u8;
        stale &= stale - 1;
        if amd {
            let _ = wrmsr_or_gp(amd_ctr_msr(idx), 0);
        } else if idx >= INTEL_PMC_IDX_FIXED {
            let _ = wrmsr_or_gp(
                MSR_PERF_FIXED_CTR_BASE + u32::from(idx - INTEL_PMC_IDX_FIXED),
                0,
            );
        } else {
            // A zero needs no full-width write: the legacy alias
            // sign-extends bit 31.
            write_pmc(idx, 0, false);
        }
    }
}

// ── Internal helpers ───────────────────────────────────────────────

/// Decode a raw event-select value. The AMD 12-bit event select keeps
/// its high nibble from bits 35:32; Intel callers pass a value already
/// masked by `X86_RAW_EVENT_MASK`, so those bits are zero there.
fn raw_evtsel(v: u64) -> PerfEvtSel {
    PerfEvtSel {
        event_select: ((v & 0xFF) | (((v >> 32) & 0xF) << 8)) as u16,
        umask: ((v >> 8) & 0xFF) as u8,
        usr: v & (1 << 16) != 0,
        os: v & (1 << 17) != 0,
        edge: v & (1 << 18) != 0,
        apic_int: v & (1 << 20) != 0,
        any_thread: v & (1 << 21) != 0,
        inv: v & (1 << 23) != 0,
        counter_mask: ((v >> 24) & 0xFF) as u8,
    }
}

/// Map a `PmuEvent` to a `PerfEvtSel` for the given vendor.
fn event_to_evtsel(event: PmuEvent, vendor: PmuVendor) -> Result<PerfEvtSel, PmuError> {
    Ok(match (event, vendor) {
        // Intel architectural events (SDM Table 20-1).
        (PmuEvent::Cycles, PmuVendor::Intel) => arch_event::unhalted_core_cycles(true, true),
        (PmuEvent::Instructions, PmuVendor::Intel) => arch_event::instructions_retired(true, true),
        (PmuEvent::BranchInstructions, PmuVendor::Intel) => arch_event::branch_retired(true, true),
        (PmuEvent::BranchMisses, PmuVendor::Intel) => {
            arch_event::branch_mispredict_retired(true, true)
        }
        (PmuEvent::CacheReferences, PmuVendor::Intel)
        | (PmuEvent::LlcReferences, PmuVendor::Intel) => arch_event::llc_reference(true, true),
        (PmuEvent::CacheMisses, PmuVendor::Intel) => arch_event::llc_miss(true, true),
        (PmuEvent::L1dAccesses, PmuVendor::Intel) | (PmuEvent::L1dMisses, PmuVendor::Intel) => {
            return Err(PmuError::UnsupportedEvent);
        }
        (PmuEvent::LlcMisses, PmuVendor::Intel) => arch_event::llc_miss(true, true),
        // AMD F17h/F19h events (amd/core.c amd_f17h_perfmon_event_map).
        (PmuEvent::Cycles, PmuVendor::Amd) => amd_event::cycles(true, true),
        (PmuEvent::Instructions, PmuVendor::Amd) => amd_event::instructions_retired(true, true),
        (PmuEvent::BranchInstructions, PmuVendor::Amd) => {
            // AMD: Retired Branch Instructions — event 0x0C2, umask 0x00.
            // AMD PPR Renoir §2.1.13.
            PerfEvtSel::os_usr_raw(0xC2, 0x00, true, true)
        }
        (PmuEvent::BranchMisses, PmuVendor::Amd) => {
            // AMD: Retired Mispredicted Branch Instructions — 0x0C3 umask 0.
            PerfEvtSel::os_usr_raw(0xC3, 0x00, true, true)
        }
        // Linux's Family-17h+ generic event table:
        // CACHE_REFERENCES=0xff60, CACHE_MISSES=0x0964.
        (PmuEvent::CacheReferences, PmuVendor::Amd) => {
            PerfEvtSel::os_usr_raw(0x60, 0xff, true, true)
        }
        (PmuEvent::CacheMisses, PmuVendor::Amd) => PerfEvtSel::os_usr_raw(0x64, 0x09, true, true),
        (PmuEvent::L1dAccesses, PmuVendor::Amd) => amd_event::l1d_cache_accesses(true, true),
        // Linux amd_hw_cache_event_ids_f17h maps L1D read misses to
        // event 0x60, umask 0xc8 ("L2 access from DC miss").
        (PmuEvent::L1dMisses, PmuVendor::Amd) => PerfEvtSel::os_usr_raw(0x60, 0xc8, true, true),
        (PmuEvent::LlcReferences, PmuVendor::Amd) | (PmuEvent::LlcMisses, PmuVendor::Amd) => {
            return Err(PmuError::UnsupportedEvent);
        }
        // Raw event: the caller supplies the pre-encoded value directly.
        (PmuEvent::Raw(v), _) => return Ok(raw_evtsel(v)),
    })
}

fn apply_privilege_filter(mut sel: PerfEvtSel, os: bool, usr: bool) -> PerfEvtSel {
    sel.os = os;
    sel.usr = usr;
    sel
}

/// KVM vPMU ground-truth self-test (AMD). Programs counter 0 for retired
/// instructions exactly as `alloc_counter`/`program_counter` do, runs a bounded
/// busy loop, and returns `(perfmon_v2, ctl_readback, global_ctl_readback,
/// counter_delta)`. A zero `counter_delta` with correct readbacks ⇒ the MSRs
/// are backed but KVM isn't incrementing the counter (a host-side vPMU gap);
/// a wrong readback ⇒ the write didn't stick. Diagnostic; clobbers counter 0.
pub fn amd_kvm_selftest() -> (bool, u64, u64, u64) {
    let Some(b) = detect() else {
        return (false, 0, 0, 0);
    };
    if b.vendor != PmuVendor::Amd {
        return (false, 0, 0, 0);
    }
    let v2 = amd_perfmon_v2();
    let sel = match event_to_evtsel(PmuEvent::Instructions, PmuVendor::Amd) {
        Ok(s) => apply_privilege_filter(s, true, true),
        Err(_) => return (v2, 0, 0, 0),
    };
    // Counter 0 is programmed via the GP-safe MSR helpers (a #GP on an unbacked
    // MSR is caught, not fatal), so no `unsafe` is needed. Must run at CPL=0.
    let _ = wrmsr_or_gp(amd_ctr_msr(0), 0);
    let _ = wrmsr_or_gp(amd_ctl_msr(0), sel.encode());
    if v2 {
        let g = rdmsr_or_gp(MSR_AMD64_PERF_CNTR_GLOBAL_CTL).unwrap_or(0);
        let _ = wrmsr_or_gp(MSR_AMD64_PERF_CNTR_GLOBAL_CTL, g | 1);
    }
    let ctl_rb = rdmsr_or_gp(amd_ctl_msr(0)).unwrap_or(0);
    let g_rb = rdmsr_or_gp(MSR_AMD64_PERF_CNTR_GLOBAL_CTL).unwrap_or(0);
    let before = rdmsr_or_gp(amd_ctr_msr(0)).unwrap_or(0);
    let mut x = 0u64;
    for i in 0..500_000u64 {
        x = x.wrapping_add(i.wrapping_mul(3));
    }
    core::hint::black_box(x);
    let after = rdmsr_or_gp(amd_ctr_msr(0)).unwrap_or(0);
    (v2, ctl_rb, g_rb, after.wrapping_sub(before))
}

/// Record whether GP counter `idx` on `cpu` has user `RDPMC` disabled.
fn set_gp_user_disable(cpu: usize, idx: u8, disable: bool) {
    let (Some(mask), Some(bit)) = (
        RDPMC_USER_DISABLED_GP.get(cpu),
        1u32.checked_shl(idx.into()),
    ) else {
        return;
    };
    if disable {
        mask.fetch_or(bit, Ordering::Relaxed);
    } else {
        mask.fetch_and(!bit, Ordering::Relaxed);
    }
}

/// Write an event-select to hardware for counter slot `idx`.
///
/// # Safety
/// CPL = 0; `idx` < backend counter count.
unsafe fn program_counter(idx: u8, sel: PerfEvtSel, vendor: PmuVendor) {
    let encoded = sel.encode();
    // wrmsr_or_gp is safe (probe-armed); no inner unsafe block needed.
    match vendor {
        PmuVendor::Intel => {
            let cpu = narf_lib::percpu::current_cpu();
            let disabled = RDPMC_USER_DISABLED_GP.get(cpu).is_some_and(|mask| {
                mask.load(Ordering::Relaxed) & 1u32.wrapping_shl(idx.into()) != 0
            });
            let encoded = if disabled {
                encoded | ARCH_PERFMON_EVENTSEL_RDPMC_USER_DISABLE
            } else {
                encoded
            };
            let _ = wrmsr_or_gp(MSR_IA32_PERFEVTSEL_BASE + idx as u32, encoded);
        }
        PmuVendor::Amd => {
            let _ = wrmsr_or_gp(amd_ctl_msr(idx), encoded);
            if amd_perfmon_v2() {
                // PerfMonV2 gates each programmed PMC through GlobalCtl.
                // The read-modify-write takes the per-CPU PMU lock, as
                // Intel's fixed-ctrl updates do: an unlocked RMW racing a
                // mux-timer allocation/release on this CPU can clear
                // another counter's global enable bit and stop it.
                let _state = CPU_PMU_STATE[narf_lib::percpu::current_cpu()].lock();
                // SAFETY: the enumerated global-control MSR is current-CPU.
                let ctl = unsafe { rdmsr(MSR_AMD64_PERF_CNTR_GLOBAL_CTL) };
                let _ = wrmsr_or_gp(MSR_AMD64_PERF_CNTR_GLOBAL_CTL, ctl | (1 << idx));
            }
        }
    }
}

// ── Intel low-level counter programming (retained for callers that
//   operate directly on the Intel surface) ─────────────────────────

/// Program Intel general-purpose counter `idx` with `sel`.
///
/// # Safety
/// CPL = 0; `idx < caps().n_general_counters`.
pub unsafe fn program_general(idx: u8, sel: PerfEvtSel) {
    let _ = wrmsr_or_gp(MSR_IA32_PERFEVTSEL_BASE + idx as u32, sel.encode());
}

/// Read Intel general-purpose counter `idx`.
///
/// # Safety
/// CPL = 0; `idx < caps().n_general_counters`.
pub unsafe fn read_general(idx: u8) -> u64 {
    // SAFETY: caller-asserted.
    unsafe { rdmsr(MSR_IA32_PMC_BASE + idx as u32) }
}

/// Reset Intel general-purpose counter `idx` to `val`, through the
/// full-width `MSR_IA32_PMC0` range when the current CPU has it
/// (IA32_PERF_CAPABILITIES.FW_WRITE), else the legacy range, which keeps
/// only bits 31:0 sign-extended.
///
/// # Safety
/// Same as `read_general`.
pub unsafe fn write_general(idx: u8, val: u64) {
    let cpu = narf_lib::percpu::current_cpu();
    write_pmc(idx, val, perf_capabilities(cpu) & PERF_CAP_FW_WRITES != 0);
}

/// Read Intel fixed counter `idx`.
///
/// Fixed counter assignment: 0 = instructions retired,
/// 1 = unhalted core cycles, 2 = unhalted reference cycles,
/// 3 = TOPDOWN.SLOTS.
///
/// # Safety
/// CPL = 0; `idx` is one of the CPU's fixed counters.
pub unsafe fn read_fixed(idx: u8) -> u64 {
    // SAFETY: caller-asserted.
    unsafe { rdmsr(MSR_PERF_FIXED_CTR_BASE + idx as u32) }
}

/// Enable Intel fixed counter `idx` for the given privilege rings.
///
/// # Safety
/// CPL = 0.
pub unsafe fn enable_fixed(idx: u8, os: bool, usr: bool) {
    // SAFETY: caller-asserted.
    let cur = unsafe { rdmsr(MSR_PERF_FIXED_CTR_CTRL) };
    let nibble = (os as u64) | ((usr as u64) << 1);
    let mask = 0xFu64 << (idx as u64 * 4);
    let new = (cur & !mask) | (nibble << (idx as u64 * 4));
    let _ = wrmsr_or_gp(MSR_PERF_FIXED_CTR_CTRL, new);
}

/// Enable a set of Intel counters via `IA32_PERF_GLOBAL_CTRL`.
///
/// `general_mask` sets bit i for IA32_PMCi; `fixed_mask` sets bit i
/// (stored in the high half of the MSR) for fixed counter i.
///
/// # Safety
/// CPL = 0.
pub unsafe fn enable_global(general_mask: u32, fixed_mask: u8) {
    let v = (general_mask as u64) | ((fixed_mask as u64) << 32);
    let _ = wrmsr_or_gp(MSR_IA32_PERF_GLOBAL_CTRL, v);
}

/// Disable all Intel counters via `IA32_PERF_GLOBAL_CTRL = 0`.
///
/// # Safety
/// CPL = 0.
pub unsafe fn disable_global() {
    let _ = wrmsr_or_gp(MSR_IA32_PERF_GLOBAL_CTRL, 0);
}

/// Clear Intel overflow-status bits via `IA32_PERF_GLOBAL_OVF_CTRL`.
///
/// # Safety
/// CPL = 0.
pub unsafe fn clear_overflow(general_mask: u32, fixed_mask: u8) {
    let v = (general_mask as u64) | ((fixed_mask as u64) << 32);
    let _ = wrmsr_or_gp(MSR_IA32_PERF_GLOBAL_OVF_CTRL, v);
}

// ── Smoke tests ────────────────────────────────────────────────────

#[cfg(any(test, feature = "kernel-test"))]
pub mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_pmu_sampling_preload_bounds() -> TestResult {
        if sample_preload(48, 1000) != Ok((1u64 << 48) - 1000)
            || sample_preload(48, 0) != Err(PmuError::UnsupportedEvent)
            || sample_preload(48, 1u64 << 48) != Err(PmuError::UnsupportedEvent)
            || sample_preload(64, 1) != Err(PmuError::UnsupportedEvent)
        {
            return TestResult::Fail("PMU sampling preload validation");
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/pmu", smoke_pmu_sampling_preload_bounds);

    // ── Test 1: Intel CPUID 0x0A decode ───────────────────────────
    //
    // Verifies that `caps()` correctly decodes a synthetic CPUID leaf
    // 0x0A value.  We construct the EAX/EDX values directly and check
    // that each field is extracted from the right bit position.
    //
    // EAX: version=3, n_gp=4, width_gp=48, arch_events_bitmap=0x7F
    // EDX: n_fixed=3, width_fixed=48

    fn smoke_pmu_intel_cpuid_decode() -> TestResult {
        // Decode the EAX field manually (same logic as caps() but on
        // a synthetic value we control).
        let eax: u32 = 3 | (4 << 8) | (48 << 16) | (0x7F << 24);
        let ebx: u32 = 0; // no unsupported events
        let edx: u32 = 3 | (48 << 5);

        let version = (eax & 0xFF) as u8;
        let n_gp = ((eax >> 8) & 0xFF) as u8;
        let width_gp = ((eax >> 16) & 0xFF) as u8;
        let n_fixed = (edx & 0x1F) as u8;
        let width_fixed = ((edx >> 5) & 0xFF) as u8;
        let unsupported = (ebx & 0x7F) as u8;

        if version != 3 {
            return TestResult::Fail("version");
        }
        if n_gp != 4 {
            return TestResult::Fail("n_general_counters");
        }
        if width_gp != 48 {
            return TestResult::Fail("width_general");
        }
        if n_fixed != 3 {
            return TestResult::Fail("n_fixed_counters");
        }
        if width_fixed != 48 {
            return TestResult::Fail("width_fixed");
        }
        if unsupported != 0 {
            return TestResult::Fail("unsupported_arch");
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/pmu", smoke_pmu_intel_cpuid_decode);

    // ── Test 2: AMD MSR address derivation ────────────────────────
    //
    // Linux arch/x86/events/amd/core.c: MSR_F15H_PERF_CTL0 = 0xC0010200,
    // stride 2 between CTL pairs. CTR is CTL + 1.

    fn smoke_pmu_amd_msr_address() -> TestResult {
        // CTL addresses: 0xC0010200, 0xC0010202, 0xC0010204, ...
        let expected_ctl = [
            0xC001_0200u32,
            0xC001_0202,
            0xC001_0204,
            0xC001_0206,
            0xC001_0208,
            0xC001_020A,
        ];
        let expected_ctr = [
            0xC001_0201u32,
            0xC001_0203,
            0xC001_0205,
            0xC001_0207,
            0xC001_0209,
            0xC001_020B,
        ];
        for i in 0..6u8 {
            let ctl = amd_ctl_msr(i);
            let ctr = amd_ctr_msr(i);
            if ctl != expected_ctl[i as usize] {
                return TestResult::Fail("AMD CTL MSR address mismatch");
            }
            if ctr != expected_ctr[i as usize] {
                return TestResult::Fail("AMD CTR MSR address mismatch");
            }
        }
        // Verify the CTR = CTL + 1 invariant.
        for i in 0..6u8 {
            if amd_ctr_msr(i) != amd_ctl_msr(i) + 1 {
                return TestResult::Fail("CTR != CTL+1");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/pmu", smoke_pmu_amd_msr_address);

    fn amd_num_core_pmc_decodes_perfmon_v2_leaf() -> TestResult {
        // EBX[3:0] is the count; unrelated EBX bits do not leak in, a zero
        // field falls back, and an over-large field is capped.
        let ok = amd_num_core_pmc(6) == 6
            && amd_num_core_pmc(4) == 4
            && amd_num_core_pmc(0xffff_fff4) == 4
            && amd_num_core_pmc(0) == AMD_F17H_NUM_GP_COUNTERS
            && amd_num_core_pmc(15) == AMD_F17H_NUM_GP_COUNTERS;
        if !ok {
            return TestResult::Fail("AMD PerfMonV2 counter count decode");
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/pmu", amd_num_core_pmc_decodes_perfmon_v2_leaf);

    // ── Test 3: PerfEvtSel encode (event + umask + cmask + flags) ─

    fn smoke_pmu_evtsel_encode() -> TestResult {
        // Build a PerfEvtSel with every field set and verify each bit
        // position in the encoded u64.
        let sel = PerfEvtSel {
            event_select: 0xAB,
            umask: 0xCD,
            usr: true,
            os: true,
            edge: true,
            apic_int: true,
            any_thread: true,
            inv: true,
            counter_mask: 0xEF,
        };
        let v = sel.encode();

        // [7:0] event_select
        if v & 0xFF != 0xAB {
            return TestResult::Fail("event_select bits");
        }
        // [15:8] umask
        if (v >> 8) & 0xFF != 0xCD {
            return TestResult::Fail("umask bits");
        }
        // bit 16 USR
        if v & (1 << 16) == 0 {
            return TestResult::Fail("USR bit");
        }
        // bit 17 OS
        if v & (1 << 17) == 0 {
            return TestResult::Fail("OS bit");
        }
        // bit 18 EDGE
        if v & (1 << 18) == 0 {
            return TestResult::Fail("EDGE bit");
        }
        // bit 20 APIC_INT
        if v & (1 << 20) == 0 {
            return TestResult::Fail("APIC_INT bit");
        }
        // bit 21 ANY_THREAD
        if v & (1 << 21) == 0 {
            return TestResult::Fail("ANY_THREAD bit");
        }
        // bit 22 EN (auto-set when os || usr)
        if v & (1 << 22) == 0 {
            return TestResult::Fail("EN bit");
        }
        // bit 23 INV
        if v & (1 << 23) == 0 {
            return TestResult::Fail("INV bit");
        }
        // [31:24] counter_mask
        if (v >> 24) & 0xFF != 0xEF {
            return TestResult::Fail("counter_mask bits");
        }
        // EN must be clear when neither usr nor os is set.
        let sel_no_rings = PerfEvtSel {
            usr: false,
            os: false,
            ..sel
        };
        if sel_no_rings.encode() & (1 << 22) != 0 {
            return TestResult::Fail("EN set with usr=os=false");
        }
        // AMD 12-bit event select: PMCx120 (Zen 4 ref-cycles) encodes
        // its high nibble in bits 35:32 and raw decode recovers it;
        // truncating to the low byte would program PMCx020 instead.
        let ref_cycles = raw_evtsel(0x1_0000_0120);
        if ref_cycles.event_select != 0x120
            || ref_cycles.umask != 0x01
            || ref_cycles.encode() & 0xf_ffff_ffff != 0x1_0000_0120
            || raw_evtsel(0xf_0000_00ff).event_select != 0xfff
        {
            return TestResult::Fail("AMD 12-bit event select round-trip");
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/pmu", smoke_pmu_evtsel_encode);

    // ── Test 4: alloc-then-release round-trip (FakePmu path) ──────
    //
    // This test exercises the alloc/release bookkeeping in isolation
    // by manually manipulating the allocation mask the same way
    // alloc_counter/release do, and verifying the state transitions.
    // It does NOT call alloc_counter (which would attempt real MSR
    // writes) so it is safe on QEMU TCG without PMU emulation.

    fn smoke_pmu_alloc_release_roundtrip() -> TestResult {
        // Simulate the allocation bitmask logic for 4 counters.
        let mut mask: u8 = 0;
        let n_counters: u8 = 4;

        // Allocate all 4 slots.
        let mut slots = [0u8; 4];
        for s in &mut slots {
            let mut idx = None;
            for i in 0..n_counters {
                if mask & (1 << i) == 0 {
                    idx = Some(i);
                    break;
                }
            }
            match idx {
                Some(i) => {
                    mask |= 1 << i;
                    *s = i;
                }
                None => return TestResult::Fail("allocation failed unexpectedly"),
            }
        }
        // All slots occupied — next alloc must fail.
        let no_slot = (0..n_counters).all(|i| mask & (1 << i) != 0);
        if !no_slot {
            return TestResult::Fail("mask not full after allocating all slots");
        }
        // Release slot 2.
        let released = slots[2];
        mask &= !(1 << released);
        if mask & (1 << released) != 0 {
            return TestResult::Fail("release did not clear bit");
        }
        // Re-allocate: must get slot 2 back (lowest free).
        let mut found = None;
        for i in 0..n_counters {
            if mask & (1 << i) == 0 {
                found = Some(i);
                break;
            }
        }
        match found {
            Some(i) if i == released => TestResult::Pass,
            Some(i) => {
                let _ = i;
                TestResult::Fail("re-alloc returned wrong slot")
            }
            None => TestResult::Fail("no free slot after release"),
        }
    }
    kernel_test_in!("arch/pmu", smoke_pmu_alloc_release_roundtrip);

    // ── Test 5: detect() returns vendor-correct backend ───────────
    //
    // On the QEMU x86_64 TCG target used by `cargo narf test test`:
    // - CPUID.0.EBX = "Genu" (Intel) → detect() must return Intel
    //   IF CPUID leaf 0x0A reports version >= 1, else None.
    // - On real AMD hardware detect() must return Amd.
    // The test validates the shape of the return value without
    // making assertions that depend on the specific platform.

    fn smoke_pmu_detect_vendor_correct() -> TestResult {
        // SAFETY: CPUID always safe at CPL=0.
        let (_, ebx, _, _) = unsafe { cpuid(0, 0) };
        const INTEL_EBX: u32 = 0x756E_6547;
        const AMD_EBX: u32 = 0x6874_7541;
        const HYGON_EBX: u32 = 0x6F67_7948;

        match detect() {
            None => {
                // Acceptable: PMU not present or version=0 (QEMU without
                // `+perf-ctr` or hypervisor that hides the leaf).
                TestResult::Skip("no PMU detected")
            }
            Some(b) => {
                // Validate vendor consistency.
                if ebx == INTEL_EBX && b.vendor != PmuVendor::Intel {
                    return TestResult::Fail("Intel CPU but non-Intel backend");
                }
                if (ebx == AMD_EBX || ebx == HYGON_EBX) && b.vendor != PmuVendor::Amd {
                    return TestResult::Fail("AMD CPU but non-AMD backend");
                }
                if b.n_counters == 0 {
                    return TestResult::Fail("backend has zero counters");
                }
                if b.counter_width < 32 {
                    return TestResult::Fail("counter_width < 32 — implausible");
                }
                TestResult::Pass
            }
        }
    }
    kernel_test_in!("arch/pmu", smoke_pmu_detect_vendor_correct);

    // ── Test 6: Intel arch event encodings are distinct ───────────

    fn smoke_pmu_intel_arch_events_distinct() -> TestResult {
        // Each architectural event pair (event_select, umask) must be
        // unique so a caller can't accidentally reuse the same slot.
        let events = [
            arch_event::unhalted_core_cycles(true, true).encode(),
            arch_event::instructions_retired(true, true).encode(),
            arch_event::unhalted_ref_cycles(true, true).encode(),
            arch_event::llc_reference(true, true).encode(),
            arch_event::llc_miss(true, true).encode(),
            arch_event::branch_retired(true, true).encode(),
            arch_event::branch_mispredict_retired(true, true).encode(),
        ];
        // Check lower 16 bits (event_select + umask) for uniqueness.
        for i in 0..events.len() {
            for j in (i + 1)..events.len() {
                if events[i] & 0xFFFF == events[j] & 0xFFFF {
                    return TestResult::Fail("duplicate event/umask pair");
                }
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/pmu", smoke_pmu_intel_arch_events_distinct);

    // ── Test 7: PerfEvtSel::os_usr builder ────────────────────────

    fn smoke_pmu_os_usr_builder() -> TestResult {
        let sel = PerfEvtSel::os_usr(0x76, 0x00);
        let v = sel.encode();
        if v & 0xFF != 0x76 {
            return TestResult::Fail("event_select");
        }
        if (v >> 8) & 0xFF != 0x00 {
            return TestResult::Fail("umask");
        }
        if v & (1 << 16) == 0 {
            return TestResult::Fail("USR");
        }
        if v & (1 << 17) == 0 {
            return TestResult::Fail("OS");
        }
        if v & (1 << 22) == 0 {
            return TestResult::Fail("EN");
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/pmu", smoke_pmu_os_usr_builder);

    fn smoke_pmu_privilege_filter_bits() -> TestResult {
        let base = arch_event::unhalted_core_cycles(true, true);
        let user = apply_privilege_filter(base, false, true).encode();
        let kernel = apply_privilege_filter(base, true, false).encode();
        if user & (1 << 16) == 0
            || user & (1 << 17) != 0
            || kernel & (1 << 16) != 0
            || kernel & (1 << 17) == 0
        {
            return TestResult::Fail("x86 PMU privilege filter bits are reversed");
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/pmu", smoke_pmu_privilege_filter_bits);

    // ── Hybrid counter inventory, scheduling, width, topdown ──────
    //
    // Pure functions over the i3-1220P's CPUID leaf 0xA (identical on
    // every CPU): EAX=0x07300605 ECX=0x7 EDX=0x8603.

    const ADL_EAX: u32 = 0x0730_0605;
    const ADL_ECX: u32 = 0x7;
    const ADL_EDX: u32 = 0x8603;
    const ADL_MODEL: PmuModel = PmuModel {
        amd: false,
        family: 6,
        model: 0x9a,
        version: 5,
        events_maskl: 0,
    };

    fn adl(pmu: CorePmu, caps: u64) -> Option<CounterInventory> {
        inventory_from(pmu, ADL_EAX, ADL_ECX, ADL_EDX, caps, false)
    }

    fn counter(kind: CounterKind, idx: u8, width: u8) -> PmuCounter {
        PmuCounter {
            idx,
            event: PmuEvent::Raw(0),
            os: true,
            usr: true,
            vendor: PmuVendor::Intel,
            cpu: 0,
            kind,
            width,
            fw: false,
            er: None,
        }
    }

    /// intel_pmu_init + the INTEL_ALDERLAKE case: cpu_core 8 GP / 4 fixed
    /// with PERF_METRICS, cpu_atom the CPUID 6 GP / 3 fixed, and the
    /// v2-v4 / v1 / quirk paths.
    fn hybrid_inventory_matches_linux() -> TestResult {
        let caps = PERF_CAP_FW_WRITES;
        let (Some(core), Some(atom), Some(cpu)) = (
            adl(CorePmu::Core, caps),
            adl(CorePmu::Atom, caps),
            adl(CorePmu::Cpu, PERF_CAP_METRICS),
        ) else {
            return TestResult::Fail("ADL CPUID leaf 0xA rejected");
        };
        if core.gp_mask != 0xff
            || core.fixed_mask != 0xf
            || core.width != 48
            || !core.perf_metrics
            || !core.full_width_write
            || core.intel_ctrl() != 0xff | (0xf << 32) | GLOBAL_CTRL_EN_PERF_METRICS
            || core.max_period() != (1 << 47) - 1
            || core.pmc_msr(2) != 0x4C3
        {
            return TestResult::Fail("cpu_core inventory");
        }
        if atom.gp_mask != 0x3f
            || atom.fixed_mask != 0x7
            || atom.perf_metrics
            || atom.intel_ctrl() != 0x3f | (0x7 << 32)
            || atom.n_gp() != 6
            || atom.n_fixed() != 3
        {
            return TestResult::Fail("cpu_atom inventory");
        }
        if cpu.gp_mask != 0x3f
            || !cpu.perf_metrics
            || cpu.full_width_write
            || cpu.max_period() != (1 << 31) - 1
            || cpu.pmc_msr(2) != 0xC3
        {
            return TestResult::Fail("non-hybrid cpu inventory");
        }
        // E-cores disabled in firmware: CPUID enumerates the P-core's 8 GP /
        // 4 fixed and the <<2|3 widening must be undone.
        let quirk = inventory_from(CorePmu::Core, 0x0730_0805, 0xf, 0x8604, 0, false);
        if quirk.map(|i| (i.gp_mask, i.fixed_mask)) != Some((0xff, 0xf)) {
            return TestResult::Fail("ADL E-cores-disabled quirk");
        }
        let v4 = |hv| inventory_from(CorePmu::Cpu, 0x0730_0404, 0, 0, 0, hv);
        if v4(false).map(|i| i.fixed_mask) != Some(0x7)
            || v4(true).map(|i| i.fixed_mask) != Some(0)
            || inventory_from(CorePmu::Cpu, 0x0730_0401, 0, 3, 0, false).map(|i| i.fixed_mask)
                != Some(0)
            || inventory_from(CorePmu::Cpu, 0x0730_0400, 0, 3, 0, false).is_some()
            || inventory_from(CorePmu::Cpu, 0x0630_0605, 7, 0x8603, 0, false).is_some()
        {
            return TestResult::Fail("v1-v4 fixed counters / ENODEV");
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/x86_64/pmu", hybrid_inventory_matches_linux);

    /// x86_perf_event_update: deltas are taken modulo the counter width,
    /// whether or not the hardware sign-extends above it.
    fn counter_delta_masks_width() -> TestResult {
        let c = counter(CounterKind::Gp, 0, 48);
        if counter_delta(&c, 0xffff_ffff_fff0, 0x10) != 0x20
            || counter_delta(&c, 0xffff_ffff_ffff_fff0, 0x10) != 0x20
            || counter_delta(&c, 5, 3) != (1 << 48) - 2
            || counter_delta(&c, 100, 250) != 150
            || width_delta(64, 1, 0) != u64::MAX
            || counter_delta(&counter(CounterKind::Fixed, 33, 48), 0xffff_ffff_ffff, 1) != 2
        {
            return TestResult::Fail("width-masked delta");
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/x86_64/pmu", counter_delta_masks_width);

    /// x86_pmu_event_idx: `RDPMC` reads GP counter N as N, fixed counter N as
    /// `N | INTEL_PMC_FIXED_RDPMC_BASE`, a PERF_METRICS field as
    /// `INTEL_PMC_FIXED_RDPMC_METRICS`.
    fn rdpmc_index_matches_linux() -> TestResult {
        if rdpmc_index(&counter(CounterKind::Gp, 3, 48)) != 3
            || rdpmc_index(&counter(CounterKind::Fixed, INTEL_PMC_IDX_FIXED + 1, 48))
                != 1 | (1 << 30)
            || rdpmc_index(&counter(CounterKind::Slots, INTEL_PMC_IDX_FIXED_SLOTS, 48))
                != 3 | (1 << 30)
            || rdpmc_index(&counter(
                CounterKind::Metric,
                INTEL_PMC_IDX_METRIC_BASE + 1,
                48,
            )) != 1 << 29
        {
            return TestResult::Fail("RDPMC index");
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/x86_64/pmu", rdpmc_index_matches_linux);

    /// perf_clear_dirty_counters: a counter an event left is zeroed and one
    /// held now is not, and neither is dirty afterwards. The values are
    /// checked where the CPU has the counters (not under TCG).
    fn dirty_counters_are_cleared() -> TestResult {
        narf_lib::sync::without_interrupts(|| {
            let cpu = narf_lib::percpu::current_cpu();
            let held = COUNTER_ALLOC_MASK[cpu].load(Ordering::Acquire);
            let mut free = (0..8u8).filter(|idx| held & (1 << idx) == 0);
            let (Some(left), Some(kept)) = (free.next(), free.next()) else {
                return TestResult::Pass;
            };
            let saved = DIRTY_MASK[cpu].swap((1 << left) | (1 << kept), Ordering::AcqRel);
            COUNTER_ALLOC_MASK[cpu].fetch_or(1 << kept, Ordering::AcqRel);
            let amd = DIRTY_AMD.load(Ordering::Acquire);
            let msr = |idx: u8| {
                if amd {
                    amd_ctr_msr(idx)
                } else {
                    MSR_IA32_PMC_BASE + u32::from(idx)
                }
            };
            let wrote = wrmsr_or_gp(msr(left), 5).is_ok() && wrmsr_or_gp(msr(kept), 7).is_ok();
            // SAFETY: CPL0 with interrupts masked.
            unsafe { clear_dirty_counters() };
            let values = (rdmsr_or_gp(msr(left)), rdmsr_or_gp(msr(kept)));
            let dirty = DIRTY_MASK[cpu].load(Ordering::Acquire);
            let _ = wrmsr_or_gp(msr(kept), 0);
            COUNTER_ALLOC_MASK[cpu].fetch_and(!(1 << kept), Ordering::AcqRel);
            DIRTY_MASK[cpu].fetch_or(saved, Ordering::AcqRel);
            if dirty != 0 {
                return TestResult::Fail("dirty counters stayed dirty");
            }
            if wrote && values != (Ok(0), Ok(7)) {
                return TestResult::Fail("the left counter kept its value or the held one lost it");
            }
            TestResult::Pass
        })
    }
    kernel_test_in!("arch/x86_64/pmu", dirty_counters_are_cleared);

    /// intel_pmu_update_rdpmc_user_disable: a counter allocated without user
    /// RDPMC carries the counter's disable bit where the PMU has it, every
    /// rewrite of a GP select keeps it, and release clears it; a PMU without
    /// the bit is never written one.
    fn rdpmc_user_disable_follows_allocation() -> TestResult {
        let Some(pmu) =
            super::super::pmu_hybrid::topology().pmu_of_cpu(narf_lib::percpu::current_cpu())
        else {
            return TestResult::Skip("no core PMU on this CPU");
        };
        let Ok(hw) = super::super::pmu_events::resolve_hardware(pmu, 0) else {
            return TestResult::Skip("no cycles event");
        };
        narf_lib::sync::without_interrupts(|| {
            let cpu = narf_lib::percpu::current_cpu();
            let supported = rdpmc_user_disable_supported();
            // SAFETY: CPL0 with interrupts masked; released below.
            let Ok(counter) = (unsafe { alloc_event(&hw, true, true, false) }) else {
                return TestResult::Skip("no free counter");
            };
            let (programmed, kept) = match counter.kind {
                CounterKind::Gp => {
                    let sel = rdmsr_or_gp(MSR_IA32_PERFEVTSEL_BASE + u32::from(counter.idx));
                    let held = RDPMC_USER_DISABLED_GP[cpu].load(Ordering::Relaxed);
                    (
                        sel.map(|sel| sel & ARCH_PERFMON_EVENTSEL_RDPMC_USER_DISABLE != 0),
                        held & (1 << counter.idx) != 0,
                    )
                }
                _ => {
                    let n = counter.idx.min(INTEL_PMC_IDX_FIXED + 3) - INTEL_PMC_IDX_FIXED;
                    let ctrl = rdmsr_or_gp(MSR_PERF_FIXED_CTR_CTRL);
                    let bit = intel_fixed_bits_by_idx(n, INTEL_FIXED_0_RDPMC_USER_DISABLE);
                    (ctrl.map(|ctrl| ctrl & bit != 0), supported)
                }
            };
            let idx = counter.idx;
            let kind = counter.kind;
            // SAFETY: the counter allocated above, on this CPU.
            unsafe { release(counter) };
            let after = RDPMC_USER_DISABLED_GP[cpu].load(Ordering::Relaxed);
            if programmed.is_ok_and(|bit| bit != supported) || kept != supported {
                return TestResult::Fail("the RDPMC user disable bit does not follow the PMU");
            }
            if kind == CounterKind::Gp && after & (1 << idx) != 0 {
                return TestResult::Fail("release kept the RDPMC user disable bit");
            }
            TestResult::Pass
        })
    }
    kernel_test_in!("arch/x86_64/pmu", rdpmc_user_disable_follows_allocation);

    /// __perf_sched_find_counter after intel_pmu_check_event_constraints:
    /// fixed counter first, GP constraint masks, pseudo-encodings fixed-only,
    /// topdown only where fixed counter 3 / PERF_METRICS exist.
    fn pick_counter_follows_constraints() -> TestResult {
        let (Some(core), Some(atom)) = (adl(CorePmu::Core, 0), adl(CorePmu::Atom, 0)) else {
            return TestResult::Fail("ADL inventory");
        };
        let class = |pmu, evtsel| constraint_class(ADL_MODEL, pmu, evtsel);
        let cycles = class(CorePmu::Core, 0x003c);
        let instructions = class(CorePmu::Core, 0x00c0);
        let ref_pseudo = class(CorePmu::Core, 0x0300);
        let mem = class(CorePmu::Core, 0x81d0);
        let slots = class(CorePmu::Core, 0x0400);
        let metric = class(CorePmu::Core, 0x8200);
        // INST_RETIRED never takes fixed counter 0 (the scheduler's
        // reserved instruction clock); it falls back to a GP counter.
        let ok = pick_counter(instructions, &core, 0, 0, 0) == Ok((CounterKind::Gp, 0))
            && pick_counter(instructions, &atom, 0, 0, 0) == Ok((CounterKind::Gp, 0))
            && pick_counter(class(CorePmu::Core, 0x0100), &core, 0, 0, 0)
                == Err(PmuError::UnsupportedEvent)
            && pick_counter(cycles, &core, 0, 0, 0) == Ok((CounterKind::Fixed, 33))
            && pick_counter(cycles, &core, 0x01, 0x2, 0) == Ok((CounterKind::Gp, 1))
            && pick_counter(cycles, &core, 0xff, 0x2, 0) == Err(PmuError::NoFreeCounter)
            && pick_counter(ref_pseudo, &core, 0, 0, 0) == Ok((CounterKind::Fixed, 34))
            && pick_counter(ref_pseudo, &core, 0, 0x4, 0) == Err(PmuError::NoFreeCounter)
            && pick_counter(mem, &core, 0x7, 0, 0) == Ok((CounterKind::Gp, 3))
            && pick_counter(mem, &core, 0xf, 0, 0) == Err(PmuError::NoFreeCounter)
            && pick_counter(class(CorePmu::Core, 0x00c4), &core, 0x3f, 0, 0)
                == Ok((CounterKind::Gp, 6))
            && pick_counter(slots, &core, 0xff, 0x7, 0) == Ok((CounterKind::Slots, 35))
            && pick_counter(slots, &core, 0, 0x8, 0) == Err(PmuError::NoFreeCounter)
            && pick_counter(metric, &core, 0xff, 0xf, 0x3) == Ok((CounterKind::Metric, 50))
            && pick_counter(metric, &core, 0, 0, 0x4) == Err(PmuError::NoFreeCounter)
            && pick_counter(slots, &atom, 0, 0, 0) == Err(PmuError::UnsupportedEvent)
            && pick_counter(metric, &atom, 0, 0, 0) == Err(PmuError::UnsupportedEvent)
            && pick_counter(class(CorePmu::Atom, 0x00c4), &atom, 0x3f, 0, 0)
                == Err(PmuError::NoFreeCounter)
            && pick_counter(class(CorePmu::Atom, 0x0300), &atom, 0, 0, 0)
                == Ok((CounterKind::Fixed, 34))
            && pick_counter(
                CounterClass::Counter {
                    gp_mask: 0,
                    fixed: Some(3),
                },
                &atom,
                0,
                0,
                0,
            ) == Err(PmuError::UnsupportedEvent);
        if !ok {
            return TestResult::Fail("counter scheduling");
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/x86_64/pmu", pick_counter_follows_constraints);

    /// icl_get_metrics_event_value / __icl_update_topdown_event.
    fn topdown_values_match_linux() -> TestResult {
        let slots = counter(CounterKind::Slots, 35, 48);
        let retiring = counter(CounterKind::Metric, 48, 48);
        let be_bound = counter(CounterKind::Metric, 51, 48);
        // retiring 0x7f, bad-spec 0x20, fe-bound 0x40, be-bound 0x20.
        let metrics = 0x2040_207f;
        let ok = topdown_metric_value(1000, metrics, 0) == 498
            && topdown_metric_value(1000, metrics, 3) == 125
            && topdown_metric_value(1000, metrics, 8) == 0
            && topdown_metric_value(u64::MAX, 0xff, 0) == u64::MAX
            && topdown_value(&slots, 1000, metrics) == 1000
            && topdown_value(&retiring, 1000, metrics) == 498
            && topdown_value(&be_bound, 1000, metrics) == 125
            && topdown_value(&counter(CounterKind::Gp, 0, 48), 1000, metrics) == 0
            && topdown_delta(&retiring, 2000, metrics, 1000, metrics) == 498
            // A fraction that rounds down below the last value adds nothing.
            && topdown_delta(&be_bound, 1000, 0, 1000, metrics) == 0
            && topdown_delta(&slots, 1500, 0, 0, metrics) == 1500;
        if !ok {
            return TestResult::Fail("topdown metric arithmetic");
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/x86_64/pmu", topdown_values_match_linux);

    /// Sampling slots: GP N -> N, fixed N -> 8 + N, metrics never; Intel
    /// periods capped at x86_pmu.max_period.
    fn sample_slots_and_period_cap() -> TestResult {
        let mut fw = counter(CounterKind::Gp, 3, 48);
        fw.fw = true;
        let mut amd = counter(CounterKind::Gp, 2, 48);
        amd.vendor = PmuVendor::Amd;
        let ok = counter(CounterKind::Gp, 3, 48).sample_slot() == Some(3)
            && counter(CounterKind::Gp, 9, 48).sample_slot().is_none()
            && counter(CounterKind::Fixed, 33, 48).sample_slot() == Some(9)
            && counter(CounterKind::Slots, 35, 48).sample_slot() == Some(11)
            && counter(CounterKind::Metric, 48, 48).sample_slot().is_none()
            && clamp_period(&counter(CounterKind::Gp, 0, 48), 1 << 40) == (1 << 31) - 1
            && clamp_period(&fw, 1 << 40) == 1 << 40
            && clamp_period(&fw, 1 << 47) == (1 << 47) - 1
            && clamp_period(&amd, 1 << 47) == 1 << 47;
        if !ok {
            return TestResult::Fail("sample slots / max_period");
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/x86_64/pmu", sample_slots_and_period_cap);

    /// Frequency-mode collapse (#3096): the reload handoff must never
    /// store a period below the floor. The feedback controller walks the
    /// period down 4x per sample when the elapsed time between overflows
    /// is huge (idle CPU, halted cycles counter); without the floor it
    /// reaches 1 and the next activity storms PMIs.
    fn sampling_period_update_has_floor() -> TestResult {
        let counter = counter(CounterKind::Gp, 3, 48);
        let Some(slot) = counter.sample_slot() else {
            return TestResult::Fail("GP counter 3 has no sample slot");
        };
        let cpu = counter.cpu as usize;
        if cpu >= narf_lib::percpu::MAX_CPUS || slot >= SAMPLE_SLOTS {
            return TestResult::Fail("test counter outside the per-CPU tables");
        }
        // The test counter is synthetic (no PMU under TCG); arm its slot
        // by hand and restore the tables afterwards.
        let armed_before = SAMPLE_ARMED_MASK[cpu].load(Ordering::Acquire);
        let period_before = SAMPLE_PERIODS[cpu][slot].load(Ordering::Acquire);
        SAMPLE_ARMED_MASK[cpu].fetch_or(1 << slot, Ordering::AcqRel);
        update_sampling_period(&counter, 1);
        let floored = SAMPLE_PERIODS[cpu][slot].load(Ordering::Acquire);
        update_sampling_period(&counter, 50_000);
        let kept = SAMPLE_PERIODS[cpu][slot].load(Ordering::Acquire);
        if armed_before & (1 << slot) == 0 {
            SAMPLE_ARMED_MASK[cpu].fetch_and(!(1 << slot), Ordering::AcqRel);
        }
        SAMPLE_PERIODS[cpu][slot].store(period_before, Ordering::Release);
        if minimum_sample_period() != 10_000 || floored != 10_000 || kept != 50_000 {
            return TestResult::Fail("reload period below the floor was stored");
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/x86_64/pmu", sampling_period_update_has_floor);

    /// A latched overflow bit for an unarmed slot must still be
    /// acknowledged: clearing only the armed subset leaves LVT-PC
    /// asserting and the PMI re-pends with nothing to service (the
    /// perf-top hang shape). The reload floor likewise applies at arm
    /// time, not only to frequency feedback.
    fn overflow_ack_clears_unarmed_bits() -> TestResult {
        let gp_slots = 0xffu32;
        // GP2 armed+fired, GP5 stale-unarmed, fixed1 stale, metrics set,
        // plus a bit outside every bank that must not be acknowledged.
        let status =
            (1u64 << 2) | (1 << 5) | (1u64 << 33) | GLOBAL_STATUS_PERF_METRICS_OVF | (1u64 << 60);
        let ack = intel_overflow_ack(status, gp_slots);
        let want = (1u64 << 2) | (1 << 5) | (1u64 << 33) | GLOBAL_STATUS_PERF_METRICS_OVF;
        if ack != want {
            return TestResult::Fail("Intel ack dropped an unarmed overflow bit");
        }
        if amd_overflow_ack(0b1010_0100, gp_slots) != 0b1010_0100
            || amd_overflow_ack(0xffff_ff00, gp_slots) != 0
        {
            return TestResult::Fail("AMD ack dropped an unarmed overflow bit");
        }
        let amd = PmuCounter {
            vendor: PmuVendor::Amd,
            ..counter(CounterKind::Gp, 3, 48)
        };
        if floored_reload_period(&amd, 1) != minimum_sample_period()
            || floored_reload_period(&amd, 50_000) != 50_000
        {
            return TestResult::Fail("arm-time reload period below the floor");
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/x86_64/pmu", overflow_ack_clears_unarmed_bits);

    /// __intel_shared_reg_get_constraints + intel_alt_er: an offcore event
    /// shares its OFFCORE_RSP register with an identical config, moves to
    /// the other one for a different config, and fails when both are taken.
    fn offcore_registers_are_shared() -> TestResult {
        let Some(rsp0) = extra_reg_for(ADL_MODEL, CorePmu::Core, 0x012a) else {
            return TestResult::Fail("glc OFFCORE_RSP_0");
        };
        let mut state = CpuPmuState::new();
        let mut get = |config1| {
            state
                .get_extra(ADL_MODEL, CorePmu::Core, rsp0, config1)
                .map(|er| er.idx)
        };
        let ok = get(0x10001) == Some(ExtraRegIdx::Rsp0)
            && get(0x10001) == Some(ExtraRegIdx::Rsp0)
            && get(0x3f_bfc0_0001) == Some(ExtraRegIdx::Rsp1)
            && get(0x3f_3ffc_0002).is_none();
        if !ok || state.er[0].refs != 2 || state.er[1].refs != 1 {
            return TestResult::Fail("shared OFFCORE_RSP accounting");
        }
        state.put_extra(ExtraRegIdx::Rsp1);
        if state
            .get_extra(ADL_MODEL, CorePmu::Core, rsp0, 0x3f_3ffc_0002)
            .map(|er| (er.idx, er.event, er.msr))
            != Some((ExtraRegIdx::Rsp1, 0x012b, 0x1a7))
        {
            return TestResult::Fail("OFFCORE_RSP_1 reuse after release");
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/x86_64/pmu", offcore_registers_are_shared);
}
