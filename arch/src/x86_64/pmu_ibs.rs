// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2011 Advanced Micro Devices, Inc., Robert Richter
// Linux sources for portions of this file:
// - arch/x86/events/amd/ibs.c (GPL-2.0-only)
// - arch/x86/include/asm/amd/ibs.h (GPL-2.0)
// - arch/x86/include/asm/perf_event.h (GPL-2.0)
//   Derived work from Linux v7.3
// Modified for NARF, 2026-12-24. The checks of an event (perf_ibs_init), the
// start, stop and interrupt of a unit (perf_ibs_start, perf_ibs_stop,
// perf_ibs_handle_irq) and the meaning of its registers for a sample
// (perf_ibs_parse_ld_st_data) are adapted from those files.

//! AMD Instruction-Based Sampling: the units that tag every nth fetch or
//! micro-op and report, by NMI, what became of it.
//!
//! Each CPU has one fetch and one op unit, and each has one event at a time. The
//! units are sampling slots of the CPU after those of the core PMU's counters,
//! so that the perf core keeps and throttles their events like any others.
//!
//! # A late NMI
//!
//! A unit can still send an NMI after it was turned off. `stopped` says that one
//! may come, and the next one for which nothing else is found takes it. A stop
//! sets `stopping` before the enable bit goes, so that the interrupt's own stop
//! (the throttle's) does not nest, and clears `started` only after, so that an
//! NMI in between is not taken for another's.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use narf_lib::percpu::{current_cpu, MAX_CPUS};

use super::pmu::{PmuError, SamplePeriod, CORE_SAMPLE_SLOTS};
use super::pmu_events::PmuModel;
use super::pmu_extra::{cpuid_or_zero, read_msr, write_msr};

const MSR_AMD64_IBSFETCHCTL: u32 = 0xc001_1030;
const MSR_AMD64_IBSOPCTL: u32 = 0xc001_1033;
const MSR_AMD64_IBSCTL: u32 = 0xc001_103a;
const MSR_AMD64_IBSBRTARGET: u32 = 0xc001_103b;
const MSR_AMD64_ICIBSEXTDCTL: u32 = 0xc001_103c;
const MSR_AMD64_IBSOPDATA4: u32 = 0xc001_103d;
const MSR_AMD64_IBSOPCTL2: u32 = 0xc001_103e;
const MSR_AMD64_IBSFETCHCTL2: u32 = 0xc001_103f;

/// The registers of a fetch sample from its control on (`FETCHLINAD` 1,
/// `FETCHPHYSAD` 2).
const FETCH_REGS: usize = 3;
const FETCH_PHYSAD: usize = 2;
/// The registers of an op sample from its control on.
const OP_REGS: usize = 7;
const OP_DATA: usize = 2;
const OP_DATA2: usize = 3;
const OP_DATA3: usize = 4;
const DC_LINAD: usize = 5;
const DC_PHYSAD: usize = 6;
/// Those, the branch target and `IBS_OP_DATA4`.
const MAX_REGS: usize = OP_REGS + 2;

/// `IBS_CPUID_FEATURES`.
const IBS_CPUID_FEATURES: u32 = 0x8000_001b;
/// What the CPU's units can do: CPUID 0x8000001b EAX.
pub const IBS_CAPS_AVAIL: u32 = 1 << 0;
const IBS_CAPS_FETCHSAM: u32 = 1 << 1;
const IBS_CAPS_OPSAM: u32 = 1 << 2;
const IBS_CAPS_RDWROPCNT: u32 = 1 << 3;
pub const IBS_CAPS_OPCNT: u32 = 1 << 4;
const IBS_CAPS_BRNTRGT: u32 = 1 << 5;
const IBS_CAPS_OPCNTEXT: u32 = 1 << 6;
const IBS_CAPS_RIPINVALIDCHK: u32 = 1 << 7;
const IBS_CAPS_FETCHCTLEXTD: u32 = 1 << 9;
const IBS_CAPS_OPDATA4: u32 = 1 << 10;
pub const IBS_CAPS_ZEN4: u32 = 1 << 11;
pub const IBS_CAPS_OPLDLAT: u32 = 1 << 12;
const IBS_CAPS_DIS: u32 = 1 << 13;
pub const IBS_CAPS_FETCHLAT: u32 = 1 << 14;
const IBS_CAPS_BIT63_FILTER: u32 = 1 << 15;
pub const IBS_CAPS_STRMST_RMTSOCKET: u32 = 1 << 16;
pub const IBS_CAPS_OPDTLBPGSIZE: u32 = 1 << 19;
const IBS_CAPS_DEFAULT: u32 = IBS_CAPS_AVAIL | IBS_CAPS_FETCHSAM | IBS_CAPS_OPSAM;

const IBS_FETCH_L3MISSONLY: u64 = 1 << 59;
const IBS_FETCH_RAND_EN: u64 = 1 << 57;
const IBS_FETCH_VAL: u64 = 1 << 49;
const IBS_FETCH_ENABLE: u64 = 1 << 48;
const IBS_FETCH_MAX_CNT: u64 = 0xffff;
const IBS_FETCH_2_DIS: u64 = 1 << 0;
const IBS_FETCH_2_FETCHLAT_FILTER_SHIFT: u32 = 1;
const IBS_FETCH_2_EXCL_RIP_63_EQ_1: u64 = 1 << 5;
const IBS_FETCH_2_EXCL_RIP_63_EQ_0: u64 = 1 << 6;

const IBS_OP_LDLAT_EN: u64 = 1 << 63;
const IBS_OP_LDLAT_THRSH_SHIFT: u32 = 59;
const IBS_OP_CUR_CNT: u64 = 0xf_ff80 << 32;
const IBS_OP_CUR_CNT_RAND: u64 = 0x7f << 32;
const IBS_OP_CUR_CNT_EXT_MASK: u64 = 0x7f << 52;
/// Count dispatched micro-ops and not cycles.
pub const IBS_OP_CNT_CTL: u64 = 1 << 19;
const IBS_OP_VAL: u64 = 1 << 18;
const IBS_OP_ENABLE: u64 = 1 << 17;
const IBS_OP_L3MISSONLY: u64 = 1 << 16;
const IBS_OP_MAX_CNT: u64 = 0xffff;
const IBS_OP_MAX_CNT_EXT_MASK: u64 = 0x7f << 20;
const IBS_RIP_INVALID: u64 = 1 << 38;
const IBS_OP_2_DIS: u64 = 1 << 0;
const IBS_OP_2_EXCL_RIP_63_EQ_0: u64 = 1 << 1;
const IBS_OP_2_EXCL_RIP_63_EQ_1: u64 = 1 << 2;
const IBS_OP_2_STRM_ST_FILTER: u64 = 1 << 3;

/// `attr.config1` and `attr.config2`.
const IBS_OP_CONFIG1_LDLAT_MASK: u64 = 0xfff;
const IBS_OP_CONFIG1_STRMST_MASK: u64 = 1 << 12;
const IBS_FETCH_CONFIG1_FETCHLAT_MASK: u64 = 0x7ff;
const IBS_SW_FILTER_MASK: u64 = 1;

/// One of a CPU's two units.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum IbsUnit {
    Fetch,
    Op,
}

impl IbsUnit {
    /// The unit of a sampling slot after the core PMU's.
    pub(super) const fn of_slot(slot: usize) -> Option<Self> {
        match slot.wrapping_sub(CORE_SAMPLE_SLOTS) {
            0 => Some(Self::Fetch),
            1 => Some(Self::Op),
            _ => None,
        }
    }

    pub(super) const fn slot(self) -> usize {
        CORE_SAMPLE_SLOTS + self as usize
    }

    /// `perf_ibs->msr`.
    const fn control(self) -> u32 {
        match self {
            Self::Fetch => MSR_AMD64_IBSFETCHCTL,
            Self::Op => MSR_AMD64_IBSOPCTL,
        }
    }

    /// `perf_ibs->msr2`.
    const fn control2(self) -> u32 {
        match self {
            Self::Fetch => MSR_AMD64_IBSFETCHCTL2,
            Self::Op => MSR_AMD64_IBSOPCTL2,
        }
    }

    const fn enable_mask(self) -> u64 {
        match self {
            Self::Fetch => IBS_FETCH_ENABLE,
            Self::Op => IBS_OP_ENABLE,
        }
    }

    const fn valid_mask(self) -> u64 {
        match self {
            Self::Fetch => IBS_FETCH_VAL,
            Self::Op => IBS_OP_VAL,
        }
    }

    /// The bit of the second control register that stops the unit.
    const fn disable_mask(self) -> u64 {
        match self {
            Self::Fetch => IBS_FETCH_2_DIS,
            Self::Op => IBS_OP_2_DIS,
        }
    }

    /// `perf_ibs->min_period`.
    const fn min_period(self) -> u64 {
        match self {
            Self::Fetch => 0x10,
            Self::Op => 0x90,
        }
    }

    const fn registers(self) -> usize {
        match self {
            Self::Fetch => FETCH_REGS,
            Self::Op => OP_REGS,
        }
    }
}

/// The CPU model, as far as IBS goes: `ibs_caps` and the errata.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct IbsModel {
    pub caps: u32,
    pub family: u8,
    pub model: u8,
}

/// What `perf_event_attr` asks of a unit.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct IbsRequest {
    pub config: u64,
    pub config1: u64,
    pub config2: u64,
    /// `attr.sample_period`, or any other than 0 for a frequency.
    pub period: u64,
    pub freq: bool,
    pub exclude_user: bool,
    pub exclude_kernel: bool,
    pub exclude_hv: bool,
    /// The samples have `PERF_SAMPLE_RAW`.
    pub raw: bool,
    /// They have `PERF_SAMPLE_ADDR`.
    pub addr: bool,
    /// They have that, a physical address, a weight or a data source.
    pub memory: bool,
    /// The opener may not see the kernel (`perf_allow_kernel`).
    pub unprivileged: bool,
}

const FLAG_FILTER: u8 = 1 << 0;
const FLAG_EXCLUDE_USER: u8 = 1 << 1;
const FLAG_EXCLUDE_KERNEL: u8 = 1 << 2;
const FLAG_RAW: u8 = 1 << 3;
const FLAG_ADDR: u8 = 1 << 4;
const FLAG_MEMORY: u8 = 1 << 5;
const FLAG_UNPRIVILEGED: u8 = 1 << 6;

/// An event of a unit, as `perf_ibs_init` leaves it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct IbsEvent {
    pub unit: IbsUnit,
    /// `hwc->config`.
    config: u64,
    /// `hwc->extra_reg.config`, for the second control register.
    extra: u64,
    /// Whether that register is written.
    has_extra: bool,
    /// The latency that a sample has to reach, 0 for any.
    latency: u16,
    flags: u8,
}

impl IbsEvent {
    const NONE: Self = Self {
        unit: IbsUnit::Fetch,
        config: 0,
        extra: 0,
        has_extra: false,
        latency: 0,
        flags: 0,
    };

    const fn has(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }
}

impl IbsModel {
    const fn has(self, cap: u32) -> bool {
        self.caps & cap != 0
    }

    /// `perf_ibs->config_mask`.
    const fn config_mask(self, unit: IbsUnit) -> u64 {
        match unit {
            IbsUnit::Fetch => {
                let mut mask = IBS_FETCH_MAX_CNT | IBS_FETCH_RAND_EN;
                if self.has(IBS_CAPS_ZEN4) {
                    mask |= IBS_FETCH_L3MISSONLY;
                }
                mask
            }
            IbsUnit::Op => {
                let mut mask = IBS_OP_MAX_CNT;
                if self.has(IBS_CAPS_OPCNT) {
                    mask |= IBS_OP_CNT_CTL;
                }
                if self.has(IBS_CAPS_OPCNTEXT) {
                    mask |= IBS_OP_MAX_CNT_EXT_MASK;
                }
                if self.has(IBS_CAPS_ZEN4) {
                    mask |= IBS_OP_L3MISSONLY;
                }
                mask
            }
        }
    }

    /// Whether `config` has only bits that the unit's events may.
    pub const fn takes_config(self, unit: IbsUnit, config: u64) -> bool {
        config & !self.config_mask(unit) == 0
    }

    /// `perf_ibs->cnt_mask`.
    const fn count_mask(self, unit: IbsUnit) -> u64 {
        match unit {
            IbsUnit::Fetch => IBS_FETCH_MAX_CNT,
            IbsUnit::Op => {
                let mask = IBS_OP_MAX_CNT | IBS_OP_CUR_CNT | IBS_OP_CUR_CNT_RAND;
                if self.has(IBS_CAPS_OPCNTEXT) {
                    mask | IBS_OP_MAX_CNT_EXT_MASK | IBS_OP_CUR_CNT_EXT_MASK
                } else {
                    mask
                }
            }
        }
    }

    /// `perf_ibs->max_period`.
    const fn max_period(self, unit: IbsUnit) -> u64 {
        match unit {
            IbsUnit::Fetch => IBS_FETCH_MAX_CNT << 4,
            IbsUnit::Op => {
                let max = IBS_OP_MAX_CNT << 4;
                if self.has(IBS_CAPS_OPCNTEXT) {
                    max | IBS_OP_MAX_CNT_EXT_MASK
                } else {
                    max
                }
            }
        }
    }

    /// `X86_FEATURE_ZEN5` (`bsp_init_amd`).
    const fn is_zen5(self) -> bool {
        self.family == 0x1a
            && matches!(self.model, 0x00..=0x2f | 0x40..=0x4f | 0x60..=0x7f | 0xd0..=0xd7)
    }

    /// "Some chips fail to reset the fetch count when it is written; instead
    /// they need a 0-1 transition of IbsFetchEn."
    const fn fetch_count_reset_broken(self) -> bool {
        self.family >= 0x16 && self.family <= 0x18
    }

    /// Erratum #1197: a fetch sample without an address is none.
    const fn fetch_ignore_if_zero_rip(self) -> bool {
        self.family == 0x19 && self.model < 0x10
    }

    /// Erratum #1293: the op data of a software prefetch and of a miss that
    /// allocated no buffer say nothing of where the data came from.
    const fn has_erratum_1293(self) -> bool {
        self.family == 0x19 && self.model <= 0xf
    }

    /// `perf_ibs_cache_hit_st_valid`.
    const fn cache_hit_state_valid(self) -> bool {
        !(self.family == 0x19 && (self.model <= 0xf || matches!(self.model, 0x20..=0x5f)))
    }

    /// `perf_ibs_init` from the check of `config` on, without those of
    /// `exclude_host`, `exclude_guest`, `exclude_idle` and the group: the event
    /// and `hwc->sample_period`, or `EINVAL`.
    pub fn resolve(self, unit: IbsUnit, request: &IbsRequest) -> Result<(IbsEvent, u64), PmuError> {
        const INVALID: PmuError = PmuError::UnsupportedEvent;
        let mut config = request.config;
        if !self.takes_config(unit, config) {
            return Err(INVALID);
        }
        let mut extra = 0;
        let mut has_extra = self.has(IBS_CAPS_DIS);
        let filtered = request.exclude_kernel || request.exclude_user;
        let software_filter = request.config2 & IBS_SW_FILTER_MASK != 0;
        if self.has(IBS_CAPS_BIT63_FILTER) {
            let (no_kernel, no_user) = match unit {
                IbsUnit::Fetch => (IBS_FETCH_2_EXCL_RIP_63_EQ_1, IBS_FETCH_2_EXCL_RIP_63_EQ_0),
                IbsUnit::Op => (IBS_OP_2_EXCL_RIP_63_EQ_1, IBS_OP_2_EXCL_RIP_63_EQ_0),
            };
            if request.exclude_kernel {
                extra |= no_kernel;
            }
            if request.exclude_user {
                extra |= no_user;
            }
            has_extra |= filtered;
        } else if !software_filter && (filtered || request.exclude_hv) {
            return Err(INVALID);
        }

        let min = unit.min_period();
        let period = if request.period != 0 {
            // "raw max_cnt may not be set"
            if config & self.count_mask(unit) != 0 {
                return Err(INVALID);
            }
            if request.freq {
                min
            } else {
                // "Silently mask off lower nibble. IBS hw mandates it."
                request.period & !0xf
            }
        } else {
            if request.freq {
                return Err(INVALID);
            }
            let mut period = (config & IBS_OP_MAX_CNT) << 4;
            if unit == IbsUnit::Op && self.has(IBS_CAPS_OPCNTEXT) {
                period |= config & IBS_OP_MAX_CNT_EXT_MASK;
            }
            config &= !self.count_mask(unit);
            period
        };
        if period < min {
            return Err(INVALID);
        }

        let mut latency = 0;
        match unit {
            IbsUnit::Op => {
                let wanted = request.config1 & IBS_OP_CONFIG1_LDLAT_MASK;
                if self.has(IBS_CAPS_OPLDLAT) && wanted != 0 {
                    if !(128..=2048).contains(&wanted) {
                        return Err(INVALID);
                    }
                    config |= ((wanted >> 7) - 1) << IBS_OP_LDLAT_THRSH_SHIFT;
                    config |= IBS_OP_LDLAT_EN;
                    if self.is_zen5() {
                        config |= IBS_OP_L3MISSONLY;
                    }
                    latency = wanted as u16;
                }
                if self.has(IBS_CAPS_STRMST_RMTSOCKET)
                    && request.config1 & IBS_OP_CONFIG1_STRMST_MASK != 0
                {
                    extra |= IBS_OP_2_STRM_ST_FILTER;
                    has_extra = true;
                }
            }
            IbsUnit::Fetch => {
                let wanted = request.config1 & IBS_FETCH_CONFIG1_FETCHLAT_MASK;
                if self.has(IBS_CAPS_FETCHLAT) && wanted != 0 {
                    if !(128..=1920).contains(&wanted) {
                        return Err(INVALID);
                    }
                    extra |= (wanted >> 7) << IBS_FETCH_2_FETCHLAT_FILTER_SHIFT;
                    has_extra = true;
                    latency = wanted as u16;
                }
            }
        }

        let mut flags = 0;
        for (set, flag) in [
            (
                self.has(IBS_CAPS_BIT63_FILTER) || software_filter,
                FLAG_FILTER,
            ),
            (request.exclude_user, FLAG_EXCLUDE_USER),
            (request.exclude_kernel, FLAG_EXCLUDE_KERNEL),
            (request.raw, FLAG_RAW),
            (request.addr, FLAG_ADDR),
            (request.memory, FLAG_MEMORY),
            (request.unprivileged, FLAG_UNPRIVILEGED),
        ] {
            if set {
                flags |= flag;
            }
        }
        Ok((
            IbsEvent {
                unit,
                config,
                extra,
                has_extra,
                latency,
                flags,
            },
            period,
        ))
    }

    /// `get_ibs_fetch_count`, `get_ibs_op_count`: what the unit counted of its
    /// period, from its control register.
    const fn count(self, unit: IbsUnit, control: u64) -> u64 {
        match unit {
            IbsUnit::Fetch => ((control >> 16) & 0xffff) << 4,
            // "If the internal 27-bit counter rolled over, the count is MaxCnt
            // and the lower 7 bits of CurCnt are randomized. Otherwise CurCnt
            // has the full 27-bit current counter value."
            IbsUnit::Op if control & IBS_OP_VAL != 0 => {
                let count = (control & IBS_OP_MAX_CNT) << 4;
                if self.has(IBS_CAPS_OPCNTEXT) {
                    count + (control & IBS_OP_MAX_CNT_EXT_MASK)
                } else {
                    count
                }
            }
            IbsUnit::Op if self.has(IBS_CAPS_RDWROPCNT) => (control >> 32) & 0x7ff_ffff,
            IbsUnit::Op => 0,
        }
    }

    /// The control bits for a run of `period`.
    const fn period_bits(self, unit: IbsUnit, period: u64) -> u64 {
        if matches!(unit, IbsUnit::Op) && self.has(IBS_CAPS_OPCNTEXT) {
            let upper = period & IBS_OP_MAX_CNT_EXT_MASK;
            upper | ((period & !IBS_OP_MAX_CNT_EXT_MASK) >> 4)
        } else {
            period >> 4
        }
    }
}

/// `perf_event_set_period`: the unit's next run. Moves on to the next period
/// when the running one is over, and returns with the new state how much to run
/// for and whether a period did end.
fn next_run(state: SamplePeriod, min: u64, max: u64) -> (SamplePeriod, u64, bool) {
    let period = state.period as i64;
    let mut next = state;
    let mut ended = false;
    // "If we are way outside a reasonable range then just skip forward".
    if next.left <= -period {
        next.left = period;
        next.last = state.period;
        ended = true;
    }
    if next.left < min as i64 {
        next.left += period;
        next.last = state.period;
        ended = true;
    }
    // "Thus we shorten the next-to-last period and set the last period to the
    // max period."
    let mut run = next.left.max(0) as u64;
    if run > max {
        run = (run - max).min(max);
    }
    // The hardware takes no less.
    (next, run.max(min), ended)
}

// ── What a sample's registers say (`union perf_mem_data_src`) ────────

const MEM_OP_NA: u64 = 1;
const MEM_OP_LOAD: u64 = 2;
const MEM_OP_STORE: u64 = 4;

const MEM_LVL_SHIFT: u32 = 5;
const MEM_LVL_NA: u64 = 0x1 << MEM_LVL_SHIFT;
const MEM_LVL_HIT: u64 = 0x2 << MEM_LVL_SHIFT;
const MEM_LVL_L1: u64 = 0x8 << MEM_LVL_SHIFT;
const MEM_LVL_LFB: u64 = 0x10 << MEM_LVL_SHIFT;
const MEM_LVL_L2: u64 = 0x20 << MEM_LVL_SHIFT;
const MEM_LVL_L3: u64 = 0x40 << MEM_LVL_SHIFT;
const MEM_LVL_LOC_RAM: u64 = 0x80 << MEM_LVL_SHIFT;
const MEM_LVL_REM_RAM1: u64 = 0x100 << MEM_LVL_SHIFT;
const MEM_LVL_REM_CCE1: u64 = 0x400 << MEM_LVL_SHIFT;
const MEM_LVL_REM_CCE2: u64 = 0x800 << MEM_LVL_SHIFT;
const MEM_LVL_IO: u64 = 0x1000 << MEM_LVL_SHIFT;
const MEM_LVL_UNC: u64 = 0x2000 << MEM_LVL_SHIFT;

const MEM_SNOOP_SHIFT: u32 = 19;
const MEM_SNOOP_NA: u64 = 0x1 << MEM_SNOOP_SHIFT;
const MEM_SNOOP_HITM: u64 = 0x10 << MEM_SNOOP_SHIFT;

const MEM_LOCK_SHIFT: u32 = 24;
const MEM_LOCK_NA: u64 = 0x1 << MEM_LOCK_SHIFT;
const MEM_LOCK_LOCKED: u64 = 0x2 << MEM_LOCK_SHIFT;

const MEM_TLB_SHIFT: u32 = 26;
const MEM_TLB_NA: u64 = 0x1 << MEM_TLB_SHIFT;
const MEM_TLB_HIT: u64 = 0x2 << MEM_TLB_SHIFT;
const MEM_TLB_MISS: u64 = 0x4 << MEM_TLB_SHIFT;
const MEM_TLB_L1: u64 = 0x8 << MEM_TLB_SHIFT;
const MEM_TLB_L2: u64 = 0x10 << MEM_TLB_SHIFT;

const MEM_LVLNUM_SHIFT: u32 = 33;
const MEM_LVLNUM_L1: u64 = 0x1 << MEM_LVLNUM_SHIFT;
const MEM_LVLNUM_L2: u64 = 0x2 << MEM_LVLNUM_SHIFT;
const MEM_LVLNUM_L3: u64 = 0x3 << MEM_LVLNUM_SHIFT;
const MEM_LVLNUM_UNC: u64 = 0x8 << MEM_LVLNUM_SHIFT;
const MEM_LVLNUM_CXL: u64 = 0x9 << MEM_LVLNUM_SHIFT;
const MEM_LVLNUM_IO: u64 = 0xa << MEM_LVLNUM_SHIFT;
const MEM_LVLNUM_ANY_CACHE: u64 = 0xb << MEM_LVLNUM_SHIFT;
const MEM_LVLNUM_LFB: u64 = 0xc << MEM_LVLNUM_SHIFT;
const MEM_LVLNUM_RAM: u64 = 0xd << MEM_LVLNUM_SHIFT;
const MEM_LVLNUM_PMEM: u64 = 0xe << MEM_LVLNUM_SHIFT;
const MEM_LVLNUM_NA: u64 = 0xf << MEM_LVLNUM_SHIFT;

const MEM_REMOTE: u64 = 1 << 37;
const MEM_HOPS_0: u64 = 1 << 43;
const MEM_HOPS_1: u64 = 2 << 43;

/// `PERF_MEM_NA`: nothing is known of a sample's memory access.
pub const PERF_MEM_NA: u64 =
    MEM_OP_NA | MEM_LVL_NA | MEM_SNOOP_NA | MEM_LOCK_NA | MEM_TLB_NA | MEM_LVLNUM_NA;

/// `union ibs_op_data3`.
#[derive(Copy, Clone)]
struct OpData3(u64);

impl OpData3 {
    const fn bit(self, bit: u32) -> bool {
        self.0 & (1 << bit) != 0
    }

    const fn load(self) -> bool {
        self.bit(0)
    }

    const fn store(self) -> bool {
        self.bit(1)
    }

    const fn l1_tlb_miss(self) -> bool {
        self.bit(2)
    }

    const fn l2_tlb_miss(self) -> bool {
        self.bit(3)
    }

    const fn miss(self) -> bool {
        self.bit(7)
    }

    const fn uncacheable(self) -> bool {
        self.bit(14)
    }

    const fn locked(self) -> bool {
        self.bit(15)
    }

    const fn no_mab(self) -> bool {
        self.bit(16)
    }

    const fn linear_valid(self) -> bool {
        self.bit(17)
    }

    const fn physical_valid(self) -> bool {
        self.bit(18)
    }

    const fn l2_miss(self) -> bool {
        self.bit(20)
    }

    const fn prefetch(self) -> bool {
        self.bit(21)
    }

    const fn miss_latency(self) -> u16 {
        (self.0 >> 32) as u16
    }
}

/// `union ibs_op_data2`.
#[derive(Copy, Clone)]
struct OpData2(u64);

impl OpData2 {
    const fn remote_node(self) -> bool {
        self.0 & (1 << 4) != 0
    }

    const fn cache_hit_state(self) -> bool {
        self.0 & (1 << 5) != 0
    }

    /// `perf_ibs_data_src`.
    const fn source(self, zen4: bool) -> u8 {
        let low = (self.0 & 0x7) as u8;
        if zen4 {
            ((self.0 >> 6) & 0x3) as u8 * 8 + low
        } else {
            low
        }
    }
}

/// `IBS_DATA_SRC_EXT_IO`, and `IBS_DATA_SRC_IO`.
const DATA_SRC_IO: u8 = 7;
/// `IBS_DATA_SRC_EXT_DRAM`, and `IBS_DATA_SRC_DRAM`.
const DATA_SRC_DRAM: u8 = 3;

/// `g_zen4_data_src`, and whether the source can be on another node.
const fn zen4_source(source: u8) -> Option<(u64, bool)> {
    Some(match source {
        // LOC_CACHE
        1 => (MEM_LVL_L3 | MEM_LVL_HIT | MEM_LVLNUM_L3, false),
        // NEAR_CCX_CACHE
        2 => (
            MEM_LVL_REM_CCE1 | MEM_LVL_HIT | MEM_LVLNUM_ANY_CACHE | MEM_REMOTE | MEM_HOPS_0,
            false,
        ),
        DATA_SRC_DRAM => (MEM_LVL_LOC_RAM | MEM_LVL_HIT | MEM_LVLNUM_RAM, true),
        // FAR_CCX_CACHE
        5 => (
            MEM_LVL_REM_CCE2 | MEM_LVL_HIT | MEM_LVLNUM_ANY_CACHE | MEM_REMOTE | MEM_HOPS_1,
            false,
        ),
        // PMEM
        6 => (MEM_LVLNUM_PMEM, true),
        DATA_SRC_IO => (MEM_LVL_IO | MEM_LVL_HIT | MEM_LVLNUM_IO, false),
        // EXT_MEM
        8 => (MEM_LVLNUM_CXL, true),
        _ => return None,
    })
}

/// `g_data_src`.
const fn coarse_source(source: u8) -> Option<(u64, bool)> {
    Some(match source {
        // LOC_CACHE
        2 => (
            MEM_LVL_L3 | MEM_LVL_REM_CCE1 | MEM_LVL_HIT | MEM_LVLNUM_ANY_CACHE | MEM_HOPS_0,
            false,
        ),
        DATA_SRC_DRAM => (MEM_LVL_LOC_RAM | MEM_LVL_HIT | MEM_LVLNUM_RAM, true),
        // REM_CACHE
        4 => (
            MEM_LVL_REM_CCE2 | MEM_LVL_HIT | MEM_LVLNUM_ANY_CACHE | MEM_REMOTE | MEM_HOPS_1,
            false,
        ),
        DATA_SRC_IO => (MEM_LVL_IO | MEM_LVL_HIT | MEM_LVLNUM_IO, false),
        _ => return None,
    })
}

impl IbsModel {
    /// `perf_ibs_get_op_data2`.
    const fn op_data2(self, raw: u64, data3: OpData3) -> OpData2 {
        if self.has_erratum_1293() && (data3.prefetch() || data3.no_mab()) {
            return OpData2(0);
        }
        OpData2(raw)
    }

    /// `perf_ibs_get_mem_lvl`.
    const fn memory_level(self, data2: OpData2, data3: OpData3) -> u64 {
        let zen4 = self.has(IBS_CAPS_ZEN4);
        let source = data2.source(zen4);
        // "DcMiss, L2Miss, DataSrc, DcMissLat etc. are all invalid for Uncached
        // memory accesses."
        if data3.uncacheable() && source != DATA_SRC_IO {
            return MEM_LVL_UNC | MEM_LVL_HIT | MEM_LVLNUM_UNC;
        }
        if !data3.miss() {
            return MEM_LVL_L1 | MEM_LVL_HIT | MEM_LVLNUM_L1;
        }
        if !data3.l2_miss() && !(self.has_erratum_1293() && (data3.prefetch() || data3.no_mab())) {
            return MEM_LVL_L2 | MEM_LVL_HIT | MEM_LVLNUM_L2;
        }
        // "OP_DATA2 is valid only for load ops."
        if data3.load() {
            let known = if zen4 {
                zen4_source(source)
            } else {
                coarse_source(source)
            };
            if let Some((level, may_be_remote)) = known {
                // "HOPS_1 because IBS doesn't provide remote socket detail"
                return if !(data2.remote_node() && may_be_remote) {
                    level
                } else if source == DATA_SRC_DRAM {
                    MEM_LVL_REM_RAM1 | MEM_LVL_HIT | MEM_LVLNUM_RAM | MEM_REMOTE | MEM_HOPS_1
                } else {
                    level | MEM_REMOTE | MEM_HOPS_1
                };
            }
        }
        // "Prioritize DataSrc over MAB, i.e. set MAB only when IBS fails to
        // provide DataSrc."
        if data3.no_mab() {
            return MEM_LVL_LFB | MEM_LVL_HIT | MEM_LVLNUM_LFB;
        }
        MEM_LVL_NA | MEM_LVLNUM_NA
    }

    /// `perf_ibs_get_mem_snoop`, for an access that `level` says of.
    const fn snoop(self, data2: OpData2, data3: OpData3, level: u64) -> u64 {
        if !self.cache_hit_state_valid()
            || !data3.load()
            || level & (MEM_LVL_L1 | MEM_LVL_L2) != 0
            || data2.cache_hit_state()
        {
            return MEM_SNOOP_NA;
        }
        let zen4 = self.has(IBS_CAPS_ZEN4);
        let source = data2.source(zen4);
        let modified = if zen4 {
            matches!(source, 1 | 2 | 5)
        } else {
            source == 2
        };
        if modified {
            MEM_SNOOP_HITM
        } else {
            MEM_SNOOP_NA
        }
    }

    /// `perf_ibs_get_tlb_lvl`.
    const fn tlb(self, data3: OpData3) -> u64 {
        if !data3.linear_valid() || self.has(IBS_CAPS_OPDTLBPGSIZE) && !data3.physical_valid() {
            MEM_TLB_NA
        } else if !data3.l1_tlb_miss() {
            MEM_TLB_L1 | MEM_TLB_HIT
        } else if !data3.l2_tlb_miss() {
            MEM_TLB_L2 | MEM_TLB_HIT
        } else {
            MEM_TLB_L2 | MEM_TLB_MISS
        }
    }

    /// `perf_ibs_parse_ld_st_data`: what the registers of an op sample say of
    /// its memory access, if it made one.
    fn memory_access(self, regs: &[u64; MAX_REGS]) -> Option<IbsMemory> {
        let data3 = OpData3(regs[OP_DATA3]);
        let op = if data3.load() {
            MEM_OP_LOAD
        } else if data3.store() {
            MEM_OP_STORE
        } else {
            return None;
        };
        let data2 = self.op_data2(regs[OP_DATA2], data3);
        let level = self.memory_level(data2, data3);
        // perf_ibs_get_mem_lock
        let lock = if data3.locked() {
            MEM_LOCK_LOCKED
        } else {
            MEM_LOCK_NA
        };
        Some(IbsMemory {
            data_src: op | level | self.snoop(data2, data3, level) | self.tlb(data3) | lock,
            latency: (data3.miss() && data3.load())
                .then(|| (data3.miss_latency(), (regs[OP_DATA] >> 16) as u16)),
            addr: data3.linear_valid().then_some(regs[DC_LINAD]),
            phys_addr: data3.physical_valid().then_some(regs[DC_PHYSAD]),
        })
    }
}

/// The memory access of a sampled micro-op.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct IbsMemory {
    /// `perf_mem_data_src`.
    pub data_src: u64,
    /// For a load that missed the L1 cache: the cycles that the miss took, and
    /// those from the micro-op's tag to its retirement.
    pub latency: Option<(u16, u16)>,
    pub addr: Option<u64>,
    pub phys_addr: Option<u64>,
}

/// A sample, for the perf core.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct IbsSample {
    /// The address of the sampled instruction, without skid. `None` if the unit
    /// could not tell: the interrupted one stands for it.
    pub ip: Option<u64>,
    pub memory: Option<IbsMemory>,
    /// `struct perf_ibs_data`: the capabilities, and a register in two words
    /// each. The first `raw_words` are `PERF_SAMPLE_RAW`.
    pub raw: [u32; Self::RAW_WORDS],
    pub raw_words: usize,
}

impl IbsSample {
    /// The most words of [`Self::raw`].
    pub const RAW_WORDS: usize = 1 + 2 * MAX_REGS;

    /// `ibs_data.data`, little-endian as all of x86.
    fn set_raw(&mut self, caps: u32, regs: &[u64]) {
        self.raw[0] = caps;
        for (words, &value) in self.raw[1..].chunks_exact_mut(2).zip(regs) {
            words[0] = value as u32;
            words[1] = (value >> 32) as u32;
        }
        self.raw_words = 1 + 2 * regs.len().min(MAX_REGS);
    }
}

/// The perf core's part of an IBS interrupt.
pub trait IbsClient {
    /// `perf_event_overflow`: a sample of the event on `slot`, whose period
    /// `last_period` ended.
    fn sample(&mut self, slot: usize, last_period: u64, sample: &IbsSample);
    /// `perf_event_account_interrupt`: an overflow without a sample.
    fn account(&mut self, slot: usize);
}

/// What one CPU keeps of a unit (`struct cpu_perf_ibs` and `hw_perf_event`).
struct UnitState {
    /// The event, written while the unit is not `started`.
    event: UnsafeCell<IbsEvent>,
    enabled: AtomicBool,
    started: AtomicBool,
    stopping: AtomicBool,
    stopped: AtomicBool,
    /// `PERF_HES_STOPPED`, `PERF_HES_UPTODATE`.
    halted: AtomicBool,
    up_to_date: AtomicBool,
    period: AtomicU64,
    left: AtomicU64,
    last: AtomicU64,
    prev: AtomicU64,
    count: AtomicU64,
}

// SAFETY: a unit's state is its own CPU's. `event` is written there by
// `take`, before `started` lets the NMI over it read it, and not again until
// `give_back` after a stop. Everything else is atomic.
unsafe impl Sync for UnitState {}

impl UnitState {
    const fn new() -> Self {
        Self {
            event: UnsafeCell::new(IbsEvent::NONE),
            enabled: AtomicBool::new(false),
            started: AtomicBool::new(false),
            stopping: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
            halted: AtomicBool::new(true),
            up_to_date: AtomicBool::new(true),
            period: AtomicU64::new(0),
            left: AtomicU64::new(0),
            last: AtomicU64::new(0),
            prev: AtomicU64::new(0),
            count: AtomicU64::new(0),
        }
    }

    fn event(&self) -> IbsEvent {
        // SAFETY: see the `Sync` implementation: nothing writes it while this
        // CPU has the unit's event, which every caller's does.
        unsafe { *self.event.get() }
    }

    fn sample_period(&self) -> SamplePeriod {
        SamplePeriod {
            period: self.period.load(Ordering::Relaxed),
            left: self.left.load(Ordering::Relaxed) as i64,
            last: self.last.load(Ordering::Relaxed),
        }
    }

    fn set_sample_period(&self, state: SamplePeriod) {
        self.period.store(state.period, Ordering::Relaxed);
        self.left.store(state.left as u64, Ordering::Relaxed);
        self.last.store(state.last, Ordering::Relaxed);
    }

    /// `perf_event_try_update` with a count of 64 bits.
    fn add_count(&self, count: u64) {
        let prev = self.prev.swap(count, Ordering::Relaxed);
        let delta = count.wrapping_sub(prev);
        self.count.fetch_add(delta, Ordering::Relaxed);
        self.left.fetch_sub(delta, Ordering::Relaxed);
    }

    /// `perf_ibs_set_period`: how much the next run is for, and whether a
    /// period ended.
    fn set_period(&self, model: IbsModel, unit: IbsUnit) -> (u64, bool) {
        let (next, run, ended) = next_run(
            self.sample_period(),
            unit.min_period(),
            model.max_period(unit),
        );
        self.left.store(next.left as u64, Ordering::Relaxed);
        self.last.store(next.last, Ordering::Relaxed);
        self.prev.store(0, Ordering::Relaxed);
        (run, ended)
    }
}

static UNITS: [[UnitState; 2]; MAX_CPUS] = [const { [const { UnitState::new() }; 2] }; MAX_CPUS];

/// [`IbsModel`], packed: the capabilities, 0 without IBS, the family and the
/// model.
static MODEL_CAPS: AtomicU32 = AtomicU32::new(0);
static MODEL_ID: AtomicU32 = AtomicU32::new(0);

fn unit_state(unit: IbsUnit) -> &'static UnitState {
    &UNITS[current_cpu().min(MAX_CPUS - 1)][unit as usize]
}

/// `__get_ibs_caps`.
fn detect_caps() -> u32 {
    if !PmuModel::current().amd || cpuid_or_zero(0x8000_0001, 0).2 & (1 << 10) == 0 {
        return 0;
    }
    match cpuid_or_zero(IBS_CPUID_FEATURES, 0).0 {
        caps if caps & IBS_CAPS_AVAIL != 0 => caps,
        // "cpuid flags not valid"
        _ => IBS_CAPS_DEFAULT,
    }
}

/// `amd_ibs_init`: whether this machine has IBS. The firmware has to have given
/// it an interrupt.
pub fn init() -> Option<IbsModel> {
    let caps = detect_caps();
    if caps == 0 {
        return None;
    }
    lvt_offset()?;
    let model = PmuModel::current();
    MODEL_ID.store(
        (u32::from(model.family) << 8) | u32::from(model.model),
        Ordering::Relaxed,
    );
    MODEL_CAPS.store(caps, Ordering::Release);
    current_model()
}

/// The model that [`init`] found, `None` without IBS.
pub fn current_model() -> Option<IbsModel> {
    let caps = MODEL_CAPS.load(Ordering::Acquire);
    let id = MODEL_ID.load(Ordering::Relaxed);
    (caps != 0).then_some(IbsModel {
        caps,
        family: (id >> 8) as u8,
        model: id as u8,
    })
}

/// `get_ibs_lvt_offset`: which of the APIC's extended LVT entries this CPU's
/// units interrupt through.
pub fn lvt_offset() -> Option<u8> {
    const LVT_OFFSET_MASK: u64 = 0xf;
    const LVT_OFFSET_VALID: u64 = 1 << 8;
    let control = super::msr::rdmsr_or_gp_nested(MSR_AMD64_IBSCTL).ok()?;
    (control & LVT_OFFSET_VALID != 0).then_some((control & LVT_OFFSET_MASK) as u8)
}

/// `perf_ibs_add` without the start: this CPU's unit is `event`'s.
pub(super) fn take(event: &IbsEvent) -> Result<IbsUnit, PmuError> {
    if current_model().is_none() {
        return Err(PmuError::NoPmu);
    }
    let state = unit_state(event.unit);
    if state.enabled.swap(true, Ordering::AcqRel) {
        return Err(PmuError::NoFreeCounter);
    }
    // SAFETY: the unit had no event, so it is not started and its NMI does not
    // look at this one. Only this CPU gets here for its units.
    unsafe { *state.event.get() = *event };
    state.halted.store(true, Ordering::Relaxed);
    state.up_to_date.store(true, Ordering::Relaxed);
    state.count.store(0, Ordering::Relaxed);
    state.prev.store(0, Ordering::Relaxed);
    Ok(event.unit)
}

/// The end of `perf_ibs_del`.
pub(super) fn give_back(unit: IbsUnit) {
    stop(unit);
    unit_state(unit).enabled.store(false, Ordering::Release);
}

/// `perf_ibs_disable_event`.
fn disable(model: IbsModel, unit: IbsUnit, control: u64) {
    if model.has(IBS_CAPS_DIS) {
        write_msr(unit.control2(), unit.disable_mask());
        return;
    }
    // Erratum #420: "Must clear counter mask first, then clear the enable bit."
    let control = control & !model.count_mask(unit);
    if model.family == 0x10 {
        write_msr(unit.control(), control);
    }
    write_msr(unit.control(), control & !unit.enable_mask());
}

/// `perf_ibs_enable_event`.
fn enable(model: IbsModel, event: &IbsEvent, run: u64) {
    let unit = event.unit;
    let control = event.config | run;
    if unit == IbsUnit::Fetch && model.fetch_count_reset_broken() {
        write_msr(unit.control(), control & !unit.enable_mask());
    }
    write_msr(unit.control(), control | unit.enable_mask());
    if event.has_extra {
        write_msr(unit.control2(), event.extra);
    }
}

/// Have the unit's event sample where `period` says it is, from now on.
pub(super) fn arm(unit: IbsUnit, period: SamplePeriod) {
    let state = unit_state(unit);
    stop(unit);
    state.set_sample_period(period);
    start(unit);
}

/// `perf_ibs_start`, for a unit that is stopped.
pub(super) fn start(unit: IbsUnit) {
    let state = unit_state(unit);
    let Some(model) = current_model() else {
        return;
    };
    if !state.enabled.load(Ordering::Acquire) || !state.halted.swap(false, Ordering::Relaxed) {
        return;
    }
    state.up_to_date.store(false, Ordering::Relaxed);
    // An event with a frequency starts from a period of 1.
    let period = state.period.load(Ordering::Relaxed);
    state
        .period
        .store(period.max(unit.min_period()), Ordering::Relaxed);
    let (run, _) = state.set_period(model, unit);
    // "Reset the IBS_{FETCH|OP}_CTL MSR before updating pcpu->state. Doing so
    // prevents a race condition in which an NMI due to other source might
    // accidentally activate the event before we enable it ourselves."
    disable(model, unit, 0);
    // "Set STARTED before enabling the hardware, such that a subsequent NMI must
    // observe it."
    state.started.store(true, Ordering::SeqCst);
    state.stopping.store(false, Ordering::SeqCst);
    enable(model, &state.event(), model.period_bits(unit, run));
}

/// `perf_ibs_stop`: the unit stands still, and its count is up to date.
pub(super) fn stop(unit: IbsUnit) {
    let state = unit_state(unit);
    let Some(model) = current_model() else {
        return;
    };
    if state.stopping.swap(true, Ordering::SeqCst) {
        return;
    }
    let started = state.started.load(Ordering::SeqCst);
    if !started && state.up_to_date.load(Ordering::Relaxed) {
        return;
    }
    let control = read_msr(unit.control());
    if started {
        // "Set STOPPED before disabling the hardware, such that it must be
        // visible to NMIs the moment we clear the EN bit, at which point we can
        // generate an !VALID sample which we need to consume."
        state.stopped.store(true, Ordering::SeqCst);
        disable(model, unit, control);
        // "Clear STARTED after disabling the hardware".
        state.started.store(false, Ordering::SeqCst);
        state.halted.store(true, Ordering::Relaxed);
    }
    if state.up_to_date.swap(true, Ordering::Relaxed) {
        return;
    }
    // "Clear valid bit to not count rollovers on update, rollovers are only
    // updated in the irq handler."
    state.add_count(model.count(unit, control & !unit.valid_mask()));
}

/// Stop the unit if it runs, for the tick to look at its count. Whether it ran.
pub(super) fn hold(unit: IbsUnit) -> bool {
    let runs = unit_state(unit).started.load(Ordering::Acquire);
    if runs {
        stop(unit);
    }
    runs
}

/// Where the unit's event is in its period.
pub(super) fn sampling_state(unit: IbsUnit) -> SamplePeriod {
    unit_state(unit).sample_period()
}

fn state_on(cpu: usize, unit: IbsUnit) -> Option<&'static UnitState> {
    UNITS.get(cpu).map(|units| &units[unit as usize])
}

/// What the unit's event counted since it has the unit, as of the last overflow
/// or stop (`perf_ibs_read` does nothing).
pub(super) fn count_on(cpu: usize, unit: IbsUnit) -> u64 {
    state_on(cpu, unit).map_or(0, |state| state.count.load(Ordering::Relaxed))
}

pub(super) fn period_on(cpu: usize, unit: IbsUnit) -> u64 {
    state_on(cpu, unit).map_or(0, |state| state.period.load(Ordering::Relaxed))
}

pub(super) fn last_period_on(cpu: usize, unit: IbsUnit) -> u64 {
    state_on(cpu, unit).map_or(0, |state| state.last.load(Ordering::Relaxed))
}

/// The end of `perf_adjust_period`, in the unit's interrupt or while it stands
/// still: "if (local64_read(&hwc->period_left) > 8*sample_period)
/// local64_set(&hwc->period_left, 0);".
pub(super) fn set_period(unit: IbsUnit, period: u64) {
    let state = unit_state(unit);
    let period = period.max(unit.min_period());
    state.period.store(period, Ordering::Relaxed);
    let far = i64::try_from(period).map_or(i64::MAX, |period| period.saturating_mul(8));
    if state.left.load(Ordering::Relaxed) as i64 > far {
        state.left.store(0, Ordering::Relaxed);
    }
}

/// `__perf_event_period`: start a whole period, `period` long if given. Returns
/// false when the unit has no event.
pub(super) fn restart(unit: IbsUnit, period: Option<u64>) -> bool {
    let state = unit_state(unit);
    if !state.enabled.load(Ordering::Acquire) {
        return false;
    }
    stop(unit);
    if let Some(period) = period {
        state.period.store(period, Ordering::Relaxed);
    }
    state.left.store(0, Ordering::Relaxed);
    start(unit);
    true
}

/// `perf_ibs_check_period`, for an event without a frequency.
pub fn check_period(unit: IbsUnit, period: u64) -> bool {
    period & 0xf == 0 && period >= unit.min_period()
}

/// `kernel_ip`.
const fn is_kernel(address: u64) -> bool {
    (address as i64) < 0
}

/// `perf_ibs_discard_sample`: whether `event` leaves this sample out. `branch`
/// is the target of the sampled branch, if the unit told.
fn is_filtered(
    event: &IbsEvent,
    user_mode: bool,
    regs: &[u64; MAX_REGS],
    branch: Option<u64>,
) -> bool {
    // perf_exclude_event
    let excluded = if user_mode {
        FLAG_EXCLUDE_USER
    } else {
        FLAG_EXCLUDE_KERNEL
    };
    if event.has(excluded) {
        return true;
    }
    if event.unit != IbsUnit::Op || !event.has(FLAG_EXCLUDE_KERNEL) {
        return false;
    }
    // perf_ibs_is_kernel_data_addr
    if event.has(FLAG_ADDR | FLAG_RAW)
        && OpData3(regs[OP_DATA3]).linear_valid()
        && is_kernel(regs[DC_LINAD])
    {
        return true;
    }
    // perf_ibs_is_kernel_br_target: "op_brn_ret"
    event.has(FLAG_RAW) && regs[OP_DATA] & (1 << 37) != 0 && branch.is_some_and(is_kernel)
}

/// `perf_ibs_handle_irq` from the reading of the registers on: the sample, if it
/// is one that the event asks for. `read` gives the value of an MSR.
fn sample_of(
    model: IbsModel,
    event: &IbsEvent,
    control: u64,
    user_mode: bool,
    mut read: impl FnMut(u32) -> u64,
) -> Option<IbsSample> {
    let unit = event.unit;
    let mut regs = [0u64; MAX_REGS];
    regs[0] = control;
    let check_rip = unit == IbsUnit::Op && model.has(IBS_CAPS_RIPINVALIDCHK);
    // perf_ibs_get_offset_max; the address of the sample is always read.
    let needs_all =
        event.has(FLAG_RAW) || unit == IbsUnit::Op && event.has(FLAG_MEMORY) || event.latency != 0;
    let mut len = if needs_all {
        unit.registers()
    } else if check_rip {
        3
    } else {
        2
    };
    for (msr, value) in (unit.control()..).zip(&mut regs[..len]).skip(1) {
        *value = read(msr);
    }
    if event.latency != 0 {
        let reached = match unit {
            IbsUnit::Op => {
                let data3 = OpData3(regs[OP_DATA3]);
                data3.load() && data3.miss() && data3.miss_latency() > event.latency
            }
            // fetch_lat
            IbsUnit::Fetch => (control >> 32) as u16 >= event.latency,
        };
        if !reached {
            return None;
        }
    }
    let mut branch = None;
    if event.has(FLAG_RAW) {
        let more = match unit {
            IbsUnit::Op => [
                (IBS_CAPS_BRNTRGT, MSR_AMD64_IBSBRTARGET),
                (IBS_CAPS_OPDATA4, MSR_AMD64_IBSOPDATA4),
            ],
            IbsUnit::Fetch => [(IBS_CAPS_FETCHCTLEXTD, MSR_AMD64_ICIBSEXTDCTL), (0, 0)],
        };
        for (cap, msr) in more {
            if model.has(cap) {
                let value = read(msr);
                if msr == MSR_AMD64_IBSBRTARGET {
                    branch = Some(value);
                }
                regs[len] = value;
                len += 1;
            }
        }
    }
    let ip = if check_rip && regs[OP_DATA] & IBS_RIP_INVALID != 0 {
        None
    } else {
        if unit == IbsUnit::Fetch && model.fetch_ignore_if_zero_rip() && regs[1] == 0 {
            return None;
        }
        Some(regs[1])
    };
    let user_mode = ip.map_or(user_mode, |ip| !is_kernel(ip));
    if event.has(FLAG_FILTER) && is_filtered(event, user_mode, &regs, branch) {
        return None;
    }
    // "Prevent leaking physical addresses to unprivileged users."
    if event.has(FLAG_RAW) && event.has(FLAG_UNPRIVILEGED) {
        // perf_ibs_phyaddr_clear
        regs[match unit {
            IbsUnit::Op => DC_PHYSAD,
            IbsUnit::Fetch => FETCH_PHYSAD,
        }] = 0;
    }
    let mut sample = IbsSample {
        ip,
        memory: (unit == IbsUnit::Op && needs_all)
            .then(|| model.memory_access(&regs))
            .flatten(),
        raw: [0; IbsSample::RAW_WORDS],
        raw_words: 0,
    };
    if event.has(FLAG_RAW) {
        sample.set_raw(model.caps, &regs[..len]);
    }
    Some(sample)
}

/// `perf_ibs_handle_irq` for one unit of this CPU: whether the NMI was its.
fn handle_unit(
    model: IbsModel,
    unit: IbsUnit,
    user_mode: bool,
    client: &mut impl IbsClient,
) -> bool {
    let state = unit_state(unit);
    let control = if state.started.load(Ordering::SeqCst) {
        read_msr(unit.control())
    } else {
        0
    };
    if control & unit.valid_mask() == 0 {
        // "Catch spurious interrupts after stopping IBS".
        return state.stopped.swap(false, Ordering::SeqCst);
    }
    let event = state.event();
    let last_period = state.last.load(Ordering::Relaxed);
    state.add_count(model.count(unit, control));
    let (run, ended) = state.set_period(model, unit);
    if ended {
        match sample_of(model, &event, control, user_mode, read_msr) {
            Some(sample) => client.sample(unit.slot(), last_period, &sample),
            None => client.account(unit.slot()),
        }
        // The throttle, or the end of a budget, has stopped the unit.
        if state.stopping.load(Ordering::SeqCst) {
            return true;
        }
    }
    if model.has(IBS_CAPS_DIS) {
        write_msr(unit.control2(), unit.disable_mask());
    }
    let mut next = model.period_bits(unit, run);
    if unit == IbsUnit::Op && model.has(IBS_CAPS_RDWROPCNT) && control & IBS_OP_CNT_CTL != 0 {
        next |= control & IBS_OP_CUR_CNT_RAND;
    }
    enable(model, &event, next);
    true
}

/// `perf_ibs_nmi_handler`: serve this CPU's units. `user_mode` is what the NMI
/// interrupted. Returns how many of them it was for.
pub fn handle_interrupt(user_mode: bool, client: &mut impl IbsClient) -> u32 {
    let Some(model) = current_model() else {
        return 0;
    };
    let mut handled = 0;
    for unit in [IbsUnit::Fetch, IbsUnit::Op] {
        handled += u32::from(handle_unit(model, unit, user_mode, client));
    }
    handled
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// A Zen 4 part (Hawk Point) and what it says of its units.
    const ZEN4: IbsModel = IbsModel {
        caps: IBS_CAPS_DEFAULT
            | IBS_CAPS_RDWROPCNT
            | IBS_CAPS_OPCNT
            | IBS_CAPS_BRNTRGT
            | IBS_CAPS_OPCNTEXT
            | IBS_CAPS_RIPINVALIDCHK
            | IBS_CAPS_FETCHCTLEXTD
            | IBS_CAPS_ZEN4,
        family: 0x19,
        model: 0x75,
    };
    const USER_IP: u64 = 0x40_1000;
    const KERNEL_IP: u64 = 0xffff_ffff_8100_0000;

    fn request(config: u64, period: u64) -> IbsRequest {
        IbsRequest {
            config,
            period,
            ..IbsRequest::default()
        }
    }

    /// perf_ibs_init: the periods, the counter bits and the filters.
    fn ibs_events_follow_perf_ibs_init() -> TestResult {
        let period = |unit, request: &IbsRequest| {
            ZEN4.resolve(unit, request)
                .ok()
                .map(|(event, period)| (event.config, period))
        };
        // The low nibble goes, and the smallest period stays.
        if period(IbsUnit::Op, &request(0, 100_007)) != Some((0, 100_000))
            || period(IbsUnit::Op, &request(0, 0x90)) != Some((0, 0x90))
            || period(IbsUnit::Op, &request(0, 0x8f)).is_some()
            || period(IbsUnit::Fetch, &request(0, 0x1f)) != Some((0, 0x10))
            || period(IbsUnit::Fetch, &request(0, 0xf)).is_some()
        {
            return TestResult::Fail("a period is not taken as IBS takes it");
        }
        // Counting: the period is in the event's own MaxCnt.
        if period(
            IbsUnit::Op,
            &request((1 << 20) | 0x1000 | IBS_OP_CNT_CTL, 0),
        ) != Some((IBS_OP_CNT_CTL, (1 << 20) | 0x1_0000))
            || period(IbsUnit::Op, &request(0x1000, 100_000)).is_some()
            || period(IbsUnit::Op, &request(0, 0)).is_some()
        {
            return TestResult::Fail("MaxCnt in the event's config");
        }
        let frequency = IbsRequest {
            freq: true,
            ..request(0, 4000)
        };
        let no_frequency = IbsRequest {
            period: 0,
            ..frequency
        };
        if period(IbsUnit::Op, &frequency) != Some((0, 0x90))
            || period(IbsUnit::Op, &no_frequency).is_some()
        {
            return TestResult::Fail("a frequency does not start with the smallest period");
        }
        let unknown = [
            (IbsUnit::Op, IBS_OP_ENABLE),
            (IbsUnit::Op, IBS_FETCH_RAND_EN),
            (IbsUnit::Fetch, IBS_OP_CNT_CTL),
        ];
        if unknown
            .into_iter()
            .any(|(unit, config)| period(unit, &request(config, 100_000)).is_some())
            || period(IbsUnit::Fetch, &request(IBS_FETCH_L3MISSONLY, 100_000)).is_none()
            || period(IbsUnit::Op, &request(IBS_OP_L3MISSONLY, 100_000)).is_none()
        {
            return TestResult::Fail("config bits");
        }
        // Without IBS_CAPS_BIT63_FILTER, exclude_* needs swfilt.
        let filtered = IbsRequest {
            exclude_kernel: true,
            ..request(0, 100_000)
        };
        let swfilt = IbsRequest {
            config2: 1,
            ..filtered
        };
        let hardware = IbsModel {
            caps: ZEN4.caps | IBS_CAPS_BIT63_FILTER,
            ..ZEN4
        };
        if ZEN4.resolve(IbsUnit::Op, &filtered).is_ok()
            || ZEN4.resolve(IbsUnit::Op, &swfilt).is_err()
            || hardware
                .resolve(IbsUnit::Op, &filtered)
                .map(|(event, _)| (event.extra, event.has_extra))
                != Ok((IBS_OP_2_EXCL_RIP_63_EQ_1, true))
        {
            return TestResult::Fail("exclude_kernel");
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/pmu_ibs", ibs_events_follow_perf_ibs_init);

    /// ldlat: from 128 to 2048 cycles, in steps of 128, where the CPU has it.
    fn ibs_load_latency() -> TestResult {
        let zen5 = IbsModel {
            caps: ZEN4.caps | IBS_CAPS_OPLDLAT,
            family: 0x1a,
            model: 0x24,
        };
        let with = |latency| IbsRequest {
            config1: latency,
            ..request(0, 100_000)
        };
        let config = |latency| {
            zen5.resolve(IbsUnit::Op, &with(latency))
                .map(|(event, _)| event.config)
        };
        let enabled = IBS_OP_LDLAT_EN | IBS_OP_L3MISSONLY;
        if config(128) != Ok(enabled)
            || config(2048) != Ok(enabled | (15 << IBS_OP_LDLAT_THRSH_SHIFT))
            || config(127).is_ok()
            || config(2049).is_ok()
            || config(0) != Ok(0)
            || !ZEN4
                .resolve(IbsUnit::Op, &with(128))
                .is_ok_and(|(event, _)| event.config == 0 && event.latency == 0)
        {
            return TestResult::Fail("ldlat");
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/pmu_ibs", ibs_load_latency);

    /// perf_event_set_period and the counts of the control registers.
    fn ibs_runs_make_up_a_period() -> TestResult {
        let max = ZEN4.max_period(IbsUnit::Op);
        let fresh = SamplePeriod::new(100_000);
        let (state, run, ended) = next_run(fresh, 0x90, max);
        if (state, run, ended) != (fresh, 100_000, false) {
            return TestResult::Fail("a first run is not the whole period");
        }
        // The period is over: the next starts.
        let done = SamplePeriod { left: 0, ..fresh };
        let (state, run, ended) = next_run(done, 0x90, max);
        if state.left != 100_000 || run != 100_000 || !ended {
            return TestResult::Fail("a period that is over did not end");
        }
        // One longer than the unit can count goes in parts.
        let long = SamplePeriod::new(max + 0x1000);
        let (state, run, ended) = next_run(long, 0x90, max);
        if state.left != (max + 0x1000) as i64 || run != 0x1000 || ended {
            return TestResult::Fail("a long period was not split");
        }
        let period = (3 << 20) | 0x4_5670;
        let bits = ZEN4.period_bits(IbsUnit::Op, period);
        if bits & ZEN4.count_mask(IbsUnit::Op) != bits
            || ZEN4.count(IbsUnit::Op, bits | IBS_OP_VAL) != period
            || ZEN4.count(IbsUnit::Op, bits | (0x123 << 32)) != 0x123
            || ZEN4.count(IbsUnit::Fetch, 0x20 << 16) != 0x200
        {
            return TestResult::Fail("the count of a control register");
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/pmu_ibs", ibs_runs_make_up_a_period);

    /// perf_ibs_get_mem_lvl and its neighbours.
    fn ibs_data_sources() -> TestResult {
        const LOAD: u64 = 1 << 0;
        const STORE: u64 = 1 << 1;
        const MISS: u64 = 1 << 7;
        const LINEAR: u64 = 1 << 17;
        const PHYSICAL: u64 = 1 << 18;
        const L2_MISS: u64 = 1 << 20;
        const LATENCY: u64 = 300 << 32;
        let access = |model: IbsModel, data2: u64, data3: u64| {
            let mut regs = [0u64; MAX_REGS];
            regs[OP_DATA] = 77 << 16;
            regs[OP_DATA2] = data2;
            regs[OP_DATA3] = data3;
            regs[DC_LINAD] = 0x7000_1234;
            regs[DC_PHYSAD] = 0x1_2345_6000;
            model.memory_access(&regs)
        };
        if access(ZEN4, 0, LINEAR | PHYSICAL).is_some() {
            return TestResult::Fail("an op without an access has one");
        }
        let hit = IbsMemory {
            data_src: MEM_OP_LOAD
                | MEM_LVL_L1
                | MEM_LVL_HIT
                | MEM_LVLNUM_L1
                | MEM_SNOOP_NA
                | MEM_TLB_L1
                | MEM_TLB_HIT
                | MEM_LOCK_NA,
            latency: None,
            addr: Some(0x7000_1234),
            phys_addr: Some(0x1_2345_6000),
        };
        if access(ZEN4, 0, LOAD | LINEAR | PHYSICAL | LATENCY) != Some(hit) {
            return TestResult::Fail("a load that hit the L1 cache");
        }
        let missed = LOAD | MISS | L2_MISS | LATENCY;
        let level = |model, data2, data3| {
            access(model, data2, data3).map_or(0, |access| {
                access.data_src & !(MEM_OP_LOAD | MEM_OP_STORE | MEM_TLB_NA | MEM_LOCK_NA)
            })
        };
        let remote_ram = MEM_LVL_REM_RAM1
            | MEM_LVL_HIT
            | MEM_LVLNUM_RAM
            | MEM_REMOTE
            | MEM_HOPS_1
            | MEM_SNOOP_NA;
        let modified = MEM_LVL_L3 | MEM_LVL_HIT | MEM_LVLNUM_L3 | MEM_SNOOP_HITM;
        // DataSrc 3 is DRAM, bit 4 the other node, 1 the CCX's own cache, whose
        // line was modified if bit 5 is clear. Bits 6 and 7 count on Zen 4.
        if level(ZEN4, 3 | (1 << 4), missed) != remote_ram
            || level(ZEN4, 1, missed) != modified
            || level(ZEN4, 1 | (1 << 5), missed)
                != MEM_LVL_L3 | MEM_LVL_HIT | MEM_LVLNUM_L3 | MEM_SNOOP_NA
            || level(ZEN4, 1 << 6, missed) != MEM_LVLNUM_CXL | MEM_SNOOP_NA
            || level(ZEN4, 0, STORE | MISS | L2_MISS) != MEM_LVL_NA | MEM_LVLNUM_NA | MEM_SNOOP_NA
        {
            return TestResult::Fail("where a load's data came from");
        }
        if access(ZEN4, 0, missed).and_then(|access| access.latency) != Some((300, 77)) {
            return TestResult::Fail("the latency of a miss");
        }
        // Erratum #1293 of the first Zen 3: a prefetch's DataSrc says nothing.
        let zen3 = IbsModel {
            caps: ZEN4.caps & !IBS_CAPS_ZEN4,
            family: 0x19,
            model: 1,
        };
        if level(zen3, 3, missed | (1 << 21)) != MEM_LVL_NA | MEM_LVLNUM_NA | MEM_SNOOP_NA {
            return TestResult::Fail("erratum 1293");
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/pmu_ibs", ibs_data_sources);

    /// perf_ibs_handle_irq: which registers a sample has, and which are none.
    fn ibs_samples_and_filters() -> TestResult {
        // Registers that say their own offset, but for the address.
        let sample = |request: &IbsRequest, ip: u64, op_data: u64, user_mode: bool| {
            let (event, _) = ZEN4.resolve(IbsUnit::Op, request).ok()?;
            sample_of(ZEN4, &event, 0x1234, user_mode, |msr| match msr {
                0xc001_1034 => ip,
                0xc001_1035 => op_data,
                _ => u64::from(msr - MSR_AMD64_IBSOPCTL),
            })
        };
        let plain = request(0, 100_000);
        let Some(first) = sample(&plain, USER_IP, 0, false) else {
            return TestResult::Fail("a sample was left out");
        };
        if first.ip != Some(USER_IP) || first.raw_words != 0 || first.memory.is_some() {
            return TestResult::Fail("a sample of the address alone");
        }
        if sample(&plain, USER_IP, IBS_RIP_INVALID, false).map(|sample| sample.ip) != Some(None) {
            return TestResult::Fail("an address that is not valid was reported");
        }
        let raw = IbsRequest {
            raw: true,
            unprivileged: true,
            ..plain
        };
        let Some(full) = sample(&raw, KERNEL_IP, 0, false) else {
            return TestResult::Fail("a raw sample was left out");
        };
        // The capabilities, the seven registers and the branch target, the
        // physical address blanked.
        if full.raw_words != 1 + 2 * 8
            || full.raw[0] != ZEN4.caps
            || full.raw[1] != 0x1234
            || full.raw[3..5] != [KERNEL_IP as u32, (KERNEL_IP >> 32) as u32]
            || full.raw[1 + 2 * DC_LINAD] != DC_LINAD as u32
            || full.raw[1 + 2 * DC_PHYSAD] != 0
            || full.raw[15] != MSR_AMD64_IBSBRTARGET - MSR_AMD64_IBSOPCTL
        {
            return TestResult::Fail("the registers of a raw sample");
        }
        // The sample's own address decides, not what the NMI interrupted.
        let user_only = IbsRequest {
            exclude_kernel: true,
            config2: 1,
            ..plain
        };
        if sample(&user_only, KERNEL_IP, 0, true).is_some()
            || sample(&user_only, USER_IP, 0, false).is_none()
            || sample(&user_only, KERNEL_IP, IBS_RIP_INVALID, true).is_none()
        {
            return TestResult::Fail("exclude_kernel with swfilt");
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/pmu_ibs", ibs_samples_and_filters);
}
