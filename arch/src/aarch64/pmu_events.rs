// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: 2012 ARM Limited
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for this file (Linux 7.3, GPL-2.0-only):
// - drivers/perf/arm_pmuv3.c, drivers/perf/arm_pmu.c (armpmu_map_event),
//   include/linux/perf/arm_pmuv3.h
//   Original author: Will Deacon <will.deacon@arm.com>
// Rewritten in Rust for NARF, 2026-12-24.
// Linux kernel credits: see LICENSES.md.

//! PMUv3 event tables and the mapping from a perf attr to a counter's event
//! type register, as `drivers/perf/arm_pmuv3.c` has them. Pure data and
//! functions of the PMU's identification: no register is touched here.

#![cfg(target_arch = "aarch64")]

/// `ARMV8_PMUV3_MAX_COMMON_EVENTS`.
pub const MAX_COMMON_EVENTS: u16 = 0x40;
/// `ARMV8_PMUV3_EXT_COMMON_EVENT_BASE`.
pub const EXT_COMMON_EVENT_BASE: u16 = 0x4000;
/// `ARMV8_PMUV3_PERFCTR_INST_RETIRED`.
pub const INST_RETIRED: u16 = 0x08;
/// `ARMV8_PMUV3_PERFCTR_PC_WRITE_RETIRED`.
pub const PC_WRITE_RETIRED: u16 = 0x0c;
/// `ARMV8_PMUV3_PERFCTR_CPU_CYCLES`.
pub const CPU_CYCLES: u16 = 0x11;
/// `ARMV8_PMUV3_PERFCTR_CHAIN`.
pub const CHAIN: u16 = 0x1e;
/// `ARMV8_PMUV3_PERFCTR_BR_RETIRED`.
pub const BR_RETIRED: u16 = 0x21;

/// `ARMV8_PMU_EVTYPE_EVENT`.
pub const EVTYPE_EVENT: u64 = 0xffff;
/// `ARMV8_PMU_EXCLUDE_EL1`.
pub const EXCLUDE_EL1: u64 = 1 << 31;
/// `ARMV8_PMU_EXCLUDE_EL0`.
pub const EXCLUDE_EL0: u64 = 1 << 30;
/// `ARMV8_PMU_INCLUDE_EL2`.
pub const INCLUDE_EL2: u64 = 1 << 27;
/// Shifts of `ARMV8_PMU_EVTYPE_TH` and `ARMV8_PMU_EVTYPE_TC`.
const EVTYPE_TH_SHIFT: u32 = 32;
const EVTYPE_TC_SHIFT: u32 = 61;

/// `PERF_COUNT_HW_BRANCH_INSTRUCTIONS`.
const HW_BRANCH_INSTRUCTIONS: u64 = 4;

/// `armv8_pmuv3_perf_map`, by `PERF_COUNT_HW_*`. The branch instructions are
/// chosen by what the PMU counts ([`map_event`]).
#[rustfmt::skip]
const PERF_MAP: [Option<u16>; 10] = [
    Some(0x11), // CPU_CYCLES
    Some(0x08), // INSTRUCTIONS
    Some(0x04), // CACHE_REFERENCES
    Some(0x03), // CACHE_MISSES
    None, // BRANCH_INSTRUCTIONS
    Some(0x10), // BRANCH_MISSES
    Some(0x1d), // BUS_CYCLES
    Some(0x23), // STALLED_CYCLES_FRONTEND
    Some(0x24), // STALLED_CYCLES_BACKEND
    None, // REF_CPU_CYCLES
];

const L1D: u8 = 0;
const L1I: u8 = 1;
const LL: u8 = 2;
const DTLB: u8 = 3;
const ITLB: u8 = 4;
const BPU: u8 = 5;
const NODE: u8 = 6;
/// `PERF_COUNT_HW_CACHE_MAX`.
const CACHE_MAX: u8 = 7;
const READ: u8 = 0;
const WRITE: u8 = 1;
const PREFETCH: u8 = 2;
/// `PERF_COUNT_HW_CACHE_OP_MAX`.
const OP_MAX: u8 = 3;
const ACCESS: u8 = 0;
const MISS: u8 = 1;
/// `PERF_COUNT_HW_CACHE_RESULT_MAX`.
const RESULT_MAX: u8 = 2;

/// The supported entries of one `perf_cache_map`: cache, operation, result
/// and event.
type CacheEvents = [(u8, u8, u8, u16)];

/// `armv8_pmuv3_perf_cache_map`.
#[rustfmt::skip]
const PMUV3_CACHE_MAP: &CacheEvents = &[
    (L1D, READ, ACCESS, 0x04), // L1D_CACHE
    (L1D, READ, MISS, 0x03), // L1D_CACHE_REFILL
    (L1I, READ, ACCESS, 0x14), // L1I_CACHE
    (L1I, READ, MISS, 0x01), // L1I_CACHE_REFILL
    (DTLB, READ, MISS, 0x05), // L1D_TLB_REFILL
    (DTLB, READ, ACCESS, 0x25), // L1D_TLB
    (ITLB, READ, MISS, 0x02), // L1I_TLB_REFILL
    (ITLB, READ, ACCESS, 0x26), // L1I_TLB
    (LL, READ, MISS, 0x37), // LL_CACHE_MISS_RD
    (LL, READ, ACCESS, 0x36), // LL_CACHE_RD
    (BPU, READ, ACCESS, 0x12), // BR_PRED
    (BPU, READ, MISS, 0x10), // BR_MIS_PRED
];

/// `armv8_a53_perf_cache_map`.
#[rustfmt::skip]
const A53_CACHE_MAP: &CacheEvents = &[
    (L1D, PREFETCH, MISS, 0xc2), // PREF_LINEFILL
    (NODE, READ, ACCESS, 0x60), // BUS_ACCESS_RD
    (NODE, WRITE, ACCESS, 0x61), // BUS_ACCESS_WR
];

/// `armv8_a57_perf_cache_map`.
#[rustfmt::skip]
const A57_CACHE_MAP: &CacheEvents = &[
    (L1D, READ, ACCESS, 0x40), // L1D_CACHE_RD
    (L1D, READ, MISS, 0x42), // L1D_CACHE_REFILL_RD
    (L1D, WRITE, ACCESS, 0x41), // L1D_CACHE_WR
    (L1D, WRITE, MISS, 0x43), // L1D_CACHE_REFILL_WR
    (DTLB, READ, MISS, 0x4c), // L1D_TLB_REFILL_RD
    (DTLB, WRITE, MISS, 0x4d), // L1D_TLB_REFILL_WR
    (NODE, READ, ACCESS, 0x60), // BUS_ACCESS_RD
    (NODE, WRITE, ACCESS, 0x61), // BUS_ACCESS_WR
];

/// `armv8_a73_perf_cache_map`.
#[rustfmt::skip]
const A73_CACHE_MAP: &CacheEvents = &[
    (L1D, READ, ACCESS, 0x40), // L1D_CACHE_RD
    (L1D, WRITE, ACCESS, 0x41), // L1D_CACHE_WR
];

/// `armv8_thunder_perf_cache_map`.
#[rustfmt::skip]
const THUNDER_CACHE_MAP: &CacheEvents = &[
    (L1D, READ, ACCESS, 0x40), // L1D_CACHE_RD
    (L1D, READ, MISS, 0x42), // L1D_CACHE_REFILL_RD
    (L1D, WRITE, ACCESS, 0x41), // L1D_CACHE_WR
    (L1D, WRITE, MISS, 0xe9), // L1D_CACHE_MISS_ST
    (L1D, PREFETCH, ACCESS, 0xea), // L1D_CACHE_PREF_ACCESS
    (L1D, PREFETCH, MISS, 0xeb), // L1D_CACHE_PREF_MISS
    (L1I, PREFETCH, ACCESS, 0xec), // L1I_CACHE_PREF_ACCESS
    (L1I, PREFETCH, MISS, 0xed), // L1I_CACHE_PREF_MISS
    (DTLB, READ, ACCESS, 0x4e), // L1D_TLB_RD
    (DTLB, READ, MISS, 0x4c), // L1D_TLB_REFILL_RD
    (DTLB, WRITE, ACCESS, 0x4f), // L1D_TLB_WR
    (DTLB, WRITE, MISS, 0x4d), // L1D_TLB_REFILL_WR
];

/// `armv8_vulcan_perf_cache_map`.
#[rustfmt::skip]
const VULCAN_CACHE_MAP: &CacheEvents = &[
    (L1D, READ, ACCESS, 0x40), // L1D_CACHE_RD
    (L1D, READ, MISS, 0x42), // L1D_CACHE_REFILL_RD
    (L1D, WRITE, ACCESS, 0x41), // L1D_CACHE_WR
    (L1D, WRITE, MISS, 0x43), // L1D_CACHE_REFILL_WR
    (DTLB, READ, ACCESS, 0x4e), // L1D_TLB_RD
    (DTLB, WRITE, ACCESS, 0x4f), // L1D_TLB_WR
    (DTLB, READ, MISS, 0x4c), // L1D_TLB_REFILL_RD
    (DTLB, WRITE, MISS, 0x4d), // L1D_TLB_REFILL_WR
    (NODE, READ, ACCESS, 0x60), // BUS_ACCESS_RD
    (NODE, WRITE, ACCESS, 0x61), // BUS_ACCESS_WR
];

/// The cache events a CPU model has besides the architectural ones (the
/// `extra_cache_map` of its `map_event`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheMap {
    /// `armv8_pmuv3_map_event`: none.
    Generic,
    /// `armv8_a53_map_event`.
    A53,
    /// `armv8_a57_map_event`.
    A57,
    /// `armv8_a73_map_event`.
    A73,
    /// `armv8_thunder_map_event`.
    Thunder,
    /// `armv8_vulcan_map_event`.
    Vulcan,
}

impl CacheMap {
    fn events(self) -> Option<&'static CacheEvents> {
        match self {
            Self::Generic => None,
            Self::A53 => Some(A53_CACHE_MAP),
            Self::A57 => Some(A57_CACHE_MAP),
            Self::A73 => Some(A73_CACHE_MAP),
            Self::Thunder => Some(THUNDER_CACHE_MAP),
            Self::Vulcan => Some(VULCAN_CACHE_MAP),
        }
    }
}

/// `armv8_pmu_of_device_ids`: a devicetree `compatible`, the name of the PMU it
/// registers and its cache events.
#[rustfmt::skip]
pub static OF_DEVICE_IDS: [(&str, &str, CacheMap); 45] = [
    ("arm,armv8-pmuv3", "armv8_pmuv3", CacheMap::Generic),
    ("arm,c1-nano-pmu", "armv8_c1_nano", CacheMap::Generic),
    ("arm,c1-premium-pmu", "armv8_c1_premium", CacheMap::Generic),
    ("arm,c1-pro-pmu", "armv8_c1_pro", CacheMap::Generic),
    ("arm,c1-ultra-pmu", "armv8_c1_ultra", CacheMap::Generic),
    ("arm,cortex-a34-pmu", "armv8_cortex_a34", CacheMap::Generic),
    ("arm,cortex-a35-pmu", "armv8_cortex_a35", CacheMap::A53),
    ("arm,cortex-a53-pmu", "armv8_cortex_a53", CacheMap::A53),
    ("arm,cortex-a55-pmu", "armv8_cortex_a55", CacheMap::Generic),
    ("arm,cortex-a57-pmu", "armv8_cortex_a57", CacheMap::A57),
    ("arm,cortex-a65-pmu", "armv8_cortex_a65", CacheMap::Generic),
    ("arm,cortex-a72-pmu", "armv8_cortex_a72", CacheMap::A57),
    ("arm,cortex-a73-pmu", "armv8_cortex_a73", CacheMap::A73),
    ("arm,cortex-a75-pmu", "armv8_cortex_a75", CacheMap::Generic),
    ("arm,cortex-a76-pmu", "armv8_cortex_a76", CacheMap::Generic),
    ("arm,cortex-a77-pmu", "armv8_cortex_a77", CacheMap::Generic),
    ("arm,cortex-a78-pmu", "armv8_cortex_a78", CacheMap::Generic),
    ("arm,cortex-a320-pmu", "armv9_cortex_a320", CacheMap::Generic),
    ("arm,cortex-a510-pmu", "armv9_cortex_a510", CacheMap::Generic),
    ("arm,cortex-a520-pmu", "armv9_cortex_a520", CacheMap::Generic),
    ("arm,cortex-a520ae-pmu", "armv9_cortex_a520ae", CacheMap::Generic),
    ("arm,cortex-a710-pmu", "armv9_cortex_a710", CacheMap::Generic),
    ("arm,cortex-a715-pmu", "armv9_cortex_a715", CacheMap::Generic),
    ("arm,cortex-a720-pmu", "armv9_cortex_a720", CacheMap::Generic),
    ("arm,cortex-a720ae-pmu", "armv9_cortex_a720ae", CacheMap::Generic),
    ("arm,cortex-a725-pmu", "armv9_cortex_a725", CacheMap::Generic),
    ("arm,cortex-x1-pmu", "armv8_cortex_x1", CacheMap::Generic),
    ("arm,cortex-x2-pmu", "armv9_cortex_x2", CacheMap::Generic),
    ("arm,cortex-x3-pmu", "armv9_cortex_x3", CacheMap::Generic),
    ("arm,cortex-x4-pmu", "armv9_cortex_x4", CacheMap::Generic),
    ("arm,cortex-x925-pmu", "armv9_cortex_x925", CacheMap::Generic),
    ("arm,neoverse-e1-pmu", "armv8_neoverse_e1", CacheMap::Generic),
    ("arm,neoverse-n1-pmu", "armv8_neoverse_n1", CacheMap::Generic),
    ("arm,neoverse-n2-pmu", "armv9_neoverse_n2", CacheMap::Generic),
    ("arm,neoverse-n3-pmu", "armv9_neoverse_n3", CacheMap::Generic),
    ("arm,neoverse-v1-pmu", "armv8_neoverse_v1", CacheMap::Generic),
    ("arm,neoverse-v2-pmu", "armv8_neoverse_v2", CacheMap::Generic),
    ("arm,neoverse-v3-pmu", "armv8_neoverse_v3", CacheMap::Generic),
    ("arm,neoverse-v3ae-pmu", "armv8_neoverse_v3ae", CacheMap::Generic),
    ("arm,rainier-pmu", "armv8_rainier", CacheMap::Generic),
    ("cavium,thunder-pmu", "armv8_cavium_thunder", CacheMap::Thunder),
    ("brcm,vulcan-pmu", "armv8_brcm_vulcan", CacheMap::Vulcan),
    ("nvidia,carmel-pmu", "armv8_nvidia_carmel", CacheMap::Generic),
    ("nvidia,denver-pmu", "armv8_nvidia_denver", CacheMap::Generic),
    ("samsung,mongoose-pmu", "armv8_samsung_mongoose", CacheMap::Generic),
];

/// The name `arm_pmu_acpi_probe` numbers its PMUs from, and the one of
/// `arm,armv8-pmuv3`.
pub const GENERIC_NAME: &str = "armv8_pmuv3";

/// `armv8_pmuv3_event_attrs`: the `events` directory of the PMU, of which a
/// PMU shows what it counts ([`PmuCaps::event_visible`]).
#[rustfmt::skip]
pub static EVENT_ATTRS: [(&str, u16); 88] = [
    ("l1i_cache_refill", 0x0001),
    ("l1i_tlb_refill", 0x0002),
    ("l1d_cache_refill", 0x0003),
    ("l1d_cache", 0x0004),
    ("l1d_tlb_refill", 0x0005),
    ("ld_retired", 0x0006),
    ("st_retired", 0x0007),
    ("inst_retired", 0x0008),
    ("exc_taken", 0x0009),
    ("exc_return", 0x000a),
    ("cid_write_retired", 0x000b),
    ("pc_write_retired", 0x000c),
    ("br_immed_retired", 0x000d),
    ("br_return_retired", 0x000e),
    ("unaligned_ldst_retired", 0x000f),
    ("br_mis_pred", 0x0010),
    ("cpu_cycles", 0x0011),
    ("br_pred", 0x0012),
    ("mem_access", 0x0013),
    ("l1i_cache", 0x0014),
    ("l1d_cache_wb", 0x0015),
    ("l2d_cache", 0x0016),
    ("l2d_cache_refill", 0x0017),
    ("l2d_cache_wb", 0x0018),
    ("bus_access", 0x0019),
    ("memory_error", 0x001a),
    ("inst_spec", 0x001b),
    ("ttbr_write_retired", 0x001c),
    ("bus_cycles", 0x001d),
    ("l1d_cache_allocate", 0x001f),
    ("l2d_cache_allocate", 0x0020),
    ("br_retired", 0x0021),
    ("br_mis_pred_retired", 0x0022),
    ("stall_frontend", 0x0023),
    ("stall_backend", 0x0024),
    ("l1d_tlb", 0x0025),
    ("l1i_tlb", 0x0026),
    ("l2i_cache", 0x0027),
    ("l2i_cache_refill", 0x0028),
    ("l3d_cache_allocate", 0x0029),
    ("l3d_cache_refill", 0x002a),
    ("l3d_cache", 0x002b),
    ("l3d_cache_wb", 0x002c),
    ("l2d_tlb_refill", 0x002d),
    ("l2i_tlb_refill", 0x002e),
    ("l2d_tlb", 0x002f),
    ("l2i_tlb", 0x0030),
    ("remote_access", 0x0031),
    ("ll_cache", 0x0032),
    ("ll_cache_miss", 0x0033),
    ("dtlb_walk", 0x0034),
    ("itlb_walk", 0x0035),
    ("ll_cache_rd", 0x0036),
    ("ll_cache_miss_rd", 0x0037),
    ("remote_access_rd", 0x0038),
    ("l1d_cache_lmiss_rd", 0x0039),
    ("op_retired", 0x003a),
    ("op_spec", 0x003b),
    ("stall", 0x003c),
    ("stall_slot_backend", 0x003d),
    ("stall_slot_frontend", 0x003e),
    ("stall_slot", 0x003f),
    ("sample_pop", 0x4000),
    ("sample_feed", 0x4001),
    ("sample_filtrate", 0x4002),
    ("sample_collision", 0x4003),
    ("cnt_cycles", 0x4004),
    ("stall_backend_mem", 0x4005),
    ("l1i_cache_lmiss", 0x4006),
    ("l2d_cache_lmiss_rd", 0x4009),
    ("l2i_cache_lmiss", 0x400a),
    ("l3d_cache_lmiss_rd", 0x400b),
    ("trb_wrap", 0x400c),
    ("trb_trig", 0x400e),
    ("trcextout0", 0x4010),
    ("trcextout1", 0x4011),
    ("trcextout2", 0x4012),
    ("trcextout3", 0x4013),
    ("cti_trigout4", 0x4018),
    ("cti_trigout5", 0x4019),
    ("cti_trigout6", 0x401a),
    ("cti_trigout7", 0x401b),
    ("ldst_align_lat", 0x4020),
    ("ld_align_lat", 0x4021),
    ("st_align_lat", 0x4022),
    ("mem_access_checked", 0x4024),
    ("mem_access_checked_rd", 0x4025),
    ("mem_access_checked_wr", 0x4026),
];

/// `armv8_pmuv3_format_attrs`.
pub static FORMAT_ATTRS: [(&str, &str); 6] = [
    ("event", "config:0-15\n"),
    ("long", "config1:0\n"),
    ("rdpmc", "config1:1\n"),
    ("threshold", "config1:5-16\n"),
    ("threshold_compare", "config1:3-4\n"),
    ("threshold_count", "config1:2\n"),
];

/// What the registers of a PMU say it can do (`struct arm_pmu`, filled in by
/// `__armv8pmu_probe_pmu`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PmuCaps {
    /// `ID_AA64DFR0_EL1.PMUVer`.
    pub pmuver: u8,
    /// `PMCR_EL0.N`: event counters, without the cycle counter.
    pub counters: u8,
    /// `pmceid_bitmap`: common events 0..0x40.
    pub pmceid: u64,
    /// `pmceid_ext_bitmap`: common events 0x4000..0x4040.
    pub pmceid_ext: u64,
    /// `PMMIR_EL1`, 0 before PMUv3p4.
    pub pmmir: u32,
    /// `avoid_pmccntr`: the cycle counter does not count what the CPU_CYCLES
    /// event does on this CPU.
    pub avoid_pmccntr: bool,
}

impl PmuCaps {
    /// The raw values of `PMCEID0_EL0` and `PMCEID1_EL0` as the two bitmaps.
    pub const fn split_pmceid(pmceid0: u64, pmceid1: u64) -> (u64, u64) {
        (
            (pmceid0 & 0xffff_ffff) | (pmceid1 << 32),
            (pmceid0 >> 32) | (pmceid1 & !0xffff_ffff),
        )
    }

    /// `armv8pmu_has_long_event`: the event counters are 64 bits wide
    /// (`is_pmuv3p5`).
    pub const fn has_long_event(&self) -> bool {
        self.pmuver >= 6
    }

    /// Whether `PMCEID` says that this PMU counts the common event.
    pub const fn counts(&self, event: u16) -> bool {
        event < MAX_COMMON_EVENTS && self.pmceid & (1u64 << event) != 0
    }

    /// `armv8pmu_event_attr_is_visible`.
    pub const fn event_visible(&self, event: u16) -> bool {
        if event >= EXT_COMMON_EVENT_BASE {
            let id = event - EXT_COMMON_EVENT_BASE;
            return id < MAX_COMMON_EVENTS && self.pmceid_ext & (1u64 << id) != 0;
        }
        self.counts(event)
    }

    /// `threshold_max`: the largest `PMEVTYPER.TH`, 0 without FEAT_PMUv3_TH.
    pub const fn threshold_max(&self) -> u32 {
        (1u32 << ((self.pmmir >> 20) & 0xf)) - 1
    }

    /// `slots_show`.
    pub const fn slots(&self) -> u32 {
        self.pmmir & 0xff
    }

    /// `bus_slots_show`.
    pub const fn bus_slots(&self) -> u32 {
        (self.pmmir >> 8) & 0xff
    }

    /// `bus_width_show`: "Encoded as Log2(number of bytes), plus one".
    pub const fn bus_width(&self) -> u32 {
        let width = (self.pmmir >> 16) & 0xf;
        if width > 2 && width < 13 {
            1u32 << (width - 1)
        } else {
            0
        }
    }
}

/// `ARMV8_PMU_CYCLE_IDX`: the counter number of `PMCCNTR_EL0`, and its bit in
/// the enable, interrupt and overflow registers. The numbers below it are the
/// event counters.
pub const CYCLE_IDX: u8 = 31;

impl PmuCaps {
    /// `cntr_mask`: the counters this PMU has.
    pub const fn counter_mask(&self) -> u64 {
        ((1u64 << self.counters) - 1) | (1u64 << CYCLE_IDX)
    }

    /// `armv8pmu_event_is_chained` for an event in a counter below
    /// [`CYCLE_IDX`]: "We must chain two programmable counters for 64 bit
    /// events, except when we have allocated the 64bit cycle counter (for CPU
    /// cycles event) or when user space counter access is enabled."
    pub const fn is_chained(&self, config: &EventConfig) -> bool {
        config.long && !config.user_read && !self.has_long_event()
    }

    /// `armv8pmu_get_event_idx`: take a counter for `config` out of what
    /// `used` leaves free, or `None` (`-EAGAIN`). A chained event takes the
    /// even counter below the one returned as well.
    ///
    /// The dedicated instruction counter of Armv9.4 is not used: retired
    /// instructions go to an event counter there too.
    pub fn get_event_idx(&self, used: &mut u64, config: &EventConfig) -> Option<u8> {
        // "Always prefer to place a cycle counter into the cycle counter."
        if config.can_use_pmccntr(self) {
            let cycle = 1u64 << CYCLE_IDX;
            if *used & cycle == 0 {
                *used |= cycle;
                return Some(CYCLE_IDX);
            }
            if config.long && config.user_read && !self.has_long_event() {
                return None;
            }
        }
        // "Chaining requires two consecutive event counters, where the lower
        // idx must be even."
        let (first, step, below) = if self.is_chained(config) {
            (1, 2, 1)
        } else {
            (0, 1, 0)
        };
        for idx in (first..self.counters).step_by(step) {
            let wanted = (1u64 << idx) | (1u64 << (idx - below));
            if *used & wanted == 0 {
                *used |= wanted;
                return Some(idx);
            }
        }
        None
    }
}

/// Which table `perf_event_attr::config` indexes (`armpmu_map_event`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventType {
    /// `PERF_TYPE_HARDWARE`.
    Hardware,
    /// `PERF_TYPE_HW_CACHE`.
    HwCache,
    /// `PERF_TYPE_RAW` or the PMU's own type.
    Raw,
}

/// What `armpmu_event_init` refuses an event with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapError {
    /// `-ENOENT`: this PMU does not count the event.
    NoEntry,
    /// `-EINVAL`.
    Invalid,
    /// `-EOPNOTSUPP`.
    Unsupported,
}

/// The parts of a `perf_event_attr` that decide the event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventAttr {
    pub ty: EventType,
    pub config: u64,
    pub config1: u64,
    pub exclude_user: bool,
    pub exclude_kernel: bool,
    pub exclude_hv: bool,
    pub exclude_host: bool,
    /// `PERF_ATTACH_TASK`: the event follows a task.
    pub task: bool,
}

impl EventAttr {
    /// `armv8pmu_event_is_64bit`: `config1:0`.
    const fn long(&self) -> bool {
        self.config1 & 1 != 0
    }

    /// `armv8pmu_event_want_user_access`: `config1:1`.
    const fn rdpmc(&self) -> bool {
        self.config1 & (1 << 1) != 0
    }

    /// `armv8pmu_event_get_threshold`: `config1:5-16`.
    const fn threshold(&self) -> u32 {
        ((self.config1 >> 5) & 0xfff) as u32
    }

    /// `armv8pmu_event_threshold_control`: `config1:3-4` above `config1:2`,
    /// which is the field as it stands.
    const fn threshold_control(&self) -> u64 {
        (self.config1 >> 2) & 0x7
    }
}

/// What a counter is programmed with for an event (`struct hw_perf_event`:
/// `config_base` and the `ARMPMU_EVT_*` flags).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EventConfig {
    /// `hwc->config_base`, the event type register.
    pub config_base: u64,
    /// `ARMPMU_EVT_64BIT`: the event overflows at 64 bits, not at 32.
    pub long: bool,
    /// `PERF_EVENT_FLAG_USER_READ_CNT`.
    pub user_read: bool,
    /// `kvm_pmu_counter_deferred`: an `exclude_host` event is counted by the
    /// hypervisor's switch code, which NARF has none of, so it never is.
    pub deferred: bool,
}

impl EventConfig {
    /// The event number.
    pub const fn event(&self) -> u16 {
        (self.config_base & EVTYPE_EVENT) as u16
    }

    /// Whether a threshold decides what the event counts.
    const fn has_threshold(&self) -> bool {
        (self.config_base >> EVTYPE_TH_SHIFT) & 0xfff != 0
    }

    /// `armv8pmu_can_use_pmccntr`. NARF records no branches, so
    /// `has_branch_stack` is always false.
    pub const fn can_use_pmccntr(&self, caps: &PmuCaps) -> bool {
        self.event() == CPU_CYCLES && !self.has_threshold() && !caps.avoid_pmccntr
    }
}

/// `armpmu_map_cache_event`.
fn map_cache_event(map: Option<&CacheEvents>, config: u64) -> Result<u16, MapError> {
    let field = |shift: u32| (config >> shift) as u8;
    let (cache, op, result) = (field(0), field(8), field(16));
    if cache >= CACHE_MAX || op >= OP_MAX || result >= RESULT_MAX {
        return Err(MapError::Invalid);
    }
    map.and_then(|map| {
        map.iter()
            .find(|entry| (entry.0, entry.1, entry.2) == (cache, op, result))
    })
    .map(|entry| entry.3)
    .ok_or(MapError::NoEntry)
}

/// `armpmu_map_hw_event`.
fn map_hw_event(map: Option<&[Option<u16>; 10]>, config: u64) -> Result<u16, MapError> {
    if config >= PERF_MAP.len() as u64 {
        return Err(MapError::Invalid);
    }
    map.and_then(|map| map[config as usize])
        .ok_or(MapError::NoEntry)
}

/// `armpmu_map_event`.
fn armpmu_map_event(
    attr: &EventAttr,
    events: Option<&[Option<u16>; 10]>,
    cache: Option<&CacheEvents>,
) -> Result<u16, MapError> {
    match attr.ty {
        EventType::Hardware => map_hw_event(events, attr.config),
        EventType::HwCache => map_cache_event(cache, attr.config),
        EventType::Raw => Ok((attr.config & EVTYPE_EVENT) as u16),
    }
}

/// `__armv8_pmuv3_map_event`: the event a PMU counts for `attr`.
pub fn map_event(caps: &PmuCaps, extra: CacheMap, attr: &EventAttr) -> Result<u16, MapError> {
    // __armv8_pmuv3_map_event_id.
    let id = if attr.ty == EventType::Hardware && attr.config == HW_BRANCH_INSTRUCTIONS {
        [BR_RETIRED, PC_WRITE_RETIRED]
            .into_iter()
            .find(|&event| caps.counts(event))
            .ok_or(MapError::NoEntry)
    } else {
        armpmu_map_event(attr, Some(&PERF_MAP), Some(PMUV3_CACHE_MAP))
    };
    // "CHAIN events only work when paired with an adjacent counter, and it
    // never makes sense for a user to open one in isolation".
    if id == Ok(CHAIN) {
        return Err(MapError::Invalid);
    }
    // "User events must be allocated into a single counter, and so must not
    // be chained. Most 64-bit events require long counter support, but 64-bit
    // CPU_CYCLES events can be placed into the dedicated cycle counter when
    // this is free."
    if attr.rdpmc() {
        if !attr.task {
            return Err(MapError::Invalid);
        }
        if attr.long() && (id != Ok(CPU_CYCLES) || caps.avoid_pmccntr) && !caps.has_long_event() {
            return Err(MapError::Unsupported);
        }
    }
    // "Only expose micro/arch events supported by this PMU".
    match id {
        Ok(event) if event != 0 && caps.counts(event) => Ok(event),
        _ => armpmu_map_event(attr, None, extra.events()),
    }
}

/// `__hw_perf_event_init` up to `validate_group`: what a counter is programmed
/// with for `attr`. The kernel runs at EL1 (`!is_kernel_in_hyp_mode()`).
pub fn event_config(
    caps: &PmuCaps,
    extra: CacheMap,
    attr: &EventAttr,
) -> Result<EventConfig, MapError> {
    let event = map_event(caps, extra, attr)?;
    // armv8pmu_set_event_filter.
    let mut config_base = u64::from(event);
    if !attr.exclude_hv && !attr.exclude_host {
        config_base |= INCLUDE_EL2;
    }
    if attr.exclude_kernel {
        config_base |= EXCLUDE_EL1;
    }
    if attr.exclude_user {
        config_base |= EXCLUDE_EL0;
    }
    let threshold = attr.threshold();
    if threshold > caps.threshold_max() {
        return Err(MapError::Invalid);
    }
    if threshold != 0 {
        config_base |= u64::from(threshold) << EVTYPE_TH_SHIFT;
        config_base |= attr.threshold_control() << EVTYPE_TC_SHIFT;
    }
    Ok(EventConfig {
        config_base,
        long: attr.long(),
        user_read: attr.rdpmc(),
        deferred: attr.exclude_host,
    })
}
