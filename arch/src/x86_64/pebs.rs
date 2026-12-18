// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! PEBS — Precise Event-Based Sampling.
//!
//! Spec: `arch/specification/security-hardening.md` §2.
//!
//! PEBS streams per-event records (GPR snapshot + EIP + counts)
//! into an OS-supplied buffer described by the `IA32_DS_AREA`
//! Debug-Store save area. NARF v0.1 wires the install + enable
//! surface; consumers (the perf-event recorder) build the
//! `DebugStoreSaveArea` + the PEBS ring + interrupt-on-threshold
//! glue.

#![cfg(target_arch = "x86_64")]
#![allow(dead_code)]

use crate::x86_64::cpuid::cpuid;
use crate::x86_64::msr::{rdmsr, wrmsr_or_gp};

pub const MSR_IA32_DS_AREA: u32 = 0x600;
pub const MSR_PEBS_ENABLE: u32 = 0x3F1;
pub const MSR_PEBS_DATA_CFG: u32 = 0x3F7;
pub const MSR_IA32_MISC_ENABLE: u32 = 0x1A0;
const MISC_ENABLE_PEBS_UNAVAIL: u64 = 1 << 12;

/// `true` iff PEBS is plausibly available — PMU advertised at
/// version >= 1 AND `IA32_MISC_ENABLE.PEBS_UNAVAILABLE` is clear.
pub fn supported() -> bool {
    // SAFETY: leaf 0 always defined.
    let max = unsafe { cpuid(0, 0).0 };
    if max < 0x0A {
        return false;
    }
    // SAFETY: leaf 0xA valid.
    let (eax, _, _, _) = unsafe { cpuid(0x0A, 0) };
    if eax & 0xFF == 0 {
        return false;
    }
    // SAFETY: caller is in CPL=0; MSR architectural since P4.
    let me = unsafe { rdmsr(MSR_IA32_MISC_ENABLE) };
    me & MISC_ENABLE_PEBS_UNAVAIL == 0
}

/// PEBS buffer descriptor — the part of the DS save area the
/// caller cares about.
#[derive(Copy, Clone, Debug)]
pub struct PebsBuffer {
    pub base: u64,
    pub capacity_records: u32,
    pub record_size: u32,
    pub interrupt_threshold: u64,
}

impl PebsBuffer {
    /// Convenience builder for a basic Skylake-style 192-byte
    /// record buffer. `n_records` records placed contiguously
    /// starting at `base`; PMI fires when the index reaches
    /// 75% capacity.
    pub fn skylake_basic(base: u64, n_records: u32) -> Self {
        let record_size = 192;
        let capacity = base + (n_records as u64 * record_size as u64);
        let pmi_at = base + ((n_records as u64 * 3 / 4) * record_size as u64);
        let _ = capacity;
        Self {
            base,
            capacity_records: n_records,
            record_size,
            interrupt_threshold: pmi_at,
        }
    }
}

/// Install the DS save area at `ds_area_phys`. The caller has
/// pre-populated the 80-byte save area with the BTS + PEBS
/// pointers (NARF leaves BTS unused; pebs_buffer_base /
/// pebs_index / pebs_absolute_max / pebs_interrupt_threshold
/// must be set per `pebs`).
///
/// # Safety
/// CPL = 0; the DS save area is identity-mapped + persistent.
pub unsafe fn install_ds(ds_area_phys: u64, pebs: PebsBuffer) {
    // PEBS is Intel-only; AMD doesn't have `MSR_IA32_DS_AREA` and
    // the write would `#GP`. Gate on the supported() probe.
    if !supported() {
        return;
    }
    // Populate the PEBS portion of the DS save area (offsets
    // 0x20..0x40 per SDM §19.6.1.1).
    // SAFETY: caller-asserted DS area mapping.
    unsafe {
        core::ptr::write_volatile(
            narf_lib::directmap::pv_ptr::<u64>(ds_area_phys + 0x20),
            pebs.base,
        );
        core::ptr::write_volatile(
            narf_lib::directmap::pv_ptr::<u64>(ds_area_phys + 0x28),
            pebs.base,
        );
        core::ptr::write_volatile(
            narf_lib::directmap::pv_ptr::<u64>(ds_area_phys + 0x30),
            pebs.base + (pebs.capacity_records as u64 * pebs.record_size as u64),
        );
        core::ptr::write_volatile(
            narf_lib::directmap::pv_ptr::<u64>(ds_area_phys + 0x38),
            pebs.interrupt_threshold,
        );
    }
    // wrmsr_or_gp: defense-in-depth for the case where CPUID
    // reports DS save area present but the hypervisor masked it.
    let _ = wrmsr_or_gp(MSR_IA32_DS_AREA, ds_area_phys);
}

/// Enable PEBS for the counters in `general_mask` (bit i = PMC i).
///
/// # Safety
/// CPL = 0; `install_ds` was called; PEBS supported.
pub unsafe fn enable(general_mask: u32) {
    if !supported() {
        return;
    }
    let _ = wrmsr_or_gp(MSR_PEBS_ENABLE, general_mask as u64);
}

/// Disable PEBS on every counter.
///
/// # Safety
/// CPL = 0.
pub unsafe fn disable() {
    if !supported() {
        return;
    }
    let _ = wrmsr_or_gp(MSR_PEBS_ENABLE, 0);
}

/// Current write index of the PEBS buffer (for diagnostics —
/// reads `pebs_index` from the DS save area at `ds_area_phys`).
///
/// # Safety
/// `ds_area_phys` is a previously-installed DS save area.
pub unsafe fn current_index(ds_area_phys: u64) -> u64 {
    // SAFETY: caller-asserted.
    unsafe {
        core::ptr::read_volatile(
            narf_lib::directmap::pv_ptr::<u64>(ds_area_phys + 0x28).cast_const(),
        )
    }
}

/// PEBS precise-sampling record decode (#4101; Intel SDM Vol.3
/// §18.10 PEBS + Linux `intel_pmu_pebs_event` / precise_ip rules):
/// `precise_ip` levels 1..=3 promise increasing skid guarantees;
/// level 0 is ordinary sampling. A PEBS record's format is selected
/// by IA32_PEBS_ENABLE / format bits, and the data-source encoding
/// (mem-loads) must be decoded, not fabricated. Hardware validation
/// gates any working claim; this is the decode/validation core.
pub const PEBS_FORMAT_BASIC: u64 = 0;
pub const PEBS_FORMAT_MEMINFO: u64 = 1;
pub const PEBS_FORMAT_MEMINFO_TSC: u64 = 2;
pub const PEBS_FORMAT_FULL: u64 = 3;

/// Record size in quadwords per PEBS format (basic architectural
/// record through the full architectural-state record).
pub const fn pebs_record_quadwords(format: u64) -> Option<usize> {
    match format {
        PEBS_FORMAT_BASIC => Some(18),
        PEBS_FORMAT_MEMINFO => Some(22),
        PEBS_FORMAT_MEMINFO_TSC => Some(23),
        PEBS_FORMAT_FULL => Some(38),
        _ => None,
    }
}

/// precise_ip admission: levels above the PMU's max_precise are
/// refused `-EOPNOTSUPP` (Linux `x86_pmu_max_precise`), and precise
/// sampling requires a PEBS-capable event (mem-loads / cycles with
/// PEBS support), not any event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreciseIpVerdict {
    Admit,
    RefuseAboveMax,
    RefuseEventNotPreciseCapable,
    RefuseNoPebsHardware,
}

pub fn precise_ip_verdict(
    precise_ip: u8,
    max_precise: u8,
    event_precise_capable: bool,
    pebs_present: bool,
) -> PreciseIpVerdict {
    if precise_ip == 0 {
        return PreciseIpVerdict::Admit;
    }
    if !pebs_present {
        return PreciseIpVerdict::RefuseNoPebsHardware;
    }
    if precise_ip > max_precise {
        return PreciseIpVerdict::RefuseAboveMax;
    }
    if !event_precise_capable {
        return PreciseIpVerdict::RefuseEventNotPreciseCapable;
    }
    PreciseIpVerdict::Admit
}

/// Data-source decode for mem-loads PEBS (PERF_MEM_* encoding,
/// perf_event.h): level (L1/L2/L3/remote), snoop, lock, TLB.
pub const PERF_MEM_LVL_NA: u64 = 0x01;
pub const PERF_MEM_LVL_HIT: u64 = 0x02;
pub const PERF_MEM_LVL_MISS: u64 = 0x04;
pub const PERF_MEM_LVL_L1: u64 = 0x08;
pub const PERF_MEM_LVL_LFB: u64 = 0x10;
pub const PERF_MEM_LVL_L2: u64 = 0x20;
pub const PERF_MEM_LVL_L3: u64 = 0x40;
pub const PERF_MEM_LVL_LOC_RAM: u64 = 0x80;
pub const PERF_MEM_LVL_REM_RAM1: u64 = 0x100;
pub const PERF_MEM_LVL_REM_RAM2: u64 = 0x200;
pub const PERF_MEM_LVL_REM_CCE1: u64 = 0x400;
pub const PERF_MEM_LVL_REM_CCE2: u64 = 0x800;
pub const PERF_MEM_LVL_IO: u64 = 0x1000;
pub const PERF_MEM_LVL_UNC: u64 = 0x2000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemLevel {
    NotAvailable,
    L1,
    Lfb,
    L2,
    L3,
    LocalRam,
    RemoteRam,
    Io,
    Uncached,
    Unknown,
}

pub fn perf_mem_level(data_src: u64) -> MemLevel {
    let lvl = data_src & 0x3FFF;
    if lvl & PERF_MEM_LVL_NA != 0 {
        MemLevel::NotAvailable
    } else if lvl & PERF_MEM_LVL_L1 != 0 {
        MemLevel::L1
    } else if lvl & PERF_MEM_LVL_LFB != 0 {
        MemLevel::Lfb
    } else if lvl & PERF_MEM_LVL_L2 != 0 {
        MemLevel::L2
    } else if lvl & PERF_MEM_LVL_L3 != 0 {
        MemLevel::L3
    } else if lvl & PERF_MEM_LVL_LOC_RAM != 0 {
        MemLevel::LocalRam
    } else if lvl & (PERF_MEM_LVL_REM_RAM1 | PERF_MEM_LVL_REM_RAM2) != 0 {
        MemLevel::RemoteRam
    } else if lvl & PERF_MEM_LVL_IO != 0 {
        MemLevel::Io
    } else if lvl & PERF_MEM_LVL_UNC != 0 {
        MemLevel::Uncached
    } else {
        MemLevel::Unknown
    }
}

pub const fn perf_mem_hit(data_src: u64) -> bool {
    data_src & PERF_MEM_LVL_HIT != 0
}

pub const fn perf_mem_miss(data_src: u64) -> bool {
    data_src & PERF_MEM_LVL_MISS != 0
}

/// DS buffer sizing: PEBS buffer must hold whole records; a buffer
/// smaller than one record, or not a multiple of the record size,
/// would split records across the wrap. Linux sizes the AUX/PEBS
/// buffer in pages and refuses non-power-of-two page counts.
pub fn pebs_buffer_records(buffer_bytes: usize, format: u64) -> Option<usize> {
    let record = pebs_record_quadwords(format)? * 8;
    if buffer_bytes < record || !buffer_bytes.is_power_of_two() {
        return None;
    }
    Some(buffer_bytes / record)
}

#[cfg(test)]
mod wave3_perf_pebs_tests {
    use super::*;

    #[test]
    fn record_sizes() {
        assert_eq!(pebs_record_quadwords(PEBS_FORMAT_BASIC), Some(18));
        assert_eq!(pebs_record_quadwords(PEBS_FORMAT_FULL), Some(38));
        assert_eq!(pebs_record_quadwords(9), None);
    }

    #[test]
    fn precise_ip_matrix() {
        assert_eq!(
            precise_ip_verdict(0, 0, false, false),
            PreciseIpVerdict::Admit
        );
        assert_eq!(
            precise_ip_verdict(2, 3, true, true),
            PreciseIpVerdict::Admit
        );
        assert_eq!(
            precise_ip_verdict(3, 2, true, true),
            PreciseIpVerdict::RefuseAboveMax
        );
        assert_eq!(
            precise_ip_verdict(1, 3, false, true),
            PreciseIpVerdict::RefuseEventNotPreciseCapable
        );
        assert_eq!(
            precise_ip_verdict(1, 3, true, false),
            PreciseIpVerdict::RefuseNoPebsHardware
        );
    }

    #[test]
    fn data_source_decode() {
        assert_eq!(
            perf_mem_level(PERF_MEM_LVL_L3 | PERF_MEM_LVL_HIT),
            MemLevel::L3
        );
        assert!(perf_mem_hit(PERF_MEM_LVL_HIT));
        assert!(perf_mem_miss(PERF_MEM_LVL_MISS));
        assert_eq!(perf_mem_level(PERF_MEM_LVL_NA), MemLevel::NotAvailable);
        assert_eq!(perf_mem_level(0), MemLevel::Unknown);
    }

    #[test]
    fn buffer_sizing() {
        assert_eq!(
            pebs_buffer_records(4096, PEBS_FORMAT_BASIC),
            Some(4096 / 144)
        );
        assert_eq!(pebs_buffer_records(100, PEBS_FORMAT_BASIC), None);
        assert_eq!(pebs_buffer_records(3000, PEBS_FORMAT_BASIC), None);
    }
}
