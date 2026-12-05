// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Daniel Hodges
// Related Linux source (v7.4-rc5): arch/x86/kernel/cpu/resctrl/core.c.
//   https://github.com/torvalds/linux/blob/v7.4-rc5/arch/x86/kernel/cpu/resctrl/core.c

//! Intel RDT — CAT / CMT / MBM / MBA.
//!
//! Spec: `arch/specification/cpu-telemetry-qos.md` §1.

#![cfg(target_arch = "x86_64")]
#![allow(dead_code)]

use crate::x86_64::cpuid::cpuid;
use crate::x86_64::msr::{rdmsr, wrmsr};
use crate::x86_64::msr::{rdmsr_or_gp, wrmsr_or_gp, MsrFault};
use crate::x86_64::probe::nested_register_access;

pub const MSR_QM_EVTSEL: u32 = 0xC8D;
pub const MSR_QM_CTR: u32 = 0xC8E;
pub const MSR_PQR_ASSOC: u32 = 0xC8F;
pub const MSR_L3_QOS_BASE: u32 = 0xC90;
pub const MSR_L2_QOS_BASE: u32 = 0xD10;
pub const MSR_MBA_BASE: u32 = 0xD50;

pub const EVT_L3_OCCUPANCY: u32 = 0x01;
pub const EVT_TOTAL_MEM_BW: u32 = 0x02;
pub const EVT_LOCAL_MEM_BW: u32 = 0x03;

/// Architectural capabilities of the current CPU's unified L3 allocation
/// resource. Linux uses per-CPU mask registers on AMD, even for one shared LLC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct L3Allocation {
    pub cbm: u32,
    pub shareable: u32,
    pub classes: u16,
    pub sparse: bool,
    pub per_cpu: bool,
}

impl L3Allocation {
    pub fn valid_mask(self, mask: u32) -> bool {
        if mask & !self.cbm != 0 || mask == 0 && !self.per_cpu {
            return false;
        }
        let consecutive = mask.checked_shr(mask.trailing_zeros()).unwrap_or(0);
        self.sparse || consecutive & consecutive.wrapping_add(1) == 0
    }
}

pub fn l3_allocation() -> Option<L3Allocation> {
    nested_register_access(l3_allocation_inner)
}

fn l3_allocation_inner() -> Option<L3Allocation> {
    if !caps().l3_cat {
        return None;
    }
    // SAFETY: CPUID.0 is architectural and caps() established leaf 0x10.
    let (_, b, c, d) = unsafe { cpuid(0, 0) };
    let vendor = [b.to_le_bytes(), d.to_le_bytes(), c.to_le_bytes()];
    let per_cpu = vendor == [*b"Auth", *b"enti", *b"cAMD"];
    if !per_cpu && vendor != [*b"Genu", *b"ineI", *b"ntel"] {
        return None;
    }
    // SAFETY: resource bit 1 was checked by caps().
    let (a, shareable, features, d) = unsafe { cpuid(0x10, 1) };
    if features & (1 << 2) != 0 && rdmsr_or_gp(0xc81).ok()? & 1 != 0 {
        return None; // An existing code/data partition owns these registers.
    }
    let cbm = u32::MAX >> (31 - (a & 31));
    let mut classes = (d & 0xffff) + 1;
    for (_, maximum) in peer_resources(per_cpu)?.into_iter().flatten() {
        classes = classes.min(maximum.saturating_add(1));
    }
    if !(2..=MSR_L2_QOS_BASE - MSR_L3_QOS_BASE).contains(&classes) {
        return None;
    }
    Some(L3Allocation {
        cbm,
        shareable: shareable & cbm,
        classes: classes as u16,
        sparse: per_cpu || features & (1 << 3) != 0,
        per_cpu,
    })
}

/// PQR_ASSOC selects one common class for every allocation resource.
/// Other resource profiles must match class zero to use a class for L3 alone.
fn peer_resources(amd: bool) -> Option<[Option<(u32, u32)>; 3]> {
    // SAFETY: reached only with the RDT allocation leaf available.
    let resources = unsafe { cpuid(0x10, 0).1 };
    let mut peers = [None; 3];
    if resources & (1 << 2) != 0 {
        // SAFETY: L2 CAT is advertised.
        let (_, _, features, d) = unsafe { cpuid(0x10, 2) };
        if features & (1 << 2) != 0 && rdmsr_or_gp(0xc82).ok()? & 1 != 0 {
            return None;
        }
        peers[0] = Some((MSR_L2_QOS_BASE, d & 0xffff));
    }
    if amd {
        // SAFETY: extended leaf 0 is the discovery interface.
        let max = unsafe { cpuid(0x8000_0000, 0).0 };
        // SAFETY: each leaf is gated by max; subleaves by the matching feature.
        if max >= 0x8000_0008 && unsafe { cpuid(0x8000_0008, 0).1 } & (1 << 6) != 0 {
            if max < 0x8000_0020 {
                return None;
            }
            // SAFETY: AMD MBA is available at extended leaf 0x20.
            peers[1] = Some((0xc000_0200, unsafe { cpuid(0x8000_0020, 1).3 }));
        }
        // SAFETY: the maximum extended leaf bounds this read.
        if max >= 0x8000_0020 && unsafe { cpuid(0x8000_0020, 0).1 } & (1 << 2) != 0 {
            // SAFETY: slow MBA was just enumerated.
            peers[2] = Some((0xc000_0280, unsafe { cpuid(0x8000_0020, 2).3 }));
        }
    } else if resources & (1 << 3) != 0 {
        // SAFETY: Intel MBA was enumerated.
        peers[1] = Some((MSR_MBA_BASE, unsafe { cpuid(0x10, 3).3 } & 0xffff));
    }
    Some(peers)
}

pub fn l3_class_available(class: u16) -> bool {
    nested_register_access(|| l3_class_available_inner(class))
}

fn l3_class_available_inner(class: u16) -> bool {
    let Some(caps) = l3_allocation_inner() else {
        return false;
    };
    if class >= caps.classes {
        return false;
    }
    let Some(peers) = peer_resources(caps.per_cpu) else {
        return false;
    };
    peers.into_iter().flatten().all(|(base, _)| {
        let Ok(root) = rdmsr_or_gp(base) else {
            return false;
        };
        rdmsr_or_gp(base + u32::from(class)) == Ok(root)
    })
}

fn associate_value(previous: u64, class: u16) -> u64 {
    (previous & u64::from(u32::MAX)) | (u64::from(class) << 32)
}

fn smoke_l3_masks_and_rmid() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let intel = L3Allocation {
        cbm: 0xff,
        shareable: 0,
        classes: 4,
        sparse: false,
        per_cpu: false,
    };
    let amd = L3Allocation {
        per_cpu: true,
        sparse: true,
        ..intel
    };
    if !intel.valid_mask(0x3c)
        || intel.valid_mask(0x14)
        || intel.valid_mask(0)
        || !amd.valid_mask(0x14)
        || !amd.valid_mask(0)
        || amd.valid_mask(0x100)
        || associate_value(0x54_89abcdef, 2) != 0x2_89abcdef
    {
        return TestResult::Fail("L3 mask validation or PQR_ASSOC monitoring bits");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("arch/rdt", smoke_l3_masks_and_rmid);

/// Change only PQR_ASSOC.CLOSID, preserving the complete monitoring half.
/// The caller serializes same-CPU updates with interrupts masked.
pub fn set_allocation_class(class: u16) -> Result<bool, MsrFault> {
    nested_register_access(|| set_class_inner(class))
}

fn set_class_inner(class: u16) -> Result<bool, MsrFault> {
    let old = rdmsr_or_gp(MSR_PQR_ASSOC)?;
    let next = associate_value(old, class);
    if old != next {
        wrmsr_or_gp(MSR_PQR_ASSOC, next)?;
        return Ok(rdmsr_or_gp(MSR_PQR_ASSOC)? == next);
    }
    Ok(true)
}

pub fn current_allocation_class() -> Result<u32, MsrFault> {
    nested_register_access(|| rdmsr_or_gp(MSR_PQR_ASSOC).map(|v| (v >> 32) as u32))
}

pub fn allocation_mask(class: u16) -> Option<u32> {
    let reg = MSR_L3_QOS_BASE + u32::from(class);
    if reg >= MSR_L2_QOS_BASE {
        return None;
    }
    nested_register_access(|| u32::try_from(rdmsr_or_gp(reg).ok()?).ok())
}

pub fn program_allocation_mask(class: u16, mask: u32) -> bool {
    let reg = MSR_L3_QOS_BASE + u32::from(class);
    if reg >= MSR_L2_QOS_BASE {
        return false;
    }
    nested_register_access(|| {
        wrmsr_or_gp(reg, u64::from(mask)).is_ok() && rdmsr_or_gp(reg) == Ok(u64::from(mask))
    })
}

#[derive(Copy, Clone, Debug, Default)]
pub struct RdtCaps {
    pub monitoring: bool,
    pub allocation: bool,
    pub l3_monitoring: bool,
    pub l3_cat: bool,
    pub l2_cat: bool,
    pub mba: bool,
    pub max_rmid: u32,
    pub max_closid: u32,
}

pub fn caps() -> RdtCaps {
    let mut c = RdtCaps::default();
    // SAFETY: leaf 0 always defined.
    let max = unsafe { cpuid(0, 0).0 };
    if max < 7 {
        return c;
    }
    // SAFETY: leaf 7 valid.
    let (_, ebx, _, _) = unsafe { cpuid(7, 0) };
    c.monitoring = ebx & (1 << 12) != 0;
    c.allocation = ebx & (1 << 15) != 0;

    if c.monitoring && max >= 0x0F {
        // SAFETY: gated.
        let (_, ebx, _, edx) = unsafe { cpuid(0x0F, 0) };
        if edx & (1 << 1) != 0 {
            c.l3_monitoring = true;
            c.max_rmid = ebx;
        }
    }
    if c.allocation && max >= 0x10 {
        // SAFETY: gated.
        let (_, ebx, _, _) = unsafe { cpuid(0x10, 0) };
        c.l3_cat = ebx & (1 << 1) != 0;
        c.l2_cat = ebx & (1 << 2) != 0;
        c.mba = ebx & (1 << 3) != 0;
        if c.l3_cat {
            // SAFETY: gated.
            let (_, _, _, edx) = unsafe { cpuid(0x10, 1) };
            c.max_closid = edx & 0xFFFF;
        }
    }
    c
}

/// Bind the current CPU to `(rmid, closid)`.
///
/// # Safety
/// CPL = 0; RDT supported.
pub unsafe fn assoc(rmid: u16, closid: u16) {
    let v = (rmid as u64) | ((closid as u64) << 32);
    // SAFETY: caller-asserted.
    unsafe {
        wrmsr(MSR_PQR_ASSOC, v);
    }
}

/// Read a monitoring event for `rmid`. Returns the
/// `IA32_QM_CTR` value (bit 63 clear if unavailable, else event
/// count).
///
/// # Safety
/// CPL = 0; RDT-M supported.
pub unsafe fn read_event(rmid: u16, evt_id: u32) -> u64 {
    let sel = (evt_id as u64) | ((rmid as u64) << 32);
    // SAFETY: caller-asserted.
    unsafe {
        wrmsr(MSR_QM_EVTSEL, sel);
    }
    // SAFETY: caller-asserted.
    unsafe { rdmsr(MSR_QM_CTR) }
}

/// Program the CAT mask for a CLOSID on L3.
///
/// # Safety
/// CPL = 0; L3-CAT supported.
pub unsafe fn write_l3_mask(closid: u16, mask: u64) {
    // SAFETY: caller-asserted.
    unsafe {
        wrmsr(MSR_L3_QOS_BASE + closid as u32, mask);
    }
}

/// Same for L2.
///
/// # Safety
/// CPL = 0; L2-CAT supported.
pub unsafe fn write_l2_mask(closid: u16, mask: u64) {
    // SAFETY: caller-asserted.
    unsafe {
        wrmsr(MSR_L2_QOS_BASE + closid as u32, mask);
    }
}

/// Write MBA throttle as a percentage (0..=100). Higher = more
/// throttle. Hardware quantises to its supported step size.
///
/// # Safety
/// CPL = 0; MBA supported.
pub unsafe fn write_mba_throttle(closid: u16, throttle_pct: u16) {
    // SAFETY: caller-asserted.
    unsafe {
        wrmsr(MSR_MBA_BASE + closid as u32, throttle_pct as u64);
    }
}
