// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! aarch64 cache geometry from CTR_EL0.
//!
//! Spec: `arch/specification/cpu-info-errata.md` §5.2.

#![cfg(target_arch = "aarch64")]
#![allow(dead_code)]

use core::arch::asm;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

#[derive(Copy, Clone, Debug, Default)]
pub struct AarchCacheCaps {
    pub iline_bytes: u16,
    pub dline_bytes: u16,
    pub cwg_bytes: u16,
}

fn read_ctr_el0() -> u64 {
    let v: u64;
    // SAFETY: CTR_EL0 readable at EL1 / EL0 (subject to SCTLR.UCT).
    unsafe {
        asm!("mrs {}, ctr_el0", out(reg) v, options(nomem, nostack));
    }
    v
}

/// `CTR_EL0.IDC`: what is stored needs no `DC CVAU` before instructions are fetched.
pub const CTR_IDC: u64 = 1 << 28;
/// `CTR_EL0.DIC`: it needs no `IC IVAU` either.
pub const CTR_DIC: u64 = 1 << 29;
/// Always 1, so what was recorded is never 0.
const CTR_RES1: u64 = 1 << 31;
const CTR_IMINLINE: u64 = 0xF;
const CTR_L1IP: u64 = 0b11 << 14;
const CTR_L1IP_VIPT: u64 = 0b10 << 14;
const CTR_DMINLINE: u64 = 0xF << 16;

/// What [`record_current_cpu`] has gathered; 0 before the first.
static SEEN_CTR: AtomicU64 = AtomicU64::new(0);
/// Whether all CPUs that the system starts with are in [`SEEN_CTR`].
static SETTLED: AtomicBool = AtomicBool::new(false);
/// [`SEEN_CTR`] when that was so; 0 before.
static SYSTEM_CTR: AtomicU64 = AtomicU64::new(0);

/// `ctr` with IDC as it is in effect: a CPU without a level to clean to needs no
/// `DC CVAU` either (`CLIDR_EL1.LoC`, `LoUIS` and `LoUU`).
pub const fn effective_ctr(ctr: u64, clidr: u64) -> u64 {
    let (louis, loc, louu) = ((clidr >> 21) & 7, (clidr >> 24) & 7, (clidr >> 27) & 7);
    if loc == 0 || (louis == 0 && louu == 0) {
        ctr | CTR_IDC
    } else {
        ctr
    }
}

/// `CTR_EL0` of this CPU (Linux `read_cpuid_effective_cachetype`).
fn read_effective_ctr() -> u64 {
    let clidr: u64;
    // SAFETY: CLIDR_EL1 is readable at EL1 and has no side effects.
    unsafe {
        asm!("mrs {}, clidr_el1", out(reg) clidr, options(nomem, nostack));
    }
    effective_ctr(read_ctr_el0(), clidr)
}

/// What holds for two CPUs of `CTR_EL0` (Linux `ftr_ctr`): the smaller lines, IDC and
/// DIC if both have them, and VIPT if their instruction caches differ in kind. Only
/// the fields that maintenance needs are kept.
pub const fn common_ctr(a: u64, b: u64) -> u64 {
    const fn smaller(a: u64, b: u64, field: u64) -> u64 {
        if a & field < b & field {
            a & field
        } else {
            b & field
        }
    }
    let l1ip = if a & CTR_L1IP == b & CTR_L1IP {
        a & CTR_L1IP
    } else {
        CTR_L1IP_VIPT
    };
    CTR_RES1
        | smaller(a, b, CTR_IMINLINE)
        | smaller(a, b, CTR_DMINLINE)
        | (a & b & (CTR_IDC | CTR_DIC))
        | l1ip
}

/// Take this CPU's `CTR_EL0` into the system's. Each CPU calls it before it comes
/// online. The error says why it must not: after [`settle_system_ctr`] the caches of a
/// CPU may not need more than those of the others (Linux `verify_local_cpu_caps`).
pub fn record_current_cpu() -> Result<(), &'static str> {
    let own = read_effective_ctr();
    let joined = |seen: u64| common_ctr(if seen == 0 { own } else { seen }, own);
    let seen = SEEN_CTR
        .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |seen| {
            Some(joined(seen))
        })
        .unwrap_or_else(|seen| seen);
    // If this is still false, `settle_system_ctr` has yet to read what was added above.
    if SETTLED.load(Ordering::SeqCst) && joined(seen) != seen {
        return Err("caches need more maintenance than those of the other CPUs");
    }
    Ok(())
}

/// All CPUs that the system starts with are online: from now on maintenance that none of
/// them needs is left out (Linux `setup_system_capabilities`).
pub fn settle_system_ctr() {
    SETTLED.store(true, Ordering::SeqCst);
    SYSTEM_CTR.store(SEEN_CTR.load(Ordering::SeqCst), Ordering::Release);
}

/// `CTR_EL0` as all CPUs have it (Linux `read_sanitised_ftr_reg(SYS_CTR_EL0)`). Before
/// [`settle_system_ctr`] neither IDC nor DIC, since a CPU without them may follow.
pub(super) fn system_ctr() -> u64 {
    match SYSTEM_CTR.load(Ordering::Acquire) {
        0 => {
            let own = read_ctr_el0();
            let seen = match SEEN_CTR.load(Ordering::Acquire) {
                0 => own,
                seen => seen,
            };
            common_ctr(seen, own) & !(CTR_IDC | CTR_DIC)
        }
        ctr => ctr,
    }
}

/// `icache_is_aliasing`: an instruction cache can hold a line once for each virtual
/// address that it was fetched from.
pub(super) const fn icache_is_aliasing(ctr: u64) -> bool {
    ctr & CTR_L1IP == CTR_L1IP_VIPT
}

pub fn caps() -> AarchCacheCaps {
    let ctr = read_ctr_el0();
    let imin = (ctr & 0xF) as u16;
    let dmin = ((ctr >> 16) & 0xF) as u16;
    let cwg = ((ctr >> 24) & 0xF) as u16;
    AarchCacheCaps {
        iline_bytes: 4u16 << imin,
        dline_bytes: 4u16 << dmin,
        cwg_bytes: if cwg == 0 { 0 } else { 4u16 << cwg },
    }
}

/// Clean and invalidate `[va, va + len)` to the point of coherency
/// (`DC CIVAC` per D-cache line, then `DSB SY`).
///
/// For memory a non-coherent observer reads with its own attributes, e.g.
/// GIC ITS / redistributor tables when the GIC reports non-shareable
/// (Linux `gic_flush_dcache_to_poc`).
///
/// # Safety
/// `[va, va + len)` must be mapped kernel memory.
pub unsafe fn clean_inval_to_poc(va: usize, len: usize) {
    if len == 0 {
        return;
    }
    let line = caps().dline_bytes.max(4) as usize;
    let mut p = va & !(line - 1);
    let end = va + len;
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    while p < end {
        // SAFETY: caller guarantees the range is mapped.
        unsafe {
            asm!("dc civac, {a}", a = in(reg) p, options(nostack, preserves_flags));
        }
        p += line;
    }
    // SAFETY: barrier only.
    unsafe {
        asm!("dsb sy", options(nostack, preserves_flags));
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// `DSB ISHST`: order earlier normal-memory stores before a following MMIO
/// write (Linux `its_flush_cmd` on a coherent command queue).
#[inline]
pub fn dsb_ishst() {
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    // SAFETY: barrier only.
    unsafe {
        asm!("dsb ishst", options(nostack, preserves_flags));
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}
