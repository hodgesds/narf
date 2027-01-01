// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! aarch64 cache geometry from CTR_EL0.
//!
//! Spec: `arch/specification/cpu-info-errata.md` §5.2.

#![cfg(target_arch = "aarch64")]
#![allow(dead_code)]

use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering};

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

/// `CTR_EL0` as the CPUs have it that came online ([`common_ctr`]), 0 before the first.
/// With [`SETTLED`] in it, it stays as it is.
pub(crate) struct SystemCtr(AtomicU64);

/// All CPUs that the system starts with are in a [`SystemCtr`]. No bit of [`common_ctr`].
const SETTLED: u64 = 1 << 63;

static SYSTEM_CTR: SystemCtr = SystemCtr::new();

impl SystemCtr {
    pub(crate) const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    /// A CPU with `own` is about to come online: add it, or, once settled, say whether it
    /// needs more than the others. One that must not come online is not added.
    pub(crate) fn record(&self, own: u64) -> Result<(), &'static str> {
        let joined = |seen: u64| common_ctr(if seen == 0 { own } else { seen }, own);
        let added = self
            .0
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |seen| {
                (seen & SETTLED == 0).then(|| joined(seen))
            });
        match added {
            Err(system) if joined(system) != system & !SETTLED => {
                Err("caches need more maintenance than those of the other CPUs")
            }
            _ => Ok(()),
        }
    }

    pub(crate) fn settle(&self) {
        self.0.fetch_or(SETTLED, Ordering::SeqCst);
    }
}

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
    SYSTEM_CTR.record(read_effective_ctr())
}

/// All CPUs that the system starts with are online: from now on maintenance that none of
/// them needs is left out (Linux `setup_system_capabilities`).
pub fn settle_system_ctr() {
    SYSTEM_CTR.settle();
}

/// `CTR_EL0` as all CPUs have it (Linux `read_sanitised_ftr_reg(SYS_CTR_EL0)`). Before
/// [`settle_system_ctr`] neither IDC nor DIC, since a CPU without them may follow.
pub(super) fn system_ctr() -> u64 {
    let seen = SYSTEM_CTR.0.load(Ordering::Acquire);
    if seen & SETTLED != 0 {
        return seen & !SETTLED;
    }
    let own = read_ctr_el0();
    common_ctr(if seen == 0 { own } else { seen }, own) & !(CTR_IDC | CTR_DIC)
}

/// `icache_is_aliasing`: an instruction cache can hold a line once for each virtual
/// address that it was fetched from.
pub(super) const fn icache_is_aliasing(ctr: u64) -> bool {
    ctr & CTR_L1IP == CTR_L1IP_VIPT
}

pub fn caps() -> AarchCacheCaps {
    let ctr = super::cpufeature::ctr_el0();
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
