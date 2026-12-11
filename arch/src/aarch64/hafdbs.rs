// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.1-rc5): arch/arm64/mm/proc.S (__cpu_setup) and
// arch/arm64/kernel/cpufeature.c (cpu_enable_hw_dbm, cpu_has_broken_dbm).
// Linux kernel credits: see LICENSES.md.

//! FEAT_HAFDBS: the CPU itself sets the access flag of a translation it uses,
//! and on the first store to a page whose descriptor has DBM clears AP\[2\].
//!
//! Each CPU that can do it is told to; CPUs with and without it can run side by
//! side, because a fault does the same work where the hardware does not
//! (`narf_memory`'s `set_access_flags_4kb`).

#![cfg(target_arch = "aarch64")]

use core::sync::atomic::{AtomicU8, Ordering};

use super::cpu_facts::{midr_model, MIDR_CPU_MODEL_MASK};
use super::sysreg;

/// `TCR_EL1.HA`.
pub const TCR_HA: u64 = 1 << 39;
/// `TCR_EL1.HD`.
pub const TCR_HD: u64 = 1 << 40;

const CORTEX_A55: u32 = midr_model(0x41, 0xd05);
const CORTEX_A510: u32 = midr_model(0x41, 0xd46);
const KRYO_4XX_SILVER: u32 = midr_model(0x51, 0x805);

/// Every CPU so far sets the access flag in hardware.
const ALL: u8 = 1;
/// At least one does not.
const NOT_ALL: u8 = 2;
static ACCESS_FLAG: AtomicU8 = AtomicU8::new(0);

/// `cpu_has_broken_dbm`: errata 1024718 (Cortex-A55, and Kryo 4xx Silver
/// r13p14) and 2051678 (Cortex-A510 r0p0 to r0p2). Their access flag works.
const fn broken_dbm(midr: u32) -> bool {
    let (variant, revision) = (midr >> 20 & 0xf, midr & 0xf);
    match midr & MIDR_CPU_MODEL_MASK {
        CORTEX_A55 => true,
        KRYO_4XX_SILVER => variant == 0xd && revision == 0xe,
        CORTEX_A510 => variant == 0 && revision <= 2,
        _ => false,
    }
}

/// The bits to set in `TCR_EL1` on a CPU with these `ID_AA64MMFR1_EL1` and
/// `MIDR_EL1`.
pub const fn tcr_bits(mmfr1: u64, midr: u32) -> u64 {
    match mmfr1 & 0xf {
        0 => 0,
        1 => TCR_HA,
        _ if broken_dbm(midr) => TCR_HA,
        _ => TCR_HA | TCR_HD,
    }
}

/// Turn on what this CPU has. Runs on each CPU before it runs user code; over
/// an S4 sleep the bits are kept with the rest of `TCR_EL1`.
pub fn enable_this_cpu() {
    let (mmfr1, midr): (u64, u64);
    // SAFETY: both identification registers are readable at EL1.
    unsafe {
        core::arch::asm!("mrs {}, id_aa64mmfr1_el1", out(reg) mmfr1,
            options(nomem, nostack, preserves_flags));
        core::arch::asm!("mrs {}, midr_el1", out(reg) midr,
            options(nomem, nostack, preserves_flags));
    }
    let bits = tcr_bits(mmfr1, midr as u32);
    if bits & TCR_HA == 0 {
        ACCESS_FLAG.store(NOT_ALL, Ordering::Relaxed);
        return;
    }
    // SAFETY: this only adds bits that the CPU implements to its own live
    // configuration. No descriptor changes its meaning for software: a kernel
    // leaf has its access flag and no DBM, and a user leaf with DBM belongs to
    // a mapping that may write it. The TLB can hold TCR_EL1 fields, so what
    // was cached under the old value goes (Linux `__cpu_enable_hw_dbm`).
    unsafe {
        sysreg::write_tcr_el1(sysreg::read_tcr_el1() | bits);
        sysreg::isb();
        sysreg::tlb_flush_all();
    }
    // Only the first CPU can go from "unknown" to "all".
    let _ = ACCESS_FLAG.compare_exchange(0, ALL, Ordering::Relaxed, Ordering::Relaxed);
}

/// `cpu_has_hw_af`, for every CPU that has started: no access to a page whose
/// access flag is clear costs a fault.
#[inline]
pub fn access_flag() -> bool {
    ACCESS_FLAG.load(Ordering::Relaxed) == ALL
}
