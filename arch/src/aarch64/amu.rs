// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2011,2013,2014 Linaro Limited.
// Linux sources for portions of this file:
// - arch/arm64/kernel/topology.c (GPL-2.0), read_corecnt, read_constcnt
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/arch/arm64/kernel/topology.c
// - arch/arm64/kernel/cpufeature.c (GPL-2.0-only), cpu_amu_enable
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/arch/arm64/kernel/cpufeature.c
// - arch/arm64/kernel/cpu_errata.c (GPL-2.0-only), workaround_amu_constcnt_list,
//   workaround_amu_corecnt_list
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/arch/arm64/kernel/cpu_errata.c
// Linux kernel credits: see LICENSES.md.

//! The two activity monitors that say how fast a CPU runs (`FEAT_AMUv1`).
//!
//! They are fixed counters outside the PMU: one counts the cycles of the CPU,
//! the other those of the system counter, both only while the CPU is not in a
//! low power state. The firmware enables them. One that it did not enable
//! reads 0, and so does one here that counts wrongly on this CPU.

#![cfg(target_arch = "aarch64")]

use core::arch::asm;

use super::cpu_facts::{midr_model, MIDR_CPU_MODEL_MASK};

/// Whether the running CPU has activity monitors: `ID_AA64PFR0_EL1.AMU`.
#[inline]
pub fn supported() -> bool {
    let pfr0: u64;
    // SAFETY: ID_AA64PFR0_EL1 is readable at EL1 on every ARMv8 CPU.
    unsafe {
        asm!("mrs {}, id_aa64pfr0_el1", out(reg) pfr0, options(nomem, nostack, preserves_flags));
    }
    (pfr0 >> 44) & 0xf != 0
}

/// The cycles that the running CPU did (`SYS_AMEVCNTR0_CORE_EL0`,
/// `cpu_read_corecnt`). 0 where [`core_cycles_wrong`].
///
/// # Safety
/// EL1, and [`supported`] on this CPU.
#[inline]
pub unsafe fn core_cycles() -> u64 {
    if core_cycles_wrong(midr()) {
        return 0;
    }
    let count: u64;
    // SAFETY: the caller says that the CPU has the counter.
    unsafe {
        asm!("mrs {}, s3_3_c13_c4_0", out(reg) count, options(nomem, nostack, preserves_flags));
    }
    count
}

/// How far the system counter went meanwhile (`SYS_AMEVCNTR0_CONST_EL0`,
/// `cpu_read_constcnt`). 0 where [`constant_cycles_wrong`].
///
/// # Safety
/// EL1, and [`supported`] on this CPU.
#[inline]
pub unsafe fn constant_cycles() -> u64 {
    if constant_cycles_wrong(midr()) {
        return 0;
    }
    let count: u64;
    // SAFETY: the caller says that the CPU has the counter.
    unsafe {
        asm!("mrs {}, s3_3_c13_c4_1", out(reg) count, options(nomem, nostack, preserves_flags));
    }
    count
}

/// Whether the CPU with this `MIDR_EL1` is one of `models`, each the part number of
/// an Arm CPU and its last revision that counts, 0x12 for r1p2.
const fn is_one_of(midr: u32, models: &[(u32, u32)]) -> bool {
    let revision = ((midr >> 16) & 0xf0) | (midr & 0xf);
    let mut at = 0;
    while at < models.len() {
        let (part, last) = models[at];
        if midr & MIDR_CPU_MODEL_MASK == midr_model(0x41, part) && revision <= last {
            return true;
        }
        at += 1;
    }
    false
}

/// Whether the constant counter counts wrongly on a CPU with this `MIDR_EL1`
/// (`ARM64_WORKAROUND_BROKEN_AMU_CONSTCNT`).
pub const fn constant_cycles_wrong(midr: u32) -> bool {
    const MODELS: [(u32, u32); 6] = [
        // Erratum 2457168: Cortex-A510.
        (0xd46, 0x11),
        // Erratum 3821522: Cortex-A720, A720AE and A725, Neoverse N3 and C1-Pro.
        (0xd81, 0x02),
        (0xd89, 0x01),
        (0xd87, 0x02),
        (0xd8e, 0x01),
        (0xd8b, 0x13),
    ];
    is_one_of(midr, &MODELS)
}

/// Whether the counter of the CPU's cycles counts wrongly on a CPU with this
/// `MIDR_EL1` (`ARM64_WORKAROUND_BROKEN_AMU_CORECNT`).
pub const fn core_cycles_wrong(midr: u32) -> bool {
    // Erratum 2738461: Cortex-A715 and Cortex-A720.
    const MODELS: [(u32, u32); 2] = [(0xd4d, 0x13), (0xd81, 0x01)];
    is_one_of(midr, &MODELS)
}

/// `MIDR_EL1` of the running CPU.
#[inline]
pub fn midr() -> u32 {
    let midr: u64;
    // SAFETY: MIDR_EL1 is readable at EL1.
    unsafe {
        asm!("mrs {}, midr_el1", out(reg) midr, options(nomem, nostack, preserves_flags));
    }
    midr as u32
}
