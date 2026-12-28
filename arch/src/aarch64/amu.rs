// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2011,2013,2014 Linaro Limited.
// Linux sources for portions of this file:
// - arch/arm64/kernel/topology.c (GPL-2.0), read_corecnt, read_constcnt
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.0/arch/arm64/kernel/topology.c
// - arch/arm64/kernel/cpufeature.c (GPL-2.0-only), cpu_amu_enable
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.0/arch/arm64/kernel/cpufeature.c
// Linux kernel credits: see LICENSES.md.

//! The two activity monitors that say how fast a CPU runs (`FEAT_AMUv1`).
//!
//! They are fixed counters outside the PMU: one counts the cycles of the CPU,
//! the other those of the system counter, both only while the CPU is not in a
//! low power state. The firmware enables them. One that it did not enable
//! reads 0.

#![cfg(target_arch = "aarch64")]

use core::arch::asm;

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

/// The cycles that the running CPU did (`SYS_AMEVCNTR0_CORE_EL0`).
///
/// # Safety
/// EL1, and [`supported`] on this CPU.
#[inline]
pub unsafe fn core_cycles() -> u64 {
    let count: u64;
    // SAFETY: the caller says that the CPU has the counter.
    unsafe {
        asm!("mrs {}, s3_3_c13_c4_0", out(reg) count, options(nomem, nostack, preserves_flags));
    }
    count
}

/// How far the system counter went meanwhile (`SYS_AMEVCNTR0_CONST_EL0`).
///
/// # Safety
/// EL1, and [`supported`] on this CPU.
#[inline]
pub unsafe fn constant_cycles() -> u64 {
    let count: u64;
    // SAFETY: the caller says that the CPU has the counter.
    unsafe {
        asm!("mrs {}, s3_3_c13_c4_1", out(reg) count, options(nomem, nostack, preserves_flags));
    }
    count
}

/// Whether [`constant_cycles`] counts wrongly on a CPU with this `MIDR_EL1`:
/// erratum 2457168 of the Cortex-A510 up to r1p1
/// (`ARM64_WORKAROUND_2457168`).
pub const fn constant_cycles_wrong(midr: u32) -> bool {
    const CORTEX_A510: u32 = super::cpu_facts::midr_model(0x41, 0xd46);
    let revision = ((midr >> 16) & 0xf0) | (midr & 0xf);
    midr & super::cpu_facts::MIDR_CPU_MODEL_MASK == CORTEX_A510 && revision <= 0x11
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
