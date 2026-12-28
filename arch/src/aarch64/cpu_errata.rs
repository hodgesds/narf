// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2014 ARM Ltd.
// Linux sources for portions of this file:
// - arch/arm64/kernel/cpu_errata.c (GPL-2.0-only), arm64_repeat_tlbi_list,
//   is_kryo_midr
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/arch/arm64/kernel/cpu_errata.c
// - arch/arm64/include/asm/tlbflush.h (GPL-2.0-only), __tlbi_sync_s1ish_kernel,
//   __repeat_tlbi_sync
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/arch/arm64/include/asm/tlbflush.h
// Linux kernel credits: see LICENSES.md.

//! CPUs whose `TLBI` is not over when the `DSB` after it is.
//!
//! On many Arm cores (erratum 4118414 and its siblings) and on the first Falkor
//! and Kryo, an access through the old translation may still become visible after
//! `TLBI ..IS; DSB ISH`. The entry itself is gone. One more broadcast `TLBI` of
//! anything, and its `DSB`, wait for such accesses too.

#![cfg(target_arch = "aarch64")]

use core::arch::asm;
use core::sync::atomic::{compiler_fence, AtomicBool, Ordering};

use super::cpu_facts::{midr_model, MIDR_CPU_MODEL_MASK};

const ARM: u32 = 0x41;
const NVIDIA: u32 = 0x4e;
const QUALCOMM: u32 = 0x51;
const MICROSOFT: u32 = 0x6d;

/// Every version of these is affected (`CONFIG_ARM64_ERRATUM_4118414`).
const REPEAT_TLBI: [u32; 23] = [
    midr_model(ARM, 0xd90),       // C1-Premium
    midr_model(ARM, 0xd8c),       // C1-Ultra
    midr_model(ARM, 0xd0b),       // Cortex-A76
    midr_model(ARM, 0xd0e),       // Cortex-A76AE
    midr_model(ARM, 0xd0d),       // Cortex-A77
    midr_model(ARM, 0xd41),       // Cortex-A78
    midr_model(ARM, 0xd42),       // Cortex-A78AE
    midr_model(ARM, 0xd4b),       // Cortex-A78C
    midr_model(ARM, 0xd47),       // Cortex-A710
    midr_model(ARM, 0xd44),       // Cortex-X1
    midr_model(ARM, 0xd4c),       // Cortex-X1C
    midr_model(ARM, 0xd48),       // Cortex-X2
    midr_model(ARM, 0xd4e),       // Cortex-X3
    midr_model(ARM, 0xd82),       // Cortex-X4
    midr_model(ARM, 0xd85),       // Cortex-X925
    midr_model(ARM, 0xd0c),       // Neoverse-N1
    midr_model(ARM, 0xd49),       // Neoverse-N2
    midr_model(ARM, 0xd40),       // Neoverse-V1
    midr_model(ARM, 0xd4f),       // Neoverse-V2
    midr_model(ARM, 0xd84),       // Neoverse-V3
    midr_model(ARM, 0xd83),       // Neoverse-V3AE
    midr_model(NVIDIA, 0x010),    // Olympus
    midr_model(MICROSOFT, 0xd49), // Azure Cobalt 100
];

/// Whether the CPU with this `MIDR_EL1` needs the second `TLBI`. As in Linux's
/// default configuration, not for the errata that it calls rare (2441007 of the
/// Cortex-A55, 2441009 of the Cortex-A510, 1286807 of the Kryo 4xx Gold).
pub fn needs_repeated_tlbi(midr: u32) -> bool {
    /// `MIDR_REVISION_MASK` and `MIDR_VARIANT_MASK`.
    const VERSION_MASK: u32 = 0x00f0_000f;
    /// The implementer, the architecture and the first digit of the part number.
    const KRYO_MASK: u32 = 0xff0f_f000;
    // `CONFIG_QCOM_FALKOR_ERRATUM_1009`: Falkor v1 r0p0 and every Kryo.
    const FALKOR_V1: u32 = midr_model(QUALCOMM, 0x800);
    const KRYO: u32 = midr_model(QUALCOMM, 0x200);
    let model = midr & MIDR_CPU_MODEL_MASK;
    REPEAT_TLBI.contains(&model)
        || (model == FALKOR_V1 && midr & VERSION_MASK == 0)
        || midr & KRYO_MASK == KRYO
}

/// Some CPU needs it, so every CPU does it: the accesses are those of the CPU
/// that is told to drop the entry (`ARM64_WORKAROUND_REPEAT_TLBI_SYNC`).
static REPEAT: AtomicBool = AtomicBool::new(false);

/// Look at the running CPU, before it runs with the others
/// (`update_cpu_capabilities`).
pub(super) fn add_current_cpu() {
    if needs_repeated_tlbi(super::amu::midr()) {
        REPEAT.store(true, Ordering::Release);
    }
}

/// `__tlbi_sync_s1ish_kernel`, and an `ISB`: wait until every CPU is through with
/// the broadcast `TLBI` instructions before this and with what it did with the
/// translations that they drop.
///
/// # Safety
/// EL1.
#[inline]
pub unsafe fn tlbi_sync_inner_shareable() {
    compiler_fence(Ordering::SeqCst);
    // SAFETY: barriers and TLB maintenance are always legal at EL1, and one more
    // invalidation only costs a walk.
    unsafe {
        asm!("dsb ish", options(nostack, preserves_flags));
        if REPEAT.load(Ordering::Relaxed) {
            asm!(
                "tlbi vale1is, xzr",
                "dsb ish",
                options(nostack, preserves_flags)
            );
        }
        asm!("isb", options(nostack, preserves_flags));
    }
    compiler_fence(Ordering::SeqCst);
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::needs_repeated_tlbi;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// `MIDR_EL1` of real CPUs.
    fn smoke_repeated_tlbi_by_midr() -> TestResult {
        for midr in [
            0x413f_d0c1, // Neoverse-N1 r3p1
            0x410f_d402, // Neoverse-V1 r0p2
            0x412f_d0b0, // Cortex-A76 r2p0
            0x6d0f_d490, // Azure Cobalt 100
            0x510f_8000, // Falkor v1 r0p0
            0x511f_2112, // Kryo r1p2, part 0x211
            0x51af_2010, // Kryo, part 0x201
        ] {
            if !needs_repeated_tlbi(midr) {
                return TestResult::Fail("a CPU with the erratum is not known");
            }
        }
        for midr in [
            0x410f_d083, // Cortex-A72 r0p3
            0x412f_d050, // Cortex-A55 r2p0
            0x410f_d460, // Cortex-A510 r0p0
            0x510f_8001, // Falkor v1 r0p1
            0x51af_8014, // Kryo 2xx Silver
            0x000f_0510, // QEMU's "max"
        ] {
            if needs_repeated_tlbi(midr) {
                return TestResult::Fail("a CPU without the erratum repeats its TLBI");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/cpu_errata", smoke_repeated_tlbi_by_midr);
}
