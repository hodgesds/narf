// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: arch/arm64/kernel/cpuinfo.c (__cpuinfo_store_cpu),
// arch/arm64/kernel/proton-pack.c (spectre_v{2,4}_get_cpu_fw_mitigation_state,
// spectre_bhb_get_cpu_fw_mitigation_state) and arch/arm64/kernel/cacheinfo.c
// (get_cache_type). Linux kernel credits: see LICENSES.md.

//! Per-CPU identification registers and firmware mitigation answers, read
//! on the CPU they describe (Linux's `cpuinfo_arm64` per CPU).
//!
//! A big.LITTLE system mixes cores whose MIDR, cache levels and Spectre
//! exposure differ, so nothing here is sampled once and assumed for every
//! CPU: [`record_current`] runs on each CPU and the readers take a CPU
//! number. A CPU that has not recorded yet reads `None`.

#![cfg(target_arch = "aarch64")]

use core::arch::asm;

use narf_lib::percpu::MAX_CPUS;
use narf_lib::sync::IrqSafeSpinLock;

use super::psci;

/// What one CPU reported about itself.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CpuFacts {
    /// `MIDR_EL1` (`read_cpuid_id`).
    pub midr: u32,
    /// `REVIDR_EL1`: fixes of the revision `MIDR_EL1` gives.
    pub revidr: u64,
    /// `AIDR_EL1`: what the implementer says besides.
    pub aidr: u64,
    /// `ID_AA64PFR0_EL1`: CSV2 [59:56], CSV3 [63:60].
    pub pfr0: u64,
    /// `ID_AA64PFR1_EL1`: SSBS [7:4].
    pub pfr1: u64,
    /// `ID_AA64MMFR1_EL1`: ECBHB [63:60].
    pub mmfr1: u64,
    /// `CLIDR_EL1`: Ctype<n> in 3-bit fields from bit 0.
    pub clidr: u64,
    /// `SMCCC_ARCH_FEATURES(ARCH_WORKAROUND_1)` as this CPU's firmware
    /// answered it; `SMCCC_RET_NOT_SUPPORTED` below SMCCC 1.1.
    pub fw_wa1: i32,
    /// `SMCCC_ARCH_FEATURES(ARCH_WORKAROUND_2)`.
    pub fw_wa2: i32,
    /// `SMCCC_ARCH_FEATURES(ARCH_WORKAROUND_3)`.
    pub fw_wa3: i32,
}

/// `MIDR_CPU_MODEL_MASK`: implementer, architecture and part number.
pub const MIDR_CPU_MODEL_MASK: u32 = 0xff0f_fff0;

/// `MIDR_CPU_MODEL(imp, part)`: architecture field 0xf (by-ID scheme).
pub const fn midr_model(implementer: u32, part: u32) -> u32 {
    (implementer << 24) | (0xf << 16) | (part << 4)
}

impl CpuFacts {
    /// The model this CPU is (`MIDR_ALL_VERSIONS` matching).
    pub fn model(&self) -> u32 {
        self.midr & MIDR_CPU_MODEL_MASK
    }

    /// `cpuid_feature_extract_unsigned_field(pfr0, CSV2_SHIFT)`.
    pub fn csv2(&self) -> u8 {
        ((self.pfr0 >> 56) & 0xf) as u8
    }

    /// `ID_AA64PFR0_EL1.CSV3`.
    pub fn csv3(&self) -> u8 {
        ((self.pfr0 >> 60) & 0xf) as u8
    }

    /// `ID_AA64PFR1_EL1.SSBS`.
    pub fn ssbs(&self) -> u8 {
        ((self.pfr1 >> 4) & 0xf) as u8
    }

    /// `ID_AA64MMFR1_EL1.ECBHB`.
    pub fn ecbhb(&self) -> u8 {
        ((self.mmfr1 >> 60) & 0xf) as u8
    }

    /// `CLIDR_CTYPE(clidr, level)`: 0 none, 1 instruction, 2 data,
    /// 3 separate, 4 unified.
    pub fn ctype(&self, level: u32) -> u8 {
        if !(1..=7).contains(&level) {
            return 0;
        }
        ((self.clidr >> (3 * (level - 1))) & 0x7) as u8
    }
}

static FACTS: [IrqSafeSpinLock<Option<CpuFacts>>; MAX_CPUS] =
    [const { IrqSafeSpinLock::new(None) }; MAX_CPUS];

fn read_local() -> CpuFacts {
    let (midr, revidr, aidr): (u64, u64, u64);
    let (pfr0, pfr1, mmfr1, clidr): (u64, u64, u64, u64);
    // SAFETY: the ID registers and CLIDR_EL1 are readable at EL1 on every
    // ARMv8 CPU; a field the CPU does not implement reads as zero.
    unsafe {
        asm!("mrs {}, midr_el1", out(reg) midr, options(nomem, nostack));
        asm!("mrs {}, revidr_el1", out(reg) revidr, options(nomem, nostack));
        asm!("mrs {}, aidr_el1", out(reg) aidr, options(nomem, nostack));
        asm!("mrs {}, id_aa64pfr0_el1", out(reg) pfr0, options(nomem, nostack));
        asm!("mrs {}, id_aa64pfr1_el1", out(reg) pfr1, options(nomem, nostack));
        asm!("mrs {}, id_aa64mmfr1_el1", out(reg) mmfr1, options(nomem, nostack));
        asm!("mrs {}, clidr_el1", out(reg) clidr, options(nomem, nostack));
    }
    CpuFacts {
        midr: midr as u32,
        revidr,
        aidr,
        pfr0,
        pfr1,
        mmfr1,
        clidr,
        fw_wa1: psci::smccc_arch_features(psci::SMCCC_ARCH_WORKAROUND_1),
        fw_wa2: psci::smccc_arch_features(psci::SMCCC_ARCH_WORKAROUND_2),
        fw_wa3: psci::smccc_arch_features(psci::SMCCC_ARCH_WORKAROUND_3),
    }
}

/// Read this CPU's registers and firmware answers and publish them under
/// its logical id. Must run on the CPU it describes (pinned).
pub fn record_current() -> CpuFacts {
    let facts = read_local();
    if let Some(slot) = FACTS.get(super::cpu::current_cpu() as usize) {
        *slot.lock() = Some(facts);
    }
    facts
}

/// What `cpu` recorded, `None` before it has.
pub fn facts(cpu: usize) -> Option<CpuFacts> {
    *FACTS.get(cpu)?.lock()
}

/// Replace `cpu`'s record (fixtures; `None` forgets it).
pub fn __set_for_test(cpu: usize, facts: Option<CpuFacts>) {
    if let Some(slot) = FACTS.get(cpu) {
        *slot.lock() = facts;
    }
}
