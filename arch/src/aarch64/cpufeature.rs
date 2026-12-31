// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source (v7.4): arch/arm64/kernel/cpufeature.c.

//! What all CPUs have in common.
//!
//! A program reads `AT_HWCAP` once and `CTR_EL0` whenever it likes, and then
//! runs on any CPU. On a machine whose CPUs differ (big.LITTLE) both must
//! describe the least of them, so every CPU adds its ID registers here while it
//! comes up and the kernel tells user space only the result (Linux's sanitised
//! feature registers, `update_cpu_features`).
//!
//! [`finalize`] ends that. A CPU that comes up later and cannot do what has been
//! promised must not run ([`add_current_cpu`] says so).

#![cfg(target_arch = "aarch64")]

use core::arch::asm;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use super::sysreg::{read_sctlr_el1, write_sctlr_el1};

/// `CTR_EL0.IDC`: a clean to the PoU is not needed before `IC IVAU`.
pub const CTR_IDC: u64 = 1 << 28;
/// `CTR_EL0.DIC`: `IC IVAU` is not needed at all.
pub const CTR_DIC: u64 = 1 << 29;
/// `CTR_EL0.L1Ip`, the policy of the L1 instruction cache.
const CTR_L1IP_SHIFT: u32 = 14;
/// `CTR_EL0_L1Ip_VIPT`: an alias of a page can hit in the instruction cache.
const CTR_L1IP_VIPT: u64 = 0b10;
/// The fields whose difference user space must not see: DIC, IDC, CWG, ERG,
/// DminLine and IminLine (the `FTR_STRICT` ones of `ftr_ctr`).
const CTR_STRICT: u64 = CTR_DIC | CTR_IDC | 0x0ff0_0000 | 0x000f_0000 | 0xf;
/// `SCTLR_EL1.UCT`: EL0 reads `CTR_EL0` without a trap.
const SCTLR_UCT: u64 = 1 << 15;

/// The ID registers behind what user space is told.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct IdRegs {
    pub ctr: u64,
    pub isar0: u64,
    pub isar1: u64,
    pub pfr1: u64,
}

/// `arm64_ftr_safe_value` for `FTR_LOWER_SAFE`.
const fn lower(a: u64, b: u64, shift: u32, width: u32) -> u64 {
    let mask = ((1 << width) - 1) << shift;
    let (a, b) = (a & mask, b & mask);
    if a < b {
        a
    } else {
        b
    }
}

/// `arm64_ftr_safe_value` for `FTR_EXACT` with the safe value `safe`.
const fn exact(a: u64, b: u64, shift: u32, width: u32, safe: u64) -> u64 {
    let mask = ((1 << width) - 1) << shift;
    if a & mask == b & mask {
        a & mask
    } else {
        safe << shift
    }
}

/// `arm64_ftr_safe_value` for `FTR_HIGHER_OR_ZERO_SAFE`.
const fn higher_or_zero(a: u64, b: u64, shift: u32, width: u32) -> u64 {
    let mask = ((1 << width) - 1) << shift;
    let (a, b) = (a & mask, b & mask);
    if a == 0 || b == 0 {
        0
    } else if a > b {
        a
    } else {
        b
    }
}

impl IdRegs {
    /// The registers of the running CPU.
    pub fn current() -> Self {
        let (ctr, isar0, isar1, pfr1): (u64, u64, u64, u64);
        // SAFETY: ID registers are readable at EL1 on every CPU; a field it does
        // not implement reads as zero.
        unsafe {
            asm!(
                "mrs {ctr}, ctr_el0",
                "mrs {isar0}, id_aa64isar0_el1",
                "mrs {isar1}, id_aa64isar1_el1",
                "mrs {pfr1}, id_aa64pfr1_el1",
                ctr = out(reg) ctr,
                isar0 = out(reg) isar0,
                isar1 = out(reg) isar1,
                pfr1 = out(reg) pfr1,
                options(nomem, nostack, preserves_flags),
            );
        }
        Self {
            ctr,
            isar0,
            isar1,
            pfr1,
        }
    }

    /// What a program can rely on that runs on a CPU with `self` and on one with
    /// `other`, by Linux's rule for each field (`ftr_ctr`, `ftr_id_aa64*`). Only
    /// the fields that [`Self::lse_atomics`] and its neighbours read are kept of
    /// the ID registers.
    pub const fn common(self, other: Self) -> Self {
        let (a, b) = (self.ctr, other.ctr);
        let ctr = (1 << 31)
            | (a & b & (CTR_DIC | CTR_IDC))
            | higher_or_zero(a, b, 24, 4)
            | higher_or_zero(a, b, 20, 4)
            | lower(a, b, 16, 4)
            | exact(a, b, CTR_L1IP_SHIFT, 2, CTR_L1IP_VIPT)
            | lower(a, b, 0, 4);
        Self {
            ctr,
            isar0: lower(self.isar0, other.isar0, 20, 4),
            isar1: exact(self.isar1, other.isar1, 4, 4, 0)
                | exact(self.isar1, other.isar1, 8, 4, 0),
            pfr1: lower(self.pfr1, other.pfr1, 8, 4) | lower(self.pfr1, other.pfr1, 0, 4),
        }
    }

    /// `ID_AA64ISAR0_EL1.Atomic`: the LSE atomics.
    pub const fn lse_atomics(&self) -> bool {
        (self.isar0 >> 20) & 0xf != 0
    }

    /// `ID_AA64ISAR1_EL1.APA` or `API`: address authentication.
    pub const fn pauth(&self) -> bool {
        self.isar1 & 0xff0 != 0
    }

    /// `ID_AA64PFR1_EL1.BT`.
    pub const fn bti(&self) -> bool {
        self.pfr1 & 0xf != 0
    }

    /// `ID_AA64PFR1_EL1.MTE`.
    pub const fn mte(&self) -> u8 {
        ((self.pfr1 >> 8) & 0xf) as u8
    }

    /// Whether this CPU can keep every promise that `common` makes. While EL0
    /// reads `CTR_EL0` itself (`!ctr_traps`), that includes reading the same one.
    const fn keeps(self, common: Self, ctr_traps: bool) -> bool {
        let both = common.common(self);
        let ctr = if ctr_traps { both.ctr } else { self.ctr };
        both.isar0 == common.isar0
            && both.isar1 == common.isar1
            && both.pfr1 == common.pfr1
            && ctr & CTR_STRICT == common.ctr & CTR_STRICT
    }
}

static CTR: AtomicU64 = AtomicU64::new(0);
static ISAR0: AtomicU64 = AtomicU64::new(0);
static ISAR1: AtomicU64 = AtomicU64::new(0);
static PFR1: AtomicU64 = AtomicU64::new(0);
/// Whether some CPU reports another `CTR_EL0` than the common one
/// (`ARM64_MISMATCHED_CACHE_TYPE`).
static MISMATCHED_CTR: AtomicBool = AtomicBool::new(false);
static FINAL: AtomicBool = AtomicBool::new(false);

fn publish(regs: IdRegs) {
    ISAR0.store(regs.isar0, Ordering::Relaxed);
    ISAR1.store(regs.isar1, Ordering::Relaxed);
    PFR1.store(regs.pfr1, Ordering::Relaxed);
    // Last: a nonzero CTR says that the others are there (bit 31 is one).
    CTR.store(regs.ctr, Ordering::Release);
}

/// The common registers, or the running CPU's before the boot CPU has added its
/// own.
pub fn common() -> IdRegs {
    let ctr = CTR.load(Ordering::Acquire);
    if ctr == 0 {
        return IdRegs::current();
    }
    IdRegs {
        ctr,
        isar0: ISAR0.load(Ordering::Relaxed),
        isar1: ISAR1.load(Ordering::Relaxed),
        pfr1: PFR1.load(Ordering::Relaxed),
    }
}

/// `read_sanitised_ftr_reg(SYS_CTR_EL0)`: line sizes and coherence that hold on
/// every CPU. Cache maintenance uses this one, because the cache that another
/// CPU fetches from may have shorter lines than this one's.
#[inline]
pub fn ctr_el0() -> u64 {
    match CTR.load(Ordering::Relaxed) {
        0 => IdRegs::current().ctr,
        ctr => ctr,
    }
}

/// Add the running CPU (`cpuinfo_store_cpu`, `update_cpu_features`). The boot
/// CPU is first, and brings up the others one at a time.
///
/// Returns false for a CPU that came after [`finalize`] and lacks something that
/// programs were told they have. It must stay out of the scheduler
/// (`verify_local_cpu_capabilities`, `cpu_die_early`).
#[must_use]
pub fn add_current_cpu() -> bool {
    super::cpu_errata::add_current_cpu();
    let own = IdRegs::current();
    let before = common();
    if FINAL.load(Ordering::Acquire) {
        if !own.keeps(before, MISMATCHED_CTR.load(Ordering::Relaxed)) {
            return false;
        }
        // `cpuinfo_detect_icache_policy`: one VIPT cache makes the system alias.
        if (own.ctr >> CTR_L1IP_SHIFT) & 0b11 == CTR_L1IP_VIPT {
            let others = before.ctr & !(0b11 << CTR_L1IP_SHIFT);
            CTR.store(
                others | (CTR_L1IP_VIPT << CTR_L1IP_SHIFT),
                Ordering::Release,
            );
        }
        return true;
    }
    let after = before.common(own);
    let strict = after.ctr & CTR_STRICT;
    if before.ctr & CTR_STRICT != strict || own.ctr & CTR_STRICT != strict {
        MISMATCHED_CTR.store(true, Ordering::Relaxed);
    }
    publish(after);
    true
}

/// Every CPU that boots with the machine has been added
/// (`setup_system_capabilities`).
pub fn finalize() {
    FINAL.store(true, Ordering::Release);
}

/// Whether [`finalize`] has run.
pub fn is_final() -> bool {
    FINAL.load(Ordering::Acquire)
}

/// Wait until [`finalize`], then set up this CPU for what it decided: with
/// `CTR_EL0` different between CPUs, EL0 traps on it and gets the common value
/// (`cpu_enable_trap_ctr_access`). Linux traps only on the CPUs that differ.
/// Here all do, since a kernel context carries `SCTLR_EL1` between them.
///
/// # Safety
/// EL1, on a CPU that is not running a user task or the executor yet.
pub unsafe fn apply_final() {
    while !is_final() {
        core::hint::spin_loop();
    }
    if MISMATCHED_CTR.load(Ordering::Relaxed) {
        // SAFETY: caller-asserted EL1; the bit only decides whether EL0 traps.
        unsafe { write_sctlr_el1(read_sctlr_el1() & !SCTLR_UCT) };
    }
}

/// Whether EL0 may read `CTR_EL0` itself.
pub fn el0_reads_ctr() -> bool {
    !(is_final() && MISMATCHED_CTR.load(Ordering::Relaxed))
}

/// `icache_is_aliasing`.
pub fn icache_is_aliasing() -> bool {
    (ctr_el0() >> CTR_L1IP_SHIFT) & 0b11 == CTR_L1IP_VIPT
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// Cortex-A53 and Cortex-A72 as they report themselves, and a CPU with
    /// everything.
    const LITTLE: IdRegs = IdRegs {
        ctr: 0x8444_8004,
        isar0: 0x0001_1120,
        isar1: 0,
        pfr1: 0,
    };
    const BIG: IdRegs = IdRegs {
        ctr: 0x8444_c004,
        isar0: 0x0001_1120,
        isar1: 0,
        pfr1: 0,
    };
    const NEW: IdRegs = IdRegs {
        ctr: 0xb444_c004,
        isar0: 0x0102_1111_2021_2120,
        isar1: 0x0011_1111_0212_0012,
        pfr1: 0x0000_0000_0000_0221,
    };

    fn smoke_common_id_registers() -> TestResult {
        // Alike CPUs change nothing that is kept.
        let same = BIG.common(BIG);
        if same.ctr != BIG.ctr || same.lse_atomics() || same.pauth() || same.mte() != 0 {
            return TestResult::Fail("two alike CPUs must keep their registers");
        }
        // VIPT and PIPT: the kernel must assume aliases.
        let ctr = BIG.common(LITTLE).ctr;
        if (ctr >> CTR_L1IP_SHIFT) & 0b11 != CTR_L1IP_VIPT {
            return TestResult::Fail("different L1Ip is VIPT, the safe one");
        }
        if !NEW.lse_atomics() || !NEW.pauth() || !NEW.bti() || NEW.mte() != 2 {
            return TestResult::Fail("feature fields decode");
        }
        // A feature counts only if every CPU has it, whoever comes first.
        for common in [NEW.common(BIG), BIG.common(NEW)] {
            if common.lse_atomics() || common.pauth() || common.bti() || common.mte() != 0 {
                return TestResult::Fail("a feature of one CPU must not be promised");
            }
            if common.ctr & (CTR_IDC | CTR_DIC) != 0 {
                return TestResult::Fail("coherence of one CPU must not be promised");
            }
        }
        // Lines: the shortest for maintenance, the longest granules, and no
        // granule at all if one CPU does not say.
        let long = IdRegs {
            ctr: 0x8555_c005,
            ..BIG
        };
        if BIG.common(long).ctr != 0x8554_c004 {
            return TestResult::Fail("line sizes: shortest line, longest granule");
        }
        let silent = IdRegs {
            ctr: 0x8004_c004,
            ..BIG
        };
        if BIG.common(silent).ctr != 0x8004_c004 {
            return TestResult::Fail("an unknown granule must stay unknown");
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/cpufeature", smoke_common_id_registers);

    fn smoke_late_cpu_must_keep_promises() -> TestResult {
        let promised = BIG.common(BIG);
        if !BIG.keeps(promised, false) || !NEW.keeps(promised, true) {
            return TestResult::Fail("a CPU with everything promised may join late");
        }
        if NEW.keeps(promised, false) {
            return TestResult::Fail("EL0 would read another CTR_EL0 there");
        }
        if BIG.keeps(NEW.common(NEW), true) {
            return TestResult::Fail("a CPU without a promised feature must not join");
        }
        let short_lines = IdRegs {
            ctr: 0x8443_c003,
            ..BIG
        };
        if short_lines.keeps(promised, true) {
            return TestResult::Fail("a CPU with shorter lines must not join");
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/cpufeature", smoke_late_cpu_must_keep_promises);

    /// This machine: what was published is no more than the running CPU has.
    fn smoke_published_id_registers() -> TestResult {
        let own = IdRegs::current();
        if !own.keeps(common().common(own), true) {
            return TestResult::Fail("the running CPU must keep the common promises");
        }
        if ctr_el0() & (1 << 31) == 0 {
            return TestResult::Fail("CTR_EL0 bit 31 reads as one");
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/cpufeature", smoke_published_id_registers);
}
