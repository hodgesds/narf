// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Which system registers and instructions EL0 may use without a trap.
//!
//! The reset values of the controls are UNKNOWN, and firmware leaves its own,
//! so each CPU writes all of them before it runs a user task. What stays
//! trapped is the program's SIGILL.

#![cfg(target_arch = "aarch64")]

use core::arch::asm;
use core::sync::atomic::{compiler_fence, Ordering};

use super::pmu;
use super::sysreg::{read_sctlr_el1, write_sctlr_el1};

/// `DC ZVA`: libc's memset.
const SCTLR_DZE: u64 = 1 << 14;
/// `CTR_EL0`, the cache line sizes: `__clear_cache` and every JIT.
const SCTLR_UCT: u64 = 1 << 15;
/// `WFI` and `WFE` are hints, not traps.
const SCTLR_NTWI: u64 = 1 << 16;
const SCTLR_NTWE: u64 = 1 << 18;
/// `DC CVAU`, `DC CVAC`, `DC CIVAC` and `IC IVAU`.
const SCTLR_UCI: u64 = 1 << 26;
/// The DAIF masks: never EL0's.
const SCTLR_UMA: u64 = 1 << 9;

/// CNTKCTL_EL1.EL0VCTEN: the virtual counter and its frequency, which the
/// vDSO's clock reads.
const CNTKCTL_EL0VCTEN: u64 = 1 << 1;

/// Give EL0 on this CPU what Linux gives it: cache maintenance by address and
/// the virtual counter (`INIT_SCTLR_EL1_MMU_ON`,
/// `arch_counter_set_user_access`), and not the timers, the physical counter,
/// the interrupt masks or the PMU (`reset_pmuserenr_el0`).
///
/// # Safety
/// EL1, on a CPU that is not running a user task yet.
pub unsafe fn init_current_cpu() {
    super::cache::record_current_cpu();
    // SAFETY: caller-asserted EL1. The bits only decide what EL0 may do;
    // PMUSERENR_EL0 is written where the CPU has a PMU.
    unsafe {
        let sctlr = read_sctlr_el1();
        let el0 = SCTLR_DZE | SCTLR_UCT | SCTLR_NTWI | SCTLR_NTWE | SCTLR_UCI;
        write_sctlr_el1((sctlr | el0) & !SCTLR_UMA);
        compiler_fence(Ordering::SeqCst);
        asm!(
            "msr cntkctl_el1, {v}",
            v = in(reg) CNTKCTL_EL0VCTEN,
            options(nostack, preserves_flags),
        );
        if pmu::available() {
            asm!("msr pmuserenr_el0, xzr", options(nostack, preserves_flags));
        }
        asm!("isb", options(nostack, preserves_flags));
        compiler_fence(Ordering::SeqCst);
    }
}

/// Whether the controls of this CPU are as [`init_current_cpu`] leaves them.
///
/// # Safety
/// EL1.
pub unsafe fn is_current_cpu_initialised() -> bool {
    // SAFETY: caller-asserted EL1; reads only, and PMUSERENR_EL0 only where
    // the CPU has a PMU.
    unsafe {
        let sctlr = read_sctlr_el1();
        let on = SCTLR_DZE | SCTLR_UCT | SCTLR_NTWI | SCTLR_NTWE | SCTLR_UCI;
        let cntkctl: u64;
        asm!(
            "mrs {v}, cntkctl_el1",
            v = out(reg) cntkctl,
            options(nomem, nostack, preserves_flags),
        );
        let mut pmuserenr = 0u64;
        if pmu::available() {
            asm!(
                "mrs {v}, pmuserenr_el0",
                v = out(reg) pmuserenr,
                options(nomem, nostack, preserves_flags),
            );
        }
        sctlr & (on | SCTLR_UMA) == on
            && cntkctl & 0x303 == CNTKCTL_EL0VCTEN
            && pmuserenr & 0xf == 0
    }
}
