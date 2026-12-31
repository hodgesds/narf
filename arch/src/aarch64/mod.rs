// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! aarch64 arch backend.

pub mod amu;
pub mod asm;
pub mod brbe;
pub mod bti;
pub mod cache;
pub mod cache_topology;
pub mod cpu;
pub mod cpu_errata;
pub mod cpu_facts;
pub mod cpufeature;
pub mod cpuid;
pub mod debug;
pub mod domain_fault;
pub mod e0pd;
pub mod ecv;
pub mod el0_access;
pub mod ete;
pub mod gcs;
pub mod gits;
pub mod ident;
pub mod kernel_ctx;
pub mod lse;
pub mod mair;
pub mod mmio;
pub mod mpam;
pub mod mte;
pub mod numa;
pub mod nv2;
pub mod pac;
pub mod pie;
pub mod pmu;
pub mod pmu_events;
pub mod probe;
pub mod psci;
pub mod rme;
pub mod rndr;
pub mod s4;
pub mod sctlr2;
pub mod smccc;
pub mod sme;
pub mod smmuv3;
pub mod spe;
pub mod specres;
pub mod ssbs;
pub mod sve;
pub mod sysreg;
pub mod timer;
pub mod trap_frame;
pub mod trbe;
pub mod uaccess;
pub mod user_mode;

pub use asm::{cas128, disable_interrupts, enable_interrupts, halt_forever, patch_word};
pub use cpuid::Features;
pub use mte::Mte;
pub use user_mode::{
    enter_user_mode, enter_user_mode_at_top, enter_user_mode_resume, enter_user_mode_resume_at_top,
    enter_user_mode_with_arg, enter_user_mode_with_arg_at_top, longjmp, restore_user_fp_state,
    save_user_fp_state, set_user_tls_base, setjmp, JmpBuf, UserFpState, UserState, USER_SPSR,
};

/// Exit QEMU via ARM semihosting `SYS_EXIT`. Falls back to `halt_forever`
/// if semihosting isn't enabled.
///
/// # Safety
/// HLT #0xF000 traps to the semihosting handler; safe in a QEMU guest
/// with `-semihosting` enabled. No effect on real hardware beyond the
/// trap.
pub unsafe fn exit_qemu(code: u32) -> ! {
    // SAFETY: forwarded caller contract.
    unsafe { signal_exit(code) };
    halt_forever()
}

/// The A64 semihosting call, `HLT #0xF000`. Undefined where nothing takes it;
/// the EL1 exception handler then steps over it.
pub const SEMIHOSTING_HLT: u32 = 0xD45E_0000;

/// [`exit_qemu`]'s semihosting call. Returns when nothing takes it.
///
/// # Safety
/// As [`exit_qemu`]; the EL1 vectors must be installed.
pub unsafe fn signal_exit(code: u32) {
    use core::arch::asm;
    // ARM semihosting: W0 = SYS_EXIT (0x18), X1 = &(reason, subcode);
    // but the simpler SYS_EXIT_EXTENDED (0x20) takes reason + exit code.
    // Parameter block on the stack:
    //   [0] = ADP_Stopped_ApplicationExit = 0x20026
    //   [8] = exit code
    let params: [u64; 2] = [0x20026, code as u64];
    // SAFETY: HLT #0xF000 in EL1 traps into QEMU's semihosting if
    // `-semihosting` is supplied; otherwise it's an UNDEFINED that
    // the exception vector steps over.
    unsafe {
        asm!(
            "mov x0, #0x20",            // SYS_EXIT_EXTENDED
            "mov x1, {params}",
            "hlt #0xF000",
            params = in(reg) params.as_ptr(),
            out("x0") _,
            out("x1") _,
            options(nostack),
        );
    }
}
