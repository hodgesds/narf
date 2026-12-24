// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! SSE / FXSR enable. Required for SSE2 instruction execution and for
//! `FXSAVE` / `FXRSTOR` context save (which the trap path will need
//! once SSE registers are in scope across preemption).
//!
//! x86_64 mandates SSE2 as part of the architectural baseline — there
//! is no `supported()` predicate; long-mode CPUs ALWAYS have SSE2.
//! What's not on by default is the OS opt-in:
//!
//!   CR4.OSFXSR     (bit 9)  — Operating-system FXSAVE/FXRSTOR support.
//!                             With this clear, `FXSAVE`/`FXRSTOR` are
//!                             `#UD`. With it set, `MOVUPS`,
//!                             `MOVQ %xmm`, etc. are legal.
//!   CR4.OSXMMEXCPT (bit 10) — Route unmasked SIMD floating-point
//!                             exceptions through `#XM` (vector 19), a
//!                             SIGFPE, instead of `#UD`.
//!   CR0.NE         (bit 5)  — Report unmasked x87 exceptions as `#MF`
//!                             (vector 16), a SIGFPE, instead of through
//!                             the PC's external FERR# interrupt.
//!   CR0.MP         (bit 1)  — `WAIT` too takes the `#NM` of a deferred FPU
//!                             restore, and so sees the task's own state.
//!
//! All four are in Linux's CR0_STATE and `fpu__init_cpu_generic`. What the
//! firmware left in them differs, and an AP starts with none of them.
//!
//! Without OSFXSR, the first user-mode SSE instruction raises `#UD`
//! and the task dies with SIGILL — which is exactly what musl-static
//! binaries hit during their init's TLS memcpy (musl's TLS path uses
//! `movq %rbx, %xmm0` + `punpcklqdq` to bulk-zero / bulk-copy a
//! cache line).

use core::arch::asm;

use crate::x86_64::cr::{read_cr0, read_cr4, write_cr0, write_cr4};

/// CR4 bit 9. Architectural — Intel SDM Vol 3 §2.5.
pub const CR4_OSFXSR: u64 = 1 << 9;

/// CR4 bit 10: this kernel handles `#XM`.
const CR4_OSXMMEXCPT: u64 = 1 << 10;
/// CR0 bits 1 and 5.
const CR0_MP: u64 = 1 << 1;
const CR0_NE: u64 = 1 << 5;

/// Set CR4.OSFXSR and CR4.OSXMMEXCPT, CR0.MP and CR0.NE. Idempotent. Must be
/// called once per CPU after paging is up and before any user-mode entry
/// that could execute SSE.
///
/// # Safety
/// CPL = 0. SSE2 is architectural on x86_64 so this never traps.
#[inline]
pub unsafe fn enable() {
    // SAFETY: caller-asserted CPL=0; the bits are architectural, and the
    // read-modify-writes preserve every other bit.
    unsafe {
        let cr4 = read_cr4();
        let want = cr4 | CR4_OSFXSR | CR4_OSXMMEXCPT;
        if cr4 != want {
            write_cr4(want);
        }
        let cr0 = read_cr0();
        let want = cr0 | CR0_MP | CR0_NE;
        if cr0 != want {
            write_cr0(want);
        }
    }
}

/// Read-back: `true` iff CR4.OSFXSR is set.
#[inline]
pub fn is_enabled() -> bool {
    // SAFETY: MOV from CR4 at CPL=0 is always defined.
    let v = unsafe { read_cr4() };
    v & CR4_OSFXSR != 0
}

/// The `si_code` of the x87 or SIMD exceptions `raised` and not masked (Linux
/// `fpu__exception_code`): the invalid operation, zero divide, overflow,
/// underflow or denormal, and precision bits of the status word and of MXCSR.
/// `None` when there is none.
pub(crate) const fn fp_exception_code(raised: u32) -> Option<i32> {
    if raised & 0x01 != 0 {
        Some(7) // FPE_FLTINV
    } else if raised & 0x04 != 0 {
        Some(3) // FPE_FLTDIV
    } else if raised & 0x08 != 0 {
        Some(4) // FPE_FLTOVF
    } else if raised & 0x12 != 0 {
        Some(5) // FPE_FLTUND
    } else if raised & 0x20 != 0 {
        Some(6) // FPE_FLTRES
    } else {
        None
    }
}

/// The exception that the live FPU registers hold: MXCSR's for a `simd` one
/// (#XM), the x87 status word's for the other (#MF).
///
/// # Safety
/// CPL = 0 with CR0.TS clear, and the registers are those of the task that
/// took the exception.
pub unsafe fn fp_exception(simd: bool) -> Option<i32> {
    let raised = if simd {
        let mut mxcsr = 0u32;
        // SAFETY: caller contract; stores MXCSR to a local.
        unsafe {
            asm!("stmxcsr [{m}]", m = in(reg) &mut mxcsr, options(nostack, preserves_flags));
        }
        !(mxcsr >> 7) & mxcsr
    } else {
        let (mut control, mut status) = (0u16, 0u16);
        // SAFETY: caller contract; the non-waiting stores of the x87 control
        // and status words to locals raise nothing themselves.
        unsafe {
            asm!(
                "fnstcw [{c}]",
                "fnstsw [{s}]",
                c = in(reg) &mut control,
                s = in(reg) &mut status,
                options(nostack, preserves_flags),
            );
        }
        u32::from(status & !control)
    };
    fp_exception_code(raised & 0x3f)
}
