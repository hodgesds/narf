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
//!   CR4.OSXMMEXCPT (bit 10) — Route SIMD floating-point exceptions
//!                             through `#XF` (vector 19) instead of
//!                             `#UD`. **REQUIRES a vector-19 IDT
//!                             handler.** NARF has none today; if a
//!                             SIMD FP exception fires (NaN, infinity,
//!                             divide-by-zero in a SSE math op) it
//!                             cascades into `#DF` because the
//!                             unhandled `#XF` itself faults. CI's
//!                             TCG emulation surfaces this where
//!                             KVM-accelerated hosts mask it. So
//!                             this module enables OSFXSR only;
//!                             OSXMMEXCPT lands alongside the `#XF`
//!                             handler.
//!
//! Without OSFXSR, the first user-mode SSE instruction raises `#UD`
//! and the task dies with SIGILL — which is exactly what musl-static
//! binaries hit during their init's TLS memcpy (musl's TLS path uses
//! `movq %rbx, %xmm0` + `punpcklqdq` to bulk-zero / bulk-copy a
//! cache line).

use crate::x86_64::cr::{read_cr4, write_cr4};

/// CR4 bit 9. Architectural — Intel SDM Vol 3 §2.5.
pub const CR4_OSFXSR: u64 = 1 << 9;

/// Set CR4.OSFXSR. Idempotent — no-op if already set. Must be called
/// once per CPU after paging is up and before any user-mode entry
/// that could execute SSE.
///
/// `CR4.OSXMMEXCPT` (bit 10) is intentionally **not** flipped here —
/// see the module comment for the missing-#XF-handler rationale.
///
/// # Safety
/// CPL = 0. SSE2 is architectural on x86_64 so this never traps.
#[inline]
pub unsafe fn enable() {
    // SAFETY: caller-asserted CPL=0.
    let v = unsafe { read_cr4() };
    if v & CR4_OSFXSR == 0 {
        // SAFETY: bit 9 is documented architectural; the
        // read-modify-write preserves every other CR4 bit.
        // SAFETY: Valid memory or trusted environment
        unsafe {
            write_cr4(v | CR4_OSFXSR);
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
