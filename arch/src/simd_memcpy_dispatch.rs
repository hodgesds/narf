// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! In-kernel memcpy SIMD dispatch decision (Refs #3110).
//!
//! The level-selection slice landed; wiring the level into
//! the memcpy paths remains. Wiring needs more than a level:
//! per-copy dispatch must account for length (SIMD setup cost
//! loses below a threshold), overlap (memmove semantics),
//! alignment, and — the load-bearing kernel rule — whether
//! the current context may touch SIMD state at all (interrupt
//! context, or a domain whose FPU state is not saved, must
//! take the scalar path regardless of CPU capability).
//! Linux kernel_fpu_begin/end brackets exactly this decision.
//!
//! This module is the per-copy dispatch, pure: CPU features +
//! context + copy shape in, implementation choice out. The
//! memcpy wiring slice matches on the choice; it cannot pick
//! a SIMD path in a context that forbids it.

/// SIMD level available on this CPU.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SimdLevel {
    /// No SIMD: scalar only.
    Scalar,
    /// SSE2 (x86_64 baseline).
    Sse2,
    /// AVX2.
    Avx2,
    /// AVX-512F.
    Avx512,
}

/// Execution context of the copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CopyContext {
    /// CPU SIMD level (already capability-checked).
    pub level: SimdLevel,
    /// In interrupt context: SIMD state not saved.
    pub in_interrupt: bool,
    /// Kernel FPU section already entered by the caller.
    pub fpu_section_held: bool,
    /// Current domain permits SIMD use (PKS/MTE policy).
    pub domain_permits_simd: bool,
}

/// Copy shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CopyShape {
    /// Bytes to copy.
    pub len: usize,
    /// Source and destination may overlap (memmove).
    pub may_overlap: bool,
    /// Both pointers 16-byte aligned.
    pub aligned16: bool,
}

/// Implementation chosen for one copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemcpyImpl {
    /// Scalar word copy; always legal.
    Scalar,
    /// SSE2 path.
    Sse2,
    /// AVX2 path.
    Avx2,
    /// AVX-512 path.
    Avx512,
}

/// Length below which SIMD setup loses to scalar.
pub const SIMD_MIN_LEN: usize = 64;
/// Length at which AVX-512 beats AVX2 (wider setup cost).
pub const AVX512_MIN_LEN: usize = 256;

/// Whether SIMD may be touched in this context at all.
pub const fn simd_permitted(context: &CopyContext) -> bool {
    !context.in_interrupt
        && context.domain_permits_simd
        && !matches!(context.level, SimdLevel::Scalar)
}

/// Choose the memcpy implementation for one copy.
///
/// Rules:
/// - forbidden context or tiny copy: scalar;
/// - overlapping copies take scalar unless the SIMD path is
///   the overlap-safe variant — modelled here as scalar for
///   overlap below AVX2, SIMD at AVX2+ where the wiring
///   slice provides the backward-copy variant;
/// - AVX-512 only at length where it wins, and only when the
///   FPU section is already held or the copy is large enough
///   to amortise entering it.
pub fn choose_memcpy(context: CopyContext, shape: CopyShape) -> MemcpyImpl {
    if !simd_permitted(&context) || shape.len < SIMD_MIN_LEN {
        return MemcpyImpl::Scalar;
    }
    if shape.may_overlap && context.level < SimdLevel::Avx2 {
        return MemcpyImpl::Scalar;
    }
    match context.level {
        SimdLevel::Scalar => MemcpyImpl::Scalar,
        SimdLevel::Sse2 => MemcpyImpl::Sse2,
        SimdLevel::Avx2 => MemcpyImpl::Avx2,
        SimdLevel::Avx512 => {
            if shape.len >= AVX512_MIN_LEN
                && (context.fpu_section_held || shape.len >= AVX512_MIN_LEN * 4)
            {
                MemcpyImpl::Avx512
            } else {
                MemcpyImpl::Avx2
            }
        }
    }
}

/// Whether the caller must enter a kernel FPU section before
/// the chosen implementation runs.
pub const fn needs_fpu_section(chosen: MemcpyImpl, context: &CopyContext) -> bool {
    !matches!(chosen, MemcpyImpl::Scalar) && !context.fpu_section_held
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context(level: SimdLevel) -> CopyContext {
        CopyContext {
            level,
            in_interrupt: false,
            fpu_section_held: false,
            domain_permits_simd: true,
        }
    }

    fn shape(len: usize) -> CopyShape {
        CopyShape {
            len,
            may_overlap: false,
            aligned16: true,
        }
    }

    #[test]
    fn tiny_copies_stay_scalar() {
        assert_eq!(
            choose_memcpy(context(SimdLevel::Avx512), shape(32)),
            MemcpyImpl::Scalar
        );
        assert_eq!(
            choose_memcpy(context(SimdLevel::Avx2), shape(64)),
            MemcpyImpl::Avx2
        );
    }

    #[test]
    fn forbidden_contexts_stay_scalar() {
        let mut ctx = context(SimdLevel::Avx2);
        ctx.in_interrupt = true;
        assert_eq!(choose_memcpy(ctx, shape(4096)), MemcpyImpl::Scalar);
        let mut ctx = context(SimdLevel::Avx2);
        ctx.domain_permits_simd = false;
        assert_eq!(choose_memcpy(ctx, shape(4096)), MemcpyImpl::Scalar);
        assert!(!simd_permitted(&ctx));
    }

    #[test]
    fn overlap_rules_by_level() {
        let mut overlapping = shape(4096);
        overlapping.may_overlap = true;
        assert_eq!(
            choose_memcpy(context(SimdLevel::Sse2), overlapping),
            MemcpyImpl::Scalar
        );
        assert_eq!(
            choose_memcpy(context(SimdLevel::Avx2), overlapping),
            MemcpyImpl::Avx2
        );
    }

    #[test]
    fn avx512_needs_length_and_section_economics() {
        // Medium copy, no FPU section: AVX2 wins.
        assert_eq!(
            choose_memcpy(context(SimdLevel::Avx512), shape(512)),
            MemcpyImpl::Avx2
        );
        // Large copy amortises the section.
        assert_eq!(
            choose_memcpy(context(SimdLevel::Avx512), shape(4096)),
            MemcpyImpl::Avx512
        );
        // Section already held: AVX-512 at its threshold.
        let mut ctx = context(SimdLevel::Avx512);
        ctx.fpu_section_held = true;
        assert_eq!(choose_memcpy(ctx, shape(256)), MemcpyImpl::Avx512);
        assert!(!needs_fpu_section(MemcpyImpl::Avx512, &ctx));
        assert!(needs_fpu_section(
            MemcpyImpl::Avx2,
            &context(SimdLevel::Avx2)
        ));
        assert!(!needs_fpu_section(
            MemcpyImpl::Scalar,
            &context(SimdLevel::Avx2)
        ));
    }
}
