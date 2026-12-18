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
            // #3110 decision, guard-first: EVEX runs only inside
            // the wide XSAVE section. A large copy without the
            // section takes AVX2 here; the caller enters the
            // section (`needs_fpu_section`) and re-chooses to get
            // AVX-512, never EVEX outside a section.
            let admission =
                kernel_avx512_admission(true, true, false, true, true, context.fpu_section_held);
            if shape.len >= AVX512_MIN_LEN && admission == KernelAvx512Admission::AdmitWideSection {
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
        // Large copy without the wide section: guard-first
        // admission refuses EVEX outside a section (#3110), so
        // AVX2 runs until the caller enters the section.
        assert_eq!(
            choose_memcpy(context(SimdLevel::Avx512), shape(4096)),
            MemcpyImpl::Avx2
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
// ── Whole-remainder consolidation (#3110, #3108, #3106, #3109) ─────
//
// The AVX-512 programme's code side is in tree: XCR0 exposure,
// cpuinfo flags, the ZMM/opmask preemption smoke, the kernel FPU
// guard with its wide section, and the memcpy/crypto dispatch
// decisions. What remains is the verdict layer that ties the four
// issues together without faking the hardware legs: whether
// in-kernel AVX-512 may be used for a given copy (the #3110
// decision as an admission rule), whether the ZMM preservation
// legs pass as a set (#3108), why glibc would or would not select
// the EVEX path given the observed CPUID/XCR0 state (#3106), and
// whether a measurement closes the memory gap or apportions it
// to clock (#3109). The silicon legs themselves — the 7600X host
// CPUID probe, the S3 cycle, the mem-suite rerun — stay
// Daniel-side and are named, not claimed.

/// Admission for one in-kernel AVX-512 use (#3110). The decision
/// Daniel took was guard-first: EVEX code runs only inside the
/// wide XSAVE section, only where the OS enabled the ZMM/opmask
/// state, and never on a core where Linux prefers YMM.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum KernelAvx512Admission {
    /// Run the EVEX path inside the wide section.
    AdmitWideSection,
    /// Fall back to the AVX2/YMM path.
    FallBackAvx2,
    /// Fall back to the portable path.
    FallBackPortable,
    /// Refuse: the request asks for EVEX outside a section, which
    /// would corrupt the user task's upper register state.
    RefuseOutsideSection,
}

/// Decide in-kernel AVX-512 admission from capability and section
/// state. `requested_evex` is whether the caller selected an EVEX
/// implementation; `in_wide_section` whether the wide XSAVE
/// section is held.
pub fn kernel_avx512_admission(
    cpu_avx512: bool,
    xcr0_zmm_enabled: bool,
    prefer_ymm: bool,
    avx2_usable: bool,
    requested_evex: bool,
    in_wide_section: bool,
) -> KernelAvx512Admission {
    if requested_evex && !in_wide_section {
        return KernelAvx512Admission::RefuseOutsideSection;
    }
    if cpu_avx512 && xcr0_zmm_enabled && !prefer_ymm && in_wide_section {
        return KernelAvx512Admission::AdmitWideSection;
    }
    if avx2_usable {
        KernelAvx512Admission::FallBackAvx2
    } else {
        KernelAvx512Admission::FallBackPortable
    }
}

/// One ZMM/opmask preservation leg (#3108).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ZmmLeg {
    Preemption,
    Migration,
    Signal,
    S3Resume,
}

/// Outcome of one preservation leg.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ZmmLegOutcome {
    Pass,
    Fail,
    /// Not run yet (silicon leg owed).
    Owed,
    /// Cannot run here (no AVX-512 exposed); skips cleanly.
    SkippedNoAvx512,
}

/// Aggregate verdict over the preservation legs. AVX-512 is
/// declared usable only when every runnable leg passed; an owed
/// leg keeps the gate open, and a failure closes it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ZmmGate {
    Usable,
    Failed(ZmmLeg),
    AwaitingLegs,
    NotExposed,
}

/// Aggregate the four legs in gate order.
pub fn zmm_gate(
    preemption: ZmmLegOutcome,
    migration: ZmmLegOutcome,
    signal: ZmmLegOutcome,
    s3: ZmmLegOutcome,
) -> ZmmGate {
    let legs = [
        (ZmmLeg::Preemption, preemption),
        (ZmmLeg::Migration, migration),
        (ZmmLeg::Signal, signal),
        (ZmmLeg::S3Resume, s3),
    ];
    if legs
        .iter()
        .all(|(_, o)| *o == ZmmLegOutcome::SkippedNoAvx512)
    {
        return ZmmGate::NotExposed;
    }
    for (leg, outcome) in legs {
        if outcome == ZmmLegOutcome::Fail {
            return ZmmGate::Failed(leg);
        }
    }
    if legs.iter().any(|(_, o)| *o == ZmmLegOutcome::Owed) {
        return ZmmGate::AwaitingLegs;
    }
    ZmmGate::Usable
}

/// Why glibc does or does not select the EVEX memcpy path (#3106),
/// from the observed CPUID/XCR0 state. Userspace executes CPUID
/// directly, so exposure is exactly this state.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GlibcEvexDiagnosis {
    /// CPUID leaf 7 AVX512F is clear: the CPU does not expose
    /// AVX-512 and neither kernel nor glibc can select EVEX.
    CpuDoesNotExpose,
    /// CPUID advertises AVX512F but XCR0 bits 5–7 are clear: the
    /// kernel dropped the state (area-size or boot wiring).
    KernelDroppedXcr0,
    /// CPUID and XCR0 both expose AVX-512: glibc selects EVEX and
    /// any remaining gap is clock/datapath, not selection.
    SelectsEvex,
    /// The probe has not run; no diagnosis may be asserted.
    Unprobed,
}

/// Diagnose glibc EVEX selection. `cpuid_avx512f` and
/// `xcr0_bits_5_7` are the probe results, `None` before probing.
pub fn glibc_evex_diagnosis(
    cpuid_avx512f: Option<bool>,
    xcr0_bits_5_7: Option<bool>,
) -> GlibcEvexDiagnosis {
    match (cpuid_avx512f, xcr0_bits_5_7) {
        (None, _) | (_, None) => GlibcEvexDiagnosis::Unprobed,
        (Some(false), _) => GlibcEvexDiagnosis::CpuDoesNotExpose,
        (Some(true), Some(false)) => GlibcEvexDiagnosis::KernelDroppedXcr0,
        (Some(true), Some(true)) => GlibcEvexDiagnosis::SelectsEvex,
    }
}

/// Measurement verdict for the memory gap (#3109): after EVEX
/// exposure, either the gap closes toward the Linux control or
/// the premise is recorded as clock/double-pump and closed. The
/// verdict is a ratio decision only; the numbers themselves stay
/// in chat, never in the tree.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MemGapVerdict {
    /// EVEX selected and the gap closed within the noise band.
    GapClosed,
    /// EVEX selected but the gap stands: clock/datapath, stop
    /// optimising selection.
    ClockOrDatapath,
    /// EVEX not selected: the measurement cannot decide yet.
    SelectionUnproven,
}

/// Decide the mem-gap verdict from the selection state and the
/// post-exposure gap ratio in permille (1000 = parity with the
/// same-day Linux control).
pub fn mem_gap_verdict(evex_selected: bool, gap_permille: u32) -> MemGapVerdict {
    if !evex_selected {
        return MemGapVerdict::SelectionUnproven;
    }
    if gap_permille <= 1100 {
        MemGapVerdict::GapClosed
    } else {
        MemGapVerdict::ClockOrDatapath
    }
}

#[cfg(test)]
mod lane9_avx512_remainder_tests {
    use super::*;

    #[test]
    fn admission_guard_first() {
        assert_eq!(
            kernel_avx512_admission(true, true, false, true, true, true),
            KernelAvx512Admission::AdmitWideSection
        );
        assert_eq!(
            kernel_avx512_admission(true, true, false, true, true, false),
            KernelAvx512Admission::RefuseOutsideSection
        );
        assert_eq!(
            kernel_avx512_admission(true, true, true, true, false, true),
            KernelAvx512Admission::FallBackAvx2
        );
        assert_eq!(
            kernel_avx512_admission(false, false, false, false, false, false),
            KernelAvx512Admission::FallBackPortable
        );
    }

    #[test]
    fn zmm_gate_aggregation() {
        use ZmmLegOutcome::*;
        assert_eq!(zmm_gate(Pass, Pass, Pass, Pass), ZmmGate::Usable);
        assert_eq!(zmm_gate(Pass, Pass, Pass, Owed), ZmmGate::AwaitingLegs);
        assert_eq!(
            zmm_gate(Pass, Fail, Pass, Owed),
            ZmmGate::Failed(ZmmLeg::Migration)
        );
        assert_eq!(
            zmm_gate(
                SkippedNoAvx512,
                SkippedNoAvx512,
                SkippedNoAvx512,
                SkippedNoAvx512
            ),
            ZmmGate::NotExposed
        );
    }

    #[test]
    fn diagnosis_and_gap() {
        assert_eq!(
            glibc_evex_diagnosis(None, None),
            GlibcEvexDiagnosis::Unprobed
        );
        assert_eq!(
            glibc_evex_diagnosis(Some(false), Some(false)),
            GlibcEvexDiagnosis::CpuDoesNotExpose
        );
        assert_eq!(
            glibc_evex_diagnosis(Some(true), Some(false)),
            GlibcEvexDiagnosis::KernelDroppedXcr0
        );
        assert_eq!(
            glibc_evex_diagnosis(Some(true), Some(true)),
            GlibcEvexDiagnosis::SelectsEvex
        );
        assert_eq!(mem_gap_verdict(true, 1050), MemGapVerdict::GapClosed);
        assert_eq!(mem_gap_verdict(true, 1400), MemGapVerdict::ClockOrDatapath);
        assert_eq!(
            mem_gap_verdict(false, 1000),
            MemGapVerdict::SelectionUnproven
        );
    }
}

// ── Closes-whole consumer wiring (#3110, #3108, #3106, #3109) ───────
// `choose_memcpy` now consumes the guard-first admission directly.
// This consumer ties the remaining verdicts together: AVX-512 is
// usable in-kernel only when admission admits and the ZMM gate
// passes; glibc EVEX selection is diagnosed from CPUID/XCR0 probe
// state; the mem-gap verdict apportions any remainder to clock or
// datapath. Silicon legs (7600X-host probe, S3 cycle, mem-suite
// rerun) stay Daniel-side, named not faked; numbers stay in chat.

/// AVX-512 programme consumer verdict.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Avx512Consumer {
    /// In-kernel EVEX admission for this use.
    pub admission: KernelAvx512Admission,
    /// ZMM/opmask preservation gate over all legs.
    pub zmm_gate: ZmmGate,
    /// Why glibc does or does not select EVEX.
    pub glibc: GlibcEvexDiagnosis,
    /// Memory-gap verdict after exposure.
    pub mem_gap: MemGapVerdict,
    /// EVEX may run: admitted inside the wide section and every
    /// preservation leg passed.
    pub evex_usable: bool,
}

/// Build the AVX-512 consumer verdict from probe and leg state.
#[allow(clippy::too_many_arguments)]
pub fn avx512_consumer(
    cpu_avx512: bool,
    xcr0_zmm_enabled: bool,
    prefer_ymm: bool,
    avx2_usable: bool,
    in_wide_section: bool,
    preemption: ZmmLegOutcome,
    migration: ZmmLegOutcome,
    signal: ZmmLegOutcome,
    s3: ZmmLegOutcome,
    cpuid_avx512f: Option<bool>,
    xcr0_bits_5_7: Option<bool>,
    gap_permille: u32,
) -> Avx512Consumer {
    let admission = kernel_avx512_admission(
        cpu_avx512,
        xcr0_zmm_enabled,
        prefer_ymm,
        avx2_usable,
        true,
        in_wide_section,
    );
    let gate = zmm_gate(preemption, migration, signal, s3);
    let glibc = glibc_evex_diagnosis(cpuid_avx512f, xcr0_bits_5_7);
    Avx512Consumer {
        admission,
        zmm_gate: gate,
        glibc,
        mem_gap: mem_gap_verdict(glibc == GlibcEvexDiagnosis::SelectsEvex, gap_permille),
        evex_usable: admission == KernelAvx512Admission::AdmitWideSection
            && gate == ZmmGate::Usable,
    }
}

#[cfg(test)]
mod closes_avx512_wiring_tests {
    use super::*;

    #[test]
    fn consumer_requires_admission_and_gate() {
        use ZmmLegOutcome::*;
        let c = avx512_consumer(
            true,
            true,
            false,
            true,
            true,
            Pass,
            Pass,
            Pass,
            Pass,
            Some(true),
            Some(true),
            1050,
        );
        assert!(c.evex_usable);
        assert_eq!(c.mem_gap, MemGapVerdict::GapClosed);
        // S3 leg owed: gate stays open, EVEX not yet usable.
        let c = avx512_consumer(
            true,
            true,
            false,
            true,
            true,
            Pass,
            Pass,
            Pass,
            Owed,
            Some(true),
            Some(true),
            1400,
        );
        assert!(!c.evex_usable);
        assert_eq!(c.zmm_gate, ZmmGate::AwaitingLegs);
        assert_eq!(c.mem_gap, MemGapVerdict::ClockOrDatapath);
        // Unprobed host: no diagnosis asserted.
        let c = avx512_consumer(
            false,
            false,
            false,
            true,
            false,
            SkippedNoAvx512,
            SkippedNoAvx512,
            SkippedNoAvx512,
            SkippedNoAvx512,
            None,
            None,
            1000,
        );
        assert_eq!(c.glibc, GlibcEvexDiagnosis::Unprobed);
        assert_eq!(c.mem_gap, MemGapVerdict::SelectionUnproven);
    }
}
