// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! XSAVE state-component management.
//!
//! Spec: `arch/specification/modern-cpu.md` §2.
//!
//! Detects which extended state components the CPU advertises
//! (AVX, AVX-512, AMX, PKRU, ...) and exposes XCR0 / IA32_XSS
//! enable + XSAVE / XRSTOR instruction wrappers.

#![cfg(target_arch = "x86_64")]
#![allow(dead_code)]

use crate::x86_64::cpuid::cpuid;
use crate::x86_64::msr::{rdmsr, wrmsr_or_gp};
use core::sync::atomic::{compiler_fence, Ordering};

pub const MSR_IA32_XSS: u32 = 0x0DA0;

// XCR0 / XSS component bits.
pub const XSAVE_X87: u64 = 1 << 0;
pub const XSAVE_SSE: u64 = 1 << 1;
pub const XSAVE_AVX: u64 = 1 << 2;
pub const XSAVE_BNDREG: u64 = 1 << 3; // MPX bound registers (legacy)
pub const XSAVE_BNDCSR: u64 = 1 << 4; // MPX cfg + status (legacy)
pub const XSAVE_AVX512_OPMASK: u64 = 1 << 5;
pub const XSAVE_AVX512_ZMM_HI: u64 = 1 << 6;
pub const XSAVE_AVX512_HI16: u64 = 1 << 7;
pub const XSAVE_PT: u64 = 1 << 8; // Intel PT (XSS-only)
pub const XSAVE_PKRU: u64 = 1 << 9;
pub const XSAVE_AMX_TILECFG: u64 = 1 << 17;
pub const XSAVE_AMX_TILEDATA: u64 = 1 << 18;

// AVX-512 group: opmask + ZMM_Hi + Hi16_ZMM are the three
// components the OS must enable together for AVX-512 to work.
pub const XSAVE_AVX512_GROUP: u64 = XSAVE_AVX512_OPMASK | XSAVE_AVX512_ZMM_HI | XSAVE_AVX512_HI16;

// AMX group: tilecfg + tiledata.
pub const XSAVE_AMX_GROUP: u64 = XSAVE_AMX_TILECFG | XSAVE_AMX_TILEDATA;

/// Components enabled for ordinary tasks at boot. AMX is deliberately
/// excluded: its tile-data component is larger than the fixed per-task save
/// area on current CPUs and Linux treats it as opt-in via
/// `ARCH_REQ_XCOMP_PERM`, rather than enabling it for every process.
pub const DEFAULT_USER_COMPONENTS: u64 =
    XSAVE_X87 | XSAVE_SSE | XSAVE_AVX | XSAVE_AVX512_GROUP | XSAVE_PKRU;

#[derive(Copy, Clone, Debug, Default)]
pub struct XsaveCaps {
    pub xcr0_supported: u64,
    pub xss_supported: u64,
    pub area_size_xcr0: u32,
    pub area_size_xcr0_xss: u32,
    pub xsaveopt: bool,
    pub xsavec: bool,
    pub xsaves: bool,
    pub xgetbv1: bool,
    pub avx: bool,
    pub avx512: bool,
    pub amx: bool,
    pub pkru: bool,
}

pub fn caps() -> XsaveCaps {
    // SAFETY: leaf 0 always defined.
    let max = unsafe { cpuid(0, 0).0 };
    if max < 0x0D {
        return XsaveCaps::default();
    }
    // SAFETY: leaf 0x0D valid.
    let (eax_0, ebx_0, ecx_0, edx_0) = unsafe { cpuid(0x0D, 0) };
    let xcr0_supp = ((edx_0 as u64) << 32) | eax_0 as u64;
    let area_xcr0 = ecx_0;
    // SAFETY: sub-leaf 1 valid when 0 returned non-zero.
    let (eax_1, ebx_1, ecx_1, edx_1) = unsafe { cpuid(0x0D, 1) };
    let xss_supp = ((edx_1 as u64) << 32) | ecx_1 as u64;
    let area_xss = ebx_1;
    let xsaveopt = eax_1 & (1 << 0) != 0;
    let xsavec = eax_1 & (1 << 1) != 0;
    let xgetbv1 = eax_1 & (1 << 2) != 0;
    let xsaves = eax_1 & (1 << 3) != 0;
    let _ = ebx_0;
    XsaveCaps {
        xcr0_supported: xcr0_supp,
        xss_supported: xss_supp,
        area_size_xcr0: area_xcr0,
        area_size_xcr0_xss: area_xss,
        xsaveopt,
        xsavec,
        xsaves,
        xgetbv1,
        avx: xcr0_supp & XSAVE_AVX != 0,
        avx512: (xcr0_supp & XSAVE_AVX512_GROUP) == XSAVE_AVX512_GROUP,
        amx: (xcr0_supp & XSAVE_AMX_GROUP) == XSAVE_AMX_GROUP,
        pkru: xcr0_supp & XSAVE_PKRU != 0,
    }
}

/// Read XCR0 via `XGETBV ECX = 0`.
///
/// # Safety
/// CR4.OSXSAVE must be set (NARF boot validation enforces this).
pub unsafe fn read_xcr0() -> u64 {
    let lo: u32;
    let hi: u32;
    compiler_fence(Ordering::SeqCst);
    // SAFETY: caller asserts CR4.OSXSAVE is enabled.
    unsafe {
        core::arch::asm!(
            "xgetbv",
            in("ecx") 0u32,
            out("eax") lo,
            out("edx") hi,
            options(nomem, nostack, preserves_flags),
        );
    }
    compiler_fence(Ordering::SeqCst);
    ((hi as u64) << 32) | lo as u64
}

/// Write XCR0 via `XSETBV ECX = 0`.
///
/// # Safety
/// CR4.OSXSAVE = 1; `v` only contains bits set in
/// `caps().xcr0_supported`.
pub unsafe fn write_xcr0(v: u64) {
    let lo = v as u32;
    let hi = (v >> 32) as u32;
    compiler_fence(Ordering::SeqCst);
    // SAFETY: caller asserts CR4.OSXSAVE is enabled and `v` is supported.
    unsafe {
        core::arch::asm!(
            "xsetbv",
            in("ecx") 0u32,
            in("eax") lo,
            in("edx") hi,
            options(nomem, nostack, preserves_flags),
        );
    }
    compiler_fence(Ordering::SeqCst);
}

/// Read `IA32_XSS`.
///
/// # Safety
/// CPL = 0; XSAVES supported (`caps().xsaves == true`).
pub unsafe fn read_xss() -> u64 {
    // SAFETY: caller-asserted.
    unsafe { rdmsr(MSR_IA32_XSS) }
}

/// Write `IA32_XSS`. Internally gates on `caps().xsaves` —
/// IA32_XSS doesn't exist if XSAVES isn't supported, and writing
/// it would `#GP`. Bits outside `caps().xss_supported` would also
/// `#GP` (reserved-bit violation); `wrmsr_or_gp` catches both.
///
/// # Safety
/// CPL = 0.
pub unsafe fn write_xss(v: u64) {
    let c = caps();
    if !c.xsaves {
        return;
    }
    let _ = wrmsr_or_gp(MSR_IA32_XSS, v & c.xss_supported);
}

/// Return the default XCR0 mask for a supported-component bitmap.
///
/// AVX-512's three components are all-or-nothing. A malformed or virtualised
/// CPUID bitmap exposing only part of the group must not produce an invalid
/// XSETBV value.
pub const fn default_xcr0_mask(supported: u64) -> u64 {
    let mut mask = supported & DEFAULT_USER_COMPONENTS;
    if mask & XSAVE_X87 == 0 {
        return 0;
    }
    if mask & XSAVE_SSE == 0 {
        mask &= !(XSAVE_AVX | XSAVE_AVX512_GROUP);
    } else if mask & XSAVE_AVX == 0 || mask & XSAVE_AVX512_GROUP != XSAVE_AVX512_GROUP {
        mask &= !XSAVE_AVX512_GROUP;
    }
    mask
}

/// Standard-format XSAVE bytes required for `mask`.
///
/// CPUID.(0Dh,n) gives the standard-format offset and size of component `n`.
/// This must be computed for the *selected* mask: CPUID.(0Dh,0).ECX describes
/// every supported user component and can therefore include an 8 KiB AMX
/// tile-data area even when AMX is disabled in XCR0.
pub fn area_size_for_mask(mask: u64) -> usize {
    if mask == 0 {
        return 0;
    }
    let mut bytes = 576usize; // 512-byte legacy region + 64-byte XSAVE header.
    for component in 2..64 {
        if mask & (1u64 << component) == 0 {
            continue;
        }
        // SAFETY: CPUID is always legal; unsupported sub-leaves return zero.
        let (size, offset, _, _) = unsafe { cpuid(0x0D, component as u32) };
        bytes = bytes.max((offset as usize).saturating_add(size as usize));
    }
    bytes
}

/// Default boot policy: enable the ordinary user components that the CPU
/// advertises and that NARF saves on every task switch. AMX remains disabled
/// until an explicit per-process permission ABI and dynamically-sized save
/// areas exist.
///
/// # Safety
/// CR4.OSXSAVE = 1.
pub unsafe fn enable_default() {
    let c = caps();
    let mut v = default_xcr0_mask(c.xcr0_supported);
    if area_size_for_mask(v) > FPU_AREA_SIZE {
        // AVX-512 is optional and is the only default group large enough to
        // push the image near the fixed-area limit. Preserve AVX/SSE rather
        // than advertising state that task switching cannot save.
        v &= !XSAVE_AVX512_GROUP;
    }
    if area_size_for_mask(v) > FPU_AREA_SIZE {
        // Preserve the architectural x87/SSE baseline on an unusual virtual
        // CPU with sparse component offsets. Software must observe XCR0
        // before selecting AVX, just as on Linux.
        v &= !(XSAVE_AVX | XSAVE_AVX512_GROUP | XSAVE_PKRU);
    }
    // SAFETY: caller-asserted; v is supported subset.
    unsafe {
        write_xcr0(v);
    }
}

/// Save the components selected by `mask` into `buf`.
///
/// # Safety
/// XSAVE is enabled, CR0.TS and CR0.EM are clear, and `mask` is a
/// subset of XCR0. `buf` is a writable 64-byte-aligned standard-format
/// XSAVE area large enough for the header and all selected components.
pub unsafe fn xsave(buf: *mut u8, mask: u64) {
    let lo = mask as u32;
    let hi = (mask >> 32) as u32;
    // SAFETY: caller-asserted.
    unsafe {
        core::arch::asm!(
            "xsave [{p}]",
            p = in(reg) buf,
            in("eax") lo,
            in("edx") hi,
            options(nostack, preserves_flags),
        );
    }
}

/// Save the selected state components in standard format using XSAVEOPT's
/// modified-state optimization.
///
/// # Safety
/// `caps().xsaveopt == true`. `buf` is a valid 64-byte-aligned standard
/// XSAVE area for `mask`, and `mask` is a subset of XCR0.
#[inline]
unsafe fn xsaveopt(buf: *mut u8, mask: u64) {
    let lo = mask as u32;
    let hi = (mask >> 32) as u32;
    // SAFETY: caller establishes the CPUID, buffer, and mask preconditions.
    unsafe {
        core::arch::asm!(
            "xsaveopt [{p}]",
            p = in(reg) buf,
            in("eax") lo,
            in("edx") hi,
            options(nostack, preserves_flags),
        );
    }
}

/// Save the components selected by `mask` into `buf` using the compacted
/// format (`XSAVEC`). The compacted format packs only the enabled components
/// (no gaps for disabled ones) and stamps `XCOMP_BV` bit 63 in the header, so a
/// plain `XRSTOR` auto-detects the layout.
///
/// # Safety
/// `caps().xsavec == true`. `buf` is at least `caps().area_size_xcr0` bytes,
/// 64-byte aligned. `mask` ⊆ XCR0.
pub unsafe fn xsavec(buf: *mut u8, mask: u64) {
    let lo = mask as u32;
    let hi = (mask >> 32) as u32;
    // SAFETY: caller-asserted.
    unsafe {
        core::arch::asm!(
            "xsavec [{p}]",
            p = in(reg) buf,
            in("eax") lo,
            in("edx") hi,
            options(nostack, preserves_flags),
        );
    }
}

/// Restore the components selected by `mask` from `buf`.
///
/// # Safety
/// `buf` was produced by a matching `xsave` (same components,
/// same kind: standard/compacted).
pub unsafe fn xrstor(buf: *const u8, mask: u64) {
    let lo = mask as u32;
    let hi = (mask >> 32) as u32;
    // SAFETY: caller-asserted.
    unsafe {
        core::arch::asm!(
            "xrstor [{p}]",
            p = in(reg) buf,
            in("eax") lo,
            in("edx") hi,
            options(nostack, preserves_flags),
        );
    }
}

// ── Per-task FPU context save/restore ───────────────────────────────
//
// Every user task carries a fixed-size FPU save area (see the userspace
// `FpuArea`). The kernel `FXSAVE`s it on every trap-return and `FXRSTOR`s
// it before every user entry so a task's SIMD state survives preemption +
// migration. `FXSAVE` only covers x87 + SSE (the first 512 bytes) — so an
// AVX / AVX-512 program (e.g. glibc, which uses `zmm` in startup) loses its
// upper-register state across a context switch, corrupting in-flight
// computation. `XSAVE`/`XRSTOR` with the boot-enabled `XCR0` mask covers the
// full enabled state instead.

/// Fixed per-task FPU save-area size. Must be at least the standard `XSAVE`
/// area for the boot-selected XCR0 mask and at least 512 bytes for `FXSAVE`.
/// Boot policy drops optional AVX-512 when the selected standard image would
/// exceed this single-page, 64-byte-aligned block. AMX is never selected by
/// default.
pub const FPU_AREA_SIZE: usize = 4096;

/// Boot-selected save mask. `0` ⇒ `XSAVE` unusable (no XSAVE CPU, or the area
/// wouldn't fit) ⇒ use the `FXSAVE`/`FXRSTOR` fallback. Non-zero ⇒ the
/// `XCR0` subset to `XSAVE`/`XRSTOR` (only the enabled components). Set once
/// on the BSP at boot; the value is identical on every (homogeneous) CPU.
static FPU_XSAVE_MASK: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Boot-selected standard-format save instruction. Published before
/// `FPU_XSAVE_MASK`, whose release/acquire pair makes this visible to every
/// later task switch.
static FPU_USE_XSAVEOPT: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// The components every task's FPU area holds, in the standard format: the
/// boot-selected `XCR0` mask, or 0 for the `FXSAVE` image of a CPU without a
/// usable `XSAVE` (Linux `fpu_user_cfg.max_features`, or no `use_xsave()`).
pub fn task_xfeatures() -> u64 {
    FPU_XSAVE_MASK.load(core::sync::atomic::Ordering::Acquire)
}

/// Whether PKRU is in use (`XINUSE[9]`, the bit an `XSAVE` stores in
/// `XSTATE_BV`) for the thread running on this CPU, whose PKRU is `pkru`:
/// `XGETBV` with ECX = 1 where the CPU has it and XCR0 holds PKRU; otherwise
/// `pkru != 0` (PKRU's initial configuration is 0, and a PKRU that is not
/// in it is in use).
pub fn pkru_in_use(pkru: u32) -> bool {
    static XGETBV1: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);
    let known = match XGETBV1.load(Ordering::Relaxed) {
        0 => {
            // XGETBV needs CR4.OSXSAVE, which a task mask with PKRU implies.
            let has = task_xfeatures() & XSAVE_PKRU != 0 && caps().xgetbv1;
            XGETBV1.store(if has { 2 } else { 1 }, Ordering::Relaxed);
            has
        }
        v => v == 2,
    };
    if !known {
        return pkru != 0;
    }
    let lo: u32;
    compiler_fence(Ordering::SeqCst);
    // SAFETY: CR4.OSXSAVE is set and the CPU has XGETBV with ECX = 1
    // (CPUID.(EAX=0DH,ECX=1):EAX[2]); it only reads XCR0 & XINUSE.
    unsafe {
        core::arch::asm!(
            "xgetbv",
            in("ecx") 1u32,
            out("eax") lo,
            out("edx") _,
            options(nomem, nostack, preserves_flags),
        );
    }
    compiler_fence(Ordering::SeqCst);
    lo & (1 << 9) != 0
}

/// `mxcsr_feature_mask` (`fpu__init_system_mxcsr`): the MXCSR bits this CPU
/// implements, which `FXSAVE` stores in the MXCSR_MASK field of a zeroed
/// area, or `0xffbf` from a CPU that leaves the field 0. Read on the first
/// call and kept (Linux reads it once, on the boot CPU).
pub fn mxcsr_feature_mask() -> u32 {
    static MASK: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    let known = MASK.load(Ordering::Relaxed);
    if known != 0 {
        return known;
    }
    #[repr(C, align(16))]
    struct FxArea([u8; 512]);
    let mut area = FxArea([0; 512]);
    compiler_fence(Ordering::SeqCst);
    // SAFETY: a 512-byte, 16-byte-aligned area on this stack; CR4.OSFXSR is
    // set at boot before any task runs. FXSAVE only reads the FPU state.
    unsafe {
        core::arch::asm!(
            "fxsave64 [{0}]",
            in(reg) area.0.as_mut_ptr(),
            options(nostack, preserves_flags)
        );
    }
    compiler_fence(Ordering::SeqCst);
    let mask = match u32::from_le_bytes([area.0[28], area.0[29], area.0[30], area.0[31]]) {
        0 => 0x0000_ffbf,
        mask => mask,
    };
    MASK.store(mask, Ordering::Relaxed);
    mask
}

/// `(offset, size)` of component `n` (2..63) in the standard-format `XSAVE`
/// image (`xstate_offsets[n]`, `xstate_sizes[n]`): CPUID.(0Dh,n).EBX and EAX.
/// The legacy components are `(0, 160)` for x87 and `(160, 256)` for SSE.
pub fn component_layout(n: u32) -> (usize, usize) {
    match n {
        0 => (0, 160),
        1 => (160, 256),
        _ => {
            // SAFETY: CPUID is always legal; an unsupported sub-leaf is zero.
            let (size, offset, _, _) = unsafe { cpuid(0x0D, n) };
            (offset as usize, size as usize)
        }
    }
}

/// Decide the per-task FPU save method. Call ONCE at boot AFTER
/// [`enable_default`] (which sets `XCR0`) and with `CR4.OSXSAVE` set. Selects
/// `XSAVE` (recording the enabled-component mask) when the CPU supports it and
/// the standard area fits [`FPU_AREA_SIZE`]; otherwise leaves the `FXSAVE`
/// fallback in place.
///
/// # Safety
/// `CR4.OSXSAVE = 1` (so `XGETBV` won't `#GP`).
pub unsafe fn init_task_fpu() {
    // Save/restore only the components actually enabled in XCR0.
    // SAFETY: caller asserts CR4.OSXSAVE=1.
    let mask = unsafe { read_xcr0() };
    if mask != 0 && area_size_for_mask(mask) <= FPU_AREA_SIZE {
        FPU_USE_XSAVEOPT.store(caps().xsaveopt, core::sync::atomic::Ordering::Relaxed);
        FPU_XSAVE_MASK.store(mask, core::sync::atomic::Ordering::Release);
    }
}

/// Save the current CPU's FPU state into `buf` (≥ [`FPU_AREA_SIZE`] bytes,
/// 64-byte aligned). Uses standard-format `XSAVE` when [`init_task_fpu`]
/// selected an XSAVE mask; otherwise `FXSAVE`.
///
/// # Safety
/// `buf` is a valid, correctly-sized, 64-byte-aligned FPU area.
#[inline]
pub unsafe fn fpu_save(buf: *mut u8) {
    let mask = FPU_XSAVE_MASK.load(core::sync::atomic::Ordering::Acquire);
    if mask != 0 {
        // SAFETY: buf sized/aligned per caller; mask ⊆ enabled XCR0. The
        // XSAVEOPT flag was derived from CPUID and published before `mask`.
        unsafe {
            if FPU_USE_XSAVEOPT.load(core::sync::atomic::Ordering::Relaxed) {
                xsaveopt(buf, mask);
            } else {
                xsave(buf, mask);
            }
        }
    } else {
        // SAFETY: buf ≥ 512 bytes, 16-byte aligned (64 ⊇ 16); CR4.OSFXSR set.
        unsafe { fxsave(buf) };
    }
}

/// Whether tasks may use AVX-512: the CPU has it and its state is switched.
pub fn avx512_enabled() -> bool {
    let mask = FPU_XSAVE_MASK.load(core::sync::atomic::Ordering::Acquire);
    mask & XSAVE_AVX512_GROUP == XSAVE_AVX512_GROUP
}

/// Whether the image that [`fpu_save`] made has AVX-512 state in use
/// (`header.xfeatures & XFEATURE_MASK_AVX512`).
///
/// # Safety
/// `buf` was filled by [`fpu_save`].
#[inline]
pub unsafe fn saved_avx512(buf: *const u8) -> bool {
    /// XSTATE_BV, the first word of the XSAVE header.
    const XSTATE_BV: usize = 512;
    if !avx512_enabled() {
        return false;
    }
    // SAFETY: with a mask the image is an XSAVE one, at least 576 bytes and
    // aligned to 64.
    let in_use = unsafe { buf.add(XSTATE_BV).cast::<u64>().read() };
    in_use & XSAVE_AVX512_GROUP != 0
}

/// Restore the current CPU's FPU state from `buf`. Mirror of [`fpu_save`].
///
/// # Safety
/// `buf` was produced by a matching [`fpu_save`] (or is a reset image with a
/// zeroed `XSAVE` header + seeded legacy FCW/MXCSR).
#[inline]
pub unsafe fn fpu_restore(buf: *const u8) {
    let mask = FPU_XSAVE_MASK.load(core::sync::atomic::Ordering::Acquire);
    if mask != 0 {
        // SAFETY: buf produced by a matching xsave (standard format, header 0
        // for a reset image); mask ⊆ enabled XCR0.
        unsafe { xrstor(buf, mask) };
    } else {
        // SAFETY: buf is a valid FXSAVE image; CR4.OSFXSR set.
        unsafe { fxrstor(buf) };
    }
}

/// Legacy `FXSAVE` of the x87 + SSE state (512-byte image). The
/// no-XSAVE tier of [`fpu_save`], exposed crate-internally for the
/// kernel-FPU guard, which must select the save instruction from its
/// own grant decision rather than the boot mask alone.
///
/// # Safety
/// `buf` is at least 512 bytes and 16-byte aligned; `CR4.OSFXSR`
/// set and `CR0.TS`/`CR0.EM` clear.
#[inline]
pub(crate) unsafe fn fxsave(buf: *mut u8) {
    // SAFETY: caller-asserted buffer and control-register state.
    unsafe {
        core::arch::asm!("fxsave [{p}]", p = in(reg) buf, options(nostack, preserves_flags));
    }
}

/// Legacy `FXRSTOR`; mirror of [`fxsave`].
///
/// # Safety
/// `buf` was produced by a matching [`fxsave`]; `CR4.OSFXSR` set and
/// `CR0.TS`/`CR0.EM` clear.
#[inline]
pub(crate) unsafe fn fxrstor(buf: *const u8) {
    // SAFETY: caller-asserted image and control-register state.
    unsafe {
        core::arch::asm!("fxrstor [{p}]", p = in(reg) buf, options(nostack, preserves_flags));
    }
}
