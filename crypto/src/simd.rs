// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Kernel use of the x86 SSE register file, for the AES-NI and SHA-NI
//! paths.
//!
//! The kernel builds soft-float and `kernel_switch` saves no XMM state. A
//! user task's FP/SIMD image is restored lazily under CR0.TS
//! (`narf_scheduler::stackful`). So while kernel code runs, `xmm0`-`xmm15`
//! either hold the current user task's live values, or TS is armed and the
//! first SSE instruction raises `#NM`, which kernel mode treats as a fault.
//! [`section`] is the one way this crate's assembly may touch them. It
//! does the job of Linux's `kernel_fpu_begin`/`kernel_fpu_end`
//! (`arch/x86/kernel/fpu/core.c`), in a different way:
//!
//! 1. Interrupts are masked for the whole section: no preemption, no
//!    migration, and nothing else on this CPU runs between the save and the
//!    restore.
//! 2. `materialize_current_user_fpu` is the scheduler's sanctioned boundary
//!    for clearing TS. It makes the user image live in the registers, or
//!    just clears TS when no user task owns them.
//! 3. `xmm0`-`xmm15` are saved to a stack buffer, `f` runs, and they are
//!    restored. Then the buffer is zeroed, so no key material is left in a
//!    register or on the stack.
//!
//! Linux saves the whole XSAVE image to the task and restores it on return
//! to user. Saving only `xmm0`-`xmm15` is enough here because every
//! instruction run inside a section is legacy-SSE encoded: those
//! instructions leave the upper YMM/ZMM bits, `xmm16`-`xmm31`, the mask
//! registers and MXCSR untouched. VEX/EVEX-encoded code (AVX, VAES) would
//! zero the upper bits and must never run in a [`section`]; it runs in a
//! [`section_wide`] instead, which saves the whole XSAVE image through
//! the kernel's FPU guard (`narf_arch::x86_64::kernel_fpu`).
//!
//! Sections are meant to be short. Callers split long work so that
//! interrupts stay masked for tens of microseconds at most.
//!
//! Loadable modules link this crate without the `kernel` feature and have
//! no scheduler to ask, so there [`available`] is false and every caller
//! takes its portable path. Host builds (this crate's unit tests, and
//! other crates' host tests that link it with `kernel`) run in user mode,
//! where the process owns its registers: the section only saves and
//! restores them. The kernel boundary is taken on `target_os = "none"`
//! only, as `narf_lib::sync` gates its interrupt masking.

// A loadable module (no `kernel` feature) and aarch64 never enter a section,
// so their builds read none of this.
#![cfg_attr(
    not(all(target_arch = "x86_64", any(test, feature = "kernel"))),
    allow(dead_code)
)]

#[cfg(target_arch = "x86_64")]
use core::sync::atomic::{AtomicU32, Ordering};

/// The x86 extensions the accelerated paths need. Every field is
/// false where no section can be entered ([`available`]); the VEX /
/// EVEX fields are also false unless the OS enabled the register
/// state in `XCR0` (they run only in [`section_wide`]).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Caps {
    /// AES-NI (CPUID.01H:ECX bit 25).
    pub aes: bool,
    /// SHA-NI (CPUID.(EAX=07H,ECX=0):EBX bit 29) together with SSSE3
    /// (`pshufb`, `palignr`; CPUID.01H:ECX bit 9) and SSE4.1 (`pblendw`;
    /// CPUID.01H:ECX bit 19). Covers SHA-1 and SHA-256.
    pub sha256: bool,
    /// PCLMULQDQ (CPUID.01H:ECX bit 1).
    pub pclmul: bool,
    /// SSSE3 (CPUID.01H:ECX bit 9).
    pub ssse3: bool,
    /// SSE4.1 (CPUID.01H:ECX bit 19).
    pub sse41: bool,
    /// SSE4.2 `crc32` (CPUID.01H:ECX bit 20).
    pub sse42: bool,
    /// AVX2 (CPUID.(7,0):EBX bit 5) with YMM state enabled.
    pub avx2: bool,
    /// BMI2 (CPUID.(7,0):EBX bit 8). Scalar; usable outside a section.
    pub bmi2: bool,
    /// ADX (CPUID.(7,0):EBX bit 19). Scalar; usable outside a section.
    pub adx: bool,
    /// VAES (CPUID.(7,0):ECX bit 9) with AVX2 usable.
    pub vaes: bool,
    /// VPCLMULQDQ (CPUID.(7,0):ECX bit 10) with AVX2 usable.
    pub vpclmulqdq: bool,
    /// GFNI (CPUID.(7,0):ECX bit 8).
    pub gfni: bool,
    /// AVX-512 F + VL + BW (CPUID.(7,0):EBX bits 16, 31, 30) with the
    /// opmask / ZMM_Hi256 / Hi16_ZMM state enabled.
    pub avx512: bool,
    /// SHA512 extension (CPUID.(7,1):EAX bit 0) with AVX2 usable.
    pub sha512: bool,
    /// AVX (CPUID.01H:ECX bit 28) with YMM state enabled: the VEX
    /// 128-bit encodings without AVX2 (Sandy Bridge, Bulldozer).
    pub avx: bool,
    /// An Intel core on which Linux prefers `ymm` to `zmm` code
    /// (`X86_FEATURE_PREFER_YMM`, set from `zmm_exclusion_list` in
    /// `arch/x86/kernel/cpu/intel.c`: Skylake-X, Ice Lake, Tiger Lake),
    /// where 512-bit code costs more in clock speed than it gains.
    /// A tuning hint, not a capability: `zmm` code still runs.
    pub prefer_ymm: bool,
    /// Intel Skylake-X (family 6, model 0x55): Linux keeps Poly1305 off
    /// its AVX-512 path there (`lib/crypto/x86/poly1305.h`).
    pub skylake_x: bool,
}

/// Bit layout of [`CAPS`]: bit `i` is the `i`-th field of [`Caps`]
/// in declaration order; bit 31 marks "probed".
#[cfg(target_arch = "x86_64")]
static CAPS: AtomicU32 = AtomicU32::new(0);

#[cfg(target_arch = "x86_64")]
const PROBED: u32 = 1 << 31;

/// Test hook: force the portable paths even where the CPU has the
/// extensions, so both paths can be compared on one machine. Kernel
/// tests run one at a time, so one flag serves them.
#[cfg(not(test))]
static FORCE_PORTABLE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

#[cfg(test)]
extern crate std;

// Host unit tests run in parallel threads: a shared flag set by one test
// would turn a vector path off under another test mid-run (an x25519
// ladder returning `None` between two rounds). Each test thread gets
// its own.
#[cfg(test)]
std::thread_local! {
    static FORCE_PORTABLE: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
}

/// What this CPU offers, probed once. All false where no section can be
/// entered ([`available`]).
pub(crate) fn caps() -> Caps {
    if !available() {
        return Caps::default();
    }
    #[cfg(target_arch = "x86_64")]
    {
        if portable_forced() {
            return Caps::default();
        }
        let mut bits = CAPS.load(Ordering::Relaxed);
        if bits == 0 {
            bits = PROBED | probe();
            CAPS.store(bits, Ordering::Relaxed);
        }
        let b = |i: u32| bits & (1 << i) != 0;
        Caps {
            aes: b(0),
            sha256: b(1),
            pclmul: b(2),
            ssse3: b(3),
            sse41: b(4),
            sse42: b(5),
            avx2: b(6),
            bmi2: b(7),
            adx: b(8),
            vaes: b(9),
            vpclmulqdq: b(10),
            gfni: b(11),
            avx512: b(12),
            sha512: b(13),
            avx: b(14),
            prefer_ymm: b(15),
            skylake_x: b(16),
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    Caps::default()
}

/// `XGETBV(0)` when the OS has set `CR4.OSXSAVE` (CPUID.01H:ECX bit
/// 27), else 0. `XGETBV` is unprivileged once `OSXSAVE` is on.
#[cfg(target_arch = "x86_64")]
fn xcr0(leaf1_ecx: u32) -> u64 {
    if leaf1_ecx & (1 << 27) == 0 {
        return 0;
    }
    let (lo, hi): (u32, u32);
    // SAFETY: CPUID reported OSXSAVE, so XGETBV with ECX = 0 is defined
    // at any privilege level and has no side effects.
    unsafe {
        core::arch::asm!(
            "xgetbv",
            in("ecx") 0u32,
            out("eax") lo,
            out("edx") hi,
            options(nomem, nostack, preserves_flags),
        );
    }
    (u64::from(hi) << 32) | u64::from(lo)
}

#[cfg(target_arch = "x86_64")]
fn probe() -> u32 {
    // SAFETY: CPUID leaves 0, 1 and 7 exist on every x86_64 CPU (leaf 7 is
    // checked against the maximum leaf first). `__cpuid_count` saves and
    // restores rbx around the instruction.
    let (ecx1, ebx7, ecx7, eax7_1, intel, sig) = unsafe {
        let l0 = core::arch::x86_64::__cpuid_count(0, 0);
        let max = l0.eax;
        // "GenuineIntel" in EBX, EDX, ECX.
        let intel = (l0.ebx, l0.edx, l0.ecx) == (0x756e_6547, 0x4965_6e69, 0x6c65_746e);
        let l1 = core::arch::x86_64::__cpuid_count(1, 0);
        let ecx = l1.ecx;
        let (ebx7, ecx7, sub_max) = if max >= 7 {
            let l = core::arch::x86_64::__cpuid_count(7, 0);
            (l.ebx, l.ecx, l.eax)
        } else {
            (0, 0, 0)
        };
        let eax7_1 = if max >= 7 && sub_max >= 1 {
            core::arch::x86_64::__cpuid_count(7, 1).eax
        } else {
            0
        };
        (ecx, ebx7, ecx7, eax7_1, intel, l1.eax)
    };
    let xcr0 = xcr0(ecx1);
    // XCR0: SSE (1), AVX (2); AVX-512 opmask (5), ZMM_Hi256 (6),
    // Hi16_ZMM (7).
    let os_avx = xcr0 & 0b110 == 0b110;
    let os_avx512 = os_avx && xcr0 & 0xE0 == 0xE0;
    let bit = |r: u32, i: u32| r & (1 << i) != 0;
    let aes = bit(ecx1, 25);
    let pclmul = bit(ecx1, 1);
    let ssse3 = bit(ecx1, 9);
    let sse41 = bit(ecx1, 19);
    let sse42 = bit(ecx1, 20);
    let avx = bit(ecx1, 28) && os_avx;
    let sha = bit(ebx7, 29) && ssse3 && sse41;
    let avx2 = avx && bit(ebx7, 5);
    let bmi2 = bit(ebx7, 8);
    let adx = bit(ebx7, 19);
    let vaes = avx2 && bit(ecx7, 9);
    let vpclmulqdq = avx2 && bit(ecx7, 10);
    let gfni = bit(ecx7, 8);
    let avx512 = avx2 && os_avx512 && bit(ebx7, 16) && bit(ebx7, 31) && bit(ebx7, 30);
    let sha512 = avx2 && bit(eax7_1, 0);
    // Family 6 display model: extended model (bits 19:16) above model
    // (bits 7:4).
    let family = (sig >> 8) & 0xf;
    let model = ((sig >> 4) & 0xf) | ((sig >> 12) & 0xf0);
    let intel6 = |models: &[u32]| intel && family == 6 && models.contains(&model);
    // Linux `zmm_exclusion_list`: Skylake-X, Ice Lake X / D / client /
    // L / NNPI, Tiger Lake L / client (intel-family.h).
    let prefer_ymm = intel6(&[0x55, 0x6a, 0x6c, 0x7d, 0x7e, 0x9d, 0x8c, 0x8d]);
    let skylake_x = intel6(&[0x55]);
    [
        aes, sha, pclmul, ssse3, sse41, sse42, avx2, bmi2, adx, vaes, vpclmulqdq, gfni, avx512,
        sha512, avx, prefer_ymm, skylake_x,
    ]
    .iter()
    .enumerate()
    .fold(0u32, |acc, (i, &on)| acc | (u32::from(on) << i))
}

/// Whether this build may enter a section at all: the kernel with its
/// scheduler, or a host unit test.
pub(crate) const fn available() -> bool {
    cfg!(all(target_arch = "x86_64", any(test, feature = "kernel")))
}

/// Test hook: while set, [`caps`] reports nothing, so every caller takes
/// its portable path. The aarch64 NEON paths, which need no section,
/// consult [`portable_forced`] instead.
#[doc(hidden)]
pub fn force_portable_for_test(on: bool) {
    #[cfg(not(test))]
    FORCE_PORTABLE.store(on, core::sync::atomic::Ordering::Relaxed);
    #[cfg(test)]
    FORCE_PORTABLE.with(|f| f.set(on));
}

/// Whether [`force_portable_for_test`] is in effect, on every arch.
/// Scalar fast paths that need no section (the radix-2^64 Poly1305) and
/// the aarch64 NEON paths honour it too.
pub(crate) fn portable_forced() -> bool {
    #[cfg(not(test))]
    return FORCE_PORTABLE.load(core::sync::atomic::Ordering::Relaxed);
    #[cfg(test)]
    return FORCE_PORTABLE.with(|f| f.get());
}

/// Sixteen saved XMM registers. 16-byte aligned for `movdqa`.
#[cfg(all(target_arch = "x86_64", any(test, feature = "kernel")))]
#[repr(C, align(16))]
struct XmmSave([u8; 256]);

/// Run `f` with `xmm0`-`xmm15` free for this crate's legacy-SSE assembly.
/// Only call it when [`caps`] reported the extension `f` uses.
#[cfg(all(target_arch = "x86_64", any(test, feature = "kernel")))]
pub(crate) fn section<R>(f: impl FnOnce() -> R) -> R {
    #[cfg(all(feature = "kernel", not(test), target_os = "none"))]
    {
        narf_lib::sync::without_interrupts(|| {
            // Clears CR0.TS through the scheduler, keeping its mirror in
            // step, and makes the current user image live if there is one.
            let _ = narf_scheduler::stackful::materialize_current_user_fpu();
            run_saved(f)
        })
    }
    #[cfg(any(test, not(target_os = "none")))]
    {
        run_saved(f)
    }
}

/// Run `f` with the whole SIMD register file free for this crate's
/// VEX / EVEX assembly: `xmm`/`ymm` 0–15, and with `avx512` also
/// `zmm` 0–31 and `k0`–`k7`. Returns `None`, without running `f`, when
/// the level cannot be granted. Only call it when [`caps`] reported the
/// extensions `f` uses (`avx2`, `vaes`, `vpclmulqdq`, `avx512`, …).
///
/// In the kernel this is `narf_arch::x86_64::kernel_fpu::with_simd`: the
/// full enabled XSAVE image is saved to the stack and restored with
/// `XRSTOR`, interrupts stay masked throughout, `CR0.TS` comes back as
/// found, and nested sections save only once. Like [`section`], keep
/// each call short: split bulk work into chunks of a few KiB.
///
/// The assembly inside names its registers in the template and declares
/// the `xmm` aliases it clobbers. The kernel target is soft-float and
/// host tests build without AVX, so the compiler never allocates the
/// upper halves or `zmm16`–`zmm31` itself.
#[cfg(all(target_arch = "x86_64", any(test, feature = "kernel")))]
#[allow(dead_code)] // Entered by the AVX2 / VAES / AVX-512 back ends.
pub(crate) fn section_wide<R>(avx512: bool, f: impl FnOnce() -> R) -> Option<R> {
    #[cfg(all(feature = "kernel", not(test), target_os = "none"))]
    {
        use narf_arch::x86_64::kernel_fpu::{with_simd, SimdLevel};
        let level = if avx512 {
            SimdLevel::Avx512
        } else {
            SimdLevel::Avx
        };
        with_simd(level, f).ok()
    }
    #[cfg(any(test, not(target_os = "none")))]
    {
        let _ = avx512;
        Some(f())
    }
}

#[cfg(all(target_arch = "x86_64", any(test, feature = "kernel")))]
fn run_saved<R>(f: impl FnOnce() -> R) -> R {
    let mut save = XmmSave([0; 256]);
    let p = save.0.as_mut_ptr();
    // SAFETY: `p` names 256 writable bytes, 16-byte aligned. TS is clear
    // (the kernel section materialized first; user mode never has it set),
    // so the stores cannot fault.
    unsafe {
        core::arch::asm!(
            "movdqa [{p}], xmm0",
            "movdqa [{p} + 16], xmm1",
            "movdqa [{p} + 32], xmm2",
            "movdqa [{p} + 48], xmm3",
            "movdqa [{p} + 64], xmm4",
            "movdqa [{p} + 80], xmm5",
            "movdqa [{p} + 96], xmm6",
            "movdqa [{p} + 112], xmm7",
            "movdqa [{p} + 128], xmm8",
            "movdqa [{p} + 144], xmm9",
            "movdqa [{p} + 160], xmm10",
            "movdqa [{p} + 176], xmm11",
            "movdqa [{p} + 192], xmm12",
            "movdqa [{p} + 208], xmm13",
            "movdqa [{p} + 224], xmm14",
            "movdqa [{p} + 240], xmm15",
            p = in(reg) p,
            options(nostack, preserves_flags),
        );
    }
    let r = f();
    // SAFETY: as above; every XMM register is declared clobbered, so the
    // compiler (on the host target, the only one that allocates them) keeps
    // nothing live in them across the restore.
    unsafe {
        core::arch::asm!(
            "movdqa xmm0, [{p}]",
            "movdqa xmm1, [{p} + 16]",
            "movdqa xmm2, [{p} + 32]",
            "movdqa xmm3, [{p} + 48]",
            "movdqa xmm4, [{p} + 64]",
            "movdqa xmm5, [{p} + 80]",
            "movdqa xmm6, [{p} + 96]",
            "movdqa xmm7, [{p} + 112]",
            "movdqa xmm8, [{p} + 128]",
            "movdqa xmm9, [{p} + 144]",
            "movdqa xmm10, [{p} + 160]",
            "movdqa xmm11, [{p} + 176]",
            "movdqa xmm12, [{p} + 192]",
            "movdqa xmm13, [{p} + 208]",
            "movdqa xmm14, [{p} + 224]",
            "movdqa xmm15, [{p} + 240]",
            p = in(reg) p,
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
            out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
            out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
            out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _,
            options(nostack, preserves_flags),
        );
    }
    zeroize::Zeroize::zeroize(&mut save.0);
    r
}

/// Fold a native-endian-word accumulator plus the sub-vector
/// remainder of `buf` to the RFC 1071 sum (see
/// [`ones_complement_sum`]).
#[cfg(any(
    all(target_arch = "x86_64", any(test, feature = "kernel")),
    all(target_arch = "aarch64", any(test, feature = "kernel"))
))]
pub(crate) fn fold_ones_complement(mut acc: u64, rem: &[u8]) -> u16 {
    let mut rem = rem;
    while rem.len() >= 2 {
        acc += u64::from(u16::from_ne_bytes([rem[0], rem[1]]));
        rem = &rem[2..];
    }
    if let [last] = rem {
        acc += u64::from(u16::from_ne_bytes([*last, 0]));
    }
    let s = (acc & 0xFFFF_FFFF) + (acc >> 32);
    let s = (s & 0xFFFF_FFFF) + (s >> 32);
    let mut s = s as u32;
    s = (s & 0xFFFF) + (s >> 16);
    s = (s & 0xFFFF) + (s >> 16);
    u16::from_be(s as u16)
}

/// RFC 1071 one's-complement sum of `buf` (big-endian 16-bit words,
/// odd trailing byte zero-padded), folded to 16 bits but not
/// complemented. `None` when no vector path is available; the
/// caller keeps its scalar path. This is the public seam for
/// non-crypto consumers (net's internet checksum, #3616): the
/// guard stays owned here, callers never touch SIMD state.
///
/// x86: AVX-512BW (`zmm`) where usable and not on a
/// `PREFER_YMM` core, else AVX2 (`ymm`), both inside
/// [`section_wide`]. `vpmaddwd` pair-sums signed 16-bit lanes,
/// so each word is biased by XOR `0x8000` first (signed value =
/// unsigned - 32768) and the scalar fold adds back 65536 per
/// pair. Sections process at most 16 KiB so interrupt masking
/// stays bounded and the signed 32-bit lanes cannot overflow
/// (512 blocks * 65536 magnitude per lane at `ymm` width, half
/// that at `zmm`).
///
/// aarch64: NEON `uaddlp` pairwise widening (no section needed:
/// exception entry saves the register file, see `crate::arch`).
///
/// The sub-vector remainder and the end-around-carry fold are
/// scalar, in native-endian word order undone by `u16::from_be`,
/// exactly as net's scalar sum.
pub fn ones_complement_sum(buf: &[u8]) -> Option<u16> {
    #[cfg(all(target_arch = "x86_64", any(test, feature = "kernel")))]
    {
        let caps = caps();
        if caps.avx512 && !caps.prefer_ymm {
            return ones_complement_sum_avx512(buf);
        }
        if caps.avx2 {
            return ones_complement_sum_avx2(buf);
        }
        None
    }
    #[cfg(all(target_arch = "aarch64", any(test, feature = "kernel")))]
    {
        crate::arch::aarch64::ones_complement_sum_neon(buf)
    }
    #[cfg(not(any(
        all(target_arch = "x86_64", any(test, feature = "kernel")),
        all(target_arch = "aarch64", any(test, feature = "kernel"))
    )))]
    {
        let _ = buf;
        None
    }
}

/// The AVX2 (`ymm`, 32 bytes/iteration) path of
/// [`ones_complement_sum`].
#[cfg(all(target_arch = "x86_64", any(test, feature = "kernel")))]
fn ones_complement_sum_avx2(buf: &[u8]) -> Option<u16> {
    let vector_len = buf.len() & !31;
    let mut acc: u64 = 0;
    let mut offset = 0;
    while offset < vector_len {
        let chunk_len = (vector_len - offset).min(16 * 1024);
        let chunk = &buf[offset..offset + chunk_len];
        let lanes = section_wide(false, || {
            let mut out = [0i32; 8];
            // SAFETY: inside a wide section on an AVX2 CPU
            // (checked by the caller); reads `chunk.len()` bytes
            // (a multiple of 32), writes 32 bytes to `out`.
            unsafe {
                core::arch::asm!(
                    "vpxor ymm0, ymm0, ymm0",
                    "vpcmpeqw ymm1, ymm1, ymm1",
                    "vpsrlw ymm1, ymm1, 15",
                    "vpcmpeqw ymm3, ymm3, ymm3",
                    "vpsllw ymm3, ymm3, 15",
                    "2:",
                    "vmovdqu ymm2, [{p}]",
                    "vpxor ymm2, ymm2, ymm3",
                    "vpmaddwd ymm2, ymm2, ymm1",
                    "vpaddd ymm0, ymm0, ymm2",
                    "add {p}, 32",
                    "sub {n}, 32",
                    "jnz 2b",
                    "vmovdqu [{o}], ymm0",
                    "vzeroupper",
                    p = inout(reg) chunk.as_ptr() => _,
                    n = inout(reg) chunk.len() => _,
                    o = in(reg) out.as_mut_ptr(),
                    out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
                    options(nostack),
                );
            }
            out
        })?;
        let pairs = (chunk_len / 4) as i64;
        let signed: i64 = lanes.iter().map(|&l| i64::from(l)).sum();
        acc += (signed + pairs * 65_536) as u64;
        offset += chunk_len;
    }
    Some(fold_ones_complement(acc, &buf[vector_len..]))
}

/// The AVX-512BW (`zmm`, 64 bytes/iteration) path of
/// [`ones_complement_sum`]: the AVX2 algorithm at double width,
/// in an AVX-512 wide section so `xmm16`-`xmm31`, the upper
/// ZMM bits and the mask registers are saved.
#[cfg(all(target_arch = "x86_64", any(test, feature = "kernel")))]
fn ones_complement_sum_avx512(buf: &[u8]) -> Option<u16> {
    let vector_len = buf.len() & !63;
    let mut acc: u64 = 0;
    let mut offset = 0;
    while offset < vector_len {
        let chunk_len = (vector_len - offset).min(16 * 1024);
        let chunk = &buf[offset..offset + chunk_len];
        let lanes = section_wide(true, || {
            let mut out = [0i32; 16];
            // SAFETY: inside an AVX-512 wide section on an
            // AVX-512BW CPU (checked by the caller); reads
            // (all-ones via vpternlogd: EVEX vpcmpeqw writes a
            // mask register, there is no zmm-destination form)
            // `chunk.len()` bytes (a multiple of 64), writes
            // 64 bytes to `out`.
            unsafe {
                core::arch::asm!(
                    "vpxord zmm0, zmm0, zmm0",
                    "vpternlogd zmm1, zmm1, zmm1, 0xff",
                    "vpsrlw zmm1, zmm1, 15",
                    "vpternlogd zmm3, zmm3, zmm3, 0xff",
                    "vpsllw zmm3, zmm3, 15",
                    "2:",
                    "vmovdqu64 zmm2, [{p}]",
                    "vpxord zmm2, zmm2, zmm3",
                    "vpmaddwd zmm2, zmm2, zmm1",
                    "vpaddd zmm0, zmm0, zmm2",
                    "add {p}, 64",
                    "sub {n}, 64",
                    "jnz 2b",
                    "vmovdqu64 [{o}], zmm0",
                    "vzeroupper",
                    p = inout(reg) chunk.as_ptr() => _,
                    n = inout(reg) chunk.len() => _,
                    o = in(reg) out.as_mut_ptr(),
                    out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
                    options(nostack),
                );
            }
            out
        })?;
        let pairs = (chunk_len / 4) as i64;
        let signed: i64 = lanes.iter().map(|&l| i64::from(l)).sum();
        acc += (signed + pairs * 65_536) as u64;
        offset += chunk_len;
    }
    Some(fold_ones_complement(acc, &buf[vector_len..]))
}

/// Crypto SIMD level selection (issue #3110): the widest
/// level the section can actually save/restore wins.
/// AVX-512 needs the wide (XSAVE) section and is skipped
/// where Linux prefers YMM (`X86_FEATURE_PREFER_YMM`);
/// AVX2 needs the wide section too; SSE fits the narrow
/// section; with no section at all the portable path runs.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CryptoSimdLevel {
    Avx512,
    Avx2,
    Sse,
    Portable,
}

/// Decide the crypto SIMD level from capabilities and
/// section availability.
pub fn crypto_simd_level(
    avx512: bool,
    prefer_ymm: bool,
    avx2: bool,
    sse: bool,
    narrow_section: bool,
    wide_section: bool,
) -> CryptoSimdLevel {
    if avx512 && !prefer_ymm && wide_section {
        CryptoSimdLevel::Avx512
    } else if avx2 && wide_section {
        CryptoSimdLevel::Avx2
    } else if sse && narrow_section {
        CryptoSimdLevel::Sse
    } else {
        CryptoSimdLevel::Portable
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod flood2_3110_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_crypto_simd_level_selection() -> TestResult {
        if crypto_simd_level(true, false, true, true, true, true) != CryptoSimdLevel::Avx512
            || crypto_simd_level(true, true, true, true, true, true) != CryptoSimdLevel::Avx2
            || crypto_simd_level(true, false, false, true, true, false) != CryptoSimdLevel::Sse
            || crypto_simd_level(true, false, true, true, false, false) != CryptoSimdLevel::Portable
        {
            return TestResult::Fail("widest level the section can save wins");
        }
        TestResult::Pass
    }
    kernel_test_in!("crypto/simd", smoke_crypto_simd_level_selection);
}
