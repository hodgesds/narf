// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Hardware-accelerated crypto — clean-room.
//!
//! ## Sources (public only)
//!
//! - **Intel® 64 and IA-32 Architectures Software Developer's
//!   Manual, Volume 2 (Instruction Set Reference)** — Intel.
//!   <https://www.intel.com/content/www/us/en/developer/articles/technical/intel-sdm.html>
//!   - AES-NI: `AESENC` / `AESENCLAST` / `AESDEC` / `AESDECLAST` /
//!     `AESKEYGENASSIST` (vol 2, "AES" entries).
//!   - SHA-NI: `SHA1RNDS4` / `SHA256RNDS2` / `SHA256MSG1` /
//!     `SHA256MSG2` (vol 2, "SHA" entries).
//!   - PCLMULQDQ for GHASH.
//! - **Arm Architecture Reference Manual for A-profile architecture
//!   (ARM ARM)** — Arm.
//!   <https://developer.arm.com/documentation/ddi0487/latest/>
//!   - `AESE` / `AESD` / `AESMC` / `AESIMC` (FEAT_AES).
//!   - `SHA1H` / `SHA1C` / `SHA1P` / `SHA1M` (FEAT_SHA1).
//!   - `SHA256H` / `SHA256H2` / `SHA256SU0` / `SHA256SU1` (FEAT_SHA256).
//!
//! No GPL / Linux source consulted.
//!
//! ## What this is
//!
//! Two pieces:
//!
//! 1. **Capability detection** — `Features::probe()` reads CPUID
//!    (x86) or `ID_AA64ISAR0_EL1` (aarch64) once and exposes a
//!    static struct callers consult before dispatching to a
//!    hardware-accelerated path.
//! 2. **Per-instruction wrappers** — single-block primitives the
//!    full AES / SHA implementations build on. AES round, SHA-256
//!    round, GHASH product. Each wrapper tightly mirrors one
//!    instruction so it stays inspectable and benchmarkable.
//!
//! The full accelerated modes and digests (AES-NI / VAES / ARMv8 CE
//! modes, GHASH, SHA-NI / SHA CE, …) live in `crate::arch`, which
//! registers them with the crypto API; `Features` is what
//! `api::hwaccel_status` reports.

extern crate alloc;

/// Hardware-accelerated crypto features detected at boot.
///
/// The x86 vector features (`avx2`, `vaes`, `vpclmulqdq`, `avx512`,
/// `sha512`) are reported only when the OS has also enabled their
/// register state in `XCR0`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Features {
    /// AES-NI on x86 (CPUID.01:ECX bit 25) or FEAT_AES on aarch64
    /// (`ID_AA64ISAR0_EL1`[7:4] >= 1).
    pub aes: bool,
    /// SHA-NI on x86 (CPUID.07.0:EBX bit 29) or FEAT_SHA256 on
    /// aarch64 (`ID_AA64ISAR0_EL1`[15:12] >= 1).
    pub sha2: bool,
    /// FEAT_SHA1 on aarch64 (`ID_AA64ISAR0_EL1`[11:8] >= 1). On x86
    /// SHA-NI covers SHA-1 too, so this mirrors `sha2` there.
    pub sha1: bool,
    /// PCLMULQDQ on x86 (CPUID.01:ECX bit 1) or FEAT_PMULL on
    /// aarch64 (`ID_AA64ISAR0_EL1`[7:4] >= 2). Used by GHASH.
    pub pmull: bool,
    /// CRC32C on x86 (SSE 4.2, CPUID.01:ECX bit 20) or FEAT_CRC32
    /// on aarch64 (`ID_AA64ISAR0_EL1`[19:16] >= 1).
    pub crc32: bool,
    /// SHA-512 instructions: FEAT_SHA512 on aarch64
    /// (`ID_AA64ISAR0_EL1`[15:12] >= 2), the SHA512 extension on x86
    /// (CPUID.(7,1):EAX bit 0).
    pub sha512: bool,
    /// FEAT_SHA3 on aarch64 (`ID_AA64ISAR0_EL1`[35:32] >= 1: `EOR3`,
    /// `RAX1`, `XAR`, `BCAX`). No x86 equivalent.
    pub sha3: bool,
    /// FEAT_SM3 / FEAT_SM4 on aarch64 (`ID_AA64ISAR0_EL1`[39:36],
    /// [43:40]); the SM3/SM4 extensions on x86 (CPUID.(7,1):EAX bits
    /// 1, 2). Reported only; NARF does not implement SM3/SM4.
    pub sm3_sm4: bool,
    /// Architectural RNG: `RDSEED` (CPUID.(7,0):EBX bit 18) on x86,
    /// FEAT_RNG (`ID_AA64ISAR0_EL1`[63:60] >= 1) on aarch64.
    pub rng: bool,
    /// x86 AVX2 (CPUID.(7,0):EBX bit 5) with YMM state enabled.
    pub avx2: bool,
    /// x86 VAES (CPUID.(7,0):ECX bit 9) with AVX2 usable.
    pub vaes: bool,
    /// x86 VPCLMULQDQ (CPUID.(7,0):ECX bit 10) with AVX2 usable.
    pub vpclmulqdq: bool,
    /// x86 AVX-512 F + VL + BW with the AVX-512 state enabled.
    pub avx512: bool,
    /// x86 GFNI (CPUID.(7,0):ECX bit 8).
    pub gfni: bool,
    /// x86 ADX + BMI2 (CPUID.(7,0):EBX bits 19, 8), used by the
    /// Curve25519 field multiply.
    pub adx_bmi2: bool,
}

impl Features {
    /// Probe the running CPU. Safe to call from any privilege
    /// level — neither CPUID nor `MRS` from `ID_AA64ISAR0_EL1`
    /// require kernel mode (CPUID is always-available; the EL1
    /// system register is readable from EL1 + EL2 + EL3 only,
    /// which is the only place this crate runs).
    #[cfg(target_arch = "x86_64")]
    pub fn probe() -> Self {
        let mut f = Self::default();
        // SAFETY: CPUID is unprivileged; the assembly is read-only.
        let (max, _, _, _) = unsafe { cpuid(0, 0) };
        // SAFETY: same.
        let (_, _, ecx_1, _) = unsafe { cpuid(1, 0) };
        let (sub_max, ebx_7, ecx_7, eax_7_1) = if max >= 7 {
            // SAFETY: leaf 7 exists (checked against the maximum leaf).
            let (a, b, c, _) = unsafe { cpuid(7, 0) };
            let e = if a >= 1 {
                // SAFETY: sub-leaf 1 exists (checked against EAX of 7.0).
                unsafe { cpuid(7, 1) }.0
            } else {
                0
            };
            (a, b, c, e)
        } else {
            (0, 0, 0, 0)
        };
        let _ = sub_max;
        let bit = |r: u32, i: u32| r & (1 << i) != 0;
        // OSXSAVE (CPUID.01:ECX bit 27) makes XGETBV legal.
        let xcr0 = if bit(ecx_1, 27) {
            // SAFETY: OSXSAVE is set, so XGETBV(0) is defined at any
            // privilege level.
            unsafe { xgetbv0() }
        } else {
            0
        };
        let os_avx = bit(ecx_1, 28) && xcr0 & 0b110 == 0b110;
        let os_avx512 = os_avx && xcr0 & 0xE0 == 0xE0;
        f.aes = bit(ecx_1, 25);
        f.pmull = bit(ecx_1, 1);
        f.crc32 = bit(ecx_1, 20);
        f.sha2 = bit(ebx_7, 29);
        f.sha1 = f.sha2;
        f.avx2 = os_avx && bit(ebx_7, 5);
        f.vaes = f.avx2 && bit(ecx_7, 9);
        f.vpclmulqdq = f.avx2 && bit(ecx_7, 10);
        f.avx512 = f.avx2 && os_avx512 && bit(ebx_7, 16) && bit(ebx_7, 30) && bit(ebx_7, 31);
        f.gfni = bit(ecx_7, 8);
        f.adx_bmi2 = bit(ebx_7, 19) && bit(ebx_7, 8);
        f.sha512 = f.avx2 && bit(eax_7_1, 0);
        f.sm3_sm4 = bit(eax_7_1, 1) || bit(eax_7_1, 2);
        f.rng = bit(ebx_7, 18);
        f
    }

    #[cfg(target_arch = "aarch64")]
    pub fn probe() -> Self {
        // SAFETY: ID_AA64ISAR0_EL1 is readable from EL1 (ARM ARM
        // §D17.2.71). Architectural register, no side effects.
        let isar0 = unsafe { read_id_aa64isar0_el1() };
        let field = |lo: u32| (isar0 >> lo) & 0xF;
        Self {
            aes: field(4) >= 1,
            pmull: field(4) >= 2,
            sha1: field(8) >= 1,
            sha2: field(12) >= 1,
            sha512: field(12) >= 2,
            crc32: field(16) >= 1,
            sha3: field(32) >= 1,
            sm3_sm4: field(36) >= 1 && field(40) >= 1,
            rng: field(60) >= 1,
            ..Self::default()
        }
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    pub fn probe() -> Self {
        Self::default()
    }
}

/// `XGETBV` with `ECX = 0`.
///
/// # Safety
/// `CR4.OSXSAVE` must be set (CPUID.01:ECX bit 27).
#[cfg(target_arch = "x86_64")]
unsafe fn xgetbv0() -> u64 {
    let (lo, hi): (u32, u32);
    // SAFETY: the caller checked OSXSAVE; XGETBV(0) has no side effects.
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
unsafe fn cpuid(leaf: u32, sub: u32) -> (u32, u32, u32, u32) {
    // LLVM reserves rbx for its own use, so we can't bind `ebx`
    // directly; route the result through the architectural-intrinsic
    // wrapper which save / restore rbx around the underlying CPUID.
    // SAFETY: CPUID with caller-validated leaf is well-defined.
    let r = unsafe { core::arch::x86_64::__cpuid_count(leaf, sub) };
    (r.eax, r.ebx, r.ecx, r.edx)
}

#[cfg(target_arch = "aarch64")]
unsafe fn read_id_aa64isar0_el1() -> u64 {
    let mut v: u64;
    // SAFETY: caller-guaranteed EL1 + register architecturally
    // readable from EL1.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        core::arch::asm!(
            "mrs {x}, ID_AA64ISAR0_EL1",
            x = out(reg) v,
            options(nostack, preserves_flags),
        );
    }
    v
}

// ── Per-instruction wrappers ─────────────────────────────────────

/// AES single-round forward. Performs one `AESENC` (x86) or
/// `AESE` + `AESMC` (aarch64) on a 128-bit block under a
/// 128-bit round key. Caller is responsible for the key
/// schedule (the full 10/12/14-round key array is built once at
/// key-set time).
#[cfg(target_arch = "x86_64")]
pub fn aes_round_forward(state: [u8; 16], round_key: [u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    // SAFETY: AESENC operates on aligned XMM regs — both inputs
    // come in as `[u8; 16]` arrays loaded into XMM via MOVDQU.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        core::arch::asm!(
            "movdqu xmm0, [{s}]",
            "movdqu xmm1, [{k}]",
            "aesenc xmm0, xmm1",
            "movdqu [{o}], xmm0",
            s = in(reg) state.as_ptr(),
            k = in(reg) round_key.as_ptr(),
            o = in(reg) out.as_mut_ptr(),
            out("xmm0") _,
            out("xmm1") _,
            options(nostack, preserves_flags),
        );
    }
    out
}

#[cfg(target_arch = "aarch64")]
pub fn aes_round_forward(state: [u8; 16], round_key: [u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    // SAFETY: AESE + AESMC operate on V registers; we load + store
    // via LDR/STR, no alignment concerns on aarch64 NEON. The
    // `.arch_extension aes` directive tells the assembler to accept
    // AES instructions even when the build's base CPU doesn't list
    // `aes` in `--target-cpu`'s feature set; the runtime feature
    // probe (`Features::probe()`) is the actual gate against
    // executing on a CPU that lacks FEAT_AES.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        core::arch::asm!(
            ".arch_extension aes",
            "ldr q0, [{s}]",
            "ldr q1, [{k}]",
            "aese v0.16b, v1.16b",
            "aesmc v0.16b, v0.16b",
            "str q0, [{o}]",
            s = in(reg) state.as_ptr(),
            k = in(reg) round_key.as_ptr(),
            o = in(reg) out.as_mut_ptr(),
            out("v0") _,
            out("v1") _,
            options(nostack, preserves_flags),
        );
    }
    out
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub fn aes_round_forward(state: [u8; 16], _round_key: [u8; 16]) -> [u8; 16] {
    // No accelerator on this arch; caller should dispatch via
    // `Features::probe()` and pick the portable software path.
    state
}
