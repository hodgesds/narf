// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! CPUID feature detection.
//!
//! Stage 2 uses this to probe for PKS, UIPI, NX, and a handful of
//! related features before enabling the corresponding MSR / CR bits.
//! The spec (`arch/` §4) is clear that required features fail boot
//! and optional features degrade to fallbacks — this module provides
//! the raw queries; policy lives in `frame/`.

use core::sync::atomic::{AtomicU32, Ordering};

/// Raw CPUID leaf read: returns (eax, ebx, ecx, edx).
///
/// # Safety
/// `CPUID` is legal at CPL=0 for any leaf; invalid leaves return
/// zeros in all four output registers rather than faulting. Safe
/// in any context but marked `unsafe` for consistency with the
/// rest of `arch/`'s privileged-instruction wrappers.
#[inline]
pub unsafe fn cpuid(leaf: u32, sub: u32) -> (u32, u32, u32, u32) {
    // `core::arch`'s intrinsic, not hand-rolled `asm!`, and the reason is
    // narrow and load-bearing: EBX cannot be an inline-asm operand on x86_64
    // ("rbx is used internally by LLVM"), so reading CPUID's EBX by hand means
    // saving RBX, running CPUID, copying RBX out and restoring it — and every
    // register in that dance is one the COMPILER picks. When it picks RBX
    // itself for the copy-out destination, the restore immediately overwrites
    // the value just captured, and the caller gets the pre-CPUID RBX: a stack
    // address, a loop counter, whatever happened to be live.
    //
    // It is allocation-dependent, so it bites per inlined copy: the same leaf
    // read from two call sites in one function returned 2696 from one and
    // 2619428248 from the other, which is how it was found —
    // `xsave::area_size_for_mask` saw a 2.5 GiB XSAVE area, decided the image
    // could not fit a signal frame, and silently pinned every signal frame to
    // the 512-byte FXSAVE fallback (no YMM/ZMM preservation across a handler,
    // no xstate header to validate, and a frame too small for the
    // `sizeof(ucontext_t)` read glibc handlers make).
    //
    // EBX carries the feature mask of leaf 7, every cache-topology field of
    // leaf 4, the component offsets of leaf 0xD and a third of the vendor
    // string, so the blast radius was everything that reads those.
    // `__cpuid_count` lowers through LLVM's own CPUID handling, which knows
    // how to get RBX out without this hazard.
    //
    // SAFETY: CPUID is legal at CPL=0 for any leaf; unsupported leaves return
    // zeros rather than faulting.
    let r = unsafe { core::arch::x86_64::__cpuid_count(leaf, sub) };
    (r.eax, r.ebx, r.ecx, r.edx)
}

/// Bits in a linear address of this CPU: 57 where it has five-level
/// paging, else 48 (Linux `max_host_virt_addr_bits`). WRMSR judges the
/// addresses it is given by this, whatever `CR4.LA57` says.
pub fn linear_address_bits() -> u32 {
    /// 0 until it was read once. All CPUs have the same.
    static BITS: AtomicU32 = AtomicU32::new(0);
    match BITS.load(Ordering::Relaxed) {
        0 => {
            let bits = read_linear_address_bits();
            BITS.store(bits, Ordering::Relaxed);
            bits
        }
        bits => bits,
    }
}

fn read_linear_address_bits() -> u32 {
    // SAFETY: leaf 0 is always defined.
    let max_basic = unsafe { cpuid(0, 0).0 };
    if max_basic < 7 {
        return 48;
    }
    // SAFETY: leaf 7 is enumerated.
    let (_, _, ecx, _) = unsafe { cpuid(7, 0) };
    if ecx & (1 << 16) != 0 {
        57
    } else {
        48
    }
}

/// `address` with the bits above `bits` copies of its highest one (Linux
/// `__canonical_address`). An address is canonical if this is itself.
pub const fn sign_extend_address(address: u64, bits: u32) -> u64 {
    let unused = 64 - bits;
    (((address << unused) as i64) >> unused) as u64
}

/// [`sign_extend_address`] for this CPU's linear addresses.
pub fn canonical_address(address: u64) -> u64 {
    sign_extend_address(address, linear_address_bits())
}

/// Whether this CPU takes `address` in an MSR that holds a linear one
/// (Linux `is_noncanonical_msr_address`, the other way round).
pub fn is_canonical(address: u64) -> bool {
    canonical_address(address) == address
}

/// CPU-feature flags we care about during Stage 1–2 bring-up. Each
/// flag has a `has_*` accessor rather than a single `FeatureFlags`
/// bitset because the sources (multiple CPUID leaves) don't all live
/// in the same register.
#[derive(Copy, Clone, Debug, Default)]
pub struct Features {
    pub nx: bool,            // leaf 80000001h EDX:20 — NX page bit
    pub pku: bool,           // leaf 7, sub 0 ECX:3  — user-mode protection keys
    pub pks: bool,           // leaf 7, sub 0 ECX:31 — supervisor protection keys
    pub uipi: bool,          // leaf 7, sub 0 EDX:13 — User Interrupts
    pub invariant_tsc: bool, // leaf 80000007h EDX:8
    pub rdseed: bool,        // leaf 7, sub 0 EBX:18
    pub rdrand: bool,        // leaf 1 ECX:30
    pub x2apic: bool,        // leaf 1 ECX:21
    pub apic: bool,          // leaf 1 EDX:9
    pub tsc_deadline: bool,  // leaf 1 ECX:24 — LAPIC TSC-deadline mode
    /// Always Running APIC Timer: leaf 0x06 EAX:2, or implied by the
    /// vendor/family as Linux does it.
    ///
    /// When set, the LAPIC timer does NOT stop in C3 or deeper
    /// C-states. Linux uses this to (a) clear the C3STOP feature
    /// from the LAPIC clockevent and (b) bump its rating above
    /// HPET so the per-CPU LAPIC timer is preferred over the
    /// global HPET as the primary clockevent (`setup_APIC_timer` in
    /// `arch/x86/kernel/apic/apic.c`); with it no CPU needs the HPET
    /// tick broadcast. AMD documents the same CPUID bit, and Linux also
    /// forces it for AMD family 12h and later (`init_amd`) and for every
    /// Hygon part (`init_hygon`), whose APIC timer keeps running in deep
    /// C-states whether or not firmware reports the bit.
    pub arat: bool,
    /// Hybrid topology indicator: leaf 7 sub 0 EDX:15.
    ///
    /// Intel Alder Lake (12th gen) and later — and only Intel —
    /// set this bit to signal that CPUID leaf 0x1A exposes per-LP
    /// `core_type` in EAX[31:24]. AMD parts and pre-12th-gen Intel
    /// leave the bit clear, in which case leaf 0x1A is reserved
    /// and reads zero (which decodes to `CpuType::Unknown` — the
    /// right answer for uniform-core silicon).
    ///
    /// This flag is a *capability* probe only; the actual core
    /// type is per-CPU and read via `read_hybrid_cpu_type()` from
    /// each CPU's bring-up path.
    pub hybrid: bool,
}

impl Features {
    /// Probe CPUID and build the Stage-2 feature snapshot.
    ///
    /// # Safety
    /// CPUID is always legal; marked `unsafe` for the inline-asm
    /// boundary only.
    pub unsafe fn probe() -> Self {
        let mut f = Features::default();

        // Leaf 1: ECX:21 = x2APIC, ECX:30 = RDRAND, EDX:9 = APIC.
        // SAFETY: CPUID at CPL=0 is always defined.
        let (eax1, _, ecx1, edx1) = unsafe { cpuid(0x0000_0001, 0) };
        f.rdrand = ecx1 & (1 << 30) != 0;
        f.x2apic = ecx1 & (1 << 21) != 0;
        f.apic = edx1 & (1 << 9) != 0;
        f.tsc_deadline = ecx1 & (1 << 24) != 0;

        // Leaf 7, sub 0 — extended features.
        // SAFETY: the operation upholds its documented invariant (see surrounding context).
        let (_, ebx7, ecx7, edx7) = unsafe { cpuid(0x0000_0007, 0) };
        f.rdseed = ebx7 & (1 << 18) != 0;
        f.pku = ecx7 & (1 << 3) != 0;
        f.pks = ecx7 & (1 << 31) != 0;
        f.uipi = edx7 & (1 << 13) != 0;
        // EDX:15 = Hybrid topology indicator (Intel Alder Lake+).
        // When set, CPUID leaf 0x1A exposes per-LP core_type.
        f.hybrid = edx7 & (1 << 15) != 0;

        // Leaf 80000001h EDX:20 = NX.
        // SAFETY: the operation upholds its documented invariant (see surrounding context).
        let (_, _, _, edx_ext) = unsafe { cpuid(0x8000_0001, 0) };
        f.nx = edx_ext & (1 << 20) != 0;

        // Leaf 80000007h EDX:8 = Invariant TSC.
        // SAFETY: the operation upholds its documented invariant (see surrounding context).
        let (_, _, _, edx_adv) = unsafe { cpuid(0x8000_0007, 0) };
        f.invariant_tsc = edx_adv & (1 << 8) != 0;

        // Leaf 0x06 EAX:2 = ARAT (Always Running APIC Timer). CPUID max
        // guard ensures we don't read past the implemented range.
        // SAFETY: the operation upholds its documented invariant (see surrounding context).
        let (max, ebx0, ecx0, edx0) = unsafe { cpuid(0, 0) };
        if max >= 6 {
            // SAFETY: the operation upholds its documented invariant (see surrounding context).
            let (eax6, _, _, _) = unsafe { cpuid(0x0000_0006, 0) };
            f.arat = eax6 & (1 << 2) != 0;
        }
        f.arat |= arat_implied_by_vendor([ebx0, edx0, ecx0], eax1);

        f
    }
}

/// Linux `init_amd` / `init_hygon`: AMD family 12h and later, and every
/// Hygon part, keep the APIC timer running in deep C-states. `vendor` is
/// CPUID(0) EBX, EDX, ECX; `signature` is CPUID(1) EAX.
pub const fn arat_implied_by_vendor(vendor: [u32; 3], signature: u32) -> bool {
    // "AuthenticAMD" / "HygonGenuine" as EBX, EDX, ECX little-endian words.
    const AMD: [u32; 3] = [0x6874_7541, 0x6974_6E65, 0x444D_4163];
    const HYGON: [u32; 3] = [0x6F67_7948, 0x6E65_476E, 0x656E_6975];
    let base_family = (signature >> 8) & 0xF;
    let family = if base_family == 0xF {
        base_family + ((signature >> 20) & 0xFF)
    } else {
        base_family
    };
    let amd = vendor[0] == AMD[0] && vendor[1] == AMD[1] && vendor[2] == AMD[2];
    let hygon = vendor[0] == HYGON[0] && vendor[1] == HYGON[1] && vendor[2] == HYGON[2];
    (amd && family > 0x11) || hygon
}

/// Read this CPU's hybrid `core_type` byte from CPUID leaf 0x1A
/// EAX[31:24] (Intel Alder Lake+). Returns the raw 8-bit value so the
/// caller can decode it through `narf_lib::percpu::CpuType::from_raw`
/// — keeping the byte-level encoding (matching Linux's
/// `X86_CPU_TYPE_*` defines) at the arch boundary.
///
/// On AMD silicon and pre-12th-gen Intel, leaf 0x1A is reserved and
/// reads zero, decoding to `CpuType::Unknown`. QEMU TCG and most
/// hypervisor guests also report zero. Callers MUST gate on
/// `Features::hybrid` before invoking this in the hot path; the
/// CPUID-max guard below makes a stray call safe but pointless.
///
/// **This is per-CPU**: each AP must call it from its own bring-up
/// path. Calling it on the BSP for AP-0's type gives the wrong answer
/// on heterogeneous parts where the calling CPU isn't AP-0.
///
/// Reference: Linux `arch/x86/kernel/cpu/intel.c::intel_get_cpu_type`,
/// callable as `get_this_hybrid_cpu_type()` from cpufreq + sched.
///
/// # Safety
/// CPUID is always legal at CPL=0; marked `unsafe` for the inline-asm
/// boundary only.
pub unsafe fn read_hybrid_cpu_type() -> u8 {
    // SAFETY: CPUID at CPL=0 is always defined.
    let (max, _, _, _) = unsafe { cpuid(0, 0) };
    if max < 0x1A {
        // Pre-Alder-Lake Intel or AMD — leaf doesn't exist.
        return 0;
    }
    // SAFETY: leaf 0x1A is now within the implemented range.
    let (eax, _, _, _) = unsafe { cpuid(0x0000_001A, 0) };
    (eax >> 24) as u8
}
