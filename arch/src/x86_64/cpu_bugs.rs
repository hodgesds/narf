// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 1994 Linus Torvalds
// Linux sources for portions of this file:
// - arch/x86/kernel/cpu/common.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/arch/x86/kernel/cpu/common.c
// - arch/x86/kernel/cpu/bugs.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/arch/x86/kernel/cpu/bugs.c
//   Original authors: Linus Torvalds
// Related Linux source (v7.1-rc5): arch/x86/include/asm/cpufeatures.h
// (X86_BUG_*), arch/x86/include/asm/msr-index.h (ARCH_CAP_*),
// arch/x86/include/asm/intel-family.h, arch/x86/kernel/cpu/amd.c (tsa_init).
// Modified for NARF, 2026-12-23. The model tables and the rules that turn
// them into bug bits (cpu_vuln_whitelist, cpu_vuln_blacklist,
// cpu_set_bug_bits) and the status strings are adapted from those files; the
// facts are sampled per CPU, and which string applies follows what NARF does.

//! The speculative-execution flaws of a CPU, and what NARF does about each.
//!
//! [`CpuFacts::bugs`] is Linux's `cpu_set_bug_bits`: a flaw is assumed unless
//! the CPU's model or an immunity bit rules it out, or, for the flaws of
//! single models, only where the model is listed.
//! [`CpuFacts::mitigation`] is the status line of one the CPU has.
//!
//! The kernel's own mitigations are those of Spectre v2 and Speculative Store
//! Bypass, whose status is in [`super::spec_ctrl`]. For the other flaws only
//! what hardware or microcode does without the kernel counts as one
//! (`arch/specification/cpu-security.md`, "CPU flaws").

#![cfg(target_arch = "x86_64")]

use super::cpuid::cpuid;
use super::ident::{self, Vendor};
use super::msr::rdmsr_or_gp;
use super::spec_ctrl::{no_speculation, spectre_v2_bug, ssb_bug, MSR_IA32_ARCH_CAPABILITIES};

/// `IA32_ARCH_CAPABILITIES` bits (Linux `ARCH_CAP_*`).
pub const ARCH_CAP_RDCL_NO: u64 = 1 << 0;
pub const ARCH_CAP_IBRS_ALL: u64 = 1 << 1;
pub const ARCH_CAP_RSBA: u64 = 1 << 2;
pub const ARCH_CAP_MDS_NO: u64 = 1 << 5;
pub const ARCH_CAP_PSCHANGE_MC_NO: u64 = 1 << 6;
pub const ARCH_CAP_TSX_CTRL_MSR: u64 = 1 << 7;
pub const ARCH_CAP_TAA_NO: u64 = 1 << 8;
/// `SBDR_SSDP_NO`, `FBSDP_NO` and `PSDP_NO`, which together rule out
/// Processor MMIO Stale Data.
pub const ARCH_CAP_MMIO_NO: u64 = 0b111 << 13;
pub const ARCH_CAP_PBRSB_NO: u64 = 1 << 24;
pub const ARCH_CAP_GDS_CTRL: u64 = 1 << 25;
pub const ARCH_CAP_GDS_NO: u64 = 1 << 26;
pub const ARCH_CAP_RFDS_NO: u64 = 1 << 27;
pub const ARCH_CAP_RFDS_CLEAR: u64 = 1 << 28;
pub const ARCH_CAP_ITS_NO: u64 = 1 << 62;

/// `IA32_MCU_OPT_CTRL`, and the bits that switch a microcode mitigation off.
const MSR_IA32_MCU_OPT_CTRL: u32 = 0x123;
const RNGDS_MITG_DIS: u64 = 1 << 0;
const GDS_MITG_DIS: u64 = 1 << 4;
const GDS_MITG_LOCKED: u64 = 1 << 5;

/// A flaw, numbered as Linux's `X86_BUG_*`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum CpuBug {
    Meltdown = 14,
    SpectreV1 = 15,
    SpectreV2 = 16,
    SpecStoreBypass = 17,
    L1tf = 18,
    Mds = 19,
    MsbdsOnly = 20,
    Swapgs = 21,
    Taa = 22,
    ItlbMultihit = 23,
    Srbds = 24,
    MmioStaleData = 25,
    Retbleed = 27,
    EibrsPbrsb = 28,
    SmtRsb = 29,
    Gds = 30,
    Srso = 32,
    Rfds = 34,
    Bhi = 35,
    IbpbNoRet = 36,
    SpectreV2User = 37,
    Its = 39,
    ItsNativeOnly = 40,
    Tsa = 41,
    Vmscape = 42,
}

impl CpuBug {
    const fn bit(self) -> u64 {
        1u64 << self as u8
    }
}

/// The `/proc/cpuinfo` name of each flaw (Linux `x86_bug_flags`), in the
/// order that file lists them.
const NAMES: [(CpuBug, &str); 25] = [
    (CpuBug::Meltdown, "cpu_meltdown"),
    (CpuBug::SpectreV1, "spectre_v1"),
    (CpuBug::SpectreV2, "spectre_v2"),
    (CpuBug::SpecStoreBypass, "spec_store_bypass"),
    (CpuBug::L1tf, "l1tf"),
    (CpuBug::Mds, "mds"),
    (CpuBug::MsbdsOnly, "msbds_only"),
    (CpuBug::Swapgs, "swapgs"),
    (CpuBug::Taa, "taa"),
    (CpuBug::ItlbMultihit, "itlb_multihit"),
    (CpuBug::Srbds, "srbds"),
    (CpuBug::MmioStaleData, "mmio_stale_data"),
    (CpuBug::Retbleed, "retbleed"),
    (CpuBug::EibrsPbrsb, "eibrs_pbrsb"),
    (CpuBug::SmtRsb, "smt_rsb"),
    (CpuBug::Gds, "gds"),
    (CpuBug::Srso, "srso"),
    (CpuBug::Rfds, "rfds"),
    (CpuBug::Bhi, "bhi"),
    (CpuBug::IbpbNoRet, "ibpb_no_ret"),
    (CpuBug::SpectreV2User, "spectre_v2_user"),
    (CpuBug::Its, "its"),
    (CpuBug::ItsNativeOnly, "its_native_only"),
    (CpuBug::Tsa, "tsa"),
    (CpuBug::Vmscape, "vmscape"),
];

/// The flaws the boot log names, each with Linux's prefix for it (the
/// `pr_fmt` of its section of `bugs.c`). Linux's Meltdown line belongs to
/// its page-table isolation; NARF names the flaw.
const BOOT_LOG: [(CpuBug, &str); 14] = [
    (CpuBug::Meltdown, "Meltdown"),
    (CpuBug::SpectreV1, "Spectre V1 "),
    (CpuBug::Retbleed, "RETBleed"),
    (CpuBug::Its, "ITS"),
    (CpuBug::L1tf, "L1TF"),
    (CpuBug::Mds, "MDS"),
    (CpuBug::Taa, "TAA"),
    (CpuBug::MmioStaleData, "MMIO Stale Data"),
    (CpuBug::Rfds, "Register File Data Sampling"),
    (CpuBug::Srbds, "SRBDS"),
    (CpuBug::Srso, "Speculative Return Stack Overflow"),
    (CpuBug::Gds, "GDS"),
    (CpuBug::Tsa, "Transient Scheduler Attacks"),
    (CpuBug::Vmscape, "VMSCAPE"),
];

/// The flaws of one CPU.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct CpuBugs(u64);

impl CpuBugs {
    fn set(&mut self, bug: CpuBug) {
        self.0 |= bug.bit();
    }

    /// Whether the CPU has `bug` (Linux `cpu_has_bug`).
    #[must_use]
    pub fn has(self, bug: CpuBug) -> bool {
        self.0 & bug.bit() != 0
    }

    /// The `/proc/cpuinfo` names of the flaws, in that file's order.
    pub fn names(self) -> impl Iterator<Item = &'static str> {
        NAMES
            .into_iter()
            .filter(move |&(bug, _)| self.has(bug))
            .map(|(_, name)| name)
    }
}

// `cpu_vuln_whitelist`: what a model is not affected by. `NO_SPECULATION`,
// `NO_SSB` and `NO_SPECTRE_V2` are in `spec_ctrl`; nothing consults
// `NO_MMIO`.
const NO_MELTDOWN: u16 = 1 << 0;
const NO_L1TF: u16 = 1 << 1;
const NO_MDS: u16 = 1 << 2;
const MSBDS_ONLY: u16 = 1 << 3;
const NO_SWAPGS: u16 = 1 << 4;
const NO_ITLB_MULTIHIT: u16 = 1 << 5;
const NO_EIBRS_PBRSB: u16 = 1 << 6;
const NO_BHI: u16 = 1 << 7;

fn whitelist(vendor: Vendor, family: u16, model: u16) -> u16 {
    const SILVERMONT: u16 = NO_L1TF | MSBDS_ONLY | NO_SWAPGS | NO_ITLB_MULTIHIT;
    const GOLDMONT: u16 = NO_MDS | NO_L1TF | NO_SWAPGS | NO_ITLB_MULTIHIT;
    const AMD: u16 = NO_MELTDOWN | NO_L1TF | NO_MDS | NO_SWAPGS | NO_ITLB_MULTIHIT | NO_BHI;
    match (vendor, family) {
        (Vendor::Intel, 6) => match model {
            // Bonnell, Bonnell-MID, Saltwell-MID, Saltwell-tablet, Saltwell.
            0x1C | 0x26 | 0x27 | 0x35 | 0x36 => NO_ITLB_MULTIHIT,
            // Silvermont, Silvermont-D, Silvermont-MID, Silvermont-MID2,
            // Airmont, Knights Landing, Knights Mill.
            0x37 | 0x4D | 0x4A | 0x5A | 0x4C | 0x57 | 0x85 => SILVERMONT,
            // Airmont-NP.
            0x75 => SILVERMONT & !MSBDS_ONLY,
            // Goldmont, Goldmont-D, Goldmont Plus.
            0x5C | 0x5F => GOLDMONT,
            0x7A => GOLDMONT | NO_EIBRS_PBRSB,
            // Tremont, Tremont-L, Tremont-D.
            0x96 | 0x9C => NO_EIBRS_PBRSB,
            0x86 => NO_ITLB_MULTIHIT | NO_EIBRS_PBRSB,
            _ => 0,
        },
        (Vendor::Amd, 0x0f..=0x12) => AMD,
        (Vendor::Amd | Vendor::Hygon, _) => AMD | NO_EIBRS_PBRSB,
        (Vendor::Centaur | Vendor::Zhaoxin, 7) => NO_SWAPGS | NO_BHI,
        _ => 0,
    }
}

// `cpu_vuln_blacklist`: what a listed model is affected by.
const SRBDS: u16 = 1 << 0;
const MMIO: u16 = 1 << 1;
/// Shared Buffers Data Sampling, a variant of `MMIO`.
const MMIO_SBDS: u16 = 1 << 2;
const RETBLEED: u16 = 1 << 3;
const SMT_RSB: u16 = 1 << 4;
const SRSO: u16 = 1 << 5;
const GDS: u16 = 1 << 6;
const RFDS: u16 = 1 << 7;
const ITS: u16 = 1 << 8;
/// `ITS`, but not from a guest against its host.
const ITS_NATIVE_ONLY: u16 = 1 << 9;
const TSA: u16 = 1 << 10;
const VMSCAPE: u16 = 1 << 11;

/// `atom`: Linux's `INTEL_CPU_TYPE_ATOM` match, for models with two core
/// types.
fn blacklist(vendor: Vendor, family: u16, model: u16, stepping: u8, atom: bool) -> u16 {
    const SKYLAKE: u16 = MMIO | RETBLEED | GDS | SRBDS | VMSCAPE;
    const COMETLAKE: u16 = MMIO | MMIO_SBDS | RETBLEED | GDS | ITS | VMSCAPE;
    const ZEN2: u16 = RETBLEED | SMT_RSB | SRSO | VMSCAPE;
    match (vendor, family) {
        (Vendor::Intel, 6) => match model {
            // Ivy Bridge, Haswell, Haswell-L, Haswell-G, Broadwell-G,
            // Broadwell.
            0x3A | 0x3C | 0x45 | 0x46 | 0x47 | 0x3D => SRBDS | VMSCAPE,
            // Haswell-X, Broadwell-D, Broadwell-X.
            0x3F | 0x56 | 0x4F => MMIO | VMSCAPE,
            // Skylake-X, which is also Cascade Lake.
            0x55 if stepping <= 0x5 => MMIO | RETBLEED | GDS | VMSCAPE,
            0x55 => MMIO | RETBLEED | GDS | ITS | VMSCAPE,
            // Skylake-L, Skylake, then Kaby Lake-L and Kaby Lake, which are
            // also Coffee Lake.
            0x4E | 0x5E => SKYLAKE,
            0x8E if stepping <= 0xb => SKYLAKE,
            0x9E if stepping <= 0xc => SKYLAKE,
            0x8E | 0x9E => SKYLAKE | ITS,
            // Cannon Lake-L.
            0x66 => RETBLEED | VMSCAPE,
            // Ice Lake-L, then Ice Lake-D and Ice Lake-X.
            0x7E => MMIO | MMIO_SBDS | RETBLEED | GDS | ITS | ITS_NATIVE_ONLY,
            0x6C | 0x6A => MMIO | GDS | ITS | ITS_NATIVE_ONLY,
            // Comet Lake, Comet Lake-L.
            0xA6 if stepping == 0 => MMIO | RETBLEED | ITS | VMSCAPE,
            0xA5 | 0xA6 => COMETLAKE,
            // Tiger Lake-L, Tiger Lake.
            0x8C | 0x8D => GDS | ITS | ITS_NATIVE_ONLY,
            // Lakefield.
            0x8A => MMIO | MMIO_SBDS | RETBLEED,
            // Rocket Lake.
            0xA7 => MMIO | RETBLEED | GDS | ITS | ITS_NATIVE_ONLY,
            // Alder Lake and Raptor Lake, by core type; Alder Lake-L, Raptor
            // Lake-P, Raptor Lake-S and Gracemont on every core.
            0x97 | 0xB7 if atom => RFDS | VMSCAPE,
            0x9A | 0xBA | 0xBF | 0xBE => RFDS | VMSCAPE,
            // Sandy Bridge-X, Sandy Bridge, Ivy Bridge-X, the performance
            // cores of Alder Lake and Raptor Lake, Meteor Lake-L, Arrow
            // Lake-H, Arrow Lake, Arrow Lake-U, Lunar Lake-M, Sapphire
            // Rapids, Granite Rapids, Emerald Rapids, Crestmont-X.
            0x2D | 0x2A | 0x3E | 0x97 | 0xB7 | 0xAA | 0xC5 | 0xC6 | 0xB5 | 0xBD | 0x8F | 0xAD
            | 0xCF | 0xAF => VMSCAPE,
            // Tremont, Tremont-L, Tremont-D.
            0x96 | 0x9C => MMIO | MMIO_SBDS | RFDS,
            0x86 => MMIO | RFDS,
            // Goldmont, Goldmont-D, Goldmont Plus.
            0x5C | 0x5F | 0x7A => RFDS,
            _ => 0,
        },
        (Vendor::Amd, 0x15 | 0x16) => RETBLEED,
        (Vendor::Amd, 0x17) | (Vendor::Hygon, 0x18) => ZEN2,
        (Vendor::Amd, 0x19) => SRSO | TSA | VMSCAPE,
        (Vendor::Amd, 0x1a) => SRSO | VMSCAPE,
        _ => 0,
    }
}

/// What decides one CPU's flaws, as that CPU enumerates it.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct CpuFacts {
    pub vendor: Vendor,
    pub family: u16,
    pub model: u16,
    pub stepping: u8,
    /// Running under a hypervisor (`X86_FEATURE_HYPERVISOR`).
    pub hypervisor: bool,
    pub vmx: bool,
    pub avx: bool,
    pub rtm: bool,
    /// The CPU has `RDRAND` or `RDSEED`.
    pub rng: bool,
    /// The CPU is an Intel Atom core, or part of a processor that has some.
    pub atom: bool,
    /// Microcode has the SRBDS control (`X86_FEATURE_SRBDS_CTRL`).
    pub srbds_ctrl: bool,
    pub bhi_ctrl: bool,
    /// `IA32_ARCH_CAPABILITIES`: 0 where the CPU does not enumerate it, and
    /// `None` where it does and the read faulted.
    pub arch_caps: Option<u64>,
    /// `IA32_MCU_OPT_CTRL`, where the CPU enumerates one of its controls and
    /// is not under a hypervisor.
    pub mcu_opt_ctrl: Option<u64>,
    pub auto_ibrs: bool,
    pub amd_ibpb: bool,
    pub amd_ibpb_ret: bool,
    pub amd_ssb_no: bool,
    pub btc_no: bool,
    pub srso_no: bool,
    /// Neither form of Transient Scheduler Attacks (`TSA_SQ_NO` and
    /// `TSA_L1_NO`).
    pub tsa_no: bool,
}

impl CpuFacts {
    /// Sample the CPU executing this. The caller stays on it.
    #[must_use]
    pub fn read() -> Self {
        let id = ident::read();
        let amd = matches!(id.vendor, Vendor::Amd | Vendor::Hygon);
        // SAFETY: leaves 0, 1 and 0x8000_0000 are defined on every x86-64
        // CPU.
        let (max_basic, leaf1_ecx, max_ext) =
            unsafe { (cpuid(0, 0).0, cpuid(1, 0).2, cpuid(0x8000_0000, 0).0) };
        let (max_sub7, leaf7_ebx, _, leaf7_edx) = if max_basic >= 7 {
            // SAFETY: the leaf is enumerated.
            unsafe { cpuid(7, 0) }
        } else {
            (0, 0, 0, 0)
        };
        let leaf7_2_edx = if max_sub7 >= 2 {
            // SAFETY: the sub-leaf is enumerated.
            unsafe { cpuid(7, 2).3 }
        } else {
            0
        };
        // Leaf 0x1A EAX[31:24] is the core type; 0x20 is an Atom core.
        let core_type = if id.vendor == Vendor::Intel && max_basic >= 0x1a {
            // SAFETY: the leaf is enumerated.
            unsafe { cpuid(0x1a, 0).0 >> 24 }
        } else {
            0
        };
        let ext8_ebx = if amd && max_ext >= 0x8000_0008 {
            // SAFETY: the leaf is enumerated.
            unsafe { cpuid(0x8000_0008, 0).1 }
        } else {
            0
        };
        let (ext21_eax, _, ext21_ecx, _) = if amd && max_ext >= 0x8000_0021 {
            // SAFETY: the leaf is enumerated.
            unsafe { cpuid(0x8000_0021, 0) }
        } else {
            (0, 0, 0, 0)
        };
        let hypervisor = leaf1_ecx & (1 << 31) != 0;
        // CPUID.7:EDX[29] enumerates the MSR. A VMM may advertise it and
        // fault its read.
        let arch_caps = if leaf7_edx & (1 << 29) != 0 {
            rdmsr_or_gp(MSR_IA32_ARCH_CAPABILITIES).ok()
        } else {
            Some(0)
        };
        let srbds_ctrl = leaf7_edx & (1 << 9) != 0;
        let gds_ctrl = arch_caps.unwrap_or(0) & ARCH_CAP_GDS_CTRL != 0;
        let mcu_opt_ctrl = if !hypervisor && (srbds_ctrl || gds_ctrl) {
            rdmsr_or_gp(MSR_IA32_MCU_OPT_CTRL).ok()
        } else {
            None
        };
        Self {
            vendor: id.vendor,
            family: id.family,
            model: id.model,
            stepping: id.stepping,
            hypervisor,
            vmx: leaf1_ecx & (1 << 5) != 0,
            avx: leaf1_ecx & (1 << 28) != 0,
            rtm: leaf7_ebx & (1 << 11) != 0,
            rng: leaf1_ecx & (1 << 30) != 0 || leaf7_ebx & (1 << 18) != 0,
            // CPUID.7:EDX[15] is a processor with more than one core type.
            atom: leaf7_edx & (1 << 15) != 0 || core_type == 0x20,
            srbds_ctrl,
            bhi_ctrl: leaf7_2_edx & (1 << 4) != 0,
            arch_caps,
            mcu_opt_ctrl,
            auto_ibrs: ext21_eax & (1 << 8) != 0,
            amd_ibpb: ext8_ebx & (1 << 12) != 0,
            amd_ibpb_ret: ext8_ebx & (1 << 30) != 0,
            amd_ssb_no: ext8_ebx & (1 << 26) != 0,
            btc_no: ext8_ebx & (1 << 29) != 0,
            srso_no: ext21_eax & (1 << 29) != 0,
            tsa_no: ext21_ecx & 0b110 == 0b110,
        }
    }

    /// Whether the CPU enumerates every one of `bits` in
    /// `IA32_ARCH_CAPABILITIES`. A read that faulted is no evidence.
    #[must_use]
    pub fn arch_cap(&self, bits: u64) -> bool {
        self.arch_caps.is_some_and(|caps| caps & bits == bits)
    }

    /// Whether the CPU's `SPEC_CTRL.IBRS` is the legacy control, which
    /// protects the kernel only when every kernel entry writes it: an Intel
    /// CPU known not to enumerate enhanced IBRS. NARF writes it once.
    #[must_use]
    pub fn legacy_ibrs(&self) -> bool {
        self.vendor == Vendor::Intel
            && self
                .arch_caps
                .is_some_and(|caps| caps & ARCH_CAP_IBRS_ALL == 0)
    }

    /// The CPU's flaws: Linux `cpu_set_bug_bits`.
    ///
    /// LINUX-GAP: `X86_BUG_OLD_MICROCODE` needs Linux's list of microcode
    /// revisions, which NARF does not carry, and the errata Linux sets
    /// outside that function (`sysret_ss_attrs`, `null_seg`, ...) are not
    /// speculation flaws and are not modelled.
    #[must_use]
    pub fn bugs(&self) -> CpuBugs {
        let white = whitelist(self.vendor, self.family, self.model);
        let black = blacklist(
            self.vendor,
            self.family,
            self.model,
            self.stepping,
            self.atom,
        );
        let mut bugs = CpuBugs::default();

        if white & NO_ITLB_MULTIHIT == 0 && !self.arch_cap(ARCH_CAP_PSCHANGE_MC_NO) {
            bugs.set(CpuBug::ItlbMultihit);
        }
        if no_speculation(self.vendor, self.family, self.model) {
            return bugs;
        }
        bugs.set(CpuBug::SpectreV1);
        if spectre_v2_bug(self.vendor, self.family, self.model) {
            bugs.set(CpuBug::SpectreV2);
            bugs.set(CpuBug::SpectreV2User);
        }
        if ssb_bug(
            self.vendor,
            self.family,
            self.model,
            self.arch_caps.unwrap_or(0),
            self.amd_ssb_no,
        ) {
            bugs.set(CpuBug::SpecStoreBypass);
        }
        // AMD's Automatic IBRS counts as Intel's enhanced IBRS.
        let ibrs_enhanced = self.arch_cap(ARCH_CAP_IBRS_ALL) || self.auto_ibrs;
        if ibrs_enhanced && white & NO_EIBRS_PBRSB == 0 && !self.arch_cap(ARCH_CAP_PBRSB_NO) {
            bugs.set(CpuBug::EibrsPbrsb);
        }
        if white & NO_MDS == 0 && !self.arch_cap(ARCH_CAP_MDS_NO) {
            bugs.set(CpuBug::Mds);
            if white & MSBDS_ONLY != 0 {
                bugs.set(CpuBug::MsbdsOnly);
            }
        }
        if white & NO_SWAPGS == 0 {
            bugs.set(CpuBug::Swapgs);
        }
        // TSX_CTRL counts as well as TSX itself, which firmware or an
        // earlier kernel may have turned off.
        if !self.arch_cap(ARCH_CAP_TAA_NO) && (self.rtm || self.arch_cap(ARCH_CAP_TSX_CTRL_MSR)) {
            bugs.set(CpuBug::Taa);
        }
        if self.rng && black & (SRBDS | MMIO_SBDS) != 0 {
            bugs.set(CpuBug::Srbds);
        }
        if black & MMIO != 0 && !self.arch_cap(ARCH_CAP_MMIO_NO) {
            bugs.set(CpuBug::MmioStaleData);
        }
        if !self.btc_no && (black & RETBLEED != 0 || self.arch_cap(ARCH_CAP_RSBA)) {
            bugs.set(CpuBug::Retbleed);
        }
        if black & SMT_RSB != 0 {
            bugs.set(CpuBug::SmtRsb);
        }
        if black & SRSO != 0 && !self.srso_no {
            bugs.set(CpuBug::Srso);
        }
        // A VMM may have disabled GATHER by taking AVX away.
        if black & GDS != 0 && !self.arch_cap(ARCH_CAP_GDS_NO) && self.avx {
            bugs.set(CpuBug::Gds);
        }
        // A VMM sets RFDS_CLEAR for a guest that runs, or may come to run,
        // on an affected CPU.
        if !self.arch_cap(ARCH_CAP_RFDS_NO)
            && (self.arch_cap(ARCH_CAP_RFDS_CLEAR) || black & RFDS != 0)
        {
            bugs.set(CpuBug::Rfds);
        }
        // A hypervisor may hide enhanced IBRS.
        if white & NO_BHI == 0 && (ibrs_enhanced || self.hypervisor) {
            bugs.set(CpuBug::Bhi);
        }
        if self.amd_ibpb && !self.amd_ibpb_ret {
            bugs.set(CpuBug::IbpbNoRet);
        }
        // No affected CPU has BHI_CTRL. A guest that is not told ITS_NO may
        // run on an affected one.
        if self.vendor == Vendor::Intel
            && !self.arch_cap(ARCH_CAP_ITS_NO)
            && !self.bhi_ctrl
            && (self.hypervisor || black & ITS != 0)
        {
            bugs.set(CpuBug::Its);
            if black & ITS_NATIVE_ONLY != 0 {
                bugs.set(CpuBug::ItsNativeOnly);
            }
        }
        // Any Zen guest may move to an affected CPU.
        if self.vendor == Vendor::Amd
            && !self.tsa_no
            && (black & TSA != 0 || (self.hypervisor && self.family >= 0x17))
        {
            bugs.set(CpuBug::Tsa);
        }
        // A guest's own guests are for the outer hypervisor to isolate.
        if black & VMSCAPE != 0 && !self.hypervisor {
            bugs.set(CpuBug::Vmscape);
        }
        if white & NO_MELTDOWN != 0 || self.arch_cap(ARCH_CAP_RDCL_NO) {
            return bugs;
        }
        bugs.set(CpuBug::Meltdown);
        if white & NO_L1TF == 0 {
            bugs.set(CpuBug::L1tf);
        }
        bugs
    }

    /// The status of `bug` on this CPU, which has it, in the words of
    /// Linux's `cpu_show_common`. `ibrs` is whether the CPU's policy verified
    /// `SPEC_CTRL.IBRS` set, which protects the kernel from then on where
    /// IBRS is enhanced.
    ///
    /// Linux adds the state of SMT for MDS; the caller has that.
    #[must_use]
    pub fn mitigation(&self, bug: CpuBug, ibrs: bool) -> &'static str {
        // The microcode mitigations are on until software turns them off.
        // One whose control cannot be read is not claimed.
        let microcode_on = |off: u64| self.mcu_opt_ctrl.is_some_and(|ctrl| ctrl & off == 0);
        match bug {
            CpuBug::Retbleed
                if ibrs && self.vendor == Vendor::Intel && self.arch_cap(ARCH_CAP_IBRS_ALL) =>
            {
                "Mitigation: Enhanced IBRS"
            }
            CpuBug::Taa if !self.rtm => "Mitigation: TSX disabled",
            // An MDS_NO CPU leaks here only through TSX, or through MMIO
            // Stale Data.
            CpuBug::Srbds
                if self.arch_cap(ARCH_CAP_MDS_NO)
                    && !self.rtm
                    && !self.bugs().has(CpuBug::MmioStaleData) =>
            {
                "Mitigation: TSX disabled"
            }
            CpuBug::Srbds | CpuBug::Gds if self.hypervisor => {
                "Unknown: Dependent on hypervisor status"
            }
            CpuBug::Srbds if !self.srbds_ctrl => "Vulnerable: No microcode",
            CpuBug::Srbds if microcode_on(RNGDS_MITG_DIS) => "Mitigation: Microcode",
            CpuBug::Gds if !self.arch_cap(ARCH_CAP_GDS_CTRL) => "Vulnerable: No microcode",
            CpuBug::Gds if microcode_on(GDS_MITG_DIS | GDS_MITG_LOCKED) => "Mitigation: Microcode",
            CpuBug::Gds if microcode_on(GDS_MITG_DIS) => "Mitigation: Microcode (locked)",
            CpuBug::ItlbMultihit if !self.vmx => "KVM: Mitigation: VMX unsupported",
            CpuBug::ItlbMultihit => "Processor vulnerable",
            _ => "Vulnerable",
        }
    }

    /// The boot log's lines, prefix and status, for the flaws this CPU has.
    pub fn boot_report(self, ibrs: bool) -> impl Iterator<Item = (&'static str, &'static str)> {
        let bugs = self.bugs();
        BOOT_LOG
            .into_iter()
            .filter(move |&(bug, _)| bugs.has(bug))
            .map(move |(bug, prefix)| (prefix, self.mitigation(bug, ibrs)))
    }
}
