// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Daniel Hodges
// Related Linux source (v7.4-rc5): arch/x86/kernel/cpu/mce/amd.c.
//   https://github.com/torvalds/linux/blob/v7.4-rc5/arch/x86/kernel/cpu/mce/amd.c

//! AMD SMCA — Scalable MCA.
//!
//! Spec: `arch/specification/modern-cpu.md` §4.
//!
//! Zen+ silicon ships an extended per-bank register set in the
//! `MSR 0xC000_2000+` window (in addition to the legacy
//! `MSR 0x400+` MCA banks the existing `mce` module decodes).
//! This module surfaces those extended registers — the IPID,
//! syndrome, deferred-error status, and per-bank config — so
//! the MCE handler can log Zen-class errors with full fidelity.

#![cfg(target_arch = "x86_64")]
#![allow(dead_code)]

use crate::x86_64::cpuid::cpuid;
use crate::x86_64::msr::rdmsr;

const SMCA_BASE: u32 = 0xC000_2000;
/// Stride between bank `i`'s register block and bank `i+1`'s.
const BANK_STRIDE: u32 = 0x10;

// Per-bank offsets within the SMCA register block
// (`arch/x86/include/asm/mce.h` `MSR_AMD64_SMCA_MC0_*`).
pub const REG_CTL: u32 = 0x0;
pub const REG_STATUS: u32 = 0x1;
pub const REG_ADDR: u32 = 0x2;
pub const REG_MISC0: u32 = 0x3;
pub const REG_CONFIG: u32 = 0x4;
pub const REG_IPID: u32 = 0x5;
pub const REG_SYND: u32 = 0x6;
pub const REG_DESTAT: u32 = 0x8;

/// `true` iff CPUID(0x80000007).EBX[3] is set (SMCA).
pub fn supported() -> bool {
    // SAFETY: leaf 0x80000000 always defined.
    let max_ext = unsafe { cpuid(0x8000_0000, 0).0 };
    if max_ext < 0x8000_0007 {
        return false;
    }
    // SAFETY: extended leaf 0x8000_0007 valid.
    let (_, ebx, _, _) = unsafe { cpuid(0x8000_0007, 0) };
    ebx & (1 << 3) != 0
}

/// Decoded `MCA_IPID`: `InstanceId` in bits [31:0], `HardwareID` in
/// [43:32] and `McaType` in [63:48] (`MCI_IPID_HWID`, `MCI_IPID_MCATYPE`).
#[derive(Copy, Clone, Debug, Default)]
pub struct SmcaBankInfo {
    pub instance_id: u32,
    pub hardware_id: u16,
    pub mca_type: u16,
}

impl SmcaBankInfo {
    pub fn decode(raw: u64) -> Self {
        Self {
            instance_id: raw as u32,
            hardware_id: ((raw >> 32) & 0xFFF) as u16,
            mca_type: (raw >> 48) as u16,
        }
    }
}

/// SMCA bank type, identified by its (`HardwareID`, `McaType`) pair as in
/// `amd.c::smca_hwid_mcatypes` (the subset NARF names).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BankType {
    Ls,
    LsV2,
    If,
    L2,
    De,
    Ex,
    Fp,
    L3,
    Cs,
    Pie,
    Umc,
    UmcV2,
    Pb,
    Psp,
    Smu,
    Mp5,
    Nbio,
    Pcie,
    Other(u16, u16),
}

impl BankType {
    /// `smca_get_bank_type`'s lookup.
    pub fn from_ids(hwid: u16, mcatype: u16) -> Self {
        match (hwid, mcatype) {
            (0xB0, 0x0) => Self::Ls,
            (0xB0, 0x10) => Self::LsV2,
            (0xB0, 0x1) => Self::If,
            (0xB0, 0x2) => Self::L2,
            (0xB0, 0x3) => Self::De,
            (0xB0, 0x5) => Self::Ex,
            (0xB0, 0x6) => Self::Fp,
            (0xB0, 0x7) => Self::L3,
            (0x2E, 0x0) => Self::Cs,
            (0x2E, 0x1) => Self::Pie,
            (0x96, 0x0) => Self::Umc,
            (0x96, 0x1) => Self::UmcV2,
            (0x05, 0x0) => Self::Pb,
            (0xFF, 0x0) => Self::Psp,
            (0x01, 0x0) => Self::Smu,
            (0x01, 0x2) => Self::Mp5,
            (0x18, 0x0) => Self::Nbio,
            (0x46, 0x0) => Self::Pcie,
            (h, t) => Self::Other(h, t),
        }
    }

    /// Bank type of a decoded IPID.
    pub fn of(info: &SmcaBankInfo) -> Self {
        Self::from_ids(info.hardware_id, info.mca_type)
    }

    /// A unified memory controller bank (`SMCA_UMC`, `SMCA_UMC_V2`).
    pub fn is_umc(self) -> bool {
        matches!(self, Self::Umc | Self::UmcV2)
    }
}

/// MSR address of register `off` of SMCA bank `bank`
/// (`MSR_AMD64_SMCA_MCx_*`).
pub fn bank_reg(bank: u8, off: u32) -> u32 {
    bank_msr(bank, off)
}

fn bank_msr(bank: u8, off: u32) -> u32 {
    SMCA_BASE + (bank as u32) * BANK_STRIDE + off
}

/// Read the bank-config MSR (`MCi_CONFIG`).
///
/// # Safety
/// CPL = 0; SMCA supported; `bank` < architectural bank count.
pub unsafe fn read_config(bank: u8) -> u64 {
    // SAFETY: caller-asserted.
    unsafe { rdmsr(bank_msr(bank, REG_CONFIG)) }
}

/// Read the IPID (Instance + Hardware id + bank type).
///
/// # Safety
/// Same as `read_config`.
pub unsafe fn read_ipid(bank: u8) -> u64 {
    // SAFETY: caller-asserted.
    unsafe { rdmsr(bank_msr(bank, REG_IPID)) }
}

/// Read the syndrome.
///
/// # Safety
/// Same as `read_config`.
pub unsafe fn read_synd(bank: u8) -> u64 {
    // SAFETY: caller-asserted.
    unsafe { rdmsr(bank_msr(bank, REG_SYND)) }
}

/// Read the deferred-error status.
///
/// # Safety
/// Same as `read_config`.
pub unsafe fn read_destat(bank: u8) -> u64 {
    // SAFETY: caller-asserted.
    unsafe { rdmsr(bank_msr(bank, REG_DESTAT)) }
}

/// Read the extended MISC0 register.
///
/// # Safety
/// Same as `read_config`.
pub unsafe fn read_misc0(bank: u8) -> u64 {
    // SAFETY: caller-asserted.
    unsafe { rdmsr(bank_msr(bank, REG_MISC0)) }
}

/// Convenience: decode the IPID for `bank` into a `SmcaBankInfo`
/// + a `BankType`.
///
/// # Safety
/// CPL = 0; SMCA supported.
pub unsafe fn bank_info(bank: u8) -> (SmcaBankInfo, BankType) {
    // SAFETY: caller-asserted.
    let raw = unsafe { read_ipid(bank) };
    let info = SmcaBankInfo::decode(raw);
    let kind = BankType::of(&info);
    (info, kind)
}
