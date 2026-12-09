// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Daniel Hodges
// Related Linux source (v7.4-rc6): arch/x86/kernel/cpu/mce/severity.c
//   (severities[], error_context, mce_severity_amd, mce_severity_intel) and
//   arch/x86/kernel/cpu/mce/internal.h (enum severity_level).
//   https://github.com/torvalds/linux/blob/v7.4-rc6/arch/x86/kernel/cpu/mce/severity.c

//! Machine-check grading: Linux `mce_severity`, table-driven on Intel (first
//! matching row wins) and the AMD PPR rules on AMD and Hygon.
//!
//! NARF has no `memory_failure` (no hwpoison page offlining), so the table is
//! Linux's without `CONFIG_MEMORY_FAILURE`: every action-required error falls
//! to "Action required: unknown MCACOD" (panic). NARF has no MCE-safe
//! exception-table entries and no `copy_mc_*` copies, so [`error_context`]
//! never returns [`Context::KernelRecov`]: a kernel-mode error is graded as
//! unrecoverable.
//!
//! Pure functions over a record and [`SevConfig`]: no MSR access, so the
//! `#MC` path and the smokes share them.

use super::mce::{MCG_STATUS_EIPV, MCG_STATUS_MCIP, MCG_STATUS_RIPV};
use super::mce_core::{
    McRecord, MCI_STATUS_ADDRV, MCI_STATUS_DEFERRED, MCI_STATUS_EN, MCI_STATUS_MISCV,
    MCI_STATUS_OVER, MCI_STATUS_PCC, MCI_STATUS_S, MCI_STATUS_UC, MCI_STATUS_VAL,
};

/// `MCI_STATUS_AR`: action required.
pub const MCI_STATUS_AR: u64 = 1 << 55;

// `enum severity_level`, in order.
pub const MCE_NO_SEVERITY: u8 = 0;
pub const MCE_DEFERRED_SEVERITY: u8 = 1;
pub const MCE_UCNA_SEVERITY: u8 = MCE_DEFERRED_SEVERITY;
pub const MCE_KEEP_SEVERITY: u8 = 2;
pub const MCE_SOME_SEVERITY: u8 = 3;
pub const MCE_AO_SEVERITY: u8 = 4;
pub const MCE_UC_SEVERITY: u8 = 5;
pub const MCE_AR_SEVERITY: u8 = 6;
pub const MCE_PANIC_SEVERITY: u8 = 7;

// `asm/mce.h` MCA error codes.
const MCACOD: u64 = 0xefff;
const MCACOD_SCRUB: u64 = 0x00C0;
const MCACOD_SCRUBMSK: u64 = 0xeff0;
const MCACOD_L3WB: u64 = 0x017A;

/// Where the machine check hit (`enum context`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Context {
    Kernel,
    User,
    /// Kernel code with an MCE-safe fixup; NARF has none.
    KernelRecov,
}

/// What the grading depends on beyond the record (`mca_cfg.ser`,
/// `mce_flags`, `boot_cpu_data`).
#[derive(Copy, Clone, Debug, Default)]
pub struct SevConfig {
    /// AMD or Hygon: [`severity_amd`].
    pub amd: bool,
    /// `mca_cfg.ser` (MCG_CAP.MCG_SER_P).
    pub ser: bool,
    pub succor: bool,
    pub overflow_recov: bool,
    /// Intel `x86_vfm << 8 | stepping` as `(family << 16 | model << 8 |
    /// stepping)`, 0 elsewhere.
    pub vfm: u32,
}

/// `error_context`: user mode when the saved CS is ring 3, otherwise the
/// kernel. Linux also returns `IN_KERNEL_RECOV` for a kernel IP with an
/// MCE-safe fixup or a `copy_from_user`; NARF has neither (module doc).
pub fn error_context(rec: &McRecord) -> Context {
    if rec.cs & 3 == 3 {
        Context::User
    } else {
        Context::Kernel
    }
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum Ser {
    Any,
    Required,
    No,
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum Excp {
    Any,
    Excp,
}

struct Row {
    mask: u64,
    result: u64,
    sev: u8,
    mcgmask: u64,
    mcgres: u64,
    ser: Ser,
    context: Option<Context>,
    excp: Excp,
    /// `(vfm without stepping, min stepping)`.
    vfm: Option<(u32, u8)>,
    banks: Option<(u8, u8)>,
    msg: &'static str,
}

const fn row(sev: u8, msg: &'static str, mask: u64, result: u64) -> Row {
    Row {
        mask,
        result,
        sev,
        mcgmask: 0,
        mcgres: 0,
        ser: Ser::Any,
        context: None,
        excp: Excp::Any,
        vfm: None,
        banks: None,
        msg,
    }
}

impl Row {
    const fn excp(mut self) -> Self {
        self.excp = Excp::Excp;
        self
    }
    const fn ser(mut self) -> Self {
        self.ser = Ser::Required;
        self
    }
    const fn noser(mut self) -> Self {
        self.ser = Ser::No;
        self
    }
    const fn ctx(mut self, c: Context) -> Self {
        self.context = Some(c);
        self
    }
    const fn mcg(mut self, mask: u64, res: u64) -> Self {
        self.mcgmask = mask;
        self.mcgres = res;
        self
    }
}

const UC_S: u64 = MCI_STATUS_UC | MCI_STATUS_S;
const UC_AR: u64 = MCI_STATUS_UC | MCI_STATUS_AR;
const UC_SAR: u64 = MCI_STATUS_UC | MCI_STATUS_S | MCI_STATUS_AR;
const ADDR: u64 = MCI_STATUS_ADDRV | MCI_STATUS_MISCV;
/// `INTEL_SKYLAKE_X` (family 6, model 0x55) as `family << 16 | model << 8`.
const INTEL_SKYLAKE_X: u32 = (6 << 16) | (0x55 << 8);

/// `severities[]` without the `CONFIG_MEMORY_FAILURE` rows (module doc).
static SEVERITIES: [Row; 21] = [
    row(MCE_NO_SEVERITY, "Invalid", MCI_STATUS_VAL, 0),
    row(MCE_NO_SEVERITY, "Not enabled", MCI_STATUS_EN, 0).excp(),
    row(
        MCE_PANIC_SEVERITY,
        "Processor context corrupt",
        MCI_STATUS_PCC,
        MCI_STATUS_PCC,
    ),
    row(MCE_PANIC_SEVERITY, "MCIP not set in MCA handler", 0, 0)
        .excp()
        .mcg(MCG_STATUS_MCIP, 0),
    row(MCE_PANIC_SEVERITY, "Neither restart nor error IP", 0, 0)
        .excp()
        .mcg(MCG_STATUS_RIPV | MCG_STATUS_EIPV, 0),
    row(MCE_PANIC_SEVERITY, "In kernel and no restart IP", 0, 0)
        .excp()
        .ctx(Context::Kernel)
        .mcg(MCG_STATUS_RIPV, 0),
    row(MCE_PANIC_SEVERITY, "In kernel and no restart IP", 0, 0)
        .excp()
        .ctx(Context::KernelRecov)
        .mcg(MCG_STATUS_RIPV, 0),
    row(MCE_KEEP_SEVERITY, "Corrected error", MCI_STATUS_UC, 0).noser(),
    row(
        MCE_AO_SEVERITY,
        "Action optional: memory scrubbing error",
        UC_AR | MCACOD_SCRUBMSK,
        MCI_STATUS_UC | MCACOD_SCRUB,
    )
    .ser(),
    row(
        MCE_AO_SEVERITY,
        "Action optional: last level cache writeback error",
        UC_AR | MCACOD,
        MCI_STATUS_UC | MCACOD_L3WB,
    )
    .ser(),
    Row {
        vfm: Some((INTEL_SKYLAKE_X, 4)),
        banks: Some((13, 18)),
        ..row(
            MCE_AO_SEVERITY,
            "Uncorrected Patrol Scrub Error",
            MCI_STATUS_UC | ADDR | 0xffff_eff0,
            ADDR | 0x0010_00c0,
        )
        .ser()
    },
    row(
        MCE_UCNA_SEVERITY,
        "Uncorrected no action required",
        UC_SAR,
        MCI_STATUS_UC,
    )
    .ser(),
    row(
        MCE_PANIC_SEVERITY,
        "Illegal combination (UCNA with AR=1)",
        MCI_STATUS_OVER | UC_SAR,
        UC_AR,
    )
    .ser(),
    row(
        MCE_KEEP_SEVERITY,
        "Non signaled machine check",
        MCI_STATUS_S,
        0,
    )
    .ser(),
    row(
        MCE_PANIC_SEVERITY,
        "Action required with lost events",
        MCI_STATUS_OVER | UC_SAR,
        MCI_STATUS_OVER | UC_SAR,
    )
    .ser(),
    row(
        MCE_PANIC_SEVERITY,
        "Action required: unknown MCACOD",
        MCI_STATUS_OVER | UC_SAR,
        UC_SAR,
    )
    .ser(),
    row(
        MCE_SOME_SEVERITY,
        "Action optional: unknown MCACOD",
        MCI_STATUS_OVER | UC_SAR,
        UC_S,
    )
    .ser(),
    row(
        MCE_SOME_SEVERITY,
        "Action optional with lost events",
        MCI_STATUS_OVER | UC_SAR,
        MCI_STATUS_OVER | UC_S,
    )
    .ser(),
    row(
        MCE_PANIC_SEVERITY,
        "Overflowed uncorrected",
        MCI_STATUS_OVER | MCI_STATUS_UC,
        MCI_STATUS_OVER | MCI_STATUS_UC,
    ),
    row(
        MCE_PANIC_SEVERITY,
        "Uncorrected in kernel",
        MCI_STATUS_UC,
        MCI_STATUS_UC,
    )
    .ctx(Context::Kernel),
    row(MCE_UC_SEVERITY, "Uncorrected", MCI_STATUS_UC, MCI_STATUS_UC),
];

/// `mce_severity_intel`: the first row the record matches; the last row
/// ("No match", `MCE_SOME_SEVERITY`) always does.
pub fn severity_intel(
    rec: &McRecord,
    ctx: Context,
    is_excp: bool,
    cfg: &SevConfig,
) -> (u8, &'static str) {
    for s in SEVERITIES.iter() {
        if rec.status & s.mask != s.result {
            continue;
        }
        if rec.mcgstatus & s.mcgmask != s.mcgres {
            continue;
        }
        match s.ser {
            Ser::Required if !cfg.ser => continue,
            Ser::No if cfg.ser => continue,
            _ => {}
        }
        if s.context.is_some_and(|c| c != ctx) {
            continue;
        }
        if s.excp == Excp::Excp && !is_excp {
            continue;
        }
        if let Some((vfm, stepping)) = s.vfm {
            if cfg.vfm >> 8 != vfm >> 8 || (cfg.vfm & 0xff) < u32::from(stepping) {
                continue;
            }
        }
        if let Some((lo, hi)) = s.banks {
            if rec.bank < lo || rec.bank > hi {
                continue;
            }
        }
        return (s.sev, s.msg);
    }
    (MCE_SOME_SEVERITY, "No match")
}

/// `mce_severity_amd` (AMD PPR "Machine Check Error Handling"). Only a
/// panic carries a message, as in Linux.
pub fn severity_amd(rec: &McRecord, ctx: Context, cfg: &SevConfig) -> (u8, Option<&'static str>) {
    if rec.status & MCI_STATUS_PCC != 0 {
        return (MCE_PANIC_SEVERITY, Some("Processor Context Corrupt"));
    }
    if rec.status & MCI_STATUS_DEFERRED != 0 {
        return (MCE_DEFERRED_SEVERITY, None);
    }
    if rec.status & MCI_STATUS_UC == 0 {
        return (MCE_KEEP_SEVERITY, None);
    }
    if rec.status & MCI_STATUS_OVER != 0 && !cfg.overflow_recov {
        return (
            MCE_PANIC_SEVERITY,
            Some("Overflowed uncorrected error without MCA Overflow Recovery"),
        );
    }
    if !cfg.succor {
        return (
            MCE_PANIC_SEVERITY,
            Some("Uncorrected error without MCA Recovery"),
        );
    }
    if ctx == Context::Kernel {
        return (
            MCE_PANIC_SEVERITY,
            Some("Uncorrected unrecoverable error in kernel context"),
        );
    }
    (MCE_AR_SEVERITY, None)
}

/// `mce_severity`: the grade and, when there is one, its message.
pub fn mce_severity(rec: &McRecord, is_excp: bool, cfg: &SevConfig) -> (u8, Option<&'static str>) {
    let ctx = error_context(rec);
    if cfg.amd {
        severity_amd(rec, ctx, cfg)
    } else {
        let (sev, msg) = severity_intel(rec, ctx, is_excp, cfg);
        (sev, Some(msg))
    }
}
