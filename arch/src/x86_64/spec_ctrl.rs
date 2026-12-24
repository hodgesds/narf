// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 1994 Linus Torvalds
// Linux sources for portions of this file:
// - arch/x86/kernel/cpu/bugs.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/arch/x86/kernel/cpu/bugs.c
//   Original authors: Linus Torvalds
// - arch/x86/kernel/cpu/common.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/arch/x86/kernel/cpu/common.c
// - arch/x86/kernel/process.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/arch/x86/kernel/process.c
// Modified for NARF, 2026-12-08. The Speculative Store Bypass mode, its
// command line, the flaw's detection, the mitigation selection and the
// per-task switch are adapted from those files; the feature probe and the
// verified per-CPU baseline are NARF's own.

//! Speculative-execution mitigations: IBRS / IBPB / STIBP / SSBD.
//!
//! Reference: **Intel SDM Vol 4 §2.16** + **AMD APM Vol 2 §3.16**
//! ("Speculation Control"). The architectural surface is shared
//! across vendors:
//!
//! | MSR    | name              | bit purpose                          |
//! |--------|-------------------|--------------------------------------|
//! | 0x48   | IA32_SPEC_CTRL    | bit 0 = IBRS, 1 = STIBP, 2 = SSBD    |
//! | 0x49   | IA32_PRED_CMD     | write 1 to bit 0 = IBPB              |
//! | 0x10B  | IA32_FLUSH_CMD    | write 1 to bit 0 = L1D_FLUSH         |
//!
//! ## CPUID gates (SDM Vol 2A "CPUID instruction" + SDM Vol 4 §2.16):
//!
//! - CPUID(7, 0).EDX[26] = IBRS / IBPB supported.
//! - CPUID(7, 0).EDX[27] = STIBP supported.
//! - CPUID(7, 0).EDX[31] = SSBD supported.
//! - CPUID(7, 0).EDX[28] = L1D_FLUSH supported.
//! - AMD CPUID(0x8000_0008).EBX[12,14,15,24] = IBPB, IBRS, STIBP,
//!   architectural SSBD respectively.
//! - CPUID(0x8000_0021, 0).EAX[8] = AMD Automatic IBRS supported.
//!
//! Stage cut: feature detection + per-CPU enable for Automatic IBRS (falling
//! back to legacy IBRS) and STIBP, plus `ibpb()` and `l1d_flush()`
//! standalone barriers. The baseline does not issue an IBPB on task switches.
//!
//! ## Speculative Store Bypass
//!
//! SSBD is not part of that baseline unless the command line asks for it.
//! As on Linux (`arch/x86/kernel/cpu/bugs.c`, `ssb_select_mitigation`), the
//! system runs in one [`SsbMode`], chosen on the boot CPU from
//! `spec_store_bypass_disable=` / `nospec_store_bypass_disable`
//! ([`parse_ssb_cmdline`], [`select_ssb_mitigation`]):
//!
//! | mode      | `SPEC_CTRL.SSBD`                                        |
//! |-----------|---------------------------------------------------------|
//! | `None`    | never set                                               |
//! | `Disable` | set in every CPU's baseline                             |
//! | `Prctl`   | follows the running task ([`switch_task_ssbd`])         |
//! | `Seccomp` | as `Prctl`; seccomp tasks are opted in by the kernel    |
//!
//! `auto`, the default, is `Prctl` on a CPU that has the flaw and the
//! control. The control is `SPEC_CTRL.SSBD` on Intel CPUs and on AMD CPUs
//! with `AMD_SSBD`; it is a per-logical-CPU bit, so the per-task switch
//! needs no SMT-sibling coordination. Older AMD CPUs have it in `LS_CFG`
//! (families 15h to 17h) or, under a hypervisor, in `VIRT_SPEC_CTRL`:
//! [`super::amd_ssbd`] selects the system's [`SsbdForm`] and carries those
//! two, including Linux's per-core count for the `LS_CFG` bit of a Zen
//! core. In the table above, read `SPEC_CTRL.SSBD` as the form's bit.

#![cfg(target_arch = "x86_64")]
#![allow(dead_code)]

use core::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};

use narf_lib::percpu::MAX_CPUS;

use super::amd_ssbd::{self, SsbdForm};
use crate::mitigations::{AttackVector, Mitigations, SmtMitigations};
use crate::x86_64::cpuid::cpuid;
use crate::x86_64::ident::Vendor;
use crate::x86_64::msr::{rdmsr_or_gp, wrmsr, wrmsr_or_gp, IA32_EFER};

pub const MSR_IA32_SPEC_CTRL: u32 = 0x48;
pub const MSR_IA32_PRED_CMD: u32 = 0x49;
pub const MSR_IA32_FLUSH_CMD: u32 = 0x10B;
pub const MSR_IA32_ARCH_CAPABILITIES: u32 = 0x10A;

/// `IA32_ARCH_CAPABILITIES.RDCL_NO`: not susceptible to Meltdown or L1TF.
pub(crate) const ARCH_CAP_RDCL_NO: u64 = 1 << 0;
/// `IBRS_ALL`: enhanced IBRS, which need not be written again after a
/// switch to a more privileged mode.
pub(crate) const ARCH_CAP_IBRS_ALL: u64 = 1 << 1;
/// `SKIP_L1DFL_VMENTRY`: a hypervisor need not flush the L1D on VM entry.
pub(crate) const ARCH_CAP_SKIP_VMENTRY_L1DFLUSH: u64 = 1 << 3;
/// `IA32_ARCH_CAPABILITIES.SSB_NO`: not susceptible to Speculative Store
/// Bypass.
pub const ARCH_CAP_SSB_NO: u64 = 1 << 4;
/// `MDS_NO`: not susceptible to Microarchitectural Data Sampling.
pub(crate) const ARCH_CAP_MDS_NO: u64 = 1 << 5;
/// `TAA_NO`: not susceptible to TSX Asynchronous Abort.
pub(crate) const ARCH_CAP_TAA_NO: u64 = 1 << 8;
/// `RFDS_NO`: not susceptible to Register File Data Sampling.
pub(crate) const ARCH_CAP_RFDS_NO: u64 = 1 << 27;
/// `RFDS_CLEAR`: `VERW` clears the register file's stale data.
pub(crate) const ARCH_CAP_RFDS_CLEAR: u64 = 1 << 28;

pub const SPEC_CTRL_IBRS: u64 = 1 << 0;
pub const SPEC_CTRL_STIBP: u64 = 1 << 1;
pub const SPEC_CTRL_SSBD: u64 = 1 << 2;

/// `IA32_EFER.AIBRSE` enables AMD Automatic IBRS.
pub const EFER_AUTOIBRS: u64 = 1 << 21;

pub const PRED_CMD_IBPB: u64 = 1 << 0;
pub const FLUSH_CMD_L1D: u64 = 1 << 0;

/// Result of applying this module's baseline controls on one CPU.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ApplyResult {
    Applied,
    Unsupported,
    Fault,
}

/// Bit-flag snapshot of available speculation-control features.
#[derive(Copy, Clone, Debug, Default)]
pub struct SpecCtrlFeatures {
    pub ibrs: bool,
    pub ibpb: bool,
    pub stibp: bool,
    pub ssbd: bool,
    pub l1d_flush: bool,
    pub auto_ibrs: bool,
}

impl SpecCtrlFeatures {
    /// Probe via CPUID.
    pub fn probe() -> Self {
        use super::ident::{read, Vendor};
        // SAFETY: leaf 0 and the extended maximum are always defined.
        let max_basic = unsafe { cpuid(0, 0).0 };
        // SAFETY: the extended maximum leaf is always defined, as above.
        let max_ext = unsafe { cpuid(0x8000_0000, 0).0 };
        let amd = matches!(read().vendor, Vendor::Amd | Vendor::Hygon);
        // SAFETY: query only leaves enumerated for the current CPU/vendor.
        unsafe {
            Self::from_leaves(
                if max_basic >= 7 { cpuid(7, 0).3 } else { 0 },
                if amd && max_ext >= 0x8000_0008 {
                    cpuid(0x8000_0008, 0).1
                } else {
                    0
                },
                if amd && max_ext >= 0x8000_0021 {
                    cpuid(0x8000_0021, 0).0
                } else {
                    0
                },
            )
        }
    }

    pub(crate) fn from_leaves(edx: u32, amd_ebx: u32, amd_eax: u32) -> Self {
        Self {
            ibrs: edx & (1 << 26) != 0 || amd_ebx & (1 << 14) != 0,
            ibpb: edx & (1 << 26) != 0 || amd_ebx & (1 << 12) != 0,
            stibp: edx & (1 << 27) != 0 || amd_ebx & (1 << 15) != 0,
            // VIRT_SSBD (bit 25) uses a different MSR.
            ssbd: edx & (1 << 31) != 0 || amd_ebx & (1 << 24) != 0,
            l1d_flush: edx & (1 << 28) != 0,
            auto_ibrs: amd_eax & (1 << 8) != 0,
        }
    }
}

static FEATURES_RAW: [AtomicU8; MAX_CPUS] = [const { AtomicU8::new(0xFF) }; MAX_CPUS];

/// Cached features. Probes on first call.
pub fn features() -> SpecCtrlFeatures {
    let Some(slot) = FEATURES_RAW.get(crate::narf_arch_cpu_id()) else {
        return SpecCtrlFeatures::probe();
    };
    let cached = slot.load(Ordering::Acquire);
    if cached != 0xFF {
        return SpecCtrlFeatures {
            ibrs: cached & 1 != 0,
            stibp: cached & 2 != 0,
            ssbd: cached & 4 != 0,
            l1d_flush: cached & 8 != 0,
            auto_ibrs: cached & 16 != 0,
            ibpb: cached & 32 != 0,
        };
    }
    let f = SpecCtrlFeatures::probe();
    let bits = (f.ibrs as u8)
        | ((f.stibp as u8) << 1)
        | ((f.ssbd as u8) << 2)
        | ((f.l1d_flush as u8) << 3)
        | ((f.auto_ibrs as u8) << 4)
        | ((f.ibpb as u8) << 5);
    slot.store(bits, Ordering::Release);
    f
}

/// Read `IA32_SPEC_CTRL`. Returns 0 if the MSR isn't available.
///
/// # Safety
/// CPL = 0.
pub unsafe fn read() -> u64 {
    let f = features();
    if !f.ibrs && !f.stibp && !f.ssbd {
        return 0;
    }
    rdmsr_or_gp(MSR_IA32_SPEC_CTRL).unwrap_or(0)
}

/// Set `IA32_SPEC_CTRL` outside the baseline policy and invalidate its
/// readback. No-op when the CPU exposes no architectural SPEC_CTRL bits.
///
/// # Safety
/// CPL = 0, pinned on the current CPU, serialized with policy transitions.
/// The caller owns the safety of each weakened trust boundary.
pub unsafe fn write(bits: u64) {
    let f = features();
    if !f.ibrs && !f.stibp && !f.ssbd {
        return;
    }
    // A raw write bypasses policy readback. Reapply the policy before
    // advertising a verified state for this CPU again. The task switch must
    // not put the old baseline back over it either.
    crate::speculation::invalidate_current_cpu();
    disarm_ssbd_switch(crate::narf_arch_cpu_id());
    let _ = wrmsr_or_gp(MSR_IA32_SPEC_CTRL, bits);
}

/// Which of the controls this module owns the Protected baseline sets on
/// every CPU. Selected once for the system, on the boot CPU.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) struct Baseline {
    /// The kernel's Spectre v2 mitigation: Automatic IBRS, else legacy IBRS
    /// ([`SpectreV2Status::kernel`]).
    pub ibrs: bool,
    /// STIBP ([`SpectreV2Status::stibp`]).
    pub stibp: bool,
    /// SSBD for every task ([`SsbMode::Disable`]).
    pub ssbd: bool,
}

impl Baseline {
    /// Automatic IBRS or IBRS, and STIBP, with SSBD as given: what
    /// `mitigations=auto` selects.
    pub(crate) const fn auto(ssbd: bool) -> Self {
        Self {
            ibrs: true,
            stibp: true,
            ssbd,
        }
    }
}

/// The SPEC_CTRL value the baseline wants and the bits it owns. `baseline`
/// says which controls it sets; a bit is owned either way, so a value
/// firmware or a previous kernel left behind is cleared (Linux clears
/// `SPEC_CTRL_MITIGATIONS_MASK` from `x86_spec_ctrl_base` the same way).
pub(crate) fn desired_value(
    old: u64,
    features: SpecCtrlFeatures,
    enable: bool,
    baseline: Baseline,
) -> Option<(u64, u64)> {
    let supported = (if features.ibrs { SPEC_CTRL_IBRS } else { 0 })
        | (if features.stibp { SPEC_CTRL_STIBP } else { 0 })
        | (if features.ssbd { SPEC_CTRL_SSBD } else { 0 });
    if supported == 0 {
        return None;
    }
    let selected = (if baseline.ibrs { SPEC_CTRL_IBRS } else { 0 })
        | (if baseline.stibp { SPEC_CTRL_STIBP } else { 0 })
        | (if baseline.ssbd { SPEC_CTRL_SSBD } else { 0 });
    let set = if enable { supported & selected } else { 0 };
    Some(((old & !supported) | set, supported))
}

/// Enable or disable this module's baseline controls on the current CPU.
///
/// CPUID is deliberately probed locally instead of using [`features`]:
/// hybrid and hot-plugged systems may expose a different supported subset
/// on each logical CPU. Bits not owned by this module are preserved.
///
/// # Safety
///
/// CPL = 0, and the caller satisfies the pinning and trust-boundary
/// requirements of [`crate::speculation::configure_current_cpu`].
pub unsafe fn apply_default_controls(enable: bool) -> ApplyResult {
    let policy = if enable {
        crate::speculation::Policy::Protected
    } else {
        crate::speculation::Policy::Disabled
    };
    // SAFETY: caller owns this CPU's privileged policy transition.
    match unsafe { crate::speculation::configure_current_cpu(policy) } {
        crate::speculation::State::Protected | crate::speculation::State::Disabled => {
            ApplyResult::Applied
        }
        crate::speculation::State::Unsupported => ApplyResult::Unsupported,
        _ => ApplyResult::Fault,
    }
}

/// Packed read-back bits. Low bits have their architectural SPEC_CTRL positions.
pub(crate) const VERIFIED_AUTO_IBRS: u8 = 1 << 3;
/// This CPU's SPEC_CTRL was verified to take and drop SSBD on top of the
/// baseline, and its task switch is armed with that baseline.
pub(crate) const VERIFIED_SSBD_SWITCH: u8 = 1 << 4;

/// Apply locally probed controls. Register access is passed in so tests can
/// exercise feature combinations and fault/rollback paths without changing CPUs.
/// `baseline` is which controls the Protected baseline sets
/// ([`desired_value`]).
pub(crate) fn apply_controls(
    features: SpecCtrlFeatures,
    enable: bool,
    baseline: Baseline,
    read: impl Fn(u32) -> Result<u64, super::msr::MsrFault>,
    write: impl Fn(u32, u64) -> Result<(), super::msr::MsrFault>,
) -> Result<u8, ApplyResult> {
    let has_spec_ctrl = features.ibrs || features.stibp || features.ssbd;
    if !has_spec_ctrl && !features.auto_ibrs {
        return Err(ApplyResult::Unsupported);
    }

    // An AutoIBRS-only CPU has EFER but need not provide SPEC_CTRL at all.
    let old_ctrl = if has_spec_ctrl {
        read(MSR_IA32_SPEC_CTRL).map_err(|_| ApplyResult::Fault)?
    } else {
        0
    };
    let verified_write = |reg, value, mask| {
        write(reg, value).is_ok()
            && matches!(read(reg), Ok(observed) if observed & mask == value & mask)
    };
    let mut changed_efer = None;
    let mut auto_ibrs = false;
    if features.auto_ibrs {
        let old = read(IA32_EFER).map_err(|_| ApplyResult::Fault)?;
        let want = enable && baseline.ibrs;
        let new = if want {
            old | EFER_AUTOIBRS
        } else {
            old & !EFER_AUTOIBRS
        };
        if new == old {
            auto_ibrs = want;
        } else if verified_write(IA32_EFER, new, EFER_AUTOIBRS) {
            changed_efer = Some(old);
            auto_ibrs = want;
        } else {
            // Hypervisors can reject AIBRSE. Before falling back, establish
            // that EFER is back at its entry value.
            let restored =
                read(IA32_EFER) == Ok(old) || verified_write(IA32_EFER, old, EFER_AUTOIBRS);
            if restored && enable && !want {
                // A baseline without the kernel mitigation, on a CPU that
                // will not drop AIBRSE: it stays protected, and says so.
                auto_ibrs = true;
            } else if !restored || !enable || !features.ibrs {
                // Disabling failed, or enabling did and there is no legacy
                // IBRS to fall back to.
                return Err(ApplyResult::Fault);
            }
        }
    }

    let (mut new_ctrl, mask) =
        desired_value(old_ctrl, features, enable, baseline).unwrap_or((old_ctrl, 0));
    if auto_ibrs && features.ibrs {
        new_ctrl &= !SPEC_CTRL_IBRS;
    }
    if mask != 0 && !verified_write(MSR_IA32_SPEC_CTRL, new_ctrl, mask) {
        let _ = write(MSR_IA32_SPEC_CTRL, old_ctrl);
        if let Some(old) = changed_efer {
            let _ = write(IA32_EFER, old);
        }
        return Err(ApplyResult::Fault);
    }
    Ok((new_ctrl & mask) as u8 | if auto_ibrs { VERIFIED_AUTO_IBRS } else { 0 })
}

/// Enable Automatic IBRS where available, otherwise legacy IBRS, plus the
/// supported STIBP control on this CPU, and SSBD as the selected
/// [`SsbMode`] directs.
///
/// # Safety
/// CPL = 0.
pub unsafe fn enable_default_mitigations() {
    // SAFETY: inherited from this function's contract.
    let _ = unsafe { apply_default_controls(true) };
}

/// Indirect-branch predictor barrier. Used at security
/// boundaries (e.g. entering an isolated process / driver
/// domain) to flush BTB poisoning.
///
/// No-op when CPUID doesn't advertise IBPB.
///
/// # Safety
/// CPL = 0.
pub unsafe fn ibpb() {
    if !features().ibpb {
        return;
    }
    let _ = wrmsr_or_gp(MSR_IA32_PRED_CMD, PRED_CMD_IBPB);
}

/// L1 data-cache flush, on behalf of a guest that writes
/// `IA32_FLUSH_CMD` itself. The host's own flush before a guest
/// entry is `guest_spec::GuestEntry::flush_l1d`.
///
/// # Safety
/// CPL = 0.
pub unsafe fn l1d_flush() {
    if !features().l1d_flush {
        return;
    }
    // wrmsr_or_gp: feature is microcode-gated even when
    // CPUID(7,0).EDX[28] is set — best-effort.
    let _ = wrmsr_or_gp(MSR_IA32_FLUSH_CMD, FLUSH_CMD_L1D);
}

// ── Speculative Store Bypass (Spectre v4) ───────────────────────────
//
// Related Linux source (v7.1-rc5, e7ae89a0c97c):
//   arch/x86/kernel/cpu/bugs.c    ssb_parse_cmdline, nossb_parse_cmdline,
//                                 ssb_select_mitigation, ssb_apply_mitigation,
//                                 ssb_strings, update_spec_ctrl_cond
//   arch/x86/kernel/cpu/common.c  cpu_set_bug_bits, cpu_vuln_whitelist
//   arch/x86/kernel/process.c     __speculation_ctrl_update

/// How the system treats Speculative Store Bypass: Linux
/// `enum ssb_mitigation`. One value for the whole system, selected on the
/// boot CPU.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum SsbMode {
    /// `SPEC_STORE_BYPASS_NONE`: SSBD is never set.
    None = 0,
    /// `SPEC_STORE_BYPASS_DISABLE`: SSBD is set on every CPU, for every task.
    Disable = 1,
    /// `SPEC_STORE_BYPASS_PRCTL`: SSBD is set only while a task that asked
    /// for it through `prctl(PR_SET_SPECULATION_CTRL)` runs.
    Prctl = 2,
    /// `SPEC_STORE_BYPASS_SECCOMP`: as [`SsbMode::Prctl`], and a task that
    /// enters seccomp without `SECCOMP_FILTER_FLAG_SPEC_ALLOW` is opted in.
    Seccomp = 3,
}

impl SsbMode {
    /// Linux `ssb_strings[]`: the text of
    /// `/sys/devices/system/cpu/vulnerabilities/spec_store_bypass` and of
    /// the boot log line, for a CPU that has the flaw.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "Vulnerable",
            Self::Disable => "Mitigation: Speculative Store Bypass disabled",
            Self::Prctl => "Mitigation: Speculative Store Bypass disabled via prctl",
            Self::Seccomp => "Mitigation: Speculative Store Bypass disabled via prctl and seccomp",
        }
    }

    /// Whether SSBD follows the running task (`Prctl` or `Seccomp`).
    #[must_use]
    pub const fn per_task(self) -> bool {
        matches!(self, Self::Prctl | Self::Seccomp)
    }
}

/// The system's Speculative Store Bypass state.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct SsbStatus {
    pub mode: SsbMode,
    /// The boot CPU has the flaw (Linux `X86_BUG_SPEC_STORE_BYPASS`).
    pub bug: bool,
}

impl SsbStatus {
    /// What Linux reports for this state: `Not affected` without the flaw,
    /// otherwise the mode's `ssb_strings[]` entry.
    #[must_use]
    pub const fn report(self) -> &'static str {
        if self.bug {
            self.mode.as_str()
        } else {
            "Not affected"
        }
    }

    const fn pack(self) -> u8 {
        self.mode as u8 | if self.bug { SSB_BUG } else { 0 }
    }

    const fn unpack(packed: u8) -> Self {
        Self {
            mode: match packed & SSB_MODE_MASK {
                1 => SsbMode::Disable,
                2 => SsbMode::Prctl,
                3 => SsbMode::Seccomp,
                _ => SsbMode::None,
            },
            bug: packed & SSB_BUG != 0,
        }
    }
}

/// What `spec_store_bypass_disable=` asks for.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum SsbCmd {
    /// `auto`, and the default: per-task control where the CPU needs it.
    Auto,
    /// `on`: SSBD for every task.
    On,
    /// `off`, and `nospec_store_bypass_disable`: no mitigation.
    Off,
    /// `prctl`: per-task control.
    Prctl,
    /// `seccomp`: per-task control, with seccomp tasks opted in.
    Seccomp,
}

/// The command line's Speculative Store Bypass selection.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct SsbCmdline<'a> {
    pub cmd: SsbCmd,
    /// The last `spec_store_bypass_disable=` value that named no mode. It was
    /// ignored; Linux logs
    /// `Ignoring unknown spec_store_bypass_disable option (<value>).`
    pub ignored: Option<&'a str>,
}

/// Linux `parameq`: parameter names match with `-` and `_` interchangeable.
fn param_is(key: &str, name: &str) -> bool {
    let dash = |b: u8| if b == b'-' { b'_' } else { b };
    key.len() == name.len()
        && key
            .bytes()
            .zip(name.bytes())
            .all(|(a, b)| dash(a) == dash(b))
}

/// Read `spec_store_bypass_disable=` and `nospec_store_bypass_disable` from
/// the kernel command line's whitespace-separated `tokens`, as Linux's
/// `ssb_parse_cmdline` and `nossb_parse_cmdline` early parameters do:
///
/// - `spec_store_bypass_disable=auto|on|off|prctl|seccomp` selects a mode;
///   the last one wins, and a value that names no mode is ignored.
/// - `nospec_store_bypass_disable` anywhere selects `off`, whatever
///   `spec_store_bypass_disable=` says before or after it.
/// - Parsing stops at a standalone `--`: what follows belongs to init.
pub fn parse_ssb_cmdline<'a>(tokens: impl Iterator<Item = &'a str>) -> SsbCmdline<'a> {
    let mut cmd = SsbCmd::Auto;
    let mut nossb = false;
    let mut ignored = None;
    for token in tokens {
        if token == "--" {
            break;
        }
        let (key, value) = match token.split_once('=') {
            Some((key, value)) => (key, Some(value)),
            None => (token, None),
        };
        if param_is(key, "nospec_store_bypass_disable") {
            nossb = true;
            cmd = SsbCmd::Off;
        } else if param_is(key, "spec_store_bypass_disable") && !nossb {
            match value {
                Some("auto") => cmd = SsbCmd::Auto,
                Some("on") => cmd = SsbCmd::On,
                Some("off") => cmd = SsbCmd::Off,
                Some("prctl") => cmd = SsbCmd::Prctl,
                Some("seccomp") => cmd = SsbCmd::Seccomp,
                Some(other) => ignored = Some(other),
                None => {}
            }
        }
    }
    SsbCmdline { cmd, ignored }
}

/// Intel family 6 models Linux lists as `NO_SPECULATION`: in-order Atoms
/// with none of the speculation flaws. Families 4 and 5, which the same
/// list names, cannot run long mode.
pub(crate) fn no_speculation(vendor: Vendor, family: u16, model: u16) -> bool {
    // Bonnell, Bonnell-MID, Saltwell-MID, Saltwell-tablet, Saltwell.
    vendor == Vendor::Intel && family == 6 && matches!(model, 0x1C | 0x26 | 0x27 | 0x35 | 0x36)
}

/// Whether a CPU has the Speculative Store Bypass flaw: Linux
/// `X86_BUG_SPEC_STORE_BYPASS`, set by `cpu_set_bug_bits` unless the CPU is
/// on the `NO_SSB` whitelist, or enumerates `ARCH_CAP_SSB_NO` or AMD
/// `SSB_NO`.
pub(crate) fn ssb_bug(
    vendor: Vendor,
    family: u16,
    model: u16,
    arch_caps: u64,
    amd_ssb_no: bool,
) -> bool {
    if no_speculation(vendor, family, model) {
        return false;
    }
    let no_ssb = match vendor {
        // Silvermont, Silvermont-D, Silvermont-MID, Airmont, Knights
        // Landing, Knights Mill, Yonah, Silvermont-MID2, Airmont-NP.
        Vendor::Intel => {
            family == 6
                && matches!(
                    model,
                    0x37 | 0x4D | 0x4A | 0x4C | 0x57 | 0x85 | 0x0E | 0x5A | 0x75
                )
        }
        Vendor::Amd => matches!(family, 0x0f..=0x12),
        _ => false,
    };
    !no_ssb && arch_caps & ARCH_CAP_SSB_NO == 0 && !amd_ssb_no
}

/// Whether a CPU has the Spectre v2 flaw: Linux `X86_BUG_SPECTRE_V2`, set
/// unless the CPU is on the `NO_SPECULATION` or `NO_SPECTRE_V2` whitelist.
pub(crate) fn spectre_v2_bug(vendor: Vendor, family: u16, model: u16) -> bool {
    let no_spectre_v2 = matches!(vendor, Vendor::Centaur | Vendor::Zhaoxin) && family == 7;
    !(no_speculation(vendor, family, model) || no_spectre_v2)
}

/// [`spectre_v2_bug`] for the CPU executing this.
#[must_use]
pub fn spectre_v2_bug_present() -> bool {
    let id = super::ident::read();
    spectre_v2_bug(id.vendor, id.family, id.model)
}

/// `IA32_ARCH_CAPABILITIES` of the CPU executing this, 0 where it has none.
pub(crate) fn arch_capabilities() -> u64 {
    // SAFETY: leaf 0 is always defined.
    let max_basic = unsafe { cpuid(0, 0).0 };
    // CPUID.7:EDX[29] enumerates IA32_ARCH_CAPABILITIES. A VMM may advertise
    // the MSR and fault its read; that is no evidence of immunity.
    // SAFETY: leaf 7 is queried only when enumerated.
    let enumerated = max_basic >= 7 && unsafe { cpuid(7, 0).3 } & (1 << 29) != 0;
    if enumerated {
        rdmsr_or_gp(MSR_IA32_ARCH_CAPABILITIES).unwrap_or(0)
    } else {
        0
    }
}

/// [`ssb_bug`] for the CPU executing this.
fn probe_ssb_bug() -> bool {
    let id = super::ident::read();
    // SAFETY: the extended maximum leaf is always defined.
    let max_ext = unsafe { cpuid(0x8000_0000, 0).0 };
    let arch_caps = arch_capabilities();
    // CPUID.8000_0008:EBX[26] is AMD's SSB_NO.
    let amd = matches!(id.vendor, Vendor::Amd | Vendor::Hygon);
    // SAFETY: the leaf is queried only when enumerated.
    let amd_ssb_no =
        amd && max_ext >= 0x8000_0008 && unsafe { cpuid(0x8000_0008, 0).1 } & (1 << 26) != 0;
    ssb_bug(id.vendor, id.family, id.model, arch_caps, amd_ssb_no)
}

/// The flaws whose mitigation follows `mitigations=`: Linux `X86_BUG_*`,
/// for the mitigations NARF has.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Bug {
    /// `X86_BUG_SPECTRE_V2`: branch target injection against the kernel.
    SpectreV2,
    /// `X86_BUG_SPECTRE_V2_USER`: the same, one task against another.
    SpectreV2User,
    /// `X86_BUG_SPEC_STORE_BYPASS`.
    SpecStoreBypass,
    /// `X86_BUG_MDS`, and `X86_BUG_TAA` and `X86_BUG_RFDS`, which the same
    /// buffer clear mitigates.
    Mds,
    /// `X86_BUG_L1TF`, at guest entry.
    L1tf,
}

/// Linux `should_mitigate_vuln`: whether a mitigation left on `auto`
/// should be applied, given the attack vectors the system mitigates.
#[must_use]
pub fn should_mitigate_vuln(bug: Bug, mitigations: Mitigations) -> bool {
    let vector = |vector| mitigations.attack_vector_mitigated(vector);
    match bug {
        Bug::SpectreV2 => vector(AttackVector::UserKernel) || vector(AttackVector::GuestHost),
        Bug::SpectreV2User => vector(AttackVector::UserUser) || vector(AttackVector::GuestGuest),
        Bug::SpecStoreBypass => vector(AttackVector::UserUser),
        // Stale buffers hold any other context's data, so each of the
        // vectors needs them cleared.
        Bug::Mds => {
            vector(AttackVector::UserKernel)
                || vector(AttackVector::GuestHost)
                || vector(AttackVector::UserUser)
                || vector(AttackVector::GuestGuest)
        }
        Bug::L1tf => vector(AttackVector::GuestHost) || vector(AttackVector::GuestGuest),
    }
}

/// What the system does about Spectre v2. One value for the whole system,
/// selected on the boot CPU; every CPU's baseline follows it.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct SpectreV2Status {
    /// The kernel is protected: Automatic IBRS where the CPU has it, legacy
    /// IBRS otherwise (Linux `spectre_v2_enabled != SPECTRE_V2_NONE`).
    pub kernel: bool,
    /// STIBP is on for every task (Linux `spectre_v2_user_stibp` in a
    /// strict mode).
    pub stibp: bool,
}

/// Linux `spectre_v2_select_mitigation` and
/// `spectre_v2_user_select_mitigation` for their `auto` commands, the only
/// ones NARF has: the kernel mitigation follows the user-to-kernel and
/// guest-to-host vectors, STIBP the user-to-user and guest-to-guest ones
/// and is dropped when cross-thread mitigations are off.
///
/// Where Linux's `auto` makes STIBP conditional on a prctl, NARF keeps it
/// on for every task: it has no per-task indirect-branch control yet.
#[must_use]
pub fn spectre_v2_select(mitigations: Mitigations) -> SpectreV2Status {
    SpectreV2Status {
        kernel: should_mitigate_vuln(Bug::SpectreV2, mitigations),
        stibp: should_mitigate_vuln(Bug::SpectreV2User, mitigations)
            && mitigations.smt() != SmtMitigations::Off,
    }
}

const V2_KERNEL: u8 = 1 << 0;
const V2_STIBP: u8 = 1 << 1;
const V2_SELECTED: u8 = 1 << 7;

/// The selected [`SpectreV2Status`], packed. Written at boot, before any
/// CPU applies its policy.
static SPECTRE_V2: AtomicU8 = AtomicU8::new(0);

/// Select the system's Spectre v2 mitigation from the recorded
/// `mitigations=` selection ([`crate::mitigations::selected`]). The boot
/// CPU calls it once, before its first
/// [`crate::speculation::configure_current_cpu`]. A system that never calls
/// it runs `mitigations=auto`.
pub fn select_spectre_v2_mitigation() -> SpectreV2Status {
    let status = spectre_v2_select(crate::mitigations::selected());
    SPECTRE_V2.store(
        V2_SELECTED
            | if status.kernel { V2_KERNEL } else { 0 }
            | if status.stibp { V2_STIBP } else { 0 },
        Ordering::Release,
    );
    status
}

/// The system's Spectre v2 selection.
#[must_use]
pub fn spectre_v2_status() -> SpectreV2Status {
    let packed = SPECTRE_V2.load(Ordering::Acquire);
    if packed & V2_SELECTED == 0 {
        return select_spectre_v2_mitigation();
    }
    SpectreV2Status {
        kernel: packed & V2_KERNEL != 0,
        stibp: packed & V2_STIBP != 0,
    }
}

/// Linux `ssb_select_mitigation`: the mode for a CPU that has the flaw
/// (`bug`) and an SSBD control in any form (`ssbd`, Linux
/// `X86_FEATURE_SSBD`). `auto` is `prctl` while the
/// system mitigates the user-to-user vector (`mitigate`,
/// [`should_mitigate_vuln`]) and nothing otherwise; `mitigations=off` turns
/// that vector off. A mode asked for by name is not second-guessed.
pub(crate) fn ssb_select(cmd: SsbCmd, bug: bool, ssbd: bool, mitigate: bool) -> SsbMode {
    if !bug || !ssbd {
        return SsbMode::None;
    }
    match cmd {
        SsbCmd::Auto if mitigate => SsbMode::Prctl,
        SsbCmd::Auto | SsbCmd::Off => SsbMode::None,
        SsbCmd::Prctl => SsbMode::Prctl,
        SsbCmd::On => SsbMode::Disable,
        SsbCmd::Seccomp => SsbMode::Seccomp,
    }
}

const SSB_MODE_MASK: u8 = 0b11;
const SSB_BUG: u8 = 1 << 2;
const SSB_SELECTED: u8 = 1 << 7;

/// The selected [`SsbStatus`], packed. Written at boot, before any CPU
/// applies its policy and before any task runs (Linux's `ssb_mode` is
/// `__ro_after_init`).
static SSB: AtomicU8 = AtomicU8::new(0);

/// Select the system's Speculative Store Bypass mode from `cmd` and the
/// properties of the CPU executing this. The boot CPU calls it once, before
/// its first [`crate::speculation::configure_current_cpu`]; every CPU then
/// applies the result. A system that never calls it runs `auto`.
pub fn select_ssb_mitigation(cmd: SsbCmd) -> SsbStatus {
    let bug = probe_ssb_bug();
    let mitigate = should_mitigate_vuln(Bug::SpecStoreBypass, crate::mitigations::selected());
    let status = SsbStatus {
        mode: ssb_select(
            cmd,
            bug,
            amd_ssbd::select_form() != SsbdForm::None,
            mitigate,
        ),
        bug,
    };
    SSB.store(status.pack() | SSB_SELECTED, Ordering::Release);
    status
}

/// The system's Speculative Store Bypass state.
pub fn ssb_status() -> SsbStatus {
    let packed = SSB.load(Ordering::Acquire);
    if packed & SSB_SELECTED == 0 {
        return select_ssb_mitigation(SsbCmd::Auto);
    }
    SsbStatus::unpack(packed)
}

/// One CPU's per-task SSBD state. Only that CPU writes it, with interrupts
/// masked; a line of its own keeps a busy CPU's updates off its neighbours.
#[derive(Debug)]
#[repr(align(64))]
pub(crate) struct SsbdSwitch {
    /// Whether the task this CPU last switched to runs with SSBD (Linux
    /// `TIF_SSBD` of `current`).
    task: AtomicBool,
    /// The verified baseline of this CPU's SSBD register with SSBD clear
    /// (Linux `x86_spec_ctrl_base`, or `x86_amd_ls_cfg_base` on a CPU whose
    /// SSBD is in `LS_CFG`), or [`SSBD_UNARMED`] while the baseline owns
    /// SSBD or nothing has verified that this CPU can switch it. An unarmed
    /// CPU records what its task asks for and writes nothing.
    base: AtomicU64,
    /// The SSBD bit in that register (Linux `SPEC_CTRL_SSBD`, or
    /// `x86_amd_ls_cfg_ssbd_mask`).
    mask: AtomicU64,
}

/// SPEC_CTRL and LS_CFG have reserved high bits, so no baseline reads back
/// as this.
const SSBD_UNARMED: u64 = u64::MAX;

impl SsbdSwitch {
    pub(crate) const fn new() -> Self {
        Self {
            task: AtomicBool::new(false),
            base: AtomicU64::new(SSBD_UNARMED),
            mask: AtomicU64::new(SPEC_CTRL_SSBD),
        }
    }

    /// Linux `__speculation_ctrl_update` for `TIF_SSBD`: `write` the new
    /// value of the SSBD register if the incoming task's `ssbd` differs
    /// from what this CPU is running with, and not otherwise.
    #[inline]
    pub(crate) fn switch(&self, ssbd: bool, write: impl FnOnce(u64)) {
        if self.task.load(Ordering::Relaxed) == ssbd {
            return;
        }
        self.task.store(ssbd, Ordering::Relaxed);
        let base = self.base.load(Ordering::Relaxed);
        if base != SSBD_UNARMED {
            let mask = self.mask.load(Ordering::Relaxed);
            write(base | if ssbd { mask } else { 0 });
        }
    }

    /// Arm the switch with a verified SPEC_CTRL `base` and give the running
    /// task its SSBD back: the transition that verified `base` left the bit
    /// clear.
    pub(crate) fn arm(&self, base: u64, write: impl FnOnce(u64) -> bool) -> bool {
        self.arm_with(base, SPEC_CTRL_SSBD, write)
    }

    /// [`Self::arm`] for a register whose SSBD bit is `mask`.
    pub(crate) fn arm_with(&self, base: u64, mask: u64, write: impl FnOnce(u64) -> bool) -> bool {
        let base = base & !mask;
        if self.task.load(Ordering::Relaxed) && !write(base | mask) {
            return false;
        }
        self.mask.store(mask, Ordering::Relaxed);
        self.base.store(base, Ordering::Relaxed);
        true
    }

    pub(crate) fn disarm(&self) {
        self.base.store(SSBD_UNARMED, Ordering::Relaxed);
    }

    pub(crate) fn task(&self) -> bool {
        self.task.load(Ordering::Relaxed)
    }
}

static SSBD_SWITCH: [SsbdSwitch; MAX_CPUS] = [const { SsbdSwitch::new() }; MAX_CPUS];

/// Make this CPU's SSBD follow the task it is switching to: the SSBD half
/// of Linux `__switch_to_xtra` / `__speculation_ctrl_update`. `ssbd` is the
/// incoming task's `TIF_SSBD`. The register is written only when that
/// differs from the task the CPU ran last; the common case is one load and
/// a compare.
///
/// Which register depends on the system's [`SsbdForm`]. `SPEC_CTRL.SSBD`
/// is a per-logical-CPU control (Intel `SPEC_CTRL_SSBD`, AMD `AMD_SSBD`),
/// and so is the paravirtual `VIRT_SPEC_CTRL`. The `LS_CFG` bit of a Zen
/// core is shared by its threads, and `amd_ssbd` counts them as Linux's
/// `amd_set_core_ssb_state` does.
///
/// # Safety
///
/// Must execute at CPL0 on `cpu` itself, with interrupts masked, so that the
/// compare, the write and the CPU's baseline all belong to one CPU and no
/// policy transition runs in between.
#[inline]
pub unsafe fn switch_task_ssbd(cpu: usize, ssbd: bool) {
    let Some(slot) = SSBD_SWITCH.get(cpu) else {
        return;
    };
    slot.switch(ssbd, |value| match amd_ssbd::form() {
        // SAFETY: an armed baseline is this CPU's own SPEC_CTRL value, read
        // back at its last policy transition, which also verified that the
        // MSR takes SSBD on top of it. The caller is on that CPU at CPL0.
        SsbdForm::SpecCtrl => unsafe { wrmsr(MSR_IA32_SPEC_CTRL, value) },
        // SAFETY: as above, for the form's own register; the caller's
        // contract is the callee's.
        form => unsafe { amd_ssbd::switch_thread(cpu, form, ssbd, value) },
    });
}

/// Whether `cpu`'s running task has SSBD: the mirror [`switch_task_ssbd`]
/// compares against.
#[must_use]
pub fn task_ssbd(cpu: usize) -> bool {
    SSBD_SWITCH.get(cpu).is_some_and(SsbdSwitch::task)
}

/// Establish that SPEC_CTRL takes and drops SSBD on top of the baseline
/// just applied: write it set, read it back, write it clear, read it back.
/// Returns the baseline with SSBD clear, which is how the MSR is left.
pub(crate) fn verify_ssbd_switch(
    read: impl Fn(u32) -> Result<u64, super::msr::MsrFault>,
    write: impl Fn(u32, u64) -> Result<(), super::msr::MsrFault>,
) -> Option<u64> {
    let base = read(MSR_IA32_SPEC_CTRL).ok()? & !SPEC_CTRL_SSBD;
    let set = write(MSR_IA32_SPEC_CTRL, base | SPEC_CTRL_SSBD).is_ok()
        && matches!(read(MSR_IA32_SPEC_CTRL), Ok(seen) if seen & SPEC_CTRL_SSBD != 0);
    let cleared = write(MSR_IA32_SPEC_CTRL, base).is_ok()
        && matches!(read(MSR_IA32_SPEC_CTRL), Ok(seen) if seen & SPEC_CTRL_SSBD == 0);
    (set && cleared).then_some(base)
}

/// Verify and arm the current CPU's per-task SSBD switch after its baseline
/// was applied. `false` when the CPU advertises SSBD and does not honour it.
///
/// # Safety
///
/// As [`crate::speculation::configure_current_cpu`]: CPL0 on `cpu`, inside
/// its policy transition, interrupts masked.
pub(crate) unsafe fn arm_ssbd_switch(cpu: usize) -> bool {
    let Some(slot) = SSBD_SWITCH.get(cpu) else {
        return false;
    };
    let Some(base) = verify_ssbd_switch(rdmsr_or_gp, wrmsr_or_gp) else {
        return false;
    };
    slot.arm(base, |value| wrmsr_or_gp(MSR_IA32_SPEC_CTRL, value).is_ok())
}

/// [`arm_ssbd_switch`] for a CPU whose SSBD is in `VIRT_SPEC_CTRL` or
/// `LS_CFG`. `base` is that register with SSBD clear, as
/// `amd_ssbd::hold_current_thread` verified it and left it.
///
/// # Safety
///
/// As [`arm_ssbd_switch`].
pub(crate) unsafe fn arm_amd_ssbd_switch(cpu: usize, form: SsbdForm, base: u64) -> bool {
    let Some(slot) = SSBD_SWITCH.get(cpu) else {
        return false;
    };
    slot.arm_with(base, form.mask(), |_| {
        // The running task opted in: give it the bit back, verified.
        // SAFETY: inherited from this function's contract.
        unsafe { amd_ssbd::hold_current_thread(cpu, form, amd_ssbd::Hold::Set) }.is_some()
    })
}

/// Stop the current CPU's task switch from writing SPEC_CTRL until its next
/// successful policy transition.
pub(crate) fn disarm_ssbd_switch(cpu: usize) {
    if let Some(slot) = SSBD_SWITCH.get(cpu) {
        slot.disarm();
    }
}

/// Carry a SPEC_CTRL bit another module just changed on this CPU into the
/// armed baseline, so the next task switch does not undo it.
pub(crate) fn rebase_ssbd_switch(set: u64, clear: u64) {
    // Only the SPEC_CTRL form's armed baseline is a SPEC_CTRL value.
    if amd_ssbd::form() != SsbdForm::SpecCtrl {
        return;
    }
    if let Some(slot) = SSBD_SWITCH.get(crate::narf_arch_cpu_id()) {
        let base = slot.base.load(Ordering::Relaxed);
        if base != SSBD_UNARMED {
            slot.base
                .store((base | set) & !clear & !SPEC_CTRL_SSBD, Ordering::Relaxed);
        }
    }
}

/// Test hook: replace the system's Speculative Store Bypass state and return
/// the previous one. Arms no CPU, so a per-task mode forced on a CPU that
/// did not boot into one records task requests without writing SPEC_CTRL.
#[doc(hidden)]
pub fn __set_ssb_status_for_test(status: SsbStatus) -> SsbStatus {
    let previous = ssb_status();
    SSB.store(status.pack() | SSB_SELECTED, Ordering::Release);
    previous
}

/// Test hook: replace the system's Spectre v2 selection and return the
/// previous one. Reconfigures no CPU.
#[doc(hidden)]
pub fn __set_spectre_v2_status_for_test(status: SpectreV2Status) -> SpectreV2Status {
    let previous = spectre_v2_status();
    SPECTRE_V2.store(
        V2_SELECTED
            | if status.kernel { V2_KERNEL } else { 0 }
            | if status.stibp { V2_STIBP } else { 0 },
        Ordering::Release,
    );
    previous
}

#[doc(hidden)]
pub fn __reset_for_test() {
    if let Some(slot) = FEATURES_RAW.get(crate::narf_arch_cpu_id()) {
        slot.store(0xFF, Ordering::Release);
    }
}
