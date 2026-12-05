// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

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
//! back to legacy IBRS), STIBP, and SSBD, plus `ibpb()` and `l1d_flush()`
//! standalone barriers. The baseline does not issue an IBPB on task switches.

#![cfg(target_arch = "x86_64")]
#![allow(dead_code)]

use core::sync::atomic::{AtomicU8, Ordering};

use crate::x86_64::cpuid::cpuid;
use crate::x86_64::msr::{rdmsr_or_gp, wrmsr_or_gp, IA32_EFER};

pub const MSR_IA32_SPEC_CTRL: u32 = 0x48;
pub const MSR_IA32_PRED_CMD: u32 = 0x49;
pub const MSR_IA32_FLUSH_CMD: u32 = 0x10B;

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

static FEATURES_RAW: [AtomicU8; narf_lib::percpu::MAX_CPUS] =
    [const { AtomicU8::new(0xFF) }; narf_lib::percpu::MAX_CPUS];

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
    // advertising a verified state for this CPU again.
    crate::speculation::invalidate_current_cpu();
    let _ = wrmsr_or_gp(MSR_IA32_SPEC_CTRL, bits);
}

pub(crate) fn desired_value(
    old: u64,
    features: SpecCtrlFeatures,
    enable: bool,
) -> Option<(u64, u64)> {
    let supported = (if features.ibrs { SPEC_CTRL_IBRS } else { 0 })
        | (if features.stibp { SPEC_CTRL_STIBP } else { 0 })
        | (if features.ssbd { SPEC_CTRL_SSBD } else { 0 });
    if supported == 0 {
        return None;
    }
    let new = if enable {
        old | supported
    } else {
        old & !supported
    };
    Some((new, supported))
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

/// Apply locally probed controls. Register access is passed in so tests can
/// exercise feature combinations and fault/rollback paths without changing CPUs.
pub(crate) fn apply_controls(
    features: SpecCtrlFeatures,
    enable: bool,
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
        let new = if enable {
            old | EFER_AUTOIBRS
        } else {
            old & !EFER_AUTOIBRS
        };
        if new == old {
            auto_ibrs = enable;
        } else if verified_write(IA32_EFER, new, EFER_AUTOIBRS) {
            changed_efer = Some(old);
            auto_ibrs = enable;
        } else {
            // Hypervisors can reject AIBRSE. Before falling back, establish
            // that EFER is back at its entry value and legacy IBRS is available.
            let restored =
                read(IA32_EFER) == Ok(old) || verified_write(IA32_EFER, old, EFER_AUTOIBRS);
            if !restored || !enable || !features.ibrs {
                return Err(ApplyResult::Fault);
            }
        }
    }

    let (mut new_ctrl, mask) = desired_value(old_ctrl, features, enable).unwrap_or((old_ctrl, 0));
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
/// supported STIBP and SSBD controls on this CPU.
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

/// L1 data-cache flush. Used pre-VMENTER on hyperthreaded hosts
/// to mitigate L1TF.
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

#[doc(hidden)]
pub fn __reset_for_test() {
    if let Some(slot) = FEATURES_RAW.get(crate::narf_arch_cpu_id()) {
        slot.store(0xFF, Ordering::Release);
    }
}
