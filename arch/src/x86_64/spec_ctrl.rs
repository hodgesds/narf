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
//! - CPUID(0x8000_0021, 0).EAX[8] = AMD Automatic IBRS supported.
//!
//! Stage cut: feature detection + per-CPU enable for Automatic IBRS (falling
//! back to legacy IBRS), STIBP, and SSBD, plus `ibpb()` and `l1d_flush()`
//! standalone barriers. The latter two are issued at context-switch points
//! and on entry to a sensitive critical section by the caller.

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
    pub stibp: bool,
    pub ssbd: bool,
    pub l1d_flush: bool,
    pub auto_ibrs: bool,
}

impl SpecCtrlFeatures {
    /// Probe via CPUID.
    pub fn probe() -> Self {
        // SAFETY: leaf 7 is always defined.
        let (_, _, _, edx) = unsafe { cpuid(7, 0) };
        // SAFETY: the maximum extended leaf is always defined; leaf 0x8000_0021
        // is queried only when the CPU reports it.
        let max_ext = unsafe { cpuid(0x8000_0000, 0).0 };
        let auto_ibrs = if max_ext >= 0x8000_0021 {
            // SAFETY: guarded by the maximum extended-leaf value above.
            unsafe { cpuid(0x8000_0021, 0).0 & (1 << 8) != 0 }
        } else {
            false
        };
        Self {
            ibrs: edx & (1 << 26) != 0,
            stibp: edx & (1 << 27) != 0,
            ssbd: edx & (1 << 31) != 0,
            l1d_flush: edx & (1 << 28) != 0,
            auto_ibrs,
        }
    }
}

static FEATURES_RAW: AtomicU8 = AtomicU8::new(0xFF);

/// Cached features. Probes on first call.
pub fn features() -> SpecCtrlFeatures {
    let cached = FEATURES_RAW.load(Ordering::Acquire);
    if cached != 0xFF {
        return SpecCtrlFeatures {
            ibrs: cached & 1 != 0,
            stibp: cached & 2 != 0,
            ssbd: cached & 4 != 0,
            l1d_flush: cached & 8 != 0,
            auto_ibrs: cached & 16 != 0,
        };
    }
    let f = SpecCtrlFeatures::probe();
    let bits = (f.ibrs as u8)
        | ((f.stibp as u8) << 1)
        | ((f.ssbd as u8) << 2)
        | ((f.l1d_flush as u8) << 3)
        | ((f.auto_ibrs as u8) << 4);
    FEATURES_RAW.store(bits, Ordering::Release);
    f
}

/// Read `IA32_SPEC_CTRL`. Returns 0 if the MSR isn't available.
///
/// # Safety
/// CPL = 0.
pub unsafe fn read() -> u64 {
    if !features().ibrs && !features().stibp && !features().ssbd {
        return 0;
    }
    rdmsr_or_gp(MSR_IA32_SPEC_CTRL).unwrap_or(0)
}

/// Set `IA32_SPEC_CTRL`. No-ops on hosts that don't support any
/// of the SPEC_CTRL bits.
///
/// # Safety
/// CPL = 0.
pub unsafe fn write(bits: u64) {
    if !features().ibrs && !features().stibp && !features().ssbd {
        return;
    }
    // wrmsr_or_gp: some AMD parts report the IBRS CPUID bit
    // but ship a microcode that rejects writes (paper-spec
    // bit, no microarchitectural backing). Treat as best-
    // effort — failure means the mitigation isn't actually in
    // effect, which the boot-time spec_ctrl status surface
    // already reflects via the IBRS-active probe.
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
/// CPL = 0 and the caller has serialised policy changes on this CPU.
pub unsafe fn apply_default_controls(enable: bool) -> ApplyResult {
    let local_features = SpecCtrlFeatures::probe();
    if desired_value(0, local_features, enable).is_none() {
        return ApplyResult::Unsupported;
    }
    let old = match rdmsr_or_gp(MSR_IA32_SPEC_CTRL) {
        Ok(value) => value,
        Err(_) => return ApplyResult::Fault,
    };
    let (mut new, supported) = match desired_value(old, local_features, enable) {
        Some(values) => values,
        None => return ApplyResult::Unsupported,
    };
    let old_efer = if local_features.auto_ibrs {
        match rdmsr_or_gp(IA32_EFER) {
            Ok(value) => value,
            Err(_) => return ApplyResult::Fault,
        }
    } else {
        0
    };
    let mut auto_ibrs_enabled = false;
    if enable && local_features.auto_ibrs {
        let requested_efer = old_efer | EFER_AUTOIBRS;
        auto_ibrs_enabled = wrmsr_or_gp(IA32_EFER, requested_efer).is_ok()
            && matches!(
                rdmsr_or_gp(IA32_EFER),
                Ok(observed) if observed & EFER_AUTOIBRS != 0
            );
        if !auto_ibrs_enabled {
            // A hypervisor can enumerate AutoIBRS but reject the EFER bit.
            // Restore the entry value and retain legacy IBRS as the secure
            // fallback instead of failing the CPU bring-up.
            let _ = wrmsr_or_gp(IA32_EFER, old_efer);
        }
    }
    if auto_ibrs_enabled {
        // Automatic IBRS restricts predictions on the privilege transition,
        // so leaving legacy IBRS asserted in user mode only adds overhead.
        new &= !SPEC_CTRL_IBRS;
    }
    if wrmsr_or_gp(MSR_IA32_SPEC_CTRL, new).is_err() {
        let _ = wrmsr_or_gp(MSR_IA32_SPEC_CTRL, old);
        if auto_ibrs_enabled {
            let _ = wrmsr_or_gp(IA32_EFER, old_efer);
        }
        return ApplyResult::Fault;
    }
    if !matches!(
        rdmsr_or_gp(MSR_IA32_SPEC_CTRL),
        Ok(observed) if observed & supported == new & supported
    ) {
        let _ = wrmsr_or_gp(MSR_IA32_SPEC_CTRL, old);
        if auto_ibrs_enabled {
            let _ = wrmsr_or_gp(IA32_EFER, old_efer);
        }
        return ApplyResult::Fault;
    }
    if !enable && local_features.auto_ibrs {
        let requested_efer = old_efer & !EFER_AUTOIBRS;
        if wrmsr_or_gp(IA32_EFER, requested_efer).is_err()
            || !matches!(
                rdmsr_or_gp(IA32_EFER),
                Ok(observed) if observed & EFER_AUTOIBRS == 0
            )
        {
            // Preserve the entry policy if its final AutoIBRS transition did
            // not complete. Best-effort rollback still reports Fault so the
            // cross-CPU policy layer cannot publish a partial transition.
            let _ = wrmsr_or_gp(MSR_IA32_SPEC_CTRL, old);
            let _ = wrmsr_or_gp(IA32_EFER, old_efer);
            return ApplyResult::Fault;
        }
    }
    ApplyResult::Applied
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
    if !features().ibrs {
        return;
    } // IBPB shares the IBRS CPUID bit.
      // wrmsr_or_gp: IBPB on some AMD parts is microcode-gated
      // even when CPUID advertises it. Failure means no barrier
      // is issued — best-effort.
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
    FEATURES_RAW.store(0xFF, Ordering::Release);
}
