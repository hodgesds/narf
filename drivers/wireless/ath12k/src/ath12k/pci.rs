// SPDX-License-Identifier: GPL-2.0-or-later AND BSD-3-Clause-Clear
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
// Linux sources for portions of this file:
// - drivers/net/wireless/ath/ath12k/pci.c (BSD-3-Clause-Clear)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/wireless/ath/ath12k/pci.c
//   Original authors: Qualcomm Technologies, Inc. and/or its subsidiaries.
// - drivers/net/wireless/ath/ath12k/hw.c (BSD-3-Clause-Clear)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/wireless/ath/ath12k/hw.c
//   Original authors: Qualcomm Technologies, Inc. and/or its subsidiaries.
// Modified for NARF. Attribution updated 2026-12-14.
// License texts are in the repository LICENSES directory. See LICENSES.md.

//! ath12k PCI probe admission.
//!
//! Admission slice only (tracker #3721): register Linux's
//! `ath12k_pci_id_table` (`drivers/net/wireless/ath/ath12k/pci.c`)
//! with the bus match table, and in probe park the function through
//! ath-core's `qualcomm_pci::park` — bus mastering and memory decode
//! off, INTx disabled, verified — then refuse it, because no ath12k
//! runtime profile is implemented yet. The refusal is latched in
//! [`latched_diagnostic`] so it stays visible after boot.
//!
//! This mirrors the ath11k probe's admission gate
//! (`validate_runtime_profile` in `drivers/wireless/ath11k/`): a PCI
//! id and a firmware directory alone are not a runtime
//! implementation, and an unimplemented family must never reach BAR
//! mapping, MSI allocation, reset or DMA. Later slices fill in the
//! profile (register map, MHI, QMI, CE, HTC, WMI, DP, station MAC)
//! and only then admit the family here.

#![allow(dead_code)]

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

#[cfg(feature = "builtin")]
use narf_bus::{BusDevice, BusDeviceCap};
#[cfg(feature = "builtin")]
use narf_capabilities::{Cap, Write};

use super::hw::{self, HwRev};
#[cfg(feature = "builtin")]
use super::hw::{name_for, ALL_DEV_IDS, QCOM_VENDOR};

/// Failing-step codes latched into [`latched_diagnostic`]. The value
/// mirrors the ath11k probe's `SOFTWARE_UNSUPPORTED` step code.
pub mod step {
    pub const SOFTWARE_UNSUPPORTED: u32 = 6;
}

/// Errors raised by the admission probe path.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ProbeError {
    /// Silicon is recognized, but its runtime profile has not been
    /// implemented. It must never reach BAR mapping, MSI, reset,
    /// DMA or firmware activation.
    UnsupportedRuntime { hw_rev: HwRev },
}

impl ProbeError {
    /// `(step, detail)` for the latched diagnostic; the detail is
    /// the PCI device id that was refused.
    fn diag_code(self, did: u16) -> (u32, u32) {
        match self {
            ProbeError::UnsupportedRuntime { .. } => (step::SOFTWARE_UNSUPPORTED, u32::from(did)),
        }
    }
}

/// One latched probe refusal: the failing step and the PCI device
/// id it refused.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct LatchedDiagnostic {
    pub step: u32,
    pub detail: u32,
}

static LATCH_PRESENT: AtomicBool = AtomicBool::new(false);
static LATCH_STEP: AtomicU32 = AtomicU32::new(0);
static LATCH_DETAIL: AtomicU32 = AtomicU32::new(0);

fn latch_diagnostic(step: u32, detail: u32) {
    LATCH_STEP.store(step, Ordering::Relaxed);
    LATCH_DETAIL.store(detail, Ordering::Relaxed);
    LATCH_PRESENT.store(true, Ordering::Release);
}

/// The most recent probe refusal, if any ath12k function has been
/// parked and refused since boot.
pub fn latched_diagnostic() -> Option<LatchedDiagnostic> {
    if LATCH_PRESENT.load(Ordering::Acquire) {
        Some(LatchedDiagnostic {
            step: LATCH_STEP.load(Ordering::Relaxed),
            detail: LATCH_DETAIL.load(Ordering::Relaxed),
        })
    } else {
        None
    }
}

/// Table-level completeness of the runtime profile for `hw_rev`:
/// register map, core config, DP params and MHI config. None of
/// those exist yet, so no family is complete; each later slice
/// turns its family's entry on together with the tables it adds.
pub(super) fn runtime_profile_complete(_hw_rev: HwRev) -> bool {
    false
}

/// A PCI ID and firmware directory alone are not a runtime
/// implementation. Keep probe admission tied to the profiles the
/// live core and RX/TX path actually use, before any BAR mapping,
/// MSI allocation, reset or DMA activation.
pub(super) fn validate_runtime_profile(hw_rev: HwRev) -> Result<(), ProbeError> {
    if runtime_profile_complete(hw_rev) {
        Ok(())
    } else {
        Err(ProbeError::UnsupportedRuntime { hw_rev })
    }
}

/// Register every supported PCI device id with the bus driver
/// match table. Mirrors the shape of Linux's
/// `ath12k_pci_id_table`. Built-in only in this slice; the module
/// build is refused in the crate root until the KABI binding lands.
pub fn register_pci_driver() {
    #[cfg(feature = "builtin")]
    for &did in ALL_DEV_IDS {
        narf_bus::register_pci_driver(narf_bus::PciMatch {
            name: name_for(did),
            kind: narf_bus::MatchKind::VendorDevice {
                vendor: QCOM_VENDOR,
                device: did,
            },
            probe,
        });
    }
}

#[cfg(feature = "builtin")]
/// Probe entry called by `narf-bus::driver_match` when one of our
/// vendor/device pairs surfaces. Parks the function, then refuses
/// it: no runtime profile is implemented yet.
pub fn probe(device: BusDevice, cap: Cap<BusDeviceCap, Write>) -> Result<(), narf_bus::ProbeError> {
    let chip = match hw::chip_for_pci_id(device.id.vendor, device.id.device) {
        Some(c) => c,
        None => return Err(narf_bus::ProbeError::NotForThisDriver),
    };

    // Quiesce an inherited function before identifying or resetting
    // it. Unsupported families (an incomplete runtime profile) are
    // rejected before mapping, MMIO/MSI setup, or DMA; the park
    // leaves bus mastering and memory decode off and INTx disabled.
    let profile = validate_runtime_profile(chip.default_hw_rev);
    narf_drivers_wireless_ath_core::qualcomm_pci::park(&device, &cap, false, None)?;
    match profile {
        Err(error) => {
            let (code, detail) = error.diag_code(chip.did);
            latch_diagnostic(code, detail);
            Err(narf_bus::ProbeError::NotDriven(
                "ath12k family runtime is not implemented",
            ))
        }
        // Unreachable until a runtime profile lands; admission
        // itself is the later slice that replaces this refusal, so
        // probe must not report success before then.
        Ok(()) => Err(narf_bus::ProbeError::NotDriven(
            "ath12k runtime admission is not implemented",
        )),
    }
}
