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

//! Qualcomm ath12k — 802.11be (Wi-Fi 7) PCIe.
//!
//! Matches exactly Linux's `ath12k_pci_id_table`
//! (`drivers/net/wireless/ath/ath12k/pci.c`):
//!
//! - **WCN7850** (`17cb:1107`) — Wi-Fi 7 2x2.
//! - **QCN9274** (`17cb:1109`) — Wi-Fi 7 stand-alone NIC.
//!
//! The ath11k parts (QCA6390 `17cb:1101`, WCN6855 `17cb:1103`,
//! QCN9074 `17cb:1104`) are not claimed here; ath12k shares none of
//! ath11k's HAL/DP layout.
//!
//! Layers, as they land (tracker #3721):
//!
//! 1. [`hw`] — PCI ids, hardware-revision tags, firmware directories.
//! 2. [`pci`] — vendor/device match and probe admission.
//!
//! ## Status
//!
//! Admission slice only: probe identifies the chip, parks the
//! function (bus mastering and memory decode off, INTx disabled) and
//! refuses it with a latched diagnostic, because no runtime profile
//! is implemented yet. No MMIO, MSI, DMA, firmware or association.
//! See `drivers/wireless/specification/ath12k.md`.
//!
//! ## References
//!
//! ath12k is BSD-3-Clause-Clear (a permissive license compatible
//! with NARF's GPL-2.0-or-later):
//! - `drivers/net/wireless/ath/ath12k/pci.c`,
//! - `drivers/net/wireless/ath/ath12k/hw.c`.

#![allow(dead_code)]

pub mod hw;
pub mod pci;

pub use hw::{
    chip_for_pci_id, name_for, ChipInfo, HwRev, ATH12K_DEV_QCN9274, ATH12K_DEV_WCN7850, QCOM_VENDOR,
};
#[cfg(feature = "builtin")]
pub use pci::probe;
pub use pci::{latched_diagnostic, register_pci_driver, LatchedDiagnostic, ProbeError};

/// Entry point invoked from the wireless crate's
/// `register_initcalls` (one level up in
/// `drivers/wireless/src/lib.rs`).
pub fn register() {
    register_pci_driver();
}

#[cfg(any(test, feature = "kernel-test"))]
pub mod tests;
