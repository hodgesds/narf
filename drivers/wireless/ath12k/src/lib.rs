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

//! Qualcomm ath12k Wi-Fi 7 — admission slice (built-in only).
//!
//! Slice 1 of tracker #3721: the crate, the Linux
//! `ath12k_pci_id_table` match (WCN7850 `17cb:1107`, QCN9274
//! `17cb:1109`), and a probe that parks the function through
//! `narf-drivers-wireless-ath-core`'s `qualcomm_pci::park` and then
//! refuses it, because no ath12k runtime profile (register map, MHI,
//! QMI, CE, HTC, WMI, DP, station MAC) is implemented yet. The shape
//! mirrors the ath11k crate (`drivers/wireless/ath11k/`); the shared
//! Qualcomm code lives in `narf-drivers-wireless-ath-core`.
//!
//! No MMIO is mapped, no MSI is allocated, no DMA is enabled and no
//! firmware is loaded in this slice. A matched card is left quiesced
//! (bus mastering and memory decode off, INTx disabled) with the
//! refusal latched in [`ath12k::pci::latched_diagnostic`].
//!
//! ## Hardware validation is gated
//!
//! QEMU emulates no Qualcomm Wi-Fi device, so nothing here has run on
//! silicon. Validation is the fixture tests in
//! [`ath12k::tests`] and CI; these do not establish RF acceptance.
//! See `drivers/wireless/specification/ath12k.md`.

#![no_std]
#![allow(dead_code)]

extern crate alloc;

use narf_driver_macros::narf_driver;

/// The driver. One source tree; kernel services come from the kernel's
/// crates in the built-in build. The loadable-module build joins when
/// the KABI binding lands (see the `module` feature in Cargo.toml).
pub mod ath12k;

narf_driver! {
    name: "ath12k",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-or-later",
        author: "narf",
        description: "Qualcomm ath12k Wi-Fi 7 (PCIe)",
        target_domain: "net",
        required_caps: "BusDevice:Write,NetIface:Write,DmaBuffer:Write,Firmware:Read",
    },
    register: do_register,
}

#[cfg(feature = "module")]
compile_error!(
    "ath12k has no loadable-module build yet: the KABI binding is a later \
     slice of #3721; build with the `builtin` feature"
);

fn do_register() {
    ath12k::register();
}
