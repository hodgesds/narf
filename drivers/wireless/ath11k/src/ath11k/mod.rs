// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/ath/ath11k/. See LICENSES.md.

//! Qualcomm ath11k — 802.11ax (Wi-Fi 6 / 6E) PCIe.
//!
//! Matches exactly Linux's `ath11k_pci_id_table`:
//!
//! - **QCA6390** (`17cb:1101`) — Wi-Fi 6 2x2.
//! - **WCN6855** (`17cb:1103`) — Wi-Fi 6E; also enumerates the
//!   QCA2066 and QCA6698AQ variants, told apart by
//!   `TCSR_SOC_HW_SUB_VER`. Lenovo's QCNFA765 M.2 module is a WCN6855.
//! - **QCN9074** (`17cb:1104`) — Wi-Fi 6 stand-alone NIC.
//!
//! WCN7850 (`17cb:1107`) is an ath12k part and is not claimed here.
//!
//! Layers:
//!
//! 1. [`pci`] — vendor/device match, BAR0 mapping, direct vs.
//!    sliding-window register access, hw_rev resolution.
//! 2. [`power`] — reset / LTSSM / L1SS power-up sequence.
//! 3. [`mhi`] — Modem-Host-Interface ring + channel-table data.
//! 4. [`wmi`] — WMI TLV frame builder / decoder.
//! 5. [`dp`] — data-path ring descriptor layouts (TCL / REO / WBM).
//!
//! ## Status
//!
//! Probe identifies the chip, allocates MSI, runs Linux's power-up and
//! spawns the bring-up task: MHI (firmware to mission mode), WLFW QMI
//! to FW_READY, CE / HTC / WMI with the data path ([`runtime`]), the
//! station mac layer ([`mac`]) and the `wlan%d` netdev ([`iface`]).
//! Offline-tested end to end; not yet run on silicon
//! (`drivers/wireless/specification/ath11k.md`).
//!
//! ## References
//!
//! Post-2026-05-20 GPL relicense permits direct citation; ath11k
//! itself is BSD-3-Clause-Clear (a permissive license compatible
//! with NARF's GPL-2.0-or-later):
//! - `drivers/net/wireless/ath/ath11k/pci.c`,
//! - `drivers/net/wireless/ath/ath11k/mhi.{c,h}`,
//! - `drivers/net/wireless/ath/ath11k/wmi.{c,h}`,
//! - `drivers/net/wireless/ath/ath11k/dp.{c,h}`,
//! - `drivers/net/wireless/ath/ath11k/hal_desc.h`,
//! - `drivers/net/wireless/ath/ath11k/core.{c,h}`.

#![allow(dead_code)]

pub mod ahb;
#[cfg(feature = "builtin")]
pub mod ahb_hif;
#[cfg(feature = "builtin")]
pub mod ahb_live;
#[cfg(feature = "builtin")]
pub mod ahb_probe;
pub mod autoconnect;
pub mod board;
pub mod ce;
pub mod core;
pub mod dp;
pub mod dp_budget;
pub mod dp_frag;
pub mod dp_group_pn;
pub mod dp_mon;
pub mod dp_peer;
pub mod dp_ring;
mod future_heap;
pub mod fw;
mod fw_stats;
pub mod hal;
pub mod htc;
pub mod htt;
pub mod hw;
pub mod hw_ops;
#[cfg(feature = "builtin")]
pub mod iface;
#[cfg(feature = "module")]
pub mod iface_module;
pub mod ipq8074;
pub mod ko_policy;
pub mod ko_tx;
pub mod mac;
pub mod mac_frame;
pub mod mac_peer;
pub mod mac_reg;
pub mod mhi;
pub mod mhi_host;
pub mod pci;
pub mod platform;
pub mod power;
pub mod qcn9074;
pub mod qmi;
pub mod qmi_client;
pub mod qmi_wlfw;
pub mod qrtr;
#[cfg(feature = "builtin")]
pub mod qrtr_glink;
pub mod refill_policy;
pub mod runtime;
pub mod rx_descriptor;
pub mod stats_debugfs;
pub mod tx_hdr;
#[cfg(feature = "builtin")]
pub mod tx_offload;
pub mod txq;
pub mod wlfw;
pub mod wmi;
pub mod wmi_ids;

pub use hw::{
    chip_for_pci_id, name_for, ChipInfo, HwRev, ATH11K_DEV_QCA6390, ATH11K_DEV_QCN9074,
    ATH11K_DEV_WCN6855, QCOM_VENDOR,
};
#[cfg(feature = "builtin")]
pub use pci::probe;
pub use pci::{register_pci_driver, Ath11kDevice, ProbeError};

/// Entry point invoked from the wireless crate's
/// `register_initcalls` (one level up in
/// `drivers/wireless/src/lib.rs`).
#[cfg(feature = "builtin")]
pub fn register() {
    register_pci_driver();
    ahb_probe::register_dt_driver();
}

/// `narf_module_init`: install the kernel DRBG as the protocol code's
/// entropy source, then register the PCI match. The rest happens in probe.
#[cfg(feature = "module")]
pub fn register_module() {
    platform::install_entropy();
    register_pci_driver();
}

#[cfg(any(test, feature = "kernel-test"))]
pub mod ce_tests;
#[cfg(any(test, feature = "kernel-test"))]
pub mod core_tests;
#[cfg(any(test, feature = "kernel-test"))]
pub mod dp_mon_tests;
#[cfg(any(test, feature = "kernel-test"))]
pub mod dp_peer_tests;
#[cfg(any(test, feature = "kernel-test"))]
pub mod dp_tests;
#[cfg(any(test, feature = "kernel-test"))]
pub mod fw_tests;
#[cfg(any(test, feature = "kernel-test"))]
pub mod group_pn_tests;
#[cfg(any(test, feature = "kernel-test"))]
pub mod hal_tests;
#[cfg(any(test, feature = "kernel-test"))]
pub mod htt_tests;
#[cfg(any(test, feature = "kernel-test"))]
pub mod integration_tests;
#[cfg(any(test, feature = "kernel-test"))]
pub mod ko_policy_tests;
#[cfg(any(test, feature = "kernel-test"))]
pub mod mac_tests;
#[cfg(any(test, feature = "kernel-test"))]
pub mod mhi_tests;
#[cfg(any(test, feature = "kernel-test"))]
pub mod multi_pdev_tests;
#[cfg(any(test, feature = "kernel-test"))]
pub mod qmi_handshake_tests;
#[cfg(any(test, feature = "kernel-test"))]
pub mod qmi_tests;
#[cfg(any(test, feature = "kernel-test"))]
pub mod tests;
#[cfg(any(test, feature = "kernel-test"))]
pub mod wmi_tests;
