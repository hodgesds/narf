// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! AQC113 family (`hw_atl2`) facade.
//!
//! The driver is one Linux-shaped core (`pci.rs` → `nic.rs` →
//! `hw_atl2/`); this module keeps the family's public surface — PCI
//! ids, names, the per-family controller view, detach — and the pure
//! decoders its fixture tests exercise.

#![allow(dead_code)]

use crate::nic::AqNic;
use crate::os::narf_lib::tcb_arena::TcbArc;
use crate::pci::AqFamily;

pub use crate::hw::NicError;
pub use crate::hw_atl::b0::ring::{
    build_rx_desc, build_tx_desc, decode_rx_wb, RxCsumResult, RxDecode, RxDesc, RxdWb, TxDesc,
};
pub use crate::hw_atl2::fw::{
    build_link_options, decode_fw_version, decode_mac_from_shared, fw_version_word,
    link_rate_to_mbps, FilterCaps, LinkStatus,
};

mod tests;

/// The controller type (`struct aq_nic_s`).
pub(crate) type AqcNic = AqNic;

/// `PCI_VENDOR_ID_AQUANTIA`.
pub const AQC_VENDOR: u16 = crate::hw::PCI_VENDOR_ID_AQUANTIA;
/// `AQ_DEVICE_ID_AQC113DEV`.
pub const AQC_DEV_113DEV: u16 = 0x00C0;
/// `AQ_DEVICE_ID_AQC113`.
pub const AQC_DEV_113: u16 = 0x04C0;
/// `AQ_DEVICE_ID_AQC116C`.
pub const AQC_DEV_116C: u16 = 0x11C0;
/// `AQ_DEVICE_ID_AQC115C`.
pub const AQC_DEV_115C: u16 = 0x12C0;
/// `AQ_DEVICE_ID_AQC113C`.
pub const AQC_DEV_113C: u16 = 0x14C0;
/// `AQ_DEVICE_ID_AQC113CA`.
pub const AQC_DEV_113CA: u16 = 0x34C0;
/// `AQ_DEVICE_ID_AQC114CS`.
pub const AQC_DEV_114CS: u16 = 0x93C0;
/// `AQ_DEVICE_ID_AQC113CS`.
pub const AQC_DEV_113CS: u16 = 0x94C0;

/// The family's `aq_pci_tbl` ids.
pub const ALL_DEV_IDS: &[u16] = &[
    AQC_DEV_113DEV,
    AQC_DEV_113,
    AQC_DEV_116C,
    AQC_DEV_115C,
    AQC_DEV_113C,
    AQC_DEV_113CA,
    AQC_DEV_114CS,
    AQC_DEV_113CS,
];

/// Ring slots of the hand-computed fixture conversation
/// (`aqc113/tests.rs`); the driver itself sizes rings from
/// `AQ_CFG_{RX,TX}DS_DEF` and the caps.
pub const RING_LEN: usize = 256;
/// RX buffer size (`AQ_CFG_RX_FRAME_MAX`).
pub const RX_BUF_LEN: usize = crate::hw::AQ_CFG_RX_FRAME_MAX as usize;
/// TX buffer size (`AQ_CFG_TX_FRAME_MAX`).
pub const TX_BUF_LEN: usize = crate::hw::AQ_CFG_TX_FRAME_MAX as usize;

/// Bound-driver name for a device id (`"aqc113"` otherwise).
pub fn name_for(did: u16) -> &'static str {
    match crate::pci::family_for(did) {
        Some(AqFamily::Atl2) => crate::pci::name_for(did).unwrap_or("aqc113"),
        _ => "aqc113",
    }
}

/// `link_speed_msk` of the device's `hw_atl2_caps_*` table.
pub fn speed_mask_for(did: u16) -> u32 {
    crate::pci::aq_pci_probe_get_hw_by_id(AQC_VENDOR, did, 0)
        .filter(|b| b.family == AqFamily::Atl2)
        .map(|b| b.caps.link_speed_msk as u32)
        .unwrap_or(crate::pci::HW_ATL2_CAPS_AQC113.link_speed_msk as u32)
}

/// `true` when `mac` is all-zero or all-ones.
pub const fn mac_is_invalid(mac: [u8; 6]) -> bool {
    let z = mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5];
    let f = mac[0] & mac[1] & mac[2] & mac[3] & mac[4] & mac[5];
    z == 0 || f == 0xFF
}

/// A publication sample for a decoded firmware link status.
pub fn link_sample(status: LinkStatus) -> crate::publish::LinkSample {
    if !status.carrier {
        return crate::publish::LinkSample::DOWN;
    }
    crate::netdev::link_sample(status.mbps, status.full_duplex)
}

/// Register the family's PCI ids with the shared `aq_pci_probe`.
pub fn register_pci_driver() {
    crate::pci::aq_pci_func_register_driver(Some(AqFamily::Atl2));
}

/// Whether any family controller is live.
pub fn is_probed() -> bool {
    instance_count() != 0
}

/// Live family controllers.
pub fn instance_count() -> usize {
    crate::pci::family_count(AqFamily::Atl2)
}

/// The live `index`-th family controller (probe order).
pub(crate) fn controller(index: usize) -> Option<TcbArc<AqNic>> {
    crate::pci::family_controller(AqFamily::Atl2, index)
}

/// Run `f` against the live `index`-th family controller.
pub(crate) fn with_controller<R>(index: usize, f: impl FnOnce(&AqNic) -> R) -> Option<R> {
    controller(index).map(|c| f(&c))
}

/// Remove the `index`-th family controller (`aq_pci_remove`).
/// Idempotent.
pub fn aqc113_detach(index: usize) {
    if let Some(nic) = crate::pci::family_entry(AqFamily::Atl2, index) {
        crate::pci::aq_pci_remove_nic(&nic);
    }
}

/// Transmit on the `index`-th family controller (`ndo_start_xmit`).
pub(crate) fn aqc113_send_frame(
    index: u64,
    frame: &[u8],
    meta: narf_net::TxMeta,
) -> Result<(), ()> {
    let nic = controller(index as usize).ok_or(())?;
    crate::netdev::aq_ndev_start_xmit(&nic, frame, &meta).map_err(|_| ())
}
