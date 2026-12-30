// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! AQC100/107/108/109/111/112 (`hw_atl` B1) and D-series (`hw_atl`
//! A0/B0) facade.
//!
//! The driver is one Linux-shaped core (`pci.rs` → `nic.rs` →
//! `hw_atl/`); this module keeps the family's public surface — PCI
//! ids, names, the per-family controller view, detach — and the pure
//! decoders its fixture tests exercise.

#![allow(dead_code)]

use crate::nic::AqNic;
use crate::os::narf_lib::tcb_arena::TcbArc;
use crate::pci::AqFamily;

pub use crate::hw::NicError;
pub use crate::hw_atl::a0::decode_rx_wb_a0;
pub use crate::hw_atl::fw2x::fw2x_rate_mask;
pub use crate::hw_atl::utils::{
    decode_mac_efuse, fallback_mac, hw_atl_utils_hw_chip_features, hw_atl_utils_ver_match,
    mac_needs_fallback,
};

mod tests;

/// The controller type (`struct aq_nic_s`).
pub(crate) type Aqc100Nic = AqNic;

/// D-series / AQC1xx ids (`AQ_DEVICE_ID_*`).
pub const AQC_DEV_0001: u16 = 0x0001;
pub const AQC_DEV_D100: u16 = 0xD100;
pub const AQC_DEV_D107: u16 = 0xD107;
pub const AQC_DEV_D108: u16 = 0xD108;
pub const AQC_DEV_D109: u16 = 0xD109;
pub const AQC_DEV_100: u16 = 0x00B1;
pub const AQC_DEV_107: u16 = 0x07B1;
pub const AQC_DEV_108: u16 = 0x08B1;
pub const AQC_DEV_109: u16 = 0x09B1;
pub const AQC_DEV_111: u16 = 0x11B1;
pub const AQC_DEV_112: u16 = 0x12B1;
pub const AQC_DEV_100S: u16 = 0x80B1;
pub const AQC_DEV_107S: u16 = 0x87B1;
pub const AQC_DEV_108S: u16 = 0x88B1;
pub const AQC_DEV_109S: u16 = 0x89B1;
pub const AQC_DEV_111S: u16 = 0x91B1;
pub const AQC_DEV_112S: u16 = 0x92B1;

/// The family's `aq_pci_tbl` ids.
pub const ALL_DEV_IDS: &[u16] = &[
    AQC_DEV_0001,
    AQC_DEV_D100,
    AQC_DEV_D107,
    AQC_DEV_D108,
    AQC_DEV_D109,
    AQC_DEV_100,
    AQC_DEV_107,
    AQC_DEV_108,
    AQC_DEV_109,
    AQC_DEV_111,
    AQC_DEV_112,
    AQC_DEV_100S,
    AQC_DEV_107S,
    AQC_DEV_108S,
    AQC_DEV_109S,
    AQC_DEV_111S,
    AQC_DEV_112S,
];

/// Bound-driver name for a device id (`"aqc100"` otherwise).
pub fn name_for(did: u16) -> &'static str {
    match crate::pci::family_for(did) {
        Some(AqFamily::Atl) => crate::pci::name_for(did).unwrap_or("aqc100"),
        _ => "aqc100",
    }
}

/// `link_speed_msk` of the `hw_atl_boards[]` entry for (`did`, PCI
/// revision `rev`).
pub fn speed_mask_for(did: u16, rev: u32) -> u32 {
    crate::pci::aq_pci_probe_get_hw_by_id(crate::hw::PCI_VENDOR_ID_AQUANTIA, did, rev)
        .map(|b| b.caps.link_speed_msk as u32)
        .unwrap_or(0)
}

/// Register the family's PCI ids with the shared `aq_pci_probe`.
pub fn register_pci_driver() {
    crate::pci::aq_pci_func_register_driver(Some(AqFamily::Atl));
}

/// Whether any family controller is live.
pub fn is_probed() -> bool {
    instance_count() != 0
}

/// Live family controllers.
pub fn instance_count() -> usize {
    crate::pci::family_count(AqFamily::Atl)
}

/// The live `index`-th family controller (probe order).
pub(crate) fn controller(index: usize) -> Option<TcbArc<AqNic>> {
    crate::pci::family_controller(AqFamily::Atl, index)
}

/// Run `f` against the live `index`-th family controller.
pub(crate) fn with_controller<R>(index: usize, f: impl FnOnce(&AqNic) -> R) -> Option<R> {
    controller(index).map(|c| f(&c))
}

/// Remove the `index`-th family controller (`aq_pci_remove`).
pub fn aqc100_detach(index: usize) {
    if let Some(nic) = crate::pci::family_entry(AqFamily::Atl, index) {
        crate::pci::aq_pci_remove_nic(&nic);
    }
}

/// Transmit on the `index`-th family controller (`ndo_start_xmit`).
pub(crate) fn aqc100_send_frame(
    index: u64,
    frame: &[u8],
    meta: narf_net::TxMeta,
) -> Result<(), ()> {
    let nic = controller(index as usize).ok_or(())?;
    crate::netdev::aq_ndev_start_xmit(&nic, frame, &meta).map_err(|_| ())
}
