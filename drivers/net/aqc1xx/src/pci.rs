//! PCI function — Linux `atlantic/aq_pci_func.c`: `aq_pci_tbl`, the
//! `hw_atl_boards[]` board table with every `aq_hw_caps_s` table
//! (`hw_atl_a0_caps_*`, `hw_atl_b0_caps_*`, `hw_atl2_caps_*`),
//! `aq_pci_probe` / `aq_pci_remove` / `aq_pci_shutdown`, the IRQ
//! helpers, and the per-function controller table the send cookies
//! index.
//!
//! The PM ops (`aq_pm_*`, `aq_suspend_common`, `atl_resume_common`) are
//! lane life's; `aq_pci_shutdown` is here but NARF has no PCI shutdown
//! callback yet, so nothing calls it.

#![allow(dead_code)]

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use narf_driver_runtime::{BusDevice, BusDeviceCap, Cap, Lock as IrqSafeSpinLock, Write};

use crate::hw::{
    netif_f, AqHw, AqHwCaps, AqMmio, AqResult, HwOps, NicError, RegIo,
    AQ_CFG_INTERRUPT_MODERATION_AUTO, AQ_CFG_VECS_DEF, AQ_DEVICE_ID_0001, AQ_DEVICE_ID_AQC100,
    AQ_DEVICE_ID_AQC100S, AQ_DEVICE_ID_AQC107, AQ_DEVICE_ID_AQC107S, AQ_DEVICE_ID_AQC108,
    AQ_DEVICE_ID_AQC108S, AQ_DEVICE_ID_AQC109, AQ_DEVICE_ID_AQC109S, AQ_DEVICE_ID_AQC111,
    AQ_DEVICE_ID_AQC111S, AQ_DEVICE_ID_AQC112, AQ_DEVICE_ID_AQC112S, AQ_DEVICE_ID_AQC113,
    AQ_DEVICE_ID_AQC113C, AQ_DEVICE_ID_AQC113CA, AQ_DEVICE_ID_AQC113CS, AQ_DEVICE_ID_AQC113DEV,
    AQ_DEVICE_ID_AQC114CS, AQ_DEVICE_ID_AQC115C, AQ_DEVICE_ID_AQC116C, AQ_DEVICE_ID_D100,
    AQ_DEVICE_ID_D107, AQ_DEVICE_ID_D108, AQ_DEVICE_ID_D109, AQ_HWREV_1, AQ_HWREV_2, AQ_HWREV_ANY,
    AQ_HW_IRQ_MSIX, AQ_HW_MEDIA_TYPE_FIBRE, AQ_HW_MEDIA_TYPE_TP, AQ_HW_PTP_IRQS,
    AQ_HW_SERVICE_IRQS, AQ_NIC_QUIRK_BAD_PTP, AQ_NIC_RATE_100M, AQ_NIC_RATE_10G, AQ_NIC_RATE_10M,
    AQ_NIC_RATE_1G, AQ_NIC_RATE_2G5, AQ_NIC_RATE_5G, IFF_UNICAST_FLT, PCI_VENDOR_ID_AQUANTIA,
};
use crate::hw_atl::a0::HW_ATL_OPS_A0;
use crate::hw_atl::a0_internal::*;
use crate::hw_atl::b0::HW_ATL_OPS_B0;
use crate::hw_atl::b0_internal::*;
use crate::hw_atl2::hw::HW_ATL2_OPS;
use crate::hw_atl2::internal::*;
use crate::nic::{AqNic, AqNicInner};

// ── aq_hw_caps_s tables ─────────────────────────────────────────────

/// `hw_features` of `DEFAULT_B0_BOARD_BASIC_CAPABILITIES` and
/// `DEFAULT_BOARD_BASIC_CAPABILITIES` (`hw_atl2.c`).
const B0_FEATURES: u64 = netif_f::HW_CSUM
    | netif_f::RXCSUM
    | netif_f::RXHASH
    | netif_f::SG
    | netif_f::TSO
    | netif_f::TSO6
    | netif_f::LRO
    | netif_f::NTUPLE
    | netif_f::HW_VLAN_CTAG_FILTER
    | netif_f::HW_VLAN_CTAG_RX
    | netif_f::HW_VLAN_CTAG_TX
    | netif_f::GSO_UDP_L4
    | netif_f::GSO_PARTIAL
    | netif_f::HW_TC;

/// `hw_features` of `DEFAULT_A0_BOARD_BASIC_CAPABILITIES`.
const A0_FEATURES: u64 = netif_f::HW_CSUM
    | netif_f::RXHASH
    | netif_f::RXCSUM
    | netif_f::SG
    | netif_f::TSO
    | netif_f::NTUPLE
    | netif_f::HW_VLAN_CTAG_FILTER;

/// `DEFAULT_B0_BOARD_BASIC_CAPABILITIES` with `media_type`,
/// `link_speed_msk` and `quirks`.
const fn b0_caps(media_type: u32, link_speed_msk: u32, quirks: u32) -> AqHwCaps {
    AqHwCaps {
        hw_features: B0_FEATURES,
        link_speed_msk: link_speed_msk as u64,
        hw_priv_flags: IFF_UNICAST_FLT,
        media_type,
        rxds_max: HW_ATL_B0_MAX_RXD,
        txds_max: HW_ATL_B0_MAX_TXD,
        rxds_min: HW_ATL_B0_MIN_RXD,
        txds_min: HW_ATL_B0_MIN_TXD,
        txhwb_alignment: 4096,
        irq_mask: !0,
        vecs: HW_ATL_B0_RSS_MAX,
        mtu: HW_ATL_B0_MTU_JUMBO,
        mac_regs_count: 88,
        hw_alive_check_addr: 0x10,
        msix_irqs: 8,
        tcs_max: HW_ATL_B0_TC_MAX as u8,
        rxd_alignment: 1,
        rxd_size: HW_ATL_B0_RXD_SIZE as u8,
        txd_alignment: 1,
        txd_size: HW_ATL_B0_TXD_SIZE as u8,
        tx_rings: HW_ATL_B0_TX_RINGS as u8,
        rx_rings: HW_ATL_B0_RX_RINGS as u8,
        flow_control: true,
        is_64_dma: true,
        op64bit: false,
        quirks,
        priv_data_len: 0,
    }
}

/// `DEFAULT_A0_BOARD_BASIC_CAPABILITIES` (`txds_min` is
/// `HW_ATL_A0_MIN_RXD` in Linux too).
const fn a0_caps(media_type: u32, link_speed_msk: u32) -> AqHwCaps {
    AqHwCaps {
        hw_features: A0_FEATURES,
        link_speed_msk: link_speed_msk as u64,
        hw_priv_flags: IFF_UNICAST_FLT,
        media_type,
        rxds_max: HW_ATL_A0_MAX_RXD,
        txds_max: HW_ATL_A0_MAX_TXD,
        rxds_min: HW_ATL_A0_MIN_RXD,
        txds_min: HW_ATL_A0_MIN_RXD,
        txhwb_alignment: 4096,
        irq_mask: !0,
        vecs: HW_ATL_A0_RSS_MAX,
        mtu: HW_ATL_A0_MTU_JUMBO,
        mac_regs_count: 88,
        hw_alive_check_addr: 0x10,
        msix_irqs: 4,
        tcs_max: HW_ATL_A0_TC_MAX as u8,
        rxd_alignment: 1,
        rxd_size: HW_ATL_A0_RXD_SIZE as u8,
        txd_alignment: 1,
        txd_size: HW_ATL_A0_TXD_SIZE as u8,
        tx_rings: HW_ATL_A0_TX_RINGS as u8,
        rx_rings: HW_ATL_A0_RX_RINGS as u8,
        flow_control: true,
        is_64_dma: true,
        op64bit: false,
        quirks: 0,
        priv_data_len: 0,
    }
}

/// `DEFAULT_BOARD_BASIC_CAPABILITIES` (`hw_atl2.c`; `priv_data_len =
/// sizeof(struct hw_atl2_priv)`).
const fn atl2_caps(link_speed_msk: u32) -> AqHwCaps {
    AqHwCaps {
        hw_features: B0_FEATURES,
        link_speed_msk: link_speed_msk as u64,
        hw_priv_flags: IFF_UNICAST_FLT,
        media_type: AQ_HW_MEDIA_TYPE_TP,
        rxds_max: HW_ATL2_MAX_RXD,
        txds_max: HW_ATL2_MAX_TXD,
        rxds_min: HW_ATL2_MIN_RXD,
        txds_min: HW_ATL2_MIN_TXD,
        txhwb_alignment: 4096,
        irq_mask: !0,
        vecs: HW_ATL2_RSS_MAX,
        mtu: HW_ATL2_MTU_JUMBO,
        mac_regs_count: 72,
        hw_alive_check_addr: 0x10,
        msix_irqs: 8,
        tcs_max: HW_ATL2_TC_MAX as u8,
        rxd_alignment: 1,
        rxd_size: HW_ATL2_RXD_SIZE as u8,
        txd_alignment: 1,
        txd_size: HW_ATL2_TXD_SIZE as u8,
        tx_rings: HW_ATL2_TX_RINGS as u8,
        rx_rings: HW_ATL2_RX_RINGS as u8,
        flow_control: true,
        is_64_dma: true,
        op64bit: true,
        quirks: 0,
        priv_data_len: crate::hw_atl2::internal::hw_atl2_priv::SIZE as u32,
    }
}

const R_10G_100M: u32 =
    AQ_NIC_RATE_10G | AQ_NIC_RATE_5G | AQ_NIC_RATE_2G5 | AQ_NIC_RATE_1G | AQ_NIC_RATE_100M;
const R_5G_100M: u32 = AQ_NIC_RATE_5G | AQ_NIC_RATE_2G5 | AQ_NIC_RATE_1G | AQ_NIC_RATE_100M;
const R_2G5_100M: u32 = AQ_NIC_RATE_2G5 | AQ_NIC_RATE_1G | AQ_NIC_RATE_100M;

/// `hw_atl_a0_caps_aqc100` … `_aqc109`.
pub static HW_ATL_A0_CAPS_AQC100: AqHwCaps = a0_caps(AQ_HW_MEDIA_TYPE_FIBRE, R_5G_100M);
pub static HW_ATL_A0_CAPS_AQC107: AqHwCaps = a0_caps(AQ_HW_MEDIA_TYPE_TP, R_10G_100M);
pub static HW_ATL_A0_CAPS_AQC108: AqHwCaps = a0_caps(AQ_HW_MEDIA_TYPE_TP, R_5G_100M);
pub static HW_ATL_A0_CAPS_AQC109: AqHwCaps = a0_caps(AQ_HW_MEDIA_TYPE_TP, R_2G5_100M);

/// `hw_atl_b0_caps_aqc100` … `_aqc112` (the S variants are `#define`
/// aliases in `hw_atl_b0.h`).
pub static HW_ATL_B0_CAPS_AQC100: AqHwCaps = b0_caps(AQ_HW_MEDIA_TYPE_FIBRE, R_10G_100M, 0);
pub static HW_ATL_B0_CAPS_AQC107: AqHwCaps = b0_caps(AQ_HW_MEDIA_TYPE_TP, R_10G_100M, 0);
pub static HW_ATL_B0_CAPS_AQC108: AqHwCaps = b0_caps(AQ_HW_MEDIA_TYPE_TP, R_5G_100M, 0);
pub static HW_ATL_B0_CAPS_AQC109: AqHwCaps = b0_caps(AQ_HW_MEDIA_TYPE_TP, R_2G5_100M, 0);
pub static HW_ATL_B0_CAPS_AQC111: AqHwCaps =
    b0_caps(AQ_HW_MEDIA_TYPE_TP, R_5G_100M, AQ_NIC_QUIRK_BAD_PTP);
pub static HW_ATL_B0_CAPS_AQC112: AqHwCaps =
    b0_caps(AQ_HW_MEDIA_TYPE_TP, R_2G5_100M, AQ_NIC_QUIRK_BAD_PTP);

/// `hw_atl2_caps_aqc113` / `_aqc115c` / `_aqc116c`.
pub static HW_ATL2_CAPS_AQC113: AqHwCaps = atl2_caps(R_10G_100M | AQ_NIC_RATE_10M);
pub static HW_ATL2_CAPS_AQC115C: AqHwCaps = atl2_caps(R_2G5_100M | AQ_NIC_RATE_10M);
pub static HW_ATL2_CAPS_AQC116C: AqHwCaps =
    atl2_caps(AQ_NIC_RATE_1G | AQ_NIC_RATE_100M | AQ_NIC_RATE_10M);

// ── hw_atl_boards[] ─────────────────────────────────────────────────

/// Which register generation a board belongs to (NARF test tags and
/// `HwNic::model`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AqFamily {
    /// `hw_atl` A0/B0/B1 (AQC100…112, D-series).
    Atl,
    /// `hw_atl2` (AQC113 family).
    Atl2,
}

/// `struct aq_board_revision_s` (+ the bound driver name).
pub struct AqBoardRevision {
    pub devid: u16,
    pub revision: u32,
    pub ops: &'static dyn HwOps,
    pub caps: &'static AqHwCaps,
    pub family: AqFamily,
    pub name: &'static str,
}

impl core::fmt::Debug for AqBoardRevision {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AqBoardRevision")
            .field("devid", &self.devid)
            .field("revision", &self.revision)
            .field("ops", &self.ops.name())
            .field("name", &self.name)
            .finish()
    }
}

macro_rules! board {
    ($id:expr, $rev:expr, $ops:expr, $caps:expr, $fam:ident, $name:expr) => {
        AqBoardRevision {
            devid: $id,
            revision: $rev,
            ops: $ops,
            caps: $caps,
            family: AqFamily::$fam,
            name: $name,
        }
    };
}

/// `hw_atl_boards[]`, in Linux order (first match wins).
pub static HW_ATL_BOARDS: [AqBoardRevision; 30] = [
    board!(
        AQ_DEVICE_ID_0001,
        AQ_HWREV_1,
        &HW_ATL_OPS_A0,
        &HW_ATL_A0_CAPS_AQC107,
        Atl,
        "aqc107"
    ),
    board!(
        AQ_DEVICE_ID_D100,
        AQ_HWREV_1,
        &HW_ATL_OPS_A0,
        &HW_ATL_A0_CAPS_AQC100,
        Atl,
        "aqc100"
    ),
    board!(
        AQ_DEVICE_ID_D107,
        AQ_HWREV_1,
        &HW_ATL_OPS_A0,
        &HW_ATL_A0_CAPS_AQC107,
        Atl,
        "aqc107"
    ),
    board!(
        AQ_DEVICE_ID_D108,
        AQ_HWREV_1,
        &HW_ATL_OPS_A0,
        &HW_ATL_A0_CAPS_AQC108,
        Atl,
        "aqc108"
    ),
    board!(
        AQ_DEVICE_ID_D109,
        AQ_HWREV_1,
        &HW_ATL_OPS_A0,
        &HW_ATL_A0_CAPS_AQC109,
        Atl,
        "aqc109"
    ),
    board!(
        AQ_DEVICE_ID_0001,
        AQ_HWREV_2,
        &HW_ATL_OPS_B0,
        &HW_ATL_B0_CAPS_AQC107,
        Atl,
        "aqc107"
    ),
    board!(
        AQ_DEVICE_ID_D100,
        AQ_HWREV_2,
        &HW_ATL_OPS_B0,
        &HW_ATL_B0_CAPS_AQC100,
        Atl,
        "aqc100"
    ),
    board!(
        AQ_DEVICE_ID_D107,
        AQ_HWREV_2,
        &HW_ATL_OPS_B0,
        &HW_ATL_B0_CAPS_AQC107,
        Atl,
        "aqc107"
    ),
    board!(
        AQ_DEVICE_ID_D108,
        AQ_HWREV_2,
        &HW_ATL_OPS_B0,
        &HW_ATL_B0_CAPS_AQC108,
        Atl,
        "aqc108"
    ),
    board!(
        AQ_DEVICE_ID_D109,
        AQ_HWREV_2,
        &HW_ATL_OPS_B0,
        &HW_ATL_B0_CAPS_AQC109,
        Atl,
        "aqc109"
    ),
    board!(
        AQ_DEVICE_ID_AQC100,
        AQ_HWREV_ANY,
        &HW_ATL_OPS_B0,
        &HW_ATL_B0_CAPS_AQC100,
        Atl,
        "aqc100"
    ),
    board!(
        AQ_DEVICE_ID_AQC107,
        AQ_HWREV_ANY,
        &HW_ATL_OPS_B0,
        &HW_ATL_B0_CAPS_AQC107,
        Atl,
        "aqc107"
    ),
    board!(
        AQ_DEVICE_ID_AQC108,
        AQ_HWREV_ANY,
        &HW_ATL_OPS_B0,
        &HW_ATL_B0_CAPS_AQC108,
        Atl,
        "aqc108"
    ),
    board!(
        AQ_DEVICE_ID_AQC109,
        AQ_HWREV_ANY,
        &HW_ATL_OPS_B0,
        &HW_ATL_B0_CAPS_AQC109,
        Atl,
        "aqc109"
    ),
    board!(
        AQ_DEVICE_ID_AQC111,
        AQ_HWREV_ANY,
        &HW_ATL_OPS_B0,
        &HW_ATL_B0_CAPS_AQC111,
        Atl,
        "aqc111"
    ),
    board!(
        AQ_DEVICE_ID_AQC112,
        AQ_HWREV_ANY,
        &HW_ATL_OPS_B0,
        &HW_ATL_B0_CAPS_AQC112,
        Atl,
        "aqc112"
    ),
    board!(
        AQ_DEVICE_ID_AQC100S,
        AQ_HWREV_ANY,
        &HW_ATL_OPS_B0,
        &HW_ATL_B0_CAPS_AQC100,
        Atl,
        "aqc100"
    ),
    board!(
        AQ_DEVICE_ID_AQC107S,
        AQ_HWREV_ANY,
        &HW_ATL_OPS_B0,
        &HW_ATL_B0_CAPS_AQC107,
        Atl,
        "aqc107"
    ),
    board!(
        AQ_DEVICE_ID_AQC108S,
        AQ_HWREV_ANY,
        &HW_ATL_OPS_B0,
        &HW_ATL_B0_CAPS_AQC108,
        Atl,
        "aqc108"
    ),
    board!(
        AQ_DEVICE_ID_AQC109S,
        AQ_HWREV_ANY,
        &HW_ATL_OPS_B0,
        &HW_ATL_B0_CAPS_AQC109,
        Atl,
        "aqc109"
    ),
    board!(
        AQ_DEVICE_ID_AQC111S,
        AQ_HWREV_ANY,
        &HW_ATL_OPS_B0,
        &HW_ATL_B0_CAPS_AQC111,
        Atl,
        "aqc111"
    ),
    board!(
        AQ_DEVICE_ID_AQC112S,
        AQ_HWREV_ANY,
        &HW_ATL_OPS_B0,
        &HW_ATL_B0_CAPS_AQC112,
        Atl,
        "aqc112"
    ),
    board!(
        AQ_DEVICE_ID_AQC113DEV,
        AQ_HWREV_ANY,
        &HW_ATL2_OPS,
        &HW_ATL2_CAPS_AQC113,
        Atl2,
        "aqc113dev"
    ),
    board!(
        AQ_DEVICE_ID_AQC113,
        AQ_HWREV_ANY,
        &HW_ATL2_OPS,
        &HW_ATL2_CAPS_AQC113,
        Atl2,
        "aqc113"
    ),
    board!(
        AQ_DEVICE_ID_AQC113CS,
        AQ_HWREV_ANY,
        &HW_ATL2_OPS,
        &HW_ATL2_CAPS_AQC113,
        Atl2,
        "aqc113cs"
    ),
    board!(
        AQ_DEVICE_ID_AQC114CS,
        AQ_HWREV_ANY,
        &HW_ATL2_OPS,
        &HW_ATL2_CAPS_AQC113,
        Atl2,
        "aqc114cs"
    ),
    board!(
        AQ_DEVICE_ID_AQC113C,
        AQ_HWREV_ANY,
        &HW_ATL2_OPS,
        &HW_ATL2_CAPS_AQC113,
        Atl2,
        "aqc113c"
    ),
    board!(
        AQ_DEVICE_ID_AQC115C,
        AQ_HWREV_ANY,
        &HW_ATL2_OPS,
        &HW_ATL2_CAPS_AQC115C,
        Atl2,
        "aqc115c"
    ),
    board!(
        AQ_DEVICE_ID_AQC113CA,
        AQ_HWREV_ANY,
        &HW_ATL2_OPS,
        &HW_ATL2_CAPS_AQC113,
        Atl2,
        "aqc113ca"
    ),
    board!(
        AQ_DEVICE_ID_AQC116C,
        AQ_HWREV_ANY,
        &HW_ATL2_OPS,
        &HW_ATL2_CAPS_AQC116C,
        Atl2,
        "aqc116c"
    ),
];

/// `aq_pci_tbl[]`, in Linux order.
pub const AQ_PCI_TBL: [u16; 25] = [
    AQ_DEVICE_ID_0001,
    AQ_DEVICE_ID_D100,
    AQ_DEVICE_ID_D107,
    AQ_DEVICE_ID_D108,
    AQ_DEVICE_ID_D109,
    AQ_DEVICE_ID_AQC100,
    AQ_DEVICE_ID_AQC107,
    AQ_DEVICE_ID_AQC108,
    AQ_DEVICE_ID_AQC109,
    AQ_DEVICE_ID_AQC111,
    AQ_DEVICE_ID_AQC112,
    AQ_DEVICE_ID_AQC100S,
    AQ_DEVICE_ID_AQC107S,
    AQ_DEVICE_ID_AQC108S,
    AQ_DEVICE_ID_AQC109S,
    AQ_DEVICE_ID_AQC111S,
    AQ_DEVICE_ID_AQC112S,
    AQ_DEVICE_ID_AQC113DEV,
    AQ_DEVICE_ID_AQC113CS,
    AQ_DEVICE_ID_AQC114CS,
    AQ_DEVICE_ID_AQC113,
    AQ_DEVICE_ID_AQC113C,
    AQ_DEVICE_ID_AQC115C,
    AQ_DEVICE_ID_AQC113CA,
    AQ_DEVICE_ID_AQC116C,
];

/// `aq_pci_probe_get_hw_by_id`: the first board whose device id
/// matches and whose revision is `AQ_HWREV_ANY` or the function's.
pub fn aq_pci_probe_get_hw_by_id(
    vendor: u16,
    device: u16,
    revision: u32,
) -> Option<&'static AqBoardRevision> {
    if vendor != PCI_VENDOR_ID_AQUANTIA {
        return None;
    }
    HW_ATL_BOARDS
        .iter()
        .find(|b| b.devid == device && (b.revision == AQ_HWREV_ANY || b.revision == revision))
}

/// The bound-driver name for a device id (the first board entry).
pub fn name_for(did: u16) -> Option<&'static str> {
    HW_ATL_BOARDS
        .iter()
        .find(|b| b.devid == did)
        .map(|b| b.name)
}

/// The family of a device id.
pub fn family_for(did: u16) -> Option<AqFamily> {
    HW_ATL_BOARDS
        .iter()
        .find(|b| b.devid == did)
        .map(|b| b.family)
}

/// The `aq_itr`, `aq_itr_tx`, `aq_itr_rx` module parameters (defaults).
pub const fn aq_itr_params() -> (u32, u16, u16) {
    (AQ_CFG_INTERRUPT_MODERATION_AUTO, 0, 0)
}

// ── the PCI function ────────────────────────────────────────────────

/// `self->pdev` plus the MSI-X state `pci_alloc_irq_vectors` keeps.
pub struct AqPciDev {
    pub device: BusDevice,
    pub cap: Cap<BusDeviceCap, Write>,
    /// The MSI-X table once vectors are allocated.
    pub msix: IrqSafeSpinLock<Option<narf_bus::MsixTable>>,
    /// IDT vector of MSI-X entry `i` (`pci_irq_vector(pdev, i)`).
    pub vectors: IrqSafeSpinLock<Vec<u8>>,
}

impl core::fmt::Debug for AqPciDev {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AqPciDev")
            .field("device", &self.device)
            .field("vectors", &*self.vectors.lock())
            .finish_non_exhaustive()
    }
}

/// `aq_pci_func_get_irq_type`: MSI-X when enabled, MSI, else INTx.
/// NARF does not allocate vectors at probe yet; the chip keeps being
/// programmed for single-vector MSI-X (the pre-restructure value) and
/// the datapath runs in polling mode (see `aq_nic_cfg_start`).
pub fn aq_pci_func_get_irq_type(_nic: &AqNic) -> u32 {
    AQ_HW_IRQ_MSIX
}

/// Whether IRQ vectors are wired for the datapath.
pub fn irq_vectors_wired(nic: &AqNic) -> bool {
    nic.pdev
        .as_ref()
        .is_some_and(|p| !p.vectors.lock().is_empty())
}

/// `pci_device_is_present`: the vendor id still reads back.
pub fn pci_device_is_present(nic: &AqNic) -> bool {
    match nic.pdev.as_ref() {
        Some(p) => narf_bus::pci::read_config32(&p.cap, &p.device, 0)
            .map(|v| v != u32::MAX)
            .unwrap_or(false),
        None => true,
    }
}

/// `aq_pci_func_alloc_irq` for vector `i`: an async task waits on the
/// vector's IRQ and runs the vector's NAPI poll (`aq_vec_isr`).
pub fn aq_pci_func_alloc_irq(nic: &Arc<AqNic>, i: u32) -> AqResult {
    let Some(p) = nic.pdev.as_ref() else {
        return Err(NicError::NotSupported);
    };
    let Some(&v) = p.vectors.lock().get(i as usize) else {
        return Err(NicError::NoSpace);
    };
    nic.lock().msix_entry_mask |= 1 << i;
    let n = nic.clone();
    narf_scheduler::spawn(async move {
        loop {
            narf_driver_runtime::wait_for_irq(v).await;
            if n.lock().msix_entry_mask & (1 << i) == 0 {
                break;
            }
            n.aq_vec_irq(i as usize);
        }
    });
    Ok(())
}

/// The link-status IRQ (`request_threaded_irq(..., aq_linkstate_threaded_isr)`).
pub fn aq_pci_func_alloc_link_irq(nic: &Arc<AqNic>, link_irq_vec: u32) -> AqResult {
    let Some(p) = nic.pdev.as_ref() else {
        return Err(NicError::NotSupported);
    };
    let Some(&v) = p.vectors.lock().get(link_irq_vec as usize) else {
        return Err(NicError::NoSpace);
    };
    nic.lock().msix_entry_mask |= 1 << link_irq_vec;
    let n = nic.clone();
    narf_scheduler::spawn(async move {
        loop {
            narf_driver_runtime::wait_for_irq(v).await;
            if n.lock().msix_entry_mask & (1 << link_irq_vec) == 0 {
                break;
            }
            n.aq_linkstate_isr();
        }
    });
    Ok(())
}

/// `aq_pci_func_free_irqs`: drop every requested vector (their tasks
/// exit on the next wake).
pub fn aq_pci_func_free_irqs(_nic: &AqNic, inner: &mut AqNicInner) {
    inner.msix_entry_mask = 0;
}

/// `pci_alloc_irq_vectors(pdev, 1, numvecs, PCI_IRQ_ALL_TYPES)` with
/// `numvecs = min(AQ_CFG_VECS_DEF, msix_irqs, cpus) + PTP + service`
/// (MSI-X only). Not called at probe yet (lane life / data wire it).
pub fn aq_pci_alloc_irq_vectors(p: &AqPciDev, caps: &AqHwCaps) -> AqResult<u32> {
    let cpus = narf_lib::smp::online_count().max(1);
    let mut numvecs = core::cmp::min(AQ_CFG_VECS_DEF, u32::from(caps.msix_irqs));
    numvecs = core::cmp::min(numvecs, cpus);
    numvecs += AQ_HW_PTP_IRQS + AQ_HW_SERVICE_IRQS;
    let mut table = narf_bus::enable_msix(&p.cap, &p.device).map_err(|_| NicError::MsixSetup)?;
    // SAFETY: x2APIC is online by Stage-4 boot.
    let target = unsafe { narf_interrupts::current_cpu_target_id() };
    let mut vecs = Vec::new();
    for i in 0..numvecs {
        if table.alloc_vector().is_none() {
            break;
        }
        let Ok(v) = narf_interrupts::vector::alloc() else {
            break;
        };
        // SAFETY: the probe owns the function's MSI-X table.
        if unsafe { table.program_vector(i as u16, target, v) }.is_err() {
            break;
        }
        vecs.push(v);
    }
    if vecs.is_empty() {
        return Err(NicError::MsixSetup);
    }
    // SAFETY: as above.
    unsafe { table.enable() }.map_err(|_| NicError::MsixSetup)?;
    let n = vecs.len() as u32;
    *p.vectors.lock() = vecs;
    *p.msix.lock() = Some(table);
    Ok(n)
}

/// The first MEM BAR among BARs 0..3 (`aq_pci_probe`'s scan): a
/// programmed base and more than `ATL_REGS_SIZE` (24) bytes, mapped
/// uncached.
///
/// # Safety
/// The caller owns the function's config window and BARs.
unsafe fn aq_pci_map_mmio(device: &BusDevice) -> AqResult<narf_driver_runtime::MmioRegion> {
    for bar in 0..4u8 {
        // SAFETY: forwarded.
        let Ok(b) = (unsafe { narf_bus::read_bar(device, bar) }) else {
            continue;
        };
        if matches!(b.kind, narf_bus::BarKind::Io) {
            continue;
        }
        if b.phys.as_u64() == 0 || b.size <= 24 {
            return Err(NicError::Io);
        }
        // SAFETY: forwarded.
        return unsafe { narf_driver_runtime::map_bar(device, bar) }
            .map_err(|_| NicError::BarMapFailed);
    }
    Err(NicError::Io)
}

// ── the controller table ────────────────────────────────────────────

/// Every probed function, by probe order. The index is the send-path
/// cookie; the vec never shrinks (removal marks the entry), so a live
/// controller's cookie is stable.
static CONTROLLERS: IrqSafeSpinLock<Vec<Arc<AqNic>>> = IrqSafeSpinLock::new(Vec::new());

fn is_live(n: &AqNic) -> bool {
    crate::netdev::netif_device_present(n) && !n.flags_test(crate::hw::AQ_NIC_FLAG_ERR_UNPLUG)
}

/// The live controller with send cookie `index`.
pub fn controller(index: usize) -> Option<Arc<AqNic>> {
    CONTROLLERS
        .lock()
        .get(index)
        .filter(|c| is_live(c))
        .cloned()
}

/// The `i`-th controller (by probe order) of `family`, live or not.
pub fn family_entry(family: AqFamily, i: usize) -> Option<Arc<AqNic>> {
    CONTROLLERS
        .lock()
        .iter()
        .filter(|c| c.board.family == family)
        .nth(i)
        .cloned()
}

/// The live `i`-th controller of `family`.
pub fn family_controller(family: AqFamily, i: usize) -> Option<Arc<AqNic>> {
    family_entry(family, i).filter(|c| is_live(c))
}

/// Live controllers of `family`.
pub fn family_count(family: AqFamily) -> usize {
    CONTROLLERS
        .lock()
        .iter()
        .filter(|c| c.board.family == family && is_live(c))
        .count()
}

// ── probe / remove / shutdown ───────────────────────────────────────

/// `aq_pci_func_init`: memory decode + bus master (the 64-bit DMA mask
/// is implicit: NARF DMA buffers are identity-mapped), with INTx off so
/// MSI-X can take over.
fn aq_pci_func_init(device: &BusDevice, cap: &Cap<BusDeviceCap, Write>) -> AqResult {
    narf_bus::pci::set_command(
        cap,
        device,
        narf_bus::pci::cmd::MEM_SPACE
            | narf_bus::pci::cmd::BUS_MASTER
            | narf_bus::pci::cmd::INTX_DISABLE,
    )
    .map(|_| ())
    .map_err(|_| NicError::Io)
}

/// `aq_pci_probe`: enable the function, match the board by (device,
/// revision), allocate `aq_hw_s`, map the first MEM BAR, size the IRQ
/// vectors, `aq_nic_cfg_start` + `aq_nic_ndev_init` +
/// `aq_nic_ndev_register`, `aq_drvinfo_init`. NARF then opens the
/// interface (`aq_ndev_open`) — Ethernet interfaces are up on
/// publication.
pub fn aq_pci_probe(
    device: BusDevice,
    cap: Cap<BusDeviceCap, Write>,
) -> Result<(), narf_bus::ProbeError> {
    // Re-probing a live function is a no-op; a removed function can be
    // re-bound (it gets a new cookie).
    if CONTROLLERS.lock().iter().any(|c| {
        c.pdev
            .as_ref()
            .is_some_and(|p| p.device.addr == device.addr)
            && is_live(c)
    }) {
        return Ok(());
    }
    aq_pci_func_init(&device, &cap).map_err(|_| narf_bus::ProbeError::BadDevice)?;
    let revision = narf_bus::pci::read_config32(&cap, &device, 0x08)
        .map(|v| v & 0xFF)
        .unwrap_or(0);
    let Some(board) = aq_pci_probe_get_hw_by_id(device.id.vendor, device.id.device, revision)
    else {
        return Err(narf_bus::ProbeError::BadDevice);
    };
    // SAFETY: probe holds exclusive authority over `device` and `cap`.
    let mmio = unsafe { aq_pci_map_mmio(&device) }.map_err(|_| narf_bus::ProbeError::BadDevice)?;
    let regs: Arc<dyn RegIo + Send + Sync> = Arc::new(AqMmio(mmio));
    let hw = AqHw::new(regs, board.caps);
    let pdev = AqPciDev {
        device,
        cap,
        msix: IrqSafeSpinLock::new(None),
        vectors: IrqSafeSpinLock::new(Vec::new()),
    };
    // NARF: no vectors are allocated at probe (see
    // `aq_pci_func_get_irq_type`); `irqvecs` is the one vector Linux's
    // `pci_alloc_irq_vectors(1, ...)` guarantees.
    let irqvecs = 1;
    let nic = Arc::new(AqNic::new(board, hw, Some(pdev), irqvecs));

    nic.aq_nic_cfg_start();
    nic.aq_nic_ndev_init();

    let cookie = {
        let mut g = CONTROLLERS.lock();
        g.push(nic.clone());
        g.len() - 1
    };
    nic.ndev.cookie.store(cookie, Ordering::Release);

    if nic.aq_nic_ndev_register().is_err() {
        nic.aq_nic_free_vectors();
        crate::netdev::netif_device_detach(&nic);
        return Err(narf_bus::ProbeError::BadDevice);
    }
    let _ = crate::drvinfo::aq_drvinfo_init(&nic);

    narf_drivers::record_bound(narf_drivers::BoundDriver {
        name: alloc::string::String::from(board.name),
        kind: narf_drivers::BoundKind::Net,
        pci_vid: Some(device.id.vendor),
        pci_did: Some(device.id.device),
        domain: narf_drivers::BoundKind::Net.default_domain(),
    });

    // ndo_open, then what `__dev_open` does after it: IFF_UP and
    // `dev_set_rx_mode` (→ ndo_set_rx_mode), which programs the first
    // real packet filter (broadcast, multicast, the address lists).
    if crate::netdev::aq_ndev_open(&nic).is_ok() {
        nic.lock().ndev.flags |= crate::hw::IFF_UP;
        crate::netdev::aq_ndev_set_multicast_settings(&nic);
    }
    Ok(())
}

/// `aq_pci_remove` for the controller with cookie `index`: unregister
/// (closing a running interface), clear RX rules, MACsec free, free
/// vectors; the slot stays so other cookies remain valid. Idempotent.
pub fn aq_pci_remove(index: usize) {
    let Some(nic) = CONTROLLERS.lock().get(index).cloned() else {
        return;
    };
    aq_pci_remove_nic(&nic);
}

/// [`aq_pci_remove`] on a controller handle.
pub fn aq_pci_remove_nic(nic: &Arc<AqNic>) {
    if !crate::netdev::netif_device_present(nic) {
        return;
    }
    crate::netdev::unregister_netdev(nic);
    {
        let mut g = nic.lock();
        let _ = crate::filters::aq_clear_rxnfc_all_rules(&mut g);
        crate::macsec::aq_macsec_free(&mut g);
        g.aq_nic_free_vectors();
    }
    crate::netdev::netif_device_detach(nic);
}

/// `aq_pci_shutdown`: `aq_nic_shutdown`, then disable the function
/// (bus master off). (`pci_wake_from_d3` + D3hot on power-off are lane
/// life's, with the PM ops.)
pub fn aq_pci_shutdown(nic: &AqNic) {
    let _ = nic.aq_nic_shutdown();
    if let Some(p) = nic.pdev.as_ref() {
        let _ = narf_bus::pci::clear_command(&p.cap, &p.device, narf_bus::pci::cmd::BUS_MASTER);
    }
}

/// `aq_pci_func_register_driver`: one match entry per `aq_pci_tbl` id
/// (optionally only one family's).
pub fn aq_pci_func_register_driver(family: Option<AqFamily>) {
    for &did in AQ_PCI_TBL.iter() {
        if family.is_some_and(|f| family_for(did) != Some(f)) {
            continue;
        }
        narf_bus::register_pci_driver(narf_bus::PciMatch {
            name: name_for(did).unwrap_or(crate::hw::AQ_CFG_DRV_NAME),
            kind: narf_bus::MatchKind::VendorDevice {
                vendor: PCI_VENDOR_ID_AQUANTIA,
                device: did,
            },
            probe: aq_pci_probe,
        });
    }
}
