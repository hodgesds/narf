// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! PCI function — Linux `atlantic/aq_pci_func.c`: `aq_pci_tbl`, the
//! `hw_atl_boards[]` board table with every `aq_hw_caps_s` table
//! (`hw_atl_a0_caps_*`, `hw_atl_b0_caps_*`, `hw_atl2_caps_*`),
//! `aq_pci_probe` / `aq_pci_remove` / `aq_pci_shutdown`, the IRQ
//! helpers, and the per-function controller table the send cookies
//! index.
//!
//! `aq_pm_ops` (`aq_suspend_common` / `atl_resume_common` behind
//! `aq_pm_freeze`, `aq_pm_suspend_poweroff`, `aq_pm_thaw`,
//! `aq_pm_resume_restore`) is registered at probe behind the PCI bus PM
//! layer, `narf_power::pci_pm` ([`AqPmOps`]). Linux atlantic has
//! no runtime PM, no `pci_error_handlers` and no `ndo_tx_timeout`, so
//! neither has this port. `aq_pci_shutdown` is the bus's PCI shutdown
//! callback (`narf_bus::register_pci_shutdown`), run on reboot and
//! power-off.

#![allow(dead_code)]

use crate::os::narf_lib::tcb_arena::TcbArc;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use narf_driver_runtime::{BusDevice, BusDeviceCap, Cap, Lock as IrqSafeSpinLock, Write};

// The kernel services, through the OS facade (`crate::os`).
use crate::os::{
    narf_bus, narf_driver_runtime, narf_drivers, narf_firmware_fdt, narf_interrupts, narf_io,
    narf_lib, narf_power, narf_scheduler, narf_time,
};

use crate::hw::{
    netif_f, AqHw, AqHwCaps, AqMmio, AqResult, HwOps, NicError, RegIo,
    AQ_CFG_INTERRUPT_MODERATION_AUTO, AQ_CFG_VECS_DEF, AQ_DEVICE_ID_0001, AQ_DEVICE_ID_AQC100,
    AQ_DEVICE_ID_AQC100S, AQ_DEVICE_ID_AQC107, AQ_DEVICE_ID_AQC107S, AQ_DEVICE_ID_AQC108,
    AQ_DEVICE_ID_AQC108S, AQ_DEVICE_ID_AQC109, AQ_DEVICE_ID_AQC109S, AQ_DEVICE_ID_AQC111,
    AQ_DEVICE_ID_AQC111S, AQ_DEVICE_ID_AQC112, AQ_DEVICE_ID_AQC112S, AQ_DEVICE_ID_AQC113,
    AQ_DEVICE_ID_AQC113C, AQ_DEVICE_ID_AQC113CA, AQ_DEVICE_ID_AQC113CS, AQ_DEVICE_ID_AQC113DEV,
    AQ_DEVICE_ID_AQC114CS, AQ_DEVICE_ID_AQC115C, AQ_DEVICE_ID_AQC116C, AQ_DEVICE_ID_D100,
    AQ_DEVICE_ID_D107, AQ_DEVICE_ID_D108, AQ_DEVICE_ID_D109, AQ_HWREV_1, AQ_HWREV_2, AQ_HWREV_ANY,
    AQ_HW_IRQ_INTX, AQ_HW_IRQ_MSI, AQ_HW_IRQ_MSIX, AQ_HW_MEDIA_TYPE_FIBRE, AQ_HW_MEDIA_TYPE_TP,
    AQ_HW_PTP_IRQS, AQ_HW_SERVICE_IRQS, AQ_NIC_QUIRK_BAD_PTP, AQ_NIC_RATE_100M, AQ_NIC_RATE_10G,
    AQ_NIC_RATE_10M, AQ_NIC_RATE_1G, AQ_NIC_RATE_2G5, AQ_NIC_RATE_5G, IFF_UNICAST_FLT,
    PCI_VENDOR_ID_AQUANTIA,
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

/// `pdev->irq` when INTx is in use. Built in it is the shared descriptor
/// Linux requests with `IRQF_SHARED` (`narf_interrupts::shared_intx`); the
/// module build binds the kernel's exclusive oneshot line through the KABI,
/// which has no shared INTx.
#[cfg(feature = "builtin")]
type IntxLine = narf_interrupts::shared_intx::SharedLine;
#[cfg(not(feature = "builtin"))]
type IntxLine = narf_interrupts::oneshot::Line;

/// What `aq_vec_isr_legacy` reaches from hard-IRQ context on a shared INTx
/// line (`struct aq_vec_s *self`: `aq_hw` and `aq_ring_param.vec_idx`):
/// the register window, the chip's alive-check register, the vector's mask
/// bit, whether the chip is an A0 (`hw_atl_a0_hw_irq_enable` adds the error
/// interrupt) and `napi_schedule`'s flag the interrupt task consumes.
#[cfg(feature = "builtin")]
pub(crate) struct LegacyIsr {
    mmio: Arc<dyn crate::regio::RegIo + Send + Sync>,
    alive_addr: u32,
    vec_mask: u32,
    a0: bool,
    pending: core::sync::atomic::AtomicBool,
}

#[cfg(feature = "builtin")]
impl core::fmt::Debug for LegacyIsr {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LegacyIsr")
            .field("vec_mask", &self.vec_mask)
            .field("a0", &self.a0)
            .finish_non_exhaustive()
    }
}

/// `aq_vec_isr_legacy(irq, private)`, the hard half of a shared INTx line:
/// `hw_irq_read`; a pending cause masks this vector's interrupt
/// (`hw_irq_disable(1 << vec_idx)`: mask clear, status clear) and schedules
/// its NAPI (the interrupt task runs `aq_vec_isr`), `IRQ_HANDLED`; no cause
/// re-enables vector 0 (`hw_irq_enable(1U)`) and is `IRQ_NONE`, as is a
/// read error (the register window reads all ones and so does the
/// alive-check register: `aq_hw_read_reg`'s unplug test).
#[cfg(feature = "builtin")]
fn aq_vec_isr_legacy_hard(cookie: u64) -> narf_interrupts::IrqStatus {
    use crate::hw_atl::llh;
    use crate::regio::RegIo;
    use narf_interrupts::IrqStatus;
    // SAFETY: `cookie` is the `Arc<LegacyIsr>` pointer the PCI function
    // keeps until `free_irq` has removed this action and synchronized.
    let s = unsafe { &*(cookie as *const LegacyIsr) };
    let r: &dyn RegIo = &*s.mmio;
    let irq_mask = llh::itr_irq_statuslsw_get(r);
    if irq_mask == u32::MAX && r.read32(u64::from(s.alive_addr)) == u32::MAX {
        return IrqStatus::None;
    }
    if irq_mask != 0 {
        llh::itr_irq_msk_clearlsw_set(r, s.vec_mask);
        llh::itr_irq_status_clearlsw_set(r, s.vec_mask);
        s.pending.store(true, core::sync::atomic::Ordering::Release);
        IrqStatus::Handled
    } else {
        let enable = if s.a0 {
            1 | (1 << HW_ATL_A0_ERR_INT)
        } else {
            1
        };
        llh::itr_irq_msk_setlsw_set(r, enable);
        IrqStatus::None
    }
}

/// `self->pdev` plus the interrupt state `pci_alloc_irq_vectors` keeps
/// (`pdev->msix_enabled` / `pdev->msi_enabled`, `pci_irq_vector`).
pub struct AqPciDev {
    pub device: BusDevice,
    pub cap: Cap<BusDeviceCap, Write>,
    /// The MSI-X table once vectors are allocated (`pdev->msix_enabled`).
    pub msix: IrqSafeSpinLock<Option<narf_bus::MsixTable>>,
    /// The MSI capability once enabled (`pdev->msi_enabled`).
    pub msi: IrqSafeSpinLock<Option<narf_bus::msi::MsiConfig>>,
    /// IDT vector of interrupt `i` (`pci_irq_vector(pdev, i)`); one
    /// entry, the routed INTx line, when neither MSI-X nor MSI is on.
    pub vectors: IrqSafeSpinLock<Vec<u8>>,
    /// `request_irq` / `free_irq` generation per interrupt index: a
    /// handler task exits once its index's generation moved.
    irq_gen: [AtomicU32; 32],
    /// The PCI core's PM state of the function (`pdev->current_state`,
    /// `state_saved`, `saved_config_space`, `wakeup_prepared`, …), set up
    /// as `pci_pm_init` leaves it: a PME-capable function is
    /// wakeup-capable but not enabled until `device_set_wakeup_enable`
    /// (`aq_ethtool_set_wol`). The PCI bus PM layer
    /// (`narf_power::pci_pm`) runs the driver's `aq_pm_ops` around it.
    pub pm: Arc<narf_power::pci_pm::PciDevPm>,
    /// The device's DMA facts (`pdev->dev.dma_mask`,
    /// `coherent_dma_mask`, coherence) as `aq_pci_func_init` set them.
    pub dma: narf_io::DmaDevice,
    /// The INTx line (aarch64 GIC SPI, x86_64 IOAPIC GSI): built in, the
    /// shared descriptor (`pdev->irq`); in the module build a oneshot line
    /// masked by its hard half until the handler task has run.
    pub intx_line: IrqSafeSpinLock<Option<Arc<IntxLine>>>,
    /// The `aq_vec_isr_legacy` action requested on the shared INTx line.
    #[cfg(feature = "builtin")]
    intx_isr: IrqSafeSpinLock<Option<Arc<LegacyIsr>>>,
}

impl AqPciDev {
    /// The INTx line, to use with nothing locked.
    fn intx_line(&self) -> Option<Arc<IntxLine>> {
        self.intx_line.lock().clone()
    }

    /// A PCI function with no interrupt allocated yet. Runs the PCI
    /// core's `pci_pm_init` wake setup (`PciDevPm::new`).
    pub fn new(device: BusDevice, cap: Cap<BusDeviceCap, Write>, dma: narf_io::DmaDevice) -> Self {
        Self {
            device,
            cap,
            msix: IrqSafeSpinLock::new(None),
            msi: IrqSafeSpinLock::new(None),
            vectors: IrqSafeSpinLock::new(Vec::new()),
            irq_gen: [const { AtomicU32::new(0) }; 32],
            pm: narf_power::pci_pm::PciDevPm::new(cap, device),
            dma,
            intx_line: IrqSafeSpinLock::new(None),
            #[cfg(feature = "builtin")]
            intx_isr: IrqSafeSpinLock::new(None),
        }
    }

    /// [`Self::new`] over an existing PCI PM state (fixtures drive the
    /// bus layer through a `narf_power::pci_pm::PciSleepIo` model).
    pub fn with_pm(
        device: BusDevice,
        cap: Cap<BusDeviceCap, Write>,
        pm: Arc<narf_power::pci_pm::PciDevPm>,
    ) -> Self {
        Self {
            device,
            cap,
            msix: IrqSafeSpinLock::new(None),
            msi: IrqSafeSpinLock::new(None),
            vectors: IrqSafeSpinLock::new(Vec::new()),
            irq_gen: [const { AtomicU32::new(0) }; 32],
            pm,
            dma: narf_io::DmaDevice::coherent(),
            intx_line: IrqSafeSpinLock::new(None),
            #[cfg(feature = "builtin")]
            intx_isr: IrqSafeSpinLock::new(None),
        }
    }

    /// `pdev->msix_enabled`.
    pub fn msix_enabled(&self) -> bool {
        self.msix.lock().is_some()
    }

    /// `pdev->msi_enabled`.
    pub fn msi_enabled(&self) -> bool {
        self.msi.lock().is_some()
    }

    /// `pci_irq_vector(pdev, nr)`: the IDT vector of interrupt `nr`
    /// (INTx has only `nr == 0`).
    pub fn pci_irq_vector(&self, nr: u32) -> Option<u8> {
        self.vectors.lock().get(nr as usize).copied()
    }
}

impl core::fmt::Debug for AqPciDev {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AqPciDev")
            .field("device", &self.device)
            .field("msix", &self.msix_enabled())
            .field("msi", &self.msi_enabled())
            .field("vectors", &*self.vectors.lock())
            .finish_non_exhaustive()
    }
}

/// `aq_pci_func_get_irq_type`: MSI-X when enabled, MSI, else INTx. A
/// fixture NIC with no PCI function keeps the single-vector MSI-X
/// programming the chip had before vectors were allocated at probe.
pub fn aq_pci_func_get_irq_type(nic: &AqNic) -> u32 {
    let Some(p) = nic.pdev.as_ref() else {
        return AQ_HW_IRQ_MSIX;
    };
    if p.msix_enabled() {
        return AQ_HW_IRQ_MSIX;
    }
    if p.msi_enabled() {
        return AQ_HW_IRQ_MSI;
    }
    AQ_HW_IRQ_INTX
}

/// Whether any interrupt line is wired for the datapath. Without one
/// (no MSI-X / MSI and no routable INTx) NARF runs the Linux polling
/// mode (`cfg->is_polling`) where Linux would have failed the probe.
pub fn irq_vectors_wired(nic: &AqNic) -> bool {
    nic.pdev
        .as_ref()
        .is_some_and(|p| !p.vectors.lock().is_empty())
}

/// `pci_device_is_present`: the vendor id still reads back. A
/// fixture-built NIC has no config space; its register window's unplug
/// detection (`AQ_HW_FLAG_ERR_UNPLUG`, set by an all-ones read) stands
/// in for the vendor-id read. Never called under the NIC lock.
pub fn pci_device_is_present(nic: &AqNic) -> bool {
    match nic.pdev.as_ref() {
        Some(p) => narf_bus::pci::read_config32(&p.cap, &p.device, 0)
            .map(|v| v != u32::MAX)
            .unwrap_or(false),
        None => !nic.lock().hw.flags_test(crate::hw::AQ_HW_FLAG_ERR_UNPLUG),
    }
}

// ── pci_alloc_irq_vectors ───────────────────────────────────────────

/// `pci_enable_msix_range(pdev, min_vecs, max_vecs)`: as many MSI-X
/// entries as the table and the vector allocator give, up to
/// `max_vecs`, each placed by the interrupt core
/// (`pci_alloc_irq_vectors(.., PCI_IRQ_ALL_TYPES)` asks for no affinity;
/// atlantic only sets an affinity *hint* on them,
/// [`aq_pci_func_alloc_irq`]), then the global enable. `None` below
/// `min_vecs`.
fn pci_enable_msix_range(p: &AqPciDev, min_vecs: u32, max_vecs: u32) -> Option<u32> {
    let mut table = narf_bus::enable_msix(&p.cap, &p.device).ok()?;
    let nvec = core::cmp::min(max_vecs, u32::from(table.size()));
    if nvec < min_vecs {
        return None;
    }
    let mut vecs: Vec<u8> = Vec::new();
    for i in 0..nvec {
        if table.alloc_vector().is_none() {
            break;
        }
        let Ok(v) = narf_interrupts::vector::alloc() else {
            break;
        };
        // SAFETY: the probe owns the function's MSI-X table.
        if unsafe { table.activate_vector(i as u16, v, None) }.is_err() {
            let _ = narf_interrupts::vector::free(v);
            break;
        }
        vecs.push(v);
    }
    let release = |vecs: &[u8]| {
        for &v in vecs {
            let _ = narf_interrupts::vector::free(v);
        }
    };
    if (vecs.len() as u32) < min_vecs {
        release(&vecs);
        return None;
    }
    // SAFETY: as above.
    if unsafe { table.enable() }.is_err() {
        release(&vecs);
        return None;
    }
    let n = vecs.len() as u32;
    *p.vectors.lock() = vecs;
    *p.msix.lock() = Some(table);
    Some(n)
}

/// `pci_enable_msi_range(pdev, min_vecs, max_vecs)`: the largest power
/// of two the MSI capability offers up to `max_vecs`, as one aligned
/// block of vectors (multi-message MSI substitutes the index into the
/// low message-data bits), placed by the interrupt core with no affinity.
fn pci_enable_msi_range(p: &AqPciDev, min_vecs: u32, max_vecs: u32) -> Option<u32> {
    let probe = narf_bus::msi::enable_msi(&p.cap, &p.device, 1).ok()?;
    let nvec = core::cmp::min(max_vecs, u32::from(probe.vectors_supported()));
    if nvec < min_vecs {
        return None;
    }
    let mut cfg = narf_bus::msi::enable_msi(&p.cap, &p.device, nvec as u16).ok()?;
    let n = cfg.vectors_enabled() as u8;
    let base = narf_interrupts::vector::alloc_block_aligned(n, n).ok()?;
    let release = || {
        for v in base..base + n {
            let _ = narf_interrupts::vector::free(v);
        }
    };
    // SAFETY: the probe owns the function's configuration space.
    if unsafe { narf_bus::msi::activate_msi(&mut cfg, base, None) }.is_err() {
        release();
        return None;
    }
    // SAFETY: as above.
    if unsafe { narf_bus::msi::enable(&cfg) }.is_err() {
        release();
        return None;
    }
    *p.vectors.lock() = (base..base + n).collect();
    *p.msi.lock() = Some(cfg);
    Some(u32::from(n))
}

/// The legacy INTx line on x86_64 (`pdev->irq`, Linux
/// `acpi_pci_irq_enable`): the interrupt pin through the `_PRT` of the
/// function's bus, swizzled up through each bridge without an entry
/// (`acpi_pci_irq_lookup`), to a fixed GSI or a link device's IRQ (the
/// current one, or one `_SRS` set from `_PRS`). Built in, the GSI's shared
/// descriptor (`narf_interrupts::shared_intx`, the firmware's trigger and
/// polarity; another function on the same pin shares it, as `request_irq(..,
/// IRQF_SHARED)` does), its route masked until `aq_vec_isr_legacy` is
/// requested. The module build binds the kernel's oneshot level line
/// instead (an edge route stays unrouted there). No `_PRT` entry, or a GSI
/// owned without sharing, leaves INTx unrouted.
#[cfg(target_arch = "x86_64")]
fn pci_intx_vector(p: &AqPciDev) -> Option<u8> {
    let pin = narf_bus::pci::read_intx_pin(&p.cap, &p.device).ok()?;
    if pin == 0 || pin > 4 {
        return None;
    }
    let irq = narf_power::pci_acpi::acpi_pci_irq_lookup(&p.cap, p.device, pin)?;
    #[cfg(feature = "builtin")]
    // SAFETY: the MADT / IOAPICs are set up before PCI probe, and the
    // function's INTx routes to `irq.gsi`.
    let line = unsafe {
        narf_interrupts::shared_intx::SharedLine::get_gsi(
            irq.gsi,
            narf_interrupts::shared_intx::Trigger {
                level: irq.level,
                active_low: irq.active_low,
            },
        )
    }
    .ok()?;
    #[cfg(not(feature = "builtin"))]
    let line = {
        if !irq.level {
            return None;
        }
        // SAFETY: the MADT / IOAPICs are set up before PCI probe, and the
        // probe exclusively owns the function whose INTx routes to `irq.gsi`.
        unsafe {
            narf_interrupts::oneshot::Line::bind_exclusive_polarity(
                irq.gsi,
                irq.active_low,
                "aqc1xx",
                Arc::new(|| {}),
            )
        }
        .ok()?
    };
    let v = line.vector();
    *p.intx_line.lock() = Some(Arc::new(line));
    Some(v)
}

/// The legacy INTx route on aarch64 (Linux `of_irq_parse_and_map_pci`):
/// the interrupt pin swizzled up to the root bus
/// (`pci_swizzle_interrupt_pin` at every bridge without a Devicetree
/// node), then `of_irq_parse_pci` from the host bridge through every
/// `interrupt-map` nexus to the interrupt controller
/// (`narf_interrupts::of_irq::pci_intx`), which must be the GIC: the SPI
/// and whether it is level. A non-GIC controller, a non-SPI specifier, or
/// no Devicetree leaves INTx unrouted.
#[cfg(target_arch = "aarch64")]
fn pci_intx_spi(p: &AqPciDev) -> Option<(u32, bool)> {
    const MAX_DTB_SIZE: usize = 2 * 1024 * 1024;
    let mut pin = narf_bus::pci::read_intx_pin(&p.cap, &p.device).ok()?;
    if pin == 0 || pin > 4 {
        return None;
    }
    let mut dev = p.device;
    while let Some(bridge) = narf_bus::pci::upstream_bridge(&dev) {
        let narf_bus::BusKind::Pcie { addr, .. } = dev.kind else {
            return None;
        };
        pin = ((pin - 1 + addr.device) % 4) + 1;
        dev = bridge;
    }
    let narf_bus::BusKind::Pcie { addr, .. } = dev.kind else {
        return None;
    };
    let dtb = narf_bus::boot_dtb()?;
    // SAFETY: the boot path reserved the firmware DTB in RAM covered by
    // the kernel direct map; `discover` bounds every slice by the blob's
    // own `totalsize` (capped here).
    let blob = unsafe { narf_firmware_fdt::discover(dtb.raw() as usize, MAX_DTB_SIZE) }?;
    let devfn = (addr.device << 3) | addr.function;
    let irq = narf_interrupts::of_irq::pci_intx(blob, addr.segment, addr.bus, devfn, pin)?;
    if !narf_interrupts::of_irq::is_gic(blob, irq.controller) {
        return None;
    }
    narf_interrupts::of_irq::gic_spi(&irq)
}

/// The legacy INTx line on aarch64: the SPI of [`pci_intx_spi`], built in
/// as its shared descriptor (`narf_interrupts::shared_intx`, level or edge
/// as the specifier says, masked until `aq_vec_isr_legacy` is requested), in
/// the module build as the kernel's masked oneshot line, whose hard half
/// masks the SPI until the handler task has run.
#[cfg(target_arch = "aarch64")]
fn pci_intx_vector(p: &AqPciDev) -> Option<u8> {
    let (intid, level) = pci_intx_spi(p)?;
    #[cfg(feature = "builtin")]
    // SAFETY: the GIC is initialised before PCI probe, and the function's
    // INTx resolves to `intid`.
    let line = unsafe {
        narf_interrupts::shared_intx::SharedLine::get_spi(
            intid,
            narf_interrupts::shared_intx::Trigger {
                level,
                active_low: false,
            },
        )
    }
    .ok()?;
    #[cfg(not(feature = "builtin"))]
    // SAFETY: the GIC is initialised before PCI probe, and the probe
    // exclusively owns the function whose INTx resolves to `intid`.
    let line = unsafe {
        narf_interrupts::oneshot::Line::bind_spi_trigger(intid, level, "aqc1xx", Arc::new(|| {}))
    }
    .ok()?;
    let v = line.vector();
    *p.intx_line.lock() = Some(Arc::new(line));
    Some(v)
}

/// The legacy INTx line: no INTx router on this architecture.
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn pci_intx_vector(_p: &AqPciDev) -> Option<u8> {
    None
}

/// Re-enable a masked oneshot INTx line once its handler ran (module
/// build). A shared line is never masked by its handlers.
#[cfg(not(feature = "builtin"))]
fn intx_unmask(p: &AqPciDev, vector: u8) {
    if let Some(line) = p.intx_line() {
        if line.vector() == vector {
            line.unmask();
        }
    }
}
#[cfg(feature = "builtin")]
fn intx_unmask(_p: &AqPciDev, _vector: u8) {}

/// `request_irq(pdev->irq, aq_vec_isr_legacy, IRQF_SHARED, name, aq_vec)`
/// for ring vector `idx` on the shared INTx line.
#[cfg(feature = "builtin")]
fn request_irq_legacy(nic: &AqNic, p: &AqPciDev, idx: u32) -> AqResult {
    let isr = {
        let g = nic.lock();
        let vec_idx = g
            .aq_vec
            .get(idx as usize)
            .map(|v| v.aq_ring_param.vec_idx)
            .ok_or(NicError::Invalid)?;
        Arc::new(LegacyIsr {
            mmio: g.hw.mmio_handle(),
            alive_addr: g.hw.caps().hw_alive_check_addr,
            vec_mask: 1u32.checked_shl(vec_idx).unwrap_or(0),
            a0: g.aq_hw_ops.is_a0(),
            pending: core::sync::atomic::AtomicBool::new(false),
        })
    };
    let Some(line) = p.intx_line() else {
        return Err(NicError::Invalid);
    };
    line.request_irq(narf_interrupts::IrqAction {
        name: "aqc1xx",
        cookie: Arc::as_ptr(&isr) as u64,
        handler: aq_vec_isr_legacy_hard,
        domain: narf_lib::id::DomainId::DRIVER_0,
    })
    .map_err(|_| NicError::Busy)?;
    *p.intx_isr.lock() = Some(isr);
    Ok(())
}

/// `free_irq(pdev->irq, aq_vec)` of the shared INTx action, if any.
#[cfg(feature = "builtin")]
fn free_irq_legacy(p: &AqPciDev) {
    let Some(isr) = p.intx_isr.lock().take() else {
        return;
    };
    // This waits for a handler that runs on another CPU.
    if let Some(line) = p.intx_line() {
        let _ = line.free_irq("aqc1xx", Arc::as_ptr(&isr) as u64);
    }
    drop(isr);
}

/// Whether the shared INTx hard half scheduled this vector's NAPI since
/// the task last ran (`napi_schedule` in `aq_vec_isr_legacy`).
#[cfg(feature = "builtin")]
fn legacy_scheduled(p: &AqPciDev) -> Option<bool> {
    p.intx_isr
        .lock()
        .as_ref()
        .map(|isr| isr.pending.swap(false, Ordering::AcqRel))
}

/// `pci_alloc_irq_vectors(pdev, min_vecs, max_vecs, PCI_IRQ_ALL_TYPES)`:
/// MSI-X, else MSI, else the INTx line (`pci_intx(dev, 1)`, one vector,
/// only when `min_vecs == 1`). `-ENOSPC` when none comes up.
pub fn pci_alloc_irq_vectors(p: &AqPciDev, min_vecs: u32, max_vecs: u32) -> AqResult<u32> {
    if let Some(n) = pci_enable_msix_range(p, min_vecs, max_vecs) {
        return Ok(n);
    }
    if let Some(n) = pci_enable_msi_range(p, min_vecs, max_vecs) {
        return Ok(n);
    }
    if min_vecs == 1 {
        if let Some(v) = pci_intx_vector(p) {
            // pci_intx(dev, 1): let the function assert INTx again.
            let _ =
                narf_bus::pci::clear_command(&p.cap, &p.device, narf_bus::pci::cmd::INTX_DISABLE);
            *p.vectors.lock() = alloc::vec![v];
            return Ok(1);
        }
    }
    Err(NicError::NoSpace)
}

/// `aq_pci_probe`'s vector request: the ring vectors (one per online
/// CPU, up to `AQ_CFG_VECS_DEF` and the chip's MSI-X count) plus the PTP
/// and the link-state (service) vectors.
pub fn aq_pci_probe_numvecs(caps: &AqHwCaps, online_cpus: u32) -> u32 {
    let mut numvecs = core::cmp::min(AQ_CFG_VECS_DEF, u32::from(caps.msix_irqs));
    numvecs = core::cmp::min(numvecs, online_cpus);
    // Request IRQ lines for PTP.
    numvecs += AQ_HW_PTP_IRQS;
    numvecs += AQ_HW_SERVICE_IRQS;
    numvecs
}

/// `aq_pci_free_irq_vectors` (`pci_free_irq_vectors`): MSI-X / MSI off,
/// INTx disabled again, every vector returned.
pub fn aq_pci_free_irq_vectors(p: &AqPciDev) {
    let t = p.msix.lock().take();
    if let Some(mut t) = t {
        // SAFETY: the driver owns the function's MSI-X table.
        unsafe { t.disable() };
    }
    let cfg = p.msi.lock().take();
    if let Some(cfg) = cfg {
        // SAFETY: the driver owns the function's configuration space.
        let _ = unsafe { narf_bus::msi::disable(&cfg) };
    }
    let _ = narf_bus::pci::set_command(&p.cap, &p.device, narf_bus::pci::cmd::INTX_DISABLE);
    for g in p.irq_gen.iter() {
        g.fetch_add(1, Ordering::AcqRel);
    }
    // An INTx line releases its own vector when it drops.
    #[cfg(feature = "builtin")]
    free_irq_legacy(p);
    let line = p.intx_line.lock().take();
    let owned = line.as_ref().map(|l| l.vector());
    let vectors = core::mem::take(&mut *p.vectors.lock());
    for v in vectors {
        if Some(v) != owned {
            let _ = narf_interrupts::vector::free(v);
        }
    }
    drop(line);
}

// ── request_irq / free_irq ──────────────────────────────────────────

/// The `irq_handler_t` + `irq_arg` pairs the driver requests.
#[derive(Copy, Clone)]
pub enum AqIrqHandler {
    /// `aq_vec_isr`, `irq_arg = self->aq_vec[idx]`.
    Vec(u32),
    /// `aq_vec_isr_legacy` (shared INTx), `irq_arg = self->aq_vec[idx]`.
    VecLegacy(u32),
    /// `aq_linkstate_threaded_isr`, `irq_arg = self`.
    LinkState,
    /// Any other NIC-level handler (lane ptp's `aq_ptp_isr`).
    Nic(fn(&TcbArc<AqNic>)),
}

impl core::fmt::Debug for AqIrqHandler {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            AqIrqHandler::Vec(i) => write!(f, "aq_vec_isr({i})"),
            AqIrqHandler::VecLegacy(i) => write!(f, "aq_vec_isr_legacy({i})"),
            AqIrqHandler::LinkState => f.write_str("aq_linkstate_threaded_isr"),
            AqIrqHandler::Nic(_) => f.write_str("nic isr"),
        }
    }
}

/// `request_irq(pci_irq_vector(pdev, nr), handler, ...)`: a task waits
/// on the vector and runs `handler` on every interrupt until
/// [`free_irq`] (NARF delivers device interrupts to tasks; the handler
/// body is Linux's, run in task context like a threaded handler, on the
/// CPU the vector is delivered to).
pub fn request_irq(nic: &TcbArc<AqNic>, nr: u32, handler: AqIrqHandler) -> AqResult {
    let Some(p) = nic.pdev.as_ref() else {
        return Err(NicError::NotSupported);
    };
    if nr >= 32 {
        return Err(NicError::Invalid);
    }
    let Some(v) = p.pci_irq_vector(nr) else {
        return Err(NicError::Invalid);
    };
    #[cfg(feature = "builtin")]
    if let AqIrqHandler::VecLegacy(idx) = handler {
        if p.intx_line.lock().is_some() {
            free_irq_legacy(p);
            request_irq_legacy(nic, p, idx)?;
        }
    }
    let gen = p.irq_gen[nr as usize].fetch_add(1, Ordering::AcqRel) + 1;
    let n = nic.clone();
    narf_interrupts::irq_thread::spawn_irq_thread(v, async move {
        aq_irq_thread(n, nr, v, gen, handler).await;
    });
    intx_unmask(p, v);
    Ok(())
}

/// `free_irq(pci_irq_vector(pdev, nr), ...)`: the handler task for `nr`
/// exits at its next wake.
pub fn free_irq(nic: &AqNic, nr: u32) {
    if let Some(p) = nic.pdev.as_ref() {
        if let Some(g) = p.irq_gen.get(nr as usize) {
            g.fetch_add(1, Ordering::AcqRel);
        }
        #[cfg(feature = "builtin")]
        if nr == 0 {
            free_irq_legacy(p);
        }
    }
}

fn irq_live(nic: &AqNic, nr: u32, gen: u32) -> bool {
    nic.pdev
        .as_ref()
        .is_some_and(|p| p.irq_gen[nr as usize].load(Ordering::Acquire) == gen)
}

/// The interrupt thread of one requested vector. The wait is bounded
/// so a freed vector's task notices its generation moved even when no
/// interrupt fires.
async fn aq_irq_thread(nic: TcbArc<AqNic>, nr: u32, v: u8, gen: u32, handler: AqIrqHandler) {
    loop {
        let fired = narf_interrupts::wait_for_irq_until(v, narf_time::Deadline::after_ms(1000))
            .await
            .is_ok();
        if !irq_live(&nic, nr, gen) {
            return;
        }
        if !fired {
            continue;
        }
        match handler {
            AqIrqHandler::Vec(i) => crate::vec::aq_vec_isr(&nic, i).await,
            AqIrqHandler::VecLegacy(i) => {
                // Built in, the shared line's hard half already ran
                // aq_vec_isr_legacy; only its napi_schedule is left.
                #[cfg(feature = "builtin")]
                let scheduled = nic.pdev.as_ref().and_then(legacy_scheduled);
                #[cfg(not(feature = "builtin"))]
                let scheduled: Option<bool> = None;
                match scheduled {
                    Some(true) => crate::vec::aq_vec_isr(&nic, i).await,
                    Some(false) => {}
                    None => crate::vec::aq_vec_isr_legacy(&nic, i).await,
                }
            }
            AqIrqHandler::LinkState => nic.aq_linkstate_threaded_isr(),
            AqIrqHandler::Nic(f) => f(&nic),
        }
        if let Some(p) = nic.pdev.as_ref() {
            intx_unmask(p, v);
        }
    }
}

/// `aq_pci_func_alloc_irq(self, i, name, irq_handler, irq_arg,
/// affinity_mask)`: MSI-X / MSI vectors get `irq_handler`, a shared
/// INTx line `aq_vec_isr_legacy`; on success the vector's bit joins
/// `msix_entry_mask` and, under MSI-X, `affinity_mask` becomes the
/// vector's affinity hint (`irq_update_affinity_hint`; the vector stays
/// where the interrupt core placed it, as a hint does not move it).
pub fn aq_pci_func_alloc_irq(
    nic: &TcbArc<AqNic>,
    i: u32,
    _name: &str,
    irq_handler: AqIrqHandler,
    affinity_mask: Option<narf_lib::cpumask::CpuMask>,
) -> AqResult {
    let Some(p) = nic.pdev.as_ref() else {
        return Err(NicError::NotSupported);
    };
    let handler = match irq_handler {
        AqIrqHandler::Vec(idx) if !(p.msix_enabled() || p.msi_enabled()) => {
            AqIrqHandler::VecLegacy(idx)
        }
        h => h,
    };
    request_irq(nic, i, handler)?;
    nic.lock().msix_entry_mask |= 1 << i;
    if p.msix_enabled() {
        if let (Some(mask), Some(v)) = (affinity_mask, p.pci_irq_vector(i)) {
            let _ = narf_interrupts::affinity::irq_update_affinity_hint(v, Some(&mask));
        }
    }
    Ok(())
}

/// `aq_pci_func_free_irqs`: free every vector in `msix_entry_mask`
/// (the link vector's and the ring vectors'; anything else is left to
/// its owner), highest first, clearing an MSI-X vector's affinity hint
/// first (`irq_update_affinity_hint(irq, NULL)`).
pub fn aq_pci_func_free_irqs(nic: &AqNic, inner: &mut AqNicInner) {
    let link_irq_vec = inner.hw.cfg.link_irq_vec;
    for i in (0..32u32).rev() {
        if inner.msix_entry_mask & (1 << i) == 0 {
            continue;
        }
        if !((link_irq_vec != 0 && i == link_irq_vec) || i < crate::hw::AQ_CFG_VECS_MAX) {
            continue;
        }
        if let Some(p) = nic.pdev.as_ref() {
            if p.msix_enabled() {
                if let Some(v) = p.pci_irq_vector(i) {
                    let _ = narf_interrupts::affinity::irq_update_affinity_hint(v, None);
                }
            }
        }
        free_irq(nic, i);
        inner.msix_entry_mask &= !(1 << i);
    }
}

/// The minimum BAR0 size a family can be probed on: Atl2's firmware
/// shared buffers end at 0x13800 and its ART records start at 0x14000;
/// Atl's queue/filter registers stay below 0x10000. A smaller BAR0 is
/// not the register window (or firmware left it unassigned) and must
/// not be mapped as one.
pub fn aq_bar0_min_size(family: AqFamily) -> u64 {
    match family {
        AqFamily::Atl => 0x1_0000,
        AqFamily::Atl2 => 0x1_4000,
    }
}

/// Whether BAR0 as read back can be the family's register window:
/// memory (not I/O), assigned, and at least [`aq_bar0_min_size`].
pub fn aq_bar0_ok(family: AqFamily, is_io: bool, phys: u64, size: u64) -> bool {
    !is_io && phys != 0 && size >= aq_bar0_min_size(family)
}

/// BAR0, the Atlantic register window, mapped uncached. Linux maps
/// BAR0 only (`pci_iomap(pdev, 0, 0)`); the previous scan of BARs 0..3
/// could map a different BAR (e.g. the MSI-X table) as registers when
/// BAR0 was unassigned.
///
/// # Safety
/// The caller owns the function's config window and BARs.
unsafe fn aq_pci_map_mmio(
    device: &BusDevice,
    family: AqFamily,
) -> AqResult<narf_driver_runtime::MmioRegion> {
    // SAFETY: forwarded.
    let b = unsafe { narf_bus::read_bar(device, 0) }.map_err(|_| NicError::Io)?;
    if !aq_bar0_ok(
        family,
        matches!(b.kind, narf_bus::BarKind::Io),
        b.phys.as_u64(),
        b.size,
    ) {
        return Err(NicError::Io);
    }
    // SAFETY: forwarded.
    unsafe { narf_driver_runtime::map_bar(device, 0) }.map_err(|_| NicError::BarMapFailed)
}

// ── the controller table ────────────────────────────────────────────

/// Every probed function, by probe order. The index is the send-path
/// cookie; the vec never shrinks (removal marks the entry), so a live
/// controller's cookie is stable.
static CONTROLLERS: IrqSafeSpinLock<Vec<TcbArc<AqNic>>> = IrqSafeSpinLock::new(Vec::new());

/// Bound (not removed). A suspended or shut-down function is detached
/// but still bound. The NIC-side unplug bit is set by
/// `AqNic::sync_unplug` (service task / link ISR / TX path propagate
/// the `hw.flags` latch); it is read here without the NIC lock, which
/// the controller-table lock must not nest inside.
fn is_live(n: &AqNic) -> bool {
    !n.removed.load(Ordering::Acquire) && !n.flags_test(crate::hw::AQ_NIC_FLAG_ERR_UNPLUG)
}

/// The live controller with send cookie `index`.
pub fn controller(index: usize) -> Option<TcbArc<AqNic>> {
    CONTROLLERS
        .lock()
        .get(index)
        .filter(|c| is_live(c))
        .cloned()
}

/// The `i`-th controller (by probe order) of `family`, live or not.
pub fn family_entry(family: AqFamily, i: usize) -> Option<TcbArc<AqNic>> {
    CONTROLLERS
        .lock()
        .iter()
        .filter(|c| c.board.family == family)
        .nth(i)
        .cloned()
}

/// The live `i`-th controller of `family`.
pub fn family_controller(family: AqFamily, i: usize) -> Option<TcbArc<AqNic>> {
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

/// `dma_set_mask_and_coherent(&pdev->dev, DMA_BIT_MASK(64))`, a failure
/// being `aq_pci_func_init`'s `-ENOSR` (7.4 has no 32-bit fallback).
pub fn aq_pci_dma_set_mask(dma: &mut narf_io::DmaDevice) -> AqResult {
    dma.dma_set_mask_and_coherent(narf_io::dma_bit_mask(64))
        .map_err(|_| NicError::Other("-ENOSR"))
}

/// `aq_pci_func_init` (after `pci_enable_device`): the device's DMA
/// configuration (`narf_bus::dma::configure`, Linux `pci_dma_configure`
/// at bind) with the 64-bit masks, then memory decode + bus master
/// (`pci_set_master`), with INTx off so MSI-X can take over. Returns the
/// configured `DmaDevice` for `AqPciDev`.
///
/// `pci_request_regions` has no NARF counterpart: the probe's
/// `Cap<BusDeviceCap, Write>` already owns the function's BARs. The
/// descriptor rings are allocated against this device
/// (`dma_alloc_coherent(aq_nic_get_dev(aq_nic), ..)`, `AqNicCfg::dma`).
fn aq_pci_func_init(
    device: &BusDevice,
    cap: &Cap<BusDeviceCap, Write>,
) -> AqResult<narf_io::DmaDevice> {
    // `pci_enable_device`'s D0: the bus layer's driver-enable path
    // (`set_command`) does not power the function on — only its sysfs
    // enable does — so a function firmware left in D3hot would not
    // decode MMIO. Force D0 (with the PM settle delay) before decode
    // is turned on. No PM capability / already D0: nothing to do. In
    // the module build the kernel's `narf_pci_prepare_probe` has
    // already parked and powered the function, and the shim reports
    // the state as unknown.
    if let Ok(Some(state)) = narf_bus::pci::power_state(cap, device) {
        if state != narf_bus::pci::PciPowerState::D0 {
            let _ = narf_bus::pci::set_power_state(cap, device, narf_bus::pci::PciPowerState::D0);
            let ms = if state == narf_bus::pci::PciPowerState::D3Hot {
                10
            } else {
                1
            };
            let _ =
                narf_scheduler::responsive_spin_until(|| false, narf_time::Deadline::after_ms(ms));
        }
    }
    let mut dma = narf_bus::dma::configure(device).map_err(|_| NicError::Other("-ENOSR"))?;
    aq_pci_dma_set_mask(&mut dma)?;
    narf_bus::pci::set_command(
        cap,
        device,
        narf_bus::pci::cmd::MEM_SPACE
            | narf_bus::pci::cmd::BUS_MASTER
            | narf_bus::pci::cmd::INTX_DISABLE,
    )
    .map(|_| dma)
    .map_err(|_| NicError::Io)
}

/// `aq_pci_probe`: enable the function, match the board by (device,
/// revision), allocate `aq_hw_s`, map the first MEM BAR, size the IRQ
/// vectors, `aq_nic_cfg_start` + `aq_nic_ndev_init` +
/// `aq_nic_ndev_register`, `aq_drvinfo_init`. The interface registers
/// down, as in Linux: `aq_ndev_open` runs on the first admin up
/// (`netdev::AqAdminTarget`).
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
    let dma = aq_pci_func_init(&device, &cap).map_err(|_| narf_bus::ProbeError::BadDevice)?;
    // err_pci_func / err_ioremap / err_free_aq_hw_priv: pci_disable_device.
    let fail = || {
        // Undo aq_pci_func_init's decode/master/INTx-off: a failed probe
        // must not leave the function decoding memory or INTx masked.
        let _ = narf_bus::pci::clear_command(
            &cap,
            &device,
            narf_bus::pci::cmd::BUS_MASTER
                | narf_bus::pci::cmd::MEM_SPACE
                | narf_bus::pci::cmd::INTX_DISABLE,
        );
        narf_bus::ProbeError::BadDevice
    };
    let revision = narf_bus::pci::read_config32(&cap, &device, 0x08)
        .map(|v| v & 0xFF)
        .unwrap_or(0);
    let Some(board) = aq_pci_probe_get_hw_by_id(device.id.vendor, device.id.device, revision)
    else {
        return Err(fail());
    };
    // SAFETY: probe holds exclusive authority over `device` and `cap`.
    let mmio = unsafe { aq_pci_map_mmio(&device, board.family) }.map_err(|_| fail())?;
    let regs: Arc<dyn RegIo + Send + Sync> = Arc::new(AqMmio(mmio));
    let mut hw = AqHw::new(regs, board.caps);
    // aq_nic_get_dev(): the ring allocations' device.
    hw.cfg.dma = Some(dma.clone());
    let pdev = AqPciDev::new(device, cap, dma);

    let cpus = narf_lib::smp::online_count().max(1);
    let numvecs = aq_pci_probe_numvecs(board.caps, cpus);
    // Enable interrupts. NARF: when no type comes up (no MSI-X / MSI and
    // no routable INTx line) the probe continues with one notional
    // vector in the Linux polling mode instead of failing -ENOSPC.
    let irqvecs = pci_alloc_irq_vectors(&pdev, 1, numvecs).unwrap_or(1);
    let nic = allocate_nic(board, hw, pdev, irqvecs);

    aq_pci_probe_finish(nic, board, device.id.vendor, device.id.device)
}

// Keep the by-value NIC out of the probe frame alongside MSI-X setup.
#[inline(never)]
fn allocate_nic(
    board: &'static AqBoardRevision,
    hw: AqHw,
    pdev: AqPciDev,
    irqvecs: u32,
) -> TcbArc<AqNic> {
    let mut nic = TcbArc::<AqNic>::new_uninit();
    TcbArc::get_mut(&mut nic)
        .expect("new NIC is unique")
        .write(AqNic::new(board, hw, Some(pdev), irqvecs));
    // SAFETY: the unique allocation contains a complete NIC and has
    // never been shared with a device, callback or other task.
    unsafe { nic.assume_init() }
}

/// Registration half of [`aq_pci_probe`], out of line so its
/// error-cleanup and bound-driver state does not sit in the probe
/// frame (stack-frame gate: `aq_pci_probe` was 8200 bytes).
#[inline(never)]
fn aq_pci_probe_finish(
    nic: TcbArc<AqNic>,
    board: &'static AqBoardRevision,
    vendor: u16,
    device_id: u16,
) -> Result<(), narf_bus::ProbeError> {
    nic.aq_nic_cfg_start();
    nic.aq_nic_ndev_init();

    let cookie = {
        let mut g = CONTROLLERS.lock();
        g.push(nic.clone());
        g.len() - 1
    };
    nic.ndev.cookie.store(cookie, Ordering::Release);

    if nic.aq_nic_ndev_register().is_err() {
        // err_register: aq_nic_free_vectors + aq_pci_free_irq_vectors,
        // then (err_pci_func) pci_disable_device.
        nic.removed.store(true, Ordering::Release);
        nic.aq_nic_free_vectors();
        if let Some(p) = nic.pdev.as_ref() {
            aq_pci_free_irq_vectors(p);
        }
        crate::netdev::netif_device_detach(&nic);
        crate::netdev::free_netdev(&nic);
        pci_disable_device(&nic);
        if let Some(p) = nic.pdev.as_ref() {
            let _ = narf_bus::pci::clear_command(
                &p.cap,
                &p.device,
                narf_bus::pci::cmd::MEM_SPACE | narf_bus::pci::cmd::INTX_DISABLE,
            );
        }
        return Err(narf_bus::ProbeError::BadDevice);
    }
    let _ = crate::drvinfo::aq_drvinfo_init(&nic);
    // `aq_pci_driver.driver.pm = &aq_pm_ops`, behind the PCI bus PM layer.
    if let Some(p) = nic.pdev.as_ref() {
        narf_power::pci_pm::register_pci_driver_pm(
            nic.ifname(),
            p.pm.clone(),
            TcbArc::new(AqPmOps(TcbArc::downgrade(&nic))),
        );
    }

    narf_drivers::record_bound(narf_drivers::BoundDriver {
        name: alloc::string::String::from(board.name),
        kind: narf_drivers::BoundKind::Net,
        pci_vid: Some(vendor),
        pci_did: Some(device_id),
        domain: narf_drivers::BoundKind::Net.default_domain(),
    });
    Ok(())
}

/// `aq_pci_remove` for the controller with cookie `index`.
pub fn aq_pci_remove(index: usize) {
    let Some(nic) = CONTROLLERS.lock().get(index).cloned() else {
        return;
    };
    aq_pci_remove_nic(&nic);
}

/// [`aq_pci_remove`] on a controller handle: `unregister_netdev` (which
/// closes a running interface: `aq_nic_stop` + `aq_nic_deinit`, where PTP
/// is freed and — unless the device is gone — the firmware deinitialised),
/// `aq_clear_rxnfc_all_rules`, `aq_macsec_free`, `aq_nic_free_vectors`,
/// `aq_pci_free_irq_vectors`, `free_netdev`, `pci_disable_device`; NARF
/// also withdraws what probe registered (device PM). The register window
/// (`iounmap`) and `aq_hw_s` live as long as the controller-table slot,
/// which stays so other send cookies remain valid. Idempotent.
pub fn aq_pci_remove_nic(nic: &TcbArc<AqNic>) {
    if nic.removed.swap(true, Ordering::AcqRel) {
        return;
    }
    let name = nic.ifname();
    crate::netdev::unregister_netdev(nic);
    if !name.is_empty() {
        narf_power::device_pm::unregister_device_pm(name);
    }
    {
        let mut g = nic.lock();
        let _ = crate::filters::aq_clear_rxnfc_all_rules(&mut g);
        crate::macsec::aq_macsec_free(&mut g);
        g.aq_nic_free_vectors();
    }
    if let Some(p) = nic.pdev.as_ref() {
        aq_pci_free_irq_vectors(p);
    }
    crate::netdev::netif_device_detach(nic);
    crate::netdev::free_netdev(nic);
    pci_disable_device(nic);
    crate::drvinfo::aq_drvinfo_exit(nic);
}

/// The bus remove callback for every Atlantic match.
fn aq_pci_remove_hook(device: BusDevice, _cap: Cap<BusDeviceCap, Write>) {
    let nic = CONTROLLERS
        .lock()
        .iter()
        .find(|c| {
            !c.removed.load(Ordering::Acquire)
                && c.pdev
                    .as_ref()
                    .is_some_and(|p| p.device.addr == device.addr)
        })
        .cloned();
    if let Some(nic) = nic {
        aq_pci_remove_nic(&nic);
    }
}

/// `device_set_wakeup_enable(&pdev->dev, enable)` (what
/// `aq_ethtool_set_wol` returns, with `!!cfg->wol`): `-EINVAL` when the
/// function cannot wake (no PME support, so `pci_pm_init` left it
/// incapable), `-EEXIST` when wakeup is already enabled
/// (`device_wakeup_attach`). A fixture NIC without a PCI function has
/// nothing to enable.
pub fn device_set_wakeup_enable(nic: &AqNic, enable: bool) -> AqResult {
    let Some(p) = nic.pdev.as_ref() else {
        return Ok(());
    };
    narf_bus::wakeup::device_set_wakeup_enable(&p.cap, &p.device, enable).map_err(|e| match e {
        narf_bus::wakeup::WakeupError::NotCapable => NicError::Invalid,
        narf_bus::wakeup::WakeupError::Exists => NicError::Exists,
        narf_bus::wakeup::WakeupError::AuthorityRevoked => NicError::Perm,
    })
}

/// A PCI core helper's `int` as the driver's result: 0 and the positive
/// "not done" are success.
fn pci_result(ret: i32) -> AqResult {
    match ret {
        r if r >= 0 => Ok(()),
        -22 => Err(NicError::Invalid),
        -5 => Err(NicError::Io),
        r => Err(NicError::Other(if r == -19 {
            "-ENODEV"
        } else {
            "PCI PM error"
        })),
    }
}

/// `pci_wake_from_d3(pdev, enable)` (`narf_power::pci_pm`): PME armed for
/// D3cold when the function can signal it from there, else D3hot;
/// enabling needs `device_may_wakeup` (`-EINVAL`).
pub fn pci_wake_from_d3(nic: &AqNic, enable: bool) -> AqResult {
    match nic.pdev.as_ref() {
        Some(p) => pci_result(p.pm.pci_wake_from_d3(enable)),
        None => Ok(()),
    }
}

/// `pci_disable_device`: bus mastering off (`do_pci_disable_device`).
fn pci_disable_device(nic: &AqNic) {
    if let Some(p) = nic.pdev.as_ref() {
        let _ = narf_bus::pci::clear_command(&p.cap, &p.device, narf_bus::pci::cmd::BUS_MASTER);
    }
}

/// `pci_set_power_state(pdev, PCI_D3hot)` (with the 10 ms D3hot settle).
fn pci_set_power_state_d3hot(nic: &AqNic) {
    if let Some(p) = nic.pdev.as_ref() {
        let _ =
            p.pm.pci_set_power_state(narf_power::pci_pm::PciState::D3Hot);
    }
}

/// `aq_pci_shutdown`: `aq_nic_shutdown`, `pci_disable_device`, and on
/// power-off (`system_state == SYSTEM_POWER_OFF`) `pci_wake_from_d3`
/// with the configured WoL modes, then D3hot.
pub fn aq_pci_shutdown(nic: &AqNic, system_state: narf_bus::SystemState) {
    nic.aq_nic_shutdown();
    pci_disable_device(nic);
    if system_state == narf_bus::SystemState::PowerOff {
        let wol = nic.lock().hw.cfg.wol;
        let _ = pci_wake_from_d3(nic, wol != 0);
        pci_set_power_state_d3hot(nic);
    }
}

/// The bus shutdown callback for every Atlantic match: the bound
/// function's controller, live or detached.
fn aq_pci_shutdown_hook(
    device: BusDevice,
    _cap: Cap<BusDeviceCap, Write>,
    state: narf_bus::SystemState,
) {
    let nic = CONTROLLERS
        .lock()
        .iter()
        .find(|c| {
            !c.removed.load(Ordering::Acquire)
                && c.pdev
                    .as_ref()
                    .is_some_and(|p| p.device.addr == device.addr)
        })
        .cloned();
    if let Some(nic) = nic {
        aq_pci_shutdown(&nic, state);
    }
}

// ── firmware-node MAC (platform_get_ethdev_address) ─────────────────

/// `of_get_mac_address`'s property half (`of_get_mac_addr` for
/// `mac-address`, then `local-mac-address`, then the obsolete `address`):
/// the first that is exactly `ETH_ALEN` bytes of a valid unicast
/// address.
pub fn of_get_mac_address<'a, I>(props: I) -> Option<[u8; 6]>
where
    I: Iterator<Item = (&'a str, &'a [u8])> + Clone,
{
    for name in ["mac-address", "local-mac-address", "address"] {
        let Some((_, value)) = props.clone().find(|(n, _)| *n == name) else {
            continue;
        };
        if let Ok(addr) = <[u8; 6]>::try_from(value) {
            if crate::nic::is_valid_ether_addr(&addr) {
                return Some(addr);
            }
        }
    }
    None
}

/// `platform_get_ethdev_address` → `eth_platform_get_mac_address`: the
/// MAC of the function's Devicetree node (`pdev->dev.of_node`, found as
/// Linux's `pci_set_of_node` does): `of_get_mac_address`'s properties, then
/// the node's `mac-address` NVMEM cell (`of_get_mac_address_nvmem`,
/// `narf_bus::of_net`). `None` without a DTB (x86_64), a node, a usable
/// property or a readable cell; `arch_get_platform_mac_address` is NULL on
/// x86_64 / arm64.
pub fn platform_get_ethdev_address(nic: &AqNic) -> Option<[u8; 6]> {
    const MAX_DTB_SIZE: usize = 2 * 1024 * 1024;
    let p = nic.pdev.as_ref()?;
    let narf_bus::BusKind::Pcie { addr, .. } = p.device.kind else {
        return None;
    };
    let devfns = narf_bus::pci::devfn_path(&p.device)?;
    let phys = narf_bus::boot_dtb()?;
    // SAFETY: the boot path reserved the firmware DTB in RAM covered by the
    // kernel direct map; `discover` validates the header and bounds every
    // slice by the blob's own `totalsize` (capped here).
    let blob = unsafe { narf_firmware_fdt::discover(phys.raw() as usize, MAX_DTB_SIZE) }?;
    let mut mac = None;
    narf_firmware_fdt::for_pci_function(blob, addr.segment, &devfns, |_, props, _| {
        mac = of_get_mac_address(props)
            .or_else(|| narf_bus::of_net::of_get_mac_address_nvmem(blob, props).ok());
    });
    mac
}

// ── power management (aq_pm_ops) ───────────────────────────────────

/// `pci_set_power_state(pdev, PCI_D0)`: nothing when the PCI bus PM layer
/// already brought the function back (`pci_pm_resume_noirq`).
fn pci_set_power_state_d0(nic: &AqNic) {
    if let Some(p) = nic.pdev.as_ref() {
        let _ = p.pm.pci_set_power_state(narf_power::pci_pm::PciState::D0);
    }
}

/// `pci_restore_state`: the snapshot the bus layer's
/// `pci_pm_suspend_noirq` / `pci_pm_freeze_noirq` took, written back again
/// (7.4's `pci_restore_state` does not skip an already restored state).
fn pci_restore_state(nic: &AqNic) {
    if let Some(p) = nic.pdev.as_ref() {
        p.pm.pci_restore_state();
    }
}

/// How long a PM callback waits for rtnl before refusing the
/// transition (`-EBUSY`): a holder the suspend fan-out parked must not
/// hang it. Linux sleeps in `rtnl_lock` instead.
const AQ_PM_RTNL_WAIT_MS: u64 = 1000;

/// `aq_suspend_common` (rtnl held): `power_state` D3, detach, TX
/// queues stopped, a running device stopped (it stays `netif_running`,
/// so resume restarts it), `aq_nic_deinit` with the link down unless
/// WoL is configured, then `aq_nic_set_power` (the firmware's
/// `set_power(D3, dev_addr)`, which arms WoL). Always 0 in Linux; here
/// `-EBUSY` when rtnl cannot be taken.
pub fn aq_suspend_common(nic: &TcbArc<AqNic>) -> AqResult {
    let Some(_rtnl) = nic.rtnl_lock_timeout(AQ_PM_RTNL_WAIT_MS) else {
        return Err(NicError::Busy);
    };
    nic.lock().power_state = crate::hw::AQ_HW_POWER_STATE_D3;
    crate::netdev::netif_device_detach(nic);
    crate::netdev::netif_tx_stop_all_queues(nic);

    if crate::netdev::netif_running(nic) {
        let _ = nic.aq_nic_stop();
    }

    let wol = nic.lock().hw.cfg.wol;
    nic.aq_nic_deinit(wol == 0);
    nic.aq_nic_set_power();
    Ok(())
}

/// `atl_resume_common` (rtnl held): D0 + `pci_restore_state`, then a
/// running device is re-initialised and restarted (`aq_nic_init` +
/// `aq_nic_start`); on success the device is attached and its TX queues
/// started, on failure deinitialised with the link down.
pub fn atl_resume_common(nic: &TcbArc<AqNic>) -> AqResult {
    let Some(_rtnl) = nic.rtnl_lock_timeout(AQ_PM_RTNL_WAIT_MS) else {
        return Err(NicError::Busy);
    };
    pci_set_power_state_d0(nic);
    pci_restore_state(nic);

    let mut ret = Ok(());
    if crate::netdev::netif_running(nic) {
        ret = nic.aq_nic_init();
        if ret.is_ok() {
            ret = nic.aq_nic_start();
        }
    }
    if ret.is_ok() {
        crate::netdev::netif_device_attach(nic);
        crate::netdev::netif_tx_start_all_queues(nic);
    } else {
        nic.aq_nic_deinit(true);
    }
    ret
}

/// `aq_pm_freeze`.
pub fn aq_pm_freeze(nic: &TcbArc<AqNic>) -> AqResult {
    aq_suspend_common(nic)
}

/// `aq_pm_suspend_poweroff`.
pub fn aq_pm_suspend_poweroff(nic: &TcbArc<AqNic>) -> AqResult {
    aq_suspend_common(nic)
}

/// `aq_pm_thaw`.
pub fn aq_pm_thaw(nic: &TcbArc<AqNic>) -> AqResult {
    atl_resume_common(nic)
}

/// `aq_pm_resume_restore`.
pub fn aq_pm_resume_restore(nic: &TcbArc<AqNic>) -> AqResult {
    atl_resume_common(nic)
}

/// `aq_pm_ops` over `narf_power::device_pm::DevicePmOps`: `.suspend` /
/// `.poweroff` = `aq_pm_suspend_poweroff`, `.freeze` = `aq_pm_freeze`,
/// `.resume` / `.restore` = `aq_pm_resume_restore`, `.thaw` =
/// `aq_pm_thaw`.
///
/// Probe registers it behind the PCI bus PM layer
/// (`narf_power::pci_pm::register_pci_driver_pm`, Linux `pci_bus_type.pm`),
/// which does what atlantic leaves to the PCI core: `pci_save_state` and
/// `pci_prepare_to_sleep` (PME per `device_may_wakeup`, D3hot) after
/// suspend / poweroff, the save after freeze, and D0 + `pci_restore_state`
/// + `pci_pme_restore` before resume / restore / thaw.
pub struct AqPmOps(pub crate::os::narf_lib::tcb_arena::TcbWeak<AqNic>);

/// A `dev_pm_ops` callback's result.
type PmResult = Result<(), narf_power::device_pm::DevicePmError>;

impl core::fmt::Debug for AqPmOps {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AqPmOps").finish_non_exhaustive()
    }
}

impl AqPmOps {
    fn quiesce(&self, f: fn(&TcbArc<AqNic>) -> AqResult) -> PmResult {
        let Some(nic) = self.0.upgrade() else {
            return Ok(());
        };
        f(&nic).map_err(aq_pm_error)
    }

    fn wake(&self, f: fn(&TcbArc<AqNic>) -> AqResult) -> PmResult {
        let Some(nic) = self.0.upgrade() else {
            return Ok(());
        };
        f(&nic).map_err(aq_pm_error)
    }
}

/// A callback's error for the PM fan-out: `-EBUSY` aborts the
/// transition, anything else is a driver failure.
fn aq_pm_error(e: NicError) -> narf_power::device_pm::DevicePmError {
    match e {
        NicError::Busy => narf_power::device_pm::DevicePmError::Busy,
        _ => narf_power::device_pm::DevicePmError::DriverError,
    }
}

impl narf_power::device_pm::DevicePmOps for AqPmOps {
    fn suspend(&self) -> PmResult {
        self.quiesce(aq_pm_suspend_poweroff)
    }
    fn resume(&self) -> PmResult {
        self.wake(aq_pm_resume_restore)
    }
    fn freeze(&self) -> PmResult {
        self.quiesce(aq_pm_freeze)
    }
    fn thaw(&self) -> PmResult {
        self.wake(aq_pm_thaw)
    }
    fn poweroff(&self) -> PmResult {
        self.quiesce(aq_pm_suspend_poweroff)
    }
    fn restore(&self) -> PmResult {
        self.wake(aq_pm_resume_restore)
    }
}

/// `aq_pci_func_register_driver`: one match entry per `aq_pci_tbl` id
/// (optionally only one family's).
pub fn aq_pci_func_register_driver(family: Option<AqFamily>) {
    for &did in AQ_PCI_TBL.iter() {
        if family.is_some_and(|f| family_for(did) != Some(f)) {
            continue;
        }
        let name = name_for(did).unwrap_or(crate::hw::AQ_CFG_DRV_NAME);
        narf_bus::register_pci_driver(narf_bus::PciMatch {
            name,
            kind: narf_bus::MatchKind::VendorDevice {
                vendor: PCI_VENDOR_ID_AQUANTIA,
                device: did,
            },
            probe: aq_pci_probe,
        });
        // `aq_pci_driver.remove` / `.shutdown`.
        narf_bus::register_pci_remove(name, aq_pci_remove_hook);
        narf_bus::register_pci_shutdown(name, aq_pci_shutdown_hook);
    }
}
