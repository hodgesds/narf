// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright(c) 2024 Intel Corporation.
// Linux sources for portions of this file:
// - drivers/net/ethernet/intel/ixgbe/ixgbe_e610.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/drivers/net/ethernet/intel/ixgbe/ixgbe_e610.c
//   Original authors: Intel Corporation
// - drivers/net/ethernet/intel/ixgbe/ixgbe_type_e610.h (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/drivers/net/ethernet/intel/ixgbe/ixgbe_type_e610.h
//   Original authors: Intel Corporation
// Modified for NARF. Adapted 2026-12-29.

//! PHY of the E610 around a system sleep: the firmware owns it and takes its
//! configuration over the admin command interface (`aci.rs`).

use super::aci::{self, AciError, PhyCaps};
use super::eee::{self, aci_async_deadline, aci_sync_deadline};
use super::queues::RegBank;

/// `IXGBE_ACI_PHY_ENA_LOW_POWER`, in the caps of the PHY.
const PHY_ENA_LOW_POWER: u8 = 1 << 2;
/// `IXGBE_ACI_PHY_EN_D3COLD_LOW_POWER_AUTONEG`, in `low_power_ctrl_an`.
const PHY_EN_D3COLD_LOW_POWER_AUTONEG: u8 = 1 << 0;

// `IXGBE_PHY_TYPE_LOW_*` and `_HIGH_*` of the twisted pair.
const PHY_TYPE_LOW_100BASE_TX: u64 = 1 << 0;
const PHY_TYPE_LOW_1000BASE_T: u64 = 1 << 2;
const PHY_TYPE_LOW_2500BASE_T: u64 = 1 << 7;
const PHY_TYPE_LOW_5GBASE_T: u64 = 1 << 10;
const PHY_TYPE_LOW_10GBASE_T: u64 = 1 << 12;
const PHY_TYPE_LOW_25GBASE_T: u64 = 1 << 19;
const PHY_TYPE_HIGH_10BASE_T: u64 = 1 << 1;

fn phy_caps<B: RegBank>(bank: &mut B, report_mode: u8) -> Result<PhyCaps, AciError> {
    let mut reply = [0u8; aci::PHY_CAPS_DATA_LEN];
    let mut buf = aci::AciBuf {
        data: &mut reply,
        len: aci::PHY_CAPS_DATA_LEN,
        host_to_fw: false,
    };
    aci::aci_send_cmd(
        bank,
        &mut aci::get_phy_caps_desc(false, report_mode),
        Some(&mut buf),
        aci_sync_deadline(),
        aci_async_deadline(),
    )?;
    aci::parse_phy_caps(&reply)
}

/// `ixgbe_aci_set_phy_cfg`: firmware without EEE takes the shorter buffer.
fn set_phy_cfg<B: RegBank>(
    bank: &mut B,
    lan_id: u8,
    caps: &PhyCaps,
    caps_extra: u8,
) -> Result<(), AciError> {
    let mut list = alloc::vec![0u8; aci::ACI_MAX_BUFFER_SIZE];
    let eee = aci::find_dev_cap_eee(bank, &mut list, aci_sync_deadline(), aci_async_deadline())?;
    let mut cfg = aci::build_set_phy_cfg(caps, caps_extra, caps.eee_cap, eee);
    let mut buf = aci::AciBuf {
        data: &mut cfg,
        len: if eee {
            aci::SET_PHY_CFG_DATA_LEN
        } else {
            aci::SET_PHY_CFG_DATA_LEN_NO_EEE
        },
        host_to_fw: true,
    };
    aci::aci_send_cmd(
        bank,
        &mut aci::set_phy_cfg_desc(lan_id),
        Some(&mut buf),
        aci_sync_deadline(),
        aci_async_deadline(),
    )
}

/// `ixgbe_enter_lplu_e610`: negotiate at low power in D3cold.
fn enter_lplu<B: RegBank>(bank: &mut B, lan_id: u8) -> Result<(), AciError> {
    let mut caps = phy_caps(bank, aci::ACI_REPORT_ACTIVE_CFG)?;
    caps.low_power_ctrl_an |= PHY_EN_D3COLD_LOW_POWER_AUTONEG;
    set_phy_cfg(bank, lan_id, &caps, 0)
}

/// Whether `ixgbe_get_media_type_e610` says copper: by the type of the link,
/// or without a link by the highest type that the PHY can do.
fn is_copper<B: RegBank>(bank: &mut B, lan_id: u8) -> Result<bool, AciError> {
    let mut reply = [0u8; aci::LINK_STATUS_DATA_LEN];
    let mut buf = aci::AciBuf {
        data: &mut reply,
        len: aci::LINK_STATUS_DATA_LEN,
        host_to_fw: false,
    };
    aci::aci_send_cmd(
        bank,
        &mut aci::get_link_status_desc(false, lan_id),
        Some(&mut buf),
        aci_sync_deadline(),
        aci_async_deadline(),
    )?;
    let link = aci::parse_link_status(&reply)?;
    let (mut low, mut high) = (link.phy_type_low, link.phy_type_high);
    if link.link_info & (aci::ACI_LINK_UP | aci::ACI_MEDIA_AVAILABLE) == aci::ACI_MEDIA_AVAILABLE {
        let caps = phy_caps(bank, aci::ACI_REPORT_TOPO_CAP_MEDIA)?;
        if caps.phy_type_high != 0 {
            (low, high) = (0, 1 << caps.phy_type_high.ilog2());
        } else if caps.phy_type_low != 0 {
            (low, high) = (1 << caps.phy_type_low.ilog2(), 0);
        }
    }
    Ok(match (low, high) {
        (0, high) => high == PHY_TYPE_HIGH_10BASE_T,
        (low, 0) => matches!(
            low,
            PHY_TYPE_LOW_100BASE_TX
                | PHY_TYPE_LOW_1000BASE_T
                | PHY_TYPE_LOW_2500BASE_T
                | PHY_TYPE_LOW_5GBASE_T
                | PHY_TYPE_LOW_10GBASE_T
                | PHY_TYPE_LOW_25GBASE_T
        ),
        _ => false,
    })
}

/// `ixgbe_set_phy_power_e610`.
pub(super) fn set_phy_power<B: RegBank>(
    bank: &mut B,
    lan_id: u8,
    on: bool,
) -> Result<(), AciError> {
    let mut caps = phy_caps(bank, aci::ACI_REPORT_ACTIVE_CFG)?;
    let was = caps.caps;
    if on {
        caps.caps &= !PHY_ENA_LOW_POWER;
    } else {
        caps.caps |= PHY_ENA_LOW_POWER;
    }
    if caps.caps == was {
        return Ok(());
    }
    let link = eee::ACI_PHY_ENA_LINK | eee::ACI_PHY_ENA_AUTO_LINK_UPDT;
    set_phy_cfg(bank, lan_id, &caps, link as u8)
}

/// The PHY's part of `ixgbe_close_suspend` and `__ixgbe_shutdown`. A firmware
/// that no longer answers is asked only once.
pub(super) fn suspend_phy<B: RegBank>(
    bank: &mut B,
    lan_id: u8,
    wake: bool,
) -> Result<(), AciError> {
    let lplu = enter_lplu(bank, lan_id);
    if lplu != Err(AciError::Timeout) && !wake && is_copper(bank, lan_id)? {
        set_phy_power(bank, lan_id, false)?;
    }
    lplu
}
