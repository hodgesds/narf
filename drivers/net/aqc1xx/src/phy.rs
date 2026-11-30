//! PHY access over the MAC's MDIO interface — Linux `atlantic/aq_phy.c`
//! (AQC107/108/109 boards whose PHY is not firmware-only).
//!
//! Owner in wave 1: lane fw.

#![allow(dead_code)]

use crate::hw::AqHw;

/// `HW_ATL_PHY_ID_MAX`.
pub const HW_ATL_PHY_ID_MAX: u16 = 32;

/// `aq_phy_init`: scan MDIO addresses for the PHY id; `true` when
/// found (`aq_hw->phy_id` set).
// PORT(fw): aq_phy_init_phy_id + the MDIO semaphore/busy-wait accessors.
pub fn aq_phy_init(_hw: &mut AqHw) -> bool {
    false
}

/// `aq_phy_disable_ptp`: clear the PHY PTP block (the
/// `AQ_NIC_QUIRK_BAD_PTP` workaround).
// PORT(fw).
pub fn aq_phy_disable_ptp(_hw: &mut AqHw) {}

/// `aq_mdio_read_word`.
// PORT(fw).
pub fn aq_mdio_read_word(_hw: &mut AqHw, _mmd: u16, _addr: u16) -> u16 {
    0xFFFF
}

/// `aq_mdio_write_word`.
// PORT(fw).
pub fn aq_mdio_write_word(_hw: &mut AqHw, _mmd: u16, _addr: u16, _data: u16) {}
