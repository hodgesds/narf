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

/// `aq_phy_read_reg`: wait (10 µs polls, 100 ms) for the MDIO firmware
/// semaphore (`hw_atl_sem_mdio_get() == 1`), read the word, release the
/// semaphore. `0xffff` when the semaphore never came.
// PORT(fw): stub added by ptp (`hw_atl_b0_get_sync_ts` needs it).
pub fn aq_phy_read_reg(hw: &mut AqHw, mmd: u16, address: u16) -> u16 {
    let got = narf_scheduler::responsive_spin_until(
        || crate::hw_atl::llh::sem_mdio_get(&*hw) == 1,
        narf_time::Deadline::after_ms(100),
    );
    if !got {
        return 0xffff;
    }
    let val = aq_mdio_read_word(hw, mmd, address);
    crate::hw_atl::llh::reg_glb_cpu_sem_set(&*hw, 1, crate::hw_atl::llh_internal::FW_SM_MDIO);
    val
}

/// `aq_phy_write_reg`: [`aq_phy_read_reg`]'s semaphore protocol around
/// `aq_mdio_write_word`; nothing is written when the semaphore never
/// came.
// PORT(fw): stub added by ptp (`hw_atl_b0_extts_gpio_enable` needs it).
pub fn aq_phy_write_reg(hw: &mut AqHw, mmd: u16, address: u16, data: u16) {
    let got = narf_scheduler::responsive_spin_until(
        || crate::hw_atl::llh::sem_mdio_get(&*hw) == 1,
        narf_time::Deadline::after_ms(100),
    );
    if !got {
        return;
    }
    aq_mdio_write_word(hw, mmd, address, data);
    crate::hw_atl::llh::reg_glb_cpu_sem_set(&*hw, 1, crate::hw_atl::llh_internal::FW_SM_MDIO);
}
