// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! PHY access over the MAC's MDIO interface — Linux `atlantic/aq_phy.c`
//! (all of it): the MDIO busy wait and Clause-45 word access through
//! the global MDIO interface registers, the firmware-shared MDIO
//! semaphore (`aq_phy_read_reg` / `aq_phy_write_reg`), the PHY-address
//! scan (`aq_phy_init_phy_id`, `aq_phy_init`) and the PTP-block disable
//! `aq_nic_init` applies to `AQ_NIC_QUIRK_BAD_PTP` boards
//! (AQC111/AQC112).

#![allow(dead_code)]

use crate::hw::AqHw;
use crate::hw_atl::llh;
use crate::hw_atl::llh_internal::{
    FW_SM_MDIO, MDIO_ADDRESS_MSK, MDIO_ADDRESS_SHIFT, MDIO_EXECUTE_OPERATION_MSK,
    MDIO_OP_MODE_SHIFT, MDIO_PHY_ADDRESS_MSK, MDIO_PHY_ADDRESS_SHIFT, MDIO_WRITE_DATA_MSK,
    MDIO_WRITE_DATA_SHIFT,
};
use crate::hw_atl::utils::readx_poll_timeout;

/// `HW_ATL_PHY_ID_MAX`.
pub const HW_ATL_PHY_ID_MAX: u16 = 32;

/// `HW_ATL_PTP_DISABLE_MSK`.
pub const HW_ATL_PTP_DISABLE_MSK: u16 = 1 << 10;

/// `MDIO_MMD_PMAPMD` (`linux/mdio.h`).
pub const MDIO_MMD_PMAPMD: u16 = 1;
/// `MDIO_MMD_VEND1` (`linux/mdio.h`).
pub const MDIO_MMD_VEND1: u16 = 30;

/// MDIO operation codes in `MDIO_OP_MODE` (address / write / read).
const MDIO_OP_ADDRESS: u32 = 3;
const MDIO_OP_WRITE: u32 = 2;
const MDIO_OP_READ: u32 = 1;

/// `aq_mdio_busy_wait`: wait (100 ms) for the MDIO busy bit to clear.
pub fn aq_mdio_busy_wait(hw: &AqHw) -> bool {
    readx_poll_timeout(|| llh::mdio_busy_get(hw), |v| v == 0, 100_000).is_ok()
}

/// The `HW_ATL_GLB_MDIO_IFACE_2` command word for `op` on `phy_addr`.
const fn mdio_command(op: u32, phy_addr: u16) -> u32 {
    MDIO_EXECUTE_OPERATION_MSK
        | (op << MDIO_OP_MODE_SHIFT)
        | ((phy_addr as u32 & MDIO_PHY_ADDRESS_MSK) << MDIO_PHY_ADDRESS_SHIFT)
}

/// `aq_hw->phy_id << 5 | mmd` (16-bit).
fn mdio_phy_addr(hw: &AqHw, mmd: u16) -> u16 {
    (hw.phy_id << 5) | mmd
}

/// `aq_mdio_read_word`: set the address, send the address command,
/// wait, send the read command, wait, read interface 5.
pub fn aq_mdio_read_word(hw: &mut AqHw, mmd: u16, addr: u16) -> u16 {
    let phy_addr = mdio_phy_addr(hw, mmd);
    // Set Address register.
    llh::glb_mdio_iface4_set(
        hw,
        (u32::from(addr) & MDIO_ADDRESS_MSK) << MDIO_ADDRESS_SHIFT,
    );
    // Send Address command.
    llh::glb_mdio_iface2_set(hw, mdio_command(MDIO_OP_ADDRESS, phy_addr));
    aq_mdio_busy_wait(hw);
    // Send Read command.
    llh::glb_mdio_iface2_set(hw, mdio_command(MDIO_OP_READ, phy_addr));
    // Read result.
    aq_mdio_busy_wait(hw);
    llh::glb_mdio_iface5_get(hw) as u16
}

/// `aq_mdio_write_word`: set the address, send the address command,
/// wait, load the data, send the write command, wait.
pub fn aq_mdio_write_word(hw: &mut AqHw, mmd: u16, addr: u16, data: u16) {
    let phy_addr = mdio_phy_addr(hw, mmd);
    // Set Address register.
    llh::glb_mdio_iface4_set(
        hw,
        (u32::from(addr) & MDIO_ADDRESS_MSK) << MDIO_ADDRESS_SHIFT,
    );
    // Send Address command.
    llh::glb_mdio_iface2_set(hw, mdio_command(MDIO_OP_ADDRESS, phy_addr));
    aq_mdio_busy_wait(hw);
    llh::glb_mdio_iface3_set(
        hw,
        (u32::from(data) & MDIO_WRITE_DATA_MSK) << MDIO_WRITE_DATA_SHIFT,
    );
    // Send Write command.
    llh::glb_mdio_iface2_set(hw, mdio_command(MDIO_OP_WRITE, phy_addr));
    aq_mdio_busy_wait(hw);
}

/// `aq_phy_read_reg`: take the MDIO semaphore (100 ms; `0xffff` when it
/// stays busy), read, release.
pub fn aq_phy_read_reg(hw: &mut AqHw, mmd: u16, address: u16) -> u16 {
    if readx_poll_timeout(|| llh::sem_mdio_get(hw), |v| v == 1, 100_000).is_err() {
        return 0xffff;
    }
    let val = aq_mdio_read_word(hw, mmd, address);
    llh::reg_glb_cpu_sem_set(hw, 1, FW_SM_MDIO);
    val
}

/// `aq_phy_write_reg`: take the MDIO semaphore (100 ms; nothing is
/// written when it stays busy), write, release.
pub fn aq_phy_write_reg(hw: &mut AqHw, mmd: u16, address: u16, data: u16) {
    if readx_poll_timeout(|| llh::sem_mdio_get(hw), |v| v == 1, 100_000).is_err() {
        return;
    }
    aq_mdio_write_word(hw, mmd, address, data);
    llh::reg_glb_cpu_sem_set(hw, 1, FW_SM_MDIO);
}

/// `aq_phy_init_phy_id`: scan addresses 0..`HW_ATL_PHY_ID_MAX` for one
/// whose PMA device identifier 2 (1.3) reads other than `0xffff`;
/// `aq_hw->phy_id` is left at the hit (or at `HW_ATL_PHY_ID_MAX`).
pub fn aq_phy_init_phy_id(hw: &mut AqHw) -> bool {
    hw.phy_id = 0;
    while hw.phy_id < HW_ATL_PHY_ID_MAX {
        // PMA Standard Device Identifier 2: Address 1.3.
        if aq_phy_read_reg(hw, MDIO_MMD_PMAPMD, 3) != 0xffff {
            return true;
        }
        hw.phy_id += 1;
    }
    false
}

/// `aq_phy_init`: scan when no PHY address is known yet, then read the
/// 32-bit PMA device identifier (1.2 MSW, 1.3 LSW); all-ones forgets
/// the address.
pub fn aq_phy_init(hw: &mut AqHw) -> bool {
    if hw.phy_id == HW_ATL_PHY_ID_MAX && !aq_phy_init_phy_id(hw) {
        return false;
    }
    // PMA Standard Device Identifier: Address 1.2 = MSW, 1.3 = LSW.
    let mut dev_id = u32::from(aq_phy_read_reg(hw, MDIO_MMD_PMAPMD, 2));
    dev_id <<= 16;
    dev_id |= u32::from(aq_phy_read_reg(hw, MDIO_MMD_PMAPMD, 3));
    if dev_id == 0xffff_ffff {
        hw.phy_id = HW_ATL_PHY_ID_MAX;
        return false;
    }
    true
}

/// `aq_phy_disable_ptp`: clear `HW_ATL_PTP_DISABLE_MSK` in the four
/// vendor-1 PTP control registers (read-modify-write each).
pub fn aq_phy_disable_ptp(hw: &mut AqHw) {
    const PTP_REGISTERS: [u16; 4] = [0x031e, 0x031d, 0x031c, 0x031b];
    for reg in PTP_REGISTERS {
        let val = aq_phy_read_reg(hw, MDIO_MMD_VEND1, reg);
        aq_phy_write_reg(hw, MDIO_MMD_VEND1, reg, val & !HW_ATL_PTP_DISABLE_MSK);
    }
}
