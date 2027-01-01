// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright(c) 1999 - 2024 Intel Corporation.
// Linux sources are the ixgbe and MDIO files named below
// - drivers/net/ethernet/intel/ixgbe/ixgbe_phy.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/ethernet/intel/ixgbe/ixgbe_phy.c
//   Original authors: Intel Corporation
// - drivers/net/ethernet/intel/ixgbe/ixgbe_type.h (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/ethernet/intel/ixgbe/ixgbe_type.h
//   Original authors: Intel Corporation
// - drivers/net/mdio.c (GPL-2.0-only), `mdio45_probe`
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/mdio.c
//   Original authors: Solarflare Communications Inc., Ben Hutchings
// - include/uapi/linux/mdio.h (GPL-2.0 WITH Linux-syscall-note), register numbers
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/include/uapi/linux/mdio.h
//   Original authors: Solarflare Communications Inc., Ben Hutchings
// Modified for NARF. Adapted 2026-12-09.

//! Copper PHY access for the X540 (internal 10GBASE-T PHY) and the
//! 82599 T3 LOM (TN1010): clause-45 MDIO through MSCA/MSRWD under
//! the port's PHY semaphore, PHY discovery, the PHY reset
//! (`ixgbe_reset_phy_generic`) and TN1010 overtemp alarm
//! (`ixgbe_tn_check_overtemp`), and autoneg advertisement + restart
//! (`ixgbe_setup_phy_link_generic`, `ixgbe_setup_phy_link_tnx`).

use super::link::{self, Delay, LinkError, MacInfo, MacKind};
use super::queues::RegBank;

pub const REG_MSCA: u64 = 0x0425C;
pub const REG_MSRWD: u64 = 0x04260;

pub const MSCA_NP_ADDR_SHIFT: u32 = 0;
pub const MSCA_DEV_TYPE_SHIFT: u32 = 16;
pub const MSCA_PHY_ADDR_SHIFT: u32 = 21;
pub const MSCA_ADDR_CYCLE: u32 = 0x0000_0000;
pub const MSCA_WRITE: u32 = 0x0400_0000;
pub const MSCA_READ: u32 = 0x0C00_0000;
pub const MSCA_MDI_COMMAND: u32 = 0x4000_0000;
pub const MSRWD_READ_DATA_SHIFT: u32 = 16;
/// Completion polls, 10 µs apart (`IXGBE_MDIO_COMMAND_TIMEOUT`).
pub const MDIO_COMMAND_TIMEOUT: u32 = 100;
pub const MAX_PHY_ADDR: u8 = 32;

// Clause-45 MMDs and registers (include/uapi/linux/mdio.h).
pub const MMD_PMAPMD: u8 = 1;
pub const MMD_PHYXS: u8 = 4;
pub const MMD_AN: u8 = 7;
pub const MMD_VEND1: u8 = 30;
pub const MDIO_CTRL1: u16 = 0;
pub const MDIO_DEVID1: u16 = 2;
pub const MDIO_DEVID2: u16 = 3;
pub const MDIO_SPEED: u16 = 4;
pub const MDIO_DEVS1: u16 = 5;
pub const MDIO_DEVS2: u16 = 6;
pub const MDIO_STAT2: u16 = 8;
pub const MDIO_AN_ADVERTISE: u16 = 16;
pub const MDIO_AN_LPA: u16 = 19;
pub const MDIO_CTRL1_RESET: u16 = 0x8000;
pub const MDIO_AN_10GBT_CTRL: u16 = 32;
pub const MDIO_STAT2_DEVPRST: u16 = 0xC000;
pub const MDIO_STAT2_DEVPRST_VAL: u16 = 0x8000;
pub const MDIO_SPEED_10G: u16 = 0x0001;
pub const MDIO_PMA_SPEED_1000: u16 = 0x0010;
pub const MDIO_PMA_SPEED_100: u16 = 0x0020;
pub const MDIO_AN_CTRL1_RESTART: u16 = 0x0200;
pub const MDIO_AN_10GBT_CTRL_ADV10G: u16 = 0x1000;
pub const ADVERTISE_100HALF: u16 = 0x0080;
pub const ADVERTISE_100FULL: u16 = 0x0100;

// ixgbe vendor registers.
pub const MII_AUTONEG_VENDOR_PROVISION_1_REG: u16 = 0xC400;
pub const MII_1GBASE_T_ADVERTISE: u16 = 0x8000;
pub const MII_AUTONEG_XNP_TX_REG: u16 = 0x17;
pub const MII_1GBASE_T_ADVERTISE_XNP_TX: u16 = 0x4000;
pub const MDIO_PHY_SET_LOW_POWER_MODE: u16 = 0x0800;
/// TN1010 LASI status (PMA/PMD) and its temperature alarm.
pub const TN_LASI_STATUS_REG: u16 = 0x9005;
pub const TN_LASI_STATUS_TEMP_ALARM: u16 = 0x0008;
/// PHY reset polls, 100 ms apart (some PHYs take up to 3 s).
pub const PHY_RESET_POLLS: u32 = 30;

pub const X540_PHY_ID: u32 = 0x0154_0200;
pub const TN1010_PHY_ID: u32 = 0x00A1_9410;
pub const PHY_REVISION_MASK: u32 = 0xFFFF_FFF0;

/// PHY family, by ID (`ixgbe_get_phy_type_from_id`, the cases here).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PhyKind {
    /// X540 internal PHY (`ixgbe_phy_aq`).
    X540,
    /// TN1010 (`ixgbe_phy_tn`).
    Tn,
    /// Any other clause-45 copper PHY (`ixgbe_phy_cu_unknown`).
    Generic,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PhyInfo {
    pub addr: u8,
    pub id: u32,
    pub kind: PhyKind,
}

fn wait_mdi<B: RegBank, D: Delay>(bank: &mut B, d: &mut D) -> Result<(), LinkError> {
    for _ in 0..MDIO_COMMAND_TIMEOUT {
        d.udelay(10);
        if bank.read32(REG_MSCA) & MSCA_MDI_COMMAND == 0 {
            return Ok(());
        }
    }
    Err(LinkError::Mdio)
}

fn command(addr: u8, devad: u8, reg: u16, op: u32) -> u32 {
    (u32::from(reg) << MSCA_NP_ADDR_SHIFT)
        | (u32::from(devad) << MSCA_DEV_TYPE_SHIFT)
        | (u32::from(addr) << MSCA_PHY_ADDR_SHIFT)
        | op
        | MSCA_MDI_COMMAND
}

/// Linux `ixgbe_read_phy_reg_mdi`: address cycle, then read.
pub fn read_mdi<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    addr: u8,
    devad: u8,
    reg: u16,
) -> Result<u16, LinkError> {
    bank.write32(REG_MSCA, command(addr, devad, reg, MSCA_ADDR_CYCLE));
    wait_mdi(bank, d)?;
    bank.write32(REG_MSCA, command(addr, devad, reg, MSCA_READ));
    wait_mdi(bank, d)?;
    Ok((bank.read32(REG_MSRWD) >> MSRWD_READ_DATA_SHIFT) as u16)
}

/// Linux `ixgbe_write_phy_reg_mdi`: data, address cycle, write.
pub fn write_mdi<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    addr: u8,
    devad: u8,
    reg: u16,
    data: u16,
) -> Result<(), LinkError> {
    bank.write32(REG_MSRWD, u32::from(data));
    bank.write32(REG_MSCA, command(addr, devad, reg, MSCA_ADDR_CYCLE));
    wait_mdi(bank, d)?;
    bank.write32(REG_MSCA, command(addr, devad, reg, MSCA_WRITE));
    wait_mdi(bank, d)
}

/// Linux `ixgbe_read_phy_reg_generic`: one read under the PHY
/// semaphore (firmware shares MDIO).
pub fn read_reg<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    info: &MacInfo,
    addr: u8,
    devad: u8,
    reg: u16,
) -> Result<u16, LinkError> {
    let sem = info.phy_semaphore();
    link::acquire_swfw(bank, d, info.kind, sem)?;
    let r = read_mdi(bank, d, addr, devad, reg);
    link::release_swfw(bank, d, info.kind, sem);
    r
}

/// Linux `ixgbe_write_phy_reg_generic`.
pub fn write_reg<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    info: &MacInfo,
    addr: u8,
    devad: u8,
    reg: u16,
    data: u16,
) -> Result<(), LinkError> {
    let sem = info.phy_semaphore();
    link::acquire_swfw(bank, d, info.kind, sem)?;
    let r = write_mdi(bank, d, addr, devad, reg, data);
    link::release_swfw(bank, d, info.kind, sem);
    r
}

/// Linux `mdio45_probe`: some MMD in 1..=5 reports "device present"
/// in STAT2 and answers DEVS1/DEVS2.
fn mdio45_probe<B: RegBank, D: Delay>(bank: &mut B, d: &mut D, info: &MacInfo, addr: u8) -> bool {
    for mmd in 1..=5u8 {
        let Ok(stat2) = read_reg(bank, d, info, addr, mmd, MDIO_STAT2) else {
            continue;
        };
        if stat2 & MDIO_STAT2_DEVPRST != MDIO_STAT2_DEVPRST_VAL {
            continue;
        }
        if read_reg(bank, d, info, addr, mmd, MDIO_DEVS1).is_ok()
            && read_reg(bank, d, info, addr, mmd, MDIO_DEVS2).is_ok()
        {
            return true;
        }
    }
    false
}

/// Linux `ixgbe_identify_phy_generic`: scan the 32 MDIO addresses
/// for a clause-45 PHY and read its ID.
pub fn identify<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    info: &MacInfo,
) -> Result<PhyInfo, LinkError> {
    for addr in 0..MAX_PHY_ADDR {
        if !mdio45_probe(bank, d, info, addr) {
            continue;
        }
        let Ok(hi) = read_reg(bank, d, info, addr, MMD_PMAPMD, MDIO_DEVID1) else {
            continue;
        };
        let Ok(lo) = read_reg(bank, d, info, addr, MMD_PMAPMD, MDIO_DEVID2) else {
            continue;
        };
        let id = ((u32::from(hi) << 16) | u32::from(lo)) & PHY_REVISION_MASK;
        let kind = match id {
            X540_PHY_ID => PhyKind::X540,
            TN1010_PHY_ID => PhyKind::Tn,
            _ => PhyKind::Generic,
        };
        return Ok(PhyInfo { addr, id, kind });
    }
    Err(LinkError::NoPhy)
}

/// Linux `ixgbe_tn_check_overtemp`: the T3 LOM's TN1010 latched its
/// temperature alarm. False on every other part, or when the PHY
/// does not answer.
pub fn tn_check_overtemp<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    info: &MacInfo,
    phy: &PhyInfo,
) -> bool {
    if info.did != super::IXGBE_DEV_82599_T3_LOM {
        return false;
    }
    match read_reg(bank, d, info, phy.addr, MMD_PMAPMD, TN_LASI_STATUS_REG) {
        Ok(v) => v & TN_LASI_STATUS_TEMP_ALARM != 0,
        Err(_) => false,
    }
}

/// Linux `ixgbe_reset_phy_generic`: soft-reset the PHY_XS and wait
/// for the bit to self-clear. Skipped when the PHY shut itself down
/// for overtemp (unless `reset_if_overtemp`) or manageability vetoes
/// resets.
pub async fn reset<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    info: &MacInfo,
    phy: &PhyInfo,
    reset_if_overtemp: bool,
) -> Result<(), LinkError> {
    if !reset_if_overtemp && tn_check_overtemp(bank, d, info, phy) {
        return Ok(());
    }
    if link::check_reset_blocked(bank) {
        return Ok(());
    }
    write_reg(
        bank,
        d,
        info,
        phy.addr,
        MMD_PHYXS,
        MDIO_CTRL1,
        MDIO_CTRL1_RESET,
    )?;
    let mut ctrl = MDIO_CTRL1_RESET;
    for _ in 0..PHY_RESET_POLLS {
        d.msleep(100).await;
        ctrl = read_reg(bank, d, info, phy.addr, MMD_PHYXS, MDIO_CTRL1)?;
        if ctrl & MDIO_CTRL1_RESET == 0 {
            d.udelay(2);
            break;
        }
    }
    if ctrl & MDIO_CTRL1_RESET != 0 {
        return Err(LinkError::PhyReset);
    }
    Ok(())
}

/// Linux `ixgbe_get_copper_speeds_supported` (82599 / X540: no
/// 2.5G/5G, 100M kept).
pub fn speeds_supported<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    info: &MacInfo,
    phy: &PhyInfo,
) -> Result<u32, LinkError> {
    let ability = read_reg(bank, d, info, phy.addr, MMD_PMAPMD, MDIO_SPEED)?;
    let mut speeds = 0;
    if ability & MDIO_SPEED_10G != 0 {
        speeds |= link::SPEED_10GB_FULL;
    }
    if ability & MDIO_PMA_SPEED_1000 != 0 {
        speeds |= link::SPEED_1GB_FULL;
    }
    if ability & MDIO_PMA_SPEED_100 != 0 {
        speeds |= link::SPEED_100_FULL;
    }
    Ok(speeds)
}

/// Linux `ixgbe_set_copper_phy_power`: VEND1 CTRL1 low-power bit.
pub fn set_power<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    info: &MacInfo,
    phy: &PhyInfo,
    on: bool,
) -> Result<(), LinkError> {
    if !on && (link::mng_present(bank) || link::check_reset_blocked(bank)) {
        return Ok(());
    }
    let mut reg = read_reg(bank, d, info, phy.addr, MMD_VEND1, MDIO_CTRL1)?;
    if on {
        reg &= !MDIO_PHY_SET_LOW_POWER_MODE;
    } else {
        reg |= MDIO_PHY_SET_LOW_POWER_MODE;
    }
    write_reg(bank, d, info, phy.addr, MMD_VEND1, MDIO_CTRL1, reg)
}

/// Linux `hw->phy.ops.set_phy_power`, which only the copper X540 and X550 have
/// here. `known` keeps the PHY that the search finds.
pub fn set_port_power<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    info: &MacInfo,
    known: &mut Option<PhyInfo>,
    on: bool,
) -> Result<(), LinkError> {
    if info.kind != MacKind::X540 && info.did != super::IXGBE_DEV_X550 {
        return Ok(());
    }
    let phy = match *known {
        Some(phy) => phy,
        None => *known.insert(identify(bank, d, info)?),
    };
    set_power(bank, d, info, &phy, on)
}

/// The PHY's part of `ixgbe_up_complete` on the X550, whose link no link
/// service sets up: power, and a new negotiation of what the PHY advertises.
pub fn restart_x550<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    info: &MacInfo,
    known: &mut Option<PhyInfo>,
) -> Result<(), LinkError> {
    if info.did != super::IXGBE_DEV_X550 {
        return Ok(());
    }
    set_port_power(bank, d, info, known, true)?;
    match known {
        Some(phy) => restart_autoneg(bank, d, info, phy),
        None => Ok(()),
    }
}

/// Read-modify-write one advertisement register: clear `mask`, then
/// set `value` (a subset of `mask`).
fn update_adv<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    info: &MacInfo,
    phy: &PhyInfo,
    reg: u16,
    mask: u16,
    value: u16,
) -> Result<(), LinkError> {
    let v = read_reg(bank, d, info, phy.addr, MMD_AN, reg)?;
    write_reg(bank, d, info, phy.addr, MMD_AN, reg, (v & !mask) | value)
}

/// Advertise `advertised` (already limited to the PHY's speeds) and
/// restart autoneg: `ixgbe_setup_phy_link_generic`, or
/// `ixgbe_setup_phy_link_tnx` for the TN1010 (1G advertised through
/// the XNP transmit register).
pub fn setup_link<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    info: &MacInfo,
    phy: &PhyInfo,
    advertised: u32,
) -> Result<(), LinkError> {
    let adv10g = advertised & link::SPEED_10GB_FULL != 0;
    let adv1g = advertised & link::SPEED_1GB_FULL != 0;
    let adv100 = advertised & link::SPEED_100_FULL != 0;
    let tn = phy.kind == PhyKind::Tn && info.kind == MacKind::Mac82599;
    update_adv(
        bank,
        d,
        info,
        phy,
        MDIO_AN_10GBT_CTRL,
        MDIO_AN_10GBT_CTRL_ADV10G,
        if adv10g { MDIO_AN_10GBT_CTRL_ADV10G } else { 0 },
    )?;
    if tn {
        update_adv(
            bank,
            d,
            info,
            phy,
            MII_AUTONEG_XNP_TX_REG,
            MII_1GBASE_T_ADVERTISE_XNP_TX,
            if adv1g {
                MII_1GBASE_T_ADVERTISE_XNP_TX
            } else {
                0
            },
        )?;
    } else {
        update_adv(
            bank,
            d,
            info,
            phy,
            MII_AUTONEG_VENDOR_PROVISION_1_REG,
            MII_1GBASE_T_ADVERTISE,
            if adv1g { MII_1GBASE_T_ADVERTISE } else { 0 },
        )?;
    }
    update_adv(
        bank,
        d,
        info,
        phy,
        MDIO_AN_ADVERTISE,
        ADVERTISE_100FULL | ADVERTISE_100HALF,
        if adv100 { ADVERTISE_100FULL } else { 0 },
    )?;
    restart_autoneg(bank, d, info, phy)
}

/// The tail of `ixgbe_setup_phy_link_generic`. Manageability vetoes it.
fn restart_autoneg<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    info: &MacInfo,
    phy: &PhyInfo,
) -> Result<(), LinkError> {
    if link::check_reset_blocked(bank) {
        return Ok(());
    }
    let ctrl = read_reg(bank, d, info, phy.addr, MMD_AN, MDIO_CTRL1)?;
    write_reg(
        bank,
        d,
        info,
        phy.addr,
        MMD_AN,
        MDIO_CTRL1,
        ctrl | MDIO_AN_CTRL1_RESTART,
    )
}
