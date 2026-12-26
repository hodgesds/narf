// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2004 Freescale Semiconductor, Inc.
// Copyright (C) 2003-2006 David Hollis <dhollis@davehollis.com>
// Copyright (c) 2022 Pengutronix, Oleksij Rempel <kernel@pengutronix.de>
// Linux sources for this file:
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/net/phy/phy_device.c
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/net/phy/phy.c
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/net/phy/ax88796b.c
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/net/phy/dp83td510.c
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/net/mii.c
// Modified 2026-12-24: rewritten in Rust for NARF, reduced to the PHYs these
// adapters have; the state machine is stepped by its owner once a second.
// Linux kernel credits: see LICENSES.md.

//! The PHY behind an adapter's MII bus.
//!
//! Linux drives the PHY of an AX88772 or AX88172A with its PHY library and
//! that of an AX88172 or AX88178 with the older MII helpers. Both are here:
//! [`Phy`] is the library's device with its state machine, and
//! [`mii_status`], [`mii_set`] and [`mii_restart`] are the helpers, which
//! keep nothing and read the registers each time.

use narf_net::nic::{LinkKsettingsSet, AUTONEG_DISABLE, AUTONEG_ENABLE};

use super::chip::{AsixError, Regs, Result};

/// Clause 22 registers and bits (`include/uapi/linux/mii.h`).
pub mod mii {
    pub const BMCR: u8 = 0x00;
    pub const BMSR: u8 = 0x01;
    pub const PHYSID1: u8 = 0x02;
    pub const PHYSID2: u8 = 0x03;
    pub const ADVERTISE: u8 = 0x04;
    pub const LPA: u8 = 0x05;
    pub const CTRL1000: u8 = 0x09;
    pub const STAT1000: u8 = 0x0a;
    pub const MMD_CTRL: u8 = 0x0d;
    pub const MMD_DATA: u8 = 0x0e;

    pub const BMCR_SPEED1000: u16 = 0x0040;
    pub const BMCR_FULLDPLX: u16 = 0x0100;
    pub const BMCR_ANRESTART: u16 = 0x0200;
    pub const BMCR_ISOLATE: u16 = 0x0400;
    pub const BMCR_PDOWN: u16 = 0x0800;
    pub const BMCR_ANENABLE: u16 = 0x1000;
    pub const BMCR_SPEED100: u16 = 0x2000;
    pub const BMCR_LOOPBACK: u16 = 0x4000;
    pub const BMCR_RESET: u16 = 0x8000;

    pub const BMSR_LSTATUS: u16 = 0x0004;
    pub const BMSR_ANEGCAPABLE: u16 = 0x0008;
    pub const BMSR_ANEGCOMPLETE: u16 = 0x0020;
    pub const BMSR_ESTATEN: u16 = 0x0100;
    pub const BMSR_10HALF: u16 = 0x0800;
    pub const BMSR_10FULL: u16 = 0x1000;
    pub const BMSR_100HALF: u16 = 0x2000;
    pub const BMSR_100FULL: u16 = 0x4000;

    pub const ADVERTISE_CSMA: u16 = 0x0001;
    pub const ADVERTISE_10HALF: u16 = 0x0020;
    pub const ADVERTISE_10FULL: u16 = 0x0040;
    pub const ADVERTISE_100HALF: u16 = 0x0080;
    pub const ADVERTISE_100FULL: u16 = 0x0100;
    pub const ADVERTISE_100BASE4: u16 = 0x0200;
    pub const ADVERTISE_PAUSE_CAP: u16 = 0x0400;
    pub const ADVERTISE_PAUSE_ASYM: u16 = 0x0800;
    pub const ADVERTISE_ALL: u16 =
        ADVERTISE_10HALF | ADVERTISE_10FULL | ADVERTISE_100HALF | ADVERTISE_100FULL;
    pub const LPA_LPACK: u16 = 0x4000;

    pub const ADVERTISE_1000HALF: u16 = 0x0100;
    pub const ADVERTISE_1000FULL: u16 = 0x0200;
    pub const LPA_1000HALF: u16 = 0x0400;
    pub const LPA_1000FULL: u16 = 0x0800;
}
use mii::*;

/// `ETHTOOL_LINK_MODE_*_BIT` as masks.
pub mod mode {
    pub const T10_HALF: u128 = 1 << 0;
    pub const T10_FULL: u128 = 1 << 1;
    pub const T100_HALF: u128 = 1 << 2;
    pub const T100_FULL: u128 = 1 << 3;
    pub const T1000_HALF: u128 = 1 << 4;
    pub const T1000_FULL: u128 = 1 << 5;
    pub const AUTONEG: u128 = 1 << 6;
    pub const TP: u128 = 1 << 7;
    pub const MII: u128 = 1 << 9;
    pub const PAUSE: u128 = 1 << 13;
    pub const ASYM_PAUSE: u128 = 1 << 14;
    pub const T1L_FULL: u128 = 1 << 99;
}

/// The link modes with their bits in `ADVERTISE` and `LPA`.
const ADVERTISED: [(u16, u128); 6] = [
    (ADVERTISE_10HALF, mode::T10_HALF),
    (ADVERTISE_10FULL, mode::T10_FULL),
    (ADVERTISE_100HALF, mode::T100_HALF),
    (ADVERTISE_100FULL, mode::T100_FULL),
    (ADVERTISE_PAUSE_CAP, mode::PAUSE),
    (ADVERTISE_PAUSE_ASYM, mode::ASYM_PAUSE),
];

/// `mii_adv_mod_linkmode_adv_t`, and the partner's word the same way.
fn modes_of(word: u16) -> u128 {
    ADVERTISED
        .iter()
        .filter(|(bit, _)| word & bit != 0)
        .fold(0, |all, (_, mode)| all | mode)
}

/// `linkmode_adv_to_mii_adv_t`.
fn word_of(modes: u128) -> u16 {
    ADVERTISED
        .iter()
        .filter(|(_, mode)| modes & mode != 0)
        .fold(0, |all, (bit, _)| all | bit)
}

/// What a mode is, fastest first (`phy_settings`).
const SETTINGS: [(u128, u32, bool); 7] = [
    (mode::T1000_FULL, 1000, true),
    (mode::T1000_HALF, 1000, false),
    (mode::T100_FULL, 100, true),
    (mode::T100_HALF, 100, false),
    (mode::T10_FULL, 10, true),
    (mode::T10_HALF, 10, false),
    (mode::T1L_FULL, 10, true),
];

/// `phy_resolve_aneg_linkmode`: the best mode both sides have.
fn best(common: u128) -> Option<(u32, bool)> {
    SETTINGS
        .iter()
        .find(|(m, ..)| common & m != 0)
        .map(|(_, speed, full)| (*speed, *full))
}

/// `mii_bmcr_encode_fixed`.
fn fixed(speed: u32, full: bool) -> u16 {
    let speed = match speed {
        1000 => BMCR_SPEED1000,
        100 => BMCR_SPEED100,
        _ => 0,
    };
    speed | if full { BMCR_FULLDPLX } else { 0 }
}

/// What the control register says of a link that isn't negotiated.
fn fixed_of(bmcr: u16) -> (u32, bool) {
    let speed = if bmcr & BMCR_SPEED1000 != 0 {
        1000
    } else if bmcr & BMCR_SPEED100 != 0 {
        100
    } else {
        10
    };
    (speed, bmcr & BMCR_FULLDPLX != 0)
}

/// `linkmode_resolve_pause`: whether to send and to heed pause frames.
fn resolve_pause(ours: u128, theirs: u128) -> (bool, bool) {
    let both = ours & theirs;
    if both & mode::PAUSE != 0 {
        (true, true)
    } else if both & mode::ASYM_PAUSE != 0 {
        (theirs & mode::PAUSE != 0, ours & mode::PAUSE != 0)
    } else {
        (false, false)
    }
}

// ── the PHY library ───────────────────────────────────────────────────

/// PHYs with an own driver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// `genphy_driver`.
    Generic,
    /// The PHY of an AX88772A, whose partner word can't be trusted.
    Ax88772a,
    /// The PHY of an AX88772C, and the AX88796B.
    Ax88772c,
    /// DP83TD510E: 10BASE-T1L.
    Dp83td510,
}

impl Kind {
    fn of(id: u32) -> Self {
        match id {
            0x003b_1861 => Self::Ax88772a,
            0x003b_1881 => Self::Ax88772c,
            _ if id & 0xffff_fff0 == 0x003b_1840 => Self::Ax88772c,
            _ if id & 0xffff_fff0 == 0x2000_0180 => Self::Dp83td510,
            _ => Self::Generic,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// `PHY_READY` and `PHY_HALTED`.
    Halted,
    /// `PHY_UP`: negotiation is to be started.
    Up,
    NoLink,
    Running,
}

/// `MDIO_MMD_AN`, and what the T1L PHY uses of it (`MDIO_AN_T1_*`).
mod t1 {
    pub const AN: u8 = 7;
    pub const CTRL: u16 = 512;
    pub const ADV_L: u16 = 514;
    pub const ADV_M: u16 = 515;
    pub const LP_L: u16 = 517;
    pub const LP_M: u16 = 518;
    pub const FORCE_MS: u16 = 0x1000;
    pub const M_MST: u16 = 0x0010;
    pub const M_B10L: u16 = 0x4000;
    /// `DP83TD510E_PHY_STS` and `DP83TD510E_LINK_STATUS`.
    pub const PHY_STS: u8 = 0x10;
    pub const LINK_STATUS: u16 = 0x0001;
}

/// `struct phy_device`.
#[derive(Clone, Debug)]
pub struct Phy {
    pub addr: u8,
    pub id: u32,
    pub kind: Kind,
    pub supported: u128,
    pub advertising: u128,
    pub lp_advertising: u128,
    pub autoneg: bool,
    pub speed: Option<u32>,
    pub full: Option<bool>,
    pub link: bool,
    complete: bool,
    loopback: bool,
    state: State,
}

impl Phy {
    /// `phy_device_create`, `phy_probe` and `phy_attach_direct`: find the PHY
    /// at `addr`, learn what it can do, and reset it. `pause`: the MAC deals
    /// in pause frames, so they are advertised.
    pub async fn attach(regs: &Regs, addr: u8, pause: bool) -> Result<Self> {
        let high = regs.mdio_read(addr, PHYSID1).await?;
        let low = regs.mdio_read(addr, PHYSID2).await?;
        let id = u32::from(high) << 16 | u32::from(low);
        // "If the phy_id is mostly Fs, there is no device there"
        if id & 0x1fff_ffff == 0x1fff_ffff || id == 0 {
            return Err(AsixError::NoPhy);
        }
        let kind = Kind::of(id);
        let supported = if kind == Kind::Dp83td510 {
            mode::T1L_FULL | mode::AUTONEG
        } else {
            // `genphy_read_abilities`; the MAC does no gigabit.
            let bmsr = regs.mdio_read(addr, BMSR).await?;
            [
                (BMSR_ANEGCAPABLE, mode::AUTONEG),
                (BMSR_10HALF, mode::T10_HALF),
                (BMSR_10FULL, mode::T10_FULL),
                (BMSR_100HALF, mode::T100_HALF),
                (BMSR_100FULL, mode::T100_FULL),
            ]
            .iter()
            .filter(|(bit, _)| bmsr & bit != 0)
            .fold(mode::TP | mode::MII, |all, (_, m)| all | m)
        };
        let pauses = mode::PAUSE | mode::ASYM_PAUSE;
        let mut phy = Self {
            addr,
            id,
            kind,
            supported: supported | pauses,
            advertising: supported | if pause { pauses } else { 0 },
            lp_advertising: 0,
            autoneg: supported & mode::AUTONEG != 0,
            speed: None,
            full: None,
            link: false,
            complete: false,
            loopback: false,
            state: State::Halted,
        };
        phy.init(regs).await?;
        Ok(phy)
    }

    async fn read(&self, regs: &Regs, reg: u8) -> Result<u16> {
        regs.mdio_read(self.addr, reg).await
    }
    async fn write(&self, regs: &Regs, reg: u8, value: u16) -> Result<()> {
        regs.mdio_write(self.addr, reg, value).await
    }
    /// `phy_modify_changed`.
    async fn modify(&self, regs: &Regs, reg: u8, mask: u16, set: u16) -> Result<bool> {
        let old = self.read(regs, reg).await?;
        let new = old & !mask | set;
        if new != old {
            self.write(regs, reg, new).await?;
        }
        Ok(new != old)
    }

    /// `mmd_phy_indirect`, and the access after it.
    async fn mmd_select(&self, regs: &Regs, device: u8, reg: u16) -> Result<()> {
        const NO_INCREMENT: u16 = 0x4000;
        self.write(regs, MMD_CTRL, u16::from(device)).await?;
        self.write(regs, MMD_DATA, reg).await?;
        let access = u16::from(device) | NO_INCREMENT;
        self.write(regs, MMD_CTRL, access).await
    }
    async fn mmd_read(&self, regs: &Regs, device: u8, reg: u16) -> Result<u16> {
        self.mmd_select(regs, device, reg).await?;
        self.read(regs, MMD_DATA).await
    }
    /// `phy_modify_mmd_changed`.
    async fn mmd_modify(
        &self,
        regs: &Regs,
        device: u8,
        reg: u16,
        mask: u16,
        set: u16,
    ) -> Result<bool> {
        let old = self.mmd_read(regs, device, reg).await?;
        let new = old & !mask | set;
        if new != old {
            // The access is still selected.
            self.write(regs, MMD_DATA, new).await?;
        }
        Ok(new != old)
    }

    /// `phy_init_hw`, which is the driver's `soft_reset`.
    pub async fn init(&mut self, regs: &Regs) -> Result<()> {
        match self.kind {
            // `asix_soft_reset`: "Asix PHY won't reset unless reset bit
            // toggles".
            Kind::Ax88772a | Kind::Ax88772c => self.write(regs, BMCR, 0).await?,
            // `genphy_no_soft_reset`.
            Kind::Generic | Kind::Dp83td510 => return Ok(()),
        }
        // `genphy_soft_reset`.
        let restart = if self.autoneg { BMCR_ANRESTART } else { 0 };
        self.modify(regs, BMCR, BMCR_ISOLATE, BMCR_RESET | restart)
            .await?;
        // `phy_poll_reset`.
        for tries in 0.. {
            regs.bus.sleep_ms(50).await;
            if self.read(regs, BMCR).await? & BMCR_RESET == 0 {
                break;
            }
            if tries == 11 {
                return Err(AsixError::Timeout);
            }
        }
        regs.bus.sleep_ms(1).await;
        if !self.autoneg {
            self.setup_forced(regs).await?;
        }
        Ok(())
    }

    /// `genphy_setup_forced`.
    async fn setup_forced(&self, regs: &Regs) -> Result<()> {
        let wanted = fixed(self.speed.unwrap_or(10), self.full.unwrap_or(false));
        let keep = BMCR_LOOPBACK | BMCR_ISOLATE | BMCR_PDOWN;
        self.modify(regs, BMCR, !keep, wanted).await.map(|_| ())
    }

    /// `genphy_restart_aneg`.
    async fn restart_aneg(&self, regs: &Regs) -> Result<()> {
        let go = BMCR_ANENABLE | BMCR_ANRESTART;
        self.modify(regs, BMCR, BMCR_ISOLATE, go).await.map(|_| ())
    }

    /// `phy_config_aneg`.
    async fn config_aneg(&mut self, regs: &Regs) -> Result<()> {
        if self.kind == Kind::Dp83td510 {
            return self.t1_config_aneg(regs).await;
        }
        if !self.autoneg {
            return self.setup_forced(regs).await;
        }
        // `genphy_config_advert`.
        let ours = ADVERTISE_ALL | ADVERTISE_100BASE4 | ADVERTISE_PAUSE_CAP | ADVERTISE_PAUSE_ASYM;
        let word = word_of(self.advertising);
        let mut changed = self.modify(regs, ADVERTISE, ours, word).await?;
        if self.read(regs, BMSR).await? & BMSR_ESTATEN != 0 {
            let gigabit = ADVERTISE_1000FULL | ADVERTISE_1000HALF;
            changed |= self.modify(regs, CTRL1000, gigabit, 0).await?;
        }
        // `genphy_check_and_restart_aneg`.
        if !changed {
            let bmcr = self.read(regs, BMCR).await?;
            changed = bmcr & BMCR_ANENABLE == 0 || bmcr & BMCR_ISOLATE != 0;
        }
        if changed {
            self.restart_aneg(regs).await?;
        }
        Ok(())
    }

    /// `dp83td510_config_aneg`, with the clause 45 helpers it calls.
    async fn t1_config_aneg(&self, regs: &Regs) -> Result<()> {
        const GO: u16 = BMCR_ANENABLE | BMCR_ANRESTART;
        if !self.autoneg {
            return self
                .mmd_modify(regs, t1::AN, t1::CTRL, GO, 0)
                .await
                .map(|_| ());
        }
        let pauses = ADVERTISE_PAUSE_CAP | ADVERTISE_PAUSE_ASYM;
        let low = word_of(self.advertising & (mode::PAUSE | mode::ASYM_PAUSE));
        let middle = if self.advertising & mode::T1L_FULL != 0 {
            t1::M_B10L
        } else {
            0
        };
        let mask = t1::FORCE_MS | pauses;
        let mut changed = self.mmd_modify(regs, t1::AN, t1::ADV_L, mask, low).await?;
        let mask = t1::M_MST | t1::M_B10L;
        changed |= self
            .mmd_modify(regs, t1::AN, t1::ADV_M, mask, middle)
            .await?;
        if !changed {
            let ctrl = self.mmd_read(regs, t1::AN, t1::CTRL).await?;
            changed = ctrl & BMCR_ANENABLE == 0;
        }
        if changed {
            self.mmd_modify(regs, t1::AN, t1::CTRL, 0, GO).await?;
        }
        Ok(())
    }

    /// `_phy_start_aneg`.
    async fn start_aneg(&mut self, regs: &Regs) -> Result<()> {
        if !self.autoneg {
            self.sanitize();
        }
        self.config_aneg(regs).await
    }

    /// `phy_sanitize_settings`: the nearest mode there is.
    fn sanitize(&mut self) {
        let speed = self.speed.unwrap_or(10);
        let full = self.full.unwrap_or(false);
        let has = |m: &&(u128, u32, bool)| self.supported & m.0 != 0;
        let found = SETTINGS
            .iter()
            .filter(has)
            .find(|m| (m.1, m.2) == (speed, full))
            .or_else(|| SETTINGS.iter().filter(has).find(|m| m.1 <= speed))
            .or_else(|| SETTINGS.iter().rev().find(has));
        let (speed, full) = found.map_or((10, false), |m| (m.1, m.2));
        self.speed = Some(speed);
        self.full = Some(full);
    }

    /// `phy_read_status`.
    async fn read_status(&mut self, regs: &Regs) -> Result<()> {
        if self.kind == Kind::Dp83td510 {
            return self.t1_read_status(regs).await;
        }
        let was = self.link;
        // `genphy_update_link`. The link bit stays low until it is read, so
        // one reading shows a link that was lost and is back.
        let bmcr = self.read(regs, BMCR).await?;
        let mut bmsr = 0;
        if bmcr & BMCR_ANRESTART == 0 {
            if !self.link {
                bmsr = self.read(regs, BMSR).await?;
            }
            if bmsr & BMSR_LSTATUS == 0 {
                bmsr = self.read(regs, BMSR).await?;
            }
        }
        self.complete = bmsr & BMSR_ANEGCOMPLETE != 0;
        self.link = bmsr & BMSR_LSTATUS != 0 && (!self.autoneg || self.complete);

        let quirky = self.kind == Kind::Ax88772a;
        if quirky {
            // `asix_ax88772a_read_status`.
            if !self.link {
                return Ok(());
            }
            let (speed, full) = fixed_of(self.read(regs, BMCR).await?);
            self.speed = Some(speed);
            self.full = Some(full);
        } else {
            if self.autoneg && was && self.link {
                return Ok(());
            }
            self.speed = None;
            self.full = None;
        }
        // `genphy_read_lpa`.
        self.lp_advertising = 0;
        if self.autoneg && self.complete {
            let lpa = self.read(regs, LPA).await?;
            self.lp_advertising = modes_of(lpa)
                | if lpa & LPA_LPACK != 0 {
                    mode::AUTONEG
                } else {
                    0
                };
            if let Some((speed, full)) = best(self.advertising & self.lp_advertising) {
                self.speed = Some(speed);
                self.full = Some(full);
            }
        } else if !self.autoneg && !quirky {
            let (speed, full) = fixed_of(self.read(regs, BMCR).await?);
            self.speed = Some(speed);
            self.full = Some(full);
        }
        Ok(())
    }

    /// `dp83td510_read_status`.
    async fn t1_read_status(&mut self, regs: &Regs) -> Result<()> {
        self.lp_advertising = 0;
        let status = self.read(regs, t1::PHY_STS).await?;
        self.link = status & t1::LINK_STATUS != 0;
        self.speed = self.link.then_some(10);
        self.full = self.link.then_some(true);
        if self.link && self.autoneg {
            // `genphy_c45_baset1_read_lpa`.
            let low = self.mmd_read(regs, t1::AN, t1::LP_L).await?;
            let middle = self.mmd_read(regs, t1::AN, t1::LP_M).await?;
            self.lp_advertising = modes_of(low & (ADVERTISE_PAUSE_CAP | ADVERTISE_PAUSE_ASYM))
                | mode::AUTONEG
                | if middle & t1::M_B10L != 0 {
                    mode::T1L_FULL
                } else {
                    0
                };
        }
        Ok(())
    }

    /// `phy_start`.
    pub async fn start(&mut self, regs: &Regs) -> Result<()> {
        // `genphy_resume`.
        self.modify(regs, BMCR, BMCR_PDOWN, 0).await?;
        self.state = State::Up;
        self.step(regs).await
    }

    /// `phy_stop`. `awake`: something is to be heard while the host sleeps,
    /// so the PHY stays on.
    pub async fn stop(&mut self, regs: &Regs, awake: bool) -> Result<()> {
        if self.link && self.autoneg {
            self.speed = None;
            self.full = None;
        }
        self.lp_advertising = 0;
        self.link = false;
        self.state = State::Halted;
        self.loopback = false;
        if awake {
            return Ok(());
        }
        // `genphy_suspend`.
        self.modify(regs, BMCR, 0, BMCR_PDOWN).await.map(|_| ())
    }

    pub fn started(&self) -> bool {
        self.state != State::Halted
    }

    /// `phy_state_machine`: to be called every second.
    pub async fn step(&mut self, regs: &Regs) -> Result<()> {
        if self.state == State::Up {
            self.start_aneg(regs).await?;
        }
        // "Keep previous state if loopback is enabled because some PHYs
        // report that Link is Down when loopback is enabled."
        if self.state == State::Halted || self.loopback {
            return Ok(());
        }
        // `phy_check_link_status`.
        self.read_status(regs).await?;
        if self.link {
            self.state = State::Running;
        } else if self.state != State::NoLink {
            self.state = State::NoLink;
            if self.kind == Kind::Ax88772a {
                // `asix_ax88772a_link_change_notify`: "Reset PHY, otherwise
                // MII_LPA will provide outdated information."
                self.init(regs).await?;
                self.start_aneg(regs).await?;
            }
        }
        Ok(())
    }

    /// `phy_get_pause`.
    pub fn pause(&self) -> (bool, bool) {
        if self.full != Some(true) {
            return (false, false);
        }
        resolve_pause(self.advertising, self.lp_advertising)
    }

    /// `phy_ethtool_ksettings_set`.
    pub async fn set(&mut self, regs: &Regs, ks: &LinkKsettingsSet) -> Result<()> {
        let advertising = ks.advertising & self.supported;
        match ks.autoneg {
            AUTONEG_ENABLE if advertising != 0 => {}
            AUTONEG_DISABLE if matches!(ks.speed, 10 | 100 | 1000) && ks.duplex <= 1 => {}
            _ => return Err(AsixError::Invalid),
        }
        self.autoneg = ks.autoneg == AUTONEG_ENABLE;
        if !self.autoneg {
            self.speed = Some(ks.speed);
            self.full = Some(ks.duplex == 1);
        }
        self.advertising =
            advertising & !mode::AUTONEG | if self.autoneg { mode::AUTONEG } else { 0 };
        self.renegotiate(regs).await
    }

    /// Negotiate anew if the PHY is running, or have it ready for then.
    async fn renegotiate(&mut self, regs: &Regs) -> Result<()> {
        if self.started() {
            self.state = State::Up;
            self.step(regs).await
        } else {
            self.start_aneg(regs).await
        }
    }

    /// `phy_set_asym_pause`.
    pub async fn set_pause(&mut self, regs: &Regs, rx: bool, tx: bool) -> Result<()> {
        let old = self.advertising;
        self.advertising &= !(mode::PAUSE | mode::ASYM_PAUSE);
        if rx {
            self.advertising |= mode::PAUSE;
        }
        if rx != tx {
            self.advertising |= mode::ASYM_PAUSE;
        }
        if self.advertising == old || !self.autoneg {
            return Ok(());
        }
        self.renegotiate(regs).await
    }

    /// `phy_restart_aneg`.
    pub async fn restart(&mut self, regs: &Regs) -> Result<()> {
        if self.kind == Kind::Dp83td510 {
            let go = BMCR_ANENABLE | BMCR_ANRESTART;
            return self
                .mmd_modify(regs, t1::AN, t1::CTRL, 0, go)
                .await
                .map(|_| ());
        }
        self.restart_aneg(regs).await
    }

    /// `phy_loopback`.
    pub async fn set_loopback(&mut self, regs: &Regs, on: bool) -> Result<()> {
        if self.loopback == on {
            return Err(AsixError::Invalid);
        }
        if on {
            // `genphy_loopback`.
            let speed = fixed(self.speed.unwrap_or(10), self.full.unwrap_or(false));
            self.loopback = true;
            self.write(regs, BMCR, BMCR_LOOPBACK | speed).await?;
            for _ in 0..100 {
                regs.bus.sleep_ms(5).await;
                if self.read(regs, BMSR).await? & BMSR_LSTATUS != 0 {
                    return Ok(());
                }
            }
            return Err(AsixError::Timeout);
        }
        self.loopback = false;
        self.modify(regs, BMCR, BMCR_LOOPBACK, 0).await?;
        self.config_aneg(regs).await
    }
}

// ── the MII helpers ───────────────────────────────────────────────────

/// What `mii_ethtool_gset` makes of the registers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MiiStatus {
    pub link: bool,
    pub autoneg: bool,
    pub speed: u32,
    pub full: bool,
    pub advertising: u128,
    pub lp_advertising: u128,
}

/// `mii_link_ok`: read twice, as the bit stays low until it is read.
pub async fn mii_link(regs: &Regs, addr: u8) -> Result<bool> {
    regs.mdio_read(addr, BMSR).await?;
    Ok(regs.mdio_read(addr, BMSR).await? & BMSR_LSTATUS != 0)
}

/// `mii_ethtool_get_link_ksettings`. `gigabit`: `mii->supports_gmii`.
pub async fn mii_status(regs: &Regs, addr: u8, gigabit: bool) -> Result<MiiStatus> {
    let bmcr = regs.mdio_read(addr, BMCR).await?;
    let link = mii_link(regs, addr).await?;
    let bmsr = regs.mdio_read(addr, BMSR).await?;
    if bmcr & BMCR_ANENABLE == 0 {
        let (speed, full) = fixed_of(bmcr);
        return Ok(MiiStatus {
            link,
            speed,
            full,
            ..MiiStatus::default()
        });
    }
    // `mii_get_an`, and the gigabit half of it.
    let own = regs.mdio_read(addr, ADVERTISE).await?;
    let mut advertising = modes_of(own) | mode::AUTONEG;
    if gigabit {
        let word = regs.mdio_read(addr, CTRL1000).await?;
        advertising |= [
            (ADVERTISE_1000HALF, mode::T1000_HALF),
            (ADVERTISE_1000FULL, mode::T1000_FULL),
        ]
        .iter()
        .filter(|(bit, _)| word & bit != 0)
        .fold(0, |all, (_, m)| all | m);
    }
    let mut partner = 0;
    if bmsr & BMSR_ANEGCOMPLETE != 0 {
        let word = regs.mdio_read(addr, LPA).await?;
        partner = modes_of(word);
        if word & LPA_LPACK != 0 {
            partner |= mode::AUTONEG;
        }
        if gigabit {
            let word = regs.mdio_read(addr, STAT1000).await?;
            partner |= [
                (LPA_1000HALF, mode::T1000_HALF),
                (LPA_1000FULL, mode::T1000_FULL),
            ]
            .iter()
            .filter(|(bit, _)| word & bit != 0)
            .fold(0, |all, (_, m)| all | m);
        }
    }
    let (speed, full) = best(advertising & partner).unwrap_or((10, false));
    Ok(MiiStatus {
        link,
        autoneg: true,
        speed,
        full,
        advertising,
        lp_advertising: partner,
    })
}

/// `mii_ethtool_set_link_ksettings`.
pub async fn mii_set(regs: &Regs, addr: u8, gigabit: bool, ks: &LinkKsettingsSet) -> Result<()> {
    const PORT_TP: u8 = 0;
    const PORT_MII: u8 = 2;
    if !matches!(ks.port, PORT_TP | PORT_MII) {
        return Err(AsixError::Invalid);
    }
    let bmcr = regs.mdio_read(addr, BMCR).await?;
    match ks.autoneg {
        AUTONEG_ENABLE => {
            let mut any = mode::T10_HALF | mode::T10_FULL | mode::T100_HALF | mode::T100_FULL;
            if gigabit {
                any |= mode::T1000_HALF | mode::T1000_FULL;
            }
            if ks.advertising & any == 0 {
                return Err(AsixError::Invalid);
            }
            let old = regs.mdio_read(addr, ADVERTISE).await?;
            let new = old & !(ADVERTISE_ALL | ADVERTISE_100BASE4) | word_of(ks.advertising);
            if new != old {
                regs.mdio_write(addr, ADVERTISE, new).await?;
            }
            if gigabit {
                let old = regs.mdio_read(addr, CTRL1000).await?;
                let mut new = old & !(ADVERTISE_1000HALF | ADVERTISE_1000FULL);
                if ks.advertising & mode::T1000_HALF != 0 {
                    new |= ADVERTISE_1000HALF;
                }
                if ks.advertising & mode::T1000_FULL != 0 {
                    new |= ADVERTISE_1000FULL;
                }
                if new != old {
                    regs.mdio_write(addr, CTRL1000, new).await?;
                }
            }
            regs.mdio_write(addr, BMCR, bmcr | BMCR_ANENABLE | BMCR_ANRESTART)
                .await
        }
        AUTONEG_DISABLE => {
            let known = matches!(ks.speed, 10 | 100) || ks.speed == 1000 && gigabit;
            if !known || ks.duplex > 1 {
                return Err(AsixError::Invalid);
            }
            let changed = BMCR_ANENABLE | BMCR_SPEED100 | BMCR_SPEED1000 | BMCR_FULLDPLX;
            let new = bmcr & !changed | fixed(ks.speed, ks.duplex == 1);
            if new != bmcr {
                regs.mdio_write(addr, BMCR, new).await?;
            }
            Ok(())
        }
        _ => Err(AsixError::Invalid),
    }
}

/// `mii_nway_restart`.
pub async fn mii_restart(regs: &Regs, addr: u8) -> Result<()> {
    let bmcr = regs.mdio_read(addr, BMCR).await?;
    if bmcr & BMCR_ANENABLE == 0 {
        return Err(AsixError::Invalid);
    }
    regs.mdio_write(addr, BMCR, bmcr | BMCR_ANRESTART).await
}
