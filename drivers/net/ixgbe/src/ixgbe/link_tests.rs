// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright(c) 1999 - 2024 Intel Corporation.
// Expected values follow the Linux ixgbe files named below
// - drivers/net/ethernet/intel/ixgbe/ixgbe_82599.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/ethernet/intel/ixgbe/ixgbe_82599.c
//   Original authors: Intel Corporation
// - drivers/net/ethernet/intel/ixgbe/ixgbe_phy.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/ethernet/intel/ixgbe/ixgbe_phy.c
//   Original authors: Intel Corporation
// - drivers/net/ethernet/intel/ixgbe/ixgbe_type.h (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/ethernet/intel/ixgbe/ixgbe_type.h
//   Original authors: Intel Corporation
// - drivers/net/ethernet/intel/ixgbe/ixgbe_common.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/ethernet/intel/ixgbe/ixgbe_common.c
//   Original authors: Intel Corporation
// - drivers/net/ethernet/intel/ixgbe/ixgbe_main.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/ethernet/intel/ixgbe/ixgbe_main.c
//   Original authors: Intel Corporation
// Modified for NARF. Adapted 2026-12-09.

//! 82599 (X520) / X540 link smokes against an emulated MAC: an
//! EEPROM image behind EERD, an SFP+ / QSFP+ module answering the
//! bit-banged I2C on I2CCTL (the QSFP+ bus granted on ESDP), a
//! clause-45 PHY behind MSCA/MSRWD, self-clearing CTRL and PHY
//! resets, EICS / write-1-to-clear EICR, and the SW/FW semaphore
//! registers. x86_64-only, like `tests.rs`.

#![cfg(target_arch = "x86_64")]

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::future::Future;

use narf_kernel_test::{kernel_test_in, TestResult};

use super::fc::{self, FcMode};
use super::link::{self, Delay, LinkError, LinkEvent, LinkState, MacInfo, MacKind, MediaType};
use super::queues::{rx_queue_regs, tx_queue_regs, RegBank};
use super::sfp::{self, IdentifyError, SfpModule, SfpType};
use super::{hic, phy};
use super::{
    IXGBE_DEV_82599EB, IXGBE_DEV_82599EN_SFP, IXGBE_DEV_82599_BACKPLANE_FCOE,
    IXGBE_DEV_82599_COMBO_BACKPLANE, IXGBE_DEV_82599_CX4, IXGBE_DEV_82599_KR, IXGBE_DEV_82599_KX4,
    IXGBE_DEV_82599_KX4_MEZZ, IXGBE_DEV_82599_LS, IXGBE_DEV_82599_QSFP_SF_QP,
    IXGBE_DEV_82599_SFP_EM, IXGBE_DEV_82599_SFP_FCOE, IXGBE_DEV_82599_SFP_SF2,
    IXGBE_DEV_82599_SFP_SF_QP, IXGBE_DEV_82599_T3_LOM, IXGBE_DEV_82599_XAUI_LOM, IXGBE_DEV_X540,
    IXGBE_DEV_X540_T1, IXGBE_DEV_X550, LINKS_SPEED_10000, LINKS_UP, REG_EERD, REG_EICR, REG_EIMC,
    REG_EIMS, REG_GPIE, REG_LINKS, REG_RXCTRL, RXCTRL_RXEN, RXDCTL_ENABLE,
};

// ── Emulated MAC ───────────────────────────────────────────────────

/// Delays that take no time: every awaited sleep is ready, so
/// `link::run_sync` finishes each sequence in one poll.
struct NoDelay;

impl Delay for NoDelay {
    fn udelay(&mut self, _us: u32) {}
    fn msleep(&mut self, _ms: u32) -> impl Future<Output = ()> + Send {
        core::future::ready(())
    }
}

/// The I2C slave's position in a transfer.
#[derive(Copy, Clone, PartialEq, Eq)]
enum I2c {
    Idle,
    /// Receiving a byte from the master (`first` = address byte).
    Rx {
        bits: u8,
        byte: u8,
        first: bool,
    },
    /// Driving the ACK for the byte just received.
    Ack {
        read: bool,
    },
    /// Sending `byte`; `bits` clocked so far.
    Tx {
        bits: u8,
        byte: u8,
    },
    /// Sampling the master's ACK/NACK after a sent byte.
    MasterAck {
        acked: bool,
    },
}

const PHY_SEMS: u32 = hic::GSSR_PHY0_SM | hic::GSSR_PHY1_SM;

struct Hw {
    regs: Vec<u32>,
    eeprom: BTreeMap<u16, u16>,
    /// Writes in order, minus the bus registers (I2CCTL, MSCA,
    /// MSRWD, EERD, SWSM, SW_FW_SYNC).
    writes: Vec<(u64, u32)>,
    ctrl_writes: Vec<u32>,
    /// CORECTL words with "MAC_CSR_SM held" at the time.
    corectl: Vec<(u32, bool)>,
    /// CTRL.RST/LNK_RST never self-clear.
    ctrl_stuck: bool,
    phy_addr: Option<u8>,
    phy_regs: BTreeMap<(u8, u16), u16>,
    /// MDIO commands / I2C transfers issued without a PHY semaphore.
    mdio_unlocked: u32,
    i2c_unlocked: u32,
    i2c_starts: u32,
    sfp: Option<[u8; 256]>,
    scl: bool,
    sda: bool,
    slave_low: bool,
    i2c: I2c,
    ptr: u8,
    /// QSFP+: the I2C bus is shared and granted on ESDP.SDP1 while
    /// the driver requests it on SDP0 (when `qsfp_grant`).
    qsfp: bool,
    qsfp_grant: bool,
    /// I2C STARTs issued on a QSFP+ bus without the request raised.
    qsfp_unarbitrated: u32,
    /// The PHY_XS reset bit never self-clears.
    phy_reset_stuck: bool,
    phy_resets: u32,
    /// LINKS follows AUTOC: up at 10G exactly when KR is not
    /// advertised (a channel that only links on KX4).
    links_without_kr: bool,
}

impl Hw {
    fn new() -> Self {
        let mut hw = Self {
            regs: alloc::vec![0u32; 0x20000 / 4],
            eeprom: BTreeMap::new(),
            writes: Vec::new(),
            ctrl_writes: Vec::new(),
            corectl: Vec::new(),
            ctrl_stuck: false,
            phy_addr: None,
            phy_regs: BTreeMap::new(),
            mdio_unlocked: 0,
            i2c_unlocked: 0,
            i2c_starts: 0,
            sfp: None,
            scl: false,
            sda: false,
            slave_low: false,
            i2c: I2c::Idle,
            ptr: 0,
            qsfp: false,
            qsfp_grant: true,
            qsfp_unarbitrated: 0,
            phy_reset_stuck: false,
            phy_resets: 0,
            links_without_kr: false,
        };
        // The AN state machine leaves state 0 after a pipeline reset;
        // the security RX block reports drained.
        hw.set(link::REG_ANLP1, 0x0001_0000);
        hw.set(link::REG_SECRXSTAT, link::SECRXSTAT_SECRX_RDY);
        hw
    }

    fn get(&self, off: u64) -> u32 {
        self.regs[(off / 4) as usize]
    }

    fn set(&mut self, off: u64, v: u32) {
        self.regs[(off / 4) as usize] = v;
    }

    fn sem_held(&self, mask: u32) -> bool {
        self.get(hic::REG_SWFW_SYNC) & mask != 0
    }

    fn writes_to(&self, off: u64) -> Vec<u32> {
        self.writes
            .iter()
            .filter(|(o, _)| *o == off)
            .map(|(_, v)| *v)
            .collect()
    }

    /// Index of the first logged write to `off` matching `pred`.
    fn first_write(&self, off: u64, pred: impl Fn(u32) -> bool) -> Option<usize> {
        self.writes.iter().position(|(o, v)| *o == off && pred(*v))
    }

    fn insert_module(&mut self, page: [u8; 256]) {
        self.sfp = Some(page);
        let esdp = self.get(link::REG_ESDP);
        self.set(link::REG_ESDP, esdp | link::ESDP_SDP2);
    }

    fn remove_module(&mut self) {
        self.sfp = None;
        let esdp = self.get(link::REG_ESDP);
        self.set(link::REG_ESDP, esdp & !link::ESDP_SDP2);
    }

    fn load_tx(&mut self) {
        let byte = self.sfp.map(|m| m[self.ptr as usize]).unwrap_or(0xFF);
        self.ptr = self.ptr.wrapping_add(1);
        self.slave_low = byte & 0x80 == 0;
        self.i2c = I2c::Tx { bits: 0, byte };
    }

    /// An SFF-8472 slave at 0xA0, clocked by the master's SCL/SDA.
    fn i2c_write(&mut self, v: u32) {
        let scl = v & sfp::I2C_CLK_OUT != 0;
        let sda = v & sfp::I2C_DATA_OUT != 0;
        let (pscl, psda) = (self.scl, self.sda);
        self.scl = scl;
        self.sda = sda;
        if scl && pscl && sda != psda {
            if !sda {
                // START (or repeated START).
                self.i2c_starts += 1;
                if !self.sem_held(PHY_SEMS) {
                    self.i2c_unlocked += 1;
                }
                if self.qsfp && self.get(link::REG_ESDP) & link::ESDP_SDP0 == 0 {
                    self.qsfp_unarbitrated += 1;
                }
                self.i2c = I2c::Rx {
                    bits: 0,
                    byte: 0,
                    first: true,
                };
            } else {
                // STOP.
                self.i2c = I2c::Idle;
            }
            self.slave_low = false;
            return;
        }
        if scl && !pscl {
            let line = sda && !self.slave_low;
            match &mut self.i2c {
                I2c::Rx { bits, byte, .. } => {
                    *byte = (*byte << 1) | u8::from(line);
                    *bits += 1;
                }
                I2c::Tx { bits, .. } => *bits += 1,
                I2c::MasterAck { acked } => *acked = !line,
                _ => {}
            }
        } else if !scl && pscl {
            match self.i2c {
                I2c::Rx {
                    bits: 8,
                    byte,
                    first,
                } => {
                    if first {
                        if byte & 0xFE == sfp::I2C_EEPROM_DEV_ADDR && self.sfp.is_some() {
                            self.slave_low = true;
                            self.i2c = I2c::Ack {
                                read: byte & 1 != 0,
                            };
                        } else {
                            self.i2c = I2c::Idle;
                        }
                    } else {
                        self.ptr = byte;
                        self.slave_low = true;
                        self.i2c = I2c::Ack { read: false };
                    }
                }
                I2c::Ack { read } => {
                    self.slave_low = false;
                    if read {
                        self.load_tx();
                    } else {
                        self.i2c = I2c::Rx {
                            bits: 0,
                            byte: 0,
                            first: false,
                        };
                    }
                }
                I2c::Tx { bits, byte } => {
                    if bits < 8 {
                        self.slave_low = (byte >> (7 - bits)) & 1 == 0;
                    } else {
                        self.slave_low = false;
                        self.i2c = I2c::MasterAck { acked: false };
                    }
                }
                I2c::MasterAck { acked } => {
                    if acked {
                        self.load_tx();
                    } else {
                        self.i2c = I2c::Idle;
                    }
                }
                _ => {}
            }
        }
    }

    fn mdio_command(&mut self, v: u32) {
        if !self.sem_held(PHY_SEMS) {
            self.mdio_unlocked += 1;
        }
        let reg = (v & 0xFFFF) as u16;
        let dev = ((v >> phy::MSCA_DEV_TYPE_SHIFT) & 0x1F) as u8;
        let addr = ((v >> phy::MSCA_PHY_ADDR_SHIFT) & 0x1F) as u8;
        let here = self.phy_addr == Some(addr);
        match v & 0x0C00_0000 {
            phy::MSCA_READ => {
                let data = if here {
                    self.phy_regs.get(&(dev, reg)).copied().unwrap_or(0)
                } else {
                    0xFFFF
                };
                let w = self.get(phy::REG_MSRWD);
                self.set(phy::REG_MSRWD, (w & 0xFFFF) | (u32::from(data) << 16));
            }
            phy::MSCA_WRITE if here => {
                let mut data = self.get(phy::REG_MSRWD) as u16;
                if (dev, reg) == (phy::MMD_PHYXS, phy::MDIO_CTRL1)
                    && data & phy::MDIO_CTRL1_RESET != 0
                {
                    self.phy_resets += 1;
                    if !self.phy_reset_stuck {
                        data &= !phy::MDIO_CTRL1_RESET;
                    }
                }
                self.phy_regs.insert((dev, reg), data);
            }
            _ => {}
        }
    }
}

impl RegBank for Hw {
    fn read32(&self, off: u64) -> u32 {
        if off == sfp::REG_I2CCTL {
            let mut v = 0;
            if self.scl {
                v |= sfp::I2C_CLK_OUT | sfp::I2C_CLK_IN;
            }
            if self.sda {
                v |= sfp::I2C_DATA_OUT;
                if !self.slave_low {
                    v |= sfp::I2C_DATA_IN;
                }
            }
            return v;
        }
        if off == link::REG_ESDP && self.qsfp {
            let v = self.get(off) & !link::ESDP_SDP1;
            return if self.qsfp_grant && v & link::ESDP_SDP0 != 0 {
                v | link::ESDP_SDP1
            } else {
                v
            };
        }
        if off == link::REG_EICS {
            return self.get(REG_EICR);
        }
        self.get(off)
    }

    fn write32(&mut self, off: u64, v: u32) {
        match off {
            sfp::REG_I2CCTL => self.i2c_write(v),
            REG_EERD => {
                if v & super::EERD_START != 0 {
                    let addr = ((v >> super::EERD_ADDR_SHIFT) & 0x3FFF) as u16;
                    let data = self.eeprom.get(&addr).copied().unwrap_or(0xFFFF);
                    self.set(REG_EERD, (u32::from(data) << 16) | super::EERD_DONE);
                }
            }
            phy::REG_MSCA => {
                if v & phy::MSCA_MDI_COMMAND != 0 {
                    self.mdio_command(v);
                }
                self.set(off, v & !phy::MSCA_MDI_COMMAND);
            }
            phy::REG_MSRWD | hic::REG_SWSM | hic::REG_SWFW_SYNC => self.set(off, v),
            _ => {
                self.writes.push((off, v));
                match off {
                    super::REG_CTRL => {
                        self.ctrl_writes.push(v);
                        let v = if self.ctrl_stuck {
                            v
                        } else {
                            v & !link::CTRL_RST_MASK
                        };
                        self.set(off, v);
                    }
                    link::REG_CORECTL => {
                        let held = self.sem_held(hic::GSSR_MAC_CSR_SM);
                        self.corectl.push((v, held));
                        self.set(off, v);
                    }
                    // Write 1 to clear.
                    REG_EICR => {
                        let cur = self.get(off);
                        self.set(off, cur & !v);
                    }
                    link::REG_AUTOC => {
                        self.set(off, v);
                        if self.links_without_kr {
                            let links = if v & link::AUTOC_KR_SUPP == 0 {
                                LINKS_UP | LINKS_SPEED_10000
                            } else {
                                0
                            };
                            self.set(REG_LINKS, links);
                        }
                    }
                    _ => self.set(off, v),
                }
            }
        }
    }
}

/// An SFF-8472 ID page.
fn sfp_page(comp_10g: u8, comp_1g: u8, cable_tech: u8, bitrate: u8, oui: [u8; 3]) -> [u8; 256] {
    let mut p = [0u8; 256];
    p[sfp::SFF_IDENTIFIER as usize] = sfp::SFF_IDENTIFIER_SFP;
    p[sfp::SFF_10GBE_COMP_CODES as usize] = comp_10g;
    p[sfp::SFF_1GBE_COMP_CODES as usize] = comp_1g;
    p[sfp::SFF_CABLE_TECHNOLOGY as usize] = cable_tech;
    p[sfp::SFF_BITRATE_NOMINAL as usize] = bitrate;
    p[sfp::SFF_VENDOR_OUI_BYTE0 as usize] = oui[0];
    p[sfp::SFF_VENDOR_OUI_BYTE1 as usize] = oui[1];
    p[sfp::SFF_VENDOR_OUI_BYTE2 as usize] = oui[2];
    p
}

const OUI_INTEL: [u8; 3] = [0x00, 0x1B, 0x21];
const OUI_FTL: [u8; 3] = [0x00, 0x90, 0x65];

/// Intel dual-rate 10GBASE-SR / 1000BASE-SX optics.
fn intel_sr_page() -> [u8; 256] {
    sfp_page(
        sfp::SFF_10GBASESR_CAPABLE,
        sfp::SFF_1GBASESX_CAPABLE,
        0,
        0x67,
        OUI_INTEL,
    )
}

/// A non-Intel 10GBASE-SR module.
fn other_sr_page() -> [u8; 256] {
    sfp_page(sfp::SFF_10GBASESR_CAPABLE, 0, 0, 0x67, OUI_FTL)
}

/// A passive direct-attach cable from a non-Intel vendor.
fn da_page() -> [u8; 256] {
    sfp_page(0, 0, sfp::SFF_DA_PASSIVE_CABLE, 0x67, OUI_FTL)
}

/// NVM image: an init-sequence list with SR/LR (core 0 and 1) and
/// DA (core 0) entries.
fn seed_init_list(hw: &mut Hw) {
    hw.eeprom.insert(sfp::PHY_INIT_OFFSET_NL, 0x0100);
    for (i, w) in [5u16, 0x0200, 6, 0x0220, 3, 0x0210, 0xFFFF]
        .iter()
        .enumerate()
    {
        hw.eeprom.insert(0x0101 + i as u16, *w);
    }
    for (base, words) in [
        (0x0201u16, &[0x1111u16, 0x2222, 0xFFFF][..]),
        (0x0211, &[0x3333, 0xFFFF][..]),
        (0x0221, &[0x4444, 0xFFFF][..]),
    ] {
        for (i, w) in words.iter().enumerate() {
            hw.eeprom.insert(base + i as u16, *w);
        }
    }
}

/// An 82599 SFP+ port as probe leaves it: AUTOC in 10G SFI, the
/// first reset's values saved, the driver owning the laser.
fn sfp_port(lan_id: u8) -> (Hw, MacInfo) {
    let mut hw = Hw::new();
    hw.set(link::REG_AUTOC, link::AUTOC_LMS_10G_SERIAL);
    hw.set(link::REG_AUTOC2, link::AUTOC2_10G_SFI);
    seed_init_list(&mut hw);
    let mut info = MacInfo::new(IXGBE_DEV_82599EB, lan_id);
    link::run_sync(link::reset_mac(&mut hw, &mut NoDelay, &mut info, false)).expect("reset");
    link::probe_info(&mut hw, &mut NoDelay, &mut info, Some(0));
    (hw, info)
}

/// An X540 port with its PHY at MDIO address 1.
fn x540_port() -> (Hw, MacInfo) {
    let mut hw = Hw::new();
    hw.phy_addr = Some(1);
    let regs = [
        ((phy::MMD_PMAPMD, phy::MDIO_STAT2), 0x8000),
        ((phy::MMD_PMAPMD, phy::MDIO_DEVS1), 0x009A),
        ((phy::MMD_PMAPMD, phy::MDIO_DEVS2), 0xC000),
        ((phy::MMD_PMAPMD, phy::MDIO_DEVID1), 0x0154),
        ((phy::MMD_PMAPMD, phy::MDIO_DEVID2), 0x0203),
        (
            (phy::MMD_PMAPMD, phy::MDIO_SPEED),
            phy::MDIO_SPEED_10G | phy::MDIO_PMA_SPEED_1000 | phy::MDIO_PMA_SPEED_100,
        ),
        (
            (phy::MMD_VEND1, phy::MDIO_CTRL1),
            phy::MDIO_PHY_SET_LOW_POWER_MODE,
        ),
        (
            (phy::MMD_AN, phy::MDIO_AN_ADVERTISE),
            phy::ADVERTISE_100HALF,
        ),
    ];
    for (k, v) in regs {
        hw.phy_regs.insert(k, v);
    }
    let mut info = MacInfo::new(IXGBE_DEV_X540, 0);
    link::run_sync(link::reset_mac(&mut hw, &mut NoDelay, &mut info, false)).expect("reset");
    link::probe_info(&mut hw, &mut NoDelay, &mut info, Some(0));
    (hw, info)
}

/// One link-task pass, one tick (250 ms) after the last.
fn step(hw: &mut Hw, info: &MacInfo, st: &mut LinkState, allow: bool) -> Option<LinkEvent> {
    st.tick = st.tick.wrapping_add(1);
    link::run_sync(link::service_step(hw, &mut NoDelay, info, st, allow))
}

/// Run service steps until one reports an event (or `max` steps).
fn step_until_event(
    hw: &mut Hw,
    info: &MacInfo,
    st: &mut LinkState,
    allow: bool,
    max: u32,
) -> Option<LinkEvent> {
    for _ in 0..max {
        if let Some(e) = step(hw, info, st, allow) {
            return Some(e);
        }
    }
    None
}

// ── Tables ─────────────────────────────────────────────────────────

fn smoke_ixgbe_link_mac_family_table() -> TestResult {
    let m82599 = [
        IXGBE_DEV_82599_KX4,
        IXGBE_DEV_82599_COMBO_BACKPLANE,
        IXGBE_DEV_82599_CX4,
        IXGBE_DEV_82599EB,
        IXGBE_DEV_82599_XAUI_LOM,
        IXGBE_DEV_82599_SFP_EM,
        IXGBE_DEV_82599_KX4_MEZZ,
        IXGBE_DEV_82599_KR,
        IXGBE_DEV_82599_T3_LOM,
        IXGBE_DEV_82599_SFP_FCOE,
        IXGBE_DEV_82599_BACKPLANE_FCOE,
        IXGBE_DEV_82599_SFP_SF_QP,
        IXGBE_DEV_82599_SFP_SF2,
        IXGBE_DEV_82599_LS,
        IXGBE_DEV_82599EN_SFP,
        IXGBE_DEV_82599_QSFP_SF_QP,
    ];
    let x540 = [IXGBE_DEV_X540, IXGBE_DEV_X540_T1];
    for did in m82599 {
        if link::mac_kind(did) != MacKind::Mac82599 {
            return TestResult::Fail("82599 device id not in the 82599 family");
        }
        if super::dcb::rx_pb_size_kb(did) != Some(512) {
            return TestResult::Fail("82599 family RX packet buffer is not 512 KiB");
        }
        if super::dcb::per_tc_pfc_supported(did) || super::wol::is_x540_or_newer(did) {
            return TestResult::Fail("82599 family treated as X540-or-newer");
        }
    }
    for did in x540 {
        if link::mac_kind(did) != MacKind::X540 || link::media_type(did) != MediaType::Copper {
            return TestResult::Fail("X540 device id not an X540 copper part");
        }
        if super::dcb::rx_pb_size_kb(did) != Some(384)
            || !super::dcb::per_tc_pfc_supported(did)
            || !super::wol::is_x540_or_newer(did)
        {
            return TestResult::Fail("X540 family invariants not applied");
        }
    }
    if link::mac_kind(IXGBE_DEV_X550) != MacKind::Other {
        return TestResult::Fail("X550 must keep the generic path");
    }
    // Linux ixgbe_get_media_type_82599.
    let media = [
        (IXGBE_DEV_82599EB, MediaType::Fiber),
        (IXGBE_DEV_82599EN_SFP, MediaType::Fiber),
        (IXGBE_DEV_82599_SFP_SF_QP, MediaType::Fiber),
        (IXGBE_DEV_82599_KR, MediaType::Backplane),
        (IXGBE_DEV_82599_XAUI_LOM, MediaType::Backplane),
        (IXGBE_DEV_82599_CX4, MediaType::Cx4),
        (IXGBE_DEV_82599_T3_LOM, MediaType::Copper),
        (IXGBE_DEV_82599_LS, MediaType::FiberLco),
        (IXGBE_DEV_82599_QSFP_SF_QP, MediaType::FiberQsfp),
    ];
    for (did, want) in media {
        if link::media_type(did) != want {
            return TestResult::Fail("82599 media type mismatch");
        }
    }
    // Every family member is matched, with its own name.
    for did in m82599.iter().chain(x540.iter()) {
        if !super::ALL_DEV_IDS.contains(did) {
            return TestResult::Fail("82599/X540 device id missing from the match table");
        }
        let name = super::name_for(*did);
        if name == "ixgbe" {
            return TestResult::Fail("82599/X540 device id has no name");
        }
        if m82599
            .iter()
            .chain(x540.iter())
            .filter(|d| super::name_for(**d) == name)
            .count()
            != 1
        {
            return TestResult::Fail("two device ids share a name");
        }
    }
    // The `module-only` split is exact: every match-table id is either an
    // 82599/X540 id (the set `ixgbe.ko` binds) or a built-in-only id, never
    // both, so the built-in driver and the module never claim the same id
    // and no id is left unclaimed.
    for did in super::ALL_DEV_IDS {
        let module_id = m82599.contains(did) || x540.contains(did);
        if module_id == super::BUILTIN_ONLY_DEV_IDS.contains(did) {
            return TestResult::Fail("ixgbe module-only id split is not exact");
        }
        if link::mac_kind(*did) == MacKind::Other && module_id {
            return TestResult::Fail("module-bound id has no 82599/X540 MAC");
        }
    }
    if super::ALL_DEV_IDS.len() != m82599.len() + x540.len() + super::BUILTIN_ONLY_DEV_IDS.len() {
        return TestResult::Fail("ixgbe match table has duplicate ids");
    }
    // `ixgbe_is_sfp`: the SFP+ and QSFP+ cages, nothing else.
    let qsfp = MacInfo::new(IXGBE_DEV_82599_QSFP_SF_QP, 0);
    if !qsfp.is_sfp()
        || !qsfp.qsfp_shared_i2c
        || !MacInfo::new(IXGBE_DEV_82599EB, 0).is_sfp()
        || MacInfo::new(IXGBE_DEV_82599EB, 0).qsfp_shared_i2c
        || MacInfo::new(IXGBE_DEV_82599_LS, 0).is_sfp()
        || MacInfo::new(IXGBE_DEV_82599_KR, 0).is_sfp()
    {
        return TestResult::Fail("is_sfp / shared-bus flags wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/ixgbe", smoke_ixgbe_link_mac_family_table);

fn smoke_ixgbe_sfp_classify_and_policy() -> TestResult {
    let c = |c10: u8, c1: u8, tech: u8, br: u8| sfp::classify(c10, c1, tech, br, || 0, || None);
    if c(0, 0, sfp::SFF_DA_PASSIVE_CABLE, 0x67) != Some(SfpType::DaCu)
        || c(sfp::SFF_10GBASELR_CAPABLE, 0, 0, 0x67) != Some(SfpType::SrLr)
        || c(0, sfp::SFF_1GBASET_CAPABLE, 0, 0x0D) != Some(SfpType::Cu1g)
        || c(0, sfp::SFF_1GBASESX_CAPABLE, 0, 0x0D) != Some(SfpType::Sx1g)
        || c(0, sfp::SFF_1GBASELX_CAPABLE, 0, 0x0D) != Some(SfpType::Lx1g)
        || c(0, sfp::SFF_BASEBX10_CAPABLE, 0, 0x0D) != Some(SfpType::Bx1g)
        || c(0, sfp::SFF_BASEBX10_CAPABLE, 0, 0x0C) != Some(SfpType::Unknown)
    {
        return TestResult::Fail("SFP classification mismatch");
    }
    // Active DA: limiting only.
    if sfp::classify(
        0,
        0,
        sfp::SFF_DA_ACTIVE_CABLE,
        0x67,
        || sfp::SFF_DA_SPEC_ACTIVE_LIMITING,
        || None,
    ) != Some(SfpType::DaActLmt)
        || sfp::classify(0, 0, sfp::SFF_DA_ACTIVE_CABLE, 0x67, || 0, || None)
            != Some(SfpType::Unknown)
    {
        return TestResult::Fail("active DA classification mismatch");
    }
    // 10G BX: 12.5 GBd single-mode with >= 1 km; an unreadable
    // length fails the identify.
    if sfp::classify(0, 0, 0, 0x67, || 0, || Some((10, 0))) != Some(SfpType::Bx10g)
        || sfp::classify(0, 0, 0, 0x67, || 0, || Some((0, 10))) != Some(SfpType::Bx10g)
        || sfp::classify(0, 0, 0, 0x67, || 0, || Some((0, 9))) != Some(SfpType::Unknown)
        || sfp::classify(0, 0, 0, 0x67, || 0, || None).is_some()
    {
        return TestResult::Fail("10G BX classification mismatch");
    }
    // Linux enum values: the NVM list keys.
    if SfpType::SrLr.linux_id(0) != Some(5)
        || SfpType::SrLr.linux_id(1) != Some(6)
        || SfpType::DaCu.linux_id(1) != Some(4)
        || SfpType::Lx1g.linux_id(0) != Some(13)
        || SfpType::Bx10g.linux_id(1) != Some(18)
        || SfpType::Unknown.linux_id(0).is_some()
    {
        return TestResult::Fail("SFP type ids differ from Linux enum ixgbe_sfp_type");
    }
    for t in [
        SfpType::DaActLmt,
        SfpType::Cu1g,
        SfpType::Sx1g,
        SfpType::Lx1g,
        SfpType::Bx1g,
        SfpType::Bx10g,
    ] {
        if t.init_seq_type() != SfpType::SrLr {
            return TestResult::Fail("module not initialized with the SR/LR sequence");
        }
    }
    if SfpType::DaCu.init_seq_type() != SfpType::DaCu {
        return TestResult::Fail("DA module remapped");
    }
    let m = |ty, c10, oui, tech| SfpModule {
        identifier: sfp::SFF_IDENTIFIER_SFP,
        ty,
        multispeed: false,
        oui,
        comp_10g: c10,
        comp_1g: 0,
        cable_tech: tech,
    };
    let sr = sfp::SFF_10GBASESR_CAPABLE;
    let other_oui = sfp::SFF_VENDOR_OUI_FTL;
    // Intel optics, any DA, and 1G modules pass; other optics need
    // the NVM bit or the administrator.
    if !sfp::supported(
        &m(SfpType::SrLr, sr, sfp::SFF_VENDOR_OUI_INTEL, 0),
        false,
        false,
    ) || !sfp::supported(
        &m(SfpType::DaCu, 0, other_oui, sfp::SFF_DA_PASSIVE_CABLE),
        false,
        false,
    ) || !sfp::supported(&m(SfpType::Sx1g, 0, other_oui, 0), false, false)
    {
        return TestResult::Fail("supported module rejected");
    }
    if sfp::supported(&m(SfpType::SrLr, sr, other_oui, 0), false, false) {
        return TestResult::Fail("non-Intel optics accepted without opt-in");
    }
    if !sfp::supported(&m(SfpType::SrLr, sr, other_oui, 0), true, false)
        || !sfp::supported(&m(SfpType::SrLr, sr, other_oui, 0), false, true)
    {
        return TestResult::Fail("opt-in did not admit non-Intel optics");
    }
    // No 10G codes and not a 1G/BX type: rejected even with opt-in.
    if sfp::supported(
        &m(SfpType::Unknown, 0, sfp::SFF_VENDOR_OUI_INTEL, 0),
        true,
        true,
    ) {
        return TestResult::Fail("unclassified 1G-less module accepted");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/ixgbe", smoke_ixgbe_sfp_classify_and_policy);

// ── SFP+ over I2C ──────────────────────────────────────────────────

fn smoke_ixgbe_sfp_i2c_identify() -> TestResult {
    let (mut hw, info) = sfp_port(0);
    let id = |hw: &mut Hw, present: bool, allow: bool| {
        link::run_sync(sfp::identify(hw, &mut NoDelay, &info, present, allow))
    };
    // Empty cage: the address is never ACKed.
    if id(&mut hw, false, false) != Err(IdentifyError::NotPresent) {
        return TestResult::Fail("empty cage identified a module");
    }
    // An empty cage gives up after SFP_DETECT_RETRIES transfers.
    hw.i2c_starts = 0;
    let _ = id(&mut hw, false, false);
    let probe_starts = hw.i2c_starts;
    hw.i2c_starts = 0;
    let _ = id(&mut hw, true, false);
    if probe_starts >= hw.i2c_starts {
        return TestResult::Fail("empty-cage probe not shorter than a present-module read");
    }
    hw.insert_module(intel_sr_page());
    match id(&mut hw, false, false) {
        Ok(m) => {
            if m.ty != SfpType::SrLr || !m.multispeed || m.oui != sfp::SFF_VENDOR_OUI_INTEL {
                return TestResult::Fail("Intel dual-rate SR module misread");
            }
        }
        Err(_) => return TestResult::Fail("Intel SR module not identified"),
    }
    hw.insert_module(da_page());
    match id(&mut hw, false, false) {
        Ok(m) if m.ty == SfpType::DaCu && !m.multispeed => {}
        _ => return TestResult::Fail("third-party DA cable not accepted"),
    }
    hw.insert_module(other_sr_page());
    match id(&mut hw, false, false) {
        Err(IdentifyError::Unsupported(m)) if m.oui == sfp::SFF_VENDOR_OUI_FTL => {}
        _ => return TestResult::Fail("third-party optics accepted by default"),
    }
    if !matches!(id(&mut hw, false, true), Ok(m) if m.ty == SfpType::SrLr) {
        return TestResult::Fail("allow_unsupported_sfp did not admit third-party optics");
    }
    let mut qsfp = intel_sr_page();
    qsfp[0] = 0x0D;
    hw.insert_module(qsfp);
    if !matches!(id(&mut hw, false, false), Err(IdentifyError::Unsupported(m)) if m.identifier == 0x0D)
    {
        return TestResult::Fail("non-SFP identifier accepted");
    }
    // Every transfer ran under this port's PHY semaphore, and the
    // semaphore was released after each.
    if hw.i2c_unlocked != 0 {
        return TestResult::Fail("SFP I2C transfer without the PHY semaphore");
    }
    if hw.get(hic::REG_SWFW_SYNC) != 0 || hw.get(hic::REG_SWSM) != 0 {
        return TestResult::Fail("SFP I2C left a semaphore held");
    }
    // Port 1 locks PHY1.
    let (mut hw1, info1) = sfp_port(1);
    if info1.phy_semaphore() != hic::GSSR_PHY1_SM || info.phy_semaphore() != hic::GSSR_PHY0_SM {
        return TestResult::Fail("PHY semaphore not chosen by LAN id");
    }
    hw1.insert_module(intel_sr_page());
    if link::run_sync(sfp::identify(&mut hw1, &mut NoDelay, &info1, false, false)).is_err() {
        return TestResult::Fail("port 1 module not identified");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/ixgbe", smoke_ixgbe_sfp_i2c_identify);

fn smoke_ixgbe_sfp_init_sequence() -> TestResult {
    let (mut hw, info) = sfp_port(0);
    let module = |ty| SfpModule {
        identifier: sfp::SFF_IDENTIFIER_SFP,
        ty,
        multispeed: false,
        oui: sfp::SFF_VENDOR_OUI_INTEL,
        comp_10g: sfp::SFF_10GBASESR_CAPABLE,
        comp_1g: 0,
        cable_tech: 0,
    };
    let setup = |hw: &mut Hw, info: &MacInfo, ty| {
        link::run_sync(sfp::setup_sfp_modules(hw, &mut NoDelay, info, &module(ty)))
    };
    // SR/LR on core 0: its sequence, in order, under MAC_CSR_SM,
    // then a pipeline reset into 10G SFI.
    hw.writes.clear();
    if setup(&mut hw, &info, SfpType::SrLr).is_err() {
        return TestResult::Fail("SR/LR init sequence failed");
    }
    if hw.corectl != [(0x1111, true), (0x2222, true)] {
        return TestResult::Fail("SR/LR init sequence words wrong or written unlocked");
    }
    if hw.get(hic::REG_SWFW_SYNC) != 0 {
        return TestResult::Fail("MAC_CSR_SM left held after the init sequence");
    }
    let autoc_writes = hw.writes_to(link::REG_AUTOC);
    let want = info.orig_autoc | link::AUTOC_LMS_10G_SERIAL;
    if autoc_writes.first() != Some(&want)
        || hw.get(link::REG_AUTOC) & !link::AUTOC_AN_RESTART != want
        || !autoc_writes.iter().any(|v| {
            v & link::AUTOC_LMS_MASK
                == (want ^ (0x4 << link::AUTOC_LMS_SHIFT)) & link::AUTOC_LMS_MASK
        })
    {
        return TestResult::Fail("init sequence did not restart the pipeline in 10G SFI");
    }
    // Active limiting DA and 1G modules use the SR/LR sequence.
    hw.corectl.clear();
    if setup(&mut hw, &info, SfpType::Cu1g).is_err()
        || hw.corectl != [(0x1111, true), (0x2222, true)]
    {
        return TestResult::Fail("1G module not set up with the SR/LR sequence");
    }
    hw.corectl.clear();
    if setup(&mut hw, &info, SfpType::DaCu).is_err() || hw.corectl != [(0x3333, true)] {
        return TestResult::Fail("DA init sequence wrong");
    }
    // Core 1 SR/LR has its own entry.
    let (mut hw1, info1) = sfp_port(1);
    if setup(&mut hw1, &info1, SfpType::SrLr).is_err() || hw1.corectl != [(0x4444, true)] {
        return TestResult::Fail("core 1 SR/LR init sequence wrong");
    }
    // No entry for DA on core 1: unsupported, nothing written.
    hw1.corectl.clear();
    if setup(&mut hw1, &info1, SfpType::DaCu) != Err(LinkError::SfpUnsupported)
        || !hw1.corectl.is_empty()
    {
        return TestResult::Fail("missing init entry not reported unsupported");
    }
    // No list at all.
    hw.eeprom.insert(sfp::PHY_INIT_OFFSET_NL, 0);
    if setup(&mut hw, &info, SfpType::SrLr) != Err(LinkError::SfpInitTable) {
        return TestResult::Fail("missing NVM list not reported");
    }
    // An unclassified (but accepted) module needs no sequence.
    if setup(&mut hw, &info, SfpType::Unknown).is_err() {
        return TestResult::Fail("unknown accepted module failed setup");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/ixgbe", smoke_ixgbe_sfp_init_sequence);

// ── Reset and datapath ─────────────────────────────────────────────

fn smoke_ixgbe_82599_reset_sequence() -> TestResult {
    let mut hw = Hw::new();
    let orig = link::AUTOC_LMS_10G_SERIAL | link::AUTOC_KX4_SUPP;
    hw.set(link::REG_AUTOC, orig);
    hw.set(link::REG_AUTOC2, link::AUTOC2_10G_SFI | 0x1000_0000);
    hw.set(REG_RXCTRL, RXCTRL_RXEN);
    let mut info = MacInfo::new(IXGBE_DEV_82599EB, 0);
    // First reset, link down: LNK_RST, after the PCIe primary
    // disable; AUTOC saved; the NVM's link-disable bits cleared.
    if link::run_sync(link::reset_mac(&mut hw, &mut NoDelay, &mut info, false)).is_err() {
        return TestResult::Fail("82599 reset failed");
    }
    let gio = hw.ctrl_writes.iter().position(|v| *v == link::CTRL_GIO_DIS);
    let rst = hw
        .ctrl_writes
        .iter()
        .position(|v| v & link::CTRL_RST_MASK != 0);
    match (gio, rst) {
        (Some(g), Some(r)) if g < r => {}
        _ => return TestResult::Fail("reset not preceded by the PCIe primary disable"),
    }
    let ctrl = hw.ctrl_writes[rst.unwrap()];
    if ctrl & link::CTRL_LNK_RST == 0 || ctrl & link::CTRL_RST != 0 {
        return TestResult::Fail("link-down 82599 reset did not use LNK_RST");
    }
    if hw.get(REG_RXCTRL) & RXCTRL_RXEN != 0 {
        return TestResult::Fail("stop_adapter left the receiver on");
    }
    let tx5 = tx_queue_regs(5).unwrap();
    let rx5 = rx_queue_regs(5).unwrap();
    if hw.get(tx5.txdctl) != link::TXDCTL_SWFLSH || hw.get(rx5.rxdctl) & link::RXDCTL_SWFLSH == 0 {
        return TestResult::Fail("stop_adapter did not flush every queue");
    }
    if !info.orig_stored
        || info.orig_autoc != orig
        || hw.get(link::REG_AUTOC2) & link::AUTOC2_LINK_DISABLE_MASK != 0
    {
        return TestResult::Fail("first reset did not save AUTOC / clear the link disable");
    }
    // Second reset, link up: CTRL.RST, and the saved AUTOC comes
    // back through the pipeline reset.
    hw.set(REG_LINKS, LINKS_UP | LINKS_SPEED_10000);
    hw.set(link::REG_AUTOC, link::AUTOC_LMS_1G_AN);
    hw.ctrl_writes.clear();
    if link::run_sync(link::reset_mac(&mut hw, &mut NoDelay, &mut info, false)).is_err() {
        return TestResult::Fail("second 82599 reset failed");
    }
    let Some(ctrl) = hw
        .ctrl_writes
        .iter()
        .find(|v| *v & link::CTRL_RST_MASK != 0)
    else {
        return TestResult::Fail("second reset wrote no reset bit");
    };
    if ctrl & link::CTRL_RST == 0 || ctrl & link::CTRL_LNK_RST != 0 {
        return TestResult::Fail("link-up 82599 reset did not use CTRL.RST");
    }
    if hw.get(link::REG_AUTOC) & !link::AUTOC_AN_RESTART != orig || info.orig_autoc != orig {
        return TestResult::Fail("saved AUTOC not restored after reset");
    }
    // Manageability veto: the restore is skipped.
    hw.set(link::REG_MMNGC, link::MMNGC_MNG_VETO);
    hw.set(link::REG_AUTOC, link::AUTOC_LMS_1G_AN);
    let _ = link::run_sync(link::reset_mac(&mut hw, &mut NoDelay, &mut info, false));
    if hw.get(link::REG_AUTOC) != link::AUTOC_LMS_1G_AN {
        return TestResult::Fail("AUTOC written under the manageability veto");
    }
    // A reset that never self-clears.
    hw.ctrl_stuck = true;
    if link::run_sync(link::reset_mac(&mut hw, &mut NoDelay, &mut info, false))
        != Err(LinkError::ResetTimeout)
    {
        return TestResult::Fail("stuck reset not reported");
    }
    // X540: CTRL.RST under the PHY semaphore, then the 384 KiB RX
    // packet buffer.
    let mut x = Hw::new();
    let mut xi = MacInfo::new(IXGBE_DEV_X540_T1, 1);
    if link::run_sync(link::reset_mac(&mut x, &mut NoDelay, &mut xi, false)).is_err() {
        return TestResult::Fail("X540 reset failed");
    }
    if !x.ctrl_writes.iter().any(|v| v & link::CTRL_RST != 0) {
        return TestResult::Fail("X540 reset did not use CTRL.RST");
    }
    if x.get(link::REG_RXPBSIZE0) != link::X540_RX_PB_KB << link::RXPBSIZE_SHIFT {
        return TestResult::Fail("X540 RX packet buffer not sized after reset");
    }
    if x.get(hic::REG_SWFW_SYNC) != 0 {
        return TestResult::Fail("X540 reset left the PHY semaphore held");
    }
    // Other MACs keep the plain LRST|RST reset.
    let mut o = Hw::new();
    let mut oi = MacInfo::new(IXGBE_DEV_X550, 0);
    if link::run_sync(link::reset_mac(&mut o, &mut NoDelay, &mut oi, false)).is_err()
        || o.ctrl_writes != [link::CTRL_RST_MASK]
    {
        return TestResult::Fail("X550 reset sequence changed");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/ixgbe", smoke_ixgbe_82599_reset_sequence);

fn smoke_ixgbe_datapath_enables() -> TestResult {
    let mut hw = Hw::new();
    hw.set(link::REG_RDRXCTL, link::RDRXCTL_RSCFRSTSIZE);
    link::init_datapath(&mut hw);
    let rdrxctl = hw.get(link::REG_RDRXCTL);
    if rdrxctl & link::RDRXCTL_RSCFRSTSIZE != 0
        || rdrxctl & (link::RDRXCTL_RSCACKC | link::RDRXCTL_FCOE_WRFIX | link::RDRXCTL_CRCSTRIP)
            != (link::RDRXCTL_RSCACKC | link::RDRXCTL_FCOE_WRFIX | link::RDRXCTL_CRCSTRIP)
    {
        return TestResult::Fail("RDRXCTL not set as the hardware requires");
    }
    if hw.get(link::REG_DMATXCTL) & link::DMATXCTL_TE == 0
        || hw.get(link::REG_HLREG0) & link::HLREG0_JUMBOEN == 0
        || hw.get(link::REG_RSCDBU) & link::RSCDBU_RSCACKDIS == 0
    {
        return TestResult::Fail("DMATXCTL.TE / HLREG0.JUMBOEN / RSCDBU not set");
    }
    // 82599 RX enable: security block drained around RXEN.
    hw.writes.clear();
    link::enable_rx_dma(&mut hw, &mut NoDelay, MacKind::Mac82599);
    let dis = hw.first_write(link::REG_SECRXCTRL, |v| v & link::SECRXCTRL_RX_DIS != 0);
    let en = hw.first_write(REG_RXCTRL, |v| v & RXCTRL_RXEN != 0);
    let re = hw.first_write(link::REG_SECRXCTRL, |v| v & link::SECRXCTRL_RX_DIS == 0);
    match (dis, en, re) {
        (Some(a), Some(b), Some(c)) if a < b && b < c => {}
        _ => return TestResult::Fail("82599 RXEN not bracketed by the SECRX drain"),
    }
    let mut x = Hw::new();
    link::enable_rx_dma(&mut x, &mut NoDelay, MacKind::X540);
    if !x.writes_to(link::REG_SECRXCTRL).is_empty() || x.get(REG_RXCTRL) & RXCTRL_RXEN == 0 {
        return TestResult::Fail("X540 RX enable wrong");
    }
    // RX queue: tail bumped only after the enable.
    let mut q = Hw::new();
    super::program_rx_queue(&mut q, 3, 0x1_0000, 64, super::SRRCTL_BSIZE_2K);
    let rx = rx_queue_regs(3).unwrap();
    let enable = q.first_write(rx.rxdctl, |v| v & RXDCTL_ENABLE != 0);
    let tail = q.first_write(rx.rdt, |v| v == 63);
    match (enable, tail) {
        (Some(e), Some(t)) if e < t => {}
        _ => return TestResult::Fail("RX tail written before the queue enable"),
    }
    if q.writes_to(rx.rdt).first() != Some(&0) {
        return TestResult::Fail("RX tail not zeroed before the enable");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/ixgbe", smoke_ixgbe_datapath_enables);

fn smoke_ixgbe_82599_swfw_busy() -> TestResult {
    let mut hw = Hw::new();
    // Firmware holds MAC_CSR_SM.
    hw.set(hic::REG_SWFW_SYNC, hic::GSSR_MAC_CSR_SM << 5);
    if link::acquire_swfw_82599(&mut hw, &mut NoDelay, hic::GSSR_MAC_CSR_SM)
        != Err(LinkError::SemaphoreBusy)
    {
        return TestResult::Fail("semaphore held by firmware was granted");
    }
    // Free: granted, then released.
    hw.set(hic::REG_SWFW_SYNC, 0);
    if link::acquire_swfw_82599(&mut hw, &mut NoDelay, hic::GSSR_MAC_CSR_SM).is_err()
        || hw.get(hic::REG_SWFW_SYNC) != hic::GSSR_MAC_CSR_SM
    {
        return TestResult::Fail("free semaphore not granted");
    }
    link::release_swfw_82599(&mut hw, &mut NoDelay, hic::GSSR_MAC_CSR_SM);
    if hw.get(hic::REG_SWFW_SYNC) != 0 || hw.get(hic::REG_SWSM) != 0 {
        return TestResult::Fail("semaphore not released");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/ixgbe", smoke_ixgbe_82599_swfw_busy);

// ── 82599 link ─────────────────────────────────────────────────────

fn smoke_ixgbe_82599_link_modes() -> TestResult {
    let (mut hw, info) = sfp_port(0);
    let sr = SfpModule {
        identifier: sfp::SFF_IDENTIFIER_SFP,
        ty: SfpType::SrLr,
        multispeed: true,
        oui: sfp::SFF_VENDOR_OUI_INTEL,
        comp_10g: sfp::SFF_10GBASESR_CAPABLE,
        comp_1g: sfp::SFF_1GBASESX_CAPABLE,
        cable_tech: 0,
    };
    let lms = |hw: &Hw| hw.get(link::REG_AUTOC) & link::AUTOC_LMS_MASK;
    // Dual-rate module: 10G SFI -> 1G SFI with autoneg.
    if link::run_sync(link::setup_mac_link_82599(
        &mut hw,
        &mut NoDelay,
        &info,
        Some(&sr),
        link::SPEED_1GB_FULL,
        false,
        false,
    ))
    .is_err()
        || lms(&hw) != link::AUTOC_LMS_1G_AN
    {
        return TestResult::Fail("10G SFI -> 1G SFI switch wrong");
    }
    // ... and back.
    if link::run_sync(link::setup_mac_link_82599(
        &mut hw,
        &mut NoDelay,
        &info,
        Some(&sr),
        link::SPEED_10GB_FULL,
        false,
        false,
    ))
    .is_err()
        || lms(&hw) != link::AUTOC_LMS_10G_SERIAL
    {
        return TestResult::Fail("1G SFI -> 10G SFI switch wrong");
    }
    // A single-rate 10G module cannot do 1G or 100M.
    let sr10 = SfpModule {
        multispeed: false,
        comp_1g: 0,
        ..sr
    };
    if link::run_sync(link::setup_mac_link_82599(
        &mut hw,
        &mut NoDelay,
        &info,
        Some(&sr10),
        link::SPEED_100_FULL,
        false,
        false,
    )) != Err(LinkError::NoSpeed)
    {
        return TestResult::Fail("unsupported speed accepted");
    }
    let (caps, an) = match link::link_capabilities_82599(&mut hw, &info, Some(&sr10)) {
        Ok(c) => c,
        Err(_) => return TestResult::Fail("capabilities unreadable"),
    };
    if caps != link::SPEED_10GB_FULL || an {
        return TestResult::Fail("10G SFI capabilities wrong");
    }
    // 1G modules report 1G with autoneg whatever AUTOC says.
    let sx = SfpModule {
        ty: SfpType::Sx1g,
        multispeed: false,
        ..sr
    };
    if link::link_capabilities_82599(&mut hw, &info, Some(&sx)) != Ok((link::SPEED_1GB_FULL, true))
    {
        return TestResult::Fail("1G module capabilities wrong");
    }
    // Backplane: KX4/KX/KR advertisement follows the speed.
    let mut bp = Hw::new();
    bp.set(
        link::REG_AUTOC,
        link::AUTOC_LMS_KX4_KX_KR
            | link::AUTOC_KX4_SUPP
            | link::AUTOC_KX_SUPP
            | link::AUTOC_KR_SUPP,
    );
    let mut bi = MacInfo::new(IXGBE_DEV_82599_KR, 0);
    let _ = link::run_sync(link::reset_mac(&mut bp, &mut NoDelay, &mut bi, false));
    if link::link_capabilities_82599(&mut bp, &bi, None)
        != Ok((link::SPEED_10GB_FULL | link::SPEED_1GB_FULL, true))
    {
        return TestResult::Fail("KX4/KX/KR capabilities wrong");
    }
    // KX/KR autoneg completes at once in the emulation.
    bp.set(REG_LINKS, link::LINKS_KX_AN_COMP);
    if link::run_sync(link::setup_mac_link_82599(
        &mut bp,
        &mut NoDelay,
        &bi,
        None,
        link::SPEED_1GB_FULL,
        true,
        false,
    ))
    .is_err()
    {
        return TestResult::Fail("KX setup failed");
    }
    let autoc = bp.get(link::REG_AUTOC);
    if autoc & link::AUTOC_KX_SUPP == 0 || autoc & (link::AUTOC_KX4_SUPP | link::AUTOC_KR_SUPP) != 0
    {
        return TestResult::Fail("1G-only backplane still advertises 10G");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/ixgbe", smoke_ixgbe_82599_link_modes);

fn smoke_ixgbe_link_check_crosstalk() -> TestResult {
    let (mut hw, info) = sfp_port(0);
    if !info.crosstalk_fix || !info.laser_ctl {
        return TestResult::Fail("82599 SFP+ port without the crosstalk fix / laser control");
    }
    hw.set(REG_LINKS, LINKS_UP | LINKS_SPEED_10000);
    // Empty cage (SDP2 low): a LINKS up is crosstalk.
    if link::run_sync(link::check_link(&mut hw, &mut NoDelay, &info)) != (false, 0) {
        return TestResult::Fail("empty-cage crosstalk reported as link");
    }
    hw.insert_module(intel_sr_page());
    if link::run_sync(link::check_link(&mut hw, &mut NoDelay, &info))
        != (true, link::SPEED_10GB_FULL)
    {
        return TestResult::Fail("real link not reported");
    }
    // The NVM says the board does not need the fix.
    let mut no_fix = Hw::new();
    no_fix.set(REG_LINKS, LINKS_UP | LINKS_SPEED_10000);
    let mut ni = MacInfo::new(IXGBE_DEV_82599EB, 0);
    let _ = link::run_sync(link::reset_mac(&mut no_fix, &mut NoDelay, &mut ni, false));
    link::probe_info(
        &mut no_fix,
        &mut NoDelay,
        &mut ni,
        Some(link::DEVICE_CAPS_NO_CROSSTALK_WR),
    );
    if ni.crosstalk_fix || !link::run_sync(link::check_link(&mut no_fix, &mut NoDelay, &ni)).0 {
        return TestResult::Fail("crosstalk fix applied against the NVM");
    }
    // Manageability firmware owns the laser.
    let mut mng = Hw::new();
    mng.set(link::REG_FWSM, link::FWSM_FW_MODE_PT);
    mng.set(link::REG_MANC, link::MANC_RCV_TCO_EN);
    let mut mi = MacInfo::new(IXGBE_DEV_82599EB, 0);
    link::probe_info(&mut mng, &mut NoDelay, &mut mi, Some(0));
    if mi.laser_ctl {
        return TestResult::Fail("driver took the laser from manageability firmware");
    }
    if link::links_speed(LINKS_UP | super::LINKS_SPEED_1000) != link::SPEED_1GB_FULL
        || link::links_speed(LINKS_UP | super::LINKS_SPEED_100) != link::SPEED_100_FULL
    {
        return TestResult::Fail("LINKS speed decode wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/ixgbe", smoke_ixgbe_link_check_crosstalk);

fn smoke_ixgbe_multispeed_fiber_fallback() -> TestResult {
    let (mut hw, info) = sfp_port(0);
    hw.insert_module(intel_sr_page());
    let module = match link::run_sync(sfp::identify(&mut hw, &mut NoDelay, &info, false, false)) {
        Ok(m) if m.multispeed => m,
        _ => return TestResult::Fail("dual-rate module not identified"),
    };
    let mut st = LinkState::new(&info);
    st.sfp = Some(module);
    // No partner: 10G tried, then 1G, then settle on 10G.
    hw.writes.clear();
    let speeds = link::SPEED_10GB_FULL | link::SPEED_1GB_FULL;
    if link::run_sync(link::setup_multispeed_fiber(
        &mut hw,
        &mut NoDelay,
        &info,
        &mut st,
        speeds,
    ))
    .is_err()
    {
        return TestResult::Fail("multispeed setup failed");
    }
    let esdp = hw.writes_to(link::REG_ESDP);
    let tried_1g = esdp
        .iter()
        .any(|v| v & link::ESDP_SDP5_DIR != 0 && v & link::ESDP_SDP5 == 0);
    let final_esdp = hw.get(link::REG_ESDP);
    if !tried_1g
        || final_esdp & (link::ESDP_SDP5 | link::ESDP_SDP5_DIR)
            != (link::ESDP_SDP5 | link::ESDP_SDP5_DIR)
    {
        return TestResult::Fail("multispeed did not try 1G and fall back to 10G rate select");
    }
    if hw.get(link::REG_AUTOC) & link::AUTOC_LMS_MASK != link::AUTOC_LMS_10G_SERIAL {
        return TestResult::Fail("multispeed fallback left AUTOC off 10G SFI");
    }
    // The laser went dark once to restart the partner's autotry.
    let flaps = esdp.iter().filter(|v| *v & link::ESDP_SDP3 != 0).count();
    if flaps != 1 || st.autotry_restart || final_esdp & link::ESDP_SDP3 != 0 {
        return TestResult::Fail("laser not flapped exactly once and left on");
    }
    // Link at 10G: stops there, never touches 1G.
    hw.set(REG_LINKS, LINKS_UP | LINKS_SPEED_10000);
    hw.writes.clear();
    st.autotry_restart = true;
    if link::run_sync(link::setup_multispeed_fiber(
        &mut hw,
        &mut NoDelay,
        &info,
        &mut st,
        speeds,
    ))
    .is_err()
    {
        return TestResult::Fail("multispeed setup with link failed");
    }
    if hw
        .writes_to(link::REG_ESDP)
        .iter()
        .any(|v| v & link::ESDP_SDP5_DIR != 0 && v & link::ESDP_SDP5 == 0)
    {
        return TestResult::Fail("multispeed tried 1G after 10G linked");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/ixgbe", smoke_ixgbe_multispeed_fiber_fallback);

fn smoke_ixgbe_sfp_service_insert_remove() -> TestResult {
    let (mut hw, info) = sfp_port(0);
    let mut st = LinkState::new(&info);
    // Empty cage: no event, the laser lit.
    if step(&mut hw, &info, &mut st, false).is_some() {
        return TestResult::Fail("empty cage produced an event");
    }
    if !st.laser_on || hw.get(link::REG_ESDP) & link::ESDP_SDP3 != 0 {
        return TestResult::Fail("laser not enabled");
    }
    // Insert Intel optics: found on the next 2 s poll, set up, and
    // the link configured for 10G SFI.
    hw.insert_module(intel_sr_page());
    match step_until_event(&mut hw, &info, &mut st, false, link::SFP_POLL_TICKS + 1) {
        Some(LinkEvent::SfpDetected(m)) if m.ty == SfpType::SrLr => {}
        _ => return TestResult::Fail("inserted module not detected"),
    }
    if hw.corectl != [(0x1111, true), (0x2222, true)] || st.sfp.is_none() || st.need_link_config {
        return TestResult::Fail("detected module not set up and configured");
    }
    if hw.get(link::REG_AUTOC) & link::AUTOC_LMS_MASK != link::AUTOC_LMS_10G_SERIAL {
        return TestResult::Fail("link not configured after detection");
    }
    // Same module again: nothing re-run.
    hw.corectl.clear();
    let _ = step_until_event(&mut hw, &info, &mut st, false, link::SFP_POLL_TICKS + 1);
    if !hw.corectl.is_empty() {
        return TestResult::Fail("unchanged module set up again");
    }
    // Remove (link down): reported once.
    hw.remove_module();
    if step_until_event(&mut hw, &info, &mut st, false, link::SFP_POLL_TICKS + 1)
        != Some(LinkEvent::SfpRemoved)
    {
        return TestResult::Fail("module removal not reported");
    }
    // Third-party optics: rejected and reported once.
    hw.insert_module(other_sr_page());
    match step_until_event(&mut hw, &info, &mut st, false, link::SFP_POLL_TICKS + 1) {
        Some(LinkEvent::SfpUnsupported(m)) if m.oui == sfp::SFF_VENDOR_OUI_FTL => {}
        _ => return TestResult::Fail("unsupported module not reported"),
    }
    if step_until_event(&mut hw, &info, &mut st, false, 3 * link::SFP_POLL_TICKS).is_some()
        || st.sfp.is_some()
    {
        return TestResult::Fail("unsupported module reported twice or configured");
    }
    // The administrator opts in: accepted on the next poll.
    match step_until_event(&mut hw, &info, &mut st, true, link::SFP_POLL_TICKS + 1) {
        Some(LinkEvent::SfpDetected(_)) if st.sfp.is_some() => {}
        _ => return TestResult::Fail("opted-in module not configured"),
    }
    // A reset requests a relink: the module is set up again.
    hw.corectl.clear();
    st.relink(&info);
    let _ = step_until_event(&mut hw, &info, &mut st, true, link::SFP_POLL_TICKS + 1);
    if hw.corectl.is_empty() || st.sfp.is_none() {
        return TestResult::Fail("relink did not redo the module setup");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/ixgbe", smoke_ixgbe_sfp_service_insert_remove);

// ── X540 copper ────────────────────────────────────────────────────

fn smoke_ixgbe_x540_phy_link_setup() -> TestResult {
    let (mut hw, info) = x540_port();
    let mut st = LinkState::new(&info);
    if !st.need_link_config {
        return TestResult::Fail("X540 link config not requested at start");
    }
    if step(&mut hw, &info, &mut st, false).is_some() {
        return TestResult::Fail("X540 link setup reported an error");
    }
    match st.phy {
        Some(p) if p.addr == 1 && p.id == phy::X540_PHY_ID && p.kind == phy::PhyKind::X540 => {}
        _ => return TestResult::Fail("X540 PHY not found at its address"),
    }
    let r = |hw: &Hw, dev, reg| hw.phy_regs.get(&(dev, reg)).copied().unwrap_or(0);
    if r(&hw, phy::MMD_VEND1, phy::MDIO_CTRL1) & phy::MDIO_PHY_SET_LOW_POWER_MODE != 0 {
        return TestResult::Fail("X540 PHY left in low power");
    }
    if r(&hw, phy::MMD_AN, phy::MDIO_AN_10GBT_CTRL) & phy::MDIO_AN_10GBT_CTRL_ADV10G == 0
        || r(&hw, phy::MMD_AN, phy::MII_AUTONEG_VENDOR_PROVISION_1_REG)
            & phy::MII_1GBASE_T_ADVERTISE
            == 0
        // 100M full, plus the full-pause bits `setup_fc` put in the
        // same register (the speed setup keeps them).
        || r(&hw, phy::MMD_AN, phy::MDIO_AN_ADVERTISE)
            != phy::ADVERTISE_100FULL | fc::TAF_SYM_PAUSE | fc::TAF_ASM_PAUSE
    {
        return TestResult::Fail("X540 advertisement wrong");
    }
    if r(&hw, phy::MMD_AN, phy::MDIO_CTRL1) & phy::MDIO_AN_CTRL1_RESTART == 0 {
        return TestResult::Fail("X540 autoneg not restarted");
    }
    if hw.mdio_unlocked != 0 || hw.get(hic::REG_SWFW_SYNC) != 0 {
        return TestResult::Fail("MDIO without the PHY semaphore, or semaphore left held");
    }
    if st.need_link_config || step(&mut hw, &info, &mut st, false).is_some() {
        return TestResult::Fail("X540 link set up twice");
    }
    // Restricted advertisement: 1G only.
    st.advertised = link::SPEED_1GB_FULL;
    st.need_link_config = true;
    let _ = step(&mut hw, &info, &mut st, false);
    if r(&hw, phy::MMD_AN, phy::MDIO_AN_10GBT_CTRL) & phy::MDIO_AN_10GBT_CTRL_ADV10G != 0
        || r(&hw, phy::MMD_AN, phy::MDIO_AN_ADVERTISE) & phy::ADVERTISE_100FULL != 0
    {
        return TestResult::Fail("X540 still advertises speeds outside the request");
    }
    // Manageability veto: advertise, but no autoneg restart.
    hw.phy_regs.insert((phy::MMD_AN, phy::MDIO_CTRL1), 0);
    hw.set(link::REG_MMNGC, link::MMNGC_MNG_VETO);
    st.need_link_config = true;
    let _ = step(&mut hw, &info, &mut st, false);
    if r(&hw, phy::MMD_AN, phy::MDIO_CTRL1) & phy::MDIO_AN_CTRL1_RESTART != 0 {
        return TestResult::Fail("autoneg restarted under the manageability veto");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/ixgbe", smoke_ixgbe_x540_phy_link_setup);

fn smoke_ixgbe_x540_no_phy_retry() -> TestResult {
    let (mut hw, info) = x540_port();
    hw.phy_addr = None;
    let mut st = LinkState::new(&info);
    if step(&mut hw, &info, &mut st, false) != Some(LinkEvent::SetupFailed(LinkError::NoPhy)) {
        return TestResult::Fail("missing PHY not reported");
    }
    if !st.need_link_config {
        return TestResult::Fail("failed setup not kept for retry");
    }
    // Retried every SFP_POLL_TICKS, reported only once.
    for _ in 0..(3 * link::SFP_POLL_TICKS) {
        if step(&mut hw, &info, &mut st, false).is_some() {
            return TestResult::Fail("repeated setup failure reported again");
        }
    }
    // The PHY answers: the next retry succeeds.
    hw.phy_addr = Some(1);
    for _ in 0..=link::SFP_POLL_TICKS {
        let _ = step(&mut hw, &info, &mut st, false);
    }
    if st.need_link_config || st.phy.is_none() || st.last_error.is_some() {
        return TestResult::Fail("PHY setup not retried after it appeared");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/ixgbe", smoke_ixgbe_x540_no_phy_retry);

// ── QSFP+ ──────────────────────────────────────────────────────────

/// An SFF-8436 QSFP+ upper page 00h as the 82599 reads it.
fn qsfp_page(comp_10g: u8, comp_1g: u8, oui: [u8; 3]) -> [u8; 256] {
    let mut p = [0u8; 256];
    p[sfp::SFF_IDENTIFIER as usize] = sfp::SFF_IDENTIFIER_QSFP_PLUS;
    p[sfp::SFF_QSFP_10GBE_COMP as usize] = comp_10g;
    p[sfp::SFF_QSFP_1GBE_COMP as usize] = comp_1g;
    p[sfp::SFF_QSFP_VENDOR_OUI_BYTE0 as usize] = oui[0];
    p[sfp::SFF_QSFP_VENDOR_OUI_BYTE1 as usize] = oui[1];
    p[sfp::SFF_QSFP_VENDOR_OUI_BYTE2 as usize] = oui[2];
    p
}

/// The 82599 QSFP+ port, with ESDP left in the state a previous
/// owner might leave it (pins native, SDP0 an input).
fn qsfp_port() -> (Hw, MacInfo) {
    let mut hw = Hw::new();
    hw.qsfp = true;
    hw.set(
        link::REG_ESDP,
        link::ESDP_SDP1_DIR | link::ESDP_SDP0_NATIVE | link::ESDP_SDP1_NATIVE | link::ESDP_SDP0,
    );
    hw.set(link::REG_AUTOC, link::AUTOC_LMS_10G_SERIAL);
    hw.set(link::REG_AUTOC2, link::AUTOC2_10G_SFI);
    seed_init_list(&mut hw);
    let mut info = MacInfo::new(IXGBE_DEV_82599_QSFP_SF_QP, 0);
    link::run_sync(link::reset_mac(&mut hw, &mut NoDelay, &mut info, false)).expect("reset");
    link::probe_info(&mut hw, &mut NoDelay, &mut info, Some(0));
    (hw, info)
}

fn qsfp_identify(hw: &mut Hw, info: &MacInfo, allow: bool) -> Result<SfpModule, IdentifyError> {
    link::run_sync(sfp::identify(hw, &mut NoDelay, info, false, allow))
}

fn smoke_ixgbe_qsfp_bus_and_identify() -> TestResult {
    let (mut hw, info) = qsfp_port();
    // `ixgbe_init_phy_ops_82599`: SDP0 an output (bus request), SDP1
    // an input (grant), both GPIO, request dropped.
    let esdp = hw.get(link::REG_ESDP);
    if esdp & link::ESDP_SDP0_DIR == 0
        || esdp
            & (link::ESDP_SDP1_DIR
                | link::ESDP_SDP0
                | link::ESDP_SDP0_NATIVE
                | link::ESDP_SDP1_NATIVE)
            != 0
    {
        return TestResult::Fail("QSFP+ bus arbitration pins not set up by the reset");
    }
    if info.media != MediaType::FiberQsfp || info.laser_ctl || !info.crosstalk_fix {
        return TestResult::Fail("QSFP+ port facts wrong (no laser ops, crosstalk fix on)");
    }
    // Intel dual-rate SR: accepted, every byte read under the grant.
    hw.insert_module(qsfp_page(
        sfp::SFF_10GBASESR_CAPABLE,
        sfp::SFF_1GBASESX_CAPABLE,
        OUI_INTEL,
    ));
    let m = match qsfp_identify(&mut hw, &info, false) {
        Ok(m) => m,
        Err(_) => return TestResult::Fail("Intel QSFP+ SR optics not identified"),
    };
    if m.ty != SfpType::SrLr
        || !m.multispeed
        || m.oui != sfp::SFF_VENDOR_OUI_INTEL
        || m.form_factor() != "QSFP+"
    {
        return TestResult::Fail("QSFP+ SR module decoded wrong");
    }
    if hw.qsfp_unarbitrated != 0 || hw.i2c_unlocked != 0 || hw.i2c_starts == 0 {
        return TestResult::Fail("QSFP+ I2C issued without the bus grant or PHY semaphore");
    }
    if hw.get(link::REG_ESDP) & link::ESDP_SDP0 != 0 {
        return TestResult::Fail("QSFP+ bus request left raised");
    }
    // Dual-rate QSFP+ must not autoneg (`get_link_capabilities_82599`).
    match link::link_capabilities_82599(&mut hw, &info, Some(&m)) {
        Ok((caps, false))
            if caps & (link::SPEED_10GB_FULL | link::SPEED_1GB_FULL)
                == link::SPEED_10GB_FULL | link::SPEED_1GB_FULL => {}
        _ => return TestResult::Fail("dual-rate QSFP+ capabilities wrong"),
    }
    // Another vendor's optics: refused unless allowed; any cable is fine.
    hw.insert_module(qsfp_page(sfp::SFF_10GBASESR_CAPABLE, 0, OUI_FTL));
    if !matches!(
        qsfp_identify(&mut hw, &info, false),
        Err(IdentifyError::Unsupported(_))
    ) || qsfp_identify(&mut hw, &info, true).is_err()
    {
        return TestResult::Fail("non-Intel QSFP+ optics policy wrong");
    }
    hw.insert_module(qsfp_page(sfp::SFF_QSFP_DA_PASSIVE_CABLE, 0, OUI_FTL));
    match qsfp_identify(&mut hw, &info, false) {
        Ok(m) if m.ty == SfpType::DaCu && m.is_da() && !m.multispeed => {}
        _ => return TestResult::Fail("QSFP+ passive DA not accepted"),
    }
    // Pre-v3.6 active cable: non-separable 850 nm VCSEL assembly.
    let mut legacy = qsfp_page(0, 0, OUI_FTL);
    legacy[sfp::SFF_QSFP_CONNECTOR as usize] = sfp::SFF_QSFP_CONNECTOR_NOT_SEPARABLE;
    legacy[sfp::SFF_QSFP_CABLE_LENGTH as usize] = 3;
    hw.insert_module(legacy);
    match qsfp_identify(&mut hw, &info, false) {
        Ok(m) if m.ty == SfpType::DaActLmt && m.is_da() => {}
        _ => return TestResult::Fail("legacy QSFP+ active cable not recognized"),
    }
    legacy[sfp::SFF_QSFP_DEVICE_TECH as usize] = 0xA0;
    hw.insert_module(legacy);
    if !matches!(
        qsfp_identify(&mut hw, &info, false),
        Err(IdentifyError::Unsupported(_))
    ) {
        return TestResult::Fail("non-VCSEL legacy QSFP+ assembly accepted");
    }
    // An SFP+ id byte in a QSFP+ cage.
    hw.insert_module(intel_sr_page());
    if !matches!(
        qsfp_identify(&mut hw, &info, false),
        Err(IdentifyError::Unsupported(_))
    ) {
        return TestResult::Fail("non-QSFP+ identifier accepted in the QSFP+ cage");
    }
    // The other owner never grants the bus: nothing is clocked, the
    // request is dropped again, and the cage reads as empty.
    hw.insert_module(qsfp_page(sfp::SFF_10GBASESR_CAPABLE, 0, OUI_INTEL));
    hw.qsfp_grant = false;
    let starts = hw.i2c_starts;
    if !matches!(
        qsfp_identify(&mut hw, &info, false),
        Err(IdentifyError::NotPresent)
    ) || hw.i2c_starts != starts
        || hw.get(link::REG_ESDP) & link::ESDP_SDP0 != 0
    {
        return TestResult::Fail("QSFP+ read without a bus grant");
    }
    // The link service brings the module up and logs it as QSFP+; the
    // dual-rate autotry leaves rate select (SDP5) alone — the module
    // follows the MAC's speed.
    hw.qsfp_grant = true;
    hw.insert_module(qsfp_page(
        sfp::SFF_10GBASESR_CAPABLE,
        sfp::SFF_1GBASESX_CAPABLE,
        OUI_INTEL,
    ));
    let mut st = LinkState::new(&info);
    match step_until_event(&mut hw, &info, &mut st, false, 4) {
        Some(LinkEvent::SfpDetected(m)) if m.form_factor() == "QSFP+" && m.multispeed => {}
        _ => return TestResult::Fail("link service did not bring up the QSFP+ module"),
    }
    if hw
        .first_write(link::REG_ESDP, |v| v & link::ESDP_SDP5_DIR != 0)
        .is_some()
    {
        return TestResult::Fail("rate select driven on QSFP+");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/ixgbe", smoke_ixgbe_qsfp_bus_and_identify);

fn smoke_ixgbe_qsfp_classify() -> TestResult {
    let never = || -> bool { panic!("legacy fields read for a flagged module") };
    if sfp::classify_qsfp(sfp::SFF_QSFP_DA_PASSIVE_CABLE, never) != Some(SfpType::DaCu)
        || sfp::classify_qsfp(sfp::SFF_10GBASESR_CAPABLE, never) != Some(SfpType::SrLr)
        || sfp::classify_qsfp(sfp::SFF_10GBASELR_CAPABLE, never) != Some(SfpType::SrLr)
        || sfp::classify_qsfp(sfp::SFF_QSFP_DA_ACTIVE_CABLE, never) != Some(SfpType::DaActLmt)
        || sfp::classify_qsfp(0, || true) != Some(SfpType::DaActLmt)
        || sfp::classify_qsfp(0, || false).is_some()
    {
        return TestResult::Fail("QSFP+ classification mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/ixgbe", smoke_ixgbe_qsfp_classify);

// ── PCIe primary disable / double reset ────────────────────────────

/// Config space: Device Control 2 and a Device Status that reports
/// pending transactions for the first `pending` reads.
struct FakeCfg {
    devctl2: u16,
    pending: u32,
    status_reads: u32,
    removed: bool,
}

impl link::PciCfg for FakeCfg {
    fn read16(&mut self, offset: u16) -> Option<u16> {
        if self.removed {
            return None;
        }
        match offset {
            link::PCI_DEVICE_CONTROL2 => Some(self.devctl2),
            link::PCI_DEVICE_STATUS => {
                self.status_reads += 1;
                if self.status_reads <= self.pending {
                    Some(link::PCI_DEVICE_STATUS_TRANSACTION_PENDING)
                } else {
                    Some(0)
                }
            }
            _ => Some(0),
        }
    }
}

fn fake_cfg(pending: u32) -> FakeCfg {
    FakeCfg {
        devctl2: 0,
        pending,
        status_reads: 0,
        removed: false,
    }
}

fn reset_with_cfg(hw: &mut Hw, cfg: &mut FakeCfg) -> Result<MacInfo, LinkError> {
    let mut info = MacInfo::new(IXGBE_DEV_82599EB, 0);
    link::run_sync(link::reset_mac_with(
        hw,
        &mut NoDelay,
        cfg,
        &mut info,
        link::ResetArgs::default(),
    ))
    .map(|()| info)
}

fn smoke_ixgbe_reset_pcie_pending() -> TestResult {
    // `ixgbe_pcie_timeout_poll`: 100 µs polls for the completion
    // timeout range, +10%.
    for (range, want) in [
        (0x0u16, 880u32),
        (0x5, 880),
        (link::PCIDEVCTRL2_65_130MS, 1430),
        (link::PCIDEVCTRL2_260_520MS, 5720),
        (link::PCIDEVCTRL2_1_2S, 22_000),
        (link::PCIDEVCTRL2_4_8S, 88_000),
        (link::PCIDEVCTRL2_17_34S, 37_400),
    ] {
        let mut c = fake_cfg(0);
        c.devctl2 = 0xA0 | range;
        if link::pcie_timeout_poll(&mut c) != want {
            return TestResult::Fail("PCIe completion-timeout poll count wrong");
        }
    }
    let rst_writes = |hw: &Hw| {
        hw.ctrl_writes
            .iter()
            .filter(|v| *v & link::CTRL_RST_MASK != 0)
            .count()
    };
    // Primary requests drain: no config poll, no TX flush.
    let mut hw = Hw::new();
    let mut c = fake_cfg(0);
    if reset_with_cfg(&mut hw, &mut c).is_err()
        || c.status_reads != 0
        || !hw.writes_to(link::REG_GCR_EXT).is_empty()
    {
        return TestResult::Fail("clean primary disable polled config space");
    }
    // GIO stays set: wait out the pending transactions, flush the TX
    // path (loopback, buffers cleared, both restored), reset twice.
    let mut hw = Hw::new();
    hw.set(link::REG_STATUS, link::STATUS_GIO);
    hw.set(link::REG_HLREG0, 0x0000_0002);
    hw.set(link::REG_GCR_EXT, 0x0000_0010);
    let mut c = fake_cfg(3);
    if reset_with_cfg(&mut hw, &mut c).is_err() {
        return TestResult::Fail("double reset refused after transactions drained");
    }
    if c.status_reads < 4 {
        return TestResult::Fail("pending transactions not polled");
    }
    if hw.writes_to(link::REG_HLREG0).first() != Some(&(0x2 | link::HLREG0_LPBK))
        || hw.writes_to(link::REG_GCR_EXT) != [0x10 | link::GCR_EXT_BUFFERS_CLEAR, 0x10]
    {
        return TestResult::Fail("clear_tx_pending sequence wrong");
    }
    let lpbk = hw.first_write(link::REG_HLREG0, |v| v & link::HLREG0_LPBK != 0);
    let clear = hw.first_write(link::REG_GCR_EXT, |v| v & link::GCR_EXT_BUFFERS_CLEAR != 0);
    let restore = hw.first_write(link::REG_HLREG0, |v| v == 0x2);
    let rst = hw.first_write(super::REG_CTRL, |v| v & link::CTRL_RST_MASK != 0);
    match (lpbk, clear, restore, rst) {
        (Some(w), Some(x), Some(y), Some(z)) if w < x && x < y && y < z => {}
        _ => return TestResult::Fail("TX flush not before the MAC reset"),
    }
    if rst_writes(&hw) != 2 {
        return TestResult::Fail("double reset not issued");
    }
    // Never drains: the reset is refused, the MAC is not reset.
    let mut hw = Hw::new();
    hw.set(link::REG_STATUS, link::STATUS_GIO);
    let mut c = fake_cfg(u32::MAX);
    if reset_with_cfg(&mut hw, &mut c).err() != Some(LinkError::PciePending) || rst_writes(&hw) != 0
    {
        return TestResult::Fail("stuck PCIe transactions not refused");
    }
    // Surprise removal: nothing to wait for.
    let mut hw = Hw::new();
    hw.set(link::REG_STATUS, link::STATUS_GIO);
    let mut c = fake_cfg(u32::MAX);
    c.removed = true;
    if reset_with_cfg(&mut hw, &mut c).is_err() {
        return TestResult::Fail("removed function blocked the reset");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/ixgbe", smoke_ixgbe_reset_pcie_pending);

// ── TN1010 (82599 T3 LOM) ─────────────────────────────────────────

/// An 82599 T3 LOM with its TN1010 at MDIO address 0.
fn t3_port() -> (Hw, MacInfo, phy::PhyInfo) {
    let mut hw = Hw::new();
    hw.phy_addr = Some(0);
    for (k, v) in [
        ((phy::MMD_PMAPMD, phy::MDIO_STAT2), 0x8000u16),
        ((phy::MMD_PMAPMD, phy::MDIO_DEVS1), 0x009A),
        ((phy::MMD_PMAPMD, phy::MDIO_DEVS2), 0xC000),
        ((phy::MMD_PMAPMD, phy::MDIO_DEVID1), 0x00A1),
        ((phy::MMD_PMAPMD, phy::MDIO_DEVID2), 0x9410),
    ] {
        hw.phy_regs.insert(k, v);
    }
    let mut info = MacInfo::new(IXGBE_DEV_82599_T3_LOM, 0);
    link::probe_info(&mut hw, &mut NoDelay, &mut info, Some(0));
    let p = phy::identify(&mut hw, &mut NoDelay, &info).expect("TN1010");
    (hw, info, p)
}

fn reset_t3(hw: &mut Hw, info: &mut MacInfo, reset_if_overtemp: bool) -> Result<(), LinkError> {
    let args = link::ResetArgs {
        reset_if_overtemp,
        ..link::ResetArgs::default()
    };
    link::run_sync(link::reset_mac_with(
        hw,
        &mut NoDelay,
        &mut link::NoPciCfg,
        info,
        args,
    ))
}

fn smoke_ixgbe_tn_phy_reset_and_overtemp() -> TestResult {
    let (mut hw, mut info, p) = t3_port();
    if p.kind != phy::PhyKind::Tn || !info.temp_sensor {
        return TestResult::Fail("T3 LOM TN1010 / thermal sensor not recognized");
    }
    // The MAC reset resets the PHY once, and the bit self-clears.
    if reset_t3(&mut hw, &mut info, false).is_err() || hw.phy_resets != 1 {
        return TestResult::Fail("TN1010 not reset with the MAC");
    }
    let ctrl = hw.phy_regs.get(&(phy::MMD_PHYXS, phy::MDIO_CTRL1)).copied();
    if ctrl.unwrap_or(phy::MDIO_CTRL1_RESET) & phy::MDIO_CTRL1_RESET != 0 {
        return TestResult::Fail("PHY_XS reset bit left set");
    }
    // Overtemp: the PHY shut itself down; only probe resets it.
    hw.phy_regs.insert(
        (phy::MMD_PMAPMD, phy::TN_LASI_STATUS_REG),
        phy::TN_LASI_STATUS_TEMP_ALARM,
    );
    if !phy::tn_check_overtemp(&mut hw, &mut NoDelay, &info, &p) {
        return TestResult::Fail("TN1010 temperature alarm not seen");
    }
    if reset_t3(&mut hw, &mut info, false).is_err() || hw.phy_resets != 1 {
        return TestResult::Fail("overtemp PHY reset outside probe");
    }
    if reset_t3(&mut hw, &mut info, true).is_err() || hw.phy_resets != 2 {
        return TestResult::Fail("probe did not reset the overtemp PHY");
    }
    // A reset that never completes fails the PHY reset, not the MAC's.
    hw.phy_regs
        .insert((phy::MMD_PMAPMD, phy::TN_LASI_STATUS_REG), 0);
    hw.phy_reset_stuck = true;
    if link::run_sync(phy::reset(&mut hw, &mut NoDelay, &info, &p, false))
        != Err(LinkError::PhyReset)
        || reset_t3(&mut hw, &mut info, false).is_err()
    {
        return TestResult::Fail("stuck PHY reset handling wrong");
    }
    // Manageability veto: no reset.
    hw.phy_reset_stuck = false;
    hw.set(link::REG_MMNGC, link::MMNGC_MNG_VETO);
    let before = hw.phy_resets;
    if link::run_sync(phy::reset(&mut hw, &mut NoDelay, &info, &p, false)).is_err()
        || hw.phy_resets != before
    {
        return TestResult::Fail("PHY reset under manageability veto");
    }
    hw.set(link::REG_MMNGC, 0);
    // `ixgbe_check_overtemp_subtask`: SDP0 or LSC with the link down,
    // then the alarm decides.
    hw.phy_regs.insert(
        (phy::MMD_PMAPMD, phy::TN_LASI_STATUS_REG),
        phy::TN_LASI_STATUS_TEMP_ALARM,
    );
    let mut st = LinkState::new(&info);
    st.phy = Some(p);
    let irq = |hw: &mut Hw, st: &mut LinkState, eicr: u32| {
        link::run_sync(link::irq_step(hw, &mut NoDelay, &info, st, eicr, true)).overheated
    };
    hw.set(REG_LINKS, 0);
    if !irq(&mut hw, &mut st, link::EICR_GPI_SDP0_8259X) || irq(&mut hw, &mut st, 0) {
        return TestResult::Fail("T3 LOM overtemp event not reported on SDP0");
    }
    hw.set(REG_LINKS, LINKS_UP | LINKS_SPEED_10000);
    if irq(&mut hw, &mut st, link::EICR_GPI_SDP0_8259X) || !irq(&mut hw, &mut st, link::EICR_LSC) {
        return TestResult::Fail("T3 LOM overtemp link-state rule wrong");
    }
    hw.phy_regs
        .insert((phy::MMD_PMAPMD, phy::TN_LASI_STATUS_REG), 0);
    hw.set(REG_LINKS, 0);
    if irq(&mut hw, &mut st, link::EICR_GPI_SDP0_8259X) {
        return TestResult::Fail("overtemp reported with the alarm clear");
    }
    // X540: no TN1010 check, no PHY reset with the MAC (`.reset =
    // NULL`); the on-die sensor reports through EICR.TS.
    let (mut xhw, mut xinfo) = x540_port();
    xhw.phy_regs.insert(
        (phy::MMD_PMAPMD, phy::TN_LASI_STATUS_REG),
        phy::TN_LASI_STATUS_TEMP_ALARM,
    );
    let xp = phy::identify(&mut xhw, &mut NoDelay, &xinfo).expect("X540 PHY");
    if phy::tn_check_overtemp(&mut xhw, &mut NoDelay, &xinfo, &xp) || xhw.phy_resets != 0 {
        return TestResult::Fail("X540 treated as a TN1010");
    }
    let mut xst = LinkState::new(&xinfo);
    let ts = link::run_sync(link::irq_step(
        &mut xhw,
        &mut NoDelay,
        &xinfo,
        &mut xst,
        link::EICR_TS,
        true,
    ));
    if ts.overheated {
        return TestResult::Fail("X540 TS reported without the sensor enabled");
    }
    xhw.set(link::REG_FWSM, link::FWSM_TS_ENABLED);
    link::probe_info(&mut xhw, &mut NoDelay, &mut xinfo, Some(0));
    let ts = link::run_sync(link::irq_step(
        &mut xhw,
        &mut NoDelay,
        &xinfo,
        &mut xst,
        link::EICR_TS,
        true,
    ));
    if !xinfo.temp_sensor || !ts.overheated {
        return TestResult::Fail("X540 thermal sensor event not reported");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/ixgbe", smoke_ixgbe_tn_phy_reset_and_overtemp);

// ── SmartSpeed (82599 KR backplane) ────────────────────────────────

fn kr_port(autoc: u32) -> (Hw, MacInfo) {
    let mut hw = Hw::new();
    hw.set(link::REG_AUTOC, autoc);
    let mut info = MacInfo::new(IXGBE_DEV_82599_KR, 0);
    link::run_sync(link::reset_mac(&mut hw, &mut NoDelay, &mut info, false)).expect("reset");
    link::probe_info(&mut hw, &mut NoDelay, &mut info, Some(0));
    (hw, info)
}

const KR_KX4_KX: u32 =
    link::AUTOC_LMS_KX4_KX_KR | link::AUTOC_KX4_SUPP | link::AUTOC_KX_SUPP | link::AUTOC_KR_SUPP;

fn smoke_ixgbe_smartspeed_backplane() -> TestResult {
    let kr_dropped = |hw: &Hw| {
        hw.first_write(link::REG_AUTOC, |v| {
            v & link::AUTOC_KR_SUPP == 0 && v & link::AUTOC_KX4_KX_SUPP_MASK != 0
        })
    };
    // No link at all: full advertisement, then without KR, then KR
    // back.
    let (mut hw, info) = kr_port(KR_KX4_KX);
    let mut st = LinkState::new(&info);
    if step(&mut hw, &info, &mut st, false).is_some() {
        return TestResult::Fail("SmartSpeed setup reported an error");
    }
    let Some(dropped) = kr_dropped(&hw) else {
        return TestResult::Fail("SmartSpeed never dropped KR");
    };
    let restored = hw
        .writes
        .iter()
        .skip(dropped)
        .any(|(o, v)| *o == link::REG_AUTOC && v & link::AUTOC_KR_SUPP != 0);
    if !restored || hw.get(link::REG_AUTOC) & link::AUTOC_KR_SUPP == 0 || st.smart_speed_active {
        return TestResult::Fail("SmartSpeed did not restore KR after failing without it");
    }
    // A channel that only links on KX4: SmartSpeed stays active.
    let (mut hw, info) = kr_port(KR_KX4_KX);
    hw.links_without_kr = true;
    let mut st = LinkState::new(&info);
    let _ = step(&mut hw, &info, &mut st, false);
    if !st.smart_speed_active
        || hw.get(link::REG_AUTOC) & link::AUTOC_KR_SUPP != 0
        || hw.get(REG_LINKS) & LINKS_UP == 0
    {
        return TestResult::Fail("SmartSpeed did not keep the KR-less link");
    }
    // A later setup keeps KR out while SmartSpeed is active.
    if link::run_sync(link::setup_mac_link_82599(
        &mut hw,
        &mut NoDelay,
        &info,
        None,
        link::SPEED_10GB_FULL | link::SPEED_1GB_FULL,
        false,
        true,
    ))
    .is_err()
        || hw.get(link::REG_AUTOC) & link::AUTOC_KR_SUPP != 0
    {
        return TestResult::Fail("KR advertised while SmartSpeed is active");
    }
    // KR alone (nothing to fall back to), or LESM firmware owning the
    // link: no SmartSpeed.
    let kr_only = link::AUTOC_LMS_KX4_KX_KR | link::AUTOC_KR_SUPP;
    let (mut hw, info) = kr_port(kr_only);
    let mut st = LinkState::new(&info);
    let _ = step(&mut hw, &info, &mut st, false);
    if kr_dropped(&hw).is_some()
        || hw
            .first_write(link::REG_AUTOC, |v| v & link::AUTOC_KR_SUPP == 0)
            .is_some()
    {
        return TestResult::Fail("SmartSpeed dropped KR with no KX4/KX to fall back to");
    }
    let (mut hw, mut info) = kr_port(KR_KX4_KX);
    info.lesm = true;
    let mut st = LinkState::new(&info);
    let _ = step(&mut hw, &info, &mut st, false);
    if kr_dropped(&hw).is_some() {
        return TestResult::Fail("SmartSpeed ran under LESM firmware");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/ixgbe", smoke_ixgbe_smartspeed_backplane);

// ── Flow control ───────────────────────────────────────────────────

fn smoke_ixgbe_fc_resolution_and_pause_params() -> TestResult {
    // IEEE 802.3 Annex 28B (`ixgbe_negotiate_fc`), PCS1GANA bits.
    let (s, a) = (fc::PCS1GANA_SYM_PAUSE, fc::PCS1GANA_ASM_PAUSE);
    let neg = |req: FcMode, adv: u32, lp: u32| fc::negotiate_fc(req, adv, lp, s, a, s, a);
    let table = [
        (FcMode::Full, s | a, s, Some(FcMode::Full)),
        (FcMode::RxPause, s | a, s | a, Some(FcMode::RxPause)),
        (FcMode::TxPause, a, s | a, Some(FcMode::TxPause)),
        (FcMode::Full, s | a, a, Some(FcMode::RxPause)),
        (FcMode::Full, a, a, Some(FcMode::None)),
        (FcMode::Full, s, a, Some(FcMode::None)),
        (FcMode::Full, 0, s | a, None),
        (FcMode::Full, s | a, 0, None),
    ];
    for (req, adv, lp, want) in table {
        if neg(req, adv, lp) != want {
            return TestResult::Fail("pause resolution mismatch");
        }
    }
    // ethtool get/set (`ixgbe_get_pauseparam` / `_set_pauseparam`) on
    // SFP+: full pause requested; pause negotiates only at 1G.
    let sfp = MacInfo::new(IXGBE_DEV_82599EB, 0);
    let fcc = fc::FcConfig::new(&sfp);
    // Linux's literal default: negotiation starts disabled where it
    // is supported.
    if fcc.requested_mode != FcMode::Full || !fcc.disable_fc_autoneg {
        return TestResult::Fail("flow-control defaults differ from ixgbe_sw_init");
    }
    let got = fc::get_pause(&sfp, &fcc, None);
    if got.autoneg || !got.rx_pause || !got.tx_pause {
        return TestResult::Fail("get_pause wrong for the default state");
    }
    let p = |autoneg, rx_pause, tx_pause| fc::PauseParams {
        autoneg,
        rx_pause,
        tx_pause,
    };
    let at_10g = Some((true, link::SPEED_10GB_FULL));
    let at_1g = Some((true, link::SPEED_1GB_FULL));
    if fc::set_pause(&sfp, &fcc, p(true, false, false), at_10g).is_ok() {
        return TestResult::Fail("pause autoneg accepted on 10G fiber");
    }
    match fc::set_pause(&sfp, &fcc, p(true, false, false), at_1g) {
        Ok(n) if n.requested_mode == FcMode::Full && !n.disable_fc_autoneg => {}
        _ => return TestResult::Fail("pause autoneg refused on 1G fiber"),
    }
    for (rx, tx, want) in [
        (true, true, FcMode::Full),
        (true, false, FcMode::RxPause),
        (false, true, FcMode::TxPause),
        (false, false, FcMode::None),
    ] {
        match fc::set_pause(&sfp, &fcc, p(false, rx, tx), at_10g) {
            Ok(n) if n.requested_mode == want && n.disable_fc_autoneg => {}
            _ => return TestResult::Fail("forced pause mode wrong"),
        }
    }
    // CX4 cannot negotiate pause; X540 and the T3 LOM can.
    let cx4 = MacInfo::new(IXGBE_DEV_82599_CX4, 0);
    if fc::supports_autoneg_fc(&cx4, None)
        || fc::FcConfig::new(&cx4).disable_fc_autoneg
        || fc::set_pause(&cx4, &fc::FcConfig::new(&cx4), p(true, true, true), None).is_ok()
        || !fc::supports_autoneg_fc(&MacInfo::new(IXGBE_DEV_X540, 0), None)
        || !fc::supports_autoneg_fc(&MacInfo::new(IXGBE_DEV_82599_T3_LOM, 0), None)
        || !fc::supports_autoneg_fc(&MacInfo::new(IXGBE_DEV_82599_KR, 0), at_10g)
    {
        return TestResult::Fail("pause autoneg support table wrong");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/ixgbe",
    smoke_ixgbe_fc_resolution_and_pause_params
);

fn smoke_ixgbe_fc_advertise() -> TestResult {
    let (s, a) = (fc::PCS1GANA_SYM_PAUSE, fc::PCS1GANA_ASM_PAUSE);
    // SFP+: clause-37 pause in PCS1GANA.
    let (mut hw, info) = sfp_port(0);
    let mut fcc = fc::FcConfig::new(&info);
    for (mode, want) in [
        (FcMode::Full, s | a),
        (FcMode::RxPause, s | a),
        (FcMode::TxPause, a),
        (FcMode::None, 0),
    ] {
        fcc.requested_mode = mode;
        if link::run_sync(fc::setup_fc(&mut hw, &mut NoDelay, &info, None, &mut fcc)).is_err()
            || hw.get(fc::REG_PCS1GANA) & (s | a) != want
        {
            return TestResult::Fail("SFP+ pause advertisement wrong");
        }
    }
    hw.set(fc::REG_PCS1GLCTL, fc::PCS1GLCTL_AN_1G_TIMEOUT_EN);
    fcc.strict_ieee = true;
    fcc.requested_mode = FcMode::Full;
    if link::run_sync(fc::setup_fc(&mut hw, &mut NoDelay, &info, None, &mut fcc)).is_err()
        || hw.get(fc::REG_PCS1GLCTL) & fc::PCS1GLCTL_AN_1G_TIMEOUT_EN != 0
    {
        return TestResult::Fail("strict IEEE kept the 1G AN timeout");
    }
    fcc.requested_mode = FcMode::RxPause;
    if link::run_sync(fc::setup_fc(&mut hw, &mut NoDelay, &info, None, &mut fcc))
        != Err(LinkError::FlowControl)
    {
        return TestResult::Fail("strict IEEE accepted RX-only pause");
    }
    // Backplane: clause-73 pause in AUTOC.
    let (mut hw, info) = kr_port(KR_KX4_KX);
    let mut fcc = fc::FcConfig::new(&info);
    if link::run_sync(fc::setup_fc(&mut hw, &mut NoDelay, &info, None, &mut fcc)).is_err()
        || hw.get(link::REG_AUTOC) & (fc::AUTOC_SYM_PAUSE | fc::AUTOC_ASM_PAUSE)
            != fc::AUTOC_SYM_PAUSE | fc::AUTOC_ASM_PAUSE
        || hw.get(link::REG_AUTOC) & KR_KX4_KX != KR_KX4_KX
    {
        return TestResult::Fail("backplane pause advertisement wrong");
    }
    // X540: the PHY's AN advertisement, no PCS1GANA.
    let (mut hw, info) = x540_port();
    let p = phy::identify(&mut hw, &mut NoDelay, &info).expect("X540 PHY");
    let mut fcc = fc::FcConfig::new(&info);
    fcc.requested_mode = FcMode::TxPause;
    let adv = |hw: &Hw| {
        hw.phy_regs
            .get(&(phy::MMD_AN, phy::MDIO_AN_ADVERTISE))
            .copied()
            .unwrap_or(0)
    };
    if link::run_sync(fc::setup_fc(
        &mut hw,
        &mut NoDelay,
        &info,
        Some(&p),
        &mut fcc,
    ))
    .is_err()
        || adv(&hw) & (fc::TAF_SYM_PAUSE | fc::TAF_ASM_PAUSE) != fc::TAF_ASM_PAUSE
        || adv(&hw) & phy::ADVERTISE_100HALF == 0
        || !hw.writes_to(fc::REG_PCS1GANA).is_empty()
    {
        return TestResult::Fail("X540 pause advertisement wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/ixgbe", smoke_ixgbe_fc_advertise);

fn smoke_ixgbe_fc_thresholds_and_enable() -> TestResult {
    use super::dcb::{
        REG_FCCFG, REG_FCRTH_BASE, REG_FCRTL_BASE, REG_FCRTV, REG_FCTTV_BASE, REG_MFLCN,
    };
    // `ixgbe_pbthresh_setup` at MTU 1500: 82599 (512 KiB buffer) and
    // X540 (384 KiB), worked from the ixgbe_type.h delay model.
    let pb512 = [512u32, 0, 0, 0, 0, 0, 0, 0];
    let (h, l, short) = fc::watermarks(MacKind::Mac82599, 1500, 1, &pb512, false);
    if h != [497, 0, 0, 0, 0, 0, 0, 0] || l != [10, 0, 0, 0, 0, 0, 0, 0] || short {
        return TestResult::Fail("82599 pause thresholds wrong");
    }
    let (h, l, _) = fc::watermarks(MacKind::X540, 1500, 1, &[384, 0, 0, 0, 0, 0, 0, 0], false);
    if h[0] != 362 || l[0] != 5 {
        return TestResult::Fail("X540 pause thresholds wrong");
    }
    // SR-IOV's switch adds a frame; a tiny buffer falls back to Linux's
    // frame-plus-one mark and says so.
    if fc::watermarks(MacKind::Mac82599, 1500, 1, &pb512, true).0[0] != 495 {
        return TestResult::Fail("SR-IOV headroom not added");
    }
    let (h, l, short) = fc::watermarks(
        MacKind::Mac82599,
        1500,
        1,
        &[10, 0, 0, 0, 0, 0, 0, 0],
        false,
    );
    if h[0] != 1539 || l[0] != 10 || !short {
        return TestResult::Fail("short packet buffer not handled as Linux does");
    }
    let (h, _, _) = fc::watermarks(MacKind::Mac82599, 1500, 4, &[128; 8], false);
    if h[..4] != [113; 4] || h[4..] != [0; 4] {
        return TestResult::Fail("per-TC thresholds wrong");
    }
    // `ixgbe_fc_enable_generic`, full pause, TC0 only.
    let (mut hw, info) = sfp_port(0);
    hw.set(fc::REG_RXPBSIZE_BASE, 512 << 10);
    let mut fcc = fc::FcConfig::new(&info);
    fcc.high_water[0] = 497;
    fcc.low_water[0] = 10;
    let up10 = (true, link::SPEED_10GB_FULL);
    if fc::fc_enable(&mut hw, &mut NoDelay, &info, None, &mut fcc, up10).is_err() {
        return TestResult::Fail("fc_enable refused valid thresholds");
    }
    if hw.get(REG_MFLCN) != fc::MFLCN_RFCE | fc::MFLCN_DPF
        || hw.get(REG_FCCFG) != fc::FCCFG_TFCE_802_3X
        || hw.get(REG_FCRTL_BASE) != (10 << 10) | fc::FCRTL_XONE
        || hw.get(REG_FCRTH_BASE) != (497 << 10) | fc::FCRTH_FCEN
        || hw.get(REG_FCRTL_BASE + 4) != 0
        || hw.get(REG_FCRTH_BASE + 4) != 0u32.wrapping_sub(24_576)
        || (0..4).any(|i| hw.get(REG_FCTTV_BASE + 4 * i) != 0xFFFF_FFFF)
        || hw.get(REG_FCRTV) != 0x7FFF
    {
        return TestResult::Fail("full-pause registers wrong");
    }
    fcc.requested_mode = FcMode::None;
    let _ = fc::fc_enable(&mut hw, &mut NoDelay, &info, None, &mut fcc, up10);
    if hw.get(REG_MFLCN) != fc::MFLCN_DPF
        || hw.get(REG_FCCFG) != 0
        || hw.get(REG_FCRTL_BASE) != 0
        || hw.get(REG_FCRTH_BASE) != (512 << 10) - 24_576
    {
        return TestResult::Fail("pause-off registers wrong");
    }
    // Invalid settings leave the registers alone.
    fcc.requested_mode = FcMode::Full;
    fcc.current_mode = FcMode::Full;
    fcc.low_water[0] = 0;
    if fc::fc_enable(&mut hw, &mut NoDelay, &info, None, &mut fcc, up10)
        != Err(LinkError::FlowControl)
    {
        return TestResult::Fail("zero XON threshold accepted");
    }
    fcc.low_water[0] = 10;
    fcc.pause_time = 0;
    if fc::fc_enable(&mut hw, &mut NoDelay, &info, None, &mut fcc, up10)
        != Err(LinkError::FlowControl)
    {
        return TestResult::Fail("zero pause time accepted");
    }
    // Negotiated at 1G fiber: we advertise both, the partner ASM only.
    fcc.pause_time = fc::DEFAULT_FCPAUSE;
    fcc.disable_fc_autoneg = false;
    hw.set(
        fc::REG_PCS1GANA,
        fc::PCS1GANA_SYM_PAUSE | fc::PCS1GANA_ASM_PAUSE,
    );
    hw.set(fc::REG_PCS1GANLP, fc::PCS1GANA_ASM_PAUSE);
    hw.set(fc::REG_PCS1GLSTA, fc::PCS1GLSTA_AN_COMPLETE);
    let up1 = (true, link::SPEED_1GB_FULL);
    fc::fc_autoneg(&mut hw, &mut NoDelay, &info, None, &mut fcc, up1);
    if fcc.current_mode != FcMode::RxPause || !fcc.fc_was_autonegged {
        return TestResult::Fail("1G fiber pause not negotiated");
    }
    hw.set(
        fc::REG_PCS1GLSTA,
        fc::PCS1GLSTA_AN_COMPLETE | fc::PCS1GLSTA_AN_TIMED_OUT,
    );
    fc::fc_autoneg(&mut hw, &mut NoDelay, &info, None, &mut fcc, up1);
    if fcc.current_mode != FcMode::Full || fcc.fc_was_autonegged {
        return TestResult::Fail("timed-out 1G AN not falling back to the requested mode");
    }
    // Backplane: clause-73 AN complete and a negotiating partner.
    let (mut bp, binfo) = kr_port(KR_KX4_KX | fc::AUTOC_SYM_PAUSE | fc::AUTOC_ASM_PAUSE);
    let mut bfc = fc::FcConfig::new(&binfo);
    bfc.disable_fc_autoneg = false;
    bp.set(
        REG_LINKS,
        LINKS_UP | LINKS_SPEED_10000 | link::LINKS_KX_AN_COMP,
    );
    let anlp = bp.get(link::REG_ANLP1);
    bp.set(link::REG_ANLP1, anlp | fc::ANLP1_SYM_PAUSE);
    fc::fc_autoneg(&mut bp, &mut NoDelay, &binfo, None, &mut bfc, up10);
    if bfc.fc_was_autonegged {
        return TestResult::Fail("backplane pause negotiated without LINKS2 AN support");
    }
    bp.set(fc::REG_LINKS2, fc::LINKS2_AN_SUPPORTED);
    bfc.requested_mode = FcMode::RxPause;
    fc::fc_autoneg(&mut bp, &mut NoDelay, &binfo, None, &mut bfc, up10);
    if bfc.current_mode != FcMode::RxPause || !bfc.fc_was_autonegged {
        return TestResult::Fail("backplane pause not negotiated");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/ixgbe", smoke_ixgbe_fc_thresholds_and_enable);

fn smoke_ixgbe_fc_link_up_and_rx_drop() -> TestResult {
    use super::dcb::{REG_FCRTH_BASE, REG_MFLCN};
    let (mut hw, info) = sfp_port(0);
    hw.set(fc::REG_RXPBSIZE_BASE, 512 << 10);
    let mut st = LinkState::new(&info);
    let env = fc::FcEnv {
        mtu: 1500,
        num_tc: 1,
        num_rx: 2,
        sriov: false,
        pfc: false,
    };
    let srrctl = |hw: &Hw, q: usize| hw.get(rx_queue_regs(q).expect("rx queue").srrctl);
    // Link down: nothing programmed.
    fc::on_link_change(&mut hw, &mut NoDelay, &info, &mut st, &env);
    if !hw.writes_to(REG_MFLCN).is_empty() || st.fc_applied {
        return TestResult::Fail("pause programmed with the link down");
    }
    // Link up: thresholds, pause, and no RX drop (TX pause relieves).
    st.link_up = true;
    st.link_speed = link::SPEED_10GB_FULL;
    fc::on_link_change(&mut hw, &mut NoDelay, &info, &mut st, &env);
    if !st.fc_applied
        || hw.get(REG_FCRTH_BASE) != (497 << 10) | fc::FCRTH_FCEN
        || srrctl(&hw, 0) & fc::SRRCTL_DROP_EN != 0
    {
        return TestResult::Fail("link-up pause programming wrong");
    }
    let n = hw.writes_to(REG_MFLCN).len();
    fc::on_link_change(&mut hw, &mut NoDelay, &info, &mut st, &env);
    if hw.writes_to(REG_MFLCN).len() != n {
        return TestResult::Fail("pause reprogrammed while the link stayed up");
    }
    // Pause off with two RX queues: drop instead of backing up.
    st.fc_applied = false;
    st.fc.requested_mode = FcMode::None;
    fc::on_link_change(&mut hw, &mut NoDelay, &info, &mut st, &env);
    if srrctl(&hw, 0) & fc::SRRCTL_DROP_EN == 0 || srrctl(&hw, 1) & fc::SRRCTL_DROP_EN == 0 {
        return TestResult::Fail("RX drop not enabled without TX pause");
    }
    // SR-IOV always drops; PFC owns pause (link pause untouched).
    st.link_up = false;
    fc::on_link_change(&mut hw, &mut NoDelay, &info, &mut st, &env);
    st.link_up = true;
    st.fc.requested_mode = FcMode::Full;
    let pfc = fc::FcEnv { pfc: true, ..env };
    let n = hw.writes_to(REG_MFLCN).len();
    fc::on_link_change(&mut hw, &mut NoDelay, &info, &mut st, &pfc);
    if hw.writes_to(REG_MFLCN).len() != n || !st.fc_applied {
        return TestResult::Fail("link pause programmed under PFC");
    }
    st.fc_applied = false;
    let sriov = fc::FcEnv {
        sriov: true,
        num_rx: 1,
        ..env
    };
    fc::on_link_change(&mut hw, &mut NoDelay, &info, &mut st, &sriov);
    if srrctl(&hw, 0) & fc::SRRCTL_DROP_EN == 0 {
        return TestResult::Fail("RX drop not enabled under SR-IOV");
    }
    // The link service advertises pause before the link setup.
    let (mut hw, info) = sfp_port(0);
    hw.insert_module(intel_sr_page());
    let mut st = LinkState::new(&info);
    let _ = step_until_event(&mut hw, &info, &mut st, false, 4);
    let ana = hw.first_write(fc::REG_PCS1GANA, |v| v & fc::PCS1GANA_SYM_PAUSE != 0);
    if ana.is_none() {
        return TestResult::Fail("link service did not advertise pause");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/ixgbe", smoke_ixgbe_fc_link_up_and_rx_drop);

// ── "Other" interrupt causes ───────────────────────────────────────

fn smoke_ixgbe_other_cause_masks() -> TestResult {
    let (mut hw, info) = sfp_port(0);
    let mut st = LinkState::new(&info);
    let base = link::EICR_OTHER | link::EICR_LSC | link::EICR_ECC;
    let sdp = link::EICR_GPI_SDP1_8259X | link::EICR_GPI_SDP2_8259X;
    if link::other_cause_mask(&info, &st) != base | sdp {
        return TestResult::Fail("82599 cause mask wrong");
    }
    st.need_link_update = true;
    if link::other_cause_mask(&info, &st) != (base | sdp) & !link::EICR_LSC {
        return TestResult::Fail("LSC unmasked while a link update is pending");
    }
    st.need_link_update = false;
    let t3 = {
        let (_, i, _) = t3_port();
        i
    };
    if link::other_cause_mask(&t3, &LinkState::new(&t3)) != base | sdp | link::EICR_GPI_SDP0_8259X {
        return TestResult::Fail("T3 LOM thermal cause not unmasked");
    }
    let (mut xhw, mut x540) = x540_port();
    if link::other_cause_mask(&x540, &LinkState::new(&x540)) != base {
        return TestResult::Fail("X540 cause mask wrong");
    }
    xhw.set(link::REG_FWSM, link::FWSM_TS_ENABLED);
    link::probe_info(&mut xhw, &mut NoDelay, &mut x540, Some(0));
    if link::other_cause_mask(&x540, &LinkState::new(&x540)) != base | link::EICR_TS {
        return TestResult::Fail("X540 thermal cause not unmasked");
    }
    let x550 = MacInfo::new(IXGBE_DEV_X550, 0);
    if link::other_cause_mask(&x550, &LinkState::new(&x550)) != 0 {
        return TestResult::Fail("other MACs got link causes");
    }
    // GPIE: MSI-X mode only with a vector; SDP detection either way.
    let gsdp = link::GPIE_SDP1_GPIEN_8259X | link::GPIE_SDP2_GPIEN_8259X;
    let gmsix = link::GPIE_MSIX_MODE | link::GPIE_PBA_SUPPORT | link::GPIE_OCD | link::GPIE_EIAME;
    if link::gpie_value(&info, true) != gmsix | gsdp
        || link::gpie_value(&info, false) != gsdp
        || link::gpie_value(&t3, false) != gsdp | link::GPIE_SDP0_GPIEN_8259X
        || link::gpie_value(&x540, false) != 0
    {
        return TestResult::Fail("GPIE value wrong");
    }
    // Arming: cause 0 routed to entry 0, throttle, auto-mask, unmask.
    link::arm_other_causes(&mut hw, &info, &st, true);
    if hw.get(REG_GPIE) & (gmsix | gsdp) != gmsix | gsdp
        || hw.get(super::queues::REG_IVAR_MISC) != 0x8000
        || hw.get(link::REG_EITR0) != link::OTHER_EITR
        || hw.get(super::REG_EIAM_EX0) != 0xFFFF_FFFF
        || hw.get(link::REG_EIAM_EX1) != 0xFFFF_FFFF
        || hw.get(REG_EIMS) != base | sdp
    {
        return TestResult::Fail("MSI-X link vector arming wrong");
    }
    // Polled: SDP detection on, nothing unmasked.
    let (mut hw, info) = sfp_port(0);
    link::arm_other_causes(&mut hw, &info, &st, false);
    if hw.get(REG_GPIE) != gsdp || !hw.writes_to(REG_EIMS).is_empty() {
        return TestResult::Fail("polled arming wrong");
    }
    // Acknowledge only the link causes: queue and mailbox bits stay.
    let mailbox = 0x0008_0000;
    hw.set(
        REG_EICR,
        link::EICR_LSC | link::EICR_GPI_SDP2_8259X | mailbox | 0x1,
    );
    if link::ack_other_causes(&mut hw) != link::EICR_LSC | link::EICR_GPI_SDP2_8259X
        || hw.get(REG_EICR) != mailbox | 0x1
    {
        return TestResult::Fail("cause acknowledge cleared foreign bits");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/ixgbe", smoke_ixgbe_other_cause_masks);

fn smoke_ixgbe_other_cause_events() -> TestResult {
    let (mut hw, info) = sfp_port(0);
    hw.writes.clear();
    let mut st = LinkState::new(&info);
    st.tick = 100;
    let irq = |hw: &mut Hw, st: &mut LinkState, eicr: u32| {
        link::run_sync(link::irq_step(hw, &mut NoDelay, &info, st, eicr, true))
    };
    // LSC: wait for link with LSC masked.
    let _ = irq(&mut hw, &mut st, link::EICR_LSC);
    if !st.need_link_update || st.lsc_tick != 100 || hw.writes_to(REG_EIMC) != [link::EICR_LSC] {
        return TestResult::Fail("LSC not masked pending the link update");
    }
    st.tick = 100 + link::TRY_LINK_TIMEOUT_TICKS - 1;
    link::finish_link_update(&mut hw, &mut st, true);
    if !st.need_link_update || !hw.writes_to(REG_EIMS).is_empty() {
        return TestResult::Fail("LSC unmasked before link or timeout");
    }
    st.tick += 1;
    link::finish_link_update(&mut hw, &mut st, true);
    if st.need_link_update || hw.writes_to(REG_EIMS) != [link::EICR_LSC] {
        return TestResult::Fail("LSC not unmasked after the try-link timeout");
    }
    let _ = irq(&mut hw, &mut st, link::EICR_LSC);
    st.link_up = true;
    link::finish_link_update(&mut hw, &mut st, true);
    if st.need_link_update {
        return TestResult::Fail("LSC not unmasked at link up");
    }
    // SDP1: the module's signal changed — redo the (multispeed) setup
    // without re-arming the laser flap (which would raise SDP1 again).
    st.need_link_config = false;
    st.autotry_restart = false;
    let _ = irq(&mut hw, &mut st, link::EICR_GPI_SDP1_8259X);
    if !st.need_link_config || st.autotry_restart {
        return TestResult::Fail("SDP1 link-setup restart wrong");
    }
    // ECC asks for a reset.
    let out = irq(&mut hw, &mut st, link::EICR_ECC);
    if !out.reset_requested || out.overheated {
        return TestResult::Fail("ECC error did not request a reset");
    }
    // SDP2 means nothing on a non-SFP port.
    let (mut khw, kinfo) = kr_port(KR_KX4_KX);
    let mut kst = LinkState::new(&kinfo);
    kst.need_link_config = false;
    let _ = link::run_sync(link::irq_step(
        &mut khw,
        &mut NoDelay,
        &kinfo,
        &mut kst,
        link::EICR_GPI_SDP2_8259X | link::EICR_GPI_SDP1_8259X,
        true,
    ));
    if kst.sfp_needs_reset || kst.need_link_config {
        return TestResult::Fail("SFP pins acted on a backplane port");
    }
    // End to end: a configured module with link up is not polled; its
    // removal arrives as SDP2 and is acted on at the next pass.
    let (mut hw, info) = sfp_port(0);
    hw.insert_module(intel_sr_page());
    let mut st = LinkState::new(&info);
    if !matches!(
        step_until_event(&mut hw, &info, &mut st, false, 4),
        Some(LinkEvent::SfpDetected(_))
    ) {
        return TestResult::Fail("module not brought up");
    }
    st.link_up = true;
    hw.remove_module();
    // Within the 2 s poll period, nothing notices without the pin.
    if step(&mut hw, &info, &mut st, false).is_some() {
        return TestResult::Fail("removal seen without the SDP2 event");
    }
    let _ = link::run_sync(link::irq_step(
        &mut hw,
        &mut NoDelay,
        &info,
        &mut st,
        link::EICR_GPI_SDP2_8259X,
        true,
    ));
    if step(&mut hw, &info, &mut st, false) != Some(LinkEvent::SfpRemoved) {
        return TestResult::Fail("SDP2 did not trigger module detection");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/ixgbe", smoke_ixgbe_other_cause_events);

// ── WoL keeps the link mode ────────────────────────────────────────

fn smoke_ixgbe_wol_keeps_link_mode() -> TestResult {
    // The link runs at 1G (AN) when the reset comes; a port that wakes
    // on LAN keeps that mode (`ixgbe_reset_hw_82599`'s curr_lms rule).
    let lms = |info: &MacInfo| info.orig_autoc & link::AUTOC_LMS_MASK;
    for (wol, want) in [
        (false, link::AUTOC_LMS_10G_SERIAL),
        (true, link::AUTOC_LMS_1G_AN),
    ] {
        let (mut hw, mut info) = sfp_port(0);
        let autoc = hw.get(link::REG_AUTOC);
        hw.set(
            link::REG_AUTOC,
            (autoc & !link::AUTOC_LMS_MASK) | link::AUTOC_LMS_1G_AN,
        );
        info.wol_enabled = wol;
        if link::run_sync(link::reset_mac(&mut hw, &mut NoDelay, &mut info, false)).is_err()
            || lms(&info) != want
        {
            return TestResult::Fail("WoL link-mode preservation wrong");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/ixgbe", smoke_ixgbe_wol_keeps_link_mode);

// ── System sleep ───────────────────────────────────────────────────

fn suspend_link(hw: &mut Hw, info: &MacInfo, st: &mut LinkState, wake: bool) {
    link::run_sync(super::pm::suspend_link(hw, &mut NoDelay, info, st, wake));
}

/// `__ixgbe_shutdown` on the 82599: the optics stay lit and the link stays up
/// in D3 only for a port that wakes the system.
fn smoke_ixgbe_82599_link_in_a_sleep() -> TestResult {
    let d3 = |hw: &Hw| hw.get(link::REG_AUTOC2) & link::AUTOC2_LINK_DISABLE_MASK;
    let dark = |hw: &Hw| hw.get(link::REG_ESDP) & link::ESDP_SDP3 != 0;
    let (mut hw, mut info) = sfp_port(0);
    let mut st = LinkState::new(&info);
    if !info.laser_ctl {
        return TestResult::Fail("the driver does not own the laser");
    }
    hw.eeprom
        .insert(link::EEPROM_CTRL_2, link::EEPROM_CCD_BIT | 0x100);
    suspend_link(&mut hw, &info, &mut st, true);
    if dark(&hw) || !st.laser_on || d3(&hw) != 0 {
        return TestResult::Fail("a port that wakes lost its link");
    }
    suspend_link(&mut hw, &info, &mut st, false);
    if !dark(&hw) || st.laser_on || d3(&hw) != 0x5000_0000 {
        return TestResult::Fail("a port that does not wake kept its link");
    }
    // The reset of the resume lets the link up again, and the link service
    // lights the optics.
    if link::run_sync(link::reset_mac(&mut hw, &mut NoDelay, &mut info, false)).is_err() {
        return TestResult::Fail("reset after the sleep");
    }
    st.relink(&info);
    let _ = step(&mut hw, &info, &mut st, false);
    if dark(&hw) || !st.laser_on || d3(&hw) != 0 {
        return TestResult::Fail("the link did not come back");
    }
    // A core clock that runs on, or a firmware that uses the port.
    hw.eeprom.insert(link::EEPROM_CTRL_2, 0x100);
    suspend_link(&mut hw, &info, &mut st, false);
    if d3(&hw) != 0 {
        return TestResult::Fail("link dropped without the EEPROM bit");
    }
    hw.eeprom.insert(link::EEPROM_CTRL_2, link::EEPROM_CCD_BIT);
    hw.set(link::REG_FWSM, link::FWSM_FW_MODE_PT);
    suspend_link(&mut hw, &info, &mut st, false);
    if d3(&hw) != 0 {
        return TestResult::Fail("link dropped under the firmware");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/ixgbe", smoke_ixgbe_82599_link_in_a_sleep);

/// `ixgbe_down`: the receiver, the interrupts, the transmitter, then the reset.
/// The wake-up filters come after it, as it takes them away.
fn smoke_ixgbe_sleep_resets_the_mac() -> TestResult {
    use super::queues::QueueConfig;
    use super::{pm, wol, REG_CTRL, REG_FCTRL, TXDCTL_ENABLE};
    let queues = QueueConfig {
        num_tx: 2,
        num_rx: 2,
        ring_len: 32,
    };
    let (Some(rx), Some(tx)) = (rx_queue_regs(1), tx_queue_regs(1)) else {
        return TestResult::Fail("no second queue");
    };
    let (mut hw, mut info) = sfp_port(0);
    for (reg, value) in [
        (REG_LINKS, LINKS_UP),
        (REG_RXCTRL, RXCTRL_RXEN),
        (rx.rxdctl, RXDCTL_ENABLE | 7),
        (tx.txdctl, TXDCTL_ENABLE | 7),
        (link::REG_DMATXCTL, link::DMATXCTL_TE),
    ] {
        hw.set(reg, value);
    }
    hw.writes.clear();
    hw.ctrl_writes.clear();
    let wake = Some(wol::WolConfig::magic_only());
    link::run_sync(link::stop_queues(
        &mut hw,
        &mut NoDelay,
        &mut link::NoPciCfg,
        &queues,
    ));
    if link::run_sync(link::reset_mac(&mut hw, &mut NoDelay, &mut info, false)).is_err() {
        return TestResult::Fail("no reset");
    }
    pm::set_wake(&mut hw, wake);

    let first = |reg: u64, want: &dyn Fn(u32) -> bool| hw.first_write(reg, want);
    let steps = [
        first(REG_RXCTRL, &|v| v & RXCTRL_RXEN == 0),
        first(rx.rxdctl, &|v| v == link::RXDCTL_SWFLSH | 7),
        first(REG_EIMC, &|v| v == u32::MAX),
        first(tx.txdctl, &|v| v == link::TXDCTL_SWFLSH),
        first(link::REG_DMATXCTL, &|v| v & link::DMATXCTL_TE == 0),
        first(REG_CTRL, &|v| v & link::CTRL_RST != 0),
        first(REG_FCTRL, &|v| v == 0x3500),
        first(wol::REG_WUFC, &|v| v == 2),
    ];
    if steps.iter().any(Option::is_none) || !steps.is_sorted() {
        return TestResult::Fail("not the order of ixgbe_down");
    }

    // A queue that never stops is waited for 100 us, if the bus lets a read take
    // no longer.
    struct Stuck;
    impl RegBank for Stuck {
        fn read32(&self, _: u64) -> u32 {
            u32::MAX
        }
        fn write32(&mut self, _: u64, _: u32) {}
    }
    struct Timeout;
    impl link::PciCfg for Timeout {
        fn read16(&mut self, _: u16) -> Option<u16> {
            Some(link::PCIDEVCTRL2_50_100US)
        }
    }
    #[derive(Default)]
    struct Waited(u32);
    impl Delay for Waited {
        fn udelay(&mut self, us: u32) {
            self.0 += us;
        }
        fn msleep(&mut self, ms: u32) -> impl Future<Output = ()> + Send {
            self.0 += ms * 1000;
            core::future::ready(())
        }
    }
    let mut waited = Waited::default();
    link::run_sync(link::stop_queues(
        &mut Stuck,
        &mut waited,
        &mut Timeout,
        &queues,
    ));
    if waited.0 != 200 {
        return TestResult::Fail("wrong wait for the queues");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/ixgbe", smoke_ixgbe_sleep_resets_the_mac);

/// `ixgbe_set_copper_phy_power` on the X540 and the X550.
fn smoke_ixgbe_copper_phy_in_a_sleep() -> TestResult {
    let low = |hw: &Hw| {
        let ctrl1 = hw.phy_regs.get(&(phy::MMD_VEND1, phy::MDIO_CTRL1));
        ctrl1.is_some_and(|v| v & phy::MDIO_PHY_SET_LOW_POWER_MODE != 0)
    };
    for did in [IXGBE_DEV_X540, IXGBE_DEV_X550] {
        let (mut hw, _) = x540_port();
        let info = MacInfo::new(did, 0);
        let mut st = LinkState::new(&info);
        hw.phy_regs.insert((phy::MMD_VEND1, phy::MDIO_CTRL1), 0);
        suspend_link(&mut hw, &info, &mut st, true);
        if low(&hw) {
            return TestResult::Fail("the PHY of a port that wakes went off");
        }
        hw.set(link::REG_FWSM, link::FWSM_FW_MODE_PT);
        suspend_link(&mut hw, &info, &mut st, false);
        if low(&hw) {
            return TestResult::Fail("the PHY went off under the firmware");
        }
        hw.set(link::REG_FWSM, 0);
        suspend_link(&mut hw, &info, &mut st, false);
        if !low(&hw) || st.phy.is_none() {
            return TestResult::Fail("the PHY of a port that does not wake stayed on");
        }
        // The link service of the X540; the X550 has none.
        if phy::restart_x550(&mut hw, &mut NoDelay, &info, &mut st.phy).is_err() {
            return TestResult::Fail("X550 PHY restart");
        }
        let _ = step(&mut hw, &info, &mut st, false);
        let an = hw.phy_regs.get(&(phy::MMD_AN, phy::MDIO_CTRL1)).copied();
        if low(&hw) || an.unwrap_or(0) & phy::MDIO_AN_CTRL1_RESTART == 0 {
            return TestResult::Fail("the PHY did not come back");
        }
        if hw.mdio_unlocked != 0 || hw.get(hic::REG_SWFW_SYNC) != 0 {
            return TestResult::Fail("MDIO without the PHY semaphore, or semaphore left held");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/ixgbe", smoke_ixgbe_copper_phy_in_a_sleep);
