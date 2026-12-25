// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2003-2006 David Hollis <dhollis@davehollis.com>
// Copyright (C) 2005 Phil Chang <pchang23@sbcglobal.net>
// Copyright (C) 2006 James Painter <jamie.painter@iname.com>
// Copyright (c) 2002-2003 TiVo Inc.
// Copyright (C) 2012 OMICRON electronics GmbH
// Linux sources for this file:
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/net/usb/asix_common.c
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/net/usb/asix_devices.c
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/net/usb/ax88172a.c
// Modified 2026-12-24: rewritten in Rust for NARF; one task owns the chip, so
// nothing here locks, and what the four chips do differently is told apart by
// their family instead of by tables of functions.
// Linux kernel credits: see LICENSES.md.

//! The adapter's registers, and what is done with them: bringing each of the
//! four chips up, following the link, filters, the EEPROM and power.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::task::Waker;

use async_trait::async_trait;
use narf_drivers_net_core::publish::LinkSample;
use narf_net::iface::LinkDuplex;
use narf_net::nic::{LinkKsettings, LinkKsettingsSet, Pause, PORT_TP};

use super::hw::{self, cmd, gpio, medium, rx_ctl, swreset, Family, Filter, Model};
use super::phy::{self, mii, mii_link, mii_restart, mii_set, mii_status, mode, Phy};
use crate::device::UsbError;

/// The endpoints an adapter has besides the control endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pipe {
    /// Received frames (bulk).
    In,
    /// Frames to send (bulk).
    Out,
    /// The link's state (interrupt).
    Status,
}

/// The way to the device. The driver knows only this, so a model can stand
/// in for an adapter.
#[async_trait]
pub trait Bus: core::fmt::Debug + Send + Sync {
    /// A vendor request with an answer; its length is returned.
    async fn read(
        &self,
        request: u8,
        value: u16,
        index: u16,
        data: &mut [u8],
    ) -> core::result::Result<usize, UsbError>;
    /// A vendor request.
    async fn write(
        &self,
        request: u8,
        value: u16,
        index: u16,
        data: &[u8],
    ) -> core::result::Result<(), UsbError>;
    async fn sleep_ms(&self, ms: u64);
    /// Let the device wake the host, or no longer.
    async fn set_wakeup(&self, on: bool) -> core::result::Result<(), UsbError>;

    /// The largest packet of [`Pipe::Out`].
    fn max_packet(&self) -> usize;
    /// Bytes that may wait to be sent.
    fn queue_bytes(&self) -> usize;
    /// There is a [`Pipe::Status`].
    fn has_status(&self) -> bool;

    /// Begin a transfer: of `data` on [`Pipe::Out`], else of up to `length`
    /// bytes. A pipe has one at a time. One whose stop failed is still there.
    fn begin(&self, pipe: Pipe, data: &[u8], length: usize) -> core::result::Result<(), UsbError>;
    /// The bytes of the transfer, once it is over.
    fn poll(&self, pipe: Pipe, into: &mut [u8]) -> core::result::Result<Option<usize>, UsbError>;
    /// Take the transfer back, if there is one. That of a halted pipe goes
    /// when it is cleared.
    async fn stop(&self, pipe: Pipe) -> core::result::Result<(), UsbError>;
    /// The pipe carries nothing until it is cleared.
    fn halted(&self, pipe: Pipe) -> bool;
    async fn clear_halt(&self, pipe: Pipe) -> core::result::Result<(), UsbError>;
    /// Have `waker` woken when a transfer of `pipe` ends.
    fn watch(&self, pipe: Pipe, waker: &Waker);
    /// Whether that will happen, and not only looking shows the end.
    fn heard(&self, pipe: Pipe) -> bool;
    fn unwatch(&self, pipe: Pipe);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AsixError {
    /// The transfer failed.
    Usb(UsbError),
    /// The device answered less than was asked for.
    Short,
    /// It did not get ready.
    Timeout,
    /// There is no PHY where one should be.
    NoPhy,
    /// The request makes no sense.
    Invalid,
    /// This chip can't.
    Unsupported,
    /// The device is gone.
    Gone,
}

impl From<UsbError> for AsixError {
    fn from(e: UsbError) -> Self {
        match e {
            UsbError::StaleSlot => Self::Gone,
            UsbError::Timeout => Self::Timeout,
            e => Self::Usb(e),
        }
    }
}

pub type Result<T> = core::result::Result<T, AsixError>;

// ── registers ─────────────────────────────────────────────────────────

/// The register functions of `asix_common.c`.
#[derive(Clone, Debug)]
pub struct Regs {
    pub bus: Arc<dyn Bus>,
}

impl Regs {
    /// `asix_read_cmd`.
    pub async fn read(&self, request: u8, value: u16, index: u16, data: &mut [u8]) -> Result<()> {
        let n = self.bus.read(request, value, index, data).await?;
        if n < data.len() {
            return Err(AsixError::Short);
        }
        Ok(())
    }
    async fn read_u8(&self, request: u8) -> Result<u8> {
        let mut b = [0u8; 1];
        self.read(request, 0, 0, &mut b).await?;
        Ok(b[0])
    }
    async fn read_u16(&self, request: u8, value: u16, index: u16) -> Result<u16> {
        let mut b = [0u8; 2];
        self.read(request, value, index, &mut b).await?;
        Ok(u16::from_le_bytes(b))
    }
    /// `asix_write_cmd`.
    pub async fn write(&self, request: u8, value: u16, index: u16, data: &[u8]) -> Result<()> {
        Ok(self.bus.write(request, value, index, data).await?)
    }
    /// `asix_write_cmd` with nothing but a value.
    pub async fn set(&self, request: u8, value: u16) -> Result<()> {
        self.write(request, value, 0, &[]).await
    }

    /// `asix_check_host_enable`: take the MII bus from the chip.
    async fn take_mii(&self) -> Result<()> {
        const TRIES: usize = 30;
        for _ in 0..TRIES {
            match self.set(cmd::SET_SW_MII, 0).await {
                Err(e @ (AsixError::Gone | AsixError::Timeout)) => return Err(e),
                _ => self.bus.sleep_ms(1).await,
            }
            match self.read_u8(cmd::STATMNGSTS_REG).await {
                Err(AsixError::Gone) => return Err(AsixError::Gone),
                Ok(status) if status & hw::HOST_EN != 0 => return Ok(()),
                _ => {}
            }
        }
        Err(AsixError::Timeout)
    }

    /// `asix_mdio_read`.
    pub async fn mdio_read(&self, phy: u8, reg: u8) -> Result<u16> {
        self.take_mii().await?;
        let value = self
            .read_u16(cmd::READ_MII_REG, u16::from(phy), u16::from(reg))
            .await?;
        self.set(cmd::SET_HW_MII, 0).await?;
        Ok(value)
    }

    /// `asix_mdio_write`.
    pub async fn mdio_write(&self, phy: u8, reg: u8, value: u16) -> Result<()> {
        self.take_mii().await?;
        self.write(
            cmd::WRITE_MII_REG,
            u16::from(phy),
            u16::from(reg),
            &value.to_le_bytes(),
        )
        .await?;
        self.set(cmd::SET_HW_MII, 0).await
    }

    /// `asix_read_phy_addr`.
    async fn phy_addr(&self, internal: bool) -> Result<u8> {
        const PHY_MAX_ADDR: u8 = 32;
        let mut b = [0u8; 2];
        self.read(cmd::READ_PHY_ID, 0, 0, &mut b).await?;
        let addr = b[usize::from(internal)];
        if addr >= PHY_MAX_ADDR {
            return Err(AsixError::NoPhy);
        }
        Ok(addr)
    }

    async fn sw_reset(&self, flags: u16) -> Result<()> {
        self.set(cmd::SW_RESET, flags).await
    }
    /// `asix_write_gpio`.
    async fn gpio(&self, value: u16, sleep: u64) -> Result<()> {
        let r = self.set(cmd::WRITE_GPIOS, value).await;
        self.bus.sleep_ms(sleep).await;
        r
    }
    async fn medium(&self) -> Result<u16> {
        self.read_u16(cmd::READ_MEDIUM_STATUS, 0, 0).await
    }
    async fn set_medium(&self, mode: u16) -> Result<()> {
        self.set(cmd::WRITE_MEDIUM_MODE, mode).await
    }
    async fn set_rx_ctl(&self, mode: u16) -> Result<()> {
        self.set(cmd::WRITE_RX_CTL, mode).await
    }
    async fn set_ipg(&self) -> Result<()> {
        self.write(cmd::WRITE_IPG0, hw::IPG01_DEFAULT, hw::IPG2_DEFAULT, &[])
            .await
    }

    /// `asix_get_eeprom`. `offset` and `len` are inside the EEPROM.
    pub async fn read_eeprom(&self, offset: u32, len: u32) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(len as usize + 2);
        for word in offset / 2..(offset + len).div_ceil(2) {
            let mut b = [0u8; 2];
            self.read(cmd::READ_EEPROM, word as u16, 0, &mut b).await?;
            out.extend_from_slice(&b);
        }
        out.drain(..(offset & 1) as usize);
        out.truncate(len as usize);
        Ok(out)
    }

    /// `asix_set_eeprom`.
    pub async fn write_eeprom(&self, offset: u32, data: &[u8]) -> Result<()> {
        let end = offset + data.len() as u32;
        // The other halves of the words that are written in part.
        let mut bytes = Vec::with_capacity(data.len() + 2);
        if offset & 1 != 0 {
            bytes.extend(self.read_eeprom(offset - 1, 1).await?);
        }
        bytes.extend_from_slice(data);
        if end & 1 != 0 {
            bytes.extend(self.read_eeprom(end, 1).await?);
        }
        self.set(cmd::WRITE_ENABLE, 0).await?;
        self.bus.sleep_ms(20).await;
        for (word, b) in (offset / 2..).zip(bytes.chunks_exact(2)) {
            let value = u16::from_le_bytes([b[0], b[1]]);
            self.write(cmd::WRITE_EEPROM, word as u16, value, &[])
                .await?;
            self.bus.sleep_ms(20).await;
        }
        self.set(cmd::WRITE_DISABLE, 0).await
    }
}

// ── the chip ──────────────────────────────────────────────────────────

/// `ax88178_reset`'s findings about the gigabit PHY.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct GigabitPhy {
    /// `phymode`: 0 for a Marvell, 12 for a Realtek.
    mode: u8,
    led: u8,
}

const PHY_MODE_MARVELL: u8 = 0x00;
const PHY_MODE_RTL8211CL: u8 = 0x0c;

/// An adapter: `struct usbnet` as far as the minidriver uses it.
#[derive(Debug)]
pub struct Chip {
    pub regs: Regs,
    pub model: Model,
    pub mac: [u8; 6],
    pub mtu: u32,
    /// What wakes the host (`MONITOR_*`).
    pub monitor: u8,
    filter: Filter,
    phy_addr: u8,
    /// The PHY library's device, for the chips Linux uses it with.
    phy: Option<Phy>,
    /// The PHY is the one inside the chip.
    embedded: bool,
    chipcode: u8,
    gigabit: GigabitPhy,
    /// Pause frames as the administrator wants them (`link_config.pause`).
    pause: Pause,
    /// The link as the MAC was last set up for it.
    applied: LinkSample,
    open: bool,
}

fn valid(mac: &[u8; 6]) -> bool {
    mac[0] & 1 == 0 && *mac != [0; 6]
}

/// `eth_hw_addr_random`.
fn random_mac() -> Result<[u8; 6]> {
    let mut mac = [0u8; 6];
    narf_crypto::try_fill_random_bytes(&mut mac).map_err(|_| AsixError::NoPhy)?;
    mac[0] = mac[0] & 0xfe | 0x02;
    Ok(mac)
}

fn sample(link: bool, speed: Option<u32>, full: Option<bool>) -> LinkSample {
    if !link {
        return LinkSample::DOWN;
    }
    let duplex = full.map(|full| {
        if full {
            LinkDuplex::Full
        } else {
            LinkDuplex::Half
        }
    });
    LinkSample::up(speed, duplex)
}

impl Chip {
    /// The model's `bind`: find out what is there and get it ready to be
    /// opened.
    pub async fn bind(bus: Arc<dyn Bus>, model: Model) -> Result<Self> {
        let mut chip = Self {
            regs: Regs { bus },
            model,
            mac: [0; 6],
            mtu: 1500,
            monitor: 0,
            filter: Filter::default(),
            phy_addr: 0,
            phy: None,
            embedded: false,
            chipcode: 0,
            gigabit: GigabitPhy::default(),
            pause: Pause {
                autoneg: true,
                rx: false,
                tx: false,
            },
            applied: LinkSample::DOWN,
            open: false,
        };
        match model.family {
            Family::Ax88172 => chip.bind_172().await?,
            Family::Ax88772 => chip.bind_772().await?,
            Family::Ax88172a => chip.bind_172a().await?,
            Family::Ax88178 => chip.bind_178().await?,
        }
        Ok(chip)
    }

    /// The station address, or one of our own if the device has none
    /// (`asix_set_netdev_dev_addr`).
    async fn load_mac(&mut self, request: u8) -> Result<()> {
        let mut mac = [0u8; 6];
        if self.model.eeprom_mac {
            mac.copy_from_slice(&self.regs.read_eeprom(8, 6).await?);
        } else {
            self.regs.read(request, 0, 0, &mut mac).await?;
        }
        self.mac = if valid(&mac) { mac } else { random_mac()? };
        Ok(())
    }

    /// `ax88172_bind`.
    async fn bind_172(&mut self) -> Result<()> {
        let regs = self.regs.clone();
        // "Toggle the GPIOs in a manufacturer/model specific way"
        for i in [2, 1, 0] {
            regs.gpio((self.model.gpios >> (i * 8)) as u16 & 0xff, 5)
                .await?;
        }
        regs.set_rx_ctl(0x80).await?;
        self.load_mac(cmd::READ_NODE_ID_172).await?;
        self.phy_addr = regs.phy_addr(true).await?;
        let _ = self.reset_phy(mii::BMCR_RESET).await;
        let word = mii::ADVERTISE_ALL | mii::ADVERTISE_CSMA | mii::ADVERTISE_PAUSE_CAP;
        let _ = regs.mdio_write(self.phy_addr, mii::ADVERTISE, word).await;
        let _ = mii_restart(&regs, self.phy_addr).await;
        Ok(())
    }

    /// `asix_phy_reset`.
    async fn reset_phy(&self, bits: u16) -> Result<()> {
        let phy = self.phy_addr;
        self.regs.mdio_write(phy, mii::BMCR, bits).await?;
        // "See IEEE 802.3 "22.2.4.1.1 Reset": 500ms max"
        for _ in 0..500 {
            self.regs.bus.sleep_ms(1).await;
            if self.regs.mdio_read(phy, mii::BMCR).await? & mii::BMCR_RESET == 0 {
                return Ok(());
            }
        }
        Err(AsixError::Timeout)
    }

    /// `ax88772_bind`.
    async fn bind_772(&mut self) -> Result<()> {
        self.load_mac(cmd::READ_NODE_ID).await?;
        self.phy_addr = self.regs.phy_addr(true).await?;
        self.embedded = self.phy_addr & 0x1f == hw::EMBD_PHY_ADDR;
        self.chipcode = self.regs.read_u8(cmd::STATMNGSTS_REG).await? & hw::CHIPCODE_MASK;
        self.reset_772(false).await?;
        // `ax88772_init_phy`.
        let mut phy = Phy::attach(&self.regs, self.phy_addr, true).await?;
        phy.stop(&self.regs, false).await?;
        self.phy = Some(phy);
        if !self.embedded {
            // "In case main PHY is not the embedded PHY and MAC is RMII clock
            // provider, we need to suspend embedded PHY by keeping PLL
            // enabled (AX_SWRESET_IPPD == 0)."
            let addr = hw::EMBD_PHY_ADDR;
            let bmcr = self.regs.mdio_read(addr, mii::BMCR).await?;
            self.regs
                .mdio_write(addr, mii::BMCR, bmcr | mii::BMCR_PDOWN)
                .await?;
        }
        Ok(())
    }

    /// `priv->reset`: `ax88772_hw_reset` or `ax88772a_hw_reset`. `resuming`:
    /// the device has slept, and its PHY has to answer.
    async fn reset_772(&mut self, resuming: bool) -> Result<()> {
        let regs = self.regs.clone();
        let embedded = u16::from(self.embedded);
        if self.chipcode == hw::CHIPCODE_AX88772 {
            regs.gpio(gpio::RSE | gpio::GPO_2 | gpio::GPO2EN, 5).await?;
            regs.set(cmd::SW_PHY_SELECT, embedded).await?;
            if self.embedded {
                regs.sw_reset(swreset::IPPD).await?;
                regs.bus.sleep_ms(10).await;
                regs.sw_reset(swreset::CLEAR).await?;
                regs.bus.sleep_ms(60).await;
                regs.sw_reset(swreset::IPRL | swreset::PRL).await?;
            } else {
                regs.sw_reset(swreset::IPPD | swreset::PRL).await?;
            }
            regs.bus.sleep_ms(150).await;
            self.expect_phy(resuming).await?;
            regs.set_rx_ctl(rx_ctl::DEFAULT).await?;
            regs.set_medium(medium::DEFAULT_772).await?;
        } else {
            regs.gpio(gpio::RSE, 5).await?;
            regs.set(cmd::SW_PHY_SELECT, embedded | hw::PHYSEL_SSEN)
                .await?;
            regs.bus.sleep_ms(10).await;
            regs.sw_reset(swreset::IPPD | swreset::IPRL).await?;
            regs.bus.sleep_ms(10).await;
            regs.sw_reset(swreset::IPRL).await?;
            regs.bus.sleep_ms(160).await;
            regs.sw_reset(swreset::CLEAR).await?;
            regs.sw_reset(swreset::IPRL).await?;
            regs.bus.sleep_ms(200).await;
            self.expect_phy(resuming).await?;
            if self.chipcode == hw::CHIPCODE_AX88772B {
                regs.write(cmd::QCTCTRL, 0x8000, 0x8001, &[]).await?;
            } else if self.chipcode == hw::CHIPCODE_AX88772A {
                // "Restore PHY registers default setting if not"
                for (reg, default) in [(0x14, 0x442c), (0x15, 0x03c8), (0x16, 0x4044)] {
                    let phy = self.phy_addr;
                    if regs.mdio_read(phy, reg).await.ok() != Some(default) {
                        let _ = regs.mdio_write(phy, reg, default).await;
                    }
                }
            }
        }
        regs.set_ipg().await?;
        regs.write(cmd::WRITE_NODE_ID, 0, 0, &self.mac).await?;
        regs.set_rx_ctl(rx_ctl::DEFAULT).await?;
        regs.set_medium(medium::DEFAULT_772).await
    }

    async fn expect_phy(&self, resuming: bool) -> Result<()> {
        if resuming && self.regs.mdio_read(self.phy_addr, mii::PHYSID1).await? == 0 {
            return Err(AsixError::NoPhy);
        }
        Ok(())
    }

    /// `ax88172a_bind`.
    async fn bind_172a(&mut self) -> Result<()> {
        self.load_mac(cmd::READ_NODE_ID).await?;
        let select = self.regs.read_u8(cmd::SW_PHY_STATUS).await?;
        self.embedded = match select & hw::PHY_SELECT_MASK {
            hw::PHY_SELECT_INTERNAL => true,
            hw::PHY_SELECT_EXTERNAL => false,
            _ => return Err(AsixError::Unsupported),
        };
        self.phy_addr = self.regs.phy_addr(self.embedded).await?;
        let _ = self.reset_phy_172a().await;
        Ok(())
    }

    /// `ax88172a_reset_phy`.
    async fn reset_phy_172a(&self) -> Result<()> {
        self.regs.sw_reset(swreset::IPPD).await?;
        self.regs.bus.sleep_ms(150).await;
        self.regs.sw_reset(swreset::CLEAR).await?;
        self.regs.bus.sleep_ms(150).await;
        let last = if self.embedded {
            swreset::IPRL
        } else {
            swreset::IPPD
        };
        self.regs.sw_reset(last).await
    }

    /// `ax88172a_reset`.
    async fn open_172a(&mut self) -> Result<()> {
        let regs = self.regs.clone();
        let _ = self.reset_phy_172a().await;
        regs.bus.sleep_ms(150).await;
        regs.set_rx_ctl(0).await?;
        regs.bus.sleep_ms(150).await;
        regs.set_ipg().await?;
        regs.write(cmd::WRITE_NODE_ID, 0, 0, &self.mac).await?;
        regs.set_rx_ctl(rx_ctl::DEFAULT).await?;
        // "During power-up, the AX88172A set the power down (BMCR_PDOWN) bit
        // of the PHY. Bring the PHY up again."
        let mut phy = match self.phy.take() {
            Some(mut phy) => {
                phy.init(&regs).await?;
                phy
            }
            None => Phy::attach(&regs, self.phy_addr, false).await?,
        };
        let r = phy.start(&regs).await;
        self.phy = Some(phy);
        r
    }

    /// `ax88178_bind`.
    async fn bind_178(&mut self) -> Result<()> {
        self.load_mac(cmd::READ_NODE_ID).await?;
        self.phy_addr = self.regs.phy_addr(true).await?;
        // "Blink LEDS so users know driver saw dongle"
        self.blink_178().await;
        Ok(())
    }

    async fn blink_178(&self) {
        let _ = self.regs.sw_reset(swreset::CLEAR).await;
        self.regs.bus.sleep_ms(150).await;
        let _ = self.regs.sw_reset(swreset::PRL | swreset::IPPD).await;
        self.regs.bus.sleep_ms(150).await;
    }

    /// `ax88178_reset`.
    async fn open_178(&mut self) -> Result<()> {
        let regs = self.regs.clone();
        regs.read_u8(cmd::READ_GPIOS).await?;
        let _ = regs.set(cmd::WRITE_ENABLE, 0).await;
        let word = regs.read_u16(cmd::READ_EEPROM, 0x17, 0).await?;
        let _ = regs.set(cmd::WRITE_DISABLE, 0).await;
        self.gigabit = if word == 0xffff {
            GigabitPhy::default()
        } else {
            GigabitPhy {
                mode: word as u8 & 0x7f,
                led: (word >> 8) as u8,
            }
        };

        // "Power up external GigaPHY through AX88178 GPIO pin"
        let _ = regs.gpio(gpio::RSE | gpio::GPO_1 | gpio::GPO1EN, 40).await;
        let steps: &[(u16, u64)] = if word >> 8 != 1 {
            &[(0x3c, 30), (0x1c, 300), (0x3c, 30)]
        } else {
            &[(gpio::GPO1EN, 30), (gpio::GPO1EN | gpio::GPO_1, 30)]
        };
        for (value, sleep) in steps {
            let _ = regs.gpio(*value, *sleep).await;
        }
        self.wait_phy().await?;

        // "Set AX88178 to enable MII/GMII/RGMII interface for external PHY"
        let _ = regs.set(cmd::SW_PHY_SELECT, 0).await;
        self.blink_178().await;
        let _ = regs.set_rx_ctl(0).await;

        let phy = self.phy_addr;
        match self.gigabit.mode {
            PHY_MODE_MARVELL => {
                let _ = self.init_marvell().await;
                regs.bus.sleep_ms(60).await;
            }
            PHY_MODE_RTL8211CL => {
                let _ = self.init_rtl8211cl().await;
            }
            _ => {}
        }
        let _ = self.reset_phy(mii::BMCR_RESET | mii::BMCR_ANENABLE).await;
        let word = mii::ADVERTISE_ALL | mii::ADVERTISE_CSMA | mii::ADVERTISE_PAUSE_CAP;
        let _ = regs.mdio_write(phy, mii::ADVERTISE, word).await;
        let _ = regs
            .mdio_write(phy, mii::CTRL1000, mii::ADVERTISE_1000FULL)
            .await;
        let _ = regs.set_medium(medium::DEFAULT_178).await;
        let _ = mii_restart(&regs, phy).await;

        regs.write(cmd::WRITE_NODE_ID, 0, 0, &self.mac).await
    }

    /// `asix_get_phyid`: "Poll for the rare case the FW or phy isn't ready
    /// yet."
    async fn wait_phy(&self) -> Result<()> {
        for _ in 0..100 {
            match self.regs.mdio_read(self.phy_addr, mii::PHYSID1).await {
                Err(AsixError::Gone) => return Err(AsixError::Gone),
                Ok(0 | 0xffff) => self.regs.bus.sleep_ms(1).await,
                _ => break,
            }
        }
        Ok(())
    }

    /// `marvell_phy_init`.
    async fn init_marvell(&self) -> Result<()> {
        const CTRL: u8 = 0x14;
        const LED_CTRL: u8 = 0x18;
        /// `MARVELL_CTRL_RXDELAY | MARVELL_CTRL_TXDELAY`.
        const DELAYS: u16 = 0x0082;
        let phy = self.phy_addr;
        self.regs.mdio_write(phy, CTRL, DELAYS).await?;
        if self.gigabit.led != 0 {
            let leds = self.regs.mdio_read(phy, LED_CTRL).await?;
            self.regs
                .mdio_write(phy, LED_CTRL, leds & 0xf8ff | 0x0101)
                .await?;
        }
        Ok(())
    }

    /// `rtl8211cl_phy_init`.
    async fn init_rtl8211cl(&self) -> Result<()> {
        const PAGE: u8 = 0x1f;
        let phy = self.phy_addr;
        let regs = &self.regs;
        regs.mdio_write(phy, PAGE, 5).await?;
        regs.mdio_write(phy, 0x0c, 0).await?;
        let word = regs.mdio_read(phy, 0x01).await?;
        regs.mdio_write(phy, 0x01, word | 0x0080).await?;
        regs.mdio_write(phy, PAGE, 0).await?;
        if self.gigabit.led == 12 {
            regs.mdio_write(phy, PAGE, 2).await?;
            regs.mdio_write(phy, 0x1a, 0x00cb).await?;
            regs.mdio_write(phy, PAGE, 0).await?;
        }
        Ok(())
    }

    /// `marvell_led_status`.
    async fn show_speed(&self, speed: u32) -> Result<()> {
        const LED_MANUAL: u8 = 0x19;
        let leds = match speed {
            1000 => 0x03e0,
            100 => 0x03b0,
            _ => 0x02f0,
        };
        let phy = self.phy_addr;
        let old = self.regs.mdio_read(phy, LED_MANUAL).await?;
        self.regs
            .mdio_write(phy, LED_MANUAL, old & 0xfc0f | leds)
            .await
    }

    // ── up and down ───────────────────────────────────────────────────

    /// `usbnet_open`'s call of the model's `reset`, and the filter the core
    /// sets after it.
    pub async fn open(&mut self) -> Result<()> {
        self.applied = LinkSample::DOWN;
        match self.model.family {
            Family::Ax88172 => self.reset_link().await?,
            Family::Ax88772 => {
                // `ax88772_reset`.
                let regs = self.regs.clone();
                regs.write(cmd::WRITE_NODE_ID, 0, 0, &self.mac).await?;
                regs.set_rx_ctl(rx_ctl::DEFAULT).await?;
                regs.set_medium(medium::DEFAULT_772).await?;
                let phy = self.phy.as_mut().ok_or(AsixError::NoPhy)?;
                phy.start(&regs).await?;
            }
            Family::Ax88172a => self.open_172a().await?,
            Family::Ax88178 if self.model.keep_on_open => self.reset_link().await?,
            Family::Ax88178 => self.open_178().await?,
        }
        self.open = true;
        self.program_filter().await
    }

    /// The model's `stop`.
    pub async fn close(&mut self) -> Result<()> {
        self.open = false;
        self.applied = LinkSample::DOWN;
        let Some(phy) = self.phy.as_mut() else {
            return Ok(());
        };
        let stopped = phy.stop(&self.regs, self.monitor != 0).await;
        if self.model.family == Family::Ax88772 {
            // `ax88772_mac_link_down`.
            self.regs.set_medium(0).await?;
        }
        stopped
    }

    /// `asix_suspend`.
    pub async fn suspend(&mut self) -> Result<()> {
        if self.model.family == Family::Ax88772 {
            // `ax88772_suspend`, which sleeps no matter what becomes of it.
            let open = self.open;
            if open {
                let _ = self.close().await;
            }
            // It comes back in this state.
            self.open = open;
            // "Stop MAC operation"
            if let Ok(mode) = self.regs.medium().await {
                let _ = self.regs.set_medium(mode & !medium::RE).await;
            }
        }
        if self.monitor != 0 {
            self.regs.bus.set_wakeup(true).await?;
        }
        Ok(())
    }

    /// `asix_resume`. The adapter may have lost its power, so what was open
    /// is set up anew on every chip and not just the AX88772.
    pub async fn resume(&mut self) -> Result<()> {
        if self.monitor != 0 {
            let _ = self.regs.bus.set_wakeup(false).await;
        }
        if self.model.family == Family::Ax88772 {
            // `ax88772_resume`.
            for _ in 0..3 {
                if self.reset_772(true).await.is_ok() {
                    break;
                }
            }
        }
        if self.monitor != 0 {
            // Whoever set it wants it for the next time as well.
            let _ = self.write_monitor().await;
        }
        if self.open {
            self.open().await?;
        }
        Ok(())
    }

    // ── link ──────────────────────────────────────────────────────────

    /// The PHY has to be asked for the link once a second. If not, the
    /// device tells when it changes.
    pub fn polled(&self) -> bool {
        matches!(self.model.family, Family::Ax88772 | Family::Ax88172a)
            || !self.regs.bus.has_status()
    }

    /// `link_reset` of the chips with MII helpers: set the MAC to what the
    /// PHY negotiated.
    async fn reset_link(&mut self) -> Result<()> {
        let gigabit = self.model.family == Family::Ax88178;
        let s = mii_status(&self.regs, self.phy_addr, gigabit).await?;
        if gigabit {
            // `ax88178_link_reset`.
            let mut mode = medium::DEFAULT_178 & !(medium::PS | medium::FD) | medium::ENCK;
            mode |= match s.speed {
                1000 => medium::PS | medium::GM,
                100 => medium::PS,
                _ => 0,
            };
            if s.full {
                mode |= medium::FD;
            }
            self.regs.set_medium(mode).await?;
            if self.gigabit.mode == PHY_MODE_MARVELL && self.gigabit.led != 0 {
                let _ = self.show_speed(s.speed).await;
            }
        } else {
            // `ax88172_link_reset`, which sets all the other bits instead of
            // clearing this one when the link is half duplex.
            let mut mode = medium::DEFAULT_172;
            if !s.full {
                mode &= !medium::FD_172;
            }
            self.regs.set_medium(mode).await?;
        }
        self.applied = sample(s.link, Some(s.speed), Some(s.full));
        Ok(())
    }

    /// Look at the link and set the MAC up for it. `told`: what the status
    /// endpoint said, if it did. Returns the link as it is now.
    pub async fn check_link(&mut self, told: Option<bool>) -> Result<LinkSample> {
        if !self.open {
            return Ok(LinkSample::DOWN);
        }
        let Some(phy) = self.phy.as_mut() else {
            // `asix_status` and `usbnet_link_change`.
            let link = match told {
                Some(link) => link,
                None => mii_link(&self.regs, self.phy_addr).await?,
            };
            if link && !self.applied.carrier {
                self.reset_link().await?;
                // The status is what counts; the PHY may lag behind it.
                self.applied.carrier = true;
            } else if !link {
                self.applied = LinkSample::DOWN;
            }
            return Ok(self.applied);
        };
        phy.step(&self.regs).await?;
        let now = sample(phy.link, phy.speed, phy.full);
        if now != self.applied {
            self.apply_link(now).await?;
        }
        Ok(self.applied)
    }

    /// `ax88772_mac_link_down`, `ax88772_mac_link_up`, and what
    /// `ax88172a_adjust_link` does with both.
    async fn apply_link(&mut self, now: LinkSample) -> Result<()> {
        let full = now.duplex == Some(LinkDuplex::Full);
        let mut mode = 0;
        if now.carrier {
            mode = medium::AC | medium::RE;
            if full {
                mode |= medium::FD;
            }
            if now.speed_mbps == Some(100) {
                mode |= medium::PS;
            }
            if self.model.family == Family::Ax88772 {
                let (tx, rx) = match (&self.phy, self.pause.autoneg) {
                    (Some(phy), true) => phy.pause(),
                    _ => (self.pause.tx, self.pause.rx),
                };
                if tx {
                    mode |= medium::TFC;
                }
                if rx {
                    mode |= medium::RFC;
                }
            }
        }
        // A link between two others is lost first.
        if self.applied.carrier && now.carrier && self.model.family == Family::Ax88772 {
            self.regs.set_medium(0).await?;
        }
        self.regs.set_medium(mode).await?;
        self.applied = now;
        Ok(())
    }

    /// `get_link_ksettings`.
    pub async fn settings(&self) -> Result<LinkKsettings> {
        if let Some(phy) = &self.phy {
            // `phy_ethtool_ksettings_get`.
            return Ok(LinkKsettings {
                supported: phy.supported,
                advertising: phy.advertising,
                lp_advertising: phy.lp_advertising,
                port: PORT_TP,
                autoneg: phy.autoneg,
                speed_mbps: phy.speed,
                full_duplex: phy.full,
                lanes: 0,
            });
        }
        if self.model.family == Family::Ax88172a {
            // It has no PHY until it is opened.
            return Err(AsixError::Gone);
        }
        // `mii_ethtool_get_link_ksettings`.
        const PORT_MII: u8 = 2;
        let gigabit = self.model.family == Family::Ax88178;
        let s = mii_status(&self.regs, self.phy_addr, gigabit).await?;
        let mut supported = mode::T10_HALF
            | mode::T10_FULL
            | mode::T100_HALF
            | mode::T100_FULL
            | mode::AUTONEG
            | mode::TP
            | mode::MII;
        if gigabit {
            supported |= mode::T1000_HALF | mode::T1000_FULL;
        }
        Ok(LinkKsettings {
            supported,
            advertising: s.advertising | mode::TP | mode::MII,
            lp_advertising: s.lp_advertising,
            port: PORT_MII,
            autoneg: s.autoneg,
            speed_mbps: Some(s.speed),
            full_duplex: Some(s.full),
            lanes: 0,
        })
    }

    /// `set_link_ksettings`.
    pub async fn set_settings(&mut self, ks: &LinkKsettingsSet) -> Result<()> {
        if let Some(phy) = self.phy.as_mut() {
            return phy.set(&self.regs, ks).await;
        }
        if self.model.family == Family::Ax88172a {
            return Err(AsixError::Gone);
        }
        let gigabit = self.model.family == Family::Ax88178;
        mii_set(&self.regs, self.phy_addr, gigabit, ks).await?;
        // `usbnet_set_link_ksettings_mii`.
        self.reset_link().await
    }

    /// `nway_reset`.
    pub async fn restart_link(&mut self) -> Result<()> {
        match self.phy.as_mut() {
            Some(phy) => phy.restart(&self.regs).await,
            None if self.model.family == Family::Ax88172a => Err(AsixError::Gone),
            None => mii_restart(&self.regs, self.phy_addr).await,
        }
    }

    /// `phylink_ethtool_get_pauseparam`.
    pub fn pause(&self) -> Result<Pause> {
        if self.model.family != Family::Ax88772 {
            return Err(AsixError::Unsupported);
        }
        Ok(self.pause)
    }

    /// `phylink_ethtool_set_pauseparam`.
    pub async fn set_pause(&mut self, pause: Pause) -> Result<()> {
        let old = self.pause()?;
        self.pause = pause;
        let manual = old.autoneg != pause.autoneg
            || !pause.autoneg && (old.rx, old.tx) != (pause.rx, pause.tx);
        if let Some(phy) = self.phy.as_mut() {
            phy.set_pause(&self.regs, pause.rx, pause.tx).await?;
        }
        if manual && self.applied.carrier {
            // `mac_link_dropped`: down and up again.
            self.apply_link(self.applied).await?;
        }
        Ok(())
    }

    /// The PHY sends back what it is given (`net_test_phy_loopback_enable`).
    pub async fn set_loopback(&mut self, on: bool) -> Result<()> {
        let phy = self.phy.as_mut().ok_or(AsixError::Unsupported)?;
        phy.set_loopback(&self.regs, on).await
    }
    pub fn has_phy(&self) -> bool {
        self.phy.is_some()
    }

    // ── filters, sizes, addresses ─────────────────────────────────────

    /// `asix_set_multicast` or `ax88172_set_multicast`, with the frame size
    /// `ax88178_set_mfb` chose.
    async fn program_filter(&self) -> Result<()> {
        let (bits, hash) = hw::filter_program(&self.filter);
        if let Some(hash) = hash {
            self.regs
                .write(cmd::WRITE_MULTI_FILTER, 0, 0, &hash)
                .await?;
        }
        let base = match self.model.family {
            Family::Ax88172 => rx_ctl::DEFAULT_172,
            Family::Ax88178 => rx_ctl::DEFAULT | burst(self.mtu).1,
            _ => rx_ctl::DEFAULT,
        };
        self.regs.set_rx_ctl(base | bits).await
    }

    pub async fn set_filter(&mut self, filter: Filter) -> Result<()> {
        if filter == self.filter {
            return Ok(());
        }
        self.filter = filter;
        if !self.open {
            return Ok(());
        }
        self.program_filter().await
    }

    /// `ax88178_change_mtu`; the others have nothing to be told.
    pub async fn set_mtu(&mut self, mtu: u32) -> Result<()> {
        self.mtu = mtu;
        if self.model.family != Family::Ax88178 || !self.open {
            return Ok(());
        }
        // `ax88178_set_mfb`.
        self.program_filter().await?;
        let mode = self.regs.medium().await?;
        let mode = if mtu > 1500 {
            mode | medium::JFE
        } else {
            mode & !medium::JFE
        };
        self.regs.set_medium(mode).await
    }

    /// `asix_set_mac_address`. The AX88172 can't be given an address.
    pub async fn set_mac(&mut self, mac: [u8; 6]) -> Result<()> {
        self.mac = mac;
        if self.model.family == Family::Ax88172 {
            return Ok(());
        }
        self.regs.write(cmd::WRITE_NODE_ID, 0, 0, &mac).await
    }

    // ── waking the host ───────────────────────────────────────────────

    /// `asix_get_wol`.
    pub async fn read_monitor(&self) -> Result<u8> {
        self.regs.read_u8(cmd::READ_MONITOR_MODE).await
    }
    async fn write_monitor(&self) -> Result<()> {
        self.regs
            .set(cmd::WRITE_MONITOR_MODE, u16::from(self.monitor))
            .await
    }
    /// `asix_set_wol`.
    pub async fn set_monitor(&mut self, bits: u8) -> Result<()> {
        self.monitor = bits;
        self.write_monitor().await
    }
}

/// The transfer size and `AX_RX_CTL_MFB_*` for an MTU (`ax88178_set_mfb`).
pub fn burst(mtu: u32) -> (usize, u16) {
    match mtu + 14 {
        0..=2047 => (2048, rx_ctl::MFB_2048),
        2048..=4095 => (4096, rx_ctl::MFB_4096),
        4096..=8191 => (8192, rx_ctl::MFB_8192),
        _ => (16384, rx_ctl::MFB_16384),
    }
}

/// `phy::mode` bits, for whoever compares settings.
pub use phy::mode as link_mode;
