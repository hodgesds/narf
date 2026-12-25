// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
//
// Related Linux sources: drivers/net/usb/asix_common.c,
// drivers/net/usb/asix_devices.c (the requests a device has to answer).

//! An adapter in software: its registers, EEPROM and PHYs, and endpoints
//! that move frames when a test says so.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::task::Waker;

use async_trait::async_trait;
use narf_lib::sync::IrqSafeSpinLock;

use super::super::chip::{Bus, Pipe};
use super::super::hw::{self, cmd};
use super::super::phy::mii;
use crate::device::UsbError;

/// Everything 10/100, and the partner's acknowledgement.
pub const LPA_ALL: u16 = 0x45e1;

/// A PHY.
#[derive(Clone, Debug)]
pub struct ModelPhy {
    pub id: u32,
    pub regs: [u16; 32],
    /// What the other side of the cable advertises, if there is one.
    pub partner: Option<u16>,
    pub partner_gigabit: u16,
    /// It forgets to say what the partner advertises.
    pub mute: bool,
    pub gigabit: bool,
    /// The link was down since the status was last read.
    missed: bool,
    resetting: u8,
    pub mmd: BTreeMap<(u8, u16), u16>,
    mmd_at: (u8, u16),
    /// How often negotiation was started.
    pub restarts: u32,
}

impl ModelPhy {
    pub fn new(id: u32) -> Self {
        let mut phy = Self {
            id,
            regs: [0; 32],
            partner: None,
            partner_gigabit: 0,
            mute: false,
            gigabit: false,
            missed: false,
            resetting: 0,
            mmd: BTreeMap::new(),
            mmd_at: (0, 0),
            restarts: 0,
        };
        phy.reset();
        phy
    }

    fn reset(&mut self) {
        self.regs[usize::from(mii::BMCR)] = mii::BMCR_ANENABLE | mii::BMCR_SPEED100;
        self.regs[usize::from(mii::ADVERTISE)] = mii::ADVERTISE_ALL | mii::ADVERTISE_CSMA;
    }

    pub fn bmcr(&self) -> u16 {
        self.regs[usize::from(mii::BMCR)]
    }

    /// Plug the cable in or out.
    pub fn plug(&mut self, partner: Option<u16>) {
        self.partner = partner;
        self.missed |= partner.is_none();
    }

    fn linked(&self) -> bool {
        let loopback = self.bmcr() & mii::BMCR_LOOPBACK != 0;
        (self.partner.is_some() || loopback) && self.bmcr() & mii::BMCR_PDOWN == 0
    }

    fn read(&mut self, reg: u8) -> u16 {
        let negotiates = self.bmcr() & mii::BMCR_ANENABLE != 0;
        match reg {
            mii::BMCR if self.resetting != 0 => {
                self.resetting -= 1;
                self.bmcr() | mii::BMCR_RESET
            }
            // One that keeps the partner's word to itself shows the result.
            mii::BMCR if self.mute && self.linked() => {
                self.bmcr() | mii::BMCR_SPEED100 | mii::BMCR_FULLDPLX
            }
            mii::BMSR => {
                let mut v = mii::BMSR_ANEGCAPABLE
                    | mii::BMSR_10HALF
                    | mii::BMSR_10FULL
                    | mii::BMSR_100HALF
                    | mii::BMSR_100FULL;
                if self.gigabit {
                    v |= mii::BMSR_ESTATEN;
                }
                if self.linked() && !core::mem::take(&mut self.missed) {
                    v |= mii::BMSR_LSTATUS;
                }
                if self.linked() && negotiates {
                    v |= mii::BMSR_ANEGCOMPLETE;
                }
                v
            }
            mii::PHYSID1 => (self.id >> 16) as u16,
            mii::PHYSID2 => self.id as u16,
            mii::LPA if negotiates && !self.mute => self.partner.unwrap_or(0),
            mii::LPA => 0,
            mii::STAT1000 => self.partner_gigabit,
            mii::MMD_DATA => self.mmd.get(&self.mmd_at).copied().unwrap_or(0),
            _ => self.regs[usize::from(reg & 31)],
        }
    }

    fn write(&mut self, reg: u8, value: u16) {
        match reg {
            mii::BMCR if value & mii::BMCR_RESET != 0 => {
                self.reset();
                self.resetting = 1;
            }
            mii::BMCR => {
                self.restarts += u32::from(value & mii::BMCR_ANRESTART != 0);
                // The restart bit is seen by nobody.
                self.regs[0] = value & !mii::BMCR_ANRESTART;
            }
            mii::MMD_CTRL => {
                self.mmd_at.0 = value as u8 & 0x1f;
                self.regs[usize::from(reg)] = value;
            }
            // Without the data function this names the register.
            mii::MMD_DATA if self.regs[usize::from(mii::MMD_CTRL)] & 0xc000 == 0 => {
                self.mmd_at.1 = value;
            }
            mii::MMD_DATA => {
                self.mmd.insert(self.mmd_at, value);
            }
            _ => self.regs[usize::from(reg & 31)] = value,
        }
    }
}

/// What an adapter remembers.
#[derive(Debug)]
pub struct State {
    pub chipcode: u8,
    /// `SW_PHY_STATUS`.
    pub phy_status: u8,
    /// The addresses of the PHYs outside and inside.
    pub phy_ids: [u8; 2],
    pub phys: BTreeMap<u8, ModelPhy>,
    pub node: [u8; 6],
    pub eeprom: [u16; 256],
    writable: bool,
    host_mii: bool,

    pub rx_ctl: u16,
    pub medium: u16,
    pub hash: Option<[u8; 8]>,
    pub monitor: u8,
    pub wakeup: bool,
    pub gpios: Vec<u16>,
    pub resets: Vec<u16>,
    pub phy_select: Option<u16>,
    pub ipg: (u16, u16),
    pub qct: (u16, u16),
    pub slept_ms: u64,
    /// Requests it did not understand.
    pub unknown: u32,

    /// Transfers to be received, and those that were sent.
    pub incoming: VecDeque<Vec<u8>>,
    pub sent: Vec<Vec<u8>>,
    /// The status endpoint has something to say of the link.
    pub status: Option<bool>,
    pub has_status: bool,
    /// How the next transfers of each pipe fail.
    pub failures: [VecDeque<UsbError>; 3],
    halted: [bool; 3],
    /// What is sent goes nowhere.
    pub stuck: bool,
    pub gone: bool,
    /// No request is answered.
    pub deaf: bool,
    /// How often a transfer can't be taken back.
    pub stubborn: u32,
    transfers: [Option<(Vec<u8>, usize)>; 3],
    pub stops: [u32; 3],
    wakers: [Option<Waker>; 3],
}

#[derive(Debug)]
pub struct Adapter {
    state: IrqSafeSpinLock<State>,
    /// The size of [`Bus::queue_bytes`].
    queue: usize,
}

impl Adapter {
    pub fn new(change: impl FnOnce(&mut State)) -> Arc<Self> {
        let mut state = State {
            chipcode: hw::CHIPCODE_AX88772A,
            phy_status: hw::PHY_SELECT_INTERNAL,
            phy_ids: [0xe0, hw::EMBD_PHY_ADDR],
            phys: BTreeMap::new(),
            node: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
            eeprom: core::array::from_fn(|i| 0x4000 + i as u16),
            writable: false,
            host_mii: false,
            rx_ctl: 0,
            medium: 0,
            hash: None,
            monitor: 0,
            wakeup: false,
            gpios: Vec::new(),
            resets: Vec::new(),
            phy_select: None,
            ipg: (0, 0),
            qct: (0, 0),
            slept_ms: 0,
            unknown: 0,
            incoming: VecDeque::new(),
            sent: Vec::new(),
            status: None,
            has_status: true,
            failures: [const { VecDeque::new() }; 3],
            halted: [false; 3],
            stuck: false,
            gone: false,
            deaf: false,
            stubborn: 0,
            transfers: [const { None }; 3],
            stops: [0; 3],
            wakers: [const { None }; 3],
        };
        state
            .phys
            .insert(hw::EMBD_PHY_ADDR, ModelPhy::new(0x003b_1881));
        change(&mut state);
        Arc::new(Self {
            state: IrqSafeSpinLock::new(state),
            queue: 60 * 1518,
        })
    }

    pub fn with<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
        f(&mut self.state.lock())
    }

    /// `f`, and whoever waits for a transfer looks at it again.
    pub fn change(&self, f: impl FnOnce(&mut State)) {
        let wakers = {
            let mut s = self.state.lock();
            f(&mut s);
            s.wakers.clone()
        };
        wakers.into_iter().flatten().for_each(Waker::wake);
    }

    /// The PHY inside.
    pub fn phy<T>(&self, f: impl FnOnce(&mut ModelPhy) -> T) -> T {
        self.phy_at(hw::EMBD_PHY_ADDR, f)
    }
    pub fn phy_at<T>(&self, addr: u8, f: impl FnOnce(&mut ModelPhy) -> T) -> T {
        self.with(|s| f(s.phys.entry(addr).or_insert_with(|| ModelPhy::new(0))))
    }
}

impl State {
    fn answer(&mut self, request: u8, value: u16, index: u16) -> Result<Vec<u8>, UsbError> {
        let word = |v: u16| v.to_le_bytes().to_vec();
        if self.deaf {
            return Err(UsbError::Timeout);
        }
        Ok(match request {
            cmd::STATMNGSTS_REG => {
                let host = if self.host_mii { hw::HOST_EN } else { 0 };
                [self.chipcode | host].to_vec()
            }
            cmd::READ_MII_REG => {
                if !self.host_mii {
                    return Err(UsbError::Stall);
                }
                // Nobody answers at an address without a PHY.
                let phy = self.phys.get_mut(&(value as u8));
                word(phy.map_or(0xffff, |p| p.read(index as u8)))
            }
            cmd::READ_EEPROM => word(self.eeprom[usize::from(value & 0xff)]),
            cmd::READ_RX_CTL => word(self.rx_ctl),
            cmd::READ_NODE_ID | cmd::READ_NODE_ID_172 => self.node.to_vec(),
            cmd::READ_PHY_ID => self.phy_ids.to_vec(),
            cmd::READ_MEDIUM_STATUS => word(self.medium),
            cmd::READ_MONITOR_MODE => [self.monitor].to_vec(),
            cmd::READ_GPIOS => [0].to_vec(),
            cmd::SW_PHY_STATUS => [self.phy_status].to_vec(),
            _ => {
                self.unknown += 1;
                return Err(UsbError::Stall);
            }
        })
    }

    fn obey(&mut self, request: u8, value: u16, index: u16, data: &[u8]) -> Result<(), UsbError> {
        if self.deaf {
            return Err(UsbError::Timeout);
        }
        match request {
            cmd::SET_SW_MII => self.host_mii = true,
            cmd::SET_HW_MII => self.host_mii = false,
            cmd::WRITE_MII_REG if self.host_mii && data.len() == 2 => {
                if let Some(phy) = self.phys.get_mut(&(value as u8)) {
                    phy.write(index as u8, u16::from_le_bytes([data[0], data[1]]));
                }
            }
            cmd::WRITE_ENABLE => self.writable = true,
            cmd::WRITE_DISABLE => self.writable = false,
            cmd::WRITE_EEPROM if self.writable => self.eeprom[usize::from(value & 0xff)] = index,
            cmd::WRITE_RX_CTL => self.rx_ctl = value,
            cmd::WRITE_IPG0 => self.ipg = (value, index),
            cmd::WRITE_NODE_ID if data.len() == 6 => self.node.copy_from_slice(data),
            cmd::WRITE_MULTI_FILTER if data.len() == 8 => self.hash = data.try_into().ok(),
            cmd::WRITE_MEDIUM_MODE => self.medium = value,
            cmd::WRITE_MONITOR_MODE => self.monitor = value as u8,
            cmd::WRITE_GPIOS => self.gpios.push(value),
            cmd::SW_RESET => self.resets.push(value),
            cmd::SW_PHY_SELECT => self.phy_select = Some(value),
            cmd::QCTCTRL => self.qct = (value, index),
            _ => {
                self.unknown += 1;
                return Err(UsbError::Stall);
            }
        }
        Ok(())
    }

    /// The end of `pipe`'s transfer, if it is over.
    fn finish(&mut self, pipe: usize, into: &mut [u8]) -> Result<Option<usize>, UsbError> {
        if self.gone {
            return Err(UsbError::StaleSlot);
        }
        let Some((data, length)) = &self.transfers[pipe] else {
            return Err(UsbError::NotConfigured);
        };
        let length = *length;
        if let Some(e) = self.failures[pipe].pop_front() {
            self.halted[pipe] |= e == UsbError::Stall;
            return Err(e);
        }
        let mut arrived = |bytes: &[u8]| {
            if bytes.len() > length {
                return Err(UsbError::Babble);
            }
            into[..bytes.len()].copy_from_slice(bytes);
            Ok(Some(bytes.len()))
        };
        let r = match pipe {
            0 => match self.incoming.pop_front() {
                Some(bytes) => arrived(&bytes),
                None => return Ok(None),
            },
            1 if self.stuck => return Ok(None),
            1 => {
                let n = data.len();
                let loops = |p: &ModelPhy| p.bmcr() & mii::BMCR_LOOPBACK != 0;
                if self.phys.values().any(loops) {
                    self.incoming.push_back(data.clone());
                }
                self.sent.push(data.clone());
                Ok(Some(n))
            }
            _ => match self.status.take() {
                Some(link) => arrived(&[0xa1, 0, u8::from(link), 0, 0, 0, 0, 0]),
                None => return Ok(None),
            },
        };
        self.transfers[pipe] = None;
        r
    }
}

#[async_trait]
impl Bus for Adapter {
    async fn read(
        &self,
        request: u8,
        value: u16,
        index: u16,
        data: &mut [u8],
    ) -> Result<usize, UsbError> {
        let mut s = self.state.lock();
        if s.gone {
            return Err(UsbError::StaleSlot);
        }
        let answer = s.answer(request, value, index)?;
        let n = answer.len().min(data.len());
        data[..n].copy_from_slice(&answer[..n]);
        Ok(n)
    }
    async fn write(
        &self,
        request: u8,
        value: u16,
        index: u16,
        data: &[u8],
    ) -> Result<(), UsbError> {
        let mut s = self.state.lock();
        if s.gone {
            return Err(UsbError::StaleSlot);
        }
        s.obey(request, value, index, data)
    }
    /// The model is ready at once; the time is only noted.
    async fn sleep_ms(&self, ms: u64) {
        self.with(|s| s.slept_ms += ms);
    }
    async fn set_wakeup(&self, on: bool) -> Result<(), UsbError> {
        self.with(|s| s.wakeup = on);
        Ok(())
    }

    fn max_packet(&self) -> usize {
        512
    }
    fn queue_bytes(&self) -> usize {
        self.queue
    }
    fn has_status(&self) -> bool {
        self.with(|s| s.has_status)
    }

    fn begin(&self, pipe: Pipe, data: &[u8], length: usize) -> Result<(), UsbError> {
        let mut s = self.state.lock();
        let pipe = pipe as usize;
        if s.gone {
            return Err(UsbError::StaleSlot);
        }
        if s.halted[pipe] {
            return Err(UsbError::Stall);
        }
        if s.transfers[pipe].is_some() {
            return Err(UsbError::HardwareError(0));
        }
        s.transfers[pipe] = Some((data.to_vec(), length));
        Ok(())
    }
    fn poll(&self, pipe: Pipe, into: &mut [u8]) -> Result<Option<usize>, UsbError> {
        self.state.lock().finish(pipe as usize, into)
    }
    async fn stop(&self, pipe: Pipe) -> Result<(), UsbError> {
        self.with(|s| {
            let pipe = pipe as usize;
            if s.transfers[pipe].is_none() || s.halted[pipe] {
                return Ok(());
            }
            if s.stubborn != 0 {
                s.stubborn -= 1;
                return Err(UsbError::Timeout);
            }
            s.transfers[pipe] = None;
            s.stops[pipe] += 1;
            Ok(())
        })
    }
    fn halted(&self, pipe: Pipe) -> bool {
        self.with(|s| s.halted[pipe as usize])
    }
    async fn clear_halt(&self, pipe: Pipe) -> Result<(), UsbError> {
        self.with(|s| {
            s.halted[pipe as usize] = false;
            s.transfers[pipe as usize] = None;
        });
        Ok(())
    }
    fn watch(&self, pipe: Pipe, waker: &Waker) {
        self.with(|s| s.wakers[pipe as usize] = Some(waker.clone()));
    }
    fn heard(&self, _: Pipe) -> bool {
        true
    }
    fn unwatch(&self, pipe: Pipe) {
        self.with(|s| s.wakers[pipe as usize] = None);
    }
}
