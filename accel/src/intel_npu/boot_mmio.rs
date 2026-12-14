// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2020-2026 Intel Corporation
// SPDX-FileCopyrightText: NARF contributors
// Linux v7.4-rc6 drivers/accel/ivpu/{ivpu_hw.c,ivpu_hw_btrs.c,
// ivpu_hw_btrs_reg.h,ivpu_hw_ip.c,ivpu_hw_ip_reg.h}.
// NARF implementation written 2026-12-13 for accel/src/intel_npu.rs.
// Linux kernel credits: see LICENSES.md.

use super::platform::{sleep_us, Deadline, MmioRegion};

use super::IpGen;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Bank {
    Ip,
    Buttress,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Fault {
    Dma,
    Firmware,
    Pci,
    Protocol,
    Register(Bank, u64),
    Timeout(Bank, u64, u32),
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Registers {
    ip: MmioRegion,
    buttress: MmioRegion,
}

const BTRS_WP_MIN_MAX: u64 = 0x130;
const BTRS_WP_TARGET_EPP: u64 = 0x134;
const BTRS_WP_CFG_CDYN: u64 = 0x138;
const BTRS_WP_COMMAND: u64 = 0x13c;
const BTRS_STATUS: u64 = 0x154;
const BTRS_RESET: u64 = 0x160;
const BTRS_D0I3: u64 = 0x164;
const BTRS_MIN_NOMINAL_FUSE: u64 = 0x174;
const BTRS_MAX_FUSE: u64 = 0x178;

const HOST_CLOCKS: u64 = 0x80;
const HOST_RESET: u64 = 0x90;
const HOST_PATH: u64 = 0x154;
const TOP_PATH: u64 = 0x160;
const FIFO_RX: u64 = 0x200f4;
const FIFO_STATUS: u64 = 0x200fc;
const ISOLATION: u64 = 0x30020;
const POWER_ISLAND: u64 = 0x30024;
const TRICKLE: u64 = 0x30028;
const ISLAND_STATUS: u64 = 0x3002c;
const ISLAND_POST_DELAY: u64 = 0x30068;
const ISLAND_STATUS_DELAY: u64 = 0x3006c;
const IDLE_GENERATOR: u64 = 0x30200;
const ENTRY: u64 = 0x40040;
const WALK_SNOOP: u64 = 0x360000;
const SUBSTREAM_VALID: u64 = 0x360004;
const CPU_PATH: u64 = 0x1010030;
const FIFO_TX: u64 = 0x10200f0;
const DOORBELL_ZERO: u64 = 0x1300000;
const DOORBELL_STRIDE: u64 = 0x1000;

impl Registers {
    /// Both mappings belong to the PCI driver's live probe/owner.
    pub fn new(ip: MmioRegion, buttress: MmioRegion) -> Result<Self, Fault> {
        if ip.len < DOORBELL_ZERO + DOORBELL_STRIDE + 4 {
            return Err(Fault::Register(Bank::Ip, ip.len));
        }
        if buttress.len < BTRS_MAX_FUSE + 4 {
            return Err(Fault::Register(Bank::Buttress, buttress.len));
        }
        Ok(Self { ip, buttress })
    }

    fn region(self, bank: Bank, offset: u64, bytes: u64) -> Result<MmioRegion, Fault> {
        let window = match bank {
            Bank::Ip => self.ip,
            Bank::Buttress => self.buttress,
        };
        if !offset.is_multiple_of(bytes) || offset > window.len.saturating_sub(bytes) {
            return Err(Fault::Register(bank, offset));
        }
        Ok(window)
    }

    pub fn read(self, bank: Bank, offset: u64) -> Result<u32, Fault> {
        let window = self.region(bank, offset, 4)?;
        // SAFETY: aligned and checked within the matching probe-owned BAR.
        let value = unsafe { window.read32(offset) };
        if value == u32::MAX {
            return Err(Fault::Register(bank, offset));
        }
        Ok(value)
    }

    pub fn write(self, bank: Bank, offset: u64, value: u32) -> Result<(), Fault> {
        let window = self.region(bank, offset, 4)?;
        // SAFETY: aligned and checked within the matching probe-owned BAR.
        #[cfg(feature = "builtin")]
        unsafe {
            window.write32(offset, value)
        };
        #[cfg(feature = "module")]
        if !window.write32(offset, value) {
            return Err(Fault::Register(bank, offset));
        }
        Ok(())
    }

    pub fn write64(self, offset: u64, value: u64) -> Result<(), Fault> {
        let window = self.region(Bank::Ip, offset, 8)?;
        // SAFETY: aligned, in range, and the IP register accepts a paired value.
        #[cfg(feature = "builtin")]
        unsafe {
            window.write64(offset, value)
        };
        #[cfg(feature = "module")]
        if !window.write64(offset, value) {
            return Err(Fault::Register(Bank::Ip, offset));
        }
        Ok(())
    }

    fn update(self, bank: Bank, offset: u64, clear: u32, set: u32) -> Result<(), Fault> {
        self.write(bank, offset, (self.read(bank, offset)? & !clear) | set)
    }

    pub async fn wait(
        self,
        bank: Bank,
        offset: u64,
        mask: u32,
        expected: u32,
        milliseconds: u64,
    ) -> Result<(), Fault> {
        let deadline = Deadline::after_ms(milliseconds);
        loop {
            let value = self.read(bank, offset)?;
            if value & mask == expected {
                return Ok(());
            }
            if deadline.expired() {
                return Err(Fault::Timeout(bank, offset, value));
            }
            sleep_us(10, 30).await;
        }
    }

    fn ratios(self) -> Result<[u8; 3], Fault> {
        let min_nominal = self.read(Bank::Buttress, BTRS_MIN_NOMINAL_FUSE)?;
        let min = min_nominal as u8;
        let max = self.read(Bank::Buttress, BTRS_MAX_FUSE)? as u8;
        if min == 0 || max < min {
            return Err(Fault::Register(Bank::Buttress, BTRS_MIN_NOMINAL_FUSE));
        }
        let nominal = ((min_nominal >> 8) as u8).clamp(min, max);
        Ok([min, nominal, max])
    }

    async fn workpoint(self, ratios: [u8; 3], on: bool) -> Result<(), Fault> {
        let bank = Bank::Buttress;
        let [min, nominal, max] = ratios.map(u32::from);
        let power_hint = if on { 0x0080_0000 } else { 0 };
        self.wait(bank, BTRS_WP_COMMAND, 1, 0, 1500).await?;
        self.write(bank, BTRS_WP_MIN_MAX, min | max << 16)?;
        self.write(bank, BTRS_WP_TARGET_EPP, nominal | power_hint)?;
        self.write(bank, BTRS_WP_CFG_CDYN, power_hint)?;
        self.update(bank, BTRS_WP_COMMAND, 0, 1)?;
        self.wait(bank, BTRS_WP_COMMAND, 1, 0, 1500).await?;
        self.wait(bank, BTRS_STATUS, 1, u32::from(on), 1500).await
    }

    async fn path(self, request: u64, mask: u32) -> Result<(), Fault> {
        self.update(Bank::Ip, request, 0, mask)?;
        self.wait(Bank::Ip, request + 4, mask, mask, 150).await?;
        self.wait(Bank::Ip, request + 8, mask, 0, 150).await
    }

    pub async fn power_on(self, generation: IpGen, revision: u8) -> Result<[u8; 3], Fault> {
        let b = Bank::Buttress;
        let ip = Bank::Ip;
        let ratios = self.ratios()?;
        self.wait(b, BTRS_D0I3, 1, 0, 150).await?;
        self.update(b, BTRS_D0I3, 1 << 2, 0)?;
        self.wait(b, BTRS_D0I3, 1, 0, 150).await?;
        self.workpoint(ratios, true).await?;
        let relinquish = if generation == IpGen::Ip40xx && revision < 0x4 {
            1 << 12
        } else {
            0
        };
        self.update(b, BTRS_STATUS, 1 << 11, relinquish)?;
        for offset in [HOST_PATH, HOST_PATH + 4, HOST_PATH + 8] {
            self.wait(ip, offset, 1, 0, 150).await?;
        }
        self.update(ip, IDLE_GENERATOR, 1, 0)?;
        self.wait(b, BTRS_STATUS, 1 << 6, 1 << 6, 150).await?;

        if generation == IpGen::Ip50xx {
            self.write(ip, ISLAND_POST_DELAY, 0)?;
            self.write(ip, ISLAND_STATUS_DELAY, 3)?;
        }
        let island = 1 << 3;
        self.update(ip, TRICKLE, 0, island)?;
        sleep_us(1, 4).await;
        self.update(ip, POWER_ISLAND, 0, island)?;
        self.wait(ip, ISLAND_STATUS, island, island, 150).await?;
        self.wait(ip, TOP_PATH, 0x5, 0, 150).await?;
        let master_clocks = (1 << 1) | (1 << 10) | (1 << 11);
        self.update(ip, HOST_CLOCKS, 0, master_clocks)?;
        self.update(ip, ISOLATION, island, 0)?;
        self.update(ip, HOST_RESET, 0, master_clocks)?;
        self.path(HOST_PATH, 1).await?;
        self.write(b, 0x54, 0xf711_f711)?;
        self.write(b, 0x24, 0x0000_f711)?;
        self.path(TOP_PATH, 0x5).await?;
        Ok(ratios)
    }

    pub async fn start_firmware(self, entry: u64) -> Result<(), Fault> {
        self.update(Bank::Ip, WALK_SNOOP, 1 << 5, (1 << 3) | (1 << 4))?;
        self.update(Bank::Ip, SUBSTREAM_VALID, 0, 0x3f)?;
        self.path(CPU_PATH, 1).await?;
        self.write64(ENTRY, entry << 3)?;
        self.update(Bank::Ip, ENTRY, 0, 1)
    }

    pub async fn reset(self) -> Result<(), Fault> {
        let b = Bank::Buttress;
        self.update(b, BTRS_STATUS, 0, 1 << 12)?;
        self.wait(b, BTRS_RESET, 1, 0, 150).await?;
        self.update(b, BTRS_RESET, 0, 1)?;
        self.wait(b, BTRS_RESET, 1, 0, 150).await
    }

    pub fn receive(self) -> Result<Option<u32>, Fault> {
        if self.read(Bank::Ip, FIFO_STATUS)? & 0x00ff_0000 == 0 {
            return Ok(None);
        }
        self.read(Bank::Ip, FIFO_RX).map(Some)
    }

    pub fn transmit(self, vpu_addr: u32) -> Result<(), Fault> {
        self.write(Bank::Ip, FIFO_TX, vpu_addr)
    }

    pub fn doorbell(self, bell: u32) -> Result<(), Fault> {
        self.write(
            Bank::Ip,
            DOORBELL_ZERO + u64::from(bell) * DOORBELL_STRIDE,
            1,
        )
    }
}
