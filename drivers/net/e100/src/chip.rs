// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright(c) 1999 - 2006 Intel Corporation.
// Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/net/ethernet/intel/e100.c
// Modified 2026-12-22: rewritten in Rust over NARF's MMIO and locking.
// Linux kernel credits: see LICENSES.md.

//! The chip behind its registers: reset, self-test, serial EEPROM, MDIO and
//! the mailbox that starts the command and receive units.

use alloc::vec::Vec;

use narf_bus::MmioRegion;
use narf_lib::sync::IrqSafeSpinLock;
use narf_time::Deadline;

use crate::hw::{self, csr, eeprom, Mac};

/// Clause 22 registers and bits (`include/uapi/linux/mii.h`).
pub mod mii {
    pub const BMCR: u8 = 0x00;
    pub const BMSR: u8 = 0x01;
    pub const PHYSID1: u8 = 0x02;
    pub const PHYSID2: u8 = 0x03;
    pub const ADVERTISE: u8 = 0x04;
    pub const LPA: u8 = 0x05;
    /// National PHYs: congestion control.
    pub const RESV1: u8 = 0x17;
    pub const LED_CONTROL: u8 = 0x1B;
    pub const TPISTATUS: u8 = 0x1B;
    pub const NCONFIG: u8 = 0x1C;

    pub const BMCR_RESET: u16 = 0x8000;
    pub const BMCR_LOOPBACK: u16 = 0x4000;
    pub const BMCR_SPEED100: u16 = 0x2000;
    pub const BMCR_ANENABLE: u16 = 0x1000;
    pub const BMCR_ISOLATE: u16 = 0x0400;
    pub const BMCR_ANRESTART: u16 = 0x0200;
    pub const BMCR_FULLDPLX: u16 = 0x0100;

    pub const BMSR_10FULL: u16 = 0x1000;
    pub const BMSR_ANEGCOMPLETE: u16 = 0x0020;
    pub const BMSR_ANEGCAPABLE: u16 = 0x0008;
    pub const BMSR_LSTATUS: u16 = 0x0004;

    pub const ADVERTISE_10HALF: u16 = 0x0020;
    pub const ADVERTISE_10FULL: u16 = 0x0040;
    pub const ADVERTISE_100HALF: u16 = 0x0080;
    pub const ADVERTISE_100FULL: u16 = 0x0100;
    pub const ADVERTISE_100BASE4: u16 = 0x0200;
    pub const ADVERTISE_PAUSE: u16 = 0x0400;
    pub const ADVERTISE_PAUSE_ASYM: u16 = 0x0800;
    pub const ADVERTISE_ALL: u16 = 0x01E0;
}

/// 82552 register 0x14, SmartSpeed control.
pub const SMARTSPEED: u8 = 0x14;
pub const REV_ANEG: u16 = 0x0200;
pub const ANEG_NOW: u16 = 0x0400;

/// PHY ids that need special care, `PHYSID2 << 16 | PHYSID1`.
const PHY_82552_V: u32 = 0xD061_004D;
const PHY_NSC_TX: u32 = 0x5C00_2000;
const NSC_MODEL_MASK: u32 = 0xFFF0_FFFF;

/// Busy-wait `us` microseconds.
pub fn udelay(us: u64) {
    let d = Deadline::after_us(us);
    while !d.expired() {
        core::hint::spin_loop();
    }
}

/// Wait `ms` milliseconds with the rest of the system served.
pub fn msleep(ms: u64) {
    let _ = narf_scheduler::responsive_spin_until(|| false, Deadline::after_ms(ms));
}

/// How the PHY's registers are reached.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Mdio {
    Hw,
    /// 82552: autonegotiation reaches 100 Mb/s only when `BMCR` asks for it.
    V82552,
    /// There is no MII; answer for a 10 Mb/s PHY.
    Emulated,
}

/// The PHY in use (`struct mii_if_info`).
#[derive(Copy, Clone, Debug)]
pub struct Phy {
    pub addr: u8,
    pub id: u32,
    mdio: Mdio,
}

impl Phy {
    pub fn is_82552(&self) -> bool {
        self.id == PHY_82552_V
    }
    /// The PHY has management registers.
    pub fn has_mii(&self) -> bool {
        self.mdio != Mdio::Emulated
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ChipError {
    /// The self-test failed, or its result never arrived in memory.
    SelfTest,
    EepromCorrupted,
    NoPhy,
    /// The mailbox did not take a command.
    Mailbox,
}

/// The registers. The mailbox and MDIO each take several accesses, so they
/// have a lock.
#[derive(Debug)]
pub struct Chip {
    mmio: MmioRegion,
    /// Linux `cmd_lock`: the command bytes of the SCB.
    scb: IrqSafeSpinLock<()>,
    /// Linux `mdio_lock`.
    mdio: IrqSafeSpinLock<()>,
    phy: IrqSafeSpinLock<Phy>,
}

impl Chip {
    /// `None` when BAR 0 is too small for the registers.
    pub fn new(mmio: MmioRegion) -> Option<Self> {
        (mmio.len >= csr::LEN).then(|| Self {
            mmio,
            scb: IrqSafeSpinLock::new(()),
            mdio: IrqSafeSpinLock::new(()),
            phy: IrqSafeSpinLock::new(Phy {
                addr: 1,
                id: u32::MAX,
                mdio: Mdio::Hw,
            }),
        })
    }

    fn r8(&self, at: u64) -> u8 {
        // SAFETY: `at` is a CSR offset below `csr::LEN`, inside the BAR
        // mapped for the life of `self` (checked in `new`).
        unsafe { self.mmio.read8(at) }
    }
    fn w8(&self, at: u64, v: u8) {
        // SAFETY: as in `r8`.
        unsafe { self.mmio.write8(at, v) }
    }
    fn r32(&self, at: u64) -> u32 {
        // SAFETY: as in `r8`; every 32-bit CSR is aligned.
        unsafe { self.mmio.read32(at) }
    }
    fn w32(&self, at: u64, v: u32) {
        // SAFETY: as in `r32`.
        unsafe { self.mmio.write32(at, v) }
    }
    /// `e100_write_flush`: a read pushes posted writes to the device.
    fn flush(&self) {
        let _ = self.r8(csr::STATUS);
    }

    pub fn status(&self) -> u8 {
        self.r8(csr::STATUS)
    }

    /// Read and acknowledge the interrupt causes; 0 when none is ours.
    pub fn take_causes(&self) -> u8 {
        match self.r8(csr::STAT_ACK) {
            hw::STAT_NOT_PRESENT => 0,
            0 => 0,
            stat => {
                self.w8(csr::STAT_ACK, stat);
                stat
            }
        }
    }
    pub fn ack(&self, causes: u8) {
        self.w8(csr::STAT_ACK, causes);
    }

    /// `e100_enable_irq` / `e100_disable_irq`.
    pub fn set_irq(&self, on: bool) {
        let _g = self.scb.lock();
        let mask = if on { hw::IRQ_UNMASK } else { hw::IRQ_MASK_ALL };
        self.w8(csr::CMD_HI, mask);
        self.flush();
    }
    /// Raise an interrupt; the mask bit beside it stays.
    pub fn software_irq(&self) {
        let _g = self.scb.lock();
        self.w8(csr::CMD_HI, self.r8(csr::CMD_HI) | hw::IRQ_SW_GEN);
        self.flush();
    }

    /// `e100_hw_reset`: idle both units so the chip leaves the bus, reset
    /// it, and mask its interrupt, which the reset unmasks.
    pub fn reset(&self) {
        for command in [hw::PORT_SELECTIVE_RESET, hw::PORT_SOFTWARE_RESET] {
            self.w32(csr::PORT, command);
            self.flush();
            udelay(20);
        }
        self.set_irq(false);
    }

    /// `e100_self_test`: the chip checks itself and stores the outcome at
    /// `at`, which is also the first proof that it reaches memory. `result`
    /// reads back the stored (signature, result) and is primed by the caller.
    pub fn self_test(&self, at: u32, result: impl Fn() -> (u32, u32)) -> Result<(), ChipError> {
        self.w32(csr::PORT, hw::PORT_SELFTEST | at);
        self.flush();
        msleep(10);
        // The test unmasks interrupts.
        self.set_irq(false);
        match result() {
            (signature, 0) if signature != 0 => Ok(()),
            _ => Err(ChipError::SelfTest),
        }
    }

    /// `e100_exec_cmd`: hand the mailbox a command, once it took the last
    /// one. Waits at most `patience_us`.
    pub fn exec(&self, command: u8, pointer: u32, patience_us: u64) -> Result<(), ChipError> {
        let _g = self.scb.lock();
        let deadline = Deadline::after_us(patience_us);
        while self.r8(csr::CMD_LO) != 0 {
            if deadline.expired() {
                return Err(ChipError::Mailbox);
            }
            core::hint::spin_loop();
        }
        if command != hw::scb::CUC_RESUME {
            self.w32(csr::GEN_PTR, pointer);
        }
        self.w8(csr::CMD_LO, command);
        Ok(())
    }

    /// `SCB` as `e100_get_regs` reports it.
    pub fn scb_word(&self) -> u32 {
        let b = [csr::STATUS, csr::STAT_ACK, csr::CMD_LO, csr::CMD_HI].map(|at| self.r8(at));
        u32::from_le_bytes(b)
    }

    // ── serial EEPROM ─────────────────────────────────────────────

    /// Clock `bits` into the EEPROM, most significant first, calling `each`
    /// with the index of the bit and what the EEPROM drove meanwhile.
    fn eeprom_shift(&self, bits: u32, mut each: impl FnMut(u32, bool) -> u32) {
        const SK: u8 = 0x01;
        const CS: u8 = 0x02;
        const DI: u8 = 0x04;
        const DO: u8 = 0x08;
        let put = |v: u8| {
            self.w8(csr::EEPROM_CTRL, v);
            self.flush();
            udelay(4);
        };
        put(CS | SK);
        let mut i = 32;
        while i > 0 {
            i -= 1;
            let line = if bits >> i & 1 != 0 { CS | DI } else { CS };
            put(line);
            put(line | SK);
            i = each(i, self.r8(csr::EEPROM_CTRL) & DO != 0);
        }
    }
    fn eeprom_deselect(&self) {
        self.w8(csr::EEPROM_CTRL, 0);
        self.flush();
        udelay(4);
    }

    /// `e100_eeprom_read`. The part drives a zero once it has the whole
    /// address, which tells how many address bits it takes: `addr_len` is
    /// corrected to that.
    fn eeprom_read(&self, addr_len: &mut u32, addr: u16) -> u16 {
        const OP_READ: u32 = 0x06;
        let mut data = 0u16;
        self.eeprom_shift((OP_READ << *addr_len | u32::from(addr)) << 16, |i, out| {
            let mut i = i;
            if !out && i > 16 {
                *addr_len = addr_len.saturating_sub(i - 16);
                i = 17;
            }
            data = data << 1 | u16::from(out);
            i
        });
        self.eeprom_deselect();
        data
    }

    /// `e100_eeprom_load`: the whole image, checksum included.
    pub fn eeprom_load(&self) -> Result<Vec<u16>, ChipError> {
        let mut addr_len = 8;
        self.eeprom_read(&mut addr_len, 0);
        let words: Vec<u16> = (0..1u16 << addr_len)
            .map(|a| self.eeprom_read(&mut addr_len, a))
            .collect();
        if eeprom::valid(&words) {
            Ok(words)
        } else {
            Err(ChipError::EepromCorrupted)
        }
    }

    /// `e100_eeprom_write` of one word of an image of `len` words.
    pub fn eeprom_write(&self, len: usize, addr: usize, data: u16) {
        const OP_WRITE: u32 = 0x05;
        const OP_WRITE_DISABLE: u32 = 0x10;
        const OP_WRITE_ENABLE: u32 = 0x13;
        let addr_len = len.trailing_zeros();
        for command in [
            OP_WRITE_ENABLE << (addr_len - 2),
            (OP_WRITE << addr_len | addr as u32) << 16 | u32::from(data),
            OP_WRITE_DISABLE << (addr_len - 2),
        ] {
            self.eeprom_shift(command, |i, _| i);
            msleep(10);
            self.eeprom_deselect();
        }
    }

    // ── MDIO ──────────────────────────────────────────────────────

    /// `mdio_ctrl_hw`: one register access. The bus gives no error, so a
    /// PHY that does not answer reads as all ones, a stuck bus as zero.
    fn mdio_hw(&self, addr: u8, direction: u32, reg: u8, data: u16) -> u16 {
        let _g = self.mdio.lock();
        let ready = || {
            for _ in 0..100 {
                let v = self.r32(csr::MDI_CTRL);
                if v & hw::MDI_READY != 0 {
                    return Some(v);
                }
                udelay(20);
            }
            None
        };
        if ready().is_none() {
            return 0;
        }
        self.w32(
            csr::MDI_CTRL,
            u32::from(reg) << 16 | u32::from(addr) << 21 | direction | u32::from(data),
        );
        udelay(20);
        ready().unwrap_or(0) as u16
    }

    pub fn phy(&self) -> Phy {
        *self.phy.lock()
    }

    pub fn mdio_read(&self, reg: u8) -> u16 {
        let phy = self.phy();
        if phy.has_mii() {
            return self.mdio_hw(phy.addr, hw::MDI_READ, reg, 0);
        }
        match reg {
            mii::BMCR => mii::BMCR_ANENABLE | mii::BMCR_FULLDPLX,
            mii::BMSR => mii::BMSR_LSTATUS | mii::BMSR_ANEGCAPABLE | mii::BMSR_10FULL,
            mii::ADVERTISE => mii::ADVERTISE_10HALF | mii::ADVERTISE_10FULL,
            _ => 0xFFFF,
        }
    }

    pub fn mdio_write(&self, reg: u8, mut data: u16) {
        let phy = self.phy();
        if !phy.has_mii() {
            return;
        }
        if phy.mdio == Mdio::V82552
            && reg == mii::BMCR
            && data & (mii::BMCR_ANRESTART | mii::BMCR_ANENABLE) != 0
        {
            let advertise = self.mdio_read(mii::ADVERTISE);
            if advertise & mii::ADVERTISE_100FULL != 0 {
                data |= mii::BMCR_SPEED100 | mii::BMCR_FULLDPLX;
            } else if advertise & mii::ADVERTISE_100HALF != 0 {
                data |= mii::BMCR_SPEED100;
            }
        }
        self.mdio_hw(phy.addr, hw::MDI_WRITE, reg, data);
    }

    /// `e100_phy_init`: find the PHY, isolate every other address and set
    /// what its model needs. `fixed`: the user forced the link, so the PHY
    /// must not swap its pairs either.
    pub fn phy_init(
        &self,
        eeprom: &[u16],
        ich: bool,
        mac: Mac,
        fixed: bool,
    ) -> Result<(), ChipError> {
        let read = |addr, reg| self.mdio_hw(addr, hw::MDI_READ, reg, 0);
        // Address 1 is where nearly every board has it.
        let found = [1u8, 0].into_iter().chain(2..32).find_map(|addr| {
            let bmcr = read(addr, mii::BMCR);
            read(addr, mii::BMSR);
            let stat = read(addr, mii::BMSR);
            (bmcr != 0xFFFF && (stat != 0 || bmcr != 0)).then_some((addr, bmcr))
        });
        let Some((addr, bmcr)) = found else {
            if !eeprom::without_mii(eeprom) {
                return Err(ChipError::NoPhy);
            }
            *self.phy.lock() = Phy {
                addr: 0,
                id: u32::MAX,
                mdio: Mdio::Emulated,
            };
            return Ok(());
        };
        let id = u32::from(read(addr, mii::PHYSID2)) << 16 | u32::from(read(addr, mii::PHYSID1));
        let mut phy = Phy {
            addr,
            id,
            mdio: Mdio::Hw,
        };
        *self.phy.lock() = phy;

        let write = |addr, v| self.mdio_hw(addr, hw::MDI_WRITE, mii::BMCR, v);
        for other in 0..32 {
            if other != addr {
                write(other, mii::BMCR_ISOLATE);
            } else if !phy.is_82552() {
                write(addr, read(addr, mii::BMCR) & !mii::BMCR_ISOLATE);
            }
        }
        // The 82552 answers at every address: select it last.
        if phy.is_82552() {
            write(addr, bmcr & !mii::BMCR_ISOLATE);
        }

        if id & NSC_MODEL_MASK == PHY_NSC_TX {
            const CONG_ENABLE: u16 = 0x0100;
            const CONG_TXREADY: u16 = 0x0400;
            let cong = self.mdio_read(mii::RESV1);
            self.mdio_write(mii::RESV1, (cong | CONG_TXREADY) & !CONG_ENABLE);
        }
        if phy.is_82552() {
            phy.mdio = Mdio::V82552;
            *self.phy.lock() = phy;
            // It does not advertise flow control by itself.
            let advertise = self.mdio_read(mii::ADVERTISE);
            self.mdio_write(
                mii::ADVERTISE,
                advertise | mii::ADVERTISE_PAUSE | mii::ADVERTISE_PAUSE_ASYM,
            );
            self.mdio_write(mii::BMCR, self.mdio_read(mii::BMCR) | mii::BMCR_RESET);
        } else {
            const AUTO_SWITCH: u16 = 0x0080;
            let board = eeprom.get(eeprom::CNFG_MDIX).copied().unwrap_or(0);
            if mac >= Mac::D102
                || (ich
                    && self.mdio_read(mii::TPISTATUS) & 0x8000 != 0
                    && board & eeprom::MDIX_ENABLED != 0)
            {
                self.mdio_write(mii::NCONFIG, if fixed { 0 } else { AUTO_SWITCH });
            }
        }
        Ok(())
    }
}
