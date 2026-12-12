// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Intel ICH SMBus controller — clean-room.
//!
//! Reference: **"Intel I/O Controller Hub 9 (ICH9) Family
//! Datasheet"** (or any later ICH/PCH datasheet — the SMBus
//! register layout is unchanged across the family). Section
//! references below (`§16.x`) point at the ICH9 datasheet.
//!
//! ## PCI identification
//!
//! SMBus is PCI **Class 0x0C / Subclass 0x05**. The ICH9 SMBus
//! function (`8086:2930`) is what QEMU's q35 chipset advertises;
//! ICH10 (`3A30`), C200/C600 (`1C22` / `1D22`), and the Cougar
//! Point family (`1E22`) all use the same register layout.
//!
//! ## Register layout (BAR4, IO space)
//!
//! | offset | name      | width | description                  |
//! |--------|-----------|-------|------------------------------|
//! | 0x00   | HST_STS   | u8    | Host Status                  |
//! | 0x02   | HST_CNT   | u8    | Host Control                 |
//! | 0x03   | HST_CMD   | u8    | Host Command (SMBus command) |
//! | 0x04   | XMIT_SLVA | u8    | Transmit Slave Address       |
//! | 0x05   | HST_D0    | u8    | Host Data 0                  |
//! | 0x06   | HST_D1    | u8    | Host Data 1                  |
//! | 0x07   | HOST_BLOCK_DB | u8 | Host Block Data Byte         |
//! | 0x0C   | AUX_STS   | u8    | Auxiliary Status (ICH4+)     |
//! | 0x0D   | AUX_CTL   | u8    | Auxiliary Control (ICH4+)    |
//!
//! HST_CNT bits: bit 6 = START, bits[4:2] = SMB_CMD_PROTOCOL.
//!   000 = Quick     001 = Byte         010 = Byte Data
//!   011 = Word Data 100 = Process Call 101 = Block
//!
//! HST_STS bits: bit 0 = HOST_BUSY, bit 1 = INTR (success), bit 2 =
//!   DEV_ERR, bit 3 = BUS_ERR, bit 4 = FAILED, bit 7 = BYTE_DONE
//!   (one block byte clocked in). Write-1-to-clear.
//!
//! ## Packet error checking (PEC)
//!
//! ICH4 and later append and check the SMBus PEC byte in hardware:
//! AUX_CTL bit 0 (AAC, "automatically append CRC") turns it on for
//! the next transaction, and a PEC mismatch on a read reports
//! DEV_ERR with AUX_STS bit 0 (CRCE) set. This driver follows Linux
//! `drivers/i2c/busses/i2c-i801.c` `i801_access`: the `*_pec`
//! transactions set AAC only for a caller that asks for PEC on a host
//! that has it, clear it on every other transaction and again after
//! each PEC transaction, clear a stale CRCE before starting, and
//! report a DEV_ERR with CRCE as [`SmbusError::PecError`] (i801's
//! `-EBADMSG`) rather than as a NAK. On a host without PEC the
//! request is ignored, as i801 ignores `I2C_CLIENT_PEC` there.

extern crate alloc;

use narf_bus::{BusDevice, BusDeviceCap};
use narf_capabilities::{Cap, Write};
use narf_lib::sync::IrqSafeSpinLock;

// ── PCI device ids we recognise ─────────────────────────────────────

pub const SMBUS_VENDOR: u16 = 0x8086;

/// QEMU q35 / real ICH9.
pub const SMBUS_ICH9_DEV: u16 = 0x2930;
/// ICH10.
pub const SMBUS_ICH10_DEV: u16 = 0x3A30;
/// 5/6/7 series PCH (C200 / Cougar Point).
pub const SMBUS_PCH_DEV: u16 = 0x1C22;
pub const SMBUS_PCH_DEV_2: u16 = 0x1E22;

// PCI class triple matching SMBus controllers.
pub const SMBUS_PCI_CLASS: u8 = 0x0C;
pub const SMBUS_PCI_SUBCLASS: u8 = 0x05;

// ── Register offsets (BAR4 is IO; we read/write u8) ─────────────────

const SMB_HST_STS: u16 = 0x00;
const SMB_HST_CNT: u16 = 0x02;
const SMB_HST_CMD: u16 = 0x03;
const SMB_XMIT_SLVA: u16 = 0x04;
const SMB_HST_D0: u16 = 0x05;
const SMB_HST_D1: u16 = 0x06;
const SMB_HOST_BLOCK_DB: u16 = 0x07;
/// Auxiliary Status (ICH4 and later; i801 `SMBAUXSTS`).
const SMB_AUX_STS: u16 = 0x0C;
/// Auxiliary Control (ICH4 and later; i801 `SMBAUXCTL`).
const SMB_AUX_CTL: u16 = 0x0D;

// AUX_STS / AUX_CTL bits.
/// CRCE: the last read's PEC byte did not match (write-1-to-clear;
/// i801 `SMBAUXSTS_CRCE`).
const AUX_STS_CRCE: u8 = 1 << 0;
/// AAC: append / check the PEC byte in hardware (i801
/// `SMBAUXCTL_CRC`).
const AUX_CTL_CRC: u8 = 1 << 0;

// HST_STS bits.
const STS_HOST_BUSY: u8 = 1 << 0;
const STS_INTR: u8 = 1 << 1;
const STS_DEV_ERR: u8 = 1 << 2;
const STS_BUS_ERR: u8 = 1 << 3;
const STS_FAILED: u8 = 1 << 4;
/// BYTE_DONE (bit 7): set once per byte during block
/// transfers — the per-byte completion signal the I2C block
/// read polls (Linux `i2c-i801.c` `SMBHSTSTS_BYTE_DONE`).
const STS_BYTE_DONE: u8 = 1 << 7;
const STS_ALL_ERRS: u8 = STS_DEV_ERR | STS_BUS_ERR | STS_FAILED;

// HST_CNT bits.
const CNT_START: u8 = 1 << 6;
const CNT_PROTO_BYTE_DATA: u8 = 0b010 << 2;
const CNT_PROTO_WORD_DATA: u8 = 0b011 << 2;
const CNT_PROTO_BLOCK: u8 = 0b101 << 2;
/// I2C Block Read (`I801_I2C_BLOCK_DATA`, 0x18) and I2C Block
/// Last (`I801_I2C_BLOCK_LAST`, 0x38) — HST_CNT protocol 110 /
/// 111, ICH5 and later. See [`Smbus::read_i2c_block_data`].
const CNT_PROTO_I2C_BLOCK: u8 = 0b110 << 2;
const CNT_PROTO_I2C_BLOCK_LAST: u8 = 0b111 << 2;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SmbusError {
    BarMissing,
    Busy,
    DeviceError,
    BusError,
    Failed,
    Timeout,
    /// The device answered but the PEC byte did not match the
    /// transaction (DEV_ERR with AUX_STS.CRCE; Linux i801 returns
    /// `-EBADMSG`).
    PecError,
}

/// Intel SMBus hosts without hardware PEC: 82801AA (ICH), 82801AB
/// (ICH0), 82801BA (ICH2) and 82801CA (ICH3). Linux i801 gives every
/// later part `FEATURE_SMBUS_PEC` (`FEATURES_ICH4` and up).
const NO_PEC_DEVS: [u16; 4] = [0x2413, 0x2423, 0x2443, 0x2483];

/// Whether the SMBus function `vendor:device` checks PEC in hardware.
/// Only Intel ICH4-and-later hosts do; the class match in
/// [`register_pci_driver`] can bind other vendors' SMBus functions,
/// whose register files have no AUX_CTL / AUX_STS at these offsets,
/// so they never get PEC.
pub fn host_has_pec(vendor: u16, device: u16) -> bool {
    vendor == SMBUS_VENDOR && !NO_PEC_DEVS.contains(&device)
}

#[derive(Debug)]
pub struct Smbus {
    /// IO-space base address (BAR4).
    io_base: u16,
    /// The host appends and checks PEC in hardware
    /// ([`host_has_pec`]).
    pec_capable: bool,
}

impl Smbus {
    /// Bring up the controller — no programming required, the
    /// SMBus host controller is always live; we just capture the
    /// IO base.
    ///
    /// # Safety
    /// Caller owns BAR4 exclusively.
    pub unsafe fn bring_up(
        device: &BusDevice,
        _cap: &Cap<BusDeviceCap, Write>,
    ) -> Result<Self, SmbusError> {
        // SMBus uses IO-space BARs (PIO on x86_64). The
        // `narf-bus::map_bar` path expects MMIO — for SMBus we
        // dig into device.bars directly.
        let io_base = io_bar4(device).ok_or(SmbusError::BarMissing)?;
        let host = Self {
            io_base,
            pec_capable: host_has_pec(device.id.vendor, device.id.device),
        };
        if host.pec_capable {
            // Firmware may leave AAC set; i801_probe clears it so
            // only a caller that asks for PEC gets it.
            // SAFETY: x86_64 PIO; SMBus IO window owned by us.
            unsafe {
                let ctl = pio_in8(io_base + SMB_AUX_CTL);
                pio_out8(io_base + SMB_AUX_CTL, ctl & !AUX_CTL_CRC);
            }
        }
        Ok(host)
    }

    /// Whether this host checks PEC in hardware. When it does not,
    /// the `*_pec` transactions run without PEC.
    pub fn supports_pec(&self) -> bool {
        self.pec_capable
    }

    /// Wait for the host to go idle, then program AUX_CTL.AAC for
    /// the next transaction as i801_access does: set when `pec` is
    /// asked for on a PEC-capable host, cleared otherwise, after
    /// clearing a stale CRCE (`i801_check_pre`). Returns whether the
    /// transaction runs with PEC.
    fn begin(&self, pec: bool) -> Result<bool, SmbusError> {
        self.wait_idle()?;
        if !self.pec_capable {
            return Ok(false);
        }
        // SAFETY: x86_64 PIO; SMBus IO window owned by us, host idle.
        unsafe {
            let crce = pio_in8(self.io_base + SMB_AUX_STS) & AUX_STS_CRCE;
            if crce != 0 {
                pio_out8(self.io_base + SMB_AUX_STS, crce);
            }
            let ctl = pio_in8(self.io_base + SMB_AUX_CTL);
            let ctl = if pec {
                ctl | AUX_CTL_CRC
            } else {
                ctl & !AUX_CTL_CRC
            };
            pio_out8(self.io_base + SMB_AUX_CTL, ctl);
        }
        Ok(pec)
    }

    /// Close a transaction opened by [`Smbus::begin`]. A DEV_ERR
    /// with CRCE set is a PEC mismatch, not a NAK
    /// (`i801_check_post`), and CRCE is cleared; AAC is cleared
    /// after a PEC transaction because some firmware dislikes it
    /// left on across reboot or resume (i801_access).
    fn finish<R>(&self, hwpec: bool, result: Result<R, SmbusError>) -> Result<R, SmbusError> {
        if !self.pec_capable {
            return result;
        }
        let result = match result {
            Err(SmbusError::DeviceError) => {
                // SAFETY: x86_64 PIO; SMBus IO window owned by us.
                let crce = unsafe { pio_in8(self.io_base + SMB_AUX_STS) } & AUX_STS_CRCE;
                if crce != 0 {
                    // SAFETY: same.
                    unsafe { pio_out8(self.io_base + SMB_AUX_STS, crce) };
                    Err(SmbusError::PecError)
                } else {
                    Err(SmbusError::DeviceError)
                }
            }
            other => other,
        };
        if hwpec {
            // SAFETY: x86_64 PIO; SMBus IO window owned by us.
            unsafe {
                let ctl = pio_in8(self.io_base + SMB_AUX_CTL);
                pio_out8(self.io_base + SMB_AUX_CTL, ctl & !AUX_CTL_CRC);
            }
        }
        result
    }

    /// Wait for HOST_BUSY to clear, then clear status latches.
    fn wait_idle(&self) -> Result<(), SmbusError> {
        // responsive_spin_until ticks sleep_pumps so cursor/FB stay
        // alive. SMBus 3.0 §4.3 caps a single transaction at 35 ms
        // (T_TIMEOUT); 100 ms is the wedge threshold.
        let done = narf_scheduler::responsive_spin_until(
            // SAFETY: x86_64 PIO; SMBus IO window owned by us.
            || unsafe { pio_in8(self.io_base + SMB_HST_STS) } & STS_HOST_BUSY == 0,
            narf_time::Deadline::after_ms(100),
        );
        if !done {
            return Err(SmbusError::Busy);
        }
        // Clear any pending status (write-1-clear).
        // SAFETY: x86_64 PIO; SMBus IO window owned by us.
        unsafe {
            pio_out8(self.io_base + SMB_HST_STS, 0xFF);
        }
        Ok(())
    }

    /// Wait for INTR (success) or any error bit.
    fn wait_complete(&self) -> Result<(), SmbusError> {
        // responsive_spin_until ticks sleep_pumps so cursor/FB stay
        // alive. SMBus 3.0 §4.3 T_TIMEOUT 35 ms upper bound; 250 ms
        // wedge threshold.
        let done = narf_scheduler::responsive_spin_until(
            // SAFETY: x86_64 PIO.
            || unsafe { pio_in8(self.io_base + SMB_HST_STS) }
                & (STS_BUS_ERR | STS_DEV_ERR | STS_FAILED | STS_INTR)
                != 0,
            narf_time::Deadline::after_ms(250),
        );
        if !done {
            return Err(SmbusError::Timeout);
        }
        // SAFETY: x86_64 PIO.
        let s = unsafe { pio_in8(self.io_base + SMB_HST_STS) };
        if s & STS_BUS_ERR != 0 {
            return Err(SmbusError::BusError);
        }
        if s & STS_DEV_ERR != 0 {
            return Err(SmbusError::DeviceError);
        }
        if s & STS_FAILED != 0 {
            return Err(SmbusError::Failed);
        }
        // INTR set — clear status.
        // SAFETY: x86_64 PIO.
        unsafe {
            pio_out8(self.io_base + SMB_HST_STS, STS_INTR | STS_ALL_ERRS);
        }
        Ok(())
    }

    /// Wait for BYTE_DONE (one block byte clocked in) or any
    /// error bit. Mirrors the per-byte wait in Linux
    /// `i2c-i801.c` `i801_block_transaction_byte_by_byte`
    /// (MAX_TIMEOUT 100 ms per byte).
    fn wait_byte_done(&self) -> Result<(), SmbusError> {
        let done = narf_scheduler::responsive_spin_until(
            // SAFETY: x86_64 PIO.
            || unsafe { pio_in8(self.io_base + SMB_HST_STS) }
                & (STS_BYTE_DONE | STS_BUS_ERR | STS_DEV_ERR | STS_FAILED)
                != 0,
            narf_time::Deadline::after_ms(100),
        );
        if !done {
            return Err(SmbusError::Timeout);
        }
        // SAFETY: x86_64 PIO.
        let s = unsafe { pio_in8(self.io_base + SMB_HST_STS) };
        if s & STS_BUS_ERR != 0 {
            return Err(SmbusError::BusError);
        }
        if s & STS_DEV_ERR != 0 {
            return Err(SmbusError::DeviceError);
        }
        if s & STS_FAILED != 0 {
            return Err(SmbusError::Failed);
        }
        Ok(())
    }

    /// Read one byte at `cmd` from device at 7-bit `addr`.
    ///
    /// SMBus protocol "Read Byte Data" (§16.x): sends START, addr +
    /// R/W=W, cmd, repeated START, addr + R/W=R, reads one byte.
    pub fn read_byte_data(&self, addr: u8, cmd: u8) -> Result<u8, SmbusError> {
        self.begin(false)?;
        // SAFETY: x86_64 PIO.
        unsafe {
            // bit 0 = read direction.
            pio_out8(self.io_base + SMB_XMIT_SLVA, (addr << 1) | 1);
            pio_out8(self.io_base + SMB_HST_CMD, cmd);
            pio_out8(self.io_base + SMB_HST_CNT, CNT_START | CNT_PROTO_BYTE_DATA);
        }
        self.wait_complete()?;
        // SAFETY: same.
        let v = unsafe { pio_in8(self.io_base + SMB_HST_D0) };
        Ok(v)
    }

    /// Write one byte `value` at `cmd` on device `addr`.
    pub fn write_byte_data(&self, addr: u8, cmd: u8, value: u8) -> Result<(), SmbusError> {
        self.begin(false)?;
        // SAFETY: x86_64 PIO.
        unsafe {
            pio_out8(self.io_base + SMB_XMIT_SLVA, addr << 1);
            pio_out8(self.io_base + SMB_HST_CMD, cmd);
            pio_out8(self.io_base + SMB_HST_D0, value);
            pio_out8(self.io_base + SMB_HST_CNT, CNT_START | CNT_PROTO_BYTE_DATA);
        }
        self.wait_complete()?;
        Ok(())
    }

    /// Read a 16-bit word at `cmd` from device `addr`.
    pub fn read_word_data(&self, addr: u8, cmd: u8) -> Result<u16, SmbusError> {
        self.read_word_data_pec(addr, cmd, false)
    }

    /// [`Smbus::read_word_data`], with the PEC byte read and checked
    /// in hardware when `pec` is set and the host supports it (Linux
    /// `I2C_CLIENT_PEC`). A mismatch is [`SmbusError::PecError`].
    pub fn read_word_data_pec(&self, addr: u8, cmd: u8, pec: bool) -> Result<u16, SmbusError> {
        let hwpec = self.begin(pec)?;
        let result = self.read_word_xfer(addr, cmd);
        self.finish(hwpec, result)
    }

    fn read_word_xfer(&self, addr: u8, cmd: u8) -> Result<u16, SmbusError> {
        // SAFETY: x86_64 PIO.
        unsafe {
            pio_out8(self.io_base + SMB_XMIT_SLVA, (addr << 1) | 1);
            pio_out8(self.io_base + SMB_HST_CMD, cmd);
            pio_out8(self.io_base + SMB_HST_CNT, CNT_START | CNT_PROTO_WORD_DATA);
        }
        self.wait_complete()?;
        // SAFETY: same.
        let lo = unsafe { pio_in8(self.io_base + SMB_HST_D0) };
        // SAFETY: same.
        let hi = unsafe { pio_in8(self.io_base + SMB_HST_D1) };
        Ok(u16::from_le_bytes([lo, hi]))
    }

    /// Write a 16-bit word `value` at `cmd` on device `addr`.
    ///
    /// SMBus protocol "Write Word Data": START, addr + W, cmd,
    /// data-low, data-high, STOP (low byte first on the wire).
    pub fn write_word_data(&self, addr: u8, cmd: u8, value: u16) -> Result<(), SmbusError> {
        self.write_word_data_pec(addr, cmd, value, false)
    }

    /// [`Smbus::write_word_data`], with the PEC byte appended in
    /// hardware when `pec` is set and the host supports it.
    pub fn write_word_data_pec(
        &self,
        addr: u8,
        cmd: u8,
        value: u16,
        pec: bool,
    ) -> Result<(), SmbusError> {
        let hwpec = self.begin(pec)?;
        let result = self.write_word_xfer(addr, cmd, value);
        self.finish(hwpec, result)
    }

    fn write_word_xfer(&self, addr: u8, cmd: u8, value: u16) -> Result<(), SmbusError> {
        let [lo, hi] = value.to_le_bytes();
        // SAFETY: x86_64 PIO.
        unsafe {
            pio_out8(self.io_base + SMB_XMIT_SLVA, addr << 1);
            pio_out8(self.io_base + SMB_HST_CMD, cmd);
            pio_out8(self.io_base + SMB_HST_D0, lo);
            pio_out8(self.io_base + SMB_HST_D1, hi);
            pio_out8(self.io_base + SMB_HST_CNT, CNT_START | CNT_PROTO_WORD_DATA);
        }
        self.wait_complete()?;
        Ok(())
    }

    /// Read a block at `cmd` from device `addr` into `buf`,
    /// returning the number of payload bytes read.
    ///
    /// SMBus protocol "Block Read": the slave leads with a byte
    /// count; on the ICH host the count lands in HST_D0 and the
    /// payload bytes are popped one at a time from HOST_BLOCK_DB.
    /// A count of zero, or one above the SMBus 32-byte block
    /// maximum / the caller's buffer, is a framing error
    /// ([`SmbusError::Failed`]) — the caller never sees a partial
    /// or over-long block.
    pub fn read_block_data(&self, addr: u8, cmd: u8, buf: &mut [u8]) -> Result<usize, SmbusError> {
        self.read_block_data_pec(addr, cmd, buf, false)
    }

    /// [`Smbus::read_block_data`], with the PEC byte read and checked
    /// in hardware when `pec` is set and the host supports it. A
    /// mismatch is [`SmbusError::PecError`].
    pub fn read_block_data_pec(
        &self,
        addr: u8,
        cmd: u8,
        buf: &mut [u8],
        pec: bool,
    ) -> Result<usize, SmbusError> {
        let hwpec = self.begin(pec)?;
        let result = self.read_block_xfer(addr, cmd, buf);
        self.finish(hwpec, result)
    }

    fn read_block_xfer(&self, addr: u8, cmd: u8, buf: &mut [u8]) -> Result<usize, SmbusError> {
        // SAFETY: x86_64 PIO.
        unsafe {
            pio_out8(self.io_base + SMB_XMIT_SLVA, (addr << 1) | 1);
            pio_out8(self.io_base + SMB_HST_CMD, cmd);
            pio_out8(self.io_base + SMB_HST_CNT, CNT_START | CNT_PROTO_BLOCK);
        }
        self.wait_complete()?;
        // SAFETY: same.
        let count = unsafe { pio_in8(self.io_base + SMB_HST_D0) } as usize;
        if count == 0 || count > 32 || count > buf.len() {
            return Err(SmbusError::Failed);
        }
        for slot in buf.iter_mut().take(count) {
            // SAFETY: same.
            *slot = unsafe { pio_in8(self.io_base + SMB_HOST_BLOCK_DB) };
        }
        Ok(count)
    }

    /// Read a block at `cmd` from device `addr` into `buf`,
    /// returning the number of payload bytes read (always
    /// `buf.len()` on success).
    ///
    /// I2C Block Read (`i2c_smbus_read_i2c_block_data`,
    /// Linux `Documentation/i2c/smbus-protocol`): unlike the
    /// SMBus Block Read ([`Smbus::read_block_data`]) the
    /// slave sends no Count byte — the host counts. The ICH
    /// host issues it byte-by-byte (Linux `i2c-i801.c`
    /// `i801_block_transaction_byte_by_byte`, ICH5 and later
    /// — every controller this driver recognises): the slave
    /// address goes out with the R/#W bit CLEAR even for
    /// reads, and the command byte in HST_D1 (ICH5 datasheet
    /// p.240, via i801); the byte count is preloaded in
    /// HST_D0; each byte is clocked with HST_CNT protocol
    /// 110 (`I2C_BLOCK_DATA`, 0x18), the last with 111
    /// (`I2C_BLOCK_LAST`, 0x38), polling the BYTE_DONE
    /// status bit and popping the byte from HOST_BLOCK_DB.
    /// The block buffer (E32B) is never used for this
    /// transaction — i801 routes I2C block reads around it,
    /// and this driver never enables it.
    ///
    /// Needs silicon validation like the rest of this host
    /// driver (no I2C block read has run against real
    /// hardware in this tree yet). No in-tree transport
    /// consumes it since the RMI4-over-SMBus v1 framing was
    /// removed (issue #2784); it stays on the host surface
    /// for fixtures and future transports.
    pub fn read_i2c_block_data(
        &self,
        addr: u8,
        cmd: u8,
        buf: &mut [u8],
    ) -> Result<usize, SmbusError> {
        if buf.is_empty() || buf.len() > 32 {
            return Err(SmbusError::Failed);
        }
        // i801 never uses PEC for I2C block transactions.
        self.begin(false)?;
        // SAFETY: x86_64 PIO.
        unsafe {
            // R/#W clear even when reading; command in DAT1.
            pio_out8(self.io_base + SMB_XMIT_SLVA, addr << 1);
            pio_out8(self.io_base + SMB_HST_D1, cmd);
            // Host-counted length.
            pio_out8(self.io_base + SMB_HST_D0, buf.len() as u8);
        }
        let last = buf.len() - 1;
        for (i, slot) in buf.iter_mut().enumerate() {
            let proto = if i == last {
                CNT_PROTO_I2C_BLOCK_LAST
            } else {
                CNT_PROTO_I2C_BLOCK
            };
            // SAFETY: x86_64 PIO.
            unsafe {
                pio_out8(
                    self.io_base + SMB_HST_CNT,
                    proto | if i == 0 { CNT_START } else { 0 },
                );
            }
            self.wait_byte_done()?;
            // SAFETY: same.
            *slot = unsafe { pio_in8(self.io_base + SMB_HOST_BLOCK_DB) };
            // Signal SMBBLKDAT ready (write-1-to-clear), as
            // i801 does after every byte.
            // SAFETY: same.
            unsafe {
                pio_out8(self.io_base + SMB_HST_STS, STS_BYTE_DONE | STS_INTR);
            }
        }
        Ok(buf.len())
    }

    /// Write a block at `cmd` on device `addr`.
    ///
    /// SMBus protocol "Block Write" (§16.x): the host sends the
    /// command byte, then the byte count, then the data bytes.
    /// Register model is the mirror of [`Smbus::read_block_data`]
    /// (count in HST_D0, payload through HOST_BLOCK_DB): the ICH
    /// block buffer holds the whole block, so the count and all
    /// data bytes are staged before START — the same preload the
    /// Linux i801 driver performs for block-buffer adapters.
    /// A zero-length or over-32-byte block is a framing error
    /// ([`SmbusError::Failed`]).
    ///
    /// Needs silicon validation like the rest of this host driver
    /// (no SMBus block write has run against real hardware in
    /// this tree yet); the RMI4-over-SMBus v2 transport is the
    /// first consumer.
    pub fn write_block_data(&self, addr: u8, cmd: u8, data: &[u8]) -> Result<(), SmbusError> {
        if data.is_empty() || data.len() > 32 {
            return Err(SmbusError::Failed);
        }
        self.begin(false)?;
        // SAFETY: x86_64 PIO.
        unsafe {
            pio_out8(self.io_base + SMB_XMIT_SLVA, addr << 1);
            pio_out8(self.io_base + SMB_HST_CMD, cmd);
            pio_out8(self.io_base + SMB_HST_D0, data.len() as u8);
            for b in data {
                pio_out8(self.io_base + SMB_HOST_BLOCK_DB, *b);
            }
            pio_out8(self.io_base + SMB_HST_CNT, CNT_START | CNT_PROTO_BLOCK);
        }
        self.wait_complete()?;
        Ok(())
    }
}

// ── Driver-match registration ────────────────────────────────────────

static CONTROLLER: IrqSafeSpinLock<Option<Smbus>> = IrqSafeSpinLock::new(None);

pub fn probe(device: BusDevice, cap: Cap<BusDeviceCap, Write>) -> Result<(), narf_bus::ProbeError> {
    // Class match catches all class-0x0C devices; verify subclass
    // is 0x05 (SMBus) before bringing up. A wrong subclass is an
    // identity mismatch, not a broken device: decline with
    // `NotForThisDriver` so `probe_all` falls through to the next
    // candidate (bus spec §9.3). `BadDevice` below stays reserved
    // for post-identity bring-up failures.
    let subclass = ((device.id.class >> 8) & 0xFF) as u8;
    if subclass != SMBUS_PCI_SUBCLASS {
        return Err(narf_bus::ProbeError::NotForThisDriver);
    }
    if CONTROLLER.lock().is_some() {
        return Ok(());
    }
    narf_bus::pci::set_command(
        &cap,
        &device,
        narf_bus::pci::cmd::IO_SPACE | narf_bus::pci::cmd::INTX_DISABLE,
    )
    .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    // SAFETY: caller-authority.
    let dev = match unsafe { Smbus::bring_up(&device, &cap) } {
        Ok(d) => d,
        Err(_) => return Err(narf_bus::ProbeError::BadDevice),
    };
    *CONTROLLER.lock() = Some(dev);
    narf_drivers::record_bound(narf_drivers::BoundDriver {
        name: alloc::string::String::from("smbus"),
        kind: narf_drivers::BoundKind::Other,
        pci_vid: Some(device.id.vendor),
        pci_did: Some(device.id.device),
        domain: narf_drivers::BoundKind::Other.default_domain(),
    });
    Ok(())
}

pub fn register_pci_driver() {
    narf_bus::register_pci_driver(narf_bus::PciMatch {
        name: "smbus-ich",
        kind: narf_bus::MatchKind::Class {
            class: SMBUS_PCI_CLASS,
            mask: 0xFF,
        },
        probe,
    });
}

pub fn is_probed() -> bool {
    CONTROLLER.lock().is_some()
}

pub fn with_controller<R>(f: impl FnOnce(&Smbus) -> R) -> Option<R> {
    CONTROLLER.lock().as_ref().map(f)
}

// ── helpers ─────────────────────────────────────────────────────────

/// Extract the IO base address from BAR4. SMBus uses IO-space BARs;
/// the low bit of the BAR cfg-space dword is 1 (IO), bits[15:2] are
/// the address.
fn io_bar4(device: &BusDevice) -> Option<u16> {
    use narf_bus::BusKind;
    // Read BAR4 from the PCI cfg-space window.
    let cfg = match device.kind {
        BusKind::Pcie { cfg_phys, .. } => cfg_phys,
        _ => return None,
    };
    // BAR4 lives at 0x10 + 4*4 = 0x20, reached through the segment's mapped
    // ECAM window rather than the raw physical config address.
    let raw = match narf_bus::ecam::ptr_for(cfg, 0x20) {
        // SAFETY: a mapped ECAM window for this device's config space.
        Some(p) => unsafe { core::ptr::read_volatile(p as *const u32) },
        None => return None,
    };
    if raw & 1 == 0 {
        return None;
    }
    Some((raw & 0xFFFC) as u16)
}

#[cfg(target_arch = "x86_64")]
unsafe fn pio_in8(port: u16) -> u8 {
    let v: u8;
    // SAFETY: caller owns the IO window.
    unsafe {
        core::arch::asm!("in al, dx", out("al") v, in("dx") port, options(nomem, nostack));
    }
    v
}

#[cfg(target_arch = "x86_64")]
unsafe fn pio_out8(port: u16, v: u8) {
    // SAFETY: caller owns the IO window.
    unsafe {
        core::arch::asm!("out dx, al", in("dx") port, in("al") v, options(nomem, nostack));
    }
}

#[cfg(not(target_arch = "x86_64"))]
unsafe fn pio_in8(_port: u16) -> u8 {
    0
}
#[cfg(not(target_arch = "x86_64"))]
unsafe fn pio_out8(_port: u16, _v: u8) {}
