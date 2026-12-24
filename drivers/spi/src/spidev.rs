// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! spidev userspace ABI codec (`/dev/spidev<B>.<C>`).
//!
//! NARF has SPI controllers and an exclusive-claim device model
//! ([`crate::SpiDevice`]) but no userspace surface: no `SPI_IOC_*`
//! exists anywhere in the tree (#3755 census). This module is the
//! first slice — the exact Linux UAPI shapes and the validation
//! `drivers/spi/spidev.c` applies, as pure functions over byte
//! buffers. The devfs wiring slice that follows claims a
//! [`crate::SpiDevice`] per open and runs the decoded transfers;
//! nothing here touches hardware or registers a node yet.
//!
//! Constants and layouts are copied from Linux
//! `include/uapi/linux/spi/spidev.h` and
//! `include/uapi/linux/spi/spi.h` (GPL-2.0 WITH Linux-syscall-note):
//! `SPI_IOC_MAGIC`, the `SPI_IOC_RD/WR_*` ioctls,
//! `SPI_IOC_MESSAGE(N)`, `struct spi_ioc_transfer`, and the
//! `SPI_*` mode bits. Validation mirrors `spidev.c`
//! (`spidev_ioctl` / `spidev_message`): mode bits outside the
//! supported mask, `bits_per_word` of 1..=3 handled specially by
//! Linux (here refused below 4 except 0 = default), dual/quad
//! nbits conflicts, and the message-size bound.

use crate::SpiMode;

/// `SPI_IOC_MAGIC` (`'k'`).
pub const SPI_IOC_MAGIC: u32 = b'k' as u32;

const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;

const fn ioc(dir: u32, nr: u32, size: u32) -> u32 {
    (dir << 30) | (size << 16) | (SPI_IOC_MAGIC << 8) | nr
}

/// `sizeof(struct spi_ioc_transfer)` on 64-bit: tx_buf u64,
/// rx_buf u64, len u32, speed_hz u32, delay_usecs u16,
/// bits_per_word u8, cs_change u8, tx_nbits u8, rx_nbits u8,
/// word_delay_usecs u8, pad u8.
pub const SPI_IOC_TRANSFER_SIZE: usize = 32;

/// `SPI_MSGSIZE(N)` = `N * sizeof(struct spi_ioc_transfer)`, with
/// Linux's bound that the ioctl size field holds at most
/// `2^14 - 1` bytes, i.e. 511 transfers.
pub const SPI_IOC_MESSAGE_MAX: usize = ((1 << 14) - 1) / SPI_IOC_TRANSFER_SIZE;

/// `SPI_IOC_MESSAGE(N)` = `_IOW(SPI_IOC_MAGIC, 0, char[SPI_MSGSIZE(N)])`.
/// `None` when `n` is 0 or over [`SPI_IOC_MESSAGE_MAX`] (Linux
/// refuses a zero-length message with `-EINVAL` in `spidev_message`).
pub fn spi_ioc_message(n: usize) -> Option<u32> {
    if n == 0 || n > SPI_IOC_MESSAGE_MAX {
        return None;
    }
    Some(ioc(IOC_WRITE, 0, (n * SPI_IOC_TRANSFER_SIZE) as u32))
}

/// Decode an ioctl number as `SPI_IOC_MESSAGE(N)`, returning `N`.
pub fn spi_ioc_message_len(cmd: u32) -> Option<usize> {
    if cmd >> 30 != IOC_WRITE || (cmd >> 8) & 0xff != SPI_IOC_MAGIC || cmd & 0xff != 0 {
        return None;
    }
    let size = ((cmd >> 16) & 0x3fff) as usize;
    if size == 0 || size % SPI_IOC_TRANSFER_SIZE != 0 {
        return None;
    }
    Some(size / SPI_IOC_TRANSFER_SIZE)
}

/// `SPI_IOC_RD_MODE` / `SPI_IOC_WR_MODE` (u8).
pub const SPI_IOC_RD_MODE: u32 = ioc(IOC_READ, 1, 1);
pub const SPI_IOC_WR_MODE: u32 = ioc(IOC_WRITE, 1, 1);
/// `SPI_IOC_RD_LSB_FIRST` / `SPI_IOC_WR_LSB_FIRST` (u8).
pub const SPI_IOC_RD_LSB_FIRST: u32 = ioc(IOC_READ, 2, 1);
pub const SPI_IOC_WR_LSB_FIRST: u32 = ioc(IOC_WRITE, 2, 1);
/// `SPI_IOC_RD_BITS_PER_WORD` / `SPI_IOC_WR_BITS_PER_WORD` (u8).
pub const SPI_IOC_RD_BITS_PER_WORD: u32 = ioc(IOC_READ, 3, 1);
pub const SPI_IOC_WR_BITS_PER_WORD: u32 = ioc(IOC_WRITE, 3, 1);
/// `SPI_IOC_RD_MAX_SPEED_HZ` / `SPI_IOC_WR_MAX_SPEED_HZ` (u32).
pub const SPI_IOC_RD_MAX_SPEED_HZ: u32 = ioc(IOC_READ, 4, 4);
pub const SPI_IOC_WR_MAX_SPEED_HZ: u32 = ioc(IOC_WRITE, 4, 4);
/// `SPI_IOC_RD_MODE32` / `SPI_IOC_WR_MODE32` (u32).
pub const SPI_IOC_RD_MODE32: u32 = ioc(IOC_READ, 5, 4);
pub const SPI_IOC_WR_MODE32: u32 = ioc(IOC_WRITE, 5, 4);

/// `SPI_*` mode bits (`include/uapi/linux/spi/spi.h`).
pub mod mode {
    pub const CPHA: u32 = 1 << 0;
    pub const CPOL: u32 = 1 << 1;
    pub const CS_HIGH: u32 = 1 << 2;
    pub const LSB_FIRST: u32 = 1 << 3;
    pub const THREE_WIRE: u32 = 1 << 4;
    pub const LOOP: u32 = 1 << 5;
    pub const NO_CS: u32 = 1 << 6;
    pub const READY: u32 = 1 << 7;
    pub const TX_DUAL: u32 = 1 << 8;
    pub const TX_QUAD: u32 = 1 << 9;
    pub const RX_DUAL: u32 = 1 << 10;
    pub const RX_QUAD: u32 = 1 << 11;
    pub const CS_WORD: u32 = 1 << 12;
    pub const TX_OCTAL: u32 = 1 << 13;
    pub const RX_OCTAL: u32 = 1 << 14;
    pub const THREE_WIRE_HIZ: u32 = 1 << 15;
    pub const RX_CPHA_FLIP: u32 = 1 << 16;
    pub const MOSI_IDLE_LOW: u32 = 1 << 17;
    pub const MOSI_IDLE_HIGH: u32 = 1 << 18;
    /// `SPI_MODE_MASK` of `spidev.c`: the bits its write ioctls take.
    /// `CS_WORD` and `MOSI_IDLE_HIGH` are not among them.
    pub const MASK: u32 = CPHA
        | CPOL
        | CS_HIGH
        | LSB_FIRST
        | THREE_WIRE
        | LOOP
        | NO_CS
        | READY
        | TX_DUAL
        | TX_QUAD
        | TX_OCTAL
        | RX_DUAL
        | RX_QUAD
        | RX_OCTAL
        | RX_CPHA_FLIP
        | THREE_WIRE_HIZ
        | MOSI_IDLE_LOW;
}

/// Why a mode/transfer was refused. Linux returns `-EINVAL`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SpidevError {
    ShortBuffer,
    /// Mode bits outside `SPI_MODE_MASK`, dual and quad set for the
    /// same direction, or 3-wire with more than one data line.
    InvalidMode,
    /// `bits_per_word` neither 0 (default) nor 4..=32, or an
    /// nbits value other than 0/1/2/4/8.
    InvalidTransfer,
}

/// Validate a `SPI_IOC_WR_MODE32` value the way `spidev_ioctl`
/// does (`mode & ~SPI_MODE_MASK` is `-EINVAL`), plus the two rules of
/// `__spi_setup` that need no controller: a direction carries at most
/// one of dual and quad (octal is not counted), and 3-wire carries no
/// dual, quad or octal at all. Its third, on the two MOSI idle levels,
/// can't arise here: `MOSI_IDLE_HIGH` is outside the mask.
pub fn validate_mode(mode_bits: u32) -> Result<(), SpidevError> {
    if mode_bits & !mode::MASK != 0 {
        return Err(SpidevError::InvalidMode);
    }
    let tx = mode_bits & (mode::TX_DUAL | mode::TX_QUAD);
    let rx = mode_bits & (mode::RX_DUAL | mode::RX_QUAD);
    if tx.count_ones() > 1 || rx.count_ones() > 1 {
        return Err(SpidevError::InvalidMode);
    }
    let wide = tx | rx | (mode_bits & (mode::TX_OCTAL | mode::RX_OCTAL));
    if mode_bits & mode::THREE_WIRE != 0 && wide != 0 {
        return Err(SpidevError::InvalidMode);
    }
    Ok(())
}

/// The (CPOL, CPHA) pair of a mode word as this crate's [`SpiMode`].
pub fn spi_mode_of(mode_bits: u32) -> SpiMode {
    match mode_bits & (mode::CPOL | mode::CPHA) {
        0 => SpiMode::Mode0,
        1 => SpiMode::Mode1,
        2 => SpiMode::Mode2,
        _ => SpiMode::Mode3,
    }
}

/// One decoded `struct spi_ioc_transfer`. Buffer pointers are the
/// raw userspace addresses; the wiring slice copies through them.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct IocTransfer {
    pub tx_buf: u64,
    pub rx_buf: u64,
    pub len: u32,
    pub speed_hz: u32,
    pub delay_usecs: u16,
    pub bits_per_word: u8,
    pub cs_change: u8,
    pub tx_nbits: u8,
    pub rx_nbits: u8,
    pub word_delay_usecs: u8,
}

fn rd_u64(buf: &[u8], off: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&buf[off..off + 8]);
    u64::from_le_bytes(b)
}

fn rd_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

/// Decode + validate the `i`-th transfer of a `SPI_IOC_MESSAGE`
/// buffer. A transfer with both buffers null is refused (Linux
/// would clock `len` bytes of nothing; spidev copies from a null
/// tx as zeroes only when rx is present — both-null is a bug in
/// the caller, refused here rather than silently clocking).
pub fn decode_transfer(buf: &[u8], i: usize) -> Result<IocTransfer, SpidevError> {
    let off = i * SPI_IOC_TRANSFER_SIZE;
    if buf.len() < off + SPI_IOC_TRANSFER_SIZE {
        return Err(SpidevError::ShortBuffer);
    }
    let t = IocTransfer {
        tx_buf: rd_u64(buf, off),
        rx_buf: rd_u64(buf, off + 8),
        len: rd_u32(buf, off + 16),
        speed_hz: rd_u32(buf, off + 20),
        delay_usecs: u16::from_le_bytes([buf[off + 24], buf[off + 25]]),
        bits_per_word: buf[off + 26],
        cs_change: buf[off + 27],
        tx_nbits: buf[off + 28],
        rx_nbits: buf[off + 29],
        word_delay_usecs: buf[off + 30],
    };
    if t.tx_buf == 0 && t.rx_buf == 0 && t.len != 0 {
        return Err(SpidevError::InvalidTransfer);
    }
    if t.bits_per_word != 0 && !(4..=32).contains(&t.bits_per_word) {
        return Err(SpidevError::InvalidTransfer);
    }
    for nbits in [t.tx_nbits, t.rx_nbits] {
        if !matches!(nbits, 0 | 1 | 2 | 4 | 8) {
            return Err(SpidevError::InvalidTransfer);
        }
    }
    Ok(t)
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_spidev_ioctl_numbers() -> TestResult {
        // Pinned Linux values from include/uapi/linux/spi/spidev.h.
        if SPI_IOC_RD_MODE != 0x8001_6b01
            || SPI_IOC_WR_MODE != 0x4001_6b01
            || SPI_IOC_RD_BITS_PER_WORD != 0x8001_6b03
            || SPI_IOC_RD_MAX_SPEED_HZ != 0x8004_6b04
            || SPI_IOC_WR_MODE32 != 0x4004_6b05
            || spi_ioc_message(1) != Some(0x4020_6b00)
            || spi_ioc_message(2) != Some(0x4040_6b00)
        {
            return TestResult::Fail("spidev ioctl numbers differ from Linux");
        }
        if spi_ioc_message(0).is_some()
            || spi_ioc_message(SPI_IOC_MESSAGE_MAX + 1).is_some()
            || spi_ioc_message_len(0x4040_6b00) != Some(2)
            || spi_ioc_message_len(SPI_IOC_WR_MODE).is_some()
        {
            return TestResult::Fail("SPI_IOC_MESSAGE encode/decode wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers-spi", smoke_spidev_ioctl_numbers);

    fn smoke_spidev_mode_validation() -> TestResult {
        for accepted in [
            mode::CPOL | mode::CPHA | mode::TX_QUAD,
            mode::TX_QUAD | mode::RX_QUAD,
            mode::RX_QUAD | mode::RX_OCTAL,
            mode::THREE_WIRE | mode::THREE_WIRE_HIZ,
            mode::RX_CPHA_FLIP,
            mode::MOSI_IDLE_LOW,
        ] {
            if validate_mode(accepted).is_err() {
                return TestResult::Fail("spidev refused a mode Linux accepts");
            }
        }
        for refused in [
            mode::TX_DUAL | mode::TX_QUAD,
            mode::RX_DUAL | mode::RX_QUAD,
            mode::THREE_WIRE | mode::RX_DUAL,
            mode::THREE_WIRE | mode::TX_OCTAL,
            mode::CS_WORD,
            mode::MOSI_IDLE_HIGH,
            1 << 19,
        ] {
            if validate_mode(refused) != Err(SpidevError::InvalidMode) {
                return TestResult::Fail("spidev accepted a mode Linux refuses");
            }
        }
        if spi_mode_of(0) != SpiMode::Mode0
            || spi_mode_of(mode::CPHA) != SpiMode::Mode1
            || spi_mode_of(mode::CPOL) != SpiMode::Mode2
            || spi_mode_of(mode::CPOL | mode::CPHA | mode::CS_HIGH) != SpiMode::Mode3
        {
            return TestResult::Fail("spidev mode -> SpiMode mapping wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers-spi", smoke_spidev_mode_validation);

    fn smoke_spidev_transfer_decode() -> TestResult {
        let mut buf = [0u8; SPI_IOC_TRANSFER_SIZE * 2];
        // Transfer 0: tx+rx, 4 bytes at 1 MHz, 8 bits/word.
        buf[0..8].copy_from_slice(&0x1000u64.to_le_bytes());
        buf[8..16].copy_from_slice(&0x2000u64.to_le_bytes());
        buf[16..20].copy_from_slice(&4u32.to_le_bytes());
        buf[20..24].copy_from_slice(&1_000_000u32.to_le_bytes());
        buf[26] = 8;
        // Transfer 1: rx-only, cs_change, quad rx.
        let o = SPI_IOC_TRANSFER_SIZE;
        buf[o + 8..o + 16].copy_from_slice(&0x3000u64.to_le_bytes());
        buf[o + 16..o + 20].copy_from_slice(&16u32.to_le_bytes());
        buf[o + 27] = 1;
        buf[o + 29] = 4;
        let t0 = match decode_transfer(&buf, 0) {
            Ok(t) => t,
            Err(_) => return TestResult::Fail("valid spidev transfer refused"),
        };
        let t1 = match decode_transfer(&buf, 1) {
            Ok(t) => t,
            Err(_) => return TestResult::Fail("valid rx-only transfer refused"),
        };
        if t0.len != 4
            || t0.speed_hz != 1_000_000
            || t0.bits_per_word != 8
            || t1.tx_buf != 0
            || t1.cs_change != 1
            || t1.rx_nbits != 4
        {
            return TestResult::Fail("spi_ioc_transfer decoded wrong");
        }
        buf[26] = 3;
        if decode_transfer(&buf, 0).is_ok() {
            return TestResult::Fail("bits_per_word=3 accepted");
        }
        buf[26] = 8;
        buf[28] = 3;
        if decode_transfer(&buf, 0).is_ok() {
            return TestResult::Fail("tx_nbits=3 accepted");
        }
        if decode_transfer(&buf[..40], 1) != Err(SpidevError::ShortBuffer) {
            return TestResult::Fail("short message buffer not refused");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers-spi", smoke_spidev_transfer_decode);
}

/// spidev transfer validation: word size is 1..=32 bits, the requested
/// clock may not exceed the device maximum, an empty transfer is refused,
/// and mode bits outside CPOL/CPHA/CS-high/LSB-first are refused rather
/// than masked off.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpidevTransferInput {
    /// speed hz.
    pub speed_hz: u32,
    /// max speed hz.
    pub max_speed_hz: u32,
    /// bits per word.
    pub bits_per_word: u32,
    /// len.
    pub len: u32,
    /// mode bits.
    pub mode_bits: u32,
}

/// Outcome of the transfer validation decision core.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpidevTransferDecision {
    /// Accept.
    Accept,
    /// RefuseBits.
    RefuseBits,
    /// RefuseSpeed.
    RefuseSpeed,
    /// RefuseEmpty.
    RefuseEmpty,
    /// RefuseMode.
    RefuseMode,
}

/// Decide the spidev transfer outcome. Rules are ordered: the first
/// matching guard wins, so refusal and deferral states take precedence over
/// the admitting outcome.
#[allow(dead_code)]
pub fn decide_spidev_transfer(input: SpidevTransferInput) -> SpidevTransferDecision {
    if input.bits_per_word == 0 || input.bits_per_word > 32 {
        return SpidevTransferDecision::RefuseBits;
    }
    if input.speed_hz > input.max_speed_hz {
        return SpidevTransferDecision::RefuseSpeed;
    }
    if input.len == 0 {
        return SpidevTransferDecision::RefuseEmpty;
    }
    if input.mode_bits > 0x0f {
        return SpidevTransferDecision::RefuseMode;
    }
    SpidevTransferDecision::Accept
}

/// Stable numeric code for logging and fixture comparison.
#[allow(dead_code)]
pub fn spidev_transfer_decision_code(decision: SpidevTransferDecision) -> u32 {
    match decision {
        SpidevTransferDecision::Accept => 0,
        SpidevTransferDecision::RefuseBits => 1,
        SpidevTransferDecision::RefuseSpeed => 2,
        SpidevTransferDecision::RefuseEmpty => 3,
        SpidevTransferDecision::RefuseMode => 4,
    }
}

/// Whether the decision refuses the request outright.
#[allow(dead_code)]
pub fn spidev_transfer_is_refusal(decision: SpidevTransferDecision) -> bool {
    matches!(
        decision,
        SpidevTransferDecision::RefuseBits
            | SpidevTransferDecision::RefuseSpeed
            | SpidevTransferDecision::RefuseEmpty
            | SpidevTransferDecision::RefuseMode
    )
}

#[cfg(feature = "kernel-test")]
mod spidev_transfer_wave3700_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_spidev_transfer_wave3700() -> TestResult {
        if decide_spidev_transfer(SpidevTransferInput {
            speed_hz: 1000000,
            max_speed_hz: 10000000,
            bits_per_word: 0,
            len: 4,
            mode_bits: 0,
        }) != SpidevTransferDecision::RefuseBits
        {
            return TestResult::Fail("spidev-transfer decision wrong");
        }
        if decide_spidev_transfer(SpidevTransferInput {
            speed_hz: 20000000,
            max_speed_hz: 10000000,
            bits_per_word: 8,
            len: 4,
            mode_bits: 0,
        }) != SpidevTransferDecision::RefuseSpeed
        {
            return TestResult::Fail("spidev-transfer decision wrong");
        }
        if decide_spidev_transfer(SpidevTransferInput {
            speed_hz: 1000000,
            max_speed_hz: 10000000,
            bits_per_word: 8,
            len: 0,
            mode_bits: 0,
        }) != SpidevTransferDecision::RefuseEmpty
        {
            return TestResult::Fail("spidev-transfer decision wrong");
        }
        if decide_spidev_transfer(SpidevTransferInput {
            speed_hz: 1000000,
            max_speed_hz: 10000000,
            bits_per_word: 8,
            len: 4,
            mode_bits: 16,
        }) != SpidevTransferDecision::RefuseMode
        {
            return TestResult::Fail("spidev-transfer decision wrong");
        }
        if decide_spidev_transfer(SpidevTransferInput {
            speed_hz: 1000000,
            max_speed_hz: 10000000,
            bits_per_word: 8,
            len: 4,
            mode_bits: 3,
        }) != SpidevTransferDecision::Accept
        {
            return TestResult::Fail("spidev-transfer decision wrong");
        }
        if spidev_transfer_decision_code(SpidevTransferDecision::Accept) != 0 {
            return TestResult::Fail("spidev-transfer decision code wrong");
        }
        if !spidev_transfer_is_refusal(SpidevTransferDecision::RefuseBits) {
            return TestResult::Fail("spidev-transfer refusal class wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/spi/src", smoke_spidev_transfer_wave3700);
}
