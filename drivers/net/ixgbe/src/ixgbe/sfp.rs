// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright(c) 1999 - 2024 Intel Corporation.
// Linux sources are the ixgbe files named below in drivers/net/ethernet/intel/ixgbe/
// - drivers/net/ethernet/intel/ixgbe/ixgbe_phy.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/ethernet/intel/ixgbe/ixgbe_phy.c
//   Original authors: Intel Corporation
// - drivers/net/ethernet/intel/ixgbe/ixgbe_phy.h (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/ethernet/intel/ixgbe/ixgbe_phy.h
//   Original authors: Intel Corporation
// - drivers/net/ethernet/intel/ixgbe/ixgbe_82599.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/ethernet/intel/ixgbe/ixgbe_82599.c
//   Original authors: Intel Corporation
// - drivers/net/ethernet/intel/ixgbe/ixgbe_type.h (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/ethernet/intel/ixgbe/ixgbe_type.h
//   Original authors: Intel Corporation
// Modified for NARF. Adapted 2026-12-09.

//! 82599 SFP+ / QSFP+ module support: the bit-banged I2C master on
//! I2CCTL, module identification from the SFF-8472 ID page
//! (`ixgbe_identify_sfp_module_generic`) or the SFF-8436 QSFP+ page
//! (`ixgbe_identify_qsfp_module_generic`), and the per-module analog
//! init sequence the NVM carries (`ixgbe_get_sfp_init_sequence_offsets`,
//! `ixgbe_setup_sfp_modules_82599`).
//!
//! The module EEPROM is read one byte per I2C transaction, each under
//! this port's PHY semaphore — firmware shares the bus. On the QSFP+
//! part another owner shares the wires too: each read first requests
//! the bus on ESDP.SDP0 and waits for the grant on SDP1
//! (`ixgbe_read_i2c_byte_82599`).

use super::hic;
use super::link::{self, Delay, LinkError, MacInfo};
use super::queues::RegBank;

// ── I2CCTL (82599 / X540) ──────────────────────────────────────────

pub const REG_I2CCTL: u64 = 0x00028;
pub const I2C_CLK_IN: u32 = 0x0000_0001;
pub const I2C_CLK_OUT: u32 = 0x0000_0002;
pub const I2C_DATA_IN: u32 = 0x0000_0004;
pub const I2C_DATA_OUT: u32 = 0x0000_0008;

// Bit timings, µs (`ixgbe_phy.h`).
const T_HD_STA: u32 = 4;
const T_LOW: u32 = 5;
const T_HIGH: u32 = 4;
const T_SU_STA: u32 = 5;
const T_SU_DATA: u32 = 1;
const T_RISE: u32 = 1;
const T_FALL: u32 = 1;
const T_SU_STO: u32 = 4;
const T_BUF: u32 = 5;
const CLOCK_STRETCHING_TIMEOUT: u32 = 500;

/// Byte-read attempts for 82599/X540 (`max_retry`).
pub const I2C_RETRIES: u32 = 10;
/// Attempts for the identifier probe of an empty cage
/// (`IXGBE_SFP_DETECT_RETRIES`).
pub const SFP_DETECT_RETRIES: u32 = 2;

// ── SFF-8472 (`ixgbe_phy.h`) ───────────────────────────────────────

pub const I2C_EEPROM_DEV_ADDR: u8 = 0xA0;
pub const SFF_IDENTIFIER: u8 = 0x00;
pub const SFF_IDENTIFIER_SFP: u8 = 0x03;
pub const SFF_10GBE_COMP_CODES: u8 = 0x03;
pub const SFF_1GBE_COMP_CODES: u8 = 0x06;
pub const SFF_CABLE_TECHNOLOGY: u8 = 0x08;
pub const SFF_BITRATE_NOMINAL: u8 = 0x0C;
pub const SFF_SM_LENGTH_KM: u8 = 0x0E;
pub const SFF_SM_LENGTH_100M: u8 = 0x0F;
pub const SFF_VENDOR_OUI_BYTE0: u8 = 0x25;
pub const SFF_VENDOR_OUI_BYTE1: u8 = 0x26;
pub const SFF_VENDOR_OUI_BYTE2: u8 = 0x27;
pub const SFF_CABLE_SPEC_COMP: u8 = 0x3C;

pub const SFF_DA_PASSIVE_CABLE: u8 = 0x04;
pub const SFF_DA_ACTIVE_CABLE: u8 = 0x08;
pub const SFF_DA_SPEC_ACTIVE_LIMITING: u8 = 0x04;
pub const SFF_1GBASESX_CAPABLE: u8 = 0x01;
pub const SFF_1GBASELX_CAPABLE: u8 = 0x02;
pub const SFF_1GBASET_CAPABLE: u8 = 0x08;
pub const SFF_BASEBX10_CAPABLE: u8 = 0x40;
pub const SFF_10GBASESR_CAPABLE: u8 = 0x10;
pub const SFF_10GBASELR_CAPABLE: u8 = 0x20;

// SFF-8436 QSFP+ (`ixgbe_phy.h`).
pub const SFF_IDENTIFIER_QSFP_PLUS: u8 = 0x0D;
pub const SFF_QSFP_VENDOR_OUI_BYTE0: u8 = 0xA5;
pub const SFF_QSFP_VENDOR_OUI_BYTE1: u8 = 0xA6;
pub const SFF_QSFP_VENDOR_OUI_BYTE2: u8 = 0xA7;
pub const SFF_QSFP_CONNECTOR: u8 = 0x82;
pub const SFF_QSFP_10GBE_COMP: u8 = 0x83;
pub const SFF_QSFP_1GBE_COMP: u8 = 0x86;
pub const SFF_QSFP_CABLE_LENGTH: u8 = 0x92;
pub const SFF_QSFP_DEVICE_TECH: u8 = 0x93;
pub const SFF_QSFP_DA_ACTIVE_CABLE: u8 = 0x01;
pub const SFF_QSFP_DA_PASSIVE_CABLE: u8 = 0x08;
pub const SFF_QSFP_CONNECTOR_NOT_SEPARABLE: u8 = 0x23;
pub const SFF_QSFP_TRANSMITTER_850NM_VCSEL: u8 = 0x0;
/// Grant polls, 5 ms apart, for the shared QSFP+ bus.
pub const QSFP_BUS_GRANT_POLLS: u32 = 200;

pub const SFF_VENDOR_OUI_TYCO: u32 = 0x0040_7600;
pub const SFF_VENDOR_OUI_FTL: u32 = 0x0090_6500;
pub const SFF_VENDOR_OUI_AVAGO: u32 = 0x0017_6A00;
pub const SFF_VENDOR_OUI_INTEL: u32 = 0x001B_2100;

/// NVM pointer to the SFP+ init-sequence list (`IXGBE_PHY_INIT_OFFSET_NL`).
pub const PHY_INIT_OFFSET_NL: u16 = 0x002B;
/// List / sequence terminator (`IXGBE_PHY_INIT_END_NL`).
pub const PHY_INIT_END_NL: u16 = 0xFFFF;
/// NVM `semaphore_delay` (ms) after releasing MAC_CSR_SM.
pub const SEMAPHORE_DELAY_MS: u32 = 10;
/// Upper bound on list entries / sequence words walked, so a corrupt
/// NVM image cannot spin the walk forever.
const MAX_NVM_WALK: u32 = 4096;

// ── Module types ───────────────────────────────────────────────────

/// Module class, without the per-port `_core0`/`_core1` split.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SfpType {
    /// Passive direct-attach copper.
    DaCu,
    /// 10GBASE-SR or -LR optics.
    SrLr,
    /// Active limiting direct-attach.
    DaActLmt,
    Cu1g,
    Sx1g,
    Lx1g,
    Bx1g,
    Bx10g,
    /// Recognized as SFP but not classified (`ixgbe_sfp_type_unknown`).
    Unknown,
}

impl SfpType {
    /// Linux `enum ixgbe_sfp_type` value for this port: the key of the
    /// NVM init-sequence list. `None` for `Unknown`.
    pub fn linux_id(self, lan_id: u8) -> Option<u16> {
        let core1 = u16::from(lan_id != 0);
        let core0 = match self {
            SfpType::DaCu => 3,
            SfpType::SrLr => 5,
            SfpType::DaActLmt => 7,
            SfpType::Cu1g => 9,
            SfpType::Sx1g => 11,
            SfpType::Lx1g => 13,
            SfpType::Bx1g => 15,
            SfpType::Bx10g => 17,
            SfpType::Unknown => return None,
        };
        Some(core0 + core1)
    }

    /// The init sequence to program: limiting active cables, 10G BX,
    /// and every 1G module use the SR/LR sequence
    /// (`ixgbe_get_sfp_init_sequence_offsets`).
    pub fn init_seq_type(self) -> SfpType {
        match self {
            SfpType::DaActLmt
            | SfpType::Cu1g
            | SfpType::Sx1g
            | SfpType::Lx1g
            | SfpType::Bx1g
            | SfpType::Bx10g => SfpType::SrLr,
            t => t,
        }
    }

    /// Types Linux accepts without an Intel OUI.
    fn always_supported(self) -> bool {
        matches!(
            self,
            SfpType::Cu1g | SfpType::Lx1g | SfpType::Sx1g | SfpType::Bx1g | SfpType::Bx10g
        )
    }

    pub fn as_str(self) -> &'static str {
        match self {
            SfpType::DaCu => "direct-attach copper",
            SfpType::SrLr => "10GBASE-SR/LR",
            SfpType::DaActLmt => "active limiting direct-attach",
            SfpType::Cu1g => "1000BASE-T",
            SfpType::Sx1g => "1000BASE-SX",
            SfpType::Lx1g => "1000BASE-LX",
            SfpType::Bx1g => "1000BASE-BX10",
            SfpType::Bx10g => "10GBASE-BX",
            SfpType::Unknown => "unknown",
        }
    }
}

/// What `identify` read from the module.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SfpModule {
    pub identifier: u8,
    pub ty: SfpType,
    /// Dual-rate optics (1G SX + 10G SR, or 1G LX + 10G LR).
    pub multispeed: bool,
    pub oui: u32,
    pub comp_10g: u8,
    pub comp_1g: u8,
    pub cable_tech: u8,
}

impl SfpModule {
    pub fn is_da(&self) -> bool {
        self.cable_tech & (SFF_DA_PASSIVE_CABLE | SFF_DA_ACTIVE_CABLE) != 0
    }

    /// "SFP+" or "QSFP+", for messages.
    pub fn form_factor(&self) -> &'static str {
        if self.identifier == SFF_IDENTIFIER_QSFP_PLUS {
            "QSFP+"
        } else {
            "SFP+"
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum IdentifyError {
    /// Empty cage, or the module did not answer (Linux `-ENOENT`).
    NotPresent,
    /// A module the policy rejects (Linux `-EOPNOTSUPP`).
    Unsupported(SfpModule),
}

// ── I2C bit-bang (`ixgbe_phy.c`) ───────────────────────────────────

fn flush<B: RegBank>(bank: &mut B) {
    let _ = bank.read32(link::REG_STATUS);
}

fn raise_clk<B: RegBank, D: Delay>(bank: &mut B, d: &mut D, i2cctl: &mut u32) {
    *i2cctl |= I2C_CLK_OUT;
    for _ in 0..CLOCK_STRETCHING_TIMEOUT {
        bank.write32(REG_I2CCTL, *i2cctl);
        flush(bank);
        d.udelay(T_RISE);
        // A module may stretch SCL low; wait for it to let go.
        if bank.read32(REG_I2CCTL) & I2C_CLK_IN != 0 {
            break;
        }
    }
}

fn lower_clk<B: RegBank, D: Delay>(bank: &mut B, d: &mut D, i2cctl: &mut u32) {
    *i2cctl &= !I2C_CLK_OUT;
    bank.write32(REG_I2CCTL, *i2cctl);
    flush(bank);
    d.udelay(T_FALL);
}

fn set_data<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    i2cctl: &mut u32,
    data: bool,
) -> Result<(), LinkError> {
    if data {
        *i2cctl |= I2C_DATA_OUT;
    } else {
        *i2cctl &= !I2C_DATA_OUT;
    }
    bank.write32(REG_I2CCTL, *i2cctl);
    flush(bank);
    d.udelay(T_RISE + T_FALL + T_SU_DATA);
    if !data {
        return Ok(());
    }
    // Open drain: a released SDA that reads low is held by someone.
    *i2cctl = bank.read32(REG_I2CCTL);
    if *i2cctl & I2C_DATA_IN == 0 {
        return Err(LinkError::I2c);
    }
    Ok(())
}

fn start<B: RegBank, D: Delay>(bank: &mut B, d: &mut D) {
    let mut i2cctl = bank.read32(REG_I2CCTL);
    // Start: SDA falls while SCL is high.
    let _ = set_data(bank, d, &mut i2cctl, true);
    raise_clk(bank, d, &mut i2cctl);
    d.udelay(T_SU_STA);
    let _ = set_data(bank, d, &mut i2cctl, false);
    d.udelay(T_HD_STA);
    lower_clk(bank, d, &mut i2cctl);
    d.udelay(T_LOW);
}

fn stop<B: RegBank, D: Delay>(bank: &mut B, d: &mut D) {
    let mut i2cctl = bank.read32(REG_I2CCTL);
    // Stop: SDA rises while SCL is high.
    let _ = set_data(bank, d, &mut i2cctl, false);
    raise_clk(bank, d, &mut i2cctl);
    d.udelay(T_SU_STO);
    let _ = set_data(bank, d, &mut i2cctl, true);
    d.udelay(T_BUF);
}

fn clock_in_bit<B: RegBank, D: Delay>(bank: &mut B, d: &mut D) -> bool {
    let mut i2cctl = bank.read32(REG_I2CCTL);
    raise_clk(bank, d, &mut i2cctl);
    d.udelay(T_HIGH);
    i2cctl = bank.read32(REG_I2CCTL);
    let bit = i2cctl & I2C_DATA_IN != 0;
    lower_clk(bank, d, &mut i2cctl);
    d.udelay(T_LOW);
    bit
}

fn clock_out_bit<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    data: bool,
) -> Result<(), LinkError> {
    let mut i2cctl = bank.read32(REG_I2CCTL);
    set_data(bank, d, &mut i2cctl, data)?;
    raise_clk(bank, d, &mut i2cctl);
    d.udelay(T_HIGH);
    lower_clk(bank, d, &mut i2cctl);
    d.udelay(T_LOW);
    Ok(())
}

fn clock_in_byte<B: RegBank, D: Delay>(bank: &mut B, d: &mut D) -> u8 {
    let mut v = 0u8;
    for i in (0..8).rev() {
        v |= u8::from(clock_in_bit(bank, d)) << i;
    }
    v
}

fn clock_out_byte<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    data: u8,
) -> Result<(), LinkError> {
    let mut status = Ok(());
    for i in (0..8).rev() {
        status = clock_out_bit(bank, d, (data >> i) & 1 != 0);
        if status.is_err() {
            break;
        }
    }
    // Release SDA for the slave's ACK.
    let i2cctl = bank.read32(REG_I2CCTL) | I2C_DATA_OUT;
    bank.write32(REG_I2CCTL, i2cctl);
    flush(bank);
    status
}

fn get_ack<B: RegBank, D: Delay>(bank: &mut B, d: &mut D) -> Result<(), LinkError> {
    let mut i2cctl = bank.read32(REG_I2CCTL);
    raise_clk(bank, d, &mut i2cctl);
    d.udelay(T_HIGH);
    // ACK is the slave pulling SDA low.
    let mut ack = true;
    for _ in 0..10u32 {
        i2cctl = bank.read32(REG_I2CCTL);
        ack = i2cctl & I2C_DATA_IN != 0;
        d.udelay(1);
        if !ack {
            break;
        }
    }
    lower_clk(bank, d, &mut i2cctl);
    d.udelay(T_LOW);
    if ack {
        Err(LinkError::I2c)
    } else {
        Ok(())
    }
}

/// Free a slave stuck mid-byte: nine clocks with SDA released, then
/// start + stop (`ixgbe_i2c_bus_clear`).
fn bus_clear<B: RegBank, D: Delay>(bank: &mut B, d: &mut D) {
    start(bank, d);
    let mut i2cctl = bank.read32(REG_I2CCTL);
    let _ = set_data(bank, d, &mut i2cctl, true);
    for _ in 0..9u32 {
        raise_clk(bank, d, &mut i2cctl);
        d.udelay(T_HIGH);
        lower_clk(bank, d, &mut i2cctl);
        d.udelay(T_LOW);
    }
    start(bank, d);
    stop(bank, d);
}

/// One random-access read: start, addr|W, offset, restart, addr|R,
/// byte, NACK, stop.
fn read_byte_once<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    dev_addr: u8,
    offset: u8,
) -> Result<u8, LinkError> {
    start(bank, d);
    clock_out_byte(bank, d, dev_addr)?;
    get_ack(bank, d)?;
    clock_out_byte(bank, d, offset)?;
    get_ack(bank, d)?;
    start(bank, d);
    clock_out_byte(bank, d, dev_addr | 0x1)?;
    get_ack(bank, d)?;
    let v = clock_in_byte(bank, d);
    clock_out_bit(bank, d, true)?;
    stop(bank, d);
    Ok(v)
}

/// Linux `ixgbe_read_i2c_byte_82599`: on the QSFP+ part, request the
/// shared bus (SDP0), wait up to 1 s for the grant (SDP1), read, and
/// release; otherwise a plain [`read_byte_locked`].
pub async fn read_byte<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    info: &MacInfo,
    dev_addr: u8,
    offset: u8,
    max_retry: u32,
) -> Result<u8, LinkError> {
    if !info.qsfp_shared_i2c {
        return read_byte_locked(bank, d, info, dev_addr, offset, max_retry).await;
    }
    let esdp = bank.read32(link::REG_ESDP);
    bank.write32(link::REG_ESDP, esdp | link::ESDP_SDP0);
    flush(bank);
    let mut granted = false;
    for _ in 0..QSFP_BUS_GRANT_POLLS {
        if bank.read32(link::REG_ESDP) & link::ESDP_SDP1 != 0 {
            granted = true;
            break;
        }
        d.msleep(5).await;
    }
    let r = if granted {
        read_byte_locked(bank, d, info, dev_addr, offset, max_retry).await
    } else {
        Err(LinkError::I2cBusBusy)
    };
    let esdp = bank.read32(link::REG_ESDP);
    bank.write32(link::REG_ESDP, esdp & !link::ESDP_SDP0);
    flush(bank);
    r
}

/// Linux `ixgbe_read_i2c_byte_generic_int` with the lock: up to
/// `max_retry` attempts, each under the PHY semaphore, clearing the
/// bus and backing off 100 ms after a failure.
pub async fn read_byte_locked<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    info: &MacInfo,
    dev_addr: u8,
    offset: u8,
    max_retry: u32,
) -> Result<u8, LinkError> {
    let sem = info.phy_semaphore();
    let mut status = Err(LinkError::I2c);
    for _ in 0..max_retry.max(1) {
        link::acquire_swfw(bank, d, info.kind, sem)?;
        status = read_byte_once(bank, d, dev_addr, offset);
        if status.is_ok() {
            link::release_swfw(bank, d, info.kind, sem);
            return status;
        }
        bus_clear(bank, d);
        link::release_swfw(bank, d, info.kind, sem);
        d.msleep(100).await;
    }
    status
}

/// Read one byte of the module ID page.
async fn read_eeprom<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    info: &MacInfo,
    offset: u8,
) -> Result<u8, IdentifyError> {
    read_byte(bank, d, info, I2C_EEPROM_DEV_ADDR, offset, I2C_RETRIES)
        .await
        .map_err(|_| IdentifyError::NotPresent)
}

// ── Identification ─────────────────────────────────────────────────

/// Classify a module from its ID-page fields (the 82599 branch of
/// `ixgbe_identify_sfp_module_generic`). `cable_spec` and the
/// single-mode lengths are only consulted where Linux reads them.
pub fn classify(
    comp_10g: u8,
    comp_1g: u8,
    cable_tech: u8,
    bitrate_nominal: u8,
    cable_spec: impl FnOnce() -> u8,
    sm_lengths: impl FnOnce() -> Option<(u8, u8)>,
) -> Option<SfpType> {
    let da_any = SFF_DA_PASSIVE_CABLE | SFF_DA_ACTIVE_CABLE;
    let ty = if cable_tech & SFF_DA_PASSIVE_CABLE != 0 {
        SfpType::DaCu
    } else if cable_tech & SFF_DA_ACTIVE_CABLE != 0 {
        if cable_spec() & SFF_DA_SPEC_ACTIVE_LIMITING != 0 {
            SfpType::DaActLmt
        } else {
            SfpType::Unknown
        }
    } else if comp_10g & (SFF_10GBASESR_CAPABLE | SFF_10GBASELR_CAPABLE) != 0 {
        SfpType::SrLr
    } else if comp_1g & SFF_1GBASET_CAPABLE != 0 {
        SfpType::Cu1g
    } else if comp_1g & SFF_1GBASESX_CAPABLE != 0 {
        SfpType::Sx1g
    } else if comp_1g & SFF_1GBASELX_CAPABLE != 0 {
        SfpType::Lx1g
    } else if comp_1g & SFF_BASEBX10_CAPABLE != 0 && bitrate_nominal == 0x0D {
        // SFF-8472: 1.25 GBd rounds up to 0x0D (units of 100 MBd).
        SfpType::Bx1g
    } else if comp_10g == 0 && bitrate_nominal == 0x67 && cable_tech & da_any == 0 {
        // 10G BX: 12.5 GBd single-mode with at least 1 km reach. An
        // unreadable length byte is a failed identify.
        let (km, m100) = sm_lengths()?;
        if km > 0 || m100 >= 10 {
            SfpType::Bx10g
        } else {
            SfpType::Unknown
        }
    } else {
        SfpType::Unknown
    };
    Some(ty)
}

/// Linux's support policy for an identified module: any DA cable,
/// the 1G / BX types, Intel optics, or optics the NVM or the
/// administrator opted into.
pub fn supported(m: &SfpModule, allow_any_sfp: bool, allow_unsupported: bool) -> bool {
    if m.is_da() {
        return true;
    }
    if m.comp_10g == 0 && !m.ty.always_supported() {
        return false;
    }
    if allow_any_sfp || m.ty.always_supported() {
        return true;
    }
    m.oui == SFF_VENDOR_OUI_INTEL || allow_unsupported
}

/// Linux `ixgbe_identify_module_generic`: the SFP+ or QSFP+ path by
/// media. `present` says a module was configured: an empty cage's
/// identifier probe gives up after `SFP_DETECT_RETRIES`.
pub async fn identify<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    info: &MacInfo,
    present: bool,
    allow_unsupported: bool,
) -> Result<SfpModule, IdentifyError> {
    match info.media {
        link::MediaType::Fiber => identify_sfp(bank, d, info, present, allow_unsupported).await,
        link::MediaType::FiberQsfp => {
            identify_qsfp(bank, d, info, present, allow_unsupported).await
        }
        _ => Err(IdentifyError::NotPresent),
    }
}

/// Linux `ixgbe_identify_sfp_module_generic` for 82599.
pub async fn identify_sfp<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    info: &MacInfo,
    present: bool,
    allow_unsupported: bool,
) -> Result<SfpModule, IdentifyError> {
    let retries = if present {
        I2C_RETRIES
    } else {
        SFP_DETECT_RETRIES
    };
    let identifier = read_byte(bank, d, info, I2C_EEPROM_DEV_ADDR, SFF_IDENTIFIER, retries)
        .await
        .map_err(|_| IdentifyError::NotPresent)?;
    let mut m = SfpModule {
        identifier,
        ty: SfpType::Unknown,
        multispeed: false,
        oui: 0,
        comp_10g: 0,
        comp_1g: 0,
        cable_tech: 0,
    };
    if identifier != SFF_IDENTIFIER_SFP {
        return Err(IdentifyError::Unsupported(m));
    }
    m.comp_1g = read_eeprom(bank, d, info, SFF_1GBE_COMP_CODES).await?;
    m.comp_10g = read_eeprom(bank, d, info, SFF_10GBE_COMP_CODES).await?;
    m.cable_tech = read_eeprom(bank, d, info, SFF_CABLE_TECHNOLOGY).await?;
    let bitrate = read_eeprom(bank, d, info, SFF_BITRATE_NOMINAL).await?;
    // The two lazily-read fields: Linux ignores a failed cable-spec
    // read (treated as 0) but fails identify on a bad length read.
    let mut cable_spec = 0u8;
    let mut lengths = None;
    let da_active =
        m.cable_tech & SFF_DA_PASSIVE_CABLE == 0 && m.cable_tech & SFF_DA_ACTIVE_CABLE != 0;
    let bx10g_candidate = m.cable_tech & (SFF_DA_PASSIVE_CABLE | SFF_DA_ACTIVE_CABLE) == 0
        && m.comp_10g == 0
        && bitrate == 0x67
        && m.comp_1g & (SFF_1GBASET_CAPABLE | SFF_1GBASESX_CAPABLE | SFF_1GBASELX_CAPABLE) == 0;
    if da_active {
        cable_spec = read_eeprom(bank, d, info, SFF_CABLE_SPEC_COMP)
            .await
            .unwrap_or(0);
    }
    if bx10g_candidate {
        let km = read_eeprom(bank, d, info, SFF_SM_LENGTH_KM).await?;
        let m100 = read_eeprom(bank, d, info, SFF_SM_LENGTH_100M).await?;
        lengths = Some((km, m100));
    }
    m.ty = classify(
        m.comp_10g,
        m.comp_1g,
        m.cable_tech,
        bitrate,
        || cable_spec,
        || lengths,
    )
    .ok_or(IdentifyError::NotPresent)?;
    m.multispeed = (m.comp_1g & SFF_1GBASESX_CAPABLE != 0
        && m.comp_10g & SFF_10GBASESR_CAPABLE != 0)
        || (m.comp_1g & SFF_1GBASELX_CAPABLE != 0 && m.comp_10g & SFF_10GBASELR_CAPABLE != 0);
    let o0 = read_eeprom(bank, d, info, SFF_VENDOR_OUI_BYTE0).await?;
    let o1 = read_eeprom(bank, d, info, SFF_VENDOR_OUI_BYTE1).await?;
    let o2 = read_eeprom(bank, d, info, SFF_VENDOR_OUI_BYTE2).await?;
    m.oui = (u32::from(o0) << 24) | (u32::from(o1) << 16) | (u32::from(o2) << 8);
    if supported(&m, info.allow_any_sfp, allow_unsupported) {
        Ok(m)
    } else {
        Err(IdentifyError::Unsupported(m))
    }
}

/// The QSFP+ class (Linux `ixgbe_identify_qsfp_module_generic`):
/// passive DA, 10G SR/LR optics, or an active DA cable — flagged in
/// the compliance byte, or (pre SFF-8436 v3.6) a non-separable 850 nm
/// VCSEL assembly of non-zero length. `None` is unsupported. The
/// active-cable fields are only read when consulted.
pub fn classify_qsfp(comp_10g: u8, legacy_active: impl FnOnce() -> bool) -> Option<SfpType> {
    if comp_10g & SFF_QSFP_DA_PASSIVE_CABLE != 0 {
        Some(SfpType::DaCu)
    } else if comp_10g & (SFF_10GBASESR_CAPABLE | SFF_10GBASELR_CAPABLE) != 0 {
        Some(SfpType::SrLr)
    } else if comp_10g & SFF_QSFP_DA_ACTIVE_CABLE != 0 || legacy_active() {
        Some(SfpType::DaActLmt)
    } else {
        None
    }
}

/// Linux `ixgbe_identify_qsfp_module_generic` (82599 QSFP+). Cables
/// are accepted from any vendor; optics need an Intel OUI, the NVM's
/// any-module bit, or `allow_unsupported`.
pub async fn identify_qsfp<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    info: &MacInfo,
    present: bool,
    allow_unsupported: bool,
) -> Result<SfpModule, IdentifyError> {
    let retries = if present {
        I2C_RETRIES
    } else {
        SFP_DETECT_RETRIES
    };
    let identifier = read_byte(bank, d, info, I2C_EEPROM_DEV_ADDR, SFF_IDENTIFIER, retries)
        .await
        .map_err(|_| IdentifyError::NotPresent)?;
    let mut m = SfpModule {
        identifier,
        ty: SfpType::Unknown,
        multispeed: false,
        oui: 0,
        comp_10g: 0,
        comp_1g: 0,
        cable_tech: 0,
    };
    if identifier != SFF_IDENTIFIER_QSFP_PLUS {
        return Err(IdentifyError::Unsupported(m));
    }
    m.comp_10g = read_eeprom(bank, d, info, SFF_QSFP_10GBE_COMP).await?;
    m.comp_1g = read_eeprom(bank, d, info, SFF_QSFP_1GBE_COMP).await?;
    let comp_10g = m.comp_10g;
    let mut legacy = (0u8, 0u8, 0u8);
    let needs_legacy = comp_10g
        & (SFF_QSFP_DA_PASSIVE_CABLE
            | SFF_10GBASESR_CAPABLE
            | SFF_10GBASELR_CAPABLE
            | SFF_QSFP_DA_ACTIVE_CABLE)
        == 0;
    if needs_legacy {
        // Linux ignores these reads' status: a failed read is 0.
        legacy.0 = read_eeprom(bank, d, info, SFF_QSFP_CONNECTOR)
            .await
            .unwrap_or(0);
        legacy.1 = read_eeprom(bank, d, info, SFF_QSFP_CABLE_LENGTH)
            .await
            .unwrap_or(0);
        legacy.2 = read_eeprom(bank, d, info, SFF_QSFP_DEVICE_TECH)
            .await
            .unwrap_or(0);
    }
    let Some(ty) = classify_qsfp(comp_10g, || {
        legacy.0 == SFF_QSFP_CONNECTOR_NOT_SEPARABLE
            && legacy.1 > 0
            && legacy.2 >> 4 == SFF_QSFP_TRANSMITTER_850NM_VCSEL
    }) else {
        return Err(IdentifyError::Unsupported(m));
    };
    m.ty = ty;
    m.cable_tech = match ty {
        SfpType::DaCu => SFF_DA_PASSIVE_CABLE,
        SfpType::DaActLmt => SFF_DA_ACTIVE_CABLE,
        _ => 0,
    };
    m.multispeed = (m.comp_1g & SFF_1GBASESX_CAPABLE != 0 && comp_10g & SFF_10GBASESR_CAPABLE != 0)
        || (m.comp_1g & SFF_1GBASELX_CAPABLE != 0 && comp_10g & SFF_10GBASELR_CAPABLE != 0);
    if ty != SfpType::SrLr {
        return Ok(m);
    }
    let o0 = read_eeprom(bank, d, info, SFF_QSFP_VENDOR_OUI_BYTE0).await?;
    let o1 = read_eeprom(bank, d, info, SFF_QSFP_VENDOR_OUI_BYTE1).await?;
    let o2 = read_eeprom(bank, d, info, SFF_QSFP_VENDOR_OUI_BYTE2).await?;
    m.oui = (u32::from(o0) << 24) | (u32::from(o1) << 16) | (u32::from(o2) << 8);
    if info.allow_any_sfp || m.oui == SFF_VENDOR_OUI_INTEL || allow_unsupported {
        Ok(m)
    } else {
        Err(IdentifyError::Unsupported(m))
    }
}

// ── NVM init sequence ──────────────────────────────────────────────

/// Linux `ixgbe_get_sfp_init_sequence_offsets`: find the module's
/// entry in the NVM list and return its sequence's offset.
pub fn init_sequence_offset<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    ty: SfpType,
    lan_id: u8,
) -> Result<u16, LinkError> {
    let Some(want) = ty.init_seq_type().linux_id(lan_id) else {
        return Err(LinkError::SfpUnsupported);
    };
    let mut list = link::eeprom_read(bank, d, PHY_INIT_OFFSET_NL)?;
    if list == 0 || list == 0xFFFF {
        return Err(LinkError::SfpInitTable);
    }
    list = list.wrapping_add(1);
    let mut id = link::eeprom_read(bank, d, list)?;
    for _ in 0..MAX_NVM_WALK {
        if id == PHY_INIT_END_NL {
            return Err(LinkError::SfpUnsupported);
        }
        if id == want {
            let data = link::eeprom_read(bank, d, list.wrapping_add(1))?;
            if data == 0 || data == 0xFFFF {
                return Err(LinkError::SfpUnsupported);
            }
            return Ok(data);
        }
        list = list.wrapping_add(2);
        id = link::eeprom_read(bank, d, list)?;
    }
    Err(LinkError::SfpInitTable)
}

/// Linux `ixgbe_setup_sfp_modules_82599`: write the module's analog
/// init sequence to CORECTL under MAC_CSR_SM, then restart the link
/// in 10G SFI mode.
pub async fn setup_sfp_modules<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    info: &MacInfo,
    module: &SfpModule,
) -> Result<(), LinkError> {
    if module.ty == SfpType::Unknown {
        return Ok(());
    }
    let data_offset = init_sequence_offset(bank, d, module.ty, info.lan_id)?;
    link::acquire_swfw(bank, d, info.kind, hic::GSSR_MAC_CSR_SM)?;
    let mut status = Err(LinkError::SfpInitTable);
    let mut off = data_offset;
    for _ in 0..MAX_NVM_WALK {
        off = off.wrapping_add(1);
        match link::eeprom_read(bank, d, off) {
            Ok(PHY_INIT_END_NL) => {
                status = Ok(());
                break;
            }
            Ok(v) => {
                bank.write32(link::REG_CORECTL, u32::from(v));
                flush(bank);
            }
            Err(e) => {
                status = Err(e);
                break;
            }
        }
    }
    link::release_swfw(bank, d, info.kind, hic::GSSR_MAC_CSR_SM);
    // Give firmware a window on the semaphore.
    d.msleep(SEMAPHORE_DELAY_MS).await;
    status?;
    link::prot_autoc_write(bank, d, info, info.orig_autoc | link::AUTOC_LMS_10G_SERIAL).await
}
