// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/hwmon/ina2xx.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/hwmon/ina2xx.c
// Modified for NARF. Attribution updated 2026-12-15.

//! INA226 I2C power-monitor codec (Linux `ina2xx` family).
//!
//! Census gap (#3755 remainder 4): common I2C board sensors were
//! absent; LM75 landed in #3780, this is the power-monitor half —
//! the part Pi/embedded boards and USB-C power meters carry for
//! bus voltage / shunt current / power. Register codec as pure
//! functions, like `lm75`: register map, config-field encode,
//! shunt/bus decode, and the calibration arithmetic Linux's
//! `ina2xx` probe performs (`CALIBRATION` from shunt resistor +
//! chosen current LSB, power LSB = 25 x current LSB).
//!
//! The bind half (this file, #3755 remainder 4): an `ina226`
//! client is identity-checked (manufacturer + die ID, as Linux
//! `ina2xx` does), configured, and published (`in0_input` shunt
//! mV, `in1_input` bus mV). Current/power need the shunt resistor
//! value — Linux takes it from the DT `shunt-resistor` property
//! and disables curr/power without it; NARF clients carry no
//! platform data yet, so [`bind_clients`] publishes voltage only
//! and [`probe_with_shunt`] is the calibrated path for a caller
//! that knows its board's shunt. No invented default shunt: a
//! wrong one silently corrupts every curr/power reading.
//!
//! Registers are 16-bit big-endian on the wire. Normal I2C
//! addresses 0x40-0x4f (A0/A1 straps).

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::{AttrMode, HwmonError};
use narf_console::Writer;
use narf_drivers_i2c::client::I2cClient;
use narf_drivers_i2c::smbus::{self, I2cFunc};
use narf_drivers_i2c::{I2cBus, I2cError};

/// Configuration register.
pub const REG_CONFIG: u8 = 0x00;
/// Shunt voltage register (signed, LSB 2.5 uV).
pub const REG_SHUNT_VOLTAGE: u8 = 0x01;
/// Bus voltage register (unsigned, LSB 1.25 mV).
pub const REG_BUS_VOLTAGE: u8 = 0x02;
/// Power register (unsigned, LSB = 25 x current LSB).
pub const REG_POWER: u8 = 0x03;
/// Current register (signed, LSB = chosen current LSB).
pub const REG_CURRENT: u8 = 0x04;
/// Calibration register (sets current/power scaling).
pub const REG_CALIBRATION: u8 = 0x05;
/// Mask/enable (alert) register.
pub const REG_MASK_ENABLE: u8 = 0x06;
/// Alert limit register.
pub const REG_ALERT_LIMIT: u8 = 0x07;
/// Manufacturer ID register; reads [`MANUFACTURER_ID`].
pub const REG_MANUFACTURER_ID: u8 = 0xFE;
/// Die ID register; reads [`DIE_ID`] on INA226.
pub const REG_DIE_ID: u8 = 0xFF;

/// TI manufacturer ID (`ina2xx` probe checks this on INA226).
pub const MANUFACTURER_ID: u16 = 0x5449;
/// INA226 die ID.
pub const DIE_ID: u16 = 0x2260;

/// First/last normal I2C address (A0/A1 strap combinations).
pub const ADDR_FIRST: u8 = 0x40;
pub const ADDR_LAST: u8 = 0x4F;

/// Config register fields (INA226 datasheet; Linux `ina2xx`
/// `INA226_CONFIG_*`): averaging (bits 11:9), bus conversion
/// time (8:6), shunt conversion time (5:3), mode (2:0).
pub mod config {
    /// Reset bit; self-clearing.
    pub const RESET: u16 = 1 << 15;
    /// Averaging field shift (samples = 1 << field, field 0..=7
    /// maps 1,4,16,64,128,256,512,1024).
    pub const AVG_SHIFT: u16 = 9;
    /// Bus-voltage conversion-time field shift.
    pub const VBUSCT_SHIFT: u16 = 6;
    /// Shunt-voltage conversion-time field shift.
    pub const VSHCT_SHIFT: u16 = 3;
    /// Mode: power-down.
    pub const MODE_POWER_DOWN: u16 = 0;
    /// Mode: shunt + bus, continuous (the Linux default mode).
    pub const MODE_SHUNT_BUS_CONTINUOUS: u16 = 7;
    /// Power-on default config (datasheet 0x4127): avg=1,
    /// vbusct=vshct=1.1 ms (field 4), continuous shunt+bus,
    /// plus the datasheet's reserved bit 14 as read back.
    pub const DEFAULT: u16 =
        (1 << 14) | (4 << VBUSCT_SHIFT) | (4 << VSHCT_SHIFT) | MODE_SHUNT_BUS_CONTINUOUS;
}

/// Mask/enable alert bits (Linux `ina2xx` alert handling):
/// alert function select (15:11), alert polarity (1), latch
/// enable (0); status bits conversion-ready (3), math overflow
/// (2), alert flag (4).
pub mod mask_enable {
    pub const ALERT_FLAG: u16 = 1 << 4;
    pub const CONVERSION_READY: u16 = 1 << 3;
    pub const MATH_OVERFLOW: u16 = 1 << 2;
    pub const ALERT_POLARITY: u16 = 1 << 1;
    pub const LATCH_ENABLE: u16 = 1 << 0;
}

/// Shunt voltage in microvolts: signed register, 2.5 uV LSB.
/// Truncates toward zero on the half-microvolt, as integer
/// hwmon reporting does.
pub fn shunt_uv(reg: i16) -> i32 {
    i32::from(reg) * 5 / 2
}

/// Bus voltage in millivolts: unsigned register, 1.25 mV LSB
/// (hwmon `in1_input`).
pub fn bus_mv(reg: u16) -> i32 {
    i32::from(reg) * 5 / 4
}

/// Calibration register value for a shunt resistor and chosen
/// current LSB: `Cal = 0.00512 / (Current_LSB x R_shunt)`
/// (datasheet; Linux `ina2xx` probe arithmetic). Inputs in
/// micro-ohms / micro-amps so the computation stays integral:
/// `Cal = 5_120_000_000 / (current_lsb_ua x r_shunt_uohm)`.
/// `None` for a zero input or a result that does not fit the
/// 15-bit calibration field — a mis-scaled calibration would
/// silently corrupt every current/power reading.
pub fn calibration_value(r_shunt_uohm: u32, current_lsb_ua: u32) -> Option<u16> {
    if r_shunt_uohm == 0 || current_lsb_ua == 0 {
        return None;
    }
    let cal = 5_120_000_000u64 / (u64::from(current_lsb_ua) * u64::from(r_shunt_uohm));
    if cal == 0 || cal > 0x7FFF {
        return None;
    }
    Some(cal as u16)
}

/// Current in milliamps: signed register x current LSB
/// (hwmon `curr1_input`).
pub fn current_ma(reg: i16, current_lsb_ua: u32) -> i32 {
    (i64::from(reg) * i64::from(current_lsb_ua) / 1000) as i32
}

/// Power in microwatts: unsigned register x power LSB, where
/// power LSB = 25 x current LSB (hwmon `power1_input`).
pub fn power_uw(reg: u16, current_lsb_ua: u32) -> i64 {
    i64::from(reg) * 25 * i64::from(current_lsb_ua)
}

/// Averaging samples per AVG field value (datasheet table 3;
/// Linux `ina226_avg_tab`).
pub const AVG_SAMPLES: [u32; 8] = [1, 4, 16, 64, 128, 256, 512, 1024];

/// Bus + shunt conversion time at the power-on conversion-time
/// fields (both 1.1 ms), microseconds. Linux `ina2xx` never
/// touches the conversion-time fields and derives
/// `update_interval` from this total times the averaging rate
/// (`INA226_TOTAL_CONV_TIME_DEFAULT`); [`probe`] programs
/// exactly those fields, so the same derivation holds here.
pub const TOTAL_CONV_TIME_US: u32 = 2200;

/// `update_interval` in milliseconds for a config register
/// value: `DIV_ROUND_CLOSEST(avg * 2200, 1000)` (Linux
/// `ina226_reg_to_interval`). The range over the AVG field is
/// 2..=2253 ms.
pub fn reg_to_interval_ms(config_reg: u16) -> u32 {
    let field = usize::from((config_reg >> config::AVG_SHIFT) & 0b111);
    (AVG_SAMPLES[field] * TOTAL_CONV_TIME_US + 500) / 1000
}

/// The AVG field value closest to a requested
/// `update_interval` in milliseconds (Linux
/// `ina226_interval_to_reg`: `DIV_ROUND_CLOSEST(interval *
/// 1000, 2200)` averages, then `find_closest` in
/// [`AVG_SAMPLES`], ties to the smaller rate as `find_closest`
/// does). Requests outside 2..=2253 ms clamp to the nearest
/// end through the table.
pub fn interval_to_avg_field(interval_ms: u32) -> u16 {
    let avg = (u64::from(interval_ms) * 1000 + u64::from(TOTAL_CONV_TIME_US / 2))
        / u64::from(TOTAL_CONV_TIME_US);
    let mut best = 0usize;
    for (i, &samples) in AVG_SAMPLES.iter().enumerate() {
        if u64::from(samples).abs_diff(avg) < u64::from(AVG_SAMPLES[best]).abs_diff(avg) {
            best = i;
        }
    }
    best as u16
}

// ── Driver object ────────────────────────────────────────────────────

/// Why [`probe`] / [`probe_with_shunt`] did not bind a client.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ProbeError {
    /// Not an INA226 (identity mismatch), an adapter without SMBus
    /// word data, or a shunt/current-LSB pair with no valid
    /// calibration value.
    NoDevice,
    /// A register access failed.
    Bus(I2cError),
}

impl From<I2cError> for ProbeError {
    fn from(e: I2cError) -> Self {
        ProbeError::Bus(e)
    }
}

/// One bound INA226. `current_lsb_ua` is `Some` only when the
/// calibration register was programmed from a known shunt.
#[derive(Debug)]
pub struct Ina226 {
    bus: Arc<dyn I2cBus>,
    addr: u8,
    current_lsb_ua: Option<u32>,
}

impl Ina226 {
    async fn read_reg(&self, reg: u8) -> Result<u16, I2cError> {
        smbus::read_word_swapped(self.bus.as_ref(), self.addr, reg).await
    }

    async fn write_reg(&self, reg: u8, value: u16) -> Result<(), I2cError> {
        smbus::write_word_data(self.bus.as_ref(), self.addr, reg, value.swap_bytes()).await
    }
}

fn hwmon_error(e: I2cError) -> HwmonError {
    match e {
        I2cError::Nack => HwmonError::NoResponse,
        I2cError::Timeout => HwmonError::Timeout,
        I2cError::Busy => HwmonError::Busy,
        I2cError::ArbLost => HwmonError::Again,
        I2cError::InvalidArgs => HwmonError::InvalidValue,
        I2cError::Abort(_)
        | I2cError::BadHardware
        | I2cError::Unsupported
        | I2cError::Protocol
        | I2cError::Suspended => HwmonError::Io,
    }
}

impl crate::HwmonDevice for Ina226 {
    fn name(&self) -> &str {
        "ina226"
    }

    fn read_temp(&self, _label: &str) -> Option<i32> {
        None
    }

    fn read_fan(&self, _label: &str) -> Option<u32> {
        None
    }

    /// `in0` shunt voltage mV, `in1` bus voltage mV (Linux ina2xx
    /// channel order).
    fn read_voltage(&self, label: &str) -> Option<i32> {
        match label {
            "in0" => {
                let reg = narf_filesystem::wait_sync(self.read_reg(REG_SHUNT_VOLTAGE)).ok()?;
                Some(shunt_uv(reg as i16) / 1000)
            }
            "in1" => {
                let reg = narf_filesystem::wait_sync(self.read_reg(REG_BUS_VOLTAGE)).ok()?;
                Some(bus_mv(reg))
            }
            _ => None,
        }
    }

    fn read_current(&self, label: &str) -> Option<i32> {
        if label != "curr1" {
            return None;
        }
        let lsb = self.current_lsb_ua?;
        let reg = narf_filesystem::wait_sync(self.read_reg(REG_CURRENT)).ok()?;
        Some(current_ma(reg as i16, lsb))
    }

    fn read_power(&self, label: &str) -> Option<i64> {
        if label != "power1" {
            return None;
        }
        let lsb = self.current_lsb_ua?;
        let reg = narf_filesystem::wait_sync(self.read_reg(REG_POWER)).ok()?;
        Some(power_uw(reg, lsb))
    }

    fn set_fan(&self, _label: &str, _level: u8) -> bool {
        false
    }

    /// Linux `ina2xx` publishes a writable `update_interval`
    /// on INA226 (and INA230/231, which this driver does not
    /// bind): it programs the AVG averaging field and leaves
    /// the conversion-time fields alone.
    fn update_interval_mode(&self) -> Option<AttrMode> {
        Some(AttrMode::ReadWrite)
    }

    fn read_update_interval_ms(&self) -> Option<u32> {
        let config_reg = narf_filesystem::wait_sync(self.read_reg(REG_CONFIG)).ok()?;
        Some(reg_to_interval_ms(config_reg))
    }

    fn write_update_interval_ms(&self, value: i64) -> Result<(), HwmonError> {
        // Linux parses with `kstrtoul`: a negative interval is
        // not a value the attribute accepts.
        let interval_ms = u32::try_from(value).map_err(|_| HwmonError::InvalidValue)?;
        let field = interval_to_avg_field(interval_ms);
        narf_filesystem::wait_sync(async {
            let config_reg = self.read_reg(REG_CONFIG).await?;
            let updated =
                (config_reg & !(0b111 << config::AVG_SHIFT)) | (field << config::AVG_SHIFT);
            self.write_reg(REG_CONFIG, updated).await
        })
        .map_err(hwmon_error)
    }

    fn list_labels(&self) -> Vec<&str> {
        if self.current_lsb_ua.is_some() {
            vec!["in0", "in1", "curr1", "power1"]
        } else {
            vec!["in0", "in1"]
        }
    }
}

async fn probe_inner(
    client: &I2cClient,
    calibration: Option<(u16, u32)>,
) -> Result<Ina226, ProbeError> {
    let bus = client.bus().clone();
    if !bus.functionality().contains(I2cFunc::SMBUS_WORD_DATA) {
        return Err(ProbeError::NoDevice);
    }
    let addr = client.addr();
    // Identity: Linux ina2xx checks the manufacturer ID on INA226
    // and the die ID distinguishes it from INA230/231/236.
    if smbus::read_word_swapped(bus.as_ref(), addr, REG_MANUFACTURER_ID).await? != MANUFACTURER_ID
        || smbus::read_word_swapped(bus.as_ref(), addr, REG_DIE_ID).await? != DIE_ID
    {
        return Err(ProbeError::NoDevice);
    }
    smbus::write_word_data(bus.as_ref(), addr, REG_CONFIG, config::DEFAULT.swap_bytes()).await?;
    let current_lsb_ua = match calibration {
        Some((cal, lsb)) => {
            smbus::write_word_data(bus.as_ref(), addr, REG_CALIBRATION, cal.swap_bytes()).await?;
            Some(lsb)
        }
        None => None,
    };
    Ok(Ina226 {
        bus,
        addr,
        current_lsb_ua,
    })
}

/// Bind an `ina226` client voltage-only (no shunt known).
pub async fn probe(client: &I2cClient) -> Result<Ina226, ProbeError> {
    probe_inner(client, None).await
}

/// Bind an `ina226` client with a known shunt resistor
/// (micro-ohms) and chosen current LSB (micro-amps): programs
/// CALIBRATION and publishes `curr1_input` / `power1_input`.
/// Refuses a pair with no valid calibration value.
pub async fn probe_with_shunt(
    client: &I2cClient,
    r_shunt_uohm: u32,
    current_lsb_ua: u32,
) -> Result<Ina226, ProbeError> {
    let cal = calibration_value(r_shunt_uohm, current_lsb_ua).ok_or(ProbeError::NoDevice)?;
    probe_inner(client, Some((cal, current_lsb_ua))).await
}

/// Register the Stage::Device job that binds every `ina226`
/// client (the spd5118 ordering).
pub fn register_initcalls() {
    use narf_init::{InitResult, Stage};
    narf_init::register(Stage::Device, "ina226", || {
        if bind_clients() == 0 {
            InitResult::NotPresent
        } else {
            InitResult::Ok
        }
    });
}

/// Probe every `ina226` client and register the ones that bind as
/// hwmon devices, voltage-only (see module docs). Returns how
/// many bound.
pub fn bind_clients() -> usize {
    let mut bound = 0usize;
    for client in narf_drivers_i2c::client::clients_of_kind("ina226") {
        if client.is_bound() {
            continue;
        }
        match narf_scheduler::block_on_spin(probe(&client)) {
            Ok(dev) => {
                client.mark_bound();
                crate::registry::register(crate::registry::RegisteredSensor {
                    name: "ina226",
                    description: "TI INA226 I2C power monitor (voltage; shunt uncalibrated)",
                    bus_loc: "i2c",
                });
                crate::registry::register_device(narf_lib::sync::shared_arc(dev));
                bound += 1;
            }
            Err(e) => {
                let _ = writeln!(
                    Writer,
                    "  hwmon: ina226 @ 0x{:02x} on {} did not bind: {:?}",
                    client.addr(),
                    client.bus().name(),
                    e
                );
            }
        }
    }
    bound
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_ina226_register_map() -> TestResult {
        if REG_CONFIG != 0x00
            || REG_SHUNT_VOLTAGE != 0x01
            || REG_BUS_VOLTAGE != 0x02
            || REG_POWER != 0x03
            || REG_CURRENT != 0x04
            || REG_CALIBRATION != 0x05
            || REG_MANUFACTURER_ID != 0xFE
            || REG_DIE_ID != 0xFF
            || MANUFACTURER_ID != 0x5449
            || DIE_ID != 0x2260
            || config::DEFAULT != 0x4127
        {
            return TestResult::Fail("ina226 register map differs from ina2xx");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/hwmon/ina226", smoke_ina226_register_map);

    fn smoke_ina226_codec() -> TestResult {
        // Shunt: 10000 counts x 2.5 uV = 25 mV; negative sign.
        if shunt_uv(10000) != 25000 || shunt_uv(-4000) != -10000 {
            return TestResult::Fail("ina226 shunt decode wrong");
        }
        // Bus: 9600 counts x 1.25 mV = 12 V.
        if bus_mv(9600) != 12000 || bus_mv(0) != 0 {
            return TestResult::Fail("ina226 bus decode wrong");
        }
        // Calibration: 2 mOhm shunt, 1 mA current LSB ->
        // 0.00512 / (0.001 x 0.002) = 2560.
        if calibration_value(2000, 1000) != Some(2560)
            || calibration_value(0, 1000).is_some()
            || calibration_value(2000, 0).is_some()
            || calibration_value(1, 1).is_some()
        {
            return TestResult::Fail("ina226 calibration arithmetic wrong");
        }
        // Current/power at 1 mA LSB: 1500 counts = 1500 mA;
        // power LSB 25 mW, 720 counts = 18 W = 18_000_000 uW
        // (12 V x 1.5 A, consistent with the bus/current above).
        if current_ma(1500, 1000) != 1500
            || current_ma(-500, 1000) != -500
            || power_uw(720, 1000) != 18_000_000
        {
            return TestResult::Fail("ina226 current/power decode wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/hwmon/ina226", smoke_ina226_codec);

    fn smoke_ina226_update_interval() -> TestResult {
        // Power-on config (avg=1): 2200 us rounds to 2 ms, the
        // documented lower limit; avg=1024 is the 2253 ms upper
        // limit (Linux ina2xx Documentation/hwmon/ina2xx).
        if reg_to_interval_ms(config::DEFAULT) != 2
            || reg_to_interval_ms(config::DEFAULT | (7 << config::AVG_SHIFT)) != 2253
            || reg_to_interval_ms(config::DEFAULT | (2 << config::AVG_SHIFT)) != 35
        {
            return TestResult::Fail("ina226 reg_to_interval_ms wrong");
        }
        // Requests map to the closest averaging rate and clamp
        // at both ends of the table.
        if interval_to_avg_field(0) != 0
            || interval_to_avg_field(2) != 0
            || interval_to_avg_field(35) != 2
            || interval_to_avg_field(1000) != 6
            || interval_to_avg_field(2253) != 7
            || interval_to_avg_field(u32::MAX) != 7
        {
            return TestResult::Fail("ina226 interval_to_avg_field wrong");
        }
        // Every field round-trips through its reported interval.
        for field in 0..8u16 {
            let ms = reg_to_interval_ms(field << config::AVG_SHIFT);
            if interval_to_avg_field(ms) != field {
                return TestResult::Fail("ina226 update_interval round-trip wrong");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/hwmon/ina226", smoke_ina226_update_interval);
}
