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
//! chosen current LSB, power LSB = 25 x current LSB). The
//! I2C-client bind + hwmon sysfs publish (`in0_input` shunt mV,
//! `in1_input` bus mV, `curr1_input` mA, `power1_input` uW)
//! is the follow-on slice; nothing here touches a bus yet.
//!
//! Registers are 16-bit big-endian on the wire. Normal I2C
//! addresses 0x40-0x4f (A0/A1 straps).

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
}
