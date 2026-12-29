// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/hwmon/ina2xx.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/hwmon/ina2xx.c
// Modified for NARF. Attribution updated 2026-12-17.

//! INA219 I2C power-monitor codec + bind (Linux `ina2xx`
//! family, #4329 slice 1; refiled from #4113).
//!
//! The older, ubiquitous sibling of the INA226 already here
//! (`ina226`): same register layout for config/shunt/bus/power/
//! current/calibration, different scaling — shunt LSB 10 uV
//! (not 2.5 uV), bus register right-shifted 3 with a 4 mV LSB
//! (not 1.25 mV unshifted), calibration constant 0.04096 (not
//! 0.00512) and power LSB = 20 x current LSB (not 25 x). Mixing
//! the two scalings up silently corrupts every reading, so the
//! codec is its own module with its own fixture tests rather
//! than a flag on `ina226`.
//!
//! Unlike INA226 the part has no manufacturer/die ID registers,
//! so there is no identity check to make: [`bind_clients`]
//! binds only clients explicitly instantiated as `ina219`
//! (Linux likewise relies on the DT compatible), and a client
//! that NACKs the config write does not bind. Current/power
//! need the shunt resistor value, as with ina226: without
//! platform data [`bind_clients`] publishes voltage only
//! (`in0_input` shunt mV, `in1_input` bus mV) and
//! [`probe_with_shunt`] is the calibrated path. No invented
//! default shunt.
//!
//! Registers are 16-bit big-endian on the wire. Normal I2C
//! addresses 0x40-0x4f (A0/A1 straps).

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write as _;

use narf_console::Writer;
use narf_drivers_i2c::client::I2cClient;
use narf_drivers_i2c::smbus::{self, I2cFunc};
use narf_drivers_i2c::{I2cBus, I2cError};

/// Configuration register.
pub const REG_CONFIG: u8 = 0x00;
/// Shunt voltage register (signed, LSB 10 uV).
pub const REG_SHUNT_VOLTAGE: u8 = 0x01;
/// Bus voltage register (value in bits 15:3, LSB 4 mV; bit 1
/// conversion-ready, bit 0 math overflow).
pub const REG_BUS_VOLTAGE: u8 = 0x02;
/// Power register (unsigned, LSB = 20 x current LSB).
pub const REG_POWER: u8 = 0x03;
/// Current register (signed, LSB = chosen current LSB).
pub const REG_CURRENT: u8 = 0x04;
/// Calibration register (sets current/power scaling).
pub const REG_CALIBRATION: u8 = 0x05;

/// First/last normal I2C address (A0/A1 strap combinations).
pub const ADDR_FIRST: u8 = 0x40;
pub const ADDR_LAST: u8 = 0x4F;

/// Config register fields (INA219 datasheet; Linux `ina2xx`
/// `INA219_CONFIG_*`): bus range (13), PGA gain (12:11), bus
/// ADC resolution/averaging (10:7), shunt ADC (6:3), mode
/// (2:0).
pub mod config {
    /// Reset bit; self-clearing.
    pub const RESET: u16 = 1 << 15;
    /// Bus voltage range: 1 = 32 V full scale, 0 = 16 V.
    pub const BRNG_32V: u16 = 1 << 13;
    /// PGA gain field shift (field 3 = /8, +-320 mV shunt range).
    pub const PG_SHIFT: u16 = 11;
    /// Bus ADC field shift (field 3 = 12-bit, field 8..=15 =
    /// 12-bit with 2..128-sample averaging).
    pub const BADC_SHIFT: u16 = 7;
    /// Shunt ADC field shift, same encoding as `BADC`.
    pub const SADC_SHIFT: u16 = 3;
    /// Mode: power-down.
    pub const MODE_POWER_DOWN: u16 = 0;
    /// Mode: shunt + bus, continuous (the Linux default mode).
    pub const MODE_SHUNT_BUS_CONTINUOUS: u16 = 7;
    /// Power-on default config (datasheet 0x399F): 32 V range,
    /// PGA /8 (+-320 mV), 12-bit bus and shunt ADCs, continuous
    /// shunt+bus.
    pub const DEFAULT: u16 = BRNG_32V
        | (3 << PG_SHIFT)
        | (3 << BADC_SHIFT)
        | (3 << SADC_SHIFT)
        | MODE_SHUNT_BUS_CONTINUOUS;
}

/// Bus-voltage register status bits (below the value field).
pub mod bus_status {
    /// Conversion ready.
    pub const CONVERSION_READY: u16 = 1 << 1;
    /// Math overflow: current/power registers are saturated.
    pub const MATH_OVERFLOW: u16 = 1 << 0;
}

/// Shunt voltage in microvolts: signed register, 10 uV LSB.
pub fn shunt_uv(reg: i16) -> i32 {
    i32::from(reg) * 10
}

/// Bus voltage in millivolts: value in bits 15:3, 4 mV LSB
/// (hwmon `in1_input`). The CNVR/OVF status bits are masked
/// out, as Linux `ina2xx` does (`(reg >> 3) * 4`).
pub fn bus_mv(reg: u16) -> i32 {
    i32::from(reg >> 3) * 4
}

/// Calibration register value for a shunt resistor and chosen
/// current LSB: `Cal = 0.04096 / (Current_LSB x R_shunt)`
/// (datasheet; Linux `ina2xx` probe arithmetic). Inputs in
/// micro-ohms / micro-amps so the computation stays integral:
/// `Cal = 40_960_000_000 / (current_lsb_ua x r_shunt_uohm)`.
/// `None` for a zero input or a result that does not fit the
/// 16-bit calibration register — a mis-scaled calibration
/// would silently corrupt every current/power reading.
pub fn calibration_value(r_shunt_uohm: u32, current_lsb_ua: u32) -> Option<u16> {
    if r_shunt_uohm == 0 || current_lsb_ua == 0 {
        return None;
    }
    let cal = 40_960_000_000u64 / (u64::from(current_lsb_ua) * u64::from(r_shunt_uohm));
    if cal == 0 || cal > 0xFFFF {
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
/// power LSB = 20 x current LSB (hwmon `power1_input`).
pub fn power_uw(reg: u16, current_lsb_ua: u32) -> i64 {
    i64::from(reg) * 20 * i64::from(current_lsb_ua)
}

// ── Driver object ────────────────────────────────────────────────────

/// Why [`probe`] / [`probe_with_shunt`] did not bind a client.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ProbeError {
    /// An adapter without SMBus word data, or a shunt/current-
    /// LSB pair with no valid calibration value. (No identity
    /// variant: INA219 has no ID registers to mismatch.)
    NoDevice,
    /// A register access failed (including a NACKing client).
    Bus(I2cError),
}

impl From<I2cError> for ProbeError {
    fn from(e: I2cError) -> Self {
        ProbeError::Bus(e)
    }
}

/// One bound INA219. `current_lsb_ua` is `Some` only when the
/// calibration register was programmed from a known shunt.
#[derive(Debug)]
pub struct Ina219 {
    bus: Arc<dyn I2cBus>,
    addr: u8,
    current_lsb_ua: Option<u32>,
}

impl Ina219 {
    async fn read_reg(&self, reg: u8) -> Result<u16, I2cError> {
        smbus::read_word_swapped(self.bus.as_ref(), self.addr, reg).await
    }
}

impl crate::HwmonDevice for Ina219 {
    fn name(&self) -> &str {
        "ina219"
    }

    fn read_temp(&self, _label: &str) -> Option<i32> {
        None
    }

    fn read_fan(&self, _label: &str) -> Option<u32> {
        None
    }

    /// `in0` shunt voltage mV, `in1` bus voltage mV (Linux
    /// ina2xx channel order).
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
) -> Result<Ina219, ProbeError> {
    let bus = client.bus().clone();
    if !bus.functionality().contains(I2cFunc::SMBUS_WORD_DATA) {
        return Err(ProbeError::NoDevice);
    }
    let addr = client.addr();
    // No ID registers to check (see module docs): the config
    // write is the presence test, and a NACK refuses the bind.
    smbus::write_word_data(bus.as_ref(), addr, REG_CONFIG, config::DEFAULT.swap_bytes()).await?;
    let current_lsb_ua = match calibration {
        Some((cal, lsb)) => {
            smbus::write_word_data(bus.as_ref(), addr, REG_CALIBRATION, cal.swap_bytes()).await?;
            Some(lsb)
        }
        None => None,
    };
    Ok(Ina219 {
        bus,
        addr,
        current_lsb_ua,
    })
}

/// Bind an `ina219` client voltage-only (no shunt known).
pub async fn probe(client: &I2cClient) -> Result<Ina219, ProbeError> {
    probe_inner(client, None).await
}

/// Bind an `ina219` client with a known shunt resistor
/// (micro-ohms) and chosen current LSB (micro-amps): programs
/// CALIBRATION and publishes `curr1_input` / `power1_input`.
/// Refuses a pair with no valid calibration value.
pub async fn probe_with_shunt(
    client: &I2cClient,
    r_shunt_uohm: u32,
    current_lsb_ua: u32,
) -> Result<Ina219, ProbeError> {
    let cal = calibration_value(r_shunt_uohm, current_lsb_ua).ok_or(ProbeError::NoDevice)?;
    probe_inner(client, Some((cal, current_lsb_ua))).await
}

/// Register the Stage::Device job that binds every `ina219`
/// client (the spd5118 ordering).
pub fn register_initcalls() {
    use narf_init::{InitResult, Stage};
    narf_init::register(Stage::Device, "ina219", || {
        if bind_clients() == 0 {
            InitResult::NotPresent
        } else {
            InitResult::Ok
        }
    });
}

/// Probe every `ina219` client and register the ones that bind
/// as hwmon devices, voltage-only (see module docs). Returns
/// how many bound.
pub fn bind_clients() -> usize {
    let mut bound = 0usize;
    for client in narf_drivers_i2c::client::clients_of_kind("ina219") {
        if client.is_bound() {
            continue;
        }
        match narf_scheduler::block_on_spin(probe(&client)) {
            Ok(dev) => {
                client.mark_bound();
                crate::registry::register(crate::registry::RegisteredSensor {
                    name: "ina219",
                    description: "TI INA219 I2C power monitor (voltage; shunt uncalibrated)",
                    bus_loc: "i2c",
                });
                crate::registry::register_device(narf_lib::sync::shared_arc(dev));
                bound += 1;
            }
            Err(e) => {
                let _ = writeln!(
                    Writer,
                    "  hwmon: ina219 @ 0x{:02x} on {} did not bind: {:?}",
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

    fn smoke_ina219_register_map() -> TestResult {
        if REG_CONFIG != 0x00
            || REG_SHUNT_VOLTAGE != 0x01
            || REG_BUS_VOLTAGE != 0x02
            || REG_POWER != 0x03
            || REG_CURRENT != 0x04
            || REG_CALIBRATION != 0x05
            || config::DEFAULT != 0x399F
        {
            return TestResult::Fail("ina219 register map differs from ina2xx");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/hwmon/ina219", smoke_ina219_register_map);

    fn smoke_ina219_codec() -> TestResult {
        // Shunt: 2500 counts x 10 uV = 25 mV; negative sign.
        // (INA226 scaling would read 6.25 mV here.)
        if shunt_uv(2500) != 25000 || shunt_uv(-1000) != -10000 {
            return TestResult::Fail("ina219 shunt decode wrong");
        }
        // Bus: 12 V is 3000 counts in bits 15:3; CNVR/OVF bits
        // below the value must not leak into the reading.
        if bus_mv(3000 << 3) != 12000
            || bus_mv((3000 << 3) | bus_status::CONVERSION_READY | bus_status::MATH_OVERFLOW)
                != 12000
            || bus_mv(0) != 0
        {
            return TestResult::Fail("ina219 bus decode wrong");
        }
        // Calibration: 2 mOhm shunt, 1 mA current LSB ->
        // 0.04096 / (0.001 x 0.002) = 20480. (INA226's constant
        // would give 2560.)
        if calibration_value(2000, 1000) != Some(20480)
            || calibration_value(0, 1000).is_some()
            || calibration_value(2000, 0).is_some()
            || calibration_value(1, 1).is_some()
        {
            return TestResult::Fail("ina219 calibration arithmetic wrong");
        }
        // Current/power at 1 mA LSB: 1500 counts = 1500 mA;
        // power LSB 20 mW, 900 counts = 18 W = 18_000_000 uW
        // (12 V x 1.5 A, consistent with the bus/current above).
        if current_ma(1500, 1000) != 1500
            || current_ma(-500, 1000) != -500
            || power_uw(900, 1000) != 18_000_000
        {
            return TestResult::Fail("ina219 current/power decode wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/hwmon/ina219", smoke_ina219_codec);
}
