// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/hwmon/lm75.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/hwmon/lm75.c
//   Original authors: Frodo Looijaard, Jean Delvare, Guenter Roeck
// Modified for NARF. Attribution updated 2026-12-14.

//! LM75-family I2C temperature sensor codec.
//!
//! Census gap (#3755): hwmon has CPU/Super-I/O/DIMM sensors
//! (k10temp, coretemp, nct6775, it87, jc42, spd5118) but none of
//! the common I2C board sensors. The LM75 family is the most
//! widespread (LM75/LM75B, TMP75/TMP100/TMP112, ADT75, DS75...)
//! and the one Pi/embedded boards carry. This slice is the
//! register codec as pure functions — chip table with per-chip
//! resolution, `lm75_reg_to_mc` decode, limit encode with
//! Linux's clamping, config bits.
//!
//! Registers (Linux `lm75.c`): TEMP 0x00, CONF 0x01, HYST 0x02,
//! MAX (Tos) 0x03; 16-bit big-endian on the wire, temperature
//! left-justified at the chip's resolution (9-12 bits).
//! Normal I2C addresses 0x48-0x4f.
//!
//! The bind half (this file, #3755 remainder 4): a client
//! instantiated under a chip name from [`CHIPS`] — by firmware
//! description or a sysfs `new_device` write, as in Linux, where
//! `lm75` binds `i2c_device_id` / DT compatible names and only
//! *detects* on adapters that opt into scanning — is probed and
//! published as a hwmon device (`temp1_input`, writable
//! `temp1_max` / `temp1_max_hyst`). No address scanning: 0x48-0x4f
//! collides with too many other parts to probe blind.

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write as _;

use narf_console::Writer;
use narf_drivers_i2c::client::I2cClient;
use narf_drivers_i2c::smbus::{self, I2cFunc};
use narf_drivers_i2c::{I2cBus, I2cError};

use crate::{AttrMode, HwmonError, TempAttr};

/// `LM75_REG_TEMP` (input).
pub const REG_TEMP: u8 = 0x00;
/// `LM75_REG_CONF`.
pub const REG_CONF: u8 = 0x01;
/// `LM75_REG_HYST` (temp1_max_hyst).
pub const REG_HYST: u8 = 0x02;
/// `LM75_REG_MAX` (temp1_max / Tos).
pub const REG_MAX: u8 = 0x03;

/// First/last normal I2C address (`normal_i2c` in lm75.c).
pub const ADDR_FIRST: u8 = 0x48;
pub const ADDR_LAST: u8 = 0x4F;

/// `LM75_TEMP_MIN` / `LM75_TEMP_MAX` clamp for limit writes, mC.
pub const TEMP_MIN_MC: i32 = -55_000;
pub const TEMP_MAX_MC: i32 = 125_000;

/// Config register bits common to the family (lm75.c
/// `LM75_SHUTDOWN` and the OS polarity/mode fields).
pub mod conf {
    /// Shutdown (power-down) mode.
    pub const SHUTDOWN: u8 = 1 << 0;
    /// OS comparator/interrupt mode select.
    pub const OS_INT: u8 = 1 << 1;
    /// OS polarity active-high.
    pub const OS_POL: u8 = 1 << 2;
    /// Fault queue bits 4:3.
    pub const FAULT_QUEUE_MASK: u8 = 0b11 << 3;
    /// Resolution bits 6:5 on TMP75-family parts (9-12 bit).
    pub const RESOLUTION_MASK: u8 = 0b11 << 5;
    /// One-shot trigger (TMP75 family).
    pub const ONE_SHOT: u8 = 1 << 7;
}

/// One chip in the family: name, temperature resolution in bits,
/// and the config resolution field Linux programs at probe
/// (`set_mask` in `lm75_probe`; `None` = fixed-resolution part).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Chip {
    pub name: &'static str,
    pub resolution_bits: u8,
    pub conf_resolution: Option<u8>,
}

/// Chip table subset pinned to `lm75_probe`'s resolution
/// assignments: lm75/lm75a/g751 9-bit, lm75b 11-bit,
/// tmp75/tmp100/tmp112/adt75-class 12-bit.
pub const CHIPS: &[Chip] = &[
    Chip {
        name: "lm75",
        resolution_bits: 9,
        conf_resolution: None,
    },
    Chip {
        name: "lm75a",
        resolution_bits: 9,
        conf_resolution: None,
    },
    Chip {
        name: "g751",
        resolution_bits: 9,
        conf_resolution: None,
    },
    Chip {
        name: "lm75b",
        resolution_bits: 11,
        conf_resolution: None,
    },
    Chip {
        name: "adt75",
        resolution_bits: 12,
        conf_resolution: None,
    },
    Chip {
        name: "tmp75",
        resolution_bits: 12,
        conf_resolution: Some(3 << 5),
    },
    Chip {
        name: "tmp100",
        resolution_bits: 12,
        conf_resolution: Some(3 << 5),
    },
    Chip {
        name: "tmp112",
        resolution_bits: 12,
        conf_resolution: None,
    },
];

/// Look a chip up by its Linux driver name.
pub fn chip_by_name(name: &str) -> Option<&'static Chip> {
    CHIPS.iter().find(|c| c.name == name)
}

/// `lm75_reg_to_mc`: `((temp >> (16 - resolution)) * 1000) >>
/// (resolution - 8)`, arithmetic shifts on the signed register.
/// `reg` is the big-endian-decoded 16-bit register value.
pub fn reg_to_mc(reg: i16, resolution_bits: u8) -> i32 {
    let res = i32::from(resolution_bits.clamp(9, 12));
    ((i32::from(reg) >> (16 - res)) * 1000) >> (res - 8)
}

/// Inverse for limit registers (`lm75_write`): clamp to
/// [`TEMP_MIN_MC`]..=[`TEMP_MAX_MC`], scale with
/// `DIV_ROUND_CLOSEST(temp << (resolution - 8), 1000)`, then
/// left-justify. Returns the register value to write big-endian.
pub fn mc_to_reg(mc: i32, resolution_bits: u8) -> i16 {
    let res = i32::from(resolution_bits.clamp(9, 12));
    let clamped = mc.clamp(TEMP_MIN_MC, TEMP_MAX_MC);
    let scaled = clamped << (res - 8);
    // DIV_ROUND_CLOSEST for possibly-negative numerator.
    let rounded = if scaled >= 0 {
        (scaled + 500) / 1000
    } else {
        (scaled - 500) / 1000
    };
    (rounded << (16 - res)) as i16
}

/// Is `addr` in the family's normal scan range?
pub fn addr_in_range(addr: u8) -> bool {
    (ADDR_FIRST..=ADDR_LAST).contains(&addr)
}

// ── Driver object ────────────────────────────────────────────────────

/// Why [`probe`] did not bind a client.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ProbeError {
    /// Unknown chip name, or an adapter without SMBus word data.
    NoDevice,
    /// A register access failed.
    Bus(I2cError),
}

impl From<I2cError> for ProbeError {
    fn from(e: I2cError) -> Self {
        ProbeError::Bus(e)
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

/// One bound LM75-family sensor.
#[derive(Debug)]
pub struct Lm75 {
    bus: Arc<dyn I2cBus>,
    addr: u8,
    chip: &'static Chip,
}

impl Lm75 {
    /// A 16-bit register, big-endian on the wire (`lm75_read_value`'s
    /// `i2c_smbus_read_word_swapped`).
    async fn read_reg(&self, reg: u8) -> Result<i16, I2cError> {
        smbus::read_word_swapped(self.bus.as_ref(), self.addr, reg)
            .await
            .map(|v| v as i16)
    }

    async fn write_reg(&self, reg: u8, value: i16) -> Result<(), I2cError> {
        smbus::write_word_data(
            self.bus.as_ref(),
            self.addr,
            reg,
            (value as u16).swap_bytes(),
        )
        .await
    }
}

impl crate::HwmonDevice for Lm75 {
    fn name(&self) -> &str {
        self.chip.name
    }

    fn read_temp(&self, label: &str) -> Option<i32> {
        if label != "temp1" {
            return None;
        }
        let reg = narf_filesystem::wait_sync(self.read_reg(REG_TEMP)).ok()?;
        Some(reg_to_mc(reg, self.chip.resolution_bits))
    }

    fn read_fan(&self, _label: &str) -> Option<u32> {
        None
    }

    fn read_voltage(&self, _label: &str) -> Option<i32> {
        None
    }

    fn set_fan(&self, _label: &str, _level: u8) -> bool {
        false
    }

    /// Linux lm75.c publishes `temp1_max` (Tos) and
    /// `temp1_max_hyst` (Thyst), both writable.
    fn temp_attr_mode(&self, _label: &str, attr: TempAttr) -> Option<AttrMode> {
        matches!(attr, TempAttr::Max | TempAttr::MaxHyst).then_some(AttrMode::ReadWrite)
    }

    fn read_temp_attr(&self, _label: &str, attr: TempAttr) -> Option<i64> {
        let reg = match attr {
            TempAttr::Max => REG_MAX,
            TempAttr::MaxHyst => REG_HYST,
            _ => return None,
        };
        let value = narf_filesystem::wait_sync(self.read_reg(reg)).ok()?;
        Some(i64::from(reg_to_mc(value, self.chip.resolution_bits)))
    }

    fn write_temp_attr(&self, _label: &str, attr: TempAttr, value: i64) -> Result<(), HwmonError> {
        let reg = match attr {
            TempAttr::Max => REG_MAX,
            TempAttr::MaxHyst => REG_HYST,
            _ => return Err(HwmonError::InvalidValue),
        };
        // lm75_write clamps to the chip range; mc_to_reg does the same.
        let mc = i32::try_from(value.clamp(i64::from(TEMP_MIN_MC), i64::from(TEMP_MAX_MC)))
            .unwrap_or(TEMP_MAX_MC);
        narf_filesystem::wait_sync(self.write_reg(reg, mc_to_reg(mc, self.chip.resolution_bits)))
            .map_err(hwmon_error)
    }

    /// Linux lm75 has no `temp1_label`.
    fn temp_label_visible(&self, _label: &str) -> bool {
        false
    }

    fn list_labels(&self) -> Vec<&str> {
        vec!["temp1"]
    }
}

/// `lm75_probe` for one instantiated client: the chip is the
/// client's kind name; a part with a programmable resolution gets
/// it programmed (Linux `set_mask` in `lm75_probe`), preserving the
/// rest of CONF. A CONF read failure refuses the bind — a named
/// client whose chip does not answer is not a sensor.
pub async fn probe(client: &I2cClient) -> Result<Lm75, ProbeError> {
    let chip = chip_by_name(client.kind()).ok_or(ProbeError::NoDevice)?;
    let bus = client.bus().clone();
    if !bus
        .functionality()
        .contains(I2cFunc::SMBUS_BYTE_DATA | I2cFunc::SMBUS_WORD_DATA)
    {
        return Err(ProbeError::NoDevice);
    }
    let addr = client.addr();
    let conf = smbus::read_byte_data(bus.as_ref(), addr, REG_CONF).await?;
    if let Some(resolution) = chip.conf_resolution {
        let want = (conf & !conf::RESOLUTION_MASK) | resolution;
        if want != conf {
            smbus::write_byte_data(bus.as_ref(), addr, REG_CONF, want).await?;
        }
    }
    Ok(Lm75 { bus, addr, chip })
}

/// Register the Stage::Device job that binds every LM75-family
/// client (the spd5118 ordering: after adapter probes, before the
/// Stage::Late sysfs bridge snapshots the registry).
pub fn register_initcalls() {
    use narf_init::{InitResult, Stage};
    narf_init::register(Stage::Device, "lm75", || {
        if bind_clients() == 0 {
            InitResult::NotPresent
        } else {
            InitResult::Ok
        }
    });
}

/// Probe every client named for a chip in [`CHIPS`] and register
/// the ones that bind as hwmon devices. Returns how many bound.
pub fn bind_clients() -> usize {
    let mut bound = 0usize;
    for chip in CHIPS {
        for client in narf_drivers_i2c::client::clients_of_kind(chip.name) {
            if client.is_bound() {
                continue;
            }
            match narf_scheduler::block_on_spin(probe(&client)) {
                Ok(dev) => {
                    client.mark_bound();
                    crate::registry::register(crate::registry::RegisteredSensor {
                        name: chip.name,
                        description: "LM75-family I2C temperature sensor",
                        bus_loc: "i2c",
                    });
                    crate::registry::register_device(narf_lib::sync::shared_arc(dev));
                    bound += 1;
                }
                Err(e) => {
                    let _ = writeln!(
                        Writer,
                        "  hwmon: {} @ 0x{:02x} on {} did not bind: {:?}",
                        chip.name,
                        client.addr(),
                        client.bus().name(),
                        e
                    );
                }
            }
        }
    }
    bound
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_lm75_register_map() -> TestResult {
        if REG_TEMP != 0x00
            || REG_CONF != 0x01
            || REG_HYST != 0x02
            || REG_MAX != 0x03
            || !addr_in_range(0x48)
            || !addr_in_range(0x4F)
            || addr_in_range(0x47)
            || addr_in_range(0x50)
        {
            return TestResult::Fail("lm75 register/address map differs from lm75.c");
        }
        match (
            chip_by_name("lm75"),
            chip_by_name("lm75b"),
            chip_by_name("tmp75"),
        ) {
            (Some(a), Some(b), Some(c))
                if a.resolution_bits == 9
                    && b.resolution_bits == 11
                    && c.resolution_bits == 12
                    && c.conf_resolution == Some(3 << 5) => {}
            _ => return TestResult::Fail("lm75 chip resolutions differ from lm75_probe"),
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/hwmon/lm75", smoke_lm75_register_map);

    fn smoke_lm75_temp_codec() -> TestResult {
        // 25.0 C at each resolution: left-justified register.
        if reg_to_mc(0x1900, 9) != 25_000
            || reg_to_mc(0x1900, 11) != 25_000
            || reg_to_mc(0x1900, 12) != 25_000
        {
            return TestResult::Fail("lm75 25C decode wrong");
        }
        // -10.5 C, 9-bit: -21 half-degrees << 7.
        if reg_to_mc((-21i16) << 7, 9) != -10_500 {
            return TestResult::Fail("lm75 negative decode wrong");
        }
        // 0.0625 C LSB at 12-bit: reg 0x0010 -> 62 mC (Linux truncates).
        if reg_to_mc(0x0010, 12) != 62 {
            return TestResult::Fail("lm75 12-bit LSB decode wrong");
        }
        // Limit encode round-trips and clamps like lm75_write.
        if mc_to_reg(80_000, 9) != 160 << 7
            || reg_to_mc(mc_to_reg(80_000, 11), 11) != 80_000
            || mc_to_reg(999_000, 9) != mc_to_reg(TEMP_MAX_MC, 9)
            || mc_to_reg(-999_000, 9) != mc_to_reg(TEMP_MIN_MC, 9)
        {
            return TestResult::Fail("lm75 limit encode/clamp wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/hwmon/lm75", smoke_lm75_temp_codec);
}

/// LM75-family alarm core: the fault queue only takes the hardware values
/// 1/2/4/6, hysteresis must sit below the high threshold, crossing high
/// asserts the alarm, falling to hysteresis clears it, and between the two
/// the previous state holds.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lm75AlarmInput {
    /// temp mc.
    pub temp_mc: i32,
    /// high mc.
    pub high_mc: i32,
    /// hyst mc.
    pub hyst_mc: i32,
    /// fault queue.
    pub fault_queue: u32,
}

/// Outcome of the alarm threshold decision core.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lm75AlarmDecision {
    /// AlarmAssert.
    AlarmAssert,
    /// AlarmClear.
    AlarmClear,
    /// HoldState.
    HoldState,
    /// RefuseThresholds.
    RefuseThresholds,
    /// RefuseFaultQueue.
    RefuseFaultQueue,
}

/// Decide the lm75 alarm outcome. Rules are ordered: the first matching
/// guard wins, so refusal and deferral states take precedence over the
/// admitting outcome.
#[allow(dead_code)]
pub fn decide_lm75_alarm(input: Lm75AlarmInput) -> Lm75AlarmDecision {
    if !(input.fault_queue == 1
        || input.fault_queue == 2
        || input.fault_queue == 4
        || input.fault_queue == 6)
    {
        return Lm75AlarmDecision::RefuseFaultQueue;
    }
    if input.hyst_mc >= input.high_mc {
        return Lm75AlarmDecision::RefuseThresholds;
    }
    if input.temp_mc >= input.high_mc {
        return Lm75AlarmDecision::AlarmAssert;
    }
    if input.temp_mc <= input.hyst_mc {
        return Lm75AlarmDecision::AlarmClear;
    }
    Lm75AlarmDecision::HoldState
}

/// Stable numeric code for logging and fixture comparison.
#[allow(dead_code)]
pub fn lm75_alarm_decision_code(decision: Lm75AlarmDecision) -> u32 {
    match decision {
        Lm75AlarmDecision::AlarmAssert => 0,
        Lm75AlarmDecision::AlarmClear => 1,
        Lm75AlarmDecision::HoldState => 2,
        Lm75AlarmDecision::RefuseThresholds => 3,
        Lm75AlarmDecision::RefuseFaultQueue => 4,
    }
}

/// Whether the decision refuses the request outright.
#[allow(dead_code)]
pub fn lm75_alarm_is_refusal(decision: Lm75AlarmDecision) -> bool {
    matches!(
        decision,
        Lm75AlarmDecision::RefuseThresholds | Lm75AlarmDecision::RefuseFaultQueue
    )
}

#[cfg(feature = "kernel-test")]
mod lm75_alarm_wave3700_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_lm75_alarm_wave3700() -> TestResult {
        if decide_lm75_alarm(Lm75AlarmInput {
            temp_mc: 50000,
            high_mc: 80000,
            hyst_mc: 75000,
            fault_queue: 3,
        }) != Lm75AlarmDecision::RefuseFaultQueue
        {
            return TestResult::Fail("lm75-alarm decision wrong");
        }
        if decide_lm75_alarm(Lm75AlarmInput {
            temp_mc: 50000,
            high_mc: 75000,
            hyst_mc: 80000,
            fault_queue: 1,
        }) != Lm75AlarmDecision::RefuseThresholds
        {
            return TestResult::Fail("lm75-alarm decision wrong");
        }
        if decide_lm75_alarm(Lm75AlarmInput {
            temp_mc: 81000,
            high_mc: 80000,
            hyst_mc: 75000,
            fault_queue: 2,
        }) != Lm75AlarmDecision::AlarmAssert
        {
            return TestResult::Fail("lm75-alarm decision wrong");
        }
        if decide_lm75_alarm(Lm75AlarmInput {
            temp_mc: 74000,
            high_mc: 80000,
            hyst_mc: 75000,
            fault_queue: 2,
        }) != Lm75AlarmDecision::AlarmClear
        {
            return TestResult::Fail("lm75-alarm decision wrong");
        }
        if decide_lm75_alarm(Lm75AlarmInput {
            temp_mc: 77000,
            high_mc: 80000,
            hyst_mc: 75000,
            fault_queue: 4,
        }) != Lm75AlarmDecision::HoldState
        {
            return TestResult::Fail("lm75-alarm decision wrong");
        }
        if lm75_alarm_decision_code(Lm75AlarmDecision::AlarmAssert) != 0 {
            return TestResult::Fail("lm75-alarm decision code wrong");
        }
        if !lm75_alarm_is_refusal(Lm75AlarmDecision::RefuseThresholds) {
            return TestResult::Fail("lm75-alarm refusal class wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/hwmon/src", smoke_lm75_alarm_wave3700);
}
