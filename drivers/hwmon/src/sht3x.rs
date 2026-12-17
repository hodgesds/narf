// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/hwmon/sht3x.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/hwmon/sht3x.c
//   Original authors: Guenter Roeck
// Modified for NARF. Attribution updated 2026-12-17.

//! Sensirion SHT3x I2C temperature + humidity sensor (#4113 slice 2).
//!
//! The humidity channel landed first (#4189); this is the first part
//! that publishes it. A client instantiated under a chip name from
//! [`CHIPS`] — firmware description or sysfs `new_device`, as in
//! Linux — is probed with a single-shot measurement and published
//! as `temp1_input` (millidegrees C) + `humidity1_input`
//! (milli-percent RH). No address scanning: 0x44/0x45 collides with
//! other parts, and Linux only detects where a board opts in.
//!
//! Wire protocol (SHT3x datasheet, Linux `sht3x.c`): 16-bit
//! commands, measurement reply is temp MSB/LSB/CRC then humidity
//! MSB/LSB/CRC, CRC-8 polynomial 0x31 init 0xFF over each word.
//! Every read is CRC-checked; a bad CRC is a failed read, never a
//! fabricated value. Single-shot high-repeatability with clock
//! stretching (0x2C06) is the measurement Linux issues per read.

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write as _;

use narf_console::Writer;
use narf_drivers_i2c::client::I2cClient;
use narf_drivers_i2c::smbus::I2cFunc;
use narf_drivers_i2c::{I2cBus, I2cError, I2cOp};

/// Normal I2C addresses (ADDR pin low/high).
pub const ADDR_LOW: u8 = 0x44;
pub const ADDR_HIGH: u8 = 0x45;

/// Single-shot, high repeatability, clock stretching enabled.
pub const CMD_MEASURE: u16 = 0x2C06;
/// Read status register.
pub const CMD_READ_STATUS: u16 = 0xF32D;
/// Clear status register.
pub const CMD_CLEAR_STATUS: u16 = 0x3041;
/// Soft reset.
pub const CMD_SOFT_RESET: u16 = 0x30A2;
/// Heater enable / disable.
pub const CMD_HEATER_ON: u16 = 0x306D;
pub const CMD_HEATER_OFF: u16 = 0x3066;

/// Chip names Linux `sht3x.c` binds (`sht3x_id`).
pub const CHIPS: &[&str] = &["sht3x", "sht30", "sht31", "sht35"];

/// CRC-8, polynomial 0x31, init 0xFF (datasheet §4.12; Linux
/// `sht3x_crc8`).
pub fn crc8(data: &[u8]) -> u8 {
    let mut crc: u8 = 0xFF;
    for &byte in data {
        crc ^= byte;
        for _ in 0..8 {
            crc = if crc & 0x80 != 0 {
                (crc << 1) ^ 0x31
            } else {
                crc << 1
            };
        }
    }
    crc
}

/// Raw temperature word to millidegrees C:
/// `-45 + 175 * raw / 65535`, rounded closest (Linux `sht3x_read`).
pub fn temp_mc(raw: u16) -> i32 {
    ((175_000i64 * i64::from(raw) + 32_767) / 65_535) as i32 - 45_000
}

/// Raw humidity word to milli-percent RH: `100 * raw / 65535`,
/// rounded closest, clamped to 0..=100000.
pub fn humidity_millipercent(raw: u16) -> i32 {
    let v = (100_000i64 * i64::from(raw) + 32_767) / 65_535;
    v.clamp(0, 100_000) as i32
}

/// One decoded measurement.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Measurement {
    pub temp_mc: i32,
    pub humidity_millipercent: i32,
}

/// Decode the 6-byte measurement reply, checking both CRCs.
/// `None` on a short buffer or either CRC mismatch.
pub fn decode_measurement(buf: &[u8]) -> Option<Measurement> {
    if buf.len() < 6 {
        return None;
    }
    if crc8(&buf[0..2]) != buf[2] || crc8(&buf[3..5]) != buf[5] {
        return None;
    }
    Some(Measurement {
        temp_mc: temp_mc(u16::from_be_bytes([buf[0], buf[1]])),
        humidity_millipercent: humidity_millipercent(u16::from_be_bytes([buf[3], buf[4]])),
    })
}

/// Why [`probe`] did not bind a client.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ProbeError {
    /// Unknown chip name, or an adapter without raw I2C.
    NoDevice,
    /// A transfer failed, or the reply CRC did not check.
    Bus(I2cError),
}

impl From<I2cError> for ProbeError {
    fn from(e: I2cError) -> Self {
        ProbeError::Bus(e)
    }
}

/// One bound SHT3x sensor.
#[derive(Debug)]
pub struct Sht3x {
    bus: Arc<dyn I2cBus>,
    addr: u8,
    name: &'static str,
}

impl Sht3x {
    /// Issue a single-shot measurement and decode it. Clock
    /// stretching holds SCL until the conversion is ready, so one
    /// combined write+read transfer is the whole transaction.
    async fn measure(&self) -> Result<Measurement, I2cError> {
        let cmd = CMD_MEASURE.to_be_bytes();
        let mut buf = [0u8; 6];
        self.bus
            .transfer(self.addr, &mut [I2cOp::Write(&cmd), I2cOp::Read(&mut buf)])
            .await?;
        decode_measurement(&buf).ok_or(I2cError::Protocol)
    }

    fn measure_sync(&self) -> Option<Measurement> {
        narf_filesystem::wait_sync(self.measure()).ok()
    }
}

impl crate::HwmonDevice for Sht3x {
    fn name(&self) -> &str {
        self.name
    }

    fn read_temp(&self, label: &str) -> Option<i32> {
        if label != "temp1" {
            return None;
        }
        Some(self.measure_sync()?.temp_mc)
    }

    fn read_fan(&self, _label: &str) -> Option<u32> {
        None
    }

    fn read_voltage(&self, _label: &str) -> Option<i32> {
        None
    }

    fn read_humidity(&self, label: &str) -> Option<i32> {
        if label != "humidity1" {
            return None;
        }
        Some(self.measure_sync()?.humidity_millipercent)
    }

    fn set_fan(&self, _label: &str, _level: u8) -> bool {
        false
    }

    /// Linux sht3x publishes no `temp1_label`.
    fn temp_label_visible(&self, _label: &str) -> bool {
        false
    }

    fn list_labels(&self) -> Vec<&str> {
        vec!["temp1", "humidity1"]
    }
}

/// Probe one instantiated client: the chip is the client's kind
/// name; a measurement must answer with valid CRCs, so a named
/// client whose part does not answer (or is not an SHT3x) refuses.
pub async fn probe(client: &I2cClient) -> Result<Sht3x, ProbeError> {
    let name = CHIPS
        .iter()
        .find(|c| **c == client.kind())
        .ok_or(ProbeError::NoDevice)?;
    let bus = client.bus().clone();
    if !bus.functionality().contains(I2cFunc::I2C) {
        return Err(ProbeError::NoDevice);
    }
    let dev = Sht3x {
        bus,
        addr: client.addr(),
        name,
    };
    dev.measure().await?;
    Ok(dev)
}

/// Register the Stage::Device job that binds every SHT3x client
/// (the lm75 ordering: after adapter probes, before the Stage::Late
/// sysfs bridge snapshots the registry).
pub fn register_initcalls() {
    use narf_init::{InitResult, Stage};
    narf_init::register(Stage::Device, "sht3x", || {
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
        for client in narf_drivers_i2c::client::clients_of_kind(chip) {
            if client.is_bound() {
                continue;
            }
            match narf_scheduler::block_on_spin(probe(&client)) {
                Ok(dev) => {
                    client.mark_bound();
                    crate::registry::register(crate::registry::RegisteredSensor {
                        name: chip,
                        description: "Sensirion SHT3x I2C temperature/humidity sensor",
                        bus_loc: "i2c",
                    });
                    crate::registry::register_device(Arc::new(dev));
                    bound += 1;
                }
                Err(e) => {
                    let _ = writeln!(
                        Writer,
                        "  hwmon: {} @ 0x{:02x} on {} did not bind: {:?}",
                        chip,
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

    fn smoke_sht3x_codec() -> TestResult {
        // Datasheet CRC check value: CRC of 0xBEEF is 0x92.
        if crc8(&[0xBE, 0xEF]) != 0x92 {
            return TestResult::Fail("sht3x CRC-8 differs from datasheet");
        }
        // Raw 0x6666: temp -45+175*0.4 = 25.0 C; humidity 40 %RH.
        let mut buf = [0x66, 0x66, 0, 0x66, 0x66, 0];
        buf[2] = crc8(&buf[0..2]);
        buf[5] = crc8(&buf[3..5]);
        match decode_measurement(&buf) {
            Some(m) if m.temp_mc == 25_000 && m.humidity_millipercent == 40_000 => {}
            _ => return TestResult::Fail("sht3x 25C/40%RH decode wrong"),
        }
        // Endpoints and a corrupted CRC.
        if temp_mc(0) != -45_000
            || temp_mc(0xFFFF) != 130_000
            || humidity_millipercent(0) != 0
            || humidity_millipercent(0xFFFF) != 100_000
        {
            return TestResult::Fail("sht3x endpoint decode wrong");
        }
        buf[5] ^= 1;
        if decode_measurement(&buf).is_some() || decode_measurement(&buf[..5]).is_some() {
            return TestResult::Fail("sht3x bad-CRC/short reply accepted");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/hwmon/sht3x", smoke_sht3x_codec);
}
