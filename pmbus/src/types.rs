// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Daniel Hodges
// Related Linux source (v7.4-rc5): drivers/hwmon/pmbus/pmbus.h.
//   https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/hwmon/pmbus/pmbus.h

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PmBusError {
    NotPresent,
    Timeout,
    Nack,
    CrcError,
    InvalidArgs,
    Denied,
    HardwareError,
}

#[derive(Copy, Clone, Debug)]
pub struct PowerReading {
    pub voltage_mv: u32,
    pub current_ma: u32,
    pub power_mw: u32,
    pub temp_mc: i32, // millicelsius
}
