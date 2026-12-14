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
//! Linux's clamping, config bits — so the I2C-client bind slice
//! that follows only does SMBus word transfers and publishes
//! `temp1_input`/`temp1_max`/`temp1_max_hyst` through the sysfs
//! bridge. Nothing here touches a bus yet.
//!
//! Registers (Linux `lm75.c`): TEMP 0x00, CONF 0x01, HYST 0x02,
//! MAX (Tos) 0x03; 16-bit big-endian on the wire, temperature
//! left-justified at the chip's resolution (9-12 bits).
//! Normal I2C addresses 0x48-0x4f.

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
