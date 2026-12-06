// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Goodix Touchscreen driver.
//!
//! Provides support for the Goodix I2C touchscreens often found in
//! budget laptops and tablets.
//!
//! References: `linux/drivers/input/touchscreen/goodix.c`

extern crate alloc;

const GOODIX_REG_COMMAND: u16 = 0x8040;
const GOODIX_CMD_SOFT_RESET: u8 = 0x01;

/// ACPI `_HID`s Linux's Goodix touchscreen driver binds
/// (`drivers/input/touchscreen/goodix.c:1533-1538`,
/// `goodix_acpi_match`, torvalds/linux v7.4-rc5): GDIX1001,
/// GDIX1002, GDIX1003 and GDX9110. These are direct-I2C
/// touchscreens, not HID-over-I2C devices — the i2c-hid bind
/// layer must route them here (issue #2813), never to the PTP
/// touchpad path.
pub const GOODIX_TOUCHSCREEN_ACPI_IDS: &[&str] = &["GDIX1001", "GDIX1002", "GDIX1003", "GDX9110"];

/// Whether an ACPI `_HID` belongs to the Goodix touchscreen
/// driver rather than to i2c-hid.
pub fn is_goodix_touchscreen(acpi_hid: &str) -> bool {
    GOODIX_TOUCHSCREEN_ACPI_IDS.contains(&acpi_hid)
}

#[derive(Debug)]
pub struct GoodixTouch {
    pub i2c_addr: u16,
}

impl GoodixTouch {
    pub fn new(i2c_addr: u16) -> Self {
        let touch = Self { i2c_addr };
        touch.init();
        touch
    }

    fn i2c_write(&self, _reg: u16, _val: u8) {
        // Stub for I2C write over bus
    }

    fn init(&self) {
        // Soft reset
        self.i2c_write(GOODIX_REG_COMMAND, GOODIX_CMD_SOFT_RESET);
    }
}

// Note: I2C HID or direct I2C registration logic goes here.
// Currently acts as a placeholder module in the input subsys.
pub fn register_initcalls() {
    // We would use an I2C device registry here matching the ACPI ID "GDIX1001"
}
