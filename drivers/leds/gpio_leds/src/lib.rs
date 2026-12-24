// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `leds-gpio` — GPIO LEDs, loadable module only.
//!
//! Linux `drivers/leds/leds-gpio.c`: one LED per child of a `gpio-leds`
//! Devicetree node, lit by driving its GPIO line (low for an
//! active-low LED). The kernel decodes the node into its firmware LED
//! table (`narf_drivers_leds::fw_leds`); this driver lists that table,
//! claims each LED, registers it with the LED class, and drives the
//! line it claimed. `default-state` `on`/`off` sets the line before
//! the LED registers, as `create_gpio_led` does.
//!
//! Differences from Linux: `default-state = "keep"` leaves the line
//! alone but reports brightness 0 until set (there is no line read
//! export); `retain-state-suspended`, `retain-state-shutdown` and
//! `panic-indicator` are not honoured; only Devicetree `gpio-leds`
//! nodes are described (ACPI `_DSD` and board platform data are not).

#![no_std]

use narf_driver_macros::narf_driver;

pub mod desc;
pub mod gpio;

#[cfg(feature = "module")]
mod module_probe;

narf_driver! {
    name: "leds-gpio",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-or-later",
        author: "narf",
        description: "GPIO LED driver (loadable module only)",
        target_domain: "input",
        required_caps: "PlatformDriver:Write",
    },
    register: do_register,
    exit: module_probe::exit,
}

#[cfg(feature = "builtin")]
fn do_register() {
    // No builtin duplicate by design: the driver exists only as a
    // loadable module (the kernel keeps the firmware table it reads).
}

#[cfg(feature = "module")]
fn do_register() {
    module_probe::register();
}

/// Force-link anchor for the kernel-test image: referencing this keeps
/// the crate's smokes in the link.
#[cfg(any(test, feature = "kernel-test"))]
pub fn smoke_anchor() -> usize {
    tests::COUNT
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests;
