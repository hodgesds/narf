// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `leds-pwm` — PWM LEDs, loadable module only.
//!
//! Linux `drivers/leds/leds-pwm.c`: one dimmable LED per child of a
//! `pwm-leds` Devicetree node, its brightness set as the duty cycle of
//! the PWM channel the child's `pwms` names (`duty = period * level /
//! max`, inverted for `active-low`). The kernel decodes the node into
//! its firmware LED table (`narf_drivers_leds::fw_leds`); this driver
//! lists that table, claims each LED, registers it with the LED class,
//! and programs the channel it claimed. The channel stays enabled, as
//! `led_pwm_set` keeps it.
//!
//! Differences from Linux: `default-state = "keep"` leaves the channel
//! alone but reports brightness 0 until set (there is no channel read
//! export); only Devicetree `pwm-leds` nodes are described.

#![no_std]

use narf_driver_macros::narf_driver;

pub mod desc;
pub mod pwm;

#[cfg(feature = "module")]
mod module_probe;

narf_driver! {
    name: "leds-pwm",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-or-later",
        author: "narf",
        description: "PWM LED driver (loadable module only)",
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
