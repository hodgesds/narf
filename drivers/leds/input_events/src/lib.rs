// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `input-events` LED trigger — loadable module only.
//!
//! Linux `drivers/leds/trigger/ledtrig-input-events.c`: the LED lights
//! on any key press or pointer movement and goes dark again once input
//! has been quiet for `led_off_delay_ms` (5 s by default). Laptops use
//! it to light a keyboard backlight only while someone is typing.
//!
//! Linux sets the delay with a module parameter that covers every LED;
//! here it is a per-LED trigger attribute, `led_off_delay_ms`, with the
//! same default. The input counter comes from `narf_led_activity`, and
//! the LED engine runs every 100 ms, so the LED lights within 100 ms of
//! the first event.

#![no_std]

use narf_driver_macros::narf_driver;

pub mod input_events;

#[cfg(feature = "module")]
mod module_probe;

narf_driver! {
    name: "ledtrig-input-events",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-or-later",
        author: "narf",
        description: "input-events LED trigger (loadable module only)",
        target_domain: "input",
        required_caps: "PlatformDriver:Write",
    },
    register: do_register,
    exit: module_probe::exit,
}

#[cfg(feature = "builtin")]
fn do_register() {
    // No builtin duplicate by design: the trigger exists only as a
    // loadable module.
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
