// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `backlight` LED trigger — loadable module only.
//!
//! Linux `drivers/leds/trigger/ledtrig-backlight.c`: the LED follows
//! the display backlight, lit while the panel is on and dark while it
//! is blanked; `inverted` flips that. A keyboard backlight or a power
//! LED can use it to go dark with the screen.
//!
//! Linux listens for framebuffer blank events; here the trigger reads
//! whether the panel backlight is lit (`narf_led_activity`) on every
//! 100 ms engine tick. With no panel the display counts as on, as in
//! Linux before the first blank event.

#![no_std]

use narf_driver_macros::narf_driver;

pub mod backlight;

#[cfg(feature = "module")]
mod module_probe;

narf_driver! {
    name: "ledtrig-backlight",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-or-later",
        author: "narf",
        description: "backlight LED trigger (loadable module only)",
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
