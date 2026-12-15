// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `transient` LED trigger — loadable module only.
//!
//! Linux `drivers/leds/trigger/ledtrig-transient.c`
//! (`Documentation/leds/ledtrig-transient.rst`): a one-shot state
//! change that reverts by itself, for outputs that must not be left
//! on (a vibrator, a buzzer, a camera flash LED). Installing the
//! trigger publishes three attributes on the LED:
//!
//! - `state` — `1` drives the LED full during the pulse and off after
//!   it, `0` the reverse (Linux's `restore_state` is the opposite of
//!   `state`).
//! - `duration` — the pulse length in milliseconds.
//! - `activate` — writing `1` starts the pulse.
//!
//! Every attribute write restarts the timing, so `echo 1 > activate`
//! fires a fresh pulse each time. Differences from Linux, both from
//! the engine computing levels rather than owning a timer: the LED is
//! dark until the first activation (Linux leaves it untouched), and
//! `activate` reads back the last value written rather than dropping
//! to `0` when the pulse ends.

#![no_std]

use narf_driver_macros::narf_driver;

pub mod transient;

#[cfg(feature = "module")]
mod module_probe;

narf_driver! {
    name: "ledtrig-transient",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-or-later",
        author: "narf",
        description: "transient LED trigger (loadable module only)",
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
