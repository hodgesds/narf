// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `pattern` LED trigger — loadable module only.
//!
//! Linux `drivers/leds/trigger/ledtrig-pattern.c` in software mode.
//! Installing the trigger on a LED publishes two attributes there:
//!
//! - `pattern` — `brightness duration` pairs, e.g.
//!   `0 1000 255 1000` breathes up and down over two seconds. Between
//!   two steps with different brightness the level moves linearly over
//!   the first step's duration; a step shorter than 50 ms (Linux's
//!   `UPDATE_INTERVAL`) is a hard jump, and a zero-duration step only
//!   sets the gradient's target. At most 1024 characters.
//! - `repeat` — how many times to play the pattern (`-1`, the default,
//!   forever). When the count runs out the LED holds the level the
//!   last cycle ended on.
//!
//! Writing either attribute restarts the pattern. The LED class's
//! engine runs every 100 ms, so durations below that alias to the
//! engine tick. Linux's `hw_pattern` (hardware offload) is not
//! offered: no NARF LED driver exposes a pattern engine yet.

#![no_std]

use narf_driver_macros::narf_driver;

pub mod pattern;

#[cfg(feature = "module")]
mod module_probe;

narf_driver! {
    name: "ledtrig-pattern",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-or-later",
        author: "narf",
        description: "pattern LED trigger (loadable module only)",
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
