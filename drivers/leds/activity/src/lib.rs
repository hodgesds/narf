// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `activity` LED trigger — loadable module only.
//!
//! Linux `drivers/leds/trigger/ledtrig-activity.c`: the LED shows how
//! busy the machine is. When the CPUs are mostly idle it gives a short
//! flash about once a second; as load rises toward one CPU's worth the
//! flashes come faster, and past that the LED spends more and more of
//! each cycle on until it is lit solid at full load. The `invert`
//! attribute flips it (dark flashes on a lit LED).
//!
//! Usage comes from the CPUs' idle time (`narf_led_activity`), sampled
//! at most every 50 ms across the online CPUs. Differences from Linux,
//! both from the LED engine running every 100 ms rather than the
//! trigger owning a timer: a flash lasts one 100 ms tick (Linux: 10 ms),
//! and above one CPU's worth of load the LED's level follows the duty
//! cycle (Linux blinks at 10 Hz with that duty), so a dimmable LED
//! glows brighter as load rises and an on/off LED lights past 50 %.
//! Linux also lights the LED solid on panic; NARF has no panic
//! notifier for modules yet, so this trigger does not.

#![no_std]

use narf_driver_macros::narf_driver;

pub mod activity;

#[cfg(feature = "module")]
mod module_probe;

narf_driver! {
    name: "ledtrig-activity",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-or-later",
        author: "narf",
        description: "activity LED trigger (loadable module only)",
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
