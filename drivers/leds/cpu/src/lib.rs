// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `cpu` LED triggers — loadable module only.
//!
//! Linux `drivers/leds/trigger/ledtrig-cpu.c`: one trigger per CPU,
//! `cpu0`, `cpu1`, …, lights its LED while that CPU is running work
//! and darkens it while the CPU idles or is offline, and the `cpu`
//! trigger lights its LED in proportion to how many CPUs are busy
//! (all of them busy is full brightness).
//!
//! Linux switches the LED from the idle loop itself; here the trigger
//! samples each CPU's idle time (`narf_led_activity`) at most every
//! 50 ms and calls a CPU busy when it idled for less than half of the
//! sample. The LED engine runs every 100 ms, so the LED shows load at
//! that resolution rather than every idle entry. Triggers are
//! registered for the first 64 CPUs.

#![no_std]

use narf_driver_macros::narf_driver;

pub mod cpu;

#[cfg(feature = "module")]
mod module_probe;

narf_driver! {
    name: "ledtrig-cpu",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-or-later",
        author: "narf",
        description: "cpu LED triggers (loadable module only)",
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
