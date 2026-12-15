// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! `ledtrig-narf` — NARF's own LED blink patterns, loadable module
//! only.
//!
//! Five triggers with no Linux counterpart, each a pure function of
//! the time since the trigger was installed (or an attribute was last
//! written) and the LED's attributes:
//!
//! - `breathe` — a slow, smooth "sleeping laptop" pulse. A smoothstep
//!   curve with a gamma-like square so the LED lingers near dark the
//!   way the eye expects. Attribute `period` (ms, default 4000).
//! - `candle` — an irregular flame flicker with the odd gust that dips
//!   it hard. Deterministic per LED, so two LEDs flicker differently.
//!   Attribute `depth` (percent of brightness a flicker can take away,
//!   default 35).
//! - `morse` — spells `message` in International Morse code and
//!   repeats it after a word gap. Attributes `message` (letters,
//!   digits, spaces and `.,?/=-`; default `SOS`) and `unit` (the dot
//!   length in ms, default 200).
//! - `pomodoro` — a focus timer on a LED: full at the start, dimming
//!   steadily to a tenth as the session runs out, then a double blink
//!   every two seconds until restarted (rewrite `minutes`, or reinstall
//!   the trigger). Attribute `minutes` (1 to 240, default 25).
//! - `lighthouse` — a dim glow with a soft bright sweep once a period,
//!   like a lighthouse beam passing. Attribute `period` (ms, default
//!   5000).
//!
//! The LED class's engine runs every 100 ms, which bounds how fine
//! these can be: `morse` refuses a `unit` below 100 ms for that
//! reason.

#![no_std]

use narf_driver_macros::narf_driver;

pub mod patterns;

#[cfg(feature = "module")]
mod module_probe;

narf_driver! {
    name: "ledtrig-narf",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-or-later",
        author: "narf",
        description: "NARF blink-pattern LED triggers (loadable module only)",
        target_domain: "input",
        required_caps: "PlatformDriver:Write",
    },
    register: do_register,
    exit: module_probe::exit,
}

#[cfg(feature = "builtin")]
fn do_register() {
    // No builtin duplicate by design: the triggers exist only as a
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
