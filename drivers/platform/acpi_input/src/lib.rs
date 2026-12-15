// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! ACPI lid + power/sleep button input leaf — dual-build (built-in
//! or loadable `.ko`). Tracker #3944, input/platform lane.
//!
//! Reports the control-method lid switch (`PNP0C0D`, ACPI 6.5
//! §9.4.1) as `SW_LID` and the control-method power/sleep buttons
//! (`PNP0C0C`/`PNP0C0E`, §9.5) as `KEY_POWER`/`KEY_SLEEP`
//! press+release pairs — the input surface Linux's
//! `drivers/acpi/button.c` exposes, which NARF's builtin
//! `lid.rs`/`buttons.rs` previously fed only to the power service.
//! Those drivers keep owning the power-service subscribers and the
//! s2idle wake latch; this leaf adds the input reporting, in both
//! builds, from one shared state machine.
//!
//! The builtin backend (`builtin.rs`) calls AML and `narf-input`
//! directly; the module backend (`module_probe.rs`) registers
//! through `narf_register_acpi_driver`, evaluates `_LID` through
//! the AML quad stream, and reports through the input-report KABI
//! (`narf_input_*`, `modules/src/kabi_input.rs`), presenting the
//! kernel-minted generation on every report so a stale load cannot
//! report into a sink it no longer owns. Both share the definitions
//! (`defs.rs`) and the notify logic (`driver.rs`) behind the
//! `Backend` trait — the thinkpad_led pattern — so the builds
//! cannot drift in behavior, only in how they reach the hardware.
//!
//! Lazy throughout: nothing registers or allocates until a matching
//! ACPI device is probed (the module build never allocates).
//! Fixed-hardware PWRBTN/SLPBTN bits and the `[drivers.platform]`
//! config `"m"` row are the filed remainder (see `Cargo.toml`).

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

#[cfg(feature = "builtin")]
extern crate alloc;

use narf_driver_macros::narf_driver;

pub mod defs;
pub mod driver;
#[path = "../../thinkpad_led/src/quad.rs"]
pub mod quad;

#[cfg(feature = "builtin")]
pub mod builtin;

#[cfg(feature = "module")]
mod module_probe;

narf_driver! {
    name: "acpi-input",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-or-later",
        author: "narf",
        description: "ACPI lid switch + power/sleep buttons as input events",
        target_domain: "input",
        required_caps: "PlatformDriver:Write",
    },
    register: do_register,
    exit: module_probe::exit,
}

#[cfg(feature = "builtin")]
fn do_register() {
    builtin::register();
}

#[cfg(feature = "module")]
fn do_register() {
    module_probe::register();
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests;
