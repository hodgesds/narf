// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Samsung ACPI hotkey input leaf — dual-build (built-in or
//! loadable `.ko`). Tracker #3944, input/platform lane E.
//!
//! Reports the Samsung platform device's hotkey notifies
//! (`SAM0002` / `SECL0001` / `SECL0015`, values 0xA8..0xAF) as
//! evdev key press+release pairs — the input surface Linux's
//! `drivers/platform/x86/samsung-laptop.c` sparse keymap exposes.
//! The SABI surface stays in the facade
//! (`drivers/platform/src/samsung_laptop.rs`), which delegates
//! its hotkey half here; SABI is encode-only there, so the hotkey
//! notify path is the whole datapath to convert.
//!
//! The builtin backend (`builtin.rs`) reports into `narf-input`
//! directly; the module backend (`module_probe.rs`) registers
//! through `narf_register_acpi_driver` and reports through the
//! input-report KABI (`narf_input_*`, `modules/src/kabi_input.rs`),
//! presenting the kernel-minted generation on every report so a
//! stale load cannot report into a sink it no longer owns. Both
//! share the definitions (`defs.rs`) and the notify logic
//! (`driver.rs`) behind the `Backend` trait — the acpi_input
//! pattern — so the builds cannot drift in behavior, only in how
//! they reach the input core.
//!
//! Lazy throughout: nothing registers or allocates until a
//! matching ACPI device is probed (the module build never
//! allocates). The `[drivers.platform]` config `"m"` row
//! sequences after draft #3965 (see `Cargo.toml`); the facade's
//! `samsung-hotkey-module-only` feature already suppresses the
//! builtin subscription for it.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

#[cfg(feature = "builtin")]
extern crate alloc;

use narf_driver_macros::narf_driver;

pub mod defs;
pub mod driver;

#[cfg(feature = "builtin")]
pub mod builtin;

#[cfg(feature = "module")]
mod module_probe;

narf_driver! {
    name: "samsung-hotkey",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-or-later",
        author: "narf",
        description: "Samsung ACPI hotkeys as input events",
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
