// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! System76 ACPI keyboard-backlight LED — dual-build (built-in or
//! loadable `.ko`).
//!
//! The keyboard-backlight half of Linux `system76_acpi.c`: the
//! `system76_acpi::kbd_backlight` LED on the `17761776` device, driven
//! through `GKBB`/`SKBB` (firmware with `GKBK`) or `GKBL`/`SKBL`, and
//! the firmware's 0x80-0x84 keyboard hotkey notifies.
//!
//! * [`defs`] — HID, method names, LED name, level and colour tables
//!   (both builds). The built-in `system76_acpi.rs` in
//!   `narf-drivers-platform` re-exports [`defs::SYSTEM76_ACPI_HID`].
//! * [`kbd`] — the pure probe-setup and hotkey state machine (both
//!   builds).
//! * [`quad`] — the Integer-only AML quad codec, shared by path with
//!   `drivers/platform/thinkpad_led` (one copy in the tree).
//! * `module_probe` — the `.ko` (`feature = "module"`): registers the
//!   ACPI driver, evaluates the methods through
//!   `narf_aml_evaluate_method`, publishes the LED through
//!   `narf_led_register` and handles the hotkeys through
//!   `narf_acpi_register_notify_handler`.
//!
//! In the built-in build [`register`] does nothing: the built-in
//! System76 driver keeps the battery thresholds and registers no
//! keyboard LED, so the keyboard backlight is a module-only feature
//! and the built-in behaviour is unchanged.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

use narf_driver_macros::narf_driver;

pub mod defs;
pub mod kbd;
#[path = "../../thinkpad_led/src/quad.rs"]
pub mod quad;

#[cfg(feature = "module")]
mod module_probe;

narf_driver! {
    name: "system76-kbd",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-only",
        author: "narf",
        description: "System76 ACPI keyboard-backlight LED",
        target_domain: "input",
        required_caps: "PlatformDriver:Write",
    },
    register: do_register => i32,
    exit: module_probe::exit,
}

/// Built-in: nothing to register (see the crate docs).
#[cfg(feature = "builtin")]
fn do_register() -> i32 {
    0
}

/// Module: register the ACPI driver; a failure fails the load.
#[cfg(feature = "module")]
fn do_register() -> i32 {
    module_probe::register()
}

#[cfg(test)]
mod tests;
