// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.4-rc5): drivers/usb/serial/cp210x.c.

//! Silicon Labs CP210x USB-serial driver — dual-build.
//!
//! * [`codec`] — the CP210x wire codec (request codes, baud / line /
//!   modem-control encoding, the VID/PID table). Compiled in both builds:
//!   the built-in driver in `narf-drivers-usb` (`serial::cp210x`)
//!   re-exports it.
//! * `module_probe` — the `.ko` (`feature = "module"`): a working driver that
//!   brings the chip up and moves serial data using only the USB datapath
//!   KSYMTAB exports (`narf_usb_*`), publishing `/dev/ttyUSB<N>`.
//!
//! In the built-in build [`register`] does nothing: the CP210x binding there
//! is the USB stack's serial cascade, which needs no registration call.
//!
//! `codec` and `module_probe` are derived from Linux
//! `drivers/usb/serial/cp210x.c` and carry its GPL-2.0-only terms, so the
//! module declares `GPL-2.0-only`.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

use narf_driver_macros::narf_driver;

pub mod codec;

#[cfg(feature = "module")]
mod module_probe;

narf_driver! {
    name: "cp210x",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-only",
        author: "narf",
        description: "Silicon Labs CP210x USB-serial",
        target_domain: "input",
        required_caps: "BusDevice:Write",
    },
    register: do_register,
    exit: do_exit,
}

/// Built-in: the serial cascade in `narf-drivers-usb` binds CP210x parts.
#[cfg(feature = "builtin")]
fn do_register() {}

/// Module: register the CP210x matches against the datapath driver.
#[cfg(feature = "module")]
fn do_register() {
    module_probe::register();
}

/// Module unload: disable each bound UART before the kernel's bus-teardown
/// sweep retires the device contexts.
#[cfg(feature = "module")]
fn do_exit() {
    module_probe::exit();
}
