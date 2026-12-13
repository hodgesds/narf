// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! Prolific PL2303 USB-serial driver — dual-build.
//!
//! * [`codec`] — the PL2303 wire codec (request codes, line-coding and baud
//!   encoding, the VID/PID table). Compiled in both builds: the built-in
//!   driver in `narf-drivers-usb` (`serial::pl2303`) re-exports it.
//! * `module_probe` — the `.ko` (`feature = "module"`): a working driver that
//!   brings the chip up and moves serial data using only the USB datapath
//!   KSYMTAB exports (`narf_usb_*`), publishing `/dev/ttyUSB<N>`.
//!
//! In the built-in build [`register`] does nothing: the PL2303 binding there
//! is the USB stack's serial cascade, which needs no registration call.
//!
//! `codec` and `module_probe` are derived from Linux
//! `drivers/usb/serial/pl2303.c` and carry its GPL-2.0-only terms (see their
//! headers); the crate as a whole is therefore GPL-2.0-only.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

use narf_driver_macros::narf_driver;

pub mod codec;

#[cfg(feature = "module")]
mod module_probe;

narf_driver! {
    name: "pl2303",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-only",
        author: "narf",
        description: "Prolific PL2303 USB-serial",
        target_domain: "input",
        required_caps: "BusDevice:Write",
    },
    register: do_register,
    exit: module_probe::exit,
}

/// Built-in: the serial cascade in `narf-drivers-usb` binds PL2303 parts.
#[cfg(feature = "builtin")]
fn do_register() {}

/// Module: register the PL2303 matches against the datapath driver.
#[cfg(feature = "module")]
fn do_register() {
    module_probe::register();
}
