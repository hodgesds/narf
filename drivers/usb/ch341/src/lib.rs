// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! WCH CH340/CH341 USB-serial driver — dual-build.
//!
//! * [`codec`] — the CH341 wire codec (USB ids, request codes, baud divisor,
//!   LCR and modem-control encoding). Compiled in both builds: the built-in
//!   driver in `narf-drivers-usb` (`serial::ch341`) re-exports it.
//! * `module_probe` — the `.ko` (`feature = "module"`): a working driver that
//!   brings the chip up and moves serial data using only the USB datapath
//!   KSYMTAB exports (`narf_usb_*`), publishing `/dev/ttyUSB<N>`.
//!
//! In the built-in build [`register`] does nothing: the CH341 binding there
//! is the USB stack's serial cascade, which needs no registration call.
//!
//! `codec` and `module_probe` are derived from Linux
//! `drivers/usb/serial/ch341.c` and carry its GPL-2.0-only notice.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

use narf_driver_macros::narf_driver;

pub mod codec;

#[cfg(feature = "module")]
mod module_probe;

narf_driver! {
    name: "ch341",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-only",
        author: "narf",
        description: "WCH CH340/CH341 USB-serial",
        // `usb` is not a registered domain (`modules/src/domain.rs`); like
        // ftdi_sio, this serial driver loads into the input domain.
        target_domain: "input",
        required_caps: "BusDevice:Write",
    },
    register: do_register,
}

/// Built-in: the serial cascade in `narf-drivers-usb` binds CH341 parts.
#[cfg(feature = "builtin")]
fn do_register() {}

/// Module: register the CH341 matches against the datapath driver.
#[cfg(feature = "module")]
fn do_register() {
    module_probe::register();
}
