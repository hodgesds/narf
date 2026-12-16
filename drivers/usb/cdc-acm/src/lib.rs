// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! USB CDC Abstract Control Model (ACM) serial driver —
//! dual-build.
//!
//! * [`codec`] — the pure wire subset (descriptor walk with
//!   the built-in acceptance rule incl. the RNDIS-protocol
//!   guard, line coding, capabilities, notification decode).
//!   Compiled in both builds; the built-in binding in
//!   `narf-drivers-usb` (`cdc_acm`) re-exports its types and
//!   constants.
//! * `module_probe` — the `.ko` (`feature = "module"`): a
//!   working driver over the USB datapath KSYMTAB exports,
//!   publishing `/dev/ttyACM<N>` through
//!   `narf_usb_serial_register` family 4 (the ttyACM sink
//!   added with this crate; termios actuation runs kernel-
//!   side through the bridge transport seam, the byte
//!   datapath is the module's). SerialState notifications
//!   are drained and counted; folding them into the node's
//!   modem state has no export yet and is a stated remainder.
//!
//! The facade's `acm-module-only` feature makes the attach
//! cascade skip ACM so functions fall through to this module.
//! References: USB CDC PSTN 1.2; Linux equivalent
//! `drivers/usb/class/cdc-acm.c`.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

use narf_driver_macros::narf_driver;

pub mod codec;

#[cfg(feature = "module")]
mod module_probe;

narf_driver! {
    name: "cdc_acm",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-or-later",
        author: "narf",
        description: "USB CDC-ACM serial",
        target_domain: "input",
        required_caps: "BusDevice:Write",
    },
    register: do_register,
    exit: do_exit,
}

/// Built-in: the attach cascade in `narf-drivers-usb` binds it.
#[cfg(feature = "builtin")]
fn do_register() {}

/// Module: register the Comm/ACM match against the datapath.
#[cfg(feature = "module")]
fn do_register() {
    module_probe::register();
}

/// Module unload: retire each bound function first.
#[cfg(feature = "module")]
fn do_exit() {
    module_probe::exit();
}
