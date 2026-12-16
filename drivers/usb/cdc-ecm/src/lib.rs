// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! USB CDC Ethernet Control Model (ECM) driver — dual-build.
//!
//! * [`codec`] — the pure ECM wire subset (descriptor walk with the
//!   built-in acceptance rule, notification decode, iMACAddress
//!   decode, packet-filter encoding, frame-cap rules). Compiled in
//!   both builds; the built-in binding in `narf-drivers-usb`
//!   (`cdc_ecm`) re-exports its constants/decoder.
//! * `module_probe` — the `.ko` (`feature = "module"`): a working
//!   driver that brings an ECM function up and moves raw Ethernet
//!   frames using only the USB datapath KSYMTAB exports
//!   (`narf_usb_*`), publishing a netif. ECM carries one raw
//!   Ethernet frame per bulk transfer, no NTB framing (ECM 1.2).
//!
//! In the built-in build [`register`] does nothing: the ECM binding
//! there is the USB stack's attach cascade, which needs no
//! registration call. The facade's `ecm-module-only` feature makes
//! the cascade skip ECM so a device falls through to this module.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

use narf_driver_macros::narf_driver;

pub mod codec;

#[cfg(feature = "module")]
mod module_probe;

narf_driver! {
    name: "cdc_ecm",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-or-later",
        author: "narf",
        description: "USB CDC-ECM ethernet",
        target_domain: "net",
        required_caps: "BusDevice:Write,NetIface:Write",
    },
    register: do_register,
    exit: do_exit,
}

/// Built-in: the attach cascade in `narf-drivers-usb` binds ECM.
#[cfg(feature = "builtin")]
fn do_register() {}

/// Module: register the CDC-Comm/ECM match against the datapath.
#[cfg(feature = "module")]
fn do_register() {
    module_probe::register();
}

/// Module unload: retire each bound function before the kernel's
/// bus-teardown sweep retires the device contexts.
#[cfg(feature = "module")]
fn do_exit() {
    module_probe::exit();
}
