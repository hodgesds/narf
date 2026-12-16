// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! USB CDC-NCM Ethernet driver — dual-build.
//!
//! * [`codec`] — the NCM wire codec (descriptor walk with the built-in
//!   acceptance rule, `GET_NTB_PARAMETERS` decode, NTB-16 build/parse,
//!   iMACAddress decode). Compiled in both builds: the built-in driver
//!   in `narf-drivers-usb` (`cdc_ncm`) takes its constants and
//!   station-address helpers from it.
//! * `module_probe` — the `.ko` (`feature = "module"`): a working
//!   driver that brings the function up and moves Ethernet frames in
//!   NTB-16 blocks using only the USB datapath KSYMTAB exports
//!   (`narf_usb_*`), publishing a net interface.
//!
//! In the built-in build [`register`] does nothing: the NCM binding
//! there is the USB stack's attach cascade, which needs no
//! registration call. The `ncm-module-only` facade feature makes that
//! cascade (and the class-registry entry) skip NCM functions so they
//! fall through to this module's match.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

use narf_driver_macros::narf_driver;

pub mod codec;

#[cfg(feature = "module")]
mod module_probe;

narf_driver! {
    name: "cdc_ncm",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-or-later",
        author: "narf",
        description: "USB CDC-NCM Ethernet",
        target_domain: "net",
        required_caps: "BusDevice:Write,NetIface:Write",
    },
    register: do_register,
    exit: module_probe::exit,
}

/// Built-in: the attach cascade in `narf-drivers-usb` binds NCM parts.
#[cfg(feature = "builtin")]
fn do_register() {}

/// Module: register the CDC-NCM class match against the datapath driver.
#[cfg(feature = "module")]
fn do_register() {
    module_probe::register();
}
