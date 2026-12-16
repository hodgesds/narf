// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! ASIX AX88179 USB 3.0 gigabit ethernet driver — dual-build.
//!
//! * [`codec`] — the pure wire subset (vendor-control packing,
//!   reset program, descriptor walk, TX header, RX aggregation
//!   walk, link-status decode). Compiled in both builds; the
//!   built-in binding in `narf-drivers-usb` (`ax88179`)
//!   re-exports its constants/tables.
//! * `module_probe` — the `.ko` (`feature = "module"`): a
//!   working driver over the USB datapath KSYMTAB exports
//!   (`narf_usb_*`), publishing a netif. Slice-1 scope: the
//!   built-in reset program + autoneg restart + datapath;
//!   link-change medium/bulkin reprogramming, multicast
//!   filter programming and offload advertisement stay
//!   built-in-only (no module netif control hook exists).
//!
//! In the built-in build [`register`] does nothing: the
//! binding there is the USB stack's class registry. The
//! facade's `ax88179-module-only` feature stops that
//! registration so the part falls through to this module.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

use narf_driver_macros::narf_driver;

pub mod codec;

#[cfg(feature = "module")]
mod module_probe;

narf_driver! {
    name: "ax88179",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-or-later",
        author: "narf",
        description: "ASIX AX88179 USB ethernet",
        target_domain: "net",
        required_caps: "BusDevice:Write,NetIface:Write",
    },
    register: do_register,
    exit: do_exit,
}

/// Built-in: the class registry in `narf-drivers-usb` binds it.
#[cfg(feature = "builtin")]
fn do_register() {}

/// Module: register the 0b95:1790 match against the datapath.
#[cfg(feature = "module")]
fn do_register() {
    module_probe::register();
}

/// Module unload: retire each bound function before the
/// kernel's bus-teardown sweep retires the device contexts.
#[cfg(feature = "module")]
fn do_exit() {
    module_probe::exit();
}
