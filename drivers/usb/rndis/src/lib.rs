// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! USB Remote NDIS (RNDIS) Ethernet driver — dual-build.
//!
//! * [`codec`] — the RNDIS wire codec (variant triples, descriptor
//!   walk with the built-in Union-authoritative acceptance rule,
//!   control-message encode/decode, PACKET_MSG build/parse). Compiled
//!   in both builds: the built-in driver in `narf-drivers-usb`
//!   (`rndis`) takes its constants and fixed-size encoders from it.
//! * `module_probe` — the `.ko` (`feature = "module"`): a working
//!   driver that runs the INITIALIZE → QUERY MAC → QUERY max-frame →
//!   SET packet-filter exchange over the CDC encapsulated-command
//!   channel and moves Ethernet frames in PACKET_MSGs using only the
//!   USB datapath KSYMTAB exports (`narf_usb_*`).
//!
//! In the built-in build [`register`] does nothing: the RNDIS
//! binding there is the USB stack's attach cascade. The
//! `rndis-module-only` facade feature makes that cascade (and the
//! class-registry entry) skip RNDIS functions so they fall through
//! to this module's matches.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

use narf_driver_macros::narf_driver;

pub mod codec;

#[cfg(feature = "module")]
mod module_probe;

narf_driver! {
    name: "rndis_host",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-or-later",
        author: "narf",
        description: "USB Remote NDIS Ethernet",
        target_domain: "net",
        required_caps: "BusDevice:Write,NetIface:Write",
    },
    register: do_register,
    exit: module_probe::exit,
}

/// Built-in: the attach cascade in `narf-drivers-usb` binds RNDIS.
#[cfg(feature = "builtin")]
fn do_register() {}

/// Module: register the four RNDIS triples against the datapath driver.
#[cfg(feature = "module")]
fn do_register() {
    module_probe::register();
}
