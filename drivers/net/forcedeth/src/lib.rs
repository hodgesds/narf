// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Nvidia nForce MAC NIC — dual-build (built-in or loadable `.ko`).
//!
//! See `narf-drivers-net-e1000` for the reference pattern. The built-in
//! driver in [`forcedeth`] compiles only for the built-in build. The
//! `module` build carries its own datapath (`module_probe`) over the device
//! KABI and the shared wired-NIC module platform: the full Linux id table,
//! DESC_VER_1/2 rings and buffers below 4 GiB (39-bit DESC_VER_3 otherwise),
//! the Linux MAC byte-order rules, queued TX, MSI with a polled fallback,
//! `nv_rx_process` descriptor validation, autonegotiated link and pause
//! handling, and ring rebuild on TX timeout or a recoverable MAC error.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

use narf_driver_macros::narf_driver;

extern crate alloc;

#[cfg(feature = "builtin")]
pub use narf_drivers_net_core::*;

#[cfg(feature = "builtin")]
pub mod forcedeth;

/// Wake-on-LAN (issue #792): the program of both builds + fixture tests.
#[cfg_attr(feature = "module", allow(dead_code))] // The module needs a part.
pub mod wol;

#[cfg(feature = "module")]
#[path = "../../module_platform.rs"]
pub(crate) mod platform;

#[cfg(feature = "module")]
mod module_probe;

narf_driver! {
    name: "forcedeth",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-or-later",
        author: "narf",
        description: "Nvidia nForce MAC NIC",
        target_domain: "net",
        required_caps: "BusDevice:Write,NetIface:Write,DmaBuffer:Write,Rng:Read",
    },
    register: do_register => i32,
    exit: module_probe::exit,
}

#[cfg(feature = "builtin")]
fn do_register() -> i32 {
    forcedeth::register_pci_driver();
    0
}

#[cfg(feature = "module")]
fn do_register() -> i32 {
    module_probe::register()
}

#[cfg(all(test, feature = "module"))]
extern crate std;
#[cfg(all(test, feature = "module"))]
#[path = "../../module_test_support.rs"]
mod module_test_support;
#[cfg(all(test, feature = "module"))]
mod module_tests;
