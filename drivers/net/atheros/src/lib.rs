// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Atheros/Attansic L1c/L2c Gigabit NIC — dual-build (built-in or loadable `.ko`).
//!
//! See `narf-drivers-net-e1000` for the reference pattern. The built-in
//! driver in [`atheros`] compiles only for the built-in build. The `module`
//! build carries its own datapath (`module_probe`) over the device KABI and
//! the shared wired-NIC module platform, following Linux atl1c: the full
//! atl1c PCI table, PCIe/PHY/MAC bring-up, 32-bit DMA TPD/RFD/RRD rings,
//! PHY-driven link with MAC restart, INTx with a polled fallback, and the
//! atl1c reset recovery.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

use narf_driver_macros::narf_driver;

extern crate alloc;

#[cfg(feature = "builtin")]
pub use narf_drivers_net_core::*;

#[cfg(feature = "builtin")]
pub mod atheros;

/// Wake-on-LAN (issue #792): the program of both builds + fixture tests.
#[cfg_attr(feature = "module", allow(dead_code))] // The module needs a part.
pub mod wol;

#[cfg(feature = "module")]
#[path = "../../module_platform.rs"]
pub(crate) mod platform;

#[cfg(feature = "module")]
mod module_probe;

narf_driver! {
    name: "atheros",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-or-later",
        author: "narf",
        description: "Atheros/Attansic L1c/L2c Gigabit NIC",
        target_domain: "net",
        required_caps: "BusDevice:Write,NetIface:Write,DmaBuffer:Write,Rng:Read",
    },
    register: do_register => i32,
    exit: module_probe::exit,
}

#[cfg(feature = "builtin")]
fn do_register() -> i32 {
    atheros::register_pci_driver();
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
