// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Realtek RTL8139 NIC — dual-build (built-in or loadable `.ko`).
//!
//! See `narf-drivers-net-e1000` for the reference pattern. The built-in
//! driver in [`rtl8139`] compiles only for the built-in build. The `module`
//! build carries its own datapath (`module_probe`) over the device KABI and
//! the shared wired-NIC module platform: 32-bit DMA for the RX ring and the
//! four TX buffers, queued TX, INTx with a polled fallback, and the Linux
//! 8139too receive-error and watchdog recovery sequences.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

use narf_driver_macros::narf_driver;

extern crate alloc;

#[cfg(feature = "builtin")]
pub use narf_drivers_net_core::*;

#[cfg(feature = "builtin")]
pub mod rtl8139;

#[cfg(feature = "module")]
#[path = "../../module_platform.rs"]
pub(crate) mod platform;

#[cfg(feature = "module")]
mod module_probe;

narf_driver! {
    name: "rtl8139",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-or-later",
        author: "narf",
        description: "Realtek RTL8139 NIC",
        target_domain: "net",
        required_caps: "BusDevice:Write,NetIface:Write,DmaBuffer:Write",
    },
    register: do_register => i32,
    exit: module_probe::exit,
}

#[cfg(feature = "builtin")]
fn do_register() -> i32 {
    rtl8139::register_pci_driver();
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
