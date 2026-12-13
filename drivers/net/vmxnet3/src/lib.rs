// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! VMware vmxnet3 paravirtual NIC — dual-build (built-in or loadable `.ko`).
//!
//! See `narf-drivers-net-e1000` for the reference pattern. The built-in driver
//! is [`vmxnet3`]. The `module` build shares its pure register map and
//! shared-area layout (`vmxnet3/regs.rs`, `vmxnet3/shared.rs`) and drives the
//! device through the module KABI: one TX and one RX queue, MSI-X with a
//! polled fallback, TQERR/RQERR recovery by device reset (`module_probe`).

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

use narf_driver_macros::narf_driver;

extern crate alloc;

#[cfg(feature = "builtin")]
pub use narf_drivers_net_core::*;

#[cfg(feature = "builtin")]
pub mod vmxnet3;

#[cfg(feature = "module")]
#[path = "../../module_platform.rs"]
pub(crate) mod platform;

// The module build compiles the built-in driver's pure layout files on their
// own; each module uses only part of them.
#[cfg(feature = "module")]
#[path = "vmxnet3/regs.rs"]
#[allow(dead_code)]
mod regs;
#[cfg(feature = "module")]
#[path = "vmxnet3/shared.rs"]
#[allow(dead_code)]
mod shared;

#[cfg(feature = "module")]
mod module_probe;

narf_driver! {
    name: "vmxnet3",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-or-later",
        author: "narf",
        description: "VMware vmxnet3 paravirtual NIC",
        target_domain: "net",
        required_caps: "BusDevice:Write,NetIface:Write,DmaBuffer:Write",
    },
    register: do_register => i32,
    exit: module_probe::exit,
}

#[cfg(feature = "builtin")]
fn do_register() -> i32 {
    vmxnet3::register_pci_driver();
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
