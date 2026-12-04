// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Intel Volume Management Device — dual-build (built-in or loadable `.ko`). See narf-drivers-net-e1000.
#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]
use narf_driver_macros::narf_driver;
#[cfg(feature = "builtin")]
extern crate alloc;
#[cfg(feature = "builtin")]
pub use narf_drivers_storage_core::*;
#[cfg(feature = "module")]
mod module_probe;
#[cfg(feature = "builtin")]
pub mod vmd;
narf_driver! {
    name: "vmd",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-or-later",
        author: "narf",
        description: "Intel Volume Management Device",
        target_domain: "block",
    },
    register: do_register,
}
#[cfg(feature = "builtin")]
fn do_register() {
    vmd::register_pci_driver_vmd();
}
#[cfg(feature = "module")]
fn do_register() {
    module_probe::register();
}
