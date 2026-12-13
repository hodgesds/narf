// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Broadcom GENET v5 Ethernet (BCM2711 / Raspberry Pi 4) — built-in
//! DT platform driver (`brcm,bcm2711-genet-v5`, issue #3570).
//!
//! Unlike the PCI NIC families there is no loadable-module build:
//! the module DT datapath export does not exist yet
//! (`bus/src/module_dt.rs` is registration-only), so this crate
//! ships the built-in build only and registers its DT match at
//! `Stage::Subsys` through the `narf-drivers-net` facade, exactly
//! as the PCI families register their PCI matches.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

use narf_driver_macros::narf_driver;

#[cfg(feature = "builtin")]
extern crate alloc;

#[cfg(feature = "builtin")]
pub use narf_drivers_net_core::*;

#[cfg(feature = "builtin")]
pub mod genet;

narf_driver! {
    name: "genet",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-or-later",
        author: "narf",
        description: "Broadcom GENET v5 Ethernet (BCM2711)",
        target_domain: "net",
    },
    register: do_register,
}

#[cfg(feature = "builtin")]
fn do_register() {
    genet::register_dt_driver();
}

#[cfg(not(feature = "builtin"))]
fn do_register() {}
