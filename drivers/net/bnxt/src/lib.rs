// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Broadcom NetXtreme-C/E NIC — dual-build (built-in or loadable `.ko`).
//!
//! Datapath programme slice 1 (#3949): [`wire`] carries the grounded
//! HWRM admission formats (request/response framing, VER_GET,
//! FUNC_RESET, FUNC_QCAPS — transcribed from Linux
//! `include/linux/bnxt/hsi.h`; see `drivers/net/specification/bnxt.md`)
//! compiled into both builds, fixture-tested in the built-in build.
//! Probe still refuses honestly — [`bnxt::probe`] declines every device
//! with `ProbeError::NotForThisDriver`, and the `module` build's probe
//! thunk returns `-ENOSYS` — until the mailbox transport slice can
//! complete VER_GET/FUNC_RESET/FUNC_QCAPS and allocate a datapath.
//! No hardware claim is made.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

use narf_driver_macros::narf_driver;

#[cfg(feature = "builtin")]
extern crate alloc;

#[cfg(feature = "builtin")]
pub use narf_drivers_net_core::*;

#[cfg(feature = "builtin")]
pub mod bnxt;

pub mod wire;

#[cfg(feature = "module")]
mod module_probe;

narf_driver! {
    name: "bnxt",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-or-later",
        author: "narf",
        description: "Broadcom NetXtreme-C/E NIC",
        target_domain: "net",
        required_caps: "BusDevice:Write",
    },
    register: do_register => i32,
}

#[cfg(feature = "builtin")]
fn do_register() -> i32 {
    bnxt::register_pci_driver();
    0
}

#[cfg(feature = "module")]
fn do_register() -> i32 {
    module_probe::register()
}
