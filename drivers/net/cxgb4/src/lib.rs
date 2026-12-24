// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Chelsio T4/T5/T6 NIC — dual-build (built-in or loadable `.ko`).
//!
//! Datapath programme slice 1 (#3950): [`wire`] carries the grounded
//! FW-mailbox admission formats (command framing, HELLO MASTER/SLAVE
//! negotiation, capability mask — transcribed from Linux
//! `t4fw_api.h`; see `drivers/net/specification/cxgb4.md`) compiled
//! into both builds, fixture-tested in the built-in build. Probe
//! still refuses honestly — [`cxgb4`] registers a refusal-only
//! vendor-wide PCI match, and the `module` build's probe returns
//! `-ENOSYS` — until the mailbox transport slice can complete
//! HELLO/CAPS_CONFIG and allocate a VI/queues. No hardware claim.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

use narf_driver_macros::narf_driver;

#[cfg(feature = "builtin")]
extern crate alloc;

#[cfg(feature = "builtin")]
pub use narf_drivers_net_core::*;

#[cfg(feature = "builtin")]
pub mod cxgb4;

pub mod wire;

#[cfg(feature = "module")]
mod module_probe;

narf_driver! {
    name: "cxgb4",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-or-later",
        author: "narf",
        description: "Chelsio T4/T5/T6 NIC",
        target_domain: "net",
        required_caps: "BusDevice:Write",
    },
    register: do_register => i32,
}

#[cfg(feature = "builtin")]
fn do_register() -> i32 {
    cxgb4::register_pci_driver();
    0
}

#[cfg(feature = "module")]
fn do_register() -> i32 {
    module_probe::register()
}
