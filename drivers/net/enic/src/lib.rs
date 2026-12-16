// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Cisco VIC Ethernet NIC — dual-build (built-in or loadable `.ko`).
//!
//! Datapath programme slice 1 (#3948): [`wire`] carries the grounded
//! vNIC wire formats (resource table, devcmd1, WQ/RQ/CQ descriptors,
//! transcribed from Linux enic — see `drivers/net/specification/enic.md`)
//! compiled into both builds, fixture-tested in the built-in build.
//! Probe still refuses honestly — [`enic::probe`] declines every device
//! with `ProbeError::NotForThisDriver`, and the `module` build's probe
//! thunk returns `-ENOSYS` — until the BAR/MMIO/DMA bring-up slice can
//! complete the firmware OPEN/INIT/ENABLE sequence; a half-bound vNIC
//! is worse than an explicit refusal. No hardware claim is made.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

use narf_driver_macros::narf_driver;

#[cfg(feature = "builtin")]
extern crate alloc;

#[cfg(feature = "builtin")]
pub use narf_drivers_net_core::*;

#[cfg(feature = "builtin")]
pub mod enic;

pub mod wire;

#[cfg(feature = "module")]
mod module_probe;

narf_driver! {
    name: "enic",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-or-later",
        author: "narf",
        description: "Cisco VIC Ethernet NIC",
        target_domain: "net",
        required_caps: "BusDevice:Write",
    },
    register: do_register => i32,
}

#[cfg(feature = "builtin")]
fn do_register() -> i32 {
    enic::register_pci_driver();
    0
}

#[cfg(feature = "module")]
fn do_register() -> i32 {
    module_probe::register()
}
