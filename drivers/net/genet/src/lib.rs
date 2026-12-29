// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Broadcom GENET v5 Ethernet (BCM2711 / Raspberry Pi 4) —
//! dual-build (built-in or loadable `.ko`), issue #3570,
//! tracker #3944 Lane 8.
//!
//! The built-in driver in [`genet`] registers its DT match at
//! `Stage::Subsys` through the `narf-drivers-net` facade. The
//! `module` build carries its own datapath (`module_probe`) over
//! the DT device KABI: the node's `reg` window as BAR handle 1,
//! DMA rings below 4 GiB, node properties through
//! `narf_dt_property`, and publication through the shared wired-NIC
//! module platform. Both builds share the register map and pure
//! encoders in `defs.rs` and the register programs in `engine.rs`,
//! those of a system sleep among them.
//!
//! Module-mode difference, stated plainly: no GIC-SPI binding
//! export exists yet, so the `.ko` polls with INTRL2 masked (the
//! built-in driver's degraded mode when its IRQ line cannot bind)
//! instead of taking the INTRL2 interrupts.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

use narf_driver_macros::narf_driver;

extern crate alloc;

pub mod defs;
/// The register programs, the same in both builds.
mod engine;

#[cfg(feature = "builtin")]
pub use narf_drivers_net_core::*;

#[cfg(feature = "builtin")]
pub mod genet;

#[cfg(feature = "module")]
#[path = "../../module_platform.rs"]
pub(crate) mod platform;

#[cfg(feature = "module")]
mod module_probe;

narf_driver! {
    name: "genet",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-or-later",
        author: "narf",
        description: "Broadcom GENET v5 Ethernet (BCM2711)",
        target_domain: "net",
        required_caps: "BusDevice:Write,Clock:Write,NetIface:Write,DmaBuffer:Write",
    },
    register: do_register => i32,
    exit: module_probe::exit,
}

#[cfg(feature = "builtin")]
fn do_register() -> i32 {
    genet::register_dt_driver();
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
