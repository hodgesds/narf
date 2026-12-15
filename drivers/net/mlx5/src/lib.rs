// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Mellanox ConnectX-4/5/6 NIC — dual-build (built-in or loadable `.ko`).
//!
//! The built-in build runs the driver in [`mlx5`]. The `module` build runs
//! [`engine`], a Linux `mlx5_core`/`mlx5e`-ordered physical-function engine
//! written against the shared wired-driver KABI platform, so the built-in
//! path can move onto it later. See drivers/net/specification/mlx5.md for
//! the module's bring-up, DMA contract and validation limits.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

use narf_driver_macros::narf_driver;

extern crate alloc;

#[cfg(feature = "builtin")]
pub use narf_drivers_net_core::*;

#[cfg(feature = "builtin")]
pub mod mlx5;

#[cfg(feature = "module")]
#[path = "../../module_platform.rs"]
pub(crate) mod platform;

/// The MSB-first `mlx5_ifc` bit-field helper shared with the built-in path.
#[cfg(feature = "module")]
#[path = "mlx5/bit_field.rs"]
mod bit_field;

#[cfg(feature = "module")]
pub mod engine;

#[cfg(feature = "module")]
mod module_probe;

narf_driver! {
    name: "mlx5",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-or-later",
        author: "narf",
        description: "Mellanox ConnectX-4/5/6 NIC",
        target_domain: "net",
        required_caps: "BusDevice:Write,NetIface:Write,DmaBuffer:Write",
    },
    register: do_register => i32,
}

#[cfg(feature = "builtin")]
fn do_register() -> i32 {
    mlx5::register_pci_driver();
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
