// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/intel/i40e/. See LICENSES.md.

//! Intel X710/XL710 40GbE NIC — dual-build (built-in or loadable `.ko`).
//!
//! See `narf-drivers-net-e1000` for the reference pattern. The real driver in
//! [`i40e`] compiles only for the built-in build. The `module` build
//! (`module_probe`) brings a PF up over the device KABI on the shared module
//! platform: its admin queue lives in `module_hw`, which also compiles the
//! built-in LAN HMC, interrupt-register, switch/VSI, NVM and Wake-on-LAN files
//! (`i40e/hmc.rs`, `i40e/irq.rs`, `i40e/vsi.rs`, `i40e/nvm.rs`, `i40e/wol.rs`)
//! into the module.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

use narf_driver_macros::narf_driver;

extern crate alloc;

#[cfg(feature = "module")]
#[path = "../../module_platform.rs"]
pub(crate) mod platform;

#[cfg(feature = "builtin")]
pub use narf_drivers_net_core::*;

#[cfg(feature = "builtin")]
pub mod i40e;

// Shared with the built-in driver's files; the module uses a subset.
#[cfg(feature = "module")]
#[allow(dead_code)]
mod module_hw;
#[cfg(feature = "module")]
mod module_probe;

narf_driver! {
    name: "i40e",
    module: {
        version: "0.1.0",
        // The module links the GPL-2.0-only `i40e/hmc.rs`, `i40e/irq.rs`,
        // `i40e/nvm.rs` and `i40e/vsi.rs` (see `module_hw`).
        license: "GPL-2.0-only",
        author: "narf",
        description: "Intel X710/XL710 40GbE NIC",
        target_domain: "net",
        // The module imports cap-gated KABI exports: BusDevice (BAR, PCI
        // command, MSI-X, pollers), NetIface (interface, queued TX, RX)
        // and DmaBuffer (admin queue, HMC, rings and packet buffers).
        required_caps: "BusDevice:Write,NetIface:Write,DmaBuffer:Write",
    },
    register: do_register => i32,
    exit: module_probe::exit,
}

#[cfg(feature = "builtin")]
fn do_register() -> i32 {
    i40e::register_pci_driver();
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
