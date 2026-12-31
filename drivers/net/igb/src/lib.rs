// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/intel/igb/. See LICENSES.md.

//! Intel I210 / I211 / 82576 / I350 1GbE NIC — dual-build (built-in or loadable `.ko`).
//!
//! Shares `narf-drivers-net-igc`'s advanced-descriptor datapath (advanced
//! one-buffer RX, advanced TX data/context descriptors, SRRCTL ADV_ONEBUF, the
//! `0x1500` extended-interrupt block). The functional delta vs igc is the igb
//! reset's per-queue `TXDCTL`/`RXDCTL` ENABLE handshake.
//!
//! The real driver in [`igb`] compiles only for the built-in build. The
//! `module` build (`module_probe`) re-implements the queue-0 bring-up and
//! datapath over the device KABI and the shared module platform
//! (`drivers/net/module_platform.rs`): reset, MAC, advanced-descriptor RX/TX
//! rings, single-vector MSI-X (or polling), link reporting, system sleep with
//! Wake-on-LAN and an exit-time DMA quiesce. `nvm.rs` makes it GPL-2.0-only.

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
pub mod igb;

/// What the NVM and the board say about Wake-on-LAN, for both builds.
#[path = "igb/nvm.rs"]
pub mod nvm;
/// The sleep and the Wake-on-LAN of both builds.
#[cfg_attr(feature = "module", allow(dead_code))] // The module needs a part.
pub mod sleep;

#[cfg(feature = "module")]
mod module_probe;

narf_driver! {
    name: "igb",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-only",
        author: "narf",
        description: "Intel I210/I211/82576/I350 1GbE NIC",
        target_domain: "net",
        // The module imports cap-gated KABI exports: BusDevice (BAR, PCI
        // command, MSI-X, pollers), NetIface (interface, queued TX, RX)
        // and DmaBuffer (rings and packet buffers).
        required_caps: "BusDevice:Write,NetIface:Write,DmaBuffer:Write",
    },
    register: do_register => i32,
    exit: module_probe::exit,
}

#[cfg(feature = "builtin")]
fn do_register() -> i32 {
    igb::register_pci_driver();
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
