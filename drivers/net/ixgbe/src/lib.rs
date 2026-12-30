#![feature(arbitrary_self_types)]
// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/intel/ixgbe/. See LICENSES.md.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! Intel 82599/X540 10GbE NIC — dual-build (built-in or loadable `.ko`).
//!
//! See `narf-drivers-net-e1000` for the reference pattern. The real driver in
//! [`ixgbe`] compiles only for the built-in build. The `module` build binds
//! the 82599 and X540 ids through the device C ABI and runs a copy-mode
//! datapath (one TX and one RX queue, MSI-X or poller) on the same
//! Linux-ported reset, SFP+/PHY link and flow-control code the built-in
//! driver uses (`module_hw` includes those files). X550, X550EM and E610 stay
//! built-in only: their link bring-up needs the firmware PHY and admin-queue
//! paths the module ABI does not carry. Both builds sleep and wake on LAN with
//! `ixgbe/pm.rs` and `ixgbe/wol.rs`.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

use narf_driver_macros::narf_driver;

extern crate alloc;

// The module build's `#[global_allocator]` is `narf-module-rt`'s
// `heap::KernelHeap` over the ambient `narf_kmalloc`/`narf_kfree`
// KABI exports (the aqc1xx pattern), so `alloc` works in the `.ko`
// exactly as built in — notably `link::run_sync`'s boxed future,
// which keeps the reset/link state machine off the caller's stack
// in both builds. Nothing else in the module build names the rt
// crate yet, so anchor the dependency explicitly.
#[cfg(feature = "module")]
use narf_module_rt as _;

#[cfg(feature = "builtin")]
pub use narf_drivers_net_core::*;

#[cfg(feature = "builtin")]
pub mod ixgbe;

// The shared 82599/X540 hardware files, compiled for the module build. The
// module datapath uses a part of them; the rest stays reachable for parity.
#[cfg(feature = "module")]
#[allow(dead_code)]
mod module_hw;
#[cfg(feature = "module")]
mod module_probe;
#[cfg(feature = "module")]
#[path = "../../module_sleep.rs"]
mod sleep;
#[cfg(feature = "module")]
#[path = "../../module_wake.rs"]
mod wake;

narf_driver! {
    name: "ixgbe",
    module: {
        version: "0.1.0",
        // The module build compiles the GPL-2.0-only Linux ports (`link.rs`,
        // `sfp.rs`, `phy.rs`, `fc.rs`, through `module_hw.rs`), so the `.ko`
        // as a whole is GPL-2.0-only.
        license: "GPL-2.0-only",
        author: "narf",
        description: "Intel 82599/X540 10GbE NIC",
        target_domain: "net",
        // The module build imports cap-gated KABI exports (DmaBuffer for
        // the DMA ring/buffer calls, BusDevice for config reads, MSI-X, IRQ
        // and poller, NetIface for the interface, RX and link); without this
        // line the relocator refuses the load with CapMissing (#2876).
        required_caps: "DmaBuffer:Write,BusDevice:Write,NetIface:Write",
    },
    register: do_register,
    exit: module_probe::exit,
}

#[cfg(feature = "builtin")]
fn do_register() {
    ixgbe::register_pci_driver();
}

#[cfg(feature = "module")]
fn do_register() {
    module_probe::register();
}

#[cfg(all(test, feature = "module"))]
extern crate std;
