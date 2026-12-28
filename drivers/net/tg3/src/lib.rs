// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Broadcom Tigon3 NIC — dual-build (built-in or loadable `.ko`).
//!
//! See `narf-drivers-net-e1000` for the reference pattern. `datapath` runs the
//! BCM5750, 5752, 5755 and 5787 copper families in both builds: 32-bit DMA for
//! the status block, rings and copy buffers, INTx with a polled fallback, the
//! Linux tg3 chip reset and bring-up sequences, its watchdog and error
//! recovery, and in `power` its system sleep with Wake-on-LAN. `host` is what
//! it needs of the system: the device KABI and the shared wired-NIC module
//! platform in `tg3.ko` (`module_probe`), the kernel in the built-in driver
//! (`netdev`). [`tg3`] has the match table of the built-in driver, and brings
//! the chips that `datapath` does not run as far as their reset.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

use narf_driver_macros::narf_driver;

extern crate alloc;

#[cfg(feature = "builtin")]
pub use narf_drivers_net_core::*;

/// One line on the console.
#[cfg(feature = "builtin")]
macro_rules! log {
    ($($arg:tt)*) => {{
        use core::fmt::Write as _;
        let _ = writeln!(narf_console::Writer, "  {}", format_args!($($arg)*));
    }};
}
/// One line on the console.
#[cfg(feature = "module")]
macro_rules! log {
    ($($arg:tt)*) => {
        narf_module_rt::printkln!($($arg)*)
    };
}

#[cfg(feature = "module")]
#[path = "../../module_platform.rs"]
pub(crate) mod platform;

mod datapath;
#[cfg(feature = "builtin")]
#[path = "host_builtin.rs"]
mod host;
#[cfg(feature = "module")]
#[path = "host_module.rs"]
mod host;

#[cfg(feature = "builtin")]
mod netdev;
#[cfg(feature = "builtin")]
mod netdev_tests;
#[cfg(feature = "builtin")]
pub mod tg3;

#[cfg(feature = "module")]
mod module_probe;

narf_driver! {
    name: "tg3",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-or-later",
        author: "narf",
        description: "Broadcom Tigon3 NIC",
        target_domain: "net",
        required_caps: "BusDevice:Write,NetIface:Write,DmaBuffer:Write",
    },
    register: do_register => i32,
    exit: module_probe::exit,
}

#[cfg(feature = "builtin")]
fn do_register() -> i32 {
    tg3::register_pci_driver();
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
