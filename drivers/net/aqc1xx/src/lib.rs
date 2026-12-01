//! Aquantia/Marvell AQC1xx (Atlantic) NIC family — dual-build.
//!
//! A port of Linux `drivers/net/ethernet/aquantia/atlantic/`, one Rust
//! module per Linux file: `pci.rs` (`aq_pci_func.c`) → `nic.rs`
//! (`aq_nic.c`) → `vec.rs` / `ring.rs` (`aq_vec.c` / `aq_ring.c`) over
//! the `hw.rs` (`aq_hw.h`) `HwOps` / `FwOps` traits, implemented by
//! `hw_atl/` (A0/B0/B1, FW 1.x / 2.x) and `hw_atl2/` (AQC113 family);
//! `netdev.rs` is `aq_main.c`. `aqc113` / `aqc100` are the two
//! families' public facades.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

use narf_driver_macros::narf_driver;

#[cfg(feature = "builtin")]
extern crate alloc;

#[cfg(feature = "builtin")]
pub use narf_drivers_net_core::*;

mod regio;

// The kernel services every Linux-ported file reaches, through the OS
// facade (`os/`).
#[cfg(feature = "builtin")]
mod os;

#[cfg(feature = "builtin")]
mod hw;

// The loadable-module build shares the register layer only: `regio.rs`
// (as `crate::hw`, the path the llh files import) and the `hw_atl` /
// `hw_atl2` llh accessors and register maps. Everything above them needs
// kernel crates.
#[cfg(all(feature = "module", not(feature = "builtin")))]
mod hw {
    pub(crate) use crate::regio::*;
}

#[cfg(all(feature = "module", not(feature = "builtin")))]
#[allow(dead_code)]
mod defs;

#[cfg(all(feature = "module", not(feature = "builtin")))]
#[allow(dead_code)]
mod hw_atl {
    pub(crate) mod llh;
    pub(crate) mod llh_internal;
    pub(crate) mod utils_defs;
}

#[cfg(all(feature = "module", not(feature = "builtin")))]
#[allow(dead_code)]
mod hw_atl2 {
    pub(crate) mod internal;
    pub(crate) mod llh;
    pub(crate) mod llh_internal;
    pub(crate) mod utils_defs;
}

#[cfg(feature = "builtin")]
mod defs;

#[cfg(feature = "builtin")]
mod hw_atl;

#[cfg(feature = "builtin")]
mod hw_atl2;

#[cfg(feature = "builtin")]
// `aq_phy.c` (named `aq_phy`: `phy` is narf_drivers_net_core's).
#[path = "phy.rs"]
mod aq_phy;
#[cfg(feature = "builtin")]
mod drvinfo;
#[cfg(feature = "builtin")]
mod ethtool;
#[cfg(feature = "builtin")]
mod filt_tests;
#[cfg(feature = "builtin")]
mod filters;
#[cfg(feature = "builtin")]
mod fw_tests;
#[cfg(feature = "builtin")]
mod macsec;
#[cfg(feature = "builtin")]
mod netdev;
#[cfg(feature = "builtin")]
mod nic;
#[cfg(feature = "builtin")]
mod pci;
#[cfg(feature = "builtin")]
mod ptp;
#[cfg(feature = "builtin")]
mod ptp_tests;
#[cfg(feature = "builtin")]
mod ring;
#[cfg(feature = "builtin")]
mod vec;

#[cfg(feature = "builtin")]
mod data_tests;

#[cfg(feature = "builtin")]
mod life_tests;

mod w2_ctl_tests;

#[cfg(feature = "builtin")]
mod w2_tx_tests;

#[cfg(feature = "builtin")]
mod w2_rx_tests;

#[cfg(feature = "builtin")]
pub mod aqc100;

#[cfg(feature = "builtin")]
pub mod aqc113;

#[cfg(feature = "module")]
mod module_probe;

narf_driver! {
    name: "aqc1xx",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-or-later",
        author: "narf",
        description: "Aquantia/Marvell AQC1xx (Atlantic) NIC family",
        target_domain: "net",
    },
    register: do_register,
}

/// Register every driver in the family. The facade calls this once from its
/// `Stage::Subsys` initcall.
#[cfg(feature = "builtin")]
fn do_register() {
    pci::aq_pci_func_register_driver(None);
}

#[cfg(feature = "module")]
fn do_register() {
    module_probe::register();
}
