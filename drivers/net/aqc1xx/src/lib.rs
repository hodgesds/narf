#![feature(arbitrary_self_types)]
// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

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

extern crate alloc;

#[cfg(feature = "builtin")]
pub use narf_drivers_net_core::*;
// The module build's `HwNic` / `publish` surface (`os/module/net.rs`).
#[cfg(all(feature = "module", not(feature = "builtin")))]
pub(crate) use os::narf_drivers_net_core::*;

#[cfg(all(feature = "builtin", target_arch = "x86_64"))]
mod creator;
mod regio;

// The kernel services every Linux-ported file reaches (built-in: the
// kernel crates; module: KABI + narf-module-rt stand-ins).
mod os;

// The Linux-ported driver: the same files in both builds.
mod defs;
mod filters;
mod hw;
mod hw_atl;
mod hw_atl2;
mod netdev;
mod nic;
mod pci;
mod ring;
mod vec;
// `aq_phy.c` (named `aq_phy`: `phy` is narf_drivers_net_core's).
#[path = "phy.rs"]
mod aq_phy;

// hwmon (`aq_drvinfo.c`) and ethtool (`aq_ethtool.c`): the same files in
// both builds (the module's reach the kernel through the control-plane
// op channels, `os/module/ctl.rs`).
mod drvinfo;
mod ethtool;
// PTP (`aq_ptp.c`) and MACsec (`aq_macsec.c`): the same files in both
// builds (the module's clock and offload are registered with the kernel's
// PHC registry and MACsec core, `os/module/ctl_ptp.rs` / `ctl_macsec.rs`).
mod macsec;
mod ptp;

#[cfg(feature = "builtin")]
mod filt_tests;
#[cfg(feature = "builtin")]
mod fw_tests;
#[cfg(feature = "builtin")]
mod ptp_tests;

#[cfg(feature = "builtin")]
mod life_tests;

#[cfg(feature = "builtin")]
mod data_tests;

#[cfg(feature = "builtin")]
mod w2_rx_tests;

#[cfg(feature = "builtin")]
mod w2_tx_tests;

#[cfg(feature = "builtin")]
mod w2_ctl_tests;

#[cfg(feature = "builtin")]
mod w3_pmwake_tests;

#[cfg(feature = "builtin")]
mod w3_txmap_tests;

#[cfg(feature = "builtin")]
mod w3_ctl2_tests;

#[cfg(feature = "builtin")]
mod w3_macsec_tests;

#[cfg(feature = "builtin")]
mod w3_xdp_tests;

#[cfg(feature = "builtin")]
mod w5_ctl3_tests;

#[cfg(feature = "builtin")]
mod w5_xdp2_tests;

#[cfg(feature = "builtin")]
pub mod aqc100;

#[cfg(feature = "builtin")]
pub mod aqc113;

#[cfg(all(feature = "module", not(feature = "builtin")))]
mod module_probe;

narf_driver! {
    name: "aqc1xx",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-or-later",
        author: "narf",
        description: "Aquantia/Marvell AQC1xx (Atlantic) NIC family",
        target_domain: "net",
        required_caps: "DmaBuffer:Write,BusDevice:Write,NetIface:Write",
    },
    register: do_register => i32,
    exit: module_probe::exit,
}

/// Register every driver in the family. The facade calls this once from its
/// `Stage::Subsys` initcall.
#[cfg(feature = "builtin")]
fn do_register() -> i32 {
    pci::aq_pci_func_register_driver(None);
    0
}

/// `narf_module_init`: register the `aq_pci_tbl` ids; a refused one fails
/// the load.
#[cfg(all(feature = "module", not(feature = "builtin")))]
fn do_register() -> i32 {
    module_probe::register()
}
