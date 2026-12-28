// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Intel PCIe Bluetooth controller — dual-build (built-in or loadable `.ko`).
//!
//! Both builds use the same register, DMA ring and firmware logic.
//! The kernel module uses the PCI, firmware and Bluetooth HCI C ABI.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

use narf_driver_macros::narf_driver;

extern crate alloc;

/// Intel PCIe-attached Bluetooth controllers (Lunar Lake onward).
/// Needs the PCIe bus, so x86_64 only for now.
#[cfg(any(all(feature = "builtin", target_arch = "x86_64"), feature = "module"))]
pub mod btintel_pcie;

#[cfg(any(all(feature = "builtin", target_arch = "x86_64"), feature = "module"))]
mod platform;

#[cfg(all(feature = "kernel-test", target_arch = "x86_64"))]
mod btintel_pcie_tests;

#[cfg(feature = "module")]
mod module_probe;

narf_driver! {
    name: "btintel_pcie",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-or-later",
        author: "narf",
        description: "Intel PCIe Bluetooth controller",
        target_domain: "input",
        required_caps: "BusDevice:Write,DmaBuffer:Write,Firmware:Read,Bluetooth:Write",
    },
    register: do_register => i32,
    exit: module_probe::exit,
}

#[cfg(all(feature = "builtin", target_arch = "x86_64"))]
fn do_register() -> i32 {
    btintel_pcie::register_pci_driver();
    0
}

#[cfg(all(feature = "builtin", not(target_arch = "x86_64")))]
fn do_register() -> i32 {
    0
}

#[cfg(feature = "module")]
fn do_register() -> i32 {
    module_probe::register()
}

/// Stage::Subsys initcall: register the PCI match. Called by `frame`
/// alongside `narf_bluetooth::register_initcalls`.
#[cfg(feature = "builtin")]
pub fn register_initcalls() {
    #[cfg(all(target_arch = "x86_64", not(feature = "module-only")))]
    narf_init::register(narf_init::Stage::Subsys, "btintel-pcie", || {
        let _ = register();
        narf_init::InitResult::Ok
    });
}

/// Stage::Late controller firmware download.
///
/// Kept out of [`register_initcalls`] on purpose: it must run after the
/// firmware scans, and Stage::Late initcalls run in registration order.
/// `frame`'s `bare_main` calls this after
/// `narf_firmware::register_rootfs_scan_initcall()`, and before it
/// registers `bluetooth-bringup`.
#[cfg(feature = "builtin")]
pub fn register_firmware_initcalls() {
    #[cfg(all(target_arch = "x86_64", not(feature = "module-only")))]
    narf_init::register(narf_init::Stage::Late, "btintel-pcie-firmware", || {
        btintel_pcie::load_firmware();
        narf_init::InitResult::Ok
    });
}
