// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Realtek PCIe card reader — dual-build (built-in or loadable `.ko`).
//!
//! * [`codec`] — pure RTSX/SD wire encoders, compiled in both
//!   builds and host-fixture-tested.
//! * `rtsx` (built-in) — the full driver: card-detect polling,
//!   sysfs identity, runtime PM.
//! * `module_probe` (`.ko`) — a polled SD reader over KSYMTAB
//!   exports only: host-command-buffer batches + ping-pong-buffer
//!   single-block transfers, publishing the card as `mmcblk<N>`
//!   through `narf_blk_register` (the nvme/virtio-blk pattern).
#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]
use narf_driver_macros::narf_driver;
#[cfg(feature = "builtin")]
extern crate alloc;
pub mod codec;
#[cfg(feature = "builtin")]
pub use narf_drivers_storage_core::*;
#[cfg(feature = "module")]
mod module_probe;
#[cfg(feature = "builtin")]
pub mod rtsx;
narf_driver! {
    name: "rtsx",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-or-later",
        author: "narf",
        description: "Realtek PCIe SD card reader (polled module datapath)",
        target_domain: "block",
        required_caps: "DmaBuffer:Write,BusDevice:Write,BlockDevice:Write",
    },
    register: do_register => i32,
    exit: module_probe::exit,
}
#[cfg(feature = "builtin")]
fn do_register() -> i32 {
    rtsx::register_pci_driver();
    0
}
#[cfg(feature = "module")]
fn do_register() -> i32 {
    module_probe::register()
}
