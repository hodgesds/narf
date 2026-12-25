// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright 2015-2020 Amazon.com, Inc. or its affiliates. All rights reserved.
// Linux sources for this crate:
// - drivers/net/ethernet/amazon/ena/ (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/tree/v6.8/drivers/net/ethernet/amazon/ena
// Modified 2026-12-24: rewritten in Rust over NARF's bus, DMA and network
// interfaces.
// Linux kernel credits: see LICENSES.md.

//! Amazon Elastic Network Adapter, the network card of EC2 instances.
//!
//! [`hw`] encodes and decodes what the device reads and writes, [`com`] gives
//! it commands and takes its events, [`packet`] plans a frame's offloads and
//! [`ring`] moves frames. [`adapter`] owns the device's lifecycle, [`pci`] its
//! function; [`netdev`], [`xdp`] and [`ethtool`] present it to the network
//! stack.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

extern crate alloc;

pub mod adapter;
pub mod com;
pub mod ethtool;
pub mod hw;
pub mod netdev;
pub mod packet;
pub mod pci;
pub mod ring;
#[cfg(any(test, feature = "kernel-test"))]
mod tests;
pub mod xdp;

/// Add the driver to the PCI match table.
pub fn register() {
    netdev::register_pci_driver();
}
