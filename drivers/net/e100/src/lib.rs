// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright(c) 1999 - 2006 Intel Corporation.
// Linux sources for this crate:
// - drivers/net/ethernet/intel/e100.c, drivers/net/mii.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/net/ethernet/intel/e100.c
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/net/mii.c
// Modified 2026-12-22: rewritten in Rust over NARF's bus, DMA and network
// interfaces.
// Linux kernel credits: see LICENSES.md.

//! Intel 8255x 10/100 Ethernet: the EtherExpress PRO/100 cards (82557,
//! 82558, 82559, 82550, 82551) and the LAN function of the ICH southbridges.
//!
//! [`hw`] encodes and decodes what the chip reads and writes, [`chip`] talks
//! to it (reset, EEPROM, MDIO, command unit), [`dev`] owns the rings and the
//! device's lifecycle, [`netdev`] presents it to the network stack.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

extern crate alloc;

pub mod chip;
pub mod dev;
pub mod hw;
pub mod netdev;
#[cfg(any(test, feature = "kernel-test"))]
mod tests;

/// Add the driver to the PCI match table.
pub fn register() {
    netdev::register_pci_driver();
}
