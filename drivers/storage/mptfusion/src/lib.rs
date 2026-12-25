// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for this crate, each named in the file that uses it:
// - drivers/message/fusion/{mptbase,mptscsih,mptspi,mptsas}.c, lsi/mpi*.h
// - drivers/scsi/{scsi_transport_spi,scsi}.c
// Linux kernel credits: see LICENSES.md.

//! LSI's Fusion-MPT SCSI adapters: the parallel 53C1030 and 53C1035 (Linux
//! `mptspi`), and the serial SAS1064, SAS1068 and SAS1078 (`mptsas`). They
//! were on many server boards, and VMware, VirtualBox and QEMU emulate them.
//!
//! The adapter runs firmware that takes whole SCSI commands as messages.
//! [`mpi`] knows the messages, [`ioc`] brings the controller up, [`adapter`]
//! runs its queues, `recovery` deals with whatever goes wrong, `spi` and
//! `sas` with what is particular to each kind of bus.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

extern crate alloc;

pub mod adapter;
pub mod config;
pub mod ioc;
pub mod mpi;
pub mod pci;
pub mod raid;
mod recovery;
mod sas;
pub mod spi;
#[cfg(feature = "kernel-test")]
mod tests;
mod units;

pub use units::{adapters, spawn_monitor_task};

/// Add the driver to the PCI match table.
pub fn register() {
    pci::register_pci_driver();
}

/// Whether any adapter was brought up.
pub fn is_probed() -> bool {
    !adapters().is_empty()
}
