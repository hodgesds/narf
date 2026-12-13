// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Crypto hardware driver crate.
//!
//! Exports the `amd_ccp` module which implements the CCP v5 queue engine,
//! AES-128/192/256 (CBC/ECB/CTR/XTS/GCM) and SHA-1/224/256/384/512
//! for Renoir and Phoenix HawkPoint1 targets, and the
//! `bcm2711_rng200` module: the BCM2711 (Pi 4) iProc RNG200
//! hardware RNG, registered as a provider but deliberately not
//! yet wired into the CSPRNG seed ladder (see its module docs).

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

extern crate alloc;

pub mod amd_ccp;
pub mod bcm2711_rng200;

/// Register this crate's Stage::Subsys initcalls. Frame calls
/// this next to the watchdog crate; the RNG200 DT match binds at
/// the Stage::Device `probe_all_dt` walk where the tree carries
/// the node.
pub fn register_initcalls() {
    use narf_init::{InitResult, Stage};
    narf_init::register(Stage::Subsys, "rng200-bcm2711", || {
        bcm2711_rng200::register_dt_driver();
        InitResult::Ok
    });
}
