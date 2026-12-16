// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Crypto hardware driver crate.
//!
//! - `amd_ccp`: CCP v5 register map, command descriptors and the RSA
//!   and ECC descriptor builders.
//! - `ccp`: the CCP v5 PCI driver. It brings up one command queue
//!   and registers AES (ECB/CBC/CTR) and SHA-1/224/256/384/512 with
//!   the crypto API at offload priority, and its passthrough engine
//!   as a memcpy channel in the DMA engine (Linux `ccp-crypto` and
//!   `ccp-dmaengine`).
//! - `bcm2711_rng200`: the BCM2711 (Pi 4) iProc RNG200
//!   hardware RNG, an hwrng source (`iproc-rng200`).
//! - `smccc_trng` (aarch64): the Arm SMCCC TRNG firmware interface,
//!   an hwrng source (`smccc_trng`) when the firmware has one.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

extern crate alloc;

pub mod amd_ccp;
pub mod bcm2711_rng200;
pub mod ccp;
#[cfg(feature = "kernel-test")]
pub mod ccp_model;
#[cfg(feature = "kernel-test")]
mod ccp_tests;
#[cfg(target_arch = "aarch64")]
pub mod smccc_trng;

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
    narf_init::register(Stage::Subsys, "amd-ccp", || {
        ccp::register_pci_driver();
        InitResult::Ok
    });
    // Arm SMCCC TRNG (DEN0098): firmware discovery after PSCI has
    // negotiated the conduit; absent firmware leaves it unregistered.
    #[cfg(target_arch = "aarch64")]
    narf_init::register(Stage::Device, "smccc-trng", || {
        let _ = smccc_trng::probe();
        InitResult::Ok
    });
}
