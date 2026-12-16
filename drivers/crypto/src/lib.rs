// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Crypto hardware driver crate.
//!
//! - `amd_ccp`: CCP v5 register map, command descriptors and the RSA
//!   and ECC descriptor builders.
//! - `ccp`: the CCP v5 PCI driver: every command queue with an LSB
//!   region, a request queue with Linux's backlog rules, completion
//!   by MSI-X / MSI interrupt (polling without one), and the
//!   passthrough engine as a memcpy channel in the DMA engine (Linux
//!   `ccp-dev*.c`, `sp-pci.c`, `ccp-dmaengine`).
//! - `ccp_ops`: the engine command flows (AES, XTS, CMAC, GCM, 3DES,
//!   SHA, RSA, ECC; Linux `ccp-ops.c`).
//! - `ccp_crypto`: the crypto API bindings at offload priority
//!   (Linux `ccp-crypto-*.c`).
//! - `ccp_rng`: the CCP TRNG as an hwrng source (Linux
//!   `ccp_trng_read`).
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
pub mod ccp_crypto;
#[cfg(feature = "kernel-test")]
pub mod ccp_model;
pub mod ccp_ops;
pub mod ccp_rng;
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
