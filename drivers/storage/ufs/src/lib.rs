// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! GS201 UFS glue + rootfs partition policy (Pixel 7 / panther,
//! #5687, Wave C of #5676).
//!
//! Host/fixture slice over the generic UFSHCI codecs in
//! `narf-drivers-storage-core` (`ufs` module: register map, UTRD/UPIU
//! codecs, PRDT). This crate adds:
//!
//! - [`glue`] — DT-generic `samsung,exynos-ufs` decode and the
//!   modelled PHY/clocks/power-domain bring-up sequence, with HCI
//!   access gated on the core clock, rails left as the bootloader
//!   left them (#5679), and DMA fail-closed until the SysMMU lane
//!   attaches a domain (#5680).
//! - [`policy`] — the partition guard: never-write list enforced in
//!   code, `userdata` read-only until an explicit Daniel decision,
//!   writes confined to one designated sacrificial rootfs partition
//!   at both partition and raw-LBA granularity.
//! - [`crypto_boundary`] — inline crypto as opaque CCI grants; no
//!   key material in the driver, no crypto bit without a grant,
//!   `userdata` plaintext unavailable by design.
//! - [`enumerate`] — read-only enumeration model: GPT entries in,
//!   classified table out, malformed tables refused whole.
//! - [`carve`] — carved `narf_rootfs` proposal validation:
//!   free-space gaps and refusal matrix (never out of `super`,
//!   never repurposed `userdata`); no GPT write happens here.
//! - [`queue`] — transfer-descriptor queue model (round 3):
//!   submission only under attached translation + partition
//!   policy, PRDT consistency, bounded slots with backpressure,
//!   completion read-back validation with quarantine on tamper
//!   or timeout (late completion refused; operator reset only).
//!
//! Silicon is unrun and no device interaction happens in this slice:
//! the DT probe decodes and records the node, touches no MMIO, and
//! starts no DMA. Bring-up executes only when the clock (#5677),
//! regulator/PD (#5679), and SysMMU (#5680) providers exist to bind
//! the [`glue::GlueOps`] seam to hardware.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

extern crate alloc;

pub mod carve;
pub mod crypto_boundary;
pub mod enumerate;
pub mod glue;
pub mod policy;
pub mod queue;

mod fixture_tests;

use narf_lib::sync::IrqSafeSpinLock;

/// The bus DT driver-match name.
pub const UFS_DT_DRIVER: &str = "exynos-ufs";

/// The probed node, once the DT walk binds it. Record-only in this
/// slice: no MMIO window is mapped and no DMA is started.
static PROBED: IrqSafeSpinLock<Option<glue::NodeDesc>> = IrqSafeSpinLock::new(None);

/// Whether a `samsung,exynos-ufs` node has bound.
pub fn is_probed() -> bool {
    PROBED.lock().is_some()
}

/// Snapshot of the probed node description, if bound.
pub fn probed_node() -> Option<glue::NodeDesc> {
    PROBED.lock().clone()
}

fn dt_probe(blob: &'static [u8], path: &str) -> Result<(), narf_bus::ProbeError> {
    let desc = glue::decode_node(blob, path).map_err(|_| narf_bus::ProbeError::BadDevice)?;
    *PROBED.lock() = Some(desc);
    Ok(())
}

/// Register the `samsung,exynos-ufs` compatible with the bus DT match
/// table. Called from the storage facade at composition time (the
/// physmap idiom: bus-registry state, not an initcall, so the
/// composition census is unchanged). The Stage::Device DT walk binds
/// the node on panther; on every other board nothing matches and the
/// driver is inert.
pub fn register_dt_driver() {
    narf_bus::register_dt_driver(narf_bus::DtMatch {
        name: UFS_DT_DRIVER,
        compatible: &[glue::COMPATIBLE],
        probe: dt_probe,
    });
}
