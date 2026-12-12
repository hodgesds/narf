// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! PSCI conduit selection from the DT `/psci` node.
//!
//! The aarch64 boot path calls [`init_from_dtb`] before SMP
//! bring-up: it reads the `/psci` node's `method` property
//! (`"hvc"` / `"smc"`, per the `arm,psci` devicetree binding),
//! programs the conduit in `narf_arch::aarch64::psci`, then runs
//! PSCI_VERSION / PSCI_FEATURES negotiation there. No DTB, or a
//! `/psci` node with a missing or unknown method, fall back to HVC —
//! the QEMU virt conduit — and the outcome is reported, never
//! silently assumed. A DTB with no `/psci` node at all (the
//! Raspberry Pi 4, which starts its secondaries from a spin table)
//! records PSCI as absent without trapping, as Linux `psci_dt_init`
//! does. `start_aps` (and everything after it) then issues CPU_ON
//! through the selected conduit.

use narf_arch::aarch64::psci::{self, Conduit, InitReport};

/// Maximum DTB size the boot path trusts, matching
/// `boot::aarch64::parse_raw`.
const MAX_DTB_BYTES: usize = 2 * 1024 * 1024;

/// Map a DTB blob to a conduit from its `/psci` `method`
/// property. `None` when the blob has no `/psci` node or its
/// `method` is missing/unknown; the caller falls back to HVC.
pub fn conduit_from_dtb(blob: &[u8]) -> Option<Conduit> {
    psci_node(blob).flatten()
}

/// `None` when `blob` has no `/psci` node; `Some(conduit)` otherwise, the
/// inner value as [`conduit_from_dtb`] describes.
fn psci_node(blob: &[u8]) -> Option<Option<Conduit>> {
    // Map to `Conduit` (Copy) inside the closure: the `&str` that
    // `prop_str` returns is tied to the walk callback's arguments
    // and cannot escape it (E0521).
    let mut found = None;
    narf_firmware_fdt::walk_nodes(blob, |path, props| {
        if found.is_none() && path.matches(&["psci"]) {
            found = Some(
                narf_firmware_fdt::prop_str(props, "method").and_then(psci::conduit_from_method),
            );
        }
    });
    found
}

/// Outcome of [`init_from_dtb`], for the boot log.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PsciBootReport {
    pub conduit: Conduit,
    pub method_found: bool,
    pub present: bool,
    pub version: (u16, u16),
    pub cpu_suspend: bool,
    pub cpu_on: bool,
}

/// Select the PSCI conduit from the DTB at `dtb_phys` (if any),
/// program it in `arch`, and negotiate PSCI version + features.
/// Must run before `start_aps` — CPU_ON follows the selected
/// conduit — and before the scheduler goes idle, so the standby
/// state can be registered when CPU_SUSPEND negotiates.
///
/// # Safety
/// `dtb_phys` must point at a bootloader-supplied DTB validated by
/// `boot::aarch64` (same contract as the CPU-count walk in
/// `bare_main`).
pub unsafe fn init_from_dtb(dtb_phys: Option<u64>) -> PsciBootReport {
    // SAFETY: DTB validated by boot/aarch64; `discover` caps the
    // read at MAX_DTB_BYTES.
    let blob =
        dtb_phys.and_then(|p| unsafe { narf_firmware_fdt::discover(p as usize, MAX_DTB_BYTES) });
    let node = blob.map(psci_node);
    let found = node.flatten().flatten();
    let conduit = found.unwrap_or(Conduit::Hvc);
    psci::set_conduit(conduit);
    let negotiated: InitReport = if node == Some(None) {
        psci::set_absent()
    } else {
        psci::init()
    };
    PsciBootReport {
        conduit,
        method_found: found.is_some(),
        present: negotiated.present,
        version: negotiated.version,
        cpu_suspend: negotiated.cpu_suspend,
        cpu_on: negotiated.cpu_on,
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    const FDT_BEGIN_NODE: u32 = 0x1;
    const FDT_END_NODE: u32 = 0x2;
    const FDT_PROP: u32 = 0x3;
    const FDT_END: u32 = 0x9;

    fn w32(buf: &mut [u8], off: usize, v: u32) -> usize {
        buf[off..off + 4].copy_from_slice(&v.to_be_bytes());
        off + 4
    }

    fn wbytes(buf: &mut [u8], off: usize, b: &[u8]) -> usize {
        buf[off..off + b.len()].copy_from_slice(b);
        off + b.len()
    }

    /// Build a minimal DTB: root + `/psci`, optionally carrying a
    /// `method` property with the given value. Returns the blob and
    /// its length.
    fn build_dtb(method: Option<&str>) -> ([u8; 128], usize) {
        let mut blob = [0u8; 128];
        let mut off = 40; // header
        off += 16; // mem-reservation terminator
        let off_struct = off;
        off = w32(&mut blob, off, FDT_BEGIN_NODE);
        off = wbytes(&mut blob, off, b"\0");
        off += 3; // root name "" + padding
        off = w32(&mut blob, off, FDT_BEGIN_NODE);
        off = wbytes(&mut blob, off, b"psci\0");
        off += 3; // "psci\0" + padding to 8
        if let Some(m) = method {
            off = w32(&mut blob, off, FDT_PROP);
            off = w32(&mut blob, off, m.len() as u32 + 1);
            off = w32(&mut blob, off, 0); // nameoff -> "method"
            off = wbytes(&mut blob, off, m.as_bytes());
            off = wbytes(&mut blob, off, b"\0");
            off += (4 - ((m.len() + 1) % 4)) % 4;
        }
        off = w32(&mut blob, off, FDT_END_NODE);
        off = w32(&mut blob, off, FDT_END_NODE);
        off = w32(&mut blob, off, FDT_END);
        let size_struct = off - off_struct;
        let off_strings = off;
        off = wbytes(&mut blob, off, b"method\0");
        let size_strings = off - off_strings;
        // Patch the header: magic, totalsize, off_dt_struct,
        // off_dt_strings, off_mem_rsvmap, version,
        // last_comp_version, boot_cpuid_phys, size_dt_strings,
        // size_dt_struct.
        w32(&mut blob, 0, 0xd00d_feed);
        w32(&mut blob, 4, off as u32);
        w32(&mut blob, 8, off_struct as u32);
        w32(&mut blob, 12, off_strings as u32);
        w32(&mut blob, 16, 40);
        w32(&mut blob, 20, 17);
        w32(&mut blob, 24, 16);
        w32(&mut blob, 28, 0);
        w32(&mut blob, 32, size_strings as u32);
        w32(&mut blob, 36, size_struct as u32);
        (blob, off)
    }

    fn smoke_psci_conduit_from_dtb() -> TestResult {
        let (blob, len) = build_dtb(Some("smc"));
        if conduit_from_dtb(&blob[..len]) != Some(Conduit::Smc) {
            return TestResult::Fail("method \"smc\" did not select Smc");
        }
        let (blob, len) = build_dtb(Some("hvc"));
        if conduit_from_dtb(&blob[..len]) != Some(Conduit::Hvc) {
            return TestResult::Fail("method \"hvc\" did not select Hvc");
        }
        let (blob, len) = build_dtb(Some("spin-table"));
        if conduit_from_dtb(&blob[..len]).is_some() {
            return TestResult::Fail("unknown method selected a conduit");
        }
        let (blob, len) = build_dtb(None);
        if conduit_from_dtb(&blob[..len]).is_some() {
            return TestResult::Fail("missing method selected a conduit");
        }
        if conduit_from_dtb(&[]).is_some() || conduit_from_dtb(&[0u8; 64]).is_some() {
            return TestResult::Fail("garbage blob selected a conduit");
        }
        // A node without a usable method still says PSCI exists; no node
        // at all (Raspberry Pi 4: spin table) is what `init_from_dtb`
        // records as absent without trapping.
        let (blob, len) = build_dtb(None);
        if psci_node(&blob[..len]) != Some(None) {
            return TestResult::Fail("/psci without method not seen as a node");
        }
        let no_psci = narf_firmware_fdt::pci::tests::build_tree(&[]);
        if psci_node(&no_psci).is_some() {
            return TestResult::Fail("tree without /psci reported a node");
        }
        TestResult::Pass
    }
    kernel_test_in!("frame/psci", smoke_psci_conduit_from_dtb);
}
