// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! PCI probe helpers for xHCI host controllers.
//!
//! The PCI class triple for an xHCI controller is `0x0C / 0x03 / 0x30`
//! (Serial Bus Controller / USB / xHCI). This module exposes the
//! constants + helpers for matching that triple.

#![allow(dead_code)]

/// PCI Base Class for Serial Bus Controllers.
pub const PCI_CLASS_SERIAL_BUS: u8 = 0x0C;
/// PCI Sub-Class for USB controllers.
pub const PCI_SUBCLASS_USB: u8 = 0x03;
/// PCI Prog-IF for xHCI.
pub const PCI_PROGIF_XHCI: u8 = 0x30;

/// Packed 24-bit class code (Class << 16 | Subclass << 8 | Prog-IF).
/// The standard PCI lspci notation: `0c0330`.
pub const PCI_CLASS_TRIPLE_XHCI: u32 = ((PCI_CLASS_SERIAL_BUS as u32) << 16)
    | ((PCI_SUBCLASS_USB as u32) << 8)
    | (PCI_PROGIF_XHCI as u32);

/// Return true if `class_triple` matches an xHCI controller.
pub const fn is_xhci_class(class_triple: u32) -> bool {
    (class_triple & 0x00FF_FFFF) == PCI_CLASS_TRIPLE_XHCI
}

/// TRBs a VIA VL805 may prefetch past the end of a transfer
/// ring segment (Linux `XHCI_TRB_OVERFETCH` in
/// `drivers/usb/host/xhci-pci.c`: up to four TRBs from the
/// next page even when the segment ends in a Link TRB on a
/// page boundary).
pub const VL805_TRB_OVERFETCH_TRBS: usize = 4;

/// Whether a transfer ring segment of `segment_trbs` TRBs in
/// an `alloc_bytes` allocation keeps the VL805's overfetch
/// inside the allocation, so no dummy page after the segment
/// (Linux's `XHCI_TRB_OVERFETCH` remedy) is needed. Linux
/// segments are a full page of TRBs and fail this; NARF's
/// 64-TRB rings in 4 KiB allocations pass it, and the driver
/// const-asserts that geometry where the ring size is set.
pub const fn transfer_ring_overfetch_safe(segment_trbs: usize, alloc_bytes: usize) -> bool {
    segment_trbs
        .saturating_add(VL805_TRB_OVERFETCH_TRBS)
        .saturating_mul(16)
        <= alloc_bytes
}

// Re-export the PCI driver registration entry point + the
// `is_probed` / controller-registry accessors so callers can see the
// full surface from `xhci::probe`.
pub use super::{
    controller_by_id, controllers, first_controller, is_probed, register_pci_driver, IS_PROBED,
};
