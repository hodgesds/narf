// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/mediatek/mt76/. See LICENSES.md.

//! MediaTek MT7996 / MT7992 / MT7990 (Wi-Fi 7 AP) — admission only.
//!
//! Census slice for #3754: Linux has a full `mt7996` subdriver
//! (tri-radio AP, 320 MHz on MT7996, MCU WA/WM firmware, DMA/WED,
//! MLO); NARF had nothing — the crate was merely named `mt76` so
//! this family could land here. This module is the park-and-refuse
//! admission step, mirroring the ath12k admission precedent: it
//! classifies the PCI functions exactly as Linux does and refuses
//! probe, so no half-driver ever binds the hardware. It is
//! deliberately NOT registered in any PCI table yet; registration
//! arrives with the DMA/MCU slices (ranked in #3754).
//!
//! PCI identity, copied from Linux `mt7996/mt7996.h` and
//! `mt7996/pci.c` (`mt7996_pci_device_table` /
//! `mt7996_hif_device_table`, vendor `PCI_VENDOR_ID_MEDIATEK`
//! 0x14c3): each chipset exposes a primary function and a second
//! host-interface (HIF2) function, which Linux's probe parks
//! (`mt7996_pci_probe` returns early for the `_2` ids; the primary
//! claims HIF2 via `mt7996_pci_init_hif2`).

#![allow(dead_code)]

/// MediaTek PCI vendor id (`PCI_VENDOR_ID_MEDIATEK`).
pub const MTK_VENDOR: u16 = 0x14c3;
/// `MT7996_DEVICE_ID` — MT7996 primary function.
pub const MT7996_DEVICE_ID: u16 = 0x7990;
/// `MT7996_DEVICE_ID_2` — MT7996 HIF2 function.
pub const MT7996_DEVICE_ID_2: u16 = 0x7991;
/// `MT7992_DEVICE_ID` — MT7992 primary function.
pub const MT7992_DEVICE_ID: u16 = 0x7992;
/// `MT7992_DEVICE_ID_2` — MT7992 HIF2 function.
pub const MT7992_DEVICE_ID_2: u16 = 0x799a;
/// `MT7990_DEVICE_ID` — MT7990 primary function.
pub const MT7990_DEVICE_ID: u16 = 0x7993;
/// `MT7990_DEVICE_ID_2` — MT7990 HIF2 function.
pub const MT7990_DEVICE_ID_2: u16 = 0x799b;
/// `MT7996_MAX_RADIOS` (`mt7996/mt7996.h`).
pub const MT7996_MAX_RADIOS: usize = 3;

/// Which mt7996-family chipset a PCI function belongs to.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Chip {
    /// MT7996 (Filogic 880 class, 320 MHz).
    Mt7996,
    /// MT7992 (160 MHz).
    Mt7992,
    /// MT7990.
    Mt7990,
}

/// Role of one PCI function, as Linux's two device tables split it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Function {
    /// Primary function (`mt7996_pci_device_table`): owns probe.
    Primary(Chip),
    /// HIF2 function (`mt7996_hif_device_table`): parked by probe,
    /// claimed by the primary.
    Hif2(Chip),
}

/// Classify a PCI vendor/device pair; `None` for anything outside
/// the mt7996 family (including the MT7921/MT7925 ids the sibling
/// modules own).
pub const fn classify(vendor: u16, device: u16) -> Option<Function> {
    if vendor != MTK_VENDOR {
        return None;
    }
    match device {
        MT7996_DEVICE_ID => Some(Function::Primary(Chip::Mt7996)),
        MT7996_DEVICE_ID_2 => Some(Function::Hif2(Chip::Mt7996)),
        MT7992_DEVICE_ID => Some(Function::Primary(Chip::Mt7992)),
        MT7992_DEVICE_ID_2 => Some(Function::Hif2(Chip::Mt7992)),
        MT7990_DEVICE_ID => Some(Function::Primary(Chip::Mt7990)),
        MT7990_DEVICE_ID_2 => Some(Function::Hif2(Chip::Mt7990)),
        _ => None,
    }
}

/// Probe decision for an admitted function. Until the DMA/MCU
/// slices land every function is refused: a primary must not bind
/// without firmware/DMA ownership, and a HIF2 function must never
/// bind standalone (Linux parks it for the primary to claim).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ProbeDecision {
    /// Refuse: driver not implemented for this function yet.
    RefuseNotImplemented,
    /// Refuse: HIF2 is claimed by the primary, never probed alone.
    RefuseHif2Parked,
}

/// The admission decision for one PCI function, or `None` when the
/// function is not mt7996-family at all.
pub const fn probe_decision(vendor: u16, device: u16) -> Option<ProbeDecision> {
    match classify(vendor, device) {
        Some(Function::Primary(_)) => Some(ProbeDecision::RefuseNotImplemented),
        Some(Function::Hif2(_)) => Some(ProbeDecision::RefuseHif2Parked),
        None => None,
    }
}

#[cfg(feature = "builtin")]
mod tests;
