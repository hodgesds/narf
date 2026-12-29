// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Capability-scoped MMIO windows (#4016 MMIO boundary).
//!
//! Raw `ioremap(phys, len, attrs)` accepts any physical address,
//! including System RAM: a caller that derives `phys` from a device
//! register (a BAR, a DT `reg`, firmware tables) can be pointed at
//! kernel memory by a buggy or hostile device/firmware description,
//! and the mapping it gets back is a writable alias of that RAM.
//! Linux refuses `ioremap` of RAM outright (`ioremap_page_range`
//! checks `pfn_is_map_memory`); NARF historically kept a write-back
//! RAM alias for owned firmware windows, which made the boundary a
//! convention rather than a check.
//!
//! [`MmioWindow`] is the checked form: an unforgeable token (private
//! fields, no public constructor) minted only by
//! [`claim_device_window`] — which refuses any range intersecting
//! known System RAM — [`claim_firmware_window`], which refuses the RAM
//! the kernel uses but takes memory the firmware kept, or
//! [`claim_ram_window`], the explicit, greppable opt-in for owned
//! RAM windows, which may only be mapped write-back.
//! `ioremap_window` in each arch `ioremap` module consumes the token;
//! the raw entry point remains for TCB callers that already hold
//! equivalent authority, and new
//! device-derived mappings should go through the token.

/// What backs a claimed window.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MmioWindowClass {
    /// Device MMIO: verified disjoint from known System RAM.
    Device,
    /// Owned RAM/firmware window: write-back mappings only.
    Ram,
    /// Memory the firmware kept for itself or shares with a device: never
    /// a page the kernel allocates from. Pages the boot map calls ACPI RAM
    /// are mapped write-back whatever is asked for, like the direct map.
    Firmware,
}

/// Why a window claim was refused.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MmioClaimError {
    BadLen,
    /// The range intersects known System RAM (device claim), memory the
    /// kernel itself uses (firmware claim), or does not intersect System
    /// RAM at all (RAM claim — use a device claim).
    SystemRam,
}

/// A claimed physical window. Fields are private so the only way to
/// obtain one is a claim function that ran the RAM check.
#[derive(Copy, Clone, Debug)]
pub struct MmioWindow {
    phys: u64,
    len: u64,
    class: MmioWindowClass,
}

impl MmioWindow {
    pub fn phys(&self) -> u64 {
        self.phys
    }
    pub fn len(&self) -> u64 {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    pub fn class(&self) -> MmioWindowClass {
        self.class
    }
    /// A sub-window of this claim, or `None` if it escapes the claim.
    pub fn subwindow(&self, offset: u64, len: u64) -> Option<MmioWindow> {
        if len == 0 || offset.checked_add(len)? > self.len {
            return None;
        }
        Some(MmioWindow {
            phys: self.phys + offset,
            len,
            class: self.class,
        })
    }
}

/// Claim a device-MMIO window. Refuses ranges intersecting known
/// System RAM, so a BAR/DT/firmware-derived address cannot alias
/// kernel memory through the mapping this authorises.
///
/// # Safety
/// The caller must own the device window exclusively (or hold the
/// device capability that grants it); the check here is about *what
/// the range is*, not who may touch it.
pub unsafe fn claim_device_window(phys: u64, len: u64) -> Result<MmioWindow, MmioClaimError> {
    if len == 0 || phys.checked_add(len).is_none() {
        return Err(MmioClaimError::BadLen);
    }
    if crate::frame::system_ram_intersects(phys, len) {
        return Err(MmioClaimError::SystemRam);
    }
    Ok(MmioWindow {
        phys,
        len,
        class: MmioWindowClass::Device,
    })
}

/// Claim an owned RAM/firmware window (the explicit opt-in the raw
/// `ioremap` RAM alias used to grant silently). Mappable only
/// write-back, matching the direct map's memory type.
///
/// # Safety
/// The caller must own the RAM window exclusively for the mapping's
/// lifetime.
pub unsafe fn claim_ram_window(phys: u64, len: u64) -> Result<MmioWindow, MmioClaimError> {
    if len == 0 || phys.checked_add(len).is_none() {
        return Err(MmioClaimError::BadLen);
    }
    if !crate::frame::system_ram_intersects(phys, len) {
        return Err(MmioClaimError::SystemRam);
    }
    Ok(MmioWindow {
        phys,
        len,
        class: MmioWindowClass::Ram,
    })
}

/// Claim a window in memory the firmware kept back: a PCC subspace's
/// shared memory, a table the management firmware fills. Such memory may
/// be ACPI RAM, which [`claim_device_window`] refuses, but the address
/// still comes from a table or a mailbox, so a range that touches memory
/// the kernel allocates from, or the kernel's own image, is refused.
///
/// # Safety
/// As [`claim_device_window`]: the check says what the range is, not who
/// may touch it.
pub unsafe fn claim_firmware_window(phys: u64, len: u64) -> Result<MmioWindow, MmioClaimError> {
    if len == 0 || phys.checked_add(len).is_none() {
        return Err(MmioClaimError::BadLen);
    }
    if crate::frame::kernel_ram_intersects(phys, len) {
        return Err(MmioClaimError::SystemRam);
    }
    Ok(MmioWindow {
        phys,
        len,
        class: MmioWindowClass::Firmware,
    })
}
