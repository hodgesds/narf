// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The sized resources of each PCI function (`pci_dev::resource[]`).
//!
//! Linux sizes every BAR once, at enumeration (`__pci_read_base`), and
//! keeps the result in `struct resource`. NARF sizes them once, when the
//! function is first published in sysfs (the `resource` file's sizing
//! ritual); that projection records the ranges here so the consumers that
//! need sized resources — the `resource<N>` files and the VGA arbiter's
//! firmware-framebuffer match (`pci_find_resource`) — never touch the BARs
//! again.

use alloc::vec::Vec;

use narf_lib::sync::IrqSafeSpinLock;

use crate::addr::BusAddr;

/// `IORESOURCE_IO`.
pub const IORESOURCE_IO: u64 = 0x100;
/// `IORESOURCE_MEM`.
pub const IORESOURCE_MEM: u64 = 0x200;
/// `IORESOURCE_PREFETCH`.
pub const IORESOURCE_PREFETCH: u64 = 0x2000;
/// `IORESOURCE_MEM_64`.
pub const IORESOURCE_MEM_64: u64 = 0x0010_0000;

/// Index of the expansion ROM (`PCI_ROM_RESOURCE`).
pub const PCI_ROM_RESOURCE: usize = 6;

/// One resource: `[start, end]` and its `IORESOURCE_*` flags; all zero
/// when unassigned.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct PciResource {
    pub start: u64,
    pub end: u64,
    pub flags: u64,
}

impl PciResource {
    /// `resource_size` (`pci_resource_len`): 0 when unassigned.
    pub const fn len(&self) -> u64 {
        if self.end == 0 && self.start == 0 {
            0
        } else {
            self.end - self.start + 1
        }
    }

    /// No range.
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The six BARs and the ROM.
pub type Resources = [PciResource; 7];

static CACHE: IrqSafeSpinLock<Vec<(BusAddr, Resources)>> = IrqSafeSpinLock::new(Vec::new());

/// Record the function's sized resources (as the `resource` file shows
/// them; a re-publish replaces the record).
pub fn record(addr: BusAddr, res: Resources) {
    let mut g = CACHE.lock();
    match g.iter_mut().find(|(a, _)| *a == addr) {
        Some(e) => e.1 = res,
        None => g.push((addr, res)),
    }
}

/// The function's recorded resources.
pub fn resources(addr: BusAddr) -> Option<Resources> {
    CACHE
        .lock()
        .iter()
        .find(|(a, _)| *a == addr)
        .map(|(_, r)| *r)
}

/// `pci_find_resource`: the first function, in bus order, with a BAR
/// (not the ROM) that starts above zero and contains `[start, end]`.
pub fn find_resource(start: u64, end: u64) -> Option<BusAddr> {
    let cache = CACHE.lock().clone();
    for d in crate::registry::devices() {
        let Some((_, res)) = cache.iter().find(|(a, _)| *a == d.addr) else {
            continue;
        };
        if res[..PCI_ROM_RESOURCE]
            .iter()
            .any(|r| r.start != 0 && r.start <= start && end <= r.end)
        {
            return Some(d.addr);
        }
    }
    None
}

/// The function is gone (`pci_destroy_dev`).
pub(crate) fn forget(addr: BusAddr) {
    CACHE.lock().retain(|(a, _)| *a != addr);
}
