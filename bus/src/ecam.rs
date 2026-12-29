// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! ECAM segment mappings.
//!
//! PCIe configuration space is MMIO. It used to be reached by casting the
//! ACPI-described physical address straight to a pointer, which worked only
//! because the kernel identity-mapped low memory. That identity map is being
//! removed (it is what made ordinary `gcc -static` binaries unloadable, and
//! it silently absorbed a whole class of physical-address-dereference bugs),
//! so config space now goes through `ioremap` like any other device window.
//!
//! `BusDevice::cfg_phys` deliberately stays PHYSICAL: it is what firmware and
//! ACPI describe, and what gets handed back out in diagnostics. Translation
//! to a usable pointer happens here, at dereference time — the same split
//! Linux draws with `pci_ecam_map_bus()`.
//!
//! Segments are mapped once and looked up by a linear scan of at most
//! [`MAX_SEGMENTS`] entries, which is cheaper than the MMIO access it guards.
//! A segment may instead be an indexed window (Broadcom STB) whose
//! ECAM-shaped keys `ptr_for` translates through an index/data register
//! pair; see [`Indexed`].

use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::ioremap::{ioremap, MmioAttrs};
use narf_memory::PhysAddr;

/// Firmware advertising more than this many ECAM segments is not something
/// this kernel has ever seen; the excess is refused rather than silently
/// left unmapped, so a config access can never fall back to a raw physical
/// dereference.
const MAX_SEGMENTS: usize = 8;

/// An indexed config window (Broadcom STB, `crate::brcmstb`): the
/// segment's `phys` range is an ECAM-shaped synthetic key space
/// (`base + bus<<20 | dev<<15 | fn<<12`), not a dereferenceable
/// window. Root-bus function 0 is the controller register block at
/// `virt`; downstream functions are reached by programming the
/// index register and accessing the data window, and only while
/// the link-status bits in `link_mask` are all set (the access
/// aborts the CPU with the link down — Linux `brcm_pcie_map_bus`
/// refuses it the same way).
///
/// Serialization caveat: `ptr_for` programs the index register and
/// returns a pointer the caller dereferences after this lock is
/// dropped, so two CPUs racing config accesses to different
/// downstream functions could interleave index and data. Boot and
/// probe access is BSP-serial; a locked `pci_ops`-style accessor
/// held across the dereference is the eventual fix.
#[derive(Copy, Clone)]
struct Indexed {
    index_off: u64,
    data_off: u64,
    status_off: u64,
    link_mask: u32,
}

#[derive(Copy, Clone)]
struct Segment {
    phys: u64,
    virt: u64,
    len: u64,
    indexed: Option<Indexed>,
}

static SEGMENTS: IrqSafeSpinLock<[Option<Segment>; MAX_SEGMENTS]> =
    IrqSafeSpinLock::new([None; MAX_SEGMENTS]);

/// Map an ECAM segment. Idempotent: a segment already covering `[base, base +
/// len)` is left alone, so repeated enumeration does not leak VA space.
///
/// # Safety
/// `base`/`len` must name a real ECAM window the caller owns.
pub unsafe fn map_segment(base: PhysAddr, len: u64) -> bool {
    if len == 0 {
        return false;
    }
    narf_memory::iomem::note_fixed(base.raw(), len, "PCI ECAM");
    let mut g = SEGMENTS.lock();
    for slot in g.iter().flatten() {
        if base.raw() >= slot.phys && base.raw() + len <= slot.phys + slot.len {
            return true;
        }
    }
    // SAFETY: caller's contract; ECAM is Device memory (uncached) — the
    // write-back direct map would be wrong for config space.
    let mapping = match unsafe { ioremap(base.raw(), len, MmioAttrs::Device) } {
        Ok(m) => m,
        Err(_) => return false,
    };
    for slot in g.iter_mut() {
        if slot.is_none() {
            *slot = Some(Segment {
                phys: base.raw(),
                virt: mapping.virt,
                len,
                indexed: None,
            });
            return true;
        }
    }
    false
}

/// Register an indexed config window (see [`Indexed`]) over the
/// ECAM-shaped key space `[base, base + len)`. `va` is the mapped
/// controller register block; the offsets name its index, data and
/// link-status registers. Idempotent for an identical registration.
///
/// # Safety
/// `base` must be the controller's physical base (the synthetic
/// keys are minted from it), `va` its live Device mapping, and the
/// offsets its documented registers. The mapping must outlive the
/// registration (in practice, the kernel).
pub unsafe fn map_indexed_segment(
    base: PhysAddr,
    len: u64,
    va: u64,
    index_off: u64,
    data_off: u64,
    status_off: u64,
    link_mask: u32,
) -> bool {
    if len == 0 || va == 0 {
        return false;
    }
    let indexed = Indexed {
        index_off,
        data_off,
        status_off,
        link_mask,
    };
    let mut g = SEGMENTS.lock();
    for slot in g.iter().flatten() {
        if slot.phys == base.raw() && slot.len >= len && slot.indexed.is_some() {
            return true;
        }
    }
    for slot in g.iter_mut() {
        if slot.is_none() {
            *slot = Some(Segment {
                phys: base.raw(),
                virt: va,
                len,
                indexed: Some(indexed),
            });
            return true;
        }
    }
    false
}

/// Dereferenceable pointer for a config-space address, or `None` if no mapped
/// segment covers it.
///
/// Callers treat `None` as "no device" (all-ones), matching how a config read
/// of an absent slot already behaves. Returning `None` rather than falling
/// back to `phys as *mut _` is the point: a missing mapping must not silently
/// become a wild dereference.
#[inline]
/// Virtual address `phys` maps to inside its registered ECAM window,
/// or `None` if no segment covers it. Lets a caller rebase a whole
/// run of config-space arithmetic onto the mapped window once,
/// instead of translating every individual register offset.
pub fn va_for(phys: PhysAddr) -> Option<u64> {
    ptr_for(phys, 0).map(|p| p as u64)
}

pub fn ptr_for(phys: PhysAddr, offset: u64) -> Option<*mut u8> {
    let target = phys.raw().checked_add(offset)?;
    let g = SEGMENTS.lock();
    for slot in g.iter().flatten() {
        if target >= slot.phys && target < slot.phys + slot.len {
            let off = target - slot.phys;
            let Some(indexed) = slot.indexed else {
                return Some((slot.virt + off) as *mut u8);
            };
            // Indexed window: decode the ECAM-shaped key.
            let bus = off >> 20;
            let devfn = (off >> 12) & 0xff;
            let reg = off & 0xfff;
            if bus == 0 {
                // Root complex registers; only devfn 0 exists.
                if devfn != 0 {
                    return None;
                }
                return Some((slot.virt + reg) as *mut u8);
            }
            // SAFETY: `virt` is the controller mapping the
            // registration contract guarantees; status/index are
            // its documented registers.
            let status = unsafe { narf_arch::mmio::read32(slot.virt + indexed.status_off) };
            if status & indexed.link_mask != indexed.link_mask {
                return None;
            }
            let index = ((bus as u32) << 20) | ((devfn as u32) << 12);
            // SAFETY: same register block.
            unsafe { narf_arch::mmio::write32(slot.virt + indexed.index_off, index) };
            return Some((slot.virt + indexed.data_off + reg) as *mut u8);
        }
    }
    None
}

/// Test hook: forget every mapping so a unit test can re-register.
#[cfg(feature = "kernel-test")]
pub fn __reset_for_test() {
    *SEGMENTS.lock() = [None; MAX_SEGMENTS];
}

/// Scoped config-space fixtures. The owned RAM must outlive the guard;
/// dropping the guard restores the real ECAM registrations before it is freed.
#[cfg(feature = "kernel-test")]
pub struct TestWindows([Option<Segment>; MAX_SEGMENTS]);

#[cfg(feature = "kernel-test")]
impl core::fmt::Debug for TestWindows {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("TestWindows")
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "kernel-test")]
impl Drop for TestWindows {
    fn drop(&mut self) {
        *SEGMENTS.lock() = self.0;
    }
}

/// # Safety
/// Every pointer must cover its declared length until the returned guard is
/// dropped. Run only with exclusive ownership of the test's PCI registry.
#[cfg(feature = "kernel-test")]
pub unsafe fn __test_windows(windows: &[(PhysAddr, *mut u8, u64)]) -> TestWindows {
    assert!(windows.len() <= MAX_SEGMENTS);
    let mut segments = SEGMENTS.lock();
    let restore = TestWindows(*segments);
    *segments = [None; MAX_SEGMENTS];
    for (slot, &(phys, ptr, len)) in segments.iter_mut().zip(windows) {
        *slot = Some(Segment {
            phys: phys.raw(),
            virt: ptr as u64,
            len,
            indexed: None,
        });
    }
    restore
}
