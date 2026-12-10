// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! IOAPIC (I/O Advanced Programmable Interrupt Controller)
//! programming primitives — clean-room.
//!
//! ## Sources (public only)
//!
//! - **ACPI Specification**, version 6.5, October 2022.
//!   <https://uefi.org/specs/ACPI/6.5/>
//!   - §5.2.12 (MADT) for IOAPIC discovery + ISA-override semantics
//!   - §5.2.9 (FADT.SCI_INT) for SCI routing requirements
//!     (level-triggered, active-low)
//! - **Intel 82093AA I/O Advanced Programmable Interrupt
//!   Controller (IOAPIC) Datasheet**, May 1996, document
//!   number 290566-001.
//!   <https://web.archive.org/web/20171128104420/https://pdos.csail.mit.edu/6.828/2016/readings/ia32/ioapic.pdf>
//!   - §3.0 (Memory Address Format / IOREGSEL + IOWIN)
//!   - §3.2 (Register list — IOAPICID / IOAPICVER / IOREDTBL[])
//!   - §3.2.4 (I/O Redirection Table layout)
//!
//! ## Register access
//!
//! Each IOAPIC sits at a 4 KiB MMIO window. Two registers live in
//! the window — IOREGSEL at offset 0x00 (write the index of the
//! register you want), IOWIN at offset 0x10 (then read or write
//! that register). IOREDTBL[N] is two 32-bit registers at indices
//! `0x10 + 2*N` (low) and `0x10 + 2*N + 1` (high).
//!
//! Locked across the [select, access] pair because the (REGSEL,
//! WIN) pair is shared state — concurrent CPUs would clobber the
//! select register. Single-CPU at boot today; the lock keeps the
//! shape correct for SMP.

#![cfg(target_arch = "x86_64")]

use core::sync::atomic::{AtomicU64, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

/// IOREGSEL offset — write the register index you want to touch.
const REG_IOREGSEL: u64 = 0x00;
/// IOWIN offset — read/write the register selected by IOREGSEL.
const REG_IOWIN: u64 = 0x10;

/// IOAPIC register indices we care about (Intel 82093AA §3.2).
const IDX_IOAPICID: u32 = 0x00;
const IDX_IOAPICVER: u32 = 0x01;
const IDX_IOREDTBL_BASE: u32 = 0x10;

/// Polarity bit position in IOREDTBL low dword. 0 = active-high,
/// 1 = active-low. ACPI requires active-low for SCI; ISA overrides
/// in MADT carry the polarity per pin in their flags field.
pub const POLARITY_HIGH: u32 = 0;
pub const POLARITY_LOW: u32 = 1 << 13;

/// Trigger-mode bit. 0 = edge-triggered, 1 = level-triggered.
/// SCI must be level-triggered.
pub const TRIGGER_EDGE: u32 = 0;
pub const TRIGGER_LEVEL: u32 = 1 << 15;

/// Mask bit. 1 = masked (no delivery).
pub const MASKED: u32 = 1 << 16;

/// Delivery mode FIXED (vector chosen by software, normal IDT
/// dispatch).
const DELIVERY_FIXED: u32 = 0 << 8;

/// Destination mode PHYSICAL (low byte of high dword == APIC ID).
const DEST_MODE_PHYS: u32 = 0 << 11;

/// Per-IOAPIC handle. Holds the MMIO base + the GSI range it
/// owns; the lock serialises (REGSEL, WIN) access pairs. Cloning
/// the handle is fine — the inner state is `Copy` and the lock
/// is keyed off the static.
#[derive(Copy, Clone, Debug)]
pub struct IoApicHandle {
    /// MMIO base — physical address, in the legacy MMIO hole below
    /// 4 GiB. Reached through the uncached `ioremap` window that
    /// [`mmio_base`] resolves on first use.
    pub base_phys: u64,
    /// First Global System Interrupt this IOAPIC owns.
    pub gsi_base: u32,
    /// Last GSI inclusive (`gsi_base + max_redir_entry`).
    pub gsi_end: u32,
}

/// Coarse lock around the (REGSEL, WIN) pair. One lock covers
/// every IOAPIC in the system because the few-microseconds
/// boot-time programming we do here doesn't justify per-IOAPIC
/// locks.
static IOAPIC_LOCK: IrqSafeSpinLock<()> = IrqSafeSpinLock::new(());

/// Probe the IOAPIC at `base_phys`. Reads IOAPICVER to determine
/// `max_redir_entry` (which `gsi_end` is computed from).
///
/// # Safety
/// `base_phys` must point at a real IOAPIC MMIO window the CPU
/// can reach. Identity-mapped + uncached on x86_64.
pub unsafe fn probe(base_phys: u64, gsi_base: u32) -> IoApicHandle {
    let _g = IOAPIC_LOCK.lock();
    // SAFETY: caller asserts MMIO window. Sequence is REGSEL
    // write → IOWIN read of IOAPICVER. High byte of returned
    // dword holds Maximum Redirection Entry (a 0-based index;
    // total entry count is +1).
    // SAFETY: Valid memory or trusted environment
    let ver = unsafe { read_reg_locked(base_phys, IDX_IOAPICVER) };
    let max_entry = (ver >> 16) & 0xFF;
    IoApicHandle {
        base_phys,
        gsi_base,
        gsi_end: gsi_base + max_entry,
    }
}

/// Interrupt-remapping hook for redirection entries: Linux's IR irq domain
/// beneath the IOAPIC domain (`ioapic_setup_msg_from_msi`). Given the
/// IOAPIC's MADT ID, the pin, the vector, the destination APIC ID and the
/// `POLARITY_* | TRIGGER_* | MASKED` flags, it sets up the remapping entry
/// and returns the remappable-format `(low, high)` words to program, or
/// `None` when it could not, in which case the route fails rather than
/// fall back to a compatibility-format entry remapping would block.
pub type RteRemap =
    fn(ioapic_id: u8, pin: u32, vector: u8, dest_apic: u32, flags: u32) -> Option<(u32, u32)>;

static RTE_REMAP: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Install the remapping hook (once, when interrupt remapping comes up).
/// Every later [`program_entry`] goes through it; entries programmed
/// before are converted by [`remap_existing`].
pub fn set_rte_remap(f: RteRemap) {
    RTE_REMAP.store(f as usize, Ordering::Release);
}

fn rte_remap() -> Option<RteRemap> {
    let p = RTE_REMAP.load(Ordering::Acquire);
    // SAFETY: only `set_rte_remap` stores, and only an `RteRemap`.
    (p != 0).then(|| unsafe { core::mem::transmute::<usize, RteRemap>(p) })
}

/// Whether redirection entries are programmed through a remapping hook.
pub fn remapped() -> bool {
    rte_remap().is_some()
}

/// MADT ID of the IOAPIC whose window is at `base_phys`.
fn ioapic_id_of(base_phys: u64) -> Option<u8> {
    let mut ioapics = [crate::IoApic::default(); crate::MAX_IOAPICS];
    let n = crate::copy_ioapics(&mut ioapics);
    ioapics[..n]
        .iter()
        .find(|io| io.address as u64 == base_phys)
        .map(|io| io.id)
}

/// Remappable-format bit of a redirection entry's high dword (bit 48 of
/// the entry; VT-d §5.1.5.1).
pub const RTE_HIGH_REMAPPABLE: u32 = 1 << 16;

/// Program redirection-table entry for `gsi` to deliver `vector`
/// to APIC id `dest_apic` with the given polarity + trigger mode
/// + mask state. Returns `false` if the GSI doesn't fall within
///   this IOAPIC's range, remapping is on and no entry could be set
///   up for it, or remapping is off and `dest_apic` does not fit the
///   entry's 8-bit destination field.
///
/// With interrupt remapping the entry is written in the form the
/// [`RteRemap`] hook returns, which keeps `vector` in bits 7:0 so the
/// local APIC's EOI broadcast still matches a level-triggered line.
///
/// `flags` is `POLARITY_* | TRIGGER_* | MASKED?` (bits 13/15/16).
/// Other bits in the low dword (vector, delivery mode, dest mode)
/// are filled in here.
///
/// # Safety
/// Caller asserts the IOAPIC is live + the vector is one
/// `narf_interrupts` is willing to dispatch.
pub unsafe fn program_entry(
    h: &IoApicHandle,
    gsi: u32,
    vector: u8,
    dest_apic: u32,
    flags: u32,
) -> bool {
    if gsi < h.gsi_base || gsi > h.gsi_end {
        return false;
    }
    let entry_index = gsi - h.gsi_base;
    let low_idx = IDX_IOREDTBL_BASE + 2 * entry_index;
    let high_idx = low_idx + 1;
    let (low, high) = match rte_remap() {
        // Called before IOAPIC_LOCK: the hook programs the remapping unit
        // and waits for its invalidation.
        Some(remap) => {
            let Some(id) = ioapic_id_of(h.base_phys) else {
                return false;
            };
            match remap(id, entry_index, vector, dest_apic, flags) {
                Some(words) => words,
                None => return false,
            }
        }
        // A compatibility-format entry names an 8-bit APIC ID (82093AA
        // §3.2.4); wider IDs are reachable only through remapping.
        None if dest_apic > 0xFF => return false,
        None => {
            let low = (vector as u32) | DELIVERY_FIXED | DEST_MODE_PHYS | (flags & 0x0001_F000);
            // Mask bit also lives in the low dword (bit 16).
            (low | (flags & MASKED), dest_apic << 24)
        }
    };

    let _g = IOAPIC_LOCK.lock();
    // Spec §3.2.4 recommends programming HIGH first then LOW so
    // the destination is in place before delivery is unmasked
    // (LOW bit 16 = mask). For our boot-time write the order is
    // not racy (single CPU, no IRQ in flight) but matching the
    // recommendation costs nothing.
    // SAFETY: caller-asserted live IOAPIC; locked.
    unsafe {
        write_reg_locked(h.base_phys, high_idx, high);
        write_reg_locked(h.base_phys, low_idx, low);
    }
    true
}

/// Mask a redirection-table entry without changing its other
/// fields. Useful for graceful disable on shutdown.
///
/// # Safety
/// Same as `program_entry`.
pub unsafe fn mask(h: &IoApicHandle, gsi: u32) {
    if gsi < h.gsi_base || gsi > h.gsi_end {
        return;
    }
    let entry_index = gsi - h.gsi_base;
    let low_idx = IDX_IOREDTBL_BASE + 2 * entry_index;
    let _g = IOAPIC_LOCK.lock();
    // SAFETY: caller-asserted live IOAPIC; locked.
    unsafe {
        let cur = read_reg_locked(h.base_phys, low_idx);
        write_reg_locked(h.base_phys, low_idx, cur | MASKED);
    }
}

/// Convert every redirection entry programmed before remapping came up to
/// the remappable format, through the [`RteRemap`] hook (Linux sets up
/// remapping before the IOAPICs, so it never needs this; NARF routes the
/// odd early line first). Entries with no vector (below 0x20, firmware
/// leftovers) are left alone, as are entries already remappable. An entry
/// the hook cannot remap is masked: in compatibility format it would be
/// blocked, or worse, bypass remapping. Returns `(converted, masked)`.
///
/// # Safety
/// MADT IOAPIC mappings must be initialized and live.
pub unsafe fn remap_existing() -> (u32, u32) {
    let Some(remap) = rte_remap() else {
        return (0, 0);
    };
    let mut ioapics = [crate::IoApic::default(); crate::MAX_IOAPICS];
    let n = crate::copy_ioapics(&mut ioapics);
    let (mut converted, mut masked) = (0, 0);
    for io in &ioapics[..n] {
        // SAFETY: IOAPIC base comes from the validated MADT.
        let h = unsafe { probe(io.address as u64, io.gsi_base) };
        for pin in 0..=(h.gsi_end - h.gsi_base) {
            let low_idx = IDX_IOREDTBL_BASE + 2 * pin;
            let (low, high) = {
                let _g = IOAPIC_LOCK.lock();
                // SAFETY: in-range entry, locked.
                unsafe {
                    (
                        read_reg_locked(h.base_phys, low_idx),
                        read_reg_locked(h.base_phys, low_idx + 1),
                    )
                }
            };
            if (low as u8) < 0x20 || high & RTE_HIGH_REMAPPABLE != 0 {
                continue;
            }
            let flags = low & (POLARITY_LOW | TRIGGER_LEVEL | MASKED);
            let words = remap(io.id, pin, low as u8, high >> 24, flags);
            let _g = IOAPIC_LOCK.lock();
            // SAFETY: as above. Masked first, so nothing is delivered
            // through a half-written entry.
            unsafe {
                write_reg_locked(h.base_phys, low_idx, low | MASKED);
                match words {
                    Some((new_low, new_high)) => {
                        write_reg_locked(h.base_phys, low_idx + 1, new_high);
                        write_reg_locked(h.base_phys, low_idx, new_low);
                        converted += 1;
                    }
                    None => masked += 1,
                }
            }
        }
    }
    (converted, masked)
}

// ── Locked register access ─────────────────────────────────────────
//
// Internal helpers — caller must hold `IOAPIC_LOCK`.

// ── MMIO windows ───────────────────────────────────────────────────
//
// The register window used to be reachable at its physical address
// through the low identity map. That mapping is gone, and MMIO must
// not be reached through the write-back direct map either, so each
// IOAPIC gets an uncached `ioremap` window, resolved on first use and
// cached here. Every caller holds `IOAPIC_LOCK`, so this table is
// only ever touched serially.

const MAX_IOAPICS: usize = 8;
static MMIO_PHYS: [AtomicU64; MAX_IOAPICS] = [const { AtomicU64::new(0) }; MAX_IOAPICS];
static MMIO_VIRT: [AtomicU64; MAX_IOAPICS] = [const { AtomicU64::new(0) }; MAX_IOAPICS];

/// Virtual base of `base_phys`'s register window, mapping it on first
/// use. Returns 0 if the mapping fails or the table is full; callers
/// degrade to a no-op rather than touch a bad pointer.
fn mmio_base(base_phys: u64) -> u64 {
    for slot in 0..MAX_IOAPICS {
        match MMIO_PHYS[slot].load(Ordering::Relaxed) {
            p if p == base_phys => return MMIO_VIRT[slot].load(Ordering::Relaxed),
            0 => {
                // SAFETY: an IOAPIC register window reported by the MADT,
                // owned by us and mapped uncached.
                let Ok(m) = (unsafe {
                    narf_memory::ioremap::ioremap(
                        base_phys,
                        0x1000,
                        narf_memory::ioremap::MmioAttrs::Device,
                    )
                }) else {
                    return 0;
                };
                MMIO_VIRT[slot].store(m.virt, Ordering::Relaxed);
                MMIO_PHYS[slot].store(base_phys, Ordering::Relaxed);
                return m.virt;
            }
            _ => {}
        }
    }
    0
}

#[inline]
unsafe fn read_reg_locked(base_phys: u64, index: u32) -> u32 {
    let base = mmio_base(base_phys);
    if base == 0 {
        return 0;
    }
    // SAFETY: caller-asserted live IOAPIC + locked. REGSEL + IOWIN are both
    // naturally aligned 32-bit MMIO registers inside the mapped window.
    unsafe {
        core::ptr::write_volatile((base + REG_IOREGSEL) as *mut u32, index);
        core::ptr::read_volatile((base + REG_IOWIN) as *const u32)
    }
}

#[inline]
unsafe fn write_reg_locked(base_phys: u64, index: u32, value: u32) {
    let base = mmio_base(base_phys);
    if base == 0 {
        return;
    }
    // SAFETY: caller-asserted live IOAPIC + locked; both registers are
    // naturally aligned inside the mapped window.
    unsafe {
        core::ptr::write_volatile((base + REG_IOREGSEL) as *mut u32, index);
        core::ptr::write_volatile((base + REG_IOWIN) as *mut u32, value);
    }
}

/// One saved redirection-table entry ([`save_all`]).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SavedEntry {
    pub base_phys: u64,
    pub index: u32,
    pub low: u32,
    pub high: u32,
}

/// Every known IOAPIC's redirection table, appended to `out`: Linux's
/// `save_ioapic_entries` for `ioapic_suspend`. A restored hibernation image
/// runs on the routing the boot kernel programmed, whose vectors are its
/// own. `out` must have the capacity reserved: this may run with
/// interrupts off.
///
/// # Safety
/// Every IOAPIC this module mapped is live.
pub unsafe fn save_all(out: &mut alloc::vec::Vec<SavedEntry>) {
    let _g = IOAPIC_LOCK.lock();
    for phys in &MMIO_PHYS {
        let base_phys = phys.load(Ordering::Relaxed);
        if base_phys == 0 {
            continue;
        }
        // SAFETY: a mapped IOAPIC; locked.
        let entries = (unsafe { read_reg_locked(base_phys, IDX_IOAPICVER) } >> 16) & 0xFF;
        for index in 0..=entries {
            let low_idx = IDX_IOREDTBL_BASE + 2 * index;
            if out.len() == out.capacity() {
                return;
            }
            // SAFETY: as above.
            let (low, high) = unsafe {
                (
                    read_reg_locked(base_phys, low_idx),
                    read_reg_locked(base_phys, low_idx + 1),
                )
            };
            out.push(SavedEntry {
                base_phys,
                index,
                low,
                high,
            });
        }
    }
}

/// Write back what [`save_all`] saved, each entry masked first so nothing
/// is delivered through half of it (`restore_ioapic_entries`).
///
/// # Safety
/// The IOAPICs are the ones saved, interrupts are off.
pub unsafe fn restore_all(saved: &[SavedEntry]) {
    let _g = IOAPIC_LOCK.lock();
    for e in saved {
        let low_idx = IDX_IOREDTBL_BASE + 2 * e.index;
        // SAFETY: the caller's contract; locked.
        unsafe {
            write_reg_locked(e.base_phys, low_idx, e.low | MASKED);
            write_reg_locked(e.base_phys, low_idx + 1, e.high);
            write_reg_locked(e.base_phys, low_idx, e.low);
        }
    }
}

/// Read IOAPICID — the high 4 bits of register 0 hold the chip's
/// APIC ID (Intel 82093AA §3.2.1). Mostly diagnostic.
///
/// # Safety
/// Caller-asserted live IOAPIC.
pub unsafe fn read_id(h: &IoApicHandle) -> u8 {
    let _g = IOAPIC_LOCK.lock();
    // SAFETY: locked.
    let v = unsafe { read_reg_locked(h.base_phys, IDX_IOAPICID) };
    ((v >> 24) & 0x0F) as u8
}

/// One-stop GSI → vector router: walks the MADT-discovered IOAPICs,
/// finds the one whose range covers `gsi`, probes it, and programs
/// its redirection-table entry to deliver `vector` to `dest_apic`
/// with the given polarity / trigger / mask flags. Returns `true`
/// on success.
///
/// Replaces the per-driver pattern of (probe IOAPIC, find covering,
/// call program_entry) — used by `narf-drivers-platform::ec`'s SCI
/// install and by the xHCI INTx fallback. Constants for `flags` live
/// in this module: `POLARITY_*`, `TRIGGER_*`, `MASKED`.
///
/// # Safety
/// Caller asserts `vector` is one `narf_interrupts` is willing to
/// dispatch (typically freshly allocated via `vector::alloc`), and
/// that the corresponding handler is installed before this routes
/// the line — otherwise the next IRQ delivery hits an unconfigured
/// dispatch slot.
pub unsafe fn route_gsi_to_vector(gsi: u32, vector: u8, dest_apic: u32, flags: u32) -> bool {
    let mut ioapics = [crate::IoApic::default(); crate::MAX_IOAPICS];
    let n = crate::copy_ioapics(&mut ioapics);
    for io in &ioapics[..n] {
        // SAFETY: IOAPIC base from a checksummed MADT.
        let h = unsafe { probe(io.address as u64, io.gsi_base) };
        if gsi >= h.gsi_base && gsi <= h.gsi_end {
            // SAFETY: handle freshly probed; caller asserts vector
            // + handler readiness.
            // SAFETY: Valid memory or trusted environment
            return unsafe { program_entry(&h, gsi, vector, dest_apic, flags) };
        }
    }
    false
}

/// Set or clear the redirection-entry mask of `gsi` in whichever MADT
/// IOAPIC owns it, leaving vector, destination, polarity and trigger
/// unchanged. Returns `false` outside every MADT range. Safe to call from
/// hard-IRQ context: `IOAPIC_LOCK` is IRQ-safe and no allocation occurs.
///
/// A level-triggered line masked here stays asserted at the pin; after
/// the local-APIC EOI clears Remote IRR, unmasking a still-asserted line
/// delivers it again (Linux `mask_ioapic_irq`/`unmask_ioapic_irq` used by
/// `handle_fasteoi_irq` for `IRQF_ONESHOT`).
///
/// # Safety
/// MADT IOAPIC mappings must be initialized and live; the caller owns the
/// route's mask state.
pub unsafe fn set_gsi_masked(gsi: u32, masked: bool) -> bool {
    let mut ioapics = [crate::IoApic::default(); crate::MAX_IOAPICS];
    let n = crate::copy_ioapics(&mut ioapics);
    for io in &ioapics[..n] {
        // SAFETY: IOAPIC base comes from the validated MADT.
        let h = unsafe { probe(io.address as u64, io.gsi_base) };
        if gsi >= h.gsi_base && gsi <= h.gsi_end {
            let index = IDX_IOREDTBL_BASE + 2 * (gsi - h.gsi_base);
            let _guard = IOAPIC_LOCK.lock();
            // SAFETY: in-range redirection entry, selector/window pair locked.
            unsafe {
                let low = read_reg_locked(h.base_phys, index);
                let low = if masked { low | MASKED } else { low & !MASKED };
                write_reg_locked(h.base_phys, index, low);
            }
            return true;
        }
    }
    false
}

/// Mask every unmasked redirection entry that delivers `vector`, in every
/// MADT IOAPIC, leaving the rest of each entry unchanged; returns how many
/// were masked. Linux `mask_ioapic_irq` for the line behind an interrupt the
/// spurious-IRQ detector disables (`note_interrupt`): the dispatch layer
/// knows only the vector, so it finds the pin by its programmed vector.
/// Safe from hard-IRQ context, as [`set_gsi_masked`].
///
/// # Safety
/// MADT IOAPIC mappings must be initialized and live, and the caller must
/// own the decision to silence every line routed to `vector`.
pub unsafe fn mask_entries_for_vector(vector: u8) -> u32 {
    let mut ioapics = [crate::IoApic::default(); crate::MAX_IOAPICS];
    let n = crate::copy_ioapics(&mut ioapics);
    let mut masked = 0;
    for io in &ioapics[..n] {
        // SAFETY: IOAPIC base comes from the validated MADT.
        let h = unsafe { probe(io.address as u64, io.gsi_base) };
        let _guard = IOAPIC_LOCK.lock();
        for gsi in h.gsi_base..=h.gsi_end {
            let index = IDX_IOREDTBL_BASE + 2 * (gsi - h.gsi_base);
            // SAFETY: in-range redirection entry, selector/window pair locked.
            unsafe {
                let low = read_reg_locked(h.base_phys, index);
                if low as u8 == vector && low & MASKED == 0 {
                    write_reg_locked(h.base_phys, index, low | MASKED);
                    masked += 1;
                }
            }
        }
    }
    masked
}

/// Read the existing routing of a GSI without reprogramming it. Drivers use
/// this to join a shared level-triggered line instead of stealing its vector.
/// Returns `(vector, destination_apic, low_dword)` or None outside MADT ranges.
/// A remapped entry names its destination in the remapping entry, not here:
/// the destination reads as the entry's index bits.
///
/// # Safety
/// MADT IOAPIC mappings must be initialized and live.
pub unsafe fn gsi_route(gsi: u32) -> Option<(u8, u8, u32)> {
    let mut ioapics = [crate::IoApic::default(); crate::MAX_IOAPICS];
    let n = crate::copy_ioapics(&mut ioapics);
    for io in &ioapics[..n] {
        // SAFETY: IOAPIC base comes from the validated MADT.
        let h = unsafe { probe(io.address as u64, io.gsi_base) };
        if gsi >= h.gsi_base && gsi <= h.gsi_end {
            let index = IDX_IOREDTBL_BASE + 2 * (gsi - h.gsi_base);
            let _guard = IOAPIC_LOCK.lock();
            // SAFETY: in-range redirection entry, selector/window pair locked.
            let (low, high) = unsafe {
                (
                    read_reg_locked(h.base_phys, index),
                    read_reg_locked(h.base_phys, index + 1),
                )
            };
            return Some((low as u8, (high >> 24) as u8, low));
        }
    }
    None
}
