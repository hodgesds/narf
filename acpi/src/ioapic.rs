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

use core::sync::atomic::{AtomicU32, AtomicU64, AtomicU8, Ordering};

use narf_lib::sync::SharedRegistryLock;

/// IOREGSEL offset — write the register index you want to touch.
const REG_IOREGSEL: u64 = 0x00;
/// IOWIN offset — read/write the register selected by IOREGSEL.
const REG_IOWIN: u64 = 0x10;
/// EOI register, from IOAPIC version 0x20 (Linux `struct io_apic.eoi`).
const REG_EOI: u64 = 0x40;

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
static IOAPIC_LOCK: SharedRegistryLock<()> = SharedRegistryLock::new(());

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
/// [`RteRemap`] hook returns. Its bits 7:0 are `vector` (VT-d), so the
/// local APIC's EOI broadcast still matches a level-triggered line, or a
/// remapping index (AMD-Vi): then the real vector is kept here for
/// [`gsi_route`] and [`mask_entries_for_vector`], and [`eoi_vector`] EOIs
/// a level-triggered line at the IOAPIC.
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
    note_pin_locked(h.base_phys, entry_index, vector, low);
    // SAFETY: caller-asserted live IOAPIC; locked.
    unsafe {
        write_reg_locked(h.base_phys, high_idx, high);
        write_reg_locked(h.base_phys, low_idx, low);
    }
    true
}

/// Real vector of each IOAPIC pin (by window slot) whose redirection entry's
/// vector field carries a remapping index instead (AMD-Vi); 0 when the
/// field is the vector.
static PIN_VECTOR: [[AtomicU8; 256]; MAX_IOAPICS] =
    [const { [const { AtomicU8::new(0) }; 256] }; MAX_IOAPICS];

/// Vectors with a level-triggered pin in [`PIN_VECTOR`]: their EOI goes to
/// the IOAPIC too ([`eoi_vector`]). Only ever set; a stale bit costs a scan.
static EOI_VECTORS: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];

/// Record what `pin` of the IOAPIC at `base_phys` delivers, now that its
/// redirection entry's low dword is `low`. Caller holds `IOAPIC_LOCK`.
fn note_pin_locked(base_phys: u64, pin: u32, vector: u8, low: u32) {
    let Some(cell) = mmio_slot(base_phys).and_then(|s| PIN_VECTOR[s].get(pin as usize)) else {
        return;
    };
    if low as u8 == vector {
        cell.store(0, Ordering::Relaxed);
        return;
    }
    cell.store(vector, Ordering::Relaxed);
    if low & TRIGGER_LEVEL != 0 {
        EOI_VECTORS[usize::from(vector / 64)].fetch_or(1 << (vector % 64), Ordering::Release);
    }
}

/// The vector `pin` of the IOAPIC at `base_phys` delivers, its entry's low
/// dword being `low`. Caller holds `IOAPIC_LOCK`.
fn real_vector_locked(base_phys: u64, pin: u32, low: u32) -> u8 {
    mmio_slot(base_phys)
        .and_then(|s| PIN_VECTOR[s].get(pin as usize))
        .map(|c| c.load(Ordering::Relaxed))
        .filter(|&v| v != 0)
        .unwrap_or(low as u8)
}

/// Cached `IOAPICVER` of window slot `slot`. Caller holds `IOAPIC_LOCK`.
///
/// # Safety
/// The IOAPIC at `base_phys` is live.
unsafe fn version_locked(slot: usize, base_phys: u64) -> u32 {
    static VERSION: [AtomicU32; MAX_IOAPICS] = [const { AtomicU32::new(0) }; MAX_IOAPICS];
    let v = VERSION[slot].load(Ordering::Relaxed);
    if v != 0 {
        return v;
    }
    // SAFETY: the caller's contract; locked.
    let v = unsafe { read_reg_locked(base_phys, IDX_IOAPICVER) };
    VERSION[slot].store(v, Ordering::Relaxed);
    v
}

/// End of interrupt at the IOAPIC for every level-triggered pin delivering
/// `vector` whose redirection entry carries a remapping index (Linux
/// `ioapic_ir_ack_level` → `eoi_ioapic_pin`), after the local APIC's EOI.
/// The local APIC's EOI broadcast names `vector`, which no such entry
/// carries, so the entry's Remote IRR would stay set and the line would
/// never deliver again. From version 0x20 the IOAPIC's EOI register takes
/// the entry's vector field; an older one clears Remote IRR when the entry
/// is switched to edge and back (`__eoi_ioapic_pin`). One load for any
/// other vector; safe from hard-IRQ context.
pub fn eoi_vector(vector: u8) {
    if EOI_VECTORS[usize::from(vector / 64)].load(Ordering::Acquire) & (1 << (vector % 64)) == 0 {
        return;
    }
    let _g = IOAPIC_LOCK.lock();
    for (slot, phys) in MMIO_PHYS.iter().enumerate() {
        let base_phys = phys.load(Ordering::Relaxed);
        if base_phys == 0 {
            continue;
        }
        // SAFETY: a mapped IOAPIC; locked.
        let ver = unsafe { version_locked(slot, base_phys) };
        let pins = (((ver >> 16) & 0xff) + 1) as usize;
        for (pin, cell) in PIN_VECTOR[slot].iter().enumerate().take(pins) {
            if cell.load(Ordering::Relaxed) != vector {
                continue;
            }
            let low_idx = IDX_IOREDTBL_BASE + 2 * pin as u32;
            // SAFETY: an in-range entry of a mapped IOAPIC; locked.
            unsafe {
                let low = read_reg_locked(base_phys, low_idx);
                if low & TRIGGER_LEVEL == 0 {
                    continue;
                }
                if (ver & 0xff) >= 0x20 {
                    write_eoi_locked(base_phys, low & 0xff);
                } else {
                    write_reg_locked(base_phys, low_idx, (low | MASKED) & !TRIGGER_LEVEL);
                    write_reg_locked(base_phys, low_idx, low);
                }
            }
        }
    }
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

/// Mask the inherited redirection entries `read`/`write` expose, pin by
/// pin, returning how many were newly masked. Already-masked entries are
/// never rewritten; every other field (vector, destination, polarity,
/// trigger) is preserved exactly, so a later [`program_entry`] starts
/// from the handed-off routing rather than a half-cleared entry.
fn park_entries(
    entries: u32,
    mut read: impl FnMut(u32) -> u32,
    mut write: impl FnMut(u32, u32),
) -> u32 {
    let mut parked = 0;
    for pin in 0..entries {
        let low = read(pin);
        if low & MASKED == 0 {
            write(pin, low | MASKED);
            parked += 1;
        }
    }
    parked
}

/// Park every inherited redirection entry of every MADT IOAPIC: mask
/// each entry the previous kernel (Linux, an earlier NARF, or firmware)
/// left unmasked, returning how many were newly masked (#4268).
///
/// Redirection entries survive a kexec handoff exactly as config space
/// does. An entry the source kernel left unmasked names its vector and
/// destination APIC; a level line asserted before this kernel routes
/// the pin — or an edge arriving in the window before probe — delivers
/// to that inherited vector, colliding with whatever this kernel later
/// allocates there. Parking bus mastering and MSI/MSI-X (#4243, #4271)
/// does not stop INTx lines through the IOAPIC. Masking here is
/// source-agnostic by design: it must not assume the source kernel
/// quiesced anything, which is what makes the same sweep correct for
/// Linux→NARF and NARF→NARF. Every route this kernel wants is
/// reprogrammed whole by [`program_entry`] / [`route_gsi_to_vector`]
/// before it is unmasked, so nothing legitimate is lost.
///
/// Call once, right after the MADT parse publishes the IOAPIC list and
/// before any route is programmed; a later call would mask live routes.
///
/// # Safety
/// MADT IOAPIC mappings must be initialized and live, and no route this
/// kernel programmed may be live yet.
pub unsafe fn park_inherited() -> u32 {
    let mut ioapics = [crate::IoApic::default(); crate::MAX_IOAPICS];
    let n = crate::copy_ioapics(&mut ioapics);
    let mut parked = 0;
    for io in &ioapics[..n] {
        // SAFETY: IOAPIC base comes from the validated MADT.
        let h = unsafe { probe(io.address as u64, io.gsi_base) };
        let _g = IOAPIC_LOCK.lock();
        parked += park_entries(
            h.gsi_end - h.gsi_base + 1,
            // SAFETY: in-range entry of a live IOAPIC; locked.
            |pin| unsafe { read_reg_locked(h.base_phys, IDX_IOREDTBL_BASE + 2 * pin) },
            // SAFETY: as above.
            |pin, low| unsafe { write_reg_locked(h.base_phys, IDX_IOREDTBL_BASE + 2 * pin, low) },
        );
    }
    parked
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
                        note_pin_locked(h.base_phys, pin, low as u8, new_low);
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
    mmio_slot(base_phys).map_or(0, |slot| MMIO_VIRT[slot].load(Ordering::Relaxed))
}

/// Slot of `base_phys` in the window table, mapping it on first use;
/// `None` if the mapping fails or the table is full.
fn mmio_slot(base_phys: u64) -> Option<usize> {
    for slot in 0..MAX_IOAPICS {
        match MMIO_PHYS[slot].load(Ordering::Relaxed) {
            p if p == base_phys => return Some(slot),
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
                    return None;
                };
                MMIO_VIRT[slot].store(m.virt, Ordering::Relaxed);
                MMIO_PHYS[slot].store(base_phys, Ordering::Relaxed);
                return Some(slot);
            }
            _ => {}
        }
    }
    None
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

/// Write the EOI register (version 0x20 and later).
#[inline]
unsafe fn write_eoi_locked(base_phys: u64, vector: u32) {
    let base = mmio_base(base_phys);
    if base == 0 {
        return;
    }
    // SAFETY: caller-asserted live IOAPIC + locked; the EOI register is a
    // naturally aligned 32-bit register inside the mapped window.
    unsafe { core::ptr::write_volatile((base + REG_EOI) as *mut u32, vector) }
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

/// Mask every redirection entry of every IOAPIC this module mapped (Linux
/// `mask_ioapic_entries`, which the restoring kernel's `lapic_suspend` runs
/// before it jumps into a hibernation image). [`restore_all`] puts back
/// what [`save_all`] saved.
///
/// # Safety
/// Every IOAPIC this module mapped is live.
pub unsafe fn mask_all() {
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
            // SAFETY: as above.
            unsafe {
                let low = read_reg_locked(base_phys, low_idx);
                if low & MASKED == 0 {
                    write_reg_locked(base_phys, low_idx, low | MASKED);
                }
            }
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
    // SAFETY: the caller's contract.
    unsafe { set_vector_masked(vector, true) }
}

/// [`mask_entries_for_vector`], or the reverse: set or clear the mask of every
/// redirection entry that delivers `vector` (`mask_ioapic_irq`,
/// `unmask_ioapic_irq`). Returns how many entries changed. A level-triggered
/// line that is still asserted is delivered again once unmasked.
///
/// # Safety
/// As [`mask_entries_for_vector`]; to unmask, the caller must have masked these
/// lines itself.
pub unsafe fn set_vector_masked(vector: u8, masked: bool) -> u32 {
    let mut changed = 0;
    // SAFETY: the caller's contract.
    unsafe {
        for_each_entry_of(vector, |base_phys, index, low| {
            let new = if masked { low | MASKED } else { low & !MASKED };
            if new != low {
                write_reg_locked(base_phys, index, new);
                changed += 1;
            }
        });
    }
    changed
}

/// Whether a redirection entry that delivers `vector` is level-triggered
/// (`irq_settings_is_level`). False for a vector no IOAPIC delivers.
///
/// # Safety
/// MADT IOAPIC mappings must be initialized and live.
pub unsafe fn vector_is_level(vector: u8) -> bool {
    let mut level = false;
    // SAFETY: the caller's contract; nothing is written.
    unsafe {
        for_each_entry_of(vector, |_, _, low| level |= low & TRIGGER_LEVEL != 0);
    }
    level
}

/// Call `f` with the IOAPIC, the register index and the low dword of every
/// redirection entry that delivers `vector`, under `IOAPIC_LOCK`.
///
/// # Safety
/// MADT IOAPIC mappings must be initialized and live. `f` must not take
/// `IOAPIC_LOCK`.
unsafe fn for_each_entry_of(vector: u8, mut f: impl FnMut(u64, u32, u32)) {
    let mut ioapics = [crate::IoApic::default(); crate::MAX_IOAPICS];
    let n = crate::copy_ioapics(&mut ioapics);
    for io in &ioapics[..n] {
        // SAFETY: IOAPIC base comes from the validated MADT.
        let h = unsafe { probe(io.address as u64, io.gsi_base) };
        let _guard = IOAPIC_LOCK.lock();
        for gsi in h.gsi_base..=h.gsi_end {
            let index = IDX_IOREDTBL_BASE + 2 * (gsi - h.gsi_base);
            // SAFETY: in-range redirection entry, selector/window pair locked.
            let low = unsafe { read_reg_locked(h.base_phys, index) };
            if real_vector_locked(h.base_phys, gsi - h.gsi_base, low) == vector {
                f(h.base_phys, index, low);
            }
        }
    }
}

/// Read the existing routing of a GSI without reprogramming it. Drivers use
/// this to join a shared level-triggered line instead of stealing its vector.
/// Returns `(vector, destination_apic, low_dword)` or None outside MADT ranges.
/// A remapped entry names its destination in the remapping entry, not here:
/// the destination reads as the entry's index bits. The vector is the one
/// delivered, also when the entry's vector field carries an index (AMD-Vi).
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
            let vector = real_vector_locked(h.base_phys, gsi - h.gsi_base, low);
            return Some((vector, (high >> 24) as u8, low));
        }
    }
    None
}

/// Fixture for [`park_entries`]: an inherited table mixing unmasked
/// level/low and edge/high entries with an already-masked one parks
/// exactly the unmasked entries, preserves every other field, and a
/// second sweep writes nothing (#4268).
fn smoke_ioapic_park_inherited_entries() -> narf_kernel_test::TestResult {
    // Pin 0: unmasked, level/low, vector 0x41. Pin 1: already masked.
    // Pin 2: unmasked, edge/high, vector 0x42.
    let lows = core::cell::RefCell::new([0x41 | POLARITY_LOW | TRIGGER_LEVEL, 0x40 | MASKED, 0x42]);
    let mut writes = 0u32;
    let parked = park_entries(
        3,
        |pin| lows.borrow()[pin as usize],
        |pin, low| {
            writes += 1;
            lows.borrow_mut()[pin as usize] = low;
        },
    );
    if parked != 2 || writes != 2 {
        return narf_kernel_test::TestResult::Fail(
            "park did not mask exactly the unmasked entries",
        );
    }
    if *lows.borrow()
        != [
            0x41 | POLARITY_LOW | TRIGGER_LEVEL | MASKED,
            0x40 | MASKED,
            0x42 | MASKED,
        ]
    {
        return narf_kernel_test::TestResult::Fail("park changed fields other than the mask");
    }
    let again = park_entries(3, |pin| lows.borrow()[pin as usize], |_, _| writes += 1);
    if again != 0 || writes != 2 {
        return narf_kernel_test::TestResult::Fail("second park sweep rewrote masked entries");
    }
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!("acpi/ioapic", smoke_ioapic_park_inherited_entries);
