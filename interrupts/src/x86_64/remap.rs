// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Daniel Hodges
// Related Linux source (v7.4-rc5): drivers/iommu/irq_remapping.c,
//   arch/x86/kernel/apic/msi.c, arch/x86/kernel/apic/io_apic.c
//   (ioapic_setup_msg_from_msi), drivers/iommu/intel/irq_remapping.c and
//   drivers/iommu/amd/iommu.c (irq_remapping_alloc / _activate /
//   _set_affinity).
//   https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/iommu/irq_remapping.c

//! Interrupt remapping, the vendor-neutral half.
//!
//! With remapping on, a device's MSI no longer names a CPU and a vector:
//! it names an entry in a table the IOMMU owns (an IRTE), and the IOMMU
//! delivers what the entry says. That is what lets a device interrupt
//! reach a CPU whose x2APIC ID does not fit the 8 bits of a
//! compatibility-format MSI address, and it lets the IOMMU refuse a
//! message a device was never given (source-ID validation).
//!
//! The hardware half (Intel VT-d, AMD-Vi) lives in `narf-io` and
//! registers an [`IrChip`] here once its units are up ([`register`]).
//! Everything that composes an interrupt message goes through this
//! module: PCI MSI / MSI-X ([`compose_msi`]), the HPET's FSB messages,
//! and IOAPIC redirection entries (through the hook [`register`]
//! installs in `narf_acpi::ioapic`). Without a chip, [`compose_msi`]
//! returns the compatibility-format message, as before.
//!
//! Entries are kept per `(source, slot)`: an MSI-X table index, a block of
//! multi-message MSI vectors at slot 0, an IOAPIC pin, an HPET timer.
//! Composing the same slot again rewrites its entry in place (Linux
//! `irq_set_affinity` on an IR domain only touches the IRTE), so a
//! device's message never changes after it is first programmed.

use core::fmt::Write as _;

use narf_lib::sync::{IrqSafeSpinLock, OnceLock};

/// Who raises an interrupt: the requester the IOMMU checks it against.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IrSource {
    /// A PCI function's MSI or MSI-X. `rid` is `bus << 8 | devfn`.
    /// `exact`: its requests carry `rid` itself (a PCIe function, or one
    /// on a root bus). A conventional PCI function behind a bridge may
    /// reach the IOMMU under an alias on its bus instead (VT-d validates
    /// the bus only; Linux `set_msi_sid`).
    Pci { segment: u16, rid: u16, exact: bool },
    /// An IOAPIC, by MADT IOAPIC ID.
    Ioapic(u8),
    /// An HPET block, by HPET number.
    Hpet(u8),
}

/// An entry in one remapping unit's table.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct IrteRef {
    /// Chip-defined unit (VT-d DRHD; AMD-Vi interrupt table).
    pub unit: u32,
    pub index: u32,
}

/// What a remapping entry delivers.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct IrTarget {
    pub vector: u8,
    /// Destination APIC ID (physical destination mode, fixed delivery).
    pub dest: u32,
    /// Level-triggered (IOAPIC lines).
    pub level: bool,
}

/// Why an interrupt could not be remapped.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum IrError {
    /// No remapping unit covers the source.
    NoUnit,
    /// The unit's table has no free (aligned) run that large.
    NoSpace,
    /// The destination APIC ID does not fit the chip's destination field
    /// (8 bits without x2APIC mode), or no chip and it is above 255.
    Unreachable,
    /// The unit did not complete an invalidation.
    Hardware,
    /// Count not a power of two, or above 32.
    BadCount,
    /// Remapping is not enabled.
    Disabled,
}

/// The hardware half: one IOMMU vendor's remapping units.
pub trait IrChip: Sync {
    /// `"VT-d"`, `"AMD-Vi"`.
    fn name(&self) -> &'static str;
    /// Whether entries carry 32-bit (x2APIC) destinations.
    fn x2apic(&self) -> bool;
    /// The entry IOAPIC pin `pin` must use, when the chip fixes it.
    /// AMD-Vi: an IOAPIC's message carries its redirection entry's vector
    /// field as the entry index, so pin `n` sits at index `n` (Linux
    /// `irq_remapping_alloc`: `index = info->ioapic.pin`). `None`: any free
    /// entry (VT-d, whose remappable redirection entry names its index).
    fn ioapic_index(&self, pin: u32) -> Option<u32>;
    /// Whether some unit remaps `source`'s interrupts.
    fn covers(&self, source: IrSource) -> bool;
    /// Reserve `count` consecutive entries (a power of two, aligned to
    /// itself) for `source`, at `index` when given. Entries start not
    /// present.
    fn alloc(&self, source: IrSource, count: u32, index: Option<u32>) -> Result<IrteRef, IrError>;
    /// Clear and release `count` entries from `first`.
    fn free(&self, source: IrSource, first: IrteRef, count: u32);
    /// Make `at` present, delivering `target`, and invalidate any cached
    /// copy before returning.
    fn write(&self, source: IrSource, at: IrteRef, target: &IrTarget) -> Result<(), IrError>;
    /// The MSI address and data that select `first` (a multi-message MSI
    /// adds its message number to the data).
    fn msi_message(&self, first: IrteRef) -> (u64, u32);
    /// The IOAPIC redirection entry `(low, high)` that selects `first`
    /// for `vector`, with `flags` (`narf_acpi::ioapic` POLARITY_* /
    /// TRIGGER_* / MASKED). Bits 7:0 of `low` are `vector` (VT-d, so the
    /// local APIC's EOI broadcast still matches a level-triggered line) or
    /// the entry index (AMD-Vi; `narf_acpi::ioapic` then EOIs such a line
    /// at the IOAPIC, Linux `ioapic_ir_ack_level`).
    fn ioapic_rte(&self, first: IrteRef, vector: u8, flags: u32) -> (u32, u32);
    /// Re-enable the units after their registers were lost (S3 resume,
    /// a restored hibernation image); the tables in memory are intact.
    fn resume(&self) -> Result<(), IrError>;
    /// Turn remapping off on every unit (Linux `irq_remapping_disable`).
    /// [`IrChip::resume`] turns it back on.
    fn disable(&self);
    /// Remapping faults the units recorded so far (each is also logged).
    fn faults(&self) -> u64;
}

/// A run of entries for `count` slots from the key's slot.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Block {
    first: IrteRef,
    count: u32,
    level: bool,
}

/// The `(source, slot) -> entries` map: what each interrupt source was
/// given. A plain struct so tests can drive it against a model chip.
pub struct Registry {
    /// Arena-backed sorted table, not a heap map: binds grow it
    /// from bus/driver context (possibly inside a domain) and
    /// affinity moves read it from FRAME; a `BTreeMap` node
    /// allocated by the binder would key the registry to that
    /// domain. Kept sorted by `(source, slot)` so `find` keeps
    /// the map's range semantics; bind/retarget are cold paths.
    map: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<((IrSource, u32), Block)>>,
}

impl core::fmt::Debug for Registry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Registry")
            .field("blocks", &self.len())
            .finish()
    }
}

impl Default for Registry {
    fn default() -> Self {
        Self::new()
    }
}

impl Registry {
    pub const fn new() -> Self {
        Self {
            map: IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new()),
        }
    }

    /// The block holding `slot` of `source`, with the slot's offset in it.
    fn find(map: &[((IrSource, u32), Block)], source: IrSource, slot: u32) -> Option<(u32, Block)> {
        // Sorted table: the last entry at or below the key, as
        // the old map's `range(..=key).next_back()`.
        let &((s, base), ref b) = map
            .iter()
            .take_while(|(k, _)| *k <= (source, slot))
            .last()?;
        (s == source && slot < base + b.count).then_some((base, *b))
    }

    fn get(map: &[((IrSource, u32), Block)], key: (IrSource, u32)) -> Option<&Block> {
        map.iter().find(|(k, _)| *k == key).map(|(_, b)| b)
    }

    fn remove(
        map: &mut narf_lib::tcb_arena::TcbVec<((IrSource, u32), Block)>,
        key: (IrSource, u32),
    ) -> Option<Block> {
        let at = map.iter().position(|(k, _)| *k == key)?;
        Some(map.remove(at).1)
    }

    /// Entries for `count` slots of `source` from `slot`, written to
    /// deliver `vector + i` to `dest`: the existing block when it has the
    /// same shape (and, for `index`, sits there), else a new one, the old
    /// one released.
    pub fn bind(
        &self,
        chip: &dyn IrChip,
        source: IrSource,
        slot: u32,
        count: u32,
        index: Option<u32>,
        target: IrTarget,
    ) -> Result<IrteRef, IrError> {
        if !count.is_power_of_two() || count > 32 {
            return Err(IrError::BadCount);
        }
        if !chip.x2apic() && target.dest > 0xFF {
            return Err(IrError::Unreachable);
        }
        let mut map = self.map.lock();
        let reuse = match Self::get(&map, (source, slot)) {
            Some(b) if b.count == count && index.is_none_or(|i| i == b.first.index) => Some(*b),
            Some(b) => {
                let b = *b;
                Self::remove(&mut map, (source, slot));
                chip.free(source, b.first, b.count);
                None
            }
            None => None,
        };
        let block = match reuse {
            Some(b) => b,
            None => {
                // A new block must not overlap another of this source's.
                let end = slot + count;
                let clash: alloc::vec::Vec<(u32, Block)> = map
                    .iter()
                    .filter(|((s, base), b)| *s == source && *base < end && base + b.count > slot)
                    .map(|((_, base), b)| (*base, *b))
                    .collect();
                for (base, b) in clash {
                    Self::remove(&mut map, (source, base));
                    chip.free(source, b.first, b.count);
                }
                let first = chip.alloc(source, count, index)?;
                let b = Block {
                    first,
                    count,
                    level: target.level,
                };
                let at = map
                    .iter()
                    .position(|(k, _)| *k > (source, slot))
                    .unwrap_or(map.len());
                map.insert(at, ((source, slot), b));
                b
            }
        };
        for i in 0..count {
            let at = IrteRef {
                unit: block.first.unit,
                index: block.first.index + i,
            };
            let t = IrTarget {
                vector: target.vector.wrapping_add(i as u8),
                ..target
            };
            chip.write(source, at, &t)?;
        }
        if let Some((_, b)) = map.iter_mut().find(|(k, _)| *k == (source, slot)) {
            b.level = target.level;
        }
        Ok(block.first)
    }

    /// Point the entry of `slot` of `source` at `dest`/`vector`, keeping
    /// its trigger mode. The device's message is untouched.
    pub fn retarget(
        &self,
        chip: &dyn IrChip,
        source: IrSource,
        slot: u32,
        dest: u32,
        vector: u8,
    ) -> Result<(), IrError> {
        if !chip.x2apic() && dest > 0xFF {
            return Err(IrError::Unreachable);
        }
        let map = self.map.lock();
        let (base, b) = Self::find(&map, source, slot).ok_or(IrError::NoUnit)?;
        let at = IrteRef {
            unit: b.first.unit,
            index: b.first.index + (slot - base),
        };
        chip.write(
            source,
            at,
            &IrTarget {
                vector,
                dest,
                level: b.level,
            },
        )
    }

    /// Release the block holding `slot` of `source`.
    pub fn release(&self, chip: &dyn IrChip, source: IrSource, slot: u32) {
        let mut map = self.map.lock();
        if let Some((base, b)) = Self::find(&map, source, slot) {
            Self::remove(&mut map, (source, base));
            chip.free(source, b.first, b.count);
        }
    }

    /// Release every block of `source`.
    pub fn release_source(&self, chip: &dyn IrChip, source: IrSource) {
        let mut map = self.map.lock();
        let keys: alloc::vec::Vec<(IrSource, u32)> = map
            .iter()
            .filter(|((s, _), _)| *s == source)
            .map(|(k, _)| *k)
            .collect();
        for k in keys {
            if let Some(b) = Self::remove(&mut map, k) {
                chip.free(source, b.first, b.count);
            }
        }
    }

    /// The entry of `slot` of `source`, if bound.
    pub fn entry(&self, source: IrSource, slot: u32) -> Option<IrteRef> {
        let map = self.map.lock();
        let (base, b) = Self::find(&map, source, slot)?;
        Some(IrteRef {
            unit: b.first.unit,
            index: b.first.index + (slot - base),
        })
    }

    /// Blocks held.
    pub fn len(&self) -> usize {
        self.map.lock().len()
    }

    /// Whether no block is held.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

static CHIP: OnceLock<&'static dyn IrChip> = OnceLock::new();
static REGISTRY: Registry = Registry::new();

/// The registered chip, once remapping is on.
pub fn chip() -> Option<&'static dyn IrChip> {
    CHIP.get().copied()
}

/// Whether interrupt remapping is on.
pub fn enabled() -> bool {
    CHIP.get().is_some()
}

/// Whether a device interrupt can name any APIC ID (remapping with
/// 32-bit destinations); otherwise only IDs up to 255 are reachable.
pub fn x2apic() -> bool {
    chip().is_some_and(|c| c.x2apic())
}

/// Turn remapping on with `chip`, whose units are already enabled: every
/// interrupt message from here on is composed through it, IOAPIC entries
/// included, and the IOAPIC entries routed before now are converted.
/// Returns `false` (and changes nothing) if a chip is already registered.
pub fn register(chip: &'static dyn IrChip) -> bool {
    if CHIP.set(chip).is_err() {
        return false;
    }
    narf_acpi::ioapic::set_rte_remap(ioapic_rte_hook);
    // SAFETY: the MADT IOAPICs are mapped by now (the boot path routed
    // through them, or will on first use).
    let (converted, masked) = unsafe { narf_acpi::ioapic::remap_existing() };
    let _ = writeln!(
        narf_console::Writer,
        "  irq-remap: {} enabled ({} destinations); {converted} IOAPIC entr{} converted{}",
        chip.name(),
        if chip.x2apic() { "x2APIC" } else { "8-bit" },
        if converted == 1 { "y" } else { "ies" },
        if masked != 0 {
            alloc::format!(", {masked} masked (no remapping entry)")
        } else {
            alloc::string::String::new()
        }
    );
    true
}

/// Whether `source`'s interrupts can be delivered: always without
/// remapping; with it, only when a unit covers the source (Linux falls back
/// to the IOAPIC for an HPET outside every scope, `hpet_msi_init`).
pub fn covers(source: IrSource) -> bool {
    chip().is_none_or(|c| c.covers(source))
}

/// The compatibility-format MSI: physical destination `dest` (at most
/// 255), fixed delivery, edge, `vector` in the data.
pub fn compat_msi(dest: u32, vector: u8) -> Result<(u64, u32), IrError> {
    if dest > 0xFF {
        return Err(IrError::Unreachable);
    }
    Ok((0xFEE0_0000 | (u64::from(dest) << 12), u32::from(vector)))
}

/// The MSI address and data for `count` vectors `vector..vector + count`
/// of `source` from `slot` (an MSI-X index, or 0 for an MSI block), all
/// aimed at APIC ID `dest`. With remapping this binds (or rewrites) the
/// slot's entries; without, it is [`compat_msi`].
pub fn compose_msi(
    source: IrSource,
    slot: u32,
    count: u32,
    dest: u32,
    vector: u8,
) -> Result<(u64, u32), IrError> {
    let Some(chip) = chip() else {
        return compat_msi(dest, vector);
    };
    let first = REGISTRY.bind(
        chip,
        source,
        slot,
        count,
        None,
        IrTarget {
            vector,
            dest,
            level: false,
        },
    )?;
    Ok(chip.msi_message(first))
}

/// Move the bound entry of `slot` of `source` to `dest`/`vector` without
/// touching the device (the remapping `irq_set_affinity`).
/// [`IrError::Disabled`] when remapping is off: the caller rewrites the
/// message itself.
pub fn retarget(source: IrSource, slot: u32, dest: u32, vector: u8) -> Result<(), IrError> {
    let chip = chip().ok_or(IrError::Disabled)?;
    REGISTRY.retarget(chip, source, slot, dest, vector)
}

/// Release the entries of the block holding `slot` of `source`.
pub fn release(source: IrSource, slot: u32) {
    if let Some(chip) = chip() {
        REGISTRY.release(chip, source, slot);
    }
}

/// Release every entry of `source` (its interrupts are torn down).
pub fn release_source(source: IrSource) {
    if let Some(chip) = chip() {
        REGISTRY.release_source(chip, source);
    }
}

/// The entry bound to `slot` of `source`.
pub fn entry(source: IrSource, slot: u32) -> Option<IrteRef> {
    REGISTRY.entry(source, slot)
}

/// Re-enable the units after a power transition lost their registers
/// (Linux's IOMMU syscore resume, before any device resumes).
pub fn resume() -> Result<(), IrError> {
    match chip() {
        Some(c) => c.resume(),
        None => Ok(()),
    }
}

/// Turn remapping off (Linux `irq_remapping_disable`, which the
/// restoring kernel's `lapic_suspend` runs before it jumps into a
/// hibernation image): the image overwrites this kernel's tables while the
/// units would still read them. The caller masks the IOAPICs first, as
/// Linux does; [`resume`] turns remapping back on if the jump fails.
pub fn disable() {
    if let Some(c) = chip() {
        c.disable();
    }
}

/// Remapping faults recorded so far (0 without remapping).
pub fn faults() -> u64 {
    chip().map_or(0, |c| c.faults())
}

/// `narf_acpi::ioapic` hook: bind the pin's entry and return the
/// remappable redirection entry.
fn ioapic_rte_hook(
    ioapic_id: u8,
    pin: u32,
    vector: u8,
    dest: u32,
    flags: u32,
) -> Option<(u32, u32)> {
    let chip = chip()?;
    let source = IrSource::Ioapic(ioapic_id);
    let index = chip.ioapic_index(pin);
    match REGISTRY.bind(
        chip,
        source,
        pin,
        1,
        index,
        IrTarget {
            vector,
            dest,
            level: flags & narf_acpi::ioapic::TRIGGER_LEVEL != 0,
        },
    ) {
        Ok(first) => Some(chip.ioapic_rte(first, vector, flags)),
        Err(e) => {
            let _ = writeln!(
                narf_console::Writer,
                "  irq-remap: IOAPIC {ioapic_id} pin {pin} vector {vector:#x}: no remapping entry ({e:?})"
            );
            None
        }
    }
}

#[path = "remap_tests.rs"]
mod tests;
