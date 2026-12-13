// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Memslot registry: `KVM_SET_USER_MEMORY_REGION` validation and
//! storage.
//!
//! A memslot maps a guest-physical range onto a pinned range of
//! the VMM process's address space. It is the security boundary
//! the EPT/NPT lane (#3465) builds second-level tables from: a
//! slot must never cover frame/TCB memory, and every leaf the
//! backend installs must come from the owning process's pinned
//! set. This module owns the validation half of that contract;
//! pinning itself is injected through [`PinValidator`] so the
//! memory domain manager's pin path can be wired in without this
//! crate depending on it yet.

use alloc::vec::Vec;

use crate::abi::{
    Errno, KvmResult, KVM_MEM_GUEST_MEMFD, KVM_MEM_LOG_DIRTY_PAGES, KVM_MEM_READONLY,
};

pub const PAGE_SIZE: u64 = 4096;

/// NARF limit, advertised via `KVM_CAP_NR_MEMSLOTS`. Linux x86
/// allows more; a smaller honest limit is ABI-legal (api.rst:
/// the capability returns the maximum slot id + 1 a VMM may use)
/// and keeps the registry a bounded scan.
pub const MAX_MEMSLOTS: u32 = 128;

/// One installed memslot, decoded from
/// `kvm_userspace_memory_region` (32-byte wire form in #3465).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Memslot {
    pub slot: u32,
    pub flags: u32,
    pub guest_phys_addr: u64,
    pub memory_size: u64,
    pub userspace_addr: u64,
}

impl Memslot {
    pub fn readonly(&self) -> bool {
        self.flags & KVM_MEM_READONLY != 0
    }

    pub fn log_dirty(&self) -> bool {
        self.flags & KVM_MEM_LOG_DIRTY_PAGES != 0
    }

    /// Guest-physical end (exclusive). Validated non-overflowing
    /// at install time.
    pub fn guest_end(&self) -> u64 {
        self.guest_phys_addr + self.memory_size
    }

    pub fn contains_gpa(&self, gpa: u64) -> bool {
        gpa >= self.guest_phys_addr && gpa < self.guest_end()
    }

    /// Translate a GPA inside this slot to the host userspace
    /// address the EPT/NPT builder pins from.
    pub fn hva_for(&self, gpa: u64) -> Option<u64> {
        if self.contains_gpa(gpa) {
            Some(self.userspace_addr + (gpa - self.guest_phys_addr))
        } else {
            None
        }
    }
}

/// Proof that a userspace range was pinned for a slot. The real
/// implementation holds the memory manager's pin token; dropping
/// it unpins. Fixtures use a zero-sized token.
#[derive(Debug)]
pub struct PinToken {
    pub pages: u64,
}

/// Injected pin validation. Implementations must reject:
/// - ranges not mapped (writable, unless `readonly`) in the
///   owning VMM process,
/// - any range covering frame/TCB memory, however it is mapped.
///
/// Returning `Ok` is the assertion the EPT/NPT builder relies
/// on, so a validator must never succeed on a range it did not
/// actually pin.
pub trait PinValidator {
    fn validate_and_pin(
        &self,
        userspace_addr: u64,
        memory_size: u64,
        readonly: bool,
    ) -> KvmResult<PinToken>;
}

/// Validator for a host with no pin path wired yet: everything
/// is refused. This is the default until the memory manager
/// hookup lands, so `SET_USER_MEMORY_REGION` fails honestly
/// instead of recording a slot nothing pinned.
#[derive(Copy, Clone, Debug, Default)]
pub struct NoPinValidator;

impl PinValidator for NoPinValidator {
    fn validate_and_pin(
        &self,
        _userspace_addr: u64,
        _memory_size: u64,
        _readonly: bool,
    ) -> KvmResult<PinToken> {
        Err(Errno::Enosys)
    }
}

/// Range-checking validator used by fixtures and as the shape
/// the real pin path must match: the range must lie inside one
/// allowed (VMM-owned) range and must not touch any forbidden
/// (frame/TCB) range. Forbidden wins over allowed — a VMM
/// mapping that somehow aliases frame memory is still refused.
#[derive(Clone, Debug, Default)]
pub struct RangePinValidator {
    /// `(start, end)` userspace ranges the VMM owns.
    pub allowed: Vec<(u64, u64)>,
    /// `(start, end)` ranges that must never be guest-visible.
    pub forbidden: Vec<(u64, u64)>,
}

fn overlaps(a_start: u64, a_end: u64, b_start: u64, b_end: u64) -> bool {
    a_start < b_end && b_start < a_end
}

impl PinValidator for RangePinValidator {
    fn validate_and_pin(
        &self,
        userspace_addr: u64,
        memory_size: u64,
        _readonly: bool,
    ) -> KvmResult<PinToken> {
        let end = userspace_addr
            .checked_add(memory_size)
            .ok_or(Errno::Einval)?;
        for &(start, fend) in &self.forbidden {
            if overlaps(userspace_addr, end, start, fend) {
                return Err(Errno::Eperm);
            }
        }
        let inside = self
            .allowed
            .iter()
            .any(|&(start, aend)| userspace_addr >= start && end <= aend);
        if !inside {
            return Err(Errno::Efault);
        }
        Ok(PinToken {
            pages: memory_size / PAGE_SIZE,
        })
    }
}

struct SlotEntry {
    slot: Memslot,
    _pin: PinToken,
}

impl core::fmt::Debug for SlotEntry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SlotEntry")
            .field("slot", &self.slot)
            .finish_non_exhaustive()
    }
}

/// Per-VM memslot table.
#[derive(Debug, Default)]
pub struct MemslotRegistry {
    entries: Vec<SlotEntry>,
}

impl MemslotRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn get(&self, slot: u32) -> Option<&Memslot> {
        self.entries
            .iter()
            .map(|e| &e.slot)
            .find(|s| s.slot == slot)
    }

    /// Iterate the installed slots. The backend's EPT/NPT
    /// sync diffs this against its applied set before every
    /// guest entry.
    pub fn iter(&self) -> impl Iterator<Item = &Memslot> {
        self.entries.iter().map(|e| &e.slot)
    }

    pub fn lookup_gpa(&self, gpa: u64) -> Option<&Memslot> {
        self.entries
            .iter()
            .map(|e| &e.slot)
            .find(|s| s.contains_gpa(gpa))
    }

    /// Install, replace or delete a slot, following api.rst
    /// §4.35: `memory_size == 0` deletes the slot; reusing a
    /// slot id replaces its mapping; a new slot must not overlap
    /// an existing slot's guest-physical range.
    pub fn set(&mut self, region: Memslot, pins: &dyn PinValidator) -> KvmResult<()> {
        if region.slot >= MAX_MEMSLOTS {
            return Err(Errno::Einval);
        }
        // Guest-memfd slots need a memfd backing store we do not
        // have; refuse rather than silently treating the fd
        // field as a userspace address.
        if region.flags & KVM_MEM_GUEST_MEMFD != 0 {
            return Err(Errno::Einval);
        }
        let known_flags = KVM_MEM_LOG_DIRTY_PAGES | KVM_MEM_READONLY;
        if region.flags & !known_flags != 0 {
            return Err(Errno::Einval);
        }
        if region.memory_size == 0 {
            // Delete. Linux succeeds whether or not the slot
            // existed (KVM_CAP_DESTROY_MEMORY_REGION_WORKS).
            self.entries.retain(|e| e.slot.slot != region.slot);
            return Ok(());
        }
        if region.guest_phys_addr % PAGE_SIZE != 0
            || region.memory_size % PAGE_SIZE != 0
            || region.userspace_addr % PAGE_SIZE != 0
            || region.userspace_addr == 0
        {
            return Err(Errno::Einval);
        }
        let guest_end = region
            .guest_phys_addr
            .checked_add(region.memory_size)
            .ok_or(Errno::Einval)?;
        // The userspace end must not wrap either; the pin
        // validator checks it again, but overlap logic below
        // assumes a sane range.
        region
            .userspace_addr
            .checked_add(region.memory_size)
            .ok_or(Errno::Einval)?;
        for entry in &self.entries {
            if entry.slot.slot == region.slot {
                continue;
            }
            if overlaps(
                region.guest_phys_addr,
                guest_end,
                entry.slot.guest_phys_addr,
                entry.slot.guest_end(),
            ) {
                return Err(Errno::Einval);
            }
        }
        // Pin before mutating the table: a refused pin leaves
        // the previous mapping (if any) intact.
        let pin =
            pins.validate_and_pin(region.userspace_addr, region.memory_size, region.readonly())?;
        self.entries.retain(|e| e.slot.slot != region.slot);
        self.entries.push(SlotEntry {
            slot: region,
            _pin: pin,
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn validator() -> RangePinValidator {
        RangePinValidator {
            allowed: vec![(0x1000_0000, 0x2000_0000)],
            forbidden: vec![(0x1800_0000, 0x1801_0000)],
        }
    }

    fn region(slot: u32, gpa: u64, size: u64, hva: u64) -> Memslot {
        Memslot {
            slot,
            flags: 0,
            guest_phys_addr: gpa,
            memory_size: size,
            userspace_addr: hva,
        }
    }

    #[test]
    fn install_lookup_and_translate() {
        let mut reg = MemslotRegistry::new();
        reg.set(region(0, 0, 0x10_0000, 0x1000_0000), &validator())
            .unwrap();
        let slot = reg.lookup_gpa(0x8000).unwrap();
        assert_eq!(slot.hva_for(0x8000), Some(0x1000_8000));
        assert!(reg.lookup_gpa(0x10_0000).is_none());
    }

    #[test]
    fn unaligned_and_wrapping_regions_rejected() {
        let mut reg = MemslotRegistry::new();
        let v = validator();
        assert_eq!(
            reg.set(region(0, 0x100, 0x1000, 0x1000_0000), &v),
            Err(Errno::Einval)
        );
        assert_eq!(
            reg.set(region(0, 0, 0x1800, 0x1000_0000), &v),
            Err(Errno::Einval)
        );
        assert_eq!(
            reg.set(region(0, u64::MAX - 0xfff, 0x2000, 0x1000_0000), &v),
            Err(Errno::Einval)
        );
        assert_eq!(
            reg.set(region(MAX_MEMSLOTS, 0, 0x1000, 0x1000_0000), &v),
            Err(Errno::Einval)
        );
    }

    #[test]
    fn frame_memory_never_a_memslot() {
        let mut reg = MemslotRegistry::new();
        // Inside the allowed VMM range but overlapping the
        // forbidden frame range: forbidden wins.
        assert_eq!(
            reg.set(region(0, 0, 0x2_0000, 0x17ff_0000), &validator()),
            Err(Errno::Eperm)
        );
        assert!(reg.is_empty());
    }

    #[test]
    fn unmapped_userspace_range_refused() {
        let mut reg = MemslotRegistry::new();
        assert_eq!(
            reg.set(region(0, 0, 0x1000, 0x4000_0000), &validator()),
            Err(Errno::Efault)
        );
    }

    #[test]
    fn overlap_replace_and_delete() {
        let mut reg = MemslotRegistry::new();
        let v = validator();
        reg.set(region(0, 0, 0x10_0000, 0x1000_0000), &v).unwrap();
        // Different slot overlapping GPA range: refused.
        assert_eq!(
            reg.set(region(1, 0x8_0000, 0x10_0000, 0x1100_0000), &v),
            Err(Errno::Einval)
        );
        // Same slot replaces.
        reg.set(region(0, 0x20_0000, 0x10_0000, 0x1000_0000), &v)
            .unwrap();
        assert!(reg.lookup_gpa(0).is_none());
        assert!(reg.lookup_gpa(0x20_0000).is_some());
        // Size 0 deletes; deleting again still succeeds.
        reg.set(region(0, 0, 0, 0), &v).unwrap();
        reg.set(region(0, 0, 0, 0), &v).unwrap();
        assert!(reg.is_empty());
    }

    #[test]
    fn guest_memfd_and_unknown_flags_refused() {
        let mut reg = MemslotRegistry::new();
        let v = validator();
        let mut r = region(0, 0, 0x1000, 0x1000_0000);
        r.flags = KVM_MEM_GUEST_MEMFD;
        assert_eq!(reg.set(r, &v), Err(Errno::Einval));
        r.flags = 1 << 17;
        assert_eq!(reg.set(r, &v), Err(Errno::Einval));
        r.flags = KVM_MEM_READONLY | KVM_MEM_LOG_DIRTY_PAGES;
        reg.set(r, &v).unwrap();
        assert!(reg.get(0).unwrap().readonly());
        assert!(reg.get(0).unwrap().log_dirty());
    }

    #[test]
    fn no_pin_validator_is_honest_enosys() {
        let mut reg = MemslotRegistry::new();
        assert_eq!(
            reg.set(region(0, 0, 0x1000, 0x1000_0000), &NoPinValidator),
            Err(Errno::Enosys)
        );
    }
}
