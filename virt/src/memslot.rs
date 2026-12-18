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
//! pinning itself is injected through [`PinValidator`]: the
//! devfs bridge (`filesystem/src/devfs_kvm.rs`) pins the
//! caller's pages through the memory manager's GUP path
//! (`IoctlContext::pin_user_pages`, fault-in + COW resolve +
//! writable check) under an `mmu_interval_notifier`, and hands
//! the resulting [`PinToken`] — the pins themselves plus the
//! host-physical address of every page — to the registry. The
//! EPT/NPT builder installs leaves only from that pinned set;
//! it never re-pins. Dropping the last token reference unpins,
//! which is what slot delete/replace and VM destruction do.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::{AtomicBool, Ordering};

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

/// Proof that a userspace range was pinned for a slot: the
/// host-physical address of every pinned page, in slot order,
/// plus the pin hold itself (type-erased so this crate does not
/// depend on the memory manager; in production it is the
/// `Vec<UserPagePin>` and the `MmuIntervalNotifier` watching
/// the range). Dropping the last clone unpins every page.
///
/// The token is `Arc`-shared between the registry and the
/// backend's applied set: deleting or replacing a slot drops
/// the registry's reference at once, but the pins live until
/// the backend has unmapped the leaves and flushed the
/// second-level TLB, so a leaf never points at an unpinned
/// page. `invalidated` is set by the notifier callback when
/// the VMM's mapping changes under the slot (munmap, mprotect
/// downgrade, truncate, COW break, migration, exit); the
/// backend then removes the leaves and refuses guest entry
/// until the slot is re-set, Linux's mmu-notifier semantics at
/// entry granularity. The pins keep the frames themselves
/// alive and un-reused in the meantime.
#[derive(Clone)]
pub struct PinToken {
    inner: Arc<PinTokenInner>,
}

struct PinTokenInner {
    hpas: Vec<u64>,
    invalidated: Option<Arc<AtomicBool>>,
    // The pin hold. Never inspected; dropping it unpins.
    // `Send + Sync` so the token can live in the host table
    // behind its lock and be cloned into the backend.
    _hold: Option<Box<dyn Any + Send + Sync>>,
}

impl core::fmt::Debug for PinToken {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PinToken")
            .field("pages", &self.inner.hpas.len())
            .field("invalidated", &self.is_invalidated())
            .finish_non_exhaustive()
    }
}

impl PinToken {
    /// Build a token from pages a pin path actually pinned.
    /// `hpas` is one page-aligned, nonzero host-physical
    /// address per pinned page; `hold` owns the pins (and any
    /// notifier registration) for the token's lifetime;
    /// `invalidated` is the flag the notifier callback sets.
    /// A token with no hold is refused: HPAs without pins
    /// behind them are exactly the fake this type exists to
    /// prevent. (Fixtures use the `#[cfg(test)]` constructor.)
    pub fn from_pinned(
        hpas: Vec<u64>,
        hold: Box<dyn Any + Send + Sync>,
        invalidated: Arc<AtomicBool>,
    ) -> KvmResult<Self> {
        if hpas.is_empty() || hpas.iter().any(|hpa| *hpa == 0 || hpa % PAGE_SIZE != 0) {
            return Err(Errno::Einval);
        }
        Ok(Self {
            inner: Arc::new(PinTokenInner {
                hpas,
                invalidated: Some(invalidated),
                _hold: Some(hold),
            }),
        })
    }

    /// Fixture token: synthetic HPAs, no pins. Test-only, so
    /// no production path can mint one.
    #[cfg(test)]
    pub(crate) fn fixture(hpas: Vec<u64>) -> Self {
        Self {
            inner: Arc::new(PinTokenInner {
                hpas,
                invalidated: None,
                _hold: None,
            }),
        }
    }

    pub fn pages(&self) -> u64 {
        self.inner.hpas.len() as u64
    }

    /// Host-physical address of every pinned page, in slot
    /// order. This is the only source EPT/NPT leaves may be
    /// installed from.
    pub fn hpas(&self) -> &[u64] {
        &self.inner.hpas
    }

    pub fn is_invalidated(&self) -> bool {
        self.inner
            .invalidated
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Acquire))
    }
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

/// Validator for a dispatch with no pin path supplied (the
/// plain `KvmHost::dispatch` entry, and any context without an
/// address space): everything is refused, so
/// `SET_USER_MEMORY_REGION` fails honestly instead of
/// recording a slot nothing pinned. The devfs bridge supplies
/// the real pre-pinned token instead.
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

/// Range-checking validator for fixtures: the range must lie
/// inside one allowed (VMM-owned) range and must not touch any
/// forbidden (frame/TCB) range. Forbidden wins over allowed.
/// Its HPAs are synthetic (`FIXTURE_HPA_BASE` + offset into the
/// allowed range), which is why it is `#[cfg(test)]`: no
/// production path can mint a token from it.
#[cfg(test)]
#[derive(Clone, Debug, Default)]
pub struct RangePinValidator {
    /// `(start, end)` userspace ranges the VMM owns.
    pub allowed: Vec<(u64, u64)>,
    /// `(start, end)` ranges that must never be guest-visible.
    pub forbidden: Vec<(u64, u64)>,
}

/// Synthetic host-physical base for fixture tokens.
#[cfg(test)]
pub(crate) const FIXTURE_HPA_BASE: u64 = 0x80_0000;

fn overlaps(a_start: u64, a_end: u64, b_start: u64, b_end: u64) -> bool {
    a_start < b_end && b_start < a_end
}

#[cfg(test)]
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
        let base = self
            .allowed
            .iter()
            .find(|&&(start, aend)| userspace_addr >= start && end <= aend)
            .map(|&(start, _)| start);
        let Some(base) = base else {
            return Err(Errno::Efault);
        };
        let first = FIXTURE_HPA_BASE + (userspace_addr - base);
        let hpas = (0..memory_size / PAGE_SIZE)
            .map(|i| first + i * PAGE_SIZE)
            .collect();
        Ok(PinToken::fixture(hpas))
    }
}

struct SlotEntry {
    slot: Memslot,
    pin: PinToken,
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

    /// Iterate the installed slots with their pin tokens. The
    /// backend's EPT/NPT sync installs leaves only from these
    /// tokens' pinned HPAs.
    pub fn iter_pinned(&self) -> impl Iterator<Item = (&Memslot, &PinToken)> {
        self.entries.iter().map(|e| (&e.slot, &e.pin))
    }

    /// The pin token of one slot, if installed.
    pub fn pin(&self, slot: u32) -> Option<&PinToken> {
        self.entries
            .iter()
            .find(|e| e.slot.slot == slot)
            .map(|e| &e.pin)
    }

    pub fn lookup_gpa(&self, gpa: u64) -> Option<&Memslot> {
        self.entries
            .iter()
            .map(|e| &e.slot)
            .find(|s| s.contains_gpa(gpa))
    }

    /// Host-physical address of `gpa..gpa+len` through the
    /// pinned set, or `None` when the range is not wholly
    /// inside one slot, the slot is read-only and
    /// `writable_only`, its pins were invalidated, or the
    /// range crosses a page (callers split; PV pages and
    /// instruction fetches never cross). This is the only
    /// GPA→HPA path host page production may use: the HPA
    /// comes from the pin token, never from guest input.
    pub fn hpa_for_gpa(&self, gpa: u64, len: u64, writable_only: bool) -> Option<u64> {
        if len == 0 || (gpa & 0xFFF) + len > PAGE_SIZE {
            return None;
        }
        let entry = self.entries.iter().find(|e| {
            e.slot.contains_gpa(gpa)
                && gpa + len <= e.slot.guest_end()
                && !(writable_only && e.slot.readonly())
                && !e.pin.is_invalidated()
        })?;
        let offset = gpa - entry.slot.guest_phys_addr;
        let page = (offset / PAGE_SIZE) as usize;
        let hpa = *entry.pin.hpas().get(page)?;
        Some(hpa + offset % PAGE_SIZE)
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
        // The token must cover exactly this slot: a short or
        // over-long pin set would leave leaves pointing at
        // pages nobody pinned (or pin pages no slot owns).
        // Dropping the refused token unpins it.
        if pin.pages() != region.memory_size / PAGE_SIZE {
            return Err(Errno::Einval);
        }
        if pin.is_invalidated() {
            return Err(Errno::Efault);
        }
        // Replacing drops the old entry's token reference; the
        // backend's applied set keeps the old pins alive until
        // its leaves are unmapped and flushed (see PinToken).
        self.entries.retain(|e| e.slot.slot != region.slot);
        self.entries.push(SlotEntry { slot: region, pin });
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
    #[test]
    fn fixture_token_hpas_are_the_pinned_set() {
        let mut reg = MemslotRegistry::new();
        reg.set(region(0, 0, 0x3000, 0x1000_1000), &validator())
            .unwrap();
        let pin = reg.pin(0).unwrap();
        assert_eq!(pin.pages(), 3);
        assert_eq!(
            pin.hpas(),
            &[
                FIXTURE_HPA_BASE + 0x1000,
                FIXTURE_HPA_BASE + 0x2000,
                FIXTURE_HPA_BASE + 0x3000
            ]
        );
        assert!(!pin.is_invalidated());
    }

    /// A validator handing back a caller-built token, for the
    /// token-shape refusals below.
    struct FixedToken(core::cell::RefCell<Option<PinToken>>);
    impl PinValidator for FixedToken {
        fn validate_and_pin(
            &self,
            _userspace_addr: u64,
            _memory_size: u64,
            _readonly: bool,
        ) -> KvmResult<PinToken> {
            self.0.borrow_mut().take().ok_or(Errno::Enosys)
        }
    }

    #[test]
    fn short_or_invalidated_token_refused_and_unpinned() {
        use alloc::sync::Arc;
        use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        struct Hold(Arc<AtomicUsize>);
        impl Drop for Hold {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        let drops = Arc::new(AtomicUsize::new(0));
        // One page pinned for a two-page slot: refused, and
        // the refused token's hold drops (unpin).
        let token = PinToken::from_pinned(
            alloc::vec![0x40_0000],
            Box::new(Hold(Arc::clone(&drops))),
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        let mut reg = MemslotRegistry::new();
        assert_eq!(
            reg.set(
                region(0, 0, 0x2000, 0x1000_0000),
                &FixedToken(core::cell::RefCell::new(Some(token)))
            ),
            Err(Errno::Einval)
        );
        assert!(reg.is_empty());
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        // Already-invalidated pin set: EFAULT, nothing stored.
        let token = PinToken::from_pinned(
            alloc::vec![0x40_0000, 0x40_1000],
            Box::new(Hold(Arc::clone(&drops))),
            Arc::new(AtomicBool::new(true)),
        )
        .unwrap();
        assert_eq!(
            reg.set(
                region(0, 0, 0x2000, 0x1000_0000),
                &FixedToken(core::cell::RefCell::new(Some(token)))
            ),
            Err(Errno::Efault)
        );
        assert!(reg.is_empty());
        assert_eq!(drops.load(Ordering::SeqCst), 2);
        // Malformed HPA lists never become tokens.
        assert!(PinToken::from_pinned(
            alloc::vec![],
            Box::new(()),
            Arc::new(AtomicBool::new(false))
        )
        .is_err());
        assert!(PinToken::from_pinned(
            alloc::vec![0x40_0123],
            Box::new(()),
            Arc::new(AtomicBool::new(false))
        )
        .is_err());
    }

    #[test]
    fn delete_and_replace_unpin_after_applied_clone_drops() {
        use alloc::sync::Arc;
        use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        struct Hold(Arc<AtomicUsize>);
        impl Drop for Hold {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        let drops = Arc::new(AtomicUsize::new(0));
        let token = PinToken::from_pinned(
            alloc::vec![0x40_0000],
            Box::new(Hold(Arc::clone(&drops))),
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        let mut reg = MemslotRegistry::new();
        reg.set(
            region(0, 0, 0x1000, 0x1000_0000),
            &FixedToken(core::cell::RefCell::new(Some(token))),
        )
        .unwrap();
        // The backend's applied set holds a clone; deleting
        // the slot must not unpin while leaves may exist.
        let applied = reg.pin(0).unwrap().clone();
        reg.set(region(0, 0, 0, 0), &NoPinValidator).unwrap();
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        drop(applied);
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }
}

/// KVM memslot validation (#3436; Linux `kvm_set_memory_region` /
/// `kvm_userspace_memory_region` checks, virt/kvm/kvm_main.c):
/// slots are page-aligned, non-overlapping in guest physical space,
/// flags are a known subset, and deleting a slot is size 0. A slot
/// that overlaps another or wraps the address space must be refused
/// `-EINVAL` before any EPT/NPT entry is built from it.
pub const KVM_MEM_LOG_DIRTY_PAGES: u32 = 1 << 0;
pub const KVM_MEM_READONLY: u32 = 1 << 1;
pub const KVM_MEM_FLAGS_KNOWN: u32 = KVM_MEM_LOG_DIRTY_PAGES | KVM_MEM_READONLY;
pub const KVM_MAX_MEM_SLOTS: u32 = 509;
pub const KVM_PAGE_SIZE: u64 = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KvmMemslotRequest {
    pub slot: u32,
    pub guest_phys_addr: u64,
    pub memory_size: u64,
    pub userspace_addr: u64,
    pub flags: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KvmMemslotVerdict {
    Create,
    /// Size 0 on an existing slot deletes it.
    Delete,
    /// Same slot, same range, flags changed (dirty logging toggle).
    UpdateFlags,
    RefuseBadSlot,
    RefuseUnknownFlags(u32),
    RefuseUnaligned,
    RefuseOverlap,
    RefuseWrap,
    RefuseReadonlyDirtyLog,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KvmExistingSlot {
    pub slot: u32,
    pub guest_phys_addr: u64,
    pub memory_size: u64,
}

fn ranges_overlap(a_start: u64, a_len: u64, b_start: u64, b_len: u64) -> bool {
    a_len > 0
        && b_len > 0
        && a_start < b_start.saturating_add(b_len)
        && b_start < a_start.saturating_add(a_len)
}

pub fn kvm_memslot_verdict(
    req: KvmMemslotRequest,
    existing: &[KvmExistingSlot],
) -> KvmMemslotVerdict {
    if req.slot >= KVM_MAX_MEM_SLOTS {
        return KvmMemslotVerdict::RefuseBadSlot;
    }
    let unknown = req.flags & !KVM_MEM_FLAGS_KNOWN;
    if unknown != 0 {
        return KvmMemslotVerdict::RefuseUnknownFlags(unknown);
    }
    if req.flags & KVM_MEM_READONLY != 0 && req.flags & KVM_MEM_LOG_DIRTY_PAGES != 0 {
        return KvmMemslotVerdict::RefuseReadonlyDirtyLog;
    }
    let same_slot = existing.iter().find(|s| s.slot == req.slot);
    if req.memory_size == 0 {
        return if same_slot.is_some() {
            KvmMemslotVerdict::Delete
        } else {
            KvmMemslotVerdict::RefuseBadSlot
        };
    }
    if req.guest_phys_addr % KVM_PAGE_SIZE != 0
        || req.memory_size % KVM_PAGE_SIZE != 0
        || req.userspace_addr % KVM_PAGE_SIZE != 0
    {
        return KvmMemslotVerdict::RefuseUnaligned;
    }
    if req.guest_phys_addr.checked_add(req.memory_size).is_none()
        || req.userspace_addr.checked_add(req.memory_size).is_none()
    {
        return KvmMemslotVerdict::RefuseWrap;
    }
    if let Some(slot) = same_slot {
        if slot.guest_phys_addr == req.guest_phys_addr && slot.memory_size == req.memory_size {
            return KvmMemslotVerdict::UpdateFlags;
        }
    }
    for slot in existing.iter().filter(|s| s.slot != req.slot) {
        if ranges_overlap(
            req.guest_phys_addr,
            req.memory_size,
            slot.guest_phys_addr,
            slot.memory_size,
        ) {
            return KvmMemslotVerdict::RefuseOverlap;
        }
    }
    KvmMemslotVerdict::Create
}

/// Dirty-bitmap size for a slot: one bit per page, rounded up to
/// u64 words (KVM_GET_DIRTY_LOG shape).
pub const fn kvm_dirty_bitmap_bytes(memory_size: u64) -> u64 {
    let pages = memory_size / KVM_PAGE_SIZE;
    pages.div_ceil(64) * 8
}

/// GPA-to-slot lookup decision: the slot containing `gpa`, with the
/// offset inside it; MMIO space is exactly the gaps between slots.
pub fn kvm_gpa_lookup(existing: &[KvmExistingSlot], gpa: u64) -> Option<(u32, u64)> {
    existing.iter().find_map(|slot| {
        if gpa >= slot.guest_phys_addr
            && gpa < slot.guest_phys_addr.saturating_add(slot.memory_size)
        {
            Some((slot.slot, gpa - slot.guest_phys_addr))
        } else {
            None
        }
    })
}

#[cfg(test)]
mod wave3_kvm_memslot_tests {
    use super::*;

    fn req(slot: u32, gpa: u64, size: u64) -> KvmMemslotRequest {
        KvmMemslotRequest {
            slot,
            guest_phys_addr: gpa,
            memory_size: size,
            userspace_addr: 0x1000_0000,
            flags: 0,
        }
    }

    #[test]
    fn create_delete_update() {
        let existing = [KvmExistingSlot {
            slot: 0,
            guest_phys_addr: 0,
            memory_size: 0x10_0000,
        }];
        assert_eq!(
            kvm_memslot_verdict(req(1, 0x10_0000, 0x10_0000), &existing),
            KvmMemslotVerdict::Create
        );
        assert_eq!(
            kvm_memslot_verdict(req(0, 0, 0), &existing),
            KvmMemslotVerdict::Delete
        );
        assert_eq!(
            kvm_memslot_verdict(req(0, 0, 0x10_0000), &existing),
            KvmMemslotVerdict::UpdateFlags
        );
    }

    #[test]
    fn refusals() {
        let existing = [KvmExistingSlot {
            slot: 0,
            guest_phys_addr: 0,
            memory_size: 0x10_0000,
        }];
        assert_eq!(
            kvm_memslot_verdict(req(1, 0x8000, 0x10_0000), &existing),
            KvmMemslotVerdict::RefuseOverlap
        );
        assert_eq!(
            kvm_memslot_verdict(req(1, 0x10_0001, 0x1000), &existing),
            KvmMemslotVerdict::RefuseUnaligned
        );
        assert_eq!(
            kvm_memslot_verdict(req(9999, 0, 0x1000), &existing),
            KvmMemslotVerdict::RefuseBadSlot
        );
        let mut bad_flags = req(1, 0x20_0000, 0x1000);
        bad_flags.flags = KVM_MEM_READONLY | KVM_MEM_LOG_DIRTY_PAGES;
        assert_eq!(
            kvm_memslot_verdict(bad_flags, &existing),
            KvmMemslotVerdict::RefuseReadonlyDirtyLog
        );
    }

    #[test]
    fn bitmap_and_lookup() {
        assert_eq!(kvm_dirty_bitmap_bytes(64 * 4096), 8);
        assert_eq!(kvm_dirty_bitmap_bytes(65 * 4096), 16);
        let existing = [KvmExistingSlot {
            slot: 3,
            guest_phys_addr: 0x10_0000,
            memory_size: 0x10_0000,
        }];
        assert_eq!(kvm_gpa_lookup(&existing, 0x10_1000), Some((3, 0x1000)));
        assert_eq!(kvm_gpa_lookup(&existing, 0x5000), None);
    }
}
