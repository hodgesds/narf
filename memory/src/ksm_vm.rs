// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The address-space half of KSM (`crate::ksm`): Linux `mm/ksm.c`'s
//! `ksm_madvise` VMA update, `write_protect_page`, `replace_page` and
//! `break_ksm`, written against the region table.
//!
//! A merged page is an ordinary COW-shared frame, of which every mapping holds
//! one reference. It is marked as merged for as long as it lives, and
//! [`crate::frame::cow::sharers`] never takes such a page for a mapping's own.
//! So every write to it takes the COW split (`cow_split_mode`), also when a
//! single mapping is left, as Linux never reuses a KSM folio in place. A region
//! gets the `COW` marker the first time one of its pages is write-protected for
//! merging, the state fork leaves every private region in.

use alloc::vec::Vec;

use narf_lib::tcb_map::TcbChunks;

use super::{user_leaf_flags, user_page_writable, AddressSpace, AddressSpaceError, RegionPerms};
use crate::mmu_notifier::MmuNotifierEvent;
use crate::{PhysAddr, VirtAddr};

/// Linux `ksm_compatible`: shared, SysV, special (`VM_SPECIAL`: here
/// `LOCK_EXEMPT`) and device-typed (non write-back) mappings ignore
/// `MADV_MERGEABLE`.
pub(crate) fn ksm_compatible(perms: RegionPerms) -> bool {
    !perms.contains(RegionPerms::SHARED)
        && !perms.contains(RegionPerms::SYSV_SHM)
        && !perms.contains(RegionPerms::EXTERNAL_REFS)
        && !perms.contains(RegionPerms::LOCK_EXEMPT)
        && perms.memory_type() == crate::memtype::MemoryType::WriteBack
}

/// Pages ksmd may merge: a `VM_MERGEABLE` region of anonymous memory.
///
/// LINUX-GAP: Linux also merges the anonymous (written, COW-copied) pages
/// of a private file mapping. A `FILE_DEMAND` region's backing does not
/// record which of its frames are such copies and which the file's page
/// cache lent it, so those regions are not scanned.
fn ksm_scannable(perms: RegionPerms) -> bool {
    perms.contains(RegionPerms::MERGEABLE)
        && ksm_compatible(perms)
        && !perms.contains(RegionPerms::FILE_DEMAND)
}

/// One step of ksmd's walk over an address space.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum KsmCursor {
    /// A resident page in a mergeable region: its address and frame.
    Page(u64, PhysAddr),
    /// The step budget ran out; carry on from this address.
    Resume(u64),
    /// No mergeable page at or after the start address.
    End,
}

/// Backing slots that [`AddressSpace::ksm_next_page`] and
/// [`AddressSpace::ksm_count_pages`] examine under one hold of the region lock.
const SLOT_BUDGET: usize = 4096;

impl AddressSpace {
    /// `ksm_madvise` over `[lo, hi)`: set `VM_MERGEABLE` on the compatible
    /// parts of the range (`set`), or clear it. Regions are split at the
    /// range edges. Holes are the caller's to report.
    pub(crate) fn ksm_set_mergeable(
        &self,
        lo: u64,
        hi: u64,
        set: bool,
    ) -> Result<bool, AddressSpaceError> {
        let _vma_guard = self.vma_transaction.lock();
        let huge = self.huge_regions.lock();
        let mut g = self.regions.lock();
        let mut spans = TcbChunks::new();
        spans
            .try_reserve(g.overlapping(lo, hi).count())
            .map_err(|_| AddressSpaceError::AllocationFailed)?;
        let mut any = false;
        g.for_each_overlapping(lo, hi, |r| {
            if set && !ksm_compatible(r.perms) {
                return;
            }
            any = true;
            if r.perms.contains(RegionPerms::MERGEABLE) == set {
                return;
            }
            let rb = r.base.as_u64();
            spans.push((rb.max(lo), rb.saturating_add(r.len).min(hi)));
        });
        for (b, e) in spans {
            Self::set_region_flag_range(&mut g, huge.len(), b, e, RegionPerms::MERGEABLE, set)?;
        }
        Ok(any)
    }

    /// Whether any region carries `VM_MERGEABLE` (Linux
    /// `ksm_process_mergeable`).
    pub(crate) fn ksm_any_mergeable(&self) -> bool {
        self.regions
            .lock()
            .iter()
            .any(|r| r.perms.contains(RegionPerms::MERGEABLE))
    }

    /// The parts of `[lo, hi)` that `VM_MERGEABLE` regions cover, in order.
    pub(crate) fn ksm_mergeable_spans(&self, lo: u64, hi: u64) -> Vec<(u64, u64)> {
        narf_lib::sync::snapshot_pre_reserved(
            || self.regions.lock(),
            |regions| regions.overlapping(lo, hi).count(),
            |regions, spans| {
                let mergeable = regions
                    .overlapping(lo, hi)
                    .filter(|r| r.perms.contains(RegionPerms::MERGEABLE));
                spans.extend(mergeable.map(|r| {
                    let base = r.base.as_u64();
                    (base.max(lo), base.saturating_add(r.len).min(hi))
                }));
            },
        )
    }

    /// Whether a private page in `[lo, hi)` is one that `is_ksm` names.
    pub(crate) fn ksm_has_page(&self, lo: u64, hi: u64, is_ksm: impl Fn(PhysAddr) -> bool) -> bool {
        self.regions.lock().overlapping_any(lo, hi, |r| {
            let base = r.base.as_u64();
            let first = (lo.saturating_sub(base) >> 12) as usize;
            let end = ((hi.min(base.saturating_add(r.len)) - base) >> 12) as usize;
            !r.perms.contains(RegionPerms::SHARED)
                && (r.phys.indexed_range(first, end))
                    .any(|(_, phys)| phys.raw() != 0 && is_ksm(*phys))
        })
    }

    /// How many private pages are ones that `is_ksm` names, whether they have a leaf or not.
    pub(crate) fn ksm_count_pages(&self, is_ksm: impl Fn(PhysAddr) -> bool) -> u64 {
        let mut pages = 0;
        let mut from = 0;
        'look: loop {
            let g = self.regions.lock();
            let mut budget = SLOT_BUDGET;
            for r in g.overlapping(from, u64::MAX) {
                if r.perms.contains(RegionPerms::SHARED) {
                    continue;
                }
                let base = r.base.as_u64();
                let first = (from.saturating_sub(base) >> 12) as usize;
                for (i, phys) in r.phys.indexed_range(first, (r.len >> 12) as usize) {
                    if budget == 0 {
                        from = base + ((i as u64) << 12);
                        continue 'look;
                    }
                    budget -= 1;
                    pages += u64::from(is_ksm(*phys));
                }
            }
            return pages;
        }
    }

    /// The first resident page at or after `from` in a mergeable region.
    pub(crate) fn ksm_next_page(&self, from: u64) -> KsmCursor {
        let g = self.regions.lock();
        let mut budget = SLOT_BUDGET;
        for r in g.overlapping(from, u64::MAX) {
            if !ksm_scannable(r.perms) {
                continue;
            }
            let base = r.base.as_u64();
            let pages = (r.len >> 12) as usize;
            let first = (from.saturating_sub(base) >> 12) as usize;
            for (i, phys) in r.phys.indexed_range(first, pages) {
                let va = base + ((i as u64) << 12);
                if budget == 0 {
                    return KsmCursor::Resume(va);
                }
                budget -= 1;
                if phys.raw() == 0 || g.swap_pages.contains_key(&va) || g.guard_pages.contains(va) {
                    continue;
                }
                // It is no anonymous page (`vm_normal_page`).
                if crate::ksm::is_zero_page(*phys) {
                    continue;
                }
                return KsmCursor::Page(va, *phys);
            }
        }
        KsmCursor::End
    }

    /// The frame `va` maps, if it is resident in a mergeable region.
    pub(crate) fn ksm_page_at(&self, va: u64) -> Option<PhysAddr> {
        let g = self.regions.lock();
        let r = g.containing(va)?;
        if !ksm_scannable(r.perms) || g.swap_pages.contains_key(&va) {
            return None;
        }
        let phys = *r.phys.get(((va - r.base.as_u64()) >> 12) as usize)?;
        (phys.raw() != 0).then_some(phys)
    }

    /// Reinstall `va`'s leaf for `phys` from the region's permissions and
    /// invalidate every CPU's translation of it (`remap_page`'s body, for
    /// a caller that holds the region lock). A page without a leaf, as after
    /// fork or `mprotect(PROT_NONE)`, needs none: a fault maps `phys` from the
    /// region.
    ///
    /// # Safety
    /// `self.root` is this space's live root and the region lock is held.
    unsafe fn ksm_reinstall(&self, va: u64, perms: RegionPerms, phys: PhysAddr) -> bool {
        let flags = user_leaf_flags(perms, user_page_writable(perms, phys), phys);
        let page = VirtAddr::new(va);
        #[cfg(target_arch = "x86_64")]
        {
            use crate::x86_64::paging::{map_4kb, unmap_4kb_local, MapError};
            // SAFETY: caller contract; `page` lies in a region of this space.
            if unsafe { unmap_4kb_local(self.root, page) }.is_err() {
                return true;
            }
            // SAFETY: as above; `phys` is the frame the region names.
            let mapped = unsafe { map_4kb(self.root, page, phys, flags) };
            let ok = matches!(mapped, Ok(()) | Err(MapError::AlreadyMapped));
            self.flush_region_broadcast(page, 1);
            ok
        }
        #[cfg(target_arch = "aarch64")]
        {
            use crate::aarch64::paging::{map_4kb, unmap_4kb, MapError};
            // SAFETY: caller contract; `unmap_4kb` broadcasts the TLBI.
            if unsafe { unmap_4kb(self.root, page) }.is_err() {
                return true;
            }
            // SAFETY: as above; `phys` is the frame the region names.
            let mapped = unsafe { map_4kb(self.root, page, phys, flags) };
            matches!(mapped, Ok(()) | Err(MapError::AlreadyMapped))
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            let _ = (page, flags);
            false
        }
    }

    /// `write_protect_page`: take a frame reference on `expected`, the page
    /// `va` maps, and reinstall its leaf read-only. From then on the
    /// frame's contents cannot change: a write takes the COW split into a
    /// new frame. The caller owns the reference (`frame::free_frame` drops
    /// it). `false` when the page moved, is pinned, or is in transit.
    ///
    /// # Safety
    /// `self.root` is this space's live root; the direct map is live.
    pub(crate) unsafe fn ksm_write_protect(&self, va: u64, expected: PhysAddr) -> bool {
        if self.root.as_u64() == 0 {
            return false;
        }
        let mut g = self.regions.lock();
        if g.swap_pages.contains_key(&va) || g.cow_pages.contains_key(&va) || g.moving_at(va) {
            return false;
        }
        let Some(r) = g.containing(va) else {
            return false;
        };
        let (base, mut perms) = (r.base.as_u64(), r.perms);
        if !ksm_scannable(perms)
            || r.phys.get(((va - base) >> 12) as usize).copied() != Some(expected)
            || crate::frame::cow::is_pinned(expected)
        {
            return false;
        }
        if !perms.contains(RegionPerms::COW) {
            perms = perms | RegionPerms::COW;
            if let Some(r) = g.get_mut(base) {
                r.perms = perms;
            }
        }
        self.notify_invalidate(va, va + 4096, MmuNotifierEvent::Clear);
        // The swap cache may have the page and keep it, if it is as it is in its slot: that it
        // does not change is what both of them need. One that may have been written to since
        // it was read leaves the cache.
        crate::swap_cache::before_sharing(expected);
        crate::frame::cow::inc_ref(expected);
        // SAFETY: caller contract; the region lock is held.
        if unsafe { self.ksm_reinstall(va, perms, expected) } {
            return true;
        }
        drop(g);
        crate::frame::free_frame(crate::frame::PhysFrame::new(expected));
        false
    }

    /// `replace_page`: point `va`, write-protected on `old` by
    /// [`Self::ksm_write_protect`], at `kpage` instead, which holds the same
    /// bytes. Takes the mapping's reference on `kpage`; the caller drops
    /// `old`'s two (the mapping's and the write-protect one) on success. A page
    /// that a fork child has not touched has neither a leaf nor an owner in the
    /// reverse map, and gets none here.
    ///
    /// # Safety
    /// As [`Self::ksm_write_protect`]; `kpage` is a live frame whose
    /// contents can no longer change.
    pub(crate) unsafe fn ksm_replace(&self, va: u64, old: PhysAddr, kpage: PhysAddr) -> bool {
        let mut g = self.regions.lock();
        if g.swap_pages.contains_key(&va) || g.cow_pages.contains_key(&va) || g.moving_at(va) {
            return false;
        }
        let Some(r) = g.containing(va) else {
            return false;
        };
        let (base, perms) = (r.base.as_u64(), r.perms);
        let idx = ((va - base) >> 12) as usize;
        if !ksm_scannable(perms)
            || !perms.contains(RegionPerms::COW)
            || r.phys.get(idx).copied() != Some(old)
            || crate::frame::cow::is_pinned(old)
        {
            return false;
        }
        self.notify_invalidate(va, va + 4096, MmuNotifierEvent::Clear);
        crate::frame::cow::inc_ref(kpage);
        let Some(r) = g.containing_backing_mut(va) else {
            crate::frame::cow::dec_ref(kpage);
            return false;
        };
        r.store_backing(idx, kpage);
        crate::swap_cache::mapped(kpage);
        self.hand_on_owner(perms, VirtAddr::new(va), old, kpage);
        // SAFETY: caller contract; the region lock is held. A failed
        // install leaves the page unmapped (and invalidated): its next
        // access faults `kpage` in from the backing.
        let _ = unsafe { self.ksm_reinstall(va, perms, kpage) };
        true
    }

    /// `break_ksm` over `[lo, hi)`: give every page that maps a frame
    /// `is_ksm` names a private copy (an unsharing COW split), whatever the
    /// mapping's write permission.
    ///
    /// # Safety
    /// As [`Self::cow_split_mode`] and [`Self::remap_page`].
    pub(crate) unsafe fn ksm_break_range(
        &self,
        lo: u64,
        hi: u64,
        is_ksm: impl Fn(PhysAddr) -> bool,
    ) -> Result<(), AddressSpaceError> {
        let mut pages = TcbChunks::new();
        {
            let g = self.regions.lock();
            for r in g.overlapping(lo, hi) {
                if r.perms.contains(RegionPerms::SHARED) {
                    continue;
                }
                let base = r.base.as_u64();
                let first = (lo.saturating_sub(base) >> 12) as usize;
                let end = ((hi.min(base.saturating_add(r.len)) - base) >> 12) as usize;
                for (i, phys) in r.phys.indexed_range(first, end) {
                    if phys.raw() != 0 && is_ksm(*phys) {
                        pages.push(base + ((i as u64) << 12));
                    }
                }
            }
        }
        for va in pages {
            // SAFETY: caller contract.
            unsafe { self.cow_split_waiting(VirtAddr::new(va), true) }?;
            // SAFETY: caller contract; the split just repointed the page.
            let _ = unsafe { self.remap_page(VirtAddr::new(va)) };
        }
        Ok(())
    }
}
