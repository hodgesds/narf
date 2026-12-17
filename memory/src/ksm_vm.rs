// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The address-space half of KSM (`crate::ksm`): Linux `mm/ksm.c`'s
//! `ksm_madvise` VMA update, `write_protect_page`, `replace_page` and
//! `break_ksm`, written against the region table.
//!
//! A merged page is an ordinary COW-shared frame: every mapping holds one
//! frame reference and the KSM stable tree holds one more, so the frame
//! never drops to a single owner while it is a KSM page and every write
//! to it takes the COW split (`cow_split_mode`), as Linux never reuses a
//! KSM folio in place. A region gets the `COW` marker the first time one
//! of its pages is write-protected for merging, the state fork leaves
//! every private region in.

use alloc::vec::Vec;

use super::{
    user_leaf_flags, vma_merge_allowed, AddressSpace, AddressSpaceError, PageAccess, PageMarks,
    RegionPerms,
};
use crate::mmu_notifier::MmuNotifierEvent;
use crate::{PhysAddr, VirtAddr};

/// Linux `ksm_compatible`: shared, SysV and device-typed (non write-back)
/// mappings ignore `MADV_MERGEABLE`.
pub(crate) fn ksm_compatible(perms: RegionPerms) -> bool {
    !perms.contains(RegionPerms::SHARED)
        && !perms.contains(RegionPerms::SYSV_SHM)
        && !perms.contains(RegionPerms::EXTERNAL_REFS)
        && perms.memory_type() == crate::memtype::MemoryType::WriteBack
}

/// Regions ksmd scans: `VM_MERGEABLE` private ones. In a private file
/// mapping only its anonymous pages, the copies its stores made, are merged:
/// a page of the file's is no anonymous page (`folio_test_anon` in
/// `scan_get_next_rmap_item`), which [`ksm_page`] leaves out.
fn ksm_scannable(perms: RegionPerms) -> bool {
    perms.contains(RegionPerms::MERGEABLE) && ksm_compatible(perms)
}

/// Whether `phys`, a page of a region with `perms`, is one ksmd may merge.
fn ksm_page(perms: RegionPerms, phys: PhysAddr) -> bool {
    !super::private_file_page(perms, phys)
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

/// Backing slots one [`AddressSpace::ksm_next_page`] call examines with the
/// region lock held.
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
        let mut g = self.regions.lock();
        let mut spans = Vec::new();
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
            Self::set_region_flag_range(&mut g, b, e, RegionPerms::MERGEABLE, set, &|boundary| {
                vma_merge_allowed(self.identity(), boundary)
            })?;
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

    /// `[base, end)` of every region, for the whole-space flag updates of
    /// `PR_SET_MEMORY_MERGE`.
    pub(crate) fn ksm_region_spans(&self) -> Vec<(u64, u64)> {
        self.regions
            .lock()
            .iter()
            .map(|r| (r.base.as_u64(), r.base.as_u64().saturating_add(r.len)))
            .collect()
    }

    /// The first resident page at or after `from` in a mergeable region. The
    /// zero page is no page to merge (`vm_normal_page`); it is reported only
    /// where KSM put it, which its dirty state tells (`is_ksm_zero_pte`), so
    /// that the scan can count it (`ksm_zero_pages`).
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
                if phys.raw() == 0 || g.swap_pages.contains(&va) || g.guard_pages.contains(&va) {
                    continue;
                }
                if crate::frame::is_zero_page(*phys) && !r.marks_at(i).contains(PageMarks::DIRTY) {
                    continue;
                }
                if !ksm_page(r.perms, *phys) {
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
        if !ksm_scannable(r.perms) || g.swap_pages.contains(&va) {
            return None;
        }
        let phys = *r.phys.get(((va - r.base.as_u64()) >> 12) as usize)?;
        (phys.raw() != 0 && !crate::frame::is_zero_page(phys) && ksm_page(r.perms, phys))
            .then_some(phys)
    }

    /// `write_protect_page`: take a frame reference on `expected`, the page
    /// `va` maps, and take write access from its leaf. From then on the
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
        if g.swap_pages.contains(&va) || g.cow_pages.contains_key(&va) {
            return false;
        }
        let Some(r) = g.containing(va) else {
            return false;
        };
        let (base, mut perms) = (r.base.as_u64(), r.perms);
        if !ksm_scannable(perms)
            || !ksm_page(perms, expected)
            || r.phys.get(((va - base) >> 12) as usize).copied() != Some(expected)
            || crate::frame::cow::is_pinned(expected)
            // The swap cache has a reference of its own, which
            // `write_protect_page` counts (`folio_test_swapcache`).
            || crate::swap::in_swap_cache(expected)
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
        crate::frame::cow::inc_ref(expected);
        let Some(r) = g.containing(va) else {
            crate::frame::cow::dec_ref(expected);
            return false;
        };
        let index = ((va - base) >> 12) as usize;
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        {
            use crate::paging::{update_4kb_range_existing, LeafUpdate};
            // `write_protect_page` hands what the hardware recorded over to
            // the folio. No leaf, or one that allows no store, is fine as it
            // is: whatever maps the page from here on sees the reference.
            // SAFETY: caller contract; the region lock is held, and the leaf
            // only loses a right.
            let changed = unsafe {
                update_4kb_range_existing(
                    self.root,
                    VirtAddr::new(va),
                    1,
                    false,
                    |_, _, leaf| {
                        r.phys.add_marks(index, super::leaf_marks(leaf));
                        if leaf.writable() {
                            LeafUpdate::Flags(leaf.write_protected())
                        } else {
                            LeafUpdate::Keep
                        }
                    },
                    |_, _, _| {},
                )
            };
            if changed != Ok(0) {
                // A store through an old translation ends here, before the
                // caller looks at the contents.
                self.flush_region_broadcast(VirtAddr::new(va), 1);
            }
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        let _ = (r, index);
        true
    }

    /// `replace_page`: point `va`, write-protected on `old` by
    /// [`Self::ksm_write_protect`], at `kpage` instead, which holds the same
    /// bytes. Takes the mapping's reference on `kpage`; the caller drops
    /// `old`'s two (the mapping's and the write-protect one) on success.
    ///
    /// # Safety
    /// As [`Self::ksm_write_protect`]; `kpage` is a live frame whose
    /// contents can no longer change.
    pub(crate) unsafe fn ksm_replace(&self, va: u64, old: PhysAddr, kpage: PhysAddr) -> bool {
        let mut g = self.regions.lock();
        if g.swap_pages.contains(&va) || g.cow_pages.contains_key(&va) {
            return false;
        }
        let Some(r) = g.containing(va) else {
            return false;
        };
        let (base, perms) = (r.base.as_u64(), r.perms);
        let idx = ((va - base) >> 12) as usize;
        if !ksm_scannable(perms)
            || !ksm_page(perms, old)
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
        // The merged page is dirty from `try_to_merge_one_page` on, and the
        // pte that `replace_page` makes for it has no soft-dirty bit. That of
        // the zero page is made dirty, which marks it KSM's, and with it
        // soft-dirty (`pte_mkdirty`).
        let marks = if crate::frame::is_zero_page(kpage) {
            PageMarks::YOUNG
                .with(PageMarks::DIRTY)
                .with(PageMarks::SOFT_DIRTY)
        } else {
            PageMarks::YOUNG.with(PageMarks::DIRTY)
        };
        r.publish_backing(idx, kpage, marks);
        crate::rmap::remove(old, self.root, VirtAddr::new(va));
        crate::rmap::add(kpage, self.root, VirtAddr::new(va));
        // `replace_page` with the zero page: `dec_mm_counter`, it is no page
        // of the mapping's.
        if crate::frame::is_zero_page(kpage) {
            g.acct.sub_resident(perms, 1);
        }
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        {
            let page = VirtAddr::new(va);
            // SAFETY: caller contract; the region lock is held.
            if unsafe { super::take_leaf(self.root, page, old) }.is_some() {
                // A failed install leaves the page unmapped: its next access
                // faults `kpage` in from the backing.
                // SAFETY: as above; the region names `kpage` now, which is
                // mapped without write access.
                let _ = unsafe {
                    crate::paging::map_4kb(
                        self.root,
                        page,
                        kpage,
                        user_leaf_flags(perms, false, kpage, marks),
                    )
                };
                // No CPU reads `old` any more when the caller drops it.
                self.flush_region_broadcast(page, 1);
            }
        }
        true
    }

    /// `break_ksm` over `[lo, hi)`: give every page that maps a frame
    /// `is_ksm` names, with its marks, a private copy (an unsharing COW
    /// split), whatever the mapping's write permission.
    ///
    /// # Safety
    /// As [`Self::cow_split_mode`] and [`Self::remap_page`].
    pub(crate) unsafe fn ksm_break_range(
        &self,
        lo: u64,
        hi: u64,
        is_ksm: impl Fn(PhysAddr, PageMarks) -> bool,
    ) -> Result<(), AddressSpaceError> {
        let mut pages = Vec::new();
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
                    if phys.raw() != 0 && is_ksm(*phys, r.marks_at(i)) {
                        pages.push(base + ((i as u64) << 12));
                    }
                }
            }
        }
        for va in pages {
            // SAFETY: caller contract.
            unsafe { self.cow_split_mode(VirtAddr::new(va), true) }?;
            // SAFETY: caller contract; the split just repointed the page.
            let _ = unsafe { self.remap_page(VirtAddr::new(va), PageAccess::Read) };
        }
        Ok(())
    }
}
