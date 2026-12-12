// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What `/proc/<pid>/{pagemap,smaps,clear_refs}` ask of an address space:
//! Linux `CONFIG_PROC_PAGE_MONITOR`, `fs/proc/task_mmu.c`.
//!
//! A page is accessed or dirty if its leaf or its
//! [marks](crate::region_backing::PageMarks) say so: the leaf has what the
//! hardware saw, the marks what earlier leaves of the page had. Who clears one
//! of the two clears both.
//!
//! Soft-dirty tracking (`CONFIG_MEM_SOFT_DIRTY`, x86_64 only, as on Linux) is
//! in the marks alone. [`ClearRefs::SoftDirty`] clears the mark of each page and
//! write-protects its leaf, and whatever makes a page writable again records
//! that it is written first (`needs_soft_dirty_wp`). The mark goes where the
//! page goes: to a fork child, into swap and back, to another frame.

use alloc::vec::Vec;

use super::{
    is_device_mapping, is_device_page, shared_page_dirty, AddressSpace, RegionMetadata, RegionPerms,
};
use crate::region_backing::PageMarks;
use crate::{PhysAddr, VirtAddr};

/// Pages looked at with the region lock held: one leaf page table, Linux's
/// `PAGEMAP_WALK_SIZE`.
const BATCH: usize = 512;
/// Slots without a page that [`AddressSpace::next_populated`] passes over in
/// one go, as it holds the region lock.
const SCAN: usize = 64 * BATCH;
const PAGE: u64 = 4096;

/// One page as its owner's page tables have it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PageView {
    /// The frame's number, or the swap type and offset of a swapped-out page
    /// (`swp_type | offset << MAX_SWAPFILES_SHIFT`).
    pub frame: u64,
    /// How many address spaces have the page, or its swap slot; 0 if none is
    /// known to.
    pub sharers: u32,
    flags: u16,
}

impl PageView {
    /// The page is in memory.
    pub const PRESENT: u16 = 1 << 0;
    /// The page is in a swap slot.
    pub const SWAPPED: u16 = 1 << 1;
    /// The page belongs to a file or to shared memory (`!PageAnon`).
    pub const FILE: u16 = 1 << 2;
    /// A frame that is no page of the mapping: a device's, or the zero page
    /// (`vm_normal_page` NULL).
    pub const SPECIAL: u16 = 1 << 3;
    /// `MADV_GUARD_INSTALL` marker.
    pub const GUARD: u16 = 1 << 4;
    /// Touched since the last `clear_refs`.
    pub const YOUNG: u16 = 1 << 5;
    pub const DIRTY: u16 = 1 << 6;
    pub const SOFT_DIRTY: u16 = 1 << 7;
    /// `MADV_FREE`, and not written since.
    pub const LAZY_FREE: u16 = 1 << 8;
    /// Part of a hugetlb page.
    pub const HUGETLB: u16 = 1 << 9;

    #[inline]
    pub fn is(&self, flag: u16) -> bool {
        self.flags & flag != 0
    }
}

/// What to write to `/proc/<pid>/clear_refs`, `enum clear_refs_types`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClearRefs {
    All,
    Anonymous,
    Mapped,
    SoftDirty,
    PeakRss,
}

/// `struct mem_size_stats` for one mapping, in bytes; what is proportional is
/// in bytes `<< PSS_SHIFT`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemSizeStats {
    pub resident: u64,
    pub shared_clean: u64,
    pub shared_dirty: u64,
    pub private_clean: u64,
    pub private_dirty: u64,
    pub referenced: u64,
    pub anonymous: u64,
    pub ksm: u64,
    pub lazyfree: u64,
    pub shared_hugetlb: u64,
    pub private_hugetlb: u64,
    pub swap: u64,
    pub pss: u64,
    pub pss_dirty: u64,
    pub pss_anon: u64,
    pub pss_file: u64,
    pub pss_locked: u64,
    pub swap_pss: u64,
}

impl MemSizeStats {
    /// "Minimize division errors": `fs/proc/task_mmu.c`.
    pub const PSS_SHIFT: u32 = 12;

    /// The sum over several mappings.
    pub fn add(&mut self, other: &Self) {
        for (sum, more) in [
            (&mut self.resident, other.resident),
            (&mut self.shared_clean, other.shared_clean),
            (&mut self.shared_dirty, other.shared_dirty),
            (&mut self.private_clean, other.private_clean),
            (&mut self.private_dirty, other.private_dirty),
            (&mut self.referenced, other.referenced),
            (&mut self.anonymous, other.anonymous),
            (&mut self.ksm, other.ksm),
            (&mut self.lazyfree, other.lazyfree),
            (&mut self.shared_hugetlb, other.shared_hugetlb),
            (&mut self.private_hugetlb, other.private_hugetlb),
            (&mut self.swap, other.swap),
            (&mut self.pss, other.pss),
            (&mut self.pss_dirty, other.pss_dirty),
            (&mut self.pss_anon, other.pss_anon),
            (&mut self.pss_file, other.pss_file),
            (&mut self.pss_locked, other.pss_locked),
            (&mut self.swap_pss, other.swap_pss),
        ] {
            *sum = sum.saturating_add(more);
        }
    }

    /// `smaps_pte_entry` and `smaps_account`.
    fn account(&mut self, page: &PageView, locked: bool, ksm: bool) {
        if page.is(PageView::SWAPPED) {
            self.swap += PAGE;
            self.swap_pss += (PAGE << Self::PSS_SHIFT) / u64::from(page.sharers.max(1));
            return;
        }
        if !page.is(PageView::PRESENT) || page.is(PageView::SPECIAL) {
            return;
        }
        let shared = page.sharers > 1;
        if page.is(PageView::HUGETLB) {
            // smaps_hugetlb_range: counted nowhere else, not even in Rss.
            if shared {
                self.shared_hugetlb += PAGE;
            } else {
                self.private_hugetlb += PAGE;
            }
            return;
        }
        let file = page.is(PageView::FILE);
        let dirty = page.is(PageView::DIRTY);
        self.resident += PAGE;
        if page.is(PageView::YOUNG) {
            self.referenced += PAGE;
        }
        if !file {
            self.anonymous += PAGE;
            if page.is(PageView::LAZY_FREE) {
                self.lazyfree += PAGE;
            }
        }
        if ksm {
            self.ksm += PAGE;
        }
        // smaps_page_accumulate
        let pss = (PAGE << Self::PSS_SHIFT) / u64::from(page.sharers.max(1));
        self.pss += pss;
        if file {
            self.pss_file += pss;
        } else {
            self.pss_anon += pss;
        }
        if locked {
            self.pss_locked += pss;
        }
        if dirty {
            self.pss_dirty += pss;
        }
        *match (shared, dirty) {
            (true, true) => &mut self.shared_dirty,
            (true, false) => &mut self.shared_clean,
            (false, true) => &mut self.private_dirty,
            (false, false) => &mut self.private_clean,
        } += PAGE;
    }
}

impl AddressSpace {
    /// The flags of the leaf that maps `page`, 4 KiB or huge. `None` without
    /// one.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn leaf_flags(&self, page: u64) -> Option<crate::paging::PtFlags> {
        if self.root.as_u64() == 0 {
            return None;
        }
        // SAFETY: `self` keeps its root alive, and the caller's region lock
        // keeps the tables under it in place.
        unsafe { crate::paging::leaf_flags_at(self.root, VirtAddr::new(page)) }
            .map(|(flags, _)| flags)
    }

    /// Describe the pages from `start` on, one after the other, in `out`. A
    /// page outside of every mapping has no flags.
    pub fn page_views(&self, start: VirtAddr, out: &mut [PageView]) {
        let mut base = start.as_u64() & !(PAGE - 1);
        for batch in out.chunks_mut(BATCH) {
            self.page_view_batch(base, batch);
            base = base.saturating_add(batch.len() as u64 * PAGE);
        }
    }

    /// The first page in `[at, end)` that may be resident or swapped out, or
    /// `end`. A walk goes from one to the next, so that it costs what is there
    /// and not what is reserved (`walk_page_range` passes over empty tables).
    pub(crate) fn next_populated(&self, at: u64, end: u64) -> u64 {
        let mut next = end.max(at);
        for region in self.huge_regions.lock().iter() {
            let base = region.base.as_u64();
            if base < next && base.saturating_add(region.len) > at {
                next = base.max(at);
            }
        }
        let regions = self.regions.lock();
        if let Some(&page) = regions.swap_pages.range(at..next).next() {
            next = page;
        }
        if next == at {
            return at;
        }
        let mut left = SCAN;
        for region in regions.overlapping(at, next) {
            let base = region.base.as_u64();
            let first = at.saturating_sub(base) / PAGE;
            let last = next.saturating_sub(base).div_ceil(PAGE);
            for (index, phys) in region.phys.indexed_range(first as usize, last as usize) {
                if phys.raw() != 0 || left == 0 {
                    return (base + index as u64 * PAGE).clamp(at, next);
                }
                left -= 1;
            }
        }
        next
    }

    fn page_view_batch(&self, lo: u64, out: &mut [PageView]) {
        out.fill(PageView::default());
        let hi = lo.saturating_add(out.len() as u64 * PAGE);
        let index = |va: u64| ((va - lo) / PAGE) as usize;
        {
            // `pagemap_hugetlb_range`.
            let huge = self.huge_regions.lock();
            for region in huge.iter() {
                let base = region.base.as_u64();
                let Some(size) = region.frames.first().map(|frame| frame.size_bytes()) else {
                    continue;
                };
                let end = hi.min(base.saturating_add(region.len));
                for va in (lo.max(base)..end).step_by(PAGE as usize) {
                    let offset = va - base;
                    let Some(frame) = region.frames.get((offset / size) as usize) else {
                        break;
                    };
                    let mut view = PageView {
                        frame: (frame.phys() + offset % size) / PAGE,
                        sharers: 1,
                        flags: PageView::PRESENT
                            | PageView::HUGETLB
                            | PageView::YOUNG
                            | PageView::DIRTY,
                    };
                    if region.perms.contains(RegionPerms::SHARED) {
                        view.flags |= PageView::FILE;
                    }
                    if !region.perms.contains(RegionPerms::SOFT_CLEAN) {
                        view.flags |= PageView::SOFT_DIRTY;
                    }
                    out[index(va)] = view;
                }
            }
        }
        let regions = self.regions.lock();
        regions.for_each_overlapping(lo, hi, |region| {
            let base = region.base.as_u64();
            let end = hi.min(base.saturating_add(region.len));
            let perms = region.perms;
            for va in (lo.max(base)..end).step_by(PAGE as usize) {
                let view = &mut out[index(va)];
                if !perms.contains(RegionPerms::SOFT_CLEAN) {
                    view.flags |= PageView::SOFT_DIRTY;
                }
                if regions.guard_pages.contains(&va) {
                    // `softleaf_is_guard_marker`: a marker is a swap entry.
                    view.flags |= PageView::GUARD;
                    continue;
                }
                let index = ((va - base) / PAGE) as usize;
                let marks = region.marks_at(index);
                #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
                if regions.swap_pages.contains(&va) {
                    // The region lock keeps this root's tables in place.
                    if let Some(slot) = crate::swap::swap_entry_at(self.root, VirtAddr::new(va)) {
                        view.frame = u64::from(slot.swap_type) | slot.offset << 5;
                        // `swp_swapcount`.
                        view.sharers = crate::swap::swap_owners(slot);
                        view.flags |= PageView::SWAPPED;
                        // `pte_swp_soft_dirty`.
                        if marks.contains(PageMarks::SOFT_DIRTY) {
                            view.flags |= PageView::SOFT_DIRTY;
                        }
                        continue;
                    }
                }
                let phys = region.backing_at(index);
                if phys.raw() == 0 {
                    continue;
                }
                let shared = perms.contains(RegionPerms::SHARED);
                #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
                let leaf = self.leaf_flags(va).map(super::leaf_marks);
                #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
                let leaf: Option<PageMarks> = None;
                // A page of the mapping's own is present however the leaf is
                // doing: that of a `PROT_NONE` page is there on Linux. A shared
                // page whose leaf was zapped is the file's alone.
                if leaf.is_none() && shared && self.root.as_u64() != 0 && perms.prot_only().0 != 0 {
                    continue;
                }
                view.frame = phys.raw() / PAGE;
                view.flags |= PageView::PRESENT;
                if is_device_page(perms, phys) {
                    view.flags |= PageView::SPECIAL;
                    continue;
                }
                // The zero page: present, with its frame, but no page of the
                // mapping's (`vm_normal_page` NULL): in no RSS, never
                // exclusive, shared by nobody it counts. Its leaf says what
                // any leaf says (`pte_young`, `pte_soft_dirty`).
                let zero = crate::frame::is_zero_page(phys);
                if zero {
                    view.flags |= PageView::SPECIAL;
                } else if super::private_file_page(perms, phys) {
                    // One COW reference is the file's own, the rest one for
                    // each private mapping of the page.
                    view.sharers = crate::frame::cow::count(phys).saturating_sub(1).max(1);
                } else {
                    view.sharers = crate::frame::cow::count(phys).max(1);
                }
                let marks = marks.with(leaf.unwrap_or(PageMarks::NONE));
                let dirty = marks.contains(PageMarks::DIRTY);
                for (mark, flag) in [
                    (PageMarks::YOUNG, PageView::YOUNG),
                    (PageMarks::DIRTY, PageView::DIRTY),
                    (PageMarks::SOFT_DIRTY, PageView::SOFT_DIRTY),
                ] {
                    if marks.contains(mark) {
                        view.flags |= flag;
                    }
                }
                // A private mapping of a file has the file's page until it is
                // written, and a copy of its own after (`PM_FILE` is
                // `!folio_test_anon`).
                if shared || super::private_file_page(perms, phys) {
                    view.flags |= PageView::FILE;
                }
                if marks.contains(PageMarks::LAZY_FREE) && !dirty && !zero {
                    view.flags |= PageView::LAZY_FREE;
                }
            }
        });
    }

    /// `smap_gather_stats` for the mapping `region`.
    pub fn mem_size_stats(&self, region: &RegionMetadata) -> MemSizeStats {
        let mut stats = MemSizeStats::default();
        let mut pages = [PageView::default(); 64];
        let locked = region.perms.contains(RegionPerms::LOCKED);
        let mergeable = region.perms.contains(RegionPerms::MERGEABLE);
        let external = region.perms.contains(RegionPerms::EXTERNAL_REFS);
        // A private mapping of a file maps the file's page until it writes it.
        let private_file = super::maps_file_pages_privately(region.perms);
        let end = region.base.as_u64().saturating_add(region.len);
        let mut at = self.next_populated(region.base.as_u64(), end);
        while at < end {
            let count = (((end - at) / PAGE) as usize).min(pages.len());
            if count == 0 {
                break;
            }
            self.page_views(VirtAddr::new(at), &mut pages[..count]);
            for page in pages[..count].iter_mut() {
                // `folio_test_dirty`, asked for without the region lock: the
                // numbers are old by the time they are read anyway. A page of
                // a file's cache has its state with the cache, which a private
                // file mapping maps until it writes the page; any other page
                // has it with its frame.
                let frame = PhysAddr::new(page.frame * PAGE);
                if page.is(PageView::PRESENT)
                    && !page.is(PageView::SPECIAL | PageView::DIRTY)
                    && (crate::page_flags::is_dirty(frame)
                        || (external || private_file && page.is(PageView::FILE))
                            && shared_page_dirty(frame))
                {
                    page.flags |= PageView::DIRTY;
                }
                let ksm = mergeable
                    && page.sharers > 1
                    && crate::ksm::is_merged(PhysAddr::new(page.frame * PAGE));
                stats.account(page, locked, ksm);
            }
            at = self.next_populated(at + count as u64 * PAGE, end);
        }
        stats
    }

    /// `clear_refs_write`.
    pub fn clear_refs(&self, what: ClearRefs) {
        if what == ClearRefs::PeakRss {
            // `reset_mm_hiwater_rss`.
            self.regions.lock().acct.reset_peak();
            return;
        }
        if what == ClearRefs::SoftDirty && !self.begin_soft_dirty() {
            return;
        }
        let regions: Vec<RegionMetadata> = self.regions_metadata_snapshot();
        for region in &regions {
            let file = region.perms.contains(RegionPerms::SHARED)
                || region.perms.contains(RegionPerms::FILE_DEMAND);
            // `clear_refs_test_walk`: never the pages of a `VM_PFNMAP` VMA
            // (whose `VM_SOFTDIRTY` "4" has cleared all the same), then by the
            // kind of mapping.
            if is_device_mapping(region.perms)
                || what == ClearRefs::Anonymous && file
                || what == ClearRefs::Mapped && !file
            {
                continue;
            }
            let end = region.base.as_u64().saturating_add(region.len);
            let mut at = self.next_populated(region.base.as_u64(), end);
            while at < end {
                let pages = ((end - at) / PAGE).min(BATCH as u64);
                if pages == 0 {
                    break;
                }
                #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
                self.clear_refs_batch(at, at + pages * PAGE, what == ClearRefs::SoftDirty);
                at = self.next_populated(at + pages * PAGE, end);
            }
        }
    }

    /// Start, or start again, to look for written pages. Returns whether this
    /// machine can.
    fn begin_soft_dirty(&self) -> bool {
        if !cfg!(target_arch = "x86_64") || self.root.as_u64() == 0 {
            return false;
        }
        // `vm_flags_clear(vma, VM_SOFTDIRTY)`.
        for region in self.huge_regions.lock().iter_mut() {
            region.perms = region.perms | RegionPerms::SOFT_CLEAN;
        }
        self.regions.lock().mark_soft_clean();
        true
    }

    /// `clear_refs_pte_range` for the pages in `[lo, hi)`.
    ///
    /// What the region table has there now is what counts: a mapping that came
    /// since the snapshot loses a hint, and its soft-dirty state only if it is
    /// not a new one.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn clear_refs_batch(&self, lo: u64, hi: u64, soft_dirty: bool) {
        use crate::paging::{update_4kb_range_existing, LeafUpdate};
        if self.root.as_u64() == 0 {
            return;
        }
        let regions = self.regions.lock();
        let mut protected = false;
        regions.for_each_overlapping(lo, hi, |region| {
            let base = region.base.as_u64();
            let perms = region.perms;
            // `VM_PFNMAP` (a mapping that came since the snapshot).
            if is_device_mapping(perms) || soft_dirty && !perms.contains(RegionPerms::SOFT_CLEAN) {
                return;
            }
            let first = (lo.saturating_sub(base) / PAGE) as usize;
            let last = ((hi - base).div_ceil(PAGE) as usize).min(region.phys.len());
            for (first, slots, marks) in region.phys.marked_chunks(first, last) {
                // `VM_PFNMAP`.
                if slots
                    .iter()
                    .any(|phys| phys.raw() != 0 && is_device_page(perms, *phys))
                {
                    continue;
                }
                // A pinned page may be written at any time without a fault, so
                // it stays dirty (`pte_is_pinned`).
                let pinned = if soft_dirty && !perms.contains(RegionPerms::SHARED) {
                    super::pinned_slots_mask(slots)
                } else {
                    0
                };
                let dirty = marks.pages_with(PageMarks::DIRTY);
                let mut keep = 0u64;
                let mut mapped = 0u64;
                // SAFETY: `self` keeps its root alive and the region lock the
                // leaves in place. No leaf gains a right: one loses its
                // accessed state or its write access.
                let _ = unsafe {
                    update_4kb_range_existing(
                        self.root,
                        VirtAddr::new(base + first as u64 * PAGE),
                        slots.len() as u64,
                        false,
                        |page, _, leaf| {
                            let bit = 1 << page;
                            mapped |= bit;
                            if !soft_dirty {
                                if leaf.young() {
                                    LeafUpdate::Flags(leaf.old())
                                } else {
                                    LeafUpdate::Keep
                                }
                            } else if !leaf.writable() {
                                LeafUpdate::Keep
                            } else if pinned & bit != 0 && (leaf.dirty() || dirty & bit != 0) {
                                keep |= bit;
                                LeafUpdate::Keep
                            } else {
                                protected = true;
                                LeafUpdate::Flags(leaf.write_protected())
                            }
                        },
                        |_, _, _| {},
                    )
                };
                // A pinned page that swap wanted has no leaf for the moment,
                // and gets one again.
                let unmapped = pinned & !mapped;
                if unmapped != 0 {
                    for page in 0..slots.len() {
                        let va = base + (first + page) as u64 * PAGE;
                        if unmapped & (1 << page) != 0 && regions.swap_pages.contains(&va) {
                            keep |= 1 << page;
                        }
                    }
                }
                let all = u64::MAX >> (64 - slots.len());
                if soft_dirty {
                    // Of swapped-out pages too (`pte_swp_clear_soft_dirty`).
                    marks.remove_from(all & !keep, PageMarks::SOFT_DIRTY);
                    marks.add_to(keep, PageMarks::SOFT_DIRTY);
                } else {
                    marks.remove_from(all, PageMarks::YOUNG);
                }
            }
        });
        // A CPU that still has the old translation could store unseen. It must
        // not be left with it when the lock goes: fork and KSM take a leaf
        // without write access for proof that nobody writes to the page. (The
        // accessed state is a hint, and Linux does not flush for it either.)
        if protected {
            self.flush_region_broadcast(VirtAddr::new(lo), (hi - lo) / PAGE);
        }
    }
}

/// `/proc/<pid>/pagemap`: the bits of one entry.
pub mod pagemap {
    use super::PageView;

    pub const PFRAME_MASK: u64 = (1 << 55) - 1;
    pub const SOFT_DIRTY: u64 = 1 << 55;
    pub const MMAP_EXCLUSIVE: u64 = 1 << 56;
    pub const GUARD_REGION: u64 = 1 << 58;
    pub const FILE: u64 = 1 << 61;
    pub const SWAP: u64 = 1 << 62;
    pub const PRESENT: u64 = 1 << 63;

    /// `pte_to_pagemap_entry`. `show_pfn`: the reader may know where in memory
    /// the page is.
    pub fn entry(page: &PageView, show_pfn: bool) -> u64 {
        let mut entry = 0;
        if page.is(PageView::PRESENT) {
            entry |= PRESENT;
            if page.is(PageView::FILE) {
                entry |= FILE;
            }
            if !page.is(PageView::SPECIAL) && page.sharers <= 1 {
                entry |= MMAP_EXCLUSIVE;
            }
        }
        if page.is(PageView::SWAPPED) {
            entry |= SWAP;
        }
        if page.is(PageView::GUARD) {
            entry |= SWAP | GUARD_REGION;
        }
        if page.is(PageView::SOFT_DIRTY) && cfg!(target_arch = "x86_64") {
            entry |= SOFT_DIRTY;
        }
        if show_pfn {
            entry |= page.frame & PFRAME_MASK;
        }
        entry
    }
}
