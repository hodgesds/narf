// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What `/proc/<pid>/{pagemap,smaps,clear_refs}` ask of an address space:
//! Linux `CONFIG_PROC_PAGE_MONITOR`, `fs/proc/task_mmu.c`.
//!
//! Soft-dirty tracking (`CONFIG_MEM_SOFT_DIRTY`, x86_64 only, as on Linux)
//! records the pages that were NOT written since the last
//! [`ClearRefs::SoftDirty`], where Linux records the written ones. The clear
//! write-protects each present page and marks its leaf
//! [`SOFT_CLEAN`](crate::x86_64::paging::PtFlags::SOFT_CLEAN), and the store
//! that then faults gets a leaf without the mark. Every leaf that is built
//! anew has no mark either, so a page that moved, was swapped or was copied
//! for a fork child since the clear reads as written. That errs on the side a
//! user of the bit can live with: it looks at a page once too often.

use alloc::vec::Vec;

use super::{AddressSpace, RegionMetadata, RegionPerms};
use crate::region_backing::Slot;
use crate::{PhysAddr, VirtAddr};

/// Pages looked at with the region lock held: one leaf page table, Linux's
/// `PAGEMAP_WALK_SIZE`.
const BATCH: usize = 512;
/// Slots that a walk passes over in one go, as it holds the region lock.
const SCAN: usize = 64 * BATCH;
const PAGE: u64 = 4096;

/// One page as its owner's page tables have it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PageView {
    /// The frame's number, or the swap type and offset of a swapped-out page
    /// (`swp_type | offset << MAX_SWAPFILES_SHIFT`).
    pub frame: u64,
    /// How many address spaces map the page, or how many swap entries name its slot; 0 if
    /// none is known to.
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
    /// A frame that is no page of memory: a device's, `vm_normal_page` NULL.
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
    /// With [`Self::PRESENT`]: the page moves to another frame just now, and this mapping cannot
    /// reach it meanwhile (`softleaf_is_migration`).
    pub const MOVING: u16 = 1 << 10;

    #[inline]
    pub fn is(&self, flag: u16) -> bool {
        self.flags & flag != 0
    }
}

/// A page that mlock(2) keeps in memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockedPage {
    pub frame: PhysAddr,
    /// Another mapping may have the page too, and may be locked as well.
    pub shared: bool,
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
            // `swp_swapcount`
            self.swap_pss += (PAGE << Self::PSS_SHIFT) / u64::from(page.sharers.max(1));
            return;
        }
        if !page.is(PageView::PRESENT) || page.is(PageView::SPECIAL) {
            return;
        }
        // "maybe shared, but not sure how often" is what Linux says of one that moves.
        let shared = page.sharers > 1 || page.is(PageView::MOVING);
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

/// The state of a present leaf.
struct Leaf {
    young: bool,
    dirty: bool,
    soft_clean: bool,
    lazy_free: bool,
}

impl AddressSpace {
    /// The leaf that maps `page`, 4 KiB or huge. `None` without one.
    #[cfg(target_arch = "x86_64")]
    fn leaf_state(&self, page: u64) -> Option<Leaf> {
        use crate::x86_64::paging::{leaf_flags_at, PtFlags};
        // SAFETY: `self` keeps its root alive, and the caller's region lock
        // keeps the tables under it in place.
        let (flags, _) = unsafe { leaf_flags_at(self.root, VirtAddr::new(page)) }?;
        Some(Leaf {
            young: flags.contains(PtFlags::ACCESSED),
            dirty: flags.contains(PtFlags::DIRTY),
            soft_clean: flags.contains(PtFlags::SOFT_CLEAN),
            lazy_free: flags.contains(PtFlags::LAZYFREE),
        })
    }

    /// The leaf that maps `page`, 4 KiB or huge. `None` without one.
    #[cfg(target_arch = "aarch64")]
    fn leaf_state(&self, page: u64) -> Option<Leaf> {
        use crate::aarch64::paging::{leaf_flags_at, PtFlags};
        // SAFETY: as on x86_64.
        let (flags, _) = unsafe { leaf_flags_at(self.root, VirtAddr::new(page)) }?;
        Some(Leaf {
            young: flags.contains(PtFlags::ACCESSED),
            // `pte_hw_dirty`: the hardware keeps no dirty bit here, so a page
            // counts as written once it can be.
            dirty: flags.may_write(),
            soft_clean: false,
            lazy_free: flags.contains(PtFlags::LAZYFREE),
        })
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    fn leaf_state(&self, _page: u64) -> Option<Leaf> {
        None
    }

    /// What was known of the leaf of `page` when it was taken out, because the page moves.
    fn moving_state(&self, page: u64) -> Option<Leaf> {
        if self.root.as_u64() == 0 {
            return None;
        }
        // SAFETY: as in [`Self::leaf_state`].
        let leaf = unsafe { crate::leaf::moving_leaf(self.root, VirtAddr::new(page)) }?;
        Some(Leaf {
            young: false,
            dirty: leaf.written,
            soft_clean: leaf.soft_clean,
            lazy_free: leaf.given_up,
        })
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
        if let Some((&page, _)) = regions.swap_pages.range(at..next).next() {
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
            for (index, slot) in region.phys.slots(first as usize, last as usize) {
                if slot != Slot::Empty || left == 0 {
                    return (base + index as u64 * PAGE).clamp(at, next);
                }
                left -= 1;
            }
        }
        next
    }

    /// Put the pages from `at` on that are locked in memory here (`PG_mlocked`) into
    /// `out`, which has room and does not grow. Where to go on, or `None` at the end.
    pub fn locked_pages(&self, at: u64, out: &mut Vec<LockedPage>) -> Option<u64> {
        let regions = self.regions.lock();
        if regions.locked_bytes() == 0 {
            return None;
        }
        let mut left = SCAN;
        for region in regions.overlapping(at, Self::USER_HALF_END) {
            let base = region.base.as_u64();
            if left == 0 {
                return Some(base);
            }
            left -= 1;
            if !region.perms.contains(RegionPerms::LOCKED)
                || region.perms.contains(RegionPerms::LOCK_EXEMPT)
            {
                continue;
            }
            let first = (at.saturating_sub(base) / PAGE) as usize;
            for (index, phys) in region.phys.indexed_range(first, region.phys.len()) {
                if left == 0 || out.len() == out.capacity() {
                    return Some(base + index as u64 * PAGE);
                }
                left -= 1;
                if phys.raw() != 0 {
                    let shared = region.perms.contains(RegionPerms::SHARED)
                        || crate::frame::cow::count_beside_cache(*phys) > 1;
                    out.push(LockedPage {
                        frame: *phys,
                        shared,
                    });
                }
            }
        }
        None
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
                if regions.guard_pages.contains(va) {
                    // `softleaf_is_guard_marker`: a marker is a swap entry.
                    view.flags |= PageView::GUARD;
                    continue;
                }
                let entry = if regions.swap_pages.contains_key(&va) {
                    // The region lock keeps this root's tables in place.
                    crate::swap::swap_entry_at(self.root, VirtAddr::new(va))
                } else {
                    regions.kept_entry(va)
                };
                if let Some(entry) = entry {
                    view.frame = u64::from(entry.swap_type) | entry.offset << 5;
                    view.sharers = crate::swap::entry_count(entry);
                    view.flags |= PageView::SWAPPED | PageView::SOFT_DIRTY;
                    continue;
                }
                let slot = ((va - base) / PAGE) as usize;
                let phys = region.backing_at(slot);
                if phys.raw() == 0 {
                    continue;
                }
                // No leaf: one of a shared mapping comes back with the next touch. A private
                // one is there all the same, and Linux has an entry for it: behind
                // `PROT_NONE`, after a fork (`copy_present_ptes`), while it waits for a NUMA
                // hint fault, or while it moves to another frame.
                let mut leaf = self.leaf_state(va);
                let moving = leaf.is_none() && regions.moving_at(va);
                if moving {
                    leaf = self.moving_state(va);
                }
                if leaf.is_none()
                    && self.root.as_u64() != 0
                    && perms.contains(RegionPerms::SHARED)
                    && perms.prot_only().0 != 0
                {
                    continue;
                }
                view.frame = phys.raw() / PAGE;
                view.flags |= PageView::PRESENT;
                if moving {
                    view.flags |= PageView::MOVING;
                }
                if perms.contains(RegionPerms::LOCK_EXEMPT) && !crate::frame::is_system_ram(phys) {
                    view.flags |= PageView::SPECIAL;
                    continue;
                }
                view.sharers = if crate::shmem::is_counted(phys) {
                    // Its file has a reference too, and maybe a pipe.
                    crate::rmap::owner_count(phys) as u32
                } else {
                    crate::frame::cow::count_beside_cache(phys)
                }
                .max(1);
                if moving {
                    // `smaps_account` counts it in full, since who has it is not settled.
                    view.sharers = 1;
                }
                let hidden = || Leaf {
                    young: false,
                    dirty: false,
                    soft_clean: false,
                    lazy_free: region.phys.given_up(slot, 1) != 0,
                };
                let Leaf {
                    young,
                    dirty,
                    soft_clean,
                    lazy_free,
                } = leaf.unwrap_or_else(hidden);
                // A private mapping of a file has the file's page until it is
                // written. NARF reads the page into a frame of the mapping.
                let file = perms.contains(RegionPerms::SHARED)
                    || perms.contains(RegionPerms::FILE_DEMAND) && !dirty;
                if file {
                    view.flags |= PageView::FILE;
                }
                if young {
                    view.flags |= PageView::YOUNG;
                }
                // An anonymous page has no other copy, so it is dirty from the
                // start, unless MADV_FREE gave the contents up.
                if dirty || !file && !lazy_free {
                    view.flags |= PageView::DIRTY;
                }
                if lazy_free && !dirty {
                    view.flags |= PageView::LAZY_FREE;
                }
                if !soft_clean {
                    view.flags |= PageView::SOFT_DIRTY;
                }
            }
        });
    }

    /// `smap_gather_stats` for the mapping `region`.
    pub fn mem_size_stats(&self, region: &RegionMetadata) -> MemSizeStats {
        let mut stats = MemSizeStats::default();
        let mut pages = [PageView::default(); 64];
        let locked = region.perms.contains(RegionPerms::LOCKED);
        let end = region.base.as_u64().saturating_add(region.len);
        let mut at = self.next_populated(region.base.as_u64(), end);
        while at < end {
            let count = (((end - at) / PAGE) as usize).min(pages.len());
            if count == 0 {
                break;
            }
            self.page_views(VirtAddr::new(at), &mut pages[..count]);
            for page in &pages[..count] {
                let ksm = page.is(PageView::PRESENT)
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
                || region.perms.contains(RegionPerms::FILE_DEMAND)
                || region.perms.contains(RegionPerms::ZERO_FILE);
            // `clear_refs_test_walk`: by the kind of mapping.
            if what == ClearRefs::Anonymous && file || what == ClearRefs::Mapped && !file {
                continue;
            }
            let end = region.base.as_u64().saturating_add(region.len);
            let mut at = self.next_populated(region.base.as_u64(), end);
            while at < end {
                let pages = ((end - at) / PAGE).min(BATCH as u64);
                if pages == 0 {
                    break;
                }
                self.clear_refs_batch(at, pages, what == ClearRefs::SoftDirty);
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
        // Before the first page is write-protected: a store to it faults from
        // then on, and the fault has to know why.
        self.soft_dirty
            .store(true, core::sync::atomic::Ordering::Release);
        // `vm_flags_clear(vma, VM_SOFTDIRTY)`.
        for region in self.huge_regions.lock().iter_mut() {
            region.perms = region.perms | RegionPerms::SOFT_CLEAN;
        }
        self.regions.lock().mark_soft_clean();
        true
    }

    /// Whether pages may be write-protected to see the next store to them,
    /// whatever their mapping says.
    #[inline]
    pub(super) fn tracks_soft_dirty(&self) -> bool {
        cfg!(target_arch = "x86_64") && self.soft_dirty.load(core::sync::atomic::Ordering::Acquire)
    }

    /// `soft_dirty` only where [`Self::begin_soft_dirty`] said yes.
    fn clear_refs_batch(&self, base: u64, pages: u64, soft_dirty: bool) {
        // A mapping that went away since the snapshot has no leaves, and one
        // that came has lost nothing but a hint or the right to write without a
        // fault.
        let regions = self.regions.lock();
        #[cfg(target_arch = "x86_64")]
        if soft_dirty {
            let mut protected = false;
            let moving = regions.moving_in(base, base + pages * PAGE);
            for page in 0..pages {
                let va = VirtAddr::new(base + page * PAGE);
                // SAFETY: `self` keeps its root alive; a missing or huge leaf is
                // left alone.
                protected |= unsafe { crate::x86_64::paging::mark_soft_clean_4kb(self.root, va) };
                if moving {
                    // SAFETY: as above.
                    unsafe { crate::leaf::mark_moving_soft_clean(self.root, va) };
                }
            }
            // `clear_soft_dirty` took write access away, so every CPU has to forget
            // these translations (`flush_tlb_mm`), and before the region lock goes:
            // a fork that finds a leaf read-only shares the page without a flush of
            // its own. Linux keeps fork out until the flush with the lock of the mm,
            // and has the others look at `mm_tlb_flush_pending`.
            if protected {
                self.flush_region_broadcast(VirtAddr::new(base), pages);
            }
            return;
        }
        debug_assert!(!soft_dirty);
        if self.root.as_u64() == 0 {
            return;
        }
        for page in 0..pages {
            let va = VirtAddr::new(base + page * PAGE);
            // The accessed bit is a hint, and Linux does not flush for it here either.
            // SAFETY: `self` keeps its root alive.
            unsafe { crate::leaf::test_and_clear_accessed(self.root, va) };
        }
        drop(regions);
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

    /// `SWP_MIGRATION_READ`: the type of the swap entry that a page has while it moves. The
    /// offset is its frame. Linux gives out the last types of all for such things, and which
    /// that are depends on how it was configured.
    pub const MIGRATION_READ: u64 = 28;

    /// `pte_to_pagemap_entry`. `show_pfn`: the reader may know where in memory
    /// the page is.
    pub fn entry(page: &PageView, show_pfn: bool) -> u64 {
        let mut entry = 0;
        let mut frame = page.frame;
        if page.is(PageView::PRESENT) {
            if page.is(PageView::FILE) {
                entry |= FILE;
            }
            if page.is(PageView::MOVING) {
                entry |= SWAP;
                frame = MIGRATION_READ | page.frame << 5;
            } else {
                entry |= PRESENT;
                if !page.is(PageView::SPECIAL) && page.sharers <= 1 {
                    entry |= MMAP_EXCLUSIVE;
                }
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
            entry |= frame & PFRAME_MASK;
        }
        entry
    }
}
