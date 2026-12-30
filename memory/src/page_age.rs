// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.4): mm/rmap.c (`folio_referenced_one`, `try_to_unmap_one`),
// mm/madvise.c (`madvise_cold_or_pageout_pte_range`, `madvise_free_single_vma`), mm/memory.c
// (`zap_present_folio_ptes`), mm/mremap.c (`move_ptes`).

//! What an address space says and does about the age of its pages: whether one was used, what
//! `MADV_COLD`, `MADV_PAGEOUT` and `MADV_FREE` make of them, how one that was given up goes,
//! and what stays known of its use when its mapping ends or moves.

use alloc::vec::Vec;

use super::{AddressSpace, AddressSpaceError, Region, RegionPerms};
use crate::frame::{cow, PhysFrame};
use crate::leaf::{
    mark_used, test_and_clear_accessed_for_reclaim, used_pages, LazyFree, USED_PAGES,
};
use crate::lru::{self, Isolated, Move};
use crate::mmu_notifier::MmuNotifierEvent;
use crate::vmstat::{split_frame_word, PageKind, VmEvent, ACTIVE, REFERENCED, WORKINGSET};
use crate::{PhysAddr, VirtAddr, PAGE_SIZE};

/// What the mapping of a page says of it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PageUse {
    /// It was used since this was last asked, and that says something of what comes next
    /// (`vma_has_recency`).
    pub used: bool,
    /// The mapping may run it (`VM_EXEC`).
    pub exec: bool,
    /// The mapping is locked in memory (`VM_LOCKED`).
    pub locked: bool,
}

/// A mapping that `MADV_PAGEOUT` comes to.
struct Advised {
    base: u64,
    end: u64,
    /// No other mapping of the address space has had this number.
    id: u64,
    of_file: bool,
}

/// `!vma_is_anonymous`: a mapping of a file or of shared memory.
fn has_file(perms: RegionPerms) -> bool {
    perms.contains(RegionPerms::SHARED) || perms.contains(RegionPerms::FILE_DEMAND)
}

/// Pages looked at under one hold of the region lock.
const LOOK: usize = 512;
/// Pages that `MADV_PAGEOUT` takes off the lists before they are written.
const PAGE_OUT: usize = 256;

impl AddressSpace {
    /// `folio_referenced_one` for the mapping of `phys` at `va`, which starts anew with that,
    /// unless its use tells nothing or `counts` says that it does not matter. Nothing if it is
    /// gone.
    pub(crate) fn page_use(&self, va: VirtAddr, phys: PhysAddr, counts: bool) -> PageUse {
        let table = self.regions.lock();
        let at = va.as_u64();
        let Some(region) = table.containing(at) else {
            return PageUse::default();
        };
        let index = ((at - region.base.as_u64()) >> 12) as usize;
        if region.phys.get(index) != Some(&phys) || self.root.as_u64() == 0 {
            return PageUse::default();
        }
        let was_used = || {
            // SAFETY: the region lock keeps this live root's tables.
            let used = unsafe { test_and_clear_accessed_for_reclaim(self.root, va) };
            used == Some(true)
        };
        PageUse {
            used: counts && region.perms.has_recency() && was_used(),
            exec: region.perms.contains(RegionPerms::EXEC),
            locked: region.perms.contains(RegionPerms::LOCKED),
        }
    }

    /// `zap_present_folio_ptes`: the mapping of the pages `first..end` of `region` ends, or it
    /// lets go of them, or they get guard markers. The lists learn which pages of a file or of shared memory were
    /// used through it, unless that tells nothing. The private ones end with it.
    ///
    /// # Safety
    /// The caller keeps the region and the live root's tables, and has not touched the leaves.
    // Not in the frame of its callers: the end of an address space is on a deep path.
    #[inline(never)]
    pub(super) unsafe fn hand_on_use(&self, region: &Region, first: usize, end: usize) {
        if !region.perms.contains(RegionPerms::SHARED)
            || !region.perms.has_recency()
            || self.root.as_u64() == 0
        {
            return;
        }
        // Pages of one folio beside each other are one use of it.
        let mut last = None;
        for (index, slots) in region.phys.chunks(first, end) {
            for (step, slots) in slots.chunks(USED_PAGES).enumerate() {
                let at = (index + step * USED_PAGES) as u64;
                let base = VirtAddr::new(region.base.as_u64() + at * PAGE_SIZE);
                // SAFETY: forwarded.
                let used = unsafe { used_pages(self.root, base, slots.len()) };
                for (page, &phys) in slots.iter().enumerate() {
                    if (used >> page) & 1 == 0 || phys.raw() == 0 {
                        continue;
                    }
                    let folio = lru::folio_of(phys);
                    if let Some(folio) = folio.filter(|_| folio != last) {
                        crate::active::mark_accessed(folio, lru::folio_pages(folio) as usize);
                    }
                    last = folio;
                }
            }
        }
    }

    /// `move_ptes`: the first `pages` pages of `moved` are mapped there and still at `from`.
    /// Those that were used there count as used where they are now.
    ///
    /// # Safety
    /// The caller keeps the region and the live root's tables.
    #[inline(never)]
    pub(super) unsafe fn carry_use(&self, moved: &Region, from: VirtAddr, pages: usize) {
        for (index, slots) in moved.phys.chunks(0, pages) {
            for (step, slots) in slots.chunks(USED_PAGES).enumerate() {
                let at = (index + step * USED_PAGES) as u64 * PAGE_SIZE;
                let (from, to) = (from.as_u64() + at, moved.base.as_u64() + at);
                // SAFETY: forwarded.
                unsafe {
                    let used = used_pages(self.root, VirtAddr::new(from), slots.len());
                    mark_used(self.root, VirtAddr::new(to), used);
                }
            }
        }
    }

    /// Free the page at `va` in `phys`, which the program gave up with `MADV_FREE`, and which
    /// nobody else has. `Some(false)`: it was written to since, or somebody holds it, and it
    /// stays like any other. `None`: it is not there any more, or cannot go now.
    pub(crate) fn discard_lazyfree_page(&self, va: VirtAddr, phys: PhysAddr) -> Option<bool> {
        let at = va.as_u64();
        if self.root.as_u64() == 0 {
            return None;
        }
        {
            let mut table = self.regions.lock();
            let (perms, index) = {
                let region = table.containing(at)?;
                let index = ((at - region.base.as_u64()) >> 12) as usize;
                (region.phys.get(index) == Some(&phys)).then_some((region.perms, index))?
            };
            let keeps = [
                RegionPerms::LOCKED,
                RegionPerms::SHARED,
                RegionPerms::FILE_DEMAND,
            ];
            if keeps.into_iter().any(|flag| perms.contains(flag))
                || table.swap_pages.contains_key(&at)
                || table.cow_pages.contains_key(&at)
                || table.moving_at(at)
            {
                return None;
            }
            // Pins are taken under the region lock, so this stays so.
            let verdict = if cow::is_pinned(phys) || cow::count_beside_cache(phys) > 1 {
                LazyFree::Keep
            } else {
                LazyFree::Take
            };
            let mut taken = false;
            // SAFETY: the region lock keeps the backing and this live root's tables.
            let walked = unsafe {
                crate::leaf::lazyfree_take_clean_4kb_range(
                    self.root,
                    va,
                    1,
                    |_| verdict,
                    |_, _| taken = true,
                )
            };
            if walked.is_err() {
                return None;
            }
            if !taken {
                return Some(false);
            }
            self.notify_invalidate(at, at.saturating_add(4096), MmuNotifierEvent::Clear);
            crate::rmap::remove(phys, self.root, va);
            let region = table
                .containing_backing_mut(at)
                .expect("the mapping was there under the same lock");
            region.store_backing(index, PhysAddr::new(0));
            table.acct.note_peak();
            table.acct.resident_pages = table.acct.resident_pages.saturating_sub(1);
            // Before the region lock goes: a fault may give the address a new page at once,
            // and then no CPU may read the old one any more. No VMA transaction is held.
            self.flush_region_broadcast(va, 1);
        }
        crate::memcg::count_event_at(phys, VmEvent::Pglazyfreed, 1);
        crate::vmstat::count_event(VmEvent::Pglazyfreed, 1);
        crate::frame::free_frame(PhysFrame::new(phys));
        Some(true)
    }

    /// Discard up to `max_pages` pages that were given up and not written to since. Returns
    /// how many went.
    #[doc(hidden)]
    pub fn discard_lazyfree_pages(&self, max_pages: usize) -> usize {
        let pages = self.__test_resident_pages();
        (pages.into_iter())
            .filter(|&(va, phys)| self.discard_lazyfree_page(va, phys) == Some(true))
            .take(max_pages)
            .count()
    }

    /// The private pages of the address space and where they are, in ascending order.
    #[doc(hidden)]
    pub fn __test_resident_pages(&self) -> Vec<(VirtAddr, PhysAddr)> {
        let mut pages = Vec::with_capacity(4096);
        let table = self.regions.lock();
        for (_, entry) in table.by_base.range(0, u64::MAX) {
            let region = &entry.region;
            for (index, &phys) in region.phys.indexed_range(0, region.phys.len()) {
                let va = region.base.as_u64() + ((index as u64) << 12);
                if phys.raw() != 0 && pages.len() < pages.capacity() {
                    pages.push((VirtAddr::new(va), phys));
                }
            }
        }
        pages
    }

    /// What reclaim would take of the address space now, as it goes through its pages in
    /// order: those that were not used since the last look, `max_pages` or a few more.
    #[doc(hidden)]
    pub fn collect_anon_reclaim_candidates(
        &self,
        out: &mut Vec<crate::reclaim::ReclaimRangeCandidate>,
        max_pages: usize,
    ) {
        let pages = self.__test_resident_pages();
        let mut found = 0;
        for (va, phys) in pages {
            if found >= max_pages {
                break;
            }
            let before: usize = out.iter().map(|run| run.pages).sum();
            let scan = crate::reclaim::AnonScan::ALL;
            self.collect_anon_reclaim_candidates_at(out, &[(va.as_u64(), phys)], scan);
            found += out.iter().map(|run| run.pages).sum::<usize>() - before;
        }
    }

    /// `folio_mark_lazyfree`: the program gave the page at `phys` up. It is among the pages of
    /// files from then on, which go without swap. Whether others want it reclaim finds out
    /// ([`super::given_up`]). Those who have a page that KSM merged do not know of each other.
    pub(super) fn give_up_page(phys: PhysAddr) {
        let word = cow::frame_memcg_word(phys);
        if matches!(split_frame_word(word), Some((_, PageKind::Anon)))
            && !crate::ksm::is_merged(phys)
        {
            lru::queue(Move::LazyFree, phys);
        }
    }

    /// `MADV_COLD`, or with `page_out` `MADV_PAGEOUT`, for `[base, base + len)`: pages that
    /// nobody else has become inactive, or go to swap or back to their file at once. The pages
    /// that a mapping has of its file go only if `page_out` says so of an address in it, which
    /// is asked with no lock held (`can_do_file_pageout`); the private ones go in any case.
    ///
    /// The mappings of the range are gone through in order, as for
    /// [`Self::madvise_dontneed`]: `OutOfRange` at the first one that is locked in memory or
    /// has huge pages (`can_madv_lru_vma`), with the ones before it done; `Unmapped` if there
    /// is a hole, after the rest is done.
    ///
    /// Call it with no lock held; it may sleep.
    pub fn madvise_cold(
        &self,
        base: VirtAddr,
        len: u64,
        page_out: Option<&dyn Fn(VirtAddr) -> bool>,
    ) -> Result<(), AddressSpaceError> {
        let (lo, hi) = Self::advised_range(base, len)?;
        let mut taken: Vec<Isolated> = Vec::new();
        if page_out.is_some() && taken.try_reserve_exact(PAGE_OUT).is_err() {
            return Err(AddressSpaceError::AllocationFailed);
        }
        // A page that was touched just now may still be on its way to its list.
        lru::drain();
        let (stop, walked) = {
            let huge = self.huge_regions.lock();
            let regions = self.regions.lock();
            let locked = |perms: RegionPerms| perms.contains(RegionPerms::LOCKED);
            Self::discard_walk(&huge, &regions, lo, hi, true, locked)
        };
        // There is no page above user memory.
        let end = stop.min(Self::USER_HALF_END);
        let mut at = lo;
        // The mapping that was asked about last, by its number, and the answer.
        let mut asked = None;
        while at < end {
            let from = at;
            let mut stop = end;
            let mut files_of = None;
            if let Some(may_go) = page_out {
                if let Some(mapping) = self.mapping_from(from) {
                    stop = end.min(mapping.end);
                    let may_go = match asked {
                        Some((id, may_go)) if id == mapping.id => may_go,
                        _ => mapping.of_file && may_go(VirtAddr::new(mapping.base.max(from))),
                    };
                    asked = Some((mapping.id, may_go));
                    files_of = may_go.then_some(mapping.id);
                }
            }
            let taken_here = page_out.is_some().then_some((&mut taken, files_of));
            let (next, seen) = self.cool_part(from, stop, taken_here);
            at = next;
            if next != from {
                self.flush_region_broadcast(VirtAddr::new(from), (next - from) >> 12);
            }
            if !taken.is_empty() {
                crate::vmscan::reclaim_pages(&taken);
                taken.clear();
            }
            // One was locked since the walk above.
            seen?;
        }
        walked
    }

    /// The first mapping that ends after `from`.
    fn mapping_from(&self, from: u64) -> Option<Advised> {
        let table = self.regions.lock();
        let first = table
            .by_base
            .predecessor_or_equal(from)
            .map_or(from, |(base, _)| base);
        let end_of = |region: &Region| region.base.as_u64().saturating_add(region.len);
        (table.by_base.range(first, u64::MAX))
            .map(|(_, entry)| entry)
            .find(|entry| end_of(&entry.region) > from)
            .map(|entry| Advised {
                base: entry.region.base.as_u64(),
                end: end_of(&entry.region),
                id: entry.mapping_id,
                of_file: has_file(entry.region.perms),
            })
    }

    /// `madvise_cold_or_pageout_pte_range` for a part of `[from, end)`: up to [`LOOK`] pages,
    /// or as many as there is room for in `taken`, which gets those that are to go. With that
    /// comes the number of the mapping whose file's pages may go. Returns where to go on.
    fn cool_part(
        &self,
        from: u64,
        end: u64,
        taken: Option<(&mut Vec<Isolated>, Option<u64>)>,
    ) -> (u64, Result<(), AddressSpaceError>) {
        let (mut taken, files_of) = taken.unzip();
        let table = self.regions.lock();
        let first = table
            .by_base
            .predecessor_or_equal(from)
            .map_or(from, |(base, _)| base);
        let mut looked = 0;
        for (_, entry) in table.by_base.range(first, end) {
            let region = &entry.region;
            let base = region.base.as_u64();
            if base.saturating_add(region.len) <= from {
                continue;
            }
            // `can_madv_lru_vma`
            if region.perms.contains(RegionPerms::LOCKED) {
                return (base.max(from), Err(AddressSpaceError::OutOfRange));
            }
            // `pageout_anon_only_filter`. It is another mapping by now if the number differs.
            let anon_only = files_of.is_some_and(|files_of| {
                has_file(region.perms) && files_of != Some(entry.mapping_id)
            });
            let pages = region.phys.len();
            let skip = ((from.saturating_sub(base) >> 12) as usize).min(pages);
            for (index, &phys) in region.phys.indexed_range(skip, pages) {
                let va = base + ((index as u64) << 12);
                if va >= end {
                    return (end, Ok(()));
                }
                if looked == LOOK || taken.as_ref().is_some_and(|taken| taken.len() == PAGE_OUT) {
                    return (va, Ok(()));
                }
                looked += 1;
                let away = phys.raw() == 0
                    || table.swap_pages.contains_key(&va)
                    || table.moving_at(va)
                    || crate::ksm::is_zero_page(phys);
                if away || self.root.as_u64() == 0 {
                    continue;
                }
                let is_anon = crate::vmstat::kind_of(phys) == Some(PageKind::Anon);
                // `folio_maybe_mapped_shared`. A private page that a fork child has not touched
                // is not in the reverse map for it, so whether others have one goes by its
                // references. The child may be the last who has it, and nobody is there then.
                let mine = match crate::rmap::sole_owner(phys) {
                    Some(owner) => owner.root == self.root && owner.va.as_u64() == va,
                    None => is_anon && crate::rmap::owner_count(phys) == 0,
                };
                if !mine || (is_anon && cow::count_beside_cache(phys) > 1) {
                    continue;
                }
                if anon_only && !is_anon {
                    continue;
                }
                // SAFETY: the region lock keeps this live root's tables.
                unsafe { test_and_clear_accessed_for_reclaim(self.root, VirtAddr::new(va)) };
                cow::change_frame_word(phys, |word| {
                    let was_active = if word & ACTIVE != 0 { WORKINGSET } else { 0 };
                    (word != 0).then_some((word & !REFERENCED) | was_active)
                });
                // The mapping keeps the page while the region lock is held.
                match taken.as_deref_mut() {
                    Some(taken) => taken.extend(
                        lru::isolate_page(phys).filter(|page| !lru::put_back_if_unevictable(page)),
                    ),
                    None => lru::queue(Move::Deactivate, phys),
                }
            }
        }
        (end, Ok(()))
    }
}
