// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.4): mm/rmap.c (`folio_referenced_one`, `try_to_unmap_one`),
// mm/madvise.c (`madvise_cold_or_pageout_pte_range`, `madvise_free_single_vma`).

//! What an address space says and does about the age of its pages: whether one was used, what
//! `MADV_COLD`, `MADV_PAGEOUT` and `MADV_FREE` make of them, and how one that was given up
//! goes.

use alloc::vec::Vec;

use super::{AddressSpace, AddressSpaceError, RegionPerms};
use crate::frame::{cow, PhysFrame};
use crate::leaf::{test_and_clear_accessed_for_reclaim, LazyFree};
use crate::lru::{self, Isolated, Move};
use crate::mmu_notifier::MmuNotifierEvent;
use crate::vmstat::{split_frame_word, PageKind, VmEvent, ACTIVE, REFERENCED, WORKINGSET};
use crate::{PhysAddr, VirtAddr};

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
        }
        // Another CPU may still read it through a translation that it has.
        self.flush_region_broadcast(va, 1);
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

    /// `folio_mark_lazyfree`: the program gave the page at `phys` up, and nobody else has it.
    /// It is among the pages of files from then on, which go without swap.
    pub(super) fn give_up_page(phys: PhysAddr) {
        let word = cow::frame_memcg_word(phys);
        if matches!(split_frame_word(word), Some((_, PageKind::Anon)))
            && cow::count_beside_cache(phys) <= 1
            && !crate::ksm::is_merged(phys)
        {
            lru::queue(Move::LazyFree, phys);
        }
    }

    /// `MADV_COLD`, or with `page_out` `MADV_PAGEOUT`, for `[base, base + len)`: pages that
    /// nobody else has become inactive, or go to swap or back to their file at once. The pages
    /// of a file go only through a mapping that may write to it. `Unmapped` if there is a hole,
    /// after the rest is done; `OutOfRange` at a mapping that is locked in memory.
    ///
    /// Call it with no lock held; it may sleep.
    pub fn madvise_cold(
        &self,
        base: VirtAddr,
        len: u64,
        page_out: bool,
    ) -> Result<(), AddressSpaceError> {
        if base.as_u64() & 0xFFF != 0 {
            return Err(AddressSpaceError::AlignmentMismatch);
        }
        let end = (len.checked_add(0xFFF))
            .and_then(|len| base.as_u64().checked_add(len & !0xFFF))
            .filter(|end| *end <= Self::USER_HALF_END)
            .ok_or(AddressSpaceError::OutOfRange)?;
        let mut taken: Vec<Isolated> = Vec::new();
        if page_out && taken.try_reserve_exact(PAGE_OUT).is_err() {
            return Err(AddressSpaceError::OutOfRange);
        }
        let mut at = base.as_u64();
        let mut result = Ok(());
        while at < end && result.is_ok() {
            let from = at;
            let (next, seen) = self.cool_part(from, end, page_out.then_some(&mut taken));
            result = seen;
            at = next;
            if next != from {
                self.flush_region_broadcast(VirtAddr::new(from), (next - from) >> 12);
            }
            if !taken.is_empty() {
                crate::vmscan::reclaim_pages(&taken);
                taken.clear();
            }
        }
        result?;
        // `madvise_walk_vmas`
        if self.range_fully_mapped(base, end - base.as_u64()) {
            Ok(())
        } else {
            Err(AddressSpaceError::Unmapped)
        }
    }

    /// `madvise_cold_or_pageout_pte_range` for a part of `[from, end)`: up to [`LOOK`] pages,
    /// or as many as there is room for in `taken`, which gets those that are to go. Returns
    /// where to go on.
    fn cool_part(
        &self,
        from: u64,
        end: u64,
        mut taken: Option<&mut Vec<Isolated>>,
    ) -> (u64, Result<(), AddressSpaceError>) {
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
            // `can_do_file_pageout`
            if taken.is_some()
                && region.perms.contains(RegionPerms::SHARED)
                && !region.perms.contains(RegionPerms::WRITE)
            {
                continue;
            }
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
                    || crate::ksm::is_zero_page(phys);
                // `folio_maybe_mapped_shared`
                if away || crate::rmap::owner_count(phys) != 1 || self.root.as_u64() == 0 {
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
