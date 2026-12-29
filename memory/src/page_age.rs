// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.4): mm/rmap.c (`folio_referenced_one`, `try_to_unmap_one`),
// mm/madvise.c (`madvise_free_single_vma`).

//! What an address space says and does about the age of its pages: whether one was used, what
//! `MADV_FREE` makes of them, and how one that was given up goes.

use alloc::vec::Vec;

use super::{AddressSpace, RegionPerms};
use crate::frame::{cow, PhysFrame};
use crate::leaf::{test_and_clear_accessed_for_reclaim, LazyFree};
use crate::lru::{self, Move};
use crate::mmu_notifier::MmuNotifierEvent;
use crate::vmstat::{split_frame_word, PageKind, VmEvent};
use crate::{PhysAddr, VirtAddr};

/// What the mapping of a page says of it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PageUse {
    /// It was used since this was last asked.
    pub used: bool,
    /// The mapping may run it (`VM_EXEC`).
    pub exec: bool,
    /// The mapping is locked in memory (`VM_LOCKED`).
    pub locked: bool,
}

impl AddressSpace {
    /// `folio_referenced_one` for the mapping of `phys` at `va`, which starts anew with that.
    /// Nothing if it is gone.
    pub(crate) fn page_use(&self, va: VirtAddr, phys: PhysAddr) -> PageUse {
        let table = self.regions.lock();
        let at = va.as_u64();
        let Some(region) = table.containing(at) else {
            return PageUse::default();
        };
        let index = ((at - region.base.as_u64()) >> 12) as usize;
        if region.phys.get(index) != Some(&phys) || self.root.as_u64() == 0 {
            return PageUse::default();
        }
        PageUse {
            // SAFETY: the region lock keeps this live root's tables.
            used: unsafe { test_and_clear_accessed_for_reclaim(self.root, va) } == Some(true),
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
        for (va, _) in pages {
            if found >= max_pages {
                break;
            }
            let before: usize = out.iter().map(|run| run.pages).sum();
            let scan = crate::reclaim::AnonScan::ALL;
            self.collect_anon_reclaim_candidates_at(out, &[va.as_u64()], scan);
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
}
