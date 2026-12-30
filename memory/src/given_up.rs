// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.4): mm/madvise.c (`madvise_free_pte_range`), mm/memory.c
// (`copy_present_ptes`), mm/rmap.c (`ttu_anon_lazyfree_folio`), mm/vmscan.c
// (`shrink_folio_list`).

//! Pages that `MADV_FREE` gave up, whoever has them and wherever they lie.
//!
//! That a page was given up is said twice: once for the page, which is among those that go
//! without swap from then on (`folio_mark_lazyfree`), and for each process that gave it up,
//! together with whether that process wrote to the page since. A page goes if all who
//! have it gave it up and none of them wrote. If somebody still wants it, reclaim makes it a
//! page like any other again when it comes to it (`folio_set_swapbacked`).
//!
//! The leaf of the page says it for a process, as on Linux. A page without a leaf, as fork
//! leaves it to a child or `PROT_NONE` hides it, has that where the mapping has its frame
//! ([`RegionBacking::given_up`](crate::region_backing::RegionBacking::given_up)). So nobody
//! needs a page table for this. It goes from one place to the other with the first leaf and with
//! the last: whoever makes a leaf for a page that had none asks there
//! ([`super::first_leaf_flags`]), and [`AddressSpace::hide_given_up`] puts it there. A leaf that
//! is taken away without that leaves a page that is wanted. Where it says that a page was given
//! up, no leaf is there.
//!
//! `mprotect` and `mremap` and a move to another frame keep it, as Linux does
//! (`change_pte_range`, `move_ptes`, `remove_migration_pte`).
//!
//! All of this is under the region lock.

#[cfg(feature = "kernel-test")]
#[path = "given_up_tests.rs"]
mod tests;

use super::swap_shared::{is_refused, with_all_marked, GoneTo, SharedSwapOut};
use super::{AddressSpace, Region, RegionTable};
use crate::frame::PhysFrame;
use crate::leaf::{
    count_given_up, given_up_pages, lazyfree_cancel_4kb, lazyfree_mark_4kb_range, mapped_pages,
    put_back, take_given_up, take_given_up_pages,
};
use crate::swap::SharedVictim;
use crate::vmstat::VmEvent;
use crate::{PhysAddr, VirtAddr, PAGE_SIZE};

use alloc::vec::Vec;

/// Where page `index` of `region` is.
fn page_of(region: &Region, index: usize) -> VirtAddr {
    VirtAddr::new(region.base.as_u64() + index as u64 * PAGE_SIZE)
}

impl AddressSpace {
    /// Those of the `pages` pages from `first` on of `region`, which lie in one chunk of its
    /// backing, that the program gave up and has not written to since, the first one in the
    /// lowest bit. Their leaves are at `at`, as far as they have some.
    fn given_up_in(&self, region: &Region, first: usize, pages: usize, at: VirtAddr) -> u64 {
        // SAFETY: the caller's region lock keeps the tables of this live root.
        let (mapped, given_up) = unsafe {
            (
                mapped_pages(self.root, at, pages),
                given_up_pages(self.root, at, pages),
            )
        };
        given_up | (region.phys.given_up(first, pages) & !mapped)
    }

    /// `madvise_free_pte_range` for the pages of `slots`, which is a chunk of the backing of
    /// `region` that begins with page `first`: the program gives them up, except for those that
    /// `busy` names, the first one in the lowest bit. Returns how many it gave up.
    ///
    /// The caller has every CPU forget the pages, before which this does not count.
    pub(super) fn mark_given_up(
        &self,
        region: &Region,
        first: usize,
        slots: &[PhysAddr],
        busy: u64,
    ) -> u64 {
        let (at, pages) = (page_of(region, first), slots.len());
        // SAFETY: the caller's region lock keeps the tables of this live root.
        let (mapped, marked) = unsafe {
            let markable = |page: u64| (busy >> page) & 1 == 0;
            let marked = lazyfree_mark_4kb_range(self.root, at, pages as u64, markable);
            (mapped_pages(self.root, at, pages), marked.unwrap_or(0))
        };
        // As after a fork, or behind `PROT_NONE`.
        let before = region.phys.given_up(first, pages);
        let mut leafless = 0;
        for (page, &phys) in slots.iter().enumerate() {
            if phys.raw() != 0 && ((mapped | busy) >> page) & 1 == 0 {
                leafless |= 1 << page;
                if (before >> page) & 1 == 0 {
                    count_given_up(phys);
                }
            }
        }
        region.phys.set_given_up(first, pages, leafless);
        marked + u64::from(leafless.count_ones())
    }

    /// `change_pte_range`: the leaves of `region` are about to go, because nobody may use it any
    /// more. What they say of pages that were given up stays known. The caller has every CPU
    /// forget the leaves.
    #[inline(never)]
    pub(super) fn hide_given_up(&self, region: &Region) {
        for (first, slots) in region.phys.chunks(0, region.phys.len()) {
            let (pages, at) = (slots.len(), page_of(region, first));
            // SAFETY: the caller's region lock keeps the tables of this live root.
            let mapped = unsafe { mapped_pages(self.root, at, pages) };
            if mapped != 0 {
                let hidden = region.phys.given_up(first, pages) & !mapped;
                // SAFETY: as above.
                let taken = unsafe { take_given_up_pages(self.root, at, pages) };
                region.phys.set_given_up(first, pages, hidden | taken);
            }
        }
    }

    /// `move_ptes`: `moved` is about to get the leaves of its first `pages` pages, which have
    /// theirs from `from` on still. Those that were given up there are given up where they go.
    #[inline(never)]
    pub(super) fn bring_given_up(&self, moved: &Region, from: VirtAddr, pages: usize) {
        for (first, slots) in moved.phys.chunks(0, pages) {
            let at = VirtAddr::new(from.as_u64() + first as u64 * PAGE_SIZE);
            let given_up = self.given_up_in(moved, first, slots.len(), at);
            moved.phys.set_given_up(first, slots.len(), given_up);
        }
    }

    /// The other half of [`Self::bring_given_up`]: `moved` has its leaves, and those from `from`
    /// on are about to go. A CPU can write to a page through its old leaf until then, and what is
    /// written to is wanted. The caller has every CPU forget the old leaves.
    #[inline(never)]
    pub(super) fn settle_given_up(&self, moved: &Region, from: VirtAddr, pages: usize) {
        for (first, slots) in moved.phys.chunks(0, pages) {
            let at = VirtAddr::new(from.as_u64() + first as u64 * PAGE_SIZE);
            let to = page_of(moved, first);
            // SAFETY: the caller's region lock keeps the tables of this live root, here and
            // below.
            let marked = unsafe { given_up_pages(self.root, to, slots.len()) };
            if marked == 0 {
                continue;
            }
            // SAFETY: as above. What is still mapped after this was written to.
            let mut written = unsafe {
                take_given_up_pages(self.root, at, slots.len());
                marked & mapped_pages(self.root, at, slots.len())
            };
            while written != 0 {
                let page = first + written.trailing_zeros() as usize;
                // SAFETY: as above.
                unsafe { lazyfree_cancel_4kb(self.root, page_of(moved, page)) };
                written &= written - 1;
            }
        }
    }

    /// `copy_present_ptes` for the pages of `regions`, the mappings here, that the program gave
    /// up and has not written to since: the child that a fork is making, which has
    /// `child_regions`, gave them up as well. No CPU writes to them any more without a fault.
    #[inline(never)]
    pub(super) fn share_given_up(&self, regions: &RegionTable, child_regions: &mut RegionTable) {
        if self.root.as_u64() == 0 {
            return;
        }
        let mut any = false;
        for region in child_regions.iter() {
            let own = regions.get(region.base.as_u64());
            let Some(own) = own.filter(|own| own.perms.is_anonymous()) else {
                continue;
            };
            for (first, slots) in region.phys.chunks(0, region.phys.len()) {
                let mut shared = self.given_up_in(own, first, slots.len(), page_of(own, first));
                for (page, phys) in slots.iter().enumerate() {
                    // The child has a copy of a pinned page.
                    if own.phys.get(first + page) != Some(phys) {
                        shared &= !(1 << page);
                    }
                }
                region.phys.set_given_up(first, slots.len(), shared);
                any |= shared != 0;
            }
        }
        child_regions.gave_up = any;
    }

    /// The page at `va` is written to in a way that its leaf does not show, or may be from now
    /// on: the program wants it. `table` is that of this address space.
    pub(super) fn want_page(&self, table: &RegionTable, va: u64) {
        // SAFETY: the region lock keeps the tables of this live root.
        unsafe { lazyfree_cancel_4kb(self.root, VirtAddr::new(va)) };
        if table.gave_up {
            if let Some(region) = table.containing(va) {
                let index = ((va - region.base.as_u64()) >> 12) as usize;
                region.phys.set_given_up(index, 1, 0);
            }
        }
    }

    /// Whether the page at `va` was given up and has no leaf.
    fn gave_up_leafless(&self, va: VirtAddr) -> bool {
        let table = self.regions.lock();
        table.containing(va.as_u64()).is_some_and(|region| {
            let index = ((va.as_u64() - region.base.as_u64()) >> 12) as usize;
            region.phys.given_up(index, 1) != 0
        })
    }
}

impl SharedSwapOut<'_> {
    /// Free the page in `phys`, which its program gave up, for everybody who has it.
    /// `Some(false)`: somebody wants it, or wrote to it. `None`: not everybody is found, or
    /// somebody is at work on it.
    #[inline(never)]
    pub(crate) fn discard_page(&mut self, phys: PhysAddr) -> Option<bool> {
        let _ksm = crate::ksm_pages::try_lock(phys)?;
        let pages = self.places(phys)?;
        with_all_marked(&pages, phys, |victims, kept| {
            discard(&pages, victims, kept, phys)
        })
    }
}

/// `try_to_unmap` for the marked page in `phys` that `pages` have: see
/// [`SharedSwapOut::discard_page`]. `kept` and `victims` are those of [`with_all_marked`].
fn discard(
    pages: &[(&AddressSpace, VirtAddr)],
    victims: &[SharedVictim],
    kept: &mut [bool],
    phys: PhysAddr,
) -> bool {
    // Those that were taken, 0 for none.
    let mut leaves: Vec<u64> = Vec::new();
    let wants = |((space, va), victim): (&(&AddressSpace, VirtAddr), &SharedVictim)| {
        !victim.mapped && !space.gave_up_leafless(*va)
    };
    // A program decides how many there are, so there may be no memory for it.
    if pages.iter().zip(victims).any(wants) || leaves.try_reserve_exact(victims.len()).is_err() {
        return false;
    }
    for victim in victims {
        if !victim.mapped {
            leaves.push(0);
            continue;
        }
        // SAFETY: the callers' references keep the roots, and the marks everybody else from
        // the leaves, here and below.
        let taken = unsafe { take_given_up(victim.page.pml4_phys, victim.page.virt) };
        let Some(leaf) = taken else {
            break;
        };
        leaves.push(leaf);
    }
    let restore = |index: usize| {
        let page = &victims[index].page;
        if leaves[index] != 0 {
            // SAFETY: as above.
            unsafe { put_back(page.pml4_phys, page.virt, leaves[index]) };
        }
    };
    let all = leaves.len() == victims.len();
    if all {
        crate::swap::forget_everywhere(victims);
    }
    // A pin or a write of the kernel does not show in a leaf.
    if !all || is_refused(pages, phys) {
        (0..leaves.len()).for_each(restore);
        return false;
    }
    let mut gone = 0;
    for (index, (space, va)) in pages.iter().enumerate() {
        kept[index] = !space.publish_shared_eviction(va.as_u64(), phys, GoneTo::Nowhere);
        if kept[index] {
            restore(index);
        } else {
            gone += 1;
        }
    }
    let all = gone == pages.len();
    if all {
        crate::memcg::count_event_at(phys, VmEvent::Pglazyfreed, 1);
        crate::vmstat::count_event(VmEvent::Pglazyfreed, 1);
    }
    for _ in 0..gone {
        crate::frame::free_frame(PhysFrame::new(phys));
    }
    all
}
