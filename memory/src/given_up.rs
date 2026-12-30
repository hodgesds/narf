// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.4): mm/madvise.c (`madvise_free_pte_range`), mm/memory.c
// (`copy_present_ptes`), mm/rmap.c (`ttu_anon_lazyfree_folio`), mm/vmscan.c
// (`shrink_folio_list`).

//! Pages that `MADV_FREE` gave up, and that several processes have after a fork.
//!
//! That a page was given up is said twice: once for the page, which is among those that go
//! without swap from then on (`folio_mark_lazyfree`), and in the leaf of each process that gave
//! it up, which also tells whether that process wrote to the page since. A page goes if all who
//! have it gave it up and none of them wrote. If somebody still wants it, reclaim makes it a
//! page like any other again when it comes to it (`folio_set_swapbacked`).
//!
//! A fork gives its child the pages of its parent without a leaf, which says that the child
//! wants them. So for a page that the parent gave up it makes a leaf for the child that says
//! the same as that of the parent, as Linux copies it. And who gives up a page that it has
//! without a leaf gets one for that.
//!
//! Without memory for a page table there is no such leaf, and the page goes to swap instead.

use super::swap_shared::{is_refused, with_all_marked, GoneTo, SharedSwapOut};
use super::{user_leaf_flags, user_page_writable, AddressSpace, RegionPerms, RegionTable};
use crate::frame::PhysFrame;
use crate::leaf::{
    given_up_pages, mapped_pages, mark_given_up, put_back, take_given_up, USED_PAGES,
};
use crate::swap::SharedVictim;
use crate::vmstat::VmEvent;
use crate::{PhysAddr, VirtAddr, PAGE_SIZE};

use alloc::vec::Vec;

impl AddressSpace {
    /// Give a leaf to those pages of `slots`, the frames of the pages from `base` on in a
    /// mapping with `perms`, that have none, except for those that `not` names, the first one
    /// in the lowest bit. Returns in the same way which got one. Some do not if there is no
    /// memory for a page table.
    ///
    /// The caller holds the region lock, or nobody else has this address space yet. No page
    /// here is on its way to or from swap, and there are [`USED_PAGES`] at the most.
    #[inline(never)]
    pub(super) fn map_rest(
        &self,
        perms: RegionPerms,
        base: VirtAddr,
        slots: &[PhysAddr],
        not: u64,
    ) -> u64 {
        if self.root.as_u64() == 0 || perms.prot_only().0 == 0 {
            return 0;
        }
        // SAFETY: the caller keeps this live root's tables.
        let mapped = unsafe { mapped_pages(self.root, base, slots.len()) };
        let mut rest = [PhysAddr::new(0); USED_PAGES];
        let (mut wanted, mut writable) = (0u64, 0u64);
        for (page, &phys) in slots.iter().enumerate() {
            if phys.raw() != 0 && ((mapped | not) >> page) & 1 == 0 {
                rest[page] = phys;
                wanted |= 1 << page;
                writable |= u64::from(user_page_writable(perms, phys)) << page;
            }
        }
        if wanted == 0 {
            return 0;
        }
        let rest = &rest[..slots.len()];
        let flags = |page: usize, phys| user_leaf_flags(perms, (writable >> page) & 1 != 0, phys);
        // SAFETY: the live root, and pages of a mapping whose frames it holds. None of them has
        // a leaf. If it ends early, the look below says where.
        let _ = unsafe { crate::paging::map_4kb_scatter_range(self.root, base, rest, flags) };
        // SAFETY: as above.
        let installed = wanted & unsafe { mapped_pages(self.root, base, slots.len()) };
        if installed != 0 {
            self.record_owners(perms, base, slots, installed);
            // They wait for no hint fault any more.
            let end = base.as_u64() + slots.len() as u64 * PAGE_SIZE;
            self.clear_numa_hints_range(base.as_u64(), end);
        }
        installed
    }

    /// `copy_present_ptes` for the pages of `regions`, the mappings here, that the program gave
    /// up and has not written to since: `child`, which a fork is making and which has
    /// `child_regions`, gets a leaf for each that says so too. No CPU writes to them any more
    /// without a fault.
    #[inline(never)]
    pub(super) fn share_given_up(
        &self,
        regions: &RegionTable,
        child: &Self,
        child_regions: &mut RegionTable,
    ) {
        if self.root.as_u64() == 0 {
            return;
        }
        let mut any = false;
        for region in child_regions.iter() {
            let base = region.base.as_u64();
            let Some(own) = regions.get(base).filter(|own| own.perms.is_anonymous()) else {
                continue;
            };
            for (first, slots) in region.phys.chunks(0, region.phys.len()) {
                let base = VirtAddr::new(base + first as u64 * PAGE_SIZE);
                // SAFETY: the caller holds both region locks, which keep the tables of both
                // live roots, here and below.
                let mut shared = unsafe { given_up_pages(self.root, base, slots.len()) };
                if shared == 0 {
                    continue;
                }
                for (page, phys) in slots.iter().enumerate() {
                    // The child has a copy of a pinned page.
                    if own.phys.get(first + page) != Some(phys) {
                        shared &= !(1 << page);
                    }
                }
                let installed = child.map_rest(region.perms, base, slots, !shared);
                // SAFETY: as above, and nothing runs in the child yet.
                unsafe { mark_given_up(child.root, base, installed) };
                any |= installed != 0;
            }
        }
        child_regions.gave_up = any;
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
    let mut leaves: Vec<u64> = Vec::new();
    // A program decides how many there are, so there may be no memory for it. Who has no leaf
    // wants the page.
    if victims.iter().any(|victim| !victim.mapped)
        || leaves.try_reserve_exact(victims.len()).is_err()
    {
        return false;
    }
    for victim in victims {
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
        // SAFETY: as above.
        unsafe { put_back(page.pml4_phys, page.virt, leaves[index]) };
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
