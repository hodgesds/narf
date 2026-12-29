// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Swap-out of the pages that several mappings share, after a fork or because KSM merged
//! them.
//!
//! Such a page is free only once none of them maps it, so it goes for all of
//! them in one step or for none: the reverse map names the owners, each one's
//! page is marked `Evicting` as in `AddressSpace::swap_out_private_batch`, and
//! [`crate::swap`] puts one swap entry, with a reference for each owner, into
//! all their leaves (Linux `shrink_folio_list`: `folio_check_references` and
//! `try_to_unmap`, each over every mapping, then `pageout`). A page that one of
//! them has locked, pinned or just used stays for all.
//!
//! While every owner's page is marked, none of them can get another owner: fork,
//! mremap and munmap wait for the marks (`vma_lock`), migration refuses the page,
//! and a write that would copy it is made again later. A merged page is locked for that
//! time as well ([`crate::ksm_pages::try_lock`]), so that ksmd finds it no other mapping.
//! It goes this way also when it has one mapping left.

#[cfg(feature = "kernel-test")]
#[path = "swap_shared_tests.rs"]
mod tests;

#[cfg(feature = "kernel-test")]
#[path = "ksm_swap_tests.rs"]
mod ksm_tests;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use super::{vma_lock, AddressSpace, LateUser, SwapPageState};
use crate::frame::cow;
use crate::leaf::test_and_clear_accessed_for_reclaim;
use crate::paging::translate;
use crate::reclaim::{AnonScan, ReclaimFlags};
use crate::rmap::Owner;
use crate::swap::{SwapError, SwapVictim};
use crate::vmstat::ReclaimTally;
use crate::{PhysAddr, VirtAddr};

/// Pages looked at under one hold of a region lock.
const LOOK: usize = 4096;
/// Shared pages taken from one such look.
const TAKE: usize = 64;

impl AddressSpace {
    /// Mark the page at `va` as on its way out, if it may go: it is a private,
    /// unlocked page that lies in `phys`, and nobody else is at work on it.
    fn begin_shared_eviction(&self, va: u64, phys: PhysAddr) -> bool {
        let mut table = self.regions.lock();
        let Some(region) = table.containing(va) else {
            return false;
        };
        let index = ((va - region.base.as_u64()) >> 12) as usize;
        if !Self::may_swap_out(region.perms) || region.phys.get(index) != Some(&phys) {
            return false;
        }
        if table.swap_pages.contains_key(&va) || table.cow_pages.contains_key(&va) {
            return false;
        }
        // SAFETY: the region lock keeps this live root's tables.
        if unsafe { translate(self.root, VirtAddr::new(va)) } != Some(phys) {
            return false;
        }
        let marked = SwapPageState::Evicting {
            phys,
            refused: false,
        };
        table.swap_pages.insert(va, marked);
        true
    }

    /// Take back the mark of [`Self::begin_shared_eviction`]: the page stays.
    fn end_shared_eviction(&self, va: u64) {
        self.regions.lock().swap_pages.remove(&va);
    }

    /// Whether a pin or a write of the kernel has reached the marked page.
    fn shared_eviction_refused(&self, va: u64) -> bool {
        matches!(
            self.regions.lock().swap_pages.get(&va),
            Some(SwapPageState::Evicting { refused: true, .. })
        )
    }

    /// Whether the page at `va` was used since this was last asked. `None` if it
    /// has no leaf.
    fn shared_page_used(&self, va: VirtAddr) -> Option<bool> {
        let _table = self.regions.lock();
        // SAFETY: the region lock keeps this live root's tables.
        unsafe { test_and_clear_accessed_for_reclaim(self.root, va) }
    }

    /// The swap entry in the leaf of `va` owns the page from here on. False if a
    /// pin or a write of the kernel came first; then nothing changes.
    ///
    /// The reference that this address space has to `phys` passes to the caller.
    fn publish_shared_eviction(&self, va: u64, phys: PhysAddr) -> bool {
        let mut table = self.regions.lock();
        let marked = SwapPageState::Evicting {
            phys,
            refused: false,
        };
        if table.swap_pages.get(&va) != Some(&marked) || cow::is_pinned(phys) {
            return false;
        }
        let end = va.saturating_add(4096);
        self.notify_invalidate(va, end, crate::mmu_notifier::MmuNotifierEvent::Clear);
        let region = table
            .containing_backing_mut(va)
            .expect("the mapping of a page on its way to swap disappeared");
        let index = ((va - region.base.as_u64()) >> 12) as usize;
        assert_eq!(region.phys[index], phys);
        region.store_backing(index, PhysAddr::new(0));
        table.acct.note_peak();
        table.acct.resident_pages = table.acct.resident_pages.saturating_sub(1);
        crate::rmap::remove(phys, self.root, VirtAddr::new(va));
        table.swap_pages.insert(va, SwapPageState::Swapped);
        true
    }

    /// Wait until no swap-out has the page at `va`. `false`: one has it still, and the
    /// caller, which cannot sleep, has waited for as long as it may.
    pub(super) fn wait_while_evicted(&self, va: u64) -> bool {
        let mut wait = vma_lock::SwapWait::new(&self.vma_transaction);
        while matches!(
            self.regions.lock().swap_pages.get(&va),
            Some(SwapPageState::Evicting { .. })
        ) {
            if !wait.pause() && wait.gave_up() {
                return false;
            }
        }
        true
    }

    /// Put into `found` the frames of shared pages at `from` and above that `scan`
    /// covers. Returns how many, and where to go on, unless there is nothing more
    /// below `end`.
    fn shared_pages_from(
        &self,
        from: u64,
        end: u64,
        scan: &AnonScan,
        found: &mut [PhysAddr; TAKE],
    ) -> (usize, Option<u64>) {
        let table = self.regions.lock();
        let first = table
            .by_base
            .predecessor_or_equal(from)
            .map_or(from, |(base, _)| base);
        let mut taken = 0;
        let mut looked = 0;
        for (_, entry) in table.by_base.range(first, end) {
            let region = &entry.region;
            if !Self::may_swap_out(region.perms) {
                continue;
            }
            let base = region.base.as_u64();
            let skip = (from.saturating_sub(base) >> 12) as usize;
            let pages = region.phys.len();
            for (index, &phys) in region.phys.indexed_range(skip.min(pages), pages) {
                let va = base + ((index as u64) << 12);
                if va >= end {
                    return (taken, None);
                }
                if looked == LOOK || taken == TAKE {
                    return (taken, Some(va));
                }
                looked += 1;
                if phys.raw() != 0
                    && (cow::count_beside_cache(phys) > 1 || crate::ksm::is_merged(phys))
                    && !crate::ksm::is_zero_page(phys)
                    && !table.swap_pages.contains_key(&va)
                    && scan.covers(phys)
                {
                    found[taken] = phys;
                    taken += 1;
                }
            }
        }
        (taken, None)
    }
}

/// The part of one pass of reclaim that swaps out shared pages.
#[derive(Debug, Default)]
pub struct SharedSwapOut {
    /// The owners met so far, by page-table root, each kept from exiting. `None`
    /// is one that is gone or about to be.
    spaces: BTreeMap<u64, Option<LateUser>>,
    /// Roots whose pages this pass has been through.
    done: BTreeSet<u64>,
    /// How many mappings of shared pages this pass has asked.
    asked: usize,
}

/// Mappings that a pass asks at most: a page can have as many as there are processes, and
/// all of them are asked before it goes. The next pass goes on where this one stopped.
const ASK: usize = 1 << 18;
/// The same for a task that reclaims itself, which leaves the rest to kswapd.
const ASK_DIRECT: usize = 1 << 15;

impl SharedSwapOut {
    /// For one pass.
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether the pass has asked as many mappings as one for `scan` may. The last try
    /// before the OOM killer asks them all.
    fn has_asked_enough(&self, scan: &AnonScan) -> bool {
        let most = if scan.by.contains(ReclaimFlags::DIRECT) {
            ASK_DIRECT
        } else {
            ASK
        };
        !scan.used && self.asked >= most
    }

    /// Swap out up to `wanted` pages of `space` that others share too, of those
    /// that `scan` takes. Returns how many frames that freed.
    ///
    /// It goes through all of them once if need be, as far as the pass may, starting
    /// where the last one stopped. A page that belongs to an address space which this
    /// pass has been through already is passed over: it was found in use just now.
    pub fn swap_out_of(&mut self, space: &AddressSpace, wanted: usize, scan: AnonScan) -> usize {
        let mut tally = scan.tally();
        let mut found = [PhysAddr::new(0); TAKE];
        let start = space.regions.lock().shared_reclaim_cursor.get();
        let (mut from, mut end) = (start, u64::MAX);
        let mut freed = 0;
        while freed < wanted && !self.has_asked_enough(&scan) && crate::swap::has_free_slots() {
            let (count, next) = space.shared_pages_from(from, end, &scan, &mut found);
            for &phys in &found[..count] {
                if freed == wanted || self.has_asked_enough(&scan) {
                    break;
                }
                freed += usize::from(self.swap_out_page(phys, &scan, &mut tally));
            }
            match next {
                Some(next) => from = next,
                None if end == u64::MAX && start != 0 => (from, end) = (0, start),
                None => break,
            }
        }
        space.regions.lock().shared_reclaim_cursor.set(from);
        self.done.insert(space.root.as_u64());
        freed
    }

    /// Swap out the pages in the frames `found`, up to `wanted` of them, as
    /// [`Self::swap_out_of`] does.
    pub fn swap_out_frames(&mut self, found: &[u64], wanted: usize, scan: AnonScan) -> usize {
        let mut tally = scan.tally();
        let mut freed = 0;
        for &phys in found {
            if freed == wanted || self.has_asked_enough(&scan) || !crate::swap::has_free_slots() {
                break;
            }
            freed += usize::from(self.swap_out_page(PhysAddr::new(phys), &scan, &mut tally));
        }
        freed
    }

    /// Swap out the page in `phys` for everybody who has it. Whether that freed
    /// the frame.
    fn swap_out_page(&mut self, phys: PhysAddr, scan: &AnonScan, tally: &mut ReclaimTally) -> bool {
        let mut scope = crate::memcg::SwapScope::new(scan.memcg);
        if cow::is_pinned(phys) || !scan.covers(phys) || !scope.takes(phys) {
            return false;
        }
        // Any number of mappings can have the zero page, and it stays.
        if crate::ksm::is_zero_page(phys) {
            return false;
        }
        self.asked += crate::rmap::owner_count(phys);
        // `folio_trylock`
        let Some(_ksm) = crate::ksm_pages::try_lock(phys) else {
            return false;
        };
        let done = &self.done;
        if crate::rmap::any_owner(phys, |owner| done.contains(&owner.root.as_u64())) {
            return false;
        }
        let mut owners: Vec<Owner> = Vec::new();
        crate::rmap::for_each_owner(phys, |owner| owners.push(owner));
        if owners.len() < 2 && !(owners.len() == 1 && crate::ksm::is_merged(phys)) {
            return false;
        }
        for owner in &owners {
            self.keep(owner.root);
        }
        let mut pages: Vec<(&AddressSpace, VirtAddr)> = Vec::with_capacity(owners.len());
        for owner in &owners {
            let Some(Some(user)) = self.spaces.get(&owner.root.as_u64()) else {
                return false;
            };
            let space: &AddressSpace = user;
            pages.push((space, owner.va));
        }
        swap_out_of_all(&pages, phys, scan, tally) == Ok(true)
    }

    /// Have the address space with the page tables at `root` in `spaces`.
    fn keep(&mut self, root: PhysAddr) {
        self.spaces.entry(root.as_u64()).or_insert_with(|| {
            crate::migrate::resolve_address_space(root).and_then(|space| LateUser::of(&space))
        });
    }
}

/// Swap out the page in `phys`, which `pages`, address spaces and addresses, are
/// all the mappings of. Whether that freed the frame. If it did not, the page is
/// where it was for each of them, except that those that gave it up before
/// somebody pinned it have it in swap.
///
/// The caller keeps every address space from exiting.
fn swap_out_of_all(
    pages: &[(&AddressSpace, VirtAddr)],
    phys: PhysAddr,
    scan: &AnonScan,
    tally: &mut ReclaimTally,
) -> Result<bool, SwapError> {
    // Held until no page is marked any more. None of these waits.
    let mut transitions = Vec::with_capacity(pages.len());
    for (space, _) in pages {
        let Some(transition) = space.vma_transaction.begin_swap_transition() else {
            return Ok(false);
        };
        transitions.push(transition);
    }
    let mut marked = 0;
    while let Some((space, va)) = pages.get(marked) {
        if !space.begin_shared_eviction(va.as_u64(), phys) {
            break;
        }
        marked += 1;
    }
    let mut kept = alloc::vec![true; pages.len()];
    // With all of them marked the count is settled. More references than that
    // are somebody's who is not in the reverse map, as a pipe's to a page.
    let result = if marked == pages.len()
        && cow::count_beside_cache(phys).max(1) as usize == pages.len()
        && !cow::is_pinned(phys)
        && unused(pages, phys, scan, tally)
    {
        let victims: Vec<(SwapVictim, u16)> = pages
            .iter()
            .map(|(space, va)| {
                let victim = SwapVictim {
                    pml4_phys: space.root,
                    virt: *va,
                };
                (victim, space.translation_tag())
            })
            .collect();
        let ready = || {
            !cow::is_pinned(phys)
                && !(pages.iter()).any(|(space, va)| space.shared_eviction_refused(va.as_u64()))
        };
        let publish = |index: usize| {
            let (space, va) = &pages[index];
            let gone = space.publish_shared_eviction(va.as_u64(), phys);
            kept[index] = !gone;
            if gone && index + 1 == pages.len() && !kept.contains(&true) {
                tally.stolen(phys, 1);
            }
            gone
        };
        // SAFETY: the callers' references keep the roots, the marks keep
        // everybody else from the leaves, and each mapping has the reference that
        // the count above shows.
        unsafe { crate::swap::swap_out_shared_owned(&victims, phys, ready, publish) }
            .map(|gone| gone == pages.len())
    } else {
        Ok(false)
    };
    for ((space, va), _) in (pages[..marked].iter().zip(&kept)).filter(|(_, kept)| **kept) {
        space.end_shared_eviction(va.as_u64());
    }
    drop(transitions);
    result
}

/// Whether `scan` takes the page of `pages`: nobody used it since the last look
/// (`folio_referenced`, which asks every mapping and starts them all anew).
fn unused(
    pages: &[(&AddressSpace, VirtAddr)],
    phys: PhysAddr,
    scan: &AnonScan,
    tally: &mut ReclaimTally,
) -> bool {
    tally.scanned(phys, 1);
    let mut accessed = Some(false);
    for (space, va) in pages {
        let here = space.shared_page_used(*va);
        accessed = accessed.zip(here).map(|(before, here)| before | here);
    }
    scan.takes(phys, accessed)
}
