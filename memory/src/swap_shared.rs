// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Swap-out of the pages that several mappings share, after a fork or because KSM merged
//! them.
//!
//! Such a page is free only once none of them has it, so it goes for all of
//! them in one step or for none: the reverse map names those that have a leaf,
//! [`super::fork_family`] finds those that a fork left without one, each one's
//! page is marked `Evicting` as in `AddressSpace::swap_out_private_batch`, and
//! [`crate::swap`] puts one swap entry, with a reference for each holder, into
//! all their leaves (Linux `shrink_folio_list`: `folio_check_references` and
//! `try_to_unmap`, each over every mapping, then `pageout`). A page that one of
//! them has locked, pinned or just used stays for all.
//!
//! While every holder's page is marked, none of them can get another holder: fork,
//! mremap and munmap wait for the marks (`vma_lock`), migration refuses the page,
//! a write that would copy it is made again later, and so is the first access to a
//! page without a leaf. A merged page is locked for that time as well
//! ([`crate::ksm_pages::try_lock`]), so that ksmd finds it no other mapping, and it goes
//! this way also when it has one mapping left. Then the references of the frame tell
//! whether all holders are marked. One that nobody found, or that came or went
//! meanwhile, does not fit the count, and the page stays.

#[cfg(feature = "kernel-test")]
#[path = "swap_shared_tests.rs"]
mod tests;

#[cfg(feature = "kernel-test")]
#[path = "ksm_swap_tests.rs"]
mod ksm_tests;

use alloc::vec::Vec;

use super::fork_family::{self, Budget};
use super::{vma_lock, AddressSpace, SwapPageState};
use crate::frame::cow;
use crate::leaf::{missing_tables, test_and_clear_accessed_for_reclaim};
use crate::paging::translate;
use crate::reclaim::AnonScan;
use crate::rmap::Owner;
use crate::swap::{SharedVictim, SwapError, SwapVictim};
use crate::vmscan::Spaces;
use crate::vmstat::{kind_of, PageKind, ReclaimTally};
use crate::{PhysAddr, VirtAddr};

impl AddressSpace {
    /// Mark the page at `page` as on its way out, if it may go: it is a private,
    /// unlocked page that lies in `phys`, and nobody else is at work on it. Returns
    /// whether it has a leaf, and how many page tables are missing for one, or `None`
    /// if it is not marked.
    fn begin_shared_eviction(&self, page: VirtAddr, phys: PhysAddr) -> Option<(bool, usize)> {
        let va = page.as_u64();
        let mut table = self.regions.lock();
        let region = table.containing(va)?;
        let index = ((va - region.base.as_u64()) >> 12) as usize;
        if !Self::may_swap_out(region.perms) || region.phys.get(index) != Some(&phys) {
            return None;
        }
        if table.swap_pages.contains_key(&va)
            || table.cow_pages.contains_key(&va)
            || table.moving_at(va)
        {
            return None;
        }
        // SAFETY: the region lock keeps this live root's tables.
        let begun = match unsafe { translate(self.root, page) } {
            Some(leaf) if leaf == phys => (true, 0),
            // As fork leaves it. An owner without a leaf is about to have one, or
            // waits for a NUMA hint fault.
            None if !crate::rmap::contains_owner(phys, self.root, page) => {
                // SAFETY: as above.
                (false, unsafe { missing_tables(self.root, page) })
            }
            _ => return None,
        };
        let marked = SwapPageState::Evicting {
            phys,
            refused: false,
        };
        table.swap_pages.insert(va, marked);
        Some(begun)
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

    /// Wait until no swap-out has the page at `va`, and it does not move to another frame.
    /// `false`: it does still, and the caller, which cannot sleep, has waited for as long as
    /// it may.
    pub(super) fn wait_while_evicted(&self, va: u64) -> bool {
        let is_away = || {
            let table = self.regions.lock();
            let state = table.swap_pages.get(&va);
            matches!(state, Some(SwapPageState::Evicting { .. })) || table.moving_at(va)
        };
        let mut wait = vma_lock::SwapWait::new(&self.vma_transaction);
        while is_away() {
            if !wait.pause() && wait.gave_up() {
                return false;
            }
        }
        true
    }
}

/// Swaps out pages that several have, or somebody without a leaf, a few at a time.
#[derive(Debug)]
pub(crate) struct SharedSwapOut<'a> {
    /// The holders met so far, each kept from exiting.
    pub(crate) spaces: &'a mut Spaces,
    /// What the pass may still do to find them and to build page tables for them.
    pub(crate) budget: &'a mut Budget,
}

impl SharedSwapOut<'_> {
    /// Swap out the pages in the frames `found`, up to `wanted` of them, if `scan` takes them.
    /// Returns how many frames that freed.
    pub(crate) fn swap_out_frames(
        &mut self,
        found: &[u64],
        wanted: usize,
        scan: AnonScan,
    ) -> usize {
        let mut tally = scan.tally();
        let mut freed = 0;
        for &phys in found {
            if freed == wanted || !crate::swap::has_free_slots() {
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
        // Any number of mappings can have the zero page, and it stays. A page of shared
        // memory goes its own way ([`crate::shmem`]).
        if crate::ksm::is_zero_page(phys) || kind_of(phys) == Some(PageKind::Shmem) {
            return false;
        }
        // `folio_trylock`
        let Some(_ksm) = crate::ksm_pages::try_lock(phys) else {
            return false;
        };
        let Some(holders) = self.holders(phys) else {
            return false;
        };
        let mut pages: Vec<(&AddressSpace, VirtAddr)> = Vec::new();
        if pages.try_reserve_exact(holders.len()).is_err() {
            return false;
        }
        for holder in &holders {
            let Some(space) = self.spaces.there(holder.root) else {
                return false;
            };
            pages.push((space, holder.va));
        }
        let tables = self.budget.tables();
        let gone = swap_out_of_all(&pages, phys, scan, tally, tables) == Ok(true);
        *tables += usize::from(gone);
        gone
    }

    /// Everybody who has the page in `phys`: the owners in the reverse map, and those that
    /// have it without a leaf, in the families of the owners, in the one that a fork left it
    /// to, and in those that ksmd knows of a merged page. `None` if they are not as many as
    /// the references of the frame.
    #[inline(never)]
    fn holders(&mut self, phys: PhysAddr) -> Option<Vec<Owner>> {
        let Self { spaces, budget } = self;
        let mut holders: Vec<Owner> = Vec::new();
        holders.try_reserve(crate::rmap::owner_count(phys)).ok()?;
        crate::rmap::for_each_owner(phys, |owner| holders.push(owner));
        spaces.meet_all(holders.iter().copied());
        let references = || cow::count_beside_cache(phys).max(1) as usize;
        // Nobody is looked for if there are more than the pass may ask.
        let missing = references().saturating_sub(holders.len());
        if missing != 0 && missing <= budget.asks() {
            let known = (holders.iter())
                .filter_map(|holder| Some((spaces.there(holder.root)?.fork_family(), holder.va)));
            let (places, asked) = fork_family::places(phys, known, budget.asks());
            budget.asked(asked);
            for (family, _) in fork_family::by_family(&places) {
                let met = spaces.meet_family(family, budget.asks());
                budget.asked(met);
            }
            let met = &**spaces;
            let members = |family| met.members(family);
            // Fewer by now if one of them had given the page back and kept it for a batch.
            let all = references();
            let most = budget.asks();
            let asked = fork_family::find_holders(phys, &mut holders, all, &places, members, most);
            budget.asked(asked);
        }
        (holders.len() == references()).then_some(holders)
    }
}

/// Swap out the page in `phys`, which `pages`, address spaces and addresses, are
/// all that have it, with a leaf or without. Whether that freed the frame. If it did
/// not, the page is where it was for each of them, except that those that gave it up
/// before somebody pinned it have it in swap. `tables` is how many page tables may be
/// built for that; those that were are taken off it.
///
/// The caller keeps every address space from exiting.
fn swap_out_of_all(
    pages: &[(&AddressSpace, VirtAddr)],
    phys: PhysAddr,
    scan: &AnonScan,
    tally: &mut ReclaimTally,
    tables: &mut usize,
) -> Result<bool, SwapError> {
    // Held until no page is marked any more. None of these waits.
    let mut transitions = Vec::new();
    let mut victims: Vec<SharedVictim<'_>> = Vec::new();
    let mut kept: Vec<bool> = Vec::new();
    if transitions.try_reserve_exact(pages.len()).is_err()
        || victims.try_reserve_exact(pages.len()).is_err()
        || kept.try_reserve_exact(pages.len()).is_err()
    {
        return Ok(false);
    }
    kept.resize(pages.len(), true);
    for (space, _) in pages {
        let Some(transition) = space.vma_transaction.begin_swap_transition() else {
            return Ok(false);
        };
        transitions.push(transition);
    }
    let mut missing = 0;
    for (space, va) in pages {
        let Some((mapped, needs)) = space.begin_shared_eviction(*va, phys) else {
            break;
        };
        missing += needs;
        victims.push(SharedVictim {
            page: SwapVictim {
                pml4_phys: space.root,
                virt: *va,
            },
            tag: space.translation_tag(),
            mapped,
            memory: &space._memory,
        });
    }
    // With all of them marked the count is settled. More references than that
    // are somebody's who was not found, or no mapping's, as a pipe's to a page.
    let result = if victims.len() == pages.len()
        && cow::count_beside_cache(phys).max(1) as usize == pages.len()
        && !cow::is_pinned(phys)
        && missing <= *tables
        && unused(pages, &victims, phys, scan, tally)
    {
        *tables -= missing;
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
    let marked = &pages[..victims.len()];
    for ((space, va), _) in (marked.iter().zip(&kept)).filter(|(_, kept)| **kept) {
        space.end_shared_eviction(va.as_u64());
    }
    drop(transitions);
    result
}

/// Whether `scan` takes the page of `pages`: nobody used it since the last look
/// (`folio_referenced`, which asks every mapping and starts them all anew). Nobody did
/// where `victims` has it without a leaf.
fn unused(
    pages: &[(&AddressSpace, VirtAddr)],
    victims: &[SharedVictim<'_>],
    phys: PhysAddr,
    scan: &AnonScan,
    tally: &mut ReclaimTally,
) -> bool {
    tally.scanned(phys, 1);
    let mut accessed = Some(false);
    for ((space, va), _) in (pages.iter().zip(victims)).filter(|(_, victim)| victim.mapped) {
        let here = space.shared_page_used(*va);
        accessed = accessed.zip(here).map(|(before, here)| before | here);
    }
    scan.takes(accessed)
}
