// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Swap-out of the pages that several mappings share, after a fork or because KSM merged
//! them, and of those that a mapping has without a leaf, as behind `PROT_NONE`.
//!
//! Such a page is free only once none of them has it, so it goes for all of
//! them in one step or for none: the reverse map names those that have a leaf,
//! [`super::fork_family`] finds those that a fork left without one, each one's
//! page is marked `Evicting` as in `AddressSpace::swap_out_private_batch`, and
//! [`crate::swap`] puts one swap entry, with a reference for each holder, into
//! all their leaves (Linux `shrink_folio_list`: `folio_check_references` and
//! `try_to_unmap`, each over every mapping, then `pageout`). A holder without a leaf keeps
//! the entry where it has the frame ([`super::swap_leafless`]), so nobody gets a page table
//! for this, and how many holders there are does not matter for that. A page that one of
//! them has locked, pinned or just used stays for all.
//!
//! A page that all of them gave up with `MADV_FREE` goes the same way, but not to swap
//! ([`super::given_up`]).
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

#[cfg(feature = "kernel-test")]
#[path = "swap_leafless_tests.rs"]
mod leafless_tests;

use alloc::vec::Vec;

use super::fork_family::{self, Budget};
use super::{vma_lock, AddressSpace, SwapPageState};
use crate::frame::cow;
use crate::leaf::test_and_clear_accessed_for_reclaim;
use crate::paging::translate;
use crate::reclaim::AnonScan;
use crate::rmap::Owner;
use crate::swap::{SharedVictim, SwapError, SwapPte, SwapVictim};
use crate::vmscan::Spaces;
use crate::vmstat::{kind_of, PageKind, ReclaimTally};
use crate::{PhysAddr, VirtAddr};

/// Where the page of a holder is once the holder has let go of the frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum GoneTo {
    /// In swap. The leaf has the entry.
    Leaf,
    /// In swap, and there is no leaf for the entry.
    Kept(SwapPte),
    /// Nowhere. The program gave it up.
    Nowhere,
}

impl AddressSpace {
    /// Mark the page at `page` as on its way out, if it may go: it is a private,
    /// unlocked page that lies in `phys`, and nobody else is at work on it. Returns
    /// whether it has a leaf, or `None` if it is not marked.
    fn begin_shared_eviction(&self, page: VirtAddr, phys: PhysAddr) -> Option<bool> {
        let va = page.as_u64();
        let mut table = self.regions.lock();
        let region = table.containing(va)?;
        let index = ((va - region.base.as_u64()) >> 12) as usize;
        if !Self::may_swap_out(region.perms) || region.phys.get(index) != Some(&phys) {
            return None;
        }
        if table.swap_pages.contains_key(&va) || table.cow_pages.contains_key(&va) {
            return None;
        }
        // SAFETY: the region lock keeps this live root's tables.
        let leaf = unsafe { translate(self.root, page) };
        // Without one it is as fork leaves it, behind `PROT_NONE`, or waits for a NUMA hint
        // fault or for the leaf of a new copy. Who took a leaf away had every CPU forget the
        // page under this lock, and who is to put one there finds the mark, or the entry.
        if leaf.is_some_and(|leaf| leaf != phys) {
            return None;
        }
        let marked = SwapPageState::Evicting {
            phys,
            refused: false,
        };
        table.swap_pages.insert(va, marked);
        Some(leaf.is_some())
    }

    /// Take back the mark of [`Self::begin_shared_eviction`]: the page stays, and its leaf is
    /// there again if it had one.
    fn end_shared_eviction(&self, va: u64) {
        let mut table = self.regions.lock();
        let state = table.swap_pages.remove(&va);
        if let Some(SwapPageState::Evicting { refused: true, .. }) = state {
            // SAFETY: the region lock keeps this live root's tables. The pin or the write of
            // the kernel may have found no leaf to tell of it.
            unsafe { crate::leaf::lazyfree_cancel_4kb(self.root, VirtAddr::new(va)) };
        }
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

    /// The page at `va` is where `to` says from here on. False if a
    /// pin or a write of the kernel came first; then nothing changes.
    ///
    /// The reference that this address space has to `phys` passes to the caller.
    pub(super) fn publish_shared_eviction(&self, va: u64, phys: PhysAddr, to: GoneTo) -> bool {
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
        if to == GoneTo::Leaf {
            table.swap_pages.insert(va, SwapPageState::Swapped);
        } else {
            table.swap_pages.remove(&va);
        }
        if let GoneTo::Kept(entry) = to {
            table.keep_entry(va, entry);
        }
        true
    }

    /// Whether the page in `phys` is the private one at `va` here, and has no leaf.
    pub(crate) fn lacks_leaf(&self, va: VirtAddr, phys: PhysAddr) -> bool {
        let table = self.regions.lock();
        let is_here = table.containing(va.as_u64()).is_some_and(|region| {
            let index = ((va.as_u64() - region.base.as_u64()) >> 12) as usize;
            Self::may_swap_out(region.perms) && region.phys.get(index) == Some(&phys)
        });
        // SAFETY: the region lock keeps this live root's tables.
        is_here && unsafe { translate(self.root, va) }.is_none()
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
}

/// Swaps out pages that several have, or somebody without a leaf, a few at a time.
#[derive(Debug)]
pub(crate) struct SharedSwapOut<'a> {
    /// The holders met so far, each kept from exiting.
    pub(crate) spaces: &'a mut Spaces,
    /// What the pass may still do to find them.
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
        self.places(phys)
            .is_some_and(|pages| swap_out_of_all(&pages, phys, scan, tally) == Ok(true))
    }

    /// The address space and the address of [`Self::holders`].
    pub(super) fn places(&mut self, phys: PhysAddr) -> Option<Vec<(&AddressSpace, VirtAddr)>> {
        let holders = self.holders(phys)?;
        let mut pages = Vec::new();
        pages.try_reserve_exact(holders.len()).ok()?;
        for holder in &holders {
            pages.push((self.spaces.there(holder.root)?, holder.va));
        }
        Some(pages)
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
/// before somebody pinned it have it in swap.
///
/// The caller keeps every address space from exiting.
fn swap_out_of_all(
    pages: &[(&AddressSpace, VirtAddr)],
    phys: PhysAddr,
    scan: &AnonScan,
    tally: &mut ReclaimTally,
) -> Result<bool, SwapError> {
    let swap_out = |victims: &[SharedVictim], kept: &mut [bool]| {
        if !unused(pages, victims, phys, scan, tally) {
            return Ok(false);
        }
        let ready = || !is_refused(pages, phys);
        let publish = |index: usize, entry: SwapPte| {
            let (space, va) = &pages[index];
            let to = if victims[index].mapped {
                GoneTo::Leaf
            } else {
                GoneTo::Kept(entry)
            };
            let gone = space.publish_shared_eviction(va.as_u64(), phys, to);
            kept[index] = !gone;
            if gone && index + 1 == pages.len() && !kept.contains(&true) {
                tally.stolen(phys, 1);
            }
            gone
        };
        // SAFETY: the callers' references keep the roots, the marks keep
        // everybody else from the leaves, and each mapping has the reference that
        // the count of `with_all_marked` shows.
        unsafe { crate::swap::swap_out_shared_owned(victims, phys, ready, publish) }
            .map(|gone| gone == pages.len())
    };
    with_all_marked(pages, phys, swap_out).unwrap_or(Ok(false))
}

/// Whether a pin or a write of the kernel has reached the marked page in `phys`, for any of
/// `pages`.
pub(super) fn is_refused(pages: &[(&AddressSpace, VirtAddr)], phys: PhysAddr) -> bool {
    let mut pages = pages.iter();
    cow::is_pinned(phys) || pages.any(|(space, va)| space.shared_eviction_refused(va.as_u64()))
}

/// Mark the page in `phys` as on its way out for each of `pages`, address spaces and addresses,
/// and call `act` once all are marked and nobody else has the page. `None` if it does not come
/// to that. `act` gets what there is to know of each, and says in the other list, which says so
/// of everybody at first, who keeps the page. The marks of those are taken back at the end.
/// None of this waits.
///
/// The caller keeps every address space from exiting.
pub(super) fn with_all_marked<R>(
    pages: &[(&AddressSpace, VirtAddr)],
    phys: PhysAddr,
    act: impl FnOnce(&[SharedVictim], &mut [bool]) -> R,
) -> Option<R> {
    // Held until no page is marked any more.
    let mut transitions = Vec::new();
    let mut victims: Vec<SharedVictim> = Vec::new();
    let mut kept: Vec<bool> = Vec::new();
    transitions.try_reserve_exact(pages.len()).ok()?;
    victims.try_reserve_exact(pages.len()).ok()?;
    kept.try_reserve_exact(pages.len()).ok()?;
    kept.resize(pages.len(), true);
    for (space, _) in pages {
        transitions.push(space.vma_transaction.begin_swap_transition()?);
    }
    for (space, va) in pages {
        let Some(mapped) = space.begin_shared_eviction(*va, phys) else {
            break;
        };
        victims.push(SharedVictim {
            page: SwapVictim {
                pml4_phys: space.root,
                virt: *va,
            },
            tag: space.translation_tag(),
            mapped,
        });
    }
    // With all of them marked the count is settled. More references than that
    // are somebody's who was not found, or no mapping's, as a pipe's to a page.
    let settled = victims.len() == pages.len()
        && cow::count_beside_cache(phys).max(1) as usize == pages.len()
        && !cow::is_pinned(phys);
    let result = settled.then(|| act(&victims, &mut kept));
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
    victims: &[SharedVictim],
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
