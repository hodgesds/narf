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

use alloc::vec::Vec;

use super::{vma_lock, AddressSpace, SwapPageState};
use crate::frame::cow;
use crate::leaf::test_and_clear_accessed_for_reclaim;
use crate::paging::translate;
use crate::reclaim::AnonScan;
use crate::rmap::Owner;
use crate::swap::{SwapError, SwapVictim};
use crate::vmscan::Spaces;
use crate::vmstat::ReclaimTally;
use crate::{PhysAddr, VirtAddr};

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
}

/// Swaps out pages that several mappings may have, a few at a time.
#[derive(Debug, Default)]
pub struct SharedSwapOut {
    /// The owners met so far, each kept from exiting.
    spaces: Spaces,
}

impl SharedSwapOut {
    /// For one cluster of pages.
    pub fn new() -> Self {
        Self::default()
    }

    /// Swap out the pages in the frames `found`, up to `wanted` of them, if `scan` takes them.
    /// Returns how many frames that freed.
    pub fn swap_out_frames(&mut self, found: &[u64], wanted: usize, scan: AnonScan) -> usize {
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
        // Any number of mappings can have the zero page, and it stays.
        if crate::ksm::is_zero_page(phys) {
            return false;
        }
        // `folio_trylock`
        let Some(_ksm) = crate::ksm_pages::try_lock(phys) else {
            return false;
        };
        let mut owners: Vec<Owner> = Vec::new();
        crate::rmap::for_each_owner(phys, |owner| owners.push(owner));
        if owners.is_empty() {
            return false;
        }
        for owner in &owners {
            self.spaces.meet(owner.root);
        }
        let mut pages: Vec<(&AddressSpace, VirtAddr)> = Vec::with_capacity(owners.len());
        for owner in &owners {
            let Some(space) = self.spaces.there(owner.root) else {
                return false;
            };
            pages.push((space, owner.va));
        }
        swap_out_of_all(&pages, phys, scan, tally) == Ok(true)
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
    scan.takes(accessed)
}
