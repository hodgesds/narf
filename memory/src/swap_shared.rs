// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Swap-out of the pages that several address spaces share after a fork.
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
//! page without a leaf. Then the references of the frame tell whether all holders
//! are marked. One that nobody found, or that came or went meanwhile, does not fit
//! the count, and the page stays.

#[cfg(feature = "kernel-test")]
#[path = "swap_shared_tests.rs"]
mod tests;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use super::{fork_family, vma_lock, AddressSpace, LateUser, SwapPageState};
use crate::frame::cow;
use crate::reclaim::{AnonScan, ReclaimFlags};
use crate::rmap::Owner;
use crate::swap::{SharedVictim, SwapError, SwapVictim};
use crate::vmstat::ReclaimTally;
use crate::x86_64::paging::{test_and_clear_accessed, translate};
use crate::{PhysAddr, VirtAddr};

/// Pages looked at under one hold of a region lock.
const LOOK: usize = 4096;
/// Shared pages taken from one such look.
const TAKE: usize = 64;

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
        let mapped = match unsafe { translate(self.root, page) } {
            Some(leaf) if leaf == phys => true,
            // As fork leaves it. An owner without a leaf is about to have one, or
            // waits for a NUMA hint fault.
            None if !crate::rmap::contains_owner(phys, self.root, page) => false,
            _ => return None,
        };
        let marked = SwapPageState::Evicting {
            phys,
            refused: false,
        };
        table.swap_pages.insert(va, marked);
        Some(mapped)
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
        unsafe { test_and_clear_accessed(self.root, va) }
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

    /// Whether the page at `va` has no leaf, as fork left it. The caller holds the
    /// region lock.
    fn is_untouched(&self, va: u64) -> bool {
        // SAFETY: the region lock keeps this live root's tables.
        unsafe { translate(self.root, VirtAddr::new(va)) }.is_none()
    }

    /// Put into `found` the addresses of the pages at `from` and above that `which`
    /// means and `scan` covers. Returns how many, and where to go on, unless there is
    /// nothing more below `end`.
    fn shared_pages_from(
        &self,
        from: u64,
        end: u64,
        which: Which,
        scan: &AnonScan,
        found: &mut [u64; TAKE],
    ) -> (usize, Option<u64>) {
        let forked = self.fork_family() != 0;
        let table = self.regions.lock();
        let is_meant = |va: u64, phys: PhysAddr| match which {
            // One without a leaf may be nobody else's by now. No other pass takes it.
            Which::Shared => cow::count(phys) > 1 || forked && self.is_untouched(va),
            Which::Unlisted => {
                self.is_untouched(va)
                    && !crate::rmap::any_owner(phys, |owner| owner.va.as_u64() == va)
            }
        };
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
                    && !table.swap_pages.contains_key(&va)
                    && scan.covers(phys)
                    && is_meant(va, phys)
                {
                    found[taken] = va;
                    taken += 1;
                }
            }
        }
        (taken, None)
    }
}

/// Which pages of an address space a pass goes through.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Which {
    /// All that it shares, and those that a fork left it without a leaf.
    Shared,
    /// Of the latter those whose address here the reverse map does not tell.
    Unlisted,
}

/// The part of one pass of reclaim that swaps out shared pages.
#[derive(Debug, Default)]
pub struct SharedSwapOut {
    /// The holders met so far, by page-table root, each kept from exiting. `None`
    /// is one that is gone or about to be.
    spaces: BTreeMap<u64, Option<LateUser>>,
    /// The roots of the address spaces of each family met so far.
    families: BTreeMap<u64, Vec<PhysAddr>>,
    /// Roots whose pages this pass has been through.
    done: BTreeSet<u64>,
    /// How many mappings of shared pages this pass has asked.
    asked: usize,
}

/// Mappings that a pass asks at most: a page can have as many as there are processes, and
/// all of them are asked before it goes. The next pass goes on where this one stopped.
const ASK: usize = 1 << 18;
/// The same for a task that reclaims itself, which leaves the rest to kswapd.
pub(crate) const ASK_DIRECT: usize = 1 << 15;

impl SharedSwapOut {
    /// For one pass.
    pub fn new() -> Self {
        Self::default()
    }

    /// How many mappings more a pass for `scan` may ask. The last try before the OOM
    /// killer asks them all.
    fn asks_left(&self, scan: &AnonScan) -> usize {
        let most = if scan.used {
            usize::MAX
        } else if scan.by.contains(ReclaimFlags::DIRECT) {
            ASK_DIRECT
        } else {
            ASK
        };
        most.saturating_sub(self.asked)
    }

    fn has_asked_enough(&self, scan: &AnonScan) -> bool {
        self.asks_left(scan) == 0
    }

    /// Swap out up to `wanted` pages of `space` that others share too, of those
    /// that `scan` takes. Returns how many frames that freed.
    ///
    /// It goes through all of them once if need be, as far as the pass may, starting
    /// where the last one stopped. A page that belongs to an address space which this
    /// pass has been through already is passed over: it was found in use just now.
    pub fn swap_out_of(&mut self, space: &AddressSpace, wanted: usize, scan: AnonScan) -> usize {
        self.go_through(space, wanted, Which::Shared, scan)
    }

    /// What [`Self::swap_out_frames`] cannot find of `space`: the pages that it has
    /// untouched since its fork, and that nobody maps, or only at other addresses.
    pub fn swap_out_unlisted(
        &mut self,
        space: &AddressSpace,
        wanted: usize,
        scan: AnonScan,
    ) -> usize {
        if space.fork_family() == 0 {
            return 0;
        }
        self.go_through(space, wanted, Which::Unlisted, scan)
    }

    fn go_through(
        &mut self,
        space: &AddressSpace,
        wanted: usize,
        which: Which,
        scan: AnonScan,
    ) -> usize {
        let mut tally = scan.tally();
        let mut found = [0; TAKE];
        let start = space.regions.lock().shared_reclaim_cursor.get();
        let (mut from, mut end) = (start, u64::MAX);
        let mut freed = 0;
        while freed < wanted && !self.has_asked_enough(&scan) && crate::swap::has_free_slots() {
            let (count, next) = space.shared_pages_from(from, end, which, &scan, &mut found);
            for &va in &found[..count] {
                if freed == wanted || self.has_asked_enough(&scan) {
                    break;
                }
                let va = VirtAddr::new(va);
                let Some((_, phys)) = space.page_backing(va).filter(|(_, phys)| phys.raw() != 0)
                else {
                    continue;
                };
                let gone = self.swap_out_page(phys, Some((space, va)), &scan, &mut tally);
                freed += usize::from(gone);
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
            let gone = self.swap_out_page(PhysAddr::new(phys), None, &scan, &mut tally);
            freed += usize::from(gone);
        }
        freed
    }

    /// Swap out the page in `phys` for everybody who has it. `seen` is one who has,
    /// if known. Whether that freed the frame.
    fn swap_out_page(
        &mut self,
        phys: PhysAddr,
        seen: Option<(&AddressSpace, VirtAddr)>,
        scan: &AnonScan,
        tally: &mut ReclaimTally,
    ) -> bool {
        let mut scope = crate::memcg::SwapScope::new(scan.memcg);
        if cow::is_pinned(phys) || !scan.covers(phys) || !scope.takes(phys) {
            return false;
        }
        self.asked += crate::rmap::owner_count(phys).max(1);
        // One that KSM merged would stay, for its tree has a reference too.
        if crate::ksm::is_merged(phys) {
            return false;
        }
        let done = &self.done;
        if crate::rmap::any_owner(phys, |owner| done.contains(&owner.root.as_u64())) {
            return false;
        }
        let Some(holders) = self.holders(phys, seen, scan) else {
            return false;
        };
        let mut pages: Vec<(&AddressSpace, VirtAddr)> = Vec::with_capacity(holders.len());
        for holder in &holders {
            let Some(space) = self.space(holder.root) else {
                return false;
            };
            if self.done.contains(&holder.root.as_u64()) {
                return false;
            }
            pages.push((space, holder.va));
        }
        swap_out_of_all(&pages, phys, scan, tally) == Ok(true)
    }

    /// Everybody who has the page in `phys`, `seen` among them: the owners in the
    /// reverse map, and those of their families that have it without a leaf. `None` if
    /// they are not as many as the references of the frame.
    #[inline(never)]
    fn holders(
        &mut self,
        phys: PhysAddr,
        seen: Option<(&AddressSpace, VirtAddr)>,
        scan: &AnonScan,
    ) -> Option<Vec<Owner>> {
        let mut holders: Vec<Owner> = Vec::new();
        crate::rmap::for_each_owner(phys, |owner| holders.push(owner));
        if let Some((space, va)) = seen {
            // Mostly all are in one family.
            self.meet(space.fork_family());
            let seen = Owner {
                root: space.root,
                va,
            };
            if !holders.contains(&seen) {
                holders.push(seen);
            }
        }
        for holder in &holders {
            self.keep(holder.root);
        }
        let references = cow::count(phys).max(1) as usize;
        if holders.len() < references {
            let families: BTreeSet<u64> = (holders.iter())
                .filter_map(|holder| self.space(holder.root))
                .map(AddressSpace::fork_family)
                .collect();
            let mut roots: Vec<PhysAddr> = Vec::new();
            for family in families {
                self.meet(family);
                roots.extend(self.families.get(&family).into_iter().flatten());
            }
            let (_, asked) = fork_family::find_holders(
                phys,
                &mut holders,
                references,
                roots.iter().filter_map(|root| self.space(*root)),
                self.asks_left(scan),
            );
            self.asked += asked;
        }
        (holders.len() == references).then_some(holders)
    }

    /// The address space with the page tables at `root`, if it is in `spaces` and has
    /// not ended.
    fn space(&self, root: PhysAddr) -> Option<&AddressSpace> {
        self.spaces.get(&root.as_u64())?.as_deref()
    }

    /// Have the address spaces of `family` in `spaces`. One that joins it later is
    /// missed, and what it shares stays for this pass.
    fn meet(&mut self, family: u64) {
        if family == 0 || self.families.contains_key(&family) {
            return;
        }
        let members = fork_family::members(family);
        for space in &members {
            self.spaces
                .entry(space.root.as_u64())
                .or_insert_with(|| LateUser::of(space));
        }
        let roots = members.iter().map(|space| space.root).collect();
        self.families.insert(family, roots);
    }

    /// Have the address space with the page tables at `root` in `spaces`.
    fn keep(&mut self, root: PhysAddr) {
        self.spaces.entry(root.as_u64()).or_insert_with(|| {
            crate::migrate::resolve_address_space(root).and_then(|space| LateUser::of(&space))
        });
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
    // Held until no page is marked any more. None of these waits.
    let mut transitions = Vec::with_capacity(pages.len());
    for (space, _) in pages {
        let Some(transition) = space.vma_transaction.begin_swap_transition() else {
            return Ok(false);
        };
        transitions.push(transition);
    }
    let mut victims: Vec<SharedVictim> = Vec::with_capacity(pages.len());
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
    let mut kept = alloc::vec![true; pages.len()];
    // With all of them marked the count is settled. More references than that
    // are somebody's who was not found, or no mapping's, as a pipe's to a page.
    let result = if victims.len() == pages.len()
        && cow::count(phys).max(1) as usize == pages.len()
        && !cow::is_pinned(phys)
        && unused(pages, &victims, phys, scan, tally)
    {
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
    scan.takes(phys, accessed)
}
