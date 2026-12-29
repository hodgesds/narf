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

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use super::fork_family::{self, ASK_DIRECT};
use super::{vma_lock, AddressSpace, LateUser, SwapPageState};
use crate::frame::cow;
use crate::leaf::{missing_tables, test_and_clear_accessed_for_reclaim};
use crate::paging::translate;
use crate::reclaim::{AnonScan, ReclaimFlags};
use crate::rmap::Owner;
use crate::swap::{SharedVictim, SwapError, SwapVictim};
use crate::vmstat::{kind_of, PageKind, ReclaimTally};
use crate::{PhysAddr, VirtAddr};

/// Pages looked at under one hold of a region lock.
const LOOK: usize = 4096;
/// The same after a fork, when the page tables are asked for each.
const LOOK_FORKED: usize = 512;
/// Shared pages taken from one such look.
const TAKE: usize = 64;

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
        if table.swap_pages.contains_key(&va) || table.cow_pages.contains_key(&va) {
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

    /// Put into `found` the addresses of the pages at `from` and above, below `end`, that
    /// `scan` covers and that this address space shares, or has untouched since its fork,
    /// which `untouched` asks for alone.
    fn shared_pages_from(
        &self,
        from: u64,
        end: u64,
        untouched: bool,
        scan: &AnonScan,
        found: &mut [u64; TAKE],
    ) -> Look {
        let forked = self.fork_family() != 0;
        let most = if forked { LOOK_FORKED } else { LOOK };
        let table = self.regions.lock();
        // One without a leaf may be nobody else's by now. No other pass takes it.
        let is_meant = |va: u64, phys: PhysAddr| {
            let shared = cow::count_beside_cache(phys) > 1 || crate::ksm::is_merged(phys);
            !untouched && shared || forked && self.is_untouched(va)
        };
        let first = table
            .by_base
            .predecessor_or_equal(from)
            .map_or(from, |(base, _)| base);
        let mut look = Look::default();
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
                    return look;
                }
                if look.looked == most || look.taken == TAKE {
                    look.next = Some(va);
                    return look;
                }
                look.looked += 1;
                if phys.raw() != 0
                    && !crate::ksm::is_zero_page(phys)
                    && !table.swap_pages.contains_key(&va)
                    && scan.covers(phys)
                    && is_meant(va, phys)
                {
                    found[look.taken] = va;
                    look.taken += 1;
                }
            }
        }
        look
    }
}

/// What a look for shared pages found.
#[derive(Debug, Default)]
struct Look {
    /// So many pages.
    taken: usize,
    /// Of so many that it looked at.
    looked: usize,
    /// Where to go on, unless there is nothing more.
    next: Option<u64>,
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
    /// The fork families met so far.
    families: BTreeSet<u64>,
    /// Which of `spaces` are in which of them, by family and root.
    members: BTreeSet<(u64, u64)>,
    /// Roots whose pages this pass has been through.
    done: BTreeSet<u64>,
    /// How many mappings of shared pages this pass has asked, and what else it did that
    /// takes as long.
    asked: usize,
    /// How many page tables it may still build ([`SPARE_TABLES`]). `None` before the
    /// first page.
    tables: Option<usize>,
}

/// Mappings that a pass asks at most: a page can have as many as there are processes, and
/// all of them are asked before it goes. The next pass goes on where this one stopped.
/// A task that reclaims itself asks [`ASK_DIRECT`] and leaves the rest to kswapd.
const ASK: usize = 1 << 18;

/// Page tables that a pass may build before it has freed a page.
///
/// A holder that has touched nothing near a page has no table for the swap entry, and a
/// program decides how many such holders there are. So a pass builds this many, a part of
/// what lies above the reserve of the node, and one more for each page that it frees. A
/// page that needs more stays for now. Mostly the first page of 2 MiB needs one for each
/// holder, and the others none. Linux has built them all in the fork.
const SPARE_TABLES: usize = 64;

/// What `scan` may build at first. A cgroup at its limit is charged for the tables, so
/// memory that is free elsewhere is no help to it.
fn spare_tables(scan: &AnonScan) -> usize {
    if scan.memcg != 0 {
        return SPARE_TABLES;
    }
    let node = crate::frame::local_node();
    let reserve = crate::reclaim::watermark_min_node(node) as usize;
    SPARE_TABLES + crate::frame::node_free(node).saturating_sub(reserve) / 4
}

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

    /// Whether a pass for `scan` has done all that it may.
    pub fn has_asked_enough(&self, scan: &AnonScan) -> bool {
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
    /// untouched since its fork, and that nobody maps, or, if KSM did not merge them, only at
    /// other addresses. Looking for them counts against what the pass may ask.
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
            let untouched = which == Which::Unlisted;
            let look = space.shared_pages_from(from, end, untouched, &scan, &mut found);
            if untouched {
                self.asked = self.asked.saturating_add(look.looked);
            }
            let mut next = look.next;
            for &va in &found[..look.taken] {
                if freed == wanted || self.has_asked_enough(&scan) {
                    next = Some(va);
                    break;
                }
                let va = VirtAddr::new(va);
                let Some((_, phys)) = space.page_backing(va).filter(|(_, phys)| phys.raw() != 0)
                else {
                    continue;
                };
                // An owner of a merged page led to the places that ksmd knows, and any other
                // to its family at the same address. Asked again now, a page in use would look
                // idle. Not under the region lock: a page can have many owners elsewhere.
                let merged = crate::ksm::is_merged(phys);
                if untouched && crate::rmap::any_owner(phys, |owner| merged || owner.va == va) {
                    continue;
                }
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
        // Any number of mappings can have the zero page, and it stays. A page of shared
        // memory goes its own way ([`crate::shmem`]).
        if crate::ksm::is_zero_page(phys) || kind_of(phys) == Some(PageKind::Shmem) {
            return false;
        }
        self.asked += crate::rmap::owner_count(phys).max(1);
        // `folio_trylock`
        let Some(_ksm) = crate::ksm_pages::try_lock(phys) else {
            return false;
        };
        let done = &self.done;
        if crate::rmap::any_owner(phys, |owner| done.contains(&owner.root.as_u64())) {
            return false;
        }
        let Some(holders) = self.holders(phys, seen, scan) else {
            return false;
        };
        let mut tables = self.tables.unwrap_or_else(|| spare_tables(scan));
        let mut pages: Vec<(&AddressSpace, VirtAddr)> = Vec::new();
        if pages.try_reserve_exact(holders.len()).is_err() {
            return false;
        }
        for holder in &holders {
            let Some(space) = self.space(holder.root) else {
                return false;
            };
            if self.done.contains(&holder.root.as_u64()) {
                return false;
            }
            pages.push((space, holder.va));
        }
        let gone = swap_out_of_all(&pages, phys, scan, tally, &mut tables) == Ok(true);
        self.tables = Some(tables + usize::from(gone));
        gone
    }

    /// Everybody who has the page in `phys`, `seen` among them: the owners in the
    /// reverse map, and those that have it without a leaf, in the families of the owners
    /// and in those that ksmd knows of a merged page. `None` if they are not as many as
    /// the references of the frame.
    #[inline(never)]
    fn holders(
        &mut self,
        phys: PhysAddr,
        seen: Option<(&AddressSpace, VirtAddr)>,
        scan: &AnonScan,
    ) -> Option<Vec<Owner>> {
        let mut holders: Vec<Owner> = Vec::new();
        let known = crate::rmap::owner_count(phys) + 1;
        holders.try_reserve(known).ok()?;
        crate::rmap::for_each_owner(phys, |owner| holders.push(owner));
        if let Some((space, va)) = seen {
            let seen = Owner {
                root: space.root,
                va,
            };
            if !holders.contains(&seen) {
                holders.push(seen);
            }
            self.meet(space.fork_family(), scan);
        }
        for holder in &holders {
            if self.spaces.contains_key(&holder.root.as_u64()) {
                continue;
            }
            self.keep(holder.root);
            // Mostly the others are of its family. Looking them up by their page tables
            // goes through all tasks for each.
            let family = self.space(holder.root).map_or(0, AddressSpace::fork_family);
            self.meet(family, scan);
        }
        let references = cow::count_beside_cache(phys).max(1) as usize;
        let missing = references.saturating_sub(holders.len());
        // Nobody is looked for if there are more than the pass may ask.
        if missing != 0 && missing <= self.asks_left(scan) {
            let known = (holders.iter())
                .filter_map(|holder| Some((self.space(holder.root)?.fork_family(), holder.va)));
            let (places, asked) = fork_family::places(phys, known, self.asks_left(scan));
            self.asked = self.asked.saturating_add(asked);
            for (family, _) in fork_family::by_family(&places) {
                self.meet(family, scan);
            }
            let this = &*self;
            let members = move |family: u64| {
                (this.members.range((family, 0)..=(family, u64::MAX)))
                    .filter_map(move |&(_, root)| this.space(PhysAddr::new(root)))
            };
            let most = this.asks_left(scan);
            let asked =
                fork_family::find_holders(phys, &mut holders, references, &places, members, most);
            self.asked = self.asked.saturating_add(asked);
        }
        (holders.len() == references).then_some(holders)
    }

    /// The address space with the page tables at `root`, if it is in `spaces` and has
    /// not ended.
    fn space(&self, root: PhysAddr) -> Option<&AddressSpace> {
        self.spaces.get(&root.as_u64())?.as_deref()
    }

    /// Have the address spaces of `family` in `spaces`, as far as the pass may ask. One
    /// that is not there, or joins the family later, is missed, and what it shares stays
    /// for this pass.
    fn meet(&mut self, family: u64, scan: &AnonScan) {
        if family == 0 || !self.families.insert(family) {
            return;
        }
        let most = self.asks_left(scan);
        let (spaces, members) = (&mut self.spaces, &mut self.members);
        let met = fork_family::for_each_member(family, most, |space| {
            let Some(user) = LateUser::take(|| space.upgrade()) else {
                return;
            };
            let root = user.root.as_u64();
            if spaces.entry(root).or_insert(Some(user)).is_some() {
                members.insert((family, root));
            }
        });
        self.asked = self.asked.saturating_add(met);
    }

    /// Have the address space with the page tables at `root` in `spaces`.
    fn keep(&mut self, root: PhysAddr) {
        self.spaces
            .entry(root.as_u64())
            .or_insert_with(|| LateUser::take(|| crate::migrate::resolve_address_space(root)));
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
    scan.takes(phys, accessed)
}
