// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.4): mm/vmscan.c (`do_try_to_free_pages`, `shrink_node`,
// `shrink_node_memcgs`, `prepare_scan_control`, `get_scan_count`, `shrink_lruvec`,
// `shrink_active_list`, `shrink_inactive_list`, `shrink_folio_list`,
// `folio_check_references`, `reclaim_pages`), mm/rmap.c (`folio_referenced`).

//! Reclaim from the lists of [`crate::lru`].
//!
//! A pass goes to a node, and there through the cgroups that it is for. From each it looks
//! at a part of every list, the smaller the higher its priority: at first at one page in
//! 4096, and at all of them in the end. How much of that falls on anonymous pages and how
//! much on pages of files says [`get_scan_count`](Pass::scan_counts), by `vm.swappiness` and
//! by what either kind cost lately. Pages come off the old end of a list, up to
//! [`CLUSTER`](lru::CLUSTER) at a time.
//!
//! An active page becomes inactive. An inactive one that was used since the last look stays,
//! and becomes active if that happened before. The others go: to swap, or, if it is a page of
//! a file, away. What has the page, a mapping, a file or the swap cache, is found from the
//! frame: through the reverse map ([`crate::rmap`]), the slot of the swap cache, or the key
//! that the cache of the file left with the page ([`lru::set_file_key`]). Those that have a
//! page since a fork and have not touched it have not used it either. They are looked for when
//! the page is to go ([`crate::address_space::fork_family`]). A page may be freed
//! by its owner at any time while it is off its list, and the frame may have another page then.
//! So every owner is asked for the page by name and checks that it is still in this frame,
//! with its own lock held, before anything happens to it.

use alloc::collections::BTreeMap;
use alloc::sync::Weak;
use alloc::vec::Vec;
use core::ops::ControlFlow;
use core::sync::atomic::{AtomicPtr, Ordering};

use crate::address_space::{fork_family, AddressSpace, LateUser, PageUse, SharedSwapOut};
use crate::frame::{cow, MAX_NUMA_NODES};
use crate::lru::{self, Cluster, Counted, FileKey, Isolated, Lru, CLUSTER};
use crate::reclaim::{AnonScan, ReclaimCtx, ReclaimFlags, SWAPPINESS_ANON_ONLY};
use crate::reclaim_throttle::{self as throttle, Reason};
use crate::rmap::Owner;
use crate::vmstat::{
    count_event, mod_node, node_pages, split_frame_word, NodeItem, PageKind, Reclaimer, VmEvent,
    ACTIVE, LAZYFREE, RECLAIM, REFERENCED, SWAPCACHE_ONLY, UNEVICTABLE, WORKINGSET,
};
use crate::{PhysAddr, VirtAddr, PAGE_SIZE};

/// `DEF_PRIORITY`.
const DEF_PRIORITY: u32 = 12;
/// `MAX_SWAPPINESS`.
const MAX_SWAPPINESS: u64 = 200;

// ── The caches of files ────────────────────────────────────────────

/// How a page of a file is, as its cache sees it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FilePageState {
    /// A program has it mapped.
    pub mapped: bool,
    /// The file does not have its bytes yet.
    pub dirty: bool,
    /// It is being written.
    pub writeback: bool,
    /// Somebody has it beside the cache and the mappings.
    pub held: bool,
}

/// What a cache of pages of files does for reclaim. All find the page by the key that the
/// cache gave it, and none does anything unless that page is still in the frame.
#[derive(Debug)]
pub struct FileOwner {
    /// How the page is. `None` if the frame has another one, or the cache is busy. Neither
    /// waits nor allocates.
    pub look: fn(FileKey, PhysAddr) -> Option<FilePageState>,
    /// `try_to_unmap`: take the pages away from the programs that have them mapped. Those
    /// that are locked in memory stay. Called with no lock held; may sleep.
    pub unmap: fn(&[(FileKey, PhysAddr)]),
    /// `__remove_mapping`: free the page, if it is clean and nobody but the cache has it.
    /// With `true` it goes for want of room, and the cache remembers when
    /// ([`crate::workingset`]). Neither waits nor allocates.
    pub free: fn(FileKey, PhysAddr, bool) -> bool,
}

/// Who has pages of files. It is the highest byte of the first number of a [`FileKey`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum FileCache {
    /// The caches of the filesystems.
    Filesystems = 1,
    /// The cache of mapped files whose filesystem has none.
    Mapped = 2,
}

const CACHE_SHIFT: u32 = 56;

impl FileCache {
    /// The key of a page of this cache, which `first` (less than 2^56) and `rest` name there.
    pub const fn key(self, first: u64, rest: [u64; 2]) -> FileKey {
        [
            ((self as u64) << CACHE_SHIFT) | (first & ((1 << CACHE_SHIFT) - 1)),
            rest[0],
            rest[1],
        ]
    }

    /// What [`Self::key`] had for `first`.
    pub const fn first_of(key: FileKey) -> u64 {
        key[0] & ((1 << CACHE_SHIFT) - 1)
    }
}

static FILE_OWNERS: [AtomicPtr<FileOwner>; 2] =
    [const { AtomicPtr::new(core::ptr::null_mut()) }; 2];

/// Have reclaim find the pages of `cache` through `owner`.
pub fn register_file_owner(cache: FileCache, owner: &'static FileOwner) {
    let slot = &FILE_OWNERS[cache as usize - 1];
    slot.store(core::ptr::from_ref(owner).cast_mut(), Ordering::Release);
}

fn file_owner(key: FileKey) -> Option<&'static FileOwner> {
    let cache = (key[0] >> CACHE_SHIFT) as usize;
    let slot = FILE_OWNERS.get(cache.checked_sub(1)?)?;
    // SAFETY: only `register_file_owner` stores there, a `&'static`.
    unsafe { slot.load(Ordering::Acquire).as_ref() }
}

/// A page of a file at `phys` is written (`folio_end_writeback`). If reclaim met it before
/// that, it is the next to go (`folio_rotate_reclaimable`). For any context.
pub fn end_writeback(phys: PhysAddr) {
    throttle::written(
        crate::frame::node_for_phys(phys.raw()).min(MAX_NUMA_NODES - 1),
        lru::folio_pages(phys),
    );
    let word = cow::frame_memcg_word(phys);
    if word & RECLAIM == 0 || !matches!(split_frame_word(word), Some((_, PageKind::File))) {
        return;
    }
    // One that is off its list just now keeps the mark, for who puts it back.
    if word & crate::vmstat::LRU != 0 {
        cow::change_frame_word(phys, |word| {
            (word & RECLAIM != 0).then_some(word & !RECLAIM)
        });
        lru::queue(lru::Move::ToTail, phys);
    }
}

/// `deactivate_file_folio`: the page of a file at `phys` is not needed soon, but could not go
/// at once. `busy`: it is dirty or being written. For any context.
pub fn deactivate_file(phys: PhysAddr, busy: bool) {
    if Lru::of_word(cow::frame_memcg_word(phys)).is_some_and(|lru| lru != Lru::Unevictable) {
        let how = if busy {
            lru::Move::DeactivateBusy
        } else {
            lru::Move::DeactivateToTail
        };
        lru::queue(how, phys);
    }
}

// ── The address spaces of a page ───────────────────────────────────

/// The address spaces that a cluster of pages has met, by page-table root, each kept from
/// exiting. `None` is one that is gone or about to be.
#[derive(Default)]
pub(crate) struct Spaces {
    met: BTreeMap<u64, Option<Met>>,
    /// The cgroup that the pass is for, 0 for none.
    target: u32,
}

/// An address space that is kept.
struct Met {
    space: LateUser,
    /// The process that has it is in the cgroup that the pass is for (`mm_match_cgroup`), or
    /// the pass is for all. `None`: nobody has asked yet.
    matches: Option<bool>,
}

impl Met {
    fn new(space: LateUser, matches: Option<bool>) -> Self {
        // Frames that it unmapped and that wait for their batch only.
        space.flush_deferred();
        Self { space, matches }
    }
}

impl core::fmt::Debug for Spaces {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("Spaces").field(&self.met.len()).finish()
    }
}

/// `mm_match_cgroup` for the process `pid`, 0 if it is not known, and a pass for cgroup
/// `target`.
fn matches(pid: u64, target: u32) -> bool {
    target == 0 || pid == 0 || crate::memcg::is_member(pid, target)
}

impl Spaces {
    /// For a pass for cgroup `target`.
    fn of_pass_for(target: u32) -> Self {
        Self {
            target,
            ..Self::default()
        }
    }

    pub(crate) fn get(&mut self, root: PhysAddr) -> Option<&AddressSpace> {
        self.meet(root);
        self.there(root)
    }

    /// Keep the one with the page tables at `root`, for [`Self::there`].
    pub(crate) fn meet(&mut self, root: PhysAddr) {
        let target = self.target;
        self.met.entry(root.as_u64()).or_insert_with(|| {
            let mut process = 0;
            let space = LateUser::take(|| {
                let (space, pid) = crate::migrate::resolve_with_process(root)?;
                process = pid;
                Some(space)
            })?;
            Some(Met::new(space, Some(matches(process, target))))
        });
    }

    /// [`Self::meet`] for all who have a page. Each is looked for among all tasks. So if there
    /// are several, the family of one is gone through for the others first: mostly they are of
    /// it.
    pub(crate) fn meet_all(&mut self, owners: impl Iterator<Item = Owner>) {
        let mut roots: Vec<u64> = Vec::new();
        for Owner { root, .. } in owners {
            if self.met.contains_key(&root.as_u64()) {
                continue;
            }
            // A pass for a cgroup asks for the process of each in any case.
            if self.target != 0 || roots.try_reserve(1).is_err() {
                self.meet(root);
            } else {
                roots.push(root.as_u64());
            }
        }
        roots.sort_unstable();
        roots.dedup();
        while let Some(root) = roots.pop() {
            let root = PhysAddr::new(root);
            self.meet(root);
            let family = self.there(root).map_or(0, AddressSpace::fork_family);
            if family != 0 && !roots.is_empty() {
                self.meet_family(family, &roots);
                roots.retain(|root| !self.met.contains_key(root));
            }
        }
    }

    /// Keep those of `family` whose page-table roots are among `roots`, which are in order.
    fn meet_family(&mut self, family: u64, roots: &[u64]) {
        let met = &mut self.met;
        let mut left = roots.len();
        let wants = |root: PhysAddr| roots.binary_search(&root.as_u64()).is_ok();
        fork_family::for_each_member(family, 0, wants, |root, space| {
            if let Some(space) = LateUser::take(|| space.upgrade()) {
                met.insert(root.as_u64(), Some(Met::new(space, Some(true))));
            }
            left = left.saturating_sub(1);
            if left == 0 {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        });
    }

    /// Have `look` look at the address space of a fork family that `space` leads to, whose
    /// page tables are at `root`. It is kept, for [`Self::there`], if the answer is yes. One that
    /// is gone or about to be has its pages stay for this time.
    pub(crate) fn ask(
        &mut self,
        root: PhysAddr,
        space: &Weak<AddressSpace>,
        look: &mut dyn FnMut(&AddressSpace) -> bool,
    ) {
        if let Some(met) = self.met.get(&root.as_u64()) {
            if let Some(met) = met {
                look(&met.space);
            }
            return;
        }
        let Some(space) = LateUser::take(|| space.upgrade()) else {
            return;
        };
        let met = Met::new(space, (self.target == 0).then_some(true));
        if look(&met.space) {
            self.met.insert(root.as_u64(), Some(met));
        }
    }

    pub(crate) fn there(&self, root: PhysAddr) -> Option<&AddressSpace> {
        Some(&self.met.get(&root.as_u64())?.as_ref()?.space)
    }

    /// `folio_referenced_one` for the mapping `owner` of the page at `phys`. A process outside
    /// the cgroup that the pass is for does not keep a page there by its use of it
    /// (`invalid_folio_referenced_vma`). `None` if it cannot be asked.
    fn page_use(&mut self, owner: Owner, phys: PhysAddr) -> Option<PageUse> {
        self.meet(owner.root);
        let target = self.target;
        let met = self.met.get_mut(&owner.root.as_u64())?.as_mut()?;
        let matches = *met.matches.get_or_insert_with(|| {
            let found = crate::migrate::resolve_with_process(owner.root);
            matches(found.map_or(0, |(_, pid)| pid), target)
        });
        let page = met.space.page_use(owner.va, phys, matches);
        Some(page)
    }
}

/// What the mappings of a page say of it (`struct folio_referenced_arg`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct References {
    /// How many of them used it since this was last asked.
    used: u32,
    /// One of these may run it.
    exec: bool,
    /// One is locked in memory.
    locked: bool,
}

/// The frames of the pages of `folio`.
fn frames_of(folio: &Isolated) -> impl Iterator<Item = PhysAddr> {
    let first = folio.phys.raw();
    (0..u64::from(folio.pages.max(1))).map(move |page| PhysAddr::new(first + page * PAGE_SIZE))
}

/// `folio_referenced`: ask every mapping of the pages of `folio`, which all start anew then.
/// `None` if one of them cannot be asked now, as its address space is about to end.
///
/// Who has a page without a leaf since a fork is no mapping here and has not used it.
fn references(spaces: &mut Spaces, folio: &Isolated) -> Option<References> {
    let mut found = References::default();
    let mut owners: Vec<(PhysAddr, Owner)> = Vec::new();
    for phys in frames_of(folio) {
        crate::rmap::for_each_owner(phys, |owner| owners.push((phys, owner)));
    }
    spaces.meet_all(owners.iter().map(|&(_, owner)| owner));
    for (phys, owner) in owners {
        let page = spaces.page_use(owner, phys)?;
        found.used += u32::from(page.used);
        found.exec |= page.used && page.exec;
        found.locked |= page.locked;
        if found.locked {
            // `folio_referenced_one` stops at the first one.
            break;
        }
    }
    Some(found)
}

// ── What becomes of a page ─────────────────────────────────────────

/// `enum folio_references`, and where the page goes then.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fate {
    /// It is to go. If it does not, it becomes active.
    Reclaim,
    /// It stays inactive.
    Keep,
    /// It becomes active.
    Activate,
    /// It is written by now, and goes next (`folio_rotate_reclaimable`).
    Next,
    /// It is gone.
    Gone,
}

/// `folio_check_references` for the page of `taken`.
fn check_references(spaces: &mut Spaces, page: &Isolated) -> Fate {
    let Some(found) = references(spaces, page) else {
        return Fate::Keep;
    };
    if found.locked {
        // `mlock_vma_folio`: the list of the unevictable ones is where it belongs. A folio of
        // several pages stays here, as each of them is locked and unlocked by itself.
        if page.pages <= 1 {
            lru::set_unevictable(page.phys, true);
        }
        return Fate::Keep;
    }
    let was = cow::change_frame_word(page.phys, |word| {
        (word & REFERENCED != 0).then_some(word & !REFERENCED)
    })
    .is_some();
    if found.used == 0 {
        return Fate::Reclaim;
    }
    // A mapping starts with the use that made it, so it takes two looks to see that a page
    // is used more than once.
    cow::change_frame_word(page.phys, |word| (word != 0).then_some(word | REFERENCED));
    let of_file = Lru::of_word(page.word).is_some_and(Lru::is_file) && page.word & LAZYFREE == 0;
    if was || found.used > 1 || (found.exec && of_file) {
        Fate::Activate
    } else {
        Fate::Keep
    }
}

/// What a cluster came to (`struct reclaim_stat`).
#[derive(Clone, Copy, Debug, Default)]
struct Shrunk {
    /// Pages freed.
    freed: u64,
    /// Pages of files whose file does not have their bytes yet, and those of them that nobody
    /// writes (`nr_unqueued_dirty`).
    dirty: u64,
    unqueued: u64,
    /// Those that are being written, and those of them that reclaim met before
    /// (`nr_congested`).
    writeback: u64,
    congested: u64,
    /// The latter, once kswapd has nothing else left (`nr_immediate`).
    immediate: u64,
}

impl Shrunk {
    /// What the clusters of a pass over a node come to.
    fn add(&mut self, more: Self) {
        self.freed += more.freed;
        self.dirty += more.dirty;
        self.unqueued += more.unqueued;
        self.writeback += more.writeback;
        self.congested += more.congested;
        self.immediate += more.immediate;
    }
}

/// What a pass may do to a page.
#[derive(Clone, Copy, Debug)]
struct Allowed {
    /// `may_unmap`.
    unmap: bool,
    /// Write to swap.
    swap: bool,
    /// Take pages that were used lately too (`ignore_references`).
    used: bool,
    /// Whose use of a page counts: that of the processes in this cgroup, 0 for all.
    by: u32,
    /// kswapd met only pages on the node that are being written (`PGDAT_WRITEBACK`).
    only_writeback: bool,
}

/// `shrink_folio_list`: free the pages of `taken` that may go, and put the others back.
#[inline(never)]
fn shrink_cluster(taken: &Cluster, allowed: Allowed, node: usize) -> Shrunk {
    let mut shrunk = Shrunk::default();
    let mut fates = [Fate::Keep; CLUSTER];
    let mut spaces = Spaces::of_pass_for(allowed.by);
    let pages = taken.pages();
    for (page, fate) in pages.iter().zip(&mut fates) {
        *fate = first_look(page, allowed, &mut spaces, &mut shrunk);
    }
    free_files(pages, &mut fates, node, &mut shrunk);
    swap_out(pages, &mut fates, &mut spaces, &mut shrunk);
    drop(spaces);
    let mut activated = 0;
    for (page, fate) in pages.iter().zip(&mut fates) {
        if *fate == Fate::Reclaim {
            *fate = Fate::Activate;
        }
        if *fate != Fate::Gone && goes_next(page, *fate) {
            *fate = Fate::Next;
        }
        if *fate == Fate::Activate {
            activated += u64::from(page.pages);
            let pages = u64::from(page.pages);
            crate::memcg::count_event_at(page.phys, VmEvent::Pgactivate, pages);
        }
    }
    count_event(VmEvent::Pgactivate, activated);
    let of = |wanted: Fate| {
        (pages.iter().zip(&fates))
            .filter(move |(_, fate)| **fate == wanted)
            .map(|(page, _)| page)
    };
    lru::put_back(of(Fate::Activate), 0, ACTIVE, |_| false);
    lru::put_back(of(Fate::Keep), 0, 0, |_| false);
    let next = lru::put_back(of(Fate::Next), ACTIVE | RECLAIM, 0, |_| true);
    count_event(VmEvent::Pgrotated, next.0);
    shrunk
}

/// Whether the page of a file goes to the old end of its list, since it can go at once now:
/// reclaim waited for it to be written, and it is, or it stays inactive though nobody has it
/// mapped or used it (`move_folios_to_lru`).
fn goes_next(page: &Isolated, fate: Fate) -> bool {
    let word = cow::frame_memcg_word(page.phys);
    let waited = word & RECLAIM != 0;
    let idle = fate == Fate::Keep && word & REFERENCED == 0 && !cow::is_pinned(page.phys);
    (waited || idle)
        && matches!(split_frame_word(word), Some((_, PageKind::File)))
        && file_owner(page.key).and_then(|owner| (owner.look)(page.key, page.phys))
            == Some(FilePageState::default())
}

/// `folio_mapped`. A page whose cache is busy counts as mapped.
fn is_mapped(page: &Isolated) -> bool {
    match split_frame_word(page.word) {
        Some((_, PageKind::File)) => file_owner(page.key)
            .and_then(|owner| (owner.look)(page.key, page.phys))
            .is_none_or(|state| state.mapped),
        _ => cow::frame_memcg_word(page.phys) & SWAPCACHE_ONLY == 0,
    }
}

/// The part of `shrink_folio_list` before anything is done to the page.
fn first_look(page: &Isolated, allowed: Allowed, spaces: &mut Spaces, shrunk: &mut Shrunk) -> Fate {
    let Some((_, kind)) = split_frame_word(page.word) else {
        return Fate::Keep;
    };
    let word = cow::frame_memcg_word(page.phys);
    if word & UNEVICTABLE != 0 {
        return Fate::Keep;
    }
    if kind == PageKind::File {
        let Some(state) = file_owner(page.key).and_then(|owner| (owner.look)(page.key, page.phys))
        else {
            return Fate::Keep;
        };
        if state.mapped && !allowed.unmap {
            return Fate::Keep;
        }
        let pages = u64::from(page.pages);
        if state.dirty || state.writeback {
            shrunk.dirty += pages;
        }
        if state.writeback {
            let met_before = word & RECLAIM != 0;
            if met_before {
                shrunk.congested += pages;
            }
            if met_before && allowed.only_writeback {
                shrunk.immediate += pages;
            } else {
                // It goes next once it is written.
                cow::change_frame_word(page.phys, |word| (word != 0).then_some(word | RECLAIM));
                shrunk.writeback += pages;
            }
            return Fate::Activate;
        }
        if state.dirty {
            shrunk.unqueued += pages;
        }
        // Whether it was used through the file only, that is no use here.
        return if allowed.used {
            Fate::Reclaim
        } else {
            check_references(spaces, page)
        };
    }
    let given_up = word & LAZYFREE != 0;
    let swap_cache_only = word & SWAPCACHE_ONLY != 0;
    if !allowed.unmap && !swap_cache_only {
        return Fate::Keep;
    }
    // A page that the swap cache alone has is in its slot already.
    if !given_up && !swap_cache_only && !allowed.swap {
        return Fate::Keep;
    }
    if allowed.used {
        Fate::Reclaim
    } else {
        check_references(spaces, page)
    }
}

/// Unmap and free the pages of files in `pages` that are to go.
/// Keep the mapped-file batch off the stack while `swap_out` runs.
#[inline(never)]
fn free_files(pages: &[Isolated], fates: &mut [Fate; CLUSTER], node: usize, shrunk: &mut Shrunk) {
    let is_file =
        |page: &Isolated| matches!(split_frame_word(page.word), Some((_, PageKind::File)));
    let mut mapped = [([0; 3], PhysAddr::new(0)); CLUSTER];
    for cache in &FILE_OWNERS {
        // SAFETY: as in `file_owner`.
        let Some(owner) = (unsafe { cache.load(Ordering::Acquire).as_ref() }) else {
            continue;
        };
        let mut count = 0;
        for (page, fate) in pages.iter().zip(fates.iter()) {
            let here = is_file(page)
                && *fate == Fate::Reclaim
                && file_owner(page.key).is_some_and(|other| core::ptr::eq(other, owner));
            if here && (owner.look)(page.key, page.phys).is_some_and(|state| state.mapped) {
                mapped[count] = (page.key, page.phys);
                count += 1;
            }
        }
        if count != 0 {
            (owner.unmap)(&mapped[..count]);
        }
    }
    for (page, fate) in pages.iter().zip(fates.iter_mut()) {
        if !is_file(page) || *fate != Fate::Reclaim {
            continue;
        }
        let Some(owner) = file_owner(page.key) else {
            continue;
        };
        *fate = match (owner.look)(page.key, page.phys) {
            None => Fate::Keep,
            Some(state) if state.mapped || frames_of(page).any(cow::is_pinned) => Fate::Activate,
            Some(state) if state.dirty || state.writeback => {
                // Only flushers write pages of files. It goes next once that is done.
                crate::vmstat::count_node_event(
                    node,
                    VmEvent::VmscanImmediate,
                    u64::from(page.pages),
                );
                cow::change_frame_word(page.phys, |word| (word != 0).then_some(word | RECLAIM));
                Fate::Activate
            }
            Some(_) if (owner.free)(page.key, page.phys, true) => {
                shrunk.freed += u64::from(page.pages);
                Fate::Gone
            }
            Some(_) => Fate::Keep,
        };
    }
}

/// Free the pages of programs in `pages` that are to go: those that nobody but the swap
/// cache has, those that were given up, and the others by way of swap.
#[inline(never)]
fn swap_out(
    pages: &[Isolated],
    fates: &mut [Fate; CLUSTER],
    spaces: &mut Spaces,
    shrunk: &mut Shrunk,
) {
    // Addresses by root, so that neighbours go together, and what several have, or somebody
    // whom the reverse map does not name, or who has no leaf for it.
    let mut alone: Vec<(u64, u64, PhysAddr)> = Vec::new();
    let mut shared: Vec<u64> = Vec::new();
    let mut of_files: Vec<Isolated> = Vec::new();
    for (page, fate) in pages.iter().zip(fates.iter_mut()) {
        let kind = split_frame_word(page.word).map(|(_, kind)| kind);
        if *fate != Fate::Reclaim || matches!(kind, None | Some(PageKind::File)) {
            continue;
        }
        let word = cow::frame_memcg_word(page.phys);
        if word & SWAPCACHE_ONLY != 0 {
            if crate::swap_cache::evict_unmapped(page.phys) {
                shrunk.freed += 1;
                *fate = Fate::Gone;
            } else {
                *fate = Fate::Keep;
            }
            continue;
        }
        if word & LAZYFREE != 0 {
            *fate = discard(spaces, page.phys);
            shrunk.freed += u64::from(*fate == Fate::Gone);
            continue;
        }
        if kind == Some(PageKind::Shmem) {
            of_files.push(*page);
            continue;
        }
        let shares = crate::ksm::is_merged(page.phys) || cow::count_beside_cache(page.phys) > 1;
        match crate::rmap::sole_owner(page.phys).filter(|_| !shares) {
            Some(owner) => alone.push((owner.root.as_u64(), owner.va.as_u64(), page.phys)),
            None => shared.push(page.phys.raw()),
        }
    }
    let scan = AnonScan {
        used: true,
        ..AnonScan::ALL
    };
    alone.sort_unstable_by_key(|&(root, va, _)| (root, va));
    for space in alone.chunk_by(|a, b| a.0 == b.0) {
        let Some(user) = spaces.get(PhysAddr::new(space[0].0)) else {
            continue;
        };
        let pages: Vec<_> = space.iter().map(|&(_, va, phys)| (va, phys)).collect();
        let mut candidates = Vec::new();
        user.collect_anon_reclaim_candidates_at(&mut candidates, &pages, scan);
        let plan = crate::reclaim::plan_reclaim_ranges(&candidates, pages.len(), pages.len());
        let mut swapped = 0;
        if !plan.ranges.is_empty() {
            // What it looks at and takes is counted with the list.
            let ctx = ReclaimCtx {
                flags: ReclaimFlags::empty(),
                ..ReclaimCtx::global(pages.len())
            };
            // SAFETY: `spaces` keeps the address space, whose root is live, and the executor
            // checks every range against it.
            swapped = unsafe { user.swap_out_reclaim_plan(&plan, &ctx) }.swapped_pages;
            shrunk.freed += swapped as u64;
        }
        if swapped != pages.len() {
            for &(va, phys) in &pages {
                if user.lacks_leaf(VirtAddr::new(va), phys) {
                    shared.push(phys.raw());
                }
            }
        }
    }
    if !shared.is_empty() {
        let gone = SharedSwapOut { spaces }.swap_out_frames(&shared, shared.len(), scan);
        shrunk.freed += gone as u64;
    }
    if !of_files.is_empty() {
        shrunk.freed += crate::shmem::write_out_pages(&of_files) as u64;
    }
    // Which of them are gone the frames say: a page that is still there is on no list.
    for (page, fate) in pages.iter().zip(fates.iter_mut()) {
        let kind = split_frame_word(page.word).map(|(_, kind)| kind);
        if *fate == Fate::Reclaim
            && !matches!(kind, None | Some(PageKind::File))
            && split_frame_word(cow::frame_memcg_word(page.phys)).is_none()
        {
            *fate = Fate::Gone;
        }
    }
}

/// `shrink_folio_list` for a page that its program gave up with `MADV_FREE`: it goes, unless
/// it was written to since, or somebody else has it who wants it. Then it is a page like any
/// other again.
fn discard(spaces: &mut Spaces, phys: PhysAddr) -> Fate {
    let shares = crate::ksm::is_merged(phys) || cow::count_beside_cache(phys) > 1;
    // Behind `PROT_NONE` it goes the way of those that several have.
    let owner = crate::rmap::sole_owner(phys).filter(|owner| {
        let has_leaf = |space: &AddressSpace| !space.lacks_leaf(owner.va, phys);
        !shares && spaces.get(owner.root).is_none_or(has_leaf)
    });
    let discarded = match owner {
        Some(owner) => spaces
            .get(owner.root)
            .and_then(|space| space.discard_lazyfree_page(owner.va, phys)),
        None => SharedSwapOut { spaces }.discard_page(phys),
    };
    match discarded {
        Some(true) => Fate::Gone,
        Some(false) => {
            take_back(phys);
            Fate::Activate
        }
        None if owner.is_some() => Fate::Keep,
        // Not everybody who has it was found. It stays given up.
        None => Fate::Activate,
    }
}

/// `folio_set_swapbacked`.
fn take_back(phys: PhysAddr) {
    lru::change_word(phys, |word| {
        let given_up = matches!(split_frame_word(word), Some((_, PageKind::Anon)));
        (given_up && word & LAZYFREE != 0).then_some(word & !LAZYFREE)
    });
}

/// `reclaim_pages`: free those of `pages` that may go, used lately or not, and put the others
/// back. The caller isolated them ([`lru::isolate_page`]) and may sleep; it holds no lock.
/// Returns how many went.
pub(crate) fn reclaim_pages(pages: &[Isolated]) -> usize {
    let _scope = crate::context::MemallocScope::reclaim();
    let allowed = Allowed {
        unmap: true,
        swap: crate::swap::has_free_slots(),
        used: true,
        by: 0,
        only_writeback: false,
    };
    let mut freed = 0;
    for part in pages.chunks(CLUSTER) {
        let mut taken = Cluster::new();
        for page in part {
            taken.push(*page);
        }
        let node = crate::frame::node_for_phys(part[0].phys.raw());
        freed += shrink_cluster(&taken, allowed, node).freed as usize;
    }
    freed
}

/// Test-only: [`reclaim_pages`] for those of `pages` that are on the lists.
#[doc(hidden)]
pub fn __test_reclaim(pages: &[PhysAddr]) -> usize {
    lru::drain_all();
    let taken: Vec<Isolated> = (pages.iter())
        .filter_map(|phys| lru::isolate_page(*phys))
        .collect();
    reclaim_pages(&taken)
}

// ── One pass ───────────────────────────────────────────────────────

/// What a pass came to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Reclaimed {
    /// Pages freed.
    pub freed: usize,
    /// It met pages of files that are dirty or being written.
    pub dirty: bool,
}

/// `struct scan_control`.
struct Pass<'a> {
    ctx: &'a ReclaimCtx,
    /// `target_mem_cgroup`, 0 for none.
    memcg: u32,
    swappiness: u64,
    allowed: Allowed,
    kswapd: bool,
    priority: u32,
    /// `nr_to_reclaim`, `nr_reclaimed`.
    goal: u64,
    freed: u64,
    dirty: bool,
    /// `nr_scanned` at this priority.
    scanned: u64,
    /// `nr`: what the pass over this node met, and of how many pages.
    met: Shrunk,
    taken: u64,
    /// It may sleep: the caller holds no lock, and nobody waits for it.
    may_wait: bool,
    /// When it last let others have the CPU (`CLOCK_MONOTONIC`, ns).
    since: u64,
    full_walk: bool,
    force_deactivate: bool,
    skipped_deactivate: bool,
    low_reclaim: bool,
    low_skipped: bool,
    /// `no_cache_trim_mode`, `cache_trim_mode_failed`.
    no_cache_trim: bool,
    cache_trim_failed: bool,
    // What `prepare` says of a node: for anonymous pages, and for those of files.
    may_deactivate: [bool; 2],
    cost: [u64; 2],
    cache_trim: bool,
    file_is_tiny: bool,
}

/// `inactive_is_low` for so many pages.
fn is_low(inactive: u64, active: u64) -> bool {
    let gb = (inactive + active) >> (30 - 12);
    let ratio = if gb != 0 { (10 * gb).isqrt() } else { 1 };
    inactive * ratio < active
}

/// `inactive_is_low` for cgroup `id` and those below it on `node`.
fn inactive_is_low(id: u32, node: usize, file: bool) -> bool {
    let pages = |active| lru::pages_within(id, node, Lru::evictable(file, active));
    is_low(pages(false), pages(true))
}

/// `calculate_pressure_balance`: the shares of anonymous pages and of those of files.
fn pressure_balance(swappiness: u64, cost: [u64; 2]) -> [u64; 2] {
    let total = cost[0] + cost[1];
    let [anon, file] = cost.map(|cost| total + cost);
    let total = anon + file;
    [
        swappiness * (total + 1) / (anon + 1),
        (MAX_SWAPPINESS - swappiness) * (total + 1) / (file + 1),
    ]
}

/// The four lists that reclaim takes from.
const EVICTABLE: [Lru; 4] = [
    Lru::InactiveAnon,
    Lru::ActiveAnon,
    Lru::InactiveFile,
    Lru::ActiveFile,
];

impl<'a> Pass<'a> {
    fn new(ctx: &'a ReclaimCtx, swappiness: u64) -> Self {
        let has = |flag| ctx.flags.contains(flag);
        Self {
            ctx,
            memcg: ctx.memcg as u32,
            swappiness,
            allowed: Allowed {
                unmap: !has(ReclaimFlags::NO_UNMAP),
                swap: !has(ReclaimFlags::NO_SWAP) && !has(ReclaimFlags::NO_UNMAP),
                used: false,
                by: ctx.memcg as u32,
                only_writeback: false,
            },
            kswapd: Reclaimer::of(ctx) == Some(Reclaimer::Kswapd),
            priority: DEF_PRIORITY,
            goal: ctx.target_pages as u64,
            freed: 0,
            dirty: false,
            scanned: 0,
            met: Shrunk::default(),
            taken: 0,
            may_wait: !has(ReclaimFlags::NO_UNMAP)
                && match Reclaimer::of(ctx) {
                    // For a cgroup it does what a task or a worker does on Linux.
                    Some(Reclaimer::Kswapd) => ctx.memcg == 0,
                    by => by.is_some(),
                },
            since: crate::slowpath::now(),
            full_walk: false,
            force_deactivate: false,
            skipped_deactivate: false,
            low_reclaim: false,
            low_skipped: false,
            no_cache_trim: false,
            cache_trim_failed: false,
            may_deactivate: [false; 2],
            cost: [0; 2],
            cache_trim: false,
            file_is_tiny: false,
        }
    }

    /// `can_age_anon_pages`: anonymous pages keep their order also while swap is full.
    fn can_age() -> bool {
        crate::swap::total_swap_pages() != 0 || crate::swap::has_free_slots()
    }

    /// `can_reclaim_anon_pages`.
    fn can_swap(&self, id: u32) -> bool {
        self.allowed.swap && crate::swap::has_free_slots() && crate::memcg::has_swap_room(id)
    }

    /// `prepare_scan_control`.
    fn prepare(&mut self, node: usize) {
        let target = lru::lruvec(self.memcg, node);
        let pages = |lru| lru::pages_within(self.memcg, node, lru);
        let counted = |what| lru::counted_within(self.memcg, node, what);
        let sizes = EVICTABLE.map(pages);
        let seen = [
            (
                counted(Counted::RotatedAnon),
                counted(Counted::RestoredAnon).wrapping_add(counted(Counted::Written)),
            ),
            (
                counted(Counted::RotatedFile),
                counted(Counted::RestoredFile),
            ),
        ];
        {
            let mut costs = target.cost.lock();
            for (cost, (rotated, io)) in costs.iter_mut().zip(seen) {
                let turned = rotated.wrapping_sub(cost.last_rotated);
                let read = io.wrapping_sub(cost.last_io);
                cost.count = cost
                    .count
                    .saturating_add(read.saturating_mul(CLUSTER as u64))
                    .saturating_add(turned);
                (cost.last_rotated, cost.last_io) = (rotated, io);
            }
            let most = sizes.iter().sum::<u64>() / 4;
            while costs[0].count.saturating_add(costs[1].count) > most {
                costs[0].count /= 2;
                costs[1].count /= 2;
            }
            self.cost = [costs[0].count, costs[1].count];
        }
        for (kind, may) in self.may_deactivate.iter_mut().enumerate() {
            let what = [Counted::ActivatedAnon, Counted::ActivatedFile][kind];
            let refaults = target.refaults[kind].load(Ordering::Relaxed);
            *may = self.force_deactivate
                || counted(what) != refaults
                || is_low(sizes[2 * kind], sizes[2 * kind + 1]);
        }
        let inactive_file = sizes[Lru::InactiveFile as usize];
        self.cache_trim =
            inactive_file >> self.priority != 0 && !self.may_deactivate[1] && !self.no_cache_trim;
        if self.memcg == 0 {
            let of_node = |lru: Lru| node_pages(Some(node), lru.item());
            let file = of_node(Lru::ActiveFile) + of_node(Lru::InactiveFile);
            let (free, high) = crate::reclaim::free_and_high_pages(node);
            self.file_is_tiny = file + free <= high
                && !self.may_deactivate[0]
                && of_node(Lru::InactiveAnon) >> self.priority != 0;
        }
    }

    /// `get_scan_count`: how many pages of each list of cgroup `id` on `node` to look at.
    fn scan_counts(&mut self, id: u32, node: usize) -> [u64; 4] {
        enum Balance {
            Equal,
            Shares([u64; 2]),
            Only { file: bool },
        }
        let own_cgroup = self.memcg != 0;
        let balance = if self.swappiness == SWAPPINESS_ANON_ONLY {
            if !self.can_swap(id) {
                return [0; 4];
            }
            Balance::Only { file: false }
        } else if !self.can_swap(id) || (own_cgroup && self.swappiness == 0) {
            Balance::Only { file: true }
        } else if self.priority == 0 && self.swappiness != 0 {
            Balance::Equal
        } else if self.file_is_tiny {
            Balance::Only { file: false }
        } else if self.cache_trim {
            Balance::Only { file: true }
        } else {
            Balance::Shares(pressure_balance(self.swappiness, self.cost))
        };
        let online = lru::is_online(id);
        let lists = lru::lruvec(id, node);
        EVICTABLE.map(|lru| {
            let size = lists.size_up_to(lru, self.ctx.zone);
            let mut scan = self.unprotected(id, size) >> self.priority;
            if scan == 0 && !online {
                scan = size.min(CLUSTER as u64);
            }
            match &balance {
                Balance::Equal => scan,
                Balance::Shares(shares) => {
                    let share = scan * shares[usize::from(lru.is_file())];
                    let all = (shares[0] + shares[1]).max(1);
                    if online {
                        share / all
                    } else {
                        share.div_ceil(all)
                    }
                }
                Balance::Only { file } if *file == lru.is_file() => scan,
                Balance::Only { .. } => 0,
            }
        })
    }

    /// `apply_proportional_protection`: what of `scan` pages of cgroup `id` its `memory.min`
    /// and `memory.low` leave to look at.
    fn unprotected(&mut self, id: u32, scan: u64) -> u64 {
        let Some(cgroup) = crate::memcg::protection(self.memcg, id) else {
            return scan;
        };
        if cgroup.min == 0 && cgroup.low == 0 {
            return scan;
        }
        let protection = if !self.low_reclaim && cgroup.low > cgroup.min {
            self.low_skipped = true;
            cgroup.low
        } else {
            cgroup.min
        };
        let size = cgroup.usage.max(protection);
        let spared = u128::from(scan) * u128::from(protection) / (u128::from(size) + 1);
        (scan - spared as u64).max(CLUSTER as u64)
    }

    /// `shrink_lruvec` for the lists of cgroup `id` on `node`.
    fn shrink_lists(&mut self, id: u32, node: usize) {
        let mut left = self.scan_counts(id, node);
        let targets = left;
        let by_share = self.memcg == 0 && !self.kswapd && self.priority == DEF_PRIORITY;
        let mut freed = 0;
        let [inactive_anon, active_anon, inactive_file, active_file] = [0, 1, 2, 3];
        while left[inactive_anon] != 0 || left[active_file] != 0 || left[inactive_file] != 0 {
            self.give_way();
            for (lru, left) in EVICTABLE.into_iter().zip(&mut left) {
                if *left != 0 {
                    let scan = (*left).min(CLUSTER as u64);
                    *left -= scan;
                    freed += self.shrink_list(id, node, lru, scan as usize);
                }
            }
            if freed < self.goal || by_share {
                continue;
            }
            // The goal is reached. Stop with the kind of which less is left, and look at as
            // much of the other as was looked at of that.
            let file = left[inactive_file] + left[active_file];
            let anon = left[inactive_anon] + left[active_anon];
            if file == 0 || anon == 0 {
                break;
            }
            let (stops, goes_on, rest) = if file > anon {
                (inactive_anon, inactive_file, anon)
            } else {
                (inactive_file, inactive_anon, file)
            };
            let target = targets[stops] + targets[stops + 1] + 1;
            let percent = rest * 100 / target;
            left[stops] = 0;
            left[stops + 1] = 0;
            for list in [goes_on, goes_on + 1] {
                let scanned = targets[list] - left[list];
                let wanted = targets[list] * (100 - percent) / 100;
                left[list] = wanted.saturating_sub(scanned);
            }
        }
        self.freed += freed;
        if Self::can_age() && inactive_is_low(id, node, false) {
            self.shrink_active(id, node, Lru::ActiveAnon, CLUSTER);
        }
    }

    /// `cond_resched`: once in a tick a pass that may wait lets others have the CPU, however
    /// much it was asked for.
    fn give_way(&mut self) {
        const TICK_NS: u64 = 4_000_000;
        if self.may_wait && crate::slowpath::now().saturating_sub(self.since) >= TICK_NS {
            crate::address_space::swap_pause(0);
            self.since = crate::slowpath::now();
        }
    }

    /// `shrink_list`: look at `scan` pages of list `lru`. Returns how many went.
    fn shrink_list(&mut self, id: u32, node: usize, lru: Lru, scan: usize) -> u64 {
        if !lru.is_active() {
            return self.shrink_inactive(id, node, lru, scan);
        }
        if self.may_deactivate[usize::from(lru.is_file())] {
            self.shrink_active(id, node, lru, scan);
        } else {
            self.skipped_deactivate = true;
        }
        0
    }

    /// What a look at `wanted` pages of a list may take.
    fn scan(&self, wanted: usize) -> lru::Scan {
        lru::Scan {
            zone: self.ctx.zone,
            target: self.memcg,
            wanted,
        }
    }

    /// `too_many_isolated`: whether others have more pages of the kind off the lists than are
    /// left there.
    fn too_many_isolated(&self, node: usize, file: bool) -> bool {
        if self.kswapd {
            return false;
        }
        let pages = |item| node_pages(Some(node), item);
        let mut inactive = pages(Lru::evictable(file, false).item());
        if !self.ctx.flags.contains(ReclaimFlags::NO_FS) {
            inactive >>= 3;
        }
        let too_many = pages(isolated(file)) > inactive;
        if !too_many {
            throttle::end(node, Reason::Isolated);
        }
        too_many
    }

    /// `shrink_inactive_list`.
    #[inline(never)]
    fn shrink_inactive(&mut self, id: u32, node: usize, lru: Lru, scan: usize) -> u64 {
        let file = lru.is_file();
        let mut stalled = false;
        while self.too_many_isolated(node, file) {
            if stalled || !self.may_wait {
                return 0;
            }
            stalled = true;
            throttle::wait(node, Reason::Isolated);
            if crate::slowpath::reclaimer_is_dying() {
                // Its own memory comes back once it goes on.
                return CLUSTER as u64;
            }
        }
        lru::drain();
        let mut taken = Cluster::new();
        let scanned = lru::isolate((id, node), lru, self.scan(scan), &mut taken);
        let count = taken.count();
        let by = Reclaimer::of(self.ctx).map(Reclaimer::events);
        if let Some((scan, _)) = by {
            lru::count_state(id, node, scan, scanned);
        }
        let [scan_kind, steal_kind, rotate_kind] = if file {
            [
                VmEvent::PgscanFile,
                VmEvent::PgstealFile,
                VmEvent::PgrotateFile,
            ]
        } else {
            [
                VmEvent::PgscanAnon,
                VmEvent::PgstealAnon,
                VmEvent::PgrotateAnon,
            ]
        };
        lru::count_state(id, node, scan_kind, scanned);
        if count == 0 {
            return 0;
        }
        mod_node(node, isolated(file), count as i64);
        let allowed = Allowed {
            only_writeback: self.kswapd && throttle::is_only_writeback(node),
            ..self.allowed
        };
        let shrunk = shrink_cluster(&taken, allowed, node);
        mod_node(node, isolated(file), -(count as i64));
        if let Some((_, steal)) = by {
            lru::count_state(id, node, steal, shrunk.freed);
        }
        lru::count_state(id, node, steal_kind, shrunk.freed);
        lru::count_state(id, node, rotate_kind, scanned.saturating_sub(shrunk.freed));
        // `handle_reclaim_writeback`
        self.dirty |= shrunk.dirty != 0;
        if shrunk.unqueued == count {
            // The flushers do not keep up.
            crate::reclaim::wake_flushers();
        }
        self.met.add(shrunk);
        self.taken += count;
        self.scanned += count;
        shrunk.freed
    }

    /// `shrink_active_list`.
    #[inline(never)]
    fn shrink_active(&mut self, id: u32, node: usize, lru: Lru, scan: usize) {
        let file = lru.is_file();
        lru::drain();
        let mut taken = Cluster::new();
        let scanned = lru::isolate((id, node), lru, self.scan(scan), &mut taken);
        lru::count_state(id, node, VmEvent::Pgrefill, scanned);
        let count = taken.count();
        if count == 0 {
            return;
        }
        mod_node(node, isolated(file), count as i64);
        // `None`: this pass may not touch it, and it stays as it is (`may_unmap` in
        // `isolate_lru_folios`).
        let mut stays = [Some(false); CLUSTER];
        let mut spaces = Spaces::of_pass_for(self.memcg);
        for (page, stays) in taken.pages().iter().zip(&mut stays) {
            if !self.allowed.unmap {
                *stays = (!is_mapped(page)).then_some(false);
                continue;
            }
            // Each look starts the page anew. What programs run of a file stays for one more
            // trip if it was used.
            let found = references(&mut spaces, page).unwrap_or_default();
            *stays = Some(found.used != 0 && found.exec && file && page.word & LAZYFREE == 0);
        }
        drop(spaces);
        let of = |wanted: Option<bool>| {
            (taken.pages().iter().zip(&stays))
                .filter(move |(_, stays)| **stays == wanted)
                .map(|(page, _)| page)
        };
        lru::put_back(of(None), 0, ACTIVE, |_| false);
        let rotated = lru::put_back(of(Some(true)), 0, ACTIVE, |_| false).0;
        let deactivated = lru::put_back(of(Some(false)), ACTIVE, WORKINGSET, |_| false).0;
        count_event(VmEvent::Pgdeactivate, deactivated);
        crate::memcg::count_event(id, node, VmEvent::Pgdeactivate, deactivated);
        mod_node(node, isolated(file), -(count as i64));
        let rotate_kind = if file {
            VmEvent::PgrotateFile
        } else {
            VmEvent::PgrotateAnon
        };
        lru::count_state(id, node, rotate_kind, rotated);
    }

    /// `shrink_node_memcgs`.
    fn shrink_memcgs(&mut self, node: usize) {
        if self.kswapd || self.full_walk {
            self.shrink_memcg(self.memcg, node);
            for id in lru::Walk::below(self.memcg) {
                self.shrink_memcg(id, node);
            }
            return;
        }
        for id in lru::Turns::new(self.memcg, node) {
            self.shrink_memcg(id, node);
            if self.freed >= self.goal {
                break;
            }
        }
    }

    /// The part of `shrink_node_memcgs` for one cgroup.
    fn shrink_memcg(&mut self, id: u32, node: usize) {
        if id != 0 && core::ptr::eq(lru::lruvec(id, node), lru::lruvec(0, node)) {
            return;
        }
        if let Some(cgroup) = crate::memcg::protection(self.memcg, id) {
            if cgroup.usage <= cgroup.min && cgroup.min != 0 {
                return;
            }
            if cgroup.usage <= cgroup.low && cgroup.low != 0 {
                if !self.low_reclaim {
                    self.low_skipped = true;
                    return;
                }
                crate::memcg::note_low(id);
            }
        }
        self.shrink_lists(id, node);
        self.freed += self.shrink_slab(id, node);
    }

    /// `shrink_node`.
    fn shrink_node(&mut self, node: usize) {
        let before = self.freed;
        self.met = Shrunk::default();
        self.taken = 0;
        self.prepare(node);
        self.shrink_memcgs(node);
        self.throttle(node);
        if self.freed == before && self.cache_trim {
            self.cache_trim_failed = true;
        }
    }

    /// The part of `shrink_node` that waits for disks. kswapd does if the pages that it waits
    /// for come by a second time, and others if all dirty pages that it met, or they did
    /// themselves in their cgroup, are being written.
    fn throttle(&self, node: usize) {
        let Shrunk {
            dirty,
            writeback,
            congested,
            immediate,
            ..
        } = self.met;
        let of_cgroup = &lru::lruvec(self.memcg, node).congested;
        let balances = self.kswapd && self.memcg == 0;
        if balances {
            if writeback != 0 && writeback == self.taken {
                throttle::set_only_writeback(node);
            }
            if immediate != 0 && self.may_wait {
                throttle::wait(node, Reason::Writeback);
            }
        }
        if dirty != 0 && dirty == congested {
            if balances {
                throttle::set_congested(node);
            } else if self.memcg != 0 {
                of_cgroup.store(true, Ordering::Relaxed);
            }
        }
        let is_congested = if self.memcg == 0 {
            throttle::is_congested(node)
        } else {
            of_cgroup.load(Ordering::Relaxed)
        };
        if !self.kswapd && self.may_wait && is_congested {
            throttle::wait(node, Reason::Congested);
        }
    }

    /// `consider_reclaim_throttle`, after a round over the nodes that began with `node`.
    fn consider_throttle(&self, node: usize) {
        if self.freed > self.scanned >> 3 {
            throttle::end(node, Reason::NoProgress);
        } else if !self.kswapd
            && self.memcg == 0
            && self.may_wait
            && self.priority == 1
            && self.freed == 0
        {
            throttle::wait(node, Reason::NoProgress);
        }
    }

    /// `shrink_slab`: the objects that cgroup `id` is charged for feel the pressure of the pass
    /// as its lists do, and with the root those of nobody. Returns the pages that went.
    ///
    /// Only for the whole machine they count as taken back (`flush_reclaim_state`): a page of
    /// objects can hold those of several cgroups, and is free when all of them went. What a
    /// cache lets go of when no lookup can see it any more is not told at all.
    fn shrink_slab(&self, id: u32, node: usize) -> u64 {
        crate::memcg::shrink_slab(self.ctx, id, node, self.priority);
        if id == 0 {
            crate::reclaim::shrink_slab(self.ctx, node, self.priority)
        } else {
            0
        }
    }

    /// `snapshot_refaults`.
    fn snapshot_refaults(&self, node: usize) {
        let target = lru::lruvec(self.memcg, node);
        for (refaults, what) in target
            .refaults
            .iter()
            .zip([Counted::ActivatedAnon, Counted::ActivatedFile])
        {
            let now = lru::counted_within(self.memcg, node, what);
            refaults.store(now, Ordering::Relaxed);
        }
    }

    /// The loop of `do_try_to_free_pages` over the priorities, down to `last`.
    fn run(&mut self, nodes: u64, last: u32) {
        self.priority = DEF_PRIORITY;
        let each = || (0..MAX_NUMA_NODES).filter(move |node| (nodes >> node) & 1 != 0);
        loop {
            self.scanned = 0;
            for node in each() {
                self.shrink_node(node);
                if self.freed >= self.goal {
                    break;
                }
            }
            if let Some(first) = each().next() {
                self.consider_throttle(first);
            }
            if self.freed >= self.goal || self.priority == last {
                break;
            }
            self.priority -= 1;
        }
        for node in each() {
            self.snapshot_refaults(node);
            if self.memcg != 0 {
                let of_cgroup = &lru::lruvec(self.memcg, node).congested;
                of_cgroup.store(false, Ordering::Relaxed);
            } else if self.kswapd {
                throttle::settle(node);
            }
            if self.freed != 0 {
                crate::reclaim::try_clear_hopeless(node, self.ctx.zone);
            }
        }
    }
}

const fn isolated(file: bool) -> NodeItem {
    if file {
        NodeItem::IsolatedFile
    } else {
        NodeItem::IsolatedAnon
    }
}

/// Free up to about the target of `ctx` of what it covers, by `swappiness`: pages on the lists,
/// and objects in the caches of the kernel. This is `do_try_to_free_pages`, or `balance_pgdat`
/// for a pass of kswapd. It can be some more, since pages go in clusters, and each cache gives
/// what the pass asks of it.
///
/// With [`ReclaimFlags::NO_UNMAP`] only pages go that nobody has mapped, and the pass neither
/// allocates (but for names of a cgroup, [`crate::memcg::shrink_slab`]), waits nor writes, so
/// the caller may hold locks that sleep. Without it the caller holds no lock.
pub(crate) fn shrink(ctx: &ReclaimCtx, swappiness: u64) -> Reclaimed {
    if ctx.target_pages == 0 {
        return Reclaimed::default();
    }
    // What this allocates does not reclaim.
    let _scope = crate::context::MemallocScope::reclaim();
    let nodes = match ctx.node {
        Some(node) => 1u64 << node.min(MAX_NUMA_NODES - 1),
        None => crate::frame::online_node_mask() | 1,
    };
    let mut pass = Pass::new(ctx, swappiness);
    if ctx.flags.contains(ReclaimFlags::LAST_TRY) {
        // What other CPUs have in their batches counts too, and nothing is spared.
        lru::drain_all();
        pass.full_walk = true;
    }
    // `balance_pgdat`. What kswapd does for a cgroup at its limit, or as the last look before
    // a process is killed, goes on as for a task that needs the memory.
    let balances = pass.kswapd && pass.memcg == 0 && !ctx.flags.contains(ReclaimFlags::LAST_TRY);
    loop {
        pass.run(nodes, u32::from(balances));
        if pass.freed != 0 {
            break;
        }
        if balances {
            if pass.cache_trim_failed && !pass.no_cache_trim {
                pass.no_cache_trim = true;
                continue;
            }
            // Active pages and what `memory.low` keeps are for those who need memory to take.
            break;
        }
        if !pass.full_walk && !pass.kswapd {
            pass.full_walk = true;
        } else if pass.skipped_deactivate {
            pass.force_deactivate = true;
            pass.skipped_deactivate = false;
        } else if pass.low_skipped {
            pass.force_deactivate = false;
            pass.low_reclaim = true;
            pass.low_skipped = false;
        } else {
            break;
        }
    }
    Reclaimed {
        freed: pass.freed as usize,
        dirty: pass.dirty,
    }
}

/// The pages on the lists that a pass of `ctx` could take: `zone_reclaimable_pages`, and for
/// a cgroup what is on its lists. Those of anonymous memory count only while there is room in
/// swap.
pub fn reclaimable_pages(ctx: &ReclaimCtx) -> usize {
    let swaps = !ctx.flags.contains(ReclaimFlags::NO_SWAP) && crate::swap::has_free_slots();
    let nodes = match ctx.node {
        Some(node) => 1u64 << node.min(MAX_NUMA_NODES - 1),
        None => crate::frame::online_node_mask() | 1,
    };
    let pages = |lru: Lru| -> u64 {
        (0..MAX_NUMA_NODES)
            .filter(|node| (nodes >> node) & 1 != 0)
            .map(|node| lru::pages_within_up_to(ctx.memcg as u32, node, lru, ctx.zone))
            .sum()
    };
    EVICTABLE
        .into_iter()
        .filter(|lru| swaps || lru.is_file())
        .map(pages)
        .sum::<u64>() as usize
}

#[cfg(feature = "kernel-test")]
#[path = "vmscan_tests.rs"]
mod tests;
