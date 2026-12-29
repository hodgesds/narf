// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.4): mm/swap_state.c (`swap_cache_get_folio`,
// `__swap_cache_alloc_folio`, `__swapin_nr_pages`, `swap_vma_ra_win`,
// `swap_cluster_readahead`), mm/swapfile.c (`folio_free_swap`, `__try_to_reclaim_swap`,
// `try_to_unuse`), mm/vmscan.c (`__remove_mapping`).

//! The swap cache: the pages in memory that have a slot in a swap area, by their slot.
//!
//! A page comes in when it is read from its slot. Everybody whose swap entry names the slot
//! finds the page here, so it is read once, and all of them share it like any page after a
//! fork. It stays for as long as its slot is in use, and the slot stays in use for as long
//! as the page is here, also when no swap entry names it any more: then the page goes back
//! to swap without being written.
//!
//! The rule that makes this safe: **a page in the cache is as it is in its slot, if anybody
//! has an entry for that.** So nobody may write to it. Its reference to the frame ([`cow`])
//! makes it a shared page for every mapping, which maps it read-only, and a write first takes
//! it out of the cache ([`reuse`]) or copies it. A page can therefore leave the cache at any
//! time, and whoever has an entry for the slot reads it again.
//!
//! A page that one mapping alone needs may be writable there at once ([`may_write`]). No
//! entry names its slot then, and none will before it is known whether the page was written
//! to ([`is_writable`]): the slot is of use again only if it was not.
//!
//! What the cache has for a slot is a word in the table of the area
//! ([`crate::swap`]), under the same lock as the count of the entries that name the slot,
//! so the two are always seen together (Linux keeps both in the swap table of a cluster).
//! A page that is being read is in the cache already. Who meets it there waits until it is
//! done, with no lock held ([`read_in`]).
//!
//! The cache does not know who maps a page or what it is for. Page tables, reverse map and
//! memory of a file are its callers' affair.

#![cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ops::Range;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use narf_lib::tcb_arena::TcbVec;

use crate::address_space::{swap_pause, SWAP_PAUSES_WITHOUT_TASK};
use crate::frame::{cow, node_for_phys, PhysFrame, PAGE_SIZE};
use crate::memcg::FileUse;
use crate::reclaim::{ReclaimCtx, ReclaimFlags};
use crate::region_backing::AnonPlace;
use crate::swap::{
    release_slots, SwapAreas, SwapBackend, SwapError, SwapPte, SwapSlot, MAX_SWAP_AREAS, POISONED,
    SWAP,
};
use crate::vmstat::{
    count_event, mod_node_of, NodeItem, ReclaimTally, VmEvent, SWAPCACHE, SWAPCACHE_ONLY,
    SWAPCACHE_WRITABLE,
};
use crate::PhysAddr;

#[cfg(feature = "kernel-test")]
#[path = "swap_cache_tests.rs"]
mod tests;

// ── The word of a slot ─────────────────────────────────────────────
//
// The address of the page, and in the bits below it what is going on with it. 0 is no page.

/// The page is being read (`folio_lock` until it is up to date).
const READING: u64 = 1;
/// It could not be read (not `folio_test_uptodate`).
const FAILED: u64 = 1 << 1;
/// Reclaim has not come by since it was read.
const FRESH: u64 = 1 << 2;
/// There is no page here, but what the slot is to hold is being written to it: it must not
/// be read yet.
pub(crate) const BUSY: u64 = 1 << 3;
const STATE: u64 = PAGE_SIZE - 1;

fn page_in(word: u64) -> Option<PhysAddr> {
    let phys = word & !STATE;
    (phys != 0).then(|| PhysAddr::new(phys))
}

/// Whether the word of a slot says that the cache has its page.
pub(crate) fn has_page(word: u64) -> bool {
    page_in(word).is_some()
}

/// The word of a slot whose page is now at `phys`, with `reading` or 0.
pub(crate) fn moved(word: u64, phys: PhysAddr, reading: u64) -> u64 {
    phys.raw() | (word & STATE & !READING) | reading
}

// ── From a page to its slot ────────────────────────────────────────

/// Pages of memory in one [`Leaf`], and leaves in one [`Branch`]. Each of them takes a page.
const LEAF_PAGES: usize = 512;
const BRANCH_LEAVES: usize = 128;

/// The [`SwapPte::encode`] of the slot of each page, 0 for one that is not in the cache.
type Leaf = TcbVec<u64>;
/// An empty leaf is one that was never needed.
type Branch = TcbVec<Leaf>;

/// The slot of each page of the cache (`folio->swap`), by the address of the page. It grows
/// by a page at a time, for the memory that swap has been read into, and does not shrink:
/// at most 8 bytes for each page of memory.
#[derive(Debug)]
pub(crate) struct FrameIndex {
    branches: TcbVec<Branch>,
}

/// What a [`FrameIndex`] lacks for a page, and then, what it is to have.
enum Part {
    /// So many branches, all empty. Those that are there move over.
    Branches(TcbVec<Branch>),
    Branch(Branch),
    Leaf(Leaf),
}

/// The kinds of [`Part`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Lack {
    Branches(usize),
    Branch,
    Leaf,
}

impl Part {
    /// `None` if there is no memory for it.
    fn new(lack: Lack) -> Option<Self> {
        fn table<T>(len: usize, empty: fn() -> T) -> Option<TcbVec<T>> {
            let mut rows = TcbVec::new();
            rows.try_reserve(len).ok()?;
            rows.resize_with(len, empty);
            Some(rows)
        }
        match lack {
            Lack::Branches(len) => table(len, TcbVec::new).map(Self::Branches),
            Lack::Branch => table(BRANCH_LEAVES, TcbVec::new).map(Self::Branch),
            Lack::Leaf => table(LEAF_PAGES, || 0).map(Self::Leaf),
        }
    }
}

impl FrameIndex {
    pub(crate) const fn new() -> Self {
        Self {
            branches: TcbVec::new(),
        }
    }

    /// Where the page at `phys` stands: which branch, which leaf of it, and where in that.
    fn place(phys: PhysAddr) -> (usize, usize, usize) {
        let page = (phys.raw() / PAGE_SIZE) as usize;
        let leaf = page / LEAF_PAGES;
        (
            leaf / BRANCH_LEAVES,
            leaf % BRANCH_LEAVES,
            page % LEAF_PAGES,
        )
    }

    fn row_mut(&mut self, phys: PhysAddr) -> Option<&mut u64> {
        let (branch, leaf, row) = Self::place(phys);
        (self.branches.get_mut(branch)?.get_mut(leaf)?).get_mut(row)
    }

    fn get(&self, phys: PhysAddr) -> Option<SwapPte> {
        let (branch, leaf, row) = Self::place(phys);
        SwapPte::decode(*self.branches.get(branch)?.get(leaf)?.get(row)?)
    }

    /// `false` if there is no place for the page ([`make_room`]).
    fn insert(&mut self, phys: PhysAddr, entry: SwapPte) -> bool {
        let row = self.row_mut(phys);
        row.map(|row| *row = entry.encode()).is_some()
    }

    fn remove(&mut self, phys: PhysAddr) {
        if let Some(row) = self.row_mut(phys) {
            *row = 0;
        }
    }

    /// What is to be added first to have a place for the page at `phys`.
    fn lacks(&self, phys: PhysAddr) -> Option<Lack> {
        let (branch, leaf, _) = Self::place(phys);
        match self.branches.get(branch) {
            None => Some(Lack::Branches(branch + 1)),
            Some(leaves) if leaves.is_empty() => Some(Lack::Branch),
            Some(leaves) if leaves[leaf].is_empty() => Some(Lack::Leaf),
            Some(_) => None,
        }
    }

    /// Take `part`, if it is still what lacks for the page at `phys`. What is left over is
    /// to be freed after the lock.
    fn add(&mut self, phys: PhysAddr, part: Part) -> Option<Part> {
        let (branch, leaf, _) = Self::place(phys);
        match (self.lacks(phys), part) {
            (Some(Lack::Branches(_)), Part::Branches(mut more)) => {
                for (new, old) in more.iter_mut().zip(self.branches.iter_mut()) {
                    core::mem::swap(new, old);
                }
                core::mem::swap(&mut self.branches, &mut more);
                Some(Part::Branches(more))
            }
            (Some(Lack::Branch), Part::Branch(leaves)) => {
                self.branches[branch] = leaves;
                None
            }
            (Some(Lack::Leaf), Part::Leaf(rows)) => {
                self.branches[branch][leaf] = rows;
                None
            }
            (_, part) => Some(part),
        }
    }
}

/// Have a place for the page at `phys` in the index. What that takes is allocated and freed
/// without the lock. `false` if there is no memory for it.
fn make_room(phys: PhysAddr) -> bool {
    loop {
        let Some(lack) = SWAP.lock().frames.lacks(phys) else {
            return true;
        };
        let Some(part) = Part::new(lack) else {
            return false;
        };
        let rest = SWAP.lock().frames.add(phys, part);
        drop(rest);
    }
}

// ── Coming and going ───────────────────────────────────────────────

/// `total_swapcache_pages`. Lets the paths that free or copy a page pass by when there is
/// none.
static CACHED: AtomicUsize = AtomicUsize::new(0);

/// Whether the page at `phys` is in the cache (`folio_test_swapcache`). A hint, unless the
/// caller has a reference and knows that nobody else takes the page out.
#[inline]
pub(crate) fn is_cached(phys: PhysAddr) -> bool {
    CACHED.load(Ordering::Relaxed) != 0 && cow::frame_memcg_word(phys) & SWAPCACHE != 0
}

/// `pages` pages more on `node`'s and the cgroup's account, or fewer.
fn count(phys: PhysAddr, item: NodeItem, file_use: FileUse, pages: i64) {
    mod_node_of(phys, item, pages);
    crate::memcg::count_file_use(phys, file_use, pages);
}

fn count_only(phys: PhysAddr, pages: i64) {
    count(phys, NodeItem::SwapCacheOnly, FileUse::SwapCacheOnly, pages);
}

/// A page that a mapping, or a file, has from now on beside the cache.
pub(crate) fn mapped(phys: PhysAddr) {
    let clear = |word: u32| (word & SWAPCACHE_ONLY != 0).then_some(word & !SWAPCACHE_ONLY);
    if cow::change_frame_word(phys, clear).is_some() {
        count_only(phys, -1);
    }
}

/// Nobody but the cache has the page any more.
fn unmapped(phys: PhysAddr) {
    let set = |word: u32| {
        (word & (SWAPCACHE | SWAPCACHE_ONLY) == SWAPCACHE).then_some(word | SWAPCACHE_ONLY)
    };
    if cow::change_frame_word(phys, set).is_some() {
        count_only(phys, 1);
    }
}

/// The page at `phys` is in the cache from now on.
fn mark(phys: PhysAddr) {
    cow::change_frame_word(phys, |word| (word != 0).then_some(word | SWAPCACHE));
    count(phys, NodeItem::SwapCached, FileUse::SwapCached, 1);
}

/// It is no longer.
fn unmark(phys: PhysAddr) {
    let clear = |word: u32| {
        (word & SWAPCACHE != 0).then_some(word & !(SWAPCACHE | SWAPCACHE_ONLY | SWAPCACHE_WRITABLE))
    };
    if let Some((before, _)) = cow::change_frame_word(phys, clear) {
        if before & SWAPCACHE_ONLY != 0 {
            count_only(phys, -1);
        }
    }
    count(phys, NodeItem::SwapCached, FileUse::SwapCached, -1);
}

/// Put the page at `phys`, which is to be read, into the slot of `entry`
/// (`__swap_cache_do_add_folio`). `false` if the slot is free by now, or somebody was
/// quicker.
fn insert(swap: &mut SwapAreas, entry: SwapPte, phys: PhysAddr) -> bool {
    if swap.frames.lacks(phys).is_some() {
        return false;
    }
    let Some(area) = swap.area_mut(entry.swap_type) else {
        return false;
    };
    if area.slots.refs(entry.offset) == 0 {
        return false;
    }
    match area.slots.page_mut(entry.offset) {
        Some(word) if *word == 0 => *word = phys.raw() | READING | FRESH,
        _ => return false,
    }
    area.slots.count_cached(entry.offset, true);
    swap.frames.insert(phys, entry);
    cow::inc_ref(phys);
    CACHED.fetch_add(1, Ordering::Relaxed);
    mark(phys);
    unmapped(phys);
    true
}

/// Take the page of `entry` out (`__swap_cache_do_del_folio`). The caller has the reference
/// to it that the cache had.
pub(crate) fn take_out(swap: &mut SwapAreas, entry: SwapPte) -> Option<PhysAddr> {
    let slots = &mut swap.area_mut(entry.swap_type)?.slots;
    let word = slots.page_mut(entry.offset)?;
    let phys = page_in(*word)?;
    debug_assert_eq!(*word & READING, 0, "a page that is being read leaves");
    *word = 0;
    slots.count_cached(entry.offset, false);
    slots.forget_home(entry.offset);
    swap.frames.remove(phys);
    CACHED.fetch_sub(1, Ordering::Relaxed);
    crate::active::take_read_ahead(phys);
    unmark(phys);
    Some(phys)
}

/// A page on its way out of the cache, and its slot, if no swap entry names that.
#[must_use = "the page and its slot have to be let go of"]
struct Leaving {
    phys: PhysAddr,
    slot: Option<(SwapPte, Arc<dyn SwapBackend>)>,
}

/// `swap_cache_del_folio`: take the page of `entry` out, and the slot with it if only the
/// cache had that.
fn leave(swap: &mut SwapAreas, entry: SwapPte) -> Option<Leaving> {
    let phys = take_out(swap, entry)?;
    let slot = swap.area_mut(entry.swap_type).and_then(|area| {
        (area.slots.retire_cached(entry.offset)).then(|| (entry, area.backend.clone()))
    });
    Some(Leaving { phys, slot })
}

impl Leaving {
    /// Free the slot, and drop the reference that the cache had to the page. No lock of the
    /// cache is held.
    fn finish(self) {
        if let Some((entry, backend)) = self.slot {
            let slot = [SwapSlot(entry.offset)];
            backend.discard_batch(&slot);
            release_slots(entry.swap_type, &slot);
        }
        crate::frame::free_frame(PhysFrame::new(self.phys));
    }
}

/// The word and the count of entries of a slot, if there is such a slot.
fn slot_state(swap: &mut SwapAreas, entry: SwapPte) -> Option<(u64, u32)> {
    let slots = &mut swap.area_mut(entry.swap_type)?.slots;
    let word = *slots.page_mut(entry.offset)?;
    Some((word, slots.refs(entry.offset)))
}

/// The slot of the page at `phys` and what [`slot_state`] says of it, unless the page is
/// being read.
fn state_of(swap: &mut SwapAreas, phys: PhysAddr) -> Option<(SwapPte, u32)> {
    let entry = swap.frames.get(phys)?;
    let (word, refs) = slot_state(swap, entry)?;
    (word & READING == 0).then_some((entry, refs))
}

/// A page that somebody holds: it does not go away, though it can leave the cache.
#[derive(Debug)]
pub(crate) struct CachedPage {
    phys: PhysAddr,
    entry: SwapPte,
}

impl CachedPage {
    pub(crate) fn phys(&self) -> PhysAddr {
        self.phys
    }

    /// Whether the page, which KSM did not merge, belongs to the mapping that has it at
    /// `place` too (`folio_anon_rmap_compatible`). If nobody had it mapped since it was
    /// read, it belongs there from now on.
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    pub(crate) fn belongs_to(&self, place: AnonPlace) -> bool {
        let mut swap = SWAP.lock();
        let is_here = swap.frames.get(self.phys) == Some(self.entry);
        let Some(area) = swap.area_mut(self.entry.swap_type) else {
            return true;
        };
        if is_here {
            return area.slots.is_at_home(self.entry.offset, place);
        }
        // It left the cache meanwhile, and its home is not known any more. It can be the
        // caller's if nobody else has it. Not everybody who does is in the reverse map.
        let merged = area.slots.is_merged(self.entry.offset);
        drop(swap);
        !merged || cow::count(self.phys) <= 1
    }

    /// Hand the reference over to a mapping, or to whoever keeps the page.
    pub(crate) fn into_mapping(self) -> PhysAddr {
        let phys = self.phys;
        core::mem::forget(self);
        mapped(phys);
        phys
    }
}

impl Drop for CachedPage {
    fn drop(&mut self) {
        crate::frame::free_frame(PhysFrame::new(self.phys));
    }
}

/// A reference to the page at `phys` was dropped, and it may be that only the cache has one
/// now. If no swap entry names the slot either, nobody will ever ask for the page, so it
/// goes, and the slot with it (`free_swap_cache`). Else it stays until memory is short.
///
/// For any context in which a frame can be freed.
#[inline]
pub(crate) fn reference_dropped(phys: PhysAddr) {
    if is_cached(phys) {
        left_alone(phys);
    }
}

/// Whether the cache has any page, so that [`reference_dropped`] is worth a call for each
/// page of a batch.
#[inline]
pub(crate) fn has_pages() -> bool {
    CACHED.load(Ordering::Relaxed) != 0
}

#[cold]
#[inline(never)]
fn left_alone(phys: PhysAddr) {
    let leaving = {
        let mut swap = SWAP.lock();
        match state_of(&mut swap, phys) {
            Some((entry, 0)) if cow::count(phys) <= 1 => leave(&mut swap, entry),
            Some(_) if cow::count(phys) <= 1 => {
                unmapped(phys);
                None
            }
            _ => None,
        }
    };
    if let Some(leaving) = leaving {
        leaving.finish();
    }
}

// ── Reading ────────────────────────────────────────────────────────

/// What there is for an entry.
enum Look {
    Page(CachedPage),
    /// Nothing. The page was charged to this cgroup, and left this behind.
    Absent {
        memcg: u32,
        shadow: u32,
    },
    /// The slot is being written.
    Busy,
    /// Nothing names the slot any more.
    Gone,
}

fn look(swap: &mut SwapAreas, entry: SwapPte) -> Look {
    let Some((word, refs)) = slot_state(swap, entry) else {
        return Look::Gone;
    };
    if refs == 0 {
        return Look::Gone;
    }
    if let Some(phys) = page_in(word) {
        cow::inc_ref(phys);
        return Look::Page(CachedPage { phys, entry });
    }
    if word & BUSY != 0 {
        return Look::Busy;
    }
    let (memcg, shadow) = swap.left_behind(entry);
    Look::Absent { memcg, shadow }
}

/// The page of `entry`, or a new one that the caller has to read, which is what the second
/// value says (`__swap_cache_alloc_folio`). A new page is charged to the cgroup that
/// swapped it out. `ahead` is 0 for the page that is needed; one that is only read beside
/// it is not worth to reclaim for.
fn get_or_add(entry: SwapPte, ahead: usize) -> Result<(CachedPage, bool), SwapError> {
    if entry == POISONED {
        return Err(SwapError::Io);
    }
    loop {
        let seen = look(&mut SWAP.lock(), entry);
        let (memcg, shadow) = match seen {
            Look::Page(page) => return Ok((page, false)),
            Look::Gone => return Err(SwapError::SlotNotFound),
            Look::Busy => return Err(SwapError::Busy),
            Look::Absent { memcg, shadow } => (memcg, shadow),
        };
        let frame = crate::frame::alloc_swapped_in(memcg, ahead).map_err(|error| match error {
            crate::FrameAllocError::ReservePressure(ticket) => SwapError::ReclaimPressure(ticket),
            _ => SwapError::MapFailed,
        })?;
        let phys = frame.start_address();
        if !make_room(phys) {
            let node = node_for_phys(phys.raw());
            crate::frame::free_frame(frame);
            // The kernel itself has no page left. The needed page waits for reclaim, as when
            // there is none for it.
            let ask = || crate::reclaim::request_reclaim_ticket(node, 1, true);
            let ticket = (ahead == 0).then(ask).flatten();
            return Err(ticket.map_or(SwapError::MapFailed, SwapError::ReclaimPressure));
        }
        let added = insert(&mut SWAP.lock(), entry, phys);
        if added {
            crate::workingset::refault(phys, 1, shadow, false);
            return Ok((CachedPage { phys, entry }, true));
        }
        crate::frame::free_frame(frame);
    }
}

/// The page of `entry` was read, or could not be.
fn finish_read(entry: SwapPte, phys: PhysAddr, ok: bool) {
    let mut swap = SWAP.lock();
    let slots = swap.area_mut(entry.swap_type).map(|area| &mut area.slots);
    if let Some(word) = slots.and_then(|slots| slots.page_mut(entry.offset)) {
        if page_in(*word) == Some(phys) {
            *word &= !READING;
            if !ok {
                *word |= FAILED;
            }
        }
    }
}

/// Read pages in neighbouring slots of one area with one request (`swap_read_folio`,
/// `swap_read_submit`).
fn read_run(run: &[(SwapPte, PhysAddr)]) {
    let backend = {
        let mut swap = SWAP.lock();
        swap.area_mut(run[0].0.swap_type).map(|area| {
            area.pages_in += run.len() as u64;
            area.backend.clone()
        })
    };
    let slots: Vec<SwapSlot> = run
        .iter()
        .map(|(entry, _)| SwapSlot(entry.offset))
        .collect();
    let pages: Vec<PhysAddr> = run.iter().map(|(_, phys)| *phys).collect();
    let read = |range: Range<usize>| {
        count_event(VmEvent::Nrswpin, 1);
        let backend = backend.as_ref();
        backend.is_some_and(|area| {
            area.read_batch_into(&slots[range.clone()], &pages[range])
                .is_ok()
        })
    };
    for phys in &pages {
        crate::memcg::count_event_at(*phys, VmEvent::Pswpin, 1);
    }
    let whole = read(0..run.len());
    for (at, (entry, phys)) in run.iter().enumerate() {
        // One bad block is no reason to do without the pages beside it.
        let ok = whole || (run.len() > 1 && read(at..at + 1));
        finish_read(*entry, *phys, ok);
    }
}

/// Wait until the page has been read (`folio_lock`). Whether that took any time.
fn wait_until_read(page: &CachedPage) -> Result<bool, SwapError> {
    let mut attempt = 0u32;
    let mut spins = 0u32;
    loop {
        let state = slot_state(&mut SWAP.lock(), page.entry);
        let word = state.map_or(0, |(word, _)| word);
        if page_in(word) != Some(page.phys) {
            // It left the cache since, or has moved. Who needs it looks for it anew
            // (`folio_matches_swap_entry`).
            return Err(SwapError::Busy);
        }
        if word & READING == 0 {
            return if word & FAILED == 0 {
                Ok(attempt != 0)
            } else {
                Err(SwapError::Io)
            };
        }
        if !swap_pause(attempt) {
            // Not a task, or one that may not sleep. The reader may need this very CPU.
            spins += 1;
            if spins >= SWAP_PAUSES_WITHOUT_TASK {
                return Err(SwapError::Busy);
            }
        }
        attempt = attempt.saturating_add(1);
    }
}

/// Why pages are read that no access waits for.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Beside {
    /// They lie around the one that is needed (`PG_readahead`, `SWAP_RA`).
    Ahead,
    /// A program will need them soon and said so.
    Asked,
}

/// What [`read_in`] got.
#[derive(Debug)]
pub(crate) struct ReadIn {
    /// A page for each entry that was wanted, or for the first of them only.
    pub(crate) pages: Vec<CachedPage>,
    /// Somebody had to read the first one (`VM_FAULT_MAJOR`).
    pub(crate) major: bool,
}

/// Have the pages of `wanted` in memory, all of them up to date, and begin with those of
/// `beside`, which may come to nothing.
///
/// What is in the cache is taken from there. The others are read, those in neighbouring
/// slots with one request. If somebody else reads one already, this waits for that, after
/// its own reads, so that two who want each other's pages do not wait for ever.
///
/// An error is about the first page of `wanted`: `Io` if it can't be read, `ReclaimPressure`
/// if there is no memory for it, `SlotNotFound` if nothing names its slot any more. If a
/// later one has such an error, that page and those after it are missing.
///
/// The caller holds no lock. The entries of `wanted` are its own, so that the slots stay.
pub(crate) fn read_in(
    wanted: &[SwapPte],
    beside: &[SwapPte],
    why: Beside,
) -> Result<ReadIn, SwapError> {
    let mut pages = Vec::with_capacity(wanted.len());
    let mut others = Vec::with_capacity(beside.len());
    let mut mine: Vec<(SwapPte, PhysAddr)> = Vec::with_capacity(wanted.len() + beside.len());
    for (index, entry) in wanted.iter().enumerate() {
        match get_or_add(*entry, index) {
            Ok((page, is_new)) => {
                if is_new {
                    mine.push((*entry, page.phys));
                }
                pages.push(page);
            }
            Err(error) if index == 0 => return Err(error),
            Err(_) => break,
        }
    }
    let mut major = !mine.is_empty();
    for (index, entry) in beside.iter().enumerate() {
        match get_or_add(*entry, index + 1) {
            Ok((page, true)) => {
                if why == Beside::Ahead {
                    crate::active::mark_read_ahead(page.phys);
                    count_event(VmEvent::SwapRa, 1);
                }
                mine.push((*entry, page.phys));
                others.push(page);
            }
            // Somebody has it, or it needs none.
            Ok((_, false)) | Err(SwapError::SlotNotFound | SwapError::Busy | SwapError::Io) => {}
            Err(_) => break,
        }
    }
    mine.sort_unstable_by_key(|(entry, _)| (entry.swap_type, entry.offset));
    for run in mine.chunk_by(|(a, _), (b, _)| {
        a.swap_type == b.swap_type && a.offset.checked_add(1) == Some(b.offset)
    }) {
        read_run(run);
    }
    drop(others);
    let mut good = 0;
    for page in &pages {
        match wait_until_read(page) {
            Ok(waited) => major |= waited && good == 0,
            Err(error) if good == 0 => return Err(error),
            Err(_) => break,
        }
        good += 1;
    }
    pages.truncate(good);
    Ok(ReadIn { pages, major })
}

/// Whether the pages of an area come from memory ([`SwapBackend::synchronous`]).
pub(crate) fn is_synchronous(swap_type: u8) -> bool {
    (SWAP.lock().area_mut(swap_type)).is_some_and(|area| area.synchronous)
}

/// [`SwapBackend::gives_up_on_load`].
pub(crate) fn is_given_up_on_load(entry: SwapPte) -> bool {
    let backend = SWAP
        .lock()
        .area_mut(entry.swap_type)
        .map(|area| area.backend.clone());
    backend.is_some_and(|area| area.gives_up_on_load(SwapSlot(entry.offset)))
}

/// Whether the page of `entry` is in memory and up to date (`mincore_swap`).
pub(crate) fn has_up_to_date(entry: SwapPte) -> bool {
    CACHED.load(Ordering::Relaxed) != 0
        && slot_state(&mut SWAP.lock(), entry)
            .is_some_and(|(word, _)| has_page(word) && word & (READING | FAILED) == 0)
}

// ── Whose page it is ───────────────────────────────────────────────

/// Before a page is mapped: take it out of the cache if the mapping is the only one that
/// needs it and there is a reason to (`should_try_to_free_swap`). Then the page is the
/// mapping's alone, and it may write to it. The slot still has the entry that the mapping
/// is about to give up.
///
/// The reasons: the caller has one (`free`: it writes, or the page is locked), the swap is
/// half full, or the area is so quick that the slot is not worth keeping.
///
/// The caller keeps its entry from being copied until the page is mapped.
///
/// A page that KSM merged is never written to, so it is nobody's alone.
pub(crate) fn make_private(page: &CachedPage, free: bool) -> bool {
    if crate::ksm::is_merged(page.phys) {
        return false;
    }
    let mut swap = SWAP.lock();
    let free = free || swap.is_half_full();
    let Some((entry, refs)) = state_of(&mut swap, page.phys) else {
        // It left the cache.
        return cow::count(page.phys) <= 1;
    };
    let quick = swap
        .area_mut(entry.swap_type)
        .is_some_and(|area| area.synchronous);
    if !(free || quick) || refs != 1 || cow::count(page.phys) != 2 {
        return false;
    }
    if take_out(&mut swap, entry).is_none() {
        return false;
    }
    // Not the last one, which is the caller's.
    cow::dec_ref(page.phys);
    true
}

/// Whether nobody but the mapping that `page` is for needs it, though the cache keeps it
/// (`pte_swp_exclusive`, which Linux has to note in the entry). The mapping may write to it
/// then, if [`may_write`] is called before anybody else can get at the page.
///
/// A page that KSM merged is never written to, and ksmd can map it elsewhere at any time.
pub(crate) fn is_exclusive(page: &CachedPage) -> bool {
    if crate::ksm::is_merged(page.phys) {
        return false;
    }
    let mut swap = SWAP.lock();
    let refs = state_of(&mut swap, page.phys).map(|(_, refs)| refs);
    refs == Some(1) && cow::count(page.phys) == 2
}

/// The one mapping of the page at `phys` is writable. No effect on a page that is not in the
/// cache.
pub(crate) fn may_write(phys: PhysAddr) {
    cow::change_frame_word(phys, |word| {
        (word & SWAPCACHE != 0).then_some(word | SWAPCACHE_WRITABLE)
    });
}

/// Whether the page at `phys` is in the cache and may have been written to since it was read.
#[inline]
pub(crate) fn is_writable(phys: PhysAddr) -> bool {
    has_pages() && cow::frame_memcg_word(phys) & SWAPCACHE_WRITABLE != 0
}

/// Nobody has written to the page at `phys`, and its mapping is read-only now.
pub(crate) fn still_unwritten(phys: PhysAddr) {
    cow::change_frame_word(phys, |word| {
        (word & SWAPCACHE_WRITABLE != 0).then_some(word & !SWAPCACHE_WRITABLE)
    });
}

/// Before somebody else gets the page at `phys` from its mapping (`fork`): the cache lets go
/// of one that may have been written to. It is the mapping's alone then, as one that was
/// never swapped out.
#[inline]
pub(crate) fn before_sharing(phys: PhysAddr) {
    if is_writable(phys) {
        give_up(phys);
    }
}

/// The page at `phys` is no longer wanted as it is (`madvise_free_single_vma`): it leaves the
/// cache, if only its mapping needs it.
pub(crate) fn before_lazy_free(phys: PhysAddr) {
    if has_pages() && !reuse(phys) {
        before_sharing(phys);
    }
}

/// A write fault on the page at `phys`: if only the mapping and the cache have it, and no
/// swap entry names its slot, it leaves the cache, and the mapping writes to it in place
/// (`wp_can_reuse_anon_folio`, `folio_free_swap`).
///
/// The caller holds the lock of the mapping, which keeps the page there.
pub(crate) fn reuse(phys: PhysAddr) -> bool {
    if !is_cached(phys) || crate::ksm::is_merged(phys) {
        return false;
    }
    let leaving = {
        let mut swap = SWAP.lock();
        match state_of(&mut swap, phys) {
            Some((entry, 0)) if cow::count(phys) == 2 => leave(&mut swap, entry),
            _ => None,
        }
    };
    leaving.map(Leaving::finish).is_some()
}

/// `shmem_add_to_page_cache` and `swap_cache_del_folio`: a file of shared memory, the only
/// one to name the slot, takes the page. The caller holds the lock of the file, which still
/// has the entry, and drops the entry afterwards. The page comes back if it has left that
/// slot meanwhile: what it holds need not be what the slot does.
pub(crate) fn adopt(page: CachedPage) -> Result<PhysAddr, CachedPage> {
    let phys = page.phys;
    let taken = {
        let mut swap = SWAP.lock();
        match state_of(&mut swap, phys) {
            Some((there, _)) if there == page.entry => take_out(&mut swap, there).is_some(),
            _ => false,
        }
    };
    if !taken {
        return Err(page);
    }
    core::mem::forget(page);
    // That of the cache. The one of the caller stays.
    cow::dec_ref(phys);
    Ok(phys)
}

/// `swap_cache_get_shadow` and `workingset_test_recent`: whether the page of `entry` went
/// so lately that it would still be there with a little more memory.
pub(crate) fn went_lately(entry: SwapPte) -> bool {
    let (_, shadow) = SWAP.lock().left_behind(entry);
    shadow != 0 && crate::workingset::is_recent(shadow, false)
}

/// Take the page at `phys` out of the cache, because its frame is about to be replaced by
/// one that the cache cannot have. Who has an entry for the slot reads it again.
pub(crate) fn give_up(phys: PhysAddr) {
    if !is_cached(phys) {
        return;
    }
    let leaving = {
        let mut swap = SWAP.lock();
        state_of(&mut swap, phys).and_then(|(entry, _)| leave(&mut swap, entry))
    };
    if let Some(leaving) = leaving {
        leaving.finish();
    }
}

/// A page of the cache on its way to another frame, which takes over its slot
/// (`__folio_migrate_mapping`). Whoever finds it in the cache meanwhile waits, as for one
/// that is being read.
#[must_use = "others wait for the page"]
#[derive(Debug)]
pub(crate) struct Moving {
    entry: SwapPte,
    from: PhysAddr,
    to: PhysAddr,
}

/// The page at `from` is about to move to the new frame at `to`. `None` if it is not in the
/// cache, or cannot move there with it: somebody has it beside `owners` mappings, or there
/// is no memory. The cache then has a reference to both frames.
///
/// The caller keeps the mappings as they are.
pub(crate) fn start_move(from: PhysAddr, to: PhysAddr, owners: u32) -> Option<Moving> {
    if !is_cached(from) || !make_room(to) {
        return None;
    }
    let mut swap = SWAP.lock();
    let (entry, _) = state_of(&mut swap, from)?;
    if cow::count(from).max(1) != owners + 1 || is_writable(from) {
        return None;
    }
    swap.replace_page(entry, to, READING);
    swap.frames.remove(from);
    swap.frames.insert(to, entry);
    cow::inc_ref(to);
    unmark(from);
    Some(Moving { entry, from, to })
}

impl Moving {
    /// The page is at its new frame, which is charged for it
    /// ([`crate::frame::transfer_frame_memcg`]).
    pub(crate) fn done(self) {
        mark(self.to);
        finish_read(self.entry, self.to, true);
        crate::frame::free_frame(PhysFrame::new(self.from));
    }

    /// It stays where it was.
    pub(crate) fn failed(self) {
        {
            let mut swap = SWAP.lock();
            swap.replace_page(self.entry, self.from, 0);
            swap.frames.remove(self.to);
            swap.frames.insert(self.from, self.entry);
            mark(self.from);
        }
        crate::frame::free_frame(PhysFrame::new(self.to));
        reference_dropped(self.from);
    }
}

/// Free the page at `phys` if nobody but the cache has it. Whether that was so.
pub(crate) fn free_unmapped(phys: PhysAddr) -> bool {
    if !is_cached(phys) || cow::count(phys) > 1 {
        return false;
    }
    let leaving = {
        let mut swap = SWAP.lock();
        match state_of(&mut swap, phys) {
            Some((entry, _)) if cow::count(phys) <= 1 => leave(&mut swap, entry),
            _ => None,
        }
    };
    leaving.map(Leaving::finish).is_some()
}

/// The page at `phys`, which `owners` mappings and nobody else have, goes to swap. If it is
/// in the cache it has a slot that holds just what it does (`folio_alloc_swap` returns with
/// that one). The slot then has an entry more for each of them.
pub(crate) fn slot_to_go_back_to(phys: PhysAddr, owners: u32) -> Option<SwapPte> {
    if !is_cached(phys) {
        return None;
    }
    let mut swap = SWAP.lock();
    let (entry, _) = state_of(&mut swap, phys)?;
    if cow::count(phys) != owners + 1 || is_writable(phys) {
        return None;
    }
    let area = swap.area_mut(entry.swap_type)?;
    (area.slots.dup_cached(entry.offset, owners)).then_some(entry)
}

/// The page at `phys` has no mapping any more: take it out of the slot of `entry`, which
/// remembers when, and free it (`__remove_mapping`). `false` if somebody has found it in the
/// cache meanwhile. `freeing` is called before it goes.
pub(crate) fn evict(entry: SwapPte, phys: PhysAddr, freeing: impl FnOnce()) -> bool {
    let leaving = {
        let mut swap = SWAP.lock();
        match state_of(&mut swap, phys) {
            Some((there, _)) if there == entry && cow::count(phys) <= 1 => {
                swap.remember(entry, crate::workingset::evicted(phys, 1));
                leave(&mut swap, entry)
            }
            _ => None,
        }
    };
    let Some(leaving) = leaving else {
        return false;
    };
    freeing();
    leaving.finish();
    true
}

/// Who drops an entry for a slot, which decides about a page that is here when no other
/// entry names the slot.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Put {
    /// The page was just mapped, or stays mapped. It keeps the slot, unless the area is so
    /// quick that this gains nothing (`should_try_to_free_swap`).
    Mapped,
    /// The same, but the slot is to be freed.
    Free,
    /// The mapping went away with its entry. The page goes too, unless somebody else has it
    /// (`__try_to_reclaim_swap`).
    Unmapped,
}

/// The last entry for the slot of `entry` is gone, and the cache has its page. If `how` says
/// that the slot is to be free, or swap is half full, this takes the page out: the slot is
/// retiring then, and the caller frees it and drops the reference that the cache had.
///
/// A page that is being read stays. Its reader finds that nobody wants it.
pub(crate) fn let_go(swap: &mut SwapAreas, entry: SwapPte, how: Put) -> Option<PhysAddr> {
    let (word, _) = slot_state(swap, entry)?;
    let phys = page_in(word).filter(|_| word & READING == 0)?;
    let free = match how {
        Put::Mapped => swap.area_mut(entry.swap_type)?.synchronous,
        Put::Free => true,
        Put::Unmapped => cow::count(phys) <= 1,
    };
    if !free && !swap.is_half_full() && !crate::memcg::swap_full(crate::memcg::of_frame(phys)) {
        return None;
    }
    let phys = take_out(swap, entry)?;
    let slots = &mut swap.area_mut(entry.swap_type)?.slots;
    slots.retire_cached(entry.offset);
    Some(phys)
}

// ── Giving pages back ──────────────────────────────────────────────

/// Where in the areas a walk is.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Place {
    area: u8,
    slot: u64,
}

impl Place {
    pub(crate) const START: Self = Self { area: 0, slot: 0 };
}

/// What a walk is for.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Pick {
    /// Pages that nobody has mapped, in the second round after they were read, or with
    /// `true` at once.
    Idle(bool),
    /// Pages whose slot no swap entry names.
    Unnamed,
    /// All.
    Any,
}

/// Pages found under one hold of the lock.
const FOUND: usize = 16;
/// Slots, or clusters without a page, looked at under one hold of the lock.
const LOOK: usize = 1024;

/// Walk on from `at`, and put what is picked into `found`. Returns how many those are, and
/// where to go on, or `None` behind the last area.
fn walk(
    swap: &mut SwapAreas,
    mut at: Place,
    pick: Pick,
    found: &mut [(SwapPte, PhysAddr); FOUND],
) -> (usize, Option<Place>) {
    let mut count = 0;
    let mut looked = 0;
    while usize::from(at.area) < MAX_SWAP_AREAS {
        if count == FOUND || looked == LOOK {
            return (count, Some(at));
        }
        looked += 1;
        let area = swap.area_mut(at.area);
        let Some((area, (pages, next))) =
            area.and_then(|area| area.slots.cached_near(at.slot).map(|near| (area, near)))
        else {
            at = Place {
                area: at.area + 1,
                slot: 0,
            };
            continue;
        };
        if pages == 0 {
            at.slot = next;
            continue;
        }
        let entry = SwapPte {
            swap_type: at.area,
            offset: at.slot,
        };
        at.slot += 1;
        let refs = area.slots.refs(entry.offset);
        let Some(word) = area.slots.page_mut(entry.offset) else {
            continue;
        };
        let Some(phys) = page_in(*word).filter(|_| *word & READING == 0) else {
            continue;
        };
        let picked = match pick {
            Pick::Any => true,
            Pick::Unnamed => refs == 0,
            Pick::Idle(_) if cow::count(phys) > 1 => false,
            Pick::Idle(at_once) => {
                let fresh = *word & FRESH != 0;
                *word &= !FRESH;
                at_once || !fresh
            }
        };
        if picked {
            found[count] = (entry, phys);
            count += 1;
        }
    }
    (count, None)
}

const NOTHING: (SwapPte, PhysAddr) = (
    SwapPte {
        swap_type: 0,
        offset: 0,
    },
    PhysAddr::new(0),
);

/// Free up to the target of `ctx` of the pages that nobody but the cache has. They need not
/// be written, for their slots have them. Goes once round all areas, from where the last
/// pass ended.
pub(crate) fn reclaim(ctx: &ReclaimCtx) -> usize {
    if !has_pages() || ctx.target_pages == 0 {
        return 0;
    }
    let covers = |phys: PhysAddr| {
        (ctx.node).is_none_or(|node| node_for_phys(phys.raw()) == node)
            && (ctx.memcg == 0 || crate::memcg::frame_within(phys, ctx.memcg as u32))
    };
    let pick = Pick::Idle(ctx.flags.contains(ReclaimFlags::LAST_TRY));
    let mut tally = ReclaimTally::new(ctx, false);
    let start = SWAP.lock().clock;
    let mut at = start;
    let mut wrapped = false;
    let mut freed = 0;
    loop {
        let mut found = [NOTHING; FOUND];
        let (count, next) = walk(&mut SWAP.lock(), at, pick, &mut found);
        for &(entry, phys) in &found[..count] {
            if freed == ctx.target_pages || !covers(phys) {
                continue;
            }
            tally.scanned(phys, 1);
            freed += usize::from(evict(entry, phys, || tally.stolen(phys, 1)));
        }
        at = match next {
            Some(next) => next,
            None if wrapped => break,
            None => {
                wrapped = true;
                Place::START
            }
        };
        if freed == ctx.target_pages || (wrapped && at >= start) {
            break;
        }
    }
    SWAP.lock().clock = at;
    freed
}

/// Take pages out of the cache, from `from` on to the end of its area, or of all if
/// `area_only` is not set. At most `most`; returns how many.
fn drop_pages(from: Place, area_only: bool, pick: Pick, most: usize) -> usize {
    let mut dropped = 0;
    let mut at = Some(from);
    while let Some(place) = at.filter(|_| dropped < most && has_pages()) {
        let mut found = [NOTHING; FOUND];
        let (count, next) = walk(&mut SWAP.lock(), place, pick, &mut found);
        for &(entry, phys) in &found[..count] {
            if dropped == most || (area_only && entry.swap_type != from.area) {
                return dropped;
            }
            let leaving = {
                let mut swap = SWAP.lock();
                match state_of(&mut swap, phys) {
                    Some((there, refs))
                        if there == entry && (pick != Pick::Unnamed || refs == 0) =>
                    {
                        leave(&mut swap, entry)
                    }
                    _ => None,
                }
            };
            if let Some(leaving) = leaving {
                leaving.finish();
                dropped += 1;
            }
        }
        at = next.filter(|next| !area_only || next.area == from.area);
    }
    dropped
}

/// There is no free slot: free up to `slots` that only pages of the cache have
/// (`swap_reclaim_full_clusters`). The pages stay with who has them mapped. Returns how
/// many.
pub(crate) fn free_slots(slots: usize) -> usize {
    drop_pages(Place::START, false, Pick::Unnamed, slots)
}

/// Free the slots of the area `swap_type` that only pages of the cache have, for swapoff,
/// after all address spaces have their pages back (the end of `try_to_unuse`).
pub fn release_area(swap_type: u8) -> usize {
    let start = Place {
        area: swap_type,
        slot: 0,
    };
    drop_pages(start, true, Pick::Unnamed, usize::MAX)
}

/// The area `swap_type` is about to vanish with its slots in use, as only a test has it do.
pub(crate) fn forget_area(swap_type: u8) {
    let start = Place {
        area: swap_type,
        slot: 0,
    };
    drop_pages(start, true, Pick::Any, usize::MAX);
}

// ── What to read ahead ─────────────────────────────────────────────

/// The highest value of `vm.page-cluster`.
pub const PAGE_CLUSTER_MAX: u32 = 31;
/// Not set: the default goes by the size of memory (`swap_readahead_setup`).
const BY_MEMORY: u32 = u32::MAX;
static PAGE_CLUSTER: AtomicU32 = AtomicU32::new(BY_MEMORY);

/// `vm.page-cluster`: how many pages are read around the one that is needed, as a power
/// of 2.
pub fn page_cluster() -> u32 {
    match PAGE_CLUSTER.load(Ordering::Relaxed) {
        BY_MEMORY if crate::frame::managed_pages() * PAGE_SIZE < 16 << 20 => 2,
        BY_MEMORY => 3,
        set => set,
    }
}

/// Set `vm.page-cluster`, at most [`PAGE_CLUSTER_MAX`].
pub fn set_page_cluster(order: u32) {
    PAGE_CLUSTER.store(order.min(PAGE_CLUSTER_MAX), Ordering::Relaxed);
}

static VMA_READAHEAD: AtomicBool = AtomicBool::new(true);

/// `/sys/kernel/mm/swap/vma_ra_enabled`: read ahead what lies around the address, and not
/// around the slot.
pub fn vma_readahead() -> bool {
    VMA_READAHEAD.load(Ordering::Relaxed)
}

pub fn set_vma_readahead(on: bool) {
    VMA_READAHEAD.store(on, Ordering::Relaxed);
}

/// `nr_rotate_swap`: areas on a disk that turns, or that may do.
pub(crate) static ROTATING: AtomicU32 = AtomicU32::new(0);

/// `swap_use_vma_readahead`: with a disk that turns, what lies around the slot is quicker
/// to read.
pub(crate) fn uses_vma_readahead() -> bool {
    vma_readahead() && ROTATING.load(Ordering::Relaxed) == 0
}

/// `__swapin_nr_pages`: how many pages to read this time, after `hits` of the last ones
/// were of use. `before` and `now` are the places of the last fault and of this one.
fn pages_to_read(before: u64, now: u64, hits: u32, most: u32, last: u32) -> u32 {
    // More hits than that change nothing.
    let mut pages = hits.min(most / 2) + 2;
    if pages == 2 {
        // No hits to go by. Not to be stuck at that for ever, look whether it is the page
        // beside the last one.
        if now != before.wrapping_add(1) && now != before.wrapping_sub(1) {
            pages = 1;
        }
    } else {
        pages = pages.next_power_of_two().max(4);
    }
    pages.min(most).max(last / 2)
}

/// `swapin_readahead_hits`: pages that were read ahead around a slot and were of use since
/// that was last asked.
static HITS: AtomicU32 = AtomicU32::new(4);
/// `last_readahead_pages`, `prev_offset`.
static LAST_PAGES: AtomicU32 = AtomicU32::new(0);
static LAST_SLOT: AtomicU64 = AtomicU64::new(0);

/// Slots around one that was faulted on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SlotWindow {
    area: u8,
    slots: Range<u64>,
}

impl SlotWindow {
    /// The next slots of the window, at most `most`.
    pub(crate) fn next_chunk(&mut self, most: usize) -> Vec<SwapPte> {
        let end = self.slots.end.min(self.slots.start + most as u64);
        let chunk = (self.slots.start..end)
            .map(|offset| SwapPte {
                swap_type: self.area,
                offset,
            })
            .collect();
        self.slots.start = end;
        chunk
    }
}

/// `swap_cluster_readahead`: the block of slots, of the size of the window and aligned to
/// it, that the slot of `entry` lies in. `None` if only that one is to be read.
pub(crate) fn slots_around(entry: SwapPte) -> Option<SlotWindow> {
    let most = 1u32 << page_cluster();
    if most <= 1 {
        return None;
    }
    let hits = HITS.swap(0, Ordering::Relaxed);
    let last = LAST_PAGES.load(Ordering::Relaxed);
    let before = LAST_SLOT.load(Ordering::Relaxed);
    let pages = pages_to_read(before, entry.offset, hits, most, last);
    if hits == 0 {
        LAST_SLOT.store(entry.offset, Ordering::Relaxed);
    }
    LAST_PAGES.store(pages, Ordering::Relaxed);
    let mask = u64::from(pages).next_power_of_two() - 1;
    if mask == 0 {
        return None;
    }
    // Slots count from behind the header, which is the first page of the area.
    let page = entry.offset + 1;
    let (first, last) = ((page & !mask).max(1), page | mask);
    let end = SWAP.lock().area_mut(entry.swap_type)?.slots.end();
    Some(SlotWindow {
        area: entry.swap_type,
        slots: first - 1..last.min(end),
    })
}

/// Each mapping remembers its last fault in a word (`swap_readahead_info`): the address, the
/// size of the window, and how many pages were of use since.
const HITS_MASK: u64 = (1 << 6) - 1;
const WINDOW_SHIFT: u32 = 6;
const WINDOW_MASK: u64 = (PAGE_SIZE - 1) & !HITS_MASK;
/// As if 4 had been, to begin with a small window.
const FIRST: u64 = 4;
/// `SWAP_RA_ORDER_CEILING`.
const VMA_ORDER_MAX: u32 = 5;
/// The range of addresses that a window does not go beyond (`PMD_SIZE`).
const VMA_BLOCK: u64 = 512 * PAGE_SIZE;

fn info_word(address: u64, window: u64, hits: u64) -> u64 {
    (address & !(PAGE_SIZE - 1)) | ((window << WINDOW_SHIFT) & WINDOW_MASK) | (hits & HITS_MASK)
}

fn info_or_first(info: u64) -> u64 {
    if info == 0 {
        FIRST
    } else {
        info
    }
}

/// `swap_vma_ra_win`: the addresses around `address`, a page of the mapping `vma`, to read
/// ahead. `None` if only that page is to be read. `info` is the word of the mapping.
pub(crate) fn addresses_around(
    info: &mut u64,
    address: u64,
    vma: Range<u64>,
) -> Option<Range<u64>> {
    let most = 1u32 << page_cluster().min(VMA_ORDER_MAX);
    if most == 1 {
        return None;
    }
    let word = info_or_first(*info);
    let before = word & !(PAGE_SIZE - 1);
    let last = ((word & WINDOW_MASK) >> WINDOW_SHIFT) as u32;
    let hits = (word & HITS_MASK) as u32;
    let page = |address: u64| address / PAGE_SIZE;
    let window = u64::from(pages_to_read(page(before), page(address), hits, most, last));
    *info = info_word(address, window, 0);
    if window == 1 {
        return None;
    }
    // Upwards, downwards, or to and fro.
    let back = if address == before + PAGE_SIZE {
        0
    } else if before == address + PAGE_SIZE {
        window - 1
    } else {
        (window - 1) / 2
    };
    let low = address.saturating_sub(back * PAGE_SIZE);
    let high = address + (window - back) * PAGE_SIZE;
    let block = address & !(VMA_BLOCK - 1);
    Some(low.max(vma.start).max(block)..high.min(vma.end).min(block + VMA_BLOCK))
}

/// `swap_update_readahead`: a fault found the page of `entry` in the cache. `info` is the
/// word of its mapping, and `None` for a page that has no such word. `false` if the page is
/// not in the cache.
pub(crate) fn found_in_cache(entry: SwapPte, info: Option<(&mut u64, u64)>) -> bool {
    if !has_pages() {
        return false;
    }
    let state = slot_state(&mut SWAP.lock(), entry);
    let Some(phys) = state.and_then(|(word, _)| page_in(word)) else {
        return false;
    };
    let hit = crate::active::take_read_ahead(phys);
    let info = info.filter(|_| uses_vma_readahead());
    let by_address = info.is_some();
    if let Some((info, address)) = info {
        let word = info_or_first(*info);
        let window = (word & WINDOW_MASK) >> WINDOW_SHIFT;
        let hits = ((word & HITS_MASK) + u64::from(hit)).min(HITS_MASK);
        *info = info_word(address, window, hits);
    }
    if hit {
        count_event(VmEvent::SwapRaHit, 1);
        if !by_address {
            HITS.fetch_add(1, Ordering::Relaxed);
        }
    }
    true
}
