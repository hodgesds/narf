// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Sparse physical backing indexed by blocks of virtual page offsets.
//!
//! The logical length records the prefix admitted by callers; absent blocks
//! inside that prefix read as zero. It never determines storage allocation.
//!
//! The slot of a page that is in swap and has no leaf for its swap entry holds that
//! entry, as the entry of the page table does on Linux. The marker of a swap entry is a bit
//! that no frame has in its address. Such a slot reads as zero, and only
//! [`RegionBacking::swap_entry`] and its like tell what is in it. It is copied and moved
//! with the others.
//!
//! The same goes for a page in memory that has no leaf, but was given up with `MADV_FREE`:
//! what its leaf would say of that is kept here ([`RegionBacking::given_up`]).

use alloc::vec::Vec;
use core::ops::Index;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::swap::SwapPte;
use crate::PhysAddr;

const BLOCK_PAGES: usize = 64;
static ZERO: PhysAddr = PhysAddr::new(0);

const _: () = assert!(crate::paging::SWP_MARKER < crate::PAGE_SIZE);

/// Whether `slot` holds a swap entry, and not a frame.
#[inline]
fn is_entry(slot: PhysAddr) -> bool {
    SwapPte::is_swap_pte(slot.raw())
}

/// What the slot of a page holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Slot {
    Empty,
    Frame(PhysAddr),
    /// The page is in swap.
    Entry(SwapPte),
}

impl Slot {
    fn of(slot: PhysAddr) -> Self {
        match SwapPte::decode(slot.raw()) {
            Some(entry) => Self::Entry(entry),
            None if slot.raw() == 0 => Self::Empty,
            None => Self::Frame(slot),
        }
    }
}

/// The runs of `slots` without a swap entry, `slots[0]` being that of page `first`.
struct Frames<'a> {
    first: usize,
    slots: &'a [PhysAddr],
    /// There is no swap entry to look for.
    plain: bool,
}

/// How many of `slots` come before the next run without a swap entry, and how long that is.
fn next_run<'a>(plain: bool, slots: impl ExactSizeIterator<Item = &'a PhysAddr>) -> [usize; 2] {
    if plain {
        return [0, slots.len()];
    }
    let mut before = 0;
    let mut run = 0;
    for slot in slots {
        match (is_entry(*slot), run) {
            (true, 0) => before += 1,
            (true, _) => break,
            (false, _) => run += 1,
        }
    }
    [before, run]
}

impl<'a> Iterator for Frames<'a> {
    type Item = (usize, &'a [PhysAddr]);

    fn next(&mut self) -> Option<Self::Item> {
        let slots = self.slots;
        let [before, run] = next_run(self.plain, slots.iter());
        let first = self.first + before;
        let (frames, rest) = slots[before..].split_at(run);
        self.first = first + run;
        self.slots = rest;
        (run != 0).then_some((first, frames))
    }
}

impl DoubleEndedIterator for Frames<'_> {
    fn next_back(&mut self) -> Option<Self::Item> {
        let slots = self.slots;
        let [after, run] = next_run(self.plain, slots.iter().rev());
        let end = slots.len() - after;
        let (rest, frames) = slots[..end].split_at(end - run);
        self.slots = rest;
        (run != 0).then_some((self.first + rest.len(), frames))
    }
}

#[derive(Clone, Debug)]
struct Block {
    first: usize,
    /// Materialized prefix of this 64-page directory bucket. Keeping the
    /// payload variable-sized avoids retaining 512 bytes when a tiny VMA has
    /// faulted only one or two pages (stress-ng's mlock object is three pages
    /// with only its middle page resident).
    slots: Vec<PhysAddr>,
    given_up: Marks,
}

/// A bit for each slot of a block, the first one in the lowest: see
/// [`RegionBacking::given_up`]. They change under the lock that keeps the mapping, also where
/// the rest of it does not.
#[derive(Debug, Default)]
struct Marks(AtomicU64);

impl Clone for Marks {
    fn clone(&self) -> Self {
        Self(AtomicU64::new(self.0.load(Ordering::Relaxed)))
    }
}

impl Marks {
    /// The bits of the `pages` slots from `first` on, which are in the block.
    fn bits(first: usize, pages: usize) -> u64 {
        debug_assert!(first + pages <= BLOCK_PAGES);
        if pages == 0 {
            0
        } else {
            (u64::MAX >> (BLOCK_PAGES - pages)) << first
        }
    }

    fn forget(&mut self, first: usize, pages: usize) {
        *self.0.get_mut() &= !Self::bits(first, pages);
    }
}

/// Allocation failure while preparing region backing metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackingAllocError;

/// Where in which area an anonymous page belongs (`folio->mapping` and `folio->index`): the
/// same page of a parent and of its child is in one place, any two others are in two.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AnonPlace {
    pub(crate) area: u64,
    pub(crate) page: u64,
}

/// The number of an area (`anon_vma->root`), which a mapping gets once it is asked for, and
/// which its pieces and the copies that a fork makes of it have too. 0 is none yet.
#[derive(Debug, Default)]
struct AreaId(AtomicU64);

static NEXT_AREA: AtomicU64 = AtomicU64::new(1);

impl AreaId {
    fn peek(&self) -> u64 {
        self.0.load(Ordering::Acquire)
    }

    fn get(&self) -> u64 {
        let known = self.peek();
        if known != 0 {
            return known;
        }
        let new = NEXT_AREA.fetch_add(1, Ordering::Relaxed);
        self.0
            .compare_exchange(0, new, Ordering::AcqRel, Ordering::Acquire)
            .map_or_else(|there| there, |_| new)
    }
}

impl Clone for AreaId {
    fn clone(&self) -> Self {
        Self(AtomicU64::new(self.peek()))
    }
}

/// Sparse page-offset map. Slots are grouped in 64-page blocks in a sorted
/// directory. Lookup is logarithmic in allocated blocks. Sequential growth is
/// amortized; a distant fault allocates one block, irrespective of its offset.
///
/// This owns metadata, not frame references: cloning never retains frames and
/// dropping never frees them. AddressSpace owns those transactions.
#[derive(Clone, Debug, Default)]
pub struct RegionBacking {
    blocks: Vec<Block>,
    len: usize,
    /// How far into its 64-page bucket page 0 is. A stack that grew begins anywhere
    /// in one ([`Self::prepend`]); the slots before it stay zero.
    head: usize,
    area: AreaId,
    /// Which page of the area page 0 is. Counted from where the area began, so it may be
    /// below 0, as two's complement.
    area_page: u64,
    /// See [`Self::home_offset`].
    home_offset: u64,
    /// How many slots hold a swap entry.
    entries: usize,
    #[cfg(any(test, feature = "kernel-test"))]
    fail_next_reserve: bool,
}

impl PartialEq for RegionBacking {
    fn eq(&self, other: &Self) -> bool {
        self.len == other.len
            && self
                .indexed()
                .filter(|(_, p)| p.raw() != 0)
                .eq(other.indexed().filter(|(_, p)| p.raw() != 0))
    }
}
impl Eq for RegionBacking {}

impl RegionBacking {
    pub const fn new() -> Self {
        Self {
            blocks: Vec::new(),
            len: 0,
            head: 0,
            area: AreaId(AtomicU64::new(0)),
            area_page: 0,
            home_offset: 0,
            entries: 0,
            #[cfg(any(test, feature = "kernel-test"))]
            fail_next_reserve: false,
        }
    }

    /// Convert a dense builder without taking ownership of its frames. Empty
    /// blocks are omitted; failure leaves the caller's builder untouched.
    pub fn try_from_slice(phys: &[PhysAddr]) -> Result<Self, BackingAllocError> {
        let count = phys
            .chunks(BLOCK_PAGES)
            .filter(|slots| slots.iter().any(|p| p.raw() != 0))
            .count();
        let mut blocks = Vec::new();
        blocks
            .try_reserve_exact(count)
            .map_err(|_| BackingAllocError)?;
        for (index, slots) in phys.chunks(BLOCK_PAGES).enumerate() {
            if slots.iter().all(|p| p.raw() == 0) {
                continue;
            }
            let mut payload = Vec::new();
            payload
                .try_reserve_exact(slots.len())
                .map_err(|_| BackingAllocError)?;
            payload.extend_from_slice(slots);
            let block = Block {
                first: index * BLOCK_PAGES,
                slots: payload,
                given_up: Marks::default(),
            };
            blocks.push(block);
        }
        Ok(Self {
            blocks,
            len: phys.len(),
            head: 0,
            area: AreaId::default(),
            area_page: 0,
            home_offset: 0,
            entries: 0,
            #[cfg(any(test, feature = "kernel-test"))]
            fail_next_reserve: false,
        })
    }

    /// Where the anonymous page `index` belongs.
    pub(crate) fn anon_place(&self, index: usize) -> AnonPlace {
        AnonPlace {
            area: self.area.get(),
            page: self.area_page.wrapping_add(index as u64),
        }
    }

    /// A fork is about to copy this. If it ever had a page, the copy is of the same area
    /// (`anon_vma_fork`). Else each of the two has pages of its own, once it has any.
    pub(crate) fn share_area(&self) {
        if !self.blocks.is_empty() {
            self.area.get();
        }
    }

    /// What an address in the mapping needs added to it to be the one where its page
    /// belongs, in two's complement. A private page belongs where it was first, and `mremap`
    /// does not change that: parent and child have a page that they share at one place, though
    /// not at one address. 0 for a mapping that is where it was made, or was moved before it had
    /// a page (`vma_start_anon_pgoff`, `linear_anon_page_index`).
    pub(crate) fn home_offset(&self) -> u64 {
        self.home_offset
    }

    /// `mremap` moves the mapping from `from` to `to`, and its pages belong where they did.
    pub(crate) fn move_from(&mut self, from: u64, to: u64) {
        self.home_offset = self.home_offset.wrapping_add(from).wrapping_sub(to);
    }

    /// The mapping never had a page, so those that come belong where it is now (`copy_vma`).
    pub(crate) fn settle_here(&mut self) {
        self.home_offset = 0;
    }

    /// Logical prefix length. This is NOT the number of allocated slots.
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    pub fn allocated_slots(&self) -> usize {
        self.blocks.iter().map(|block| block.slots.len()).sum()
    }

    /// Heap payload retained by the block directory, including spare capacity.
    pub fn metadata_bytes(&self) -> usize {
        self.blocks.capacity() * core::mem::size_of::<Block>()
            + self
                .blocks
                .iter()
                .map(|block| block.slots.capacity() * core::mem::size_of::<PhysAddr>())
                .sum::<usize>()
    }

    /// The place of page `index`: the start of its bucket, and the slot there.
    fn place(&self, index: usize) -> (usize, usize) {
        let at = index + self.head;
        (at / BLOCK_PAGES * BLOCK_PAGES, at % BLOCK_PAGES)
    }

    fn block_position(&self, bucket: usize) -> Result<usize, usize> {
        self.blocks.binary_search_by_key(&bucket, |b| b.first)
    }

    pub fn get(&self, index: usize) -> Option<&PhysAddr> {
        if index >= self.len {
            return None;
        }
        let (bucket, slot) = self.place(index);
        Some(
            self.block_position(bucket)
                .ok()
                .and_then(|block| self.blocks[block].slots.get(slot))
                .filter(|slot| !is_entry(**slot))
                .unwrap_or(&ZERO),
        )
    }

    /// The swap entry that page `index` has in the place of a frame.
    pub(crate) fn swap_entry(&self, index: usize) -> Option<SwapPte> {
        if self.entries == 0 || index >= self.len {
            return None;
        }
        let (bucket, slot) = self.place(index);
        let block = &self.blocks[self.block_position(bucket).ok()?];
        SwapPte::decode(block.slots.get(slot)?.raw())
    }

    /// Page `index`, whose frame was taken out of its slot just now, is in swap, and the slot
    /// holds `entry` from here on.
    pub(crate) fn keep_swap_entry(&mut self, index: usize, entry: SwapPte) {
        let slot = (self.get_mut(index)).expect("a page that had a frame has a slot");
        assert_eq!(slot.raw(), 0, "a swap entry in the place of a frame");
        *slot = PhysAddr::new(entry.encode());
        self.entries += 1;
    }

    /// Take the swap entry of page `index` out of its slot, which is empty then.
    pub(crate) fn take_swap_entry(&mut self, index: usize) -> Option<SwapPte> {
        let entry = self.swap_entry(index)?;
        let (bucket, slot) = self.place(index);
        let block = self.block_position(bucket).ok()?;
        self.blocks[block].slots[slot] = ZERO;
        self.entries -= 1;
        Some(entry)
    }

    /// How many pages have their swap entry here.
    pub(crate) fn swap_entry_count(&self) -> usize {
        self.entries
    }

    /// Those of the pages `first..end` that have, in ascending order, and the entries.
    pub(crate) fn swap_entries(
        &self,
        first: usize,
        end: usize,
    ) -> impl Iterator<Item = (usize, SwapPte)> + '_ {
        let end = if self.entries == 0 { first } else { end };
        self.raw_chunks(first, end).flat_map(|(first, slots)| {
            (slots.iter().enumerate())
                .filter_map(move |(i, slot)| Some((first + i, SwapPte::decode(slot.raw())?)))
        })
    }

    /// Those of the pages `first..end` that have a slot, in ascending order, and what it
    /// holds.
    pub(crate) fn slots(
        &self,
        first: usize,
        end: usize,
    ) -> impl Iterator<Item = (usize, Slot)> + '_ {
        self.raw_chunks(first, end).flat_map(|(first, slots)| {
            (slots.iter().enumerate()).map(move |(i, slot)| (first + i, Slot::of(*slot)))
        })
    }

    pub fn first(&self) -> Option<&PhysAddr> {
        self.get(0)
    }
    pub fn last(&self) -> Option<&PhysAddr> {
        self.len.checked_sub(1).and_then(|i| self.get(i))
    }

    /// Prepare the block before publishing a frame or entering an external
    /// fault handler. Failure leaves both contents and logical length intact.
    pub fn reserve_slot(&mut self, index: usize) -> Result<(), BackingAllocError> {
        let len = index.checked_add(1).ok_or(BackingAllocError)?;
        len.checked_add(self.head).ok_or(BackingAllocError)?;
        let (bucket, within) = self.place(index);
        match self.block_position(bucket) {
            Ok(at) => {
                let block = &mut self.blocks[at];
                if block.slots.len() <= within {
                    #[cfg(any(test, feature = "kernel-test"))]
                    if core::mem::take(&mut self.fail_next_reserve) {
                        return Err(BackingAllocError);
                    }
                    block
                        .slots
                        .try_reserve(within + 1 - block.slots.len())
                        .map_err(|_| BackingAllocError)?;
                    block.slots.resize(within + 1, ZERO);
                }
            }
            Err(at) => {
                #[cfg(any(test, feature = "kernel-test"))]
                if core::mem::take(&mut self.fail_next_reserve) {
                    return Err(BackingAllocError);
                }
                let mut slots = Vec::new();
                slots
                    .try_reserve_exact(within + 1)
                    .map_err(|_| BackingAllocError)?;
                slots.resize(within + 1, ZERO);
                self.blocks.try_reserve(1).map_err(|_| BackingAllocError)?;
                self.blocks.insert(
                    at,
                    Block {
                        first: bucket,
                        slots,
                        given_up: Marks::default(),
                    },
                );
            }
        }
        self.len = self.len.max(len);
        Ok(())
    }

    /// The marks of the block with page `first`, and which of its slots is that of the page.
    fn marks(&self, first: usize) -> Option<(&AtomicU64, usize)> {
        let (bucket, slot) = self.place(first);
        let block = &self.blocks[self.block_position(bucket).ok()?];
        Some((&block.given_up.0, slot))
    }

    /// Those of the `pages` pages from `first` on, which lie in one chunk ([`Self::chunks`]),
    /// that the program gave up with `MADV_FREE` and that have no leaf which says so, the first
    /// one in the lowest bit. If a page has a leaf, that says it, and nothing counts here.
    pub(crate) fn given_up(&self, first: usize, pages: usize) -> u64 {
        self.marks(first).map_or(0, |(marks, slot)| {
            (marks.load(Ordering::Relaxed) & Marks::bits(slot, pages)) >> slot
        })
    }

    /// It is those that `which` names in the same way from now on, and none of the others.
    pub(crate) fn set_given_up(&self, first: usize, pages: usize, which: u64) {
        if let Some((marks, slot)) = self.marks(first) {
            let all = Marks::bits(slot, pages);
            let others = marks.load(Ordering::Relaxed) & !all;
            marks.store(others | ((which << slot) & all), Ordering::Relaxed);
        }
    }

    /// [`Self::given_up`] for pages that get a leaf, which says it from now on.
    pub(crate) fn take_given_up(&self, first: usize, pages: usize) -> u64 {
        let found = self.given_up(first, pages);
        if found != 0 {
            self.set_given_up(first, pages, 0);
        }
        found
    }

    /// [`Self::take_given_up`] for those of the pages from `first` on that have a frame in
    /// `slots`. The others get no leaf now.
    pub(crate) fn take_given_up_in(&self, first: usize, slots: &[PhysAddr]) -> u64 {
        let found = self.given_up(first, slots.len());
        let mut left = found;
        let mut taken = 0;
        while left != 0 {
            let page = left.trailing_zeros() as usize;
            if slots[page].raw() != 0 {
                taken |= 1 << page;
            }
            left &= left - 1;
        }
        if taken != 0 {
            self.set_given_up(first, slots.len(), found & !taken);
        }
        taken
    }

    /// None of the pages is given up, as far as this knows.
    pub(crate) fn forget_given_up(&self) {
        for block in &self.blocks {
            block.given_up.0.store(0, Ordering::Relaxed);
        }
    }

    /// Page `index` is in the frame at `to` from now on. It is the same page.
    pub(crate) fn move_frame(&mut self, index: usize, to: PhysAddr) {
        let given_up = self.given_up(index, 1);
        *(self.get_mut(index)).expect("a page that has a frame has a slot") = to;
        self.set_given_up(index, 1, given_up);
    }

    /// The slots of the `pages` pages of `other` from `from` on, which lie in one chunk, were
    /// copied to page `to` here. They take along what [`Self::given_up`] says.
    fn copy_given_up(&self, other: &Self, from: usize, to: usize, pages: usize) {
        let mut left = other.given_up(from, pages);
        while left != 0 {
            self.set_given_up(to + left.trailing_zeros() as usize, 1, 1);
            left &= left - 1;
        }
    }

    /// Mutate only an explicitly reserved block; never allocates. `None` as well for a slot
    /// that holds a swap entry, which no store may drop. The slot may get another page, which
    /// nobody gave up.
    pub fn get_mut(&mut self, index: usize) -> Option<&mut PhysAddr> {
        if index >= self.len {
            return None;
        }
        let (bucket, slot) = self.place(index);
        let at = self.block_position(bucket).ok()?;
        let block = &mut self.blocks[at];
        block.given_up.forget(slot, 1);
        (block.slots.get_mut(slot)).filter(|slot| !is_entry(**slot))
    }

    /// Allocated slots with their original virtual page indices. Missing
    /// blocks are skipped; callers must never enumerate these values to infer
    /// virtual offsets.
    pub fn indexed(&self) -> impl DoubleEndedIterator<Item = (usize, &PhysAddr)> + '_ {
        self.indexed_range(0, self.len)
    }

    pub fn indexed_range(
        &self,
        first: usize,
        end: usize,
    ) -> impl DoubleEndedIterator<Item = (usize, &PhysAddr)> + '_ {
        self.chunks(first, end)
            .flat_map(|(first, slots)| slots.iter().enumerate().map(move |(i, p)| (first + i, p)))
    }

    /// Bounded contiguous slices, paired with absolute region page offsets. A slot with a
    /// swap entry is in none of them, like one that is not there.
    pub fn chunks(
        &self,
        first: usize,
        end: usize,
    ) -> impl DoubleEndedIterator<Item = (usize, &[PhysAddr])> + '_ {
        let plain = self.entries == 0;
        self.raw_chunks(first, end)
            .flat_map(move |(first, slots)| Frames {
                first,
                slots,
                plain,
            })
    }

    /// [`Self::chunks`] with the slots that hold a swap entry.
    fn raw_chunks(
        &self,
        first: usize,
        end: usize,
    ) -> impl DoubleEndedIterator<Item = (usize, &[PhysAddr])> + '_ {
        let head = self.head;
        let (first, end) = (first.saturating_add(head), end.min(self.len) + head);
        let lo = self
            .blocks
            .partition_point(|b| b.first.saturating_add(b.slots.len()) <= first);
        let hi = if first < end {
            self.blocks.partition_point(|b| b.first < end).max(lo)
        } else {
            lo
        };
        self.blocks[lo..hi].iter().map(move |b| {
            let start = first.max(b.first);
            let last = end.min(b.first.saturating_add(b.slots.len()));
            (start - head, &b.slots[start - b.first..last - b.first])
        })
    }

    /// Logical-slot iterator, including implicit zeros. Use `indexed` or
    /// `chunks` for ownership/PTE walks so their cost tracks allocated blocks.
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = &PhysAddr> + ExactSizeIterator + '_ {
        (0..self.len).map(|i| self.get(i).unwrap())
    }

    pub fn truncate(&mut self, len: usize) {
        if len >= self.len {
            return;
        }
        self.len = len;
        let end = len + self.head;
        let keep = self.blocks.partition_point(|b| b.first < end);
        self.blocks.truncate(keep);
        if let Some(b) = self.blocks.last_mut() {
            let used = end.saturating_sub(b.first).min(b.slots.len());
            b.slots.truncate(used);
            b.given_up.forget(used, BLOCK_PAGES - used);
        }
        if self.entries != 0 {
            self.entries = self.swap_entries(0, len).count();
        }
    }

    pub fn clear(&mut self) {
        self.blocks.clear();
        self.len = 0;
        self.head = 0;
        self.entries = 0;
    }

    /// Put `pages` pages without a frame before the first one: what was page `i` is
    /// page `pages + i`. No slot moves and nothing is allocated, so a stack that grows
    /// page by page does not copy its backing each time.
    pub fn prepend(&mut self, pages: usize) {
        self.area_page = self.area_page.wrapping_sub(pages as u64);
        if self.len == 0 {
            // Without a slot all pages are lazy, and more of them are too.
            self.clear();
            return;
        }
        let head = (self.head + BLOCK_PAGES - pages % BLOCK_PAGES) % BLOCK_PAGES;
        // Whole buckets.
        let shift = pages + head - self.head;
        for block in &mut self.blocks {
            block.first += shift;
        }
        self.head = head;
        self.len += pages;
    }

    pub fn try_window(&self, first: usize, pages: usize) -> Result<Self, BackingAllocError> {
        let end = first.saturating_add(pages).min(self.len);
        let mut copy = Self::new();
        copy.area = self.area.clone();
        copy.area_page = self.area_page.wrapping_add(first as u64);
        copy.home_offset = self.home_offset;
        copy.len = end.saturating_sub(first);
        // An unaligned source block may straddle two destination blocks, and
        // neighboring source chunks may share the boundary block. Count the
        // distinct destination keys before allocating so aligned copies do
        // not retain twice the necessary metadata capacity.
        let mut count = 0usize;
        let mut previous = None;
        for (start, slots) in self.raw_chunks(first, end) {
            let lo = (start - first) / BLOCK_PAGES;
            let hi = (start - first + slots.len() - 1) / BLOCK_PAGES;
            count += usize::from(previous != Some(lo)) + usize::from(hi != lo);
            previous = Some(hi);
        }
        copy.blocks
            .try_reserve_exact(count)
            .map_err(|_| BackingAllocError)?;
        for (start, slots) in self.raw_chunks(first, end) {
            for (i, &p) in slots.iter().enumerate() {
                // Preserve reserved zero slots as well: fault claims and swap
                // slots can be in flight while metadata is split or cloned.
                let index = start + i - first;
                copy.reserve_slot(index)?;
                *copy.get_mut(index).unwrap() = p;
                copy.entries += usize::from(is_entry(p));
            }
            copy.copy_given_up(self, start, start - first, slots.len());
        }
        Ok(copy)
    }

    pub fn try_clone(&self) -> Result<Self, BackingAllocError> {
        let mut blocks = Vec::new();
        blocks
            .try_reserve_exact(self.blocks.len())
            .map_err(|_| BackingAllocError)?;
        for block in &self.blocks {
            let mut slots = Vec::new();
            slots
                .try_reserve_exact(block.slots.len())
                .map_err(|_| BackingAllocError)?;
            slots.extend_from_slice(&block.slots);
            blocks.push(Block {
                first: block.first,
                slots,
                given_up: block.given_up.clone(),
            });
        }
        Ok(Self {
            blocks,
            len: self.len,
            head: self.head,
            area: self.area.clone(),
            area_page: self.area_page,
            home_offset: self.home_offset,
            entries: self.entries,
            #[cfg(any(test, feature = "kernel-test"))]
            fail_next_reserve: false,
        })
    }

    /// Reserve for a dense append. Sparse copies must use `try_window` or
    /// `try_clone`, which reserve by allocated blocks rather than logical len.
    pub fn try_reserve(&mut self, additional: usize) -> Result<(), BackingAllocError> {
        let blocks = additional
            .checked_add(BLOCK_PAGES - 1)
            .ok_or(BackingAllocError)?
            / BLOCK_PAGES;
        self.blocks
            .try_reserve(blocks.saturating_add(usize::from(additional != 0)))
            .map_err(|_| BackingAllocError)
    }

    pub fn resize(&mut self, len: usize, value: PhysAddr) {
        if len <= self.len {
            self.truncate(len);
            return;
        }
        if value.raw() == 0 {
            self.len = len;
            return;
        }
        while self.len < len {
            self.push(value);
        }
    }

    pub fn push(&mut self, value: PhysAddr) {
        let index = self.len;
        if value.raw() != 0 {
            self.reserve_slot(index)
                .expect("region backing allocation failed");
            *self.get_mut(index).unwrap() = value;
        } else {
            self.len = self
                .len
                .checked_add(1)
                .expect("region backing length overflow");
        }
    }
}

impl From<Vec<PhysAddr>> for RegionBacking {
    fn from(phys: Vec<PhysAddr>) -> Self {
        Self::try_from_slice(&phys).expect("region backing allocation failed")
    }
}
impl FromIterator<PhysAddr> for RegionBacking {
    fn from_iter<T: IntoIterator<Item = PhysAddr>>(iter: T) -> Self {
        let mut backing = Self::new();
        for phys in iter {
            backing.push(phys);
        }
        backing
    }
}
impl Index<usize> for RegionBacking {
    type Output = PhysAddr;
    fn index(&self, index: usize) -> &PhysAddr {
        self.get(index).expect("region backing index out of bounds")
    }
}

impl core::ops::IndexMut<usize> for RegionBacking {
    fn index_mut(&mut self, index: usize) -> &mut PhysAddr {
        self.get_mut(index)
            .expect("region backing slot was not reserved")
    }
}
impl RegionBacking {
    pub fn append(&mut self, other: &mut Self) {
        let first = self.len;
        let end = first
            .checked_add(other.len)
            .expect("region backing length overflow");
        for (at, slots) in other.raw_chunks(0, other.len) {
            for (index, &p) in (first + at..).zip(slots) {
                self.reserve_slot(index)
                    .expect("region backing allocation failed");
                *self.get_mut(index).unwrap() = p;
            }
            self.copy_given_up(other, at, first + at, slots.len());
        }
        self.entries += other.entries;
        self.len = end;
        self.join_area(first, other);
        other.clear();
    }

    /// The pages of `other` come to page `at` of this one, which is of their area now if it
    /// was of none (`__vma_merge`, `dup_anon_vma`).
    fn join_area(&mut self, at: usize, other: &Self) {
        if self.area.peek() == 0 && other.area.peek() != 0 {
            self.area = other.area.clone();
            self.area_page = other.area_page.wrapping_sub(at as u64);
        }
    }

    /// Put `other`'s slots `pages` pages into this backing, at or past its
    /// end, where absent slots read as zero. On failure nothing changed.
    pub fn try_append_at(&mut self, pages: usize, other: &Self) -> Result<(), BackingAllocError> {
        let before = self.len;
        debug_assert!(before <= pages);
        for (at, slots) in other.raw_chunks(0, other.len) {
            for (index, &phys) in (pages + at..).zip(slots) {
                if self.reserve_slot(index).is_err() {
                    self.truncate(before);
                    return Err(BackingAllocError);
                }
                *self.get_mut(index).ok_or(BackingAllocError)? = phys;
            }
            self.copy_given_up(other, at, pages + at, slots.len());
        }
        self.entries += other.entries;
        if other.len != 0 {
            self.len = self.len.max(pages + other.len);
        }
        self.join_area(pages, other);
        Ok(())
    }

    /// [`Self::chunks`] to be changed. As with [`Self::get_mut`], these can be other pages
    /// after it.
    pub fn for_each_chunk_mut(
        &mut self,
        first: usize,
        end: usize,
        mut f: impl FnMut(usize, &mut [PhysAddr]),
    ) {
        let head = self.head;
        let plain = self.entries == 0;
        let (first, end) = (first.saturating_add(head), end.min(self.len) + head);
        for block in &mut self.blocks {
            let start = first.max(block.first);
            let last = end.min(block.first.saturating_add(block.slots.len()));
            if start < last {
                block.given_up.forget(start - block.first, last - start);
                let slots = &mut block.slots[start - block.first..last - block.first];
                let mut at = start - head;
                if plain {
                    f(at, slots);
                    continue;
                }
                for run in slots.chunk_by_mut(|a, b| is_entry(*a) == is_entry(*b)) {
                    let pages = run.len();
                    if !is_entry(run[0]) {
                        f(at, run);
                    }
                    at += pages;
                }
            }
        }
    }
}
#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;

    /// A page is in the same place in a copy, and in a piece that was cut off, moved or
    /// joined again. Two areas have no place in common.
    fn places_follow_the_pages() -> Result<(), &'static str> {
        let page = |n: u64| PhysAddr::new(n * 4096);
        let untouched = RegionBacking::new();
        untouched.share_area();
        if untouched.area.peek() != 0 {
            return Err("a mapping without a page has an area");
        }
        let parent: RegionBacking = (1..=8).map(page).collect();
        parent.share_area();
        let mut child = parent.try_clone().map_err(|_| "clone failed")?;
        let third = parent.anon_place(2);
        if child.anon_place(2) != third || child.anon_place(3) == third {
            return Err("a fork has the page in another place");
        }
        let mut tail = child.try_window(2, 6).map_err(|_| "split failed")?;
        if tail.anon_place(0) != third {
            return Err("a piece has the page in another place");
        }
        child.prepend(5);
        if child.anon_place(7) != third {
            return Err("a mapping that grew down has the page in another place");
        }
        let mut joined: RegionBacking = (1..=2).map(page).collect();
        joined.append(&mut tail);
        if joined.anon_place(2) != third {
            return Err("a joined piece has the page in another place");
        }
        let other: RegionBacking = (1..=8).map(page).collect();
        if other.anon_place(2) == third {
            return Err("two areas have one place");
        }
        Ok(())
    }

    /// A page belongs to the same address in a copy, and in a piece that was cut off or moved.
    fn homes_follow_the_pages() -> Result<(), &'static str> {
        const FROM: u64 = 0x1000_0000;
        const TO: u64 = 0x3000_0000;
        let pages = || (1..=8).map(|n| PhysAddr::new(n * 4096));
        let home = |backing: &RegionBacking, at: u64| at.wrapping_add(backing.home_offset());
        let mut parent: RegionBacking = pages().collect();
        if home(&parent, FROM) != FROM {
            return Err("a mapping that never moved is not at home");
        }
        parent.move_from(FROM, TO);
        let child = parent.try_clone().map_err(|_| "clone failed")?;
        let mut piece = child.try_window(2, 4).map_err(|_| "split failed")?;
        if home(&child, TO) != FROM || home(&piece, TO + 2 * 4096) != FROM + 2 * 4096 {
            return Err("a copy or a piece belongs somewhere else");
        }
        piece.prepend(1);
        if home(&piece, TO + 4096) != FROM + 4096 {
            return Err("a mapping that grew down belongs somewhere else");
        }
        piece.move_from(TO + 4096, FROM + 4096);
        if piece.home_offset() != 0 {
            return Err("a piece that came back is not at home");
        }
        parent.settle_here();
        if home(&parent, TO) != TO {
            return Err("a mapping without a page belongs where it was");
        }
        Ok(())
    }
    #[test]
    fn region_backing_homes_follow_the_pages() {
        homes_follow_the_pages().unwrap();
    }
    #[cfg(feature = "kernel-test")]
    fn smoke_region_backing_homes_follow_the_pages() -> narf_kernel_test::TestResult {
        match homes_follow_the_pages() {
            Ok(()) => narf_kernel_test::TestResult::Pass,
            Err(why) => narf_kernel_test::TestResult::Fail(why),
        }
    }
    #[cfg(feature = "kernel-test")]
    narf_kernel_test::kernel_test_in!(
        "memory/region_backing",
        smoke_region_backing_homes_follow_the_pages
    );
    #[cfg(feature = "kernel-test")]
    fn smoke_region_backing_places_follow_the_pages() -> narf_kernel_test::TestResult {
        match places_follow_the_pages() {
            Ok(()) => narf_kernel_test::TestResult::Pass,
            Err(why) => narf_kernel_test::TestResult::Fail(why),
        }
    }
    #[cfg(feature = "kernel-test")]
    narf_kernel_test::kernel_test_in!(
        "memory/region_backing",
        smoke_region_backing_places_follow_the_pages
    );

    fn distant_and_split() -> Result<(), &'static str> {
        let mut backing = RegionBacking::new();
        for i in [0, 63, 64, 65, 1 << 28] {
            backing.reserve_slot(i).map_err(|_| "reserve failed")?;
            *backing.get_mut(i).ok_or("reserved slot missing")? =
                PhysAddr::new((i as u64 + 1) * 4096);
        }
        if backing.allocated_slots() != 67 || backing.metadata_bytes() > 4096 {
            return Err("distant offset consumed proportional metadata");
        }
        if backing[1].raw() != 0 || backing[(1 << 28) - 1].raw() != 0 {
            return Err("absent block is not demand-zero");
        }
        let split = backing
            .try_window(63, 1 << 28)
            .map_err(|_| "split failed")?;
        let actual: Vec<_> = split
            .indexed()
            .filter(|(_, p)| p.raw() != 0)
            .map(|(i, p)| (i, p.raw()))
            .collect();
        let expected = [
            (0, 64 * 4096),
            (1, 65 * 4096),
            (2, 66 * 4096),
            ((1 << 28) - 63, ((1u64 << 28) + 1) * 4096),
        ];
        if actual != expected {
            return Err("unaligned split changed page offsets or frames");
        }
        for (first, end) in [(1, 1), (65, 64), (66, 66), ((1 << 28) + 1, (1 << 28) + 2)] {
            if backing.indexed_range(first, end).next().is_some() {
                return Err("empty interval produced a slot");
            }
        }
        let before = backing.try_clone().map_err(|_| "clone failed")?;
        if backing.reserve_slot(usize::MAX).is_ok() || backing != before {
            return Err("failed reservation mutated backing");
        }
        backing.fail_next_reserve = true;
        if backing.reserve_slot((1 << 28) + 64).is_ok() || backing != before {
            return Err("metadata allocation failure changed backing");
        }
        backing
            .reserve_slot((1 << 28) + 64)
            .map_err(|_| "reservation retry failed")?;
        // Publication into the reserved slot does not allocate, including
        // when a subsequent block reservation is configured to fail.
        backing.fail_next_reserve = true;
        *backing
            .get_mut((1 << 28) + 64)
            .ok_or("retry slot missing")? = PhysAddr::new(0x8000);
        if !backing.fail_next_reserve {
            return Err("publication allocated metadata");
        }
        backing.fail_next_reserve = false;
        backing.truncate(64);
        backing.resize(1 << 29, ZERO);
        if backing[64].raw() != 0 || backing[1 << 28].raw() != 0 || backing.allocated_slots() != 64
        {
            return Err("truncate/grow resurrected discarded backing");
        }
        Ok(())
    }

    /// Pages before the first one move the others up and nothing else.
    fn prepended_model() -> Result<(), &'static str> {
        let mut seed = 97u64;
        let mut backing = RegionBacking::new();
        let mut model: Vec<PhysAddr> = Vec::new();
        backing.prepend(5);
        if !backing.is_empty() {
            return Err("pages before none need a slot");
        }
        for round in 0..400usize {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            let i = (seed as usize >> 16) % (model.len() + 3);
            backing
                .reserve_slot(i)
                .map_err(|_| "prepended reserve failed")?;
            model.resize(model.len().max(i + 1), ZERO);
            let value = PhysAddr::new((round as u64 + 1) << 12);
            *backing.get_mut(i).ok_or("reserved slot missing")? = value;
            model[i] = value;
            let pages = [1, 1, 1, 63, 64, 65, 2][round % 7];
            let slots = backing.allocated_slots();
            backing.prepend(pages);
            drop(model.splice(0..0, core::iter::repeat_n(ZERO, pages)));
            if backing.allocated_slots() != slots {
                return Err("prepending allocated or lost slots");
            }
            if !backing.iter().eq(model.iter()) {
                return Err("prepended pages moved the others wrongly");
            }
            let named = |(i, p): (usize, &PhysAddr)| (p.raw() != 0).then_some((i, *p));
            let (first, end) = (model.len() / 5, model.len() - model.len() / 7);
            if !(backing.indexed_range(first, end).filter_map(named))
                .eq((first..end).zip(&model[first..end]).filter_map(named))
            {
                return Err("a range of a prepended backing is wrong");
            }
            let mut copy = backing.try_clone().map_err(|_| "clone failed")?;
            copy.for_each_chunk_mut(first, end, |at, slots| {
                for (i, slot) in slots.iter_mut().enumerate() {
                    if *slot == model[at + i] {
                        *slot = ZERO;
                    }
                }
            });
            if copy.indexed_range(first, end).any(|(_, p)| p.raw() != 0) {
                return Err("a chunk of a prepended backing is misplaced");
            }
            copy.truncate(first);
            if !copy.iter().eq(model[..first].iter()) {
                return Err("truncating a prepended backing cut elsewhere");
            }
            if round % 50 == 49 {
                let keep = model.len().min(40);
                backing.truncate(keep);
                model.truncate(keep);
            }
        }
        Ok(())
    }

    /// A swap entry stays with its page in every copy and piece, and no reader takes it for
    /// a frame.
    fn swap_entries_model() -> Result<(), &'static str> {
        let entry = |n: usize| SwapPte {
            swap_type: 3,
            offset: n as u64,
        };
        let is_kept = |n: usize| n.is_multiple_of(3) || (70..90).contains(&n);
        let page = |n: usize| PhysAddr::new((n as u64 + 1) << 12);
        let mut backing: RegionBacking = (0..200).map(page).collect();
        for n in (0..200).filter(|&n| is_kept(n)) {
            *backing.get_mut(n).ok_or("a frame has no slot")? = ZERO;
            backing.keep_swap_entry(n, entry(n));
        }
        // `backing` has the pages from `first` on at `at`, and nothing else.
        let holds = |backing: &RegionBacking, at: usize, first: usize, pages: usize| {
            let kept = (first..first + pages).filter(|&n| is_kept(n));
            let frames = |n: &usize| !is_kept(*n);
            let there = (first..first + pages).filter(frames);
            backing.swap_entry_count() == kept.clone().count()
                && (backing.swap_entries(0, backing.len()))
                    .eq(kept.clone().map(|n| (at + n - first, entry(n))))
                && kept.clone().all(|n| {
                    let index = at + n - first;
                    backing[index].raw() == 0 && backing.swap_entry(index) == Some(entry(n))
                })
                && (backing.indexed().filter(|(_, phys)| phys.raw() != 0))
                    .map(|(index, phys)| (index, *phys))
                    .eq(there.clone().map(|n| (at + n - first, page(n))))
                && (backing.indexed().rev().filter(|(_, phys)| phys.raw() != 0))
                    .map(|(index, _)| index)
                    .eq(there.rev().map(|n| at + n - first))
                && (backing.slots(at, at + pages)).all(|(_, slot)| slot != Slot::Empty)
        };
        if !holds(&backing, 0, 0, 200) {
            return Err("an entry is lost, or taken for a frame");
        }
        if backing.get_mut(0).is_some() {
            return Err("a store may drop an entry");
        }
        let copy = backing.try_clone().map_err(|_| "clone failed")?;
        let mut head = backing.try_window(0, 75).map_err(|_| "split failed")?;
        let mut tail = backing.try_window(75, 125).map_err(|_| "split failed")?;
        if !holds(&copy, 0, 0, 200) || !holds(&head, 0, 0, 75) || !holds(&tail, 0, 75, 125) {
            return Err("a piece has other entries");
        }
        let mut joined = head.try_clone().map_err(|_| "clone failed")?;
        joined.try_append_at(75, &tail).map_err(|_| "join failed")?;
        head.append(&mut tail);
        if !holds(&joined, 0, 0, 200) || !holds(&head, 0, 0, 200) || tail.swap_entry_count() != 0 {
            return Err("joined pieces have other entries");
        }
        head.prepend(7);
        if !holds(&head, 7, 0, 200) {
            return Err("pages before the first one moved the entries wrongly");
        }
        // Frames can be taken out between entries.
        joined.for_each_chunk_mut(0, 200, |_, slots| slots.fill(ZERO));
        if joined.indexed().any(|(_, phys)| phys.raw() != 0) || joined.swap_entry_count() == 0 {
            return Err("a frame stayed, or an entry went with the frames");
        }
        for n in 0..200 {
            if joined.take_swap_entry(n) != is_kept(n).then(|| entry(n)) {
                return Err("another entry came out");
            }
        }
        if joined.swap_entry_count() != 0
            || joined.slots(0, 200).any(|(_, slot)| slot != Slot::Empty)
        {
            return Err("something is left");
        }
        backing.truncate(80);
        if !holds(&backing, 0, 0, 80) {
            return Err("the entries behind a new end are still counted");
        }
        Ok(())
    }

    /// What is known of pages without a leaf goes along with a copy and with a piece, however
    /// that lies, and not to another page that comes to the slot.
    fn given_up_model() -> Result<(), &'static str> {
        const PAGES: usize = 200;
        let gave_up = |n: usize| matches!(n % 7, 0 | 3) || (60..70).contains(&n);
        let mut backing: RegionBacking = (1..=PAGES as u64)
            .map(|n| PhysAddr::new(n * 4096))
            .collect();
        for n in (0..PAGES).filter(|&n| gave_up(n)) {
            backing.set_given_up(n, 1, 1);
        }
        // Pages `first..first + pages` lie at `at`.
        let holds = |backing: &RegionBacking, at: usize, first: usize, pages: usize| {
            let right = |n: usize| (backing.given_up(at + n - first, 1) != 0) == gave_up(n);
            let mut chunks = backing.chunks(at, at + pages);
            (first..first + pages).all(right)
                && chunks.all(|(chunk, slots)| {
                    let marks = backing.given_up(chunk, slots.len());
                    (0..slots.len())
                        .all(|n| ((marks >> n) & 1 != 0) == (backing.given_up(chunk + n, 1) != 0))
                })
        };
        let copy = backing.try_clone().map_err(|_| "clone failed")?;
        let mut head = backing.try_window(0, 75).map_err(|_| "split failed")?;
        let mut tail = backing.try_window(75, 125).map_err(|_| "split failed")?;
        if !holds(&backing, 0, 0, PAGES)
            || !holds(&copy, 0, 0, PAGES)
            || !holds(&head, 0, 0, 75)
            || !holds(&tail, 0, 75, 125)
        {
            return Err("a copy or a piece says something else");
        }
        let mut joined = head.try_clone().map_err(|_| "clone failed")?;
        joined.try_append_at(75, &tail).map_err(|_| "join failed")?;
        head.append(&mut tail);
        head.prepend(7);
        if !holds(&joined, 0, 0, PAGES) || !holds(&head, 7, 0, PAGES) {
            return Err("joined pieces say something else");
        }
        // Page 63 is the last of its block, and page 64 the first of the next.
        for n in [63, 64] {
            if backing.take_given_up(n, 1) != 1 || backing.given_up(n, 1) != 0 {
                return Err("a page that got a leaf still says it here");
            }
        }
        if backing.given_up(65, 1) == 0 || backing.given_up(62, 1) == 0 {
            return Err("its neighbours do not say it any more");
        }
        *backing.get_mut(3).ok_or("no slot")? = PhysAddr::new(0x70_0000);
        joined.for_each_chunk_mut(60, 70, |_, slots| slots.fill(ZERO));
        joined.truncate(80);
        joined.resize(90, PhysAddr::new(0x70_0000));
        if backing.given_up(3, 1) != 0 || (60..70).chain(80..90).any(|n| joined.given_up(n, 1) != 0)
        {
            return Err("another page is taken for one that was given up");
        }
        Ok(())
    }

    fn dense_model() -> Result<(), &'static str> {
        let mut seed = 41u64;
        let mut backing = RegionBacking::new();
        let mut model = Vec::new();
        for _ in 0..1000 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            let i = (seed as usize >> 16) % 300;
            backing
                .reserve_slot(i)
                .map_err(|_| "model reserve failed")?;
            model.resize(model.len().max(i + 1), ZERO);
            let value = PhysAddr::new(seed & 0xFFFFF000);
            *backing.get_mut(i).ok_or("reserved model slot missing")? = value;
            model[i] = value;
            if !backing.iter().copied().eq(model.iter().copied()) {
                return Err("sparse values differ from dense model");
            }
            let first = i / 2;
            let copy = backing
                .try_window(first, i)
                .map_err(|_| "model split failed")?;
            if !copy
                .iter()
                .copied()
                .eq(model[first..(first + i).min(model.len())].iter().copied())
            {
                return Err("sparse split differs from dense model");
            }
            if i % 17 == 0 {
                backing.truncate(i);
                model.truncate(i);
            }
        }
        Ok(())
    }

    #[test]
    fn sparse_backing_distant_split() {
        distant_and_split().unwrap();
    }
    #[test]
    fn sparse_backing_dense_model() {
        dense_model().unwrap();
    }
    #[test]
    fn sparse_backing_prepended_model() {
        prepended_model().unwrap();
    }
    #[test]
    fn sparse_backing_swap_entries() {
        swap_entries_model().unwrap();
    }
    #[test]
    fn sparse_backing_given_up() {
        given_up_model().unwrap();
    }

    #[cfg(feature = "kernel-test")]
    fn smoke_sparse_backing_distant_split() -> narf_kernel_test::TestResult {
        match distant_and_split() {
            Ok(()) => narf_kernel_test::TestResult::Pass,
            Err(e) => narf_kernel_test::TestResult::Fail(e),
        }
    }
    #[cfg(feature = "kernel-test")]
    fn smoke_sparse_backing_dense_model() -> narf_kernel_test::TestResult {
        match dense_model() {
            Ok(()) => narf_kernel_test::TestResult::Pass,
            Err(e) => narf_kernel_test::TestResult::Fail(e),
        }
    }
    #[cfg(feature = "kernel-test")]
    narf_kernel_test::kernel_test_in!("memory", smoke_sparse_backing_distant_split);
    #[cfg(feature = "kernel-test")]
    narf_kernel_test::kernel_test_in!("memory", smoke_sparse_backing_dense_model);
    #[cfg(feature = "kernel-test")]
    fn smoke_sparse_backing_prepended_model() -> narf_kernel_test::TestResult {
        match prepended_model() {
            Ok(()) => narf_kernel_test::TestResult::Pass,
            Err(e) => narf_kernel_test::TestResult::Fail(e),
        }
    }
    #[cfg(feature = "kernel-test")]
    narf_kernel_test::kernel_test_in!("memory", smoke_sparse_backing_prepended_model);
    #[cfg(feature = "kernel-test")]
    fn smoke_sparse_backing_swap_entries() -> narf_kernel_test::TestResult {
        match swap_entries_model() {
            Ok(()) => narf_kernel_test::TestResult::Pass,
            Err(e) => narf_kernel_test::TestResult::Fail(e),
        }
    }
    #[cfg(feature = "kernel-test")]
    narf_kernel_test::kernel_test_in!("memory", smoke_sparse_backing_swap_entries);
    #[cfg(feature = "kernel-test")]
    fn smoke_sparse_backing_given_up() -> narf_kernel_test::TestResult {
        match given_up_model() {
            Ok(()) => narf_kernel_test::TestResult::Pass,
            Err(e) => narf_kernel_test::TestResult::Fail(e),
        }
    }
    #[cfg(feature = "kernel-test")]
    narf_kernel_test::kernel_test_in!("memory", smoke_sparse_backing_given_up);
}
