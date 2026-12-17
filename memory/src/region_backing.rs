// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Sparse physical backing indexed by blocks of virtual page offsets.
//!
//! The logical length records the prefix admitted by callers; absent blocks
//! inside that prefix read as zero. It never determines storage allocation.
//!
//! Beside its frame, each page offset has [`PageMarks`]: what Linux keeps in
//! the page's folio flags and in a swap or migration entry. NARF's leaves are
//! taken down and built anew from this table in many places, so what has to
//! outlive a leaf is recorded here.

use alloc::vec::Vec;
use core::ops::Index;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::PhysAddr;

const BLOCK_PAGES: usize = 64;
static ZERO: PhysAddr = PhysAddr::new(0);

/// State of one user page that outlives the leaf which maps it.
///
/// A present leaf has state of its own (the hardware's accessed and dirty
/// bits), and a page has a property if either the leaf or the mark says so,
/// as Linux asks for `pte_dirty(pte) || folio_test_dirty(folio)`. Who clears a
/// property therefore clears both, and who removes a leaf whose page stays
/// adds the leaf's state to the marks.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct PageMarks(u8);

impl PageMarks {
    pub const NONE: Self = Self(0);
    /// Referenced: `folio_test_young`.
    pub const YOUNG: Self = Self(1 << 0);
    /// Written, with no clean copy anywhere else: `folio_test_dirty`.
    pub const DIRTY: Self = Self(1 << 1);
    /// Written since the last `clear_refs` 4: `pte_soft_dirty` and
    /// `pte_swp_soft_dirty`. It has a meaning only in a region with
    /// `RegionPerms::SOFT_CLEAN`; without that flag every page counts as
    /// written (`VM_SOFTDIRTY`).
    pub const SOFT_DIRTY: Self = Self(1 << 2);
    /// `MADV_FREE` gave the contents up: `!folio_test_swapbacked`. A page that
    /// is dirty as well was written since, and stays.
    pub const LAZY_FREE: Self = Self(1 << 3);

    pub const ALL: Self = Self((1 << Self::KINDS) - 1);
    /// What a store leaves behind.
    pub const WRITTEN: Self = Self(Self::YOUNG.0 | Self::DIRTY.0 | Self::SOFT_DIRTY.0);

    const KINDS: usize = 4;

    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    #[inline]
    #[must_use]
    pub const fn with(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[inline]
    #[must_use]
    pub const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    /// The hardware's bits of a leaf.
    #[inline]
    pub const fn from_leaf(young: bool, dirty: bool) -> Self {
        Self(if young { Self::YOUNG.0 } else { 0 } | if dirty { Self::DIRTY.0 } else { 0 })
    }
}

impl core::fmt::Debug for PageMarks {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_set()
            .entries(
                [
                    (Self::YOUNG, "YOUNG"),
                    (Self::DIRTY, "DIRTY"),
                    (Self::SOFT_DIRTY, "SOFT_DIRTY"),
                    (Self::LAZY_FREE, "LAZY_FREE"),
                ]
                .iter()
                .filter(|(mark, _)| self.contains(*mark))
                .map(|(_, name)| name),
            )
            .finish()
    }
}

/// The marks of one block: a bitmap of its pages for each kind.
///
/// Atomic only so that who walks the leaves of a region, holding the region
/// lock but a shared reference, can record what it finds. The lock orders all
/// of it, so an update is a load and a store and costs no more than that.
#[derive(Debug, Default)]
struct BlockMarks([AtomicU64; PageMarks::KINDS]);

impl Clone for BlockMarks {
    fn clone(&self) -> Self {
        Self(core::array::from_fn(|kind| {
            AtomicU64::new(self.0[kind].load(Ordering::Relaxed))
        }))
    }
}

impl BlockMarks {
    #[inline]
    fn get(&self, within: usize) -> PageMarks {
        let mut marks = 0;
        for (kind, pages) in self.0.iter().enumerate() {
            marks |= ((pages.load(Ordering::Relaxed) >> within & 1) as u8) << kind;
        }
        PageMarks(marks)
    }

    /// Give every page in `pages` exactly the marks `add` of the kinds in
    /// `of`, and leave the other kinds alone.
    #[inline]
    fn assign(&self, pages: u64, of: PageMarks, add: PageMarks) {
        for (kind, bits) in self.0.iter().enumerate() {
            if of.0 >> kind & 1 != 0 {
                let old = bits.load(Ordering::Relaxed);
                let new = if add.0 >> kind & 1 != 0 {
                    old | pages
                } else {
                    old & !pages
                };
                if new != old {
                    bits.store(new, Ordering::Relaxed);
                }
            }
        }
    }

    fn is_empty(&self) -> bool {
        self.0
            .iter()
            .all(|pages| pages.load(Ordering::Relaxed) == 0)
    }
}

/// The marks beside one slice of [`RegionBacking::marked_chunks`], by offset in
/// that slice.
#[derive(Clone, Copy, Debug)]
pub struct ChunkMarks<'a> {
    marks: &'a BlockMarks,
    offset: usize,
}

impl ChunkMarks<'_> {
    #[inline]
    pub fn get(&self, index: usize) -> PageMarks {
        self.marks.get(self.offset + index)
    }
    #[inline]
    pub fn add(&self, index: usize, marks: PageMarks) {
        self.add_to(1 << index, marks);
    }
    #[inline]
    pub fn remove(&self, index: usize, marks: PageMarks) {
        self.remove_from(1 << index, marks);
    }

    /// The pages with the one mark `mark`: bit `i` for page `i` of the slice.
    /// Bits past the end of the slice mean nothing.
    #[inline]
    pub fn pages_with(&self, mark: PageMarks) -> u64 {
        debug_assert!(mark.0.is_power_of_two());
        self.marks.0[mark.0.trailing_zeros() as usize].load(Ordering::Relaxed) >> self.offset
    }
    /// [`Self::add`] for each page of such a set, which has to stay inside the
    /// slice.
    #[inline]
    pub fn add_to(&self, pages: u64, marks: PageMarks) {
        self.marks.assign(pages << self.offset, marks, marks);
    }
    /// [`Self::remove`] for each page of such a set.
    #[inline]
    pub fn remove_from(&self, pages: u64, marks: PageMarks) {
        self.marks
            .assign(pages << self.offset, marks, PageMarks::NONE);
    }
}

/// The bits `first..end` of a block's bitmap.
#[inline]
const fn page_mask(first: usize, end: usize) -> u64 {
    if end <= first {
        0
    } else {
        (u64::MAX >> (BLOCK_PAGES - (end - first))) << first
    }
}

#[derive(Clone, Debug)]
struct Block {
    first: usize,
    /// Only pages with a materialized slot have marks.
    marks: BlockMarks,
    /// Materialized prefix of this 64-page directory bucket. Keeping the
    /// payload variable-sized avoids retaining 512 bytes when a tiny VMA has
    /// faulted only one or two pages (stress-ng's mlock object is three pages
    /// with only its middle page resident).
    slots: Vec<PhysAddr>,
}

/// Allocation failure while preparing region backing metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackingAllocError;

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
                marks: BlockMarks::default(),
                slots: payload,
            };
            blocks.push(block);
        }
        Ok(Self {
            blocks,
            len: phys.len(),
            #[cfg(any(test, feature = "kernel-test"))]
            fail_next_reserve: false,
        })
    }

    /// Make the next slot reservation fail, as an allocation failure would.
    #[cfg(feature = "kernel-test")]
    pub(crate) fn fail_next_reserve_for_test(&mut self) {
        self.fail_next_reserve = true;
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

    fn block_position(&self, index: usize) -> Result<usize, usize> {
        self.blocks
            .binary_search_by_key(&(index / BLOCK_PAGES * BLOCK_PAGES), |b| b.first)
    }

    pub fn get(&self, index: usize) -> Option<&PhysAddr> {
        if index >= self.len {
            return None;
        }
        Some(
            self.block_position(index)
                .ok()
                .and_then(|block| self.blocks[block].slots.get(index % BLOCK_PAGES))
                .unwrap_or(&ZERO),
        )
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
        let within = index % BLOCK_PAGES;
        match self.block_position(index) {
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
                        first: index / BLOCK_PAGES * BLOCK_PAGES,
                        marks: BlockMarks::default(),
                        slots,
                    },
                );
            }
        }
        self.len = self.len.max(len);
        Ok(())
    }

    /// Mutate only an explicitly reserved block; never allocates. The marks
    /// stay, so this is for a page that keeps its identity in another frame
    /// (migration) and for one that goes; a new page comes in with
    /// [`Self::publish`].
    pub fn get_mut(&mut self, index: usize) -> Option<&mut PhysAddr> {
        if index >= self.len {
            return None;
        }
        let at = self.block_position(index).ok()?;
        self.blocks[at].slots.get_mut(index % BLOCK_PAGES)
    }

    /// The marks of the block of a materialized slot, and the slot's offset.
    fn slot_marks(&self, index: usize) -> Option<(&BlockMarks, usize)> {
        if index >= self.len {
            return None;
        }
        let at = self.block_position(index).ok()?;
        let within = index % BLOCK_PAGES;
        let block = &self.blocks[at];
        (within < block.slots.len()).then_some((&block.marks, within))
    }

    /// Put another page at `index`, with exactly `marks`. `false`, and nothing
    /// done, without a reserved slot; never allocates.
    pub fn publish(&mut self, index: usize, phys: PhysAddr, marks: PageMarks) -> bool {
        if index >= self.len {
            return false;
        }
        let Ok(at) = self.block_position(index) else {
            return false;
        };
        let within = index % BLOCK_PAGES;
        let block = &mut self.blocks[at];
        let Some(slot) = block.slots.get_mut(within) else {
            return false;
        };
        *slot = phys;
        block.marks.assign(1 << within, PageMarks(u8::MAX), marks);
        true
    }

    /// The marks of page `index`; none without a slot.
    #[inline]
    pub fn marks(&self, index: usize) -> PageMarks {
        self.slot_marks(index)
            .map_or(PageMarks::NONE, |(block, within)| block.get(within))
    }

    /// Add `marks` to page `index`. Nothing without a slot.
    #[inline]
    pub fn add_marks(&self, index: usize, marks: PageMarks) {
        if marks != PageMarks::NONE {
            if let Some((block, within)) = self.slot_marks(index) {
                block.assign(1 << within, marks, marks);
            }
        }
    }

    /// Add `marks` to a set of pages in one block: bit `i` of `pages` is the
    /// page `first + i`.
    pub fn add_marks_to(&self, first: usize, pages: u64, marks: PageMarks) {
        if let Some((block, within)) = self.slot_marks(first) {
            block.assign(pages << within, marks, marks);
        }
    }

    /// Take `marks` from page `index`.
    #[inline]
    pub fn remove_marks(&self, index: usize, marks: PageMarks) {
        if let Some((block, within)) = self.slot_marks(index) {
            block.assign(1 << within, marks, PageMarks::NONE);
        }
    }

    /// Give the pages `first..end` exactly the marks `add` of the kinds in
    /// `of`. Costs the allocated blocks, not the pages.
    pub fn assign_marks_range(&self, first: usize, end: usize, of: PageMarks, add: PageMarks) {
        let end = end.min(self.len);
        let from = self
            .blocks
            .partition_point(|block| block.first.saturating_add(block.slots.len()) <= first);
        for block in self.blocks[from..].iter().take_while(|b| b.first < end) {
            let lo = first.max(block.first);
            let hi = end.min(block.first + block.slots.len());
            if lo < hi {
                block
                    .marks
                    .assign(page_mask(lo - block.first, hi - block.first), of, add);
            }
        }
    }

    /// Add `marks` to every page.
    pub fn add_marks_range(&self, marks: PageMarks) {
        self.assign_marks_range(0, self.len, marks, marks);
    }

    /// Add the accessed and dirty state that the first `pages` pages have in
    /// `source` to the same pages here.
    pub fn add_marks_of(&self, source: &Self, pages: usize) {
        for mark in [PageMarks::YOUNG, PageMarks::DIRTY] {
            for (first, slots, marks) in source.marked_chunks(0, pages) {
                let mut with = marks.pages_with(mark) & page_mask(0, slots.len());
                while with != 0 {
                    self.add_marks(first + with.trailing_zeros() as usize, mark);
                    with &= with - 1;
                }
            }
        }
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

    /// Bounded contiguous slices, paired with absolute region page offsets.
    pub fn chunks(
        &self,
        first: usize,
        end: usize,
    ) -> impl DoubleEndedIterator<Item = (usize, &[PhysAddr])> + '_ {
        self.marked_chunks(first, end)
            .map(|(start, slots, _)| (start, slots))
    }

    /// [`Self::chunks`] with the marks of each slice.
    pub fn marked_chunks(
        &self,
        first: usize,
        end: usize,
    ) -> impl DoubleEndedIterator<Item = (usize, &[PhysAddr], ChunkMarks<'_>)> + '_ {
        let end = end.min(self.len);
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
            (
                start,
                &b.slots[start - b.first..last - b.first],
                ChunkMarks {
                    marks: &b.marks,
                    offset: start - b.first,
                },
            )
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
        let keep = self.blocks.partition_point(|b| b.first < len);
        self.blocks.truncate(keep);
        if let Some(b) = self.blocks.last_mut() {
            let used = len.saturating_sub(b.first).min(b.slots.len());
            b.slots.truncate(used);
            b.marks
                .assign(!page_mask(0, used), PageMarks(u8::MAX), PageMarks::NONE);
        }
    }

    pub fn clear(&mut self) {
        self.blocks.clear();
        self.len = 0;
    }

    pub fn try_window(&self, first: usize, pages: usize) -> Result<Self, BackingAllocError> {
        let end = first.saturating_add(pages).min(self.len);
        let mut copy = Self::new();
        copy.len = end.saturating_sub(first);
        // An unaligned source block may straddle two destination blocks, and
        // neighboring source chunks may share the boundary block. Count the
        // distinct destination keys before allocating so aligned copies do
        // not retain twice the necessary metadata capacity.
        let mut count = 0usize;
        let mut previous = None;
        for (start, slots) in self.chunks(first, end) {
            let lo = (start - first) / BLOCK_PAGES;
            let hi = (start - first + slots.len() - 1) / BLOCK_PAGES;
            count += usize::from(previous != Some(lo)) + usize::from(hi != lo);
            previous = Some(hi);
        }
        copy.blocks
            .try_reserve_exact(count)
            .map_err(|_| BackingAllocError)?;
        for (start, slots) in self.chunks(first, end) {
            for (i, &p) in slots.iter().enumerate() {
                // Preserve reserved zero slots as well: fault claims and swap
                // slots can be in flight while metadata is split or cloned.
                let index = start + i - first;
                copy.reserve_slot(index)?;
                *copy.get_mut(index).unwrap() = p;
            }
            copy.copy_marks(start - first, self, start, slots.len());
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
                marks: block.marks.clone(),
                slots,
            });
        }
        Ok(Self {
            blocks,
            len: self.len,
            #[cfg(any(test, feature = "kernel-test"))]
            fail_next_reserve: false,
        })
    }

    /// Copy the marks of `pages` pages from offset `from` of `source`, all in
    /// one of its blocks, to offset `to`, where the slots are reserved.
    fn copy_marks(&mut self, to: usize, source: &Self, from: usize, pages: usize) {
        let Ok(at) = source.block_position(from) else {
            return;
        };
        let marks = &source.blocks[at].marks;
        if marks.is_empty() {
            return;
        }
        for page in 0..pages {
            self.add_marks(to + page, marks.get((from + page) % BLOCK_PAGES));
        }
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
        for (i, &p) in other.indexed() {
            let index = first + i;
            self.reserve_slot(index)
                .expect("region backing allocation failed");
            *self.get_mut(index).unwrap() = p;
        }
        self.len = end;
        for block in &other.blocks {
            self.copy_marks(first + block.first, other, block.first, block.slots.len());
        }
        other.clear();
    }

    /// Put `other`'s pages at offset `at` on, not below this backing's
    /// length, with their marks, and take its logical length: the backing of
    /// a VMA that absorbs the one after it (`vma_merge_existing_range`).
    /// Reserved zero slots come along too, as fault claims and swap entries
    /// may be in flight for them. The cost is that of `other`'s allocated
    /// slots. All or nothing: on failure this backing is as it was.
    pub fn try_append_at(&mut self, at: usize, other: &Self) -> Result<(), BackingAllocError> {
        if other.len == 0 {
            return Ok(());
        }
        let end = at.checked_add(other.len).ok_or(BackingAllocError)?;
        let saved = self.len;
        debug_assert!(saved <= at);
        for (start, slots) in other.chunks(0, other.len) {
            for (i, &p) in slots.iter().enumerate() {
                let index = at + start + i;
                if self.reserve_slot(index).is_err() {
                    self.truncate(saved);
                    return Err(BackingAllocError);
                }
                if let Some(slot) = self.get_mut(index) {
                    *slot = p;
                }
            }
            self.copy_marks(at + start, other, start, slots.len());
        }
        self.len = self.len.max(end);
        Ok(())
    }

    pub fn for_each_chunk_mut(
        &mut self,
        first: usize,
        end: usize,
        mut f: impl FnMut(usize, &mut [PhysAddr]),
    ) {
        let end = end.min(self.len);
        for block in &mut self.blocks {
            let start = first.max(block.first);
            let last = end.min(block.first.saturating_add(block.slots.len()));
            if start < last {
                f(
                    start,
                    &mut block.slots[start - block.first..last - block.first],
                );
            }
        }
    }
}
#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;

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

    /// The marks follow their page through every copy, and a slot that another
    /// page takes, or that a shorter backing gives up, keeps none.
    fn marks_follow_pages() -> Result<(), &'static str> {
        const WRITTEN: PageMarks = PageMarks::WRITTEN;
        const LAZY: PageMarks = PageMarks::LAZY_FREE;
        let mut backing = RegionBacking::new();
        let pages = [
            (0, WRITTEN),
            (62, PageMarks::NONE),
            (63, PageMarks::YOUNG),
            (64, LAZY),
            (130, PageMarks::SOFT_DIRTY),
        ];
        for (i, marks) in pages {
            backing.reserve_slot(i).map_err(|_| "reserve failed")?;
            if !backing.publish(i, PhysAddr::new((i as u64 + 1) * 4096), marks) {
                return Err("a reserved slot took no page");
            }
        }
        if backing.publish(129 + 64, PhysAddr::new(4096), WRITTEN)
            || backing.marks(131) != PageMarks::NONE
        {
            return Err("a page or a mark without a slot");
        }
        let same = |copy: &RegionBacking, shift: usize| {
            pages
                .iter()
                .filter(|(i, _)| *i >= shift)
                .all(|(i, marks)| copy.marks(i - shift) == *marks)
        };
        if !same(&backing.try_clone().map_err(|_| "clone failed")?, 0) {
            return Err("a clone lost a mark");
        }
        for shift in [0, 1, 63, 64, 100] {
            let window = backing
                .try_window(shift, 200)
                .map_err(|_| "window failed")?;
            if !same(&window, shift) {
                return Err("a window lost or moved a mark");
            }
            let mut joined = backing.try_window(0, shift).map_err(|_| "window failed")?;
            joined.resize(shift, ZERO);
            let mut rest = window;
            joined.append(&mut rest);
            if !same(&joined, 0) || joined != backing {
                return Err("an append lost or moved a mark");
            }
        }
        backing.remove_marks(0, PageMarks::DIRTY);
        if backing.marks(0) != WRITTEN.without(PageMarks::DIRTY) {
            return Err("a mark did not go alone");
        }
        backing.add_marks(62, LAZY);
        backing.assign_marks_range(1, 64, WRITTEN, PageMarks::DIRTY);
        if backing.marks(0) != WRITTEN.without(PageMarks::DIRTY)
            || backing.marks(62) != LAZY.with(PageMarks::DIRTY)
            || backing.marks(63) != PageMarks::DIRTY
            || backing.marks(64) != LAZY
        {
            return Err("a range changed other pages or other marks");
        }
        backing.truncate(63);
        backing.reserve_slot(63).map_err(|_| "reserve failed")?;
        if backing.marks(63) != PageMarks::NONE || backing.marks(62) == PageMarks::NONE {
            return Err("a slot given up kept its marks");
        }
        if !backing.publish(62, PhysAddr::new(0x9000), PageMarks::NONE)
            || backing.marks(62) != PageMarks::NONE
        {
            return Err("a new page has the marks of the old one");
        }
        // Only what a leaf says too, and only for the pages asked for.
        let mut copy = RegionBacking::new();
        for i in [0, 1, 70, 130] {
            copy.reserve_slot(i).map_err(|_| "reserve failed")?;
        }
        let source = copy.try_clone().map_err(|_| "clone failed")?;
        source.add_marks_range(PageMarks::ALL);
        source.remove_marks(0, PageMarks::DIRTY);
        copy.add_marks(1, PageMarks::SOFT_DIRTY);
        copy.add_marks_of(&source, 100);
        if copy.marks(0) != PageMarks::YOUNG
            || copy.marks(1) != WRITTEN
            || copy.marks(70) != WRITTEN.without(PageMarks::SOFT_DIRTY)
            || copy.marks(130) != PageMarks::NONE
            || source.marks(130) != PageMarks::ALL
        {
            return Err("the state of another backing's pages came over wrong");
        }
        Ok(())
    }

    /// A backing appended at an offset past its own length keeps its pages,
    /// takes the other's pages, reserved zero slots and marks at their
    /// shifted offsets, and the other's logical length; an empty one changes
    /// nothing; a failed append leaves it as it was.
    fn append_at_offset() -> Result<(), &'static str> {
        let mut left = RegionBacking::new();
        left.reserve_slot(3).map_err(|_| "reserve failed")?;
        left.publish(3, PhysAddr::new(0x3000), PageMarks::YOUNG);
        let mut right = RegionBacking::new();
        let pages = [
            (0, PageMarks::SOFT_DIRTY),
            (63, PageMarks::DIRTY),
            (64, PageMarks::NONE),
        ];
        for (i, marks) in pages {
            right.reserve_slot(i).map_err(|_| "reserve failed")?;
            if i != 64 {
                right.publish(i, PhysAddr::new((i as u64 + 1) << 20), marks);
            }
        }
        right.resize(100, ZERO);
        let before = left.try_clone().map_err(|_| "clone failed")?;
        left.try_append_at(10, &RegionBacking::new())
            .map_err(|_| "an empty append failed")?;
        if left != before || left.len() != 4 {
            return Err("an empty append changed the backing");
        }
        left.fail_next_reserve = true;
        if left.try_append_at(10, &right).is_ok() || left != before || left.len() != 4 {
            return Err("a failed append changed the backing");
        }
        left.try_append_at(10, &right)
            .map_err(|_| "the append failed")?;
        if left.len() != 110
            || left[3] != PhysAddr::new(0x3000)
            || left.marks(3) != PageMarks::YOUNG
            || left[10] != PhysAddr::new(1 << 20)
            || left.marks(10) != PageMarks::SOFT_DIRTY
            || left[73] != PhysAddr::new(64 << 20)
            || left.marks(73) != PageMarks::DIRTY
            || !left
                .indexed()
                .any(|(index, phys)| index == 74 && *phys == ZERO)
        {
            return Err("the appended pages, slots or marks are not where they belong");
        }
        Ok(())
    }

    #[test]
    fn sparse_backing_append_at() {
        append_at_offset().unwrap();
    }
    #[cfg(feature = "kernel-test")]
    fn smoke_sparse_backing_append_at() -> narf_kernel_test::TestResult {
        match append_at_offset() {
            Ok(()) => narf_kernel_test::TestResult::Pass,
            Err(e) => narf_kernel_test::TestResult::Fail(e),
        }
    }
    #[cfg(feature = "kernel-test")]
    narf_kernel_test::kernel_test_in!("memory", smoke_sparse_backing_append_at);

    #[test]
    fn sparse_backing_marks() {
        marks_follow_pages().unwrap();
    }
    #[test]
    fn sparse_backing_distant_split() {
        distant_and_split().unwrap();
    }
    #[test]
    fn sparse_backing_dense_model() {
        dense_model().unwrap();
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
    fn smoke_sparse_backing_marks() -> narf_kernel_test::TestResult {
        match marks_follow_pages() {
            Ok(()) => narf_kernel_test::TestResult::Pass,
            Err(e) => narf_kernel_test::TestResult::Fail(e),
        }
    }
    #[cfg(feature = "kernel-test")]
    narf_kernel_test::kernel_test_in!("memory", smoke_sparse_backing_marks);
    #[cfg(feature = "kernel-test")]
    narf_kernel_test::kernel_test_in!("memory", smoke_sparse_backing_distant_split);
    #[cfg(feature = "kernel-test")]
    narf_kernel_test::kernel_test_in!("memory", smoke_sparse_backing_dense_model);
}
