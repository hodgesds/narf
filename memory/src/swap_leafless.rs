// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.4): mm/rmap.c (`try_to_unmap_one`), mm/memory.c
// (`copy_nonpresent_pte`, `zap_nonpresent_ptes`), mm/swapfile.c (`unuse_pte_range`).

//! Pages in swap that have no leaf for their swap entry.
//!
//! A fork gives the child the pages of its parent without a leaf, and mostly without a page
//! table, and `PROT_NONE` takes the leaf of a page away. Linux has a present entry in the page
//! table for both, and puts the swap entry there. Here the record of the frame of such a page
//! ([`crate::region_backing`]) holds the entry instead. Every holder of a private page has that
//! slot, as it has the entry of its page table on Linux, so a page that nobody touched goes to
//! swap without a new page table for anybody, however many have it, and nothing is allocated for
//! that while memory is short.
//!
//! The entry is a holder of its slot in swap like one in a leaf. It moves, is cut and is copied
//! with the record of the frames, and whoever drops a part of that drops the entries with
//! [`AddressSpace::discard_swap_range`]. Who needs the page has it put into the leaf first
//! ([`AddressSpace::settle_entry`]). From there on it is a swapped-out page like any other, with
//! a record in `swap_pages`. A page has either that or an entry here, and never both.
//!
//! All of this is under the region lock.

use super::{demand_map_error, AddressSpace, AddressSpaceError, RegionTable, SwapPageState};
use crate::region_backing::{RegionBacking, Slot};
use crate::swap::{SwapPte, SwapSlot};
use crate::{VirtAddr, PAGE_SIZE};

/// Slots and mappings that [`RegionTable::next_kept`] goes through at once.
const LOOK: usize = 4096;
/// Entries that are handled at once. They lie on the stack of a fork, a fault or an exit.
pub(super) const BATCH: usize = 32;

impl RegionTable {
    /// The swap entry that the page at `va` has in the place of its frame.
    pub(super) fn kept_entry(&self, va: u64) -> Option<SwapPte> {
        if !self.keeps_entries {
            return None;
        }
        let region = self.containing(va)?;
        region
            .phys
            .swap_entry(((va - region.base.as_u64()) >> 12) as usize)
    }

    /// Whether the page at `va` is in swap, or on its way there or back.
    pub(super) fn in_swap(&self, va: u64) -> bool {
        self.swap_pages.contains_key(&va) || self.kept_entry(va).is_some()
    }

    /// [`Self::in_swap`] for any page of `[lo, hi)`.
    pub(super) fn any_in_swap(&self, lo: u64, hi: u64) -> bool {
        self.swap_pages.range(lo..hi).next().is_some() || self.kept_entries(lo, hi).next().is_some()
    }

    /// The pages of `[lo, hi)` that have their swap entry in the place of their frame, in
    /// ascending order.
    fn kept_entries(&self, lo: u64, hi: u64) -> impl Iterator<Item = (u64, SwapPte)> + '_ {
        let from = (self.by_base.predecessor_or_equal(lo)).map_or(lo, |(base, _)| base);
        let end = if self.keeps_entries { hi } else { from };
        self.by_base
            .range(from, end)
            .flat_map(move |(base, entry)| {
                let first = (lo.saturating_sub(base) / PAGE_SIZE) as usize;
                let last = (end - base).div_ceil(PAGE_SIZE) as usize;
                (entry.region.phys.swap_entries(first, last))
                    .map(move |(index, entry)| (base + index as u64 * PAGE_SIZE, entry))
            })
    }

    /// How many pages have their swap entry in the place of their frame.
    pub(super) fn kept_entry_count(&mut self) -> usize {
        if !self.keeps_entries {
            return 0;
        }
        let kept = |region: &super::Region| region.phys.swap_entry_count();
        let count: usize = self.iter().map(kept).sum();
        self.keeps_entries = count != 0;
        count
    }

    /// The first page of `[*cursor, hi)` with a swap entry in the place of its frame, and the
    /// entry, if `wanted` takes it. `*cursor` moves behind that page. Without one it moves behind
    /// what this went through, and is `hi` at the end.
    pub(super) fn next_kept(
        &self,
        cursor: &mut u64,
        hi: u64,
        wanted: impl Fn(SwapPte) -> bool,
    ) -> Option<(u64, SwapPte)> {
        if !self.keeps_entries {
            *cursor = hi;
        }
        if *cursor >= hi {
            return None;
        }
        let start = *cursor;
        let from = (self.by_base.predecessor_or_equal(start)).map_or(start, |(base, _)| base);
        let mut left = LOOK;
        for (base, entry) in self.by_base.range(from, hi) {
            let phys = &entry.region.phys;
            if left == 0 {
                *cursor = base.max(start);
                return None;
            }
            left -= 1;
            if phys.swap_entry_count() == 0 {
                continue;
            }
            let first = (start.saturating_sub(base) / PAGE_SIZE) as usize;
            let last = (hi - base).div_ceil(PAGE_SIZE) as usize;
            for (index, slot) in phys.slots(first, last) {
                let va = base + index as u64 * PAGE_SIZE;
                if left == 0 {
                    *cursor = va;
                    return None;
                }
                left -= 1;
                if let Slot::Entry(entry) = slot {
                    if wanted(entry) {
                        *cursor = va + PAGE_SIZE;
                        return Some((va, entry));
                    }
                }
            }
        }
        *cursor = hi;
        None
    }

    /// The page at `va`, whose frame was taken out of its record just now, is in swap with
    /// `entry`.
    pub(super) fn keep_entry(&mut self, va: u64, entry: SwapPte) {
        self.keeps_entries = true;
        let region = (self.containing_backing_mut(va)).expect("a page in swap has a mapping");
        let index = ((va - region.base.as_u64()) >> 12) as usize;
        region.phys.keep_swap_entry(index, entry);
    }

    /// Take the swap entry of the page at `va` out of the place of its frame.
    fn take_kept(&mut self, va: u64) -> Option<SwapPte> {
        let region = self.containing_backing_mut(va)?;
        let index = ((va - region.base.as_u64()) >> 12) as usize;
        region.phys.take_swap_entry(index)
    }
}

/// Drop the references that `entries` have to their slots in swap.
fn discard(entries: &mut [SwapPte]) {
    let mut slots = [SwapSlot::NONE; BATCH];
    crate::swap::swap_discard_batch_noalloc(entries, &mut slots);
}

/// `copy_nonpresent_pte` for the swap entries in `copy`, the record of a mapping that a fork
/// gives to its child: each slot in swap gets a reference more. Without memory for that they are
/// all taken out of `copy`.
#[inline(never)]
pub(super) fn duplicate_entries(copy: &mut RegionBacking) -> Result<(), AddressSpaceError> {
    let mut entries = [SwapPte::NONE; BATCH];
    let mut from = 0;
    loop {
        let mut count = 0;
        let mut next = from;
        for (index, entry) in copy.swap_entries(from, copy.len()).take(BATCH) {
            entries[count] = entry;
            count += 1;
            next = index + 1;
        }
        if count == 0 {
            return Ok(());
        }
        if crate::swap::swap_duplicate_batch(&entries[..count]).is_err() {
            drop_entries(copy, from);
            return Err(AddressSpaceError::AllocationFailed);
        }
        from = next;
    }
}

/// Take all swap entries out of `copy`. Those of the pages below `owned` have a reference to
/// their slots, which goes.
#[inline(never)]
fn drop_entries(copy: &mut RegionBacking, owned: usize) {
    let mut entries = [SwapPte::NONE; BATCH];
    let mut count = 0;
    let mut from = 0;
    loop {
        let next = copy.swap_entries(from, copy.len()).next();
        let Some((index, _)) = next else {
            break;
        };
        from = index + 1;
        let entry = copy.take_swap_entry(index);
        if let Some(entry) = entry.filter(|_| index < owned) {
            entries[count] = entry;
            count += 1;
        }
        if count == BATCH {
            discard(&mut entries);
            count = 0;
        }
    }
    discard(&mut entries[..count]);
}

impl AddressSpace {
    /// The swap entry of the page at `va`, if that is in swap, and not on its way there or back.
    pub(super) fn swap_entry(&self, table: &RegionTable, va: u64) -> Option<SwapPte> {
        match table.swap_pages.get(&va) {
            None => table.kept_entry(va),
            Some(SwapPageState::Swapped) => {
                crate::swap::swap_entry_at(self.root, VirtAddr::new(va))
            }
            Some(_) => None,
        }
    }

    /// How many bytes of `[base, base + len)` there are up to the end of the last page of it
    /// that is in swap, 0 without one.
    pub fn swapped_extent(&self, base: VirtAddr, len: u64) -> u64 {
        let lo = base.as_u64();
        let hi = lo.saturating_add(len);
        let (mut kept, mut cursor) = (None, lo);
        while cursor < hi {
            // The program decides how much there is to go through, and the lock keeps interrupts
            // off.
            let table = self.regions.lock();
            for _ in 0..BATCH {
                let Some((va, _)) = table.next_kept(&mut cursor, hi, |_| true) else {
                    break;
                };
                kept = Some(va);
            }
        }
        let table = self.regions.lock();
        let recorded = (table.swap_pages.range(lo..hi).next_back()).map(|(&va, _)| va);
        recorded.max(kept).map_or(0, |va| va + PAGE_SIZE - lo)
    }

    /// If the page at `va` has its swap entry in the place of its frame, put that into the leaf
    /// of the page, with the record of a swapped-out page. This may build page tables, for which
    /// the address space is charged.
    #[inline(never)]
    pub(super) fn settle_entry(
        &self,
        table: &mut RegionTable,
        va: u64,
    ) -> Result<(), AddressSpaceError> {
        let Some(entry) = table.kept_entry(va) else {
            return Ok(());
        };
        // SAFETY: the region lock keeps this live root and the mapping, and everybody else from
        // the leaf of the page.
        unsafe {
            crate::leaf::install_swap_leaf(
                self.root,
                VirtAddr::new(va),
                entry.encode(),
                &self._memory,
            )
        }
        .map_err(demand_map_error)?;
        table.take_kept(va);
        table.swap_pages.insert(va, SwapPageState::Swapped);
        Ok(())
    }

    /// The part of [`Self::discard_swap_range`] for pages that have their swap entry in the
    /// place of their frame.
    #[cold]
    #[inline(never)]
    pub(super) fn discard_kept_entries(regions: &mut RegionTable, lo: u64, hi: u64) {
        let mut pages = [0u64; BATCH];
        let mut entries = [SwapPte::NONE; BATCH];
        let mut from = lo;
        loop {
            let mut count = 0;
            for (va, _) in regions.kept_entries(from, hi).take(BATCH) {
                pages[count] = va;
                count += 1;
            }
            for (va, entry) in pages[..count].iter().zip(&mut entries) {
                *entry = (regions.take_kept(*va)).expect("found under the same lock");
            }
            discard(&mut entries[..count]);
            if count < BATCH {
                return;
            }
            from = pages[count - 1] + PAGE_SIZE;
            // As in `discard_swap_batches`.
            narf_lib::sync::service_masked_work();
        }
    }
}
