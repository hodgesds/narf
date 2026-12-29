// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Per-domain IOVA allocator.
//!
//! A simplified Linux `drivers/iommu/iova.c` (`struct iova_domain`):
//! allocations are page-frame ranges, searched top-down from a caller
//! limit (`__alloc_and_insert_iova_range`), using cached search positions,
//! and size-aligned to the next
//! power of two when asked (`alloc_iova(.., size_aligned = true)`, the
//! mode `iommu_dma_alloc_iova` always uses). The rbtree becomes a
//! sorted arena vec of ranges; the per-CPU rcache is not modelled.
//!
//! **No reuse before IOTLB invalidation completes.** The allocator itself
//! only frees what it is told to; the ordering lives in
//! [`crate::iommu::IommuDomain`], which frees an IOVA only after its PTEs
//! are cleared AND the backend's IOTLB flush + completion wait returned
//! (Linux `__iommu_dma_unmap`: `iommu_unmap_fast` → `iommu_iotlb_sync` →
//! `iommu_dma_free_iova`). A range whose flush failed is never freed
//! ([`IovaAllocator::quarantine`]) — a stale IOTLB entry could still
//! translate it.

extern crate alloc;

use narf_lib::tcb_arena::TcbVec;

const DMA32_PFN: u64 = u32::MAX as u64 >> 12;

/// Linux iovad->{cached_node,cached32_node,max32_alloc_size}, represented by
/// scalar bounds so removing/merging a tree entry cannot leave a stale node.
/// Reference: Linux b90c984d615e, drivers/iommu/iova.c
/// __alloc_and_insert_iova_range and __cached_rbnode_{insert,delete}_update.
#[derive(Debug, Clone, Copy)]
struct SearchCache {
    /// Exclusive upper bound of the next downward search.
    upper: u64,
    /// A complete failed search, reusable until a range is freed. Alignment
    /// matters: failure of an aligned request cannot reject an unaligned one.
    failed: Option<(u64, u64, bool)>,
}

/// Lifecycle of one allocated range. A range is claimed
/// (`Pending`) under the domain paging lock, its page-table leaves
/// and hardware publication happen with that lock released, and only
/// then is it `Live`. Teardown claims it again (`TearingDown`)
/// before the lock is released for the invalidation wait, so a
/// concurrent unmap of the same IOVA cannot double-teardown and a
/// concurrent map cannot reuse the IOVA until the flush completed
/// and the range is freed. `Quarantined` is terminal: the flush did
/// not complete, so the IOVA is never reused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RangeState {
    Pending,
    Live,
    TearingDown,
    Quarantined,
    /// Never allocated: addresses that something else decodes, or a
    /// firmware-mandated identity range.
    Reserved,
}

/// IOVA page-frame allocator for one translation domain.
#[derive(Debug, Clone)]
pub struct IovaAllocator {
    /// First allocatable pfn (Linux `iovad->start_pfn`; pfn 0 is never
    /// handed out so a zero DMA address stays an obvious bug).
    start_pfn: u64,
    /// One past the last pfn the domain's page table can translate.
    end_pfn: u64,
    /// Live, pending, tearing-down, quarantined and reserved
    /// ranges: `(pfn_lo, pfn_hi, state)` (hi inclusive), sorted
    /// by `pfn_lo`.
    ranges: TcbVec<(u64, u64, RangeState)>,
    /// Ranges parked forever because their invalidation did not complete.
    quarantined: u64,
    /// Separate cursors for PCI's initial 32-bit search and wider mappings.
    search: [SearchCache; 2],
    #[cfg(feature = "kernel-test")]
    search_steps: u64,
}

impl IovaAllocator {
    /// Allocator over `[start_pfn, end_pfn)`. `start_pfn` is clamped to 1
    /// (Linux `init_iova_domain` with `start_pfn >= 1`).
    pub fn new(start_pfn: u64, end_pfn: u64) -> Self {
        Self {
            start_pfn: start_pfn.max(1),
            end_pfn,
            ranges: TcbVec::new(),
            quarantined: 0,
            search: [
                SearchCache {
                    upper: end_pfn.min(DMA32_PFN + 1),
                    failed: None,
                },
                SearchCache {
                    upper: end_pfn,
                    failed: None,
                },
            ],
            #[cfg(feature = "kernel-test")]
            search_steps: 0,
        }
    }

    fn insert_range(&mut self, lo: u64, hi: u64, state: RangeState) {
        let at = self.ranges.partition_point(|&(l, _, _)| l < lo);
        if at < self.ranges.len() && self.ranges[at].0 == lo {
            self.ranges[at].1 = hi;
            self.ranges[at].2 = state;
        } else {
            self.ranges.insert(at, (lo, hi, state));
        }
    }

    fn remove_range(&mut self, lo: u64) -> Option<(u64, RangeState)> {
        let at = self.ranges.binary_search_by_key(&lo, |&(l, _, _)| l).ok()?;
        let (_, hi, state) = self.ranges.remove(at);
        Some((hi, state))
    }

    fn get_range(&self, lo: u64) -> Option<(u64, RangeState)> {
        let at = self.ranges.binary_search_by_key(&lo, |&(l, _, _)| l).ok()?;
        let (_, hi, state) = self.ranges[at];
        Some((hi, state))
    }

    fn get_range_mut(&mut self, lo: u64) -> Option<(&mut u64, &mut RangeState)> {
        let at = self.ranges.binary_search_by_key(&lo, |&(l, _, _)| l).ok()?;
        let (_, hi, state) = &mut self.ranges[at];
        Some((hi, state))
    }

    /// Permanently reserve `[pfn_lo, pfn_hi]` (Linux `reserve_iova`), e.g.
    /// the x86 MSI doorbell window. Overlap with an existing range is
    /// merged into one reservation.
    pub fn reserve(&mut self, pfn_lo: u64, pfn_hi: u64) {
        if pfn_lo > pfn_hi {
            return;
        }
        let mut lo = pfn_lo;
        let mut hi = pfn_hi;
        while let Some(at) = self
            .ranges
            .iter()
            .position(|&(l, h, _)| l <= pfn_hi && h >= pfn_lo)
        {
            let (l, h, _) = self.ranges.remove(at);
            lo = lo.min(l);
            hi = hi.max(h);
        }
        self.insert_range(lo, hi, RangeState::Reserved);
    }

    /// [`Self::reserve`], unless a page of the range is in use: then `false`,
    /// and nothing changes. For a range that becomes known when the domain
    /// already has mappings.
    pub fn try_reserve(&mut self, pfn_lo: u64, pfn_hi: u64) -> bool {
        let used = self
            .ranges
            .iter()
            .any(|&(l, h, state)| l <= pfn_hi && h >= pfn_lo && state != RangeState::Reserved);
        if !used {
            self.reserve(pfn_lo, pfn_hi);
        }
        !used
    }

    /// Every published mapping, as its first pfn and its page count.
    pub(crate) fn live_ranges(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.ranges
            .iter()
            .filter(|&&(_, _, state)| state == RangeState::Live)
            .map(|&(lo, hi, _)| (lo, hi - lo + 1))
    }

    /// Allocate `pages` pfns whose last pfn is `<= limit_pfn`, highest
    /// fit below a cached cursor first, then retry above it if needed, as
    /// Linux does. With `size_aligned`, the start is aligned to
    /// `pages.next_power_of_two()` (Linux `iova_get_pad`-free variant of
    /// `__alloc_and_insert_iova_range`). Returns the first pfn.
    pub fn alloc(&mut self, pages: u64, limit_pfn: u64, size_aligned: bool) -> Option<u64> {
        if pages == 0 {
            return None;
        }
        let align = if size_aligned {
            pages.checked_next_power_of_two()?
        } else {
            1
        };
        let limit = limit_pfn.min(self.end_pfn.checked_sub(1)?);
        let index = usize::from(limit > DMA32_PFN);
        let cache = self.search[index];
        if cache
            .failed
            .is_some_and(|(failed_limit, failed_pages, aligned)| {
                limit <= failed_limit && pages >= failed_pages && (!aligned || size_aligned)
            })
        {
            return None;
        }
        let upper = cache.upper.min(limit + 1);
        let found = upper
            .checked_sub(1)
            .and_then(|top| self.alloc_from(pages, top, align))
            .or_else(|| {
                // A larger/aligned request may not fit below the cursor even
                // though a gap above it is usable. Never report exhaustion
                // until the complete caller-bounded window has been checked.
                (upper < limit + 1)
                    .then(|| self.alloc_from(pages, limit, align))
                    .flatten()
            });
        match found {
            Some(start) => self.search[index].upper = start,
            None => self.search[index].failed = Some((limit, pages, size_aligned)),
        }
        found
    }

    fn alloc_from(&mut self, pages: u64, limit: u64, align: u64) -> Option<u64> {
        // Walk gaps from the top down: each gap is (gap_lo, gap_hi).
        let mut gap_hi = limit;
        // Index of the last range with `lo <= limit`, walking down.
        let mut cursor = self.ranges.partition_point(|&(lo, _, _)| lo <= limit);
        // A range straddling `limit` caps the first gap below it.
        loop {
            #[cfg(feature = "kernel-test")]
            {
                self.search_steps += 1;
            }
            let (gap_lo, next_hi) = if cursor > 0 {
                let (lo, hi, _) = self.ranges[cursor - 1];
                if hi >= gap_hi {
                    // Range covers the top of the gap; move below it.
                    gap_hi = lo.checked_sub(1)?;
                    cursor -= 1;
                    continue;
                }
                (hi + 1, Some(lo))
            } else {
                (self.start_pfn, None)
            };
            if gap_hi >= gap_lo && gap_hi - gap_lo + 1 >= pages {
                let start = (gap_hi + 1 - pages) & !(align - 1);
                if start >= gap_lo && start >= self.start_pfn {
                    self.insert_range(start, start + pages - 1, RangeState::Pending);
                    return Some(start);
                }
            }
            let lo = next_hi?;
            cursor -= 1;
            gap_hi = lo.checked_sub(1)?;
        }
    }

    /// Reserve exactly `[pfn, pfn + pages)` for a caller-chosen IOVA.
    /// Fails when any page is already allocated, reserved or out of range.
    pub fn alloc_fixed(&mut self, pfn: u64, pages: u64) -> bool {
        let Some(last) = pfn.checked_add(pages).and_then(|e| e.checked_sub(1)) else {
            return false;
        };
        if pages == 0 || pfn < self.start_pfn || last >= self.end_pfn {
            return false;
        }
        let at = self.ranges.partition_point(|&(lo, _, _)| lo <= last);
        if at > 0 && self.ranges[at - 1].1 >= pfn {
            return false;
        }
        self.insert_range(pfn, last, RangeState::Pending);
        true
    }

    /// Free the range starting at `pfn` (Linux `free_iova`). The caller
    /// must already have completed IOTLB invalidation for it. Returns the
    /// freed page count, or `None` if `pfn` does not start a range.
    pub fn free(&mut self, pfn: u64) -> Option<u64> {
        let (hi, state) = self.remove_range(pfn)?;
        if matches!(state, RangeState::Quarantined | RangeState::Reserved) {
            // Terminal: put it back rather than recycle an IOVA whose
            // invalidation never completed, or that was never allocated.
            self.insert_range(pfn, hi, state);
            return None;
        }
        // Called only after completed invalidation. Move the cursor up so
        // higher released gaps are immediately reusable, and drop negative
        // search results because freeing can make a previously failed fit work.
        if pfn <= DMA32_PFN {
            self.search[0].upper = self.search[0]
                .upper
                .max(hi.saturating_add(1).min(DMA32_PFN + 1));
        }
        self.search[1].upper = self.search[1].upper.max(hi.saturating_add(1));
        for cache in &mut self.search {
            if cache.failed.is_some_and(|(limit, _, _)| pfn <= limit) {
                // Releasing a wide IOVA cannot make space in an exhausted
                // narrower window. Keep its failure cached during wide churn.
                cache.failed = None;
            }
        }
        Some(hi - pfn + 1)
    }

    /// Keep the range starting at `pfn` allocated forever: its IOTLB
    /// invalidation did not complete, so reuse could alias a stale
    /// translation. Returns the parked page count.
    pub fn quarantine(&mut self, pfn: u64) -> Option<u64> {
        let (hi, state) = self.get_range_mut(pfn)?;
        let pages = *hi - pfn + 1;
        if *state != RangeState::Quarantined {
            *state = RangeState::Quarantined;
            self.quarantined += pages;
        }
        Some(pages)
    }

    /// Mark a claimed (`Pending`) range `Live`: its leaves are
    /// installed and the backend publication completed. Returns
    /// `false` if the range is absent or not pending (a teardown
    /// claim won the race; the caller must tear its leaves down).
    pub fn mark_live(&mut self, pfn: u64) -> bool {
        match self.get_range_mut(pfn) {
            Some((_, state @ RangeState::Pending)) => {
                *state = RangeState::Live;
                true
            }
            _ => false,
        }
    }

    /// Claim a `Live` range for teardown, returning its page count.
    /// `None` when absent, still `Pending` (its map has not published
    /// yet — unmapping it would race that publication), already
    /// tearing down, or quarantined: the caller must not flush or
    /// free it again. The range stays allocated (unreusable) until
    /// [`Self::free`] or [`Self::quarantine`] after the invalidation.
    pub fn claim_teardown(&mut self, pfn: u64) -> Option<u64> {
        self.claim_teardown_from(pfn, false)
    }

    /// [`Self::claim_teardown`] for the map path's own rollback,
    /// which owns the `Pending` claim it is unwinding.
    pub fn claim_rollback(&mut self, pfn: u64) -> Option<u64> {
        self.claim_teardown_from(pfn, true)
    }

    fn claim_teardown_from(&mut self, pfn: u64, allow_pending: bool) -> Option<u64> {
        let (hi, state) = self.get_range_mut(pfn)?;
        match state {
            RangeState::Live => {
                *state = RangeState::TearingDown;
                Some(*hi - pfn + 1)
            }
            RangeState::Pending if allow_pending => {
                *state = RangeState::TearingDown;
                Some(*hi - pfn + 1)
            }
            _ => None,
        }
    }

    /// Pages parked by [`Self::quarantine`].
    pub fn quarantined_pages(&self) -> u64 {
        self.quarantined
    }

    /// Size in pages of the range starting at `pfn`.
    pub fn range_pages(&self, pfn: u64) -> Option<u64> {
        self.get_range(pfn).map(|(hi, _)| hi - pfn + 1)
    }

    /// Number of ranges (allocations + reservations).
    pub fn range_count(&self) -> usize {
        self.ranges.len()
    }

    #[cfg(feature = "kernel-test")]
    pub(crate) fn search_steps(&self) -> u64 {
        self.search_steps
    }
}
