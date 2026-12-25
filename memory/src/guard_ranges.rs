// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: mm/madvise.c (madvise_guard_install,
// madvise_guard_remove).

//! The pages of an address space that carry an `MADV_GUARD_INSTALL` marker.
//!
//! Linux has one page table entry per marker. Here a run of marked pages is one
//! entry, however long it is, so that a guard over a large empty reservation
//! costs as much as one over a page.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

/// Marked address ranges, by their page-aligned start, with their end. They
/// neither overlap nor touch.
#[derive(Clone, Debug, Default)]
pub(super) struct GuardRanges {
    by_start: BTreeMap<u64, u64>,
}

impl GuardRanges {
    pub(super) const fn new() -> Self {
        Self {
            by_start: BTreeMap::new(),
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.by_start.is_empty()
    }

    /// How many separate ranges there are.
    pub(super) fn len(&self) -> usize {
        self.by_start.len()
    }

    /// Whether `address` lies in a marked page.
    pub(super) fn contains(&self, address: u64) -> bool {
        self.by_start
            .range(..=address)
            .next_back()
            .is_some_and(|(_, &end)| address < end)
    }

    /// The marked parts of `[lo, hi)`, in order.
    pub(super) fn overlapping(&self, lo: u64, hi: u64) -> impl Iterator<Item = (u64, u64)> + '_ {
        let before = self
            .by_start
            .range(..lo)
            .next_back()
            .map(|(&start, &end)| (start, end));
        before
            .into_iter()
            .chain(
                self.by_start
                    .range(lo..hi.max(lo))
                    .map(|(&start, &end)| (start, end)),
            )
            .map(move |(start, end)| (start.max(lo), end.min(hi)))
            .filter(|(start, end)| start < end)
    }

    /// Every range, in order.
    pub(super) fn iter(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.by_start.iter().map(|(&start, &end)| (start, end))
    }

    /// Whether marking `[lo, hi)` makes an existing range longer, or changes
    /// nothing, rather than adding one.
    pub(super) fn joins(&self, lo: u64, hi: u64) -> bool {
        self.by_start
            .range(..=hi)
            .next_back()
            .is_some_and(|(_, &end)| end >= lo)
    }

    /// Whether unmarking `[lo, hi)` leaves a range on either side of it where
    /// there was one.
    pub(super) fn splits(&self, lo: u64, hi: u64) -> bool {
        self.by_start
            .range(..lo)
            .next_back()
            .is_some_and(|(_, &end)| end > hi)
    }

    /// Mark `[lo, hi)`.
    pub(super) fn insert(&mut self, lo: u64, hi: u64) {
        if lo >= hi {
            return;
        }
        let (mut lo, mut hi) = (lo, hi);
        if let Some((&start, &end)) = self.by_start.range(..lo).next_back() {
            if end >= lo {
                lo = start;
            }
        }
        while let Some((&start, &end)) = self.by_start.range(lo..=hi).next() {
            hi = hi.max(end);
            self.by_start.remove(&start);
        }
        self.by_start.insert(lo, hi);
    }

    /// Unmark `[lo, hi)`, and call `took` with each part that was marked.
    fn remove_with(&mut self, lo: u64, hi: u64, mut took: impl FnMut(u64, u64)) {
        if lo >= hi {
            return;
        }
        if let Some((&start, &end)) = self.by_start.range(..lo).next_back() {
            if end > lo {
                self.by_start.insert(start, lo);
                if end > hi {
                    self.by_start.insert(hi, end);
                }
                took(lo, end.min(hi));
            }
        }
        while let Some((&start, &end)) = self.by_start.range(lo..hi).next() {
            self.by_start.remove(&start);
            if end > hi {
                self.by_start.insert(hi, end);
            }
            took(start, end.min(hi));
        }
    }

    /// Unmark `[lo, hi)`.
    pub(super) fn remove(&mut self, lo: u64, hi: u64) {
        self.remove_with(lo, hi, |_, _| {});
    }

    /// Unmark `[lo, hi)` and return the parts that were marked.
    pub(super) fn take(&mut self, lo: u64, hi: u64) -> Vec<(u64, u64)> {
        let mut taken = Vec::new();
        self.remove_with(lo, hi, |start, end| taken.push((start, end)));
        taken
    }
}

mod tests {
    use super::GuardRanges;
    use alloc::vec::Vec;
    use narf_kernel_test::{kernel_test_in, TestResult};

    const PAGE: u64 = 0x1000;

    /// The ranges after any order of marking and unmarking are the pages that
    /// were marked last, in as few ranges as there can be.
    fn smoke_memory_guard_ranges_merge_and_split() -> TestResult {
        const PAGES: u64 = 24;
        let mut ranges = GuardRanges::new();
        let mut model = [false; PAGES as usize];
        let mut state = 0x2545_F491_4F6C_DD1Du64;
        for step in 0..600 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let first = state % PAGES;
            let last = (first + 1 + (state >> 20) % 6).min(PAGES);
            let (lo, hi) = (first * PAGE, last * PAGE);
            let mark = (state >> 40) & 1 == 0;
            let before = ranges.len();
            let (joins, splits) = (ranges.joins(lo, hi), ranges.splits(lo, hi));
            if mark {
                ranges.insert(lo, hi);
                if ranges.len() > before + usize::from(!joins) {
                    return TestResult::Fail("marking added a range it said it would not");
                }
            } else {
                let taken: u64 = ranges.take(lo, hi).iter().map(|(a, b)| b - a).sum();
                let marked = model[first as usize..last as usize]
                    .iter()
                    .filter(|marked| **marked)
                    .count() as u64;
                if taken != marked * PAGE {
                    return TestResult::Fail("unmarking did not return what was marked");
                }
                if ranges.len() > before + usize::from(splits) {
                    return TestResult::Fail("unmarking added a range it said it would not");
                }
            }
            model[first as usize..last as usize].fill(mark);
            for page in 0..PAGES {
                if ranges.contains(page * PAGE + step % PAGE) != model[page as usize] {
                    return TestResult::Fail("a page has the wrong mark");
                }
            }
            let runs = (0..PAGES as usize)
                .filter(|&page| model[page] && (page == 0 || !model[page - 1]))
                .count();
            if ranges.len() != runs || ranges.iter().any(|(a, b)| a >= b) {
                return TestResult::Fail("neighbouring marks are not one range");
            }
            let window: Vec<(u64, u64)> = ranges.overlapping(lo, hi).collect();
            let covered: u64 = window.iter().map(|(a, b)| b - a).sum();
            if covered != if mark { hi - lo } else { 0 } {
                return TestResult::Fail("the marks of a window are wrong");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("memory", smoke_memory_guard_ranges_merge_and_split);
}
