// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What `mbind(2)` and `mseal(2)` record on parts of an address space, which
//! Linux keeps in its VMAs: ranges with a value, sorted by address and disjoint.
//! Setting a value joins neighbours that have the same one, as VMAs merge.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use narf_lib::sync::IrqSafeSpinLock;

/// A change had no memory, or would leave more ranges than an address space
/// may have mappings (`vm.max_map_count`): `ENOMEM`, as a VMA split is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RangeMapFull;

/// `(start, end, value)` for each range `[start, end)`.
#[derive(Debug)]
pub(crate) struct RangeMap<T> {
    ranges: Vec<(u64, u64, T)>,
}

impl<T: Copy + PartialEq> RangeMap<T> {
    pub(crate) const fn new() -> Self {
        Self { ranges: Vec::new() }
    }

    pub(crate) fn len(&self) -> usize {
        self.ranges.len()
    }

    /// Where the ranges that have a part of `[start, end)` are.
    fn span(&self, start: u64, end: u64) -> core::ops::Range<usize> {
        let first = self.ranges.partition_point(|range| range.1 <= start);
        let last = self.ranges.partition_point(|range| range.0 < end);
        first..last.max(first)
    }

    /// The value at `at`.
    pub(crate) fn at(&self, at: u64) -> Option<T> {
        let range = self.ranges[self.span(at, at.saturating_add(1))].first()?;
        Some(range.2)
    }

    /// The ranges that have a part of `[start, end)`, whole.
    pub(crate) fn overlapping(&self, start: u64, end: u64) -> &[(u64, u64, T)] {
        &self.ranges[self.span(start, end)]
    }

    /// Give `[start, end)` the value.
    pub(crate) fn set(&mut self, start: u64, end: u64, value: T) -> Result<(), RangeMapFull> {
        let most = narf_memory::max_map_count();
        self.replace(start, end, Some(value), most)
    }

    /// Add ranges that overlap none in the map. They are not joined with those
    /// on either side.
    pub(crate) fn add(&mut self, parts: Vec<(u64, u64, T)>) -> Result<(), RangeMapFull> {
        if (self.ranges.len() + parts.len()) as u64 > narf_memory::max_map_count() {
            return Err(RangeMapFull);
        }
        self.ranges
            .try_reserve(parts.len())
            .map_err(|_| RangeMapFull)?;
        self.ranges.extend(parts);
        self.ranges.sort_unstable_by_key(|range| range.0);
        Ok(())
    }

    /// The mapping at `bottom` now starts at `new_bottom`, and its value with it.
    /// That needs no room, as it is one range with what was there.
    pub(crate) fn grow_down(&mut self, bottom: u64, new_bottom: u64) {
        if let Some(value) = self.at(bottom) {
            let _ = self.replace(new_bottom, bottom, Some(value), u64::MAX);
        }
    }

    /// Take `[start, end)` out. A cut that has no memory for the second part
    /// takes that part out too.
    pub(crate) fn remove(&mut self, start: u64, end: u64) {
        if self.replace(start, end, None, u64::MAX).is_err() {
            for range in &mut self.ranges {
                if range.0 < start && end < range.1 {
                    range.1 = start;
                }
            }
        }
    }

    /// Make `[start, end)` have `value`. Changes nothing on an error.
    fn replace(
        &mut self,
        mut start: u64,
        mut end: u64,
        value: Option<T>,
        most: u64,
    ) -> Result<(), RangeMapFull> {
        if start >= end {
            return Ok(());
        }
        let mut span = self.span(start, end);
        let mut head = (self.ranges[span.clone()].first().copied())
            .filter(|range| range.0 < start)
            .map(|range| (range.0, start, range.2));
        let mut tail = (self.ranges[span.clone()].last().copied())
            .filter(|range| end < range.1)
            .map(|range| (end, range.1, range.2));
        if let Some(value) = value {
            // Join it with what is on either side of it.
            if head.is_none() && span.start > 0 && self.ranges[span.start - 1].1 == start {
                span.start -= 1;
                head = Some(self.ranges[span.start]);
            }
            if tail.is_none() && self.ranges.get(span.end).is_some_and(|next| next.0 == end) {
                tail = Some(self.ranges[span.end]);
                span.end += 1;
            }
            if let Some(before) = head.filter(|range| range.2 == value) {
                start = before.0;
                head = None;
            }
            if let Some(after) = tail.filter(|range| range.2 == value) {
                end = after.1;
                tail = None;
            }
        }
        let mut parts = [(0, 0, None); 3];
        let mut count = 0;
        let middle = value.map(|value| (start, end, value));
        for (from, to, value) in [head, middle, tail].into_iter().flatten() {
            parts[count] = (from, to, Some(value));
            count += 1;
        }
        let added = count.saturating_sub(span.len());
        if added != 0 {
            if (self.ranges.len() + added) as u64 > most {
                return Err(RangeMapFull);
            }
            self.ranges.try_reserve(added).map_err(|_| RangeMapFull)?;
        }
        // The entries that are there take the first parts; what is left over
        // on either side goes in after them, or out.
        let mut index = span.start;
        for &(from, to, value) in &parts[..count] {
            let Some(value) = value else { continue };
            if index < span.end {
                self.ranges[index] = (from, to, value);
            } else {
                self.ranges.insert(index, (from, to, value));
            }
            index += 1;
        }
        if index < span.end {
            self.ranges.drain(index..span.end);
        }
        Ok(())
    }

    /// Change the value of every range wholly inside `[start, end)`.
    pub(crate) fn update_inside(&mut self, start: u64, end: u64, change: impl Fn(&mut T)) {
        let span = self.span(start, end);
        for range in &mut self.ranges[span] {
            if start <= range.0 && range.1 <= end {
                change(&mut range.2);
            }
        }
    }

    /// An empty map with room for `count` ranges.
    fn with_room(count: usize) -> Result<Self, RangeMapFull> {
        let mut ranges = Vec::new();
        ranges.try_reserve_exact(count).map_err(|_| RangeMapFull)?;
        Ok(Self { ranges })
    }

    /// The map without the parts in `holes`, which are in address order.
    fn without(self, holes: &[(u64, u64)]) -> Result<Self, RangeMapFull> {
        if holes.is_empty() {
            return Ok(self);
        }
        let mut copy = Self::with_room(self.ranges.len())?.ranges;
        let mut keep = |from: u64, to: u64, value: T| -> Result<(), RangeMapFull> {
            if from < to {
                copy.try_reserve(1).map_err(|_| RangeMapFull)?;
                copy.push((from, to, value));
            }
            Ok(())
        };
        let mut holes = holes.iter().copied().peekable();
        for &(start, end, value) in &self.ranges {
            let mut from = start;
            while let Some(&(low, high)) = holes.peek() {
                if low >= end {
                    break;
                }
                keep(from, low, value)?;
                from = from.max(high);
                if high > end {
                    break;
                }
                holes.next();
            }
            keep(from, end, value)?;
        }
        Ok(Self { ranges: copy })
    }
}

/// Every address space's map, by its identity.
pub(crate) type RangeMaps<T> = IrqSafeSpinLock<Option<BTreeMap<u64, RangeMap<T>>>>;

/// `dup_mmap`: give a fork child what `maps` has for the parent, except for the
/// mappings in `withheld`, which it does not get. The caller holds the parent's
/// VMA transaction.
pub(crate) fn fork<T: Copy + PartialEq>(
    maps: &RangeMaps<T>,
    parent_id: u64,
    child_id: u64,
    withheld: &[(u64, u64)],
) -> Result<(), RangeMapFull> {
    let count = |maps: &Option<BTreeMap<u64, RangeMap<T>>>| {
        let map = maps.as_ref().and_then(|maps| maps.get(&parent_id));
        map.map_or(0, RangeMap::len)
    };
    let room = count(&maps.lock());
    if room == 0 || parent_id == child_id {
        return Ok(());
    }
    // Not under the lock, which keeps interrupts out.
    let mut copy = RangeMap::with_room(room)?;
    if let Some(map) = maps.lock().as_ref().and_then(|maps| maps.get(&parent_id)) {
        copy.ranges
            .try_reserve(map.len())
            .map_err(|_| RangeMapFull)?;
        copy.ranges.extend_from_slice(&map.ranges);
    }
    let copy = copy.without(withheld)?;
    maps.lock()
        .get_or_insert_with(BTreeMap::new)
        .insert(child_id, copy);
    Ok(())
}

mod tests {
    use super::RangeMap;
    use alloc::vec::Vec;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// Whatever the order of changes, the map says what a value for each
    /// address says, in as few ranges as that needs.
    fn smoke_range_map_is_exact_and_joined() -> TestResult {
        const ADDRESSES: u64 = 24;
        let mut map = RangeMap::new();
        let mut model = [None; ADDRESSES as usize];
        let mut state = 0x2545_F491_4F6C_DD1Du64;
        for _ in 0..800 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let start = state % ADDRESSES;
            let end = start + 1 + (state >> 8) % (ADDRESSES - start);
            let value = (state >> 16) % 3;
            let new = (value != 0).then_some(value);
            match new {
                Some(value) if map.set(start, end, value).is_err() => {
                    return TestResult::Fail("a small map was full");
                }
                Some(_) => {}
                None => map.remove(start, end),
            }
            for at in start..end {
                model[at as usize] = new;
            }
            if (0..ADDRESSES).any(|at| map.at(at) != model[at as usize]) {
                return TestResult::Fail("the map does not say what was set last");
            }
            let runs = (0..ADDRESSES as usize)
                .filter(|&at| model[at].is_some() && (at == 0 || model[at - 1] != model[at]))
                .count();
            if map.len() != runs {
                return TestResult::Fail("neighbours with one value were not joined");
            }
            let mut copy = RangeMap::new();
            copy.ranges.extend_from_slice(&map.ranges);
            let Ok(copy) = copy.without(&[(start, end)]) else {
                return TestResult::Fail("a small copy failed");
            };
            let wrong = |at: u64| {
                let inside = start <= at && at < end;
                copy.at(at) != model[at as usize].filter(|_| !inside)
            };
            if (0..ADDRESSES).any(wrong) {
                return TestResult::Fail("the copy does not lack exactly the hole");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/range_map", smoke_range_map_is_exact_and_joined);

    /// Repeated changes of the same pages do not make the map grow, and one
    /// that would go over the limit is refused with the map as it was.
    fn smoke_range_map_has_a_limit() -> TestResult {
        let mut map = RangeMap::new();
        for page in [4u64, 0, 2, 4, 0] {
            if map.replace(page, page + 1, Some(1u8), 3).is_err() {
                return TestResult::Fail("a range within the limit was refused");
            }
        }
        if map.len() != 3 || map.replace(6, 7, Some(1), 3).is_ok() || map.at(6).is_some() {
            return TestResult::Fail("a range over the limit was added");
        }
        if map.replace(1, 2, Some(1), 3).is_err() || map.len() != 2 {
            return TestResult::Fail("a range that joins two was refused at the limit");
        }
        let ranges: Vec<_> = map.overlapping(0, 8).iter().map(|r| (r.0, r.1)).collect();
        if ranges != [(0, 3), (4, 5)] {
            return TestResult::Fail("the ranges are not the ones that were set");
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/range_map", smoke_range_map_has_a_limit);
}
