// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! Linear map over a [`TcbVec`]: the GPU registries' replacement
//! for heap `BTreeMap`/`HashMap` tables (#5565).
//!
//! A `BTreeMap` node allocated while a driver domain is current
//! is keyed to that domain, and a FRAME/syscall reader faults on
//! it once scopes narrow. There is no arena-allocator seam for
//! the alloc-crate maps, so cross-domain GPU tables (GEM handle
//! tables, VM entity receipts, fault/queue registries) are
//! linear tables in the TCB arena instead — the same trade the
//! scheduler authority registry made. Lookup is O(n) over live
//! entries; these are control-path tables (ioctl handle lookup,
//! registration), not per-page or per-job hot paths, and the
//! entry counts are bounded by open files / cards / contexts.
//! Insertion order is preserved, which handle-table walks that
//! relied on `BTreeMap` key order do not need: handles are
//! allocated monotonically, so insertion order is key order for
//! every table migrated here.

use alloc::vec::Vec;
use narf_lib::sync::{IrqSafeSpinLock, IrqSafeSpinLockGuard};
use narf_lib::tcb_arena::TcbVec;

/// A table whose rows lie in one [`TcbVec`], for [`make_room`].
pub(crate) trait Rows {
    type Row;
    fn rows(&mut self) -> &mut TcbVec<Self::Row>;
}

impl<T> Rows for TcbVec<T> {
    type Row = T;
    fn rows(&mut self) -> &mut TcbVec<T> {
        self
    }
}

impl<K, V> Rows for TcbMap<K, V> {
    type Row = (K, V);
    fn rows(&mut self) -> &mut TcbVec<(K, V)> {
        &mut self.entries
    }
}

impl<K, V> Rows for TcbSortedMap<K, V> {
    type Row = (K, V);
    fn rows(&mut self) -> &mut TcbVec<(K, V)> {
        &mut self.entries
    }
}

/// Room for `additional` more rows in a table that a program fills and a
/// spinlock guards. Memory allocated under a spinlock has to come from free
/// contiguous pages, which a long table may not find, so the larger table is
/// allocated with the lock free and the rows move over under it.
///
/// Another caller may use the room first: under the lock, the table's own
/// `try_reserve` tells, and the caller makes room again.
pub(crate) fn make_room<M: Rows>(table: &IrqSafeSpinLock<M>, additional: usize) -> Result<(), ()> {
    loop {
        let (need, wanted) = {
            let mut held = table.lock();
            let rows = held.rows();
            let need = rows.len().checked_add(additional).ok_or(())?;
            if need <= rows.capacity() {
                return Ok(());
            }
            (need, need.max(rows.capacity().saturating_mul(2)))
        };
        let mut larger = TcbVec::new();
        larger
            .try_reserve_exact(wanted)
            .or_else(|()| larger.try_reserve_exact(need))?;
        let mut held = table.lock();
        let rows = held.rows();
        // The table grew meanwhile: look again.
        if rows.len().saturating_add(additional) > larger.capacity() {
            continue;
        }
        larger.append(rows);
        core::mem::swap(rows, &mut larger);
        // `larger` is the empty old table now, freed after the lock.
        drop(held);
        return Ok(());
    }
}

/// Lock a table that a program fills, with room for `additional` more rows
/// ([`make_room`]): adding them does not allocate.
pub(crate) fn lock_with_room<M: Rows>(
    table: &IrqSafeSpinLock<M>,
    additional: usize,
) -> Result<IrqSafeSpinLockGuard<'_, M>, ()> {
    loop {
        make_room(table, additional)?;
        let mut held = table.lock();
        // Another caller may have used the room.
        if held.rows().try_reserve(additional).is_ok() {
            return Ok(held);
        }
    }
}

/// A list of what a spinlock guards, in a buffer allocated with the lock
/// free: `count` says how much room `fill` needs.
pub(crate) fn snapshot<M, T>(
    table: &IrqSafeSpinLock<M>,
    count: impl Fn(&M) -> usize,
    fill: impl Fn(&M, &mut Vec<T>),
) -> Vec<T> {
    loop {
        let room = count(&table.lock());
        let mut list = Vec::with_capacity(room);
        let held = table.lock();
        // More came meanwhile: `list` would grow under the lock.
        if count(&held) > list.capacity() {
            continue;
        }
        fill(&held, &mut list);
        return list;
    }
}

/// A sorted copy of `keys`, to look them up under a lock.
// Only the amdgpu and intel CPU mappings move frames.
#[allow(dead_code)]
pub(crate) fn sorted(keys: &[u64]) -> Result<Vec<u64>, ()> {
    let mut sorted = Vec::new();
    sorted.try_reserve_exact(keys.len()).map_err(|_| ())?;
    sorted.extend_from_slice(keys);
    sorted.sort_unstable();
    Ok(sorted)
}

/// Arena-backed linear map. See the module docs.
pub struct TcbMap<K, V> {
    entries: TcbVec<(K, V)>,
}

// Map-parity surface; not every method has a caller yet.
#[allow(dead_code)]
impl<K, V> TcbMap<K, V> {
    pub const fn new() -> Self {
        Self {
            entries: TcbVec::new(),
        }
    }

    /// Room for `additional` more keys, or an error where there is no memory
    /// for them. For a map that a program fills, before [`Self::insert`].
    pub fn try_reserve(&mut self, additional: usize) -> Result<(), ()> {
        self.entries.try_reserve(additional)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        self.entries.iter().map(|(k, v)| (k, v))
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = (&K, &mut V)> {
        self.entries.iter_mut().map(|(k, v)| (&*k, v))
    }

    pub fn keys(&self) -> impl Iterator<Item = &K> {
        self.entries.iter().map(|(k, _)| k)
    }

    pub fn values(&self) -> impl Iterator<Item = &V> {
        self.entries.iter().map(|(_, v)| v)
    }

    pub fn values_mut(&mut self) -> impl Iterator<Item = &mut V> {
        self.entries.iter_mut().map(|(_, v)| v)
    }

    /// Whether the backing buffer is arena-backed (test/census
    /// witness; see `TcbVec::is_arena_backed`).
    pub fn is_arena_backed(&self) -> bool {
        self.entries.is_arena_backed()
    }
}

// Map-parity surface; not every method has a caller yet.
#[allow(dead_code)]
impl<K: PartialEq, V> TcbMap<K, V> {
    fn position(&self, key: &K) -> Option<usize> {
        self.entries.iter().position(|(k, _)| k == key)
    }

    pub fn get(&self, key: &K) -> Option<&V> {
        self.position(key).map(|at| &self.entries[at].1)
    }

    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        let at = self.position(key)?;
        Some(&mut self.entries[at].1)
    }

    pub fn contains_key(&self, key: &K) -> bool {
        self.position(key).is_some()
    }

    /// Insert, returning the replaced value like `BTreeMap`.
    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        match self.position(&key) {
            Some(at) => Some(core::mem::replace(&mut self.entries[at].1, value)),
            None => {
                self.entries.push((key, value));
                None
            }
        }
    }

    pub fn remove(&mut self, key: &K) -> Option<V> {
        let at = self.position(key)?;
        Some(self.entries.remove(at).1)
    }

    /// Keep only entries for which `keep` returns true,
    /// preserving order (`BTreeMap::retain` shape). Removing in
    /// place is O(n^2) worst-case on a cold control path, and
    /// obviously correct.
    pub fn retain(&mut self, mut keep: impl FnMut(&K, &mut V) -> bool) {
        let mut write = 0;
        let mut read = 0;
        while read < self.entries.len() {
            let keep_it = {
                let (k, v) = &mut self.entries[read];
                keep(k, v)
            };
            if keep_it {
                if write != read {
                    let entry = self.entries.remove(read);
                    self.entries.insert(write, entry);
                }
                write += 1;
                read += 1;
            } else {
                let _ = self.entries.remove(read);
            }
        }
    }
}

impl<K, V> Default for TcbMap<K, V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: Clone, V: Clone> Clone for TcbMap<K, V> {
    fn clone(&self) -> Self {
        Self {
            entries: self.entries.clone(),
        }
    }
}

impl<K: core::fmt::Debug, V: core::fmt::Debug> core::fmt::Debug for TcbMap<K, V> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_map().entries(self.iter()).finish()
    }
}

impl<K, V> IntoIterator for TcbMap<K, V> {
    type Item = (K, V);
    type IntoIter = narf_lib::tcb_arena::TcbIntoIter<(K, V)>;

    fn into_iter(self) -> Self::IntoIter {
        self.entries.into_iter()
    }
}

impl<K, V> FromIterator<(K, V)> for TcbMap<K, V> {
    fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
        Self {
            entries: iter.into_iter().collect(),
        }
    }
}

/// Sorted variant for tables keyed by frame/handle/address,
/// where a linear scan per lookup would be quadratic over a
/// buffer's pages (CPU-mapping frame owners) or an open's
/// handles. Entries stay sorted by key; lookup is binary
/// search, insertion shifts the tail (control path).
pub struct TcbSortedMap<K, V> {
    entries: TcbVec<(K, V)>,
}

// Map-parity surface; not every method has a caller yet.
#[allow(dead_code)]
impl<K, V> TcbSortedMap<K, V> {
    pub const fn new() -> Self {
        Self {
            entries: TcbVec::new(),
        }
    }

    /// Room for `additional` more keys, or an error where there is no memory
    /// for them. For a map that a program fills, before [`Self::insert`].
    pub fn try_reserve(&mut self, additional: usize) -> Result<(), ()> {
        self.entries.try_reserve(additional)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        self.entries.iter().map(|(k, v)| (k, v))
    }

    pub fn values(&self) -> impl Iterator<Item = &V> {
        self.entries.iter().map(|(_, v)| v)
    }

    pub fn is_arena_backed(&self) -> bool {
        self.entries.is_arena_backed()
    }

    /// Keep only the rows for which `keep` returns true, in one pass and
    /// without allocating: a long run of rows removed one key at a time
    /// shifts the rest of the table once for each.
    pub fn retain(&mut self, mut keep: impl FnMut(&K, &V) -> bool) {
        self.entries.retain(|(k, v)| keep(k, v));
    }
}

// Only the amdgpu and intel CPU mappings add runs.
#[allow(dead_code)]
impl<K: Ord + Copy, V> TcbSortedMap<K, V> {
    /// Add a run of rows whose keys the table does not hold, in one sort
    /// rather than one shift of the table for each. A key that `rows` names
    /// twice gets one row. On an error, for want of memory, none is added.
    pub fn insert_run(&mut self, rows: impl ExactSizeIterator<Item = (K, V)>) -> Result<(), ()> {
        self.entries.try_reserve(rows.len())?;
        for row in rows {
            self.entries.push(row);
        }
        let ordered = |entries: &TcbVec<(K, V)>| entries.windows(2).all(|w| w[0].0 < w[1].0);
        if !ordered(&self.entries) {
            self.entries.sort_unstable_by_key(|(k, _)| *k);
            let mut last = None;
            self.entries.retain(|(k, _)| last.replace(*k) != Some(*k));
        }
        Ok(())
    }
}

impl<K: Ord, V> TcbSortedMap<K, V> {
    fn search(&self, key: &K) -> Result<usize, usize> {
        self.entries.binary_search_by(|(k, _)| k.cmp(key))
    }

    pub fn get(&self, key: &K) -> Option<&V> {
        self.search(key).ok().map(|at| &self.entries[at].1)
    }

    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        let at = self.search(key).ok()?;
        Some(&mut self.entries[at].1)
    }

    pub fn contains_key(&self, key: &K) -> bool {
        self.search(key).is_ok()
    }

    /// Insert, returning the replaced value like `BTreeMap`.
    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        match self.search(&key) {
            Ok(at) => Some(core::mem::replace(&mut self.entries[at].1, value)),
            Err(at) => {
                self.entries.insert(at, (key, value));
                None
            }
        }
    }

    pub fn remove(&mut self, key: &K) -> Option<V> {
        let at = self.search(key).ok()?;
        Some(self.entries.remove(at).1)
    }

    /// Entries with `start <= key < end`, in key order
    /// (`BTreeMap::range(start..end)` shape).
    pub fn range(&self, start: &K, end: &K) -> impl Iterator<Item = (&K, &V)> {
        let lo = self.search(start).unwrap_or_else(|at| at);
        let hi = self.search(end).unwrap_or_else(|at| at);
        self.entries[lo..hi].iter().map(|(k, v)| (k, v))
    }
}

impl<K, V> Default for TcbSortedMap<K, V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: Clone, V: Clone> Clone for TcbSortedMap<K, V> {
    fn clone(&self) -> Self {
        Self {
            entries: self.entries.clone(),
        }
    }
}

impl<K: core::fmt::Debug, V: core::fmt::Debug> core::fmt::Debug for TcbSortedMap<K, V> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_map().entries(self.iter()).finish()
    }
}

impl<K, V> IntoIterator for TcbSortedMap<K, V> {
    type Item = (K, V);
    type IntoIter = narf_lib::tcb_arena::TcbIntoIter<(K, V)>;

    fn into_iter(self) -> Self::IntoIter {
        self.entries.into_iter()
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// Rows added under the lock use memory taken before it.
    fn smoke_gpu_table_grows_with_its_lock_free() -> TestResult {
        const ROWS: usize = 10_000;
        let table = IrqSafeSpinLock::new(TcbVec::<u64>::new());
        for round in 1..=3 {
            let Ok(mut held) = lock_with_room(&table, ROWS) else {
                return TestResult::Fail("no memory for the table");
            };
            let buffer = held.as_ptr();
            for row in 0..ROWS {
                held.push(row as u64);
            }
            if held.as_ptr() != buffer {
                return TestResult::Fail("the table was allocated again under its lock");
            }
            if held.len() != round * ROWS
                || held
                    .iter()
                    .enumerate()
                    .any(|(at, &row)| row != (at % ROWS) as u64)
            {
                return TestResult::Fail("growing lost a row");
            }
        }
        let list = snapshot(&table, |t| t.len(), |t, list| list.extend_from_slice(t));
        if list.len() != 3 * ROWS || lock_with_room(&table, usize::MAX).is_ok() {
            return TestResult::Fail("wrong snapshot, or room for more than there is");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/tcb_map",
        smoke_gpu_table_grows_with_its_lock_free
    );

    /// A run goes in and out whole, whatever its order among the other rows.
    fn smoke_gpu_sorted_table_takes_a_run() -> TestResult {
        let mut map = TcbSortedMap::<u64, u8>::new();
        map.insert(5, 1);
        map.insert(15, 1);
        // Out of order, between the others, and one frame named twice.
        let run = [20u64, 10, 7, 10, 1];
        if map.insert_run(run.iter().map(|&key| (key, 2))).is_err() {
            return TestResult::Fail("no memory for five rows");
        }
        let keys = [1u64, 5, 7, 10, 15, 20];
        if !map.iter().map(|(key, _)| *key).eq(keys)
            || run.iter().any(|key| map.get(key) != Some(&2))
            || map.get(&5) != Some(&1)
        {
            return TestResult::Fail("the run was not merged by key");
        }
        map.retain(|_, owner| *owner != 2);
        if !map.iter().map(|(key, _)| *key).eq([5, 15]) {
            return TestResult::Fail("the run did not leave whole");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/gpu/tcb_map", smoke_gpu_sorted_table_takes_a_run);
}
