// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Sorted tables, a long `Vec` and a queue in the TCB arena
//! ([`crate::tcb_arena`]), for as many entries as programs make: tasks, sockets,
//! addresses, routes, the page cache's folios and tags, a tmpfs file's pages.
//!
//! A plain `BTreeMap` behind a registry that several protection domains use has
//! each node in the heap of whichever domain inserted it. These live in the
//! arena, whoever fills them.
//!
//! An array outgrows the largest piece of contiguous memory there is, and tables
//! grow with their spinlock held, where nothing can be scattered over single
//! pages or waited for. So the maps and the sets are B-trees, whose nodes hold
//! eleven rows, and a [`TcbChunks`] and a [`TcbQueue`] are trees of short arrays.
//! No allocation is longer than [`BLOCK_BYTES`], however many rows there are.

use alloc::collections::{btree_map, btree_set, BTreeMap, BTreeSet};
use core::fmt;
use core::ops::{Bound, Deref, DerefMut, Index, IndexMut, RangeBounds};

use crate::tcb_arena::{TcbAlloc, TcbDeque, TcbIntoIter, TcbVec};

/// The most one allocation takes: what one made in atomic context can count on.
const BLOCK_BYTES: usize = 32 * 1024;

/// The rows of a [`TcbMap`] that is no more.
pub type IntoIter<K, V> = btree_map::IntoIter<K, V, TcbAlloc>;

/// The place of a key in a [`TcbMap`].
pub type Entry<'a, K, V> = btree_map::Entry<'a, K, V, TcbAlloc>;

/// Whether `range` ends before it starts, for which the ranges of the standard
/// library panic.
fn is_backwards<K: Ord, R: RangeBounds<K>>(range: &R) -> bool {
    match (range.start_bound(), range.end_bound()) {
        (Bound::Excluded(start), Bound::Excluded(end)) => start >= end,
        (
            Bound::Included(start) | Bound::Excluded(start),
            Bound::Included(end) | Bound::Excluded(end),
        ) => start > end,
        _ => false,
    }
}

/// A `BTreeMap` in the TCB arena. See the module docs.
#[derive(Clone, PartialEq, Eq)]
pub struct TcbMap<K, V>(BTreeMap<K, V, TcbAlloc>);

impl<K, V> TcbMap<K, V> {
    /// A leaf holds eleven rows, a node above it twelve children as well.
    const NODE_FITS: () = assert!(
        11 * (core::mem::size_of::<K>() + core::mem::size_of::<V>()) + 256 <= BLOCK_BYTES,
        "rows this long go in a box"
    );

    pub const fn new() -> Self {
        let () = Self::NODE_FITS;
        Self(BTreeMap::new_in(TcbAlloc))
    }

    pub fn into_keys(self) -> btree_map::IntoKeys<K, V, TcbAlloc> {
        self.0.into_keys()
    }

    pub fn into_values(self) -> btree_map::IntoValues<K, V, TcbAlloc> {
        self.0.into_values()
    }
}

impl<K: Ord, V> TcbMap<K, V> {
    /// `entry(key).or_insert(default)`.
    pub fn get_or_insert(&mut self, key: K, default: V) -> &mut V {
        self.0.entry(key).or_insert(default)
    }

    /// `entry(key).or_default()`.
    pub fn get_or_insert_default(&mut self, key: K) -> &mut V
    where
        V: Default,
    {
        self.0.entry(key).or_default()
    }

    /// `entry(key).or_insert_with(make)`.
    pub fn get_or_insert_with(&mut self, key: K, make: impl FnOnce() -> V) -> &mut V {
        self.0.entry(key).or_insert_with(make)
    }

    /// The rows with a key in `range`, in key order. None for a range that ends
    /// before it starts, for which a `BTreeMap` panics.
    pub fn range<R: RangeBounds<K>>(&self, range: R) -> btree_map::Range<'_, K, V> {
        if is_backwards(&range) {
            return Default::default();
        }
        self.0.range(range)
    }

    /// [`Self::range`] with the values to change.
    pub fn range_mut<R: RangeBounds<K>>(&mut self, range: R) -> btree_map::RangeMut<'_, K, V> {
        if is_backwards(&range) {
            return Default::default();
        }
        self.0.range_mut(range)
    }

    /// The rows with `key >= at`, split off (`BTreeMap::split_off`).
    pub fn split_off(&mut self, at: &K) -> Self {
        Self(self.0.split_off(at))
    }

    /// Move every row of `other` in (`BTreeMap::append`).
    pub fn append(&mut self, other: &mut Self) {
        self.0.append(&mut other.0);
    }
}

impl<K, V> Deref for TcbMap<K, V> {
    type Target = BTreeMap<K, V, TcbAlloc>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<K, V> DerefMut for TcbMap<K, V> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<K, V> Default for TcbMap<K, V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: fmt::Debug, V: fmt::Debug> fmt::Debug for TcbMap<K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl<K: Ord, V> Extend<(K, V)> for TcbMap<K, V> {
    fn extend<I: IntoIterator<Item = (K, V)>>(&mut self, iter: I) {
        self.0.extend(iter);
    }
}

impl<K: Ord, V> FromIterator<(K, V)> for TcbMap<K, V> {
    fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
        let mut map = Self::new();
        map.extend(iter);
        map
    }
}

impl<K, V> IntoIterator for TcbMap<K, V> {
    type Item = (K, V);
    type IntoIter = IntoIter<K, V>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

impl<'a, K, V> IntoIterator for &'a TcbMap<K, V> {
    type Item = (&'a K, &'a V);
    type IntoIter = btree_map::Iter<'a, K, V>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

impl<'a, K, V> IntoIterator for &'a mut TcbMap<K, V> {
    type Item = (&'a K, &'a mut V);
    type IntoIter = btree_map::IterMut<'a, K, V>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter_mut()
    }
}

/// A `BTreeSet` in the TCB arena.
#[derive(Clone, PartialEq, Eq)]
pub struct TcbSet<K>(BTreeSet<K, TcbAlloc>);

impl<K> TcbSet<K> {
    pub const fn new() -> Self {
        Self(BTreeSet::new_in(TcbAlloc))
    }
}

impl<K: Ord> TcbSet<K> {
    /// The keys in `range`, in order. None for a range that ends before it
    /// starts, for which a `BTreeSet` panics.
    pub fn range<R: RangeBounds<K>>(&self, range: R) -> btree_set::Range<'_, K> {
        if is_backwards(&range) {
            return Default::default();
        }
        self.0.range(range)
    }
}

impl<K> Deref for TcbSet<K> {
    type Target = BTreeSet<K, TcbAlloc>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<K> DerefMut for TcbSet<K> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<K> Default for TcbSet<K> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: fmt::Debug> fmt::Debug for TcbSet<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl<K: Ord> Extend<K> for TcbSet<K> {
    fn extend<I: IntoIterator<Item = K>>(&mut self, iter: I) {
        self.0.extend(iter);
    }
}

impl<K: Ord> FromIterator<K> for TcbSet<K> {
    fn from_iter<I: IntoIterator<Item = K>>(iter: I) -> Self {
        let mut set = Self::new();
        set.extend(iter);
        set
    }
}

impl<K> IntoIterator for TcbSet<K> {
    type Item = K;
    type IntoIter = btree_set::IntoIter<K, TcbAlloc>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

impl<'a, K> IntoIterator for &'a TcbSet<K> {
    type Item = &'a K;
    type IntoIter = btree_set::Iter<'a, K>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

/// How many rows of a type `bytes` hold: a power of two, as an array grows by
/// doubling.
const fn rows_of<T>(bytes: usize) -> usize {
    let size = core::mem::size_of::<T>();
    if size == 0 {
        return 1024;
    }
    let rows = bytes / size;
    if rows < 4 {
        4
    } else {
        1 << rows.ilog2()
    }
}

/// A `Vec` in blocks, all of them full but the last: for as many rows as programs
/// make, that are named by their place.
pub struct TcbChunks<T> {
    /// The chunks, in groups that fill a block each.
    groups: TcbVec<TcbVec<TcbVec<T>>>,
    len: usize,
}

/// The rows of a [`TcbChunks`].
pub type ChunksIter<'a, T> =
    core::iter::Flatten<core::iter::Flatten<core::slice::Iter<'a, TcbVec<TcbVec<T>>>>>;

/// [`ChunksIter`] with the rows to change.
pub type ChunksIterMut<'a, T> =
    core::iter::Flatten<core::iter::Flatten<core::slice::IterMut<'a, TcbVec<TcbVec<T>>>>>;

impl<T> TcbChunks<T> {
    /// Rows of a chunk.
    const CHUNK: usize = rows_of::<T>(BLOCK_BYTES);
    /// Chunks of a group.
    const GROUP: usize = rows_of::<TcbVec<T>>(BLOCK_BYTES);

    pub const fn new() -> Self {
        Self {
            groups: TcbVec::new(),
            len: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn clear(&mut self) {
        self.groups.clear();
        self.len = 0;
    }

    pub fn get(&self, at: usize) -> Option<&T> {
        let chunk = at / Self::CHUNK;
        self.groups
            .get(chunk / Self::GROUP)?
            .get(chunk % Self::GROUP)?
            .get(at % Self::CHUNK)
    }

    pub fn get_mut(&mut self, at: usize) -> Option<&mut T> {
        let chunk = at / Self::CHUNK;
        self.groups
            .get_mut(chunk / Self::GROUP)?
            .get_mut(chunk % Self::GROUP)?
            .get_mut(at % Self::CHUNK)
    }

    pub fn last(&self) -> Option<&T> {
        self.get(self.len.checked_sub(1)?)
    }

    pub fn contains(&self, row: &T) -> bool
    where
        T: PartialEq,
    {
        self.iter().any(|have| have == row)
    }

    /// How many rows are ahead of the first that is not `ahead`
    /// (`slice::partition_point`).
    pub fn partition_point(&self, mut ahead: impl FnMut(&T) -> bool) -> usize {
        let (mut from, mut to) = (0, self.len);
        while from < to {
            let middle = from + (to - from) / 2;
            if ahead(&self[middle]) {
                from = middle + 1;
            } else {
                to = middle;
            }
        }
        from
    }

    /// Room for one more row, or an error where there is no memory for it.
    pub fn try_reserve_one(&mut self) -> Result<(), ()> {
        let chunk = self.len / Self::CHUNK;
        let (group, chunk) = (chunk / Self::GROUP, chunk % Self::GROUP);
        if group == self.groups.len() {
            self.groups.try_reserve(1)?;
            self.groups.push(TcbVec::new());
        }
        let chunks = &mut self.groups[group];
        if chunk == chunks.len() {
            chunks.try_reserve(1)?;
            chunks.push(TcbVec::new());
        }
        chunks[chunk].try_reserve(1)
    }

    pub fn push(&mut self, row: T) {
        self.try_reserve_one()
            .expect("TcbChunks allocation failure");
        let chunk = self.len / Self::CHUNK;
        self.groups[chunk / Self::GROUP][chunk % Self::GROUP].push(row);
        self.len += 1;
    }

    pub fn pop(&mut self) -> Option<T> {
        let at = self.len.checked_sub(1)?;
        let chunk = at / Self::CHUNK;
        let (group, chunk) = (chunk / Self::GROUP, chunk % Self::GROUP);
        let row = self.groups[group][chunk].pop();
        self.len = at;
        if at % Self::CHUNK == 0 {
            self.groups[group].truncate(chunk);
            if chunk == 0 {
                self.groups.truncate(group);
            }
        }
        row
    }

    pub fn truncate(&mut self, len: usize) {
        while self.len > len {
            drop(self.pop());
        }
    }

    /// The row at `at`, whose place the last one takes (`Vec::swap_remove`).
    pub fn swap_remove(&mut self, at: usize) -> T {
        self.swap(at, self.len - 1);
        self.pop().expect("a place that has a row")
    }

    /// Put a row at `at`, and every one from there on one place further to the
    /// back (`Vec::insert`).
    pub fn insert(&mut self, at: usize, row: T) {
        self.push(row);
        for at in (at + 1..self.len).rev() {
            self.swap(at - 1, at);
        }
    }

    /// The row at `at`, and every one behind it one place further to the front
    /// (`Vec::remove`).
    pub fn remove(&mut self, at: usize) -> T {
        for at in at + 1..self.len {
            self.swap(at - 1, at);
        }
        self.pop().expect("a place that has a row")
    }

    pub fn swap(&mut self, a: usize, b: usize) {
        let (a, b) = (a.min(b), a.max(b));
        let (first, second) = (a / Self::CHUNK, b / Self::CHUNK);
        let (in_first, in_second) = (first % Self::GROUP, second % Self::GROUP);
        let (group, other) = (first / Self::GROUP, second / Self::GROUP);
        if first == second {
            self.groups[group][in_first].swap(a % Self::CHUNK, b % Self::CHUNK);
            return;
        }
        let (first, second) = if group == other {
            let (before, after) = self.groups[group].split_at_mut(in_second);
            (&mut before[in_first], &mut after[0])
        } else {
            let (before, after) = self.groups.split_at_mut(other);
            (&mut before[group][in_first], &mut after[0][in_second])
        };
        core::mem::swap(&mut first[a % Self::CHUNK], &mut second[b % Self::CHUNK]);
    }

    pub fn retain(&mut self, mut keep: impl FnMut(&T) -> bool) {
        let mut kept = 0;
        for at in 0..self.len {
            if keep(&self[at]) {
                if kept != at {
                    self.swap(kept, at);
                }
                kept += 1;
            }
        }
        self.truncate(kept);
    }

    pub fn iter(&self) -> ChunksIter<'_, T> {
        self.groups.iter().flatten().flatten()
    }

    pub fn iter_mut(&mut self) -> ChunksIterMut<'_, T> {
        self.groups.iter_mut().flatten().flatten()
    }
}

impl<T> Index<usize> for TcbChunks<T> {
    type Output = T;

    fn index(&self, at: usize) -> &T {
        self.get(at).expect("a place that has a row")
    }
}

impl<T> IndexMut<usize> for TcbChunks<T> {
    fn index_mut(&mut self, at: usize) -> &mut T {
        self.get_mut(at).expect("a place that has a row")
    }
}

impl<T> Default for TcbChunks<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Clone> Clone for TcbChunks<T> {
    fn clone(&self) -> Self {
        self.iter().cloned().collect()
    }
}

impl<T: fmt::Debug> fmt::Debug for TcbChunks<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

impl<T> Extend<T> for TcbChunks<T> {
    fn extend<I: IntoIterator<Item = T>>(&mut self, iter: I) {
        for row in iter {
            self.push(row);
        }
    }
}

impl<T> FromIterator<T> for TcbChunks<T> {
    fn from_iter<I: IntoIterator<Item = T>>(iter: I) -> Self {
        let mut chunks = Self::new();
        chunks.extend(iter);
        chunks
    }
}

impl<T> IntoIterator for TcbChunks<T> {
    type Item = T;
    type IntoIter = core::iter::Flatten<core::iter::Flatten<TcbIntoIter<TcbVec<TcbVec<T>>>>>;

    fn into_iter(self) -> Self::IntoIter {
        self.groups.into_iter().flatten().flatten()
    }
}

impl<'a, T> IntoIterator for &'a TcbChunks<T> {
    type Item = &'a T;
    type IntoIter = ChunksIter<'a, T>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<'a, T> IntoIterator for &'a mut TcbChunks<T> {
    type Item = &'a mut T;
    type IntoIter = ChunksIterMut<'a, T>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter_mut()
    }
}

/// A `VecDeque` in the TCB arena, in short pieces: for a queue that holds as much
/// as programs let it.
pub struct TcbQueue<T> {
    /// None is empty but the only one, and each has a number that goes up to the
    /// back.
    blocks: TcbMap<u64, TcbDeque<T>>,
    len: usize,
}

/// The rows of a [`TcbQueue`].
pub type QueueIter<'a, T> = core::iter::Flatten<btree_map::Values<'a, u64, TcbDeque<T>>>;

/// [`QueueIter`] with the rows to change.
pub type QueueIterMut<'a, T> = core::iter::Flatten<btree_map::ValuesMut<'a, u64, TcbDeque<T>>>;

impl<T> TcbQueue<T> {
    /// Rows of a block: a page of them.
    const BLOCK: usize = rows_of::<T>(4096);
    /// The number of the first block: as far from either end.
    const MIDDLE: u64 = 1 << 63;

    pub const fn new() -> Self {
        Self {
            blocks: TcbMap::new(),
            len: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn clear(&mut self) {
        self.blocks.clear();
        self.len = 0;
    }

    pub fn push_back(&mut self, value: T) {
        let mut at = Self::MIDDLE;
        if let Some(mut last) = self.blocks.last_entry() {
            if last.get().len() < Self::BLOCK {
                last.get_mut().push_back(value);
                self.len += 1;
                return;
            }
            at = last.key() + 1;
        }
        let mut block = TcbDeque::new();
        block.push_back(value);
        self.blocks.insert(at, block);
        self.len += 1;
    }

    pub fn push_front(&mut self, value: T) {
        let mut at = Self::MIDDLE;
        if let Some(mut first) = self.blocks.first_entry() {
            if first.get().len() < Self::BLOCK {
                first.get_mut().push_front(value);
                self.len += 1;
                return;
            }
            at = first.key() - 1;
        }
        let mut block = TcbDeque::new();
        block.push_back(value);
        self.blocks.insert(at, block);
        self.len += 1;
    }

    pub fn pop_front(&mut self) -> Option<T> {
        let is_only = self.blocks.len() == 1;
        let mut first = self.blocks.first_entry()?;
        let value = first.get_mut().pop_front()?;
        if first.get().is_empty() && !is_only {
            first.remove();
        }
        self.len -= 1;
        Some(value)
    }

    pub fn pop_back(&mut self) -> Option<T> {
        let is_only = self.blocks.len() == 1;
        let mut last = self.blocks.last_entry()?;
        let value = last.get_mut().pop_back()?;
        if last.get().is_empty() && !is_only {
            last.remove();
        }
        self.len -= 1;
        Some(value)
    }

    /// The row at `at`, with the rest in its order (`VecDeque::remove`).
    pub fn remove(&mut self, mut at: usize) -> Option<T> {
        let (key, block) = self.blocks.iter_mut().find(|(_, block)| {
            let is_in = at < block.len();
            if !is_in {
                at -= block.len();
            }
            is_in
        })?;
        let key = *key;
        let value = block.remove(at);
        if block.is_empty() && self.blocks.len() > 1 {
            self.blocks.remove(&key);
        }
        self.len -= usize::from(value.is_some());
        value
    }

    pub fn front(&self) -> Option<&T> {
        self.blocks.first_key_value()?.1.front()
    }

    pub fn back(&self) -> Option<&T> {
        self.blocks.last_key_value()?.1.back()
    }

    pub fn front_mut(&mut self) -> Option<&mut T> {
        self.blocks.values_mut().next()?.front_mut()
    }

    pub fn back_mut(&mut self) -> Option<&mut T> {
        self.blocks.values_mut().next_back()?.back_mut()
    }

    pub fn iter(&self) -> QueueIter<'_, T> {
        self.blocks.values().flatten()
    }

    pub fn iter_mut(&mut self) -> QueueIterMut<'_, T> {
        self.blocks.values_mut().flatten()
    }

    pub fn retain(&mut self, mut keep: impl FnMut(&T) -> bool) {
        for block in self.blocks.values_mut() {
            block.retain(&mut keep);
        }
        self.blocks.retain(|_, block| !block.is_empty());
        self.len = self.blocks.values().map(|block| block.len()).sum();
    }
}

impl<T: Clone> Clone for TcbQueue<T> {
    fn clone(&self) -> Self {
        self.iter().cloned().collect()
    }
}

impl<T> FromIterator<T> for TcbQueue<T> {
    fn from_iter<I: IntoIterator<Item = T>>(iter: I) -> Self {
        let mut queue = Self::new();
        queue.extend(iter);
        queue
    }
}

impl<T> Extend<T> for TcbQueue<T> {
    fn extend<I: IntoIterator<Item = T>>(&mut self, iter: I) {
        for value in iter {
            self.push_back(value);
        }
    }
}

impl<'a, T> IntoIterator for &'a TcbQueue<T> {
    type Item = &'a T;
    type IntoIter = QueueIter<'a, T>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<T> fmt::Debug for TcbQueue<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcbQueue")
            .field("len", &self.len())
            .finish()
    }
}

impl<T> IntoIterator for TcbQueue<T> {
    type Item = T;
    type IntoIter = core::iter::Flatten<btree_map::IntoValues<u64, TcbDeque<T>, TcbAlloc>>;

    fn into_iter(self) -> Self::IntoIter {
        self.blocks.into_values().flatten()
    }
}

impl<T> Default for TcbQueue<T> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use crate::sync::IrqSafeSpinLock;
    use alloc::collections::VecDeque;
    use alloc::vec::Vec;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// Whether the keys of `tree` ascend, and are as many as it says.
    fn sound<K: Ord, V>(tree: &TcbMap<K, V>) -> bool {
        tree.iter().count() == tree.len()
            && tree
                .iter()
                .zip(tree.iter().skip(1))
                .all(|((a, _), (b, _))| a < b)
    }

    /// Whether every kind of range has the keys that the model has, both ways.
    fn ranges_match(
        tree: &mut TcbMap<u64, [u64; 127]>,
        model: &BTreeMap<u64, u64>,
        lo: u64,
        hi: u64,
    ) -> bool {
        use core::ops::Bound::{Excluded, Included, Unbounded};
        let bounds = [
            (Included(lo), Excluded(hi)),
            (Included(lo), Included(hi)),
            (Excluded(lo), Unbounded),
            (Unbounded, Included(hi)),
            (Unbounded, Excluded(lo)),
            (Unbounded, Unbounded),
        ];
        if tree.range(hi + 1..lo).next().is_some() || tree.range_mut(hi + 1..lo).next().is_some() {
            return false;
        }
        bounds.into_iter().all(|range| {
            let keys: Vec<u64> = model.range(range).map(|(k, _)| *k).collect();
            tree.range(range).map(|(k, _)| *k).eq(keys.iter().copied())
                && tree
                    .range(range)
                    .rev()
                    .map(|(k, _)| *k)
                    .eq(keys.iter().rev().copied())
                && tree
                    .range_mut(range)
                    .map(|(k, _)| *k)
                    .eq(keys.iter().copied())
                && tree
                    .range_mut(range)
                    .rev()
                    .map(|(k, _)| *k)
                    .eq(keys.iter().rev().copied())
        })
    }

    /// The map does what a `BTreeMap` does, through splits and joins.
    fn smoke_tcb_map_matches_a_btree() -> TestResult {
        // Rows of 1 KiB, as a node of the tree has eleven of them.
        type Row = [u64; 127];
        let mut tree = TcbMap::<u64, Row>::new();
        let mut model = BTreeMap::<u64, u64>::new();
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        for round in 0..6000u64 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let key = seed % 700;
            // More goes in than out, and then the other way about.
            let adds = if round < 3000 { 3 } else { 1 };
            if (seed >> 32) % 4 < adds {
                let old = tree.insert(key, [round; 127]).map(|row| row[0]);
                if old != model.insert(key, round) {
                    return TestResult::Fail("insert replaced another row");
                }
            } else if tree.remove(&key).map(|row| row[126]) != model.remove(&key) {
                return TestResult::Fail("remove took another row");
            }
            if round % 50 != 0 {
                continue;
            }
            let (lo, hi) = (key / 2, key);
            if !sound(&tree)
                || !tree
                    .iter()
                    .map(|(k, row)| (*k, row[0]))
                    .eq(model.iter().map(|(k, v)| (*k, *v)))
                || !ranges_match(&mut tree, &model, lo, hi)
                || tree.contains_key(&key) != model.contains_key(&key)
            {
                return TestResult::Fail("the tree and the map differ");
            }
        }
        for at in [0, 250, 251, 1000] {
            let tail = tree.split_off(&at);
            let mut rest = model.split_off(&at);
            if !sound(&tree)
                || !sound(&tail)
                || !tree.iter().map(|(k, _)| k).eq(model.keys())
                || !tail.iter().map(|(k, _)| k).eq(rest.keys())
            {
                return TestResult::Fail("split_off cut at another key");
            }
            for (key, row) in tail {
                tree.insert(key, row);
            }
            model.append(&mut rest);
        }
        tree.retain(|key, row| {
            row[1] = 1;
            key % 3 != 0
        });
        model.retain(|key, _| key % 3 != 0);
        if !sound(&tree) || !tree.keys().eq(model.keys()) || tree.values().any(|row| row[1] != 1) {
            return TestResult::Fail("retain kept other rows");
        }
        *tree.entry(700).or_insert([0; 127]) = [5; 127];
        model.insert(700, 5);
        if tree.entry(700).or_insert([0; 127])[0] != 5
            || tree.pop_first().map(|(k, _)| k) != model.pop_first().map(|(k, _)| k)
        {
            return TestResult::Fail("an entry is not where its key belongs");
        }
        while let Some((key, _)) = tree.pop_last() {
            if model.pop_last().map(|(key, _)| key) != Some(key) {
                return TestResult::Fail("pop_last took another row");
            }
        }
        if !tree.is_empty() || !model.is_empty() {
            return TestResult::Fail("rows were lost");
        }
        TestResult::Pass
    }
    kernel_test_in!("lib/tcb_map", smoke_tcb_map_matches_a_btree);

    /// A set, and a queue that goes round many times its block.
    fn smoke_tcb_set_and_queue() -> TestResult {
        let mut set = TcbSet::<u64>::new();
        let mut model = BTreeSet::new();
        for n in 0..9000u64 {
            let key = n * 7919 % 9001;
            if !set.insert(key) || set.insert(key) || !model.insert(key) {
                return TestResult::Fail("insert misjudged a key");
            }
        }
        if !set.range(..).eq(&model)
            || !set.range(5..=5).eq([5u64].iter())
            || set.range(11..).next() != model.range(11..).next()
            || set.last() != model.last()
            || set.first() != model.first()
            || !set.remove(&5)
            || set.remove(&5)
        {
            return TestResult::Fail("the set and its model differ");
        }
        let mut queue = TcbQueue::<(u64, u64)>::new();
        let mut model = VecDeque::new();
        for n in 0..20_000u64 {
            if n % 7 == 0 {
                queue.push_front((n, n));
                model.push_front((n, n));
            } else {
                queue.push_back((n, n));
                model.push_back((n, n));
            }
            if n % 3 == 0 && queue.pop_front() != model.pop_front() {
                return TestResult::Fail("the queue lost its order");
            }
        }
        for at in [0, 700, 5000, usize::MAX] {
            if queue.remove(at) != model.remove(at) {
                return TestResult::Fail("remove took another value");
            }
        }
        if !queue.iter().eq(&model) || queue.pop_back() != model.pop_back() {
            return TestResult::Fail("the queue and its model differ");
        }
        queue.retain(|(n, _)| n % 5 == 0);
        model.retain(|(n, _)| n % 5 == 0);
        while let Some(value) = queue.pop_front() {
            if model.pop_front() != Some(value) || queue.len() != model.len() {
                return TestResult::Fail("retain kept another value");
            }
        }
        if !model.is_empty() {
            return TestResult::Fail("the queue lost values");
        }
        TestResult::Pass
    }
    kernel_test_in!("lib/tcb_map", smoke_tcb_set_and_queue);

    /// The chunks do what a `Vec` does over many of them.
    fn smoke_tcb_chunks_match_a_vec() -> TestResult {
        // Rows of 1 KiB: 32 of them fill a chunk.
        let mut chunks = TcbChunks::<[u64; 128]>::new();
        let mut model = Vec::new();
        for n in 0..200u64 {
            chunks.push([n; 128]);
            model.push(n);
        }
        let same = |chunks: &TcbChunks<[u64; 128]>, model: &Vec<u64>| {
            chunks.len() == model.len()
                && chunks.iter().map(|row| row[127]).eq(model.iter().copied())
                && (0..model.len()).all(|at| chunks[at][0] == model[at])
                && chunks.get(model.len()).is_none()
        };
        for at in [0, 31, 32, 150, 195] {
            if chunks.swap_remove(at)[0] != model.swap_remove(at) {
                return TestResult::Fail("swap_remove took another row");
            }
        }
        chunks.insert(40, [1000; 128]);
        model.insert(40, 1000);
        for at in [0, 63, 150] {
            if chunks.remove(at)[0] != model.remove(at) {
                return TestResult::Fail("remove took another row");
            }
        }
        if !same(&chunks, &model) {
            return TestResult::Fail("the chunks and the vector differ");
        }
        chunks.retain(|row| row[0] % 3 == 0);
        model.retain(|n| n % 3 == 0);
        for bound in [0, 64, 100, 1000] {
            if chunks.partition_point(|row| row[0] < bound) != model.partition_point(|n| *n < bound)
            {
                return TestResult::Fail("partition_point found another place");
            }
        }
        for (row, n) in chunks.iter_mut().zip(&mut model) {
            row.fill(*n + 1);
            *n += 1;
        }
        if !same(&chunks, &model) {
            return TestResult::Fail("retain kept other rows");
        }
        while let Some(n) = model.pop() {
            if chunks.pop().map(|row| row[0]) != Some(n) {
                return TestResult::Fail("pop took another row");
            }
        }
        if !chunks.is_empty() || chunks.pop().is_some() {
            return TestResult::Fail("the chunks did not empty");
        }
        TestResult::Pass
    }
    kernel_test_in!("lib/tcb_map", smoke_tcb_chunks_match_a_vec);

    /// More rows than one piece of contiguous memory holds, put in under a
    /// spinlock as a page fault and a write do it.
    fn smoke_tcb_map_grows_past_the_largest_block_under_a_lock() -> TestResult {
        const ROWS: u64 = 45_000;
        let table = IrqSafeSpinLock::new(TcbMap::<u64, [u64; 12]>::new());
        for key in 0..ROWS {
            table.lock().insert(key, [key; 12]);
        }
        let table = table.lock();
        let bytes = table.len() * core::mem::size_of::<(u64, [u64; 12])>();
        if bytes <= 4 << 20 || !sound(&table) {
            return TestResult::Fail("the table is not as long as the test needs");
        }
        if (0..ROWS).any(|key| table.get(&key) != Some(&[key; 12])) {
            return TestResult::Fail("a row was lost");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "lib/tcb_map",
        smoke_tcb_map_grows_past_the_largest_block_under_a_lock
    );
}
