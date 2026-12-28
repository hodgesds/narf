// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! Sorted tables and a queue in the TCB arena for as many entries as programs
//! make: the page cache's folios and tags, a tmpfs file's pages.
//!
//! [`TcbMap`](crate::tcb_map::TcbMap) keeps its rows in one array. That suits
//! a registry, but a table with a row for every page of a file outgrows the
//! largest piece of contiguous memory there is, and these tables grow with
//! their spinlock held, where nothing can be scattered over single pages or
//! waited for. Every row that goes in or out also moves all behind it.
//!
//! Here the rows lie in leaves of at most [`LEAF_BYTES`], with one short list
//! of the leaves: two levels of a B+ tree. No allocation is longer than a leaf
//! but for that list, which a table of a hundred million rows keeps within the
//! arena's largest block, and a change moves the rows of one leaf.

use core::borrow::Borrow;
use core::fmt;
use narf_lib::tcb_arena::{TcbDeque, TcbIntoIter, TcbVec};

/// The most a leaf takes: what an atomic allocation can count on.
const LEAF_BYTES: usize = 32 * 1024;

/// Rows of a full leaf: a power of two, as the arrays grow by doubling.
const fn leaf_rows<T>() -> usize {
    let size = core::mem::size_of::<T>();
    if size == 0 {
        return 1024;
    }
    let rows = LEAF_BYTES / size;
    if rows < 4 {
        4
    } else {
        1 << rows.ilog2()
    }
}

/// A sorted map. See the module docs.
pub(crate) struct TcbTree<K, V> {
    /// None is empty, and the keys ascend over all of them.
    leaves: TcbVec<TcbVec<(K, V)>>,
    len: usize,
}

/// The rows of a [`TcbTree`] from some row on, in key order.
pub(crate) struct Iter<'a, K, V> {
    row: core::slice::Iter<'a, (K, V)>,
    leaves: core::slice::Iter<'a, TcbVec<(K, V)>>,
}

impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some((key, value)) = self.row.next() {
                return Some((key, value));
            }
            self.row = self.leaves.next()?.iter();
        }
    }
}

/// The rows of a [`TcbTree`] up to some key. A type with a name, for one that
/// has none counts as used to the end of the statement, and then no caller can
/// change the table where it looks at a row.
pub(crate) struct Range<'a, K, V> {
    rows: Iter<'a, K, V>,
    hi: K,
    /// Whether `hi` itself belongs to it.
    inclusive: bool,
}

impl<'a, K: Ord, V> Iterator for Range<'a, K, V> {
    type Item = (&'a K, &'a V);

    fn next(&mut self) -> Option<Self::Item> {
        // Past the end the keys only grow, so this stays `None`.
        self.rows
            .next()
            .filter(|(key, _)| **key < self.hi || self.inclusive && **key == self.hi)
    }
}

/// The keys of a [`Range`].
pub(crate) struct Keys<'a, K>(Range<'a, K, ()>);

impl<'a, K: Ord> Iterator for Keys<'a, K> {
    type Item = &'a K;

    fn next(&mut self) -> Option<&'a K> {
        self.0.next().map(|(key, ())| key)
    }
}

impl<K, V> TcbTree<K, V> {
    const LEAF: usize = leaf_rows::<(K, V)>();

    pub(crate) const fn new() -> Self {
        Self {
            leaves: TcbVec::new(),
            len: 0,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.len
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub(crate) fn iter(&self) -> Iter<'_, K, V> {
        let none: &[(K, V)] = &[];
        Iter {
            row: none.iter(),
            leaves: self.leaves.iter(),
        }
    }

    pub(crate) fn values(&self) -> impl Iterator<Item = &V> {
        self.iter().map(|(_, value)| value)
    }

    pub(crate) fn values_mut(&mut self) -> impl Iterator<Item = &mut V> {
        self.leaves
            .iter_mut()
            .flat_map(|rows| rows.iter_mut().map(|(_, value)| value))
    }

    /// The rows of a leaf from `at` on, taken out of it.
    fn split(rows: &mut TcbVec<(K, V)>, at: usize) -> TcbVec<(K, V)> {
        let mut upper = TcbVec::new();
        upper.reserve(rows.len() - at);
        while rows.len() > at {
            upper.extend(rows.pop());
        }
        upper.reverse();
        upper
    }

    /// Put a row at `at` of leaf `leaf`, where its key belongs.
    fn put(&mut self, mut leaf: usize, mut at: usize, row: (K, V)) {
        if self.leaves.is_empty() {
            self.leaves.push(TcbVec::new());
        } else if self.leaves[leaf].len() >= Self::LEAF {
            if at == Self::LEAF && leaf + 1 == self.leaves.len() {
                // A file is mostly written from its start to its end: full
                // leaves behind, and a new one for what comes.
                self.leaves.push(TcbVec::new());
                leaf += 1;
                at = 0;
            } else {
                let half = Self::LEAF / 2;
                let upper = Self::split(&mut self.leaves[leaf], half);
                self.leaves.insert(leaf + 1, upper);
                if at > half {
                    leaf += 1;
                    at -= half;
                }
            }
        }
        self.leaves[leaf].insert(at, row);
        self.len += 1;
    }

    /// Take out the row at `at` of leaf `leaf`.
    fn take(&mut self, leaf: usize, at: usize) -> (K, V) {
        let row = self.leaves[leaf].remove(at);
        self.len -= 1;
        let left = self.leaves[leaf].len();
        if left == 0 {
            drop(self.leaves.remove(leaf));
        } else if left < Self::LEAF / 4 {
            // Join a neighbour if there is room to spare, so that a table that
            // was long does not keep a leaf for every few rows.
            for first in [leaf.checked_sub(1), Some(leaf)].into_iter().flatten() {
                if first + 1 < self.leaves.len()
                    && self.leaves[first].len() + self.leaves[first + 1].len() <= Self::LEAF / 2
                {
                    let mut second = self.leaves.remove(first + 1);
                    self.leaves[first].append(&mut second);
                    break;
                }
            }
        }
        row
    }

    pub(crate) fn pop_last(&mut self) -> Option<(K, V)> {
        let leaf = self.leaves.len().checked_sub(1)?;
        Some(self.take(leaf, self.leaves[leaf].len() - 1))
    }
}

impl<K: Ord, V> TcbTree<K, V> {
    /// The leaf and place of `key`, or where it would go.
    fn find<Q>(&self, key: &Q) -> Result<(usize, usize), (usize, usize)>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        // The last leaf that does not start after the key.
        let leaf = self
            .leaves
            .partition_point(|rows| {
                let first: &Q = rows[0].0.borrow();
                first <= key
            })
            .saturating_sub(1);
        let Some(rows) = self.leaves.get(leaf) else {
            return Err((0, 0));
        };
        match rows.binary_search_by(|(k, _)| k.borrow().cmp(key)) {
            Ok(at) => Ok((leaf, at)),
            Err(at) => Err((leaf, at)),
        }
    }

    pub(crate) fn contains_key<Q>(&self, key: &Q) -> bool
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.find(key).is_ok()
    }

    pub(crate) fn get<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        let (leaf, at) = self.find(key).ok()?;
        Some(&self.leaves[leaf][at].1)
    }

    pub(crate) fn get_mut<Q>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        let (leaf, at) = self.find(key).ok()?;
        Some(&mut self.leaves[leaf][at].1)
    }

    /// Insert, returning the replaced value (`BTreeMap::insert`).
    pub(crate) fn insert(&mut self, key: K, value: V) -> Option<V> {
        match self.find(&key) {
            Ok((leaf, at)) => Some(core::mem::replace(&mut self.leaves[leaf][at].1, value)),
            Err((leaf, at)) => {
                self.put(leaf, at, (key, value));
                None
            }
        }
    }

    pub(crate) fn remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        let (leaf, at) = self.find(key).ok()?;
        Some(self.take(leaf, at).1)
    }

    /// Entries with `key >= lo`, in key order.
    pub(crate) fn range_from(&self, lo: &K) -> Iter<'_, K, V> {
        let (Ok((leaf, at)) | Err((leaf, at))) = self.find(lo);
        match self.leaves.get(leaf) {
            Some(rows) => Iter {
                row: rows[at..].iter(),
                leaves: self.leaves[leaf + 1..].iter(),
            },
            None => self.iter(),
        }
    }

    /// Entries with `key <= hi`, the last one first.
    pub(crate) fn back_from(&self, hi: &K) -> impl Iterator<Item = (&K, &V)> {
        let (leaf, end) = match self.find(hi) {
            Ok((leaf, at)) => (leaf, at + 1),
            Err(place) => place,
        };
        let rows: &[(K, V)] = match self.leaves.get(leaf) {
            Some(rows) => &rows[..end],
            None => &[],
        };
        let before = &self.leaves[..leaf];
        rows.iter()
            .rev()
            .chain(before.iter().rev().flat_map(|rows| rows.iter().rev()))
            .map(|(key, value)| (key, value))
    }

    /// The last entry with `key <= hi`.
    pub(crate) fn last_to(&self, hi: &K) -> Option<(&K, &V)> {
        self.back_from(hi).next()
    }

    /// Entries with `key >= at` split off (`BTreeMap::split_off`).
    pub(crate) fn split_off(&mut self, at: &K) -> Self {
        let (Ok((leaf, row)) | Err((leaf, row))) = self.find(at);
        let mut tail = Self::new();
        if self.leaves.is_empty() {
            return tail;
        }
        tail.leaves.reserve(self.leaves.len() - leaf);
        while self.leaves.len() > leaf + 1 {
            tail.leaves.extend(self.leaves.pop());
        }
        let upper = Self::split(&mut self.leaves[leaf], row);
        if !upper.is_empty() {
            tail.leaves.push(upper);
        }
        if row == 0 {
            drop(self.leaves.pop());
        }
        tail.leaves.reverse();
        tail.len = tail.leaves.iter().map(|rows| rows.len()).sum();
        self.len -= tail.len;
        tail
    }
}

impl<K: Ord + Copy, V> TcbTree<K, V> {
    /// Entries with `lo <= key < hi`, in key order.
    pub(crate) fn range(&self, lo: &K, hi: &K) -> Range<'_, K, V> {
        Range {
            rows: self.range_from(lo),
            hi: *hi,
            inclusive: false,
        }
    }

    /// Entries with `lo <= key <= hi`, in key order.
    pub(crate) fn range_inclusive(&self, lo: &K, hi: &K) -> Range<'_, K, V> {
        Range {
            rows: self.range_from(lo),
            hi: *hi,
            inclusive: true,
        }
    }
}

impl<K, V> Default for TcbTree<K, V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: fmt::Debug, V: fmt::Debug> fmt::Debug for TcbTree<K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map().entries(self.iter()).finish()
    }
}

impl<K, V> IntoIterator for TcbTree<K, V> {
    type Item = (K, V);
    type IntoIter = core::iter::Flatten<TcbIntoIter<TcbVec<(K, V)>>>;

    fn into_iter(self) -> Self::IntoIter {
        self.leaves.into_iter().flatten()
    }
}

impl<K: Ord, V> core::ops::Index<&K> for TcbTree<K, V> {
    type Output = V;

    fn index(&self, key: &K) -> &V {
        self.get(key).expect("TcbTree: no entry for key")
    }
}

/// A sorted set: the keys of a [`TcbTree`].
pub(crate) struct TcbTreeSet<K>(TcbTree<K, ()>);

impl<K> TcbTreeSet<K> {
    pub(crate) const fn new() -> Self {
        Self(TcbTree::new())
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn first(&self) -> Option<&K> {
        self.0.iter().next().map(|(key, ())| key)
    }
}

impl<K: Ord + Copy> TcbTreeSet<K> {
    /// Insert; true when newly present (`BTreeSet::insert`).
    pub(crate) fn insert(&mut self, key: K) -> bool {
        self.0.insert(key, ()).is_none()
    }

    /// Remove; true when it was present (`BTreeSet::remove`).
    pub(crate) fn remove(&mut self, key: &K) -> bool {
        self.0.remove(key).is_some()
    }

    /// Keys with `lo <= key < hi`, in order.
    pub(crate) fn range(&self, lo: &K, hi: &K) -> Keys<'_, K> {
        Keys(self.0.range(lo, hi))
    }

    /// Keys with `lo <= key <= hi`, in order.
    pub(crate) fn range_inclusive(&self, lo: &K, hi: &K) -> Keys<'_, K> {
        Keys(self.0.range_inclusive(lo, hi))
    }

    /// The first key after `lo`.
    pub(crate) fn first_after(&self, lo: &K) -> Option<&K> {
        self.0
            .range_from(lo)
            .map(|(key, ())| key)
            .find(|key| **key > *lo)
    }
}

impl<K: fmt::Debug> fmt::Debug for TcbTreeSet<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set()
            .entries(self.0.iter().map(|(key, ())| key))
            .finish()
    }
}

/// A queue in blocks of at most [`LEAF_BYTES`].
pub(crate) struct TcbQueue<T> {
    /// None is empty but the only one.
    blocks: TcbDeque<TcbDeque<T>>,
    len: usize,
}

impl<T> TcbQueue<T> {
    const BLOCK: usize = leaf_rows::<T>();

    pub(crate) const fn new() -> Self {
        Self {
            blocks: TcbDeque::new(),
            len: 0,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.len
    }

    pub(crate) fn push_back(&mut self, value: T) {
        if self
            .blocks
            .back()
            .is_none_or(|block| block.len() >= Self::BLOCK)
        {
            self.blocks.push_back(TcbDeque::new());
        }
        let block = self.blocks.back_mut().expect("a block was just made");
        block.push_back(value);
        self.len += 1;
    }

    pub(crate) fn pop_front(&mut self) -> Option<T> {
        let block = self.blocks.front_mut()?;
        let value = block.pop_front()?;
        let empty = block.is_empty();
        self.len -= 1;
        if empty && self.blocks.len() > 1 {
            drop(self.blocks.pop_front());
        }
        Some(value)
    }

    pub(crate) fn retain(&mut self, mut keep: impl FnMut(&T) -> bool) {
        for block in self.blocks.iter_mut() {
            block.retain(&mut keep);
        }
        self.blocks.retain(|block| !block.is_empty());
        self.len = self.blocks.iter().map(|block| block.len()).sum();
    }
}

impl<T> fmt::Debug for TcbQueue<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcbQueue").field("len", &self.len).finish()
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
    use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_lib::sync::IrqSafeSpinLock;

    /// Whether the leaves of `tree` are as its docs have them.
    fn sound<K: Ord, V>(tree: &TcbTree<K, V>) -> bool {
        tree.leaves
            .iter()
            .all(|rows| !rows.is_empty() && rows.len() <= TcbTree::<K, V>::LEAF)
            && tree.leaves.iter().map(|rows| rows.len()).sum::<usize>() == tree.len()
            && tree
                .iter()
                .zip(tree.iter().skip(1))
                .all(|((a, _), (b, _))| a < b)
    }

    /// The tree does what a `BTreeMap` does, through splits and joins.
    fn smoke_tcb_tree_matches_a_btree() -> TestResult {
        // Rows of 1 KiB: 32 of them fill a leaf.
        type Row = [u64; 127];
        let mut tree = TcbTree::<u64, Row>::new();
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
                || !tree
                    .range(&lo, &hi)
                    .map(|(k, _)| k)
                    .eq(model.range(lo..hi).map(|(k, _)| k))
                || !tree
                    .range_inclusive(&lo, &hi)
                    .map(|(k, _)| k)
                    .eq(model.range(lo..=hi).map(|(k, _)| k))
                || !tree
                    .back_from(&hi)
                    .map(|(k, _)| k)
                    .eq(model.range(..=hi).rev().map(|(k, _)| k))
                || tree.last_to(&lo).map(|(k, _)| k)
                    != model.range(..=lo).next_back().map(|(k, _)| k)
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
    kernel_test_in!("filesystem/tcb_tree", smoke_tcb_tree_matches_a_btree);

    /// A set, and a queue that goes round many times its block.
    fn smoke_tcb_tree_set_and_queue() -> TestResult {
        let mut set = TcbTreeSet::<u64>::new();
        let mut model = BTreeSet::new();
        for n in 0..9000u64 {
            let key = n * 7919 % 9001;
            if !set.insert(key) || set.insert(key) || !model.insert(key) {
                return TestResult::Fail("insert misjudged a key");
            }
        }
        if !set.range(&0, &u64::MAX).eq(&model)
            || !set.range_inclusive(&5, &5).eq([5u64].iter())
            || set.first_after(&10) != model.range(11..).next()
            || set.first() != model.first()
            || !set.remove(&5)
            || set.remove(&5)
        {
            return TestResult::Fail("the set and its model differ");
        }
        let mut queue = TcbQueue::<(u64, u64)>::new();
        let mut model = VecDeque::new();
        for n in 0..20_000u64 {
            queue.push_back((n, n));
            model.push_back((n, n));
            if n % 3 == 0 && queue.pop_front() != model.pop_front() {
                return TestResult::Fail("the queue lost its order");
            }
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
    kernel_test_in!("filesystem/tcb_tree", smoke_tcb_tree_set_and_queue);

    /// More rows than one piece of contiguous memory holds, put in under a
    /// spinlock as a page fault and a write do it.
    fn smoke_tcb_tree_grows_past_the_largest_block_under_a_lock() -> TestResult {
        const ROWS: u64 = 45_000;
        let table = IrqSafeSpinLock::new(TcbTree::<u64, [u64; 12]>::new());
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
        "filesystem/tcb_tree",
        smoke_tcb_tree_grows_past_the_largest_block_under_a_lock
    );
}
