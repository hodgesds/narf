// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Sorted tables and a queue in the TCB arena ([`crate::tcb_arena`]), for as
//! many entries as programs make: tasks, sockets, addresses, the page cache's
//! folios and tags, a tmpfs file's pages.
//!
//! A plain `BTreeMap` behind a registry that several protection domains use has
//! each node in the heap of whichever domain inserted it. These live in the
//! arena, whoever fills them.
//!
//! A sorted array outgrows the largest piece of contiguous memory there is, and
//! tables grow with their spinlock held, where nothing can be scattered over
//! single pages or waited for. Every row that goes in or out also moves all
//! behind it. So the rows lie in leaves of at most 32 KiB, with one short
//! list of the leaves: two levels of a B+ tree. No allocation is longer than a
//! leaf but for that list, which a table of a million rows keeps as short, and a
//! change moves the rows of one leaf.

use core::borrow::Borrow;
use core::fmt;
use core::iter::FusedIterator;
use core::ops::{Bound, Index, RangeBounds};

use crate::tcb_arena::{TcbDeque, TcbIntoIter, TcbVec};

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

/// A sorted map with the interface of `BTreeMap`. See the module docs.
pub struct TcbMap<K, V> {
    /// None is empty, and the keys ascend over all of them.
    leaves: TcbVec<TcbVec<(K, V)>>,
    len: usize,
}

/// The rows of a [`TcbMap`], or of a range of it, in key order.
pub struct Iter<'a, K, V> {
    front: core::slice::Iter<'a, (K, V)>,
    leaves: core::slice::Iter<'a, TcbVec<(K, V)>>,
    back: core::slice::Iter<'a, (K, V)>,
}

/// [`Iter`] with the values to change.
pub struct IterMut<'a, K, V> {
    front: core::slice::IterMut<'a, (K, V)>,
    leaves: core::slice::IterMut<'a, TcbVec<(K, V)>>,
    back: core::slice::IterMut<'a, (K, V)>,
}

/// The keys of an [`Iter`].
pub struct Keys<'a, K, V>(Iter<'a, K, V>);

/// The values of an [`Iter`].
pub struct Values<'a, K, V>(Iter<'a, K, V>);

/// The values of an [`IterMut`].
pub struct ValuesMut<'a, K, V>(IterMut<'a, K, V>);

/// The rows of a [`TcbMap`] that is no more.
pub type IntoIter<K, V> = core::iter::Flatten<TcbIntoIter<TcbVec<(K, V)>>>;

impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some((key, value)) = self.front.next() {
                return Some((key, value));
            }
            match self.leaves.next() {
                Some(rows) => self.front = rows.iter(),
                None => return self.back.next().map(|(key, value)| (key, value)),
            }
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let inner: usize = self.leaves.as_slice().iter().map(|rows| rows.len()).sum();
        let left = self.front.len() + inner + self.back.len();
        (left, Some(left))
    }
}

impl<K, V> DoubleEndedIterator for Iter<'_, K, V> {
    fn next_back(&mut self) -> Option<Self::Item> {
        loop {
            if let Some((key, value)) = self.back.next_back() {
                return Some((key, value));
            }
            match self.leaves.next_back() {
                Some(rows) => self.back = rows.iter(),
                None => return self.front.next_back().map(|(key, value)| (key, value)),
            }
        }
    }
}

impl<K, V> ExactSizeIterator for Iter<'_, K, V> {}
impl<K, V> FusedIterator for Iter<'_, K, V> {}

impl<K, V> Clone for Iter<'_, K, V> {
    fn clone(&self) -> Self {
        Self {
            front: self.front.clone(),
            leaves: self.leaves.clone(),
            back: self.back.clone(),
        }
    }
}

impl<'a, K, V> Iterator for IterMut<'a, K, V> {
    type Item = (&'a K, &'a mut V);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some((key, value)) = self.front.next() {
                return Some((&*key, value));
            }
            match self.leaves.next() {
                Some(rows) => self.front = rows.iter_mut(),
                None => return self.back.next().map(|(key, value)| (&*key, value)),
            }
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let inner: usize = self.leaves.as_slice().iter().map(|rows| rows.len()).sum();
        let left = self.front.len() + inner + self.back.len();
        (left, Some(left))
    }
}

impl<K, V> DoubleEndedIterator for IterMut<'_, K, V> {
    fn next_back(&mut self) -> Option<Self::Item> {
        loop {
            if let Some((key, value)) = self.back.next_back() {
                return Some((&*key, value));
            }
            match self.leaves.next_back() {
                Some(rows) => self.back = rows.iter_mut(),
                None => return self.front.next_back().map(|(key, value)| (&*key, value)),
            }
        }
    }
}

impl<K, V> ExactSizeIterator for IterMut<'_, K, V> {}
impl<K, V> FusedIterator for IterMut<'_, K, V> {}

macro_rules! half_of_rows {
    ($name:ident, $item:ty, $pick:expr) => {
        impl<'a, K, V> Iterator for $name<'a, K, V> {
            type Item = $item;

            fn next(&mut self) -> Option<Self::Item> {
                self.0.next().map($pick)
            }

            fn size_hint(&self) -> (usize, Option<usize>) {
                self.0.size_hint()
            }
        }

        impl<'a, K, V> DoubleEndedIterator for $name<'a, K, V> {
            fn next_back(&mut self) -> Option<Self::Item> {
                self.0.next_back().map($pick)
            }
        }

        impl<K, V> ExactSizeIterator for $name<'_, K, V> {}
        impl<K, V> FusedIterator for $name<'_, K, V> {}
    };
}

half_of_rows!(Keys, &'a K, |(key, _)| key);
half_of_rows!(Values, &'a V, |(_, value)| value);
half_of_rows!(ValuesMut, &'a mut V, |(_, value)| value);

impl<K, V> Clone for Keys<'_, K, V> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<K, V> Clone for Values<'_, K, V> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

macro_rules! debug_as_rows_left {
    ($($name:ident)*) => {$(
        impl<K, V> fmt::Debug for $name<'_, K, V> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($name))
                    .field("left", &self.len())
                    .finish()
            }
        }
    )*};
}

debug_as_rows_left!(Iter IterMut Keys Values ValuesMut);

impl<K, V> TcbMap<K, V> {
    const LEAF: usize = leaf_rows::<(K, V)>();

    pub const fn new() -> Self {
        Self {
            leaves: TcbVec::new(),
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
        self.leaves.clear();
        self.len = 0;
    }

    pub fn iter(&self) -> Iter<'_, K, V> {
        Iter {
            front: Default::default(),
            leaves: self.leaves.iter(),
            back: Default::default(),
        }
    }

    pub fn iter_mut(&mut self) -> IterMut<'_, K, V> {
        IterMut {
            front: Default::default(),
            leaves: self.leaves.iter_mut(),
            back: Default::default(),
        }
    }

    pub fn keys(&self) -> Keys<'_, K, V> {
        Keys(self.iter())
    }

    pub fn values(&self) -> Values<'_, K, V> {
        Values(self.iter())
    }

    pub fn values_mut(&mut self) -> ValuesMut<'_, K, V> {
        ValuesMut(self.iter_mut())
    }

    pub fn first_key_value(&self) -> Option<(&K, &V)> {
        self.iter().next()
    }

    pub fn last_key_value(&self) -> Option<(&K, &V)> {
        self.iter().next_back()
    }

    pub fn pop_first(&mut self) -> Option<(K, V)> {
        (self.len != 0).then(|| self.take((0, 0)))
    }

    pub fn pop_last(&mut self) -> Option<(K, V)> {
        let leaf = self.leaves.len().checked_sub(1)?;
        Some(self.take((leaf, self.leaves[leaf].len() - 1)))
    }

    #[allow(clippy::type_complexity)] // a named type: opaque drop glue extends caller borrows
    pub fn into_keys(self) -> core::iter::Map<IntoIter<K, V>, fn((K, V)) -> K> {
        self.into_iter().map(|(key, _)| key)
    }

    #[allow(clippy::type_complexity)] // a named type: opaque drop glue extends caller borrows
    pub fn into_values(self) -> core::iter::Map<IntoIter<K, V>, fn((K, V)) -> V> {
        self.into_iter().map(|(_, value)| value)
    }

    pub fn retain(&mut self, mut keep: impl FnMut(&K, &mut V) -> bool) {
        for rows in self.leaves.iter_mut() {
            let mut kept = 0;
            for at in 0..rows.len() {
                let (key, value) = &mut rows[at];
                if keep(key, value) {
                    rows.swap(kept, at);
                    kept += 1;
                }
            }
            rows.truncate(kept);
        }
        self.leaves.retain(|rows| !rows.is_empty());
        self.len = self.leaves.iter().map(|rows| rows.len()).sum();
        let mut leaf = 0;
        while leaf < self.leaves.len() {
            if !self.join(leaf) {
                leaf += 1;
            }
        }
    }

    /// Whether leaf `first` took in the one after it: if there is room to spare,
    /// so that a table that was long does not keep a leaf for every few rows, and
    /// memory for it.
    fn join(&mut self, first: usize) -> bool {
        let Some(second) = self.leaves.get(first + 1).map(|rows| rows.len()) else {
            return false;
        };
        if self.leaves[first].len() + second > Self::LEAF / 2
            || self.leaves[first].try_reserve(second).is_err()
        {
            return false;
        }
        let mut second = self.leaves.remove(first + 1);
        self.leaves[first].append(&mut second);
        true
    }

    /// Move the rows of a leaf from `at` on to `upper`, which has room for them.
    fn split(rows: &mut TcbVec<(K, V)>, at: usize, upper: &mut TcbVec<(K, V)>) {
        while rows.len() > at {
            upper.extend(rows.pop());
        }
        upper.reverse();
    }

    /// Put a row at a place where its key belongs, and say where it is then. The
    /// row comes back where there is no memory for it.
    fn put(
        &mut self,
        (mut leaf, mut at): (usize, usize),
        row: (K, V),
    ) -> Result<(usize, usize), (K, V)> {
        let is_full = self
            .leaves
            .get(leaf)
            .is_none_or(|rows| rows.len() >= Self::LEAF);
        if is_full {
            let is_end =
                leaf + 1 >= self.leaves.len() && (self.leaves.is_empty() || at == Self::LEAF);
            let mut rows = TcbVec::new();
            let room = if is_end { 1 } else { Self::LEAF / 2 };
            if self.leaves.try_reserve(1).is_err() || rows.try_reserve(room).is_err() {
                return Err(row);
            }
            if is_end {
                // Many tables are filled from their start to their end: full
                // leaves behind, and a new one for what comes.
                self.leaves.push(rows);
                leaf = self.leaves.len() - 1;
                at = 0;
            } else {
                let half = Self::LEAF / 2;
                Self::split(&mut self.leaves[leaf], half, &mut rows);
                self.leaves.insert(leaf + 1, rows);
                if at > half {
                    leaf += 1;
                    at -= half;
                }
            }
        }
        if self.leaves[leaf].try_reserve(1).is_err() {
            return Err(row);
        }
        self.leaves[leaf].insert(at, row);
        self.len += 1;
        Ok((leaf, at))
    }

    /// [`Self::put`] for a caller that has to have the row in.
    fn put_or_panic(&mut self, place: (usize, usize), row: (K, V)) -> (usize, usize) {
        match self.put(place, row) {
            Ok(place) => place,
            Err(_) => panic!("TcbMap allocation failure"),
        }
    }

    /// Take out the row at a place.
    fn take(&mut self, (leaf, at): (usize, usize)) -> (K, V) {
        let row = self.leaves[leaf].remove(at);
        self.len -= 1;
        let left = self.leaves[leaf].len();
        if left == 0 {
            drop(self.leaves.remove(leaf));
        } else if left < Self::LEAF / 4
            && !leaf.checked_sub(1).is_some_and(|first| self.join(first))
        {
            self.join(leaf);
        }
        row
    }
}

impl<K: Ord, V> TcbMap<K, V> {
    /// The place of `key`, its leaf and where in it, or where it would go.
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

    pub fn contains_key<Q>(&self, key: &Q) -> bool
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.find(key).is_ok()
    }

    pub fn get<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        let (leaf, at) = self.find(key).ok()?;
        Some(&self.leaves[leaf][at].1)
    }

    pub fn get_mut<Q>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        let (leaf, at) = self.find(key).ok()?;
        Some(&mut self.leaves[leaf][at].1)
    }

    pub fn get_key_value<Q>(&self, key: &Q) -> Option<(&K, &V)>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        let (leaf, at) = self.find(key).ok()?;
        let (key, value) = &self.leaves[leaf][at];
        Some((key, value))
    }

    /// Insert, returning the replaced value (`BTreeMap::insert`).
    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        match self.try_insert(key, value) {
            Ok(old) => old,
            Err(_) => panic!("TcbMap allocation failure"),
        }
    }

    /// [`Self::insert`] that gives the row back where there is no memory for it:
    /// for whoever can do without, as an interrupt has to that cannot wait for
    /// memory.
    pub fn try_insert(&mut self, key: K, value: V) -> Result<Option<V>, (K, V)> {
        match self.find(&key) {
            Ok((leaf, at)) => Ok(Some(core::mem::replace(
                &mut self.leaves[leaf][at].1,
                value,
            ))),
            Err(place) => self.put(place, (key, value)).map(|_| None),
        }
    }

    pub fn remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.remove_entry(key).map(|(_, value)| value)
    }

    pub fn remove_entry<Q>(&mut self, key: &Q) -> Option<(K, V)>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        let place = self.find(key).ok()?;
        Some(self.take(place))
    }

    pub fn entry(&mut self, key: K) -> Entry<'_, K, V> {
        match self.find(&key) {
            Ok(place) => Entry::Occupied(OccupiedEntry { map: self, place }),
            Err(place) => Entry::Vacant(VacantEntry {
                map: self,
                key,
                place,
            }),
        }
    }

    /// `entry(key).or_insert(default)`.
    pub fn get_or_insert(&mut self, key: K, default: V) -> &mut V {
        self.entry(key).or_insert(default)
    }

    /// `entry(key).or_default()`.
    pub fn get_or_insert_default(&mut self, key: K) -> &mut V
    where
        V: Default,
    {
        self.entry(key).or_default()
    }

    /// `entry(key).or_insert_with(make)`.
    pub fn get_or_insert_with(&mut self, key: K, make: impl FnOnce() -> V) -> &mut V {
        self.entry(key).or_insert_with(make)
    }

    /// The places of the first row of `range` and of the one after its last.
    fn ends<R: RangeBounds<K>>(&self, range: &R) -> ((usize, usize), (usize, usize)) {
        let before = |key: &K| match self.find(key) {
            Ok(place) | Err(place) => place,
        };
        let after = |key: &K| match self.find(key) {
            Ok((leaf, at)) => (leaf, at + 1),
            Err(place) => place,
        };
        let start = match range.start_bound() {
            Bound::Unbounded => (0, 0),
            Bound::Included(key) => before(key),
            Bound::Excluded(key) => after(key),
        };
        let end = match range.end_bound() {
            Bound::Unbounded => {
                let last = self.leaves.len().saturating_sub(1);
                (last, self.leaves.get(last).map_or(0, |rows| rows.len()))
            }
            Bound::Included(key) => after(key),
            Bound::Excluded(key) => before(key),
        };
        (start, end.max(start))
    }

    /// The rows with a key in `range`, in key order. None for a range that ends
    /// before it starts.
    pub fn range<R: RangeBounds<K>>(&self, range: R) -> Iter<'_, K, V> {
        let (start, end) = self.ends(&range);
        let mut rows = self.iter();
        rows.leaves = Default::default();
        let Some(first) = self.leaves.get(start.0) else {
            return rows;
        };
        if start.0 == end.0 {
            rows.front = first[start.1..end.1].iter();
        } else {
            rows.front = first[start.1..].iter();
            rows.leaves = self.leaves[start.0 + 1..end.0].iter();
            rows.back = self.leaves[end.0][..end.1].iter();
        }
        rows
    }

    /// [`Self::range`] with the values to change.
    pub fn range_mut<R: RangeBounds<K>>(&mut self, range: R) -> IterMut<'_, K, V> {
        let (start, end) = self.ends(&range);
        let mut rows = IterMut {
            front: Default::default(),
            leaves: Default::default(),
            back: Default::default(),
        };
        let Some((first, rest)) = self
            .leaves
            .get_mut(start.0..)
            .and_then(|leaves| leaves.split_first_mut())
        else {
            return rows;
        };
        if start.0 == end.0 {
            rows.front = first[start.1..end.1].iter_mut();
        } else {
            let (inner, last) = rest.split_at_mut(end.0 - start.0 - 1);
            rows.front = first[start.1..].iter_mut();
            rows.leaves = inner.iter_mut();
            rows.back = last[0][..end.1].iter_mut();
        }
        rows
    }

    /// The rows with `key >= at`, split off (`BTreeMap::split_off`).
    pub fn split_off<Q>(&mut self, at: &Q) -> Self
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        let (Ok((leaf, row)) | Err((leaf, row))) = self.find(at);
        let mut tail = Self::new();
        if self.leaves.is_empty() {
            return tail;
        }
        tail.leaves.reserve(self.leaves.len() - leaf);
        while self.leaves.len() > leaf + 1 {
            tail.leaves.extend(self.leaves.pop());
        }
        let mut upper = TcbVec::new();
        upper.reserve(self.leaves[leaf].len() - row);
        Self::split(&mut self.leaves[leaf], row, &mut upper);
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

    /// Move every row of `other` in (`BTreeMap::append`).
    pub fn append(&mut self, other: &mut Self) {
        self.extend(core::mem::take(other));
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
            leaves: self.leaves.clone(),
            len: self.len,
        }
    }
}

impl<K: fmt::Debug, V: fmt::Debug> fmt::Debug for TcbMap<K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map().entries(self.iter()).finish()
    }
}

impl<K: PartialEq, V: PartialEq> PartialEq for TcbMap<K, V> {
    fn eq(&self, other: &Self) -> bool {
        self.len == other.len && self.iter().eq(other.iter())
    }
}

impl<K: Eq, V: Eq> Eq for TcbMap<K, V> {}

impl<K: Ord, V> Extend<(K, V)> for TcbMap<K, V> {
    fn extend<I: IntoIterator<Item = (K, V)>>(&mut self, iter: I) {
        for (key, value) in iter {
            self.insert(key, value);
        }
    }
}

impl<K: Ord, V> FromIterator<(K, V)> for TcbMap<K, V> {
    fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
        let mut map = Self::new();
        map.extend(iter);
        map
    }
}

impl<K, V, Q> Index<&Q> for TcbMap<K, V>
where
    K: Ord + Borrow<Q>,
    Q: Ord + ?Sized,
{
    type Output = V;

    fn index(&self, key: &Q) -> &V {
        self.get(key).expect("TcbMap: no entry for key")
    }
}

impl<K, V> IntoIterator for TcbMap<K, V> {
    type Item = (K, V);
    type IntoIter = IntoIter<K, V>;

    fn into_iter(self) -> Self::IntoIter {
        self.leaves.into_iter().flatten()
    }
}

impl<'a, K, V> IntoIterator for &'a TcbMap<K, V> {
    type Item = (&'a K, &'a V);
    type IntoIter = Iter<'a, K, V>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<'a, K, V> IntoIterator for &'a mut TcbMap<K, V> {
    type Item = (&'a K, &'a mut V);
    type IntoIter = IterMut<'a, K, V>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter_mut()
    }
}

/// The place of a key in a [`TcbMap`] (`btree_map::Entry`).
pub enum Entry<'a, K, V> {
    Vacant(VacantEntry<'a, K, V>),
    Occupied(OccupiedEntry<'a, K, V>),
}

pub struct VacantEntry<'a, K, V> {
    map: &'a mut TcbMap<K, V>,
    key: K,
    place: (usize, usize),
}

pub struct OccupiedEntry<'a, K, V> {
    map: &'a mut TcbMap<K, V>,
    place: (usize, usize),
}

impl<'a, K, V> Entry<'a, K, V> {
    pub fn key(&self) -> &K {
        match self {
            Entry::Vacant(entry) => entry.key(),
            Entry::Occupied(entry) => entry.key(),
        }
    }

    pub fn or_insert(self, default: V) -> &'a mut V {
        match self {
            Entry::Vacant(entry) => entry.insert(default),
            Entry::Occupied(entry) => entry.into_mut(),
        }
    }

    pub fn or_insert_with(self, default: impl FnOnce() -> V) -> &'a mut V {
        match self {
            Entry::Vacant(entry) => entry.insert(default()),
            Entry::Occupied(entry) => entry.into_mut(),
        }
    }

    pub fn or_insert_with_key(self, default: impl FnOnce(&K) -> V) -> &'a mut V {
        match self {
            Entry::Vacant(entry) => {
                let value = default(entry.key());
                entry.insert(value)
            }
            Entry::Occupied(entry) => entry.into_mut(),
        }
    }

    pub fn and_modify(mut self, f: impl FnOnce(&mut V)) -> Self {
        if let Entry::Occupied(entry) = &mut self {
            f(entry.get_mut());
        }
        self
    }
}

impl<'a, K, V: Default> Entry<'a, K, V> {
    pub fn or_default(self) -> &'a mut V {
        self.or_insert_with(V::default)
    }
}

impl<'a, K, V> VacantEntry<'a, K, V> {
    pub fn key(&self) -> &K {
        &self.key
    }

    pub fn into_key(self) -> K {
        self.key
    }

    pub fn insert(self, value: V) -> &'a mut V {
        let map = self.map;
        let (leaf, at) = map.put_or_panic(self.place, (self.key, value));
        &mut map.leaves[leaf][at].1
    }
}

impl<'a, K, V> OccupiedEntry<'a, K, V> {
    fn row(&mut self) -> &mut (K, V) {
        let (leaf, at) = self.place;
        &mut self.map.leaves[leaf][at]
    }

    pub fn key(&self) -> &K {
        let (leaf, at) = self.place;
        &self.map.leaves[leaf][at].0
    }

    pub fn get(&self) -> &V {
        let (leaf, at) = self.place;
        &self.map.leaves[leaf][at].1
    }

    pub fn get_mut(&mut self) -> &mut V {
        &mut self.row().1
    }

    pub fn into_mut(self) -> &'a mut V {
        let (leaf, at) = self.place;
        let map = self.map;
        &mut map.leaves[leaf][at].1
    }

    pub fn insert(&mut self, value: V) -> V {
        core::mem::replace(self.get_mut(), value)
    }

    pub fn remove(self) -> V {
        self.remove_entry().1
    }

    pub fn remove_entry(self) -> (K, V) {
        self.map.take(self.place)
    }
}

impl<K: fmt::Debug, V: fmt::Debug> fmt::Debug for Entry<'_, K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Entry::Vacant(entry) => f.debug_tuple("Vacant").field(entry).finish(),
            Entry::Occupied(entry) => f.debug_tuple("Occupied").field(entry).finish(),
        }
    }
}

impl<K: fmt::Debug, V> fmt::Debug for VacantEntry<'_, K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VacantEntry")
            .field("key", &self.key)
            .finish()
    }
}

impl<K: fmt::Debug, V: fmt::Debug> fmt::Debug for OccupiedEntry<'_, K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OccupiedEntry")
            .field("key", self.key())
            .field("value", self.get())
            .finish()
    }
}

/// A sorted set with the interface of `BTreeSet`: the keys of a [`TcbMap`].
pub struct TcbSet<K>(TcbMap<K, ()>);

impl<K> TcbSet<K> {
    pub const fn new() -> Self {
        Self(TcbMap::new())
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn clear(&mut self) {
        self.0.clear();
    }

    pub fn iter(&self) -> Keys<'_, K, ()> {
        self.0.keys()
    }

    pub fn first(&self) -> Option<&K> {
        self.iter().next()
    }

    pub fn last(&self) -> Option<&K> {
        self.iter().next_back()
    }

    pub fn pop_first(&mut self) -> Option<K> {
        self.0.pop_first().map(|(key, ())| key)
    }

    pub fn pop_last(&mut self) -> Option<K> {
        self.0.pop_last().map(|(key, ())| key)
    }

    pub fn retain(&mut self, mut keep: impl FnMut(&K) -> bool) {
        self.0.retain(|key, ()| keep(key));
    }
}

impl<K: Ord> TcbSet<K> {
    pub fn contains<Q>(&self, key: &Q) -> bool
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.0.contains_key(key)
    }

    /// Insert; true when newly present (`BTreeSet::insert`).
    pub fn insert(&mut self, key: K) -> bool {
        self.0.insert(key, ()).is_none()
    }

    /// Remove; true when it was present (`BTreeSet::remove`).
    pub fn remove<Q>(&mut self, key: &Q) -> bool
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.0.remove(key).is_some()
    }

    /// The keys in `range`, in order.
    pub fn range<R: RangeBounds<K>>(&self, range: R) -> Keys<'_, K, ()> {
        Keys(self.0.range(range))
    }
}

impl<K> Default for TcbSet<K> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: Clone> Clone for TcbSet<K> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<K: fmt::Debug> fmt::Debug for TcbSet<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.iter()).finish()
    }
}

impl<K: Ord> Extend<K> for TcbSet<K> {
    fn extend<I: IntoIterator<Item = K>>(&mut self, iter: I) {
        for key in iter {
            self.insert(key);
        }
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
    type IntoIter = core::iter::Map<IntoIter<K, ()>, fn((K, ())) -> K>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_keys()
    }
}

impl<'a, K> IntoIterator for &'a TcbSet<K> {
    type Item = &'a K;
    type IntoIter = Keys<'a, K, ()>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// A queue in blocks of at most 32 KiB.
pub struct TcbQueue<T> {
    /// None is empty but the only one.
    blocks: TcbDeque<TcbDeque<T>>,
    len: usize,
}

impl<T> TcbQueue<T> {
    const BLOCK: usize = leaf_rows::<T>();

    pub const fn new() -> Self {
        Self {
            blocks: TcbDeque::new(),
            len: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn push_back(&mut self, value: T) {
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

    pub fn pop_front(&mut self) -> Option<T> {
        let block = self.blocks.front_mut()?;
        let value = block.pop_front()?;
        let empty = block.is_empty();
        self.len -= 1;
        if empty && self.blocks.len() > 1 {
            drop(self.blocks.pop_front());
        }
        Some(value)
    }

    pub fn retain(&mut self, mut keep: impl FnMut(&T) -> bool) {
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
    use crate::sync::IrqSafeSpinLock;
    use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
    use alloc::vec::Vec;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// Whether the leaves of `tree` are as its docs have them.
    fn sound<K: Ord, V>(tree: &TcbMap<K, V>) -> bool {
        tree.leaves
            .iter()
            .all(|rows| !rows.is_empty() && rows.len() <= TcbMap::<K, V>::LEAF)
            && tree.leaves.iter().map(|rows| rows.len()).sum::<usize>() == tree.len()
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
        bounds.into_iter().all(|range| {
            let keys: Vec<u64> = model.range(range).map(|(k, _)| *k).collect();
            tree.range(range).len() == keys.len()
                && tree.range(range).map(|(k, _)| *k).eq(keys.iter().copied())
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
        // Rows of 1 KiB: 32 of them fill a leaf.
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
    kernel_test_in!("lib/tcb_map", smoke_tcb_set_and_queue);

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
