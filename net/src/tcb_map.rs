// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Arena-backed ordered map for cross-domain registries (#5565).
//!
//! `narf_lib::tcb_arena` has no map container, and a `BTreeMap`'s
//! nodes are allocated by whichever domain inserts first — a
//! registry inserted from a driver/module domain and read from
//! FRAME, syscall, or DRIVER_0 paths keys its nodes to the
//! inserting domain. [`TcbMap`] is the same ordered-map shape
//! over a sorted [`TcbVec`]: the one buffer lives in the TCB
//! arena, growth copies into a fresh arena buffer, and no node
//! is ever keyed to a caller. Lookup is binary search; insert
//! and remove shift the tail, so this is for registries and
//! control-path tables (the shape the scheduler authority
//! registry already took), not for per-frame hash tables.
//! Iteration order is key order, as with `BTreeMap`.

use core::borrow::Borrow;
use core::fmt;
use core::ops::{Bound, Index, RangeBounds};

use narf_lib::tcb_arena::TcbVec;

/// Ordered map whose storage is a TCB-arena buffer. See the
/// module docs.
pub(crate) struct TcbMap<K, V> {
    entries: TcbVec<(K, V)>,
}

// BTreeMap-parity surface; not every method has a caller yet.
#[allow(dead_code)]
impl<K, V> TcbMap<K, V> {
    pub(crate) const fn new() -> Self {
        Self {
            entries: TcbVec::new(),
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub(crate) fn clear(&mut self) {
        self.entries.clear();
    }

    #[allow(clippy::type_complexity)] // concrete Map: opaque drop glue extends caller borrows
    pub(crate) fn iter(
        &self,
    ) -> core::iter::Map<core::slice::Iter<'_, (K, V)>, fn(&(K, V)) -> (&K, &V)> {
        self.entries.iter().map(|(k, v)| (k, v))
    }

    #[allow(clippy::type_complexity)] // concrete Map: opaque drop glue extends caller borrows
    pub(crate) fn iter_mut(
        &mut self,
    ) -> core::iter::Map<core::slice::IterMut<'_, (K, V)>, fn(&mut (K, V)) -> (&K, &mut V)> {
        self.entries.iter_mut().map(|(k, v)| (&*k, v))
    }

    #[allow(clippy::type_complexity)] // concrete Map: opaque drop glue extends caller borrows
    pub(crate) fn keys(&self) -> core::iter::Map<core::slice::Iter<'_, (K, V)>, fn(&(K, V)) -> &K> {
        self.entries.iter().map(|(k, _)| k)
    }

    #[allow(clippy::type_complexity)] // concrete Map: opaque drop glue extends caller borrows
    pub(crate) fn values(
        &self,
    ) -> core::iter::Map<core::slice::Iter<'_, (K, V)>, fn(&(K, V)) -> &V> {
        self.entries.iter().map(|(_, v)| v)
    }

    #[allow(clippy::type_complexity)] // concrete Map: opaque drop glue extends caller borrows
    pub(crate) fn values_mut(
        &mut self,
    ) -> core::iter::Map<core::slice::IterMut<'_, (K, V)>, fn(&mut (K, V)) -> &mut V> {
        self.entries.iter_mut().map(|(_, v)| v)
    }

    pub(crate) fn first_key_value(&self) -> Option<(&K, &V)> {
        self.entries.first().map(|(k, v)| (k, v))
    }

    pub(crate) fn last_key_value(&self) -> Option<(&K, &V)> {
        self.entries.last().map(|(k, v)| (k, v))
    }

    pub(crate) fn pop_first(&mut self) -> Option<(K, V)> {
        if self.entries.is_empty() {
            None
        } else {
            Some(self.entries.remove(0))
        }
    }

    pub(crate) fn pop_last(&mut self) -> Option<(K, V)> {
        self.entries.pop()
    }
}

// BTreeMap-parity surface; not every method has a caller yet.
#[allow(dead_code)]
impl<K: Ord, V> TcbMap<K, V> {
    fn position<Q: Ord + ?Sized>(&self, key: &Q) -> Result<usize, usize>
    where
        K: Borrow<Q>,
    {
        self.entries.binary_search_by(|(k, _)| k.borrow().cmp(key))
    }

    pub(crate) fn get<Q: Ord + ?Sized>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
    {
        self.position(key).ok().map(|i| &self.entries[i].1)
    }

    pub(crate) fn get_mut<Q: Ord + ?Sized>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
    {
        match self.position(key) {
            Ok(i) => Some(&mut self.entries.as_mut_slice()[i].1),
            Err(_) => None,
        }
    }

    pub(crate) fn get_key_value<Q: Ord + ?Sized>(&self, key: &Q) -> Option<(&K, &V)>
    where
        K: Borrow<Q>,
    {
        self.position(key)
            .ok()
            .map(|i| (&self.entries[i].0, &self.entries[i].1))
    }

    pub(crate) fn contains_key<Q: Ord + ?Sized>(&self, key: &Q) -> bool
    where
        K: Borrow<Q>,
    {
        self.position(key).is_ok()
    }

    pub(crate) fn insert(&mut self, key: K, value: V) -> Option<V> {
        match self.position(&key) {
            Ok(i) => Some(core::mem::replace(
                &mut self.entries.as_mut_slice()[i].1,
                value,
            )),
            Err(i) => {
                self.entries.insert(i, (key, value));
                None
            }
        }
    }

    pub(crate) fn remove<Q: Ord + ?Sized>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
    {
        match self.position(key) {
            Ok(i) => Some(self.entries.remove(i).1),
            Err(_) => None,
        }
    }

    pub(crate) fn remove_entry<Q: Ord + ?Sized>(&mut self, key: &Q) -> Option<(K, V)>
    where
        K: Borrow<Q>,
    {
        match self.position(key) {
            Ok(i) => Some(self.entries.remove(i)),
            Err(_) => None,
        }
    }

    /// Those that stay move once, so however many go it takes one pass.
    pub(crate) fn retain(&mut self, mut keep: impl FnMut(&K, &mut V) -> bool) {
        let entries = self.entries.as_mut_slice();
        let mut kept = 0;
        for at in 0..entries.len() {
            let (k, v) = &mut entries[at];
            if keep(k, v) {
                entries.swap(kept, at);
                kept += 1;
            }
        }
        self.entries.truncate(kept);
    }

    pub(crate) fn append(&mut self, other: &mut Self) {
        let drained = core::mem::take(&mut other.entries);
        for (k, v) in drained {
            self.insert(k, v);
        }
    }

    pub(crate) fn split_off<Q: Ord + ?Sized>(&mut self, key: &Q) -> Self
    where
        K: Borrow<Q>,
    {
        let at = match self.position(key) {
            Ok(i) | Err(i) => i,
        };
        let mut tail = TcbVec::new();
        while self.entries.len() > at {
            tail.push(self.entries.remove(at));
        }
        Self { entries: tail }
    }

    fn range_bounds<R: RangeBounds<K>>(&self, range: &R) -> (usize, usize) {
        let start = match range.start_bound() {
            Bound::Unbounded => 0,
            Bound::Included(k) => self.entries.partition_point(|(ek, _)| ek < k),
            Bound::Excluded(k) => self.entries.partition_point(|(ek, _)| ek <= k),
        };
        let end = match range.end_bound() {
            Bound::Unbounded => self.entries.len(),
            Bound::Included(k) => self.entries.partition_point(|(ek, _)| ek <= k),
            Bound::Excluded(k) => self.entries.partition_point(|(ek, _)| ek < k),
        };
        (start, end.max(start))
    }

    #[allow(clippy::type_complexity)] // concrete Map: opaque drop glue extends caller borrows
    pub(crate) fn range<R: RangeBounds<K>>(
        &self,
        range: R,
    ) -> core::iter::Map<core::slice::Iter<'_, (K, V)>, fn(&(K, V)) -> (&K, &V)> {
        let (start, end) = self.range_bounds(&range);
        self.entries[start..end].iter().map(|(k, v)| (k, v))
    }

    #[allow(clippy::type_complexity)] // concrete Map: opaque drop glue extends caller borrows
    pub(crate) fn range_mut<R: RangeBounds<K>>(
        &mut self,
        range: R,
    ) -> core::iter::Map<core::slice::IterMut<'_, (K, V)>, fn(&mut (K, V)) -> (&K, &mut V)> {
        let (start, end) = self.range_bounds(&range);
        self.entries.as_mut_slice()[start..end]
            .iter_mut()
            .map(|(k, v)| (&*k, v))
    }

    pub(crate) fn entry(&mut self, key: K) -> Entry<'_, K, V> {
        match self.position(&key) {
            Ok(index) => Entry::Occupied(OccupiedEntry { map: self, index }),
            Err(index) => Entry::Vacant(VacantEntry {
                map: self,
                key,
                index,
            }),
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

impl<K: fmt::Debug, V: fmt::Debug> fmt::Debug for TcbMap<K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map().entries(self.iter()).finish()
    }
}

impl<K: PartialEq, V: PartialEq> PartialEq for TcbMap<K, V> {
    fn eq(&self, other: &Self) -> bool {
        self.entries.as_slice() == other.entries.as_slice()
    }
}

impl<K: Ord, V> Extend<(K, V)> for TcbMap<K, V> {
    fn extend<I: IntoIterator<Item = (K, V)>>(&mut self, iter: I) {
        for (k, v) in iter {
            self.insert(k, v);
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

impl<K: Ord, V, Q: Ord + ?Sized> Index<&Q> for TcbMap<K, V>
where
    K: Borrow<Q>,
{
    type Output = V;

    fn index(&self, key: &Q) -> &V {
        self.get(key).expect("no entry found for key")
    }
}

impl<K, V> IntoIterator for TcbMap<K, V> {
    type Item = (K, V);
    type IntoIter = narf_lib::tcb_arena::TcbIntoIter<(K, V)>;

    fn into_iter(self) -> Self::IntoIter {
        self.entries.into_iter()
    }
}

impl<'a, K, V> IntoIterator for &'a TcbMap<K, V> {
    type Item = (&'a K, &'a V);
    type IntoIter =
        core::iter::Map<core::slice::Iter<'a, (K, V)>, fn(&'a (K, V)) -> (&'a K, &'a V)>;

    fn into_iter(self) -> Self::IntoIter {
        self.entries.iter().map(|(k, v)| (k, v))
    }
}

impl<'a, K, V> IntoIterator for &'a mut TcbMap<K, V> {
    type Item = (&'a K, &'a mut V);
    type IntoIter =
        core::iter::Map<core::slice::IterMut<'a, (K, V)>, fn(&'a mut (K, V)) -> (&'a K, &'a mut V)>;

    fn into_iter(self) -> Self::IntoIter {
        self.entries
            .as_mut_slice()
            .iter_mut()
            .map(|(k, v)| (&*k, v))
    }
}

/// `BTreeMap::entry` shape over [`TcbMap`].
pub(crate) enum Entry<'a, K, V> {
    Vacant(VacantEntry<'a, K, V>),
    Occupied(OccupiedEntry<'a, K, V>),
}

pub(crate) struct VacantEntry<'a, K, V> {
    map: &'a mut TcbMap<K, V>,
    key: K,
    index: usize,
}

pub(crate) struct OccupiedEntry<'a, K, V> {
    map: &'a mut TcbMap<K, V>,
    index: usize,
}

// BTreeMap-parity surface; not every method has a caller yet.
#[allow(dead_code)]
impl<'a, K, V> Entry<'a, K, V> {
    pub(crate) fn key(&self) -> &K {
        match self {
            Entry::Vacant(entry) => entry.key(),
            Entry::Occupied(entry) => entry.key(),
        }
    }

    pub(crate) fn or_insert(self, default: V) -> &'a mut V {
        match self {
            Entry::Vacant(entry) => entry.insert(default),
            Entry::Occupied(entry) => entry.into_mut(),
        }
    }

    pub(crate) fn or_insert_with(self, default: impl FnOnce() -> V) -> &'a mut V {
        match self {
            Entry::Vacant(entry) => entry.insert(default()),
            Entry::Occupied(entry) => entry.into_mut(),
        }
    }

    pub(crate) fn or_insert_with_key(self, default: impl FnOnce(&K) -> V) -> &'a mut V {
        match self {
            Entry::Vacant(entry) => {
                let value = default(entry.key());
                entry.insert(value)
            }
            Entry::Occupied(entry) => entry.into_mut(),
        }
    }

    pub(crate) fn and_modify(mut self, f: impl FnOnce(&mut V)) -> Self {
        if let Entry::Occupied(entry) = &mut self {
            f(entry.get_mut());
        }
        self
    }
}

impl<'a, K, V: Default> Entry<'a, K, V> {
    pub(crate) fn or_default(self) -> &'a mut V {
        self.or_insert_with(V::default)
    }
}

// BTreeMap-parity surface; not every method has a caller yet.
#[allow(dead_code)]
impl<'a, K, V> VacantEntry<'a, K, V> {
    pub(crate) fn key(&self) -> &K {
        &self.key
    }

    pub(crate) fn into_key(self) -> K {
        self.key
    }

    pub(crate) fn insert(self, value: V) -> &'a mut V {
        self.map.entries.insert(self.index, (self.key, value));
        &mut self.map.entries.as_mut_slice()[self.index].1
    }
}

// BTreeMap-parity surface; not every method has a caller yet.
#[allow(dead_code)]
impl<'a, K, V> OccupiedEntry<'a, K, V> {
    pub(crate) fn key(&self) -> &K {
        &self.map.entries[self.index].0
    }

    pub(crate) fn get(&self) -> &V {
        &self.map.entries[self.index].1
    }

    pub(crate) fn get_mut(&mut self) -> &mut V {
        &mut self.map.entries.as_mut_slice()[self.index].1
    }

    pub(crate) fn into_mut(self) -> &'a mut V {
        &mut self.map.entries.as_mut_slice()[self.index].1
    }

    pub(crate) fn insert(&mut self, value: V) -> V {
        core::mem::replace(&mut self.map.entries.as_mut_slice()[self.index].1, value)
    }

    pub(crate) fn remove(self) -> V {
        self.map.entries.remove(self.index).1
    }

    pub(crate) fn remove_entry(self) -> (K, V) {
        self.map.entries.remove(self.index)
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
