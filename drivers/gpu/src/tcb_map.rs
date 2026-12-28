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

use narf_lib::tcb_arena::TcbVec;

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
