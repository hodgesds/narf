// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Sorted-map/set/string shapes over the TCB arena (#5565 FS slice).
//!
//! `narf_lib::tcb_arena` provides `TcbVec`/`TcbBox`/`TcbArc`/
//! `TcbDeque`/`TcbString` but no ordered map, and `TcbString`
//! carries no `Ord`/`Eq`, so it cannot key one. A plain
//! `BTreeMap`/`BTreeSet`/`String` behind a cross-domain registry
//! is the mis-keying shape the arena exists to remove: its nodes
//! are allocated (and, on growth, reallocated) in whichever
//! protection domain happened to register, faulting FRAME /
//! reclaim / neighbouring-domain readers once scopes narrow.
//!
//! [`TcbMap`]/[`TcbSet`] keep entries sorted in one arena
//! `TcbVec`: lookup is binary search, insert/remove shift the
//! tail inside the arena buffer. That trades the B-tree's
//! O(log n) insert for a memmove, which is the right trade for
//! the registry/cache tables here (bounded or cold-path; one with
//! a row for every page or name that programs make is a
//! [`TcbTree`](crate::tcb_tree::TcbTree)); what it must never trade is
//! ownership — growth copies into a fresh arena buffer and is
//! never re-keyed to the caller's domain. [`ArenaString`] is
//! `TcbString` plus the `Ord`/`Eq`/`Borrow<str>` surface a map
//! key needs, over the same arena bytes.

use alloc::vec::Vec;
use core::borrow::Borrow;
use core::cmp::Ordering;
use core::fmt;

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbVec;

use crate::FsError;

/// Arena-backed string with the ordering/borrow surface of
/// `String`, for registry names and map keys.
#[derive(Clone, Default)]
pub struct ArenaString {
    bytes: TcbVec<u8>,
}

impl ArenaString {
    pub const fn new() -> Self {
        Self {
            bytes: TcbVec::new(),
        }
    }

    pub fn copy_from_str(s: &str) -> Self {
        let mut out = Self::new();
        out.bytes.extend_from_slice(s.as_bytes());
        out
    }

    pub fn as_str(&self) -> &str {
        // SAFETY: only ever built from `&str` / `char` pushes.
        unsafe { core::str::from_utf8_unchecked(self.bytes.as_slice()) }
    }

    pub fn push_str(&mut self, s: &str) {
        self.bytes.extend_from_slice(s.as_bytes());
    }

    pub fn push(&mut self, c: char) {
        let mut buf = [0u8; 4];
        self.push_str(c.encode_utf8(&mut buf));
    }

    pub fn clear(&mut self) {
        self.bytes.clear();
    }

    pub fn truncate(&mut self, len: usize) {
        self.bytes.truncate(len);
    }

    pub fn is_arena_backed(&self) -> bool {
        self.bytes.is_arena_backed()
    }
}

impl From<&str> for ArenaString {
    fn from(s: &str) -> Self {
        Self::copy_from_str(s)
    }
}

impl From<alloc::string::String> for ArenaString {
    fn from(s: alloc::string::String) -> Self {
        Self::copy_from_str(&s)
    }
}

impl From<&alloc::string::String> for ArenaString {
    fn from(s: &alloc::string::String) -> Self {
        Self::copy_from_str(s)
    }
}

impl core::ops::Deref for ArenaString {
    type Target = str;
    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl AsRef<str> for ArenaString {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Borrow<str> for ArenaString {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Debug for ArenaString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_str().fmt(f)
    }
}

impl fmt::Display for ArenaString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl PartialEq for ArenaString {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}
impl Eq for ArenaString {}
impl PartialOrd for ArenaString {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for ArenaString {
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_str().cmp(other.as_str())
    }
}
impl PartialEq<str> for ArenaString {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}
impl PartialEq<&str> for ArenaString {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}
impl PartialEq<alloc::string::String> for ArenaString {
    fn eq(&self, other: &alloc::string::String) -> bool {
        self.as_str() == other.as_str()
    }
}
impl PartialEq<ArenaString> for alloc::string::String {
    fn eq(&self, other: &ArenaString) -> bool {
        self.as_str() == other.as_str()
    }
}
impl PartialEq<ArenaString> for str {
    fn eq(&self, other: &ArenaString) -> bool {
        self == other.as_str()
    }
}
impl From<ArenaString> for alloc::string::String {
    fn from(s: ArenaString) -> Self {
        alloc::string::String::from(s.as_str())
    }
}
impl From<&ArenaString> for alloc::string::String {
    fn from(s: &ArenaString) -> Self {
        alloc::string::String::from(s.as_str())
    }
}
impl core::hash::Hash for ArenaString {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.as_str().hash(state);
    }
}

/// List what `lock` guards. The buffer, whose size a program decides with how
/// many names it makes, is allocated without the lock: under it an allocation
/// may not wait for memory, and one of many pages often fails. `most` says how
/// many items `fill` adds at the most.
pub(crate) fn list_locked<M, T>(
    lock: &IrqSafeSpinLock<M>,
    most: impl Fn(&M) -> usize,
    fill: impl Fn(&M, &mut Vec<T>),
) -> Result<Vec<T>, FsError> {
    let mut room = 0;
    loop {
        let mut out = Vec::new();
        out.try_reserve_exact(room)
            .map_err(|_| FsError::OutOfMemory)?;
        let guard = lock.lock();
        let listed: &M = &guard;
        let most = most(listed);
        if most <= out.capacity() {
            fill(listed, &mut out);
            drop(guard);
            return Ok(out);
        }
        room = most;
    }
}

/// Sorted arena map: the `BTreeMap` surface the filesystem
/// registries/caches use, over one arena buffer.
pub struct TcbMap<K, V> {
    entries: TcbVec<(K, V)>,
}

impl<K, V> TcbMap<K, V> {
    pub const fn new() -> Self {
        Self {
            entries: TcbVec::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Room for `additional` more keys, or an error where there is no memory
    /// for them (`Vec::try_reserve`). The buffer is one piece, so for a map
    /// that a program can fill this comes before [`Self::insert`].
    pub fn try_reserve(&mut self, additional: usize) -> Result<(), ()> {
        self.entries.try_reserve(additional)
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// The sorted entries, for range scans the caller slices
    /// itself.
    pub fn entries(&self) -> &[(K, V)] {
        self.entries.as_slice()
    }

    #[allow(clippy::type_complexity)] // concrete Map: opaque drop glue extends caller borrows
    pub fn iter(&self) -> core::iter::Map<core::slice::Iter<'_, (K, V)>, fn(&(K, V)) -> (&K, &V)> {
        self.entries.iter().map(|(k, v)| (k, v))
    }

    #[allow(clippy::type_complexity)] // concrete Map: opaque drop glue extends caller borrows
    pub fn iter_mut(
        &mut self,
    ) -> core::iter::Map<core::slice::IterMut<'_, (K, V)>, fn(&mut (K, V)) -> (&K, &mut V)> {
        self.entries.iter_mut().map(|(k, v)| (&*k, v))
    }

    #[allow(clippy::type_complexity)] // concrete Map: opaque drop glue extends caller borrows
    pub fn keys(&self) -> core::iter::Map<core::slice::Iter<'_, (K, V)>, fn(&(K, V)) -> &K> {
        self.entries.iter().map(|(k, _)| k)
    }

    #[allow(clippy::type_complexity)] // concrete Map: opaque drop glue extends caller borrows
    pub fn values(&self) -> core::iter::Map<core::slice::Iter<'_, (K, V)>, fn(&(K, V)) -> &V> {
        self.entries.iter().map(|(_, v)| v)
    }

    #[allow(clippy::type_complexity)] // concrete Map: opaque drop glue extends caller borrows
    pub fn values_mut(
        &mut self,
    ) -> core::iter::Map<core::slice::IterMut<'_, (K, V)>, fn(&mut (K, V)) -> &mut V> {
        self.entries.iter_mut().map(|(_, v)| v)
    }

    pub fn first_key_value(&self) -> Option<(&K, &V)> {
        self.entries.first().map(|(k, v)| (k, v))
    }

    pub fn last_key_value(&self) -> Option<(&K, &V)> {
        self.entries.last().map(|(k, v)| (k, v))
    }

    pub fn pop_first(&mut self) -> Option<(K, V)> {
        (!self.entries.is_empty()).then(|| self.entries.remove(0))
    }

    pub fn pop_last(&mut self) -> Option<(K, V)> {
        self.entries.pop()
    }

    #[allow(clippy::type_complexity)] // concrete Map: opaque drop glue extends caller borrows
    pub fn into_values(
        self,
    ) -> core::iter::Map<narf_lib::tcb_arena::TcbIntoIter<(K, V)>, fn((K, V)) -> V> {
        self.entries.into_iter().map(|(_, v)| v)
    }

    #[allow(clippy::type_complexity)] // concrete Map: opaque drop glue extends caller borrows
    pub fn into_keys(
        self,
    ) -> core::iter::Map<narf_lib::tcb_arena::TcbIntoIter<(K, V)>, fn((K, V)) -> K> {
        self.entries.into_iter().map(|(k, _)| k)
    }
}

impl<K: Ord, V> TcbMap<K, V> {
    fn search<Q>(&self, key: &Q) -> Result<usize, usize>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.entries.binary_search_by(|(k, _)| k.borrow().cmp(key))
    }

    pub fn contains_key<Q>(&self, key: &Q) -> bool
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.search(key).is_ok()
    }

    pub fn get<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.search(key).ok().map(|i| &self.entries[i].1)
    }

    pub fn get_mut<Q>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        match self.search(key) {
            Ok(i) => Some(&mut self.entries.as_mut_slice()[i].1),
            Err(_) => None,
        }
    }

    pub fn get_key_value<Q>(&self, key: &Q) -> Option<(&K, &V)>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.search(key)
            .ok()
            .map(|i| (&self.entries[i].0, &self.entries[i].1))
    }

    /// Insert, returning the replaced value (`BTreeMap::insert`).
    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        match self.search(&key) {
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

    /// `entry(key).or_insert(default)`.
    pub fn get_or_insert(&mut self, key: K, default: V) -> &mut V {
        match self.search(&key) {
            Ok(i) => &mut self.entries.as_mut_slice()[i].1,
            Err(i) => {
                self.entries.insert(i, (key, default));
                &mut self.entries.as_mut_slice()[i].1
            }
        }
    }

    /// `entry(key).or_default()`.
    pub fn get_or_insert_default(&mut self, key: K) -> &mut V
    where
        V: Default,
    {
        self.get_or_insert_with(key, V::default)
    }

    /// Entries with `key >= at` split off (`BTreeMap::split_off`).
    pub fn split_off(&mut self, at: &K) -> Self {
        let start = self.entries.partition_point(|(k, _)| k < at);
        let mut tail = Self::new();
        while self.entries.len() > start {
            tail.entries.push(self.entries.remove(start));
        }
        tail
    }

    /// `entry(key).or_insert_with(make)`.
    pub fn get_or_insert_with(&mut self, key: K, make: impl FnOnce() -> V) -> &mut V {
        match self.search(&key) {
            Ok(i) => &mut self.entries.as_mut_slice()[i].1,
            Err(i) => {
                let value = make();
                self.entries.insert(i, (key, value));
                &mut self.entries.as_mut_slice()[i].1
            }
        }
    }

    pub fn remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.search(key).ok().map(|i| self.entries.remove(i).1)
    }

    /// Entries with `lo <= key < hi`, in key order.
    pub fn range(&self, lo: &K, hi: &K) -> &[(K, V)] {
        let start = self.entries.partition_point(|(k, _)| k < lo);
        let end = self.entries.partition_point(|(k, _)| k < hi);
        &self.entries.as_slice()[start..end.max(start)]
    }

    /// Entries with `key >= lo`, in key order.
    pub fn range_from(&self, lo: &K) -> &[(K, V)] {
        let start = self.entries.partition_point(|(k, _)| k < lo);
        &self.entries.as_slice()[start..]
    }

    /// Entries with `key < hi`, in key order.
    pub fn range_to(&self, hi: &K) -> &[(K, V)] {
        let end = self.entries.partition_point(|(k, _)| k < hi);
        &self.entries.as_slice()[..end]
    }

    /// Entries with `lo <= key <= hi`, in key order.
    pub fn range_inclusive(&self, lo: &K, hi: &K) -> &[(K, V)] {
        let start = self.entries.partition_point(|(k, _)| k < lo);
        let end = self.entries.partition_point(|(k, _)| k <= hi);
        &self.entries.as_slice()[start..end.max(start)]
    }

    /// Entries with `key <= hi`, in key order.
    pub fn range_to_inclusive(&self, hi: &K) -> &[(K, V)] {
        let end = self.entries.partition_point(|(k, _)| k <= hi);
        &self.entries.as_slice()[..end]
    }

    /// Entries with `key > lo`, in key order.
    pub fn range_after(&self, lo: &K) -> &[(K, V)] {
        let start = self.entries.partition_point(|(k, _)| k <= lo);
        &self.entries.as_slice()[start..]
    }

    /// Move every entry of `other` in (`BTreeMap::append`).
    pub fn append(&mut self, other: &mut Self) {
        while let Some((k, v)) = other.pop_first() {
            self.insert(k, v);
        }
    }

    pub fn retain(&mut self, mut keep: impl FnMut(&K, &mut V) -> bool) {
        let mut i = 0;
        while i < self.entries.len() {
            let (k, v) = &mut self.entries.as_mut_slice()[i];
            if keep(k, v) {
                i += 1;
            } else {
                self.entries.remove(i);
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

impl<K: fmt::Debug, V: fmt::Debug> fmt::Debug for TcbMap<K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map().entries(self.iter()).finish()
    }
}

impl<K: Ord, V> FromIterator<(K, V)> for TcbMap<K, V> {
    fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
        let mut out = Self::new();
        out.extend(iter);
        out
    }
}

impl<K: Ord, V> Extend<(K, V)> for TcbMap<K, V> {
    fn extend<I: IntoIterator<Item = (K, V)>>(&mut self, iter: I) {
        for (k, v) in iter {
            self.insert(k, v);
        }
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

impl<K: Ord, V> core::ops::Index<&K> for TcbMap<K, V> {
    type Output = V;
    fn index(&self, key: &K) -> &V {
        self.get(key).expect("TcbMap: no entry for key")
    }
}

/// Sorted arena set: the `BTreeSet` surface, over one arena
/// buffer.
pub struct TcbSet<K> {
    entries: TcbVec<K>,
}

impl<K> TcbSet<K> {
    pub const fn new() -> Self {
        Self {
            entries: TcbVec::new(),
        }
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

    pub fn iter(&self) -> impl Iterator<Item = &K> {
        self.entries.iter()
    }

    pub fn first(&self) -> Option<&K> {
        self.entries.first()
    }

    pub fn last(&self) -> Option<&K> {
        self.entries.last()
    }

    pub fn pop_first(&mut self) -> Option<K> {
        (!self.entries.is_empty()).then(|| self.entries.remove(0))
    }

    pub fn pop_last(&mut self) -> Option<K> {
        self.entries.pop()
    }
}

impl<K: Ord> TcbSet<K> {
    fn search<Q>(&self, key: &Q) -> Result<usize, usize>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.entries.binary_search_by(|k| k.borrow().cmp(key))
    }

    pub fn contains<Q>(&self, key: &Q) -> bool
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.search(key).is_ok()
    }

    /// Insert; true when newly present (`BTreeSet::insert`).
    pub fn insert(&mut self, key: K) -> bool {
        match self.search(&key) {
            Ok(_) => false,
            Err(i) => {
                self.entries.insert(i, key);
                true
            }
        }
    }

    /// Remove; true when it was present (`BTreeSet::remove`).
    pub fn remove<Q>(&mut self, key: &Q) -> bool
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        match self.search(key) {
            Ok(i) => {
                self.entries.remove(i);
                true
            }
            Err(_) => false,
        }
    }

    /// Entries with `lo <= key < hi`, in order.
    pub fn range(&self, lo: &K, hi: &K) -> &[K] {
        let start = self.entries.partition_point(|k| k < lo);
        let end = self.entries.partition_point(|k| k < hi);
        &self.entries.as_slice()[start..end.max(start)]
    }

    /// Entries with `lo <= key <= hi`, in order.
    pub fn range_inclusive(&self, lo: &K, hi: &K) -> &[K] {
        let start = self.entries.partition_point(|k| k < lo);
        let end = self.entries.partition_point(|k| k <= hi);
        &self.entries.as_slice()[start..end.max(start)]
    }

    /// Entries with `key >= lo`, in order.
    pub fn range_from(&self, lo: &K) -> &[K] {
        let start = self.entries.partition_point(|k| k < lo);
        &self.entries.as_slice()[start..]
    }

    /// Entries with `key > lo`, in order.
    pub fn range_after(&self, lo: &K) -> &[K] {
        let start = self.entries.partition_point(|k| k <= lo);
        &self.entries.as_slice()[start..]
    }

    pub fn retain(&mut self, mut keep: impl FnMut(&K) -> bool) {
        self.entries.retain(|k| keep(k));
    }
}

impl<K> Default for TcbSet<K> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: Clone> Clone for TcbSet<K> {
    fn clone(&self) -> Self {
        Self {
            entries: self.entries.clone(),
        }
    }
}

impl<K: fmt::Debug> fmt::Debug for TcbSet<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.iter()).finish()
    }
}

impl<K: Ord> FromIterator<K> for TcbSet<K> {
    fn from_iter<I: IntoIterator<Item = K>>(iter: I) -> Self {
        let mut out = Self::new();
        out.extend(iter);
        out
    }
}

impl<K: Ord> Extend<K> for TcbSet<K> {
    fn extend<I: IntoIterator<Item = K>>(&mut self, iter: I) {
        for k in iter {
            self.insert(k);
        }
    }
}

impl<K> IntoIterator for TcbSet<K> {
    type Item = K;
    type IntoIter = narf_lib::tcb_arena::TcbIntoIter<K>;
    fn into_iter(self) -> Self::IntoIter {
        self.entries.into_iter()
    }
}

impl<'a, K> IntoIterator for &'a TcbSet<K> {
    type Item = &'a K;
    type IntoIter = core::slice::Iter<'a, K>;
    fn into_iter(self) -> Self::IntoIter {
        self.entries.iter()
    }
}
