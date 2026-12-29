// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What one destination does differently from its route: a path MTU, or
//! another first hop. Linux keeps these beside the route
//! (`rt6_insert_exception`, `net/ipv6/route.c`), with a fixed number of
//! places, and so does this table: a new destination takes the place of the
//! one that was entered longest ago.

extern crate alloc;

use crate::tcb_map::TcbMap;
use core::ops::Bound;
use narf_lib::tcb_map::TcbChunks;

/// The destinations one network namespace holds in one table:
/// `FIB6_EXCEPTION_BUCKET_SIZE` (1024) buckets of `FIB6_MAX_DEPTH` (5).
pub(crate) const MAX_EXCEPTIONS: usize = 1024 * 5;

/// A network namespace and a destination in it.
type Key = (u64, [u8; 16]);

#[derive(Debug)]
pub(crate) struct ExceptionTable<V> {
    /// Each destination's age (its key in `by_age`) and value.
    entries: TcbMap<Key, (u64, V)>,
    /// (Namespace, age) to destination: each namespace's oldest comes first.
    by_age: TcbMap<(u64, u64), [u8; 16]>,
    /// Destinations per namespace.
    held: TcbMap<u64, usize>,
    next_age: u64,
}

impl<V> ExceptionTable<V> {
    pub(crate) const fn new() -> Self {
        Self {
            entries: TcbMap::new(),
            by_age: TcbMap::new(),
            held: TcbMap::new(),
            next_age: 0,
        }
    }

    /// Enter `value` for `key` as its namespace's newest, in place of what
    /// `key` had, or of the namespace's oldest once it holds
    /// [`MAX_EXCEPTIONS`].
    pub(crate) fn insert(&mut self, key: Key, value: V) {
        self.remove(&key);
        let ns = key.0;
        if self.held.get(&ns).is_some_and(|n| *n >= MAX_EXCEPTIONS) {
            let oldest = self
                .by_age
                .range((ns, 0)..=(ns, u64::MAX))
                .next()
                .map(|(_, dst)| (ns, *dst));
            if let Some(oldest) = oldest {
                self.remove(&oldest);
            }
        }
        let age = self.next_age;
        self.next_age += 1;
        self.entries.insert(key, (age, value));
        self.by_age.insert((ns, age), key.1);
        *self.held.entry(ns).or_insert(0) += 1;
    }

    pub(crate) fn get_mut(&mut self, key: &Key) -> Option<&mut V> {
        self.entries.get_mut(key).map(|(_, value)| value)
    }

    pub(crate) fn remove(&mut self, key: &Key) {
        let Some((age, _)) = self.entries.remove(key) else {
            return;
        };
        self.by_age.remove(&(key.0, age));
        if let Some(held) = self.held.get_mut(&key.0) {
            *held -= 1;
            if *held == 0 {
                self.held.remove(&key.0);
            }
        }
    }

    /// Keep the entries `keep` picks.
    pub(crate) fn retain(&mut self, mut keep: impl FnMut(&Key, &mut V) -> bool) {
        let mut gone = TcbChunks::new();
        for (key, (_, value)) in &mut self.entries {
            if !keep(key, value) {
                gone.push(*key);
            }
        }
        for key in gone {
            self.remove(&key);
        }
    }

    /// The destinations of `net_ns_id` and their values, those behind the
    /// destination `last` if there is one.
    pub(crate) fn iter_behind(
        &self,
        net_ns_id: u64,
        last: Option<[u8; 16]>,
    ) -> impl Iterator<Item = (&[u8; 16], &V)> {
        let from = last.map_or(Bound::Included((net_ns_id, [0; 16])), |last| {
            Bound::Excluded((net_ns_id, last))
        });
        let to = Bound::Included((net_ns_id, [0xFF; 16]));
        self.entries
            .range((from, to))
            .map(|((_, dst), (_, value))| (dst, value))
    }

    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    /// Every destination, by its namespace, and what it has.
    pub(crate) fn iter(&self) -> impl Iterator<Item = (&Key, &V)> {
        self.entries.iter().map(|(key, (_, value))| (key, value))
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub(crate) fn clear(&mut self) {
        self.entries.clear();
        self.by_age.clear();
        self.held.clear();
    }

    /// Destinations held for `net_ns_id`.
    pub(crate) fn held_in(&self, net_ns_id: u64) -> usize {
        self.held.get(&net_ns_id).copied().unwrap_or(0)
    }
}
