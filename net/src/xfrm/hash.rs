// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md (`net/xfrm/xfrm_hash.c`,
// `net/xfrm/xfrm_hash.h`, `net/xfrm/xfrm_state.c`,
// `net/xfrm/xfrm_policy.c`).

//! Hash tables of SAs and of policies. An entry is in several chains, one for
//! each way it is asked for, and the number of chains doubles as entries come
//! (`xfrm_hash_grow_check`, `xfrm_hash_resize`), so what a lookup reads does
//! not depend on how many entries there are.
//!
//! The entries are in one array and name each other by their place in it. The
//! last one moves into the place of one that goes, so a place names an entry
//! only until the next one is taken out.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::mem::replace;

use narf_lib::sync::OnceLock;

use super::uapi::{XAddr, AF_INET};

/// No entry.
const NIL: u32 = u32::MAX;

/// The chains of an empty table (`xfrm_state_init`, `xfrm_policy_init`).
const MIN_BUCKETS: usize = 8;

/// `xfrm_state_hashmax`, `xfrm_policy_hashmax`.
pub(super) const MAX_BUCKETS: usize = 1 << 20;

/// An entry that is in up to `N` chains.
pub(super) trait Hashed<const N: usize> {
    /// The hash of the entry's key in `chain`; `None` when it has none there.
    fn hash(&self, chain: usize) -> Option<u32>;

    /// Whether the entry, coming new into a chain, goes ahead of `other`.
    fn ahead_of(&self, other: &Self, chain: usize) -> bool;
}

/// The hash of a key. Its secret is drawn once, so chains are of even length
/// whatever addresses are in use, and stays, since the chains keep what was
/// hashed with it.
pub(super) fn hash(key: &[u64]) -> u32 {
    static SECRET: OnceLock<[u64; 2]> = OnceLock::new();
    let secret = SECRET.get_or_init(|| {
        let (mut k0, mut k1) = ([0u8; 8], [0u8; 8]);
        crate::ip_output::get_random_bytes(&mut k0);
        crate::ip_output::get_random_bytes(&mut k1);
        [u64::from_ne_bytes(k0), u64::from_ne_bytes(k1)]
    });
    crate::ip_output::siphash24(secret, key) as u32
}

/// What `addr` adds to a key: for IPv4 its first four bytes only.
pub(super) fn addr_words(addr: &XAddr, family: u16) -> [u64; 2] {
    let bits = u128::from_be_bytes(*addr);
    let high = (bits >> 64) as u64;
    if family == AF_INET {
        [high >> 32, 0]
    } else {
        [high, bits as u64]
    }
}

#[derive(Debug)]
struct Slot<T, const N: usize> {
    item: T,
    /// Grows with every entry that is added.
    stamp: u64,
    hash: [Option<u32>; N],
    prev: [u32; N],
    next: [u32; N],
}

#[derive(Debug)]
pub(super) struct Table<T, const N: usize> {
    slots: Vec<Slot<T, N>>,
    /// The first entry of each chain; the same power of two for all `N`, or
    /// none before the first entry.
    heads: [Vec<u32>; N],
    stamp: u64,
    /// Where the entry with each `Slot::stamp` is (`xfrm.state_all`,
    /// `xfrm.policy_all`).
    by_stamp: BTreeMap<u64, u32>,
}

impl<T: Hashed<N>, const N: usize> Default for Table<T, N> {
    fn default() -> Self {
        Self {
            slots: Vec::new(),
            heads: core::array::from_fn(|_| Vec::new()),
            stamp: 0,
            by_stamp: BTreeMap::new(),
        }
    }
}

impl<T: Hashed<N>, const N: usize> Table<T, N> {
    pub(super) fn len(&self) -> usize {
        self.slots.len()
    }

    /// How many chains there are for one way to ask.
    pub(super) fn buckets(&self) -> usize {
        self.heads
            .first()
            .map_or(MIN_BUCKETS, |heads| heads.len().max(MIN_BUCKETS))
    }

    fn bucket(&self, hash: u32) -> usize {
        hash as usize & (self.buckets() - 1)
    }

    pub(super) fn insert(&mut self, item: T) {
        if self.slots.is_empty() {
            self.heads = core::array::from_fn(|_| alloc::vec![NIL; MIN_BUCKETS]);
        } else if self.slots.len() >= self.buckets() && self.buckets() < MAX_BUCKETS {
            self.grow();
        }
        let at = self.slots.len() as u32;
        let hash = core::array::from_fn(|chain| item.hash(chain));
        self.stamp += 1;
        self.slots.push(Slot {
            item,
            stamp: self.stamp,
            hash,
            prev: [NIL; N],
            next: [NIL; N],
        });
        self.by_stamp.insert(self.stamp, at);
        for chain in 0..N {
            self.link(at, chain);
        }
    }

    /// Take the entry at `at` out.
    pub(super) fn remove(&mut self, at: u32) -> T {
        for chain in 0..N {
            self.unlink(at, chain);
        }
        let slot = self.slots.swap_remove(at as usize);
        self.by_stamp.remove(&slot.stamp);
        if (at as usize) < self.slots.len() {
            // The last one is here now: tell its neighbours.
            self.by_stamp.insert(self.slots[at as usize].stamp, at);
            for chain in 0..N {
                let moved = &self.slots[at as usize];
                let (prev, next) = (moved.prev[chain], moved.next[chain]);
                if let Some(hash) = moved.hash[chain] {
                    self.follow(chain, hash, prev, at);
                    if next != NIL {
                        self.slots[next as usize].prev[chain] = at;
                    }
                }
            }
        }
        if self.slots.is_empty() {
            // The room goes with the last entry.
            self.slots = Vec::new();
            self.heads = core::array::from_fn(|_| Vec::new());
        }
        slot.item
    }

    /// The entry at `at`, to change what is not in its keys.
    pub(super) fn item_mut(&mut self, at: u32) -> &mut T {
        &mut self.slots[at as usize].item
    }

    /// Take out the entries for which `gone` holds.
    pub(super) fn drain(&mut self, mut gone: impl FnMut(&T) -> bool) -> Vec<T> {
        let mut out = Vec::new();
        let mut at = 0;
        while let Some(slot) = self.slots.get(at) {
            if gone(&slot.item) {
                out.push(self.remove(at as u32));
            } else {
                at += 1;
            }
        }
        out
    }

    /// The key of the entry at `at` changed for `chain`.
    pub(super) fn rehash(&mut self, at: u32, chain: usize) {
        self.unlink(at, chain);
        let slot = &mut self.slots[at as usize];
        slot.hash[chain] = slot.item.hash(chain);
        self.link(at, chain);
    }

    /// The entries whose key in `chain` has this hash, in the chain's order,
    /// with their places. Nearly always they are those with the key asked
    /// for, but the caller compares it.
    pub(super) fn chain(&self, chain: usize, hash: u32) -> impl Iterator<Item = (u32, &T)> {
        let mut at = if self.slots.is_empty() {
            NIL
        } else {
            self.heads[chain][self.bucket(hash)]
        };
        core::iter::from_fn(move || {
            while at != NIL {
                let slot = &self.slots[at as usize];
                let here = replace(&mut at, slot.next[chain]);
                if slot.hash[chain] == Some(hash) {
                    return Some((here, &slot.item));
                }
            }
            None
        })
    }

    /// Every entry, in no order, with a number that is higher for those that
    /// were added later.
    pub(super) fn iter(&self) -> impl Iterator<Item = (u64, &T)> {
        self.slots.iter().map(|slot| (slot.stamp, &slot.item))
    }

    /// The entries that were added before the one with the number `than`, the newest
    /// first, with their numbers as in [`Self::iter`].
    pub(super) fn older(&self, than: u64) -> impl Iterator<Item = (u64, &T)> {
        let older = self.by_stamp.range(..than).rev();
        older.map(|(stamp, at)| (*stamp, &self.slots[*at as usize].item))
    }

    /// Make `at` what follows `prev`, or the first entry of its chain.
    fn follow(&mut self, chain: usize, hash: u32, prev: u32, at: u32) {
        if prev == NIL {
            let bucket = self.bucket(hash);
            self.heads[chain][bucket] = at;
        } else {
            self.slots[prev as usize].next[chain] = at;
        }
    }

    fn link(&mut self, at: u32, chain: usize) {
        let Some(hash) = self.slots[at as usize].hash[chain] else {
            return;
        };
        let (mut prev, mut next) = (NIL, self.heads[chain][self.bucket(hash)]);
        while next != NIL {
            let other = &self.slots[next as usize];
            if self.slots[at as usize].item.ahead_of(&other.item, chain) {
                break;
            }
            prev = next;
            next = other.next[chain];
        }
        let slot = &mut self.slots[at as usize];
        slot.prev[chain] = prev;
        slot.next[chain] = next;
        self.follow(chain, hash, prev, at);
        if next != NIL {
            self.slots[next as usize].prev[chain] = at;
        }
    }

    fn unlink(&mut self, at: u32, chain: usize) {
        let slot = &self.slots[at as usize];
        let Some(hash) = slot.hash[chain] else {
            return;
        };
        let (prev, next) = (slot.prev[chain], slot.next[chain]);
        self.follow(chain, hash, prev, next);
        if next != NIL {
            self.slots[next as usize].prev[chain] = prev;
        }
    }

    /// Twice the chains: each parts in two that keep its order
    /// (`xfrm_dst_hash_transfer`).
    fn grow(&mut self) {
        let old = self.buckets();
        let new = core::array::from_fn(|_| alloc::vec![NIL; old * 2]);
        for (chain, heads) in replace(&mut self.heads, new).into_iter().enumerate() {
            for head in heads {
                let (mut at, mut tails) = (head, [NIL; 2]);
                while at != NIL {
                    let slot = &mut self.slots[at as usize];
                    let hash = slot.hash[chain].unwrap_or(0);
                    let tail = &mut tails[usize::from(hash as usize & old != 0)];
                    let prev = replace(tail, at);
                    slot.prev[chain] = prev;
                    let next = replace(&mut slot.next[chain], NIL);
                    self.follow(chain, hash, prev, at);
                    at = next;
                }
            }
        }
    }
}
