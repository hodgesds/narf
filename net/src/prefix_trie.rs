// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md (`net/ipv4/fib_trie.c`,
// `net/ipv6/ip6_fib.c`).

//! Values by address prefix, found by longest match: the binary radix tree of
//! `ip6_fib.c` (`fib6_add_1`, `fib6_node_lookup_1`, `fib6_repair_tree`), with
//! IPv4 addresses in the first 32 bits of a key.
//!
//! A path without a fork is one step, so a lookup looks at no more nodes than
//! an address has bits, however many prefixes there are. It allocates nothing.
//! The nodes are in one table, in pieces as it can be long and grows under a
//! spinlock, and name each other by their place in it: no function here calls
//! itself, not even to free a tree.

use narf_lib::tcb_map::{TcbChunks, TcbSet};

/// No node.
const NIL: u32 = u32::MAX;

/// A node that holds values. It names it until values are added or removed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct At(u32);

#[derive(Clone, Debug)]
struct Node<T> {
    /// The first `len` bits of the addresses below; the others are 0.
    key: u128,
    len: u8,
    /// For a node that is free, the next one.
    parent: u32,
    /// Where the next bit is 0, and where it is 1.
    child: [u32; 2],
    /// Empty where two prefixes part that have no common one of their own.
    /// In pieces, as a prefix has a value for each metric that a program gives.
    items: TcbChunks<T>,
}

#[derive(Clone, Debug)]
pub(crate) struct PrefixTrie<T> {
    nodes: TcbChunks<Node<T>>,
    root: u32,
    free: u32,
    /// Nodes in use.
    used: usize,
    /// Values held.
    len: usize,
}

pub(crate) fn mask(len: u8) -> u128 {
    match len {
        0 => 0,
        len => u128::MAX << (128 - u32::from(len)),
    }
}

/// Some prefixes, to ask whether an address is in one of them. It takes its memory in small
/// pieces, so that they can be noted with a lock held.
#[derive(Debug, Default)]
pub(crate) struct Prefixes {
    lens: TcbSet<u8>,
    held: TcbSet<(u8, u128)>,
}

impl Prefixes {
    pub(crate) fn note(&mut self, key: u128, len: u8) {
        self.lens.insert(len);
        self.held.insert((len, key & mask(len)));
    }

    /// Whether `addr` is in one.
    pub(crate) fn cover(&self, addr: u128) -> bool {
        let mut lens = self.lens.iter();
        lens.any(|len| self.held.contains(&(*len, addr & mask(*len))))
    }
}

/// The bit after the first `at` ones.
fn bit(key: u128, at: u8) -> usize {
    usize::from(key & (1 << (127 - at)) != 0)
}

impl<T> Default for PrefixTrie<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> PrefixTrie<T> {
    /// The bytes of a prefix without its values.
    pub(crate) const NODE: usize = size_of::<Node<T>>();

    pub(crate) const fn new() -> Self {
        Self {
            nodes: TcbChunks::new(),
            root: NIL,
            free: NIL,
            used: 0,
            len: 0,
        }
    }

    /// How many values there are.
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    /// The node of exactly this prefix, if it holds anything.
    pub(crate) fn find(&self, key: u128, len: u8) -> Option<At> {
        let mut at = self.root;
        while at != NIL {
            let n = &self.nodes[at as usize];
            if n.len > len || (key ^ n.key) & mask(n.len) != 0 {
                return None;
            }
            if n.len == len {
                return (!n.items.is_empty()).then_some(At(at));
            }
            at = n.child[bit(key, n.len)];
        }
        None
    }

    /// The longest prefix that `addr` is in.
    pub(crate) fn longest(&self, addr: u128) -> Option<At> {
        let (mut at, mut found) = (self.root, NIL);
        while at != NIL {
            let n = &self.nodes[at as usize];
            if (addr ^ n.key) & mask(n.len) != 0 {
                break;
            }
            if !n.items.is_empty() {
                found = at;
            }
            if n.len == 128 {
                break;
            }
            at = n.child[bit(addr, n.len)];
        }
        (found != NIL).then_some(At(found))
    }

    /// The next shorter prefix, which has all addresses of `at` in it
    /// (`fib6_backtrack`).
    pub(crate) fn shorter(&self, at: At) -> Option<At> {
        let mut up = self.nodes[at.0 as usize].parent;
        while up != NIL {
            let n = &self.nodes[up as usize];
            if !n.items.is_empty() {
                return Some(At(up));
            }
            up = n.parent;
        }
        None
    }

    pub(crate) fn items(&self, at: At) -> &TcbChunks<T> {
        &self.nodes[at.0 as usize].items
    }

    pub(crate) fn items_mut(&mut self, at: At) -> &mut TcbChunks<T> {
        &mut self.nodes[at.0 as usize].items
    }

    /// Add `item` to a prefix, at the place `place` says among the values the
    /// prefix has already.
    pub(crate) fn insert(
        &mut self,
        key: u128,
        len: u8,
        item: T,
        place: impl FnOnce(&TcbChunks<T>) -> usize,
    ) {
        let at = self.node_for(key & mask(len), len);
        let items = &mut self.nodes[at as usize].items;
        let place = place(items);
        items.insert(place, item);
        self.len += 1;
    }

    /// Take the value at `index` out of `at`, which is gone with its last one.
    pub(crate) fn remove(&mut self, at: At, index: usize) -> T {
        let item = self.nodes[at.0 as usize].items.remove(index);
        self.len -= 1;
        self.prune(at.0);
        item
    }

    /// Keep the values of `at` for which `keep` holds, given their place too.
    /// `at` is gone with its last one.
    pub(crate) fn retain_at(&mut self, at: At, mut keep: impl FnMut(usize, &T) -> bool) {
        let items = &mut self.nodes[at.0 as usize].items;
        let before = items.len();
        let mut place = 0;
        items.retain(|item| {
            place += 1;
            keep(place - 1, item)
        });
        self.len -= before - items.len();
        self.prune(at.0);
    }

    /// Keep the values for which `keep` holds.
    pub(crate) fn retain(&mut self, mut keep: impl FnMut(&mut T) -> bool) {
        for at in 0..self.nodes.len() {
            let Some(n) = self.nodes.get_mut(at) else {
                // The last value went, and the array with it.
                return;
            };
            let before = n.items.len();
            n.items.retain_mut(&mut keep);
            let removed = before - n.items.len();
            if removed != 0 {
                self.len -= removed;
                self.prune(at as u32);
            }
        }
    }

    /// Every value, in no order.
    pub(crate) fn iter_mut(&mut self) -> impl Iterator<Item = &mut T> {
        self.nodes.iter_mut().flat_map(|n| &mut n.items)
    }

    /// Every value: each prefix after those within it, and otherwise by
    /// address (`fib6_walk_continue`).
    pub(crate) fn inner_first(&self) -> Walk<'_, T> {
        let at = if self.root == NIL {
            NIL
        } else {
            self.innermost(self.root)
        };
        Walk {
            trie: self,
            at,
            index: 0,
            next: Self::next_inner_first,
        }
    }

    /// [`Self::inner_first`] from `place` on.
    pub(crate) fn inner_first_from(&self, place: Place) -> Walk<'_, T> {
        self.walk_from(
            self.seek_inner_first(place.key, place.len),
            place,
            Self::next_inner_first,
        )
    }

    /// The first node of [`Self::inner_first`] that is `(key, len)` or would come
    /// after it: the order is that of the last addresses of the prefixes, the
    /// longer of two prefixes that end alike first.
    fn seek_inner_first(&self, key: u128, len: u8) -> u32 {
        let (mut at, mut found) = (self.root, NIL);
        while at != NIL {
            let n = &self.nodes[at as usize];
            if (key ^ n.key) & mask(n.len.min(len)) != 0 {
                return if n.key > key {
                    self.innermost(at)
                } else {
                    found
                };
            }
            if n.len >= len {
                // The prefix itself, or one within it.
                return if n.len == len { at } else { found };
            }
            let side = bit(key, n.len);
            let [_, right] = n.child;
            found = if side == 0 && right != NIL {
                self.innermost(right)
            } else {
                at
            };
            at = n.child[side];
        }
        found
    }

    fn walk_from(&self, at: u32, place: Place, next: fn(&Self, u32) -> u32) -> Walk<'_, T> {
        let same = self
            .nodes
            .get(at as usize)
            .is_some_and(|n| (n.key, n.len) == (place.key, place.len));
        Walk {
            trie: self,
            at,
            index: if same { place.index } else { 0 },
            next,
        }
    }

    /// The first prefix from `at` down that has none within it.
    fn innermost(&self, mut at: u32) -> u32 {
        loop {
            at = match self.nodes[at as usize].child {
                [NIL, NIL] => return at,
                [NIL, right] => right,
                [left, _] => left,
            };
        }
    }

    fn next_inner_first(&self, at: u32) -> u32 {
        let up = self.nodes[at as usize].parent;
        if up == NIL {
            return NIL;
        }
        match self.nodes[up as usize].child {
            [left, right] if left == at && right != NIL => self.innermost(right),
            _ => up,
        }
    }

    /// Every value: by address, and of the prefixes that start with the same
    /// address the longest first (`leaf_walk_rcu` over leaves whose aliases
    /// are sorted by `fa_slen`).
    pub(crate) fn by_address(&self) -> Walk<'_, T> {
        let at = if self.root == NIL {
            NIL
        } else {
            self.lowest(self.root)
        };
        Walk {
            trie: self,
            at,
            index: 0,
            next: Self::next_by_address,
        }
    }

    /// The longest prefix from `at` down that starts with the same address.
    fn lowest(&self, mut at: u32) -> u32 {
        loop {
            let n = &self.nodes[at as usize];
            let left = n.child[0];
            if left == NIL || self.nodes[left as usize].key != n.key {
                return at;
            }
            at = left;
        }
    }

    /// [`Self::by_address`] from `place` on.
    pub(crate) fn by_address_from(&self, place: Place) -> Walk<'_, T> {
        self.walk_from(
            self.seek_by_address(place.key, place.len),
            place,
            Self::next_by_address,
        )
    }

    /// The first node of [`Self::by_address`] that is `(key, len)` or would come
    /// after it: the order is that of the first addresses of the prefixes, the
    /// longer of two prefixes that begin alike first.
    fn seek_by_address(&self, key: u128, len: u8) -> u32 {
        let (mut at, mut found) = (self.root, NIL);
        // Whether `found` is a prefix that begins with `key`.
        let mut same = false;
        while at != NIL {
            let n = &self.nodes[at as usize];
            if n.key > key {
                return if same { found } else { self.lowest(at) };
            }
            if (key ^ n.key) & mask(n.len) != 0 {
                return found;
            }
            if n.key == key && n.len <= len {
                (found, same) = (at, true);
            } else if !same && n.len < 128 && bit(key, n.len) == 0 && n.child[1] != NIL {
                found = self.lowest(n.child[1]);
            }
            if n.len == 128 {
                return found;
            }
            at = n.child[bit(key, n.len)];
        }
        found
    }

    fn next_by_address(&self, at: u32) -> u32 {
        let n = &self.nodes[at as usize];
        if n.parent != NIL && self.nodes[n.parent as usize].key == n.key {
            return n.parent;
        }
        // All of this address are done. The others below them start with the
        // longest one's.
        let mut at = self.lowest(at);
        let left = self.nodes[at as usize].child[0];
        if left != NIL {
            return self.lowest(left);
        }
        loop {
            let right = self.nodes[at as usize].child[1];
            if right != NIL {
                return self.lowest(right);
            }
            // Up to the first node of which only the left side is done.
            loop {
                let up = self.nodes[at as usize].parent;
                if up == NIL {
                    return NIL;
                }
                let from_left = self.nodes[up as usize].child[0] == at;
                at = up;
                if from_left {
                    break;
                }
            }
        }
    }

    /// The node for a prefix, made if there is none (`fib6_add_1`).
    fn node_for(&mut self, key: u128, len: u8) -> u32 {
        let (mut parent, mut at) = (NIL, self.root);
        loop {
            if at == NIL {
                let new = self.take(key, len, parent);
                self.hang(parent, new);
                return new;
            }
            let (other, other_len, child) = {
                let n = &self.nodes[at as usize];
                (n.key, n.len, n.child)
            };
            let same = ((key ^ other).leading_zeros() as u8)
                .min(len)
                .min(other_len);
            if same == other_len {
                if len == other_len {
                    return at;
                }
                parent = at;
                at = child[bit(key, other_len)];
                continue;
            }
            if same == len {
                // Between `parent` and `at`.
                let new = self.take(key, len, parent);
                self.nodes[new as usize].child[bit(other, len)] = at;
                self.nodes[at as usize].parent = new;
                self.hang(parent, new);
                return new;
            }
            // They part after `same` bits.
            let fork = self.take(key & mask(same), same, parent);
            let new = self.take(key, len, fork);
            let side = bit(key, same);
            self.nodes[fork as usize].child[side] = new;
            self.nodes[fork as usize].child[1 - side] = at;
            self.nodes[at as usize].parent = fork;
            self.hang(parent, fork);
            return new;
        }
    }

    /// Make `at` the child of `parent` on its side.
    fn hang(&mut self, parent: u32, at: u32) {
        if parent == NIL {
            self.root = at;
            return;
        }
        let key = self.nodes[at as usize].key;
        let up = &mut self.nodes[parent as usize];
        up.child[bit(key, up.len)] = at;
    }

    fn take(&mut self, key: u128, len: u8, parent: u32) -> u32 {
        let node = Node {
            key,
            len,
            parent,
            child: [NIL; 2],
            items: TcbChunks::new(),
        };
        self.used += 1;
        if self.free != NIL {
            let at = self.free;
            self.free = self.nodes[at as usize].parent;
            self.nodes[at as usize] = node;
            return at;
        }
        self.nodes.push(node);
        (self.nodes.len() - 1) as u32
    }

    /// Take out `at` if it holds nothing and no two paths meet there, and then
    /// its parent if that was a fork for it only (`fib6_repair_tree`).
    fn prune(&mut self, mut at: u32) {
        while at != NIL {
            let n = &self.nodes[at as usize];
            if !n.items.is_empty() {
                return;
            }
            let parent = n.parent;
            let only = match n.child {
                [only, NIL] | [NIL, only] => only,
                _ => return,
            };
            if only != NIL {
                self.nodes[only as usize].parent = parent;
            }
            if parent == NIL {
                self.root = only;
            } else {
                let child = &mut self.nodes[parent as usize].child;
                child[usize::from(child[1] == at)] = only;
            }
            let n = &mut self.nodes[at as usize];
            n.child = [NIL; 2];
            n.items = TcbChunks::new();
            n.parent = self.free;
            self.free = at;
            self.used -= 1;
            if self.used == 0 {
                *self = Self::new();
                return;
            }
            if only != NIL {
                return;
            }
            at = parent;
        }
    }
}

/// A place in the entries of several tries, each with a number: before the entry
/// `index` of a prefix of `table`, or before what follows it when that is gone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Place {
    pub(crate) table: u32,
    key: u128,
    len: u8,
    index: usize,
}

impl Place {
    /// Before the first entry of `table`, in either order.
    pub(crate) const fn start_of(table: u32) -> Self {
        Self {
            table,
            key: 0,
            len: 128,
            index: 0,
        }
    }
}

/// The values of a [`PrefixTrie`] in an order of its nodes.
#[derive(Debug)]
pub(crate) struct Walk<'a, T> {
    trie: &'a PrefixTrie<T>,
    at: u32,
    index: usize,
    /// The node after one.
    next: fn(&PrefixTrie<T>, u32) -> u32,
}

impl<T> Walk<'_, T> {
    /// Where the entry is that [`Self::next`] gave last.
    pub(crate) fn at(&self) -> (At, usize) {
        (At(self.at), self.index.saturating_sub(1))
    }

    /// The place behind it, in the trie with the number `table`. Before the first
    /// entry it is [`Place::start_of`], and there is none behind the last.
    pub(crate) fn place(&self, table: u32) -> Place {
        let Some(n) = self.trie.nodes.get(self.at as usize) else {
            return Place::start_of(table);
        };
        Place {
            table,
            key: n.key,
            len: n.len,
            index: self.index,
        }
    }
}

impl<'a, T> Iterator for Walk<'a, T> {
    type Item = &'a T;
    fn next(&mut self) -> Option<&'a T> {
        while self.at != NIL {
            if let Some(item) = self.trie.nodes[self.at as usize].items.get(self.index) {
                self.index += 1;
                return Some(item);
            }
            self.at = (self.next)(self.trie, self.at);
            self.index = 0;
        }
        None
    }
}
