// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md (`net/xfrm/xfrm_policy.c`).

//! Where the policies of a namespace are, and how one is found
//! (`xfrm_policy.c`: `policy_byidx`, `policy_bydst` and the inexact trees).
//!
//! A policy whose selector has long enough prefixes, by default two whole
//! addresses, is in a hash chain of its addresses. The others are in a tree of
//! destination prefixes, which has a tree of source prefixes at each: a lookup
//! goes through the prefixes that the packet's addresses are in, and no others.
//! Among the policies in one place it takes the first that fits; between places
//! it takes the one with the lower [`Rank`].

use crate::tcb_map::TcbMap;
use alloc::sync::Arc;
use alloc::vec::Vec;

use super::hash::{hash, Hashed, Table};
use super::policy::XfrmPolicy;
use super::selector::Flow;
use super::uapi::*;
use crate::prefix_trie::{mask, PrefixTrie};

/// What comes first in a lookup, lower first: packet-offload policies, the
/// newest of them first ("to speed-up lookups"), then the others by priority,
/// and those of one priority by age (`xp->pos`).
type Rank = (u64, u64);

fn rank(pol: &XfrmPolicy) -> Rank {
    if pol.packet_offload() {
        (0, !pol.insert_pos())
    } else {
        (1 + u64::from(pol.priority), pol.insert_pos())
    }
}

#[derive(Clone, Debug)]
struct Held {
    pol: Arc<XfrmPolicy>,
    dir: u8,
    rank: Rank,
    /// The hash of its addresses; `None` for one in the trees.
    exact: Option<u32>,
}

/// The chains of `Policies::all` (`policy_byidx`, `policy_bydst`).
const BY_INDEX: usize = 0;
const BY_DST: usize = 1;

/// `idx_hash`.
fn index_hash(index: u32) -> u32 {
    hash(&[u64::from(index)])
}

impl Hashed<2> for Held {
    fn hash(&self, chain: usize) -> Option<u32> {
        if chain == BY_INDEX {
            Some(index_hash(self.pol.index()))
        } else {
            self.exact
        }
    }

    fn ahead_of(&self, other: &Self, chain: usize) -> bool {
        chain == BY_INDEX || self.rank < other.rank
    }
}

/// Direction, type, family and `if_id` of a policy (`xfrm_pol_inexact_key`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Kind {
    pub dir: u8,
    pub ptype: u8,
    pub family: u16,
    pub if_id: u32,
}

/// A destination and a source prefix.
struct Prefixes {
    daddr: u128,
    dlen: u8,
    saddr: u128,
    slen: u8,
}

fn whole(family: u16) -> u8 {
    if family == AF_INET {
        32
    } else {
        128
    }
}

fn bits(addr: &XAddr, family: u16) -> u128 {
    u128::from_be_bytes(*addr) & mask(whole(family))
}

impl Prefixes {
    fn of(sel: &Selector) -> Self {
        Self {
            daddr: bits(&sel.daddr, sel.family),
            dlen: sel.prefixlen_d.min(whole(sel.family)),
            saddr: bits(&sel.saddr, sel.family),
            slen: sel.prefixlen_s.min(whole(sel.family)),
        }
    }
}

type BySource = PrefixTrie<Held>;

#[derive(Debug)]
pub(super) struct Policies {
    all: Table<Held, 2>,
    /// In / out / fwd (`policy_count`).
    count: [usize; 3],
    /// `XFRMA_SPD_IPV4_HTHRESH` / `XFRMA_SPD_IPV6_HTHRESH`: the prefix lengths
    /// (lbits, rbits) from which on a policy is hashed.
    thresholds: [(u8, u8); 2],
    /// The policies that are not hashed (`inexact_bins`).
    trees: TcbMap<Kind, PrefixTrie<BySource>>,
}

impl Default for Policies {
    fn default() -> Self {
        Self {
            all: Table::default(),
            count: [0; 3],
            thresholds: [(32, 32), (128, 128)],
            trees: TcbMap::new(),
        }
    }
}

impl Policies {
    pub(super) fn len(&self) -> usize {
        self.all.len()
    }

    /// How many policies there are for each direction.
    pub(super) fn count(&self) -> [usize; 3] {
        self.count
    }

    /// `policy_idx_hmask + 1`.
    pub(super) fn buckets(&self) -> usize {
        self.all.buckets()
    }

    /// The thresholds for IPv4 and for IPv6.
    pub(super) fn thresholds(&self) -> [(u8, u8); 2] {
        self.thresholds
    }

    /// `xfrm_hash_rebuild`: put every policy where it belongs with these.
    pub(super) fn set_thresholds(&mut self, thresholds: [(u8, u8); 2]) {
        if self.thresholds == thresholds {
            return;
        }
        self.thresholds = thresholds;
        self.trees.clear();
        // They stay as old as they are.
        for at in 0..self.all.len() as u32 {
            let held = self.all.item_mut(at).clone();
            let exact = self.exact(held.kind(), &Prefixes::of(&held.pol.sel));
            self.all.item_mut(at).exact = exact;
            self.all.rehash(at, BY_DST);
            if exact.is_none() {
                self.put_in_tree(&held);
            }
        }
    }

    /// The hash of two addresses in `kind`, of which only the bits up to the
    /// thresholds count (`__sel_hash`, `__addr_hash`). `None` when the
    /// prefixes are shorter.
    fn exact(&self, kind: Kind, p: &Prefixes) -> Option<u32> {
        let (local, remote) = self.thresholds[usize::from(kind.family != AF_INET)];
        // `xfrm_hash_rebuild`: outbound the source is the local end.
        let (dbits, sbits) = if kind.dir == XFRM_POLICY_OUT {
            (remote, local)
        } else {
            (local, remote)
        };
        if p.dlen < dbits || p.slen < sbits {
            return None;
        }
        let (d, s) = (p.daddr & mask(dbits), p.saddr & mask(sbits));
        let kind = (u64::from(kind.if_id) << 32)
            | (u64::from(kind.family) << 16)
            | (u64::from(kind.ptype) << 8)
            | u64::from(kind.dir);
        Some(hash(&[
            (d >> 64) as u64,
            d as u64,
            (s >> 64) as u64,
            s as u64,
            kind,
        ]))
    }

    /// Add `held`, which has no hash of its addresses, to the trees.
    fn put_in_tree(&mut self, held: &Held) {
        let (kind, p) = (held.kind(), Prefixes::of(&held.pol.sel));
        let held = Held {
            exact: None,
            ..held.clone()
        };
        let tree = self.trees.entry(kind).or_default();
        if tree.find(p.daddr, p.dlen).is_none() {
            tree.insert(p.daddr, p.dlen, BySource::new(), |_| 0);
        }
        if let Some(at) = tree.find(p.daddr, p.dlen) {
            for by_source in tree.items_mut(at) {
                by_source.insert(p.saddr, p.slen, held.clone(), |there| {
                    there.partition_point(|h| h.rank < held.rank)
                });
            }
        }
    }

    /// Add `pol`, whose index and position are set.
    pub(super) fn add(&mut self, dir: u8, pol: Arc<XfrmPolicy>) {
        self.count[usize::from(dir)] += 1;
        let held = Held {
            exact: self.exact(pol.kind(dir), &Prefixes::of(&pol.sel)),
            rank: rank(&pol),
            pol,
            dir,
        };
        if held.exact.is_none() {
            self.put_in_tree(&held);
        }
        self.all.insert(held);
    }

    /// Where `pol` is in `all`.
    fn place(&self, dir: u8, pol: &Arc<XfrmPolicy>) -> Option<u32> {
        self.all
            .chain(BY_INDEX, index_hash(pol.index()))
            .find(|(_, h)| h.dir == dir && Arc::ptr_eq(&h.pol, pol))
            .map(|(at, _)| at)
    }

    /// Take `pol` out; `false` when it is not in.
    pub(super) fn take(&mut self, dir: u8, pol: &Arc<XfrmPolicy>) -> bool {
        let Some(at) = self.place(dir, pol) else {
            return false;
        };
        let held = self.all.remove(at);
        self.count[usize::from(dir)] -= 1;
        if held.exact.is_none() {
            self.take_from_tree(&held);
        }
        true
    }

    fn take_from_tree(&mut self, held: &Held) -> Option<()> {
        let (kind, p) = (held.pol.kind(held.dir), Prefixes::of(&held.pol.sel));
        let tree = self.trees.get_mut(&kind)?;
        let to = tree.find(p.daddr, p.dlen)?;
        let by_source = tree.items_mut(to).first_mut()?;
        let from = by_source.find(p.saddr, p.slen)?;
        let there = by_source.items(from);
        let first = there.partition_point(|h| h.rank < held.rank);
        let mut there = there.iter().skip(first);
        let more = there.position(|h| Arc::ptr_eq(&h.pol, &held.pol))?;
        by_source.remove(from, first + more);
        if by_source.len() == 0 {
            tree.remove(to, 0);
        }
        if tree.len() == 0 {
            self.trees.remove(&kind);
        }
        Some(())
    }

    /// Move the policies for which `gone` holds to `out`, with their directions.
    /// The caller, who holds the lock, has made room there.
    pub(super) fn drain(
        &mut self,
        gone: impl Fn(&XfrmPolicy) -> bool,
        out: &mut Vec<(u8, Arc<XfrmPolicy>)>,
    ) {
        self.trees.retain(|_, tree| {
            tree.retain(|by_source| {
                by_source.retain(|h| !gone(&h.pol));
                by_source.len() != 0
            });
            tree.len() != 0
        });
        let count = &mut self.count;
        let taken = |h: Held| {
            count[usize::from(h.dir)] -= 1;
            out.push((h.dir, h.pol));
        };
        self.all.drain(|h| gone(&h.pol), taken);
    }

    /// Put `new`, a copy of `old` that differs in its templates only, in the
    /// place of `old`; `false` when `old` is not in.
    pub(super) fn replace(
        &mut self,
        dir: u8,
        old: &Arc<XfrmPolicy>,
        new: &Arc<XfrmPolicy>,
    ) -> bool {
        let Some(at) = self.place(dir, old) else {
            return false;
        };
        let held = self.all.item_mut(at);
        held.pol = new.clone();
        if held.exact.is_some() {
            return true;
        }
        let (kind, p) = (old.kind(dir), Prefixes::of(&old.sel));
        let there = self.trees.get_mut(&kind).and_then(|tree| {
            let to = tree.find(p.daddr, p.dlen)?;
            let by_source = tree.items_mut(to).first_mut()?;
            let from = by_source.find(p.saddr, p.slen)?;
            Some(by_source.items_mut(from))
        });
        for h in there.into_iter().flatten() {
            if Arc::ptr_eq(&h.pol, old) {
                h.pol = new.clone();
            }
        }
        true
    }

    /// The first live policy of `kind` that `fl` fits.
    pub(super) fn lookup(&self, kind: Kind, fl: &Flow) -> Option<&Arc<XfrmPolicy>> {
        let Kind {
            dir,
            ptype,
            family,
            if_id,
        } = kind;
        let fits =
            |h: &&Held| h.dir == dir && !h.pol.is_dead() && h.pol.matches(fl, family, ptype, if_id);
        let to_from = Prefixes {
            daddr: bits(&fl.daddr, family),
            dlen: whole(family),
            saddr: bits(&fl.saddr, family),
            slen: whole(family),
        };
        let mut best = self.exact(kind, &to_from).and_then(|chain| {
            let mut chain = self.all.chain(BY_DST, chain).map(|(_, h)| h);
            chain.find(fits)
        });
        let Some(tree) = self.trees.get(&kind) else {
            return best.map(|h| &h.pol);
        };
        // `xfrm_policy_find_inexact_candidates`, `xfrm_policy_eval_candidates`.
        let mut to = tree.longest(to_from.daddr);
        while let Some(daddr) = to {
            for by_source in tree.items(daddr) {
                let mut from = by_source.longest(to_from.saddr);
                while let Some(saddr) = from {
                    let better = by_source
                        .items(saddr)
                        .iter()
                        .take_while(|h| best.is_none_or(|best| h.rank < best.rank))
                        .find(fits);
                    best = better.or(best);
                    from = by_source.shorter(saddr);
                }
            }
            to = tree.shorter(daddr);
        }
        best.map(|h| &h.pol)
    }

    /// The policy of `kind` with exactly this selector and mark.
    pub(super) fn by_selector(
        &self,
        kind: Kind,
        mark: &Mark,
        sel: &Selector,
    ) -> Option<&Arc<XfrmPolicy>> {
        let same = |h: &&Held| h.pol.sel == *sel && h.pol.mark == *mark && h.kind() == kind;
        let p = Prefixes::of(sel);
        let found = if let Some(chain) = self.exact(kind, &p) {
            let mut chain = self.all.chain(BY_DST, chain).map(|(_, h)| h);
            chain.find(same)
        } else {
            let tree = self.trees.get(&kind)?;
            let by_source = tree.items(tree.find(p.daddr, p.dlen)?).first()?;
            let there = by_source.items(by_source.find(p.saddr, p.slen)?);
            there.iter().find(same)
        };
        found.map(|h| &h.pol)
    }

    /// The policy with `index` in direction `dir` for which `f` holds.
    pub(super) fn by_index(
        &self,
        dir: u8,
        index: u32,
        f: impl Fn(&XfrmPolicy) -> bool,
    ) -> Option<&Arc<XfrmPolicy>> {
        self.all
            .chain(BY_INDEX, index_hash(index))
            .map(|(_, h)| h)
            .find(|h| h.dir == dir && h.pol.index() == index && f(&h.pol))
            .map(|h| &h.pol)
    }

    pub(super) fn has_index(&self, index: u32) -> bool {
        self.all
            .chain(BY_INDEX, index_hash(index))
            .any(|(_, h)| h.pol.index() == index)
    }

    /// The policies that were added before the one with the number `than`, the
    /// newest first, each with its number and direction (`xfrm_policy_walk`).
    pub(super) fn older(&self, than: u64) -> impl Iterator<Item = (u64, u8, &Arc<XfrmPolicy>)> {
        self.all.older(than).map(|(at, h)| (at, h.dir, &h.pol))
    }

    /// Every policy with its direction and rank, in no order.
    pub(super) fn iter(&self) -> impl Iterator<Item = (u8, Rank, &Arc<XfrmPolicy>)> {
        self.all.iter().map(|(_, h)| (h.dir, h.rank, &h.pol))
    }
}

impl Held {
    fn kind(&self) -> Kind {
        self.pol.kind(self.dir)
    }
}
