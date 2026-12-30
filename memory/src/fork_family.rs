// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.4): mm/rmap.c (`anon_vma_fork`, `rmap_walk_anon`).

//! The address spaces that forked from one another, by which the holders of a
//! private page are found.
//!
//! A fork gives the child the pages of its parent without a leaf and without an
//! owner in the reverse map. Such a page lies in the child at the address that it had in
//! the parent. A move records an owner, or behind `PROT_NONE`, where there is no leaf, says
//! in the page itself where that is ([`AddressSpace::found_at`]).
//! So whoever needs everybody who has a page asks the reverse map, and where that names
//! fewer than the page has references, the families of those ([`find_holders`]), at the
//! addresses that are known. Linux finds them through the `anon_vma` of the page and its
//! interval tree (`rmap_walk_anon`).
//!
//! The reverse map may name nobody, as after the end of the parent. So the page itself says
//! too in which family it is, and at which addresses forks left it
//! ([`crate::lru::note_fork`]). The fork writes that where it counts its reference.
//!
//! A page that KSM merged is at unrelated addresses in unrelated families. So each family
//! is asked at the addresses that the page has there and at no others ([`Places`]), and
//! ksmd knows such places too, as Linux does (`rmap_walk_ksm`): nobody may have a leaf in
//! one of them.
//!
//! What is found is a hint. Who acts on it looks again under the region lock of each
//! holder, and compares with the references of the frame: each private mapping has one.
//!
//! An address space enters with its first fork, as parent or child, and leaves with its
//! last user. One that `execve` made is in no family. The locks here are leaves: nothing
//! else is locked under them, and none is held for longer than [`BATCH`] address spaces
//! take, however many a program makes.

#[cfg(feature = "kernel-test")]
#[path = "fork_family_tests.rs"]
mod tests;

use alloc::alloc::Global;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::alloc::Allocator;
use core::sync::atomic::Ordering;

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_map::TcbMap;

use super::{AddressSpace, RegionPerms};
use crate::reclaim::{ReclaimCtx, ReclaimFlags};
use crate::rmap::Owner;
use crate::{PhysAddr, VirtAddr};

/// Address spaces by family and by their own identity.
type Members = TcbMap<(u64, u64), Weak<AddressSpace>>;

const SHARDS: usize = 64;
static MEMBERS: [IrqSafeSpinLock<Members>; SHARDS] =
    [const { IrqSafeSpinLock::new(TcbMap::new()) }; SHARDS];

fn shard(family: u64) -> &'static IrqSafeSpinLock<Members> {
    &MEMBERS[family as usize & (SHARDS - 1)]
}

/// Address spaces taken from a list under one hold of its lock, which keeps interrupts
/// off.
const BATCH: usize = 16;

/// How many address spaces, and addresses in them, are asked at most for the holders of a
/// page that moves, or by a task that reclaims itself in one pass. The places that ksmd
/// knows count too. Linux asks all.
pub(crate) const ASK_DIRECT: usize = 1 << 15;
/// The same for a pass of kswapd. A page can have as many holders as there are processes. A
/// task leaves the rest to kswapd, and that to its next pass.
const ASK: usize = 1 << 18;

/// Page tables that a pass may build before it has freed a page.
///
/// A holder that has touched nothing near a page has no table for the swap entry, and a
/// program decides how many such holders there are. So a pass builds this many, a part of
/// what lies above the reserve of the node, and one more for each page that it frees. A
/// page that needs more stays for now. Mostly the first page of 2 MiB needs one for each
/// holder, and the others none. Linux has built them all in the fork.
const SPARE_TABLES: usize = 64;

/// What one pass of reclaim may still do for those who have a page without a leaf (part of
/// its `scan_control`).
#[derive(Debug)]
pub(crate) struct Budget {
    /// How often it may ask an address space for a page.
    asks: usize,
    /// How many page tables it may build. `None` before the first page.
    tables: Option<usize>,
    /// The cgroup that it is for, 0 for none.
    memcg: u64,
}

impl Budget {
    /// Of the pass of `ctx`. The last try before the OOM killer asks everybody.
    pub(crate) fn of_pass(ctx: &ReclaimCtx) -> Self {
        let asks = if ctx.flags.contains(ReclaimFlags::LAST_TRY) {
            usize::MAX
        } else if ctx.flags.contains(ReclaimFlags::DIRECT) {
            ASK_DIRECT
        } else {
            ASK
        };
        Self {
            asks,
            tables: None,
            memcg: ctx.memcg,
        }
    }

    pub(crate) fn asks(&self) -> usize {
        self.asks
    }

    /// It has asked so often.
    pub(crate) fn asked(&mut self, times: usize) {
        self.asks = self.asks.saturating_sub(times);
    }

    /// What is left of [`SPARE_TABLES`] and the rest. A cgroup at its limit is charged for
    /// the tables, so memory that is free elsewhere is no help to it.
    pub(crate) fn tables(&mut self) -> &mut usize {
        let memcg = self.memcg;
        self.tables.get_or_insert_with(|| {
            if memcg != 0 {
                return SPARE_TABLES;
            }
            let node = crate::frame::local_node();
            let reserve = crate::reclaim::watermark_min_node(node) as usize;
            SPARE_TABLES + crate::frame::node_free(node).saturating_sub(reserve) / 4
        })
    }
}

/// Call `each` for the address spaces that are listed for `family`, going through
/// `most` of them at the most. No lock is held meanwhile. Whoever upgrades the reference
/// may have the last one then. Returns how many it went through.
pub(crate) fn for_each_member(
    family: u64,
    most: usize,
    mut each: impl FnMut(&Weak<AddressSpace>),
) -> usize {
    // Not from the heap: compaction asks too.
    let mut batch: [Option<Weak<AddressSpace>>; BATCH] = [const { None }; BATCH];
    let mut from = 0;
    let mut seen = 0;
    while seen < most {
        let mut taken = 0;
        {
            let members = shard(family).lock();
            let rows = members.range((family, from)..=(family, u64::MAX));
            for (&(_, id), space) in rows.take(BATCH.min(most - seen)) {
                batch[taken] = Some(space.clone());
                taken += 1;
                from = id + 1;
            }
        }
        if taken == 0 {
            break;
        }
        seen += taken;
        for space in batch[..taken].iter_mut().filter_map(Option::take) {
            each(&space);
        }
    }
    seen
}

/// Where a page may be: a family, and an address in those of it. In order, and each once.
pub(crate) type Places<A = Global> = Vec<(u64, u64), A>;

/// Where to look for the page in `phys`: at the address where one of a family is `known` to
/// have it, for all of that family, where forks left it, and where ksmd had it if KSM merged
/// it. Goes through `most` of the places that ksmd knows at the most, and returns how many
/// those were. Without memory some are missing.
pub(crate) fn places(
    phys: PhysAddr,
    known: impl Iterator<Item = (u64, VirtAddr)>,
    most: usize,
) -> (Places, usize) {
    places_in(phys, known, most, Global)
}

/// [`places`] in memory of `memory`.
#[inline(never)]
pub(crate) fn places_in<A: Allocator>(
    phys: PhysAddr,
    known: impl Iterator<Item = (u64, VirtAddr)>,
    most: usize,
    memory: A,
) -> (Places<A>, usize) {
    let (mut places, asked) = crate::ksm::places_of(phys, most, memory);
    let forked = crate::lru::forked_at(phys);
    let left =
        (forked.into_iter()).flat_map(|(family, at)| at.map(|va| (family, VirtAddr::new(va))));
    for (family, va) in known.chain(left).filter(|&(family, _)| family != 0) {
        if places.try_reserve(1).is_err() {
            break;
        }
        places.push((family, va.as_u64()));
    }
    places.sort_unstable();
    places.dedup();
    (places, asked)
}

/// Each family in `places`, and the places of it.
pub(crate) fn by_family(places: &[(u64, u64)]) -> impl Iterator<Item = (u64, &[(u64, u64)])> {
    (places.chunk_by(|a, b| a.0 == b.0)).map(|part| (part[0].0, part))
}

/// Add to `holders`, who are known to have the page in `phys`, those of the families in
/// `places` that have it at an address there, until there are as many as `references`.
/// `members` gives the address spaces of a family, each once. Asks `most` times at the most,
/// and returns how often it did.
pub(crate) fn find_holders<'a, M: Iterator<Item = &'a AddressSpace>>(
    phys: PhysAddr,
    holders: &mut Vec<Owner>,
    references: usize,
    places: &[(u64, u64)],
    members: impl Fn(u64) -> M,
    most: usize,
) -> usize {
    let missing = references.saturating_sub(holders.len());
    // A program decides how many there are, so there may be no memory for it.
    let mut known: Vec<(u64, u64)> = Vec::new();
    if missing == 0
        || missing > most
        || holders.try_reserve(missing).is_err()
        || known.try_reserve_exact(holders.len()).is_err()
    {
        return 0;
    }
    known.extend((holders.iter()).map(|holder| (holder.root.as_u64(), holder.va.as_u64())));
    known.sort_unstable();
    let mut asked = 0;
    for (family, places) in by_family(places) {
        for space in members(family) {
            for &(_, va) in places {
                if asked == most || holders.len() == references {
                    return asked;
                }
                asked += 1;
                let at = (space.root.as_u64(), va);
                // Nobody else is met twice: an address space is in one family.
                if known.binary_search(&at).is_err() && space.has_private_page(va, phys) {
                    holders.push(Owner {
                        root: space.root,
                        va: VirtAddr::new(va),
                    });
                }
            }
        }
    }
    asked
}

impl AddressSpace {
    /// Enter `child`, which [`Self::clone_for_fork`] made of `parent`, in the family of
    /// its parent (`anon_vma_fork`). [`crate::ksm::fork`] comes after this.
    ///
    /// Before that the pages that both have are found to have a holder more than are
    /// known, and stay where they are.
    #[inline(never)]
    pub fn join_fork_family(parent: &Arc<Self>, child: &Arc<Self>) {
        let own = parent.identity();
        let founded =
            parent
                .fork_family
                .compare_exchange(0, own, Ordering::AcqRel, Ordering::Acquire);
        let family = match founded {
            Ok(_) => own,
            Err(family) => family,
        };
        child.fork_family.store(family, Ordering::Release);
        let mut members = shard(family).lock();
        for space in [parent, child] {
            members.get_or_insert_with((family, space.identity()), || Arc::downgrade(space));
        }
    }

    /// The private page at `phys`, which had no owner here, has moved to `va` of a mapping with
    /// `perms`. It has a leaf there, and so an owner, unless nobody may use it. The caller holds
    /// the region lock.
    pub(super) fn found_at(&self, perms: RegionPerms, phys: PhysAddr, va: VirtAddr) {
        if perms.prot_only().0 != 0 {
            crate::rmap::add(phys, self.root, va);
            self.mark_if_locked(perms, phys, va.as_u64());
        } else {
            let word = crate::frame::cow::frame_memcg_word(phys);
            crate::lru::note_fork(phys, word, self.family_of_forks(), va.as_u64(), false);
        }
    }

    /// Leave it: the last user is gone, and the pages go.
    #[inline(never)]
    pub(super) fn leave_fork_family(&self) {
        let family = self.fork_family.swap(0, Ordering::AcqRel);
        if family != 0 {
            let left = shard(family).lock().remove(&(family, self.identity()));
            // Not under the lock.
            drop(left);
        }
    }

    /// Which family a fork of this address space will be in with it.
    pub(super) fn family_of_forks(&self) -> u64 {
        match self.fork_family() {
            0 => self.identity(),
            family => family,
        }
    }

    /// Which family this address space is in, or 0 for none.
    pub(crate) fn fork_family(&self) -> u64 {
        self.fork_family.load(Ordering::Acquire)
    }

    /// Whether a private mapping here has the page in `phys` at `va`, with a leaf or
    /// without one.
    pub(super) fn has_private_page(&self, va: u64, phys: PhysAddr) -> bool {
        self.regions.lock().containing(va).is_some_and(|region| {
            let index = ((va - region.base.as_u64()) >> 12) as usize;
            !region.perms.contains(RegionPerms::SHARED) && region.phys.get(index) == Some(&phys)
        })
    }
}
