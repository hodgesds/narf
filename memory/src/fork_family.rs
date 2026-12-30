// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.4): mm/rmap.c (`anon_vma_fork`, `rmap_walk_anon`), mm/ksm.c
// (`rmap_walk_ksm`).

//! The address spaces that forked from one another, by which the holders of a
//! private page are found.
//!
//! A fork gives the child the pages of its parent without a leaf and without an
//! owner in the reverse map. So whoever needs everybody who has a page asks the reverse map,
//! and where that names fewer than the page has references, the families of those
//! ([`Places::find_others`]).
//!
//! Such a page belongs at one address in all of its family: the one where it was first
//! ([`RegionBacking::home_offset`](crate::region_backing::RegionBacking::home_offset)). A fork
//! writes that and the family into the page, where it counts its reference
//! ([`crate::lru::note_fork`]). `mremap` changes neither. So each address space of the family is
//! asked once: it has the page there, or in one of the mappings that it moved
//! ([`super::moved_ranges`]), or not at all. Linux finds the mappings through the `anon_vma` and
//! the index of the page, and the interval tree of the first (`rmap_walk_anon`).
//!
//! A page that KSM merged is at unrelated addresses in unrelated families. So each family
//! is asked at the addresses that the page has there, and
//! ksmd knows such places too, as Linux does (`rmap_walk_ksm`): nobody may have a leaf in
//! one of them. `mremap` copies such a page, so that a child has it where its parent did.
//!
//! What is found is a hint. Who acts on it looks again under the region lock of each
//! holder, and compares with the references of the frame: each private mapping has one.
//!
//! An address space enters with its first fork, as parent or child, and leaves with its
//! last user. One that `execve` made is in no family. The locks here are leaves: nothing
//! else is locked under them, and none is held for longer than [`BATCH`] address spaces
//! take, however many a program makes. Nor is the region lock of one that is asked, however
//! many mappings it moved.

#[cfg(feature = "kernel-test")]
#[path = "fork_family_tests.rs"]
mod tests;

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::ops::ControlFlow;
use core::sync::atomic::Ordering;

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_map::TcbMap;

use super::moved_ranges::{Cursor, Search};
use super::{AddressSpace, RegionPerms, RegionTable};
use crate::reclaim::ReclaimCtx;
use crate::rmap::Owner;
use crate::{PhysAddr, VirtAddr};

/// One of a family, and its page-table root.
#[derive(Debug)]
struct Member {
    root: PhysAddr,
    space: Weak<AddressSpace>,
}

/// Address spaces by family and by their own identity.
type Members = TcbMap<(u64, u64), Member>;

const SHARDS: usize = 64;
static MEMBERS: [IrqSafeSpinLock<Members>; SHARDS] =
    [const { IrqSafeSpinLock::new(TcbMap::new()) }; SHARDS];

fn shard(family: u64) -> &'static IrqSafeSpinLock<Members> {
    &MEMBERS[family as usize & (SHARDS - 1)]
}

/// Address spaces taken from a list, or mappings asked for a page, under one hold of a lock,
/// which keeps interrupts off.
const BATCH: usize = 64;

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
    /// How many page tables it may build. `None` before the first page.
    tables: Option<usize>,
    /// The cgroup that it is for, 0 for none.
    memcg: u64,
}

impl Budget {
    /// Of the pass of `ctx`.
    pub(crate) fn of_pass(ctx: &ReclaimCtx) -> Self {
        Self {
            tables: None,
            memcg: ctx.memcg,
        }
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

/// Call `each` for the address spaces of `family` whose number is not below `oldest`, and
/// whose page-table root `wants` names, until it breaks off. It gets the root too. No lock is
/// held then, but `wants` is asked with that of the list held. Whoever upgrades the reference
/// may have the last one.
///
/// Others get the CPU in between (`cond_resched`), so the caller holds no spinlock.
pub(crate) fn for_each_member(
    family: u64,
    oldest: u64,
    wants: impl Fn(PhysAddr) -> bool,
    mut each: impl FnMut(PhysAddr, &Weak<AddressSpace>) -> ControlFlow<()>,
) {
    let mut batch: Vec<Member> = Vec::with_capacity(BATCH);
    let mut next = (family != 0).then_some(oldest);
    while let Some(from) = next {
        {
            let members = shard(family).lock();
            let mut rows = members.range((family, from)..=(family, u64::MAX));
            let wanted = (rows.by_ref().take(BATCH)).filter(|(_, member)| wants(member.root));
            batch.extend(wanted.map(|(_, member)| Member {
                root: member.root,
                space: member.space.clone(),
            }));
            next = rows.next().map(|(&(_, number), _)| number);
        }
        for member in batch.drain(..) {
            if each(member.root, &member.space).is_break() {
                return;
            }
        }
        if next.is_some() {
            super::vma_lock::pause(0);
        }
    }
}

/// Test-only: how many are in `family`.
#[cfg(feature = "kernel-test")]
pub(super) fn __count_members(family: u64) -> usize {
    let mut count = 0;
    let everybody = |_| true;
    for_each_member(family, 0, everybody, |_, _| {
        count += 1;
        ControlFlow::Continue(())
    });
    count
}

/// Where one of a family has a page, if it has it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum At {
    /// Where it belongs, or where that was moved.
    Home(u64),
    /// At this address (`rmap_item->address`).
    Address(u64),
}

/// Who may have a page: which families, and at which places.
#[derive(Debug)]
pub(crate) struct Places {
    /// By family, in order, and each once.
    at: Vec<(u64, At)>,
    /// See [`crate::lru::ForkNote::oldest`].
    oldest: u64,
    /// KSM merged the page, so one address space can have it more than once.
    merged: bool,
}

impl Places {
    /// For the page in `phys`, which `known` have at these addresses. Without memory some places
    /// are missing.
    #[inline(never)]
    pub(crate) fn of<'a>(
        phys: PhysAddr,
        known: impl Iterator<Item = (&'a AddressSpace, VirtAddr)>,
    ) -> Self {
        let merged = crate::ksm::is_merged(phys);
        let mut at: Vec<(u64, At)> = Vec::new();
        let mut add = |family: u64, place: At| {
            if family != 0 && at.last() != Some(&(family, place)) && at.try_reserve(1).is_ok() {
                at.push((family, place));
            }
        };
        for (family, va) in crate::ksm::places_of(phys) {
            add(family, At::Address(va));
        }
        let note = crate::lru::fork_note(phys);
        if let Some(note) = note {
            add(note.family, At::Home(note.home));
        }
        // Memory without a descriptor has no note.
        if merged || note.is_none() {
            for (space, va) in known {
                let va = va.as_u64();
                let place = if merged {
                    At::Address(va)
                } else {
                    At::Home(space.home_of(va))
                };
                add(space.fork_family(), place);
            }
        }
        at.sort_unstable();
        at.dedup();
        Self {
            at,
            oldest: note.filter(|_| !merged).map_or(0, |note| note.oldest),
            merged,
        }
    }

    /// Add to `holders`, who are known to have the page in `phys`, everybody else who has it at
    /// one of these places, until there are as many as `references` says. It is asked again
    /// for each, since somebody may have given the page back and kept it for a batch.
    ///
    /// `ask` gets the page-table root of an address space, and what leads to it. It has the
    /// function that it gets too look at that address space, and keeps it if the answer is that
    /// it has the page.
    pub(crate) fn find_others(
        &self,
        phys: PhysAddr,
        holders: &mut Vec<Owner>,
        references: impl Fn() -> usize,
        mut ask: impl FnMut(PhysAddr, &Weak<AddressSpace>, &mut dyn FnMut(&AddressSpace) -> bool),
    ) {
        // A program decides how many there are, so there may be no memory for it.
        let mut known: Vec<(u64, u64)> = Vec::new();
        if known.try_reserve_exact(holders.len()).is_err() {
            return;
        }
        known.extend((holders.iter()).map(|holder| (holder.root.as_u64(), holder.va.as_u64())));
        known.sort_unstable();
        let is_known = |root: PhysAddr| {
            let root = root.as_u64();
            known
                .binary_search_by_key(&root, |&(known, _)| known)
                .is_ok()
        };
        for part in self.at.chunk_by(|a, b| a.0 == b.0) {
            if holders.len() >= references() {
                break;
            }
            let wants = |root: PhysAddr| self.merged || !is_known(root);
            for_each_member(part[0].0, self.oldest, wants, |root, space| {
                ask(root, space, &mut |space| {
                    let before = holders.len();
                    for &(_, at) in part {
                        let holder = (space.address_of(at, phys)).map(|va| Owner {
                            root: space.root,
                            va: VirtAddr::new(va),
                        });
                        let new = holder.filter(|holder| {
                            let row = (holder.root.as_u64(), holder.va.as_u64());
                            known.binary_search(&row).is_err()
                                && !holders[before..].contains(holder)
                                && holders.try_reserve(1).is_ok()
                        });
                        holders.extend(new);
                    }
                    holders.len() != before
                });
                if holders.len() < references() {
                    ControlFlow::Continue(())
                } else {
                    ControlFlow::Break(())
                }
            });
        }
    }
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
            members.get_or_insert_with((family, space.identity()), || Member {
                root: space.root,
                space: Arc::downgrade(space),
            });
        }
    }

    /// The private page at `phys`, which had no owner here, has moved to `va` of a mapping with
    /// `perms`. It has a leaf there, and so an owner, unless nobody may use it. The caller holds
    /// the region lock.
    pub(super) fn found_at(&self, perms: RegionPerms, phys: PhysAddr, va: VirtAddr) {
        if perms.prot_only().0 != 0 {
            crate::rmap::add(phys, self.root, va);
            self.mark_if_locked(perms, phys, va.as_u64());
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

    /// Where the page belongs that a mapping here has at `va`.
    fn home_of(&self, va: u64) -> u64 {
        let regions = self.regions.lock();
        let offset = (regions.containing(va)).map_or(0, |region| region.phys.home_offset());
        va.wrapping_add(offset)
    }

    /// The address at which a private mapping here has the page in `phys`, with a leaf or
    /// without one, if that is `at` (`vma_anon_address`).
    fn address_of(&self, at: At, phys: PhysAddr) -> Option<u64> {
        let home = match at {
            At::Address(va) => return self.regions.lock().has_private_page(va, phys).then_some(va),
            At::Home(home) => home,
        };
        let mut from = Cursor::START;
        loop {
            let regions = self.regions.lock();
            if regions.has_private_page(home, phys) {
                return Some(home);
            }
            let moved = regions.moved.as_ref()?;
            let has = |va| regions.has_private_page(va, phys);
            match moved.find(home, from, BATCH, has) {
                Search::Found(va) => return Some(va),
                Search::GoOn(cursor) => from = cursor,
                Search::End => return None,
            }
        }
    }
}

impl RegionTable {
    /// Whether a private mapping has the page in `phys` at `va`, with a leaf or without one.
    fn has_private_page(&self, va: u64, phys: PhysAddr) -> bool {
        self.containing(va).is_some_and(|region| {
            let index = ((va - region.base.as_u64()) >> 12) as usize;
            !region.perms.contains(RegionPerms::SHARED) && region.phys.get(index) == Some(&phys)
        })
    }
}
