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

use alloc::alloc::Global;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::alloc::Allocator;
use core::cell::RefCell;
use core::ops::ControlFlow;
use core::sync::atomic::{AtomicUsize, Ordering};

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_map::TcbMap;

use super::moved_ranges::{Cursor, Search};
use super::{AddressSpace, RegionPerms, RegionTable};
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

/// How many address spaces are in families.
static COUNT: AtomicUsize = AtomicUsize::new(0);

fn shard(family: u64) -> &'static IrqSafeSpinLock<Members> {
    &MEMBERS[family as usize & (SHARDS - 1)]
}

/// Address spaces looked at in a list, or mappings asked for a page, under one hold of a lock,
/// which keeps interrupts off.
const BATCH: usize = 64;

/// Those that are taken from the list then. They lie on the stack: compaction runs because an
/// allocation failed, and asks too.
const TAKEN: usize = 16;

/// Call `each` for the address spaces of `family` whose number is not below `oldest`, and
/// whose page-table root `wants` names, until it breaks off. It gets the root too. No lock is
/// held then, but `wants` is asked with that of the list held. Whoever upgrades the reference
/// may have the last one. Nothing is allocated.
///
/// Others get the CPU in between (`cond_resched`), so the caller holds no spinlock.
pub(crate) fn for_each_member(
    family: u64,
    oldest: u64,
    wants: impl Fn(PhysAddr) -> bool,
    mut each: impl FnMut(PhysAddr, &Weak<AddressSpace>) -> ControlFlow<()>,
) {
    let mut taken = [const { None::<Member> }; TAKEN];
    let mut next = (family != 0).then_some(oldest);
    while let Some(from) = next.take() {
        let mut count = 0;
        {
            let members = shard(family).lock();
            let rows = members.range((family, from)..=(family, u64::MAX));
            for (seen, (&(_, number), member)) in rows.enumerate() {
                if seen == BATCH || count == TAKEN {
                    next = Some(number);
                    break;
                }
                if wants(member.root) {
                    taken[count] = Some(Member {
                        root: member.root,
                        space: member.space.clone(),
                    });
                    count += 1;
                }
            }
        }
        for member in taken[..count].iter_mut().filter_map(Option::take) {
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

/// Who may have a page: which families, and at which places. The list is in memory of `A`.
#[derive(Debug)]
pub(crate) struct Places<A: Allocator = Global> {
    /// By family, in order, and each once.
    at: Vec<(u64, At), A>,
    /// See [`crate::lru::ForkNote::oldest`].
    oldest: u64,
    /// KSM merged the page, so one address space can have it more than once.
    merged: bool,
}

impl<A: Allocator> Places<A> {
    /// For the page in `phys`, which `known` have at these addresses, in memory of `memory`.
    /// Without memory some places are missing. No spinlock is held.
    #[inline(never)]
    pub(crate) fn of<'a>(
        phys: PhysAddr,
        known: impl Iterator<Item = (&'a AddressSpace, VirtAddr)>,
        memory: A,
    ) -> Self {
        let merged = crate::ksm::is_merged(phys);
        let mut at: Vec<(u64, At), A> = Vec::new_in(memory);
        let mut add = |family: u64, place: At| {
            // Those of one family mostly come one after the other.
            if family != 0 && at.last() != Some(&(family, place)) && at.try_reserve(1).is_ok() {
                at.push((family, place));
            }
        };
        crate::ksm::for_each_place(phys, |family, va| add(family, At::Address(va)));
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
    /// for each, since somebody may have given the page back and kept it for a batch. Those
    /// that were known come first then, by page-table root and address.
    ///
    /// `ask` gets the page-table root of an address space, and what leads to it. It has the
    /// function that it gets too look at that address space, and keeps it if the answer is that
    /// it has the page.
    pub(crate) fn find_others<B: Allocator>(
        &self,
        phys: PhysAddr,
        holders: &mut Vec<Owner, B>,
        references: impl Fn() -> usize,
        mut ask: impl FnMut(PhysAddr, &Weak<AddressSpace>, &mut dyn FnMut(&AddressSpace) -> bool),
    ) {
        holders.sort_unstable_by_key(place_of);
        let known = holders.len();
        let holders = RefCell::new(holders);
        for part in self.at.chunk_by(|a, b| a.0 == b.0) {
            if holders.borrow().len() >= references() {
                break;
            }
            // Nobody is met twice, since an address space is in one family.
            let wants = |root: PhysAddr| {
                let root = root.as_u64();
                self.merged
                    || (holders.borrow()[..known])
                        .binary_search_by_key(&root, |holder| holder.root.as_u64())
                        .is_err()
            };
            for_each_member(part[0].0, self.oldest, wants, |root, space| {
                let mut holders = holders.borrow_mut();
                ask(root, space, &mut |space| {
                    let before = holders.len();
                    for &(_, at) in part {
                        let holder = (space.address_of(at, phys)).map(|va| Owner {
                            root: space.root,
                            va: VirtAddr::new(va),
                        });
                        // A program decides how many there are, so there may be no memory
                        // for it.
                        let new = holder.filter(|holder| {
                            (holders[..known])
                                .binary_search_by_key(&place_of(holder), place_of)
                                .is_err()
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

/// By what holders are in order.
pub(super) fn place_of(holder: &Owner) -> (u64, u64) {
    (holder.root.as_u64(), holder.va.as_u64())
}

impl AddressSpace {
    /// Enter `child`, which [`Self::clone_for_fork`] made of `parent`, in the family of
    /// its parent (`anon_vma_fork`). [`crate::ksm::fork`] comes after this. The caller may
    /// sleep.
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
        let mut new = 0;
        {
            let mut members = shard(family).lock();
            for space in [parent, child] {
                members.get_or_insert_with((family, space.identity()), || {
                    new += 1;
                    Member {
                        root: space.root,
                        space: Arc::downgrade(space),
                    }
                });
            }
        }
        // Compaction can meet a page that all of them have, and must not need memory then.
        crate::move_room::reserve(COUNT.fetch_add(new, Ordering::Relaxed) + new);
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
            COUNT.fetch_sub(usize::from(left.is_some()), Ordering::Relaxed);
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
    pub(super) fn has_private_page(&self, va: u64, phys: PhysAddr) -> bool {
        self.containing(va).is_some_and(|region| {
            let index = ((va - region.base.as_u64()) >> 12) as usize;
            !region.perms.contains(RegionPerms::SHARED) && region.phys.get(index) == Some(&phys)
        })
    }
}
