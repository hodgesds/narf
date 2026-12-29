// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.4): mm/rmap.c (`anon_vma_fork`, `rmap_walk_anon`).

//! The address spaces that forked from one another, by which the holders of a
//! private page are found.
//!
//! A fork gives the child the pages of its parent without a leaf and without an
//! owner in the reverse map, so that it does no work for each page there. Such a page
//! lies in the child at the address that it had in the parent: a move records an owner.
//! So whoever needs everybody who has a page asks the reverse map, and where that names
//! fewer than the page has references, the family of those ([`find_holders`]), at the
//! addresses that are known. Linux finds them through the `anon_vma` of the page and its
//! interval tree.
//!
//! What is found is a hint. Who acts on it looks again under the region lock of each
//! holder, and compares with the references of the frame: each private mapping has one.
//!
//! An address space enters with its first fork, as parent or child, and leaves with its
//! last user. One that `execve` made is in no family. The locks here are leaves: nothing
//! else is locked under them.

use alloc::collections::BTreeSet;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use narf_lib::sync::{snapshot_pre_reserved, IrqSafeSpinLock};
use narf_lib::tcb_map::TcbMap;

use super::{AddressSpace, RegionPerms};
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

fn rows(members: &Members, family: u64) -> impl Iterator<Item = &Weak<AddressSpace>> {
    members
        .range((family, 0)..=(family, u64::MAX))
        .map(|(_, space)| space)
}

/// The address spaces of `family` that are still there.
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
pub(crate) fn members(family: u64) -> Vec<Arc<AddressSpace>> {
    let found = snapshot_pre_reserved(
        || shard(family).lock(),
        |members| rows(members, family).count(),
        |members, found| found.extend(rows(members, family).cloned()),
    );
    // Not under the lock: the last reference may go here.
    found.iter().filter_map(Weak::upgrade).collect()
}

/// Add to `holders`, who are known to have the page in `phys`, those of `members` that
/// have it at one of the same addresses, until there are as many as `references`. Asks
/// `most` times at the most. Returns whether all are there, and how often it asked.
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
pub(crate) fn find_holders<'a>(
    phys: PhysAddr,
    holders: &mut Vec<Owner>,
    references: usize,
    members: impl Iterator<Item = &'a AddressSpace>,
    most: usize,
) -> (bool, usize) {
    let mut asked = 0;
    if holders.len() < references {
        let mut known: BTreeSet<(u64, u64)> = holders
            .iter()
            .map(|holder| (holder.root.as_u64(), holder.va.as_u64()))
            .collect();
        let addresses: BTreeSet<u64> = known.iter().map(|&(_, va)| va).collect();
        'members: for space in members {
            for &va in &addresses {
                if asked == most || holders.len() == references {
                    break 'members;
                }
                asked += 1;
                if space.has_private_page(va, phys) && known.insert((space.root.as_u64(), va)) {
                    holders.push(Owner {
                        root: space.root,
                        va: VirtAddr::new(va),
                    });
                }
            }
        }
    }
    (holders.len() == references, asked)
}

impl AddressSpace {
    /// Enter `child`, which [`Self::clone_for_fork`] made of `parent`, in the family of
    /// its parent (`anon_vma_fork`).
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

    /// Which family this address space is in, or 0 for none.
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    pub(crate) fn fork_family(&self) -> u64 {
        self.fork_family.load(Ordering::Acquire)
    }

    /// Whether a private mapping here has the page in `phys` at `va`, with a leaf or
    /// without one.
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    fn has_private_page(&self, va: u64, phys: PhysAddr) -> bool {
        self.regions.lock().containing(va).is_some_and(|region| {
            let index = ((va - region.base.as_u64()) >> 12) as usize;
            !region.perms.contains(RegionPerms::SHARED) && region.phys.get(index) == Some(&phys)
        })
    }
}
