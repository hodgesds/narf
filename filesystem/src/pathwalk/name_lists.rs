// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.4): fs/super.c (`super_cache_count`, `super_cache_scan`), fs/dcache.c
// (`d_lru_add`, `d_lru_del`, `dentry_lru_isolate`, `prune_dcache_sb`, `vfs_pressure_ratio`),
// mm/list_lru.c (`list_lru_walk_one`, `memcg_reparent_list_lrus`).

//! The names in the cache, in the order in which reclaim looks at them.
//!
//! There is a list for each superblock, and in it for each memory cgroup and node that names
//! are charged to (`s_dentry_lru`). A pass asks each list for a part of what it has, the oldest
//! first. A name that is in use then is taken off and does not count any more
//! ([`List::in_use`]). Here nobody tells when the last user lets go of it, as `dput` does in
//! Linux, so the next pass over the list looks for that before it counts.
//!
//! A name has a ticket while it is listed, and a list is in the order of the tickets. A cgroup
//! that is removed leaves its lists to the one above it, so a name is on the list of the cgroup
//! that is charged for it or of one above that.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::{TcbArc, TcbWeak};
use narf_memory::lru::{nearest_online, parent_of};
use narf_memory::reclaim::shrink_objects;

use super::{directory_key, evict_from_bucket, hash, Dentry};
use crate::procfs::sys_vm::vfs_pressure_ratio;
use crate::tcb_map::TcbMap;

/// `batch` of the shrinker of a superblock (`alloc_super`).
const BATCH: u64 = 1024;

/// The memory cgroup, 0 for the root, the node, and the superblock.
type Key = (u32, usize, usize);

/// `list_lru_one`: names by their tickets.
#[derive(Default)]
struct List {
    /// Those that a pass looks at next, the oldest first.
    names: TcbMap<u64, TcbWeak<Dentry>>,
    /// Those that had a user when a pass came to them, and those that one is about to let go
    /// of. They are back in `names` at the next pass if they are still cached and unused.
    in_use: TcbMap<u64, TcbWeak<Dentry>>,
    /// `nr_deferred`: what passes were to ask for and did not.
    deferred: u64,
}

impl List {
    fn is_empty(&self) -> bool {
        self.names.is_empty() && self.in_use.is_empty()
    }
}

struct Lists {
    by_place: TcbMap<Key, List>,
    /// The last ticket that was given.
    last: u64,
}

impl Lists {
    fn next_ticket(&mut self) -> u64 {
        self.last += 1;
        self.last
    }
}

/// Taken last: no other lock is taken under it, and no name let go of.
static LISTS: IrqSafeSpinLock<Lists> = IrqSafeSpinLock::new(Lists {
    by_place: TcbMap::new(),
    last: 0,
});

/// The superblock of the directory that `dentry` is in.
fn superblock_of(dentry: &Dentry) -> usize {
    let directory = dentry.parent.as_deref().and_then(Dentry::directory_ref);
    directory.map_or(0, |directory| directory_key(directory).0)
}

/// `d_lru_add`: `dentry` is in the cache from now on.
pub(super) fn add(dentry: &TcbArc<Dentry>) {
    let superblock = superblock_of(dentry);
    let (charged, node) = dentry.memory.place();
    let mut lists = LISTS.lock();
    let ticket = lists.next_ticket();
    dentry.ticket.store(ticket, Ordering::Relaxed);
    // Under the lock: one that is removed leaves what it has by then (`reparent`).
    let key = (nearest_online(charged), node, superblock);
    let list = lists.by_place.get_or_insert_default(key);
    list.names.insert(ticket, TcbArc::downgrade(dentry));
}

/// `d_lru_del`: `dentry` is not in the cache any more. For any context.
pub(super) fn remove(dentry: &Dentry) {
    if dentry.ticket.load(Ordering::Relaxed) == 0 {
        return;
    }
    let superblock = superblock_of(dentry);
    let (mut id, node) = dentry.memory.place();
    let mut removed = None;
    let mut lists = LISTS.lock();
    let ticket = dentry.ticket.swap(0, Ordering::Relaxed);
    if ticket != 0 {
        loop {
            let key = (id, node, superblock);
            if let Some(list) = lists.by_place.get_mut(&key) {
                removed = (list.names.remove(&ticket)).or_else(|| list.in_use.remove(&ticket));
                if list.is_empty() {
                    lists.by_place.remove(&key);
                }
            }
            if removed.is_some() || id == 0 {
                break;
            }
            id = parent_of(id);
        }
    }
    drop(lists);
    drop(removed);
}

/// `memcg_reparent_list_lrus`: memory cgroup `id` is not online any more. Its names are those
/// of the one above it.
#[cfg(feature = "cgroup-memory")]
pub(crate) fn reparent(id: u32) {
    let mut lists = LISTS.lock();
    // Under the lock, as in `add`.
    let above = nearest_online(id);
    if above == id {
        return;
    }
    let all = (id, 0, 0)..=(id, usize::MAX, usize::MAX);
    loop {
        let first = lists.by_place.range(all.clone()).next();
        let first = first.map(|(key, _)| *key);
        let Some((key, own)) = first.and_then(|key| lists.by_place.remove_entry(&key)) else {
            return;
        };
        let list = (lists.by_place).get_or_insert_default((above, key.1, key.2));
        // One by one: those above are many more, and stay as they are.
        list.names.extend(own.names);
        list.in_use.extend(own.in_use);
        list.deferred = list.deferred.saturating_add(own.deferred);
    }
}

/// Put those of a list back that nobody uses any more. They can be as many as there are cached
/// names, so the lock is let go of now and then.
fn settle(key: Key) {
    const STEP: usize = 32;
    let mut from: u64 = 0;
    loop {
        let mut lists = LISTS.lock();
        let Some(list) = lists.by_place.get_mut(&key) else {
            return;
        };
        let mut unused = [0u64; STEP];
        let mut count = 0;
        let mut last = None;
        for (&ticket, name) in list.in_use.range(from..).take(STEP) {
            // The cache has one.
            if name.strong_count() <= 1 {
                unused[count] = ticket;
                count += 1;
            }
            last = Some(ticket);
        }
        for ticket in &unused[..count] {
            if let Some(name) = list.in_use.remove(ticket) {
                list.names.insert(*ticket, name);
            }
        }
        let Some(last) = last else {
            return;
        };
        from = last + 1;
    }
}

/// `super_cache_count` of the first superblock from `from` on that has names of cgroup `id` on
/// `node`: the superblock, how many names, and what is deferred, which the caller has then.
/// Names that were in use count only once a pass that `may_go` finds them unused, since putting
/// them back can take memory.
fn count(id: u32, node: usize, from: usize, may_go: bool) -> Option<(usize, u64, u64)> {
    let place = (id, node, from)..=(id, node, usize::MAX);
    let first = LISTS
        .lock()
        .by_place
        .range(place)
        .next()
        .map(|(key, _)| *key);
    let key = first?;
    if may_go {
        settle(key);
    }
    let mut lists = LISTS.lock();
    let list = lists.by_place.get_mut(&key);
    // It may be gone by now, and the next one is still to come.
    Some(list.map_or((key.2, 0, 0), |list| {
        let deferred = core::mem::take(&mut list.deferred);
        (key.2, list.names.len() as u64, deferred)
    }))
}

/// `shrink_slab` for the names that are listed for memory cgroup `id`, 0 for the root, on
/// `node`, with the pressure of a pass at `priority`. Without `may_go` the pass must leave them
/// alone, and only counts what is to be asked for later. Returns how many went. Their memory is
/// back when no lookup can still see them. Call it with no spinlock held.
pub(super) fn shrink(id: u32, node: usize, priority: u32, may_go: bool) -> u64 {
    let mut freed = 0;
    let mut from = Some(0);
    let next = |from| count(id, node, from, may_go);
    while let Some((superblock, names, deferred)) = from.and_then(next) {
        let key = (id, node, superblock);
        let deferred = AtomicU64::new(deferred);
        let freeable = vfs_pressure_ratio(names);
        freed += shrink_objects(freeable, BATCH, &deferred, priority, |names| {
            may_go.then(|| scan(key, names, priority == 0))
        });
        if let Some(list) = LISTS.lock().by_place.get_mut(&key) {
            list.deferred = list.deferred.saturating_add(deferred.into_inner());
        }
        from = superblock.checked_add(1);
    }
    freed
}

/// `prune_dcache_sb`: look at the oldest `names` names of a list, and let go of those that nobody
/// uses, and that nobody looked up since the last look. Returns how many went. With `all` every
/// name of the list has its turn, and those that share a bucket with one that goes go with it:
/// the bucket is copied, and for a while the copy uses them.
pub(super) fn scan(key: Key, names: usize, all: bool) -> usize {
    let mut victims: Vec<(usize, TcbWeak<Dentry>)> = Vec::new();
    for _ in 0..names {
        match look(key) {
            Look::Nothing => break,
            Look::Stays => {}
            Look::Goes(name) => {
                // Without memory for the list it is back at the next pass.
                if victims.try_reserve(1).is_err() {
                    break;
                }
                let bucket = bucket_of(&name);
                victims.extend(bucket.map(|bucket| (bucket, TcbArc::downgrade(&name))));
            }
        }
    }
    victims.sort_unstable_by_key(|victim| victim.0);
    let mut gone = 0;
    for of_bucket in victims.chunk_by(|a, b| a.0 == b.0) {
        gone += evict_from_bucket(of_bucket[0].0, true, |name| {
            let is_victim =
                |victim: &(usize, TcbWeak<Dentry>)| victim.1.as_ptr() == TcbArc::as_ptr(name);
            of_bucket.iter().any(is_victim)
                || (all && is_on(name, key) && !name.used.load(Ordering::Relaxed))
        });
    }
    gone
}

enum Look {
    /// The list is empty.
    Nothing,
    Stays,
    Goes(TcbArc<Dentry>),
}

/// `dentry_lru_isolate` for the oldest name of a list.
fn look(key: Key) -> Look {
    let mut lists = LISTS.lock();
    let ticket = lists.next_ticket();
    let Some(list) = lists.by_place.get_mut(&key) else {
        return Look::Nothing;
    };
    let oldest = list.names.iter().find_map(|(&ticket, name)| {
        let is_used = name.strong_count() > 1;
        name.upgrade().map(|dentry| (ticket, dentry, is_used))
    });
    let Some((old, dentry, is_used)) = oldest else {
        return Look::Nothing;
    };
    let name = list.names.remove(&old);
    let name = name.unwrap_or_else(|| TcbArc::downgrade(&dentry));
    let was_used = dentry.used.swap(is_used, Ordering::Relaxed);
    let look = if is_used {
        // Its use counts as one since the last look.
        list.in_use.insert(old, name);
        Look::Stays
    } else if was_used {
        list.names.insert(ticket, name);
        dentry.ticket.store(ticket, Ordering::Relaxed);
        Look::Stays
    } else {
        list.in_use.insert(old, name);
        return Look::Goes(dentry);
    };
    // Its last user may have let go of it by now.
    drop(lists);
    drop(dentry);
    look
}

/// Whether `dentry` is on the list of `key`.
fn is_on(dentry: &Dentry, key: Key) -> bool {
    let (charged, node) = dentry.memory.place();
    dentry.ticket.load(Ordering::Relaxed) != 0
        && (nearest_online(charged), node, superblock_of(dentry)) == key
}

/// Where the cache has `dentry` now.
fn bucket_of(dentry: &Dentry) -> Option<usize> {
    let directory = dentry.parent.as_deref()?.directory_ref()?;
    let guard = narf_rcu::pin();
    let name = dentry.name_under(&guard)?;
    let folds_case = directory.dcache_case_insensitive();
    Some(hash(directory_key(directory), name, folds_case))
}

/// Test-only: the list that `dentry` is on, or would be.
pub(super) fn place_of(dentry: &Dentry) -> Key {
    let (charged, node) = dentry.memory.place();
    (nearest_online(charged), node, superblock_of(dentry))
}

/// Test-only: how many names a pass over a list finds.
pub(super) fn counted(key: Key) -> usize {
    settle(key);
    let lists = LISTS.lock();
    lists.by_place.get(&key).map_or(0, |list| list.names.len())
}
