// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The names that a server gave with a time for which they hold
//! (`fuse_dentry_time`), those that are not there included. Linux keeps them in
//! the dentry cache, which has no say from a filesystem here
//! ([`crate::DirOps::rcu_walkable`]).

use crate::tcb_map::{ArenaString, TcbMap};
use alloc::vec::Vec;
use core::sync::atomic::AtomicBool;
use core::sync::atomic::Ordering;
use narf_lib::sync::{lock_with_spare, IrqSafeSpinLock};
use narf_lib::tcb_arena::TcbVec;
use narf_lib::tcb_arena::{TcbArc, TcbWeak};

use super::{FuseConnection, FuseInode};

/// Charged size of one kept name beyond its bytes (entry, two map nodes,
/// inode references): what the shrinker accounts, in the manner of the
/// dentry cache. There is no per-connection cap; reclaim sheds names.
const ENTRY_OVERHEAD: usize = 192;

/// A directory's node and a name in it.
type Name = (u64, ArenaString);

struct Entry {
    /// Keeps the node of the directory known while it has names here.
    parent: TcbArc<FuseInode>,
    /// `None`: the server said that there is no such name.
    node: Option<TcbArc<FuseInode>>,
    /// Until when that holds, as [`FuseConnection::valid_until`].
    valid: u64,
    /// [`FuseConnection::notify_epoch`] when the server said so.
    epoch: u64,
    /// The key in [`EntryCache::ages`].
    stamp: u64,
}

/// Entries that left the cache. The last use of a node takes locks, so they go
/// off the lock of the cache.
type Gone = Vec<Entry>;

#[derive(Default)]
pub(super) struct EntryCache {
    entries: TcbMap<Name, Entry>,
    /// The names in the order of their last use.
    ages: TcbMap<u64, Name>,
    /// Of the names in `entries`.
    bytes: usize,
    last_stamp: u64,
    /// Counts what makes an answer that is on its way out of date.
    changes: u64,
}

impl EntryCache {
    fn remove(&mut self, name: &Name) -> Option<Entry> {
        let entry = self.entries.remove(name)?;
        self.ages.remove(&entry.stamp);
        self.bytes -= name.1.len() + ENTRY_OVERHEAD;
        Some(entry)
    }

    fn insert(&mut self, name: Name, mut entry: Entry) -> Gone {
        let gone: Gone = self.remove(&name).into_iter().collect();
        self.bytes += name.1.len() + ENTRY_OVERHEAD;
        self.last_stamp += 1;
        entry.stamp = self.last_stamp;
        self.ages.insert(entry.stamp, name.clone());
        self.entries.insert(name, entry);
        gone
    }

    fn touch(&mut self, name: &Name) {
        if let Some(entry) = self.entries.get_mut(name) {
            self.last_stamp += 1;
            self.ages.remove(&entry.stamp);
            entry.stamp = self.last_stamp;
            self.ages.insert(entry.stamp, name.clone());
        }
    }
}

impl FuseConnection {
    /// To be asked before a request whose answer names a node, for
    /// [`FuseInode::remember`].
    pub(super) fn entry_changes(&self) -> u64 {
        self.entries.lock().changes
    }

    /// Forget every name. The names keep the nodes, and those the connection.
    pub(super) fn clear_entries(&self) {
        let gone = {
            let mut cache = self.entries.lock();
            cache.changes += 1;
            cache.ages.clear();
            cache.bytes = 0;
            core::mem::take(&mut cache.entries)
        };
        drop(gone);
    }

    /// `fuse_try_prune_one_inode`: forget the names of `nodes`.
    pub(super) fn prune_entries(&self, nodes: &[u64]) {
        let is_of_them =
            |entry: &Entry| (entry.node.as_ref()).is_some_and(|node| nodes.contains(&node.nodeid));
        let names: Vec<Name> = narf_lib::sync::snapshot_pre_reserved(
            || self.entries.lock(),
            |cache| cache.entries.values().filter(|e| is_of_them(e)).count(),
            |cache, names| {
                let of_them = cache.entries.iter().filter(|(_, e)| is_of_them(e));
                names.extend(of_them.map(|(name, _)| name.clone()));
            },
        );
        let mut gone: Vec<Entry> = Vec::with_capacity(names.len());
        {
            let mut cache = self.entries.lock();
            for name in &names {
                // One that has another node by now is new.
                if cache.entries.get(name).is_some_and(is_of_them) {
                    gone.extend(cache.remove(name));
                }
            }
        }
        drop(gone);
    }
}

impl FuseInode {
    fn name(&self, name: &str) -> Name {
        (self.nodeid, ArenaString::copy_from_str(name))
    }

    /// What is known of `name` in this directory: its node, or that there is
    /// none, and whether that still holds (`fuse_dentry_revalidate`). The caller
    /// keeps a node that does not until the server has said more: most likely it
    /// is still the one, and so are its pages.
    pub(super) fn known_entry(
        self: &TcbArc<Self>,
        name: &str,
    ) -> Option<(Option<TcbArc<FuseInode>>, bool)> {
        let key = self.name(name);
        let epoch = self.conn.notify_epoch.load(Ordering::Acquire);
        let mut cache = self.conn.entries.lock();
        let entry = cache.entries.get(&key)?;
        if TcbArc::ptr_eq(&entry.parent, self) {
            let holds = entry.epoch >= epoch
                && FuseConnection::holds(entry.valid)
                && entry.node.as_ref().is_none_or(|node| !node.is_bad());
            let node = entry.node.clone();
            cache.touch(&key);
            return Some((node, holds));
        }
        let gone = cache.remove(&key);
        drop(cache);
        drop(gone);
        None
    }

    /// `fuse_change_entry_timeout`: `name` in this directory is `node` until
    /// `valid`. `changes` is [`FuseConnection::entry_changes`] from before the
    /// server was asked: if a name went since then, it may have been this one.
    /// With `None` the caller has made the name itself, and what was asked for
    /// before is out of date.
    pub(super) fn remember(
        self: &TcbArc<Self>,
        name: &str,
        node: Option<&TcbArc<FuseInode>>,
        valid: u64,
        changes: Option<u64>,
    ) {
        let key = self.name(name);
        let entry = Entry {
            parent: TcbArc::clone(self),
            node: node.cloned(),
            valid,
            epoch: self.conn.notify_epoch.load(Ordering::Acquire),
            stamp: 0,
        };
        let mut cache = self.conn.entries.lock();
        match changes {
            Some(changes) if changes != cache.changes => return,
            Some(_) => {}
            None => cache.changes += 1,
        }
        // What does not hold at all is not kept (`fuse_dentry_delete`), nor is
        // anything of a filesystem that is mounted no more.
        let kept = valid != 0 && self.conn.mounts.load(Ordering::Acquire) != 0;
        let gone = match kept {
            true => cache.insert(key, entry),
            false => cache.remove(&key).into_iter().chain([entry]).collect(),
        };
        drop(cache);
        drop(gone);
    }

    /// `fuse_invalidate_entry`: `name` in this directory is to be asked for
    /// again. Returns the node it had, `None` if the name was not known.
    pub(super) fn forget_entry(&self, name: &str) -> Option<Option<TcbArc<FuseInode>>> {
        let key = self.name(name);
        let gone = {
            let mut cache = self.conn.entries.lock();
            cache.changes += 1;
            cache.remove(&key)
        };
        gone.map(|mut entry| entry.node.take())
    }

    /// `fuse_invalidate_entry_cache`: `name` in this directory is to be asked for
    /// again, and what it was may still be so. Returns whether it was known.
    pub(super) fn expire_entry(&self, name: &str) -> bool {
        let key = self.name(name);
        let mut cache = self.conn.entries.lock();
        cache.changes += 1;
        let known = cache.entries.get_mut(&key);
        known.map(|entry| entry.valid = 0).is_some()
    }

    /// `d_move` after a rename: `name` here is `new_name` in `target` now, for
    /// as long as it held before.
    pub(super) fn move_entry(&self, name: &str, target: &TcbArc<FuseInode>, new_name: &str) {
        let (key, new_key) = (self.name(name), target.name(new_name));
        let mut cache = self.conn.entries.lock();
        cache.changes += 1;
        let moved = cache.remove(&key);
        let gone = match moved {
            Some(mut entry) => {
                let old = core::mem::replace(&mut entry.parent, TcbArc::clone(target));
                let gone = cache.insert(new_key, entry);
                drop(cache);
                drop(old);
                gone
            }
            None => {
                let gone: Gone = cache.remove(&new_key).into_iter().collect();
                drop(cache);
                gone
            }
        };
        drop(gone);
    }
}

type SharedCache = TcbArc<IrqSafeSpinLock<EntryCache>>;
static REGISTRY: IrqSafeSpinLock<TcbVec<TcbWeak<IrqSafeSpinLock<EntryCache>>>> =
    IrqSafeSpinLock::new(TcbVec::new());
static REGISTERED: AtomicBool = AtomicBool::new(false);

pub(super) fn register(cache: &SharedCache) {
    {
        let mut registry = lock_with_spare(|| REGISTRY.lock(), 1);
        registry.retain(|weak| weak.strong_count() > 0);
        registry.push(TcbArc::downgrade(cache));
    }
    if !REGISTERED.swap(true, Ordering::AcqRel) {
        narf_memory::reclaim::register_shrinker(narf_memory::reclaim::Shrinker {
            name: "fuse-entries",
            holds: narf_memory::reclaim::Holds::Heap,
            count: shrinker_count,
            scan: shrinker_scan,
        });
    }
}

/// A name that goes may be the last that holds an inode, and then its server hears of
/// it: not for one who holds something of a filesystem (`super_cache_scan`).
fn may_shrink(ctx: &narf_memory::reclaim::ReclaimCtx) -> bool {
    !(ctx.flags).contains(narf_memory::reclaim::ReclaimFlags::NO_FS)
}

fn shrinker_count(ctx: &narf_memory::reclaim::ReclaimCtx) -> usize {
    if !may_shrink(ctx) {
        return 0;
    }
    let registry = REGISTRY.lock();
    let pages = registry
        .iter()
        .filter_map(TcbWeak::upgrade)
        .map(|cache| cache.lock().bytes / 4096)
        .sum();
    narf_memory::slab::share_of_node(ctx, pages)
}

/// With a node in `ctx`, names that lie there go.
fn shrinker_scan(ctx: &narf_memory::reclaim::ReclaimCtx, nr: usize) -> usize {
    /// Names looked at under one hold of the lock.
    const LOOK: usize = 256;
    if !may_shrink(ctx) {
        return 0;
    }
    let mut freed_bytes = 0usize;
    let want = nr.saturating_mul(4096);
    while freed_bytes < want {
        let caches: Vec<SharedCache> = narf_lib::sync::snapshot_pre_reserved(
            || REGISTRY.lock(),
            |caches| caches.len(),
            |caches, live| live.extend(caches.iter().filter_map(TcbWeak::upgrade)),
        );
        let mut progressed = false;
        for cache in caches {
            if freed_bytes >= want {
                break;
            }
            // Evict a batch of least-recently-used names; drop them off-lock
            // (dropping may emit FUSE_FORGET).
            let gone: Gone = {
                let mut cache = cache.lock();
                let mut gone = Vec::new();
                let most = (want - freed_bytes).div_ceil(ENTRY_OVERHEAD).min(64);
                let names: Vec<Name> = (cache.ages.values().take(LOOK))
                    .filter(|name| narf_memory::slab::is_on_node(ctx, name.1.as_ptr()))
                    .take(most)
                    .cloned()
                    .collect();
                for name in names {
                    gone.extend(cache.remove(&name));
                }
                gone
            };
            if !gone.is_empty() {
                progressed = true;
                freed_bytes += gone_bytes(&gone);
                drop(gone);
            }
        }
        if !progressed {
            break;
        }
    }
    (freed_bytes / 4096).min(nr)
}

fn gone_bytes(gone: &Gone) -> usize {
    // Entry does not retain its name; charge the overhead share. Name bytes
    // were already subtracted from the cache accounting.
    gone.len() * ENTRY_OVERHEAD
}

mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_memory::reclaim::{ReclaimCtx, ReclaimFlags};

    /// Names are given up for memory, but not for an allocation that holds something of
    /// a filesystem.
    fn smoke_fuse_names_stay_in_a_nofs_scope() -> TestResult {
        let cache = EntryCache {
            // As if there were names. None are looked at.
            bytes: 64 * 4096,
            ..EntryCache::default()
        };
        let cache: SharedCache = TcbArc::new(IrqSafeSpinLock::new(cache));
        REGISTRY.lock().push(TcbArc::downgrade(&cache));
        let anywhere = ReclaimCtx::global(1);
        let nofs = ReclaimCtx {
            flags: ReclaimFlags::NO_FS,
            ..anywhere
        };
        let counts = (shrinker_count(&anywhere), shrinker_count(&nofs));
        let freed = shrinker_scan(&nofs, 1);
        cache.lock().bytes = 0;
        drop(cache);
        REGISTRY.lock().retain(|weak| weak.strong_count() > 0);
        if counts.0 < 64 {
            return TestResult::Fail("the names do not count as memory that can be had");
        }
        if counts.1 != 0 || freed != 0 {
            return TestResult::Fail("names went for one who holds something of a filesystem");
        }
        TestResult::Pass
    }
    kernel_test_in!("filesystem/fuse", smoke_fuse_names_stay_in_a_nofs_scope);
}
