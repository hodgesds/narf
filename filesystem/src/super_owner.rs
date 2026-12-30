// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The user namespace a superblock belongs to (Linux `sb->s_user_ns`).
//!
//! `sget_fc` takes it from the context the filesystem is made with
//! (`fc->user_ns`), and it never changes: whoever binds the filesystem, copies
//! its mount into another namespace or detaches it finds the same owner. It is
//! what the superblock's administration is asked of
//! (`ns_capable(sb->s_user_ns, CAP_SYS_ADMIN)`), and what decides whether an
//! execve honours the set-user-ID bits and capabilities of its files
//! (`mnt_may_suid`).
//!
//! The record is kept here, not in the filesystems, so that it holds for every
//! type. A superblock without one belongs to the initial user namespace.

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_lib::sync::IrqSafeSpinLock;

use crate::tcb_map::TcbMap;

use crate::{FsInstance, NsOwner};
use narf_lib::tcb_arena::{TcbArc, TcbWeak};

struct Owned {
    /// Tells the superblock from a later one that gets the same identity.
    fs: TcbWeak<dyn FsInstance>,
    owner: Arc<dyn NsOwner>,
}

impl Owned {
    fn is_live(&self) -> bool {
        self.fs.strong_count() > 0
    }
}

/// By [`FsInstance::backing_identity`].
/// Arena-backed (#5565): recorded at mount, read on exec/admin
/// paths in other domains.
static OWNED: IrqSafeSpinLock<TcbMap<usize, Owned>> = IrqSafeSpinLock::new(TcbMap::new());

/// `fs`, which was just made, belongs to `owner`; `None` is the initial user
/// namespace. One that exists already keeps the owner it has.
pub fn record(fs: &TcbArc<dyn FsInstance>, owner: Option<Arc<dyn NsOwner>>) {
    release_unused();
    let Some(owner) = owner else {
        return;
    };
    // Mounted already, and without a record: the initial namespace's.
    if crate::active_of(&**fs).is_some() {
        return;
    }
    let identity = fs.backing_identity();
    let new = Owned {
        fs: TcbArc::downgrade(fs),
        owner,
    };
    let mut owned = OWNED.lock();
    let other = if owned.get(&identity).is_some_and(Owned::is_live) {
        Some(new)
    } else {
        owned.insert(identity, new)
    };
    drop(owned);
    // Outside the lock: it may be the last reference to the namespace.
    drop(other);
}

/// The owner of the superblock with `identity`, `None` for the initial user
/// namespace. What [`FsInstance::user_ns`] answers.
pub(crate) fn of(identity: usize) -> Option<Arc<dyn NsOwner>> {
    let owned = OWNED.lock();
    let entry = owned.get(&identity).filter(|entry| entry.is_live())?;
    Some(Arc::clone(&entry.owner))
}

/// Let go of the namespaces whose filesystems are gone (`destroy_super`'s
/// `put_user_ns`). For whoever dropped what may have been the last reference
/// to a filesystem.
pub fn release_unused() {
    /// So many go with the lock held once.
    const TAKEN: usize = 32;
    loop {
        let mut owned = OWNED.lock();
        let gone: Vec<usize> = owned
            .iter()
            .filter(|(_, entry)| !entry.is_live())
            .map(|(identity, _)| *identity)
            .take(TAKEN)
            .collect();
        let unused: Vec<Owned> = gone
            .iter()
            .filter_map(|identity| owned.remove(identity))
            .collect();
        drop(owned);
        if unused.is_empty() {
            return;
        }
        // Outside the lock, as in `record`.
        drop(unused);
    }
}
