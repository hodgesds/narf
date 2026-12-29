// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: fs/namespace.c (mnt_notify, notify_mnt_list),
// include/linux/fsnotify.h (fsnotify_mnt_attach, fsnotify_sb_error),
// fs/notify/fsnotify.c (fsnotify_sb_delete).

//! What this crate tells whoever watches mounts and filesystems for programs: that
//! a mount came or went, that a filesystem is gone, and that one found an error.
//!
//! The marks are in the crate above, which installs a [`Watcher`] with the first of
//! them. Until then nothing here takes a lock or remembers anything.

use alloc::collections::BTreeMap;
use core::sync::atomic::{AtomicBool, Ordering};
use narf_lib::tcb_arena::TcbVec;

use narf_lib::sync::{lock_with_spare, IrqSafeSpinLock};

use crate::{InodeKey, Mount, MountLookup};

/// A mount that came to a mount namespace, or left it. One that was moved within it
/// did both.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MountChange {
    /// [`NsObject::ns_id`](crate::NsObject::ns_id) of the namespace.
    pub ns: u64,
    pub mount: u64,
    pub attached: bool,
    pub detached: bool,
}

/// An error that a filesystem found in what it has on its device.
#[derive(Clone, Copy, Debug)]
pub struct FilesystemError {
    /// [`FsInstance::inode_identity`](crate::FsInstance::inode_identity).
    pub inodes: usize,
    /// The inode it is in, if it is in one.
    pub inode: Option<InodeKey>,
    /// A positive errno.
    pub errno: i32,
}

/// Who is told. The calls come without a lock of this crate held.
#[derive(Clone, Copy, Debug)]
pub struct Watcher {
    /// Something changed in a mount table. The list is of all changes since the last
    /// call; it is empty if [`Self::wants_changes`] said no.
    pub mounts: fn(&[MountChange]),
    /// Whether [`Self::mounts`] has a use for the list. Called with a mount table
    /// locked.
    pub wants_changes: fn() -> bool,
    /// The last mount that showed these inodes is shut down. The inodes that are
    /// held ([`InodeHold`](crate::InodeHold)) are there still.
    pub gone: fn(usize),
    pub error: fn(&FilesystemError),
}

static IS_WATCHED: AtomicBool = AtomicBool::new(false);
static WATCHER: IrqSafeSpinLock<Option<Watcher>> = IrqSafeSpinLock::new(None);
/// The changes of mount tables that are still locked, or were just now.
static CHANGES: IrqSafeSpinLock<TcbVec<TcbVec<MountChange>>> = IrqSafeSpinLock::new(TcbVec::new());

/// Tell `watcher` from now on.
pub fn watch(watcher: Watcher) {
    if !IS_WATCHED.load(Ordering::Acquire) {
        *WATCHER.lock() = Some(watcher);
        IS_WATCHED.store(true, Ordering::Release);
    }
}

fn watcher() -> Option<Watcher> {
    if !IS_WATCHED.load(Ordering::Acquire) {
        return None;
    }
    *WATCHER.lock()
}

/// The table of the namespace `ns` goes from `old` to `new`, under its lock.
pub(crate) fn note_mounts(ns: u64, old: &[MountLookup], new: &[Mount]) {
    if !watcher().is_some_and(|watcher| (watcher.wants_changes)()) {
        return;
    }
    let was: BTreeMap<u64, &MountLookup> = old.iter().map(|mount| (mount.id, mount)).collect();
    let is: BTreeMap<u64, &Mount> = new.iter().map(|mount| (mount.id, mount)).collect();
    let has_moved = |mount: &Mount| (was.get(&mount.id)).is_some_and(|old| old.path != mount.path);
    let mut changes = TcbVec::new();
    for mount in new {
        let is_new = !was.contains_key(&mount.id);
        // What is mounted below a mount that is moved goes along with it.
        let above = mount.parent.and_then(|id| is.get(&id).copied());
        let was_moved = has_moved(mount) && !above.is_some_and(has_moved);
        if is_new || was_moved {
            changes.push(MountChange {
                ns,
                mount: mount.id,
                attached: true,
                detached: was_moved,
            });
        }
    }
    let gone = old.iter().filter(|old| !is.contains_key(&old.id));
    changes.extend(gone.map(|old| MountChange {
        ns,
        mount: old.id,
        attached: false,
        detached: true,
    }));
    if !changes.is_empty() {
        lock_with_spare(|| CHANGES.lock(), 1).push(changes);
    }
}

/// `notify_mnt_list`, once the tables are unlocked.
pub(crate) fn tell_mounts() {
    if let Some(watcher) = watcher() {
        let changes = core::mem::take(&mut *CHANGES.lock());
        if changes.is_empty() {
            (watcher.mounts)(&[]);
        }
        for changes in &changes {
            (watcher.mounts)(changes);
        }
    }
}

/// `fsnotify_sb_delete`.
pub(crate) fn tell_gone(inodes: usize) {
    if let Some(watcher) = watcher() {
        (watcher.gone)(inodes);
    }
}

/// `fsnotify_sb_error`.
pub fn tell_error(error: &FilesystemError) {
    if let Some(watcher) = watcher() {
        (watcher.error)(error);
    }
}
