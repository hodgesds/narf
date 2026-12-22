// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Mount-root identity reference: Linux b90c984d615e8ce2af96f5b1411a962d83fed2ad,
//! include/linux/fs.h::file::f_path and fs/stat.c::vfs_statx_fd. The opened
//! mount-root fact is retained with NARF's existing shared name metadata.
//!
//! What an open file names — the `file->f_path` half of
//! [`OpenFileDescription`].
//!
//! On Linux a `struct file` holds `f_path` (mount + dentry) and `d_path`
//! renders it on demand: every descriptor of the file reads the same name in
//! `/proc/<pid>/fd`, the name follows `rename(2)` because the dentry is moved
//! (`d_move`), and an unlinked dentry reads `<path> (deleted)`.
//!
//! NARF's dcache unhashes a dentry on rename or unlink instead of moving it,
//! so a retained [`narf_filesystem::Dentry`] would go on naming the old
//! place. The equivalent kept here is the name itself, stored in the open
//! file description — shared by `dup`, `fork`, `SCM_RIGHTS` and the threads
//! of a process exactly as the description is — plus the reverse map a move
//! needs: every named open file, by path. The three calls that change the
//! namespace report to it ([`renamed`], [`exchanged`], [`unlinked`],
//! [`directory_removed`]), which is what `d_move` and `d_delete` do to the
//! dentries Linux's files hold.
//!
//! Paths are host-absolute (the initial root's view), symlink-free and
//! without a trailing slash; a reader's `chroot` is applied when the link is
//! rendered.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::ops::Bound;

use narf_filesystem::{DirOps, HeldInode, InodeHold, InodeKey};
use narf_lib::sync::IrqSafeSpinLock;

use super::OpenFileDescription;

/// The directory that a file without a name is, or was, in (`d_parent`).
#[derive(Clone, Debug)]
pub(crate) struct Parent {
    pub(crate) key: InodeKey,
    /// Keeps the directory, or another one could get its key.
    _hold: Option<Arc<InodeHold>>,
}

impl Parent {
    /// `dir`, which `file` is on the same superblock as.
    fn of(dir: &Arc<dyn DirOps>, file: &OpenFileDescription) -> Self {
        let hold = file
            .mount_reference()
            .map(|active| Arc::new(active.hold_inode(HeldInode::Dir(Arc::clone(dir)))));
        Self {
            key: dir.inode_key(),
            _hold: hold,
        }
    }
}

/// The name of an open file.
#[derive(Clone, Debug)]
pub(crate) struct FileName {
    /// Where the file is (or, once `deleted`, last was).
    pub(crate) path: Arc<str>,
    /// The mount the file was opened through (`mnt_id` in `fdinfo`).
    pub(crate) mount_id: Option<u64>,
    /// Whether the opened dentry was this mount's root. Retained with the
    /// open description across overmounts, detach, dup and SCM_RIGHTS.
    pub(crate) mount_root: bool,
    /// Whether it names a directory (the close event says so).
    pub(crate) is_dir: bool,
    /// `d_unlinked`: the name was removed, or replaced by a rename, while
    /// the file stayed open. The link reads `<path> (deleted)` and the path
    /// no longer leads to the file. It keeps naming a place in the same
    /// directory (`d_parent`), also when that is moved.
    pub(crate) deleted: bool,
    /// The directory that a `deleted` file was in is removed itself, so `path`
    /// is in no directory any more, or in one that was made there since.
    pub(crate) orphan: bool,
    /// The directory that a `deleted` file was in, if that is known. A move of
    /// it shows in `path` a moment later.
    pub(crate) parent: Option<Parent>,
}

/// What the files that lost their name are listed under, so that they are not
/// taken for a file that is at `path` now. No path starts like this.
fn deleted_key(path: &str) -> Arc<str> {
    Arc::from(alloc::format!("\0{path}"))
}

type Files = Vec<Weak<OpenFileDescription>>;
type Names = BTreeMap<Arc<str>, Files>;

const SHARDS: usize = 64;

/// One cache-line-isolated slice of the path → open files map. An exact
/// path lives in the shard its hash selects, so `open`, `close` and
/// `unlink` take one lock; a subtree query visits every shard.
#[repr(align(64))]
struct Shard {
    names: IrqSafeSpinLock<Names>,
}

impl Shard {
    const fn new() -> Self {
        Self {
            names: IrqSafeSpinLock::new(BTreeMap::new()),
        }
    }
}

static INDEX: [Shard; SHARDS] = [const { Shard::new() }; SHARDS];

fn shard_of(path: &str) -> &'static Shard {
    // FNV-1a.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in path.bytes() {
        hash = (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3);
    }
    &INDEX[(hash as usize) & (SHARDS - 1)]
}

fn insert(path: Arc<str>, file: Weak<OpenFileDescription>) {
    let shard = shard_of(&path);
    shard.names.lock().entry(path).or_default().push(file);
}

/// Drop `file` from the files listed at `path`.
fn remove(path: &str, file: *const OpenFileDescription) {
    let mut names = shard_of(path).names.lock();
    let emptied = names.get_mut(path).is_some_and(|files| {
        files.retain(|other| !core::ptr::eq(other.as_ptr(), file));
        files.is_empty()
    });
    if emptied {
        names.remove(path);
    }
}

/// Drop `file`, which has the name `name`, from the index.
fn unlist(name: &FileName, file: *const OpenFileDescription) {
    if !name.deleted {
        remove(&name.path, file);
    } else if !name.orphan {
        remove(&deleted_key(&name.path), file);
    }
}

impl OpenFileDescription {
    /// What this file names, if it was opened by path.
    pub(crate) fn name(&self) -> Option<FileName> {
        self.name.lock().clone()
    }
}

/// `do_dentry_open`: `file` was opened on `path`. A file is opened on one
/// path; naming it again replaces the name.
pub(crate) fn bind(
    file: &Arc<OpenFileDescription>,
    path: String,
    mount_id: Option<u64>,
    mount_root: bool,
    is_dir: bool,
) {
    let path: Arc<str> = Arc::from(path);
    let previous = file.name.lock().replace(FileName {
        path: Arc::clone(&path),
        mount_id,
        mount_root,
        is_dir,
        deleted: false,
        orphan: false,
        parent: None,
    });
    if let Some(previous) = previous {
        unlist(&previous, Arc::as_ptr(file));
    }
    insert(path, Arc::downgrade(file));
}

/// `d_tmpfile`: `file` is an inode created without a name inside the
/// directory `dir` (`O_TMPFILE`). Linux names its dentry `#<ino>` and never
/// hashes it, so the link reads `<dir>/#<ino> (deleted)`.
pub(crate) fn bind_unlinked(
    file: &Arc<OpenFileDescription>,
    path: String,
    mount_id: Option<u64>,
    parent: &Arc<dyn DirOps>,
) {
    let key = deleted_key(&path);
    let parent = Parent::of(parent, file);
    *file.name.lock() = Some(FileName {
        path: Arc::from(path),
        mount_id,
        mount_root: false,
        is_dir: false,
        deleted: true,
        orphan: false,
        parent: Some(parent),
    });
    insert(key, Arc::downgrade(file));
}

/// `file` was opened again through a descriptor of `source`, which has lost its
/// name: it is, or was, in the same place.
pub(crate) fn bind_again(file: &Arc<OpenFileDescription>, source: &OpenFileDescription) {
    file.hold_mount(source.mount_reference());
    let Some(name) = source.name().filter(|name| name.deleted) else {
        return;
    };
    let key = (!name.orphan).then(|| deleted_key(&name.path));
    *file.name.lock() = Some(name);
    if let Some(key) = key {
        insert(key, Arc::downgrade(file));
    }
}

/// `__fput`: the last reference to `file` is gone. Returns the name it had.
pub(super) fn unbind(file: &OpenFileDescription) -> Option<FileName> {
    let name = file.name.lock().take()?;
    unlist(&name, file);
    Some(name)
}

/// Unlist and return the live open files named exactly `path`.
fn take_exact(path: &str, out: &mut Vec<(Arc<str>, Arc<OpenFileDescription>)>) {
    let taken = shard_of(path).names.lock().remove_entry(path);
    if let Some((key, files)) = taken {
        out.extend(
            files
                .iter()
                .filter_map(Weak::upgrade)
                .map(|file| (Arc::clone(&key), file)),
        );
    }
}

/// Unlist and return the live open files named `path` or anything below it,
/// each with the path it had.
///
/// The files come back as strong references on purpose: the caller drops
/// them only after every index lock is released, because dropping the last
/// reference to a description runs [`unbind`].
fn take_tree(path: &str) -> Vec<(Arc<str>, Arc<OpenFileDescription>)> {
    let mut out = Vec::new();
    take_exact(path, &mut out);
    take_below(path, &mut out);
    out
}

/// [`take_tree`] without the files named `path` itself.
fn take_below(path: &str, out: &mut Vec<(Arc<str>, Arc<OpenFileDescription>)>) {
    let below = alloc::format!("{}/", path.trim_end_matches('/'));
    for shard in INDEX.iter() {
        let mut names = shard.names.lock();
        let keys: Vec<Arc<str>> = names
            .range::<str, _>((Bound::Included(below.as_str()), Bound::Unbounded))
            .take_while(|(key, _)| key.starts_with(below.as_str()))
            .map(|(key, _)| Arc::clone(key))
            .collect();
        for key in keys {
            if let Some(files) = names.remove(&*key) {
                out.extend(
                    files
                        .iter()
                        .filter_map(Weak::upgrade)
                        .map(|file| (Arc::clone(&key), file)),
                );
            }
        }
    }
}

/// Unlist and return the live open files that lost their name somewhere below
/// the directory `path`.
fn take_deleted(path: &str) -> Vec<(Arc<str>, Arc<OpenFileDescription>)> {
    let mut out = Vec::new();
    take_below(&deleted_key(path), &mut out);
    out
}

/// Re-list `files`, which were named `from` or below it, at the same place
/// under `to`.
fn move_tree(files: &[(Arc<str>, Arc<OpenFileDescription>)], from: &str, to: &str) {
    for (path, file) in files {
        let Some(below) = path.strip_prefix(from) else {
            continue;
        };
        let moved: Arc<str> = Arc::from(alloc::format!("{to}{below}"));
        let renamed = match file.name.lock().as_mut() {
            Some(name) if !name.deleted => {
                name.path = Arc::clone(&moved);
                true
            }
            _ => false,
        };
        if renamed {
            insert(moved, Arc::downgrade(file));
        }
    }
}

/// Re-list `files`, which were deleted somewhere below `from`, at the same place
/// under `to`.
fn move_deleted(files: &[(Arc<str>, Arc<OpenFileDescription>)], from: &str, to: &str) {
    let from = deleted_key(from);
    for (key, file) in files {
        let Some(below) = key.strip_prefix(&*from) else {
            continue;
        };
        let moved: Arc<str> = Arc::from(alloc::format!("{to}{below}"));
        if let Some(name) = file.name.lock().as_mut() {
            name.path = Arc::clone(&moved);
        }
        insert(deleted_key(&moved), Arc::downgrade(file));
    }
}

fn mark_deleted(files: &[(Arc<str>, Arc<OpenFileDescription>)], parent: Option<&Arc<dyn DirOps>>) {
    for (_, file) in files {
        let parent = parent.map(|dir| Parent::of(dir, file));
        let key = match file.name.lock().as_mut() {
            Some(name) if !name.deleted => {
                name.deleted = true;
                name.parent = parent;
                deleted_key(&name.path)
            }
            _ => continue,
        };
        insert(key, Arc::downgrade(file));
    }
}

/// `d_move` after a successful `rename(old, new)`: whatever was open at
/// `new` has lost its name (`d_delete` of the replaced target), and every
/// open file at `old` — or below it, when a directory moved — now names the
/// same place under `new`.
///
/// `tree` says `old` may be a directory; a plain file has nothing below it
/// and skips the subtree scan.
/// `new_parent` is the directory that `new` is in.
pub(crate) fn renamed(old: &str, new: &str, tree: bool, new_parent: &Arc<dyn DirOps>) {
    if old == new {
        return;
    }
    let mut replaced = Vec::new();
    take_exact(new, &mut replaced);
    mark_deleted(&replaced, Some(new_parent));
    let moved = if tree {
        // An empty directory may have been replaced.
        directory_removed(new);
        move_deleted(&take_deleted(old), old, new);
        take_tree(old)
    } else {
        let mut moved = Vec::new();
        take_exact(old, &mut moved);
        moved
    };
    move_tree(&moved, old, new);
}

/// `d_exchange` after `renameat2(RENAME_EXCHANGE)`: the two names swap,
/// along with everything open below either.
pub(crate) fn exchanged(a: &str, b: &str) {
    if a == b {
        return;
    }
    let from_a = take_tree(a);
    let from_b = take_tree(b);
    move_tree(&from_a, a, b);
    move_tree(&from_b, b, a);
    let from_a = take_deleted(a);
    let from_b = take_deleted(b);
    move_deleted(&from_a, a, b);
    move_deleted(&from_b, b, a);
}

/// `d_delete` after a successful `unlink` or `rmdir` of `path`: the files
/// open there stay open and read `<path> (deleted)`. `parent` is the directory
/// it was in.
pub(crate) fn unlinked(path: &str, parent: Option<&Arc<dyn DirOps>>) {
    let mut gone = Vec::new();
    take_exact(path, &mut gone);
    mark_deleted(&gone, parent);
}

/// After a successful `rmdir` of `path`, or a rename that replaced it: the files
/// that were in it have no place any more.
pub(crate) fn directory_removed(path: &str) {
    for (_, file) in take_deleted(path) {
        let mut name = file.name.lock();
        if let Some(name) = name.as_mut() {
            name.orphan = true;
        }
    }
}

/// Whether an open file that names no mount is named `prefix` or something
/// below it — the rest of what [`any_on_mounts`] answers for `umount(2)`.
/// `prefix` has no trailing slash; `/` covers everything.
pub(crate) fn any_unpinned_under(prefix: &str) -> bool {
    let below = alloc::format!("{}/", prefix.trim_end_matches('/'));
    INDEX.iter().any(|shard| {
        // Dropped outside the shard lock: see `any_on_mounts`.
        let files: Vec<Arc<OpenFileDescription>> = shard
            .names
            .lock()
            .iter()
            .filter(|(name, _)| ***name == *prefix || name.starts_with(below.as_str()))
            .flat_map(|(_, files)| files.iter().filter_map(Weak::upgrade))
            .collect();
        files
            .iter()
            .any(|file| file.name().is_some_and(|name| name.mount_id.is_none()))
    })
}

/// Whether a live open file was opened through one of the mounts `ids`.
pub(crate) fn any_on_mounts(ids: &BTreeSet<u64>) -> bool {
    INDEX.iter().any(|shard| {
        // A description may be closed by the time it is looked at, and this
        // reference its last; its drop takes the shard lock.
        let files: Vec<Arc<OpenFileDescription>> = shard
            .names
            .lock()
            .values()
            .flatten()
            .filter_map(Weak::upgrade)
            .collect();
        files.iter().any(|file| {
            file.name()
                .and_then(|name| name.mount_id)
                .is_some_and(|id| ids.contains(&id))
        })
    })
}
