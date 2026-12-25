// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: include/linux/fsnotify.h, fs/notify/fsnotify.c,
// fs/dcache.c (d_delete, dentry_unlink_inode), fs/namei.c.

//! What the filesystem calls say that they did, in the order in which Linux's say
//! it.
//!
//! Each function returns at once unless somebody in the system wants such an event
//! ([`mark::interested`]).

use alloc::sync::{Arc, Weak};

use narf_filesystem::{
    AccessRequest, FileOps, FileType, HeldInode, InodeHold, MountView, SuperActive,
};

use super::mark::{self, Lifetime};
use super::object::{self, Inode, Object};
use super::{bits, tell, tell_with_parent, Event};
use crate::fd::names::{self, FileName};
use crate::fd::{OpenFileDescription, ResolvedFd};
use crate::handlers::{self, current_task_id};

/// What a caller named to have it watched: a `struct path`.
pub(crate) struct Target {
    pub(crate) inode: Inode,
    pub(crate) is_dir: bool,
    /// `st_dev` and `st_ino`.
    pub(crate) dev: u64,
    pub(crate) ino: u64,
    pub(crate) file: Arc<dyn FileOps>,
    /// `None` for what is on no mount.
    pub(crate) superblock: Option<Arc<SuperActive>>,
    /// The mount and its id.
    pub(crate) mount: Option<(u64, MountView)>,
}

impl Target {
    /// What the descriptor `file` refers to.
    pub(crate) fn of(file: &ResolvedFd) -> Self {
        let superblock = file.description.mount_reference();
        let mount = file.description.name().and_then(|name| mount_of(&name));
        Self::new(Arc::clone(&file.ops), superblock, mount)
    }

    pub(crate) fn new(
        file: Arc<dyn FileOps>,
        superblock: Option<Arc<SuperActive>>,
        mount: Option<(u64, MountView)>,
    ) -> Self {
        let kind = file.stat().mode.file_type;
        Self {
            inode: Inode::of_kind(&*file, kind, superblock.as_deref()),
            is_dir: kind == FileType::Dir,
            dev: file.inode_attrs().dev,
            ino: file.ino(),
            file,
            superblock,
            mount,
        }
    }

    /// `ihold`: keep the inode for as long as the mark lives.
    pub(crate) fn hold(&self) -> Option<InodeHold> {
        let superblock = self.superblock.as_ref()?;
        Some(superblock.hold_inode(HeldInode::of_file(Arc::clone(&self.file))))
    }

    pub(crate) fn lifetime(&self) -> Lifetime {
        match self.superblock {
            Some(_) => Lifetime::Told,
            None => Lifetime::File(Arc::downgrade(&self.file)),
        }
    }

    /// [`Self::lifetime`] of a mark that does not [`Self::hold`] the inode
    /// (`FAN_MARK_EVICTABLE`). One without a number goes with the object that is
    /// kept for it.
    pub(crate) fn evictable_lifetime(&self) -> Lifetime {
        if self.inode.is_numbered() {
            return self.lifetime();
        }
        match HeldInode::of_file(Arc::clone(&self.file)) {
            HeldInode::Dir(dir) => Lifetime::Directory(Arc::downgrade(&dir)),
            HeldInode::File(file) => Lifetime::File(Arc::downgrade(&file)),
        }
    }
}

/// `user_path_at` and `path_permission(MAY_READ)` for what is to be watched.
/// Errors are positive errnos.
pub(crate) fn find(
    task: u64,
    dirfd: i64,
    path: &str,
    follow: bool,
    directory: bool,
) -> Result<Target, i64> {
    let found = handlers::user_path_lookup(task, dirfd, path, follow, directory)?;
    handlers::looked_up_permission(task, &found, follow, MAY_READ)?;
    if let Some((file, opened)) = handlers::open_file_at(&found.path) {
        // The end of a magic link, which no name leads to.
        let mount = opened.name().and_then(|name| mount_of(&name));
        return Ok(Target::new(file, opened.mount_reference(), mount));
    }
    let (file, superblock) =
        handlers::looked_up_object(task, &found, follow).ok_or(crate::errno::ENOENT)?;
    let id = handlers::current_mount_id_at(&found.path);
    let mount = id.zip(names::OpenedOn::of(task, id).into_view());
    Ok(Target::new(file, Some(superblock), mount))
}

/// The mount that the file with this name was opened on.
fn mount_of(name: &FileName) -> Option<(u64, MountView)> {
    name.mount_id.zip(name.mount().cloned())
}

/// `MAY_READ`, which a watch needs on its object.
pub(crate) const MAY_READ: AccessRequest = AccessRequest {
    read: true,
    write: false,
    exec: false,
};

// ── An open file ────────────────────────────────────────────────────

/// `fsnotify_file`: something was done by the open file `description`, whose
/// object is `ops`. One relaxed load if nobody wants to know.
#[inline]
pub(crate) fn on_file(description: &OpenFileDescription, ops: &dyn FileOps, mask: u32) {
    if mark::interested(mask) {
        file_event(description, ops, mask, true);
    }
}

/// `fsnotify_open`: `task` has just opened `fd`, which has its name by now.
#[inline]
pub(crate) fn opened(task: u64, fd: u32) {
    by_fd(task, fd, bits::OPEN);
}

/// [`on_file`] for `task`'s descriptor `fd`.
#[inline]
pub(crate) fn by_fd(task: u64, fd: u32, mask: u32) {
    if mark::interested(mask) {
        if let Some(file) = crate::fd::lookup(task, fd) {
            file_event(&file.description, &*file.ops, mask, true);
        }
    }
}

/// `fsnotify_access`.
#[inline]
pub(crate) fn accessed(description: &OpenFileDescription, ops: &dyn FileOps) {
    on_file(description, ops, bits::ACCESS);
}

/// `fsnotify_modify`.
#[inline]
pub(crate) fn modified(description: &OpenFileDescription, ops: &dyn FileOps) {
    on_file(description, ops, bits::MODIFY);
}

/// `fsnotify_change` of the file behind a descriptor: what changed is told of
/// the dentry, whatever the descriptor itself is not to be told of.
#[inline]
pub(crate) fn changed_file(description: &OpenFileDescription, ops: &dyn FileOps, mask: u32) {
    if mark::interested(mask) {
        file_event(description, ops, mask, false);
    }
}

/// [`changed_file`] for the file that is `task`'s descriptor `fd`.
#[inline]
pub(crate) fn changed_fd(task: u64, fd: u32, mask: u32) {
    if mark::interested(mask) {
        if let Some(file) = crate::fd::lookup(task, fd) {
            file_event(&file.description, &*file.ops, mask, false);
        }
    }
}

/// [`changed_file`] for a file that has a name.
#[inline]
pub(crate) fn changed_name(description: &OpenFileDescription, mask: u32) {
    if mark::interested(mask) && description.is_watched_for(mask) {
        if let Some(name) = description.name() {
            let _ = named_event(&name, mask, false, None);
        }
    }
}

/// `by_file` is `FSNOTIFY_EVENT_PATH`, and `FSNOTIFY_EVENT_DENTRY` otherwise.
#[inline(never)]
fn file_event(description: &OpenFileDescription, ops: &dyn FileOps, mask: u32, by_file: bool) {
    if by_file && description.is_unnotified() {
        return;
    }
    if !description.has_name() {
        if by_file {
            unnamed_event(ops, mask);
        } else {
            on_inode(Inode::of(ops, None), mask);
        }
        return;
    }
    if !description.is_watched_for(mask) {
        return;
    }
    if let Some(name) = description.name() {
        let _ = named_event(&name, mask, by_file, None);
    }
}

/// Something was done by an open file that has no name. `alloc_file_pseudo` makes
/// such files that tell nothing, but for pipes and sockets.
#[inline(never)]
fn unnamed_event(file: &dyn FileOps, mask: u32) {
    if !mark::watches_unmounted() {
        return;
    }
    if matches!(
        file.stat().mode.file_type,
        FileType::Fifo | FileType::Socket
    ) {
        on_inode(Inode::of(file, None), mask);
    }
}

/// [`file_event`] for the file with the name `name`, and what a group answered to
/// a permission event.
pub(super) fn named_event(
    name: &FileName,
    mask: u32,
    by_file: bool,
    range: Option<(u64, u64)>,
) -> Result<(), i64> {
    let is_dir = if name.is_dir { bits::ISDIR } else { 0 };
    let superblock = name.object.superblock;
    let event = Event {
        mask: mask | is_dir,
        inode: Some(name.object),
        directory: name.directory.map(|key| Inode { superblock, key }),
        name: Some(name.own_name()),
        file: by_file.then_some(name),
        superblock: on_superblock(superblock),
        range,
        ..Event::default()
    };
    tell_with_parent(event, name.special)
}

/// Pipes and sockets are on filesystems that nobody can watch.
fn on_superblock(superblock: usize) -> Option<usize> {
    Some(superblock).filter(|&superblock| superblock != 0)
}

/// `fsnotify_close` and what follows it, for a file that had the name `name` and
/// whose last descriptor is closed. Does not sleep.
pub(crate) fn closed(name: &FileName, writable: bool, unnotified: bool) {
    let mask = close_event(writable);
    if mark::interested(mask) && !unnotified && name.is_watched_for(mask) {
        let _ = named_event(name, mask, true, None);
    }
    if name.deleted && mark::interested(u32::MAX) && has_no_name(name) {
        inode_unused(name.object, name.is_dir);
    }
}

/// [`closed`] for a file without a name: a pipe or a socket.
#[inline]
pub(crate) fn closed_unnamed(file: &Weak<dyn FileOps>, writable: bool) {
    let mask = close_event(writable);
    if mark::interested(mask) {
        if let Some(file) = file.upgrade() {
            unnamed_event(&*file, mask);
        }
    }
}

fn close_event(writable: bool) -> u32 {
    if writable {
        bits::CLOSE_WRITE
    } else {
        bits::CLOSE_NOWRITE
    }
}

/// Whether the inode of a file whose name was removed has no other one.
fn has_no_name(name: &FileName) -> bool {
    match &name.held {
        // A directory has one name.
        Some(HeldInode::Dir(_)) => true,
        Some(HeldInode::File(file)) => {
            let attrs = file.inode_attrs();
            if attrs.tracked {
                attrs.nlink == 0
            } else {
                mark::is_orphan(&Object::Inode(name.object))
            }
        }
        None => mark::is_orphan(&Object::Inode(name.object)),
    }
}

// ── An inode alone ──────────────────────────────────────────────────

/// `fsnotify_inode`: `mask` has [`bits::ISDIR`] for a directory.
fn on_inode(inode: Inode, mask: u32) {
    if !mark::interested(mask) {
        return;
    }
    let _ = tell(&Event {
        mask,
        inode: Some(inode),
        to_inode: true,
        superblock: on_superblock(inode.superblock),
        ..Event::default()
    });
}

/// `dentry_unlink_inode` of an inode without a name: once nobody has it open any
/// more it is gone, and its marks with it (`fsnotify_inoderemove`).
fn inode_unused(inode: Inode, is_dir: bool) {
    let object = Object::Inode(inode);
    let on_filesystem = on_superblock(inode.superblock).map_or(0, |superblock| {
        mark::mask_of(&Object::Superblock(superblock))
    });
    if on_filesystem & bits::DELETE_SELF == 0 && !mark::is_marked(&object) {
        // Nobody asked, so there is nobody to look for.
        return;
    }
    if names::is_open(&inode) {
        // Its last close comes here again.
        mark::set_orphan(&object);
        return;
    }
    let is_dir = if is_dir { bits::ISDIR } else { 0 };
    on_inode(inode, bits::DELETE_SELF | is_dir);
    mark::take_marks(&object);
}

/// `iput` after `target` was marked: if its last name went before the mark was there,
/// nobody else ends the mark.
pub(crate) fn just_marked(target: &Target) {
    if target.is_dir || target.superblock.is_none() {
        return;
    }
    let attrs = target.file.inode_attrs();
    if attrs.tracked && attrs.nlink == 0 {
        inode_unused(target.inode, false);
    }
}

/// `fsnotify_sb_delete`: the last mount of the filesystem with the inodes
/// `superblock` is gone.
fn superblock_gone(superblock: usize) {
    if !mark::interested(u32::MAX) {
        return;
    }
    let is_on = |object: &Object| match object {
        Object::Inode(inode) => inode.superblock == superblock,
        Object::Superblock(other) => *other == superblock,
        Object::Mount(_) | Object::Namespace(_) => false,
    };
    for object in mark::marked(is_on) {
        if let Object::Inode(inode) = object {
            let marks = mark::marks_of(&object, bits::UNMOUNT);
            let is_dir = marks.is_some_and(|marks| marks.iter().any(|mark| mark.is_dir));
            on_inode(inode, bits::UNMOUNT | if is_dir { bits::ISDIR } else { 0 });
        }
        mark::take_marks(&object);
    }
    mark::reap();
}

// ── A name ──────────────────────────────────────────────────────────

/// The inode at `path`, itself and not what it links to, for the calling task.
/// May sleep.
pub(crate) fn inode_at(path: &str) -> Option<Inode> {
    let (_, _, active) = handlers::mount_reference_at(current_task_id(), path)?;
    Some(object_at(path, active.inode_identity())?.0)
}

/// [`inode_at`] on the filesystem with the inodes `superblock`, and its type.
fn object_at(path: &str, superblock: usize) -> Option<(Inode, FileType)> {
    let (key, kind) = match handlers::resolve_dir_absolute(path) {
        Some(dir) => (object::directory_key(&*dir), FileType::Dir),
        None => {
            let file = handlers::resolve_file_absolute_ext(path, false)?;
            (object::file_key(&*file), file.stat().mode.file_type)
        }
    };
    Some((Inode { superblock, key }, kind))
}

// ── What the kernel does ────────────────────────────────────────────

/// `mnt_notify`: these mounts came to a mount namespace, or left it.
fn mounts_changed(changes: &[narf_filesystem::watch::MountChange]) {
    if !mark::interested(u32::MAX) {
        return;
    }
    for change in changes {
        let mut mask = 0;
        if change.attached {
            mask |= bits::MNT_ATTACH;
        }
        if change.detached {
            mask |= bits::MNT_DETACH;
        }
        if mark::interested(mask) {
            let _ = tell(&Event {
                mask,
                mount: Some((change.ns, change.mount)),
                ..Event::default()
            });
        }
    }
    mark::reap();
}

/// `fsnotify_sb_error`. Does not sleep.
fn found_error(error: &narf_filesystem::watch::FilesystemError) {
    if !mark::interested(bits::ERROR) {
        return;
    }
    let superblock = error.inodes;
    let _ = tell(&Event {
        mask: bits::ERROR,
        inode: error.inode.map(|key| Inode { superblock, key }),
        to_inode: true,
        superblock: Some(superblock),
        error: error.errno,
        ..Event::default()
    });
}

/// Be told of what happens to mounts and filesystems as a whole.
pub(super) fn listen() {
    narf_filesystem::watch::watch(narf_filesystem::watch::Watcher {
        mounts: mounts_changed,
        wants_changes: || mark::interested(bits::MNT_ATTACH | bits::MNT_DETACH),
        gone: superblock_gone,
        error: found_error,
    });
}
