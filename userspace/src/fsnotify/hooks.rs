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

use narf_lib::tcb_arena::TcbWeak;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use core::sync::atomic::{AtomicU32, Ordering};

use narf_filesystem::{
    AccessRequest, DirOps, FileOps, FileType, FsInstance, HeldInode, InodeHold, InodeKey,
    MountView, SuperActive,
};

use super::mark::{self, Lifetime};
use super::object::{self, Inode, Object};
use super::{bits, tell, tell_with_parent, Event};
use crate::fd::names::{self, FileName};
use crate::fd::{Description, OpenFileDescription, ResolvedFd};
use crate::handlers::{self, current_task_id, poll_blocking};
use narf_lib::tcb_arena::TcbArc;

/// What a caller named to have it watched: a `struct path`.
pub(crate) struct Target {
    pub(crate) inode: Inode,
    pub(crate) is_dir: bool,
    /// `st_dev` and `st_ino`.
    pub(crate) dev: u64,
    pub(crate) ino: u64,
    pub(crate) file: TcbArc<dyn FileOps>,
    /// `None` for what is on no mount.
    pub(crate) superblock: Option<TcbArc<SuperActive>>,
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
        file: TcbArc<dyn FileOps>,
        superblock: Option<TcbArc<SuperActive>>,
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

/// `fsnotify_open_perm`, before `task` opens the file `ops`, which it found at the
/// host path `path`; `runs` says that it is to run it. As [`may_transfer`].
#[inline]
pub(crate) fn may_open(
    task: u64,
    ops: &TcbArc<dyn FileOps>,
    path: &str,
    runs: bool,
) -> Result<(), i64> {
    if !mark::interested(bits::OPEN_PERM | bits::OPEN_EXEC_PERM) {
        return Ok(());
    }
    ask_open(task, ops, path, runs)
}

#[inline(never)]
fn ask_open(task: u64, ops: &TcbArc<dyn FileOps>, path: &str, runs: bool) -> Result<(), i64> {
    may_open_again(&place_at(task, ops, path), runs)
}

/// The `struct path` of the file `ops`, which `task` found at the host path `path`.
fn place_at(task: u64, ops: &TcbArc<dyn FileOps>, path: &str) -> Description {
    let id = handlers::current_mount_id_at(path);
    let (is_root, active) = match crate::mqueue::mount_reference(task, path, id) {
        Some((is_root, active)) => (is_root, Some(active)),
        None => (false, None),
    };
    let place = crate::fd::open_without_descriptor(ops, None, crate::fd::O_PATH);
    place.hold_mount(active);
    let on = names::OpenedOn::of(task, id);
    names::bind(&place, ops, String::from(path), on, is_root);
    place
}

/// [`may_open`] of the unnamed file `ops`, just made in `dir` at the host path
/// `path`.
#[inline]
pub(crate) fn may_open_tmpfile(
    task: u64,
    ops: &TcbArc<dyn FileOps>,
    path: &str,
    dir: &TcbArc<dyn DirOps>,
) -> Result<(), i64> {
    if !mark::interested(bits::OPEN_PERM) {
        return Ok(());
    }
    let id = handlers::current_mount_id_at(path);
    let place = crate::fd::open_without_descriptor(ops, None, crate::fd::O_PATH);
    let mount = crate::mqueue::mount_reference(task, path, id);
    place.hold_mount(mount.map(|(_, active)| active));
    let on = names::OpenedOn::of(task, id);
    let path = alloc::format!("{}/#{}", path.trim_end_matches('/'), ops.ino());
    names::bind_unlinked(&place, ops, path, on, dir);
    may_open_again(&place, false)
}

/// [`may_open`] of the file that is open as `place` already.
#[inline]
pub(crate) fn may_open_again(place: &OpenFileDescription, runs: bool) -> Result<(), i64> {
    const ASKED: u32 = bits::OPEN_PERM | bits::OPEN_EXEC_PERM;
    if !mark::interested(ASKED) || !place.is_watched_for(ASKED) {
        return Ok(());
    }
    let Some(name) = place.name().filter(|name| !name.special) else {
        return Ok(());
    };
    if runs {
        named_event(&name, bits::OPEN_EXEC_PERM, true, None)?;
    }
    named_event(&name, bits::OPEN_PERM, true, None)
}

/// `fsnotify_file_area_perm`, before `count` bytes from `at` on are read or written
/// through `description`, or a directory is listed: whoever asked for it is asked,
/// and the call waits for the answer. A positive errno refuses it. One relaxed load
/// if nobody asked.
#[inline]
pub(crate) fn may_transfer(
    description: &OpenFileDescription,
    reads: bool,
    at: Option<u64>,
    count: usize,
) -> Result<(), i64> {
    if !mark::interested(ASKED_OF_TRANSFERS) {
        return Ok(());
    }
    ask_transfer(description, reads, at, count as u64)
}

const ASKED_OF_TRANSFERS: u32 = bits::ACCESS_PERM | bits::PRE_ACCESS;

/// Whether what is done by `description` may have to wait for the answer to one of
/// the events in `mask`.
fn is_asked(description: &OpenFileDescription, mask: u32) -> bool {
    !description.is_unnotified() && description.is_asked_about() && description.is_watched_for(mask)
}

#[inline(never)]
fn ask_transfer(
    description: &OpenFileDescription,
    reads: bool,
    at: Option<u64>,
    count: u64,
) -> Result<(), i64> {
    if !is_asked(description, ASKED_OF_TRANSFERS) {
        return Ok(());
    }
    // Nobody is asked about devices, pipes and sockets.
    let Some(name) = description.name().filter(|name| !name.special) else {
        return Ok(());
    };
    before_content(&name, at, count)?;
    if reads {
        named_event(&name, bits::ACCESS_PERM, true, None)?;
    }
    Ok(())
}

/// `fsnotify_pre_content`: the whole pages that hold the range, if there is one.
fn before_content(name: &FileName, at: Option<u64>, count: u64) -> Result<(), i64> {
    const PAGE: u64 = 4096;
    let range = at.map(|at| {
        let start = at & !(PAGE - 1);
        let end = at.saturating_add(count).checked_next_multiple_of(PAGE);
        (start, end.unwrap_or(u64::MAX) - start)
    });
    named_event(name, bits::PRE_ACCESS, true, range)
}

/// `fsnotify_mmap_perm`: before a file is mapped, as [`may_transfer`].
#[inline]
pub(crate) fn may_map(description: &OpenFileDescription, offset: u64, len: u64) -> Result<(), i64> {
    if !mark::interested(bits::PRE_ACCESS) {
        return Ok(());
    }
    ask_content(description, offset, len)
}

/// `fsnotify_truncate_perm`, before the file behind `description` gets the size
/// `len`, as [`may_transfer`].
#[inline]
pub(crate) fn may_resize(description: &OpenFileDescription, len: u64) -> Result<(), i64> {
    may_map(description, len, 0)
}

/// [`may_resize`] of the file `ops`, which `task` found at the host path `path`.
#[inline]
pub(crate) fn may_resize_at(
    task: u64,
    ops: &TcbArc<dyn FileOps>,
    path: &str,
    len: u64,
) -> Result<(), i64> {
    if !mark::interested(bits::PRE_ACCESS) {
        return Ok(());
    }
    // A place alone is no file that something is done by.
    match place_at(task, ops, path)
        .name()
        .filter(|name| !name.special)
    {
        Some(name) => before_content(&name, Some(len), 0),
        None => Ok(()),
    }
}

#[inline(never)]
fn ask_content(description: &OpenFileDescription, offset: u64, len: u64) -> Result<(), i64> {
    if !is_asked(description, bits::PRE_ACCESS) {
        return Ok(());
    }
    match description.name().filter(|name| !name.special) {
        Some(name) => before_content(&name, Some(offset), len),
        None => Ok(()),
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
pub(crate) fn closed_unnamed(file: &TcbWeak<dyn FileOps>, writable: bool) {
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

/// What a path leads to, and where that is.
struct Located {
    inode: Inode,
    is_dir: bool,
    special: bool,
    /// `None` for the root of a filesystem.
    entry: Option<Entry>,
}

/// A name in a directory.
#[derive(Clone, Debug)]
pub(crate) struct Entry {
    directory: Inode,
    name: String,
}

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

/// [`inode_at`], and where that is.
#[inline(never)]
fn locate(path: &str) -> Option<Located> {
    let (_, is_root, active) = handlers::mount_reference_at(current_task_id(), path)?;
    let superblock = active.inode_identity();
    let (inode, kind) = object_at(path, superblock)?;
    let entry = if is_root {
        let bound = handlers::current_fs_arc_at(path).and_then(|fs| names::bound_from(&*fs));
        bound.map(|(key, name)| Entry {
            directory: Inode { superblock, key },
            name,
        })
    } else {
        entry_at(path, superblock)
    };
    Some(Located {
        inode,
        is_dir: kind == FileType::Dir,
        special: !matches!(kind, FileType::File | FileType::Dir | FileType::Symlink),
        entry,
    })
}

/// The name at `path`, whatever has it now, on the filesystem with the inodes
/// `superblock`.
fn entry_at(path: &str, superblock: usize) -> Option<Entry> {
    handlers::current_resolve_parent_absolute(path, |_, parent, name| Entry {
        directory: Inode {
            superblock,
            key: object::directory_key(&*parent),
        },
        name: String::from(name),
    })
}

/// `fsnotify_change`, `fsnotify_xattr`: the inode at `path` was changed.
#[inline]
pub(crate) fn changed(path: &str, mask: u32) {
    if mark::interested(mask) {
        path_event(path, mask);
    }
}

#[inline(never)]
fn path_event(path: &str, mask: u32) {
    if let Some((file, opened)) = handlers::open_file_at(path) {
        // The end of a magic link, which no name leads to.
        file_event(&opened, &*file, mask, false);
        return;
    }
    let Some(at) = locate(path) else {
        return;
    };
    let is_dir = if at.is_dir { bits::ISDIR } else { 0 };
    let event = Event {
        mask: mask | is_dir,
        inode: Some(at.inode),
        directory: at.entry.as_ref().map(|entry| entry.directory),
        name: at.entry.as_ref().map(|entry| entry.name.as_str()),
        superblock: Some(at.inode.superblock),
        ..Event::default()
    };
    let _ = tell_with_parent(event, at.special);
}

/// Tell the directory of `entry` that it changed there.
fn on_entry(entry: &Entry, inode: Option<Inode>, mask: u32, cookie: u32) {
    if !mark::interested(mask) {
        return;
    }
    let _ = tell(&Event {
        mask,
        inode,
        directory: Some(entry.directory),
        name: Some(&entry.name),
        superblock: Some(entry.directory.superblock),
        cookie,
        ..Event::default()
    });
}

/// `fsnotify_create`, `fsnotify_mkdir`: `path` is new.
#[inline]
pub(crate) fn created(path: &str, is_dir: bool) {
    if mark::interested(bits::CREATE) {
        new_entry(path, is_dir, false);
    }
}

/// `fsnotify_link`: `path` is a new name of an inode that had others.
#[inline]
pub(crate) fn linked(path: &str) {
    if mark::interested(bits::CREATE | bits::ATTRIB) {
        new_entry(path, false, true);
    }
}

#[inline(never)]
fn new_entry(path: &str, is_dir: bool, linked: bool) {
    let is_dir = if is_dir { bits::ISDIR } else { 0 };
    let Some(at) = locate(path) else {
        // Somebody has renamed or removed it since. That it was made is still to be
        // told: Linux says so before anybody else can get at the directory.
        let mount = handlers::mount_reference_at(current_task_id(), path);
        if let Some(entry) =
            mount.and_then(|(_, _, active)| entry_at(path, active.inode_identity()))
        {
            on_entry(&entry, None, bits::CREATE | is_dir, 0);
        }
        return;
    };
    if linked {
        // `fsnotify_link_count`.
        on_inode(at.inode, bits::ATTRIB);
    }
    if let Some(entry) = &at.entry {
        on_entry(entry, Some(at.inode), bits::CREATE | is_dir, 0);
    }
}

// ── Removal and renames ─────────────────────────────────────────────

/// A name that is about to be removed or replaced, and what it leads to.
pub(crate) struct Victim {
    entry: Entry,
    inode: Option<Inode>,
    is_dir: bool,
    /// The inode has no other name.
    is_last: bool,
}

/// For the name `leaf` of `parent` on `fs`, before it is removed. `None` if nobody
/// watches anything. May sleep.
#[inline]
pub(crate) fn victim(fs: &dyn FsInstance, parent: &dyn DirOps, leaf: &str) -> Option<Victim> {
    if !mark::interested(u32::MAX) {
        return None;
    }
    Some(find_victim(fs.inode_identity(), parent, leaf))
}

#[inline(never)]
fn find_victim(superblock: usize, parent: &dyn DirOps, leaf: &str) -> Victim {
    let entry = Entry {
        directory: Inode {
            superblock,
            key: object::directory_key(parent),
        },
        name: String::from(leaf),
    };
    let file = poll_blocking(parent.lookup_async(leaf)).and_then(Result::ok);
    let kind = file.as_ref().map(|file| file.stat().mode.file_type);
    let (key, is_dir, is_last) = match file.filter(|_| kind != Some(FileType::Dir)) {
        Some(file) => {
            // Also where `stat` does not go by it; 0 if the filesystem does not say.
            let is_last = file.inode_attrs().nlink <= 1;
            (Some(object::file_key(&*file)), false, is_last)
        }
        None => {
            let dir = poll_blocking(parent.lookup_dir_async(leaf)).and_then(Result::ok);
            let key = dir.as_ref().map(|dir| object::directory_key(&**dir));
            (key, true, true)
        }
    };
    Victim {
        entry,
        inode: key.map(|key| Inode { superblock, key }),
        is_dir,
        is_last,
    }
}

impl Victim {
    fn dir_bit(&self) -> u32 {
        if self.is_dir {
            bits::ISDIR
        } else {
            0
        }
    }

    /// `vfs_unlink`, `vfs_rmdir`: the name is removed.
    #[inline(never)]
    pub(crate) fn removed(self) {
        if let Some(inode) = self.inode {
            if !self.is_dir {
                // `fsnotify_link_count`.
                on_inode(inode, bits::ATTRIB);
            }
            self.released();
        }
        // `d_delete_notify`.
        on_entry(&self.entry, self.inode, bits::DELETE | self.dir_bit(), 0);
    }

    /// The inode lost this name.
    fn released(&self) {
        if let Some(inode) = self.inode.filter(|_| self.is_last) {
            inode_unused(inode, self.is_dir);
        }
    }
}

/// A rename that is about to be done, or half of an exchange.
pub(crate) struct Renaming {
    from: Victim,
    to: Entry,
    replaced: Option<Victim>,
}

/// For the name `leaf` of `parent`, which the host path `path` leads to on the same
/// mount, that is to become `new_leaf` of `new_parent`. `replaces` says that
/// something is there, which goes. `None` if nobody watches anything. May sleep.
#[inline]
pub(crate) fn renaming(
    path: &str,
    (parent, leaf): (&dyn DirOps, &str),
    (new_parent, new_leaf): (&dyn DirOps, &str),
    replaces: bool,
) -> Option<Renaming> {
    if !mark::interested(u32::MAX) {
        return None;
    }
    find_renaming(path, (parent, leaf), (new_parent, new_leaf), replaces)
}

#[inline(never)]
fn find_renaming(
    path: &str,
    (parent, leaf): (&dyn DirOps, &str),
    (new_parent, new_leaf): (&dyn DirOps, &str),
    replaces: bool,
) -> Option<Renaming> {
    let (_, _, active) = handlers::mount_reference_at(current_task_id(), path)?;
    let superblock = active.inode_identity();
    let from = find_victim(superblock, parent, leaf);
    let replaced = replaces.then(|| find_victim(superblock, new_parent, new_leaf));
    Some(Renaming {
        from,
        to: Entry {
            directory: Inode {
                superblock,
                key: object::directory_key(new_parent),
            },
            name: String::from(new_leaf),
        },
        replaced,
    })
}

impl Renaming {
    /// `fsnotify_move`, after the rename.
    #[inline(never)]
    pub(crate) fn done(self) {
        static COOKIE: AtomicU32 = AtomicU32::new(0);
        // `fsnotify_get_cookie`: one for both halves, whoever is told of them.
        let cookie = COOKIE.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        let inode = self.from.inode;
        let is_dir = self.from.dir_bit();
        if mark::interested(bits::RENAME) {
            let old = &self.from.entry;
            let _ = tell(&Event {
                mask: bits::RENAME | is_dir,
                inode,
                directory: Some(old.directory),
                name: Some(&old.name),
                renamed: Some((self.to.directory, &self.to.name)),
                superblock: Some(old.directory.superblock),
                ..Event::default()
            });
        }
        on_entry(&self.from.entry, inode, bits::MOVED_FROM | is_dir, cookie);
        on_entry(&self.to, inode, bits::MOVED_TO | is_dir, cookie);
        let replaced = self.replaced.as_ref();
        if let Some((gone, target)) = replaced.and_then(|gone| Some((gone, gone.inode?))) {
            // `fsnotify_link_count`.
            on_inode(target, bits::ATTRIB | gone.dir_bit());
        }
        if let Some(inode) = inode {
            on_inode(inode, bits::MOVE_SELF | is_dir);
        }
        // The last reference to the replaced name goes at the end of the call.
        if let Some(gone) = replaced {
            gone.released();
        }
    }
}

// ── What the kernel does ────────────────────────────────────────────

/// `kernfs_notify`: the kernel changed a file of its own. Does not sleep.
pub fn notify_modify_inode(file: &narf_filesystem::ModifiedFile<'_>) {
    if !mark::interested(bits::MODIFY) {
        return;
    }
    let inode = |ino| Inode {
        superblock: file.inodes,
        key: InodeKey {
            dev: 0,
            space: 0,
            ino,
        },
    };
    let event = Event {
        mask: bits::MODIFY,
        inode: Some(inode(file.ino)),
        directory: Some(inode(file.dir)),
        name: Some(file.name),
        superblock: Some(file.inodes),
        ..Event::default()
    };
    let _ = tell_with_parent(event, false);
}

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
