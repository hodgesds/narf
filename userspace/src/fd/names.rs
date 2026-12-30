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
//!
//! One path can lead to different places in two mount namespaces, so a name
//! goes with the mount that the file was opened on ([`MountView`]), and a
//! call changes the names of those files alone that are in the place it
//! changed.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::cell::OnceCell;
use core::ops::Bound;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_filesystem::{
    DirOps, FileOps, FileType, FsInstance, HeldInode, InodeHold, InodeKey, MountView, SuperActive,
};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_map::TcbChunks;

use super::OpenFileDescription;
use crate::fsnotify::mark;
use crate::fsnotify::object::{self, Inode, Object};
use narf_lib::tcb_arena::TcbArc;

/// The directory that a file without a name is, or was, in (`d_parent`).
#[derive(Clone, Debug)]
pub(crate) struct Parent {
    pub(crate) key: InodeKey,
    /// Keeps the directory, or another one could get its key.
    _hold: Option<TcbArc<InodeHold>>,
}

impl Parent {
    /// `dir`, which `file` is on the same superblock as.
    fn of(dir: &TcbArc<dyn DirOps>, file: &OpenFileDescription) -> Self {
        let hold = file
            .mount_reference()
            .map(|active| TcbArc::new(active.hold_inode(HeldInode::Dir(TcbArc::clone(dir)))));
        Self {
            key: dir.inode_key(),
            _hold: hold,
        }
    }
}

/// The mount that a file is opened on (`f_path.mnt`).
#[derive(Clone, Debug, Default)]
pub(crate) struct OpenedOn {
    pub(crate) mount_id: Option<u64>,
    view: Option<MountView>,
}

impl OpenedOn {
    /// The mount `mount_id` of `task`'s mount namespace.
    pub(crate) fn of(task: u64, mount_id: Option<u64>) -> Self {
        let view = mount_id.and_then(|id| match crate::handlers::mount_namespace_of(task) {
            Some(ns) => ns.store().mount_view(id),
            None => narf_filesystem::registry().mount_view(id),
        });
        Self { mount_id, view }
    }

    pub(crate) fn into_view(self) -> Option<MountView> {
        self.view
    }
}

/// The name of an open file.
#[derive(Clone, Debug)]
pub(crate) struct FileName {
    /// Where the file is (or, once `deleted`, last was).
    pub(crate) path: Arc<str>,
    /// The mount the file was opened through (`mnt_id` in `fdinfo`).
    pub(crate) mount_id: Option<u64>,
    /// What that mount shows, and where. `None` for a file that was opened on
    /// no mount, or whose mount was gone by the time it got its name.
    view: Option<MountView>,
    /// Whether the opened dentry was this mount's root. Retained with the
    /// open description across overmounts, detach, dup and SCM_RIGHTS.
    pub(crate) mount_root: bool,
    /// Whether it names a directory (the close event says so).
    pub(crate) is_dir: bool,
    /// The inode, for a file that was opened by path on a filesystem that can
    /// tell its inodes apart.
    pub(crate) inode: Option<InodeKey>,
    /// `d_unlinked`: the name was removed, or replaced by a rename, while
    /// the file stayed open. The link reads `<path> (deleted)` and the path
    /// no longer leads to the file. It keeps naming a place in the same
    /// directory (`d_parent`), also when that is moved.
    pub(crate) deleted: bool,
    /// The file was opened through a link to an open file, while its name led
    /// the opener to something else: what is mounted over it, or what another
    /// mount namespace has there. It is the name to show, not one to go by.
    pub(crate) covered: bool,
    /// The directory that a `deleted` file was in is removed itself, so `path`
    /// is in no directory any more, or in one that was made there since.
    pub(crate) orphan: bool,
    /// The directory that a `deleted` file was in, if that is known. A move of
    /// it shows in `path` a moment later.
    pub(crate) parent: Option<Parent>,
    /// `file_inode(file)`, whatever names it.
    pub(crate) object: Inode,
    /// The inode, for a regular file or a directory: what an event about the
    /// file lets its reader open.
    pub(crate) held: Option<HeldInode>,
    /// It is a device, a FIFO or a socket (`d_is_special`).
    pub(crate) special: bool,
    /// The directory it is in (`dentry->d_parent->d_inode`), on the same
    /// superblock. Known once somebody watches a directory ([`learn_parents`]);
    /// it stays when the name is removed.
    pub(crate) directory: Option<InodeKey>,
    /// Its name there, where that is not the last component of `path`: the file
    /// is the root of a bind mount.
    pub(crate) bound_name: Option<Arc<str>>,
}

impl FileName {
    /// The mount that [`Self::path`] is on.
    pub(crate) fn mount(&self) -> Option<&MountView> {
        self.view.as_ref()
    }

    /// The superblock that the file is on (`f_path.mnt->mnt_sb`).
    pub(crate) fn superblock(&self) -> Option<TcbArc<SuperActive>> {
        self.view.as_ref()?.superblock()
    }

    /// Whether a mark on the file, its directory, its mount or its filesystem is
    /// about one of the events in `mask`. Takes no lock for what has no mark
    /// ([`mark::maybe_marked`]).
    pub(crate) fn is_watched_for(&self, mask: u32) -> bool {
        let superblock = self.object.superblock;
        let directory = self.directory.map(|key| Inode { superblock, key });
        let objects = [
            Some(Object::Inode(self.object)),
            directory.map(Object::Inode),
            self.mount_id.map(Object::Mount),
            Some(Object::Superblock(superblock)),
        ];
        let mut objects = objects.iter().flatten();
        objects.any(|object| mark::mask_of(object) & mask != 0)
    }

    /// `dentry->d_name`: the name in [`Self::directory`].
    pub(crate) fn own_name(&self) -> &str {
        match &self.bound_name {
            Some(name) => name,
            None => split(&self.path).1,
        }
    }
}

/// The directory of `path` and its last component.
fn split(path: &str) -> (&str, &str) {
    match path.rsplit_once('/') {
        Some(("", name)) => ("/", name),
        Some((dir, name)) => (dir, name),
        None => ("/", path),
    }
}

/// Set once a directory is watched for what happens to the files in it. Until
/// then nobody asks which directory an open file is in.
static PARENTS_WANTED: AtomicBool = AtomicBool::new(false);

/// `fsnotify_set_children_dentry_flags`: from now on every open file knows its
/// directory. Those that are open already are asked for theirs. May sleep.
pub(crate) fn learn_parents() {
    if PARENTS_WANTED.swap(true, Ordering::SeqCst) {
        return;
    }
    for shard in INDEX.iter() {
        let files = shard.files();
        for file in files {
            learn_parent(&file);
        }
    }
}

/// Find the directory that `file` is in, unless it is known. A rename of the
/// file meanwhile says it itself.
fn learn_parent(file: &OpenFileDescription) {
    let Some(name) = file.name() else {
        return;
    };
    if name.directory.is_some() {
        return;
    }
    let found = if name.deleted {
        // It was told when it lost its name.
        None
    } else if name.mount_root {
        let fs = name.view.as_ref().and_then(MountView::filesystem);
        fs.and_then(|fs| bound_from(&*fs))
            .map(|(dir, name)| (dir, Some(Arc::from(name))))
    } else {
        let (dir, _) = split(&name.path);
        let dir = name.view.as_ref().and_then(|view| directory_on(view, dir));
        dir.map(|dir| (object::directory_key(&*dir), None))
    };
    let Some((directory, bound_name)) = found else {
        return;
    };
    let mut now = file.name.lock();
    if let Some(now) = now.as_mut().filter(|now| now.directory.is_none()) {
        now.directory = Some(directory);
        now.bound_name = bound_name;
    }
}

/// Where the root of the mount of `fs` is in its filesystem: the directory and
/// the name there. `None` for the root of the filesystem (`IS_ROOT`). May sleep.
pub(crate) fn bound_from(fs: &dyn FsInstance) -> Option<(InodeKey, String)> {
    let dir = crate::handlers::poll_blocking(fs.root_parent())?.ok()?;
    let root = fs.show_root();
    let (_, name) = split(&root);
    Some((object::directory_key(&*dir), String::from(name)))
}

/// The first open file that is of `inode` and whose name `is_it` says yes to, and that
/// name.
pub(crate) fn open_file_of(
    inode: &Inode,
    is_it: impl Fn(&FileName) -> bool,
) -> Option<(Arc<OpenFileDescription>, FileName)> {
    INDEX.iter().find_map(|shard| {
        let files = shard.files();
        files.into_iter().find_map(|file| {
            let name = file.name()?;
            (name.object == *inode && is_it(&name)).then_some((file, name))
        })
    })
}

/// Whether some open file, or a program that runs, is of `inode`.
pub(crate) fn is_open(inode: &Inode) -> bool {
    INDEX.iter().any(|shard| {
        let files = shard.files();
        files
            .iter()
            .any(|file| (file.name.lock().as_ref()).is_some_and(|name| name.object == *inode))
    })
}

/// What the files that lost their name are listed under, so that they are not
/// taken for a file that is at `path` now. No path starts like this.
fn deleted_key(path: &str) -> Arc<str> {
    Arc::from(alloc::format!("\0{path}"))
}

type Files = TcbChunks<Weak<OpenFileDescription>>;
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

    /// The open files here whose name `is_it` says yes to. One may be closed by
    /// the time it is looked at, and the reference its last: its drop takes the
    /// shard's lock, so they are dropped with the lock free.
    fn files_named(&self, is_it: impl Fn(&str) -> bool) -> Vec<Arc<OpenFileDescription>> {
        narf_lib::sync::snapshot_pre_reserved(
            || self.names.lock(),
            |names| {
                let named = names.iter().filter(|(name, _)| is_it(name));
                named.map(|(_, files)| files.len()).sum()
            },
            |names, open| {
                for (_, files) in names.iter().filter(|(name, _)| is_it(name)) {
                    open.extend(files.iter().filter_map(Weak::upgrade));
                }
            },
        )
    }

    /// [`Self::files_named`] anything.
    fn files(&self) -> Vec<Arc<OpenFileDescription>> {
        self.files_named(|_| true)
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

/// Drop `file` from the files listed at `path`. Returns whether it was there.
fn remove(path: &str, file: *const OpenFileDescription) -> bool {
    let mut names = shard_of(path).names.lock();
    let Some(files) = names.get_mut(path) else {
        return false;
    };
    let before = files.len();
    files.retain(|other| !core::ptr::eq(other.as_ptr(), file));
    let found = files.len() != before;
    if files.is_empty() {
        names.remove(path);
    }
    found
}

/// What the files that have no place any more ([`FileName::orphan`]) are listed
/// under.
const ORPHANS: &str = "\0\0";

/// Drop `file`, which has the name `name`, from the index.
fn unlist(name: &FileName, file: *const OpenFileDescription) {
    if !name.deleted {
        remove(&name.path, file);
    } else if !name.orphan {
        remove(&deleted_key(&name.path), file);
    } else {
        remove(ORPHANS, file);
    }
}

impl FileName {
    /// The name of `file`, an open of `ops`, at `path`.
    fn new(
        file: &OpenFileDescription,
        ops: &TcbArc<dyn FileOps>,
        path: Arc<str>,
        on: OpenedOn,
    ) -> Self {
        let kind = ops.stat().mode.file_type;
        let inode = ops.inode_key();
        let OpenedOn { mount_id, view } = on;
        Self {
            path,
            mount_id,
            view,
            mount_root: false,
            is_dir: kind == FileType::Dir,
            inode: Some(inode).filter(|inode| inode.ino != 0),
            deleted: false,
            covered: false,
            orphan: false,
            parent: None,
            object: Inode::of_kind(&**ops, kind, file.mount_reference().as_deref()),
            held: matches!(kind, FileType::File | FileType::Dir)
                .then(|| HeldInode::of_file(TcbArc::clone(ops))),
            special: !matches!(kind, FileType::File | FileType::Dir | FileType::Symlink),
            directory: None,
            bound_name: None,
        }
    }

    /// Whether the path is one to reach the file by.
    pub(crate) fn leads_there(&self) -> bool {
        !self.deleted && !self.covered
    }

    /// [`Self::mount_flags`] for every read of the file: without those of the
    /// superblock, and with nothing looked up. `relatime` is the default of a
    /// mount.
    pub(super) fn own_mount_flags(&self) -> u64 {
        (self.view.as_ref()).map_or(narf_filesystem::mnt_flags::RELATIME, MountView::own_flags)
    }

    /// The `MNT_*` flags of the mount that the file was opened on, in whichever
    /// namespace that is, also once it is mounted nowhere. 0 for a file on none.
    pub(crate) fn mount_flags(&self) -> u64 {
        use narf_filesystem::mnt_flags::{NODEV, READONLY};
        if !narf_filesystem::any_restricted_mounts() {
            return 0;
        }
        let Some(id) = self.mount_id else {
            return crate::handlers::current_mount_flags_at(&self.path);
        };
        // A mount that was gone before the file had its name tells nothing.
        (self.view.as_ref().map(MountView::flags))
            .or_else(|| narf_filesystem::mount_flags_of(id))
            .unwrap_or(READONLY | NODEV)
    }
}

impl OpenFileDescription {
    /// What this file names, if it was opened by path.
    pub(crate) fn name(&self) -> Option<FileName> {
        self.name.lock().clone()
    }
}

/// `do_dentry_open`: `file`, an open of `ops`, was opened on `path`, on the mount
/// whose superblock it holds by now. A file is opened on one path; naming it again
/// replaces the name.
pub(crate) fn bind(
    file: &Arc<OpenFileDescription>,
    ops: &TcbArc<dyn FileOps>,
    path: String,
    on: OpenedOn,
    mount_root: bool,
) {
    let path: Arc<str> = Arc::from(path);
    let mut name = FileName::new(file, ops, Arc::clone(&path), on);
    name.mount_root = mount_root;
    let previous = file.name.lock().replace(name);
    if let Some(previous) = previous {
        unlist(&previous, Arc::as_ptr(file));
    }
    insert(path, Arc::downgrade(file));
    if PARENTS_WANTED.load(Ordering::SeqCst) {
        learn_parent(file);
    }
    file.settle_asking();
}

/// `file`, which was just bound to its name, is an open of the inode `object`: what
/// it says of itself is another.
pub(crate) fn set_object(file: &OpenFileDescription, object: Inode) {
    if let Some(name) = file.name.lock().as_mut() {
        name.object = object;
    }
}

/// `d_tmpfile`: `file` is an inode created without a name inside the
/// directory `dir` (`O_TMPFILE`). Linux names its dentry `#<ino>` and never
/// hashes it, so the link reads `<dir>/#<ino> (deleted)`.
pub(crate) fn bind_unlinked(
    file: &Arc<OpenFileDescription>,
    ops: &TcbArc<dyn FileOps>,
    path: String,
    on: OpenedOn,
    parent: &TcbArc<dyn DirOps>,
) {
    let key = deleted_key(&path);
    let mut name = FileName::new(file, ops, Arc::from(path), on);
    name.inode = None;
    name.deleted = true;
    name.directory = Some(object::directory_key(&**parent));
    name.parent = Some(Parent::of(parent, file));
    let previous = file.name.lock().replace(name);
    drop(previous);
    insert(key, Arc::downgrade(file));
    file.settle_asking();
}

/// `file` was opened again through a link to `source`, whose name does not lead
/// to it, or not for the caller: it is, or was, in the same place.
pub(crate) fn bind_again(file: &Arc<OpenFileDescription>, source: &OpenFileDescription) {
    let Some(mut name) = source.name() else {
        file.hold_mount(source.mount_reference());
        return;
    };
    name.covered |= !name.deleted;
    bind_name(file, name, source.mount_reference());
}

/// `path_get`: `file`, which nobody else has yet, is where `name` says, on the
/// superblock `active`.
pub(crate) fn bind_name(
    file: &Arc<OpenFileDescription>,
    name: FileName,
    active: Option<TcbArc<SuperActive>>,
) {
    file.hold_mount(active);
    let key = if name.orphan {
        Arc::from(ORPHANS)
    } else if name.deleted {
        deleted_key(&name.path)
    } else {
        Arc::clone(&name.path)
    };
    let previous = file.name.lock().replace(name);
    drop(previous);
    insert(key, Arc::downgrade(file));
    file.settle_asking();
}

/// `__fput`: the last reference to `file` is gone. Returns the name it had.
pub(super) fn unbind(file: &OpenFileDescription) -> Option<FileName> {
    let name = file.name.lock().take()?;
    unlist(&name, file);
    Some(name)
}

/// The open files found in the index, with the path each is listed under.
type Listed = Vec<(Arc<str>, Weak<OpenFileDescription>)>;

/// Live open files, with the path each was listed under.
type Taken = Vec<(Arc<str>, Arc<OpenFileDescription>)>;

/// The place in the tree that a call changes: which files, of those that have
/// a name there, are the ones it is about.
struct Place<'a> {
    /// The path of the directory that the changed name is in.
    dir: &'a str,
    /// The changed name, for a call that changes what is below it too.
    tree: Option<&'a str>,
    caller: OnceCell<CallerView>,
}

/// What the caller's mount namespace has at a [`Place`].
struct CallerView {
    /// The mount that covers the directory, and the mounts below the tree.
    mounts: Vec<MountView>,
    /// The directory itself, once it is needed.
    dir: OnceCell<Option<TcbArc<dyn DirOps>>>,
    /// It is the initial namespace, where the files that were opened on no
    /// mount are named.
    initial: bool,
}

/// The directory `dir` on the mount `view`.
pub(crate) fn directory_on(view: &MountView, dir: &str) -> Option<TcbArc<dyn DirOps>> {
    let (root, way) = view.way_to(dir)?;
    let found = narf_filesystem::resolve_directory_dentry_async(root, way);
    crate::handlers::poll_blocking(found)?.ok()?.directory()
}

/// Whether `one` and `two`, of one superblock, are one directory.
fn is_same_directory(one: &TcbArc<dyn DirOps>, two: &TcbArc<dyn DirOps>) -> bool {
    let (key, other) = (one.inode_key(), two.inode_key());
    if key.ino != 0 && other.ino != 0 {
        return key == other;
    }
    HeldInode::Dir(TcbArc::clone(one)).is(&HeldInode::Dir(TcbArc::clone(two)))
}

impl CallerView {
    fn of(dir: &str, tree: Option<&str>) -> Self {
        let ns = crate::handlers::current_mount_namespace();
        let mounts = match &ns {
            Some(ns) => ns.store().mount_views(dir, tree),
            None => narf_filesystem::registry().mount_views(dir, tree),
        };
        Self {
            mounts,
            dir: OnceCell::new(),
            initial: ns.is_none(),
        }
    }
}

impl<'a> Place<'a> {
    /// What the caller has at `path` and, with `tree`, below it.
    fn at(path: &'a str, tree: bool) -> Self {
        let dir = match path.rsplit_once('/') {
            Some((dir, _)) if !dir.is_empty() => dir,
            _ => "/",
        };
        Self {
            dir,
            tree: tree.then_some(path),
            caller: OnceCell::new(),
        }
    }

    /// Whether a file that is listed under a path in this place, and was opened
    /// on the mount `view`, is there: both mounts lead to one directory.
    ///
    /// A file on a mount below the place is in it when the caller has that very
    /// mount, or a namespace copy of it. Any other keeps its path when the tree
    /// above it is moved here, and so do the names on it.
    ///
    /// Directories are looked up on mounts of one superblock alone: another
    /// namespace's mount at the same path may be of a filesystem whose server
    /// does not answer.
    fn holds(&self, view: Option<&MountView>) -> bool {
        let caller = self
            .caller
            .get_or_init(|| CallerView::of(self.dir, self.tree));
        let Some(view) = view else {
            return caller.initial;
        };
        if caller.mounts.iter().any(|own| own.is_same_mount(view)) {
            return true;
        }
        let covering = caller
            .mounts
            .first()
            .filter(|own| own.is_same_superblock(view));
        let Some(covering) = covering else {
            return false;
        };
        let own = caller
            .dir
            .get_or_init(|| directory_on(covering, self.dir))
            .as_ref();
        own.zip(directory_on(view, self.dir))
            .is_some_and(|(own, theirs)| is_same_directory(own, &theirs))
    }

    /// Unlist those of `listed` that are in this place and return them, if
    /// they are alive and nobody else unlisted them meanwhile.
    ///
    /// Not under an index lock: telling two places apart looks directories up,
    /// and dropping the last reference to a description runs [`unbind`].
    fn take(&self, listed: Listed, out: &mut Taken) {
        for (key, file) in listed {
            let Some(file) = file.upgrade() else {
                continue;
            };
            let view = file.name().and_then(|name| name.view);
            if self.holds(view.as_ref()) && remove(&key, Arc::as_ptr(&file)) {
                out.push((key, file));
            }
        }
    }

    /// Unlist and return the live open files named exactly `path`.
    fn take_exact(&self, path: &str, out: &mut Taken) {
        let listed = narf_lib::sync::snapshot_pre_reserved(
            || shard_of(path).names.lock(),
            |names| names.get(path).map_or(0, |files| files.len()),
            |names, listed| {
                if let Some((key, files)) = names.get_key_value(path) {
                    listed.extend(files.iter().map(|file| (Arc::clone(key), file.clone())));
                }
            },
        );
        self.take(listed, out);
    }

    /// Unlist and return the live open files named `path` or anything below
    /// it, each with the path it had.
    fn take_tree(&self, path: &str) -> Taken {
        let mut out = Vec::new();
        self.take_exact(path, &mut out);
        self.take_below(path, &mut out);
        out
    }

    /// [`Self::take_tree`] without the files named `path` itself.
    fn take_below(&self, path: &str, out: &mut Taken) {
        let below = alloc::format!("{}/", path.trim_end_matches('/'));
        for shard in INDEX.iter() {
            let start = (Bound::Included(below.as_str()), Bound::Unbounded);
            let under = |key: &str| key.starts_with(below.as_str());
            let listed: Listed = narf_lib::sync::snapshot_pre_reserved(
                || shard.names.lock(),
                |names| {
                    let names = names.range::<str, _>(start);
                    names
                        .take_while(|(key, _)| under(key))
                        .map(|(_, files)| files.len())
                        .sum()
                },
                |names, listed| {
                    let names = names.range::<str, _>(start);
                    for (key, files) in names.take_while(|(key, _)| under(key)) {
                        listed.extend(files.iter().map(|file| (Arc::clone(key), file.clone())));
                    }
                },
            );
            self.take(listed, out);
        }
    }

    /// Unlist and return the live open files that lost their name somewhere
    /// below the directory `path`.
    fn take_deleted(&self, path: &str) -> Taken {
        let mut out = Vec::new();
        self.take_below(&deleted_key(path), &mut out);
        out
    }
}

/// Re-list `files`, which were named `from` or below it, at the same place
/// under `to`, which is in the directory `parent`.
fn move_tree(
    files: &[(Arc<str>, Arc<OpenFileDescription>)],
    from: &str,
    to: &str,
    parent: &TcbArc<dyn DirOps>,
) {
    let parent = object::directory_key(&**parent);
    for (path, file) in files {
        let Some(below) = path.strip_prefix(from) else {
            continue;
        };
        let moved: Arc<str> = Arc::from(alloc::format!("{to}{below}"));
        let renamed = match file.name.lock().as_mut() {
            Some(name) if !name.deleted => {
                name.path = Arc::clone(&moved);
                if below.is_empty() {
                    name.directory = Some(parent);
                }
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

fn mark_deleted(
    files: &[(Arc<str>, Arc<OpenFileDescription>)],
    parent: Option<&TcbArc<dyn DirOps>>,
) {
    let directory = parent.map(|dir| object::directory_key(&**dir));
    for (_, file) in files {
        let parent = parent.map(|dir| Parent::of(dir, file));
        let key = match file.name.lock().as_mut() {
            Some(name) if !name.deleted => {
                name.deleted = true;
                name.directory = directory.or(name.directory);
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
pub(crate) fn renamed(old: &str, new: &str, tree: bool, new_parent: &TcbArc<dyn DirOps>) {
    if old == new {
        return;
    }
    let (from, to) = (Place::at(old, tree), Place::at(new, tree));
    let mut replaced = Vec::new();
    to.take_exact(new, &mut replaced);
    mark_deleted(&replaced, Some(new_parent));
    let moved = if tree {
        // An empty directory may have been replaced.
        orphan(&to.take_deleted(new));
        move_deleted(&from.take_deleted(old), old, new);
        from.take_tree(old)
    } else {
        let mut moved = Vec::new();
        from.take_exact(old, &mut moved);
        moved
    };
    move_tree(&moved, old, new, new_parent);
}

/// `d_exchange` after `renameat2(RENAME_EXCHANGE)`: the two names swap,
/// along with everything open below either. Each comes with its directory.
pub(crate) fn exchanged(
    (a, a_parent): (&str, &TcbArc<dyn DirOps>),
    (b, b_parent): (&str, &TcbArc<dyn DirOps>),
) {
    if a == b {
        return;
    }
    let (in_a, in_b) = (Place::at(a, true), Place::at(b, true));
    let from_a = in_a.take_tree(a);
    let from_b = in_b.take_tree(b);
    move_tree(&from_a, a, b, b_parent);
    move_tree(&from_b, b, a, a_parent);
    let from_a = in_a.take_deleted(a);
    let from_b = in_b.take_deleted(b);
    move_deleted(&from_a, a, b);
    move_deleted(&from_b, b, a);
}

/// `d_delete` after a successful `unlink` or `rmdir` of `path`: the files
/// open there stay open and read `<path> (deleted)`. `parent` is the directory
/// it was in.
pub(crate) fn unlinked(path: &str, parent: Option<&TcbArc<dyn DirOps>>) {
    let mut gone = Vec::new();
    Place::at(path, false).take_exact(path, &mut gone);
    mark_deleted(&gone, parent);
}

/// After a successful `rmdir` of `path`: the files that were in it have no
/// place any more.
pub(crate) fn directory_removed(path: &str) {
    orphan(&Place::at(path, false).take_deleted(path));
}

/// The directory that `files` were deleted in is gone too.
fn orphan(files: &[(Arc<str>, Arc<OpenFileDescription>)]) {
    for (_, file) in files {
        match file.name.lock().as_mut() {
            Some(name) => name.orphan = true,
            None => continue,
        }
        insert(Arc::from(ORPHANS), Arc::downgrade(file));
    }
}

/// Whether an open file that names no mount is named `prefix` or something
/// below it — the rest of what [`any_on_mounts`] answers for `umount(2)`.
/// `prefix` has no trailing slash; `/` covers everything.
pub(crate) fn any_unpinned_under(prefix: &str) -> bool {
    let below = alloc::format!("{}/", prefix.trim_end_matches('/'));
    INDEX.iter().any(|shard| {
        let files = shard.files_named(|name| *name == *prefix || name.starts_with(below.as_str()));
        files
            .iter()
            .any(|file| file.name().is_some_and(|name| name.mount_id.is_none()))
    })
}

/// Whether a live open file was opened through one of the mounts `ids`, or is
/// the fd that one of them was made with.
pub(crate) fn any_on_mounts(ids: &BTreeSet<u64>) -> bool {
    if crate::mount_api::any_fd_of_mounts(ids) {
        return true;
    }
    INDEX.iter().any(|shard| {
        shard.files().iter().any(|file| {
            file.name()
                .and_then(|name| name.mount_id)
                .is_some_and(|id| ids.contains(&id))
        })
    })
}
