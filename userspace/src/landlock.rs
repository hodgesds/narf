// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.1-rc5): security/landlock/ruleset.c (`landlock_merge_ruleset`,
// `landlock_unmask_layers`, `landlock_init_layer_masks`), fs.c
// (`is_access_to_paths_allowed`, `current_check_refer_path`, `hook_file_open`,
// `hook_unix_find`), net.c (`current_check_access_socket`), task.c
// (`domain_scope_le`, `domain_is_scoped`).

//! Landlock: a task gives up access to files, TCP ports, signals and abstract
//! Unix sockets for itself and everything it starts, with no privilege needed.
//!
//! A program describes what it still wants in a [`Ruleset`] and applies it with
//! `landlock_restrict_self(2)` ([`syscalls`]). Each application adds a layer to
//! the task's [`Domain`], and an action has to be allowed by every layer that
//! handles it, so a domain can only get smaller.
//!
//! The domain is part of the task's credential ([`crate::cred::Cred`]): a
//! child, a new thread and the program an exec starts all have it, and nothing
//! takes it away.
//!
//! LINUX-GAP: `security/landlock/audit.c` writes each denial to the audit log.
//! NARF's audit protocol has no record for them, so the `LOG_*` flags are
//! accepted and change nothing.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_filesystem::{DirOps, FileOps, FileType, InodeHold, InodeKey};
use narf_lib::sync::IrqSafeSpinLock;

use crate::errno::*;

mod path;
mod syscalls;

pub use syscalls::{
    sys_landlock_add_rule, sys_landlock_create_ruleset, sys_landlock_restrict_self,
};

/// Rights to files and directories (`LANDLOCK_ACCESS_FS_*`).
pub(crate) mod access_fs {
    pub(crate) const EXECUTE: u32 = 1 << 0;
    pub(crate) const WRITE_FILE: u32 = 1 << 1;
    pub(crate) const READ_FILE: u32 = 1 << 2;
    pub(crate) const READ_DIR: u32 = 1 << 3;
    pub(crate) const REMOVE_DIR: u32 = 1 << 4;
    pub(crate) const REMOVE_FILE: u32 = 1 << 5;
    pub(crate) const MAKE_CHAR: u32 = 1 << 6;
    pub(crate) const MAKE_DIR: u32 = 1 << 7;
    pub(crate) const MAKE_REG: u32 = 1 << 8;
    pub(crate) const MAKE_SOCK: u32 = 1 << 9;
    pub(crate) const MAKE_FIFO: u32 = 1 << 10;
    pub(crate) const MAKE_BLOCK: u32 = 1 << 11;
    pub(crate) const MAKE_SYM: u32 = 1 << 12;
    pub(crate) const REFER: u32 = 1 << 13;
    pub(crate) const TRUNCATE: u32 = 1 << 14;
    pub(crate) const IOCTL_DEV: u32 = 1 << 15;
    pub(crate) const RESOLVE_UNIX: u32 = 1 << 16;
    /// `LANDLOCK_MASK_ACCESS_FS`.
    pub(crate) const ALL: u32 = (RESOLVE_UNIX << 1) - 1;
    /// `ACCESS_FILE`: the rights that mean something on a file that is not a
    /// directory.
    pub(crate) const FILE: u32 =
        EXECUTE | WRITE_FILE | READ_FILE | TRUNCATE | IOCTL_DEV | RESOLVE_UNIX;
}

/// Rights to TCP ports (`LANDLOCK_ACCESS_NET_*`).
pub(crate) mod access_net {
    pub(crate) const BIND_TCP: u32 = 1 << 0;
    pub(crate) const CONNECT_TCP: u32 = 1 << 1;
    pub(crate) const ALL: u32 = BIND_TCP | CONNECT_TCP;
}

/// What a domain may not reach outside itself (`LANDLOCK_SCOPE_*`).
pub(crate) mod scope {
    pub(crate) const ABSTRACT_UNIX_SOCKET: u32 = 1 << 0;
    pub(crate) const SIGNAL: u32 = 1 << 1;
    pub(crate) const ALL: u32 = ABSTRACT_UNIX_SOCKET | SIGNAL;
}

/// `LANDLOCK_MAX_NUM_LAYERS`.
const MAX_LAYERS: usize = 16;

/// Set by the first `landlock_restrict_self`, so that a system that never uses
/// Landlock reads no credential for it.
static USED: AtomicBool = AtomicBool::new(false);

/// `struct access_masks`: what a layer handles, and so denies unless one of its
/// rules allows it.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
struct Handled {
    fs: u32,
    net: u32,
    scope: u32,
}

/// What a file rule is about: one inode of one superblock.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Node {
    /// `superblock` is the address of its [`narf_filesystem::SuperActive`].
    Inode { superblock: usize, key: InodeKey },
    /// An inode of a filesystem that does not number them (the initramfs, some
    /// device directories): its path within the filesystem.
    Named { superblock: usize, path: String },
}

#[derive(Clone)]
struct InodeRule {
    allowed: u32,
    /// `struct landlock_object`: keeps the [`Node`] naming the inode it was made
    /// for. An unmount goes ahead all the same, and the rule then matches
    /// nothing. `None` for an inode whose key no other one ever gets.
    _object: Option<Arc<InodeHold>>,
}

#[derive(Clone, Default)]
struct Rules {
    inodes: BTreeMap<Node, InodeRule>,
    ports: BTreeMap<u16, u32>,
}

/// What `landlock_create_ruleset(2)` returns a descriptor of: rules that apply
/// to nobody yet.
struct Ruleset {
    handled: Handled,
    /// Shared with the domains it was applied to. [`Ruleset::change`] makes a
    /// copy when that is so.
    rules: IrqSafeSpinLock<Arc<Rules>>,
}

impl Ruleset {
    /// Change the rules. `change` may run more than once; only the last time
    /// counts.
    fn change(&self, change: impl Fn(&mut Rules)) {
        loop {
            let shared = {
                let mut rules = self.rules.lock();
                if let Some(rules) = Arc::get_mut(&mut rules) {
                    change(rules);
                    return;
                }
                Arc::clone(&rules)
            };
            // Without the lock: there may be many.
            let mut changed = Rules::clone(&shared);
            change(&mut changed);
            let mut rules = self.rules.lock();
            if Arc::ptr_eq(&rules, &shared) {
                *rules = Arc::new(changed);
                return;
            }
        }
    }
}

/// `struct landlock_ruleset` once it is enforced: one layer, and the ones it was
/// added to. Never changes.
///
/// The address of a layer is its identity (`struct landlock_hierarchy`): two
/// tasks are in the same domain at some depth when they have the same layer
/// there.
pub(crate) struct Domain {
    parent: Option<Arc<Domain>>,
    /// How many layers are below this one.
    depth: usize,
    handled: Handled,
    rules: Arc<Rules>,
}

impl Domain {
    /// `landlock_merge_ruleset`.
    fn merge(
        parent: Option<Arc<Domain>>,
        handled: Handled,
        rules: &Arc<Rules>,
    ) -> Result<Arc<Domain>, i64> {
        let depth = parent.as_ref().map_or(0, |parent| parent.depth + 1);
        if depth >= MAX_LAYERS {
            return Err(E2BIG);
        }
        Ok(Arc::new(Domain {
            parent,
            depth,
            handled,
            rules: Arc::clone(rules),
        }))
    }

    /// The layers, the newest first.
    fn layers(&self) -> impl Iterator<Item = &Domain> {
        core::iter::successors(Some(self), |layer| layer.parent.as_deref())
    }

    /// The layer with `depth` layers below it.
    fn layer(&self, depth: usize) -> Option<&Domain> {
        self.layers().find(|layer| layer.depth == depth)
    }

    /// `landlock_get_applicable_subject`: whether any layer handles this.
    fn handles(&self, handles: impl Fn(&Handled) -> bool) -> bool {
        self.layers().any(|layer| handles(&layer.handled))
    }

    /// Whether `other` has the same layer as `self` at every depth of `self`
    /// (`domain_scope_le`): then it can do nothing that `self` cannot.
    fn contains(&self, other: Option<&Arc<Domain>>) -> bool {
        other
            .and_then(|other| other.layer(self.depth))
            .is_some_and(|layer| core::ptr::eq(layer, self))
    }

    /// `domain_is_scoped`: whether `self` handles `scope` in a layer that
    /// `server` is outside of.
    fn is_scoped_from(&self, server: Option<&Arc<Domain>>, scope: u32) -> bool {
        self.layers()
            .find(|layer| layer.handled.scope & scope != 0)
            .is_some_and(|layer| !layer.contains(server))
    }
}

/// `struct layer_access_masks`: by depth, what a layer still denies.
#[derive(Copy, Clone, Default)]
struct LayerMasks([u32; MAX_LAYERS]);

impl LayerMasks {
    /// `landlock_init_layer_masks` for files: `request`, in every layer that
    /// handles it. Every layer handles [`access_fs::REFER`].
    fn files(domain: &Domain, request: u32) -> Self {
        let mut masks = Self::default();
        for layer in domain.layers() {
            masks.0[layer.depth] = request & (layer.handled.fs | access_fs::REFER);
        }
        masks
    }

    fn is_empty(&self) -> bool {
        self.union() == 0
    }

    fn union(&self) -> u32 {
        self.0.iter().fold(0, |all, mask| all | mask)
    }

    /// `landlock_unmask_layers`: take out what the rules for `node` allow.
    /// Returns whether nothing is left.
    fn unmask(&mut self, domain: &Domain, node: &Node) -> bool {
        for layer in domain.layers() {
            let mask = &mut self.0[layer.depth];
            if *mask != 0 {
                if let Some(rule) = layer.rules.inodes.get(node) {
                    *mask &= !rule.allowed;
                }
            }
        }
        self.is_empty()
    }

    /// Whether the rules on the way up allow all of it. `nodes` starts at the
    /// file or directory the request is about.
    fn unmask_path(&mut self, domain: &Domain, nodes: &[Node]) -> bool {
        self.is_empty() || nodes.iter().any(|node| self.unmask(domain, node))
    }

    /// `scope_to_request`.
    fn scope_to(&mut self, request: u32) -> bool {
        self.0.iter_mut().for_each(|mask| *mask &= request);
        self.is_empty()
    }

    /// `may_refer`: whether a child that has these restrictions of its own
    /// (`child`) gets no new right by moving from a parent with the
    /// restrictions `self` to one with `new_parent`.
    fn may_refer(&self, child: &Child, new_parent: &LayerMasks) -> bool {
        let meaningful = if child.is_dir {
            access_fs::ALL
        } else {
            access_fs::FILE
        };
        (0..MAX_LAYERS).all(|i| self.0[i] & child.masks.0[i] & meaningful & !new_parent.0[i] == 0)
    }

    /// `is_eacces`: whether something besides `REFER` is missing.
    fn denies_more_than_refer(&self, request: u32) -> bool {
        self.union() & request & !access_fs::REFER != 0
    }
}

/// What a rename or link moves, as `is_access_to_paths_allowed` sees it.
#[derive(Copy, Clone)]
struct Child {
    masks: LayerMasks,
    is_dir: bool,
}

/// The domain of `task`, `None` when it is not restricted.
pub(crate) fn domain_of(task: u64) -> Option<Arc<Domain>> {
    if !USED.load(Ordering::Acquire) {
        return None;
    }
    crate::cred::landlock(task)
}

fn domain_that(task: u64, handles: impl Fn(&Handled) -> bool) -> Option<Arc<Domain>> {
    domain_of(task).filter(|domain| domain.handles(handles))
}

/// The domain of `task` if it restricts files at all (`any_fs`).
fn file_domain(task: u64) -> Option<Arc<Domain>> {
    domain_that(task, |handled| handled.fs != 0)
}

/// Whether the domain of `task` has rules about files.
pub(crate) fn restricts_files(task: u64) -> bool {
    file_domain(task).is_some()
}

/// An object that a path led to.
#[derive(Copy, Clone)]
pub(crate) enum Found<'a> {
    Dir(&'a dyn DirOps),
    File(&'a dyn FileOps),
}

impl Found<'_> {
    fn kind(&self) -> FileType {
        match self {
            Found::Dir(_) => FileType::Dir,
            Found::File(file) => file.stat().mode.file_type,
        }
    }
}

/// What an open asks for (`get_required_file_open_access`).
#[derive(Copy, Clone, Debug, Default)]
pub(crate) struct OpenFor {
    pub(crate) read: bool,
    pub(crate) write: bool,
    pub(crate) exec: bool,
}

/// `hook_file_open`: may `task` open `found`, which it reached by the resolved
/// path `path`?
///
/// Returns which of `TRUNCATE` and `IOCTL_DEV` the open file does not get. They
/// are decided here and not when they are used: the file may be used by then in
/// another place, or by a process with another domain.
pub(crate) fn file_open(
    task: u64,
    path: &str,
    found: Found<'_>,
    open: OpenFor,
) -> Result<u32, i64> {
    match file_domain(task) {
        Some(domain) => open_rights(&domain, found.kind(), open, || path::nodes_of(path, found)),
        None => Ok(0),
    }
}

/// [`file_open`] for the unnamed file that `O_TMPFILE` makes in the directory
/// `dir`: it has the rights of a new file there.
pub(crate) fn tmpfile_open(
    task: u64,
    path: &str,
    dir: &dyn DirOps,
    open: OpenFor,
) -> Result<u32, i64> {
    match file_domain(task) {
        Some(domain) => open_rights(&domain, FileType::File, open, || {
            path::nodes_of(path, Found::Dir(dir))
        }),
        None => Ok(0),
    }
}

/// [`file_open`] for the file `ops` that is already open as `description` and is
/// to be opened again through its descriptor, when no path leads to it.
///
/// A file that was removed, or that never had a name, still has the directory it
/// was in (`d_parent`), and the rights that come from there. Only files that are
/// in no directory (`is_nouser_or_private`) are free: pipes, sockets, anonymous
/// memory and namespaces. A file that is none of these and does not say where it
/// is gets no right that the domain handles.
pub(crate) fn reopen(
    task: u64,
    description: &crate::fd::OpenFileDescription,
    ops: &dyn FileOps,
    open: OpenFor,
) -> Result<u32, i64> {
    let Some(domain) = file_domain(task) else {
        return Ok(0);
    };
    if is_internal(ops) {
        return Ok(0);
    }
    if ops.mount_object_id().is_some() {
        return detached_open(task, ops);
    }
    // The console that the first process starts with, which nobody opened.
    let is_console = |file: &dyn core::any::Any| file.is::<crate::fd::ConsoleFile>();
    if description.name().is_none() && ops.as_any().is_some_and(is_console) {
        return Ok(0);
    }
    open_rights(&domain, ops.stat().mode.file_type, open, || {
        path::nodes_of_deleted(description, ops)
    })
}

/// [`reopen`] by the calling `task` to execute the file.
pub(crate) fn reopen_to_execute(
    task: u64,
    description: &crate::fd::OpenFileDescription,
    ops: &dyn FileOps,
) -> Result<(), i64> {
    let open = OpenFor {
        read: true,
        write: false,
        exec: true,
    };
    reopen(task, description, ops, open).map(|_| ())
}

/// [`file_open`] to read the root of the mount that `mount` is a descriptor of
/// (`fsmount(2)`, `open_tree(2)`). It is attached nowhere, so there is nothing
/// above the root.
///
/// LINUX-GAP: the descriptor does not say where the mount is once it is
/// attached, so no rule applies then. Linux goes on to the directories above.
pub(crate) fn detached_open(task: u64, mount: &dyn FileOps) -> Result<u32, i64> {
    let Some(domain) = file_domain(task) else {
        return Ok(0);
    };
    let open = OpenFor {
        read: true,
        ..OpenFor::default()
    };
    open_rights(&domain, mount.stat().mode.file_type, open, || {
        let fs = crate::mount_api::detached_mount(mount)?;
        let superblock = narf_filesystem::active_of(&*fs)?;
        let root = mount.as_dir()?;
        Some(alloc::vec![path::root_node(
            &superblock,
            &*fs,
            Found::Dir(&*root)
        )])
    })
}

/// Whether the last name of `path` is still the open file `file` in `dir`, the
/// directory of that path.
pub(crate) fn is_at(dir: &dyn DirOps, path: &str, file: &dyn FileOps) -> bool {
    path::is_at(dir, path::last_of(path), file)
}

/// Whether an open file is on a mount that no path leads to, whatever name it
/// was opened by.
pub(crate) fn is_internal(file: &dyn FileOps) -> bool {
    use narf_filesystem::inode_id::PseudoFs;
    if file.anon_name().is_some() || file.internal_name().is_some() || is_namespace(file) {
        return true;
    }
    let dev = file.inode_attrs().dev;
    let internal = [
        PseudoFs::Pipe,
        PseudoFs::Sock,
        PseudoFs::AnonInode,
        PseudoFs::Pid,
        PseudoFs::Ns,
        PseudoFs::DmaBuf,
        PseudoFs::Shm,
        PseudoFs::SecretMem,
    ];
    dev != 0 && internal.iter().any(|fs| fs.dev() == dev)
}

/// A namespace is on the internal mount of nsfs, though NARF opens it by a path
/// in procfs.
#[cfg(feature = "container")]
fn is_namespace(file: &dyn FileOps) -> bool {
    file.as_any()
        .is_some_and(|file| file.is::<crate::namespaces::NsFd>())
}

#[cfg(not(feature = "container"))]
fn is_namespace(_file: &dyn FileOps) -> bool {
    false
}

/// Whether `task` could write to a new file at the resolved path `path`, in the
/// directory `parent`: no rule is about the file itself.
pub(crate) fn new_file_open(task: u64, path: &str, parent: &dyn DirOps) -> Result<(), i64> {
    let open = OpenFor {
        write: true,
        ..OpenFor::default()
    };
    tmpfile_open(task, path::parent_of(path), parent, open).map(|_| ())
}

fn open_rights(
    domain: &Domain,
    kind: FileType,
    open: OpenFor,
    nodes: impl FnOnce() -> Option<Vec<Node>>,
) -> Result<u32, i64> {
    let right = |wanted: bool, right: u32| if wanted { right } else { 0 };
    // A directory can only be opened for reading.
    let required = if kind == FileType::Dir {
        right(open.read, access_fs::READ_DIR)
    } else {
        right(open.read, access_fs::READ_FILE)
            | right(open.write, access_fs::WRITE_FILE)
            | right(open.exec, access_fs::EXECUTE)
    };
    let device = matches!(kind, FileType::Special | FileType::Block);
    let optional = access_fs::TRUNCATE | right(device, access_fs::IOCTL_DEV);
    let mut masks = LayerMasks::files(domain, required | optional);
    if !masks.is_empty() {
        // Without a place in the tree, no rule applies.
        masks.unmask_path(domain, &nodes().unwrap_or_default());
    }
    let denied = masks.union();
    if denied & required != 0 {
        return Err(EACCES);
    }
    Ok(denied & optional)
}

/// `current_check_access_path`: may `task` do `request` with `found`, reached by
/// the resolved path `path`?
fn check_path(task: u64, path: &str, found: Found<'_>, request: u32) -> Result<(), i64> {
    let Some(domain) = domain_that(task, |handled| handled.fs & request != 0) else {
        return Ok(());
    };
    // In no directory (`is_nouser_or_private`), and reached by a `/proc` link.
    if matches!(found, Found::File(file) if is_internal(file))
        && crate::handlers::open_file_at(path).is_some()
    {
        return Ok(());
    }
    let nodes = path::nodes_of(path, found).ok_or(EACCES)?;
    if LayerMasks::files(&domain, request).unmask_path(&domain, &nodes) {
        Ok(())
    } else {
        Err(EACCES)
    }
}

/// `get_mode_access`: the right that making a file of this type takes. A whiteout
/// (the character device 0/0) counts as a regular file; its callers say so.
fn make_right(kind: FileType) -> u32 {
    match kind {
        FileType::Symlink => access_fs::MAKE_SYM,
        FileType::Dir => access_fs::MAKE_DIR,
        FileType::Special => access_fs::MAKE_CHAR,
        FileType::Block => access_fs::MAKE_BLOCK,
        FileType::Fifo => access_fs::MAKE_FIFO,
        FileType::Socket => access_fs::MAKE_SOCK,
        _ => access_fs::MAKE_REG,
    }
}

/// `hook_path_mknod`, `hook_path_mkdir` and `hook_path_symlink`: may `task` make
/// a file of type `kind` at the resolved path `path`, in the directory `parent`?
pub(crate) fn path_make(
    task: u64,
    path: &str,
    parent: &dyn DirOps,
    kind: FileType,
) -> Result<(), i64> {
    let parent = Found::Dir(parent);
    check_path(task, path::parent_of(path), parent, make_right(kind))
}

/// `hook_path_unlink` and `hook_path_rmdir`.
pub(crate) fn path_remove(
    task: u64,
    path: &str,
    parent: &dyn DirOps,
    dir: bool,
) -> Result<(), i64> {
    let request = if dir {
        access_fs::REMOVE_DIR
    } else {
        access_fs::REMOVE_FILE
    };
    check_path(task, path::parent_of(path), Found::Dir(parent), request)
}

/// `hook_path_truncate`.
pub(crate) fn path_truncate(task: u64, path: &str, file: &dyn FileOps) -> Result<(), i64> {
    check_path(task, path, Found::File(file), access_fs::TRUNCATE)
}

/// One name of a rename or link.
#[derive(Copy, Clone)]
pub(crate) struct Name<'a> {
    /// Its resolved path.
    pub(crate) path: &'a str,
    /// The directory it is in.
    pub(crate) parent: &'a dyn DirOps,
    /// What it names, if it exists.
    pub(crate) found: Option<Found<'a>>,
}

/// What a rename or link does with its names.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Refer {
    Link,
    Rename,
    /// A rename that leaves a whiteout under the old name.
    Whiteout,
    Exchange,
}

/// `current_check_refer_path`: may `task` give what `old` names the name `new`?
///
/// Rights come from the directories above a file, so putting a file into
/// another directory could give a task more than it had. That takes the right
/// [`access_fs::REFER`] on both sides, and that the file gets nothing new:
/// otherwise `EXDEV`, on which programs copy instead. `EACCES` comes first, for
/// a move that a copy could not replace.
pub(crate) fn path_refer(
    task: u64,
    old: Name<'_>,
    new: Name<'_>,
    action: Refer,
) -> Result<(), i64> {
    let Some(domain) = file_domain(task) else {
        return Ok(());
    };
    let remove_right = |found: Option<Found<'_>>| match found.map(|found| found.kind()) {
        None => 0,
        Some(FileType::Dir) => access_fs::REMOVE_DIR,
        Some(_) => access_fs::REMOVE_FILE,
    };
    // Only the root of a mount has no entry in the directory above it.
    let old_found = old.found.ok_or(EBUSY)?;
    let mut request_old = 0;
    if action == Refer::Exchange {
        request_old = make_right(new.found.ok_or(EBUSY)?.kind());
    }
    let mut request_new = make_right(old_found.kind());
    if action != Refer::Link {
        request_old |= remove_right(old.found);
        request_new |= remove_right(new.found);
    }
    // "Whiteout objects are guarded with MAKE_REG", in the directory it is left in.
    if action == Refer::Whiteout {
        request_old |= access_fs::MAKE_REG;
    }

    let old_dir = path::directory(path::parent_of(old.path), old.parent).ok_or(EACCES)?;
    let new_dir = path::directory(path::parent_of(new.path), new.parent).ok_or(EACCES)?;
    if old_dir.mount != new_dir.mount {
        return Err(EXDEV);
    }
    // Nothing gets another parent, so nothing can get other rights.
    if old_dir.nodes.first() == new_dir.nodes.first() {
        let mut masks = LayerMasks::files(&domain, request_old | request_new);
        return if masks.unmask_path(&domain, &new_dir.nodes) {
            Ok(())
        } else {
            Err(EACCES)
        };
    }
    request_old |= access_fs::REFER;
    request_new |= access_fs::REFER;

    // `collect_domain_accesses`: what each side is denied, of everything there
    // is, up to the root of the mount that both are on.
    let mut old_masks = LayerMasks::files(&domain, access_fs::ALL);
    let mut new_masks = old_masks;
    let old_allowed = old_masks.unmask_path(&domain, old_dir.on_mount());
    let new_allowed = new_masks.unmask_path(&domain, new_dir.on_mount());
    if old_allowed && new_allowed {
        return Ok(());
    }
    let child = |dir: &path::Directory, name: &Name<'_>, found: Found<'_>| {
        let mut masks = LayerMasks::files(&domain, access_fs::ALL);
        masks.unmask(&domain, &dir.child(path::last_of(name.path), found));
        Child {
            masks,
            is_dir: found.kind() == FileType::Dir,
        }
    };
    let old_child = child(&old_dir, &old, old_found);
    let new_child = match (action, new.found) {
        (Refer::Exchange, Some(found)) => Some(child(&new_dir, &new, found)),
        _ => None,
    };
    let mut sides = Sides {
        old: (old_masks, request_old, old_child),
        new: (new_masks, request_new, new_child),
    };
    if sides.allowed(&domain, old_dir.mount_root_and_above()) {
        return Ok(());
    }
    let missing = sides.old.0.denies_more_than_refer(request_old)
        || sides.new.0.denies_more_than_refer(request_new);
    Err(if missing { EACCES } else { EXDEV })
}

/// The two parents of a rename or link: what each is denied so far, what the
/// action asks of it, and the child that leaves it.
struct Sides {
    old: (LayerMasks, u32, Child),
    new: (LayerMasks, u32, Option<Child>),
}

impl Sides {
    /// `no_more_access`.
    fn no_more_access(&self) -> bool {
        let (old, _, old_child) = &self.old;
        let (new, _, new_child) = &self.new;
        old.may_refer(old_child, new)
            && new_child
                .as_ref()
                .is_none_or(|child| new.may_refer(child, old))
    }

    /// `is_access_to_paths_allowed` for two paths, on the part they share:
    /// `above` starts at the root of the mount both are on.
    fn allowed(&mut self, domain: &Domain, above: &[Node]) -> bool {
        let mut comparing = true;
        for node in above {
            // Once nothing can be gained, only what was asked for matters.
            // Until then every right does, since each could be the one gained.
            if comparing && self.no_more_access() {
                comparing = false;
                self.old.0.scope_to(self.old.1);
                self.new.0.scope_to(self.new.1);
                if self.old.0.is_empty() && self.new.0.is_empty() {
                    return true;
                }
            }
            let old = self.old.0.unmask(domain, node);
            let new = self.new.0.unmask(domain, node);
            if old && new {
                return true;
            }
        }
        false
    }
}

/// `hook_sb_mount`, `hook_move_mount`, `hook_sb_umount`, `hook_sb_remount` and
/// `hook_sb_pivotroot`: rules are about places in the file tree, so a domain
/// that has any may not rearrange the tree. `chroot(2)` only hides parts of it.
pub(crate) fn change_mounts(task: u64) -> Result<(), i64> {
    if restricts_files(task) {
        return Err(EPERM);
    }
    Ok(())
}

/// `hook_unix_find`: may `task` reach a socket that is bound to a path and was
/// made in the domain `server`? `find` gives its resolved path and its inode.
pub(crate) fn unix_find(
    task: u64,
    server: Option<&Arc<Domain>>,
    find: impl FnOnce() -> Option<(String, TcbArc<dyn FileOps>)>,
) -> Result<(), i64> {
    const REQUEST: u32 = access_fs::RESOLVE_UNIX;
    let Some(domain) = domain_that(task, |handled| handled.fs & REQUEST != 0) else {
        return Ok(());
    };
    let mut masks = LayerMasks::files(&domain, REQUEST);
    // `unmask_scoped_access`: a layer does not keep its own sockets apart.
    for layer in domain.layers().filter(|layer| layer.contains(server)) {
        masks.0[layer.depth] = 0;
    }
    if masks.is_empty() {
        return Ok(());
    }
    let (path, socket) = find().ok_or(EACCES)?;
    let nodes = path::nodes_of(&path, Found::File(&*socket)).ok_or(EACCES)?;
    if masks.unmask_path(&domain, &nodes) {
        Ok(())
    } else {
        Err(EACCES)
    }
}

/// `hook_unix_stream_connect` and `hook_unix_may_send`, for a socket with an
/// abstract address that was made in the domain `server`.
pub(crate) fn abstract_unix(task: u64, server: Option<&Arc<Domain>>) -> Result<(), i64> {
    match domain_of(task) {
        Some(domain) if domain.is_scoped_from(server, scope::ABSTRACT_UNIX_SOCKET) => Err(EPERM),
        _ => Ok(()),
    }
}

/// `hook_task_kill`: may `sender` signal a thread of another process?
pub(crate) fn may_signal(sender: u64, target: u64) -> Result<(), i64> {
    match domain_that(sender, |handled| handled.scope & scope::SIGNAL != 0) {
        Some(domain) => signal_from(&domain, target),
        None => Ok(()),
    }
}

/// The domain that a file's owner is signalled from later
/// (`hook_file_set_fowner`): that of `task`, if it is kept to itself.
pub(crate) fn signal_domain(task: u64) -> Option<Arc<Domain>> {
    domain_that(task, |handled| handled.scope & scope::SIGNAL != 0)
}

/// `hook_file_send_sigiotask`: may a signal be sent from `domain` to `target`?
/// Called from wakers, which may run in an interrupt.
pub(crate) fn signal_from(domain: &Domain, target: u64) -> Result<(), i64> {
    let scoped = |to: Option<&Arc<Domain>>| domain.is_scoped_from(to, scope::SIGNAL);
    if crate::cred::with_landlock(target, scoped) {
        Err(EPERM)
    } else {
        Ok(())
    }
}

/// `hook_ptrace_access_check` and `hook_ptrace_traceme`: a tracer can make its
/// tracee do anything, so the tracee must not be allowed more than the tracer.
pub(crate) fn may_trace(tracer: u64, tracee: u64) -> bool {
    domain_of(tracer)
        .is_none_or(|domain| crate::cred::with_landlock(tracee, |tracee| domain.contains(tracee)))
}

/// Whether `task` binds or connects.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum TcpAction {
    Bind,
    Connect,
}

/// `current_check_access_socket`: may `task` do this with `socket`? `addr` is
/// the address as the caller passed it.
pub(crate) fn tcp_socket(
    task: u64,
    socket: &crate::socket::SocketFile,
    addr: &crate::socket::SockAddr,
    action: TcpAction,
) -> Result<(), i64> {
    use crate::socket::{AF_INET, AF_INET6, AF_UNSPEC, SOCK_STREAM};
    const IPPROTO_TCP: u32 = 6;
    // Without `sa_family`: `sockaddr_in`, and `SIN6_LEN_RFC2133`.
    const SIN_BODY: usize = 14;
    const SIN6_BODY: usize = 22;
    // `sk_is_tcp`.
    let family = socket.family();
    if !matches!(family, AF_INET | AF_INET6)
        || socket.kind != SOCK_STREAM
        || !matches!(socket.protocol, 0 | IPPROTO_TCP)
    {
        return Ok(());
    }
    let request = match action {
        TcpAction::Bind => access_net::BIND_TCP,
        TcpAction::Connect => access_net::CONNECT_TCP,
    };
    let Some(domain) = domain_that(task, |handled| handled.net & request != 0) else {
        return Ok(());
    };
    match addr.family {
        // Ends the connection, which is always allowed.
        AF_UNSPEC if action == TcpAction::Connect => return Ok(()),
        // `__inet_bind` takes AF_UNSPEC with INADDR_ANY for AF_INET.
        AF_UNSPEC if family == AF_INET => {
            if addr.body.len() < SIN_BODY {
                return Err(EINVAL);
            }
            if addr.body[2..6] != [0; 4] {
                return Err(EAFNOSUPPORT);
            }
        }
        AF_UNSPEC if addr.body.len() < SIN6_BODY => return Err(EINVAL),
        AF_UNSPEC => return Err(EAFNOSUPPORT),
        AF_INET if addr.body.len() < SIN_BODY => return Err(EINVAL),
        AF_INET6 if addr.body.len() < SIN6_BODY => return Err(EINVAL),
        AF_INET | AF_INET6 => {}
        _ => return Ok(()),
    }
    if addr.family != family && addr.family != AF_UNSPEC {
        return Err(EINVAL);
    }
    let port = u16::from_be_bytes([addr.body[0], addr.body[1]]);
    let allowed = domain
        .layers()
        .filter(|layer| layer.handled.net & request != 0)
        .all(|layer| {
            layer
                .rules
                .ports
                .get(&port)
                .is_some_and(|allowed| allowed & request != 0)
        });
    if allowed {
        Ok(())
    } else {
        Err(EACCES)
    }
}

/// `is_masked_device_ioctl`: the commands that the VFS answers itself, which a
/// device that was opened without [`access_fs::IOCTL_DEV`] still takes.
pub(crate) fn device_ioctl_always_allowed(cmd: u32) -> bool {
    const FIOCLEX: u32 = 0x5451;
    const FIONCLEX: u32 = 0x5450;
    const FIONBIO: u32 = 0x5421;
    const FIOASYNC: u32 = 0x5452;
    const FIOQSIZE: u32 = 0x5460;
    const FIFREEZE: u32 = 0xc004_5877;
    const FITHAW: u32 = 0xc004_5878;
    const FS_IOC_FIEMAP: u32 = 0xc020_660b;
    const FIGETBSZ: u32 = 0x2;
    const FICLONE: u32 = 0x4004_9409;
    const FICLONERANGE: u32 = 0x4020_940d;
    const FIDEDUPERANGE: u32 = 0xc018_9436;
    const FS_IOC_GETFSUUID: u32 = 0x8011_1500;
    const FS_IOC_GETFSSYSFSPATH: u32 = 0x8081_1501;
    matches!(
        cmd,
        FIOCLEX
            | FIONCLEX
            | FIONBIO
            | FIOASYNC
            | FIOQSIZE
            | FIFREEZE
            | FITHAW
            | FS_IOC_FIEMAP
            | FIGETBSZ
            | FICLONE
            | FICLONERANGE
            | FIDEDUPERANGE
            | FS_IOC_GETFSUUID
            | FS_IOC_GETFSSYSFSPATH
    )
}
