// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Mount propagation: `fs/pnode.c`, and the parts of `fs/namespace.c` that
//! attach, move and detach mounts through it.
//!
//! A mount is in one of the states `Documentation/filesystems/
//! sharedsubtree.rst` names. *Shared*: it belongs to a peer group, and a
//! mount or unmount below any member happens below all of them. *Slave*: it
//! receives what happens below its master group and sends nothing back.
//! *Shared and slave*: a peer group that receives from another one.
//! *Private*: neither. *Unbindable*: private, and refused as the source of a
//! bind mount.
//!
//! Linux links the mounts themselves (`mnt_share`, `mnt_slave`). Here a group
//! is an object of its own, [`PeerGroup`], and each mount holds a membership
//! in it: the mount tables are vectors of values, and a group reaches across
//! the tables of many namespaces. What Linux does by relinking follows from
//! the membership count — `do_make_slave` hands the slaves of a group's last
//! member to that group's own master, which is what [`live`] answers.
//!
//! Every change to the shape or propagation of what is in a mount table is
//! made under [`topology`], a lock that sleeps, as Linux makes it under
//! `namespace_sem`: `fs.mount-max` lets a namespace have 100000 mounts, and the
//! work lists of an operation are as long. A propagated copy
//! needs its mountpoint resolved in the mount that receives it, which may
//! wait for a filesystem that mounts something itself, so an attach surveys the
//! receivers, prepares their copies with the lock released, and commits only if
//! a second survey under the lock still finds the same receivers.
//!
//! What a mount namespace of another user namespace gets, in its first copy or
//! by propagation, is locked (`lock_mnt_tree`, [`mnt_flags::LOCKED`]): the
//! mounts of a tree stay on each other and keep their restrictions there.
//!
//! LINUX-GAP: two mounts of a filesystem show the same directory where their
//! `show_root` strings say so. Linux compares dentries, so there a bind still
//! receives after its root directory is renamed; here it does not.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::ops::Range;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use narf_capabilities::{Cap, Write};
use narf_lib::mutex::{SharedMutex, SharedMutexGuard};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbArc;

use crate::{
    alloc_mount_id, attach_child_dentry, attach_index, build_bind_fs, build_clone_fs,
    covering_index, is_same_on_top, mnt_flags, mount_covers_path, mount_module_pins,
    move_mount_tree, note_mnt_flags, notify_mount_change, path_is_proper_descendant, pathwalk,
    private_mount_namespaces, sb_flags, super_active, super_owner, Dentry, FsError, FsInstance,
    MntPropagation, Mount, MountNamespace, MountPoint, Placement, VfsRegistry, REGISTRY,
};

/// `namespace_sem`: serialises changes to mount topology and propagation
/// across every mount table. Taken before a table's own lock. Nothing that
/// waits for a filesystem runs under it.
static TOPOLOGY: SharedMutex<()> = SharedMutex::new(());

/// `namespace_lock`: it sleeps while another has it.
#[track_caller]
pub(crate) fn topology() -> SharedMutexGuard<'static, ()> {
    crate::sync_wait::lock_sleeping(&TOPOLOGY)
}

/// `mnt_group_ida`. Ids start at 1: 0 is "in no group".
static NEXT_GROUP_ID: AtomicU64 = AtomicU64::new(1);

/// Surveys an attach repeats while the receivers keep changing under it. A
/// receiver that appears after the last one does not get a copy.
const SURVEYS: usize = 16;

/// `mnt_group_id` and the mounts that carry it.
#[derive(Debug)]
struct PeerGroup {
    id: u64,
    /// The group this one receives from (`mnt_master` of its members). Read
    /// it with [`PeerGroup::master`], which skips groups that emptied.
    master: IrqSafeSpinLock<Option<Arc<PeerGroup>>>,
    /// Mounts in the group, detached ones included.
    members: AtomicUsize,
}

impl PeerGroup {
    fn new(master: Option<Arc<PeerGroup>>) -> Arc<Self> {
        // Let go of the empty groups above the master now, or a mount made
        // slave and shared again and again keeps each group it ever had.
        if let Some(master) = &master {
            master.master();
        }
        Arc::new(Self {
            id: NEXT_GROUP_ID.fetch_add(1, Ordering::Relaxed),
            master: IrqSafeSpinLock::new(master),
            members: AtomicUsize::new(0),
        })
    }

    /// Whether a mount is in the group. One that empties stays empty: a
    /// membership is only ever copied from another one.
    fn has_members(&self) -> bool {
        self.members.load(Ordering::Acquire) != 0
    }

    /// The nearest group above this one that has a member. The empty ones
    /// passed on the way are unlinked, so that a chain is never longer than
    /// the groups that emptied since it was last read.
    fn master(&self) -> Option<Arc<PeerGroup>> {
        let mut next = self.master.lock().clone()?;
        if next.has_members() {
            return Some(next);
        }
        let above = loop {
            let master = next.master.lock().clone();
            match master {
                Some(group) if !group.has_members() => next = group,
                above => break above,
            }
        };
        let passed = core::mem::replace(&mut *self.master.lock(), above.clone());
        drop(passed);
        above
    }
}

/// Dropping a group can drop its master, and so on up: taken one at a time,
/// since the chain is as long as userspace made it.
impl Drop for PeerGroup {
    fn drop(&mut self) {
        let mut next = self.master.lock().take();
        while let Some(group) = next.and_then(Arc::into_inner) {
            next = group.master.lock().take();
            // Nothing in it owns anything any more, and dropping it would
            // come back here.
            core::mem::forget(group);
        }
    }
}

/// `group`, or the nearest group above it that still has a member. A group
/// without members propagates nothing, and its slaves belong to its master.
fn live(group: Option<&Arc<PeerGroup>>) -> Option<Arc<PeerGroup>> {
    let group = group?;
    if group.has_members() {
        return Some(Arc::clone(group));
    }
    group.master()
}

/// One mount's place in a peer group.
#[derive(Debug)]
struct Membership(Arc<PeerGroup>);

impl Membership {
    fn join(group: Arc<PeerGroup>) -> Self {
        group.members.fetch_add(1, Ordering::AcqRel);
        Self(group)
    }
}

impl Clone for Membership {
    fn clone(&self) -> Self {
        Self::join(Arc::clone(&self.0))
    }
}

impl Drop for Membership {
    fn drop(&mut self) {
        self.0.members.fetch_sub(1, Ordering::AcqRel);
    }
}

/// A mount's propagation state. A clone is what `clone_mnt` gives a copy of
/// the mount: a peer where the original is shared, a slave of the same master
/// where it is a slave.
#[derive(Clone, Debug, Default)]
pub struct MountPropagation {
    /// Set while the mount is shared.
    peer: Option<Membership>,
    /// The master of a mount that is not shared. A shared mount's is its
    /// group's.
    master: Option<Arc<PeerGroup>>,
    /// `MNT_UNBINDABLE`.
    unbindable: bool,
    /// Where on this mount a copy was left out ([`Survey::spare_roots`]), and
    /// the superblock it would have been of: what is mounted there is not that
    /// copy, and stays when the original is unmounted.
    left_out: crate::tcb_map::TcbMap<crate::tcb_map::ArenaString, usize>,
}

impl MountPropagation {
    /// `mnt_group_id`, or 0 for a mount that is not shared.
    pub fn group_id(&self) -> u64 {
        self.peer.as_ref().map_or(0, |peer| peer.0.id)
    }

    /// `IS_MNT_SHARED`.
    pub fn is_shared(&self) -> bool {
        self.peer.is_some()
    }

    /// `IS_MNT_UNBINDABLE`.
    pub fn is_unbindable(&self) -> bool {
        self.unbindable
    }

    /// `mnt_master`.
    fn master(&self) -> Option<Arc<PeerGroup>> {
        match &self.peer {
            Some(peer) => peer.0.master(),
            None => live(self.master.as_ref()),
        }
    }

    /// The nearest group whose mounts and unmounts reach this mount: its own
    /// when it is shared, else its master.
    fn source(&self) -> Option<Arc<PeerGroup>> {
        match &self.peer {
            Some(peer) => Some(Arc::clone(&peer.0)),
            None => self.master(),
        }
    }

    /// Whether this is the same state as `other`.
    fn is_like(&self, other: &Self) -> bool {
        let of = |state: &Self| {
            let master = state.master().map_or(0, |group| group.id);
            (state.group_id(), master, state.unbindable)
        };
        of(self) == of(other)
    }

    /// `change_mnt_propagation`.
    pub fn change(&mut self, kind: MntPropagation) {
        if kind == MntPropagation::Shared {
            if self.peer.is_none() {
                self.peer = Some(Membership::join(PeerGroup::new(self.master())));
                self.master = None;
            }
            self.unbindable = false;
            return;
        }
        // `do_make_slave`: a mount that leaves a group with other members
        // becomes their slave; the last one keeps the group's own master.
        if let Some(peer) = self.peer.take() {
            let group = Arc::clone(&peer.0);
            drop(peer);
            self.master = live(Some(&group));
        }
        if kind != MntPropagation::Slave {
            self.master = None;
            self.unbindable = kind == MntPropagation::Unbindable;
        }
    }

    /// The state of a copy in a namespace of another user namespace
    /// (`CL_SHARED_TO_SLAVE`): it still receives from a shared mount, and
    /// nothing done to it reaches the original.
    pub(crate) fn for_other_user_ns(&self) -> Self {
        match &self.peer {
            Some(peer) => Self {
                peer: None,
                master: Some(Arc::clone(&peer.0)),
                unbindable: self.unbindable,
                left_out: self.left_out.clone(),
            },
            None => self.clone(),
        }
    }

    /// The state of another mount like this one. What was left out on this
    /// one says nothing of what is mounted on the other.
    fn copied(&self) -> Self {
        Self {
            left_out: crate::tcb_map::TcbMap::new(),
            ..self.clone()
        }
    }

    /// `clone_mnt(CL_SLAVE)` of a shared mount, with `CL_MAKE_SHARED` when
    /// `shared`.
    fn slave(&self, shared: bool) -> Self {
        let master = self.peer.as_ref().map(|peer| Arc::clone(&peer.0));
        if shared {
            Self {
                peer: Some(Membership::join(PeerGroup::new(master))),
                master: None,
                unbindable: false,
                left_out: crate::tcb_map::TcbMap::new(),
            }
        } else {
            Self {
                peer: None,
                master,
                unbindable: false,
                left_out: crate::tcb_map::TcbMap::new(),
            }
        }
    }
}

/// What `/proc/<pid>/mountinfo` and `statmount(2)` report of a mount's
/// propagation. An id of 0 is "none".
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PropagationInfo {
    /// `shared:N`.
    pub shared: u64,
    /// `master:N`.
    pub master: u64,
    /// The nearest group above that has a member the reader can see
    /// (`get_dominating_id`): `propagate_from:N` where it is not the master.
    pub dominating: u64,
    /// `unbindable`.
    pub unbindable: bool,
}

impl PropagationInfo {
    /// `mount`'s, to a reader who can see mounts of the groups `visible`
    /// ([`visible_groups`]).
    pub(crate) fn of(mount: &Mount, visible: &BTreeSet<u64>) -> Self {
        let state = &mount.propagation;
        let master = state.master();
        let mut dominating = master.clone();
        while let Some(group) = dominating.take_if(|group| !visible.contains(&group.id)) {
            dominating = group.master();
        }
        let id = |group: Option<Arc<PeerGroup>>| group.map_or(0, |group| group.id);
        Self {
            shared: state.group_id(),
            master: id(master),
            dominating: id(dominating),
            unbindable: state.unbindable,
        }
    }
}

/// The peer groups with a mount among `mounts` that a reader whose root is
/// `root` can reach (`get_peer_under_root`).
pub(crate) fn visible_groups(mounts: &[&Mount], root: &str) -> BTreeSet<u64> {
    mounts
        .iter()
        .filter(|mount| mount.is_shared() && mount_covers_path(root, &mount.path))
        .map(|mount| mount.group_id())
        .collect()
}

/// The optional fields of a mountinfo row (`show_mountinfo`), separated by
/// spaces.
impl fmt::Display for PropagationInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let propagate_from = if self.dominating == self.master {
            0
        } else {
            self.dominating
        };
        let mut separator = "";
        for (name, id) in [
            ("shared", self.shared),
            ("master", self.master),
            ("propagate_from", propagate_from),
        ] {
            if id != 0 {
                write!(f, "{separator}{name}:{id}")?;
                separator = " ";
            }
        }
        if self.unbindable {
            write!(f, "{separator}unbindable")?;
        }
        Ok(())
    }
}

/// One mount of a tree that is not attached: a recursive bind on its way to
/// its target, or a detached mount object.
#[derive(Clone)]
pub struct TreeMount {
    /// Where it is relative to the tree's root: empty for the root itself,
    /// else `/`-led.
    pub path: String,
    pub fs: TcbArc<dyn FsInstance>,
    /// `MNT_*`, locks included. The root is not [`mnt_flags::LOCKED`].
    pub flags: u64,
    /// `mnt_devname`.
    pub devname: Option<Arc<str>>,
    pub propagation: MountPropagation,
    /// Keeps the superblock active, if it is already: a filesystem that was
    /// never mounted becomes active with its first mount.
    pub active: Option<TcbArc<super_active::SuperActive>>,
}

impl fmt::Debug for TreeMount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TreeMount")
            .field("path", &self.path)
            .field("fs", &self.fs.name())
            .field("propagation", &self.propagation)
            .finish_non_exhaustive()
    }
}

/// The directories of proc and sysfs that are there to be mounted on
/// (`proc_create_mount_point`, `sysfs_create_mount_point`): what is mounted
/// there counts as hiding nothing.
///
/// LINUX-GAP: Linux asks the inode, which these functions make one of an always
/// empty directory (`is_empty_dir_inode`). Here such a directory is known by
/// its path in either filesystem, whatever is in it.
const EMPTY_DIRS: &[&str] = &[
    "/firmware/efi/efivars",
    "/fs/bpf",
    "/fs/cgroup",
    "/fs/fuse/connections",
    "/fs/nfsd",
    "/fs/pstore",
    "/fs/resctrl",
    "/fs/selinux",
    "/fs/smackfs",
    "/kernel/config",
    "/kernel/debug",
    "/kernel/security",
    "/kernel/tracing",
    "/sys/fs/binfmt_misc",
];

/// What [`VfsRegistry::clone_mount_tree`] copies a mount for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloneFor {
    /// A bind mount: the source directory is asked of its filesystem, whose
    /// error is reported.
    Bind,
    /// `open_tree(OPEN_TREE_CLONE)`: the source is taken from the dentry
    /// cache.
    Detached,
    /// A walk that leaves a detached mount through an absolute symbolic link, or
    /// `open_tree` without `OPEN_TREE_CLONE`. It stands for the place itself, so
    /// unbindable mounts are there as well.
    Walk,
}

/// A mount an unmount would take from a mount table other than, or elsewhere
/// in, the one it is asked of.
#[derive(Clone, Debug)]
pub struct PropagatedMount {
    /// The namespace it is in; `None` for the initial one's registry.
    pub namespace: Option<Arc<MountNamespace>>,
    /// Whether that is the namespace the unmount is asked of.
    pub own: bool,
    pub path: String,
    pub id: u64,
}

// ── Mount trees in an attachment-ordered table ─────────────────────

/// The mount each entry is attached on: the nearest earlier entry covering
/// its mountpoint, which is the parent mountinfo reports.
fn parent_index(mounts: &[Mount], index: usize) -> Option<usize> {
    let path = &mounts[index].path;
    mounts[..index]
        .iter()
        .rposition(|candidate| mount_covers_path(&candidate.path, path))
}

/// [`parent_index`] of every entry of a tree or table whose mounts are at
/// `paths`, in attachment order. The root of a detached tree is at `""`.
pub(crate) fn parents<'a>(paths: impl Iterator<Item = &'a str>) -> Vec<Option<usize>> {
    let mut latest: BTreeMap<&str, usize> = BTreeMap::new();
    paths
        .enumerate()
        .map(|(index, path)| {
            let above = path.match_indices('/').map(|(end, _)| &path[..end]);
            let parent = (above.chain(["/", path]))
                .filter_map(|covering| latest.get(covering).copied())
                .max();
            latest.insert(path, index);
            parent
        })
        .collect()
}

/// [`parents`] of a mount table.
fn table_parents(mounts: &[Mount]) -> Vec<Option<usize>> {
    parents(mounts.iter().map(|mount| mount.path.as_str()))
}

/// Make each of the `new` entries of `mounts` the parent of the later ones that
/// are now attached on it: those a [`Placement::Beneath`] slid it under.
///
/// They were attached elsewhere, or on nothing: /dev and /tmp are mounted
/// before the root is. A walk finds a mount by its parent, so it would not find
/// a second one at /tmp, stacked on a first that has none. Their mountpoints
/// are in another filesystem, or absent, and a walk looks those up by path.
fn adopt(mounts: &mut [Mount], new: Range<usize>, displaced: &mut Vec<TcbArc<Dentry>>) {
    if new.end == mounts.len() {
        return;
    }
    let parents = table_parents(mounts).into_iter().enumerate();
    for (index, parent) in parents.skip(new.end) {
        if let Some(parent) = parent.filter(|parent| new.contains(parent)) {
            mounts[index].parent = Some(mounts[parent].id);
            displaced.extend(mounts[index].mountpoint.take());
        }
    }
}

/// The mount a walk reaches at `path`, if `path` is its root: `None` also for
/// a mount that a later one over an ancestor hides.
fn mounted_at(mounts: &[Mount], path: &str) -> Option<usize> {
    covering_index(mounts, path).filter(|&index| mounts[index].path == path)
}

/// [`subtree`] of the entry `root` of a mount table.
pub(crate) fn subtree_of(mounts: &[Mount], root: usize) -> Vec<usize> {
    subtree(&table_parents(mounts), root)
}

/// The entry at `root` and every mount below it, in table order, given the
/// table's [`parents`].
fn subtree(parents: &[Option<usize>], root: usize) -> Vec<usize> {
    let mut inside = alloc::vec![root];
    for (index, parent) in parents.iter().enumerate().skip(root + 1) {
        if parent.is_some_and(|parent| inside.binary_search(&parent).is_ok()) {
            inside.push(index);
        }
    }
    inside
}

/// `path` relative to `base`: empty for `base` itself, else `/`-led.
fn below<'a>(path: &'a str, base: &str) -> Option<&'a str> {
    if path == base {
        Some("")
    } else if base == "/" {
        path.starts_with('/').then_some(path)
    } else {
        path.strip_prefix(base).filter(|rest| rest.starts_with('/'))
    }
}

/// `path` without the slashes a caller may leave at its end: the tables hold
/// none, and `/mnt/` would not be found at `/mnt`.
fn trim_path(path: &str) -> &str {
    match path.trim_end_matches('/') {
        "" if path.starts_with('/') => "/",
        trimmed => trimmed,
    }
}

/// A mount of a tree or table, as [`copied_mounts`] looks at it.
#[derive(Clone, Copy, Debug)]
pub struct TreeEntry<'a> {
    pub path: &'a str,
    pub unbindable: bool,
    /// [`mnt_flags::LOCKED`].
    pub locked: bool,
}

/// The mounts a clone rooted at `path` copies, as indices into `mounts`, a
/// tree's or table's mounts in attachment order. `source` is the mount `path`
/// is on: the only one, unless the clone is `recursive` (`copy_tree`). Then an
/// unbindable mount below it is left out with whatever is on it, and so is a
/// mount another one hides from `path`.
///
/// No mount that is locked to its parent is left out below `path`:
/// `InvalidData` for a clone that is not recursive (`has_locked_children`),
/// `OperationNotPermitted` for one that is unbindable.
pub fn copied_mounts(
    mounts: &[TreeEntry<'_>],
    source: usize,
    path: &str,
    recursive: bool,
) -> Result<Vec<usize>, FsError> {
    let mut copied = alloc::vec![source];
    let parents = parents(mounts.iter().map(|mount| mount.path));
    for (index, parent) in parents.into_iter().enumerate().skip(source + 1) {
        let mount = &mounts[index];
        let is_on_copied = parent.is_some_and(|parent| copied.binary_search(&parent).is_ok());
        if !is_on_copied || below(mount.path, path).is_none() {
            continue;
        }
        if recursive && !mount.unbindable {
            copied.push(index);
        } else if mount.locked {
            return Err(if recursive {
                FsError::OperationNotPermitted
            } else {
                FsError::InvalidData
            });
        }
    }
    Ok(copied)
}

/// `base` with the relative path `rel` (see [`below`]) under it.
fn join(base: &str, rel: &str) -> String {
    if rel.is_empty() {
        String::from(base)
    } else if base == "/" {
        String::from(rel)
    } else {
        alloc::format!("{base}{rel}")
    }
}

/// The dentry at `rel` below `root`, where `fs` is to be attached: `None`
/// when a component cannot be resolved. See
/// [`VfsRegistry::mountpoint_for_attach`].
pub(crate) fn graft_dentry(
    root: TcbArc<Dentry>,
    rel: &str,
    fs: &dyn FsInstance,
) -> Option<TcbArc<Dentry>> {
    let mut components = rel.split('/').filter(|c| !c.is_empty()).peekable();
    let mut current = root;
    while let Some(component) = components.next() {
        let leaf = components.peek().is_none();
        let child = attach_child_dentry(&current, component, leaf.then_some(fs))?;
        if !leaf && child.directory().is_none() {
            return None;
        }
        current = child;
    }
    Some(current)
}

/// A mountpoint on a shared mount: the group that sends what happens there,
/// and where it is inside the filesystem, which names the same directory in
/// every mount of it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Site {
    group: u64,
    at: String,
}

/// The site of `path` on `parent`, if `parent` propagates.
fn site_on(parent: &Mount, path: &str) -> Option<Site> {
    let group = parent.group_id();
    if group == 0 {
        return None;
    }
    Some(Site {
        group,
        at: join(&parent.fs.show_root(), below(path, &parent.path)?),
    })
}

/// Where a peer group is below the one an operation happens in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Reach {
    /// Groups between them, this one included.
    depth: usize,
    /// The next group up; `None` for the operation's own.
    above: Option<u64>,
}

/// The groups that receive from one group. Each group's masters are walked
/// once, however many mounts and groups are below them.
struct Reached(BTreeMap<u64, Option<Reach>>);

impl Reached {
    fn from(group: u64) -> Self {
        let origin = Reach {
            depth: 0,
            above: None,
        };
        Self(BTreeMap::from([(group, Some(origin))]))
    }

    /// Whether `group` receives from the origin, or is it.
    fn contains(&mut self, group: &Arc<PeerGroup>) -> bool {
        let mut passed = Vec::new();
        let mut next = Some(Arc::clone(group));
        let mut above = loop {
            let Some(group) = next else {
                break None;
            };
            if let Some(known) = self.0.get(&group.id) {
                break known.map(|reach| (group.id, reach.depth));
            }
            passed.push(group.id);
            next = group.master();
        };
        for id in passed.into_iter().rev() {
            let reach = above.map(|(group, depth)| Reach {
                depth: depth + 1,
                above: Some(group),
            });
            self.0.insert(id, reach);
            above = reach.map(|reach| (id, reach.depth));
        }
        above.is_some()
    }
}

/// The root directories of the tasks in the mount namespaces with these
/// tables, as paths in each. Installed by the crate that keeps the tasks.
type TaskRootHook = fn(&[&VfsRegistry]) -> Vec<BTreeSet<String>>;
static TASK_ROOT_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Install the callback that lists task roots. It is called with no lock held.
pub fn install_task_root_hook(hook: TaskRootHook) {
    TASK_ROOT_HOOK.store(hook as usize, Ordering::Release);
}

/// The root directories of the tasks in the namespaces with these tables
/// (`chroot`, `pivot_root`, or a first process started on the installed
/// system's root), besides `/`.
fn task_roots(registries: &[&VfsRegistry]) -> Vec<BTreeSet<String>> {
    let raw = TASK_ROOT_HOOK.load(Ordering::Acquire);
    if raw == 0 || registries.is_empty() {
        return alloc::vec![BTreeSet::new(); registries.len()];
    }
    // SAFETY: `install_task_root_hook` stores only values of this type.
    let hook: TaskRootHook = unsafe { core::mem::transmute(raw) };
    hook(registries)
}

/// A mount table taking part in one operation.
#[derive(Debug)]
enum Table {
    /// The one the operation is asked of.
    Own,
    /// The initial namespace's.
    Global,
    Private(Arc<MountNamespace>),
}

impl Table {
    fn registry<'a>(&'a self, own: &'a VfsRegistry) -> &'a VfsRegistry {
        match self {
            Self::Own => own,
            Self::Global => &REGISTRY,
            Self::Private(ns) => ns.store(),
        }
    }
}

/// Every live mount table, `own` first. The caller drops the result with no
/// lock held: it may hold a namespace's last reference by then.
fn tables(own: &VfsRegistry) -> Vec<Table> {
    let mut all = alloc::vec![Table::Own];
    if !core::ptr::eq(own, &REGISTRY) {
        all.push(Table::Global);
    }
    for ns in private_mount_namespaces() {
        // `own`'s namespace is held by the caller, so this is not its last
        // reference.
        if !core::ptr::eq(ns.store(), own) {
            all.push(Table::Private(ns));
        }
    }
    all
}

// ── Attach: `attach_recursive_mnt` + `propagate_mnt` ───────────────

/// Where a tree is going.
#[derive(Clone, Copy)]
enum Graft<'a> {
    /// A tree of `mounts` mounts that is not attached anywhere.
    New {
        placement: Placement,
        mounts: usize,
        /// Whether one of them is unbindable.
        unbindable: bool,
    },
    /// The tree at this path of the same table.
    Move(&'a str),
}

/// A mount that gets a copy of what is attached.
struct Receiver {
    /// Index into [`Survey::tables`].
    table: usize,
    mount: u64,
    path: String,
    shared: bool,
    /// [`MountPropagation::source`]: its own group when `shared`, else its
    /// master.
    group: u64,
    /// The mountpoint relative to this mount.
    rel: String,
    root: TcbArc<Dentry>,
    /// Whether something is mounted at the mountpoint: the copy goes beneath
    /// it.
    covered: bool,
    /// [`Survey::spare_roots`].
    spared: bool,
}

/// What an attach found under [`topology`].
struct Survey {
    tables: Vec<Table>,
    /// `dest_mnt`.
    parent: Option<u64>,
    /// Set when `dest_mnt` is shared.
    site: Option<Site>,
    receivers: Vec<Receiver>,
    /// The groups that receive from the site's.
    groups: BTreeMap<u64, Reach>,
    /// A move's mounts, root first: their ids, and a copy of each with its
    /// path made relative to the root.
    moving: Vec<(u64, Mount)>,
    /// Whether a table would hold more than `fs.mount-max` mounts
    /// (`count_mounts`).
    full: bool,
}

impl Survey {
    fn matches(&self, other: &Self) -> bool {
        self.parent == other.parent
            && self.site == other.site
            && self.receivers.len() == other.receivers.len()
            && (self.receivers.iter().zip(&other.receivers)).all(|(a, b)| {
                (a.mount, a.shared, a.group) == (b.mount, b.shared, b.group)
                    && (&a.rel, a.covered) == (&b.rel, b.covered)
                    && a.path == b.path
            })
            && self.groups == other.groups
            && self.moving.len() == other.moving.len()
            && (self.moving.iter().zip(&other.moving)).all(|((a, moved), (b, other))| {
                a == b && moved.propagation.is_like(&other.propagation)
            })
    }

    /// The state each mount of the source tree has once attached:
    /// `invent_group_ids` and `set_mnt_shared` under a shared mount,
    /// unchanged under any other.
    fn states<'a>(
        &self,
        source: impl Iterator<Item = &'a MountPropagation>,
    ) -> Vec<MountPropagation> {
        source
            .cloned()
            .map(|mut state| {
                if self.site.is_some() {
                    state.change(MntPropagation::Shared);
                }
                state
            })
            .collect()
    }

    /// Leave out the receivers where the copy would cover a task's root
    /// directory. Called with no lock held.
    ///
    /// LINUX-GAP: Linux mounts those copies as well. No walk of such a task
    /// starts above its root, so the copy shows in mountinfo and hides
    /// nothing from it. A table looks a path up by name, where the copy would
    /// cover everything the task can reach. A root that is a directory below
    /// the mountpoint is covered all the same: leaving the copy out would
    /// hide the mount from every other task.
    fn spare_roots(&mut self, own: &VfsRegistry) {
        let uncovered = self.receivers.iter().filter(|receiver| !receiver.covered);
        let tables: BTreeSet<usize> = uncovered.map(|receiver| receiver.table).collect();
        let entered: Vec<(usize, &VfsRegistry)> = tables
            .into_iter()
            .map(|table| (table, self.tables[table].registry(own)))
            .filter(|(_, registry)| registry.entered())
            .collect();
        let registries: Vec<&VfsRegistry> = entered.iter().map(|(_, table)| *table).collect();
        let roots: BTreeMap<usize, BTreeSet<String>> = (entered.iter().map(|(table, _)| *table))
            .zip(task_roots(&registries))
            .collect();
        for receiver in self.receivers.iter_mut().filter(|r| !r.covered) {
            let at = join(&receiver.path, &receiver.rel);
            receiver.spared = at == "/"
                || match roots.get(&receiver.table) {
                    Some(roots) => roots.contains(&at),
                    // A namespace `unshare` or `clone` has only just copied:
                    // the task it is for may have its root on this mount.
                    None => receiver.rel.is_empty(),
                };
        }
    }

    /// `propagate_mnt`: a copy of the source tree for each receiver, with
    /// paths relative to it. `states` are the source's ([`Self::states`]).
    fn copies(
        &self,
        source: &[&Mount],
        paths: &[String],
        states: &[MountPropagation],
    ) -> Vec<Vec<Mount>> {
        let mut copies: Vec<Vec<Mount>> = self.receivers.iter().map(|_| Vec::new()).collect();
        let Some(site) = &self.site else {
            return copies;
        };
        let parents = parents(paths.iter().map(String::as_str));
        // A group's copies form the group its slaves' copies are slaves of,
        // so the groups nearest the source go first, and a group's members
        // before the slaves it has outside any group.
        let mut order: Vec<usize> = (0..self.receivers.len()).collect();
        order.sort_by_key(|&index| {
            let receiver = &self.receivers[index];
            let depth = self.groups.get(&receiver.group).map(|reach| reach.depth);
            (depth, !receiver.shared)
        });
        let mut by_group: BTreeMap<u64, Vec<MountPropagation>> = BTreeMap::new();
        by_group.insert(
            site.group,
            states.iter().map(MountPropagation::copied).collect(),
        );
        for index in order {
            let receiver = &self.receivers[index];
            if receiver.spared {
                continue;
            }
            let peers = by_group.get(&receiver.group).filter(|_| receiver.shared);
            let copied: Vec<MountPropagation> = match peers {
                Some(peers) => peers.clone(),
                None => {
                    // The nearest master that got a copy; one whose mounts
                    // do not reach the mountpoint got none.
                    let mut from = by_group.get(&receiver.group);
                    let mut group = receiver.group;
                    while from.is_none() {
                        let reach = self.groups.get(&group).and_then(|reach| reach.above);
                        let Some(above) = reach else {
                            break;
                        };
                        group = above;
                        from = by_group.get(&group);
                    }
                    let slaves: Vec<MountPropagation> = (from.into_iter().flatten())
                        .map(|state| state.slave(receiver.shared))
                        .collect();
                    if receiver.shared {
                        by_group.insert(receiver.group, slaves.clone());
                    }
                    slaves
                }
            };
            let mut copy: Vec<Mount> = (source.iter().zip(paths).zip(copied))
                .map(|((mount, path), state)| {
                    let mut copy = mount.attached_copy(path.clone());
                    copy.propagation = state;
                    copy
                })
                .collect();
            for (child, parent) in parents.iter().enumerate().take(copy.len()) {
                if let Some(parent) = *parent {
                    copy[child].parent = Some(copy[parent].id);
                }
            }
            if let Some(root) = copy.first_mut() {
                root.parent = Some(receiver.mount);
                root.mountpoint = graft_dentry(
                    TcbArc::clone(&receiver.root),
                    &receiver.rel,
                    root.fs.as_ref(),
                );
            }
            copies[index] = copy;
        }
        copies
    }

    /// Put each receiver's copy in its table (`commit_tree`), locked where that
    /// is of another user namespace than `own` (`lock_mnt_tree`). Copies left
    /// behind are those whose receiver is gone. Dentries it displaces go to
    /// `displaced`, to be dropped with no lock held.
    fn commit(
        &self,
        own: &VfsRegistry,
        superblock: usize,
        copies: &mut [Vec<Mount>],
        displaced: &mut Vec<TcbArc<Dentry>>,
    ) {
        for (index, table) in self.tables.iter().enumerate() {
            if self.receivers.iter().all(|r| r.table != index) {
                continue;
            }
            let registry = table.registry(own);
            let receivers: BTreeMap<u64, &Receiver> = (self.receivers.iter())
                .filter(|receiver| receiver.table == index)
                .map(|receiver| (receiver.mount, receiver))
                .collect();
            let mut mounts = registry.table();
            for mount in mounts.iter_mut() {
                let Some(receiver) = receivers.get(&mount.id) else {
                    continue;
                };
                let left_out = &mut mount.propagation.left_out;
                if receiver.spared {
                    left_out.insert(
                        crate::tcb_map::ArenaString::copy_from_str(&receiver.rel),
                        superblock,
                    );
                } else {
                    left_out.remove(receiver.rel.as_str());
                }
            }
            let copies = (self.receivers.iter().zip(copies.iter_mut()))
                .filter(|(receiver, copy)| receiver.table == index && !copy.is_empty())
                .map(|(receiver, copy)| {
                    if registry.user_ns != own.user_ns {
                        lock_tree(copy);
                    }
                    (receiver, copy)
                });
            insert_copies(&mut mounts, copies, displaced);
            registry.publish_lookup_locked(&mounts);
            registry.mountinfo_generation.fetch_add(1, Ordering::AcqRel);
        }
    }
}

/// `lock_mnt_tree` of a tree on its way to a namespace of another user
/// namespace. Its root is not locked in place: what it is to cover can be seen
/// there already.
fn lock_tree(tree: &[Mount]) {
    for (index, mount) in tree.iter().enumerate() {
        let flags = mnt_flags::locked(mount.flags(), index != 0);
        mount.flags.store(flags, Ordering::Release);
    }
}

/// Attach each copy on its receiver. The table's order says what covers what,
/// so a copy goes after the mounts on its receiver below the mountpoint, which
/// it hides, and before anything that hides the receiver or the mountpoint. A
/// mount already at the mountpoint stays on top of the copy
/// (`mnt_change_mountpoint`).
fn insert_copies<'a>(
    mounts: &mut narf_lib::tcb_arena::TcbVec<Mount>,
    copies: impl Iterator<Item = (&'a Receiver, &'a mut Vec<Mount>)>,
    displaced: &mut Vec<TcbArc<Dentry>>,
) {
    let parents = table_parents(mounts);
    let by_id: BTreeMap<u64, usize> = (mounts.iter().enumerate())
        .map(|(index, mount)| (mount.id, index))
        .collect();
    // The mounts on each one, and the last entry of the tree below each one.
    let mut children: Vec<Vec<usize>> = alloc::vec![Vec::new(); mounts.len()];
    let mut last: Vec<usize> = (0..mounts.len()).collect();
    for (index, parent) in parents.iter().enumerate().rev() {
        if let Some(parent) = *parent {
            children[parent].push(index);
            last[parent] = last[parent].max(last[index]);
        }
    }
    let mut inserts: Vec<(usize, usize, Vec<Mount>)> = Vec::new();
    for (receiver, copy) in copies {
        let (Some(&at), Some(root)) = (by_id.get(&receiver.mount), copy.first()) else {
            continue;
        };
        let path = join(&mounts[at].path, &receiver.rel);
        let mut slot = at + 1;
        let mut cover = None;
        for &child in &children[at] {
            if mounts[child].path == path {
                cover = Some(child);
            } else if path_is_proper_descendant(&mounts[child].path, &path) {
                slot = slot.max(last[child] + 1);
            }
        }
        if let Some(cover) = cover {
            slot = slot.min(cover);
            let cover = &mut mounts[cover];
            cover.parent = Some(root.id);
            displaced.extend(cover.mountpoint.replace(TcbArc::clone(&root.root)));
        }
        for mount in copy.iter_mut() {
            mount.path = join(&path, &mount.path);
            note_mnt_flags(mount.flags());
        }
        inserts.push((slot, at, core::mem::take(copy)));
    }
    // Two copies go to one slot only where one receiver is in the tree on the
    // other, below that one's mountpoint: the outer copy hides the inner.
    inserts.sort_by_key(|(slot, at, _)| (*slot, core::cmp::Reverse(*at)));
    let added: usize = inserts.iter().map(|(_, _, copy)| copy.len()).sum();
    let mut inserts = inserts.into_iter().peekable();
    let mut merged = narf_lib::tcb_arena::TcbVec::new();
    merged.reserve(mounts.len() + added);
    for (index, mount) in core::mem::take(mounts).into_iter().enumerate() {
        while let Some((_, _, copy)) = inserts.next_if(|(slot, ..)| *slot <= index) {
            merged.extend(copy);
        }
        merged.push(mount);
    }
    merged.extend(inserts.flat_map(|(_, _, copy)| copy));
    *mounts = merged;
}

// ── Detach: `umount_tree` + `propagate_umount` ─────────────────────

/// The entries of one table an unmount takes: `victims`, and each mount at
/// one of `sites` on a mount that receives from there — unless something is
/// mounted on it that stays. A mount covering its root is no obstacle: it
/// moves down to the mountpoint, though that keeps the mount it is then on.
/// Each site comes with the superblock of what was unmounted there
/// ([`MountPropagation::left_out`]). A mount locked to its parent goes only if
/// that goes too (`handle_locked`).
///
/// This is `propagate_umount` since Linux 6.17. Before, the mount below one
/// that stays went as well, and what stayed moved to that one's mountpoint.
fn propagated_cut(mounts: &[Mount], victims: &[usize], sites: &[(Site, usize)]) -> Vec<usize> {
    if sites.is_empty() {
        return victims.to_vec();
    }
    let parents = table_parents(mounts);
    // The groups that receive what happens at each place there is a site.
    let mut places: BTreeMap<&str, Vec<(Reached, usize)>> = BTreeMap::new();
    for (site, superblock) in sites {
        let reached = places.entry(site.at.as_str()).or_default();
        reached.push((Reached::from(site.group), *superblock));
    }
    let is_victim = |index: usize| victims.binary_search(&index).is_ok();
    let mut cut: Vec<bool> = (0..mounts.len())
        .map(|index| {
            if is_victim(index) {
                return true;
            }
            let Some(parent) = parents[index].map(|parent| &mounts[parent]) else {
                return false;
            };
            let Some(group) = parent.propagation.source() else {
                return false;
            };
            let Some(rel) = below(&mounts[index].path, &parent.path) else {
                return false;
            };
            let at = join(&parent.fs.show_root(), rel);
            (places.get_mut(at.as_str())).is_some_and(|sites| {
                let own = mounts[index].fs.backing_identity();
                let left_out = parent.propagation.left_out.get(rel).copied();
                (sites.iter_mut()).any(|(site, superblock)| {
                    let is_copy = own == *superblock || left_out != Some(*superblock);
                    is_copy && site.contains(&group)
                })
            })
        })
        .collect();
    // Children come after their parents, so going backwards each mount's are
    // settled before it is.
    let mut held = alloc::vec![false; mounts.len()];
    let mut topped = alloc::vec![false; mounts.len()];
    for index in (0..mounts.len()).rev() {
        if held[index] && !is_victim(index) {
            cut[index] = false;
        }
        // It stays, or what is on its root does and takes its place.
        if !cut[index] || topped[index] {
            if let Some(parent) = parents[index] {
                if mounts[parent].path == mounts[index].path {
                    topped[parent] = true;
                } else {
                    held[parent] = true;
                }
            }
        }
    }
    // Now from each mount to what is on it, as one that stays keeps those that
    // are locked to it.
    for (index, parent) in parents.iter().enumerate() {
        let parent_stays = parent.is_some_and(|parent| !cut[parent]);
        if cut[index] && parent_stays && !is_victim(index) && mounts[index].is_locked() {
            cut[index] = false;
        }
    }
    (0..mounts.len()).filter(|&index| cut[index]).collect()
}

/// Take the entries `cut` out of `mounts`, deepest first, after moving each
/// mount left on a removed one's root down to that one's mountpoint. One left
/// elsewhere on a removed mount goes back to the mount below, where a walk finds
/// it by path: [`adopt`] gave it the removed one as its parent.
fn remove_cut(
    mounts: &mut narf_lib::tcb_arena::TcbVec<Mount>,
    cut: &[usize],
    displaced: &mut Vec<TcbArc<Dentry>>,
) -> Vec<Mount> {
    let gone: BTreeMap<u64, usize> = cut.iter().map(|&index| (mounts[index].id, index)).collect();
    for index in 0..mounts.len() {
        if cut.binary_search(&index).is_ok() {
            continue;
        }
        while let Some(parent) = mounts[index].parent {
            let Some(&gone) = gone.get(&parent) else {
                break;
            };
            let at_its_root = mounts[gone].path == mounts[index].path;
            let mountpoint = (mounts[gone].mountpoint.clone()).filter(|_| at_its_root);
            let parent = mounts[gone].parent;
            let moved = &mut mounts[index];
            displaced.extend(core::mem::replace(&mut moved.mountpoint, mountpoint));
            moved.parent = parent;
        }
    }
    let left = mounts.len() - cut.len();
    let mut removed = Vec::with_capacity(cut.len());
    let mut kept = narf_lib::tcb_arena::TcbVec::new();
    kept.reserve(left);
    for (index, mount) in core::mem::replace(mounts, kept).into_iter().enumerate() {
        if cut.binary_search(&index).is_ok() {
            removed.push(mount);
        } else {
            mounts.push(mount);
        }
    }
    removed.reverse();
    removed
}

impl VfsRegistry {
    /// What attaching a tree at `path` reaches. Called under [`topology`].
    fn survey(&self, path: &str, graft: Graft<'_>) -> Result<Survey, FsError> {
        let mut moving = Vec::new();
        let (parent, site) = {
            let mounts = self.table();
            let covers = |mount: &Mount| mount_covers_path(&mount.path, path);
            let parent = match graft {
                Graft::New {
                    placement,
                    unbindable,
                    ..
                } => {
                    let slot = attach_index(&mounts, path, placement);
                    let parent = mounts[..slot].iter().rposition(covers);
                    if unbindable && parent.is_some_and(|parent| mounts[parent].is_shared()) {
                        return Err(FsError::InvalidData);
                    }
                    parent
                }
                Graft::Move(source) => {
                    let top = mounted_at(&mounts, source).ok_or(FsError::NotFound)?;
                    // "... it should be detachable from parent".
                    if mounts[top].is_locked() {
                        return Err(FsError::InvalidData);
                    }
                    // "Don't move a mount residing in a shared parent."
                    if parent_index(&mounts, top).is_some_and(|parent| mounts[parent].is_shared()) {
                        return Err(FsError::InvalidData);
                    }
                    let tree = subtree(&table_parents(&mounts), top);
                    let inside = path == source || path_is_proper_descendant(path, source);
                    let parent = (0..mounts.len()).rev().find(|i| {
                        (inside || tree.binary_search(i).is_err()) && covers(&mounts[*i])
                    });
                    // "Don't move a mount tree containing unbindable mounts
                    // to a destination mount which is shared."
                    if parent.is_some_and(|parent| mounts[parent].is_shared())
                        && tree.iter().any(|&i| mounts[i].propagation.is_unbindable())
                    {
                        return Err(FsError::InvalidData);
                    }
                    // The target may not lie in the tree being moved.
                    if inside {
                        return Err(FsError::SymlinkLoop);
                    }
                    for index in tree {
                        let mount = &mounts[index];
                        let rel = below(&mount.path, source).unwrap_or("");
                        moving.push((mount.id, mount.attached_copy(String::from(rel))));
                    }
                    parent
                }
            };
            let parent = parent.map(|index| &mounts[index]);
            (
                parent.map(|mount| mount.id),
                parent.and_then(|mount| site_on(mount, path)),
            )
        };
        let mut survey = Survey {
            tables: Vec::new(),
            parent,
            site,
            receivers: Vec::new(),
            groups: BTreeMap::new(),
            moving,
            full: false,
        };
        // A moved mount is already counted in its own table.
        let (size, attached) = match graft {
            Graft::New { mounts, .. } => (mounts, mounts),
            Graft::Move(_) => (survey.moving.len(), 0),
        };
        let max = usize::try_from(crate::procfs::sys_fs::mount_max()).unwrap_or(usize::MAX);
        let Some(site) = &survey.site else {
            survey.full = attached != 0 && self.table().len().saturating_add(attached) > max;
            return Ok(survey);
        };
        let mut reached = Reached::from(site.group);
        survey.tables = tables(self);
        for (table, entry) in survey.tables.iter().enumerate() {
            let mounts = entry.registry(self).table();
            let latest: BTreeMap<&str, usize> = (mounts.iter().enumerate())
                .map(|(index, mount)| (mount.path.as_str(), index))
                .collect();
            let mut added = if table == 0 { attached } else { 0 };
            for (index, mount) in mounts.iter().enumerate() {
                if Some(mount.id) == parent {
                    continue;
                }
                let Some(group) = mount.propagation.source() else {
                    continue;
                };
                if !reached.contains(&group) {
                    continue;
                }
                // "skip if mountpoint isn't covered by it"
                let root = mount.fs.show_root();
                let Some(rel) = below(&site.at, &root) else {
                    continue;
                };
                added += size;
                survey.receivers.push(Receiver {
                    table,
                    mount: mount.id,
                    path: mount.path.clone(),
                    shared: mount.is_shared(),
                    group: group.id,
                    covered: (latest.get(join(&mount.path, rel).as_str()))
                        .is_some_and(|&top| top > index),
                    rel: String::from(rel),
                    root: TcbArc::clone(&mount.root),
                    spared: false,
                });
            }
            survey.full |= added != 0 && mounts.len().saturating_add(added) > max;
        }
        survey.groups = (reached.0.into_iter())
            .filter_map(|(group, reach)| Some((group, reach?)))
            .collect();
        Ok(survey)
    }

    /// `attach_recursive_mnt` of a new tree: attach `tree`, root first, at
    /// `path` and, when the mount there is shared, a copy of it at the same
    /// place in every mount that receives from it. `Busy` for [`Placement::New`] where
    /// the same superblock is on top.
    pub(crate) fn attach_new_tree(
        &self,
        path: &str,
        tree: Vec<TreeMount>,
        placement: Placement,
    ) -> Result<Cap<MountPoint, Write>, FsError> {
        let path = trim_path(path);
        let graft = Graft::New {
            placement,
            mounts: tree.len(),
            unbindable: tree.iter().any(|mount| mount.propagation.is_unbindable()),
        };
        // Before anything is made for it: most refusals are settled here.
        let mut plan = {
            let _topology = topology();
            self.survey(path, graft)?
        };
        if plan.full {
            return Err(FsError::NoSpace);
        }
        if !narf_memory::kmem::charge_first(tree.len() as u64 * Mount::BYTES) {
            return Err(FsError::OutOfMemory);
        }
        let paths: Vec<String> = tree.iter().map(|mount| mount.path.clone()).collect();
        let parents = parents(paths.iter().map(String::as_str));
        let mut source: Vec<Mount> = Vec::with_capacity(tree.len());
        for (index, node) in tree.into_iter().enumerate() {
            let flags = if node.fs.always_read_only() {
                node.flags | mnt_flags::READONLY
            } else {
                node.flags
            };
            // Pins are taken before any mount-table lock, so no lock order
            // is introduced with the module registry.
            let module_pins = mount_module_pins(&node.fs, node.devname.as_deref())?;
            let active = super_active::activate(&node.fs, module_pins.clone());
            if let Some(source) = node
                .fs
                .show_devname()
                .as_deref()
                .or(node.devname.as_deref())
            {
                active.note_device(source);
            }
            // The root's mountpoint is resolved below, in the table it goes
            // into; the others are attached inside the tree.
            let (mountpoint, parent) = match parents[index] {
                None => (None, None),
                Some(parent) => {
                    let on = &source[parent];
                    let rel = &paths[index][paths[parent].len()..];
                    let mountpoint = graft_dentry(TcbArc::clone(&on.root), rel, node.fs.as_ref());
                    (mountpoint, Some(on.id))
                }
            };
            source.push(Mount {
                path: join(path, &node.path),
                root: pathwalk::Dentry::root(node.fs.root()),
                fs: node.fs,
                mountpoint,
                parent,
                handle: Cap::<MountPoint, Write>::bootstrap_with(&crate::creator::creator())
                    .expect("creator-gated mint (#1538)"),
                id: alloc_mount_id(),
                flags: TcbArc::new(AtomicU64::new(flags)),
                propagation: node.propagation,
                devname: node.devname,
                module_pins,
                active,
                _memory: Mount::charge(),
            });
        }
        let (handle, superblock) = source
            .first()
            .map(|root| (root.handle, root.fs.backing_identity()))
            .ok_or(FsError::InvalidData)?;
        let mut displaced = Vec::new();
        for surveys in 1.. {
            if plan.full {
                return Err(FsError::NoSpace);
            }
            plan.spare_roots(self);
            if let Some(root) = source.first_mut() {
                (root.mountpoint, root.parent) = self.mountpoint_for_attach(path, root.fs.as_ref());
            }
            let states = plan.states(source.iter().map(|mount| &mount.propagation));
            let mut copies = plan.copies(&source.iter().collect::<Vec<_>>(), &paths, &states);
            let topology = topology();
            let now = self.survey(path, graft)?;
            // Both locks go before what was made for the tree does.
            let is_same = placement == Placement::New
                && source
                    .first()
                    .is_some_and(|mount| is_same_on_top(&self.table(), path, mount.fs.as_ref()));
            if is_same {
                return Err(FsError::Busy);
            }
            if now.full || (surveys < SURVEYS && !now.matches(&plan)) {
                drop(topology);
                plan = now;
                continue;
            }
            for (mount, state) in source.iter_mut().zip(states) {
                mount.propagation = state;
                note_mnt_flags(mount.flags());
            }
            {
                let mut mounts = self.table();
                let slot = attach_index(&mounts, path, placement);
                let above = slot + source.len();
                for (offset, mount) in source.drain(..).enumerate() {
                    mounts.insert(slot + offset, mount);
                }
                adopt(&mut mounts, slot..above, &mut displaced);
                self.publish_lookup_locked(&mounts);
                self.mountinfo_generation.fetch_add(1, Ordering::AcqRel);
            }
            plan.commit(self, superblock, &mut copies, &mut displaced);
            // Everything `now`, `plan` and `copies` still hold is released
            // with no lock held.
            drop(topology);
            break;
        }
        drop(displaced);
        notify_mount_change();
        Ok(handle)
    }

    /// `do_move_mount` of an attached mount: move the topmost mount at
    /// `source`, with the mounts below it, on top at `target`, and give every
    /// mount that receives from the one there a copy.
    pub(crate) fn move_tree(&self, source: &str, target: &str) -> Result<(), FsError> {
        let target = trim_path(target);
        let graft = Graft::Move(source);
        let mut plan = {
            let _topology = topology();
            self.survey(target, graft)?
        };
        let mut displaced: Vec<TcbArc<Dentry>> = Vec::new();
        let mut vacated = None;
        for surveys in 1.. {
            if plan.full {
                return Err(FsError::NoSpace);
            }
            plan.spare_roots(self);
            let ((target_mountpoint, target_parent), superblock) = match plan.moving.first() {
                Some((_, root)) => (
                    self.mountpoint_for_attach(target, root.fs.as_ref()),
                    root.fs.backing_identity(),
                ),
                None => ((None, None), 0),
            };
            let paths: Vec<String> = plan.moving.iter().map(|(_, m)| m.path.clone()).collect();
            let states = plan.states(plan.moving.iter().map(|(_, m)| &m.propagation));
            let tree: Vec<&Mount> = plan.moving.iter().map(|(_, mount)| mount).collect();
            let mut copies = plan.copies(&tree, &paths, &states);
            let topology = topology();
            let now = self.survey(target, graft)?;
            if now.full || (surveys < SURVEYS && !now.matches(&plan)) {
                drop(topology);
                plan = now;
                continue;
            }
            {
                let mut mounts = self.table();
                let source_mountpoint = mounts
                    .iter()
                    .rfind(|m| m.path == source)
                    .and_then(|m| m.mountpoint.clone());
                // Overmount is allowed: moving onto an occupied path stacks.
                move_mount_tree(&mut mounts, source, target)?;
                let mut states: BTreeMap<u64, MountPropagation> =
                    plan.moving.iter().map(|(id, _)| *id).zip(states).collect();
                for mount in mounts.iter_mut() {
                    if let Some(state) = states.remove(&mount.id) {
                        mount.propagation = state;
                    }
                }
                if target_parent.is_some() {
                    if let Some(moved) = mounts.iter_mut().rfind(|m| m.path == target) {
                        displaced.extend(core::mem::replace(
                            &mut moved.mountpoint,
                            target_mountpoint.clone(),
                        ));
                        moved.parent = target_parent;
                        // It is on the mount there, whatever put it where it was.
                        moved.flags.fetch_and(!mnt_flags::PIVOTED, Ordering::AcqRel);
                    }
                }
                if !mounts.iter().any(|m| m.path == source) {
                    vacated = source_mountpoint;
                }
                self.publish_lookup_locked(&mounts);
                self.mountinfo_generation.fetch_add(1, Ordering::AcqRel);
            }
            plan.commit(self, superblock, &mut copies, &mut displaced);
            drop(topology);
            break;
        }
        if let Some(mountpoint) = &vacated {
            pathwalk::invalidate_mountpoint_placeholder(mountpoint);
        }
        drop(displaced);
        notify_mount_change();
        Ok(())
    }

    /// For each mount table, the entries unmounting the topmost mount at
    /// `path` takes — with `whole`, everything below it too. `InvalidData` if
    /// that mount is locked. Called under [`topology`], and the indices hold
    /// only while it is.
    fn cut(&self, path: &str, whole: bool) -> Result<Vec<(Table, Vec<usize>)>, FsError> {
        let (victims, sites) = {
            let mounts = self.table();
            let top = mounts
                .iter()
                .rposition(|m| m.path == path)
                .ok_or(FsError::NotFound)?;
            if mounts[top].is_locked() {
                return Err(FsError::InvalidData);
            }
            let parents = table_parents(&mounts);
            let victims = if whole {
                subtree(&parents, top)
            } else {
                alloc::vec![top]
            };
            let sites: Vec<(Site, usize)> = victims
                .iter()
                .filter_map(|&victim| {
                    let parent = parents[victim]?;
                    let site = site_on(&mounts[parent], &mounts[victim].path)?;
                    Some((site, mounts[victim].fs.backing_identity()))
                })
                .collect();
            (victims, sites)
        };
        if sites.is_empty() {
            return Ok(alloc::vec![(Table::Own, victims)]);
        }
        Ok(tables(self)
            .into_iter()
            .map(|table| {
                let victims: &[usize] = match table {
                    Table::Own => &victims,
                    _ => &[],
                };
                let cut = propagated_cut(&table.registry(self).table(), victims, &sites);
                (table, cut)
            })
            .collect())
    }

    /// `do_umount`: detach the topmost mount at `path` — with `whole`
    /// (`MNT_DETACH`), every mount below it too — and, where the mount it is
    /// on is shared, the copies in the mounts that receive from that one.
    pub(crate) fn detach(&self, path: &str, whole: bool) -> Result<(), FsError> {
        let mut gone: Vec<Mount> = Vec::new();
        let mut vacated: Vec<TcbArc<Dentry>> = Vec::new();
        let mut displaced: Vec<TcbArc<Dentry>> = Vec::new();
        let topology = topology();
        let cuts = self.cut(path, whole)?;
        for (table, cut) in &cuts {
            if cut.is_empty() {
                continue;
            }
            let registry = table.registry(self);
            let mut mounts = registry.table();
            let mut removed = remove_cut(&mut mounts, cut, &mut displaced);
            let left: BTreeSet<&str> = mounts.iter().map(|mount| mount.path.as_str()).collect();
            for mount in &mut removed {
                // `umount_tree` makes them private: a group must not reach
                // through a mount that is no longer anywhere.
                mount.propagation = MountPropagation::default();
                // A synthesised placeholder must not outlive the last mount
                // at its name in this table: the name is absent from the
                // covering filesystem again. Other namespaces sharing the
                // placeholder cross by their own table consult.
                if !left.contains(mount.path.as_str()) {
                    vacated.extend(mount.mountpoint.clone());
                }
            }
            registry.publish_lookup_locked(&mounts);
            registry.mountinfo_generation.fetch_add(1, Ordering::AcqRel);
            drop(mounts);
            gone.extend(removed);
        }
        drop(topology);
        drop(cuts);
        for mountpoint in &vacated {
            pathwalk::invalidate_mountpoint_placeholder(mountpoint);
        }
        // Linux removes the attachment under namespace_lock, then releases
        // mount references after namespace_unlock: final filesystem and
        // dentry destructors may take unrelated locks or wake work. The last
        // mount of the superblock shuts it down before returning
        // (`cleanup_mnt` → `deactivate_super`).
        for mount in gone {
            let Mount { active, .. } = mount;
            super_active::deactivate(active);
        }
        super_owner::release_unused();
        drop(displaced);
        notify_mount_change();
        Ok(())
    }

    /// Detach the topmost mount at `path` with every mount below it, as a
    /// lazy unmount does (`umount_tree(mnt, UMOUNT_PROPAGATE)`).
    pub fn unmount_tree(&self, path: &str) -> Result<(), FsError> {
        self.detach(path, true)
    }

    /// The mounts unmounting the topmost mount at `path` takes besides that
    /// one: what `propagate_mount_busy` asks about before a plain unmount.
    pub fn propagated_unmounts(&self, path: &str) -> Vec<PropagatedMount> {
        let mut found = Vec::new();
        let topology = topology();
        let Ok(cuts) = self.cut(path, false) else {
            return found;
        };
        for (table, cut) in &cuts {
            let mounts = table.registry(self).table();
            let own = matches!(table, Table::Own);
            let top = mounts.iter().rposition(|m| m.path == path);
            for &index in cut {
                if own && Some(index) == top {
                    continue;
                }
                found.push(PropagatedMount {
                    namespace: match table {
                        Table::Private(ns) => Some(Arc::clone(ns)),
                        Table::Own | Table::Global => None,
                    },
                    own,
                    path: mounts[index].path.clone(),
                    id: mounts[index].id,
                });
            }
        }
        drop(topology);
        drop(cuts);
        found
    }

    /// `do_change_type`: set the propagation type of the topmost mount at
    /// `path` and, when `recursive`, of every mount below it. Returns `false`
    /// when nothing is mounted at `path`.
    pub fn change_propagation_at(&self, path: &str, prop: MntPropagation, recursive: bool) -> bool {
        let topology = topology();
        let mut mounts = self.table();
        let Some(top) = mounted_at(&mounts, path) else {
            return false;
        };
        let affected = if recursive {
            subtree(&table_parents(&mounts), top)
        } else {
            alloc::vec![top]
        };
        for index in affected {
            mounts[index].propagation.change(prop);
        }
        self.publish_lookup_locked(&mounts);
        drop(mounts);
        drop(topology);
        self.mountinfo_generation.fetch_add(1, Ordering::AcqRel);
        notify_mount_change();
        true
    }

    /// `do_set_group` (`move_mount(2)` with `MOVE_MOUNT_SET_GROUP`): put the
    /// private mount at `to` in the peer group, and under the master, of the
    /// one at `from`. Both must be mounts of one superblock, and `from`'s
    /// root must contain `to`'s.
    pub fn share_group(&self, from: &str, to: &str) -> Result<(), FsError> {
        let topology = topology();
        let mut mounts = self.table();
        let at = |path: &str| mounted_at(&mounts, path).ok_or(FsError::InvalidData);
        let (from, to) = (at(from)?, at(to)?);
        let state = mounts[from].propagation.copied();
        if mounts[from].fs.backing_identity() != mounts[to].fs.backing_identity()
            || below(&mounts[to].fs.show_root(), &mounts[from].fs.show_root()).is_none()
            || mounts[to].propagation.source().is_some()
            || state.source().is_none()
        {
            return Err(FsError::InvalidData);
        }
        // Only the group and master go across: `to` keeps its own flags.
        mounts[to].propagation = MountPropagation {
            unbindable: !state.is_shared() && mounts[to].propagation.unbindable,
            left_out: core::mem::take(&mut mounts[to].propagation.left_out),
            ..state
        };
        self.publish_lookup_locked(&mounts);
        drop(mounts);
        drop(topology);
        self.mountinfo_generation.fetch_add(1, Ordering::AcqRel);
        notify_mount_change();
        Ok(())
    }

    /// `__do_loopback`: copy the mount a walk reaches at `path`, rooted
    /// there and, when `recursive`, with every mount below it, root first.
    /// An unbindable mount is refused as the source, and below it is left
    /// out with whatever is on it. A mount locked to its parent is never left
    /// out ([`copied_mounts`]), and the copy's root is not locked.
    pub fn clone_mount_tree(
        &self,
        path: &str,
        recursive: bool,
        purpose: CloneFor,
    ) -> Result<Vec<TreeMount>, FsError> {
        let topology = topology();
        let mounts = self.table();
        let source = covering_index(&mounts, path).ok_or(FsError::NotFound)?;
        let refused =
            |mount: &Mount| purpose != CloneFor::Walk && mount.propagation.is_unbindable();
        if refused(&mounts[source]) {
            return Err(FsError::InvalidData);
        }
        let copied = {
            let table: Vec<TreeEntry<'_>> = (mounts.iter())
                .map(|mount| TreeEntry {
                    path: &mount.path,
                    unbindable: refused(mount),
                    locked: mount.is_locked(),
                })
                .collect();
            copied_mounts(&table, source, path, recursive)?
        };
        let mut tree: Vec<TreeMount> = copied
            .iter()
            .map(|&index| {
                let mount = &mounts[index];
                TreeMount {
                    path: String::from(below(&mount.path, path).unwrap_or("")),
                    fs: TcbArc::clone(&mount.fs),
                    flags: mount.flags() & !(mnt_flags::LEFT_BEHIND | mnt_flags::PIVOTED),
                    devname: mount.devname.clone(),
                    propagation: mount.propagation.copied(),
                    // A walk's snapshot stands for one mount, and keeps none of
                    // those on it.
                    active: (purpose != CloneFor::Walk || index == source)
                        .then(|| TcbArc::clone(&mount.active)),
                }
            })
            .collect();
        let root = TcbArc::clone(&mounts[source].root);
        let rel = String::from(below(path, &mounts[source].path).unwrap_or(""));
        drop(mounts);
        drop(topology);
        let rel = rel.trim_start_matches('/');
        if let Some(top) = tree.first_mut() {
            top.flags &= !mnt_flags::LOCKED;
            top.fs = match purpose {
                CloneFor::Bind => build_bind_fs(&top.fs, root, rel)?,
                CloneFor::Detached | CloneFor::Walk => build_clone_fs(&top.fs, root, rel)?,
            };
        }
        Ok(tree)
    }

    /// `has_locked_children`: whether a mount at or below `path`, a path on the
    /// mount `id`, is locked to that one, so that the place may not be shown
    /// without it. `true` also when the mount `id` is not there any more: what
    /// was on it went with it.
    pub fn has_locked_children(&self, id: u64, path: &str) -> bool {
        let path = trim_path(path);
        let mounts = self.table();
        let Some(on) = mounts.iter().position(|mount| mount.id == id) else {
            return true;
        };
        let is_in_place = |mount: &Mount| mount.is_locked() && below(&mount.path, path).is_some();
        if !mounts.iter().any(is_in_place) {
            return false;
        }
        let parents = table_parents(&mounts);
        (mounts.iter().zip(&parents))
            .any(|(mount, parent)| *parent == Some(on) && is_in_place(mount))
    }

    /// Make the mount at `root` the root of the namespace
    /// ([`Self::namespace_root`]) and mark every mount that is not at or below
    /// it as [`mnt_flags::LEFT_BEHIND`], for the first process, whose root that
    /// directory is. What the kernel has mounted outside it is on no mount
    /// table on Linux.
    pub fn leave_outside(&self, root: &str) {
        let root = trim_path(root);
        let mounts = self.table();
        // A directory that nothing is mounted on is no root of a namespace.
        if mounts.iter().any(|mount| mount.path == root) {
            self.set_namespace_root(Some(root));
        }
        for mount in mounts.iter() {
            let mark = match below(&mount.path, root) {
                None => mnt_flags::LEFT_BEHIND,
                // It stays the end for who is still in it after a pivot.
                Some("") => mnt_flags::PIVOTED,
                Some(_) => continue,
            };
            mount.flags.fetch_or(mark, Ordering::AcqRel);
        }
    }

    /// `mnt_already_visible`: whether a mount of all of a filesystem of type
    /// `fs_type` already shows what a new one with `flags` would: it is not
    /// read-only for good unless the new one is read-only, and nothing is
    /// locked in place over a part of it. The locks that the new mount takes
    /// over from it, or `None`. It may be anywhere in the namespace, also
    /// outside the caller's root, but not [`mnt_flags::LEFT_BEHIND`].
    ///
    /// LINUX-GAP: the access time policy is not compared. The kernel's own
    /// mounts of proc and sysfs have none, unlike those systemd makes.
    pub fn already_visible(&self, fs_type: &str, flags: u64) -> Option<u64> {
        let mounts = self.table();
        // Which mounts have something locked in place over a part of them.
        let mut covered = alloc::vec![false; mounts.len()];
        for (mount, parent) in mounts.iter().zip(table_parents(&mounts)) {
            let Some(on) = parent.filter(|_| mount.is_locked()) else {
                continue;
            };
            let at = below(&mount.path, &mounts[on].path);
            covered[on] |= at.is_none_or(|at| !EMPTY_DIRS.contains(&at));
        }
        (mounts.iter().zip(&covered)).find_map(|(mount, covered)| {
            if *covered
                || mount.flags() & mnt_flags::LEFT_BEHIND != 0
                || mount.fs.fs_type() != fs_type
                || mount.fs.show_root() != "/"
            {
                return None;
            }
            let mut locks = mount.flags() & mnt_flags::LOCK_READONLY;
            if sb_flags::of(&mount.fs) & sb_flags::RDONLY != 0 {
                locks |= mnt_flags::LOCK_READONLY;
            }
            (locks == 0 || flags & mnt_flags::READONLY != 0).then_some(locks)
        })
    }

    /// Whether `path_pivot_root` refuses this pivot for its mounts: neither the
    /// one `put_old` is on, nor the parent of the new root, nor the parent of
    /// the old one may be shared, and the new root may not be locked.
    pub fn pivot_is_refused(&self, old_root: &str, new_root: &str, put_old: &str) -> bool {
        let mounts = self.table();
        let shared = |index: Option<usize>| index.is_some_and(|i| mounts[i].is_shared());
        let parent_of = |path: &str| {
            covering_index(&mounts, path).and_then(|index| parent_index(&mounts, index))
        };
        shared(covering_index(&mounts, put_old))
            || shared(parent_of(new_root))
            || shared(parent_of(old_root))
            || covering_index(&mounts, new_root).is_some_and(|index| mounts[index].is_locked())
    }
}
