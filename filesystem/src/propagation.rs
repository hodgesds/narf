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
//! Every change to a mount tree's shape or propagation is made under
//! [`TOPOLOGY`], as Linux makes it under `namespace_sem`. A propagated copy
//! needs its mountpoint resolved in the mount that receives it, which may
//! wait for a filesystem, so an attach surveys the receivers, prepares their
//! copies with the lock released, and commits only if a second survey under
//! the lock still finds the same receivers.
//!
//! LINUX-GAP: `MNT_LOCKED` is not modelled, so a mount propagated into a
//! namespace of a less privileged user namespace can be unmounted there.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use narf_capabilities::{Cap, Write};
use narf_lib::sync::IrqSafeSpinLock;

use crate::{
    alloc_mount_id, attach_child_dentry, attach_index, build_bind_fs, build_clone_fs,
    covering_index, mnt_flags, mount_covers_path, mount_module_pins, move_mount_tree,
    note_mnt_flags, notify_mount_change, path_is_proper_descendant, pathwalk, super_active, Dentry,
    FsError, FsInstance, MntPropagation, Mount, MountNamespace, MountPoint, Placement, VfsRegistry,
    PRIVATE_MOUNT_NS, REGISTRY,
};

/// `namespace_sem`: serialises changes to mount topology and propagation
/// across every mount table. Taken before a table's own lock. Nothing that
/// can wait runs under it.
pub(crate) static TOPOLOGY: IrqSafeSpinLock<()> = IrqSafeSpinLock::new(());

/// `mnt_group_ida`. Ids start at 1: 0 is "in no group".
static NEXT_GROUP_ID: AtomicU64 = AtomicU64::new(1);

/// Surveys an attach repeats while the receivers keep changing under it. A
/// receiver that appears after the last one does not get a copy.
const SURVEYS: usize = 16;

/// `mnt_group_id` and the mounts that carry it.
#[derive(Debug)]
struct PeerGroup {
    id: u64,
    /// The group this one receives from (`mnt_master` of its members).
    master: Option<Arc<PeerGroup>>,
    /// Mounts in the group, detached ones included.
    members: AtomicUsize,
}

impl PeerGroup {
    fn new(master: Option<Arc<PeerGroup>>) -> Arc<Self> {
        Arc::new(Self {
            id: NEXT_GROUP_ID.fetch_add(1, Ordering::Relaxed),
            master,
            members: AtomicUsize::new(0),
        })
    }
}

/// `group`, or the nearest group above it that still has a member. A group
/// without members propagates nothing, and its slaves belong to its master.
fn live(group: Option<&Arc<PeerGroup>>) -> Option<Arc<PeerGroup>> {
    let mut next = group;
    while let Some(group) = next {
        if group.members.load(Ordering::Acquire) != 0 {
            return Some(Arc::clone(group));
        }
        next = group.master.as_ref();
    }
    None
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
            Some(peer) => live(peer.0.master.as_ref()),
            None => live(self.master.as_ref()),
        }
    }

    /// The groups whose mounts and unmounts reach this mount, nearest first:
    /// its own when it is shared, then each master above.
    fn receives_from(&self) -> Vec<u64> {
        let mut ids = Vec::new();
        let mut next = match &self.peer {
            Some(peer) => Some(Arc::clone(&peer.0)),
            None => self.master(),
        };
        while let Some(group) = next {
            ids.push(group.id);
            next = live(group.master.as_ref());
        }
        ids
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
            },
            None => self.clone(),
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
            }
        } else {
            Self {
                peer: None,
                master,
                unbindable: false,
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
    /// `mount`'s, to a reader whose root is `root` and whose namespace shows
    /// it `mounts`.
    pub(crate) fn of(mount: &Mount, mounts: &[&Mount], root: &str) -> Self {
        let state = &mount.propagation;
        let shared = state.group_id();
        let groups = state.receives_from();
        let masters = &groups[usize::from(shared != 0)..];
        let master = masters.first().copied().unwrap_or(0);
        let dominating = masters.iter().copied().find(|group| {
            mounts
                .iter()
                .any(|peer| peer.group_id() == *group && mount_covers_path(root, &peer.path))
        });
        Self {
            shared,
            master,
            dominating: dominating.unwrap_or(0),
            unbindable: state.unbindable,
        }
    }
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
    pub fs: Arc<dyn FsInstance>,
    /// `MNT_*`.
    pub flags: u64,
    /// `mnt_devname`.
    pub devname: Option<Arc<str>>,
    pub propagation: MountPropagation,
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

/// The entry at `root` and every mount below it, in table order.
fn subtree(mounts: &[Mount], root: usize) -> Vec<usize> {
    let mut inside = alloc::vec![root];
    for index in root + 1..mounts.len() {
        if parent_index(mounts, index).is_some_and(|parent| inside.binary_search(&parent).is_ok()) {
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

/// For each entry of a detached tree, the entry it is attached on.
fn tree_parents(paths: &[String]) -> Vec<Option<usize>> {
    (0..paths.len())
        .map(|index| {
            paths[..index].iter().rposition(|candidate| {
                candidate.is_empty() || mount_covers_path(candidate, &paths[index])
            })
        })
        .collect()
}

/// The dentry at `rel` below `root`, where `fs` is to be attached: `None`
/// when a component cannot be resolved. See
/// [`VfsRegistry::mountpoint_for_attach`].
pub(crate) fn graft_dentry(
    root: Arc<Dentry>,
    rel: &str,
    fs: &dyn FsInstance,
) -> Option<Arc<Dentry>> {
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
    for ns in PRIVATE_MOUNT_NS.lock().iter().filter_map(Weak::upgrade) {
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
    New(Placement),
    /// The tree at this path of the same table.
    Move(&'a str),
}

/// A mount that gets a copy of what is attached.
struct Receiver {
    /// Index into [`Survey::tables`].
    table: usize,
    mount: u64,
    shared: bool,
    /// [`MountPropagation::receives_from`].
    groups: Vec<u64>,
    /// The mountpoint relative to this mount.
    rel: String,
    root: Arc<Dentry>,
}

/// What an attach found under [`TOPOLOGY`].
struct Survey {
    tables: Vec<Table>,
    /// `dest_mnt`.
    parent: Option<u64>,
    /// Set when `dest_mnt` is shared.
    site: Option<Site>,
    receivers: Vec<Receiver>,
    /// A move's mounts, root first: their ids, and a copy of each with its
    /// path made relative to the root.
    moving: Vec<(u64, Mount)>,
}

impl Survey {
    fn matches(&self, other: &Self) -> bool {
        self.parent == other.parent
            && self.site == other.site
            && self.receivers.len() == other.receivers.len()
            && (self.receivers.iter().zip(&other.receivers)).all(|(a, b)| {
                a.mount == b.mount && a.shared == b.shared && a.groups == b.groups && a.rel == b.rel
            })
            && self.moving.len() == other.moving.len()
            && (self.moving.iter().zip(&other.moving)).all(|((a, _), (b, _))| a == b)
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
        let parents = tree_parents(paths);
        // A group's copies form the group its slaves' copies are slaves of,
        // so the groups nearest the source go first, and a group's members
        // before the slaves it has outside any group.
        let mut order: Vec<usize> = (0..self.receivers.len()).collect();
        order.sort_by_key(|&index| {
            let receiver = &self.receivers[index];
            let depth = receiver.groups.iter().position(|g| *g == site.group);
            (depth, !receiver.shared)
        });
        let mut by_group: BTreeMap<u64, Vec<MountPropagation>> = BTreeMap::new();
        by_group.insert(site.group, states.to_vec());
        for index in order {
            let receiver = &self.receivers[index];
            let (own, masters) = receiver.groups.split_at(usize::from(receiver.shared));
            let peers = own.first().and_then(|group| by_group.get(group));
            let copied: Vec<MountPropagation> = match peers {
                Some(peers) => peers.clone(),
                None => {
                    // The nearest master that got a copy; one whose mounts
                    // do not reach the mountpoint got none.
                    let from = masters.iter().find_map(|group| by_group.get(group));
                    let slaves: Vec<MountPropagation> = (from.into_iter().flatten())
                        .map(|state| state.slave(receiver.shared))
                        .collect();
                    if let Some(group) = own.first() {
                        by_group.insert(*group, slaves.clone());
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
                root.mountpoint =
                    graft_dentry(Arc::clone(&receiver.root), &receiver.rel, root.fs.as_ref());
            }
            copies[index] = copy;
        }
        copies
    }

    /// Put each receiver's copy in its table (`commit_tree`). Copies left
    /// behind are those whose receiver is gone. Dentries it displaces go to
    /// `displaced`, to be dropped with no lock held.
    fn commit(
        &self,
        own: &VfsRegistry,
        copies: &mut [Vec<Mount>],
        displaced: &mut Vec<Arc<Dentry>>,
    ) {
        for (index, table) in self.tables.iter().enumerate() {
            if self.receivers.iter().all(|r| r.table != index) {
                continue;
            }
            let registry = table.registry(own);
            let mut mounts = registry.inner.lock();
            for (receiver, copy) in self.receivers.iter().zip(copies.iter_mut()) {
                if receiver.table == index {
                    insert_copy(&mut mounts, receiver, copy, displaced);
                }
            }
            registry.publish_lookup_locked(&mounts);
            registry.mountinfo_generation.fetch_add(1, Ordering::AcqRel);
        }
    }
}

/// Attach `copy` on `receiver`. The table's order says what covers what, so
/// the copy goes after the mounts on `receiver` below the mountpoint, which
/// it hides, and before anything that hides `receiver` or the mountpoint. A
/// mount already at the mountpoint stays on top of the copy
/// (`mnt_change_mountpoint`).
fn insert_copy(
    mounts: &mut Vec<Mount>,
    receiver: &Receiver,
    copy: &mut Vec<Mount>,
    displaced: &mut Vec<Arc<Dentry>>,
) {
    let Some(at) = mounts.iter().position(|m| m.id == receiver.mount) else {
        return;
    };
    let Some(root) = copy.first() else {
        return;
    };
    let path = join(&mounts[at].path, &receiver.rel);
    let mut hidden: Vec<usize> = Vec::new();
    let mut cover = None;
    for index in at + 1..mounts.len() {
        let Some(parent) = parent_index(mounts, index) else {
            continue;
        };
        if parent == at && mounts[index].path == path {
            cover = Some(index);
        } else if hidden.binary_search(&parent).is_ok()
            || (parent == at && path_is_proper_descendant(&mounts[index].path, &path))
        {
            hidden.push(index);
        }
    }
    let mut slot = hidden.last().copied().unwrap_or(at) + 1;
    if let Some(cover) = cover {
        slot = slot.min(cover);
        let cover = &mut mounts[cover];
        cover.parent = Some(root.id);
        displaced.extend(cover.mountpoint.replace(Arc::clone(&root.root)));
    }
    for mount in copy.iter_mut() {
        mount.path = join(&path, &mount.path);
        note_mnt_flags(mount.flags());
    }
    drop(mounts.splice(slot..slot, copy.drain(..)));
}

// ── Detach: `umount_tree` + `propagate_umount` ─────────────────────

/// The entries of one table an unmount takes: `victims`, and each mount at
/// one of `sites` on a mount that receives from there — unless something is
/// mounted on it that stays. A mount covering its root is no obstacle: it
/// moves down to the mountpoint.
fn propagated_cut(mounts: &[Mount], victims: &[usize], sites: &[Site]) -> Vec<usize> {
    if sites.is_empty() {
        return victims.to_vec();
    }
    let parents: Vec<Option<usize>> = (0..mounts.len())
        .map(|index| parent_index(mounts, index))
        .collect();
    let receivers: Vec<Option<(Vec<u64>, String)>> = mounts
        .iter()
        .map(|mount| {
            let groups = mount.propagation.receives_from();
            (!groups.is_empty()).then(|| (groups, mount.fs.show_root()))
        })
        .collect();
    let is_victim = |index: usize| victims.binary_search(&index).is_ok();
    let mut cut: Vec<bool> = (0..mounts.len())
        .map(|index| {
            if is_victim(index) {
                return true;
            }
            let Some(parent) = parents[index] else {
                return false;
            };
            let Some((groups, root)) = &receivers[parent] else {
                return false;
            };
            let Some(rel) = below(&mounts[index].path, &mounts[parent].path) else {
                return false;
            };
            let at = join(root, rel);
            sites
                .iter()
                .any(|site| site.at == at && groups.contains(&site.group))
        })
        .collect();
    loop {
        let held = (0..mounts.len()).find(|&index| {
            cut[index]
                && !is_victim(index)
                && (index + 1..mounts.len()).any(|child| {
                    parents[child] == Some(index)
                        && !cut[child]
                        && mounts[child].path != mounts[index].path
                })
        });
        match held {
            Some(index) => cut[index] = false,
            None => break,
        }
    }
    (0..mounts.len()).filter(|&index| cut[index]).collect()
}

/// Take the entries `cut` out of `mounts`, deepest first, after moving each
/// mount left on a removed one's root down to that one's mountpoint.
fn remove_cut(
    mounts: &mut Vec<Mount>,
    cut: &[usize],
    displaced: &mut Vec<Arc<Dentry>>,
) -> Vec<Mount> {
    for index in 0..mounts.len() {
        if cut.binary_search(&index).is_ok() {
            continue;
        }
        while let Some(parent) = mounts[index].parent {
            let Some(&gone) = cut.iter().find(|&&gone| mounts[gone].id == parent) else {
                break;
            };
            if mounts[gone].path != mounts[index].path {
                break;
            }
            let (mountpoint, parent) = (mounts[gone].mountpoint.clone(), mounts[gone].parent);
            let moved = &mut mounts[index];
            displaced.extend(core::mem::replace(&mut moved.mountpoint, mountpoint));
            moved.parent = parent;
        }
    }
    cut.iter()
        .rev()
        .map(|&index| mounts.remove(index))
        .collect()
}

impl VfsRegistry {
    /// What attaching a tree at `path` reaches. Called under [`TOPOLOGY`].
    fn survey(&self, path: &str, graft: Graft<'_>) -> Result<Survey, FsError> {
        let mut moving = Vec::new();
        let (parent, site) = {
            let mounts = self.inner.lock();
            let covers = |mount: &Mount| mount_covers_path(&mount.path, path);
            let parent = match graft {
                Graft::New(placement) => {
                    let slot = attach_index(&mounts, path, placement);
                    mounts[..slot].iter().rposition(covers)
                }
                Graft::Move(source) => {
                    let top = mounts
                        .iter()
                        .rposition(|m| m.path == source)
                        .ok_or(FsError::NotFound)?;
                    // "Don't move a mount residing in a shared parent."
                    if parent_index(&mounts, top).is_some_and(|parent| mounts[parent].is_shared()) {
                        return Err(FsError::InvalidData);
                    }
                    let tree = subtree(&mounts, top);
                    let parent = (0..mounts.len())
                        .rev()
                        .find(|i| tree.binary_search(i).is_err() && covers(&mounts[*i]));
                    // "Don't move a mount tree containing unbindable mounts
                    // to a destination mount which is shared."
                    if parent.is_some_and(|parent| mounts[parent].is_shared())
                        && tree.iter().any(|&i| mounts[i].propagation.is_unbindable())
                    {
                        return Err(FsError::InvalidData);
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
            moving,
        };
        let Some(site) = &survey.site else {
            return Ok(survey);
        };
        survey.tables = tables(self);
        for (table, entry) in survey.tables.iter().enumerate() {
            for mount in entry.registry(self).inner.lock().iter() {
                if Some(mount.id) == parent {
                    continue;
                }
                let groups = mount.propagation.receives_from();
                if !groups.contains(&site.group) {
                    continue;
                }
                // "skip if mountpoint isn't covered by it"
                let root = mount.fs.show_root();
                let Some(rel) = below(&site.at, &root) else {
                    continue;
                };
                survey.receivers.push(Receiver {
                    table,
                    mount: mount.id,
                    shared: mount.is_shared(),
                    groups,
                    rel: String::from(rel),
                    root: Arc::clone(&mount.root),
                });
            }
        }
        Ok(survey)
    }

    /// `attach_recursive_mnt` of a new tree: attach `tree`, root first, at
    /// `path` and, when the mount there is shared, a copy of it at the same
    /// place in every mount that receives from it.
    pub(crate) fn attach_new_tree(
        &self,
        path: &str,
        tree: Vec<TreeMount>,
        placement: Placement,
    ) -> Result<Cap<MountPoint, Write>, FsError> {
        let paths: Vec<String> = tree.iter().map(|mount| mount.path.clone()).collect();
        let parents = tree_parents(&paths);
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
            // The root's mountpoint is resolved in the table it goes into;
            // the others are attached inside the tree.
            let (mountpoint, parent) = match parents[index] {
                None => self.mountpoint_for_attach(path, node.fs.as_ref()),
                Some(parent) => {
                    let on = &source[parent];
                    let rel = &paths[index][paths[parent].len()..];
                    let mountpoint = graft_dentry(Arc::clone(&on.root), rel, node.fs.as_ref());
                    (mountpoint, Some(on.id))
                }
            };
            source.push(Mount {
                path: join(path, &node.path),
                root: pathwalk::Dentry::root(node.fs.root()),
                fs: node.fs,
                mountpoint,
                parent,
                handle: Cap::<MountPoint, Write>::bootstrap(),
                id: alloc_mount_id(),
                flags: AtomicU64::new(flags),
                propagation: node.propagation,
                devname: node.devname,
                module_pins,
                active,
            });
        }
        let handle = source.first().ok_or(FsError::InvalidData)?.handle;
        let graft = Graft::New(placement);
        let mut plan = {
            let _topology = TOPOLOGY.lock();
            self.survey(path, graft)?
        };
        let mut displaced = Vec::new();
        for surveys in 1.. {
            let states = plan.states(source.iter().map(|mount| &mount.propagation));
            let mut copies = plan.copies(&source.iter().collect::<Vec<_>>(), &paths, &states);
            let topology = TOPOLOGY.lock();
            let now = self.survey(path, graft)?;
            if surveys < SURVEYS && !now.matches(&plan) {
                drop(topology);
                plan = now;
                continue;
            }
            for (mount, state) in source.iter_mut().zip(states) {
                mount.propagation = state;
                note_mnt_flags(mount.flags());
            }
            {
                let mut mounts = self.inner.lock();
                let slot = attach_index(&mounts, path, placement);
                drop(mounts.splice(slot..slot, source.drain(..)));
                self.publish_lookup_locked(&mounts);
                self.mountinfo_generation.fetch_add(1, Ordering::AcqRel);
            }
            plan.commit(self, &mut copies, &mut displaced);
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
        if target == source || path_is_proper_descendant(target, source) {
            return Err(FsError::SymlinkLoop);
        }
        let (fs, _) = self.lookup_exact_mount(source).ok_or(FsError::NotFound)?;
        let (target_mountpoint, target_parent) = self.mountpoint_for_attach(target, fs.as_ref());
        let graft = Graft::Move(source);
        let mut plan = {
            let _topology = TOPOLOGY.lock();
            self.survey(target, graft)?
        };
        let mut displaced: Vec<Arc<Dentry>> = Vec::new();
        let mut vacated = None;
        for surveys in 1.. {
            let paths: Vec<String> = plan.moving.iter().map(|(_, m)| m.path.clone()).collect();
            let states = plan.states(plan.moving.iter().map(|(_, m)| &m.propagation));
            let tree: Vec<&Mount> = plan.moving.iter().map(|(_, mount)| mount).collect();
            let mut copies = plan.copies(&tree, &paths, &states);
            let topology = TOPOLOGY.lock();
            let now = self.survey(target, graft)?;
            if surveys < SURVEYS && !now.matches(&plan) {
                drop(topology);
                plan = now;
                continue;
            }
            {
                let mut mounts = self.inner.lock();
                let source_mountpoint = mounts
                    .iter()
                    .rfind(|m| m.path == source)
                    .and_then(|m| m.mountpoint.clone());
                // Overmount is allowed: moving onto an occupied path stacks.
                move_mount_tree(&mut mounts, source, target)?;
                for ((id, _), state) in plan.moving.iter().zip(states) {
                    if let Some(mount) = mounts.iter_mut().find(|m| m.id == *id) {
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
                    }
                }
                if !mounts.iter().any(|m| m.path == source) {
                    vacated = source_mountpoint;
                }
                self.publish_lookup_locked(&mounts);
                self.mountinfo_generation.fetch_add(1, Ordering::AcqRel);
            }
            plan.commit(self, &mut copies, &mut displaced);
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
    /// `path` takes — with `whole`, everything below it too. Called under
    /// [`TOPOLOGY`], and the indices hold only while it is.
    fn cut(&self, path: &str, whole: bool) -> Result<Vec<(Table, Vec<usize>)>, FsError> {
        let (victims, sites) = {
            let mounts = self.inner.lock();
            let top = mounts
                .iter()
                .rposition(|m| m.path == path)
                .ok_or(FsError::NotFound)?;
            let victims = if whole {
                subtree(&mounts, top)
            } else {
                alloc::vec![top]
            };
            let sites: Vec<Site> = victims
                .iter()
                .filter_map(|&victim| {
                    let parent = parent_index(&mounts, victim)?;
                    site_on(&mounts[parent], &mounts[victim].path)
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
                let cut = propagated_cut(&table.registry(self).inner.lock(), victims, &sites);
                (table, cut)
            })
            .collect())
    }

    /// `do_umount`: detach the topmost mount at `path` — with `whole`
    /// (`MNT_DETACH`), every mount below it too — and, where the mount it is
    /// on is shared, the copies in the mounts that receive from that one.
    pub(crate) fn detach(&self, path: &str, whole: bool) -> Result<(), FsError> {
        let mut gone: Vec<Mount> = Vec::new();
        let mut vacated: Vec<Arc<Dentry>> = Vec::new();
        let mut displaced: Vec<Arc<Dentry>> = Vec::new();
        let topology = TOPOLOGY.lock();
        let cuts = self.cut(path, whole)?;
        for (table, cut) in &cuts {
            if cut.is_empty() {
                continue;
            }
            let registry = table.registry(self);
            let mut mounts = registry.inner.lock();
            let removed = remove_cut(&mut mounts, cut, &mut displaced);
            for mount in &removed {
                // A synthesised placeholder must not outlive the last mount
                // at its name in this table: the name is absent from the
                // covering filesystem again. Other namespaces sharing the
                // placeholder cross by their own table consult.
                if !mounts.iter().any(|other| other.path == mount.path) {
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
        let topology = TOPOLOGY.lock();
        let Ok(cuts) = self.cut(path, false) else {
            return found;
        };
        for (table, cut) in &cuts {
            let mounts = table.registry(self).inner.lock();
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
        let topology = TOPOLOGY.lock();
        let mut mounts = self.inner.lock();
        let Some(top) = mounts.iter().rposition(|m| m.path == path) else {
            return false;
        };
        let affected = if recursive {
            subtree(&mounts, top)
        } else {
            alloc::vec![top]
        };
        for index in affected {
            mounts[index].propagation.change(prop);
        }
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
        let topology = TOPOLOGY.lock();
        let mut mounts = self.inner.lock();
        let at = |path: &str| {
            mounts
                .iter()
                .rposition(|m| m.path == path)
                .ok_or(FsError::InvalidData)
        };
        let (from, to) = (at(from)?, at(to)?);
        let state = mounts[from].propagation.clone();
        if mounts[from].fs.backing_identity() != mounts[to].fs.backing_identity()
            || below(&mounts[to].fs.show_root(), &mounts[from].fs.show_root()).is_none()
            || !mounts[to].propagation.receives_from().is_empty()
            || state.receives_from().is_empty()
        {
            return Err(FsError::InvalidData);
        }
        // Only the group and master go across: `to` keeps its own flags.
        mounts[to].propagation = MountPropagation {
            unbindable: !state.is_shared() && mounts[to].propagation.unbindable,
            ..state
        };
        drop(mounts);
        drop(topology);
        self.mountinfo_generation.fetch_add(1, Ordering::AcqRel);
        notify_mount_change();
        Ok(())
    }

    /// `__do_loopback`: copy the mount a walk reaches at `path`, rooted
    /// there and, when `recursive`, with every mount below it, root first.
    /// An unbindable mount is refused as the source, and below it is left
    /// out with whatever is on it.
    ///
    /// `detached` selects how the root is resolved: `open_tree`'s takes a
    /// directory from the dentry cache, a bind asks the filesystem and
    /// reports its error.
    pub fn clone_mount_tree(
        &self,
        path: &str,
        recursive: bool,
        detached: bool,
    ) -> Result<Vec<TreeMount>, FsError> {
        let topology = TOPOLOGY.lock();
        let mounts = self.inner.lock();
        let source = covering_index(&mounts, path).ok_or(FsError::NotFound)?;
        if mounts[source].propagation.is_unbindable() {
            return Err(FsError::InvalidData);
        }
        let mut copied = alloc::vec![source];
        if recursive {
            for index in source + 1..mounts.len() {
                let Some(parent) = parent_index(&mounts, index) else {
                    continue;
                };
                if copied.binary_search(&parent).is_ok()
                    && below(&mounts[index].path, path).is_some()
                    && !mounts[index].propagation.is_unbindable()
                {
                    copied.push(index);
                }
            }
        }
        let mut tree: Vec<TreeMount> = copied
            .iter()
            .map(|&index| {
                let mount = &mounts[index];
                TreeMount {
                    path: String::from(below(&mount.path, path).unwrap_or("")),
                    fs: Arc::clone(&mount.fs),
                    flags: mount.flags(),
                    devname: mount.devname.clone(),
                    propagation: mount.propagation.clone(),
                }
            })
            .collect();
        let root = Arc::clone(&mounts[source].root);
        let rel = String::from(below(path, &mounts[source].path).unwrap_or(""));
        drop(mounts);
        drop(topology);
        let rel = rel.trim_start_matches('/');
        if let Some(top) = tree.first_mut() {
            top.fs = if detached {
                build_clone_fs(&top.fs, root, rel)?
            } else {
                build_bind_fs(&top.fs, root, rel)?
            };
        }
        Ok(tree)
    }

    /// Whether `path_pivot_root` refuses this pivot for its propagation:
    /// neither the mount `put_old` is on, nor the parent of the new root, nor
    /// the parent of the old one may be shared.
    pub fn pivot_would_propagate(&self, old_root: &str, new_root: &str, put_old: &str) -> bool {
        let mounts = self.inner.lock();
        let shared = |index: Option<usize>| index.is_some_and(|i| mounts[i].is_shared());
        let parent_of = |path: &str| {
            covering_index(&mounts, path).and_then(|index| parent_index(&mounts, index))
        };
        shared(covering_index(&mounts, put_old))
            || shared(parent_of(new_root))
            || shared(parent_of(old_root))
    }
}
