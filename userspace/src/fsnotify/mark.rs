// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: fs/notify/mark.c, include/linux/fsnotify_backend.h.

//! Marks: what a group asks to be told of about one object, and the table that
//! finds the marks of an object.
//!
//! Every filesystem call asks [`interested`] first, one relaxed load that says
//! whether anybody in the system wants such an event. If somebody does,
//! [`maybe_marked`] tells an object without marks by another load. Only an object
//! that has some takes a lock, for as long as it takes to copy a pointer to its
//! list, which a change of the marks replaces and never edits.

use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use narf_lib::tcb_arena::TcbWeak;

use narf_filesystem::InodeHold;
use narf_lib::sync::IrqSafeSpinLock;

use super::bits;
use super::group::Group;
use super::object::Object;
use crate::ucounts::Holding;

/// `FSNOTIFY_MARK_FLAG_*`.
pub(crate) mod flags {
    /// Nothing about a file that lost its name (`IN_EXCL_UNLINK`).
    pub(crate) const EXCL_UNLINK: u32 = 1 << 0;
    /// The first event ends the mark (`IN_ONESHOT`).
    pub(crate) const ONESHOT: u32 = 1 << 1;
    /// A change of the file does not clear what is ignored.
    pub(crate) const IGNORED_SURV_MODIFY: u32 = 1 << 2;
    /// The flags in the ignore mask mean something (`FAN_MARK_IGNORE`).
    pub(crate) const HAS_IGNORE_FLAGS: u32 = 1 << 3;
    /// The mark does not keep the inode (`FAN_MARK_EVICTABLE`).
    pub(crate) const NO_IREF: u32 = 1 << 4;
    /// The fsid is the filesystem's only one, or none (`WEAK_FSID`).
    pub(crate) const WEAK_FSID: u32 = 1 << 5;
}

/// What a mark lives for, beside its group: an object whose end nobody tells of.
pub(crate) enum Lifetime {
    /// The object's end takes the mark along ([`take_marks`]).
    Told,
    /// A pipe or a socket, which is on no mount, or a file that is known by the
    /// object which is kept for it. As long as this is here no other has its place.
    File(TcbWeak<dyn narf_filesystem::FileOps>),
    /// Such a directory.
    Directory(TcbWeak<dyn narf_filesystem::DirOps>),
    Mount(narf_filesystem::WeakMountView),
    #[cfg_attr(not(feature = "container"), allow(dead_code))]
    Namespace(Weak<narf_filesystem::MountNamespace>),
}

impl Lifetime {
    /// The object is there no more.
    pub(crate) fn is_over(&self) -> bool {
        match self {
            Self::Told => false,
            Self::File(file) => file.strong_count() == 0,
            Self::Directory(dir) => dir.strong_count() == 0,
            Self::Mount(mount) => mount.is_gone(),
            Self::Namespace(ns) => ns.strong_count() == 0,
        }
    }
}

/// `struct fsnotify_mark`.
pub(crate) struct Mark {
    pub(crate) group: Arc<Group>,
    pub(crate) object: Object,
    /// The object is a directory.
    pub(crate) is_dir: bool,
    /// The descriptor of an inotify watch.
    pub(crate) wd: i32,
    pub(crate) mask: AtomicU32,
    /// The events that are not to be told of, though a mark asks for them.
    pub(crate) ignore: AtomicU32,
    pub(crate) flags: AtomicU32,
    /// The `st_dev` and `st_ino` of the object, for `fdinfo`.
    pub(crate) dev: u64,
    pub(crate) ino: u64,
    /// `statfs`'s `f_fsid` of the filesystem, in a group that reports file ids.
    pub(crate) fsid: u64,
    pub(crate) lifetime: Lifetime,
    /// Keeps the inode's identity from being used for another one.
    pub(crate) hold: IrqSafeSpinLock<Option<InodeHold>>,
    /// The group's user has the mark; `None` where those are not counted.
    pub(crate) _held: Option<Holding>,
    /// `FSNOTIFY_MARK_FLAG_ATTACHED`.
    pub(crate) attached: AtomicBool,
    /// `inotify_inode_mark_cachep`, `fanotify_mark_cache`: the memory cgroup of the task
    /// that made it, which has room for [`Mark::BYTES`] before it takes a lock.
    pub(crate) _memory: narf_memory::KernelCharge,
}

impl Mark {
    pub(crate) const BYTES: u64 = size_of::<Self>() as u64;

    pub(crate) fn mask(&self) -> u32 {
        self.mask.load(Ordering::Acquire)
    }

    pub(crate) fn has(&self, flag: u32) -> bool {
        self.flags.load(Ordering::Acquire) & flag != 0
    }

    pub(crate) fn is_attached(&self) -> bool {
        self.attached.load(Ordering::Acquire)
    }

    /// `fsnotify_ignored_events`.
    fn ignored_events(&self) -> u32 {
        self.ignore.load(Ordering::Acquire) & bits::ALL
    }

    /// `fsnotify_ignore_mask`: what is ignored, with the flags that say of whom.
    fn ignore_mask(&self) -> u32 {
        let ignore = self.ignore.load(Ordering::Acquire);
        if self.has(flags::HAS_IGNORE_FLAGS) {
            return ignore;
        }
        // Events on a directory always, and those on its children if the mark
        // asks for any.
        let on_child = self.mask() & bits::EVENT_ON_CHILD;
        ((ignore | bits::ISDIR) & !bits::EVENT_ON_CHILD) | on_child
    }

    /// `fsnotify_effective_ignore_mask`.
    pub(crate) fn effective_ignore(&self, is_dir: bool, of_child: bool) -> u32 {
        let ignored = self.ignored_events();
        if ignored == 0 || !(is_dir || of_child) || applies(self.ignore_mask(), is_dir, of_child) {
            ignored
        } else {
            0
        }
    }

    /// `fsnotify_calc_mask`: what the object has to be watched for.
    pub(super) fn wanted(&self) -> u32 {
        let mask = self.mask();
        if self.ignored_events() == 0 {
            return mask;
        }
        let modify = if self.has(flags::IGNORED_SURV_MODIFY) {
            0
        } else {
            bits::MODIFY
        };
        mask | modify | self.ignore.load(Ordering::Acquire)
    }

    /// The object is there no more, and nobody says so ([`Lifetime`]).
    pub(crate) fn has_outlived_its_object(&self) -> bool {
        self.lifetime.is_over() && self.hold.lock().is_none()
    }
}

/// `fsnotify_mask_applicable`: whether a mask with these flags is about events on
/// a directory, and about those on a child of the marked one.
pub(crate) fn applies(mask: u32, is_dir: bool, of_child: bool) -> bool {
    (!is_dir || mask & bits::ISDIR != 0) && (!of_child || mask & bits::EVENT_ON_CHILD != 0)
}

/// The marks of one object, one of a group, in the order in which the groups are
/// told ([`Group::order`]).
pub(crate) type Marks = Arc<[Arc<Mark>]>;

/// `struct fsnotify_mark_connector`.
struct Connector {
    marks: Marks,
    /// What any of them has to be asked about.
    mask: u32,
    /// The inode has no name left, and goes when nobody uses it any more.
    orphan: bool,
}

const SHARDS: usize = 64;

#[repr(align(64))]
struct Shard(IrqSafeSpinLock<BTreeMap<Object, Connector>>);

static TABLE: [Shard; SHARDS] = [const { Shard(IrqSafeSpinLock::new(BTreeMap::new())) }; SHARDS];

const FILTER_SLOTS: usize = 16384;
/// How many objects with marks fall in each slot.
static FILTER: [AtomicU32; FILTER_SLOTS] = [const { AtomicU32::new(0) }; FILTER_SLOTS];

/// Every event bit that some object is watched for.
static INTEREST: AtomicU32 = AtomicU32::new(0);
/// For how many objects each bit is in their mask.
static TOTALS: IrqSafeSpinLock<[u32; 32]> = IrqSafeSpinLock::new([0; 32]);
/// How many objects are [`Connector::orphan`].
static ORPHANS: AtomicU32 = AtomicU32::new(0);
/// How many objects with marks are a pipe or a socket, which are on no mount.
static UNMOUNTED: AtomicU32 = AtomicU32::new(0);

/// Whether anybody in the system wants one of the events in `mask`.
#[inline]
pub(crate) fn interested(mask: u32) -> bool {
    INTEREST.load(Ordering::Relaxed) & mask != 0
}

/// Whether anybody in the system watches a pipe or a socket.
#[inline]
pub(crate) fn watches_unmounted() -> bool {
    UNMOUNTED.load(Ordering::Relaxed) != 0
}

fn hash(object: &Object) -> usize {
    let words = object.words();
    let hash = words.iter().fold(0xcbf2_9ce4_8422_2325_u64, |hash, word| {
        (hash ^ word)
            .wrapping_mul(0x0000_0100_0000_01b3)
            .rotate_left(23)
    });
    (hash ^ (hash >> 29)) as usize
}

/// False only for an object without marks.
#[inline]
pub(crate) fn maybe_marked(object: &Object) -> bool {
    FILTER[hash(object) % FILTER_SLOTS].load(Ordering::Acquire) != 0
}

fn shard(object: &Object) -> &'static Shard {
    &TABLE[(hash(object) >> 12) % SHARDS]
}

/// The mask of an object went from `old` to `new`.
fn count_interest(old: u32, new: u32) {
    if old == new {
        return;
    }
    let mut totals = TOTALS.lock();
    let mut interest = 0;
    for (bit, total) in totals.iter_mut().enumerate() {
        *total += (new >> bit) & 1;
        *total -= (old >> bit) & 1;
        interest |= u32::from(*total != 0) << bit;
    }
    INTEREST.store(interest, Ordering::Release);
}

/// What the marks of `object` ask for; 0 without any.
pub(crate) fn mask_of(object: &Object) -> u32 {
    if !maybe_marked(object) {
        return 0;
    }
    let table = shard(object).0.lock();
    table.get(object).map_or(0, |connector| connector.mask)
}

/// Whether `object` has marks, whatever they ask for.
pub(crate) fn is_marked(object: &Object) -> bool {
    maybe_marked(object) && shard(object).0.lock().contains_key(object)
}

/// The marks of `object`, if some are about an event in `mask`.
pub(crate) fn marks_of(object: &Object, mask: u32) -> Option<Marks> {
    if !maybe_marked(object) {
        return None;
    }
    let table = shard(object).0.lock();
    let connector = table.get(object)?;
    (connector.mask & mask != 0).then(|| Arc::clone(&connector.marks))
}

/// Replace the marks of `object` by what `change` makes of them. It may be called
/// again if they change meanwhile, and nothing happens on a `None`.
fn replace(object: &Object, change: impl Fn(&[Arc<Mark>]) -> Option<Vec<Arc<Mark>>>) {
    loop {
        let seen = {
            let table = shard(object).0.lock();
            table
                .get(object)
                .map(|connector| Arc::clone(&connector.marks))
        };
        let Some(marks) = change(seen.as_deref().unwrap_or_default()) else {
            return;
        };
        let marks: Marks = Arc::from(marks);
        let mask = marks.iter().fold(0, |mask, mark| mask | mark.wanted());
        let mut table = shard(object).0.lock();
        let is_as_seen = match (table.get(object), &seen) {
            (Some(connector), Some(seen)) => Arc::ptr_eq(&connector.marks, seen),
            (None, None) => true,
            _ => false,
        };
        if !is_as_seen {
            continue;
        }
        let slot = &FILTER[hash(object) % FILTER_SLOTS];
        let unmounted = u32::from(matches!(object, Object::Inode(inode) if inode.superblock == 0));
        let old = if marks.is_empty() {
            let old = table.remove(object);
            if let Some(old) = &old {
                slot.fetch_sub(1, Ordering::Release);
                UNMOUNTED.fetch_sub(unmounted, Ordering::Release);
                ORPHANS.fetch_sub(u32::from(old.orphan), Ordering::Release);
            }
            old
        } else if let Some(connector) = table.get_mut(object) {
            let new = Connector {
                marks,
                mask,
                orphan: connector.orphan,
            };
            Some(core::mem::replace(connector, new))
        } else {
            slot.fetch_add(1, Ordering::Release);
            UNMOUNTED.fetch_add(unmounted, Ordering::Release);
            let new = Connector {
                marks,
                mask,
                orphan: false,
            };
            table.insert(*object, new)
        };
        let mask = table.get(object).map_or(0, |connector| connector.mask);
        // In the order of the changes, so under the lock.
        count_interest(old.as_ref().map_or(0, |old| old.mask), mask);
        drop(table);
        // The last reference to a mark may go here.
        drop(old);
        return;
    }
}

/// `fsnotify_recalc_mask`: a mark of `object` asks for something else now.
pub(crate) fn recalculate(object: &Object) {
    replace(object, |marks| (!marks.is_empty()).then(|| marks.to_vec()));
}

/// `fsnotify_add_mark_locked`: from here on the group of `mark` is told. The
/// caller has made sure that it has no other mark on the object, and holds
/// [`Group::changing`].
pub(crate) fn attach(mark: &Arc<Mark>) {
    super::hooks::listen();
    if mark.mask() & bits::EVENT_ON_CHILD != 0 {
        crate::fd::names::learn_parents();
    }
    let previous = mark
        .group
        .marks
        .lock()
        .insert(mark.object, Arc::clone(mark));
    debug_assert!(
        previous.is_none_or(|other| !other.is_attached()),
        "two marks of a group on one object"
    );
    replace(&mark.object, |marks| {
        let at = marks.partition_point(|other| other.group.order() < mark.group.order());
        let mut marks = marks.to_vec();
        marks.insert(at, Arc::clone(mark));
        Some(marks)
    });
    if !mark.is_attached() {
        // The object went in the meantime.
        detach(mark);
    }
}

fn detach(mark: &Arc<Mark>) {
    replace(&mark.object, |marks| {
        let left = marks.iter().filter(|other| !Arc::ptr_eq(other, mark));
        let left: Vec<_> = left.cloned().collect();
        (left.len() != marks.len()).then_some(left)
    });
}

/// `fsnotify_destroy_mark`: the group is told no more by `mark`. False if
/// somebody else has ended it already.
pub(crate) fn destroy(mark: &Arc<Mark>) -> bool {
    if !mark.attached.swap(false, Ordering::AcqRel) {
        return false;
    }
    let listed = {
        let mut marks = mark.group.marks.lock();
        match marks.get(&mark.object) {
            Some(other) if Arc::ptr_eq(other, mark) => marks.remove(&mark.object),
            _ => None,
        }
    };
    detach(mark);
    drop(listed);
    mark.group.freeing(mark);
    // The inode may go before whoever is just being told by the mark is done.
    let hold = mark.hold.lock().take();
    drop(hold);
    true
}

/// The object is gone, and its marks with it.
pub(crate) fn take_marks(object: &Object) {
    let marks = {
        let table = shard(object).0.lock();
        table
            .get(object)
            .map(|connector| Arc::clone(&connector.marks))
    };
    for mark in marks.iter().flat_map(|marks| marks.iter()) {
        destroy(mark);
    }
}

/// Every marked object that `is_one` says yes to.
pub(crate) fn marked(is_one: impl Fn(&Object) -> bool) -> Vec<Object> {
    let mut found = Vec::new();
    for shard in &TABLE {
        found.extend(narf_lib::sync::snapshot_pre_reserved(
            || shard.0.lock(),
            |table| table.keys().filter(|object| is_one(object)).count(),
            |table, out| out.extend(table.keys().filter(|object| is_one(object)).copied()),
        ));
    }
    found
}

/// End the marks on what is gone without a word.
pub(crate) fn reap() {
    let untold = |object: &Object| match object {
        Object::Inode(inode) => inode.superblock == 0 || !inode.is_numbered(),
        Object::Mount(_) | Object::Namespace(_) => true,
        Object::Superblock(_) => false,
    };
    for object in marked(untold) {
        let marks = marks_of(&object, u32::MAX);
        let marks = marks.iter().flat_map(|marks| marks.iter());
        for mark in marks.filter(|mark| mark.has_outlived_its_object()) {
            destroy(mark);
        }
    }
}

/// The inode `object` lost its last name. Whether it has marks, which wait for
/// its last user.
pub(crate) fn set_orphan(object: &Object) -> bool {
    if !maybe_marked(object) {
        return false;
    }
    let mut table = shard(object).0.lock();
    let Some(connector) = table.get_mut(object) else {
        return false;
    };
    if !core::mem::replace(&mut connector.orphan, true) {
        ORPHANS.fetch_add(1, Ordering::Release);
    }
    true
}

/// Whether `object` has marks that wait for its last user to go.
pub(crate) fn is_orphan(object: &Object) -> bool {
    ORPHANS.load(Ordering::Acquire) != 0
        && maybe_marked(object)
        && (shard(object).0.lock().get(object)).is_some_and(|connector| connector.orphan)
}
