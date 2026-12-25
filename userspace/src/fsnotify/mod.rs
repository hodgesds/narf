// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: fs/notify/fsnotify.c, include/linux/fsnotify.h.

//! Watching files, directories, mounts and filesystems for changes: what inotify
//! and fanotify share.
//!
//! A mark is on an object and never on a path ([`object`]). The filesystem calls
//! say what they did through [`hooks`], and [`tell`] hands it to the marks of the
//! inode, of the directory it is in, of the mount and of the filesystem, one group
//! after the other ([`mark`], [`group`]). [`inotify`] and [`fanotify`] turn it into
//! what their readers get.

pub(crate) mod bits;
pub(crate) mod fanotify;
pub(crate) mod group;
pub(crate) mod hooks;
pub(crate) mod inotify;
pub(crate) mod mark;
pub(crate) mod object;

use alloc::sync::Arc;
use core::sync::atomic::Ordering;

use crate::fd::names::FileName;
use group::Kind;
use mark::{flags, Mark, Marks};
use object::{Inode, Object};

/// Which object of an event a mark is on (`enum fsnotify_iter_type`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Side {
    /// The inode that the event is about, or the directory of an entry.
    Inode,
    Mount,
    Superblock,
    /// The directory of the inode, which asks for what happens to its children.
    Parent,
    /// The directory that something was renamed to.
    NewDirectory,
    Namespace,
}

const SIDES: usize = 6;

/// The marks of one group that an event concerns, by [`Side`].
#[derive(Default)]
pub(crate) struct Hit<'a>([Option<&'a Arc<Mark>>; SIDES]);

impl<'a> Hit<'a> {
    pub(crate) fn on(&self, side: Side) -> Option<&'a Arc<Mark>> {
        self.0[side as usize]
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (Side, &'a Arc<Mark>)> + '_ {
        const ORDER: [Side; SIDES] = [
            Side::Inode,
            Side::Mount,
            Side::Superblock,
            Side::Parent,
            Side::NewDirectory,
            Side::Namespace,
        ];
        ORDER
            .into_iter()
            .filter_map(|side| Some((side, self.on(side)?)))
    }
}

/// Something that happened: the arguments of `fsnotify()`.
#[derive(Clone, Copy, Default)]
pub(crate) struct Event<'a> {
    /// The event bits, [`bits::ISDIR`], and [`bits::EVENT_ON_CHILD`] if the
    /// directory asks for it.
    pub(crate) mask: u32,
    /// The inode that it happened to (`data`), if that is known.
    pub(crate) inode: Option<Inode>,
    /// It is told to the marks of [`Self::inode`], and not to those of
    /// [`Self::directory`] as the change of an entry is.
    pub(crate) to_inode: bool,
    pub(crate) directory: Option<Inode>,
    /// The name in [`Self::directory`].
    pub(crate) name: Option<&'a str>,
    /// `FSNOTIFY_EVENT_PATH`: the open file that it was done by.
    pub(crate) file: Option<&'a FileName>,
    /// Where something was renamed to ([`bits::RENAME`]).
    pub(crate) renamed: Option<(Inode, &'a str)>,
    /// The filesystem ([`Inode::superblock`]), but for one about a mount.
    pub(crate) superblock: Option<usize>,
    /// What ties the halves of a move together.
    pub(crate) cookie: u32,
    /// Offset and length of the access that a [`bits::PRE_ACCESS`] is about.
    pub(crate) range: Option<(u64, u64)>,
    /// The errno of a [`bits::ERROR`].
    pub(crate) error: i32,
    /// The namespace and the mount that was attached or detached.
    pub(crate) mount: Option<(u64, u64)>,
}

/// `fsnotify()`: tell every group that has a mark on one of the event's objects
/// and asks for it. An error, a positive errno, is what a group answered to a
/// permission event; nobody is asked after that.
#[inline(never)]
pub(crate) fn tell(event: &Event<'_>) -> Result<(), i64> {
    let test = event.mask & bits::ALL;
    let mount = event.file.and_then(|file| file.mount_id);
    let (inode, second) = if event.to_inode {
        let parent = event
            .directory
            .filter(|_| event.mask & bits::EVENT_ON_CHILD != 0);
        (event.inode, parent)
    } else {
        // The change of an entry is told to the directory.
        (event.directory, event.renamed.map(|(to, _)| to))
    };
    let of = |object: Option<Object>| object.and_then(|object| mark::marks_of(&object, u32::MAX));
    let lists: [Option<Marks>; 5] = [
        of(inode.map(Object::Inode)),
        of(mount.map(Object::Mount)),
        of(event.superblock.map(Object::Superblock)),
        of(second.map(Object::Inode)),
        of(event.mount.map(|(ns, _)| Object::Namespace(ns))),
    ];
    // Once one of them is about it, all are looked at. A change may have to clear
    // what is ignored, and a mark says so in what it wants.
    let mut marks = lists.iter().flatten().flat_map(|marks| marks.iter());
    if !marks.any(|mark| mark.wanted() & test != 0) {
        return Ok(());
    }
    let second_side = if event.to_inode {
        Side::Parent
    } else {
        Side::NewDirectory
    };
    let sides = [
        Side::Inode,
        Side::Mount,
        Side::Superblock,
        second_side,
        Side::Namespace,
    ];
    // Each list is in the order of its groups: merge them.
    let mut at = [0usize; 5];
    loop {
        let next = |list: usize| lists[list].as_deref().and_then(|marks| marks.get(at[list]));
        let Some(order) = (0..5).filter_map(next).map(|mark| mark.group.order()).min() else {
            return Ok(());
        };
        let mut hit = Hit::default();
        let mut taken = [false; 5];
        for (list, (taken, side)) in taken.iter_mut().zip(sides).enumerate() {
            if let Some(mark) = next(list).filter(|mark| mark.group.order() == order) {
                *taken = true;
                if mark.is_attached() && !mark.has_outlived_its_object() {
                    hit.0[side as usize] = Some(mark);
                }
            }
        }
        for (at, taken) in at.iter_mut().zip(taken) {
            *at += usize::from(taken);
        }
        tell_group(event, &hit)?;
    }
}

/// `send_to_group`.
fn tell_group(event: &Event<'_>, hit: &Hit<'_>) -> Result<(), i64> {
    let is_dir = event.mask & bits::ISDIR != 0;
    let mut group = None;
    let (mut asked, mut ignored) = (0, 0);
    for (side, mark) in hit.iter() {
        if event.mask & bits::MODIFY != 0 && !mark.has(flags::IGNORED_SURV_MODIFY) {
            mark.ignore.store(0, Ordering::Release);
        }
        asked |= mark.mask();
        ignored |= mark.effective_ignore(is_dir, side == Side::Parent);
        group = Some(&mark.group);
    }
    if event.mask & bits::ALL & asked & !ignored == 0 {
        return Ok(());
    }
    let Some(group) = group else {
        return Ok(());
    };
    match &group.kind {
        Kind::Inotify(instance) => {
            instance.handle(group, event, hit);
            Ok(())
        }
        Kind::Fanotify(listener) => listener.handle(group, event, hit),
    }
}

/// `__fsnotify_parent`: `event` is about the inode of a file or a directory that
/// has a name in [`Event::directory`]. The directory is told as well if it asks for
/// what happens to its children, and whoever else wants to know the name gets it.
/// `special` is `d_is_special` of it.
pub(crate) fn tell_with_parent(mut event: Event<'_>, special: bool) -> Result<(), i64> {
    event.to_inode = true;
    let is_dir = event.mask & bits::ISDIR != 0;
    let parent = event.directory.map_or(0, |directory| {
        let mask = mark::mask_of(&Object::Inode(directory));
        if mask & bits::EVENT_ON_CHILD != 0 {
            mask & bits::ON_CHILD
        } else {
            0
        }
    });
    // Reads and writes of a device or a pipe are not on the filesystem of the
    // directory, and tell too much of who uses it.
    let by_file = event.file.is_some() || event.range.is_some();
    let unseen = special && by_file && event.mask & (bits::ACCESS | bits::MODIFY) != 0;
    if event.mask & parent & bits::ALL != 0 && !unseen {
        event.mask |= bits::EVENT_ON_CHILD;
    } else if is_dir || !wants_parent(&event) {
        event.directory = None;
        event.name = None;
    }
    tell(&event)
}

/// `fsnotify_event_needs_parent`: whether a mark on the inode, the mount or the
/// filesystem wants to know the directory and the name.
fn wants_parent(event: &Event<'_>) -> bool {
    let objects = [
        event.inode.map(Object::Inode),
        (event.file.and_then(|file| file.mount_id)).map(Object::Mount),
        event.superblock.map(Object::Superblock),
    ];
    objects.into_iter().flatten().any(|object| {
        let mask = mark::mask_of(&object);
        mask & bits::EVENT_ON_CHILD != 0 && mask & bits::ON_CHILD & event.mask != 0
    })
}
