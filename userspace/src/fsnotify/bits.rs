// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: include/linux/fsnotify_backend.h (FS_*).

//! The event bits (`FS_*`), which inotify's `IN_*` and fanotify's `FAN_*` bits
//! equal.

pub(crate) const ACCESS: u32 = 0x0000_0001;
pub(crate) const MODIFY: u32 = 0x0000_0002;
pub(crate) const ATTRIB: u32 = 0x0000_0004;
pub(crate) const CLOSE_WRITE: u32 = 0x0000_0008;
pub(crate) const CLOSE_NOWRITE: u32 = 0x0000_0010;
pub(crate) const OPEN: u32 = 0x0000_0020;
pub(crate) const MOVED_FROM: u32 = 0x0000_0040;
pub(crate) const MOVED_TO: u32 = 0x0000_0080;
pub(crate) const CREATE: u32 = 0x0000_0100;
pub(crate) const DELETE: u32 = 0x0000_0200;
pub(crate) const DELETE_SELF: u32 = 0x0000_0400;
pub(crate) const MOVE_SELF: u32 = 0x0000_0800;
pub(crate) const OPEN_EXEC: u32 = 0x0000_1000;
pub(crate) const UNMOUNT: u32 = 0x0000_2000;
pub(crate) const Q_OVERFLOW: u32 = 0x0000_4000;
/// `IN_IGNORED` to inotify, which has no errors to tell of.
pub(crate) const ERROR: u32 = 0x0000_8000;
pub(crate) const OPEN_PERM: u32 = 0x0001_0000;
pub(crate) const ACCESS_PERM: u32 = 0x0002_0000;
pub(crate) const OPEN_EXEC_PERM: u32 = 0x0004_0000;
pub(crate) const PRE_ACCESS: u32 = 0x0010_0000;
pub(crate) const MNT_ATTACH: u32 = 0x0100_0000;
pub(crate) const MNT_DETACH: u32 = 0x0200_0000;
/// In a mark's mask: it asks for events on the children of the directory, or
/// for the directory and the name of what an event is about.
pub(crate) const EVENT_ON_CHILD: u32 = 0x0800_0000;
pub(crate) const RENAME: u32 = 0x1000_0000;
/// The event is about a directory; in a mark's mask, it asks for those too.
pub(crate) const ISDIR: u32 = 0x4000_0000;

pub(crate) const CLOSE: u32 = CLOSE_WRITE | CLOSE_NOWRITE;
pub(crate) const MOVE: u32 = MOVED_FROM | MOVED_TO;
/// `FSNOTIFY_PRE_CONTENT_EVENTS`.
pub(crate) const PRE_CONTENT: u32 = PRE_ACCESS;
/// `FSNOTIFY_CONTENT_PERM_EVENTS`.
pub(crate) const CONTENT_PERM: u32 = OPEN_PERM | OPEN_EXEC_PERM | ACCESS_PERM;
/// `ALL_FSNOTIFY_PERM_EVENTS`: whoever causes one waits for the answer.
pub(crate) const PERM: u32 = CONTENT_PERM | PRE_CONTENT;
pub(crate) const MNT: u32 = MNT_ATTACH | MNT_DETACH;
/// `ALL_FSNOTIFY_DIRENT_EVENTS`: told to the directory whose entry changed.
pub(crate) const DIRENT: u32 = CREATE | DELETE | MOVE | RENAME;
/// `FS_EVENTS_POSS_ON_CHILD`, which is `FS_EVENTS_POSS_TO_PARENT` as well.
pub(crate) const ON_CHILD: u32 = PERM | ACCESS | MODIFY | ATTRIB | CLOSE | OPEN | OPEN_EXEC;
/// `ALL_FSNOTIFY_EVENTS`: what is not a flag.
pub(crate) const ALL: u32 =
    DIRENT | ON_CHILD | DELETE_SELF | MOVE_SELF | UNMOUNT | Q_OVERFLOW | ERROR | MNT;
