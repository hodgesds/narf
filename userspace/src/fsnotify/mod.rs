// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: fs/notify/fsnotify.c, include/linux/fsnotify.h.

//! Watching files, directories, mounts and filesystems for changes.
//!
//! A mark is on an object and never on a path ([`object`], [`mark`]). It belongs to
//! a group, which has a queue of events for its reader ([`group`]).

pub(crate) mod bits;
pub(crate) mod group;
pub(crate) mod hooks;
pub(crate) mod mark;
pub(crate) mod object;
