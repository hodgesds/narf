// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: fs/notify/fsnotify.c, include/linux/fsnotify.h.

//! Watching files, directories, mounts and filesystems for changes.
//!
//! What is watched is an object and never a path ([`object`]).

pub(crate) mod hooks;
pub(crate) mod object;
