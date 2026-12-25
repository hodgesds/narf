// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: include/linux/fsnotify.h, fs/notify/fsnotify.c,
// fs/dcache.c (d_delete, dentry_unlink_inode), fs/namei.c.

//! Which inode the filesystem calls are about.

use narf_filesystem::FileType;

use super::object::{self, Inode};
use crate::handlers::{self, current_task_id};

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
