// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: include/linux/fsnotify_backend.h (fsnotify_connp_t,
// enum fsnotify_obj_type).

//! What can be watched, told apart by identity and never by path.
//!
//! Linux hangs the marks on `struct inode`, `struct mount`, `struct super_block`
//! and `struct mnt_namespace`. NARF has no inode that every open of a file
//! shares, so an [`Inode`] is the inode's number space and its [`InodeKey`]
//! there: the same through every hard link, bind mount and descriptor, in every
//! mount namespace, and after a rename.

use narf_filesystem::{DirOps, FileOps, FileType, InodeKey, SuperActive};

/// One inode of the system.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Inode {
    /// What `key` is unique in ([`SuperActive::inode_identity`]); 0 for a file
    /// on no mount, whose key has its device number.
    pub(crate) superblock: usize,
    pub(crate) key: InodeKey,
}

/// What a mark is on (`enum fsnotify_obj_type`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Object {
    Inode(Inode),
    /// By its id, which is never used for another mount.
    Mount(u64),
    /// By [`Inode::superblock`].
    Superblock(usize),
    /// By its id.
    Namespace(u64),
}

impl Object {
    /// All that tells it from others.
    pub(crate) fn words(&self) -> [u64; 5] {
        match *self {
            Self::Inode(Inode { superblock, key }) => {
                [0, superblock as u64, key.dev, key.space, key.ino]
            }
            Self::Mount(id) => [1, id, 0, 0, 0],
            Self::Superblock(superblock) => [2, superblock as u64, 0, 0, 0],
            Self::Namespace(id) => [3, id, 0, 0, 0],
        }
    }
}

/// The `dev` of a key that was made for a directory whose filesystem numbers
/// none, and for such a file.
const UNNUMBERED_DIR: u64 = u64::MAX;
const UNNUMBERED_FILE: u64 = u64::MAX - 1;

/// The key of `dir` in its superblock. A filesystem without inode numbers keeps
/// one object for each directory, so what stands for its address does, for as long
/// as somebody holds it.
pub(crate) fn directory_key(dir: &dyn DirOps) -> InodeKey {
    let key = dir.inode_key();
    if key.ino != 0 {
        return key;
    }
    let (object, space, ino) = dir.dcache_identity();
    InodeKey {
        dev: UNNUMBERED_DIR,
        space: 0,
        ino: InodeKey::stand_in([object as u64, space, ino]),
    }
}

/// The key of `file`, a directory or not, in its superblock.
pub(crate) fn file_key(file: &dyn FileOps) -> InodeKey {
    key_of(file, file.stat().mode.file_type)
}

fn key_of(file: &dyn FileOps, kind: FileType) -> InodeKey {
    if kind == FileType::Dir {
        if let Some(dir) = file.as_dir() {
            return directory_key(&*dir);
        }
    }
    let key = file.inode_key();
    if key.ino != 0 {
        return key;
    }
    InodeKey {
        dev: UNNUMBERED_FILE,
        space: 0,
        ino: InodeKey::stand_in([file.mmap_backing_identity() as u64, 0, 0]),
    }
}

impl Inode {
    /// The inode of `file` on the superblock `active`.
    pub(crate) fn of(file: &dyn FileOps, active: Option<&SuperActive>) -> Self {
        Self::of_kind(file, file.stat().mode.file_type, active)
    }

    /// [`Self::of`] for a file that is known to have the type `kind`.
    pub(crate) fn of_kind(
        file: &dyn FileOps,
        kind: FileType,
        active: Option<&SuperActive>,
    ) -> Self {
        let mut key = key_of(file, kind);
        let superblock = active.map_or(0, SuperActive::inode_identity);
        if active.is_none() && key.dev == 0 {
            key.dev = file.inode_attrs().dev;
        }
        Self { superblock, key }
    }

    /// Whether the filesystem gave it its key, which then is no other inode's for
    /// as long as this one has a name.
    pub(crate) fn is_numbered(&self) -> bool {
        !matches!(self.key.dev, UNNUMBERED_DIR | UNNUMBERED_FILE)
    }
}
