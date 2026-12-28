// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux reference (v7.1-rc5): security/landlock/fs.c (`find_rule`,
// `is_access_to_paths_allowed`).

//! From the path of a system call to the [`Node`]s that rules are looked up
//! for: the file, and every directory above it.
//!
//! Linux's hooks are handed the dentry that the walk of the path ended at. In
//! NARF a system call has the resolved path (symbolic links and `..` are gone
//! from it) and the inode it found there. The path is walked again here for the
//! directories above. Somebody may have changed the tree in between, for
//! instance to put an allowed directory where a forbidden one was, so the walk
//! has to end at the inode that the system call is going to use. If it does not,
//! it is made again, and in the end the request is refused.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_filesystem::{
    Dentry, DirOps, FileOps, FsInstance, InodeKey, MountLink, PinnedMountLookup, SuperActive,
};

use super::{Found, Node};
use crate::handlers::{
    current_mount_namespace, current_resolve_absolute_with_root_identity, poll_io_to_completion,
};
use narf_lib::tcb_arena::TcbArc;

/// How often a path is walked before a tree that keeps changing under it is
/// given up on.
const ATTEMPTS: usize = 4;

/// The path of the directory that the last component of `path` is in.
pub(super) fn parent_of(path: &str) -> &str {
    match path.rfind('/') {
        Some(0) | None => "/",
        Some(slash) => &path[..slash],
    }
}

/// The last component of `path`.
pub(super) fn last_of(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// A directory, and where it is.
pub(super) struct Directory {
    /// The directory and every one above it.
    pub(super) nodes: Vec<Node>,
    /// How many of `nodes` are on the mount the directory is on.
    on_mount: usize,
    /// The id of that mount.
    pub(super) mount: u64,
    superblock: usize,
    /// Its path within the filesystem, without a trailing slash.
    place: String,
}

impl Directory {
    /// The directory up to the root of its mount.
    pub(super) fn on_mount(&self) -> &[Node] {
        &self.nodes[..self.on_mount]
    }

    /// The root of the mount and everything above it.
    pub(super) fn mount_root_and_above(&self) -> &[Node] {
        &self.nodes[self.on_mount.saturating_sub(1)..]
    }

    /// The node of `found`, which has the name `name` in this directory.
    pub(super) fn child(&self, name: &str, found: Found<'_>) -> Node {
        node(self.superblock, key_of(found), || {
            alloc::format!("{}/{name}", self.place)
        })
    }
}

pub(super) fn key_of(found: Found<'_>) -> InodeKey {
    match found {
        Found::Dir(dir) => dir.inode_key(),
        Found::File(file) => file.inode_key(),
    }
}

fn node(superblock: usize, key: InodeKey, place: impl FnOnce() -> String) -> Node {
    if key.ino == 0 {
        Node::Named {
            superblock,
            path: place(),
        }
    } else {
        Node::Inode { superblock, key }
    }
}

fn superblock_of(mount: &MountLink) -> usize {
    TcbArc::as_ptr(&mount.active) as usize
}

/// Where the root of the mount `fs` is within the filesystem, without a trailing
/// slash. The mounts of one filesystem need not start at the same directory.
fn place_of_root(fs: &dyn FsInstance) -> String {
    let mut place = fs.show_root();
    if place.ends_with('/') {
        place.pop();
    }
    place
}

/// Where `dentry`, which is on `mount`, is within the filesystem, without a
/// trailing slash.
fn place_of(dentry: &Dentry, mount: &MountLink) -> String {
    let mut place = place_of_root(&*mount.fs);
    let below = Dentry::d_path(dentry, &mount.root).unwrap_or_default();
    if below != "/" {
        place.push_str(&below);
    }
    place
}

/// The node of `found`, the root of the mount `fs`.
pub(super) fn root_node(
    superblock: &TcbArc<SuperActive>,
    fs: &dyn FsInstance,
    found: Found<'_>,
) -> Node {
    node(TcbArc::as_ptr(superblock) as usize, key_of(found), || {
        place_of_root(fs)
    })
}

/// What the walk of a path came to.
struct Walked {
    /// The directory, and those above it, each with its mount.
    above: Vec<(TcbArc<Dentry>, MountLink)>,
    /// The path is a file that is itself a mount (`mount --bind file file`).
    /// `above` then starts at the stand-in directory of that mount.
    file_mount: bool,
}

fn walk(path: &str) -> Option<Walked> {
    let (root, rel, mount_id) =
        current_resolve_absolute_with_root_identity(path, |_, root, rel, (id, _)| {
            (root, String::from(rel), id)
        })?;
    let ns = current_mount_namespace();
    let mounts: &dyn PinnedMountLookup = match &ns {
        Some(ns) => &**ns,
        None => narf_filesystem::registry(),
    };
    let mount = mounts.mount_by_id(mount_id)?;
    let file_mount = rel.is_empty() && mount.root_is_file;
    let dir = if rel.is_empty() {
        root
    } else {
        poll_io_to_completion(narf_filesystem::resolve_directory_dentry_async(root, &rel))?.ok()?
    };
    let above =
        poll_io_to_completion(narf_filesystem::ancestors_async(dir, mount, mounts))?.ok()?;
    Some(Walked { above, file_mount })
}

/// Whether two objects are the same inode, as far as they tell.
fn same_inode(a: Found<'_>, b: Found<'_>) -> bool {
    let dev = |found: Found<'_>| match found {
        Found::Dir(dir) => dir.inode_attrs().dev,
        Found::File(file) => file.inode_attrs().dev,
    };
    let (dev_a, dev_b) = (dev(a), dev(b));
    key_of(a) == key_of(b) && (dev_a == dev_b || dev_a == 0 || dev_b == 0)
}

fn directory_nodes(above: &[(TcbArc<Dentry>, MountLink)]) -> Vec<Node> {
    above
        .iter()
        .map(|(dentry, mount)| {
            let key = dentry.directory().map_or(NO_KEY, |dir| dir.inode_key());
            node(superblock_of(mount), key, || place_of(dentry, mount))
        })
        .collect()
}

const NO_KEY: InodeKey = InodeKey {
    dev: 0,
    space: 0,
    ino: 0,
};

/// The directory at the resolved path `path`, which has to be `expected`.
pub(super) fn directory(path: &str, expected: &dyn DirOps) -> Option<Directory> {
    (0..ATTEMPTS).find_map(|_| {
        let walked = walk(path)?;
        let (dentry, mount) = walked.above.first()?;
        let found = dentry.directory()?;
        if !same_inode(Found::Dir(&*found), Found::Dir(expected)) {
            return None;
        }
        Some(Directory {
            nodes: directory_nodes(&walked.above),
            on_mount: walked
                .above
                .iter()
                .take_while(|(_, on)| on.id == mount.id)
                .count(),
            mount: mount.id,
            superblock: superblock_of(mount),
            place: place_of(dentry, mount),
        })
    })
}

/// `found`, which is at the resolved path `path`, and every directory above it.
pub(super) fn nodes_of(path: &str, found: Found<'_>) -> Option<Vec<Node>> {
    if let Some((file, opened)) = crate::handlers::open_file_at(path) {
        return nodes_of_deleted(&opened, &*file);
    }
    let file = match found {
        Found::Dir(dir) => return directory(path, dir).map(|dir| dir.nodes),
        Found::File(file) => file,
    };
    (0..ATTEMPTS).find_map(|_| file_nodes(path, file))
}

fn file_nodes(path: &str, file: &dyn FileOps) -> Option<Vec<Node>> {
    let found = Found::File(file);
    if let Some(walked) = walk(path).filter(|walked| walked.file_mount) {
        let (_, mount) = walked.above.first()?;
        let mut nodes = directory_nodes(&walked.above[1..]);
        nodes.insert(0, root_node(&mount.active, &*mount.fs, found));
        return Some(nodes);
    }
    let name = last_of(path);
    let walked = walk(parent_of(path))?;
    let (dentry, mount) = walked.above.first()?;
    let dir = dentry.directory()?;
    let there = entry(&*dir, name)?;
    if !same_inode(Found::File(&*there), found) {
        return None;
    }
    let mut nodes = directory_nodes(&walked.above);
    let leaf = node(superblock_of(mount), key_of(found), || {
        alloc::format!("{}/{name}", place_of(dentry, mount))
    });
    nodes.insert(0, leaf);
    Some(nodes)
}

/// The nodes for the file `ops`, open as `description`, whose name is gone, or
/// covered by a mount: the file, the directory it is or was in and those above
/// that.
///
/// LINUX-GAP: `None` where that directory is covered itself, or is not in the
/// caller's mount namespace. Linux goes up from the file's own mount.
pub(super) fn nodes_of_deleted(
    description: &crate::fd::OpenFileDescription,
    ops: &dyn FileOps,
) -> Option<Vec<Node>> {
    (0..ATTEMPTS).find_map(|_| {
        let name = description.name().filter(|name| !name.orphan)?;
        let walked = walk(parent_of(&name.path))?;
        let (dentry, mount) = walked.above.first()?;
        // The directory may just have moved, and another be in its place, of this
        // filesystem or of one that is mounted there.
        let dir = dentry.directory()?;
        let is_there = match &name.parent {
            Some(parent) => dir.inode_key() == parent.key,
            None => !name.deleted && is_at(&*dir, last_of(&name.path), ops),
        };
        let is_same_mount = description
            .mount_reference()
            .is_none_or(|active| TcbArc::ptr_eq(&active, &mount.active));
        if walked.file_mount || !is_same_mount || !is_there {
            return None;
        }
        let mut nodes = directory_nodes(&walked.above);
        let leaf = node(superblock_of(mount), key_of(Found::File(ops)), || {
            alloc::format!("{}/{}", place_of(dentry, mount), last_of(&name.path))
        });
        nodes.insert(0, leaf);
        Some(nodes)
    })
}

/// The object that the resolved path `path` leads to, if that is `file`: what
/// the filesystem has there, where opening a device, pipe or socket makes
/// something else.
pub(super) fn in_filesystem(path: &str, file: &dyn FileOps) -> Option<TcbArc<dyn FileOps>> {
    let walked = walk(parent_of(path))?;
    let dir = walked.above.first()?.0.directory()?;
    let there = entry(&*dir, last_of(path))?;
    // The next pseudoterminal gets the number of a closed one.
    let is_other_tty = matches!((there.tty_id(), file.tty_id()), (Some(a), Some(b)) if a != b);
    (there.ino() == file.ino() && !is_other_tty).then_some(there)
}

fn entry(dir: &dyn DirOps, name: &str) -> Option<TcbArc<dyn FileOps>> {
    match dir.lookup(name) {
        Some(there) => Some(there),
        None => poll_io_to_completion(dir.lookup_async(name))?.ok(),
    }
}

/// Whether the entry `name` of `dir` is the open file `file`.
pub(super) fn is_at(dir: &dyn DirOps, name: &str, file: &dyn FileOps) -> bool {
    let file = Found::File(file);
    key_of(file).ino != 0
        && entry(dir, name).is_some_and(|there| same_inode(Found::File(&*there), file))
}
