// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: fs/exportfs/expfs.c, include/linux/exportfs.h,
// fs/fhandle.c, fs/notify/fdinfo.c (show_mark_fhandle).

//! File handles: what names an inode of a filesystem to a program, in
//! `name_to_handle_at(2)`, `open_by_handle_at(2)`, fanotify's records and
//! `fdinfo`. It is the same wherever a program gets one, so that they can be
//! compared.
//!
//! LINUX-GAP: NARF's filesystems cannot be asked for an inode by its number, so
//! [`find`] looks where the inode was seen last and then through the mount.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_filesystem::{DirOps, FileOps, FileType, HeldInode, InodeKey};
use narf_lib::sync::IrqSafeSpinLock;

use crate::errno::{EINTR, ESTALE};
use crate::fd::{names, Description};
use crate::fsnotify::object::{self, Inode};
use crate::handlers::{self, current_task_id, poll_blocking};

/// `MAX_HANDLE_SZ`.
pub(crate) const MAX_HANDLE_SZ: usize = 128;
/// `FILEID_INO64_GEN`: the inode number and 32 bits that tell it from others with that
/// number, 0 where the filesystem has nothing that does.
const FILEID_INO64_GEN: u8 = 0x81;
/// `FILEID_KERNFS`: the "64 bit unique kernfs id" of a file on cgroupfs and
/// nothing else. The id of a directory is its cgroup's.
pub(crate) const FILEID_KERNFS: u8 = 0xfe;
/// `FILEID_INVALID`.
pub(crate) const FILEID_INVALID: u8 = 0xff;
/// The whole [`InodeKey`], where [`FILEID_INO64_GEN`] has no room for it.
const FILEID_NARF_KEY: u8 = 0x4e;

/// The longest handle that [`FileHandle`] can be.
const LONGEST: usize = 24;

/// `struct file_handle`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FileHandle {
    pub(crate) kind: u8,
    len: u8,
    bytes: [u8; LONGEST],
}

impl FileHandle {
    /// For what has no inode, or none that can be named.
    pub(crate) const INVALID: Self = Self {
        kind: FILEID_INVALID,
        len: 0,
        bytes: [0; LONGEST],
    };

    pub(crate) fn new(kind: u8, words: &[u8]) -> Self {
        let mut bytes = [0; LONGEST];
        bytes[..words.len()].copy_from_slice(words);
        Self {
            kind,
            len: words.len() as u8,
            bytes,
        }
    }

    /// `exportfs_encode_fid`.
    pub(crate) fn of(inode: &Inode) -> Self {
        let InodeKey { dev, space, ino } = inode.key;
        if is_kernfs(inode.superblock) {
            return Self::new(FILEID_KERNFS, &ino.to_ne_bytes());
        }
        let mut words = [0u8; LONGEST];
        words[..8].copy_from_slice(&ino.to_ne_bytes());
        if let (0, Ok(generation)) = (dev, u32::try_from(space)) {
            words[8..12].copy_from_slice(&generation.to_ne_bytes());
            return Self::new(FILEID_INO64_GEN, &words[..12]);
        }
        words[8..16].copy_from_slice(&space.to_ne_bytes());
        words[16..24].copy_from_slice(&dev.to_ne_bytes());
        Self::new(FILEID_NARF_KEY, &words)
    }

    /// `f_handle`.
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

/// The key that the handle with this type and these bytes names. `None` for one
/// that is not NARF's.
fn key_of(kind: i32, bytes: &[u8]) -> Option<InodeKey> {
    let word = |at: usize| Some(u64::from_ne_bytes(bytes.get(at..at + 8)?.try_into().ok()?));
    if kind == i32::from(FILEID_INO64_GEN) {
        let generation = bytes.get(8..12)?.try_into().ok()?;
        return Some(InodeKey {
            dev: 0,
            space: u64::from(u32::from_ne_bytes(generation)),
            ino: word(0)?,
        });
    }
    (kind == i32::from(FILEID_NARF_KEY)).then_some(InodeKey {
        dev: word(16)?,
        space: word(8)?,
        ino: word(0)?,
    })
}

/// Whether the handles of the filesystem with these inodes are kernfs's. cgroupfs
/// is the one kernfs that makes handles (`KERNFS_ROOT_SUPPORT_EXPORTOP`).
pub(crate) fn is_kernfs(superblock: usize) -> bool {
    superblock == narf_filesystem::shared_inodes::CGROUP2
}

/// `exportfs_can_decode_fh`: whether a filesystem of the type `fs_type` can find a
/// file by its handle. The others, which Linux gives no `s_export_op`, only have
/// handles to tell files apart (`AT_HANDLE_FID`).
pub(crate) fn can_decode(fs_type: &str) -> bool {
    !matches!(
        fs_type,
        "proc"
            | "sysfs"
            | "debugfs"
            | "tracefs"
            | "securityfs"
            | "devpts"
            | "mqueue"
            | "bpf"
            | "pstore"
            | "efivarfs"
            | "configfs"
            | "fusectl"
            | "binfmt_misc"
            | "hugetlbfs"
            | "autofs"
            | "selinuxfs"
    )
}

/// `st_dev` as the kernel has it (`MKDEV`), which `fdinfo` prints.
pub(crate) fn kernel_dev(dev: u64) -> u64 {
    // `new_encode_dev`: the low 8 bits of the minor, the major, and the rest.
    let major = (dev >> 8) & 0xfff;
    let minor = (dev & 0xff) | ((dev >> 12) & 0xf_ff00);
    (major << 20) | minor
}

/// `show_mark_fhandle`.
pub(crate) fn show(out: &mut String, inode: &Inode) {
    use core::fmt::Write as _;
    let handle = FileHandle::of(inode);
    let (len, kind) = (handle.len, handle.kind);
    let _ = write!(out, "fhandle-bytes:{len:x} fhandle-type:{kind:x} f_handle:");
    for byte in handle.bytes() {
        let _ = write!(out, "{byte:02x}");
    }
}

/// Where the inodes that programs got a handle for were at that time.
struct Seen {
    at: BTreeMap<Inode, Arc<str>>,
    /// The order they came in: the first goes when there are too many.
    order: VecDeque<Inode>,
}

static SEEN: IrqSafeSpinLock<Seen> = IrqSafeSpinLock::new(Seen {
    at: BTreeMap::new(),
    order: VecDeque::new(),
});

const MOST_SEEN: usize = 1024;

/// A program gets the handle of `inode`, which the host path `path` leads to.
pub(crate) fn note_place(inode: Inode, path: &str) {
    let path: Arc<str> = Arc::from(path);
    let mut seen = SEEN.lock();
    let previous = seen.at.insert(inode, path);
    let mut forgotten = None;
    if previous.is_none() {
        seen.order.push_back(inode);
        if seen.order.len() > MOST_SEEN {
            let first = seen.order.pop_front();
            forgotten = first.and_then(|first| seen.at.remove(&first));
        }
    }
    drop(seen);
    drop((previous, forgotten));
}

/// Where the inode that a handle names is.
pub(crate) enum Found {
    /// At this host path.
    At(String),
    /// It has no name any more, or never had one, and is open as this.
    Open(Arc<dyn FileOps>, Description),
}

/// `exportfs_decode_fh`: the inode that the handle names, on the mount that the
/// calling task has at `on`. Errors are positive errnos: `ESTALE` if it is not there,
/// or not of this filesystem.
pub(crate) fn find(on: &str, kind: i32, bytes: &[u8]) -> Result<Found, i64> {
    let key = key_of(kind, bytes).ok_or(ESTALE)?;
    let task = current_task_id();
    let (mount, _, active) = handlers::mount_reference_at(task, on).ok_or(ESTALE)?;
    let superblock = active.inode_identity();
    let wanted = Inode { superblock, key };
    let is_at = |path: &str| {
        handlers::mount_reference_at(task, path).is_some_and(|(there, _, _)| there == mount)
            && crate::fsnotify::hooks::inode_at(path) == Some(wanted)
    };
    let seen = SEEN.lock().at.get(&wanted).cloned();
    let open = names::open_file_of(&wanted, names::FileName::leads_there);
    let open = open.map(|(_, name)| name.path);
    if let Some(path) = [seen, open].into_iter().flatten().find(|path| is_at(path)) {
        return Ok(Found::At(String::from(&*path)));
    }
    let is_here = |name: &names::FileName| name.deleted && name.mount_id == Some(mount);
    let nameless = names::open_file_of(&wanted, is_here);
    if let Some((opened, held)) = nameless.and_then(|(open, name)| Some((open, name.held?))) {
        let file = match held {
            HeldInode::File(file) => file,
            HeldInode::Dir(dir) => handlers::directory_file(dir),
        };
        return Ok(Found::Open(file, opened));
    }
    // From where the mount starts.
    let mut top = on;
    while let Some((above, _)) = top.rsplit_once('/').filter(|_| top != "/") {
        let above = if above.is_empty() { "/" } else { above };
        if handlers::current_mount_id_at(above) != Some(mount) {
            break;
        }
        top = above;
    }
    let root = handlers::resolve_dir_absolute(top).ok_or(ESTALE)?;
    let below = walk(root, &key)?.ok_or(ESTALE)?;
    let path = alloc::format!("{}{below}", top.trim_end_matches('/'));
    let path = if path.is_empty() {
        String::from("/")
    } else {
        path
    };
    // Something may be mounted over it.
    is_at(&path).then_some(Found::At(path)).ok_or(ESTALE)
}

/// Look for the inode `key` in the directory `root` and everything below it: its
/// path from there.
fn walk(root: Arc<dyn DirOps>, key: &InodeKey) -> Result<Option<String>, i64> {
    const BATCH: usize = 64;
    if object::directory_key(&*root) == *key {
        return Ok(Some(String::new()));
    }
    let mut left: VecDeque<(String, Arc<dyn DirOps>)> = VecDeque::new();
    left.push_back((String::new(), root));
    while let Some((path, dir)) = left.pop_front() {
        let mut position = narf_filesystem::DIR_POS_FIRST;
        loop {
            if handlers::has_interrupting_signal(current_task_id()) {
                return Err(EINTR);
            }
            let entries: Vec<_> = poll_blocking(dir.readdir_async(position, BATCH))
                .and_then(Result::ok)
                .unwrap_or_default();
            let Some(last) = entries.last() else {
                break;
            };
            position = last.next;
            for entry in entries {
                let name = &entry.name;
                if name == "." || name == ".." {
                    continue;
                }
                let found = if entry.file_type == FileType::Dir {
                    let child = poll_blocking(dir.lookup_dir_async(name)).and_then(Result::ok);
                    let Some(child) = child else {
                        continue;
                    };
                    let key = object::directory_key(&*child);
                    left.push_back((alloc::format!("{path}/{name}"), child));
                    key
                } else {
                    let child = poll_blocking(dir.lookup_async(name)).and_then(Result::ok);
                    let Some(child) = child else {
                        continue;
                    };
                    object::file_key(&*child)
                };
                if found == *key {
                    return Ok(Some(alloc::format!("{path}/{name}")));
                }
            }
        }
    }
    Ok(None)
}
