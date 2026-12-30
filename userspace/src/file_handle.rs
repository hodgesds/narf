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
//! NARF's filesystems cannot be asked for an inode by its number, so [`find`]
//! looks where the inode was seen last and then through the mount.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_lib::tcb_arena::{TcbArc, TcbWeak};

use narf_filesystem::inode_id::PseudoFs;
use narf_filesystem::{DirOps, FileOps, FileType, FsInstance, HeldInode, InodeKey};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_map::TcbQueue;

use crate::errno::{EINTR, ESTALE};
use crate::fd::{names, Description};
use crate::fsnotify::object::{self, Inode};
use crate::handlers::{self, current_task_id, poll_blocking};

/// `MAX_HANDLE_SZ`.
pub(crate) const MAX_HANDLE_SZ: usize = 128;
/// `FILEID_IS_CONNECTABLE`: the handle was asked for with
/// `AT_HANDLE_CONNECTABLE`, and only finds the file below the directory that it is
/// looked up from.
pub(crate) const FILEID_IS_CONNECTABLE: i32 = 0x1_0000;
/// `FILEID_IS_DIR`: such a handle is one of a directory.
pub(crate) const FILEID_IS_DIR: i32 = 0x2_0000;
/// `FILEID_USER_FLAGS_MASK`: the flags beside the type of a handle.
pub(crate) const FILEID_USER_FLAGS: i32 = !0xffff;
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

    /// `exportfs_encode_ino64_fid`: what tells the inode `ino` of a filesystem
    /// without handles of its own from the others there.
    pub(crate) fn of_number(ino: u64) -> Self {
        let mut words = [0u8; 12];
        words[..8].copy_from_slice(&ino.to_ne_bytes());
        Self::new(FILEID_INO64_GEN, &words)
    }

    /// `f_handle`.
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

/// The key that the handle with this type and these bytes names on the filesystem
/// with the inodes `superblock`. `None` for one that is not NARF's, or not of such
/// a filesystem.
fn key_of(superblock: usize, kind: i32, bytes: &[u8]) -> Option<InodeKey> {
    let word = |at: usize| Some(u64::from_ne_bytes(bytes.get(at..at + 8)?.try_into().ok()?));
    if is_kernfs(superblock) {
        return (kind == i32::from(FILEID_KERNFS)).then_some(InodeKey {
            dev: 0,
            space: 0,
            ino: word(0)?,
        });
    }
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

/// What the handles of a filesystem are good for: which of the
/// `export_operations` it has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Exports {
    /// To tell files apart (`AT_HANDLE_FID`), no more: there is no
    /// `fh_to_dentry`.
    Identity,
    /// To find a file again.
    File,
    /// Also to find it below a directory (`AT_HANDLE_CONNECTABLE`): there is a
    /// `fh_to_parent` too.
    Connected,
}

/// The `s_export_op` that Linux gives a filesystem like `fs`.
pub(crate) fn exports(fs: &dyn FsInstance) -> Exports {
    if !fs.finds_by_handle() {
        return Exports::Identity;
    }
    match fs.fs_type() {
        // An overlay has `ovl_export_fid_operations`: NARF has no `nfs_export=on`.
        "9p" | "autofs" | "binfmt_misc" | "bpf" | "configfs" | "debugfs" | "devpts"
        | "efivarfs" | "exfat" | "fusectl" | "hugetlbfs" | "minix" | "mqueue" | "overlay"
        | "proc" | "pstore" | "ramfs" | "securityfs" | "selinuxfs" | "sysfs" | "tracefs"
        | "ubifs" => Exports::Identity,
        // `shmem_export_ops`.
        "tmpfs" | "devtmpfs" | "rootfs" => Exports::File,
        _ => Exports::Connected,
    }
}

/// `exportfs_can_decode_fh`: whether `fs` can find a file by its handle.
pub(crate) fn can_decode(fs: &dyn FsInstance) -> bool {
    exports(fs) != Exports::Identity
}

/// The id of the mount that `file` is on, if that is one of the kernel's own
/// (`kern_mount`), whatever path it was opened by.
pub(crate) fn kernel_mount_id(file: &dyn FileOps) -> Option<u64> {
    PseudoFs::of_dev(file.inode_attrs().dev).map(PseudoFs::mount_id)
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
    order: TcbQueue<Inode>,
}

static SEEN: IrqSafeSpinLock<Seen> = IrqSafeSpinLock::new(Seen {
    at: BTreeMap::new(),
    order: TcbQueue::new(),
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

/// The files on `shm_mnt` that programs got a handle for, by inode number, the
/// newest last. No path leads to them.
static SEEN_MEMFDS: IrqSafeSpinLock<TcbQueue<(u64, TcbWeak<dyn FileOps>)>> =
    IrqSafeSpinLock::new(TcbQueue::new());

/// A program gets the handle of `file`, which is on `shm_mnt`.
pub(crate) fn note_memfd(file: &TcbArc<dyn FileOps>) {
    let ino = file.ino();
    let new = (ino, TcbArc::downgrade(file));
    let mut seen = SEEN_MEMFDS.lock();
    let mut old = core::mem::take(&mut *seen);
    // What is dropped here is a weak reference, so no file goes with it.
    old.retain(|(number, file)| *number != ino && file.strong_count() > 0);
    if old.len() >= MOST_SEEN {
        old.pop_front();
    }
    old.push_back(new);
    *seen = old;
}

/// `shmem_fh_to_dentry` on `shm_mnt`: the file that the handle names, while
/// somebody has it.
pub(crate) fn find_memfd(kind: i32, bytes: &[u8]) -> Option<TcbArc<dyn FileOps>> {
    if kind != i32::from(FILEID_INO64_GEN) {
        return None;
    }
    let ino = u64::from_ne_bytes(*bytes.get(..12)?.first_chunk::<8>()?);
    let seen = SEEN_MEMFDS.lock();
    let (_, file) = seen.iter().find(|(number, _)| *number == ino)?;
    file.upgrade()
}

/// Where the inode that a handle names is.
pub(crate) enum Found {
    /// At this host path.
    At(String),
    /// It has no name any more, or never had one, and is open as this. Last it was
    /// at that path.
    Open(TcbArc<dyn FileOps>, Description, Arc<str>),
}

/// Whether the host path `path` is `root` or below it.
pub(crate) fn is_below(root: &str, path: &str) -> bool {
    let rest = path.strip_prefix(root.trim_end_matches('/'));
    rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// `exportfs_decode_fh_raw`: the inode that the handle names, on the mount that the
/// calling task has at `on`, and with `below` only by a path from there on. Errors
/// are positive errnos: `ESTALE` if it is not there, or not of this filesystem.
pub(crate) fn find(on: &str, kind: i32, bytes: &[u8], below: bool) -> Result<Found, i64> {
    let task = current_task_id();
    let (mount, _, active) = handlers::mount_reference_at(task, on).ok_or(ESTALE)?;
    let fs = active.filesystem().ok_or(ESTALE)?;
    if !can_decode(&**fs) {
        return Err(ESTALE);
    }
    let superblock = active.inode_identity();
    let key = key_of(superblock, kind, bytes).ok_or(ESTALE)?;
    let wanted = Inode { superblock, key };
    let is_wanted = |path: &str| !below || is_below(on, path);
    let is_at = |path: &str| {
        is_wanted(path)
            && handlers::mount_reference_at(task, path).is_some_and(|(there, _, _)| there == mount)
            && crate::fsnotify::hooks::inode_at(path) == Some(wanted)
    };
    // Every name of it that is known is tried, as `find_acceptable_alias` does.
    let seen = SEEN.lock().at.get(&wanted).cloned();
    let open = names::open_file_of(&wanted, |name| name.leads_there() && is_wanted(&name.path));
    let open = open.map(|(_, name)| name.path);
    if let Some(path) = [seen, open].into_iter().flatten().find(|path| is_at(path)) {
        return Ok(Found::At(String::from(&*path)));
    }
    let is_here = |name: &names::FileName| {
        let is_known = !below || (!name.orphan && is_below(on, &name.path));
        name.deleted && name.mount_id == Some(mount) && is_known
    };
    let nameless = names::open_file_of(&wanted, is_here);
    let nameless = nameless.and_then(|(open, name)| Some((open, name.held?, name.path)));
    if let Some((opened, held, was)) = nameless {
        let file = match held {
            HeldInode::File(file) => file,
            HeldInode::Dir(dir) => handlers::directory_file(dir),
        };
        return Ok(Found::Open(file, opened, was));
    }
    if !fs.looks_up_handles() {
        return Err(ESTALE);
    }
    // From where the mount starts.
    let mut top = on;
    while let Some((above, _)) = top.rsplit_once('/').filter(|_| top != "/" && !below) {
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
fn walk(root: TcbArc<dyn DirOps>, key: &InodeKey) -> Result<Option<String>, i64> {
    const BATCH: usize = 64;
    if object::directory_key(&*root) == *key {
        return Ok(Some(String::new()));
    }
    let mut left: VecDeque<(String, TcbArc<dyn DirOps>)> = VecDeque::new();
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
