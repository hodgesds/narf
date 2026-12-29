// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Batch B — the Linux 5.2 "new mount API":
//! `fsopen` / `fsconfig` / `fsmount` / `move_mount` / `open_tree` /
//! `open_tree_attr` / `fspick` / `mount_setattr`.
//!
//! These decompose `mount(2)` into fd-addressed steps. NARF layers them on
//! the existing VFS registry, reusing the same fstype→backend dispatch
//! (`build_fs`) `sys_mount` uses, so the classic and new-API paths recognize
//! exactly the same filesystems:
//!
//! ```text
//!   fsopen("tmpfs")            → fs-context fd
//!   fsconfig(fd, SET_STRING, "size", "64M") → retains a tmpfs option
//!   fsconfig(fd, CMD_CREATE)   → builds the configured TmpFs in the context
//!   fsmount(fd)                → detached-mount fd holding that fs
//!   move_mount(mfd, "", AT_FDCWD, "/mnt/x")  → registry().mount_arc(...)
//! ```
//!
//! `open_tree` / `open_tree_attr` / `fspick` grab an existing mount's fs via
//! `registry().fs_arc_at`. Mount attributes are ABI-validated but accepted as
//! `mount_setattr` applies the four attributes NARF's mount table carries
//! (RDONLY / NOSUID / NODEV / NOEXEC), which are the same `MNT_*` bits
//! `mount(2)` sets from `MS_*` and the same ones `mnt_want_write` and the
//! exec path already enforce. The atime family and NOSYMFOLLOW are
//! validated and then have nowhere to go — see `apply_mount_attr`.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, Ordering};

use narf_filesystem::propagation::{
    copied_mounts, CloneFor, MountPropagation, TreeEntry, TreeMount,
};
use narf_filesystem::{
    mnt_flags, FileOps, FsError, FsFuture, FsInstance, MntPropagation, Mode, Stat, SuperActive,
};
use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::KernelCharge;

use crate::fd;
use crate::handlers::{
    apply_chroot, copy_from_user_vec, copy_user_cstr_checked, current_change_mount_flags,
    current_change_propagation, current_clone_mount_tree, current_fs_arc_at,
    current_has_locked_children, current_mount_devname_at, current_mount_id_at, current_mount_list,
    current_mount_tree_on_top, current_share_mount_group, current_task_id, fd_path_for_task,
    mount_admin, mount_point_of, path_at_or_under, stat_path_dir_aware, unrevealing_mount_flags,
    walk_empty_path, walk_path_at, CheckedPath, ContextNamespaces, OpenLink,
};
use crate::syscall::{SyscallReturn, TrapContext};

use crate::errno::to_ret as err;
use crate::errno::*;
use narf_lib::tcb_arena::TcbArc;

fn ok(v: u64) -> SyscallReturn {
    SyscallReturn::ok(v)
}

// fsconfig(2) commands.
const FSCONFIG_SET_FLAG: u64 = 0;
const FSCONFIG_SET_STRING: u64 = 1;
const FSCONFIG_SET_BINARY: u64 = 2;
const FSCONFIG_SET_PATH: u64 = 3;
const FSCONFIG_SET_PATH_EMPTY: u64 = 4;
const FSCONFIG_SET_FD: u64 = 5;
const FSCONFIG_CMD_CREATE: u64 = 6;
const FSCONFIG_CMD_RECONFIGURE: u64 = 7;
/// Like CMD_CREATE but refuses to reuse an existing superblock, as one of sysfs
/// does whose network namespace has a mounted sysfs.
const FSCONFIG_CMD_CREATE_EXCL: u64 = 8;
// fsopen / fsmount / open_tree CLOEXEC bits.
const FSOPEN_CLOEXEC: u64 = 0x0000_0001;
const FSMOUNT_CLOEXEC: u64 = 0x0000_0001;
// fspick(2) flags (`include/uapi/linux/mount.h`).
const FSPICK_CLOEXEC: u64 = 0x0000_0001;
const FSPICK_SYMLINK_NOFOLLOW: u64 = 0x0000_0002;
const FSPICK_NO_AUTOMOUNT: u64 = 0x0000_0004;
const FSPICK_EMPTY_PATH: u64 = 0x0000_0008;
// move_mount(2) flags.
const MOVE_MOUNT_F_EMPTY_PATH: u64 = 0x0000_0004;
const MOVE_MOUNT_T_EMPTY_PATH: u64 = 0x0000_0040;
const MOVE_MOUNT_SET_GROUP: u64 = 0x0000_0100;
const MOVE_MOUNT_BENEATH: u64 = 0x0000_0200;
const MOVE_MOUNT__MASK: u64 = 0x0000_0377;
const AT_FDCWD: i32 = -100;
const OPEN_TREE_CLOEXEC: u64 = 0o2000000; // O_CLOEXEC
const OPEN_TREE_CLONE: u64 = 0x0000_0001;
const OPEN_TREE_NAMESPACE: u64 = 0x0000_0002;
const AT_SYMLINK_NOFOLLOW: u64 = 0x0000_0100;
const AT_NO_AUTOMOUNT: u64 = 0x0000_0800;
const AT_EMPTY_PATH: u64 = 0x0000_1000;
const AT_RECURSIVE: u64 = 0x0000_8000;

const MOUNT_ATTR_SIZE_VER0: usize = 32;
const MOUNT_ATTR__ATIME: u64 = 0x0000_0070;
const MOUNT_ATTR_NOATIME: u64 = 0x0000_0010;
const MOUNT_ATTR_STRICTATIME: u64 = 0x0000_0020;
const MOUNT_ATTR_IDMAP: u64 = 0x0010_0000;
/// The four attributes NARF's mount table can actually carry, as
/// `filesystem::mnt_flags`. `mount(2)` already translates the matching
/// `MS_*` bits into these and enforces them (`mnt_want_write` refuses a
/// read-only mount, exec and suid consult the rest), so `mount_setattr`
/// setting them is the same knob reached from the newer syscall.
const MOUNT_ATTR_RDONLY: u64 = 0x0000_0001;
const MOUNT_ATTR_NOSUID: u64 = 0x0000_0002;
const MOUNT_ATTR_NODEV: u64 = 0x0000_0004;
const MOUNT_ATTR_NOEXEC: u64 = 0x0000_0008;
/// `MOUNT_ATTR_NOSYMFOLLOW` — a symlink on this mount is never followed.
/// `fs/namei.c` checks it in the same breath as `RESOLVE_NO_SYMLINKS`, so
/// the resolver honours both through one check.
const MOUNT_ATTR_NOSYMFOLLOW: u64 = 0x0020_0000;
const MOUNT_SETATTR_VALID_FLAGS: u64 = 0x0030_00ff;
const MOUNT_SETATTR_PROPAGATION_FLAGS: u64 = (1 << 17) | (1 << 18) | (1 << 19) | (1 << 20);
const PAGE_SIZE: usize = 4096;

/// A filesystem context under construction (fsopen / fspick).
struct FsContext {
    fsname: String,
    created: Option<TcbArc<dyn FsInstance>>,
    /// The active reference that `fc->root` is, until the context is closed.
    active: Option<TcbArc<SuperActive>>,
    options: BTreeMap<String, Option<String>>,
    /// `fc->sb_flags` / `fc->sb_flags_mask`: what `vfs_parse_sb_flag` took
    /// out of the parameter stream (`ro`, `rw`, `sync`, ...). They never
    /// reach the filesystem; `reconfigure_super` applies them to the
    /// superblock.
    sb_flags: u64,
    sb_mask: u64,
    uid: u32,
    gid: u32,
    phase: CtxPhase,
    /// Keeps the network namespace, as `fc->net_ns` does.
    made_in: ContextNamespaces,
    /// `alloc_fs_context` allocates it with GFP_KERNEL_ACCOUNT.
    _memory: KernelCharge,
}

/// `enum fs_context_phase` (`include/linux/fs_context.h`), reduced to the
/// states the syscalls can observe. Each fsconfig/fsmount step is legal in
/// exactly one phase and answers -EBUSY in the others (`fs/fsopen.c`):
/// a second CMD_CREATE, a parameter after CMD_CREATE, CMD_RECONFIGURE on an
/// fsopen context and a second fsmount are all -EBUSY on Linux 6.18.
#[derive(Clone, Copy, PartialEq, Eq)]
enum CtxPhase {
    /// fsopen: parameters accepted, CMD_CREATE pending.
    CreateParams,
    /// A constructor is running with the context lock released.
    Creating,
    /// CMD_CREATE succeeded; only fsmount is legal.
    AwaitingMount,
    /// fspick, or after fsmount (`vfs_clean_context`): parameters and
    /// CMD_RECONFIGURE accepted.
    ReconfParams,
    /// A CMD_RECONFIGURE is running with the context lock released.
    Reconfiguring,
    /// A CMD_CREATE / CMD_RECONFIGURE failed; the context is dead.
    Failed,
}

/// Is `fd_no` an open descriptor at all? Used to split "no such descriptor"
/// (-EBADF) from "a descriptor of the wrong kind" (-EINVAL): `fs/fsopen.c`
/// tests `f_op != &fscontext_fops` only after `fd_empty(f)`.
fn fd_open(task: u64, fd_no: u32) -> bool {
    fd::with_table(task, |t| t.get(fd_no).is_some()).unwrap_or(false)
}

/// `strndup_user` answers an over-long string with -EINVAL, where
/// `copy_user_cstr_checked` gives the pathname answer (-ENAMETOOLONG).
fn strndup_errno(errno: i64) -> i64 {
    if errno == ENAMETOOLONG {
        EINVAL
    } else {
        errno
    }
}

/// `user_path_at(dfd, path, LOOKUP_EMPTY?, ...)` to the host (chroot-applied)
/// path NARF's mount table is keyed by. `raw` empty names `dfd` itself, which
/// the caller has already allowed (`AT_EMPTY_PATH` and friends); AT_FDCWD
/// then names the cwd. Errors are positive errno values.
fn resolve_at_mount_path(task: u64, dfd: u64, raw: &str) -> Result<String, i64> {
    let walked = if raw.is_empty() {
        walk_empty_path(task, dfd as i64)
    } else {
        walk_path_at(task, dfd as i64, raw)
    };
    walked.map(mount_table_path).map_err(|errno| -errno)
}

/// The path of `walked` as the mount table spells it. The walk itself is let go
/// of: it holds a reference on the superblock it ended in, which would put off
/// the shutdown of that.
fn mount_table_path(walked: CheckedPath) -> String {
    let path = walked.into_path();
    if path.len() > 1 {
        String::from(path.trim_end_matches('/'))
    } else {
        path
    }
}

/// `path_mounted()` after a successful lookup: Ok when `path` is the root
/// of a mount, -ENOENT when it names nothing, -EINVAL when it names
/// something that is not a mountpoint. Errors are positive errno values.
fn require_mountpoint(path: &str) -> Result<(), i64> {
    if current_mount_list().iter().any(|m| m == path) {
        return Ok(());
    }
    Err(if stat_path_dir_aware(path).is_some() {
        EINVAL
    } else {
        ENOENT
    })
}

/// A detached mount (fsmount / open_tree) awaiting move_mount.
#[derive(Clone)]
struct MountObject {
    fs: TcbArc<dyn FsInstance>,
    /// The mounts below the root.
    descendants: alloc::vec::Vec<TreeMount>,
    /// The root mount's `MNT_*` set: what it was cloned or made with, and
    /// each `mount_setattr(fd, "", AT_EMPTY_PATH)` since.
    flags: u64,
    /// `mnt_devname`: the context's `source` for an `fsmount`, the cloned
    /// mount's for an `open_tree`.
    devname: Option<String>,
    /// The root mount's; each descendant carries its own. A clone of a shared
    /// mount is a member of its peer group while still detached.
    propagation: MountPropagation,
    /// The root mount's reference on its superblock ([`TreeMount::active`]).
    active: Option<TcbArc<SuperActive>>,
}

// Detached lookup/clone reference: Linux b90c984d615e8ce2af96f5b1411a962d83fed2ad,
// fs/namespace.c::vfs_open_tree/copy_tree/clone_mnt and fs/namei.c::link_path_walk.
// NARF keeps its own owned mount adapters. A selected subtree must be the
// cloned root, not just the inode number reported by the descriptor.
impl MountObject {
    /// A tree `open_tree(OPEN_TREE_CLONE)` copied, root first.
    fn from_tree(tree: alloc::vec::Vec<TreeMount>) -> Option<Self> {
        let mut mounts = tree.into_iter();
        let root = mounts.next()?;
        Some(Self {
            fs: root.fs,
            descendants: mounts.collect(),
            flags: root.flags,
            devname: root.devname.as_deref().map(String::from),
            propagation: root.propagation,
            active: root.active,
        })
    }

    /// The tree `move_mount` attaches.
    fn into_tree(self) -> alloc::vec::Vec<TreeMount> {
        let root = TreeMount {
            path: String::new(),
            fs: self.fs,
            flags: self.flags,
            devname: self.devname.as_deref().map(Arc::from),
            propagation: self.propagation,
            active: self.active,
        };
        core::iter::once(root).chain(self.descendants).collect()
    }

    /// The mount below the root that covers `path`, the topmost of a stack.
    fn covering(&self, path: &str) -> Option<&TreeMount> {
        (self.descendants.iter()).rfind(|mount| path_at_or_under(path, &mount.path))
    }

    fn node_at(&self, path: &str) -> Result<TcbArc<dyn FsInstance>, i64> {
        let (fs, rel) =
            self.covering(path)
                .map_or((&self.fs, path.trim_start_matches('/')), |mount| {
                    let rel = &path[mount.path.len()..];
                    (&mount.fs, rel.trim_start_matches('/'))
                });
        narf_filesystem::clone_filesystem_subtree(fs, rel).map_err(mount_error_errno)
    }

    /// What `open_tree` makes of `path` below this mount: a copy to attach for
    /// [`CloneFor::Detached`], with the mounts below it when `recursive`. For
    /// [`CloneFor::Walk`] it stands for the place itself, and all that is
    /// mounted there is on it.
    fn clone_relative(
        &self,
        path: &str,
        purpose: CloneFor,
        recursive: bool,
        nofollow: bool,
    ) -> Result<Self, i64> {
        self.clone_relative_with_root(path, purpose, recursive, nofollow, || {
            // namei.c::pick_link/nd_jump_root uses the caller's fs->root for
            // an absolute link. A detached dirfd is not a chroot. Snapshot
            // descendant mounts even for a nonrecursive result: the walk
            // must still cross those mounts before selecting its final node.
            let path = apply_chroot("/");
            let tree =
                current_clone_mount_tree(&path, true, CloneFor::Walk).map_err(mount_error_errno)?;
            Self::from_tree(tree).ok_or(ENOENT)
        })
    }

    fn clone_relative_with_root(
        &self,
        path: &str,
        purpose: CloneFor,
        recursive: bool,
        nofollow: bool,
        mut caller_root: impl FnMut() -> Result<Self, i64>,
    ) -> Result<Self, i64> {
        let mut base = self.clone();
        let mut root_snapshot: Option<Self> = None;
        let mut todo: VecDeque<String> = path.split('/').map(String::from).collect();
        let mut parts: alloc::vec::Vec<String> = alloc::vec::Vec::new();
        let mut fs = base.fs.clone();
        let mut symlinks = 0;
        let mut directory_required = path.ends_with('/');
        while let Some(component) = todo.pop_front() {
            if component.is_empty() {
                continue;
            }
            // Even `file/.` and `file/..` require a directory before dot
            // normalization. An empty AT_EMPTY_PATH lookup still names a file.
            if fs.root_file().is_some() {
                return Err(ENOTDIR);
            }
            if component == "." {
                continue;
            }
            if component == ".." {
                parts.pop();
            } else {
                parts.push(component);
            }
            let selected_path = alloc::format!("/{}", parts.join("/"));
            fs = base.node_at(&selected_path)?;
            let Some(file) = fs.root_file() else {
                continue;
            };
            let last = todo.iter().all(|part| part.is_empty());
            if file.stat().mode.file_type != narf_filesystem::FileType::Symlink
                || (last && nofollow && !directory_required)
            {
                continue;
            }
            if symlinks == 40 {
                return Err(ELOOP);
            }
            symlinks += 1;
            let mut target = [0u8; 4096];
            let n = crate::handlers::poll_blocking(file.read(0, &mut target))
                .ok_or(EIO)?
                .map_err(mount_error_errno)?;
            if n == target.len() {
                return Err(ENAMETOOLONG);
            }
            // `pick_link`.
            let (link_fs, mnt_flags) = match base.covering(&selected_path) {
                Some(mount) => (&mount.fs, mount.flags),
                None => (&base.fs, base.flags),
            };
            narf_filesystem::atime::touch_atime(&*file, mnt_flags, || {
                use narf_filesystem::sb_flags;
                sb_flags::of(link_fs) & sb_flags::RDONLY == 0
            });
            let target = core::str::from_utf8(&target[..n]).map_err(|_| ENOENT)?;
            if target.is_empty() {
                return Err(ENOENT);
            }
            if target.starts_with('/') {
                // namei retains nd->root after its first absolute jump,
                // even if another CLONE_FS task changes fs->root later.
                if root_snapshot.is_none() {
                    root_snapshot = Some(caller_root()?);
                }
                base = root_snapshot.as_ref().unwrap().clone();
                parts.clear();
            } else {
                parts.pop();
            }
            if last && target.ends_with('/') {
                directory_required = true;
            }
            let mut target_parts: VecDeque<String> = target.split('/').map(String::from).collect();
            target_parts.append(&mut todo);
            todo = target_parts;
            fs = base.node_at(&alloc::format!("/{}", parts.join("/")))?;
        }
        if directory_required && fs.root_file().is_some() {
            return Err(ENOTDIR);
        }
        let selected_path = alloc::format!("/{}", parts.join("/"));
        // `clone_mnt` of the mount the path is on.
        let (flags, devname, propagation, active) = match base.covering(&selected_path) {
            Some(mount) => (
                mount.flags & !mnt_flags::LOCKED,
                mount.devname.as_deref().map(String::from),
                mount.propagation.clone(),
                reference_of(&mount.active, &mount.fs),
            ),
            None => (
                base.flags,
                base.devname.clone(),
                base.propagation.clone(),
                reference_of(&base.active, &base.fs),
            ),
        };
        let refused = |mount: &MountPropagation| purpose != CloneFor::Walk && mount.is_unbindable();
        // `__do_loopback`: an unbindable mount is not cloned.
        if refused(&propagation) {
            return Err(EINVAL);
        }
        let root = TreeEntry {
            path: "",
            unbindable: refused(&base.propagation),
            locked: false,
        };
        let mounts: alloc::vec::Vec<TreeEntry<'_>> = core::iter::once(root)
            .chain(base.descendants.iter().map(|mount| TreeEntry {
                path: &mount.path,
                unbindable: refused(&mount.propagation),
                locked: mount.flags & mnt_flags::LOCKED != 0,
            }))
            .collect();
        let source = mounts
            .iter()
            .rposition(|mount| {
                mount.path.is_empty() || path_at_or_under(&selected_path, mount.path)
            })
            .unwrap_or(0);
        // Nor is one without what is locked in place on it
        // (`has_locked_children`).
        let recursive = recursive || purpose == CloneFor::Walk;
        let copied =
            copied_mounts(&mounts, source, &selected_path, recursive).map_err(mount_error_errno)?;
        let descendants = copied
            .into_iter()
            .skip(1)
            .map(|index| {
                let mut mount = base.descendants[index - 1].clone();
                let selected = selected_path.trim_end_matches('/');
                if let Some(relative) = mount.path.strip_prefix(selected) {
                    mount.path = String::from(relative);
                }
                if purpose != CloneFor::Walk {
                    mount.active = reference_of(&mount.active, &mount.fs);
                }
                mount
            })
            .collect();
        Ok(Self {
            fs,
            descendants,
            flags,
            devname,
            propagation,
            active,
        })
    }
}

/// The reference that a copy of a mount of `fs` takes on its superblock:
/// `held`, or for a mount that was only walked through ([`CloneFor::Walk`]) and
/// so holds none itself, that of whoever has the superblock active.
fn reference_of(
    held: &Option<TcbArc<SuperActive>>,
    fs: &TcbArc<dyn FsInstance>,
) -> Option<TcbArc<SuperActive>> {
    held.clone().or_else(|| narf_filesystem::active_of(&**fs))
}

fn same_reference(a: &Option<TcbArc<SuperActive>>, b: &Option<TcbArc<SuperActive>>) -> bool {
    matches!((a, b), (Some(a), Some(b)) if TcbArc::ptr_eq(a, b))
}

static CONTEXTS: IrqSafeSpinLock<Option<BTreeMap<u64, FsContext>>> = IrqSafeSpinLock::new(None);
static MOUNTS: IrqSafeSpinLock<Option<BTreeMap<u64, MountObject>>> = IrqSafeSpinLock::new(None);
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn with_contexts<R>(f: impl FnOnce(&mut BTreeMap<u64, FsContext>) -> R) -> R {
    let mut g = CONTEXTS.lock();
    f(g.get_or_insert_with(BTreeMap::new))
}
fn with_mounts<R>(f: impl FnOnce(&mut BTreeMap<u64, MountObject>) -> R) -> R {
    let mut g = MOUNTS.lock();
    f(g.get_or_insert_with(BTreeMap::new))
}

/// `propagation` of a `struct mount_attr`, held to at most one type by
/// `validate_mount_attr`; `None` when it asks for no change.
fn attr_propagation(attr: &MountAttr) -> Option<MntPropagation> {
    match attr.propagation {
        0 => None,
        p if p == 1 << 20 => Some(MntPropagation::Shared),
        p if p == 1 << 19 => Some(MntPropagation::Slave),
        p if p == 1 << 18 => Some(MntPropagation::Private),
        _ => Some(MntPropagation::Unbindable),
    }
}

/// `do_mount_setattr` on the detached mount `mid`, whose fd is `file` once it
/// has one, and on the mounts below it when `recursive`. Each keeps what
/// earlier requests set: `fsmount(fd, 0, MOUNT_ATTR_NODEV)` followed by a
/// request for read-only is a `nodev,ro` mount. `replace` is
/// [`can_idmap_mount`]'s. Errors are positive errnos, and change nothing.
///
/// LINUX-GAP: a file opened through the fd before keeps the mapping it was
/// opened with, and one open for writing does not make this `EBUSY`
/// (`mnt_hold_writers`).
fn set_detached_attr(
    mid: u64,
    file: Option<&dyn FileOps>,
    attr: &MountAttr,
    recursive: bool,
    replace: bool,
) -> Result<(), i64> {
    let taken = if recursive { usize::MAX } else { 1 };
    let filesystems = |mount: &MountObject| -> alloc::vec::Vec<TcbArc<dyn FsInstance>> {
        core::iter::once(&mount.fs)
            .chain(mount.descendants.iter().map(|mount| &mount.fs))
            .take(taken)
            .cloned()
            .collect()
    };
    let before = match attr.idmap {
        IdmapChange::Keep => alloc::vec::Vec::new(),
        // An fd whose mount was attached since: "Mount already has an
        // idmapping", or "already been visible in the filesystem hierarchy".
        _ => match with_mounts(|mounts| mounts.get(&mid).map(filesystems)) {
            Some(before) => before,
            None if mount_object(file).is_some_and(|file| file.root().is_idmapped()) => {
                return Err(EPERM);
            }
            None => return Err(EINVAL),
        },
    };
    for fs in &before {
        can_idmap_mount(&attr.idmap, fs, replace)?;
    }
    let mapped: alloc::vec::Vec<TcbArc<dyn FsInstance>> = before
        .iter()
        .filter_map(|fs| idmap_mount(&attr.idmap, fs))
        .collect();
    let kind = attr_propagation(attr);
    // What the mounts showed before is dropped with no lock held.
    let replaced = with_mounts(|mounts| {
        let Some(mount) = mounts.get_mut(&mid) else {
            if mapped.is_empty() {
                return Ok(mapped);
            }
            return Err((EINVAL, mapped));
        };
        let now = filesystems(mount);
        let same = before.iter().zip(&now).all(|(a, b)| TcbArc::ptr_eq(a, b));
        if !mapped.is_empty() && !same {
            // Another request mapped it first.
            return Err((EPERM, mapped));
        }
        // `mount_setattr_prepare`: `can_change_locked_flags`.
        let may_change = core::iter::once(mount.flags)
            .chain(mount.descendants.iter().map(|below| below.flags))
            .take(taken)
            .all(|flags| mnt_flags::may_change(flags, mount_attr_to_mnt_flags(flags, attr)));
        if !may_change {
            return Err((EPERM, mapped));
        }
        let mut mapped = mapped.into_iter();
        let mut replaced = alloc::vec::Vec::with_capacity(now.len());
        let mut swap = |fs: &mut TcbArc<dyn FsInstance>| {
            if let Some(mapped) = mapped.next() {
                replaced.push(core::mem::replace(fs, mapped));
            }
        };
        swap(&mut mount.fs);
        mount.flags = mount_attr_to_mnt_flags(mount.flags, attr);
        if let Some(kind) = kind {
            mount.propagation.change(kind);
        }
        for below in mount.descendants.iter_mut().filter(|_| recursive) {
            swap(&mut below.fs);
            below.flags = mount_attr_to_mnt_flags(below.flags, attr);
            if let Some(kind) = kind {
                below.propagation.change(kind);
            }
        }
        Ok(replaced)
    });
    let replaced = match replaced {
        Ok(replaced) => replaced,
        Err((errno, unused)) => {
            drop(unused);
            return Err(errno);
        }
    };
    if !replaced.is_empty() {
        let file = mount_object(file);
        let fs = with_mounts(|mounts| mounts.get(&mid).map(|mount| mount.fs.clone()));
        if let (Some(file), Some(fs)) = (file, fs) {
            let root = MountRoot::of(&fs);
            let old = core::mem::replace(&mut *file.root.lock(), root);
            drop(old);
        }
    }
    drop(replaced);
    Ok(())
}

fn mount_object(file: Option<&dyn FileOps>) -> Option<&MountObjectFile> {
    file?.as_any()?.downcast_ref()
}

/// Linux fdget: the operation owns a file reference even if another thread
/// closes the last descriptor while filesystem construction runs unlocked.
fn context_of(task: u64, fd_no: u32) -> Option<(u64, TcbArc<dyn FileOps>)> {
    fd::with_table(task, |t| {
        let file = &t.get(fd_no)?.ops;
        Some((file.fs_context_id()?, file.clone()))
    })
    .flatten()
}
fn mount_of(task: u64, fd_no: u32) -> Option<(u64, TcbArc<dyn FileOps>)> {
    fd::with_table(task, |t| {
        let file = &t.get(fd_no)?.ops;
        Some((file.mount_object_id()?, file.clone()))
    })
    .flatten()
}

/// Convenience wrapper for filesystem consumers without mount options.
pub fn build_fs(fsname: &str) -> Option<TcbArc<dyn FsInstance>> {
    build_fs_with_options(fsname, "", 0, 0).ok().flatten()
}

/// Construct from the shared type registry, outside all mount/context locks.
pub fn build_fs_with_options(
    fsname: &str,
    options: &str,
    uid: u32,
    gid: u32,
) -> Result<Option<TcbArc<dyn FsInstance>>, FsError> {
    crate::handlers::mount_types::register_mount_types();
    // `get_fs_type` autoload (#3978): an unregistered explicit
    // type loads its staged `fs-<name>` .ko first; root never
    // reaches this path.
    if narf_filesystem::lookup_fstype(fsname).is_none() {
        narf_modules::request_fs_module(fsname);
    }
    let Some(fs_type) = narf_filesystem::lookup_fstype(fsname) else {
        return Ok(None);
    };
    let made_in = ContextNamespaces::of_caller();
    build_fs_from_source(&fs_type, fsname, "", options, (uid, gid), false, &made_in).map(Some)
}

fn build_fs_from_source(
    fs_type: &narf_filesystem::FileSystemType,
    fsname: &str,
    source: &str,
    options: &str,
    (uid, gid): (u32, u32),
    read_only: bool,
    made_in: &ContextNamespaces,
) -> Result<TcbArc<dyn FsInstance>, FsError> {
    let source = apply_chroot(source);
    let request = narf_filesystem::MountRequest {
        fs_type: fsname,
        source: &source,
        options,
        uid,
        gid,
        umask: crate::handlers::current_umask() as u16,
        initial_namespace: crate::handlers::current_mount_namespace().is_none(),
        read_only,
    };
    fs_type.init_in(&request, &made_in.shown()).inspect(|fs| {
        let owner = crate::handlers::new_superblock_owner(fs_type, made_in);
        narf_filesystem::super_owner::record(fs, owner);
    })
}

/// Errors from filesystem construction/attachment are independent of the ABI.
pub(crate) fn mount_error_errno(error: FsError) -> i64 {
    match error {
        FsError::NotFound => ENOENT,
        FsError::Busy => EBUSY,
        // `device_list_add`: a duplicate of a disk that is mounted.
        FsError::AlreadyExists => EEXIST,
        FsError::PermissionDenied => EACCES,
        FsError::OperationNotPermitted => EPERM,
        FsError::NoSpace => ENOSPC,
        FsError::Unsupported => EOPNOTSUPP,
        // A writable mount of a write-protected device: libmount retries
        // read-only ("source write-protected, mounted read-only").
        FsError::ReadOnly => EROFS,
        FsError::ArgumentListTooLong => E2BIG,
        // `ext4_fill_super`: a superblock or group-descriptor checksum that
        // fails (EFSBADCRC), descriptors that do not add up (EFSCORRUPTED),
        // or a read error.
        FsError::BadChecksum => EBADMSG,
        FsError::Corrupted => EUCLEAN,
        FsError::Io(_) => EIO,
        // `ext4_fill_super` / jbd2 recovery out of memory.
        FsError::OutOfMemory => ENOMEM,
        _ => EINVAL,
    }
}

fn context_options(context: &FsContext) -> String {
    let mut rendered = String::new();
    for (key, value) in context
        .options
        .iter()
        .filter(|(key, _)| key.as_str() != "source")
    {
        if !rendered.is_empty() {
            rendered.push(',');
        }
        rendered.push_str(key);
        if let Some(value) = value {
            rendered.push('=');
            rendered.push_str(value);
        }
    }
    rendered
}

/// The filesystem-specific half of a reconfiguration. The superblock keys
/// (`ro`, `rw`, `sync`, ...) were already taken out of the stream when they
/// were set — see [`FsContext::sb_flags`]. `noswap` is tmpfs's own:
/// `shmem_reconfigure` refuses to switch it ON by reconfiguration ("Cannot
/// disable swap on remount") but accepts a repeat on a noswap instance.
/// NARF's tmpfs takes it only at creation, and systemd's credentials fs
/// repeats it before its read-only reconfigure (`exec-credential.c`), so it
/// is dropped here. LINUX-GAP: a first-time `noswap` on reconfigure is
/// accepted rather than refused.
fn filesystem_reconfigure_options(context: &FsContext) -> String {
    context
        .options
        .iter()
        .filter(|(key, _)| key.as_str() != "source" && key.as_str() != "noswap")
        .fold(String::new(), |mut rendered, (key, value)| {
            if !rendered.is_empty() {
                rendered.push(',');
            }
            rendered.push_str(key);
            if let Some(value) = value {
                rendered.push('=');
                rendered.push_str(value);
            }
            rendered
        })
}

/// `fs/super.c::reconfigure_super`, shared by `fsconfig(CMD_RECONFIGURE)`
/// (`vfs_cmd_reconfigure`) and `mount(2)`'s `MS_REMOUNT` (`do_remount`), with
/// the question both ask first, in their order:
///
/// ```text
/// if (!ns_capable(sb->s_user_ns, CAP_SYS_ADMIN)) return -EPERM;
/// if (fc->sb_flags_mask & ~MS_RMT_MASK) return -EINVAL;
/// ...
/// if (fc->ops->reconfigure) { retval = fc->ops->reconfigure(fc); ... }
/// WRITE_ONCE(sb->s_flags, ((sb->s_flags & ~fc->sb_flags_mask) |
///                          (fc->sb_flags & fc->sb_flags_mask)));
/// ```
///
/// `fs_options` is the filesystem's own parameter string (the superblock
/// keys already taken out). A filesystem that takes no parameters rejects
/// any: `vfs_parse_fs_param`'s `"%s: Unknown parameter '%s'"` -EINVAL,
/// which NARF's filesystems report as `FsError::Unsupported` from
/// `reconfigure`. Errors are positive errno values.
///
/// The superblock is the same one behind every mount of it, in whichever mount
/// namespace, so the capability is one over its owner. That of the mount
/// namespace's owner (`may_mount`) is about the mounts in there alone.
///
/// LINUX-GAP: a read-write -> read-only transition does not run
/// `sb_prepare_remount_readonly` (NARF does not count a superblock's
/// writers), so of the files still open for write only an active swap file
/// answers -EBUSY.
pub(crate) fn reconfigure_super(
    fs: &TcbArc<dyn FsInstance>,
    sb_flags: u64,
    sb_mask: u64,
    fs_options: &str,
) -> Result<(), i64> {
    use narf_filesystem::sb_flags as sb;
    if !crate::handlers::superblock_admin(&**fs) {
        return Err(EPERM);
    }
    if sb_mask & !sb::RMT_MASK != 0 {
        return Err(EINVAL);
    }
    if sb_mask & sb_flags & sb::RDONLY != 0 && narf_filesystem::swapfile::any_in(fs) {
        return Err(EBUSY);
    }
    // Every disk filesystem's `->reconfigure` starts with `sync_filesystem`
    // (`fat_reconfigure`, `ext2_reconfigure`, `btrfs_reconfigure`, ext4 and
    // xfs before going read-only): what the superblock still holds in memory
    // reaches the disk under the options it was written with. Done here once
    // for every filesystem; it returns at once for a read-only superblock,
    // and a failure does not stop the remount, as it does not there.
    let _ = crate::handlers::poll_blocking(narf_filesystem::sync_filesystem(fs));
    // `reconfigure_super` always calls the filesystem's `->reconfigure`: a
    // devpts remount with no options resets every option to its default
    // (`devpts_reconfigure`). A filesystem with no reconfigure op ignores an
    // empty parameter list; given parameters it rejects them.
    let outcome =
        crate::handlers::poll_blocking(fs.reconfigure_sb_async(sb_flags, sb_mask, fs_options))
            .unwrap_or(Err(FsError::Busy));
    match outcome {
        Ok(()) => {}
        Err(FsError::Unsupported) if fs_options.is_empty() => {}
        Err(FsError::NoSpace) => return Err(ENOSPC),
        // A filesystem that cannot go read-write (a read-only device, an
        // error state) answers EROFS, as `btrfs_remount_rw` does.
        Err(FsError::ReadOnly) => return Err(EROFS),
        Err(FsError::Busy) => return Err(EBUSY),
        Err(_) => return Err(EINVAL),
    }
    if sb_mask != 0 {
        sb::update(fs, sb_flags, sb_mask);
    }
    Ok(())
}

/// `fs/fs_context.c::vfs_parse_monolithic_sep` over a legacy `mount(2)`
/// `data` string: split on commas (a double-quoted value may contain one),
/// hand each key to `vfs_parse_sb_flag`, and keep the rest for the
/// filesystem. Returns `(sb_set, sb_clear, fs_options)`.
pub(crate) fn split_monolithic_options(data: &str) -> (u64, u64, String) {
    let (mut set, mut clear) = (0u64, 0u64);
    let mut rest = String::new();
    let mut in_quote = false;
    let mut start = 0usize;
    let bytes = data.as_bytes();
    let take = |item: &str, set: &mut u64, clear: &mut u64, rest: &mut String| {
        if item.is_empty() {
            return;
        }
        let key = item.split_once('=').map_or(item, |(key, _)| key);
        match narf_filesystem::sb_flags::parse_key(key) {
            Some((s, c)) => {
                *set = (*set | s) & !c;
                *clear = (*clear | c) & !s;
            }
            None => {
                if !rest.is_empty() {
                    rest.push(',');
                }
                rest.push_str(item);
            }
        }
    };
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'"' => in_quote = !in_quote,
            b',' if !in_quote => {
                take(&data[start..i], &mut set, &mut clear, &mut rest);
                start = i + 1;
            }
            _ => {}
        }
    }
    take(&data[start..], &mut set, &mut clear, &mut rest);
    (set, clear, rest)
}

// ── fd-backed handles ───────────────────────────────────────────────
struct FsContextFile {
    id: u64,
}
struct MountObjectFile {
    id: u64,
    /// The inode the fd names. Linux `fsmount` and `open_tree` hand back
    /// `dentry_open(path, O_PATH)` of the mount's root (`fs/namespace.c`),
    /// so the fd `fstat`s as that directory, not as an anonymous inode.
    /// Replaced when the mount gets an ID mapping, which shows in it.
    root: IrqSafeSpinLock<MountRoot>,
    /// The mount's reference on its superblock, which the fd (`f_path.mnt`)
    /// keeps when `move_mount` attaches the mount.
    _active: Option<TcbArc<SuperActive>>,
}

/// The attached mounts that a [`MountObjectFile`] is open for, by the ids of
/// those files: `move_mount` attached the mount, or `open_tree` opened the place
/// without a copy. Such an fd keeps `umount(2)` from taking the mount.
static ATTACHED: IrqSafeSpinLock<BTreeMap<u64, u64>> = IrqSafeSpinLock::new(BTreeMap::new());

/// Whether an fd that `fsmount` or `open_tree` made is still open for one of
/// the attached mounts `ids`.
pub(crate) fn any_fd_of_mounts(ids: &alloc::collections::BTreeSet<u64>) -> bool {
    ATTACHED.lock().values().any(|id| ids.contains(id))
}

impl MountObjectFile {
    /// The file of the detached mount `id`.
    fn new(id: u64, root: MountRoot) -> Self {
        let active = with_mounts(|mounts| mounts.get(&id).and_then(|mount| mount.active.clone()));
        Self {
            id,
            root: IrqSafeSpinLock::new(root),
            _active: active,
        }
    }

    fn root(&self) -> MountRoot {
        self.root.lock().clone()
    }
}

#[derive(Clone)]
enum MountRoot {
    Directory(TcbArc<dyn narf_filesystem::DirOps>),
    File(TcbArc<dyn FileOps>),
}

impl MountRoot {
    /// Whether it shows its mount's ID mapping.
    fn is_idmapped(&self) -> bool {
        const INVALID: u32 = narf_filesystem::idmap::INVALID_ID;
        match self {
            // Every mapping leaves this id out, and nothing else does.
            Self::Directory(dir) => !dir.can_own(INVALID, INVALID),
            Self::File(file) => file.unmapped().is_some(),
        }
    }

    fn of(fs: &TcbArc<dyn FsInstance>) -> Self {
        fs.root_file()
            .map_or_else(|| Self::Directory(fs.root()), Self::File)
    }
}

impl Drop for FsContextFile {
    fn drop(&mut self) {
        // Linux fscontext_release -> put_fs_context drops the superblock
        // when the last shared file reference closes (including dup/fork).
        // Never run filesystem destruction under the context registry lock.
        let context = with_contexts(|contexts| contexts.remove(&self.id));
        drop(context);
        narf_filesystem::super_owner::release_unused();
    }
}

/// What is mounted, if `file` was returned by `fsmount(2)` or `open_tree(2)`.
pub(crate) fn detached_mount(file: &dyn FileOps) -> Option<TcbArc<dyn FsInstance>> {
    let id = file.mount_object_id()?;
    with_mounts(|mounts| mounts.get(&id).map(|mount| TcbArc::clone(&mount.fs)))
}

impl Drop for MountObjectFile {
    fn drop(&mut self) {
        ATTACHED.lock().remove(&self.id);
        let mount = with_mounts(|mounts| mounts.remove(&self.id));
        // Attached mounts have already transferred their references to the
        // namespace; abandoned detached trees must release theirs here.
        drop(mount);
        narf_filesystem::super_owner::release_unused();
    }
}

macro_rules! stub_fileops {
    ($ty:ty, $hook:ident) => {
        impl FileOps for $ty {
            fn read<'a>(&'a self, _o: u64, _b: &'a mut [u8]) -> FsFuture<'a, usize> {
                alloc::boxed::Box::pin(async { Err(FsError::InvalidData) })
            }
            fn write<'a>(&'a self, _o: u64, _b: &'a [u8]) -> FsFuture<'a, usize> {
                alloc::boxed::Box::pin(async { Err(FsError::InvalidData) })
            }
            fn stat(&self) -> Stat {
                Stat {
                    size: 0,
                    blocks: 0,
                    mode: Mode::FILE_RW,
                    mtime_cycles: 0,
                }
            }
            fn $hook(&self) -> Option<u64> {
                Some(self.id)
            }
            /// Linux `fsopen`/`fspick` use `anon_inode_getfd("[fscontext]")`:
            /// the one shared `anon_inodefs` inode.
            fn ino(&self) -> u64 {
                narf_filesystem::inode_id::anon_inode().ino
            }
            fn anon_name(&self) -> Option<&'static str> {
                Some("[fscontext]")
            }
            fn inode_attrs(&self) -> narf_filesystem::InodeAttrs {
                narf_filesystem::inode_id::anon_inode().attrs()
            }
        }
    };
}
stub_fileops!(FsContextFile, fs_context_id);

impl FileOps for MountObjectFile {
    /// Explicit FRAME declaration: mount-API state is shared FRAME core. Retained
    /// allocations are shared-heap and FRAME-reachable from
    /// every scope; see `ioctl_domain` module docs.
    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::FRAME
    }

    fn as_any(&self) -> Option<&dyn core::any::Any> {
        Some(self)
    }

    fn ino(&self) -> u64 {
        match self.root() {
            MountRoot::Directory(dir) => dir.ino(),
            MountRoot::File(file) => file.ino(),
        }
    }

    fn inode_attrs(&self) -> narf_filesystem::InodeAttrs {
        match self.root() {
            MountRoot::Directory(dir) => dir.inode_attrs(),
            MountRoot::File(file) => file.inode_attrs(),
        }
    }

    fn owners(&self) -> (u32, u32) {
        match self.root() {
            MountRoot::Directory(dir) => dir.dir_owners(),
            MountRoot::File(file) => file.owners(),
        }
    }

    fn admits_caller(&self) -> bool {
        match self.root() {
            MountRoot::Directory(dir) => dir.admits_caller(),
            MountRoot::File(file) => file.admits_caller(),
        }
    }

    fn access<'a>(&'a self, mask: u32, real_ids: bool) -> FsFuture<'a, ()> {
        alloc::boxed::Box::pin(async move {
            match self.root() {
                MountRoot::Directory(dir) => dir.dir_access(mask, real_ids).await,
                MountRoot::File(file) => file.access(mask, real_ids).await,
            }
        })
    }

    fn attrs_due(&self, mask: u32, sync: narf_filesystem::StatSync) -> bool {
        match self.root() {
            MountRoot::Directory(dir) => dir.dir_attrs_due(mask, sync),
            MountRoot::File(file) => file.attrs_due(mask, sync),
        }
    }

    fn refresh_attrs<'a>(&'a self) -> FsFuture<'a, ()> {
        alloc::boxed::Box::pin(async move {
            match self.root() {
                MountRoot::Directory(dir) => dir.refresh_mode().await,
                MountRoot::File(file) => file.refresh_attrs().await,
            }
        })
    }

    fn set_new_times<'a>(&'a self, times: narf_filesystem::NewTimes) -> FsFuture<'a, ()> {
        alloc::boxed::Box::pin(async move {
            match self.root() {
                MountRoot::Directory(dir) => dir.set_new_dir_times(times).await,
                MountRoot::File(file) => file.set_new_times(times).await,
            }
        })
    }

    fn allow_utime(&self) -> u16 {
        match self.root() {
            MountRoot::Directory(dir) => dir.dir_allow_utime(),
            MountRoot::File(file) => file.allow_utime(),
        }
    }

    fn setattr_forced(&self) -> bool {
        match self.root() {
            MountRoot::Directory(dir) => dir.mode_check() == narf_filesystem::ModeCheck::Server,
            MountRoot::File(file) => file.setattr_forced(),
        }
    }

    fn access_acl_present(&self) -> Option<bool> {
        match self.root() {
            MountRoot::Directory(dir) => dir.access_acl_present(),
            MountRoot::File(file) => file.access_acl_present(),
        }
    }

    fn as_dir(&self) -> Option<TcbArc<dyn narf_filesystem::DirOps>> {
        match self.root() {
            MountRoot::Directory(dir) => Some(dir),
            MountRoot::File(_) => None,
        }
    }

    fn read<'a>(&'a self, _o: u64, _b: &'a mut [u8]) -> FsFuture<'a, usize> {
        alloc::boxed::Box::pin(async { Err(FsError::InvalidData) })
    }

    fn write<'a>(&'a self, _o: u64, _b: &'a [u8]) -> FsFuture<'a, usize> {
        alloc::boxed::Box::pin(async { Err(FsError::InvalidData) })
    }

    fn stat(&self) -> Stat {
        match self.root() {
            MountRoot::File(file) => file.stat(),
            MountRoot::Directory(dir) => Stat {
                size: 0,
                blocks: 0,
                mode: Mode {
                    file_type: narf_filesystem::FileType::Dir,
                    perms: dir.dir_mode(),
                },
                mtime_cycles: 0,
            },
        }
    }

    fn mount_object_id(&self) -> Option<u64> {
        Some(self.id)
    }
}

fn install_fd(file: TcbArc<dyn FileOps>, cloexec: bool) -> Option<u32> {
    // `dentry_open(path, O_PATH, ..)` for a mount: whoever wants to list its
    // root opens that first.
    let status_flags = match file.mount_object_id() {
        Some(_) => fd::O_PATH,
        None => 0,
    };
    let flags = if cloexec { fd::FD_CLOEXEC } else { 0 };
    let installed = fd::install(
        current_task_id(),
        fd::FdEntry {
            // Retain a reference outside the fd-table lock so EMFILE cannot
            // destroy a filesystem while fd::install holds that lock.
            ops: file.clone(),
            offset: 0,
            flags,
            status_flags,
        },
    );
    drop(file);
    installed
}

fn validate_open_tree_flags(flags: u64) -> Result<(), i64> {
    const ALLOWED: u64 = AT_EMPTY_PATH
        | AT_NO_AUTOMOUNT
        | AT_RECURSIVE
        | AT_SYMLINK_NOFOLLOW
        | OPEN_TREE_CLONE
        | OPEN_TREE_CLOEXEC
        | OPEN_TREE_NAMESPACE;
    if flags & !ALLOWED != 0 {
        return Err(EINVAL);
    }
    if flags & AT_RECURSIVE != 0 && flags & (OPEN_TREE_CLONE | OPEN_TREE_NAMESPACE) == 0 {
        return Err(EINVAL);
    }
    if flags & OPEN_TREE_CLONE != 0 && flags & OPEN_TREE_NAMESPACE != 0 {
        return Err(EINVAL);
    }
    // NARF has task-private mount tables but no mount-namespace file object
    // matching Linux's OPEN_TREE_NAMESPACE return contract yet.
    if flags & OPEN_TREE_NAMESPACE != 0 {
        return Err(EOPNOTSUPP);
    }
    Ok(())
}

/// Copy and validate Linux's extensible `struct mount_attr`.
///
/// This mirrors `wants_mount_setattr()` / `copy_struct_from_user()` errno
/// behavior: a short version is EINVAL, a version larger than one page is
/// E2BIG, an inaccessible byte is EFAULT, and a non-zero unknown extension is
/// E2BIG. Attribute values are validated even though NARF currently treats
/// the supported per-mount settings as compatibility no-ops.
/// The parsed, validated `struct mount_attr`.
#[derive(Clone)]
struct MountAttr {
    attr_set: u64,
    attr_clr: u64,
    propagation: u64,
    idmap: IdmapChange,
}

/// What a `struct mount_attr` asks of a mount's ID mapping.
#[derive(Clone)]
enum IdmapChange {
    Keep,
    Clear,
    /// The mapping of this user namespace.
    Set(MappingUserNs),
}

#[cfg(feature = "container")]
type MappingUserNs = Arc<crate::namespaces::UserNamespace>;
/// There are no user namespaces to take a mapping from.
#[cfg(not(feature = "container"))]
type MappingUserNs = core::convert::Infallible;

/// `FS_ALLOW_IDMAP`, by `file_system_type::name`.
const IDMAP_FILESYSTEMS: &[&str] = &[
    "btrfs", "ceph", "erofs", "ext4", "f2fs", "msdos", "ntfs3", "squashfs", "tmpfs", "vfat", "xfs",
];

/// `build_mount_idmapped`: the user namespace behind `userns_fd`. Errors are
/// positive errnos.
fn mapping_user_ns(userns_fd: u64) -> Result<MappingUserNs, i64> {
    if userns_fd > i32::MAX as u64 {
        return Err(EINVAL);
    }
    let file = fd::with_table(current_task_id(), |table| {
        table.get(userns_fd as u32).map(|entry| entry.ops.clone())
    })
    .flatten()
    .ok_or(EBADF)?;
    #[cfg(feature = "container")]
    {
        let held = file
            .as_any()
            .and_then(|any| any.downcast_ref::<crate::namespaces::NsFd>())
            .map(|ns| ns.held().clone());
        let Some(crate::namespaces::HeldNs::User(ns)) = held else {
            return Err(EINVAL);
        };
        // "The initial idmapping cannot be used to create an idmapped mount."
        if ns.is_initial() || !crate::handlers::ns_capable(&ns, crate::handlers::CAP_SYS_ADMIN) {
            return Err(EPERM);
        }
        Ok(ns)
    }
    #[cfg(not(feature = "container"))]
    {
        drop(file);
        Err(EINVAL)
    }
}

/// `can_idmap_mount`, up to the test that the mount is not attached yet.
/// `replace` is `MOUNT_KATTR_IDMAP_REPLACE`: the mount was only just cloned.
fn can_idmap_mount(
    change: &IdmapChange,
    fs: &TcbArc<dyn FsInstance>,
    replace: bool,
) -> Result<(), i64> {
    match change {
        IdmapChange::Keep => return Ok(()),
        IdmapChange::Clear => {}
        // "Creating an idmapped mount with the filesystem wide idmapping
        // doesn't make sense so block that."
        #[cfg(feature = "container")]
        IdmapChange::Set(ns) => {
            if fs.user_ns().is_some_and(|owner| owner.ns_id() == ns.id()) {
                return Err(EINVAL);
            }
        }
        #[cfg(not(feature = "container"))]
        IdmapChange::Set(never) => match *never {},
    }
    if fs.idmapped().is_some() && !replace {
        return Err(EPERM);
    }
    if !IDMAP_FILESYSTEMS.contains(&fs.fs_type()) {
        return Err(EINVAL);
    }
    // "We're not controlling the superblock." Without this a container could
    // make files of the host its own through a mapping.
    if !crate::handlers::superblock_admin(&**fs) {
        return Err(EPERM);
    }
    Ok(())
}

/// `do_idmap_mount`: `fs` as the mount shows it after `change`; `None` when
/// that is as before.
fn idmap_mount(
    change: &IdmapChange,
    fs: &TcbArc<dyn FsInstance>,
) -> Option<TcbArc<dyn FsInstance>> {
    use narf_filesystem::idmap::IdmappedFs;
    match change {
        IdmapChange::Keep => None,
        IdmapChange::Clear => Some(IdmappedFs::unmapped(fs)),
        #[cfg(feature = "container")]
        IdmapChange::Set(ns) => {
            let owner = fs.user_ns();
            let owner = (owner.as_ref()).and_then(|owner| {
                owner
                    .as_any()
                    .downcast_ref::<crate::namespaces::UserNamespace>()
            });
            Some(IdmappedFs::mapped(fs, ns.mount_idmap(owner)))
        }
        #[cfg(not(feature = "container"))]
        IdmapChange::Set(never) => match *never {},
    }
}

impl MountAttr {
    /// `if (attr.attr_set == 0 && attr.attr_clr == 0 && attr.propagation ==
    /// 0) return 0;` — "Don't bother walking through the mounts if this is a
    /// nop." The path is then never resolved, so it cannot fail either.
    fn is_nop(&self) -> bool {
        self.attr_set == 0 && self.attr_clr == 0 && self.propagation == 0
    }
}

fn validate_mount_attr(ptr: u64, size: usize, idmap_replace: bool) -> Result<MountAttr, i64> {
    if size > PAGE_SIZE {
        return Err(E2BIG);
    }
    if size < MOUNT_ATTR_SIZE_VER0 {
        return Err(EINVAL);
    }
    // `if (!may_mount()) return -EPERM;` — after the size checks and before
    // the struct is read, which is where `wants_mount_setattr` puts it.
    // `may_mount()` is `ns_capable(mnt_ns->user_ns, CAP_SYS_ADMIN)`: the
    // MOUNT namespace's owner, not the host, so a container that unshared
    // its own mount namespace may still change attributes inside it.
    if !mount_admin(current_task_id()) {
        return Err(EPERM);
    }
    // SAFETY: copy_from_user_vec validates the complete caller-provided range
    // and converts guarded-copy faults into errno without dereferencing it here.
    let bytes = unsafe { copy_from_user_vec(ptr, size) }.map_err(|_| EFAULT)?;
    if bytes[MOUNT_ATTR_SIZE_VER0..].iter().any(|&byte| byte != 0) {
        return Err(E2BIG);
    }

    let field = |offset: usize| {
        u64::from_ne_bytes(
            bytes[offset..offset + 8]
                .try_into()
                .expect("mount_attr field has fixed width"),
        )
    };
    let attr_set = field(0);
    let attr_clr = field(8);
    let propagation = field(16);
    let userns_fd = field(24);

    if propagation & !MOUNT_SETATTR_PROPAGATION_FLAGS != 0
        || (propagation & MOUNT_SETATTR_PROPAGATION_FLAGS).count_ones() > 1
    {
        return Err(EINVAL);
    }
    if (attr_set | attr_clr) & !MOUNT_SETATTR_VALID_FLAGS != 0 {
        return Err(EINVAL);
    }
    if attr_clr & MOUNT_ATTR__ATIME != 0 {
        if attr_clr & MOUNT_ATTR__ATIME != MOUNT_ATTR__ATIME
            || !matches!(
                attr_set & MOUNT_ATTR__ATIME,
                0 | MOUNT_ATTR_NOATIME | MOUNT_ATTR_STRICTATIME
            )
        {
            return Err(EINVAL);
        }
    } else if attr_set & MOUNT_ATTR__ATIME != 0 {
        return Err(EINVAL);
    }

    // `build_mount_idmapped`. "Removal of idmappings is equivalent to setting
    // nop_mnt_idmap": a clear without a set does not look at `userns_fd`.
    let idmap = if (attr_set | attr_clr) & MOUNT_ATTR_IDMAP == 0 {
        IdmapChange::Keep
    } else if attr_clr & MOUNT_ATTR_IDMAP != 0 && !idmap_replace {
        return Err(EINVAL);
    } else if attr_set & MOUNT_ATTR_IDMAP == 0 {
        IdmapChange::Clear
    } else {
        IdmapChange::Set(mapping_user_ns(userns_fd)?)
    };

    Ok(MountAttr {
        attr_set,
        attr_clr,
        propagation,
        idmap,
    })
}

struct ReturnCapture<'a> {
    inner: &'a mut dyn TrapContext,
    ret: Option<SyscallReturn>,
}

impl TrapContext for ReturnCapture<'_> {
    fn args(&self) -> &crate::syscall::SyscallArgs {
        self.inner.args()
    }

    fn set_return(&mut self, ret: SyscallReturn) {
        self.ret = Some(ret);
    }

    fn pending_return(&self) -> Option<SyscallReturn> {
        self.ret
    }

    crate::syscall::forward_trap_context!(inner);
}

fn discard_open_tree_fd(task: u64, fd_no: u32) {
    let entry = fd::with_table(task, |table| table.take(fd_no));
    drop(entry);
}

/// `fsopen(fsname, flags)` → fs-context fd.
///
/// `fs/fsopen.c::SYSCALL_DEFINE2(fsopen)`, in order:
///
/// ```text
/// if (!may_mount())               return -EPERM;
/// if (flags & ~FSOPEN_CLOEXEC)    return -EINVAL;
/// fs_name = strndup_user(_fs_name, PAGE_SIZE);   /* -EFAULT / -EINVAL */
/// fs_type = get_fs_type(fs_name);
/// if (!fs_type)                   return -ENODEV;
/// ```
///
/// This accepted any flags, any name (reporting a faulting pointer as
/// -EINVAL) and deferred an unknown fstype to CMD_CREATE, so a caller probing
/// "does this kernel have fstype X" with fsopen got a context back for
/// anything.
pub fn sys_fsopen(ctx: &mut dyn TrapContext) {
    let a = *ctx.args();
    if !mount_admin(current_task_id()) {
        ctx.set_return(err(EPERM));
        return;
    }
    if a.arg1 as u32 as u64 & !FSOPEN_CLOEXEC != 0 {
        ctx.set_return(err(EINVAL));
        return;
    }
    let fsname = match copy_user_cstr_checked(a.arg0, PAGE_SIZE) {
        Ok(s) => s,
        Err(errno) => {
            ctx.set_return(err(strndup_errno(errno)));
            return;
        }
    };
    // `get_fs_type`: the same dispatch CMD_CREATE builds from, so the two
    // agree on which names exist ("" included — it names no filesystem).
    let (uid, gid) = crate::handlers::current_fs_ids();
    crate::handlers::mount_types::register_mount_types();
    if narf_filesystem::lookup_fstype(&fsname).is_none() {
        narf_modules::request_fs_module(&fsname);
    }
    let Some(fs_type) = narf_filesystem::lookup_fstype(&fsname) else {
        ctx.set_return(err(ENODEV));
        return;
    };
    let made_in = ContextNamespaces::of_caller();
    // `sysfs_init_fs_context`.
    if !made_in.may_have(&fs_type) {
        ctx.set_return(err(EPERM));
        return;
    }
    let Some(memory) = KernelCharge::current(size_of::<FsContext>() as u64) else {
        ctx.set_return(err(ENOMEM));
        return;
    };
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    with_contexts(|m| {
        m.insert(
            id,
            FsContext {
                fsname,
                created: None,
                active: None,
                options: BTreeMap::new(),
                sb_flags: 0,
                sb_mask: 0,
                uid,
                gid,
                phase: CtxPhase::CreateParams,
                made_in,
                _memory: memory,
            },
        )
    });
    match install_fd(
        TcbArc::new(FsContextFile { id }),
        a.arg1 & FSOPEN_CLOEXEC != 0,
    ) {
        Some(n) => ctx.set_return(ok(n as u64)),
        None => {
            // `fs/namespace.c` and `fs/fsopen.c` publish these descriptors with
            // `FD_PREPARE`, i.e. `get_unused_fd_flags`: a table at
            // RLIMIT_NOFILE is -EMFILE. -EBADF here would blame the caller's
            // fd arguments, which had already resolved successfully.
            ctx.set_return(err(EMFILE));
        }
    }
}

/// `fsconfig(fd, cmd, key, value, aux)`.
///
/// `fs/fsopen.c::SYSCALL_DEFINE5(fsconfig)` validates in this order, and
/// every step was missing or out of place here:
///
/// ```text
/// switch (cmd) {            /* argument shape, before the fd is touched */
/// case FSCONFIG_SET_FLAG:   if (!_key || _value || aux)        return -EINVAL;
/// case FSCONFIG_SET_STRING: if (!_key || !_value || aux)       return -EINVAL;
/// case FSCONFIG_SET_BINARY: if (!_key || !_value || aux <= 0 || aux > 1M) ...
/// case FSCONFIG_SET_PATH[_EMPTY]: if (!_key || !_value ||
///                                     (aux != AT_FDCWD && aux < 0)) ...
/// case FSCONFIG_SET_FD:     if (!_key || _value || aux < 0)    return -EINVAL;
/// case FSCONFIG_CMD_CREATE[_EXCL] / _RECONFIGURE:
///                           if (_key || _value || aux)         return -EINVAL;
/// default:                                                     return -EOPNOTSUPP;
/// }
/// if (fd_empty(f))                          return -EBADF;
/// if (fd_file(f)->f_op != &fscontext_fops)  return -EINVAL;
/// param.key = strndup_user(_key, 256);      /* -EFAULT / -EINVAL */
/// SET_STRING: strndup_user(_value, 256); SET_BINARY: memdup_user_nul;
/// SET_PATH*: getname_flags(); SET_FD: fget(aux) or -EBADF;
/// vfs_fsconfig_locked(): phase checks -> -EBUSY
/// ```
///
/// An unknown command used to return 0, and CMD_CREATE_EXCL was one of them:
/// a caller asking for an exclusive superblock was told it had one while
/// nothing was built. All of the above was probed on Linux 6.18.
pub fn sys_fsconfig(ctx: &mut dyn TrapContext) {
    let a = *ctx.args();
    let task = current_task_id();
    let (cmd, key_ptr, value_ptr) = (a.arg1 as u32 as u64, a.arg2, a.arg3);
    let aux = a.arg4 as i32;
    let bad_shape = match cmd {
        FSCONFIG_SET_FLAG => key_ptr == 0 || value_ptr != 0 || aux != 0,
        FSCONFIG_SET_STRING => key_ptr == 0 || value_ptr == 0 || aux != 0,
        FSCONFIG_SET_BINARY => key_ptr == 0 || value_ptr == 0 || aux <= 0 || aux > 1024 * 1024,
        FSCONFIG_SET_PATH | FSCONFIG_SET_PATH_EMPTY => {
            key_ptr == 0 || value_ptr == 0 || (aux != AT_FDCWD && aux < 0)
        }
        FSCONFIG_SET_FD => key_ptr == 0 || value_ptr != 0 || aux < 0,
        FSCONFIG_CMD_CREATE | FSCONFIG_CMD_CREATE_EXCL | FSCONFIG_CMD_RECONFIGURE => {
            key_ptr != 0 || value_ptr != 0 || aux != 0
        }
        _ => {
            ctx.set_return(err(EOPNOTSUPP));
            return;
        }
    };
    if bad_shape {
        ctx.set_return(err(EINVAL));
        return;
    }
    let fd_no = a.arg0 as u32;
    let (id, _context_file) = match context_of(task, fd_no) {
        Some(handle) => handle,
        None => {
            ctx.set_return(err(if fd_open(task, fd_no) { EINVAL } else { EBADF }));
            return;
        }
    };
    // Copy the key and value exactly as the kernel stages them.
    let key = if key_ptr != 0 {
        match copy_user_cstr_checked(key_ptr, 256) {
            Ok(key) => Some(key),
            Err(errno) => {
                ctx.set_return(err(strndup_errno(errno)));
                return;
            }
        }
    } else {
        None
    };
    let value: Option<String> = match cmd {
        FSCONFIG_SET_STRING => match copy_user_cstr_checked(value_ptr, 256) {
            Ok(value) => Some(value),
            Err(errno) => {
                ctx.set_return(err(strndup_errno(errno)));
                return;
            }
        },
        FSCONFIG_SET_BINARY => {
            // `memdup_user_nul(_value, aux)`: a blob of exactly `aux` bytes.
            // SAFETY: copy_from_user_vec validates the whole user range.
            match unsafe { copy_from_user_vec(value_ptr, aux as usize) } {
                Ok(bytes) => Some(String::from_utf8_lossy(&bytes).into_owned()),
                Err(_) => {
                    ctx.set_return(err(EFAULT));
                    return;
                }
            }
        }
        FSCONFIG_SET_PATH | FSCONFIG_SET_PATH_EMPTY => {
            // `getname_flags`: an empty name is -ENOENT unless the
            // _EMPTY form passed LOOKUP_EMPTY.
            match copy_user_cstr_checked(value_ptr, 4096) {
                Ok(path) if path.is_empty() && cmd == FSCONFIG_SET_PATH => {
                    ctx.set_return(err(ENOENT));
                    return;
                }
                Ok(path) => Some(path),
                Err(errno) => {
                    ctx.set_return(err(errno));
                    return;
                }
            }
        }
        FSCONFIG_SET_FD => {
            // `param.file = fget(aux); if (!param.file) -> -EBADF`.
            if !fd_open(task, aux as u32) {
                ctx.set_return(err(EBADF));
                return;
            }
            None
        }
        _ => None,
    };
    match cmd {
        FSCONFIG_CMD_CREATE | FSCONFIG_CMD_CREATE_EXCL => {
            // Materialize the filesystem named by fsopen. `vfs_cmd_create`:
            // `if (fc->phase != FS_CONTEXT_CREATE_PARAMS) return -EBUSY;`,
            // and a failed `vfs_get_tree` leaves the context FAILED.
            //
            // `if (!mount_capable(fc)) return -EPERM;` comes between the two,
            // and leaves the context as it is. It reads the caller's
            // namespaces, so not under the lock either. What it was asked
            // about is what gets built, whatever takes the name meanwhile.
            crate::handlers::mount_types::register_mount_types();
            let opened = with_contexts(|m| {
                let c = m.get(&id)?;
                (c.phase == CtxPhase::CreateParams).then(|| (c.fsname.clone(), c.made_in.clone()))
            });
            let fs_type = opened.and_then(|(name, made_in)| {
                narf_filesystem::lookup_fstype(&name).map(|fs_type| (fs_type, made_in))
            });
            if let Some((fs_type, made_in)) = &fs_type {
                if !crate::handlers::mount_capable(fs_type, made_in) {
                    ctx.set_return(err(EPERM));
                    return;
                }
            }
            // Claim the context, then release its IRQ-safe lock before the
            // constructor can wait for I/O or consult task namespace state.
            let inputs = with_contexts(|m| {
                let c = m.get_mut(&id)?;
                if c.phase != CtxPhase::CreateParams {
                    return Some(Err(()));
                }
                c.phase = CtxPhase::Creating;
                Some(Ok((
                    c.fsname.clone(),
                    c.options
                        .get("source")
                        .and_then(Clone::clone)
                        .unwrap_or_default(),
                    context_options(c),
                    (c.uid, c.gid),
                    c.sb_flags & narf_filesystem::sb_flags::RDONLY != 0,
                )))
            });
            let (name, source, options, ids, read_only) = match inputs {
                Some(Ok(inputs)) => inputs,
                Some(Err(())) => {
                    ctx.set_return(err(EBUSY));
                    return;
                }
                None => {
                    ctx.set_return(err(EBADF));
                    return;
                }
            };
            let built = fs_type
                .map(|(fs_type, made_in)| {
                    build_fs_from_source(
                        &fs_type, &name, &source, &options, ids, read_only, &made_in,
                    )
                })
                .transpose();
            let built = built.and_then(|fs| {
                fs.map(|fs| {
                    // `sget_fc` found one that is there.
                    let reused = narf_filesystem::active_of(&*fs).is_some();
                    if reused && cmd == FSCONFIG_CMD_CREATE_EXCL {
                        return Err(FsError::Busy);
                    }
                    let active = narf_filesystem::activate_created(&fs, Some(&source))?;
                    Ok((fs, active, reused))
                })
                .transpose()
            });
            let r = with_contexts(|m| {
                let c = m.get_mut(&id)?;
                c.phase = if matches!(built, Ok(Some(_))) {
                    CtxPhase::AwaitingMount
                } else {
                    CtxPhase::Failed
                };
                match built {
                    Ok(Some((fs, active, reused))) => {
                        // The flags of a superblock are those it was made with.
                        if c.sb_mask != 0 && !reused {
                            narf_filesystem::sb_flags::update(&fs, c.sb_flags, c.sb_mask);
                        }
                        c.created = Some(fs);
                        c.active = Some(active);
                        Some(Ok(true))
                    }
                    Ok(None) => Some(Ok(false)),
                    Err(error) => Some(Err(error)),
                }
            });
            match r {
                Some(Ok(true)) => ctx.set_return(ok(0)),
                Some(Ok(false)) => ctx.set_return(err(ENODEV)),
                Some(Err(error)) => ctx.set_return(err(mount_error_errno(error))),
                None => ctx.set_return(err(EBADF)),
            }
        }
        // CMD_RECONFIGURE applies retained options to the selected live fs.
        // `vfs_cmd_reconfigure`: only from FS_CONTEXT_RECONF_PARAMS (fspick,
        // or after fsmount), else -EBUSY; a failure leaves the context FAILED.
        FSCONFIG_CMD_RECONFIGURE => {
            // Claim the context, then release its IRQ-safe lock before the
            // filesystem syncs and reconfigures: both wait for I/O. Linux
            // holds `fc->uapi_mutex`, a sleeping lock, across the call; the
            // `Reconfiguring` phase answers a concurrent `fsconfig` EBUSY as
            // CMD_CREATE's `Creating` does.
            let inputs = with_contexts(|m| {
                let context = m.get_mut(&id)?;
                if context.phase != CtxPhase::ReconfParams {
                    return Some(Err(None));
                }
                let fs = context.created.clone()?;
                context.phase = CtxPhase::Reconfiguring;
                Some(Ok((
                    fs,
                    context.sb_flags,
                    context.sb_mask,
                    filesystem_reconfigure_options(context),
                )))
            });
            let result = match inputs {
                Some(Ok((fs, sb_flags, sb_mask, options))) => {
                    // `security_sb_remount` comes first.
                    let result = crate::landlock::change_mounts(task)
                        .and_then(|()| reconfigure_super(&fs, sb_flags, sb_mask, &options));
                    with_contexts(|m| {
                        let context = m.get_mut(&id)?;
                        match result {
                            // `vfs_clean_context`: the filesystem's parameters
                            // and `sb_flags` are dropped, the phase returns to
                            // taking parameters. `sb_flags_mask` is NOT reset
                            // there, so a second bare CMD_RECONFIGURE re-applies
                            // the masked bits from the now-zero `sb_flags` —
                            // Linux's behaviour too.
                            Ok(()) => {
                                context.options.clear();
                                context.sb_flags = 0;
                                context.phase = CtxPhase::ReconfParams;
                            }
                            Err(_) => context.phase = CtxPhase::Failed,
                        }
                        Some(result.map_err(Some))
                    })
                }
                other => other.map(|claimed| claimed.map(|_| ())),
            };
            match result {
                Some(Ok(())) => ctx.set_return(ok(0)),
                Some(Err(None)) => ctx.set_return(err(EBUSY)),
                Some(Err(Some(errno))) => ctx.set_return(err(errno)),
                None => ctx.set_return(err(EBADF)),
            }
        }
        // Retain configuration options for CMD_CREATE/CMD_RECONFIGURE.
        // Parameters are accepted only while the context takes them:
        // `if (fc->phase != FS_CONTEXT_CREATE_PARAMS && fc->phase !=
        // FS_CONTEXT_RECONF_PARAMS) return -EBUSY;`.
        _ => {
            let Some(key) = key else {
                ctx.set_return(err(EINVAL));
                return;
            };
            let r = with_contexts(|m| {
                let context = m.get_mut(&id)?;
                if !matches!(
                    context.phase,
                    CtxPhase::CreateParams | CtxPhase::ReconfParams
                ) {
                    return Some(Err(EBUSY));
                }
                // `vfs_parse_fs_param` offers every key to
                // `vfs_parse_sb_flag` first: `ro`/`rw`/`sync`/... are
                // superblock flags, consumed here, and the filesystem never
                // sees them as parameters.
                match narf_filesystem::sb_flags::parse_key(&key) {
                    Some((set, clear)) => {
                        context.sb_flags = (context.sb_flags | set) & !clear;
                        context.sb_mask |= set | clear;
                    }
                    None => {
                        // `vfs_parse_fs_param` then offers the key to the
                        // filesystem's own `parse_param`, and what that
                        // refuses is refused HERE: an unknown parameter
                        // (`-ENOPARAM` -> "Unknown parameter") or a bad
                        // value is -EINVAL from this fsconfig call, not
                        // from a later CMD_CREATE. `source` is the one key
                        // the VFS takes itself when the filesystem does not
                        // (`vfs_parse_fs_param_source`). systemd's
                        // `mount_option_supported` depends on it: it first
                        // sets a nonsense key and, if that is accepted,
                        // gives up on probing ("Unable to determine whether
                        // tmpfs supports 'usrquota'").
                        //
                        // LINUX-GAP: only tmpfs validates at set time; the
                        // other filesystems still defer to CMD_CREATE.
                        if context.fsname == "tmpfs"
                            && key != "source"
                            && narf_filesystem::tmpfs_parse_param(&key, value.as_deref()).is_err()
                        {
                            return Some(Err(EINVAL));
                        }
                        context.options.insert(key, value);
                    }
                }
                Some(Ok(()))
            });
            ctx.set_return(match r {
                Some(Ok(())) => ok(0),
                Some(Err(errno)) => err(errno),
                None => err(EBADF),
            });
        }
    }
}

/// `fsmount(fs_fd, flags, attr_flags)` → detached-mount fd.
///
/// `fs/namespace.c::SYSCALL_DEFINE3(fsmount)`, in order:
///
/// ```text
/// if (!may_mount())                              return -EPERM;
/// if ((flags & ~(FSMOUNT_CLOEXEC)) != 0)         return -EINVAL;
/// if (attr_flags & ~FSMOUNT_VALID_FLAGS)         return -EINVAL;
/// switch (attr_flags & MOUNT_ATTR__ATIME) {
/// case STRICTATIME: case NOATIME: case RELATIME(0): break;
/// default:                                       return -EINVAL; }
/// if (fd_empty(f))                               return -EBADF;
/// if (fd_file(f)->f_op != &fscontext_fops)       return -EINVAL;
/// if (!fc->root)                                 return -EINVAL;
/// if (fc->phase != FS_CONTEXT_AWAITING_MOUNT)    return -EBUSY;
/// ...  vfs_clean_context(fc);  /* -> FS_CONTEXT_RECONF_PARAMS */
/// ```
///
/// None of the flag checks or the phase test existed, and `attr_flags` was
/// dropped: `fsmount(fd, 0, MOUNT_ATTR_RDONLY)` produced a writable mount.
pub fn sys_fsmount(ctx: &mut dyn TrapContext) {
    const FSMOUNT_VALID_FLAGS: u64 = MOUNT_ATTR_RDONLY
        | MOUNT_ATTR_NOSUID
        | MOUNT_ATTR_NODEV
        | MOUNT_ATTR_NOEXEC
        | MOUNT_ATTR__ATIME
        | 0x0000_0080 // MOUNT_ATTR_NODIRATIME
        | MOUNT_ATTR_NOSYMFOLLOW;
    let a = *ctx.args();
    let task = current_task_id();
    if !mount_admin(task) {
        ctx.set_return(err(EPERM));
        return;
    }
    let flags = a.arg1 as u32 as u64;
    let attr_flags = a.arg2 as u32 as u64;
    if flags & !FSMOUNT_CLOEXEC != 0
        || attr_flags & !FSMOUNT_VALID_FLAGS != 0
        || !matches!(
            attr_flags & MOUNT_ATTR__ATIME,
            0 | MOUNT_ATTR_NOATIME | MOUNT_ATTR_STRICTATIME
        )
    {
        ctx.set_return(err(EINVAL));
        return;
    }
    let fd_no = a.arg0 as u32;
    let (id, _context_file) = match context_of(task, fd_no) {
        Some(handle) => handle,
        None => {
            ctx.set_return(err(if fd_open(task, fd_no) { EINVAL } else { EBADF }));
            return;
        }
    };
    // The detached mount carries `attr_flags` from birth. `fsmount`'s atime
    // switch is total — `MOUNT_ATTR_RELATIME` (0) is `mnt_flags |=
    // MNT_RELATIME` — so the whole atime field is replaced, which is what
    // clearing `MOUNT_ATTR__ATIME` first expresses.
    let attr = MountAttr {
        attr_set: attr_flags,
        attr_clr: MOUNT_ATTR__ATIME,
        propagation: 0,
        idmap: IdmapChange::Keep,
    };
    // `if (mount_too_revealing(fc->root->d_sb, &mnt_flags)) return -EPERM;`,
    // before the phase is looked at.
    let created = with_contexts(|m| m.get(&id).and_then(|c| c.created.clone()));
    let asked = mount_attr_to_mnt_flags(0, &attr);
    let mount_flags = match created {
        Some(fs) => unrevealing_mount_flags(&*fs, asked),
        None => Some(asked),
    };
    let Some(mount_flags) = mount_flags else {
        ctx.set_return(err(EPERM));
        return;
    };
    let fs = with_contexts(|m| {
        let c = m.get_mut(&id)?;
        // fsconfig(CMD_CREATE) wasn't called (or failed): no root.
        let Some(fs) = c.created.clone() else {
            return Some(Err(EINVAL));
        };
        if c.phase != CtxPhase::AwaitingMount {
            return Some(Err(EBUSY));
        }
        c.phase = CtxPhase::ReconfParams;
        // `vfs_create_mount`: `mnt->mnt_devname = fc->source ?: "none"`.
        let devname = c
            .options
            .get("source")
            .cloned()
            .flatten()
            .unwrap_or_else(|| String::from("none"));
        Some(Ok((fs, devname, c.active.clone())))
    });
    let (fs, devname, active) = match fs {
        Some(Ok(created)) => created,
        Some(Err(errno)) => {
            ctx.set_return(err(errno));
            return;
        }
        None => {
            ctx.set_return(err(EBADF));
            return;
        }
    };
    let root = MountRoot::of(&fs);
    let mid = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    with_mounts(|m| {
        m.insert(
            mid,
            MountObject {
                fs,
                descendants: alloc::vec::Vec::new(),
                flags: mount_flags,
                devname: Some(devname),
                propagation: MountPropagation::default(),
                active,
            },
        )
    });
    match install_fd(
        TcbArc::new(MountObjectFile::new(mid, root)),
        flags & FSMOUNT_CLOEXEC != 0,
    ) {
        Some(n) => ctx.set_return(ok(n as u64)),
        None => {
            // `fs/namespace.c` and `fs/fsopen.c` publish these descriptors with
            // `FD_PREPARE`, i.e. `get_unused_fd_flags`: a table at
            // RLIMIT_NOFILE is -EMFILE. -EBADF here would blame the caller's
            // fd arguments, which had already resolved successfully.
            ctx.set_return(err(EMFILE));
        }
    }
}

/// `move_mount(from_dfd, from_path, to_dfd, to_path, flags)`.
///
/// `fs/namespace.c::SYSCALL_DEFINE5(move_mount)` resolves the TARGET before
/// it looks at the source at all:
///
/// ```text
/// if (!may_mount())                                   return -EPERM;
/// if (flags & ~MOVE_MOUNT__MASK)                      return -EINVAL;
/// if (BENEATH and SET_GROUP both set)                 return -EINVAL;
/// to_name = getname_maybe_null(to_pathname, T_EMPTY_PATH ? AT_EMPTY_PATH : 0);
/// ... to_dfd / filename_lookup(to_dfd, to_name)       /* -EBADF/-ENOENT */
/// from_name = getname_maybe_null(from_pathname, F_EMPTY_PATH ? ...);
/// if (!from_name && from_dfd >= 0) { fd_empty -> -EBADF;
///         return vfs_move_mount(&f_path, &to_path); }
/// filename_lookup(from_dfd, from_name) ... vfs_move_mount()
/// ```
///
/// So a closed source fd with a missing target is -ENOENT, an empty name
/// without its `*_EMPTY_PATH` flag is -ENOENT, and a descriptor that is not a
/// mount is `do_move_mount`'s -EINVAL — all probed on Linux 6.18. This
/// handler used to answer EBADF first for every source fd it did not own,
/// EINVAL for a faulting or relative target, and had no privilege check.
///
/// LINUX-GAP: the target is not required to exist (see sys_mount's doc for
/// why the flat mount table cannot yet answer that for every fixture).
pub fn sys_move_mount(ctx: &mut dyn TrapContext) {
    let a = *ctx.args();
    let task = current_task_id();
    if !mount_admin(task) {
        ctx.set_return(err(EPERM));
        return;
    }
    let flags = a.arg4 as u32 as u64;
    if flags & !MOVE_MOUNT__MASK != 0
        || flags & (MOVE_MOUNT_BENEATH | MOVE_MOUNT_SET_GROUP)
            == (MOVE_MOUNT_BENEATH | MOVE_MOUNT_SET_GROUP)
    {
        ctx.set_return(err(EINVAL));
        return;
    }
    // `getname_maybe_null`: with the *_EMPTY_PATH flag a NULL or empty name
    // means "the dfd itself"; without it an empty name is -ENOENT.
    let copy_name = |ptr: u64, empty_ok: bool| -> Result<String, i64> {
        if empty_ok && ptr == 0 {
            return Ok(String::new());
        }
        let name = copy_user_cstr_checked(ptr, 4096)?;
        if name.is_empty() && !empty_ok {
            return Err(ENOENT);
        }
        Ok(name)
    };
    let to_path = match copy_name(a.arg3, flags & MOVE_MOUNT_T_EMPTY_PATH != 0) {
        Ok(name) => name,
        Err(errno) => {
            ctx.set_return(err(errno));
            return;
        }
    };
    // mount(8) commonly creates the target directory as an O_PATH fd and
    // gives move_mount() its `/proc/self/fd/N` magic-link spelling.  Resolve
    // that spelling before applying the task root, just as sys_mount does:
    // attaching it literally below procfs makes the syscall report success
    // while systemd's subsequent /proc/self/mountinfo scan cannot find its
    // `Where=` path.
    // A relative target resolves against `to_dfd`, as for any *at call.
    let target = if to_path.is_empty() {
        resolve_at_mount_path(task, a.arg2, &to_path)
    } else {
        walk_path_at(task, a.arg2 as i64, &to_path)
            .and_then(|walked| match walked.link_at_end() {
                Some((_, OpenLink::Fd(_))) => mount_point_of(walked),
                _ => Ok(mount_table_path(walked)),
            })
            .map_err(|errno| -errno)
    };
    let target = match target {
        Ok(target) => target,
        Err(errno) => {
            ctx.set_return(err(errno));
            return;
        }
    };
    let from_path = match copy_name(a.arg1, flags & MOVE_MOUNT_F_EMPTY_PATH != 0) {
        Ok(name) => name,
        Err(errno) => {
            ctx.set_return(err(errno));
            return;
        }
    };
    // from_dfd is normally the detached-mount fd from fsmount / open_tree.
    let from_fd = a.arg0 as u32;
    if flags & MOVE_MOUNT_SET_GROUP != 0 {
        // `do_set_group`: nothing moves; the target joins the source's peer
        // group.
        // LINUX-GAP: both ends are looked up in the caller's mount namespace.
        // Linux takes them from any namespace the caller may administer, and
        // the source from a detached mount's fd as well.
        if mount_of(task, from_fd).is_some() && !from_path.starts_with('/') {
            ctx.set_return(err(EINVAL));
            return;
        }
        let shared = resolve_at_mount_path(task, a.arg0, &from_path).and_then(|source| {
            current_share_mount_group(&source, &target).map_err(mount_error_errno)
        });
        ctx.set_return(match shared {
            Ok(()) => ok(0),
            Err(errno) => err(errno),
        });
        return;
    }
    let auth = narf_filesystem::bootstrap_mount_authority();
    let (mid, _mount_file) = match mount_of(task, from_fd) {
        Some(handle) => handle,
        None if !from_path.is_empty() => {
            // The path form moves an ATTACHED mount, as `mount(MS_MOVE)` does:
            // -ENOENT for a source that names nothing, -EINVAL for one that
            // is not the root of a mount.
            let source = match resolve_at_mount_path(task, a.arg0, &from_path) {
                Ok(source) => source,
                Err(errno) => {
                    ctx.set_return(err(errno));
                    return;
                }
            };
            // `vfs_move_mount` -> `security_move_mount`.
            let allowed = crate::landlock::change_mounts(task);
            if let Err(errno) = allowed.and_then(|()| require_mountpoint(&source)) {
                ctx.set_return(err(errno));
                return;
            }
            ctx.set_return(
                match crate::handlers::current_move_mount(&auth, &source, &target) {
                    Ok(()) => ok(0),
                    Err(FsError::Busy) => err(EBUSY),
                    Err(FsError::SymlinkLoop) => err(ELOOP),
                    Err(FsError::NoSpace) => err(ENOSPC),
                    Err(_) => err(EINVAL),
                },
            );
            return;
        }
        // An open descriptor that is not a mount NARF can move is
        // `do_move_mount`'s "not a mount" -EINVAL; a closed one is -EBADF.
        None => {
            ctx.set_return(err(if fd_open(task, from_fd) {
                EINVAL
            } else {
                EBADF
            }));
            return;
        }
    };
    let mount = match with_mounts(|m| m.get(&mid).cloned()) {
        Some(mount) => mount,
        None => {
            ctx.set_return(err(EBADF));
            return;
        }
    };
    if let Err(errno) = crate::landlock::change_mounts(task) {
        ctx.set_return(err(errno));
        return;
    }
    // Its copies on the mounts that the target's propagates to get the same
    // flags as the mount itself.
    match current_mount_tree_on_top(&auth, &target, mount.into_tree()) {
        Ok(()) => {}
        // `tree_contains_unbindable`: refused on a shared destination.
        Err(FsError::InvalidData) => {
            ctx.set_return(err(EINVAL));
            return;
        }
        // `count_mounts`.
        Err(FsError::NoSpace) => {
            ctx.set_return(err(ENOSPC));
            return;
        }
        Err(_) => {
            ctx.set_return(err(EBUSY));
            return;
        }
    }
    // The complete detached tree has been attached; consume it.
    let consumed = with_mounts(|m| m.remove(&mid));
    drop(consumed);
    if let Some(id) = current_mount_id_at(&target) {
        ATTACHED.lock().insert(mid, id);
    }
    ctx.set_return(ok(0));
}

/// `touch_atime` of `dir`, the root of the detached mount `id`. LINUX-GAP: once
/// `move_mount` has attached it, its descriptor does not know the mount, and
/// reads through that move no time.
pub(crate) fn detached_root_accessed(id: u64, dir: &dyn narf_filesystem::DirOps) {
    use narf_filesystem::sb_flags;
    let mount = with_mounts(|m| m.get(&id).map(|mount| (mount.flags, mount.fs.clone())));
    if let Some((flags, fs)) = mount {
        narf_filesystem::atime::touch_dir_atime(dir, flags, || {
            sb_flags::of(&fs) & sb_flags::RDONLY == 0
        });
    }
}

/// `open_tree(dfd, path, flags)` → an O_PATH fd to `path`, or a detached
/// mount fd when `OPEN_TREE_CLONE` requests a clone for `move_mount`.
pub fn sys_open_tree(ctx: &mut dyn TrapContext) {
    let a = *ctx.args();
    let task = current_task_id();
    if let Err(errno) = validate_open_tree_flags(a.arg2) {
        ctx.set_return(err(errno));
        return;
    }
    // `vfs_open_tree`: `if (detached && !may_mount()) return -EPERM;` after
    // the flag checks and before the lookup — a plain O_PATH open_tree needs
    // no privilege, a clone does (probed on 6.18).
    if a.arg2 & OPEN_TREE_CLONE != 0 && !mount_admin(task) {
        ctx.set_return(err(EPERM));
        return;
    }
    // `user_path_at`: a faulting name is -EFAULT (it was reported as
    // -EINVAL), and an empty one is -ENOENT unless AT_EMPTY_PATH asked for
    // LOOKUP_EMPTY.
    let raw_path = match copy_user_cstr_checked(a.arg1, 4096) {
        Ok(s) => s,
        Err(errno) => {
            ctx.set_return(err(errno));
            return;
        }
    };
    if raw_path.is_empty() && a.arg2 & AT_EMPTY_PATH == 0 {
        ctx.set_return(err(ENOENT));
        return;
    }
    let clone = a.arg2 & OPEN_TREE_CLONE != 0;
    let recursive = a.arg2 & AT_RECURSIVE != 0;
    // Without OPEN_TREE_CLONE the fd is for the place itself, with every mount
    // that is there, unbindable or not.
    let purpose = if clone {
        CloneFor::Detached
    } else {
        CloneFor::Walk
    };
    // Mount-object fds returned by open_tree are valid dirfds for another
    // open_tree lookup. systemd first opens the mount covering `/run`, then
    // addresses `run` relative to that detached mount root.
    if !raw_path.starts_with('/') {
        let source_file = mount_of(task, a.arg0 as u32);
        if let Some(base_mount) = source_file
            .as_ref()
            .and_then(|(mid, _file)| with_mounts(|m| m.get(mid).cloned()))
        {
            let selected = match base_mount.clone_relative(
                &raw_path,
                purpose,
                recursive,
                a.arg2 & AT_SYMLINK_NOFOLLOW != 0,
            ) {
                Ok(selected) => selected,
                Err(errno) => {
                    ctx.set_return(err(errno));
                    return;
                }
            };
            let root = MountRoot::of(&selected.fs);
            let mid = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            // A place on the mount that the other fd is open for.
            // LINUX-GAP: one on a mount below it is not known to hold that.
            let on = (source_file.as_ref())
                .filter(|_| !clone && same_reference(&selected.active, &base_mount.active))
                .and_then(|(base, _file)| ATTACHED.lock().get(base).copied());
            with_mounts(|m| m.insert(mid, selected));
            let file = TcbArc::new(MountObjectFile::new(mid, root));
            if let Some(id) = on {
                ATTACHED.lock().insert(mid, id);
            }
            match install_fd(file, a.arg2 & OPEN_TREE_CLOEXEC != 0) {
                Some(n) => ctx.set_return(ok(n as u64)),
                None => {
                    with_mounts(|mounts| mounts.remove(&mid));
                    ctx.set_return(err(EMFILE));
                }
            }
            return;
        }
    }
    // Linux's non-cloning open_tree form is an O_PATH acquisition, not a
    // detached mount object. systemd uses it for automount-triggering path
    // walking, then passes the returned directory fd to mkdirat() while
    // creating mount points. Reuse the real openat resolver so dirfd,
    // chroot, FD_CLOEXEC and fd-path identity have their normal semantics.
    // A detached mount-object fd and AT_EMPTY_PATH retain the specialized
    // handling below.
    if !clone && !raw_path.is_empty() {
        const O_PATH: u64 = 0o10000000;
        const O_NOFOLLOW: u64 = 0o400000;
        const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
        let flags = O_PATH
            | (a.arg2 & OPEN_TREE_CLOEXEC)
            | if a.arg2 & AT_SYMLINK_NOFOLLOW != 0 {
                O_NOFOLLOW
            } else {
                0
            };
        crate::handlers::handler_sys_openat::sys_openat_with_flags(ctx, flags);
        return;
    }
    // open_tree is an *at syscall: an empty path names dfd itself when the
    // caller supplies the fd-addressed form, and a relative path is resolved
    // below dfd. systemd uses this to clone the private root it has just
    // bind-mounted without reopening it by pathname.
    let path = if raw_path.is_empty() {
        let base = match u32::try_from(a.arg0)
            .ok()
            .and_then(|fd| fd_path_for_task(current_task_id(), fd))
            .filter(|path| path.starts_with('/'))
        {
            Some(path) => path,
            None => {
                ctx.set_return(err(EBADF));
                return;
            }
        };
        // fd_path_of() deliberately strips the task's chroot prefix. Resolve
        // it back to the backing mount-table path before cloning the tree.
        apply_chroot(&base)
    } else {
        // `user_path_at(dfd, filename, lookup_flags)`.
        let walked = walk_path_at(task, a.arg0 as i64, &raw_path).and_then(|path| {
            if a.arg2 & AT_SYMLINK_NOFOLLOW == 0 {
                path.follow()
            } else {
                Ok(path)
            }
        });
        match walked {
            Ok(walked) => mount_table_path(walked),
            Err(errno) => {
                ctx.set_return(err(-errno));
                return;
            }
        }
    };
    let mount = match current_clone_mount_tree(&path, recursive || !clone, purpose) {
        Ok(tree) => MountObject::from_tree(tree),
        // `__do_loopback`: the source is unbindable, or something is locked in
        // place on it (`has_locked_children`).
        Err(FsError::InvalidData) if clone => {
            ctx.set_return(err(EINVAL));
            return;
        }
        // `copy_tree`: a mount below it is both unbindable and locked.
        Err(FsError::OperationNotPermitted) if clone => {
            ctx.set_return(err(EPERM));
            return;
        }
        // `clone_mnt`: the copy keeps the source mount's `mnt_devname` and
        // flags.
        // LINUX-GAP: when the directory is gone the copy is private, and is
        // read-only for good if the superblock is now.
        Err(_) if clone && raw_path.is_empty() => {
            // It is the whole mount, so whatever is locked in place on it counts.
            if current_mount_id_at(&path).is_none_or(|id| current_has_locked_children(id, "/")) {
                ctx.set_return(err(EINVAL));
                return;
            }
            let flags = crate::handlers::current_mount_flags_at(&path);
            current_fs_arc_at(&path).map(|fs| MountObject {
                active: narf_filesystem::active_of(&*fs),
                fs,
                descendants: alloc::vec::Vec::new(),
                flags: flags & !(mnt_flags::LOCKED | mnt_flags::LEFT_BEHIND | mnt_flags::PIVOTED),
                devname: current_mount_devname_at(&path),
                propagation: MountPropagation::default(),
            })
        }
        Err(_) => None,
    };
    let Some(mount) = mount else {
        ctx.set_return(err(ENOENT));
        return;
    };
    let root = MountRoot::of(&mount.fs);
    let mid = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    with_mounts(|m| m.insert(mid, mount));
    let file = TcbArc::new(MountObjectFile::new(mid, root));
    // An `O_PATH` fd holds the mount it is on (`f_path.mnt`).
    if let Some(id) = current_mount_id_at(&path).filter(|_| !clone) {
        ATTACHED.lock().insert(mid, id);
    }
    match install_fd(file, a.arg2 & OPEN_TREE_CLOEXEC != 0) {
        Some(n) => ctx.set_return(ok(n as u64)),
        None => {
            with_mounts(|mounts| mounts.remove(&mid));
            ctx.set_return(err(EMFILE));
        }
    }
}

/// `open_tree_attr(dfd, path, flags, attr, size)` → an O_PATH or detached
/// mount fd with atomically requested mount attributes.
///
/// After `vfs_open_tree`, `wants_mount_setattr` validates the attributes and
/// `do_mount_setattr` applies them to the new file's path — a clone's
/// detached mount, or for the O_PATH form the mount the path must be the
/// root of (-EINVAL otherwise, probed on 6.18). The attributes used to be
/// validated and then dropped.
pub fn sys_open_tree_attr(ctx: &mut dyn TrapContext) {
    let a = *ctx.args();
    if a.arg3 == 0 && a.arg4 != 0 {
        ctx.set_return(err(EINVAL));
        return;
    }

    // Linux prepares the open-tree file first and publishes its descriptor
    // only after mount-attribute validation succeeds. NARF's fd table API
    // installs immediately, so capture the result and discard that private,
    // not-yet-observable descriptor on any later validation error.
    let mut capture = ReturnCapture {
        inner: ctx,
        ret: None,
    };
    sys_open_tree(&mut capture);
    let opened = capture.ret.unwrap_or_else(SyscallReturn::invalid_op);
    if opened.status != SyscallReturn::OK || (opened.value as i64) < 0 {
        capture.inner.set_return(opened);
        return;
    }

    let task = current_task_id();
    let fd_no = opened.value as u32;
    let mount_file = mount_of(task, fd_no);
    if a.arg3 != 0 {
        let applied = validate_mount_attr(a.arg3, a.arg4 as usize, a.arg2 & OPEN_TREE_CLONE != 0)
            .and_then(|attr| {
                if attr.is_nop() {
                    return Ok(());
                }
                if let Some((mid, file)) = mount_file.as_ref() {
                    // Detached: land the attributes when move_mount attaches it.
                    let recursive = a.arg2 & AT_RECURSIVE != 0;
                    let cloned = a.arg2 & OPEN_TREE_CLONE != 0;
                    return set_detached_attr(*mid, Some(&**file), &attr, recursive, cloned);
                }
                let path = resolve_at_mount_path(task, u64::from(fd_no), "")?;
                require_mountpoint(&path)?;
                apply_mount_attr(&path, &attr, false)
            });
        if let Err(errno) = applied {
            discard_open_tree_fd(task, fd_no);
            capture.inner.set_return(err(errno));
            return;
        }
    }
    capture.inner.set_return(opened);
}

/// `fspick(dfd, path, flags)` → fs-context fd for an existing mount (for
/// reconfiguration). The context starts already "created" with that fs.
///
/// `fs/fsopen.c::SYSCALL_DEFINE3(fspick)`:
///
/// ```text
/// if (!may_mount())                               return -EPERM;
/// if (flags & ~(FSPICK_CLOEXEC | FSPICK_SYMLINK_NOFOLLOW |
///               FSPICK_NO_AUTOMOUNT | FSPICK_EMPTY_PATH)) return -EINVAL;
/// ret = user_path_at(dfd, path, lookup_flags, &target);   /* -EFAULT/-ENOENT */
/// if (target.mnt->mnt_root != target.dentry)      return -EINVAL;
/// ```
///
/// This checked neither privilege nor flags, reported a faulting or relative
/// path as -EINVAL, and handed back the COVERING filesystem for any path
/// below a mount instead of refusing a non-mountpoint (probed on 6.18).
pub fn sys_fspick(ctx: &mut dyn TrapContext) {
    let a = *ctx.args();
    let task = current_task_id();
    if !mount_admin(task) {
        ctx.set_return(err(EPERM));
        return;
    }
    let flags = a.arg2 as u32 as u64;
    if flags & !(FSPICK_CLOEXEC | FSPICK_SYMLINK_NOFOLLOW | FSPICK_NO_AUTOMOUNT | FSPICK_EMPTY_PATH)
        != 0
    {
        ctx.set_return(err(EINVAL));
        return;
    }
    let raw = match copy_user_cstr_checked(a.arg1, 4096) {
        Ok(s) => s,
        Err(errno) => {
            ctx.set_return(err(errno));
            return;
        }
    };
    if raw.is_empty() && flags & FSPICK_EMPTY_PATH == 0 {
        ctx.set_return(err(ENOENT));
        return;
    }
    let path = match resolve_at_mount_path(task, a.arg0, &raw)
        .and_then(|path| require_mountpoint(&path).map(|()| path))
    {
        Ok(path) => path,
        Err(errno) => {
            ctx.set_return(err(errno));
            return;
        }
    };
    let fs = match current_fs_arc_at(&path) {
        Some(fs) => fs,
        None => {
            ctx.set_return(err(ENOENT));
            return;
        }
    };
    let made_in = ContextNamespaces::of_caller();
    // `fs_context_for_reconfigure` begins like `fs_context_for_mount`.
    let fs_type = narf_filesystem::lookup_fstype(fs.fs_type());
    if fs_type.is_some_and(|fs_type| !made_in.may_have(&fs_type)) {
        ctx.set_return(err(EPERM));
        return;
    }
    let Some(memory) = KernelCharge::current(size_of::<FsContext>() as u64) else {
        ctx.set_return(err(ENOMEM));
        return;
    };
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let fsname = String::from(fs.name());
    with_contexts(|m| {
        m.insert(
            id,
            FsContext {
                fsname,
                active: narf_filesystem::active_of(&*fs),
                created: Some(fs),
                options: BTreeMap::new(),
                sb_flags: 0,
                sb_mask: 0,
                uid: 0,
                gid: 0,
                phase: CtxPhase::ReconfParams,
                made_in,
                _memory: memory,
            },
        )
    });
    match install_fd(
        TcbArc::new(FsContextFile { id }),
        flags & FSPICK_CLOEXEC != 0,
    ) {
        Some(n) => ctx.set_return(ok(n as u64)),
        None => {
            // `fs/namespace.c` and `fs/fsopen.c` publish these descriptors with
            // `FD_PREPARE`, i.e. `get_unused_fd_flags`: a table at
            // RLIMIT_NOFILE is -EMFILE. -EBADF here would blame the caller's
            // fd arguments, which had already resolved successfully.
            ctx.set_return(err(EMFILE));
        }
    }
}

/// `mount_setattr(dfd, path, flags, attr, size)`.
/// `SYSCALL_DEFINE5(mount_setattr, int dfd, const char __user *path,
/// unsigned int flags, struct mount_attr __user *uattr, size_t usize)`.
///
/// This used to validate and then return 0 without touching anything, which
/// is the worst of the three possible answers: a caller that asked for
/// `MOUNT_ATTR_RDONLY` was told it succeeded and got a writable mount. The
/// attributes are applied to the mount now ([`apply_mount_attr`]).
///
/// The target is found as `user_path_at(dfd, path, ...)` then
/// `do_mount_setattr`'s `if (!path_mounted(path)) return -EINVAL;`: a
/// missing path (including an empty one without AT_EMPTY_PATH) is -ENOENT,
/// an existing non-mountpoint -EINVAL, and a relative path resolves against
/// `dfd` (probed on 6.18). It used to resolve every path against the cwd,
/// treat "" as the cwd, and report a non-mountpoint as -ENOENT.
pub fn sys_mount_setattr(ctx: &mut dyn TrapContext) {
    let a = *ctx.args();
    const ALLOWED_FLAGS: u64 = AT_EMPTY_PATH | AT_RECURSIVE | AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT;
    if a.arg2 & !ALLOWED_FLAGS != 0 {
        ctx.set_return(err(EINVAL));
        return;
    }
    let attr = match validate_mount_attr(a.arg3, a.arg4 as usize, false) {
        Ok(attr) => attr,
        Err(errno) => {
            ctx.set_return(err(errno));
            return;
        }
    };
    // `if (attr.attr_set == 0 && attr.attr_clr == 0 && attr.propagation == 0)
    // return 0; /* Tell caller to not bother. */` — a no-op request does not
    // resolve the path, so it cannot fail on it either.
    if attr.is_nop() {
        ctx.set_return(ok(0));
        return;
    }
    let task = current_task_id();
    // `AT_EMPTY_PATH`: the target is the mount referred to by the fd (arg0),
    // not a path. systemd's new-mount-API sandbox sets a DETACHED fsmount /
    // open_tree mount read-only/nosuid/etc. this way BEFORE `move_mount`
    // attaches it. Resolving the empty name as a path would apply the attrs to
    // the wrong mount (or fail), which aborted namespacing with EXIT_NAMESPACE
    // for every ProtectProc / PrivateDevices service — the logind/userdbd
    // failure. NARF applies mount flags at the mount POINT, so record the attrs
    // against the detached mount now and apply them in `sys_move_mount`. Any
    // other fd names the path it was opened on, below.
    if a.arg2 & AT_EMPTY_PATH != 0 {
        if let Some((mid, file)) = mount_of(task, a.arg0 as u32) {
            let recursive = a.arg2 & AT_RECURSIVE != 0;
            ctx.set_return(
                match set_detached_attr(mid, Some(&*file), &attr, recursive, false) {
                    Ok(()) => ok(0),
                    Err(errno) => err(errno),
                },
            );
            return;
        }
    }
    let raw = match copy_user_cstr_checked(a.arg1, 4096) {
        Ok(p) => p,
        Err(errno) => {
            // `copy_user_cstr_checked` reports a POSITIVE errno and `err`
            // negates it, so pass it through rather than negating twice.
            ctx.set_return(err(errno));
            return;
        }
    };
    if raw.is_empty() && a.arg2 & AT_EMPTY_PATH == 0 {
        ctx.set_return(err(ENOENT));
        return;
    }
    let path = match resolve_at_mount_path(task, a.arg0, &raw)
        .and_then(|path| require_mountpoint(&path).map(|()| path))
    {
        Ok(path) => path,
        Err(errno) => {
            ctx.set_return(err(errno));
            return;
        }
    };
    // `can_idmap_mount`: "Mount has already been visible in the filesystem
    // hierarchy." Tested last, and before anything changes.
    if !matches!(attr.idmap, IdmapChange::Keep) {
        let refused = current_fs_arc_at(&path)
            .ok_or(ENOENT)
            .and_then(|fs| can_idmap_mount(&attr.idmap, &fs, false))
            .err();
        ctx.set_return(err(refused.unwrap_or(EINVAL)));
        return;
    }
    // `mount_setattr_prepare` / `mount_setattr_commit` walk
    // `for (m = mnt; m; m = next_mnt(m, mnt))` under AT_RECURSIVE: the
    // attributes land on the mount AND every mount below it, or on none where
    // one of them may not change. bubblewrap 0.13 makes a whole `--bind` tree
    // nosuid with one `mount_setattr(fd, "", AT_EMPTY_PATH | AT_RECURSIVE,
    // NOSUID)`; applying it to the top mount alone left every submount set-id.
    let recursive = a.arg2 & AT_RECURSIVE != 0;
    if let Err(errno) = apply_mount_attr(&path, &attr, recursive) {
        ctx.set_return(err(errno));
        return;
    }
    // The propagation half is `do_change_type`'s, the same one mount(2)
    // reaches with MS_SHARED & co; `validate_mount_attr` has already held it
    // to at most one of the four types.
    if let Some(prop) = attr_propagation(&attr) {
        let _ = current_change_propagation(&path, prop, recursive);
    }
    ctx.set_return(ok(0));
}

/// `build_mount_kattr` + `mount_setattr_commit`: translate `MOUNT_ATTR_*` to
/// `mnt_flags` and write them onto the mount at exactly `path` and, when
/// `recursive`, onto each below it. `EPERM` for a flag that is locked.
///
/// `MOUNT_ATTR_NOSYMFOLLOW` reaches the same resolver check `openat2`'s
/// `RESOLVE_NO_SYMLINKS` does, which is how Linux implements it too
/// (`fs/namei.c:2036` tests them together).
///
/// The atime policy is an ENUM in the uapi (`MOUNT_ATTR_RELATIME` is 0), so
/// `build_mount_kattr` handles it apart from the bits: when `attr_clr`
/// carries the whole `MOUNT_ATTR__ATIME` (validated above), both
/// `MNT_RELATIME` and `MNT_NOATIME` are cleared and exactly the one
/// `attr_set` names is set — nothing for `STRICTATIME`. `NODIRATIME` is an
/// ordinary bit. They are reported (mountinfo, statmount), and each read goes by
/// them (`narf_filesystem::atime`).
fn apply_mount_attr(path: &str, attr: &MountAttr, recursive: bool) -> Result<(), i64> {
    current_change_mount_flags(path, recursive, &|flags| {
        mount_attr_to_mnt_flags(flags, attr)
    })
    .map_err(mount_error_errno)
}

/// The pure half of [`apply_mount_attr`]: `(mnt_flags & ~attr_clr) |
/// attr_set` in `MNT_*` space. `attr_clr` goes first, so a bit named in
/// both ends up SET — the order `mount_setattr_commit` uses.
fn mount_attr_to_mnt_flags(current: u64, attr: &MountAttr) -> u64 {
    const MOUNT_ATTR_NODIRATIME: u64 = 0x0000_0080;
    const PAIRS: [(u64, u64); 6] = [
        (MOUNT_ATTR_RDONLY, mnt_flags::READONLY),
        (MOUNT_ATTR_NOSUID, mnt_flags::NOSUID),
        (MOUNT_ATTR_NODEV, mnt_flags::NODEV),
        (MOUNT_ATTR_NOEXEC, mnt_flags::NOEXEC),
        (MOUNT_ATTR_NODIRATIME, mnt_flags::NODIRATIME),
        (MOUNT_ATTR_NOSYMFOLLOW, mnt_flags::NOSYMFOLLOW),
    ];
    let (mut set, mut clr) = (0u64, 0u64);
    for (uapi, mnt) in PAIRS {
        if attr.attr_clr & uapi != 0 {
            clr |= mnt;
        }
        if attr.attr_set & uapi != 0 {
            set |= mnt;
        }
    }
    if attr.attr_clr & MOUNT_ATTR__ATIME != 0 {
        clr |= mnt_flags::RELATIME | mnt_flags::NOATIME;
        match attr.attr_set & MOUNT_ATTR__ATIME {
            0 => set |= mnt_flags::RELATIME,
            MOUNT_ATTR_NOATIME => set |= mnt_flags::NOATIME,
            _ => {} // MOUNT_ATTR_STRICTATIME
        }
    }
    (current & !clr) | set
}

#[cfg(feature = "kernel-test")]
#[path = "mount_api_tests.rs"]
mod tests;

#[cfg(feature = "kernel-test")]
#[path = "mount_api_subtree_tests.rs"]
mod subtree_tests;
