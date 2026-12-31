// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! File-bind/clone identity reference: Linux b90c984d615e8ce2af96f5b1411a962d83fed2ad,
//! fs/namespace.c::clone_mnt/__do_loopback: retain the selected root inode.
//! NARF expresses that policy through FsInstance/FileMount and its own
//! capability-gated mount registry; no Linux C is copied by this repair.
//! Coherent lookup identity additionally follows include/linux/path.h::path
//! and fs/namei.c::path_get at that HEAD: retain the selected mount and dentry
//! together before a callback can change the mount topology.
//!
//! narf-filesystem — VFS core, path resolution, mount tree, initramfs.
//!
//! Spec: `filesystem/specification/spec.md`. Stage-3 scope per
//! `STAGE3.md` §"What deliberately does not land in Stage 3" / per-spec
//! §7: VFS trait surface, scoped path resolution, open/read/write/stat,
//! a read-only in-memory initramfs (CPIO newc), and a virtiofs mount
//! skeleton whose ops are `unimplemented!()` until Stage 4 wires the
//! DAX shared-region protocol.
//!
//! What lands in Stage 3:
//! - `NodeRef` / `DirNodeRef`: cap-type markers (→ `CapKind::FileNode` /
//!   `CapKind::DirNode`) so file/directory handles ride the same
//!   `Cap<T, R>` machinery the rest of the kernel uses.
//! - `FsInstance` trait: every concrete filesystem exposes `root()` +
//!   `name()`. Mounted instances are owned by `VfsRegistry`.
//! - `FileOps` / `DirOps`: async I/O contract. Returns
//!   `Pin<Box<dyn Future<Output = …> + '_>>` because trait-method
//!   `impl Future` is not object-safe — same trick `drivers/`'s
//!   `DriverFuture<'a>` uses.
//! - `Stat`: size / blocks / mode / mtime in monotonic cycles
//!   (`narf_time::Instant::as_cycles`).
//! - `FsError`: `NotFound`, `PermissionDenied`, `OperationNotPermitted`,
//!   `Io(BlockError)`, `InvalidPath`, `Busy`, `ReadOnly`, `Unsupported`. `From<CapError>`
//!   collapses revocation onto `PermissionDenied` so the cap-gated
//!   mount path surfaces a meaningful FS error.
//! - `resolve(root, path)`: walks an ASCII path segment-by-segment.
//!   Stage 3 rejects `..` (no parent traversal) and rejects leading
//!   `/` because the supplied `root` *is* the mount root — the
//!   no-ambient-root invariant from §4 of the spec.
//! - `VfsRegistry`: global, cap-gated `mount` / `unmount`. The
//!   authority is a `Cap<MountPoint, Grant>`; per-mount handle is a
//!   `Cap<MountPoint, Write>` — same authority/handle split the
//!   `drivers/` and `net/` registries use. Revoking the authority
//!   short-circuits `mount` with `FsError::PermissionDenied`.
//! - Linux-shaped two-mode pathname walking: mount routing and warmed dentry
//!   lookup use QSBR-published immutable snapshots; cache miss, symlink,
//!   mutation, or a blocking filesystem falls back to reference walk.
//! - `Initramfs`: read-only in-memory FS built from a `&'static [u8]`
//!   CPIO newc archive. Files share storage with the archive — zero
//!   copy on `read`. The format choice is deliberate: CPIO newc has
//!   fixed-width hex headers that parse without an arithmetic crate
//!   (TAR's octal fields are easy too, but CPIO's `070701` magic +
//!   13 hex fields = trivially-skimmable).
//! - `VirtiofsMount`: skeleton `FsInstance` whose root's ops all
//!   `unimplemented!()`. Stage 4 wires the DAX shared-region transport
//!   from `drivers/virtio/` + `io/`.
//!
//! Non-goals for Stage 3 (Stage 4 / later):
//! - Symlinks + symlink-bound resolution (spec §3.2).
//! - Parent traversal (`..`) and Unicode normalisation (spec §4).
//! - Page cache (spec §3.7) — unified cache lands with virtiofs.
//! - virtiofs DAX protocol — only the skeleton ships now.
//! - Permission checking beyond the cap-gate stub at `mount` time.
//! - mmap, quotas, xattrs, rename, link, mkdir, unlink — Stage 4+.
//! - `block/`-backed loaders. The initramfs sits above `block/`'s API
//!   surface but does not consume it; the byte slice comes from the
//!   bootloader's initramfs region (Stage 4 hands that in).

#![no_std]
#![feature(arbitrary_self_types)]
#![feature(allocator_api)]
#![feature(generic_const_exprs)]
#![allow(incomplete_features)] // narf_lib::bitmap::Bitmap's fixed-capacity storage
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

extern crate alloc;
use crate::tcb_map::{ArenaString, TcbMap};
use narf_lib::tcb_arena::TcbArc;
use narf_lib::tcb_arena::TcbVec;
use narf_lib::tcb_arena::TcbWeak;

pub mod bluetooth;
pub mod bpffs;
pub mod caller;
mod creator;
pub mod killable;
pub mod stream_socket;
pub mod sync_wait;
pub(crate) mod tcb_map;
pub use super_active::{active_of, flush_deactivations, sync_filesystem, InodeHold, SuperActive};
pub use sync_wait::{wait_sync, wait_sync_boxed, wait_sync_can_complete};
pub mod atime;
pub mod block_node;
#[cfg(feature = "cgroup")]
pub mod cgroupfs;
pub mod console_tty;
pub mod csprng;
pub mod debugfs;
pub mod devfs;
pub mod devfs_block;
pub mod devfs_hwrng;
pub mod devfs_input;
pub mod devfs_kvm;
pub mod devfs_loop;
pub mod devfs_misc;
pub mod devfs_ptp;
pub mod devfs_pty;
pub mod devfs_rtc;
pub mod devfs_uhid;
pub(crate) mod devfs_vt;
mod devfs_vt_font;
mod devfs_vt_font_tests;
pub mod devfs_zram;
pub mod device_mapper;
pub mod dma_buf;
pub mod dynamic_debug;
pub mod efivarfs;
pub mod fifo;
pub mod fileattr;
pub mod fs_registry;
pub mod fscrypt;
pub mod fsopts;
pub mod fuse;
pub mod fuse_conn;
pub mod hidraw;
pub mod idmap;
pub mod inode_id;
pub mod io_cost_model;
pub mod ioctl_domain;
pub mod memfs;
pub mod mmap_relocation;
pub mod mqueuefs;
pub mod net_owner;
mod node_stat;
pub mod ntty;
pub mod overlay_access;
pub mod overlay_redirect;
pub mod overlayfs;
pub mod page_cache;
mod pathwalk;
/// Shared page-buffer storage for Linux anonymous pipes and named FIFOs.
pub mod pipe_buffer;
/// Sleepable pipe ownership and lockless readiness snapshots.
pub mod pipe_queue;
pub mod posix_acl;
mod proactive_reclaim;
pub mod procfs;
pub mod propagation;
mod pstore;
mod published;
pub mod root_bootlog;
pub mod root_mount;
pub mod root_selector;
pub mod rtc_class;
pub mod rw_refusal;
pub mod scsi_generic;
pub mod scsi_ioctl;
pub mod securityfs;
pub mod show_mem;
pub mod simple_xattr;
pub mod super_active;
pub mod super_magic;
pub mod super_owner;
pub mod swapfile;
pub mod sync_all;
pub mod sysfs;
mod tmpfs_mpol;
pub mod tracefs;
pub mod uaccess;
pub mod uevent;
pub mod vt;
pub mod watch;
pub mod write_count;
pub mod writeback;

mod atime_tests;
mod cgroupfs_tests;
mod debugfs_tests;
mod devfs_block_tests;
mod devfs_kvm_tests;
mod devfs_pty_tests;
mod devfs_uhid_tests;
mod devfs_vhost_tests;
mod e2e_tests;
mod fs_mount_e2e_tests;
mod fuse_times_tests;
mod hidraw_tests;
mod idmap_tests;
mod memfs_tests;
mod mqueuefs_tests;
mod new_inode_tests;
mod overlay_access_tests;
mod overlayfs_tests;
mod page_cache_tests;
mod posix_acl_tests;
mod procsys_e2e_tests;
mod propagation_tests;
mod random_e2e_tests;
mod scsi_generic_tests;
mod securityfs_tests;
mod super_owner_tests;
mod sysfs_dmi_tests;
mod sysfs_e2e_tests;
mod sysfs_tests;
mod tests;
mod uevent_e2e_tests;
pub mod vt_blank;
mod vt_select;
mod vt_select_tests;
mod writeback_tests;
#[cfg(feature = "cgroup")]
pub use cgroupfs::CgroupFs;
pub use devfs::{
    install_console_signal_hook, install_rfcomm_hooks, install_tty_usb_hooks, install_video_hooks,
    mount_default as mount_devfs_default, register_dri_dir, register_snd_dir, register_tpm,
    unregister_tpm, DevFs,
};
pub use devfs_input::{DevInputDir, DeviceKind, InputEventFile, UinputControlFile};
pub use efivarfs::EfivarFs;
pub use fileattr::{FileAttr, FS_COMMON_FL};
pub use fs_registry::{
    lookup_fstype, register_block_fstype, register_block_fstype_alias_ctx,
    register_block_fstype_ctx, register_fs_type, register_fstype, registered_fstypes,
    try_register_fs_type, unregister_fs_type_if, FileSystemType, FsBuilder, FsInit, MadeIn,
    MountOwner, MountRequest,
};
pub use fuse::{
    FuseInHeader, FuseInitFlag, FuseInitIn, FuseInitOut, FuseOpcode, FuseOutHeader,
    FUSE_KERNEL_MINOR_VERSION, FUSE_KERNEL_VERSION,
};
pub use memfs::tmpfs_parse_param;
pub use memfs::{
    new_anon_file as new_anon_memfile, new_file_with_perms_owner as new_memfile_with_perms_owner,
    MemFs, RamFs, RamFsOptions, TmpFs, TmpFsOptions,
};
pub use mqueuefs::{MqueueAttr, MqueueError, MqueueFs, MqueueNotification, MqueueOpenOptions};
pub use overlayfs::{OverlayFs, OPAQUE_MARKER, WHITEOUT_PREFIX};
pub use page_cache::{
    BlockMapping, CacheFolio, FileFolio, FileMapping, Filled, FolioRef, FolioSlice, PageCache,
    PageKey, WritebackFolio, WritebackIter, PAGE_SIZE,
};
pub use pathwalk::{
    begin_mountpoint_attach, begin_path_mutation, begin_path_rename, evict_inode_dentries,
    rename_dentry_same_dir, Dentry, PathMutationGuard,
};
pub use posix_acl::{
    posix_acl_create, posix_acl_permission, posix_acl_update_mode, AclCreate, AclDecision,
    AclEntry, AclType, PosixAcl, ACL_EXECUTE, ACL_GROUP, ACL_GROUP_OBJ, ACL_MASK, ACL_OTHER,
    ACL_READ, ACL_USER, ACL_USER_OBJ, ACL_WRITE, XATTR_NAME_POSIX_ACL_ACCESS,
    XATTR_NAME_POSIX_ACL_DEFAULT,
};
pub use sysfs::{
    class_device_register, class_device_unregister, class_register, get_or_create_child, get_root,
    install_net_snapshot_hook, install_sriov_hook, kobject_add_attr, kobject_add_bin_attr,
    kobject_add_uevent_attr, kobject_add_writable_attr, kobject_emit_uevent, publish_perf_pmu,
    sync_net_iface, sysfs_root, unpublish_net_iface, AttrShow, AttrStore, BinAttrRead, Kobject,
    NetDuplex, NetIfaceInfo, NetIfaceStats, NetPciParent, SysFs, SysKobjDir,
};
#[cfg(target_arch = "x86_64")]
pub use sysfs::{install_perf_rdpmc_hooks, PerfRdpmcHooks};
pub use uevent::{
    current_seqnum as uevent_current_seqnum, emit as emit_uevent,
    emit_with_extras as emit_uevent_extras, UeventAction, UeventEnv, UeventReader,
};

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::future::Future;
use core::pin::Pin;
use narf_lib::mutex::{SharedMutex, SharedMutexGuard};
use narf_lib::sync::IrqSafeSpinLock;

use narf_block::BlockError;
use narf_capabilities::{Cap, CapError, CapKind, CapType, Grant, Write};
use narf_rcu::{Atomic as RcuAtomic, Owned as RcuOwned};

// ── Cap-type markers ────────────────────────────────────────────────

/// Cap marker for a file node. Held as `Cap<NodeRef, R>` where `R`
/// is the rights tier (Stage 3 uses the base `Read` / `Write` /
/// `Grant` set). Maps to `CapKind::FileNode`.
#[derive(Debug)]
pub struct NodeRef;
impl CapType for NodeRef {
    const KIND: CapKind = CapKind::FileNode;
}

/// Cap marker for a directory node. Maps to `CapKind::DirNode`.
#[derive(Debug)]
pub struct DirNodeRef;
impl CapType for DirNodeRef {
    const KIND: CapKind = CapKind::DirNode;
}

/// Cap marker for a mount point. Maps to `CapKind::MountPoint`. The
/// `Grant`-rights flavour is the registry authority; `Write`-rights
/// flavours are returned per successful mount and authorise unmount.
#[derive(Debug)]
pub struct MountPoint;
impl CapType for MountPoint {
    const KIND: CapKind = CapKind::MountPoint;
}

/// Cap marker for a filesystem instance. Maps to `CapKind::FsInstance`.
/// Stage 3 doesn't mint `Cap<FsInstanceMarker, _>` outside the registry
/// itself, but the marker exists so Stage 4 can attach an
/// `FsInstance`-rooted `Cap<…, Attach>` per spec §3.5.
#[derive(Debug)]
pub struct FsInstanceMarker;
impl CapType for FsInstanceMarker {
    const KIND: CapKind = CapKind::FsInstance;
}

// ── Stat / FileType ─────────────────────────────────────────────────

/// File-type discriminant. Character and block devices are distinct because
/// Linux exposes them as `S_IFCHR`/`DT_CHR` and `S_IFBLK`/`DT_BLK`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FileType {
    File,
    Dir,
    Symlink,
    /// Character device (`S_IFCHR`).
    Special,
    /// Block device (`S_IFBLK`).
    Block,
    /// AF_UNIX / AF_INET socket fd. Reported as `S_IFSOCK` so that
    /// `S_ISSOCK(st_mode)` consumers — notably systemd/sd-bus's
    /// `sd_is_socket()`, which gates SCM_RIGHTS fd-passing negotiation
    /// (`NEGOTIATE_UNIX_FD`) on it — recognise a socket fd. Without this a
    /// socket `fstat`s as a char device and elogind refuses to pass the
    /// session-controller fd in its CreateSession reply ("Not supported").
    Socket,
    /// Named pipe (S_IFIFO). Created by `mkfifo`/`mknod(S_IFIFO)`; the node
    /// is a filesystem inode that, when opened, connects every opener to ONE
    /// shared pipe buffer keyed by the node's identity (see the `fifo`
    /// module). Reported as `S_IFIFO` so `S_ISFIFO(st_mode)` consumers
    /// recognise it — systemd's `systemd-initctl.socket` opens `/run/initctl`
    /// as a FIFO and stat()s it to confirm.
    Fifo,
}

/// Stat result. `mode` is a stub: Stage 3 reports `(FileType, perms)`
/// where `perms` is a low-9-bit POSIX-style triplet only for parity
/// with what userspace will eventually expect — the kernel does no
/// permission check off it. `mtime_cycles` is monotonic-clock cycles
/// from `narf_time::Instant::as_cycles`; wall-clock time is Stage 4.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Stat {
    pub size: u64,
    pub blocks: u64,
    pub mode: Mode,
    pub mtime_cycles: u64,
}

/// `FS_IMMUTABLE_FL` (`include/uapi/linux/fs.h`) — "Immutable file".
///
/// The VFS refuses every write to such an inode, including by root:
/// `inode_permission` has "Nobody gets write access to an immutable file",
/// and the checks are spread across `may_delete`, `may_setattr`,
/// `may_write_xattr` and `vfs_link` besides. `chattr +i /etc/resolv.conf`
/// is the canonical use.
pub const FS_IMMUTABLE_FL: u32 = 0x0000_0010;

/// `FS_APPEND_FL` — "writes to file may only append".
///
/// Weaker than immutable: the data can grow but never be rewritten,
/// truncated, unlinked or re-permissioned. `may_open` enforces the open
/// half (`O_APPEND` required, `O_TRUNC` refused).
pub const FS_APPEND_FL: u32 = 0x0000_0020;

/// The flags a caller may not change without `CAP_LINUX_IMMUTABLE`
/// (`fs/file_attr.c::fileattr_set_prepare`).
pub const FS_PRIVILEGED_FL: u32 = FS_IMMUTABLE_FL | FS_APPEND_FL;

/// `FS_COMPR_FL`: compress the file.
pub const FS_COMPR_FL: u32 = 0x0000_0004;
/// `FS_SYNC_FL`: every write to the inode is synchronous (`S_SYNC`).
pub const FS_SYNC_FL: u32 = 0x0000_0008;
/// `FS_NODUMP_FL`: `dump(8)` leaves the file out.
pub const FS_NODUMP_FL: u32 = 0x0000_0040;
/// `FS_NOATIME_FL`: a read leaves the atime alone.
pub const FS_NOATIME_FL: u32 = 0x0000_0080;
/// `FS_ENCRYPT_FL`: the inode is encrypted.
pub const FS_ENCRYPT_FL: u32 = fscrypt::FS_ENCRYPT_FL;
/// `FS_DIRSYNC_FL`: a change of the directory's names is synchronous
/// (`S_DIRSYNC`).
pub const FS_DIRSYNC_FL: u32 = 0x0001_0000;
/// `FS_DAX_FL`: access the file's storage directly.
pub const FS_DAX_FL: u32 = 0x0200_0000;
/// `FS_PROJINHERIT_FL`: what is made in the directory gets its project.
pub const FS_PROJINHERIT_FL: u32 = 0x2000_0000;

/// A wall-clock time in nanoseconds since the epoch, negative before it.
/// Linux keeps an inode's times in a `timespec64`: ext4 reaches 1901 to 2446
/// and btrfs takes any 64-bit second, which 64 bits of nanoseconds cannot
/// hold.
pub type WallNs = i128;

const NS_PER_SEC: WallNs = 1_000_000_000;

/// The [`WallNs`] of a `timespec64`. `nanos` counts forward from `secs`,
/// before the epoch too.
#[must_use]
pub fn wall_ns(secs: i64, nanos: u32) -> WallNs {
    WallNs::from(secs) * NS_PER_SEC + WallNs::from(nanos)
}

/// `(tv_sec, tv_nsec)` of a [`WallNs`], with `tv_nsec` in 0..1e9.
#[must_use]
pub fn wall_ns_split(ns: WallNs) -> (i64, u32) {
    let secs = ns.div_euclid(NS_PER_SEC);
    let secs = secs.clamp(i64::MIN.into(), i64::MAX.into()) as i64;
    (secs, ns.rem_euclid(NS_PER_SEC) as u32)
}

/// A [`WallNs`] for [`Stat::mtime_cycles`], which starts at the epoch and is
/// not exact; [`InodeAttrs::mtime_ns`] carries the time itself.
#[must_use]
pub fn wall_ns_to_cycles(ns: WallNs) -> u64 {
    narf_time::ns_to_cycles(ns.clamp(0, u64::MAX.into()) as u64)
}

/// Inode attributes Linux reports in `struct stat` that [`Stat`] does not
/// carry.
///
/// They live in a separate struct rather than in `Stat` because `Stat` is
/// constructed as a literal in hundreds of places across every filesystem
/// and synthetic node in the tree; a filesystem that does not model these
/// keeps the `Default`, and the stat path falls back to exactly the values
/// it used before this existed.
///
/// Every field uses 0 for "this filesystem does not track it", which is
/// never a legal value for any of them: an inode that exists has at least
/// one link, a mounted filesystem has a nonzero anonymous device, and a
/// timestamp of 0 is the epoch (`shmem_get_inode` stamps
/// `inode_set_ctime_current`, so a real tmpfs inode is never at 0).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct InodeAttrs {
    /// `st_nlink`. An `O_TMPFILE` inode legitimately reports 0 — Linux
    /// creates it with `inode->i_nlink == 0` and `linkat` is what raises
    /// it — so this is reported whenever the filesystem tracks links at
    /// all, which [`InodeAttrs::tracked`] records. A filesystem that is not
    /// `tracked`, as it shows the count by `statx_async` alone, still says here
    /// how many names a file has, or 0 (overlayfs asks).
    pub nlink: u32,
    /// `st_dev` — the filesystem's anonymous device number
    /// (`get_anon_bdev`). Distinguishing mounts is what makes `rename`
    /// across them EXDEV, `find -xdev` prune, and `du -x` stop.
    pub dev: u64,
    /// `st_atim` in wall-clock nanoseconds since the epoch.
    pub atime_ns: WallNs,
    /// `st_ctim` in wall-clock nanoseconds since the epoch. Distinct from
    /// mtime: a `chmod` moves ctime and leaves mtime alone.
    pub ctime_ns: WallNs,
    /// `st_mtim` in wall-clock nanoseconds since the epoch, exactly as the
    /// filesystem stores it. With [`Self::has_times`], or when it is not 0, it
    /// takes precedence over
    /// [`Stat::mtime_cycles`], whose ns→cycles→ns round trip is not exact:
    /// an on-disk whole second came back a few nanoseconds short, and
    /// fontconfig's cache check compares `st_mtim` to the nanosecond.
    pub mtime_ns: WallNs,
    /// Whether the three times are the inode's own, whatever their values: 0
    /// is a time that `touch -d @0` gives, and an image can hold it in every
    /// inode. Without it `stat` reports mtime for all three.
    pub has_times: bool,
    /// Whether this filesystem fills the struct at all. Without it a real
    /// `nlink` of 0 (an unlinked `O_TMPFILE` inode) is indistinguishable
    /// from "not tracked".
    pub tracked: bool,
    /// The inode's `FS_*_FL` flags as `FS_IOC_GETFLAGS` shows them. `None`
    /// where the filesystem has no such flags (no `->fileattr_get`).
    pub flags: Option<u32>,
    /// Which of [`Self::flags`] the filesystem's `->getattr` tells `statx`.
    pub statx_flags: u32,
}

impl InodeAttrs {
    /// What [`FileOps::fileattr_get`] says of an inode with these attributes.
    pub fn fileattr(&self) -> Result<FileAttr, FsError> {
        self.flags
            .map(FileAttr::from_flags)
            .ok_or(FsError::Unsupported)
    }
}

/// The times that utimensat(2) and its kin give an inode (`struct iattr`), in
/// wall-clock nanoseconds since the epoch. `None` leaves one alone.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct NewTimes {
    pub atime_ns: Option<WallNs>,
    pub mtime_ns: Option<WallNs>,
    /// The access time is the current one, not one that the caller chose (no
    /// `ATTR_ATIME_SET`).
    pub atime_now: bool,
    /// So is the modification time (no `ATTR_MTIME_SET`).
    pub mtime_now: bool,
}

/// How up to date a stat has to be (`AT_STATX_SYNC_TYPE`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum StatSync {
    /// As stat(2) is: whatever the filesystem does.
    #[default]
    AsStat,
    /// `AT_STATX_FORCE_SYNC`: ask the server whatever is known.
    Force,
    /// `AT_STATX_DONT_SYNC`: what is known will do.
    Dont,
}

/// The `STATX_*` bits of what stat(2) shows (`STATX_BASIC_STATS`), and those of
/// its parts that a filesystem with a server tells apart
/// ([`FileOps::attrs_due`]).
pub const STATX_MODE: u32 = 0x2;
pub const STATX_NLINK: u32 = 0x4;
pub const STATX_UID: u32 = 0x8;
pub const STATX_GID: u32 = 0x10;
pub const STATX_ATIME: u32 = 0x20;
pub const STATX_MTIME: u32 = 0x40;
pub const STATX_CTIME: u32 = 0x80;
pub const STATX_SIZE: u32 = 0x200;
pub const STATX_BLOCKS: u32 = 0x400;
pub const STATX_BASIC_STATS: u32 = 0x7ff;

/// Filesystem-wide capacity information returned by `statfs(2)`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct FsStat {
    pub blocks: u64,
    pub blocks_free: u64,
    pub blocks_available: u64,
    pub files: u64,
    pub files_free: u64,
    pub block_size: u32,
    pub name_len: u32,
    pub fragment_size: u32,
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct FileLock {
    pub start: u64,
    pub end: u64,
    pub type_: u32,
    pub pid: u32,
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct FsMappingRange {
    pub memory_offset: u64,
    pub len: u64,
}

/// Hook used to emit an inotify `IN_MODIFY` for a kernel-side content
/// change, registered by `userspace` at init.
///
/// `filesystem` cannot call into `userspace` (that is the dependency
/// direction), but some files change without any userspace write to hang
/// a notification off. `cgroup.events` is the load-bearing case: it flips
/// when a task enters or leaves a cgroup, and systemd watches it with
/// `inotify_add_watch(..., IN_MODIFY)` to learn a service's cgroup has
/// settled. With no event, `Type=forking` start jobs never complete.
static MODIFY_NOTIFIER: IrqSafeSpinLock<Option<ModifyNotifier>> = IrqSafeSpinLock::new(None);

/// A file that the kernel changed the contents of.
#[derive(Debug)]
pub struct ModifiedFile<'a> {
    /// The filesystem it is on ([`FsInstance::inode_identity`]).
    pub inodes: usize,
    /// The inode number of the directory it is in.
    pub dir: u64,
    /// Its own inode number.
    pub ino: u64,
    /// Its name in that directory.
    pub name: &'a str,
}

/// What [`set_modify_notifier`] takes.
pub type ModifyNotifier = fn(&ModifiedFile<'_>);

/// Register the inotify-modify emitter. Called once from `userspace` init.
pub fn set_modify_notifier(f: ModifyNotifier) {
    *MODIFY_NOTIFIER.lock() = Some(f);
}

/// Emit `IN_MODIFY` for `file` if a notifier is registered.
///
/// The guard is dropped before the call: the notifier reaches into the
/// inotify tables and must not run under this lock.
pub fn notify_modify(file: &ModifiedFile<'_>) {
    let f = *MODIFY_NOTIFIER.lock();
    if let Some(f) = f {
        f(file);
    }
}

/// Test-only: observe whether a notifier is installed.
#[doc(hidden)]
pub fn __modify_notifier_installed() -> bool {
    MODIFY_NOTIFIER.lock().is_some()
}

/// A file's ownership triplet for a POSIX access check.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FileOwner {
    pub uid: u32,
    pub gid: u32,
    /// Low 9 bits: rwxrwxrwx.
    pub perms: u16,
    /// Whether the inode is a DIRECTORY. Linux's override rules differ by
    /// type and the difference is not cosmetic: on a directory
    /// CAP_DAC_READ_SEARCH grants search, while on a regular file
    /// CAP_DAC_OVERRIDE cannot grant EXECUTE unless some execute bit is
    /// already set — so a privileged process still cannot run a data file.
    pub is_dir: bool,
}

/// The accessing process's identity for a POSIX access check.
///
/// `groups` is the supplementary group list, i.e. what `setgroups(2)`
/// installed. It is NOT optional decoration: Linux's group triplet test is
/// `in_group_p(i_gid)`, which matches the fsgid **or any supplementary
/// group**, and leaving it out silently demotes a process to the "other"
/// triplet for every file owned by a group it only holds supplementarily.
///
/// That is not hypothetical — it is what kept KDE off the screen. `narf` is
/// in `video` (gid 39) via /etc/group, but its primary gid is 1000, so
/// `/dev/dri/card0` (crw-rw---- root:video) fell through to other=`---` and
/// kwin's open failed with EACCES, reporting only "Failed to open drm device"
/// before taking the whole session down.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Accessor {
    pub uid: u32,
    pub gid: u32,
    /// Supplementary groups from `setgroups(2)`. Empty is legal.
    pub groups: alloc::vec::Vec<u32>,
    /// CAP_DAC_OVERRIDE in the accessor's EFFECTIVE set.
    ///
    /// The privilege decision is made by the caller and carried here
    /// because this crate has no capability model — `narf_userspace` owns
    /// the credential. It used to be inferred from `uid == 0`, which was
    /// the only test available before POSIX capabilities were enforceable;
    /// that conflates two things Linux keeps apart, so a uid-0 task that
    /// deliberately dropped CAP_DAC_OVERRIDE stayed omnipotent and a
    /// non-root task granted it stayed locked out.
    pub dac_override: bool,
    /// CAP_DAC_READ_SEARCH in the accessor's EFFECTIVE set. Weaker than
    /// `dac_override`: it grants read and directory search, never write.
    pub dac_read_search: bool,
}

impl Accessor {
    /// An accessor with no supplementary groups.
    /// An accessor with no supplementary groups, whose DAC overrides are
    /// derived from `uid == 0`.
    ///
    /// That derivation is a CONVENIENCE for callers with no capability
    /// context (tests, and filesystems checking their own internal
    /// nodes) — not the production rule. The real path builds an
    /// `Accessor` from the task's effective capability set; see
    /// `narf_userspace`'s `current_accessor`.
    pub fn new(uid: u32, gid: u32) -> Self {
        Accessor {
            uid,
            gid,
            dac_override: uid == 0,
            dac_read_search: uid == 0,
            groups: alloc::vec::Vec::new(),
        }
    }

    /// Linux `in_group_p()`: true if `gid` is the fsgid or any
    /// supplementary group.
    pub fn in_group(&self, gid: u32) -> bool {
        self.gid == gid || self.groups.contains(&gid)
    }
}

/// The set of access bits being requested (R=4, W=2, X=1).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct AccessRequest {
    pub read: bool,
    pub write: bool,
    pub exec: bool,
}

/// `fs/namei.c::generic_permission` — the POSIX discretionary check plus
/// the capability overrides that make a privileged process privileged.
///
/// ```text
/// ret = acl_permission_check(idmap, inode, mask);
/// if (ret != -EACCES) return ret;
/// if (S_ISDIR(inode->i_mode)) {
///         if (!(mask & MAY_WRITE) && capable(CAP_DAC_READ_SEARCH)) return 0;
///         if (capable(CAP_DAC_OVERRIDE))                           return 0;
///         return -EACCES;
/// }
/// mask &= MAY_READ | MAY_WRITE | MAY_EXEC;
/// if (mask == MAY_READ && capable(CAP_DAC_READ_SEARCH))            return 0;
/// if ((!(mask & MAY_EXEC) || (inode->i_mode & S_IXUGO)) &&
///     capable(CAP_DAC_OVERRIDE))                                   return 0;
/// return -EACCES;
/// ```
///
/// and `acl_permission_check`:
///
/// ```text
/// if (!((mask & 7) * 0111 & ~mode)) {      /* everybody may */
///         if (no_acl_inode(inode))  return 0;
///         if (!IS_POSIXACL(inode))  return 0;
/// }
/// if (vfsuid_eq_kuid(vfsuid, current_fsuid())) {
///         mask &= 7; mode >>= 6;
///         return (mask & ~mode) ? -EACCES : 0;     /* owner is EXCLUSIVE */
/// }
/// if (IS_POSIXACL(inode) && (mode & S_IRWXG)) {
///         int error = check_acl(idmap, inode, mask);
///         if (error != -EAGAIN) return error;
/// }
/// mask &= 7;
/// if (mask & (mode ^ (mode >> 3)))
///         if (vfsgid_in_group_p(vfsgid)) mode >>= 3;
/// return (mask & ~mode) ? -EACCES : 0;
/// ```
///
/// Three details are easy to get wrong and all are load-bearing:
///
///   * the owner triplet is EXCLUSIVE. An owner whose user bits deny the
///     access is refused even when the group or other bits would allow it
///     — `chmod 044 file` locks its own owner out. A "most permissive
///     wins" reading silently grants what Linux refuses.
///   * the owner test comes BEFORE the ACL, so a named `ACL_USER` entry
///     for the owner is dead weight: the mode's user triplet decides.
///   * the previous implementation short-circuited on `accessor.uid == 0`
///     before looking at anything else. That was the only privilege test
///     available before capabilities were enforceable; it is now wrong in
///     both directions, and the fix is that the caller supplies the
///     capability decision in [`Accessor`].
///
/// This entry point passes no ACL, which is the `IS_POSIXACL(inode) ==
/// false` case. Callers that can produce the inode's
/// `system.posix_acl_access` — see [`acl_of_file`] — should use
/// [`posix_access_ok_with_acl`] instead.
pub fn posix_access_ok(file: FileOwner, accessor: &Accessor, want: AccessRequest) -> bool {
    posix_access_ok_with_acl(file, accessor, want, None)
}

/// [`posix_access_ok`], with the inode's ACCESS ACL supplied.
///
/// `acl == None` is Linux's `!IS_POSIXACL(inode)` — identical to
/// [`posix_access_ok`]. `acl == Some(..)` enables the
/// `fs/namei.c::check_acl` branch that `posix_access_ok` alone cannot
/// reach.
pub fn posix_access_ok_with_acl(
    file: FileOwner,
    accessor: &Accessor,
    want: AccessRequest,
    acl: Option<&PosixAcl>,
) -> bool {
    // `inode_permission`: "Updating mtime will likely cause i_uid and i_gid to
    // be written back improperly if their true value is unknown to the vfs."
    if want.write && has_unmapped_id((file.uid, file.gid)) {
        return false;
    }
    let mut mask = 0u32;
    if want.read {
        mask |= 0o4;
    }
    if want.write {
        mask |= 0o2;
    }
    if want.exec {
        mask |= 0o1;
    }
    match acl_permission_check(file, accessor, mask, acl) {
        AclDecision::Granted => return true,
        // `generic_permission` does `if (ret != -EACCES) return ret;`, so a
        // corrupt ACL (-EIO) is NOT overridable by CAP_DAC_OVERRIDE.
        AclDecision::Malformed => return false,
        AclDecision::Denied => {}
    }
    if file.is_dir {
        // DACs are overridable for directories.
        if mask & 0o2 == 0 && accessor.dac_read_search {
            return true;
        }
        return accessor.dac_override;
    }
    // Read alone is overridable by the weaker capability.
    if mask == 0o4 && accessor.dac_read_search {
        return true;
    }
    // Read/write are always overridable; EXECUTE only when the file
    // already carries at least one execute bit.
    if (mask & 0o1 == 0 || file.perms & 0o111 != 0) && accessor.dac_override {
        return true;
    }
    false
}

/// `fs/namei.c::acl_permission_check` — the discretionary half: the
/// owner/group/other triplet algebra plus the POSIX-ACL branch, with no
/// capability involvement.
fn acl_permission_check(
    file: FileOwner,
    accessor: &Accessor,
    mask: u32,
    acl: Option<&PosixAcl>,
) -> AclDecision {
    let mode = u32::from(file.perms & 0o777);
    // Cheap path: every class already carries the requested bits, so no
    // owner or group comparison is needed — but ONLY when there is no ACL
    // to narrow them. Linux guards this with `no_acl_inode(inode)` before
    // `IS_POSIXACL(inode)`; `acl == None` covers both.
    if ((mask & 7) * 0o111) & !mode == 0 && acl.is_none() {
        return AclDecision::Granted;
    }
    // Owner match is exclusive — see the note above.
    if accessor.uid == file.uid {
        let owner = mode >> 6;
        return if (mask & 7) & !owner == 0 {
            AclDecision::Granted
        } else {
            AclDecision::Denied
        };
    }
    // `if (IS_POSIXACL(inode) && (mode & S_IRWXG))`. The group-bit guard is
    // not an optimisation to be dropped. The mode's group triplet always
    // mirrors one ACL entry — the ACL_MASK if there is one, and the
    // ACL_GROUP_OBJ otherwise (posix_acl_equiv_mode and
    // __posix_acl_chmod_masq keep exactly that pair in step, and
    // posix_acl_valid forbids named entries without a mask). So
    // `mode & 0o070 == 0` means either every maskable entry is capped to
    // nothing or the sole group entry grants nothing; the remaining
    // ACL_USER_OBJ and ACL_OTHER entries mirror the mode's outer triplets,
    // which the code below already applies.
    if let Some(acl) = acl {
        if mode & 0o070 != 0 {
            // Linux's check_acl returns -EAGAIN only when there is no
            // cached ACL to consult; here there is one, so its verdict is
            // always final.
            return posix_acl_permission(acl, file, accessor, mask);
        }
    }
    let mut mode = mode;
    // Consult group membership only when the group and other bits actually
    // DIFFER in a requested bit (Linux's own optimisation).
    if (mask & 7) & (mode ^ (mode >> 3)) != 0 && accessor.in_group(file.gid) {
        mode >>= 3;
    }
    if (mask & 7) & !mode == 0 {
        AclDecision::Granted
    } else {
        AclDecision::Denied
    }
}

/// `HAS_UNMAPPED_ID`: whether an inode with these owners has one that the
/// mount it is seen through does not map ([`idmap::INVALID_ID`]).
pub fn has_unmapped_id((uid, gid): (u32, u32)) -> bool {
    uid == idmap::INVALID_ID || gid == idmap::INVALID_ID
}

/// Read and decode one of an open file's POSIX ACLs.
///
/// The transport is the xattr the ACL is stored under
/// (`system.posix_acl_access` / `system.posix_acl_default`), which is how
/// the on-disk filesystems keep them: `fs/ext4/acl.c::ext4_get_acl`,
/// `fs/btrfs/acl.c::btrfs_get_acl` and friends all read that name and run
/// the bytes through `fs/posix_acl.c::posix_acl_from_xattr`.
///
/// `Ok(None)` is "this inode has no ACL" — Linux's
/// `get_inode_acl() == NULL` and its `!IS_POSIXACL(inode)`, which the
/// caller must treat as the plain mode-bit check. A filesystem with no
/// xattr support at all lands here too.
///
/// `Err` is a stored value that does NOT decode, and the caller must NOT
/// silently fall back to the mode bits: `fs/namei.c::check_acl` does
/// `if (IS_ERR(acl)) return PTR_ERR(acl)` and both
/// `acl_permission_check` and `generic_permission` pass anything that is
/// not `-EACCES` straight out, so a corrupt on-disk ACL fails the access
/// with the decode errno (`-EINVAL`, or `-EOPNOTSUPP` for an unknown
/// `a_version`) rather than degrading to a weaker check.
///
/// This is a different failure from [`AclDecision::Malformed`], which is
/// an ACL that DECODED but whose entry sequence is corrupt (`-EIO`).
pub async fn acl_of_file(file: &dyn FileOps, ty: AclType) -> Result<Option<PosixAcl>, FsError> {
    // See [`FileOps::access_acl_present`].
    if ty == AclType::Access && file.access_acl_present() == Some(false) {
        return Ok(None);
    }
    match file.get_xattr(ty.xattr_name()).await {
        Ok(raw) => PosixAcl::from_xattr(&raw),
        // No such attribute (a server's word for it is `ENODATA`), or a
        // filesystem with no xattr store: both are "no ACL on this inode".
        Err(FsError::NotFound | FsError::NoData | FsError::Unsupported) => Ok(None),
        Err(e) => Err(e),
    }
}

/// [`acl_of_file`] for a DIRECTORY.
///
/// Path resolution hands back `DirOps` for a directory, so the `FileOps`
/// form can never see one — and a directory is exactly where an ACL most
/// often matters, because every create and delete inside it is checked
/// against the directory's permissions.
pub async fn acl_of_dir(dir: &dyn DirOps, ty: AclType) -> Result<Option<PosixAcl>, FsError> {
    // A directory that can say "no ACL here" cheaply saves the whole
    // lookup — see [`DirOps::access_acl_present`].
    if ty == AclType::Access && dir.access_acl_present() == Some(false) {
        return Ok(None);
    }
    match dir.get_xattr(ty.xattr_name()).await {
        Ok(raw) => PosixAcl::from_xattr(&raw),
        Err(FsError::NotFound | FsError::NoData | FsError::Unsupported) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Combined `(FileType, perms)` mode word.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Mode {
    pub file_type: FileType,
    /// Low 9 bits: rwxrwxrwx. Stage 3 ignores these on access — the
    /// cap on the open file is the real check.
    pub perms: u16,
}

impl Mode {
    pub const FILE_RO: Mode = Mode {
        file_type: FileType::File,
        perms: 0o444,
    };
    /// A writable file: readable by all, writable by its owner.
    ///
    /// This is the DEFAULT any writable node should reach for, and it is
    /// 0644 rather than 0666 on purpose. Virtual files are reported
    /// root-owned unless their `FileOps` overrides `owners()`, so a 0666
    /// mode hands the `other` write bit to every task on the system --- and
    /// for anything reachable by path that IS the access decision. Two live
    /// bugs came from this constant being 0666: every writable `/proc/sys`
    /// key, and `/proc/<pid>/comm`, were world-writable.
    ///
    /// Use [`Mode::FILE_RW_ALL`] only where Linux genuinely publishes a
    /// world-writable file.
    pub const FILE_RW: Mode = Mode {
        file_type: FileType::File,
        perms: 0o644,
    };
    /// A genuinely world-writable file, 0666.
    ///
    /// Rare, and it should be justified against Linux at each use. The one
    /// case in NARF is `/proc/<pid>/attr/*`, which Linux declares
    /// `ATTR(LSM, name, 0666)` because the LSM, not the mode, decides who
    /// may write a security label.
    pub const FILE_RW_ALL: Mode = Mode {
        file_type: FileType::File,
        perms: 0o666,
    };
    pub const DIR_RO: Mode = Mode {
        file_type: FileType::Dir,
        perms: 0o555,
    };
    pub const DIR_RW: Mode = Mode {
        file_type: FileType::Dir,
        perms: 0o777,
    };
}

// ── Errors ─────────────────────────────────────────────────────────

/// Filesystem error surface. `Io` wraps `block/`'s error so a backing
/// store failure surfaces with context preserved.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FsError {
    NotFound,
    PermissionDenied,
    /// The operation is forbidden by object state rather than filesystem
    /// access permissions. Maps to Linux `EPERM`; memfd seals use this so a
    /// sealed write is not confused with a read-only filesystem (`EROFS`).
    OperationNotPermitted,
    Io(BlockError),
    InvalidPath,
    /// Resolution gave up after SYMLOOP_MAX symlink hops. Maps to POSIX
    /// `ELOOP` (`fs/namei.c`: `if (unlikely(nd->total_link_count++ >=
    /// MAXSYMLINKS)) return ERR_PTR(-ELOOP);`).
    ///
    /// Distinct from [`FsError::InvalidPath`] on purpose. Both used to come
    /// back as one error, so a symlink cycle was reported as ENOENT — which
    /// tells a caller the path is free to create, when in fact something IS
    /// there and no amount of retrying or re-creating will resolve it. `ln -s
    /// a b; ln -s b a; cat a` is the canonical case, and shells, `find`, and
    /// package installers all branch on ELOOP to stop descending.
    SymlinkLoop,
    /// Operation would cross a filesystem/overlay boundary. Maps to EXDEV.
    CrossDevice,
    Busy,
    ReadOnly,
    NoSpace,
    /// `ENODEV`: no device behind the node, e.g. a `ptmx` with no devpts
    /// mounted at `pts` beside it (`devpts_ptmx_path`).
    NoDevice,
    /// Memory allocation failed, distinct from storage exhaustion (ENOMEM).
    OutOfMemory,
    /// A filesystem quota or qgroup hard limit would be exceeded. Maps to
    /// Linux `EDQUOT`, distinct from exhausted backing storage (`ENOSPC`).
    QuotaExceeded,
    /// The file would grow past the largest size its filesystem can
    /// represent (`s_maxbytes`; `inode_newsize_ok`, `ext4_insert_range`).
    /// Maps to Linux `EFBIG`, distinct from a range the caller got wrong
    /// (`EINVAL`).
    FileTooLarge,
    /// A message is longer than the device can pass on in one piece. Maps to
    /// Linux `EMSGSIZE`.
    MessageTooLong,
    /// A caller-supplied list or record is longer than the interface accepts.
    /// Maps to Linux `E2BIG` (7 on every architecture,
    /// `include/uapi/asm-generic/errno-base.h`).
    ///
    /// Linux uses it well beyond `execve`'s argument list: a user extension
    /// chain past its bound (`xe_bo.c::gem_create_user_extensions`:
    /// `if (ext_number >= MAX_USER_EXTENSIONS) return -E2BIG;`), an xattr
    /// value over `XATTR_SIZE_MAX`, an extensible struct with a non-zero
    /// tail. Distinct from [`FsError::InvalidData`] on purpose: `EINVAL` says
    /// the request is malformed, `E2BIG` says it is well-formed but too long,
    /// and callers that probe a limit branch on exactly that.
    ArgumentListTooLong,
    /// A subsystem the operation depends on is not switched on for this
    /// filesystem. Maps to Linux `ENOTCONN`, which btrfs returns from every
    /// qgroup ioctl when quotas are disabled (`fs/btrfs/ioctl.c`:
    /// `if (!btrfs_qgroup_enabled(fs_info)) return -ENOTCONN;`).
    ///
    /// Distinct from [`FsError::NotFound`] on purpose. ENOENT says the object
    /// asked about does not exist, which invites a caller to create it;
    /// ENOTCONN says the machinery that would answer the question is off, and
    /// the fix is to enable it. `btrfs qgroup show` on a filesystem without
    /// quotas relies on telling those apart.
    NotConnected,
    /// No such process or process group — `ESRCH`. Job-control ioctls need
    /// it distinct from `OperationNotPermitted`: `TIOCSPGRP` answers ESRCH
    /// for a process group that does not exist and EPERM for one that
    /// exists in another session (`drivers/tty/tty_jobctrl.c:518-521`).
    NoSuchProcess,
    /// A userspace address supplied to an operation could not be accessed.
    /// Device ioctl bridges use this to preserve Linux's `EFAULT` instead of
    /// collapsing a bad pointer into `EINVAL`.
    BadAddress,
    /// The requested operation is known but unavailable in this
    /// implementation or device configuration. Maps to Linux `ENOSYS`, while
    /// [`FsError::Unsupported`] remains the VFS-level `ENOTTY`/`EOPNOTSUPP`
    /// dispatch signal.
    NotImplemented,
    /// The requested object or one-shot initialization already exists. Maps
    /// to Linux `EEXIST`.
    AlreadyExists,
    /// The backing FS doesn't implement this op (e.g. virtiofs skeleton
    /// pre-Stage-4).
    Unsupported,
    /// A device or firmware refused an operation it does not support:
    /// Linux `-EOPNOTSUPP` from a store/show callback (`think-lmi.c`
    /// without the save/password GUIDs, Dell sysman's "not supported"
    /// status). Maps to `EOPNOTSUPP` on every path, where
    /// [`FsError::Unsupported`] is the VFS dispatch signal that a read or
    /// write reports as `EINVAL`.
    OperationNotSupported,
    /// Data supplied by userspace was not parseable or out of range.
    /// Maps to POSIX `EINVAL`. Used by sysfs store callbacks.
    InvalidData,
    /// A write whose read side has gone away — a FIFO / pipe with no
    /// remaining readers. Maps to POSIX `EPIPE`; the syscall layer also
    /// raises SIGPIPE on the writer.
    BrokenPipe,
    /// PCM underrun or overrun (EPIPE), without the SIGPIPE side effect of
    /// writing to a pipe or socket whose peer closed.
    StreamXrun,
    /// The device stalled the request: a USB endpoint STALL, which Linux
    /// returns as `-EPIPE` from `usb_control_msg` / `usb_interrupt_msg` and
    /// hidraw hands to userspace unchanged. Maps to `EPIPE`, without the
    /// SIGPIPE that [`FsError::BrokenPipe`] raises — a write to a device is
    /// not a write to a pipe.
    Stalled,
    /// A suspended PCM stream needs RESUME or PREPARE (ESTRPIPE).
    StreamSuspended,
    /// The lock would have its owner wait for itself (EDEADLK).
    Deadlock,
    /// No record locks are available (ENOLCK).
    NoLocks,
    /// The operation ran against a descriptor whose open mode forbids it —
    /// reading a write-only pipe end, writing a read-only one. Linux fails
    /// these with `EBADF` from the `f_mode` checks in
    /// `fs/read_write.c::vfs_read` / `vfs_write` (FMODE_READ/FMODE_WRITE),
    /// before the file op is ever called. Maps to `EBADF`.
    BadFd,
    /// Descriptor exists, but its device state forbids the operation
    /// (Linux EBADFD, distinct from EBADF). ALSA uses this for unconfigured,
    /// disconnected, or otherwise incorrectly sequenced PCM operations.
    BadFileState,
    /// Device has no implementation for this addressed facility (ENXIO).
    NoDeviceAddress,
    /// The file is open and healthy but has nothing to give right now — an
    /// eventfd whose counter is 0, an unexpired timerfd, an empty pipe with a
    /// live writer, an empty socket with a live peer.
    ///
    /// This is what Linux's file ops return directly (`-EAGAIN` from
    /// `fs/eventfd.c::eventfd_read`, `fs/pipe.c::pipe_read`, …), and the
    /// syscall layer turns it into `EAGAIN` for an `O_NONBLOCK` caller or a
    /// park for a blocking one.
    ///
    /// It replaces an older NARF convention where a file op signalled
    /// would-block as `Ok(0)` and declared it out-of-band via a
    /// separate opt-in. That split was the bug factory: `Ok(0)`
    /// IS end-of-file for every other file, so any consumer that did not also
    /// consult the opt-in silently converted "nothing yet" into "the fd
    /// closed". A spurious 0 of exactly this shape killed the KDE session bus
    /// through GLib's line-reader, and the opt-in was easy to test in
    /// isolation while nothing proved the syscall layer still honoured it.
    ///
    /// Maps to POSIX `EAGAIN`/`EWOULDBLOCK`.
    WouldBlock,
    /// The operation could not be done as asked, and waiting for the file would
    /// not help: `memory.reclaim` that found too little to free. Maps to
    /// `EAGAIN` whether the caller blocks or not, unlike
    /// [`FsError::WouldBlock`].
    TryAgain,
    /// The device gave up on the work after its timeout: a GPU job that
    /// hung (Linux sets the job fence's error to `-ETIME`). Maps to `ETIME`.
    TimedOut,
    /// A bus transaction timed out before the device answered — an SMBus
    /// host whose busy bit never cleared, a USB control transfer past its
    /// timeout (Linux drivers return `-ETIMEDOUT`). Distinct from
    /// [`FsError::TimedOut`], which is the GPU-job `ETIME`. Maps to
    /// `ETIMEDOUT`.
    TransferTimedOut,
    /// A numeric value does not fit the type it is parsed into — a sysfs
    /// store whose `kstrtol` overflowed `long`. Maps to `ERANGE`.
    OutOfRange,
    /// The ioctl is not one this file answers, where Linux's handler
    /// answers `-ENOTTY` (usbfs's `usbdev_do_ioctl` default). Distinct
    /// from [`FsError::Unsupported`], which the ioctl path reports as
    /// `EINVAL` (evdev's answer). Maps to `ENOTTY`.
    NotATty,
    /// The bus reported a protocol error for a transfer: a USB
    /// transaction error (CRC, bit stuffing, missing handshake). Linux
    /// returns `-EPROTO`. Maps to `EPROTO`.
    Protocol,
    /// The device sent more data than the transfer asked for (USB
    /// babble). Linux returns `-EOVERFLOW`. Maps to `EOVERFLOW`.
    Overflow,
    /// The calling process has no free descriptor below its
    /// `RLIMIT_NOFILE` — Linux `get_unused_fd_flags` failing with
    /// `-EMFILE` (`fs/file.c::alloc_fd`). Distinct from
    /// [`FsError::OutOfMemory`]: a caller retries or sheds load on
    /// `EMFILE`, and fd-creating ioctls (`KVM_CREATE_VM`,
    /// `VIDIOC_EXPBUF`) must report it truthfully rather than as
    /// `ENOMEM`. Maps to `EMFILE`.
    TooManyOpenFiles,
    /// The object has no data of the kind asked for: an interface with no
    /// driver bound (usbfs `GETDRIVER` / `DISCONNECT`). Linux returns
    /// `-ENODATA`. Maps to `ENODATA`.
    NoData,
    /// The device is not in a state that can reach its interfaces: a USB
    /// device that is not configured (usbfs `checkintf`). Linux returns
    /// `-EHOSTUNREACH`. Maps to `EHOSTUNREACH`.
    HostUnreachable,
    /// The operation does not apply to this kind of object: a USB reset
    /// of a root hub (`usb_reset_device`). Linux returns `-EISDIR`. Maps to
    /// `EISDIR`.
    IsADirectory,
    /// The operation needs a directory and this is something else. Maps to
    /// `ENOTDIR`.
    NotADirectory,
    /// A transfer that must be one piece was refused: usbfs rejects a bulk
    /// continuation URB after its transfer failed (`proc_do_submiturb`).
    /// Linux returns `-EREMOTEIO`. Maps to `EREMOTEIO`.
    RemoteIo,
    /// A link count would pass the filesystem's limit: a hard link to an
    /// inode at `EXT4_LINK_MAX`, or a subdirectory of a directory that is
    /// at it without `dir_nlink`. Linux returns `-EMLINK`. Maps to
    /// `EMLINK`.
    TooManyLinks,
    /// On-disk metadata is structurally inconsistent: an extent or htree
    /// node whose header, counts or limits are impossible. Linux reports
    /// `-EFSCORRUPTED` (an alias of `EUCLEAN`). Maps to `EUCLEAN`.
    Corrupted,
    /// A metadata block failed its checksum. Linux reports `-EFSBADCRC`
    /// (an alias of `EBADMSG`). Maps to `EBADMSG`.
    BadChecksum,
    /// A name or link target is longer than the filesystem can store: a
    /// symlink target that does not fit in one block with its NUL
    /// (`fscrypt_prepare_symlink`). Linux returns `-ENAMETOOLONG`. Maps
    /// to `ENAMETOOLONG`.
    NameTooLong,
    /// The work was abandoned without running to completion — a GPU job
    /// queued behind one that hung, or any job of a context that caused a
    /// hang (`-ECANCELED`). Maps to `ECANCELED`.
    Canceled,
    /// A wait on the caller's behalf was abandoned because the calling task
    /// was sent a fatal signal ([`killable`]): Linux's `-EINTR` from a
    /// `*_killable` wait (`folio_lock_killable`, `mutex_lock_killable`).
    /// Maps to `EINTR`.
    ///
    /// It says nothing about the object the operation was looking at. A
    /// lookup that ends this way must not be remembered as a miss: the name
    /// may well exist, and only the killed caller gets the error.
    Interrupted,
    /// A signal of the calling task, or the freezer, ended an interruptible
    /// wait before the operation did anything: Linux's `-ERESTARTSYS`. The
    /// `read(2)` and `write(2)` families and `ioctl(2)` run the call again after the freeze and
    /// after a handler with `SA_RESTART`; any other handler makes it `EINTR`. Maps
    /// to `EINTR` where a call cannot be run again, as in Linux's
    /// `aio_rw_done`.
    Restart,
    /// The operation needs an encryption key that is not available: an
    /// encrypted file opened, created in, or linked into while its master
    /// key is absent, or a key the keyring does not hold
    /// (`fscrypt_require_key`, `FS_IOC_REMOVE_ENCRYPTION_KEY`). Linux
    /// returns `-ENOKEY`. Maps to `ENOKEY`.
    NoKey,
    /// What the request would start is there already: a second device on one
    /// `/dev/uhid` file. Linux returns `-EALREADY`. Maps to `EALREADY`.
    AlreadyStarted,
    /// The server of the filesystem and the kernel did not come to an agreement
    /// (`fuse_conn::conn_error`). Linux returns `-ECONNREFUSED`. Maps to
    /// `ECONNREFUSED`.
    ConnectionRefused,
    /// Somebody ended the connection from outside it (`fuse_conn_abort_write`).
    /// Linux returns `-ECONNABORTED`. Maps to `ECONNABORTED`.
    ConnectionAborted,
    /// The other end reset the connection that a socket reads or writes
    /// (`tcp_reset`). Maps to `ECONNRESET`.
    ConnectionReset,
    /// An address the device cannot take: a slave that refuses the bond's
    /// (`bond_enslave`). Linux returns `-EADDRNOTAVAIL`. Maps to
    /// `EADDRNOTAVAIL`.
    AddressNotAvailable,
    /// The errno that another part of the kernel answered with, and that has no name
    /// here: [`FsError::from_errno`]. Maps to itself.
    Other(i32),
}

impl FsError {
    /// The error that the system call boundary turns back into `errno`, a positive one.
    pub fn from_errno(errno: i32) -> FsError {
        match errno {
            1 => FsError::OperationNotPermitted,
            2 => FsError::NotFound,
            3 => FsError::NoSuchProcess,
            4 => FsError::Interrupted,
            5 => FsError::Io(BlockError::IOError),
            6 => FsError::NoDeviceAddress,
            7 => FsError::ArgumentListTooLong,
            9 => FsError::BadFd,
            11 => FsError::WouldBlock,
            12 => FsError::OutOfMemory,
            13 => FsError::PermissionDenied,
            14 => FsError::BadAddress,
            16 => FsError::Busy,
            17 => FsError::AlreadyExists,
            18 => FsError::CrossDevice,
            19 => FsError::NoDevice,
            20 => FsError::NotADirectory,
            21 => FsError::IsADirectory,
            22 => FsError::InvalidData,
            24 => FsError::TooManyOpenFiles,
            25 => FsError::NotATty,
            27 => FsError::FileTooLarge,
            28 => FsError::NoSpace,
            30 => FsError::ReadOnly,
            31 => FsError::TooManyLinks,
            32 => FsError::BrokenPipe,
            34 => FsError::OutOfRange,
            35 => FsError::Deadlock,
            36 => FsError::NameTooLong,
            37 => FsError::NoLocks,
            38 => FsError::NotImplemented,
            40 => FsError::SymlinkLoop,
            61 => FsError::NoData,
            62 => FsError::TimedOut,
            71 => FsError::Protocol,
            74 => FsError::BadChecksum,
            75 => FsError::Overflow,
            77 => FsError::BadFileState,
            86 => FsError::StreamSuspended,
            90 => FsError::MessageTooLong,
            95 => FsError::OperationNotSupported,
            99 => FsError::AddressNotAvailable,
            103 => FsError::ConnectionAborted,
            104 => FsError::ConnectionReset,
            107 => FsError::NotConnected,
            110 => FsError::TransferTimedOut,
            111 => FsError::ConnectionRefused,
            113 => FsError::HostUnreachable,
            114 => FsError::AlreadyStarted,
            117 => FsError::Corrupted,
            121 => FsError::RemoteIo,
            122 => FsError::QuotaExceeded,
            125 => FsError::Canceled,
            126 => FsError::NoKey,
            other => FsError::Other(other),
        }
    }

    /// Whether this error means the operation could not be carried out —
    /// the device failed, the caller was killed, memory ran out — rather
    /// than an answer about the namespace (`NotFound`, a type mismatch, a
    /// permission refusal).
    ///
    /// Path walks propagate such an error to the system call as is (Linux
    /// `lookup_slow` returning the filesystem's `ERR_PTR`) and never cache
    /// it: a later lookup of the same name asks the filesystem again.
    pub fn is_walk_failure(self) -> bool {
        matches!(
            self,
            FsError::Io(_) | FsError::Interrupted | FsError::OutOfMemory
        )
    }

    /// Whether a lookup that failed with this error says nothing about the
    /// name: a walk failure, or a directory entry the filesystem refuses to
    /// use (an overlay redirect the mount does not follow is `EPERM`, an
    /// invalid one `EINVAL`) or cannot make out (a corrupt directory is
    /// `EUCLEAN` or `EBADMSG`), or a server that does not answer (a FUSE
    /// daemon that died is `ENOTCONN`). The system call returns it, rather than
    /// `ENOENT` for a name that is not free.
    pub fn stops_lookup(self) -> bool {
        self.is_walk_failure()
            || matches!(
                self,
                FsError::OperationNotPermitted
                    | FsError::InvalidData
                    | FsError::Corrupted
                    | FsError::BadChecksum
            )
            || self.is_unanswered()
    }

    /// Whether whoever serves the filesystem gave no answer.
    pub fn is_unanswered(self) -> bool {
        matches!(
            self,
            FsError::NotConnected
                | FsError::TransferTimedOut
                | FsError::HostUnreachable
                | FsError::RemoteIo
        )
    }
}

/// Type-erased owner retained for the lifetime of a shared device mapping.
/// Implementations use this for backing whose lifetime is narrower than the
/// open file itself (for example, one GEM resource on a long-lived DRM fd).
pub trait MmapLifetime: core::any::Any + Send + Sync {}

impl<T: core::any::Any + Send + Sync> MmapLifetime for T {}

/// Frames paired with their owner. Devices with replaceable storage acquire
/// both under one lock, preventing reconfiguration between an ownership
/// lookup and a frame lookup.
pub struct MmapBacking {
    /// One physical address for each page. For a `MAP_SHARED` mapping 0 is a
    /// page the device has nothing for: an access there is `SIGBUS`.
    pub frames: Vec<u64>,
    pub lifetime: Option<Arc<dyn MmapLifetime>>,
    /// Memory type the device asks for its user leaves — the typed form of
    /// a Linux driver applying `pgprot_writecombine` / `pgprot_noncached`
    /// to `vma->vm_page_prot` in its `mmap`. [`MemoryType::WriteBack`]
    /// (the default) leaves the mapping exactly as before memory types.
    /// The address space honours a non-write-back request only for frames
    /// outside System RAM; a RAM frame is always mapped write-back (see
    /// `narf_memory::memtype`).
    ///
    /// [`MemoryType::WriteBack`]: narf_memory::MemoryType::WriteBack
    pub memory_type: narf_memory::MemoryType,
}

impl core::fmt::Debug for MmapBacking {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MmapBacking")
            .field("frames", &self.frames)
            .field("has_lifetime", &self.lifetime.is_some())
            .field("memory_type", &self.memory_type)
            .finish()
    }
}

/// The object of a device that a `MAP_SHARED` mapping shows, which gives out its
/// pages one fault at a time and can take them back ([`FileOps::mmap_object`]):
/// a driver's `vma->vm_ops` with a `fault`.
pub struct MmapObject {
    /// The object as a file of its own, in which it lies at the offsets that it
    /// has in the mapped file. [`FileOps::mmap_fault_async`] of it serves the
    /// faults, and its [`FileOps::mmap_backing_identity`] is what
    /// [`mmap_relocation::unmap`] takes. The mapping holds it.
    pub file: TcbArc<dyn FileOps>,
    /// As [`MmapBacking::memory_type`], for all the frames the object may ever
    /// have.
    pub memory_type: narf_memory::MemoryType,
    /// As [`FileOps::mmap_vm_flags`], but `no_split`, which is not supported.
    pub vm_flags: MmapVmFlags,
}

impl core::fmt::Debug for MmapObject {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MmapObject")
            .field("memory_type", &self.memory_type)
            .field("vm_flags", &self.vm_flags)
            .finish_non_exhaustive()
    }
}

/// What the page faults of a file's mappings may do beyond the one page
/// ([`FileOps::mmap_fault_policy`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MmapFaultPolicy {
    /// How many pages one fault brings in, a power of two: those of the aligned
    /// window around it that the mapping and the file have.
    pub around: u64,
    /// Whether a process may be killed to get memory for the page. If not, a
    /// fault that finds none waits for reclaim and is tried again.
    pub kill: bool,
}

impl Default for MmapFaultPolicy {
    fn default() -> Self {
        Self {
            around: 1,
            kill: true,
        }
    }
}

/// A driver `f_op->mmap` that clears `VM_MAYWRITE | VM_MAYEXEC` on a
/// `MAP_PRIVATE` VMA and `remap_pfn_range`s its own pages into it
/// (`VM_PFNMAP | VM_DONTEXPAND`), as `xe_oa_mmap` does for the OA buffer.
/// See [`FileOps::mmap_private_pfn`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PrivatePfnMap {
    /// `VM_DONTCOPY`: a fork child does not inherit the mapping
    /// (`mm/mmap.c::dup_mmap`).
    pub dont_copy: bool,
}

/// The `vm_flags` a driver's `f_op->mmap` sets on a `MAP_SHARED` VMA of
/// [`FileOps::mmap_backing`], and whether its `vm_ops->may_split` refuses
/// every split. See [`FileOps::mmap_vm_flags`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MmapVmFlags {
    /// `VM_DONTCOPY`: a fork child does not inherit the mapping
    /// (`mm/mmap.c::dup_mmap`).
    pub dont_copy: bool,
    /// `VM_DONTDUMP`: a core dump leaves the mapping's contents out, whatever
    /// `coredump_filter` says (`fs/coredump.c::vma_dump_size`).
    pub dont_dump: bool,
    /// `VM_DONTEXPAND`: `mremap` may not grow the mapping (`EFAULT`) nor
    /// keep it with `MREMAP_DONTUNMAP` (`EINVAL`) (`mm/mremap.c::check_prep_vma`).
    pub dont_expand: bool,
    /// `vm_ops->may_split` refusing every address: `munmap`, `mprotect`,
    /// `mremap`, `madvise`, `mbind`, `mseal` or a `MAP_FIXED` mapping that
    /// would cut the mapping in two fails with `EINVAL` (`mm/vma.c::__split_vma`,
    /// `mm/mremap.c::prep_move_vma`).
    pub no_split: bool,
    /// `VM_IO`: no `get_user_pages` (`mm/gup.c::check_vma_flags`, `-EFAULT`),
    /// so no shared futex key, no `MADV_POPULATE_*` (`EINVAL`), and no remote
    /// access past it (`mm/memory.c::__access_remote_vm`); never mlocked
    /// (`VM_SPECIAL`); left out of a core dump (`fs/coredump.c::vma_dump_size`).
    pub io: bool,
    /// `VM_PFNMAP`: what [`Self::io`] does for `get_user_pages`, and also no
    /// `MADV_DONTNEED`, `MADV_FREE`, `MADV_COLD` or `MADV_PAGEOUT`
    /// (`mm/madvise.c::madvise_dontneed_free_valid_vma`,
    /// `can_madv_lru_vma`, `EINVAL`), and no growth by `mremap`
    /// (`mm/mremap.c::check_prep_vma`, as [`Self::dont_expand`]).
    pub pfn_map: bool,
    /// Not a flag of `vm_flags`: [`FileOps::chooses_mmap_address`] of the file, for any
    /// kind of mapping. `mremap` does not move it together with others (`EFAULT`,
    /// `mm/mremap.c::vma_multi_allowed`).
    pub own_address: bool,
}

impl MmapVmFlags {
    /// `check_vma_flags`'s `VM_IO | VM_PFNMAP`: whether `get_user_pages`
    /// refuses the mapping.
    pub fn refuses_gup(&self) -> bool {
        self.io || self.pfn_map
    }
}

impl From<CapError> for FsError {
    /// Cap-side errors collapse to `PermissionDenied` at the FS layer.
    /// Spec §4: a revoked mount cap should refuse further access via
    /// that path. The distinction between `Revoked` and `RightsTooWeak`
    /// is preserved at the cap layer; FS callers only need "no".
    fn from(_: CapError) -> Self {
        FsError::PermissionDenied
    }
}

// ── Async trait future alias ───────────────────────────────────────
//
// `dyn FileOps`/`dyn DirOps` cannot host `impl Future`-returning
// methods (not object-safe), so we surface the same `Pin<Box<dyn …>>`
// shape `drivers/` uses for `DriverFuture<'a>`. Wave-N may swap to
// `async-trait`-style return-position-impl-trait once stabilised.

/// Future returned by every async file/dir op.
///
/// Implementations which return `Poll::Pending` must retain the supplied
/// waker (or register it with the lower async primitive they await) and wake
/// it after publishing completion, failure, disconnect, or newly available
/// capacity. A filesystem future must not self-wake merely to request polling.
pub type FsFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, FsError>> + Send + 'a>>;

/// Result of an asynchronous filesystem-backed ioctl.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FsIoctlReply {
    pub result: i32,
    pub output: Vec<u8>,
}

/// A driver's hold on one process's address space ([`IoctlContext::remote_mm`],
/// Linux `mmgrab`), usable outside that process's syscalls. It keeps the
/// address space's identity, not its memory: once the address space has no
/// user left (`mmget_not_zero` fails) every pin is `BadAddress`.
pub trait RemoteMm: Send + Sync + core::fmt::Debug {
    /// [`IoctlContext::pin_user_pages`] in the held address space, faulting
    /// pages in and resolving COW there (`get_user_pages_remote`).
    fn pin_user_pages(
        &self,
        address: u64,
        pages: u64,
        writable: bool,
    ) -> Result<Vec<narf_memory::address_space::UserPagePin>, FsError>;
    /// [`IoctlContext::mmu_interval_notifier`] in the held address space.
    fn mmu_interval_notifier(
        &self,
        address: u64,
        length: u64,
        ops: Arc<dyn narf_memory::mmu_notifier::MmuIntervalNotifierOps>,
    ) -> Result<narf_memory::mmu_notifier::MmuIntervalNotifier, FsError>;
    /// [`narf_memory::AddressSpace::identity`] of the held address space.
    fn identity(&self) -> u64;
}

/// The network namespace of an ioctl's or an open's caller
/// ([`IoctlContext::net_ns`]), kept by a file that belongs to it (Linux
/// `get_net(current->nsproxy->net_ns)`).
pub trait NetNs: Send + Sync + core::fmt::Debug {
    /// Its id in the network layer; 0 is the initial namespace.
    fn id(&self) -> u64;
    /// Linux `ns_capable(net->user_ns, cap)` for the task that is calling
    /// now, which need not be the one that opened the file.
    fn capable(&self, cap: u32) -> bool;
}

/// `read(2)` and `write(2)` of a file whose requests hold pointers to other
/// memory of the caller's, like `/dev/sg*`: it gets the caller's buffer as it
/// is, and the memory through `context`. Both return a count, or an errno;
/// `EAGAIN` from `read_user` has a blocking caller wait for `POLL_IN` or
/// `POLL_HUP` and read again. Only a caller with the credential that opened the
/// file gets here: one that was handed the descriptor is refused with `EPERM`,
/// or it could be made to name memory of a program with more privilege.
pub trait UserIo {
    fn read_user(&self, buf: u64, count: usize, context: &dyn IoctlContext) -> Result<u64, i64>;
    fn write_user(&self, buf: u64, count: usize, context: &dyn IoctlContext) -> Result<u64, i64>;
}

/// Copies the part of a message that begins at an offset, for
/// [`MessageOps::write_message`].
pub type MessageFetch<'a> = dyn FnMut(usize, &mut [u8]) -> Result<(), FsError> + 'a;

/// Whether the waiter `id` of [`FileOps::arm_readiness_persistent`] is a
/// subscription of `O_ASYNC`. A file that keeps a list for signals alone
/// (`struct fasync_struct`) tells those from poll and epoll waiters by it.
#[must_use]
pub const fn is_fasync_waiter_id(id: u64) -> bool {
    // Task waiters have small ids, and epoll bit 63.
    id >> 62 == 1
}

/// Puts the part of a message that begins at an offset into the caller's
/// buffer, for [`MessageOps::read_message`].
pub type MessageCopy<'a> = dyn FnMut(usize, &[u8]) -> Result<(), FsError> + 'a;

/// `read(2)` and `write(2)` of a device that passes whole messages, one in each
/// call, like `/dev/fuse`. The syscall layer cuts nothing up on the way and
/// fills no buffer for a message longer than the next one.
pub trait MessageOps {
    /// Give the next message of at most `max` bytes, the length of the caller's
    /// buffer, to `copy`, whole or in parts, and return its length.
    /// `WouldBlock` has a blocking caller wait for `POLL_IN` or `POLL_HUP`.
    fn read_message(&self, max: usize, copy: &mut MessageCopy<'_>) -> Result<usize, FsError>;

    /// Take a message of `len` bytes whole, or refuse it. `fetch` copies the
    /// part of it that begins at its first argument. A device looks at the front
    /// before it finds room for the rest.
    fn write_message(&self, len: usize, fetch: &mut MessageFetch<'_>) -> Result<usize, FsError>;

    /// [`Self::write_message`] for a `writev(2)`, whose buffers have the lengths
    /// `parts`. Few devices care how the caller laid the message out.
    fn write_message_parts(
        &self,
        parts: &[usize],
        fetch: &mut MessageFetch<'_>,
    ) -> Result<usize, FsError> {
        self.write_message(parts.iter().sum(), fetch)
    }
}

/// Fault-contained userspace access for device ioctls, including nested
/// pointers. Implemented by the syscall boundary; devices never dereference
/// process addresses. The context is valid only during the calling syscall.
pub trait IoctlContext: Sync {
    fn read(&self, address: u64, destination: &mut [u8]) -> Result<(), FsError>;
    fn write(&self, address: u64, source: &[u8]) -> Result<(), FsError>;
    /// Atomic aligned user-fence access; byte-copy implementations must not
    /// silently substitute a potentially torn qword. The syscall boundary
    /// validates the range and contains faults on concurrent unmaps.
    fn read_u64_acquire(&self, _address: u64) -> Result<u64, FsError> {
        Err(FsError::Unsupported)
    }
    fn write_u64_release(&self, _address: u64, _value: u64) -> Result<(), FsError> {
        Err(FsError::Unsupported)
    }
    fn nonblocking(&self) -> bool;
    /// Linux `in_compat_syscall()`: the caller has the layouts of the 32-bit
    /// ABI, for a driver that tells them apart by the number of the request.
    fn in_compat_syscall(&self) -> bool {
        false
    }
    /// Linux `file->f_mode & FMODE_WRITE` for the descriptor the ioctl
    /// arrived on (e.g. `ptp_ioctl` refuses EXTTS / PEROUT / PPS / pin
    /// changes on a read-only fd with -EACCES). Fail-closed default.
    fn writable(&self) -> bool {
        false
    }
    /// Linux `mnt_want_write_file`: whether the mount that the descriptor was
    /// opened on takes changes (`ReadOnly`). It is known for the ioctls that
    /// filesystems share (type `'f'`) and those of Btrfs; a context without a
    /// mount refuses nothing.
    fn want_write(&self) -> Result<(), FsError> {
        Ok(())
    }
    /// Linux `capable(cap)` for the calling task. Fail-closed default.
    fn capable(&self, _cap: u32) -> bool {
        false
    }
    /// Linux `current_fsuid()` of the calling task: the user an fscrypt v2
    /// key claim is recorded for. `None` when the context has no task
    /// credentials (no claim then matches).
    fn fsuid(&self) -> Option<u32> {
        None
    }
    /// Linux `current_euid()`, as an id of the initial user namespace. `None`
    /// when the context has no task credentials.
    fn euid(&self) -> Option<u32> {
        None
    }
    /// Linux `current_uid()`, as an id of the initial user namespace: the user
    /// that `current_user()` counts for. `None` when the context has no task
    /// credentials.
    fn uid(&self) -> Option<u32> {
        None
    }
    /// Linux `in_egroup_p(gid)`: `gid` is the caller's effective group or
    /// one of its supplementary groups. Fail-closed default.
    fn in_egroup(&self, _gid: u32) -> bool {
        false
    }
    /// Linux `make_kuid(current_user_ns(), uid)`: the caller's `uid` as an
    /// id of the initial user namespace; `None` for one with no mapping.
    fn make_kuid(&self, _uid: u32) -> Option<u32> {
        None
    }
    /// Linux `make_kgid(current_user_ns(), gid)`; see [`Self::make_kuid`].
    fn make_kgid(&self, _gid: u32) -> Option<u32> {
        None
    }
    /// The calling task's network namespace. `None` when the context has no
    /// task.
    fn net_ns(&self) -> Option<Arc<dyn NetNs>> {
        None
    }
    /// The network namespace that the network layer calls `id`. `None` when
    /// there is none.
    fn net_ns_by_id(&self, _id: u64) -> Option<Arc<dyn NetNs>> {
        None
    }
    /// Linux `open_related_ns(&net->ns, get_net_ns)`: a new descriptor, with
    /// `O_CLOEXEC`, of the network namespace that the network layer calls
    /// `id`. Who may have it is the driver's question.
    fn install_net_ns(&self, _id: u64) -> Result<i32, FsError> {
        Err(FsError::OperationNotSupported)
    }
    /// Linux `inode_owner_or_capable(idmap, inode)` for an inode owned by
    /// `uid`/`gid`: the caller's fsuid owns it, or it holds `CAP_FOWNER`
    /// over it. Fail-closed default.
    fn inode_owner_or_capable(&self, _uid: u32, _gid: u32) -> bool {
        false
    }
    /// GUP-style lifetime holds on `pages` resident pages from `address` in
    /// the calling process: every page is faulted in and its private COW copy
    /// is resolved first, so the pins name the frames the caller writes now.
    /// Pins are snapshots. A later munmap or remap does not move them, and
    /// nothing is freed under them. Unmapped or
    /// unreadable pages are `BadAddress`; a write pin over a read-only mapping
    /// is `OperationNotPermitted` (hmm_range_fault's -EPERM). Device/PFN
    /// mappings are refused. All-or-nothing: an error releases every pin.
    fn pin_user_pages(
        &self,
        _address: u64,
        _pages: u64,
        _writable: bool,
    ) -> Result<Vec<narf_memory::address_space::UserPagePin>, FsError> {
        Err(FsError::Unsupported)
    }
    /// Linux `mmu_interval_notifier_insert(current->mm, ...)`: watch
    /// `[address, address + length)` of the calling process's address space.
    /// A driver that mirrors user memory into a device inserts before
    /// pinning and brackets every [`Self::pin_user_pages`] with the
    /// interval's `read_begin`/`read_retry`. A range that cannot be mapped is
    /// `BadAddress`, as the pin over it would be. The default has no address
    /// space.
    fn mmu_interval_notifier(
        &self,
        _address: u64,
        _length: u64,
        _ops: Arc<dyn narf_memory::mmu_notifier::MmuIntervalNotifierOps>,
    ) -> Result<narf_memory::mmu_notifier::MmuIntervalNotifier, FsError> {
        Err(FsError::Unsupported)
    }
    /// [`narf_memory::AddressSpace::identity`] of the calling process's
    /// address space, so a driver can tell whether the caller may re-collect
    /// a range another process registered. `None` without one.
    fn address_space_identity(&self) -> Option<u64> {
        None
    }
    /// The first address in `[start, end)` where the calling process has
    /// anything mapped (Linux `drm_gpusvm_find_vma_start`). The default has no
    /// address space.
    fn next_mapped(&self, _start: u64, _end: u64) -> Option<u64> {
        None
    }
    /// Linux `mmgrab(current->mm)` for a driver that mirrors the calling
    /// process's address space into a device (`drm_gpusvm_init`'s
    /// `gpusvm->mm`): a hold that pins and watches that address space later
    /// from any context, as a GPU page-fault worker does. The default has no
    /// address space.
    fn remote_mm(&self) -> Option<Arc<dyn RemoteMm>> {
        None
    }
    /// Resolve a descriptor in the calling process without exposing its table
    /// to a driver. The retained open description also handles dup/fork.
    fn file(&self, _fd: i32) -> Result<TcbArc<dyn FileOps>, FsError> {
        Err(FsError::BadFd)
    }
    /// [`Self::file`], with what a driver needs that keeps the file for
    /// longer than the call. All of it comes from one look at the table.
    /// Fail-closed default: not for writing.
    fn file_opened(&self, fd: i32) -> Result<OpenedFile, FsError> {
        Ok(OpenedFile {
            file: self.file(fd)?,
            writable: false,
            description: None,
        })
    }
    fn process_id(&self) -> u32 {
        0
    }
    /// Install `file` as a fresh descriptor in the calling process's fd table,
    /// returning its number. `cloexec` requests `O_CLOEXEC`. Only the syscall
    /// layer (which owns the table) can honour this; drivers use it to hand an
    /// fd back from an ioctl — e.g. `VIDIOC_EXPBUF`'s dma-buf export, mirroring
    /// DRM PRIME. The descriptor is `O_RDONLY`; use
    /// [`Self::install_file_flags`] when the installed file needs another
    /// access mode (a KVM VM/vCPU fd is `O_RDWR | O_CLOEXEC` in Linux,
    /// `anon_inode_getfd` in `virt/kvm/kvm_main.c`). A full table is
    /// [`FsError::TooManyOpenFiles`] (`EMFILE`), never `ENOMEM`. The default
    /// is unsupported.
    fn install_file(&self, _file: TcbArc<dyn FileOps>, _cloexec: bool) -> Result<i32, FsError> {
        Err(FsError::Unsupported)
    }
    /// Reserve the lowest free descriptor number in the calling process's
    /// fd table without publishing a file — Linux `get_unused_fd_flags`.
    /// `cloexec` is the `O_CLOEXEC` the descriptor will carry once
    /// installed. A full table (lowest free at or past `RLIMIT_NOFILE`)
    /// is [`FsError::TooManyOpenFiles`] (`EMFILE`).
    ///
    /// This is the ordering fd-creating ioctls want: reserve first, so
    /// `EMFILE` is reported before any object is created; create the
    /// object; then [`ReservedFd::install`] publishes it at the reserved
    /// number (`fd_install`). Dropping the reservation without installing
    /// is `put_unused_fd`: the number is released for lowest-free reuse
    /// and nothing was ever visible to the caller, so a failure between
    /// reserve and install (object creation, a copy-out of the number)
    /// leaves the table exactly as it was. The default is unsupported.
    fn reserve_fd(&self, _cloexec: bool) -> Result<Box<dyn ReservedFd>, FsError> {
        Err(FsError::Unsupported)
    }
    /// [`Self::install_file`] with the installed descriptor's status
    /// flags (`F_GETFL`): an access mode ([`INSTALL_O_RDONLY`] /
    /// [`INSTALL_O_WRONLY`] / [`INSTALL_O_RDWR`]) plus optionally
    /// [`INSTALL_O_NONBLOCK`] / [`INSTALL_O_APPEND`]. Any other bit is
    /// `EINVAL` — the flags are kernel-chosen (Linux
    /// `anon_inode_getfd(name, fops, priv, flags)`), so a stray
    /// `O_PATH`/`O_CREAT` is a driver bug, not a user error to honour.
    /// The default composes [`Self::reserve_fd`] + [`ReservedFd::install`],
    /// so a context that implements only the reservation gets the
    /// one-step form with the same `EMFILE` and rollback semantics.
    fn install_file_flags(
        &self,
        file: TcbArc<dyn FileOps>,
        cloexec: bool,
        status_flags: u32,
    ) -> Result<i32, FsError> {
        validate_install_status_flags(status_flags)?;
        self.reserve_fd(cloexec)?.install(file, status_flags)
    }
    /// Linux `sync_file_get_fence(fd)` followed by `dma_fence_unwrap`: the
    /// leaf fences of the sync_file open at `fd`, or `None` when `fd` is not
    /// an open descriptor or names a file of another type (Linux folds both
    /// into one `NULL`). The sync_file type belongs to the syscall layer;
    /// drivers reach it only through this context.
    fn sync_file_fences(&self, _fd: i32) -> Option<Vec<TcbArc<dyn DrmFence>>> {
        None
    }
    /// Mint and install an `O_CLOEXEC` sync_file holding `fences`, exactly as
    /// Linux `dma_buf_export_sync_file` composes `get_unused_fd_flags`,
    /// `dma_resv_get_singleton`, `sync_file_create`, `copy_to_user` and
    /// `fd_install`:
    ///
    /// * the descriptor is reserved first ([`InstallFdError::NoDescriptor`]
    ///   is `EMFILE`);
    /// * no fence is Linux's signalled `dma_fence_get_stub()`, one fence is
    ///   that fence, several become one `dma_fence_array` container;
    /// * `report` receives the reserved number and copies it out to the
    ///   caller; its failure releases the reservation and nothing is
    ///   installed ([`InstallFdError::Report`]).
    fn install_sync_file(
        &self,
        _fences: Vec<TcbArc<dyn DrmFence>>,
        _report: &mut dyn FnMut(i32) -> Result<(), FsError>,
    ) -> Result<i32, InstallFdError> {
        Err(InstallFdError::Report(FsError::Unsupported))
    }
    /// Linux's interruptible wait returning `-ERESTARTSYS`: arrange for the
    /// calling syscall to park (waking on any wake, or after `repoll_ns`)
    /// and then re-execute from its original arguments. A signal delivered
    /// over the parked syscall restarts it under `SA_RESTART` and completes
    /// it with `-EINTR` otherwise (`handle_signal`).
    ///
    /// `true` means the restart is arranged: the driver must return
    /// `Err(FsError::WouldBlock)` having caused no side effect, so the
    /// re-execution is idempotent. `false` means there is no executor to
    /// park on (a kernel-test caller) and the driver waits synchronously.
    fn restart_after(&self, _repoll_ns: u64) -> bool {
        false
    }

    /// Arm a driver completion hint for this interruptible ioctl restart.
    /// The hint is optional, its result is advisory, and the original ioctl
    /// rechecks its condition. Callers retain a bounded timer for lost IRQs
    /// and providers without a wake source. Dropping the future disarms it.
    fn restart_on(
        &self,
        repoll_ns: u64,
        _make_hint: &mut dyn FnMut() -> Option<FsFuture<'static, bool>>,
    ) -> bool {
        self.restart_after(repoll_ns)
    }
}

/// An open file of the calling process, as `fget` gives one to a driver
/// ([`IoctlContext::file_opened`]).
pub struct OpenedFile {
    pub file: TcbArc<dyn FileOps>,
    /// It is open for writing (Linux `file->f_mode & FMODE_WRITE`).
    pub writable: bool,
    /// The open file description (`struct file`). Whoever keeps `file` keeps
    /// this too, for it holds the mount that the file is on, and lets go of
    /// it after `file`.
    pub description: Option<Arc<dyn core::any::Any + Send + Sync>>,
}

impl fmt::Debug for OpenedFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenedFile")
            .field("writable", &self.writable)
            .finish_non_exhaustive()
    }
}

/// Failure of [`IoctlContext::install_sync_file`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallFdError {
    /// `get_unused_fd_flags` failed: the table is at `RLIMIT_NOFILE` (`EMFILE`).
    NoDescriptor,
    /// The `report` callback failed (normally `EFAULT`); nothing was installed.
    Report(FsError),
}

impl From<InstallFdError> for FsError {
    fn from(error: InstallFdError) -> Self {
        match error {
            InstallFdError::NoDescriptor => FsError::TooManyOpenFiles,
            InstallFdError::Report(error) => error,
        }
    }
}

/// Status-flag bits a driver may request for a descriptor it installs
/// through [`IoctlContext::install_file_flags`] / [`ReservedFd::install`].
/// Values are the generic Linux `O_*` encodings (`asm-generic/fcntl.h`),
/// the same ones the syscall layer stores in an open file description.
pub const INSTALL_O_RDONLY: u32 = 0o0;
/// See [`INSTALL_O_RDONLY`].
pub const INSTALL_O_WRONLY: u32 = 0o1;
/// See [`INSTALL_O_RDONLY`]. KVM VM/vCPU fds and most anon-inode fds
/// that answer ioctls in both directions are installed `O_RDWR`.
pub const INSTALL_O_RDWR: u32 = 0o2;
/// Access-mode mask (`O_ACCMODE`).
pub const INSTALL_O_ACCMODE: u32 = 0o3;
/// See [`INSTALL_O_RDONLY`].
pub const INSTALL_O_NONBLOCK: u32 = 0o4000;
/// See [`INSTALL_O_RDONLY`].
pub const INSTALL_O_APPEND: u32 = 0o2000;

/// Reject status flags outside the installable set. Access mode 3 is
/// not a Linux access mode (`O_ACCMODE` values are 0, 1, 2; 3 is the
/// internal `FMODE_EXEC` encoding on some arches and never a valid
/// `f_flags` access mode), and creation/path bits (`O_CREAT`,
/// `O_PATH`, `O_CLOEXEC` — the last is the separate `cloexec`
/// argument) have no meaning for a file the kernel just minted.
pub fn validate_install_status_flags(status_flags: u32) -> Result<(), FsError> {
    const ALLOWED: u32 = INSTALL_O_ACCMODE | INSTALL_O_NONBLOCK | INSTALL_O_APPEND;
    if status_flags & !ALLOWED != 0 || status_flags & INSTALL_O_ACCMODE == INSTALL_O_ACCMODE {
        return Err(FsError::InvalidData);
    }
    Ok(())
}

/// A descriptor number reserved by [`IoctlContext::reserve_fd`] (Linux
/// `get_unused_fd_flags`), not yet published. The number is invisible
/// to the caller — `get`/`/proc/<pid>/fd`/`fork` do not see it — but
/// concurrent allocations skip it, so the lowest-free number the
/// caller eventually receives is the one reserved here.
///
/// Dropping without installing is `put_unused_fd`: the number returns
/// to the free pool and is the next lowest-free candidate again.
pub trait ReservedFd: Send + core::fmt::Debug {
    /// The reserved descriptor number, for ioctls that copy it out to
    /// the caller before `fd_install` (Linux `dma_buf_export_sync_file`
    /// ordering: reserve, copy out, install only on success).
    fn fd(&self) -> i32;
    /// Publish `file` at the reserved number (`fd_install`) with the
    /// given status flags (see [`IoctlContext::install_file_flags`]),
    /// returning the number. On error nothing is installed and the
    /// reservation is released with the guard.
    fn install(
        self: Box<Self>,
        file: TcbArc<dyn FileOps>,
        status_flags: u32,
    ) -> Result<i32, FsError>;
}

/// Filesystem-native quota inheritance requested while creating a snapshot.
/// The five limit words use Linux qgroup order: flags, max referenced,
/// max exclusive, reserved referenced, reserved exclusive.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FsQuotaInherit {
    pub flags: u64,
    pub parents: Vec<u64>,
    pub limit: [u64; 5],
}

/// What a new directory, the root of a new subvolume too, is born with, worked
/// out by the syscall layer (`inode_init_owner`, `posix_acl_create`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct NewDirAttrs {
    pub perms: u16,
    pub uid: u32,
    pub gid: u32,
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct FsStatxTimestamp {
    pub seconds: i64,
    pub nanoseconds: u32,
}

/// Rich Linux statx metadata supplied by filesystems which preserve it.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct FsStatx {
    pub mask: u32,
    pub block_size: u32,
    pub attributes: u64,
    pub attributes_mask: u64,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub mode: u16,
    pub ino: u64,
    pub size: u64,
    pub blocks: u64,
    pub atime: FsStatxTimestamp,
    pub btime: FsStatxTimestamp,
    pub ctime: FsStatxTimestamp,
    pub mtime: FsStatxTimestamp,
    pub rdev_major: u32,
    pub rdev_minor: u32,
    pub dev_major: u32,
    pub dev_minor: u32,
}

// ── Directory entry ────────────────────────────────────────────────

/// One entry returned by `DirOps::iter`. Stage 3 keeps the name as
/// `&'static str` because the only producer is the initramfs (whose
/// names live in the `&'static [u8]` archive). Stage 4 will widen this
/// to an owned `String` once persistent FSes appear.
/// `Clone` but not `Copy`: the name may own its storage. Entries are
/// built once per readdir and consumed, so the copies this used to permit
/// were never load-bearing.
#[derive(Clone, Debug)]
pub struct DirEntry {
    /// The entry's name.
    ///
    /// `Cow` rather than `&'static str`, which is what this was. A
    /// directory whose entries are computed — the procfs pid list,
    /// `/proc/<pid>/fd`, `/proc/<pid>/task` — cannot produce a `'static`
    /// name without leaking one, and that is exactly what every such
    /// directory did: `Box::leak`, once per entry, once per readdir,
    /// never freed.
    ///
    /// Borrowed covers the ~100 sites that name an entry with a literal,
    /// so the common case still allocates nothing; owned covers the
    /// computed ones and is freed with the entry.
    pub name: alloc::borrow::Cow<'static, str>,
    pub file_type: FileType,
}

// ── Directory positions (Linux `dir_context::pos`, `d_off`) ────────

/// Position of `.`: `dir_emit_dots` emits it at 0.
pub const DIR_POS_DOT: u64 = 0;
/// Position of `..`: `dir_emit_dots` emits it at 1.
pub const DIR_POS_DOTDOT: u64 = 1;
/// The position [`DirOps::readdir_async`] is first called with: the
/// filesystem's first entry. `dir_emit_dots` leaves `ctx->pos` here.
pub const DIR_POS_FIRST: u64 = 2;
/// The largest directory position: `loff_t` is signed, `lseek` refuses a
/// negative offset and `getdents` reports `d_off` as one (Linux `LLONG_MAX`).
pub const DIR_POS_MAX: u64 = i64::MAX as u64;

/// One entry of a positioned directory read — what a Linux filesystem's
/// `->iterate_shared` passes `dir_emit`, plus where the listing resumes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReaddirEntry {
    pub name: String,
    pub file_type: FileType,
    /// The position that continues the listing after this entry: the
    /// `ctx->pos` the filesystem leaves once it has emitted it, which
    /// `getdents` reports as the entry's `d_off` and stores in the file
    /// position. Resuming at it returns the entries that follow, whatever
    /// was added to or removed from the directory in between.
    pub next: u64,
}

/// [`DirOps::readdir_async`] for a directory that has no stable per-entry
/// positions: the `n`-th entry of [`DirOps::enumerate_async`] (or the
/// synchronous [`DirOps::enumerate`] when the async side answers
/// `Unsupported`) sits at `DIR_POS_FIRST + n`.
///
/// Correct for a directory whose entry set cannot change (a read-only
/// filesystem) and for synthetic ones listed from a fixed table; a mutable
/// directory needs its own positions — removing an entry the listing has
/// passed shifts every later ordinal down by one, and the next read skips
/// an entry.
pub async fn readdir_by_ordinal<D: DirOps + ?Sized>(
    dir: &D,
    pos: u64,
    max: usize,
) -> Result<Vec<ReaddirEntry>, FsError> {
    let Some(ordinal) = dir_ordinal(pos) else {
        return Ok(Vec::new());
    };
    let entries = match dir.enumerate_async(ordinal, max).await {
        Err(FsError::Unsupported) => dir.enumerate(ordinal, max),
        other => other?,
    };
    Ok(entries_from_ordinal(ordinal, entries))
}

/// The ordinal that [`readdir_by_ordinal`] lists from at position `pos`;
/// `None` past the last position.
pub fn dir_ordinal(pos: u64) -> Option<usize> {
    let first = pos.max(DIR_POS_FIRST);
    (first < DIR_POS_MAX).then(|| usize::try_from(first - DIR_POS_FIRST).unwrap_or(usize::MAX))
}

/// `entries`, the first of them the `ordinal`-th of its directory, with the
/// positions of [`readdir_by_ordinal`].
pub fn entries_from_ordinal(ordinal: usize, entries: Vec<(String, FileType)>) -> Vec<ReaddirEntry> {
    entries
        .into_iter()
        .zip(DIR_POS_FIRST + ordinal as u64 + 1..)
        .map(|((name, file_type), next)| ReaddirEntry {
            name,
            file_type,
            next: next.min(DIR_POS_MAX),
        })
        .collect()
}

/// What an open directory keeps between reads — Linux's `file->private_data`
/// for a directory: overlayfs's `ovl_dir_file` holds the merged listing it
/// serves positions from. One per open file description, shared by its
/// `dup`/`fork` aliases, empty until a filesystem's
/// [`DirOps::readdir_stream_async`] stores something in it.
///
/// Reads of one description are serialized by its position lock
/// (`fdget_pos`), so a filesystem replaces the state whole and never races
/// another read of the same open.
#[derive(Clone)]
pub struct DirStream {
    state: TcbArc<IrqSafeSpinLock<Option<TcbArc<dyn core::any::Any + Send + Sync>>>>,
}

impl Default for DirStream {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for DirStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DirStream")
            .field("set", &self.state.lock().is_some())
            .finish()
    }
}

impl DirStream {
    pub fn new() -> Self {
        Self {
            state: TcbArc::new(IrqSafeSpinLock::new(None)),
        }
    }

    /// The state the directory stored, if it is a `T`.
    pub fn get<T: core::any::Any + Send + Sync>(&self) -> Option<TcbArc<T>> {
        let state = self.state.lock().clone()?;
        state.downcast::<T>().ok()
    }

    /// Replace the stored state (`None` empties it).
    pub fn set<T: core::any::Any + Send + Sync>(&self, state: Option<TcbArc<T>>) {
        let state = state.map(|state| state as TcbArc<dyn core::any::Any + Send + Sync>);
        *self.state.lock() = state;
    }
}

/// The end of a kernfs directory: `kernfs_fop_readdir` leaves `ctx->pos`
/// at `INT_MAX` once it has emitted the last entry, and no name hashes there.
pub const KERNFS_DIR_POS_END: u64 = i32::MAX as u64;

/// Linux `kernfs_name_hash` for a name with no namespace tag: the
/// `full_name_hash` of the name with salt 0, cut to 31 bits, kept off 0 and 1
/// (`.` and `..`) and below `INT_MAX` (the end of the directory). It is the
/// directory position of the name in sysfs and cgroupfs. Bytes are taken
/// unsigned, as on arm64 (`char` is signed on x86_64, which only changes the
/// hash of non-ASCII names).
pub fn kernfs_name_hash(name: &str) -> u64 {
    // `init_name_hash(0)`, then `partial_name_hash` per byte.
    let hash = name.bytes().fold(0u64, |hash, c| {
        let c = u64::from(c);
        hash.wrapping_add(c << 4)
            .wrapping_add(c >> 4)
            .wrapping_mul(11)
    });
    // `end_name_hash`: `hash_long(hash, 32)` = `hash_64`.
    let hash = (hash.wrapping_mul(0x61C8_8646_80B5_83EB) >> 32) & 0x7fff_ffff;
    // Reserve 0, 1 and `INT_MAX`.
    if hash < DIR_POS_FIRST {
        hash + 2
    } else {
        hash.min(KERNFS_DIR_POS_END - 1)
    }
}

/// [`DirOps::readdir_async`] for a kernfs directory (sysfs, cgroupfs) —
/// Linux `kernfs_fop_readdir`. The entries are listed in order of
/// ([`kernfs_name_hash`], name), as the kernfs rbtree holds them, and an
/// entry's position is its hash: a read at `pos` starts with the first
/// entry whose hash is at least `pos`, each entry's `next` is the hash of
/// the one after it, and the last one's is [`KERNFS_DIR_POS_END`]. Removing
/// a name the reader has not reached, or one it has, moves no other name.
///
/// Linux also keeps the node it stopped at in `file->private_data`, which
/// tells apart names whose hashes collide; without it a read resumed inside
/// such a group starts again at its first name, so the group's names can be
/// returned twice, never skipped.
pub fn readdir_by_name_hash(
    entries: Vec<(String, FileType)>,
    pos: u64,
    max: usize,
) -> Vec<ReaddirEntry> {
    if pos >= KERNFS_DIR_POS_END {
        return Vec::new();
    }
    let mut hashed: Vec<(u64, String, FileType)> = entries
        .into_iter()
        .map(|(name, file_type)| (kernfs_name_hash(&name), name, file_type))
        .collect();
    hashed.sort_unstable_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
    let start = hashed.partition_point(|entry| entry.0 < pos);
    let nexts: Vec<u64> = hashed
        .iter()
        .skip(start + 1)
        .map(|entry| entry.0)
        .chain(core::iter::once(KERNFS_DIR_POS_END))
        .take(max)
        .collect();
    hashed
        .into_iter()
        .skip(start)
        .zip(nexts)
        .map(|((_, name, file_type), next)| ReaddirEntry {
            name,
            file_type,
            next,
        })
        .collect()
}

// ── FileOps / DirOps ───────────────────────────────────────────────

/// Driver-owned completion primitive exposed through a DRM `sync_file`.
///
/// The VFS/syscall layer owns descriptors and poll integration, while the DRM
/// driver owns the hardware completion mechanism. Sharing this object keeps
/// one exact submission attached to the fd even when later EXECBUFFER calls
/// on the same DRM open produce newer fences.
pub trait DrmFence: Send + Sync {
    fn is_signalled(&self) -> bool;

    /// Optional cancellable wake on device progress. A wake (including an
    /// error or timeout) is a hint to recheck the actual fence status.
    /// `this` is the caller's own arena reference to this fence: a
    /// `TcbArc<Self>` receiver would break dyn compatibility (only
    /// `Arc<Self>` is special-cased), so the owned reference is passed
    /// explicitly for implementations that must keep the fence alive.
    fn completion_hint(
        &self,
        _this: &TcbArc<dyn DrmFence>,
        _deadline_ns: u64,
    ) -> Option<FsFuture<'static, bool>> {
        None
    }

    /// Linux `dma_fence_get_status`: zero while pending, one on successful
    /// completion, or a negative errno on terminal failure. A failed fence
    /// is signalled too: poll/wait wakes, while FILE_INFO preserves the error.
    fn status(&self) -> i32 {
        i32::from(self.is_signalled())
    }
    fn wait(&self, timeout_ms: u64) -> bool;

    /// Ready for an i915 EXEC_FENCE_SUBMIT dependency. Native Intel fences
    /// may report scheduling admission before terminal completion; foreign
    /// fences conservatively wait for completion, as Linux i915 does.
    /// A terminal failure also satisfies the dependency. This never implies
    /// readiness for CPU access, resource reclamation, or ordinary fence waits.
    fn is_submit_ready(&self) -> bool {
        self.is_signalled()
    }

    /// Driver-private execution context used to elide a self-dependency wait:
    /// work submitted later to the same ordered ring already depends on this
    /// fence. Foreign contexts return a different key (or `None`) and wait.
    /// It is also Linux `dma_fence.context`: fences of one context are
    /// ordered by [`DrmFence::seqno`], which `dma_fence_unwrap_merge` and
    /// `dma_resv_add_fence` use to keep only the latest per context.
    fn context(&self) -> Option<u64> {
        None
    }

    /// Linux `dma_fence.seqno` within [`DrmFence::context`].
    fn seqno(&self) -> u64 {
        0
    }

    /// Linux `dma_fence_ops.get_driver_name`, which `SYNC_IOC_FILE_INFO`
    /// reports while the fence is unsignalled.
    fn driver_name(&self) -> &str {
        "narf"
    }

    /// Linux `dma_fence_ops.get_timeline_name`.
    fn timeline_name(&self) -> &str {
        "narf"
    }

    /// The submitter a scheduler fence belongs to (Linux
    /// `amdgpu_sync_get_owner`: the job's VM), so implicit sync can skip a
    /// client's own work (`AMDGPU_SYNC_NE_OWNER`). `None`: no owner, always
    /// waited for.
    fn owner(&self) -> Option<u64> {
        None
    }

    /// Linux `dma_fence.timestamp`: the `CLOCK_MONOTONIC` ns at which the
    /// fence signalled, when the driver recorded it. `None` lets a sync_file
    /// report the first instant it observed the signalled state instead.
    fn timestamp_ns(&self) -> Option<u64> {
        None
    }
}

/// Status of the retained open file description for one read invocation.
/// The syscall boundary snapshots current shared status flags; implementations
/// must not cache this value in the file or in a numeric descriptor.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReadOptions {
    pub nonblocking: bool,
}

/// Per-write options (`kiocb` flags): RWF_DSYNC / RWF_SYNC, and O_NONBLOCK of the open
/// description.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WriteOptions {
    pub sync_data: bool,
    pub sync_full: bool,
    pub nonblocking: bool,
}

/// Per-file async op surface. Methods take `&self` because a file
/// node may be looked up concurrently from multiple tasks; per-file
/// state (e.g. an offset cursor) lives in the *handle*, not here.
/// The most bytes one [`FileOps::read_now`] or [`FileOps::write_now`] moves.
pub const SYNC_IO_MAX: usize = 64;

pub trait FileOps: Send + Sync {
    /// Whether what it says goes by the PID namespace of its proc filesystem
    /// ([`procfs::view`]).
    fn shows_processes(&self) -> bool {
        false
    }

    /// Whether the filesystem has charged a memory cgroup for the inode by itself. If not,
    /// who looks the file up pays for this object while a name of it is cached.
    fn inode_is_charged(&self) -> bool {
        false
    }

    /// This file without the ID mapping of the mount it was reached through
    /// ([`idmap`]); `None` where there is none.
    fn unmapped(&self) -> Option<TcbArc<dyn FileOps>> {
        None
    }

    /// [`DirOps::admits_caller`] for a file.
    fn admits_caller(&self) -> bool {
        true
    }

    /// [`Self::refresh_attrs`] ahead of a check of the mode: only what that goes by
    /// has to hold (`fuse_perm_getattr`).
    fn refresh_mode<'a>(&'a self) -> Option<FsFuture<'a, ()>> {
        self.attrs_due(STATX_BASIC_STATS, StatSync::AsStat)
            .then(|| self.refresh_attrs())
    }

    /// Whether a change of the owner or the mode is for the filesystem's server
    /// to allow, which gets it with the caller's ids, and not for the VFS
    /// (`ATTR_FORCE` in `fuse_setattr`). Such a file may also be executed as
    /// soon as one execute bit is set (`fuse_permission`). For a directory
    /// [`DirOps::mode_check`] says so.
    fn setattr_forced(&self) -> bool {
        false
    }

    /// [`DirOps::access_acl_present`] for a file.
    fn access_acl_present(&self) -> Option<bool> {
        None
    }

    /// Signal an eventfd from a kernel producer, including the overflow
    /// sentinel reserved to kernel signals. Other file types return false.
    fn signal_eventfd(&self) -> bool {
        false
    }

    /// Retained PHC identity for dynamic clock fds; ordinary files have none.
    fn hardware_clock(&self) -> Option<Arc<dyn narf_time::phc::HardwareClock>> {
        None
    }
    /// The registered PHC behind a dynamic clock fd with its registry
    /// state (Linux `struct ptp_clock`: the dialed frequency
    /// `clock_adjtime` reads back). `None` for every other file.
    fn ptp_clock(&self) -> Option<narf_time::phc::ClockHandle> {
        None
    }
    /// Read up to `buf.len()` bytes starting at `offset`. Short reads
    /// (returning `< buf.len()`) signify EOF on Stage-3 in-memory
    /// FSes; Stage 4 disk-backed FSes may also short-read on a torn
    /// page boundary and the caller is expected to loop.
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize>;

    /// Read using this invocation's open-description status. Ordinary files
    /// retain their existing read behavior. Streams whose blocking threshold
    /// differs from their nonblocking availability override this hook; wrappers
    /// that forward such streams must forward the options unchanged.
    fn read_with_options<'a>(
        &'a self,
        offset: u64,
        buf: &'a mut [u8],
        _options: ReadOptions,
    ) -> FsFuture<'a, usize> {
        self.read(offset, buf)
    }

    /// Write `buf` at `offset`. Returns `FsError::ReadOnly` for the
    /// initramfs and the virtiofs skeleton.
    fn write<'a>(&'a self, offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize>;

    fn write_with_options<'a>(
        &'a self,
        offset: u64,
        buf: &'a [u8],
        _options: WriteOptions,
    ) -> FsFuture<'a, usize> {
        self.write(offset, buf)
    }

    /// More of a `write(2)` request that `buf` only points to: its address in
    /// the caller's memory, and its size. `sys_write` fetches it and calls
    /// [`Self::write_referring`] in place of [`Self::write`].
    ///
    /// Character devices with a structure for each write have this: uhid's
    /// `UHID_CREATE` holds `__u8 __user *rd_data`.
    fn write_refers_to(&self, _buf: &[u8]) -> Option<(u64, usize)> {
        None
    }

    /// [`Self::write`] of a `buf` for which [`Self::write_refers_to`] named
    /// `referred`. Returns how much of `buf` was taken.
    fn write_referring<'a>(&'a self, buf: &'a [u8], _referred: &'a [u8]) -> FsFuture<'a, usize> {
        self.write(0, buf)
    }

    /// Whether this object takes a small read or write as a plain call:
    /// [`Self::read_now`] and [`Self::write_now`].
    ///
    /// Linux file operations are synchronous calls: `eventfd_read` and
    /// `eventfd_write` (fs/eventfd.c) move eight bytes under a spinlock and
    /// return. [`Self::read`] and [`Self::write`] return a boxed future,
    /// which is an allocation however short the operation, and their callers
    /// stage the bytes in a `Vec`. An object opts in when a transfer never
    /// waits for I/O, moves at most [`SYNC_IO_MAX`] bytes, and has nothing
    /// the caller applies around file data: no position, no size limit, no
    /// inode flags, no change notification. That is an anon-inode counter,
    /// not file contents. Default: no.
    fn sync_io(&self) -> bool {
        false
    }

    /// Read into `buf` now. `buf` is the caller's buffer cut to at most
    /// [`SYNC_IO_MAX`] bytes. `WouldBlock` means nothing can be read without
    /// waiting; the caller then waits as it does for [`Self::read`]. Called
    /// only when [`Self::sync_io`] is true.
    fn read_now(&self, _buf: &mut [u8]) -> Result<usize, FsError> {
        Err(FsError::Unsupported)
    }

    /// Write `buf`, a whole request of at most [`SYNC_IO_MAX`] bytes, now.
    /// The counterpart of [`Self::read_now`]; longer requests go to
    /// [`Self::write`].
    fn write_now(&self, _buf: &[u8]) -> Result<usize, FsError> {
        Err(FsError::Unsupported)
    }

    /// Queue `waker` until [`Self::write_now`] with this `buf` can make
    /// progress, for a caller that got `WouldBlock` from it and has to wait.
    /// `Some(Ready)` means try again now; `Some(Pending)` means the waiter is
    /// queued under `id` and [`Self::disarm_readiness`] removes it.
    ///
    /// The default, `None`, says that waiting for `POLL_OUT` is the same
    /// thing. An object overrides this when it is not: an eventfd is
    /// writable for poll while a large enough value still does not fit
    /// (Linux `eventfd_write` sleeps on `ULLONG_MAX - count > ucnt`).
    fn arm_write_now(
        &self,
        _id: u64,
        _buf: &[u8],
        _waker: &core::task::Waker,
    ) -> Option<core::task::Poll<u32>> {
        None
    }

    /// This file as a socket that a kernel service can do its own I/O on,
    /// if it is a TCP or an `AF_UNIX` stream socket.
    fn stream_socket(&self) -> Option<&dyn stream_socket::StreamSocket> {
        None
    }

    /// The hardware-device LED-output write path (input devices
    /// only): validate a buffer of evdev records as a pure `EV_LED`
    /// sequence for LEDs the device declares and dispatch it.
    ///
    /// The default is `PermissionDenied` — that default IS the
    /// security posture: no file type accepts hardware LED writes
    /// unless it explicitly opts in. Only the evdev hardware-device
    /// file (`devfs_input::InputEventFile`) overrides this; every
    /// other file inherits the denial.
    fn write_hardware_led(&self, _buf: &[u8]) -> Result<usize, FsError> {
        Err(FsError::PermissionDenied)
    }

    /// Synchronous stat — every Stage-3 FS knows its file size + mtime
    /// cheaply.
    fn stat(&self) -> Stat;

    /// How many pages a filesystem that reads ahead itself does at most
    /// (`bdi->ra_pages`). The caller keeps the state of the open file and says
    /// before a read what else to get ([`Self::read_ahead`]). `None`: nothing is
    /// read ahead that way.
    fn read_ahead_pages(&self) -> Option<u32> {
        None
    }

    /// Get what the page cache lacks of the `len` bytes from `offset` on, as far
    /// as the file goes (`->readahead`). The bytes before `needed` are for a read
    /// that follows, and the others may be left out. This does not wait for data
    /// that can come later.
    fn read_ahead<'a>(&'a self, _offset: u64, _len: u64, _needed: u64) -> FsFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    /// Set the file's access/modification times, in wall-clock
    /// nanoseconds since the epoch (`None` = leave unchanged — the
    /// utimensat UTIME_OMIT slot), and ctime to now. A time the filesystem
    /// cannot store becomes the nearest it can (`timestamp_truncate`).
    /// Backing for utime/utimes/utimensat.
    /// The default `Unsupported` keeps synthetic filesystems
    /// (procfs/devfs/sysfs) on their pre-mtime behavior; the syscall
    /// layer treats that as a lenient no-op success, like the old
    /// validate-only stubs, so `touch` on /dev nodes keeps working.
    fn set_times(
        &self,
        _atime_ns: Option<WallNs>,
        _mtime_ns: Option<WallNs>,
    ) -> Result<(), FsError> {
        Err(FsError::Unsupported)
    }

    /// [`Self::set_times`] for a filesystem whose update has to wait (a
    /// journaled or transactional store). The syscall layer calls this one;
    /// the default runs the synchronous hook.
    fn set_times_async<'a>(
        &'a self,
        atime_ns: Option<WallNs>,
        mtime_ns: Option<WallNs>,
    ) -> FsFuture<'a, ()> {
        Box::pin(async move { self.set_times(atime_ns, mtime_ns) })
    }

    /// [`Self::set_times_async`], told which times are the current one. Only a
    /// filesystem whose server has a clock of its own cares (FUSE).
    fn set_new_times<'a>(&'a self, times: NewTimes) -> FsFuture<'a, ()> {
        self.set_times_async(times.atime_ns, times.mtime_ns)
    }

    /// Whether what [`Self::stat`], [`Self::owners`] and [`Self::inode_attrs`]
    /// show has to be fetched from a server first ([`Self::refresh_attrs`]),
    /// for a stat that asks for `mask` (`STATX_*`). A file that shows another
    /// one's inode has to forward both.
    fn attrs_due(&self, _mask: u32, _sync: StatSync) -> bool {
        false
    }

    /// Bring them up to date (`->getattr` of FUSE and 9p).
    fn refresh_attrs<'a>(&'a self) -> FsFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    /// The `allow_utime` mount option of FAT and exFAT, as permission bits:
    /// `S_IWOTH` lets everybody who does not own the file set its times to
    /// whatever they like, and `S_IWGRP` its group.
    fn allow_utime(&self) -> u16 {
        0
    }

    /// Stable inode identity for this file, unique within its filesystem.
    /// Disk-backed filesystems return the real on-disk inode number;
    /// synthetic filesystems leave the default `0` (meaning "no stable
    /// inode"). Callers that need a Linux `st_ino` MUST use a real value
    /// here when non-zero — musl's dynamic linker dedups DSOs by
    /// `(st_dev, st_ino)`, so two distinct libraries that report the same
    /// inode collapse into one and the second's symbols vanish. A
    /// synthetic `size`-derived `st_ino` collides for same-size libs (the
    /// 8 same-size `libxcb-*.so` are the canonical failure), which is why
    /// this must come from the filesystem, not be fabricated downstream.
    fn ino(&self) -> u64 {
        0
    }

    /// Linux `file_inode(file)->i_sb->s_stack_depth`: how many filesystems lie
    /// below the one this file is on. 0 for a filesystem that stores its files
    /// itself; one that serves them from files of other filesystems reports
    /// more than any of those, so that a file is never stacked on itself. A
    /// wrapper of another file answers for that file.
    fn fs_stack_depth(&self) -> u32 {
        0
    }

    /// The dentry name of a file created unlinked on a kernel-internal
    /// mount — Linux `alloc_file_pseudo(inode, mnt, name, ...)` outside
    /// anon_inodefs, e.g. `memfd:<name>` on `shm_mnt` or `secretmem`.
    /// `d_path` renders it as `/<name> (deleted)`, which is what
    /// `/proc/<pid>/fd/<n>` and `/proc/<pid>/maps` show. `None` for every
    /// other file.
    fn internal_name(&self) -> Option<alloc::string::String> {
        None
    }

    /// The name an `anon_inodefs` file was created under — Linux
    /// `anon_inode_getfile(name, ...)`, e.g. `[eventfd]`, `[eventpoll]`,
    /// `inotify`. `/proc/<pid>/fd/<n>` reads `anon_inode:<name>` for it.
    /// `None` for files with a real path or their own pseudo filesystem
    /// (pipes and sockets are named from their inode instead).
    fn anon_name(&self) -> Option<&'static str> {
        None
    }

    /// Extra `/proc/<pid>/fdinfo/<fd>` lines for this open file — Linux
    /// `file_operations::show_fdinfo`, which DRM device files use for
    /// their `drm-*` usage keys. Every line ends in a newline. Default:
    /// none.
    fn show_fdinfo(&self, _out: &mut alloc::string::String) {}

    /// Asynchronous stat — required for disk-backed or remote FS.
    fn stat_async<'a>(&'a self) -> FsFuture<'a, Stat> {
        Box::pin(async move { Ok(self.stat()) })
    }

    fn statx_async<'a>(&'a self, _flags: u32, _mask: u32) -> FsFuture<'a, FsStatx> {
        Box::pin(async { Err(FsError::Unsupported) })
    }

    /// Resize the file to exactly `len` bytes. Growing zero-fills;
    /// shrinking truncates.
    fn truncate<'a>(&'a self, _len: u64) -> FsFuture<'a, ()> {
        Box::pin(async move { Err(FsError::Unsupported) })
    }

    /// POSIX-2017 `struct stat` `st_uid` / `st_gid`. FSes that have
    /// no native owner concept (FAT, initramfs) keep the default
    /// (0, 0) — owned by root. ext2 / minix / virtiofs override.
    fn owners(&self) -> (u32, u32) {
        (0, 0)
    }

    /// Whether the calling task may read and write the file, where it has a check
    /// of its own (`inode_operations::permission`) in place of its owners, mode and
    /// ACL, which no CAP_DAC_OVERRIDE passes over: a sysctl (`proc_sys_permission`).
    fn permission(&self, _read: bool, _write: bool) -> Option<bool> {
        None
    }

    /// Update `st_uid` / `st_gid`. Default returns Unsupported;
    /// FSes that persist owners override.
    fn set_owners<'a>(&'a self, _uid: u32, _gid: u32) -> FsFuture<'a, ()> {
        Box::pin(async move { Err(FsError::Unsupported) })
    }

    /// Update the low 12 permission/special bits in `Stat::mode`. Default
    /// returns Unsupported; FSes that persist mode bits override.
    fn set_perms<'a>(&'a self, _perms: u16) -> FsFuture<'a, ()> {
        Box::pin(async move { Err(FsError::Unsupported) })
    }

    /// Flush one open-file description's daemon-visible state. Called each time
    /// a descriptor of the file is closed. `lock_owner` is the one the closing
    /// process's record locks were taken under ([`FileOps::set_lock`]), which
    /// end here (`flush(file, id)` in Linux's `file_operations`).
    ///
    /// Implementations that override this hook must also override
    /// [`FileOps::has_flush`] so close can avoid allocating and polling the
    /// default no-op future for ordinary files.
    fn flush<'a>(&'a self, _lock_owner: u64) -> FsFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    /// Whether [`FileOps::flush`] has observable work to perform.
    fn has_flush(&self) -> bool {
        false
    }

    /// Commit file data and metadata (`data_only` models fdatasync).
    fn fsync<'a>(&'a self, _data_only: bool) -> FsFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    /// `->fsync(file, start, end, datasync)` as `vfs_fsync_range` calls it:
    /// commit bytes `start..=end` and the metadata needed to read them back.
    /// `generic_write_sync` uses it for the bytes one `O_SYNC`/`O_DSYNC` or
    /// `RWF_SYNC`/`RWF_DSYNC` write just wrote. The default commits the
    /// whole file, which a wrapper that forwards only [`FileOps::fsync`]
    /// therefore still gets right.
    fn fsync_range<'a>(&'a self, _start: u64, _end: u64, data_only: bool) -> FsFuture<'a, ()> {
        self.fsync(data_only)
    }

    /// `sync_file_range(2)` over bytes `start..=end`: with
    /// [`writeback::SYNC_FILE_RANGE_WAIT_BEFORE`] wait for writeback of the
    /// range, with [`writeback::SYNC_FILE_RANGE_WRITE`] start writeback of
    /// its dirty pages, with [`writeback::SYNC_FILE_RANGE_WAIT_AFTER`] wait
    /// again. No metadata is written and nothing is promised to be durable.
    /// A file with no dirty page cache has nothing to do: the default.
    fn sync_file_range<'a>(&'a self, _start: u64, _end: u64, _flags: u32) -> FsFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    /// Commit all dirty state belonging to this file's filesystem.
    fn syncfs<'a>(&'a self) -> FsFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    fn set_xattr<'a>(&'a self, _name: &'a str, _value: &'a [u8], _flags: u32) -> FsFuture<'a, ()> {
        Box::pin(async { Err(FsError::Unsupported) })
    }

    fn get_xattr<'a>(&'a self, _name: &'a str) -> FsFuture<'a, Vec<u8>> {
        Box::pin(async { Err(FsError::Unsupported) })
    }

    fn list_xattr<'a>(&'a self) -> FsFuture<'a, Vec<u8>> {
        Box::pin(async { Err(FsError::Unsupported) })
    }

    fn remove_xattr<'a>(&'a self, _name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async { Err(FsError::Unsupported) })
    }

    /// `cachestat(2)` — page-cache residency for pages `first..=last`
    /// (indices, not bytes) of this file.
    ///
    /// `None` means this filesystem keeps no page cache of its own, which
    /// the caller reports as all-zero. That is not a fabricated answer: a
    /// file the kernel does not cache genuinely has no cached pages, and a
    /// caller deciding whether to readahead should readahead.
    ///
    /// A filesystem that DOES cache must answer exactly, because the whole
    /// point of the syscall is to let userspace skip work it can prove is
    /// unnecessary — an over-report makes it skip a read it needed.
    fn cachestat_range(&self, _first: u64, _last: u64) -> Option<CacheStat> {
        None
    }

    /// The inode's `FS_*_FL` flags, for the VFS to enforce
    /// [`FS_IMMUTABLE_FL`], [`FS_APPEND_FL`] and [`FS_SYNC_FL`] (Linux's
    /// `inode->i_flags`). Default 0: a filesystem that does not model them
    /// has none set. [`InodeAttrs::flags`] is what userspace is shown.
    fn inode_flags(&self) -> u32 {
        0
    }

    /// This `O_TMPFILE` inode was opened with `O_EXCL`, which "prevents a
    /// temporary file from being linked into the filesystem" (open(2)): the
    /// filesystem must refuse to give it a name with
    /// [`DirOps::link_node`]. Linux's `vfs_tmpfile` then leaves `I_LINKABLE`
    /// clear. The default does nothing.
    fn forbid_first_link(&self) {}

    /// `->fileattr_get`, by default [`InodeAttrs::flags`]. With `fsx` the
    /// caller wants a `struct fsxattr`, for a filesystem that asks somebody
    /// else. `Unsupported` where the inode has no such attributes.
    fn fileattr_get<'a>(&'a self, _fsx: bool) -> FsFuture<'a, FileAttr> {
        Box::pin(async move { self.inode_attrs().fileattr() })
    }

    /// `->fileattr_set`, on disk where the filesystem has one. By default
    /// [`Self::set_inode_flags`].
    fn fileattr_set<'a>(&'a self, attr: FileAttr) -> FsFuture<'a, ()> {
        Box::pin(async move { self.set_inode_flags(attr.flags) })
    }

    /// Replace the inode's `FS_*_FL` flag word, for a filesystem that keeps
    /// it in memory.
    ///
    /// `Unsupported` by default, which the ioctl reports as ENOTTY: a
    /// filesystem that cannot store the flags must not pretend the call
    /// worked, because userspace would then believe a file is immutable
    /// when nothing will enforce it.
    fn set_inode_flags(&self, _flags: u32) -> Result<(), FsError> {
        Err(FsError::Unsupported)
    }

    /// `atime_needs_update`: whether a read changes the access time
    /// ([`atime::needs_update`]). Never on a filesystem that keeps none
    /// (`SB_NOATIME`), nor with [`FS_NOATIME_FL`].
    fn atime_needs_update(&self, _relatime: bool) -> bool {
        false
    }

    /// `inode_update_time(inode, S_ATIME)`: the file was read now. ctime stays
    /// as it is. This does not wait: what is stored on a disk goes there later.
    fn update_atime(&self) {}

    /// Link count, device number and the two timestamps [`Stat`] omits.
    /// Default is "not tracked", which leaves the stat path reporting what
    /// it did before: `st_nlink = 1`, `st_dev = 0`, and mtime standing in
    /// for atime and ctime.
    fn inode_attrs(&self) -> InodeAttrs {
        InodeAttrs::default()
    }

    /// Ask the backing filesystem to authorize Linux R_OK/W_OK/X_OK bits, on top
    /// of the VFS's check of the mode. `real_ids` is access(2) without
    /// `AT_EACCESS`, which asks for the caller's real ids
    /// (`access_override_creds`).
    fn access<'a>(&'a self, _mask: u32, _real_ids: bool) -> FsFuture<'a, ()> {
        Box::pin(async { Err(FsError::Unsupported) })
    }

    fn get_lock<'a>(&'a self, _owner: u64, _lock: FileLock) -> FsFuture<'a, FileLock> {
        Box::pin(async { Err(FsError::Unsupported) })
    }

    fn set_lock<'a>(&'a self, _owner: u64, _lock: FileLock, _wait: bool) -> FsFuture<'a, ()> {
        Box::pin(async { Err(FsError::Unsupported) })
    }

    /// The `FALLOC_FL_*` flags that [`Self::fallocate`] knows. A mode with any
    /// other is `EOPNOTSUPP` before the file is touched, its privileges
    /// included. A mode of these alone may still be refused.
    fn fallocate_modes(&self) -> u32 {
        0
    }

    fn fallocate<'a>(&'a self, _mode: u32, _offset: u64, _len: u64) -> FsFuture<'a, ()> {
        Box::pin(async { Err(FsError::Unsupported) })
    }

    /// Linux `FOP_DONTCACHE`: whether `RWF_DONTCACHE` I/O is honoured. A file
    /// that says no makes `preadv2`/`pwritev2` with the flag -EOPNOTSUPP
    /// (`kiocb_set_rw_flags`).
    fn supports_dontcache(&self) -> bool {
        false
    }

    /// After an `RWF_DONTCACHE` transfer over `offset..offset + len`: write
    /// the range back and drop its clean, unmapped pages ("dropbehind").
    /// Only called when [`Self::supports_dontcache`] said yes.
    fn drop_behind<'a>(&'a self, _offset: u64, _len: u64) -> FsFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    fn seek<'a>(&'a self, _offset: u64, _whence: u32) -> FsFuture<'a, u64> {
        Box::pin(async { Err(FsError::Unsupported) })
    }

    /// Where the file ends, for a seek that goes by it. A server may have to be
    /// asked (`fuse_file_llseek`).
    fn seek_end<'a>(&'a self) -> FsFuture<'a, u64> {
        Box::pin(async { Ok(self.stat().size) })
    }

    /// A file-specific `llseek` (`file_operations.llseek`) that REPLACES the
    /// generic byte-position arithmetic of `lseek(2)`. `None` (the default)
    /// keeps the generic path; `Some(Ok(v))` is lseek's return value;
    /// `Some(Err(e))` is a positive Linux errno. `lseek` validates `whence`
    /// against `SEEK_MAX` before calling this. For devices whose position is
    /// not a byte offset — `/dev/kmsg`'s record cursor (`devkmsg_llseek`).
    fn llseek(&self, _offset: i64, _whence: u32) -> Option<Result<u64, i64>> {
        None
    }

    /// A file-specific `llseek` that, like Linux's `mem_lseek`
    /// (`fs/proc/base.c`), owns `file->f_pos`: it receives the description's
    /// current position and `Some(Ok(v))` both sets the position to `v` and
    /// is lseek's return value. `Some(Err(e))` is a positive Linux errno and
    /// leaves the position alone. `None` (the default) defers to
    /// [`Self::llseek`] and then the generic path. `lseek` validates `whence`
    /// against `SEEK_MAX` first.
    fn llseek_pos(&self, _offset: i64, _whence: u32, _pos: u64) -> Option<Result<u64, i64>> {
        None
    }

    /// Linux `FOP_UNSIGNED_OFFSET` (`unsigned_offsets()`): the file position
    /// is an unsigned quantity — a virtual address for `/proc/<pid>/mem` —
    /// so `rw_verify_area` admits a position at or past `LLONG_MAX` instead
    /// of failing it with `-EINVAL` (and returns `-EOVERFLOW` only when the
    /// transfer would wrap the 64-bit space).
    fn unsigned_offsets(&self) -> bool {
        false
    }

    fn copy_file_range_to<'a>(
        &'a self,
        _off_in: u64,
        _out: &'a dyn FileOps,
        _off_out: u64,
        _len: u64,
        _flags: u64,
    ) -> FsFuture<'a, u64> {
        Box::pin(async { Err(FsError::Unsupported) })
    }

    fn bmap<'a>(&'a self, _block: u64, _block_size: u32) -> FsFuture<'a, u64> {
        Box::pin(async { Err(FsError::Unsupported) })
    }

    /// The block device `swapon(2)` is to do its I/O on: the one
    /// [`Self::bmap`]'s answers count on for a regular file, the device
    /// itself for a block node. `None`, the default, refuses the file, as a
    /// filesystem without `swap_activate` and `bmap` does on Linux. A
    /// filesystem that answers must keep a file's blocks in place unless the
    /// file is written, resized or removed.
    fn swap_device(&self) -> Option<TcbArc<dyn narf_block::BlockDeviceSync>> {
        None
    }

    /// The limits of the block device that this file is a node of. `None`, the
    /// default, for any other file, on which direct I/O has no alignment to
    /// keep.
    fn block_limits(&self) -> Option<block_node::BlockLimits> {
        None
    }

    /// The file is becoming a swap area: once this returned, and until
    /// [`Self::unpin_blocks`], whatever would write to the file or take a
    /// block from it fails with [`FsError::Busy`], and nothing of the kind is
    /// still under way (Linux sets `S_SWAPFILE` under `inode_lock`). A store
    /// to a page of a shared mapping that is not writable yet is refused too.
    /// The caller keeps the file alive, and syncs it next, which makes the
    /// writable pages of its mappings read-only. A filesystem that implements
    /// [`Self::swap_device`] implements this too.
    fn pin_blocks<'a>(&'a self) -> FsFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    /// The file is a swap area no longer. Also called when
    /// [`Self::pin_blocks`] failed or was not reached. Must not sleep: a
    /// spinlock is held.
    fn unpin_blocks(&self) {}

    fn setup_mapping<'a>(
        &'a self,
        _file_offset: u64,
        _len: u64,
        _flags: u64,
        _memory_offset: u64,
    ) -> FsFuture<'a, ()> {
        Box::pin(async { Err(FsError::Unsupported) })
    }

    fn remove_mappings<'a>(&'a self, _ranges: &'a [FsMappingRange]) -> FsFuture<'a, ()> {
        Box::pin(async { Err(FsError::Unsupported) })
    }

    /// POSIX-2017 `poll(2)` readiness query. Returns the OR of
    /// the POLL_* bits below for the events currently satisfied
    /// on this file. The default returns `POLL_IN | POLL_OUT`
    /// (always-ready) which matches the semantics for regular
    /// files (where read/write never block); FSes that can block
    /// (sockets, pipes, eventfds, ttys) override.
    fn poll_readiness(&self) -> u32 {
        POLL_IN | POLL_OUT
    }

    /// Readiness query for file descriptions whose current offset affects
    /// whether a read would block. The default preserves the ordinary
    /// object-wide readiness contract; offset-sensitive devices override it.
    fn poll_readiness_at(&self, _offset: u64) -> u32 {
        self.poll_readiness()
    }

    /// [`Self::poll_readiness_at`] for a caller that waits for `interest`
    /// (Linux `poll_requested_events`), errors and hangups always among them. A
    /// file whose answer depends on what is asked for overrides it.
    fn poll_readiness_for(&self, offset: u64, _interest: u32) -> u32 {
        self.poll_readiness_at(offset)
    }

    /// The durable per-descriptor readiness cell backing blocking `poll`/
    /// `epoll` waits, if this file has one.
    ///
    /// `Some` opts the descriptor into the arm/notify wake path
    /// ([`narf_lib::readiness::Readiness`]): a parked waiter registers in the
    /// cell and is woken the instant `set` records a matching readiness edge —
    /// a durable, per-fd, IRQ-safe wake with no reliance on a fallback re-scan,
    /// and it subsumes `poll_readiness` (the cell's level `mask`), the epoll
    /// edge (ready-list membership fed by `set`/`notify`), and
    /// `readiness_notifies` (waking is intrinsic to every `set`). `None` (the
    /// default) keeps the legacy
    /// level-scan + generation-guard path, so descriptors migrate one at a
    /// time. Sockets, pipes, eventfds, mqueues, ttys — anything whose readiness
    /// transitions asynchronously — override this as they migrate; always-ready
    /// files (regular files) never need it.
    ///
    /// Scoped accessor, never an escaping reference: a non-FRAME
    /// file's cell is instance-keyed memory, so handing out
    /// `&Readiness` would let the caller arm/mask/disarm it under
    /// the caller's rights after the entry scope closed. The
    /// implementation enters its instance domain (FRAME files need
    /// no entry), lends the cell to `f` for that scope only, and
    /// returns whether it has a cell at all. Results leave by
    /// value, captured by the closure — see [`Self::readiness_mask`]
    /// and the `arm_*`/`disarm_*` defaults below.
    fn with_readiness(&self, _f: &mut dyn FnMut(&narf_lib::readiness::Readiness)) -> bool {
        false
    }

    /// Copy-out of the cell's level mask, `None` on the legacy
    /// path. The value crosses the entry scope; the cell does not.
    fn readiness_mask(&self) -> Option<u32> {
        let mut mask = None;
        self.with_readiness(&mut |cell| mask = Some(cell.mask()))
            .then_some(mask)
            .flatten()
    }

    /// Copy-out of the cell's edge sequence, `None` on the legacy
    /// path.
    fn readiness_seq(&self) -> Option<u64> {
        let mut seq = None;
        self.with_readiness(&mut |cell| seq = Some(cell.seq()))
            .then_some(seq)
            .flatten()
    }

    /// Copy-out identity of the cell (its address as a value), for
    /// same-cell comparisons between two live files (splice/tee
    /// self-pair refusal). Both files must outlive the comparison,
    /// which the callers' fd holds guarantee; the address is never
    /// dereferenced through this value.
    fn readiness_id(&self) -> Option<usize> {
        let mut id = None;
        self.with_readiness(&mut |cell| {
            id = Some(cell as *const narf_lib::readiness::Readiness as usize)
        })
        .then_some(id)
        .flatten()
    }

    /// Arm a `poll`/`epoll` waiter (identified by `task_id`) on this file's
    /// durable readiness for `interest`, returning the
    /// [`Poll`](core::task::Poll) result of the register-then-check, or `None`
    /// if the file is still on the legacy path.
    ///
    /// The default delegates to [`Self::with_readiness`] — correct for a file whose
    /// readiness is one directly-owned cell (eventfd, pipe). A file whose
    /// readiness is COMPOSITE or lives behind a lock overrides this: an AF_UNIX
    /// socket's rx/tx `RingBuf` cells sit inside its state lock, so it locks,
    /// reaches each cell, and `arm`s them under the interest bits each covers.
    fn arm_readiness(
        &self,
        task_id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<core::task::Poll<u32>> {
        let mut armed = None;
        self.with_readiness(&mut |cell| armed = Some(cell.arm(task_id, interest, waker)))
            .then_some(armed)
            .flatten()
    }

    /// Arm a blocking-I/O waiter with provider-selected exclusive semantics.
    /// The default preserves ordinary wake-all behavior; providers whose Linux
    /// wait queue is exclusive (notably anonymous pipes) override this so one
    /// consumable event wakes one blocked syscall while poll observers still
    /// all wake through [`Self::arm_readiness`].
    fn arm_readiness_exclusive(
        &self,
        task_id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<core::task::Poll<u32>> {
        self.arm_readiness(task_id, interest, waker)
    }

    /// Register a PERSISTENT readiness waiter — the Linux `eppoll_entry` model,
    /// used by epoll to arm a per-fd ready-list waker at `EPOLL_CTL_ADD` that
    /// stays live for the fd's whole membership in the set (never consumed on
    /// readiness). Returns `Some(current_ready_bits)` if the file is on the
    /// durable readiness path (so the caller can seed an initial ready-list
    /// edge), `None` if it has no cell (timerfd / raw netlink / other legacy
    /// providers fall back to the cold scan + rising-mask path). The default arms the
    /// single directly-owned cell; composite / behind-a-lock files (sockets)
    /// override to persistently arm and, where necessary, reconcile each of
    /// their cells without opening a check-before-register window.
    fn arm_readiness_persistent(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<u32> {
        let mut armed = None;
        self.with_readiness(&mut |cell| armed = Some(cell.arm_persistent(id, interest, waker)))
            .then_some(armed)
            .flatten()
    }

    /// Register a persistent `EPOLLEXCLUSIVE` observer on the provider's wait
    /// queue. The default covers directly-owned readiness cells; composite or
    /// lock-guarded providers override it just like
    /// [`Self::arm_readiness_persistent`].
    fn arm_readiness_persistent_exclusive(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<u32> {
        let mut armed = None;
        if self.with_readiness(&mut |cell| {
            armed = Some(cell.arm_persistent_exclusive(id, interest, waker))
        }) {
            armed
        } else {
            self.arm_readiness_persistent(id, interest, waker)
        }
    }

    /// Remove `task_id`'s registration from this file's durable readiness.
    /// Returns whether the file is on the durable path at all. Default via
    /// [`Self::with_readiness`]; composite / behind-a-lock files override.
    fn disarm_readiness(&self, task_id: u64) -> bool {
        self.with_readiness(&mut |cell| cell.disarm(task_id))
    }

    /// Whether `O_ASYNC` makes the process that sets it the one that gets the
    /// signal, if the file has no owner yet. The `fasync` of some devices does
    /// (`__f_setown` without `force`); for any other file `F_SETOWN` has to come
    /// first.
    fn fasync_sets_owner(&self) -> bool {
        false
    }

    /// Acknowledge readiness after `poll` or an event multiplexer has actually
    /// delivered it to its caller. Passive readiness probes (notably a nested
    /// epoll's poll method) must not call this: some procfs sources expose a
    /// per-open-file change edge which is consumed only by the monitor that
    /// receives the event.
    ///
    /// Returns the readiness bits the acknowledgement consumed (the change
    /// edge it retired), so an edge-triggered multiplexer records the
    /// post-delivery mask: a later change raises those bits again and is a
    /// fresh edge. Sources without a change edge return 0.
    fn acknowledge_poll_readiness(&self, _readiness: u32) -> u32 {
        0
    }

    /// Absolute monotonic-ns instant at which this file will *next*
    /// become readable purely on its own timed schedule, if any.
    ///
    /// Only time-driven files (a `timerfd`) return `Some`; everything
    /// else returns `None`. A blocking multiplexer (`epoll`) that parks
    /// the caller waiting for an explicit readiness *notify* has no other
    /// way to learn a timerfd's deadline — nothing signals a wake when a
    /// timer simply elapses — so it consults this to clamp its scheduler
    /// wake-up. Without it, a timerfd armed inside an `epoll` set with an
    /// infinite timeout never wakes the waiter (it parks forever); this is
    /// exactly what drives a Wayland compositor's repaint loop.
    fn poll_deadline(&self) -> Option<u64> {
        None
    }

    /// Whether a readiness transition on this file fires a
    /// `narf_net::readiness::notify`, so a parked `poll`/`epoll` waiter is
    /// woken promptly rather than only on a coarse fallback tick. Sockets
    /// (which `notify` on send/connect/data) override to `true`; "silent"
    /// sources — pipes, eventfds, ttys — leave it `false`, and a blocking
    /// `poll` over any of them must keep its prompt re-scan instead of
    /// parking (it would otherwise sleep out a finite timeout / miss the edge
    /// until the fallback). A `timerfd` returns `false` here but advertises a
    /// `poll_deadline`, which the park path clamps its wake-up to.
    fn readiness_notifies(&self) -> bool {
        false
    }

    /// True only for a provider whose readiness can change with NO wake at
    /// all: hardware polled without an interrupt (a probed `ttyS1+` UART read
    /// by polling the LSR) or a driver bridge not yet given a wait queue.
    /// A blocking `poll`/`select` over such a file keeps a bounded rescan
    /// timer for this file only.
    ///
    /// Every other file is either constant (a regular file: its readiness
    /// never changes, so nothing needs to wake a poller), or has a wait queue
    /// (`arm_readiness` returns `Some`, the Linux `->poll` + `poll_wait`
    /// contract), or is woken by the generic I/O waiter. Linux has no
    /// equivalent: every file's `->poll` names its wait queue. A `true` here is
    /// therefore a known gap, and each override says why it is one.
    fn poll_requires_rescan(&self) -> bool {
        false
    }

    /// Linux `ioctl(2)` dispatch for this file. `cmd` is the encoded
    /// request word (Linux `_IOC(dir, type, nr, size)`); `arg` is the
    /// raw user-pointer argument the syscall layer received.
    ///
    /// The default returns [`FsError::Unsupported`] which the syscall
    /// layer translates to `-ENOTTY` (25 — Linux's "inappropriate ioctl
    /// for device" errno) — matching the behaviour of opening a regular
    /// file and calling ioctl on it. Device-node FileOps (DRM card,
    /// TPM, watchdog) override to dispatch the device-specific number
    /// table.
    ///
    /// Implementations are responsible for their own user-pointer
    /// validation, through [`uaccess::copy_in`] / [`uaccess::copy_out`]
    /// here or the kernel `copy_from_user` / `copy_to_user` above this
    /// crate; the syscall layer hands `arg` straight through without
    /// inspecting it.
    ///
    /// Linux ref: `fs/ioctl.c::do_vfs_ioctl` +
    /// `include/linux/fs.h::file_operations.unlocked_ioctl`.
    fn ioctl(&self, _cmd: u32, _arg: usize) -> Result<u64, FsError> {
        Err(FsError::Unsupported)
    }

    /// Device ioctl with guarded pointer access and the open description's
    /// current O_NONBLOCK flag. Legacy implementations retain their dispatch.
    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        _context: &'a dyn IoctlContext,
    ) -> FsFuture<'a, u64> {
        Box::pin(async move { self.ioctl(cmd, arg as usize) })
    }

    /// The protection domain this device instance owns, entered
    /// around its ioctl handler by [`Self::ioctl_user_scoped`] and
    /// at every cross-entry point that can touch allocations the
    /// handler retained (see [`ioctl_domain`]'s module docs).
    ///
    /// Every implementation that overrides `ioctl`, `ioctl_user`
    /// or `ioctl_async` must declare this explicitly — a driver
    /// domain, a forwarded inner domain (proxies), or `FRAME` with
    /// the shared-core reason at the declaration. The default is
    /// FRAME only for files with no ioctl handler, whose default
    /// handler answers ENOTTY; an undeclared handler is a census
    /// gap (`docs/BUILTIN_DOMAIN_SCOPING.md` ends at zero).
    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::FRAME
    }

    /// [`Self::ioctl_user`] dispatched in [`Self::ioctl_domain`]:
    /// the handler's prologue and every poll run in the instance
    /// domain, user copies and caller services cross back through
    /// the context. Dispatch sites (the syscall layer, forwarding
    /// wrappers) call this, never `ioctl_user` directly, so a
    /// declared domain cannot be bypassed by a proxy that forgets
    /// to forward it; proxies also forward `ioctl_domain` itself.
    fn ioctl_user_scoped<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        context: &'a dyn IoctlContext,
    ) -> FsFuture<'a, u64> {
        ioctl_domain::scope_ioctl(self.ioctl_domain(), context, |context| {
            self.ioctl_user(cmd, arg, context)
        })
    }

    /// Asynchronous ioctl transport for remote filesystems such as FUSE.
    ///
    /// `input` and `out_size` are derived from Linux `_IOC_DIR/_IOC_SIZE`;
    /// `arg` is retained in the FUSE request for daemon compatibility but is
    /// never dereferenced by the filesystem layer.
    fn ioctl_async<'a>(
        &'a self,
        _cmd: u32,
        _arg: u64,
        _input: &'a [u8],
        _out_size: usize,
    ) -> FsFuture<'a, FsIoctlReply> {
        Box::pin(async { Err(FsError::Unsupported) })
    }

    /// [`Self::ioctl_async`] dispatched in [`Self::ioctl_domain`]:
    /// prologue, every poll and drop in the instance domain,
    /// exactly as [`Self::ioctl_user_scoped`]. The generic
    /// filesystem-ioctl relay and forwarding wrappers call this,
    /// never `ioctl_async` directly, so the fixed-image transport
    /// cannot bypass a declared domain.
    fn ioctl_async_scoped<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        input: &'a [u8],
        out_size: usize,
    ) -> FsFuture<'a, FsIoctlReply> {
        ioctl_domain::scope_ioctl_async(self.ioctl_domain(), || {
            self.ioctl_async(cmd, arg, input, out_size)
        })
    }

    /// `mmap(2)` device backing. For a `MAP_SHARED` mapping of this
    /// file, return the list of **physical page-frame addresses** that
    /// back the byte range `[offset, offset + len)` — one entry per
    /// 4 KiB page, in order. The syscall layer maps these frames
    /// *shared* (borrowed) into the caller's address space: writes go
    /// straight to the device's own memory, and the frames are never
    /// freed on `munmap`/exit (the device owns them).
    ///
    /// Both `offset` and `len` are page-aligned by the syscall layer
    /// before this is called. Returning a vec whose length isn't
    /// `len / 4096` is a contract violation the caller rejects.
    ///
    /// This is the keystone for graphics: a `/dev/fb0` framebuffer or a
    /// DRM dumb buffer returns the frames of its scanout/buffer here so
    /// userspace gets a direct CPU-drawable mapping.
    ///
    /// The default returns [`FsError::Unsupported`]; the syscall layer
    /// then falls back to its private-copy file-mapping path. Only
    /// device nodes whose memory is safe to alias into userspace
    /// override this.
    fn mmap_frames(&self, _offset: u64, _len: usize) -> Result<alloc::vec::Vec<u64>, FsError> {
        Err(FsError::Unsupported)
    }

    /// Device-specific mapping checks before any VMA replacement or backing
    /// allocation. `len` is page-rounded; prot/flags are Linux mmap bits.
    fn validate_mmap(
        &self,
        _offset: u64,
        _len: usize,
        _prot: u32,
        _flags: u32,
    ) -> Result<u32, FsError> {
        Ok(_prot)
    }

    /// Maximum PROT_READ/WRITE/EXEC bits for this device offset. Asked once,
    /// at `mmap`: the mapping keeps the write and exec limits, and later
    /// mprotect calls are held to them as the initial mmap was.
    fn mmap_max_prot(&self, _offset: u64) -> u32 {
        7
    }

    /// [`Self::mmap_max_prot`] of a `MAP_SHARED` mapping made with the
    /// `PROT_*` bits `prot` (as [`Self::validate_mmap`] left them): the
    /// `VM_MAYWRITE` and `VM_MAYEXEC` that a driver's `f_op->mmap` leaves it.
    /// Linux `bpf_map_mmap` clears `VM_MAYWRITE` of one without `VM_WRITE`.
    fn mmap_shared_max_prot(&self, offset: u64, _prot: u32) -> u32 {
        self.mmap_max_prot(offset)
    }

    fn mmap_backing(&self, offset: u64, len: usize) -> Result<MmapBacking, FsError> {
        let lifetime = self.mmap_lifetime(offset, len);
        let frames = self.mmap_frames(offset, len)?;
        Ok(MmapBacking {
            frames,
            lifetime,
            memory_type: narf_memory::MemoryType::WriteBack,
        })
    }

    /// Linux `dma_buf_ops.vmap` of a dma-buf whose memory may be the
    /// exporter's device's: the kernel's way to write the whole buffer from
    /// its start, once it can be used. `None`, the default, leaves the kernel
    /// the frames of [`Self::mmap_backing`], which are then RAM.
    fn dma_buf_vmap<'a>(&'a self) -> Option<FsFuture<'a, Arc<dyn dma_buf::DmaBufVmap>>> {
        None
    }

    /// [`Self::mmap_backing`] for a `MAP_SHARED` `mmap` whose `PROT_*` bits
    /// (as [`Self::validate_mmap`] left them) are `prot`: what a driver's
    /// `f_op->mmap` reads from `vma->vm_flags`. Linux `perf_mmap` makes a
    /// ring without `VM_WRITE` an overwrite ring. The syscall layer calls
    /// this; the default ignores `prot`.
    fn mmap_shared_backing(
        &self,
        offset: u64,
        len: usize,
        _prot: u32,
    ) -> Result<MmapBacking, FsError> {
        self.mmap_backing(offset, len)
    }

    /// `Some` for a `MAP_SHARED` `mmap` of `len` bytes at `offset` that shows an
    /// object which gives out its pages with the faults: the driver's `f_op->mmap`
    /// setting a `vm_ops->fault`. The syscall layer asks this before
    /// [`Self::mmap_shared_backing`], and an error is the one of the `mmap`. The
    /// default leaves the mapping to that. A wrapper of another file asks that
    /// file.
    fn mmap_object(&self, _offset: u64, _len: usize) -> Option<Result<MmapObject, FsError>> {
        None
    }

    /// `Some` selects a read-only private PFN mapping for a `MAP_PRIVATE`
    /// request that passed [`Self::validate_mmap`]: the frames and lifetime
    /// of [`Self::mmap_backing`] are aliased read-only (never copied through
    /// `read`), the VMA cannot grow by `mremap` and, with `dont_copy`, is not
    /// inherited by a fork child. The provider must refuse write and execute
    /// in `validate_mmap` and exclude them from [`Self::mmap_max_prot`]; the
    /// syscall layer has no copy-on-write over device frames. `None` (the
    /// default) keeps the generic private-file path.
    fn mmap_private_pfn(&self, _offset: u64) -> Option<PrivatePfnMap> {
        None
    }

    /// The `vm_flags` (and `may_split` refusal) a driver's `f_op->mmap` sets
    /// on a `MAP_SHARED` mapping of [`Self::mmap_backing`]. Linux `perf_mmap`
    /// sets `VM_DONTCOPY | VM_DONTEXPAND | VM_DONTDUMP` and refuses splits:
    /// a ring's pinned-memory charge belongs to one mm, and a piece of a ring
    /// would leave its counts unmatched. The syscall layer asks once, at
    /// `mmap`, and the mapping keeps the answer across moves. A private PFN
    /// mapping takes `dont_copy` from [`PrivatePfnMap::dont_copy`] and is
    /// always `VM_DONTEXPAND | VM_DONTDUMP`, as `remap_pfn_range` makes it.
    /// A file that gives out its pages with the faults ([`Self::supports_mmap_fault`])
    /// and has no [`Self::mmap_object`] is asked too. The default sets nothing.
    fn mmap_vm_flags(&self, _offset: u64) -> MmapVmFlags {
        MmapVmFlags::default()
    }

    /// Whether Linux's `f_op->get_unmapped_area` for the file is one of its own: not that
    /// of tmpfs or hugetlbfs, and not `thp_get_unmapped_area`. BPF maps, ramfs and the DRM
    /// devices with `DRM_GEM_FOPS` have one.
    fn chooses_mmap_address(&self) -> bool {
        false
    }

    /// Called after shared device PTEs and their lifetime owner are published,
    /// while the address-space shared-mapping transaction remains held.
    fn mmap_published(&self, _lifetime: Option<&Arc<dyn MmapLifetime>>) {}

    /// True only when mmap_frames/mmap_fault return ordinary allocator RAM
    /// retired via narf_memory::free_frame. Such backing supports independent
    /// user-page pins; device/PFN mappings must retain the false default.
    fn mmap_is_ram(&self) -> bool {
        false
    }

    /// True only when mmap_frames/mmap_fault return ordinary allocator RAM that belongs to
    /// the BPF domain: the mapping can be read for another process, but not pinned.
    fn mmap_is_bpf_ram(&self) -> bool {
        false
    }

    /// `shmem_mapping`: the file lives in memory only (tmpfs, a memfd, shared
    /// anonymous memory), and its mapped pages are counted as shmem.
    fn is_shmem(&self) -> bool {
        false
    }

    /// Hand `f` the memory policies of a shared-memory file, which `mbind` of
    /// any mapping of it sets (`shmem_vm_ops.set_policy`). `false`, without a
    /// call, when a policy belongs to the mapping alone. A file that shows
    /// another one's pages hands out that one's. `f` may run under a lock and
    /// must not sleep.
    fn with_shared_policy(&self, f: &mut dyn FnMut(&narf_memory::SharedPolicy)) -> bool {
        let _ = f;
        false
    }

    /// Whether [`FileOps::mmap_fault_async`] is a supported backing path.
    ///
    /// This is an explicit capability rather than a speculative call to
    /// `mmap_fault_async`: a fault outside the current EOF is a valid refusal, not
    /// evidence that the file cannot supply cache folios for other offsets.
    fn supports_mmap_fault(&self) -> bool {
        false
    }

    /// Resolve the file object a new mapping of this file must fault from
    /// for the mapping's whole lifetime. The syscall layer calls this once
    /// at `mmap` publication, passing the mapping's own reference (`own`),
    /// and registers the result as the VMA's file owner: every later demand
    /// fault, shared-page cache lookup and writeback for that VMA talks to
    /// the returned object, never to `self` again, and the returned object's
    /// [`FileOps::mmap_backing_identity`] is the mapping's stable identity.
    ///
    /// The default keeps the file itself. A wrapper whose forwarding
    /// target can change under a live mapping — overlayfs, whose
    /// `active()` flips from the lower to the upper file at copy-up —
    /// must override this to return the file that is current *now*, so a
    /// copy-up after publication cannot retarget an existing VMA's faults
    /// to a different file. Linux pins the real file in the VMA at `mmap`
    /// time for the same reason (`ovl_mmap`); a fresh mapping created
    /// after the switch resolves afresh and pins the new target.
    fn mmap_pinned_file(&self, own: TcbArc<dyn FileOps>) -> TcbArc<dyn FileOps> {
        own
    }

    /// What a `mmap(2)` whose pages may be stored to does before it takes the
    /// file ([`FileOps::mmap_pinned_file`]): one that is `MAP_SHARED` and of a
    /// descriptor open for writing, whatever its `prot`, which an `mprotect`
    /// may change. overlayfs copies a lower file up, so that no store reaches
    /// the lower layer. When it fails, so does the `mmap`. `None`, the default,
    /// does nothing. A wrapper of another file asks that file.
    fn prepare_shared_writable_mmap<'a>(&'a self) -> Option<FsFuture<'a, ()>> {
        None
    }

    /// `mapping_map_writable`: the counterpart for a file that can refuse
    /// writable shared mappings for good, as a sealed memfd does. Asked for a
    /// `MAP_SHARED` mapping of demand-faulted pages that a store may reach now
    /// or after an `mprotect`. An error refuses the `mmap`; what `Ok` returns is
    /// held for as long as the mapping, a part of it or a forked copy exists.
    fn mmap_map_writable(&self) -> Result<Option<Arc<dyn MmapLifetime>>, FsError> {
        Ok(None)
    }

    /// What a `MAP_SHARED` `mmap(2)` of `len` bytes at `offset` waits for
    /// before it asks for the device pages ([`FileOps::mmap_shared_backing`]):
    /// device memory whose clear or move is still pending, which Linux waits
    /// for in the first fault (`ttm_bo_vm_fault_idle`). `None`, the default,
    /// when there is nothing to wait for. When the wait fails, so does the
    /// `mmap`, as `EAGAIN` when it is `TimedOut`. A backing that is `Busy`
    /// because such work was queued after the wait is waited for again. A
    /// wrapper of another file asks that file.
    fn prepare_shared_mmap<'a>(&'a self, _offset: u64, _len: usize) -> Option<FsFuture<'a, ()>> {
        None
    }

    /// `vm_ops->close`: what closing a mapping waits for (FUSE writes its
    /// dirty pages and waits). Errors are recorded, not returned to munmap.
    fn mmap_closed<'a>(&'a self) -> Option<FsFuture<'a, ()>> {
        None
    }

    /// Stable identity of the object whose direct mmap pages this operation
    /// exposes. Wrappers which forward `mmap_fault` and `truncate` to another
    /// file must forward this too, so truncation can find their VMA owners.
    fn mmap_backing_identity(&self) -> usize {
        self as *const Self as *const () as usize
    }

    /// Retain at most max bytes from the file page containing offset.
    /// None is EOF. Unsupported selects copy_splice_read-style buffered I/O.
    /// Providers acquire the physical retain while their backing lock excludes
    /// truncate/replacement, and must never return a fragment larger than max.
    fn splice_read_page(
        &self,
        _offset: u64,
        _max: usize,
    ) -> Result<Option<pipe_buffer::SplicePage>, FsError> {
        Err(FsError::Unsupported)
    }

    /// Optional backing owner paired with [`FileOps::mmap_frames`]. The
    /// syscall layer retains this object across VMA splits and fork, and drops
    /// it only after the last mapping disappears. A device whose frames are
    /// owned by the file itself may keep the default `None`; per-object
    /// backings must return their specific owner so handle close cannot recycle
    /// still-mapped pages.
    fn mmap_lifetime(
        &self,
        _offset: u64,
        _len: usize,
    ) -> Option<alloc::sync::Arc<dyn MmapLifetime>> {
        None
    }

    /// `mmap(2)` **demand** backing: return the physical frame that backs the
    /// single page at `offset`, populating it if this file is lazily backed.
    ///
    /// This is [`FileOps::mmap_frames`]'s per-page twin, and the difference is
    /// *when* it is asked. `mmap_frames` is answered once, at `mmap` time, so
    /// the mapping is a **snapshot**: a page the file backs afterwards is
    /// absent from userspace forever. This is answered from the page-fault
    /// handler, on the first user access to each page, so the mapping
    /// **tracks** the file. A file that can grow behind a live mapping must
    /// implement this one.
    ///
    /// `offset` is page-aligned by the syscall layer, and is a file offset —
    /// the mapping's own `mmap` offset plus the faulting page's distance from
    /// the mapping base. The returned address must be page-aligned and
    /// non-zero (zero is the address space's "unbacked" sentinel). Like
    /// `mmap_frames`, the frame is mapped **borrowed**: the region carries
    /// `RegionPerms::SHARED`, so `munmap` and address-space teardown clear the
    /// PTEs and never free it. The file owns it, and must keep owning it for
    /// as long as any mapping of the file can exist — which is what the
    /// syscall layer's mapping-held `TcbArc<dyn FileOps>` guarantees.
    ///
    /// Called from the demand-paging arm of the trap handler with no
    /// address-space lock held. The compatibility layer drives this future
    /// with the faulting stackful task's real executor waker: `Pending` parks
    /// that task until the provider wakes it, then the fault retries with the
    /// same pinned future. Providers therefore must not busy-poll another
    /// task's page-cache fill from the synchronous compatibility boundary.
    ///
    /// **Must be idempotent per offset**: two calls for the same offset must
    /// return the same frame. Two CPUs can fault the same page concurrently,
    /// and the address space keeps whichever answer it records first — a
    /// second, different frame would simply be dropped on the floor.
    ///
    /// The default adapts the legacy synchronous [`FileOps::mmap_fault`]
    /// hook. An I/O-backed provider overrides this method and awaits its
    /// canonical cache fill directly. Implementations must also return `true`
    /// from [`FileOps::supports_mmap_fault`]; the syscall layer uses that
    /// side-effect-free capability check when creating the initially unbacked
    /// VMA.
    fn mmap_fault_async<'a>(&'a self, offset: u64) -> FsFuture<'a, u64> {
        Box::pin(async move { self.mmap_fault(offset) })
    }

    /// What a fault that [`Self::mmap_fault_async`] serves may do beyond its page.
    fn mmap_fault_policy(&self) -> MmapFaultPolicy {
        MmapFaultPolicy::default()
    }

    /// Legacy immediate form of [`FileOps::mmap_fault_async`].
    ///
    /// RAM- and device-backed files may override this directly. Filesystems
    /// whose page fault can wait for I/O should instead override
    /// `mmap_fault_async`, so the common fault path can park the caller rather
    /// than spin.
    fn mmap_fault(&self, _offset: u64) -> Result<u64, FsError> {
        Err(FsError::Unsupported)
    }

    /// Optional content generation for retaining generic `MAP_SHARED`
    /// fallback pages between mappings. `Some` declares that this file uses
    /// generic fallback mmap rather than `mmap_frames`/`mmap_fault`, and opts
    /// into the bounded cache; implementations must change the value after
    /// every mutation that can alter file bytes or length. The syscall layer
    /// reuses an idle page only when its recorded generation still matches.
    /// Files without such a coherent marker keep the conservative
    /// map-lifetime-only behavior.
    fn mmap_cache_generation(&self) -> Option<u64> {
        None
    }

    /// If this file is a PTY master, return its pty's system-wide id
    /// (`devfs_pty::pty_by_id`). Used by `sys_ioctl(TIOCGPTPEER)` to open a
    /// fresh slave fd without a downcast / Any dance. Default: `None`.
    fn as_pty_master_id(&self) -> Option<u32> {
        None
    }

    /// If this fd is a DRM master card node (`/dev/dri/cardN`), return its
    /// card index. Used by `sys_ioctl(DRM_IOCTL_PRIME_HANDLE_TO_FD)` to
    /// export a GEM handle as a fresh mmap-able dma-buf fd (the fd-alloc
    /// side lives in the syscall layer, mirroring TIOCGPTPEER). Default:
    /// not a DRM card.
    fn as_drm_card_index(&self) -> Option<u32> {
        None
    }

    /// If this fd is a DRM render node (`/dev/dri/renderD1NN`), return the
    /// card index it renders for. Distinct from [`Self::as_drm_card_index`]
    /// (a modeset-capable master node): a render node carries no display
    /// authority but still needs the PRIME ioctls, because Mesa opens the
    /// render node for its GBM/EGL context and imports the compositor's
    /// scanout dma-buf there via `DRM_IOCTL_PRIME_FD_TO_HANDLE`. Default: not
    /// a DRM render node.
    fn as_drm_render_index(&self) -> Option<u32> {
        None
    }

    /// Drain the `OUT_FENCE_PTR` requests produced by this fd's last
    /// `DRM_IOCTL_MODE_ATOMIC` commit: `(user s32* pointer, fence deadline
    /// in CLOCK_MONOTONIC ns)` pairs, one per requesting CRTC. The syscall
    /// layer calls this right after a successful ATOMIC ioctl and mints one
    /// sync_file fd per pair (fd allocation is its domain — the same split
    /// as `VIRTGPU_EXECBUF_FENCE_FD_OUT`); the fence signals at the
    /// commit's simulated vblank. Default: no fences (not a DRM card).
    fn drm_take_out_fences(&self) -> alloc::vec::Vec<(u64, u64)> {
        alloc::vec::Vec::new()
    }

    /// Consume the calling task's fenced EXECBUFFER submission. The syscall
    /// layer calls this right after a successful EXECBUFFER to back the
    /// `VIRTGPU_EXECBUF_FENCE_FD_OUT` sync_file with the exact driver-owned
    /// completion object (falling back to a pre-signalled file on `None`).
    fn drm_execbuf_fence(&self) -> Option<TcbArc<dyn DrmFence>> {
        None
    }

    /// Ordered execution-context key for an EXECBUFFER ring. Used only by the
    /// syscall layer's FENCE_FD_IN handling; non-DRM files return `None`.
    fn drm_execbuf_context(&self, _ring_idx: u32) -> Option<u64> {
        None
    }

    /// If this fd is a DRM PRIME dma-buf (exported via
    /// `DRM_IOCTL_PRIME_HANDLE_TO_FD`), return the GEM handle it wraps. Used
    /// by `sys_ioctl(DRM_IOCTL_PRIME_FD_TO_HANDLE)` to re-import the buffer
    /// back to its handle (a compositor exports its render buffer then
    /// imports it to build a scannable KMS framebuffer). Default: not a
    /// PRIME dma-buf.
    fn as_prime_gem_handle(&self) -> Option<u32> {
        None
    }

    /// Export one of this DRM open's GEM handles as a dma-buf-like file.
    /// Linux routes `DRM_IOCTL_PRIME_HANDLE_TO_FD` through the calling
    /// `drm_file` too: an integer handle is meaningful only in that open.
    /// `NotFound` for a handle the open does not hold.
    fn drm_prime_export_file(&self, _gem_handle: u32) -> Result<TcbArc<dyn FileOps>, FsError> {
        Err(FsError::Unsupported)
    }

    /// Import a PRIME dma-buf file into this DRM open and return its local GEM
    /// handle. The source stays type-erased at the VFS boundary; a driver can
    /// recover its own dma-buf implementation through [`FileOps::as_any`].
    fn drm_prime_import_file(&self, _dmabuf: &TcbArc<dyn FileOps>) -> Result<u32, FsError> {
        Err(FsError::Unsupported)
    }

    /// If this fd is a terminal a process can have as its controlling tty,
    /// return its stable id: [`tty_id_vt`] or [`tty_id_serial`] for a console
    /// tty, or the `/dev/pts/<N>` index for a PTY slave. `None` for non-ttys. Used
    /// by the job-control SIGTTIN/SIGTTOU check to match the fd against the
    /// caller's controlling terminal. Default: not a tty.
    fn tty_id(&self) -> Option<u32> {
        None
    }

    /// If this fd is a tty, return its foreground process-group id (0 when
    /// unset). A background process — one whose pgrp differs from this —
    /// that reads (or, with TOSTOP, writes) its controlling tty is sent
    /// SIGTTIN / SIGTTOU. Default: not a tty.
    fn tty_fg_pgrp(&self) -> Option<u64> {
        None
    }

    /// If this fd is a tty, return the owning session id in the kernel's
    /// stable task-id space (zero when unowned). The Linux-compat syscall
    /// layer translates it into the querying caller's PID namespace.
    fn tty_session(&self) -> Option<u64> {
        None
    }

    /// Replace this tty's foreground process group using a stable task-space
    /// id. Returns false for non-tty objects. Session/ownership validation is
    /// performed by the Linux-compat syscall layer before this mutation.
    fn set_tty_fg_pgrp(&self, _pgrp: u64) -> bool {
        false
    }

    /// Apply Linux `TIOCSCTTY` policy to this tty (a PTY endpoint or a console
    /// tty) and install the controlling-terminal state. `readable` is the
    /// open-file description's FMODE_READ equivalent. `Ok(false)` means this
    /// object is not a tty.
    fn tty_acquire_controlling(&self, _arg: usize, _readable: bool) -> Result<bool, FsError> {
        Ok(false)
    }

    /// The lock that a `write(2)` to this tty holds from its first byte to
    /// its last. `Some` also says that [`Self::write`] may take a part of the
    /// buffer and that a blocking `write(2)` waits for room for the rest
    /// (`iterate_tty_write`, `n_tty_write`). Default: `None`, for a file that
    /// is no tty, or a polled one.
    fn tty_write_lock(&self) -> Option<devfs_pty::PtyWriter<'_>> {
        None
    }

    /// The tty that writes to this file go to while console output is redirected
    /// with `TIOCCONS` (`redirected_tty_write`). Default: `None`, for a file that
    /// is not `/dev/console`.
    fn tty_redirect(&self) -> Option<TcbArc<dyn FileOps>> {
        None
    }

    /// `tty_hung_up_p`: this file is on a tty that was hung up since. What
    /// [`Self::write`] answers then holds for a write of no bytes too
    /// (`hung_up_tty_write`), which the syscall layer does not pass on.
    fn tty_hung_up(&self) -> bool {
        false
    }

    /// True when this tty has `TOSTOP` set (background writes raise
    /// SIGTTOU). Default off — background writes are allowed.
    fn tty_tostop(&self) -> bool {
        false
    }

    /// If this open file is a *directory* handle (from opening a path
    /// that resolves to a directory), return its [`DirOps`] so the
    /// `getdents64(2)` path can enumerate it. The fd's own `offset`
    /// field carries the read cursor. Default: not a directory.
    fn as_dir(&self) -> Option<TcbArc<dyn DirOps>> {
        None
    }

    /// Device number reported in `stat.st_rdev` for a device node
    /// (`FileType::Special`). Linux dev_t encoding: `(major << 8) | minor`
    /// for the common small-number range. Default 0 (not a device); device
    /// nodes (evdev, framebuffer, …) override it. libinput matches an
    /// opened evdev fd's `st_rdev` against udev's MAJOR:MINOR.
    fn rdev(&self) -> u64 {
        0
    }

    /// True when a blocking write that made no progress (returned 0) should
    /// PARK the writer rather than hand userspace a spurious 0 — a pipe/FIFO
    /// whose buffer is full and still has an open reader (POSIX: a blocking
    /// write waits for room). Default false (a 0-byte write elsewhere is a
    /// real result, not a would-block).
    fn write_should_block(&self) -> bool {
        false
    }

    /// Pipe buffer capacity in bytes, for `fcntl(F_GETPIPE_SZ/F_SETPIPE_SZ)`.
    /// `None` for a non-pipe fd (`pipe_fcntl` then reports EBADF, matching
    /// Linux even though the descriptor itself is valid).
    fn pipe_capacity(&self) -> Option<usize> {
        None
    }

    /// True when this fd is a non-seekable byte stream (pipe, socket,
    /// FIFO) rather than a regular file / block device. Linux `sendfile(2)`
    /// requires the *input* fd to be mmap-capable, so a stream source is
    /// rejected with `EINVAL` — callers (e.g. busybox `cat`) then fall back
    /// to a plain `read()`/`write()` loop, which correctly parks on an
    /// empty-but-open pipe instead of treating a transient 0-byte read as
    /// EOF. Regular files return the default `false`.
    fn is_stream(&self) -> bool {
        false
    }

    /// True when a blocking read on this fd should park on the *input
    /// waker* (woken by the serial/keyboard IRQ) rather than the 1ms
    /// re-poll used for pipes. The console (`/dev/console`, stdin) returns
    /// true when its byte ring is empty so an interactive shell truly
    /// sleeps until a keystroke instead of busy-polling with `read`+`usleep`.
    fn block_on_input(&self) -> bool {
        false
    }

    /// True when a non-blocking (`O_NONBLOCK`) read that finds no data ready
    /// should return `EAGAIN` immediately instead of being driven to
    /// completion by the blocking spin-pump. evdev device nodes
    /// (`InputEventFile`) block *internally* on an empty ring; a non-blocking
    /// reader — libinput opens evdev `O_NONBLOCK` — must get `EAGAIN` at once,
    /// not a multi-million-iteration `poll_blocking` busy-poll that then
    /// surfaces the wrong errno. Default `false` (regular files keep the
    /// blocking drive — Linux ignores `O_NONBLOCK` on regular files; sockets
    /// and pipes resolve on the first poll so they are unaffected either way).
    fn nonblock_read_eagain(&self) -> bool {
        false
    }

    /// If this file is a pidfd (from `pidfd_open`), return the target
    /// process's pid. Used by `pidfd_send_signal(2)` to resolve the
    /// fd to a pid without a downcast / Any dance. Default: `None`.
    fn pidfd_target_pid(&self) -> Option<u64> {
        None
    }

    /// PTY-layer: true on the `/dev/ptmx` clone-on-open file. When
    /// `sys_open` sees this it allocates a fresh `Pty` pair and
    /// installs the master in the caller's fd table instead of the
    /// singleton FileOps that DevDir::lookup returned. Linux calls
    /// the equivalent path `ptmx_open` in `drivers/tty/pty.c`.
    fn is_ptmx_clone(&self) -> bool {
        false
    }

    /// Return a fresh open-file instance for clone devices such as
    /// `/dev/ptmx` and `/dev/fuse`. Path lookup and stat operate on a stable
    /// device inode; only a successful `open(2)` allocates per-open state.
    fn open_instance(&self) -> Option<TcbArc<dyn FileOps>> {
        None
    }

    /// Fallible per-open setup after DAC checks. `write` denotes write access;
    /// O_PATH does not call this hook. Defaults to the existing clone-device
    /// hook. Procfs uses this to capture namespaces and opener credentials.
    fn open_instance_checked(&self, _write: bool) -> Result<Option<TcbArc<dyn FileOps>>, FsError> {
        Ok(self.open_instance())
    }

    /// [`Self::open_instance_checked`] for a device that looks at the flags
    /// of the `open(2)` or at who the caller is. `WouldBlock` has the caller
    /// wait a while and open again.
    fn open_with(
        &self,
        flags: u32,
        _context: &dyn IoctlContext,
    ) -> Result<Option<TcbArc<dyn FileOps>>, FsError> {
        self.open_instance_checked(flags & 3 != 0)
    }

    /// The `->open` of a file that a server keeps, with the flags of open(2):
    /// the open file that takes the place of this one. The VFS asks after its
    /// checks of the mode and before `O_TRUNC` cuts the file off. `None` if there
    /// is nothing to open, and for a file that this open has `made` if it came
    /// open ([`DirOps::create_served`]).
    fn open_file<'a>(
        &'a self,
        _flags: u32,
        _made: bool,
    ) -> Option<FsFuture<'a, TcbArc<dyn FileOps>>> {
        None
    }

    /// Whether [`Self::open_file`] has cut the file off already, as `O_TRUNC`
    /// asked for (`FUSE_ATOMIC_O_TRUNC`).
    fn truncated_by_open(&self) -> bool {
        false
    }

    /// The inode alone, for a file that a server has open ([`Self::open_file`]):
    /// who keeps that does not keep the server's file open. `None` if it is not.
    fn unopened(&self) -> Option<TcbArc<dyn FileOps>> {
        None
    }

    /// `F_SETFL` set the status flags in `mask` to those in `flags`.
    fn status_flags_changed(&self, _flags: u32, _mask: u32) {}

    /// Whether lseek(2), pread(2) and pwrite(2) may choose a position
    /// (`FMODE_LSEEK`, `FMODE_PREAD`, `FMODE_PWRITE`): `ESPIPE` if not. Pipes and
    /// sockets are known by their type.
    fn positioned(&self) -> bool {
        true
    }

    /// Whether the filesystem's server takes the set-user-ID and set-group-ID
    /// bits off a file that is written to, cut off or given to somebody else
    /// (`FUSE_HANDLE_KILLPRIV`), so that the VFS leaves the mode alone.
    fn kills_suidgid(&self) -> bool {
        false
    }

    /// The caller's memory is this file's to use in a `read(2)` or `write(2)`
    /// ([`UserIo`]). Asked for only where [`Self::sync_io`] is true.
    fn user_io(&self) -> Option<&dyn UserIo> {
        None
    }

    /// Every read and write of this file is one whole message
    /// ([`MessageOps`]).
    fn message_ops(&self) -> Option<&dyn MessageOps> {
        None
    }

    /// If this file is a named-pipe (FIFO) inode — created by
    /// `mkfifo`/`mknod(S_IFIFO)` — return its shared pipe buffer. Every
    /// `open()` of the same path resolves to the same FIFO node and thus
    /// the same `FifoShared`, so all openers rendezvous on one buffer keyed
    /// by node identity. `sys_open` uses this to build a per-open
    /// [`fifo::FifoHandle`] (which carries the O_RDONLY/O_WRONLY/O_RDWR
    /// direction and the peer-open blocking semantics) rather than
    /// installing the bare node — mirroring the `is_ptmx_clone` pattern.
    /// Default: not a FIFO.
    fn fifo_shared(&self) -> Option<Arc<fifo::FifoShared>> {
        None
    }

    /// If this file is a POSIX message-queue descriptor (from
    /// `mq_open`), return its queue id. Used by the `mq_*` syscalls to
    /// resolve the mqd to a queue without a downcast. Default: `None`.
    fn mq_queue_id(&self) -> Option<u64> {
        None
    }

    /// If this file is an inotify instance (from `inotify_init1`),
    /// return its instance id. Used by `inotify_add_watch` /
    /// `inotify_rm_watch` to resolve the fd. Default: `None`.
    fn inotify_instance(&self) -> Option<u64> {
        None
    }

    /// If this file is a fanotify group (from `fanotify_init`), return its
    /// group id. Used by `fanotify_mark` to resolve the fd. Default:
    /// `None`.
    fn fanotify_instance(&self) -> Option<u64> {
        None
    }

    /// Which inode this is within its superblock ([`InodeKey`]).
    fn inode_key(&self) -> InodeKey {
        InodeKey {
            dev: 0,
            space: 0,
            ino: self.ino(),
        }
    }

    /// If this file is a filesystem context (from `fsopen` / `fspick`),
    /// return its context id. Used by `fsconfig` / `fsmount`. Default:
    /// `None`.
    fn fs_context_id(&self) -> Option<u64> {
        None
    }

    /// If this file is a detached mount (from `fsmount` / `open_tree`),
    /// return its mount-object id. Used by `move_mount`. Default: `None`.
    fn mount_object_id(&self) -> Option<u64> {
        None
    }

    /// If this file is the read end of a pipe, copy up to `max` queued
    /// bytes WITHOUT consuming them and return them. Used by `tee(2)` to
    /// duplicate pipe data between two pipes. Default `None` ⇒ not a
    /// peekable pipe read end.
    fn pipe_peek(&self, _max: usize) -> Option<alloc::vec::Vec<u8>> {
        None
    }

    /// Downcast hook. The default returns `None`; FileOps types that
    /// need to be recovered from an `TcbArc<dyn FileOps>` (today: the
    /// namespace-fd minted by `/proc/<pid>/ns/*`, so `setns(fd, …)` can
    /// pull the held namespace `Arc` back out) override this to return
    /// `Some(self)`. Kept out of the per-syscall hot path — only `setns`
    /// reaches for it.
    fn as_any(&self) -> Option<&dyn core::any::Any> {
        None
    }

    /// Whether this file can be waited on — Linux's `file_can_poll(f)`,
    /// i.e. `f->f_op->poll != NULL`.
    ///
    /// `do_epoll_ctl` refuses a target without it:
    ///
    /// ```text
    /// if (!file_can_poll(fd_file(tf)))
    ///         return -EPERM;
    /// ```
    ///
    /// which on Linux covers regular files and directories — a poll on those
    /// is always "ready", so registering one is a caller error rather than a
    /// no-op, and `epoll_ctl` says so.
    ///
    /// Defaults to TRUE, deliberately. File TYPE is not a usable proxy for
    /// this: inotify descriptors and the pollable procfs files
    /// (`/proc/self/mountinfo`, whose entire purpose is change notification)
    /// are `FileType::File` here and must stay addable. Defaulting to false
    /// and opting in would silently refuse every backend nobody remembered to
    /// audit, turning a missing override into an EPERM on something that
    /// works. Defaulting to true means a missed override leaves today's
    /// behaviour, and only the backends positively known to be unpollable —
    /// plain on-disk and in-memory file data — say so.
    fn can_poll(&self) -> bool {
        true
    }
}

/// Userspace-owned invalidation hook for shrinking a file which exposes its
/// page-cache folios through [`FileOps::mmap_fault`]. Filesystems call
/// [`unmap_mapping_range`] before removing those folios from their cache, so
/// no borrowed user PTE can outlive the frame it names.
type MmapTruncateHook = fn(&dyn FileOps, u64) -> Result<(), FsError>;

static MMAP_TRUNCATE_HOOK: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

/// Install the cross-layer `unmap_mapping_range` bridge. The userspace layer
/// owns VMA metadata and installs this once during common boot initialization.
pub fn install_mmap_truncate_hook(hook: MmapTruncateHook) {
    MMAP_TRUNCATE_HOOK.store(hook as usize, core::sync::atomic::Ordering::Release);
}

/// Remove every mapped page wholly beyond `new_len` before a filesystem
/// retires the corresponding cache folios. With no userspace layer installed
/// (standalone filesystem tests), there cannot be a live userspace mapping,
/// so the operation is a no-op.
pub fn unmap_mapping_range(file: &dyn FileOps, new_len: u64) -> Result<(), FsError> {
    let raw = MMAP_TRUNCATE_HOOK.load(core::sync::atomic::Ordering::Acquire);
    if raw == 0 {
        return Ok(());
    }
    // SAFETY: the only writer is `install_mmap_truncate_hook`, which stores
    // exactly an `MmapTruncateHook` function pointer.
    let hook: MmapTruncateHook = unsafe { core::mem::transmute(raw) };
    hook(file, new_len)
}

/// [`FileOps::can_poll`] for an inode belonging to a REAL filesystem — one
/// whose files are stored data rather than a synthetic view.
///
/// Linux decides this by which `file_operations` an open installs:
///
///   * `ext4_file_operations`, `btrfs_file_operations`, `fat_file_operations`
///     and `shmem_file_operations` set no `.poll`, and neither does
///     `ext4_dir_operations`. Stored bytes are always "ready", so there is
///     nothing to wait for and `epoll_ctl` says EPERM.
///   * Everything else stored in such a filesystem dispatches AWAY from it on
///     open — a FIFO to `pipefifo_fops`, a device node to the driver's ops, a
///     socket inode to the socket — all of which do have `.poll`. The
///     filesystem the inode lives in is irrelevant to those.
///
/// So the test is on the inode's own type, not on the filesystem. A blanket
/// `false` for a backend that can hold a FIFO — btrfs can, via `mknod` —
/// would refuse an epoll on something Linux polls happily.
///
/// Synthetic filesystems must NOT use this. procfs sets `.poll = proc_reg_poll`
/// on every file it serves, whether or not the file implements one, and kernfs
/// does the same for sysfs and cgroupfs; their files report `FileType::File`
/// and are pollable regardless. They keep the permissive default.
pub fn fs_inode_can_poll(file_type: FileType) -> bool {
    !matches!(file_type, FileType::File | FileType::Dir)
}

// ── Controlling-tty ids ─────────────────────────────────────────

/// Stable [`FileOps::tty_id`] for VT 1's tty, `/dev/tty1`. A reserved
/// high value so it never collides with a `/dev/pts/<N>` PTY index (those
/// count up from 0). The userspace controlling-tty table uses the same value
/// (`handlers::CTTY_CONSOLE`).
pub const TTY_ID_CONSOLE: u32 = 0xFFFF_FFFE;

/// Stable [`FileOps::tty_id`] for the 8250 UART's tty, `/dev/ttyS0` (and
/// `/dev/console` when the console is `ttyS0`). Its own tty, separate from
/// the VTs: own termios, input, session and foreground group, as on Linux.
pub const TTY_ID_SERIAL0: u32 = 0xFFFF_FFFD;

/// How many probed-UART ttys beyond `ttyS0` the tty layer publishes:
/// `/dev/ttyS1`..`/dev/ttyS64`. Registry entries past the cap are
/// ignored (see [`console_tty::serial_port_by_index`]); the cap keeps
/// the descending id block below disjoint from any other reserved id.
pub const MAX_EXTRA_SERIAL_TTYS: u32 = 64;

/// Stable [`FileOps::tty_id`] for `/dev/ttyS<n>`: the descending block
/// below `TTY_ID_SERIAL0`, so `ttyS1` is `0xFFFF_FFFC`, `ttyS2`
/// `0xFFFF_FFFB`, and so on. Descending (rather than ascending from
/// 0) so the block can never collide with `/dev/pts/<N>` indices.
pub const fn tty_id_serial(n: u32) -> u32 {
    TTY_ID_SERIAL0 - n
}

/// The ids of the VTs from 2 on follow this one.
const TTY_ID_VT_BASE: u32 = 0xFFFF_FE00;

/// Stable [`FileOps::tty_id`] for VT `n`'s tty, `/dev/tty<n>`
/// (`1..=vt::MAX_VT`). The block is far below the UARTs', and as far above
/// the `/dev/pts/<N>` indices.
pub const fn tty_id_vt(n: u32) -> u32 {
    if n == 1 {
        TTY_ID_CONSOLE
    } else {
        TTY_ID_VT_BASE + n
    }
}

/// The VT whose tty has the id `id`.
pub const fn vt_of_tty_id(id: u32) -> Option<u32> {
    if id == TTY_ID_CONSOLE {
        Some(1)
    } else if id > TTY_ID_VT_BASE + 1 && id <= TTY_ID_VT_BASE + vt::MAX_VT {
        Some(id - TTY_ID_VT_BASE)
    } else {
        None
    }
}

/// True for the kernel console ttys (the VTs' and the UART's tty),
/// as opposed to PTYs. This covers the probed-UART ttys too: a
/// `ttyS1` fd must take the console path in `/dev/tty` opens, PTY
/// job-control filtering and console-reader accounting, exactly like
/// `ttyS0` — it is a console tty, just not a registered `console=`
/// console (see [`console_tty`] docs).
pub const fn is_console_tty_id(id: u32) -> bool {
    vt_of_tty_id(id).is_some()
        || (id <= TTY_ID_SERIAL0 && id >= TTY_ID_SERIAL0 - MAX_EXTRA_SERIAL_TTYS)
}

// ── POSIX poll(2) event bits ────────────────────────────────────

/// `POLLIN` — data available to read.
pub const POLL_IN: u32 = 0x0001;
/// `POLLPRI` — urgent (out-of-band) data available.
pub const POLL_PRI: u32 = 0x0002;
/// `POLLOUT` — file is writable without blocking.
pub const POLL_OUT: u32 = 0x0004;
/// `POLLERR` — error condition (always set in revents).
pub const POLL_ERR: u32 = 0x0008;
/// `POLLHUP` — peer closed the connection / pipe end gone.
pub const POLL_HUP: u32 = 0x0010;
/// `POLLNVAL` — fd not open / invalid.
pub const POLL_NVAL: u32 = 0x0020;
/// `POLLRDNORM` — normal data readable. Linux reports it alongside
/// `POLLIN` wherever ordinary data is waiting (`devkmsg_poll`, sockets,
/// pipes); the value is the uapi one, so it passes straight to `revents`.
pub const POLL_RDNORM: u32 = 0x0040;
/// `POLLWRNORM` — normal data writable without blocking. Linux reports
/// it alongside `POLLOUT` wherever a stream socket's send buffer has
/// room (`tcp_poll`, `unix_poll`); the value is the uapi one, so it
/// passes straight to `revents`.
pub const POLL_WRNORM: u32 = 0x0100;
/// `POLLWRBAND` — priority-band data writable. `unix_poll` reports it
/// beside `POLLOUT|POLLWRNORM` for a writable AF_UNIX socket (stream,
/// seqpacket and datagram; verified against Linux in #4193, contrary
/// to #4124's band-bit note); `tcp_poll` does not. `POLLRDBAND`
/// (0x0080) stays absent: neither reports it for ordinary data.
pub const POLL_WRBAND: u32 = 0x0200;

/// What [`DirOps::create_served`] makes.
#[derive(Copy, Clone, Debug)]
pub enum ServedCreate<'a> {
    /// A regular file that open(2) makes and opens with these flags.
    Open { name: &'a str, flags: u32 },
    /// One without a name (`O_TMPFILE`), opened with these flags.
    Tmpfile { flags: u32 },
    /// A node of this type, for this device.
    Node {
        name: &'a str,
        file_type: FileType,
        rdev: u64,
    },
}

/// Names one inode of a superblock: what Linux compares when it compares two
/// `struct inode *` of the same `s_inodes`.
///
/// NARF's filesystems may build a new [`DirOps`] or [`FileOps`] object for
/// every lookup, so the object's address does not name the inode. Every object
/// for one inode reports the same key, and two inodes of one superblock never
/// share one. An `ino` of 0 means the filesystem cannot tell its inodes apart;
/// such a key names nothing.
///
/// A key names its inode for as long as an object for the inode exists. After
/// that, a new inode may get the same key.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct InodeKey {
    /// Tells apart the layers of a filesystem stacked on others, whose inode
    /// numbers come from below (overlayfs); 0 elsewhere.
    pub dev: u64,
    /// The inode number space within the superblock: a btrfs subvolume, or
    /// what tells an inode from an earlier one with the same number.
    pub space: u64,
    /// The inode number.
    pub ino: u64,
}

impl InodeKey {
    /// A number for something that the kernel alone knows an inode by, such as the
    /// object it keeps for it. Programs see keys (file handles), so a key has this and
    /// never the thing itself. It is the same until the next boot.
    pub fn stand_in(words: [u64; 3]) -> u64 {
        use fscrypt::kdf::{siphash24, SipKey};
        static SECRET: narf_lib::sync::OnceLock<SipKey> = narf_lib::sync::OnceLock::new();
        let secret = SECRET.get_or_init(|| {
            let mut secret = [0u8; 16];
            csprng::fill(&mut secret);
            SipKey::from_bytes(&secret)
        });
        let mut bytes = [0u8; 24];
        for (to, word) in bytes.chunks_exact_mut(8).zip(words) {
            to.copy_from_slice(&word.to_le_bytes());
        }
        siphash24(secret, &bytes)
    }
}

/// Who says what a directory's mode allows a caller that the filesystem admits
/// ([`DirOps::admits_caller`]). Only FUSE leaves the default (`fuse_permission`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ModeCheck {
    /// The VFS, by the owners, the mode and the ACL (`generic_permission`).
    Vfs,
    /// The VFS, by what a server said they are, which still holds. It refuses
    /// nobody before [`DirOps::refresh_mode`] has fetched them again.
    Cached,
    /// The VFS, once [`DirOps::refresh_mode`] has fetched them.
    Refresh,
    /// The filesystem's server, for each request it gets. The VFS lets
    /// everything through.
    Server,
}

/// Per-directory async op surface. `lookup` is synchronous because
/// the only Stage-3 directory implementation (initramfs) is a flat
/// in-memory map; Stage 4 backing-store directories will need an
/// async variant — `lookup_async` will land alongside virtiofs.
pub trait DirOps: Send + Sync {
    /// Whether what it has goes by the PID namespace of its proc filesystem
    /// ([`procfs::view`]).
    fn shows_processes(&self) -> bool {
        false
    }

    /// [`FileOps::inode_is_charged`] for a directory.
    fn inode_is_charged(&self) -> bool {
        false
    }

    /// Whether the filesystem lets the calling task use it at all, whatever
    /// the mode and the capabilities say (`fuse_allow_current_process`; only
    /// FUSE has such a rule). The VFS asks ahead of every other permission
    /// check, for searching a directory and for reading or changing an inode's
    /// attributes, and a `false` is `EACCES`. I/O on an open file does not ask.
    /// A directory or file that shows another one's inode has to forward it.
    fn admits_caller(&self) -> bool {
        true
    }

    /// Who checks the mode. To be forwarded like [`Self::admits_caller`].
    fn mode_check(&self) -> ModeCheck {
        ModeCheck::Vfs
    }

    /// [`FileOps::attrs_due`] of a directory, for [`Self::refresh_mode`].
    fn dir_attrs_due(&self, _mask: u32, _sync: StatSync) -> bool {
        false
    }

    /// Bring [`Self::dir_owners`], [`Self::dir_mode`] and the times up to date,
    /// where [`Self::mode_check`] or [`Self::dir_attrs_due`] asks for it.
    fn refresh_mode<'a>(&'a self) -> FsFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    /// [`FileOps::access`] for a directory, `Unsupported` unless
    /// [`Self::mode_check`] is [`ModeCheck::Server`].
    fn dir_access<'a>(&'a self, _mask: u32, _real_ids: bool) -> FsFuture<'a, ()> {
        Box::pin(async { Err(FsError::Unsupported) })
    }

    /// Whether something can be made here that `uid` and `gid` own
    /// (`fsuidgid_has_mapping`). Only an ID-mapped mount ([`idmap`]) has ids
    /// it cannot store.
    fn can_own(&self, _uid: u32, _gid: u32) -> bool {
        true
    }

    /// Real inode number of this directory, or 0 if the filesystem has no
    /// stable per-directory id (the synthetic default). The stat/statx
    /// handlers thread this into the Linux `st_ino` so a directory is
    /// distinguishable from its parent — systemd's `rm_rf` refuses to
    /// descend when a directory and its parent share `(st_dev, st_ino)`
    /// (its "you've hit a filesystem root" guard), so a constant 0 makes
    /// every temp subdir look like `/`. Mirrors [`FileOps::ino`].
    fn ino(&self) -> u64 {
        0
    }

    /// [`FileOps::fs_stack_depth`] of the filesystem this directory is on.
    fn fs_stack_depth(&self) -> u32 {
        0
    }

    /// Stable identity of this directory inode for dcache alias handling.
    ///
    /// The default is the trait object's data address and is correct when a
    /// filesystem returns the same `Arc<DirOps>` for an inode. A filesystem
    /// that manufactures wrappers on lookup must return `(superblock, inode
    /// namespace, inode)`-equivalent values without locking or blocking. The
    /// namespace is normally zero; filesystems such as btrfs use it to keep
    /// equal inode numbers in different subvolumes distinct. Equal identities
    /// cause mutation invalidation to unhash every dentry alias of that
    /// directory.
    fn dcache_identity(&self) -> (usize, u64, u64) {
        (self as *const Self as *const () as usize, 0, 0)
    }

    /// Which inode this directory is within its superblock ([`InodeKey`]).
    fn inode_key(&self) -> InodeKey {
        InodeKey {
            dev: 0,
            space: self.dcache_identity().1,
            ino: self.ino(),
        }
    }

    /// Whether this directory may be traversed from the VFS RCU dentry cache.
    ///
    /// The default is conservative: reference walk invokes `lookup*` normally.
    /// An immutable directory may return `true` directly. A mutable directory
    /// may return `true` only if every entry-set/name mutation is covered by a
    /// [`PathMutationGuard`] naming the changed dentries from before the first
    /// change until publication is complete. This method itself must be
    /// wait-free and side-effect-free. RCU walk never calls filesystem lookup
    /// methods and automatically falls back when a directory declines, a cache
    /// entry is absent, or a mutation overlaps the walk.
    fn rcu_walkable(&self) -> bool {
        false
    }

    /// Whether this directory's names are case-insensitive: two names
    /// that differ only in letter case denote the same entry, as on FAT
    /// and exfat.
    ///
    /// The dcache keys and compares names byte-exactly by default. A
    /// directory whose lookups equate case variants MUST return `true`
    /// when it also returns `true` from [`DirOps::rcu_walkable`], so the
    /// dcache folds ASCII case in its bucket hash and name comparisons:
    /// every case spelling of a name then shares one bucket and one
    /// dentry, and a [`PathMutationGuard`] taken under any spelling
    /// unhashes every alias, as the guard's contract requires. Folding
    /// is ASCII-only, matching FAT's `eq_ignore_ascii_case` comparison;
    /// a filesystem with a wider equivalence (exfat's upcase table)
    /// still folds safely, because ASCII case equality implies equality
    /// under its own comparison, while wider aliases simply miss the
    /// cache and take the reference walk. This method must be wait-free
    /// and side-effect-free, like [`DirOps::rcu_walkable`].
    fn dcache_case_insensitive(&self) -> bool {
        false
    }

    /// Resolve a single name component. Returns `None` if absent.
    ///
    /// This is the infallible convenience form. A directory whose lookup
    /// can fail for a reason other than absence (device I/O, a killed
    /// caller's abandoned wait, allocation) MUST also override
    /// [`DirOps::try_lookup`] so the failure is not mistaken for a miss;
    /// its `lookup` then answers `None` for a failure as well.
    fn lookup(&self, name: &str) -> Option<TcbArc<dyn FileOps>>;

    /// Look up a child as a directory (so multi-segment `resolve`
    /// can descend without round-tripping through `TcbArc<dyn FileOps>`).
    /// Stage 3 only has flat directories at the top level so the
    /// default returns `None`; the initramfs nests via `/`-in-name
    /// (CPIO encodes paths whole), not via subdirectory entries.
    ///
    /// Infallible convenience form; see [`DirOps::try_lookup_dir`].
    fn lookup_dir(&self, _name: &str) -> Option<TcbArc<dyn DirOps>> {
        None
    }

    /// Fallible synchronous lookup, Linux `->lookup`'s three outcomes:
    /// `Ok(node)` (a positive dentry), `Err(FsError::NotFound)` (the name
    /// is absent — a negative dentry may be cached), or any other error
    /// (`ERR_PTR(err)`: nothing is cached and the error reaches the caller,
    /// e.g. `Io` → EIO, `Interrupted` → EINTR, `OutOfMemory` → ENOMEM).
    ///
    /// The VFS path walks call this, never [`DirOps::lookup`]. The default
    /// wraps `lookup`, which is exact for a directory whose lookup cannot
    /// fail (an in-memory or synthetic one).
    fn try_lookup(&self, name: &str) -> Result<TcbArc<dyn FileOps>, FsError> {
        self.lookup(name).ok_or(FsError::NotFound)
    }

    /// Fallible form of [`DirOps::lookup_dir`], with the outcomes of
    /// [`DirOps::try_lookup`]. `Err(FsError::NotFound)` means no directory
    /// of that name (the name may still be a non-directory).
    fn try_lookup_dir(&self, name: &str) -> Result<TcbArc<dyn DirOps>, FsError> {
        self.lookup_dir(name).ok_or(FsError::NotFound)
    }

    /// Inode number of the entry `name`, as `getdents` reports it in
    /// `d_ino` — the same number `stat` of that entry gives in `st_ino`
    /// (Linux `dir_emit(ctx, name, len, ino, type)`). It must not open or
    /// otherwise touch the entry: a readdir is not a lookup.
    ///
    /// `None` (the default) means the directory cannot name the inode
    /// without a lookup; the readdir handler then reports a placeholder.
    /// glibc's `ttyname` falls back to matching `d_ino` in `/dev/pts`
    /// against `fstat` of the terminal, so devpts answers this.
    fn entry_ino(&self, _name: &str) -> Option<u64> {
        None
    }

    /// Iterate this directory. Stage 3 returns a boxed iterator so the
    /// trait stays object-safe; an `impl Iterator` shape would force
    /// a GAT. Names are `&'static str` per `DirEntry`'s comment.
    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a>;

    /// Snapshot up-to `max` entries starting at `cursor` and return
    /// them as `(owned_name, file_type)` pairs. Default impl walks
    /// `iter()` and clones each entry's `&'static str` to a `String`.
    /// Filesystems whose names live in non-static storage (e.g. the
    /// `MemFs` `BTreeMap<String, _>`) override this to return their
    /// real entries — `iter()` still returns empty for those, since
    /// the trait's `&'static str` payload can't be synthesised.
    ///
    /// Used by `sys_listdir` (kernel readdir surface). Cheap: a
    /// few dozen Strings per call at the typical scale.
    fn enumerate(
        &self,
        cursor: usize,
        max: usize,
    ) -> alloc::vec::Vec<(alloc::string::String, FileType)> {
        use alloc::string::ToString;
        self.iter()
            .skip(cursor)
            .take(max)
            .map(|de| (de.name.to_string(), de.file_type))
            .collect()
    }

    /// Resolve a single name component asynchronously. Default
    /// falls back to the sync `try_lookup`, so directories that only
    /// implement the sync side (procfs, devfs, initramfs) work
    /// transparently with async callers (resolve_async). The error
    /// contract is [`DirOps::try_lookup`]'s.
    fn lookup_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        let r = self.try_lookup(name);
        Box::pin(async move { r })
    }

    /// Look up a child as a directory asynchronously. Default
    /// falls back to the sync `try_lookup_dir`.
    fn lookup_dir_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        let r = self.try_lookup_dir(name);
        Box::pin(async move { r })
    }

    /// Snapshot entries asynchronously. Default delegates to the
    /// synchronous [`DirOps::enumerate`], so a directory that only
    /// implements the sync side (procfs, debugfs, efivarfs, mqueuefs)
    /// enumerates through the async callers too — `sys_listdir`
    /// (libc `readdir`'s backend) and `getdents64` both drive this,
    /// and the old default (`Err(Unsupported)`) made every such
    /// directory list as empty through `listdir`, which has no sync
    /// fallback of its own: `ls /proc` printed nothing and `ps` saw
    /// no processes while direct-path reads worked. Disk-backed
    /// filesystems keep their real async override (their sync
    /// `enumerate` is a stub that returns empty); a directory whose
    /// sync enumeration cannot serve a request must override this
    /// and return a real error, never rely on `Unsupported` to mean
    /// "ask again synchronously".
    fn enumerate_async<'a>(
        &'a self,
        cursor: usize,
        max: usize,
    ) -> FsFuture<'a, alloc::vec::Vec<(alloc::string::String, FileType)>> {
        let entries = self.enumerate(cursor, max);
        Box::pin(async move { Ok(entries) })
    }

    /// Linux `->iterate_shared`: up to `max` entries starting at directory
    /// position `pos`, each with the position that resumes after it
    /// ([`ReaddirEntry::next`]). `getdents` drives this.
    ///
    /// Positions are the filesystem's own cookies, opaque to the caller,
    /// and must satisfy:
    ///
    /// - The VFS emits `.` and `..` at [`DIR_POS_DOT`] and
    ///   [`DIR_POS_DOTDOT`] and calls this with `pos >= DIR_POS_FIRST`;
    ///   [`DIR_POS_FIRST`] is the start of the listing. Every `next` is at
    ///   least [`DIR_POS_FIRST`] and at most [`DIR_POS_MAX`]. A filesystem
    ///   that stores `.` and `..` (ext2, a FAT subdirectory) may list them;
    ///   the VFS passes over them.
    /// - Resuming at an entry's `next` continues with the entries after it.
    ///   An entry neither added nor removed since the listing started (or
    ///   was rewound) is returned exactly once across a sequence of reads,
    ///   each started at the last `next` the previous one returned —
    ///   whatever else was created, unlinked or renamed in between. A
    ///   position is therefore NOT an ordinal: it must survive the removal
    ///   of the entries before it (POSIX `readdir`, Linux btrfs
    ///   `DIR_INDEX` offsets, tmpfs `simple_offset`, ext2/FAT byte offsets).
    /// - Fewer than `max` entries means the listing is exhausted, or that
    ///   the directory is damaged after them: the call at the last `next`
    ///   returns the error.
    /// - Any position a `next` named stays valid after the entry it followed
    ///   is removed (`telldir`/`seekdir` round-trip).
    ///
    /// The default serves [`readdir_by_ordinal`], which meets this only for a
    /// directory whose entry set does not change; every mutable filesystem
    /// overrides it.
    fn readdir_async<'a>(&'a self, pos: u64, max: usize) -> FsFuture<'a, Vec<ReaddirEntry>> {
        Box::pin(readdir_by_ordinal(self, pos, max))
    }

    /// `->open` of a directory where that is more than taking a reference: a
    /// server opens it for an open(2) with these flags. The answer is the
    /// directory as that open file has it. `None`: there is nothing to do.
    fn open_dir<'a>(&'a self, _flags: u32) -> Option<FsFuture<'a, TcbArc<dyn DirOps>>> {
        None
    }

    /// [`FileOps::unopened`] for a directory ([`Self::open_dir`]).
    fn unopened(&self) -> Option<TcbArc<dyn DirOps>> {
        None
    }

    /// [`FileOps::positioned`] for an open directory.
    fn positioned(&self) -> bool {
        true
    }

    /// [`Self::readdir_async`] for an open directory whose per-open state
    /// is `stream` — `->iterate_shared` with the file's `private_data`.
    /// `getdents64` calls this one. A directory whose positions are not
    /// stable on their own keeps what makes them stable in `stream`
    /// (overlayfs's merged listing, `ovl_iterate`); the default keeps
    /// nothing and reads at `pos`.
    fn readdir_stream_async<'a>(
        &'a self,
        stream: &'a DirStream,
        pos: u64,
        max: usize,
    ) -> FsFuture<'a, Vec<ReaddirEntry>> {
        let _ = stream;
        self.readdir_async(pos, max)
    }

    /// This directory's permission bits (low 12 bits of the mode).
    /// Default `0o755` (rwxr-xr-x) — deliberately NOT group/other-
    /// writable: dbus/systemd reject `XDG_RUNTIME_DIR` (and refuse to
    /// create a session bus) if a directory stats as world-writable,
    /// which a hardcoded `0o777` used to make every dir look. A writable
    /// filesystem (memfs) overrides with a `chmod`-settable value so
    /// `chmod(2)` on a directory reflects in `stat`.
    fn dir_mode(&self) -> u16 {
        0o755
    }

    /// Set this directory's permission bits. Default no-op (read-only
    /// filesystems ignore it); memfs stores it so `dir_mode` reflects it.
    fn set_dir_mode(&self, _perms: u16) {}

    /// Set this directory's permission bits asynchronously. Disk-backed
    /// filesystems override this to persist the inode update; the default
    /// preserves the synchronous behaviour of synthetic filesystems.
    fn set_dir_mode_async<'a>(&'a self, perms: u16) -> FsFuture<'a, ()> {
        self.set_dir_mode(perms);
        Box::pin(async { Ok(()) })
    }

    /// POSIX owner ids for a directory inode. Writable filesystems override
    /// this so mount-root `uid=`/`gid=` and directory chown round-trip through
    /// path stat, fstat on directory fds, and access checks.
    fn dir_owners(&self) -> (u32, u32) {
        (0, 0)
    }

    /// Update a directory inode's POSIX owner ids. Read-only/synthetic
    /// filesystems retain the no-op default.
    fn set_dir_owners(&self, _uid: u32, _gid: u32) {}

    /// Update a directory inode's POSIX owner ids asynchronously.
    /// Disk-backed filesystems override this to persist the inode update.
    fn set_dir_owners_async<'a>(&'a self, uid: u32, gid: u32) -> FsFuture<'a, ()> {
        self.set_dir_owners(uid, gid);
        Box::pin(async { Ok(()) })
    }

    /// [`FileOps::set_times_async`] for the directory inode.
    fn set_dir_times_async<'a>(
        &'a self,
        _atime_ns: Option<WallNs>,
        _mtime_ns: Option<WallNs>,
    ) -> FsFuture<'a, ()> {
        Box::pin(async { Err(FsError::Unsupported) })
    }

    /// [`FileOps::set_new_times`] of the directory.
    fn set_new_dir_times<'a>(&'a self, times: NewTimes) -> FsFuture<'a, ()> {
        self.set_dir_times_async(times.atime_ns, times.mtime_ns)
    }

    /// [`FileOps::allow_utime`] of the directory.
    fn dir_allow_utime(&self) -> u16 {
        0
    }

    /// [`FileOps::inode_flags`] of the directory: nothing is made, removed or
    /// renamed in an immutable one, and only made in an append-only one.
    fn dir_inode_flags(&self) -> u32 {
        0
    }

    /// [`FileOps::fileattr_get`] of the directory.
    fn dir_fileattr_get<'a>(&'a self, _fsx: bool) -> FsFuture<'a, FileAttr> {
        Box::pin(async move { self.inode_attrs().fileattr() })
    }

    /// [`FileOps::fileattr_set`] of the directory.
    fn dir_fileattr_set<'a>(&'a self, _attr: FileAttr) -> FsFuture<'a, ()> {
        Box::pin(async { Err(FsError::Unsupported) })
    }

    /// Commit directory entries and metadata (`data_only` models
    /// `fdatasync(2)` on an open directory descriptor).
    fn fsync<'a>(&'a self, _data_only: bool) -> FsFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    /// Commit all dirty state belonging to this directory's filesystem.
    fn syncfs<'a>(&'a self) -> FsFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    /// Asynchronous ioctl transport for an open directory descriptor. The
    /// syscall layer derives `input` and `out_size` from Linux `_IOC`; directory
    /// fd wrappers forward the request here exactly as ordinary files use
    /// [`FileOps::ioctl_async`].
    fn ioctl_async<'a>(
        &'a self,
        _cmd: u32,
        _arg: u64,
        _input: &'a [u8],
        _out_size: usize,
    ) -> FsFuture<'a, FsIoctlReply> {
        Box::pin(async { Err(FsError::Unsupported) })
    }

    /// [`Self::ioctl_async`] for a request without output that makes a
    /// directory below this one, which is to be born with `attrs` (a btrfs
    /// subvolume). The default is for a filesystem that has no such request, or
    /// whose server decides what it makes.
    fn ioctl_new_dir_async<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        input: &'a [u8],
        _attrs: NewDirAttrs,
    ) -> FsFuture<'a, FsIoctlReply> {
        self.ioctl_async(cmd, arg, input, 0)
    }

    /// [`FileOps::ioctl_user`] for an open directory descriptor: guarded
    /// user-memory access through `context`, for ioctls whose argument is
    /// not a fixed `_IOC_SIZE` image (fscrypt's `FS_IOC_ADD_ENCRYPTION_KEY`
    /// reads a variable-length key after its struct). `Unsupported` falls
    /// back to [`Self::ioctl_async`].
    fn ioctl_user<'a>(
        &'a self,
        _cmd: u32,
        _arg: u64,
        _context: &'a dyn IoctlContext,
    ) -> FsFuture<'a, u64> {
        Box::pin(async { Err(FsError::Unsupported) })
    }

    /// [`FileOps::ioctl_domain`] for a directory descriptor: the
    /// same explicit-declaration rule applies to every `DirOps`
    /// that overrides `ioctl_user` or `ioctl_async`.
    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::FRAME
    }

    /// [`FileOps::ioctl_user_scoped`] for a directory descriptor.
    fn ioctl_user_scoped<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        context: &'a dyn IoctlContext,
    ) -> FsFuture<'a, u64> {
        ioctl_domain::scope_ioctl(self.ioctl_domain(), context, |context| {
            self.ioctl_user(cmd, arg, context)
        })
    }

    /// [`FileOps::ioctl_async_scoped`] for a directory descriptor.
    fn ioctl_async_scoped<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        input: &'a [u8],
        out_size: usize,
    ) -> FsFuture<'a, FsIoctlReply> {
        ioctl_domain::scope_ioctl_async(self.ioctl_domain(), || {
            self.ioctl_async(cmd, arg, input, out_size)
        })
    }

    /// [`Self::ioctl_new_dir_async`] dispatched in
    /// [`Self::ioctl_domain`].
    fn ioctl_new_dir_async_scoped<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        input: &'a [u8],
        attrs: NewDirAttrs,
    ) -> FsFuture<'a, FsIoctlReply> {
        ioctl_domain::scope_ioctl_async(self.ioctl_domain(), || {
            self.ioctl_new_dir_async(cmd, arg, input, attrs)
        })
    }

    /// Create a filesystem-native snapshot of `source` below this directory.
    ///
    /// The syscall layer resolves the source fd before calling this method, so
    /// filesystem drivers receive a stable directory object rather than a raw
    /// process-local descriptor. Drivers must reject cross-filesystem sources.
    fn snapshot_async<'a>(
        &'a self,
        _source: TcbArc<dyn DirOps>,
        _name: &'a str,
        _readonly: bool,
    ) -> FsFuture<'a, ()> {
        Box::pin(async { Err(FsError::Unsupported) })
    }

    /// Snapshot variant that attaches the new filesystem quota group to parent
    /// groups and optionally installs hard limits. Filesystems without native
    /// hierarchical quotas reject it without changing the namespace.
    fn snapshot_with_quota_async<'a>(
        &'a self,
        _source: TcbArc<dyn DirOps>,
        _name: &'a str,
        _readonly: bool,
        _quota: FsQuotaInherit,
    ) -> FsFuture<'a, ()> {
        Box::pin(async { Err(FsError::Unsupported) })
    }

    // ── Stage-4 r/w surface ──────────────────────────────────────

    /// Remove the file entry named `name` from this directory.
    fn unlink<'a>(&'a self, _name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move { Err(FsError::Unsupported) })
    }

    /// Create a new empty file named `name` and return a handle.
    fn create<'a>(&'a self, _name: &'a str) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move { Err(FsError::Unsupported) })
    }

    /// Create an empty file with its final mode and owner. The caller becomes
    /// its owner and may pass set-user-ID bits, so no one may see the file
    /// with another owner or mode first (`inode_init_owner` runs before
    /// `d_instantiate`).
    ///
    /// Every filesystem that keeps an owner or a mode for each file overrides
    /// this and gives the inode both before its name is there. The default is
    /// for one that keeps neither (FAT) or that sets them after
    /// [`Self::create`]: if it refuses to, the file goes again and the
    /// refusal is the answer.
    fn create_with_attrs<'a>(
        &'a self,
        name: &'a str,
        perms: u16,
        uid: u32,
        gid: u32,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            let file = self.create(name).await?;
            let given = match file.set_owners(uid, gid).await {
                Ok(()) | Err(FsError::Unsupported) => file.set_perms(perms).await,
                refused => refused,
            };
            match given {
                Ok(()) | Err(FsError::Unsupported) => Ok(file),
                Err(error) => {
                    drop(file);
                    let _ = self.unlink(name).await;
                    Err(error)
                }
            }
        })
    }

    /// Have the filesystem's server make a file or a node: it gives it an owner,
    /// and gets the `mode` as the caller of the system call gave it, with the
    /// umask beside it (`fuse_create_open`, `fuse_mknod`). `None` where the VFS
    /// sees to both ([`Self::create_with_attrs`], [`Self::mknod_with_attrs`]).
    fn create_served<'a>(
        &'a self,
        _what: ServedCreate<'a>,
        _mode: u16,
    ) -> Option<FsFuture<'a, TcbArc<dyn FileOps>>> {
        None
    }

    /// Create an S_IFSOCK node named `name` (the inode Linux materialises
    /// for a pathname AF_UNIX `bind()`), with the given permission bits.
    /// Default: unsupported — `bind` to a pathname on a filesystem that can't
    /// hold a socket inode fails with EPERM.
    fn create_socket<'a>(
        &'a self,
        _name: &'a str,
        _perms: u16,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move { Err(FsError::Unsupported) })
    }

    /// Create a pathname socket with its creator's filesystem identity.
    /// Legacy backends apply ownership after creation; backends with native
    /// support must initialise ownership and its quota charge before publishing
    /// the directory entry. Forwarding directories preserve all attributes.
    fn create_socket_with_attrs<'a>(
        &'a self,
        name: &'a str,
        perms: u16,
        uid: u32,
        gid: u32,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            let file = self.create_socket(name, perms).await?;
            match file.set_owners(uid, gid).await {
                Ok(()) | Err(FsError::Unsupported) => Ok(file),
                Err(error) => {
                    drop(file);
                    let _ = self.unlink(name).await;
                    Err(error)
                }
            }
        })
    }

    /// Create a device node or FIFO named `name` of the given file type (char or
    /// block) with the Linux `dev_t` `rdev` (`(major << 8) | minor` in the
    /// common small-number encoding). Default: unsupported. devfs overrides it
    /// so `mknod`/`mknodat` from udev create a real `/dev/<name>` char/block
    /// node that `stat`s as `S_IFCHR`/`S_IFBLK` with the right `st_rdev`.
    /// Until it is given an owner and a mode ([`Self::mknod_with_attrs`]) the
    /// node is root's and nobody else's, 0600 as devtmpfs makes one.
    /// Linux ref: `vfs_mknod` → `shmem_mknod` / `devtmpfs` (drivers/base/devtmpfs.c).
    fn mknod<'a>(
        &'a self,
        _name: &'a str,
        _file_type: FileType,
        _rdev: u64,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move { Err(FsError::Unsupported) })
    }

    /// [`Self::mknod`] with the final mode and owner of the node, as
    /// [`Self::create_with_attrs`] is [`Self::create`] with them. The default
    /// is for a [`Self::mknod`] whose nodes begin as root's and for root alone:
    /// each step opens the node to no one who may not have it in the end. If
    /// one is refused, the node goes again and the refusal is the answer.
    fn mknod_with_attrs<'a>(
        &'a self,
        name: &'a str,
        file_type: FileType,
        rdev: u64,
        perms: u16,
        uid: u32,
        gid: u32,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            let node = self.mknod(name, file_type, rdev).await?;
            let given = match node.set_owners(uid, gid).await {
                Ok(()) | Err(FsError::Unsupported) => node.set_perms(perms).await,
                refused => refused,
            };
            match given {
                Ok(()) | Err(FsError::Unsupported) => Ok(node),
                Err(error) => {
                    drop(node);
                    let _ = self.unlink(name).await;
                    Err(error)
                }
            }
        })
    }

    /// Create a new empty subdirectory named `name`.
    fn mkdir<'a>(&'a self, _name: &'a str) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        Box::pin(async move { Err(FsError::Unsupported) })
    }

    /// [`Self::mkdir`] with the final mode and owner of the directory. A
    /// filesystem that keeps both overrides this and gives them to the inode
    /// before its name is there; elsewhere they are set afterwards, and if that
    /// is refused the directory goes again.
    fn mkdir_with_attrs<'a>(
        &'a self,
        name: &'a str,
        attrs: NewDirAttrs,
    ) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        Box::pin(async move {
            let dir = self.mkdir(name).await?;
            let given = match dir.set_dir_owners_async(attrs.uid, attrs.gid).await {
                Ok(()) => dir.set_dir_mode_async(attrs.perms).await,
                refused => refused,
            };
            if let Err(error) = given {
                drop(dir);
                let _ = self.rmdir(name).await;
                return Err(error);
            }
            Ok(dir)
        })
    }

    /// [`Self::mkdir`] where it is a server that gives the new directory its
    /// owner and mode (`fuse_mkdir`): `mode` is the one asked for, less `umask`.
    /// `None` where [`Self::mkdir_with_attrs`] gives it both.
    fn mkdir_with_mode<'a>(
        &'a self,
        _name: &'a str,
        _mode: u16,
        _umask: u16,
    ) -> Option<FsFuture<'a, TcbArc<dyn DirOps>>> {
        None
    }

    /// Remove the empty subdirectory named `name`.
    fn rmdir<'a>(&'a self, _name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move { Err(FsError::Unsupported) })
    }

    /// Create a symlink entry named `name` pointing at the textual
    /// `target` path.
    fn symlink<'a>(
        &'a self,
        _name: &'a str,
        _target: &'a str,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move { Err(FsError::Unsupported) })
    }

    /// [`Self::symlink`] with the owner of the new link, as
    /// [`Self::create_with_attrs`] is [`Self::create`] with it. The mode of a
    /// link is always 0777. A filesystem that keeps an owner for each file
    /// overrides this and gives it to the inode before its name is there;
    /// elsewhere it is set afterwards, and if it is refused the link goes again.
    fn symlink_with_owner<'a>(
        &'a self,
        name: &'a str,
        target: &'a str,
        uid: u32,
        gid: u32,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            let link = self.symlink(name, target).await?;
            match link.set_owners(uid, gid).await {
                Ok(()) | Err(FsError::Unsupported) => Ok(link),
                Err(error) => {
                    drop(link);
                    let _ = self.unlink(name).await;
                    Err(error)
                }
            }
        })
    }

    /// Rename the entry `old_name` to `new_name` within this
    /// directory.
    fn rename<'a>(&'a self, _old_name: &'a str, _new_name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move { Err(FsError::Unsupported) })
    }

    /// Atomically rename into `new_dir`. `flags` uses Linux RENAME_* bits.
    fn rename_to<'a>(
        &'a self,
        _old_name: &'a str,
        _new_dir: &'a dyn DirOps,
        _new_name: &'a str,
        _flags: u32,
    ) -> FsFuture<'a, ()> {
        Box::pin(async move { Err(FsError::Unsupported) })
    }

    /// [`Self::rename_to`] with `RENAME_WHITEOUT`: in the same step `old_name`
    /// becomes a character device 0/0 (`WHITEOUT_DEV`) with mode 0 of the
    /// user and group `owner`. Nobody finds the name missing in between, and
    /// where it cannot be made nothing is renamed. With `noreplace` an
    /// existing `new_name` is refused, as with `RENAME_NOREPLACE`.
    ///
    /// The default answers `Unsupported` (`EINVAL`).
    fn rename_whiteout<'a>(
        &'a self,
        _old_name: &'a str,
        _new_dir: &'a dyn DirOps,
        _new_name: &'a str,
        _noreplace: bool,
        _owner: (u32, u32),
    ) -> FsFuture<'a, ()> {
        Box::pin(async move { Err(FsError::Unsupported) })
    }

    /// Hard-link the entry `old_name` under `new_name` within this
    /// directory, aliasing the same backing node. Same-parent only —
    /// the same restriction `rename` carries, for the same reason (a
    /// cross-parent form needs a registry-aware two-lock walk).
    /// Filesystems without hard links keep the `Unsupported` default
    /// (POSIX: `link(2)` on such an fs → EPERM).
    fn link<'a>(&'a self, _old_name: &'a str, _new_name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move { Err(FsError::Unsupported) })
    }

    /// Hard-link a source entry into a potentially different directory.
    fn link_to<'a>(
        &'a self,
        _old_name: &'a str,
        _new_dir: &'a dyn DirOps,
        _new_name: &'a str,
    ) -> FsFuture<'a, ()> {
        Box::pin(async move { Err(FsError::Unsupported) })
    }

    /// Downcast hook for filesystem-specific multi-directory operations.
    fn as_any(&self) -> Option<&dyn core::any::Any> {
        None
    }

    /// The check an open of `child`, a file the path walk found in this
    /// directory, makes against the directory (Linux `fscrypt_file_open`,
    /// which takes `dget_parent` of the opened dentry). The VFS asks for it
    /// on every open of an existing file except `O_PATH`, and on exec,
    /// before `O_TRUNC` truncates; a failure fails the open. `None` — the
    /// default, and the answer for any directory that is not encrypted —
    /// is no check. An encrypted directory refuses a regular file that does
    /// not carry its policy (`fscrypt_has_permitted_context`, `EPERM`),
    /// after first refusing a file whose own key is absent (`ENOKEY`), the
    /// order Linux checks them in.
    fn check_open_child<'a>(&'a self, _child: &'a dyn FileOps) -> Option<FsFuture<'a, ()>> {
        None
    }

    /// Link an already-existing file node into this directory under
    /// `name`, aliasing the passed `Arc` (the inode gains a name; the
    /// caller's fd keeps its own reference to the same node). This is the
    /// materialisation step for `O_TMPFILE` + `linkat(AT_EMPTY_PATH)`:
    /// `open(dir, O_TMPFILE)` mints a nameless inode, the process writes
    /// to it, then `linkat` gives it a path. The default rejects it (a
    /// filesystem that can't hold an externally-minted node → EOPNOTSUPP,
    /// so the caller falls back to a named temp + rename); tmpfs/memfs
    /// override it to insert the node into its directory map. `Busy` if
    /// `name` already exists (linkat never replaces an existing name).
    fn link_node<'a>(&'a self, _name: &'a str, _node: TcbArc<dyn FileOps>) -> FsFuture<'a, ()> {
        Box::pin(async move { Err(FsError::Unsupported) })
    }

    /// Create an unnamed regular inode owned by this filesystem, born with the
    /// permission and special bits `mode` and the owner `uid:gid`, whose quota
    /// is charged. If that cannot be, there is no inode and the refusal is the
    /// answer.
    ///
    /// The returned node can later be materialised with [`DirOps::link_node`].
    /// Filesystems which only support named creation retain the
    /// `Unsupported` default.
    fn tmpfile<'a>(
        &'a self,
        _mode: u32,
        _uid: u32,
        _gid: u32,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move { Err(FsError::Unsupported) })
    }

    /// Whether this directory can hold an anonymous `O_TMPFILE` inode and
    /// later materialise it via [`DirOps::link_node`]. The open handler
    /// checks this before minting the nameless inode so a directory on a
    /// read-only / non-tmpfs backing (which can't `link_node`) reports
    /// `O_TMPFILE` unsupported up front (Linux: EOPNOTSUPP) instead of
    /// handing back an fd that can never be linked. Default `false`;
    /// tmpfs/memfs overrides to `true`.
    fn supports_tmpfile(&self) -> bool {
        false
    }

    /// This directory, if it is one of devtmpfs, for a rename to it.
    fn devtmpfs_dir(&self) -> Option<TcbArc<devfs::DynamicDirectory>> {
        None
    }

    /// Whether [`DirOps::rename_to`] here takes `RENAME_EXCHANGE`. An overlay
    /// asks its upper before it copies anything up for an exchange.
    fn supports_exchange(&self) -> bool {
        false
    }

    /// Cheap answer to "does this directory carry a `system.posix_acl_access`
    /// attribute?", or `None` for "ask me properly".
    ///
    /// `may_create`/`may_delete` run on every create and every delete, and
    /// each one needs the directory's ACL. Fetching it through `get_xattr`
    /// builds a boxed future and takes the attribute lock for a directory
    /// that almost never has an ACL, which puts an allocation on the path
    /// of every `unlink`, `mkdir` and `O_CREAT`.
    ///
    /// The default is `None` — "I do not know" — so a filesystem that does
    /// not override this keeps the full lookup and cannot silently lose ACL
    /// enforcement by forgetting to implement a hint.
    fn access_acl_present(&self) -> Option<bool> {
        None
    }

    /// This directory's `system.posix_acl_default`, raw, if it has one.
    ///
    /// Creating anything inside a directory with a default ACL is not a
    /// umask operation: `fs/posix_acl.c::posix_acl_create` replaces the
    /// umask entirely with the inherited ACL, narrows the creation mode
    /// through it, and copies the default itself onto a new
    /// SUBDIRECTORY so inheritance keeps propagating. The umask lives in
    /// the syscall layer, so the decision has to be made there — this is
    /// what lets it ask.
    ///
    /// `None` by default: a filesystem without POSIX ACLs inherits nothing
    /// and the caller applies its umask as before.
    fn default_acl(&self) -> Option<Vec<u8>> {
        None
    }

    /// The directory inode's modification time, in wall-clock nanoseconds
    /// since the epoch; 0 means the filesystem does not track one.
    ///
    /// [`Stat`] carries mtime, but a directory never goes through
    /// `FileOps::stat` — path resolution hands back `DirOps` — so the stat
    /// path synthesised a zero. Every directory therefore looked like the
    /// epoch to `ls -l`, `make` and `rsync`.
    fn dir_mtime_ns(&self) -> WallNs {
        0
    }

    /// [`FileOps::atime_needs_update`] of a directory.
    fn dir_atime_needs_update(&self, _relatime: bool) -> bool {
        false
    }

    /// [`FileOps::update_atime`] of a directory.
    fn update_dir_atime(&self) {}

    /// Link count, device number and timestamps for the DIRECTORY inode —
    /// see [`FileOps::inode_attrs`]. A directory's `st_nlink` is Linux's
    /// `2 + subdirectories` (itself, its `.`, and one `..` per child), and
    /// `find`'s leaf optimisation reads it to decide whether a directory
    /// can contain subdirectories at all.
    fn inode_attrs(&self) -> InodeAttrs {
        InodeAttrs::default()
    }

    // ── extended attributes ───────────────────────────────────────────
    //
    // A directory is an inode, and on any filesystem with xattr support it
    // holds them: `setfattr` on a directory, an SELinux label on `/tmp`,
    // and `security.*` defaults for children all live here. `FileOps` alone
    // could not express that, because path resolution hands back a
    // `DirOps` for a directory and there is no `FileOps` to ask.
    //
    // Default `Unsupported`: this filesystem has no xattr store. Setting one
    // is then -EOPNOTSUPP, but on sysfs and devtmpfs, for which the syscall
    // layer keeps what a privileged caller sets.

    fn set_xattr<'a>(&'a self, _name: &'a str, _value: &'a [u8], _flags: u32) -> FsFuture<'a, ()> {
        Box::pin(async { Err(FsError::Unsupported) })
    }

    fn get_xattr<'a>(&'a self, _name: &'a str) -> FsFuture<'a, Vec<u8>> {
        Box::pin(async { Err(FsError::Unsupported) })
    }

    fn list_xattr<'a>(&'a self) -> FsFuture<'a, Vec<u8>> {
        Box::pin(async { Err(FsError::Unsupported) })
    }

    fn remove_xattr<'a>(&'a self, _name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async { Err(FsError::Unsupported) })
    }
}

// ── FsInstance ─────────────────────────────────────────────────────

/// [`FsInstance::inode_identity`] of the filesystems whose nodes are global, so
/// that every mount shows the same ones. No object has such an address.
/// LINUX-GAP: proc is one superblock for each PID namespace.
pub mod shared_inodes {
    pub const DEVTMPFS: usize = 1;
    /// Of the initial network namespace. Every other one's has inodes of its own.
    pub const SYSFS: usize = 2;
    pub const PROC: usize = 3;
    pub const CGROUP2: usize = 4;
    pub const DEBUGFS: usize = 5;
    pub const SECURITYFS: usize = 6;
    pub const MQUEUE: usize = 7;
    pub const TRACEFS: usize = 8;
}

/// What the filesystems of types with one superblock say
/// ([`FsInstance::superblock_identity`]) whose mounts are objects of their own here.
pub(crate) mod single_superblock {
    pub const EFIVARFS: (usize, u64) = (0, 1);
    pub const PSTORE: (usize, u64) = (0, 2);
    pub const CONFIGFS: (usize, u64) = (0, 3);
    pub const FUSECTL: (usize, u64) = (0, 4);
}

/// One mounted filesystem.
pub trait FsInstance: Send + Sync + 'static {
    /// The filesystem and the ID mapping of an ID-mapped mount
    /// (`is_idmapped_mnt`); `None` for any other.
    fn idmapped(&self) -> Option<(TcbArc<dyn FsInstance>, Arc<idmap::IdMap>)> {
        None
    }

    /// `sb->s_user_ns`: the user namespace the superblock belongs to, as
    /// [`super_owner::record`] was told when it was made. `None` is the initial
    /// one. The same for every view of the superblock, as
    /// [`Self::backing_identity`] is.
    fn user_ns(&self) -> Option<Arc<dyn NsOwner>> {
        super_owner::of(self.backing_identity())
    }

    /// Root directory. Path resolution starts here for any path under
    /// the mount.
    fn root(&self) -> TcbArc<dyn DirOps>;
    /// Human-readable name (for logging + lookups). Must remain
    /// stable across the FS's lifetime.
    fn name(&self) -> &str;

    /// The module that owns this filesystem instance, if it was
    /// registered by a loadable module — Linux `s_type->owner`. The
    /// default is `None`: every built-in filesystem. A module
    /// filesystem (G13) overrides this with its owner's id, so a
    /// mount pins it for as long as the filesystem is mounted,
    /// exactly as Linux's superblock holds
    /// `__module_get(fs->owner)` (`fs/super.c:875`) until the last
    /// `put_super` (`fs/super.c:427`).
    fn owner_module(&self) -> Option<u64> {
        None
    }

    /// Stable identity of the backing filesystem object.  This is distinct
    /// from an individual mount attachment: bind mounts must return the
    /// source filesystem's identity so VFS users can recognise two paths to
    /// the same inode.  The default is the concrete filesystem allocation;
    /// adapters that forward a source filesystem override it.
    fn backing_identity(&self) -> usize {
        self as *const Self as *const () as usize
    }

    /// What the [`InodeKey`]s of its inodes are unique in: filesystem objects that
    /// say the same show the same inodes, and are one superblock on Linux.
    /// Differs from [`Self::backing_identity`] where every mount is an object with
    /// a state of its own over shared inodes: the subvolumes of a btrfs, and
    /// pseudo filesystems whose nodes are global ([`shared_inodes`]). An address
    /// that `self` keeps from being used again, or one of those numbers.
    fn inode_identity(&self) -> usize {
        self.backing_identity()
    }

    /// What tells the superblock from others (`sget_fc`): filesystem objects that say
    /// the same are one on Linux. Differs from [`Self::inode_identity`] for a type with
    /// several superblocks that show the same inodes, or with one that is several
    /// objects here.
    fn superblock_identity(&self) -> (usize, u64) {
        (self.inode_identity(), 0)
    }

    /// Whether every mount of this filesystem is read-only regardless of the
    /// requested flags — Linux filesystems whose `fill_super` sets
    /// `SB_RDONLY` unconditionally (squashfs, isofs). The VFS then refuses
    /// writes at the mount (`mnt_want_write` -> EROFS) before any filesystem
    /// operation runs, so e.g. `link(2)` is EROFS, never EXDEV or EPERM.
    fn always_read_only(&self) -> bool {
        false
    }

    /// The single file this mount exposes, when the mount root is a FILE
    /// rather than a directory (Linux `mount --bind <file> <file2>`). Default
    /// `None` — a normal directory-rooted filesystem. A resolver that lands on
    /// a mount's root (empty relative path) consults this first: `Some(file)`
    /// means the mount point itself IS that file. systemd's ProtectHostname= /
    /// ProtectKernelTunables= bind a read-only copy of a procfs control file
    /// (e.g. /proc/sys/kernel/domainname) over itself; without a real
    /// file-rooted mount the path never appears in /proc/self/mountinfo and
    /// systemd's recursive read-only remount loops 32× then fails EBUSY
    /// (226/EXIT_NAMESPACE).
    fn root_file(&self) -> Option<TcbArc<dyn FileOps>> {
        None
    }

    /// Filesystem-specific mount options, as Linux's
    /// `super_operations::show_options` renders them: a `,`-prefixed list
    /// appended to the mount's flags in `/proc/mounts` and to the super
    /// options field of `/proc/<pid>/mountinfo`.
    ///
    /// Empty by default — a filesystem with no `show_options` (ramfs, and
    /// every synthetic mount here) contributes nothing, which is exactly
    /// what Linux prints for one.
    fn show_options(&self) -> String {
        String::new()
    }

    /// The superblock's writeback context (`sb->s_bdi`), for a filesystem
    /// that buffers writes in its page cache and lets the flusher write
    /// them (`writeback::BackingDevInfo`). The superblock's shutdown
    /// unregisters it after the final sync. `None` (the default) for a
    /// filesystem that writes through.
    fn bdi(&self) -> Option<TcbArc<writeback::BackingDevInfo>> {
        None
    }

    /// The filesystem's own part of `file_system_type->kill_sb`, run once
    /// when the superblock's last active reference goes, BEFORE the generic
    /// shutdown (`generic_shutdown_super`'s sync, then the writeback
    /// teardown). FUSE aborts its connection here, as `fuse_kill_sb_anon`
    /// does in `fuse_sb_destroy`, so that sync fails at once instead of
    /// waiting on a daemon that may never answer. The default does nothing.
    fn kill_sb(&self) {}

    /// `s_op->put_super`, after the last sync: gives up the superblocks that
    /// this one was made on top of. Whoever shuts it down shuts those down
    /// too, if nothing else uses them.
    fn put_super(&self) -> Vec<TcbArc<SuperActive>> {
        Vec::new()
    }

    /// The mount source this filesystem names itself by, as Linux's
    /// `super_operations::show_devname` prints it in the first field of
    /// `/proc/mounts` and the source field of `/proc/<pid>/mountinfo` —
    /// btrfs's `btrfs_show_devname` prints its device, whatever string the
    /// mount was made with. `None` (the default, and every filesystem
    /// without the operation) prints the mount's own source string
    /// (`mnt_devname`).
    fn show_devname(&self) -> Option<String> {
        None
    }

    /// The path of this mount's root inside the filesystem, which
    /// `/proc/<pid>/mountinfo` prints as its fourth field
    /// (`show_mountinfo` -> `show_path(m, mnt->mnt_root)`): `/` for a
    /// filesystem mounted at its own root, the subvolume's path (`/@`) for a
    /// btrfs subvolume mount, the bound directory for a bind mount.
    fn show_root(&self) -> String {
        String::from("/")
    }

    /// The filesystem type the mount listings print: Linux's `show_type`,
    /// `sb->s_type->name` plus `.<subtype>` for a superblock that has one
    /// (`fuse.portal`). It is the registered Linux type, where [`Self::name`]
    /// is this instance's own label — a FAT volume is named by its FAT width
    /// and lists as `vfat`, an in-memory tree under a label lists as `tmpfs`.
    /// The default is the name, for the filesystems whose name already is
    /// their Linux type.
    fn fs_type(&self) -> &str {
        self.name()
    }

    /// Whether this instance of a filesystem that can find its files by a handle
    /// (`sb->s_export_op->fh_to_dentry`) does. A FUSE server may say that it does
    /// not (`FUSE_NO_EXPORT_SUPPORT`).
    fn finds_by_handle(&self) -> bool {
        true
    }

    /// Whether it also finds one that it has not in use. A FUSE server has to offer
    /// that (`FUSE_EXPORT_SUPPORT`).
    fn looks_up_handles(&self) -> bool {
        true
    }

    /// The superblock magic `statfs(2)` reports as `f_type`: Linux's
    /// `sb->s_magic`, which every filesystem's `->statfs` copies into
    /// `buf->f_type`. The default derives it from [`Self::fs_type`]
    /// ([`super_magic::for_fs_type`]). A filesystem whose magic depends on
    /// the volume (minix), or that is another filesystem's superblock seen
    /// through a bind, answers itself.
    fn magic(&self) -> u64 {
        super_magic::for_fs_type(self.fs_type())
    }

    /// `statfs`'s `f_fsid` when the filesystem derives its own: ext2 and
    /// btrfs from their UUIDs, FUSE none at all. `None` — the default, and
    /// `simple_statfs` / every block filesystem's rule — is
    /// `huge_encode_dev(sb->s_dev)`, the `st_dev` of the files on it.
    fn statfs_fsid(&self) -> Option<u64> {
        None
    }

    /// The inode number of the directory above this mount's root inside its
    /// filesystem — `parent_ino(mnt_root)`, what `..` at the mount's root
    /// lists. A filesystem mounted at its own root has none (its root dentry
    /// is its own parent), which is the default `NotFound`; a bind of a
    /// subdirectory answers with the directory above it.
    fn root_parent_ino<'a>(&'a self) -> FsFuture<'a, u64> {
        Box::pin(async { Err(FsError::NotFound) })
    }

    /// The directory above this mount's root inside its filesystem
    /// (`mnt_root->d_parent`), where the root has the last component of
    /// [`Self::show_root`] for a name. `NotFound` for a filesystem mounted at
    /// its own root.
    fn root_parent<'a>(&'a self) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        Box::pin(async { Err(FsError::NotFound) })
    }

    /// Query filesystem-wide capacity. Synthetic filesystems retain the
    /// conservative default used before this interface existed.
    fn statfs<'a>(&'a self) -> FsFuture<'a, FsStat> {
        Box::pin(async {
            Ok(FsStat {
                block_size: 4096,
                name_len: 255,
                fragment_size: 4096,
                ..FsStat::default()
            })
        })
    }

    /// Reconfigure a live filesystem from its filesystem-specific option
    /// string (`mount -o remount` / `fsconfig(CMD_RECONFIGURE)`).
    fn reconfigure(&self, _options: &str) -> Result<(), FsError> {
        Err(FsError::Unsupported)
    }

    /// Reconfigure with the superblock flags as well (Linux passes them in
    /// `fc->sb_flags`/`fc->sb_flags_mask` to `->reconfigure`): `sb_flags`
    /// under `sb_mask` are what the remount sets, so a filesystem that has to
    /// act on `SB_RDONLY` flipping (commit and stop writing, or start again)
    /// can. The default ignores the flags and applies `options`.
    fn reconfigure_sb(&self, _sb_flags: u64, _sb_mask: u64, options: &str) -> Result<(), FsError> {
        self.reconfigure(options)
    }

    /// [`Self::reconfigure_sb`] for a filesystem that has to wait (a remount
    /// read-only commits and flushes). `reconfigure_super` calls this one;
    /// the default runs the synchronous hook.
    fn reconfigure_sb_async<'a>(
        &'a self,
        sb_flags: u64,
        sb_mask: u64,
        options: &'a str,
    ) -> FsFuture<'a, ()> {
        Box::pin(async move { self.reconfigure_sb(sb_flags, sb_mask, options) })
    }

    // ── Disk quota (quotactl) ──────────────────────────────────────
    // Filesystems that support per-id disk quotas (tmpfs with usrquota /
    // grpquota) implement these; the rest inherit `Unsupported` (ESRV/ENOSYS
    // shaped as `Unsupported` at the syscall boundary).

    /// `Q_QUOTAON` — begin enforcing `kind` quotas.
    fn quota_on(&self, _kind: QuotaKind) -> Result<(), FsError> {
        Err(FsError::Unsupported)
    }
    /// `Q_QUOTAOFF` — stop enforcing `kind` quotas.
    fn quota_off(&self, _kind: QuotaKind) -> Result<(), FsError> {
        Err(FsError::Unsupported)
    }
    /// `Q_GETQUOTA` — read one id's usage + limits.
    fn quota_get(&self, _kind: QuotaKind, _id: u32) -> Result<FsDqBlk, FsError> {
        Err(FsError::Unsupported)
    }
    /// `Q_GETNEXTQUOTA` — read the first id `>= id` that has an entry, with its
    /// usage + limits.
    fn quota_get_next(&self, _kind: QuotaKind, _id: u32) -> Result<(u32, FsDqBlk), FsError> {
        Err(FsError::Unsupported)
    }
    /// `Q_SETQUOTA` — set one id's limits/usage (only the fields flagged in
    /// `blk.valid`).
    fn quota_set(&self, _kind: QuotaKind, _id: u32, _blk: &FsDqBlk) -> Result<(), FsError> {
        Err(FsError::Unsupported)
    }
    /// `Q_GETINFO` — read a quota type's grace periods + flags.
    fn quota_get_info(&self, _kind: QuotaKind) -> Result<FsDqInfo, FsError> {
        Err(FsError::Unsupported)
    }
    /// `Q_SETINFO` — set a quota type's grace periods + flags.
    fn quota_set_info(&self, _kind: QuotaKind, _info: &FsDqInfo) -> Result<(), FsError> {
        Err(FsError::Unsupported)
    }
    /// `Q_SYNC` — flush in-core quotas (a no-op for RAM-backed tmpfs).
    fn quota_sync(&self) -> Result<(), FsError> {
        Err(FsError::Unsupported)
    }
}

/// Which quota a `quotactl` request targets. tmpfs supports user + group
/// (Linux `PRJQUOTA` is not implemented).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum QuotaKind {
    User,
    Group,
}

/// `QIF_*` field-valid flags (Linux `<linux/quota.h>`) — which fields of an
/// [`FsDqBlk`] a `Q_SETQUOTA` caller actually set, and which a `Q_GETQUOTA`
/// reply fills.
pub const QIF_BLIMITS: u32 = 1;
pub const QIF_SPACE: u32 = 2;
pub const QIF_ILIMITS: u32 = 4;
pub const QIF_INODES: u32 = 8;
pub const QIF_BTIME: u32 = 16;
pub const QIF_ITIME: u32 = 32;
pub const QIF_USAGE: u32 = QIF_SPACE | QIF_INODES;
pub const QIF_TIMES: u32 = QIF_BTIME | QIF_ITIME;
pub const QIF_ALL: u32 = QIF_BLIMITS | QIF_SPACE | QIF_ILIMITS | QIF_INODES | QIF_BTIME | QIF_ITIME;

/// `IIF_*` field-valid flags for [`FsDqInfo`] on `Q_SETINFO`.
pub const IIF_BGRACE: u32 = 1;
pub const IIF_IGRACE: u32 = 2;
pub const IIF_FLAGS: u32 = 4;
pub const IIF_ALL: u32 = IIF_BGRACE | IIF_IGRACE | IIF_FLAGS;

/// One id's disk-quota state, in the filesystem's natural units: block limits
/// and usage are in **fs blocks** (4 KiB) and inode counts are absolute; the
/// `quotactl` syscall converts to/from Linux's 1-KiB quota-block ABI. `btime`/
/// `itime` are soft-limit grace deadlines in wall-clock seconds. `valid` is a
/// `QIF_*` mask.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct FsDqBlk {
    pub blocks_hard: u64,
    pub blocks_soft: u64,
    pub blocks_used: u64,
    pub inodes_hard: u64,
    pub inodes_soft: u64,
    pub inodes_used: u64,
    pub btime: u64,
    pub itime: u64,
    pub valid: u32,
}

/// A quota type's grace periods + flags (Linux `struct if_dqinfo`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct FsDqInfo {
    /// Block-limit grace period, seconds.
    pub bgrace: u64,
    /// Inode-limit grace period, seconds.
    pub igrace: u64,
    pub flags: u32,
    pub valid: u32,
}

// ── Path resolution ────────────────────────────────────────────────

/// The part of `may_lookup` that a walk has to ask itself: a filesystem that
/// does not admit the caller is not asked for a name either.
fn may_search(dir: &dyn DirOps) -> Result<(), FsError> {
    if dir.admits_caller() {
        Ok(())
    } else {
        Err(FsError::PermissionDenied)
    }
}

/// Resolve a slash-separated relative path against `root`. Stage-3
/// rules (per spec §4):
///
/// - Reject leading `/` — `root` IS the mount root, no ambient root
///   exists for resolution to escape into.
/// - Reject `..` — parent traversal is Stage 4 (spec §3.2 calls out
///   resolver-scope guarantees that the Stage-3 walker doesn't yet
///   need to enforce because it can't walk up).
/// - Reject empty path. The caller already has `root`; opening an
///   empty path is a programming error, not "open the root".
/// - Empty segments (consecutive `/`) and a single trailing `/` are
///   tolerated — common in user-supplied paths.
/// - ASCII-only at the byte level. We don't reject non-ASCII (the
///   archive may carry UTF-8 names) but we don't normalise either.
///
/// Returns the file at the leaf. Stage 3 has no `lookup_dir` traffic
/// because the initramfs is single-level — every CPIO entry is a leaf
/// directly under the root.
pub fn resolve(root: TcbArc<dyn DirOps>, path: &str) -> Result<TcbArc<dyn FileOps>, FsError> {
    resolve_dentry(pathwalk::Dentry::detached_root(root), path)
}

/// Resolve relative to an existing VFS dentry root.
///
/// Mount-aware callers use this form so repeated walks share Linux-style
/// dentry identity instead of constructing a new root name object.
pub fn resolve_dentry(root: TcbArc<Dentry>, path: &str) -> Result<TcbArc<dyn FileOps>, FsError> {
    if path.is_empty() {
        return Err(FsError::InvalidPath);
    }
    if path.as_bytes()[0] == b'/' {
        return Err(FsError::InvalidPath);
    }

    if let Some(result) = resolve_cached_dentry(root.clone(), path) {
        return result;
    }

    let mut current = root;
    let mut last_component: Option<&str> = None;

    for segment in path.split('/') {
        if segment.is_empty() {
            continue;
        } // tolerate //
        if segment == ".." {
            return Err(FsError::InvalidPath);
        }
        if segment == "." {
            continue;
        } // tolerate .

        // Hold the previous "leaf candidate" — if there's another
        // segment after it, it has to have been a directory.
        if let Some(prev) = last_component.take() {
            // Per-component dcache fallback (#2901 D1): the whole-path
            // RCU probe above only fires when every component is warm.
            // A hit descends without a filesystem lookup; a negative
            // dentry is final (published only after both lookup shapes
            // miss); Retry falls through to the reference walk below.
            match pathwalk::resolve_directory(current.clone(), prev) {
                pathwalk::FastDirectory::Hit(directory) => {
                    current = directory;
                    last_component = Some(segment);
                    continue;
                }
                pathwalk::FastDirectory::Negative => return Err(FsError::NotFound),
                pathwalk::FastDirectory::Retry => {}
            }
            let current_dir = current.directory().ok_or(FsError::NotFound)?;
            may_search(&*current_dir)?;
            let token = pathwalk::lookup_token(&current, prev);
            match current_dir.try_lookup_dir(prev) {
                Ok(d) => {
                    current = token
                        .and_then(|token| {
                            pathwalk::cache_directory(&current, prev, token, d.clone())
                        })
                        .unwrap_or_else(|| pathwalk::reference_directory(&current, prev, d));
                }
                // Only a genuine miss of both lookup shapes is cached as a
                // negative dentry; any other failure reaches the caller and
                // leaves the dcache untouched (Linux `lookup_slow`).
                Err(FsError::NotFound) => {
                    match current_dir.try_lookup(prev) {
                        Ok(file) => {
                            if let Some(token) = token {
                                let file_type = file.stat().mode.file_type;
                                let _ =
                                    pathwalk::cache_file(&current, prev, token, file, file_type);
                            }
                        }
                        Err(FsError::NotFound) => {
                            if let Some(token) = token {
                                pathwalk::cache_negative(&current, prev, token);
                            }
                        }
                        Err(error) => return Err(error),
                    }
                    return Err(FsError::NotFound);
                }
                Err(error) => return Err(error),
            }
        }
        last_component = Some(segment);
    }

    let leaf = last_component.ok_or(FsError::InvalidPath)?;
    // Per-component dcache fallback (#2901 D1) for the leaf: a warm
    // leaf skips the filesystem lookup; a negative dentry is final.
    match pathwalk::resolve_file(current.clone(), leaf) {
        pathwalk::FastFile::Hit(file) => return Ok(file),
        pathwalk::FastFile::Negative => return Err(FsError::NotFound),
        pathwalk::FastFile::Retry => {}
    }
    let current_dir = current.directory().ok_or(FsError::NotFound)?;
    may_search(&*current_dir)?;
    let token = pathwalk::lookup_token(&current, leaf);
    let file = match current_dir.try_lookup(leaf) {
        Ok(file) => file,
        Err(FsError::NotFound) => {
            match current_dir.try_lookup_dir(leaf) {
                Ok(directory) => {
                    if let Some(token) = token {
                        let _ = pathwalk::cache_directory(&current, leaf, token, directory);
                    }
                }
                Err(FsError::NotFound) => {
                    if let Some(token) = token {
                        pathwalk::cache_negative(&current, leaf, token);
                    }
                }
                Err(error) => return Err(error),
            }
            return Err(FsError::NotFound);
        }
        Err(error) => return Err(error),
    };
    if let Some(token) = token {
        let file_type = file.stat().mode.file_type;
        let _ = pathwalk::cache_file(&current, leaf, token, file.clone(), file_type);
    }
    Ok(file)
}

/// Attempt a complete lookup from warmed RCU dentries only.
///
/// `None` requests reference walk; it is not a lookup error. Symlinks,
/// uncached components, overlapping mutation, and non-participating
/// filesystems all return `None`. A returned `Result` is final for the sampled
/// namespace state and owns every node reference it exposes.
pub fn resolve_cached(
    root: TcbArc<dyn DirOps>,
    path: &str,
) -> Option<Result<TcbArc<dyn FileOps>, FsError>> {
    resolve_cached_dentry(pathwalk::Dentry::detached_root(root), path)
}

/// Dentry-root form of [`resolve_cached`], used by mount-aware path walkers.
pub fn resolve_cached_dentry(
    root: TcbArc<Dentry>,
    path: &str,
) -> Option<Result<TcbArc<dyn FileOps>, FsError>> {
    pathwalk::map_fast_file(pathwalk::resolve_file(root, path))
}

/// Resolve a directory-only relative walk. RCU cache hits call no filesystem
/// method; a miss performs the ordinary reference walk and warms each dentry.
///
/// `Err(NotFound)` covers both an absent component and one that is not a
/// directory; any other error is the filesystem's lookup failure, returned
/// as is and never cached.
fn resolve_directory_dentry(root: TcbArc<Dentry>, path: &str) -> Result<TcbArc<Dentry>, FsError> {
    match pathwalk::resolve_directory(root.clone(), path) {
        pathwalk::FastDirectory::Hit(directory) => return Ok(directory),
        pathwalk::FastDirectory::Negative => return Err(FsError::NotFound),
        pathwalk::FastDirectory::Retry => {}
    }
    let mut current = root;
    for component in path.split('/') {
        if component.is_empty() || component == "." {
            continue;
        }
        if component == ".." {
            return Err(FsError::InvalidPath);
        }
        // Per-component dcache fallback (#2901 D1): same shape as
        // `resolve_async_dentry_ext` — a warm component skips the
        // filesystem lookup; a negative dentry is final (published
        // only after both lookup shapes miss).
        match pathwalk::resolve_directory(current.clone(), component) {
            pathwalk::FastDirectory::Hit(directory) => {
                current = directory;
                continue;
            }
            pathwalk::FastDirectory::Negative => return Err(FsError::NotFound),
            pathwalk::FastDirectory::Retry => {}
        }
        let directory = current.directory().ok_or(FsError::NotFound)?;
        may_search(&*directory)?;
        let token = pathwalk::lookup_token(&current, component);
        let next = match directory.try_lookup_dir(component) {
            Ok(next) => next,
            Err(FsError::NotFound) => {
                match directory.try_lookup(component) {
                    Ok(file) => {
                        if let Some(token) = token {
                            let file_type = file.stat().mode.file_type;
                            let _ =
                                pathwalk::cache_file(&current, component, token, file, file_type);
                        }
                    }
                    Err(FsError::NotFound) => {
                        if let Some(token) = token {
                            pathwalk::cache_negative(&current, component, token);
                        }
                    }
                    Err(error) => return Err(error),
                }
                return Err(FsError::NotFound);
            }
            Err(error) => return Err(error),
        };
        current = token
            .and_then(|token| pathwalk::cache_directory(&current, component, token, next.clone()))
            .unwrap_or_else(|| pathwalk::reference_directory(&current, component, next));
    }
    Ok(current)
}

/// [`resolve_directory_dentry`] for the `Option`-shaped mount-registry
/// helpers. A lookup failure reads as "no directory" to their callers, but
/// nothing about it is cached, so the next walk asks the filesystem again.
fn resolve_directory_cached(root: TcbArc<Dentry>, path: &str) -> Option<TcbArc<dyn DirOps>> {
    resolve_directory_dentry(root, path).ok()?.directory()
}

/// Which inode the directory at `path` below `root` is, if the dentry cache
/// has all of the way there. Never waits for the filesystem, for a caller that
/// may not.
pub fn cached_directory_inode(root: TcbArc<Dentry>, path: &str) -> Option<InodeKey> {
    match pathwalk::resolve_directory(root, path) {
        pathwalk::FastDirectory::Hit(found) => Some(found.directory()?.inode_key()),
        pathwalk::FastDirectory::Negative | pathwalk::FastDirectory::Retry => None,
    }
}

/// [`cached_directory_inode`] for what is not a directory.
pub fn cached_file_inode(root: TcbArc<Dentry>, path: &str) -> Option<InodeKey> {
    match pathwalk::resolve_file(root, path) {
        pathwalk::FastFile::Hit(found) => Some(found.inode_key()),
        pathwalk::FastFile::Negative | pathwalk::FastFile::Retry => None,
    }
}

/// Resolve a directory path through the dentry/reference-walk state machine.
///
/// This is the directory-only counterpart of [`resolve_async_dentry`]. It is
/// used by create/rename callers so the `DirOps` they eventually mutate comes
/// from the canonical dentry rather than a fresh filesystem wrapper.
pub fn resolve_directory_dentry_async<'a>(
    root: TcbArc<Dentry>,
    path: &'a str,
) -> FsFuture<'a, TcbArc<Dentry>> {
    Box::pin(async move {
        match pathwalk::resolve_directory(root.clone(), path) {
            pathwalk::FastDirectory::Hit(directory) => return Ok(directory),
            pathwalk::FastDirectory::Negative => return Err(FsError::NotFound),
            pathwalk::FastDirectory::Retry => {}
        }

        let mut current = root;
        for component in path
            .split('/')
            .filter(|component| !component.is_empty() && *component != ".")
        {
            if component == ".." {
                return Err(FsError::InvalidPath);
            }
            // Per-component dcache fallback (#2901 D1): same shape as
            // `resolve_async_dentry_ext` — a warm component skips the
            // filesystem lookup; a negative dentry is final (published
            // only after both lookup shapes miss).
            match pathwalk::resolve_directory(current.clone(), component) {
                pathwalk::FastDirectory::Hit(directory) => {
                    current = directory;
                    continue;
                }
                pathwalk::FastDirectory::Negative => return Err(FsError::NotFound),
                pathwalk::FastDirectory::Retry => {}
            }
            let directory = current.directory().ok_or(FsError::NotFound)?;
            may_search(&*directory)?;
            let token = pathwalk::lookup_token(&current, component);
            let next = match directory.lookup_dir_async(component).await {
                Ok(directory) => directory,
                Err(FsError::Unsupported) => directory.try_lookup_dir(component)?,
                Err(FsError::NotFound) => {
                    // A miss from the directory-shaped hook does not prove
                    // the name absent: it may be a regular file. Preserve
                    // that positive dentry so failure classification can
                    // distinguish ENOTDIR from ENOENT. This is the mirror of
                    // the file resolver's final-directory handling below.
                    // Only a miss of both shapes is cached negative; a
                    // lookup failure is returned and leaves no dentry.
                    let file = match directory.lookup_async(component).await {
                        Ok(file) => Some(file),
                        Err(FsError::Unsupported) => match directory.try_lookup(component) {
                            Ok(file) => Some(file),
                            Err(FsError::NotFound) => None,
                            Err(error) => return Err(error),
                        },
                        Err(FsError::NotFound) => None,
                        Err(error) => return Err(error),
                    };
                    if let Some(file) = file {
                        if let Some(token) = token {
                            // The walk needs only the file TYPE, which
                            // never changes; `stat_async` re-reads the
                            // INODE_ITEM from the tree for it (#2901 D2).
                            // The cached `stat()` is the walk's view.
                            let file_type = file.stat().mode.file_type;
                            let _ =
                                pathwalk::cache_file(&current, component, token, file, file_type);
                        }
                    } else if let Some(token) = token {
                        pathwalk::cache_negative(&current, component, token);
                    }
                    return Err(FsError::NotFound);
                }
                Err(error) => return Err(error),
            };
            current = token
                .and_then(|token| {
                    pathwalk::cache_directory(&current, component, token, next.clone())
                })
                .unwrap_or_else(|| pathwalk::reference_directory(&current, component, next));
        }
        Ok(current)
    })
}

/// Resolve a relative path asynchronously, with POSIX-2017 (SUSv4)
/// semantics:
///
/// - `.` and empty components are skipped per §4.13.
/// - `..` walks up one level, clamped at `root` (Linux semantics — the
///   spec leaves above-root behaviour implementation-defined; clamping
///   matches what every UNIX shell expects). The mount-root is the
///   bound; `..` from `/foo` returns the mount-root, never escapes
///   the mount.
/// - Symlinks encountered mid-path are followed transparently per
///   §4.13. A 40-hop cap (the SUSv4 minimum guarantee for SYMLOOP_MAX)
///   bounds the recursion; exceeding it returns
///   `FsError::InvalidPath` (POSIX would name this `ELOOP`).
/// - An absolute symlink target restarts the walk from `root`.
pub fn resolve_async<'a>(
    root: TcbArc<dyn DirOps>,
    path: &'a str,
) -> FsFuture<'a, TcbArc<dyn FileOps>> {
    resolve_async_dentry_ext(pathwalk::Dentry::detached_root(root), path, true)
}

/// Mount-aware form of [`resolve_async`] that preserves dentry identity.
pub fn resolve_async_dentry<'a>(
    root: TcbArc<Dentry>,
    path: &'a str,
) -> FsFuture<'a, TcbArc<dyn FileOps>> {
    resolve_async_dentry_ext(root, path, true)
}

/// Like [`resolve_async`] but returns the *final* path component as-is
/// when it is a symlink, instead of following it. Intermediate symlink
/// components are STILL followed (a symlink-to-directory mid-path is
/// normal). This is the resolution mode POSIX `readlink(2)`,
/// `lstat(2)` / `fstatat(AT_SYMLINK_NOFOLLOW)` and `open(O_NOFOLLOW)`
/// require: they must operate on the link itself, not its target.
pub fn resolve_async_nofollow<'a>(
    root: TcbArc<dyn DirOps>,
    path: &'a str,
) -> FsFuture<'a, TcbArc<dyn FileOps>> {
    resolve_async_dentry_ext(pathwalk::Dentry::detached_root(root), path, false)
}

/// Dentry-root form of [`resolve_async_nofollow`].
pub fn resolve_async_dentry_nofollow<'a>(
    root: TcbArc<Dentry>,
    path: &'a str,
) -> FsFuture<'a, TcbArc<dyn FileOps>> {
    resolve_async_dentry_ext(root, path, false)
}

/// Shared resolver body for [`resolve_async`] / [`resolve_async_nofollow`].
///
/// `follow_final` selects whether the last path component is followed
/// when it is a symlink: `true` is the classic follow-everything walk
/// (open / stat); `false` stops at and returns the final symlink node
/// itself (readlink / `*_NOFOLLOW`). Intermediate symlinks are followed
/// in both modes, and the SYMLOOP_MAX guard applies uniformly.
pub fn resolve_async_ext<'a>(
    root: TcbArc<dyn DirOps>,
    path: &'a str,
    follow_final: bool,
) -> FsFuture<'a, TcbArc<dyn FileOps>> {
    resolve_async_dentry_ext(pathwalk::Dentry::detached_root(root), path, follow_final)
}

pub fn resolve_async_dentry_ext<'a>(
    root: TcbArc<Dentry>,
    path: &'a str,
    follow_final: bool,
) -> FsFuture<'a, TcbArc<dyn FileOps>> {
    Box::pin(async move {
        walk_file(root, path, follow_final, false)
            .await
            .map(|(file, _)| file)
    })
}

/// The file an open resolves to and the directory the walk found it in.
pub type OpenTarget = (TcbArc<dyn FileOps>, Option<TcbArc<dyn DirOps>>);

/// [`resolve_async_dentry`] for an open: the file (a final symlink
/// followed) and the directory the walk found it in, Linux's `dget_parent`
/// of the opened dentry, which the open checks the file against
/// ([`DirOps::check_open_child`], `fscrypt_file_open`). The directory is
/// that of the last name the walk resolved, so a file reached through a
/// symlink is checked against the directory its target names, and a
/// hard-linked file against the directory it was opened through.
pub fn resolve_async_dentry_parent<'a>(
    root: TcbArc<Dentry>,
    path: &'a str,
) -> FsFuture<'a, OpenTarget> {
    Box::pin(walk_file(root, path, true, true))
}

/// [`resolve_async_dentry_parent`] with a final symlink returned as it is: for
/// a path whose links have been followed already, where one that is there now
/// was put there since.
pub fn resolve_async_dentry_parent_nofollow<'a>(
    root: TcbArc<Dentry>,
    path: &'a str,
) -> FsFuture<'a, OpenTarget> {
    Box::pin(walk_file(root, path, false, true))
}

/// [`resolve_async_dentry_parent`] from a directory.
pub fn resolve_async_parent<'a>(
    root: TcbArc<dyn DirOps>,
    path: &'a str,
) -> FsFuture<'a, OpenTarget> {
    resolve_async_dentry_parent(pathwalk::Dentry::detached_root(root), path)
}

/// Shared walk of [`resolve_async_dentry_ext`] and
/// [`resolve_async_dentry_parent`]: the final file, and with
/// `want_parent` the directory it was found in.
async fn walk_file<'a>(
    root: TcbArc<Dentry>,
    path: &'a str,
    follow_final: bool,
    want_parent: bool,
) -> Result<OpenTarget, FsError> {
    {
        if path.is_empty() {
            return Err(FsError::InvalidPath);
        }
        if path.as_bytes()[0] == b'/' {
            return Err(FsError::InvalidPath);
        }

        let mut parent = None;
        let found =
            pathwalk::resolve_file_in(root.clone(), path, want_parent.then_some(&mut parent));
        if let Some(result) = pathwalk::map_fast_file(found) {
            return result.map(|file| (file, parent));
        }

        // Components left to consume, head-first so symlink targets can
        // splice in at the front of the remainder. Ordinary components borrow
        // the caller's path: allocating a String for every segment made a
        // three-component procfs lookup request a 96-byte VecDeque buffer plus
        // three separate strings while the machine was already under OOM
        // pressure. Reserve the queue fallibly and allocate owned components
        // only for symlink targets whose read buffer cannot outlive the loop.
        let component_count = path.split('/').filter(|s| !s.is_empty()).count();
        let mut remaining: alloc::collections::VecDeque<alloc::borrow::Cow<'a, str>> =
            alloc::collections::VecDeque::new();
        remaining
            .try_reserve_exact(component_count)
            .map_err(|_| FsError::OutOfMemory)?;
        remaining.extend(
            path.split('/')
                .filter(|s| !s.is_empty())
                .map(alloc::borrow::Cow::Borrowed),
        );
        if remaining.is_empty() {
            return Err(FsError::InvalidPath);
        }

        // POSIX-2017 SYMLOOP_MAX guaranteed minimum (§<limits.h>): 8.
        // We pick 40 to match Linux, which has been the de-facto
        // ceiling user code expects since the 2.6 series.
        const SYMLOOP_MAX: usize = 40;
        let mut symlinks_followed = 0usize;

        // Walk position. `parent_chain` remembers the prefix so `..`
        // can pop one level without re-resolving from root each time.
        let mut current = root.clone();
        let mut parent_chain: alloc::vec::Vec<TcbArc<Dentry>> = alloc::vec::Vec::new();

        while let Some(seg) = remaining.pop_front() {
            if seg == "." {
                continue;
            }
            if seg == ".." {
                // Pop one level; if we're already at the mount-root,
                // .. is a no-op (POSIX root.. == root).
                if let Some(p) = parent_chain.pop() {
                    current = p;
                }
                continue;
            }

            // Decide intermediate vs final by peeking the queue.
            let is_final = remaining.is_empty();

            // Always lookup as file first. Even an "intermediate"
            // segment may be a symlink-to-directory, which is reached
            // through the file-shape lookup.
            //
            // Carve-out for nested subdirs that are dir-only (no
            // FileOps shape) — e.g. `/dev/pts` exists only as a
            // `lookup_dir` target on the parent. `lookup_async`
            // returns `NotFound` for those, but they're legitimate
            // intermediate components, so swallow the NotFound and
            // fall through to the lookup_dir_async branch below.
            // Per-component dcache fallback (#2901 D1): the whole-path RCU
            // probe above only fires when every component is warm.
            // Chromium stats thousands of distinct cache files, so the
            // leaf is almost always cold while its parents are warm —
            // without this probe every stat pays a full from-root
            // reference walk that re-resolves each warm parent through
            // the filesystem. A hit skips the filesystem lookup
            // entirely; a negative dentry is final (published only after
            // both lookup shapes miss); Retry falls through to the
            // reference walk below. Symlinks always take the reference
            // walk: the fast path returns Retry for them.
            if is_final {
                match pathwalk::resolve_file(current.clone(), &seg) {
                    pathwalk::FastFile::Hit(f) => {
                        let parent = if want_parent {
                            current.directory()
                        } else {
                            None
                        };
                        return Ok((f, parent));
                    }
                    pathwalk::FastFile::Negative => return Err(FsError::NotFound),
                    pathwalk::FastFile::Retry => {}
                }
            } else {
                match pathwalk::resolve_directory(current.clone(), &seg) {
                    pathwalk::FastDirectory::Hit(directory) => {
                        parent_chain
                            .try_reserve(1)
                            .map_err(|_| FsError::OutOfMemory)?;
                        parent_chain.push(current);
                        current = directory;
                        continue;
                    }
                    pathwalk::FastDirectory::Negative => return Err(FsError::NotFound),
                    pathwalk::FastDirectory::Retry => {}
                }
            }
            let current_dir = current.directory().ok_or(FsError::NotFound)?;
            may_search(&*current_dir)?;
            let file_token = pathwalk::lookup_token(&current, &seg);
            let f_result = current_dir.lookup_async(&seg).await;
            let f = match f_result {
                Ok(f) => f,
                Err(FsError::NotFound) if !is_final => {
                    let dir_token = pathwalk::lookup_token(&current, &seg);
                    let next = match current_dir.lookup_dir_async(&seg).await {
                        Ok(d) => d,
                        Err(FsError::Unsupported) => match current_dir.try_lookup_dir(&seg) {
                            Ok(directory) => directory,
                            Err(FsError::NotFound) => {
                                if let Some(token) = file_token {
                                    pathwalk::cache_negative(&current, &seg, token);
                                }
                                return Err(FsError::NotFound);
                            }
                            Err(e) => return Err(e),
                        },
                        Err(FsError::NotFound) => {
                            if let Some(token) = file_token {
                                pathwalk::cache_negative(&current, &seg, token);
                            }
                            return Err(FsError::NotFound);
                        }
                        Err(e) => return Err(e),
                    };
                    let next_dentry = dir_token
                        .and_then(|token| {
                            pathwalk::cache_directory(&current, &seg, token, next.clone())
                        })
                        .unwrap_or_else(|| pathwalk::reference_directory(&current, &seg, next));
                    parent_chain
                        .try_reserve(1)
                        .map_err(|_| FsError::OutOfMemory)?;
                    parent_chain.push(current);
                    current = next_dentry;
                    continue;
                }
                Err(FsError::NotFound) => {
                    // `DirOps` has split file- and directory-shaped lookup
                    // hooks, but the dcache has one Linux-shaped namespace.
                    // A miss from `lookup_async` alone therefore does not
                    // prove a negative dentry: the name may be a directory
                    // reachable through `lookup_dir_async`.  Publish that
                    // positive directory now so a caller's directory
                    // fallback can consume it without repeating the walk.
                    // Only cache Negative after both lookup shapes miss.
                    let directory = match current_dir.lookup_dir_async(&seg).await {
                        Ok(directory) => Some(directory),
                        Err(FsError::Unsupported) => match current_dir.try_lookup_dir(&seg) {
                            Ok(directory) => Some(directory),
                            Err(FsError::NotFound) => None,
                            Err(error) => return Err(error),
                        },
                        Err(FsError::NotFound) => None,
                        Err(error) => return Err(error),
                    };
                    if let Some(directory) = directory {
                        if let Some(token) = file_token {
                            let _ = pathwalk::cache_directory(&current, &seg, token, directory);
                        }
                    } else if let Some(token) = file_token {
                        pathwalk::cache_negative(&current, &seg, token);
                    }
                    return Err(FsError::NotFound);
                }
                Err(e) => return Err(e),
            };
            // The walk needs only the file TYPE, which never changes
            // (S_IFMT is immutable); `stat_async` re-reads the
            // INODE_ITEM from the tree on every component for it
            // (#2901 D2). The cached `stat()` is the walk's view — the
            // syscall stat path reports it the same way — so use it
            // here and skip the redundant re-read. The refresh is not
            // consumed anywhere else: the two walkers are `stat_async`'s
            // only callers for a type probe.
            let kind = f.stat().mode.file_type;
            if let Some(token) = file_token {
                let _ = pathwalk::cache_file(&current, &seg, token, f.clone(), kind);
            }

            // A final symlink in NoFollow mode is the target of the walk:
            // hand back the link node itself so readlink / lstat /
            // *_NOFOLLOW operate on the link, not its target. Intermediate
            // symlinks are always followed (the branch below), so a
            // symlink-to-directory mid-path still resolves normally.
            if kind == FileType::Symlink && is_final && !follow_final {
                return Ok((f, want_parent.then_some(current_dir)));
            }

            if kind == FileType::Symlink {
                if symlinks_followed >= SYMLOOP_MAX {
                    return Err(FsError::SymlinkLoop);
                }
                symlinks_followed += 1;
                // Read the target. POSIX symlink targets are bounded
                // by SYMLINK_MAX (typically 4096); we cap defensively
                // at a single page.
                // Path lookup is routinely exercised while reporting memory
                // pressure (`/proc/self/*`). An infallible page-sized Vec here
                // turned a recoverable kernel-heap miss into a whole-kernel
                // panic before kswapd/OOM teardown could run. Keep the same
                // one-page bound, but surface ENOMEM through the filesystem
                // error path when the slab cannot grow.
                let mut buf = alloc::vec::Vec::new();
                buf.try_reserve_exact(4096)
                    .map_err(|_| FsError::OutOfMemory)?;
                buf.resize(4096, 0);
                let n = f.read(0, &mut buf).await?;
                let target = core::str::from_utf8(&buf[..n]).map_err(|_| FsError::InvalidPath)?;
                let absolute = target.starts_with('/');
                if absolute {
                    // Restart from the mount-root for absolute targets.
                    parent_chain.clear();
                    current = root.clone();
                }
                // Splice target components at the front of remaining.
                // Push in reverse so the first target component pops
                // off the queue next.
                let target_component_count = target.split('/').filter(|s| !s.is_empty()).count();
                remaining
                    .try_reserve(target_component_count)
                    .map_err(|_| FsError::OutOfMemory)?;
                for component in target.rsplit('/').filter(|s| !s.is_empty()) {
                    let mut owned = alloc::string::String::new();
                    owned
                        .try_reserve_exact(component.len())
                        .map_err(|_| FsError::OutOfMemory)?;
                    owned.push_str(component);
                    remaining.push_front(alloc::borrow::Cow::Owned(owned));
                }
                continue;
            }

            if is_final {
                // Last component, ordinary file/dir. Hand back the
                // FileOps; the caller decides what to do with a Dir
                // (most likely an open-on-directory which different
                // syscalls treat differently).
                return Ok((f, want_parent.then_some(current_dir)));
            }

            // Intermediate: must be a directory we can descend into.
            if kind != FileType::Dir {
                return Err(FsError::NotFound);
            }
            let dir_token = pathwalk::lookup_token(&current, &seg);
            let next = match current_dir.lookup_dir_async(&seg).await {
                Ok(d) => d,
                Err(FsError::Unsupported) => current_dir.try_lookup_dir(&seg)?,
                Err(e) => return Err(e),
            };
            let next_dentry = dir_token
                .and_then(|token| pathwalk::cache_directory(&current, &seg, token, next.clone()))
                .unwrap_or_else(|| pathwalk::reference_directory(&current, &seg, next));
            parent_chain
                .try_reserve(1)
                .map_err(|_| FsError::OutOfMemory)?;
            parent_chain.push(current);
            current = next_dentry;
        }
        // We consumed every component without returning. Path
        // resolved to current_dir (a directory). Re-route through
        // a dummy lookup so callers get back something concrete —
        // POSIX `open(".")` returns a fd to the directory itself.
        // Until DirOps→FileOps coercion exists, surface this as
        // InvalidPath; callers wanting "open the directory" route
        // through dirfd APIs instead.
        Err(FsError::InvalidPath)
    }
}

// ── Pinned walk (Refs #3177, L3) ─────────────────────────────────────
//
// `resolve_async_dentry_ext` walks from a mount root with an empty
// parent chain: `..` as the first component is a no-op and a mountpoint
// mid-path is never crossed, because the covering mount was selected by
// string prefix before the walk started. The pinned walk starts from a
// process pin instead — a dentry, not a string — so it seeds the parent
// chain from the start dentry's own parents (up to the pinned root),
// crosses mounts by dentry (`follow_down` / `follow_up` via
// [`PinnedMountLookup`]), and reports where it stopped instead of
// failing the whole path: a caller creating a new leaf still needs the
// longest resolved prefix plus the remaining spelling.

/// One end of a pinned walk: a dentry and the mount it is on.
#[derive(Clone, Debug)]
pub struct PinnedStart {
    /// The directory itself.
    pub dentry: TcbArc<Dentry>,
    /// The attachment it belongs to (names the mount for `..`-up and
    /// for rendering the walked dentry back to a host path).
    pub mount: MountLink,
}

/// Scope flags a pinned walk enforces while walking (Linux `RESOLVE_*`,
/// `fs/namei.c`): refusals stop the walk with an error the caller maps
/// to -ELOOP / -EXDEV, instead of following the link or crossing the
/// mount and hoping a later string check notices.
#[derive(Clone, Copy, Debug, Default)]
pub struct PinnedScope {
    /// `RESOLVE_NO_SYMLINKS` — any symlink component stops the walk.
    pub no_symlinks: bool,
    /// `RESOLVE_NO_XDEV` — leaving the starting mount stops the walk.
    pub no_xdev: bool,
    /// The mount `NO_XDEV` is measured from, when it is not the walk's
    /// start mount: an `openat2` walk starts at the dirfd, so a crossing
    /// INTO the dirfd's mount (reached through the string-joined path)
    /// is allowed and only leaving it is refused. `None` measures from
    /// the start mount.
    pub xdev_mount: Option<u64>,
    /// `RESOLVE_NO_MAGICLINKS` — a proc-fd magic link stops the walk
    /// instead of jumping to the fd's file.
    pub no_magiclinks: bool,
    /// `nd_jump_link` of a walk with `RESOLVE_NO_XDEV`, `RESOLVE_BENEATH` or
    /// `RESOLVE_IN_ROOT` — a `/proc/<pid>` link leads out of it and stops it
    /// with `CrossDevice`. Under `RESOLVE_NO_XDEV` Linux follows one that
    /// stays on the mount it is on; this refuses that as well.
    pub no_jumps: bool,
    /// `RESOLVE_BENEATH` — the walk may not leave the pinned root: a `..`
    /// at it (`follow_dotdot`'s `in_root`) and an absolute symlink
    /// (`nd_jump_root`) stop it with `CrossDevice` (`-EXDEV`), where
    /// otherwise `..` stays and the link restarts at the root.
    pub beneath: bool,
    /// Stop AT a final `/proc/[pid]/exe` link instead of following it,
    /// so the caller can run the `ptrace_may_access` check on the link
    /// node itself (the stat retry's `stat_exe` mode).
    pub stop_at_exe: bool,
}

/// A directory or file kept alive, so that nothing else can take its place
/// while it is compared or named: what a walk is meant to reach, or what a
/// superblock holds for a rule on it ([`SuperActive::hold_inode`]).
#[derive(Clone)]
pub enum HeldInode {
    Dir(TcbArc<dyn DirOps>),
    File(TcbArc<dyn FileOps>),
}

impl core::fmt::Debug for HeldInode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Dir(dir) => write!(f, "HeldInode::Dir({:?})", dir.inode_key()),
            Self::File(file) => write!(f, "HeldInode::File({:?})", file.inode_key()),
        }
    }
}

impl HeldInode {
    /// The inode of `file`, which stays without what a server has open for that
    /// file ([`FileOps::unopened`]).
    pub fn of_file(file: TcbArc<dyn FileOps>) -> Self {
        match file.as_dir() {
            Some(dir) => Self::Dir(dir.unopened().unwrap_or(dir)),
            None => Self::File(file.unopened().unwrap_or(file)),
        }
    }

    /// Whether both are one inode. `false` where the filesystem gives no way
    /// to tell.
    pub fn is(&self, other: &Self) -> bool {
        // 0 stands for a number that the filesystem does not have.
        let known = |(dev, ino): (u64, u64)| dev != 0 && ino != 0;
        match (self, other) {
            (Self::Dir(a), Self::Dir(b)) => {
                let (id_a, id_b) = (a.dcache_identity(), b.dcache_identity());
                // The default identity is the address of a handle, and one
                // directory may have two; one a filesystem supplies is final.
                let address = |id: (usize, u64, u64)| (id.1, id.2) == (0, 0);
                let (a, b) = (
                    (a.inode_attrs().dev, a.ino()),
                    (b.inode_attrs().dev, b.ino()),
                );
                id_a == id_b || (address(id_a) && address(id_b) && known(a) && a == b)
            }
            (Self::File(a), Self::File(b)) => {
                let numbers_a = (a.inode_attrs().dev, a.ino());
                let numbers_b = (b.inode_attrs().dev, b.ino());
                if known(numbers_a) && known(numbers_b) {
                    numbers_a == numbers_b
                } else {
                    a.mmap_backing_identity() == b.mmap_backing_identity()
                }
            }
            _ => false,
        }
    }

    /// Whether the two, of one superblock, are known to be different inodes.
    /// `false` where the filesystem gives no way to tell, so this is not the
    /// opposite of [`Self::is`].
    pub fn is_another(&self, other: &Self) -> bool {
        let key = |inode: &Self| match inode {
            Self::Dir(dir) => dir.inode_key(),
            Self::File(file) => file.inode_key(),
        };
        let (a, b) = (key(self), key(other));
        a.ino != 0 && b.ino != 0 && a != b
    }
}

/// The directories a pinned walk looked a name up in, for the caller's
/// `may_lookup` (`fs/namei.c`): `link_path_walk` needs MAY_EXEC on the
/// directory it stands in before every component, `.` and `..` included,
/// and before it knows whether the component is there.
///
/// The walk records and the caller decides, so that the check can read ACLs
/// and credentials outside the walk's future. A directory that is refused
/// hides everything the walk found after it, its error included.
///
/// Linux starts some walks at an object it holds: a `dirfd`, or the file a
/// magic link jumps to. Here such a walk goes to that object by name, and
/// [`PinnedSearch::start_at`] keeps the way there out of the check. It is
/// kept out only when the name does lead to the object held.
#[derive(Debug, Default)]
pub struct PinnedSearch {
    /// The directories to check, in the order they were searched.
    pub dirs: alloc::vec::Vec<TcbArc<Dentry>>,
    /// A magic link on the way may not be followed by this caller.
    pub refused: bool,
    /// The owners of the links that `fs.protected_symlinks` lets nobody but
    /// them follow (`may_follow_link`).
    pub links: alloc::vec::Vec<u32>,
    /// The last magic link that was jumped through had nothing after it: the
    /// walk ended by that, and not by the lookup of a name.
    pub landed: bool,
    jump: Option<ProcJump>,
    /// How many of the components still ahead spell the way to `held`.
    exempt: usize,
    held: Option<HeldInode>,
    /// The directories of that way so far.
    skipped: alloc::vec::Vec<TcbArc<Dentry>>,
    /// The owner of a link at the end of that way, for `links`.
    skipped_link: Option<u32>,
}

/// What the `/proc/<tid>/{root,cwd,exe}` link of a thread, by its outer tid,
/// leads to.
pub type ProcJump = fn(u64, procfs::pid_ext::PidExtField) -> Option<HeldInode>;

impl PinnedSearch {
    pub fn new(jump: ProcJump) -> Self {
        Self {
            jump: Some(jump),
            ..Self::default()
        }
    }

    /// The next `components` spell the way to `held`.
    pub fn start_at(&mut self, components: usize, held: HeldInode) {
        self.end_skip(None);
        self.exempt = components;
        self.held = Some(held);
    }

    /// The first `components` ahead are not walked after all: the walk starts
    /// below them.
    pub fn walk_starts_below(&mut self, components: usize) {
        self.exempt = self.exempt.saturating_sub(components);
    }

    /// Whether the walk has gone all the way to what is held without having
    /// said what it found there.
    pub fn arrived(&self) -> bool {
        self.exempt == 0 && !self.skipped.is_empty()
    }

    /// The way to `held` ended at `reached`. Anywhere else, it was a walk like
    /// any other.
    pub fn end_skip(&mut self, reached: Option<HeldInode>) {
        let held = self.held.take();
        self.exempt = 0;
        if held
            .zip(reached)
            .is_some_and(|(held, reached)| held.is(&reached))
        {
            self.skipped.clear();
            self.skipped_link = None;
        } else {
            self.dirs.append(&mut self.skipped);
            self.links.extend(self.skipped_link.take());
        }
    }

    /// Whether the component noted last is on the way to what is held.
    fn on_exempt_way(&self) -> bool {
        self.exempt > 0 || self.arrived()
    }

    /// The walk is about to look a component up in `dir`.
    fn note(&mut self, dir: &TcbArc<Dentry>) -> Result<(), FsError> {
        if self.exempt > 0 {
            self.exempt -= 1;
            // `end_skip` may move these over, and cannot fail.
            self.dirs
                .try_reserve(self.skipped.len() + 1)
                .map_err(|_| FsError::OutOfMemory)?;
            self.skipped
                .try_reserve(1)
                .map_err(|_| FsError::OutOfMemory)?;
            self.skipped.push(TcbArc::clone(dir));
            return Ok(());
        }
        if self.arrived() {
            self.end_skip(dir.directory().map(HeldInode::Dir));
        }
        self.dirs.try_reserve(1).map_err(|_| FsError::OutOfMemory)?;
        self.dirs.push(TcbArc::clone(dir));
        Ok(())
    }

    /// `may_follow_link`: the walk is about to follow `link`, the last component
    /// of a path, in `dir`. With `fs.protected_symlinks` only its owner may, if
    /// `dir` is a sticky directory that everybody may write to and belongs to
    /// somebody else.
    fn note_last_link(&mut self, dir: &Dentry, link: &dyn FileOps) -> Result<(), FsError> {
        const STICKY_FOR_ALL: u16 = 0o1002;
        if !procfs::sys_fs::protected_symlinks() {
            return Ok(());
        }
        let Some(dir) = dir.directory() else {
            return Ok(());
        };
        let (owner, _) = link.owners();
        if dir.dir_mode() & STICKY_FOR_ALL != STICKY_FOR_ALL
            || (owner != idmap::INVALID_ID && owner == dir.dir_owners().0)
        {
            return Ok(());
        }
        // `end_skip` may move the other one over, and cannot fail.
        self.links
            .try_reserve(2)
            .map_err(|_| FsError::OutOfMemory)?;
        if self.on_exempt_way() {
            self.skipped_link = Some(owner);
        } else {
            self.links.push(owner);
        }
        Ok(())
    }
}

/// What the final component of a fully-resolved pinned walk is.
#[derive(Clone, Debug)]
pub enum PinnedTarget {
    /// A directory: [`PinnedWalk::dir`] is the directory itself.
    Directory,
    /// A non-directory leaf: [`PinnedWalk::dir`] is its parent, `name`
    /// the leaf spelling the caller asked for. `symlink` says that it is a
    /// symlink, which the walk was not to follow, or that one is mounted
    /// there, which no walk follows.
    Leaf {
        name: alloc::string::String,
        symlink: bool,
    },
    /// A proc-style magic link: to an open file (`/proc/self/fd/N`,
    /// `/dev/fd/N`), whose readlink text need not be a pathname
    /// (`pipe:[12345]`), or to the file a program runs from
    /// (`/proc/<pid>/exe`). The walk stops at the link so the caller can jump
    /// to that file instead of to whatever the text names. [`PinnedWalk::dir`] is
    /// the link's parent, `name` the link's spelling.
    MagicLink { name: alloc::string::String },
    /// A final `/proc/[pid]/exe` link the walk stopped at (see
    /// [`PinnedScope::stop_at_exe`): [`PinnedWalk::dir`] is the link's
    /// parent, `name` the link's spelling.
    ExeLink { name: alloc::string::String },
}

/// The outcome of a pinned walk: the furthest directory reached, the
/// mount it is on, and — when the whole path resolved — what the final
/// component is. A walk that stops early (missing component,
/// not-a-directory, symlink refusal, mount refusal) still reports the
/// prefix it reached plus the remaining spelling, so the caller can
/// render the full path and let the downstream re-resolution produce
/// the errno, exactly as the string funnel did.
#[derive(Debug)]
pub struct PinnedWalk {
    /// Furthest directory dentry reached (the target itself when the
    /// walk fully resolved to a directory).
    pub dir: TcbArc<Dentry>,
    /// Mount the reached directory is on.
    pub mount: MountLink,
    /// Components the walk did not consume (empty when fully resolved).
    pub remaining: alloc::vec::Vec<alloc::string::String>,
    /// The failure that stopped the walk, if any (`NotFound` for a
    /// missing component, `SymlinkLoop` for a loop or a refused
    /// symlink, `CrossDevice` for a refused mount crossing).
    pub error: Option<FsError>,
    /// Classification of the final component when fully resolved.
    pub target: Option<PinnedTarget>,
}

/// The mount lookups a pinned walk needs, behind one trait so the walk
/// runs against a per-task namespace or the global registry alike.
/// A `&dyn` of this is captured by the walker's async block, so the
/// trait is `Sync` — the future it builds must stay `Send`.
pub trait PinnedMountLookup: Sync {
    /// The attachment grafted at `dentry` on `covering`, if any
    /// (follow-down) — see [`VfsRegistry::mount_to_follow_down`].
    fn mount_to_follow_down(&self, dentry: &Dentry, covering: &MountLink) -> Option<MountLink>;
    /// The attachment with mount id `id`, if still mounted (follow-up).
    fn mount_by_id(&self, id: u64) -> Option<MountLink>;
    /// The attachment grafted at child `name` of `parent` on `covering`,
    /// by mount-table path — the consult that reaches a mount whose
    /// mountpoint name does not exist in the covering filesystem (a
    /// fresh mountpoint), where no dentry identity can match. `None`
    /// when no visible mount sits at that child path.
    fn mount_at_child(
        &self,
        parent: &Dentry,
        covering: &MountLink,
        name: &str,
    ) -> Option<MountLink>;
    /// Whether a visible mount sits strictly below child `name` of
    /// `parent` on `covering`, so the walk may descend a synthesised
    /// intermediate placeholder towards it instead of reporting the
    /// absent ancestor missing.
    fn has_mount_below_child(&self, parent: &Dentry, covering: &MountLink, name: &str) -> bool;
    /// The visible mount covering host path `path`, other than
    /// `exclude_id` — follow-up's covering derivation for a mount
    /// attached before its covering mount existed (boot assembly),
    /// whose recorded parent is therefore absent.
    fn covering_mount_of(&self, path: &str, exclude_id: u64) -> Option<MountLink>;
    /// Whether `path` is that of the root of the mount namespace
    /// ([`VfsRegistry::namespace_root`]), above which no `..` leads.
    fn is_namespace_root(&self, path: &str) -> bool;
}

impl PinnedMountLookup for MountNamespace {
    fn mount_to_follow_down(&self, dentry: &Dentry, covering: &MountLink) -> Option<MountLink> {
        self.store().mount_to_follow_down(dentry, covering)
    }
    fn mount_by_id(&self, id: u64) -> Option<MountLink> {
        MountNamespace::mount_by_id(self, id)
    }
    fn mount_at_child(
        &self,
        parent: &Dentry,
        covering: &MountLink,
        name: &str,
    ) -> Option<MountLink> {
        self.store().mount_at_child(parent, covering, name)
    }
    fn has_mount_below_child(&self, parent: &Dentry, covering: &MountLink, name: &str) -> bool {
        self.store().has_mount_below_child(parent, covering, name)
    }
    fn covering_mount_of(&self, path: &str, exclude_id: u64) -> Option<MountLink> {
        self.store().covering_mount_of(path, exclude_id)
    }
    fn is_namespace_root(&self, path: &str) -> bool {
        self.store().is_namespace_root(path)
    }
}

impl PinnedMountLookup for VfsRegistry {
    fn mount_to_follow_down(&self, dentry: &Dentry, covering: &MountLink) -> Option<MountLink> {
        VfsRegistry::mount_to_follow_down(self, dentry, covering)
    }
    fn mount_by_id(&self, id: u64) -> Option<MountLink> {
        VfsRegistry::mount_by_id(self, id)
    }
    fn mount_at_child(
        &self,
        parent: &Dentry,
        covering: &MountLink,
        name: &str,
    ) -> Option<MountLink> {
        VfsRegistry::mount_at_child(self, parent, covering, name)
    }
    fn has_mount_below_child(&self, parent: &Dentry, covering: &MountLink, name: &str) -> bool {
        VfsRegistry::has_mount_below_child(self, parent, covering, name)
    }
    fn covering_mount_of(&self, path: &str, exclude_id: u64) -> Option<MountLink> {
        VfsRegistry::covering_mount_of(self, path, exclude_id)
    }
    fn is_namespace_root(&self, path: &str) -> bool {
        VfsRegistry::is_namespace_root(self, path)
    }
}

/// Is `target` a proc-style magic link's non-pathname readlink text
/// (`pipe:[12345]`, `socket:[12345]`, `anon_inode:[...]`)? A real
/// pathname never has a bare `scheme:[...]` shape: absolute targets
/// start with `/` (the scheme would contain one) and relative targets
/// never carry a bracketed suffix.
fn is_magic_link_target(target: &str) -> bool {
    let Some((scheme, rest)) = target.split_once(':') else {
        return false;
    };
    !scheme.is_empty()
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && rest.starts_with('[')
}

/// Follow-down after arriving at `dentry` (Linux `follow_managed`):
/// switch onto the mount grafted there, and again onto any mount stacked
/// on that mount's root, until the topmost — an overmount records the
/// covered mount's root as its mountpoint, so one hop would stop in the
/// covered mount. `Err(CrossDevice)` when `NO_XDEV` refuses a crossing;
/// the caller stops the walk at the mountpoint.
fn follow_down_mount(
    mounts: &dyn PinnedMountLookup,
    dentry: TcbArc<Dentry>,
    mount: &MountLink,
    xdev: &XdevScope,
) -> Result<(TcbArc<Dentry>, MountLink), FsError> {
    let mut current = (dentry, mount.clone());
    // Each hop climbs to a mount attached after the one below it, so the
    // chain is finite; the bound only stops a corrupt table from spinning.
    for _ in 0..MAX_STACKED_MOUNTS {
        match mounts.mount_to_follow_down(&current.0, &current.1) {
            Some(link) => {
                xdev.cross(current.1.id, link.id)?;
                current = (link.root.clone(), link);
            }
            None => break,
        }
    }
    Ok(current)
}

/// What crossing into the mount at a child name yields: a directory
/// mount's root (after following any stack on it), or a file-rooted
/// mount, which the walk classifies as a leaf in the parent.
enum MountChildCross {
    Directory(TcbArc<Dentry>, MountLink),
    File(MountLink),
}

/// Consult the mount table for a mount grafted at child `name` of
/// `parent` on `covering` and cross into it — the path that reaches a
/// fresh mountpoint, whose name does not exist in the covering
/// filesystem for a dentry lookup to find. `None` when no visible
/// mount sits there; `Err(CrossDevice)` when `NO_XDEV` refuses.
fn cross_mount_child(
    mounts: &dyn PinnedMountLookup,
    parent: &Dentry,
    covering: &MountLink,
    name: &str,
    xdev: &XdevScope,
) -> Option<Result<MountChildCross, FsError>> {
    let link = mounts.mount_at_child(parent, covering, name)?;
    if let Err(error) = xdev.cross(covering.id, link.id) {
        return Some(Err(error));
    }
    // A mount stacked on this one's root is the visible one; follow
    // the stack exactly as arriving at a recorded mountpoint does.
    Some(
        follow_down_mount(mounts, link.root.clone(), &link, xdev).map(|(root, top)| {
            if top.root_is_file {
                MountChildCross::File(top)
            } else {
                MountChildCross::Directory(root, top)
            }
        }),
    )
}

/// Follow-down from a resolved directory component, with the
/// mount-table consult as the fallback when dentry identity did not
/// cross: an alias dentry for the mountpoint, an evicted or
/// never-cached mountpoint, a moved mount, or a synthesised
/// placeholder another namespace published. The returned mount is
/// file-rooted when the visible mount at the name is a file bind;
/// the caller classifies that as a leaf (final) or not-a-directory
/// (intermediate).
fn follow_down_or_child(
    mounts: &dyn PinnedMountLookup,
    parent: &Dentry,
    covering: &MountLink,
    name: &str,
    dentry: TcbArc<Dentry>,
    xdev: &XdevScope,
) -> Result<(TcbArc<Dentry>, MountLink), FsError> {
    let (next, next_mount) = follow_down_mount(mounts, dentry, covering, xdev)?;
    if next_mount.id != covering.id {
        return Ok((next, next_mount));
    }
    match cross_mount_child(mounts, parent, covering, name, xdev) {
        Some(Ok(MountChildCross::Directory(root, link))) => Ok((root, link)),
        Some(Ok(MountChildCross::File(link))) => Ok((link.root.clone(), link)),
        Some(Err(error)) => Err(error),
        None => Ok((next, next_mount)),
    }
}

/// The placeholder dentry for an absent ancestor of a mount: the
/// cached one when attach synthesis published it, else a reference
/// placeholder the walk descends without caching a negative.
fn placeholder_child(parent: &TcbArc<Dentry>, name: &str) -> TcbArc<Dentry> {
    if let Some(cached) = pathwalk::cached_child(parent, name) {
        if cached.is_mountpoint_placeholder() {
            return cached;
        }
    }
    pathwalk::reference_mountpoint_placeholder(parent, name, mountpoint_placeholder_dir())
}

/// The empty directory a synthesised mountpoint placeholder carries.
/// It is never the mounted filesystem's root: the placeholder is a
/// marker in the covering filesystem's namespace, and only the mount
/// table decides whether a walk crosses it.
fn mountpoint_placeholder_dir() -> TcbArc<dyn DirOps> {
    TcbArc::new(EmptyDir)
}

/// `RESOLVE_NO_XDEV` for one walk.
///
/// Linux starts a relative walk AT the dirfd (`path_init`), and under
/// `LOOKUP_NO_XDEV` refuses every mount crossing after that
/// (`__traverse_mounts`, `follow_dotdot`). The pinned walk instead walks
/// the dirfd's own path down from the root first, so the crossings it makes
/// before it stands on the dirfd's mount are that path, not the caller's:
/// they are allowed. Once the walk has stood on the base mount, any
/// crossing is refused. A base mount above the dirfd's own (nested mounts)
/// used to be refused on the way down.
struct XdevScope {
    no_xdev: bool,
    base: u64,
    /// The walk has stood on `base`.
    armed: core::sync::atomic::AtomicBool,
}

impl XdevScope {
    fn new(no_xdev: bool, base: u64, start: u64) -> Self {
        Self {
            no_xdev,
            base,
            armed: core::sync::atomic::AtomicBool::new(start == base),
        }
    }

    /// A crossing from mount `from` to mount `to`.
    fn cross(&self, from: u64, to: u64) -> Result<(), FsError> {
        use core::sync::atomic::Ordering::Relaxed;
        if !self.no_xdev {
            return Ok(());
        }
        if self.armed.load(Relaxed) || from == self.base {
            return Err(FsError::CrossDevice);
        }
        if to == self.base {
            self.armed.store(true, Relaxed);
        }
        Ok(())
    }
}

impl PinnedScope {
    /// Why a walk may not go through a magic link, if it may not
    /// (`nd_jump_link`).
    fn refused_jump(&self) -> Option<FsError> {
        if self.no_magiclinks {
            Some(FsError::SymlinkLoop)
        } else if self.no_jumps {
            Some(FsError::CrossDevice)
        } else {
            None
        }
    }
}

/// The last component `name` of a walk, on which a file is mounted. That may be
/// a symlink: a bind mount of `/proc/<pid>/exe` is one.
fn mounted_leaf(name: &str, mount: &MountLink) -> PinnedTarget {
    let symlink =
        (mount.fs.root_file()).is_some_and(|file| file.stat().mode.file_type == FileType::Symlink);
    PinnedTarget::Leaf {
        name: alloc::string::String::from(name),
        symlink,
    }
}

/// Bound on the mounts one follow-down or follow-up crosses in a row.
const MAX_STACKED_MOUNTS: usize = 64;

/// The host path of `dentry` on `mount`: the mount's path anchors the
/// `d_path` render inside it. `None` when `dentry` is not live under the
/// mount's root.
fn render_in_mount(dentry: &Dentry, mount: &MountLink) -> Option<String> {
    let rel = Dentry::d_path(dentry, &mount.root)?;
    Some(if mount.path == "/" {
        rel
    } else if rel == "/" {
        mount.path.clone()
    } else {
        alloc::format!("{}{rel}", mount.path)
    })
}

/// The `..` target when a walk stands on `mount`'s root: the dentry the
/// mount is attached at, in the covering mount. The recorded mountpoint
/// unless the dcache dropped it (eviction, not rename: a mountpoint is
/// not renamed under its mount), in which case it is looked up again by
/// the mount's path inside the covering filesystem.
async fn mountpoint_for_follow_up(
    mount: &MountLink,
    covering: &MountLink,
) -> Option<TcbArc<Dentry>> {
    match &mount.mountpoint {
        Some(mountpoint) if !mountpoint.is_dropped() => Some(mountpoint.clone()),
        _ => {
            let rel = if covering.path == "/" {
                mount.path.strip_prefix('/')?
            } else {
                let rest = mount.path.strip_prefix(covering.path.as_str())?;
                if !rest.is_empty() && !rest.starts_with('/') {
                    return None;
                }
                rest.trim_start_matches('/')
            };
            if rel.is_empty() {
                // Stacked on the covering mount's own root.
                return Some(covering.root.clone());
            }
            // Rebuild the mountpoint chain from the covering root:
            // existing components resolve as themselves, absent ones
            // (a fresh mountpoint, or one attached before its
            // covering mount existed) as placeholders, so `..` lands
            // beside the mountpoint with a parent chain to climb.
            // This never publishes a negative dentry for the name.
            let mut current = covering.root.clone();
            for component in rel.split('/').filter(|c| !c.is_empty()) {
                current = mountpoint_component(&current, component).await?;
            }
            Some(current)
        }
    }
}

/// The child `name` of `parent` on the way to a mountpoint: the entry that the
/// filesystem has there, or a placeholder. `None` when the filesystem could not
/// say.
///
/// [`attach_child_dentry`] for a caller that can wait. A disk filesystem
/// answers no synchronous lookup, and `/dev`, mounted before the root was, has
/// no mountpoint recorded either: without this no walk could leave it.
async fn mountpoint_component(parent: &TcbArc<Dentry>, name: &str) -> Option<TcbArc<Dentry>> {
    match pathwalk::cached_child(parent, name) {
        Some(cached) if cached.is_negative() => return attach_placeholder(parent, name, None),
        // A stat caches a directory in its shape as a file only, and that has no
        // children: then the filesystem is asked for the directory.
        Some(cached) if cached.directory().is_some() => return Some(cached),
        None if parent.is_mountpoint_placeholder() => {
            return attach_placeholder(parent, name, None);
        }
        _ => {}
    }
    let parent_dir = parent.directory()?;
    if !parent_dir.admits_caller() {
        // Not asked for a name. Nor does the placeholder go into the cache, as
        // there may be such a name.
        let dir = mountpoint_placeholder_dir();
        return Some(pathwalk::reference_mountpoint_placeholder(
            parent, name, dir,
        ));
    }
    let token = pathwalk::lookup_token(parent, name);
    match parent_dir.lookup_dir_async(name).await {
        Ok(directory) => {
            return Some(
                token
                    .and_then(|token| {
                        pathwalk::cache_directory(parent, name, token, directory.clone())
                    })
                    .unwrap_or_else(|| pathwalk::reference_directory(parent, name, directory)),
            );
        }
        // `InvalidPath`: there is something else than a directory.
        Err(FsError::NotFound | FsError::InvalidPath) => {}
        // Only the synchronous lookup knows directories here.
        Err(FsError::Unsupported) => return attach_child_dentry(parent, name, None),
        Err(_) => return None,
    }
    match parent_dir.lookup_async(name).await {
        Ok(file) => {
            let file_type = file.stat().mode.file_type;
            Some(
                token
                    .and_then(|token| {
                        pathwalk::cache_file(parent, name, token, file.clone(), file_type)
                    })
                    .unwrap_or_else(|| pathwalk::reference_file(parent, name, file, file_type)),
            )
        }
        Err(FsError::NotFound) => attach_placeholder(parent, name, None),
        Err(_) => None,
    }
}

/// The mount that `mount` is attached on (`mnt_parent`), `None` at the top of
/// the mount tree.
///
/// The recorded parent, unless there is none recorded (attached before its
/// covering mount existed, as boot assembly mounts /dev before /) or it is no
/// longer in this table (a namespace copy whose parent id named the source
/// table): then the covering mount is derived from the path, as the string
/// routing does.
///
/// The root of the namespace is the top (`choose_mountpoint`), and so is one that
/// was it ([`mnt_flags::PIVOTED`]).
/// LINUX-GAP: what is mounted at the root of the namespace is on nothing here,
/// also when it is stacked on another mount there. On Linux it is on that one,
/// where a `..` goes on to what is on top all the same.
fn mount_above(mounts: &dyn PinnedMountLookup, mount: &MountLink) -> Option<MountLink> {
    if mount.flags & mnt_flags::PIVOTED != 0 || mounts.is_namespace_root(&mount.path) {
        return None;
    }
    mount
        .parent
        .and_then(|id| mounts.mount_by_id(id))
        .or_else(|| mounts.covering_mount_of(&mount.path, mount.id))
}

/// Every directory on the way from `dir`, on `mount`, up to the root of the
/// mount tree, `dir` first: the walk of `security/landlock/fs.c`'s
/// `is_access_to_paths_allowed`, which steps from a mount's root to the parent
/// of the directory it is attached at.
///
/// A mountpoint itself is hidden by its mount and is left out, as Linux's
/// `jump_up` leaves it out. A directory that was moved out of the subtree a
/// bind mount shows ("disconnected") is followed to the root of its own
/// filesystem and then on from the mount's root.
///
/// `Err(NotFound)` when a rename or removal unhashed a directory on the way;
/// the caller resolves its path again.
pub fn ancestors_async<'a>(
    dir: TcbArc<Dentry>,
    mount: MountLink,
    mounts: &'a dyn PinnedMountLookup,
) -> FsFuture<'a, alloc::vec::Vec<(TcbArc<Dentry>, MountLink)>> {
    Box::pin(async move {
        let mut ancestors = alloc::vec::Vec::new();
        // A mount is climbed out of once. Two mounts stacked at `/` each
        // cover the other by path, so without this the walk could circle.
        let mut left: alloc::vec::Vec<u64> = alloc::vec::Vec::new();
        let (mut current, mut mount) = (dir, mount);
        loop {
            ancestors.push((current.clone(), mount.clone()));
            while TcbArc::ptr_eq(&current, &mount.root) {
                left.push(mount.id);
                let above = mount_above(mounts, &mount).filter(|above| !left.contains(&above.id));
                let Some(above) = above else {
                    return Ok(ancestors);
                };
                let Some(mountpoint) = mountpoint_for_follow_up(&mount, &above).await else {
                    return Err(FsError::NotFound);
                };
                (current, mount) = (mountpoint, above);
            }
            current = match current.parent() {
                Some(Some(parent)) => parent,
                // The root of a filesystem that is not the root of its mount.
                Some(None) => mount.root.clone(),
                None => return Err(FsError::NotFound),
            };
        }
    })
}

/// The `Ok(Some(..))` payload of [`follow_up_mount`]: the mountpoint
/// dentry in the covering mount, the covering mount itself, and the
/// re-seeded `..` chain from the mountpoint up to the pinned root.
/// (A named alias so the return type stays under clippy's
/// `type_complexity` threshold.)
type FollowUpMount = (
    TcbArc<Dentry>,
    MountLink,
    alloc::vec::Vec<(TcbArc<Dentry>, MountLink)>,
);

/// Follow-up from a mount root (Linux `follow_up`): `Ok(Some(..))` is
/// the mountpoint dentry in the covering mount plus the re-seeded `..`
/// chain from it up to the pinned root; `Ok(None)` is a detached mount
/// root (no covering mount recorded — `..` is a no-op); `Err` is a
/// `NO_XDEV` refusal to leave the starting mount.
async fn follow_up_mount(
    mounts: &dyn PinnedMountLookup,
    current_mount: &MountLink,
    pinned_root: &PinnedStart,
    xdev: &XdevScope,
) -> Result<Option<FollowUpMount>, FsError> {
    let Some(parent) = mount_above(mounts, current_mount) else {
        return Ok(None);
    };
    xdev.cross(current_mount.id, parent.id)?;
    // Linux `follow_up`: the walk moves to the covering mount, onto the
    // dentry THIS mount is attached at (`mnt_mountpoint`). The covering
    // mount's own mountpoint lies in a third filesystem.
    let Some(mountpoint) = mountpoint_for_follow_up(current_mount, &parent).await else {
        return Ok(None);
    };
    let chain = seed_parent_chain(&mountpoint, &parent, pinned_root);
    // Looked up again by the mount's path, which names the old place after a
    // rename above it. If that is not below the pinned root, it says nothing of
    // where the mount is, and must not lead out of the root.
    let recorded = (current_mount.mountpoint.as_ref()).is_some_and(|at| !at.is_dropped());
    let below_root = parent.id != pinned_root.mount.id
        || TcbArc::ptr_eq(&pinned_root.dentry, &parent.root)
        || is_pinned_root(chain.first().unwrap_or(&mountpoint), &parent, pinned_root);
    if !recorded && !below_root {
        return Ok(None);
    }
    let chain = chain.into_iter().map(|d| (d, parent.clone())).collect();
    Ok(Some((mountpoint, parent, chain)))
}

/// Whether `dentry`, on `mount`, is the directory `root` is pinned at
/// (`path_equal(&nd->path, &nd->root)`).
///
/// In Linux one directory has one dentry. Here it can have several: on a
/// filesystem outside the dcache every walk makes its own, and on the others
/// an evicted one is replaced. So two dentries of one mount are also the same
/// directory when they are one inode, or have one path.
fn is_pinned_root(dentry: &Dentry, mount: &MountLink, root: &PinnedStart) -> bool {
    if core::ptr::eq(dentry, TcbArc::as_ptr(&root.dentry)) {
        return true;
    }
    // The root of a mount does have just one.
    if mount.id != root.mount.id
        || TcbArc::ptr_eq(&root.dentry, &root.mount.root)
        || core::ptr::eq(dentry, TcbArc::as_ptr(&mount.root))
    {
        return false;
    }
    let one_inode = !dentry.is_mountpoint_placeholder()
        && !root.dentry.is_mountpoint_placeholder()
        && match (dentry.directory(), root.dentry.directory()) {
            (Some(a), Some(b)) => HeldInode::Dir(a).is(&HeldInode::Dir(b)),
            _ => false,
        };
    one_inode || dentry.is_at_the_path_of(&root.dentry)
}

/// Seed a `..` parent chain from the parents of `from`, on `mount`, up to the
/// pinned `root` (inclusive): `pop()` yields the immediate parent first, the
/// root last, so `..` from the root finds an empty chain and is a no-op.
/// Stops at a tree root (no parent) or an unhashed/stale dentry — the
/// chain is then short, and `..` clamps early rather than climbing
/// through a dentry that may already be dead. Empty when `from` IS
/// the pinned root.
fn seed_parent_chain(
    from: &Dentry,
    mount: &MountLink,
    root: &PinnedStart,
) -> alloc::vec::Vec<TcbArc<Dentry>> {
    let bound = TcbArc::as_ptr(&root.dentry);
    let mut chain: alloc::vec::Vec<TcbArc<Dentry>> = alloc::vec::Vec::new();
    if core::ptr::eq(from, bound) {
        return chain;
    }
    let mut at_bound = false;
    let mut cursor = from.parent();
    while let Some(Some(d)) = cursor {
        at_bound = core::ptr::eq(TcbArc::as_ptr(&d), bound);
        cursor = if at_bound { None } else { d.parent() };
        chain.push(d);
    }
    if !at_bound {
        // Not under the pinned root, or under another dentry of it.
        if is_pinned_root(from, mount, root) {
            chain.clear();
        } else if let Some(at) = chain.iter().position(|d| is_pinned_root(d, mount, root)) {
            chain.truncate(at + 1);
        }
    }
    chain.reverse();
    chain
}

/// Walk `path` (relative, no leading `/`) from a pinned start dentry,
/// with `..` clamped at the pinned root and mounts crossed by dentry.
///
/// This is [`resolve_async_dentry_ext`] with the start pinned: the
/// parent chain is seeded from the start dentry's own parents, an
/// absolute symlink target restarts at the pinned root (not a mount
/// root), and the result is the reached dentry rather than a `FileOps`
/// — so the caller renders the host path from the dentry (which follows
/// renames) instead of from the spelling it was given. Symlinks are
/// followed inline exactly as the ext walker follows them (40-hop cap,
/// targets spliced at the front of the remainder).
///
/// The walk reports partial progress: a missing component stops it at
/// the longest resolved prefix with the rest in [`PinnedWalk::remaining`],
/// so creating a new leaf still names the full path.
///
/// `search`, if given, collects the directories the walk searched.
pub fn resolve_pinned_async<'a>(
    start: PinnedStart,
    pinned_root: PinnedStart,
    path: &'a str,
    follow_final: bool,
    scope: PinnedScope,
    mounts: &'a dyn PinnedMountLookup,
    mut search: Option<&'a mut PinnedSearch>,
) -> FsFuture<'a, PinnedWalk> {
    Box::pin(async move {
        fn outcome(
            dir: TcbArc<Dentry>,
            mount: MountLink,
            remaining: alloc::collections::VecDeque<alloc::borrow::Cow<'_, str>>,
            error: Option<FsError>,
            target: Option<PinnedTarget>,
        ) -> Result<PinnedWalk, FsError> {
            Ok(PinnedWalk {
                dir,
                mount,
                remaining: remaining.iter().map(|c| c.clone().into_owned()).collect(),
                error,
                target,
            })
        }

        if path.is_empty() || path.as_bytes()[0] == b'/' {
            return outcome(
                start.dentry,
                start.mount,
                alloc::collections::VecDeque::new(),
                Some(FsError::InvalidPath),
                None,
            );
        }

        let component_count = path.split('/').filter(|s| !s.is_empty()).count();
        let mut remaining: alloc::collections::VecDeque<alloc::borrow::Cow<'a, str>> =
            alloc::collections::VecDeque::new();
        if remaining.try_reserve_exact(component_count).is_err() {
            return outcome(
                start.dentry,
                start.mount,
                alloc::collections::VecDeque::new(),
                Some(FsError::OutOfMemory),
                None,
            );
        }
        remaining.extend(
            path.split('/')
                .filter(|s| !s.is_empty())
                .map(alloc::borrow::Cow::Borrowed),
        );
        if remaining.is_empty() {
            // The path names the start itself ("/", ".", "//").
            return outcome(
                start.dentry.clone(),
                start.mount.clone(),
                remaining,
                None,
                Some(PinnedTarget::Directory),
            );
        }

        // POSIX-2017 SYMLOOP_MAX guaranteed minimum (§<limits.h>): 8.
        // We pick 40 to match Linux, which has been the de-facto
        // ceiling user code expects since the 2.6 series.
        const SYMLOOP_MAX: usize = 40;
        let mut symlinks_followed = 0usize;

        // Walk position, with the `..` chain seeded from the start
        // dentry's own parents up to the pinned root — the difference
        // from `resolve_async_dentry_ext`, whose chain starts empty.
        // Each entry carries the mount it is on: popping across a mount
        // boundary restores the mount the ancestor belongs to.
        let mut current = start.dentry.clone();
        let mut current_mount = start.mount.clone();
        let mut parent_chain: alloc::vec::Vec<(TcbArc<Dentry>, MountLink)> =
            seed_parent_chain(&start.dentry, &start.mount, &pinned_root)
                .into_iter()
                .map(|d| (d, start.mount.clone()))
                .collect();

        // `NO_XDEV` is measured from the dirfd's mount when the
        // caller supplied one (an `openat2` walk starts at the
        // dirfd), and from the walk's start mount otherwise.
        let xdev = XdevScope::new(
            scope.no_xdev,
            scope.xdev_mount.unwrap_or(start.mount.id),
            start.mount.id,
        );

        while let Some(seg) = remaining.pop_front() {
            if let Some(search) = search.as_deref_mut() {
                if let Err(error) = search.note(&current) {
                    remaining.push_front(seg);
                    return outcome(current, current_mount, remaining, Some(error), None);
                }
            }
            if seg == "." {
                continue;
            }
            if seg == ".." {
                // The pinned root is checked FIRST, as `follow_dotdot`
                // tests `path_equal(&nd->path, &nd->root)` before it
                // climbs: a walk that starts above the root and descends
                // into it (a host-absolute path walked from the global
                // root, bounded by a chrooted task's root) carries the
                // dentries above the root on its chain, and popping one
                // would climb out of the root.
                //
                // The root of the namespace is a bound of the same kind, for
                // whoever stands outside the pinned root, and so is one that a
                // pivot has left since.
                let mut follow_ups = 0;
                loop {
                    if is_pinned_root(&current, &current_mount, &pinned_root) {
                        // No-op at the pinned root (POSIX) — unless the
                        // walk is `RESOLVE_BENEATH`, which refuses it.
                        if scope.beneath {
                            remaining.push_front(alloc::borrow::Cow::Borrowed(".."));
                            return outcome(
                                current,
                                current_mount,
                                remaining,
                                Some(FsError::CrossDevice),
                                None,
                            );
                        }
                        parent_chain.clear();
                    } else if TcbArc::ptr_eq(&current, &current_mount.root)
                        && (current_mount.flags & mnt_flags::PIVOTED != 0
                            || mounts.is_namespace_root(&current_mount.path))
                    {
                        parent_chain.clear();
                    } else if let Some((parent, mount)) = parent_chain.pop() {
                        // Out of a mount (`follow_dotdot` under `LOOKUP_NO_XDEV`).
                        if mount.id != current_mount.id {
                            if let Err(error) = xdev.cross(current_mount.id, mount.id) {
                                remaining.push_front(alloc::borrow::Cow::Borrowed(".."));
                                return outcome(
                                    current,
                                    current_mount,
                                    remaining,
                                    Some(error),
                                    None,
                                );
                            }
                        }
                        current = parent;
                        current_mount = mount;
                    } else if follow_ups < MAX_STACKED_MOUNTS
                        && core::ptr::eq(
                            TcbArc::as_ptr(&current),
                            TcbArc::as_ptr(&current_mount.root),
                        )
                    {
                        // At a mount root below the pinned root: follow up
                        // onto the mountpoint (Linux `follow_up`), then
                        // take the `..` from there — it may be the pinned
                        // root, or another mount's root to climb out of.
                        follow_ups += 1;
                        match follow_up_mount(mounts, &current_mount, &pinned_root, &xdev).await {
                            Ok(Some((up, up_mount, chain))) => {
                                current = up;
                                current_mount = up_mount;
                                parent_chain = chain;
                                continue;
                            }
                            Ok(None) => {
                                // Detached mount root: `..` is a no-op.
                            }
                            Err(error) => {
                                remaining.push_front(alloc::borrow::Cow::Borrowed(".."));
                                return outcome(
                                    current,
                                    current_mount,
                                    remaining,
                                    Some(error),
                                    None,
                                );
                            }
                        }
                    }
                    // Else: at a tree root that is neither the pinned root
                    // nor a mount root (unseedable chain) — no-op.
                    break;
                }
                // `handle_dots` ends in `step_into`: the walk goes on to what is
                // mounted on the directory. Its `..` then leads to where the one
                // of that directory does, so the chain stays.
                match follow_down_mount(mounts, current.clone(), &current_mount, &xdev) {
                    Ok(on_top) => (current, current_mount) = on_top,
                    Err(error) => {
                        remaining.push_front(alloc::borrow::Cow::Borrowed(".."));
                        return outcome(current, current_mount, remaining, Some(error), None);
                    }
                }
                continue;
            }

            // Decide intermediate vs final by peeking the queue.
            let is_final = remaining.is_empty();

            // A synthesised mountpoint placeholder cached for this
            // name: the name does not exist in the covering
            // filesystem, so only the mount table can say whether
            // this walk crosses here (a mount in this namespace), or
            // descends towards a mount below it. No mount in this
            // table means the placeholder is another namespace's:
            // fall through to the reference walk, which misses in
            // the covering filesystem and reports NotFound without
            // publishing a negative over the placeholder.
            //
            // The same table is all there is to ask on the way to an object
            // the caller holds, where the way leads through a filesystem that
            // does not admit it.
            let table_only = search.as_deref().is_some_and(PinnedSearch::on_exempt_way)
                && (current.directory()).is_some_and(|dir| !dir.admits_caller());
            if table_only
                || pathwalk::cached_child(&current, &seg)
                    .is_some_and(|cached| cached.is_mountpoint_placeholder())
            {
                match cross_mount_child(mounts, &current, &current_mount, &seg, &xdev) {
                    Some(Ok(MountChildCross::Directory(root, link))) => {
                        if is_final {
                            return outcome(
                                root,
                                link,
                                remaining,
                                None,
                                Some(PinnedTarget::Directory),
                            );
                        }
                        if parent_chain.try_reserve(1).is_err() {
                            remaining
                                .push_front(alloc::borrow::Cow::Owned(seg.clone().into_owned()));
                            return outcome(
                                current,
                                current_mount,
                                remaining,
                                Some(FsError::OutOfMemory),
                                None,
                            );
                        }
                        parent_chain.push((current.clone(), current_mount.clone()));
                        current = root;
                        current_mount = link;
                        continue;
                    }
                    Some(Ok(MountChildCross::File(link))) => {
                        if is_final {
                            return outcome(
                                current,
                                current_mount,
                                remaining,
                                None,
                                Some(mounted_leaf(&seg, &link)),
                            );
                        }
                        remaining.push_front(alloc::borrow::Cow::Owned(seg.clone().into_owned()));
                        return outcome(
                            current,
                            current_mount,
                            remaining,
                            Some(FsError::NotFound),
                            None,
                        );
                    }
                    Some(Err(error)) => {
                        remaining.push_front(alloc::borrow::Cow::Owned(seg.clone().into_owned()));
                        return outcome(current, current_mount, remaining, Some(error), None);
                    }
                    None if is_final
                        && mounts.has_mount_below_child(&current, &current_mount, &seg) =>
                    {
                        // The absent ancestor of a mount, as the
                        // final component: a directory the walk can
                        // stand on (stat, a mkdir parent), on the
                        // covering mount.
                        return outcome(
                            placeholder_child(&current, &seg),
                            current_mount,
                            remaining,
                            None,
                            Some(PinnedTarget::Directory),
                        );
                    }
                    None if !is_final
                        && mounts.has_mount_below_child(&current, &current_mount, &seg) =>
                    {
                        if parent_chain.try_reserve(1).is_err() {
                            remaining
                                .push_front(alloc::borrow::Cow::Owned(seg.clone().into_owned()));
                            return outcome(
                                current,
                                current_mount,
                                remaining,
                                Some(FsError::OutOfMemory),
                                None,
                            );
                        }
                        parent_chain.push((current.clone(), current_mount.clone()));
                        current = placeholder_child(&current, &seg);
                        continue;
                    }
                    None => {}
                }
            }

            // Per-component dcache fallback (#2901 D1): the whole-path
            // RCU probe only fires when every component is warm; a hit
            // skips the filesystem lookup entirely; a negative dentry is
            // final (published only after both lookup shapes miss);
            // Retry falls through to the reference walk below. Symlinks
            // always take the reference walk: the fast path returns
            // Retry for them.
            if !is_final {
                match pathwalk::resolve_directory(current.clone(), &seg) {
                    pathwalk::FastDirectory::Hit(directory) => {
                        if parent_chain.try_reserve(1).is_err() {
                            remaining
                                .push_front(alloc::borrow::Cow::Owned(seg.clone().into_owned()));
                            return outcome(
                                current,
                                current_mount,
                                remaining,
                                Some(FsError::OutOfMemory),
                                None,
                            );
                        }
                        let (next, next_mount) = match follow_down_or_child(
                            mounts,
                            &current,
                            &current_mount,
                            &seg,
                            directory,
                            &xdev,
                        ) {
                            Ok(next) => next,
                            Err(error) => {
                                remaining.push_front(alloc::borrow::Cow::Owned(
                                    seg.clone().into_owned(),
                                ));
                                return outcome(
                                    current,
                                    current_mount,
                                    remaining,
                                    Some(error),
                                    None,
                                );
                            }
                        };
                        if next_mount.root_is_file {
                            remaining
                                .push_front(alloc::borrow::Cow::Owned(seg.clone().into_owned()));
                            return outcome(
                                current,
                                current_mount,
                                remaining,
                                Some(FsError::NotFound),
                                None,
                            );
                        }
                        parent_chain.push((current.clone(), current_mount.clone()));
                        current = next;
                        current_mount = next_mount;
                        continue;
                    }
                    pathwalk::FastDirectory::Negative => {
                        // A negative dentry must not shadow a mount:
                        // it may predate the attach, or another
                        // namespace's walk may have published it.
                        match cross_mount_child(mounts, &current, &current_mount, &seg, &xdev) {
                            Some(Ok(MountChildCross::Directory(root, link))) => {
                                if parent_chain.try_reserve(1).is_err() {
                                    remaining.push_front(alloc::borrow::Cow::Owned(
                                        seg.clone().into_owned(),
                                    ));
                                    return outcome(
                                        current,
                                        current_mount,
                                        remaining,
                                        Some(FsError::OutOfMemory),
                                        None,
                                    );
                                }
                                parent_chain.push((current.clone(), current_mount.clone()));
                                current = root;
                                current_mount = link;
                                continue;
                            }
                            Some(Err(error)) => {
                                remaining.push_front(alloc::borrow::Cow::Owned(
                                    seg.clone().into_owned(),
                                ));
                                return outcome(
                                    current,
                                    current_mount,
                                    remaining,
                                    Some(error),
                                    None,
                                );
                            }
                            _ if mounts.has_mount_below_child(&current, &current_mount, &seg) => {
                                if parent_chain.try_reserve(1).is_err() {
                                    remaining.push_front(alloc::borrow::Cow::Owned(
                                        seg.clone().into_owned(),
                                    ));
                                    return outcome(
                                        current,
                                        current_mount,
                                        remaining,
                                        Some(FsError::OutOfMemory),
                                        None,
                                    );
                                }
                                parent_chain.push((current.clone(), current_mount.clone()));
                                current = placeholder_child(&current, &seg);
                                continue;
                            }
                            _ => {
                                remaining.push_front(alloc::borrow::Cow::Owned(
                                    seg.clone().into_owned(),
                                ));
                                return outcome(
                                    current,
                                    current_mount,
                                    remaining,
                                    Some(FsError::NotFound),
                                    None,
                                );
                            }
                        }
                    }
                    pathwalk::FastDirectory::Retry => {}
                }
            }
            if is_final {
                match pathwalk::resolve_file(current.clone(), &seg) {
                    pathwalk::FastFile::Hit(f) => {
                        // A cached final node still needs the symlink /
                        // directory treatment below; fall through with it.
                        // (The fast path returns Retry for symlinks, so a
                        // hit here is a plain file or directory.)
                        let kind = f.stat().mode.file_type;
                        // A mount grafted at this name shadows whatever the
                        // covering filesystem holds there — a directory, a file,
                        // or a symlink to the mountpoint — so consult the table
                        // before classifying the component. The one exception is
                        // a final symlink in NoFollow mode, which names the link
                        // itself. Consulting before `cache_file` also keeps the
                        // underlying entry from replacing a synthesised
                        // placeholder mountpoint.
                        if !(kind == FileType::Symlink && is_final && !follow_final) {
                            match cross_mount_child(mounts, &current, &current_mount, &seg, &xdev) {
                                Some(Ok(MountChildCross::Directory(root, link))) => {
                                    if is_final {
                                        return outcome(
                                            root,
                                            link,
                                            remaining,
                                            None,
                                            Some(PinnedTarget::Directory),
                                        );
                                    }
                                    if parent_chain.try_reserve(1).is_err() {
                                        remaining.push_front(alloc::borrow::Cow::Owned(
                                            seg.clone().into_owned(),
                                        ));
                                        return outcome(
                                            current,
                                            current_mount,
                                            remaining,
                                            Some(FsError::OutOfMemory),
                                            None,
                                        );
                                    }
                                    parent_chain.push((current.clone(), current_mount.clone()));
                                    current = root;
                                    current_mount = link;
                                    continue;
                                }
                                Some(Ok(MountChildCross::File(link))) => {
                                    if is_final {
                                        return outcome(
                                            current,
                                            current_mount,
                                            remaining,
                                            None,
                                            Some(mounted_leaf(&seg, &link)),
                                        );
                                    }
                                    remaining.push_front(alloc::borrow::Cow::Owned(
                                        seg.clone().into_owned(),
                                    ));
                                    return outcome(
                                        current,
                                        current_mount,
                                        remaining,
                                        Some(FsError::NotFound),
                                        None,
                                    );
                                }
                                Some(Err(error)) => {
                                    remaining.push_front(alloc::borrow::Cow::Owned(
                                        seg.clone().into_owned(),
                                    ));
                                    return outcome(
                                        current,
                                        current_mount,
                                        remaining,
                                        Some(error),
                                        None,
                                    );
                                }
                                None => {}
                            }
                        }
                        if kind == FileType::Dir {
                            // A final directory: resolve its dentry via
                            // the directory shape, as the reference path
                            // does below.
                            let Some(current_dir) = current.directory() else {
                                remaining.push_front(alloc::borrow::Cow::Owned(
                                    seg.clone().into_owned(),
                                ));
                                return outcome(
                                    current,
                                    current_mount,
                                    remaining,
                                    Some(FsError::NotFound),
                                    None,
                                );
                            };
                            let token = pathwalk::lookup_token(&current, &seg);
                            let next = match current_dir.lookup_dir_async(&seg).await {
                                Ok(d) => d,
                                Err(FsError::Unsupported) => {
                                    match current_dir.try_lookup_dir(&seg) {
                                        Ok(d) => d,
                                        Err(e) => {
                                            remaining.push_front(alloc::borrow::Cow::Owned(
                                                seg.clone().into_owned(),
                                            ));
                                            return outcome(
                                                current,
                                                current_mount,
                                                remaining,
                                                Some(e),
                                                None,
                                            );
                                        }
                                    }
                                }
                                Err(e) => {
                                    remaining.push_front(alloc::borrow::Cow::Owned(
                                        seg.clone().into_owned(),
                                    ));
                                    return outcome(
                                        current,
                                        current_mount,
                                        remaining,
                                        Some(e),
                                        None,
                                    );
                                }
                            };
                            let next_dentry = token
                                .and_then(|token| {
                                    pathwalk::cache_directory(&current, &seg, token, next.clone())
                                })
                                .unwrap_or_else(|| {
                                    pathwalk::reference_directory(&current, &seg, next)
                                });
                            let (next, next_mount) = match follow_down_or_child(
                                mounts,
                                &current,
                                &current_mount,
                                &seg,
                                next_dentry,
                                &xdev,
                            ) {
                                Ok(next) => next,
                                Err(error) => {
                                    remaining.push_front(alloc::borrow::Cow::Owned(
                                        seg.clone().into_owned(),
                                    ));
                                    return outcome(
                                        current,
                                        current_mount,
                                        remaining,
                                        Some(error),
                                        None,
                                    );
                                }
                            };
                            if next_mount.root_is_file {
                                return outcome(
                                    current,
                                    current_mount,
                                    remaining,
                                    None,
                                    Some(mounted_leaf(&seg, &next_mount)),
                                );
                            }
                            return outcome(
                                next,
                                next_mount,
                                remaining,
                                None,
                                Some(PinnedTarget::Directory),
                            );
                        }
                        // A mount at this name shadows the cached
                        // underlying file: consult before classifying
                        // the leaf.
                        match cross_mount_child(mounts, &current, &current_mount, &seg, &xdev) {
                            Some(Ok(MountChildCross::Directory(root, link))) => {
                                return outcome(
                                    root,
                                    link,
                                    remaining,
                                    None,
                                    Some(PinnedTarget::Directory),
                                );
                            }
                            Some(Err(error)) => {
                                remaining.push_front(alloc::borrow::Cow::Owned(
                                    seg.clone().into_owned(),
                                ));
                                return outcome(
                                    current,
                                    current_mount,
                                    remaining,
                                    Some(error),
                                    None,
                                );
                            }
                            _ => {}
                        }
                        return outcome(
                            current,
                            current_mount,
                            remaining,
                            None,
                            Some(PinnedTarget::Leaf {
                                name: seg.clone().into_owned(),
                                symlink: kind == FileType::Symlink,
                            }),
                        );
                    }
                    pathwalk::FastFile::Negative => {
                        // A negative dentry must not shadow a mount.
                        match cross_mount_child(mounts, &current, &current_mount, &seg, &xdev) {
                            Some(Ok(MountChildCross::Directory(root, link))) => {
                                return outcome(
                                    root,
                                    link,
                                    remaining,
                                    None,
                                    Some(PinnedTarget::Directory),
                                );
                            }
                            Some(Ok(MountChildCross::File(link))) => {
                                return outcome(
                                    current,
                                    current_mount,
                                    remaining,
                                    None,
                                    Some(mounted_leaf(&seg, &link)),
                                );
                            }
                            Some(Err(error)) => {
                                remaining.push_front(alloc::borrow::Cow::Owned(
                                    seg.clone().into_owned(),
                                ));
                                return outcome(
                                    current,
                                    current_mount,
                                    remaining,
                                    Some(error),
                                    None,
                                );
                            }
                            None if mounts.has_mount_below_child(
                                &current,
                                &current_mount,
                                &seg,
                            ) =>
                            {
                                return outcome(
                                    placeholder_child(&current, &seg),
                                    current_mount,
                                    remaining,
                                    None,
                                    Some(PinnedTarget::Directory),
                                );
                            }
                            None => {
                                remaining.push_front(alloc::borrow::Cow::Owned(
                                    seg.clone().into_owned(),
                                ));
                                return outcome(
                                    current,
                                    current_mount,
                                    remaining,
                                    Some(FsError::NotFound),
                                    None,
                                );
                            }
                        }
                    }
                    pathwalk::FastFile::Retry => {}
                }
            }

            let Some(current_dir) = current.directory() else {
                remaining.push_front(alloc::borrow::Cow::Owned(seg.clone().into_owned()));
                return outcome(
                    current,
                    current_mount,
                    remaining,
                    Some(FsError::NotFound),
                    None,
                );
            };
            if !current_dir.admits_caller() {
                remaining.push_front(seg);
                let error = Some(FsError::PermissionDenied);
                return outcome(current, current_mount, remaining, error, None);
            }
            let file_token = pathwalk::lookup_token(&current, &seg);
            let f_result = current_dir.lookup_async(&seg).await;
            let f = match f_result {
                Ok(f) => f,
                Err(FsError::NotFound) if !is_final => {
                    let dir_token = pathwalk::lookup_token(&current, &seg);
                    let next = match current_dir.lookup_dir_async(&seg).await {
                        Ok(d) => Some(d),
                        Err(FsError::Unsupported) => match current_dir.try_lookup_dir(&seg) {
                            Ok(directory) => Some(directory),
                            Err(FsError::NotFound) => None,
                            Err(e) => {
                                remaining.push_front(alloc::borrow::Cow::Owned(
                                    seg.clone().into_owned(),
                                ));
                                return outcome(current, current_mount, remaining, Some(e), None);
                            }
                        },
                        Err(FsError::NotFound) => None,
                        Err(e) => {
                            remaining
                                .push_front(alloc::borrow::Cow::Owned(seg.clone().into_owned()));
                            return outcome(current, current_mount, remaining, Some(e), None);
                        }
                    };
                    let Some(next) = next else {
                        // Both lookup shapes missed in the covering
                        // filesystem. Before publishing a negative
                        // dentry, consult the mount table: a fresh
                        // mountpoint is exactly this miss, and a
                        // mount below an absent ancestor is reached
                        // by descending a placeholder.
                        match cross_mount_child(mounts, &current, &current_mount, &seg, &xdev) {
                            Some(Ok(MountChildCross::Directory(root, link))) => {
                                if parent_chain.try_reserve(1).is_err() {
                                    remaining.push_front(alloc::borrow::Cow::Owned(
                                        seg.clone().into_owned(),
                                    ));
                                    return outcome(
                                        current,
                                        current_mount,
                                        remaining,
                                        Some(FsError::OutOfMemory),
                                        None,
                                    );
                                }
                                parent_chain.push((current.clone(), current_mount.clone()));
                                current = root;
                                current_mount = link;
                                continue;
                            }
                            Some(Err(error)) => {
                                remaining.push_front(alloc::borrow::Cow::Owned(
                                    seg.clone().into_owned(),
                                ));
                                return outcome(
                                    current,
                                    current_mount,
                                    remaining,
                                    Some(error),
                                    None,
                                );
                            }
                            _ if mounts.has_mount_below_child(&current, &current_mount, &seg) => {
                                if parent_chain.try_reserve(1).is_err() {
                                    remaining.push_front(alloc::borrow::Cow::Owned(
                                        seg.clone().into_owned(),
                                    ));
                                    return outcome(
                                        current,
                                        current_mount,
                                        remaining,
                                        Some(FsError::OutOfMemory),
                                        None,
                                    );
                                }
                                parent_chain.push((current.clone(), current_mount.clone()));
                                current = placeholder_child(&current, &seg);
                                continue;
                            }
                            _ => {
                                if let Some(token) = file_token {
                                    pathwalk::cache_negative(&current, &seg, token);
                                }
                                remaining.push_front(alloc::borrow::Cow::Owned(
                                    seg.clone().into_owned(),
                                ));
                                return outcome(
                                    current,
                                    current_mount,
                                    remaining,
                                    Some(FsError::NotFound),
                                    None,
                                );
                            }
                        }
                    };
                    let next_dentry = dir_token
                        .and_then(|token| {
                            pathwalk::cache_directory(&current, &seg, token, next.clone())
                        })
                        .unwrap_or_else(|| pathwalk::reference_directory(&current, &seg, next));
                    let (next, next_mount) = match follow_down_or_child(
                        mounts,
                        &current,
                        &current_mount,
                        &seg,
                        next_dentry,
                        &xdev,
                    ) {
                        Ok(next) => next,
                        Err(error) => {
                            remaining
                                .push_front(alloc::borrow::Cow::Owned(seg.clone().into_owned()));
                            return outcome(current, current_mount, remaining, Some(error), None);
                        }
                    };
                    if next_mount.root_is_file {
                        remaining.push_front(alloc::borrow::Cow::Owned(seg.clone().into_owned()));
                        return outcome(
                            current,
                            current_mount,
                            remaining,
                            Some(FsError::NotFound),
                            None,
                        );
                    }
                    if parent_chain.try_reserve(1).is_err() {
                        remaining.push_front(alloc::borrow::Cow::Owned(seg.clone().into_owned()));
                        return outcome(
                            current,
                            current_mount,
                            remaining,
                            Some(FsError::OutOfMemory),
                            None,
                        );
                    }
                    parent_chain.push((current.clone(), current_mount.clone()));
                    current = next;
                    current_mount = next_mount;
                    continue;
                }
                Err(FsError::NotFound) => {
                    // `DirOps` has split file- and directory-shaped lookup
                    // hooks, but the dcache has one Linux-shaped namespace.
                    // A miss from `lookup_async` alone therefore does not
                    // prove a negative dentry: the name may be a directory
                    // reachable through `lookup_dir_async`.
                    let directory = match current_dir.lookup_dir_async(&seg).await {
                        Ok(directory) => Some(directory),
                        Err(FsError::Unsupported) => match current_dir.try_lookup_dir(&seg) {
                            Ok(directory) => Some(directory),
                            Err(FsError::NotFound) => None,
                            Err(error) => {
                                remaining.push_front(alloc::borrow::Cow::Owned(
                                    seg.clone().into_owned(),
                                ));
                                return outcome(
                                    current,
                                    current_mount,
                                    remaining,
                                    Some(error),
                                    None,
                                );
                            }
                        },
                        Err(FsError::NotFound) => None,
                        Err(error) => {
                            remaining
                                .push_front(alloc::borrow::Cow::Owned(seg.clone().into_owned()));
                            return outcome(current, current_mount, remaining, Some(error), None);
                        }
                    };
                    if let Some(directory) = directory {
                        if let Some(token) = file_token {
                            let _ =
                                pathwalk::cache_directory(&current, &seg, token, directory.clone());
                        }
                        let token = pathwalk::lookup_token(&current, &seg);
                        let next_dentry = token
                            .and_then(|token| {
                                pathwalk::cache_directory(&current, &seg, token, directory.clone())
                            })
                            .unwrap_or_else(|| {
                                pathwalk::reference_directory(&current, &seg, directory)
                            });
                        let (next, next_mount) = match follow_down_or_child(
                            mounts,
                            &current,
                            &current_mount,
                            &seg,
                            next_dentry,
                            &xdev,
                        ) {
                            Ok(next) => next,
                            Err(error) => {
                                remaining.push_front(alloc::borrow::Cow::Owned(
                                    seg.clone().into_owned(),
                                ));
                                return outcome(
                                    current,
                                    current_mount,
                                    remaining,
                                    Some(error),
                                    None,
                                );
                            }
                        };
                        if next_mount.root_is_file {
                            return outcome(
                                current,
                                current_mount,
                                remaining,
                                None,
                                Some(mounted_leaf(&seg, &next_mount)),
                            );
                        }
                        return outcome(
                            next,
                            next_mount,
                            remaining,
                            None,
                            Some(PinnedTarget::Directory),
                        );
                    }
                    // Both lookup shapes missed: consult the mount
                    // table before publishing a negative dentry. A
                    // fresh mountpoint as the final component is
                    // exactly this miss, and classifying it from the
                    // table is what keeps `stat` of the mountpoint
                    // itself from re-poisoning the name.
                    match cross_mount_child(mounts, &current, &current_mount, &seg, &xdev) {
                        Some(Ok(MountChildCross::Directory(root, link))) => {
                            return outcome(
                                root,
                                link,
                                remaining,
                                None,
                                Some(PinnedTarget::Directory),
                            );
                        }
                        Some(Ok(MountChildCross::File(link))) => {
                            return outcome(
                                current,
                                current_mount,
                                remaining,
                                None,
                                Some(mounted_leaf(&seg, &link)),
                            );
                        }
                        Some(Err(error)) => {
                            remaining
                                .push_front(alloc::borrow::Cow::Owned(seg.clone().into_owned()));
                            return outcome(current, current_mount, remaining, Some(error), None);
                        }
                        None if mounts.has_mount_below_child(&current, &current_mount, &seg) => {
                            return outcome(
                                placeholder_child(&current, &seg),
                                current_mount,
                                remaining,
                                None,
                                Some(PinnedTarget::Directory),
                            );
                        }
                        None => {}
                    }
                    if let Some(token) = file_token {
                        pathwalk::cache_negative(&current, &seg, token);
                    }
                    remaining.push_front(alloc::borrow::Cow::Owned(seg.clone().into_owned()));
                    return outcome(
                        current,
                        current_mount,
                        remaining,
                        Some(FsError::NotFound),
                        None,
                    );
                }
                Err(e) => {
                    remaining.push_front(alloc::borrow::Cow::Owned(seg.clone().into_owned()));
                    return outcome(current, current_mount, remaining, Some(e), None);
                }
            };
            // The walk needs only the file TYPE, which never changes
            // (S_IFMT is immutable); `stat_async` re-reads the
            // INODE_ITEM from the tree on every component for it
            // (#2901 D2). The cached `stat()` is the walk's view — the
            // syscall stat path reports it the same way — so use it
            // here and skip the redundant re-read.
            let kind = f.stat().mode.file_type;
            if let Some(token) = file_token {
                let _ = pathwalk::cache_file(&current, &seg, token, f.clone(), kind);
            }

            // A final symlink in NoFollow mode is the target of the walk:
            // hand back the link node itself so readlink / lstat /
            // `*_NOFOLLOW` operate on the link, not its target.
            // Intermediate symlinks are always followed (the branch
            // below), so a symlink-to-directory mid-path still resolves
            // normally.
            if kind == FileType::Symlink && is_final && !follow_final {
                return outcome(
                    current,
                    current_mount,
                    remaining,
                    None,
                    Some(PinnedTarget::Leaf {
                        name: seg.clone().into_owned(),
                        symlink: true,
                    }),
                );
            }

            if kind == FileType::Symlink {
                // `pick_link`: `may_follow_link` comes first, and looks at the
                // last component alone.
                if let Some(search) = search.as_deref_mut().filter(|_| is_final) {
                    if let Err(error) = search.note_last_link(&current, &*f) {
                        remaining.push_front(alloc::borrow::Cow::Owned(seg.clone().into_owned()));
                        return outcome(current, current_mount, remaining, Some(error), None);
                    }
                }
                // `RESOLVE_NO_SYMLINKS`, or the mount the link lives on
                // carrying `MNT_NOSYMFOLLOW` (Linux checks both in the
                // same breath, `fs/namei.c:2036`): encountering a symlink
                // is -ELOOP, not a silent traversal.
                if scope.no_symlinks || current_mount.flags & mnt_flags::NOSYMFOLLOW != 0 {
                    remaining.push_front(alloc::borrow::Cow::Owned(seg.clone().into_owned()));
                    return outcome(
                        current,
                        current_mount,
                        remaining,
                        Some(FsError::SymlinkLoop),
                        None,
                    );
                }
                // A proc-fd magic link (`/proc/self/fd/N`,
                // `/proc/<pid>/fd/N`, `/dev/fd/N` once its symlink is
                // spliced): the readlink text describes the fd's file
                // and for a pathless descriptor names nothing, so the
                // walk stops here and the caller jumps to the fd's own
                // file (`nd_jump_link`). So does it at `/proc/<pid>/exe`,
                // which leads to the file that runs, whatever has its name.
                // Under a scope that forbids it the link is a refusal, not a
                // jump, as are the `/proc/<pid>/{root,cwd}` links, whose text
                // is walked.
                let is_fd_link =
                    (f.as_any()).is_some_and(|node| node.is::<procfs::pid_ext::ProcFdFile>());
                let is_exe = (f.as_any())
                    .and_then(|node| node.downcast_ref::<procfs::pid_ext::PidExtFile>())
                    .map(procfs::pid_ext::PidExtFile::is_exe);
                let is_magic = is_fd_link || is_exe.is_some();
                let is_exe = is_exe == Some(true);
                if let Some(refused) = scope.refused_jump().filter(|_| is_magic) {
                    // `proc_pid_get_link` asks whether the caller may follow it
                    // before it jumps, and reading it asks the same.
                    let error = f.read(0, &mut [0u8; 1]).await.err().unwrap_or(refused);
                    remaining.push_front(alloc::borrow::Cow::Owned(seg.clone().into_owned()));
                    return outcome(current, current_mount, remaining, Some(error), None);
                }
                // A final `/proc/[pid]/exe` link, when the caller asked to
                // stop at it: the link node itself owes the
                // `ptrace_may_access` check, which following it would
                // silently skip. Only final links stop here; an exe link
                // mid-path is not a thing the stat retry ever meets.
                if is_exe && scope.stop_at_exe && is_final {
                    return outcome(
                        current,
                        current_mount,
                        remaining,
                        None,
                        Some(PinnedTarget::ExeLink {
                            name: seg.clone().into_owned(),
                        }),
                    );
                }
                if is_fd_link || is_exe {
                    return outcome(
                        current,
                        current_mount,
                        remaining,
                        None,
                        Some(PinnedTarget::MagicLink {
                            name: seg.clone().into_owned(),
                        }),
                    );
                }
                if symlinks_followed >= SYMLOOP_MAX {
                    remaining.push_front(alloc::borrow::Cow::Owned(seg.clone().into_owned()));
                    return outcome(
                        current,
                        current_mount,
                        remaining,
                        Some(FsError::SymlinkLoop),
                        None,
                    );
                }
                symlinks_followed += 1;
                // Read the target. POSIX symlink targets are bounded
                // by SYMLOOP_MAX (typically 4096); we cap defensively
                // at a single page.
                let mut buf = alloc::vec::Vec::new();
                if buf.try_reserve_exact(4096).is_err() {
                    remaining.push_front(alloc::borrow::Cow::Owned(seg.clone().into_owned()));
                    return outcome(
                        current,
                        current_mount,
                        remaining,
                        Some(FsError::OutOfMemory),
                        None,
                    );
                }
                buf.resize(4096, 0);
                let n = match f.read(0, &mut buf).await {
                    Ok(n) => n,
                    Err(e) => {
                        remaining.push_front(alloc::borrow::Cow::Owned(seg.clone().into_owned()));
                        return outcome(current, current_mount, remaining, Some(e), None);
                    }
                };
                // `pick_link`.
                atime::touch_atime(&*f, current_mount.flags, || current_mount.is_writable());
                let target = match core::str::from_utf8(&buf[..n]) {
                    Ok(target) => target,
                    Err(_) => {
                        remaining.push_front(alloc::borrow::Cow::Owned(seg.clone().into_owned()));
                        return outcome(
                            current,
                            current_mount,
                            remaining,
                            Some(FsError::InvalidPath),
                            None,
                        );
                    }
                };
                // A magic link's readlink text is not a pathname — stop
                // here so the caller jumps to the fd's own file.
                if is_magic_link_target(target) {
                    if let Some(refused) = scope.refused_jump() {
                        remaining.push_front(alloc::borrow::Cow::Owned(seg.clone().into_owned()));
                        return outcome(current, current_mount, remaining, Some(refused), None);
                    }
                    return outcome(
                        current,
                        current_mount,
                        remaining,
                        None,
                        Some(PinnedTarget::MagicLink {
                            name: seg.clone().into_owned(),
                        }),
                    );
                }
                let absolute = target.starts_with('/');
                if absolute && scope.beneath {
                    // `nd_jump_root`: -EXDEV under LOOKUP_BENEATH.
                    remaining.push_front(alloc::borrow::Cow::Owned(seg.clone().into_owned()));
                    return outcome(
                        current,
                        current_mount,
                        remaining,
                        Some(FsError::CrossDevice),
                        None,
                    );
                }
                if absolute {
                    // Restart from the pinned root for absolute targets.
                    parent_chain.clear();
                    current = pinned_root.dentry.clone();
                    current_mount = pinned_root.mount.clone();
                }
                // Splice target components at the front of remaining.
                // Push in reverse so the first target component pops
                // off the queue next.
                let target_component_count = target.split('/').filter(|s| !s.is_empty()).count();
                // `/proc/<pid>/{root,cwd}` jump to what they name
                // (`nd_jump_link`). It is walked to by name here, which
                // Linux does not do, so the way there is not checked.
                if let Some(search) = search.as_deref_mut() {
                    let held = f
                        .as_any()
                        .and_then(|node| node.downcast_ref::<procfs::pid_ext::PidExtFile>())
                        .and_then(|link| (search.jump?)(link.thread(), link.field));
                    if let Some(held) = held {
                        search.start_at(target_component_count, held);
                    }
                }
                if remaining.try_reserve(target_component_count).is_err() {
                    remaining.push_front(alloc::borrow::Cow::Owned(seg.clone().into_owned()));
                    return outcome(
                        current,
                        current_mount,
                        remaining,
                        Some(FsError::OutOfMemory),
                        None,
                    );
                }
                for component in target.rsplit('/').filter(|s| !s.is_empty()) {
                    let mut owned = alloc::string::String::new();
                    if owned.try_reserve_exact(component.len()).is_err() {
                        remaining.push_front(alloc::borrow::Cow::Owned(seg.clone().into_owned()));
                        return outcome(
                            current,
                            current_mount,
                            remaining,
                            Some(FsError::OutOfMemory),
                            None,
                        );
                    }
                    owned.push_str(component);
                    remaining.push_front(alloc::borrow::Cow::Owned(owned));
                }
                continue;
            }

            if is_final {
                // Last component, ordinary file. The caller renders the
                // leaf from its parent dentry plus the name.
                return outcome(
                    current,
                    current_mount,
                    remaining,
                    None,
                    Some(PinnedTarget::Leaf {
                        name: seg.clone().into_owned(),
                        symlink: false,
                    }),
                );
            }

            // Intermediate: must be a directory we can descend into.
            if kind != FileType::Dir {
                remaining.push_front(alloc::borrow::Cow::Owned(seg.clone().into_owned()));
                return outcome(
                    current,
                    current_mount,
                    remaining,
                    Some(FsError::NotFound),
                    None,
                );
            }
            let dir_token = pathwalk::lookup_token(&current, &seg);
            let next = match current_dir.lookup_dir_async(&seg).await {
                Ok(d) => d,
                Err(FsError::Unsupported) => match current_dir.try_lookup_dir(&seg) {
                    Ok(d) => d,
                    Err(e) => {
                        remaining.push_front(alloc::borrow::Cow::Owned(seg.clone().into_owned()));
                        return outcome(current, current_mount, remaining, Some(e), None);
                    }
                },
                Err(e) => {
                    remaining.push_front(alloc::borrow::Cow::Owned(seg.clone().into_owned()));
                    return outcome(current, current_mount, remaining, Some(e), None);
                }
            };
            let next_dentry = dir_token
                .and_then(|token| pathwalk::cache_directory(&current, &seg, token, next.clone()))
                .unwrap_or_else(|| pathwalk::reference_directory(&current, &seg, next));
            if parent_chain.try_reserve(1).is_err() {
                remaining.push_front(alloc::borrow::Cow::Owned(seg.clone().into_owned()));
                return outcome(
                    current,
                    current_mount,
                    remaining,
                    Some(FsError::OutOfMemory),
                    None,
                );
            }
            let (next, next_mount) = match follow_down_or_child(
                mounts,
                &current,
                &current_mount,
                &seg,
                next_dentry,
                &xdev,
            ) {
                Ok(next) => next,
                Err(error) => {
                    remaining.push_front(alloc::borrow::Cow::Owned(seg.clone().into_owned()));
                    return outcome(current, current_mount, remaining, Some(error), None);
                }
            };
            if next_mount.root_is_file {
                remaining.push_front(alloc::borrow::Cow::Owned(seg.clone().into_owned()));
                return outcome(
                    current,
                    current_mount,
                    remaining,
                    Some(FsError::NotFound),
                    None,
                );
            }
            parent_chain.push((current.clone(), current_mount.clone()));
            current = next;
            current_mount = next_mount;
        }
        // We consumed every component without returning. Path resolved
        // to `current` (a directory).
        outcome(
            current,
            current_mount,
            remaining,
            None,
            Some(PinnedTarget::Directory),
        )
    })
}

// ── Mount + VfsRegistry ────────────────────────────────────────────

/// One mount in the global mount table. Owns the `FsInstance` (so
/// dropping the mount drops the FS) and the path it's mounted at.
/// Path is stored as `&'static str` for Stage-3 simplicity — every
/// mount in the harness today is mount-once-at-boot.
/// Mount-propagation type, the argument to Linux's `do_change_type`
/// (`mount --make-{shared,private,slave,unbindable}`). Exactly one is
/// selected per `mount(2)` call carrying a propagation flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MntPropagation {
    /// `MS_SHARED` — join/keep a peer group; mounts under it propagate to peers.
    Shared,
    /// `MS_PRIVATE` — leave any peer group; no propagation (the default).
    Private,
    /// `MS_SLAVE` — receive propagation from the peer group it was in, and
    /// send none.
    Slave,
    /// `MS_UNBINDABLE` — private and additionally not bind-mountable.
    Unbindable,
}

/// Hooks the modules crate installs at boot so a mount can pin the
/// module that owns what it mounts. The filesystem crate cannot
/// depend on the modules crate (the modules crate depends on this
/// one), so the direction is a function-pointer hook, the same shape
/// as the bus call gate the modules crate installs into `narf_bus`.
///
/// Defaults are inert: with no hooks installed (filesystem tests,
/// boot before the `modules-abi` initcall) mounts proceed unpinned —
/// correct, because no module can be loaded yet in either case.
struct ModuleMountPinHooks {
    /// Map a mount source (`/dev/<name>`) to the module owning that
    /// block device, if any.
    resolve_disk_owner: fn(&str) -> Option<u64>,
    /// Take one reference on a module id; false when the module is
    /// going away, in which case the mount is refused.
    pin: fn(u64) -> bool,
    /// Drop one reference taken by `pin`.
    unpin: fn(u64),
}

fn default_resolve_disk_owner(_devname: &str) -> Option<u64> {
    None
}

fn default_pin(_owner: u64) -> bool {
    true
}

fn default_unpin(_owner: u64) {}

static MODULE_MOUNT_PIN_HOOKS: IrqSafeSpinLock<ModuleMountPinHooks> =
    IrqSafeSpinLock::new(ModuleMountPinHooks {
        resolve_disk_owner: default_resolve_disk_owner,
        pin: default_pin,
        unpin: default_unpin,
    });

/// Install the mount-pin hooks. Called once at boot by the modules
/// crate's `modules-abi` initcall; idempotent, so tests may call it
/// directly with stubs.
pub fn set_module_mount_pin_hooks(
    resolve_disk_owner: fn(&str) -> Option<u64>,
    pin: fn(u64) -> bool,
    unpin: fn(u64),
) {
    *MODULE_MOUNT_PIN_HOOKS.lock() = ModuleMountPinHooks {
        resolve_disk_owner,
        pin,
        unpin,
    };
}

/// Test helper: restore the inert default hooks.
#[doc(hidden)]
pub fn __reset_module_mount_pin_hooks_for_test() {
    *MODULE_MOUNT_PIN_HOOKS.lock() = ModuleMountPinHooks {
        resolve_disk_owner: default_resolve_disk_owner,
        pin: default_pin,
        unpin: default_unpin,
    };
}

/// One mount's hold on the module(s) that own what it mounts. The
/// owners are pinned when the mount is created and released when the
/// last `Mount` carrying this guard is dropped — Linux's superblock
/// reference (`fs/super.c:875` take, `:427` release), one guard per
/// attachment rather than per superblock, which refuses unload the
/// same way (unload is refused while ANY mount holds the owner).
struct ModuleMountPins {
    owners: Vec<u64>,
}

impl Drop for ModuleMountPins {
    fn drop(&mut self) {
        let unpin = MODULE_MOUNT_PIN_HOOKS.lock().unpin;
        for owner in &self.owners {
            unpin(*owner);
        }
    }
}

/// Pin every module that owns what this mount mounts: the
/// filesystem's own owner, if any, and the owner of the block device
/// named by the mount source, if any. Returns the guard the new
/// `Mount` carries, or an error refusing the mount when an owner is
/// going away. The pins are taken before the mount-table lock, so no
/// lock order is introduced with the module registry.
fn mount_module_pins(
    fs: &TcbArc<dyn FsInstance>,
    devname: Option<&str>,
) -> Result<Option<Arc<ModuleMountPins>>, FsError> {
    let mut owners: Vec<u64> = Vec::new();
    if let Some(owner) = fs.owner_module() {
        owners.push(owner);
    }
    let (resolve_disk_owner, pin, unpin) = {
        let hooks = MODULE_MOUNT_PIN_HOOKS.lock();
        (hooks.resolve_disk_owner, hooks.pin, hooks.unpin)
    };
    if let Some(name) = devname {
        if let Some(owner) = resolve_disk_owner(name) {
            if !owners.contains(&owner) {
                owners.push(owner);
            }
        }
    }
    for (i, owner) in owners.iter().enumerate() {
        if !pin(*owner) {
            for taken in &owners[..i] {
                unpin(*taken);
            }
            return Err(FsError::Busy);
        }
    }
    if owners.is_empty() {
        Ok(None)
    } else {
        Ok(Some(Arc::new(ModuleMountPins { owners })))
    }
}

/// The active reference that a filesystem context holds on the superblock it
/// made from `source` (`fc->root`), before anything is mounted.
pub fn activate_created(
    fs: &TcbArc<dyn FsInstance>,
    source: Option<&str>,
) -> Result<TcbArc<SuperActive>, FsError> {
    let module_pins = mount_module_pins(fs, source)?;
    let active = super_active::activate(fs, module_pins);
    if let Some(source) = fs.show_devname().as_deref().or(source) {
        active.note_device(source);
    }
    Ok(active)
}

pub struct Mount {
    pub path: alloc::string::String,
    pub fs: TcbArc<dyn FsInstance>,
    /// Canonical root dentry for this attachment. Filesystem `root()` methods
    /// may construct a fresh wrapper on every call; retaining one object here
    /// gives the RCU dentry cache the stable root identity Linux gets from
    /// `vfsmount::mnt_root`.
    root: TcbArc<Dentry>,
    /// The dentry this attachment is grafted at — Linux's
    /// `struct mount.mnt_mountpoint`. `None` for the initial/root mount,
    /// which is attached at no directory, for an attachment made
    /// before its covering mount existed, and when a component of the
    /// mountpoint path could not be resolved. A mountpoint name that
    /// does not exist in the covering filesystem (a fresh mountpoint)
    /// is a synthesised placeholder dentry, marked as such; the
    /// pinned walk crosses it by consulting the mount table, never by
    /// trusting the placeholder. A mountpoint the dcache does not hold
    /// (or later evicts) is likewise matched by path
    /// ([`VfsRegistry::mount_at_child`]). Recorded by
    /// [`VfsRegistry::mountpoint_for_attach`], and dropped when a mount is
    /// slid in beneath this one ([`Placement::Beneath`]).
    mountpoint: Option<TcbArc<Dentry>>,
    /// The covering mount's id at attach time — Linux's
    /// `mnt_parent->mnt_id`. `None` for the initial/root mount and
    /// for an attachment made before its covering mount existed, until
    /// that one is slid in beneath it.
    parent: Option<u64>,
    pub handle: Cap<MountPoint, Write>,
    id: u64,
    /// Per-mount VFS flags — Linux's `mnt_flags`, the `MNT_*` set that
    /// `path_mount` derives from the caller's `MS_*`. An atomic because
    /// `mount -o remount` changes them in place on a live mount. Shared with the
    /// [`MountView`]s, which still have them when the mount is gone.
    flags: TcbArc<core::sync::atomic::AtomicU64>,
    /// Peer group, master and `MNT_UNBINDABLE` — Linux's `mnt_group_id`,
    /// `mnt_share`, `mnt_master` and `mnt_slave` (see [`propagation`]).
    /// Changed under the table's lock, through `&mut`.
    propagation: propagation::MountPropagation,
    /// The source string the mount was made with — Linux's `mnt_devname`
    /// (`fc->source`, `"none"` for a `mount(2)` with no source), copied to
    /// a bind mount and to a namespace's copy of the mount. `None` for a
    /// mount the kernel made without one, which reports its filesystem's
    /// name. A filesystem with `show_devname` reports that instead.
    devname: Option<Arc<str>>,
    /// Hold on the module(s) owning this mount's filesystem or block
    /// device, taken at attach and released when this mount goes away
    /// (see [`mount_module_pins`]). `None` for mounts over built-in
    /// filesystems and devices.
    module_pins: Option<Arc<ModuleMountPins>>,
    /// This mount's active reference on its superblock (`s_active`): the
    /// last one to go syncs the filesystem (see [`super_active`]).
    active: TcbArc<super_active::SuperActive>,
    /// `mnt_cache` is SLAB_ACCOUNT.
    _memory: narf_memory::KernelCharge,
}

/// Every `MNT_*` bit that has ever been set on any mount, OR-ed together.
///
/// The enforcement checks run on every write-shaped syscall, and looking
/// up which mount covers a path means walking the mount table under its
/// lock. On a system where no mount carries a restriction — the normal
/// case, and every case until something asks for one — that walk can never
/// change an answer, so this lets the checks return immediately.
///
/// Deliberately STICKY: unmounting the last restricted mount does not
/// clear it. A bit that is set when it need not be only costs a lookup;
/// one that is clear when it should not be would skip a check.
static SEEN_MNT_FLAGS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Whether any mount has ever carried a restriction — see
/// [`SEEN_MNT_FLAGS`].
pub fn any_restricted_mounts() -> bool {
    SEEN_MNT_FLAGS.load(core::sync::atomic::Ordering::Relaxed) != 0
}

fn note_mnt_flags(flags: u64) {
    // The atime bits refuse nothing: a read asks the mount of its open file for
    // them. Every ordinary `mount(2)` carries `relatime`, so letting them
    // through would put the mount-table walk back on every write.
    let flags = flags & mnt_flags::ENFORCED_MASK;
    if flags != 0 {
        SEEN_MNT_FLAGS.fetch_or(flags, core::sync::atomic::Ordering::Relaxed);
    }
}

/// Linux `MNT_*` (`include/linux/mount.h`) — the per-MOUNT half of the
/// flag space, distinct from the per-superblock `SB_*` half.
///
/// These are properties of the attachment, not the filesystem: the same
/// tmpfs bind-mounted twice can be read-write at one path and read-only at
/// the other, which is exactly what systemd's service sandboxing relies on.
pub mod mnt_flags {
    /// `MNT_READONLY` — writes through this mount fail with EROFS.
    pub const READONLY: u64 = 1 << 0;
    /// `MNT_NOSUID` — set-user-ID and set-group-ID bits are ignored on
    /// execute.
    pub const NOSUID: u64 = 1 << 1;
    /// `MNT_NODEV` — device special files cannot be opened.
    pub const NODEV: u64 = 1 << 2;
    /// `MNT_NOEXEC` — nothing on this mount may be executed.
    pub const NOEXEC: u64 = 1 << 3;
    /// `MNT_NOSYMFOLLOW` — a symlink on this mount is never followed.
    ///
    /// `fs/namei.c:2036` checks it in the SAME breath as
    /// `LOOKUP_NO_SYMLINKS`, so a mount carrying it gives every walk the
    /// constraint `openat2`'s `RESOLVE_NO_SYMLINKS` asks for per call:
    /// encountering a symlink is -ELOOP, not a silent traversal.
    pub const NOSYMFOLLOW: u64 = 1 << 4;
    /// `MNT_NOATIME` — reads never update an inode's access time.
    pub const NOATIME: u64 = 1 << 5;
    /// `MNT_NODIRATIME` — reading a directory never updates its access time.
    pub const NODIRATIME: u64 = 1 << 6;
    /// `MNT_RELATIME` — the access time moves only when it is older than the
    /// modify/change time. `path_mount` sets it on every mount that asks for
    /// neither `noatime` nor `strictatime`; a mount carrying none of the three
    /// atime bits is `strictatime`.
    pub const RELATIME: u64 = 1 << 7;
    /// `MNT_ATIME_MASK` — the atime policy, which `path_mount` carries over
    /// unchanged when a remount names no atime flag.
    pub const ATIME_MASK: u64 = NOATIME | NODIRATIME | RELATIME;
    /// The bits a syscall path actually tests. See `note_mnt_flags`.
    pub const ENFORCED_MASK: u64 = READONLY | NOSUID | NODEV | NOEXEC | NOSYMFOLLOW;
    /// `MNT_USER_SETTABLE_MASK` — what a remount and `mount_setattr` replace.
    /// They leave the bits below as they are.
    pub const USER_SETTABLE_MASK: u64 = ENFORCED_MASK | ATIME_MASK;

    /// `MNT_LOCK_ATIME` — the atime policy cannot be changed.
    pub const LOCK_ATIME: u64 = 1 << 18;
    /// `MNT_LOCK_NOEXEC` — [`NOEXEC`] cannot be cleared.
    pub const LOCK_NOEXEC: u64 = 1 << 19;
    /// `MNT_LOCK_NOSUID` — [`NOSUID`] cannot be cleared.
    pub const LOCK_NOSUID: u64 = 1 << 20;
    /// `MNT_LOCK_NODEV` — [`NODEV`] cannot be cleared.
    pub const LOCK_NODEV: u64 = 1 << 21;
    /// `MNT_LOCK_READONLY` — [`READONLY`] cannot be cleared.
    pub const LOCK_READONLY: u64 = 1 << 22;
    /// `MNT_LOCKED` — the mount stays on the one it is on: what it covers is
    /// not for the owner of this mount namespace to see. It goes only together
    /// with that one, and no copy of that one is made without it.
    pub const LOCKED: u64 = 1 << 23;
    /// Not a flag of Linux's, and shown to nobody: the entry stays in the table
    /// for who still holds it, but is no mount of the namespace any more
    /// ([`super::VfsRegistry::attach_old_root`]). A copy of the namespace keeps
    /// it; a bind or clone, which is a mount of its own, does not.
    pub const LEFT_BEHIND: u64 = 1 << 24;
    /// Not a flag of Linux's either, and shown to nobody: the mount is, or was,
    /// the root of the namespace. `pivot_root` put it where the old root was, or
    /// it is the root of the first process ([`super::VfsRegistry::leave_outside`]),
    /// but its entry has the path that it was made at, so what that path leads
    /// through is not what the mount is on. No walk goes up from it. Nor has a
    /// mount that is made from it the mark.
    pub const PIVOTED: u64 = 1 << 25;

    /// Each restriction, and the bit that locks it.
    const LOCKS: [(u64, u64); 4] = [
        (READONLY, LOCK_READONLY),
        (NODEV, LOCK_NODEV),
        (NOSUID, LOCK_NOSUID),
        (NOEXEC, LOCK_NOEXEC),
    ];

    /// `lock_mnt_tree`: the flags of a mount with `flags` in a mount namespace
    /// of another user namespace than it was made in. `in_place` is for all but
    /// the root of the tree that came there.
    pub(crate) fn locked(flags: u64, in_place: bool) -> u64 {
        let mut locked = flags | LOCK_ATIME;
        for (restriction, lock) in LOCKS {
            if flags & restriction != 0 {
                locked |= lock;
            }
        }
        if in_place {
            locked |= LOCKED;
        }
        locked
    }

    /// `can_change_locked_flags`: whether a mount with `flags` may get `new`.
    /// Linux answers `EPERM` where it may not.
    pub fn may_change(flags: u64, new: u64) -> bool {
        LOCKS
            .iter()
            .all(|(restriction, lock)| flags & lock == 0 || new & restriction != 0)
            && (flags & LOCK_ATIME == 0 || (flags ^ new) & ATIME_MASK == 0)
    }

    /// Render the set the way `/proc/mounts` does: `rw` or `ro` first,
    /// then each restriction that is on. `show_mountinfo` and `show_vfsmnt`
    /// both print this list, and userspace parses it — systemd compares it
    /// against the options a mount unit asked for.
    pub fn render(flags: u64) -> alloc::string::String {
        let mut out = alloc::string::String::from(if flags & READONLY != 0 { "ro" } else { "rw" });
        // Same order `show_mountinfo` emits them, and `nosymfollow` is in
        // that list — a mount unit that asked for it reads this back.
        // `fs/proc_namespace.c::show_vfsmnt_opts`: nosuid, nodev, noexec,
        // noatime, nodiratime, relatime, nosymfollow.
        for (bit, name) in [
            (NOSUID, ",nosuid"),
            (NODEV, ",nodev"),
            (NOEXEC, ",noexec"),
            (NOATIME, ",noatime"),
            (NODIRATIME, ",nodiratime"),
            (RELATIME, ",relatime"),
            (NOSYMFOLLOW, ",nosymfollow"),
        ] {
            if flags & bit != 0 {
                out.push_str(name);
            }
        }
        out
    }
}

/// Linux `SB_*` (`include/linux/fs.h`) — the per-SUPERBLOCK half of the
/// flag space: properties of the filesystem instance itself, shared by
/// every mount of it.
///
/// `fsconfig(FSCONFIG_SET_FLAG, "ro")` + `FSCONFIG_CMD_RECONFIGURE` (what
/// `mount -o remount,ro` does on util-linux 2.39+) and `mount(2)`'s
/// `MS_REMOUNT|MS_RDONLY` both land here through `reconfigure_super`, and
/// `__mnt_is_readonly` refuses writes through EVERY mount of a read-only
/// superblock, not just the one the caller named.
///
/// NARF's `FsInstance` has no superblock object to hang these on, so they
/// live in a table keyed by the instance's `Arc`. A `Weak` guards the key: a
/// freed instance whose address is reused never inherits its flags.
///
/// LINUX-GAP: a bind mount wraps its source in a new `FsInstance`
/// ([`BindMount`]), so it is a different key here — a read-only remount of
/// the superblock through the original mount does not reach an existing
/// bind of it.
pub mod sb_flags {

    use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use narf_lib::sync::IrqSafeSpinLock;
    use narf_lib::tcb_arena::{TcbArc, TcbVec, TcbWeak};

    /// `SB_RDONLY`.
    pub const RDONLY: u64 = 1 << 0;
    /// `SB_SYNCHRONOUS`.
    pub const SYNCHRONOUS: u64 = 1 << 4;
    /// `SB_MANDLOCK`.
    pub const MANDLOCK: u64 = 1 << 6;
    /// `SB_DIRSYNC`.
    pub const DIRSYNC: u64 = 1 << 7;
    /// `SB_LAZYTIME`.
    pub const LAZYTIME: u64 = 1 << 25;
    /// `SB_I_VERSION`.
    pub const I_VERSION: u64 = 1 << 23;
    /// `MS_RMT_MASK` (`include/uapi/linux/mount.h`): the superblock flags a
    /// reconfiguration may change. `reconfigure_super` opens with
    /// `if (fc->sb_flags_mask & ~MS_RMT_MASK) return -EINVAL;` — so a
    /// `dirsync` passed to a remount is refused, not ignored.
    pub const RMT_MASK: u64 = RDONLY | SYNCHRONOUS | MANDLOCK | I_VERSION | LAZYTIME;

    type Entry = (TcbWeak<dyn crate::FsInstance>, u64);
    static TABLE: IrqSafeSpinLock<TcbVec<Entry>> = IrqSafeSpinLock::new(TcbVec::new());
    /// Bumped on every change so `/proc/<pid>/mountinfo` pollers see a
    /// superblock `ro`/`rw` flip the same way they see an attach.
    static GENERATION: AtomicU64 = AtomicU64::new(0);
    /// Whether any superblock has ever carried `SYNCHRONOUS`/`DIRSYNC`.
    /// The write and directory-mutation paths test this first, so a system
    /// with no sync mount never pays the table lookup. Sticky like
    /// `SEEN_MNT_FLAGS`: clearing the last sync flag (a remount to `async`)
    /// only costs the lookup, never skips an enforcement check.
    static ANY_SYNC: AtomicBool = AtomicBool::new(false);

    /// See [`ANY_SYNC`].
    pub fn any_sync() -> bool {
        ANY_SYNC.load(Ordering::Relaxed)
    }

    fn key(fs: &TcbArc<dyn crate::FsInstance>) -> *const () {
        TcbArc::as_ptr(fs) as *const ()
    }

    /// An ID-mapped mount has the superblock of the filesystem it maps.
    fn superblock(fs: &TcbArc<dyn crate::FsInstance>) -> TcbArc<dyn crate::FsInstance> {
        crate::idmap::IdmappedFs::unmapped(fs)
    }

    /// The instance's `s_flags` (only the bits above are modelled).
    pub fn of(fs: &TcbArc<dyn crate::FsInstance>) -> u64 {
        let k = key(&superblock(fs));
        TABLE
            .lock()
            .iter()
            .find(|(w, _)| w.as_ptr() as *const () == k && w.strong_count() > 0)
            .map_or(0, |(_, flags)| *flags)
    }

    /// `WRITE_ONCE(sb->s_flags, (s_flags & ~mask) | (flags & mask))` — the
    /// last step of `reconfigure_super`.
    pub fn update(fs: &TcbArc<dyn crate::FsInstance>, flags: u64, mask: u64) {
        let fs = &superblock(fs);
        let k = key(fs);
        let mut table = narf_lib::sync::lock_with_spare(|| TABLE.lock(), 1);
        table.retain(|(w, _)| w.strong_count() > 0);
        let next = match table.iter_mut().find(|(w, _)| w.as_ptr() as *const () == k) {
            Some((_, current)) => {
                *current = (*current & !mask) | (flags & mask);
                *current
            }
            None => {
                let value = flags & mask;
                table.push((TcbArc::downgrade(fs), value));
                value
            }
        };
        drop(table);
        if next & (SYNCHRONOUS | DIRSYNC) != 0 {
            ANY_SYNC.store(true, Ordering::Relaxed);
        }
        if next & RDONLY != 0 {
            // Engage the write-path checks: `mnt_want_write` has to look.
            super::note_mnt_flags(super::mnt_flags::READONLY);
        }
        GENERATION.fetch_add(1, Ordering::AcqRel);
        super::notify_mount_change();
    }

    /// See [`GENERATION`].
    pub fn generation() -> u64 {
        GENERATION.load(Ordering::Acquire)
    }

    /// The superblock half of a mountinfo row: `rw`/`ro`, then
    /// `show_sb_opts`'s `,sync`, `,dirsync`, `,mand`, `,lazytime`.
    pub fn render(flags: u64) -> alloc::string::String {
        let mut out = alloc::string::String::from(if flags & RDONLY != 0 { "ro" } else { "rw" });
        for (bit, name) in [
            (SYNCHRONOUS, ",sync"),
            (DIRSYNC, ",dirsync"),
            (MANDLOCK, ",mand"),
            (LAZYTIME, ",lazytime"),
        ] {
            if flags & bit != 0 {
                out.push_str(name);
            }
        }
        out
    }

    /// `fs/fs_context.c::vfs_parse_sb_flag` — the generic keys every
    /// filesystem context consumes before the filesystem sees a parameter.
    /// Returns `(set, clear)` for a recognised key.
    pub fn parse_key(key: &str) -> Option<(u64, u64)> {
        Some(match key {
            "dirsync" => (DIRSYNC, 0),
            "lazytime" => (LAZYTIME, 0),
            "mand" => (MANDLOCK, 0),
            "ro" => (RDONLY, 0),
            "sync" => (SYNCHRONOUS, 0),
            "async" => (0, SYNCHRONOUS),
            "nolazytime" => (0, LAZYTIME),
            "nomand" => (0, MANDLOCK),
            "rw" => (0, RDONLY),
            _ => return None,
        })
    }
}

impl Mount {
    /// The flags a syscall path must enforce for this attachment: its own
    /// `MNT_*` set, plus `MNT_READONLY` when its superblock is read-only —
    /// Linux's `__mnt_is_readonly` (`mnt_flags & MNT_READONLY ||
    /// sb_rdonly(mnt->mnt_sb)`).
    pub fn effective_flags(&self) -> u64 {
        flags_with_superblock(self.flags(), &self.fs)
    }
}

/// `flags`, those of a mount of `fs`, and [`mnt_flags::READONLY`] when its
/// superblock is read-only.
fn flags_with_superblock(flags: u64, fs: &TcbArc<dyn FsInstance>) -> u64 {
    if sb_flags::of(fs) & sb_flags::RDONLY != 0 {
        flags | mnt_flags::READONLY
    } else {
        flags
    }
}

impl Mount {
    const BYTES: u64 = core::mem::size_of::<Self>() as u64;

    /// The charge of a new one. Mounts are copied with the table locked, so whoever has them
    /// made has room for them made before ([`narf_memory::kmem::charge_first`]).
    fn charge() -> narf_memory::KernelCharge {
        narf_memory::KernelCharge::current_anyway(Self::BYTES)
    }

    /// This mount attached again at `path`, as `pivot_root` reattaches the
    /// old root's tree: same filesystem, root dentry, `MNT_*` flags, peer
    /// group and source, under a new mount id. It is on what is at `path`, so
    /// not [`mnt_flags::PIVOTED`].
    fn attached_copy(&self, path: String) -> Mount {
        Mount {
            path,
            fs: self.fs.clone(),
            root: self.root.clone(),
            // A moved tree keeps its internal mountpoint dentries: the
            // copies share the source's mountpoint dentry, exactly as
            // the mounts below a pivoted root keep theirs. Parent ids
            // are remapped to the copies by `attach_old_root`, which
            // also grafts the moved ROOT at `put_old`.
            mountpoint: self.mountpoint.clone(),
            parent: self.parent,
            handle: Cap::<MountPoint, Write>::bootstrap_with(&crate::creator::creator())
                .expect("creator-gated mint (#1538)"),
            id: alloc_mount_id(),
            flags: TcbArc::new(core::sync::atomic::AtomicU64::new(
                self.flags() & !mnt_flags::PIVOTED,
            )),
            propagation: self.propagation.clone(),
            devname: self.devname.clone(),
            // A reattachment shares the source mount's hold on its
            // owning module(s): the pin is per attachment, and this
            // is a new attachment over the same filesystem.
            module_pins: self.module_pins.clone(),
            active: TcbArc::clone(&self.active),
            _memory: Self::charge(),
        }
    }

    /// This mount's `MNT_*` flags.
    pub fn flags(&self) -> u64 {
        self.flags.load(core::sync::atomic::Ordering::Acquire)
    }

    /// `IS_MNT_LOCKED` ([`mnt_flags::LOCKED`]).
    fn is_locked(&self) -> bool {
        self.flags() & mnt_flags::LOCKED != 0
    }

    /// The mount's own options in `/proc/mounts` and mountinfo
    /// (`show_mnt_opts`).
    fn show_mnt_opts(&self) -> String {
        let mut options = mnt_flags::render(self.flags());
        if self.fs.idmapped().is_some() {
            options.push_str(",idmapped");
        }
        options
    }

    /// This mount's propagation peer-group id, `mnt_group_id`; `0` when it is
    /// not shared.
    pub fn group_id(&self) -> u64 {
        self.propagation.group_id()
    }

    /// Whether this mount is shared (a member of a peer group). Mirrors
    /// Linux `IS_MNT_SHARED` (`fs/pnode.h`).
    pub fn is_shared(&self) -> bool {
        self.propagation.is_shared()
    }

    /// The dentry this attachment is grafted at (`mnt_mountpoint`),
    /// or `None` for the initial/root mount and for an attachment
    /// whose mountpoint did not resolve at attach time. A fresh
    /// mountpoint's dentry is a marked placeholder.
    pub fn mountpoint(&self) -> Option<TcbArc<Dentry>> {
        self.mountpoint.clone()
    }

    /// The covering mount's id at attach time (`mnt_parent->mnt_id`), or
    /// `None` for the initial/root mount.
    pub fn parent(&self) -> Option<u64> {
        self.parent
    }

    /// The source field `/proc/mounts` and `/proc/<pid>/mountinfo` print
    /// for this mount: `sb->s_op->show_devname` when the filesystem has one,
    /// else `mnt_devname` (`show_vfsmnt`, `show_mountinfo`).
    pub fn source(&self) -> String {
        self.fs
            .show_devname()
            .or_else(|| self.devname.as_deref().map(String::from))
            .unwrap_or_else(|| String::from(self.fs.name()))
    }
}

impl fmt::Debug for Mount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Mount")
            .field("path", &self.path.as_str())
            .field("fs", &self.fs.name())
            .finish_non_exhaustive()
    }
}

/// What a mount-table lookup hands out: the attachment's identity and the
/// two dentries the pinned walk needs, as plain data.
///
/// `Mount` itself is not `Clone` — it owns the unmount capability and
/// mutable atomics — and a lookup must not mint a second `Mount` claiming
/// the same id with a fresh handle, so lookups return this instead of a
/// `Mount`. The pinned walk's follow-down needs `id` + `root`; the
/// `..`-up crossing (Linux `follow_up`) needs `mountpoint` + `parent`;
/// rendering a walked dentry back to a host path needs `path`.
#[derive(Clone)]
pub struct MountLink {
    /// This attachment's mount id.
    pub id: u64,
    /// The filesystem as this attachment shows it: a bind mount's starts at
    /// the bound directory ([`FsInstance::show_root`]).
    pub fs: TcbArc<dyn FsInstance>,
    /// Canonical root dentry of the attachment (`vfsmount::mnt_root`).
    pub root: TcbArc<Dentry>,
    /// The directory dentry the attachment is grafted at
    /// (`mnt_mountpoint`), if one was recorded at attach time.
    pub mountpoint: Option<TcbArc<Dentry>>,
    /// The covering mount's id at attach time (`mnt_parent->mnt_id`), if
    /// one was recorded at attach time.
    pub parent: Option<u64>,
    /// This attachment's superblock pin (`s_active`).
    pub active: TcbArc<super_active::SuperActive>,
    /// Host-absolute path the attachment is mounted at — the prefix a
    /// walked dentry renders under. Added by the L3 pinned walk (Refs
    /// #3177): `d_path` renders inside the mount, `path` anchors it.
    pub path: alloc::string::String,
    /// Per-mount VFS flags snapshot (`MNT_*`, read at lookup time) —
    /// the walk refuses symlinks on a `MNT_NOSYMFOLLOW` mount without
    /// asking the string layer which mount a link lives on.
    pub flags: u64,
    /// The attachment is rooted at a file (`mount --bind` of a file):
    /// its root dentry is an empty placeholder directory, so the walk
    /// must classify a crossing into it as a leaf, not a directory.
    pub root_is_file: bool,
}

impl fmt::Debug for MountLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MountLink")
            .field("id", &self.id)
            .field("path", &self.path.as_str())
            .field("fs", &self.fs.name())
            .finish_non_exhaustive()
    }
}

impl MountLink {
    /// Whether the superblock can be written to; the mount has
    /// [`mnt_flags::READONLY`].
    fn is_writable(&self) -> bool {
        self.active.sb_flags() & sb_flags::RDONLY == 0
    }

    /// The mount that `pick` picks from the routing table of `registry`, picked
    /// again if it goes away before it is referenced (`legitimize_mnt`).
    fn look_up(
        registry: &VfsRegistry,
        pick: impl Fn(&[MountLookup]) -> Option<&MountLookup>,
    ) -> Option<Self> {
        for _ in 0..LOOKUP_TRIES {
            let mount = registry.with_lookup(|mounts| pick(mounts).map(MountLookup::pin))?;
            if let Some(link) = mount.link() {
                return Some(link);
            }
        }
        None
    }
}

/// One `/proc/<pid>/mountinfo` row: `(id, parent, path, fstype, mount
/// options, show options, super flags, source, root, propagation)`.
///
/// The option fields are the halves Linux keeps apart and prints in
/// different columns: `mount options` is this ATTACHMENT's `MNT_*` set
/// (`rw`/`ro` plus `nosuid`/`nodev`/`noexec`), while `show options` is the
/// filesystem's own `show_options` string, already `,`-prefixed, and
/// `super flags` the superblock's `rw`/`ro` + `show_sb_opts`. `source` is
/// [`Mount::source`]; `root` is the mount root's path inside its
/// filesystem ([`FsInstance::show_root`]).
/// `struct cachestat` (`include/uapi/linux/mman.h`) — what `cachestat(2)`
/// reports for a range of a file.
///
/// ```text
/// struct cachestat {
///         __u64 nr_cache;             /* in the page cache */
///         __u64 nr_dirty;
///         __u64 nr_writeback;
///         __u64 nr_evicted;           /* evicted since the range was last read */
///         __u64 nr_recently_evicted;  /* ...and evicted recently */
/// };
/// ```
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CacheStat {
    pub nr_cache: u64,
    pub nr_dirty: u64,
    pub nr_writeback: u64,
    pub nr_evicted: u64,
    pub nr_recently_evicted: u64,
}

pub type MountInfoRow = (
    u64,
    u64,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    propagation::PropagationInfo,
);

/// Tries of a lookup whose mount goes away under it. A detach can retire the
/// mount after a reader has found it in the old routing table and before its
/// weak references are upgraded. That is Linux's `legitimize_mnt` failure case:
/// look in the table that is there by then, which may show a mount that was
/// under it.
const LOOKUP_TRIES: usize = 3;

fn mountinfo_rows(mounts: &[Mount]) -> Vec<MountInfoRow> {
    mountinfo_rows_of(&mounts.iter().collect::<Vec<_>>(), "/")
}

/// [`mountinfo_rows`] over a chosen subset of a table, still in attachment
/// order, for a reader whose root is `root`; parents are found among the same
/// subset.
fn mountinfo_rows_of(mounts: &[&Mount], root: &str) -> Vec<MountInfoRow> {
    let visible = propagation::visible_groups(mounts, root);
    let parents = propagation::parents(mounts.iter().map(|mount| mount.path.as_str()));
    mounts
        .iter()
        .copied()
        .zip(parents)
        .map(|(mount, parent)| {
            // The parent is the mount this one was attached on: the mount a
            // walk reached at its mountpoint just before it ([`covering_mount`]
            // over the earlier entries). The kernel's boot-time attaches go
            // beneath the mounts already below them ([`Placement::Beneath`]),
            // so the ESP at /mnt/boot, found before the distro root at /mnt,
            // still sits after it here. A later mount over an ancestor covers
            // this one; it is never its parent.
            let parent = parent.map_or(0, |parent| mounts[parent].id);
            (
                mount.id,
                parent,
                mount.path.clone(),
                String::from(mount.fs.fs_type()),
                mount.show_mnt_opts(),
                mount.fs.show_options(),
                sb_flags::render(sb_flags::of(&mount.fs)),
                mount.source(),
                mount.fs.show_root(),
                propagation::PropagationInfo::of(mount, &visible),
            )
        })
        .collect()
}

/// The mount a path walk on `abs` reaches: the LATEST attachment at `abs` or
/// at one of its ancestors.
///
/// Linux walks into the topmost mount at every component (`__lookup_mnt` /
/// `follow_mount`). Every mount whose path is `abs` or an ancestor of it is a
/// candidate, and the table is in attachment order, so a later candidate is
/// on top of an earlier one: deeper, it was mounted inside it; at the same
/// path, it is stacked on it; shallower, it was mounted over a directory
/// above it and covers it, together with everything else attached below
/// that directory before it.
fn covering_mount<'a>(mounts: &'a [Mount], abs: &str) -> Option<&'a Mount> {
    covering_index(mounts, abs).map(|index| &mounts[index])
}

/// [`covering_mount`]'s place in the table.
fn covering_index(mounts: &[Mount], abs: &str) -> Option<usize> {
    mounts
        .iter()
        .rposition(|mount| mount_covers_path(&mount.path, abs))
}

#[inline]
fn mount_covers_path(mount_path: &str, abs: &str) -> bool {
    abs == mount_path
        || mount_path == "/"
        || (abs.starts_with(mount_path) && abs.as_bytes().get(mount_path.len()) == Some(&b'/'))
}

/// Immediate child mounts of directory `dir`, as `(name, file_type)`
/// pairs sorted by name.
///
/// A directory listing must show mount points — on Linux they are
/// dentries in the parent, so `ls /` shows `proc`, `sys`, `dev`, …
/// even though the root filesystem holds none of those names. NARF
/// keeps mounts in a separate table, so without this the parent's own
/// enumeration is the whole listing and every mount point is invisible
/// to `readdir` (`ls /` showed only the initramfs's own `NARF.TXT`).
///
/// Only STRICT children count: a mount at `dir/name` is listed, a
/// deeper one (`dir/name/sub`) is not, and the mount at `dir` itself
/// is the covering mount, not a child. When several mounts stack at
/// one path the topmost (latest attachment) wins and the name is
/// listed once. The type is the mounted root's own: `Dir`, except a
/// file-rooted mount (`mount --bind` of a file), which reports the
/// bound file's type. A mount that was there before the one that `dir`
/// is on is covered by that. `dir` may carry a trailing slash; `/` names
/// the root.
fn child_mount_entries(registry: &VfsRegistry, dir: &str) -> Vec<(String, FileType)> {
    let base = dir.trim_end_matches('/');
    let children = registry.collect_mounts(|mounts, children| {
        let dir = if base.is_empty() { "/" } else { base };
        let on = mounts
            .iter()
            .rposition(|mount| mount_covers_path(&mount.path, dir))
            .unwrap_or(0);
        for mount in &mounts[on..] {
            let Some(rest) = mount.path.strip_prefix(base) else {
                continue;
            };
            // `rest` is "" for the mount at `dir` itself and "/name" for a
            // child (of "/" too, where `base` is "" and strips nothing).
            let name = match rest.strip_prefix('/') {
                Some(name) if !name.is_empty() && !name.contains('/') => name,
                _ => continue,
            };
            children.extend(mount.fs.upgrade().map(|fs| (String::from(name), fs)));
        }
    });
    // Sorted by name, and a later (topmost) attachment overwrites an
    // earlier one at the same path.
    let by_name: alloc::collections::BTreeMap<String, TcbArc<dyn FsInstance>> =
        children.into_iter().collect();
    by_name
        .into_iter()
        .map(|(name, fs)| {
            let ftype = fs
                .root_file()
                .map(|file| file.stat().mode.file_type)
                .unwrap_or(FileType::Dir);
            (name, ftype)
        })
        .collect()
}

/// `do_move_mount`: detach the topmost mount at `source` together with every
/// mount below it, and attach that tree on top at `target`
/// (`attach_recursive_mnt`).
///
/// The table is in attachment order, so the moved mount's tree is the mount
/// itself and each LATER entry below `source` — `umount_tree`'s set, the one
/// `umount2` detaches. The tree keeps its internal order and goes to the end
/// of the table: it is now the newest attachment at `target`, above whatever
/// was mounted there or below it before.
fn move_mount_tree(mounts: &mut TcbVec<Mount>, source: &str, target: &str) -> Result<(), FsError> {
    // `for (; mnt_has_parent(p); p = p->mnt_parent) if (p == old) goto out;`
    // with -ELOOP: the target may not lie in the tree being moved, which
    // starts at the mount itself.
    if target == source || path_is_proper_descendant(target, source) {
        return Err(FsError::SymlinkLoop);
    }
    let top = mounts
        .iter()
        .rposition(|m| m.path == source)
        .ok_or(FsError::NotFound)?;
    let relocate = |path: &str| -> String {
        if path == source {
            return String::from(target);
        }
        let rest = if source == "/" {
            &path[1..]
        } else {
            &path[source.len() + 1..]
        };
        if target == "/" {
            alloc::format!("/{rest}")
        } else {
            alloc::format!("{}/{rest}", target.trim_end_matches('/'))
        }
    };
    let mut tree = Vec::new();
    for (index, mut mount) in core::mem::take(mounts).into_iter().enumerate() {
        if index == top || (index > top && path_is_proper_descendant(&mount.path, source)) {
            mount.path = relocate(&mount.path);
            tree.push(mount);
        } else {
            mounts.push(mount);
        }
    }
    mounts.extend(tree);
    Ok(())
}

/// Where a new attachment goes in a mount table kept in attachment order.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Placement {
    /// `graft_tree`: an attach a task asks for — `mount(2)`, a bind, a
    /// propagated copy — goes on top. It is appended, and covers whatever was
    /// mounted at or below its mountpoint before it (see [`covering_mount`]).
    OnTop,
    /// `do_add_mount`: `mount(2)` of a filesystem goes on top, but not on the root
    /// of a mount of the same superblock ([`is_same_on_top`]).
    New,
    /// The kernel's own assembly of the initial tree slots a filesystem in
    /// BENEATH the mounts it already made below the mountpoint: the root at
    /// `/` after /dev, /proc and /sys, the installed root at /mnt after its
    /// ESP at /mnt/boot. Those stay on top, as a Linux initramfs keeps them
    /// by moving them onto the new root before it switches to it, and the new
    /// mount becomes the parent of those that are attached on it from then on.
    Beneath,
}

/// Where in `mounts` an attachment at `path` goes per `placement`.
/// [`Placement::Beneath`] is after the mounts already at that path (it is
/// still stacked on them) and before the first later one below it.
fn attach_index(mounts: &[Mount], path: &str, placement: Placement) -> usize {
    if placement != Placement::Beneath {
        return mounts.len();
    }
    let stacked = mounts
        .iter()
        .rposition(|m| m.path == path)
        .map_or(0, |index| index + 1);
    mounts[stacked..]
        .iter()
        .position(|m| path_is_proper_descendant(&m.path, path))
        .map_or(mounts.len(), |offset| stacked + offset)
}

/// Whether the mount on top at `path` shows the superblock of `fs`, "the same
/// filesystem on the same mount point". A mount that the kernel made before init
/// (one without a [`Mount::devname`]) does not count: an init that mounts /sys itself
/// finds nothing there on Linux.
fn is_same_on_top(mounts: &[Mount], path: &str, fs: &dyn FsInstance) -> bool {
    let superblock = fs.superblock_identity();
    covering_mount(mounts, path).is_some_and(|top| {
        top.path == path && top.devname.is_some() && top.fs.superblock_identity() == superblock
    })
}

#[inline]
fn path_is_proper_descendant(path: &str, ancestor: &str) -> bool {
    path.len() > ancestor.len()
        && if ancestor == "/" {
            path.starts_with('/')
        } else {
            path.starts_with(ancestor) && path.as_bytes().get(ancestor.len()) == Some(&b'/')
        }
}

/// Where a mount stands in the tree and what it shows there: the half of
/// `struct mount` by which a path in one mount namespace can be told from the
/// same path in another. It outlives the mount, and does not keep it busy.
#[derive(Clone)]
pub struct MountView {
    root: TcbArc<Dentry>,
    /// The mount's own filesystem object, which knows what it is a bind of.
    fs: TcbWeak<dyn FsInstance>,
    superblock: TcbWeak<super_active::SuperActive>,
    /// The `MNT_*` flags of the mount, which a remount changes here as well.
    flags: TcbArc<core::sync::atomic::AtomicU64>,
    /// The length of the mountpoint's path.
    at: usize,
}

impl core::fmt::Debug for MountView {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MountView")
            .field("at", &self.at)
            .finish_non_exhaustive()
    }
}

impl MountView {
    /// The flags of the mount alone. [`Self::flags`] looks at its superblock too.
    pub fn own_flags(&self) -> u64 {
        self.flags.load(core::sync::atomic::Ordering::Acquire)
    }

    /// `None` for a mount that is just going away.
    fn of(mount: &MountLookup) -> Option<Self> {
        Some(Self {
            root: mount.root.upgrade()?,
            fs: TcbWeak::clone(&mount.fs),
            superblock: TcbWeak::clone(&mount.active),
            flags: TcbArc::clone(&mount.flags),
            at: mount.path.len(),
        })
    }

    /// The flags of the mount ([`Mount::effective_flags`]), also once it is
    /// mounted nowhere: then they are what they were last.
    pub fn flags(&self) -> u64 {
        let flags = self.own_flags();
        let superblock = self.superblock.upgrade();
        if superblock.is_some_and(|active| active.sb_flags() & sb_flags::RDONLY != 0) {
            flags | mnt_flags::READONLY
        } else {
            flags
        }
    }

    /// Whether a path that is on both mounts is one place because the mounts
    /// are: they stand at the same depth of it and share the root dentry, as a
    /// copied namespace's do. `false` does not make it two: a propagated mount
    /// has its own root dentry for the same directory, and a bind mount may
    /// show at a path what is there without it.
    pub fn is_same_mount(&self, other: &Self) -> bool {
        self.at == other.at && TcbArc::ptr_eq(&self.root, &other.root)
    }

    /// Whether both are mounts of one superblock (`mnt_sb`). Nothing on two is
    /// one place.
    pub fn is_same_superblock(&self, other: &Self) -> bool {
        TcbWeak::ptr_eq(&self.superblock, &other.superblock)
    }

    /// The mount's root and the path from there to `dir`, a directory whose
    /// path runs over the mountpoint. `None` for a mountpoint below `dir`.
    pub fn way_to<'a>(&self, dir: &'a str) -> Option<(TcbArc<Dentry>, &'a str)> {
        let below = dir.get(self.at..)?;
        Some((TcbArc::clone(&self.root), below.trim_start_matches('/')))
    }

    /// An active reference on the filesystem it is a mount of. `None` once that is
    /// shut down.
    pub fn superblock(&self) -> Option<TcbArc<SuperActive>> {
        self.superblock.upgrade()
    }

    /// The mount's filesystem object: a bind mount's says where in the
    /// filesystem it is from ([`FsInstance::show_root`]). `None` once the mount
    /// is gone.
    pub fn filesystem(&self) -> Option<TcbArc<dyn FsInstance>> {
        self.fs.upgrade()
    }

    /// The same view, to compare others with.
    pub fn downgrade(&self) -> WeakMountView {
        WeakMountView {
            root: TcbArc::downgrade(&self.root),
            superblock: TcbWeak::clone(&self.superblock),
            flags: TcbArc::downgrade(&self.flags),
            at: self.at,
        }
    }
}

/// A [`MountView`] that holds nothing, so it may be dropped under any lock.
#[derive(Clone)]
pub struct WeakMountView {
    root: TcbWeak<Dentry>,
    superblock: TcbWeak<super_active::SuperActive>,
    /// The mount has it, and whoever has a view of it.
    flags: TcbWeak<core::sync::atomic::AtomicU64>,
    at: usize,
}

impl core::fmt::Debug for WeakMountView {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WeakMountView")
            .field("at", &self.at)
            .finish_non_exhaustive()
    }
}

impl WeakMountView {
    /// Whether the mount is mounted nowhere and no file that was opened on it is
    /// open (`cleanup_mnt`).
    pub fn is_gone(&self) -> bool {
        self.flags.strong_count() == 0
    }

    /// [`MountView::is_same_mount`].
    pub fn is_same_mount(&self, other: &MountView) -> bool {
        self.at == other.at && core::ptr::eq(self.root.as_ptr(), TcbArc::as_ptr(&other.root))
    }

    /// [`MountView::is_same_superblock`].
    pub fn is_same_superblock(&self, other: &MountView) -> bool {
        TcbWeak::ptr_eq(&self.superblock, &other.superblock)
    }
}

/// Immutable mount-routing state published to pathname readers with QSBR.
///
/// The authoritative [`Mount`] keeps the propagation state and the unmount
/// capability, and shares its flags for a [`MountView`]. Keeping the read copy
/// this small also makes it impossible for a reader to mutate mount
/// topology without taking [`VfsRegistry::table`].
#[derive(Clone)]
struct MountLookup {
    path: ArenaString,
    fs: TcbWeak<dyn FsInstance>,
    root: TcbWeak<Dentry>,
    mountpoint: Option<TcbWeak<Dentry>>,
    parent: Option<u64>,
    id: u64,
    /// [`Mount::group_id`].
    group: u64,
    devname: Option<Arc<str>>,
    active: TcbWeak<super_active::SuperActive>,
    flags: TcbArc<core::sync::atomic::AtomicU64>,
}

struct MountLookupTable {
    mounts: TcbVec<MountLookup>,
}

/// What a [`MountLookup`] says, with a reference on what it points to: `None`
/// where that is gone. Made in the read section, and used and dropped outside
/// of it, as one of these may be the last reference by then.
struct PinnedMount {
    path: String,
    fs: Option<TcbArc<dyn FsInstance>>,
    root: Option<TcbArc<Dentry>>,
    /// The outer `None` is a mountpoint that is gone, with its mount.
    mountpoint: Option<Option<TcbArc<Dentry>>>,
    parent: Option<u64>,
    id: u64,
    active: Option<TcbArc<super_active::SuperActive>>,
    flags: u64,
}

impl PinnedMount {
    /// `None` when the mount went away.
    fn link(self) -> Option<MountLink> {
        let fs = self.fs?;
        let root_is_file = fs
            .root_file()
            .is_some_and(|file| file.stat().mode.file_type != FileType::Dir);
        Some(MountLink {
            id: self.id,
            fs,
            root: self.root?,
            mountpoint: self.mountpoint?,
            parent: self.parent,
            active: self.active?,
            path: self.path,
            flags: self.flags,
            root_is_file,
        })
    }
}

impl MountLookup {
    fn pin(&self) -> PinnedMount {
        PinnedMount {
            path: String::from(self.path.as_str()),
            fs: self.fs.upgrade(),
            root: self.root.upgrade(),
            mountpoint: match &self.mountpoint {
                Some(mountpoint) => mountpoint.upgrade().map(Some),
                None => Some(None),
            },
            parent: self.parent,
            id: self.id,
            active: self.active.upgrade(),
            flags: self.flags(),
        }
    }

    /// [`Mount::flags`].
    fn flags(&self) -> u64 {
        self.flags.load(core::sync::atomic::Ordering::Acquire)
    }

    /// Whether `dentry` is the recorded mountpoint. Pointer identity (the
    /// `Arc::ptr_eq` rule for a borrowed dentry): two dentries for the same path
    /// spelling are different directories after a rename or a re-create.
    fn is_at(&self, dentry: &Dentry) -> bool {
        self.mountpoint
            .as_ref()
            .is_some_and(|mountpoint| core::ptr::eq(mountpoint.as_ptr(), dentry))
    }
}

/// The mountpoint dentries a reader of the routing table looked at. Each may be
/// the last reference once its mount is detached, so they are let go of with
/// this, which is made before the read section and outlives it.
#[derive(Default)]
struct MountpointPins(core::cell::RefCell<Vec<TcbArc<Dentry>>>);

impl MountpointPins {
    fn of(&self, mount: &MountLookup) -> Option<TcbArc<Dentry>> {
        let mountpoint = mount.mountpoint.as_ref()?.upgrade()?;
        self.0.borrow_mut().push(TcbArc::clone(&mountpoint));
        Some(mountpoint)
    }
}

struct MountResolution {
    fs: TcbArc<dyn FsInstance>,
    root: TcbArc<Dentry>,
    rel_start: usize,
    id: u64,
    /// The covering mount's `mnt_devname`, which a bind of it inherits.
    devname: Option<Arc<str>>,
}

impl MountLookupTable {
    fn from_mounts(mounts: &[Mount]) -> Self {
        Self {
            mounts: mounts
                .iter()
                .map(|mount| MountLookup {
                    path: ArenaString::copy_from_str(&mount.path),
                    fs: TcbArc::downgrade(&mount.fs),
                    root: TcbArc::downgrade(&mount.root),
                    mountpoint: mount.mountpoint.as_ref().map(TcbArc::downgrade),
                    parent: mount.parent,
                    id: mount.id,
                    group: mount.group_id(),
                    devname: mount.devname.clone(),
                    active: TcbArc::downgrade(&mount.active),
                    flags: TcbArc::clone(&mount.flags),
                })
                .collect(),
        }
    }
}

/// [`covering_mount`] over the published routing table.
fn covering_mount_lookup<'a>(mounts: &'a [MountLookup], abs: &str) -> Option<&'a MountLookup> {
    mounts
        .iter()
        .rev()
        .find(|mount| mount_covers_path(&mount.path, abs))
}

/// Select the mount covering `abs` only when no visible deeper mount has
/// `abs` as a proper ancestor. The returned filesystem and relative path can
/// therefore be walked without consulting the mount table between
/// components. A deeper mount attached before the selected one is covered by
/// it and cannot be reached from `abs`.
fn single_mount_lookup_resolution(mounts: &[MountLookup], abs: &str) -> Option<MountResolution> {
    if abs.is_empty() || abs.as_bytes()[0] != b'/' {
        return None;
    }
    let index = mounts
        .iter()
        .rposition(|mount| mount_covers_path(&mount.path, abs))?;
    let mount = &mounts[index];
    let path = if abs == "/" {
        abs
    } else {
        abs.trim_end_matches('/')
    };
    if mounts[index + 1..]
        .iter()
        .any(|candidate| path_is_proper_descendant(&candidate.path, path))
    {
        return None;
    }
    let suffix = &abs[mount.path.len()..];
    let rel_start = abs.len() - suffix.strip_prefix('/').unwrap_or(suffix).len();
    Some(MountResolution {
        fs: mount.fs.upgrade()?,
        root: mount.root.upgrade()?,
        rel_start,
        id: mount.id,
        devname: mount.devname.clone(),
    })
}

/// Global VFS mount registry. Writers serialize through the authoritative
/// table and publish an immutable routing snapshot. Pathname readers use QSBR
/// and never take the writer's lock.
#[derive(Debug)]
pub struct VfsRegistry {
    /// The mounts in attachment order, behind a lock that sleeps, like the
    /// `namespace_sem` of Linux: `fs.mount-max` lets a namespace have 100000,
    /// and what changes or lists them allocates by their number. Taken with
    /// [`Self::table`], after [`propagation::topology`] where both are.
    inner: SharedMutex<TcbVec<Mount>>,
    lookup: RcuAtomic<MountLookupTable>,
    mountinfo_generation: core::sync::atomic::AtomicU64,
    /// Old roots [`VfsRegistry::attach_old_root`] reattached, while their
    /// attachment is still mounted. Always taken after `inner`.
    pivots: SharedMutex<TcbVec<PivotedRoot>>,
    /// Where the root of the namespace is ([`VfsRegistry::namespace_root`]),
    /// `None` for `/`. Always taken after `inner`.
    root: IrqSafeSpinLock<Option<Arc<str>>>,
    /// Whether a task has been in the namespace ([`VfsRegistry::entered`]).
    entered: core::sync::atomic::AtomicBool,
    /// The id of the user namespace that the mount namespace belongs to
    /// ([`MountNamespace::owner`]), 0 for the initial one.
    user_ns: u64,
    /// The id of the mount namespace.
    ns: u64,
}

/// One `pivot_root`: the old root's tree at `old_root`, minus the new root's
/// subtree at `new_root`, is attached at `put_old` as mount `attachment`.
///
/// Each copy in `copies` and the entry it was made from in `originals` are
/// one Linux mount: `attach_mnt` moved it. A listing shows it once, at the
/// place the reader's root reaches (see [`VfsRegistry::list_mountinfo_from`]).
#[derive(Debug)]
struct PivotedRoot {
    old_root: ArenaString,
    new_root: ArenaString,
    put_old: ArenaString,
    attachment: u64,
    /// The topmost mount at `new_root` when the pivot ran — the new root
    /// mount — if `new_root` was a mount point.
    new_root_mount: Option<u64>,
    /// Ids of the attachment at `put_old` and every copy made with it.
    copies: TcbVec<u64>,
    /// Ids of the entries those copies were made from.
    originals: TcbVec<u64>,
}

static REGISTRY: VfsRegistry = VfsRegistry {
    inner: SharedMutex::new(TcbVec::new()),
    lookup: RcuAtomic::null(),
    mountinfo_generation: core::sync::atomic::AtomicU64::new(1),
    pivots: SharedMutex::new(TcbVec::new()),
    root: IrqSafeSpinLock::new(None),
    entered: core::sync::atomic::AtomicBool::new(true),
    user_ns: 0,
    ns: NS_INIT_ID_MNT,
};

static NEXT_MOUNT_ID: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);

// A mount-table mutation changes `/proc/<pid>/mountinfo` readiness. The
// userspace poller owns the scheduler wake mechanism, so keep that dependency
// one-way with a boot-installed callback (the same pattern as uevent wakeups).
static MOUNT_CHANGE_HOOK: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Install the callback invoked after a visible mount-table mutation.
///
/// The callback is deliberately parameterless: a poll/epoll waiter must
/// re-query its own mountinfo file to determine whether its namespace changed.
/// Waking all readiness waiters mirrors the existing I/O readiness bridge and
/// prevents a mount helper's SIGCHLD from racing ahead of libmount's
/// `POLLPRI` processing.
pub fn install_mount_change_hook(hook: fn()) {
    MOUNT_CHANGE_HOOK.store(hook as usize, core::sync::atomic::Ordering::Release);
}

/// `mnt_namespace::poll`: the wait queue `/proc/<pid>/mountinfo` pollers
/// sleep on. Linux keeps one per namespace; NARF keeps one for all of them,
/// and every woken poller recomputes its own namespace's generation, which is
/// the same answer at the cost of waking a monitor whose namespace did not
/// change (mount changes are rare).
pub static MOUNTINFO_WAIT: narf_lib::readiness::WaitQueue = narf_lib::readiness::WaitQueue::new();

/// Publish a mount-table change to its pollers: `__touch_mnt_namespace`'s
/// `wake_up_interruptible(&ns->poll)`. Every caller bumps the generation the
/// pollers compare against BEFORE calling this.
fn notify_mount_change() {
    watch::tell_mounts();
    MOUNTINFO_WAIT.wake(POLL_PRI | POLL_ERR | POLL_IN);
    let raw = MOUNT_CHANGE_HOOK.load(core::sync::atomic::Ordering::Acquire);
    if raw != 0 {
        // SAFETY: `install_mount_change_hook` stores only `fn()` values.
        let hook: fn() = unsafe { core::mem::transmute(raw) };
        hook();
    }
}

fn alloc_mount_id() -> u64 {
    NEXT_MOUNT_ID.fetch_add(1, core::sync::atomic::Ordering::Relaxed)
}

/// Reference the global VFS registry.
#[inline]
pub fn registry() -> &'static VfsRegistry {
    &REGISTRY
}

// ── Per-task mount namespaces (Linux unshare(CLONE_NEWNS)) ──────
//
// A `MountNamespace` is a snapshot of the global mount table that
// a task can hold privately. After `unshare_mountns`, subsequent
// mount/umount calls from that task affect only its private NS;
// other tasks continue to see the global registry. The default —
// every task at boot — points at the shared global registry.
//
// The full divergence semantics (resolve_absolute consults the
// caller's NS, fork inherits parent NS, exec preserves NS) are
// scaffolded here; the syscall path that wires the NS lookup at
// every mount-touching site lands as the consumer crates need
// per-task views (today every NARF task shares the global view —
// the work is structural until a multi-namespace workload appears).

/// Hook returning the next process-global namespace id. Installed by
/// userspace (which owns the shared `NsId` counter) so a
/// `MountNamespace` minted in this crate draws an id from the SAME
/// space as every other namespace flavour — required for ns-fd
/// identity. Until installed, mount namespaces report id 0.
static NS_ID_ALLOC_HOOK: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Install the shared `NsId` allocator (userspace `alloc_ns_id`).
pub fn install_ns_id_alloc_hook(f: fn() -> u64) {
    NS_ID_ALLOC_HOOK.store(f as usize, core::sync::atomic::Ordering::Release);
}

fn alloc_mount_ns_id() -> u64 {
    let v = NS_ID_ALLOC_HOOK.load(core::sync::atomic::Ordering::Acquire);
    if v == 0 {
        return 0;
    }
    // SAFETY: v was stored by install_ns_id_alloc_hook as a `fn() -> u64`
    // pointer; non-zero confirms it was installed.
    let f: fn() -> u64 = unsafe { core::mem::transmute::<usize, fn() -> u64>(v) };
    f()
}

/// Hooks registering and retiring a namespace in the process-global
/// namespace tree, which userspace owns for the same reason it owns the id
/// counter: the tree spans every flavour, and half of them live above this
/// crate.
///
/// A namespace minted before the hooks are installed — boot-time mount
/// namespaces, in practice — is simply absent from the tree. That is the
/// same window in which `alloc_mount_ns_id` answers 0, so such a namespace
/// has no id to key on either; registering it would collapse every one of
/// them onto the same key.
static NS_TREE_ADD_HOOK: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
static NS_TREE_REMOVE_HOOK: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

/// Install the namespace-tree hooks (userspace `ns_tree_add`/`ns_tree_remove`).
pub fn install_ns_tree_hooks(
    add: fn(u64, u32, u64, alloc::sync::Weak<dyn NsObject>),
    remove: fn(u64),
) {
    NS_TREE_ADD_HOOK.store(add as usize, core::sync::atomic::Ordering::Release);
    NS_TREE_REMOVE_HOOK.store(remove as usize, core::sync::atomic::Ordering::Release);
}

/// `enum ns_type` bits for the two flavours this crate owns.
pub const NS_TYPE_MNT: u32 = 1 << 17;
pub const NS_TYPE_CGROUP: u32 = 1 << 25;

pub(crate) fn ns_tree_add(
    id: u64,
    ns_type: u32,
    owner_user_ns: u64,
    object: alloc::sync::Weak<dyn NsObject>,
) {
    if id == 0 {
        return;
    }
    let v = NS_TREE_ADD_HOOK.load(core::sync::atomic::Ordering::Acquire);
    if v == 0 {
        return;
    }
    // SAFETY: v was stored by `install_ns_tree_hooks` as a
    // `fn(u64, u32, u64, Weak<dyn NsObject>)` pointer; non-zero confirms it
    // was installed.
    let f: fn(u64, u32, u64, alloc::sync::Weak<dyn NsObject>) = unsafe {
        core::mem::transmute::<usize, fn(u64, u32, u64, alloc::sync::Weak<dyn NsObject>)>(v)
    };
    f(id, ns_type, owner_user_ns, object);
}

pub(crate) fn ns_tree_remove(id: u64) {
    if id == 0 {
        return;
    }
    let v = NS_TREE_REMOVE_HOOK.load(core::sync::atomic::Ordering::Acquire);
    if v == 0 {
        return;
    }
    // SAFETY: v was stored by `install_ns_tree_hooks` as a `fn(u64)`
    // pointer; non-zero confirms it was installed.
    let f: fn(u64) = unsafe { core::mem::transmute::<usize, fn(u64)>(v) };
    f(id);
}

/// Hook answering "does the process on whose behalf we are running hold this
/// capability?". Installed by userspace, which owns the task table and the
/// capability sets; until then it answers **false** for everything.
///
/// Filesystem drivers deliberately have no access to the calling process —
/// `FsOps` carries no credential, and that is what keeps a driver from
/// growing its own idea of who is allowed to do what. A few Linux behaviours
/// nevertheless turn on the caller's privilege deep inside a driver rather
/// than at the syscall boundary; btrfs's `quota_override` is one
/// (`qgroup_reserve` tests `capable(CAP_SYS_RESOURCE)` per reservation). This
/// hook is how a driver asks that question without being handed a credential
/// it could then use for anything else.
///
/// Failing closed is the whole design. An uninstalled hook — a driver under
/// test, an early-boot path, a build without the syscall layer — must never
/// read as "privileged", because every caller of this is deciding whether to
/// SKIP an enforcement.
static CALLER_CAPABLE_HOOK: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

/// Install the caller-capability query (userspace `caller_capable`).
pub fn install_caller_capable_hook(f: fn(u32) -> bool) {
    CALLER_CAPABLE_HOOK.store(f as usize, core::sync::atomic::Ordering::Release);
}

/// The calling process's open file `fd`, for a request that names one and
/// arrives where there is no [`IoctlContext`], such as a netlink message.
pub type CallerFile = fn(i32) -> Result<TcbArc<dyn FileOps>, FsError>;
static CALLER_FILE_HOOK: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Install the descriptor lookup (userspace `caller_file`). Gives the one that
/// was installed, for a test to put back.
pub fn install_caller_file_hook(f: CallerFile) -> Option<CallerFile> {
    let old = CALLER_FILE_HOOK.swap(f as usize, core::sync::atomic::Ordering::AcqRel);
    // SAFETY: a non-zero slot was stored as a `CallerFile` by this function.
    (old != 0).then(|| unsafe { core::mem::transmute::<usize, CallerFile>(old) })
}

/// `fget(fd)` for the calling process: `BadFd` for a descriptor that is not
/// open, or open with `O_PATH`, and where no hook is installed.
pub fn caller_file(fd: i32) -> Result<TcbArc<dyn FileOps>, FsError> {
    let v = CALLER_FILE_HOOK.load(core::sync::atomic::Ordering::Acquire);
    if v == 0 {
        return Err(FsError::BadFd);
    }
    // SAFETY: v was stored by `install_caller_file_hook` as a `CallerFile`;
    // non-zero confirms that it was installed.
    let f: CallerFile = unsafe { core::mem::transmute::<usize, CallerFile>(v) };
    f(fd)
}

/// Swap the caller-capability hook, returning the previous one.
///
/// For tests that need to exercise the UNPRIVILEGED branch of a check. The
/// kernel-test harness task runs with the full boot capability set, so a test
/// that simply called a gated path would only ever see the privileged answer —
/// which is the failure mode this exists to prevent, not a hypothetical one.
/// Restore the returned value before finishing.
#[doc(hidden)]
pub fn __test_swap_caller_capable_hook(f: Option<fn(u32) -> bool>) -> Option<fn(u32) -> bool> {
    let new = f.map_or(0, |f| f as usize);
    let old = CALLER_CAPABLE_HOOK.swap(new, core::sync::atomic::Ordering::AcqRel);
    if old == 0 {
        None
    } else {
        // SAFETY: a non-zero slot was stored as a `fn(u32) -> bool` pointer by
        // this function or by `install_caller_capable_hook`.
        Some(unsafe { core::mem::transmute::<usize, fn(u32) -> bool>(old) })
    }
}

/// Whether the process this work is being done for holds `cap`, in the
/// INITIAL user namespace — the question Linux's `capable()` asks.
///
/// False when no hook is installed. See [`install_caller_capable_hook`].
pub fn caller_capable(cap: u32) -> bool {
    let v = CALLER_CAPABLE_HOOK.load(core::sync::atomic::Ordering::Acquire);
    if v == 0 {
        return false;
    }
    // SAFETY: v was stored by install_caller_capable_hook as a `fn(u32) -> bool`
    // pointer; non-zero confirms it was installed.
    let f: fn(u32) -> bool = unsafe { core::mem::transmute::<usize, fn(u32) -> bool>(v) };
    f(cap)
}

/// The caller's answer to `fs/inode.c::in_group_or_capable` for one inode.
///
/// `posix_acl_update_mode` needs it — setting an access ACL drops S_ISGID
/// unless the caller is in the file's group or holds CAP_FSETID over it —
/// and no `FileOps`/`DirOps` method carries a credential to compute it
/// with. Passing a hardcoded `true` was the documented gap: it kept the
/// bit in every case, including the one Linux clears it for.
///
/// Fails CLOSED, like [`CALLER_CAPABLE_HOOK`], but note that "closed" here
/// means DROPPING the setgid bit: with no hook installed the safe answer
/// is the one that removes privilege, not the one that keeps it.
static IN_GROUP_HOOK: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Install the `in_group_or_capable` query (userspace's).
pub fn install_in_group_hook(f: fn(u32, u32) -> bool) {
    IN_GROUP_HOOK.store(f as usize, core::sync::atomic::Ordering::Release);
}

/// Whether the calling process is in `(uid, gid)`'s group, or holds
/// CAP_FSETID over that inode. `false` when no hook is installed.
pub fn caller_in_group_or_capable(uid: u32, gid: u32) -> bool {
    let v = IN_GROUP_HOOK.load(core::sync::atomic::Ordering::Acquire);
    if v == 0 {
        return false;
    }
    // SAFETY: v was stored by install_in_group_hook as a
    // `fn(u32, u32) -> bool` pointer; non-zero confirms it was installed.
    let f: fn(u32, u32) -> bool = unsafe { core::mem::transmute::<usize, fn(u32, u32) -> bool>(v) };
    f(uid, gid)
}

/// The user namespace owning a namespace-scoped resource — Linux's
/// `mnt_ns->user_ns`, fixed at creation by `copy_mnt_ns`.
///
/// `narf-filesystem` sits BELOW the namespace layer and cannot name
/// `UserNamespace`, so it holds the owner opaquely and the layer above
/// downcasts it back. Storing it IN the namespace, rather than in a side
/// table keyed by namespace id, gives the owner exactly the mount
/// namespace's lifetime: a table would keep every user namespace that ever
/// owned a mount namespace alive, and would have to be pruned from a place
/// that cannot see when the last reference goes away.
/// A namespace object, of any flavour, as the namespace tree holds it.
///
/// Defined in this crate rather than in `userspace` because two flavours —
/// mount and cgroup — live HERE and cannot name userspace types, while the
/// tree that holds them all lives above. A trait both sides can see is the
/// only thing that crosses.
///
/// `as_any` is what lets a holder recover the concrete namespace: the tree
/// stores one uniform handle, and a caller that needs `MountNamespace`
/// specifically downcasts. Keeping `id`/`ns_type` on the trait too means the
/// tree can answer a filtered query without upgrading a single weak
/// reference.
pub trait NsObject: Send + Sync + core::fmt::Debug {
    fn as_any(&self) -> &dyn core::any::Any;

    /// Recover the OWNING handle, not just a borrow.
    ///
    /// `as_any` is enough to ask what a namespace is; it is not enough to
    /// keep one alive. An ns-fd minted from a tree lookup has to hold the
    /// object, so the caller needs `Arc<ConcreteNs>` back out of
    /// `Arc<dyn NsObject>` — which needs an `Arc<dyn Any>` to downcast
    /// from, and `Arc::downcast` cannot manufacture one from `&dyn Any`.
    fn into_any_arc(
        self: alloc::sync::Arc<Self>,
    ) -> alloc::sync::Arc<dyn core::any::Any + Send + Sync>;
    /// This namespace's globally unique id.
    fn ns_id(&self) -> u64;
    /// The `enum ns_type` bit for this flavour.
    fn ns_type(&self) -> u32;
}

pub trait NsOwner: Send + Sync + core::fmt::Debug {
    fn as_any(&self) -> &dyn core::any::Any;

    /// The owner's namespace id, for the namespace-tree entry of anything it
    /// owns. Defaults to 0 — the tree's spelling for the initial user
    /// namespace — so an owner that predates the tree needs no change.
    fn ns_id(&self) -> u64 {
        0
    }

    /// The host's user and group id of root in it; the host's root for an id that
    /// has no mapping (`net_ns_get_ownership`).
    fn root_ids(&self) -> (u32, u32) {
        (0, 0)
    }
}

impl NsObject for MountNamespace {
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
    fn into_any_arc(
        self: alloc::sync::Arc<Self>,
    ) -> alloc::sync::Arc<dyn core::any::Any + Send + Sync> {
        self
    }
    fn ns_id(&self) -> u64 {
        self.id
    }
    fn ns_type(&self) -> u32 {
        NS_TYPE_MNT
    }
}

impl Drop for MountNamespace {
    fn drop(&mut self) {
        // Retire the tree entry: an entry outliving its namespace would
        // answer a lookup with an id nothing can be reached through.
        ns_tree_remove(self.id);
    }
}

/// Where a mount namespace keeps its mount table.
///
/// The INITIAL mount namespace is not a snapshot of the global registry —
/// it IS the global registry. Giving it `Owned` storage seeded from
/// `REGISTRY` would fork the table at boot: a later `mount(2)` through the
/// registry would be invisible to the namespace object, and the two would
/// drift apart silently. `VfsRegistry` and a namespace's private storage
/// are the same two fields, so the initial namespace can borrow the
/// registry outright.
///
/// See `userspace/specification/namespace-tree.md` R30.
#[derive(Debug)]
enum MountStore {
    /// Private storage, as `copy_mnt_ns` gives an `unshare(CLONE_NEWNS)`.
    Owned(Box<VfsRegistry>),
    /// `init_mnt_ns` — the live global mount table.
    Registry,
}

/// Snapshot-shaped mount table. Holds an owned Vec of mounts so a
/// per-task NS can diverge from the global registry without affecting it —
/// except for the initial namespace, which borrows the registry
/// ([`MountStore`]).
#[derive(Debug)]
pub struct MountNamespace {
    /// Stable namespace id (nsfs inode in Linux), drawn from the
    /// process-global `NsId` counter via `NS_ID_ALLOC_HOOK`.
    id: u64,
    /// `mnt_ns->user_ns`: the user namespace of the task that created this
    /// one. `mount(2)` is gated on CAP_SYS_ADMIN *here*, not in the host
    /// namespace. `None` is the initial user namespace — every mount
    /// namespace built before any `unshare(CLONE_NEWUSER)`.
    owner: Option<Arc<dyn NsOwner>>,
    /// The mounts copied from another namespace: theirs, and the copy's id.
    copied: TcbMap<u64, u64>,
    store: MountStore,
    /// `alloc_mnt_ns` allocates with GFP_KERNEL_ACCOUNT.
    _memory: narf_memory::KernelCharge,
}

/// Every private mount namespace still alive, weakly. `sync(2)` and the
/// emergency sync of a forced power-off walk every superblock in the system (Linux
/// `iterate_supers` over the global `super_blocks` list), not just the ones
/// reachable from the initial namespace: a filesystem mounted only inside an
/// `unshare(CLONE_NEWNS)` sandbox has dirty state too. Dead entries are pruned
/// on every insert and every walk.
static PRIVATE_MOUNT_NS: IrqSafeSpinLock<TcbVec<alloc::sync::Weak<MountNamespace>>> =
    IrqSafeSpinLock::new(TcbVec::new());

fn note_private_mount_ns(ns: &Arc<MountNamespace>) {
    let mut g = narf_lib::sync::lock_with_spare(|| PRIVATE_MOUNT_NS.lock(), 1);
    g.retain(|w| w.strong_count() > 0);
    g.push(Arc::downgrade(ns));
}

/// Every filesystem instance mounted anywhere — the initial mount table,
/// every live private mount namespace, and every superblock a lazy unmount
/// detached while files on it stay open — deduplicated by
/// [`FsInstance::backing_identity`] (one entry per superblock: a bind mount
/// and its source are the same filesystem). Directory-rooted mounts are listed
/// before file-rooted ones, so when a superblock is reachable both ways the
/// kept entry is the one whose root directory can answer `syncfs`.
///
/// The `TcbArc`s are cloned out in a read section of each table, so the caller may
/// block on the filesystems.
pub fn all_mounted_filesystems() -> Vec<TcbArc<dyn FsInstance>> {
    let filesystems = |mount: &MountLookup| mount.fs.upgrade();
    let mut all: Vec<TcbArc<dyn FsInstance>> = REGISTRY.each_mount(filesystems);
    PRIVATE_MOUNT_NS.lock().retain(|w| w.strong_count() > 0);
    for ns in private_mount_namespaces() {
        all.append(&mut ns.store().each_mount(filesystems));
    }
    // A lazily detached superblock with files still open is in no table.
    all.extend(super_active::active_filesystems());
    dedupe_superblocks(all)
}

/// The filesystems mounted, in any mount namespace, from the block device the
/// registry calls `name`, each once (`bdev_freeze`'s superblock).
pub fn filesystems_on_block_device(name: &str) -> Vec<TcbArc<dyn FsInstance>> {
    narf_block::block_devices()
        .iter()
        .find(|entry| entry.name == name)
        .map_or_else(Vec::new, |entry| super_active::filesystems_on(entry.dev_id))
}

/// The source strings of every mount in every mount namespace: which block
/// devices are in use. A filesystem whose files outlive its last mount
/// (`umount -l`) is in no table.
pub fn mount_sources() -> Vec<String> {
    let mut sources = Vec::new();
    let mut collect = |registry: &VfsRegistry| {
        let mounts =
            registry.each_mount(|mount| Some((mount.fs.upgrade()?, mount.devname.clone())));
        for (fs, devname) in mounts {
            if let Some(source) = fs
                .show_devname()
                .or_else(|| devname.as_deref().map(String::from))
            {
                if !sources.contains(&source) {
                    sources.push(source);
                }
            }
        }
    };
    collect(&REGISTRY);
    for ns in private_mount_namespaces() {
        collect(ns.store());
    }
    sources
}

/// [`VfsRegistry::flags_of`] for the attachment `id` in whichever mount
/// namespace it is, for a file that is used in another one than it was opened
/// in. `None` where it is mounted nowhere.
pub fn mount_flags_of(id: u64) -> Option<u64> {
    if let Some(flags) = REGISTRY.flags_of(id) {
        return Some(flags);
    }
    private_mount_namespaces()
        .iter()
        .find_map(|ns| ns.store().flags_of(id))
}

/// The mount namespaces besides the initial one. The caller holds no lock when
/// it lets go of them: one may be the last reference.
fn private_mount_namespaces() -> Vec<Arc<MountNamespace>> {
    narf_lib::sync::snapshot_pre_reserved(
        || PRIVATE_MOUNT_NS.lock(),
        |namespaces| namespaces.len(),
        |namespaces, live| live.extend(namespaces.iter().filter_map(|ns| ns.upgrade())),
    )
}

/// The dedupe rule of [`all_mounted_filesystems`], separated for tests.
pub fn dedupe_superblocks(all: Vec<TcbArc<dyn FsInstance>>) -> Vec<TcbArc<dyn FsInstance>> {
    let (mut dirs, files): (Vec<_>, Vec<_>) =
        all.into_iter().partition(|fs| fs.root_file().is_none());
    dirs.extend(files);
    let mut seen: Vec<usize> = Vec::new();
    let mut out = Vec::new();
    for fs in dirs {
        let id = fs.backing_identity();
        if seen.contains(&id) {
            continue;
        }
        seen.push(id);
        out.push(fs);
    }
    out
}

/// `MNT_NS_INIT_ID` (`include/uapi/linux/nsfs.h:78`) — the initial mount
/// namespace's reserved id.
///
/// Duplicated here rather than imported because the reserved-id block lives
/// with the namespace tree in `narf-userspace`, which sits ABOVE this crate.
/// `smoke_ns_init_ids_agree_across_crates` asserts the two agree.
pub const NS_INIT_ID_MNT: u64 = 8;

/// `init_mnt_ns` — the initial mount namespace.
///
/// Borrows the global registry rather than snapshotting it, so a `mount(2)`
/// through either is visible through both. Never dropped, like every
/// initial namespace.
static INITIAL_MOUNT_NS: IrqSafeSpinLock<Option<Arc<MountNamespace>>> = IrqSafeSpinLock::new(None);

/// The initial mount namespace, created on first use and never dropped.
///
/// Every flavour NARF implements needs a real object behind its initial
/// tree entry: an entry whose weak handle cannot be upgraded is
/// indistinguishable from a stale one
/// (`userspace/specification/namespace-tree.md` R30).
/// Re-state the initial mount namespace in the tree.
///
/// [`initial_mount_ns`] memoises, so it registers only on its first call;
/// the boot path needs a way to restore the entry after a test has reset
/// the tree. `ns_tree_add` is an idempotent insert keyed by id.
pub fn register_initial_mount_ns() {
    let ns = initial_mount_ns();
    ns_tree_add(
        NS_INIT_ID_MNT,
        NS_TYPE_MNT,
        0,
        Arc::downgrade(&ns) as alloc::sync::Weak<dyn NsObject>,
    );
}

pub fn initial_mount_ns() -> Arc<MountNamespace> {
    // The `Arc` is cloned out and the guard dropped before returning, so no
    // caller can drop a `MountNamespace` — and re-enter `ns_tree_remove` —
    // while this lock is held.
    let mut g = INITIAL_MOUNT_NS.lock();
    if let Some(ns) = g.as_ref() {
        return ns.clone();
    }
    let ns = Arc::new(MountNamespace {
        id: NS_INIT_ID_MNT,
        owner: None,
        copied: TcbMap::new(),
        store: MountStore::Registry,
        _memory: narf_memory::KernelCharge::NONE,
    });
    ns_tree_add(
        NS_INIT_ID_MNT,
        NS_TYPE_MNT,
        0,
        Arc::downgrade(&ns) as alloc::sync::Weak<dyn NsObject>,
    );
    *g = Some(ns.clone());
    ns
}

impl MountNamespace {
    /// The table this namespace reads and writes.
    ///
    /// One accessor rather than a branch in each of the twenty-odd methods
    /// below: the two storage shapes are the same type, so only the
    /// *address* differs.
    pub fn store(&self) -> &VfsRegistry {
        match &self.store {
            MountStore::Owned(v) => v,
            MountStore::Registry => &REGISTRY,
        }
    }

    /// What a copy of the table takes: whoever has one made has room for it made before.
    pub fn copy_bytes(&self) -> u64 {
        self.store().table().len() as u64 * Mount::BYTES
    }

    /// `copy_mnt_ns`: a namespace owned by `owner` holding a copy of each of
    /// `mounts`, the table of one owned by `source_owner`. Its root is at `/`,
    /// until [`Self::copy_table`] says otherwise.
    fn from_mounts(
        mounts: &[Mount],
        source_owner: Option<&Arc<dyn NsOwner>>,
        owner: Option<Arc<dyn NsOwner>>,
    ) -> Arc<Self> {
        let user_ns = |owner: Option<&Arc<dyn NsOwner>>| owner.map_or(0, |owner| owner.ns_id());
        let owner_id = user_ns(owner.as_ref());
        let same_user_ns = user_ns(source_owner) == owner_id;
        // Fresh ids for every copy, allocated first so parent ids can
        // be remapped old -> new: a copy's `parent` names the covering
        // mount's copy in THIS namespace, as `copy_mnt_ns` rewires
        // `mnt_parent` to the cloned parent.
        let new_ids: TcbMap<u64, u64> = mounts
            .iter()
            .map(|mount| (mount.id, alloc_mount_id()))
            .collect();
        let copied: TcbVec<Mount> = mounts
            .iter()
            .map(|m| Mount {
                path: m.path.clone(),
                fs: m.fs.clone(),
                root: m.root.clone(),
                // A namespace copy is a new attachment over the same
                // filesystems, so it keeps the source's mountpoint
                // dentry — the same rule as the flags, peer group,
                // source and superblock pin below.
                mountpoint: m.mountpoint.clone(),
                parent: m.parent.and_then(|parent| new_ids.get(&parent).copied()),
                handle: Cap::<MountPoint, Write>::bootstrap_with(&crate::creator::creator())
                    .expect("creator-gated mint (#1538)"),
                id: new_ids[&m.id],
                // A namespace clone copies the mount's flags with it:
                // `copy_mnt_ns` duplicates each mount, restrictions and all.
                // In another user namespace they are locked, and so is each
                // mount to the one it is on (`lock_mnt_tree`). The first one
                // too: on Linux it is on the rootfs, which this table has not.
                flags: TcbArc::new(core::sync::atomic::AtomicU64::new(if same_user_ns {
                    m.flags()
                } else {
                    mnt_flags::locked(m.flags(), true)
                })),
                // Propagation: a copy in the same user namespace is a peer of
                // a shared mount, and a slave of the same master as a slave
                // (`clone_mnt`). This is what makes a service sandbox's /run
                // a peer of the host's, so mounts under it propagate both
                // ways. A copy in another user namespace only receives
                // (`CL_SHARED_TO_SLAVE`): what is mounted there must not
                // reach the host.
                propagation: if same_user_ns {
                    m.propagation.clone()
                } else {
                    m.propagation.for_other_user_ns()
                },
                // `clone_mnt`: `mnt->mnt_devname = old->mnt_devname`.
                devname: m.devname.clone(),
                // A namespace clone is a new attachment over the same
                // filesystem, so it shares the source mount's hold.
                module_pins: m.module_pins.clone(),
                // `clone_mnt` takes an `s_active` reference of its own.
                active: TcbArc::clone(&m.active),
                _memory: Mount::charge(),
            })
            .collect();
        let id = alloc_mount_ns_id();
        let lookup = RcuAtomic::new(MountLookupTable::from_mounts(&copied));
        // Registration happens AFTER the `Arc` exists: the tree holds a weak
        // handle, and there is nothing to downgrade until the object is built.
        let ns = Arc::new(Self {
            id,
            owner,
            copied: new_ids,
            store: MountStore::Owned(Box::new(VfsRegistry {
                inner: SharedMutex::new(copied),
                lookup,
                mountinfo_generation: core::sync::atomic::AtomicU64::new(1),
                // The copies have new mount ids, so no earlier pivot's
                // attachment exists in this table.
                pivots: SharedMutex::new(TcbVec::new()),
                root: IrqSafeSpinLock::new(None),
                entered: core::sync::atomic::AtomicBool::new(false),
                user_ns: owner_id,
                ns: id,
            })),
            _memory: narf_memory::KernelCharge::current_anyway(
                (core::mem::size_of::<Self>() + core::mem::size_of::<VfsRegistry>()) as u64,
            ),
        });
        ns_tree_add(
            id,
            NS_TYPE_MNT,
            owner_id,
            Arc::downgrade(&ns) as alloc::sync::Weak<dyn NsObject>,
        );
        note_private_mount_ns(&ns);
        ns
    }

    /// `copy_mnt_ns` of the namespace that has the table `store` and belongs to
    /// `source_owner`: the root of the copy is the copy of its root.
    fn copy_table(
        store: &VfsRegistry,
        source_owner: Option<&Arc<dyn NsOwner>>,
        owner: Option<Arc<dyn NsOwner>>,
    ) -> Arc<Self> {
        // `copy_mnt_ns` copies under namespace_sem: a mount being attached
        // reaches the copy, one way or the other.
        let _topology = propagation::topology();
        let mounts = store.table();
        let ns = Self::from_mounts(&mounts, source_owner, owner);
        let root = store.root.lock().clone();
        *ns.store().root.lock() = root;
        ns
    }

    /// Build a private namespace seeded with the current global
    /// registry's mounts. The mounts share the underlying
    /// `TcbArc<dyn FsInstance>` — a bind-mount-style relationship,
    /// not a deep copy.
    pub fn snapshot_global() -> Arc<Self> {
        Self::snapshot_global_owned_by(None)
    }

    /// [`Self::snapshot_global`] recording the creating task's user
    /// namespace, per `copy_mnt_ns`'s `new_ns->user_ns = get_user_ns(user_ns)`.
    pub fn snapshot_global_owned_by(owner: Option<Arc<dyn NsOwner>>) -> Arc<Self> {
        Self::copy_table(&REGISTRY, None, owner)
    }

    /// The user namespace this mount namespace belongs to, if it is not the
    /// initial one. The caller downcasts through [`NsOwner::as_any`].
    pub fn owner(&self) -> Option<&Arc<dyn NsOwner>> {
        self.owner.as_ref()
    }

    /// Copy this namespace's current mount table into a new namespace.
    ///
    /// Linux `unshare(CLONE_NEWNS)` and `clone(CLONE_NEWNS)` copy the
    /// caller's current namespace, including mounts private to it.
    pub fn snapshot(&self) -> Arc<Self> {
        self.snapshot_owned_by(None)
    }

    /// [`Self::snapshot`] recording the creating task's user namespace. The
    /// owner is the UNSHARING task's, not the parent namespace's — a task
    /// that unshares a user namespace and then a mount namespace owns the
    /// result even though it copied a table it did not own.
    pub fn snapshot_owned_by(&self, owner: Option<Arc<dyn NsOwner>>) -> Arc<Self> {
        Self::copy_table(self.store(), self.owner.as_ref(), owner)
    }

    /// The copy that this namespace was made with of the mount `id`, of the
    /// namespace it is a copy of. The root and the working directory of the task
    /// that made it go there (`copy_mnt_ns`).
    pub fn copy_of(&self, id: u64) -> Option<u64> {
        self.copied.get(&id).copied()
    }

    /// Stable namespace id (nsfs inode in Linux).
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Monotonic change counter for `/proc/<pid>/mountinfo` poll waiters in
    /// this namespace. It advances after every visible attach, detach, or
    /// move, matching Linux's `POLLPRI` mountinfo notification contract.
    pub fn mountinfo_generation(&self) -> u64 {
        self.store()
            .mountinfo_generation
            .load(core::sync::atomic::Ordering::Acquire)
            .wrapping_add(sb_flags::generation())
    }

    /// Resolve an absolute path against this namespace.
    pub fn resolve_absolute<R, F>(&self, abs: &str, f: F) -> Option<R>
    where
        F: FnOnce(&dyn FsInstance, &str) -> R,
    {
        let mount = self.store().lookup_covering_mount(abs)?;
        Some(f(&*mount.fs, &abs[mount.rel_start..]))
    }

    /// Resolve an absolute path and pass the mount's canonical root dentry.
    /// Path-walking callers should prefer this over calling `fs.root()` so
    /// repeated walks share the same RCU dentry identity.
    pub fn resolve_absolute_with_root<R, F>(&self, abs: &str, f: F) -> Option<R>
    where
        F: FnOnce(&dyn FsInstance, TcbArc<Dentry>, &str) -> R,
    {
        let mount = self.store().lookup_covering_mount(abs)?;
        Some(f(&*mount.fs, mount.root, &abs[mount.rel_start..]))
    }

    /// Resolve filesystem, canonical root, relative path, and mount identity
    /// from one routing snapshot. The identity is `(mount_id, is_mount_root)`;
    /// no registry lock or RCU read guard is held while `f` runs.
    pub fn resolve_absolute_with_root_identity<R, F>(&self, abs: &str, f: F) -> Option<R>
    where
        F: FnOnce(&dyn FsInstance, TcbArc<Dentry>, &str, (u64, bool)) -> R,
    {
        self.store().resolve_absolute_with_root_identity(abs, f)
    }

    /// Resolve an absolute path whose remaining component walk cannot cross
    /// another mount, returning the covering mount id alongside the usual
    /// filesystem-relative path. The registry lock is released before `f`.
    pub fn resolve_absolute_single_mount<R, F>(&self, abs: &str, f: F) -> Option<R>
    where
        F: FnOnce(&dyn FsInstance, &str, u64) -> R,
    {
        let mount = self.store().lookup_single_mount(abs)?;
        Some(f(&*mount.fs, &abs[mount.rel_start..], mount.id))
    }

    /// Root-aware form of [`Self::resolve_absolute_single_mount`] for
    /// pathname walkers that need the attachment's canonical root dentry.
    pub fn resolve_absolute_single_mount_with_root<R, F>(&self, abs: &str, f: F) -> Option<R>
    where
        F: FnOnce(&dyn FsInstance, TcbArc<Dentry>, &str, u64) -> R,
    {
        let mount = self.store().lookup_single_mount(abs)?;
        Some(f(&*mount.fs, mount.root, &abs[mount.rel_start..], mount.id))
    }

    /// Resolve `abs` to its parent directory + leaf within THIS namespace's
    /// mount table, and run `f(fs, parent_dir, leaf)`.
    ///
    /// The namespace-aware twin of [`VfsRegistry::resolve_parent_absolute`],
    /// and it has to exist for the same reason [`Self::resolve_absolute`]
    /// does. Without it every directory-MUTATION syscall (rename, unlink,
    /// rmdir, symlink) resolves against the GLOBAL registry while open/read
    /// resolve against the task's namespace — so a task in a private mount
    /// namespace can create a file it then cannot rename or remove, because
    /// the parent is visible to one call and not the other.
    ///
    /// That asymmetry is what stopped udev dead: `systemd-udevd` runs with
    /// `PrivateMounts=yes`, and `sd-device` publishes each database entry by
    /// writing `/run/udev/data/.#<id><random>` and renaming it onto
    /// `/run/udev/data/<id>`. The write succeeded and the rename returned
    /// ENOENT, so no device was ever recorded.
    pub fn resolve_parent_absolute<R, F>(&self, abs: &str, f: F) -> Option<R>
    where
        F: FnOnce(&dyn FsInstance, TcbArc<dyn DirOps>, &str) -> R,
    {
        if abs.is_empty() || abs.as_bytes()[0] != b'/' {
            return None;
        }
        let last = abs.rfind('/')?;
        let leaf = &abs[last + 1..];
        if leaf.is_empty() {
            return None;
        }
        let parent_path = &abs[..last];
        let parent_path = if parent_path.is_empty() {
            "/"
        } else {
            parent_path
        };
        let mount = self.store().lookup_covering_mount(parent_path)?;
        let dir = resolve_directory_cached(mount.root, &parent_path[mount.rel_start..])?;
        Some(f(&*mount.fs, dir, leaf))
    }

    /// Mount identity and root membership in this namespace's visible view.
    pub fn mount_identity_at(&self, abs: &str) -> Option<(u64, bool)> {
        self.store().mount_identity_at(abs)
    }

    /// [`VfsRegistry::mount_reference_at`] in this namespace.
    pub fn mount_reference_at(
        &self,
        abs: &str,
    ) -> Option<(u64, bool, TcbArc<super_active::SuperActive>)> {
        self.store().mount_reference_at(abs)
    }

    /// The attachment grafted at `dentry` in this namespace, if one was
    /// recorded at attach time — the walk's follow-down check (Linux
    /// `__lookup_mnt` / `follow_down`). Pointer identity on the
    /// mountpoint dentry; the topmost attachment wins when several mounts
    /// stack at one mountpoint. `None` when no mount in this namespace
    /// recorded `dentry` as its mountpoint — including mounts whose
    /// mountpoint did not resolve at attach time.
    pub fn mount_at_dentry(&self, dentry: &Dentry) -> Option<MountLink> {
        self.store().mount_link_at_dentry(dentry)
    }

    /// The attachment with mount id `id` in this namespace, if it is
    /// still mounted — the parent-chain walk's lookup (Linux
    /// `follow_up` / `mnt_parent`).
    pub fn mount_by_id(&self, id: u64) -> Option<MountLink> {
        self.store().mount_link_by_id(id)
    }

    /// Clone the filesystem object of the visible mount covering `abs`.
    ///
    /// Equal-length entries are mount stacks; the newest entry wins, matching
    /// `resolve_absolute`.
    pub fn fs_arc_at(&self, abs: &str) -> Option<TcbArc<dyn FsInstance>> {
        self.store()
            .lookup_covering_mount(abs)
            .map(|mount| mount.fs)
    }

    /// The `mnt_devname` of the visible mount covering `abs` — what a clone
    /// of it (`open_tree(OPEN_TREE_CLONE)`) carries.
    pub fn mount_devname_at(&self, abs: &str) -> Option<String> {
        self.store().mount_devname_at(abs)
    }

    /// Clone the visible file or directory rooted at `abs` as a detached tree.
    pub fn clone_tree_at(&self, abs: &str) -> Option<TcbArc<dyn FsInstance>> {
        let mount = self.store().lookup_covering_mount(abs)?;
        build_clone_fs(&mount.fs, mount.root, &abs[mount.rel_start..]).ok()
    }

    /// List the mount paths in this namespace.
    pub fn list(&self) -> Vec<String> {
        self.store().list()
    }

    /// List `(mount_path, fs_name)` for every mount. Used by
    /// `/proc/mounts` + `/proc/filesystems` so the synthetic FS can
    /// surface the per-mount FsInstance name without exposing the
    /// internal `Mount` shape.
    pub fn list_with_names(&self) -> Vec<(String, String)> {
        self.store().list_with_names()
    }

    /// The `MNT_*` flags of the mount covering `abs`, by the same rule
    /// resolution uses (`covering_mount`), or `None` when no mount covers
    /// it.
    pub fn flags_at(&self, abs: &str) -> Option<u64> {
        self.store().flags_at(abs)
    }

    /// The propagation peer-group id of the mount covering `abs` (`0` =
    /// private), or `None` when no mount covers it. Used by tests and by the
    /// mountinfo/statmount surfaces.
    pub fn group_id_at(&self, abs: &str) -> Option<u64> {
        self.store().group_id_at(abs)
    }

    /// `(path, group_id)` of the mount covering `abs` in this namespace, by the
    /// rule resolution uses (`covering_mount`).
    pub fn covering_mount_info(&self, abs: &str) -> Option<(String, u64)> {
        self.store().covering_mount_info(abs)
    }

    /// Immediate child mounts of directory `dir` in this namespace —
    /// see [`child_mount_entries`]. Directory listings merge these
    /// after the covering filesystem's own entries so mount points
    /// appear in `readdir` the way Linux's dentries show them.
    pub fn child_mounts(&self, dir: &str) -> Vec<(String, FileType)> {
        self.store().child_mounts(dir)
    }

    /// The stored `MNT_*` flags (no superblock contribution) of the topmost
    /// mount at exactly `path` — what a read-modify-write of the
    /// attachment's own flags must start from.
    pub fn mount_flags_exact(&self, path: &str) -> Option<u64> {
        self.store().mount_flags_exact(path)
    }

    /// [`VfsRegistry::change_flags_at`] in this namespace's table.
    pub fn change_flags_at(
        &self,
        path: &str,
        recursive: bool,
        change: &dyn Fn(u64) -> u64,
    ) -> Result<(), FsError> {
        self.store().change_flags_at(path, recursive, change)
    }

    /// Namespace-scoped `do_change_type` — see
    /// [`VfsRegistry::change_propagation_at`]. Operates on this namespace's own
    /// table (its private mounts), which is where a service that unshared
    /// CLONE_NEWNS issues `mount --make-shared`.
    pub fn change_propagation_at(&self, path: &str, prop: MntPropagation, recursive: bool) -> bool {
        self.store().change_propagation_at(path, prop, recursive)
    }

    /// Mount identity and hierarchy in attachment order.
    pub fn list_mountinfo(&self) -> Vec<MountInfoRow> {
        self.store().list_mountinfo()
    }

    /// [`VfsRegistry::list_mountinfo_from`] in this namespace's table.
    pub fn list_mountinfo_from(&self, root: &str) -> Vec<MountInfoRow> {
        self.store().list_mountinfo_from(root)
    }

    /// ID of the newest visible mount covering `abs`.
    pub fn mount_id_at(&self, abs: &str) -> Option<u64> {
        self.store()
            .lookup_covering_mount(abs)
            .map(|mount| mount.id)
    }

    /// Attach a filesystem to this private namespace. Unlike the boot-time
    /// registry, private namespaces permit stacking at the same path; the most
    /// recently attached mount is the visible one.
    pub fn mount_arc(
        &self,
        authority: &Cap<MountPoint, Grant>,
        path: &str,
        fs: TcbArc<dyn FsInstance>,
    ) -> Result<Cap<MountPoint, Write>, FsError> {
        self.mount_arc_with_flags(authority, path, fs, mnt_flags::RELATIME)
    }

    /// [`Self::mount_arc`] with the mount's `MNT_*` flags — see
    /// [`mnt_flags`].
    pub fn mount_arc_with_flags(
        &self,
        authority: &Cap<MountPoint, Grant>,
        path: &str,
        fs: TcbArc<dyn FsInstance>,
        flags: u64,
    ) -> Result<Cap<MountPoint, Write>, FsError> {
        self.mount_arc_with_source(authority, path, fs, flags, None)
    }

    /// [`Self::mount_arc_with_flags`] recording the source string the mount
    /// was made with (`mnt_devname`; see [`VfsRegistry::mount_arc_with_source`]).
    pub fn mount_arc_with_source(
        &self,
        authority: &Cap<MountPoint, Grant>,
        path: &str,
        fs: TcbArc<dyn FsInstance>,
        flags: u64,
        devname: Option<&str>,
    ) -> Result<Cap<MountPoint, Write>, FsError> {
        self.store()
            .attach_arc(authority, path, fs, flags, devname, Placement::Beneath)
    }

    /// [`VfsRegistry::mount_arc_on_top`] in this namespace's table.
    pub fn mount_arc_on_top(
        &self,
        authority: &Cap<MountPoint, Grant>,
        path: &str,
        fs: TcbArc<dyn FsInstance>,
        flags: u64,
        devname: Option<&str>,
    ) -> Result<Cap<MountPoint, Write>, FsError> {
        self.store()
            .mount_arc_on_top(authority, path, fs, flags, devname)
    }

    /// Bind an arbitrary directory into this private namespace.
    pub fn bind_mount(
        &self,
        authority: &Cap<MountPoint, Grant>,
        source: &str,
        target: &str,
    ) -> Result<Cap<MountPoint, Write>, FsError> {
        self.store()
            .attach_bind(authority, source, target, Placement::Beneath)
    }

    /// [`VfsRegistry::bind_mount_on_top`] in this namespace's table.
    pub fn bind_mount_on_top(
        &self,
        authority: &Cap<MountPoint, Grant>,
        source: &str,
        target: &str,
    ) -> Result<Cap<MountPoint, Write>, FsError> {
        self.store()
            .attach_bind(authority, source, target, Placement::OnTop)
    }

    /// Detach the topmost mount at `path` from this private namespace, and
    /// from every mount its parent propagates to.
    pub fn unmount(&self, path: &str) -> Result<(), FsError> {
        self.store().detach(path, false)
    }

    /// [`VfsRegistry::unmount_tree`] in this namespace's table.
    pub fn unmount_tree(&self, path: &str) -> Result<(), FsError> {
        self.store().unmount_tree(path)
    }

    /// [`VfsRegistry::propagated_unmounts`] in this namespace's table.
    pub fn propagated_unmounts(&self, path: &str) -> Vec<propagation::PropagatedMount> {
        self.store().propagated_unmounts(path)
    }

    /// [`VfsRegistry::clone_mount_tree`] in this namespace's table.
    pub fn clone_mount_tree(
        &self,
        path: &str,
        recursive: bool,
        purpose: propagation::CloneFor,
    ) -> Result<Vec<propagation::TreeMount>, FsError> {
        self.store().clone_mount_tree(path, recursive, purpose)
    }

    /// [`VfsRegistry::mount_tree_on_top`] in this namespace's table.
    pub fn mount_tree_on_top(
        &self,
        authority: &Cap<MountPoint, Grant>,
        path: &str,
        tree: Vec<propagation::TreeMount>,
    ) -> Result<Cap<MountPoint, Write>, FsError> {
        self.store().mount_tree_on_top(authority, path, tree)
    }

    /// [`VfsRegistry::share_group`] in this namespace's table.
    pub fn share_group(&self, from: &str, to: &str) -> Result<(), FsError> {
        self.store().share_group(from, to)
    }

    /// [`VfsRegistry::pivot_is_refused`] in this namespace's table.
    pub fn pivot_is_refused(&self, old_root: &str, new_root: &str, put_old: &str) -> bool {
        self.store().pivot_is_refused(old_root, new_root, put_old)
    }

    /// [`VfsRegistry::attach_old_root`] in this namespace's table.
    pub fn attach_old_root(
        &self,
        old_root: &str,
        new_root: &str,
        put_old: &str,
    ) -> Result<u64, FsError> {
        self.store().attach_old_root(old_root, new_root, put_old)
    }

    /// [`VfsRegistry::pivoted_location`] in this namespace's table.
    pub fn pivoted_location(&self, path: &str) -> Option<String> {
        self.store().pivoted_location(path)
    }

    /// Move the topmost mount at `source`, with the mounts below it, to
    /// `target` (see `move_mount_tree`).
    pub fn move_mount(&self, source: &str, target: &str) -> Result<(), FsError> {
        self.store().move_tree(source, target)
    }
}

/// Test support: mount `fs`, whose only reference this is, look `name` up in its
/// root, and unmount it: the cached name must not keep the filesystem.
#[doc(hidden)]
pub fn __test_unmount_lets_go(fs: TcbArc<dyn FsInstance>, name: &str) -> Result<(), &'static str> {
    const AT: &str = "/__narf_lets_go";
    let held = TcbArc::downgrade(&fs);
    let handle = registry()
        .mount_arc(&bootstrap_mount_authority(), AT, fs)
        .map_err(|_| "mount failed")?;
    let before = held.strong_count();
    let found = registry().resolve_absolute_with_root(AT, |_fs, root, _| {
        wait_sync(resolve_async_dentry(root, name)).is_ok()
    });
    let cached = held.strong_count() > before;
    registry()
        .unmount(&handle, AT)
        .map_err(|_| "unmount failed")?;
    if found != Some(true) {
        return Err("lookup failed");
    }
    if !cached {
        return Err("the name was not cached");
    }
    if held.strong_count() != 0 {
        return Err("a cached name kept a filesystem that is unmounted");
    }
    Ok(())
}

/// Bootstrap the mount-authority cap. TCB-only path — the kernel
/// calls this once at boot and hands the result to whatever subsystem
/// actually mounts the initial root.
/// Test support: ensure a root filesystem exists and `path` is a directory
/// inside it, so `mount(2)`'s target check has something to resolve.
///
/// `do_mount` calls `user_path_at` before `path_mount`, so a target that
/// does not resolve is -ENOENT and nothing else runs. On a real system the
/// mount point exists because the rootfs image shipped it; the kernel-test
/// image mounts no root at all, so the fixture has to provide one.
///
/// The root filesystem instance is held here and RE-MOUNTED if it goes
/// missing, rather than rebuilt. That distinction is the whole trick: the
/// mount smokes reset the registry between cases, so a root mounted once
/// vanishes and later targets cannot be created — but rebuilding it on each
/// reset yields a fresh, empty MemFs that has lost every directory made so
/// far. Re-mounting the SAME instance keeps the tree across resets.
///
/// The directory is made in the initial namespace's view of `path`. A
/// caller in a private mount namespace makes it in its own view instead,
/// with [`__test_ensure_writable_root`] and [`__test_make_dirs`].
#[doc(hidden)]
pub fn __test_ensure_mount_target(path: &str) {
    __test_ensure_writable_root();
    // Create the directory inside the mount that COVERS the path, not in the
    // root filesystem. A target under an existing mount (mounting at
    // "/cjail/x" when a tmpfs is mounted at "/cjail") would otherwise be
    // created in the root and immediately shadowed, so the handler's own
    // lookup would still not find it.
    registry().resolve_absolute(path, __test_make_dirs);
}

/// Test support: the writable root [`__test_ensure_mount_target`] mounts at
/// "/" in the initial namespace, if it is not mounted there already.
#[doc(hidden)]
pub fn __test_ensure_writable_root() {
    static ROOT_FS: IrqSafeSpinLock<Option<TcbArc<dyn FsInstance>>> = IrqSafeSpinLock::new(None);

    // The kernel-test image DOES have a root: `boot-initramfs`, and it is
    // read-only — `mkdir` on it returns `Unsupported`, exactly as on a real
    // read-only initramfs. So the fixture supplies the writable root a real
    // system would have pivoted to.
    //
    // As an OVERLAY, not a plain MemFs over "/". Shadowing the initramfs
    // hides its contents: a bare MemFs root made
    // `smoke_module_load_real_ko_round_trip` and
    // `..._staged_ko_is_relocatable_for_this_arch` start skipping, because
    // `/lib/modules/narf_test_module.ko` stopped resolving. Writes land in
    // the upper MemFs, reads fall through to the initramfs below, so created
    // mount points and shipped image content both exist.
    //
    // Built once and RE-MOUNTED if it goes missing, rather than rebuilt: the
    // mount smokes reset the registry between cases, and a rebuilt overlay
    // would come back with an empty upper, losing every directory made so
    // far.
    let fs = {
        let mut slot = ROOT_FS.lock();
        if slot.is_none() {
            let lower = registry().fs_arc_at("/").map(|f| f.root());
            let upper = Arc::new(MemFs::new("test-root-upper"));
            let lowers = lower.into_iter().collect::<alloc::vec::Vec<_>>();
            let overlay =
                crate::overlayfs::OverlayFs::new("test-rootfs", FsInstance::root(&*upper), lowers);
            *slot = Some(TcbArc::new(overlay) as TcbArc<dyn FsInstance>);
        }
        slot.as_ref().cloned()
    };
    let Some(fs) = fs else { return };
    let writable_root = registry()
        .fs_arc_at("/")
        .map(|f| f.name() == "test-rootfs")
        .unwrap_or(false);
    if !writable_root {
        let auth = bootstrap_mount_authority();
        let _ = registry().mount_arc(&auth, "/", fs);
    }
}

/// Test support: drive `fut` to completion from the kernel-test runner,
/// running an executor round on this CPU between polls.
///
/// The runner owns its CPU's executor and calls tests with no task
/// current, so [`fs_registry::mount_wait`] takes the halting `block_on`,
/// which never runs the executor. A future that waits on a task queued
/// on this CPU (a deferred superblock shutdown, a writeback worker) then
/// never completes, and the run idles until the harness kills it; whether
/// one was queued here depended on what earlier tests left. Gives up after
/// 30 s with a console note and returns `None`, so the caller fails
/// instead of hanging the run.
#[doc(hidden)]
pub fn __test_drive<F: core::future::Future>(fut: F, what: &str) -> Option<F::Output> {
    use core::fmt::Write as _;
    let mut fut = core::pin::pin!(fut);
    let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
    let end = narf_time::monotonic_ns() + 30_000_000_000;
    loop {
        if let core::task::Poll::Ready(out) = fut.as_mut().poll(&mut cx) {
            return Some(out);
        }
        if narf_time::monotonic_ns() >= end {
            let _ = writeln!(
                narf_console::Writer,
                "__test_drive: {what} did not finish in 30 s"
            );
            return None;
        }
        let _ = narf_scheduler::poll_one_round();
        core::hint::spin_loop();
    }
}

/// Test support: wait out the deferred superblock shutdowns
/// ([`flush_deactivations`]) from the kernel-test runner (see
/// [`__test_drive`]). `false` when they did not settle in 30 s.
#[doc(hidden)]
pub fn __test_flush_deactivations() -> bool {
    __test_drive(flush_deactivations(), "deferred shutdowns").is_some()
}

/// Test support: [`__test_ensure_mount_target`], returning the
/// directories it had to make, outermost first, for
/// [`__test_remove_mount_target`].
///
/// A fixture that mounts somewhere removes the mountpoint it made once it
/// has unmounted, as a test's own `mkdir` / `rmdir` pair would. The test
/// root keeps its tree across registry resets, so a mountpoint left behind
/// turned a later test's missing directory into an existing one (`/q`,
/// made by the tmpfs quota tests, made `link` into `/q/new` stop being
/// -ENOENT).
#[doc(hidden)]
pub fn __test_ensure_mount_target_tracked(path: &str) -> Vec<String> {
    __test_ensure_writable_root();
    let mut missing = Vec::new();
    let mut prefix = String::new();
    for comp in path.split('/').filter(|c| !c.is_empty()) {
        prefix.push('/');
        prefix.push_str(comp);
        if !missing.is_empty()
            || !registry()
                .resolve_absolute(&prefix, __test_dir_exists)
                .unwrap_or(false)
        {
            missing.push(prefix.clone());
        }
    }
    __test_ensure_mount_target(path);
    missing
}

/// Test support: remove the directories [`__test_ensure_mount_target_tracked`]
/// made, innermost first, through the filesystem's `rmdir` as the syscall
/// does. One that is no longer empty or already gone is left alone, and so
/// is one something is still mounted on (`vfs_rmdir`'s -EBUSY): removing
/// it would leave that mount without a mountpoint.
#[doc(hidden)]
pub fn __test_remove_mount_target(made: &[String]) {
    for abs in made.iter().rev() {
        let mounted_on = registry()
            .resolve_absolute(abs, |_, rel| rel.trim_matches('/').is_empty())
            .unwrap_or(false);
        if mounted_on {
            continue;
        }
        let Some((parent, name)) = abs.rsplit_once('/') else {
            continue;
        };
        let parent = if parent.is_empty() { "/" } else { parent };
        registry().resolve_absolute(parent, |fs, rel| {
            let mut dir = fs.root();
            for comp in rel.split('/').filter(|c| !c.is_empty()) {
                match dir.lookup_dir(comp) {
                    Some(d) => dir = d,
                    None => return,
                }
            }
            let _ = crate::procfs::poll_once(dir.rmdir(name));
        });
    }
}

/// Whether `rel` names a directory below the root of `fs`.
fn __test_dir_exists(fs: &dyn FsInstance, rel: &str) -> bool {
    let mut dir = fs.root();
    for comp in rel.split('/').filter(|c| !c.is_empty()) {
        match dir.lookup_dir(comp) {
            Some(d) => dir = d,
            None => return false,
        }
    }
    true
}

/// Test support: make each missing directory of `rel` below the root of
/// `fs`, the mount a walk of the target reaches. An existing directory is
/// left as it is.
#[doc(hidden)]
pub fn __test_make_dirs(fs: &dyn FsInstance, rel: &str) {
    let mut dir = fs.root();
    for comp in rel.split('/').filter(|c| !c.is_empty()) {
        if let Some(d) = dir.lookup_dir(comp) {
            dir = d;
            continue;
        }
        match crate::procfs::poll_once(dir.mkdir(comp)) {
            Some(Ok(d)) => dir = d,
            _ => return,
        }
    }
}

pub fn bootstrap_mount_authority() -> Cap<MountPoint, Grant> {
    Cap::<MountPoint, Grant>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)")
}

/// FsInstance adapter that exposes a directory from another filesystem as a
/// mount root. Used to implement `bind_mount` without copying the subtree.
struct BindMount {
    root: TcbArc<dyn DirOps>,
    fs_name: String,
    backing_identity: usize,
    /// The filesystem this view is of. A bind mount shares the source's
    /// superblock on Linux, so a remount through it reconfigures the source
    /// (`systemd-remount-fs` remounts the installed root through the
    /// `/mnt` bind PID 1 is rooted at).
    source: TcbArc<dyn FsInstance>,
    /// The bound directory's path inside the filesystem — mountinfo's root.
    root_path: String,
}

impl fmt::Debug for BindMount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BindMount")
            .field("fs_name", &self.fs_name)
            .finish_non_exhaustive()
    }
}

impl FsInstance for BindMount {
    fn root(&self) -> TcbArc<dyn DirOps> {
        self.root.clone()
    }
    fn kill_sb(&self) {
        self.source.kill_sb();
    }
    fn put_super(&self) -> Vec<TcbArc<SuperActive>> {
        self.source.put_super()
    }
    fn bdi(&self) -> Option<TcbArc<writeback::BackingDevInfo>> {
        self.source.bdi()
    }
    fn name(&self) -> &str {
        // POSIX `mount(2)` / `proc(5)` both report bind mounts with
        // their source FS name; matches Linux's /proc/mounts shape
        // where a bind mount lists the source FS type, not "bind".
        &self.fs_name
    }
    fn backing_identity(&self) -> usize {
        self.backing_identity
    }
    fn inode_identity(&self) -> usize {
        self.source.inode_identity()
    }
    fn superblock_identity(&self) -> (usize, u64) {
        self.source.superblock_identity()
    }
    fn fs_type(&self) -> &str {
        self.source.fs_type()
    }
    fn finds_by_handle(&self) -> bool {
        self.source.finds_by_handle()
    }
    fn looks_up_handles(&self) -> bool {
        self.source.looks_up_handles()
    }
    fn statfs_fsid(&self) -> Option<u64> {
        self.source.statfs_fsid()
    }
    fn root_parent_ino<'a>(&'a self) -> FsFuture<'a, u64> {
        Box::pin(async move {
            match self.root_parent().await?.ino() {
                0 => Err(FsError::NotFound),
                ino => Ok(ino),
            }
        })
    }
    fn root_parent<'a>(&'a self) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        bound_node_parent(&self.source, &self.root_path)
    }
    /// A bind is the source's superblock: `statfs_by_dentry` reaches the
    /// same `->statfs` through either path.
    fn magic(&self) -> u64 {
        self.source.magic()
    }
    fn statfs<'a>(&'a self) -> FsFuture<'a, FsStat> {
        self.source.statfs()
    }
    fn reconfigure(&self, options: &str) -> Result<(), FsError> {
        self.source.reconfigure(options)
    }
    fn reconfigure_sb(&self, sb_flags: u64, sb_mask: u64, options: &str) -> Result<(), FsError> {
        self.source.reconfigure_sb(sb_flags, sb_mask, options)
    }
    fn reconfigure_sb_async<'a>(
        &'a self,
        sb_flags: u64,
        sb_mask: u64,
        options: &'a str,
    ) -> FsFuture<'a, ()> {
        self.source.reconfigure_sb_async(sb_flags, sb_mask, options)
    }
    fn show_options(&self) -> String {
        self.source.show_options()
    }
    /// One superblock: a bind reports the source filesystem's device.
    fn show_devname(&self) -> Option<String> {
        self.source.show_devname()
    }
    fn show_root(&self) -> String {
        self.root_path.clone()
    }
}

/// The parent, in the filesystem that `source` is a mount of, of the node at
/// `root_path` that was bound from it: walk there from the source's root, or ask
/// the source when this binds its root.
fn bound_node_parent<'a>(
    source: &'a TcbArc<dyn FsInstance>,
    root_path: &'a str,
) -> FsFuture<'a, TcbArc<dyn DirOps>> {
    Box::pin(async move {
        let base = source.show_root();
        let rel = root_path
            .strip_prefix(base.trim_end_matches('/'))
            .unwrap_or("");
        let mut components: Vec<&str> = rel.split('/').filter(|c| !c.is_empty()).collect();
        if components.pop().is_none() {
            return source.root_parent().await;
        }
        let mut dir = source.root();
        for component in components {
            dir = dir.lookup_dir_async(component).await?;
        }
        Ok(dir)
    })
}

/// A directory with no entries — the `root()` of a [`FileMount`], whose real
/// content is a single file reached via [`FsInstance::root_file`], not children.
#[derive(Debug)]
struct EmptyDir;

impl DirOps for EmptyDir {
    fn rcu_walkable(&self) -> bool {
        true
    }

    fn lookup(&self, _name: &str) -> Option<TcbArc<dyn FileOps>> {
        None
    }
    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        Box::new(core::iter::empty())
    }
}

/// FsInstance adapter that exposes a single FILE (from another filesystem) as a
/// mount root — Linux `mount --bind <file> <target-file>`. Resolution that
/// lands on this mount's root returns the file via [`FsInstance::root_file`];
/// the directory `root()` is empty because a file mount has no children.
struct FileMount {
    file: TcbArc<dyn FileOps>,
    fs_name: String,
    /// The filesystem the bound file lives on, whose superblock `statfs`
    /// through this mount reports.
    source: TcbArc<dyn FsInstance>,
    // A file bind is another mount attachment to the *source* inode, not a
    // new filesystem.  Preserve that identity for inode-aware VFS users such
    // as pathname AF_UNIX, which must recognise the source and target as the
    // same socket node.
    backing_identity: usize,
    /// The source filesystem's `show_devname`, captured at bind time.
    devname: Option<String>,
    /// The bound file's path inside its filesystem — mountinfo's root.
    root_path: String,
}

impl fmt::Debug for FileMount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileMount")
            .field("fs_name", &self.fs_name)
            .finish_non_exhaustive()
    }
}

impl FsInstance for FileMount {
    fn root(&self) -> TcbArc<dyn DirOps> {
        TcbArc::new(EmptyDir)
    }
    fn kill_sb(&self) {
        self.source.kill_sb();
    }
    fn put_super(&self) -> Vec<TcbArc<SuperActive>> {
        self.source.put_super()
    }
    fn bdi(&self) -> Option<TcbArc<writeback::BackingDevInfo>> {
        self.source.bdi()
    }
    fn name(&self) -> &str {
        &self.fs_name
    }
    fn backing_identity(&self) -> usize {
        self.backing_identity
    }
    fn inode_identity(&self) -> usize {
        self.source.inode_identity()
    }
    fn superblock_identity(&self) -> (usize, u64) {
        self.source.superblock_identity()
    }
    fn root_file(&self) -> Option<TcbArc<dyn FileOps>> {
        Some(self.file.clone())
    }
    fn fs_type(&self) -> &str {
        self.source.fs_type()
    }
    fn finds_by_handle(&self) -> bool {
        self.source.finds_by_handle()
    }
    fn looks_up_handles(&self) -> bool {
        self.source.looks_up_handles()
    }
    fn statfs_fsid(&self) -> Option<u64> {
        self.source.statfs_fsid()
    }
    fn magic(&self) -> u64 {
        self.source.magic()
    }
    fn statfs<'a>(&'a self) -> FsFuture<'a, FsStat> {
        self.source.statfs()
    }
    fn reconfigure(&self, options: &str) -> Result<(), FsError> {
        self.source.reconfigure(options)
    }
    fn reconfigure_sb(&self, sb_flags: u64, sb_mask: u64, options: &str) -> Result<(), FsError> {
        self.source.reconfigure_sb(sb_flags, sb_mask, options)
    }
    fn reconfigure_sb_async<'a>(
        &'a self,
        sb_flags: u64,
        sb_mask: u64,
        options: &'a str,
    ) -> FsFuture<'a, ()> {
        self.source.reconfigure_sb_async(sb_flags, sb_mask, options)
    }
    fn show_devname(&self) -> Option<String> {
        self.devname.clone()
    }
    fn root_parent<'a>(&'a self) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        bound_node_parent(&self.source, &self.root_path)
    }
    fn show_root(&self) -> String {
        self.root_path.clone()
    }
}

/// `root` (an absolute path inside a filesystem) joined with the relative
/// path `rel` below it.
fn join_root_path(root: &str, rel: &str) -> String {
    let rel = rel.trim_matches('/');
    if rel.is_empty() {
        return String::from(root);
    }
    let mut out = String::from(root.trim_end_matches('/'));
    out.push('/');
    out.push_str(rel);
    out
}

/// What `build` makes of `source_fs`, with its ID mapping. `clone_mnt` copies
/// the mapping: it stays outermost, for the clone to be recognised as mapped.
fn build_below_idmap(
    source_fs: &TcbArc<dyn FsInstance>,
    source_root: TcbArc<Dentry>,
    build: impl Fn(&TcbArc<dyn FsInstance>, TcbArc<Dentry>) -> Result<TcbArc<dyn FsInstance>, FsError>,
) -> Result<TcbArc<dyn FsInstance>, FsError> {
    let Some((fs, map)) = source_fs.idmapped() else {
        return build(source_fs, source_root);
    };
    let root = pathwalk::Dentry::detached_root(fs.root());
    Ok(idmap::IdmappedFs::mapped(&build(&fs, root)?, map))
}

/// Preserve the directory resolver's cached identity and dot-component
/// semantics, then allow an ordinary file leaf or an existing file mount.
fn build_clone_fs(
    source_fs: &TcbArc<dyn FsInstance>,
    source_root: TcbArc<Dentry>,
    rel: &str,
) -> Result<TcbArc<dyn FsInstance>, FsError> {
    build_below_idmap(source_fs, source_root, |fs, root| {
        build_unmapped_clone_fs(fs, root, rel)
    })
}

fn build_unmapped_clone_fs(
    source_fs: &TcbArc<dyn FsInstance>,
    source_root: TcbArc<Dentry>,
    rel: &str,
) -> Result<TcbArc<dyn FsInstance>, FsError> {
    if source_fs.root_file().is_none() {
        if let Some(root) = resolve_directory_cached(source_root.clone(), rel) {
            return Ok(TcbArc::new(BindMount {
                root,
                fs_name: String::from(source_fs.name()),
                backing_identity: source_fs.backing_identity(),
                source: source_fs.clone(),
                root_path: join_root_path(&source_fs.show_root(), rel),
            }));
        }
    }
    build_unmapped_bind_fs(source_fs, source_root, rel)
}

/// Clone a selected node within an already-owned filesystem reference.
/// Detached mount fds have no pathname in a namespace registry. Retain their
/// selected inode with the same directory/file adapters used by ordinary bind
/// cloning, without publishing a mount or minting mount authority.
///
/// Linux semantic reference: b90c984d615e8ce2af96f5b1411a962d83fed2ad,
/// fs/namespace.c::vfs_open_tree/copy_tree/clone_mnt. NARF implementation reuses
/// its own build_clone_fs adapters; no Linux C is copied. The caller resolves
/// mount crossings and symlinks; `rel` is inside this filesystem attachment.
pub fn clone_filesystem_subtree(
    source: &TcbArc<dyn FsInstance>,
    rel: &str,
) -> Result<TcbArc<dyn FsInstance>, FsError> {
    build_clone_fs(source, pathwalk::Dentry::detached_root(source.root()), rel)
}

/// Build the `FsInstance` for binding the node at relative path `rel` within
/// `source_fs`: a directory leaf becomes a [`BindMount`], a FILE leaf a
/// [`FileMount`] (so `mount --bind <file> <target>` works, which systemd relies
/// on for read-only procfs-control-file protection). Every component but the
/// last must be a directory. Uses the sync `lookup`/`lookup_dir`; block-backed
/// filesystems drive their real I/O from those synchronously (see the ext2
/// driver's `lookup`/`lookup_dir`), so a DEEP bind source — systemd's
/// StateDirectory=, e.g. binding /var/lib/systemd/linger for logind — resolves.
fn build_bind_fs(
    source_fs: &TcbArc<dyn FsInstance>,
    source_root: TcbArc<Dentry>,
    rel: &str,
) -> Result<TcbArc<dyn FsInstance>, FsError> {
    build_below_idmap(source_fs, source_root, |fs, root| {
        build_unmapped_bind_fs(fs, root, rel)
    })
}

fn build_unmapped_bind_fs(
    source_fs: &TcbArc<dyn FsInstance>,
    source_root: TcbArc<Dentry>,
    rel: &str,
) -> Result<TcbArc<dyn FsInstance>, FsError> {
    let fs_name = String::from(source_fs.name());
    let root_path = join_root_path(&source_fs.show_root(), rel);
    let comps: alloc::vec::Vec<&str> = rel.split('/').filter(|p| !p.is_empty()).collect();
    // Linux `clone_mnt(old, old_path.dentry, ...)` retains the selected
    // inode, including a file at an existing mount root. FileMount::root()
    // is only an empty compatibility directory, never that inode.
    if comps.is_empty() && source_fs.root_file().is_some() {
        return Ok(source_fs.clone());
    }
    let source_root_dir = source_root.directory().ok_or(FsError::NotFound)?;
    if comps.is_empty() {
        // Binding the source mount's root directory itself.
        return Ok(TcbArc::new(BindMount {
            root: source_root_dir,
            fs_name,
            backing_identity: source_fs.backing_identity(),
            source: source_fs.clone(),
            root_path,
        }));
    }
    let mut dir = source_root_dir;
    for c in &comps[..comps.len() - 1] {
        dir = dir.try_lookup_dir(c)?;
    }
    let last = comps[comps.len() - 1];
    // Dispatch on the leaf's actual type, not on which lookup succeeds: some
    // filesystems expose a directory as a Dir-typed FileOps via `lookup` too.
    // A directory leaf binds as a subtree (BindMount); anything else binds as a
    // single file (FileMount). A lookup failure other than a miss is the
    // bind's error (`kern_path` returning the filesystem's error).
    match dir.try_lookup(last) {
        Ok(node) => {
            if node.stat().mode.file_type == FileType::Dir {
                match dir.try_lookup_dir(last) {
                    Ok(d) => {
                        return Ok(TcbArc::new(BindMount {
                            root: d,
                            fs_name,
                            backing_identity: source_fs.backing_identity(),
                            source: source_fs.clone(),
                            root_path,
                        }));
                    }
                    Err(FsError::NotFound) => {}
                    Err(error) => return Err(error),
                }
            }
            return Ok(TcbArc::new(FileMount {
                file: node,
                fs_name,
                source: source_fs.clone(),
                backing_identity: source_fs.backing_identity(),
                devname: source_fs.show_devname(),
                root_path,
            }));
        }
        Err(FsError::NotFound) => {}
        Err(error) => return Err(error),
    }
    // Some filesystems only expose child directories via `lookup_dir`.
    let d = dir.try_lookup_dir(last)?;
    Ok(TcbArc::new(BindMount {
        root: d,
        fs_name,
        backing_identity: source_fs.backing_identity(),
        source: source_fs.clone(),
        root_path,
    }))
}

/// The dentry for child `name` of `parent` at mount attach time: the
/// existing entry when the covering filesystem has one, else a
/// synthesised mountpoint placeholder. `leaf_fs` is the filesystem
/// being grafted when `name` is the mountpoint itself (a file-rooted
/// mount gets a file placeholder, recorded but never published), and
/// `None` for an absent ancestor of a deep mountpoint, which gets a
/// directory placeholder the walk descends towards the mount.
///
/// Synthesis invalidates the parent's negative entry for the name
/// under the attach guard, so a lookup that observed absence before
/// the attach cannot publish a negative over the mountpoint after it.
/// The placeholder is marked: walkers without a mount table treat it
/// as absent, and only the owning namespace's table crosses it.
fn attach_child_dentry(
    parent: &TcbArc<Dentry>,
    name: &str,
    leaf_fs: Option<&dyn FsInstance>,
) -> Option<TcbArc<Dentry>> {
    if let Some(cached) = pathwalk::cached_child(parent, name) {
        if !cached.is_negative() {
            return Some(cached);
        }
    }
    let parent_dir = parent.directory()?;
    if !parent.is_mountpoint_placeholder() {
        let token = pathwalk::lookup_token(parent, name);
        match parent_dir.try_lookup_dir(name) {
            Ok(directory) => {
                return Some(
                    token
                        .and_then(|token| {
                            pathwalk::cache_directory(parent, name, token, directory.clone())
                        })
                        .unwrap_or_else(|| pathwalk::reference_directory(parent, name, directory)),
                );
            }
            Err(FsError::NotFound) => {}
            Err(_) => return None,
        }
        match parent_dir.try_lookup(name) {
            Ok(file) => {
                let file_type = file.stat().mode.file_type;
                return Some(
                    token
                        .and_then(|token| {
                            pathwalk::cache_file(parent, name, token, file.clone(), file_type)
                        })
                        .unwrap_or_else(|| pathwalk::reference_file(parent, name, file, file_type)),
                );
            }
            Err(FsError::NotFound) => {}
            Err(_) => return None,
        }
    }
    attach_placeholder(parent, name, leaf_fs)
}

/// [`attach_child_dentry`] once the covering filesystem is known not to have
/// the name.
fn attach_placeholder(
    parent: &TcbArc<Dentry>,
    name: &str,
    leaf_fs: Option<&dyn FsInstance>,
) -> Option<TcbArc<Dentry>> {
    let parent_dir = parent.directory()?;
    // Absent in the covering filesystem: synthesise the placeholder,
    // invalidating any negative entry for the name first.
    let guard = pathwalk::begin_mountpoint_attach(parent_dir.as_ref(), name);
    if let Some(cached) = pathwalk::cached_child(parent, name) {
        if !cached.is_negative() {
            return Some(cached);
        }
    }
    if !parent.is_mountpoint_placeholder() {
        // Re-check under the guard: an entry created since the first
        // lookup is the real mountpoint, not a placeholder.
        let directory = parent_dir.try_lookup_dir(name);
        if let Ok(directory) = directory {
            return Some(pathwalk::reference_directory(parent, name, directory));
        }
        let file = parent_dir.try_lookup(name);
        if let Ok(file) = file {
            let file_type = file.stat().mode.file_type;
            return Some(pathwalk::reference_file(parent, name, file, file_type));
        }
        if matches!(directory, Err(FsError::Unsupported))
            || matches!(file, Err(FsError::Unsupported))
        {
            // Nothing says that the name is still absent, so the placeholder
            // stays out of the cache.
            return Some(pathwalk::reference_mountpoint_placeholder(
                parent,
                name,
                mountpoint_placeholder_dir(),
            ));
        }
    }
    if let Some(file) = leaf_fs.and_then(|fs| fs.root_file()) {
        let file_type = file.stat().mode.file_type;
        if file_type != FileType::Dir {
            return Some(pathwalk::reference_mountpoint_file(
                parent, name, file, file_type,
            ));
        }
    }
    Some(
        pathwalk::publish_mountpoint_placeholder(
            parent,
            name,
            mountpoint_placeholder_dir(),
            &guard,
        )
        .unwrap_or_else(|| {
            pathwalk::reference_mountpoint_placeholder(parent, name, mountpoint_placeholder_dir())
        }),
    )
}

/// The path that [`VfsRegistry::root`] stands for.
fn namespace_root_path(root: &Option<Arc<str>>) -> &str {
    root.as_deref().unwrap_or("/")
}

impl VfsRegistry {
    /// The mounts of the table, in attachment order, for whoever changes them or
    /// lists what the routing snapshot has not. It sleeps while another does.
    #[track_caller]
    fn table(&self) -> SharedMutexGuard<'_, TcbVec<Mount>> {
        sync_wait::lock_sleeping(&self.inner)
    }

    /// [`Self::attach_old_root`]'s record, with [`Self::table`] taken before it
    /// where both are.
    #[track_caller]
    fn pivots(&self) -> SharedMutexGuard<'_, TcbVec<PivotedRoot>> {
        sync_wait::lock_sleeping(&self.pivots)
    }

    /// What `read` makes of the current routing snapshot, in a read section:
    /// it does not wait, and lets go of nothing but memory.
    fn with_lookup<R>(&self, read: impl FnOnce(&[MountLookup]) -> R) -> R {
        let guard = narf_rcu::pin();
        let table = self.lookup.load(&guard);
        let mounts = table
            .as_ref()
            .map_or(&[][..], |table| table.mounts.as_slice());
        read(mounts)
    }

    /// The list that `fill` makes of the routing snapshot, of one item for each
    /// mount and one more at the most. The room for them is allocated outside of
    /// the read section, which keeps the task on its CPU.
    fn collect_mounts<T>(
        &self,
        fill: impl Fn(&[MountLookup], &mut alloc::vec::Vec<T>),
    ) -> alloc::vec::Vec<T> {
        let mut items = alloc::vec::Vec::new();
        loop {
            let short = self.with_lookup(|mounts| {
                let most = mounts.len() + 1;
                if most > items.capacity() {
                    return Some(most);
                }
                fill(mounts, &mut items);
                None
            });
            match short {
                Some(most) => items.reserve(most),
                None => return items,
            }
        }
    }

    /// Publish a pathname-routing snapshot while the authoritative table is
    /// locked. This is the role of Linux's namespace writer lock plus
    /// `mount_lock` sequence publication: readers see one topology generation.
    /// Publication itself is a pointer swap; the displaced table is reclaimed
    /// after a QSBR grace period, so no destructor runs under `inner`.
    fn publish_lookup_locked(&self, mounts: &[Mount]) {
        let next = RcuOwned::new(MountLookupTable::from_mounts(mounts));
        let guard = narf_rcu::pin();
        let old = self.lookup.load(&guard);
        let old = old
            .as_ref()
            .map_or(&[][..], |table| table.mounts.as_slice());
        watch::note_mounts(self.ns, old, mounts);
        self.lookup.store(next, &guard);
    }

    /// The mountpoint dentry and covering-mount id a new attachment of
    /// `fs` at `path` grafts onto, resolved against the CURRENT
    /// (pre-attach) table — Linux's `graft_tree` parent (`mnt_parent`)
    /// and mountpoint (`mnt_mountpoint`), which `do_add_mount` takes
    /// from the path lookup before grafting.
    ///
    /// The covering mount is the one `lookup_covering_mount` finds for
    /// `path` itself: for a mount stacked over an existing mountpoint
    /// the relative part is empty and the mountpoint IS the covering
    /// mount's root dentry, with the covering mount as parent — the
    /// same answer Linux's `follow_down` gives the lookup.
    ///
    /// Each component below the covering root is resolved against the
    /// covering filesystem ([`attach_child_dentry`]): an existing
    /// directory or file is the mountpoint, and a name that does not
    /// exist — a fresh mountpoint, the shape the mount table creates
    /// whenever a mount is made at a path the covering filesystem
    /// never had — gets a synthesised placeholder dentry, with any
    /// negative entry for the name invalidated. Absent ancestors of a
    /// deep mountpoint get placeholders of their own, so the walk can
    /// descend to the mount. The parent is the covering mount
    /// whenever one exists, even when a component could not be
    /// resolved (a file where an ancestor directory was needed, a
    /// lookup error): the mount-table consult in the pinned walk
    /// crosses by path from that parentage. `(None, None)` only when
    /// there is no covering mount yet (the initial/root mount, or
    /// boot assembly mounting /dev before /).
    ///
    /// Call before taking the writer lock: a filesystem lookup can wait.
    fn mountpoint_for_attach(
        &self,
        path: &str,
        fs: &dyn FsInstance,
    ) -> (Option<TcbArc<Dentry>>, Option<u64>) {
        let Some(covering) = self.lookup_covering_mount(path) else {
            return (None, None);
        };
        let rel = &path[covering.rel_start..];
        let mountpoint = propagation::graft_dentry(covering.root, rel, fs);
        (mountpoint, Some(covering.id))
    }

    /// Pin the covering mount from one immutable table version. The returned
    /// `Arc` legitimizes the result before the RCU read section ends, exactly
    /// as Linux converts an RCU-walk mount into a referenced path before a
    /// filesystem callback may block.
    fn lookup_covering_mount(&self, abs: &str) -> Option<MountResolution> {
        if abs.is_empty() || abs.as_bytes()[0] != b'/' {
            return None;
        }
        for _ in 0..LOOKUP_TRIES {
            let guard = narf_rcu::pin();
            let table = self.lookup.load(&guard);
            let table = table.as_ref()?;
            let mount = covering_mount_lookup(&table.mounts, abs)?;
            let suffix = &abs[mount.path.len()..];
            let rel_start = abs.len() - suffix.strip_prefix('/').unwrap_or(suffix).len();
            if let (Some(fs), Some(root)) = (mount.fs.upgrade(), mount.root.upgrade()) {
                return Some(MountResolution {
                    fs,
                    root,
                    rel_start,
                    id: mount.id,
                    devname: mount.devname.clone(),
                });
            }
        }
        // The static global registry starts with a const null RCU cell. Before
        // its first mutation there is no table to publish and it is empty, so
        // there cannot be a covering mount.
        None
    }

    fn lookup_single_mount(&self, abs: &str) -> Option<MountResolution> {
        for _ in 0..LOOKUP_TRIES {
            let guard = narf_rcu::pin();
            let table = self.lookup.load(&guard);
            if let Some(resolution) = single_mount_lookup_resolution(&table.as_ref()?.mounts, abs) {
                return Some(resolution);
            }
        }
        None
    }

    fn lookup_exact_mount(&self, path: &str) -> Option<(TcbArc<dyn FsInstance>, TcbArc<Dentry>)> {
        for _ in 0..LOOKUP_TRIES {
            let guard = narf_rcu::pin();
            let lookup = self.lookup.load(&guard);
            let mount = lookup
                .as_ref()?
                .mounts
                .iter()
                .rev()
                .find(|mount| mount.path == path)?;
            if let (Some(fs), Some(root)) = (mount.fs.upgrade(), mount.root.upgrade()) {
                return Some((fs, root));
            }
        }
        None
    }

    /// Monotonic change counter for global `/proc/<pid>/mountinfo` poll
    /// waiters. The userspace proc hook selects this only for tasks that have
    /// not unshared a private mount namespace.
    pub fn mountinfo_generation(&self) -> u64 {
        self.mountinfo_generation
            .load(core::sync::atomic::Ordering::Acquire)
            .wrapping_add(sb_flags::generation())
    }

    /// Mount `fs` at `path`. The `authority` cap is checked live;
    /// a revoked authority returns `FsError::PermissionDenied`
    /// (via the `From<CapError>` impl) before any side effect.
    /// Mounting onto an already-occupied path stacks (Linux overmount
    /// semantics): the new mount shadows the ones below it, `resolve_absolute`
    /// selects the most-recently pushed mount at a path, and `unmount` pops the
    /// topmost — matching `MountNamespace`. systemd relies on this to bind a
    /// read-only copy of a procfs control file (e.g. /proc/sys/kernel/domainname
    /// under ProtectHostname=) over the existing one; rejecting the overmount
    /// with EBUSY failed service namespace setup with 226/EXIT_NAMESPACE.
    pub fn mount<F: FsInstance>(
        &self,
        authority: &Cap<MountPoint, Grant>,
        path: &str,
        fs: F,
    ) -> Result<Cap<MountPoint, Write>, FsError> {
        self.mount_with_flags(authority, path, fs, mnt_flags::RELATIME)
    }

    /// [`Self::mount`] with the mount's `MNT_*` flags — see [`mnt_flags`].
    pub fn mount_with_flags<F: FsInstance>(
        &self,
        authority: &Cap<MountPoint, Grant>,
        path: &str,
        fs: F,
        flags: u64,
    ) -> Result<Cap<MountPoint, Write>, FsError> {
        self.attach_arc(
            authority,
            path,
            TcbArc::new(fs),
            flags,
            None,
            Placement::Beneath,
        )
    }

    /// Mount with a pre-built `TcbArc<dyn FsInstance>`. Used by the
    /// sys_mount path where the FS is constructed by a driver-side
    /// helper that already returns an Arc.
    pub fn mount_arc(
        &self,
        authority: &Cap<MountPoint, Grant>,
        path: &str,
        fs: TcbArc<dyn FsInstance>,
    ) -> Result<Cap<MountPoint, Write>, FsError> {
        self.mount_arc_with_flags(authority, path, fs, mnt_flags::RELATIME)
    }

    /// [`Self::mount_arc`] with the mount's `MNT_*` flags — see
    /// [`mnt_flags`].
    pub fn mount_arc_with_flags(
        &self,
        authority: &Cap<MountPoint, Grant>,
        path: &str,
        fs: TcbArc<dyn FsInstance>,
        flags: u64,
    ) -> Result<Cap<MountPoint, Write>, FsError> {
        self.mount_arc_with_source(authority, path, fs, flags, None)
    }

    /// [`Self::mount_arc_with_flags`] recording the source string the mount
    /// was made with: Linux's `mnt_devname` (`vfs_create_mount`:
    /// `mnt->mnt_devname = fc->source ?: "none"`), which `/proc/mounts` and
    /// `/proc/<pid>/mountinfo` print for a filesystem without
    /// `show_devname`. `None` is a mount the kernel made with no source
    /// string, which reports the filesystem's name.
    ///
    /// This is the kernel's own attach, used while it assembles the initial
    /// tree: it goes beneath the mounts already made below `path`
    /// (`Placement::Beneath`). An attach a task asks for is
    /// [`Self::mount_arc_on_top`].
    pub fn mount_arc_with_source(
        &self,
        authority: &Cap<MountPoint, Grant>,
        path: &str,
        fs: TcbArc<dyn FsInstance>,
        flags: u64,
        devname: Option<&str>,
    ) -> Result<Cap<MountPoint, Write>, FsError> {
        self.attach_arc(authority, path, fs, flags, devname, Placement::Beneath)
    }

    /// Attach `fs` at `path` on top of whatever is mounted there or below
    /// it, as `mount(2)` does (`do_add_mount` -> `graft_tree`): the mounts
    /// made below `path` before it are covered until it goes. With a `devname`, that
    /// is `mount(2)`'s source, `Busy` where the same superblock is on top already.
    pub fn mount_arc_on_top(
        &self,
        authority: &Cap<MountPoint, Grant>,
        path: &str,
        fs: TcbArc<dyn FsInstance>,
        flags: u64,
        devname: Option<&str>,
    ) -> Result<Cap<MountPoint, Write>, FsError> {
        let placement = if devname.is_some() {
            Placement::New
        } else {
            Placement::OnTop
        };
        self.attach_arc(authority, path, fs, flags, devname, placement)
    }

    fn attach_arc(
        &self,
        authority: &Cap<MountPoint, Grant>,
        path: &str,
        fs: TcbArc<dyn FsInstance>,
        flags: u64,
        devname: Option<&str>,
        placement: Placement,
    ) -> Result<Cap<MountPoint, Write>, FsError> {
        authority.check_live()?;
        // A freshly created mount is PRIVATE, exactly as Linux mounts start
        // with `mnt_group_id == 0`; under a shared mount it becomes shared
        // and its copies go to the mounts that receive from that one.
        let mount = propagation::TreeMount {
            path: String::new(),
            fs,
            flags,
            devname: devname.map(Arc::from),
            propagation: propagation::MountPropagation::default(),
            active: None,
        };
        self.attach_new_tree(path, alloc::vec![mount], placement)
    }

    /// Attach a tree a task built — a recursive bind or a detached mount
    /// object, root first (`graft_tree` -> `attach_recursive_mnt`) — on top
    /// of whatever is mounted at or below `path`.
    pub fn mount_tree_on_top(
        &self,
        authority: &Cap<MountPoint, Grant>,
        path: &str,
        tree: Vec<propagation::TreeMount>,
    ) -> Result<Cap<MountPoint, Write>, FsError> {
        authority.check_live()?;
        self.attach_new_tree(path, tree, Placement::OnTop)
    }

    /// POSIX-2017 bind mount: register `target` as a synthetic mount
    /// whose root is the directory currently visible at the absolute
    /// path `source`. The bind doesn't copy any data — the synthetic
    /// FsInstance forwards root() / name() to the source DirOps.
    /// Useful for exposing a subtree of one filesystem at another
    /// path without remounting the whole volume (Linux's
    /// `mount --bind <source> <target>`).
    ///
    /// Like [`Self::mount_arc_with_source`], this attach goes beneath the
    /// mounts already below `target`; [`Self::bind_mount_on_top`] is the one
    /// `mount(MS_BIND)` makes.
    pub fn bind_mount(
        &self,
        authority: &Cap<MountPoint, Grant>,
        source: &str,
        target: &str,
    ) -> Result<Cap<MountPoint, Write>, FsError> {
        self.attach_bind(authority, source, target, Placement::Beneath)
    }

    /// [`Self::bind_mount`] attached on top of whatever is mounted at or
    /// below `target`, as `mount(MS_BIND)` does (`do_loopback` ->
    /// `graft_tree`).
    pub fn bind_mount_on_top(
        &self,
        authority: &Cap<MountPoint, Grant>,
        source: &str,
        target: &str,
    ) -> Result<Cap<MountPoint, Write>, FsError> {
        self.attach_bind(authority, source, target, Placement::OnTop)
    }

    fn attach_bind(
        &self,
        authority: &Cap<MountPoint, Grant>,
        source: &str,
        target: &str,
        placement: Placement,
    ) -> Result<Cap<MountPoint, Write>, FsError> {
        authority.check_live()?;
        // Resolve the covering mount first, then walk the remaining
        // directory components. Linux permits binding any directory, not only
        // a filesystem root; systemd relies on that while constructing a
        // service's private mount namespace. A directory source binds as a
        // subtree; a FILE source binds as a single file (mount --bind of a
        // file). The bind joins the source mount's peer group, or its
        // master's slaves (`clone_mnt`).
        let mut tree = self.clone_mount_tree(source, false, propagation::CloneFor::Bind)?;
        for mount in &mut tree {
            mount.flags &= mnt_flags::ATIME_MASK;
        }
        self.attach_new_tree(target, tree, placement)
    }

    /// Mount a writable overlay at `path`: the directory currently visible at
    /// `path` becomes the read-only lower layer and `upper` (a writable FS such
    /// as a `TmpFs`) is the writable upper. Reads fall through to the existing
    /// content while writes land in `upper`. This is the correct shape for
    /// making a read-only-root subtree writable WITHOUT hiding its contents — a
    /// plain tmpfs overmount would shadow them. (Concretely: an empty tmpfs over
    /// `/home/narf` hid the distro user's populated `~/.config`, so KConfig /
    /// ksycoca failed and the Plasma session died with a black screen.)
    pub fn mount_overlay<F: FsInstance>(
        &self,
        authority: &Cap<MountPoint, Grant>,
        path: &str,
        name: &'static str,
        upper: F,
    ) -> Result<Cap<MountPoint, Write>, FsError> {
        authority.check_live()?;
        // Capture the directory currently at `path` as the overlay LOWER, using
        // the same longest-mount-prefix resolution as `bind_mount`. It is held
        // as a direct `TcbArc<dyn DirOps>`, independent of the mount table, so the
        // overmount below does not shadow the lower from the overlay's own view
        // (and there is no resolve-through-the-mount recursion).
        let source_mount = self.lookup_covering_mount(path).ok_or(FsError::NotFound)?;
        let rel = String::from(&path[source_mount.rel_start..]);
        let lower = build_bind_fs(&source_mount.fs, source_mount.root, &rel)?.root();
        // `upper.root()` (a `MemDir` Arc) owns the tmpfs tree AND its superblock
        // (`MemDir.superblock: TcbArc<MemSuper>`), so the `upper` FsInstance wrapper
        // may drop here without losing the tree or its quota accounting.
        let overlay = OverlayFs::new(name, upper.root(), alloc::vec![lower]);
        self.mount_arc(authority, path, TcbArc::new(overlay))
    }

    /// List mount paths. Used by `/proc/mounts`-shaped surfaces and by
    /// statfs when the caller wants to know what's where. Returns
    /// owned Strings so the lock is released before the caller walks
    /// the result.
    pub fn list(&self) -> alloc::vec::Vec<alloc::string::String> {
        self.each_mount(|mount| Some(String::from(mount.path.as_str())))
    }

    /// What `row` makes of each mount, in the table's order.
    fn each_mount<T>(&self, row: impl Fn(&MountLookup) -> Option<T>) -> alloc::vec::Vec<T> {
        self.collect_mounts(|mounts, rows| rows.extend(mounts.iter().filter_map(&row)))
    }

    /// List `(mount_path, fs_name)` for every mount. Used by
    /// `/proc/mounts` + `/proc/filesystems` so the synthetic FS can
    /// surface the per-mount FsInstance name without exposing the
    /// internal `Mount` shape.
    pub fn list_with_names(
        &self,
    ) -> alloc::vec::Vec<(alloc::string::String, alloc::string::String)> {
        self.each_mount(|mount| Some((String::from(mount.path.as_str()), mount.fs.upgrade()?)))
            .into_iter()
            .map(|(path, fs)| (path, String::from(fs.name())))
            .collect()
    }

    /// The `MNT_*` flags of the mount covering `abs` in this namespace.
    pub fn flags_at(&self, abs: &str) -> Option<u64> {
        self.effective_flags(|mounts| covering_mount_lookup(mounts, abs))
    }

    /// [`Self::flags_at`] for the attachment with mount id `id`, if it is still
    /// mounted.
    pub fn flags_of(&self, id: u64) -> Option<u64> {
        self.effective_flags(|mounts| mounts.iter().find(|mount| mount.id == id))
    }

    /// [`Mount::effective_flags`] of the mount that `pick` picks.
    fn effective_flags(
        &self,
        pick: impl Fn(&[MountLookup]) -> Option<&MountLookup>,
    ) -> Option<u64> {
        for _ in 0..LOOKUP_TRIES {
            let (flags, fs) = self.with_lookup(|mounts| {
                pick(mounts).map(|mount| (mount.flags(), mount.fs.upgrade()))
            })?;
            if let Some(fs) = fs {
                return Some(flags_with_superblock(flags, &fs));
            }
        }
        None
    }

    /// The propagation peer-group id of the mount covering `abs` (`0` =
    /// private) in this namespace, or `None` when no mount covers it.
    pub fn group_id_at(&self, abs: &str) -> Option<u64> {
        self.with_lookup(|mounts| covering_mount_lookup(mounts, abs).map(|mount| mount.group))
    }

    /// `(path, group_id)` of the mount covering `abs` — see
    /// [`MountNamespace::covering_mount_info`].
    pub fn covering_mount_info(&self, abs: &str) -> Option<(String, u64)> {
        self.with_lookup(|mounts| {
            covering_mount_lookup(mounts, abs)
                .map(|mount| (String::from(mount.path.as_str()), mount.group))
        })
    }

    /// Immediate child mounts of directory `dir` in this registry —
    /// see [`MountNamespace::child_mounts`].
    pub fn child_mounts(&self, dir: &str) -> Vec<(String, FileType)> {
        child_mount_entries(self, dir)
    }

    /// See [`MountNamespace::mount_flags_exact`].
    pub fn mount_flags_exact(&self, path: &str) -> Option<u64> {
        self.with_lookup(|mounts| {
            let mount = mounts.iter().rfind(|mount| mount.path == path)?;
            Some(mount.flags())
        })
    }

    /// Replace the `MNT_*` flags of the mount at exactly `path`. `false` when
    /// there is none, or one with flags that are locked.
    pub fn set_flags_at(&self, path: &str, flags: u64) -> bool {
        self.change_flags_at(path, false, &|_| flags).is_ok()
    }

    /// `do_reconfigure_mnt`, `mount_setattr_prepare` and
    /// `mount_setattr_commit`: give the topmost mount at `path` and, when
    /// `recursive`, every mount below it the flags `change` makes of its own.
    ///
    /// `NotFound` when nothing is mounted at `path`, and
    /// `OperationNotPermitted` when that would clear a flag that is locked on
    /// one of them ([`mnt_flags::may_change`]). No mount has changed then.
    pub fn change_flags_at(
        &self,
        path: &str,
        recursive: bool,
        change: &dyn Fn(u64) -> u64,
    ) -> Result<(), FsError> {
        let mounts = self.table();
        let top = (mounts.iter())
            .rposition(|mount| mount.path == path)
            .ok_or(FsError::NotFound)?;
        let changed = if recursive {
            propagation::subtree_of(&mounts, top)
        } else {
            alloc::vec![top]
        };
        if !(changed.iter())
            .map(|&index| mounts[index].flags())
            .all(|flags| mnt_flags::may_change(flags, change(flags)))
        {
            return Err(FsError::OperationNotPermitted);
        }
        for index in changed {
            let mount = &mounts[index];
            let flags = mount.flags();
            let settable = mnt_flags::USER_SETTABLE_MASK;
            let next = (flags & !settable) | (change(flags) & settable);
            mount
                .flags
                .store(next, core::sync::atomic::Ordering::Release);
            note_mnt_flags(next);
        }
        self.mountinfo_generation
            .fetch_add(1, core::sync::atomic::Ordering::AcqRel);
        drop(mounts);
        // A remount's changed options are a mountinfo change (Linux
        // `do_reconfigure_mnt` → `touch_mnt_namespace`).
        notify_mount_change();
        Ok(())
    }

    /// Mount identity and hierarchy in attachment order.
    pub fn list_mountinfo(&self) -> alloc::vec::Vec<MountInfoRow> {
        mountinfo_rows(&self.table())
    }

    /// [`Self::list_mountinfo`] as a reader whose root is `root` sees it:
    /// each mount once.
    ///
    /// `pivot_root` moves mounts (`attach_mnt`), and this table represents a
    /// moved mount twice — the copy at put_old and the entry it came from
    /// (see [`Self::attach_old_root`]). `show_mountinfo` and `listmount` walk
    /// the one tree the reader's root reaches (`seq_path_root`,
    /// `is_path_reachable`), so which entry is the mount depends on where
    /// that root is:
    ///
    /// * at or below the pivot's new root — every task the pivot was made
    ///   for: the copies are the mounts while the attachment at put_old is
    ///   mounted, and the entries at their former paths are stale;
    /// * anywhere else — a task still rooted in the old root, which Linux's
    ///   `chroot_fs_refs` would have moved but NARF leaves alone: it sees the
    ///   old root's tree as it was, so never the copies (a second view of
    ///   that tree) and, while the attachment is mounted, not the new root's
    ///   subtree either (above the old root, unreachable from it).
    ///
    /// Copies outliving their attachment — only a direct registry pop of
    /// put_old's top mount leaves them — are listed for no one: Linux's
    /// `umount_tree` takes an attachment's children with it, and a plain
    /// umount of a mount with children is -EBUSY.
    ///
    /// Mount ids stay unique and the order stays attachment order, which is
    /// what `listmount`'s cursor relies on.
    pub fn list_mountinfo_from(&self, root: &str) -> alloc::vec::Vec<MountInfoRow> {
        let q = self.table();
        let pivots = self.pivots();
        let under = |path: &str, base: &str| path == base || path_is_proper_descendant(path, base);
        let mut hidden = alloc::collections::BTreeSet::new();
        for pivot in pivots.iter() {
            let attached = q.iter().any(|m| m.id == pivot.attachment);
            if under(root, &pivot.new_root) {
                hidden.extend(pivot.originals.iter().copied());
                if !attached {
                    // `umount_tree` takes an attachment's children with it;
                    // copies left behind belong to no tree.
                    hidden.extend(pivot.copies.iter().copied());
                }
            } else {
                hidden.extend(pivot.copies.iter().copied());
                if !attached {
                    continue;
                }
                if let Some(new_root_mount) = pivot.new_root_mount {
                    hidden.extend(
                        q.iter()
                            .filter(|m| m.id >= new_root_mount && under(&m.path, &pivot.new_root))
                            .map(|m| m.id),
                    );
                }
            }
        }
        drop(pivots);
        let visible: Vec<&Mount> = q.iter().filter(|m| !hidden.contains(&m.id)).collect();
        mountinfo_rows_of(&visible, root)
    }

    /// `pivot_root`'s `attach_mnt(root_mnt, old_mnt, old_mp)`: attach the old
    /// root at `put_old` WITH every mount below it, as `fs/namespace.c`'s
    /// `path_pivot_root` moves the whole `root_mnt` tree there. Only the new
    /// root's own subtree stays behind — the topmost mount at `new_root` and
    /// whatever was attached at or below `new_root` after it — because
    /// `umount_mnt(new_mnt)` detached that subtree from the old root first.
    ///
    /// The table is path-keyed, so the attachment is a copy of each entry
    /// sharing its filesystem, root dentry, `MNT_*` flags, peer group and
    /// source; the originals stay at their old paths, outside the caller's
    /// new root, where only a descriptor opened before the pivot still
    /// reaches them — the part of a lazily detached tree Linux keeps alive
    /// for its holders. A root that is not itself a mount point (NARF lets a
    /// chroot directory be one) is attached as a bind of that directory.
    /// The copies are appended in attachment order, the old root first, so
    /// a later lazy unmount of `put_old` takes all of them.
    ///
    /// A lock on the old root ([`mnt_flags::LOCKED`]) goes over to the new one,
    /// which is where the old one was; the old one can then be unmounted.
    ///
    /// The new root is where the old one was: if that was the root of the
    /// namespace, the new one is now ([`Self::namespace_root`]), and no `..`
    /// leads out of it ([`mnt_flags::PIVOTED`]).
    /// LINUX-GAP: one that a task had as its root further down is on what the
    /// old one was on there, and a task whose root is below it can go up to that.
    ///
    /// Every entry that is not in the new root is [`mnt_flags::LEFT_BEHIND`]
    /// from then on: the originals, and whatever is outside the old root, as
    /// the kernel's own mounts are for a root below them.
    /// LINUX-GAP: there, mounts outside the old root stay in the namespace.
    ///
    /// Returns the mount id of the old root's attachment at `put_old`.
    pub fn attach_old_root(
        &self,
        old_root: &str,
        new_root: &str,
        put_old: &str,
    ) -> Result<u64, FsError> {
        // A root inside a mount is bound from its covering mount, resolved
        // before the writer lock (the lookup takes the RCU read side).
        let bind_root = match self.mount_flags_exact(old_root) {
            Some(_) => None,
            None => {
                let covering = self
                    .lookup_covering_mount(old_root)
                    .ok_or(FsError::NotFound)?;
                let rel = String::from(&old_root[covering.rel_start..]);
                let fs = build_bind_fs(&covering.fs, covering.root, &rel)?;
                // The bind shares the covering mount's superblock, so this
                // is a reference on its `SuperActive`.
                let active = super_active::activate(&fs, None);
                Some((fs, covering.devname, active))
            }
        };
        let relocate = |path: &str| -> String {
            let rel = if old_root == "/" {
                path
            } else {
                &path[old_root.len()..]
            };
            if put_old == "/" {
                String::from(rel)
            } else {
                alloc::format!("{}{}", put_old.trim_end_matches('/'), rel)
            }
        };
        // The pivot grafts the old tree at `put_old`: the reattached
        // root's new parent is the mount containing `put_old`, its
        // mountpoint the `put_old` dentry. Resolved before the writer
        // lock, like `bind_root` above.
        let put_old_fs = bind_root
            .as_ref()
            .map(|(fs, _, _)| fs.clone())
            .or_else(|| self.lookup_exact_mount(old_root).map(|(fs, _)| fs));
        let (put_old_mountpoint, put_old_parent) = match &put_old_fs {
            Some(fs) => self.mountpoint_for_attach(put_old, fs.as_ref()),
            None => (None, None),
        };
        let topology = propagation::topology();
        let mut q = self.table();
        let new_top = q.iter().rposition(|m| m.path == new_root);
        let in_new_root = |index: usize, mount: &Mount| {
            new_top.is_some_and(|top| {
                index == top
                    || (index > top
                        && (mount.path == new_root
                            || path_is_proper_descendant(&mount.path, new_root)))
            })
        };
        let mut originals = Vec::new();
        let root_copy = match bind_root {
            Some((fs, devname, active)) => Mount {
                path: String::from(put_old),
                root: pathwalk::Dentry::root(fs.root()),
                fs,
                mountpoint: put_old_mountpoint,
                parent: put_old_parent,
                handle: Cap::<MountPoint, Write>::bootstrap_with(&crate::creator::creator())
                    .expect("creator-gated mint (#1538)"),
                id: alloc_mount_id(),
                flags: TcbArc::new(core::sync::atomic::AtomicU64::new(
                    covering_mount(&q[..], old_root)
                        .map_or(0, |mount| mount.flags() & !mnt_flags::PIVOTED),
                )),
                propagation: propagation::MountPropagation::default(),
                devname,
                // The reattached old root shares the covering mount's
                // hold on its owning module(s).
                module_pins: covering_mount(&q[..], old_root).and_then(|m| m.module_pins.clone()),
                active,
                _memory: Mount::charge(),
            },
            None => {
                let top = q
                    .iter()
                    .rposition(|m| m.path == old_root)
                    .ok_or(FsError::NotFound)?;
                originals.push(q[top].id);
                let mut root_copy = q[top].attached_copy(String::from(put_old));
                // `attached_copy` preserves the source's parentage, which
                // is right for the mounts below the old root — but the
                // moved ROOT is grafted at `put_old`, so its parent is
                // the mount containing `put_old` and its mountpoint the
                // `put_old` dentry (synthesised when `put_old` is a
                // fresh name). Override whenever the graft point's
                // covering mount resolved.
                if put_old_parent.is_some() {
                    root_copy.mountpoint = put_old_mountpoint.clone();
                    root_copy.parent = put_old_parent;
                }
                root_copy
            }
        };
        if root_copy.is_locked() {
            root_copy
                .flags
                .fetch_and(!mnt_flags::LOCKED, core::sync::atomic::Ordering::AcqRel);
            if let Some(top) = new_top {
                let flags = &q[top].flags;
                flags.fetch_or(mnt_flags::LOCKED, core::sync::atomic::Ordering::AcqRel);
            }
        }
        if let Some(top) = new_top {
            let flags = &q[top].flags;
            flags.fetch_or(mnt_flags::PIVOTED, core::sync::atomic::Ordering::AcqRel);
        }
        let root_id = root_copy.id;
        // Below-root copies keep their internal mountpoint dentries,
        // but their parent ids must name the COPIES, not the
        // originals that stay in the table at their old paths:
        // follow-up from a copy lands in the moved tree.
        let mut id_map: alloc::collections::BTreeMap<u64, u64> =
            alloc::collections::BTreeMap::new();
        if let Some(original_root) = originals.first() {
            id_map.insert(*original_root, root_id);
        }
        let old_top = q.iter().rposition(|mount| mount.path == old_root);
        let mut below: Vec<Mount> = Vec::new();
        for (index, mount) in q.iter().enumerate() {
            if !path_is_proper_descendant(&mount.path, old_root) || in_new_root(index, mount) {
                continue;
            }
            // What the old root covers is on the mounts below it, and stays there.
            // In front, as no copy goes with it ([`Self::mount_aliases`]).
            if old_top.is_some_and(|top| index < top) {
                originals.insert(0, mount.id);
                continue;
            }
            originals.push(mount.id);
            let copy = mount.attached_copy(relocate(&mount.path));
            id_map.insert(mount.id, copy.id);
            below.push(copy);
        }
        for copy in &mut below {
            copy.parent = copy.parent.and_then(|parent| id_map.get(&parent).copied());
        }
        let mut copies = alloc::vec![root_id];
        copies.extend(below.iter().map(|mount| mount.id));
        let new_root_mount = new_top.map(|top| q[top].id);
        // Each copy and the entry it was made from are one mount, and the
        // copy is it now: the entry left at the old path takes no part in
        // propagation, or what the copy receives would appear there again.
        for mount in (q.iter_mut()).filter(|mount| id_map.contains_key(&mount.id)) {
            mount.propagation = propagation::MountPropagation::default();
        }
        for (index, mount) in q.iter().enumerate() {
            if !in_new_root(index, mount) {
                mount
                    .flags
                    .fetch_or(mnt_flags::LEFT_BEHIND, core::sync::atomic::Ordering::AcqRel);
            }
        }
        q.push(root_copy);
        q.extend(below);
        if self.is_namespace_root(old_root) {
            self.set_namespace_root(Some(new_root));
        }
        {
            let mut pivots = self.pivots();
            // A record matters while either view of its mounts exists.
            pivots.retain(|pivot| {
                q.iter()
                    .any(|m| pivot.copies.contains(&m.id) || pivot.originals.contains(&m.id))
            });
            pivots.push(PivotedRoot {
                old_root: ArenaString::copy_from_str(old_root),
                new_root: ArenaString::copy_from_str(new_root),
                put_old: ArenaString::copy_from_str(put_old),
                attachment: root_id,
                new_root_mount,
                copies: copies.into_iter().collect(),
                originals: originals.into_iter().collect(),
            });
        }
        self.publish_lookup_locked(&q);
        self.mountinfo_generation
            .fetch_add(1, core::sync::atomic::Ordering::AcqRel);
        drop(q);
        drop(topology);
        notify_mount_change();
        Ok(root_id)
    }

    /// Where `path` — a host path inside an old root that `pivot_root`
    /// reattached — is attached now: under the old root's `put_old`
    /// attachment, while that attachment is still mounted. `None` for a path
    /// no live pivot moved (including one inside the new root's subtree,
    /// which stayed where it was).
    ///
    /// A descriptor opened on such a path still names the mount Linux moved;
    /// this is its current location. Once the attachment is unmounted the
    /// original entry, outside the caller's root, stands for the detached
    /// tree, as [`Self::attach_old_root`] describes.
    pub fn pivoted_location(&self, path: &str) -> Option<String> {
        let q = self.table();
        let pivots = self.pivots();
        let under = |path: &str, base: &str| path == base || path_is_proper_descendant(path, base);
        pivots
            .iter()
            .rev()
            .find(|pivot| {
                under(path, &pivot.old_root)
                    && !under(path, &pivot.new_root)
                    && q.iter()
                        .any(|m| m.id == pivot.attachment && m.path == pivot.put_old)
            })
            .map(|pivot| {
                let rel = if pivot.old_root != "/" {
                    &path[pivot.old_root.len()..]
                } else if path == "/" {
                    ""
                } else {
                    path
                };
                if pivot.put_old == "/" {
                    String::from(if rel.is_empty() { "/" } else { rel })
                } else {
                    alloc::format!("{}{}", pivot.put_old, rel)
                }
            })
    }

    /// ID and root membership of the visible mount covering `abs`, sampled
    /// from one routing generation. Open descriptions retain both values.
    pub fn mount_identity_at(&self, abs: &str) -> Option<(u64, bool)> {
        self.lookup_covering_mount(abs)
            .map(|mount| (mount.id, mount.rel_start == abs.len()))
    }

    /// [`Self::mount_identity_at`] with an active reference on the covering
    /// mount's superblock — what a file opened through the mount holds
    /// (`file->f_path.mnt`), so a lazily detached mount is shut down only
    /// when its last open file goes. `None` once the mount is gone.
    pub fn mount_reference_at(
        &self,
        abs: &str,
    ) -> Option<(u64, bool, TcbArc<super_active::SuperActive>)> {
        if abs.is_empty() || abs.as_bytes()[0] != b'/' {
            return None;
        }
        // Retried as `lookup_covering_mount` retries: a detach may retire
        // the mount between the table load and the upgrade.
        for _ in 0..LOOKUP_TRIES {
            let guard = narf_rcu::pin();
            let table = self.lookup.load(&guard);
            let mount = covering_mount_lookup(&table.as_ref()?.mounts, abs)?;
            if let Some(active) = mount.active.upgrade() {
                let suffix = &abs[mount.path.len()..];
                let rel_start = abs.len() - suffix.strip_prefix('/').unwrap_or(suffix).len();
                return Some((mount.id, rel_start == abs.len(), active));
            }
        }
        None
    }

    /// The attachment grafted at `dentry`, if one was recorded at attach
    /// time: the walk's follow-down check (Linux `__lookup_mnt` /
    /// `follow_down` — is this dentry a mountpoint, and if so onto which
    /// mount's root does the walk switch?). Pointer identity on the
    /// mountpoint dentry (`core::ptr::eq` on the addresses — the
    /// `Arc::ptr_eq` rule for a borrowed dentry): two dentries for the
    /// same path spelling are different directories after a
    /// rename/re-create. The topmost attachment wins when several mounts
    /// stack at one mountpoint, matching `resolve_absolute`. `None` when
    /// no mount in this table recorded `dentry` as its mountpoint —
    /// including mounts whose mountpoint did not resolve at attach time.
    fn mount_link_at_dentry(&self, dentry: &Dentry) -> Option<MountLink> {
        MountLink::look_up(self, |mounts| {
            mounts.iter().rev().find(|mount| mount.is_at(dentry))
        })
    }

    /// The attachment with mount id `id` in this table, if it is still
    /// mounted. The parent-chain walk (Linux `follow_up` / `mnt_parent`)
    /// climbs through this: a mount's `parent` names the covering mount's
    /// id at attach time.
    fn mount_link_by_id(&self, id: u64) -> Option<MountLink> {
        MountLink::look_up(self, |mounts| mounts.iter().find(|mount| mount.id == id))
    }

    /// Public form of [`Self::mount_link_at_dentry`] for the pinned walk
    /// (Refs #3177): the global registry answers follow-down the same way
    /// a per-task namespace does, so the walk takes either behind one
    /// [`PinnedMountLookup`].
    pub fn mount_at_dentry(&self, dentry: &Dentry) -> Option<MountLink> {
        self.mount_link_at_dentry(dentry)
    }

    /// The topmost mount attached at `dentry`, which a walk reached on
    /// `covering` (Linux `__lookup_mnt(mnt, dentry)`).
    ///
    /// Linux identifies a mountpoint by its dentry because every dentry is
    /// in the dcache. Here a mountpoint can be outside it: on a filesystem
    /// that does not take part in RCU walk (procfs, sysfs, an overlay,
    /// FUSE) every walk reaches a name through a fresh dentry, and a
    /// cached mountpoint can be evicted. Pointer identity then never
    /// matches, and the walk would land in the directory the mount
    /// shadows while path lookups land in the mount. So a mount on
    /// `covering` whose recorded mountpoint the dcache does not hold is
    /// matched by its identity within `covering` — its path — which is
    /// the identity the path routing uses. Render outside the registry lock
    /// when an attachment in the walked subtree might need this fallback.
    pub fn mount_to_follow_down(&self, dentry: &Dentry, covering: &MountLink) -> Option<MountLink> {
        // A pivot copy shares dentries with its original tree. Linux's
        // __lookup_mnt keys the direct hit on both the mount and the dentry.
        let is_direct = |m: &MountLookup| m.parent == Some(covering.id) && m.is_at(dentry);
        if let Some(link) =
            MountLink::look_up(self, |mounts| mounts.iter().rev().find(|m| is_direct(m)))
        {
            return Some(link);
        }
        let pins = MountpointPins::default();
        let path_candidate = |m: &MountLookup| {
            m.id != covering.id && (m.is_at(dentry) || !pins.of(m).is_some_and(|mp| mp.is_cached()))
        };
        let may_be_there = self.with_lookup(|mounts| {
            mounts
                .iter()
                .any(|m| mount_covers_path(&covering.path, &m.path) && path_candidate(m))
        });
        if !may_be_there {
            return None;
        }
        let host = render_in_mount(dentry, covering)?;
        MountLink::look_up(self, |mounts| {
            // A mount could have been stacked while rendering the path.
            if let Some(mount) = mounts.iter().rev().find(|m| is_direct(m)) {
                return Some(mount);
            }
            // An attachment made before its covering mount (or copied without
            // its parent) can match by path only if still visible. There is
            // just one visible mount at this path: test its parent once.
            let orphan = covering_mount_lookup(mounts, &host)
                .filter(|m| {
                    m.path == host
                        && m.parent
                            .is_none_or(|parent| mounts.iter().all(|entry| entry.id != parent))
                })
                .map(|m| m.id);
            mounts.iter().rev().find(|m| {
                m.path == host
                    && (m.parent == Some(covering.id) || Some(m.id) == orphan)
                    && path_candidate(m)
            })
        })
    }

    /// Public form of [`Self::mount_link_by_id`] for the pinned walk
    /// (Refs #3177): the `..`-up crossing looks the covering mount up by
    /// id on the registry exactly as on a namespace.
    pub fn mount_by_id(&self, id: u64) -> Option<MountLink> {
        self.mount_link_by_id(id)
    }

    /// The mount grafted at child `name` of `parent` on `covering`,
    /// by mount-table path — the pinned walk's consult for a
    /// mountpoint no dentry lookup can reach (a fresh mountpoint, an
    /// evicted or alias mountpoint, a moved mount).
    ///
    /// Visibility follows attachment order, as [`covering_mount`]
    /// does: a mount at the child path whose recorded parent is
    /// `covering` wins (the lower of a stack; follow-down then climbs
    /// the stack); a mount whose recorded mountpoint sits under
    /// `parent` wins next (namespace and pivot copies); an orphan
    /// mount with no recorded parent, or one whose parent this table
    /// does not hold, wins only when it is the visible mount at its
    /// path, so a mount covered by a later overmount of an ancestor
    /// is never crossed into from the overmount.
    pub fn mount_at_child(
        &self,
        parent: &Dentry,
        covering: &MountLink,
        name: &str,
    ) -> Option<MountLink> {
        // Cheap gate before rendering the child host path: no mount
        // below the covering mount with this leaf name means no child
        // mount to find, whatever the spelling.
        let fold_case = parent
            .directory()
            .is_some_and(|directory| directory.dcache_case_insensitive());
        let may_be_there = self.with_lookup(|mounts| {
            mounts.iter().any(|m| {
                m.id != covering.id
                    && path_is_proper_descendant(&m.path, &covering.path)
                    && m.path.rsplit('/').next().is_some_and(|leaf| {
                        leaf == name || (fold_case && leaf.eq_ignore_ascii_case(name))
                    })
            })
        });
        if !may_be_there {
            return None;
        }
        let parent_host = render_in_mount(parent, covering)?;
        let child_host = if parent_host == "/" {
            alloc::format!("/{name}")
        } else {
            alloc::format!("{parent_host}/{name}")
        };
        let pins = MountpointPins::default();
        // Whether the recorded mountpoint is under this parent, by a name that
        // `is_name` takes.
        let is_under = |m: &MountLookup, is_name: &dyn Fn(&str) -> bool| {
            pins.of(m).is_some_and(|mp| {
                mp.parent().is_some_and(|mp_parent| {
                    mp_parent
                        .is_some_and(|mp_parent| core::ptr::eq(TcbArc::as_ptr(&mp_parent), parent))
                }) && mp.name().is_some_and(|mp_name| is_name(&mp_name))
            })
        };
        MountLink::look_up(self, |mounts| {
            if fold_case {
                // The mount path carries one spelling; a walk may use
                // another. The recorded mountpoint under this parent,
                // matched with the directory's folding rule, is the
                // identity that survives the spelling difference.
                let folded = mounts.iter().rev().find(|m| {
                    m.parent == Some(covering.id)
                        && is_under(m, &|mp_name: &str| mp_name.eq_ignore_ascii_case(name))
                });
                if folded.is_some() {
                    return folded;
                }
            }
            let candidates = || {
                mounts
                    .iter()
                    .rev()
                    .filter(|m| m.path == child_host && m.id != covering.id)
            };
            candidates()
                .find(|m| m.parent == Some(covering.id))
                .or_else(|| candidates().find(|m| is_under(m, &|mp_name: &str| mp_name == name)))
                .or_else(|| {
                    candidates().find(|m| {
                        m.parent.is_none_or(|parent_id| {
                            mounts.iter().all(|candidate| candidate.id != parent_id)
                        }) && covering_mount_lookup(mounts, &child_host)
                            .is_some_and(|top| top.id == m.id)
                    })
                })
        })
    }

    /// Whether a visible mount sits strictly below child `name` of
    /// `parent` on `covering`, so the pinned walk may descend a
    /// placeholder for the absent ancestor instead of reporting it
    /// missing. The mount must be reachable from `covering`: its
    /// recorded parent chain reaches `covering`, or it is an orphan
    /// the covering mount was assembled beneath, and no later
    /// overmount covers it.
    pub fn has_mount_below_child(&self, parent: &Dentry, covering: &MountLink, name: &str) -> bool {
        let Some(parent_host) = render_in_mount(parent, covering) else {
            return false;
        };
        let child_host = if parent_host == "/" {
            alloc::format!("/{name}")
        } else {
            alloc::format!("{parent_host}/{name}")
        };
        let is_reached = |mounts: &[MountLookup], mount: &MountLookup| {
            if !path_is_proper_descendant(&mount.path, &child_host) {
                return false;
            }
            if covering_mount_lookup(mounts, &mount.path).is_none_or(|top| top.id != mount.id) {
                return false;
            }
            // Walk the recorded parent chain to `covering`.
            let mut current = mount;
            for _ in 0..=mounts.len() {
                match current.parent {
                    Some(parent_id) if parent_id == covering.id => return true,
                    Some(parent_id) => {
                        match mounts.iter().find(|candidate| candidate.id == parent_id) {
                            Some(parent_mount) => current = parent_mount,
                            // A parent this table does not hold: a
                            // copy whose covering derivation is by
                            // path, and the path is below `covering`.
                            None => return true,
                        }
                    }
                    // Attached before its covering mount existed.
                    None => return true,
                }
            }
            false
        };
        self.with_lookup(|mounts| mounts.iter().any(|mount| is_reached(mounts, mount)))
    }

    /// The path of the root of the mount namespace with this table, where
    /// Linux gets to from `mnt_ns->root` by following down (`current_chrooted`,
    /// `mntns_install`): `/`, unless the first process was given another root
    /// ([`Self::leave_outside`]) or a pivot moved it ([`Self::attach_old_root`]).
    /// The mount there is the topmost one with exactly that path.
    pub fn namespace_root(&self) -> String {
        // Copied with the lock free: a path can be a page long.
        let root = self.root.lock().clone();
        String::from(namespace_root_path(&root))
    }

    /// Whether [`Self::namespace_root`] is `path`.
    fn is_namespace_root(&self, path: &str) -> bool {
        namespace_root_path(&self.root.lock()) == path
    }

    /// Make `root` the [`Self::namespace_root`], or `/` for `None`.
    fn set_namespace_root(&self, root: Option<&str>) {
        // Any domain resolves paths of the namespace.
        let root: Option<Arc<str>> = narf_lib::sync::with_shared_alloc(|| root.map(Arc::from));
        let old = core::mem::replace(&mut *self.root.lock(), root);
        drop(old);
    }

    /// The root of the mount namespace with this table: the topmost mount at
    /// [`Self::namespace_root`]. `None` if nothing is mounted there.
    pub fn namespace_root_mount(&self) -> Option<MountLink> {
        let root = self.root.lock().clone();
        let path = namespace_root_path(&root);
        MountLink::look_up(self, |mounts| {
            mounts.iter().rfind(|mount| mount.path == path)
        })
    }

    /// The root that no `..` in the path `path` leads out of: the deepest at or
    /// above where it begins of the root of the namespace and those that were it
    /// ([`mnt_flags::PIVOTED`]). `/` if it begins in none of them.
    pub fn root_above(&self, path: &str) -> String {
        let root = self.root.lock().clone();
        self.with_lookup(|mounts| {
            let deepest = (mounts.iter())
                .filter(|mount| mount.flags() & mnt_flags::PIVOTED != 0)
                .map(|mount| mount.path.as_str())
                .chain([namespace_root_path(&root)])
                .filter(|at| mount_covers_path(at, path))
                .max_by_key(|at| at.len());
            String::from(deepest.unwrap_or("/"))
        })
    }

    /// Put the root of the namespace back at `/` after a kernel test that
    /// pivoted in the initial one.
    #[doc(hidden)]
    pub fn __test_reset_namespace_root(&self) {
        self.set_namespace_root(None);
    }

    /// The visible mount covering host path `path`, other than
    /// `exclude_id` — follow-up's covering derivation for a mount
    /// with no recorded parent in this table.
    pub fn covering_mount_of(&self, path: &str, exclude_id: u64) -> Option<MountLink> {
        if path == "/" {
            // The root mount has no covering mount; a stack at `/`
            // records its parent.
            return None;
        }
        MountLink::look_up(self, |mounts| {
            mounts
                .iter()
                .rev()
                .find(|m| m.id != exclude_id && mount_covers_path(&m.path, path))
        })
    }

    /// ID of the visible mount covering `abs`.
    pub fn mount_id_at(&self, abs: &str) -> Option<u64> {
        self.mount_identity_at(abs).map(|identity| identity.0)
    }

    /// The view of the mount `id`, if the table has it.
    pub fn mount_view(&self, id: u64) -> Option<MountView> {
        let guard = narf_rcu::pin();
        let table = self.lookup.load(&guard).as_ref()?;
        table
            .mounts
            .iter()
            .find(|mount| mount.id == id)
            .and_then(MountView::of)
    }

    /// The views of the mount that covers `dir` and, with `tree`, of every
    /// mount below that path.
    pub fn mount_views(&self, dir: &str, tree: Option<&str>) -> Vec<MountView> {
        self.collect_mounts(|mounts, views| {
            let below = mounts.iter().filter(|mount| {
                tree.is_some_and(|tree| {
                    mount.path.len() > tree.len() && mount_covers_path(tree, &mount.path)
                })
            });
            let covering = covering_mount_lookup(mounts, dir);
            views.extend(covering.into_iter().chain(below).filter_map(MountView::of));
        })
    }

    /// Record that a task is in the namespace with this table.
    pub fn set_entered(&self) {
        self.entered
            .store(true, core::sync::atomic::Ordering::Release);
    }

    /// Whether a task is, or was, in the namespace with this table. One that
    /// was only just copied has none until its first task moves in.
    fn entered(&self) -> bool {
        self.entered.load(core::sync::atomic::Ordering::Acquire)
    }

    /// The ids of every mount in the table.
    pub fn mount_ids(&self) -> alloc::collections::BTreeSet<u64> {
        self.each_mount(|mount| Some(mount.id))
            .into_iter()
            .collect()
    }

    /// The ids the mount `id` has had in this table: its own, and those of the
    /// entries `pivot_root` made it from, which is what a reference taken
    /// before the pivot still names.
    pub fn mount_aliases(&self, id: u64) -> Vec<u64> {
        let mut aliases = alloc::vec![id];
        for pivot in self.pivots().iter().rev() {
            // The attachment stands for the old root's mount, if it had one.
            let made = pivot.copies.iter().rev().zip(pivot.originals.iter().rev());
            for (copy, original) in made {
                if aliases.contains(copy) {
                    aliases.push(*original);
                }
            }
        }
        aliases
    }

    /// Unmount the FS at `path`. The `handle` cap must be live and
    /// must be the one returned from the matching `mount`. A revoked
    /// handle surfaces as `PermissionDenied`. Holding the lock across
    /// the comparison guarantees the unmount and the handle-match are
    /// observed atomically — no two concurrent unmounts can race on
    /// the same slot.
    pub fn unmount(&self, handle: &Cap<MountPoint, Write>, path: &str) -> Result<(), FsError> {
        handle.check_live()?;

        // The TOPMOST mount at `path` (last attached) goes and the order of
        // the rest is preserved: with stacking, that reveals the mount
        // directly below, matching Linux umount.
        self.detach(path, false)
    }

    /// Move a mounted filesystem from `source`, with the mounts below it, to
    /// `target` (see `move_mount_tree`).
    pub fn move_mount(
        &self,
        authority: &Cap<MountPoint, Grant>,
        source: &str,
        target: &str,
    ) -> Result<(), FsError> {
        authority.check_live()?;
        self.move_tree(source, target)
    }

    /// Run `f` against the named mount's `FsInstance`. Returns `None`
    /// if no mount matches. The registry lock is released BEFORE `f` runs:
    /// callers pass blocking closures (e.g. `sys_mount` drives
    /// `resolve_async` via the busy-spinning `poll_blocking`), and holding
    /// the `inner` IrqSafeSpinLock across a block-I/O wait deadlocks the box
    /// (see `resolve_absolute`). The cloned `Arc` keeps the FsInstance alive
    /// across a concurrent unmount.
    pub fn with_mount<R, F>(&self, path: &str, f: F) -> Option<R>
    where
        F: FnOnce(&dyn FsInstance) -> R,
    {
        let (fs, _root) = self.lookup_exact_mount(path)?;
        Some(f(&*fs))
    }

    /// Run `f` against an exact mount and its canonical root dentry.
    /// Path-walking callers should prefer this over calling `fs.root()`.
    pub fn with_mount_root<R, F>(&self, path: &str, f: F) -> Option<R>
    where
        F: FnOnce(&dyn FsInstance, TcbArc<Dentry>) -> R,
    {
        let (fs, root) = self.lookup_exact_mount(path)?;
        Some(f(&*fs, root))
    }

    /// Resolve a POSIX-shaped absolute path by finding the mount a
    /// walk reaches (the latest attachment at the path or an ancestor
    /// of it) and running `f` against the matching FS with the
    /// remaining suffix (leading `/` stripped). Returns `None` when no
    /// mount covers the path.
    ///
    /// Examples (with `/test` and `/test/sub` both mounted):
    ///   `/test/foo`     → `/test`     + `foo`
    ///   `/test/sub/bar` → `/test/sub` + `bar`
    ///   `/elsewhere`    → None
    pub fn resolve_absolute<R, F>(&self, abs: &str, f: F) -> Option<R>
    where
        F: FnOnce(&dyn FsInstance, &str) -> R,
    {
        let mount = self.lookup_covering_mount(abs)?;
        Some(f(&*mount.fs, &abs[mount.rel_start..]))
    }

    /// Resolve an absolute path and pass the mount's canonical root dentry.
    /// Path-walking callers should prefer this over calling `fs.root()` so
    /// repeated walks share the same RCU dentry identity.
    pub fn resolve_absolute_with_root<R, F>(&self, abs: &str, f: F) -> Option<R>
    where
        F: FnOnce(&dyn FsInstance, TcbArc<Dentry>, &str) -> R,
    {
        let mount = self.lookup_covering_mount(abs)?;
        Some(f(&*mount.fs, mount.root, &abs[mount.rel_start..]))
    }

    /// Resolve filesystem, canonical root, relative path, and mount identity
    /// from one routing snapshot. Retaining this tuple together prevents a
    /// concurrent overmount from pairing an old inode with a newer mount ID.
    /// The identity is `(mount_id, is_mount_root)`; no registry lock or RCU
    /// read guard is held while `f` runs.
    pub fn resolve_absolute_with_root_identity<R, F>(&self, abs: &str, f: F) -> Option<R>
    where
        F: FnOnce(&dyn FsInstance, TcbArc<Dentry>, &str, (u64, bool)) -> R,
    {
        let mount = self.lookup_covering_mount(abs)?;
        let identity = (mount.id, mount.rel_start == abs.len());
        Some(f(&*mount.fs, mount.root, &abs[mount.rel_start..], identity))
    }

    /// Namespace-aware counterpart of
    /// [`VfsRegistry::resolve_absolute_single_mount`].
    pub fn resolve_absolute_single_mount<R, F>(&self, abs: &str, f: F) -> Option<R>
    where
        F: FnOnce(&dyn FsInstance, &str, u64) -> R,
    {
        let mount = self.lookup_single_mount(abs)?;
        Some(f(&*mount.fs, &abs[mount.rel_start..], mount.id))
    }

    /// Root-aware form of [`Self::resolve_absolute_single_mount`] for
    /// pathname walkers that need the attachment's canonical root dentry.
    pub fn resolve_absolute_single_mount_with_root<R, F>(&self, abs: &str, f: F) -> Option<R>
    where
        F: FnOnce(&dyn FsInstance, TcbArc<Dentry>, &str, u64) -> R,
    {
        let mount = self.lookup_single_mount(abs)?;
        Some(f(&*mount.fs, mount.root, &abs[mount.rel_start..], mount.id))
    }

    /// Clone the `TcbArc<dyn FsInstance>` of the mount covering `abs` (the
    /// one a walk reaches). Used by the new mount API's `open_tree` /
    /// `fspick` to grab an existing mount's filesystem object.
    pub fn fs_arc_at(&self, abs: &str) -> Option<TcbArc<dyn FsInstance>> {
        self.lookup_covering_mount(abs).map(|mount| mount.fs)
    }

    /// The `mnt_devname` of the mount covering `abs` — what a clone of it
    /// (`open_tree(OPEN_TREE_CLONE)`, `clone_mnt`) carries. `None` for a
    /// mount made with no source string.
    pub fn mount_devname_at(&self, abs: &str) -> Option<String> {
        self.lookup_covering_mount(abs)
            .and_then(|mount| mount.devname.as_deref().map(String::from))
    }

    /// Clone the visible file or directory rooted at `abs` as a detached tree.
    pub fn clone_tree_at(&self, abs: &str) -> Option<TcbArc<dyn FsInstance>> {
        let mount = self.lookup_covering_mount(abs)?;
        build_clone_fs(&mount.fs, mount.root, &abs[mount.rel_start..]).ok()
    }

    /// Resolve `abs` to its parent directory + leaf name and run
    /// `f(fs, parent_dir, leaf)` against the result. Used by
    /// directory-mutation syscalls (`unlink` / `mkdir` / `rmdir`)
    /// which need to walk to the parent and operate on the leaf.
    ///
    /// Splits at the LAST `/` of the relative-to-mount portion. So
    /// `/tmp/foo` against a `/tmp` mount produces `(parent=root,
    /// leaf="foo")`; `/tmp/sub/bar` produces `(parent=root.sub,
    /// leaf="bar")`. The walk uses `lookup_dir` for every parent
    /// segment and bails with `NotFound` if any intermediate is
    /// absent. Returns `None` when no mount covers `abs`.
    pub fn resolve_parent_absolute<R, F>(&self, abs: &str, f: F) -> Option<R>
    where
        F: FnOnce(&dyn FsInstance, TcbArc<dyn DirOps>, &str) -> R,
    {
        if abs.is_empty() || abs.as_bytes()[0] != b'/' {
            return None;
        }
        // Split at last `/`. Need at least one slash and a leaf.
        let last = abs.rfind('/')?;
        let parent_path = &abs[..last];
        let leaf = &abs[last + 1..];
        if leaf.is_empty() {
            return None;
        }
        // The parent path may be empty (e.g. abs == "/foo" → parent
        // == "/"). In that case we resolve against the root mount of
        // the leaf's mount; conceptually the parent is the mount
        // root itself.
        let parent_path = if parent_path.is_empty() {
            "/"
        } else {
            parent_path
        };
        let mount = self.lookup_covering_mount(parent_path)?;
        let dir = resolve_directory_cached(mount.root, &parent_path[mount.rel_start..])?;
        Some(f(&*mount.fs, dir, leaf))
    }

    /// Number of mounts.
    pub fn len(&self) -> usize {
        self.with_lookup(<[MountLookup]>::len)
    }

    /// `true` iff no FS is mounted.
    pub fn is_empty(&self) -> bool {
        self.with_lookup(<[MountLookup]>::is_empty)
    }
}

// ── Initramfs (CPIO newc reader) ───────────────────────────────────
//
// CPIO newc format: each entry is a 110-byte fixed-width header
// (magic "070701" + 13 ASCII-hex u32 fields), followed by `namesize`
// bytes of NUL-terminated name, padded to a 4-byte boundary, then
// `filesize` bytes of file data, also padded to a 4-byte boundary.
// Archive ends with a sentinel entry named "TRAILER!!!" (filesize 0).
//
// We parse the whole archive at construction time into a flat
// `Vec<InitramfsEntry>`; file data is borrowed by `&'static [u8]`
// from the source archive. No copy on read — the FileOps::read impl
// memcpys into the caller's buffer (the only copy is the unavoidable
// kernel→caller move).

/// One pre-parsed entry from the initramfs archive.
struct InitramfsEntry {
    /// Path as it appeared in the archive, `'static` because it
    /// borrows from the archive byte slice.
    name: &'static str,
    /// File contents, also borrowed from the archive.
    data: &'static [u8],
    /// File mode from the CPIO header (low bits = perms, high bits
    /// = file type per POSIX). See [`Self::file_type`].
    mode: u32,
    /// mtime as `(seconds since epoch)` from the CPIO header. Stage
    /// 3 stuffs this directly into `Stat::mtime_cycles` — the units
    /// disagree but the spec already calls mtime_cycles a stub for
    /// Stage 3 and Stage 4 introduces a real wall-clock conversion.
    mtime: u64,
    /// Device number of a block or character device.
    rdev: u64,
    /// The pipe of a FIFO, shared by all its openers.
    fifo: Option<Arc<fifo::FifoShared>>,
}

impl InitramfsEntry {
    fn file_type(&self) -> FileType {
        initramfs_file_type(self.mode)
    }

    /// The file of this entry, whose canonical path is `path`.
    fn file(&self, path: &str) -> TcbArc<dyn FileOps> {
        TcbArc::new(InitramfsFile {
            data: self.data,
            mode: self.mode,
            mtime: self.mtime,
            ino: initramfs_ino(path),
            rdev: self.rdev,
            fifo: self.fifo.clone(),
        })
    }
}

/// What an archive entry of `mode` is (`do_name` and `do_symlink` in Linux
/// `init/initramfs.c`). The data of a symlink is its target.
fn initramfs_file_type(mode: u32) -> FileType {
    match mode & 0o170000 {
        0o040000 => FileType::Dir,
        0o120000 => FileType::Symlink,
        0o020000 => FileType::Special,
        0o060000 => FileType::Block,
        0o010000 => FileType::Fifo,
        0o140000 => FileType::Socket,
        _ => FileType::File,
    }
}

impl fmt::Debug for InitramfsEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InitramfsEntry")
            .field("name", &self.name)
            .field("len", &self.data.len())
            .finish_non_exhaustive()
    }
}

/// Read-only in-memory filesystem backed by a CPIO newc archive.
pub struct Initramfs {
    name: &'static str,
    entries: Arc<[InitramfsEntry]>,
}

impl fmt::Debug for Initramfs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Initramfs")
            .field("name", &self.name)
            .field("entries", &self.entries.len())
            .finish_non_exhaustive()
    }
}

/// Parse error surfaced from `Initramfs::from_cpio`. The discriminant
/// is non-exhaustive so additional checks can land without breaking
/// callers' match arms.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CpioError {
    /// Header magic wasn't `070701`.
    BadMagic,
    /// Archive truncated mid-header or mid-data.
    Truncated,
    /// Header field wasn't valid ASCII hex.
    BadHex,
    /// Filename wasn't valid UTF-8.
    BadName,
}

impl Initramfs {
    /// Iterate every regular-file entry as `(name, data)` pairs.
    /// `name` is the path-as-it-appeared in the archive (CPIO has
    /// no directory hierarchy beyond what's encoded in slashes).
    /// External crates use this to scoop subtrees — e.g.
    /// `narf-firmware` walks `firmware/*` entries at boot.
    pub fn iter_files(&self) -> impl Iterator<Item = (&'static str, &'static [u8])> + '_ {
        self.entries
            .iter()
            .filter(|e| (e.mode & 0o170000) == 0o100000) // S_IFREG
            .map(|e| (e.name, e.data))
    }

    /// Parse a CPIO newc archive. The slice must outlive the
    /// `Initramfs` (we borrow names + file data straight from it);
    /// `&'static [u8]` is the natural Stage-3 lifetime because the
    /// bootloader places the initramfs in identity-mapped low RAM.
    pub fn from_cpio(name: &'static str, archive: &'static [u8]) -> Result<Self, CpioError> {
        let mut entries = Vec::new();
        let mut off = 0usize;

        loop {
            // 110-byte fixed header.
            if off + 110 > archive.len() {
                return Err(CpioError::Truncated);
            }
            let hdr = &archive[off..off + 110];
            if &hdr[..6] != b"070701" {
                return Err(CpioError::BadMagic);
            }

            // Field offsets per CPIO newc layout:
            //   6:14  c_ino,    14:22 c_mode,  22:30 c_uid,    30:38 c_gid,
            //  38:46  c_nlink,  46:54 c_mtime, 54:62 c_filesize, 62:70 c_devmajor,
            //  70:78  c_devminor, 78:86 c_rdevmajor, 86:94 c_rdevminor,
            //  94:102 c_namesize, 102:110 c_check.
            let mode = parse_hex8(&hdr[14..22])?;
            let mtime = parse_hex8(&hdr[46..54])? as u64;
            let filesize = parse_hex8(&hdr[54..62])? as usize;
            let rdev = devfs::linux_makedev(parse_hex8(&hdr[78..86])?, parse_hex8(&hdr[86..94])?);
            let namesize = parse_hex8(&hdr[94..102])? as usize;

            off += 110;

            // namesize includes the trailing NUL, so it must be at least 1.
            if namesize < 1 || off + namesize > archive.len() {
                return Err(CpioError::Truncated);
            }
            // Name includes the trailing NUL — drop it before UTF-8.
            let name_bytes = &archive[off..off + namesize - 1];
            let name_str = core::str::from_utf8(name_bytes).map_err(|_| CpioError::BadName)?;

            off += namesize;
            // Pad to 4-byte boundary, measured from start of header.
            // The header starts at `off - 110 - namesize` and the
            // name follows; total bytes-since-archive-start at the
            // end of the name is `off`. Round up to 4.
            off = (off + 3) & !3;

            // TRAILER!!! sentinel ends the archive.
            if name_str == "TRAILER!!!" {
                break;
            }

            if off + filesize > archive.len() {
                return Err(CpioError::Truncated);
            }
            let data = &archive[off..off + filesize];

            // `do_header` passes over a symlink whose target is longer than
            // PATH_MAX, and data on anything but a file or a symlink.
            let kind = initramfs_file_type(mode);
            let malformed = match kind {
                FileType::File => false,
                FileType::Symlink => filesize > 4096,
                _ => filesize != 0,
            };

            // Skip "." root entries — useful when produced by
            // `find . | cpio -o -H newc`. Not an error; just no
            // observable file to expose.
            if name_str != "." && !malformed {
                entries.push(InitramfsEntry {
                    name: name_str,
                    data,
                    mode,
                    mtime,
                    rdev: match kind {
                        FileType::Special | FileType::Block => rdev,
                        _ => 0,
                    },
                    fifo: (kind == FileType::Fifo).then(fifo::FifoShared::for_inode),
                });
            }

            off += filesize;
            off = (off + 3) & !3;
        }

        Ok(Self {
            name,
            entries: entries.into(),
        })
    }
}

/// Parse exactly 8 ASCII hex digits into a u32.
fn parse_hex8(bytes: &[u8]) -> Result<u32, CpioError> {
    if bytes.len() != 8 {
        return Err(CpioError::BadHex);
    }
    let mut acc = 0u32;
    for &b in bytes {
        let v = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => return Err(CpioError::BadHex),
        };
        acc = (acc << 4) | (v as u32);
    }
    Ok(acc)
}

/// `FsInstance` impl: each root handle shares the immutable entry table.
impl FsInstance for Initramfs {
    fn root(&self) -> TcbArc<dyn DirOps> {
        TcbArc::new(InitramfsRoot {
            entries: self.entries.clone(),
        })
    }
    fn name(&self) -> &str {
        self.name
    }
    /// The unpacked initramfs is Linux's `rootfs` (`init_rootfs`).
    fn fs_type(&self) -> &str {
        "rootfs"
    }
}

struct InitramfsRoot {
    entries: Arc<[InitramfsEntry]>,
}

impl fmt::Debug for InitramfsRoot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InitramfsRoot")
            .field("entries_len", &self.entries.len())
            .finish_non_exhaustive()
    }
}

impl InitramfsRoot {
    fn entries(&self) -> &[InitramfsEntry] {
        &self.entries
    }
}

/// Strip the canonical "./" or "/" prefix a CPIO archive can
/// emit, depending on how `find` was invoked when packing.
fn canonicalize_cpio_name(raw: &str) -> &str {
    let s = raw.strip_prefix("./").unwrap_or(raw);
    s.strip_prefix('/').unwrap_or(s)
}

/// Walk every entry under `prefix` and report the immediate-child
/// names (one path component below `prefix`), deduplicated. For
/// each unique child, mark it as Dir if any deeper entry begins
/// with `prefix/child/`, else as the type of its own entry.
///
/// Used by both [`InitramfsRoot::iter`] and the nested
/// `InitramfsDir` wrapper. Without this, `ls /` was returning the
/// raw CPIO flat-namespace entries (`firmware/blah.bin`,
/// `bin/sh`, etc.) as single dirents of `/`, which looked like a
/// recursive walk to the caller.
fn collect_immediate_children<'a>(
    entries: &'a [crate::InitramfsEntry],
    prefix: &str,
) -> Vec<(String, FileType)> {
    use alloc::collections::BTreeMap;
    use alloc::string::ToString;
    let mut seen: BTreeMap<&'a str, FileType> = BTreeMap::new();
    for e in entries.iter() {
        let canon = canonicalize_cpio_name(e.name);
        let rest = if prefix.is_empty() {
            Some(canon)
        } else if canon == prefix {
            None
        } else if let Some(r) = canon.strip_prefix(prefix) {
            r.strip_prefix('/')
        } else {
            None
        };
        let rest = match rest {
            Some(r) if !r.is_empty() => r,
            _ => continue,
        };
        let (first, tail) = match rest.find('/') {
            Some(slash) => (&rest[..slash], &rest[slash + 1..]),
            None => (rest, ""),
        };
        let kind = if tail.is_empty() {
            e.file_type()
        } else {
            FileType::Dir
        };
        let known = seen.entry(first).or_insert(kind);
        if kind == FileType::Dir {
            *known = kind;
        }
    }
    seen.into_iter()
        .map(|(name, kind)| (name.to_string(), kind))
        .collect()
}

/// A subdirectory view onto the same CPIO entry table that
/// `InitramfsRoot` holds, but restricted to entries under
/// `prefix`. Returned by `InitramfsRoot::lookup_dir` and
/// `InitramfsDir::lookup_dir` so `ls /firmware` works.
struct InitramfsDir {
    entries: Arc<[crate::InitramfsEntry]>,
    prefix: String,
}

impl fmt::Debug for InitramfsDir {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InitramfsDir")
            .field("prefix", &self.prefix)
            .field("n_entries", &self.entries.len())
            .finish()
    }
}

impl InitramfsDir {
    fn child_prefix(&self, name: &str) -> String {
        if self.prefix.is_empty() {
            String::from(name)
        } else {
            let mut p = self.prefix.clone();
            p.push('/');
            p.push_str(name);
            p
        }
    }
}

impl DirOps for InitramfsDir {
    fn rcu_walkable(&self) -> bool {
        true
    }

    fn lookup(&self, name: &str) -> Option<TcbArc<dyn FileOps>> {
        let target = self.child_prefix(name);
        for e in self.entries.iter() {
            if canonicalize_cpio_name(e.name) == target {
                return Some(e.file(&target));
            }
        }
        // Synthesize virtual directory for implicit subdirectories —
        // same rationale as InitramfsRoot::lookup.
        let any_child = self.entries.iter().any(|e| {
            let canon = canonicalize_cpio_name(e.name);
            canon
                .strip_prefix(&target)
                .and_then(|r| r.strip_prefix('/'))
                .is_some()
        });
        if any_child {
            return Some(TcbArc::new(InitramfsFile {
                data: &[],
                mode: 0o040_755,
                mtime: 0,
                ino: initramfs_ino(&target),
                rdev: 0,
                fifo: None,
            }));
        }
        None
    }

    fn lookup_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move { self.lookup(name).ok_or(FsError::NotFound) })
    }

    fn lookup_dir(&self, name: &str) -> Option<TcbArc<dyn DirOps>> {
        let target = self.child_prefix(name);
        // A subdirectory exists if some entry lives UNDER `target/`, or if
        // `target` is itself an explicit CPIO directory entry.
        //
        // The second arm must check the mode. Without it any entry whose name
        // equals `target` matched — including a plain FILE — so `lookup_dir`
        // answered "yes, a directory" for a regular file. Path walking did not
        // notice, because it asks for a file at the last component. An overlay
        // does: `lower_file_async` treats "the lower has a directory by this
        // name" as "therefore not a file" and stops, so a file in an initramfs
        // lower became invisible through an overlay while resolving fine
        // directly. That is what hid /lib/modules/*.ko once the mount-target
        // fixture put an overlay over the boot initramfs.
        let any_match = self.entries.iter().any(|e| {
            let canon = canonicalize_cpio_name(e.name);
            (canon == target && (e.mode & 0o170000) == 0o040000)
                || canon
                    .strip_prefix(&target)
                    .and_then(|r| r.strip_prefix('/'))
                    .is_some()
        });
        if !any_match {
            return None;
        }
        Some(TcbArc::new(InitramfsDir {
            entries: self.entries.clone(),
            prefix: target,
        }))
    }

    fn lookup_dir_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        Box::pin(async move { self.lookup_dir(name).ok_or(FsError::NotFound) })
    }

    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        // The hierarchical view requires owned Strings (the
        // child-name extraction allocates). Return an empty
        // iterator here and let the framework call `enumerate`.
        Box::new(core::iter::empty())
    }

    fn enumerate(&self, cursor: usize, max: usize) -> Vec<(String, FileType)> {
        let all = collect_immediate_children(&self.entries, &self.prefix);
        all.into_iter().skip(cursor).take(max).collect()
    }

    fn enumerate_async<'a>(
        &'a self,
        cursor: usize,
        max: usize,
    ) -> FsFuture<'a, Vec<(String, FileType)>> {
        Box::pin(async move { Ok(self.enumerate(cursor, max)) })
    }
}

impl DirOps for InitramfsRoot {
    fn rcu_walkable(&self) -> bool {
        true
    }

    fn lookup(&self, name: &str) -> Option<TcbArc<dyn FileOps>> {
        // Match either bare name ("hello") or leading-slash-stripped
        // form ("/hello") — CPIO archives produced with `find ./` or
        // `find /` differ on the prefix; tolerating both keeps
        // archive-generation flexible.
        for e in self.entries().iter() {
            if canonicalize_cpio_name(e.name) == name {
                return Some(e.file(name));
            }
        }
        // Synthesize a virtual directory entry for implicit directories —
        // CPIO archives produced without explicit directory entries (e.g.
        // `echo -e "bin/echo" | cpio …`) still need `lookup("bin")` to
        // return something with FileType::Dir so `resolve_async` can descend
        // into the directory for paths like `/bin/echo`.
        let any_child = self.entries().iter().any(|e| {
            let canon = canonicalize_cpio_name(e.name);
            canon
                .strip_prefix(name)
                .and_then(|r| r.strip_prefix('/'))
                .is_some()
        });
        if any_child {
            // Mode 0o040755 = drwxr-xr-x (directory)
            return Some(TcbArc::new(InitramfsFile {
                data: &[],
                mode: 0o040_755,
                mtime: 0,
                ino: initramfs_ino(name),
                rdev: 0,
                fifo: None,
            }));
        }
        None
    }

    fn lookup_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move { self.lookup(name).ok_or(FsError::NotFound) })
    }

    fn lookup_dir(&self, name: &str) -> Option<TcbArc<dyn DirOps>> {
        // A subdir exists if at least one entry's canonical name starts with
        // `name/`, or is exactly `name` AND is an explicit CPIO dir entry.
        // The mode check is the operative half — see the note on
        // `InitramfsDir::lookup_dir`: without it a regular file answers
        // `lookup_dir`, which makes that file invisible underneath an overlay.
        let any_match = self.entries().iter().any(|e| {
            let canon = canonicalize_cpio_name(e.name);
            (canon == name && (e.mode & 0o170000) == 0o040000)
                || canon
                    .strip_prefix(name)
                    .and_then(|r| r.strip_prefix('/'))
                    .is_some()
        });
        if !any_match {
            return None;
        }
        Some(TcbArc::new(InitramfsDir {
            entries: self.entries.clone(),
            prefix: String::from(name),
        }))
    }

    fn lookup_dir_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        Box::pin(async move { self.lookup_dir(name).ok_or(FsError::NotFound) })
    }

    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        // Hierarchical iteration needs owned Strings; let
        // `enumerate` do the work.
        Box::new(core::iter::empty())
    }

    fn enumerate(&self, cursor: usize, max: usize) -> Vec<(String, FileType)> {
        let all = collect_immediate_children(self.entries(), "");
        all.into_iter().skip(cursor).take(max).collect()
    }

    fn enumerate_async<'a>(
        &'a self,
        cursor: usize,
        max: usize,
    ) -> FsFuture<'a, Vec<(String, FileType)>> {
        Box::pin(async move { Ok(self.enumerate(cursor, max)) })
    }
}

/// File handle into an initramfs entry.
struct InitramfsFile {
    data: &'static [u8],
    mode: u32,
    mtime: u64,
    /// `st_ino`, from the entry's canonical path — see [`initramfs_ino`].
    ino: u64,
    rdev: u64,
    fifo: Option<Arc<fifo::FifoShared>>,
}

/// The initramfs superblock's `st_dev` (Linux unpacks initramfs into rootfs,
/// one anonymous-device superblock).
static INITRAMFS_DEV: crate::inode_id::LazyAnonDev = crate::inode_id::LazyAnonDev::new();

/// Stable inode number for the initramfs entry at canonical `path`.
///
/// Linux unpacks the archive into rootfs and numbers each created inode with
/// `get_next_ino`; NARF re-creates the file object on every lookup, so the
/// number is derived from the path instead (32-bit FNV-1a, never 0 or 1 —
/// 1 is the root, `rootfs`'s first inode).
// LINUX-GAP: path-derived, so two paths could collide (~2^-32), and a
// hardlink in the archive gets its own number instead of sharing one.
fn initramfs_ino(path: &str) -> u64 {
    let mut hash: u32 = 0x811c_9dc5;
    for byte in path.bytes() {
        hash ^= u32::from(byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    if hash <= 1 {
        hash = hash.wrapping_add(2);
    }
    u64::from(hash)
}

impl fmt::Debug for InitramfsFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InitramfsFile")
            .field("len", &self.data.len())
            .finish_non_exhaustive()
    }
}

/// The page-cache generation every initramfs file reports (#681).
/// Sound as a bare constant — with no per-file component — because
/// of the identity it pairs with: `InitramfsFile::mmap_backing_identity`
/// is the address of the file's bytes inside the `'static` CPIO
/// archive. That memory is never freed or reused, and distinct
/// entries occupy disjoint spans of it, so the identity can never
/// be reissued to a different content-bearing file; the bytes behind
/// it can never change either (the archive is immutable and this
/// driver's `write` returns `ReadOnly`, `truncate` the trait
/// default `Unsupported`, and there is no create/unlink). The
/// (identity, generation) pair therefore names one immutable file
/// instance for the life of the boot.
const INITRAMFS_CACHE_GENERATION: u64 = 1;

impl FileOps for InitramfsFile {
    fn ino(&self) -> u64 {
        self.ino
    }

    /// Generic-fallback mmap opt-in (#681): initramfs content is
    /// borrowed from the static archive image and cannot change
    /// within the boot, so the constant generation never moves and
    /// pages retained through one open are reusable through any
    /// other. See [`INITRAMFS_CACHE_GENERATION`] for why a constant
    /// is sound here without a per-file component.
    fn mmap_cache_generation(&self) -> Option<u64> {
        Some(INITRAMFS_CACHE_GENERATION)
    }

    /// The shared-page cache key for this file: the address of its
    /// bytes in the `'static` archive, identical on every lookup
    /// (each lookup rebuilds this object around the same entry
    /// slice). Distinct content-bearing entries occupy disjoint
    /// archive spans, so the value is unique per file; the only
    /// files that can share a pointer are zero-length ones
    /// (including the synthesized virtual directories, which use a
    /// shared empty slice) — and a zero-length file has no pages to
    /// retain, so the alias can never key cached content.
    fn mmap_backing_identity(&self) -> usize {
        self.data.as_ptr() as usize
    }

    fn inode_attrs(&self) -> InodeAttrs {
        InodeAttrs {
            dev: INITRAMFS_DEV.get(),
            ..Default::default()
        }
    }

    fn rdev(&self) -> u64 {
        self.rdev
    }

    fn is_stream(&self) -> bool {
        self.fifo.is_some()
    }

    fn fifo_shared(&self) -> Option<Arc<fifo::FifoShared>> {
        self.fifo.clone()
    }

    /// `do_dentry_open` of a device whose number no driver has claimed, and of
    /// a socket (`no_open`), is ENXIO.
    fn open_instance_checked(&self, _write: bool) -> Result<Option<TcbArc<dyn FileOps>>, FsError> {
        match initramfs_file_type(self.mode) {
            FileType::Special | FileType::Block | FileType::Socket => Err(FsError::NoDeviceAddress),
            _ => Ok(None),
        }
    }

    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            let off = offset as usize;
            if off >= self.data.len() {
                return Ok(0); // EOF
            }
            let n = core::cmp::min(buf.len(), self.data.len() - off);
            buf[..n].copy_from_slice(&self.data[off..off + n]);
            Ok(n)
        })
    }

    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { Err(FsError::ReadOnly) })
    }

    fn stat(&self) -> Stat {
        Stat {
            size: self.data.len() as u64,
            blocks: (self.data.len() as u64).div_ceil(512),
            mode: Mode {
                file_type: initramfs_file_type(self.mode),
                perms: (self.mode & 0o777) as u16,
            },
            mtime_cycles: self.mtime,
        }
    }
}

pub fn register_initcalls() {
    use narf_init::{InitResult, Stage};
    dynamic_debug::register_initcalls();
    debugfs::register_initcalls();
    // The scheduler's load-average sampler (`calc_load_update` in Linux's
    // `sched_init`): started once the clocks are calibrated, which initcalls
    // run after. It feeds /proc/loadavg and sysinfo(2).
    narf_init::register(Stage::Core, "loadavg-sampler", || {
        narf_scheduler::loadavg::start();
        InitResult::Ok
    });
    // Pressure stall averages (`psi_avgs_work`): every two seconds once
    // workqueues run. A no-op without PSI accounting. `psi=` on the command
    // line switches accounting first (Linux `psi_setup`, `kstrtobool`).
    narf_init::register(Stage::Core, "psi-averages", || {
        if let Some(on) = narf_boot::args()
            .value("psi")
            .and_then(procfs::pressure::parse_psi_param)
        {
            narf_scheduler::psi::set_enabled(on);
        }
        narf_scheduler::psi::start();
        InitResult::Ok
    });
    // The NTP discipline's per-second step (`second_overflow()`): narf-time
    // sits below narf-init, so its timer is started here too, once the
    // clocks are calibrated. It serves adjtimex(2) and the SNTP client.
    narf_init::register(Stage::Core, "ntp-second-timer", || {
        narf_time::ntp::start_second_timer();
        InitResult::Ok
    });
    narf_init::register(Stage::Fs, "devfs-mount", || {
        mount_devfs_default();
        InitResult::Ok
    });
    // POSIX shm: mount an empty memfs at /dev/shm so shm_open just
    // becomes open("/dev/shm/<name>", flags). Sized for typical
    // C++ std::shared_memory + lock-free queue scratch — grows on
    // demand.
    narf_init::register(Stage::Fs, "devshm-mount", || {
        let auth = bootstrap_mount_authority();
        let _ = registry().mount(&auth, "/dev/shm", MemFs::new("shm"));
        // /tmp is also POSIX-required (mkstemp, std::tmpfile).
        let _ = registry().mount(&auth, "/tmp", MemFs::new("tmp"));
        InitResult::Ok
    });
    // /proc — synthetic per-process and system-wide read-only views.
    // /sys — kobject hierarchy; replaces the old empty MemFs stub with
    //         the real SysFs and pre-populates block/net/kernel subtrees.
    narf_init::register(Stage::Fs, "procfs-mount", || {
        let auth = bootstrap_mount_authority();
        let _ = registry().mount(&auth, "/proc", procfs::view::ProcFsOf::new(None));
        let _ = registry().mount_arc(&auth, "/sys", sysfs::SysFs::for_mount(0));
        sysfs::populate_all();
        // Populate the system-wide `/proc/sys/{fs,kernel,vm,net}/*` sysctl
        // keys and the `/proc/{stat,vmstat,…}` aggregate views. Without
        // this a reader of e.g. `/proc/sys/fs/file-max` or
        // `/proc/sys/net/ipv4/conf/default/forwarding` sees ENOENT.
        procfs::sys_fs::register_all();
        procfs::sys_kernel::register_all();
        procfs::sys_vm::register_all();
        procfs::sys_net::register_all();
        procfs::sys_crypto::register_all();
        procfs::aggregate::register_all();
        procfs::irq::init();
        procfs::kallsyms::register_all();
        procfs::stubs::register_all();
        procfs::bus::register_bus_proc();
        InitResult::Ok
    });

    // Save the log over a panic in EFI variables, once the runtime services
    // and /sys/module are there.
    narf_init::register(Stage::Device, "pstore", || {
        pstore::register();
        InitResult::Ok
    });

    // /sys/fs/cgroup — cgroup-v2 unified hierarchy. Mounted as an
    // independent prefix; `resolve_absolute` longest-prefix matching
    // routes /sys/fs/cgroup/* here and other /sys/* to sysfs, so this
    // does not require sysfs (linux-compat) to be present.
    #[cfg(feature = "cgroup")]
    narf_init::register(Stage::Fs, "cgroupfs-mount", || {
        cgroupfs::register_builtin_controllers();
        let auth = bootstrap_mount_authority();
        let _ = registry().mount(&auth, "/sys/fs/cgroup", cgroupfs::CgroupFs::new());
        InitResult::Ok
    });

    // /proc/pressure/{cpu,memory,io} — system-wide PSI. Needs procfs
    // (linux-compat) to register.
    #[cfg(feature = "cgroup-psi")]
    narf_init::register(Stage::Fs, "proc-pressure", || {
        use cgroupfs::psi::Resource;
        procfs::register_proc(
            "pressure/cpu",
            alloc::sync::Arc::new(PressureFile(Resource::Cpu)),
        );
        procfs::register_proc(
            "pressure/memory",
            alloc::sync::Arc::new(PressureFile(Resource::Memory)),
        );
        procfs::register_proc(
            "pressure/io",
            alloc::sync::Arc::new(PressureFile(Resource::Io)),
        );
        InitResult::Ok
    });
}

/// `/proc/pressure/<axis>` backing — system-wide PSI, delegating to the
/// cgroup PSI renderer.
#[cfg(feature = "cgroup-psi")]
#[derive(Debug)]
struct PressureFile(cgroupfs::psi::Resource);

#[cfg(feature = "cgroup-psi")]
impl procfs::ProcFile for PressureFile {
    fn read(&self) -> alloc::vec::Vec<u8> {
        cgroupfs::psi::proc_pressure(self.0)
    }
}

/// Stage 3 placeholder for a virtiofs mount. Stage 4 wires the DAX
/// shared-region protocol (FUSE-over-virtio plus a host-shared
/// memory window mapped through `io/`'s coherent allocator) — at that
/// point this struct grows real fields (FUSE session id, DAX window
/// caps, queue refs) and the `unimplemented!()` ops below get real
/// bodies.
///
/// Kept in-tree at Stage 3 so the registry's `mount` API can already
/// take a virtiofs FS without churning when Stage 4 lands.
#[derive(Debug)]
pub struct VirtiofsMount {
    name: &'static str,
}

impl VirtiofsMount {
    pub fn new(name: &'static str) -> Self {
        Self { name }
    }
}

impl FsInstance for VirtiofsMount {
    fn root(&self) -> TcbArc<dyn DirOps> {
        TcbArc::new(VirtiofsRoot)
    }
    fn name(&self) -> &str {
        self.name
    }
    fn fs_type(&self) -> &str {
        "virtiofs"
    }
}

#[derive(Debug)]
struct VirtiofsRoot;

// Stage-3 placeholder. The FUSE/DAX transport that backs virtiofs is
// Stage-4 work; until then the root looks like an empty, read-only
// directory rather than panicking on access. The `*_async` variants
// inherit the trait default of `FsError::Unsupported`, which is the
// correct shape for a callable-but-unbacked filesystem.
impl DirOps for VirtiofsRoot {
    fn lookup(&self, _name: &str) -> Option<TcbArc<dyn FileOps>> {
        None
    }

    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        Box::new(core::iter::empty())
    }

    fn enumerate(&self, _cursor: usize, _max: usize) -> Vec<(String, FileType)> {
        Vec::new()
    }
}
