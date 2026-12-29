// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Module-backed filesystem types: the kernel half of the `narf_fs_*`
//! exports (issue #2952, G13 phase 1).
//!
//! A loadable filesystem driver registers one type with [`register`]
//! (Linux `register_filesystem`, `fs/filesystems.c:99`). The type joins
//! the ordinary VFS catalog (`narf_filesystem::fs_registry`), so
//! `mount(2)`/`fsopen` and `/proc/filesystems` reach it like a built-in
//! type; only the constructor differs. The catalog constructor is the
//! single kernel trampoline [`module_fs_init`], which dispatches by
//! type name to the registration record here and runs the module's
//! mount callback through the module call gate. The returned instance
//! is wrapped in [`ModuleFsInstance`], a kernel-side `FsInstance`
//! adapter forwarding the superblock-level operations (statfs,
//! syncfs, remount, kill) through the gate — the `ModuleDisk` pattern
//! from `module_block.rs`, one subsystem over.
//!
//! Phase 1 serves superblock operations only: the adapter's root
//! directory is empty, so a phase-1 mount can be listed, statfs'd,
//! synced, remounted and unmounted, but cannot serve paths.
//!
//! Phase 2a (this slice, issue #3978 item 1) adds the read-only node
//! table: a type registered through `narf_fs_register2` also supplies
//! `lookup`/`readdir`/`read` callbacks over opaque module-minted node
//! handles, and the kernel adapter ([`ModuleFsNode`]) serves paths,
//! directory listings and file/symlink reads through them. Writes and
//! namespace mutation are NOT in this slice: they refuse honestly
//! (`-EROFS` on a read-only type, `FsError::Unsupported` otherwise)
//! rather than pretending. A type registered through the phase-1
//! export keeps the empty root exactly as before. No working
//! filesystem `.ko` is claimed until a consumer registers node ops
//! and an end-to-end fixture mounts it.
//!
//! ## Argument shape
//!
//! The design record proposed a `repr(C)` ops struct
//! (`*const NarfFsTypeOps`). That is NOT used, for the reason
//! `kabi_cpufreq.rs` records: the in-tree KABI rule is flat C
//! arguments, one per field, so the signature CRC covers every field
//! instead of only a struct's name. The five callbacks cross as five
//! flat `usize` addresses, the mount parameters cross as flat
//! arguments to the mount callback, and `statfs` reports through a
//! flat `[u64; 8]` out-array whose slots are named below.
//!
//! ## Refcounting (Linux `s_type->owner`)
//!
//! Mount construction takes one long-lived reference on the owning
//! module ([`crate::pin_module`], the state-checked try-get: it fails
//! unless the module is `Live`, Linux `try_module_get`,
//! `kernel/module/main.c:947`) and the instance holds it until it is
//! dropped, after the unmount callback has run. While any instance
//! lives, `delete_module` therefore fails `-EBUSY` at `invoke_exit`
//! and nothing changes — the module stays loaded and registered,
//! exactly as Linux `rmmod` fails while a filesystem is mounted
//! (superblock ref taken in `sget_fc`, `fs/super.c:875`, dropped in
//! `put_super`, `fs/super.c:427`). The mount-attachment pin the VFS
//! already takes via `FsInstance::owner_module` is a second,
//! independent hold; this one covers the instance between
//! construction and attach, and after the last attachment goes.
//! Unregistration is separate, as in Linux: it removes the name from
//! the catalog and live instances keep their copied ops and keep
//! working.
//!
//! ## Block-device consumer handles
//!
//! A module filesystem cannot touch the block registry, so it opens
//! its device by name through [`blk_open`] and moves data with
//! [`blk_read`]/[`blk_write`]/[`blk_flush`] — mediated copies into
//! and out of module memory, bounded at 1 MiB per call like
//! `module_block::MAX_REQUEST_BYTES`. Handles are opaque, per-owner,
//! and checked on every use. The module closes them in its unmount
//! callback; [`retire_owner`] is the backstop.
//!
//! Phase 2b (`narf_fs_register3`, issue #3978) adds the mutation
//! table: `write`/`truncate`/`create`/`unlink`/`rename`/`symlink`
//! plus `getattr` (stat refresh), `setattr` (perms/owners) and a
//! per-file `fsync`, admitted as a coherent shape by
//! `fs_cabi_file_ops::admit_file_ops` (write without truncate, or
//! create without unlink, is refused at registration, not at first
//! use). A read-only-flagged type may not register mutation ops.
//! Types without the table keep the phase-2a refusals exactly.
//!
//! Root filesystems stay built-in: a module type has no root factory
//! and is never a root candidate. Mount-time `fs-<name>` autoload
//! (Linux `request_module` in `get_fs_type`, `fs/filesystems.c:400`)
//! lives in `crate::request_fs_module`: an explicit-name mount or
//! `fsopen` of an unregistered type loads the staged `.ko` first;
//! the root mount path never calls it, so root never autoloads.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_block::registry::{BlockDeviceSync, BlockIoError};
use narf_filesystem::{
    DirEntry, DirOps, FileOps, FileSystemType, FileType, FsError, FsFuture, FsInstance, FsStat,
    Mode, MountRequest, Stat,
};
use narf_lib::sync::IrqSafeSpinLock;

/// The type requires a block-device source (Linux `FS_REQUIRES_DEV`).
pub const FLAG_REQUIRES_DEV: u32 = 1 << 0;
/// Every mount of the type is read-only (Linux `SB_RDONLY` set by
/// `fill_super` unconditionally, e.g. isofs).
pub const FLAG_READ_ONLY: u32 = 1 << 1;
const KNOWN_FLAGS: u32 = FLAG_REQUIRES_DEV | FLAG_READ_ONLY;

/// Longest filesystem type name (`iso9660`, `fuse.portal` is a subtype
/// and not registrable here; a `.` in the name is refused, as Linux
/// `BUG_ON`s it in `register_filesystem`).
pub const MAX_NAME: usize = 31;
/// Types one module may register (exfat/minix/iso9660/udf are one each;
/// this bounds a runaway registrant, it is not a Linux limit).
pub const MAX_TYPES_PER_OWNER: usize = 8;
/// Block handles one module may hold open.
pub const MAX_BLK_HANDLES_PER_OWNER: usize = 16;
/// Largest single consumer transfer, mirroring
/// `module_block::MAX_REQUEST_BYTES`.
pub const MAX_TRANSFER_BYTES: usize = 1 << 20;

/// `statfs` out-array slots. The callback writes all eight.
pub const STAT_BLOCK_SIZE: usize = 0;
pub const STAT_BLOCKS: usize = 1;
pub const STAT_BLOCKS_FREE: usize = 2;
pub const STAT_BLOCKS_AVAIL: usize = 3;
pub const STAT_FILES: usize = 4;
pub const STAT_FILES_FREE: usize = 5;
pub const STAT_NAME_LEN: usize = 6;
pub const STAT_FRAGMENT_SIZE: usize = 7;
/// Slots in the `statfs` out-array.
pub const STAT_SLOTS: usize = 8;

/// Node kind: regular file. The values are Linux `d_type`
/// (`include/uapi/linux/dirent.h`: `DT_REG` 8, `DT_DIR` 4,
/// `DT_LNK` 10), so a module ported from a Linux filesystem reports
/// the kind it already computes for `dir_emit`.
pub const NODE_REG: u32 = 8;
/// Node kind: directory (Linux `DT_DIR`).
pub const NODE_DIR: u32 = 4;
/// Node kind: symlink (Linux `DT_LNK`); `read` returns the target,
/// which is how the VFS walk consumes a link node.
pub const NODE_LNK: u32 = 10;
/// Longest node name the kernel accepts from `readdir`
/// (Linux `NAME_MAX`, `include/uapi/linux/limits.h`).
pub const MAX_NODE_NAME: usize = 255;
/// Bound on one `enumerate` walk over the module's readdir cursor,
/// so a cursor that never ends cannot spin the kernel forever.
pub const MAX_READDIR_WALK: usize = 65_536;

const EIO: i32 = -5;
const ENOENT: i32 = -2;
const ENODEV: i32 = -19;
const EINVAL: i32 = -22;
const EBUSY: i32 = -16;
const ENOSPC: i32 = -28;
const EROFS: i32 = -30;

/// Mount callback. Receives the whole mount request flattened (Linux
/// `.init_fs_context` + `.get_tree` fused, because NARF's mount is
/// one-shot); `source`/`options` name kernel bytes valid for the call
/// only. On success writes a module-minted instance handle to
/// `*out_instance` and returns 0; on failure returns a negative errno
/// and writes nothing.
pub type MountFn = extern "C" fn(
    source: *const u8,
    source_len: usize,
    options: *const u8,
    options_len: usize,
    uid: u32,
    gid: u32,
    umask: u16,
    read_only: u8,
    out_instance: *mut u64,
) -> i32;
/// Unmount callback (Linux `.kill_sb`): tear the instance down. The
/// return value is advisory — a non-zero return is logged and the
/// destroy proceeds, as `kill_sb` has no error return.
pub type UnmountFn = extern "C" fn(instance: u64) -> i32;
/// Statfs callback: fill the [`STAT_SLOTS`] `u64` slots at `out`.
pub type StatfsFn = extern "C" fn(instance: u64, out: *mut u64) -> i32;
/// Syncfs callback (Linux `s_op->sync_fs`).
pub type SyncfsFn = extern "C" fn(instance: u64) -> i32;
/// Remount callback (Linux `s_op->remount_fs`); `options` names
/// kernel bytes valid for the call only.
pub type RemountFn = extern "C" fn(instance: u64, options: *const u8, options_len: usize) -> i32;

/// Phase-2a lookup callback (Linux `i_op->lookup`). `parent` is a
/// node handle previously minted by this module for this instance;
/// `parent == 0` with an empty `name` asks for the root node, which
/// the kernel resolves once at mount time and refuses the mount if
/// it is not a directory. On success writes the child handle, its
/// [`NODE_REG`]/[`NODE_DIR`]/[`NODE_LNK`] kind, inode number, size,
/// permission bits (low 12) and owner ids, and returns 0. Absence is
/// `-ENOENT`; any other negative errno is propagated, never
/// collapsed into absence. Each successful lookup mints one
/// reference the kernel drops through `release` (when supplied).
#[allow(clippy::type_complexity)]
pub type LookupFn = extern "C" fn(
    instance: u64,
    parent: u64,
    name: *const u8,
    name_len: usize,
    out_node: *mut u64,
    out_kind: *mut u32,
    out_ino: *mut u64,
    out_size: *mut u64,
    out_perms: *mut u32,
    out_uid: *mut u32,
    out_gid: *mut u32,
) -> i32;
/// Phase-2a readdir callback (Linux `f_op->iterate_shared`, one
/// `dir_emit` per call). `cursor` is the module's own cookie: 0
/// starts the listing, each success writes the entry name (at most
/// [`MAX_NODE_NAME`] bytes, no `/`, not `.`/`..` — the VFS emits the
/// dots), its kind and inode number, plus the cookie that resumes
/// after it. End of listing is `-ENOENT`. The cookie must advance:
/// returning the same cookie it was called with is refused `-EIO`
/// by the kernel adapter rather than looping.
#[allow(clippy::type_complexity)]
pub type ReaddirFn = extern "C" fn(
    instance: u64,
    dir: u64,
    cursor: u64,
    name_buf: *mut u8,
    name_cap: usize,
    out_name_len: *mut usize,
    out_kind: *mut u32,
    out_ino: *mut u64,
    out_next: *mut u64,
) -> i32;
/// Phase-2a read callback (Linux `f_op->read_iter`, regular files
/// and symlink targets). Writes at most `len` bytes at `offset`
/// into kernel memory and the count to `*out_read`; a short count
/// is EOF, as the VFS expects. Returning more than `len` is a
/// contract violation the adapter refuses `-EIO`.
pub type NodeReadFn = extern "C" fn(
    instance: u64,
    node: u64,
    offset: u64,
    buf: *mut u8,
    len: usize,
    out_read: *mut usize,
) -> i32;
/// Phase-2a node release callback (Linux `iput`): one reference
/// minted by `lookup` is dropped. Optional — without it handles
/// must be stable values (e.g. inode numbers) the module can
/// re-derive, because the kernel will look the same node up again
/// and never tell the module it let go. The root reference is
/// released once, before the unmount callback. A release may
/// arrive after `kill_sb` for a node that outlived its mount; the
/// module must tolerate that (return an error, which is ignored).
pub type NodeReleaseFn = extern "C" fn(instance: u64, node: u64) -> i32;

/// The phase-2a node callbacks. `lookup`/`readdir`/`read` are
/// required as a set — a type that can look names up but not read
/// them would serve a namespace of unreadable files, which is a
/// fake datapath; registration refuses a partial set `-EINVAL`.
#[derive(Clone, Copy, Debug)]
pub struct NodeOps {
    pub lookup: LookupFn,
    pub readdir: ReaddirFn,
    pub read: NodeReadFn,
    pub release: Option<NodeReleaseFn>,
}

/// Phase-2b write callback (Linux `f_op->write_iter`): writes at
/// most `len` bytes from kernel memory at `offset`, count to
/// `*out_written`; more than `len` is refused `-EIO` kernel-side.
pub type NodeWriteFn = extern "C" fn(
    instance: u64,
    node: u64,
    offset: u64,
    buf: *const u8,
    len: usize,
    out_written: *mut usize,
) -> i32;
/// Phase-2b truncate callback (Linux `i_op->setattr` size half):
/// resize to exactly `len`, zero-filling growth.
pub type NodeTruncateFn = extern "C" fn(instance: u64, node: u64, len: u64) -> i32;
/// Phase-2b create callback (Linux `i_op->create`/`mkdir`): `kind`
/// is [`NODE_REG`] or [`NODE_DIR`]; on success the name must be
/// lookup-visible in `parent` (the adapter resolves the new node
/// through `lookup`, so no second node-info shape crosses).
pub type NodeCreateFn = extern "C" fn(
    instance: u64,
    parent: u64,
    name: *const u8,
    name_len: usize,
    kind: u32,
    perms: u32,
) -> i32;
/// Phase-2b unlink callback (Linux `i_op->unlink`/`rmdir`):
/// `is_dir` distinguishes the two; removing a non-empty directory
/// is the module's `-ENOTEMPTY` to report.
pub type NodeUnlinkFn =
    extern "C" fn(instance: u64, parent: u64, name: *const u8, name_len: usize, is_dir: u8) -> i32;
/// Phase-2b rename callback (Linux `i_op->rename`, same-directory
/// form the VFS adapter exposes).
pub type NodeRenameFn = extern "C" fn(
    instance: u64,
    parent: u64,
    old_name: *const u8,
    old_len: usize,
    new_name: *const u8,
    new_len: usize,
) -> i32;
/// Phase-2b symlink callback (Linux `i_op->symlink`); the new name
/// must be lookup-visible afterwards, as with create.
pub type NodeSymlinkFn = extern "C" fn(
    instance: u64,
    parent: u64,
    name: *const u8,
    name_len: usize,
    target: *const u8,
    target_len: usize,
) -> i32;
/// Phase-2b getattr callback (Linux `i_op->getattr`): refresh the
/// lookup-time cached size/perms/owners.
pub type NodeGetattrFn = extern "C" fn(
    instance: u64,
    node: u64,
    out_size: *mut u64,
    out_perms: *mut u32,
    out_uid: *mut u32,
    out_gid: *mut u32,
) -> i32;
/// Phase-2b setattr callback: `what` bit 0 = perms (low 12 bits),
/// bit 1 = uid/gid. Unset halves are ignored by the module.
pub type NodeSetattrFn =
    extern "C" fn(instance: u64, node: u64, what: u32, perms: u32, uid: u32, gid: u32) -> i32;
/// Phase-2b per-file fsync callback (Linux `f_op->fsync`);
/// `data_only` is fdatasync. Absent on a writable type, the
/// adapter forwards to `syncfs` rather than faking durability.
pub type NodeFsyncFn = extern "C" fn(instance: u64, node: u64, data_only: u8) -> i32;

/// The phase-2b mutation callbacks. Every field is optional, but
/// the set must be coherent (`fs_cabi_file_ops` admission): write
/// requires truncate, create requires unlink, rename requires
/// create+unlink. Registration refuses an incoherent set `-EINVAL`.
#[derive(Clone, Copy, Debug, Default)]
pub struct MutOps {
    pub write: Option<NodeWriteFn>,
    pub truncate: Option<NodeTruncateFn>,
    pub create: Option<NodeCreateFn>,
    pub unlink: Option<NodeUnlinkFn>,
    pub rename: Option<NodeRenameFn>,
    pub symlink: Option<NodeSymlinkFn>,
    pub getattr: Option<NodeGetattrFn>,
    pub setattr: Option<NodeSetattrFn>,
    pub fsync: Option<NodeFsyncFn>,
}

impl MutOps {
    fn shape(&self) -> crate::fs_cabi_file_ops::FileOpsShape {
        crate::fs_cabi_file_ops::FileOpsShape {
            read: true,
            write: self.write.is_some(),
            truncate: self.truncate.is_some(),
            fsync: self.fsync.is_some(),
            mmap: false,
            readdir: true,
            create: self.create.is_some(),
            unlink: self.unlink.is_some(),
            rename: self.rename.is_some(),
            mkdir: self.create.is_some(),
        }
    }
}

/// The callbacks a module registers a type with, copied at
/// registration. `mount`/`unmount` are required; the rest are
/// optional (`None` = not implemented). `nodes: None` is the
/// phase-1 shape: superblock ops only, empty root.
#[derive(Clone, Copy, Debug)]
pub struct FsOps {
    pub mount: MountFn,
    pub unmount: UnmountFn,
    pub statfs: Option<StatfsFn>,
    pub syncfs: Option<SyncfsFn>,
    pub remount: Option<RemountFn>,
    pub nodes: Option<NodeOps>,
    /// Phase-2b mutation table; `None` is the phase-2a read-only
    /// serving shape.
    pub mut_ops: Option<MutOps>,
}

/// One registered module filesystem type. The name and ops are
/// kernel-owned copies: module `.rodata` is unmapped on unload, so
/// nothing kernel-side may borrow it. Instances hold an `Arc` to the
/// record, so unregistration cannot free the ops under a live mount.
#[derive(Debug)]
struct FsTypeEntry {
    owner: u64,
    name: &'static str,
    flags: u32,
    ops: FsOps,
}

static TYPES: IrqSafeSpinLock<
    narf_lib::tcb_arena::TcbVec<narf_lib::tcb_arena::TcbArc<FsTypeEntry>>,
> = IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());
/// Interned type names. The VFS catalog keys on `&'static str`;
/// reusing the leaked string keeps load/unload cycles from leaking
/// more (the `module_block` names table, same reason).
static NAMES: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<&'static str>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());
/// Owners of live instances, one entry per instance. Kept apart from
/// `TYPES` because an unregistered type's instances still count.
static LIVE_INSTANCES: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<u64>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

fn intern(name: &str) -> &'static str {
    let mut names = NAMES.lock();
    if let Some(existing) = names.iter().find(|n| **n == name) {
        return existing;
    }
    let leaked: &'static str = crate::leak_tcb_str(name);
    names.push(leaked);
    leaked
}

fn valid_name(name: &[u8]) -> Option<&str> {
    if name.is_empty() || name.len() > MAX_NAME {
        return None;
    }
    // Linux type names are lowercase alphanumerics plus `_`/`-`
    // (`ext4`, `iso9660`, `9p`, `fuse`); a `.` would collide with the
    // subtype separator and is refused.
    if !name
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-')
    {
        return None;
    }
    core::str::from_utf8(name).ok()
}

/// Register `owner`'s filesystem type `name`. Returns `0`, `-EINVAL`
/// for a malformed name or unknown flag bits, `-ENOSPC` past
/// [`MAX_TYPES_PER_OWNER`], and `-EBUSY` when the name is already
/// registered — built-in or module. A module type never replaces an
/// existing type: shadowing a built-in (`ext4` from a `.ko`) is
/// exactly what the no-replace rule exists to refuse.
pub fn register(owner: u64, name: &[u8], flags: u32, ops: FsOps) -> i32 {
    let Some(name) = valid_name(name) else {
        return EINVAL;
    };
    if flags & !KNOWN_FLAGS != 0 {
        return EINVAL;
    }
    if let Some(mut_ops) = ops.mut_ops {
        // Mutation without node serving, on a read-only type, or
        // as an incoherent set is a fake datapath: refuse it at
        // registration (phase 2b admission, #3978).
        if ops.nodes.is_none() || flags & FLAG_READ_ONLY != 0 {
            return EINVAL;
        }
        if crate::fs_cabi_file_ops::admit_file_ops(mut_ops.shape(), false).is_err() {
            return EINVAL;
        }
    }
    let entry = {
        let mut types = TYPES.lock();
        if types.iter().filter(|t| t.owner == owner).count() >= MAX_TYPES_PER_OWNER {
            return ENOSPC;
        }
        if types.iter().any(|t| t.name == name) {
            return EBUSY;
        }
        let entry = narf_lib::tcb_arena::TcbArc::new(FsTypeEntry {
            owner,
            name: intern(name),
            flags,
            ops,
        });
        types.push(entry.clone());
        entry
    };
    // Publish into the VFS catalog without replacing: the catalog is
    // the authority on built-in names, and a name it already holds
    // (a built-in type, or a race this registry did not see) refuses
    // the registration. Roll the record back out on refusal so the
    // two registries never disagree about a live name.
    let mut descriptor = FileSystemType::new(entry.name, module_fs_init);
    descriptor.requires_device = flags & FLAG_REQUIRES_DEV != 0;
    if !narf_filesystem::try_register_fs_type(descriptor) {
        TYPES
            .lock()
            .retain(|t| !narf_lib::tcb_arena::TcbArc::ptr_eq(t, &entry));
        return EBUSY;
    }
    0
}

/// Unregister `owner`'s type `name` (Linux
/// `unregister_filesystem`, `fs/filesystems.c:129`). Removes the name
/// from the catalog; live instances keep their ops copy and keep
/// working. Returns `0`, or `-ENODEV` when this module has no such
/// registration — another module's type cannot be unregistered here.
pub fn unregister(owner: u64, name: &[u8]) -> i32 {
    let Some(name) = valid_name(name) else {
        return EINVAL;
    };
    let removed = {
        let mut types = TYPES.lock();
        let Some(pos) = types
            .iter()
            .position(|t| t.owner == owner && t.name == name)
        else {
            return ENODEV;
        };
        types.remove(pos)
    };
    // Only remove the catalog entry if it is still this type's
    // trampoline: a built-in that re-registered the name after us
    // (built-ins replace) must not be unregistered from under itself.
    narf_filesystem::unregister_fs_type_if(removed.name, module_fs_init);
    0
}

/// Loader backstop, run on unload (and init-failure unwind) after
/// `invoke_exit`, alongside `module_block::retire_owner`: unregister
/// any types the module's exit failed to unregister, and close any
/// block handles it left open. A dangling ops address on the mount
/// path would be a fatal fault once the text is unmapped, so this is
/// not optional. Live instances at this point mean a refcount bug —
/// `invoke_exit` required a zero count and every instance holds one
/// — so the count is logged loudly and cannot be repaired here.
pub fn retire_owner(owner: u64) {
    let names: Vec<&'static str> = TYPES
        .lock()
        .iter()
        .filter(|t| t.owner == owner)
        .map(|t| t.name)
        .collect();
    for name in names {
        let _ = unregister(owner, name.as_bytes());
    }
    BLK_HANDLES.lock().retain(|h| h.owner != owner);
    let live = mounts_for_owner(owner);
    if live != 0 {
        use core::fmt::Write as _;
        let _ = writeln!(
            narf_console::Writer,
            "  modules: filesystem owner {owner} retired with {live} live instance(s)"
        );
    }
}

/// Live module-filesystem instances owned by `owner` (mounted or
/// detaching).
pub fn mounts_for_owner(owner: u64) -> usize {
    LIVE_INSTANCES
        .lock()
        .iter()
        .filter(|o| **o == owner)
        .count()
}

/// Types `owner` has registered (test introspection).
pub fn __type_count_for_test(owner: u64) -> usize {
    TYPES.lock().iter().filter(|t| t.owner == owner).count()
}

/// The catalog constructor for every module type. Dispatches by the
/// request's type name to the registration record; the record — not
/// the catalog copy — carries the owner and ops, so an unregistered
/// type fails here even if a stale descriptor was looked up first.
fn module_fs_init(request: &MountRequest<'_>) -> Result<TcbArc<dyn FsInstance>, FsError> {
    let entry = TYPES
        .lock()
        .iter()
        .find(|t| t.name == request.fs_type)
        .cloned()
        .ok_or(FsError::NoDevice)?;
    mount(&entry, request)
}

/// Run the module's mount callback through the gate and wrap the
/// instance it mints. The owner reference is taken before the
/// callback (Linux `try_module_get` in `__get_fs_type`) and
/// transfers to the instance on success; on failure it is dropped
/// and no instance is left behind.
fn mount(
    entry: &narf_lib::tcb_arena::TcbArc<FsTypeEntry>,
    request: &MountRequest<'_>,
) -> Result<TcbArc<dyn FsInstance>, FsError> {
    let owner = entry.owner;
    let pinned = owner != crate::symbols::KERNEL_MODULE_ID.0;
    if pinned && !crate::pin_module(crate::symbols::ModuleId(owner)) {
        // Mid-load or mid-unload: the mount fails rather than blocks,
        // and the caller retries after the load completes.
        return Err(FsError::Busy);
    }
    let mut instance: u64 = 0;
    let mount_fn = entry.ops.mount;
    let source = request.source;
    let options = request.options;
    let (uid, gid, umask) = (request.uid, request.gid, request.umask);
    let read_only = u8::from(request.read_only || entry.flags & FLAG_READ_ONLY != 0);
    let out = &mut instance as *mut u64;
    let rc = crate::call_in_module_context(owner, || {
        mount_fn(
            source.as_ptr(),
            source.len(),
            options.as_ptr(),
            options.len(),
            uid,
            gid,
            umask,
            read_only,
            out,
        )
    });
    if rc != 0 {
        if pinned {
            crate::unpin_module(crate::symbols::ModuleId(owner));
        }
        return Err(errno_to_fs(rc));
    }
    // Phase 2a: resolve the root node now, while failure can still
    // refuse the mount honestly. A node-ops type whose root lookup
    // fails or answers a non-directory must not mount as a phase-1
    // empty root — that would silently serve the wrong namespace.
    let root = match entry.ops.nodes {
        None => None,
        Some(nodes) => match call_lookup(entry, instance, nodes, 0, b"") {
            Ok(info) if info.kind == FileType::Dir => Some(info),
            Ok(info) => {
                release_node(entry, instance, info.node);
                let unmount = entry.ops.unmount;
                let _ = crate::call_in_module_context(owner, || unmount(instance));
                if pinned {
                    crate::unpin_module(crate::symbols::ModuleId(owner));
                }
                return Err(FsError::InvalidData);
            }
            Err(err) => {
                let unmount = entry.ops.unmount;
                let _ = crate::call_in_module_context(owner, || unmount(instance));
                if pinned {
                    crate::unpin_module(crate::symbols::ModuleId(owner));
                }
                return Err(err);
            }
        },
    };
    LIVE_INSTANCES.lock().push(owner);
    Ok(TcbArc::new(ModuleFsInstance {
        entry: entry.clone(),
        instance,
        root,
        pinned,
        killed: AtomicBool::new(false),
    }))
}

/// One node as the module reported it at lookup time. Cached in the
/// kernel wrapper: `stat` is synchronous in the VFS, so size/perms/
/// owners are the lookup-time values (a phase-2b `getattr` callback
/// is what refreshes them; until then a file that grows under a
/// live wrapper stats stale, exactly as a cached inode would).
#[derive(Clone, Copy, Debug)]
struct NodeInfo {
    node: u64,
    kind: FileType,
    ino: u64,
    size: u64,
    perms: u16,
    uid: u32,
    gid: u32,
}

fn kind_to_file_type(kind: u32) -> Option<FileType> {
    match kind {
        NODE_REG => Some(FileType::File),
        NODE_DIR => Some(FileType::Dir),
        NODE_LNK => Some(FileType::Symlink),
        _ => None,
    }
}

/// Run the lookup callback through the gate and validate what it
/// wrote. An unknown kind is `-EIO` (the module answered nonsense),
/// and the minted reference is released before returning it.
fn call_lookup(
    entry: &FsTypeEntry,
    instance: u64,
    nodes: NodeOps,
    parent: u64,
    name: &[u8],
) -> Result<NodeInfo, FsError> {
    let (mut node, mut kind, mut ino, mut size) = (0u64, 0u32, 0u64, 0u64);
    let (mut perms, mut uid, mut gid) = (0u32, 0u32, 0u32);
    let lookup = nodes.lookup;
    let (out_node, out_kind, out_ino, out_size) = (
        &mut node as *mut u64,
        &mut kind as *mut u32,
        &mut ino as *mut u64,
        &mut size as *mut u64,
    );
    let (out_perms, out_uid, out_gid) = (
        &mut perms as *mut u32,
        &mut uid as *mut u32,
        &mut gid as *mut u32,
    );
    let rc = crate::call_in_module_context(entry.owner, || {
        lookup(
            instance,
            parent,
            name.as_ptr(),
            name.len(),
            out_node,
            out_kind,
            out_ino,
            out_size,
            out_perms,
            out_uid,
            out_gid,
        )
    });
    if rc != 0 {
        return Err(errno_to_fs(rc));
    }
    let Some(kind) = kind_to_file_type(kind) else {
        release_node(entry, instance, node);
        return Err(FsError::Io(narf_block::BlockError::IOError));
    };
    Ok(NodeInfo {
        node,
        kind,
        ino,
        size,
        perms: (perms & 0o7777) as u16,
        uid,
        gid,
    })
}

/// Drop one lookup-minted reference, if the type supplied a release
/// callback. Errors are ignored: the kernel has already let go.
fn release_node(entry: &FsTypeEntry, instance: u64, node: u64) {
    if let Some(release) = entry.ops.nodes.and_then(|n| n.release) {
        let _ = crate::call_in_module_context(entry.owner, || release(instance, node));
    }
}

fn errno_to_fs(rc: i32) -> FsError {
    match rc {
        ENOENT => FsError::NotFound,
        ENODEV => FsError::NoDevice,
        EINVAL => FsError::InvalidData,
        EBUSY => FsError::Busy,
        EROFS => FsError::ReadOnly,
        ENOSPC => FsError::NoSpace,
        -17 => FsError::AlreadyExists,
        -20 => FsError::InvalidData,
        -21 => FsError::IsADirectory,
        -36 => FsError::NameTooLong,
        -39 => FsError::Busy,
        _ => FsError::Io(narf_block::BlockError::IOError),
    }
}

/// Kernel-side `FsInstance` adapter for one module-minted instance.
/// Holds the registration record (so the ops copy outlives
/// unregistration) and the owner reference (so the module cannot
/// unload under a live mount).
struct ModuleFsInstance {
    entry: narf_lib::tcb_arena::TcbArc<FsTypeEntry>,
    instance: u64,
    /// Root node resolved at mount (phase 2a); `None` is phase 1.
    root: Option<NodeInfo>,
    pinned: bool,
    killed: AtomicBool,
}

impl core::fmt::Debug for ModuleFsInstance {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ModuleFsInstance")
            .field("name", &self.entry.name)
            .field("owner", &self.entry.owner)
            .field("instance", &self.instance)
            .finish()
    }
}

impl ModuleFsInstance {
    /// Run the unmount callback once, through the gate. Called from
    /// `kill_sb` (the Linux point) and from `Drop` for an instance
    /// that never reached a mount attachment.
    fn kill(&self) {
        if self.killed.swap(true, Ordering::AcqRel) {
            return;
        }
        // The root reference goes back before teardown, while the
        // instance is still the module's to release against.
        if let Some(root) = self.root {
            release_node(&self.entry, self.instance, root.node);
        }
        let unmount = self.entry.ops.unmount;
        let instance = self.instance;
        let rc = crate::call_in_module_context(self.entry.owner, || unmount(instance));
        if rc != 0 {
            use core::fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "  modules: {} unmount callback returned {rc}",
                self.entry.name
            );
        }
    }
}

impl Drop for ModuleFsInstance {
    fn drop(&mut self) {
        // Unmount first, while the owner reference still guarantees
        // the module text is mapped; then release the reference.
        self.kill();
        {
            let mut live = LIVE_INSTANCES.lock();
            if let Some(pos) = live.iter().position(|o| *o == self.entry.owner) {
                live.remove(pos);
            }
        }
        if self.pinned {
            crate::unpin_module(crate::symbols::ModuleId(self.entry.owner));
        }
    }
}

/// Kernel-side node wrapper: one module-minted node (phase 2a), or
/// the phase-1 empty root when `info` is `None`. Implements both
/// `FileOps` and `DirOps` like the built-in disk nodes; the kind
/// decides which half serves. Mutation halves keep the trait
/// defaults (`Unsupported`) — phase 2a is read-only serving, and a
/// writable type still refuses writes until the phase-2b write
/// table lands, rather than dropping them silently.
struct ModuleFsNode {
    entry: narf_lib::tcb_arena::TcbArc<FsTypeEntry>,
    instance: u64,
    info: Option<NodeInfo>,
    /// Whether dropping this wrapper returns the lookup reference.
    /// Root wrappers share the instance's one root reference and
    /// must not release it; lookup children own theirs.
    release_on_drop: bool,
    self_weak: IrqSafeSpinLock<Option<narf_lib::tcb_arena::TcbWeak<ModuleFsNode>>>,
}

impl core::fmt::Debug for ModuleFsNode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ModuleFsNode")
            .field("name", &self.entry.name)
            .field("instance", &self.instance)
            .field("info", &self.info)
            .finish()
    }
}

impl ModuleFsNode {
    fn wrap(
        entry: narf_lib::tcb_arena::TcbArc<FsTypeEntry>,
        instance: u64,
        info: Option<NodeInfo>,
        release_on_drop: bool,
    ) -> TcbArc<Self> {
        let node = TcbArc::new(Self {
            entry,
            instance,
            info,
            release_on_drop,
            self_weak: IrqSafeSpinLock::new(None),
        });
        *node.self_weak.lock() = Some(TcbArc::downgrade(&node));
        node
    }

    fn child(&self, name: &str) -> Result<TcbArc<Self>, FsError> {
        let (Some(info), Some(nodes)) = (self.info, self.entry.ops.nodes) else {
            return Err(FsError::NotFound);
        };
        if info.kind != FileType::Dir
            || name.is_empty()
            || name.len() > MAX_NODE_NAME
            || name.contains('/')
            || name == "."
            || name == ".."
        {
            return Err(FsError::NotFound);
        }
        let child = call_lookup(
            &self.entry,
            self.instance,
            nodes,
            info.node,
            name.as_bytes(),
        )?;
        Ok(Self::wrap(
            self.entry.clone(),
            self.instance,
            Some(child),
            true,
        ))
    }

    fn mut_refusal(&self) -> FsError {
        if self.entry.flags & FLAG_READ_ONLY != 0 {
            FsError::ReadOnly
        } else {
            FsError::Unsupported
        }
    }

    /// Run a name-scoped mutation callback against this directory.
    fn call_name_op(
        &self,
        name: &str,
        call: impl FnOnce(u64, u64, *const u8, usize) -> i32,
    ) -> Result<(), FsError> {
        let Some(info) = self.info else {
            return Err(self.mut_refusal());
        };
        if info.kind != FileType::Dir
            || name.is_empty()
            || name.len() > MAX_NODE_NAME
            || name.contains('/')
            || name == "."
            || name == ".."
        {
            return Err(FsError::InvalidData);
        }
        let rc = crate::call_in_module_context(self.entry.owner, || {
            call(self.instance, info.node, name.as_ptr(), name.len())
        });
        if rc == 0 {
            Ok(())
        } else {
            Err(errno_to_fs(rc))
        }
    }

    /// Walk the module readdir cursor from the start, skipping
    /// `cursor` entries and collecting at most `max`. Ordinal
    /// positions: exact for a listing that does not change between
    /// calls (the read-only phase-2a case); a mutable directory
    /// needs the stable-cookie `readdir_async` slice (phase 2b).
    fn enumerate_inner(
        &self,
        cursor: usize,
        max: usize,
    ) -> Result<Vec<(String, FileType)>, FsError> {
        let (Some(info), Some(nodes)) = (self.info, self.entry.ops.nodes) else {
            return Ok(Vec::new());
        };
        if info.kind != FileType::Dir {
            return Err(FsError::NotFound);
        }
        let mut out = Vec::new();
        let mut cookie = 0u64;
        let mut seen = 0usize;
        for _ in 0..MAX_READDIR_WALK {
            if out.len() >= max {
                return Ok(out);
            }
            let mut name_buf = [0u8; MAX_NODE_NAME];
            let (mut name_len, mut kind, mut ino, mut next) = (0usize, 0u32, 0u64, 0u64);
            let readdir = nodes.readdir;
            let (buf_ptr, out_len, out_kind, out_ino, out_next) = (
                name_buf.as_mut_ptr(),
                &mut name_len as *mut usize,
                &mut kind as *mut u32,
                &mut ino as *mut u64,
                &mut next as *mut u64,
            );
            let rc = crate::call_in_module_context(self.entry.owner, || {
                readdir(
                    self.instance,
                    info.node,
                    cookie,
                    buf_ptr,
                    MAX_NODE_NAME,
                    out_len,
                    out_kind,
                    out_ino,
                    out_next,
                )
            });
            if rc == ENOENT {
                return Ok(out);
            }
            if rc != 0 {
                return Err(errno_to_fs(rc));
            }
            if next == cookie {
                // A cookie that does not advance would loop the
                // kernel; refuse the listing, do not spin.
                return Err(FsError::Io(narf_block::BlockError::IOError));
            }
            cookie = next;
            let _ = ino;
            if name_len == 0 || name_len > MAX_NODE_NAME {
                return Err(FsError::Io(narf_block::BlockError::IOError));
            }
            let name = core::str::from_utf8(&name_buf[..name_len])
                .map_err(|_| FsError::Io(narf_block::BlockError::IOError))?;
            if name.contains('/') || name == "." || name == ".." {
                continue;
            }
            let Some(kind) = kind_to_file_type(kind) else {
                return Err(FsError::Io(narf_block::BlockError::IOError));
            };
            if seen >= cursor {
                out.push((String::from(name), kind));
            }
            seen += 1;
        }
        Err(FsError::Io(narf_block::BlockError::IOError))
    }
}

impl Drop for ModuleFsNode {
    fn drop(&mut self) {
        if self.release_on_drop {
            if let Some(info) = self.info {
                release_node(&self.entry, self.instance, info.node);
            }
        }
    }
}

impl FileOps for ModuleFsNode {
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let entry = self.entry.clone();
        let instance = self.instance;
        let info = self.info;
        Box::pin(async move {
            let (Some(info), Some(nodes)) = (info, entry.ops.nodes) else {
                return Err(FsError::Unsupported);
            };
            if info.kind == FileType::Dir {
                return Err(FsError::IsADirectory);
            }
            let len = buf.len().min(MAX_TRANSFER_BYTES);
            if len == 0 {
                return Ok(0);
            }
            let mut done = 0usize;
            let read = nodes.read;
            let (buf_ptr, out_read) = (buf.as_mut_ptr(), &mut done as *mut usize);
            let rc = crate::call_in_module_context(entry.owner, || {
                read(instance, info.node, offset, buf_ptr, len, out_read)
            });
            if rc != 0 {
                return Err(errno_to_fs(rc));
            }
            if done > len {
                return Err(FsError::Io(narf_block::BlockError::IOError));
            }
            Ok(done)
        })
    }

    fn write<'a>(&'a self, offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        // Phase 2b: forward through the mutation table. Without
        // one, a read-only type says so and a writable type says
        // the table is absent — never a silent short write.
        let entry = self.entry.clone();
        let instance = self.instance;
        let info = self.info;
        let refusal = self.mut_refusal();
        Box::pin(async move {
            let (Some(info), Some(write)) = (info, entry.ops.mut_ops.and_then(|m| m.write)) else {
                return Err(refusal);
            };
            if info.kind == FileType::Dir {
                return Err(FsError::IsADirectory);
            }
            let len = buf.len().min(MAX_TRANSFER_BYTES);
            if len == 0 {
                return Ok(0);
            }
            let mut done = 0usize;
            let (buf_ptr, out) = (buf.as_ptr(), &mut done as *mut usize);
            let rc = crate::call_in_module_context(entry.owner, || {
                write(instance, info.node, offset, buf_ptr, len, out)
            });
            if rc != 0 {
                return Err(errno_to_fs(rc));
            }
            if done > len {
                return Err(FsError::Io(narf_block::BlockError::IOError));
            }
            Ok(done)
        })
    }

    fn truncate<'a>(&'a self, len: u64) -> FsFuture<'a, ()> {
        let entry = self.entry.clone();
        let instance = self.instance;
        let info = self.info;
        let refusal = self.mut_refusal();
        Box::pin(async move {
            let (Some(info), Some(truncate)) = (info, entry.ops.mut_ops.and_then(|m| m.truncate))
            else {
                return Err(refusal);
            };
            if info.kind == FileType::Dir {
                return Err(FsError::IsADirectory);
            }
            let rc =
                crate::call_in_module_context(entry.owner, || truncate(instance, info.node, len));
            if rc == 0 {
                Ok(())
            } else {
                Err(errno_to_fs(rc))
            }
        })
    }

    fn fsync<'a>(&'a self, data_only: bool) -> FsFuture<'a, ()> {
        // Per-file fsync when the table supplies it; on a writable
        // type without it, syncfs is the honest durability point
        // (never the trait-default fake success).
        let entry = self.entry.clone();
        let instance = self.instance;
        let info = self.info;
        Box::pin(async move {
            if entry.flags & FLAG_READ_ONLY != 0 {
                return Ok(());
            }
            if let (Some(info), Some(fsync)) = (info, entry.ops.mut_ops.and_then(|m| m.fsync)) {
                let rc = crate::call_in_module_context(entry.owner, || {
                    fsync(instance, info.node, u8::from(data_only))
                });
                return if rc == 0 {
                    Ok(())
                } else {
                    Err(errno_to_fs(rc))
                };
            }
            match entry.ops.syncfs {
                Some(syncfs) => {
                    let rc = crate::call_in_module_context(entry.owner, || syncfs(instance));
                    if rc == 0 {
                        Ok(())
                    } else {
                        Err(errno_to_fs(rc))
                    }
                }
                None => Ok(()),
            }
        })
    }

    fn set_perms<'a>(&'a self, perms: u16) -> FsFuture<'a, ()> {
        let entry = self.entry.clone();
        let instance = self.instance;
        let info = self.info;
        let refusal = self.mut_refusal();
        Box::pin(async move {
            let (Some(info), Some(setattr)) = (info, entry.ops.mut_ops.and_then(|m| m.setattr))
            else {
                return Err(refusal);
            };
            let rc = crate::call_in_module_context(entry.owner, || {
                setattr(instance, info.node, 1, u32::from(perms & 0o7777), 0, 0)
            });
            if rc == 0 {
                Ok(())
            } else {
                Err(errno_to_fs(rc))
            }
        })
    }

    fn set_owners<'a>(&'a self, uid: u32, gid: u32) -> FsFuture<'a, ()> {
        let entry = self.entry.clone();
        let instance = self.instance;
        let info = self.info;
        let refusal = self.mut_refusal();
        Box::pin(async move {
            let (Some(info), Some(setattr)) = (info, entry.ops.mut_ops.and_then(|m| m.setattr))
            else {
                return Err(refusal);
            };
            let rc = crate::call_in_module_context(entry.owner, || {
                setattr(instance, info.node, 2, 0, uid, gid)
            });
            if rc == 0 {
                Ok(())
            } else {
                Err(errno_to_fs(rc))
            }
        })
    }

    fn stat_async<'a>(&'a self) -> FsFuture<'a, Stat> {
        // Phase-2b getattr refreshes the lookup-time cache; without
        // it the cached stat is the answer, as phase 2a documented.
        let entry = self.entry.clone();
        let instance = self.instance;
        let info = self.info;
        let cached = self.stat();
        Box::pin(async move {
            let (Some(info), Some(getattr)) = (info, entry.ops.mut_ops.and_then(|m| m.getattr))
            else {
                return Ok(cached);
            };
            let (mut size, mut perms, mut uid, mut gid) = (0u64, 0u32, 0u32, 0u32);
            let (o_size, o_perms, o_uid, o_gid) = (
                &mut size as *mut u64,
                &mut perms as *mut u32,
                &mut uid as *mut u32,
                &mut gid as *mut u32,
            );
            let rc = crate::call_in_module_context(entry.owner, || {
                getattr(instance, info.node, o_size, o_perms, o_uid, o_gid)
            });
            if rc != 0 {
                return Err(errno_to_fs(rc));
            }
            let _ = (uid, gid);
            Ok(Stat {
                size,
                blocks: cached.blocks,
                mode: Mode {
                    file_type: info.kind,
                    perms: (perms & 0o7777) as u16,
                },
                mtime_cycles: cached.mtime_cycles,
            })
        })
    }

    fn stat(&self) -> Stat {
        match self.info {
            Some(info) => Stat {
                size: info.size,
                blocks: 0,
                mode: Mode {
                    file_type: info.kind,
                    perms: info.perms & 0o7777,
                },
                mtime_cycles: 0,
            },
            None => Stat {
                size: 0,
                blocks: 0,
                mode: Mode::DIR_RO,
                mtime_cycles: 0,
            },
        }
    }

    fn ino(&self) -> u64 {
        self.info.map_or(0, |i| i.ino)
    }

    fn owners(&self) -> (u32, u32) {
        self.info.map_or((0, 0), |i| (i.uid, i.gid))
    }

    fn as_dir(&self) -> Option<TcbArc<dyn DirOps>> {
        if self.info.is_some_and(|i| i.kind != FileType::Dir) {
            return None;
        }
        self.self_weak
            .lock()
            .as_ref()
            .and_then(|w| w.upgrade())
            .map(|node| node as TcbArc<dyn DirOps>)
    }
}

impl DirOps for ModuleFsNode {
    fn ino(&self) -> u64 {
        self.info.map_or(0, |i| i.ino)
    }

    fn dcache_identity(&self) -> (usize, u64, u64) {
        // (type record, instance, inode-or-handle): stable across
        // wrappers of the same node when the module reports a real
        // inode number, which the lookup contract requires for
        // exactly this and for `st_ino`.
        let node_key = self
            .info
            .map_or(0, |i| if i.ino != 0 { i.ino } else { i.node });
        (
            narf_lib::tcb_arena::TcbArc::as_ptr(&self.entry) as usize,
            self.instance,
            node_key,
        )
    }

    /// The instance is the module's own handle, which no program is to see.
    fn inode_key(&self) -> narf_filesystem::InodeKey {
        use narf_filesystem::InodeKey;
        InodeKey {
            dev: 0,
            space: InodeKey::stand_in([self.instance, 0, 0]),
            ino: DirOps::ino(self),
        }
    }

    fn rcu_walkable(&self) -> bool {
        // Phase-1 empty root is immutable. A node directory may
        // change under the module; reference walk must run lookup.
        self.info.is_none()
    }

    fn lookup(&self, name: &str) -> Option<TcbArc<dyn FileOps>> {
        self.child(name)
            .ok()
            .map(|node| node as TcbArc<dyn FileOps>)
    }

    fn lookup_dir(&self, name: &str) -> Option<TcbArc<dyn DirOps>> {
        self.try_lookup_dir(name).ok()
    }

    fn try_lookup(&self, name: &str) -> Result<TcbArc<dyn FileOps>, FsError> {
        self.child(name).map(|node| node as TcbArc<dyn FileOps>)
    }

    fn try_lookup_dir(&self, name: &str) -> Result<TcbArc<dyn DirOps>, FsError> {
        let child = self.child(name)?;
        if child.info.is_some_and(|i| i.kind == FileType::Dir) {
            Ok(child as TcbArc<dyn DirOps>)
        } else {
            Err(FsError::NotFound)
        }
    }

    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        // Real listing is `enumerate` (owned names), as with memfs.
        Box::new(core::iter::empty())
    }

    fn enumerate(&self, cursor: usize, max: usize) -> Vec<(String, FileType)> {
        // The trait's sync form has no error channel; a failed
        // listing reads empty here and exact through
        // `enumerate_async`, which the getdents path drives.
        self.enumerate_inner(cursor, max).unwrap_or_default()
    }

    fn enumerate_async<'a>(
        &'a self,
        cursor: usize,
        max: usize,
    ) -> FsFuture<'a, Vec<(String, FileType)>> {
        let result = self.enumerate_inner(cursor, max);
        Box::pin(async move { result })
    }

    fn create<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        let result = (|| {
            let Some(create) = self.entry.ops.mut_ops.and_then(|m| m.create) else {
                return Err(self.mut_refusal());
            };
            self.call_name_op(name, |instance, parent, ptr, len| {
                create(instance, parent, ptr, len, NODE_REG, 0o644)
            })?;
            self.child(name).map(|node| node as TcbArc<dyn FileOps>)
        })();
        Box::pin(async move { result })
    }

    fn mkdir<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        let result = (|| {
            let Some(create) = self.entry.ops.mut_ops.and_then(|m| m.create) else {
                return Err(self.mut_refusal());
            };
            self.call_name_op(name, |instance, parent, ptr, len| {
                create(instance, parent, ptr, len, NODE_DIR, 0o755)
            })?;
            let child = self.child(name)?;
            if child.info.is_some_and(|i| i.kind == FileType::Dir) {
                Ok(child as TcbArc<dyn DirOps>)
            } else {
                Err(FsError::Io(narf_block::BlockError::IOError))
            }
        })();
        Box::pin(async move { result })
    }

    fn unlink<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        let result = match self.entry.ops.mut_ops.and_then(|m| m.unlink) {
            Some(unlink) => self.call_name_op(name, |instance, parent, ptr, len| {
                unlink(instance, parent, ptr, len, 0)
            }),
            None => Err(self.mut_refusal()),
        };
        Box::pin(async move { result })
    }

    fn rmdir<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        let result = match self.entry.ops.mut_ops.and_then(|m| m.unlink) {
            Some(unlink) => self.call_name_op(name, |instance, parent, ptr, len| {
                unlink(instance, parent, ptr, len, 1)
            }),
            None => Err(self.mut_refusal()),
        };
        Box::pin(async move { result })
    }

    fn rename<'a>(&'a self, old_name: &'a str, new_name: &'a str) -> FsFuture<'a, ()> {
        let result = (|| {
            let Some(rename) = self.entry.ops.mut_ops.and_then(|m| m.rename) else {
                return Err(self.mut_refusal());
            };
            let Some(info) = self.info else {
                return Err(self.mut_refusal());
            };
            for name in [old_name, new_name] {
                if name.is_empty()
                    || name.len() > MAX_NODE_NAME
                    || name.contains('/')
                    || name == "."
                    || name == ".."
                {
                    return Err(FsError::InvalidData);
                }
            }
            let rc = crate::call_in_module_context(self.entry.owner, || {
                rename(
                    self.instance,
                    info.node,
                    old_name.as_ptr(),
                    old_name.len(),
                    new_name.as_ptr(),
                    new_name.len(),
                )
            });
            if rc == 0 {
                Ok(())
            } else {
                Err(errno_to_fs(rc))
            }
        })();
        Box::pin(async move { result })
    }

    fn symlink<'a>(&'a self, name: &'a str, target: &'a str) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        let result = (|| {
            let Some(symlink) = self.entry.ops.mut_ops.and_then(|m| m.symlink) else {
                return Err(self.mut_refusal());
            };
            self.call_name_op(name, |instance, parent, ptr, len| {
                symlink(instance, parent, ptr, len, target.as_ptr(), target.len())
            })?;
            self.child(name).map(|node| node as TcbArc<dyn FileOps>)
        })();
        Box::pin(async move { result })
    }

    fn dir_mode(&self) -> u16 {
        self.info.map_or(0o555, |i| i.perms & 0o7777)
    }

    fn dir_owners(&self) -> (u32, u32) {
        self.info.map_or((0, 0), |i| (i.uid, i.gid))
    }

    fn fsync<'a>(&'a self, _data_only: bool) -> FsFuture<'a, ()> {
        if self.entry.flags & FLAG_READ_ONLY != 0 {
            return Box::pin(async { Ok(()) });
        }
        DirOps::syncfs(self)
    }

    fn syncfs<'a>(&'a self) -> FsFuture<'a, ()> {
        let Some(syncfs) = self.entry.ops.syncfs else {
            // Linux `s_op->sync_fs` is optional; absent is a no-op
            // success in `sync_filesystem` (`fs/sync.c`), not an
            // error. A writable module that buffers must supply it.
            return Box::pin(async { Ok(()) });
        };
        let owner = self.entry.owner;
        let instance = self.instance;
        Box::pin(async move {
            let rc = crate::call_in_module_context(owner, || syncfs(instance));
            if rc == 0 {
                Ok(())
            } else {
                Err(errno_to_fs(rc))
            }
        })
    }
}

impl FsInstance for ModuleFsInstance {
    fn root(&self) -> TcbArc<dyn DirOps> {
        ModuleFsNode::wrap(self.entry.clone(), self.instance, self.root, false)
            as TcbArc<dyn DirOps>
    }

    fn name(&self) -> &str {
        self.entry.name
    }

    fn owner_module(&self) -> Option<u64> {
        Some(self.entry.owner)
    }

    fn always_read_only(&self) -> bool {
        self.entry.flags & FLAG_READ_ONLY != 0
    }

    fn kill_sb(&self) {
        self.kill();
    }

    fn statfs<'a>(&'a self) -> FsFuture<'a, FsStat> {
        let Some(statfs) = self.entry.ops.statfs else {
            // No statfs callback: the conservative synthetic default,
            // as `FsInstance::statfs` itself answers.
            return Box::pin(async {
                Ok(FsStat {
                    block_size: 4096,
                    name_len: 255,
                    fragment_size: 4096,
                    ..FsStat::default()
                })
            });
        };
        let owner = self.entry.owner;
        let instance = self.instance;
        Box::pin(async move {
            let mut slots = [0u64; STAT_SLOTS];
            let out = slots.as_mut_ptr();
            let rc = crate::call_in_module_context(owner, || statfs(instance, out));
            if rc != 0 {
                return Err(errno_to_fs(rc));
            }
            Ok(FsStat {
                blocks: slots[STAT_BLOCKS],
                blocks_free: slots[STAT_BLOCKS_FREE],
                blocks_available: slots[STAT_BLOCKS_AVAIL],
                files: slots[STAT_FILES],
                files_free: slots[STAT_FILES_FREE],
                block_size: slots[STAT_BLOCK_SIZE] as u32,
                name_len: slots[STAT_NAME_LEN] as u32,
                fragment_size: slots[STAT_FRAGMENT_SIZE] as u32,
            })
        })
    }

    fn reconfigure(&self, options: &str) -> Result<(), FsError> {
        let Some(remount) = self.entry.ops.remount else {
            return Err(FsError::Unsupported);
        };
        let instance = self.instance;
        let rc = crate::call_in_module_context(self.entry.owner, || {
            remount(instance, options.as_ptr(), options.len())
        });
        if rc == 0 {
            Ok(())
        } else {
            Err(errno_to_fs(rc))
        }
    }
}

// ── Block-device consumer handles ───────────────────────────────────

struct BlkHandle {
    owner: u64,
    id: u64,
    name: narf_lib::tcb_arena::TcbString,
    dev: TcbArc<dyn BlockDeviceSync>,
    writable: bool,
}

impl core::fmt::Debug for BlkHandle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BlkHandle")
            .field("owner", &self.owner)
            .field("id", &self.id)
            .field("name", &self.name)
            .field("writable", &self.writable)
            .finish()
    }
}

static BLK_HANDLES: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<BlkHandle>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());
static NEXT_BLK_HANDLE: AtomicU64 = AtomicU64::new(1);

/// Open the block device `name` for `owner` (Linux
/// `blkdev_get_by_path` from `fill_super`). A writable open of a
/// disk the policy keeps read-only is refused `-EROFS`, which is
/// what makes `mount(8)` retry read-only. Returns the opaque handle.
pub fn blk_open(owner: u64, name: &[u8], writable: bool) -> Result<u64, i32> {
    let name = core::str::from_utf8(name).map_err(|_| EINVAL)?;
    if name.is_empty() || name.contains('/') {
        return Err(EINVAL);
    }
    let dev = narf_block::find_block_device(name).ok_or(ENODEV)?;
    if writable && !narf_block::disk_policy::write_allowed(name) {
        return Err(EROFS);
    }
    let mut handles = BLK_HANDLES.lock();
    if handles.iter().filter(|h| h.owner == owner).count() >= MAX_BLK_HANDLES_PER_OWNER {
        return Err(ENOSPC);
    }
    let id = NEXT_BLK_HANDLE.fetch_add(1, Ordering::Relaxed);
    handles.push(BlkHandle {
        owner,
        id,
        name: narf_lib::tcb_arena::TcbString::copy_from_str(name),
        dev,
        writable,
    });
    Ok(id)
}

fn blk_lookup(owner: u64, id: u64) -> Result<(TcbArc<dyn BlockDeviceSync>, bool), i32> {
    BLK_HANDLES
        .lock()
        .iter()
        .find(|h| h.owner == owner && h.id == id)
        .map(|h| (h.dev.clone(), h.writable))
        .ok_or(EINVAL)
}

fn blk_transfer(
    owner: u64,
    id: u64,
    lba: u64,
    count: u32,
    buf: usize,
    len: usize,
    write: bool,
) -> i32 {
    if count == 0 || len == 0 || len > MAX_TRANSFER_BYTES || buf == 0 {
        return EINVAL;
    }
    let (dev, writable) = match blk_lookup(owner, id) {
        Ok(found) => found,
        Err(rc) => return rc,
    };
    if write && !writable {
        return EROFS;
    }
    let block = dev.lba_size() as usize;
    if block == 0 || len != count as usize * block {
        return EINVAL;
    }
    // The device trait takes `u16` block counts; split like
    // `module_block` splits at `max_blocks`.
    let mut done = 0u32;
    while done < count {
        let chunk = (count - done).min(u32::from(u16::MAX));
        let off = done as usize * block;
        let chunk_len = chunk as usize * block;
        let rc = if write {
            // SAFETY: the export contract promises `len` readable
            // bytes of module memory at `buf`; this chunk lies inside
            // it (`off + chunk_len <= len` by the length check).
            let src = unsafe { core::slice::from_raw_parts((buf + off) as *const u8, chunk_len) };
            dev.write(lba + u64::from(done), chunk as u16, src)
        } else {
            // SAFETY: the export contract promises `len` writable
            // bytes of module memory at `buf`; this chunk lies inside
            // it, and the caller is blocked in the export for the
            // whole transfer, so this is the only access.
            let dst = unsafe { core::slice::from_raw_parts_mut((buf + off) as *mut u8, chunk_len) };
            dev.read(lba + u64::from(done), chunk as u16, dst)
        };
        if let Err(e) = rc {
            return match e {
                BlockIoError::DeviceRemoved => ENODEV,
                BlockIoError::ReadOnly => EROFS,
                BlockIoError::OutOfRange | BlockIoError::BufferTooSmall => EINVAL,
                BlockIoError::DriverError => EIO,
            };
        }
        done += chunk;
    }
    0
}

/// Read `count` blocks at `lba` into module memory at `dst`.
/// `len` must equal `count * lba_size` and be at most
/// [`MAX_TRANSFER_BYTES`].
///
/// # Safety
/// `dst` must name `len` writable bytes of module memory.
pub unsafe fn blk_read(owner: u64, id: u64, lba: u64, count: u32, dst: *mut u8, len: usize) -> i32 {
    blk_transfer(owner, id, lba, count, dst as usize, len, false)
}

/// Write `count` blocks at `lba` from module memory at `src`.
///
/// # Safety
/// `src` must name `len` readable bytes of module memory.
pub unsafe fn blk_write(
    owner: u64,
    id: u64,
    lba: u64,
    count: u32,
    src: *const u8,
    len: usize,
) -> i32 {
    blk_transfer(owner, id, lba, count, src as usize, len, true)
}

/// Drain the device's volatile write cache (Linux
/// `blkdev_issue_flush`); a write-through device answers `0`.
pub fn blk_flush(owner: u64, id: u64) -> i32 {
    let (dev, _) = match blk_lookup(owner, id) {
        Ok(found) => found,
        Err(rc) => return rc,
    };
    match dev.flush() {
        Ok(()) => 0,
        Err(BlockIoError::DeviceRemoved) => ENODEV,
        Err(BlockIoError::ReadOnly) => EROFS,
        Err(_) => EIO,
    }
}

/// Device geometry for a consumer handle: LBA size in bytes and
/// capacity in LBAs (Linux `bdev_logical_block_size` /
/// `bdev_nr_bytes`). Without it a module filesystem cannot form a
/// legal [`blk_read`] at all — the transfer length must equal
/// `count * lba_size`, and the LBA size is the device's, not the
/// filesystem's (512 vs 4096). Returns `-EINVAL` for a handle this
/// module does not own.
pub fn blk_geometry(owner: u64, id: u64) -> Result<(u32, u64), i32> {
    let handles = BLK_HANDLES.lock();
    let handle = handles
        .iter()
        .find(|h| h.owner == owner && h.id == id)
        .ok_or(EINVAL)?;
    Ok((handle.dev.lba_size(), handle.dev.capacity()))
}

/// Close a consumer handle (Linux `blkdev_put`). Closing an unknown,
/// foreign or already-closed handle is `-EINVAL`.
pub fn blk_close(owner: u64, id: u64) -> i32 {
    let mut handles = BLK_HANDLES.lock();
    let Some(pos) = handles.iter().position(|h| h.owner == owner && h.id == id) else {
        return EINVAL;
    };
    handles.remove(pos);
    0
}

/// Unregister decision for one module filesystem type
/// (issue #2952, Linux `unregister_filesystem`): only the
/// owning module may unregister its type, and a type with
/// live mounts is busy (`-EBUSY` at `invoke_exit`, the
/// module stays loaded) rather than yanked from under its
/// instances.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FsUnregister {
    Remove,
    BusyMounts,
    NotOwner,
    NotFound,
}

/// Decide an unregister request from lookup state.
pub fn fs_unregister_decision(found: bool, owner_match: bool, mounts: usize) -> FsUnregister {
    if !found {
        FsUnregister::NotFound
    } else if !owner_match {
        FsUnregister::NotOwner
    } else if mounts != 0 {
        FsUnregister::BusyMounts
    } else {
        FsUnregister::Remove
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod flood2_2952_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_module_fs_unregister_decision() -> TestResult {
        if fs_unregister_decision(false, true, 0) != FsUnregister::NotFound
            || fs_unregister_decision(true, false, 0) != FsUnregister::NotOwner
            || fs_unregister_decision(true, true, 2) != FsUnregister::BusyMounts
            || fs_unregister_decision(true, true, 0) != FsUnregister::Remove
        {
            return TestResult::Fail("owner-only, mounts make it busy");
        }
        TestResult::Pass
    }
    kernel_test_in!("modules/fs", smoke_module_fs_unregister_decision);
}

/// fs .ko ops-table completeness validation (#3978/#2952; Linux
/// `file_system_type` + inode/file operations shape): a filesystem
/// module registering through the phase-2 C-ABI must supply a
/// coherent ops table — lookup/readdir/read for a read-only fs,
/// plus the write set before it may claim read-write. A table that
/// claims rw but lacks write/truncate is refused at registration,
/// not discovered at first write.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FsOpsTable {
    pub mount: bool,
    pub lookup: bool,
    pub readdir: bool,
    pub read: bool,
    pub write: bool,
    pub create: bool,
    pub unlink: bool,
    pub rename: bool,
    pub truncate: bool,
    pub mkdir: bool,
    pub rmdir: bool,
    pub symlink: bool,
    pub link: bool,
    pub setattr: bool,
    pub getxattr: bool,
    pub setxattr: bool,
    pub sync_fs: bool,
    pub statfs: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FsOpsVerdict {
    ReadOnly,
    ReadWrite,
    RefuseNoMount,
    RefuseIncompleteReadOnly,
    RefuseIncompleteReadWrite,
    RefuseWriteWithoutCreate,
}

pub fn fs_ops_verdict(ops: FsOpsTable, claims_read_write: bool) -> FsOpsVerdict {
    if !ops.mount {
        return FsOpsVerdict::RefuseNoMount;
    }
    if !ops.lookup || !ops.readdir || !ops.read {
        return FsOpsVerdict::RefuseIncompleteReadOnly;
    }
    if !claims_read_write {
        return FsOpsVerdict::ReadOnly;
    }
    if ops.write && !ops.create {
        return FsOpsVerdict::RefuseWriteWithoutCreate;
    }
    if !ops.write || !ops.create || !ops.unlink || !ops.truncate || !ops.setattr {
        return FsOpsVerdict::RefuseIncompleteReadWrite;
    }
    FsOpsVerdict::ReadWrite
}

/// ABI version negotiation for the fs C-ABI: the module declares
/// the ABI it was built against; the kernel accepts the current
/// version and one prior (phase-1 register vs phase-2 register2),
/// refusing newer (unknown layout) and older (dropped).
pub const FS_MODULE_ABI_CURRENT: u32 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FsAbiVerdict {
    Current,
    PriorAccepted,
    RefuseTooNew,
    RefuseTooOld,
}

pub const fn fs_abi_verdict(module_abi: u32) -> FsAbiVerdict {
    if module_abi == FS_MODULE_ABI_CURRENT {
        FsAbiVerdict::Current
    } else if module_abi + 1 == FS_MODULE_ABI_CURRENT {
        FsAbiVerdict::PriorAccepted
    } else if module_abi > FS_MODULE_ABI_CURRENT {
        FsAbiVerdict::RefuseTooNew
    } else {
        FsAbiVerdict::RefuseTooOld
    }
}

/// Generation-stamped instance identity: a mounted instance from a
/// module generation that has since unloaded must not be called
/// into. The verdict compares the instance generation with the
/// registry's current generation for that type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FsInstanceVerdict {
    Live,
    RefuseStaleGeneration,
    RefuseUnregistered,
}

pub fn fs_instance_verdict(
    instance_generation: u64,
    registry_generation: Option<u64>,
) -> FsInstanceVerdict {
    match registry_generation {
        None => FsInstanceVerdict::RefuseUnregistered,
        Some(current) if current == instance_generation => FsInstanceVerdict::Live,
        Some(_) => FsInstanceVerdict::RefuseStaleGeneration,
    }
}

/// Symbol CRC gate on the load path: every KABI symbol the module
/// imports must match the kernel's CRC for that symbol; one
/// mismatch refuses the load (per-symbol CRC, standing direction).
pub fn fs_kabi_crc_verdict(imports: &[(u32, u32)]) -> bool {
    imports
        .iter()
        .all(|(module_crc, kernel_crc)| module_crc == kernel_crc)
}

#[cfg(test)]
mod wave3_fs_module_ops_tests {
    use super::*;

    fn ro_ops() -> FsOpsTable {
        FsOpsTable {
            mount: true,
            lookup: true,
            readdir: true,
            read: true,
            ..Default::default()
        }
    }

    #[test]
    fn ops_completeness() {
        assert_eq!(fs_ops_verdict(ro_ops(), false), FsOpsVerdict::ReadOnly);
        assert_eq!(
            fs_ops_verdict(ro_ops(), true),
            FsOpsVerdict::RefuseIncompleteReadWrite
        );
        let mut rw = ro_ops();
        rw.write = true;
        rw.create = true;
        rw.unlink = true;
        rw.truncate = true;
        rw.setattr = true;
        assert_eq!(fs_ops_verdict(rw, true), FsOpsVerdict::ReadWrite);
        assert_eq!(
            fs_ops_verdict(FsOpsTable::default(), false),
            FsOpsVerdict::RefuseNoMount
        );
    }

    #[test]
    fn abi_negotiation() {
        assert_eq!(fs_abi_verdict(2), FsAbiVerdict::Current);
        assert_eq!(fs_abi_verdict(1), FsAbiVerdict::PriorAccepted);
        assert_eq!(fs_abi_verdict(3), FsAbiVerdict::RefuseTooNew);
        assert_eq!(fs_abi_verdict(0), FsAbiVerdict::RefuseTooOld);
    }

    #[test]
    fn instance_generation_and_crc() {
        assert_eq!(fs_instance_verdict(5, Some(5)), FsInstanceVerdict::Live);
        assert_eq!(
            fs_instance_verdict(5, Some(6)),
            FsInstanceVerdict::RefuseStaleGeneration
        );
        assert_eq!(
            fs_instance_verdict(5, None),
            FsInstanceVerdict::RefuseUnregistered
        );
        assert!(fs_kabi_crc_verdict(&[(1, 1), (2, 2)]));
        assert!(!fs_kabi_crc_verdict(&[(1, 1), (2, 3)]));
    }
}
