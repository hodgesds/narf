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
//! synced, remounted and unmounted, but cannot serve paths. File/dir
//! operations are the phase-2 handle table (issue #2952); no working
//! filesystem `.ko` is claimed until that lands.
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
//! Root filesystems stay built-in: a module type has no root factory
//! and is mountable only by explicit name after the `.ko` is loaded.
//! There is no on-demand `fs-<name>` autoload yet (Linux
//! `request_module` in `get_fs_type`, `fs/filesystems.c:400`):
//! mounting an unregistered type fails `-ENODEV`.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use narf_block::registry::{BlockDeviceSync, BlockIoError};
use narf_filesystem::{
    DirEntry, DirOps, FileOps, FileSystemType, FsError, FsFuture, FsInstance, FsStat, MountRequest,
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

const EIO: i32 = -5;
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

/// The callbacks a module registers a type with, copied at
/// registration. `mount`/`unmount` are required; the rest are
/// optional (`None` = not implemented).
#[derive(Clone, Copy, Debug)]
pub struct FsOps {
    pub mount: MountFn,
    pub unmount: UnmountFn,
    pub statfs: Option<StatfsFn>,
    pub syncfs: Option<SyncfsFn>,
    pub remount: Option<RemountFn>,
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

static TYPES: IrqSafeSpinLock<Vec<Arc<FsTypeEntry>>> = IrqSafeSpinLock::new(Vec::new());
/// Interned type names. The VFS catalog keys on `&'static str`;
/// reusing the leaked string keeps load/unload cycles from leaking
/// more (the `module_block` names table, same reason).
static NAMES: IrqSafeSpinLock<Vec<&'static str>> = IrqSafeSpinLock::new(Vec::new());
/// Owners of live instances, one entry per instance. Kept apart from
/// `TYPES` because an unregistered type's instances still count.
static LIVE_INSTANCES: IrqSafeSpinLock<Vec<u64>> = IrqSafeSpinLock::new(Vec::new());

fn intern(name: &str) -> &'static str {
    let mut names = NAMES.lock();
    if let Some(existing) = names.iter().find(|n| **n == name) {
        return existing;
    }
    let leaked: &'static str = Box::leak(String::from(name).into_boxed_str());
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
    let entry = {
        let mut types = TYPES.lock();
        if types.iter().filter(|t| t.owner == owner).count() >= MAX_TYPES_PER_OWNER {
            return ENOSPC;
        }
        if types.iter().any(|t| t.name == name) {
            return EBUSY;
        }
        let entry = Arc::new(FsTypeEntry {
            owner,
            name: intern(name),
            flags,
            ops,
        });
        types.push(Arc::clone(&entry));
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
        TYPES.lock().retain(|t| !Arc::ptr_eq(t, &entry));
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
fn module_fs_init(request: &MountRequest<'_>) -> Result<Arc<dyn FsInstance>, FsError> {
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
    entry: &Arc<FsTypeEntry>,
    request: &MountRequest<'_>,
) -> Result<Arc<dyn FsInstance>, FsError> {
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
    LIVE_INSTANCES.lock().push(owner);
    Ok(Arc::new(ModuleFsInstance {
        entry: Arc::clone(entry),
        instance,
        pinned,
        killed: AtomicBool::new(false),
    }))
}

fn errno_to_fs(rc: i32) -> FsError {
    match rc {
        ENODEV => FsError::NoDevice,
        EINVAL => FsError::InvalidData,
        EBUSY => FsError::Busy,
        EROFS => FsError::ReadOnly,
        ENOSPC => FsError::NoSpace,
        _ => FsError::Io(narf_block::BlockError::IOError),
    }
}

/// Kernel-side `FsInstance` adapter for one module-minted instance.
/// Holds the registration record (so the ops copy outlives
/// unregistration) and the owner reference (so the module cannot
/// unload under a live mount).
struct ModuleFsInstance {
    entry: Arc<FsTypeEntry>,
    instance: u64,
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

/// Phase-1 root directory: empty. Path serving is the phase-2
/// file-ops table; `syncfs` already forwards, because sync is a
/// superblock operation.
#[derive(Debug)]
struct ModuleFsRoot {
    entry: Arc<FsTypeEntry>,
    instance: u64,
}

impl DirOps for ModuleFsRoot {
    fn rcu_walkable(&self) -> bool {
        true
    }

    fn lookup(&self, _name: &str) -> Option<Arc<dyn FileOps>> {
        None
    }

    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        Box::new(core::iter::empty())
    }

    fn syncfs<'a>(&'a self) -> FsFuture<'a, ()> {
        let Some(syncfs) = self.entry.ops.syncfs else {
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
    fn root(&self) -> Arc<dyn DirOps> {
        Arc::new(ModuleFsRoot {
            entry: Arc::clone(&self.entry),
            instance: self.instance,
        })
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
    name: String,
    dev: Arc<dyn BlockDeviceSync>,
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

static BLK_HANDLES: IrqSafeSpinLock<Vec<BlkHandle>> = IrqSafeSpinLock::new(Vec::new());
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
        name: String::from(name),
        dev,
        writable,
    });
    Ok(id)
}

fn blk_lookup(owner: u64, id: u64) -> Result<(Arc<dyn BlockDeviceSync>, bool), i32> {
    BLK_HANDLES
        .lock()
        .iter()
        .find(|h| h.owner == owner && h.id == id)
        .map(|h| (Arc::clone(&h.dev), h.writable))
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
