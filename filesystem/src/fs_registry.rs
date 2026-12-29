// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! One catalog of mountable filesystem types for all mount APIs.
//!
//! Lookup is side-effect free: it never opens a device or builds a superblock.
//! A copied descriptor owns the construction policy; callers invoke `init`
//! without holding the registry lock and attach the result in their namespace.

use crate::procfs::view::PidView;
use crate::{FsError, FsInstance};
use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbArc;
use narf_lib::tcb_arena::TcbVec;

mod builtins;

/// Validated, kernel-owned inputs to a filesystem constructor.
#[derive(Clone, Copy, Debug)]
pub struct MountRequest<'a> {
    pub fs_type: &'a str,
    pub source: &'a str,
    pub options: &'a str,
    pub uid: u32,
    pub gid: u32,
    /// The mounting task's `current_umask()`. The formats with no POSIX
    /// ownership on disk derive every inode's mode from it
    /// (`fat_fill_super`: `opts->fs_fmask = opts->fs_dmask =
    /// current_umask()`), so a constructor that cannot see it cannot report
    /// Linux's modes. `init_fs.umask` (0022) for a kernel-internal mount.
    pub umask: u16,
    pub initial_namespace: bool,
    /// The mount was requested read-only (`MS_RDONLY`, `fsconfig(ro)`, or a
    /// read-only kernel root). Device-backed constructors build a read-only
    /// superblock; a writable request against a device the disk policy keeps
    /// read-only is refused with [`FsError::ReadOnly`] (`EROFS`), which is
    /// what makes `mount(8)` retry read-only, as for a write-protected disk
    /// on Linux.
    pub read_only: bool,
}

/// Run a filesystem constructor's mount future to completion, from boot code
/// or from a `mount(2)` / `fsconfig(FSCONFIG_CMD_CREATE)` syscall.
///
/// The halting [`narf_scheduler::block_on`] panics inside an executor poll,
/// and a syscall is one: systemd's fstab mount units reach the constructors
/// through `mount(8)`. There the constructor parks the task
/// ([`crate::wait_sync`]), as the sync lookups of block-backed filesystems
/// do. Boot-time callers keep the idling wait.
///
/// The future is boxed: a syscall runs on the task's 32 KiB kernel stack,
/// and a filesystem's whole mount state machine (a btrfs mount of a shared
/// core with its tree walks) pinned inline in the waiting frame overflowed
/// it.
pub fn mount_wait<F: core::future::Future>(fut: F) -> F::Output {
    let fut = alloc::boxed::Box::pin(fut);
    if narf_scheduler::current_task_id() == narf_scheduler::TaskId::NONE {
        narf_scheduler::block_on(fut)
    } else {
        crate::wait_sync(fut)
    }
}

/// Map a device-backed mount `source` onto the block registry: a path whose
/// last component, after a `/dev/` directory, names a registered device
/// (`/dev/nvme0p2`, a chrooted `/mnt/dev/nvme0p2`) yields that name. A bare
/// registry name (`nvme0p2`) yields itself.
pub fn block_source_name(source: &str) -> Option<&str> {
    let name = match source.rsplit_once("/dev/") {
        Some((_, name)) => name,
        None if !source.contains('/') => source,
        None => return None,
    };
    if let Some(alias) = name.strip_prefix("mapper/") {
        return crate::device_mapper::registry_name(alias);
    }
    (!name.is_empty() && !name.contains('/') && narf_block::find_block_device(name).is_some())
        .then_some(name)
}

/// `sb_min_blocksize` or `sb_set_blocksize` of a filesystem that takes blocks
/// of at most `most` bytes: a disk with larger logical blocks is refused, with
/// `complaint`, the line that the filesystem prints then, on the console.
pub fn check_disk_blocks(
    dev: &dyn narf_block::BlockDeviceSync,
    most: u32,
    complaint: core::fmt::Arguments<'_>,
) -> Result<(), FsError> {
    use core::fmt::Write as _;
    if dev.lba_size() <= most {
        return Ok(());
    }
    let _ = writeln!(narf_console::Writer, "{complaint}");
    Err(FsError::InvalidData)
}

/// Source/options constructor retained for drivers and external filesystems.
pub type FsBuilder = fn(source: &str, data: &str) -> Result<TcbArc<dyn FsInstance>, FsError>;
pub type FsInit = fn(&MountRequest<'_>) -> Result<TcbArc<dyn FsInstance>, FsError>;
/// The filesystem of a network namespace.
pub type FsOfNet = fn(u64) -> TcbArc<dyn FsInstance>;
/// The filesystem of another namespace of its context.
pub type FsOfNamespace = fn(&MountRequest<'_>, &MadeIn) -> Result<TcbArc<dyn FsInstance>, FsError>;

/// The namespaces of who made a context that a type can show (`fc->net_ns`,
/// `mqueue_init_fs_context`, `cgroup_init_fs_context`). The default is that of the
/// calling task, and for the network the initial one.
#[derive(Clone, Debug, Default)]
pub struct MadeIn {
    net_ns: u64,
    ipc_ns: Option<u64>,
    pid_ns: Option<Arc<dyn PidView>>,
    #[cfg(feature = "cgroup")]
    cgroup_ns: Option<Arc<crate::cgroupfs::CgroupNamespace>>,
}

impl MadeIn {
    /// A network and an IPC namespace by their numbers.
    #[must_use]
    pub fn new(net_ns: u64, ipc_ns: Option<u64>) -> Self {
        Self {
            net_ns,
            ipc_ns,
            pid_ns: None,
            #[cfg(feature = "cgroup")]
            cgroup_ns: None,
        }
    }

    /// This one with a PID namespace.
    #[must_use]
    pub fn in_pid_ns(mut self, ns: Arc<dyn PidView>) -> Self {
        self.pid_ns = Some(ns);
        self
    }

    /// The PID namespace, `None` for the initial one.
    pub(crate) fn pid_ns(&self) -> Option<Arc<dyn PidView>> {
        self.pid_ns.clone()
    }

    /// This one with a cgroup namespace.
    #[cfg(feature = "cgroup")]
    #[must_use]
    pub fn in_cgroup_ns(mut self, ns: Arc<crate::cgroupfs::CgroupNamespace>) -> Self {
        self.cgroup_ns = Some(ns);
        self
    }

    /// The IPC namespace, `None` for the calling task's.
    #[must_use]
    pub fn ipc_ns(&self) -> Option<u64> {
        self.ipc_ns
    }

    /// The cgroup namespace, `None` for the calling task's.
    #[cfg(feature = "cgroup")]
    pub(crate) fn cgroup_ns(&self) -> Option<&crate::cgroupfs::CgroupNamespace> {
        self.cgroup_ns.as_deref()
    }
}

#[derive(Clone, Copy, Debug)]
enum Constructor {
    Simple(FsBuilder),
    Context(FsInit),
    Net(FsOfNet),
    Namespace(FsOfNamespace),
}

/// Whose CAP_SYS_ADMIN it takes to make a new instance of a type, beside the
/// one over the mount namespace it goes into (`mount_capable`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MountOwner {
    /// The host's: a type without `FS_USERNS_MOUNT`.
    Host,
    /// That of the mounter's user namespace.
    User,
    /// That of the user namespace owning the mounter's PID namespace.
    Pid,
    /// That of the user namespace owning the mounter's network namespace.
    Net,
    /// That of the user namespace owning the mounter's IPC namespace.
    Ipc,
    /// That of the user namespace owning the mounter's cgroup namespace.
    Cgroup,
}

/// Registered type, separate from a mounted `FsInstance`.
#[derive(Clone, Copy, Debug)]
pub struct FileSystemType {
    pub name: &'static str,
    pub requires_device: bool,
    /// Permit `name.subtype` lookups, e.g. `fuse.sshfs`.
    pub subtypes: bool,
    /// Whether `/proc/filesystems` lists the name. A NARF alias that
    /// `mount(2)` accepts for a Linux type (`shm`, `procfs`, `fat32`, ...) is
    /// not a registered Linux type, so it is left out (see [`Self::alias`]).
    pub listed: bool,
    /// Who may make an instance of it. The mount system calls ask; `init`
    /// does not.
    pub owner: MountOwner,
    constructor: Constructor,
}

impl FileSystemType {
    pub const fn new(name: &'static str, init: FsInit) -> Self {
        Self {
            name,
            requires_device: false,
            subtypes: false,
            listed: true,
            owner: MountOwner::Host,
            constructor: Constructor::Context(init),
        }
    }

    /// A type that shows a network namespace, the one that its context was made in
    /// (`kobj_ns_grab_current`), and is mounted by who administers that one.
    pub const fn of_net(name: &'static str, instance: FsOfNet) -> Self {
        Self {
            name,
            requires_device: false,
            subtypes: false,
            listed: true,
            owner: MountOwner::Net,
            constructor: Constructor::Net(instance),
        }
    }

    /// A type that shows another namespace that its context was made in, of the kind
    /// that `owner` names.
    pub const fn of_namespace(
        name: &'static str,
        owner: MountOwner,
        instance: FsOfNamespace,
    ) -> Self {
        Self {
            name,
            requires_device: false,
            subtypes: false,
            listed: true,
            owner,
            constructor: Constructor::Namespace(instance),
        }
    }

    /// This descriptor for a type that Linux gives `FS_USERNS_MOUNT`. `owner`
    /// is the namespace its `init_fs_context` puts in `fc->user_ns`.
    pub const fn owned_by(mut self, owner: MountOwner) -> Self {
        self.owner = owner;
        self
    }

    /// This descriptor as an alias: mountable by name, not listed in
    /// `/proc/filesystems`, which lists only registered Linux types.
    pub const fn alias(mut self) -> Self {
        self.listed = false;
        self
    }

    /// [`Self::init_in`] for the calling task's namespaces.
    pub fn init(&self, request: &MountRequest<'_>) -> Result<TcbArc<dyn FsInstance>, FsError> {
        self.init_in(request, &MadeIn::new(crate::sysfs::mounter_net_ns(), None))
    }

    /// Make an instance, for a type that shows a namespace that of `made_in`
    /// (`vfs_get_tree`).
    pub fn init_in(
        &self,
        request: &MountRequest<'_>,
        made_in: &MadeIn,
    ) -> Result<TcbArc<dyn FsInstance>, FsError> {
        let normalized;
        let mut request_view;
        let request = if self.requires_device {
            match block_source_name(request.source) {
                Some(name) => {
                    // An active swap area holds its device exclusively.
                    if crate::swapfile::device_is_active(name) {
                        return Err(FsError::Busy);
                    }
                    // `blkdev_get_by_path(.., BLK_OPEN_WRITE)` on a
                    // write-protected disk is -EACCES/-EROFS on Linux and
                    // mount(8) retries read-only; the disk policy is NARF's
                    // write protection.
                    if !request.read_only && !narf_block::disk_policy::write_allowed(name) {
                        return Err(FsError::ReadOnly);
                    }
                    normalized = alloc::format!("/dev/{name}");
                    request_view = *request;
                    request_view.source = &normalized;
                    &request_view
                }
                None => request,
            }
        } else {
            request
        };
        let fs = match self.constructor {
            Constructor::Simple(builder) => builder(request.source, request.options),
            Constructor::Context(init) => init(request),
            Constructor::Net(instance) => Ok(instance(made_in.net_ns)),
            Constructor::Namespace(instance) => instance(request, made_in),
        }?;
        if request.read_only && self.requires_device {
            // The superblock itself is read-only (mountinfo's per-sb `ro`).
            crate::sb_flags::update(&fs, crate::sb_flags::RDONLY, crate::sb_flags::RDONLY);
        }
        Ok(fs)
    }
}

// Lazy installation also makes the core catalog available to early boot and
// kernel tests. Initializing this Vec only copies descriptors, never calls init.
static FSTYPES: IrqSafeSpinLock<Option<TcbVec<FileSystemType>>> = IrqSafeSpinLock::new(None);

/// Register or replace a descriptor. Replacement never accumulates duplicates.
pub fn register_fs_type(fs_type: FileSystemType) {
    let mut guard = FSTYPES.lock();
    let types = guard.get_or_insert_with(builtins::types);
    if let Some(entry) = types.iter_mut().find(|entry| entry.name == fs_type.name) {
        *entry = fs_type;
    } else {
        types.push(fs_type);
    }
}

/// Register a descriptor only if its name is free. Returns `false`
/// — registering nothing — when the name is already taken, built-in
/// or otherwise. This is the module-filesystem path (issue #2952):
/// Linux `register_filesystem` fails `-EBUSY` on a taken name
/// (`fs/filesystems.c:99`), and a loadable module must never replace
/// (shadow) a built-in type the way [`register_fs_type`] replaces.
pub fn try_register_fs_type(fs_type: FileSystemType) -> bool {
    let mut guard = FSTYPES.lock();
    let types = guard.get_or_insert_with(builtins::types);
    if types.iter().any(|entry| entry.name == fs_type.name) {
        return false;
    }
    types.push(fs_type);
    true
}

/// Remove the descriptor for `name`, but only while its constructor
/// is still `init` — the module-filesystem unregister path (Linux
/// `unregister_filesystem`, `fs/filesystems.c:129`). The constructor
/// check keeps a module from unregistering a built-in that replaced
/// its name after it registered. Returns whether an entry was
/// removed. Live mounts are unaffected: they hold their
/// `TcbArc<dyn FsInstance>`, not the descriptor.
pub fn unregister_fs_type_if(name: &str, init: FsInit) -> bool {
    let mut guard = FSTYPES.lock();
    let types = guard.get_or_insert_with(builtins::types);
    let Some(pos) = types.iter().position(|entry| {
        entry.name == name
            && matches!(entry.constructor, Constructor::Context(f) if f as usize == init as usize)
    }) else {
        return false;
    };
    types.remove(pos);
    true
}

/// Register a source/options constructor for a filesystem without a block device.
pub fn register_fstype(name: &'static str, builder: FsBuilder) {
    register_fs_type(FileSystemType {
        name,
        requires_device: false,
        subtypes: false,
        listed: true,
        owner: MountOwner::Host,
        constructor: Constructor::Simple(builder),
    });
}

/// Register a block-device filesystem. The builder resolves its source and
/// validates options; the metadata controls `/proc/filesystems`' nodev column.
/// Register a device-backed type whose constructor needs the mount context.
///
/// The `FsBuilder` shape (source + data only) cannot express the ownership
/// model of FAT, exFAT, ISO 9660 or UDF: those have no POSIX metadata on
/// disk, so Linux starts every inode from the MOUNTING TASK's uid, gid and
/// umask and lets `uid=`/`gid=`/`umask=` override. A constructor registered
/// here sees all three.
pub fn register_block_fstype_ctx(name: &'static str, init: FsInit) {
    register_fs_type(FileSystemType {
        name,
        requires_device: true,
        subtypes: false,
        listed: true,
        owner: MountOwner::Host,
        constructor: Constructor::Context(init),
    });
}

/// [`register_block_fstype_ctx`] for a NARF alias of a Linux type
/// ([`FileSystemType::alias`]).
pub fn register_block_fstype_alias_ctx(name: &'static str, init: FsInit) {
    register_fs_type(
        FileSystemType {
            name,
            requires_device: true,
            subtypes: false,
            listed: true,
            owner: MountOwner::Host,
            constructor: Constructor::Context(init),
        }
        .alias(),
    );
}

pub fn register_block_fstype(name: &'static str, builder: FsBuilder) {
    register_fs_type(FileSystemType {
        name,
        requires_device: true,
        subtypes: false,
        listed: true,
        owner: MountOwner::Host,
        constructor: Constructor::Simple(builder),
    });
}

/// Lookup a descriptor without running any filesystem code. Exact names win
/// over subtype matches. The returned copy can be initialized outside the lock.
pub fn lookup_fstype(name: &str) -> Option<FileSystemType> {
    let mut guard = FSTYPES.lock();
    let types = guard.get_or_insert_with(builtins::types);
    types
        .iter()
        .find(|entry| entry.name == name)
        .or_else(|| {
            let (base, subtype) = name.split_once('.')?;
            types
                .iter()
                .find(|entry| entry.subtypes && entry.name == base && !subtype.is_empty())
        })
        .copied()
}

/// Snapshot the same catalog used by mount and fsopen.
pub fn registered_fstypes() -> Vec<FileSystemType> {
    FSTYPES
        .lock()
        .get_or_insert_with(builtins::types)
        .iter()
        .copied()
        .collect()
}

/// Filesystem-type registration admission (#2952/#3978; Linux
/// `register_filesystem` / `get_fs_type`, fs/filesystems.c): a type
/// name is a single token, registration of a duplicate name is
/// `-EBUSY`, and a module-provided type must not shadow a builtin
/// (the .ko claiming `minix` while the builtin also registers is the
/// dual-build trap from the #3977 lane). Unregister is refused while
/// mounts of the type are live.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FsTypeOwner {
    Builtin,
    Module { module_id: u64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FsRegisterVerdict {
    Admit,
    /// Name is empty, too long, or contains `/`, whitespace, or NUL.
    RefuseBadName,
    /// Same name already registered by the same owner kind.
    RefuseDuplicate,
    /// Module trying to shadow a builtin name (or vice versa).
    RefuseShadow,
    /// Nodev filesystems (proc/sysfs shape) need no device; a type
    /// claiming both nodev and block-device requirement is invalid.
    RefuseContradictoryFlags,
}

pub const FS_TYPE_NAME_MAX: usize = 32;

pub fn fs_type_name_valid(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= FS_TYPE_NAME_MAX
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

#[derive(Clone, Copy, Debug, Default)]
pub struct FsRegisterFacts {
    pub existing_owner: Option<FsTypeOwner>,
    pub nodev: bool,
    pub requires_block_dev: bool,
}

pub fn fs_register_verdict(
    name: &str,
    owner: FsTypeOwner,
    facts: FsRegisterFacts,
) -> FsRegisterVerdict {
    if !fs_type_name_valid(name) {
        return FsRegisterVerdict::RefuseBadName;
    }
    if facts.nodev && facts.requires_block_dev {
        return FsRegisterVerdict::RefuseContradictoryFlags;
    }
    match facts.existing_owner {
        None => FsRegisterVerdict::Admit,
        Some(existing) => {
            let same_kind = matches!(
                (existing, owner),
                (FsTypeOwner::Builtin, FsTypeOwner::Builtin)
                    | (FsTypeOwner::Module { .. }, FsTypeOwner::Module { .. })
            );
            if same_kind {
                FsRegisterVerdict::RefuseDuplicate
            } else {
                FsRegisterVerdict::RefuseShadow
            }
        }
    }
}

/// Unregister decision: live mounts pin the type; a module type also
/// needs its module refcount at zero. Builtins never unregister.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FsUnregisterVerdict {
    Admit,
    RefuseLiveMounts(u32),
    RefuseModuleInUse,
    RefuseBuiltin,
    RefuseUnknown,
}

pub fn fs_unregister_verdict(
    owner: Option<FsTypeOwner>,
    live_mounts: u32,
    module_refs: u32,
) -> FsUnregisterVerdict {
    match owner {
        None => FsUnregisterVerdict::RefuseUnknown,
        Some(FsTypeOwner::Builtin) => FsUnregisterVerdict::RefuseBuiltin,
        Some(FsTypeOwner::Module { .. }) => {
            if live_mounts > 0 {
                FsUnregisterVerdict::RefuseLiveMounts(live_mounts)
            } else if module_refs > 0 {
                FsUnregisterVerdict::RefuseModuleInUse
            } else {
                FsUnregisterVerdict::Admit
            }
        }
    }
}

/// Mount-source requirement by type shape: nodev types ignore the
/// source, block types require a device path, and `none`-source
/// mounts of a block type are `-EINVAL` in Linux.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FsMountSource {
    Ignored,
    DeviceRequired,
    RefuseMissingDevice,
}

pub fn fs_mount_source(nodev: bool, source_present: bool) -> FsMountSource {
    if nodev {
        FsMountSource::Ignored
    } else if source_present {
        FsMountSource::DeviceRequired
    } else {
        FsMountSource::RefuseMissingDevice
    }
}

/// `/proc/filesystems` rendering shape: nodev types are prefixed
/// `nodev\t`, block types a bare tab. The planner returns the prefix
/// so the proc renderer and tests agree.
pub const fn fs_proc_filesystems_prefix(nodev: bool) -> &'static str {
    if nodev {
        "nodev\t"
    } else {
        "\t"
    }
}

#[cfg(test)]
mod wave3_fs_registry_admission_tests {
    use super::*;

    #[test]
    fn name_domain() {
        assert!(fs_type_name_valid("ext4"));
        assert!(fs_type_name_valid("fuseblk"));
        assert!(!fs_type_name_valid(""));
        assert!(!fs_type_name_valid("ext/4"));
        assert!(!fs_type_name_valid("ext 4"));
        assert!(!fs_type_name_valid(&"x".repeat(33)));
    }

    #[test]
    fn register_matrix() {
        let none = FsRegisterFacts::default();
        assert_eq!(
            fs_register_verdict("minix", FsTypeOwner::Builtin, none),
            FsRegisterVerdict::Admit
        );
        let builtin_there = FsRegisterFacts {
            existing_owner: Some(FsTypeOwner::Builtin),
            ..none
        };
        assert_eq!(
            fs_register_verdict("minix", FsTypeOwner::Module { module_id: 7 }, builtin_there),
            FsRegisterVerdict::RefuseShadow
        );
        assert_eq!(
            fs_register_verdict("minix", FsTypeOwner::Builtin, builtin_there),
            FsRegisterVerdict::RefuseDuplicate
        );
        let contradictory = FsRegisterFacts {
            nodev: true,
            requires_block_dev: true,
            ..none
        };
        assert_eq!(
            fs_register_verdict("weird", FsTypeOwner::Builtin, contradictory),
            FsRegisterVerdict::RefuseContradictoryFlags
        );
    }

    #[test]
    fn unregister_matrix() {
        assert_eq!(
            fs_unregister_verdict(Some(FsTypeOwner::Module { module_id: 1 }), 0, 0),
            FsUnregisterVerdict::Admit
        );
        assert_eq!(
            fs_unregister_verdict(Some(FsTypeOwner::Module { module_id: 1 }), 2, 0),
            FsUnregisterVerdict::RefuseLiveMounts(2)
        );
        assert_eq!(
            fs_unregister_verdict(Some(FsTypeOwner::Builtin), 0, 0),
            FsUnregisterVerdict::RefuseBuiltin
        );
        assert_eq!(
            fs_unregister_verdict(None, 0, 0),
            FsUnregisterVerdict::RefuseUnknown
        );
    }

    #[test]
    fn mount_source_and_proc_prefix() {
        assert_eq!(fs_mount_source(true, false), FsMountSource::Ignored);
        assert_eq!(fs_mount_source(false, true), FsMountSource::DeviceRequired);
        assert_eq!(
            fs_mount_source(false, false),
            FsMountSource::RefuseMissingDevice
        );
        assert_eq!(fs_proc_filesystems_prefix(true), "nodev\t");
        assert_eq!(fs_proc_filesystems_prefix(false), "\t");
    }
}
