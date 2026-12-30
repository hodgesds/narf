// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! FAT Filesystem Driver for NARF.
//!
//! The on-disk layout, magic numbers and directory algorithms trace back
//! to the public references below; no LGPL FatFs source was consulted.
//! The FAT entry cache, allocator, sync and data-path request merging
//! follow Linux's `fs/fat` structure (`fatent.rs`, `volume.rs`,
//! `node.rs`). Per-file headers cite the specific sources.
//!
//! References (entire crate). Every source below is **freely
//! available** — no paywall, no signup, no NDA required to read or
//! redistribute:
//!
//! - Microsoft FAT File System Specification (FATGEN v1.03), the
//!   primary normative source. Direct PDF on Microsoft's CDN, no
//!   account required:
//!   <https://download.microsoft.com/download/7/0/3/70320475-7281-420b-8594-531a7bc86e42/fatgen103.pdf>
//! - UEFI Specification v2.10 §13.3 — "File System Format" — the
//!   profile required by EFI System Partitions. UEFI Forum
//!   publishes specs gratis:
//!   <https://uefi.org/specs/UEFI/2.10/13_Protocols_Media_Access.html#file-system-format>
//! - OSDev Wiki, "FAT" — algorithmic descriptions only (no code
//!   copied). Wiki content is CC-BY-SA 4.0:
//!   <https://wiki.osdev.org/FAT>
//! - Specs/research notes vendored in `specification/` and
//!   `research/` (this repository, project license).

#![no_std]

#[cfg(feature = "builtin")]
extern crate alloc;

use narf_driver_macros::narf_driver;
#[cfg(feature = "builtin")]
use narf_lib::tcb_arena::TcbArc;

#[cfg(feature = "builtin")]
pub mod bootlog;
/// Pure BPB decoder: shared by both builds.
pub mod bpb;
#[cfg(feature = "builtin")]
mod creator;
/// Pure directory-entry decoder: shared by both builds.
pub mod dir;
/// Pure FAT-entry decoder: shared by both builds.
pub mod fat;
#[cfg(feature = "builtin")]
mod fatent;
#[cfg(feature = "builtin")]
pub mod fsinfo;
#[cfg(feature = "builtin")]
pub mod mount_opts;
#[cfg(feature = "builtin")]
pub mod node;
#[cfg(feature = "builtin")]
pub mod volume;

#[cfg(feature = "module")]
mod module_probe;

#[cfg(feature = "builtin")]
mod scope_tests;
#[cfg(feature = "builtin")]
mod tests;
#[cfg(feature = "builtin")]
mod time_tests;
#[cfg(feature = "builtin")]
mod unlinked_tests;

narf_driver! {
    name: "vfat",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-or-later",
        author: "narf",
        description: "FAT filesystem (read-only module, node ops)",
        target_domain: "block",
        required_caps: "FilesystemDriver:Write",
    },
    register: do_register => i32,
    exit: module_probe::exit,
}

#[cfg(feature = "builtin")]
fn do_register() -> i32 {
    register_fstypes();
    0
}

/// Module: claim `vfat` through `narf_fs_register2` (read-only
/// intermediate); `-EBUSY` against the built-in type is the
/// load verdict.
#[cfg(feature = "module")]
fn do_register() -> i32 {
    module_probe::register()
}

#[cfg(feature = "builtin")]
use alloc::sync::Arc;

#[cfg(feature = "builtin")]
use narf_block::BlockDevice;
#[cfg(feature = "builtin")]
use narf_capabilities::{Cap, Grant, Write};
#[cfg(feature = "builtin")]
use narf_filesystem::{registry, DirOps, FsError, FsInstance, MountPoint};
#[cfg(feature = "builtin")]
use narf_lib::id::DomainId;

/// Mount a FAT volume sitting on `device` and register it with the
/// global VFS at `path`. Bridges the `TcbArc<FatVolume<B>>` returned by
/// `FatVolume::mount` (which `FsInstance` is implemented on directly)
/// and `VfsRegistry::mount`'s by-value `F: FsInstance` parameter via
/// a thin newtype.
///
/// Failure modes:
/// - `FsError::InvalidData` — sector 0 holds no BPB of a FAT volume
///   (`Bpb::is_valid`).
/// - `FsError::Io(_)` — the underlying `BlockDevice::submit` returned
///   an error before the mount could read enough sectors.
/// - `FsError::PermissionDenied` — `authority` is revoked or the
///   path is already mounted (mapped through from `VfsRegistry`).
#[cfg(feature = "builtin")]
pub async fn mount_fat<B: BlockDevice + 'static>(
    authority: &Cap<MountPoint, Grant>,
    path: &str,
    device: Arc<B>,
    domain: DomainId,
) -> Result<Cap<MountPoint, Write>, FsError> {
    let vol = volume::FatVolume::mount(device, domain).await?;
    registry().mount(authority, path, FatMount(vol))
}

/// `FsInstance` adapter that owns an `TcbArc<FatVolume<B>>`. Forwards
/// `root` / `name` through; the inner Arc keeps the volume alive
/// for as long as the VFS holds the mount, and any `Cap<MountPoint,_>`
/// derived dentry retains a path back to the live volume.
#[cfg(feature = "builtin")]
struct FatMount<B: BlockDevice + 'static>(narf_lib::tcb_arena::TcbArc<volume::FatVolume<B>>);

#[cfg(feature = "builtin")]
impl<B: BlockDevice + 'static> FsInstance for FatMount<B> {
    fn root(&self) -> TcbArc<dyn DirOps> {
        self.0.root()
    }
    fn name(&self) -> &str {
        self.0.name()
    }
    fn always_read_only(&self) -> bool {
        self.0.always_read_only()
    }
    fn fs_type(&self) -> &str {
        self.0.fs_type()
    }
    fn statfs<'a>(&'a self) -> narf_filesystem::FsFuture<'a, narf_filesystem::FsStat> {
        self.0.statfs()
    }
    fn bdi(&self) -> Option<TcbArc<narf_filesystem::writeback::BackingDevInfo>> {
        self.0.bdi()
    }
    fn backing_identity(&self) -> usize {
        self.0.backing_identity()
    }
    fn kill_sb(&self) {
        self.0.kill_sb();
    }
    fn reconfigure_sb_async<'a>(
        &'a self,
        sb_flags: u64,
        sb_mask: u64,
        options: &'a str,
    ) -> narf_filesystem::FsFuture<'a, ()> {
        self.0.reconfigure_sb_async(sb_flags, sb_mask, options)
    }
}

/// FAT Version
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum FatVersion {
    Fat12,
    Fat16,
    Fat32,
}

// ── Stage::Subsys factory registration ────────────────────────────
//
// Wires the FAT driver into narf_filesystem::root_mount so the
// boot path's auto-mount walker can construct a FatVolume from
// any `TcbArc<dyn BlockDeviceSync>` whose BPB detect_filesystem
// classified as `FsType::Fat`.
//
// Path:
//   register_fs_factory(FsType::Fat, fat_factory)
//   fat_factory(dev) wraps `dev` in `SyncBlock` → `BlockDevice`,
//     then block_on's `FatVolume::mount(async_dev, domain)`.
//
// Shape mirrors `narf_drivers_fs_ext2::ext_factory` — keep them
// aligned so the root-mount integration path stays uniform.

#[cfg(feature = "builtin")]
pub fn register_initcalls() {
    #[cfg(not(feature = "module-only"))]
    use narf_init::InitResult;
    use narf_init::Stage;
    // Under `module-only` no root factory and no type name: root
    // mounts are never module candidates (#3978).
    #[cfg(not(feature = "module-only"))]
    narf_init::register(Stage::Subsys, "fat-fs-factory", || {
        narf_filesystem::root_mount::register_fs_factory(
            narf_block::fs_detect::FsType::Fat,
            fat_factory,
        );
        register_fstypes();
        InitResult::Ok
    });
    // Persistent boot log (`narf.bootlog=<token>`); inert without the arg.
    narf_init::register(Stage::Late, "fat-bootlog", bootlog::start);
}

/// Factory for FsType::Fat. Wraps the sync block device in a
/// SyncBlock bridge, then block_on's the async mount path.
///
/// Errors bubble up unchanged so the root-mount walker can log the
/// reason and try the next candidate device.
#[cfg(feature = "builtin")]
fn fat_factory(
    dev: TcbArc<dyn narf_block::BlockDeviceSync>,
) -> Result<TcbArc<dyn FsInstance>, FsError> {
    use narf_block::SyncBlock;

    // SyncBlock::new returns Arc<SyncBlock> — exactly the
    // `Arc<B: BlockDevice>` shape FatVolume::mount expects.
    let async_dev = SyncBlock::new(dev);
    let vol = narf_filesystem::fs_registry::mount_wait(volume::FatVolume::mount(
        async_dev,
        DomainId::DRIVER_0,
    ))?;
    Ok(vol as TcbArc<dyn FsInstance>)
}

/// Register named mount constructors without mounting a volume.
///
/// Context-aware (`register_block_fstype_ctx`): FAT's ownership and
/// permission model is the mount options plus the mounting task's uid, gid
/// and umask, and the source+data constructor shape cannot see the latter.
#[cfg(feature = "builtin")]
pub fn register_fstypes() {
    // Linux registers `vfat` (and `msdos`); the other names are NARF
    // aliases mount(2) accepts but /proc/filesystems does not list.
    // A no-op under `module-only`: the names stay free for a loaded
    // `vfat.ko` (#3978).
    #[cfg(not(feature = "module-only"))]
    {
        narf_filesystem::register_block_fstype_ctx("vfat", build_named);
        narf_filesystem::register_block_fstype_alias_ctx("fat", build_named);
        narf_filesystem::register_block_fstype_alias_ctx("fat16", build_named);
        narf_filesystem::register_block_fstype_alias_ctx("fat32", build_named);
    }
}

#[cfg(all(feature = "builtin", not(feature = "module-only")))]
fn build_named(
    request: &narf_filesystem::MountRequest<'_>,
) -> Result<narf_lib::tcb_arena::TcbArc<dyn narf_filesystem::FsInstance>, narf_filesystem::FsError>
{
    let opts = mount_opts::parse(request.options, request.uid, request.gid, request.umask)?;
    let name = request
        .source
        .strip_prefix("/dev/")
        .unwrap_or(request.source);
    let dev = narf_block::find_block_device(name).ok_or(narf_filesystem::FsError::NotFound)?;
    narf_filesystem::fs_registry::check_disk_blocks(
        &*dev,
        4096,
        format_args!("FAT-fs ({name}): unable to set blocksize"),
    )?;
    let async_dev = narf_block::SyncBlock::new(dev);
    let vol = narf_filesystem::fs_registry::mount_wait(volume::FatVolume::mount_with_opts(
        async_dev,
        DomainId::DRIVER_0,
        opts,
    ))?;
    Ok(vol as narf_lib::tcb_arena::TcbArc<dyn FsInstance>)
}
