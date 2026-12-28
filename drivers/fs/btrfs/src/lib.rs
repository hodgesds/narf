// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Clean-room read-write btrfs driver for single- and multi-device filesystems.
//!
//! The on-disk format is decoded per the authoritative kernel definitions in
//! `include/uapi/linux/btrfs_tree.h` and the read/COW call chains in
//! `fs/btrfs`. This is an independent Rust
//! implementation; no C code is copied.
//!
//! Supported: SINGLE, DUP, RAID0/1/1C3/1C4/10/5/6 chunk profiles, degraded
//! redundant reads, profile-aware multi-device growth, typed device lifecycle
//! and balance conversion, all four btrfs checksum algorithms, zlib/zstd/LZO
//! and uncompressed reads, 4–64 KiB sectors, incremental COW writes, namespace
//! mutations, nested writable subvolume mounts, full and simple qgroup
//! accounting/limits/administration, and subvolume/snapshot ioctls.
//! Unsupported on-disk shapes are rejected precisely rather than mis-read. See
//! the crate `README` for the full matrix and limits.

#![no_std]

extern crate alloc;

use alloc::sync::Arc;
use narf_lib::tcb_arena::TcbArc;

use narf_block::{BlockDeviceSync, SyncBlock};
use narf_filesystem::{FsError, FsInstance};

pub mod allocator;
pub(crate) mod backref;
pub(crate) mod bio;
pub(crate) mod block_group;
pub mod btree;
pub(crate) mod cache_budget;
pub mod checksum;
pub mod chunk;
pub mod crash_check;
mod creator;
pub mod csum;
pub mod cycles;
pub mod databuf;
pub(crate) mod dead_roots;
pub mod decompress_cache;
pub(crate) mod device_opts;
pub mod dir;
pub(crate) mod discard;
pub mod extent;
pub mod format;
pub mod harness;
pub(crate) mod info_ioctl;
pub mod inode;
pub mod interop;
pub mod lzo;
pub mod mount_opts;
pub mod node;
pub(crate) mod out_of_line;
pub mod registry;
pub(crate) mod repair;
pub mod roots;
pub mod rw_gate;
pub(crate) mod space_info;
pub mod stats;
pub(crate) mod sysfs;
pub(crate) mod tree_checker;
pub(crate) mod txn_gate;
pub mod volume;
pub(crate) mod workspace;
pub mod write;

mod orphans;
mod raid56;
#[cfg(feature = "kernel-test")]
mod tests;

/// Register both the root auto-mount factory (used when `fs_detect` finds a
/// btrfs superblock on a device) and the classic `mount -t btrfs` builder.
/// Called before the staged init registry runs.
pub fn register_initcalls() {
    use narf_init::{InitResult, Stage};
    narf_init::register(Stage::Subsys, "btrfs-factory", || {
        narf_filesystem::root_mount::register_fs_factory(
            narf_block::fs_detect::FsType::Btrfs,
            btrfs_factory,
        );
        register_fstypes();
        InitResult::Ok
    });
    crash_check::register();
}

/// Root auto-mount factory: mount the btrfs volume on a synchronously-bridged
/// block device.
fn btrfs_factory(dev: TcbArc<dyn BlockDeviceSync>) -> Result<TcbArc<dyn FsInstance>, FsError> {
    let devices = discover_members(dev.clone());
    // A disk `narf.disks=` protects is mounted as it is, its log with it.
    let guarded = dev.is_read_only();
    let volume = narf_filesystem::fs_registry::mount_wait(registry::mount_with(
        &dev, devices, None, guarded, guarded,
    ))?;
    Ok(volume)
}

/// Put the requested source first, then offer every other registered block
/// device to the FSID/devid-aware mount path. Foreign filesystems are ignored.
pub(crate) fn discover_members(
    source: TcbArc<dyn BlockDeviceSync>,
) -> alloc::vec::Vec<Arc<SyncBlock>> {
    let mut devices = alloc::vec![SyncBlock::new(source.clone())];
    for entry in narf_block::block_devices() {
        // `narf.disks=boot-only`: never pull a disk other than the boot
        // medium into a volume as a member.
        if !narf_block::disk_policy::automount_allowed(entry.name) {
            continue;
        }
        if !TcbArc::ptr_eq(&source, &entry.dev) {
            devices.push(SyncBlock::new(entry.dev));
        }
    }
    devices
}

/// Parse the `mount -t btrfs` option string into an optional subvolume selector.
/// Accepts every option [`mount_opts::parse`] accepts; format-affecting or
/// unknown options are `Unsupported`.
pub fn parse_mount_subvol(options: &str) -> Result<Option<volume::Subvol>, FsError> {
    Ok(mount_opts::parse(options)?.subvol)
}

/// `mount -t btrfs <source>` constructor. Resolves the source to a registered
/// block device and honours `subvol=`/`subvolid=`, the recorded data options
/// and a read-only request (`MS_RDONLY`, `fsconfig(ro)`, or `ro` in the data).
fn btrfs_fstype_builder(
    request: &narf_filesystem::MountRequest<'_>,
) -> Result<TcbArc<dyn FsInstance>, FsError> {
    let options = mount_opts::parse(request.options)?;
    let source = request.source;
    let name = source.strip_prefix("/dev/").unwrap_or(source);
    let dev = narf_block::find_block_device(name).ok_or(FsError::NotFound)?;
    let devices = discover_members(dev.clone());
    // A read-only request really mounts read-only: no commit timer, and no
    // device write but the replay of a pending log, which
    // `rescue=nologreplay` does without. Every mount of one filesystem is a
    // view over one shared instance (see `registry`), whatever subvolume it
    // selects.
    let read_only = request.read_only || options.read_only;
    options.check(read_only)?;
    let volume = narf_filesystem::fs_registry::mount_wait(registry::mount_with(
        &dev,
        devices,
        options.subvol.clone(),
        read_only,
        options.nologreplay,
    ))?;
    // A read-write request that cannot be honoured — the device is read-only
    // under `narf.disks=`, or the write-safety gate (`rw_gate`) refused — fails
    // with EROFS rather than handing back a read-only volume behind an `rw`
    // mount. libmount then retries with MS_RDONLY, as it does for a
    // write-protected disk on Linux, and mountinfo stays truthful.
    if !read_only && volume.is_read_only() {
        return Err(FsError::ReadOnly);
    }
    let mut options = options;
    device_opts::apply(&volume, &mut options);
    volume.set_mount_options(options);
    Ok(volume)
}

/// Register the named mount constructor without building a volume.
pub fn register_fstypes() {
    narf_filesystem::register_block_fstype_ctx("btrfs", btrfs_fstype_builder);
}
