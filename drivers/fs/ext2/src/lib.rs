// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! ext2 Filesystem Driver for NARF.
//!
//! Clean-room implementation. No GPL Linux `fs/ext2/*` or `fs/ext4/*`,
//! GRUB, e2fsprogs, FreeBSD ext2, or any other GPL/LGPL ext2 source
//! was consulted while writing this crate; every layout, magic
//! number, and algorithm trace back to one of the public references
//! below. Per-file headers cite the specific section consulted.
//!
//! References (entire crate). Every source below is **freely
//! available** — no paywall, no signup, no NDA required to read or
//! redistribute:
//!
//! - Card, Ts'o, Tweedie. _Design and Implementation of the Second
//!   Extended Filesystem_, the original 1994 design paper. Hosted
//!   gratis on Theodore Ts'o's MIT page:
//!   <https://web.mit.edu/tytso/www/linux/ext2intro.html>
//! - Rusling, _The Second Extended File System: Internal Layout_,
//!   originally on kernelnewbies.org wiki (CC-BY-SA).
//! - OSDev Wiki, "Ext2" — algorithmic narrative only (no code
//!   reproductions). Wiki content is CC-BY-SA 4.0:
//!   <https://wiki.osdev.org/Ext2>
//! - IBM developerWorks, "Anatomy of the Linux file system" —
//!   general principles only; freely readable.
//! - Specs/research notes vendored in `specification/` and
//!   `research/` (this repository, project license).

#![no_std]

extern crate alloc;

mod creator;
pub mod dir;
pub mod dir_mut;
pub mod extent;
mod fileattr;
pub mod fitrim;
pub mod group_desc;
pub mod htree;
pub mod inode;
pub mod interop;
pub mod journal;
mod journal_tests;
pub mod metadata_csum;
pub mod mount_opts;
pub mod node;
pub mod registry;
pub mod superblock;
#[doc(hidden)]
pub mod testing;
pub mod volume;

mod tests;

/// ext2 magic. Stored at offset 56 of the superblock, little-endian.
/// Source: OSDev Wiki "Ext2 — Superblock", Rusling §"Superblock".
pub const EXT2_SUPER_MAGIC: u16 = 0xEF53;

/// The reserved root inode number (per the design paper §"Inodes" /
/// OSDev Wiki "Ext2 — Reserved Inodes"). Inode 1 is the bad-blocks
/// inode; inode 2 is the volume's root directory.
pub const EXT2_ROOT_INO: u32 = 2;

// ── Stage::Late factory registration ──────────────────────────────
//
// Wires the ext2/3/4 driver into narf_filesystem::root_mount so the
// boot path's auto-mount walker can construct an Ext2Volume from
// any `TcbArc<dyn BlockDeviceSync>` whose superblock detect_filesystem
// classified as `FsType::Ext`.
//
// Path:
//   register_fs_factory(FsType::Ext, ext_factory)
//   ext_factory(dev) wraps `dev` in `SyncBlock` → `BlockDevice`,
//     then block_on's `Ext2Volume::mount(async_dev, domain)`.

pub fn register_initcalls() {
    use narf_init::{InitResult, Stage};
    narf_init::register(Stage::Subsys, "ext-fs-factory", || {
        narf_filesystem::root_mount::register_fs_factory(
            narf_block::fs_detect::FsType::Ext,
            ext_factory,
        );
        register_fstypes();
        InitResult::Ok
    });
}

/// Factory for FsType::Ext. Wraps the sync block device in a
/// SyncBlock bridge, then block_on's the async mount path.
///
/// Errors bubble up unchanged so the root-mount walker can log the
/// reason and try the next candidate device.
fn ext_factory(
    dev: narf_lib::tcb_arena::TcbArc<dyn narf_block::BlockDeviceSync>,
) -> Result<narf_lib::tcb_arena::TcbArc<dyn narf_filesystem::FsInstance>, narf_filesystem::FsError>
{
    let read_only = dev.is_read_only();
    let volume = registry::mount(dev, read_only)?;
    Ok(volume as narf_lib::tcb_arena::TcbArc<dyn narf_filesystem::FsInstance>)
}

/// Register named mount constructors without mounting a volume.
pub fn register_fstypes() {
    narf_filesystem::register_block_fstype_ctx("ext2", build_ext2);
    narf_filesystem::register_block_fstype_ctx("ext3", build_named);
    // `ext4-module-only` leaves the name to `ext4.ko`.
    #[cfg(not(feature = "ext4-module-only"))]
    narf_filesystem::register_block_fstype_ctx("ext4", build_named);
}

/// `mount -t ext2 <source>`: the rename flags are those of `fs/ext2`.
fn build_ext2(
    request: &narf_filesystem::MountRequest<'_>,
) -> Result<narf_lib::tcb_arena::TcbArc<dyn narf_filesystem::FsInstance>, narf_filesystem::FsError>
{
    build_typed(request, true)
}

/// `mount -t ext3 <source>` and `mount -t ext4 <source>`.
fn build_named(
    request: &narf_filesystem::MountRequest<'_>,
) -> Result<narf_lib::tcb_arena::TcbArc<dyn narf_filesystem::FsInstance>, narf_filesystem::FsError>
{
    build_typed(request, false)
}

/// The device's volume, honouring a read-only
/// request (`MS_RDONLY`, or `ro` in the data). A read-write request the
/// volume cannot honour fails the way Linux's does:
/// - a feature Linux does not know: `ext4_fill_super`'s EINVAL;
/// - the READONLY feature: Linux mounts read-only without an error, and so
///   does this;
/// - a filesystem Linux would write and NARF does not, or a read-only
///   device under `narf.disks=`: EROFS, which makes libmount retry
///   read-only ("write-protected, mounted read-only"), so mountinfo stays
///   truthful.
fn build_typed(
    request: &narf_filesystem::MountRequest<'_>,
    ext2_type: bool,
) -> Result<narf_lib::tcb_arena::TcbArc<dyn narf_filesystem::FsInstance>, narf_filesystem::FsError>
{
    use narf_filesystem::FsError;
    use volume::sb_state::Refusal;

    mount_opts::validate_remount(request.options)?;
    let read_only = request.read_only || request.options.split(',').any(|o| o == "ro");
    // `Opt_noload`: "noload" and "norecovery" are one option.
    let noload = request
        .options
        .split(',')
        .any(|o| o == "noload" || o == "norecovery");
    let name = request
        .source
        .strip_prefix("/dev/")
        .unwrap_or(request.source);
    let dev = narf_block::find_block_device(name).ok_or(FsError::NotFound)?;
    let mut policy = mount_opts::parse_policy(request.options);
    policy.ext2_type = ext2_type;
    let volume = registry::mount_with_options(dev, read_only, noload, policy)?;
    if !read_only && volume.is_read_only() {
        return match volume.refusal() {
            Some(Refusal::ReadOnlyFeature) => {
                Ok(volume as narf_lib::tcb_arena::TcbArc<dyn narf_filesystem::FsInstance>)
            }
            Some(Refusal::Unsupported(_)) => Err(FsError::InvalidData),
            Some(Refusal::Gate(_)) | None => Err(FsError::ReadOnly),
        };
    }
    Ok(volume as narf_lib::tcb_arena::TcbArc<dyn narf_filesystem::FsInstance>)
}
