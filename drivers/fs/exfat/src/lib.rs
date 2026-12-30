// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! exFAT (Extended FAT) Filesystem Driver for NARF.
//!
//! Clean-room implementation. No GPL/LGPL exFAT source (the Linux
//! `fs/exfat/*` tree, Samsung's pre-2019 GPL driver, fuse-exfat, or
//! any other licensed implementation) was consulted while writing
//! this crate. Every layout, magic number, sentinel value, and
//! algorithmic step traces back to one of the public references
//! below. Per-file headers cite the specific spec section consulted.
//!
//! References (entire crate). Every source below is **freely
//! available** — no paywall, no signup, no NDA required to read or
//! redistribute:
//!
//! - "exFAT file system specification" — Microsoft Corporation,
//!   published 2019. The single normative source. Hosted on
//!   Microsoft Learn (publicly readable, no Microsoft account
//!   needed): <https://learn.microsoft.com/en-us/windows/win32/fileio/exfat-specification>
//! - OSDev Wiki, "exFAT" — algorithmic narrative only (no code
//!   reproductions). Wiki content is CC-BY-SA 4.0:
//!   <https://wiki.osdev.org/ExFAT>
//!
//! Background only (not load-bearing for any code in this crate):
//! - Microsoft 2019 announcement opening the exFAT specification and
//!   patents for implementation.
//!
//! Scope: mount + directory walk + file read/write, truncate,
//! fallocate, create/mkdir/unlink/rmdir/rename (same-directory,
//! cross-directory, `RENAME_NOREPLACE`, `RENAME_EXCHANGE`),
//! set-times and the READ_ONLY attribute bit. `volume.rs` carries
//! the §7.1 bitmap allocator, FAT edits, the checks at mount,
//! `VolumeDirty` stamping, and the publish-order barriers;
//! `node.rs` carries the §7.4 / §7.6 / §7.7 entry-group edit
//! path. Symlinks, hard links, device nodes, xattrs, and
//! tmpfiles have no exFAT on-disk form and stay `Unsupported`,
//! as on Linux.

#![no_std]

#[cfg(feature = "builtin")]
extern crate alloc;

use narf_driver_macros::narf_driver;

/// Pure boot-sector decoder: shared by both builds.
pub mod boot;
/// Pure directory-entry decoder: shared by both builds.
pub mod dir;
/// Pure FAT-entry decoder: shared by both builds.
pub mod fat;
#[cfg(feature = "builtin")]
pub mod mount_opts;
#[cfg(feature = "builtin")]
pub mod node;
#[cfg(feature = "builtin")]
pub mod upcase;
#[cfg(feature = "builtin")]
pub mod upcase_table;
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
    name: "exfat",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-or-later",
        author: "narf",
        description: "exFAT filesystem (read-only module, node ops)",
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

/// Module: claim `exfat` through `narf_fs_register2` (read-only
/// intermediate); `-EBUSY` against the built-in type is the
/// load verdict.
#[cfg(feature = "module")]
fn do_register() -> i32 {
    module_probe::register()
}

/// Register the named mount constructor without probing a device.
///
/// Context-aware: exFAT's ownership and permission model is the mount
/// options plus the mounting task's uid, gid and umask (see `mount_opts`).
#[cfg(feature = "builtin")]
pub fn register_fstypes() {
    // A no-op under `module-only`: the name stays free for a
    // loaded `exfat.ko` (#3978).
    #[cfg(not(feature = "module-only"))]
    narf_filesystem::register_block_fstype_ctx("exfat", build_named);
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
        format_args!("exFAT-fs ({name}): unable to set blocksize"),
    )?;
    let fs = narf_filesystem::fs_registry::mount_wait(volume::ExfatVolume::mount_with_opts(
        narf_block::SyncBlock::new(dev),
        narf_driver_runtime::DomainId::DRIVER_0,
        opts,
    ))?;
    Ok(fs)
}
