// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! ISO 9660 (ECMA-119) filesystem driver for NARF.
//!
//! Clean-room implementation. No GPL Linux `fs/isofs/*`, libcdio,
//! libisoburn, GRUB iso9660, or FreeBSD cd9660 source was consulted
//! while writing this crate. Every layout, magic byte, and algorithm
//! traces back to one of the public references below; per-file
//! headers cite the specific ECMA-119 section.
//!
//! References (entire crate). Every source below is **freely
//! available** — no paywall, no signup, no NDA required to read or
//! redistribute:
//!
//! - ECMA-119 (3rd edition, December 2017) — "Volume and File
//!   Structure of CDROM for Information Interchange". The
//!   normative source. ECMA publishes all its standards as
//!   gratis-downloadable PDFs:
//!   <https://www.ecma-international.org/publications-and-standards/standards/ecma-119/>
//! - ISO/IEC 9660 — the same text republished by ISO. (Note: the
//!   ISO-branded copy is paywalled; we cite the ECMA edition above
//!   which is the identical text and is gratis.)
//! - OSDev Wiki, "ISO 9660" — narrative algorithmic description
//!   (no code copied). Wiki content is CC-BY-SA 4.0:
//!   <https://wiki.osdev.org/ISO_9660>
//! - Specs/research notes vendored in `specification/` and
//!   `research/` (this repository, project license).
//!
//! Read-only by design: ISO 9660 is the on-disc CD/DVD layout —
//! authoring tools (mkisofs, xorriso) build images offline. All
//! mutating `DirOps`/`FileOps` methods return `FsError::ReadOnly`.

#![no_std]

#[cfg(feature = "builtin")]
extern crate alloc;

use narf_driver_macros::narf_driver;

/// Pure descriptor decoder: shared by both builds.
pub mod descriptor;
/// Pure directory-record decoder: shared by both builds.
pub mod dir;
#[cfg(feature = "builtin")]
pub mod node;
#[cfg(feature = "builtin")]
pub mod volume;

#[cfg(feature = "builtin")]
pub mod mount_opts;

#[cfg(feature = "module")]
mod module_probe;

#[cfg(feature = "builtin")]
mod tests;

narf_driver! {
    name: "iso9660",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-or-later",
        author: "narf",
        description: "ISO 9660 filesystem (read-only module, node ops)",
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

/// Module: claim the `iso9660` type through `narf_fs_register2`;
/// `-EBUSY` against a kernel still registering the built-in type
/// is the load verdict.
#[cfg(feature = "module")]
fn do_register() -> i32 {
    module_probe::register()
}

/// ISO 9660 logical block size — fixed at 2048 bytes by ECMA-119
/// §6.1.2 ("Logical Sector"). The standard allows 512/1024 only as
/// edge cases that no real disc uses; this driver requires the
/// underlying `BlockDevice` to report `logical_block_size() == 2048`
/// for a 1:1 sector mapping. Devices with a smaller LBS need to be
/// wrapped in an aggregator beforehand (or use `RamBlockDevice` with
/// `lbs = 2048`, as the in-tree tests do).
pub const SECTOR_SIZE: usize = 2048;

/// Register the named mount constructor without probing a device.
/// A no-op under `module-only`: the name stays free for a loaded
/// `iso9660.ko` (#3978).
#[cfg(feature = "builtin")]
pub fn register_fstypes() {
    #[cfg(not(feature = "module-only"))]
    narf_filesystem::register_block_fstype("iso9660", build_named);
}

#[cfg(all(feature = "builtin", not(feature = "module-only")))]
fn build_named(
    source: &str,
    options: &str,
) -> Result<narf_lib::tcb_arena::TcbArc<dyn narf_filesystem::FsInstance>, narf_filesystem::FsError>
{
    let opts = mount_opts::parse(options)?;
    let name = source.strip_prefix("/dev/").unwrap_or(source);
    let dev = narf_block::find_block_device(name).ok_or(narf_filesystem::FsError::NotFound)?;
    narf_filesystem::fs_registry::check_disk_blocks(
        &*dev,
        4096,
        format_args!("ISOFS: unable to set blocksize"),
    )?;
    narf_filesystem::fs_registry::check_disk_blocks(
        &*dev,
        SECTOR_SIZE as u32,
        format_args!(
            "ISOFS: Logical zone size({SECTOR_SIZE}) < hardware blocksize({})",
            dev.lba_size()
        ),
    )?;
    let fs = narf_filesystem::fs_registry::mount_wait(volume::Iso9660Volume::mount_with_opts(
        narf_block::SyncBlock::new(dev),
        narf_driver_runtime::DomainId::DRIVER_0,
        opts,
    ))?;
    Ok(fs)
}
