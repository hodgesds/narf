// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2001-2007 Red Hat, Inc.
// Linux sources for portions of this file:
// - fs/jffs2/super.c (GPL-2.0-or-later, see fs/jffs2/LICENCE)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/fs/jffs2/super.c
// - fs/jffs2/fs.c (GPL-2.0-or-later, see fs/jffs2/LICENCE)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/fs/jffs2/fs.c
//   Original author: David Woodhouse
// Modified for NARF (Rust rewrite). 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! JFFS2, the journalling flash filesystem, on an MTD device.
//!
//! `mount -t jffs2 mtd:<name> /mnt` (or `mtd<N>`, `/dev/mtd<N>`,
//! `/dev/mtdblock<N>`) scans the device, builds every inode in memory
//! and serves it through [`node::Jffs2Node`]. Images made by Linux and
//! `mkfs.jffs2` mount as they are, and what NARF writes mounts on Linux.
//!
//! Read-write needs a device that programs at any 4-byte offset (NOR,
//! RAM, DataFlash-like); on NAND, or a device that refuses writes, a
//! read-write mount answers `EROFS` and `mount(8)` retries read-only.
//!
//! LINUX-GAP (each is noted where it would live):
//! - No NAND write buffer or OOB cleanmarkers (`wbuf.c`): NAND mounts
//!   read-only.
//! - No erase-block summaries (`summary.c`): a mount scans every block,
//!   and summary nodes are treated as dirt.
//! - No extended attributes or ACLs (`xattr.c`, `acl.c`): xattr nodes
//!   are kept and moved by garbage collection but not served.
//! - Compressors: zlib and rtime; no LZO or rubin. A node in either
//!   fails its read with `EIO`.
//! - No background garbage-collection thread (`background.c`):
//!   collection runs when a writer needs space.
//! - `rp_size=` is accepted and shown but does not reserve space for
//!   root.

#![no_std]

extern crate alloc;

pub mod compr;
pub mod format;
pub mod fs;
mod gc;
pub mod node;
mod scan;
pub mod write;

mod tests;

use alloc::string::String;
use alloc::sync::Arc;

use narf_drivers_storage_mtd::{registry as mtd_registry, MtdInfo};
use narf_filesystem::fs_registry::MountRequest;
use narf_filesystem::{DirOps, FsError, FsFuture, FsInstance, FsStat};
use narf_lib::mutex::{Mutex, MutexGuard};
use narf_lib::sync::IrqSafeSpinLock;

use crate::compr::ComprMode;
use crate::format::{JFFS2_MAX_NAME_LEN, JFFS2_SUPER_MAGIC, PAGE_SIZE};
use crate::fs::{Jffs2, OpenInodes, Options};
use narf_lib::tcb_arena::TcbArc;
use narf_lib::tcb_arena::TcbWeak;

/// Options a mount was given, as `jffs2_show_options` prints them.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct MountOpts {
    /// `compr=`, when given.
    pub compr: Option<ComprMode>,
    /// `rp_size=`, in KiB, when given.
    pub rp_size: Option<u32>,
}

/// `jffs2_parse_param`: the options this filesystem knows, after the
/// VFS's own.
pub fn parse_options(options: &str, mtd_size: u64) -> Result<MountOpts, FsError> {
    let mut out = MountOpts::default();
    for opt in narf_filesystem::fsopts::iter(options) {
        if narf_filesystem::fsopts::is_vfs_param(opt.key) {
            continue;
        }
        match (opt.key, opt.value) {
            ("compr", Some("none")) => out.compr = Some(ComprMode::None),
            ("compr", Some("zlib")) => out.compr = Some(ComprMode::ForceZlib),
            // LINUX-GAP: no LZO compressor.
            ("rp_size", Some(v)) => {
                let kib = narf_filesystem::fsopts::kstrtouint(v, 0).ok_or(FsError::InvalidData)?;
                // "Too large reserve pool specified, max is %llu KB".
                if u64::from(kib) * 1024 > mtd_size {
                    return Err(FsError::InvalidData);
                }
                out.rp_size = Some(kib);
            }
            _ => return Err(FsError::InvalidData),
        }
    }
    Ok(out)
}

/// A mounted JFFS2 filesystem (`struct jffs2_sb_info` and its
/// superblock).
pub struct Jffs2Volume {
    pub(crate) fs: Mutex<Jffs2>,
    /// `Jffs2::open`, for whoever cannot wait for `fs`.
    pub(crate) open: Arc<OpenInodes>,
    pub(crate) dev: u64,
    mtd_index: i32,
    opts: IrqSafeSpinLock<MountOpts>,
    self_weak: TcbWeak<Jffs2Volume>,
}

impl core::fmt::Debug for Jffs2Volume {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Jffs2Volume")
            .field("mtd_index", &self.mtd_index)
            .finish()
    }
}

impl Jffs2Volume {
    /// `jffs2_fill_super`: scan `mtd` and build the filesystem.
    pub fn mount(
        mtd: Arc<MtdInfo>,
        read_only: bool,
        options: &str,
    ) -> Result<TcbArc<Self>, FsError> {
        let opts = parse_options(options, mtd.size())?;
        let index = mtd.index();
        let fs = scan::mount(
            mtd,
            Options {
                read_only,
                compr: opts.compr.unwrap_or(ComprMode::Priority),
            },
        )?;
        Ok(TcbArc::new_cyclic(|weak| Self {
            open: Arc::clone(&fs.open),
            fs: Mutex::new(fs),
            dev: narf_filesystem::inode_id::alloc_anon_dev(),
            mtd_index: index,
            opts: IrqSafeSpinLock::new(opts),
            self_weak: weak.clone(),
        }))
    }

    /// Lock the filesystem, without the inodes that were removed and are not
    /// open any more.
    pub(crate) async fn lock_fs(&self) -> MutexGuard<'_, Jffs2> {
        let mut fs = self.fs.lock().await;
        fs.evict_removed();
        fs
    }

    fn arc(&self) -> TcbArc<Self> {
        self.self_weak.upgrade().expect("volume alive while in use")
    }
}

impl FsInstance for Jffs2Volume {
    fn root(&self) -> TcbArc<dyn DirOps> {
        let st = self
            .fs
            .try_lock()
            .and_then(|mut fs| fs.stat(1))
            .unwrap_or(crate::fs::Stat {
                ino: 1,
                mode: format::S_IFDIR | 0o755,
                nlink: 2,
                ..crate::fs::Stat::default()
            });
        node::Jffs2Node::new(self.arc(), 1, st)
    }

    fn name(&self) -> &str {
        "jffs2"
    }

    fn magic(&self) -> u64 {
        JFFS2_SUPER_MAGIC
    }

    /// `buf->f_fsid.val[0] = JFFS2_SUPER_MAGIC; buf->f_fsid.val[1] =
    /// c->mtd->index`.
    fn statfs_fsid(&self) -> Option<u64> {
        Some(JFFS2_SUPER_MAGIC | ((self.mtd_index as u32 as u64) << 32))
    }

    /// `jffs2_statfs`.
    fn statfs<'a>(&'a self) -> FsFuture<'a, FsStat> {
        alloc::boxed::Box::pin(async move {
            let fs = self.lock_fs().await;
            let u = fs.usage();
            let page = u64::from(PAGE_SIZE);
            Ok(FsStat {
                blocks: u.flash_size / page,
                blocks_free: u.avail / page,
                blocks_available: u.avail / page,
                files: 0,
                files_free: 0,
                block_size: PAGE_SIZE,
                name_len: JFFS2_MAX_NAME_LEN as u32,
                fragment_size: PAGE_SIZE,
            })
        })
    }

    /// `jffs2_show_options`.
    fn show_options(&self) -> String {
        let o = *self.opts.lock();
        let mut out = String::new();
        if let Some(c) = o.compr {
            out.push_str(match c {
                ComprMode::None => ",compr=none",
                ComprMode::ForceZlib => ",compr=zlib",
                ComprMode::Priority => "",
            });
        }
        if let Some(kib) = o.rp_size {
            out.push_str(&alloc::format!(",rp_size={kib}"));
        }
        out
    }

    /// `evict_inodes`: what was removed and closed is marked obsolete on flash.
    fn kill_sb(&self) {
        if let Some(mut fs) = self.fs.try_lock() {
            fs.evict_removed();
        }
    }

    fn always_read_only(&self) -> bool {
        self.fs.try_lock().is_some_and(|fs| fs.read_only)
    }

    /// `jffs2_reconfigure`: new options, and read-only on or off. Going
    /// read-write needs a medium this driver can write.
    fn reconfigure_sb_async<'a>(
        &'a self,
        sb_flags: u64,
        sb_mask: u64,
        options: &'a str,
    ) -> FsFuture<'a, ()> {
        alloc::boxed::Box::pin(async move {
            use narf_filesystem::sb_flags::RDONLY;
            let mut fs = self.lock_fs().await;
            let new = parse_options(options, u64::from(fs.nr_blocks) * u64::from(fs.sector_size))?;
            if sb_mask & RDONLY != 0 {
                let ro = sb_flags & RDONLY != 0;
                if !ro && !fs.can_write {
                    return Err(FsError::ReadOnly);
                }
                // `sb_prepare_remount_readonly`: the last close of a removed
                // file writes.
                if ro && !fs.read_only && self.open.any_removed() {
                    return Err(FsError::Busy);
                }
                fs.read_only = ro;
            }
            if let Some(c) = new.compr {
                fs.compr = c;
            }
            let mut o = self.opts.lock();
            if new.compr.is_some() {
                o.compr = new.compr;
            }
            if new.rp_size.is_some() {
                o.rp_size = new.rp_size;
            }
            Ok(())
        })
    }

    fn reconfigure_sb(&self, sb_flags: u64, sb_mask: u64, options: &str) -> Result<(), FsError> {
        narf_filesystem::fs_registry::mount_wait(
            self.reconfigure_sb_async(sb_flags, sb_mask, options),
        )
    }
}

/// `jffs2_get_tree` / `get_tree_mtd`: the MTD device a mount source
/// names: `mtd:<name>`, `mtd<N>`, `/dev/mtd<N>` or `/dev/mtdblock<N>`.
pub fn resolve_source(source: &str) -> Result<Arc<MtdInfo>, FsError> {
    if let Some(name) = source.strip_prefix("mtd:") {
        return mtd_registry::get_by_name(name).ok_or(FsError::NoDevice);
    }
    let s = source.strip_prefix("/dev/").unwrap_or(source);
    let num = s
        .strip_prefix("mtdblock")
        .or_else(|| s.strip_prefix("mtd"))
        .ok_or(FsError::InvalidData)?;
    let index: u32 = num.parse().map_err(|_| FsError::InvalidData)?;
    mtd_registry::get(index).ok_or(FsError::NoDevice)
}

fn build(req: &MountRequest<'_>) -> Result<TcbArc<dyn FsInstance>, FsError> {
    let mtd = resolve_source(req.source)?;
    let fs = Jffs2Volume::mount(mtd, req.read_only, req.options)? as TcbArc<dyn FsInstance>;
    if req.read_only {
        // The superblock itself is read-only (mountinfo's per-sb `ro`).
        use narf_filesystem::sb_flags::{update, RDONLY};
        update(&fs, RDONLY, RDONLY);
    }
    Ok(fs)
}

/// Register `jffs2` with the mount table. It is a `nodev` type on Linux
/// (no `FS_REQUIRES_DEV`: the source is an MTD device, not a block
/// device).
pub fn register_fstypes() {
    narf_filesystem::register_fs_type(narf_filesystem::FileSystemType::new("jffs2", build));
}
