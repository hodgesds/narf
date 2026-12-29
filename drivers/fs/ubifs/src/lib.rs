// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2006-2008 Nokia Corporation.
// Linux sources for portions of this file:
// - fs/ubifs/super.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/fs/ubifs/super.c
//   Original authors: Artem Bityutskiy, Adrian Hunter
// - fs/ubifs/crypto.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/fs/ubifs/crypto.c
//   Original authors: not named in the file (no copyright or author notice)
// Modified for NARF (Rust rewrite). 2026-12-15. The fscrypt operations
// (`ubifs_crypt_operations`) follow crypto.c; attribution updated 2026-12-16.
// The licence is GPL-2.0-only, as the Linux files it derives from are.
// Linux kernel credits: see LICENSES.md.

//! UBIFS, the flash filesystem that runs on a UBI volume.
//!
//! `mount -t ubifs -o ro ubi0:rootfs /mnt` (or `ubi0_1`, `ubi1`,
//! `ubi:rootfs`, `/dev/ubi0_1`) reads the superblock and master node,
//! loads the index, replays the journal and serves the tree through
//! [`node::UbifsNode`]. Images made by `mkfs.ubifs` and by Linux mount
//! as they are, including after a power cut: the torn tail of the
//! journal is dropped in memory, as Linux does on a read-only mount.
//!
//! This is a read-only port: a read-write mount answers `EROFS`, and
//! `mount(8)` then retries read-only.
//!
//! LINUX-GAP (each is noted where it would live):
//! - No writes: no journal (`journal.c`), commit (`commit.c`,
//!   `tnc_commit.c`), garbage collection (`gc.c`), LEB properties
//!   (`lprops.c`, `lpt.c`, `lpt_commit.c`) or budgeting.
//! - The whole index is read into memory at mount, not paged in as
//!   lookups need it (`tnc.c`'s znode cache).
//! - `statfs` counts space from the master node's totals; the LEB
//!   properties tree is not read, so journal changes since the last
//!   commit are not counted.
//! - No authentication (`auth.c`): such images are refused. fscrypt
//!   (`crypto.c`) is read-only like the rest: encrypted images mount and
//!   unlock with `FS_IOC_ADD_ENCRYPTION_KEY`, nothing is encrypted anew
//!   (setting a policy is `EROFS`).
//! - No bulk read (`bulk_read` is accepted and shown); data CRCs are
//!   always checked, whatever `chk_data_crc` says.
//! - Extended attributes are served by name; no ACL or security-label
//!   handlers.

#![no_std]

extern crate alloc;

pub mod compr;
pub mod format;
pub mod fs;
mod lzo;
pub mod mount;
pub mod node;
pub mod scan;
pub mod tnc;

mod tests;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_drivers_storage_mtd::ubi::{self, UbiVolumeDesc, VolumeMode};
use narf_filesystem::fs_registry::MountRequest;
use narf_filesystem::fscrypt::{FsParams, Keyring, MasterKey};
use narf_filesystem::{DirOps, FsError, FsFuture, FsInstance, FsStat};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_map::TcbChunks;

use crate::format::{
    UBIFS_BLOCK_SHIFT, UBIFS_BLOCK_SIZE, UBIFS_COMPR_LZO, UBIFS_COMPR_NONE, UBIFS_COMPR_ZLIB,
    UBIFS_COMPR_ZSTD, UBIFS_MAX_NLEN, UBIFS_ROOT_INO, UBIFS_SUPER_MAGIC,
};
use crate::fs::Ubifs;
use crate::scan::ubi_err;
use narf_lib::tcb_arena::TcbArc;
use narf_lib::tcb_arena::TcbWeak;

/// `assert=`: what a failed internal check does.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum AssertAction {
    Report,
    #[default]
    ReadOnly,
    Panic,
}

impl AssertAction {
    /// `ubifs_assert_action_name`.
    pub fn name(self) -> &'static str {
        match self {
            AssertAction::Report => "report",
            AssertAction::ReadOnly => "read-only",
            AssertAction::Panic => "panic",
        }
    }
}

/// `struct ubifs_mount_opts`, as `ubifs_show_options` prints it. The
/// flags hold Linux's values: 0 not given, 1 the "no" form, 2 the "yes"
/// form.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct MountOpts {
    /// `fast_unmount` (2) or `norm_unmount` (1).
    pub unmount_mode: u8,
    /// `bulk_read` (2) or `no_bulk_read` (1).
    pub bulk_read: u8,
    /// `chk_data_crc` (2) or `no_chk_data_crc` (1).
    pub chk_data_crc: u8,
    /// `compr=`, when given.
    pub compr: Option<u16>,
    pub assert: AssertAction,
}

/// `ubifs_parse_param`: the options this filesystem knows, after the
/// VFS's own. `prev` holds the options a remount starts from.
pub fn parse_options(options: &str, prev: MountOpts) -> Result<MountOpts, FsError> {
    let mut out = prev;
    for opt in narf_filesystem::fsopts::iter(options) {
        if narf_filesystem::fsopts::is_vfs_param(opt.key) {
            continue;
        }
        match (opt.key, opt.value) {
            ("fast_unmount", None) => out.unmount_mode = 2,
            ("norm_unmount", None) => out.unmount_mode = 1,
            ("bulk_read", None) => out.bulk_read = 2,
            ("no_bulk_read", None) => out.bulk_read = 1,
            ("chk_data_crc", None) => out.chk_data_crc = 2,
            ("no_chk_data_crc", None) => out.chk_data_crc = 1,
            ("compr", Some(v)) => {
                out.compr = Some(match v {
                    "none" => UBIFS_COMPR_NONE,
                    "lzo" => UBIFS_COMPR_LZO,
                    "zlib" => UBIFS_COMPR_ZLIB,
                    "zstd" => UBIFS_COMPR_ZSTD,
                    _ => return Err(FsError::InvalidData),
                })
            }
            ("assert", Some(v)) => {
                out.assert = match v {
                    "report" => AssertAction::Report,
                    "read-only" => AssertAction::ReadOnly,
                    "panic" => AssertAction::Panic,
                    _ => return Err(FsError::InvalidData),
                }
            }
            // "auth_key_name, but UBIFS is built without authentication
            // support".
            ("auth_key", Some(_)) => return Err(FsError::InvalidData),
            ("auth_hash_name" | "ubi" | "vol", Some(_)) => {}
            _ => return Err(FsError::InvalidData),
        }
    }
    Ok(out)
}

/// A mounted UBIFS (`struct ubifs_info` and its superblock).
pub struct UbifsVolume {
    pub(crate) fs: Ubifs,
    pub(crate) dev: u64,
    opts: IrqSafeSpinLock<MountOpts>,
    self_weak: TcbWeak<UbifsVolume>,
    /// The fscrypt master keys added on this filesystem (`s_master_keys`).
    pub(crate) fscrypt: Keyring,
    /// Inodes unlocked with an fscrypt key, for key removal to lock.
    unlocked: IrqSafeSpinLock<TcbChunks<TcbWeak<node::UbifsNode>>>,
}

impl core::fmt::Debug for UbifsVolume {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UbifsVolume")
            .field("ubi", &self.fs.ubi_num)
            .field("vol", &self.fs.vol_id)
            .finish()
    }
}

impl UbifsVolume {
    /// `ubifs_fill_super` for a read-only mount of `vol`.
    pub fn mount(vol: UbiVolumeDesc, options: &str) -> Result<TcbArc<Self>, FsError> {
        let opts = parse_options(options, MountOpts::default())?;
        let fs = mount::mount(vol)?;
        // The root must be a directory (`ubifs_iget` of `UBIFS_ROOT_INO`).
        let root = fs.iget(UBIFS_ROOT_INO)?;
        if root.mode & fs::S_IFMT != fs::S_IFDIR {
            return Err(FsError::InvalidData);
        }
        Ok(TcbArc::new_cyclic(|weak| Self {
            fs,
            dev: narf_filesystem::inode_id::alloc_anon_dev(),
            opts: IrqSafeSpinLock::new(opts),
            self_weak: weak.clone(),
            fscrypt: Keyring::new(),
            unlocked: IrqSafeSpinLock::new(TcbChunks::new()),
        }))
    }

    /// The filesystem properties fscrypt checks policies against
    /// (`ubifs_crypt_operations`: no stable or 32-bit inode numbers, no
    /// sub-block data units; `s_maxbytes`).
    pub(crate) fn fscrypt_params(&self) -> FsParams {
        FsParams {
            block_bits: UBIFS_BLOCK_SHIFT as u8,
            max_file_bytes: self.fs.max_inode_sz,
            stable_inodes: false,
            inodes_32bit: false,
            subblock_data_units: false,
            page_bits: narf_filesystem::PAGE_SIZE.trailing_zeros() as u8,
            casefolded: false,
        }
    }

    /// Remember a node that unlocked its key.
    pub(crate) fn track_unlocked(&self, node: TcbWeak<node::UbifsNode>) {
        let mut list = self.unlocked.lock();
        list.retain(|w| w.strong_count() > 0);
        list.push(node);
    }

    /// `try_to_lock_encrypted_files`: drop the cached dentries pinning the
    /// inodes `mk` unlocked, then lock each one nothing else holds. One
    /// still in use keeps its key (`FILES_BUSY`) until it goes.
    pub(crate) async fn fscrypt_lock_files(&self, mk: &Arc<MasterKey>) -> Result<(), FsError> {
        let nodes: Vec<TcbArc<node::UbifsNode>> = narf_lib::sync::snapshot_pre_reserved(
            || self.unlocked.lock(),
            |list| list.len(),
            |list, nodes| nodes.extend(list.iter().filter_map(TcbWeak::upgrade)),
        );
        let nodes: Vec<_> = nodes.into_iter().filter(|n| n.fscrypt_uses(mk)).collect();
        let targets: Vec<usize> = nodes
            .iter()
            .map(|n| TcbArc::as_ptr(n) as *const () as usize)
            .collect();
        narf_filesystem::evict_inode_dentries(&targets).await;
        for n in nodes {
            // This walk's reference is the only one left on an inode
            // nothing uses.
            if TcbArc::strong_count(&n) == 1 {
                n.fscrypt_lock(mk);
            }
        }
        Ok(())
    }

    fn arc(&self) -> TcbArc<Self> {
        self.self_weak.upgrade().expect("volume alive while in use")
    }

    /// The mounted filesystem.
    pub fn ubifs(&self) -> &Ubifs {
        &self.fs
    }

    /// The options in force.
    pub fn options(&self) -> MountOpts {
        *self.opts.lock()
    }
}

/// `fscrypt_destroy_keyring` at unmount.
impl Drop for UbifsVolume {
    fn drop(&mut self) {
        self.fscrypt.clear();
    }
}

impl FsInstance for UbifsVolume {
    fn root(&self) -> TcbArc<dyn DirOps> {
        let inode = self.fs.iget(UBIFS_ROOT_INO).unwrap_or_else(|_| fs::Inode {
            inum: UBIFS_ROOT_INO,
            mode: fs::S_IFDIR | 0o755,
            nlink: 2,
            ..fs::Inode::default()
        });
        node::UbifsNode::new(self.arc(), inode)
    }

    fn name(&self) -> &str {
        "ubifs"
    }

    fn magic(&self) -> u64 {
        UBIFS_SUPER_MAGIC
    }

    /// The UUID's halves folded together, as `ubifs_statfs` does.
    fn statfs_fsid(&self) -> Option<u64> {
        Some(self.fs.fsid())
    }

    /// `ubifs_statfs`.
    fn statfs<'a>(&'a self) -> FsFuture<'a, FsStat> {
        alloc::boxed::Box::pin(async move {
            let u = self.fs.usage();
            Ok(FsStat {
                blocks: u.blocks,
                blocks_free: u.free,
                blocks_available: u.avail,
                files: 0,
                files_free: 0,
                block_size: UBIFS_BLOCK_SIZE,
                name_len: UBIFS_MAX_NLEN as u32,
                fragment_size: UBIFS_BLOCK_SIZE,
            })
        })
    }

    /// `ubifs_show_options`.
    fn show_options(&self) -> String {
        let o = *self.opts.lock();
        let mut out = String::new();
        match o.unmount_mode {
            2 => out.push_str(",fast_unmount"),
            1 => out.push_str(",norm_unmount"),
            _ => {}
        }
        match o.bulk_read {
            2 => out.push_str(",bulk_read"),
            1 => out.push_str(",no_bulk_read"),
            _ => {}
        }
        match o.chk_data_crc {
            2 => out.push_str(",chk_data_crc"),
            1 => out.push_str(",no_chk_data_crc"),
            _ => {}
        }
        if let Some(c) = o.compr {
            out.push_str(",compr=");
            out.push_str(compr::compr_name(c));
        }
        out.push_str(",assert=");
        out.push_str(o.assert.name());
        out.push_str(&alloc::format!(
            ",ubi={},vol={}",
            self.fs.ubi_num,
            self.fs.vol_id
        ));
        out
    }

    fn always_read_only(&self) -> bool {
        true
    }

    /// `ubifs_reconfigure`: new options; going read-write is refused.
    fn reconfigure_sb_async<'a>(
        &'a self,
        sb_flags: u64,
        sb_mask: u64,
        options: &'a str,
    ) -> FsFuture<'a, ()> {
        alloc::boxed::Box::pin(async move {
            use narf_filesystem::sb_flags::RDONLY;
            if sb_mask & RDONLY != 0 && sb_flags & RDONLY == 0 {
                return Err(FsError::ReadOnly);
            }
            let new = parse_options(options, self.options())?;
            *self.opts.lock() = new;
            Ok(())
        })
    }

    fn reconfigure_sb(&self, sb_flags: u64, sb_mask: u64, options: &str) -> Result<(), FsError> {
        narf_filesystem::fs_registry::mount_wait(
            self.reconfigure_sb_async(sb_flags, sb_mask, options),
        )
    }
}

/// `simple_strtoul(s, &end, 0)`: the number at the start of `s` and
/// the rest.
fn strtoul(s: &str) -> (u64, &str) {
    let b = s.as_bytes();
    let (radix, start) = if b.len() > 1 && b[0] == b'0' && (b[1] == b'x' || b[1] == b'X') {
        if b.len() > 2 && b[2].is_ascii_hexdigit() {
            (16, 2)
        } else {
            (8, 0)
        }
    } else if b.first() == Some(&b'0') {
        (8, 0)
    } else {
        (10, 0)
    };
    let mut v: u64 = 0;
    let mut i = start;
    while i < b.len() {
        let Some(d) = (b[i] as char).to_digit(radix) else {
            break;
        };
        v = v.wrapping_mul(u64::from(radix)).wrapping_add(u64::from(d));
        i += 1;
    }
    (v, &s[i..])
}

/// `open_ubi`: the volume a mount source names: `ubiX_Y`, `ubiY`
/// (device 0), `ubiX:NAME`, `ubi:NAME` (device 0), with `!` also taken
/// for `:`. NARF has no UBI volume device nodes, so `/dev/ubiX_Y` is
/// read the same way.
pub fn open_ubi(source: &str) -> Result<UbiVolumeDesc, FsError> {
    let name = source.strip_prefix("/dev/").unwrap_or(source);
    let rest = name.strip_prefix("ubi").ok_or(FsError::InvalidData)?;
    let mode = VolumeMode::ReadOnly;
    let by_name = |dev: u64, vol: &str| {
        let dev = u32::try_from(dev).map_err(|_| FsError::NoDevice)?;
        ubi::open_volume_nm(dev, vol, mode).map_err(ubi_err)
    };
    let by_id = |dev: u64, vol: u64| {
        let dev = u32::try_from(dev).map_err(|_| FsError::NoDevice)?;
        let vol = u32::try_from(vol).map_err(|_| FsError::NoDevice)?;
        ubi::open_volume(dev, vol, mode).map_err(ubi_err)
    };
    if let Some(vol) = rest.strip_prefix(':').or_else(|| rest.strip_prefix('!')) {
        if !vol.is_empty() {
            return by_name(0, vol);
        }
    }
    if !rest.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        return Err(FsError::InvalidData);
    }
    let (dev, end) = strtoul(rest);
    if end.is_empty() {
        return by_id(0, dev);
    }
    if let Some(v) = end.strip_prefix('_') {
        if v.as_bytes().first().is_some_and(u8::is_ascii_digit) {
            let (vol, end) = strtoul(v);
            if !end.is_empty() {
                return Err(FsError::InvalidData);
            }
            return by_id(dev, vol);
        }
    }
    if let Some(v) = end.strip_prefix(':').or_else(|| end.strip_prefix('!')) {
        if !v.is_empty() {
            return by_name(dev, v);
        }
    }
    Err(FsError::InvalidData)
}

fn build(req: &MountRequest<'_>) -> Result<TcbArc<dyn FsInstance>, FsError> {
    // Options are checked before the volume is opened, as Linux parses
    // them before `ubifs_get_tree`.
    parse_options(req.options, MountOpts::default())?;
    if !req.read_only {
        // Read-only port: `mount(8)` retries with `ro`.
        return Err(FsError::ReadOnly);
    }
    let vol = open_ubi(req.source)?;
    let fs = UbifsVolume::mount(vol, req.options)? as TcbArc<dyn FsInstance>;
    use narf_filesystem::sb_flags::{update, RDONLY};
    update(&fs, RDONLY, RDONLY);
    Ok(fs)
}

/// Register `ubifs` with the mount table. It is a `nodev` type on Linux
/// (the source is a UBI volume, not a block device).
pub fn register_fstypes() {
    narf_filesystem::register_fs_type(narf_filesystem::FileSystemType::new("ubifs", build));
}
