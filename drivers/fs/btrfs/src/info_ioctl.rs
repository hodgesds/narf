// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2007 Oracle.  All rights reserved.
// Linux sources for portions of this file:
// - fs/btrfs/ioctl.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/fs/btrfs/ioctl.c
// - include/uapi/linux/btrfs.h (GPL-2.0 WITH Linux-syscall-note)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/include/uapi/linux/btrfs.h
// Modified for NARF, 2026-12-17. The argument layouts and the semantics of
// BTRFS_IOC_FS_INFO, BTRFS_IOC_DEV_INFO, BTRFS_IOC_SPACE_INFO and
// BTRFS_IOC_TREE_SEARCH (btrfs_ioctl_fs_info, btrfs_ioctl_dev_info,
// btrfs_ioctl_space_info, search_ioctl, copy_to_sk, key_in_sk) are adapted
// from those files.

//! The read-only information ioctls `btrfs filesystem df` and
//! `btrfs filesystem usage` issue: `BTRFS_IOC_SPACE_INFO` (the space infos
//! per type and profile, and the global reserve), `BTRFS_IOC_FS_INFO` (the
//! filesystem's identity and geometry), `BTRFS_IOC_DEV_INFO` (one member's
//! size and allocation) and `BTRFS_IOC_TREE_SEARCH` (raw items of any tree;
//! `usage` reads the chunk tree with it).
//!
//! The syscall layer copies each argument in and the reply out
//! (`sys_ioctl.rs`): `_IOC_SIZE` bytes, except that `BTRFS_IOC_FS_INFO`'s
//! input is copied although it is `_IOR` (its `flags` are input), and the
//! `BTRFS_IOC_SPACE_INFO` reply runs past the 16-byte header into the
//! caller's `space_slots` entries, as Linux writes them. The
//! `CAP_SYS_ADMIN` check of `BTRFS_IOC_TREE_SEARCH` is made there too.

use alloc::string::String;
use alloc::vec::Vec;

use narf_block::BlockDevice;
use narf_filesystem::{FsError, FsIoctlReply};

use crate::btree::Cursor;
use crate::format::{self, le64, BtrfsKey};
use crate::roots;
use crate::space_info::SpaceReport;
use crate::volume::BtrfsVolume;

/// `_IOWR(BTRFS_IOCTL_MAGIC, 17, struct btrfs_ioctl_search_args)`.
pub(crate) const BTRFS_IOC_TREE_SEARCH: u32 = 0xd000_9411;
/// `_IOWR(BTRFS_IOCTL_MAGIC, 20, struct btrfs_ioctl_space_args)`.
pub(crate) const BTRFS_IOC_SPACE_INFO: u32 = 0xc010_9414;
/// `_IOWR(BTRFS_IOCTL_MAGIC, 30, struct btrfs_ioctl_dev_info_args)`.
pub(crate) const BTRFS_IOC_DEV_INFO: u32 = 0xd000_941e;
/// `_IOR(BTRFS_IOCTL_MAGIC, 31, struct btrfs_ioctl_fs_info_args)`.
pub(crate) const BTRFS_IOC_FS_INFO: u32 = 0x8400_941f;

/// `BTRFS_FS_INFO_FLAG_*`: what `BTRFS_IOC_FS_INFO` is asked to fill.
const FS_INFO_FLAG_CSUM_INFO: u64 = 1 << 0;
const FS_INFO_FLAG_GENERATION: u64 = 1 << 1;
const FS_INFO_FLAG_METADATA_UUID: u64 = 1 << 2;

/// `sizeof(struct btrfs_ioctl_fs_info_args)`.
const FS_INFO_ARGS_SIZE: usize = 1024;
/// `sizeof(struct btrfs_ioctl_dev_info_args)`, and where its `path` starts.
const DEV_INFO_ARGS_SIZE: usize = 4096;
const DEV_INFO_PATH: usize = 3072;
/// `sizeof(struct btrfs_ioctl_search_args)`, and of its key.
const SEARCH_ARGS_SIZE: usize = 4096;
const SEARCH_KEY_SIZE: usize = 104;
/// `sizeof(struct btrfs_ioctl_search_header)`.
const SEARCH_HEADER_SIZE: usize = 32;

/// `btrfs_dev_item` offsets of `total_bytes`, `bytes_used` and `uuid`.
const DEV_ITEM_TOTAL_BYTES: usize = 8;
const DEV_ITEM_BYTES_USED: usize = 16;
const DEV_ITEM_UUID: usize = 66;

/// `BTRFS_SPACE_INFO_GLOBAL_RSV`: the flags of the global block reserve's
/// entry in `BTRFS_IOC_SPACE_INFO`.
const SPACE_INFO_GLOBAL_RSV: u64 = 1 << 49;

/// The `u64` at `off` of an ioctl argument, in the caller's byte order.
fn ne64(buf: &[u8], off: usize) -> Result<u64, FsError> {
    buf.get(off..off + 8)
        .and_then(|b| b.try_into().ok())
        .map(u64::from_ne_bytes)
        .ok_or(FsError::InvalidData)
}

/// The `u32` at `off` of an ioctl argument, in the caller's byte order.
fn ne32(buf: &[u8], off: usize) -> Result<u32, FsError> {
    buf.get(off..off + 4)
        .and_then(|b| b.try_into().ok())
        .map(u32::from_ne_bytes)
        .ok_or(FsError::InvalidData)
}

fn reply(output: Vec<u8>) -> FsIoctlReply {
    FsIoctlReply { result: 0, output }
}

/// Whether `cmd` is one of the information ioctls [`dispatch`] serves.
pub(crate) fn handles(cmd: u32) -> bool {
    matches!(
        cmd,
        BTRFS_IOC_SPACE_INFO | BTRFS_IOC_FS_INFO | BTRFS_IOC_DEV_INFO | BTRFS_IOC_TREE_SEARCH
    )
}

/// Serve the information ioctl `cmd` ([`handles`]). `own_tree` is the tree
/// id and root of the subvolume the ioctl's file belongs to
/// (`BTRFS_IOC_TREE_SEARCH` with `tree_id` 0 searches it).
pub(crate) async fn dispatch<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    own_tree: (u64, u64),
    cmd: u32,
    input: &[u8],
    out_size: usize,
) -> Result<FsIoctlReply, FsError> {
    match cmd {
        BTRFS_IOC_SPACE_INFO => space_info(vol, input, out_size).await,
        BTRFS_IOC_FS_INFO => fs_info(vol, input, out_size).await,
        BTRFS_IOC_DEV_INFO => dev_info(vol, input, out_size),
        BTRFS_IOC_TREE_SEARCH => tree_search(vol, own_tree, input, out_size).await,
        _ => Err(FsError::Unsupported),
    }
}

/// `btrfs_ioctl_space_info`.
async fn space_info<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    input: &[u8],
    out_size: usize,
) -> Result<FsIoctlReply, FsError> {
    if input.len() != 16 || out_size != 16 {
        return Err(FsError::InvalidData);
    }
    let space_slots = ne64(input, 0)?;
    let report = crate::space_info::report(vol).await?;
    Ok(reply(space_info_reply(&report, space_slots)))
}

/// The reply of `BTRFS_IOC_SPACE_INFO` (Linux `btrfs_ioctl_space_info`) to
/// a request for `space_slots` entries: the 16-byte header
/// (`space_slots`, `total_spaces`) and, unless `space_slots` is 0 (a count),
/// up to `space_slots` 24-byte entries (`flags`, `total_bytes`,
/// `used_bytes`) — one per type and profile, then the global reserve.
fn space_info_reply(report: &SpaceReport, space_slots: u64) -> Vec<u8> {
    let types = [
        format::BLOCK_GROUP_DATA,
        format::BLOCK_GROUP_SYSTEM,
        format::BLOCK_GROUP_METADATA,
        format::BLOCK_GROUP_DATA | format::BLOCK_GROUP_METADATA,
    ];
    let mut entries: Vec<(u64, u64, u64)> = Vec::new();
    for kind in types {
        if let Some(info) = report.infos.iter().find(|info| info.flags == kind) {
            entries.extend(info.raid.iter().flatten().copied());
        }
    }
    let rsv = (
        SPACE_INFO_GLOBAL_RSV,
        report.global_rsv_size,
        report
            .global_rsv_size
            .saturating_sub(report.global_rsv_reserved),
    );
    let slot_count = entries.len() as u64 + 1;
    let mut out = Vec::with_capacity(16);
    out.extend_from_slice(&space_slots.to_ne_bytes());
    if space_slots == 0 {
        out.extend_from_slice(&slot_count.to_ne_bytes());
        return out;
    }
    let take = space_slots.min(slot_count) as usize;
    let mut filled: Vec<(u64, u64, u64)> = entries.into_iter().take(take).collect();
    if filled.len() < take {
        filled.push(rsv);
    }
    out.extend_from_slice(&(filled.len() as u64).to_ne_bytes());
    for (flags, total, used) in filled {
        out.extend_from_slice(&flags.to_ne_bytes());
        out.extend_from_slice(&total.to_ne_bytes());
        out.extend_from_slice(&used.to_ne_bytes());
    }
    out
}

/// `btrfs_ioctl_fs_info`.
async fn fs_info<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    input: &[u8],
    out_size: usize,
) -> Result<FsIoctlReply, FsError> {
    if !(input.is_empty() || input.len() == FS_INFO_ARGS_SIZE) || out_size != FS_INFO_ARGS_SIZE {
        return Err(FsError::InvalidData);
    }
    let flags_in = if input.is_empty() {
        0
    } else {
        ne64(input, 48)?
    };
    let sb = vol.superblock();
    let devids: Vec<u64> = vol
        .member_dev_items()
        .into_iter()
        .map(|(devid, _)| devid)
        .collect();
    let mut out = alloc::vec![0u8; FS_INFO_ARGS_SIZE];
    let max_id = devids.iter().copied().max().unwrap_or(0);
    // `fs_devices->num_devices` counts a missing member too.
    let num_devices = sb.num_devices.max(devids.len() as u64);
    out[0..8].copy_from_slice(&max_id.to_ne_bytes());
    out[8..16].copy_from_slice(&num_devices.to_ne_bytes());
    out[16..32].copy_from_slice(&sb.fsid);
    out[32..36].copy_from_slice(&(vol.nodesize() as u32).to_ne_bytes());
    out[36..40].copy_from_slice(&vol.sectorsize().to_ne_bytes());
    // `clone_alignment` is the sector size.
    out[40..44].copy_from_slice(&vol.sectorsize().to_ne_bytes());
    let mut flags = 0u64;
    if flags_in & FS_INFO_FLAG_CSUM_INFO != 0 {
        let size = crate::checksum::size(sb.csum_type)? as u16;
        out[44..46].copy_from_slice(&sb.csum_type.to_ne_bytes());
        out[46..48].copy_from_slice(&size.to_ne_bytes());
        flags |= FS_INFO_FLAG_CSUM_INFO;
    }
    if flags_in & FS_INFO_FLAG_GENERATION != 0 {
        // `btrfs_get_fs_generation`: the running transaction's.
        out[56..64].copy_from_slice(&vol.newest_generation().to_ne_bytes());
        flags |= FS_INFO_FLAG_GENERATION;
    }
    if flags_in & FS_INFO_FLAG_METADATA_UUID != 0 {
        out[64..80].copy_from_slice(&metadata_uuid(vol).await?);
        flags |= FS_INFO_FLAG_METADATA_UUID;
    }
    out[48..56].copy_from_slice(&flags.to_ne_bytes());
    Ok(reply(out))
}

/// `fs_devices->metadata_uuid`: the superblock's `metadata_uuid` on a
/// `METADATA_UUID` filesystem, the fsid otherwise.
pub(crate) async fn metadata_uuid<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
) -> Result<[u8; 16], FsError> {
    let sb = vol.superblock();
    if sb.incompat_flags & format::INCOMPAT_METADATA_UUID == 0 {
        return Ok(sb.fsid);
    }
    let raw = vol.read_raw_superblock().await?;
    raw.get(format::OFF_METADATA_UUID..format::OFF_METADATA_UUID + 16)
        .and_then(|b| b.try_into().ok())
        .ok_or(FsError::InvalidData)
}

/// The `/dev` path of member `devid`, as far as it is known: the device
/// the filesystem was opened from (`btrfs_dev_name`) for the member whose
/// superblock the mount read, nothing for the others (NARF records no name
/// per member).
fn device_path<B: BlockDevice + 'static>(vol: &BtrfsVolume<B>, devid: u64) -> String {
    let named = vol.member_dev_items().len() == 1 || vol.superblock().devid == devid;
    match vol.device_name() {
        Some(name) if named => name,
        _ => String::new(),
    }
}

/// `btrfs_ioctl_dev_info`: the member `devid` (and, if the caller gave one,
/// `uuid`), else `NoDevice` (ENODEV).
fn dev_info<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    input: &[u8],
    out_size: usize,
) -> Result<FsIoctlReply, FsError> {
    if input.len() != DEV_INFO_ARGS_SIZE || out_size != DEV_INFO_ARGS_SIZE {
        return Err(FsError::InvalidData);
    }
    let devid = ne64(input, 0)?;
    let uuid = &input[8..24];
    let want_uuid = uuid.iter().any(|&b| b != 0);
    let (_, item) = vol
        .member_dev_items()
        .into_iter()
        .find(|(id, item)| {
            *id == devid
                && (!want_uuid || item.get(DEV_ITEM_UUID..DEV_ITEM_UUID + 16) == Some(uuid))
        })
        .ok_or(FsError::NoDevice)?;
    let mut out = input.to_vec();
    out[0..8].copy_from_slice(&devid.to_ne_bytes());
    out[8..24].copy_from_slice(&item[DEV_ITEM_UUID..DEV_ITEM_UUID + 16]);
    out[24..32].copy_from_slice(&le64(&item, DEV_ITEM_BYTES_USED)?.to_ne_bytes());
    out[32..40].copy_from_slice(&le64(&item, DEV_ITEM_TOTAL_BYTES)?.to_ne_bytes());
    out[40..56].copy_from_slice(&vol.superblock().fsid);
    // `strscpy` into the 1024-byte `path`: NUL-terminated, truncated.
    let path = device_path(vol, devid);
    let field = &mut out[DEV_INFO_PATH..DEV_INFO_ARGS_SIZE];
    field.fill(0);
    let len = path.len().min(field.len() - 1);
    field[..len].copy_from_slice(&path.as_bytes()[..len]);
    Ok(reply(out))
}

/// The root of tree `tree_id` for a search: `own_tree` for 0, the live
/// root of a mounted subvolume, and the root tree's record otherwise
/// (Linux `btrfs_get_fs_root`, which fails with ENOENT for a tree the
/// filesystem does not have).
async fn search_root<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    own_tree: (u64, u64),
    tree_id: u64,
) -> Result<u64, FsError> {
    let (root_tree, _) = vol.root_tree_root();
    Ok(match tree_id {
        0 => own_tree.1,
        format::ROOT_TREE_OBJECTID => root_tree,
        format::CHUNK_TREE_OBJECTID => vol.superblock().chunk_root,
        id if id == own_tree.0 => own_tree.1,
        id => match vol.live_subvol_root(id) {
            Some(root) => root,
            None => roots::find_root(vol, root_tree, id).await?.0,
        },
    })
}

/// `btrfs_ioctl_tree_search` (v1): the items of one tree from the search
/// key's minimum to its maximum (whole keys, `key_in_sk`), in key order,
/// each behind a search header, as many as the 3992-byte buffer and
/// `nr_items` allow; `nr_items` comes back as the count copied. A leaf
/// newer than `max_transid` is skipped (`copy_to_sk`), and so is one older
/// than `min_transid` (`btrfs_search_forward` prunes whole subtrees by
/// that; skipping by leaf gives the same items, as a node is never older
/// than a leaf below it). An item too large for the buffer comes back as
/// one empty header if it is the first (v1 has no EOVERFLOW).
async fn tree_search<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    own_tree: (u64, u64),
    input: &[u8],
    out_size: usize,
) -> Result<FsIoctlReply, FsError> {
    if input.len() != SEARCH_ARGS_SIZE || out_size != SEARCH_ARGS_SIZE {
        return Err(FsError::InvalidData);
    }
    let tree_id = ne64(input, 0)?;
    let min_key = BtrfsKey::new(ne64(input, 8)?, ne32(input, 56)? as u8, ne64(input, 24)?);
    let max_key = BtrfsKey::new(ne64(input, 16)?, ne32(input, 60)? as u8, ne64(input, 32)?);
    let min_transid = ne64(input, 40)?;
    let max_transid = ne64(input, 48)?;
    let nr_items = ne32(input, 64)?;
    let mut out = input.to_vec();
    let buf_size = SEARCH_ARGS_SIZE - SEARCH_KEY_SIZE;
    let mut offset = 0usize;
    let mut found = 0u32;
    {
        // Nothing freed from here on is reused while the search walks.
        let _reader = vol.begin_reader();
        let root = search_root(vol, own_tree, tree_id).await?;
        let mut cursor = Cursor::seek(vol, root, &min_key).await?;
        'leaves: while let Some(generation) = cursor.leaf_generation()? {
            // A skipped leaf still ends the search if it starts past the
            // maximum: else a filtered search walks the rest of the tree.
            if cursor.current()?.is_some_and(|(key, _)| key > max_key) {
                break;
            }
            if generation > max_transid || generation < min_transid {
                cursor.next_leaf().await?;
                continue;
            }
            let Some((items, slot)) = cursor.leaf()? else {
                break;
            };
            for (key, body) in &items[slot..] {
                if *key > max_key {
                    break 'leaves;
                }
                if *key < min_key {
                    continue;
                }
                let mut len = body.len();
                if SEARCH_HEADER_SIZE + len > buf_size {
                    if found > 0 {
                        break 'leaves;
                    }
                    len = 0;
                }
                if SEARCH_HEADER_SIZE + len + offset > buf_size {
                    break 'leaves;
                }
                let at = SEARCH_KEY_SIZE + offset;
                out[at..at + 8].copy_from_slice(&generation.to_ne_bytes());
                out[at + 8..at + 16].copy_from_slice(&key.objectid.to_ne_bytes());
                out[at + 16..at + 24].copy_from_slice(&key.offset.to_ne_bytes());
                out[at + 24..at + 28].copy_from_slice(&u32::from(key.item_type).to_ne_bytes());
                out[at + 28..at + 32].copy_from_slice(&(len as u32).to_ne_bytes());
                out[at + SEARCH_HEADER_SIZE..at + SEARCH_HEADER_SIZE + len]
                    .copy_from_slice(&body[..len]);
                offset += SEARCH_HEADER_SIZE + len;
                found += 1;
                if len < body.len() || found >= nr_items {
                    break 'leaves;
                }
            }
            cursor.next_leaf().await?;
        }
    }
    out[64..68].copy_from_slice(&found.to_ne_bytes());
    Ok(reply(out))
}
