// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2007 Oracle.  All rights reserved.
// Linux sources for portions of this file:
// - fs/btrfs/sysfs.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/fs/btrfs/sysfs.c
// Modified for NARF, 2026-12-17. The layout of /sys/fs/btrfs/<fsid>/ and
// the contents of its attributes (btrfs_attrs, allocation_attrs,
// space_info_attrs, raid_attrs, btrfs_supported_feature_attrs and
// btrfs_feature_visible, devid_attrs) are adapted from that file.

//! `/sys/fs/btrfs/<fsid>/` (Linux `fs/btrfs/sysfs.c`): the filesystem's
//! geometry and identity, its features, the space accounting per
//! block-group type and profile, one directory per member device, and the
//! orphan backlog (`debug/orphans`).
//!
//! Every attribute reads the live state when shown. The space attributes
//! compute [`crate::space_info::report`], which reads the block groups of
//! the last commit (cached between commits). Only `quota_override` is
//! writable; `label` and the `extended_iref` feature, writable in Linux,
//! are read-only here (NARF has no path that commits a changed label or a
//! feature bit set from sysfs).
//!
//! The attributes hold a `Weak` reference to the mount that registered
//! them, as `quota_override` always has: the tree never keeps a filesystem
//! alive, and an attribute of one that is gone reads as ENOENT.

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;

use narf_block::BlockDevice;
use narf_filesystem::sysfs::{
    get_or_create_child, kobject_add_attr, kobject_add_fallible_attr, Kobject,
};
use narf_filesystem::FsError;

use crate::format as fmt;
use crate::space_info::{self, SpaceInfo, SpaceReport, NR_RAID_TYPES, RAID_ATTRS};
use crate::volume::BtrfsVolume;
use narf_lib::tcb_arena::{TcbArc, TcbWeak};

/// The directory a filesystem's attributes live in, and the mount they
/// read through.
pub(crate) struct Handle<B: BlockDevice> {
    dir: TcbArc<Kobject>,
    view: TcbWeak<BtrfsVolume<B>>,
}

impl<B: BlockDevice> core::fmt::Debug for Handle<B> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Handle")
            .field("dir", &self.dir.name())
            .finish()
    }
}

/// `allocation/<type>` directories (Linux `alloc_name`): a mixed filesystem
/// has `mixed` in place of `data` and `metadata`.
const TYPE_DIRS: [(&str, u64); 4] = [
    ("system", fmt::BLOCK_GROUP_SYSTEM),
    ("metadata", fmt::BLOCK_GROUP_METADATA),
    ("data", fmt::BLOCK_GROUP_DATA),
    ("mixed", fmt::BLOCK_GROUP_DATA | fmt::BLOCK_GROUP_METADATA),
];

/// The feature files of `features/` (`btrfs_supported_feature_attrs`):
/// `(name, compat_ro?, bit)`. A file is there when its bit is set, and
/// `extended_iref`, which Linux lets an administrator set on a mounted
/// filesystem (`BTRFS_FEATURE_INCOMPAT_SAFE_SET`), always is
/// (`btrfs_feature_visible`); it cannot be set here.
const FEATURES: [(&str, bool, u64); 13] = [
    ("default_subvol", false, fmt::INCOMPAT_DEFAULT_SUBVOL),
    ("mixed_groups", false, fmt::INCOMPAT_MIXED_GROUPS),
    ("compress_lzo", false, fmt::INCOMPAT_COMPRESS_LZO),
    ("compress_zstd", false, fmt::INCOMPAT_COMPRESS_ZSTD),
    ("extended_iref", false, fmt::INCOMPAT_EXTENDED_IREF),
    ("raid56", false, fmt::INCOMPAT_RAID56),
    ("skinny_metadata", false, fmt::INCOMPAT_SKINNY_METADATA),
    ("no_holes", false, fmt::INCOMPAT_NO_HOLES),
    ("metadata_uuid", false, fmt::INCOMPAT_METADATA_UUID),
    ("free_space_tree", true, fmt::COMPAT_RO_FREE_SPACE_TREE),
    ("raid1c34", false, fmt::INCOMPAT_RAID1C34),
    ("block_group_tree", true, fmt::COMPAT_RO_BLOCK_GROUP_TREE),
    ("simple_quota", false, fmt::INCOMPAT_SIMPLE_QUOTA),
];

/// One space-info field: sysfs name and its reader.
type SpaceField = (&'static str, fn(&SpaceInfo) -> u64);

/// The fields of a space info's directory (`space_info_attrs`).
const SPACE_FIELDS: [SpaceField; 9] = [
    ("total_bytes", |info| info.total_bytes),
    ("bytes_used", |info| info.bytes_used),
    ("bytes_pinned", |info| info.bytes_pinned),
    ("bytes_reserved", |info| info.bytes_reserved),
    ("bytes_may_use", |info| info.bytes_may_use),
    ("bytes_readonly", |info| info.bytes_readonly),
    // Zoned devices only.
    ("bytes_zone_unusable", |_| 0),
    ("disk_used", |info| info.disk_used),
    ("disk_total", |info| info.disk_total),
];

fn line(value: impl core::fmt::Display) -> String {
    format!("{value}\n")
}

/// `%pU`: the lower-case hyphenated UUID.
pub(crate) fn uuid_string(uuid: &[u8; 16]) -> String {
    let mut out = String::with_capacity(36);
    for (i, byte) in uuid.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// The space report, read through the registering mount.
fn report_of<B: BlockDevice + 'static>(
    view: &TcbWeak<BtrfsVolume<B>>,
) -> Result<SpaceReport, FsError> {
    let vol = view.upgrade().ok_or(FsError::NotFound)?;
    narf_filesystem::wait_sync(space_info::report(&vol))
}

/// The space info of type `kind` (all zero if no group has that type yet,
/// as a freshly created Linux space info is).
fn info_of(report: &SpaceReport, kind: u64) -> SpaceInfo {
    report
        .infos
        .iter()
        .find(|info| info.flags == kind)
        .cloned()
        .unwrap_or(SpaceInfo {
            flags: kind,
            ..SpaceInfo::default()
        })
}

/// Add a read-only attribute computed from the volume.
fn add_vol_attr<B, F>(dir: &Kobject, view: &TcbWeak<BtrfsVolume<B>>, name: &'static str, show: F)
where
    B: BlockDevice + 'static,
    F: Fn(&BtrfsVolume<B>) -> Result<String, FsError> + Send + Sync + 'static,
{
    let view = view.clone();
    kobject_add_fallible_attr(dir, name, move || {
        let vol = view.upgrade().ok_or(FsError::NotFound)?;
        show(&vol)
    });
}

/// Register everything below `/sys/fs/btrfs/<fsid>/` (`dir`) but
/// `quota_override` (Linux `btrfs_sysfs_add_mounted`): the top-level
/// attributes, `features/`, `allocation/` and `devinfo/`.
pub(crate) fn register<B: BlockDevice + 'static>(
    vol: &TcbArc<BtrfsVolume<B>>,
    dir: &TcbArc<Kobject>,
) {
    let view = TcbArc::downgrade(vol);
    *vol.sysfs_handle().lock() = Some(Handle {
        dir: dir.clone(),
        view: view.clone(),
    });
    // A directory an earlier mount of the filesystem left goes: its
    // attributes read through that mount.
    for name in ["features", "allocation", "devinfo", "debug"] {
        dir.remove_child(name);
    }
    register_top(dir, &view);
    register_features(vol, dir);
    register_allocation(vol, dir, &view);
    register_debug(dir, &view);
    sync_allocation(vol);
    sync_devinfo(vol);
}

/// `debug/orphans`: the unlinked inodes whose space is not reclaimed yet
/// (NARF's; Linux keeps `debug/` for `CONFIG_BTRFS_DEBUG` and has no such
/// counter). One `name value` line each, as `commit_stats` reads:
/// `pending` orphans (inode and extents still allocated), of those
/// `evicting` now, and `evicted` and `failed` evictions since mount. A
/// `pending` count that stays up with nothing holding the files open is
/// space waiting on the reaper.
fn register_debug<B: BlockDevice + 'static>(dir: &TcbArc<Kobject>, view: &TcbWeak<BtrfsVolume<B>>) {
    let debug = get_or_create_child(dir, "debug");
    add_vol_attr(&debug, view, "orphans", |vol| {
        let stats = vol.orphan_stats();
        Ok(format!(
            "pending {}\nevicting {}\nevicted {}\nfailed {}\n",
            stats.pending, stats.evicting, stats.evicted, stats.failed
        ))
    });
}

/// `btrfs_attrs`, read-only ones.
fn register_top<B: BlockDevice + 'static>(dir: &Kobject, view: &TcbWeak<BtrfsVolume<B>>) {
    // `label[0] ? "%s\n" : "%s"`.
    add_vol_attr(dir, view, "label", |vol| {
        let raw = narf_filesystem::wait_sync(vol.read_raw_superblock())?;
        let field = raw
            .get(fmt::OFF_LABEL..fmt::OFF_LABEL + fmt::LABEL_SIZE)
            .ok_or(FsError::InvalidData)?;
        let len = field.iter().position(|&b| b == 0).unwrap_or(field.len());
        let label = String::from_utf8_lossy(&field[..len]).into_owned();
        Ok(if label.is_empty() { label } else { line(label) })
    });
    add_vol_attr(dir, view, "nodesize", |vol| Ok(line(vol.nodesize())));
    add_vol_attr(dir, view, "sectorsize", |vol| Ok(line(vol.sectorsize())));
    add_vol_attr(dir, view, "clone_alignment", |vol| {
        Ok(line(vol.sectorsize()))
    });
    add_vol_attr(dir, view, "metadata_uuid", |vol| {
        let uuid = narf_filesystem::wait_sync(crate::info_ioctl::metadata_uuid(vol))?;
        Ok(line(uuid_string(&uuid)))
    });
    // `"%s (%s-lib)\n"` of `btrfs_super_csum_name`.
    add_vol_attr(dir, view, "checksum", |vol| {
        let name = match vol.csum_type() {
            fmt::CSUM_TYPE_CRC32 => "crc32c",
            fmt::CSUM_TYPE_XXHASH => "xxhash64",
            fmt::CSUM_TYPE_SHA256 => "sha256",
            fmt::CSUM_TYPE_BLAKE2 => "blake2b",
            _ => return Err(FsError::Unsupported),
        };
        Ok(format!("{name} ({name}-lib)\n"))
    });
    // `btrfs_get_fs_generation`: the newest transaction's.
    add_vol_attr(dir, view, "generation", |vol| {
        Ok(line(vol.newest_generation()))
    });
    // NARF never mounts a cloned filesystem under a temporary fsid.
    kobject_add_attr(dir, "temp_fsid", || line(0));
}

/// `/sys/fs/btrfs/<fsid>/features/`: one file per feature the filesystem
/// has, reading `1`.
fn register_features<B: BlockDevice + 'static>(vol: &BtrfsVolume<B>, dir: &TcbArc<Kobject>) {
    let features = get_or_create_child(dir, "features");
    let sb = vol.superblock();
    for (name, compat_ro, bit) in FEATURES {
        let set = if compat_ro {
            sb.compat_ro_flags
        } else {
            sb.incompat_flags
        };
        let on = set & bit != 0;
        if on || (!compat_ro && bit == fmt::INCOMPAT_EXTENDED_IREF) {
            kobject_add_attr(&features, name, move || line(u8::from(on)));
        }
    }
}

/// `allocation/`: the global reserve and one directory per space info
/// (`btrfs_init_space_info` creates SYSTEM, then METADATA and DATA, or the
/// mixed one).
fn register_allocation<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    dir: &TcbArc<Kobject>,
    view: &TcbWeak<BtrfsVolume<B>>,
) {
    let allocation = get_or_create_child(dir, "allocation");
    let v = view.clone();
    kobject_add_fallible_attr(&allocation, "global_rsv_size", move || {
        Ok(line(report_of(&v)?.global_rsv_size))
    });
    let v = view.clone();
    kobject_add_fallible_attr(&allocation, "global_rsv_reserved", move || {
        Ok(line(report_of(&v)?.global_rsv_reserved))
    });
    let mixed = vol.superblock().incompat_flags & fmt::INCOMPAT_MIXED_GROUPS != 0;
    for (name, kind) in TYPE_DIRS {
        let is_mixed = kind == fmt::BLOCK_GROUP_DATA | fmt::BLOCK_GROUP_METADATA;
        if kind != fmt::BLOCK_GROUP_SYSTEM && is_mixed != mixed {
            continue;
        }
        let type_dir = get_or_create_child(&allocation, name);
        kobject_add_attr(&type_dir, "flags", move || line(kind));
        for (field, value) in SPACE_FIELDS {
            let v = view.clone();
            kobject_add_fallible_attr(&type_dir, field, move || {
                Ok(line(value(&info_of(&report_of(&v)?, kind))))
            });
        }
    }
}

/// Bring the `allocation/<type>/<profile>/` directories in line with the
/// block groups the chunk map holds: one per type and profile with a group
/// (Linux adds one with the first block group of the profile,
/// `btrfs_sysfs_add_block_group_type`, and removes it with the last).
/// Called at registration and whenever the chunk map changes.
pub(crate) fn sync_allocation<B: BlockDevice + 'static>(vol: &BtrfsVolume<B>) {
    let Some((dir, view)) = handle(vol) else {
        return;
    };
    let Some(allocation) = dir.get_child("allocation") else {
        return;
    };
    let kinds = vol.block_group_kinds();
    for (type_name, kind) in TYPE_DIRS {
        let Some(type_dir) = allocation.get_child(type_name) else {
            continue;
        };
        let profiles: BTreeSet<usize> = kinds
            .iter()
            .filter(|&&flags| flags & space_info::TYPE_MASK == kind)
            .map(|&flags| space_info::raid_index(flags))
            .collect();
        for (index, attr) in RAID_ATTRS.iter().enumerate() {
            let present = type_dir.get_child(attr.name).is_some();
            if profiles.contains(&index) && !present {
                add_raid_dir(&type_dir, &view, kind, index);
            } else if !profiles.contains(&index) && present {
                type_dir.remove_child(attr.name);
            }
        }
    }
}

/// `allocation/<type>/<profile>/{total_bytes,used_bytes}` (`raid_attrs`):
/// the length and used bytes of the type's groups of that profile.
fn add_raid_dir<B: BlockDevice + 'static>(
    type_dir: &TcbArc<Kobject>,
    view: &TcbWeak<BtrfsVolume<B>>,
    kind: u64,
    index: usize,
) {
    debug_assert!(index < NR_RAID_TYPES);
    let raid_dir = get_or_create_child(type_dir, RAID_ATTRS[index].name);
    let v = view.clone();
    kobject_add_fallible_attr(&raid_dir, "total_bytes", move || {
        let raid = info_of(&report_of(&v)?, kind).raid[index];
        Ok(line(raid.map_or(0, |(_, total, _)| total)))
    });
    let v = view.clone();
    kobject_add_fallible_attr(&raid_dir, "used_bytes", move || {
        let raid = info_of(&report_of(&v)?, kind).raid[index];
        Ok(line(raid.map_or(0, |(_, _, used)| used)))
    });
}

/// Bring `devinfo/<devid>/` in line with the member devices (Linux
/// `btrfs_sysfs_add_device` / `btrfs_sysfs_remove_device`). Called at
/// registration and when a device is added or removed.
pub(crate) fn sync_devinfo<B: BlockDevice + 'static>(vol: &BtrfsVolume<B>) {
    let Some((dir, view)) = handle(vol) else {
        return;
    };
    let devinfo = get_or_create_child(&dir, "devinfo");
    let devids: BTreeSet<u64> = vol
        .member_dev_items()
        .into_iter()
        .map(|(devid, _)| devid)
        .collect();
    for name in devinfo.child_names() {
        if name
            .parse::<u64>()
            .map_or(true, |devid| !devids.contains(&devid))
        {
            devinfo.remove_child(&name);
        }
    }
    for devid in devids {
        let name = format!("{devid}");
        if devinfo.get_child(&name).is_some() {
            continue;
        }
        let dev_dir = get_or_create_child(&devinfo, &name);
        // A member of the open filesystem, present (missing members have
        // no device to list), and not a replace target.
        kobject_add_attr(&dev_dir, "in_fs_metadata", || line(1));
        kobject_add_attr(&dev_dir, "missing", || line(0));
        kobject_add_attr(&dev_dir, "replace_target", || line(0));
        add_vol_attr(&dev_dir, &view, "writeable", |vol| {
            Ok(line(u8::from(!vol.core_read_only())))
        });
        add_vol_attr(&dev_dir, &view, "fsid", |vol| {
            Ok(line(uuid_string(&vol.superblock().fsid)))
        });
        // `btrfs_devinfo_error_stats_show`.
        add_vol_attr(&dev_dir, &view, "error_stats", move |vol| {
            let [write, read, flush, corruption, generation] = vol.dev_stats(devid);
            Ok(format!(
                "write_errs {write}\nread_errs {read}\nflush_errs {flush}\n\
                 corruption_errs {corruption}\ngeneration_errs {generation}\n"
            ))
        });
    }
}

fn handle<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
) -> Option<(TcbArc<Kobject>, TcbWeak<BtrfsVolume<B>>)> {
    vol.sysfs_handle()
        .lock()
        .as_ref()
        .map(|handle| (handle.dir.clone(), handle.view.clone()))
}
