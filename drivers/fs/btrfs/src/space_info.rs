// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2007 Oracle.  All rights reserved.
// Linux sources for portions of this file:
// - fs/btrfs/super.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/fs/btrfs/super.c
// - fs/btrfs/ioctl.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/fs/btrfs/ioctl.c
// - fs/btrfs/space-info.c, fs/btrfs/block-group.c, fs/btrfs/volumes.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/fs/btrfs/space-info.c
// Modified for NARF, 2026-12-17. What `statfs` reports (btrfs_statfs,
// btrfs_calc_avail_data_space), the space infos `BTRFS_IOC_SPACE_INFO`
// returns (btrfs_ioctl_space_info, get_block_group_info), the RAID
// attributes they use (btrfs_raid_array, btrfs_bg_type_to_factor,
// btrfs_reduce_alloc_profile) are adapted from those files. Keeping the
// block groups as a table advanced by each commit's net change, instead of
// in the block-group cache, is NARF's own.

//! Space accounting by block-group type (Linux `struct btrfs_space_info`).
//!
//! Linux keeps every block group in memory (`struct btrfs_block_group`) with
//! its `used` bytes, moved by `btrfs_update_block_group` as delayed refs run
//! (at the latest in the commit), and sums them per type into space infos.
//! `statfs`, `BTRFS_IOC_SPACE_INFO` and `/sys/fs/btrfs/<fsid>/allocation`
//! all read those.
//!
//! Here the block groups are a [`GroupTable`] of the committed trees: read
//! once from the block-group items, then advanced by every commit with the
//! net change of `used` it wrote into each group (`bg_net` in
//! `commit_txn`). The table carries the generation it describes; a commit
//! the table did not follow (one that added a block group, the whole-repack
//! growth path, device removal) leaves it at an older generation, and the
//! next reader reads the items again. A freed extent stops counting as used
//! in the commit that records its release, as in Linux, although it stays
//! pinned (`bytes_pinned`) until that commit's superblock is on the device.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use narf_block::BlockDevice;
use narf_filesystem::FsError;

use crate::block_group::{self, BgHome};
use crate::format::{self, le64};
use crate::roots;
use crate::volume::BtrfsVolume;

/// `BTRFS_NR_RAID_TYPES`.
pub(crate) const NR_RAID_TYPES: usize = 9;

/// `BTRFS_STRIPE_LEN`.
const STRIPE_LEN: u64 = 64 << 10;

/// `BTRFS_DEVICE_RANGE_RESERVED`: the first MiB of every device holds no
/// chunk.
const DEVICE_RANGE_RESERVED: u64 = 1 << 20;

/// `SZ_4M`: the metadata headroom `btrfs_statfs` compares the global reserve
/// with once no metadata chunk can be allocated.
const STATFS_META_THRESH: u64 = 4 << 20;

/// `BTRFS_BLOCK_GROUP_TYPE_MASK`.
pub(crate) const TYPE_MASK: u64 =
    format::BLOCK_GROUP_DATA | format::BLOCK_GROUP_SYSTEM | format::BLOCK_GROUP_METADATA;

/// One row of Linux `btrfs_raid_array`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct RaidAttr {
    /// `raid_name`: the directory under `allocation/<type>/`.
    pub(crate) name: &'static str,
    /// Stripes per device in one chunk (2 for DUP).
    pub(crate) dev_stripes: u64,
    /// Devices a chunk needs at least.
    pub(crate) devs_min: u64,
    /// Copies of every byte (`btrfs_bg_type_to_factor`).
    pub(crate) ncopies: u64,
}

const fn raid(name: &'static str, dev_stripes: u64, devs_min: u64, ncopies: u64) -> RaidAttr {
    RaidAttr {
        name,
        dev_stripes,
        devs_min,
        ncopies,
    }
}

/// `btrfs_raid_array`, by `enum btrfs_raid_types` index: SINGLE, RAID0,
/// RAID1, DUP, RAID10, RAID5, RAID6, RAID1C3, RAID1C4.
pub(crate) const RAID_ATTRS: [RaidAttr; NR_RAID_TYPES] = [
    raid("single", 1, 1, 1),
    raid("raid0", 1, 1, 1),
    raid("raid1", 1, 2, 2),
    raid("dup", 2, 1, 2),
    raid("raid10", 1, 2, 2),
    raid("raid5", 1, 2, 1),
    raid("raid6", 1, 3, 1),
    raid("raid1c3", 1, 3, 3),
    raid("raid1c4", 1, 4, 4),
];

/// `btrfs_bg_flags_to_raid_index`: SINGLE (no profile bit) is 0, and each
/// profile bit from RAID0 (bit 3) on is its own index.
pub(crate) fn raid_index(flags: u64) -> usize {
    let profile = flags & format::BLOCK_GROUP_PROFILE_MASK;
    if profile == 0 {
        return 0;
    }
    (profile.trailing_zeros() as usize)
        .saturating_sub(2)
        .min(NR_RAID_TYPES - 1)
}

/// `btrfs_bg_type_to_factor`.
pub(crate) fn factor(flags: u64) -> u64 {
    RAID_ATTRS[raid_index(flags)].ncopies
}

/// `btrfs_reduce_alloc_profile` without a restripe in progress: of the
/// profiles `flags` holds that `devices` devices allow, the most redundant
/// one.
fn reduce_profile(flags: u64, devices: u64) -> u64 {
    let allowed_by_devices = RAID_ATTRS
        .iter()
        .enumerate()
        .filter(|(_, attr)| devices >= attr.devs_min)
        .fold(0u64, |acc, (index, _)| acc | index_to_profile(index));
    let allowed = allowed_by_devices & flags;
    let order = [
        format::BLOCK_GROUP_RAID1C4,
        format::BLOCK_GROUP_RAID6,
        format::BLOCK_GROUP_RAID1C3,
        format::BLOCK_GROUP_RAID5,
        format::BLOCK_GROUP_RAID10,
        format::BLOCK_GROUP_RAID1,
        format::BLOCK_GROUP_DUP,
        format::BLOCK_GROUP_RAID0,
    ];
    order
        .iter()
        .copied()
        .find(|&bit| allowed & bit != 0)
        .unwrap_or(0)
}

/// The profile bit of RAID index `index` (0 for SINGLE).
fn index_to_profile(index: usize) -> u64 {
    if index == 0 {
        0
    } else {
        1u64 << (index + 2)
    }
}

/// One block group as the space accounting sees it (Linux
/// `struct btrfs_block_group`: `length`, `used`, `flags`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Group {
    pub(crate) len: u64,
    pub(crate) flags: u64,
    pub(crate) used: u64,
}

/// Every block group of the committed trees of generation `gen`, by start.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct GroupTable {
    pub(crate) gen: u64,
    pub(crate) groups: BTreeMap<u64, Group>,
}

impl GroupTable {
    /// Move each group's `used` by one commit's net change (`bg_net`, by
    /// group start), as `btrfs_update_block_group` moves it. `false` if the
    /// change names a group the table lacks or takes a group past its
    /// bounds: the table no longer describes the trees.
    pub(crate) fn apply(&mut self, net: &BTreeMap<u64, i64>) -> bool {
        for (start, &delta) in net {
            let Some(group) = self.groups.get_mut(start) else {
                return false;
            };
            let moved = i64::try_from(group.used)
                .ok()
                .and_then(|used| used.checked_add(delta))
                .and_then(|used| u64::try_from(used).ok())
                .filter(|&used| used <= group.len);
            match moved {
                Some(used) => group.used = used,
                None => return false,
            }
        }
        true
    }
}

/// Read every block group of the committed trees (the generation and root
/// tree the in-memory superblock names).
async fn load_groups<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
) -> Result<GroupTable, FsError> {
    // Nothing a commit frees from here on is reused until the guard drops.
    let _reader = vol.begin_reader();
    let (gen, root_tree) = {
        let sb = vol.superblock();
        (sb.generation, sb.root)
    };
    let tree = match block_group::bg_home(vol, root_tree).await? {
        BgHome::BlockGroupTree { root, .. } => root,
        BgHome::ExtentTree => {
            roots::find_root(vol, root_tree, format::EXTENT_TREE_OBJECTID)
                .await?
                .0
        }
    };
    let mut groups = BTreeMap::new();
    for (start, len, body) in block_group::read_block_groups(vol, tree).await? {
        groups.insert(
            start,
            Group {
                len,
                used: le64(&body, 0)?,
                flags: le64(&body, 16)?,
            },
        );
    }
    Ok(GroupTable { gen, groups })
}

/// The block groups at the generation the in-memory superblock names: the
/// cached table if it is that generation's, else a fresh read, cached for
/// the next caller unless a newer one got there first.
pub(crate) async fn groups<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
) -> Result<GroupTable, FsError> {
    let gen = vol.superblock().generation;
    if let Some(table) = vol.space_groups().lock().as_ref() {
        if table.gen == gen {
            return Ok(table.clone());
        }
    }
    let table = load_groups(vol).await?;
    let mut slot = vol.space_groups().lock();
    if slot.as_ref().is_none_or(|cached| cached.gen < table.gen) {
        // Not one a commit has advanced past it meanwhile.
        *slot = Some(table.clone());
    }
    Ok(table)
}

/// A commit of generation `gen` published, having added the block group
/// `new_group` (`(start, length, BLOCK_GROUP_ITEM body)`, from a chunk
/// allocation) and moved each group's `used` by `net`: advance the cached
/// table if it described the generation before, and drop it otherwise, so
/// the next reader reads the items again.
pub(crate) fn note_commit<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    gen: u64,
    net: &BTreeMap<u64, i64>,
    new_group: Option<(u64, u64, &[u8])>,
) {
    let new_group = new_group.and_then(|(start, len, body)| {
        let flags = le64(body, 16).ok()?;
        let used = le64(body, 0).ok()?;
        Some((start, Group { len, flags, used }))
    });
    let mut slot = vol.space_groups().lock();
    let advanced = match slot.as_mut() {
        Some(table) if table.gen.checked_add(1) == Some(gen) => {
            if let Some((start, group)) = new_group {
                table.groups.insert(start, group);
            }
            let applied = table.apply(net);
            if applied {
                table.gen = gen;
            }
            applied
        }
        _ => false,
    };
    if !advanced {
        *slot = None;
    }
}

/// One space info (Linux `struct btrfs_space_info`), in bytes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct SpaceInfo {
    /// The block-group type bits (`DATA`, `METADATA`, `SYSTEM`, or
    /// `DATA | METADATA` for mixed groups).
    pub(crate) flags: u64,
    pub(crate) total_bytes: u64,
    pub(crate) bytes_used: u64,
    pub(crate) bytes_pinned: u64,
    pub(crate) bytes_reserved: u64,
    pub(crate) bytes_may_use: u64,
    pub(crate) bytes_readonly: u64,
    pub(crate) disk_total: u64,
    pub(crate) disk_used: u64,
    /// Per RAID index (`block_groups[]`): the flags of the profile's groups,
    /// their total length and used bytes; `None` where there is no group.
    pub(crate) raid: [Option<(u64, u64, u64)>; NR_RAID_TYPES],
}

/// Everything `statfs`, `BTRFS_IOC_SPACE_INFO` and the `allocation`
/// directory report.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct SpaceReport {
    /// The space infos with block groups, in the order of Linux's
    /// `fs_info->space_info` list (`btrfs_init_space_info` adds SYSTEM,
    /// METADATA, DATA at its head): DATA, METADATA, SYSTEM, or the mixed
    /// one and SYSTEM.
    pub(crate) infos: Vec<SpaceInfo>,
    /// `global_block_rsv.size` and `.reserved`.
    pub(crate) global_rsv_size: u64,
    pub(crate) global_rsv_reserved: u64,
    /// `btrfs_super_total_bytes`.
    pub(crate) total_bytes: u64,
    /// `btrfs_calc_avail_data_space`: what new data chunks could still take
    /// of the unallocated device space, in raw bytes.
    pub(crate) data_avail: u64,
    /// No metadata chunk can be allocated any more (Linux sets
    /// `space_info->full` when one fails for lack of device space).
    pub(crate) metadata_full: bool,
}

/// `(free bytes on the device past its allocated chunks)` of every member:
/// the dev item's `total_bytes - bytes_used`.
fn device_unallocated<B: BlockDevice + 'static>(vol: &BtrfsVolume<B>) -> Vec<u64> {
    vol.member_dev_items()
        .into_iter()
        .filter_map(|(_, item)| {
            let total = le64(&item, 8).ok()?;
            let used = le64(&item, 16).ok()?;
            Some(total.saturating_sub(used))
        })
        .collect()
}

/// `btrfs_calc_avail_data_space` for chunks of profile `profile`: what the
/// devices' unallocated space `unallocated` could still hold, counting every
/// copy (`btrfs_statfs` divides by the factor).
fn avail_space(unallocated: &[u64], profile: u64) -> u64 {
    let index = raid_index(profile);
    let attr = RAID_ATTRS[index];
    let nr_devices = unallocated.len() as u64;
    let mut num_stripes = if profile & format::BLOCK_GROUP_RAID0 != 0 {
        nr_devices
    } else if profile
        & (format::BLOCK_GROUP_RAID1 | format::BLOCK_GROUP_RAID1C3 | format::BLOCK_GROUP_RAID1C4)
        != 0
    {
        attr.ncopies
    } else if profile & format::BLOCK_GROUP_RAID10 != 0 {
        4
    } else {
        1
    };
    let min_stripe_size = attr.dev_stripes * STRIPE_LEN;
    let mut devices: Vec<u64> = unallocated
        .iter()
        .filter_map(|&free| {
            let free = free - free % STRIPE_LEN;
            (free > DEVICE_RANGE_RESERVED + min_stripe_size).then(|| free - DEVICE_RANGE_RESERVED)
        })
        .collect();
    // `btrfs_descending_sort_devices`.
    devices.sort_unstable_by(|a, b| b.cmp(a));
    let mut avail = 0u64;
    let mut nr = devices.len();
    while nr > 0 && nr as u64 >= attr.devs_min {
        let i = nr - 1;
        num_stripes = num_stripes.min(nr as u64);
        if devices[i] >= min_stripe_size {
            let alloc_size = devices[i];
            avail = avail.saturating_add(alloc_size.saturating_mul(num_stripes));
            let first = i + 1 - num_stripes as usize;
            for device in &mut devices[first..=i] {
                *device -= alloc_size;
            }
        }
        nr -= 1;
    }
    avail
}

/// Build the space infos of `table` (Linux `btrfs_update_space_info` per
/// group) with the pinned ranges `pinned` attributed to their groups' types.
fn space_infos(table: &GroupTable, pinned: &[(u64, u64)]) -> Vec<SpaceInfo> {
    let mut infos: BTreeMap<u64, SpaceInfo> = BTreeMap::new();
    for group in table.groups.values() {
        let kind = group.flags & TYPE_MASK;
        let info = infos.entry(kind).or_insert_with(|| SpaceInfo {
            flags: kind,
            ..SpaceInfo::default()
        });
        let copies = factor(group.flags);
        info.total_bytes = info.total_bytes.saturating_add(group.len);
        info.bytes_used = info.bytes_used.saturating_add(group.used);
        info.disk_total = info
            .disk_total
            .saturating_add(group.len.saturating_mul(copies));
        info.disk_used = info
            .disk_used
            .saturating_add(group.used.saturating_mul(copies));
        let slot = &mut info.raid[raid_index(group.flags)];
        let (_, total, used) = slot.unwrap_or((group.flags, 0, 0));
        *slot = Some((
            group.flags,
            total.saturating_add(group.len),
            used.saturating_add(group.used),
        ));
    }
    for &(start, len) in pinned {
        let Some((&group_start, group)) = table.groups.range(..=start).next_back() else {
            continue;
        };
        if start - group_start >= group.len {
            continue;
        }
        if let Some(info) = infos.get_mut(&(group.flags & TYPE_MASK)) {
            info.bytes_pinned = info.bytes_pinned.saturating_add(len);
        }
    }
    // `btrfs_init_space_info` creates SYSTEM first, then METADATA and DATA
    // (or the mixed one); `list_add_rcu` puts each at the head, so the list
    // reads DATA, METADATA, SYSTEM. Report in list order.
    let order = [
        format::BLOCK_GROUP_DATA,
        format::BLOCK_GROUP_DATA | format::BLOCK_GROUP_METADATA,
        format::BLOCK_GROUP_METADATA,
        format::BLOCK_GROUP_SYSTEM,
    ];
    order.iter().filter_map(|kind| infos.remove(kind)).collect()
}

/// The space report of the committed trees.
pub(crate) async fn report<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
) -> Result<SpaceReport, FsError> {
    // Nothing a commit frees from here on is reused until the guard drops.
    let _reader = vol.begin_reader();
    let table = groups(vol).await?;
    let mut infos = space_infos(&table, &vol.pinned_extents());
    let metadata_bytes = infos
        .iter()
        .filter(|info| info.flags & format::BLOCK_GROUP_METADATA != 0)
        .map(|info| info.total_bytes)
        .sum::<u64>();
    // `btrfs_update_global_block_rsv`, as the batch sizes it
    // ([`crate::write::reserve::ReserveGeometry::global`]).
    let geometry = crate::write::reserve::ReserveGeometry::sample(
        vol,
        table.groups.len() as u64,
        metadata_bytes,
    )
    .await?;
    let global_rsv_size = geometry.global().saturating_mul(vol.nodesize() as u64);
    // What the metadata space can back of it (Linux `block_rsv->reserved`,
    // which `btrfs_update_global_block_rsv` fills from the space info's free
    // bytes and charges to its `bytes_may_use`).
    let mut global_rsv_reserved = 0;
    if let Some(meta) = infos
        .iter_mut()
        .find(|info| info.flags & format::BLOCK_GROUP_METADATA != 0)
    {
        let free = meta
            .total_bytes
            .saturating_sub(meta.bytes_used)
            .saturating_sub(meta.bytes_pinned);
        global_rsv_reserved = global_rsv_size.min(free);
        meta.bytes_may_use = global_rsv_reserved;
    }
    let devices = vol.member_dev_items().len() as u64;
    let unallocated = device_unallocated(vol);
    let profiles_of = |kind: u64| {
        table
            .groups
            .values()
            .filter(|group| group.flags & kind != 0)
            .fold(0u64, |acc, group| acc | group.flags)
            & format::BLOCK_GROUP_PROFILE_MASK
    };
    // `btrfs_data_alloc_profile` / `btrfs_metadata_alloc_profile`.
    let data_profile = reduce_profile(profiles_of(format::BLOCK_GROUP_DATA), devices);
    let metadata_profile = reduce_profile(profiles_of(format::BLOCK_GROUP_METADATA), devices);
    Ok(SpaceReport {
        infos,
        global_rsv_size,
        global_rsv_reserved,
        total_bytes: vol.total_bytes(),
        data_avail: avail_space(&unallocated, data_profile),
        metadata_full: avail_space(&unallocated, metadata_profile) == 0,
    })
}

/// `statfs` block counts `(f_blocks, f_bfree, f_bavail)` in units of
/// `1 << bits` bytes (Linux `btrfs_statfs`).
pub(crate) fn statfs_blocks(report: &SpaceReport, bits: u32) -> (u64, u64, u64) {
    let mut total_used = 0u64;
    let mut total_free_data = 0u64;
    let mut total_free_meta = 0u64;
    let mut factor = 1u64;
    let mut mixed = false;
    for info in &report.infos {
        if info.flags & format::BLOCK_GROUP_DATA != 0 {
            total_free_data = total_free_data
                .saturating_add(info.disk_total.saturating_sub(info.disk_used))
                .saturating_sub(info.bytes_readonly);
            for (index, slot) in info.raid.iter().enumerate() {
                if slot.is_some() {
                    factor = RAID_ATTRS[index].ncopies;
                }
            }
        }
        // Metadata in mixed groups is accounted in data.
        if !mixed && info.flags & format::BLOCK_GROUP_METADATA != 0 {
            if info.flags & format::BLOCK_GROUP_DATA != 0 {
                mixed = true;
            } else {
                total_free_meta = total_free_meta
                    .saturating_add(info.disk_total.saturating_sub(info.disk_used));
            }
        }
        total_used = total_used.saturating_add(info.disk_used);
    }
    let factor = factor.max(1);
    let blocks = (report.total_bytes / factor) >> bits;
    let mut bfree = blocks.saturating_sub((total_used / factor) >> bits);
    // The global reserve counts as used; it is in logical size already.
    let rsv = report.global_rsv_size >> bits;
    bfree = bfree.saturating_sub(rsv);
    let mut bavail =
        ((total_free_data / factor).saturating_add(report.data_avail / factor)) >> bits;
    // No metadata chunk can be allocated and the reserve does not fit in
    // the free metadata space: nothing is available, as Linux reports.
    if !mixed
        && report.metadata_full
        && (total_free_meta < STATFS_META_THRESH
            || total_free_meta - STATFS_META_THRESH < report.global_rsv_size)
    {
        bavail = 0;
    }
    (blocks, bfree, bavail)
}
