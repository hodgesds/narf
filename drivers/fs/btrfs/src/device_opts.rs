// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Mount options derived from the member devices
//! (`fs/btrfs/super.c::set_device_specific_options`).
//!
//! Linux marks the filesystem `rotating` when any member's queue is
//! rotational (`btrfs_open_one_device`: `bdev_rot`), and a mount that did
//! not ask for `nossd` gets `ssd` when none is — which `show_options` then
//! lists. A member's rotational flag is its disk's
//! `/sys/block/<disk>/queue/rotational` knob, reported through the
//! registered device's topology.

use narf_block::SyncBlock;

use crate::mount_opts::{Discard, MountOptions};
use crate::volume::BtrfsVolume;

/// Any member device rotates (`fs_devices->rotating`).
pub(crate) fn rotating(volume: &BtrfsVolume<SyncBlock>) -> bool {
    volume
        .member_devices()
        .iter()
        .any(|member| member.0.topology().rotational)
}

/// Every member device reports discard support (`supports_trim`).
pub(crate) fn all_trim(volume: &BtrfsVolume<SyncBlock>) -> bool {
    volume
        .member_devices()
        .iter()
        .all(|member| member.0.supports_trim())
}

/// `discard=async` unless the mount said otherwise, the array rotates, or
/// any member cannot trim — Linux 6.2+ defaults `discard=async` on
/// non-rotational devices with discard support. An explicit mode always
/// wins; the "all members" bar is conservative (one member without trim
/// leaves the default off rather than trimming a subset).
pub(crate) fn discard_option(
    requested: Option<Discard>,
    rotating: bool,
    all_trim: bool,
) -> Option<Discard> {
    match requested {
        None if !rotating && all_trim => Some(Discard::Async),
        other => other,
    }
}

/// `ssd` unless the mount said otherwise or a member rotates — Linux
/// defaults `ssd` on non-rotational devices (`btrfs_open_one_device` /
/// `set_device_specific_options`). An explicit `ssd`/`nossd` always wins;
/// `None` means the mount did not name one.
pub(crate) fn ssd_option(requested: Option<bool>, rotating: bool) -> Option<bool> {
    match requested {
        None if !rotating => Some(true),
        other => other,
    }
}

/// Apply the device-specific options to the options a mount asked for.
pub(crate) fn apply(volume: &BtrfsVolume<SyncBlock>, options: &mut MountOptions) {
    options.ssd = ssd_option(options.ssd, rotating(volume));
    options.discard = discard_option(options.discard, rotating(volume), all_trim(volume));
    // Per-member discard limits for the worker, from the device topology at
    // mount (`max_discard_sectors`, `discard_granularity`; 0 = not reported,
    // which the worker reads as unbounded / the sector size).
    let limits: alloc::vec::Vec<(u64, u32, u32)> = volume
        .member_devices_with_ids()
        .iter()
        .map(|(devid, member)| {
            let topo = member.0.topology();
            (*devid, topo.max_discard_sectors, topo.discard_granularity)
        })
        .collect();
    volume.core().set_discard_limits(limits);
}
