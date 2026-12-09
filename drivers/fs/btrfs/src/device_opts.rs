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

use crate::mount_opts::MountOptions;
use crate::volume::BtrfsVolume;

/// Any member device rotates (`fs_devices->rotating`).
pub(crate) fn rotating(volume: &BtrfsVolume<SyncBlock>) -> bool {
    volume
        .member_devices()
        .iter()
        .any(|member| member.0.topology().rotational)
}

/// `ssd` unless the mount said `nossd` or a member rotates; an explicit
/// `ssd` / `ssd_spread` stays.
pub(crate) fn ssd_option(requested: Option<bool>, rotating: bool) -> Option<bool> {
    match requested {
        None if !rotating => Some(true),
        other => other,
    }
}

/// Apply the device-specific options to the options a mount asked for.
pub(crate) fn apply(volume: &BtrfsVolume<SyncBlock>, options: &mut MountOptions) {
    options.ssd = ssd_option(options.ssd, rotating(volume));
}
