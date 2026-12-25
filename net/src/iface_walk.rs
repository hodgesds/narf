// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.1-rc5): include/linux/netdevice.h
// (for_each_netdev_dump), net/core/dev.c (dev_base_seq_inc), net/ipv4/devinet.c
// (inet_base_seq), net/ipv6/addrconf.c (inet6_base_seq)
// Linux kernel credits: see LICENSES.md.

//! The devices of a namespace a few at a time, for a listing that is made in
//! pieces, and the numbers that say whether they changed in between.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use narf_lib::sync::IrqSafeSpinLock;

use super::{snapshot, DevUid, NetIfaceEntry, NetIfaceSnapshot, IFACES};
use crate::netlink_dump::behind;

/// What is counted for a namespace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Counted {
    /// `net->dev_base_seq`: devices that come, go or get another name.
    Devices,
    /// `net->ipv4.dev_addr_genid`.
    Ipv4,
    /// `net->ipv6.dev_addr_genid`.
    Ipv6,
}

/// Those of each namespace, by [`Counted`]. A namespace that is not in it had no
/// change.
static CHANGES: IrqSafeSpinLock<BTreeMap<u64, [u32; 3]>> = IrqSafeSpinLock::new(BTreeMap::new());

/// Something changed in namespace `net_ns_id`. Called behind the change, or with
/// the lock over it held.
pub(crate) fn changed(net_ns_id: u64, what: Counted) {
    let mut changes = CHANGES.lock();
    let count = &mut changes.entry(net_ns_id).or_default()[what as usize];
    *count = count.wrapping_add(1);
}

/// `dev_base_seq`, `inet_base_seq` or `inet6_base_seq` of namespace `net_ns_id`:
/// another number after each change of the devices and of `what`. Never zero.
pub(crate) fn base_seq(net_ns_id: u64, what: Counted) -> u32 {
    let counts = CHANGES.lock().get(&net_ns_id).copied().unwrap_or_default();
    let mut seq = counts[0].wrapping_add(1);
    if what != Counted::Devices {
        seq = seq.wrapping_add(counts[what as usize]);
    }
    if seq == 0 {
        1 << 31
    } else {
        seq
    }
}

/// Namespace `net_ns_id` ended.
pub(super) fn forget_namespace(net_ns_id: u64) {
    CHANGES.lock().remove(&net_ns_id);
}

/// A place in the registered devices: behind the device `last`, which was the one
/// with number `index`. The default is before the first.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Place {
    index: usize,
    last: DevUid,
}

impl Place {
    /// The place as the numbers that [`Self::kept`] takes.
    pub(crate) fn keep(self) -> [u64; 2] {
        [self.index as u64, u64::from(self.last.raw())]
    }

    /// What [`Self::keep`] gave; the default for zeros.
    pub(crate) fn kept(kept: [u64; 2]) -> Self {
        Self {
            index: kept[0] as usize,
            last: DevUid::from_raw(kept[1] as u32),
        }
    }

    /// The number of the device behind the place.
    fn next(self, entries: &[NetIfaceEntry]) -> usize {
        if self.last == DevUid::NONE {
            return self.index;
        }
        behind(entries, self.index, |entry| entry.uid == self.last)
    }
}

/// The next few devices of namespace `net_ns_id` behind `place`, each with the
/// place behind it, and the place to go on from; `None` behind the last device.
/// Not a namespace's own `lo`.
pub(crate) fn devices_from(
    net_ns_id: u64,
    place: Place,
) -> (Vec<(Place, NetIfaceSnapshot)>, Option<Place>) {
    /// So many are taken, and looked at, with the lock held.
    const TAKEN: usize = 16;
    const LOOKED_AT: usize = 256;
    let mut taken = Vec::with_capacity(TAKEN);
    let g = IFACES.lock();
    let entries = g.as_deref().unwrap_or(&[]);
    let start = place.next(entries);
    let mut last = place;
    for (index, entry) in entries.iter().enumerate().skip(start).take(LOOKED_AT) {
        if taken.len() == TAKEN {
            return (taken, Some(last));
        }
        last = Place {
            index,
            last: entry.uid,
        };
        if entry.net_ns_id == net_ns_id {
            taken.push((last, snapshot(entry)));
        }
    }
    let more = start + LOOKED_AT < entries.len();
    (taken, more.then_some(last))
}

/// The devices of namespace `net_ns_id` with the lowest numbers of those from
/// `ifindex` on, in the order of their numbers (`for_each_netdev_dump`): a few,
/// and none when there are no more. Not a namespace's own `lo`.
pub(crate) fn by_ifindex_from(net_ns_id: u64, ifindex: u32) -> Vec<NetIfaceSnapshot> {
    const TAKEN: usize = 16;
    // Where the lowest so far are, by their numbers.
    let mut lowest: Vec<(u32, usize)> = Vec::with_capacity(TAKEN);
    let g = IFACES.lock();
    let entries = g.as_deref().unwrap_or(&[]);
    for (index, entry) in entries.iter().enumerate() {
        if entry.net_ns_id != net_ns_id || entry.ifindex < ifindex {
            continue;
        }
        let place = lowest.partition_point(|(lower, _)| *lower < entry.ifindex);
        if place < TAKEN {
            lowest.truncate(TAKEN - 1);
            lowest.insert(place, (entry.ifindex, index));
        }
    }
    lowest
        .iter()
        .map(|(_, index)| snapshot(&entries[*index]))
        .collect()
}
