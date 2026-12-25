// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.1-rc5): include/linux/netdevice.h
// (for_each_netdev_dump)
// Linux kernel credits: see LICENSES.md.

//! The devices of a namespace a few at a time, for a listing that is made in
//! pieces.

use alloc::vec::Vec;

use super::{snapshot, DevUid, NetIfaceEntry, NetIfaceSnapshot, IFACES};
use crate::netlink_dump::behind;

/// A place in the registered devices: behind the device `last`, which was the one
/// with number `index`. The default is before the first.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Place {
    index: usize,
    last: DevUid,
}

impl Place {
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
