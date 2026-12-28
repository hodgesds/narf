// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.1-rc5): net/core/rtnetlink.c (rtnl_dump_ifinfo),
// include/linux/netdevice.h (for_each_netdev_dump)
// Linux kernel credits: see LICENSES.md.

//! The devices of a namespace one after another, for a listing that is made in
//! pieces: its `lo`, the registered devices, and in the initial namespace those
//! that only the frame-ring registry knows.

use alloc::vec::Vec;

use super::{addrs_of, link_of, loopback_addrs, loopback_link, ring_links, AddrInfo, LinkInfo};
use crate::iface::{self, walk, NetIfaceSnapshot, LOOPBACK_IFINDEX};
use crate::netlink_dump::Reader;

/// Where a walk is: before `lo`, behind a registered device, before the
/// frame-ring device with a number, or behind them all.
#[derive(Clone, Copy, Debug, Default)]
pub(super) enum Place {
    #[default]
    Loopback,
    Registered(walk::Place),
    Ring(usize),
    End,
}

/// A device that a walk came to.
pub(super) enum Device<'a> {
    Loopback(u64),
    Registered(u64, &'a NetIfaceSnapshot),
    Ring(&'a LinkInfo),
}

impl Device<'_> {
    pub(super) fn ifindex(&self) -> u32 {
        match self {
            Self::Loopback(_) => LOOPBACK_IFINDEX,
            Self::Registered(_, nic) => nic.ifindex,
            Self::Ring(link) => link.ifindex,
        }
    }

    /// The kernel's own name for it.
    pub(super) fn name(&self) -> &str {
        match self {
            Self::Loopback(_) => "lo",
            Self::Registered(_, nic) => &nic.name,
            Self::Ring(link) => &link.name,
        }
    }

    pub(super) fn link(&self) -> LinkInfo {
        match self {
            Self::Loopback(net_ns_id) => loopback_link(*net_ns_id),
            Self::Registered(net_ns_id, nic) => link_of(*net_ns_id, nic),
            Self::Ring(link) => (*link).clone(),
        }
    }

    /// Its IPv4 addresses.
    pub(super) fn addrs(&self) -> Vec<AddrInfo> {
        match self {
            Self::Loopback(net_ns_id) => loopback_addrs(*net_ns_id),
            Self::Registered(_, nic) => addrs_of(nic),
            Self::Ring(_) => Vec::new(),
        }
    }
}

/// `for_each_netdev_dump`: call `f` for each device of namespace `net_ns_id`
/// behind `place`, which is moved on with every one that `f` is done with.
pub(super) fn for_each(
    net_ns_id: u64,
    place: &mut Place,
    reader: &dyn Reader,
    mut f: impl FnMut(&Device<'_>) -> Result<(), i32>,
) -> Result<(), i32> {
    if matches!(place, Place::Loopback) {
        f(&Device::Loopback(net_ns_id))?;
        *place = Place::Registered(walk::Place::default());
    }
    while let Place::Registered(at) = *place {
        let (nics, more) = walk::devices_from(net_ns_id, at);
        for (behind, nic) in &nics {
            // `lo` was the first; its registration is no second one.
            if nic.name != "lo" {
                f(&Device::Registered(net_ns_id, nic))?;
            }
            *place = Place::Registered(*behind);
        }
        *place = more.map_or(Place::Ring(0), Place::Registered);
        reader.cond_resched();
    }
    if let Place::Ring(at) = *place {
        for (number, link) in ring_links(net_ns_id).iter().enumerate().skip(at) {
            f(&Device::Ring(link))?;
            *place = Place::Ring(number + 1);
        }
        *place = Place::End;
    }
    Ok(())
}

/// `dev_get_by_index`, whether there is one.
pub(super) fn exists(net_ns_id: u64, ifindex: u32) -> bool {
    ifindex == LOOPBACK_IFINDEX
        || iface::by_index_in(net_ns_id, ifindex).is_some()
        || ring_links(net_ns_id)
            .iter()
            .any(|link| link.ifindex == ifindex)
}

/// The numbers of the devices of a namespace that a pass came across.
#[derive(Debug)]
pub(super) struct Numbers {
    net_ns_id: u64,
    known: Vec<(alloc::string::String, Option<u32>)>,
}

impl Numbers {
    pub(super) fn new(net_ns_id: u64) -> Self {
        Self {
            net_ns_id,
            known: Vec::new(),
        }
    }

    /// The ifindex of the device that the kernel calls `name`, if it is in the
    /// namespace.
    pub(super) fn of(&mut self, name: &str) -> Option<u32> {
        /// Entries in a table come in runs of one device.
        const KEPT: usize = 8;
        if let Some((_, ifindex)) = self.known.iter().find(|(known, _)| known == name) {
            return *ifindex;
        }
        let ifindex = number_of(self.net_ns_id, name);
        if self.known.len() == KEPT {
            self.known.remove(0);
        }
        self.known.push((name.into(), ifindex));
        ifindex
    }
}

/// The ifindex of `net_ns_id`'s device that the kernel calls `name`.
pub(super) fn number_of(net_ns_id: u64, name: &str) -> Option<u32> {
    if name == "lo" {
        return Some(LOOPBACK_IFINDEX);
    }
    iface::ifindex_of_in(net_ns_id, name).or_else(|| {
        let ring = ring_links(net_ns_id);
        let link = ring.iter().find(|link| link.name == name)?;
        Some(link.ifindex)
    })
}
