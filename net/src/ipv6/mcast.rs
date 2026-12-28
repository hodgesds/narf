// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The multicast groups that a device is in by itself (`ipv6_add_dev`,
//! `dev_forward_change`, `addrconf_join_solict`, net/ipv6/addrconf.c, and
//! `igmp6_mc_seq_show`, net/ipv6/mcast.c of v6.17). Those of the sockets are theirs.
//!
//! LINUX-GAP: Multicast Listener Discovery: a device neither reports its groups to
//! routers nor answers their queries.

use alloc::collections::BTreeMap;

use narf_lib::sysctl::ipv6::{device_in, Key};

use super::addrs;
use crate::iface;

/// ff01::1 and ff02::1: every node has them.
const ALL_NODES: [[u8; 16]; 2] = [group(1, 1), group(2, 1)];
/// ff02::2, ff01::2 and ff05::2: a router has them.
const ALL_ROUTERS: [[u8; 16]; 3] = [group(2, 2), group(1, 2), group(5, 2)];

const fn group(scope: u8, last: u8) -> [u8; 16] {
    let mut addr = [0; 16];
    addr[0] = 0xff;
    addr[1] = scope;
    addr[15] = last;
    addr
}

/// The groups of the device `name`, and how often it has joined each.
pub fn own_groups(net_ns_id: u64, name: &str) -> BTreeMap<[u8; 16], u32> {
    let mut groups: BTreeMap<_, _> = ALL_NODES.into_iter().map(|group| (group, 1)).collect();
    if device_in(net_ns_id, name, Key::Forwarding) != 0 && name != "lo" {
        groups.extend(ALL_ROUTERS.into_iter().map(|group| (group, 1)));
    }
    // `ipv6_mc_config`: an address that is a group is there only with IFA_F_MCAUTOJOIN.
    for addr in addrs::list_iface_in(net_ns_id, name) {
        if addr.addr[0] == 0xff {
            *groups.entry(addr.addr).or_default() += 1;
        }
    }
    // `addrconf_join_solict`.
    if name != "lo" && !addrs::asks_nobody(name) {
        for addr in addrs::list_iface_in(net_ns_id, name) {
            *groups
                .entry(addrs::solicited_node_multicast(&addr.addr))
                .or_default() += 1;
        }
    }
    groups
}

/// `mca_flags` of a group of a device that is up: MAF_LOADED where the device filters
/// for it, and MAF_NOREPORT where nobody is told of it.
pub fn flags(group: &[u8; 16]) -> u32 {
    let link = group[1] & 0x0f >= 2;
    let reported = link && *group != ALL_NODES[1];
    (u32::from(link) << 2) | (u32::from(!reported) << 3)
}

/// `dev_forward_change`: the device has become a router, or is one no longer. The three
/// groups have one hardware address.
pub(super) fn routers_changed(net_ns_id: u64, name: &str, router: bool) {
    let dev = iface::lookup_in(net_ns_id, name).filter(|dev| dev.name != "lo");
    let Some(dev) = dev else {
        return;
    };
    let mac = addrs::multicast_mac(&ALL_ROUTERS[0]);
    // Best effort, as for every group: the device may have no filter.
    let _ = if router {
        iface::dev_hw_addr_add(net_ns_id, dev.ifindex, mac, false)
    } else {
        iface::dev_hw_addr_del(net_ns_id, dev.ifindex, mac, false)
    };
}
