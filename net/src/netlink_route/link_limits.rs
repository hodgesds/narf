// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What every link message says of the limits of a device, of who wants all of its packets
//! and of its carrier (`rtnl_fill_ifinfo`, net/core/rtnetlink.c of Linux v7.4).

use alloc::vec::Vec;

use super::{push_rtattr, LinkInfo, ARPHRD_LOOPBACK};
use crate::iface;

const IFLA_MAP: u16 = 14;
const IFLA_PROMISCUITY: u16 = 30;
const IFLA_NUM_TX_QUEUES: u16 = 31;
const IFLA_NUM_RX_QUEUES: u16 = 32;
const IFLA_CARRIER_CHANGES: u16 = 35;
const IFLA_PROTO_DOWN: u16 = 39;
const IFLA_GSO_MAX_SEGS: u16 = 40;
const IFLA_GSO_MAX_SIZE: u16 = 41;
const IFLA_CARRIER_UP_COUNT: u16 = 47;
const IFLA_CARRIER_DOWN_COUNT: u16 = 48;
const IFLA_MIN_MTU: u16 = 50;
const IFLA_MAX_MTU: u16 = 51;
const IFLA_GRO_MAX_SIZE: u16 = 58;
const IFLA_TSO_MAX_SIZE: u16 = 59;
const IFLA_TSO_MAX_SEGS: u16 = 60;
const IFLA_ALLMULTI: u16 = 61;
const IFLA_GSO_IPV4_MAX_SIZE: u16 = 63;
const IFLA_GRO_IPV4_MAX_SIZE: u16 = 64;
const IFLA_MAX_PACING_OFFLOAD_HORIZON: u16 = 66;
const IFLA_NETNS_IMMUTABLE: u16 = 67;
const IFLA_HEADROOM: u16 = 68;
const IFLA_TAILROOM: u16 = 69;
const IFLA_PACING_OFFLOAD: u16 = 70;

/// `GSO_LEGACY_MAX_SIZE`, `GRO_LEGACY_MAX_SIZE` and `TSO_LEGACY_MAX_SIZE`.
const LEGACY_MAX_SIZE: u32 = 65_536;
/// `GSO_MAX_SEGS`, `TSO_MAX_SEGS`.
const MAX_SEGS: u32 = 65_535;
/// The least and the most that a device takes as its MTU ([`crate::AdminHandle::set_mtu`]).
const MTU: (u32, u32) = (68, 65_535);

/// The attributes for `link`.
pub(super) fn fill(link: &LinkInfo) -> Vec<u8> {
    let is_loopback = link.arphrd == ARPHRD_LOOPBACK;
    let net_ns_id = link.nets.0;
    let dev = iface::lookup_in(net_ns_id, &link.name);
    let counts = iface::dev_promisc_counts(net_ns_id, link.ifindex);
    let (promiscuity, allmulti) = counts.unwrap_or((0, 0));
    let (changes, ups) = dev
        .as_ref()
        .map_or((0, 0), |dev| (dev.carrier_changes, dev.carrier_up_count));
    // A channel of a driver has a queue of each kind.
    let queues = dev
        .as_ref()
        .and_then(|dev| dev.tx_backpressure())
        .map_or(1, |queues| queues.tx_queue_count());
    // `gen_lo_setup` gives no bounds, and takes the largest TSO (`GSO_MAX_SIZE`).
    let (mtu, tso) = if is_loopback {
        ((0, 0), 8 * MAX_SEGS)
    } else {
        (MTU, LEGACY_MAX_SIZE)
    };
    let mut out = Vec::new();
    for (kind, v) in [
        (IFLA_MIN_MTU, mtu.0),
        (IFLA_MAX_MTU, mtu.1),
        (IFLA_PROMISCUITY, promiscuity),
        (IFLA_ALLMULTI, allmulti),
        (IFLA_NUM_TX_QUEUES, u32::from(queues)),
        (IFLA_GSO_MAX_SEGS, MAX_SEGS),
        (IFLA_GSO_MAX_SIZE, LEGACY_MAX_SIZE),
        (IFLA_GRO_MAX_SIZE, LEGACY_MAX_SIZE),
        (IFLA_GSO_IPV4_MAX_SIZE, LEGACY_MAX_SIZE),
        (IFLA_GRO_IPV4_MAX_SIZE, LEGACY_MAX_SIZE),
        (IFLA_TSO_MAX_SIZE, tso),
        (IFLA_TSO_MAX_SEGS, MAX_SEGS),
        (IFLA_MAX_PACING_OFFLOAD_HORIZON, 0),
        (IFLA_PACING_OFFLOAD, 0),
        (IFLA_NUM_RX_QUEUES, u32::from(queues)),
        (IFLA_CARRIER_CHANGES, changes),
        (IFLA_CARRIER_UP_COUNT, ups),
        (IFLA_CARRIER_DOWN_COUNT, changes.saturating_sub(ups)),
    ] {
        push_rtattr(&mut out, kind, &v.to_ne_bytes());
    }
    // `lo` alone does not leave its namespace.
    push_rtattr(&mut out, IFLA_NETNS_IMMUTABLE, &[u8::from(is_loopback)]);
    push_rtattr(&mut out, IFLA_HEADROOM, &[0; 2]);
    push_rtattr(&mut out, IFLA_TAILROOM, &[0; 2]);
    let proto_down = dev.as_ref().is_some_and(|dev| dev.proto_down);
    push_rtattr(&mut out, IFLA_PROTO_DOWN, &[u8::from(proto_down)]);
    // `struct rtnl_link_ifmap`: nothing here has its registers told of.
    push_rtattr(&mut out, IFLA_MAP, &[0; 32]);
    out
}
