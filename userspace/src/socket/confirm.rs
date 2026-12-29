// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/udp.c (udp_sendmsg), net/ipv4/raw.c (raw_sendmsg),
// net/ipv4/ping.c (ping_v4_sendmsg), net/ipv4/ip_output.c (__ip_append_data,
// ip_make_skb), and those for IPv6, of v7.4.
// Linux kernel credits: see LICENSES.md.

//! MSG_CONFIRM and MSG_PROBE of datagram and raw sockets: a program that has heard from the
//! other end says that the way to it works, so that the neighbour on it need not be asked
//! whether it is there. With MSG_PROBE nothing is sent, but the way is looked up.

use narf_net::ipv6::addrs::{is_local_in, is_loopback_in};
use narf_net::ipv6::ndp;
use narf_net::ipv6::route::Flow6;
use narf_net::route::SocketFlow;

use super::*;

const MSG_PROBE: u32 = 0x10;
pub(super) const MSG_CONFIRM: u32 = 0x800;

/// What the flags of a send say of its way.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct WayFlags {
    /// MSG_CONFIRM: it works.
    pub(super) confirm: bool,
    /// MSG_PROBE: nothing is sent.
    pub(super) probe: bool,
}

impl WayFlags {
    pub(super) fn of(flags: u32) -> Self {
        Self {
            confirm: flags & MSG_CONFIRM != 0,
            probe: flags & MSG_PROBE != 0,
        }
    }
}

impl SocketFile {
    /// `do_confirm` for a message to `to` out of the device `oif`, 0 for any, that is routed
    /// as `sent` says, only to a neighbour with `onlink`. The error is that of its route.
    pub(super) fn confirm4(
        &self,
        flags: WayFlags,
        to: u32,
        (oif, onlink): (u32, bool),
        sent: &SocketFlow,
    ) -> Result<(), SockError> {
        let (ns, to) = (self.net_ns_id(), to.to_be_bytes());
        let way = narf_net::arp_cache::confirm_way(ns, to, (oif, onlink), sent, flags.confirm);
        way.map_err(|errno| {
            // `udp_sendmsg`, `ping_v4_sendmsg`.
            if flags.probe && self.kind != SOCK_RAW {
                narf_net::ip_mib::no_route(ns, errno);
            }
            SockError::from_stack(errno)
        })
    }

    /// The same over IPv6, out of the device `out` if there is one.
    pub(super) fn confirm6(
        &self,
        flags: WayFlags,
        to: &[u8; 16],
        out: Option<u32>,
        flow: &Flow6<'_>,
    ) -> Result<(), SockError> {
        let ns = self.net_ns_id();
        // Nobody on the link is asked for these.
        if to[0] == 0xff || is_loopback_in(ns, to) || is_local_in(ns, to) {
            return Ok(());
        }
        let way = inet6_raw::way_to(ns, to, out, flow)?;
        if flags.confirm {
            ndp::neigh_confirm(ns, &way.iface, &way.nexthop);
        }
        Ok(())
    }
}

/// What a send of `len` bytes with MSG_PROBE returns, given what its way is.
pub(super) fn probed(way: Result<(), SockError>, len: usize) -> SocketOpResult {
    match way {
        Ok(()) => SocketOpResult::Ok(len as u64),
        Err(error) => SocketOpResult::Err(error),
    }
}
