// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/ip_sockglue.c (do_ip_getsockopt, IP_MTU),
// net/ipv6/ipv6_sockglue.c (do_ipv6_getsockopt, IPV6_MTU, IPV6_PATHMTU),
// net/ipv4/route.c (ipv4_sk_update_pmtu).
// Linux kernel credits: see LICENSES.md.

//! The MTU of the way from a socket to its peer.

use narf_net::ip_output::{self, IP_PMTUDISC_DONT};
use narf_net::ip_pmtu;
use narf_net::ipv6::route::Flow6;
use narf_net::route::SocketFlow;

use super::*;

impl SocketFile {
    /// `dst_mtu(sk_dst_get(sk))`: the MTU of the route that a connected socket has,
    /// `ENOTCONN` for one without.
    pub(super) fn dst_mtu(&self) -> Result<u32, SockError> {
        if let Some(id) = self.kernel_tcb_id() {
            // Before its device is known, that of the route is.
            if let Some(mtu) = narf_net::tcp::pmtu::of_connection(id) {
                return Ok(mtu);
            }
        }
        let peer = match self.alt_id() {
            // These have a route for each address of the peer, not one of the socket.
            Some(_) => None,
            None => self.peer_addr(),
        };
        peer.and_then(|peer| self.mtu_to(&peer))
            .filter(|mtu| *mtu != 0)
            .ok_or(SockError::NotConnected)
    }

    fn mtu_to(&self, peer: &SockAddr) -> Option<u32> {
        match peer.family {
            AF_INET => {
                let (ip, _) = parse_sockaddr_in(peer)?;
                self.mtu4(ip)
            }
            AF_INET6 => {
                let ip: [u8; 16] = peer.body.get(6..22)?.try_into().ok()?;
                match inet6_dgram::mapped_v4(&ip) {
                    Some(ip) => self.mtu4(u32::from_be_bytes(ip)),
                    None => self.mtu6(&ip),
                }
            }
            _ => None,
        }
    }

    fn mtu4(&self, ip: u32) -> Option<u32> {
        let ns = self.net_ns_id();
        let options = self.options.lock().clone();
        // `__ip4_datagram_connect`.
        let oif = if options.bindtodevice_index != 0 {
            options.bindtodevice_index
        } else if sockopt::is_multicast_v4(ip) {
            options.ext.ip_mc_index
        } else {
            options.ext.ip_uc_index
        };
        let flow = SocketFlow {
            by: self.route_by(&options),
            ..Default::default()
        };
        let to = ip.to_be_bytes();
        let device = ip_output::route_dev_mtu_in(ns, to, oif, &flow)?;
        Some(ip_pmtu::dst_mtu(ns, to, device).0)
    }

    fn mtu6(&self, ip: &[u8; 16]) -> Option<u32> {
        let options = self.options.lock().clone();
        // `ip6_datagram_flow_key_init`.
        let oif = if options.bindtodevice_index != 0 {
            options.bindtodevice_index
        } else if sockopt::is_multicast_v6(ip) {
            options.ext.ipv6_mcast_oif
        } else {
            options.ext.ipv6_ucast_oif
        };
        let flow = Flow6 {
            by: self.route_by6(&options),
            ..Default::default()
        };
        ip_pmtu::dst_mtu6(self.net_ns_id(), ip, oif, &flow)
    }

    /// An ICMP error says that a packet of this socket to `peer` was too long for a link
    /// of `mtu` (`ipv4_sk_update_pmtu`). Whether the socket is told, which one with
    /// IP_PMTUDISC_DONT is not (`__udp4_lib_err`, `ping_err`, `raw_err`).
    pub(super) fn hears_of_mtu(&self, peer: [u8; 4], mtu: u32) -> bool {
        let pmtudisc = self.options.lock().ext.ip_pmtudisc;
        if ip_output::ip_sk_accept_pmtu(pmtudisc) {
            ip_pmtu::update(self.net_ns_id(), peer, mtu);
        }
        pmtudisc != IP_PMTUDISC_DONT
    }
}
