// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/ip_sockglue.c (do_ip_getsockopt, IP_MTU),
// net/ipv6/ipv6_sockglue.c (do_ipv6_getsockopt, IPV6_MTU, IPV6_PATHMTU),
// net/ipv4/route.c (ipv4_sk_update_pmtu), net/ipv6/ip6_output.c (__ip6_append_data),
// net/ipv6/datagram.c (ipv6_local_error, ipv6_local_rxpmtu, ipv6_recv_rxpmtu).
// Linux kernel credits: see LICENSES.md.

//! The MTU of the way from a socket to its peer.

use narf_net::ip_output::{self, IP_PMTUDISC_DONT};
use narf_net::ip_pmtu;
use narf_net::ipv6::route::Flow6;
use narf_net::ipv6::tx_headers::TxHeaders;
use narf_net::route::SocketFlow;

use super::*;

/// `struct ip6_mtuinfo`: how long the messages of a socket with IPV6_DONTFRAG to an
/// address may be, with the extension headers off.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ip6MtuInfo {
    addr: [u8; 16],
    scope_id: u32,
    mtu: u32,
}

/// `IPV6_PMTUDISC_PROBE`.
const PROBE6: u32 = 3;

impl Ip6MtuInfo {
    /// `msg_name`, and with it the control message IPV6_PATHMTU.
    pub(super) fn name(&self) -> SockAddr {
        make_sockaddr_in6_scoped(self.addr, 0, self.scope_id)
    }

    pub(super) fn cmsg(&self) -> narf_net::sock_tstamp::Cmsg {
        let mut data = Vec::with_capacity(32);
        data.extend_from_slice(&AF_INET6.to_ne_bytes());
        data.extend_from_slice(&self.name().body);
        data.extend_from_slice(&self.mtu.to_ne_bytes());
        (IPPROTO_IPV6 as i32, sockopt::IPV6_PATHMTU as i32, data)
    }
}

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
            None if self.is_ping() => self.ping_peer(),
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
        let (device, route) = ip_output::route_dev_mtu_in(ns, to, oif, &flow)?;
        Some(ip_pmtu::dst_mtu(ns, to, device, &route).0)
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
        let mtus = ip_pmtu::mtus6(self.net_ns_id(), ip, oif, &flow);
        mtus.map(|(_, way)| way)
    }

    /// `__ip6_append_data` refused a message to `to` with EMSGSIZE, which has `headers`
    /// and goes out of `oif`. A socket with IPV6_RECVERR finds in its error queue how
    /// long it may be (`ipv6_local_error`). One with IPV6_DONTFRAG and IPV6_RECVPATHMTU
    /// gets that from its next receive (`ipv6_local_rxpmtu`).
    pub(super) fn ip6_too_long(
        &self,
        to: ([u8; 16], u16),
        oif: u32,
        headers: &TxHeaders,
        options: &SockOptions,
    ) -> SockError {
        let tells = options.ipv6_dontfrag && options.ext.ipv6_recvpathmtu;
        if !options.ipv6_recverr && !tells {
            return SockError::MsgSize;
        }
        let addr = headers.first_hop(&to.0);
        let flow = Flow6 {
            by: self.route_by6(options),
            ..Default::default()
        };
        let Some((device, way)) = ip_pmtu::mtus6(self.net_ns_id(), &addr, oif, &flow) else {
            return SockError::MsgSize;
        };
        // `ip6_setup_cork`.
        let mtu = if options.ipv6_mtu_discover < PROBE6 {
            way
        } else {
            device
        };
        let mtu = match options.ipv6_mtu_set {
            true => mtu.min(options.ipv6_mtu),
            false => mtu,
        };
        let mtu = mtu.saturating_sub(headers.len() as u32);
        if tells {
            self.options.lock().ext.ipv6_rxpmtu = Some(Ip6MtuInfo {
                addr,
                scope_id: oif,
                mtu,
            });
        }
        if options.ipv6_recverr {
            self.push_err_entry(ErrQueueEntry::Ext6(ExtSockError6 {
                errno: errno::EMSGSIZE as u32,
                origin: SO_EE_ORIGIN_LOCAL,
                icmp_type: 0,
                icmp_code: 0,
                info: mtu,
                offender_ip: [0; 16],
                name_ip: addr,
                name_port: to.1,
                payload: Vec::new(),
                data: [0; 4],
                rx: Default::default(),
                headers: Default::default(),
            }));
            self.dgram_readiness.notify(narf_filesystem::POLL_ERR);
            narf_net::readiness::notify(0);
        }
        SockError::MsgSize
    }

    /// `ipv6_recv_rxpmtu`: a receive that gives no data, but what [`Self::ip6_too_long`]
    /// left.
    pub(super) fn recv_rxpmtu(&self) -> Option<SocketOpResult> {
        let info = {
            let mut options = self.options.lock();
            if !options.ext.ipv6_recvpathmtu {
                return None;
            }
            options.ext.ipv6_rxpmtu.take()?
        };
        self.stash_err_entry(ErrQueueEntry::PathMtu(info));
        Some(SocketOpResult::Received {
            n: 0,
            peer: Some(info.name()),
        })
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
