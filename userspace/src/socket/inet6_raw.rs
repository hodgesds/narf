// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv6/raw.c.
// Linux kernel credits: see LICENSES.md.

//! AF_INET6 raw sockets: their addresses, and messages from this host and from others.

use core::net::{IpAddr, SocketAddr};

use narf_net::ipv6::addrs;
use narf_net::ipv6::echo::Within;
use narf_net::ipv6::icmp6_sock::{self, Alert, Icmp6Rx, Raw6Place};
use narf_net::ipv6::raw::Received;
use narf_net::ipv6::route::{self, Flow6, NextHop};
use narf_net::ipv6::tx_headers::TxHeaders;
use narf_net::ipv6_stack::Icmp6SendError;
use narf_net::sock_tstamp::TxReq;

use super::send_ctl::Ipc6;
use super::*;

const ANY6: [u8; 16] = [0; 16];

/// How a message leaves: the device, the neighbour that it goes to, and its source.
pub(super) struct Way {
    pub(super) iface: String,
    pub(super) nexthop: [u8; 16],
    pub(super) source: [u8; 16],
}

/// `::` stands for this host.
pub(super) fn or_loopback(dest: inet6_dgram::Inet6Peer) -> inet6_dgram::Inet6Peer {
    let (to, port, scope) = dest;
    match to {
        ANY6 => (IN6ADDR_LOOPBACK, port, scope),
        _ => dest,
    }
}

/// `ip6_dst_lookup_flow`: the way of what `flow` says to `to`, out of the device `out` if
/// there is one. Without a route it is ENETUNREACH, and EADDRNOTAVAIL if there is no address
/// to send from.
pub(super) fn way_to(
    ns: u64,
    to: &[u8; 16],
    out: Option<u32>,
    flow: &Flow6<'_>,
) -> Result<Way, SockError> {
    let found = match out {
        None => route::find_in(ns, to, None, flow),
        // No route for groups goes out of it (`addrconf_add_mroute`).
        Some(sockopt::LOOPBACK_IFINDEX) if sockopt::is_multicast_v6(to) => Err(None),
        Some(index) => match sockopt::ifindex_name(ns, index) {
            Some(name) => route::find_on_in(ns, to, &name, flow),
            None => Err(None),
        },
    };
    let (iface, nexthop) = match found {
        Ok(NextHop::Direct(iface)) => (iface, *to),
        Ok(NextHop::Gateway { iface, gateway }) => (iface, gateway),
        Ok(NextHop::Unreachable) | Err(None) => return Err(inet6_dgram::no_route(ns)),
        Err(Some(errno)) => return Err(SockError::from_stack(errno)),
    };
    let source = if flow.src != ANY6 {
        flow.src
    } else {
        addrs::source_preferring(ns, &iface, to, flow.prefs).ok_or(SockError::AddrNotAvail)?
    };
    Ok(Way {
        iface,
        nexthop,
        source,
    })
}

impl SocketFile {
    /// Its receive buffer, for messages that wait in the network stack.
    fn raw6_room(&self) -> icmp6_sock::Room {
        let options = self.options.lock();
        icmp6_sock::Room {
            rcvbuf: options.rcvbuf as usize,
            tells_drops: options.ext.rxq_ovfl,
        }
    }

    /// The addresses, the device, the filter or the receive buffer of this socket are other
    /// ones: what the network stack gives it (`raw_v6_match`, `sk_filter`) follows.
    pub(super) fn raw6_moved(&self) {
        let room = self.raw6_room();
        let (ifindex, filter) = {
            let options = self.options.lock();
            (options.bindtodevice_index, options.sk_filter())
        };
        let (id, local, peer) = match &*self.state.lock() {
            SocketState::Inet6Raw {
                icmp6_sock_id: Some(id),
                local_addr,
                peer,
                ..
            } => (*id, *local_addr, peer.map_or(ANY6, |(ip, _)| ip)),
            _ => return,
        };
        let place = Raw6Place {
            local,
            peer,
            ifindex,
        };
        icmp6_sock::set_place(id, place);
        icmp6_sock::set_sk_filter(id, filter);
        icmp6_sock::set_room(id, room);
    }

    /// `rawv6_bind`.
    pub(super) fn rawv6_bind(&self, addr: &SockAddr) -> Result<(), SockError> {
        if addr.family != AF_INET6 {
            return Err(SockError::InvalidArg);
        }
        let (ip, _, scope) = inet6_sockaddr_scoped(addr)?;
        // "Raw sockets are IPv6 only".
        if inet6_dgram::mapped_v4(&ip).is_some() {
            return Err(SockError::AddrNotAvail);
        }
        if !matches!(
            &*self.state.lock(),
            SocketState::Inet6Raw { peer: None, .. }
        ) {
            return Err(SockError::InvalidArg);
        }
        let dev = self.inet6_bind_scope(&ip, scope)?;
        if dev != 0 {
            self.options.lock().bindtodevice_index = dev;
        }
        if let SocketState::Inet6Raw { local_addr, .. } = &mut *self.state.lock() {
            *local_addr = ip;
        }
        self.raw6_moved();
        Ok(())
    }

    /// `ip6_datagram_connect`, `__udp_disconnect`.
    pub(super) fn rawv6_connect(&self, addr: &SockAddr) -> Result<(), SockError> {
        if addr.family == AF_UNSPEC {
            if let SocketState::Inet6Raw {
                local_addr, peer, ..
            } = &mut *self.state.lock()
            {
                (*local_addr, *peer) = (ANY6, None);
            }
            self.options.lock().bindtodevice_index = 0;
            self.raw6_moved();
            return Ok(());
        }
        let bound = match &*self.state.lock() {
            SocketState::Inet6Raw { local_addr, .. } => *local_addr,
            _ => return Err(SockError::InvalidArg),
        };
        let (IpAddr::V6(source), SocketAddr::V6(to)) = self.icmp6_connect(addr, bound)? else {
            return Err(SockError::AfNoSupport);
        };
        if let SocketState::Inet6Raw {
            local_addr, peer, ..
        } = &mut *self.state.lock()
        {
            *local_addr = source.octets();
            *peer = Some((to.ip().octets(), to.port()));
        }
        self.raw6_moved();
        Ok(())
    }

    /// Send the ICMPv6 message `buf` to `to` if that is an address of this host, whose raw
    /// and ping sockets get it, and which answers an Echo Request. `None` for any other.
    pub(super) fn rawv6_within_host(
        &self,
        buf: &[u8],
        to: ([u8; 16], u16, u32),
        source: [u8; 16],
        options: &SockOptions,
        ipc: &Ipc6,
    ) -> Option<Result<(), SockError>> {
        let ns = self.net_ns_id();
        let (dst, port, scope_id) = to;
        if dst != IN6ADDR_LOOPBACK && !narf_net::ipv6::addrs::is_local_in(ns, &dst) {
            return None;
        }
        let whole = options.ipv6_dontfrag || matches!(options.ipv6_mtu_discover, 2..=4);
        let mtu = inet6_dgram::dev_mtu_v6(ns, sockopt::LOOPBACK_IFINDEX);
        if whole && 40 + ipc.headers.len() + buf.len() > mtu as usize {
            return Some(Err(self.ip6_too_long(
                (dst, port),
                0,
                &ipc.headers,
                options,
            )));
        }
        let way = Within {
            src: if source == ANY6 { dst } else { source },
            dst,
            scope_id: if inet6_is_link_local(&dst) {
                scope_id
            } else {
                0
            },
            hop_limit: u8::try_from(options.ipv6_unicast_hops)
                .unwrap_or_else(|_| narf_lib::sysctl::ipv6::hop_limit(ns, "lo")),
            traffic_class: options.ext.ipv6_tclass as u8,
            headers: &ipc.headers,
            checksum: self.raw6_checksum(options),
        };
        let tstamp = TxReq::ip_append(&self.tstamp, &self.send_sockc());
        if let Err(error) = way.send(ns, buf) {
            return Some(Err(match error {
                Icmp6SendError::MessageTooLong => SockError::MsgSize,
                _ => SockError::PermDenied,
            }));
        }
        if let Some(req) = tstamp {
            super::tstamp::loopback_xmit_tstamps6(&req, &way.packet(buf));
        }
        Some(Ok(()))
    }

    /// `lo` stamps `body` of `protocol`, which the socket sends to the loopback address
    /// with a hop limit and a traffic class, if it asks for that.
    pub(super) fn rawv6_stamp_on_lo(
        &self,
        protocol: u8,
        (hop_limit, traffic_class): (u8, u8),
        headers: &TxHeaders,
        body: &[u8],
    ) {
        if let Some(req) = TxReq::ip_append(&self.tstamp, &self.send_sockc()) {
            let lo = &IN6ADDR_LOOPBACK;
            let packet = headers.whole(lo, lo, protocol, hop_limit, traffic_class, body);
            super::tstamp::loopback_xmit_tstamps6(&req, &packet);
        }
    }

    /// `rawv6_recvmsg`, but for the error queue and a pending error.
    pub(super) fn rawv6_receive(&self, buf: &mut [u8], peek: bool) -> SocketOpResult {
        let received = |body: &[u8], buf: &mut [u8], peer: SockAddr| {
            let n = buf.len().min(body.len());
            buf[..n].copy_from_slice(&body[..n]);
            let peer = Some(peer);
            if n < body.len() {
                SocketOpResult::ReceivedTruncated {
                    copied: n,
                    full_len: body.len(),
                    peer,
                }
            } else {
                SocketOpResult::Received { n, peer }
            }
        };
        let mut state = self.state.lock();
        let SocketState::Inet6Raw {
            inbox,
            rx_bytes,
            icmp6_sock_id,
            ..
        } = &mut *state
        else {
            return SocketOpResult::Err(SockError::NotConnected);
        };
        if let Some(packet) = inbox.front() {
            let peer =
                make_sockaddr_in6_scoped(packet.peer_addr, packet.peer_port, packet.scope_id);
            let result = received(&packet.payload, buf, peer);
            self.stash_inet6_recv_ancillary(Inet6RecvAncillary {
                destination: packet.destination,
                dropcount: packet.dropcount,
                dport: packet.dport,
                ifindex: packet.ifindex,
                hop_limit: packet.hop_limit,
                traffic_class: packet.traffic_class,
                gso_size: 0,
                tstamp_ns: packet.tstamp_ns,
                hwtstamp_ns: packet.hwtstamp_ns,
                pkt_len: packet.pkt_len,
                inet4: None,
                headers: packet.headers.clone(),
            });
            if !peek {
                *rx_bytes -= packet.truesize();
                inbox.pop_front();
                if inbox.is_empty() {
                    self.dgram_readiness.set(0, narf_filesystem::POLL_IN);
                }
            }
            return result;
        }
        let id = *icmp6_sock_id;
        drop(state);
        let message = id.and_then(|id| match peek {
            true => icmp6_sock::peek_msg(id),
            false => icmp6_sock::next_msg(id),
        });
        let Some(msg) = message else {
            return SocketOpResult::Err(SockError::WouldBlock);
        };
        // `rawv6_recvmsg`: `sin6_scope_id = ipv6_iface_scope_id(saddr, inet6_iif(skb))`,
        // and `ip6_datagram_recv_ctl` reports the destination, ingress device and hop
        // limit.
        let scope = if inet6_is_link_local(&msg.src_ip) {
            msg.ifindex
        } else {
            0
        };
        // It reads a port behind any IPv6 header.
        let port = msg.body.get(2..4);
        self.stash_inet6_recv_ancillary(Inet6RecvAncillary {
            destination: msg.dst_ip,
            dropcount: msg.dropcount,
            dport: port.map_or(0, |b| u16::from_be_bytes([b[0], b[1]])),
            ifindex: msg.ifindex,
            hop_limit: i32::from(msg.hop_limit),
            traffic_class: (msg.flowinfo >> 20) as u8,
            gso_size: 0,
            tstamp_ns: msg.tstamp_ns,
            hwtstamp_ns: msg.hwtstamp_ns,
            pkt_len: 0,
            inet4: None,
            headers: msg.headers.clone(),
        });
        received(
            &msg.body,
            buf,
            make_sockaddr_in6_scoped(msg.src_ip, 0, scope),
        )
    }

    fn alert(&self, sel: i32) -> Alert {
        let options = self.options.lock();
        Alert {
            sel,
            device: options.bindtodevice_index,
            isolated: options.ext.ipv6_router_alert_isolate,
        }
    }

    /// `ip6_ra_control`: from now on the socket, one of IPPROTO_RAW, gets the packets that a
    /// router passes on whose Router Alert has the value `sel`, or with one below 0 none.
    pub(super) fn router_alert(&self, sel: i32) -> Result<(), SockError> {
        use narf_lib::errno::{EADDRINUSE, EINVAL, ENOBUFS};
        let (net_ns_id, alert) = (self.net_ns_id(), self.alert(sel));
        let room = self.raw6_room();
        let mut state = self.state.lock();
        let SocketState::Inet6Raw { icmp6_sock_id, .. } = &mut *state else {
            return Err(SockError::from_stack(EINVAL as i32));
        };
        match *icmp6_sock_id {
            Some(_) if sel >= 0 => Err(SockError::from_stack(EADDRINUSE as i32)),
            None if sel >= 0 => {
                let id = icmp6_sock::open_alert(net_ns_id, alert);
                icmp6_sock::set_room(id, room);
                *icmp6_sock_id = Some(id);
                Ok(())
            }
            Some(id) => {
                *icmp6_sock_id = None;
                icmp6_sock::close(id);
                Ok(())
            }
            None => Err(SockError::from_stack(ENOBUFS as i32)),
        }
    }

    /// The socket is bound to another device, or isolated or not: what
    /// [`Self::router_alert`] has asked for goes by that.
    pub(crate) fn router_alert_follows(&self) {
        if self.protocol != IPPROTO_RAW {
            return;
        }
        let now = self.alert(0);
        if let SocketState::Inet6Raw {
            icmp6_sock_id: Some(id),
            ..
        } = &*self.state.lock()
        {
            icmp6_sock::set_alert(*id, |old| Alert {
                sel: old.map_or(-1, |old| old.sel),
                ..now
            });
        }
    }
}

/// `ipv6_raw_deliver`: every raw socket of the protocol that `packet` matches gets it, but not
/// one whose buffer is full. Whether there was one.
pub(super) fn deliver(packet: &Received<'_>) -> bool {
    let ns = packet.net_ns_id;
    let ifindex = narf_net::iface::ifindex_of_in(ns, packet.iface).unwrap_or(0);
    let headers = narf_net::rx_headers::current();
    let arrived = Icmp6Rx {
        ifindex,
        hop_limit: packet.hop_limit,
        flowinfo: u32::from(packet.traffic_class) << 20 | headers.flow_label(),
        ..Icmp6Rx::between(packet.source, packet.destination)
    };
    let mut matched = false;
    for socket in proc_sockets::raw6_sockets_in(ns, u32::from(packet.protocol)) {
        let (limit, dev, filter, checksum, tells_drops) = {
            let options = socket.options.lock();
            let checksum = socket.raw6_checksum(&options).is_some();
            let limit = options.rcvbuf as usize;
            let filter = options.sk_filter();
            let dev = options.bindtodevice_index;
            (limit, dev, filter, checksum, options.ext.rxq_ovfl)
        };
        let mut state = socket.state.lock();
        let SocketState::Inet6Raw {
            local_addr,
            peer,
            inbox,
            rx_bytes,
            ..
        } = &mut *state
        else {
            continue;
        };
        // `raw_v6_match`.
        if (dev != 0 && dev != ifindex)
            || peer.is_some_and(|(peer, _)| peer != ANY6 && peer != packet.source)
            || (*local_addr != ANY6 && *local_addr != packet.destination)
        {
            continue;
        }
        matched = true;
        if *rx_bytes >= limit {
            socket.count_drop();
            continue;
        }
        // `rawv6_rcv`.
        if !narf_net::xfrm::raw::lets_in6(Some(&socket.xfrm_weak()), packet) {
            socket.count_drop();
            continue;
        }
        // `rawv6_rcv_skb`: a socket that has a checksum gets no packet with a wrong one.
        let ends = (packet.source, packet.destination);
        if checksum && raw6_options::checksum_of(ends, packet.protocol, packet.body) != 0 {
            socket.count_drop();
            continue;
        }
        let kept = match filter {
            Some(filter) => match arrived.kept_by(&filter, ns, packet.protocol, packet.body) {
                0 => continue,
                kept => &packet.body[..kept],
            },
            None => packet.body,
        };
        let received = DgramPacket6 {
            peer_addr: packet.source,
            // `rawv6_recvmsg`.
            peer_port: 0,
            dport: 0,
            scope_id: match inet6_is_link_local(&packet.source) {
                true => ifindex,
                false => 0,
            },
            ifindex,
            destination: packet.destination,
            hop_limit: i32::from(packet.hop_limit),
            traffic_class: packet.traffic_class,
            payload: kept.to_vec(),
            gso_size: 0,
            tstamp_ns: arrived.tstamp_ns,
            hwtstamp_ns: narf_net::sock_tstamp::current_rx_hwtstamp(),
            pkt_len: 0,
            inet4_rx: None,
            headers: headers.clone(),
            sum: Default::default(),
            dropcount: if tells_drops { socket.drops() } else { 0 },
        };
        *rx_bytes += received.truesize();
        inbox.push_back(received);
        socket.dgram_readiness.set(narf_filesystem::POLL_IN, 0);
        drop(state);
        socket.dgram_readiness.notify(narf_filesystem::POLL_IN);
    }
    if matched {
        narf_net::readiness::notify(0);
    }
    matched
}
