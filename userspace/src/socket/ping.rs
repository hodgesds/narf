// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/ping.c, net/ipv6/ping.c.
// Linux kernel credits: see LICENSES.md.

//! Ping sockets: `SOCK_DGRAM` with `IPPROTO_ICMP` or `IPPROTO_ICMPV6`. The network
//! stack has their identifiers and what they receive
//! ([`narf_net::icmp_sock::IcmpEchoSocket`]); this has the rest of the socket.

use alloc::string::String;
use core::fmt::Write as _;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};

use narf_lib::sysctl::ipv6::hop_limit as hop_limit_of;
use narf_net::icmp_sock::{IcmpEchoSocket, ReplyIp};
use narf_net::ipv6::addrs::{is_local_in, is_loopback_in};
use narf_net::ipv6::echo::{supported, Within, CHECKSUM_AT};
use narf_net::ipv6::route::{find_in, hop_limit_in, source_in, Flow6, NextHop};
use narf_net::ipv6::tx_headers::TxHeaders;
use narf_net::ipv6_stack::{send_icmp6_headers_in, Icmp6SendError, Icmp6TxOpts};
use narf_net::ping_table::{self, PingPlace};
use narf_net::sock_tstamp::TxReq;

use super::inet6_dgram::{is_elsewhere, mapped_v4, mc_source_v6, select_source_v6};
use super::inet_dgram::{sin_of, RCV_SHUTDOWN, SEND_SHUTDOWN};
use super::proc_sockets::sockets_in;
use super::*;

const ANY6: [u8; 16] = [0; 16];
const LOOPBACK6: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
const ICMP_HDR_LEN: usize = 8;

/// `struct inet_sock` of a ping socket, but for its options.
#[derive(Default)]
pub(super) struct PingState {
    /// Made when it is needed first, since the namespace is known only then.
    socket: Option<Arc<IcmpEchoSocket>>,
    /// `inet_rcv_saddr`, `sk_v6_rcv_saddr`; none for any address.
    pub(super) local: Option<IpAddr>,
    /// With `inet_dport`, which is no part of what is sent.
    pub(super) peer: Option<SocketAddr>,
    /// `SOCK_BINDADDR_LOCK`, `SOCK_BINDPORT_LOCK`: bind(2) named it, and a disconnect
    /// keeps it.
    addr_locked: bool,
    port_locked: bool,
}

/// `__ipv6_addr_needs_scope_id`.
pub(super) fn needs_scope(ip: &[u8; 16]) -> bool {
    inet6_is_link_local(ip) || (ip[0] == 0xff && matches!(ip[1] & 0xf, 1 | 2))
}

fn octets_of(ip: Option<IpAddr>) -> [u8; 16] {
    let mut addr = [0; 16];
    match ip {
        Some(IpAddr::V4(ip)) => addr[..4].copy_from_slice(&ip.octets()),
        Some(IpAddr::V6(ip)) => addr = ip.octets(),
        None => {}
    }
    addr
}

impl SocketFile {
    /// Whether this is a ping socket.
    pub(super) fn is_ping(&self) -> bool {
        self.kind == SOCK_DGRAM
            && matches!(
                (self.domain, self.protocol),
                (AF_INET, IPPROTO_ICMP) | (AF_INET6, IPPROTO_ICMPV6)
            )
    }

    /// What the network stack has of this ping socket.
    pub(super) fn ping_socket(&self) -> Arc<IcmpEchoSocket> {
        let rcvbuf = self.options.lock().rcvbuf as usize;
        let mut ping = self.ping.lock();
        let made = ping.socket.get_or_insert_with(|| {
            let socket = IcmpEchoSocket::new(self.net_ns_id(), self.domain == AF_INET6);
            socket.set_rcvbuf(rcvbuf);
            Arc::new(socket)
        });
        made.clone()
    }

    /// `ping_close`.
    pub(super) fn ping_release(&self) {
        let socket = self.ping.lock().socket.take();
        if let Some(socket) = socket {
            ping_table::unhash(&socket);
        }
    }

    fn ping_place(&self) -> PingPlace {
        let addr = octets_of(self.ping.lock().local);
        let options = self.options.lock();
        PingPlace {
            addr,
            ifindex: options.bindtodevice_index,
            reuse: options.reuseaddr,
        }
    }

    /// An option of this ping socket, its device or its address is another one: what the
    /// network stack knows of it follows.
    pub(super) fn ping_changed(&self) {
        let socket = self.ping_socket();
        let (rcvbuf, filter) = {
            let options = self.options.lock();
            (options.rcvbuf, options.sk_filter())
        };
        socket.set_rcvbuf(rcvbuf as usize);
        socket.set_filter(filter);
        ping_table::set_place(&socket, self.ping_place());
    }

    /// `inet_autobind`: a socket that sends or connects has an identifier. With none
    /// left it is EAGAIN, on a blocking socket too.
    pub(super) fn ping_autobind(&self) -> Result<Arc<IcmpEchoSocket>, SockError> {
        let socket = self.ping_socket();
        if socket.identifier() == 0 && !ping_table::get_port(&socket, 0, self.ping_place()) {
            return Err(SockError::Stack(errno::EAGAIN as i32));
        }
        Ok(socket)
    }

    /// `ping_check_bind_addr` over IPv4: the address, the identifier that is asked for,
    /// and no device.
    fn ping_bindable4(&self, addr: &SockAddr) -> Result<(Option<IpAddr>, u16, u32), SockError> {
        if addr.body.len() < SOCKADDR_IN_BODY_LEN {
            return Err(SockError::InvalidArg);
        }
        let (ip, port) = sin_of(addr);
        if addr.family != AF_INET && (addr.family != AF_UNSPEC || ip != 0) {
            return Err(SockError::AfNoSupport);
        }
        if ip == 0 {
            return Ok((None, port, 0));
        }
        let broadcast = narf_net::iface::is_broadcast_in(self.net_ns_id(), ip.to_be_bytes());
        if broadcast || sockopt::is_multicast_v4(ip) {
            return Err(SockError::AddrNotAvail);
        }
        self.inet4_bind_precheck(ip, None)?;
        Ok((Some(IpAddr::V4(Ipv4Addr::from(ip))), port, 0))
    }

    /// `ping_check_bind_addr` over IPv6. The device is that of the scope of a link-local
    /// address, 0 for any other.
    fn ping_bindable6(&self, addr: &SockAddr) -> Result<(Option<IpAddr>, u16, u32), SockError> {
        if addr.body.len() < SOCKADDR_IN6_BODY_LEN {
            return Err(SockError::InvalidArg);
        }
        let (ip, port, scope) = inet6_sockaddr_scoped(addr)?;
        let scoped = needs_scope(&ip);
        if ip[0] == 0xff || mapped_v4(&ip).is_some() || (scoped && scope == 0) {
            return Err(SockError::InvalidArg);
        }
        let ns = self.net_ns_id();
        let (bound, any) = {
            let o = self.options.lock();
            (o.bindtodevice_index, o.ip_freebind || o.ext.ip_transparent)
        };
        let dev = if scope != 0 { scope } else { bound };
        if dev != 0 && !sockopt::ifindex_exists(ns, dev) {
            return Err(SockError::NoDevice);
        }
        if ip == ANY6 {
            return Ok((None, port, 0));
        }
        let on_host = is_loopback_in(ns, &ip) || is_local_in(ns, &ip);
        if !any && (!on_host || is_elsewhere(ns, &ip, dev)) {
            return Err(SockError::AddrNotAvail);
        }
        let dev = if scoped { scope } else { 0 };
        Ok((Some(IpAddr::V6(Ipv6Addr::from(ip))), port, dev))
    }

    /// `ping_bind`: the port is the identifier.
    pub(super) fn ping_bind(&self, addr: &SockAddr) -> Result<(), SockError> {
        let (local, identifier, dev) = match self.domain {
            AF_INET => self.ping_bindable4(addr)?,
            _ => self.ping_bindable6(addr)?,
        };
        let socket = self.ping_socket();
        if socket.identifier() != 0 {
            return Err(SockError::InvalidArg);
        }
        let mut place = self.ping_place();
        place.addr = octets_of(local);
        if dev != 0 {
            place.ifindex = dev;
        }
        if !ping_table::get_port(&socket, identifier, place) {
            return Err(SockError::AddrInUse);
        }
        if dev != 0 {
            self.options.lock().bindtodevice_index = dev;
        }
        let mut ping = self.ping.lock();
        ping.local = local;
        ping.addr_locked = local.is_some();
        ping.port_locked = identifier != 0;
        ping.peer = None;
        Ok(())
    }

    /// `ip4_datagram_connect`: the addresses that this socket has then.
    fn ping_connect4(&self, addr: &SockAddr) -> Result<(IpAddr, SocketAddr), SockError> {
        if addr.body.len() < SOCKADDR_IN_BODY_LEN {
            return Err(SockError::InvalidArg);
        }
        if addr.family != AF_INET {
            return Err(SockError::AfNoSupport);
        }
        let peer = sin_of(addr);
        let local = match self.ping.lock().local {
            Some(IpAddr::V4(ip)) => u32::from(ip),
            _ => 0,
        };
        let (source, ip) = self.ip4_datagram_route((local, 0), peer)?;
        let source = if local != 0 { local } else { source };
        let of = |ip: u32| IpAddr::V4(Ipv4Addr::from(ip));
        Ok((of(source), SocketAddr::new(of(ip), peer.1)))
    }

    /// `ip6_datagram_connect_v6_only`, and `ip6_datagram_connect` of a raw ICMPv6 socket:
    /// the addresses that a socket on `local` has then.
    pub(super) fn icmp6_connect(
        &self,
        addr: &SockAddr,
        local: [u8; 16],
    ) -> Result<(IpAddr, SocketAddr), SockError> {
        if addr.family != AF_INET6 {
            return Err(SockError::AfNoSupport);
        }
        let (mut ip, port, scope) = inet6_sockaddr_scoped(addr)?;
        self.connect_with_label_of(addr)?;
        if ip == ANY6 {
            ip = LOOPBACK6;
        }
        let options = self.options.lock().clone();
        if let Some(v4) = mapped_v4(&ip) {
            if options.ipv6_v6only {
                return Err(SockError::NetUnreach);
            }
            // It takes the address, and then sends nothing to it.
            let (source, _) = self.ip4_datagram_route((0, 0), (u32::from_be_bytes(v4), port))?;
            let source = Ipv6Addr::from(inet6_dgram::v4_mapped(source));
            let peer = SocketAddrV6::new(Ipv6Addr::from(ip), port, 0, 0);
            return Ok((IpAddr::V6(source), SocketAddr::V6(peer)));
        }
        let mut dev = options.bindtodevice_index;
        if needs_scope(&ip) {
            if scope != 0 && dev != 0 && dev != scope {
                return Err(SockError::InvalidArg);
            }
            if scope != 0 {
                dev = scope;
            }
            if dev == 0 && ip[0] == 0xff {
                dev = options.ext.ipv6_mcast_oif;
            }
            if dev == 0 {
                return Err(SockError::InvalidArg);
            }
        }
        let sent = Flow6 {
            by: self.route_by6(&options),
            src: local,
            proto: self.protocol as u8,
            ..Flow6::default()
        };
        let (source, _) = select_source_v6(self.net_ns_id(), ip, dev, dev, &sent)?;
        if dev != options.bindtodevice_index {
            self.options.lock().bindtodevice_index = dev;
        }
        let source = if local != ANY6 { local } else { source };
        let peer = SocketAddrV6::new(Ipv6Addr::from(ip), port, 0, dev);
        Ok((IpAddr::V6(Ipv6Addr::from(source)), SocketAddr::V6(peer)))
    }

    /// `inet_dgram_connect`.
    pub(super) fn ping_connect(&self, addr: &SockAddr) -> Result<(), SockError> {
        if addr.family == AF_UNSPEC {
            self.ping_disconnect();
            return Ok(());
        }
        self.ping_autobind()?;
        let bound = octets_of(self.ping.lock().local);
        let (local, peer) = match self.domain {
            AF_INET => self.ping_connect4(addr)?,
            _ => self.icmp6_connect(addr, bound)?,
        };
        {
            let mut ping = self.ping.lock();
            ping.local = Some(local);
            ping.peer = Some(peer);
        }
        self.ping_changed();
        // `atomic_set(&inet->inet_id, get_random_u16())`.
        self.inet_id.store(
            narf_net::ip_output::get_random_u16(),
            core::sync::atomic::Ordering::Relaxed,
        );
        Ok(())
    }

    /// `__udp_disconnect`.
    fn ping_disconnect(&self) {
        let socket = self.ping_socket();
        self.options.lock().bindtodevice_index = 0;
        let keeps_port = {
            let mut ping = self.ping.lock();
            ping.peer = None;
            if !ping.addr_locked {
                ping.local = None;
            }
            ping.port_locked
        };
        if !keeps_port {
            ping_table::unhash(&socket);
        }
        self.ping_changed();
    }

    /// `ipv6_iface_scope_id(addr, sk->sk_bound_dev_if)`.
    fn ping_name6(&self, ip: Ipv6Addr, port: u16) -> SockAddr {
        let ip = ip.octets();
        let scope = match needs_scope(&ip) {
            true => self.options.lock().bindtodevice_index,
            false => 0,
        };
        make_sockaddr_in6_scoped(ip, port, scope)
    }

    /// `inet_getname`, `inet6_getname`: the identifier is the port.
    pub(super) fn ping_name(&self) -> SockAddr {
        let identifier = self.ping_socket().identifier();
        let local = self.ping.lock().local;
        match local {
            Some(IpAddr::V4(ip)) => make_sockaddr_in(u32::from(ip), identifier),
            Some(IpAddr::V6(ip)) => self.ping_name6(ip, identifier),
            None if self.domain == AF_INET => make_sockaddr_in(0, identifier),
            None => make_sockaddr_in6(ANY6, identifier),
        }
    }

    /// The address that this socket is connected to.
    pub(super) fn ping_peer(&self) -> Option<SockAddr> {
        let peer = self.ping.lock().peer?;
        Some(match peer {
            SocketAddr::V4(peer) => make_sockaddr_in(u32::from(*peer.ip()), peer.port()),
            SocketAddr::V6(peer) => self.ping_name6(*peer.ip(), peer.port()),
        })
    }

    /// The same as `getpeername` has it: port 0 is no peer.
    pub(super) fn ping_peer_name(&self) -> Option<SockAddr> {
        let named = |peer: SocketAddr| peer.port() != 0;
        let connected = self.ping.lock().peer.is_some_and(named);
        self.ping_peer().filter(|_| connected)
    }

    /// The IPv4 addresses that this socket sends from, 0 for any, and is connected to.
    pub(super) fn ping_ends4(&self) -> (u32, Option<u32>) {
        let ping = self.ping.lock();
        let ip = |ip: IpAddr| match ip {
            IpAddr::V4(ip) => u32::from(ip),
            IpAddr::V6(_) => 0,
        };
        (
            ping.local.map_or(0, ip),
            ping.peer.map(|peer| ip(peer.ip())),
        )
    }

    /// `datagram_poll`.
    pub(super) fn ping_poll(&self) -> u32 {
        let ended = match self.sk_shutdown() & RCV_SHUTDOWN {
            0 => 0,
            _ => narf_filesystem::POLL_IN,
        };
        self.ping_socket().poll_mask() | ended | self.poll_error()
    }

    /// `ping_v6_sendmsg`.
    pub(super) fn ping_v6_sendmsg(
        &self,
        buf: &[u8],
        flags: u32,
        addr: Option<&SockAddr>,
    ) -> Result<(), SockError> {
        let cmsg = self.take_send_ip_cmsg().with_flags(flags);
        let echo = self.ping_autobind()?;
        // `ping_common_sendmsg`.
        if buf.len() > usize::from(u16::MAX) {
            return Err(SockError::MsgSize);
        }
        if buf.len() < ICMP_HDR_LEN {
            return Err(SockError::InvalidArg);
        }
        if flags & MSG_OOB != 0 {
            return Err(SockError::NotSupported);
        }
        if !supported(buf[0], buf[1]) {
            return Err(SockError::InvalidArg);
        }
        let flowinfo = self.flowinfo_to(addr)?;
        let (to, port, scope) = match addr {
            Some(addr) if addr.body.len() < SOCKADDR_IN6_BODY_LEN => {
                return Err(SockError::InvalidArg);
            }
            Some(addr) => inet6_sockaddr_scoped(addr)?,
            None => match self.ping.lock().peer {
                Some(SocketAddr::V6(peer)) => (peer.ip().octets(), peer.port(), 0),
                _ => return Err(SockError::DestAddrReq),
            },
        };
        let scope = if needs_scope(&to) { scope } else { 0 };
        let multicast = to[0] == 0xff;
        let (bound, last_oif) = {
            let o = self.options.lock();
            let last = match multicast {
                true => o.ext.ipv6_mcast_oif,
                false => o.ext.ipv6_ucast_oif,
            };
            (o.bindtodevice_index, last)
        };
        let oif = match self.oif6(scope) {
            0 => last_oif,
            oif => oif,
        };
        if (needs_scope(&to) && oif == 0)
            || mapped_v4(&to).is_some()
            || (oif != 0 && bound != 0 && oif != bound)
        {
            return Err(SockError::InvalidArg);
        }
        let ipc = self.ip6_datagram_send_ctl(&cmsg, oif, flowinfo)?;
        let mut options = self.options.lock().clone();
        ipc.apply(&mut options);
        // Extension headers are not for a ping, and its source is that of the socket.
        let headers = TxHeaders {
            flow_label: ipc.headers.flow_label,
            ..TxHeaders::default()
        };
        let mut message = buf.to_vec();
        message[2..4].fill(0);
        message[4..6].copy_from_slice(&echo.identifier().to_be_bytes());
        let local = octets_of(self.ping.lock().local);
        let hop_limit = if multicast {
            options.ext.ipv6_mcast_hops
        } else {
            options.ipv6_unicast_hops
        };
        let ns = self.net_ns_id();
        let mut way = Within {
            src: local,
            dst: to,
            scope_id: if needs_scope(&to) { ipc.oif } else { 0 },
            hop_limit: u8::try_from(hop_limit).unwrap_or_else(|_| hop_limit_of(ns, "lo")),
            traffic_class: options.ext.ipv6_tclass as u8,
            headers: &headers,
            checksum: Some(CHECKSUM_AT),
        };
        let confirms = || {
            let flow = Flow6 {
                by: self.route_by6(&options),
                src: local,
                proto: IPPROTO_ICMPV6 as u8,
                ..Flow6::default()
            };
            let out = Some(ipc.oif).filter(|dev| *dev != 0);
            self.confirm6(ipc.way, &to, out, &flow)
        };
        if ipc.way.probe {
            return confirms();
        }
        let sent = if multicast {
            self.ping6_to_group(&mut way, ipc.oif, &options, &message)
        } else {
            self.ping6_to_host(&mut way, ipc.oif, &options, &message)
        };
        if ipc.way.confirm && sent.is_ok() {
            let _ = confirms();
        }
        match sent {
            Err(SockError::MsgSize) => {
                Err(self.ip6_too_long((to, port), ipc.oif, &headers, &options))
            }
            sent => sent,
        }
    }

    /// `sock_alloc_send_pskb`: before a message is made, and after its route is known.
    fn ping_may_send(&self) -> Result<(), SockError> {
        if let Some(error) = self.take_pending_error() {
            return Err(error);
        }
        if self.sk_shutdown() & SEND_SHUTDOWN != 0 {
            return Err(SockError::Pipe);
        }
        Ok(())
    }

    fn ping6_to_host(
        &self,
        way: &mut Within<'_>,
        oif: u32,
        options: &SockOptions,
        message: &[u8],
    ) -> Result<(), SockError> {
        let ns = self.net_ns_id();
        if is_loopback_in(ns, &way.dst) || is_local_in(ns, &way.dst) {
            self.ping_may_send()?;
            if way.src == ANY6 {
                way.src = way.dst;
            }
            let whole = options.ipv6_dontfrag || matches!(options.ipv6_mtu_discover, 2..=4);
            let mtu = inet6_dgram::dev_mtu_v6(ns, sockopt::LOOPBACK_IFINDEX);
            if whole && 40 + message.len() > mtu as usize {
                return Err(SockError::MsgSize);
            }
            let tstamp = TxReq::ip_append(&self.tstamp, &self.send_sockc());
            way.send(ns, message).map_err(error_of)?;
            // Through `lo`, which stamps it at once.
            if let Some(req) = tstamp {
                super::tstamp::loopback_xmit_tstamps6(&req, &way.packet(message));
            }
            return Ok(());
        }
        let named = match oif {
            0 => None,
            oif => Some(sockopt::ifindex_name(ns, oif).ok_or(SockError::NetUnreach)?),
        };
        let flow = Flow6 {
            by: self.route_by6(options),
            src: way.src,
            proto: IPPROTO_ICMPV6 as u8,
            ..Flow6::default()
        };
        let (device, neighbour) = match find_in(ns, &way.dst, named.as_deref(), &flow) {
            Ok(NextHop::Direct(device)) => (device, way.dst),
            Ok(NextHop::Gateway { iface, gateway }) => (iface, gateway),
            Ok(NextHop::Unreachable) | Err(None) => return Err(SockError::NetUnreach),
            Err(Some(errno)) => return Err(SockError::from_stack(errno)),
        };
        if named.is_some_and(|named| named != device) {
            return Err(SockError::NetUnreach);
        }
        if way.src == ANY6 {
            way.src = source_in(ns, &way.dst, &device, &flow).ok_or(SockError::AddrNotAvail)?;
        }
        if options.ipv6_unicast_hops < 0 {
            way.hop_limit = hop_limit_in(ns, &way.dst, &device, &flow);
        }
        self.ping_may_send()?;
        self.ping6_out(way, &device, Some(neighbour), options, message)
    }

    /// To a group: out of the device `oif`, or the first one that has groups, and to this
    /// host if it is a member.
    fn ping6_to_group(
        &self,
        way: &mut Within<'_>,
        oif: u32,
        options: &SockOptions,
        message: &[u8],
    ) -> Result<(), SockError> {
        let ns = self.net_ns_id();
        let egress = match oif {
            0 => sockopt::mc_egress_v6(ns, options, 0),
            oif => Some(oif),
        };
        // `lo` has no route for groups.
        let egress = egress.filter(|dev| *dev != sockopt::LOOPBACK_IFINDEX);
        let egress = egress.ok_or(SockError::NetUnreach)?;
        let device = sockopt::ifindex_name(ns, egress).ok_or(SockError::NetUnreach)?;
        if way.src == ANY6 {
            way.src = mc_source_v6(ns, egress, &way.dst, options.ext.ipv6_srcprefs);
        }
        if options.ext.ipv6_mcast_hops < 0 {
            way.hop_limit = hop_limit_of(ns, &device);
        }
        self.ping_may_send()?;
        if way.hop_limit == 0 {
            // It does not leave, but counts (`SOF_TIMESTAMPING_OPT_ID`).
            let _ = TxReq::ip_append(&self.tstamp, &self.send_sockc());
        } else {
            self.ping6_out(way, &device, None, options, message)?;
        }
        if options.ext.ipv6_mc_loop && sockopt::host_joined_v6(ns, egress, &way.dst, &way.src) {
            way.copy(ns, egress, message).map_err(error_of)?;
        }
        Ok(())
    }

    fn ping6_out(
        &self,
        way: &Within<'_>,
        device: &str,
        nexthop: Option<[u8; 16]>,
        options: &SockOptions,
        message: &[u8],
    ) -> Result<(), SockError> {
        // `ip6_setup_cork` → `sock_tx_timestamp`, and the key that `__ip6_append_data`
        // takes.
        let sockc = self.send_sockc();
        let tstamp = TxReq::ip_append(&self.tstamp, &sockc);
        let sent = send_icmp6_headers_in(
            self.net_ns_id(),
            device,
            way.src,
            way.dst,
            message,
            way.hop_limit,
            self.send_priority(),
            Icmp6TxOpts::of_socket(
                options.ipv6_dontfrag,
                options.ipv6_mtu_discover,
                options.ipv6_mtu_set.then_some(options.ipv6_mtu),
                self.route_by6(options),
                nexthop,
                options.ext.ipv6_autoflowlabel.into(),
            ),
            way.headers,
            tstamp.clone(),
        );
        // What is too long takes no key.
        if let (Err(Icmp6SendError::MessageTooLong), Some(req)) = (&sent, tstamp) {
            req.abort(&sockc);
        }
        match sent {
            // Queued until the neighbour answers.
            Err(Icmp6SendError::NeighborPending) => Ok(()),
            sent => sent.map_err(error_of),
        }
    }

    /// `ping_recvmsg`.
    pub(super) fn ping_recvmsg(&self, buf: &mut [u8], flags: u32) -> SocketOpResult {
        if flags & MSG_OOB != 0 {
            return SocketOpResult::Err(SockError::NotSupported);
        }
        // `inet_recv_error`: the oldest entry of the error queue; EAGAIN when empty.
        if flags & MSG_ERRQUEUE != 0 {
            return self.inet_recv_error(buf);
        }
        // `__skb_try_recv_datagram` looks at `sk_err` first.
        if let Some(error) = self.take_pending_error() {
            return SocketOpResult::Err(error);
        }
        let Some(reply) = self.ping_socket().receive(flags & MSG_PEEK != 0) else {
            return if self.sk_shutdown() & RCV_SHUTDOWN != 0 {
                SocketOpResult::Received { n: 0, peer: None }
            } else {
                SocketOpResult::Err(SockError::WouldBlock)
            };
        };
        let stamp = |arrived: i64| match arrived {
            0 => rx_tstamp_now_ns(),
            arrived => arrived,
        };
        const ETH_HDR_LEN: usize = 14;
        let full_len = reply.message.len();
        let peer = match reply.ip {
            ReplyIp::V4(src, rx) => {
                let dst = u32::from_be_bytes(rx.dst);
                self.stash_inet4_recv_ancillary(Some(Inet4RxInfo {
                    dst,
                    dport: 0,
                    ifindex: rx.ifindex,
                    spec_dst: dst,
                    ttl: rx.ttl,
                    tos: rx.tos,
                    options: rx.options,
                    gso_size: 0,
                    tstamp_ns: stamp(rx.tstamp_ns),
                    hwtstamp_ns: rx.hwtstamp_ns,
                    pkt_len: (ETH_HDR_LEN + 20 + full_len) as u32,
                    frag_max: reply.headers.frag_max,
                    dropcount: 0,
                }));
                make_sockaddr_in(u32::from_be_bytes(src), 0)
            }
            ReplyIp::V6(rx) => {
                // `ip6_datagram_recv_specific_ctl` reads the port behind any header.
                let port = reply.message.get(2..4);
                self.stash_inet6_recv_ancillary(Inet6RecvAncillary {
                    destination: rx.dst,
                    dropcount: 0,
                    dport: port.map_or(0, |port| u16::from_be_bytes([port[0], port[1]])),
                    ifindex: rx.ifindex,
                    hop_limit: i32::from(rx.hop_limit),
                    traffic_class: (rx.flowinfo >> 20) as u8,
                    gso_size: 0,
                    tstamp_ns: stamp(rx.tstamp_ns),
                    hwtstamp_ns: rx.hwtstamp_ns,
                    pkt_len: (ETH_HDR_LEN + 40 + full_len) as u32,
                    inet4: None,
                    headers: reply.headers.clone(),
                });
                let scope = if needs_scope(&rx.src) { rx.ifindex } else { 0 };
                let mut name = make_sockaddr_in6_scoped(rx.src, 0, scope);
                if self.options.lock().ext.ipv6_flowinfo_send {
                    name.body[2..6].copy_from_slice(&rx.flowinfo.to_be_bytes());
                }
                name
            }
        };
        let n = buf.len().min(full_len);
        buf[..n].copy_from_slice(&reply.message[..n]);
        if n < full_len {
            // With MSG_TRUNC too this says how much was copied.
            SocketOpResult::ReceivedTruncated {
                copied: n,
                full_len: n,
                peer: Some(peer),
            }
        } else {
            SocketOpResult::Received {
                n,
                peer: Some(peer),
            }
        }
    }

    /// `inet_shutdown`: ENOTCONN for a socket that is not connected, which is shut down
    /// even so.
    pub(super) fn ping_shutdown(&self, how: u32) -> SocketOpResult {
        if how > SHUT_RDWR {
            return SocketOpResult::Err(SockError::InvalidArg);
        }
        self.sk_shutdown
            .fetch_or(((how + 1) as u8) & 0b11, Ordering::AcqRel);
        let socket = self.ping_socket();
        socket.readiness().set(narf_filesystem::POLL_IN, 0);
        socket.readiness().notify(narf_filesystem::POLL_IN);
        narf_net::readiness::notify(0);
        if self.ping.lock().peer.is_some() {
            SocketOpResult::Ok(0)
        } else {
            SocketOpResult::Err(SockError::NotConnected)
        }
    }

    /// AF_INET6 `SOCK_DGRAM`, `IPPROTO_ICMPV6`.
    pub(super) fn dispatch_inet6_ping(&self, op: SocketOp<'_>) -> SocketOpResult {
        let done = |result: Result<(), SockError>, n: usize| match result {
            Ok(()) => SocketOpResult::Ok(n as u64),
            Err(error) => SocketOpResult::Err(error),
        };
        match op {
            SocketOp::Bind { addr } => done(self.ping_bind(&addr), 0),
            SocketOp::Connect { addr } => done(self.ping_connect(&addr), 0),
            SocketOp::Send { buf, flags, addr } => {
                done(self.ping_v6_sendmsg(buf, flags, addr.as_ref()), buf.len())
            }
            SocketOp::Recv { buf, flags } => self.ping_recvmsg(buf, flags),
            SocketOp::Shutdown { how } => self.ping_shutdown(how),
            _ => SocketOpResult::Err(SockError::NotSupported),
        }
    }
}

/// What a sender hears of a message that did not leave.
fn error_of(error: Icmp6SendError) -> SockError {
    match error {
        Icmp6SendError::NotPermitted => SockError::PermDenied,
        Icmp6SendError::MessageTooLong => SockError::MsgSize,
        Icmp6SendError::NoSourceAddress => SockError::AddrNotAvail,
        _ => SockError::NetUnreach,
    }
}

/// The ping socket of the family `domain` with `identifier` that sent a packet from
/// `local`, about which something arrived on the device `dif` (`ping_lookup`).
pub(super) fn sender_of(
    domain: u16,
    ns: u64,
    identifier: u16,
    local: IpAddr,
    dif: u32,
) -> Option<TcbArc<SocketFile>> {
    let inet6 = domain == AF_INET6;
    let theirs = ping_table::lookup(ns, inet6, identifier, octets_of(Some(local)), dif)?;
    let protocol = if inet6 { IPPROTO_ICMPV6 } else { IPPROTO_ICMP };
    sockets_in(domain, ns, Some(SOCK_DGRAM), Some(protocol)).find(|socket| {
        let ping = socket.ping.lock();
        let its = ping.socket.as_ref();
        its.is_some_and(|its| Arc::ptr_eq(its, &theirs))
    })
}

/// The sockets of `ns` that `/proc/net/icmp` or `/proc/net/icmp6` lists, a line each
/// (`ping_v4_format_sock`, `__ip6_dgram_sock_seq_show`).
fn lines(ns: u64, domain: u16, protocol: u32) -> Vec<String> {
    const ESTABLISHED: u8 = 1;
    const CLOSE: u8 = 7;
    const PINGV4_HASHES: u16 = 64;
    let end = |ip: Option<IpAddr>, port: u16| {
        let words = if domain == AF_INET { 1 } else { 4 };
        let mut text = String::new();
        for word in octets_of(ip).chunks_exact(4).take(words) {
            let word = u32::from_ne_bytes([word[0], word[1], word[2], word[3]]);
            let _ = write!(text, "{word:08X}");
        }
        let _ = write!(text, ":{port:04X}");
        text
    };
    let line = |socket: TcbArc<SocketFile>| {
        let (echo, local, peer) = {
            let ping = socket.ping.lock();
            (ping.socket.clone()?, ping.local, ping.peer)
        };
        let identifier = echo.identifier();
        let state = if peer.is_some() { ESTABLISHED } else { CLOSE };
        // One without an identifier is not in the table.
        (identifier != 0).then(|| {
            alloc::format!(
                "{:5}: {} {} {state:02X} {:08X}:{:08X} 00:00000000 00000000 {:5} {:8} {} {} \
                 {:016x} 0",
                identifier % PINGV4_HASHES,
                end(local, identifier),
                end(
                    peer.map(|peer| peer.ip()),
                    peer.map_or(0, |peer| peer.port())
                ),
                0,
                echo.queued(),
                socket.sk_uid(),
                0,
                socket.inode.ino,
                // Without the reference that is held here.
                TcbArc::strong_count(&socket) - 1,
                0,
            )
        })
    };
    sockets_in(domain, ns, Some(SOCK_DGRAM), Some(protocol))
        .filter_map(line)
        .collect()
}

/// `/proc/net/icmp` (`ping_v4_seq_show`).
pub(crate) fn render_icmp(ns: u64) -> Vec<u8> {
    let header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   \
                  uid  timeout inode ref pointer drops";
    let mut out = alloc::format!("{header:<127}\n");
    for line in lines(ns, AF_INET, IPPROTO_ICMP) {
        let _ = writeln!(out, "{line:<127}");
    }
    out.into_bytes()
}

/// `/proc/net/icmp6` (`ping_v6_seq_show`).
pub(crate) fn render_icmp6(ns: u64) -> Vec<u8> {
    let mut out = String::from(
        "  sl  local_address                         remote_address                        \
         st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n",
    );
    for line in lines(ns, AF_INET6, IPPROTO_ICMPV6) {
        let _ = writeln!(out, "{line}");
    }
    out.into_bytes()
}
