// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! AF_INET6 `SOCK_DGRAM` compatibility state.
//!
//! This module owns native 128-bit bind/connect/demux state. It intentionally
//! does not encode IPv4-mapped addresses as IPv4 entries: `IPV6_V6ONLY` and
//! dual-stack wildcard arbitration are policy layered over this table.

use super::inet_dgram::{sin_of, Inet4Send};
use super::send_ctl::Ipc6;
use super::udp_demux::{copies6, lookup6, Arrival, BindView, DgramMap};
use super::*;
use narf_net::ipv6::route::{Flow6, NextHop};
use narf_net::ipv6::tx_headers::TxHeaders;
use narf_net::netlink_diag::UserUdpPlace;
use narf_net::rx_headers::RxHeaders;
use narf_net::udp_rx::{Filtered, UdpSum};

const UNSPEC: [u8; 16] = [0; 16];
const LOOPBACK: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

pub(super) fn mapped_v4(addr: &[u8; 16]) -> Option<[u8; 4]> {
    if addr[..10] == [0; 10] && addr[10..12] == [0xff, 0xff] {
        Some([addr[12], addr[13], addr[14], addr[15]])
    } else {
        None
    }
}

/// Whether a socket bound to `addr` is an IPv6-only one from then on, whatever
/// IPV6_V6ONLY says (`__inet6_bind`): neither `::` nor a v4-mapped address.
pub(super) fn ipv6_only_address(addr: &[u8; 16]) -> bool {
    *addr != UNSPEC && mapped_v4(addr).is_none()
}

/// `ipv6_chk_addr` with a device: whether the address `ip` of this host is on
/// another one than `dev`, 0 for any. That counts for a link-local address and
/// for `::1` alone.
pub(super) fn is_elsewhere(ns: u64, ip: &[u8; 16], dev: u32) -> bool {
    match dev {
        0 => false,
        dev if *ip == LOOPBACK => dev != super::sockopt::LOOPBACK_IFINDEX,
        dev => {
            inet6_is_link_local(ip)
                && !narf_net::ipv6::addrs::snapshot_in(ns)
                    .iter()
                    .any(|a| a.addr == *ip && a.ifindex == dev)
        }
    }
}

/// `np->saddr` of a socket that is bound to `addr`: `::` for a group, where it
/// receives but which it cannot send from (`__inet6_bind`).
fn source_of(addr: &[u8; 16]) -> [u8; 16] {
    if super::sockopt::is_multicast_v6(addr) {
        UNSPEC
    } else {
        *addr
    }
}

pub(super) static INET6_DGRAM_BOUND: IrqSafeSpinLock<Option<DgramMap>> = IrqSafeSpinLock::new(None);

pub(super) type Inet6Peer = ([u8; 16], u16, u32);
/// An IPv4 address and a port.
type Name4 = (u32, u16);

/// An IPv6 address and a port.
type Name6<'a> = (&'a [u8; 16], u16);

/// What `sock` is bound to, for IPv6 datagrams. Call with [`INET6_DGRAM_BOUND`]
/// held.
pub(super) fn view_of(sock: &SocketFile) -> Option<BindView<[u8; 16]>> {
    let (addr, peer) = match &*sock.state.lock() {
        SocketState::Inet6Dgram {
            local_addr, peer, ..
        } => (*local_addr, peer.map(|(addr, port, _)| (addr, port))),
        _ => return None,
    };
    Some(BindView {
        addr,
        peer,
        dev: sock.options.lock().bindtodevice_index,
        inet: false,
    })
}

/// [`view_of`] for IPv4 datagrams: what `sock` is bound to if it takes any,
/// being on `::` without IPV6_V6ONLY or on a v4-mapped address.
pub(super) fn view4_of(sock: &SocketFile) -> Option<BindView<u32>> {
    let view = view_of(sock)?;
    let v4 = |addr: [u8; 16]| mapped_v4(&addr).map(u32::from_be_bytes);
    let addr = if view.addr == UNSPEC {
        (!sock.options.lock().ipv6_v6only).then_some(0)?
    } else {
        v4(view.addr)?
    };
    let peer = match view.peer {
        Some((peer, port)) => Some((v4(peer)?, port)),
        None => None,
    };
    Some(BindView {
        addr,
        peer,
        dev: view.dev,
        inet: false,
    })
}

/// The IPv4 datagram `payload` from `peer`, which arrived as `rx` says, as an
/// AF_INET6 socket gets it: with v4-mapped addresses.
pub(super) fn packet_of_inet(
    peer: (u32, u16),
    rx: super::Inet4RxInfo,
    payload: Vec<u8>,
    sum: UdpSum,
) -> DgramPacket6 {
    DgramPacket6 {
        peer_addr: v4_mapped(peer.0),
        peer_port: peer.1,
        dport: rx.dport,
        scope_id: 0,
        ifindex: rx.ifindex,
        destination: v4_mapped(rx.dst),
        hop_limit: i32::from(rx.ttl),
        traffic_class: rx.tos,
        payload,
        gso_size: rx.gso_size,
        tstamp_ns: rx.tstamp_ns,
        hwtstamp_ns: rx.hwtstamp_ns,
        pkt_len: rx.pkt_len,
        inet4_rx: Some(rx),
        headers: RxHeaders::default(),
        sum,
        dropcount: rx.dropcount,
    }
}

/// What a datagram within the host to `dst` has of `sent` and of the socket's options.
fn headers_of(sent: &TxHeaders, dst: &[u8; 16], options: &super::SockOptions) -> RxHeaders {
    let class = options.ext.ipv6_tclass as u8;
    RxHeaders::of_sent(sent, dst, narf_net::pkt::IP_PROTO_UDP, class)
}

/// Queue `pkt` on `target` unless its receive buffer is full or there is no
/// memory for it. As [`inet_dgram`]'s, that takes one datagram at least.
fn enqueue6(target: &SocketFile, mut pkt: DgramPacket6) {
    if !target.takes_sum(&mut pkt.sum, &pkt.payload, true) {
        return;
    }
    if let Some(filter) = target.udp_filter() {
        let arrived = Filtered {
            net_ns_id: target.net_ns_id(),
            from: (pkt.peer_addr, pkt.peer_port),
            to: (pkt.destination, pkt.dport),
            fields: (pkt.hop_limit as u8, pkt.traffic_class),
            ifindex: pkt.ifindex,
            payload: &pkt.payload,
        };
        let Some(kept) = arrived.kept(&filter) else {
            target.count_drop();
            narf_net::udp_rx::filter_refused(target.net_ns_id(), true);
            return;
        };
        pkt.payload.truncate(kept);
    }
    let rcvbuf = target.options.lock().rcvbuf as usize;
    pkt.dropcount = target.dropcount();
    let mut state = target.state.lock();
    if let SocketState::Inet6Dgram { inbox, rmem, .. } = &mut *state {
        if rmem.queue(pkt.truesize(), rcvbuf, true) {
            narf_memory::debug_assert_shared(pkt.payload.as_slice());
            inbox.push_back(pkt);
            drop(state);
            target.dgram_readiness.set(narf_filesystem::POLL_IN, 0);
            target.dgram_readiness.notify(narf_filesystem::POLL_IN);
        } else {
            target.count_drop();
        }
    }
}

/// [`enqueue6`] for a datagram this host sent to itself: a GSO send
/// (`gso`, payload > gso_size) reaches a `UDP_GRO` socket whole, marked with
/// its segment size, and any other socket as the batched datagrams
/// (`udp_unexpected_gso` -> `udp_rcv_segment`). See `inet_dgram::enqueue_local`.
fn enqueue6_local(target: &SocketFile, mut pkt: DgramPacket6, gso: Option<u16>) {
    let Some(gso) = gso else {
        enqueue6(target, pkt);
        return;
    };
    if target.options.lock().ext.udp_gro {
        enqueue6(
            target,
            DgramPacket6 {
                gso_size: gso,
                ..pkt
            },
        );
        return;
    }
    let payload = core::mem::take(&mut pkt.payload);
    for chunk in narf_net::udp_gso::segment_payload(&payload, usize::from(gso)) {
        enqueue6(
            target,
            DgramPacket6 {
                payload: chunk.to_vec(),
                ..pkt.clone()
            },
        );
    }
}

/// `udp_v6_send_skb`'s GSO checks for a `len`-byte payload against the
/// cork's `fragsize`: `Some(gso_size)` when the payload is split.
fn udp6_gso_send_check(
    len: usize,
    gso_size: u16,
    fragsize: u32,
    no_check6_tx: bool,
) -> Result<Option<u16>, SockError> {
    if gso_size == 0 {
        return Ok(None);
    }
    match narf_net::udp_gso::gso_check(
        narf_net::pkt_ipv6::IPV6_HDR_LEN,
        len,
        gso_size,
        fragsize,
        no_check6_tx,
    ) {
        Ok(split) => Ok(split.then_some(gso_size)),
        Err(narf_net::udp_gso::GsoError::MsgSize) => Err(SockError::MsgSize),
        Err(narf_net::udp_gso::GsoError::Invalid) => Err(SockError::InvalidArg),
    }
}

/// The arrival device of a datagram this host sends to its own address `dst`
/// (`scope_id` being the destination's scope), as IPV6_PKTINFO reports it.
/// The packet loops through lo, and `ip6_rcv_core` sets `IP6CB(skb)->iif`
/// from `ip6_dst_idev(dst)`: the local route's own device
/// (`ip6_rt_copy_init` takes `rt6i_idev` from the route's nexthop device,
/// while `ip6_rt_get_dev_rcu` makes lo the dst's output device). That is lo
/// for `::1` and the owning device for any other address of the host; a
/// link-local address is the one on the scope's device.
pub(super) fn local_arrival_ifindex(ns: u64, dst: &[u8; 16], scope_id: u32) -> u32 {
    if *dst == LOOPBACK {
        return super::sockopt::LOOPBACK_IFINDEX;
    }
    let link_local = dst[0] == 0xfe && dst[1] & 0xc0 == 0x80;
    if link_local && scope_id != 0 {
        return scope_id;
    }
    narf_net::ipv6::addrs::snapshot_in(ns)
        .into_iter()
        .find(|a| a.addr == *dst && a.ifindex != 0)
        .map_or(super::sockopt::LOOPBACK_IFINDEX, |a| a.ifindex)
}

/// The device MTU of interface `ifindex` (lo's 64 KiB when unregistered).
pub(super) fn dev_mtu_v6(ns: u64, ifindex: u32) -> u32 {
    let lo_default = || narf_net::iface::lookup_in(ns, "lo").map_or(64 * 1024, |lo| lo.mtu);
    if ifindex == super::sockopt::LOOPBACK_IFINDEX {
        return lo_default();
    }
    super::sockopt::ifindex_name(ns, ifindex)
        .and_then(|name| narf_net::iface::lookup_in(ns, &name))
        .map_or_else(lo_default, |i| narf_net::ipv6::conf::mtu(&i))
}

/// The address that a multicast to `dst` leaving device `ifindex` carries: ::1 out lo,
/// else the device's best one, by the preferences `prefs` of the socket.
pub(super) fn mc_source_v6(ns: u64, ifindex: u32, dst: &[u8; 16], prefs: u32) -> [u8; 16] {
    if ifindex == super::sockopt::LOOPBACK_IFINDEX {
        return LOOPBACK;
    }
    let Some(name) = super::sockopt::ifindex_name(ns, ifindex) else {
        return UNSPEC;
    };
    narf_net::ipv6::addrs::source_preferring(ns, &name, dst, prefs).unwrap_or(UNSPEC)
}

pub(super) fn v4_mapped(v4: u32) -> [u8; 16] {
    let b = v4.to_be_bytes();
    [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, b[0], b[1], b[2], b[3],
    ]
}

/// The device of the route of the datagrams `sent` to `dst`: the one its sends
/// take too, so that they leave by the device whose address they carry.
fn egress_of(
    ns: u64,
    dst: &[u8; 16],
    scope_iface: Option<&str>,
    sent: &Flow6<'_>,
) -> Result<alloc::string::String, SockError> {
    match narf_net::ipv6::route::find_in(ns, dst, scope_iface, sent) {
        Ok(NextHop::Direct(iface) | NextHop::Gateway { iface, .. }) => Ok(iface),
        Ok(NextHop::Unreachable) | Err(None) => Err(no_route(ns)),
        Err(Some(errno)) => Err(SockError::from_stack(errno)),
    }
}

/// `ip6_dst_lookup_tail`: nothing leads to where a datagram should go.
pub(super) fn no_route(ns: u64) -> SockError {
    narf_net::ipv6::mib::no_route(ns);
    SockError::NetUnreach
}

/// `udp_v6_send_skb`: the device has no room for the datagram of `len` bytes, which only
/// a socket with IPV6_RECVERR hears of.
fn refused_by_device(options: &SockOptions, len: usize) -> SocketOpResult {
    if options.ipv6_recverr {
        SocketOpResult::Err(SockError::NoBufs)
    } else {
        SocketOpResult::Ok(len as u64)
    }
}

pub(super) fn select_source_v6(
    ns: u64,
    dst: [u8; 16],
    scope_id: u32,
    bound_dev: u32,
    sent: &Flow6<'_>,
) -> Result<([u8; 16], u32), SockError> {
    let effective_scope = if scope_id != 0 { scope_id } else { bound_dev };
    let link_local =
        narf_net::ipv6::addrs::scope_of(&dst) == narf_net::ipv6::addrs::AddrScope::LinkLocal;
    if link_local && effective_scope == 0 {
        return Err(SockError::InvalidArg);
    }
    if dst == LOOPBACK && !narf_net::ipv6::addrs::is_loopback_in(ns, &dst) {
        return Err(SockError::AddrNotAvail);
    }
    if dst == LOOPBACK || narf_net::ipv6::addrs::is_local_in(ns, &dst) {
        return Ok((dst, if link_local { effective_scope } else { 0 }));
    }
    let scope_iface = if effective_scope != 0 {
        Some(super::sockopt::ifindex_name(ns, effective_scope).ok_or(SockError::NetUnreach)?)
    } else {
        None
    };
    let iface = if link_local || super::sockopt::is_multicast_v6(&dst) {
        match scope_iface {
            Some(i) => i,
            None => egress_of(ns, &dst, None, sent)?,
        }
    } else {
        let iface = egress_of(ns, &dst, scope_iface.as_deref(), sent)?;
        if scope_iface.is_some_and(|pinned| pinned != iface) {
            return Err(no_route(ns));
        }
        iface
    };
    let src = narf_net::ipv6::addrs::source_preferring(ns, &iface, &dst, sent.prefs)
        .ok_or(SockError::NetUnreach)?;
    let src_scope =
        if narf_net::ipv6::addrs::scope_of(&src) == narf_net::ipv6::addrs::AddrScope::LinkLocal {
            narf_net::iface::ifindex_of(&iface).unwrap_or(0)
        } else {
            0
        };
    Ok((src, src_scope))
}

/// Whether this host has `dest` as an anycast address (`ipv6_chk_acast_addr_src`), and the
/// source of its own that packets for it get by the preferences `prefs`, if it has one.
fn own_anycast(ns: u64, dest: &Inet6Peer, bound_dev: u32, prefs: u32) -> Option<Option<[u8; 16]>> {
    if !narf_net::ipv6::anycast::is_any_held() {
        return None;
    }
    let dev = if dest.2 != 0 { dest.2 } else { bound_dev };
    let dev = super::sockopt::ifindex_name(ns, dev).unwrap_or_else(|| String::from("lo"));
    narf_net::ipv6::anycast::is_for(ns, &dev, &dest.0)
        .then(|| narf_net::ipv6::addrs::source_preferring(ns, &dev, &dest.0, prefs))
}

impl SocketFile {
    /// The datagrams of this socket, whose options are `options`, from `src` and
    /// `sport` to port `dport` (`udpv6_sendmsg`, `ip6_datagram_flow_key_init`).
    fn udp_flow6(
        &self,
        options: &SockOptions,
        src: [u8; 16],
        sport: u16,
        dport: u16,
    ) -> Flow6<'static> {
        Flow6 {
            by: self.route_by6(options),
            src,
            proto: narf_net::pkt::IP_PROTO_UDP,
            sport,
            dport,
            prefs: options.ext.ipv6_srcprefs,
            ..Flow6::default()
        }
    }

    /// The flow label of a datagram within the host between `ends`: that of `sent`, or else
    /// the one that the send gets by the options of the socket (`ip6_make_flowlabel`).
    fn label_within_host(
        &self,
        sent: &TxHeaders,
        options: &SockOptions,
        (from, to): (Name6<'_>, Name6<'_>),
    ) -> u32 {
        match sent.flow_label {
            0 => {
                let auto = options.ext.ipv6_autoflowlabel.into();
                narf_net::ipv6_stack::udp_flow_label(self.net_ns_id(), auto, from, to)
            }
            label => label,
        }
    }

    pub(super) fn dispatch_inet6_dgram(self: &TcbArc<Self>, op: SocketOp<'_>) -> SocketOpResult {
        match op {
            SocketOp::Bind { addr } => self.inet6_dgram_bind(&addr),
            SocketOp::Connect { addr } => self.inet6_dgram_connect(&addr),
            SocketOp::Send { buf, flags, addr } => self.inet6_dgram_send(buf, flags, addr.as_ref()),
            SocketOp::Recv { buf, flags } => self.inet6_dgram_recv(buf, flags),
            SocketOp::Listen { .. } | SocketOp::Accept => {
                SocketOpResult::Err(SockError::NotSupported)
            }
            SocketOp::Shutdown { how } => self.inet_dgram_shutdown(how),
            _ => SocketOpResult::Err(SockError::NotSupported),
        }
    }

    /// `do_ipv6_setsockopt(IPV6_V6ONLY)`: EINVAL once the socket has a local
    /// port (`inet->inet_num`, a raw socket's protocol). No bind comes between
    /// the check and the store: one of a datagram socket reads the option with
    /// the table locked, and keeps it locked until the port is stored; one of
    /// a stream socket stores its port with `state` locked.
    pub(super) fn set_ipv6_v6only(&self, v6only: bool) -> SocketOpResult {
        let _table = (self.kind == SOCK_DGRAM).then(|| INET6_DGRAM_BOUND.lock());
        let state = self.state.lock();
        let has_port = match &*state {
            SocketState::Inet6Dgram { local_port, .. } => *local_port != 0,
            SocketState::Inet6Listener { port, .. } => *port != 0,
            SocketState::Inet6Connected { .. }
            | SocketState::Inet6Wired { .. }
            | SocketState::Inet6Raw { .. } => true,
            // The endpoint looks at its port and keeps the option in one.
            SocketState::AltProto { id } => !narf_net::alt_proto::alt_set_v6only(*id, v6only),
            _ => self.is_ping() && self.ping_socket().identifier() != 0,
        };
        if has_port {
            return SocketOpResult::Err(SockError::InvalidArg);
        }
        self.options.lock().ipv6_v6only = v6only;
        SocketOpResult::Ok(0)
    }

    /// Record a binding, keeping the receive queue and the connected peer of a
    /// socket that a disconnect left without a port. Call with the table
    /// locked.
    fn install_inet6_binding(&self, addr: [u8; 16], port: u16, scope_id: u32, port_locked: bool) {
        let mut state = self.state.lock();
        self.xfrm_port_changed(port);
        if let SocketState::Inet6Dgram {
            local_addr,
            local_port,
            local_scope_id,
            addr_locked,
            port_locked: had_port_locked,
            ..
        } = &mut *state
        {
            *local_addr = addr;
            *local_port = port;
            *local_scope_id = scope_id;
            *addr_locked = addr != UNSPEC;
            *had_port_locked = port_locked;
            return;
        }
        *state = SocketState::Inet6Dgram {
            local_addr: addr,
            local_port: port,
            local_scope_id: scope_id,
            inbox: TcbQueue::new(),
            peer: None,
            addr_locked: addr != UNSPEC,
            port_locked,
            rmem: UdpRmem::new(self.net_ns_id(), self.memcg.lock().clone()),
        };
    }

    /// Autobind a socket without a port to an ephemeral one, at the address
    /// that it has (`inet_autobind`).
    fn inet6_dgram_autobind(self: &TcbArc<Self>, map: &mut DgramMap) -> Result<(), SockError> {
        let (addr, scope_id) = match &*self.state.lock() {
            SocketState::Inet6Dgram { local_port, .. } if *local_port != 0 => return Ok(()),
            SocketState::Inet6Dgram {
                local_addr,
                local_scope_id,
                ..
            } => (*local_addr, *local_scope_id),
            SocketState::Fresh => (UNSPEC, 0),
            _ => return Err(SockError::InvalidArg),
        };
        let v6only = self.options.lock().ipv6_v6only;
        let bind_addr = inet_port::BindAddr::V6 { addr, v6only };
        let port = inet_port::pick_and_reserve(self, bind_addr).ok_or(SockError::WouldBlock)?;
        self.install_inet6_binding(addr, port, scope_id, false);
        inet_dgram::hash(map, self.net_ns_id(), port, self, view_of);
        Ok(())
    }

    /// The scope of the address `ip` for a bind, 0 where it needs none
    /// (`__ipv6_addr_needs_scope_id`), or why this host cannot bind it
    /// (`__inet6_bind`).
    pub(super) fn inet6_bind_scope(&self, ip: &[u8; 16], scope_id: u32) -> Result<u32, SockError> {
        let (bound_dev, freebind) = {
            let o = self.options.lock();
            (o.bindtodevice_index, o.ip_freebind || o.ext.ip_transparent)
        };
        let multicast = super::sockopt::is_multicast_v6(ip);
        let needs_scope = inet6_is_link_local(ip) || (multicast && matches!(ip[1] & 0xf, 1 | 2));
        let scope = match (needs_scope, scope_id) {
            (false, _) => 0,
            (true, 0) => bound_dev,
            (true, named) => named,
        };
        if needs_scope && scope == 0 {
            return Err(SockError::InvalidArg);
        }
        let dev = if needs_scope { scope } else { bound_dev };
        if *ip != UNSPEC
            && dev != 0
            && !narf_net::iface::snapshot_all_in(self.net_ns_id())
                .iter()
                .any(|entry| narf_net::iface::ifindex_of(&entry.name) == Some(dev))
        {
            return Err(SockError::NoDevice);
        }
        let bindable = match mapped_v4(ip) {
            Some(v4) => inet4_bindable(self.net_ns_id(), u32::from_be_bytes(v4), freebind),
            None => {
                *ip == UNSPEC
                    || narf_net::ipv6::addrs::is_loopback_in(self.net_ns_id(), ip)
                    || narf_net::ipv6::addrs::is_local_in(self.net_ns_id(), ip)
            }
        };
        let nonlocal = || mapped_v4(ip).is_none() && self.can_bind_nonlocal_v6();
        if (!bindable || is_elsewhere(self.net_ns_id(), ip, dev)) && !multicast && !nonlocal() {
            return Err(SockError::AddrNotAvail);
        }
        Ok(scope)
    }

    fn inet6_dgram_bind(self: &TcbArc<Self>, addr: &SockAddr) -> SocketOpResult {
        let (ip, requested_port, scope_id) = match inet6_sockaddr_scoped(addr) {
            Ok(v) => v,
            Err(e) => return SocketOpResult::Err(e),
        };
        if self.port_denied(requested_port) {
            return SocketOpResult::Err(SockError::Access);
        }
        // This takes the interface registry's lock, so it comes before the
        // table's. What it says counts only after the checks of the socket.
        let scope = self.inet6_bind_scope(&ip, scope_id);
        let ns = self.net_ns_id();
        // Locked from the look at the socket until it is bound, as `lock_sock`
        // in `__inet6_bind`: no other bind, and no IPV6_V6ONLY, comes between.
        let mut guard = INET6_DGRAM_BOUND.lock();
        let map = guard.get_or_insert_with(BTreeMap::new);
        if !matches!(
            &*self.state.lock(),
            SocketState::Fresh | SocketState::Inet6Dgram { local_port: 0, .. }
        ) {
            return SocketOpResult::Err(SockError::InvalidArg);
        }
        let v6only = self.options.lock().ipv6_v6only;
        if mapped_v4(&ip).is_some() && v6only {
            return SocketOpResult::Err(SockError::InvalidArg);
        }
        let scope = match scope {
            Ok(scope) => scope,
            Err(e) => return SocketOpResult::Err(e),
        };
        // Other binds are compared with the device that this one names.
        if scope != 0 {
            self.options.lock().bindtodevice_index = scope;
        }
        // The option says it only once the bind has succeeded.
        let v6only = v6only || ipv6_only_address(&ip);
        let bind_addr = inet_port::BindAddr::V6 { addr: ip, v6only };
        let port = if requested_port == 0 {
            match inet_port::pick_and_reserve(self, bind_addr) {
                Some(p) => p,
                None => return SocketOpResult::Err(SockError::AddrInUse),
            }
        } else {
            if let Err(e) = inet_port::reserve(self, requested_port, bind_addr) {
                return SocketOpResult::Err(e);
            }
            requested_port
        };
        self.install_inet6_binding(ip, port, scope, requested_port != 0);
        self.options.lock().ipv6_v6only = v6only;
        inet_dgram::hash(map, ns, port, self, view_of);
        SocketOpResult::Ok(0)
    }

    fn inet6_dgram_connect(self: &TcbArc<Self>, addr: &SockAddr) -> SocketOpResult {
        if addr.family == AF_UNSPEC {
            self.inet6_dgram_disconnect();
            return SocketOpResult::Ok(0);
        }
        // `inet_dgram_connect` binds the socket before it looks at the address.
        // IPV6_V6ONLY cannot change once there is a port.
        {
            let mut guard = INET6_DGRAM_BOUND.lock();
            let map = guard.get_or_insert_with(BTreeMap::new);
            if let Err(e) = self.inet6_dgram_autobind(map) {
                return SocketOpResult::Err(e);
            }
        }
        if addr.family == AF_INET {
            if self.options.lock().ipv6_v6only {
                return SocketOpResult::Err(SockError::AfNoSupport);
            }
            if addr.body.len() < SOCKADDR_IN_BODY_LEN {
                return SocketOpResult::Err(SockError::InvalidArg);
            }
            return self.inet6_dgram_connect4(sin_of(addr));
        }
        let mut peer = match inet6_sockaddr_scoped(addr) {
            Ok(v) => v,
            Err(e) => return SocketOpResult::Err(e),
        };
        if peer.0 == UNSPEC {
            let current_v4_mapped = match &*self.state.lock() {
                SocketState::Inet6Dgram { local_addr, .. } => mapped_v4(local_addr).is_some(),
                _ => false,
            };
            peer.0 = if current_v4_mapped {
                v4_mapped(u32::from_be_bytes([127, 0, 0, 1]))
            } else {
                LOOPBACK
            };
        }
        let (v6only, bound_dev) = {
            let options = self.options.lock();
            (options.ipv6_v6only, options.bindtodevice_index)
        };
        if let Some(v4) = mapped_v4(&peer.0) {
            if v6only {
                return SocketOpResult::Err(SockError::NetUnreach);
            }
            return self.inet6_dgram_connect4((u32::from_be_bytes(v4), peer.1));
        }
        // `ip6_datagram_dst_update`.
        let flow_label = match self.label_named_by(addr) {
            Ok(label) => label,
            Err(e) => return SocketOpResult::Err(e),
        };
        let ns = self.net_ns_id();
        let (src_addr, src_scope, new_bound_dev) = {
            let needs_scope = narf_net::ipv6::addrs::scope_of(&peer.0)
                == narf_net::ipv6::addrs::AddrScope::LinkLocal
                || super::sockopt::is_multicast_v6(&peer.0);
            let new_dev = if needs_scope && peer.2 != 0 {
                if bound_dev != 0 && bound_dev != peer.2 {
                    return SocketOpResult::Err(SockError::InvalidArg);
                }
                Some(peer.2)
            } else {
                None
            };
            let (src, sport, ipv4) = match &*self.state.lock() {
                SocketState::Inet6Dgram {
                    local_addr,
                    local_port,
                    addr_locked,
                    ..
                } => {
                    // Not one that connect took from the route.
                    let bound = if *addr_locked { local_addr } else { &UNSPEC };
                    let ipv4 = mapped_v4(local_addr).is_some();
                    (source_of(bound), *local_port, ipv4)
                }
                _ => (UNSPEC, 0, false),
            };
            let sent = self.udp_flow6(&self.options.lock(), src, sport, peer.1);
            let (s, s_scope) = match select_source_v6(ns, peer.0, peer.2, bound_dev, &sent) {
                Ok(v) => v,
                Err(e) => return SocketOpResult::Err(e),
            };
            // `ip6_dst_lookup_tail`: an IPv4 source reaches no IPv6 address,
            // also when an earlier connect gave it.
            if ipv4 {
                return SocketOpResult::Err(SockError::AfNoSupport);
            }
            (s, s_scope, new_dev)
        };
        if let Some(dev) = new_bound_dev {
            self.options.lock().bindtodevice_index = dev;
            self.update_bind();
        }
        self.options.lock().ext.ipv6_flow_label = flow_label;
        if let SocketState::Inet6Dgram {
            local_addr,
            local_scope_id,
            peer: slot,
            ..
        } = &mut *self.state.lock()
        {
            if *local_addr == UNSPEC {
                *local_addr = src_addr;
                let bind_addr = inet_port::BindAddr::V6 {
                    addr: src_addr,
                    v6only,
                };
                inet_port::set_address(self, bind_addr);
                // `inet6_getname` reports `ipv6_iface_scope_id(addr,
                // sk->sk_bound_dev_if)`: a link-local source carries the
                // socket's bound device — the one this connect bound for a
                // scoped link-local peer, else SO_BINDTODEVICE's, which a
                // connect to a global address through a link-local source
                // leaves 0. The egress device is not the socket's scope.
                *local_scope_id = if src_scope != 0 {
                    new_bound_dev.unwrap_or(bound_dev)
                } else {
                    0
                };
            }
            *slot = Some(peer);
        }
        self.group_member_connected(true);
        SocketOpResult::Ok(0)
    }

    /// Connect to the IPv4 address of `peer` (`__ip6_datagram_connect`,
    /// `ipv4_connected`): it is v4-mapped in this socket, and so is the source
    /// that the route gives a socket on any address.
    fn inet6_dgram_connect4(&self, peer: (u32, u16)) -> SocketOpResult {
        let local = match self.udp6_name4() {
            Some((local, _)) => local,
            None => return SocketOpResult::Err(SockError::InvalidArg),
        };
        let (src, dst) = match self.ip4_datagram_route(local, peer) {
            Ok(route) => route,
            Err(e) => return SocketOpResult::Err(e),
        };
        if let SocketState::Inet6Dgram {
            local_addr,
            local_scope_id,
            peer: slot,
            ..
        } = &mut *self.state.lock()
        {
            if *local_addr == UNSPEC || *local_addr == v4_mapped(0) {
                *local_addr = v4_mapped(src);
                *local_scope_id = 0;
                let bind_addr = inet_port::BindAddr::V6 {
                    addr: *local_addr,
                    v6only: false,
                };
                inet_port::set_address(self, bind_addr);
            }
            *slot = Some((v4_mapped(dst), peer.1, 0));
        }
        self.group_member_connected(true);
        // `__ip4_datagram_connect` seeds `inet_id` randomly.
        self.inet_id.store(
            narf_net::ip_output::get_random_u16(),
            core::sync::atomic::Ordering::Relaxed,
        );
        SocketOpResult::Ok(0)
    }

    /// What IPv4 has for the names of this socket: the address and port that it
    /// is bound to (`inet_rcv_saddr`, `inet_sport`), and the peer (`inet_daddr`,
    /// `inet_dport`).
    fn udp6_name4(&self) -> Option<(Name4, Option<Name4>)> {
        /// `LOOPBACK4_IPV6`: `inet_daddr` of a socket with an IPv6 peer.
        const IPV6_PEER: u32 = 0x7f00_0006;
        let v4 = |addr: &[u8; 16]| mapped_v4(addr).map(u32::from_be_bytes);
        match &*self.state.lock() {
            SocketState::Inet6Dgram {
                local_addr,
                local_port,
                peer,
                ..
            } => {
                let local = v4(local_addr).unwrap_or(0);
                let peer = peer.map(|(addr, port, _)| (v4(&addr).unwrap_or(IPV6_PEER), port));
                Some(((local, *local_port), peer))
            }
            _ => None,
        }
    }

    /// `do_udp_sendmsg` of `udpv6_sendmsg`: send to an IPv4 address, as an
    /// AF_INET socket does. The source that `cmsg` names may be v4-mapped
    /// (IPV6_PKTINFO) or an IPv4 one (IP_PKTINFO), see `ip_cmsg_send`.
    fn udp6_sendmsg4(
        self: &TcbArc<Self>,
        buf: &[u8],
        flags: u32,
        dest: (u32, u16),
        cmsg: &super::SendIpCmsg,
    ) -> SocketOpResult {
        if self.options.lock().ipv6_v6only {
            return SocketOpResult::Err(SockError::NetUnreach);
        }
        if let Err(e) = inet_dgram::sendmsg_check(buf, flags) {
            return SocketOpResult::Err(e);
        }
        if dest.1 == 0 {
            return SocketOpResult::Err(SockError::InvalidArg);
        }
        let ipc = match self.ip_cmsg_send(cmsg) {
            Ok(ipc) => ipc,
            Err(e) => return SocketOpResult::Err(e),
        };
        let Some((local, connected)) = self.udp6_name4() else {
            return SocketOpResult::Err(SockError::InvalidArg);
        };
        self.udp_sendmsg4(
            buf,
            Inet4Send {
                local,
                dest,
                connected,
                ipc,
            },
        )
    }

    /// The checks of `ip6_datagram_send_ctl` for an IPV6_PKTINFO that names
    /// `source`, `::` for none, and device `ifindex`, 0 for none, for a message
    /// that would leave by device `oif`, 0 for none so far. Another device is
    /// EINVAL, one that does not exist ENODEV, and a source has to be an address
    /// of this host, on that device if it is a link-local one, or an anycast
    /// address of it (`ipv6_chk_acast_addr_src`), unless the socket may bind any
    /// (`ipv6_can_nonlocal_bind`).
    pub(super) fn check_pktinfo6(
        &self,
        source: &[u8; 16],
        ifindex: u32,
        oif: u32,
    ) -> Result<(), SockError> {
        let ns = self.net_ns_id();
        let dev = match ifindex {
            0 => oif,
            named if oif != 0 && oif != named => return Err(SockError::InvalidArg),
            named if !super::sockopt::ifindex_exists(ns, named) => {
                return Err(SockError::NoDevice);
            }
            named => named,
        };
        if *source == UNSPEC {
            return Ok(());
        }
        let nowhere = dev == 0 && inet6_is_link_local(source);
        let any = self.can_bind_nonlocal_v6();
        let on_host = *source == LOOPBACK || narf_net::ipv6::addrs::is_local_in(ns, source);
        let ours = (on_host && !is_elsewhere(ns, source, dev))
            || own_anycast(ns, &(*source, 0, dev), 0, 0).is_some();
        if (ours || any) && !nowhere {
            Ok(())
        } else {
            Err(SockError::InvalidArg)
        }
    }

    fn inet6_dgram_disconnect(self: &TcbArc<Self>) {
        let ns = self.net_ns_id();
        let mut bound = INET6_DGRAM_BOUND.lock();
        let v6only = self.options.lock().ipv6_v6only;
        let freed = {
            let mut state = self.state.lock();
            if let SocketState::Inet6Dgram {
                local_addr,
                local_port,
                local_scope_id,
                peer,
                addr_locked,
                port_locked,
                ..
            } = &mut *state
            {
                *peer = None;
                self.group_member_connected(false);
                if !*addr_locked {
                    *local_addr = UNSPEC;
                    *local_scope_id = 0;
                    let bind_addr = inet_port::BindAddr::V6 {
                        addr: UNSPEC,
                        v6only,
                    };
                    inet_port::set_address(self, bind_addr);
                }
                if !*port_locked && *local_port != 0 {
                    let port = *local_port;
                    *local_port = 0;
                    self.xfrm_port_changed(0);
                    Some(port)
                } else {
                    None
                }
            } else {
                None
            }
        };
        {
            let mut options = self.options.lock();
            options.bindtodevice_index = 0;
        }
        self.update_bind();
        if let Some(port) = freed {
            if let Some(map) = bound.as_mut() {
                if let Some(sockets) = map.get_mut(&(ns, port)) {
                    sockets.retain(|socket| !TcbArc::ptr_eq(socket, self));
                    if sockets.is_empty() {
                        map.remove(&(ns, port));
                    }
                }
            }
            inet_port::release(self, port);
        }
    }

    pub(super) fn inet6_dgram_send(
        self: &TcbArc<Self>,
        buf: &[u8],
        flags: u32,
        addr: Option<&SockAddr>,
    ) -> SocketOpResult {
        if let Some(result) = self.udp_cork_gate(buf, flags, addr, |sock, combined, flags, dest| {
            sock.inet6_dgram_send(combined, flags, dest)
        }) {
            return result;
        }
        // This send's control messages, taken before any early return so they
        // never outlive the sendmsg that carried them.
        let cmsg = self.take_send_ip_cmsg().with_flags(flags);
        {
            let mut guard = INET6_DGRAM_BOUND.lock();
            let map = guard.get_or_insert_with(BTreeMap::new);
            if let Err(e) = self.inet6_dgram_autobind(map) {
                return SocketOpResult::Err(e);
            }
        }
        let (local, local_port, connected, bound_addr) = match &*self.state.lock() {
            SocketState::Inet6Dgram {
                local_addr,
                local_port,
                peer,
                addr_locked,
                ..
            } => {
                let source = source_of(local_addr);
                // Not one that connect took from the route.
                let bound = if *addr_locked { source } else { UNSPEC };
                (source, *local_port, *peer, bound)
            }
            _ => return SocketOpResult::Err(SockError::InvalidArg),
        };
        // `udpv6_sendmsg`: AF_UNSPEC is as no address.
        let dest = match addr.filter(|a| a.family != AF_UNSPEC) {
            Some(a) if a.family == AF_INET => {
                if a.body.len() < SOCKADDR_IN_BODY_LEN {
                    return SocketOpResult::Err(SockError::InvalidArg);
                }
                return self.udp6_sendmsg4(buf, flags, sin_of(a), &cmsg);
            }
            Some(a) => match inet6_sockaddr_scoped(a) {
                Ok((UNSPEC, port, _)) if mapped_v4(&local).is_some() => {
                    (v4_mapped(0x7f00_0001), port, 0)
                }
                Ok(v) => v,
                // A short address, or one of another family.
                Err(_) => return SocketOpResult::Err(SockError::InvalidArg),
            },
            None => match connected {
                Some(p) => p,
                None => return SocketOpResult::Err(SockError::DestAddrReq),
            },
        };
        if let Some(v4) = mapped_v4(&dest.0) {
            let dest = (u32::from_be_bytes(v4), dest.1);
            return self.udp6_sendmsg4(buf, flags, dest, &cmsg);
        }
        let named = addr.filter(|a| a.family != AF_UNSPEC);
        let flowinfo = match self.flowinfo_to(named) {
            Ok(flowinfo) => flowinfo,
            Err(e) => return SocketOpResult::Err(e),
        };
        if buf.len() > 65_527 {
            return SocketOpResult::Err(SockError::MsgSize);
        }
        if flags & MSG_OOB != 0 {
            return SocketOpResult::Err(SockError::NotSupported);
        }
        if dest.1 == 0 {
            return SocketOpResult::Err(SockError::InvalidArg);
        }
        // `::` is this host here too.
        let dest = match dest {
            (UNSPEC, port, scope_id) => (LOOPBACK, port, scope_id),
            dest => dest,
        };
        // `udp_cmsg_send`: a `UDP_SEGMENT` cmsg overrides the socket's GSO
        // size, a malformed SOL_UDP cmsg is EINVAL.
        let gso_size = match self.udp_send_gso_size() {
            Ok(g) => g,
            Err(e) => return SocketOpResult::Err(e),
        };
        // `ip6_datagram_send_ctl`: IPV6_PKTINFO names the flow's output device
        // and its source.
        let mut ipc = match self.ip6_datagram_send_ctl(&cmsg, self.oif6(dest.2), flowinfo) {
            Ok(ipc) => ipc,
            Err(e) => return SocketOpResult::Err(e),
        };
        let src_override = ipc.source;
        let route_src = src_override.unwrap_or(bound_addr);
        // `ip6_dst_lookup_tail`: an IPv4 source reaches no IPv6 address.
        if mapped_v4(&src_override.unwrap_or(local)).is_some() {
            return SocketOpResult::Err(SockError::AfNoSupport);
        }
        // `SCM_TXTIME` -> `skb->tstamp` EDT, as on the v4 path.
        let edt_ns = match self.take_send_txtime_edt() {
            Ok(e) => e,
            Err(e) => return SocketOpResult::Err(e),
        };
        // The way that it takes, as MSG_CONFIRM and MSG_PROBE need it.
        let way = |ipc: &Ipc6| {
            let (by, unicast_oif, prefs) = {
                let o = self.options.lock();
                (
                    self.route_by6(&o),
                    o.ext.ipv6_ucast_oif,
                    o.ext.ipv6_srcprefs,
                )
            };
            let flow = Flow6 {
                by: narf_net::route::RouteBy {
                    tos: ipc.traffic_class,
                    mark: ipc.mark.unwrap_or(by.mark),
                    ..by
                },
                src: route_src,
                proto: narf_net::pkt::IP_PROTO_UDP,
                sport: local_port,
                dport: dest.1,
                prefs,
                ..Default::default()
            };
            let out = [ipc.oif, unicast_oif].into_iter().find(|dev| *dev != 0);
            self.confirm6(ipc.way, &ipc.headers.first_hop(&dest.0), out, &flow)
        };
        if ipc.way.probe {
            return confirm::probed(way(&ipc), buf.len());
        }
        // `sock_alloc_send_pskb`: a pending error first, then EPIPE.
        if let Some(e) = self.take_pending_error() {
            return SocketOpResult::Err(e);
        }
        if self.sk_shutdown() & inet_dgram::SEND_SHUTDOWN != 0 {
            return SocketOpResult::Err(SockError::Pipe);
        }
        if super::sockopt::is_multicast_v6(&dest.0) {
            return self.inet6_dgram_send_mcast(
                buf, local, local_port, dest, gso_size, &ipc, route_src, edt_ns,
            );
        }
        let mut options = self.options.lock().clone();
        ipc.apply(&mut options);
        let hop_limit = options.ipv6_unicast_hops;
        // `fl6_update_dst`: with a routing header the first node is what it is
        // routed to.
        let first_hop = ipc.headers.first_hop(&dest.0);
        // One that this host shares with others is no source.
        let shared = own_anycast(
            self.net_ns_id(),
            &(first_hop, dest.1, dest.2),
            options.bindtodevice_index,
            options.ext.ipv6_srcprefs,
        );
        let is_local = first_hop == LOOPBACK
            || shared.is_some()
            || narf_net::ipv6::addrs::is_local_in(self.net_ns_id(), &first_hop);
        // `ip6_setup_cork` → `sock_tx_timestamp`, and the key
        // `__ip6_append_data` takes.
        let sockc = self.send_sockc();
        let tstamp = narf_net::sock_tstamp::TxReq::ip_append(&self.tstamp, &sockc);
        if !is_local {
            let bound_ifindex = if ipc.oif != 0 {
                ipc.oif
            } else {
                options.ext.ipv6_ucast_oif
            };
            let sent = narf_net::ipv6_stack::send_udp_tstamped(
                self.net_ns_id(),
                src_override.or((local != UNSPEC).then_some(local)),
                local_port,
                dest.0,
                dest.1,
                buf,
                bound_ifindex,
                if hop_limit < 0 { 64 } else { hop_limit as u8 },
                options.ext.ipv6_tclass as u8,
                options.ipv6_mtu_set.then_some(options.ipv6_mtu),
                options.ipv6_mtu_discover,
                options.ipv6_dontfrag,
                &ipc.headers,
                narf_net::ipv6_stack::Udp6TxOpts {
                    gso_size,
                    no_check6_tx: options.ext.udp_no_check6_tx,
                    // `ipc6.sockc.priority` (`ipcm6_init_sk`, the cmsg).
                    priority: self.send_priority(),
                    edt_ns,
                    route_src,
                    mark: options.ext.mark,
                    uid: self.sk_uid,
                    prefs: options.ext.ipv6_srcprefs,
                    device_hop_limit: hop_limit < 0,
                    auto_label: options.ext.ipv6_autoflowlabel.into(),
                },
                tstamp.clone(),
            );
            if ipc.way.confirm && sent.is_ok() {
                let _ = way(&ipc);
            }
            // A send refused before `__ip6_append_data` queued it gives its
            // key back.
            if let (Err(e), Some(req)) = (&sent, tstamp) {
                if !matches!(
                    e,
                    narf_net::ipv6_stack::Udp6SendError::NeighborPending
                        | narf_net::ipv6_stack::Udp6SendError::NotPermitted
                ) {
                    req.abort(&sockc);
                }
            }
            return match sent {
                Ok(n) => SocketOpResult::Ok(n as u64),
                Err(narf_net::ipv6_stack::Udp6SendError::MessageTooLong) => {
                    SocketOpResult::Err(match gso_size {
                        0 => self.ip6_too_long(
                            (dest.0, dest.1),
                            bound_ifindex,
                            &ipc.headers,
                            &options,
                        ),
                        _ => SockError::MsgSize,
                    })
                }
                Err(narf_net::ipv6_stack::Udp6SendError::GsoInvalid) => {
                    SocketOpResult::Err(SockError::InvalidArg)
                }
                // Linux queues the skb while neighbour discovery runs and
                // reports the datagram as accepted to sendmsg.
                Err(narf_net::ipv6_stack::Udp6SendError::NeighborPending) => {
                    SocketOpResult::Ok(buf.len() as u64)
                }
                Err(narf_net::ipv6_stack::Udp6SendError::NoSourceAddress) => {
                    SocketOpResult::Err(SockError::AddrNotAvail)
                }
                Err(narf_net::ipv6_stack::Udp6SendError::Refused(errno)) => {
                    SocketOpResult::Err(SockError::from_stack(errno))
                }
                Err(narf_net::ipv6_stack::Udp6SendError::NotPermitted) => {
                    SocketOpResult::Err(SockError::PermDenied)
                }
                Err(narf_net::ipv6_stack::Udp6SendError::DeviceFailure) => {
                    refused_by_device(&options, buf.len())
                }
                Err(_) => SocketOpResult::Err(SockError::NetUnreach),
            };
        }
        if first_hop != dest.0 {
            // `ipv6_rthdr_rcv`: this host is no mobile node with a home address,
            // and it does not send on what came through `lo`.
            return SocketOpResult::Ok(buf.len() as u64);
        }
        // `__ip6_append_data` for the MTU of `lo`.
        let whole = options.ipv6_dontfrag || matches!(options.ipv6_mtu_discover, 2..=4);
        let lo_mtu = dev_mtu_v6(self.net_ns_id(), super::sockopt::LOOPBACK_IFINDEX);
        let length = 48 + ipc.headers.len() + buf.len();
        if gso_size == 0 && whole && length > lo_mtu as usize {
            let to = (dest.0, dest.1);
            return SocketOpResult::Err(self.ip6_too_long(to, 0, &ipc.headers, &options));
        }
        // A local destination routes through lo: `udp_v6_send_skb` checks a
        // GSO send against lo's MTU before the looped skb is delivered.
        let gso = match udp6_gso_send_check(
            buf.len(),
            gso_size,
            dev_mtu_v6(self.net_ns_id(), super::sockopt::LOOPBACK_IFINDEX),
            options.ext.udp_no_check6_tx,
        ) {
            Ok(g) => g,
            Err(e) => return SocketOpResult::Err(e),
        };
        // An unbound socket's source for one of the host's own addresses is
        // that address (`ipv6_dev_get_saddr`, RFC 6724 rule 1).
        let source = match src_override {
            Some(s) => s,
            None if local == UNSPEC => match shared {
                Some(Some(source)) => source,
                Some(None) => return SocketOpResult::Err(SockError::AddrNotAvail),
                None => dest.0,
            },
            None => local,
        };
        let hop_limit = if hop_limit < 0 {
            i32::from(narf_lib::sysctl::ipv6::hop_limit(self.net_ns_id(), "lo"))
        } else {
            hop_limit
        };
        let ends = ((&source, local_port), (&dest.0, dest.1));
        ipc.headers.flow_label = self.label_within_host(&ipc.headers, &options, ends);
        let received = match narf_net::ipv6_stack::udp_passes_loopback(
            self.net_ns_id(),
            source,
            dest.0,
            local_port,
            dest.1,
            hop_limit as u8,
            options.ext.ipv6_tclass as u8,
            &ipc.headers,
            buf,
        ) {
            Ok(received) => received,
            Err(_) => return SocketOpResult::Err(SockError::PermDenied),
        };
        narf_net::ipv6::mib::datagram_looped(self.net_ns_id());
        // A rule that drops it on its way in does not tell the sender.
        if !received {
            return SocketOpResult::Ok(buf.len() as u64);
        }
        let arrival = Arrival {
            ns: self.net_ns_id(),
            from: (source, local_port),
            to: (dest.0, dest.1),
            dev: dest.2,
        };
        let meta = narf_net::udp_sock::RxIpMeta {
            ttl: hop_limit as u8,
            tos: options.ext.ipv6_tclass as u8,
            options: Default::default(),
            sum: Default::default(),
        };
        let target = lookup6(&arrival, Some((meta, buf)));
        if let Some(target) = target {
            enqueue6_local(
                &target,
                DgramPacket6 {
                    peer_addr: source,
                    peer_port: local_port,
                    dport: dest.1,
                    scope_id: dest.2,
                    ifindex: local_arrival_ifindex(self.net_ns_id(), &dest.0, dest.2),
                    destination: dest.0,
                    hop_limit,
                    traffic_class: options.ext.ipv6_tclass as u8,
                    payload: buf.to_vec(),
                    gso_size: 0,
                    tstamp_ns: super::rx_tstamp_now_ns(),
                    hwtstamp_ns: None,
                    pkt_len: 0,
                    inet4_rx: None,
                    headers: headers_of(&ipc.headers, &dest.0, &options),
                    sum: UdpSum::Right,
                    dropcount: 0,
                },
                gso,
            );
        } else {
            narf_net::ipv6::mib::datagram_unclaimed(self.net_ns_id());
            if connected == Some(dest) {
                self.set_pending_error(SockError::ConnectionRefused);
            }
        }
        // Through `lo`, which stamps it at once.
        if let Some(req) = tstamp {
            let flow = super::tstamp::LoopbackFlow::V6 {
                src: source,
                sport: local_port,
                dst: dest.0,
                dport: dest.1,
            };
            let frame = super::tstamp::loopback_frame(flow, narf_net::pkt::IP_PROTO_UDP, 0, buf);
            super::tstamp::loopback_xmit_tstamps(&req, &frame);
        }
        SocketOpResult::Ok(buf.len() as u64)
    }

    /// A datagram to an IPv6 multicast group: out the destination scope,
    /// `IPV6_MULTICAST_IF`, the bound device or the first NIC, with the
    /// `IPV6_MULTICAST_HOPS` limit; `ip6_finish_output2` loops a copy back
    /// to local members while `IPV6_MULTICAST_LOOP` is set. lo has no
    /// multicast route, so a group send out lo is unreachable.
    ///
    /// `ipc.oif` and `ipc.source` are the send's IPV6_PKTINFO `ipi6_ifindex`
    /// and `ipi6_addr`: `udpv6_sendmsg` falls back to `mcast_oif` only when the
    /// flow has no oif. avahi names every mDNS packet's interface this way and
    /// never sets IPV6_MULTICAST_IF.
    #[allow(clippy::too_many_arguments)]
    fn inet6_dgram_send_mcast(
        self: &TcbArc<Self>,
        buf: &[u8],
        local: [u8; 16],
        local_port: u16,
        dest: Inet6Peer,
        gso_size: u16,
        ipc: &Ipc6,
        route_src: [u8; 16],
        edt_ns: u64,
    ) -> SocketOpResult {
        let ns = self.net_ns_id();
        let mut options = self.options.lock().clone();
        ipc.apply(&mut options);
        let src_override = ipc.source;
        let egress = if ipc.oif != 0 {
            Some(ipc.oif)
        } else {
            super::sockopt::mc_egress_v6(ns, &options, dest.2)
        };
        let Some(egress) = egress else {
            return SocketOpResult::Err(no_route(ns));
        };
        // lo carries no multicast route: `addrconf_add_mroute` installs
        // ff00::/8 only on a device `addrconf_dev_config` configures, which
        // excludes loopback (`init_loopback`). With lo as the output device
        // `ip6_dst_lookup_flow` finds no route, so the send is -ENETUNREACH,
        // though joining a group on lo succeeds.
        if egress == super::sockopt::LOOPBACK_IFINDEX {
            return SocketOpResult::Err(no_route(ns));
        }
        // `udp_v6_send_skb`'s GSO checks precede `ip6_finish_output2`'s
        // loopback of the group copy.
        let gso = match udp6_gso_send_check(
            buf.len(),
            gso_size,
            dev_mtu_v6(ns, egress),
            options.ext.udp_no_check6_tx,
        ) {
            Ok(g) => g,
            Err(e) => return SocketOpResult::Err(e),
        };
        let hops = options.ext.ipv6_mcast_hops;
        let source = match src_override {
            Some(s) => s,
            None if local == UNSPEC => mc_source_v6(ns, egress, &dest.0, options.ext.ipv6_srcprefs),
            None => local,
        };
        let hears = || super::sockopt::host_joined_v6(ns, egress, &dest.0, &source);
        if options.ext.ipv6_mc_loop && hears() {
            let ends = ((&source, local_port), (&dest.0, dest.1));
            let headers = TxHeaders {
                flow_label: self.label_within_host(&ipc.headers, &options, ends),
                ..ipc.headers.clone()
            };
            let received = match narf_net::ipv6_stack::udp_copy_passes(
                ns,
                egress,
                source,
                dest.0,
                local_port,
                dest.1,
                hops as u8,
                options.ext.ipv6_tclass as u8,
                &headers,
                buf,
            ) {
                Ok(received) => received,
                Err(_) => return SocketOpResult::Err(SockError::PermDenied),
            };
            let targets = if received {
                copies6(&Arrival {
                    ns,
                    from: (source, local_port),
                    to: (dest.0, dest.1),
                    dev: egress,
                })
            } else {
                TcbChunks::new()
            };
            for t in targets {
                enqueue6_local(
                    &t,
                    DgramPacket6 {
                        peer_addr: source,
                        peer_port: local_port,
                        dport: dest.1,
                        scope_id: egress,
                        // `ip6_finish_output2`'s looped copy arrives on the
                        // egress device.
                        ifindex: egress,
                        destination: dest.0,
                        hop_limit: hops,
                        traffic_class: options.ext.ipv6_tclass as u8,
                        payload: buf.to_vec(),
                        gso_size: 0,
                        tstamp_ns: super::rx_tstamp_now_ns(),
                        hwtstamp_ns: None,
                        pkt_len: 0,
                        inet4_rx: None,
                        headers: headers_of(&headers, &dest.0, &options),
                        sum: UdpSum::Right,
                        dropcount: 0,
                    },
                    gso,
                );
            }
        }
        if hops == 0 {
            return SocketOpResult::Ok(buf.len() as u64);
        }
        let sockc = self.send_sockc();
        let tstamp = narf_net::sock_tstamp::TxReq::ip_append(&self.tstamp, &sockc);
        match narf_net::ipv6_stack::send_udp_tstamped(
            ns,
            src_override.or((local != UNSPEC).then_some(local)),
            local_port,
            dest.0,
            dest.1,
            buf,
            egress,
            hops as u8,
            options.ext.ipv6_tclass as u8,
            options.ipv6_mtu_set.then_some(options.ipv6_mtu),
            options.ipv6_mtu_discover,
            options.ipv6_dontfrag,
            &ipc.headers,
            narf_net::ipv6_stack::Udp6TxOpts {
                gso_size,
                no_check6_tx: options.ext.udp_no_check6_tx,
                priority: self.send_priority(),
                edt_ns,
                route_src,
                mark: options.ext.mark,
                uid: self.sk_uid,
                prefs: options.ext.ipv6_srcprefs,
                device_hop_limit: false,
                auto_label: options.ext.ipv6_autoflowlabel.into(),
            },
            tstamp,
        ) {
            Ok(n) => SocketOpResult::Ok(n as u64),
            Err(narf_net::ipv6_stack::Udp6SendError::MessageTooLong) => {
                SocketOpResult::Err(match gso_size {
                    0 => self.ip6_too_long((dest.0, dest.1), egress, &ipc.headers, &options),
                    _ => SockError::MsgSize,
                })
            }
            Err(narf_net::ipv6_stack::Udp6SendError::GsoInvalid) => {
                SocketOpResult::Err(SockError::InvalidArg)
            }
            Err(narf_net::ipv6_stack::Udp6SendError::NeighborPending) => {
                SocketOpResult::Ok(buf.len() as u64)
            }
            Err(narf_net::ipv6_stack::Udp6SendError::NoSourceAddress) => {
                SocketOpResult::Err(SockError::AddrNotAvail)
            }
            Err(narf_net::ipv6_stack::Udp6SendError::Refused(errno)) => {
                SocketOpResult::Err(SockError::from_stack(errno))
            }
            Err(narf_net::ipv6_stack::Udp6SendError::NotPermitted) => {
                SocketOpResult::Err(SockError::PermDenied)
            }
            Err(narf_net::ipv6_stack::Udp6SendError::DeviceFailure) => {
                refused_by_device(&options, buf.len())
            }
            Err(_) => SocketOpResult::Err(SockError::NetUnreach),
        }
    }

    fn inet6_dgram_recv(&self, buf: &mut [u8], flags: u32) -> SocketOpResult {
        // `ipv6_recv_error`.
        if flags & MSG_ERRQUEUE != 0 {
            return self.inet_recv_error(buf);
        }
        if let Some(told) = self.recv_rxpmtu() {
            return told;
        }
        self.udp_record_flow();
        if let Some(e) = self.take_pending_error() {
            return SocketOpResult::Err(e);
        }
        let peek = flags & MSG_PEEK != 0;
        let mut state = self.state.lock();
        while let SocketState::Inet6Dgram { inbox, rmem, .. } = &mut *state {
            let Some(wrong) = udp_rcv::take_wrong(inbox, rmem) else {
                break;
            };
            if inbox.is_empty() {
                self.dgram_readiness.set(0, narf_filesystem::POLL_IN);
            }
            drop(state);
            // `is_udp4`.
            self.dropped_at_the_read(wrong.inet4_rx.is_none());
            state = self.state.lock();
        }
        if let SocketState::Inet6Dgram { inbox, rmem, .. } = &mut *state {
            if let Some(packet) = inbox.front() {
                let (full_len, charge) = (packet.payload.len(), packet.truesize());
                let n = buf.len().min(full_len);
                buf[..n].copy_from_slice(&packet.payload[..n]);
                let peer = Some(make_sockaddr_in6_scoped(
                    packet.peer_addr,
                    packet.peer_port,
                    packet.scope_id,
                ));
                self.stash_inet6_recv_ancillary(super::Inet6RecvAncillary {
                    destination: packet.destination,
                    dport: packet.dport,
                    ifindex: packet.ifindex,
                    hop_limit: packet.hop_limit,
                    traffic_class: packet.traffic_class,
                    gso_size: packet.gso_size,
                    tstamp_ns: packet.tstamp_ns,
                    hwtstamp_ns: packet.hwtstamp_ns,
                    pkt_len: packet.pkt_len,
                    dropcount: packet.dropcount,
                    inet4: packet.inet4_rx,
                    headers: packet.headers.clone(),
                });
                if !peek {
                    // One that came by IPv4 is none of IPv6's (`is_udp4`).
                    match packet.inet4_rx {
                        None => narf_net::ipv6::mib::datagram_read(self.net_ns_id()),
                        Some(_) => narf_net::udp_rx::datagram_read(self.net_ns_id()),
                    }
                    inbox.pop_front();
                    rmem.release(charge);
                    // See `inet_dgram_recv`: emptied under the state lock.
                    if inbox.is_empty() {
                        self.dgram_readiness.set(0, narf_filesystem::POLL_IN);
                    }
                }
                return if n < full_len {
                    SocketOpResult::ReceivedTruncated {
                        copied: n,
                        full_len,
                        peer,
                    }
                } else {
                    SocketOpResult::Received { n, peer }
                };
            }
        }
        if self.sk_shutdown() & inet_dgram::RCV_SHUTDOWN != 0 {
            SocketOpResult::Received { n: 0, peer: None }
        } else {
            SocketOpResult::Err(SockError::WouldBlock)
        }
    }

    /// Drop this socket's binding on close.
    pub(super) fn inet6_dgram_unregister(&self, port: u16) {
        let ns = self.net_ns_id();
        if let Some(map) = INET6_DGRAM_BOUND.lock().as_mut() {
            inet_dgram::unhash(map, ns, port, self);
        }
        inet_port::release(self, port);
    }
}

/// Whether a socket here sends from `(local_ip, local_port)` to
/// `(peer_ip, peer_port)`.
pub(super) fn sends(
    net_ns_id: u64,
    local_ip: [u8; 16],
    local_port: u16,
    peer_ip: [u8; 16],
    peer_port: u16,
    in_ifindex: u32,
) -> bool {
    let found = lookup6(
        &Arrival {
            ns: net_ns_id,
            from: (peer_ip, peer_port),
            to: (local_ip, local_port),
            dev: in_ifindex,
        },
        None,
    );
    // `ip6_sk_accept_pmtu`.
    found.is_some_and(|socket| {
        let pmtudisc = socket.options.lock().ipv6_mtu_discover;
        !matches!(pmtudisc, IPV6_PMTUDISC_INTERFACE | IPV6_PMTUDISC_OMIT)
    })
}

const IPV6_PMTUDISC_INTERFACE: u32 = 4;
const IPV6_PMTUDISC_OMIT: u32 = 5;

/// `__udp6_lib_err`: tell the socket that sent a datagram of an ICMPv6 error
/// about it. With IPV6_RECVERR it is queued for `recvmsg(MSG_ERRQUEUE)`;
/// without, only a connected socket hears of it, and only of a hard error.
/// Either way it is the socket's pending error.
pub(super) fn deliver_icmp_error(e: &narf_net::ipv6_stack::Udp6IcmpError) {
    const PACKET_TOO_BIG: u8 = 2;
    const IPV6_PMTUDISC_DONT: u32 = 0;
    let found = lookup6(
        &Arrival {
            ns: e.net_ns_id,
            from: (e.peer_ip, e.peer_port),
            to: (e.local_ip, e.local_port),
            dev: e.ifindex,
        },
        None,
    );
    let Some(sock) = found else {
        return;
    };
    let (recverr, extensions, pmtudisc) = {
        let options = sock.options.lock();
        (
            options.ipv6_recverr,
            options.ext.ipv6_recverr_rfc4884,
            options.ipv6_mtu_discover,
        )
    };
    let mut hard = e.fatal;
    if e.icmp_type == PACKET_TOO_BIG {
        // `ip6_sk_accept_pmtu`.
        if matches!(pmtudisc, IPV6_PMTUDISC_INTERFACE | IPV6_PMTUDISC_OMIT) {
            return;
        }
        hard = pmtudisc != IPV6_PMTUDISC_DONT;
    }
    let told = recverr || (hard && sock.udp_connected());
    if !told {
        return;
    }
    if recverr {
        sock.push_err_entry(super::ErrQueueEntry::Ext6(super::ExtSockError6 {
            errno: e.errno as u32,
            origin: super::SO_EE_ORIGIN_ICMP6,
            icmp_type: e.icmp_type,
            icmp_code: e.icmp_code,
            info: e.info,
            offender_ip: e.offender_ip,
            name_ip: e.peer_ip,
            name_port: e.peer_port,
            payload: e.payload.clone(),
            data: if extensions {
                e.rx.rfc4884(&e.payload)
            } else {
                [0; 4]
            },
            rx: e.rx,
            headers: narf_net::rx_headers::current(),
        }));
    }
    sock.report_error(e.errno);
}

#[allow(clippy::too_many_arguments)]
pub(super) fn deliver_wire(
    net_ns_id: u64,
    src_ip: [u8; 16],
    src_port: u16,
    dst_ip: [u8; 16],
    dst_port: u16,
    payload: &[u8],
    in_ifindex: u32,
    meta: narf_net::udp_sock::RxIpMeta,
) -> bool {
    let arrival = Arrival {
        ns: net_ns_id,
        from: (src_ip, src_port),
        to: (dst_ip, dst_port),
        dev: in_ifindex,
    };
    let targets = if super::sockopt::is_multicast_v6(&dst_ip) {
        // `ip6_mc_input`: only groups the arrival device joined, and what somebody there
        // wants to hear.
        let hears = || super::sockopt::host_joined_v6(net_ns_id, in_ifindex, &dst_ip, &src_ip);
        if in_ifindex != 0 && !hears() {
            return false;
        }
        let mut targets = copies6(&arrival);
        if meta.sum == UdpSum::Missing {
            // `__udp6_lib_mcast_deliver`: the others do not count it either.
            targets.retain(|target| target.options.lock().ext.udp_no_check6_rx);
        }
        targets
    } else {
        TcbChunks::from_iter(lookup6(&arrival, Some((meta, payload))))
    };
    for target in &targets {
        target.udp_save_rxhash();
        enqueue6(
            target,
            DgramPacket6 {
                peer_addr: src_ip,
                peer_port: src_port,
                dport: dst_port,
                // `ipv6_iface_scope_id`.
                scope_id: if inet6_is_link_local(&src_ip) {
                    in_ifindex
                } else {
                    0
                },
                ifindex: in_ifindex,
                destination: dst_ip,
                hop_limit: i32::from(meta.ttl),
                traffic_class: meta.tos,
                payload: payload.to_vec(),
                gso_size: 0,
                tstamp_ns: super::rx_tstamp_now_ns(),
                hwtstamp_ns: narf_net::sock_tstamp::current_rx_hwtstamp(),
                // Ethernet + IPv6 + UDP headers and the payload.
                pkt_len: (14 + 40 + 8 + payload.len()) as u32,
                inet4_rx: None,
                headers: narf_net::rx_headers::current(),
                sum: meta.sum,
                dropcount: 0,
            },
        );
    }
    // Consumed even where a full receive buffer dropped it.
    !targets.is_empty()
}

pub(super) fn snapshot_in(net_ns_id: u64) -> Vec<super::Udp6SocketSnapshot> {
    udp_diag::all_of(net_ns_id, bound_from)
        .iter()
        .filter_map(|socket| snapshot_of(socket))
        .collect()
}

/// The next few bound sockets of namespace `net_ns_id` behind `from`.
pub(super) fn bound_from(net_ns_id: u64, from: UserUdpPlace) -> udp_diag::Bound {
    let bound = INET6_DGRAM_BOUND.lock();
    bound
        .as_ref()
        .map_or_else(Vec::new, |map| udp_diag::next_of(map, net_ns_id, from))
}

/// The row of `socket`, unless it has been closed.
pub(super) fn snapshot_of(socket: &SocketFile) -> Option<super::Udp6SocketSnapshot> {
    let uid = socket.sk_uid;
    let v6only = socket.options.lock().ipv6_v6only;
    let state = socket.state.lock();
    let SocketState::Inet6Dgram {
        local_addr,
        local_port,
        rmem,
        peer,
        ..
    } = &*state
    else {
        return None;
    };
    let (remote_addr, remote_port) = peer
        .map(|(addr, port, _)| (addr, port))
        .unwrap_or(([0; 16], 0));
    Some(super::Udp6SocketSnapshot {
        local_addr: *local_addr,
        local_port: *local_port,
        remote_addr,
        remote_port,
        state_code: if peer.is_some() { 0x01 } else { 0x07 },
        tx_queue: 0,
        rx_queue: rmem.bytes().min(u32::MAX as usize) as u32,
        uid,
        inode: socket.inode.ino,
        drops: socket.drops(),
        v6only,
    })
}
