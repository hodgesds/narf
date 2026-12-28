// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! AF_INET6 `SOCK_DGRAM` compatibility state.
//!
//! This module owns native 128-bit bind/connect/demux state. It intentionally
//! does not encode IPv4-mapped addresses as IPv4 entries: `IPV6_V6ONLY` and
//! dual-stack wildcard arbitration are policy layered over this table.

use super::*;
use narf_net::ipv6::route::{Flow6, NextHop};
use narf_net::netlink_diag::UserUdpPlace;

const UNSPEC: [u8; 16] = [0; 16];
const LOOPBACK: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
const DGRAM_TRUESIZE_OVERHEAD: usize = 576;

pub(super) fn mapped_v4(addr: &[u8; 16]) -> Option<[u8; 4]> {
    if addr[..10] == [0; 10] && addr[10..12] == [0xff, 0xff] {
        Some([addr[12], addr[13], addr[14], addr[15]])
    } else {
        None
    }
}

type Inet6DgramMap = BTreeMap<(u64, u16), Vec<Arc<SocketFile>>>;
pub(super) static INET6_DGRAM_BOUND: IrqSafeSpinLock<Option<Inet6DgramMap>> =
    IrqSafeSpinLock::new(None);

type Inet6Peer = ([u8; 16], u16, u32);

fn state_view(sock: &SocketFile) -> Option<([u8; 16], u32, Option<Inet6Peer>)> {
    match &*sock.state.lock() {
        SocketState::Inet6Dgram {
            local_addr,
            local_scope_id,
            peer,
            ..
        } => Some((*local_addr, *local_scope_id, *peer)),
        _ => None,
    }
}

fn conflicts(map: &Inet6DgramMap, ns: u64, port: u16, addr: [u8; 16], me: &SocketFile) -> bool {
    let (my_reuseaddr, my_reuseport, my_uid) = {
        let o = me.options.lock();
        (o.reuseaddr, o.reuseport, me.local_cred.lock().uid)
    };
    map.get(&(ns, port)).is_some_and(|socks| {
        socks.iter().any(|other| {
            if core::ptr::eq(Arc::as_ptr(other), me) {
                return false;
            }
            let Some((other_addr, _, _)) = state_view(other) else {
                return false;
            };
            let o = other.options.lock();
            if o.reuseaddr && my_reuseaddr {
                return false;
            }
            let overlap = addr == UNSPEC || other_addr == UNSPEC || addr == other_addr;
            overlap && !(o.reuseport && my_reuseport && other.local_cred.lock().uid == my_uid)
        })
    })
}

/// Pick a port of `ns`'s `ip_local_port_range` that no socket conflicts on, of
/// either family, and reserve it for `me` at `addr`.
fn alloc_port(
    map: &Inet6DgramMap,
    ns: u64,
    me: &Arc<SocketFile>,
    addr: inet_port::BindAddr,
) -> Option<u16> {
    inet_port::pick_and_reserve(me, addr, |port| conflicts(map, ns, port, UNSPEC, me))
}

fn lookup(
    map: &Inet6DgramMap,
    ns: u64,
    src: [u8; 16],
    sport: u16,
    dst: [u8; 16],
    dport: u16,
    dif: u32,
) -> Option<Arc<SocketFile>> {
    let socks = map.get(&(ns, dport))?;
    for wanted in [dst, UNSPEC] {
        if let Some(found) = socks.iter().find(|sock| {
            let (bound_dev, v6only) = {
                let options = sock.options.lock();
                (options.bindtodevice_index, options.ipv6_v6only)
            };
            (bound_dev == 0 || dif == 0 || bound_dev == dif)
                && !(mapped_v4(&dst).is_some() && v6only)
                && state_view(sock).is_some_and(|(local, scope, peer)| {
                    local == wanted
                        && (scope == 0 || dif == 0 || scope == dif)
                        && peer.is_none_or(|p| {
                            p.0 == src && p.1 == sport && (p.2 == 0 || dif == 0 || p.2 == dif)
                        })
                })
        }) {
            return Some(found.clone());
        }
        if wanted == UNSPEC {
            break;
        }
    }
    None
}

/// Every socket on `port` that takes a copy of a multicast from
/// `src:sport` to `group` on device `dif` — `__udp_v6_is_mcast_sock` +
/// `inet6_mc_check`.
fn mcast_targets(
    map: &Inet6DgramMap,
    ns: u64,
    src: [u8; 16],
    sport: u16,
    group: [u8; 16],
    port: u16,
    dif: u32,
) -> Vec<Arc<SocketFile>> {
    let Some(socks) = map.get(&(ns, port)) else {
        return Vec::new();
    };
    socks
        .iter()
        .filter(|sock| {
            let bound_dev = sock.options.lock().bindtodevice_index;
            (bound_dev == 0 || bound_dev == dif)
                && state_view(sock).is_some_and(|(local, _, peer)| {
                    (local == UNSPEC || local == group)
                        && peer.is_none_or(|p| p.0 == src && p.1 == sport)
                })
                && super::sockopt::inet6_mc_check(sock, &group, &src)
        })
        .cloned()
        .collect()
}

/// Queue `pkt` on `target` unless its receive buffer is full or there is no
/// memory for it. As [`inet_dgram`]'s, that takes one datagram at least.
fn enqueue6(target: &SocketFile, pkt: DgramPacket6) {
    let rcvbuf = target.options.lock().rcvbuf as usize;
    let mut state = target.state.lock();
    if let SocketState::Inet6Dgram { inbox, rmem, .. } = &mut *state {
        let charge = pkt.payload.len() + DGRAM_TRUESIZE_OVERHEAD;
        if rmem.queue(charge, rcvbuf) {
            inbox.push_back(pkt);
            drop(state);
            target.dgram_readiness.set(narf_filesystem::POLL_IN, 0);
            target.dgram_readiness.notify(narf_filesystem::POLL_IN);
        }
    }
}

/// [`enqueue6`] for a datagram this host sent to itself: a GSO send
/// (`gso`, payload > gso_size) reaches a `UDP_GRO` socket whole, marked with
/// its segment size, and any other socket as the batched datagrams
/// (`udp_unexpected_gso` -> `udp_rcv_segment`). See `inet_dgram::enqueue_local`.
fn enqueue6_local(target: &SocketFile, pkt: DgramPacket6, gso: Option<u16>) {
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
    for chunk in narf_net::udp_gso::segment_payload(&pkt.payload, usize::from(gso)) {
        enqueue6(
            target,
            DgramPacket6 {
                peer_addr: pkt.peer_addr,
                peer_port: pkt.peer_port,
                scope_id: pkt.scope_id,
                ifindex: pkt.ifindex,
                destination: pkt.destination,
                hop_limit: pkt.hop_limit,
                traffic_class: pkt.traffic_class,
                payload: chunk.to_vec(),
                gso_size: 0,
                tstamp_ns: pkt.tstamp_ns,
                hwtstamp_ns: pkt.hwtstamp_ns,
                pkt_len: pkt.pkt_len,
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
fn dev_mtu_v6(ns: u64, ifindex: u32) -> u32 {
    let lo_default = || narf_net::iface::lookup_in(ns, "lo").map_or(64 * 1024, |lo| lo.mtu);
    if ifindex == super::sockopt::LOOPBACK_IFINDEX {
        return lo_default();
    }
    super::sockopt::ifindex_name(ns, ifindex)
        .and_then(|name| narf_net::iface::lookup_in(ns, &name))
        .map_or_else(lo_default, |i| narf_net::ipv6::conf::mtu(&i))
}

/// The address a multicast leaving device `ifindex` carries: ::1 out lo,
/// else the device's first (link-local preferred) address.
fn mc_source_v6(ns: u64, ifindex: u32) -> [u8; 16] {
    if ifindex == super::sockopt::LOOPBACK_IFINDEX {
        return LOOPBACK;
    }
    let Some(name) = super::sockopt::ifindex_name(ns, ifindex) else {
        return UNSPEC;
    };
    let addrs: Vec<_> = narf_net::ipv6::addrs::list_all_in(ns)
        .into_iter()
        .filter(|a| a.iface == name)
        .collect();
    addrs
        .iter()
        .find(|a| a.addr[0] == 0xfe && a.addr[1] & 0xc0 == 0x80)
        .or_else(|| addrs.first())
        .map_or(UNSPEC, |a| a.addr)
}

fn v4_mapped(v4: u32) -> [u8; 16] {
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
        Ok(NextHop::Unreachable) | Err(None) => Err(SockError::NetUnreach),
        Err(Some(errno)) => Err(SockError::from_stack(errno)),
    }
}

fn select_source_v6(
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
            return Err(SockError::NetUnreach);
        }
        iface
    };
    let src = narf_net::ipv6::addrs::source_for(ns, &iface, &dst).ok_or(SockError::NetUnreach)?;
    let src_scope =
        if narf_net::ipv6::addrs::scope_of(&src) == narf_net::ipv6::addrs::AddrScope::LinkLocal {
            narf_net::iface::ifindex_of(&iface).unwrap_or(0)
        } else {
            0
        };
    Ok((src, src_scope))
}

/// Whether this host has `dest` as an anycast address (`ipv6_chk_acast_addr_src`), and the
/// source of its own that packets for it get, if it has one.
fn own_anycast(ns: u64, dest: &Inet6Peer, bound_dev: u32) -> Option<Option<[u8; 16]>> {
    if !narf_net::ipv6::anycast::is_any_held() {
        return None;
    }
    let dev = if dest.2 != 0 { dest.2 } else { bound_dev };
    let dev = super::sockopt::ifindex_name(ns, dev).unwrap_or_else(|| String::from("lo"));
    narf_net::ipv6::anycast::is_for(ns, &dev, &dest.0)
        .then(|| narf_net::ipv6::addrs::source_for(ns, &dev, &dest.0))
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
            ..Flow6::default()
        }
    }

    pub(super) fn dispatch_inet6_dgram(self: &Arc<Self>, op: SocketOp<'_>) -> SocketOpResult {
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
            _ => false,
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
            inbox: VecDeque::new(),
            peer: None,
            addr_locked: addr != UNSPEC,
            port_locked,
            rmem: UdpRmem::new(self.net_ns_id(), self.memcg.lock().clone(), true),
        };
    }

    /// Autobind a socket without a port to an ephemeral one, at the address
    /// that it has (`inet_autobind`).
    fn inet6_dgram_autobind(self: &Arc<Self>, map: &mut Inet6DgramMap) -> Result<(), SockError> {
        let (addr, scope_id) = match &*self.state.lock() {
            SocketState::Inet6Dgram { local_port, .. } if *local_port != 0 => return Ok(()),
            SocketState::Inet6Dgram {
                local_addr,
                local_scope_id,
                ..
            } => (*local_addr, *local_scope_id),
            _ => (UNSPEC, 0),
        };
        let v6only = self.options.lock().ipv6_v6only;
        let bind_addr = inet_port::BindAddr::V6 { addr, v6only };
        let port =
            alloc_port(map, self.net_ns_id(), self, bind_addr).ok_or(SockError::WouldBlock)?;
        self.install_inet6_binding(addr, port, scope_id, false);
        map.entry((self.net_ns_id(), port))
            .or_default()
            .insert(0, self.clone());
        Ok(())
    }

    /// The scope of the address `ip` for a bind, or why this host cannot bind
    /// it (`__inet6_bind`).
    fn inet6_bind_scope(&self, ip: &[u8; 16], scope_id: u32) -> Result<u32, SockError> {
        let bound_dev = self.options.lock().bindtodevice_index;
        let link_local =
            narf_net::ipv6::addrs::scope_of(ip) == narf_net::ipv6::addrs::AddrScope::LinkLocal;
        let effective_scope = if scope_id != 0 { scope_id } else { bound_dev };
        if link_local && effective_scope == 0 {
            return Err(SockError::InvalidArg);
        }
        if effective_scope != 0
            && !narf_net::iface::snapshot_all_in(self.net_ns_id())
                .iter()
                .any(|entry| narf_net::iface::ifindex_of(&entry.name) == Some(effective_scope))
        {
            return Err(SockError::NoDevice);
        }
        let bindable = match mapped_v4(ip) {
            Some(v4) => inet4_bindable(self.net_ns_id(), u32::from_be_bytes(v4), false),
            None => {
                *ip == UNSPEC
                    || narf_net::ipv6::addrs::is_loopback_in(self.net_ns_id(), ip)
                    || narf_net::ipv6::addrs::is_local_in(self.net_ns_id(), ip)
            }
        };
        if !bindable {
            return Err(SockError::AddrNotAvail);
        }
        Ok(effective_scope)
    }

    fn inet6_dgram_bind(self: &Arc<Self>, addr: &SockAddr) -> SocketOpResult {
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
        let effective_scope = match scope {
            Ok(scope) => scope,
            Err(e) => return SocketOpResult::Err(e),
        };
        let bind_addr = inet_port::BindAddr::V6 { addr: ip, v6only };
        let port = if requested_port == 0 {
            match alloc_port(map, ns, self, bind_addr) {
                Some(p) => p,
                None => return SocketOpResult::Err(SockError::AddrInUse),
            }
        } else {
            if conflicts(map, ns, requested_port, ip, self) {
                return SocketOpResult::Err(SockError::AddrInUse);
            }
            if let Err(e) = inet_port::reserve(self, requested_port, bind_addr) {
                return SocketOpResult::Err(e);
            }
            requested_port
        };
        self.install_inet6_binding(ip, port, effective_scope, requested_port != 0);
        if scope_id != 0 {
            self.options.lock().bindtodevice_index = scope_id;
        }
        map.entry((ns, port)).or_default().insert(0, self.clone());
        SocketOpResult::Ok(0)
    }

    fn inet6_dgram_connect(self: &Arc<Self>, addr: &SockAddr) -> SocketOpResult {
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
        if mapped_v4(&peer.0).is_some() && v6only {
            return SocketOpResult::Err(SockError::NetUnreach);
        }
        let ns = self.net_ns_id();
        let (src_addr, src_scope, new_bound_dev) = if let Some(v4) = mapped_v4(&peer.0) {
            let sent = self.udp_flow(&self.options.lock(), 0, 0, peer.1);
            let daddr = u32::from_be_bytes(v4);
            let src_v4 = match inet_dgram::select_source(ns, daddr, bound_dev, &sent) {
                Ok(s) => s,
                Err(e) => return SocketOpResult::Err(e),
            };
            (v4_mapped(src_v4), 0, None)
        } else {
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
            let (src, sport) = match &*self.state.lock() {
                SocketState::Inet6Dgram {
                    local_addr,
                    local_port,
                    addr_locked,
                    ..
                } => (if *addr_locked { *local_addr } else { UNSPEC }, *local_port),
                _ => (UNSPEC, 0),
            };
            let sent = self.udp_flow6(&self.options.lock(), src, sport, peer.1);
            let (s, s_scope) = match select_source_v6(ns, peer.0, peer.2, bound_dev, &sent) {
                Ok(v) => v,
                Err(e) => return SocketOpResult::Err(e),
            };
            (s, s_scope, new_dev)
        };
        if let Some(dev) = new_bound_dev {
            self.options.lock().bindtodevice_index = dev;
        }
        if let SocketState::Inet6Dgram {
            local_addr,
            local_scope_id,
            peer: slot,
            ..
        } = &mut *self.state.lock()
        {
            if *local_addr == UNSPEC {
                *local_addr = src_addr;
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
        // `__ip6_datagram_connect` hands a v4-mapped peer to
        // `__ip4_datagram_connect`, which seeds `inet_id` randomly.
        if mapped_v4(&peer.0).is_some() {
            self.inet_id.store(
                narf_net::ip_output::get_random_u16(),
                core::sync::atomic::Ordering::Relaxed,
            );
        }
        SocketOpResult::Ok(0)
    }

    fn inet6_dgram_disconnect(self: &Arc<Self>) {
        let ns = self.net_ns_id();
        let mut bound = INET6_DGRAM_BOUND.lock();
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
                if !*addr_locked {
                    *local_addr = UNSPEC;
                    *local_scope_id = 0;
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
        if let Some(port) = freed {
            if let Some(map) = bound.as_mut() {
                if let Some(sockets) = map.get_mut(&(ns, port)) {
                    sockets.retain(|socket| !Arc::ptr_eq(socket, self));
                    if sockets.is_empty() {
                        map.remove(&(ns, port));
                    }
                }
            }
            inet_port::release(self, port);
        }
    }

    pub(super) fn inet6_dgram_send(
        self: &Arc<Self>,
        buf: &[u8],
        flags: u32,
        addr: Option<&SockAddr>,
    ) -> SocketOpResult {
        if let Some(result) = self.udp_cork_gate(buf, flags, addr, |sock, combined, dest| {
            sock.inet6_dgram_send(combined, 0, dest)
        }) {
            return result;
        }
        // This send's IPV6_PKTINFO (`ip6_datagram_send_ctl`), taken before
        // any early return so it never outlives the sendmsg that carried it:
        // a nonzero `ipi6_ifindex` is the flow's output device and
        // `ipi6_addr` its source.
        let pktinfo = self.take_send_pktinfo().filter(|pi| pi.v6);
        let cmsg_oif = pktinfo.map_or(0, |pi| pi.ifindex);
        let src_override = pktinfo.and_then(|pi| pi.src_v6());
        {
            let mut guard = INET6_DGRAM_BOUND.lock();
            let map = guard.get_or_insert_with(BTreeMap::new);
            if let Err(e) = self.inet6_dgram_autobind(map) {
                return SocketOpResult::Err(e);
            }
        }
        if buf.len() > 65_527 {
            return SocketOpResult::Err(SockError::MsgSize);
        }
        if flags & MSG_OOB != 0 {
            return SocketOpResult::Err(SockError::NotSupported);
        }
        let (local, local_port, connected, bound_addr) = match &*self.state.lock() {
            SocketState::Inet6Dgram {
                local_addr,
                local_port,
                peer,
                addr_locked,
                ..
            } => (
                *local_addr,
                *local_port,
                *peer,
                // Not one that connect took from the route.
                if *addr_locked { *local_addr } else { UNSPEC },
            ),
            _ => return SocketOpResult::Err(SockError::InvalidArg),
        };
        let route_src = src_override.unwrap_or(bound_addr);
        let dest = match addr {
            Some(a) => match inet6_sockaddr_scoped(a) {
                Ok((_, 0, _)) => return SocketOpResult::Err(SockError::InvalidArg),
                Ok(v) => v,
                Err(e) => return SocketOpResult::Err(e),
            },
            None => match connected {
                Some((_, 0, _)) => return SocketOpResult::Err(SockError::InvalidArg),
                Some(p) => p,
                None => return SocketOpResult::Err(SockError::DestAddrReq),
            },
        };
        // `udp_cmsg_send` (from `udpv6_sendmsg`, or `udp_sendmsg` for a
        // v4-mapped destination): a `UDP_SEGMENT` cmsg overrides the socket's
        // GSO size, a malformed SOL_UDP cmsg is EINVAL.
        let gso_size = match self.udp_send_gso_size() {
            Ok(g) => g,
            Err(e) => return SocketOpResult::Err(e),
        };
        // `SCM_TXTIME` -> `skb->tstamp` EDT, as on the v4 path.
        let edt_ns = match self.take_send_txtime_edt() {
            Ok(e) => e,
            Err(e) => return SocketOpResult::Err(e),
        };
        // `sock_alloc_send_pskb`: a pending error first, then EPIPE.
        if let Some(e) = self.take_pending_error() {
            return SocketOpResult::Err(e);
        }
        if self.sk_shutdown() & inet_dgram::SEND_SHUTDOWN != 0 {
            return SocketOpResult::Err(SockError::Pipe);
        }
        if let Some(v4) = mapped_v4(&dest.0) {
            let options = self.options.lock().clone();
            if options.ipv6_v6only {
                return SocketOpResult::Err(SockError::NetUnreach);
            }
            let udp_options = narf_net::udp_sock::UdpOptions {
                broadcast: options.broadcast,
                bind_to_device: options.bindtodevice_index,
                ip_ttl: options.ip_ttl.min(255) as u8,
                ip_tos: options.ip_tos.min(255) as u8,
                ip_pmtudisc: options.ext.ip_pmtudisc,
                // A v4-mapped bind pins the IPv4 source just as AF_INET
                // does. Wildcard binds still use the route's primary.
                ip_src_override: mapped_v4(&local).filter(|source| *source != [0; 4]),
                sndbuf: narf_net::udp_sock::UDP_MAX_PAYLOAD,
                // `udp_sendmsg` checks `sk_no_check_tx` (SO_NO_CHECK), not
                // UDP_NO_CHECK6_TX, for a v4-mapped destination.
                gso_size,
                no_check_tx: options.ext.no_check,
                edt_ns,
                mark: options.ext.mark,
                uid: self.sk_uid,
                ..Default::default()
            };
            let destination = narf_net::udp_sock::SocketAddrV4::new(v4, dest.1);
            // Any connected AF_INET6 socket has a nonzero `inet_daddr` (the
            // mapped peer, or LOOPBACK4_IPV6 for a native one), so
            // `ip_select_ident_segs` takes `inet_id`.
            let inet_id = connected.map(|_| &self.inet_id);
            return match narf_net::udp_sock::udp_send_from(
                self.net_ns_id(),
                local_port,
                destination,
                buf,
                &udp_options,
                inet_id,
            ) {
                Ok(n) => SocketOpResult::Ok(n as u64),
                Err(narf_net::udp_sock::UdpError::MsgTooLong)
                | Err(narf_net::udp_sock::UdpError::LocalMsgSize { .. }) => {
                    SocketOpResult::Err(SockError::MsgSize)
                }
                Err(narf_net::udp_sock::UdpError::NoBroadcastPermission) => {
                    SocketOpResult::Err(SockError::Access)
                }
                Err(narf_net::udp_sock::UdpError::NetworkUnreachable) => {
                    SocketOpResult::Ok(buf.len() as u64)
                }
                Err(narf_net::udp_sock::UdpError::GsoInvalid) => {
                    SocketOpResult::Err(SockError::InvalidArg)
                }
                Err(narf_net::udp_sock::UdpError::NotPermitted) => {
                    SocketOpResult::Err(SockError::PermDenied)
                }
                Err(_) => SocketOpResult::Err(SockError::NetUnreach),
            };
        }
        if cmsg_oif != 0 {
            // `ip6_datagram_send_ctl`: the flow's oif so far is the scope id
            // or the bound device; an `ipi6_ifindex` naming another device is
            // EINVAL, one naming no device ENODEV.
            let bound = self.options.lock().bindtodevice_index;
            let prior = if dest.2 != 0 { dest.2 } else { bound };
            if prior != 0 && prior != cmsg_oif {
                return SocketOpResult::Err(SockError::InvalidArg);
            }
            if !super::sockopt::ifindex_exists(self.net_ns_id(), cmsg_oif) {
                return SocketOpResult::Err(SockError::NoDevice);
            }
        }
        if super::sockopt::is_multicast_v6(&dest.0) {
            return self.inet6_dgram_send_mcast(
                buf,
                local,
                local_port,
                dest,
                gso_size,
                cmsg_oif,
                src_override,
                route_src,
                edt_ns,
            );
        }
        let options = self.options.lock().clone();
        let hop_limit = options.ipv6_unicast_hops;
        // One that this host shares with others is no source.
        let shared = own_anycast(self.net_ns_id(), &dest, options.bindtodevice_index);
        let is_local = dest.0 == LOOPBACK
            || shared.is_some()
            || narf_net::ipv6::addrs::is_local_in(self.net_ns_id(), &dest.0);
        // `ip6_setup_cork` → `sock_tx_timestamp`, and the key
        // `__ip6_append_data` takes.
        let sockc = self.send_sockc();
        let tstamp = narf_net::sock_tstamp::TxReq::ip_append(&self.tstamp, &sockc);
        if !is_local {
            let bound_ifindex = if cmsg_oif != 0 {
                cmsg_oif
            } else if dest.2 != 0 {
                dest.2
            } else {
                options.bindtodevice_index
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
                narf_net::ipv6_stack::Udp6TxOpts {
                    gso_size,
                    no_check6_tx: options.ext.udp_no_check6_tx,
                    // `ipc6.sockc.priority` (`ipcm6_init_sk`, the cmsg).
                    priority: self.send_priority(),
                    edt_ns,
                    route_src,
                    mark: options.ext.mark,
                    uid: self.sk_uid,
                    device_hop_limit: hop_limit < 0,
                },
                tstamp.clone(),
            );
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
                    SocketOpResult::Err(SockError::MsgSize)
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
                Err(_) => SocketOpResult::Err(SockError::NetUnreach),
            };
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
        let received = match narf_net::ipv6_stack::udp_passes_loopback(
            self.net_ns_id(),
            source,
            dest.0,
            local_port,
            dest.1,
            hop_limit as u8,
            options.ext.ipv6_tclass as u8,
            buf,
        ) {
            Ok(received) => received,
            Err(_) => return SocketOpResult::Err(SockError::PermDenied),
        };
        // A rule that drops it on its way in does not tell the sender.
        if !received {
            return SocketOpResult::Ok(buf.len() as u64);
        }
        let target = {
            let guard = INET6_DGRAM_BOUND.lock();
            guard.as_ref().and_then(|m| {
                lookup(
                    m,
                    self.net_ns_id(),
                    source,
                    local_port,
                    dest.0,
                    dest.1,
                    dest.2,
                )
            })
        };
        if let Some(target) = target {
            enqueue6_local(
                &target,
                DgramPacket6 {
                    peer_addr: source,
                    peer_port: local_port,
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
                },
                gso,
            );
        } else if connected == Some(dest) {
            self.set_pending_error(SockError::ConnectionRefused);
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
    /// `cmsg_oif` and `src_override` are the send's IPV6_PKTINFO
    /// `ipi6_ifindex` and `ipi6_addr`: `udpv6_sendmsg` falls back to
    /// `mcast_oif` only when the flow has no oif. avahi names every mDNS
    /// packet's interface this way and never sets IPV6_MULTICAST_IF.
    #[allow(clippy::too_many_arguments)]
    fn inet6_dgram_send_mcast(
        self: &Arc<Self>,
        buf: &[u8],
        local: [u8; 16],
        local_port: u16,
        dest: Inet6Peer,
        gso_size: u16,
        cmsg_oif: u32,
        src_override: Option<[u8; 16]>,
        route_src: [u8; 16],
        edt_ns: u64,
    ) -> SocketOpResult {
        let ns = self.net_ns_id();
        let options = self.options.lock().clone();
        let egress = if cmsg_oif != 0 {
            Some(cmsg_oif)
        } else {
            super::sockopt::mc_egress_v6(ns, &options, dest.2)
        };
        let Some(egress) = egress else {
            return SocketOpResult::Err(SockError::NetUnreach);
        };
        // lo carries no multicast route: `addrconf_add_mroute` installs
        // ff00::/8 only on a device `addrconf_dev_config` configures, which
        // excludes loopback (`init_loopback`). With lo as the output device
        // `ip6_dst_lookup_flow` finds no route, so the send is -ENETUNREACH,
        // though joining a group on lo succeeds.
        if egress == super::sockopt::LOOPBACK_IFINDEX {
            return SocketOpResult::Err(SockError::NetUnreach);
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
            None if local == UNSPEC => mc_source_v6(ns, egress),
            None => local,
        };
        let hears = || super::sockopt::host_joined_v6(ns, egress, &dest.0, &source);
        if options.ext.ipv6_mc_loop && hears() {
            let received = match narf_net::ipv6_stack::udp_copy_passes(
                ns,
                egress,
                source,
                dest.0,
                local_port,
                dest.1,
                hops as u8,
                options.ext.ipv6_tclass as u8,
                buf,
            ) {
                Ok(received) => received,
                Err(_) => return SocketOpResult::Err(SockError::PermDenied),
            };
            let targets = if received {
                let guard = INET6_DGRAM_BOUND.lock();
                guard
                    .as_ref()
                    .map(|m| mcast_targets(m, ns, source, local_port, dest.0, dest.1, egress))
                    .unwrap_or_default()
            } else {
                Default::default()
            };
            for t in targets {
                enqueue6_local(
                    &t,
                    DgramPacket6 {
                        peer_addr: source,
                        peer_port: local_port,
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
            narf_net::ipv6_stack::Udp6TxOpts {
                gso_size,
                no_check6_tx: options.ext.udp_no_check6_tx,
                priority: self.send_priority(),
                edt_ns,
                route_src,
                mark: options.ext.mark,
                uid: self.sk_uid,
                device_hop_limit: false,
            },
            tstamp,
        ) {
            Ok(n) => SocketOpResult::Ok(n as u64),
            Err(narf_net::ipv6_stack::Udp6SendError::MessageTooLong) => {
                SocketOpResult::Err(SockError::MsgSize)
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
            Err(_) => SocketOpResult::Err(SockError::NetUnreach),
        }
    }

    fn inet6_dgram_recv(&self, buf: &mut [u8], flags: u32) -> SocketOpResult {
        // `ipv6_recv_error`.
        if flags & MSG_ERRQUEUE != 0 {
            return self.inet_recv_error(buf);
        }
        self.udp_record_flow();
        if let Some(e) = self.take_pending_error() {
            return SocketOpResult::Err(e);
        }
        let peek = flags & MSG_PEEK != 0;
        let mut state = self.state.lock();
        if let SocketState::Inet6Dgram { inbox, rmem, .. } = &mut *state {
            if let Some(packet) = inbox.front() {
                let full_len = packet.payload.len();
                let n = buf.len().min(full_len);
                buf[..n].copy_from_slice(&packet.payload[..n]);
                let peer = Some(make_sockaddr_in6_scoped(
                    packet.peer_addr,
                    packet.peer_port,
                    packet.scope_id,
                ));
                self.stash_inet6_recv_ancillary(super::Inet6RecvAncillary {
                    destination: packet.destination,
                    ifindex: packet.ifindex,
                    hop_limit: packet.hop_limit,
                    traffic_class: packet.traffic_class,
                    gso_size: packet.gso_size,
                    tstamp_ns: packet.tstamp_ns,
                    hwtstamp_ns: packet.hwtstamp_ns,
                    pkt_len: packet.pkt_len,
                });
                if !peek {
                    inbox.pop_front();
                    rmem.release(full_len + DGRAM_TRUESIZE_OVERHEAD);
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

    pub(super) fn inet6_dgram_unregister(&self, port: u16) {
        let ns = self.net_ns_id();
        if let Some(map) = INET6_DGRAM_BOUND.lock().as_mut() {
            if let Some(socks) = map.get_mut(&(ns, port)) {
                socks.retain(|s| !core::ptr::eq(Arc::as_ptr(s), self));
                if socks.is_empty() {
                    map.remove(&(ns, port));
                }
            }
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
    let found = {
        let guard = INET6_DGRAM_BOUND.lock();
        guard.as_ref().and_then(|map| {
            lookup(
                map, net_ns_id, peer_ip, peer_port, local_ip, local_port, in_ifindex,
            )
        })
    };
    found.is_some()
}

/// `__udp6_lib_err`: tell the socket that sent a datagram of an ICMPv6 error
/// about it. With IPV6_RECVERR it is queued for `recvmsg(MSG_ERRQUEUE)`;
/// without, only a connected socket hears of it, and only of a hard error.
/// Either way it is the socket's pending error.
pub(super) fn deliver_icmp_error(e: &narf_net::ipv6_stack::Udp6IcmpError) {
    const PACKET_TOO_BIG: u8 = 2;
    const IPV6_PMTUDISC_DONT: u32 = 0;
    const IPV6_PMTUDISC_INTERFACE: u32 = 4;
    const IPV6_PMTUDISC_OMIT: u32 = 5;
    let found = {
        let guard = INET6_DGRAM_BOUND.lock();
        guard.as_ref().and_then(|map| {
            lookup(
                map,
                e.net_ns_id,
                e.peer_ip,
                e.peer_port,
                e.local_ip,
                e.local_port,
                e.ifindex,
            )
        })
    };
    let Some(sock) = found else {
        return;
    };
    let (recverr, pmtudisc) = {
        let options = sock.options.lock();
        (options.ipv6_recverr, options.ipv6_mtu_discover)
    };
    let mut hard = e.fatal;
    if e.icmp_type == PACKET_TOO_BIG {
        // `ip6_sk_accept_pmtu`.
        if matches!(pmtudisc, IPV6_PMTUDISC_INTERFACE | IPV6_PMTUDISC_OMIT) {
            return;
        }
        hard = pmtudisc != IPV6_PMTUDISC_DONT;
    }
    let connected = state_view(&sock).is_some_and(|(_, _, peer)| peer.is_some());
    let told = recverr || (hard && connected);
    if !told {
        return;
    }
    if recverr {
        sock.push_err_entry(super::ErrQueueEntry::Ext6(super::ExtSockError6 {
            errno: e.errno as u32,
            icmp_type: e.icmp_type,
            icmp_code: e.icmp_code,
            info: e.info,
            ifindex: e.ifindex,
            offender_ip: e.offender_ip,
            name_ip: e.peer_ip,
            name_port: e.peer_port,
            payload: e.payload.clone(),
        }));
    }
    sock.set_pending_error(SockError::Stack(e.errno));
    sock.dgram_readiness.notify(narf_filesystem::POLL_ERR);
    narf_net::readiness::notify(0);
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
    if super::sockopt::is_multicast_v6(&dst_ip) {
        // `ip6_mc_input`: only groups the arrival device joined, and what somebody there
        // wants to hear.
        let hears = || super::sockopt::host_joined_v6(net_ns_id, in_ifindex, &dst_ip, &src_ip);
        if in_ifindex != 0 && !hears() {
            return false;
        }
        let targets = {
            let guard = INET6_DGRAM_BOUND.lock();
            guard
                .as_ref()
                .map(|m| {
                    mcast_targets(m, net_ns_id, src_ip, src_port, dst_ip, dst_port, in_ifindex)
                })
                .unwrap_or_default()
        };
        for t in &targets {
            t.udp_save_rxhash();
            enqueue6(
                t,
                DgramPacket6 {
                    peer_addr: src_ip,
                    peer_port: src_port,
                    scope_id: in_ifindex,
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
                },
            );
        }
        return !targets.is_empty();
    }
    let target = {
        let guard = INET6_DGRAM_BOUND.lock();
        guard.as_ref().and_then(|map| {
            lookup(
                map, net_ns_id, src_ip, src_port, dst_ip, dst_port, in_ifindex,
            )
        })
    };
    let Some(target) = target else {
        return false;
    };
    target.udp_save_rxhash();
    let mut state = target.state.lock();
    let SocketState::Inet6Dgram { inbox, rmem, .. } = &mut *state else {
        return false;
    };
    let charge = payload.len() + DGRAM_TRUESIZE_OVERHEAD;
    let rcvbuf = target.options.lock().rcvbuf as usize;
    if !rmem.queue(charge, rcvbuf) {
        return true;
    }
    inbox.push_back(DgramPacket6 {
        peer_addr: src_ip,
        peer_port: src_port,
        scope_id: in_ifindex,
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
    });
    target.dgram_readiness.set(narf_filesystem::POLL_IN, 0);
    target.dgram_readiness.notify(narf_filesystem::POLL_IN);
    true
}

#[allow(clippy::too_many_arguments)]
pub(super) fn deliver_wire_v4_mapped(
    net_ns_id: u64,
    src_ip: [u8; 4],
    src_port: u16,
    dst_ip: [u8; 4],
    dst_port: u16,
    payload: &[u8],
    in_ifindex: u32,
    meta: narf_net::udp_sock::RxIpMeta,
) -> bool {
    let mut src = [0u8; 16];
    let mut dst = [0u8; 16];
    src[10..12].copy_from_slice(&[0xff, 0xff]);
    dst[10..12].copy_from_slice(&[0xff, 0xff]);
    src[12..].copy_from_slice(&src_ip);
    dst[12..].copy_from_slice(&dst_ip);
    // A v4-mapped datagram's IPV6_HOPLIMIT/IPV6_TCLASS are the IPv4
    // TTL/TOS (`ip6_datagram_recv_{common,specific}_ctl`).
    deliver_wire(
        net_ns_id, src, src_port, dst, dst_port, payload, in_ifindex, meta,
    )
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
    })
}
