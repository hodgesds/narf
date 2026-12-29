// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! AF_INET `SOCK_DGRAM` (UDP) for userspace sockets.
//!
//! Every errno below is traced to the Linux implementation, cited by file
//! and function:
//!
//! - `net/ipv4/af_inet.c` — `__inet_bind`, `inet_dgram_connect`,
//!   `inet_autobind`, `inet_send_prepare`, `inet_shutdown`, `inet_getname`.
//! - `net/ipv4/datagram.c` — `__ip4_datagram_connect`.
//! - `net/ipv4/udp.c` — `udp_lib_lport_inuse`, `udp_lib_get_port`,
//!   `compute_score`, `__udp4_lib_lookup`, `udp_sendmsg`, `udp_recvmsg`,
//!   `__skb_recv_udp`, `__udp_enqueue_schedule_skb`, `__udp_disconnect`,
//!   `__udp4_lib_err`.
//! - `net/ipv4/ip_output.c` — `__ip_append_data` (the 65507-byte limit).
//! - `net/core/datagram.c` — `__skb_wait_for_more_packets`, `datagram_poll`.
//! - `net/core/sock.c` — `sock_alloc_send_pskb` (EPIPE after `SHUT_WR`).
//!
//! Lock order: [`INET_DGRAM_BOUND`] → a socket's `state` → its `options` /
//! `local_cred` / `pending_error`. Receive-side socket lookup reads OTHER
//! sockets' state while holding the table lock, so nothing may take the table
//! lock while holding a socket's `state`. Which sockets may share a port is for
//! `inet_port` to say.

use super::send_ctl::{HeaderOptions, Ipc4};
use super::udp_demux::{copies4, lookup4, Arrival, BindView, DgramMap};
use super::*;
use narf_net::ip_options::RxOptions;
use narf_net::netlink_diag::UserUdpPlace;
use narf_net::route::SocketFlow;
use narf_net::udp_rx::{Filtered, UdpSum};

/// `sk_shutdown` bits (`include/net/sock.h`: `RCV_SHUTDOWN`, `SEND_SHUTDOWN`).
pub(crate) const RCV_SHUTDOWN: u8 = 1;
pub(crate) const SEND_SHUTDOWN: u8 = 2;
const SHUTDOWN_MASK: u8 = RCV_SHUTDOWN | SEND_SHUTDOWN;

/// `MSG_ERRQUEUE` (`include/linux/socket.h`).
pub const MSG_ERRQUEUE: u32 = 0x2000;
const AF_UNSPEC: u16 = 0;
const INADDR_ANY: u32 = 0;
const INADDR_LOOPBACK: u32 = 0x7F00_0001;

/// `sizeof(struct sockaddr_in) - sizeof(sa_family_t)`: the address body every
/// AF_INET bind / connect / sendto must supply at least.
pub const SOCKADDR_IN_BODY_LEN: usize = 14;

/// Charge per queued datagram on top of its payload, standing in for the
/// `sk_buff` + `skb_shared_info` part of `skb->truesize` that Linux counts
/// against `SO_RCVBUF`. An approximation — the exact figure depends on the
/// kernel config — but it keeps a flood of tiny datagrams bounded the same
/// way.
pub(super) const DGRAM_TRUESIZE_OVERHEAD: usize = 576;

/// The AF_INET datagram binding table. See the module docs for lock order.
pub(super) static INET_DGRAM_BOUND: IrqSafeSpinLock<Option<DgramMap>> = IrqSafeSpinLock::new(None);

/// Read `s`'s binding. Call with [`INET_DGRAM_BOUND`] held.
pub(super) fn view_of(s: &SocketFile) -> Option<BindView<u32>> {
    let (addr, peer) = match &*s.state.lock() {
        SocketState::InetDgram {
            local_addr, peer, ..
        } => (*local_addr, *peer),
        _ => return None,
    };
    Some(BindView {
        addr,
        peer,
        dev: s.options.lock().bindtodevice_index,
        inet: true,
    })
}

/// `/proc/net/udp` rows for the bound AF_INET datagram sockets in
/// `net_ns_id` (Linux `udp4_seq_show`): rx_queue is `sk_rmem_alloc`, uid
/// the socket owner, inode the sockfs inode `/proc/<pid>/fd` links name.
pub(super) fn snapshot_in(net_ns_id: u64) -> Vec<super::UdpSocketSnapshot> {
    udp_diag::all_of(net_ns_id, bound_from)
        .iter()
        .filter_map(|socket| snapshot_of(socket))
        .collect()
}

/// The next few bound sockets of namespace `net_ns_id` behind `from`.
pub(super) fn bound_from(net_ns_id: u64, from: UserUdpPlace) -> udp_diag::Bound {
    let bound = INET_DGRAM_BOUND.lock();
    bound
        .as_ref()
        .map_or_else(Vec::new, |map| udp_diag::next_of(map, net_ns_id, from))
}

/// The row of `socket`, unless it has been closed.
pub(super) fn snapshot_of(socket: &SocketFile) -> Option<super::UdpSocketSnapshot> {
    let uid = socket.sk_uid;
    let state = socket.state.lock();
    let SocketState::InetDgram {
        local_addr,
        local_port,
        peer,
        rmem,
        ..
    } = &*state
    else {
        return None;
    };
    let (remote_addr, remote_port) = peer.unwrap_or((0, 0));
    Some(super::UdpSocketSnapshot {
        local_addr: local_addr.to_be_bytes(),
        local_port: *local_port,
        remote_addr: remote_addr.to_be_bytes(),
        remote_port,
        state_code: if peer.is_some() { 0x01 } else { 0x07 },
        tx_queue: 0,
        rx_queue: rmem.bytes().min(u32::MAX as usize) as u32,
        uid,
        inode: socket.inode.ino,
        drops: socket.drops(),
    })
}

/// Deliver an ICMP error (from the net-layer `install_udp_icmp_hook` sink) to
/// the datagram socket that sent the offending datagram, an AF_INET one or an
/// AF_INET6 one that carries IPv4. With
/// IP_RECVERR it is queued for `recvmsg(MSG_ERRQUEUE)`; without, only a
/// connected socket hears of it, and only of a hard error. Either way it is
/// the socket's pending error, seen by SO_ERROR or its next operation. Mirrors
/// Linux `__udp4_lib_err` → `ip_icmp_error` / `sock_queue_err_skb`.
/// Returns whether a socket has sent the datagram. An errno of 0 only asks that.
pub(super) fn deliver_icmp_error(e: &narf_net::udp_sock::UdpIcmpError) -> bool {
    // The addresses of the datagram that it is about, seen from its answer.
    let sender = lookup4(
        &Arrival {
            ns: e.net_ns_id,
            from: (u32::from_be_bytes(e.peer_ip), e.peer_port),
            to: (u32::from_be_bytes(e.local_ip), e.local_port),
            dev: 0,
        },
        None,
    );
    let Some(sock) = sender else {
        return false;
    };
    if e.errno == 0 {
        return true;
    }
    if e.errno == narf_lib::errno::EMSGSIZE as u32 && !sock.hears_of_mtu(e.peer_ip, e.info) {
        return true;
    }
    // `harderr`: a host or network that is unreachable now may not be later.
    let hard = narf_net::udp_sock::icmp_err_convert(e.icmp_type, e.icmp_code)
        .is_some_and(|(_, hard)| hard);
    // Without IP_RECVERR, `if (!harderr || sk->sk_state != TCP_ESTABLISHED)
    // goto out;`.
    let (recverr, extensions) = {
        let options = sock.options.lock();
        (options.ext.ip_recverr, options.ext.ip_recverr_rfc4884)
    };
    if !(recverr || hard && sock.udp_connected()) {
        return true;
    }
    if recverr {
        // `ip_icmp_error`: `addr_offset` points at the quoted header's daddr
        // and `port` is the quoted UDP header's destination port, so
        // `msg_name` is the errored datagram's destination.
        sock.push_inet_err(crate::socket::ExtSockError {
            errno: e.errno,
            origin: crate::socket::SO_EE_ORIGIN_ICMP,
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
        });
    }
    sock.report_error(e.errno as i32);
    true
}

/// The addresses of a datagram that a socket sends over IPv4.
pub(super) struct Inet4Send {
    /// The address that the socket is bound to, INADDR_ANY for none, and its
    /// port.
    pub(super) local: (u32, u16),
    pub(super) dest: (u32, u16),
    /// `inet_daddr` and `inet_dport` of a connected socket.
    pub(super) connected: Option<(u32, u16)>,
    /// What its control messages say.
    pub(super) ipc: Ipc4,
}

/// `inet->inet_saddr` of a socket that is bound to `addr`: none for a group or a
/// broadcast address, where it receives but sends from its device's address
/// (`__inet_bind`).
fn source_of(ns: u64, addr: u32) -> u32 {
    // The host part of a broadcast address is two bits at least, and all ones.
    let broadcast = || addr & 3 == 3 && narf_net::iface::is_broadcast_in(ns, addr.to_be_bytes());
    if super::sockopt::is_multicast_v4(addr) || broadcast() {
        INADDR_ANY
    } else {
        addr
    }
}

/// What `udp_sendmsg` looks at first: `len > 0xFFFF` is EMSGSIZE
/// (`net/ipv4/udp.c:1081`) and MSG_OOB EOPNOTSUPP (`net/ipv4/udp.c:1088`).
pub(super) fn sendmsg_check(buf: &[u8], flags: u32) -> Result<(), SockError> {
    if buf.len() > 0xFFFF {
        return Err(SockError::MsgSize);
    }
    if flags & MSG_OOB != 0 {
        return Err(SockError::NotSupported);
    }
    Ok(())
}

/// `(ip, port)` out of an AF_INET / AF_UNSPEC sockaddr body whose length the
/// caller has already checked.
pub(super) fn sin_of(addr: &SockAddr) -> (u32, u16) {
    let b = &addr.body;
    (
        u32::from_be_bytes([b[2], b[3], b[4], b[5]]),
        u16::from_be_bytes([b[0], b[1]]),
    )
}

/// `inet->inet_num == 0`: never bound, or unhashed again by a disconnect
/// (`__udp_disconnect` zeroes the port of a socket that was autobound but
/// keeps its receive queue).
fn is_unbound(st: &SocketState) -> bool {
    matches!(
        st,
        SocketState::Fresh | SocketState::InetDgram { local_port: 0, .. }
    )
}

/// Whether the netfilter hooks let the copy of a datagram to a group or to all
/// that comes back to this host, as `rx` describes it, out and back in. `Err`
/// when they do not let it out.
fn copy_passes(
    ns: u64,
    from: u32,
    local_port: u16,
    rx: &super::Inet4RxInfo,
    payload: &[u8],
) -> Result<bool, SockError> {
    use narf_net::udp_sock::{udp_copy_passes, UdpError};

    udp_copy_passes(
        ns,
        rx.ifindex,
        from.to_be_bytes(),
        rx.dst.to_be_bytes(),
        local_port,
        rx.dport,
        rx.ttl,
        rx.tos,
        payload,
    )
    .map_err(|error| match error {
        UdpError::MsgTooLong => SockError::MsgSize,
        _ => SockError::PermDenied,
    })
}

/// Insert `sock`, whose family has `view`, into its port's chain
/// (`udp_lib_get_port`).
pub(super) fn hash<A: PartialEq>(
    map: &mut DgramMap,
    ns: u64,
    port: u16,
    sock: &TcbArc<SocketFile>,
    view: fn(&SocketFile) -> Option<BindView<A>>,
) {
    let chain = map.entry((ns, port)).or_default();
    let on = |socket: &SocketFile| view(socket).map(|view| view.addr);
    let own = on(sock);
    sock.enter_chain(chain.iter().filter(|other| on(other) == own));
    chain.push_front(sock.clone());
}

/// Remove `sock` (and only `sock`) from its port's chain. `false` when it was
/// not there.
pub(super) fn unhash(map: &mut DgramMap, ns: u64, port: u16, sock: &SocketFile) -> bool {
    let Some(v) = map.get_mut(&(ns, port)) else {
        return false;
    };
    let before = v.len();
    v.retain(|s| !core::ptr::eq(TcbArc::as_ptr(s), sock));
    let found = v.len() < before;
    if found {
        sock.leave_group();
    }
    if v.is_empty() {
        map.remove(&(ns, port));
    }
    found
}

/// `ip_route_output_key_hash_rcu`: a destination of 0.0.0.0 is the source
/// address `local`, or loopback without one.
fn this_host_if_any(local: u32, ip: u32) -> u32 {
    match (ip, local) {
        (INADDR_ANY, INADDR_ANY) => INADDR_LOOPBACK,
        (INADDR_ANY, local) => local,
        _ => ip,
    }
}

/// The output device of a unicast datagram: `sk_bound_dev_if`, else
/// IP_UNICAST_IF (`ip4_datagram_connect` / `udp_sendmsg`: `if (!oif) oif =
/// inet->uc_index`). It routes and sources the datagram; it does not bind
/// the socket's receive side.
fn unicast_oif(o: &SockOptions) -> u32 {
    if o.bindtodevice_index != 0 {
        o.bindtodevice_index
    } else {
        o.ext.ip_uc_index
    }
}

/// The device of the local route that delivers `daddr`, one of this host's
/// own addresses, as IP_PKTINFO reports it. The packet loops through lo,
/// but `ip_route_output_key_hash_rcu` sets `orig_oif = FIB_RES_OIF(*res)`
/// for an RTN_LOCAL route ("make sure orig_oif points to fib result device
/// even though packet rx/tx happens over loopback"), and
/// `ipv4_pktinfo_prepare` reports that `rt_iif` for a packet that arrived
/// on lo: lo for 127.0.0.0/8, else the device that owns the address.
fn local_route_ifindex(ns: u64, daddr: u32) -> u32 {
    let ip = daddr.to_be_bytes();
    if ip[0] == 127 {
        return super::sockopt::LOOPBACK_IFINDEX;
    }
    narf_net::iface::snapshot_all_in(ns)
        .into_iter()
        .find(|i| {
            i.ipv4 == ip
                || narf_net::ifaddr::iface_addrs(&i.name)
                    .iter()
                    .any(|a| a.addr.0 == ip)
        })
        .and_then(|i| narf_net::iface::ifindex_of(&i.name))
        .unwrap_or(super::sockopt::LOOPBACK_IFINDEX)
}

/// The source address Linux's route lookup would give a datagram to `daddr`.
///
/// A local destination resolves to an `RTN_LOCAL` route whose `prefsrc` is
/// the owning interface address — 127.0.0.1 for the whole loopback /8
/// (`ip_route_output_key_hash_rcu`, `net/ipv4/route.c:2768`). Anything else
/// takes its egress interface's address; no interface at all is ENETUNREACH.
pub(super) fn select_source(
    ns: u64,
    daddr: u32,
    dev: u32,
    sent: &SocketFlow,
) -> Result<u32, SockError> {
    let d = daddr.to_be_bytes();
    if d[0] == 127 {
        return Ok(INADDR_LOOPBACK);
    }
    if narf_net::iface::is_local_addr_in(ns, d) {
        return Ok(daddr);
    }
    if dev != 0 {
        if let Some(i) = narf_net::iface::snapshot_all_in(ns)
            .into_iter()
            .find(|i| narf_net::iface::ifindex_of(&i.name) == Some(dev))
        {
            return Ok(u32::from_be_bytes(i.ipv4));
        }
    }
    narf_net::iface::output_route_in(ns, d, 0, sent)
        .map(|route| u32::from_be_bytes(route.src))
        .map_err(SockError::from_stack)
}

/// `udp_send_skb`'s GSO checks for an IPv4 send of a `len`-byte payload
/// (see [`narf_net::udp_gso::gso_check`]): `Some(gso_size)` when the payload
/// is split into several datagrams, `None` for one ordinary datagram.
/// `no_check` is `sk_no_check_tx` (SO_NO_CHECK).
pub(super) fn udp_gso_send_check(
    len: usize,
    gso_size: u16,
    fragsize: u32,
    no_check: bool,
) -> Result<Option<u16>, SockError> {
    if gso_size == 0 {
        return Ok(None);
    }
    match narf_net::udp_gso::gso_check(
        narf_net::pkt::IPV4_HDR_LEN,
        len,
        gso_size,
        fragsize,
        no_check,
    ) {
        Ok(split) => Ok(split.then_some(gso_size)),
        Err(narf_net::udp_gso::GsoError::MsgSize) => Err(SockError::MsgSize),
        Err(narf_net::udp_gso::GsoError::Invalid) => Err(SockError::InvalidArg),
    }
}

/// Queue the datagram `payload` from `peer` on `sock`, or drop it when the
/// receive buffer is full or there is no memory for it. An AF_INET6 socket has
/// its addresses v4-mapped. `sum` is what is known of its checksum.
///
/// `__udp_enqueue_schedule_skb` (`net/ipv4/udp.c:1527`) drops the ARRIVING
/// datagram once `sk_rmem_alloc > sk_rcvbuf` — checked before charging, so
/// one datagram always fits — and keeps everything already queued.
fn enqueue(
    sock: &SocketFile,
    peer: (u32, u16),
    mut rx: super::Inet4RxInfo,
    mut payload: Vec<u8>,
    mut sum: UdpSum,
) {
    if !sock.takes_sum(&mut sum, &payload, false) {
        return;
    }
    if let Some(filter) = sock.udp_filter() {
        let arrived = Filtered {
            net_ns_id: sock.net_ns_id(),
            from: (peer.0.to_be_bytes(), peer.1),
            to: (rx.dst.to_be_bytes(), rx.dport),
            fields: (rx.ttl, rx.tos),
            ifindex: rx.ifindex,
            payload: &payload,
        };
        let Some(kept) = arrived.kept(&filter) else {
            sock.count_drop();
            narf_net::udp_rx::filter_refused(sock.net_ns_id(), false);
            return;
        };
        payload.truncate(kept);
    }
    let rcvbuf = sock.options.lock().rcvbuf as usize;
    let charge = payload.len() + DGRAM_TRUESIZE_OVERHEAD;
    rx.dropcount = sock.dropcount();
    narf_memory::debug_assert_shared(payload.as_slice());
    let mut st = sock.state.lock();
    match &mut *st {
        SocketState::InetDgram { inbox, rmem, .. } => {
            if !rmem.queue(charge, rcvbuf, false) {
                sock.count_drop();
                return;
            }
            inbox.push_back(DgramPacket {
                peer_unix: None,
                sender_cred: None,
                peer_addr: peer.0,
                peer_port: peer.1,
                payload,
                fds: Default::default(),
                _wmem: None,
                inet4_rx: Some(rx),
                sum,
            });
        }
        SocketState::Inet6Dgram { inbox, rmem, .. } => {
            let packet = inet6_dgram::packet_of_inet(peer, rx, payload, sum);
            if !rmem.queue(packet.truesize(), rcvbuf, false) {
                sock.count_drop();
                return;
            }
            inbox.push_back(packet);
        }
        _ => return,
    }
    drop(st);
    sock.dgram_readiness.set(narf_filesystem::POLL_IN, 0);
    sock.dgram_readiness.notify(narf_filesystem::POLL_IN);
    narf_net::readiness::notify(0);
}

/// Queue a datagram this host sent to itself (lo, or the looped copy of a
/// broadcast / multicast). `gso` is the segment size of a GSO send that
/// `udp_send_skb` marked `SKB_GSO_UDP_L4` (payload > gso_size); lo passes such
/// an skb up unsegmented (`NETIF_F_GSO_SOFTWARE`), so a `UDP_GRO` socket
/// (`ACCEPT_L4`) queues it whole and reads it with a `UDP_GRO` cmsg, while any
/// other socket gets the datagrams the sender batched, each charged on its own
/// (`udp_unexpected_gso` -> `udp_rcv_segment` -> `__udp_gso_segment`).
fn enqueue_local(
    sock: &SocketFile,
    peer: (u32, u16),
    rx: super::Inet4RxInfo,
    payload: &[u8],
    gso: Option<u16>,
) {
    match gso {
        Some(gso) if !sock.options.lock().ext.udp_gro => {
            for chunk in narf_net::udp_gso::segment_payload(payload, usize::from(gso)) {
                enqueue(sock, peer, rx, chunk.to_vec(), UdpSum::Right);
            }
        }
        _ => {
            let gso_size = gso.unwrap_or(0);
            enqueue(
                sock,
                peer,
                super::Inet4RxInfo { gso_size, ..rx },
                payload.to_vec(),
                UdpSum::Right,
            );
        }
    }
}

/// Deliver a datagram that arrived from the wire. See
/// [`super::deliver_wire_datagram`].
#[allow(clippy::too_many_arguments)]
pub(super) fn deliver_wire(
    ns: u64,
    src: [u8; 4],
    sport: u16,
    dst: [u8; 4],
    dport: u16,
    payload: &[u8],
    in_ifindex: u32,
    meta: narf_net::udp_sock::RxIpMeta,
) -> bool {
    let saddr = u32::from_be_bytes(src);
    let daddr = u32::from_be_bytes(dst);
    // `fib_compute_spec_dst`: a plain local destination is its own spec_dst.
    // For a broadcast or multicast one it is the preferred source of the
    // route back to the sender, which `fib_lookup` finds with no output
    // device (`flowi4_iif = LOOPBACK_IFINDEX`). Only when no route exists,
    // or the sender is 0.0.0.0, is it the arrival device's address
    // (`inet_select_addr(dev, ..)`).
    let multicast = super::sockopt::is_multicast_v4(daddr);
    let to_several = multicast || narf_net::iface::is_broadcast_in(ns, dst);
    let spec_dst = if to_several {
        (saddr != 0)
            .then(|| narf_net::route::route_lookup_in(ns, narf_net::ipv4::Ipv4Addr(src)))
            .flatten()
            .map(|r| u32::from_be_bytes(r.src.0))
            .filter(|a| *a != 0)
            .or_else(|| select_source(ns, saddr, in_ifindex, &SocketFlow::default()).ok())
            .unwrap_or(0)
    } else {
        daddr
    };
    let rx = super::Inet4RxInfo {
        dst: daddr,
        dport,
        ifindex: in_ifindex,
        spec_dst,
        ttl: meta.ttl,
        tos: meta.tos,
        options: meta.options,
        gso_size: 0,
        tstamp_ns: super::rx_tstamp_now_ns(),
        hwtstamp_ns: narf_net::sock_tstamp::current_rx_hwtstamp(),
        // Ethernet + IPv4 + UDP headers and the payload.
        pkt_len: (14 + 20 + 8 + payload.len()) as u32,
        frag_max: narf_net::rx_headers::current().frag_max,
        dropcount: 0,
    };
    let peer = (saddr, sport);
    let packet = Arrival {
        ns,
        from: peer,
        to: (daddr, dport),
        dev: in_ifindex,
    };
    if to_several {
        // `ip_route_input_mc` accepts a group only when the arrival device
        // joined it (`ip_check_mc_rcu`); `__udp4_lib_mcast_deliver` then
        // hands a copy to every matching socket, and of a broadcast as well.
        let hears = || super::sockopt::host_joined_v4(ns, in_ifindex, daddr, saddr);
        if multicast && in_ifindex != 0 && !hears() {
            return false;
        }
        let targets = copies4(&packet);
        for t in &targets {
            t.udp_save_rxhash();
            enqueue(t, peer, rx, payload.to_vec(), meta.sum);
        }
        return !targets.is_empty();
    }
    let Some(sock) = lookup4(&packet, Some((meta, payload))) else {
        return false;
    };
    sock.udp_save_rxhash();
    enqueue(&sock, peer, rx, payload.to_vec(), meta.sum);
    // Consumed even when the receive buffer dropped it: a socket owns the
    // port, so the net layer must not treat the datagram as unclaimed.
    true
}

impl SocketFile {
    pub(super) fn sk_shutdown(&self) -> u8 {
        self.sk_shutdown.load(Ordering::Acquire)
    }

    /// Whether this AF_INET / AF_INET6 datagram socket is connected
    /// (`inet->inet_daddr` / `sk_v6_daddr` set: `TCP_ESTABLISHED`).
    pub(super) fn udp_connected(&self) -> bool {
        match &*self.state.lock() {
            SocketState::InetDgram { peer, .. } => peer.is_some(),
            SocketState::Inet6Dgram { peer, .. } => peer.is_some(),
            _ => false,
        }
    }

    /// `__udp_queue_rcv_skb` / `__udpv6_queue_rcv_skb`: a connected socket
    /// saves the hash of the datagram it is about to queue
    /// (`sock_rps_save_rxhash`), and the CPU (`sk_incoming_cpu_update`).
    pub(super) fn udp_save_rxhash(&self) {
        if self.udp_connected() {
            self.options.lock().ext.incoming_cpu = narf_lib::percpu::current_cpu() as i32;
            narf_net::udp_sock::sock_rps_save_rxhash(
                &self.sk_rxhash,
                narf_net::rps::current_rx_hash(),
            );
        }
    }

    /// `inet_recvmsg` / `inet6_recvmsg` → `sock_rps_record_flow(sk)` (not for
    /// `MSG_ERRQUEUE`): a connected socket records its `sk_rxhash` against
    /// this CPU.
    pub(super) fn udp_record_flow(&self) {
        if narf_net::rps::rfs_needed() && self.udp_connected() {
            narf_net::rps::sock_rps_record_flow_hash(self.sk_rxhash.load(Ordering::Relaxed));
        }
    }

    /// `bind(2)` — `__inet_bind` (`net/ipv4/af_inet.c:473`).
    pub(super) fn inet_dgram_bind(self: &TcbArc<Self>, addr: &SockAddr) -> SocketOpResult {
        // `inet_bind_sk`: `addr_len < sizeof(struct sockaddr_in)` → EINVAL
        // (`net/ipv4/af_inet.c:453`).
        if addr.body.len() < SOCKADDR_IN_BODY_LEN {
            return SocketOpResult::Err(SockError::InvalidArg);
        }
        let (ip, port) = sin_of(addr);
        // AF_UNSPEC is accepted as AF_INET only with INADDR_ANY; any other
        // family is EAFNOSUPPORT (`net/ipv4/af_inet.c:483-489`).
        if addr.family != AF_INET && (addr.family != AF_UNSPEC || ip != INADDR_ANY) {
            return SocketOpResult::Err(SockError::AfNoSupport);
        }
        let ns = self.net_ns_id();
        // A non-local address is EADDRNOTAVAIL (`inet_addr_valid_or_nonlocal`,
        // `net/ipv4/af_inet.c:500`); INADDR_ANY, local unicast, broadcast and
        // multicast are all bindable.
        // IP_FREEBIND / IP_TRANSPARENT lift the check.
        let freebind = {
            let o = self.options.lock();
            o.ip_freebind || o.ext.ip_transparent
        };
        if !super::inet4_bindable(ns, ip, freebind) {
            return SocketOpResult::Err(SockError::AddrNotAvail);
        }
        // A port below `ip_unprivileged_port_start` without
        // CAP_NET_BIND_SERVICE → EACCES (`net/ipv4/af_inet.c:503-507`).
        if self.port_denied(port) {
            return SocketOpResult::Err(SockError::Access);
        }
        let mut bound = INET_DGRAM_BOUND.lock();
        let map = bound.get_or_insert_with(BTreeMap::new);
        // Already bound (explicitly or by autobind) → EINVAL
        // (`net/ipv4/af_inet.c:522`).
        if !is_unbound(&self.state.lock()) {
            return SocketOpResult::Err(SockError::InvalidArg);
        }
        let bind_addr = super::inet_port::BindAddr::V4(ip);
        let port = if port == 0 {
            match super::inet_port::pick_and_reserve(self, bind_addr) {
                Some(p) => p,
                None => return SocketOpResult::Err(SockError::AddrInUse),
            }
        } else if let Err(e) = super::inet_port::reserve(self, port, bind_addr) {
            return SocketOpResult::Err(e);
        } else {
            port
        };
        let explicit_port = sin_of(addr).1 != 0;
        self.install_binding(ip, port, ip != INADDR_ANY, explicit_port);
        hash(map, ns, port, self, view_of);
        SocketOpResult::Ok(0)
    }

    /// Record a binding, keeping the receive queue (and the connected peer)
    /// of a socket a disconnect had unhashed.
    fn install_binding(&self, addr: u32, port: u16, addr_locked: bool, port_locked: bool) {
        let mut st = self.state.lock();
        self.xfrm_port_changed(port);
        if let SocketState::InetDgram {
            local_addr,
            local_port,
            addr_locked: al,
            port_locked: pl,
            ..
        } = &mut *st
        {
            *local_addr = addr;
            *local_port = port;
            *al = addr_locked;
            *pl = port_locked;
            return;
        }
        *st = SocketState::InetDgram {
            local_addr: addr,
            local_port: port,
            inbox: TcbQueue::new(),
            peer: None,
            addr_locked,
            port_locked,
            rmem: UdpRmem::new(self.net_ns_id(), self.memcg.lock().clone()),
        };
    }

    /// Autobind an unbound socket to INADDR_ANY and an ephemeral port
    /// (`inet_autobind`, `net/ipv4/af_inet.c:174`). Call with the table
    /// locked. Failure is EAGAIN (`net/ipv4/af_inet.c:182`, `:840`).
    fn inet_dgram_autobind(self: &TcbArc<Self>, map: &mut DgramMap) -> Result<(), SockError> {
        // An autobind keeps an address the socket already has (bound
        // without a port, or kept across a disconnect).
        let (addr, addr_locked) = {
            let st = self.state.lock();
            if !is_unbound(&st) {
                return Ok(());
            }
            match &*st {
                SocketState::InetDgram {
                    local_addr,
                    addr_locked,
                    ..
                } => (*local_addr, *addr_locked),
                _ => (INADDR_ANY, false),
            }
        };
        let bind_addr = super::inet_port::BindAddr::V4(addr);
        let port =
            super::inet_port::pick_and_reserve(self, bind_addr).ok_or(SockError::WouldBlock)?;
        self.install_binding(addr, port, addr_locked, false);
        hash(map, self.net_ns_id(), port, self, view_of);
        Ok(())
    }

    /// `connect(2)` — `inet_dgram_connect` (`net/ipv4/af_inet.c:570`) then
    /// `__ip4_datagram_connect` (`net/ipv4/datagram.c:19`).
    pub(super) fn inet_dgram_connect(self: &TcbArc<Self>, addr: &SockAddr) -> SocketOpResult {
        // AF_UNSPEC dissolves the association (`net/ipv4/af_inet.c:583`);
        // the sa_family-only length check before it is enforced by the
        // syscall's sockaddr import.
        if addr.family == AF_UNSPEC {
            self.inet_dgram_disconnect();
            return SocketOpResult::Ok(0);
        }
        // `__ip4_datagram_connect`: short address → EINVAL, wrong family →
        // EAFNOSUPPORT (`net/ipv4/datagram.c:30-34`).
        if addr.body.len() < SOCKADDR_IN_BODY_LEN {
            return SocketOpResult::Err(SockError::InvalidArg);
        }
        if addr.family != AF_INET {
            return SocketOpResult::Err(SockError::AfNoSupport);
        }
        let (ip, port) = sin_of(addr);
        {
            let mut bound = INET_DGRAM_BOUND.lock();
            let map = bound.get_or_insert_with(BTreeMap::new);
            if let Err(e) = self.inet_dgram_autobind(map) {
                return SocketOpResult::Err(e);
            }
        }
        // The route lookup takes the interface registry's lock, so it runs with
        // the binding table released.
        let local = match &*self.state.lock() {
            SocketState::InetDgram {
                local_addr,
                local_port,
                ..
            } => (*local_addr, *local_port),
            _ => (INADDR_ANY, 0),
        };
        let (src, ip) = match self.ip4_datagram_route(local, (ip, port)) {
            Ok(route) => route,
            Err(e) => return SocketOpResult::Err(e),
        };
        let mut st = self.state.lock();
        if let SocketState::InetDgram {
            local_addr, peer, ..
        } = &mut *st
        {
            // An unbound local address takes the route's source
            // (`net/ipv4/datagram.c:64-70`).
            if *local_addr == INADDR_ANY {
                *local_addr = src;
                super::inet_port::set_address(self, super::inet_port::BindAddr::V4(src));
            }
            *peer = Some((ip, port));
        }
        drop(st);
        self.group_member_connected(true);
        // `__ip4_datagram_connect`: `atomic_set(&inet->inet_id,
        // get_random_u16())`.
        self.inet_id.store(
            narf_net::ip_output::get_random_u16(),
            core::sync::atomic::Ordering::Relaxed,
        );
        SocketOpResult::Ok(0)
    }

    /// `ip_route_output_key_hash_rcu`: what a host sends is from an address of
    /// its own, `source`, or leaves that to the route with INADDR_ANY. For a
    /// socket with IP_TRANSPARENT any host's will do (FLOWI_FLAG_ANYSRC).
    fn check_source(&self, source: u32) -> Result<(), SockError> {
        if super::sockopt::is_multicast_v4(source) || source == u32::MAX {
            return Err(SockError::InvalidArg);
        }
        if source == INADDR_ANY
            || narf_net::iface::is_local_addr_in(self.net_ns_id(), source.to_be_bytes())
            || self.options.lock().ext.ip_transparent
        {
            return Ok(());
        }
        Err(SockError::NetUnreach)
    }

    /// The route of `__ip4_datagram_connect` (`net/ipv4/datagram.c:19`) from
    /// `local`, which the socket is bound to, to `peer`: the addresses that the
    /// connection is from and to.
    pub(super) fn ip4_datagram_route(
        &self,
        local: (u32, u16),
        peer: (u32, u16),
    ) -> Result<(u32, u32), SockError> {
        let ns = self.net_ns_id();
        let local = (source_of(ns, local.0), local.1);
        self.check_source(local.0)?;
        let ip = this_host_if_any(local.0, peer.0);
        let (dev, mc_addr, broadcast, sent) = {
            let o = self.options.lock();
            let sent = self.udp_flow(&o, local.0, local.1, peer.1);
            // To a group: IP_MULTICAST_IF, unless the socket has a device or an
            // address already.
            if super::sockopt::is_multicast_v4(ip) {
                let dev = match o.bindtodevice_index {
                    0 => o.ext.ip_mc_index,
                    bound => bound,
                };
                (dev, o.ext.ip_mc_addr, o.broadcast, sent)
            } else {
                (unicast_oif(&o), INADDR_ANY, o.broadcast, sent)
            }
        };
        // `if (!saddr) saddr = inet->mc_addr;`
        let mc_addr = if local.0 == INADDR_ANY {
            mc_addr
        } else {
            INADDR_ANY
        };
        self.check_source(mc_addr)?;
        let src = select_source(ns, ip, dev, &sent)?;
        // A broadcast route without SO_BROADCAST → EACCES
        // (`net/ipv4/datagram.c:59-62`).
        if narf_net::iface::is_broadcast_in(ns, ip.to_be_bytes()) && !broadcast {
            return Err(SockError::Access);
        }
        Ok((if mc_addr != INADDR_ANY { mc_addr } else { src }, ip))
    }

    /// `__udp_disconnect` (`net/ipv4/udp.c:1938`): forget the peer and the
    /// device binding, give back an address or port the socket did not bind
    /// explicitly, and unhash an autobound socket entirely.
    fn inet_dgram_disconnect(self: &TcbArc<Self>) {
        let ns = self.net_ns_id();
        let mut bound = INET_DGRAM_BOUND.lock();
        let freed_port = {
            let mut st = self.state.lock();
            if let SocketState::InetDgram {
                local_addr,
                local_port,
                peer,
                addr_locked,
                port_locked,
                ..
            } = &mut *st
            {
                *peer = None;
                self.group_member_connected(false);
                if !*addr_locked {
                    *local_addr = INADDR_ANY;
                    super::inet_port::set_address(self, super::inet_port::BindAddr::V4(INADDR_ANY));
                }
                if *port_locked || *local_port == 0 {
                    None
                } else {
                    let p = *local_port;
                    *local_port = 0;
                    self.xfrm_port_changed(0);
                    Some(p)
                }
            } else {
                None
            }
        };
        // Linux clears sk_bound_dev_if unconditionally, including when an
        // AF_UNSPEC connect disconnects a fresh (not yet autobound) socket.
        {
            let mut o = self.options.lock();
            o.bindtodevice_index = 0;
        }
        self.update_bind();
        if let Some(p) = freed_port {
            if let Some(map) = bound.as_mut() {
                unhash(map, ns, p, self);
            }
            super::inet_port::release(self, p);
        }
    }

    /// `sendto(2)` / `send(2)` — `inet_sendmsg` → `udp_sendmsg`
    /// (`net/ipv4/udp.c:1059`), checks in Linux's order.
    pub(super) fn inet_dgram_send(
        self: &TcbArc<Self>,
        buf: &[u8],
        flags: u32,
        addr: Option<&SockAddr>,
    ) -> SocketOpResult {
        if let Some(result) = self.udp_cork_gate(buf, flags, addr, |sock, combined, flags, dest| {
            sock.inet_dgram_send(combined, flags, dest)
        }) {
            return result;
        }
        // This send's control messages, taken before any early return so they
        // never outlive the sendmsg that carried them.
        let cmsg = self.take_send_ip_cmsg().with_flags(flags);
        // `inet_send_prepare` autobinds first; failure → EAGAIN
        // (`net/ipv4/af_inet.c:838-840`).
        {
            let mut bound = INET_DGRAM_BOUND.lock();
            let map = bound.get_or_insert_with(BTreeMap::new);
            if let Err(e) = self.inet_dgram_autobind(map) {
                return SocketOpResult::Err(e);
            }
        }
        if let Err(e) = sendmsg_check(buf, flags) {
            return SocketOpResult::Err(e);
        }
        let (local, connected) = match &*self.state.lock() {
            SocketState::InetDgram {
                local_addr,
                local_port,
                peer,
                ..
            } => ((*local_addr, *local_port), *peer),
            _ => return SocketOpResult::Err(SockError::InvalidArg),
        };
        let dest = match addr {
            Some(a) => {
                // `msg_namelen < sizeof(*usin)` → EINVAL; a family other
                // than AF_INET / AF_UNSPEC → EAFNOSUPPORT; port 0 → EINVAL
                // (`net/ipv4/udp.c:1115-1125`).
                if a.body.len() < SOCKADDR_IN_BODY_LEN {
                    return SocketOpResult::Err(SockError::InvalidArg);
                }
                if a.family != AF_INET && a.family != AF_UNSPEC {
                    return SocketOpResult::Err(SockError::AfNoSupport);
                }
                let (ip, port) = sin_of(a);
                if port == 0 {
                    return SocketOpResult::Err(SockError::InvalidArg);
                }
                (ip, port)
            }
            // Not connected and no address → EDESTADDRREQ
            // (`net/ipv4/udp.c:1127-1128`).
            None => match connected {
                Some(p) => p,
                None => return SocketOpResult::Err(SockError::DestAddrReq),
            },
        };
        match self.ip_cmsg_send(&cmsg) {
            Ok(ipc) => self.udp_sendmsg4(
                buf,
                Inet4Send {
                    local,
                    dest,
                    connected,
                    ipc,
                },
            ),
            Err(e) => SocketOpResult::Err(e),
        }
    }

    /// The rest of `udp_sendmsg`, once it has the addresses: for an AF_INET
    /// socket, and for an AF_INET6 one that sends to an IPv4 address.
    pub(super) fn udp_sendmsg4(self: &TcbArc<Self>, buf: &[u8], send: Inet4Send) -> SocketOpResult {
        // Not one that only looks at the way, or that the device has no room for.
        let mut leaves = !send.ipc.way.probe;
        let sent = self.udp_send4(buf, send, &mut leaves);
        if leaves && matches!(sent, SocketOpResult::Ok(_)) {
            narf_net::udp_rx::datagram_sent(self.net_ns_id());
        }
        sent
    }

    /// `udp_send_skb`: the device has no room for the datagram of `len` bytes, which only a
    /// socket with IP_RECVERR hears of.
    fn refused_by_device4(&self, len: usize) -> SocketOpResult {
        if self.options.lock().ext.ip_recverr {
            SocketOpResult::Err(SockError::NoBufs)
        } else {
            SocketOpResult::Ok(len as u64)
        }
    }

    /// [`Self::udp_sendmsg4`], but for its counter, which `leaves` may still say no to.
    fn udp_send4(
        self: &TcbArc<Self>,
        buf: &[u8],
        send: Inet4Send,
        leaves: &mut bool,
    ) -> SocketOpResult {
        let ns = self.net_ns_id();
        let Inet4Send {
            local: (bound_addr, local_port),
            dest,
            connected,
            ipc,
        } = send;
        // A nonzero `ipi_ifindex` is the output device (`ipc->oif`, which
        // otherwise starts as `sk_bound_dev_if`); `ipi_spec_dst` the source.
        let (cmsg_oif, src_override) = (ipc.oif, ipc.source);
        // With a source route the datagram goes to its first node.
        let (first_hop, ip_options) = match ipc.route_to(dest.0) {
            Ok(route) => route,
            Err(e) => return SocketOpResult::Err(e),
        };
        let source_routed = first_hop != dest.0;
        let local_addr = source_of(ns, bound_addr);
        let source = src_override.unwrap_or(local_addr);
        let dest = (this_host_if_any(source, first_hop), dest.1);
        // `ipc.gso_size = up->gso_size`, overridden by a `UDP_SEGMENT` cmsg;
        // a malformed SOL_UDP cmsg is EINVAL (`udp_cmsg_send`).
        let gso_size = match self.udp_send_gso_size() {
            Ok(g) => g,
            Err(e) => return SocketOpResult::Err(e),
        };
        // `SCM_TXTIME` -> `skb->tstamp` EDT (see
        // `take_send_txtime_edt`); refused clocks/flags are EINVAL.
        let edt_ns = match self.take_send_txtime_edt() {
            Ok(e) => e,
            Err(e) => return SocketOpResult::Err(e),
        };
        if let Err(e) = self.check_source(source) {
            return SocketOpResult::Err(e);
        }
        if cmsg_oif != 0 && !super::sockopt::ifindex_exists(ns, cmsg_oif) {
            // `ip_route_output_key_hash_rcu`: the flow's oif names no device.
            return SocketOpResult::Err(SockError::NoDevice);
        }
        if super::sockopt::is_multicast_v4(dest.0) {
            let send = Inet4Send {
                local: (local_addr, local_port),
                dest,
                connected,
                ipc,
            };
            return self.inet_dgram_send_mcast(buf, send, ip_options, gso_size, edt_ns, leaves);
        }
        let mut sent = self.udp_flow(&self.options.lock(), source, local_port, dest.1);
        // `get_rttos(&ipc, inet)`.
        sent.by.tos = ipc.tos.unwrap_or(sent.by.tos);
        sent.by.mark = ipc.mark.unwrap_or(sent.by.mark);
        let (dev, broadcast, own_ttl, ip_tos, ip_pmtudisc, no_check, priority, dontroute) = {
            let o = self.options.lock();
            (
                if cmsg_oif != 0 {
                    cmsg_oif
                } else {
                    unicast_oif(&o)
                },
                o.broadcast,
                ipc.ttl.or(o.ip_ttl),
                ipc.tos.map_or(o.ip_tos, u32::from),
                o.ext.ip_pmtudisc,
                o.ext.no_check,
                o.ext.priority,
                o.ext.dontroute || ipc.is_strict(),
            )
        };
        // That of what stays within this host. On the wire the route may say another.
        let ip_ttl = own_ttl.unwrap_or_else(|| narf_net::ip_sysctl::default_ttl(ns));
        let priority = self.send_priority4(ipc.tos, priority);
        // Route lookup: no route → ENETUNREACH (`net/ipv4/udp.c:1238-1244`);
        // a broadcast route without SO_BROADCAST → EACCES
        // (`net/ipv4/udp.c:1247-1250`).
        let src = match select_source(ns, dest.0, dev, &sent) {
            Ok(s) => s,
            Err(e) => return SocketOpResult::Err(e),
        };
        // SO_DONTROUTE (`SOCK_LOCALROUTE`, #4093): only directly
        // connected destinations — one that only a route through a
        // gateway has is refused ENETUNREACH, as Linux's scope-link
        // route lookup finds no route. Local/loopback destinations
        // are direct by construction.
        if dontroute
            && dest.0.to_be_bytes()[0] != 127
            && !narf_net::iface::is_local_addr_in(ns, dest.0.to_be_bytes())
        {
            // No route at all but an on-link iface covers the
            // destination (connected subnet without an explicit
            // route entry): direct, allowed. Gateway route: refuse.
            if narf_net::route::only_through_gateway_in(
                ns,
                narf_net::ipv4::Ipv4Addr(dest.0.to_be_bytes()),
                &sent,
            ) {
                return SocketOpResult::Err(SockError::NetUnreach);
            }
        }
        let dest_is_broadcast = narf_net::iface::is_broadcast_in(ns, dest.0.to_be_bytes());
        if dest_is_broadcast && !broadcast {
            return SocketOpResult::Err(SockError::Access);
        }
        let way = || self.confirm4(ipc.way, dest.0, (dev, dontroute), &sent);
        if ipc.way.probe {
            return confirm::probed(way(), buf.len());
        }
        // `ip_make_skb` → `ip_setup_cork` (an MTU below 68 is ENETUNREACH)
        // → `__ip_append_data`: the datagram may not exceed IP_MAX_MTU, or
        // the path MTU for IP_PMTUDISC_DO / PROBE / INTERFACE; over it is
        // EMSGSIZE, with an `ip_local_error` record for IP_RECVERR
        // (`net/ipv4/ip_output.c` `__ip_append_data`). The MTU is the route's:
        // lo's for a local destination.
        let fragsize = match self.inet_dgram_append_check(
            ns,
            dest,
            (dev, &sent),
            ip_pmtudisc,
            buf.len(),
            &ip_options,
            connected,
            gso_size != 0,
        ) {
            Ok(f) => f,
            Err(e) => return SocketOpResult::Err(e),
        };
        // `sock_alloc_send_pskb` reports a pending socket error first, then
        // EPIPE after SHUT_WR (`net/core/sock.c:2869-2875`).
        if let Some(e) = self.take_pending_error() {
            return SocketOpResult::Err(e);
        }
        if self.sk_shutdown() & SEND_SHUTDOWN != 0 {
            return SocketOpResult::Err(SockError::Pipe);
        }
        // `udp_send_skb`'s GSO checks on the built skb.
        let gso = match udp_gso_send_check(buf.len(), gso_size, fragsize, no_check) {
            Ok(g) => g,
            Err(e) => return SocketOpResult::Err(e),
        };
        // An IP_PKTINFO ipi_spec_dst (sendmsg) overrides the source address for
        // this datagram — both the looped-back copy and the wire send — so a
        // reply leaves from the address the peer saw (QUIC source pinning).
        let from = match src_override {
            Some(a) => a,
            None if local_addr == INADDR_ANY => src,
            None => local_addr,
        };

        // `ip_setup_cork` → `sock_tx_timestamp` with the send's `sockc`
        // (`ip_cmsg_send`), and the key `__ip_append_data` takes.
        let sockc = self.send_sockc();
        let tstamp = narf_net::sock_tstamp::TxReq::ip_append(&self.tstamp, &sockc);

        // The datagram as this host gets it from itself.
        let looped = Arrival {
            ns,
            from: (from, local_port),
            to: dest,
            dev: 0,
        };
        // `ip_rcv_options`: its options once this host has it at the address `here`.
        let options_seen = |here: u32| {
            RxOptions::looped(
                ns,
                ip_options.as_ref(),
                from.to_be_bytes(),
                here.to_be_bytes(),
            )
        };
        // A local destination is looped back in-process; everything else
        // leaves on the wire.
        let dest_local = dest.0.to_be_bytes()[0] == 127
            || narf_net::iface::is_local_addr_in(ns, dest.0.to_be_bytes());
        if dest_local && source_routed {
            // `ip_options_rcv_srr`: it is for the next node, and this host
            // forwards nothing that came through `lo`.
            return SocketOpResult::Ok(buf.len() as u64);
        }
        if dest_is_broadcast {
            // The looped copy arrives on the output device carrying the
            // sent header; its spec_dst is the route back to the sender,
            // i.e. the sender's own address. The output device is the
            // broadcast route's (lo for 127.255.255.255), never none.
            let rx = super::Inet4RxInfo {
                dst: dest.0,
                dport: dest.1,
                ifindex: if dev != 0 {
                    dev
                } else if dest.0 >> 24 == 127 {
                    super::sockopt::LOOPBACK_IFINDEX
                } else {
                    narf_net::iface::output_route_in(ns, dest.0.to_be_bytes(), 0, &sent)
                        .map_or(super::sockopt::LOOPBACK_IFINDEX, |route| route.ifindex)
                },
                spec_dst: from,
                ttl: ip_ttl,
                tos: ip_tos.min(255) as u8,
                options: options_seen(from),
                gso_size: 0,
                tstamp_ns: super::rx_tstamp_now_ns(),
                hwtstamp_ns: None,
                pkt_len: 0,
                frag_max: 0,
                dropcount: 0,
            };
            // A broadcast route's output (`ip_mc_output`,
            // `net/ipv4/ip_output.c:413`) loops a clone back to this host,
            // where every matching socket on the port gets a copy.
            let received = match copy_passes(ns, from, local_port, &rx, buf) {
                Ok(received) => received,
                Err(e) => return SocketOpResult::Err(e),
            };
            if received {
                let copy = Arrival {
                    dev: rx.ifindex,
                    ..looped
                };
                for t in copies4(&copy) {
                    enqueue_local(&t, copy.from, rx, buf, gso);
                }
            }
        }
        if !dest_local || dest_is_broadcast {
            let udp_opts = narf_net::udp_sock::UdpOptions {
                broadcast,
                bind_to_device: dev,
                ip_ttl: own_ttl.unwrap_or(0),
                ip_tos: ip_tos.min(255) as u8,
                ip_pmtudisc,
                // A bound local address survives the handoff to the wire
                // path; an explicit IP_PKTINFO source takes precedence.
                ip_src_override: src_override
                    .or_else(|| (local_addr != INADDR_ANY).then_some(local_addr))
                    .map(u32::to_be_bytes),
                sndbuf: narf_net::udp_sock::UDP_MAX_PAYLOAD,
                gso_size,
                no_check_tx: no_check,
                // `ip_setup_cork`: `cork->priority = sk->sk_priority`.
                priority,
                tstamp: tstamp.clone(),
                edt_ns,
                mark: sent.by.mark,
                uid: self.sk_uid,
                dontroute,
                ip_options,
                ..Default::default()
            };
            let dst = narf_net::udp_sock::SocketAddrV4::new(dest.0.to_be_bytes(), dest.1);
            // A connected socket numbers its datagrams from `inet_id`
            // (`ip_select_ident_segs` keys on `inet_daddr`).
            let inet_id = connected.map(|_| &self.inet_id);
            let sent =
                narf_net::udp_sock::udp_send_from(ns, local_port, dst, buf, &udp_opts, inet_id);
            if ipc.way.confirm && sent.is_ok() {
                let _ = way();
            }
            if let (Err(e), Some(req)) = (&sent, tstamp) {
                // Failed before `__ip_append_data` queued the datagram: the
                // key goes back (`hold_tskey`).
                if !matches!(
                    e,
                    narf_net::udp_sock::UdpError::NetworkUnreachable
                        | narf_net::udp_sock::UdpError::NotPermitted
                        | narf_net::udp_sock::UdpError::DeviceFailure
                ) {
                    req.abort(&sockc);
                }
            }
            return match sent {
                Ok(n) => SocketOpResult::Ok(n as u64),
                Err(narf_net::udp_sock::UdpError::NoBroadcastPermission) => {
                    SocketOpResult::Err(SockError::Access)
                }
                Err(narf_net::udp_sock::UdpError::MsgTooLong) => {
                    SocketOpResult::Err(SockError::MsgSize)
                }
                // The interface MTU changed since the check above.
                Err(narf_net::udp_sock::UdpError::LocalMsgSize { info }) => {
                    self.ip_local_error(
                        errno::EMSGSIZE as u32,
                        dest.0,
                        connected.map_or(0, |c| c.1),
                        info,
                    );
                    SocketOpResult::Err(SockError::MsgSize)
                }
                // An unresolved neighbour is not an error to the caller:
                // Linux queues the skb on the neighbour and returns success
                // (`neigh_resolve_output`), so report the bytes as sent.
                Err(narf_net::udp_sock::UdpError::NetworkUnreachable) => {
                    SocketOpResult::Ok(buf.len() as u64)
                }
                Err(narf_net::udp_sock::UdpError::GsoInvalid) => {
                    SocketOpResult::Err(SockError::InvalidArg)
                }
                Err(narf_net::udp_sock::UdpError::NotPermitted) => {
                    SocketOpResult::Err(SockError::PermDenied)
                }
                Err(narf_net::udp_sock::UdpError::DeviceFailure) => {
                    *leaves = false;
                    self.refused_by_device4(buf.len())
                }
                Err(narf_net::udp_sock::UdpError::NoMemory) => {
                    SocketOpResult::Err(SockError::NoBufs)
                }
                Err(_) => SocketOpResult::Err(SockError::NetUnreach),
            };
        }

        let received = match narf_net::udp_sock::udp_passes_loopback(
            ns,
            from.to_be_bytes(),
            dest.0.to_be_bytes(),
            local_port,
            dest.1,
            ip_ttl,
            ip_tos.min(255) as u8,
            buf,
        ) {
            Ok(received) => received,
            Err(narf_net::udp_sock::UdpError::MsgTooLong) => {
                return SocketOpResult::Err(SockError::MsgSize);
            }
            Err(_) => return SocketOpResult::Err(SockError::PermDenied),
        };
        // A rule that drops it on its way in does not tell the sender.
        if !received {
            return SocketOpResult::Ok(buf.len() as u64);
        }
        let meta = narf_net::udp_sock::RxIpMeta {
            ttl: ip_ttl,
            tos: ip_tos.min(255) as u8,
            options: options_seen(dest.0),
            sum: Default::default(),
        };
        match lookup4(&looped, Some((meta, buf))) {
            Some(d) => {
                // Local delivery goes through lo: `ipv4_pktinfo_prepare`
                // reports the output route's `rt_iif`, which is the local
                // route's own device, and spec_dst is the local daddr.
                let rx = super::Inet4RxInfo {
                    dst: dest.0,
                    dport: dest.1,
                    ifindex: local_route_ifindex(ns, dest.0),
                    spec_dst: dest.0,
                    ttl: ip_ttl,
                    tos: ip_tos.min(255) as u8,
                    options: meta.options,
                    gso_size: 0,
                    tstamp_ns: super::rx_tstamp_now_ns(),
                    hwtstamp_ns: None,
                    pkt_len: 0,
                    frag_max: 0,
                    dropcount: 0,
                };
                enqueue_local(&d, looped.from, rx, buf, gso);
            }
            None => {
                // Nobody owns the port: the loopback answers with ICMP
                // port-unreachable, which `__udp4_lib_err` turns into
                // ECONNREFUSED on the sender only when it is connected to
                // that destination (`net/ipv4/udp.c:802-808`; the code's
                // errno is `icmp_err_convert[ICMP_PORT_UNREACH]`,
                // `net/ipv4/icmp.c:134`). The send itself succeeds.
                narf_net::udp_rx::datagram_unclaimed(ns);
                if connected == Some(dest) {
                    self.set_pending_error(SockError::ConnectionRefused);
                    self.dgram_readiness.notify(narf_filesystem::POLL_ERR);
                    narf_net::readiness::notify(0);
                }
            }
        }
        // The datagram went through `lo`, which stamps it at once.
        if let Some(req) = tstamp {
            let flow = super::tstamp::LoopbackFlow::V4 {
                src: from,
                sport: local_port,
                dst: dest.0,
                dport: dest.1,
            };
            let frame = super::tstamp::loopback_frame(flow, narf_net::pkt::IP_PROTO_UDP, 0, buf);
            super::tstamp::loopback_xmit_tstamps(&req, &frame);
        }
        SocketOpResult::Ok(buf.len() as u64)
    }

    /// `ipc.sockc.priority` of a send whose control message says the type of
    /// service `tos`: that of its SO_PRIORITY, else that of its IP_TOS, else
    /// `sk_priority`, which is `own` (`ipcm_init_sk`, `__sock_cmsg_send`,
    /// `ip_cmsg_send`).
    pub(super) fn send_priority4(&self, tos: Option<u8>, own: u32) -> u32 {
        let by_tos = tos.map(narf_net::txq::rt_tos2priority);
        self.take_send_priority().or(by_tos).unwrap_or(own)
    }

    /// The datagrams of this socket, whose options are `options`, from `src` and
    /// `sport` to port `dport` (`flowi4_init_output` in `udp_sendmsg`).
    pub(super) fn udp_flow(
        &self,
        options: &SockOptions,
        src: u32,
        sport: u16,
        dport: u16,
    ) -> SocketFlow {
        SocketFlow {
            by: self.route_by(options),
            src: src.to_be_bytes(),
            proto: narf_net::pkt::IP_PROTO_UDP,
            sport,
            dport,
        }
    }

    /// `ip_setup_cork` + `__ip_append_data`'s size check for a `len`-byte
    /// UDP payload to `dest` leaving through the route `bound_dev` / the
    /// destination selects (`lo` for a local destination). Over the limit
    /// is EMSGSIZE, after queuing `ip_local_error(sk, EMSGSIZE, daddr,
    /// inet_dport, mtu)` for an IP_RECVERR socket; an MTU below 68 is
    /// ENETUNREACH. A GSO send (`gso`) is limited by `IP_MAX_MTU` instead of
    /// the path MTU. Returns the cork's `fragsize` for `udp_send_skb`.
    #[allow(clippy::too_many_arguments)]
    fn inet_dgram_append_check(
        &self,
        ns: u64,
        dest: (u32, u16),
        (bound_dev, sent): (u32, &SocketFlow),
        pmtudisc: i32,
        len: usize,
        ip_options: &Option<HeaderOptions>,
        connected: Option<(u32, u16)>,
        gso: bool,
    ) -> Result<u32, SockError> {
        let Some((dev_mtu, route)) =
            narf_net::ip_output::route_dev_mtu_in(ns, dest.0.to_be_bytes(), bound_dev, sent)
        else {
            return Err(SockError::NetUnreach);
        };
        let to = dest.0.to_be_bytes();
        let (mtu, pmtudisc) = narf_net::ip_output::fragsize(ns, to, pmtudisc, dev_mtu, &route);
        let optlen = ip_options.as_ref().map_or(0, |(options, _)| options.len());
        let length = narf_net::pkt_udp::UDP_HDR_LEN + len + optlen;
        let checked = if gso {
            narf_net::ip_output::append_check_gso(mtu, length)
        } else {
            narf_net::ip_output::append_check(pmtudisc, mtu, length)
        };
        match checked {
            Ok(()) => Ok(mtu),
            Err(narf_net::ip_output::AppendError::NetUnreach) => Err(SockError::NetUnreach),
            Err(narf_net::ip_output::AppendError::MsgSize { info }) => {
                self.ip_local_error(
                    errno::EMSGSIZE as u32,
                    dest.0,
                    connected.map_or(0, |c| c.1),
                    info - optlen as u32,
                );
                Err(SockError::MsgSize)
            }
        }
    }

    /// A datagram to an IPv4 multicast group. `udp_sendmsg` routes it out
    /// `IP_MULTICAST_IF` (else the bound device, else the route) with the
    /// `IP_MULTICAST_TTL` hop limit; `ip_mc_output` loops a copy back to
    /// local members while `IP_MULTICAST_LOOP` is set, and a datagram sent
    /// out lo comes back in through lo whatever the flag says (the lo route
    /// outputs through plain `ip_output`).
    ///
    /// `send.ipc.oif` and `send.ipc.source` are the send's IP_PKTINFO
    /// `ipi_ifindex` and `ipi_spec_dst`: `udp_sendmsg` takes `mc_index` only
    /// when `ipc.oif` is 0, and `mc_addr` only when no source was given.
    /// avahi names every mDNS packet's interface this way and never sets
    /// IP_MULTICAST_IF.
    ///
    /// `leaves` is as for [`Self::udp_send4`].
    fn inet_dgram_send_mcast(
        self: &TcbArc<Self>,
        buf: &[u8],
        send: Inet4Send,
        ip_options: Option<HeaderOptions>,
        gso_size: u16,
        edt_ns: u64,
        leaves: &mut bool,
    ) -> SocketOpResult {
        let ns = self.net_ns_id();
        let Inet4Send {
            local: (local_addr, local_port),
            dest,
            connected,
            ipc,
        } = send;
        let (cmsg_oif, src_override) = (ipc.oif, ipc.source);
        let (egress, mc_loop, mc_ttl, ip_tos, ip_pmtudisc, no_check, priority, mark) = {
            let o = self.options.lock();
            (
                if cmsg_oif != 0 {
                    Some(cmsg_oif)
                } else {
                    super::sockopt::mc_egress_v4(ns, &o, dest.0)
                },
                o.ext.ip_mc_loop,
                ipc.ttl.map_or(o.ip_multicast_ttl, u32::from),
                ipc.tos.map_or(o.ip_tos, u32::from),
                o.ext.ip_pmtudisc,
                o.ext.no_check,
                o.ext.priority,
                ipc.mark.unwrap_or(o.ext.mark),
            )
        };
        let priority = self.send_priority4(ipc.tos, priority);
        let Some(egress) = egress else {
            return SocketOpResult::Err(SockError::NetUnreach);
        };
        if ipc.way.probe {
            return SocketOpResult::Ok(buf.len() as u64);
        }
        // `__ip_append_data` against the multicast egress device's MTU.
        let fragsize = match self.inet_dgram_append_check(
            ns,
            dest,
            (egress, &SocketFlow::default()),
            ip_pmtudisc,
            buf.len(),
            &ip_options,
            connected,
            gso_size != 0,
        ) {
            Ok(f) => f,
            Err(e) => return SocketOpResult::Err(e),
        };
        if let Some(e) = self.take_pending_error() {
            return SocketOpResult::Err(e);
        }
        if self.sk_shutdown() & SEND_SHUTDOWN != 0 {
            return SocketOpResult::Err(SockError::Pipe);
        }
        let gso = match udp_gso_send_check(buf.len(), gso_size, fragsize, no_check) {
            Ok(g) => g,
            Err(e) => return SocketOpResult::Err(e),
        };
        let from = match src_override {
            Some(a) => a,
            None if local_addr == INADDR_ANY => super::sockopt::mc_source_v4(ns, egress),
            None => local_addr,
        };
        let via_lo = egress == super::sockopt::LOOPBACK_IFINDEX;
        // `ip_setup_cork` / `__ip_append_data`: the send's timestamp request.
        let sockc = self.send_sockc();
        let tstamp = narf_net::sock_tstamp::TxReq::ip_append(&self.tstamp, &sockc);
        // `ip_mc_output`'s looped copy arrives on the egress device with the
        // multicast TTL; spec_dst routes back to the sender's own address.
        let rx = super::Inet4RxInfo {
            dst: dest.0,
            dport: dest.1,
            ifindex: egress,
            spec_dst: from,
            ttl: mc_ttl.min(255) as u8,
            tos: ip_tos.min(255) as u8,
            options: RxOptions::looped(
                ns,
                ip_options.as_ref(),
                from.to_be_bytes(),
                from.to_be_bytes(),
            ),
            gso_size: 0,
            tstamp_ns: super::rx_tstamp_now_ns(),
            hwtstamp_ns: None,
            pkt_len: 0,
            frag_max: 0,
            dropcount: 0,
        };
        let joined = super::sockopt::host_joined_v4(ns, egress, dest.0, from);
        // What goes out of `lo`, or has a TTL of 0, meets the hooks also when
        // nobody here gets it: `__ip_local_out` comes before `ip_mc_output`.
        if via_lo || mc_ttl == 0 || (mc_loop && joined) {
            let received = match copy_passes(ns, from, local_port, &rx, buf) {
                Ok(received) => received,
                Err(e) => return SocketOpResult::Err(e),
            };
            if received && joined && (via_lo || mc_loop) {
                let looped = Arrival {
                    ns,
                    from: (from, local_port),
                    to: dest,
                    dev: egress,
                };
                for t in copies4(&looped) {
                    enqueue_local(&t, looped.from, rx, buf, gso);
                }
            }
        }
        // "Multicasts with ttl 0 must not go beyond the host" (ip_mc_output).
        if via_lo || mc_ttl == 0 {
            // Sent through `lo` itself; a TTL-0 datagram's only copy is the
            // looped clone, which no device stamps.
            if let (true, Some(req)) = (via_lo, tstamp) {
                let flow = super::tstamp::LoopbackFlow::V4 {
                    src: from,
                    sport: local_port,
                    dst: dest.0,
                    dport: dest.1,
                };
                let frame =
                    super::tstamp::loopback_frame(flow, narf_net::pkt::IP_PROTO_UDP, 0, buf);
                super::tstamp::loopback_xmit_tstamps(&req, &frame);
            }
            return SocketOpResult::Ok(buf.len() as u64);
        }
        let udp_opts = narf_net::udp_sock::UdpOptions {
            bind_to_device: egress,
            ip_ttl: mc_ttl.min(255) as u8,
            ip_tos: ip_tos.min(255) as u8,
            ip_pmtudisc,
            // An IP_PKTINFO source is the wire packet's source as well.
            ip_src_override: src_override.map(u32::to_be_bytes),
            sndbuf: narf_net::udp_sock::UDP_MAX_PAYLOAD,
            gso_size,
            no_check_tx: no_check,
            priority,
            tstamp,
            edt_ns,
            mark,
            uid: self.sk_uid,
            ip_options,
            ..Default::default()
        };
        let dst = narf_net::udp_sock::SocketAddrV4::new(dest.0.to_be_bytes(), dest.1);
        let inet_id = connected.map(|_| &self.inet_id);
        match narf_net::udp_sock::udp_send_from(ns, local_port, dst, buf, &udp_opts, inet_id) {
            Ok(n) => SocketOpResult::Ok(n as u64),
            Err(narf_net::udp_sock::UdpError::MsgTooLong) => {
                SocketOpResult::Err(SockError::MsgSize)
            }
            Err(narf_net::udp_sock::UdpError::LocalMsgSize { info }) => {
                self.ip_local_error(
                    errno::EMSGSIZE as u32,
                    dest.0,
                    connected.map_or(0, |c| c.1),
                    info,
                );
                SocketOpResult::Err(SockError::MsgSize)
            }
            // Like the unicast path: an unresolved neighbour is queued, not
            // an error.
            Err(narf_net::udp_sock::UdpError::NetworkUnreachable) => {
                SocketOpResult::Ok(buf.len() as u64)
            }
            Err(narf_net::udp_sock::UdpError::GsoInvalid) => {
                SocketOpResult::Err(SockError::InvalidArg)
            }
            Err(narf_net::udp_sock::UdpError::NotPermitted) => {
                SocketOpResult::Err(SockError::PermDenied)
            }
            Err(narf_net::udp_sock::UdpError::DeviceFailure) => {
                *leaves = false;
                self.refused_by_device4(buf.len())
            }
            Err(narf_net::udp_sock::UdpError::NoMemory) => SocketOpResult::Err(SockError::NoBufs),
            Err(_) => SocketOpResult::Err(SockError::NetUnreach),
        }
    }

    /// `recv(2)` family — `udp_recvmsg` (`net/ipv4/udp.c:1816`).
    pub(super) fn inet_dgram_recv(&self, buf: &mut [u8], flags: u32) -> SocketOpResult {
        // `ip_recv_error` (`net/ipv4/ip_sockglue.c`): pop the oldest queued
        // ICMP error, report the offender as the message name, and stash the
        // extended-error record so the recvmsg cmsg builder can emit the
        // IP_RECVERR control message. QUIC reads this for PMTU discovery. An
        // empty queue is EAGAIN (the syscall layer treats errqueue as
        // non-blocking).
        if flags & MSG_ERRQUEUE != 0 {
            return self.inet_recv_error(buf);
        }
        self.udp_record_flow();
        // `__skb_recv_udp` reports a pending socket error before looking at
        // the queue (`net/ipv4/udp.c:1729`).
        if let Some(e) = self.take_pending_error() {
            return SocketOpResult::Err(e);
        }
        let peek = flags & MSG_PEEK != 0;
        loop {
            let mut st = self.state.lock();
            if let SocketState::InetDgram { inbox, rmem, .. } = &mut *st {
                if let Some(wrong) = udp_rcv::take_wrong(inbox, rmem) {
                    if inbox.is_empty() {
                        self.dgram_readiness.set(0, narf_filesystem::POLL_IN);
                    }
                    drop(st);
                    drop(wrong);
                    self.dropped_at_the_read(false);
                    continue;
                }
                if let Some(front) = inbox.front() {
                    let full_len = front.payload.len();
                    let n = core::cmp::min(buf.len(), full_len);
                    buf[..n].copy_from_slice(&front.payload[..n]);
                    let peer = Some(make_sockaddr_in(front.peer_addr, front.peer_port));
                    self.stash_inet4_recv_ancillary(front.inet4_rx);
                    if !peek {
                        inbox.pop_front();
                        rmem.release(full_len + DGRAM_TRUESIZE_OVERHEAD);
                        // Emptied under the state lock: drop POLL_IN so a
                        // blocking receiver that arms next parks rather than
                        // spinning on a stale "readable".
                        if inbox.is_empty() {
                            self.dgram_readiness.set(0, narf_filesystem::POLL_IN);
                        }
                        narf_net::udp_rx::datagram_read(self.net_ns_id());
                    }
                    // `copied < ulen` sets MSG_TRUNC and `flags & MSG_TRUNC`
                    // returns the datagram's real length
                    // (`net/ipv4/udp.c:1840-1841`, `:1905-1906`); the
                    // syscall layer applies both from this.
                    if n < full_len {
                        return SocketOpResult::ReceivedTruncated {
                            copied: n,
                            full_len,
                            peer,
                        };
                    }
                    return SocketOpResult::Received { n, peer };
                }
            }
            break;
        }
        // Empty queue. After SHUT_RD the wait returns 0 instead of blocking
        // (`__skb_wait_for_more_packets`, `net/core/datagram.c:104-105`);
        // otherwise EAGAIN / block. An unbound socket is no different — UDP
        // is not connection-based, so there is no ENOTCONN
        // (`net/core/datagram.c:110-113`).
        if self.sk_shutdown() & RCV_SHUTDOWN != 0 {
            return SocketOpResult::Received { n: 0, peer: None };
        }
        SocketOpResult::Err(SockError::WouldBlock)
    }

    /// `shutdown(2)` — `inet_shutdown` (`net/ipv4/af_inet.c:893`).
    pub(super) fn inet_dgram_shutdown(&self, how: u32) -> SocketOpResult {
        // `how++` maps SHUT_RD/WR/RDWR onto the RCV/SEND bits; anything
        // else is EINVAL (`net/ipv4/af_inet.c:901-905`).
        if how > 2 {
            return SocketOpResult::Err(SockError::InvalidArg);
        }
        let bits = (how + 1) as u8 & SHUTDOWN_MASK;
        self.sk_shutdown.fetch_or(bits, Ordering::AcqRel);
        // Wake anyone parked on the socket: a reader must see EOF
        // (`sk_state_change`, `net/ipv4/af_inet.c:943`).
        self.dgram_readiness.set(narf_filesystem::POLL_IN, 0);
        self.dgram_readiness.notify(narf_filesystem::POLL_IN);
        narf_net::readiness::notify(0);
        // An unconnected UDP socket is `TCP_CLOSE`: the bits are still set
        // but the call reports ENOTCONN (`net/ipv4/af_inet.c:917-923`).
        if self.udp_connected() {
            SocketOpResult::Ok(0)
        } else {
            SocketOpResult::Err(SockError::NotConnected)
        }
    }

    /// Poll bits for an AF_INET datagram socket — `datagram_poll`
    /// (`net/core/datagram.c:882`).
    pub(super) fn inet_dgram_poll_bits(&self, readable: bool) -> u32 {
        let mut bits = narf_filesystem::POLL_OUT;
        if readable {
            bits |= narf_filesystem::POLL_IN;
        }
        if self.pending_error.lock().is_some() || self.has_inet_err() {
            bits |= narf_filesystem::POLL_ERR;
        }
        let shut = self.sk_shutdown();
        if shut & RCV_SHUTDOWN != 0 {
            bits |= narf_filesystem::POLL_IN;
        }
        if shut == SHUTDOWN_MASK {
            bits |= narf_filesystem::POLL_HUP;
        }
        bits
    }

    /// Drop this socket's binding on close.
    pub(super) fn inet_dgram_unregister(&self, port: u16) {
        let ns = self.net_ns_id();
        if let Some(map) = INET_DGRAM_BOUND.lock().as_mut() {
            unhash(map, ns, port, self);
        }
        super::inet_port::release(self, port);
    }
}
