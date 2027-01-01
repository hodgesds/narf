// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! ICMP socket layer — echo (SOCK_DGRAM IPPROTO_ICMP) and raw
//! (SOCK_RAW IPPROTO_ICMP).
//!
//! References (clean-room):
//! - RFC 792 — ICMP. <https://datatracker.ietf.org/doc/html/rfc792>
//! - Linux net/ipv4/icmp.c — `icmp_rcv` dispatch (line ~1067),
//!   echo-request/reply handling (`icmp_echo`, `ping_rcv`), error
//!   routing back to originating sockets (`icmp_err` / `udp_err`),
//!   ping_group_range.
//! - Linux net/ipv4/raw.c — raw socket RX delivery (`raw_rcv`), filter.
//!
//! Two socket kinds:
//!
//! 1. **Echo socket** (`IcmpEchoSocket`): sends Echo Requests and
//!    receives the Echo Replies that carry its identifier.  Mirrors the
//!    Linux `SOCK_DGRAM`/`IPPROTO_ICMP` ping socket introduced by
//!    net.ipv4.ping_group_range: a request leaves no record, and the
//!    unread replies are limited by the socket's receive buffer.
//!
//! 2. **Raw ICMP socket** (`IcmpRawSocket`): receives every ICMP
//!    packet whose source IP matches an optional filter.
//!
//! Error routing: when an ICMP Dest Unreach or Time Exceeded arrives,
//! `deliver_error` extracts the embedded original IP+UDP/TCP header,
//! looks up the originating UDP socket, and enqueues a `SockError`
//! on it.  TCP errors are also delivered to the TCB table (simple
//! state-machine reset on Dest Unreach).

extern crate alloc;

use crate::tcb_map::TcbMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU16, AtomicUsize, Ordering};

use narf_lib::readiness::Readiness;
use narf_lib::sync::{lock_with_spare, vec_snapshot_pre_reserved, IrqSafeSpinLock};
use narf_lib::sysctl::ipv4_net::{is_on, NetKey};
use narf_lib::tcb_map::TcbQueue;

use crate::icmp_err::ErrorRx;
use crate::icmp_mib::{count, Count};
use crate::iface;
use crate::pkt::{
    ip_checksum, set_ipv4_checksum, write_eth_header, write_ipv4_header, ETHERTYPE_IPV4,
    ETH_HDR_LEN, ICMP_ECHO_REPLY, ICMP_ECHO_REQUEST, IPV4_HDR_LEN, IP_PROTO_ICMP, IP_PROTO_TCP,
    IP_PROTO_UDP,
};
use crate::pkt_icmp_extra::{
    ICMP_ADDRESS, ICMP_ADDRESS_REPLY, ICMP_DEST_UNREACHABLE, ICMP_PARAMETER_PROBLEM, ICMP_REDIRECT,
    ICMP_SOURCE_QUENCH, ICMP_TIMESTAMP, ICMP_TIME_EXCEEDED,
};
use crate::tcp_stack::nf_tx_filter_in;
use crate::udp_sock::{deliver_icmp_error_in, SockError};

pub mod raw;

// ── Who may open an echo socket ────────────────────────────────────

/// `inet_init_net`: "Sane defaults - nobody may create ping sockets. Boot
/// scripts should set this to distro-specific group."
pub const NO_PING_GROUPS: (u32, u32) = (1, 0);

/// `net.ipv4.ping_group_range` of the namespaces where it was set: the first
/// and the last group, as the initial user namespace numbers them.
static PING_GROUP_RANGE: IrqSafeSpinLock<TcbMap<u64, (u32, u32)>> =
    IrqSafeSpinLock::new(TcbMap::new());

/// `inet_get_ping_group_range_net`.
pub fn ping_group_range(net_ns_id: u64) -> (u32, u32) {
    PING_GROUP_RANGE
        .lock()
        .get(&net_ns_id)
        .copied()
        .unwrap_or(NO_PING_GROUPS)
}

/// `set_ping_group_range`.
pub fn set_ping_group_range(net_ns_id: u64, range: (u32, u32)) {
    PING_GROUP_RANGE.lock().insert(net_ns_id, range);
}

// ── Received ICMP datagram ─────────────────────────────────────────

#[derive(Clone, Debug)]
pub struct IcmpDatagram {
    /// Source IP.
    pub src: [u8; 4],
    /// ICMP type.
    pub icmp_type: u8,
    /// ICMP code.
    pub icmp_code: u8,
    /// Full ICMP payload (after the 4-byte type/code/checksum header).
    pub payload: Vec<u8>,
}

// ── Echo socket ────────────────────────────────────────────────────

/// An Echo Reply on a socket's receive queue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EchoReply {
    /// The ICMP message as it came.
    pub message: Vec<u8>,
    pub ip: ReplyIp,
    /// What else control messages show of the packet.
    pub headers: crate::rx_headers::RxHeaders,
}

/// The IP header and the arrival of an [`EchoReply`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplyIp {
    /// With the source address (`ip_hdr(skb)->saddr`).
    V4([u8; 4], EchoRxMeta),
    V6(crate::ipv6::icmp6_sock::Icmp6Rx),
}

impl EchoReply {
    /// `skb->truesize`: the ICMP message, the headers that are kept with it and the
    /// buffer's own cost.
    fn truesize(&self) -> usize {
        self.message.len() + self.headers.size() + crate::raw_sock::SKB_TRUESIZE_OVERHEAD
    }

    fn seq(&self) -> u16 {
        self.message
            .get(6..8)
            .map_or(0, |seq| u16::from_be_bytes([seq[0], seq[1]]))
    }
}

/// `sk->sk_receive_queue` and what it is charged (`sk_rmem_alloc`).
#[derive(Debug, Default)]
struct EchoRxQueue {
    replies: TcbQueue<EchoReply>,
    rmem: usize,
}

const ICMP_FRAG_NEEDED: u8 = 4;
const NR_ICMP_UNREACH: u8 = 15;
/// The Echo header in front of the payload.
const ICMP_ECHO_HDR_LEN: usize = 8;
/// `sysctl_rmem_default`: `sk_rcvbuf` of a new socket.
pub(crate) const RMEM_DEFAULT: usize = 212_992;

/// What `ping_recvmsg` → `ip_cmsg_recv` reports about an Echo Reply: its IP
/// header's TTL and TOS (IP_TTL / IP_TOS), the device it arrived on and the
/// address it was sent to (IP_PKTINFO).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EchoRxMeta {
    pub ttl: u8,
    pub tos: u8,
    pub ifindex: u32,
    pub dst: [u8; 4],
    /// `skb->mark`.
    pub mark: u32,
    /// The options of its IP header.
    pub options: crate::ip_options::RxOptions,
    /// `skb->tstamp` (CLOCK_REALTIME nanoseconds) and the driver's
    /// `skb_hwtstamps`, set when the reply is queued (`sock_recv_cmsgs`).
    pub tstamp_ns: i64,
    pub hwtstamp_ns: Option<u64>,
}

/// What `ping_v4_sendmsg` takes from the socket and the control messages for one
/// message.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EchoSendOpts {
    /// `inet->inet_saddr` (a bound address); `None` lets the route choose.
    pub src: Option<[u8; 4]>,
    /// `ipc.oif`: `sk_bound_dev_if`, else IP_UNICAST_IF; 0 routes freely.
    pub oif: u32,
    /// `skb->priority`: `ipc.sockc.priority` (`sk_priority`, or this send's
    /// `SO_PRIORITY` cmsg; `ip_setup_cork` → `__ip_make_skb`).
    pub priority: u32,
    /// `sk_mark`, `sk_uid` and `ipc.tos`, by which the rules route the message. The
    /// header has that type of service.
    pub route_by: crate::route::RouteBy,
    /// An extended echo request (`ICMP_EXT_ECHO`) instead of an echo request.
    pub probe: bool,
    /// `ipc.ttl` (`IP_TTL`), else that of the route or `net.ipv4.ip_default_ttl`.
    pub ttl: Option<u8>,
    /// `RT_SCOPE_LINK` (`SO_DONTROUTE`): only a route without a gateway.
    pub onlink: bool,
    /// `ipc.opt`, and the destination in the end: with a source route the message is
    /// sent to its first node.
    pub ip_options: Option<(Arc<crate::ip_options::IpOptions>, [u8; 4])>,
}

impl EchoSendOpts {
    /// `opt->optlen`.
    fn optlen(&self) -> usize {
        self.ip_options.as_ref().map_or(0, |(opt, _)| opt.len())
    }

    /// The packets of `proto` that are sent so.
    pub(crate) fn flow(&self, proto: u8) -> crate::route::SocketFlow {
        crate::route::SocketFlow {
            by: self.route_by,
            src: self.src.unwrap_or([0; 4]),
            proto,
            ..Default::default()
        }
    }
}

/// An ICMP echo socket, over IPv4 or IPv6.  Represents a single `ping` session.
#[derive(Debug)]
pub struct IcmpEchoSocket {
    /// `inet_num`, which [`crate::ping_table`] gives; 0 for none.
    identifier: AtomicU16,
    pub net_ns_id: u64,
    pub inet6: bool,
    rx: IrqSafeSpinLock<EchoRxQueue>,
    /// `sk->sk_filter`.
    filter: IrqSafeSpinLock<Option<crate::raw_sock::SkFilter>>,
    /// `sk->sk_rcvbuf`.
    rcvbuf: AtomicUsize,
    /// `ping_poll`: writable while the socket is live and readable once any
    /// matching Echo Reply is queued. This is intentionally a per-socket cell
    /// rather than the old global re-poll fallback so an ICMP reply wakes only
    /// the task that owns its echo socket.
    readiness: Readiness,
}

impl IcmpEchoSocket {
    /// A socket without an identifier.
    #[must_use]
    pub fn new(net_ns_id: u64, inet6: bool) -> Self {
        Self {
            identifier: AtomicU16::new(0),
            net_ns_id,
            inet6,
            rx: IrqSafeSpinLock::new(EchoRxQueue::default()),
            filter: IrqSafeSpinLock::new(None),
            rcvbuf: AtomicUsize::new(RMEM_DEFAULT),
            readiness: Readiness::new(crate::raw_sock::POLL_OUT),
        }
    }

    /// The identifier of its Echo Requests, 0 before it has one.
    #[must_use]
    pub fn identifier(&self) -> u16 {
        self.identifier.load(Ordering::Acquire)
    }

    pub(crate) fn set_identifier(&self, identifier: u16) {
        self.identifier.store(identifier, Ordering::Release);
    }

    /// `sk->sk_filter`.
    pub fn set_filter(&self, filter: Option<crate::raw_sock::SkFilter>) {
        let _before = core::mem::replace(&mut *self.filter.lock(), filter);
    }

    /// `ping_queue_rcv_skb`: queue `reply`, or drop it when the socket's filter does or
    /// the queue is charged up to the receive buffer (`sock_queue_rcv_skb`).
    pub(crate) fn queue(&self, mut reply: EchoReply) {
        let filter = self.filter.lock().clone();
        if let Some(filter) = filter {
            match kept_by(&filter, self.net_ns_id, &reply) {
                0 => return,
                kept => reply.message.truncate(kept),
            }
        }
        {
            let mut rx = self.rx.lock();
            if rx.rmem >= self.rcvbuf.load(Ordering::Relaxed) {
                return;
            }
            rx.rmem += reply.truesize();
            narf_memory::debug_assert_shared(reply.message.as_slice());
            rx.replies.push_back(reply);
            self.sync_readiness(&rx);
        }
        self.readiness.notify(crate::raw_sock::POLL_IN);
        crate::readiness::notify(0);
    }

    /// The oldest reply. `peek` leaves it queued, as `recvmsg(MSG_PEEK)` requires.
    pub fn receive(&self, peek: bool) -> Option<EchoReply> {
        let mut rx = self.rx.lock();
        if peek {
            return rx.replies.front().cloned();
        }
        self.take_reply(&mut rx, 0)
    }

    /// `sk_rmem_alloc`: what the replies that wait are charged.
    #[must_use]
    pub fn queued(&self) -> usize {
        self.rx.lock().rmem
    }

    /// The length of the oldest reply, which stays there (SIOCINQ, FIONREAD).
    #[must_use]
    pub fn next_len(&self) -> Option<usize> {
        self.rx
            .lock()
            .replies
            .front()
            .map(|reply| reply.message.len())
    }

    /// `sk->sk_rcvbuf`: the charge at which arriving replies are dropped.
    pub fn set_rcvbuf(&self, rcvbuf: usize) {
        self.rcvbuf.store(rcvbuf, Ordering::Relaxed);
    }

    fn sync_readiness(&self, rx: &EchoRxQueue) {
        let readable = !rx.replies.is_empty();
        self.readiness.set(
            crate::raw_sock::POLL_OUT
                | if readable {
                    crate::raw_sock::POLL_IN
                } else {
                    0
                },
            if readable {
                0
            } else {
                crate::raw_sock::POLL_IN
            },
        );
    }

    /// Durable readiness source for a Linux-compatible ICMP ping socket.
    #[must_use]
    pub fn readiness(&self) -> &Readiness {
        &self.readiness
    }

    /// `ping_poll`'s live readiness mask.
    #[must_use]
    pub fn poll_mask(&self) -> u32 {
        let mut mask = crate::raw_sock::POLL_OUT;
        if !self.rx.lock().replies.is_empty() {
            mask |= crate::raw_sock::POLL_IN;
        }
        mask
    }

    /// Take the reply at `at` off the queue (`skb_free_datagram`: its charge
    /// goes back).
    fn take_reply(&self, rx: &mut EchoRxQueue, at: usize) -> Option<EchoReply> {
        let reply = rx.replies.remove(at)?;
        rx.rmem -= reply.truesize();
        self.sync_readiness(rx);
        Some(reply)
    }
}

/// How many bytes of `reply` the filter keeps (`sk_filter`). It sees the ICMP message,
/// and the IP header at `SKF_NET_OFF`.
fn kept_by(filter: &crate::raw_sock::SkFilter, net_ns_id: u64, reply: &EchoReply) -> usize {
    let message = &reply.message;
    let (packet, protocol, ifindex) = match &reply.ip {
        ReplyIp::V4(src, rx) => {
            let len = IPV4_HDR_LEN + message.len();
            let mut packet = alloc::vec![0; len];
            write_ipv4_header(&mut packet, len as u16, IP_PROTO_ICMP, *src, rx.dst);
            (packet[1], packet[8]) = (rx.tos, rx.ttl);
            set_ipv4_checksum(&mut packet[..IPV4_HDR_LEN]);
            packet[IPV4_HDR_LEN..].copy_from_slice(message);
            (packet, ETHERTYPE_IPV4, rx.ifindex)
        }
        ReplyIp::V6(rx) => {
            let protocol = crate::pkt_ipv6::NEXT_HEADER_ICMPV6;
            return rx.kept_by(filter, net_ns_id, protocol, message);
        }
    };
    kept_of(filter, net_ns_id, (&packet, message), protocol, ifindex)
}

/// How many bytes of `message`, with which the IP `packet` of `protocol` (`ETH_P_*`) ends,
/// the filter keeps.
pub(crate) fn kept_of(
    filter: &crate::raw_sock::SkFilter,
    net_ns_id: u64,
    (packet, message): (&[u8], &[u8]),
    protocol: u16,
    ifindex: u32,
) -> usize {
    use crate::raw_sock::{SkFilter, SkFilterSkb};
    const ARPHRD_ETHER: u16 = 1;
    let kept = match filter {
        SkFilter::Ebpf(prog) => prog.run(&SkFilterSkb {
            data: message,
            protocol,
            pkt_type: 0,
            ifindex,
        }),
        SkFilter::Classic(prog) => crate::cbpf::run(
            prog,
            &crate::cbpf::SkbView {
                frame: packet,
                data_off: packet.len() - message.len(),
                len: message.len(),
                mac_off: 0,
                net_off: 0,
                protocol,
                pkt_type: 0,
                ifindex,
                hatype: iface::by_index_in(net_ns_id, ifindex)
                    .map_or(ARPHRD_ETHER, |dev| dev.hatype()),
                vlan: None,
                queue_mapping: 0,
                hash: 0,
            },
        ),
    };
    (kept as usize).min(message.len())
}

// ── Raw ICMP socket ────────────────────────────────────────────────

/// Filter applied when delivering ICMP packets to a raw socket.
#[derive(Copy, Clone, Debug)]
pub enum IcmpFilter {
    /// Accept packets from any source.
    Any,
    /// Accept only from this source IP.
    SrcIp([u8; 4]),
}

/// An ICMP raw socket receives every ICMP packet that matches its filter.
#[derive(Debug)]
pub struct IcmpRawSocket {
    pub net_ns_id: u64,
    pub filter: IcmpFilter,
    pub rx_queue: IrqSafeSpinLock<TcbQueue<IcmpDatagram>>,
}

impl IcmpRawSocket {
    fn new(net_ns_id: u64, filter: IcmpFilter) -> Self {
        Self {
            net_ns_id,
            filter,
            rx_queue: IrqSafeSpinLock::new(TcbQueue::new()),
        }
    }
}

// ── Global socket tables ───────────────────────────────────────────

// Raw ICMP delivery intentionally fans out to every matching raw listener in
// one namespace, but unrelated network namespaces must not serialize their
// fanouts behind one global list lock.
const RAW_SOCKET_SHARDS: usize = 64;

#[repr(align(64))]
struct RawSocketShard {
    sockets: IrqSafeSpinLock<Vec<Arc<IcmpRawSocket>>>,
}

impl RawSocketShard {
    const fn new() -> Self {
        Self {
            sockets: IrqSafeSpinLock::new(Vec::new()),
        }
    }
}

static RAW_SOCKETS: [RawSocketShard; RAW_SOCKET_SHARDS] =
    [const { RawSocketShard::new() }; RAW_SOCKET_SHARDS];

#[inline]
fn raw_socket_shard(net_ns_id: u64) -> &'static RawSocketShard {
    let mixed = net_ns_id ^ net_ns_id.rotate_right(29);
    &RAW_SOCKETS[mixed as usize & (RAW_SOCKET_SHARDS - 1)]
}

// ── Public API ─────────────────────────────────────────────────────

/// Open a new ICMP echo socket in the initial namespace
/// ([`icmp_echo_open_in`]).
pub fn icmp_echo_open() -> Option<Arc<IcmpEchoSocket>> {
    icmp_echo_open_in(0)
}

/// `ping_get_port` with no identifier asked for: a socket with one that is
/// free in the namespace, or `None` when sockets hold all of them.
pub fn icmp_echo_open_in(net_ns_id: u64) -> Option<Arc<IcmpEchoSocket>> {
    let sock = Arc::new(IcmpEchoSocket::new(net_ns_id, false));
    let place = crate::ping_table::PingPlace::default();
    crate::ping_table::get_port(&sock, 0, place).then_some(sock)
}

/// Close an echo socket.
pub fn icmp_echo_close(sock: &Arc<IcmpEchoSocket>) {
    crate::ping_table::unhash(sock);
}

/// Send an ICMP Echo Request to `target`. Call `icmp_echo_recv_reply` to
/// collect the Echo Reply.
///
/// `pmtudisc` is the socket's IP_MTU_DISCOVER mode and `inet_id` its
/// `inet_id` counter when it is connected (see
/// [`crate::ip_output::select_ident`]). A request larger than the MTU is
/// fragmented as `ip_append_data` + `ip_do_fragment` would.
///
/// Mirrors Linux `ping_v4_sendmsg` (net/ipv4/ping.c).
pub fn icmp_echo_send(
    sock: &Arc<IcmpEchoSocket>,
    target: [u8; 4],
    seq: u16,
    payload: &[u8],
    pmtudisc: i32,
    inet_id: Option<&core::sync::atomic::AtomicU16>,
) -> Result<(), IcmpError2> {
    icmp_echo_send_with(
        sock,
        target,
        seq,
        payload,
        pmtudisc,
        inet_id,
        EchoSendOpts::default(),
    )
}

/// [`icmp_echo_send`] with the socket's bound address and output device
/// (`ping_v4_sendmsg`: `ipc.oif`, `inet->inet_saddr`). With an `oif` only
/// that device's routes count and its neighbour table resolves the next
/// hop, as for a bound UDP socket.
pub fn icmp_echo_send_with(
    sock: &Arc<IcmpEchoSocket>,
    target: [u8; 4],
    seq: u16,
    payload: &[u8],
    pmtudisc: i32,
    inet_id: Option<&core::sync::atomic::AtomicU16>,
    opts: EchoSendOpts,
) -> Result<(), IcmpError2> {
    icmp_echo_send_tstamped(sock, target, seq, payload, pmtudisc, inet_id, opts, None)
}

/// [`icmp_echo_send_with`] with the request's `SO_TIMESTAMPING` request
/// (`ip_setup_cork` → `cork->tx_flags`, the key `__ip_append_data` took),
/// which rides its first fragment.
#[allow(clippy::too_many_arguments)]
pub fn icmp_echo_send_tstamped(
    sock: &Arc<IcmpEchoSocket>,
    target: [u8; 4],
    seq: u16,
    payload: &[u8],
    pmtudisc: i32,
    inet_id: Option<&core::sync::atomic::AtomicU16>,
    opts: EchoSendOpts,
    tstamp: Option<crate::sock_tstamp::TxReq>,
) -> Result<(), IcmpError2> {
    // `ping_v4_sendmsg`: `len > 0xFFFF` → -EMSGSIZE before any routing work;
    // `len` is the whole ICMP message, echo header included.
    let icmp_len = 8 + payload.len(); // 8-byte ICMP echo header
    let info = iface::TxSkbInfo {
        priority: opts.priority,
        rx_queue: None,
        edt_ns: 0,
        ..Default::default()
    };
    if icmp_len > 0xFFFF {
        return Err(IcmpError2::MsgTooLong);
    }
    let iface::Ipv4Egress {
        dev: iface,
        nexthop,
        src,
        metrics: route,
    } = {
        let sent = opts.flow(IP_PROTO_ICMP);
        let flow = crate::route::Flow4 {
            onlink: opts.onlink,
            ..crate::route::Flow4::sent(sock.net_ns_id, target, &sent)
        };
        let found = iface::ethernet_route_for(flow, opts.oif);
        if let Err(errno) = &found {
            crate::ip_mib::no_route(sock.net_ns_id, *errno);
        }
        found.map_err(IcmpError2::Route)?
    };
    let src_ip = opts.src.filter(|s| *s != [0; 4]).unwrap_or(src);
    // `ip_append_data` (`ip_setup_cork` + `__ip_append_data`), before the
    // neighbour is resolved.
    let (mtu, pmtudisc) =
        crate::ip_output::fragsize(sock.net_ns_id, target, pmtudisc, iface.mtu, &route);
    let optlen = opts.optlen();
    match crate::ip_output::append_check(pmtudisc, mtu, icmp_len + optlen) {
        Ok(()) => {}
        Err(crate::ip_output::AppendError::NetUnreach) => {
            return Err(IcmpError2::NetworkUnreachable)
        }
        Err(crate::ip_output::AppendError::MsgSize { info }) => {
            return Err(IcmpError2::LocalMsgSize {
                info: info - optlen as u32,
            })
        }
    }
    // The route's next hop, not the target — see `udp_sock.rs` and Linux's
    // `ip_neigh_for_gw()`. Pinging anything off-link ARPed the remote address
    // on the local link and failed. `ping_v4_sendmsg` never waits for the
    // neighbour: an unresolved one gets the request queued on it below.
    let dst_mac = if target == [255, 255, 255, 255] {
        Some([0xFF; 6])
    } else {
        crate::arp_cache::lookup(&iface.name, nexthop)
    };

    // Build: Eth + IPv4 + ICMP echo request — straight in a buffer of the
    // zero-copy pool of the queue the driver picks when it leaves whole to
    // a resolved neighbour, in memory otherwise.
    let ip_total = IPV4_HDR_LEN + icmp_len;
    let frame_len = ETH_HDR_LEN + ip_total;
    let mut frame = if dst_mac.is_some() && ip_total <= mtu as usize && optlen == 0 {
        let probe =
            crate::rss::flow_probe_ipv4(src_ip, target, IP_PROTO_ICMP, sock.identifier(), 0);
        iface.tx_buf(frame_len, &probe, info)
    } else {
        iface::TxBuf::mem(frame_len)
    };

    write_eth_header(
        &mut frame,
        dst_mac.unwrap_or([0; 6]),
        iface.mac,
        ETHERTYPE_IPV4,
    );
    write_ipv4_header(
        &mut frame[ETH_HDR_LEN..],
        ip_total as u16,
        IP_PROTO_ICMP,
        src_ip,
        target,
    );
    frame[ETH_HDR_LEN + 1] = opts.route_by.tos;
    let ttl = opts.ttl;
    frame[ETH_HDR_LEN + 8] = ttl.unwrap_or_else(|| route.ttl(sock.net_ns_id));
    // `__ip_make_skb`: DF from IP_MTU_DISCOVER, then `ip_select_ident`.
    crate::ip_output::make_header(
        sock.net_ns_id,
        &mut frame[ETH_HDR_LEN..ETH_HDR_LEN + IPV4_HDR_LEN],
        pmtudisc,
        mtu - optlen as u32,
        inet_id,
    );
    set_ipv4_checksum(&mut frame[ETH_HDR_LEN..ETH_HDR_LEN + IPV4_HDR_LEN]);

    let icmp_off = ETH_HDR_LEN + IPV4_HDR_LEN;
    frame[icmp_off] = if opts.probe {
        crate::icmp_probe::REQUEST
    } else {
        ICMP_ECHO_REQUEST
    };
    frame[icmp_off + 1] = 0; // code
    frame[icmp_off + 2] = 0; // checksum placeholder
    frame[icmp_off + 3] = 0;
    frame[icmp_off + 4..icmp_off + 6].copy_from_slice(&sock.identifier().to_be_bytes());
    frame[icmp_off + 6..icmp_off + 8].copy_from_slice(&seq.to_be_bytes());
    if !payload.is_empty() {
        frame[icmp_off + 8..icmp_off + 8 + payload.len()].copy_from_slice(payload);
    }
    let cs = ip_checksum(&frame[icmp_off..icmp_off + icmp_len]);
    frame[icmp_off + 2..icmp_off + 4].copy_from_slice(&cs.to_be_bytes());
    crate::icmp_mib::sent(sock.net_ns_id, frame[icmp_off]);
    if let Some((opt, destination)) = &opts.ip_options {
        frame = iface::TxBuf::Mem(opt.insert(&frame, ETH_HDR_LEN, *destination));
    }

    let verdict = nf_tx_filter_in(sock.net_ns_id, &iface.name, &mut frame[ETH_HDR_LEN..]);
    if verdict != crate::netfilter::Verdict::Accept {
        frame.discard(&iface);
        // `nf_hook_slow`: NF_DROP is -EPERM to the sender.
        return if verdict == crate::netfilter::Verdict::Drop {
            // `ip_send_skb`.
            crate::ip_mib::count(sock.net_ns_id, crate::ip_mib::Ip::OutDiscards);
            Err(IcmpError2::NotPermitted)
        } else {
            Ok(())
        };
    }

    if dst_mac.is_none() {
        let mut frame = frame.into_vec(&iface);
        let net_ns_id = sock.net_ns_id;
        let ignore_df = crate::ip_output::ip_sk_ignore_df(pmtudisc);
        let len = frame.len();
        let source = crate::pkt::source_of(&frame);
        let on_device = iface.name.clone();
        let tstamp = tstamp.clone();
        let send: crate::arp_cache::NeighCont = alloc::boxed::Box::new(move |mac| {
            if let Some(mac) = mac {
                frame[..6].copy_from_slice(&mac);
                let mut tstamp = tstamp.as_ref();
                let _ = crate::ip_output::ip_finish_output(
                    net_ns_id,
                    &frame,
                    ETH_HDR_LEN,
                    mtu,
                    ignore_df,
                    |f| {
                        crate::sock_tstamp::xmit_tstamped(
                            &iface,
                            f,
                            crate::TxMeta::plain(),
                            info,
                            tstamp.take(),
                        )
                    },
                );
            }
        });
        crate::tcp_stack::neigh_output_for(net_ns_id, &on_device, nexthop, source, (len, send));
        return Ok(());
    }
    // `ip_finish_output`: a request that fits leaves as it was built (a
    // pool frame owned); a larger one is fragmented from memory. The
    // timestamp request rides the first fragment.
    let sent = if !crate::ip_output::needs_fragment(&frame, ETH_HDR_LEN, mtu) {
        crate::sock_tstamp::xmit_buf_tstamped(
            &iface,
            frame,
            crate::TxMeta::plain(),
            info,
            tstamp.as_ref(),
        )
        .map_err(|()| crate::ip_output::OutputError::Output)
    } else {
        let frame = frame.into_vec(&iface);
        let mut tstamp = tstamp.as_ref();
        crate::ip_output::ip_finish_output(
            sock.net_ns_id,
            &frame,
            ETH_HDR_LEN,
            mtu,
            crate::ip_output::ip_sk_ignore_df(pmtudisc),
            |f| {
                crate::sock_tstamp::xmit_tstamped(
                    &iface,
                    f,
                    crate::TxMeta::plain(),
                    info,
                    tstamp.take(),
                )
            },
        )
    };
    crate::ip_mib::sent_or_discarded(sock.net_ns_id, sent).map_err(|e| match e {
        crate::ip_output::OutputError::MsgSize => IcmpError2::MsgTooLong,
        crate::ip_output::OutputError::Output => IcmpError2::NoInterface,
    })
}

/// What is behind the Echo header.
fn payload_of(reply: &EchoReply) -> Vec<u8> {
    reply
        .message
        .get(ICMP_ECHO_HDR_LEN..)
        .unwrap_or_default()
        .to_vec()
}

/// Take the oldest Echo Reply with the given `seq`: its payload, or `None`
/// while none has arrived.
pub fn icmp_echo_poll_reply(sock: &Arc<IcmpEchoSocket>, seq: u16) -> Option<Vec<u8>> {
    let mut rx = sock.rx.lock();
    let at = rx.replies.iter().position(|reply| reply.seq() == seq)?;
    sock.take_reply(&mut rx, at).map(|reply| payload_of(&reply))
}

/// Receive the next Echo Reply: its sequence number, peer address and
/// payload. `peek` leaves the reply queued, as `recvmsg(MSG_PEEK)` requires.
pub fn icmp_echo_recv_reply(
    sock: &Arc<IcmpEchoSocket>,
    peek: bool,
) -> Option<(u16, [u8; 4], Vec<u8>)> {
    icmp_echo_recv_reply_meta(sock, peek).map(|(seq, peer, payload, _meta)| (seq, peer, payload))
}

/// An Echo Reply as `icmp_echo_recv_reply_meta` returns it: sequence,
/// peer, payload and what its IP header and arrival said.
pub type EchoReplyMeta = (u16, [u8; 4], Vec<u8>, EchoRxMeta);

/// [`icmp_echo_recv_reply`] plus what the reply's IP header and arrival
/// said ([`EchoRxMeta`]), for the receive control messages.
pub fn icmp_echo_recv_reply_meta(sock: &Arc<IcmpEchoSocket>, peek: bool) -> Option<EchoReplyMeta> {
    let reply = sock.receive(peek)?;
    match reply.ip {
        ReplyIp::V4(peer, rx) => Some((reply.seq(), peer, payload_of(&reply), rx)),
        ReplyIp::V6(_) => None,
    }
}

/// Open a raw ICMP socket. Receives all ICMP frames matching `filter`.
/// Mirrors Linux `raw_init_sk` (net/ipv4/raw.c) approach.
pub fn icmp_raw_open(filter: IcmpFilter) -> Arc<IcmpRawSocket> {
    icmp_raw_open_in(0, filter)
}

pub fn icmp_raw_open_in(net_ns_id: u64, filter: IcmpFilter) -> Arc<IcmpRawSocket> {
    let sock = Arc::new(IcmpRawSocket::new(net_ns_id, filter));
    let shard = raw_socket_shard(net_ns_id);
    lock_with_spare(|| shard.sockets.lock(), 1).push(sock.clone());
    sock
}

/// Close a raw ICMP socket.
pub fn icmp_raw_close(sock: &Arc<IcmpRawSocket>) {
    raw_socket_shard(sock.net_ns_id)
        .sockets
        .lock()
        .retain(|registered| !Arc::ptr_eq(registered, sock));
}

pub(crate) fn remove_namespace(net_ns_id: u64) {
    PING_GROUP_RANGE.lock().remove(&net_ns_id);
    crate::ping_table::remove_namespace(net_ns_id);
    raw_socket_shard(net_ns_id)
        .sockets
        .lock()
        .retain(|socket| socket.net_ns_id != net_ns_id);
}

/// Receive from a raw ICMP socket. Returns the next queued datagram.
pub fn icmp_raw_recv(sock: &Arc<IcmpRawSocket>) -> Option<IcmpDatagram> {
    sock.rx_queue.lock().pop_front()
}

/// ICMP socket error type.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum IcmpError2 {
    /// A netfilter rule dropped the packet on its way out (-EPERM).
    NotPermitted,
    /// The supplied IP_HDRINCL header is too short, or longer than the datagram.
    InvalidHeader,
    NoInterface,
    NetworkUnreachable,
    /// The errno of the route lookup (`ip_route_output_flow`).
    Route(i32),
    BufferTooSmall,
    /// The echo message is over 0xFFFF bytes (`ping_v4_sendmsg` → -EMSGSIZE
    /// before routing; no error-queue record).
    MsgTooLong,
    /// `__ip_append_data` → -EMSGSIZE: larger than the socket's
    /// IP_MTU_DISCOVER mode may send. `info` is `ip_local_error`'s `ee_info`
    /// (the MTU).
    LocalMsgSize {
        info: u32,
    },
}

/// Largest ICMP echo payload one IPv4 datagram carries: `0xFFFF` minus
/// the 20-byte IPv4 header and the 8-byte echo header.
pub const ICMP_ECHO_MAX_PAYLOAD: usize = 0xFFFF - IPV4_HDR_LEN - 8;

// ── RX dispatch ────────────────────────────────────────────────────
//
// Called from `tcp_stack::handle_ipv4` when protocol == IP_PROTO_ICMP.

/// Dispatch a received ICMP packet. `icmp_body` is the raw ICMP data
/// (type + code + checksum + rest-of-header + payload), with no IP hdr.
///
/// Mirrors Linux `icmp_rcv` (net/ipv4/icmp.c:1067).
pub fn on_icmp_rx(src_ip: [u8; 4], dst_ip: [u8; 4], icmp_body: &[u8]) {
    on_icmp_rx_in(0, src_ip, dst_ip, icmp_body);
}

pub fn on_icmp_rx_in(net_ns_id: u64, src_ip: [u8; 4], dst_ip: [u8; 4], icmp_body: &[u8]) {
    let meta = EchoRxMeta {
        dst: dst_ip,
        ..EchoRxMeta::default()
    };
    on_icmp_rx_meta(net_ns_id, src_ip, dst_ip, icmp_body, meta);
}

/// [`on_icmp_rx_in`] with the datagram's IP header TTL/TOS and arrival
/// device, which an Echo Reply carries up to its socket (`ip_cmsg_recv`).
pub fn on_icmp_rx_meta(
    net_ns_id: u64,
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    icmp_body: &[u8],
    meta: EchoRxMeta,
) {
    on_icmp_rx_csum(net_ns_id, src_ip, dst_ip, icmp_body, meta, false)
}

/// [`on_icmp_rx_meta`] for a packet whose driver set
/// `CHECKSUM_UNNECESSARY`: `icmp_rcv` → `skb_checksum_simple_validate`
/// skips the ICMP checksum.
pub fn on_icmp_rx_csum(
    net_ns_id: u64,
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    icmp_body: &[u8],
    meta: EchoRxMeta,
    csum_unnecessary: bool,
) {
    count(net_ns_id, Count::InMsgs);
    if !csum_unnecessary && ip_checksum(icmp_body) != 0 {
        count(net_ns_id, Count::InCsumErrors);
        count(net_ns_id, Count::InErrors);
        return;
    }
    let Some(&[icmp_type, icmp_code, ..]) = icmp_body.first_chunk::<ICMP_ECHO_HDR_LEN>() else {
        count(net_ns_id, Count::InErrors);
        return;
    };
    crate::icmp_mib::received(net_ns_id, icmp_type);
    // Raw sockets have it whatever is made of it here.
    deliver_to_raw(net_ns_id, src_ip, icmp_type, icmp_code, icmp_body);

    let question = crate::icmp_reply::Question {
        net_ns_id,
        src: src_ip,
        dst: dst_ip,
        meta: &meta,
    };
    if icmp_type == crate::icmp_probe::REQUEST {
        question.echo(icmp_body);
        return;
    }
    // RFC 1122, 3.2.2.6 and 3.2.2.8: what is sent to many hosts at once may be left without
    // an answer, and an error or an answer is for one.
    if is_for_many(net_ns_id, dst_ip) {
        let asks = matches!(icmp_type, ICMP_ECHO_REQUEST | ICMP_TIMESTAMP);
        let taken = if asks {
            !is_on(net_ns_id, NetKey::IcmpEchoIgnoreBroadcasts)
        } else {
            matches!(icmp_type, ICMP_ADDRESS | ICMP_ADDRESS_REPLY)
        };
        if !taken {
            count(net_ns_id, Count::InErrors);
            return;
        }
    }
    match icmp_type {
        ICMP_ECHO_REQUEST => question.echo(icmp_body),
        ICMP_TIMESTAMP => question.timestamp(icmp_body),
        // Deliver to waiting echo sockets.
        ICMP_ECHO_REPLY | crate::icmp_probe::REPLY => {
            handle_echo_reply(net_ns_id, src_ip, icmp_body, meta);
        }
        // `icmp_rcv` hands Parameter Problem to `icmp_unreach` as well, so
        // the originating socket sees EPROTO (`udp_err` / `tcp_v4_err`).
        // `icmp_redirect` hands a Redirect to the protocol of the packet too.
        ICMP_DEST_UNREACHABLE
        | ICMP_SOURCE_QUENCH
        | ICMP_TIME_EXCEEDED
        | ICMP_PARAMETER_PROBLEM
        | ICMP_REDIRECT => {
            // Route the error back to the originating socket.
            let rx = ErrorRx::now(meta.dst, meta.ifindex, meta.ttl, meta.tos);
            deliver_error_rx(net_ns_id, src_ip, (icmp_type, icmp_code), icmp_body, rx);
        }
        // `NR_ICMP_TYPES`: nobody knows what it is.
        _ if icmp_type > ICMP_ADDRESS_REPLY => count(net_ns_id, Count::InErrors),
        // `icmp_discard`.
        _ => {}
    }
}

/// `RTCF_BROADCAST | RTCF_MULTICAST`: a message to `dst` is for other hosts too.
fn is_for_many(net_ns_id: u64, dst: [u8; 4]) -> bool {
    crate::ip_local::is_multicast(dst)
        || (!iface::is_local_addr_in(net_ns_id, dst) && iface::is_broadcast_in(net_ns_id, dst))
}

/// Submit through the route's Ethernet device; queue unresolved next hops
/// on that same device until their ARP reply arrives. The first frame that
/// leaves has the request `tstamp`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn finish_output(
    ns: u64,
    mut frame: iface::TxBuf,
    iface: iface::NetIfaceSnapshot,
    nexthop: crate::route::Gateway,
    mac: Option<[u8; 6]>,
    mtu: u32,
    ignore_df: bool,
    info: iface::TxSkbInfo,
    tstamp: Option<crate::sock_tstamp::TxReq>,
) -> Result<(), crate::ip_output::OutputError> {
    let transmit = move |iface: &iface::NetIfaceSnapshot,
                         frame: &[u8],
                         mut tstamp: Option<&crate::sock_tstamp::TxReq>| {
        let plain = crate::TxMeta::plain();
        crate::ip_output::ip_finish_output(ns, frame, ETH_HDR_LEN, mtu, ignore_df, |f| {
            crate::sock_tstamp::xmit_tstamped(iface, f, plain, info, tstamp.take())
        })
    };
    if let Some(mac) = mac {
        frame[..6].copy_from_slice(&mac);
        if !crate::ip_output::needs_fragment(&frame, ETH_HDR_LEN, mtu) {
            let plain = crate::TxMeta::plain();
            let tstamp = tstamp.as_ref();
            return crate::sock_tstamp::xmit_buf_tstamped(&iface, frame, plain, info, tstamp)
                .map_err(|()| crate::ip_output::OutputError::Output);
        }
        return transmit(&iface, &frame.into_vec(&iface), tstamp.as_ref());
    }
    let mut frame = frame.into_vec(&iface);
    let name = iface.name.clone();
    let len = frame.len();
    let source = crate::pkt::source_of(&frame);
    let send: crate::arp_cache::NeighCont = alloc::boxed::Box::new(move |mac| {
        if let Some(mac) = mac {
            frame[..6].copy_from_slice(&mac);
            let _ = transmit(&iface, &frame, tstamp.as_ref());
        }
    });
    crate::tcp_stack::neigh_output_for(ns, &name, nexthop, source, (len, send));
    Ok(())
}

/// `ping_rcv`: queue an Echo Reply on the socket whose identifier it carries.
fn handle_echo_reply(net_ns_id: u64, src_ip: [u8; 4], icmp_body: &[u8], meta: EchoRxMeta) {
    if icmp_body.len() < ICMP_ECHO_HDR_LEN {
        return;
    }
    let identifier = u16::from_be_bytes([icmp_body[4], icmp_body[5]]);
    let mut to = [0; 16];
    to[..4].copy_from_slice(&meta.dst);
    let sock = crate::ping_table::lookup(net_ns_id, false, identifier, to, meta.ifindex);
    if let Some(sock) = sock {
        let rx = EchoRxMeta {
            tstamp_ns: crate::sock_tstamp::now_real_ns(),
            hwtstamp_ns: crate::sock_tstamp::current_rx_hwtstamp(),
            ..meta
        };
        sock.queue(EchoReply {
            message: icmp_body.to_vec(),
            ip: ReplyIp::V4(src_ip, rx),
            headers: crate::rx_headers::current(),
        });
    }
}

/// Route an ICMP error message back to the socket that originated the
/// triggering packet.  The error message embeds the original IP header
/// plus 8 bytes of the triggering datagram, which is enough to recover
/// the original `(proto, src_port, dst_ip, dst_port)`.
///
/// Mirrors Linux `icmp_err` → `udp_err` (net/ipv4/udp.c:633) and
/// `tcp_v4_err` (net/ipv4/tcp_ipv4.c:483).
pub fn deliver_error(from_ip: [u8; 4], icmp_type: u8, icmp_code: u8, icmp_body: &[u8]) {
    deliver_error_in(0, 0, from_ip, icmp_type, icmp_code, icmp_body);
}

/// [`deliver_error`] in a namespace, for an error that arrived on the device
/// `dif`, 0 if that is not known.
pub fn deliver_error_in(
    net_ns_id: u64,
    dif: u32,
    from_ip: [u8; 4],
    icmp_type: u8,
    icmp_code: u8,
    icmp_body: &[u8],
) {
    let rx = ErrorRx::now([0; 4], dif, 0, 0);
    deliver_error_rx(net_ns_id, from_ip, (icmp_type, icmp_code), icmp_body, rx);
}

/// [`deliver_error_in`] with how the error arrived.
pub(crate) fn deliver_error_rx(
    net_ns_id: u64,
    from_ip: [u8; 4],
    (icmp_type, icmp_code): (u8, u8),
    icmp_body: &[u8],
    mut rx: ErrorRx<[u8; 4]>,
) {
    let dif = rx.ifindex;
    // ICMP error body: [type code csum(2) rest(4) origIP+8bytes…]
    // The original IP header starts at offset 8.
    if icmp_body.len() < 8 + IPV4_HDR_LEN {
        count(net_ns_id, Count::InErrors);
        return;
    }
    // The quoted header is parsed leniently, as Linux does: `icmp_unreach`
    // requires only `ihl >= 5` and `icmp_socket_deliver` only
    // `ihl * 4 + 8` quoted bytes (net/ipv4/icmp.c). Its `total_length`
    // describes the ORIGINAL datagram, of which RFC 792 guarantees just the
    // IP header + 8 bytes, so `parse_ipv4` (which requires the whole
    // datagram) rejected every error quoting the minimum for a datagram
    // over 28 bytes — the error never reached the socket.
    let orig_ip_body = &icmp_body[8..];
    let ihl = ((orig_ip_body[0] & 0x0f) as usize) * 4;
    if ihl < IPV4_HDR_LEN && icmp_type != ICMP_REDIRECT {
        count(net_ns_id, Count::InErrors);
        return;
    }
    // `NR_ICMP_UNREACH`, `ICMP_EXC_FRAGTIME`: sockets hear neither of codes that there are
    // not, nor of a datagram that lost a fragment.
    if (icmp_type == ICMP_DEST_UNREACHABLE && icmp_code > NR_ICMP_UNREACH)
        || (icmp_type == ICMP_TIME_EXCEEDED && icmp_code == 1)
    {
        return;
    }
    let orig_src_ip = [
        orig_ip_body[12],
        orig_ip_body[13],
        orig_ip_body[14],
        orig_ip_body[15],
    ];
    let orig_dst_ip = [
        orig_ip_body[16],
        orig_ip_body[17],
        orig_ip_body[18],
        orig_ip_body[19],
    ];

    // "Some routers send bogus responses to broadcast frames."
    if icmp_type != ICMP_REDIRECT
        && !is_on(net_ns_id, NetKey::IcmpIgnoreBogusErrorResponses)
        && !iface::is_local_addr_in(net_ns_id, orig_dst_ip)
        && iface::is_broadcast_in(net_ns_id, orig_dst_ip)
    {
        let kind = (icmp_type, icmp_code);
        crate::ip_local::bogus_error((net_ns_id, dif), from_ip, kind, orig_dst_ip);
        return;
    }

    // `icmp_socket_deliver`: IPPROTO_RAW is for sending alone.
    let orig_protocol = orig_ip_body[9];
    if ihl < IPV4_HDR_LEN || orig_ip_body.len() < ihl + 8 || orig_protocol == 255 {
        count(net_ns_id, Count::InErrors);
        return;
    }
    let orig_l4 = &orig_ip_body[ihl..];
    let orig_src_port = u16::from_be_bytes([orig_l4[0], orig_l4[1]]);

    // `info` is the MTU of the link that a packet was too long for, or the pointer of a
    // parameter problem.
    let too_long = icmp_type == ICMP_DEST_UNREACHABLE && icmp_code == ICMP_FRAG_NEEDED;
    let info = if too_long {
        let reported = u16::from_be_bytes([icmp_body[6], icmp_body[7]]);
        match crate::ip_pmtu::told(net_ns_id, orig_protocol, reported) {
            Some(mtu) => mtu,
            None => return,
        }
    } else if icmp_type == ICMP_PARAMETER_PROBLEM {
        u32::from(icmp_body[4])
    } else if icmp_type == ICMP_REDIRECT {
        u32::from_be_bytes([icmp_body[4], icmp_body[5], icmp_body[6], icmp_body[7]])
    } else {
        0
    };
    if matches!(
        icmp_type,
        ICMP_DEST_UNREACHABLE | ICMP_TIME_EXCEEDED | ICMP_PARAMETER_PROBLEM
    ) {
        rx.original_len = u16::from(icmp_body[5]) * 4;
    }
    let quoted = crate::icmp_err::Quoted {
        net_ns_id,
        offender: from_ip,
        icmp_type,
        icmp_code,
        info,
        packet: orig_ip_body,
        transport: ihl,
        protocol: orig_protocol,
        local: orig_src_ip,
        peer: orig_dst_ip,
        rx,
    };
    crate::icmp_err::tell4(&quoted);
    if icmp_type == ICMP_REDIRECT {
        let Some(name) = redirect_device_name(net_ns_id, dif) else {
            return;
        };
        let said = crate::route::redirect::Redirect {
            dev: &name,
            code: icmp_code,
            from: from_ip,
            gateway: [icmp_body[4], icmp_body[5], icmp_body[6], icmp_body[7]],
        };
        redirected(net_ns_id, dif, orig_ip_body, ihl, &said);
        return;
    }

    let err = SockError {
        icmp_type,
        icmp_code,
        from_ip,
    };

    match orig_protocol {
        IP_PROTO_UDP => {
            // Nobody hears of a source quench.
            let errno = crate::udp_sock::icmp_err_convert(icmp_type, icmp_code)
                .map_or(0, |(errno, _hard)| errno as u32);
            // Deliver to the in-kernel UDP socket that sent the triggering
            // datagram.
            if errno != 0
                && deliver_icmp_error_in(net_ns_id, orig_src_ip, orig_src_port, err)
                && too_long
            {
                crate::ip_pmtu::update(net_ns_id, orig_dst_ip, info);
            }
            // Also hand it to the userspace datagram-socket layer (the
            // registry Firefox/QUIC use) for IP_RECVERR / MSG_ERRQUEUE.
            let orig_dst_port = u16::from_be_bytes([orig_l4[2], orig_l4[3]]);
            let heard = crate::udp_sock::notify_udp_icmp_error(&crate::udp_sock::UdpIcmpError {
                net_ns_id,
                local_ip: orig_src_ip,
                local_port: orig_src_port,
                peer_ip: orig_dst_ip,
                peer_port: orig_dst_port,
                icmp_type,
                icmp_code,
                errno,
                info,
                offender_ip: from_ip,
                payload: orig_l4[8..].to_vec(),
                rx: ErrorRx {
                    headers: ihl as u16 + 8,
                    ..rx
                },
            });
            if !heard && !crate::udp_sock::has_sender(net_ns_id, orig_src_ip, orig_src_port) {
                count(net_ns_id, Count::InErrors);
            }
        }
        IP_PROTO_TCP => {
            // Signal the TCP connection.
            // Bytes 4..8 of the quoted TCP header: the offending segment's
            // sequence number, which `tcp_v4_err` checks against the window.
            let orig_dst_port = u16::from_be_bytes([orig_l4[2], orig_l4[3]]);
            if crate::tcp::ip_fields::refuses_error4(
                net_ns_id,
                dif,
                (orig_src_ip, orig_src_port),
                (orig_dst_ip, orig_dst_port),
                orig_ip_body[8],
            ) {
                return;
            }
            let seq = u32::from_be_bytes([orig_l4[4], orig_l4[5], orig_l4[6], orig_l4[7]]);
            let (local, peer) = ((orig_src_ip, orig_src_port), (orig_dst_ip, orig_dst_port));
            if too_long {
                crate::tcp::pmtu::fragmentation_needed(net_ns_id, dif, (local, peer), seq, info);
                return;
            }
            let opening = (icmp_type != ICMP_SOURCE_QUENCH)
                .then(|| crate::tcp::icmp_error::opening4(net_ns_id, dif, local, peer, seq));
            if let Some(id) = opening.flatten() {
                crate::icmp_err::tell_opening4(id, &quoted);
            }
            let heard = crate::tcp_stack::signal_icmp_error_in(
                net_ns_id,
                dif,
                orig_src_ip,
                orig_src_port,
                orig_dst_ip,
                orig_dst_port,
                icmp_type,
                icmp_code,
                seq,
            );
            if !heard {
                count(net_ns_id, Count::InErrors);
            }
        }
        _ => {}
    }
}

// Keep the interface snapshot off the PMTU retransmit stack. Only a
// redirect needs it, and only its name is used after lookup.
#[inline(never)]
fn redirect_device_name(net_ns_id: u64, dif: u32) -> Option<alloc::string::String> {
    crate::iface::by_index_in(net_ns_id, dif).map(|dev| dev.name)
}

/// `tcp_v4_err`, `__udp4_lib_err` and `icmp_err` for ICMP_REDIRECT: a gateway tells of a
/// better one for the packet that `quoted` begins with, whose header has `ihl` bytes. For
/// other protocols than ICMP a socket has to have sent it, which may be a raw one
/// (`raw_err`).
fn redirected(
    net_ns_id: u64,
    dif: u32,
    quoted: &[u8],
    ihl: usize,
    said: &crate::route::redirect::Redirect<'_>,
) {
    let address = |at: usize| [quoted[at], quoted[at + 1], quoted[at + 2], quoted[at + 3]];
    let port = |at: usize| u16::from_be_bytes([quoted[ihl + at], quoted[ihl + at + 1]]);
    let (own, peer) = (address(12), address(16));
    if quoted[9] != IP_PROTO_ICMP && raw::has_sender(net_ns_id, dif, quoted) {
        crate::route::redirect::heard_of_datagram(net_ns_id, quoted, said);
    }
    let has_sender = match quoted[9] {
        IP_PROTO_TCP => {
            let seq = u32::from_be_bytes(address(ihl + 4));
            let ends = ((own, port(0)), (peer, port(2)));
            if !crate::tcp::core::redirected(net_ns_id, dif, ends, seq, said) {
                count(net_ns_id, Count::InErrors);
            }
            return;
        }
        IP_PROTO_UDP => {
            let has_sender = crate::udp_sock::has_sender(net_ns_id, own, port(0))
                || crate::udp_sock::notify_udp_icmp_error(&crate::udp_sock::UdpIcmpError {
                    net_ns_id,
                    local_ip: own,
                    local_port: port(0),
                    peer_ip: peer,
                    peer_port: port(2),
                    icmp_type: ICMP_REDIRECT,
                    icmp_code: said.code,
                    errno: 0,
                    info: 0,
                    offender_ip: said.from,
                    payload: Vec::new(),
                    rx: Default::default(),
                });
            if !has_sender {
                count(net_ns_id, Count::InErrors);
            }
            has_sender
        }
        IP_PROTO_ICMP => true,
        _ => false,
    };
    if has_sender {
        crate::route::redirect::heard_of_datagram(net_ns_id, quoted, said);
    }
}

fn deliver_to_raw(net_ns_id: u64, src_ip: [u8; 4], icmp_type: u8, icmp_code: u8, icmp_body: &[u8]) {
    let dg = IcmpDatagram {
        src: src_ip,
        icmp_type,
        icmp_code,
        payload: icmp_body[4..].to_vec(), // skip type/code/checksum/rest
    };
    let sockets = vec_snapshot_pre_reserved(&raw_socket_shard(net_ns_id).sockets);
    for sock in sockets
        .into_iter()
        .filter(|socket| socket.net_ns_id == net_ns_id)
    {
        let matches = match sock.filter {
            IcmpFilter::Any => true,
            IcmpFilter::SrcIp(ip) => ip == src_ip,
        };
        if matches {
            sock.rx_queue.lock().push_back(dg.clone());
        }
    }
}

// ── Tests ──────────────────────────────────────────────────────────

use narf_kernel_test::{kernel_test_in, TestResult};

/// An Echo Reply message to `id`.
fn echo_reply_body(id: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
    let mut body = alloc::vec![ICMP_ECHO_REPLY, 0, 0, 0];
    body.extend_from_slice(&id.to_be_bytes());
    body.extend_from_slice(&seq.to_be_bytes());
    body.extend_from_slice(payload);
    let cs = ip_checksum(&body);
    body[2..4].copy_from_slice(&cs.to_be_bytes());
    body
}

fn smoke_icmp_echo_send_recv_reply() -> TestResult {
    // Open an echo socket, inject a synthetic Echo Reply, and check
    // that `icmp_echo_poll_reply` returns it.
    let Some(sock) = icmp_echo_open() else {
        return TestResult::Fail("no free echo identifier");
    };
    let seq = 1u16;
    let icmp_body = echo_reply_body(sock.identifier(), seq, b"pong");
    handle_echo_reply(0, [10, 0, 0, 1], &icmp_body, EchoRxMeta::default());

    let result = icmp_echo_poll_reply(&sock, seq);
    icmp_echo_close(&sock);

    match result {
        Some(payload) => {
            if payload == b"pong" {
                TestResult::Pass
            } else {
                TestResult::Fail("echo reply payload mismatch")
            }
        }
        None => TestResult::Fail("echo reply not delivered to socket"),
    }
}
kernel_test_in!("net/icmp", smoke_icmp_echo_send_recv_reply);

/// Replies a program does not read stay within the socket's receive buffer,
/// a read makes room again, and a reply that was read leaves nothing behind.
fn smoke_icmp_echo_unread_replies_stay_within_rcvbuf() -> TestResult {
    const RCVBUF: usize = 16 * 1024;
    let Some(sock) = icmp_echo_open() else {
        return TestResult::Fail("no free echo identifier");
    };
    sock.set_rcvbuf(RCVBUF);
    let payload = [0x5a; 1000];
    let reply = |seq: u16| {
        let body = echo_reply_body(sock.identifier(), seq, &payload);
        handle_echo_reply(0, [10, 0, 0, 1], &body, EchoRxMeta::default());
    };
    for seq in 0..100 {
        reply(seq);
    }
    let (queued, rmem) = {
        let rx = sock.rx.lock();
        (rx.replies.len(), rx.rmem)
    };
    // The oldest reply is kept; peeking leaves the charge as it is.
    let peeked = icmp_echo_recv_reply(&sock, true).map(|(seq, _, _)| seq);
    let first = icmp_echo_recv_reply(&sock, false);
    reply(500);
    let refilled = sock.rx.lock().replies.len();
    let mut last = None;
    while let Some((seq, _, _)) = icmp_echo_recv_reply(&sock, false) {
        last = Some(seq);
    }
    let left = sock.rx.lock().rmem;
    let mask = sock.poll_mask();
    icmp_echo_close(&sock);

    // `sk_rmem_alloc >= sk_rcvbuf` refuses a reply, so the last one accepted
    // may pass the limit.
    let each = ICMP_ECHO_HDR_LEN + payload.len() + crate::raw_sock::SKB_TRUESIZE_OVERHEAD;
    if queued != RCVBUF.div_ceil(each) || rmem != queued * each {
        return TestResult::Fail("unread echo replies were not limited by the receive buffer");
    }
    if peeked != Some(0) || first != Some((0, [10, 0, 0, 1], payload.to_vec())) {
        return TestResult::Fail("the oldest echo reply was not the one read");
    }
    if refilled != queued || last != Some(500) {
        return TestResult::Fail("reading a reply did not make room for another");
    }
    if left != 0 || mask & crate::raw_sock::POLL_IN != 0 {
        return TestResult::Fail("a socket whose replies were read is still charged");
    }
    TestResult::Pass
}
kernel_test_in!(
    "net/icmp",
    smoke_icmp_echo_unread_replies_stay_within_rcvbuf
);

/// A namespace whose sockets hold every echo identifier refuses another
/// socket, other namespaces are not affected, and a closed socket's
/// identifier can be had again.
fn smoke_icmp_echo_identifiers_run_out() -> TestResult {
    const NS: u64 = 0xEC_40;
    let mut held = Vec::with_capacity(usize::from(u16::MAX));
    while held.len() < usize::from(u16::MAX) {
        match icmp_echo_open_in(NS) {
            Some(sock) => held.push(sock),
            None => break,
        }
    }
    let filled = held.len();
    let zero = held.iter().any(|sock| sock.identifier() == 0);
    let refused = icmp_echo_open_in(NS).is_none();
    let other = icmp_echo_open_in(NS + 1);
    let freed = held.pop().map(|sock| {
        let identifier = sock.identifier();
        icmp_echo_close(&sock);
        identifier
    });
    let again = icmp_echo_open_in(NS);
    let reused = again.as_ref().map(|sock| sock.identifier());
    for sock in held.iter().chain(&again).chain(&other) {
        icmp_echo_close(sock);
    }
    if filled != usize::from(u16::MAX) || zero {
        return TestResult::Fail("a namespace does not have 65535 echo identifiers");
    }
    if !refused {
        return TestResult::Fail("an echo socket without a free identifier was opened");
    }
    if other.is_none() {
        return TestResult::Fail("one namespace used up another's echo identifiers");
    }
    if reused.is_none() || reused != freed {
        return TestResult::Fail("a closed socket's echo identifier was not free again");
    }
    TestResult::Pass
}
kernel_test_in!("net/icmp", smoke_icmp_echo_identifiers_run_out);

fn smoke_icmp_echo_registry_shards_independent_identifiers() -> TestResult {
    let Some(first) = icmp_echo_open_in(0xCAFE) else {
        return TestResult::Fail("no free echo identifier");
    };
    let Some(second) = icmp_echo_open_in(0xCAFE) else {
        return TestResult::Fail("no free echo identifier");
    };
    let first_shard = crate::ping_table::shard(first.net_ns_id, first.identifier());
    let second_shard = crate::ping_table::shard(second.net_ns_id, second.identifier());
    icmp_echo_close(&first);
    icmp_echo_close(&second);

    if first_shard == second_shard {
        TestResult::Fail("distinct echo identifiers shared a registry shard")
    } else {
        TestResult::Pass
    }
}
kernel_test_in!(
    "net/icmp",
    smoke_icmp_echo_registry_shards_independent_identifiers
);

fn smoke_icmp_raw_receives_any() -> TestResult {
    let sock = icmp_raw_open(IcmpFilter::Any);

    // Build a minimal ICMP body (e.g. Echo Request type=8).
    let mut icmp_body = [0u8; 8];
    icmp_body[0] = ICMP_ECHO_REQUEST;
    icmp_body[1] = 0;
    icmp_body[4..6].copy_from_slice(&42u16.to_be_bytes()); // identifier
    icmp_body[6..8].copy_from_slice(&1u16.to_be_bytes()); // seq
    let cs = ip_checksum(&icmp_body);
    icmp_body[2] = (cs >> 8) as u8;
    icmp_body[3] = (cs & 0xFF) as u8;

    deliver_to_raw(0, [10, 0, 0, 5], ICMP_ECHO_REQUEST, 0, &icmp_body);

    let dg = icmp_raw_recv(&sock);
    icmp_raw_close(&sock);

    match dg {
        Some(d) => {
            if d.src != [10, 0, 0, 5] || d.icmp_type != ICMP_ECHO_REQUEST {
                return TestResult::Fail("raw ICMP datagram fields wrong");
            }
            TestResult::Pass
        }
        None => TestResult::Fail("raw socket received nothing"),
    }
}
kernel_test_in!("net/icmp", smoke_icmp_raw_receives_any);

fn smoke_icmp_raw_network_namespace_isolation() -> TestResult {
    let own = icmp_raw_open_in(701, IcmpFilter::Any);
    let other = icmp_raw_open_in(702, IcmpFilter::Any);
    let body = [ICMP_TIME_EXCEEDED, 0, 0, 0];

    deliver_to_raw(701, [198, 51, 100, 1], ICMP_TIME_EXCEEDED, 0, &body);
    let own_received = icmp_raw_recv(&own).is_some();
    let leaked = icmp_raw_recv(&other).is_some();
    icmp_raw_close(&own);
    icmp_raw_close(&other);

    if !own_received {
        return TestResult::Fail("ICMP missing from owning network namespace");
    }
    if leaked {
        return TestResult::Fail("ICMP leaked into another network namespace");
    }
    TestResult::Pass
}
kernel_test_in!("net/namespace", smoke_icmp_raw_network_namespace_isolation);

fn smoke_icmp_dest_unreach_delivered_to_udp_socket() -> TestResult {
    use crate::udp_sock::{udp_bind, udp_close, udp_err_recv, SocketAddrV4, UdpOptions};

    let port = 59020u16;
    let local_ip = [10, 0, 0, 1];
    let sock = match udp_bind(SocketAddrV4::new(local_ip, port), UdpOptions::default()) {
        Ok(s) => s,
        Err(_) => return TestResult::Fail("bind failed"),
    };

    // Build an ICMP Dest Unreach body: 8 bytes ICMP hdr + embedded IP+UDP.
    // The embedded IP says: src=local_ip:port → dst=10.0.0.2:9999.
    let orig_total_len = (IPV4_HDR_LEN + 8) as u16;
    let mut orig_ip = [0u8; IPV4_HDR_LEN + 8];
    orig_ip[0] = (4 << 4) | 5; // ver+IHL
    orig_ip[2..4].copy_from_slice(&orig_total_len.to_be_bytes()); // total_len
    orig_ip[9] = IP_PROTO_UDP;
    orig_ip[12..16].copy_from_slice(&local_ip);
    orig_ip[16..20].copy_from_slice(&[10, 0, 0, 2]);
    orig_ip[IPV4_HDR_LEN..IPV4_HDR_LEN + 2].copy_from_slice(&port.to_be_bytes()); // src port
    orig_ip[IPV4_HDR_LEN + 2..IPV4_HDR_LEN + 4].copy_from_slice(&9999u16.to_be_bytes()); // dst port
                                                                                         // Patch IP checksum.
    orig_ip[10] = 0;
    orig_ip[11] = 0;
    let ip_cs = ip_checksum(&orig_ip[..IPV4_HDR_LEN]);
    orig_ip[10] = (ip_cs >> 8) as u8;
    orig_ip[11] = (ip_cs & 0xFF) as u8;

    let mut icmp_body = alloc::vec![0u8; 8 + orig_ip.len()];
    icmp_body[0] = ICMP_DEST_UNREACHABLE;
    icmp_body[1] = 3; // port unreachable
    icmp_body[8..].copy_from_slice(&orig_ip);
    icmp_body[2] = 0;
    icmp_body[3] = 0;
    let cs = ip_checksum(&icmp_body);
    icmp_body[2] = (cs >> 8) as u8;
    icmp_body[3] = (cs & 0xFF) as u8;

    deliver_error([10, 0, 0, 2], ICMP_DEST_UNREACHABLE, 3, &icmp_body);

    let err = udp_err_recv(&sock);
    udp_close(&sock);

    match err {
        Some(e) => {
            if e.icmp_type != ICMP_DEST_UNREACHABLE {
                return TestResult::Fail("wrong icmp_type in error");
            }
            TestResult::Pass
        }
        None => TestResult::Fail("ICMP Dest Unreach not delivered to UDP socket"),
    }
}
kernel_test_in!("net/icmp", smoke_icmp_dest_unreach_delivered_to_udp_socket);

fn smoke_icmp_time_exceeded_delivered_to_udp_socket() -> TestResult {
    use crate::udp_sock::{udp_bind, udp_close, udp_err_recv, SocketAddrV4, UdpOptions};

    let port = 59021u16;
    let local_ip = [10, 0, 0, 1];
    let sock = match udp_bind(SocketAddrV4::new(local_ip, port), UdpOptions::default()) {
        Ok(s) => s,
        Err(_) => return TestResult::Fail("bind failed"),
    };

    let orig_total_len2 = (IPV4_HDR_LEN + 8) as u16;
    let mut orig_ip = [0u8; IPV4_HDR_LEN + 8];
    orig_ip[0] = (4 << 4) | 5;
    orig_ip[2..4].copy_from_slice(&orig_total_len2.to_be_bytes()); // total_len
    orig_ip[9] = IP_PROTO_UDP;
    orig_ip[12..16].copy_from_slice(&local_ip);
    orig_ip[16..20].copy_from_slice(&[10, 0, 0, 2]);
    orig_ip[IPV4_HDR_LEN..IPV4_HDR_LEN + 2].copy_from_slice(&port.to_be_bytes());
    let ip_cs = ip_checksum(&orig_ip[..IPV4_HDR_LEN]);
    orig_ip[10] = (ip_cs >> 8) as u8;
    orig_ip[11] = (ip_cs & 0xFF) as u8;

    let mut icmp_body = alloc::vec![0u8; 8 + orig_ip.len()];
    icmp_body[0] = ICMP_TIME_EXCEEDED;
    icmp_body[1] = 0; // TTL exceeded in transit
    icmp_body[8..].copy_from_slice(&orig_ip);
    let cs = ip_checksum(&icmp_body);
    icmp_body[2] = (cs >> 8) as u8;
    icmp_body[3] = (cs & 0xFF) as u8;

    deliver_error([10, 0, 0, 2], ICMP_TIME_EXCEEDED, 0, &icmp_body);

    let err = udp_err_recv(&sock);
    udp_close(&sock);

    match err {
        Some(e) => {
            if e.icmp_type != ICMP_TIME_EXCEEDED {
                return TestResult::Fail("wrong icmp_type in error");
            }
            TestResult::Pass
        }
        None => TestResult::Fail("ICMP Time Exceeded not delivered to UDP socket"),
    }
}
kernel_test_in!("net/icmp", smoke_icmp_time_exceeded_delivered_to_udp_socket);

/// ICMP raw filter by source IP: a socket filtered to one source IP
/// must reject datagrams from a different source.
///
/// Linux ref: `raw_v4_input` (net/ipv4/raw.c:225) applies the
/// `daddr`/`saddr` filter from the raw-socket `inet_sock` before
/// queuing a packet.
fn smoke_icmp_raw_filter_rejects_wrong_source() -> TestResult {
    let wanted_src = [10, 0, 0, 7];
    let other_src = [10, 0, 0, 8];
    let sock = icmp_raw_open(IcmpFilter::SrcIp(wanted_src));

    // Build a valid Echo Request ICMP body.
    let build_icmp = |id: u16| {
        let mut icmp = [0u8; 8];
        icmp[0] = ICMP_ECHO_REQUEST;
        icmp[4..6].copy_from_slice(&id.to_be_bytes());
        let cs = ip_checksum(&icmp);
        icmp[2] = (cs >> 8) as u8;
        icmp[3] = (cs & 0xFF) as u8;
        icmp
    };

    // Deliver from the wrong source — must be dropped.
    let wrong = build_icmp(99);
    deliver_to_raw(0, other_src, ICMP_ECHO_REQUEST, 0, &wrong);

    // Deliver from the wanted source — must be accepted.
    let right = build_icmp(42);
    deliver_to_raw(0, wanted_src, ICMP_ECHO_REQUEST, 0, &right);

    let pkt1 = icmp_raw_recv(&sock);
    let pkt2 = icmp_raw_recv(&sock);
    icmp_raw_close(&sock);

    match pkt1 {
        Some(d) => {
            if d.src != wanted_src {
                return TestResult::Fail("raw filter let wrong-src packet through");
            }
        }
        None => return TestResult::Fail("wanted-src packet not delivered"),
    }
    if pkt2.is_some() {
        return TestResult::Fail("extra packet in queue — filter should have dropped it");
    }
    TestResult::Pass
}
kernel_test_in!("net/icmp", smoke_icmp_raw_filter_rejects_wrong_source);
