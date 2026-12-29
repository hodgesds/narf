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
use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU16, AtomicUsize, Ordering};

use narf_lib::readiness::Readiness;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::sysctl::ipv4 as sysctl;

use crate::iface;
use crate::pkt::{
    ip_checksum, set_ipv4_checksum, write_eth_header, write_ipv4_header, ETHERTYPE_IPV4,
    ETH_HDR_LEN, ICMP_ECHO_REPLY, ICMP_ECHO_REQUEST, IPV4_HDR_LEN, IP_PROTO_ICMP, IP_PROTO_TCP,
    IP_PROTO_UDP,
};
use crate::pkt_icmp_extra::{
    ICMP_DEST_UNREACHABLE, ICMP_PARAMETER_PROBLEM, ICMP_REDIRECT, ICMP_TIME_EXCEEDED,
};
use crate::tcp_stack::nf_tx_filter_in;
use crate::udp_sock::{deliver_icmp_error_in, SockError};

// ── Global echo-ID counter ─────────────────────────────────────────
//
// Mirrors Linux ping.c where each new ping socket gets a unique
// identifier (the socket's hash in the ping table; here we use a
// monotonically incrementing counter).

pub mod raw;

static NEXT_ECHO_ID: AtomicU16 = AtomicU16::new(1);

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
#[derive(Clone, Debug)]
struct EchoReply {
    seq: u16,
    /// The reply's source address (`ip_hdr(skb)->saddr`).
    peer: [u8; 4],
    payload: Vec<u8>,
    /// Its IP header and arrival device, for `ip_cmsg_recv`.
    rx: EchoRxMeta,
}

impl EchoReply {
    /// `skb->truesize`: the ICMP message and the buffer's own cost.
    fn truesize(&self) -> usize {
        ICMP_ECHO_HDR_LEN + self.payload.len() + crate::raw_sock::SKB_TRUESIZE_OVERHEAD
    }
}

/// `sk->sk_receive_queue` and what it is charged (`sk_rmem_alloc`).
#[derive(Debug, Default)]
struct EchoRxQueue {
    replies: VecDeque<EchoReply>,
    rmem: usize,
}

/// The Echo header in front of the payload.
const ICMP_ECHO_HDR_LEN: usize = 8;
/// `sysctl_rmem_default`: `sk_rcvbuf` of a new socket.
const RMEM_DEFAULT: usize = 212_992;

/// What `ping_recvmsg` → `ip_cmsg_recv` reports about an Echo Reply: its IP
/// header's TTL and TOS (IP_TTL / IP_TOS), the device it arrived on and the
/// address it was sent to (IP_PKTINFO).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EchoRxMeta {
    pub ttl: u8,
    pub tos: u8,
    pub ifindex: u32,
    pub dst: [u8; 4],
    /// The type and the code of the message: 0 and 0 for an Echo Reply, or those of an
    /// extended one ([`crate::icmp_probe`]).
    pub kind: u8,
    pub code: u8,
    /// `skb->mark`.
    pub mark: u32,
    /// `skb->tstamp` (CLOCK_REALTIME nanoseconds) and the driver's
    /// `skb_hwtstamps`, set when the reply is queued (`sock_recv_cmsgs`).
    pub tstamp_ns: i64,
    pub hwtstamp_ns: Option<u64>,
}

/// The per-send routing inputs `ping_v4_sendmsg` takes from the socket.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EchoSendOpts {
    /// `inet->inet_saddr` (a bound address); `None` lets the route choose.
    pub src: Option<[u8; 4]>,
    /// `ipc.oif`: `sk_bound_dev_if`, else IP_UNICAST_IF; 0 routes freely.
    pub oif: u32,
    /// `skb->priority`: `ipc.sockc.priority` (`sk_priority`, or this send's
    /// `SO_PRIORITY` cmsg; `ip_setup_cork` → `__ip_make_skb`).
    pub priority: u32,
    /// `sk_mark`, `sk_uid` and `ipc.tos`, by which the rules route the message.
    pub route_by: crate::route::RouteBy,
    /// An extended echo request (`ICMP_EXT_ECHO`) instead of an echo request.
    pub probe: bool,
}

impl EchoSendOpts {
    /// The packets of `proto` that are sent so.
    fn flow(&self, proto: u8) -> crate::route::SocketFlow {
        crate::route::SocketFlow {
            by: self.route_by,
            src: self.src.unwrap_or([0; 4]),
            proto,
            ..Default::default()
        }
    }
}

/// An ICMP echo socket.  Represents a single `ping` session.
#[derive(Debug)]
pub struct IcmpEchoSocket {
    pub identifier: u16,
    pub net_ns_id: u64,
    rx: IrqSafeSpinLock<EchoRxQueue>,
    /// `sk->sk_rcvbuf`.
    rcvbuf: AtomicUsize,
    /// `ping_poll`: writable while the socket is live and readable once any
    /// matching Echo Reply is queued. This is intentionally a per-socket cell
    /// rather than the old global re-poll fallback so an ICMP reply wakes only
    /// the task that owns its echo socket.
    readiness: Readiness,
}

impl IcmpEchoSocket {
    fn new(net_ns_id: u64, id: u16) -> Self {
        Self {
            identifier: id,
            net_ns_id,
            rx: IrqSafeSpinLock::new(EchoRxQueue::default()),
            rcvbuf: AtomicUsize::new(RMEM_DEFAULT),
            readiness: Readiness::new(crate::raw_sock::POLL_OUT),
        }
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
    pub rx_queue: IrqSafeSpinLock<VecDeque<IcmpDatagram>>,
}

impl IcmpRawSocket {
    fn new(net_ns_id: u64, filter: IcmpFilter) -> Self {
        Self {
            net_ns_id,
            filter,
            rx_queue: IrqSafeSpinLock::new(VecDeque::new()),
        }
    }
}

// ── Global socket tables ───────────────────────────────────────────

// Echo replies are looked up on every ICMP RX packet.  A single registry lock
// here would serialize unrelated pings (and their completion wakeups) across
// every CPU.  The exact `(net_ns_id, identifier)` tuple selects one of these
// cache-line-isolated shards, then one map entry.  RX can arrive on any CPU,
// so ownership is intentionally by stable socket identity rather than the CPU
// which happened to process a packet.
const ECHO_SOCKET_SHARDS: usize = 64;

type EchoSocketKey = (u64, u16);

#[repr(align(64))]
struct EchoSocketShard {
    sockets: IrqSafeSpinLock<BTreeMap<EchoSocketKey, Arc<IcmpEchoSocket>>>,
}

impl EchoSocketShard {
    const fn new() -> Self {
        Self {
            sockets: IrqSafeSpinLock::new(BTreeMap::new()),
        }
    }
}

static ECHO_SOCKETS: [EchoSocketShard; ECHO_SOCKET_SHARDS] =
    [const { EchoSocketShard::new() }; ECHO_SOCKET_SHARDS];

#[inline]
fn echo_socket_shard(net_ns_id: u64, identifier: u16) -> &'static EchoSocketShard {
    // Fold both parts of the key before masking so separate namespaces with
    // the same ping identifier do not systematically share a lock.
    let mixed = net_ns_id
        ^ net_ns_id.rotate_right(29)
        ^ u64::from(identifier).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    &ECHO_SOCKETS[mixed as usize & (ECHO_SOCKET_SHARDS - 1)]
}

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
/// free in the namespace, or `None` when sockets hold all of them. Which
/// errno that is depends on the call that needed the identifier: `bind`
/// answers `EADDRINUSE`, a send or connect that binds by itself `EAGAIN`
/// (`inet_autobind`).
pub fn icmp_echo_open_in(net_ns_id: u64) -> Option<Arc<IcmpEchoSocket>> {
    // The u16 identifier eventually wraps.  Probe the owning shard until a
    // free `(namespace, identifier)` slot is found instead of letting an old
    // live socket steal another socket's Echo Reply.
    for _ in 0..=u16::MAX {
        let id = NEXT_ECHO_ID.fetch_add(1, Ordering::Relaxed);
        if id == 0 {
            // "avoid zero": 0 is a socket without an identifier.
            continue;
        }
        let key = (net_ns_id, id);
        let mut sockets = echo_socket_shard(net_ns_id, id).sockets.lock();
        if sockets.contains_key(&key) {
            continue;
        }
        let sock = Arc::new(IcmpEchoSocket::new(net_ns_id, id));
        sockets.insert(key, sock.clone());
        return Some(sock);
    }
    None
}

/// Close an echo socket.
pub fn icmp_echo_close(sock: &Arc<IcmpEchoSocket>) {
    let key = (sock.net_ns_id, sock.identifier);
    let mut sockets = echo_socket_shard(sock.net_ns_id, sock.identifier)
        .sockets
        .lock();
    if sockets
        .get(&key)
        .is_some_and(|registered| Arc::ptr_eq(registered, sock))
    {
        sockets.remove(&key);
    }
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
    };
    if icmp_len > 0xFFFF {
        return Err(IcmpError2::MsgTooLong);
    }
    let iface::Ipv4Egress {
        dev: iface,
        nexthop,
        src,
    } = {
        let sent = opts.flow(IP_PROTO_ICMP);
        let flow = crate::route::Flow4::sent(sock.net_ns_id, target, &sent);
        iface::ethernet_route_for(flow, opts.oif).map_err(IcmpError2::Route)?
    };
    let src_ip = opts.src.filter(|s| *s != [0; 4]).unwrap_or(src);
    // `ip_append_data` (`ip_setup_cork` + `__ip_append_data`), before the
    // neighbour is resolved.
    let mtu = crate::ip_output::fragsize(pmtudisc, iface.mtu);
    match crate::ip_output::append_check(pmtudisc, mtu, icmp_len) {
        Ok(()) => {}
        Err(crate::ip_output::AppendError::NetUnreach) => {
            return Err(IcmpError2::NetworkUnreachable)
        }
        Err(crate::ip_output::AppendError::MsgSize { info }) => {
            return Err(IcmpError2::LocalMsgSize { info })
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
    let mut frame = if dst_mac.is_some() && ip_total <= mtu as usize {
        let probe = crate::rss::flow_probe_ipv4(src_ip, target, IP_PROTO_ICMP, sock.identifier, 0);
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
    // `__ip_make_skb`: DF from IP_MTU_DISCOVER, then `ip_select_ident`.
    crate::ip_output::make_header(
        sock.net_ns_id,
        &mut frame[ETH_HDR_LEN..ETH_HDR_LEN + IPV4_HDR_LEN],
        pmtudisc,
        mtu,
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
    frame[icmp_off + 4..icmp_off + 6].copy_from_slice(&sock.identifier.to_be_bytes());
    frame[icmp_off + 6..icmp_off + 8].copy_from_slice(&seq.to_be_bytes());
    if !payload.is_empty() {
        frame[icmp_off + 8..icmp_off + 8 + payload.len()].copy_from_slice(payload);
    }
    let cs = ip_checksum(&frame[icmp_off..icmp_off + icmp_len]);
    frame[icmp_off + 2..icmp_off + 4].copy_from_slice(&cs.to_be_bytes());

    let verdict = nf_tx_filter_in(sock.net_ns_id, &iface.name, &mut frame[ETH_HDR_LEN..]);
    if verdict != crate::netfilter::Verdict::Accept {
        frame.discard(&iface);
        // `nf_hook_slow`: NF_DROP is -EPERM to the sender.
        return if verdict == crate::netfilter::Verdict::Drop {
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
    sent.map_err(|e| match e {
        crate::ip_output::OutputError::MsgSize => IcmpError2::MsgTooLong,
        crate::ip_output::OutputError::Output => IcmpError2::NoInterface,
    })
}

/// Take the oldest Echo Reply with the given `seq`: its payload, or `None`
/// while none has arrived.
pub fn icmp_echo_poll_reply(sock: &Arc<IcmpEchoSocket>, seq: u16) -> Option<Vec<u8>> {
    let mut rx = sock.rx.lock();
    let at = rx.replies.iter().position(|reply| reply.seq == seq)?;
    sock.take_reply(&mut rx, at).map(|reply| reply.payload)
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
    let mut rx = sock.rx.lock();
    let reply = if peek {
        rx.replies.front().cloned()?
    } else {
        sock.take_reply(&mut rx, 0)?
    };
    Some((reply.seq, reply.peer, reply.payload, reply.rx))
}

/// Size of the next Echo Reply as exposed by a datagram socket:
/// the rebuilt 8-byte ICMP echo header followed by its payload. This is the
/// `SIOCINQ`/`FIONREAD` probe and does not consume the reply.
#[must_use]
pub fn icmp_echo_next_reply_len(sock: &Arc<IcmpEchoSocket>) -> Option<usize> {
    sock.rx
        .lock()
        .replies
        .front()
        .map(|reply| ICMP_ECHO_HDR_LEN + reply.payload.len())
}

/// Open a raw ICMP socket. Receives all ICMP frames matching `filter`.
/// Mirrors Linux `raw_init_sk` (net/ipv4/raw.c) approach.
pub fn icmp_raw_open(filter: IcmpFilter) -> Arc<IcmpRawSocket> {
    icmp_raw_open_in(0, filter)
}

pub fn icmp_raw_open_in(net_ns_id: u64, filter: IcmpFilter) -> Arc<IcmpRawSocket> {
    let sock = Arc::new(IcmpRawSocket::new(net_ns_id, filter));
    raw_socket_shard(net_ns_id)
        .sockets
        .lock()
        .push(sock.clone());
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
    for shard in &ECHO_SOCKETS {
        shard
            .sockets
            .lock()
            .retain(|(socket_ns_id, _), _| *socket_ns_id != net_ns_id);
    }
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
    /// The supplied IP_HDRINCL header does not describe an IPv4 ICMP datagram.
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
    if icmp_body.len() < 4 {
        return;
    }
    let icmp_type = icmp_body[0];
    let icmp_code = icmp_body[1];

    // Verify checksum.
    if !csum_unnecessary && ip_checksum(icmp_body) != 0 {
        return;
    }

    match icmp_type {
        ICMP_ECHO_REQUEST | crate::icmp_probe::REQUEST => {
            // Answer ping requests addressed to us.
            handle_echo_request(net_ns_id, src_ip, dst_ip, icmp_body, &meta);
        }
        ICMP_ECHO_REPLY | crate::icmp_probe::REPLY => {
            // Deliver to waiting echo sockets.
            handle_echo_reply(net_ns_id, src_ip, icmp_body, meta);
        }
        // `icmp_rcv` hands Parameter Problem to `icmp_unreach` as well, so
        // the originating socket sees EPROTO (`udp_err` / `tcp_v4_err`).
        // `icmp_redirect` hands a Redirect to the protocol of the packet too.
        ICMP_DEST_UNREACHABLE | ICMP_TIME_EXCEEDED | ICMP_PARAMETER_PROBLEM | ICMP_REDIRECT => {
            // Route the error back to the originating socket.
            deliver_error_in(
                net_ns_id,
                meta.ifindex,
                src_ip,
                icmp_type,
                icmp_code,
                icmp_body,
            );
        }
        _ => {}
    }

    // Feed all raw ICMP sockets.
    deliver_to_raw(net_ns_id, src_ip, icmp_type, icmp_code, icmp_body);
}

fn handle_echo_request(
    net_ns_id: u64,
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    icmp_body: &[u8],
    meta: &EchoRxMeta,
) {
    use narf_lib::sysctl::ipv4_net::{is_on, NetKey};
    let tos = meta.tos;
    if icmp_body.len() < 8 {
        return;
    }

    // net.ipv4.icmp_echo_ignore_all — drop before doing any reply work, as
    // `icmp_echo()` does in net/ipv4/icmp.c.
    if sysctl::icmp_echo_ignore_all() {
        return;
    }
    let identifier = u16::from_be_bytes([icmp_body[4], icmp_body[5]]);
    let payload = &icmp_body[8..];
    // `icmp_echo`: the rest of the header is as in the request.
    let mut header = [ICMP_ECHO_REPLY, icmp_body[1], 0, 0];
    let mut seq = [icmp_body[6], icmp_body[7]];
    let probe = icmp_body[0] == crate::icmp_probe::REQUEST;
    if probe {
        let Some((code, state)) = crate::icmp_probe::answer(net_ns_id, icmp_body) else {
            return;
        };
        header[..2].copy_from_slice(&[crate::icmp_probe::REPLY, code]);
        seq[1] = state;
    }
    // `icmp_reply`: the limit of the host first.
    let limited = crate::icmp_limit::allows(net_ns_id, header[0], header[1], false);
    let Some(limited) = limited else {
        return;
    };
    // `IP4_REPLY_MARK`.
    let mark = if meta.mark != 0 && is_on(net_ns_id, NetKey::FwmarkReflect) {
        meta.mark
    } else {
        0
    };

    // Wave-47: reply via the iface that owns the route to the requester.
    let iface::Ipv4Egress {
        dev: iface,
        nexthop,
        src,
    } = {
        // `icmp_reply`: from the address that was asked, with the type of service
        // of the request, and with `fwmark_reflect` its mark.
        let asked = EchoSendOpts {
            src: Some(dst_ip).filter(|ip| iface::is_local_addr_in(net_ns_id, *ip)),
            route_by: crate::route::RouteBy {
                tos,
                mark,
                ..Default::default()
            },
            ..Default::default()
        };
        match raw::route(net_ns_id, src_ip, 0, &asked.flow(IP_PROTO_ICMP)) {
            Ok(route) => route,
            Err(_) => return,
        }
    };

    // net.ipv4.icmp_echo_ignore_broadcasts — the Smurf-amplification guard,
    // on by default. Checked before the neighbour lookup below, which may
    // emit an ARP request: a dropped packet must cost nothing, or the drop
    // becomes its own amplifier.
    if sysctl::icmp_echo_ignore_broadcasts()
        && !probe
        && crate::ip_local::is_broadcast_or_multicast_on(&iface.name, dst_ip)
    {
        return;
    }
    if !limited.allows(net_ns_id, src_ip, &iface.name) {
        return;
    }
    // `icmp_reply` runs in the RX path: an unresolved neighbour queues the
    // reply rather than waiting for it.
    let dst_mac = if iface.name == "lo" {
        Some(iface.mac)
    } else {
        crate::arp_cache::lookup(&iface.name, nexthop)
    };
    let reply_src = if iface::is_local_addr_in(net_ns_id, dst_ip) {
        dst_ip
    } else {
        src
    };

    let icmp_len = 8 + payload.len();
    let ip_total = IPV4_HDR_LEN + icmp_len;
    let frame_len = ETH_HDR_LEN + ip_total;
    // A reply to a resolved neighbour that leaves whole is built straight in
    // a buffer of the zero-copy pool of the queue the driver picks.
    let mut frame = if dst_mac.is_some() && ip_total <= iface.mtu as usize {
        let probe = crate::rss::flow_probe_ipv4(iface.ipv4, src_ip, IP_PROTO_ICMP, identifier, 0);
        iface.tx_buf(frame_len, &probe, iface::TxSkbInfo::default())
    } else {
        iface::TxBuf::mem(frame_len)
    };

    write_eth_header(
        &mut frame,
        dst_mac.unwrap_or([0u8; 6]),
        iface.mac,
        ETHERTYPE_IPV4,
    );
    write_ipv4_header(
        &mut frame[ETH_HDR_LEN..],
        ip_total as u16,
        IP_PROTO_ICMP,
        reply_src,
        src_ip,
    );
    frame[ETH_HDR_LEN + 1] = tos;
    // `icmp_reply` sends through the per-CPU ICMP control socket, which
    // `icmp_sk_init` sets to IP_PMTUDISC_DONT: no DF, an ID from
    // `__ip_select_ident`, and fragmented when the echoed payload exceeds
    // the MTU (a reassembled large request).
    let mtu = crate::ip_output::fragsize(crate::ip_output::IP_PMTUDISC_DONT, iface.mtu);
    if crate::ip_output::append_check(crate::ip_output::IP_PMTUDISC_DONT, mtu, icmp_len).is_err() {
        frame.discard(&iface);
        return;
    }
    crate::ip_output::make_header(
        net_ns_id,
        &mut frame[ETH_HDR_LEN..ETH_HDR_LEN + IPV4_HDR_LEN],
        crate::ip_output::IP_PMTUDISC_DONT,
        mtu,
        None,
    );
    set_ipv4_checksum(&mut frame[ETH_HDR_LEN..ETH_HDR_LEN + IPV4_HDR_LEN]);

    let icmp_off = ETH_HDR_LEN + IPV4_HDR_LEN;
    frame[icmp_off..icmp_off + 4].copy_from_slice(&header);
    frame[icmp_off + 4..icmp_off + 6].copy_from_slice(&identifier.to_be_bytes());
    frame[icmp_off + 6..icmp_off + 8].copy_from_slice(&seq);
    if !payload.is_empty() {
        frame[icmp_off + 8..icmp_off + 8 + payload.len()].copy_from_slice(payload);
    }
    let cs = ip_checksum(&frame[icmp_off..icmp_off + icmp_len]);
    frame[icmp_off + 2..icmp_off + 4].copy_from_slice(&cs.to_be_bytes());

    if nf_tx_filter_in(net_ns_id, &iface.name, &mut frame[ETH_HDR_LEN..])
        != crate::netfilter::Verdict::Accept
    {
        frame.discard(&iface);
        return;
    }
    let _ = finish_output(
        net_ns_id,
        frame,
        iface,
        nexthop,
        dst_mac,
        mtu,
        true,
        iface::TxSkbInfo::default(),
    );
}

/// Submit through the route's Ethernet device; queue unresolved next hops
/// on that same device until their ARP reply arrives.
#[allow(clippy::too_many_arguments)]
fn finish_output(
    ns: u64,
    mut frame: iface::TxBuf,
    iface: iface::NetIfaceSnapshot,
    nexthop: [u8; 4],
    mac: Option<[u8; 6]>,
    mtu: u32,
    ignore_df: bool,
    info: iface::TxSkbInfo,
) -> Result<(), crate::ip_output::OutputError> {
    let transmit = move |iface: &iface::NetIfaceSnapshot, frame: &[u8]| {
        crate::ip_output::ip_finish_output(ns, frame, ETH_HDR_LEN, mtu, ignore_df, |f| {
            iface.xmit_meta_info(f, crate::TxMeta::plain(), info)
        })
    };
    if let Some(mac) = mac {
        frame[..6].copy_from_slice(&mac);
        if !crate::ip_output::needs_fragment(&frame, ETH_HDR_LEN, mtu) {
            return frame
                .xmit(&iface, crate::TxMeta::plain(), info)
                .map_err(|()| crate::ip_output::OutputError::Output);
        }
        return transmit(&iface, &frame.into_vec(&iface));
    }
    let mut frame = frame.into_vec(&iface);
    let name = iface.name.clone();
    let len = frame.len();
    let source = crate::pkt::source_of(&frame);
    let send: crate::arp_cache::NeighCont = alloc::boxed::Box::new(move |mac| {
        if let Some(mac) = mac {
            frame[..6].copy_from_slice(&mac);
            let _ = transmit(&iface, &frame);
        }
    });
    crate::tcp_stack::neigh_output_for(ns, &name, nexthop, source, (len, send));
    Ok(())
}

/// `ping_rcv`: queue an Echo Reply on the socket whose identifier it
/// carries, or drop it when the queue is charged up to the socket's receive
/// buffer (`sock_queue_rcv_skb`).
fn handle_echo_reply(net_ns_id: u64, src_ip: [u8; 4], icmp_body: &[u8], meta: EchoRxMeta) {
    if icmp_body.len() < ICMP_ECHO_HDR_LEN {
        return;
    }
    let identifier = u16::from_be_bytes([icmp_body[4], icmp_body[5]]);
    let seq = u16::from_be_bytes([icmp_body[6], icmp_body[7]]);

    // The registry guard only protects the map lookup.  Drop it before taking
    // the socket's queue lock so close/open and unrelated identifiers proceed
    // independently, and never hold a registry lock while waking a task.
    let sock = echo_socket_shard(net_ns_id, identifier)
        .sockets
        .lock()
        .get(&(net_ns_id, identifier))
        .cloned();
    let Some(sock) = sock else {
        return;
    };

    {
        let mut rx = sock.rx.lock();
        if rx.rmem >= sock.rcvbuf.load(Ordering::Relaxed) {
            return;
        }
        let reply = EchoReply {
            seq,
            peer: src_ip,
            payload: icmp_body[ICMP_ECHO_HDR_LEN..].to_vec(),
            rx: EchoRxMeta {
                kind: icmp_body[0],
                code: icmp_body[1],
                tstamp_ns: crate::sock_tstamp::now_real_ns(),
                hwtstamp_ns: crate::sock_tstamp::current_rx_hwtstamp(),
                ..meta
            },
        };
        rx.rmem += reply.truesize();
        rx.replies.push_back(reply);
        sock.sync_readiness(&rx);
    }
    sock.readiness.notify(crate::raw_sock::POLL_IN);
    crate::readiness::notify(0);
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
    // ICMP error body: [type code csum(2) rest(4) origIP+8bytes…]
    // The original IP header starts at offset 8.
    if icmp_body.len() < 8 + IPV4_HDR_LEN + 8 {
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
    if orig_ip_body[0] >> 4 != 4 {
        return;
    }
    let ihl = ((orig_ip_body[0] & 0x0f) as usize) * 4;
    if ihl < IPV4_HDR_LEN || orig_ip_body.len() < ihl + 8 {
        return;
    }
    let orig_protocol = orig_ip_body[9];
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
    let orig_l4 = &orig_ip_body[ihl..];
    let orig_src_port = u16::from_be_bytes([orig_l4[0], orig_l4[1]]);

    if icmp_type == ICMP_REDIRECT {
        let Some(dev) = crate::iface::by_index_in(net_ns_id, dif) else {
            return;
        };
        let said = crate::route::redirect::Redirect {
            dev: &dev.name,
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
            // Deliver to the in-kernel UDP socket that sent the triggering
            // datagram.
            deliver_icmp_error_in(net_ns_id, orig_src_ip, orig_src_port, err);
            // Also hand it to the userspace datagram-socket layer (the
            // registry Firefox/QUIC use) for IP_RECVERR / MSG_ERRQUEUE. The
            // next-hop MTU of a fragmentation-needed error is the low 16 bits
            // of the ICMP "unused" word (`icmp_body[6..8]`).
            let orig_dst_port = u16::from_be_bytes([orig_l4[2], orig_l4[3]]);
            let info = if icmp_type == ICMP_DEST_UNREACHABLE && icmp_code == 4 {
                u32::from(u16::from_be_bytes([icmp_body[6], icmp_body[7]]))
            } else {
                0
            };
            // Only errors `udp_err` would report (skip source-quench/redirect,
            // which map to None).
            if let Some((errno, _hard)) = crate::udp_sock::icmp_err_convert(icmp_type, icmp_code) {
                let _ = crate::udp_sock::notify_udp_icmp_error(&crate::udp_sock::UdpIcmpError {
                    net_ns_id,
                    local_ip: orig_src_ip,
                    local_port: orig_src_port,
                    peer_ip: orig_dst_ip,
                    peer_port: orig_dst_port,
                    icmp_type,
                    icmp_code,
                    errno: errno as u32,
                    info,
                    offender_ip: from_ip,
                    payload: orig_l4[8..].to_vec(),
                });
            }
        }
        IP_PROTO_TCP => {
            // Signal the TCP connection.
            // Bytes 4..8 of the quoted TCP header: the offending segment's
            // sequence number, which `tcp_v4_err` checks against the window.
            crate::tcp_stack::signal_icmp_error_in(
                net_ns_id,
                dif,
                orig_src_ip,
                orig_src_port,
                orig_dst_ip,
                u16::from_be_bytes([orig_l4[2], orig_l4[3]]),
                icmp_type,
                icmp_code,
                u32::from_be_bytes([orig_l4[4], orig_l4[5], orig_l4[6], orig_l4[7]]),
            );
        }
        _ => {}
    }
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
            crate::tcp::core::redirected(net_ns_id, dif, ends, seq, said);
            return;
        }
        IP_PROTO_UDP => {
            crate::udp_sock::has_sender(net_ns_id, own, port(0))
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
                })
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
    let sockets = raw_socket_shard(net_ns_id).sockets.lock().clone();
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
    let icmp_body = echo_reply_body(sock.identifier, seq, b"pong");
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
        let body = echo_reply_body(sock.identifier, seq, &payload);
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
    let zero = held.iter().any(|sock| sock.identifier == 0);
    let refused = icmp_echo_open_in(NS).is_none();
    let other = icmp_echo_open_in(NS + 1);
    let freed = held.pop().map(|sock| {
        icmp_echo_close(&sock);
        sock.identifier
    });
    let again = icmp_echo_open_in(NS);
    let reused = again.as_ref().map(|sock| sock.identifier);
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
    let first_shard = echo_socket_shard(first.net_ns_id, first.identifier) as *const _;
    let second_shard = echo_socket_shard(second.net_ns_id, second.identifier) as *const _;
    icmp_echo_close(&first);
    icmp_echo_close(&second);

    if core::ptr::eq(first_shard, second_shard) {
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
