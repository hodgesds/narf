// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux `NETLINK_SOCK_DIAG` responder for IPv4 and IPv6 TCP/UDP sockets
//! (`net/ipv4/inet_diag.c`).
//!
//! `ss` sends `SOCK_DIAG_BY_FAMILY` / `inet_diag_req_v2` dump requests.
//! Replies are standard `inet_diag_msg` records sourced from the same TCP
//! and UDP tables that back `/proc/net/{tcp,udp}`.

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::netlink_dump::{Answer, Callback, Dump, NoSocket, Reader, Skb, Walk};
use crate::tcp::core::{RowKind, TcbPlace};
use crate::udp_sock::SocketPlace;

mod filter;

const NLMSG_HDRLEN: usize = 16;
const NLMSG_ERROR: u16 = 2;
#[cfg(any(test, feature = "kernel-test"))]
const NLMSG_DONE: u16 = 3;
const NLM_F_MULTI: u16 = 2;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_ACK: u16 = 4;
const NLM_F_DUMP: u16 = 0x300;

pub const SOCK_DIAG_BY_FAMILY: u16 = 20;
/// `linux/inet_diag.h`: legacy `inet_diag_req` query type.
pub const TCPDIAG_GETSOCK: u16 = 18;
/// `linux/sock_diag.h`: socket-destroy request.
pub const SOCK_DESTROY: u16 = 21;
/// `linux/socket.h` `AF_MAX` (one past `AF_MCTP`).
const AF_MAX: u8 = 46;
pub const AF_INET: u8 = 2;
pub const AF_INET6: u8 = 10;
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;

const EINVAL: i32 = 22;
const ENOENT: i32 = 2;
const EOPNOTSUPP: i32 = 95;
const ESTALE: i32 = 116;
/// `include/net/tcp_states.h`.
const TCP_CLOSE: u8 = 7;
const TCP_LISTEN: u8 = 10;
/// The state under which a request asks for TCP sockets that are bound and neither listen
/// nor have a connection. They answer with TCP_CLOSE.
pub const TCP_BOUND_INACTIVE: u8 = 13;
/// `INET_DIAG_INFO`.
const INET_DIAG_INFO: u8 = 2;
/// `INET_DIAG_SKV6ONLY`.
const INET_DIAG_SKV6ONLY: u16 = 11;
const INET_DIAG_MARK: u16 = 15;
/// The attribute of a request that holds a [`filter`].
const INET_DIAG_REQ_BYTECODE: u16 = 1;

#[derive(Copy, Clone)]
struct DiagRecord {
    family: u8,
    state: u8,
    local_addr: [u8; 16],
    local_port: u16,
    remote_addr: [u8; 16],
    remote_port: u16,
    tx_queue: u32,
    rx_queue: u32,
    /// `idiag_timer`, `idiag_retrans` and `idiag_expires`, the last in
    /// milliseconds.
    timer: u8,
    retransmits: u32,
    expires_ms: u32,
    uid: u32,
    inode: u64,
    /// The kernel TCP connection behind a TCP record (for its ULP info).
    tcb: Option<u32>,
    /// `ipv6_only_sock`.
    v6only: bool,
    /// `idiag_if`: `sk_bound_dev_if`.
    ifindex: u32,
    /// What a filter may ask. Of a socket of the stack that has an inode the socket layer
    /// says it.
    traits: DiagTraits,
}

impl DiagRecord {
    /// `inet_diag_find_one_icsk`, `udp_dump_one`: how well the socket fits the
    /// `inet_diag_sockid` `id`, 0 for not at all. One that is not connected is the
    /// answer for every peer where there is no connection, on its own address before
    /// one on any.
    fn fit(&self, id: &[u8]) -> u8 {
        let (ports, addrs) = id.split_at(4);
        let (local, remote) = (&addrs[..16], &addrs[16..32]);
        if self.local_port.to_be_bytes() != ports[..2] || self.state == TCP_BOUND_INACTIVE {
            return 0;
        }
        if self.remote_port.to_be_bytes() == ports[2..]
            && self.local_addr == *local
            && self.remote_addr == *remote
        {
            return 3;
        }
        let mapped = local[..12] == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff];
        match self.remote_port {
            0 if self.local_addr == *local => 2,
            0 if self.local_addr == [0; 16] && !(self.v6only && mapped) => 1,
            _ => 0,
        }
    }
}

/// What the socket layer is asked about a socket that an answer is about.
#[derive(Copy, Clone, Debug)]
pub struct DiagQuestion {
    pub family: u8,
    pub protocol: u8,
    pub inode: u64,
    pub state: u8,
    pub rx_queue: u32,
    pub tx_queue: u32,
    /// `idiag_ext`: a bit for each attribute that is asked for.
    pub ext: u8,
    /// Whether the requester holds `CAP_NET_ADMIN`.
    pub net_admin: bool,
}

/// What the socket layer says of it.
#[derive(Clone, Debug, Default)]
pub struct Description {
    /// `sock_gen_cookie`.
    pub cookie: u64,
    /// The attributes of `inet_diag_msg_attrs_fill` and `inet_sk_diag_fill`.
    pub attributes: Vec<u8>,
}

/// `nla_put`.
pub fn put_attribute(out: &mut Vec<u8>, kind: u16, data: &[u8]) {
    out.extend_from_slice(&(4 + data.len() as u16).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(data);
    out.resize(align(out.len()), 0);
}

/// `idiag_cookie`: all ones for a socket without.
fn cookie_words(cookie: Option<u64>) -> [u8; 8] {
    let mut words = [0xff; 8];
    if let Some(cookie) = cookie {
        words[..4].copy_from_slice(&(cookie as u32).to_ne_bytes());
        words[4..].copy_from_slice(&((cookie >> 32) as u32).to_ne_bytes());
    }
    words
}

/// What only the socket layer knows of a socket and only some answers need.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct DiagTraits {
    /// SOCK_BINDPORT_LOCK: bind(2) named the port.
    pub port_named: bool,
    /// `sk_mark`.
    pub mark: u32,
    /// Of a listener that the stack knows: how many connections from within this host
    /// wait for accept(2) beside those of the stack.
    pub accept_queue: u32,
}

/// One TCP socket that the network stack does not know: an end of a connection within
/// this host, or a listener that only this host reaches.
#[derive(Copy, Clone, Debug)]
pub struct DiagSocket {
    pub state: u8,
    /// As in [`UdpDiagRecord`].
    pub local_addr: [u8; 16],
    pub local_port: u16,
    pub remote_addr: [u8; 16],
    pub remote_port: u16,
    /// Of a listener `sk_max_ack_backlog`.
    pub tx_queue: u32,
    /// Of a listener `sk_ack_backlog`.
    pub rx_queue: u32,
    pub uid: u32,
    /// 0 before accept(2).
    pub inode: u64,
    pub v6only: bool,
    pub ifindex: u32,
    /// `TCP_NEW_SYN_RECV`: a connection that its listener holds back, not a socket yet.
    pub request: Option<DiagRequest>,
    pub traits: DiagTraits,
}

/// The timer of the SYN-ACK of a [`DiagSocket`] that is no socket yet.
#[derive(Copy, Clone, Debug)]
pub struct DiagRequest {
    /// `num_timeout`.
    pub timeouts: u32,
    pub expires_ms: u32,
}

/// A place among the [`DiagSocket`]s of an address family: behind the socket with this
/// protocol, as socket(2) had it, and this inode.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct UserTcpPlace {
    pub protocol: u32,
    pub inode: u64,
}

/// A few of them, each with the place behind it: one that is not listed is there
/// without what it is.
pub type UserTcpSockets = Vec<(UserTcpPlace, Option<DiagSocket>)>;

/// One user datagram socket. User UDP sockets are owned by the Linux socket
/// compatibility layer, which gives them to a listing
/// ([`UserSockets::udp`]). IPv4 addresses occupy the first word of
/// the 16-byte field, as `inet_diag_sockid` carries them.
#[derive(Copy, Clone, Debug)]
pub struct UdpDiagRecord {
    pub state: u8,
    pub local_addr: [u8; 16],
    pub local_port: u16,
    pub remote_addr: [u8; 16],
    pub remote_port: u16,
    pub tx_queue: u32,
    pub rx_queue: u32,
    /// `sock_i_uid` / `sock_i_ino` of the socket (`inet_diag_msg_common_fill`).
    pub uid: u32,
    pub inode: u64,
    /// `ipv6_only_sock`: an AF_INET6 socket on `::` that takes no IPv4.
    pub v6only: bool,
    /// `sk_bound_dev_if`.
    pub ifindex: u32,
    pub traits: DiagTraits,
}

/// A place among the user UDP sockets of a namespace: behind the socket with the
/// inode `inode`, which was number `index` of those bound to `port`. The default is
/// before the first.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct UserUdpPlace {
    pub port: u16,
    pub index: usize,
    pub inode: u64,
}

/// A few user UDP sockets, each with the place behind it: one that is no longer
/// bound is there without what it is.
pub type UserUdpSockets = Vec<(UserUdpPlace, Option<UdpDiagRecord>)>;

/// What the socket layer owns: its UDP sockets, and the `(uid, inode)` of the
/// socket attached to a TCB id (`None` once the TCB has outlived it).
#[derive(Copy, Clone, Debug)]
pub struct UserSockets {
    /// The next few UDP sockets of a namespace and an address family behind a
    /// place, in the order of their ports, and none when there are no more.
    pub udp: fn(net_ns_id: u64, family: u8, from: UserUdpPlace) -> UserUdpSockets,
    /// Likewise the TCP sockets that the stack does not know.
    pub tcp: fn(net_ns_id: u64, family: u8, from: UserTcpPlace) -> UserTcpSockets,
    /// [`DiagTraits`] of the TCP socket of a family with an inode that the stack knows.
    pub tcp_traits: fn(family: u8, inode: u64) -> DiagTraits,
    pub tcp_identity: fn(u32) -> Option<(u32, u64)>,
    /// `tcp_diag_put_ulp`: the `INET_DIAG_ULP_INFO` attribute of a TCP
    /// connection's upper-layer protocol (kTLS: [`crate::ktls::info`]),
    /// asked only when the request wants `INET_DIAG_INFO` and the
    /// requester holds `CAP_NET_ADMIN` (the caller picks the function).
    pub tcp_ulp_info: fn(u32) -> Option<Vec<u8>>,
    /// The cookie and the attributes of a socket, `None` for one that is gone.
    pub describe: fn(&DiagQuestion) -> Option<Description>,
    /// Whether the requester holds `CAP_NET_ADMIN`.
    pub net_admin: bool,
}

impl UserSockets {
    /// No user sockets: kernel endpoints only, every identity 0.
    pub const NONE: UserSockets = UserSockets {
        udp: |_, _, _| Vec::new(),
        tcp: |_, _, _| Vec::new(),
        tcp_traits: |_, _| DiagTraits {
            port_named: false,
            mark: 0,
            accept_queue: 0,
        },
        tcp_identity: |_| None,
        tcp_ulp_info: |_| None,
        describe: |_| None,
        net_admin: false,
    };
}

#[inline]
fn align(len: usize) -> usize {
    (len + 3) & !3
}

fn frame(kind: u16, flags: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
    let len = NLMSG_HDRLEN + payload.len();
    let mut out = Vec::with_capacity(align(len));
    out.extend_from_slice(&(len as u32).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(&flags.to_ne_bytes());
    out.extend_from_slice(&seq.to_ne_bytes());
    out.extend_from_slice(&0u32.to_ne_bytes());
    out.extend_from_slice(payload);
    out.resize(align(len), 0);
    out
}

fn error(errno: i32, seq: u32, request: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(4 + request.len());
    payload.extend_from_slice(&(-errno).to_ne_bytes());
    payload.extend_from_slice(request);
    frame(NLMSG_ERROR, 0, seq, &payload)
}

fn encode_record(
    record: DiagRecord,
    cookie: Option<u64>,
    attrs: &[u8],
    seq: u32,
    multipart: bool,
) -> Vec<u8> {
    // struct inet_diag_msg: family/state/timer/retrans + inet_diag_sockid,
    // then expires/rqueue/wqueue/uid/inode.
    let mut body = Vec::with_capacity(72);
    let state = match record.state {
        TCP_BOUND_INACTIVE => TCP_CLOSE,
        state => state,
    };
    let retransmits = record.retransmits.min(255) as u8;
    body.extend_from_slice(&[record.family, state, record.timer, retransmits]);
    body.extend_from_slice(&record.local_port.to_be_bytes());
    body.extend_from_slice(&record.remote_port.to_be_bytes());
    body.extend_from_slice(&record.local_addr);
    body.extend_from_slice(&record.remote_addr);
    body.extend_from_slice(&record.ifindex.to_ne_bytes()); // idiag_if
    body.extend_from_slice(&cookie_words(cookie));
    body.extend_from_slice(&record.expires_ms.to_ne_bytes());
    body.extend_from_slice(&record.rx_queue.to_ne_bytes());
    body.extend_from_slice(&record.tx_queue.to_ne_bytes());
    body.extend_from_slice(&record.uid.to_ne_bytes());
    // `idiag_inode` is a __u32; sockfs inodes come from the 32-bit
    // `get_next_ino` counter, so this never truncates a live number.
    body.extend_from_slice(&(record.inode as u32).to_ne_bytes());
    body.extend_from_slice(attrs);
    frame(
        SOCK_DIAG_BY_FAMILY,
        if multipart { NLM_F_MULTI } else { 0 },
        seq,
        &body,
    )
}

/// The sockets of a protocol and an address family in a namespace.
struct Sockets {
    net_ns_id: u64,
    family: u8,
    protocol: u8,
    user: UserSockets,
}

/// Where a listing of [`Sockets`] is.
#[derive(Clone, Copy)]
enum Place {
    /// The TCP sockets of the stack, and behind them those that it does not know.
    Tcp(TcbPlace),
    UserTcp(UserTcpPlace),
    /// The UDP sockets of the kernel, and behind them those of programs.
    KernelUdp(SocketPlace),
    UserUdp(UserUdpPlace),
}

impl Sockets {
    fn first(&self) -> Place {
        match (self.protocol, self.family) {
            (IPPROTO_TCP, _) => Place::Tcp(TcbPlace::default()),
            // The kernel has IPv4 ones only.
            (_, AF_INET) => Place::KernelUdp(SocketPlace::default()),
            _ => Place::UserUdp(UserUdpPlace::default()),
        }
    }

    /// The next few entries behind `place`, each with the place behind it and the
    /// socket that it is, if it is one of these. `None`: there are no more.
    fn behind(&self, place: Place) -> Option<Vec<(Place, Option<DiagRecord>)>> {
        let place = match place {
            Place::Tcp(place) => {
                let ipv6 = self.family == AF_INET6;
                let next = crate::tcp::core::connections_from(self.net_ns_id, ipv6, place);
                let Some(next) = next else {
                    return self.behind(Place::UserTcp(UserTcpPlace::default()));
                };
                let of = |(at, socket): (_, Option<_>)| {
                    (Place::Tcp(at), socket.map(|socket| self.tcp(socket)))
                };
                return Some(next.into_iter().map(of).collect());
            }
            Place::UserTcp(place) => {
                let next = (self.user.tcp)(self.net_ns_id, self.family, place);
                let of = |(at, socket): (_, Option<_>)| {
                    let socket = socket.map(|socket| self.user_tcp(socket));
                    (Place::UserTcp(at), socket)
                };
                return (!next.is_empty()).then(|| next.into_iter().map(of).collect());
            }
            Place::KernelUdp(place) => {
                if let Some(next) = crate::udp_sock::sockets_from(self.net_ns_id, place) {
                    let of = |(at, socket): (_, Option<_>)| {
                        (Place::KernelUdp(at), socket.map(|socket| self.udp(socket)))
                    };
                    return Some(next.into_iter().map(of).collect());
                }
                UserUdpPlace::default()
            }
            Place::UserUdp(place) => place,
        };
        let next = (self.user.udp)(self.net_ns_id, self.family, place);
        let of = |(at, socket): (_, Option<_>)| {
            let socket = socket.map(|socket| self.user_udp(socket));
            (Place::UserUdp(at), socket)
        };
        (!next.is_empty()).then(|| next.into_iter().map(of).collect())
    }

    fn tcp(&self, socket: crate::tcp::core::Tcb6Snapshot) -> DiagRecord {
        let owner = self.user.tcp_identity;
        let (uid, inode) = match (socket.kind, socket.listener) {
            // `accept` has not returned it: it has no inode yet.
            (RowKind::Socket, Some(listener)) => (owner(listener).map_or(0, |(uid, _)| uid), 0),
            (RowKind::Socket, None) => owner(socket.id).unwrap_or((0, 0)),
            // `inet_req_diag_fill`, `inet_twsk_diag_fill`.
            _ => (0, 0),
        };
        let retransmits = match (socket.kind, socket.timer_active) {
            (RowKind::Request, _) => socket.total_retrans,
            (RowKind::Socket, 1) => socket.retrnsmt,
            (RowKind::Socket, 2 | 4) => socket.probes_out,
            _ => 0,
        };
        let expires_ms = socket.timer_expires_ns / 1_000_000;
        // `tcp_diag_get_info`: of a listener, how many may wait. Those from within the
        // host wait beside those of the stack.
        let (tx_queue, within_host) = match socket.state_code {
            TCP_LISTEN => {
                let traits = (self.user.tcp_traits)(self.family, inode);
                (socket.backlog, traits.accept_queue)
            }
            _ => (socket.tx_queue, 0),
        };
        DiagRecord {
            family: self.family,
            state: socket.state_code,
            local_addr: socket.local_addr,
            local_port: socket.local_port,
            remote_addr: socket.remote_addr,
            remote_port: socket.remote_port,
            tx_queue,
            rx_queue: socket.rx_queue + within_host,
            timer: socket.timer_active,
            retransmits,
            expires_ms: expires_ms.min(u64::from(u32::MAX)) as u32,
            uid,
            inode,
            tcb: (socket.kind == RowKind::Socket).then_some(socket.id),
            v6only: socket.v6only,
            ifindex: socket.oif,
            traits: DiagTraits {
                mark: socket.mark,
                ..DiagTraits::default()
            },
        }
    }

    fn user_tcp(&self, socket: DiagSocket) -> DiagRecord {
        DiagRecord {
            family: self.family,
            state: socket.state,
            local_addr: socket.local_addr,
            local_port: socket.local_port,
            remote_addr: socket.remote_addr,
            remote_port: socket.remote_port,
            tx_queue: socket.tx_queue,
            rx_queue: socket.rx_queue,
            // `inet_req_diag_fill`: the SYN-ACK is not sent again while its connection waits.
            timer: u8::from(socket.request.is_some()),
            retransmits: 0,
            expires_ms: socket.request.map_or(0, |request| request.expires_ms),
            uid: match socket.request {
                Some(_) => 0,
                None => socket.uid,
            },
            inode: socket.inode,
            tcb: None,
            v6only: socket.v6only,
            ifindex: socket.ifindex,
            traits: socket.traits,
        }
    }

    fn udp(&self, socket: crate::udp_sock::UdpSocketSnapshot) -> DiagRecord {
        DiagRecord {
            family: self.family,
            state: socket.state_code,
            local_addr: v4_addr(socket.local_addr),
            local_port: socket.local_port,
            remote_addr: v4_addr(socket.remote_addr),
            remote_port: socket.remote_port,
            tx_queue: socket.tx_queue,
            rx_queue: socket.rx_queue,
            timer: 0,
            retransmits: 0,
            expires_ms: 0,
            uid: 0,
            inode: 0,
            tcb: None,
            v6only: false,
            ifindex: 0,
            traits: DiagTraits::default(),
        }
    }

    fn user_udp(&self, socket: UdpDiagRecord) -> DiagRecord {
        DiagRecord {
            family: self.family,
            state: socket.state,
            local_addr: socket.local_addr,
            local_port: socket.local_port,
            remote_addr: socket.remote_addr,
            remote_port: socket.remote_port,
            tx_queue: socket.tx_queue,
            rx_queue: socket.rx_queue,
            timer: 0,
            retransmits: 0,
            expires_ms: 0,
            uid: socket.uid,
            inode: socket.inode,
            tcb: None,
            v6only: socket.v6only,
            ifindex: socket.ifindex,
            traits: socket.traits,
        }
    }
}

/// What a request for [`Sockets`] asks.
struct Asked {
    sockets: Sockets,
    /// `idiag_states`.
    states: u32,
    /// `idiag_ext`.
    ext: u8,
    /// `idiag_sport` and `idiag_dport` of a dump, 0 for any.
    ports: (u16, u16),
    /// `INET_DIAG_REQ_BYTECODE` of a dump.
    filter: Option<filter::Filter>,
    seq: u32,
}

impl Asked {
    fn has_state(&self, record: &DiagRecord) -> bool {
        let state = 1u32.checked_shl(u32::from(record.state)).unwrap_or(0);
        self.states & state != 0
    }

    /// Whether a dump lists the socket (`inet_diag_dump_icsk`, `udp_dump`,
    /// `inet_diag_bc_sk`).
    fn lists(&self, record: &DiagRecord) -> bool {
        let is = |asked: u16, port: u16| asked == 0 || asked == port;
        if !self.has_state(record)
            || !is(self.ports.0, record.local_port)
            || !is(self.ports.1, record.remote_port)
        {
            return false;
        }
        self.filter.as_ref().is_none_or(|filter| {
            let traits = match record.tcb {
                Some(_) if record.inode != 0 => {
                    (self.sockets.user.tcp_traits)(record.family, record.inode)
                }
                _ => record.traits,
            };
            filter.takes(record, traits)
        })
    }

    /// What the socket layer says of the socket, `None` for one that is not of it:
    /// a socket of the kernel, and a connection that has none, not yet or no more.
    fn describe(&self, record: &DiagRecord) -> Option<Description> {
        let question = DiagQuestion {
            family: record.family,
            protocol: self.sockets.protocol,
            inode: record.inode,
            state: match record.state {
                TCP_BOUND_INACTIVE => TCP_CLOSE,
                state => state,
            },
            rx_queue: record.rx_queue,
            tx_queue: record.tx_queue,
            ext: self.ext,
            net_admin: self.sockets.user.net_admin,
        };
        (record.inode != 0)
            .then(|| (self.sockets.user.describe)(&question))
            .flatten()
    }

    /// `inet_sk_diag_fill`, with what [`Self::describe`] says.
    fn message(&self, record: DiagRecord, said: Option<Description>, multipart: bool) -> Vec<u8> {
        let cookie = said.as_ref().map(|said| said.cookie);
        let mut attrs = said.map_or_else(
            || {
                let mut attrs = Vec::new();
                // `inet_diag_msg_attrs_fill`, for a listener or a closed socket.
                if record.family == AF_INET6 && matches!(record.state, TCP_CLOSE | TCP_LISTEN) {
                    put_attribute(&mut attrs, INET_DIAG_SKV6ONLY, &[u8::from(record.v6only)]);
                }
                // `inet_twsk_diag_fill`, `inet_req_diag_fill`.
                if self.sockets.protocol == IPPROTO_TCP && self.sockets.user.net_admin {
                    let mark = record.traits.mark;
                    put_attribute(&mut attrs, INET_DIAG_MARK, &mark.to_ne_bytes());
                }
                attrs
            },
            |said| said.attributes,
        );
        // `tcp_diag_get_aux` with `ext & (1 << (INET_DIAG_INFO - 1))`.
        let info = self.ext & (1 << (INET_DIAG_INFO - 1)) != 0;
        if let Some(id) = record.tcb.filter(|_| info) {
            attrs.extend((self.sockets.user.tcp_ulp_info)(id).unwrap_or_default());
        }
        encode_record(record, cookie, &attrs, self.seq, multipart)
    }
}

/// `inet_diag_dump`.
struct Listing {
    asked: Asked,
    place: Option<Place>,
}

impl Walk for Listing {
    fn min_dump_alloc(&self) -> usize {
        // A socket with its memory and congestion attributes.
        4096
    }

    fn pass(&mut self, skb: &mut Skb, _cb: &mut Callback, reader: &dyn Reader) -> Result<(), i32> {
        while let Some(place) = self.place {
            let Some(entries) = self.asked.sockets.behind(place) else {
                self.place = None;
                break;
            };
            for (at, record) in entries {
                if let Some(record) = record.filter(|record| self.asked.lists(record)) {
                    let said = self.asked.describe(&record);
                    skb.put(&self.asked.message(record, said, true), 0)?;
                }
                self.place = Some(at);
            }
            reader.cond_resched();
        }
        Ok(())
    }
}

/// The last attribute `kind` of `attrs`.
fn attribute(mut attrs: &[u8], kind: u16) -> Option<&[u8]> {
    const NLA_TYPE_MASK: u16 = 0x3fff;
    let mut found = None;
    while let [low, high, kind_low, kind_high, ..] = attrs {
        let len = usize::from(u16::from_ne_bytes([*low, *high]));
        let Some(value) = attrs.get(4..len) else {
            break;
        };
        if u16::from_ne_bytes([*kind_low, *kind_high]) & NLA_TYPE_MASK == kind {
            found = Some(value);
        }
        attrs = attrs.get(align(len)..).unwrap_or_default();
    }
    found
}

fn v4_addr(addr: [u8; 4]) -> [u8; 16] {
    let mut out = [0; 16];
    out[..4].copy_from_slice(&addr);
    out
}

/// The answer to `request`, one whole message, for a socket of namespace
/// `net_ns_id`.
pub fn answer(net_ns_id: u64, request: &[u8], user: UserSockets) -> Result<Answer, ()> {
    if request.len() < NLMSG_HDRLEN {
        return Err(());
    }
    let declared = u32::from_ne_bytes(request[0..4].try_into().map_err(|_| ())?) as usize;
    if declared < NLMSG_HDRLEN || declared > request.len() {
        return Err(());
    }
    let kind = u16::from_ne_bytes(request[4..6].try_into().map_err(|_| ())?);
    let flags = u16::from_ne_bytes(request[6..8].try_into().map_err(|_| ())?);
    let seq = u32::from_ne_bytes(request[8..12].try_into().map_err(|_| ())?);
    let request = &request[..declared];
    let refused = |errno| Ok(Answer::Messages(alloc::vec![error(errno, seq, request)]));
    if flags & NLM_F_REQUEST == 0 {
        return refused(EINVAL);
    }
    // `sock_diag_rcv_msg` (net/core/sock_diag.c): TCPDIAG_GETSOCK needs the
    // legacy inet compat hook (-EOPNOTSUPP when absent, as here), and
    // SOCK_DESTROY needs a handler `destroy` op (-EOPNOTSUPP). Every other
    // type is a bad message: -EINVAL.
    match kind {
        SOCK_DIAG_BY_FAMILY => {}
        TCPDIAG_GETSOCK | SOCK_DESTROY => {
            return refused(EOPNOTSUPP);
        }
        _ => return refused(EINVAL),
    }
    // `__sock_diag_cmd`: a truncated `sock_diag_req` or a family >= AF_MAX
    // is -EINVAL; a family with no registered handler is -ENOENT.
    if request.len() < NLMSG_HDRLEN + 4 {
        return refused(EINVAL);
    }
    let family = request[NLMSG_HDRLEN];
    let protocol = request[NLMSG_HDRLEN + 1];
    if family >= AF_MAX {
        return refused(EINVAL);
    }
    if !matches!(family, AF_INET | AF_INET6) {
        return refused(ENOENT);
    }
    // `inet_diag_handler_cmd`: short `inet_diag_req_v2` → -EINVAL.
    if request.len() < NLMSG_HDRLEN + 56 {
        return refused(EINVAL);
    }
    // `inet_diag_lock_handler`: no `inet_diag_table[protocol]` → -ENOENT.
    if !matches!(protocol, IPPROTO_TCP | IPPROTO_UDP) {
        return refused(ENOENT);
    }

    let requested_states = u32::from_ne_bytes(
        request[NLMSG_HDRLEN + 4..NLMSG_HDRLEN + 8]
            .try_into()
            .map_err(|_| ())?,
    );
    let sockets = Sockets {
        net_ns_id,
        family,
        protocol,
        user,
    };
    let place = sockets.first();
    let dump = flags & NLM_F_DUMP == NLM_F_DUMP;
    // `__inet_diag_dump_start`.
    let program = attribute(&request[NLMSG_HDRLEN + 56..], INET_DIAG_REQ_BYTECODE);
    let filter = match program.filter(|_| dump) {
        Some(program) => match filter::Filter::new(program, user.net_admin) {
            Ok(filter) => Some(filter),
            Err(errno) => return refused(errno),
        },
        None => None,
    };
    let port = |at: usize| {
        let at = NLMSG_HDRLEN + 8 + at;
        u16::from_be_bytes([request[at], request[at + 1]])
    };
    let asked = Asked {
        ports: (port(0), port(2)),
        filter,
        sockets,
        states: requested_states,
        ext: request[NLMSG_HDRLEN + 2],
        seq,
    };
    if dump {
        let place = Some(place);
        return Ok(Answer::Dump(Dump::new(
            seq,
            Box::new(Listing { asked, place }),
        )));
    }
    let id = &request[NLMSG_HDRLEN + 8..NLMSG_HDRLEN + 44];
    let mut found = None;
    let mut next = Some(place);
    while let Some(entries) = next.and_then(|place| asked.sockets.behind(place)) {
        next = entries.last().map(|(at, _)| *at);
        for record in entries.into_iter().filter_map(|(_, record)| record) {
            let fit = record.fit(id);
            if fit > found.as_ref().map_or(0, |(best, _)| *best) {
                found = Some((fit, record));
            }
        }
    }
    let Some((_, record)) = found else {
        return refused(ENOENT);
    };
    let said = asked.describe(&record);
    // `sock_diag_check_cookie`: another socket has the addresses now.
    let wanted = &request[NLMSG_HDRLEN + 48..NLMSG_HDRLEN + 56];
    if *wanted != cookie_words(None)
        && *wanted != cookie_words(said.as_ref().map(|said| said.cookie))
    {
        return refused(match protocol {
            // `inet_diag_find_one_icsk`, `udp_dump_one`.
            IPPROTO_TCP => ENOENT,
            _ => ESTALE,
        });
    }
    let mut out = alloc::vec![asked.message(record, said, false)];
    if flags & NLM_F_ACK != 0 {
        out.push(error(0, seq, request));
    }
    Ok(Answer::Messages(out))
}

/// Build ordered replies for every aligned `inet_diag_req_v2` message.
pub fn build_replies(datagram: &[u8]) -> Result<Vec<Vec<u8>>, ()> {
    build_replies_in(0, datagram)
}

pub fn build_replies_in(net_ns_id: u64, datagram: &[u8]) -> Result<Vec<Vec<u8>>, ()> {
    build_replies_in_with(net_ns_id, datagram, UserSockets::NONE)
}

pub fn build_replies_in_with(
    net_ns_id: u64,
    datagram: &[u8],
    user: UserSockets,
) -> Result<Vec<Vec<u8>>, ()> {
    let mut offset = 0;
    let mut replies = Vec::new();
    while offset < datagram.len() {
        let remaining = &datagram[offset..];
        if remaining.len() < NLMSG_HDRLEN {
            return Err(());
        }
        let len = u32::from_ne_bytes(remaining[0..4].try_into().map_err(|_| ())?) as usize;
        if len < NLMSG_HDRLEN || len > remaining.len() {
            return Err(());
        }
        replies.append(
            &mut answer(net_ns_id, &remaining[..len], user)?.into_messages(false, &NoSocket),
        );
        let step = align(len);
        if step > remaining.len() {
            if len == remaining.len() {
                break;
            }
            return Err(());
        }
        offset += step;
    }
    Ok(replies)
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;

    fn request(protocol: u8) -> Vec<u8> {
        request_for(AF_INET, protocol)
    }

    fn request_for(family: u8, protocol: u8) -> Vec<u8> {
        let mut body = alloc::vec![0u8; 56];
        body[0] = family;
        body[1] = protocol;
        body[4..8].copy_from_slice(&u32::MAX.to_ne_bytes());
        frame(SOCK_DIAG_BY_FAMILY, 1 | NLM_F_DUMP, 91, &body)
    }

    fn empty_tcp_dump_is_completed() -> narf_kernel_test::TestResult {
        crate::tcp::core::__reset_for_test();
        let replies = build_replies(&request(IPPROTO_TCP)).unwrap();
        narf_kernel_test::kt_assert_eq!(replies.len(), 1);
        narf_kernel_test::kt_assert_eq!(
            u16::from_ne_bytes(replies[0][4..6].try_into().unwrap()),
            NLMSG_DONE
        );
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_diag", empty_tcp_dump_is_completed);

    fn diag_record_uses_network_order_ports_and_linux_layout() -> narf_kernel_test::TestResult {
        let message = encode_record(
            DiagRecord {
                family: AF_INET,
                state: 10,
                local_addr: v4_addr([127, 0, 0, 1]),
                local_port: 8080,
                remote_addr: [0; 16],
                remote_port: 0,
                tx_queue: 3,
                rx_queue: 4,
                timer: 1,
                retransmits: 2,
                expires_ms: 1500,
                uid: 0,
                inode: 0,
                tcb: None,
                v6only: false,
                ifindex: 9,
                traits: DiagTraits::default(),
            },
            None,
            &[],
            7,
            true,
        );
        narf_kernel_test::kt_assert_eq!(message.len(), NLMSG_HDRLEN + 72);
        narf_kernel_test::kt_assert_eq!(&message[20..22], &8080u16.to_be_bytes());
        narf_kernel_test::kt_assert_eq!(&message[24..28], &[127, 0, 0, 1]);
        // idiag_timer, idiag_retrans, idiag_if and idiag_expires.
        narf_kernel_test::kt_assert_eq!(&message[18..20], &[1, 2]);
        narf_kernel_test::kt_assert_eq!(&message[56..60], &9u32.to_ne_bytes());
        narf_kernel_test::kt_assert_eq!(&message[68..72], &1500u32.to_ne_bytes());
        narf_kernel_test::kt_assert_eq!(
            u32::from_ne_bytes(
                message[NLMSG_HDRLEN + 56..NLMSG_HDRLEN + 60]
                    .try_into()
                    .unwrap()
            ),
            4
        );
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!(
        "net/netlink_diag",
        diag_record_uses_network_order_ports_and_linux_layout
    );

    fn udp6_dump_encodes_family_and_full_addresses() -> narf_kernel_test::TestResult {
        const LOCAL: [u8; 16] = [0x20, 1, 0xdb, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        fn one(net_ns_id: u64, family: u8, from: UserUdpPlace) -> UserUdpSockets {
            if (net_ns_id, family, from) != (4, AF_INET6, UserUdpPlace::default()) {
                return Vec::new();
            }
            let at = UserUdpPlace {
                port: 5353,
                index: 0,
                inode: 4242,
            };
            let socket = UdpDiagRecord {
                state: 7,
                local_addr: LOCAL,
                local_port: 5353,
                remote_addr: [0; 16],
                remote_port: 0,
                tx_queue: 0,
                rx_queue: 12,
                uid: 1000,
                inode: 4242,
                v6only: true,
                ifindex: 0,
                traits: DiagTraits::default(),
            };
            alloc::vec![(at, Some(socket))]
        }
        let user = UserSockets {
            udp: one,
            ..UserSockets::NONE
        };
        let replies = build_replies_in_with(4, &request_for(AF_INET6, IPPROTO_UDP), user).unwrap();
        narf_kernel_test::kt_assert_eq!(replies.len(), 2);
        narf_kernel_test::kt_assert_eq!(replies[0][NLMSG_HDRLEN], AF_INET6);
        narf_kernel_test::kt_assert_eq!(&replies[0][NLMSG_HDRLEN + 8..NLMSG_HDRLEN + 24], &LOCAL);
        // inet_diag_msg ends with idiag_uid, idiag_inode (offsets 64, 68):
        // what `ss -p` joins against /proc/<pid>/fd socket:[ino] links.
        let msg = &replies[0][NLMSG_HDRLEN..];
        narf_kernel_test::kt_assert_eq!(u32::from_ne_bytes(msg[64..68].try_into().unwrap()), 1000);
        narf_kernel_test::kt_assert_eq!(u32::from_ne_bytes(msg[68..72].try_into().unwrap()), 4242);
        // INET_DIAG_SKV6ONLY, by which `ss` tells `[::]` from `*`.
        let mut v6only = [0; 8];
        v6only[..2].copy_from_slice(&5u16.to_ne_bytes());
        v6only[2..4].copy_from_slice(&11u16.to_ne_bytes());
        v6only[4] = 1;
        narf_kernel_test::kt_assert_eq!(&msg[72..], &v6only);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!(
        "net/netlink_diag",
        udp6_dump_encodes_family_and_full_addresses
    );

    fn unsupported_protocol_returns_enoent() -> narf_kernel_test::TestResult {
        // `inet_diag_lock_handler`: no handler for the protocol → -ENOENT.
        let replies = build_replies(&request(132)).unwrap();
        narf_kernel_test::kt_assert_eq!(
            i32::from_ne_bytes(
                replies[0][NLMSG_HDRLEN..NLMSG_HDRLEN + 4]
                    .try_into()
                    .unwrap()
            ),
            -ENOENT
        );
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_diag", unsupported_protocol_returns_enoent);

    fn batched_dumps_preserve_sequences() -> narf_kernel_test::TestResult {
        crate::tcp::core::__reset_for_test();
        let mut first = request(IPPROTO_TCP);
        let mut second = request(IPPROTO_TCP);
        first[8..12].copy_from_slice(&101u32.to_ne_bytes());
        second[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP | NLM_F_ACK).to_ne_bytes());
        second[8..12].copy_from_slice(&102u32.to_ne_bytes());
        first.extend_from_slice(&second);

        // A dump ends with `NLMSG_DONE`, and its request gets no acknowledgement.
        let replies = build_replies(&first).unwrap();
        narf_kernel_test::kt_assert_eq!(replies.len(), 2);
        narf_kernel_test::kt_assert_eq!(
            u32::from_ne_bytes(replies[0][8..12].try_into().unwrap()),
            101
        );
        narf_kernel_test::kt_assert_eq!(
            u32::from_ne_bytes(replies[1][8..12].try_into().unwrap()),
            102
        );
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_diag", batched_dumps_preserve_sequences);

    fn request_flag_is_required() -> narf_kernel_test::TestResult {
        let mut message = request(IPPROTO_TCP);
        message[6..8].copy_from_slice(&NLM_F_DUMP.to_ne_bytes());
        let replies = build_replies(&message).unwrap();
        narf_kernel_test::kt_assert_eq!(
            i32::from_ne_bytes(
                replies[0][NLMSG_HDRLEN..NLMSG_HDRLEN + 4]
                    .try_into()
                    .unwrap()
            ),
            -EINVAL
        );
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_diag", request_flag_is_required);

    /// The local ports that a dump of `protocol` lists, each datagram of it on
    /// its own; `between` runs behind the first.
    fn dumped_ports(protocol: u8, between: impl Fn()) -> Vec<Vec<u16>> {
        let answer = answer(NS, &request(protocol), UserSockets::NONE).unwrap();
        let Answer::Dump(mut dump) = answer else {
            return Vec::new();
        };
        let mut datagrams = Vec::new();
        while !dump.ended() {
            let datagram = dump.next_datagram(0, 0, false, &NoSocket);
            let sockets = crate::netlink_dump::messages(&datagram.messages)
                .filter(|message| message[4..6] == SOCK_DIAG_BY_FAMILY.to_ne_bytes());
            let port = |message: &[u8]| u16::from_be_bytes([message[20], message[21]]);
            datagrams.push(sockets.map(port).collect());
            if datagrams.len() == 1 {
                between();
            }
        }
        datagrams
    }

    const NS: u64 = 0x5D1A;
    const FIRST: u16 = 21_000;
    const COUNT: u16 = 100;

    /// A listing goes on behind the last socket of the datagram before, also when
    /// that socket has been closed since.
    fn dump_goes_on_where_it_was() -> narf_kernel_test::TestResult {
        use crate::udp_sock::{udp_bind_in, udp_close, SocketAddrV4, UdpOptions};
        let ports = FIRST..FIRST + COUNT;
        let listen = |port| crate::tcp::core::listen_in(NS, [127, 0, 0, 1], port, 1).unwrap();
        let listeners: Vec<(u16, u32)> = ports.clone().map(|port| (port, listen(port))).collect();
        let bind = |port| {
            let address = SocketAddrV4::new([127, 0, 0, 1], port);
            udp_bind_in(NS, address, UdpOptions::default()).unwrap()
        };
        let sockets: Vec<_> = ports.clone().map(bind).collect();
        for protocol in [IPPROTO_TCP, IPPROTO_UDP] {
            let whole: Vec<u16> = dumped_ports(protocol, || {}).concat();
            let mut sorted = whole.clone();
            sorted.sort_unstable();
            narf_kernel_test::kt_assert!(sorted.iter().copied().eq(ports.clone()));
            // The socket that the first datagram ended with goes, and the first
            // one of all.
            let datagrams = dumped_ports(protocol, || {
                let first = dumped_ports(protocol, || {}).swap_remove(0);
                for port in [first[0], first[first.len() - 1]] {
                    let index = usize::from(port - FIRST);
                    if protocol == IPPROTO_TCP {
                        crate::tcp::core::remove_tcb(listeners[index].1);
                    } else {
                        udp_close(&sockets[index]);
                    }
                }
            });
            narf_kernel_test::kt_assert!(datagrams.len() > 2);
            narf_kernel_test::kt_assert_eq!(datagrams.concat(), whole);
        }
        for (_, id) in &listeners {
            crate::tcp::core::remove_tcb(*id);
        }
        for socket in &sockets {
            udp_close(socket);
        }
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_diag", dump_goes_on_where_it_was);
}
