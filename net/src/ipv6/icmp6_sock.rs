// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! ICMPv6 socket — Echo (Ping6) + raw type-filtered receive.
//!
//! References (public-only):
//! - RFC 4443 — Internet Control Message Protocol (ICMPv6) for the
//!   IPv6 Specification (A. Conta, S. Deering, M. Gupta, Mar 2006).
//!   §4.1 (Echo Request, type 128), §4.2 (Echo Reply, type 129).
//!   <https://datatracker.ietf.org/doc/html/rfc4443>
//!
//! Stage-1 scope: a single-handle table keyed by 32-bit id. Each
//! handle owns a small inbound queue + an optional type filter (the
//! `IPV6_RECVERR`/`ICMP6_FILTER` analog). Send paths build the ICMPv6
//! Echo Request body; the caller (`ipv6_stack::send`) wraps it in
//! IPv6 + L2 and hands it to the iface.

extern crate alloc;

use crate::tcb_map::TcbMap;
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use narf_lib::tcb_arena::TcbWeak;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use narf_lib::readiness::Readiness;
use narf_lib::sync::IrqSafeSpinLock;

use crate::pkt_ipv6::{Icmpv6Header, ICMPV6_ECHO_REPLY, ICMPV6_ECHO_REQUEST, NEXT_HEADER_ICMPV6};
use crate::rx_headers::RxHeaders;
use crate::xfrm::sock::XfrmSock;

/// One inbound ICMPv6 message captured by a raw socket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Icmp6Msg {
    pub src_ip: [u8; 16],
    pub dst_ip: [u8; 16],
    pub typ: u8,
    pub code: u8,
    pub body: Vec<u8>,
    /// The ingress device (`inet6_iif(skb)`), 0 when unknown: the scope of
    /// a link-local source and the IPV6_PKTINFO ifindex.
    pub ifindex: u32,
    /// The IPv6 header's hop limit (IPV6_HOPLIMIT); Neighbor Discovery
    /// requires 255 (RFC 4861 §6.1.2).
    pub hop_limit: u8,
    /// As in [`Icmp6Rx`].
    pub flowinfo: u32,
    pub tstamp_ns: i64,
    pub hwtstamp_ns: Option<u64>,
    /// What else control messages show of the packet.
    pub headers: RxHeaders,
    /// `SOCK_SKB_CB(skb)->dropcount`: how many messages its socket had dropped before, if
    /// `SO_RXQ_OVFL` was set.
    pub dropcount: u32,
}

impl Icmp6Msg {
    /// What the receive buffer is charged for it (`skb->truesize`).
    fn truesize(&self) -> usize {
        self.body.len() + self.headers.size() + crate::raw_sock::SKB_TRUESIZE_OVERHEAD
    }
}

/// The receive buffer of a raw socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Room {
    /// `sk->sk_rcvbuf`.
    pub rcvbuf: usize,
    /// `SO_RXQ_OVFL`.
    pub tells_drops: bool,
}

/// The IPv6 header and the arrival of an ICMPv6 message.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Icmp6Rx {
    pub src: [u8; 16],
    pub dst: [u8; 16],
    /// `inet6_iif(skb)`, 0 when that is not known.
    pub ifindex: u32,
    pub hop_limit: u8,
    /// `ip6_flowinfo`: the traffic class and the flow label.
    pub flowinfo: u32,
    /// `skb->tstamp` (CLOCK_REALTIME nanoseconds) and the driver's `skb_hwtstamps`.
    pub tstamp_ns: i64,
    pub hwtstamp_ns: Option<u64>,
}

impl Icmp6Rx {
    /// A message from `src` to `dst` that arrives now.
    #[must_use]
    pub fn between(src: [u8; 16], dst: [u8; 16]) -> Self {
        Self {
            src,
            dst,
            tstamp_ns: crate::sock_tstamp::now_real_ns(),
            ..Self::default()
        }
    }

    /// How many bytes of `message` of `protocol`, which arrived so, the filter of a socket
    /// keeps (`sk_filter`). At `SKF_NET_OFF` it sees the IPv6 header.
    #[must_use]
    pub fn kept_by(
        &self,
        filter: &crate::raw_sock::SkFilter,
        net_ns_id: u64,
        protocol: u8,
        message: &[u8],
    ) -> usize {
        let headers = super::tx_headers::TxHeaders {
            flow_label: self.flowinfo & 0xf_ffff,
            ..Default::default()
        };
        let class = (self.flowinfo >> 20) as u8;
        let packet = headers.whole(
            &self.src,
            &self.dst,
            protocol,
            self.hop_limit,
            class,
            message,
        );
        let kind = crate::pkt::ETHERTYPE_IPV6;
        crate::icmp_sock::kept_of(filter, net_ns_id, (&packet, message), kind, self.ifindex)
    }
}

/// What a raw socket is bound and connected to (`raw_v6_match`); zeros for anything.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Raw6Place {
    pub local: [u8; 16],
    pub peer: [u8; 16],
    pub ifindex: u32,
}

impl Raw6Place {
    fn hears(&self, rx: &Icmp6Rx) -> bool {
        const ANY: [u8; 16] = [0; 16];
        // `inet6_mc_check`: all groups, as IPV6_MULTICAST_ALL has it at first.
        let to_group = rx.dst[0] == 0xff;
        (self.local == ANY || self.local == rx.dst || to_group)
            && (self.peer == ANY || self.peer == rx.src)
            && (self.ifindex == 0 || rx.ifindex == 0 || self.ifindex == rx.ifindex)
    }
}

#[derive(Debug)]
struct Sock {
    /// `sock_net(sk)`: only messages received in this namespace reach it.
    net_ns_id: u64,
    /// 256-bit type filter where bit `t` set means "block type t"
    /// (Linux `struct icmp6_filter` semantics: 0 = pass, 1 = block).
    /// Default `[0u32; 8]` passes all types.
    filter: [u32; 8],
    queue: VecDeque<Icmp6Msg>,
    /// `sk->sk_rmem_alloc`: what `queue` takes of `room`.
    rx_bytes: usize,
    room: Room,
    /// `sk->sk_drops`.
    drops: u32,
    /// Echo session id used to match Echo Replies to Echo Requests.
    echo_id: u16,
    /// A raw socket of IPPROTO_RAW gets no ICMPv6 message but the packets with a Router
    /// Alert that this names.
    alert: Option<Alert>,
    place: Raw6Place,
    /// `sk->sk_filter`.
    sk_filter: Option<crate::raw_sock::SkFilter>,
    /// `raw6_sk(sk)->checksum`: a message with a wrong checksum is not for it.
    checks: bool,
    /// The socket as IPsec knows it, once it has a policy of its own.
    owner: Option<TcbWeak<dyn XfrmSock>>,
    readiness: Arc<Readiness>,
}

impl Sock {
    /// `__sock_queue_rcv_skb`: a full receive buffer takes no more.
    fn take(&mut self, mut msg: Icmp6Msg) {
        if self.rx_bytes >= self.room.rcvbuf {
            self.count_drop();
            return;
        }
        msg.dropcount = if self.room.tells_drops { self.drops } else { 0 };
        self.rx_bytes += msg.truesize();
        self.queue.push_back(msg);
        self.readiness.set(crate::raw_sock::POLL_IN, 0);
        self.readiness.notify(crate::raw_sock::POLL_IN);
    }

    /// `sk_drops_inc`.
    fn count_drop(&mut self) {
        self.drops = self.drops.wrapping_add(1);
    }
}

/// `struct ip6_ra_chain`, and what of its socket counts (IPV6_ROUTER_ALERT).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Alert {
    /// The value of the option.
    pub sel: i32,
    /// `sk_bound_dev_if`, 0 for none.
    pub device: u32,
    /// IPV6_ROUTER_ALERT_ISOLATE: only packets of its own namespace.
    pub isolated: bool,
}

static SOCKS: IrqSafeSpinLock<TcbMap<u32, Arc<IrqSafeSpinLock<Sock>>>> =
    IrqSafeSpinLock::new(TcbMap::new());
static NEXT_ID: AtomicU32 = AtomicU32::new(1);

/// Open a new ICMPv6 socket in the initial network namespace.
pub fn open(echo_id: u16) -> u32 {
    open_in(0, echo_id)
}

/// Open a new ICMPv6 socket in namespace `net_ns_id`. Returns its id.
pub fn open_in(net_ns_id: u64, echo_id: u16) -> u32 {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let s = Sock {
        net_ns_id,
        filter: [0u32; 8],
        queue: VecDeque::new(),
        rx_bytes: 0,
        room: Room {
            rcvbuf: crate::icmp_sock::RMEM_DEFAULT,
            tells_drops: false,
        },
        drops: 0,
        echo_id,
        alert: None,
        place: Raw6Place::default(),
        sk_filter: None,
        checks: true,
        owner: None,
        readiness: Arc::new(Readiness::new(crate::raw_sock::POLL_OUT)),
    };
    SOCKS.lock().insert(id, Arc::new(IrqSafeSpinLock::new(s)));
    id
}

/// `ip6_ra_control`: a queue for the packets that a router passes on and that `alert` names.
pub fn open_alert(net_ns_id: u64, alert: Alert) -> u32 {
    let id = open_in(net_ns_id, 0);
    set_alert(id, |_| alert);
    id
}

/// Change what the queue `id` of [`open_alert`] gets.
pub fn set_alert(id: u32, change: impl FnOnce(Option<Alert>) -> Alert) {
    let sock = SOCKS.lock().get(&id).cloned();
    if let Some(sock) = sock {
        let mut sock = sock.lock();
        sock.alert = Some(change(sock.alert));
    }
}

/// `ip6_call_ra_chain`: `packet`, which came to the device `ifindex` to be passed on and has
/// a Router Alert with `value`, goes to the sockets that asked for it. Returns whether there
/// was one: then it is not passed on.
pub(crate) fn on_alert(net_ns_id: u64, ifindex: u32, value: u16, packet: &[u8]) -> bool {
    let socks: Vec<Arc<IrqSafeSpinLock<Sock>>> = SOCKS.lock().values().cloned().collect();
    let address = |at: usize| {
        let mut address = [0; 16];
        address.copy_from_slice(&packet[at..at + 16]);
        address
    };
    let mut taken = false;
    for sock in &socks {
        let mut sock = sock.lock();
        let own = sock.net_ns_id == net_ns_id;
        let wants = sock.alert.is_some_and(|alert| {
            alert.sel == i32::from(value)
                && (alert.device == 0 || alert.device == ifindex)
                && (own || !alert.isolated)
        });
        if !wants {
            continue;
        }
        taken = true;
        let word = [packet[0], packet[1], packet[2], packet[3]];
        sock.take(Icmp6Msg {
            src_ip: address(8),
            dst_ip: address(24),
            typ: 0,
            code: 0,
            body: packet.to_vec(),
            ifindex,
            hop_limit: packet[7],
            flowinfo: u32::from_be_bytes(word) & 0x0fff_ffff,
            tstamp_ns: crate::sock_tstamp::now_real_ns(),
            hwtstamp_ns: crate::sock_tstamp::current_rx_hwtstamp(),
            headers: crate::rx_headers::current(),
            dropcount: 0,
        });
    }
    taken
}

/// Move a socket to namespace `net_ns_id`.
pub fn set_net_ns(id: u32, net_ns_id: u64) {
    let sock = SOCKS.lock().get(&id).cloned();
    if let Some(sock) = sock {
        sock.lock().net_ns_id = net_ns_id;
    }
}

/// Bind or connect a socket.
pub fn set_place(id: u32, place: Raw6Place) {
    let sock = SOCKS.lock().get(&id).cloned();
    if let Some(sock) = sock {
        sock.lock().place = place;
    }
}

/// `sk->sk_filter`: what sees each message for the socket before it is queued.
pub fn set_sk_filter(id: u32, filter: Option<crate::raw_sock::SkFilter>) {
    let sock = SOCKS.lock().get(&id).cloned();
    if let Some(sock) = sock {
        let _before = core::mem::replace(&mut sock.lock().sk_filter, filter);
    }
}

/// Change the receive buffer.
pub fn set_room(id: u32, room: Room) {
    let sock = SOCKS.lock().get(&id).cloned();
    if let Some(sock) = sock {
        sock.lock().room = room;
    }
}

/// `sk_rmem_alloc_get`, `sk_drops_read`: how much of its receive buffer the socket uses, and how
/// many messages it has dropped that were for it.
pub fn queued_and_drops(id: u32) -> (usize, u32) {
    let sock = SOCKS.lock().get(&id).cloned();
    sock.map_or((0, 0), |sock| {
        let sock = sock.lock();
        (sock.rx_bytes, sock.drops)
    })
}

/// `IPV6_CHECKSUM` at the level IPPROTO_RAW: whether the socket has a checksum, and gets no
/// message in which it is wrong.
pub fn set_checks(id: u32, checks: bool) {
    let sock = SOCKS.lock().get(&id).cloned();
    if let Some(sock) = sock {
        sock.lock().checks = checks;
    }
}

/// The socket has a policy for IPsec of its own from now on (`IPV6_XFRM_POLICY`), which is kept
/// under `owner`.
pub fn set_owner(id: u32, owner: TcbWeak<dyn XfrmSock>) {
    let sock = SOCKS.lock().get(&id).cloned();
    if let Some(sock) = sock {
        let _before = sock.lock().owner.replace(owner);
    }
}

/// Close a socket; drop its queue.
pub fn close(id: u32) -> bool {
    SOCKS.lock().remove(&id).is_some()
}

/// Query the durable readiness handle for a raw ICMPv6 socket.
pub fn readiness(id: u32) -> Option<Arc<Readiness>> {
    let arc = SOCKS.lock().get(&id).cloned()?;
    let r = arc.lock().readiness.clone();
    Some(r)
}

/// Set the raw 256-bit filter (`struct icmp6_filter`, 0 = pass, 1 = block).
pub fn set_filter_raw(id: u32, filter: [u32; 8]) -> bool {
    let arc = match SOCKS.lock().get(&id).cloned() {
        Some(a) => a,
        None => return false,
    };
    arc.lock().filter = filter;
    true
}

/// Get the raw 256-bit filter (`struct icmp6_filter`, 0 = pass, 1 = block).
pub fn get_filter_raw(id: u32) -> Option<[u32; 8]> {
    let arc = SOCKS.lock().get(&id).cloned()?;
    let f = arc.lock().filter;
    Some(f)
}

/// Replace the type filter with an allow-list of types.
/// `types = &[]` means "allow nothing"; a type appears in `types` iff it
/// should be passed (clears the block bit).
pub fn set_filter(id: u32, types: &[u8]) -> bool {
    let arc = match SOCKS.lock().get(&id).cloned() {
        Some(a) => a,
        None => return false,
    };
    let mut mask = [!0u32; 8];
    for &t in types {
        mask[(t / 32) as usize] &= !(1u32 << (t % 32));
    }
    arc.lock().filter = mask;
    true
}

/// Deliver an inbound ICMPv6 message of namespace `net_ns_id` whose device
/// and hop limit are not known (ifindex 0, hop limit 255).
pub fn on_rx(net_ns_id: u64, src_ip: [u8; 16], dst_ip: [u8; 16], typ: u8, code: u8, body: &[u8]) {
    on_rx_on(net_ns_id, 0, 255, src_ip, dst_ip, typ, code, body);
}

/// Deliver an inbound ICMPv6 message that arrived on `ifindex`, a device of
/// namespace `net_ns_id`, with IPv6 hop limit `hop_limit` to whichever of
/// that namespace's sockets matches (`rawv6_rcv`, `raw_v6_match`). The
/// socket layer reports device and hop limit as `rawv6_recvmsg` /
/// `ip6_datagram_recv_ctl` do. Called from `ipv6_stack::handle_icmp6`.
#[allow(clippy::too_many_arguments)]
pub fn on_rx_on(
    net_ns_id: u64,
    ifindex: u32,
    hop_limit: u8,
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    typ: u8,
    code: u8,
    body: &[u8],
) {
    let rx = Icmp6Rx {
        ifindex,
        hop_limit,
        ..Icmp6Rx::between(src_ip, dst_ip)
    };
    deliver_as(net_ns_id, &rx, (typ, code), body, true);
}

/// Give the ICMPv6 message `body` of namespace `net_ns_id` to the raw sockets that it
/// matches (`raw6_local_deliver`), and an Echo Reply to the ping socket that it answers.
pub fn deliver(net_ns_id: u64, rx: &Icmp6Rx, body: &[u8]) {
    if let [typ, code, ..] = *body {
        deliver_as(net_ns_id, rx, (typ, code), body, true);
        super::echo::received(net_ns_id, rx, body);
    }
}

/// The same for a message whose checksum is wrong, which only raw sockets without
/// `IPV6_CHECKSUM` get (`rawv6_rcv`).
pub fn deliver_damaged(net_ns_id: u64, rx: &Icmp6Rx, body: &[u8]) {
    deliver_raw(net_ns_id, rx, body, false);
}

/// `raw6_local_deliver`: give the ICMPv6 message `body` to the raw sockets alone.
/// `sum_is_right` says whether it has the checksum that it should have.
pub(crate) fn deliver_raw(net_ns_id: u64, rx: &Icmp6Rx, body: &[u8], sum_is_right: bool) {
    if let [typ, code, ..] = *body {
        deliver_as(net_ns_id, rx, (typ, code), body, sum_is_right);
    }
}

/// `sum_is_right` says whether the message has the checksum that it should have.
fn deliver_as(
    net_ns_id: u64,
    rx: &Icmp6Rx,
    (typ, code): (u8, u8),
    body: &[u8],
    sum_is_right: bool,
) {
    let socks: Vec<Arc<IrqSafeSpinLock<Sock>>> = narf_lib::sync::snapshot_pre_reserved(
        || SOCKS.lock(),
        |socks| socks.len(),
        |socks, all| all.extend(socks.values().cloned()),
    );
    let msg = Icmp6Msg {
        src_ip: rx.src,
        dst_ip: rx.dst,
        typ,
        code,
        body: body.to_vec(),
        ifindex: rx.ifindex,
        hop_limit: rx.hop_limit,
        flowinfo: rx.flowinfo,
        tstamp_ns: rx.tstamp_ns,
        hwtstamp_ns: rx.hwtstamp_ns,
        headers: crate::rx_headers::current(),
        dropcount: 0,
    };
    // Only the policy check asks for the name of the device.
    let device = crate::xfrm::active()
        .then(|| crate::iface::by_index_in(net_ns_id, rx.ifindex))
        .flatten()
        .map(|device| device.name);
    let packet = super::raw::Received {
        net_ns_id,
        iface: device.as_deref().unwrap_or_default(),
        source: rx.src,
        destination: rx.dst,
        protocol: NEXT_HEADER_ICMPV6,
        hop_limit: rx.hop_limit,
        traffic_class: (rx.flowinfo >> 20) as u8,
        body,
    };
    for arc in &socks {
        let mut g = arc.lock();
        // `net_eq(net, sock_net(sk))`.
        if g.net_ns_id != net_ns_id || g.alert.is_some() || !g.place.hears(rx) {
            continue;
        }
        let w = (typ / 32) as usize;
        let b = 1u32 << (typ % 32);
        let blocked = (g.filter[w] & b) != 0;
        if blocked {
            continue;
        }
        // Echo Reply matching: if the socket has an echo_id, only
        // deliver Echo Replies whose icmp6.id matches.
        if g.echo_id != 0 && typ == ICMPV6_ECHO_REPLY && body.len() >= 8 {
            let id = u16::from_be_bytes([body[4], body[5]]);
            if id != g.echo_id {
                continue;
            }
        }
        // `rawv6_rcv`.
        if !crate::xfrm::raw::lets_in6(g.owner.as_ref(), &packet) {
            g.count_drop();
            continue;
        }
        // `rawv6_rcv_skb`.
        if g.checks && !sum_is_right {
            g.count_drop();
            continue;
        }
        let mut msg = msg.clone();
        if let Some(filter) = g.sk_filter.clone() {
            // The program runs without the lock.
            drop(g);
            match rx.kept_by(&filter, net_ns_id, NEXT_HEADER_ICMPV6, body) {
                0 => continue,
                kept => msg.body.truncate(kept),
            }
            g = arc.lock();
        }
        g.take(msg);
    }
}

/// The next inbound message, which stays there (MSG_PEEK).
pub fn peek_msg(id: u32) -> Option<Icmp6Msg> {
    let arc = SOCKS.lock().get(&id).cloned()?;
    let msg = arc.lock().queue.front().cloned();
    msg
}

/// Take the next inbound message. Returns `None` if the queue is empty.
pub fn next_msg(id: u32) -> Option<Icmp6Msg> {
    let arc = SOCKS.lock().get(&id).cloned()?;
    let mut g = arc.lock();
    let m = g.queue.pop_front()?;
    g.rx_bytes -= m.truesize();
    if g.queue.is_empty() {
        g.readiness.set(0, crate::raw_sock::POLL_IN);
    }
    Some(m)
}

/// Check whether the socket has any inbound message pending.
pub fn has_msg(id: u32) -> bool {
    let arc = match SOCKS.lock().get(&id).cloned() {
        Some(a) => a,
        None => return false,
    };
    let empty = arc.lock().queue.is_empty();
    !empty
}

/// Peek the length of the next inbound message body.
pub fn next_msg_len(id: u32) -> Option<usize> {
    let arc = SOCKS.lock().get(&id).cloned()?;
    let len = arc.lock().queue.front().map(|m| m.body.len());
    len
}

/// Build an ICMPv6 Echo Request body (header + id + sequence + payload).
/// The IPv6 pseudo-header checksum is filled by the caller via
/// `pkt_ipv6::pseudo_checksum`.
pub fn build_echo_request(id: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + payload.len());
    let hdr = Icmpv6Header {
        typ: ICMPV6_ECHO_REQUEST,
        code: 0,
        checksum: 0,
    };
    out.extend_from_slice(&hdr.encode());
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Build an ICMPv6 Echo Reply body.
pub fn build_echo_reply(id: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + payload.len());
    let hdr = Icmpv6Header {
        typ: ICMPV6_ECHO_REPLY,
        code: 0,
        checksum: 0,
    };
    out.extend_from_slice(&hdr.encode());
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

#[doc(hidden)]
pub fn __reset_for_test() {
    SOCKS.lock().clear();
}
