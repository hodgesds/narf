// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: net/ipv4/tcp_minisocks.c (tcp_time_wait,
// tcp_timewait_state_process), net/ipv4/inet_timewait_sock.c,
// net/ipv4/tcp_ipv4.c (tcp_twsk_unique, tcp_v4_timewait_ack, get_timewait4_sock)
// of v7.4.

//! What is left of a connection that is over for its socket.
//!
//! Two kinds of connection need no buffers and no congestion control any more, only
//! somebody who answers their segments for a while: one in TIME-WAIT, and one in
//! FIN-WAIT-2 whose socket is closed, which waits for the peer's FIN alone. Such a
//! connection leaves the table of connections, and its memory is given back; what
//! stays is a [`TwSock`] (`struct tcp_timewait_sock`), found by the two ends of the
//! connection. An application that still has the socket reads what had arrived, and is
//! told that the connection is closed.
//!
//! Each network namespace has `net.ipv4.tcp_max_tw_buckets` of them at most. A
//! connection past that is over at once.
//!
//! The lock of a [`Shard`] is taken with a connection locked, never the other way
//! round.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::net::IpAddr;
use core::ops::Bound;
use core::sync::atomic::{AtomicU64, Ordering};

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::sysctl::tcp::{self as sysctls, Tunables};
use narf_lib::tcb_arena::TcbBox;
use narf_scheduler::narf_time;
use narf_scheduler::narf_time::timer::{self, TimerList, TimerRef};

use super::congestion::{seq_gt, seq_leq, seq_lt};
use super::core::{
    self as tcp_core, seg_len, segment_options, tcp_state_code, tsval_now, Reply, Tcb, Way,
    TIME_WAIT_NS,
};
use super::ip_fields::{Arrived, ECN_MASK};
use super::listing::{RowKind, Tcb6Snapshot, TcbSnapshot};
use super::metrics;
use super::mib::{self, Mib};
use super::options::{encode_data_options, OptionsState};
use super::port_users::{self, LocalAddr, PortSharing, PortUser};
use super::state_machine::TcpState;
use super::window;
use crate::pkt_tcp::{TcpHeader, FLAG_ACK, FLAG_FIN, FLAG_RST, FLAG_SYN};
use crate::route::RouteBy;
use crate::tcb_map::TcbMap;

pub(super) mod within;

/// The two ends of a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Flow {
    net_ns_id: u64,
    peer: (IpAddr, u16),
    local: (IpAddr, u16),
}

/// A flow and the device its connection is bound to, 0 for none.
type Key = (Flow, u32);

impl Flow {
    pub(super) fn new<A: Into<IpAddr>>(net_ns_id: u64, peer: (A, u16), local: (A, u16)) -> Self {
        Self {
            net_ns_id,
            peer: (peer.0.into(), peer.1),
            local: (local.0.into(), local.1),
        }
    }

    fn of(t: &Tcb) -> Self {
        let (peer, local) = (t.remote_port, t.local_port);
        match t.is_ipv6 {
            true => Self::new(t.net_ns_id, (t.remote_addr6, peer), (t.local_addr6, local)),
            false => Self::new(t.net_ns_id, (t.remote_addr, peer), (t.local_addr, local)),
        }
    }

    fn shard(&self) -> &'static Shard {
        // FNV-1a.
        let mut hash: u32 = 0x811c_9dc5;
        let mut mix = |bytes: &[u8]| {
            for byte in bytes {
                hash = (hash ^ u32::from(*byte)).wrapping_mul(0x0100_0193);
            }
        };
        mix(&self.net_ns_id.to_le_bytes());
        for (addr, port) in [self.peer, self.local] {
            match addr {
                IpAddr::V4(addr) => mix(&addr.octets()),
                IpAddr::V6(addr) => mix(&addr.octets()),
            }
            mix(&port.to_le_bytes());
        }
        &SHARDS[hash as usize % SHARDS.len()]
    }
}

/// `struct tcp_timewait_sock`.
#[derive(Clone, Debug)]
struct TwSock {
    /// Tells it from every other, and among the users of a port from a connection.
    number: u64,
    /// The connection it was, by which `sock_diag` names it.
    id: u32,
    /// `tw_substate`: FIN-WAIT-2 until the peer's FIN has arrived, then TIME-WAIT.
    state: TcpState,
    snd_nxt: u32,
    rcv_nxt: u32,
    /// What was left of the receive window.
    rcv_wnd: u32,
    opts: OptionsState,
    /// `tw_last_oow_ack_time`.
    last_oow_ack_cycles: u64,
    /// `tw_entry_stamp`, in milliseconds.
    entered_ms: u64,
    /// When it is over, in jiffies.
    ends: u64,
    by: RouteBy,
    /// `tw_tos`, `tw_tclass`: the type of service, or over IPv6 the traffic class.
    tos: u8,
    flow_label: u32,
    /// It was an AF_INET6 socket's.
    inet6: bool,
    v6only: bool,
}

/// Those of some flows.
struct Socks {
    by_flow: TcbMap<Key, TcbBox<TwSock>>,
    /// The same in the order in which they end: jiffy and number.
    by_end: TcbMap<(u64, u64), Key>,
}

impl Socks {
    /// The one that takes a segment for `flow` that arrived on the device `dif`
    /// (`inet_sk_bound_dev_eq`), as for a connection: 0 is a device that the caller
    /// does not know, and matches any.
    fn find(&self, flow: &Flow, dif: u32) -> Option<Key> {
        let bound = match dif {
            0 => (*flow, 1)..=(*flow, u32::MAX),
            _ => (*flow, dif)..=(*flow, dif),
        };
        let unbound = self.by_flow.get_key_value(&(*flow, 0));
        let (key, _) = unbound.or_else(|| self.by_flow.range(bound).next())?;
        Some(*key)
    }

    fn insert(&mut self, key: Key, sock: TwSock) -> Option<TcbBox<TwSock>> {
        let old = self.remove(&key);
        self.by_end.insert((sock.ends, sock.number), key);
        self.by_flow.insert(key, TcbBox::new(sock));
        old
    }

    /// `inet_twsk_reschedule`: the wait of the one with this `key`, which is in `shard`,
    /// starts over.
    fn wait_again(&mut self, key: Key, shard: &'static Shard) {
        let Some(sock) = self.by_flow.get_mut(&key) else {
            return;
        };
        self.by_end.remove(&(sock.ends, sock.number));
        sock.ends = timer::jiffies() + timer::ns_to_jiffies(TIME_WAIT_NS);
        self.by_end.insert((sock.ends, sock.number), key);
        shard.arm(sock.ends);
    }

    fn remove(&mut self, key: &Key) -> Option<TcbBox<TwSock>> {
        let sock = self.by_flow.remove(key)?;
        self.by_end.remove(&(sock.ends, sock.number));
        Some(sock)
    }
}

/// The connections whose flows have a hash in common.
#[repr(C)]
struct Shard {
    /// Expires when the first of them ends. In front, for [`expired`].
    timer: TimerList,
    socks: IrqSafeSpinLock<Socks>,
}

const SHARD_COUNT: usize = 256;

static SHARDS: [Shard; SHARD_COUNT] = [const {
    Shard {
        timer: TimerList::new(expired, 0),
        socks: IrqSafeSpinLock::new(Socks {
            by_flow: TcbMap::new(),
            by_end: TcbMap::new(),
        }),
    }
}; SHARD_COUNT];

/// `tcp_death_row.tw_refcount` of each network namespace that has any.
static COUNTS: IrqSafeSpinLock<TcbMap<u64, u32>> = IrqSafeSpinLock::new(TcbMap::new());

/// Past every TCB's id.
static NEXT_NUMBER: AtomicU64 = AtomicU64::new(1 << 32);

/// `inet_twsk_alloc`: whether the namespace may have one more, which is counted then.
fn take_place(net_ns_id: u64, most: u32) -> bool {
    let mut counts = COUNTS.lock();
    let count = counts.get(&net_ns_id).copied().unwrap_or(0);
    let free = count < most;
    if free {
        counts.insert(net_ns_id, count + 1);
    }
    free
}

/// Nothing is left of the connection `key` was (`inet_twsk_kill`).
fn over(key: &Key, sock: &TwSock) {
    let Flow {
        net_ns_id, local, ..
    } = key.0;
    port_users::remove(net_ns_id, local.1, sock.number);
    let mut counts = COUNTS.lock();
    if let Some(count) = counts.get_mut(&net_ns_id) {
        *count -= 1;
        if *count == 0 {
            counts.remove(&net_ns_id);
        }
    }
}

fn now_ms() -> u64 {
    narf_time::monotonic_ns() / 1_000_000
}

/// The timer of a [`Shard`].
fn expired(timer: TimerRef) {
    // SAFETY: only the timers of `SHARDS` have this function, and each is the first
    // field of a `repr(C)` static.
    let shard = unsafe { &*timer.as_ptr().cast::<Shard>() };
    shard.end_until(timer::jiffies());
}

impl Shard {
    /// Have the timer expire at `at`, if it does not before.
    fn arm(&'static self, at: u64) {
        // SAFETY: the timer is part of a static.
        unsafe { timer::timer_reduce(&self.timer, at) };
    }

    /// End those whose time has come at `now` (`tw_timer_handler`).
    fn end_until(&'static self, now: u64) {
        loop {
            let ended = {
                let mut socks = self.socks.lock();
                let Some((&(at, _), &key)) = socks.by_end.first_key_value() else {
                    return;
                };
                if at > now {
                    self.arm(at);
                    return;
                }
                socks.by_end.pop_first();
                socks.by_flow.remove(&key).map(|sock| (key, sock))
            };
            if let Some((key, sock)) = ended {
                over(&key, &sock);
            }
        }
    }
}

/// `inet_twsk_deschedule_put` of the one with this key and number, if it is still there.
fn kill(key: &Key, number: u64) {
    let killed = {
        let mut socks = key.0.shard().socks.lock();
        let there = socks
            .by_flow
            .get(key)
            .is_some_and(|sock| sock.number == number);
        there.then(|| socks.remove(key)).flatten()
    };
    if let Some(sock) = killed {
        over(key, &sock);
    }
}

/// `(icsk_rto << 2) - (icsk_rto >> 1)`: the least time that one waits.
fn least_wait_ns(t: &Tcb) -> u64 {
    t.rtt.current_rto() / 2 * 7
}

/// `tcp_time_wait`: the connection `arc` is over for its socket, and the rest of it
/// waits in `state`, FIN-WAIT-2 for `wait_ns` and TIME-WAIT for 2 MSL. A closed socket
/// is gone with this. Another stays until the application closes it.
#[inline(never)]
pub(super) fn enter(arc: &Arc<IrqSafeSpinLock<Tcb>>, state: TcpState, wait_ns: u64) {
    let (id, orphan) = {
        let mut t = arc.lock();
        if t.removed || matches!(t.state, TcpState::TimeWait | TcpState::Closed) {
            return;
        }
        let wait_ns = match state {
            TcpState::TimeWait => TIME_WAIT_NS,
            _ => wait_ns.max(least_wait_ns(&t)),
        };
        if take_place(t.net_ns_id, t.ctl.max_tw_buckets.unsigned()) {
            start(&t, state, wait_ns);
        } else {
            mib::count(&t, Mib::TimeWaitOverflow, 1);
        }
        metrics::update(&t);
        tcp_core::over_for_socket(&mut t);
        (t.id, t.orphan)
    };
    if orphan {
        tcp_core::remove_tcb(id);
    } else {
        tcp_core::unhash_connection(arc);
        crate::readiness::notify(u64::from(id));
    }
}

/// The rest of `t` waits. It has its port before the connection gives it back.
fn start(t: &Tcb, state: TcpState, wait_ns: u64) {
    let sock = TwSock {
        number: NEXT_NUMBER.fetch_add(1, Ordering::Relaxed),
        id: t.id,
        state,
        snd_nxt: t.snd_nxt,
        rcv_nxt: t.rcv_nxt,
        rcv_wnd: window::receive_window(t),
        opts: t.opts,
        last_oow_ack_cycles: 0,
        entered_ms: now_ms(),
        ends: timer::jiffies() + timer::ns_to_jiffies(wait_ns),
        by: t.route_by,
        tos: if t.is_ipv6 { t.ip.tclass } else { t.ip.tos },
        flow_label: t.ip.flow_label,
        inet6: t.is_inet6(),
        v6only: t.v6only,
    };
    let user = PortUser {
        time_wait: true,
        ..PortUser::of(t)
    };
    schedule((Flow::of(t), t.oif), sock, t.port_bound, user, wait_ns);
}

/// `inet_twsk_hashdance_schedule`: `sock` is found by `key` for `wait_ns` from now on. It
/// has its port, which came from a bind() if `port_bound`, as the `user` that it is.
fn schedule(key: Key, sock: TwSock, port_bound: bool, user: PortUser, wait_ns: u64) {
    let Flow {
        net_ns_id, local, ..
    } = key.0;
    port_users::insert_waiting(net_ns_id, local.1, sock.number, port_bound, user);
    let counter = match wait_ns <= 4_000_000_000 {
        true => Mib::TimeWaitKilled,
        false => Mib::TimeWait,
    };
    mib::add(net_ns_id, counter, 1);
    let shard = key.0.shard();
    let old = {
        let mut socks = shard.socks.lock();
        shard.arm(sock.ends);
        socks.insert(key, sock)
    };
    if let Some(old) = old {
        over(&key, &old);
    }
}

/// What a segment calls for (`enum tcp_tw_status`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    /// `TCP_TW_SUCCESS`: nothing.
    Drop,
    /// The same, and the wait is over.
    End,
    /// `TCP_TW_RST`: a reset, and the wait is over.
    Reset,
    /// `TCP_TW_ACK`.
    Ack,
    /// `TCP_TW_ACK_OOW`: an ACK without the ECN bits.
    AckOutOfWindow,
    /// `TCP_TW_SYN`: a new connection with this initial sequence number, or an ACK if
    /// nobody listens.
    Syn(u32),
}

/// `tcp_in_window`.
fn in_window(seq: u32, end: u32, from: u32, to: u32) -> bool {
    seq == from || (seq_gt(end, from) && seq_lt(seq, to)) || (seq == to && seq == end)
}

/// `th->flag`.
fn has(hdr: &TcpHeader, flag: u8) -> bool {
    hdr.flags & flag != 0
}

impl TwSock {
    /// `tcp_timewait_state_process` for a segment that takes up `len` sequence numbers
    /// and carries the timestamp `tsval`. With it, whether TIME-WAIT starts over.
    fn process(
        &mut self,
        net_ns_id: u64,
        tunables: &Tunables,
        hdr: &TcpHeader,
        len: u32,
        tsval: Option<u32>,
    ) -> (Verdict, bool) {
        let now = narf_time::now_cycles();
        let rst = has(hdr, FLAG_RST);
        let (seq, end) = (hdr.sequence, hdr.sequence.wrapping_add(len));
        let tsval = tsval.filter(|_| self.opts.timestamps_active);
        let paws = tsval.is_some_and(|tsval| self.opts.paws_reject_strict(tsval, now, rst));
        if self.state == TcpState::FinWait2 {
            // "Just repeat all the checks of tcp_rcv_state_process()".
            let edge = self.rcv_nxt.wrapping_add(self.rcv_wnd);
            if paws || !in_window(seq, end, self.rcv_nxt, edge) {
                let verdict = self.answer(net_ns_id, tunables, hdr, len, Mib::AckSkippedFinWait2);
                return (verdict, false);
            }
            if rst {
                return (Verdict::End, false);
            }
            if has(hdr, FLAG_SYN) && !seq_lt(seq, self.rcv_nxt) {
                return (Verdict::Reset, false);
            }
            if !has(hdr, FLAG_ACK) || seq_leq(end, self.rcv_nxt) || len == 0 {
                return (Verdict::Drop, false);
            }
            // "New data or FIN. If new data arrive after half-duplex close, reset."
            if !has(hdr, FLAG_FIN) || end != self.rcv_nxt.wrapping_add(1) {
                return (Verdict::Reset, false);
            }
            self.state = TcpState::TimeWait;
            self.rcv_nxt = end;
            if let Some(tsval) = tsval {
                self.entered_ms = now_ms();
                self.opts.store_ts_recent(tsval, now);
            }
            return (Verdict::Ack, true);
        }
        if !paws && seq == self.rcv_nxt && (len == 0 || rst) {
            // "In window segment, it may be only reset or bare ack."
            if rst && !tunables.rfc1337.is_on() {
                return (Verdict::End, false);
            }
            if let Some(tsval) = tsval {
                self.opts.store_ts_recent(tsval, now);
            }
            return (Verdict::Drop, !rst);
        }
        // A peer uses a port again quickly under connection churn: a SYN that is no old
        // duplicate opens a new connection.
        let newer = |tsval: u32| (self.opts.ts_recent.wrapping_sub(tsval) as i32) < 0;
        if hdr.flags & (FLAG_SYN | FLAG_RST | FLAG_ACK) == FLAG_SYN
            && !paws
            && (seq_gt(seq, self.rcv_nxt) || tsval.is_some_and(newer))
        {
            return (Verdict::Syn(self.next_iss()), false);
        }
        if paws {
            mib::add(net_ns_id, Mib::PawsTimewait, 1);
        }
        if rst {
            return (Verdict::Drop, false);
        }
        // "If it is ACKless SYN it may be both old duplicate and new good SYN with random
        // sequence number <rcv_nxt. Do not reschedule in the last case."
        let restart = paws || has(hdr, FLAG_ACK);
        let verdict = self.answer(net_ns_id, tunables, hdr, len, Mib::AckSkippedTimeWait);
        (verdict, restart)
    }

    /// `tcp_timewait_check_oow_rate_limit`: an ACK, unless one went out a moment ago.
    /// "Data packets without SYNs are not likely part of an ACK loop."
    fn answer(
        &mut self,
        net_ns_id: u64,
        tunables: &Tunables,
        hdr: &TcpHeader,
        len: u32,
        skipped: Mib,
    ) -> Verdict {
        let may_loop = len == 0 || has(hdr, FLAG_SYN);
        if may_loop && tcp_core::answered_lately(&mut self.last_oow_ack_cycles, tunables) {
            mib::add(net_ns_id, skipped, 1);
            return Verdict::Drop;
        }
        Verdict::AckOutOfWindow
    }

    /// The initial sequence number of the connection that follows, past all of this one.
    fn next_iss(&self) -> u32 {
        self.snd_nxt.wrapping_add(65535 + 2).max(1)
    }

    /// `tcp_v4_timewait_ack`, `tcp_v6_timewait_ack`.
    fn ack(&self) -> Reply {
        let opts = OptionsState {
            timestamps_active: self.opts.timestamps_active && self.opts.ts_recent != 0,
            sack_active: false,
            ..self.opts
        };
        Reply {
            seq: self.snd_nxt,
            ack: self.rcv_nxt,
            flags: FLAG_ACK,
            window: self.opts.encode_our_window(self.rcv_wnd),
            options: encode_data_options(&opts, tsval_now(), &[]),
        }
    }

    /// `tcp_twsk_unique`: whether a connection that starts here may have the ends of
    /// this one. If the kernel picks the port, `net.ipv4.tcp_tw_reuse` decides; a port
    /// that was bound is had with timestamps, by which the segments of the two are told
    /// apart.
    fn gives_way(&self, key: &Key, tunables: &Tunables, picked: bool) -> bool {
        if !self.opts.timestamps_active || self.opts.ts_recent_at_cycles == 0 {
            return false;
        }
        if !picked {
            return true;
        }
        let (flow, oif) = key;
        let looped = |addr: IpAddr| addr.to_canonical().is_loopback();
        let reuse = match tunables.tw_reuse.int() {
            _ if self.state == TcpState::FinWait2 => false,
            0 => false,
            // "Still does not detect *everything* that goes through lo, since we require
            // a loopback src or dst address or direct binding to 'lo' interface."
            2 => {
                *oif == crate::iface::LOOPBACK_IFINDEX
                    || looped(flow.peer.0)
                    || looped(flow.local.0)
            }
            _ => true,
        };
        let delay = u64::from(tunables.tw_reuse_delay.unsigned());
        reuse && now_ms() > self.entered_ms + delay
    }
}

/// What became of a segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Arrival {
    /// No connection of its flow waits here.
    Unknown,
    /// It was dealt with.
    Taken,
    /// It is the first of a new connection, which has this initial sequence number.
    Reopens(u32),
}

/// `do_time_wait` of `tcp_v4_rcv` and `tcp_v6_rcv`: a segment that arrived as `rx` says
/// and belongs to no connection. `listened` says whether somebody would take a new one.
#[inline(never)]
pub(super) fn receive(
    flow: &Flow,
    rx: Arrived,
    hdr: &TcpHeader,
    segment: &[u8],
    listened: impl FnOnce() -> bool,
) -> Arrival {
    let Some(judged) = judge(flow, rx.dif, hdr, segment) else {
        return Arrival::Unknown;
    };
    let Judged {
        key,
        number,
        verdict,
        way,
        reply,
    } = judged;
    let payload_len = segment.len().saturating_sub(usize::from(hdr.header_len));
    match verdict {
        Verdict::Drop => {}
        Verdict::End => kill(&key, number),
        Verdict::Reset => {
            let way = Way { tos: rx.tos, ..way };
            answer(&way, flow, hdr, None, payload_len);
            kill(&key, number);
        }
        Verdict::Syn(iss) => {
            if listened() {
                kill(&key, number);
                return Arrival::Reopens(iss);
            }
            answer(&way, flow, hdr, Some(reply), payload_len);
        }
        Verdict::Ack => answer(&way, flow, hdr, Some(reply), payload_len),
        Verdict::AckOutOfWindow => {
            let tos = way.tos & !ECN_MASK;
            answer(&Way { tos, ..way }, flow, hdr, Some(reply), payload_len);
        }
    }
    Arrival::Taken
}

/// [`judge`]'s answer.
struct Judged {
    /// Whose segment it is.
    key: Key,
    number: u64,
    verdict: Verdict,
    /// How an answer is routed.
    way: Way,
    /// What an ACK says.
    reply: Reply,
}

/// What the segment calls for, unless no connection of its flow waits here.
#[inline(never)]
fn judge(flow: &Flow, dif: u32, hdr: &TcpHeader, segment: &[u8]) -> Option<Judged> {
    let shard = flow.shard();
    if !shard.waits(flow, dif) {
        return None;
    }
    // The locks of the namespaces and of the shards are not taken together.
    let tunables = sysctls::of(flow.net_ns_id);
    let payload_len = segment.len().saturating_sub(usize::from(hdr.header_len));
    let timestamps = segment_options(hdr, segment).timestamps;
    let mut socks = shard.socks.lock();
    let key = socks.find(flow, dif)?;
    let sock = socks.by_flow.get_mut(&key)?;
    let (verdict, restart) = sock.process(
        flow.net_ns_id,
        &tunables,
        hdr,
        seg_len(hdr, payload_len),
        timestamps.map(|(tsval, _)| tsval),
    );
    let judged = Judged {
        key,
        number: sock.number,
        verdict,
        way: Way {
            net_ns_id: flow.net_ns_id,
            oif: key.1,
            dif,
            by: sock.by,
            tos: sock.tos,
            flow_label: sock.flow_label,
        },
        reply: sock.ack(),
    };
    if restart {
        socks.wait_again(key, shard);
    }
    Some(judged)
}

/// Send `reply` to the peer of `flow`, or without one the reset that `hdr` calls for.
fn answer(way: &Way, flow: &Flow, hdr: &TcpHeader, reply: Option<Reply>, payload_len: usize) {
    match (flow.peer.0, flow.local.0, reply) {
        (IpAddr::V4(src), IpAddr::V4(dst), Some(reply)) => {
            tcp_core::send_reply(way, src.octets(), dst.octets(), hdr, reply);
        }
        (IpAddr::V4(src), IpAddr::V4(dst), None) => {
            tcp_core::send_stateless_rst(way, src.octets(), dst.octets(), hdr, payload_len);
        }
        (IpAddr::V6(src), IpAddr::V6(dst), Some(reply)) => {
            tcp_core::send_reply6(way, src.octets(), dst.octets(), hdr, reply);
        }
        (IpAddr::V6(src), IpAddr::V6(dst), None) => {
            tcp_core::send_stateless_rst6(way, src.octets(), dst.octets(), hdr, payload_len);
        }
        // A flow has one family.
        _ => {}
    }
}

impl Shard {
    fn waits(&self, flow: &Flow, dif: u32) -> bool {
        let socks = self.socks.lock();
        !socks.by_flow.is_empty() && socks.find(flow, dif).is_some()
    }
}

/// Whether what is left of a connection keeps the flow from another one, whoever opens
/// it.
pub(super) fn waits(flow: &Flow, dif: u32) -> bool {
    flow.shard().waits(flow, dif)
}

/// Whether what is left of a connection keeps a `connect` from here off the flow, for
/// which the kernel `picked` the port if it did.
pub(super) fn is_taken(flow: &Flow, oif: u32, picked: bool) -> bool {
    let shard = flow.shard();
    if !shard.waits(flow, oif) {
        return false;
    }
    let tunables = sysctls::of(flow.net_ns_id);
    let socks = shard.socks.lock();
    let key = socks.find(flow, oif);
    let sock = key.and_then(|key| socks.by_flow.get(&key).map(|sock| (key, sock)));
    sock.is_some_and(|(key, sock)| !sock.gives_way(&key, &tunables, picked))
}

/// What a new connection takes from the one before it with the same ends.
#[derive(Clone, Copy, Debug)]
pub(super) struct Forerunner {
    /// The initial sequence number.
    pub(super) iss: u32,
    ts_recent: u32,
    ts_recent_at_cycles: u64,
}

impl Forerunner {
    pub(super) fn apply(&self, opts: &mut OptionsState) {
        opts.store_ts_recent(self.ts_recent, self.ts_recent_at_cycles);
    }
}

/// `__inet_check_established`: a `connect` from here is about to have the flow. The end
/// of the connection that waits there, if any; `Err` if it does not give way.
pub(super) fn take_over(flow: &Flow, oif: u32, picked: bool) -> Result<Option<Forerunner>, ()> {
    if is_taken(flow, oif, picked) {
        return Err(());
    }
    let before = {
        let mut socks = flow.shard().socks.lock();
        let key = socks.find(flow, oif);
        key.and_then(|key| socks.remove(&key).map(|sock| (key, sock)))
    };
    let Some((key, sock)) = before else {
        return Ok(None);
    };
    over(&key, &sock);
    mib::add(flow.net_ns_id, Mib::TimeWaitRecycled, 1);
    Ok(Some(Forerunner {
        iss: sock.next_iss(),
        ts_recent: sock.opts.ts_recent,
        ts_recent_at_cycles: sock.opts.ts_recent_at_cycles,
    }))
}

/// A place in the table, for a listing that is made in pieces: behind the one with the
/// key `last`. The default is before the first.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Place {
    shard: usize,
    last: Option<Key>,
}

/// The next few entries behind `place`, as `connections_from` lists connections: an IPv4
/// address is in the first word of the field, and v4-mapped for an AF_INET6 socket.
pub(super) fn list_from(
    net_ns_id: u64,
    ipv6: bool,
    mut place: Place,
) -> Option<Vec<(Place, Option<Tcb6Snapshot>)>> {
    /// So many are taken with the lock over the shard held.
    const TAKEN: usize = 32;
    let now = timer::jiffies();
    let wide = |addr: IpAddr| match addr {
        IpAddr::V6(addr) => addr.octets(),
        IpAddr::V4(addr) if ipv6 => addr.to_ipv6_mapped().octets(),
        IpAddr::V4(addr) => {
            let mut wide = [0; 16];
            wide[..4].copy_from_slice(&addr.octets());
            wide
        }
    };
    loop {
        let shard = SHARDS.get(place.shard)?;
        let entries: Vec<_> = {
            let socks = shard.socks.lock();
            let behind = match place.last {
                Some(key) => Bound::Excluded(key),
                None => Bound::Unbounded,
            };
            let entries = socks.by_flow.range((behind, Bound::Unbounded)).take(TAKEN);
            entries
                .map(|(key, sock)| {
                    let wanted = key.0.net_ns_id == net_ns_id && sock.inet6 == ipv6;
                    let row = wanted.then(|| sock.row(key, now, wide));
                    let at = Place {
                        shard: place.shard,
                        last: Some(*key),
                    };
                    (at, row)
                })
                .collect()
        };
        if !entries.is_empty() {
            return Some(entries);
        }
        place = Place {
            shard: place.shard + 1,
            last: None,
        };
    }
}

/// All of the AF_INET ones of network namespace `net_ns_id`.
pub(super) fn list4(net_ns_id: u64) -> Vec<TcbSnapshot> {
    let now = timer::jiffies();
    let octets = |addr: IpAddr| match addr {
        IpAddr::V4(addr) => addr.octets(),
        IpAddr::V6(_) => [0; 4],
    };
    let mut rows = Vec::new();
    for shard in &SHARDS {
        let socks = shard.socks.lock();
        let entries = socks.by_flow.iter();
        let own = entries.filter(|(key, sock)| key.0.net_ns_id == net_ns_id && !sock.inet6);
        rows.extend(own.map(|(key, sock)| sock.row(key, now, octets)));
    }
    rows
}

impl TwSock {
    /// `get_timewait4_sock`, `inet_twsk_diag_fill`, with addresses as `addr` has them.
    fn row<A>(&self, key: &Key, now: u64, addr: impl Fn(IpAddr) -> A) -> TcbSnapshot<A> {
        let (flow, oif) = key;
        TcbSnapshot {
            id: self.id,
            kind: RowKind::TimeWait,
            listener: None,
            local_addr: addr(flow.local.0),
            local_port: flow.local.1,
            remote_addr: addr(flow.peer.0),
            remote_port: flow.peer.1,
            state_code: tcp_state_code(self.state),
            tx_queue: 0,
            rx_queue: 0,
            retrnsmt: 0,
            timer_active: 3,
            timer_expires_ns: timer::jiffies_to_ns(self.ends.saturating_sub(now)),
            probes_out: 0,
            rto: 0,
            ack_timeout: 0,
            ack_mode: 0,
            snd_cwnd: 0,
            snd_ssthresh: 0,
            total_retrans: 0,
            backlog: 0,
            oif: *oif,
            mark: self.by.mark,
            v6only: self.v6only,
        }
    }
}

/// End those that `ends` names.
fn purge(ends: impl Fn(&Key, &TwSock) -> bool) {
    for shard in &SHARDS {
        let killed: Vec<(Key, TcbBox<TwSock>)> = {
            let mut socks = shard.socks.lock();
            let entries = socks.by_flow.iter();
            let keys: Vec<Key> = entries
                .filter(|(key, sock)| ends(key, sock))
                .map(|(key, _)| *key)
                .collect();
            keys.into_iter()
                .filter_map(|key| socks.remove(&key).map(|sock| (key, sock)))
                .collect()
        };
        for (key, sock) in &killed {
            over(key, sock);
        }
    }
}

/// `inet_twsk_purge`: the network namespace is gone.
pub(super) fn remove_namespace(net_ns_id: u64) {
    purge(|key, _| key.0.net_ns_id == net_ns_id);
}

/// How many of network namespace `net_ns_id` there are.
pub fn count_in(net_ns_id: u64) -> u32 {
    COUNTS.lock().get(&net_ns_id).copied().unwrap_or(0)
}

/// End all of them. Test-only.
#[doc(hidden)]
pub fn __clear() {
    purge(|_, _| true);
}

/// What is left of connection `id`: the state, RCV.NXT, and how long it waits yet in
/// milliseconds. Test-only.
#[doc(hidden)]
pub fn __of(id: u32) -> Option<(TcpState, u32, u64)> {
    let now = timer::jiffies();
    SHARDS.iter().find_map(|shard| {
        let socks = shard.socks.lock();
        let sock = socks.by_flow.values().find(|sock| sock.id == id)?;
        let left = timer::jiffies_to_ns(sock.ends.saturating_sub(now)) / 1_000_000;
        Some((sock.state, sock.rcv_nxt, left))
    })
}

/// The connections of which something is left. Test-only.
#[doc(hidden)]
pub fn __ids() -> Vec<u32> {
    let ids = |shard: &Shard| -> Vec<u32> {
        let socks = shard.socks.lock();
        socks.by_flow.values().map(|sock| sock.id).collect()
    };
    SHARDS.iter().flat_map(ids).collect()
}

/// `tcp_time_wait` of connection `id`, as if the peer's FIN had just come. Test-only.
#[doc(hidden)]
pub fn __start(id: u32) {
    if let Some(arc) = tcp_core::lookup_tcb(id) {
        enter(&arc, TcpState::TimeWait, 0);
    }
}

/// What is left of connection `id` has last heard the timestamp `tsval`. Test-only.
#[doc(hidden)]
pub fn __stamp(id: u32, tsval: u32) {
    for shard in &SHARDS {
        let mut socks = shard.socks.lock();
        for sock in socks.by_flow.values_mut().filter(|sock| sock.id == id) {
            sock.opts.timestamps_active = true;
            sock.opts.store_ts_recent(tsval, narf_time::now_cycles());
        }
    }
}

/// End what is left of connection `id`. Test-only.
#[doc(hidden)]
pub fn __end(id: u32) {
    purge(|_, sock| sock.id == id);
}

/// Let `ms` pass for what is left of connection `id`. Whether something is left then.
/// Test-only.
#[doc(hidden)]
pub fn __age(id: u32, ms: u64) -> bool {
    for shard in &SHARDS {
        let mut socks = shard.socks.lock();
        let entry = socks.by_flow.iter().find(|(_, sock)| sock.id == id);
        let Some((&key, sock)) = entry else {
            continue;
        };
        let mut sock = (**sock).clone();
        sock.ends = sock
            .ends
            .saturating_sub(timer::ns_to_jiffies(ms * 1_000_000));
        sock.entered_ms = sock.entered_ms.saturating_sub(ms);
        socks.insert(key, sock);
        drop(socks);
        shard.end_until(timer::jiffies());
        return __of(id).is_some();
    }
    false
}
