// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/tcp.c (__tcp_close, tcp_disconnect, tcp_shutdown,
// tcp_splice_eof, __tcp_cleanup_rbuf, __tcp_sock_set_cork, __tcp_sock_set_nodelay,
// __tcp_sock_set_quickack), net/ipv4/tcp_input.c (tcp_event_data_recv,
// tcp_measure_rcv_mss, __tcp_ack_snd_check, tcp_fin, tcp_reset), net/ipv4/tcp_output.c
// (tcp_nagle_test, tcp_event_data_sent, tcp_send_delayed_ack, tcp_send_fin,
// tcp_send_active_reset, tcp_send_probe0), net/ipv4/tcp_timer.c (tcp_delack_timer_handler,
// tcp_keepalive_timer, tcp_probe_timer) of v7.4.
// Linux kernel credits: see LICENSES.md.

//! What a connection between two sockets of this host counts for the `Tcp` line of
//! `/proc/net/snmp`.
//!
//! The socket layer hands the data of such a connection over in memory. Here are counted
//! the segments that it takes on `lo` in v7.4: the three of the handshake, data in
//! segments of the MSS, acknowledgements, FINs and resets. Each is sent and comes in in
//! the same namespace. The connection holds the counters, so that none of this takes a
//! lock while data passes, but for the model of BBR where a socket has chosen that.
//!
//! The first segments that a side gets are acknowledged at once (`tcp_in_quickack_mode`).
//! After those, and at a side that answers, the ACK goes with the answer, when the reader
//! has taken everything, when half a window waits for it, or after 40 ms. The end of a
//! write that fills no segment waits for the ACK of the one before (Nagle's algorithm) or
//! for more data (TCP_CORK, MSG_MORE), and goes in one segment with what is written until
//! then. That is counted; the reader has the data at once.
//!
//! The probes of a connection that is idle (SO_KEEPALIVE), or whose reader leaves no room,
//! and what else waits for a timer are counted when the connection is used again or the
//! file is read.

use core::net::{IpAddr, SocketAddr};
use core::sync::atomic::{
    AtomicBool, AtomicU32, AtomicU64, AtomicU8,
    Ordering::{Relaxed, SeqCst},
};

use narf_lib::errno::ECONNREFUSED;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::sysctl::tcp::{of, Namespace};
use narf_lib::sysctl::tcp_mib::TcpMib;
use narf_lib::tcb_arena::TcbArc;
use narf_scheduler::narf_time::monotonic_ns;

use crate::iface;

use super::autotune::RcvSpace;
#[cfg(doc)]
use super::core::ConnectOptions;
use super::core::{abort_tcb, lookup_tcb, remove_tcb, TIME_WAIT_NS};
use super::ip_fields::IpFields;
use super::snmp::segments;
use super::state_machine::{DropCause, TcpState};
use super::tunables::fin_time_of;
use super::tw::within as time_wait;
pub use super::tw::within::Left;

mod info;
mod rate;
pub use info::Info;

/// [`Side::keepidle`] of a socket without TCP_KEEPIDLE: `tcp_keepalive_time`.
const BY_SYSCTL: u32 = u32::MAX;

/// [`Side::request`] of a side that has a socket.
const NO_REQUEST: u8 = 0;
/// Of one that its listener has a request for (`TCP_NEW_SYN_RECV`).
const REQUESTED: u8 = 1;
/// Of one whose listener has forgotten that, or is gone.
const FORGOTTEN: u8 = 2;

const MS: u64 = 1_000_000;

/// `TCP_MSS_DEFAULT`.
const MSS_DEFAULT: u32 = 536;

/// `TCP_MIN_SND_MSS`.
const MIN_SND_MSS: u32 = 48;

/// `TCP_ATO_MIN`, `TCP_DELACK_MIN`: how long an ACK waits for data to go with. The round
/// trip on `lo` allows no more.
const DELACK_NS: u64 = 40 * MS;

/// `TCP_RTO_MIN`, which is the timeout on `lo` too.
const RTO_NS: u64 = 200 * MS;

/// What is left of the side that sent the first FIN.
#[derive(Debug, Default)]
struct Rest {
    /// What waits once that is not the socket's any more.
    left: Option<Left>,
    /// Since when it does.
    waits: Option<time_wait::Entry>,
}

#[derive(Debug)]
struct RestLock(IrqSafeSpinLock<Rest>);

impl Default for RestLock {
    fn default() -> Self {
        Self(IrqSafeSpinLock::new(Rest::default()))
    }
}

/// What one socket of the connection has to do yet, or has done.
#[derive(Debug, Default)]
struct Side {
    /// `rcv_nxt - rcv_wup`: the bytes that came in and are not acknowledged.
    unacked: AtomicU32,
    /// `icsk_ack.quick`: how many ACKs go at once.
    quick: AtomicU32,
    /// `icsk_ack.rcv_mss` and `icsk_ack.last_seg_size`: the segments that come in.
    rcv_mss: AtomicU32,
    last_seg_size: AtomicU32,
    /// `ICSK_ACK_PUSHED`, `ICSK_ACK_PUSHED2`: writes that came in since the last ACK, up
    /// to two.
    pushed: AtomicU32,
    /// `icsk_ack.lrcvtime`: when data came in last, 0 before any did.
    received_ns: AtomicU64,
    /// `inet_csk_in_pingpong_mode`: it answers, so that its data acknowledges.
    answers: AtomicBool,
    /// `ICSK_ACK_TIMER`: when its ACK goes on its own, 0 where none waits.
    ack_due_ns: AtomicU64,
    /// `tcp_minshall_check`: a segment below the MSS is sent and not acknowledged.
    small: AtomicBool,
    /// What is written and not sent yet, less than a segment.
    unsent: AtomicU32,
    /// `ICSK_TIME_PROBE0`: when that is sent anyway, 0 while an ACK is to come.
    unsent_due_ns: AtomicU64,
    /// `TCP_NAGLE_OFF`, `TCP_NAGLE_CORK`.
    nodelay: AtomicBool,
    corked: AtomicBool,
    /// Its FIN is sent.
    finished: AtomicBool,
    /// A program has the socket; before that a listener has it.
    held: AtomicBool,
    /// `tp->advmss`: what its segments may hold as it has announced it, less the option of
    /// timestamps.
    advmss: u32,
    /// What it takes at most before it is read: the `max_window` of the other side.
    window: AtomicU32,
    /// What there is in place of a socket: `TCP_DEFER_ACCEPT` waits for data.
    request: AtomicU8,
    /// `keepalive_time_when` in seconds, 0 without SO_KEEPALIVE.
    keepidle: AtomicU32,
    /// When its last keepalive probe was answered, or the option was set.
    probed_ns: AtomicU64,
    /// Since when it has data that the other side has no room for, 0 if it has none, and
    /// how many probes for room it has sent since.
    stalled_ns: AtomicU64,
    probes: AtomicU32,
    /// `icsk_rto_max` in milliseconds: TCP_RTO_MAX_MS, 0 for `tcp_rto_max_ms`.
    rto_max_ms: AtomicU32,
    /// Its port came from a bind(), or is that of its listener.
    port_bound: AtomicBool,
    /// `inet->uc_ttl` or `np->hop_limit` and one more, 0 for that of the namespace.
    ttl: AtomicU32,
    /// `icsk_ext_hdr_len`: what the extension headers of its socket take of each segment.
    extension: AtomicU32,
    traffic: info::Traffic,
    rest: RestLock,
}

impl Side {
    /// `tcp_event_ack_sent`: a segment of this side acknowledges all that came in, if
    /// there is anything.
    fn acknowledged(&self) -> bool {
        self.ack_due_ns.store(0, Relaxed);
        self.pushed.store(0, Relaxed);
        if self.unacked.swap(0, Relaxed) == 0 {
            return false;
        }
        let quick = self.quick.load(Relaxed);
        self.quick.store(quick.saturating_sub(1), Relaxed);
        true
    }

    /// `tcp_measure_rcv_mss`: a write of `len` bytes comes in, in segments of `mss`, with
    /// `options` bytes of options each.
    fn measure(&self, len: u32, mss: u32, options: u32) {
        let segment = len.min(mss);
        let last = self.last_seg_size.swap(0, Relaxed);
        let pushed = self.pushed.load(Relaxed);
        if segment >= self.rcv_mss.load(Relaxed) {
            self.rcv_mss.store(segment, Relaxed);
            self.pushed.store(pushed.max(1), Relaxed);
            return;
        }
        if segment + options >= MSS_DEFAULT {
            self.last_seg_size.store(segment, Relaxed);
            if segment == last {
                self.rcv_mss.store(segment, Relaxed);
                return;
            }
        }
        self.pushed.store((pushed + 1).min(2), Relaxed);
    }

    /// `tcp_event_data_recv`, `__tcp_ack_snd_check`: `len` bytes come in, of at most
    /// `window` that wait to be read. Whether they are acknowledged at once.
    fn receive(&self, len: u32, window: u32, now: u64) -> bool {
        // `TCP_MAX_QUICKACKS`.
        const MOST: u32 = 16;
        let unacked = self.unacked.fetch_add(len, Relaxed).saturating_add(len);
        let last = self.received_ns.swap(now, Relaxed);
        if last == 0 || now.saturating_sub(last) > RTO_NS {
            // `tcp_incr_quickack`.
            let quick = match window / (2 * self.rcv_mss.load(Relaxed).max(1)) {
                0 => 2,
                quick => quick.min(MOST),
            };
            self.quick.fetch_max(quick, Relaxed);
        }
        let quick = self.quick.load(Relaxed) != 0 && !self.answers.load(Relaxed);
        if quick || unacked > window / 2 {
            return true;
        }
        // `tcp_send_delayed_ack`.
        let due = self.ack_due_ns.load(Relaxed);
        if due == 0 {
            self.ack_due_ns.store(now + DELACK_NS, Relaxed);
        }
        due != 0 && due <= now + DELACK_NS / 4
    }

    /// `__tcp_cleanup_rbuf`: whether an ACK goes after a read, that took `all` or not.
    fn acks_a_read(&self, all: bool) -> bool {
        let pushed = self.pushed.load(Relaxed);
        self.unacked.load(Relaxed) > self.rcv_mss.load(Relaxed)
            || (all && (pushed == 2 || (pushed == 1 && !self.answers.load(Relaxed))))
    }
}

#[derive(Debug)]
struct Connection {
    ctl: Namespace,
    net_ns_id: u64,
    is_ipv6: bool,
    /// Whether the segments have the option of timestamps.
    timestamps: bool,
    /// `(window_scaling, timestamps, sack)` that the SYN and its answer agreed on.
    options: (bool, bool, bool),
    /// When the SYN was sent, and answered, and the microseconds between.
    began_ns: u64,
    connected_ns: AtomicU64,
    rtt_us: AtomicU32,
    /// `rx_opt.mss_clamp`: TCP_MAXSEG, and the MTU that `lo` had at first.
    mss_clamp: u32,
    /// What the MTU and that leave for data, and the [`iface::mtu_changes`] that it is of.
    mss: AtomicU32,
    mtu_changes: AtomicU32,
    /// When data last passed.
    active_ns: AtomicU64,
    /// The handshake is done, and neither both FINs nor a reset have ended the
    /// connection.
    open: AtomicBool,
    sides: [Side; 2],
}

/// `dst_mtu` of `lo`.
#[cold]
#[inline(never)]
fn mtu_of_lo(net_ns_id: u64, is_ipv6: bool) -> u32 {
    // `IP6_MAX_MTU`, `IPV4_MAX_PMTU`.
    let most = match is_ipv6 {
        true => 65_575,
        false => 65_535,
    };
    let mtu = iface::lookup_in(net_ns_id, "lo").map_or(65_536, |lo| match is_ipv6 {
        true => crate::ipv6::conf::mtu(&lo),
        false => lo.mtu,
    });
    mtu.min(most)
}

/// `__tcp_mtu_to_mss` for `lo`, at most `mss_clamp`.
fn mss_of_lo(net_ns_id: u64, is_ipv6: bool, mss_clamp: u32) -> u32 {
    let headers = if is_ipv6 { 60 } else { 40 };
    let mtu = mtu_of_lo(net_ns_id, is_ipv6);
    mtu.saturating_sub(headers).min(mss_clamp).max(MIN_SND_MSS)
}

/// What the options of a segment with data take.
fn options_len(timestamps: bool) -> u32 {
    if timestamps {
        12
    } else {
        0
    }
}

/// `tcp_bound_to_half_wnd`: `mss`, or half of the largest `window` of the other side, or
/// all of one that is tiny.
fn bound_to_half(window: u32, mss: u32) -> u32 {
    let cutoff = match window > MSS_DEFAULT {
        true => window / 2,
        false => window,
    };
    // `68U - tp->tcp_header_len`, with timestamps.
    mss.min(cutoff.max(68 - 32))
}

/// `tcp_probe0_when`: how many probes for room there are in `ns`, the first after
/// `TCP_RTO_MIN`, each next one after twice the time, up to `most_ms` ([`Connection::rto_max_ms`]).
fn window_probes(ns: u64, most_ms: u64) -> u32 {
    let (mut n, mut wait, mut at) = (0, 200, 200);
    while at <= ns / 1_000_000 {
        n += 1;
        wait = most_ms.min(wait * 2);
        at += wait;
    }
    n
}

impl Connection {
    /// `mss_cache` of the side `at`: what its segments hold.
    fn mss(&self, at: usize) -> u32 {
        let changes = iface::mtu_changes();
        if self.mtu_changes.load(Relaxed) != changes {
            // `tcp_current_mss`: the route has another MTU.
            let mss = mss_of_lo(self.net_ns_id, self.is_ipv6, self.mss_clamp);
            self.mss.store(mss - options_len(self.timestamps), Relaxed);
            self.mtu_changes.store(changes, Relaxed);
        }
        let window = self.sides[1 - at].window.load(Relaxed);
        let mss = match self.sides[at].extension.load(Relaxed) {
            0 => self.mss.load(Relaxed),
            taken => {
                let options = options_len(self.timestamps);
                let all = self.mss.load(Relaxed) + options;
                all.saturating_sub(taken).max(MIN_SND_MSS) - options
            }
        };
        bound_to_half(window, mss)
    }

    /// `icsk_pmtu_cookie`.
    fn mtu(&self) -> u32 {
        mtu_of_lo(self.net_ns_id, self.is_ipv6)
    }

    fn is_open(&self) -> bool {
        self.open.load(Relaxed)
    }

    /// `n` segments of side `at` go out and come in.
    fn pass(&self, at: usize, n: u32) {
        self.ctl.mib.add(TcpMib::OutSegs, n);
        self.ctl.mib.add(TcpMib::InSegs, n);
        self.sides[at].traffic.segs_out.fetch_add(n, Relaxed);
        self.sides[1 - at].traffic.segs_in.fetch_add(n, Relaxed);
    }

    /// Each side sends `n` segments.
    fn pass_both(&self, n: u32) {
        self.pass(0, n);
        self.pass(1, n);
    }

    /// Side `at` sends `len` bytes of data.
    fn pass_data(&self, at: usize, len: usize, now: u64) {
        let n = segments(len, u16::try_from(self.mss(at)).ok());
        self.pass(at, n);
        let traffic = &self.sides[at].traffic;
        traffic.data_segs_out.fetch_add(n, Relaxed);
        traffic.bytes_sent.fetch_add(len as u64, Relaxed);
        traffic.sent_ns.store(now, Relaxed);
        let theirs = &self.sides[1 - at].traffic;
        theirs.data_segs_in.fetch_add(n, Relaxed);
    }

    /// `tcp_write_xmit`: side `at` sends `len` bytes, and with them its ACK. They come in
    /// at the other side.
    fn transmit(&self, at: usize, len: u32, now: u64) {
        let (side, other) = (&self.sides[at], &self.sides[1 - at]);
        let mss = self.mss(at);
        side.unsent_due_ns.store(0, Relaxed);
        if len % mss != 0 {
            // `tcp_minshall_update`.
            side.small.store(true, Relaxed);
        }
        let on_the_way = other.unacked.load(Relaxed);
        let before = side.traffic.data_segs_out.load(Relaxed);
        self.pass_data(at, len as usize, now);
        let delivered = before.wrapping_sub(on_the_way.div_ceil(mss));
        side.traffic.rate.sent(delivered, on_the_way == 0, now);
        // `tcp_event_data_sent`.
        let last = side.received_ns.load(Relaxed);
        if last != 0 && now.saturating_sub(last) < DELACK_NS {
            side.answers.store(true, Relaxed);
        }
        let acknowledges = side.acknowledged();
        other.measure(len, mss, options_len(self.timestamps));
        let at_once = other.receive(len, other.window.load(Relaxed), now);
        if acknowledges {
            self.came_ack(1 - at, now);
        }
        if at_once {
            self.acknowledge(1 - at, now);
        }
    }

    /// `tcp_send_ack` of side `at`, if it has something to acknowledge.
    fn acknowledge(&self, at: usize, now: u64) {
        if self.sides[at].acknowledged() {
            self.pass(at, 1);
            self.came_ack(1 - at, now);
        }
    }

    /// `tcp_ack`, `tcp_data_snd_check`: all that side `at` has sent is acknowledged.
    fn came_ack(&self, at: usize, now: u64) {
        let side = &self.sides[at];
        side.traffic.acked_ns.store(now, Relaxed);
        side.small.store(false, Relaxed);
        let (segments, bytes) = (&side.traffic.data_segs_out, &side.traffic.bytes_sent);
        side.traffic.rate.acked(
            segments.load(Relaxed),
            bytes.load(Relaxed),
            self.rtt_us.load(Relaxed),
            now,
        );
        if side.unsent.load(Relaxed) == 0 {
            if side.stalled_ns.load(Relaxed) == 0 {
                side.traffic.busy.stop(now);
            }
            return;
        }
        if side.corked.load(Relaxed) {
            // `tcp_check_probe_timer`.
            side.unsent_due_ns.store(now + RTO_NS, Relaxed);
        } else {
            self.push(at, 0, now);
        }
    }

    /// Side `at` sends what waits, and `more` bytes with it.
    fn push(&self, at: usize, more: u32, now: u64) {
        let len = self.sides[at].unsent.swap(0, Relaxed) + more;
        if len != 0 {
            self.transmit(at, len, now);
        }
    }

    /// `tcp_sendmsg_locked`: side `at` writes `len` bytes, with MSG_MORE if `more`.
    fn write(&self, at: usize, len: u32, more: bool, now: u64) {
        let side = &self.sides[at];
        let mss = self.mss(at);
        side.traffic.busy.start(now);
        let before = side.unsent.swap(0, Relaxed);
        let on_the_way = self.sides[1 - at].unacked.load(Relaxed).div_ceil(mss);
        let sent = side.traffic.data_segs_out.load(Relaxed);
        let idles = before < mss && on_the_way < info::INIT_CWND;
        side.traffic.rate.begins(sent, idles);
        let waiting = before.saturating_add(len);
        let rest = waiting % mss;
        // `tcp_nagle_check`.
        let nagle = !side.nodelay.load(Relaxed) && side.small.load(Relaxed);
        let holds = more || nagle || side.corked.load(Relaxed);
        if rest == 0 || !holds {
            self.transmit(at, waiting, now);
            return;
        }
        // `tcp_mss_split_point`. What follows a segment waits for its ACK at least.
        side.unsent.store(rest, Relaxed);
        if waiting != rest {
            self.transmit(at, waiting - rest, now);
        }
        let on_the_way = self.sides[1 - at].unacked.load(Relaxed) != 0;
        let waits = side.unsent.load(Relaxed) != 0;
        if waits && !on_the_way && side.unsent_due_ns.load(Relaxed) == 0 {
            side.unsent_due_ns.store(now + RTO_NS, Relaxed);
        }
    }

    /// The timer `due` that was over first, by `now`: when, and of which side.
    fn first_due(&self, now: u64, due: fn(&Side) -> &AtomicU64) -> Option<(u64, usize)> {
        [0, 1]
            .into_iter()
            .map(|at| (due(&self.sides[at]).load(Relaxed), at))
            .filter(|(due, _)| *due != 0 && *due <= now)
            .min()
    }

    /// `tcp_delack_timer_handler`, `tcp_write_wakeup`: what waited for a timer that is
    /// over by `now`.
    fn run_ack_timers(&self, now: u64) {
        loop {
            let ack = self.first_due(now, |side| &side.ack_due_ns);
            let data = self.first_due(now, |side| &side.unsent_due_ns);
            match (ack, data) {
                (Some((due, at)), data) if data.is_none_or(|data| due <= data.0) => {
                    let side = &self.sides[at];
                    side.ack_due_ns.store(0, Relaxed);
                    side.answers.store(false, Relaxed);
                    self.acknowledge(at, due);
                }
                (_, Some((due, at))) => {
                    self.sides[at].unsent_due_ns.store(0, Relaxed);
                    self.push(at, 0, due);
                }
                _ => return,
            }
        }
    }

    /// `tcp_rto_max`.
    fn rto_max_ms(&self, side: &Side) -> u64 {
        match side.rto_max_ms.load(Relaxed) {
            0 => u64::try_from(self.ctl.rto_max_ms.get())
                .unwrap_or(0)
                .max(1000),
            most_ms => most_ms.into(),
        }
    }

    /// `tcp_keepalive_timer`, `tcp_probe_timer`: count the probes until `now`, each with
    /// the ACK that answers it.
    fn run_timers(&self, now: u64) {
        if !self.is_open() {
            return;
        }
        self.run_ack_timers(now);
        for side in &self.sides {
            let stalled = side.stalled_ns.load(Relaxed);
            if stalled != 0 {
                // "It is alive without keepalive".
                let due = window_probes(now.saturating_sub(stalled), self.rto_max_ms(side));
                let sent = side.probes.swap(due, Relaxed);
                self.pass_both(due.saturating_sub(sent));
                continue;
            }
            let idle = match side.keepidle.load(Relaxed) {
                BY_SYSCTL => u64::try_from(self.ctl.keepalive_time.get()).unwrap_or(0),
                seconds => seconds.into(),
            };
            let last = self
                .active_ns
                .load(Relaxed)
                .max(side.probed_ns.load(Relaxed));
            let idle = idle.saturating_mul(1_000_000_000);
            let due = now.saturating_sub(last).checked_div(idle).unwrap_or(0);
            if due != 0 {
                side.probed_ns.store(last + due * idle, Relaxed);
                self.pass_both(u32::try_from(due).unwrap_or(u32::MAX));
            }
        }
    }

    /// `__tcp_cleanup_rbuf`: side `at` has read, `all` or not. An ACK can bring what waited
    /// for it, which is read too.
    fn read(&self, at: usize, all: bool, now: u64) {
        self.run_ack_timers(now);
        for _ in 0..2 {
            if self.sides[at].acks_a_read(all) {
                self.acknowledge(at, now);
            }
        }
    }

    /// `tcp_time_wait` of the side `at`, which has sent its FIN: the `rest` of it waits in
    /// `state` for `wait_ns`.
    fn wait(&self, at: usize, rest: &mut Rest, state: TcpState, wait_ns: u64) {
        let side = &self.sides[at];
        if let Some(left) = rest.left.take() {
            rest.waits = time_wait::enter(
                (self.net_ns_id, &*self.ctl),
                &left,
                self.timestamps,
                side.port_bound.load(Relaxed),
                state,
                wait_ns,
            );
        }
    }

    /// `tcp_fin`, `tcp_timewait_state_process`: the FIN of the other side comes to the side
    /// `at`, which has sent its own, so that it is in TIME-WAIT from now on. Whether anything
    /// was left of it.
    fn last_fin(&self, at: usize) -> bool {
        let mut rest = self.sides[at].rest.0.lock();
        match rest.waits.take() {
            Some(entry) => time_wait::fin_came(&entry),
            None if rest.left.is_some() => {
                self.wait(at, &mut rest, TcpState::TimeWait, TIME_WAIT_NS);
                true
            }
            None => false,
        }
    }

    /// `tcp_send_active_reset` or `tcp_v4_send_reset`, and `tcp_reset`: a reset of the side
    /// `by` ends the connection for both.
    #[cold]
    fn reset(&self, by: usize) {
        if !self.open.swap(false, SeqCst) {
            return;
        }
        self.pass(by, 1);
        self.ctl.mib.count(TcpMib::OutRsts);
        let now = monotonic_ns();
        for (at, side) in self.sides.iter().enumerate() {
            side.traffic.busy.stop(now);
            side.traffic.no_room.stop(now);
            let waits = side.rest.0.lock().waits.take();
            if let Some(entry) = waits {
                time_wait::end(&entry);
            }
            match side.request.load(Relaxed) {
                // `tcp_set_state`, from ESTABLISHED or CLOSE-WAIT.
                NO_REQUEST if !side.finished.load(Relaxed) => {
                    self.ctl.mib.count(TcpMib::EstabResets);
                }
                // `tcp_check_req`.
                REQUESTED if at != by => self.ctl.mib.count(TcpMib::AttemptFails),
                _ => {}
            }
        }
    }
}

/// One end of a connection within the host.
#[derive(Clone, Debug)]
pub struct End {
    connection: TcbArc<Connection>,
    at: usize,
}

impl End {
    /// The two ends of a connection to the address `to` of this host, that which
    /// connects first. Each takes up to `window` bytes at first before they are read, and announces
    /// its `maxseg` (TCP_MAXSEG) if that is not 0. Nothing counts before [`Self::opened`].
    #[inline(never)]
    pub fn pair(net_ns_id: u64, to: IpAddr, window: usize, maxseg: [u32; 2]) -> [Self; 2] {
        let ctl = of(net_ns_id);
        let is_ipv6 = to.to_canonical().is_ipv6();
        let options = ctl.options();
        let timestamps = options.1;
        let mtu_changes = iface::mtu_changes();
        // `tcp_mss_clamp`, at both ends and for what the other one has announced.
        let of_lo = mss_of_lo(net_ns_id, is_ipv6, u32::MAX);
        let announced = maxseg.map(|own| match own {
            0 => of_lo,
            own => own.min(of_lo),
        });
        let mss_clamp = announced[0].min(announced[1]);
        let window = u32::try_from(window).unwrap_or(u32::MAX);
        let connection = TcbArc::new(Connection {
            ctl,
            net_ns_id,
            is_ipv6,
            timestamps,
            options,
            began_ns: monotonic_ns(),
            connected_ns: AtomicU64::new(0),
            rtt_us: AtomicU32::new(0),
            mss_clamp,
            mss: AtomicU32::new(mss_clamp - options_len(timestamps)),
            mtu_changes: AtomicU32::new(mtu_changes),
            active_ns: AtomicU64::new(0),
            open: AtomicBool::new(false),
            sides: announced.map(|mss| Side {
                advmss: mss - options_len(timestamps),
                window: AtomicU32::new(window),
                ..Side::default()
            }),
        });
        for side in &connection.sides {
            // `tcp_initialize_rcv_mss`.
            side.rcv_mss.store(mss_clamp.min(MSS_DEFAULT), Relaxed);
        }
        [0, 1].map(|at| Self {
            connection: connection.clone(),
            at,
        })
    }

    fn side(&self) -> &Side {
        &self.connection.sides[self.at]
    }

    fn other(&self) -> &Side {
        &self.connection.sides[1 - self.at]
    }

    /// `tcp_connect`: this end sends a SYN, which is [`Self::answered`].
    pub fn opened(&self) {
        let mib = &self.connection.ctl.mib;
        mib.count(TcpMib::ActiveOpens);
        mib.count(TcpMib::OutSegs);
        self.answered();
    }

    /// `tcp_rcv_synsent_state_process`: the SYN of this end comes in, and a SYN-ACK and an
    /// ACK follow. The other end is [`Self::requested`] or [`Self::established`] then.
    pub fn answered(&self) {
        let connection = &*self.connection;
        // The SYN-ACK is one of the request. That and the SYN are in what each side has.
        connection.ctl.mib.add(TcpMib::InSegs, 2);
        connection.ctl.mib.count(TcpMib::OutSegs);
        self.side().traffic.segs_out.store(1, Relaxed);
        self.side().traffic.segs_in.store(1, Relaxed);
        self.other().traffic.segs_in.store(1, Relaxed);
        connection.pass(self.at, 1);
        let now = monotonic_ns();
        let rtt = now.saturating_sub(connection.began_ns) / 1000;
        let rtt = rtt.clamp(1, 1_000_000) as u32;
        connection.rtt_us.store(rtt, Relaxed);
        self.side().traffic.rate.connected(rtt);
        connection.connected_ns.store(now, Relaxed);
        self.accepted();
        connection.open.store(true, Relaxed);
    }

    /// The listener has a request for this end, and no socket yet (`TCP_DEFER_ACCEPT`).
    pub fn requested(&self) {
        self.side().request.store(REQUESTED, Relaxed);
    }

    /// `tcp_create_openreq_child`: this end, which a listener has, is established.
    pub fn established(&self) {
        self.side().request.store(NO_REQUEST, Relaxed);
        self.connection.ctl.mib.count(TcpMib::PassiveOpens);
    }

    /// `inet_csk_reqsk_queue_drop`: the listener has no request for this end any more.
    pub fn forgotten(&self) {
        self.side().request.store(FORGOTTEN, Relaxed);
    }

    /// `tcp_rtx_synack`: the SYN-ACK of this end goes out again, and is acknowledged.
    pub fn repeated(&self) {
        self.connection.pass_both(1);
        self.connection.ctl.mib.count(TcpMib::RetransSegs);
    }

    /// `tp->mss_cache`: what the segments of this end hold.
    pub fn mss(&self) -> u32 {
        self.connection.mss(self.at)
    }

    /// `sk_rcvbuf`: this end takes up to `bytes` from now on before they are read.
    pub fn set_window(&self, bytes: u32) {
        self.side().window.store(bytes, Relaxed);
    }

    /// `tcp_rcv_space_adjust`: the other end has read something of this one by `now_us`,
    /// which `space` has counted, and `waiting` bytes wait still. What it takes from now on
    /// in place of `limit` bytes, if that is more.
    pub fn adjust_window(
        &self,
        space: &mut RcvSpace,
        now_us: u64,
        waiting: u32,
        limit: u32,
    ) -> Option<u32> {
        let (other, ctl) = (self.other(), &self.connection.ctl);
        let limit = space.adjust(now_us, waiting, 0, other.advmss, limit, ctl)?;
        other.window.fetch_max(limit, Relaxed);
        Some(limit)
    }

    /// `inet_csk_accept`: a program has the socket of this end.
    pub fn accepted(&self) {
        self.side().held.store(true, Relaxed);
    }

    /// Whether this end is in ESTABLISHED or CLOSE-WAIT.
    fn is_established(&self) -> bool {
        self.connection.is_open() && !self.side().finished.load(Relaxed)
    }

    /// `tcp_sendmsg`: `len` bytes of one write went from here to the other end, with
    /// MSG_MORE if `more`.
    pub fn sent(&self, len: usize, more: bool) {
        let connection = &*self.connection;
        if len == 0 || !connection.is_open() {
            return;
        }
        let now = monotonic_ns();
        connection.run_timers(now);
        connection.active_ns.store(now, Relaxed);
        let len = u32::try_from(len).unwrap_or(u32::MAX);
        connection.write(self.at, len, more, now);
    }

    /// `tcp_mark_urg`: the urgent byte after `before` bytes of the same write, in the
    /// last segment of those if it has room. Nothing waits behind it.
    pub fn sent_urgent(&self, before: usize) {
        let connection = &*self.connection;
        let waits = self.side().unsent.load(Relaxed) != 0;
        if (waits || before % self.mss() as usize == 0) && connection.is_open() {
            let now = monotonic_ns();
            self.side().traffic.busy.start(now);
            connection.push(self.at, 1, now);
        }
    }

    /// `__tcp_cleanup_rbuf`: the other end has read of what this one sent, `all` of it or
    /// not.
    pub fn was_read(&self, all: bool) {
        let connection = &*self.connection;
        if self.side().stalled_ns.load(Relaxed) != 0 {
            // `tcp_ack_probe`: there is room again.
            let (side, now) = (self.side(), monotonic_ns());
            connection.run_timers(now);
            side.stalled_ns.store(0, Relaxed);
            side.probes.store(0, Relaxed);
            side.traffic.no_room.stop(now);
            let on_the_way = self.other().unacked.load(Relaxed) != 0;
            if !on_the_way && side.unsent.load(Relaxed) == 0 {
                side.traffic.busy.stop(now);
            }
        }
        if self.other().unacked.load(Relaxed) != 0 && connection.is_open() {
            connection.read(1 - self.at, all, monotonic_ns());
        }
    }

    /// `__tcp_sock_set_nodelay`: TCP_NODELAY is `on`. That sends what waits.
    pub fn set_nodelay(&self, on: bool) {
        self.run_timers();
        self.side().nodelay.store(on, Relaxed);
        if on && self.connection.is_open() {
            self.connection.push(self.at, 0, monotonic_ns());
        }
    }

    /// `__tcp_sock_set_cork`: TCP_CORK is `on`. Without it what waits is sent, unless
    /// Nagle's algorithm still holds it.
    pub fn set_cork(&self, on: bool) {
        self.run_timers();
        self.side().corked.store(on, Relaxed);
        self.push_unheld();
    }

    /// `tcp_splice_eof`: what MSG_MORE announced does not come. What waited for it is sent,
    /// unless TCP_CORK or Nagle's algorithm holds it.
    pub fn no_more(&self) {
        self.run_timers();
        self.push_unheld();
    }

    /// `tcp_push` as the options of this end say.
    fn push_unheld(&self) {
        let side = self.side();
        let nagle = !side.nodelay.load(Relaxed) && side.small.load(Relaxed);
        if !side.corked.load(Relaxed) && !nagle && self.connection.is_open() {
            self.connection.push(self.at, 0, monotonic_ns());
        }
    }

    /// `__tcp_sock_set_quickack`: TCP_QUICKACK is `on`. If this end has read `all` that
    /// came in, that acknowledges it.
    pub fn set_quickack(&self, on: bool, all: bool) {
        self.run_timers();
        self.side().answers.store(!on, Relaxed);
        if on && self.connection.is_open() {
            self.connection.read(self.at, all, monotonic_ns());
        }
    }

    /// `tcp_check_probe_timer`: this end has more to send than the other one has room for.
    #[cold]
    pub fn stalled(&self) {
        let (since, traffic) = (&self.side().stalled_ns, &self.side().traffic);
        traffic.rate.presses();
        if since.load(Relaxed) == 0 {
            let now = monotonic_ns().max(1);
            since.store(now, Relaxed);
            traffic.busy.start(now);
            traffic.no_room.start(now);
        }
    }

    /// `tcp_set_keepalive`, `tcp_sock_set_keepidle_locked`: SO_KEEPALIVE is `on`, with the
    /// `idle` seconds of TCP_KEEPIDLE, 0 for those of the sysctl.
    pub fn set_keepalive(&self, on: bool, idle: u32) {
        let now = monotonic_ns();
        self.connection.run_timers(now);
        let idle = match (on, idle) {
            (false, _) => 0,
            (true, 0) => BY_SYSCTL,
            (true, seconds) => seconds,
        };
        self.side().probed_ns.store(now, Relaxed);
        self.side().keepidle.store(idle, Relaxed);
    }

    /// TCP_RTO_MAX_MS is set to `most_ms`, 0 where the sysctl counts.
    pub fn set_rto_max(&self, most_ms: u32) {
        self.connection.run_timers(monotonic_ns());
        self.side().rto_max_ms.store(most_ms, Relaxed);
    }

    /// Count the probes that the timers have sent by now.
    pub fn run_timers(&self) {
        self.connection.run_timers(monotonic_ns());
    }

    /// The socket of this end says `fields` for the IP headers of its packets.
    pub fn set_ip_fields(&self, fields: &IpFields) {
        let own = match self.connection.is_ipv6 {
            true => fields.hop_limit,
            false => fields.ttl,
        };
        let ttl = own.map_or(0, |ttl| u32::from(ttl) + 1);
        self.side().ttl.store(ttl, Relaxed);
    }

    /// `ipv6_update_options`: the packets of this end have extension headers of `len` bytes in
    /// all, from now on or since the connection `begins`. One over IPv4 begins without any.
    pub fn set_extension(&self, len: usize, begins: bool) {
        if !begins || self.connection.is_ipv6 {
            self.side().extension.store(len as u32, Relaxed);
        }
    }

    /// `ip_select_ttl`, `tcp_v6_xmit`: the TTL or hop limit of what the other end sends.
    pub fn ttl_of_other(&self) -> u8 {
        let connection = &self.connection;
        match self.other().ttl.load(Relaxed).checked_sub(1) {
            Some(own) => own as u8,
            None if connection.is_ipv6 => crate::ipv6::conf::hop_limit(connection.net_ns_id, "lo"),
            None => crate::ip_sysctl::default_ttl(connection.net_ns_id),
        }
    }

    /// Whether the port of this end came from a bind(), or is that of its listener.
    pub fn set_port_bound(&self, bound: bool) {
        self.side().port_bound.store(bound, Relaxed);
    }

    /// `tcp_shutdown`: this end sends its FIN, and the other one acknowledges it. If this
    /// is the first of the two, `left` is what waits in TIME-WAIT after the second.
    pub fn finish(&self, left: Option<Left>) {
        let connection = &*self.connection;
        if !connection.is_open() {
            return;
        }
        if left.is_some() {
            self.side().rest.0.lock().left = left;
        }
        if self.side().finished.swap(true, SeqCst) {
            return;
        }
        self.side().stalled_ns.store(0, Relaxed);
        // What waits goes in the same segment (`tcp_send_fin`).
        self.side().unsent.store(0, Relaxed);
        self.side().unsent_due_ns.store(0, Relaxed);
        let now = monotonic_ns();
        self.side().traffic.busy.stop(now);
        self.side().traffic.no_room.stop(now);
        // Of two FINs at the same time one sees the other.
        let last = self.other().finished.load(SeqCst) && connection.open.swap(false, SeqCst);
        if last && !connection.last_fin(1 - self.at) {
            // Nothing knows of the connection any more, and a reset is the answer.
            connection.pass_both(1);
            connection.ctl.mib.count(TcpMib::OutRsts);
            return;
        }
        // The same where the listener has forgotten it. That is counted with the reset.
        let unknown = self.other().request.load(Relaxed) == FORGOTTEN;
        connection.pass(self.at, 1);
        if !unknown {
            connection.pass(1 - self.at, 1);
        }
        for side in &connection.sides {
            side.acknowledged();
        }
        connection.came_ack(1 - self.at, now);
    }

    /// `__tcp_close`: the socket of this end is gone. With `abort`, as for data that
    /// nobody read or SO_LINGER with no time, and for a connection that its listener
    /// still had (`inet_csk_listen_stop`), a reset says so, else a FIN. Until the other
    /// end's FIN comes, `left` waits in FIN-WAIT-2 for as long as `linger2` says
    /// (TCP_LINGER2, 0 without it). Below 0 that is no time, and a reset ends the
    /// connection (`tcp_rcv_state_process`).
    pub fn close(&self, abort: bool, left: Option<Left>, linger2: i32) {
        self.run_timers();
        self.side().keepidle.store(0, Relaxed);
        if abort || !self.side().held.load(Relaxed) {
            return self.connection.reset(self.at);
        }
        self.finish(left);
        let connection = &*self.connection;
        if !connection.is_open() {
            return;
        }
        match fin_time_of(linger2, &connection.ctl, RTO_NS) {
            Some(wait_ns) => {
                let mut rest = self.side().rest.0.lock();
                connection.wait(self.at, &mut rest, TcpState::FinWait2, wait_ns);
            }
            None => connection.reset(self.at),
        }
    }

    /// `tcp_rcv_state_process`, `tcp_timewait_state_process`: this end sends `len` bytes
    /// to one that takes none any more. If its FIN was sent too, it answers with a reset.
    #[cold]
    pub fn sent_to_shut(&self, len: usize) {
        let connection = &*self.connection;
        let after_fin = self.other().finished.load(Relaxed);
        if len == 0 || !after_fin || !self.is_established() {
            return;
        }
        let window = self.other().window.load(Relaxed);
        connection.pass_data(self.at, len.min(window as usize), monotonic_ns());
        connection.reset(1 - self.at);
    }
}

/// `__inet_check_established`: a connect within the host from `from` to `to`, on the device
/// `oif` if that is not 0, takes over what is left of a connection before it with the same
/// ends. If the port was not bound but `picked`, `net.ipv4.tcp_tw_reuse` says when it may.
/// Whether it did, or there was none.
pub fn take_flow(net_ns_id: u64, from: SocketAddr, to: SocketAddr, oif: u32, picked: bool) -> bool {
    time_wait::take(net_ns_id, from, to, oif, picked)
}

/// Whether what is left of a connection keeps such a connect off a port that the kernel
/// would pick.
pub fn flow_waits(net_ns_id: u64, from: SocketAddr, to: SocketAddr, oif: u32) -> bool {
    time_wait::keeps(net_ns_id, from, to, oif)
}

/// `TCP_TW_SYN`: a listener has taken a connect from `from` to `to`, which arrived on the
/// device `dif`. The connection before it with these ends is over there too.
pub fn reopened(net_ns_id: u64, from: SocketAddr, to: SocketAddr, dif: u32) {
    time_wait::reopened(net_ns_id, from, to, dif);
}

/// `tcp_connect`, `tcp_v4_send_reset`, `tcp_reset`: a connect within the host found no
/// listener. Its SYN is answered with a reset.
pub fn refused(net_ns_id: u64) {
    let ctl = of(net_ns_id);
    let mib = &ctl.mib;
    mib.count(TcpMib::ActiveOpens);
    mib.count(TcpMib::AttemptFails);
    mib.count(TcpMib::OutRsts);
    mib.add(TcpMib::OutSegs, 2);
    mib.add(TcpMib::InSegs, 2);
}

/// `tcp_conn_request`: a SYN within the host came in, and its listener dropped it.
pub fn syn_dropped(net_ns_id: u64) {
    of(net_ns_id).mib.count(TcpMib::InSegs);
}

/// `tcp_v4_send_reset`, `tcp_reset`: the SYN of the connection `id`, which waits for a
/// listener of this host ([`ConnectOptions::on_syn`]), found none any more.
pub fn connect_refused(id: u32) {
    let Some(arc) = lookup_tcb(id) else {
        return;
    };
    {
        let t = arc.lock();
        if t.state != TcpState::SynSent {
            return;
        }
        // The SYN comes in, the reset goes out and comes in.
        t.ctl.mib.add(TcpMib::InSegs, 2);
        t.ctl.mib.count(TcpMib::OutSegs);
        t.ctl.mib.count(TcpMib::OutRsts);
    }
    abort_tcb(&arc, ECONNREFUSED as i32, DropCause::PeerReset);
}

/// Whether the connect of the connection `id` still waits for a listener of this host.
pub fn connect_waits(id: u32) -> bool {
    lookup_tcb(id).is_some_and(|arc| arc.lock().state == TcpState::SynSent)
}

/// `tcp_finish_connect`: a listener of this host has taken the connection `id`, which
/// waited for that, and both ends are with the socket layer from now on. Whether it was
/// still waiting.
pub fn connect_finished(id: u32) -> bool {
    let Some(arc) = lookup_tcb(id) else {
        return false;
    };
    {
        let mut t = arc.lock();
        if t.state != TcpState::SynSent {
            return false;
        }
        t.state = TcpState::Closed;
    }
    remove_tcb(id);
    true
}

/// A SYN within the host came in, and the netfilter hooks dropped its answer: a `reset`,
/// or else a SYN-ACK, sent `again` or not (`tcp_rtx_synack`).
#[cold]
pub(super) fn answer_lost(net_ns_id: u64, reset: bool, again: bool) {
    let ctl = of(net_ns_id);
    let mib = &ctl.mib;
    mib.count(TcpMib::InSegs);
    mib.count(TcpMib::OutSegs);
    if reset {
        mib.count(TcpMib::OutRsts);
    } else if again {
        mib.count(TcpMib::RetransSegs);
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use core::net::Ipv4Addr;

    use narf_kernel_test::{kernel_test_in, kt_assert_eq, TestResult};

    use super::*;

    const SECOND: u64 = 1_000_000_000;

    /// `tcp_probe0_when`: 0.2 s, then twice as long each time, up to two minutes.
    fn probes_for_room_back_off() -> TestResult {
        for (ms, probes) in [
            (199, 0),
            (200, 1),
            (599, 1),
            (600, 2),
            (1400, 3),
            // Ten that double, then the first that waits the longest time.
            (204_600, 10),
            (324_600, 11),
            (444_600, 12),
        ] {
            kt_assert_eq!(window_probes(ms * 1_000_000, 120_000), probes);
        }
        TestResult::Pass
    }
    kernel_test_in!("net/tcp/within_host", probes_for_room_back_off);

    /// `tcp_keepalive_timer`: an idle connection has a probe and its answer each time that
    /// TCP_KEEPIDLE is over, unless a side waits for room.
    fn an_idle_connection_is_probed() -> TestResult {
        // A namespace that is not there has counters of its own.
        const NET: u64 = 0x7769_7468;
        let [end, other] = End::pair(NET, Ipv4Addr::LOCALHOST.into(), 65_536, [0; 2]);
        let connection = &*end.connection;
        let segments = || connection.ctl.mib.get(TcpMib::OutSegs);
        end.opened();
        other.established();
        kt_assert_eq!(segments(), 3);
        let start = monotonic_ns();
        connection.run_timers(start + 1000 * SECOND);
        kt_assert_eq!(segments(), 3);
        end.set_keepalive(true, 60);
        let start = end.side().probed_ns.load(Relaxed);
        connection.run_timers(start + 59 * SECOND);
        kt_assert_eq!(segments(), 3);
        connection.run_timers(start + 60 * SECOND);
        kt_assert_eq!(segments(), 5);
        connection.run_timers(start + 185 * SECOND);
        kt_assert_eq!(segments(), 9);
        other.stalled();
        let start = other.side().stalled_ns.load(Relaxed);
        end.set_keepalive(false, 60);
        connection.run_timers(start + SECOND);
        kt_assert_eq!(segments(), 13);
        connection.run_timers(start + SECOND);
        kt_assert_eq!(segments(), 13);
        kt_assert_eq!(connection.ctl.mib.get(TcpMib::InSegs), 13);
        TestResult::Pass
    }
    kernel_test_in!("net/tcp/within_host", an_idle_connection_is_probed);

    /// `tcp_send_probe0`: TCP_RTO_MAX_MS of the side that waits for room is the longest
    /// time between its probes, and that of the other side is not.
    fn probes_for_room_follow_the_socket() -> TestResult {
        const NET: u64 = 0x7769_7469;
        let [end, other] = End::pair(NET, Ipv4Addr::LOCALHOST.into(), 65_536, [0; 2]);
        let connection = &*end.connection;
        let segments = || connection.ctl.mib.get(TcpMib::OutSegs);
        end.opened();
        end.set_rto_max(1000);
        end.stalled();
        let start = end.side().stalled_ns.load(Relaxed);
        // After 0.2, 0.6, 1.4, 2.4, 3.4 and 4.4 s, each with its answer.
        connection.run_timers(start + 5 * SECOND);
        kt_assert_eq!(segments(), 3 + 12);
        end.side().stalled_ns.store(0, Relaxed);
        other.stalled();
        let start = other.side().stalled_ns.load(Relaxed);
        // After 0.2, 0.6, 1.4 and 3 s.
        connection.run_timers(start + 5 * SECOND);
        kt_assert_eq!(segments(), 15 + 8);
        TestResult::Pass
    }
    kernel_test_in!("net/tcp/within_host", probes_for_room_follow_the_socket);

    /// `tcp_in_quickack_mode`, `tcp_send_delayed_ack`, `tcp_nagle_check`: the first data is
    /// acknowledged at once. A side that answers leaves the ACK to its answer for 40 ms, and
    /// what the other one writes until then goes in one segment.
    fn small_writes_wait_for_an_ack() -> TestResult {
        const NET: u64 = 0x7769_746a;
        let [end, _] = End::pair(NET, Ipv4Addr::LOCALHOST.into(), 65_536, [0; 2]);
        let connection = &*end.connection;
        let segments = || connection.ctl.mib.get(TcpMib::OutSegs);
        end.opened();
        let start = monotonic_ns();
        connection.write(0, 100, false, start);
        connection.read(1, true, start);
        kt_assert_eq!(segments(), 5);
        connection.write(1, 100, false, start + MS);
        kt_assert_eq!(segments(), 7);
        for (ms, len) in [(2, 100), (3, 100), (4, 50)] {
            connection.write(0, len, false, start + ms * MS);
            kt_assert_eq!(segments(), 8);
        }
        connection.run_timers(start + 41 * MS);
        kt_assert_eq!(segments(), 8);
        // The ACK, the 150 bytes that waited for it, and the ACK of those.
        connection.run_timers(start + 42 * MS);
        kt_assert_eq!(segments(), 11);
        kt_assert_eq!(connection.ctl.mib.get(TcpMib::InSegs), 11);
        TestResult::Pass
    }
    kernel_test_in!("net/tcp/within_host", small_writes_wait_for_an_ack);

    /// `ip_select_ttl`, `tcp_v6_xmit`: what an end sends has the TTL of its own socket, or the
    /// hop limit over IPv6, and without one that of the namespace.
    fn the_ttl_is_that_of_the_other_socket() -> TestResult {
        const NET: u64 = 0x7769_7474;
        let ttls = |to: IpAddr, fields: IpFields| {
            let [end, other] = End::pair(NET, to, 65_536, [0; 2]);
            let before = end.ttl_of_other();
            other.set_ip_fields(&fields);
            let own = (end.ttl_of_other(), other.ttl_of_other());
            other.set_ip_fields(&IpFields::default());
            (before, own, end.ttl_of_other())
        };
        let fields = IpFields {
            ttl: Some(9),
            hop_limit: Some(0),
            ..IpFields::default()
        };
        let default = crate::ip_sysctl::default_ttl(NET);
        let limit = crate::ipv6::conf::hop_limit(NET, "lo");
        let v4 = ttls(Ipv4Addr::LOCALHOST.into(), fields);
        let v6 = ttls(core::net::Ipv6Addr::LOCALHOST.into(), fields);
        kt_assert_eq!(v4, (default, (9, default), default));
        kt_assert_eq!(v6, (limit, (0, limit), limit));
        TestResult::Pass
    }
    kernel_test_in!("net/tcp/within_host", the_ttl_is_that_of_the_other_socket);

    /// `tcp_push`, `tcp_nagle_check`, `tcp_send_probe0`: MSG_MORE and TCP_CORK hold what
    /// fills no segment for 200 ms at most, and TCP_NODELAY lets each write go.
    fn a_corked_write_is_joined_with_the_next() -> TestResult {
        const NET: u64 = 0x7769_746b;
        let [end, other] = End::pair(NET, Ipv4Addr::LOCALHOST.into(), 65_536, [1012, 0]);
        let connection = &*end.connection;
        let segments = || connection.ctl.mib.get(TcpMib::OutSegs);
        let mss = connection.mss(0);
        end.opened();
        let start = monotonic_ns();
        connection.write(0, 100, true, start);
        connection.write(0, 100, true, start + MS);
        connection.run_timers(start + 199 * MS);
        kt_assert_eq!(segments(), 3);
        connection.run_timers(start + 200 * MS);
        kt_assert_eq!(segments(), 5);
        let start = start + 210 * MS;
        end.side().corked.store(true, Relaxed);
        connection.write(0, 3 * mss + 100, false, start);
        kt_assert_eq!(segments(), 5 + 4);
        connection.write(0, mss - 100, false, start);
        kt_assert_eq!(segments(), 9 + 2);
        end.side().corked.store(false, Relaxed);
        end.side().nodelay.store(true, Relaxed);
        other.side().answers.store(true, Relaxed);
        connection.write(0, 10, false, start);
        connection.write(0, 10, false, start);
        kt_assert_eq!(segments(), 11 + 2);
        // Two small segments are acknowledged when they are read.
        connection.read(1, true, start);
        kt_assert_eq!(segments(), 13 + 1);
        TestResult::Pass
    }
    kernel_test_in!(
        "net/tcp/within_host",
        a_corked_write_is_joined_with_the_next
    );
}
