// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/tcp.c (__tcp_close, tcp_disconnect, tcp_shutdown,
// __tcp_cleanup_rbuf), net/ipv4/tcp_input.c (__tcp_ack_snd_check, tcp_fin, tcp_reset),
// net/ipv4/tcp_output.c (tcp_event_data_sent, tcp_send_fin, tcp_send_active_reset,
// tcp_send_probe0), net/ipv4/tcp_timer.c (tcp_keepalive_timer, tcp_probe_timer) of v7.4.
// Linux kernel credits: see LICENSES.md.

//! What a connection between two sockets of this host counts for the `Tcp` line of
//! `/proc/net/snmp`.
//!
//! The socket layer hands the data of such a connection over in memory. Here are counted
//! the segments that it takes on `lo` in v7.4: the three of the handshake, data in
//! segments of the MSS, acknowledgements, FINs and resets. Each is sent and comes in in
//! the same namespace. The connection holds the counters, so that none of this takes a
//! lock while data passes.
//!
//! When an acknowledgement goes on its own is a matter of time in Linux. Here it does
//! when the reader has taken everything, or more than a segment, or when half a window
//! waits for one; one that answers what it reads acknowledges with its answers.
//!
//! The probes of a connection that is idle (SO_KEEPALIVE), or whose reader leaves no room,
//! and their answers are counted when it is used again or the file is read.

use core::net::IpAddr;
use core::sync::atomic::{
    AtomicBool, AtomicU32, AtomicU64,
    Ordering::{Relaxed, SeqCst},
};

use narf_lib::sysctl::tcp::{of, Namespace};
use narf_lib::sysctl::tcp_mib::TcpMib;
use narf_lib::tcb_arena::TcbArc;
use narf_scheduler::narf_time::monotonic_ns;

use crate::iface;

use super::snmp::segments;

/// [`Side::keepidle`] of a socket without TCP_KEEPIDLE: `tcp_keepalive_time`.
const BY_SYSCTL: u32 = u32::MAX;

/// What one socket of the connection has to do yet, or has done.
#[derive(Debug, Default)]
struct Side {
    /// `rcv_nxt - rcv_wup`: the bytes that came in and are not acknowledged.
    unacked: AtomicU32,
    /// Data came in since this side last sent some (`icsk_ack.lrcvtime`).
    asked: AtomicBool,
    /// `inet_csk_in_pingpong_mode`: it answers, so that its data acknowledges.
    answers: AtomicBool,
    /// It has read everything and an acknowledgement waits for its answer
    /// (`ICSK_ACK_TIMER`).
    delayed: AtomicBool,
    /// Its FIN is sent.
    finished: AtomicBool,
    /// A program has the socket; before that a listener has it.
    held: AtomicBool,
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
}

impl Side {
    /// `tcp_event_ack_sent`: a segment of this side acknowledges all that came in.
    fn acknowledged(&self) -> bool {
        self.delayed.store(false, Relaxed);
        self.unacked.swap(0, Relaxed) != 0
    }
}

#[derive(Debug)]
struct Connection {
    ctl: Namespace,
    net_ns_id: u64,
    is_ipv6: bool,
    /// Whether the segments have the option of timestamps.
    timestamps: bool,
    /// What a side takes at most before it is read.
    window: u32,
    /// `rx_opt.mss_clamp`: TCP_MAXSEG, and the MTU that `lo` had at first.
    mss_clamp: u32,
    /// `mss_cache`, and the [`iface::mtu_changes`] that it is of.
    mss: AtomicU32,
    mtu_changes: AtomicU32,
    /// When data last passed while a side had SO_KEEPALIVE.
    active_ns: AtomicU64,
    /// The handshake is done, and neither both FINs nor a reset have ended the
    /// connection.
    open: AtomicBool,
    sides: [Side; 2],
}

/// `__tcp_mtu_to_mss` for `lo`, at most `mss_clamp`.
#[cold]
#[inline(never)]
fn mss_of_lo(net_ns_id: u64, is_ipv6: bool, mss_clamp: u32) -> u32 {
    // `IP6_MAX_MTU`, `IPV4_MAX_PMTU`.
    let (most, headers) = match is_ipv6 {
        true => (65_575, 60),
        false => (65_535, 40),
    };
    let mtu = iface::lookup_in(net_ns_id, "lo").map_or(65_536, |lo| match is_ipv6 {
        true => crate::ipv6::conf::mtu(&lo),
        false => lo.mtu,
    });
    // `TCP_MIN_SND_MSS`.
    mtu.min(most).saturating_sub(headers).min(mss_clamp).max(48)
}

/// What the options of a segment with data take.
fn options_len(timestamps: bool) -> u32 {
    if timestamps {
        12
    } else {
        0
    }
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
    fn mss(&self) -> u32 {
        let changes = iface::mtu_changes();
        if self.mtu_changes.load(Relaxed) != changes {
            // `tcp_current_mss`: the route has another MTU.
            let mss = mss_of_lo(self.net_ns_id, self.is_ipv6, self.mss_clamp);
            self.mss.store(mss - options_len(self.timestamps), Relaxed);
            self.mtu_changes.store(changes, Relaxed);
        }
        self.mss.load(Relaxed)
    }

    fn is_open(&self) -> bool {
        self.open.load(Relaxed)
    }

    /// `n` segments go out and come in.
    fn pass(&self, n: u32) {
        self.ctl.mib.add(TcpMib::OutSegs, n);
        self.ctl.mib.add(TcpMib::InSegs, n);
    }

    fn pass_data(&self, len: usize) {
        self.pass(segments(len, u16::try_from(self.mss()).ok()));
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
    #[cold]
    fn run_timers(&self, now: u64) {
        if !self.is_open() {
            return;
        }
        for side in &self.sides {
            let stalled = side.stalled_ns.load(Relaxed);
            if stalled != 0 {
                // "It is alive without keepalive".
                let due = window_probes(now.saturating_sub(stalled), self.rto_max_ms(side));
                let sent = side.probes.swap(due, Relaxed);
                self.pass(2 * due.saturating_sub(sent));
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
                self.pass(u32::try_from(2 * due).unwrap_or(u32::MAX));
            }
        }
    }

    /// Data passes, so that the time without any begins anew.
    fn active(&self) {
        let keeps = |side: &Side| side.keepidle.load(Relaxed) != 0;
        if self.sides.iter().any(keeps) {
            let now = monotonic_ns();
            self.run_timers(now);
            self.active_ns.store(now, Relaxed);
        }
    }

    /// `tcp_send_ack` of `side`, if it has something to acknowledge.
    fn acknowledge(&self, side: &Side) {
        if side.acknowledged() {
            self.pass(1);
        }
    }

    /// `tcp_send_active_reset` or `tcp_v4_send_reset`, and `tcp_reset`: a reset ends the
    /// connection for both sides.
    #[cold]
    fn reset(&self) {
        if !self.open.swap(false, Relaxed) {
            return;
        }
        self.pass(1);
        self.ctl.mib.count(TcpMib::OutRsts);
        for side in &self.sides {
            // `tcp_set_state`, from ESTABLISHED or CLOSE-WAIT.
            if !side.finished.load(Relaxed) {
                self.ctl.mib.count(TcpMib::EstabResets);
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
    /// connects first. Each takes up to `window` bytes before they are read, in segments
    /// of at most `maxseg` bytes (TCP_MAXSEG) unless that is 0. Nothing counts before
    /// [`Self::opened`].
    pub fn pair(net_ns_id: u64, to: IpAddr, window: usize, maxseg: u32) -> [Self; 2] {
        let ctl = of(net_ns_id);
        let is_ipv6 = to.to_canonical().is_ipv6();
        let timestamps = ctl.timestamps.is_on();
        let mtu_changes = iface::mtu_changes();
        let mss_clamp = match maxseg {
            0 => u32::MAX,
            maxseg => maxseg,
        };
        let mss_clamp = mss_of_lo(net_ns_id, is_ipv6, mss_clamp);
        let connection = TcbArc::new(Connection {
            ctl,
            net_ns_id,
            is_ipv6,
            timestamps,
            window: u32::try_from(window).unwrap_or(u32::MAX),
            mss_clamp,
            mss: AtomicU32::new(mss_clamp - options_len(timestamps)),
            mtu_changes: AtomicU32::new(mtu_changes),
            active_ns: AtomicU64::new(0),
            open: AtomicBool::new(false),
            sides: Default::default(),
        });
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

    /// `tcp_connect`, `tcp_create_openreq_child`: the listener takes the connection that
    /// this end opens, by a SYN, a SYN-ACK and an ACK.
    pub fn opened(&self) {
        let mib = &self.connection.ctl.mib;
        mib.count(TcpMib::ActiveOpens);
        mib.count(TcpMib::PassiveOpens);
        self.connection.pass(3);
        self.accepted();
        self.connection.open.store(true, Relaxed);
    }

    /// `inet_csk_accept`: a program has the socket of this end.
    pub fn accepted(&self) {
        self.side().held.store(true, Relaxed);
    }

    /// Whether this end is in ESTABLISHED or CLOSE-WAIT.
    pub fn is_established(&self) -> bool {
        self.connection.is_open() && !self.side().finished.load(Relaxed)
    }

    /// `tcp_event_data_sent`, `tcp_event_data_recv`: `len` bytes of one write went from
    /// here to the other end.
    pub fn sent(&self, len: usize) {
        let connection = &*self.connection;
        if len == 0 || !connection.is_open() {
            return;
        }
        connection.active();
        connection.pass_data(len);
        let (side, other) = (self.side(), self.other());
        side.acknowledged();
        if side.asked.load(Relaxed) {
            side.asked.store(false, Relaxed);
            side.answers.store(true, Relaxed);
        }
        if other.delayed.load(Relaxed) {
            // `tcp_delack_timer_handler`: no answer came to what it had before.
            other.answers.store(false, Relaxed);
            connection.acknowledge(other);
        }
        other.asked.store(true, Relaxed);
        let len = u32::try_from(len).unwrap_or(u32::MAX);
        let waiting = other.unacked.fetch_add(len, Relaxed).saturating_add(len);
        if waiting > connection.window / 2 {
            connection.acknowledge(other);
        }
    }

    /// `tcp_mark_urg`: the urgent byte after `before` bytes of the same write, in the
    /// last segment of those if it has room.
    pub fn sent_urgent(&self, before: usize) {
        if before % self.connection.mss() as usize == 0 {
            self.sent(1);
        }
    }

    /// `__tcp_cleanup_rbuf`: the other end has read of what this one sent, `all` of it or
    /// not.
    pub fn was_read(&self, all: bool) {
        let connection = &*self.connection;
        if self.side().stalled_ns.load(Relaxed) != 0 {
            // `tcp_ack_probe`: there is room again.
            connection.run_timers(monotonic_ns());
            self.side().stalled_ns.store(0, Relaxed);
            self.side().probes.store(0, Relaxed);
        }
        let reader = self.other();
        let unacked = reader.unacked.load(Relaxed);
        if unacked == 0 || !connection.is_open() {
            return;
        }
        let answers = reader.answers.load(Relaxed);
        if unacked > connection.mss.load(Relaxed) || (all && !answers) {
            connection.acknowledge(reader);
        } else if all {
            reader.delayed.store(true, Relaxed);
        }
    }

    /// `tcp_check_probe_timer`: this end has more to send than the other one has room for.
    #[cold]
    pub fn stalled(&self) {
        let since = &self.side().stalled_ns;
        if since.load(Relaxed) == 0 {
            since.store(monotonic_ns().max(1), Relaxed);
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

    /// `tcp_shutdown`: this end sends its FIN, and the other one acknowledges it.
    pub fn finish(&self) {
        let connection = &*self.connection;
        if !connection.is_open() || self.side().finished.swap(true, SeqCst) {
            return;
        }
        self.side().stalled_ns.store(0, Relaxed);
        connection.pass(2);
        for side in &connection.sides {
            side.acknowledged();
        }
        // Of two FINs at the same time one sees the other.
        if self.other().finished.load(SeqCst) {
            connection.open.store(false, Relaxed);
        }
    }

    /// `__tcp_close`: the socket of this end is gone. With `abort`, as for data that
    /// nobody read or SO_LINGER with no time, and for a connection that its listener
    /// still had (`inet_csk_listen_stop`), a reset says so, else a FIN.
    pub fn close(&self, abort: bool) {
        self.run_timers();
        self.side().keepidle.store(0, Relaxed);
        if !abort && self.side().held.load(Relaxed) {
            self.finish();
        } else {
            self.connection.reset();
        }
    }

    /// `__tcp_close`, `tcp_rcv_state_process`: the socket of this end, which is closed,
    /// had a TCP_LINGER2 below 0. In FIN-WAIT-2 a reset ends the connection.
    pub fn leave_fin_wait(&self) {
        self.connection.reset();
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
        connection.pass_data(len.min(connection.window as usize));
        connection.reset();
    }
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
        let [end, other] = End::pair(NET, Ipv4Addr::LOCALHOST.into(), 65_536, 0);
        let connection = &*end.connection;
        let segments = || connection.ctl.mib.get(TcpMib::OutSegs);
        end.opened();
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
        let [end, other] = End::pair(NET, Ipv4Addr::LOCALHOST.into(), 65_536, 0);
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
}
