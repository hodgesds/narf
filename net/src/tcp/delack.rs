// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: net/ipv4/tcp_input.c (tcp_event_data_recv, tcp_measure_rcv_mss,
// tcp_enter_quickack_mode, __tcp_ack_snd_check), net/ipv4/tcp_output.c
// (tcp_event_data_sent, tcp_event_ack_sent, tcp_send_delayed_ack), net/ipv4/tcp_timer.c
// (tcp_delack_timer_handler), net/ipv4/tcp.c (__tcp_cleanup_rbuf,
// __tcp_sock_set_quickack), include/net/inet_connection_sock.h (icsk_ack) of v7.4.

//! When what arrived is acknowledged (`icsk_ack`).
//!
//! An ACK goes out at once for the first segments of a connection and after a loss, when
//! it is in quick mode; for every second full segment, if the window moves on with it; for
//! data past a gap, unless one is to stand for several there ([`comp_sack`]); and for
//! whatever says that it cannot wait. Any other waits for a
//! segment of ours that takes it along, or for a timer: [`ATO_MIN_NS`] at first, then
//! about as long as the peer's segments are apart.
//!
//! An application that answers what it reads makes the connection an interactive one
//! ("ping-pong mode"), which has no quick mode, since the answer is on its way. One that
//! only reads has the ACK sent with the read that empties the buffer.

use narf_lib::tcb_arena::TcbArc;

use narf_lib::sync::IrqSafeSpinLock;
use narf_scheduler::narf_time;

use super::comp_sack;
use super::core::{self as tcp_core, Tcb};
use super::dst;
use super::mib::{self, Mib};
use super::state_machine::TcpState;
use super::window;
use crate::pkt_tcp::{TcpHeader, FLAG_FIN, FLAG_PSH, FLAG_SYN, FLAG_URG, TCP_HDR_MIN};

/// `TCP_ATO_MIN` and `TCP_DELACK_MIN`.
const ATO_MIN_NS: u64 = 40_000_000;
/// `TCP_DELACK_MAX`.
pub(super) const DELACK_MAX_NS: u64 = 200_000_000;
/// `HZ / 2`: the most that an ACK waits outside of ping-pong mode.
const MAX_ATO_NS: u64 = 500_000_000;
const JIFFY_NS: u64 = 1_000_000;
/// `TCP_MAX_QUICKACKS`.
const MAX_QUICKACKS: u32 = 16;
/// `TCP_MSS_DEFAULT` and `TCP_MIN_MSS`.
const MSS_DEFAULT: u32 = 536;
const MSS_MIN: u32 = 88;

/// The part of `icsk_ack` that has no field of its own in [`Tcb`]. There are `quick`
/// ([`Tcb::quickack_left`]), `rcv_mss` ([`Tcb::rcv_mss_seen`]), `lrcvtime`
/// ([`Tcb::last_data_cycles`]), `ICSK_ACK_NOW` ([`Tcb::ack_now`]) and the timer
/// ([`Tcb::delayed_ack_deadline_cycles`]), which only runs with an ACK scheduled.
#[derive(Clone, Copy, Debug, Default)]
pub struct AckState {
    /// `ICSK_ACK_SCHED`: something arrived that no segment of ours acknowledges yet.
    scheduled: bool,
    /// `ICSK_ACK_PUSHED`: since the last ACK a segment came that looks like the end of
    /// what the peer wrote. With `ICSK_ACK_PUSHED2`, more than one.
    pushed: bool,
    pushed_again: bool,
    /// `pingpong`: how often data of ours followed the peer's at once.
    pingpong: u8,
    /// `ato`: how long an ACK waits. 0 until the first data has come.
    ato_ns: u64,
    /// `last_seg_size`: the size of the last segment that was smaller than the others.
    last_seg_size: u32,
}

impl AckState {
    /// `icsk_ack.ato`, in microseconds.
    pub(super) fn ato_us(&self) -> u32 {
        (self.ato_ns / 1_000) as u32
    }

    /// The last column but two of a connection in `/proc/net/tcp`: `icsk_ack.quick` and
    /// whether it is in ping-pong mode.
    pub(super) fn column(t: &Tcb) -> u32 {
        (u32::from(t.quickack_left) << 1) | u32::from(in_pingpong_mode(t))
    }
}

/// `inet_csk_schedule_ack`.
pub(super) fn schedule(t: &mut Tcb) {
    t.ack.scheduled = true;
}

/// `net.ipv4.tcp_pingpong_thresh`, 1 at least.
fn pingpong_threshold(t: &Tcb) -> u8 {
    t.ctl.pingpong_thresh.get().clamp(1, 255) as u8
}

/// `inet_csk_in_pingpong_mode`.
pub(super) fn in_pingpong_mode(t: &Tcb) -> bool {
    t.ack.pingpong >= pingpong_threshold(t)
}

/// `inet_csk_enter_pingpong_mode`.
pub(super) fn enter_pingpong_mode(t: &mut Tcb) {
    t.ack.pingpong = pingpong_threshold(t);
}

/// `icsk_ack.rcv_mss`: the size of the peer's segments, or before any data
/// `tcp_initialize_rcv_mss`'s guess.
pub(super) fn rcv_mss(t: &Tcb) -> u32 {
    if t.rcv_mss_seen != 0 {
        return t.rcv_mss_seen;
    }
    window::advmss(t)
        .min(t.recv_buf.window() / 2)
        .clamp(MSS_MIN, MSS_DEFAULT)
}

/// `tcp_incr_quickack`: the next ACKs do not wait, one for every second segment that the
/// window has room for.
fn more_quick_acks(t: &mut Tcb) {
    let acks = match t.rcv_wnd / (2 * rcv_mss(t)) {
        0 => 2,
        acks => acks.min(MAX_QUICKACKS),
    };
    t.quickack_left = t.quickack_left.max(acks as u8);
}

/// `tcp_enter_quickack_mode`: the peer may be waiting for our ACKs.
pub(super) fn enter_quickack_mode(t: &mut Tcb) {
    more_quick_acks(t);
    t.ack.pingpong = 0;
    t.ack.ato_ns = ATO_MIN_NS;
}

/// `tcp_measure_rcv_mss`, for `len` bytes of data. The largest segment counts, and a
/// smaller size once two in a row have it. A segment that GRO has merged counts as one of
/// the largest size.
fn measure_rcv_mss(t: &mut Tcb, hdr: &TcpHeader, len: u32) {
    /// `TCP_REMNANT`: on a segment that may be shorter than the peer's MSS.
    const REMNANT: u8 = FLAG_FIN | FLAG_URG | FLAG_SYN | FLAG_PSH;
    let last = core::mem::take(&mut t.ack.last_seg_size);
    if len >= rcv_mss(t) {
        t.rcv_mss_seen = len.min(window::advmss(t));
        t.ack.pushed |= hdr.flags & FLAG_PSH != 0;
        return;
    }
    // "len is invariant segment length, including TCP header."
    let header = TCP_HDR_MIN as u32;
    let whole = len + u32::from(hdr.header_len);
    if whole >= MSS_DEFAULT + header || (whole >= MSS_MIN + header && hdr.flags & REMNANT == 0) {
        // "Subtract also invariant tcp header plus fixed timestamp option length."
        let timestamps = if t.opts.timestamps_active { 12 } else { 0 };
        let size = whole.saturating_sub(header + timestamps).max(1);
        t.ack.last_seg_size = size;
        if size == last {
            t.rcv_mss_seen = size;
            return;
        }
    }
    t.ack.pushed_again |= t.ack.pushed;
    t.ack.pushed = true;
}

/// `tcp_event_data_recv`: a segment with `len` bytes came in its turn.
pub(super) fn data_received(t: &mut Tcb, hdr: &TcpHeader, len: u32) {
    schedule(t);
    measure_rcv_mss(t, hdr, len);
    let now = narf_time::now_cycles();
    let rto = t.rtt.current_rto();
    if t.ack.ato_ns == 0 {
        // "The _first_ data packet received, initialize delayed ACK engine."
        more_quick_acks(t);
        t.ack.ato_ns = ATO_MIN_NS;
    } else {
        let gap = narf_time::cycles_to_ns(now.wrapping_sub(t.last_data_cycles));
        if gap <= ATO_MIN_NS / 2 {
            t.ack.ato_ns = t.ack.ato_ns / 2 + ATO_MIN_NS / 2;
        } else if gap < t.ack.ato_ns {
            t.ack.ato_ns = (t.ack.ato_ns / 2 + gap).min(rto).min(DELACK_MAX_NS);
        } else if gap > rto {
            // "Too long gap. Apparently sender failed to restart window, so that we
            // will send ACKs quickly."
            more_quick_acks(t);
        }
    }
    t.last_data_cycles = now;
}

/// `tcp_event_data_sent`: "If it is a reply for ato after last received packet, increase
/// pingpong count."
pub(super) fn data_sent(t: &mut Tcb) {
    let since = narf_time::now_cycles().wrapping_sub(t.last_data_cycles);
    if narf_time::cycles_to_ns(since) < t.ack.ato_ns {
        t.ack.pingpong = t.ack.pingpong.saturating_add(1);
    }
}

/// What [`sent`] took for done.
#[derive(Clone, Copy, Debug)]
pub(super) struct Owed {
    state: AckState,
    quick: u8,
    now: bool,
    deadline_cycles: u64,
    /// ACKs for data past a gap waited for the timer of [`comp_sack`].
    held_back: bool,
}

/// `tcp_event_ack_sent`: a segment goes out, and acknowledges all that has arrived.
pub(super) fn sent(t: &mut Tcb) -> Owed {
    let owed = Owed {
        state: t.ack,
        quick: t.quickack_left,
        now: t.ack_now,
        deadline_cycles: t.delayed_ack_deadline_cycles,
        held_back: comp_sack::sent(t),
    };
    if t.quickack_left != 0 && t.ack.scheduled {
        t.quickack_left -= 1;
        if t.quickack_left == 0 {
            // "Leaving quickack mode we deflate ATO."
            t.ack.ato_ns = ATO_MIN_NS;
        }
    }
    t.ack.scheduled = false;
    t.ack.pushed = false;
    t.ack.pushed_again = false;
    t.ack_now = false;
    t.delayed_ack_deadline_cycles = 0;
    owed
}

/// The device did not take that segment.
pub(super) fn not_sent(t: &mut Tcb, owed: Owed) {
    if t.ack.scheduled || !owed.state.scheduled {
        return;
    }
    t.ack = owed.state;
    t.quickack_left = owed.quick;
    t.ack_now = owed.now;
    t.delayed_ack_deadline_cycles = owed.deadline_cycles;
    if owed.held_back {
        // Its timer does not run any more.
        send_in(t, 0);
    }
    t.tcp_timer_reduce();
}

/// `tcp_delack_max`: the most that an ACK may wait, less than the peer's least timeout
/// would be if it was ours.
fn delack_max_ns(t: &Tcb) -> u64 {
    let least_rto = t.rtt.rto_min_ns.max(2 * JIFFY_NS);
    DELACK_MAX_NS.min(least_rto - JIFFY_NS)
}

/// Have the timer send the ACK `ns` from now.
pub(super) fn send_in(t: &mut Tcb, ns: u64) {
    schedule(t);
    t.delayed_ack_deadline_cycles = narf_time::now_cycles()
        .wrapping_add(narf_time::ns_to_cycles(ns))
        .max(1);
    t.tcp_timer_reduce();
}

/// `tcp_send_delayed_ack`: let the ACK wait. Whether it must not, since the timer is about
/// to send it.
fn delay(t: &mut Tcb) -> bool {
    let mut ato = t.ack.ato_ns;
    if ato > ATO_MIN_NS {
        let mut most = match in_pingpong_mode(t) || t.ack.pushed {
            true => DELACK_MAX_NS,
            false => MAX_ATO_NS,
        };
        if t.rtt.srtt_ns != 0 {
            most = most.min(t.rtt.srtt_ns.max(ATO_MIN_NS));
        }
        ato = ato.min(most);
    }
    ato = ato.min(delack_max_ns(t));
    if t.delayed_ack_deadline_cycles != 0 {
        let now = narf_time::now_cycles();
        let left = t.delayed_ack_deadline_cycles.saturating_sub(now);
        let left = narf_time::cycles_to_ns(left);
        if left <= ato / 4 {
            return true;
        }
        if left <= ato {
            // The timer runs, and is not put off.
            return false;
        }
    }
    send_in(t, ato);
    false
}

/// `__tcp_ack_snd_check`: whether the ACK that is scheduled goes out at once. Else it waits.
fn is_due(t: &mut Tcb) -> bool {
    let full_segment = t.rcv_nxt.wrapping_sub(t.rcv_wup) > rcv_mss(t);
    // "... and right edge of window advances far enough. (tcp_recvmsg() will send ACK
    // otherwise). If application uses SO_RCVLOWAT, we want send ack now if we have not
    // received enough bytes to satisfy the condition."
    let unread = t.recv_buf.in_order_len() + usize::from(t.fin_received);
    let moves_on = full_segment && (unread < t.rcvlowat as usize || window::wanted(t) >= t.rcv_wnd);
    let quick = dst::wants_quick_acks(t) || (t.quickack_left != 0 && !in_pingpong_mode(t));
    if moves_on || quick || t.ack_now {
        return true;
    }
    match t.recv_buf.ooo_span() {
        0 => delay(t),
        _ => !comp_sack::holds_back(t),
    }
}

/// `tcp_ack_snd_check`, after a segment was processed and what it let go was sent.
pub(super) fn check(arc: &TcbArc<IrqSafeSpinLock<Tcb>>) {
    let due = {
        let mut t = arc.lock();
        t.ack.scheduled && is_due(&mut t)
    };
    if due {
        tcp_core::send_ack(arc, 0);
    }
}

/// `tcp_delack_timer_handler`.
pub(super) fn tick(arc: &TcbArc<IrqSafeSpinLock<Tcb>>) {
    {
        let mut t = arc.lock();
        let deadline = t.delayed_ack_deadline_cycles;
        if deadline == 0 || narf_time::now_cycles() < deadline {
            return;
        }
        t.delayed_ack_deadline_cycles = 0;
    }
    if comp_sack::send(arc) {
        return;
    }
    {
        let mut t = arc.lock();
        if !t.ack.scheduled || matches!(t.state, TcpState::Closed | TcpState::Listen) {
            return;
        }
        if !t.ack_now {
            if in_pingpong_mode(&t) {
                // "Delayed ACK missed: leave pingpong mode and deflate ATO."
                t.ack.pingpong = 0;
                t.ack.ato_ns = ATO_MIN_NS;
            } else {
                // "Delayed ACK missed: inflate ATO."
                let most = t.rtt.current_rto().min(DELACK_MAX_NS);
                t.ack.ato_ns = (t.ack.ato_ns * 2).min(most);
            }
            mib::count(&t, Mib::DelayedAcks, 1);
        }
    }
    tcp_core::send_ack(arc, 0);
}

/// `__tcp_cleanup_rbuf`: whether the read that just took `copied` bytes sends an ACK: the
/// one that is scheduled, if the segment check above did not send it or the buffer is empty
/// now, or one that opens the window.
pub(super) fn is_due_after_read(t: &mut Tcb, copied: usize) -> bool {
    if t.ack.scheduled {
        let emptied = copied != 0
            && (t.ack.pushed_again || (t.ack.pushed && !in_pingpong_mode(t)))
            && t.recv_buf.is_idle();
        if emptied || t.rcv_nxt.wrapping_sub(t.rcv_wup) > rcv_mss(t) {
            return true;
        }
    }
    copied != 0 && window::read_calls_for_ack(t)
}

/// `TCP_QUICKACK` (`__tcp_sock_set_quickack`): with 0 the connection is taken for an
/// interactive one, else not. An ACK that is scheduled goes out as after a read of
/// everything, which the timer does, since the caller must send nothing. An even value
/// holds for that one alone.
pub(super) fn set_quickack(t: &mut Tcb, value: i32) {
    if value == 0 {
        enter_pingpong_mode(t);
        return;
    }
    t.ack.pingpong = 0;
    if t.ack.scheduled && matches!(t.state, TcpState::Established | TcpState::CloseWait) {
        t.ack.pushed = true;
        if is_due_after_read(t, 1) {
            t.ack_now = true;
            send_in(t, 0);
        }
        if value & 1 == 0 {
            enter_pingpong_mode(t);
        }
    }
}

/// Test-only: the connection has received data before, and is not in quick mode.
#[doc(hidden)]
pub fn __in_use(t: &mut Tcb) {
    t.ack = AckState {
        ato_ns: ATO_MIN_NS,
        ..AckState::default()
    };
    t.quickack_left = 0;
    t.last_data_cycles = narf_time::now_cycles();
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use narf_kernel_test::{kernel_test_in, kt_assert_eq, TestResult};

    use super::super::core::{__install_test_tcb, __with_tcb_mut, remove_tcb};
    use super::*;

    /// `tcp_event_data_recv`: an ACK waits for no longer than `TCP_DELACK_MAX`, however long
    /// the timeout is and data stayed away.
    fn an_ack_waits_for_delack_max_at_most() -> TestResult {
        const MS: u64 = 1_000_000;
        let (here, there) = ([10, 0, 133, 1], [10, 0, 133, 2]);
        let id = __install_test_tcb(here, 40_410, there, 80, TcpState::Established);
        let waits = __with_tcb_mut(id, |t| {
            t.rtt.rto_ns = 3000 * MS;
            t.ack.ato_ns = 390 * MS;
            let before = narf_time::ns_to_cycles(300 * MS);
            t.last_data_cycles = narf_time::now_cycles().wrapping_sub(before);
            let hdr = TcpHeader {
                src_port: 80,
                dst_port: 40_410,
                sequence: t.rcv_nxt,
                acknowledgement: t.snd_una,
                header_len: 20,
                flags: crate::pkt_tcp::FLAG_ACK,
                window: 1000,
                checksum: 0,
                urgent_ptr: 0,
                options: alloc::vec::Vec::new(),
            };
            data_received(t, &hdr, 100);
            t.ack.ato_ns
        });
        remove_tcb(id);
        kt_assert_eq!(waits, Some(DELACK_MAX_NS));
        TestResult::Pass
    }
    kernel_test_in!("net/tcp/delack", an_ack_waits_for_delack_max_at_most);
}
