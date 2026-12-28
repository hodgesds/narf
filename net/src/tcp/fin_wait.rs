// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: net/ipv4/tcp_input.c (tcp_rcv_state_process, tcp_fin),
// net/ipv4/tcp.c (__tcp_close), net/ipv4/tcp_timer.c (tcp_keepalive_timer),
// include/net/tcp.h (tcp_fin_time) of v6.17.

//! A connection that has sent its FIN, and what it does with what still comes.
//!
//! Once the peer has acknowledged our FIN there is only its own FIN to wait for. A
//! socket that is still open may read until then, however long that takes. A closed one
//! waits for `tcp_fin_timeout`, or as long as `TCP_LINGER2` says, and for at least three
//! and a half retransmission timeouts. It needs its socket for none of that, so the wait
//! is [`super::tw`]'s, except for what is past a minute.
//!
//! Nobody reads what arrives after `close` or `shutdown(SHUT_RD)`: RFC 1122 §4.2.2.13
//! wants a reset then, or the peer would believe that its data was received.

use alloc::sync::Arc;

use narf_lib::errno;
use narf_lib::sync::IrqSafeSpinLock;
use narf_scheduler::narf_time;

use super::congestion::{seq_gt, seq_lt};
use super::core::{self as tcp_core, fin_wait2_timeout_ns, seg_len, Tcb, TIME_WAIT_NS};
use super::mib::{self, Mib};
use super::state_machine::{DropCause, TcpState};
use super::tw;
use crate::pkt_tcp::{TcpHeader, FLAG_FIN};

type SharedTcb = Arc<IrqSafeSpinLock<Tcb>>;

/// `tcp_fin_time`: how long a closed connection waits for the peer's FIN. `None` with a
/// negative `TCP_LINGER2`: not at all.
fn fin_time_ns(t: &Tcb) -> Option<u64> {
    let own = fin_wait2_timeout_ns(t.linger2_secs)?;
    Some(own.max(tw::least_wait_ns(t)))
}

/// `tcp_reset_keepalive_timer`: go on waiting with the socket, until [`tick`]. The timer
/// has no other use from now on.
fn wait(t: &mut Tcb, ns: u64) {
    t.keepalive_deadline_cycles = 0;
    t.fin_wait2_deadline_cycles = narf_time::now_cycles()
        .wrapping_add(narf_time::ns_to_cycles(ns))
        .max(1);
    t.tcp_timer_reduce();
}

/// Whether the segment brings something past RCV.NXT, its FIN aside.
fn brings_data(t: &Tcb, hdr: &TcpHeader, payload_len: usize) -> bool {
    let len = seg_len(hdr, payload_len);
    let fin = u32::from(hdr.flags & FLAG_FIN != 0);
    len != 0 && seq_gt(hdr.sequence.wrapping_add(len - fin), t.rcv_nxt)
}

/// TCP_FIN_WAIT1 of `tcp_rcv_state_process`, for the segment that acknowledges our FIN:
/// from now on the connection is in FIN-WAIT-2. Whether that is all there is to do.
pub(super) fn fin_acked(arc: &SharedTcb, hdr: &TcpHeader, payload_len: usize) -> bool {
    let rest = {
        let mut t = arc.lock();
        t.state = TcpState::FinWait2;
        if !t.orphan {
            return false;
        }
        let refused = brings_data(&t, hdr, payload_len);
        match fin_time_ns(&t).filter(|_| !refused) {
            None => {
                mib::count(&t, Mib::AbortOnData, 1);
                None
            }
            Some(ns) if ns > TIME_WAIT_NS => {
                wait(&mut t, ns - TIME_WAIT_NS);
                return false;
            }
            Some(ns) if hdr.flags & FLAG_FIN != 0 => {
                // "Bad case. We could lose such FIN otherwise."
                wait(&mut t, ns);
                return false;
            }
            Some(ns) => Some(ns),
        }
    };
    match rest {
        Some(ns) => tw::enter(arc, TcpState::FinWait2, ns),
        None => {
            tcp_core::answer_rst(arc, hdr.acknowledgement, 0, false);
            tcp_core::abort_tcb(arc, 0, DropCause::PeerReset);
        }
    }
    true
}

/// `tcp_fin` after our own FIN: the peer's has arrived, and is acknowledged at once. If
/// ours is acknowledged as well, the rest is TIME-WAIT. Whether that is so.
pub(super) fn fin_received(arc: &SharedTcb) -> bool {
    tcp_core::send_ack(arc, 0);
    {
        let mut t = arc.lock();
        if t.state != TcpState::FinWait2 {
            t.state = TcpState::Closing;
            return false;
        }
    }
    tw::enter(arc, TcpState::TimeWait, 0);
    true
}

/// Step 7 of `tcp_rcv_state_process`: data for a connection whose receive side is shut
/// down, or past the peer's FIN, resets it. Whether it did.
pub(super) fn refuses_data(arc: &SharedTcb, hdr: &TcpHeader, payload_len: usize) -> bool {
    let err = {
        let t = arc.lock();
        let looked_at = match t.state {
            TcpState::FinWait1 | TcpState::FinWait2 => true,
            TcpState::CloseWait | TcpState::Closing | TcpState::LastAck => {
                seq_lt(hdr.sequence, t.rcv_nxt)
            }
            _ => false,
        };
        let shut = t.rcv_shutdown || t.fin_received;
        if !(looked_at && shut && brings_data(&t, hdr, payload_len)) {
            return false;
        }
        mib::count(&t, Mib::AbortOnData, 1);
        // `tcp_reset`.
        match t.state {
            TcpState::CloseWait => errno::EPIPE,
            _ => errno::ECONNRESET,
        }
    };
    tcp_core::answer_rst(arc, hdr.acknowledgement, 0, false);
    tcp_core::abort_tcb(arc, err as i32, DropCause::PeerReset);
    true
}

/// `__tcp_close` of a connection that is in FIN-WAIT-2 already. Whether it is gone.
#[inline(never)]
pub(super) fn closed(arc: &SharedTcb) -> bool {
    let time = {
        let mut t = arc.lock();
        if t.state != TcpState::FinWait2 {
            return false;
        }
        let time = fin_time_ns(&t);
        match time {
            None => mib::count(&t, Mib::AbortOnLinger, 1),
            Some(ns) if ns > TIME_WAIT_NS => {
                wait(&mut t, ns - TIME_WAIT_NS);
                return false;
            }
            Some(_) => {}
        }
        time
    };
    match time {
        Some(ns) => tw::enter(arc, TcpState::FinWait2, ns),
        None => tcp_core::reset_orphan(arc),
    }
    true
}

/// `tcp_keepalive_timer` of a closed connection in FIN-WAIT-2.
pub(super) fn tick(arc: &SharedTcb) {
    let time = {
        let mut t = arc.lock();
        let deadline = t.fin_wait2_deadline_cycles;
        if deadline == 0 || narf_time::now_cycles() < deadline {
            return;
        }
        t.fin_wait2_deadline_cycles = 0;
        if t.state != TcpState::FinWait2 || !t.orphan {
            return;
        }
        fin_time_ns(&t)
    };
    match time.and_then(|ns| ns.checked_sub(TIME_WAIT_NS)) {
        Some(ns) if ns != 0 => tw::enter(arc, TcpState::FinWait2, ns),
        _ => tcp_core::reset_orphan(arc),
    }
}
