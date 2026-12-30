// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: net/ipv4/tcp_input.c (tcp_fin, tcp_data_queue_ofo,
// tcp_ofo_queue) of v7.4.

//! The peer's FIN, the end of what there is to read.
//!
//! It has the sequence number after the last byte and counts once every byte before it is
//! there. One that arrives before some of them is kept like data past a gap: a SACK block
//! covers it, so that the peer sends the missing data alone, and it takes effect with the
//! segment that fills the gap.

use narf_lib::tcb_arena::TcbArc;

use narf_lib::sync::IrqSafeSpinLock;

use super::congestion::seq_gt;
use super::core::{dsack_set, Tcb};
use super::delack;
use super::mem;
use super::mib::{self, Mib};
use super::sack::SackBlock;
use super::state_machine::TcpState;
use super::window;
use crate::pkt_tcp::{TcpHeader, FLAG_FIN, FLAG_SYN};

/// `tcp_data_queue_ofo` for the FIN at `seq`, of a segment with `payload_len` bytes that
/// are queued by now if there was room for them.
fn hold(t: &mut Tcb, seq: u32, payload_len: usize) {
    let (rcv_nxt, end) = (t.rcv_nxt, seq.wrapping_add(1));
    let fits = match payload_len {
        0 => window::admits(t, seq, end) && mem::may_queue_segment(t, seq, 0),
        _ => t.recv_buf.holds_up_to(seq, rcv_nxt),
    };
    if !fits {
        return;
    }
    delack::schedule(t);
    let new = t.recv_buf.hold_fin(seq, rcv_nxt);
    let block = SackBlock {
        left: seq,
        right: end,
    };
    t.sack_book.add_range(seq, end);
    if payload_len == 0 {
        mem::settle(t);
        super::traffic::out_of_order(t);
        mib::count(t, Mib::OfoQueue, 1);
        t.sack_book.set_dsack(None);
        if !new {
            mib::count(t, Mib::OfoMerge, 1);
        }
    }
    if new {
        return;
    }
    // `tcp_dsack_extend`.
    match t.sack_book.dsack() {
        None => dsack_set(t, block),
        Some(data) if data.right == seq => {
            t.sack_book.set_dsack(Some(SackBlock {
                left: data.left,
                ..block
            }));
        }
        Some(_) => {}
    }
}

/// `tcp_fin`: what a segment, whose data is queued, tells of the peer's FIN. Whether the
/// stream ends with it. The callers in FIN-WAIT leave the state themselves.
pub(super) fn receive(
    arc: &TcbArc<IrqSafeSpinLock<Tcb>>,
    hdr: &TcpHeader,
    payload_len: usize,
) -> bool {
    let mut t = arc.lock();
    if t.fin_received {
        return false;
    }
    let seq = hdr
        .sequence
        .wrapping_add(u32::from(hdr.flags & FLAG_SYN != 0))
        .wrapping_add(payload_len as u32);
    let fin = hdr.flags & FLAG_FIN != 0;
    if fin && seq_gt(seq, t.rcv_nxt) {
        hold(&mut t, seq, payload_len);
        return false;
    }
    if !((fin && seq == t.rcv_nxt) || t.recv_buf.fin_is_next()) {
        return false;
    }
    delack::schedule(&mut t);
    t.fin_received = true;
    t.rcv_nxt = t.rcv_nxt.wrapping_add(1);
    // What lies past the end of the stream is dropped.
    t.recv_buf.purge_out_of_order();
    t.sack_book.clear();
    mem::settle(&mut t);
    if matches!(t.state, TcpState::Established | TcpState::SynReceived) {
        t.state = TcpState::CloseWait;
        // The application is likely to close its side as well, and that FIN takes the
        // ACK along.
        delack::enter_pingpong_mode(&mut t);
    }
    true
}
