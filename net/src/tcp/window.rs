// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: net/ipv4/tcp_output.c (tcp_select_initial_window,
// tcp_select_window, __tcp_select_window), net/ipv4/tcp_input.c (tcp_sequence,
// tcp_data_queue, tcp_grow_window, tcp_clamp_window), net/ipv4/tcp.c
// (__tcp_cleanup_rbuf, tcp_set_window_clamp), include/net/tcp.h
// (tcp_receive_window) of v7.4.

//! The window that a connection offers its peer, and what it takes.
//!
//! The *receive window* is what is left of the last window that was sent
//! ([`receive_window`]). A segment that starts within it is taken whole: while there
//! is data to read, it has to end within the window too, and with nothing to read it
//! may reach past it, as far as the sender wants (`tcp_sequence`). RCV.NXT is then
//! beyond the edge and the window is closed until the next one is sent. So a
//! connection holds no more than `sk_rcvbuf` and one segment, and a peer that sends
//! more than it was offered goes on nevertheless.
//!
//! The next window is what the free space allows ([`select`]), with three limits. One
//! that was offered is not taken back, unless `tcp_shrink_window` says so or there
//! was no memory for a segment. One that would only take a part of a segment, or a
//! sixteenth of the buffer, is not offered at all, so that the peer does not send
//! crumbs. And it grows no faster than the data comes ([`grow`]).

use crate::pkt_tcp::{TcpHeader, FLAG_FIN};

use super::congestion::{seq_gt, seq_leq, seq_lt};
use super::core::{seg_len, Tcb};
use super::delack::{self, rcv_mss};
use super::dst;
use super::mib::{self, Mib};
use super::options::TCP_MIN_MSS;
use super::sack::SackBlock;
use super::state_machine::TcpState;

/// `MAX_TCP_WINDOW`.
const MAX_SIGNED_WINDOW: u32 = 32_767;
/// `SOCK_MIN_RCVBUF / 2`: the smallest [`Tcb::window_clamp`].
const LEAST_CLAMP: u32 = 1152;

/// `tcp_receive_window`: how much the peer may still send. 0 when RCV.NXT is past the
/// edge of the last window.
pub(crate) fn receive_window(t: &Tcb) -> u32 {
    (t.rcv_adv.wrapping_sub(t.rcv_nxt) as i32).max(0) as u32
}

/// The sequence number behind the receive window.
fn end(t: &Tcb) -> u32 {
    t.rcv_nxt.wrapping_add(receive_window(t))
}

/// The sequence number behind the furthest window that was ever offered
/// (`tcp_max_receive_window`): what the peer sent into it was allowed then.
fn furthest_end(t: &Tcb) -> u32 {
    match t.rcv_mwnd_seq {
        Some(edge) if seq_lt(end(t), edge) => edge,
        _ => end(t),
    }
}

/// Where a segment lies, for [`place`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Place {
    Fits,
    /// Before what the peer last heard to be acknowledged.
    Old,
    Beyond,
}

/// `tcp_sequence`: whether a segment with `payload_len` bytes is in the receive
/// window. A FIN may lie just past it, and with nothing left to read so may data,
/// which is taken whole.
pub(super) fn place(t: &Tcb, hdr: &TcpHeader, payload_len: usize) -> Place {
    let seq = hdr.sequence;
    let end_seq = seq.wrapping_add(seg_len(hdr, payload_len));
    if seq_lt(end_seq, t.rcv_wup) {
        return Place::Old;
    }
    let edge = furthest_end(t);
    let data_end = end_seq.wrapping_sub(u32::from(hdr.flags & FLAG_FIN != 0));
    let beyond = seq_gt(data_end, edge) && (seq_gt(seq, edge) || t.recv_buf.has_data());
    match beyond {
        true => Place::Beyond,
        false => Place::Fits,
    }
}

/// `tp->rcv_wnd` and `tp->rcv_wup`: `window` is offered from RCV.NXT on.
fn offer(t: &mut Tcb, window: u32) {
    t.rcv_wnd = window;
    t.rcv_wup = t.rcv_nxt;
    t.rcv_adv = t.rcv_nxt.wrapping_add(window);
    // `tcp_update_max_rcv_wnd_seq`.
    if t.rcv_mwnd_seq.is_none_or(|edge| seq_lt(edge, t.rcv_adv)) {
        t.rcv_mwnd_seq = Some(t.rcv_adv);
    }
}

/// The last offer, for a segment that the device may refuse.
#[derive(Clone, Copy, Debug)]
pub(super) struct Offer {
    window: u32,
    from: u32,
    edge: u32,
    no_memory: bool,
}

/// What [`select`] is about to replace.
pub(super) fn last_offer(t: &Tcb) -> Offer {
    Offer {
        window: t.rcv_wnd,
        from: t.rcv_wup,
        edge: t.rcv_adv,
        no_memory: t.ack_no_memory,
    }
}

/// The segment with the latest offer did not leave: `old` is the last one again.
pub(super) fn take_back(t: &mut Tcb, old: Offer) {
    t.rcv_wnd = old.window;
    t.rcv_wup = old.from;
    t.rcv_adv = old.edge;
    t.ack_no_memory |= old.no_memory;
}

/// The shift of our window in the peer's eyes.
fn scale(t: &Tcb) -> u32 {
    match t.opts.wscale_active {
        true => u32::from(t.opts.our_wscale),
        false => 0,
    }
}

fn align_up(window: u32, scale: u32) -> u32 {
    let unit = 1u32 << scale;
    window.checked_next_multiple_of(unit).unwrap_or(window)
}

/// `tcp_full_space`: the window of an empty buffer.
fn allowed_space(t: &Tcb) -> u32 {
    t.recv_buf.limit.min(i32::MAX as usize) as u32
}

/// `tp->window_clamp`: the most that is ever offered. `TCP_WINDOW_CLAMP` lowers it, and
/// so does a scale that cannot say more.
pub(super) fn clamp(t: &Tcb) -> u32 {
    let most = u32::from(u16::MAX) << scale(t);
    let own = match t.window_clamp {
        0 => u32::MAX,
        clamp => clamp,
    };
    allowed_space(t).min(most).min(own)
}

/// What the SYN of this end has announced.
fn announced_mss(t: &Tcb) -> u32 {
    u32::from(t.opts.our_mss.max(TCP_MIN_MSS))
}

/// `tp->advmss` of a connection whose handshake is over: a segment has the option of
/// timestamps in place of some of the data that was announced
/// (`tcp_rcv_synsent_state_process`, `tcp_rcv_state_process`).
fn open_advmss(t: &Tcb) -> u32 {
    match t.opts.timestamps_active {
        true => announced_mss(t) - TIMESTAMPS_LEN,
        false => announced_mss(t),
    }
}

/// `tp->advmss`: how much data the segments of the peer hold at most.
pub(crate) fn advmss(t: &Tcb) -> u32 {
    match t.state {
        TcpState::SynSent | TcpState::SynReceived => announced_mss(t),
        _ => open_advmss(t),
    }
}

/// `tcp_connect_init`, `tcp_openreq_init_rwin`: the connection is about to offer its first
/// window. A route may say the most that it offers (`RTAX_WINDOW`), if its socket does
/// not, and the window scale is no more than it needs then.
pub(super) fn begin(t: &mut Tcb) {
    if t.window_clamp == 0 {
        t.window_clamp = dst::most_window(t);
    }
    if t.state != TcpState::SynSent && !t.opts.wscale_active {
        return;
    }
    let mut most = match t.window_clamp {
        0 => u32::MAX,
        clamp => clamp,
    };
    if t.rcv_space.locked {
        // "Limit the window selection if the user enforce a smaller rx buffer."
        most = most.min(allowed_space(t));
    }
    t.opts.our_wscale = t.ctl.window_scale_within(most);
}

/// `TCPOLEN_TSTAMP_ALIGNED`.
const TIMESTAMPS_LEN: u32 = 12;

/// `tcp_select_initial_window`: the window of a SYN or a SYN-ACK, in whole segments, and no
/// more of them than the route says (`RTAX_INITRWND`). The field has room for 65535 bytes.
fn initial(t: &Tcb) -> u32 {
    let own = match t.window_clamp {
        0 => u32::MAX,
        clamp => clamp,
    };
    let space = allowed_space(t).min(own);
    // The peer has timestamps in each segment if there are any in its SYN, or in our own if
    // the connection before this one had them (`ts_recent_stamp`).
    let stamped = match t.state {
        TcpState::SynReceived => t.opts.timestamps_active,
        TcpState::SynSent => t.opts.ts_recent_at_cycles != 0 && t.ctl.timestamps.is_on(),
        _ => false,
    };
    let mss = match stamped {
        true => announced_mss(t) - TIMESTAMPS_LEN,
        false => announced_mss(t),
    };
    let space = match space > mss {
        true => space / mss * mss,
        false => space,
    };
    let window = match t.ctl.workaround_signed_windows.is_on() {
        true => space.min(MAX_SIGNED_WINDOW),
        false => space,
    };
    match dst::init_rwnd(t) {
        0 => window,
        segments => window.min(segments.saturating_mul(mss)),
    }
}

/// The window field of a SYN, or of a SYN-ACK if `answers`, which is never scaled.
pub(super) fn syn_field(t: &Tcb, answers: bool) -> u16 {
    let window = match answers {
        true => t.rcv_wnd,
        false => initial(t),
    };
    window.min(u32::from(u16::MAX)) as u16
}

/// The handshake offers the first window at this RCV.NXT, and the next ones grow from
/// there (`tcp_select_initial_window`, `tcp_connect_init`).
pub(super) fn first_offer(t: &mut Tcb) {
    let window = initial(t);
    t.rcv_mwnd_seq = None;
    offer(t, window);
    t.rcv_ssthresh = window;
}

/// What a socket sets before its connection opens: `TCP_WINDOW_CLAMP`, 0 for none, and
/// `SO_RCVBUF` if the application did.
pub(crate) fn configure(t: &mut Tcb, window_clamp: u32, rcvbuf: Option<u32>) {
    t.window_clamp = window_clamp;
    if let Some(rcvbuf) = rcvbuf {
        t.recv_buf.limit = ((rcvbuf / 2) as usize).max(1);
        t.rcv_space.locked = true;
    }
}

/// `tcp_init_buffer_space`, for a connection that is open now: the window leaves a part of
/// the buffer to what the application has not read yet, by `tcp_app_win`, and "force
/// reservation of one segment". A buffer that grows later is offered whole.
pub(crate) fn opened(t: &mut Tcb) {
    let app_win = t.ctl.app_win.unsigned();
    let (space, mss) = (allowed_space(t), open_advmss(t));
    let mut clamp = match t.window_clamp {
        0 => space,
        clamp => clamp.min(space),
    };
    if app_win != 0 {
        if clamp == space && space > 4 * mss {
            clamp = (space - (space >> app_win)).max(4 * mss);
        }
        if clamp > 2 * mss && clamp.saturating_add(mss) > space {
            clamp = space.saturating_sub(mss).max(2 * mss);
        }
    }
    t.window_clamp = clamp;
    t.rcv_ssthresh = t.rcv_ssthresh.min(clamp);
}

/// `SO_RCVBUF` if the application set it (`SOCK_RCVBUF_LOCK`), as
/// [`configure`] takes it.
pub(super) fn own_rcvbuf(t: &Tcb) -> Option<u32> {
    t.rcv_space
        .locked
        .then(|| allowed_space(t).saturating_mul(2))
}

/// `tcp_set_window_clamp`.
pub(super) fn set_clamp(t: &mut Tcb, value: i32) {
    let before = clamp(t);
    t.window_clamp = match value {
        0 => 0,
        value => (value.max(0) as u32).max(LEAST_CLAMP),
    };
    let now = clamp(t);
    if now < before {
        t.rcv_ssthresh = t.rcv_ssthresh.min(now);
    } else {
        t.rcv_ssthresh = t.rcv_ssthresh.max(t.rcv_wnd.min(now));
    }
}

/// `__tcp_select_window`: the window that the free space calls for.
pub(super) fn wanted(t: &mut Tcb) -> u32 {
    let (allowed, full, scale) = (allowed_space(t), clamp(t), scale(t));
    let mut free = t.recv_buf.free_window();
    let mss = rcv_mss(t).min(full);
    if mss == 0 {
        return 0;
    }
    let down = |window: u32| window >> scale << scale;
    let shrinks = scale != 0 && t.ctl.shrink_window.is_on();
    if shrinks {
        free = down(free);
    }
    if free < full / 2 {
        // Someone reads slowly: no more ACKs than needed.
        t.quickack_left = 0;
        if t.mem.under_pressure() {
            t.rcv_ssthresh = t.rcv_ssthresh.min(4 * advmss(t));
        }
        // "free_space might become our new window, make sure we don't increase it due
        // to wscale."
        free = down(free);
        if free < allowed / 16 || free < mss {
            return 0;
        }
    }
    let free = free.min(t.rcv_ssthresh).min(full);
    if scale != 0 {
        // "Advertise enough space so that it won't get scaled away."
        return align_up(free, scale);
    }
    // "Get the largest window that is a nice multiple of mss. If our current window
    // offering is within 1 mss of the free space we just keep it."
    let window = t.rcv_wnd;
    if window.saturating_add(mss) <= free || window > free {
        free / mss * mss
    } else if mss == full && free > window.saturating_add(full / 2) {
        free
    } else {
        window
    }
}

/// `tcp_select_window`: the window field of the segment that is about to be sent.
pub(super) fn select(t: &mut Tcb) -> u16 {
    if core::mem::take(&mut t.ack_no_memory) {
        // "Make the window 0 if we failed to queue the data because we are out of
        // memory." The next read opens it, or a probe that finds memory.
        offer(t, 0);
        return 0;
    }
    let (old, current, scale) = (t.rcv_wnd, receive_window(t), scale(t));
    let mut new = wanted(t);
    let shrinks = scale != 0 && t.ctl.shrink_window.is_on();
    if new < current && !shrinks {
        // "Never shrink the offered window".
        if new == 0 {
            mib::count(t, Mib::WantZeroWindowAdv, 1);
        }
        new = align_up(current, scale);
    }
    offer(t, new);
    if scale == 0 && t.ctl.workaround_signed_windows.is_on() {
        new = new.min(MAX_SIGNED_WINDOW);
    }
    let field = t.opts.encode_our_window(new);
    if (field == 0) != (old == 0) {
        let counter = match field {
            0 => Mib::ToZeroWindowAdv,
            _ => Mib::FromZeroWindowAdv,
        };
        mib::count(t, counter, 1);
    }
    field
}

/// `__tcp_cleanup_rbuf`: whether what was just read calls for an ACK by itself, because
/// the window can be at least twice of what is left of it. "Even if window raised up to
/// infinity, do not send window open ACK in states, where we will not receive more."
pub(crate) fn read_calls_for_ack(t: &mut Tcb) -> bool {
    if t.rcv_shutdown || t.fin_received {
        return false;
    }
    let twice = u64::from(receive_window(t)) * 2;
    if twice > u64::from(clamp(t)) {
        return false;
    }
    let new = wanted(t);
    new != 0 && u64::from(new) >= twice
}

/// `tcp_data_queue`: whether the receive window lets data `[seq, seq_end)`, of which
/// some is new, in. Data that starts within the window is taken whole. What is turned
/// away is answered at once (`out_of_window`), and named if it came before.
pub(super) fn admits(t: &mut Tcb, seq: u32, seq_end: u32) -> bool {
    if seq_leq(seq_end, t.rcv_nxt) {
        return true;
    }
    let closed = receive_window(t) == 0;
    if seq_leq(seq, t.rcv_nxt) {
        if !closed {
            return true;
        }
        mib::count(t, Mib::ZeroWindowDrop, 1);
    } else if seq_lt(seq, end(t)) {
        return true;
    } else {
        mib::count(t, Mib::BeyondWindow, 1);
    }
    delack::enter_quickack_mode(t);
    delack::schedule(t);
    false
}

/// What of data that starts at `seq` and is not queued arrived before.
pub(super) fn known_part(t: &Tcb, seq: u32) -> Option<SackBlock> {
    seq_lt(seq, t.rcv_nxt).then_some(SackBlock {
        left: seq,
        right: t.rcv_nxt,
    })
}

/// `tcp_epollin_ready`, as far as it does not go by `SO_RCVLOWAT`: a reader has to take
/// something before more can come.
pub(super) fn needs_a_read(t: &Tcb) -> bool {
    t.recv_buf.has_data()
        && (t.mem.under_pressure()
            || t.recv_buf.is_nearly_full()
            || receive_window(t) <= rcv_mss(t))
}

/// `tcp_set_rcvlowat`: a reader waits for `bytes`, for which the buffer has room from now
/// on, unless `SO_RCVBUF` has set its size.
pub(super) fn set_rcvlowat(t: &mut Tcb, bytes: u32) {
    t.rcvlowat = bytes.max(1);
    if t.rcv_space.locked || bytes as usize <= t.recv_buf.limit {
        return;
    }
    t.recv_buf.limit = bytes as usize;
    if t.window_clamp != 0 {
        t.window_clamp = t.window_clamp.max(bytes);
    }
}

/// `tcp_grow_window`: `len` bytes arrived and were kept, so the next windows may be
/// larger, by two segments or by twice of that.
pub(super) fn grow(t: &mut Tcb, len: u32) {
    let space = t.recv_buf.free_window().min(clamp(t));
    let room = space.saturating_sub(t.rcv_ssthresh);
    if room == 0 {
        return;
    }
    if t.mem.under_pressure() {
        t.rcv_ssthresh = t.rcv_ssthresh.min(4 * advmss(t));
        return;
    }
    let step = advmss(t).max(len).saturating_mul(2);
    t.rcv_ssthresh = t.rcv_ssthresh.saturating_add(step.min(room));
}

/// `tcp_clamp_window`: the buffer has no room for a segment. Once it holds more than its
/// limit, the peer gets two segments at a time until it has been read.
pub(super) fn overrun(t: &mut Tcb) {
    t.quickack_left = 0;
    if t.recv_buf.is_past_limit() {
        t.rcv_ssthresh = clamp(t).min(2 * advmss(t));
    }
}
