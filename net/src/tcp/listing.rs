// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: net/ipv4/tcp_ipv4.c (get_tcp4_sock, get_openreq4,
// get_timewait4_sock), net/ipv6/tcp_ipv6.c (tcp6_seq_show), net/ipv4/inet_diag.c
// (inet_sk_diag_fill, inet_req_diag_fill, inet_twsk_diag_fill).

//! What `/proc/net/tcp`, `/proc/net/tcp6` and `sock_diag` say of a connection.
//!
//! Linux has three kinds of entry in its table of connections. A half-open one of
//! a listener and one that is past its end are no sockets: they have no queues, no
//! inode and no congestion window, only a timer.

use narf_scheduler::narf_time;

use super::core::{lookup_tcb, tcp_state_code, Tcb};
use super::delack::AckState;
use super::state_machine::TcpState;

/// What an entry stands for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RowKind {
    /// A listener or a connection with everything that belongs to one.
    Socket,
    /// `TCP_NEW_SYN_RECV`: a half-open connection of a listener.
    Request,
    /// `TCP_TIME_WAIT`: what is left of a connection after its end for the socket, in
    /// TIME-WAIT or FIN-WAIT-2.
    TimeWait,
}

/// One entry, with addresses of the type `A`.
#[derive(Clone, Debug)]
pub struct TcbSnapshot<A = [u8; 4]> {
    /// TCB id, the key the socket layer wires a socket to.
    pub id: u32,
    pub kind: RowKind,
    /// The listener of a connection that `accept` has not returned yet: it is of
    /// the same user (`sk_uid`).
    pub listener: Option<u32>,
    pub local_addr: A,
    pub local_port: u16,
    pub remote_addr: A,
    pub remote_port: u16,
    /// Per Linux's `include/net/tcp_states.h` (1-indexed).
    pub state_code: u8,
    /// Bytes that the peer has not acknowledged.
    pub tx_queue: u32,
    /// Bytes that wait for the reader; of a listener, connections that wait for
    /// `accept` (`sk_ack_backlog`).
    pub rx_queue: u32,
    /// Timeouts since the last ACK (`icsk_retransmits`, `req->num_timeout`).
    pub retrnsmt: u32,
    /// 1 = retransmission, 2 = keepalive, 3 = TIME-WAIT, 4 = zero-window probe,
    /// 0 = none.
    pub timer_active: u8,
    /// Nanoseconds until that timer expires.
    pub timer_expires_ns: u64,
    pub probes_out: u32,
    /// Retransmission timeout and delayed-ACK timeout (`icsk_ack.ato`) in USER_HZ.
    pub rto: u32,
    pub ack_timeout: u32,
    /// `(icsk_ack.quick << 1) | inet_csk_in_pingpong_mode(sk)`.
    pub ack_mode: u32,
    /// Congestion window and slow-start threshold in segments.
    pub snd_cwnd: u32,
    pub snd_ssthresh: i32,
    /// Segments sent again so far (`req->num_retrans`).
    pub total_retrans: u32,
    /// `sk_max_ack_backlog` of a listener.
    pub backlog: u32,
    /// `sk_bound_dev_if`.
    pub oif: u32,
    /// `sk_mark`, `ir_mark`, `tw_mark`.
    pub mark: u32,
    /// `ipv6_only_sock` of a listener.
    pub v6only: bool,
}

/// One entry with IPv6 addresses.
pub type Tcb6Snapshot = TcbSnapshot<[u8; 16]>;

/// `sk_ack_backlog` of the listener `id`: how many connections wait for `accept`.
pub fn accepting(id: u32) -> u32 {
    lookup_tcb(id).map_or(0, |listener| listener.lock().accept_queue.len() as u32)
}

/// `jiffies_delta_to_clock_t`: `ns` in hundredths of a second.
pub(super) fn user_hz(ns: u64) -> u32 {
    (ns / 10_000_000).min(u64::from(u32::MAX)) as u32
}

impl<A> TcbSnapshot<A> {
    /// `jiffies_delta_to_clock_t(timer_expires - jiffies)`.
    pub fn timer_expires(&self) -> u32 {
        user_hz(self.timer_expires_ns)
    }

    /// The entry of `t` at these addresses. [`super::tw`] makes those of the last kind.
    pub(super) fn of(t: &Tcb, id: u32, local_addr: A, remote_addr: A) -> Self {
        let now = narf_time::now_cycles();
        let until = |deadline: u64| narf_time::cycles_to_ns(deadline.saturating_sub(now));
        let kind = match t.state == TcpState::SynReceived && t.in_syn_queue {
            true => RowKind::Request,
            false => RowKind::Socket,
        };
        let socket = kind == RowKind::Socket;
        let (timer_active, deadline) = if t.retx_deadline_cycles != 0 {
            (1, t.retx_deadline_cycles)
        } else if t.persist_deadline_cycles != 0 {
            (4, t.persist_deadline_cycles)
        } else if t.keepalive_deadline_cycles != 0 {
            (2, t.keepalive_deadline_cycles)
        } else if t.fin_wait2_deadline_cycles != 0 {
            (2, t.fin_wait2_deadline_cycles)
        } else {
            (0, now)
        };
        let listens = t.state == TcpState::Listen;
        let mss = t.cong.mss.max(1);
        Self {
            id,
            kind,
            listener: t.parent_listener,
            local_addr,
            local_port: t.local_port,
            remote_addr,
            remote_port: t.remote_port,
            state_code: tcp_state_code(t.state),
            tx_queue: match socket {
                true => t.send_buf.len().min(u32::MAX as usize) as u32,
                false => 0,
            },
            rx_queue: match socket {
                true if listens => t.accept_queue.len() as u32,
                true => t.recv_buf.in_order_len().min(i32::MAX as usize) as u32,
                false => 0,
            },
            retrnsmt: t.rto_count,
            timer_active,
            timer_expires_ns: until(deadline),
            probes_out: t.loss.probes_out,
            rto: user_hz(t.rtt.current_rto()),
            ack_timeout: user_hz(u64::from(t.ack.ato_us()) * 1_000),
            ack_mode: AckState::column(t),
            snd_cwnd: t.cong.cwnd / mss,
            snd_ssthresh: match t.cong.ssthresh {
                u32::MAX => -1,
                bytes => (bytes / mss).min(i32::MAX as u32) as i32,
            },
            total_retrans: t.total_retrans,
            backlog: match listens {
                true => t.backlog.min(u32::MAX as usize) as u32,
                false => 0,
            },
            oif: t.oif,
            mark: t.route_by.mark,
            v6only: t.v6only,
        }
    }
}
