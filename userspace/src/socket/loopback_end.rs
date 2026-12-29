// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/tcp_input.c (tcp_reset, tcp_rcv_state_process),
// net/ipv4/tcp.c (tcp_sendmsg_locked), net/ipv4/af_inet.c (inet_getname).
// Linux kernel credits: see LICENSES.md.

//! What is left of a TCP connection within the host when the other end has
//! closed it.

use super::*;

impl SocketFile {
    /// Both ends of this connection within the host have sent a FIN, or one a
    /// reset (`TCP_CLOSE`): it has no peer any more, though the socket stays as it
    /// is (`inet_getname`).
    pub(super) fn loopback_is_over(&self) -> bool {
        match &*self.state.lock() {
            SocketState::InetConnected { tx, rx, .. }
            | SocketState::Inet6Connected { tx, rx, .. } => tx.psock.fin() && rx.psock.fin(),
            _ => false,
        }
    }

    /// The first send of `len` bytes to an end that has sent its FIN and reads no
    /// more, from one that has not sent any (`TCP_CLOSE_WAIT`). It succeeds, and
    /// brings a reset, whose EPIPE is the error of the next call. `None` when
    /// `state` is another one, and else how much was sent. The caller unlocks the
    /// state and then says so with [`Self::loopback_was_reset`].
    pub(super) fn send_after_fin(state: &SocketState, len: usize) -> Option<usize> {
        let (SocketState::InetConnected { tx, rx, .. }
        | SocketState::Inet6Connected { tx, rx, .. }) = state
        else {
            return None;
        };
        if !rx.psock.fin() || tx.psock.fin() || tx.reset_pending() {
            return None;
        }
        if len != 0 {
            tx.reset.store(errno::EPIPE as i32, Ordering::Release);
            tx.sync_readiness(narf_filesystem::POLL_ERR);
        }
        Some(len)
    }

    /// `tcp_connect`: what the connection before this one ended with counts no more.
    pub(super) fn forget_error(&self) {
        let _ = self.take_pending_error();
    }

    /// The other end has answered with a reset (`tcp_done`).
    pub(super) fn loopback_was_reset(&self) {
        if let Some((rx, tx)) = self.loopback_rings() {
            Self::psock_loopback_fin(&rx, &tx, true);
        }
    }

    /// `do_tcp_getsockopt` for TCP_MAXSEG, which this socket has set to `own` if that is
    /// not 0: what the segments of a connection hold, or without one what was asked for.
    pub(super) fn tcp_mss(&self, own: u32) -> u32 {
        /// `TCP_MSS_DEFAULT`.
        const DEFAULT: u32 = 536;
        /// `tcp_bound_to_half_wnd`: half of the first window that `lo` leaves room for.
        const HALF_WINDOW: u32 = 32_768;
        if let Some(mss) = self.tcb_int_option(narf_net::tcp_stack::TCP_MAXSEG) {
            return mss as u32;
        }
        let within = matches!(
            *self.state.lock(),
            SocketState::InetConnected { .. } | SocketState::Inet6Connected { .. }
        );
        match (within, own) {
            (true, 0) => HALF_WINDOW,
            // `TCPOLEN_TSTAMP_ALIGNED`.
            (true, own) if self.tcp_sysctls().timestamps.is_on() => own - 12,
            (false, 0) => DEFAULT,
            (_, own) => own,
        }
    }
}
