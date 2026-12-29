// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/tcp_input.c (tcp_reset, tcp_rcv_state_process),
// net/ipv4/tcp.c (tcp_sendmsg_locked, tcp_shutdown), net/ipv4/af_inet.c
// (inet_getname, inet_shutdown), net/ipv4/tcp.c (tcp_poll).
// Linux kernel credits: see LICENSES.md.

//! What is left of a TCP connection within the host when an end has closed it or
//! shut it down.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use narf_net::tcp::within_host::Left;

use super::*;

impl SocketFile {
    /// `tcp_time_wait`: what this end of a connection within the host leaves behind once it
    /// has sent its FIN.
    pub(super) fn left_within_host(&self) -> Option<Left> {
        let v4 = |addr: u32| IpAddr::from(Ipv4Addr::from(addr));
        let v6 = |addr: [u8; 16]| Ipv6Addr::from(addr).to_canonical();
        let (local, peer) = match &*self.state.lock() {
            SocketState::InetConnected {
                local_addr,
                local_port,
                peer_addr,
                peer_port,
                ..
            } => (
                SocketAddr::new(v4(*local_addr), *local_port),
                SocketAddr::new(v4(*peer_addr), *peer_port),
            ),
            SocketState::Inet6Connected {
                local_addr,
                local_port,
                peer_addr,
                peer_port,
                ..
            } => (
                SocketAddr::new(v6(*local_addr), *local_port),
                SocketAddr::new(v6(*peer_addr), *peer_port),
            ),
            _ => return None,
        };
        let options = self.options.lock();
        Some(Left {
            local,
            peer,
            inet6: self.domain == AF_INET6,
            v6only: options.ipv6_v6only,
            oif: options.bindtodevice_index,
            mark: options.ext.mark,
            sharing: self.sharing(&options),
        })
    }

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

    /// `sk_incoming_cpu_update`: an end of the connection within the host that `state` is
    /// sends. Its data and the ACK for it are handled on this CPU, so that it is the one
    /// where the last packet of both ends came in.
    pub(super) fn packet_within(state: &SocketState) {
        if let SocketState::InetConnected { tx, rx, .. }
        | SocketState::Inet6Connected { tx, rx, .. } = state
        {
            let cpu = narf_lib::percpu::current_cpu() as i32;
            for ring in [tx, rx] {
                ring.incoming_cpu.store(cpu, Ordering::Relaxed);
            }
        }
    }

    /// What SO_INCOMING_CPU reads (`sk->sk_incoming_cpu`): of a TCP connection the CPU of
    /// the last packet, if the option was not set since, and else what it was set to. Not
    /// to be called with the options locked.
    pub(super) fn incoming_cpu(&self) -> i32 {
        if let Some((rx, _)) = self.loopback_rings() {
            return rx.incoming_cpu.load(Ordering::Relaxed);
        }
        self.kernel_tcb_id()
            .and_then(narf_net::tcp::core::incoming_cpu)
            .filter(|&cpu| cpu != -1)
            .unwrap_or_else(|| self.options.lock().ext.incoming_cpu)
    }

    /// `tcp_connect`: what the connection before this one ended with counts no more.
    pub(super) fn forget_error(&self) {
        let _ = self.take_pending_error();
    }

    /// The other end has answered with a reset (`tcp_done`).
    pub(super) fn loopback_was_reset(&self) {
        if let Some((rx, tx)) = self.loopback_rings() {
            rx.close();
            tx.close();
            Self::psock_loopback_fin(&rx, &tx, true);
        }
    }

    /// `tcp_get_info` of this end, which reads `rx` and writes `tx`: what a connection of
    /// the stack has too, and the rest in `info` (`struct tcp_info`).
    #[inline(never)]
    pub(super) fn tcp_info_within_host(
        &self,
        rx: &RingBuf,
        tx: &RingBuf,
        info: &mut [u8; 288],
    ) -> Option<narf_net::tcp_stack::TcpInfoSnapshot> {
        let state = tcp_diag::state_of(rx, tx);
        let now = narf_scheduler::narf_time::monotonic_ns();
        let end = tx.writer.as_ref()?.info(now);
        let max_pacing_rate = self.options.lock().ext.max_pacing_rate;
        let mut put = |at: usize, value: &[u8]| info[at..at + value.len()].copy_from_slice(value);
        let (rcv_rtt, rcv_space) = rx.inner.lock().tcp_space();
        for (at, value) in [
            (44, end.last_data_sent_ms),
            (52, end.last_data_recv_ms),
            (56, end.last_ack_recv_ms),
            (92, rcv_rtt),
            (136, end.segs_out),
            (140, end.segs_in),
            (148, end.min_rtt_us),
            (152, end.data_segs_in),
            (156, end.data_segs_out),
            (192, end.delivered),
        ] {
            put(at, &value.to_ne_bytes());
        }
        for (at, value) in [
            (104, end.pacing_rate.min(max_pacing_rate)),
            (112, max_pacing_rate),
            (120, end.bytes_acked),
            (128, end.bytes_received),
            (160, end.delivery_rate),
            (168, end.busy_us),
            (176, end.rwnd_limited_us),
            (200, end.bytes_sent),
        ] {
            put(at, &value.to_ne_bytes());
        }
        // `tcpi_delivery_rate_app_limited`.
        put(7, &[u8::from(end.is_app_limited)]);
        // What waits to be read is not in the window.
        let left = |window: u32, ring: &RingBuf| window.saturating_sub(ring.len() as u32);
        Some(narf_net::tcp_stack::TcpInfoSnapshot {
            state,
            rcv_space,
            snd_wnd: left(end.tcb.snd_wnd, tx),
            rcv_wnd: left(end.tcb.rcv_wnd, rx),
            ..end.tcb
        })
    }

    /// `tcp_get_info` of a socket without a connection: what `tcp_init_sock` gave it.
    #[inline(never)]
    pub(super) fn tcp_info_at_start(&self, info: &mut [u8; 288]) {
        let max_pacing_rate = self.options.lock().ext.max_pacing_rate;
        let mut put = |at: usize, value: &[u8]| info[at..at + value.len()].copy_from_slice(value);
        put(0, &[tcp_diag::CLOSE]);
        // `tcpi_delivery_rate_app_limited`.
        put(7, &[1]);
        put(104, &max_pacing_rate.to_ne_bytes());
        put(112, &max_pacing_rate.to_ne_bytes());
        let now = narf_scheduler::narf_time::monotonic_ns();
        let never = narf_net::tcp::traffic::since_never_ms(now);
        for (at, value) in [
            // `tcpi_last_data_sent`, `tcpi_last_data_recv` and `tcpi_last_ack_recv`.
            (44, never),
            (52, never),
            (56, never),
            // `tcpi_rto` of `TCP_TIMEOUT_INIT`, and `tcpi_rttvar` of a quarter of it.
            (8, 1_000_000),
            (72, 250_000),
            (16, self.last_mss()),
            // `TCP_INFINITE_SSTHRESH`.
            (76, 0x7fff_ffff),
            // `TCP_INIT_CWND`.
            (80, 10),
            (88, self.tcp_sysctls().reordering.unsigned()),
            // `tcpi_min_rtt`.
            (148, u32::MAX),
        ] {
            put(at, &value.to_ne_bytes());
        }
    }

    /// What `tcp_get_info` leaves of that for a listener: its rates, window and reordering.
    /// "listeners aliased fields: tcpi_unacked -> Number of children ready for accept(),
    /// tcpi_sacked -> max backlog".
    pub(super) fn tcp_info_of_listener(info: &mut [u8; 288], ready: u32, backlog: u32) {
        info[..80].fill(0);
        info[148..152].fill(0);
        info[0] = 10;
        info[24..28].copy_from_slice(&ready.to_ne_bytes());
        info[28..32].copy_from_slice(&backlog.to_ne_bytes());
    }

    /// `tcp_get_info` of the connection `id` with another host: what it has counted.
    #[inline(never)]
    pub(super) fn tcp_info_of_traffic(id: u32, info: &mut [u8; 288]) {
        let Some(traffic) = narf_net::tcp::traffic::info(id) else {
            return;
        };
        let mut put = |at: usize, value: &[u8]| info[at..at + value.len()].copy_from_slice(value);
        for (at, value) in [
            (44, traffic.last_data_sent_ms),
            (52, traffic.last_data_recv_ms),
            (56, traffic.last_ack_recv_ms),
            (92, traffic.rcv_rtt_us),
            (136, traffic.segs_out),
            (140, traffic.segs_in),
            (148, traffic.min_rtt_us),
            (152, traffic.data_segs_in),
            (156, traffic.data_segs_out),
            (192, traffic.delivered),
            (28, traffic.marked[0]),
            (32, traffic.marked[1]),
            (36, traffic.marked[2]),
            (216, traffic.dsack_dups),
            (220, traffic.reord_seen),
            (224, traffic.rcv_ooopack),
            (236, traffic.rehash),
            (244, traffic.total_rto_time_ms),
        ] {
            put(at, &value.to_ne_bytes());
        }
        for (at, value) in [
            (104, traffic.pacing_rate),
            (112, traffic.max_pacing_rate),
            (120, traffic.bytes_acked),
            (128, traffic.bytes_received),
            (200, traffic.bytes_sent),
            (208, traffic.bytes_retrans),
            (160, traffic.delivery_rate),
            (168, traffic.waited_us[0]),
            (176, traffic.waited_us[1]),
            (184, traffic.waited_us[2]),
        ] {
            put(at, &value.to_ne_bytes());
        }
        // `tcpi_delivery_rate_app_limited`.
        put(7, &[u8::from(traffic.is_app_limited)]);
        put(240, &traffic.total_rto.to_ne_bytes());
        put(242, &traffic.total_rto_recoveries.to_ne_bytes());
    }

    /// `do_tcp_getsockopt` for TCP_MAXSEG, which this socket has set to `own` if that is
    /// not 0: what the segments of a connection hold, also of the last one that is over.
    /// Without a connection, what was asked for goes first.
    pub(super) fn tcp_mss(&self, own: u32) -> u32 {
        if let Some(mss) = self.tcb_int_option(narf_net::tcp_stack::TCP_MAXSEG) {
            return mss as u32;
        }
        // Once a connection is over the socket is in TCP_CLOSE.
        let of_end = self.loopback_rings().and_then(|(rx, tx)| {
            let is_over = tcp_diag::state_of(&rx, &tx) == tcp_diag::CLOSE;
            Some((tx.writer.as_ref()?.mss(), is_over))
        });
        let (mss, is_over) = of_end.unwrap_or_else(|| (self.last_mss(), true));
        if is_over && own != 0 {
            own
        } else {
            mss
        }
    }

    /// `mss_cache` of a socket whose connection is gone, or that never had one.
    pub(super) fn last_mss(&self) -> u32 {
        /// `TCP_MSS_DEFAULT`.
        const DEFAULT: u32 = 536;
        let of_connection = self.kernel_tcb_id().and_then(narf_net::tcp::dst::mss_cache);
        match of_connection.unwrap_or_else(|| self.mss_cache.load(Ordering::Relaxed)) {
            0 => DEFAULT,
            mss => mss,
        }
    }

    /// `tcp_disconnect` leaves `mss_cache` as the connection had it.
    pub(super) fn keep_mss(&self, mss: Option<u32>) {
        if let Some(mss) = mss {
            self.mss_cache.store(mss, Ordering::Relaxed);
        }
    }
}

impl RingBuf {
    /// `inet_shutdown` of the end that reads `rx` and writes `tx`. Its SHUT_RD is not told
    /// to the other end (`tcp_shutdown`), which can send as before: the reader gets what is
    /// queued, and then the end of the stream. Only once this end has sent its FIN too is
    /// data that still comes answered with a reset (`tcp_rcv_state_process`, see
    /// [`SocketFile::send_after_fin`]).
    ///
    /// EPOLLHUP is for the end that is shut down both ways (`tcp_poll`): the other end's FIN
    /// is one of its ways, its own FIN the other.
    pub(super) fn shutdown_tcp(rx: &Self, tx: &Self, how: u32) {
        if how != SHUT_WR {
            rx.mark_closed(Self::READER_DONE);
        }
        if how != SHUT_RD {
            tx.mark_closed(Self::DIRECTION_CLOSED | Self::WRITER_DONE);
        }
        // Paired with the SeqCst fetch_or in mark_closed: of two calls that each shut down
        // one direction, at least one sees the other's.
        let [read, written] = [rx, tx].map(|ring| ring.shutdown.load(Ordering::SeqCst));
        let ended = |ring| ring & (Self::WRITER_DONE | Self::READER_DONE) != 0;
        if written & Self::WRITER_DONE != 0 && ended(read) {
            rx.close();
        }
        if read & Self::WRITER_DONE != 0 && ended(written) {
            tx.close();
        }
    }

    /// Whether the TCP socket that reads this ring polls EPOLLHUP: it is shut down both ways,
    /// or its connection is over.
    pub(super) fn reader_is_hung_up(&self) -> bool {
        self.shutdown.load(Ordering::Acquire) & Self::HUNG_UP != 0
    }

    /// Whether the TCP socket that reads this ring has done `shutdown(SHUT_RD)`.
    pub(super) fn reader_is_done(&self) -> bool {
        self.shutdown.load(Ordering::Acquire) & Self::READER_DONE != 0
    }
}
