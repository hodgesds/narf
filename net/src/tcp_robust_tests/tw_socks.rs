// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What a connection does after our FIN: with its socket, without it in FIN-WAIT-2, and
//! in TIME-WAIT.

use narf_lib::errno;
use narf_lib::sysctl::tcp as sysctls;

use super::*;
use crate::tcp::core::{ConnectOptions, RowKind, TcbPlace, TCP_LINGER2};
use crate::tcp::port_users;
use crate::tcp::state_machine::Shutdown;

const LOCAL: [u8; 4] = [10, 0, 137, 1];
/// SND.NXT of a connection of [`established`], where its FIN goes.
const ISS: u32 = 0x10000;
/// Its RCV.NXT.
const RCV: u32 = 0x20000;

/// Run `test` on a fresh stack with one device at [`LOCAL`], given the peer.
fn on_fresh_stack(name: &'static str, test: fn([u8; 4]) -> Result<(), &'static str>) -> TestResult {
    let peer = reset(name, LOCAL);
    let result = test(peer);
    sysctls::__reset_for_test();
    tcp_core::__reset_for_test();
    iface::unregister(name);
    let _ = drain();
    verdict(result)
}

/// A segment of the peer, which acknowledges our FIN.
fn segment(peer: [u8; 4], port: u16, seq: u32, flags: u8, payload: &[u8]) {
    inject(Seg {
        flags,
        ack: ISS + 1,
        payload,
        ..syn(LOCAL, port, peer, 80, seq)
    });
}

/// The peer acknowledges the FIN of connection `id`. What was sent so far is forgotten.
fn acknowledge(peer: [u8; 4], port: u16) {
    segment(peer, port, RCV, FLAG_ACK, &[]);
    let _ = drain();
}

/// A connection that is closed, with nothing but the peer's FIN to come.
fn closed(peer: [u8; 4], port: u16) -> u32 {
    let id = established(LOCAL, port, peer, 80);
    let _ = close(id);
    acknowledge(peer, port);
    id
}

fn state(id: u32) -> Option<TcpState> {
    tw::__of(id).map(|(state, ..)| state)
}

/// The flags of the segments that were sent since the last look.
fn sent() -> Vec<u8> {
    let frames = drain();
    tcp_frames(&frames).iter().map(|f| frame_flags(f)).collect()
}

/// Kind, state and timer of what `/proc/net/tcp` lists of `port`.
fn rows(port: u16) -> Vec<(RowKind, u8, u8)> {
    tcp_core::snapshot_in(0)
        .iter()
        .filter(|row| row.local_port == port)
        .map(|row| (row.kind, row.state_code, row.timer_active))
        .collect()
}

/// `tcp_time_wait(sk, TCP_FIN_WAIT2, ..)`: once its FIN is acknowledged, a closed
/// connection waits for the peer's without a socket and its memory, still in FIN-WAIT-2
/// for all who look, and keeps its port. The FIN brings it to TIME-WAIT, for 2 MSL.
fn smoke_closed_connection_waits_without_its_socket() -> TestResult {
    const PORT: u16 = 40_301;
    on_fresh_stack("tcp-rob-fw2", |peer| {
        let held = || (crate::tcp::mem::orphans(), crate::sk_mem::TCP_MEM.sockets());
        let before = held();
        let mut id = 0;
        let grown = counted([Mib::TimeWait], || id = closed(peer, PORT));
        check(
            grown == [1] && tw::count_in(0) == 1 && lookup_tcb(id).is_none() && held() == before,
            "a closed connection in FIN-WAIT-2 has its socket still",
        )?;
        let Some((TcpState::FinWait2, RCV, 59_000..=60_100)) = tw::__of(id) else {
            return Err("it does not wait for tcp_fin_timeout");
        };
        check(
            rows(PORT) == [(RowKind::TimeWait, 5, 3)]
                && port_users::any(0, PORT, |user| user.time_wait),
            "it is not listed in FIN-WAIT-2, or has lost its port",
        )?;
        segment(peer, PORT, RCV, FLAG_ACK | FLAG_FIN, &[]);
        let frames = drain();
        let acks: Vec<_> = tcp_frames(&frames)
            .iter()
            .map(|f| frame_seq_ack(f))
            .collect();
        check(
            acks == [(ISS + 1, RCV + 1)] && rows(PORT) == [(RowKind::TimeWait, 6, 3)],
            "the peer's FIN did not lead to TIME-WAIT, or was not acknowledged",
        )?;
        check(
            tw::__age(id, 59_000) && !tw::__age(id, 1_000),
            "TIME-WAIT does not last for a minute",
        )?;
        check(
            tw::count_in(0) == 0 && !port_users::any(0, PORT, |_| true),
            "something is left after TIME-WAIT",
        )
    })
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_closed_connection_waits_without_its_socket
);

/// `tcp_timewait_state_process` in FIN-WAIT-2: a segment out of the window is
/// acknowledged, within `tcp_invalid_ratelimit` once and counted under
/// `TCPACKSkippedFinWait2` else. New data, or a SYN in the window, is answered with a
/// reset, and a reset in the window ends the wait in silence.
fn smoke_fin_wait2_without_a_socket_answers() -> TestResult {
    const PORT: u16 = 40_302;
    on_fresh_stack("tcp-rob-fw2ans", |peer| {
        let id = closed(peer, PORT);
        for (seq, flags, answers, skipped) in [
            // Nothing new, and nothing acknowledged.
            (RCV, FLAG_ACK, 0, 0),
            (RCV, 0, 0, 0),
            // A keepalive probe, and a reset from anywhere.
            (RCV - 1, FLAG_ACK, 1, 0),
            (RCV - 1, FLAG_ACK, 0, 1),
            (RCV - 1, FLAG_RST, 0, 1),
        ] {
            let grown = counted([Mib::AckSkippedFinWait2], || {
                segment(peer, PORT, seq, flags, &[]);
            });
            check(
                grown == [skipped] && sent().len() == answers,
                "a segment without news was not answered as Linux does",
            )?;
        }
        check(
            state(id) == Some(TcpState::FinWait2),
            "a segment without news ended the wait",
        )?;
        type Case = (u32, u8, &'static [u8], bool);
        let cases: [Case; 4] = [
            (RCV, FLAG_ACK, b"x", true),
            (RCV, FLAG_ACK | FLAG_FIN, b"x", true),
            (RCV + 5, FLAG_SYN, b"", true),
            (RCV + 5, FLAG_RST, b"", false),
        ];
        for (port, (seq, flags, data, reset)) in (PORT + 1..).zip(cases) {
            let id = closed(peer, port);
            segment(peer, port, seq, flags, data);
            let resets = sent()
                .iter()
                .filter(|flags| **flags & FLAG_RST != 0)
                .count();
            check(
                resets == usize::from(reset) && state(id).is_none(),
                "data, a SYN or a reset did not end the wait as it should",
            )?;
        }
        Ok(())
    })
}
kernel_test_in!("net/tcp/robust", smoke_fin_wait2_without_a_socket_answers);

/// `net.ipv4.tcp_rfc1337`: with 1 a reset does not end TIME-WAIT.
fn smoke_reset_ends_time_wait_unless_rfc1337() -> TestResult {
    const PORT: u16 = 40_308;
    on_fresh_stack("tcp-rob-1337", |peer| {
        let id = time_wait(LOCAL, PORT, peer, 80);
        sysctls::INITIAL.rfc1337.set(1);
        segment(peer, PORT, RCV, FLAG_RST, &[]);
        let kept = state(id) == Some(TcpState::TimeWait);
        sysctls::INITIAL.rfc1337.set(0);
        segment(peer, PORT, RCV, FLAG_RST, &[]);
        check(kept, "tcp_rfc1337 did not keep TIME-WAIT")?;
        check(
            state(id).is_none() && sent().is_empty(),
            "a reset did not end TIME-WAIT in silence",
        )
    })
}
kernel_test_in!("net/tcp/robust", smoke_reset_ends_time_wait_unless_rfc1337);

/// `net.ipv4.tcp_max_tw_buckets`: a connection past it is over at once.
fn smoke_waiting_connections_have_a_limit() -> TestResult {
    const PORT: u16 = 40_309;
    on_fresh_stack("tcp-rob-twmax", |peer| {
        sysctls::INITIAL.max_tw_buckets.set(1);
        let mut ids = [0; 2];
        let grown = counted([Mib::TimeWait, Mib::TimeWaitOverflow], || {
            ids = [PORT, PORT + 1].map(|port| closed(peer, port));
        });
        check(
            grown == [1, 1] && state(ids[0]) == Some(TcpState::FinWait2) && tw::count_in(0) == 1,
            "a connection within the limit does not wait",
        )?;
        check(
            state(ids[1]).is_none()
                && lookup_tcb(ids[1]).is_none()
                && !port_users::any(0, PORT + 1, |_| true),
            "something is left of a connection past the limit",
        )
    })
}
kernel_test_in!("net/tcp/robust", smoke_waiting_connections_have_a_limit);

/// `tcp_fin_time` and `TCP_LINGER2`: how long the wait in FIN-WAIT-2 is. Negative, there
/// is none but a reset; past a minute the socket has the first part of it; and a short one
/// lasts for three and a half retransmission timeouts at least.
fn smoke_linger2_bounds_fin_wait2() -> TestResult {
    const PORT: u16 = 40_311;
    on_fresh_stack("tcp-rob-linger2", |peer| {
        let open = |port, linger2| {
            let id = established(LOCAL, port, peer, 80);
            let _ = tcp_core::setsockopt_int(id, TCP_LINGER2, linger2);
            id
        };
        let over = |id| lookup_tcb(id).is_none() && state(id).is_none();

        // The FIN is acknowledged before the close.
        let id = open(PORT, -1);
        let _ = tcp_core::shutdown(id, Shutdown::Write);
        acknowledge(peer, PORT);
        let grown = counted([Mib::AbortOnLinger], || {
            let _ = close(id);
        });
        check(
            grown == [1] && sent() == [FLAG_RST | FLAG_ACK] && over(id),
            "a close in FIN-WAIT-2 with TCP_LINGER2 < 0 did not reset",
        )?;
        // And after it.
        let id = open(PORT + 1, -1);
        let _ = close(id);
        let _ = drain();
        let grown = counted([Mib::AbortOnData], || {
            segment(peer, PORT + 1, RCV, FLAG_ACK, &[]);
        });
        check(
            grown == [1] && sent() == [FLAG_RST] && over(id),
            "a closed connection waits in spite of TCP_LINGER2 < 0",
        )?;

        let id = open(PORT + 2, 100);
        let _ = close(id);
        acknowledge(peer, PORT + 2);
        check(
            state(id).is_none() && rows(PORT + 2) == [(RowKind::Socket, 5, 2)],
            "the socket does not have what is past a minute",
        )?;
        __with_tcb_mut(id, |t| t.fin_wait2_deadline_cycles = 1);
        tick(id);
        check(
            lookup_tcb(id).is_none()
                && matches!(
                    tw::__of(id),
                    Some((TcpState::FinWait2, RCV, 39_000..=40_100))
                ),
            "the rest of the wait is not without the socket",
        )?;

        let id = open(PORT + 3, 1);
        let _ = close(id);
        let grown = counted([Mib::TimeWaitKilled], || acknowledge(peer, PORT + 3));
        check(
            grown == [1] && matches!(tw::__of(id), Some((TcpState::FinWait2, RCV, 990..=3_600))),
            "a short TCP_LINGER2 does not wait for some timeouts",
        )
    })
}
kernel_test_in!("net/tcp/robust", smoke_linger2_bounds_fin_wait2);

/// Step 7 of `tcp_rcv_state_process`, RFC 1122 §4.2.2.13: data that nobody will read is
/// answered with a reset, after `close` and `shutdown(SHUT_RDWR)`, and past the peer's own
/// FIN.
fn smoke_data_that_nobody_reads_is_reset() -> TestResult {
    const PORT: u16 = 40_321;
    on_fresh_stack("tcp-rob-nodata", |peer| {
        let late = |port, seq, data: &[u8]| {
            let grown = counted([Mib::AbortOnData], || {
                inject(Seg {
                    flags: FLAG_ACK,
                    ack: ISS,
                    payload: data,
                    ..syn(LOCAL, port, peer, 80, seq)
                });
            });
            grown == [1] && sent() == [FLAG_RST]
        };
        let closing = established(LOCAL, PORT, peer, 80);
        let _ = close(closing);
        let _ = drain();
        check(
            late(PORT, RCV, b"late") && lookup_tcb(closing).is_none(),
            "data after close() did not reset the connection",
        )?;

        let shut = established(LOCAL, PORT + 1, peer, 80);
        let _ = tcp_core::shutdown_errno(shut, Shutdown::Both);
        let _ = drain();
        let refused = late(PORT + 1, RCV, b"late");
        let err = recv_errno(shut, &mut [0; 4]);
        tcp_core::release(shut);
        check(
            refused && err == Err(errno::ECONNRESET as i32),
            "data after shutdown(SHUT_RDWR) did not reset the connection",
        )?;

        let ended = established(LOCAL, PORT + 2, peer, 80);
        inject(Seg {
            flags: FLAG_ACK | FLAG_FIN,
            ack: ISS,
            ..syn(LOCAL, PORT + 2, peer, 80, RCV)
        });
        send_owed_ack(ended);
        let _ = drain();
        let refused = late(PORT + 2, RCV, b"more");
        let err = tcp_core::take_sock_error(ended);
        tcp_core::release(ended);
        check(
            refused && err == errno::EPIPE as i32,
            "data past the peer's FIN did not reset the connection",
        )
    })
}
kernel_test_in!("net/tcp/robust", smoke_data_that_nobody_reads_is_reset);

/// `tcp_done` in `tcp_time_wait`: the socket of a connection in TIME-WAIT is TCP_CLOSE,
/// with what is left to read, and closing it leaves TIME-WAIT alone.
fn smoke_socket_in_time_wait_is_closed() -> TestResult {
    const PORT: u16 = 40_331;
    on_fresh_stack("tcp-rob-twsock", |peer| {
        let id = established(LOCAL, PORT, peer, 80);
        let _ = send(id, &[0x33; 1]);
        let _ = tcp_core::shutdown(id, Shutdown::Write);
        inject(Seg {
            flags: FLAG_ACK | FLAG_FIN,
            ack: ISS + 2,
            payload: b"last",
            ..syn(LOCAL, PORT, peer, 80, RCV)
        });
        let _ = drain();
        check(
            state(id) == Some(TcpState::TimeWait) && rows(PORT) == [(RowKind::TimeWait, 6, 3)],
            "the connection is not in TIME-WAIT, or is listed with a socket",
        )?;
        let poll = tcp_core::poll_state(id);
        let shown = tcp_core::tcp_info(id).map(|info| info.state);
        check(
            poll.hup && poll.rdhup && poll.readable && shown == Some(7),
            "its socket is not TCP_CLOSE",
        )?;
        let storage = __with_tcb(id, |t| (t.send_buf.capacity(), t.retx_queue.capacity()));
        check(
            storage == Some((0, 0)),
            "its socket holds what the send side needed",
        )?;
        let mut buf = [0; 8];
        let read = [recv_errno(id, &mut buf), recv_errno(id, &mut [0; 8])];
        check(
            read == [Ok(4), Ok(0)] && buf[..4] == *b"last",
            "what had arrived cannot be read any more",
        )?;
        let _ = close(id);
        check(
            lookup_tcb(id).is_none() && sent().is_empty() && state(id) == Some(TcpState::TimeWait),
            "close() did not leave TIME-WAIT alone",
        )
    })
}
kernel_test_in!("net/tcp/robust", smoke_socket_in_time_wait_is_closed);

/// An application that shut down its side in CLOSE-WAIT reads what it had not read yet,
/// also when the last ACK has come.
fn smoke_last_ack_keeps_what_is_unread() -> TestResult {
    const PORT: u16 = 40_333;
    on_fresh_stack("tcp-rob-lastack", |peer| {
        let id = established(LOCAL, PORT, peer, 80);
        inject(Seg {
            flags: FLAG_ACK | FLAG_FIN,
            ack: ISS,
            payload: b"tail",
            ..syn(LOCAL, PORT, peer, 80, RCV)
        });
        let _ = tcp_core::shutdown(id, Shutdown::Write);
        segment(peer, PORT, RCV + 5, FLAG_ACK, &[]);
        let gone = lookup_tcb(id).is_none();
        let mut buf = [0; 8];
        let read = [recv_errno(id, &mut buf), recv_errno(id, &mut [0; 8])];
        let err = tcp_core::take_sock_error(id);
        tcp_core::release(id);
        check(gone, "setup: the last ACK did not end the connection")?;
        check(
            read == [Ok(4), Ok(0)] && buf[..4] == *b"tail" && err == 0,
            "the end of the connection took unread data with it",
        )
    })
}
kernel_test_in!("net/tcp/robust", smoke_last_ack_keeps_what_is_unread);

/// `tcp_twsk_unique`: a connect gets the ends of a connection in TIME-WAIT if the two can
/// be told apart by timestamps. For a port that was bound that is enough; a port that the
/// kernel picks goes by `net.ipv4.tcp_tw_reuse` and `tcp_tw_reuse_delay`. The new
/// connection numbers from past the old one, echoes its timestamp, offers a window of whole
/// segments with timestamps (`tcp_connect_init`), and takes no SYN with an older one.
fn smoke_connect_reuses_time_wait() -> TestResult {
    const PORT: u16 = 41_341;
    const IN_USE: Result<u32, i32> = Err(errno::EADDRNOTAVAIL as i32);
    on_fresh_stack("tcp-rob-twreuse", |peer| {
        let connect = |local_port, picks: u16| {
            let options = ConnectOptions {
                local_port,
                port_range: u32::from(picks) | (u32::from(picks) << 16),
                // A window that the field has room for.
                rcvbuf: Some(65_536),
                ..Default::default()
            };
            tcp_core::connect_start_in(0, peer, 80, options)
        };
        let old = time_wait(LOCAL, PORT, peer, 80);
        check(
            connect(PORT, 0) == IN_USE,
            "a connection without timestamps gave its port away",
        )?;
        tw::__stamp(old, 5_000);
        let _ = drain();
        let mut new = IN_USE;
        let grown = counted([Mib::TimeWaitRecycled], || new = connect(PORT, 0));
        check(
            grown == [1] && new.is_ok() && state(old).is_none(),
            "a bound port in TIME-WAIT was not reused",
        )?;
        let frames = drain();
        let sent = tcp_frames(&frames).first().map(|f| {
            let end = TCP_OFF + usize::from(f[TCP_OFF + 12] >> 4) * 4;
            let options = ParsedOptions::parse(&f[TCP_OFF + 20..end]);
            let echo = options.timestamps.map(|(_, tsecr)| tsecr);
            let window = u16::from_be_bytes([f[TCP_OFF + 14], f[TCP_OFF + 15]]);
            (frame_flags(f), frame_seq_ack(f).0, echo, window % 1_448)
        });
        check(
            sent == Some((FLAG_SYN, ISS + 65_537, Some(5_000), 0)),
            "the new connection does not begin where the old one ended",
        )?;
        let new = new.map_err(|_| "setup: no connection")?;
        let cross = |tsval| {
            inject(Seg {
                options: ts_option(tsval, 0),
                ..syn(LOCAL, PORT, peer, 80, 9_000)
            });
            __with_tcb(new, |t| t.state)
        };
        check(
            cross(4_999) == Some(TcpState::SynSent) && cross(5_000) == Some(TcpState::SynReceived),
            "a SYN from before the old connection's end opened the new one",
        )?;

        let waited = |port, ms| {
            let id = time_wait(LOCAL, port, peer, 80);
            tw::__stamp(id, 5_000);
            tw::__age(id, ms)
        };
        check(
            waited(PORT + 1, 2_000) && waited(PORT + 2, 0),
            "setup: TIME-WAIT was over early",
        )?;
        check(
            connect(0, PORT + 1) == IN_USE,
            "tcp_tw_reuse 2 reused a port that is not on the loopback device",
        )?;
        sysctls::INITIAL.tw_reuse.set(1);
        check(
            connect(0, PORT + 1).is_ok() && connect(0, PORT + 2) == IN_USE,
            "tcp_tw_reuse 1 does not go by the time that was waited",
        )
    })
}
kernel_test_in!("net/tcp/robust", smoke_connect_reuses_time_wait);

/// `connections_from` lists each connection once, those that wait after the others and in
/// pieces too.
fn smoke_waiting_connections_are_listed_once() -> TestResult {
    const PORT: u16 = 40_400;
    const COUNT: u16 = 100;
    on_fresh_stack("tcp-rob-twlist", |peer| {
        let _ = established(LOCAL, PORT, peer, 80);
        for port in PORT + 1..PORT + COUNT {
            let _ = time_wait(LOCAL, port, peer, 80);
        }
        let mut ports = Vec::new();
        let mut place = TcbPlace::default();
        while let Some(entries) = tcp_core::connections_from(0, false, place) {
            for (at, row) in entries {
                place = at;
                ports.extend(row.map(|row| row.local_port));
            }
        }
        ports.sort_unstable();
        check(
            ports.iter().copied().eq(PORT..PORT + COUNT),
            "a connection is listed twice, or not at all",
        )
    })
}
kernel_test_in!("net/tcp/robust", smoke_waiting_connections_are_listed_once);
