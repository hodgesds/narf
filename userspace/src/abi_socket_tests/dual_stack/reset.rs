// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/tcp_input.c (tcp_reset), net/ipv4/tcp.c
// (__tcp_close, tcp_disconnect, tcp_recvmsg_locked, tcp_poll),
// net/core/stream.c (sk_stream_error), net/ipv4/inet_connection_sock.c
// (inet_csk_listen_stop) of v7.4.
// Linux kernel credits: see LICENSES.md.

//! A TCP connection within the host that one end resets: what the other end is told.

use super::*;

const ECONNRESET: i64 = -104;
pub(super) const EPIPE: i64 = -32;
pub(super) const SHUT_RD: u64 = 0;
pub(super) const SHUT_WR: u64 = 1;
pub(super) const POLLIN: u16 = 0x1;
pub(super) const POLLOUT: u16 = 0x4;
pub(super) const POLLERR: u16 = 0x8;
pub(super) const POLLHUP: u16 = 0x10;
pub(super) const POLLRDHUP: u16 = 0x2000;

/// The addresses of both families.
pub(super) const LOOPS: [At; 2] = [At::Inet(LOOP4), At::Inet6(LOOP6)];

pub(super) fn send(fd: u64, data: &[u8]) -> Option<i64> {
    const MSG_NOSIGNAL: u64 = 0x4000;
    let args = a3(fd, data.as_ptr() as u64, data.len() as u64, MSG_NOSIGNAL);
    call(Syscall::SocketSend.raw(), args)
}

pub(super) fn recv(fd: u64) -> Option<i64> {
    sockopt_recv_nb(fd, &mut [0u8; 16])
}

pub(super) fn shutdown(fd: u64, how: u64) -> bool {
    call(Syscall::SocketShutdown.raw(), a1(fd, how)) == Some(0)
}

/// What SO_ERROR reads.
pub(super) fn pending(fd: u64) -> Result<i32, &'static str> {
    const SO_ERROR: u64 = 4;
    sockopt_get_int(fd, SOL_SOCKET, SO_ERROR)
}

pub(super) fn events(fd: u64) -> Result<u16, &'static str> {
    let wanted = POLLIN | POLLOUT | POLLRDHUP;
    let mut pfd = [0u8; 8];
    pfd[..4].copy_from_slice(&(fd as i32).to_ne_bytes());
    pfd[4..6].copy_from_slice(&wanted.to_ne_bytes());
    match call(Syscall::Poll.raw(), a2(pfd.as_mut_ptr() as u64, 1, 0)) {
        Some(0 | 1) => Ok(u16::from_ne_bytes([pfd[6], pfd[7]])),
        _ => Err("poll failed"),
    }
}

/// SO_LINGER with 0 seconds: close(2) resets the connection.
fn aborts_on_close(fd: u64) -> Result<(), &'static str> {
    const SO_LINGER: u64 = 13;
    let mut linger = [0u8; 8];
    linger[..4].copy_from_slice(&1i32.to_ne_bytes());
    match sockopt_set(fd, SOL_SOCKET, SO_LINGER, &linger)? {
        0 => Ok(()),
        _ => Err("SO_LINGER was refused"),
    }
}

/// A listener at `at` and `port`, and a client that is connected to it.
pub(super) fn connected(at: At, port: u16) -> Result<(u64, u64), &'static str> {
    let listener = listening(at, port)?;
    let client = socket_for(at, SOCK_STREAM)?;
    match connect_at(client, at, port) {
        Some(0) => Ok((listener, client)),
        _ => Err("connect within the host failed"),
    }
}

/// Both ends of a connection to `at` and `port`: the client and the other one.
pub(super) fn ends(at: At, port: u16) -> Result<(u64, u64), &'static str> {
    let (listener, client) = connected(at, port)?;
    let (conn, _) = accept(listener)?;
    sockopt_close(&[listener]);
    Ok((client, conn))
}

/// What makes an end of a connection reset it.
#[derive(Clone, Copy)]
enum Reset {
    /// close(2) with data that was not read.
    Unread,
    /// close(2) with an SO_LINGER of 0 seconds.
    Linger,
    /// connect(2) to AF_UNSPEC.
    Disconnect,
}

impl Reset {
    const ALL: [Self; 3] = [Self::Unread, Self::Linger, Self::Disconnect];

    /// `conn` resets its connection with `client`, and is closed.
    fn by(self, conn: u64, client: u64) -> Result<(), &'static str> {
        match self {
            Self::Unread if send(client, b"unread") != Some(6) => return Err("send failed"),
            Self::Unread => {}
            Self::Linger => aborts_on_close(conn)?,
            Self::Disconnect if connect_to(conn, &[0u8; 16]) != Some(0) => {
                return Err("connect to AF_UNSPEC failed");
            }
            Self::Disconnect => {}
        }
        sockopt_close(&[conn]);
        Ok(())
    }
}

/// `tcp_reset`: the other end reads what came before the reset, then ECONNRESET, once,
/// and then the end of the stream. Whichever call is first gets the error, or
/// SO_ERROR, and until then there is EPOLLERR.
fn smoke_abi_tcp_reset_within_the_host() -> TestResult {
    const PORT: u16 = 46_380;
    with_setup(|| {
        for at in LOOPS {
            let mut ports = PORT..;
            let mut next = |how: Reset, last: &[u8]| -> Result<u64, &'static str> {
                let (client, conn) = ends(at, ports.next().unwrap_or(PORT))?;
                if !last.is_empty() && send(conn, last) != Some(last.len() as i64) {
                    return Err("send failed");
                }
                how.by(conn, client)?;
                Ok(client)
            };
            for how in Reset::ALL {
                let client = next(how, b"last")?;
                let over = POLLIN | POLLOUT | POLLRDHUP | POLLHUP;
                if events(client)? != over | POLLERR {
                    return Err("poll does not show a reset");
                }
                if recv(client) != Some(4) {
                    return Err("a reset took the data before it");
                }
                if recv(client) != Some(ECONNRESET) || recv(client) != Some(0) {
                    return Err("a reset is not read once, before the end of the stream");
                }
                if events(client)? != over || send(client, b"x") != Some(EPIPE) {
                    return Err("a reset is not over once it has been read");
                }
                sockopt_close(&[client]);

                let client = next(how, b"")?;
                if (pending(client)?, pending(client)?) != (104, 0) || recv(client) != Some(0) {
                    return Err("SO_ERROR does not take the reset");
                }
                sockopt_close(&[client]);

                let client = next(how, b"")?;
                if send(client, b"x") != Some(ECONNRESET) || send(client, b"x") != Some(EPIPE) {
                    return Err("a send does not take the reset");
                }
                sockopt_close(&[client]);

                for io in [Syscall::Read, Syscall::Write] {
                    let client = next(how, b"")?;
                    let mut buf = [0u8; 4];
                    let args = a2(client, buf.as_mut_ptr() as u64, 4);
                    if call(io.raw(), args) != Some(ECONNRESET) {
                        return Err("read or write has another error than ECONNRESET");
                    }
                    sockopt_close(&[client]);
                }
            }
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/tcp-reset", smoke_abi_tcp_reset_within_the_host);

/// `tcp_reset` in TCP_CLOSE_WAIT: the stream has ended already, and the error is EPIPE.
/// Once both ends have sent a FIN there is no reset.
fn smoke_abi_tcp_reset_after_fin_within_the_host() -> TestResult {
    const PORT: u16 = 46_400;
    with_setup(|| {
        for at in LOOPS {
            let (client, conn) = ends(at, PORT)?;
            if !shutdown(conn, SHUT_WR) || recv(client) != Some(0) {
                return Err("a FIN is not the end of the stream");
            }
            Reset::Unread.by(conn, client)?;
            if recv(client) != Some(0) || events(client)? & POLLERR == 0 {
                return Err("a reset after a FIN is read, or poll does not show it");
            }
            if (pending(client)?, pending(client)?) != (32, 0) {
                return Err("a reset after a FIN is not EPIPE");
            }
            sockopt_close(&[client]);

            let (client, conn) = ends(at, PORT + 1)?;
            if send(client, b"unread") != Some(6)
                || !shutdown(conn, SHUT_WR)
                || !shutdown(client, SHUT_WR)
            {
                return Err("send or shutdown failed");
            }
            sockopt_close(&[conn]);
            if pending(client)? != 0 || recv(client) != Some(0) {
                return Err("a connection that both ends have ended was reset");
            }
            sockopt_close(&[client]);
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/tcp-reset",
    smoke_abi_tcp_reset_after_fin_within_the_host
);

/// `inet_csk_listen_stop`: a listener that is closed or shut down resets the connections
/// that were not accepted. accept(2) returns one that its client has reset.
fn smoke_abi_tcp_reset_before_accept() -> TestResult {
    const PORT: u16 = 46_402;
    with_setup(|| {
        for at in LOOPS {
            let (listener, client) = connected(at, PORT)?;
            sockopt_close(&[listener]);
            if recv(client) != Some(ECONNRESET) {
                return Err("a listener that is closed does not reset its connections");
            }
            sockopt_close(&[client]);

            let (listener, client) = connected(at, PORT + 1)?;
            if !shutdown(listener, SHUT_RD) || recv(client) != Some(ECONNRESET) {
                return Err("a listener that is shut down does not reset its connections");
            }
            sockopt_close(&[client, listener]);

            let (listener, client) = connected(at, PORT + 2)?;
            aborts_on_close(client)?;
            sockopt_close(&[client]);
            let (conn, _) = accept(listener)?;
            if recv(conn) != Some(ECONNRESET) || recv(conn) != Some(0) {
                return Err("a reset before accept is lost");
            }
            sockopt_close(&[conn, listener]);
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/tcp-reset", smoke_abi_tcp_reset_before_accept);

/// `tcp_sendmsg_locked`, `tcp_reset` in TCP_CLOSE_WAIT: the first send to an end that has
/// closed the connection succeeds, and the reset that it brings is an EPIPE. Then there is
/// no peer any more (`inet_getname`), and neither is there after a reset by the other end
/// or once both have sent a FIN.
fn smoke_abi_tcp_send_to_a_closed_end() -> TestResult {
    const PORT: u16 = 46_410;
    with_setup(|| {
        for at in LOOPS {
            let family = match at {
                At::Inet(_) => AF_INET,
                _ => AF_INET6,
            };
            let has_peer = |fd| name(fd, true).is_ok_and(|(found, ..)| found == family);
            let (client, conn) = ends(at, PORT)?;
            sockopt_close(&[conn]);
            if send(client, b"") != Some(0) || events(client)? & POLLERR != 0 || !has_peer(client) {
                return Err("an end that the other one has closed is not in TCP_CLOSE_WAIT");
            }
            if send(client, b"late") != Some(4) || events(client)? & POLLERR == 0 {
                return Err("the first send to a closed end did not bring a reset");
            }
            if has_peer(client) || recv(client) != Some(0) || pending(client)? != 32 {
                return Err("the reset of a send is not an EPIPE");
            }
            if send(client, b"later") != Some(EPIPE) {
                return Err("a send after the reset is not EPIPE");
            }
            sockopt_close(&[client]);

            let (client, conn) = ends(at, PORT + 1)?;
            Reset::Linger.by(conn, client)?;
            let after_reset = has_peer(client);
            sockopt_close(&[client]);
            let (client, conn) = ends(at, PORT + 2)?;
            let ended = shutdown(client, SHUT_WR) && has_peer(client) && shutdown(conn, SHUT_WR);
            if after_reset || !ended || has_peer(client) || has_peer(conn) {
                return Err("a connection that is over has a peer");
            }
            sockopt_close(&[client, conn]);
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/tcp-reset", smoke_abi_tcp_send_to_a_closed_end);

/// `tcp_shutdown`, `tcp_poll`, `tcp_recvmsg_locked`: SHUT_RD of one end is not told to the
/// other, which goes on sending. What has come is read before the end of the stream. When
/// the end that reads no more has sent its FIN too, data for it brings a reset.
fn smoke_abi_tcp_send_after_shut_rd_within_the_host() -> TestResult {
    const PORT: u16 = 46_440;
    with_setup(|| {
        for at in LOOPS {
            for fin_first in [false, true] {
                let (client, conn) = ends(at, PORT + u16::from(fin_first))?;
                if send(client, b"one") != Some(3) || !shutdown(conn, SHUT_RD) {
                    return Err("send or shutdown failed");
                }
                if events(client)? != POLLOUT || send(client, b"two!") != Some(4) {
                    return Err("SHUT_RD of the other end is told to a sender");
                }
                if events(conn)? != POLLIN | POLLOUT | POLLRDHUP {
                    return Err("poll does not show SHUT_RD");
                }
                if recv(conn) != Some(7) || recv(conn) != Some(0) {
                    return Err("SHUT_RD is not the end of the stream after what is queued");
                }
                if send(client, b"three") != Some(5) || recv(conn) != Some(5) {
                    return Err("data after SHUT_RD is lost");
                }
                if send(conn, b"back") != Some(4) || recv(client) != Some(4) {
                    return Err("an end that has done SHUT_RD cannot send");
                }
                sockopt_close(&[client, conn]);

                let (client, conn) = ends(at, PORT + 2 + u16::from(fin_first))?;
                let order = match fin_first {
                    true => [SHUT_WR, SHUT_RD],
                    false => [SHUT_RD, SHUT_WR],
                };
                if !order.into_iter().all(|how| shutdown(conn, how)) {
                    return Err("shutdown failed");
                }
                if send(client, b"late") != Some(4) || pending(client)? != 32 {
                    return Err("data after both ways were shut down brings no reset");
                }
                sockopt_close(&[client, conn]);
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/tcp-reset",
    smoke_abi_tcp_send_after_shut_rd_within_the_host
);

/// `tcp_conn_request`: a connection within the host that finds the accept queue full
/// counts as an overflow and as a drop of its listener.
fn smoke_abi_tcp_full_queue_within_the_host_is_counted() -> TestResult {
    use narf_net::tcp::mib::{get, Mib};
    const PORT: u16 = 46_420;
    with_setup(|| {
        for at in LOOPS {
            let listener = bound(at, SOCK_STREAM, PORT)?;
            if call(Syscall::SocketListen.raw(), a1(listener, 0)) != Some(0) {
                return Err("listen failed");
            }
            let counts = || [Mib::ListenOverflows, Mib::ListenDrops].map(|counter| get(0, counter));
            let (first, second) = (socket_for(at, SOCK_STREAM)?, socket_for(at, SOCK_STREAM)?);
            let before = counts();
            if connect_at(first, at, PORT) != Some(0) || counts() != before {
                return Err("the one connection that has room was not taken");
            }
            if connect_at(second, at, PORT) == Some(0) || counts() != before.map(|n| n + 1) {
                return Err("a full accept queue is not counted");
            }
            sockopt_close(&[first, second, listener]);
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/tcp-reset",
    smoke_abi_tcp_full_queue_within_the_host_is_counted
);

/// `tcp_disconnect`: a socket that lets go of its connection has an ECONNRESET itself,
/// which the first call takes, or the next connect. One without a connection, or whose
/// connection was over, has none.
fn smoke_abi_tcp_disconnect_is_an_error_of_its_own() -> TestResult {
    const PORT: u16 = 46_430;
    const ENOTCONN: i64 = -107;
    let unspec = [0u8; 16];
    with_setup(|| {
        for at in LOOPS {
            let listener = listening(at, PORT)?;
            let client = socket_for(at, SOCK_STREAM)?;
            let mut conns = Vec::new();
            let mut let_go = || -> Result<(), &'static str> {
                if connect_at(client, at, PORT) != Some(0) || pending(client)? != 0 {
                    return Err("connect failed, or kept the error of before");
                }
                conns.push(accept(listener)?.0);
                match connect_to(client, &unspec) {
                    Some(0) if events(client)? & POLLERR != 0 => Ok(()),
                    _ => Err("connect to AF_UNSPEC left no error"),
                }
            };
            let_go()?;
            if (pending(client)?, pending(client)?) != (104, 0) {
                return Err("SO_ERROR does not take the error of a disconnect");
            }
            let_go()?;
            if (recv(client), recv(client)) != (Some(ECONNRESET), Some(ENOTCONN)) {
                return Err("a receive does not take the error of a disconnect");
            }
            let_go()?;
            if (send(client, b"x"), send(client, b"x")) != (Some(ECONNRESET), Some(EPIPE)) {
                return Err("a send does not take the error of a disconnect");
            }
            let_go()?;
            let_go()?;
            let _ = pending(client)?;
            if connect_to(client, &unspec) != Some(0) || pending(client)? != 0 {
                return Err("a disconnect without a connection is an error");
            }
            sockopt_close(&[client, listener]);
            sockopt_close(&conns);
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/tcp-reset",
    smoke_abi_tcp_disconnect_is_an_error_of_its_own
);
