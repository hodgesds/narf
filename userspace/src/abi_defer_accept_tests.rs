// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/tcp_minisocks.c (tcp_check_req),
// net/ipv4/inet_connection_sock.c (reqsk_timer_handler, inet_csk_listen_stop),
// net/ipv4/tcp.c (tcp_get_info).
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — what a TCP listener says of its connections from
//! within the host before accept(2), and `TCP_DEFER_ACCEPT` for those.

use alloc::vec::Vec;

use narf_filesystem::procfs::net::TcpRow;
use narf_scheduler::narf_time::monotonic_ns;

use crate::abi_test_support::*;

const AF_INET: u64 = 2;
const AF_INET6: u64 = 10;
/// `SOCK_STREAM | SOCK_NONBLOCK`.
const STREAM: u64 = 1 | 0o4000;
const IPPROTO_TCP: u64 = 6;
const TCP_SYNCNT: u64 = 7;
const TCP_DEFER_ACCEPT: u64 = 9;
const TCP_INFO: u64 = 11;
const ECONNRESET_ERR: i64 = -104;
const EALREADY_ERR: i64 = -114;
const EINPROGRESS_ERR: i64 = -115;
const SECOND: u64 = 1_000_000_000;

fn sys(n: Syscall, args: SyscallArgs) -> Option<i64> {
    call(n.raw(), args)
}

fn open(family: u64) -> Result<u64, &'static str> {
    match sys(Syscall::SocketOpen, a2(family, STREAM, 0)) {
        Some(fd) if fd >= 0 => Ok(fd as u64),
        _ => Err("socket() setup failed"),
    }
}

fn close(fd: u64) {
    let _ = sys(Syscall::Close, a0(fd));
}

/// `127.0.0.1` as a `struct sockaddr_in` and `::1` as a `struct sockaddr_in6`.
fn addresses(port: u16) -> [(u64, Vec<u8>); 2] {
    let mut v4 = alloc::vec![0u8; 16];
    v4[..2].copy_from_slice(&(AF_INET as u16).to_ne_bytes());
    v4[2..4].copy_from_slice(&port.to_be_bytes());
    v4[4..8].copy_from_slice(&[127, 0, 0, 1]);
    let mut v6 = alloc::vec![0u8; 28];
    v6[..2].copy_from_slice(&(AF_INET6 as u16).to_ne_bytes());
    v6[2..4].copy_from_slice(&port.to_be_bytes());
    v6[23] = 1;
    [(AF_INET, v4), (AF_INET6, v6)]
}

fn with_name(call: Syscall, fd: u64, addr: &[u8]) -> Option<i64> {
    sys(call, a2(fd, addr.as_ptr() as u64, addr.len() as u64))
}

/// A listener at `addr` that takes `backlog` connections and has `TCP_DEFER_ACCEPT` set
/// to `seconds`.
fn listener(family: u64, addr: &[u8], backlog: u64, seconds: i32) -> Result<u64, &'static str> {
    // No connection of the listener before it holds the port.
    narf_net::tcp::tw::__clear();
    let fd = open(family)?;
    let value = seconds.to_ne_bytes();
    let args = a4(fd, IPPROTO_TCP, TCP_DEFER_ACCEPT, value.as_ptr() as u64, 4);
    if sys(Syscall::SocketSetSockOpt, args) != Some(0)
        || with_name(Syscall::SocketBind, fd, addr) != Some(0)
        || sys(Syscall::SocketListen, a1(fd, backlog)) != Some(0)
    {
        return Err("setsockopt, bind or listen failed");
    }
    Ok(fd)
}

/// A client that is connected to `addr`.
fn client(family: u64, addr: &[u8]) -> Result<u64, &'static str> {
    let fd = open(family)?;
    match with_name(Syscall::SocketConnect, fd, addr) {
        Some(0) => Ok(fd),
        _ => Err("a connection to a listener with TCP_DEFER_ACCEPT was refused"),
    }
}

/// The connection that accept(2) returns, if it returns one.
fn accept(listener: u64) -> Result<Option<u64>, &'static str> {
    match sys(Syscall::SocketAccept4, a3(listener, 0, 0, 0o4000)) {
        Some(fd) if fd >= 0 => Ok(Some(fd as u64)),
        Some(EAGAIN) => Ok(None),
        _ => Err("accept failed"),
    }
}

fn send(fd: u64, data: &[u8]) -> bool {
    let args = a3(fd, data.as_ptr() as u64, data.len() as u64, 0);
    sys(Syscall::SocketSend, args) == Some(data.len() as i64)
}

fn recv(fd: u64, buf: &mut [u8]) -> Option<i64> {
    let args = a3(fd, buf.as_mut_ptr() as u64, buf.len() as u64, 0);
    sys(Syscall::SocketRecv, args)
}

/// Whether accept(2) returns a connection from which exactly `data` can be read.
fn accepts(listener: u64, data: &[u8]) -> Result<bool, &'static str> {
    let Some(fd) = accept(listener)? else {
        return Ok(false);
    };
    let mut buf = [0u8; 16];
    let got = recv(fd, &mut buf);
    close(fd);
    Ok(got == Some(data.len() as i64) && buf.starts_with(data))
}

/// `tcpi_unacked` and `tcpi_sacked`: of a listener, how many connections wait for
/// accept(2), and how many may.
fn waiting(listener: u64) -> Result<(u32, u32), &'static str> {
    let mut info = [0u8; 104];
    let mut len = 104i32.to_ne_bytes();
    let args = a4(
        listener,
        IPPROTO_TCP,
        TCP_INFO,
        info.as_mut_ptr() as u64,
        len.as_mut_ptr() as u64,
    );
    if sys(Syscall::SocketGetSockOpt, args) != Some(0) || info[0] != 10 {
        return Err("TCP_INFO of a listener failed");
    }
    let word = |at: usize| u32::from_ne_bytes([info[at], info[at + 1], info[at + 2], info[at + 3]]);
    Ok((word(24), word(28)))
}

/// Run what is due on this CPU until `done`, for `seconds` at most.
fn wait_until(
    seconds: u64,
    mut done: impl FnMut() -> Result<bool, &'static str>,
) -> Result<bool, &'static str> {
    let end = monotonic_ns() + seconds * SECOND;
    while monotonic_ns() < end {
        let _ = narf_scheduler::poll_one_round();
        if done()? {
            return Ok(true);
        }
        core::hint::spin_loop();
    }
    Ok(false)
}

/// `tcp_check_req`: accept(2) returns a connection when the client has sent data or a FIN,
/// in the order in which that came. Until then it is half-open, and only the client's end
/// is connected.
fn smoke_abi_defer_accept_within_the_host() -> TestResult {
    with_setup(|| {
        for (family, addr) in addresses(31_060) {
            let service = listener(family, &addr, 8, 3)?;
            let first = client(family, &addr)?;
            let second = client(family, &addr)?;
            if accept(service)?.is_some() || waiting(service)? != (0, 8) {
                return Err("accept returned a connection without data");
            }
            if family == AF_INET {
                let rows = crate::socket::tcp4_loopback_snapshot_in(0);
                let half_open = rows.iter().filter(|row| {
                    row.local_port == 31_060
                        && (row.row, row.state_code, row.timer_active, row.inode)
                            == (TcpRow::Request, 3, 1, 0)
                });
                if half_open.count() != 2 {
                    return Err("a connection that waits for data is not listed as half-open");
                }
            }
            if !send(second, b"second") || !send(first, b"1st") || waiting(service)? != (2, 8) {
                return Err("data did not establish the connections");
            }
            if !accepts(service, b"second")? || !accepts(service, b"1st")? {
                return Err("accept does not go by when the data came");
            }
            let silent = client(family, &addr)?;
            if accept(service)?.is_some() {
                return Err("accept returned a connection without data after others");
            }
            close(silent);
            if !accepts(service, b"")? {
                return Err("a FIN did not establish the connection");
            }
            for fd in [first, second, service] {
                close(fd);
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/defer_accept",
    smoke_abi_defer_accept_within_the_host
);

/// `reqsk_timer_handler`: once the time of `TCP_DEFER_ACCEPT` is over the connection is
/// accepted without data.
fn smoke_abi_defer_accept_ends_with_its_time() -> TestResult {
    with_setup(|| {
        let [(family, addr), _] = addresses(31_061);
        let service = listener(family, &addr, 8, 1)?;
        let start = monotonic_ns();
        let silent = client(family, &addr)?;
        let mut accepted = None;
        let came = wait_until(5, || {
            accepted = accept(service)?;
            Ok(accepted.is_some())
        })?;
        let waited = monotonic_ns() - start;
        for fd in accepted.into_iter().chain([silent, service]) {
            close(fd);
        }
        if !came {
            return Err("a connection without data was never accepted");
        }
        if waited < SECOND * 9 / 10 {
            return Err("a connection without data was accepted too early");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/defer_accept",
    smoke_abi_defer_accept_ends_with_its_time
);

/// `tcp_conn_request`: half-open connections count against the backlog. One more has a SYN
/// cookie stand for it, and does not wait for data; without cookies its SYN is dropped, and
/// the client is in SYN_SENT.
fn smoke_abi_defer_accept_has_a_queue() -> TestResult {
    with_setup(|| {
        let set_syncookies = |text: &str| {
            let path = b"/proc/sys/net/ipv4/tcp_syncookies\0";
            let fd = match call_open(path.as_ptr() as u64, 1) {
                Some(fd) if fd >= 0 => fd as u64,
                _ => return false,
            };
            let args = a2(fd, text.as_ptr() as u64, text.len() as u64);
            let written = sys(Syscall::Write, args);
            close(fd);
            written == Some(text.len() as i64)
        };
        let [(family, addr), _] = addresses(31_062);
        let service = listener(family, &addr, 1, 60)?;
        let clients = [client(family, &addr)?, client(family, &addr)?];
        let late = open(family)?;
        if !set_syncookies("0\n") {
            return Err("tcp_syncookies could not be set");
        }
        let dropped = [(); 2].map(|()| with_name(Syscall::SocketConnect, late, &addr));
        let early = accept(service);
        close(late);
        if !set_syncookies("1\n") {
            return Err("tcp_syncookies could not be set back");
        }
        if dropped != [Some(EINPROGRESS_ERR), Some(EALREADY_ERR)] || early?.is_some() {
            return Err("a full queue of half-open connections took another");
        }
        let late = open(family)?;
        if with_name(Syscall::SocketConnect, late, &addr) != Some(0) {
            return Err("a SYN cookie did not take the connection");
        }
        let Some(accepted) = accept(service)? else {
            return Err("a connection by a SYN cookie waited for data");
        };
        for fd in clients.into_iter().chain([late, accepted, service]) {
            close(fd);
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/defer_accept",
    smoke_abi_defer_accept_has_a_queue
);

/// A listener with the backlog 1 whose accept queue is full, and a client that waits for
/// room in it since.
struct Full {
    service: u64,
    /// Of those in the queue.
    before: [u64; 2],
    waits: u64,
}

impl Full {
    fn new(port: u16) -> Result<Self, &'static str> {
        let [(family, addr), _] = addresses(port);
        let service = listener(family, &addr, 1, 1)?;
        // One SYN-ACK is sent again.
        let once = 1i32.to_ne_bytes();
        let args = a4(service, IPPROTO_TCP, TCP_SYNCNT, once.as_ptr() as u64, 4);
        if sys(Syscall::SocketSetSockOpt, args) != Some(0) {
            return Err("TCP_SYNCNT was refused");
        }
        let before = [client(family, &addr)?, client(family, &addr)?];
        if !send(before[0], b"1") {
            return Err("a client could not send");
        }
        let waits = client(family, &addr)?;
        if !send(before[1], b"2") || waiting(service)? != (2, 1) {
            return Err("two connections do not fill the accept queue");
        }
        Ok(Self {
            service,
            before,
            waits,
        })
    }

    /// What a read of the client that waits brings within `seconds`.
    fn ends(&self, seconds: u64) -> Result<Option<i64>, &'static str> {
        let mut ended = Some(EAGAIN);
        let mut buf = [0u8; 4];
        let _ = wait_until(seconds, || {
            ended = recv(self.waits, &mut buf);
            Ok(ended != Some(EAGAIN))
        })?;
        Ok(ended)
    }

    fn close(self) {
        for fd in self.before.into_iter().chain([self.waits, self.service]) {
            close(fd);
        }
    }
}

/// `reqsk_timer_handler`, `syn_ack_recalc`: a connection that finds no room in the accept
/// queue is forgotten after as many timeouts as a SYN-ACK is sent again. A client whose data
/// nobody took is reset then, another one when it sends some.
fn smoke_abi_defer_accept_full_queue_ends() -> TestResult {
    with_setup(|| {
        let (silent, eager) = (Full::new(31_068)?, Full::new(31_069)?);
        if !send(eager.waits, b"data") {
            return Err("a client could not send to a full queue");
        }
        // The second timeout is after three seconds.
        if eager.ends(6)? != Some(ECONNRESET_ERR) {
            return Err("a connection waits for room in the accept queue for ever");
        }
        if silent.ends(1)? != Some(EAGAIN) {
            return Err("a client that sent nothing knows that it was forgotten");
        }
        for service in [silent.service, eager.service] {
            if !accepts(service, b"1")? || !accepts(service, b"2")? || accept(service)?.is_some() {
                return Err("a connection that was forgotten is in the queue");
            }
        }
        if !send(silent.waits, b"data") || silent.ends(2)? != Some(ECONNRESET_ERR) {
            return Err("data for a connection that was forgotten did not reset it");
        }
        silent.close();
        eager.close();
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/defer_accept",
    smoke_abi_defer_accept_full_queue_ends
);

/// `inet_csk_listen_stop`: the client of a half-open connection does not notice that the
/// listener is gone until it sends something. The port is free at once.
fn smoke_abi_defer_accept_outlives_its_listener() -> TestResult {
    with_setup(|| {
        let [(family, addr), _] = addresses(31_063);
        let service = listener(family, &addr, 8, 60)?;
        let client = client(family, &addr)?;
        close(service);
        let mut buf = [0u8; 4];
        if recv(client, &mut buf) != Some(EAGAIN) {
            return Err("the end of the listener ended a half-open connection");
        }
        let next = open(family)?;
        if with_name(Syscall::SocketBind, next, &addr) != Some(0) {
            return Err("a half-open connection held the port of its listener");
        }
        if !send(client, b"data") {
            return Err("the client of a half-open connection could not send");
        }
        let mut ended = Some(EAGAIN);
        let _ = wait_until(2, || {
            ended = recv(client, &mut buf);
            Ok(ended != Some(EAGAIN))
        })?;
        if ended != Some(ECONNRESET_ERR) {
            return Err("data for a listener that is gone did not reset the connection");
        }
        close(next);
        close(client);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/defer_accept",
    smoke_abi_defer_accept_outlives_its_listener
);

/// `tcp_check_req`: a client that resets its half-open connection leaves nothing of it, and
/// accept(2) does not return it.
fn smoke_abi_defer_accept_client_resets() -> TestResult {
    with_setup(|| {
        const SOL_SOCKET: u64 = 1;
        const SO_LINGER: u64 = 13;
        const PORT: u16 = 31_064;
        let [(family, addr), _] = addresses(PORT);
        let service = listener(family, &addr, 8, 60)?;
        let gone = client(family, &addr)?;
        // On, with 0 seconds: close(2) resets the connection.
        let mut linger = [0u8; 8];
        linger[..4].copy_from_slice(&1i32.to_ne_bytes());
        let args = a4(gone, SOL_SOCKET, SO_LINGER, linger.as_ptr() as u64, 8);
        if sys(Syscall::SocketSetSockOpt, args) != Some(0) {
            return Err("SO_LINGER was refused");
        }
        let half_open = || {
            let rows = crate::socket::tcp4_loopback_snapshot_in(0);
            let ours = rows.iter().filter(|row| row.local_port == PORT);
            ours.filter(|row| row.row == TcpRow::Request).count()
        };
        if half_open() != 1 {
            return Err("a connection that waits for data is not listed as half-open");
        }
        close(gone);
        if half_open() != 0 || accept(service)?.is_some() || waiting(service)? != (0, 8) {
            return Err("a half-open connection outlived its reset");
        }
        let next = client(family, &addr)?;
        if !send(next, b"data") || !accepts(service, b"data")? {
            return Err("the listener does not go on after a reset");
        }
        close(next);
        close(service);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/defer_accept",
    smoke_abi_defer_accept_client_resets
);

/// `tcp_check_req`, `listen_overflow`: data does not establish a connection while the accept
/// queue is full. It is established once accept(2) has made room, or with
/// `net.ipv4.tcp_abort_on_overflow` it is reset.
fn smoke_abi_defer_accept_waits_for_room() -> TestResult {
    let abort_on_overflow = &narf_lib::sysctl::tcp::INITIAL.abort_on_overflow;
    let result = with_setup(|| {
        for (abort, [(family, addr), _]) in [(0, addresses(31_065)), (1, addresses(31_066))] {
            abort_on_overflow.set(abort);
            // One more than the backlog may wait.
            let service = listener(family, &addr, 1, 60)?;
            let first = client(family, &addr)?;
            if !send(first, b"1st") {
                return Err("send failed");
            }
            let second = client(family, &addr)?;
            let third = client(family, &addr)?;
            if !send(second, b"2nd") || !send(third, b"3rd") || waiting(service)? != (2, 1) {
                return Err("data established a connection beyond the backlog");
            }
            if !accepts(service, b"1st")? {
                return Err("accept does not go by when the data came");
            }
            let mut buf = [0u8; 4];
            if abort == 0 {
                if waiting(service)? != (2, 1) || recv(third, &mut buf) != Some(EAGAIN) {
                    return Err("room in the queue did not establish the connection");
                }
            } else {
                let mut ended = Some(EAGAIN);
                let _ = wait_until(2, || {
                    ended = recv(third, &mut buf);
                    Ok(ended != Some(EAGAIN))
                })?;
                if waiting(service)? != (1, 1) || ended != Some(ECONNRESET_ERR) {
                    return Err("tcp_abort_on_overflow did not reset the connection");
                }
            }
            if !accepts(service, b"2nd")? || (abort == 0 && !accepts(service, b"3rd")?) {
                return Err("a connection that waited for room is lost");
            }
            for fd in [first, second, third, service] {
                close(fd);
            }
        }
        Ok(())
    });
    abort_on_overflow.set(0);
    result
}
kernel_test_in!(
    "syscall_abi/defer_accept",
    smoke_abi_defer_accept_waits_for_room
);
