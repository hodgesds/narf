// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/tcp.c (tcp_poll, do_tcp_getsockopt, tcp_get_info),
// net/ipv4/tcp_output.c (tcp_sync_mss, tcp_bound_to_half_wnd, tcp_connect_init) of v7.4.
// Linux kernel credits: see LICENSES.md.

//! What a TCP connection within the host shows of itself, where a connection with another
//! host has segments to go by.

use super::reset::{
    ends, events, send, shutdown, LOOPS, POLLERR, POLLHUP, POLLIN, POLLOUT, POLLRDHUP, SHUT_WR,
};
use super::*;

/// `tcp_poll`: EPOLLHUP is for an end that is shut down both ways, or whose connection is
/// over. The FIN of the other end, by shutdown(2) or close(2), is only one of the ways.
fn smoke_abi_tcp_hangup_is_of_both_ways() -> TestResult {
    const PORT: u16 = 46_460;
    const SHUT_RDWR: u64 = 2;
    const ENDED: u16 = POLLIN | POLLOUT | POLLRDHUP;
    with_setup(|| {
        for at in LOOPS {
            let (client, conn) = ends(at, PORT)?;
            if !shutdown(conn, SHUT_RDWR) {
                return Err("shutdown failed");
            }
            if events(conn)? != ENDED | POLLHUP {
                return Err("an end that is shut down both ways does not hang up");
            }
            if events(client)? != ENDED {
                return Err("a FIN is a hangup");
            }
            if !shutdown(client, SHUT_WR) || events(client)? != ENDED | POLLHUP {
                return Err("the FINs of both ends are no hangup");
            }
            sockopt_close(&[client, conn]);

            let (client, conn) = ends(at, PORT + 1)?;
            sockopt_close(&[conn]);
            if events(client)? != ENDED {
                return Err("a close of the other end is a hangup");
            }
            if send(client, b"late") != Some(4) || events(client)? != ENDED | POLLHUP | POLLERR {
                return Err("the reset of a closed end is no hangup");
            }
            sockopt_close(&[client]);
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/tcp-within-host",
    smoke_abi_tcp_hangup_is_of_both_ways
);

/// `mss_cache` of both ends goes by what each of them has announced and by half of the
/// window, `advmss` by what the end itself has; both without the 12 bytes of timestamps.
fn smoke_abi_tcp_maxseg_within_the_host() -> TestResult {
    const PORT: u16 = 46_464;
    const TCP_MAXSEG: u64 = 2;
    const TCP_INFO: u64 = 11;
    const WINDOW: i32 = 65_536;
    let shown = |fd: u64| -> Result<[u32; 3], &'static str> {
        let read = sockopt_get_int(fd, IPPROTO_TCP, TCP_MAXSEG)? as u32;
        let mut info = [0u8; 104];
        if sockopt_get(fd, IPPROTO_TCP, TCP_INFO, &mut info)? != (0, 104) {
            return Err("TCP_INFO failed");
        }
        let at =
            |at: usize| u32::from_ne_bytes([info[at], info[at + 1], info[at + 2], info[at + 3]]);
        // `tcpi_snd_mss`, `tcpi_advmss`.
        Ok([read, at(16), at(84)])
    };
    with_setup(|| {
        for (at, of_lo) in [(LOOPS[0], 65_483), (LOOPS[1], 65_464)] {
            for (ours, theirs) in [(0, 0), (1000, 0), (0, 900), (1000, 900)] {
                let listener = bound(at, SOCK_STREAM, PORT)?;
                let client = socket_for(at, SOCK_STREAM)?;
                for (fd, own) in [(client, ours), (listener, theirs)] {
                    // The window is half of what SO_RCVBUF doubles.
                    if sockopt_set_int(fd, SOL_SOCKET, so::SO_RCVBUF, WINDOW)? != 0 {
                        return Err("SO_RCVBUF was refused");
                    }
                    if own != 0 && sockopt_set_int(fd, IPPROTO_TCP, TCP_MAXSEG, own)? != 0 {
                        return Err("TCP_MAXSEG was refused");
                    }
                }
                if call(Syscall::SocketListen.raw(), a1(listener, 1)) != Some(0)
                    || connect_at(client, at, PORT) != Some(0)
                {
                    return Err("connect within the host failed");
                }
                let (conn, _) = accept(listener)?;
                let announced = [ours, theirs].map(|own| match own {
                    0 => of_lo,
                    own => own as u32 - 12,
                });
                let mss = announced[0].min(announced[1]).min(WINDOW as u32 / 2);
                if shown(client)? != [mss, mss, announced[0]] {
                    return Err("the end that connects shows another MSS");
                }
                if shown(conn)? != [mss, mss, announced[1]] {
                    return Err("the end that was accepted shows another MSS");
                }
                sockopt_close(&[client, conn, listener]);
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/tcp-within-host",
    smoke_abi_tcp_maxseg_within_the_host
);

/// `mss_cache` is as the connection left it once that is over, by the FINs of both ends or
/// by connect(2) to AF_UNSPEC. What the socket has set itself goes first then.
fn smoke_abi_tcp_maxseg_outlives_the_connection() -> TestResult {
    const PORT: u16 = 46_466;
    const TCP_MAXSEG: u64 = 2;
    let shown = |fd: u64| sockopt_get_int(fd, IPPROTO_TCP, TCP_MAXSEG);
    with_setup(|| {
        for at in LOOPS {
            let (client, conn) = ends(at, PORT)?;
            let mss = shown(client)?;
            if mss <= 536 || shown(conn)? != mss {
                return Err("the ends of a connection do not show its MSS");
            }
            let own = |value: i32| sockopt_set_int(client, IPPROTO_TCP, TCP_MAXSEG, value);
            if own(1000)? != 0 || shown(client)? != mss {
                return Err("TCP_MAXSEG counts for a connection that is open");
            }
            if !shutdown(client, SHUT_WR) || !shutdown(conn, SHUT_WR) {
                return Err("shutdown failed");
            }
            if (shown(client)?, shown(conn)?) != (1000, mss) {
                return Err("a connection that is over shows another MSS");
            }
            if connect_to(client, &[0u8; 16]) != Some(0) {
                return Err("connect to AF_UNSPEC failed");
            }
            if shown(client)? != 1000 || own(0)? != 0 || shown(client)? != mss {
                return Err("a socket that let its connection go shows another MSS");
            }
            sockopt_close(&[client, conn]);
        }
        let fresh = socket_for(LOOPS[0], SOCK_STREAM)?;
        if shown(fresh)? != 536 {
            return Err("a socket that was never connected does not show TCP_MSS_DEFAULT");
        }
        sockopt_close(&[fresh]);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/tcp-within-host",
    smoke_abi_tcp_maxseg_outlives_the_connection
);
