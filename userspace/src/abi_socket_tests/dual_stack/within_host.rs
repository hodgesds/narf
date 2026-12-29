// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/tcp.c (tcp_poll) of v7.4.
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
