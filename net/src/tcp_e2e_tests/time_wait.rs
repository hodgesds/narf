// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/tcp_minisocks.c (tcp_time_wait),
// net/ipv4/inet_timewait_sock.c (inet_twsk_alloc) of v6.17.
// Linux kernel credits: see LICENSES.md.

//! What is left of a connection after its end.

use super::*;
use crate::tcp::mib::{get, Mib};
use narf_lib::sysctl::tcp::INITIAL;

fn limit_ends_connections_at_once() -> Result<(), &'static str> {
    reset();
    let c = open()?;
    settle();
    let counts = || [get(0, Mib::TimeWait), get(0, Mib::TimeWaitOverflow)];
    let before = counts();
    INITIAL.max_tw_buckets.set(1);
    // Both ends go to TIME-WAIT, and there is room for one.
    close(c.client).map_err(|_| "client close failed")?;
    close(c.server).map_err(|_| "server close failed")?;
    settle();
    let left = [c.client, c.server].map(state_of);
    if left.into_iter().flatten().ne([TcpState::TimeWait]) || tw::count_in(0) != 1 {
        return Err("tcp_max_tw_buckets does not bound the connections in TIME-WAIT");
    }
    if counts() != before.map(|n| n + 1) {
        return Err("TW or TCPTimeWaitOverflow is not counted");
    }
    expire_time_wait();
    if tw::count_in(0) != 0 {
        return Err("the end of TIME-WAIT does not free its place");
    }
    Ok(())
}

/// `inet_twsk_alloc`: with `tcp_max_tw_buckets` connections in TIME-WAIT the next one is
/// gone when it is closed, and counted.
fn smoke_tcp_e2e_time_wait_limit() -> TestResult {
    let most = INITIAL.max_tw_buckets.get();
    let result = limit_ends_connections_at_once();
    INITIAL.max_tw_buckets.set(most);
    finish(result)
}
kernel_test_in!("net/tcp_e2e", smoke_tcp_e2e_time_wait_limit);

fn unread_data_stays() -> Result<(), &'static str> {
    reset();
    let c = open()?;
    shutdown_errno(c.client, Shutdown::Write).map_err(|_| "client SHUT_WR failed")?;
    settle();
    expect(send_errno(c.server, b"K"), Ok(1), "server answer")?;
    close(c.server).map_err(|_| "server close failed")?;
    settle();
    if state_of(c.client) != Some(TcpState::TimeWait) {
        return Err("client not in TIME-WAIT");
    }
    expire_time_wait();
    if tw::count_in(0) != 0 {
        return Err("TIME-WAIT did not end");
    }
    let mut b = [0u8; 4];
    let read = [(); 2].map(|()| recv_errno(c.client, &mut b));
    let _ = close(c.client);
    if read != [Ok(1), Ok(0)] || b[0] != b'K' {
        return Err("the end of TIME-WAIT took data that was not read yet");
    }
    Ok(())
}

/// `tcp_time_wait` leaves the socket with what it received, however long TIME-WAIT
/// was over.
fn smoke_tcp_e2e_unread_data_outlives_time_wait() -> TestResult {
    finish(unread_data_stays())
}
kernel_test_in!("net/tcp_e2e", smoke_tcp_e2e_unread_data_outlives_time_wait);

fn segment_size_stays() -> Result<(), &'static str> {
    use crate::tcp::core::{getsockopt_int, setsockopt_int, TCP_MAXSEG};
    reset();
    let c = open()?;
    settle();
    let shown = || getsockopt_int(c.client, TCP_MAXSEG).map_err(|()| "TCP_MAXSEG failed");
    let mss = shown()?;
    if mss <= 536 {
        return Err("the connection has no segment size of its own");
    }
    shutdown_errno(c.client, Shutdown::Write).map_err(|_| "client SHUT_WR failed")?;
    settle();
    close(c.server).map_err(|_| "server close failed")?;
    settle();
    if state_of(c.client) != Some(TcpState::TimeWait) || shown()? != mss {
        return Err("the segment size is another once the connection is over");
    }
    setsockopt_int(c.client, TCP_MAXSEG, 1000).map_err(|_| "TCP_MAXSEG was refused")?;
    if shown()? != 1000 {
        return Err("what was asked for does not go first without a connection");
    }
    let _ = close(c.client);
    Ok(())
}

/// `do_tcp_getsockopt`: `mss_cache` stays after a connection is over.
fn smoke_tcp_e2e_maxseg_outlives_the_connection() -> TestResult {
    finish(segment_size_stays())
}
kernel_test_in!("net/tcp_e2e", smoke_tcp_e2e_maxseg_outlives_the_connection);

fn info_stays_after_a_reset() -> Result<(), &'static str> {
    use crate::tcp::core::{close_linger, tcp_info};
    use crate::tcp::dst::mss_cache;
    use crate::tcp::traffic::info;
    const GONE: &str = "nothing is known of a connection that was reset";
    reset();
    let c = open()?;
    settle();
    expect(send_errno(c.client, b"count"), Ok(5), "client data")?;
    settle();
    let mss = mss_cache(c.client);
    let before = info(c.client).ok_or("a connection has no counts")?;
    close_linger(c.server, true).map_err(|()| "server close failed")?;
    settle();
    let (last, seen) = (tcp_info(c.client).ok_or(GONE)?, info(c.client).ok_or(GONE)?);
    if last.state != 7 || last.unacked != 0 || mss.is_none() || mss_cache(c.client) != mss {
        return Err("a connection that was reset is not closed, or has another segment size");
    }
    if (seen.bytes_sent, seen.data_segs_out) != (5, 1) || seen.segs_in != before.segs_in + 1 {
        return Err("the counts of a connection that was reset are others");
    }
    if seen.delivery_rate != before.delivery_rate || seen.waited_us != before.waited_us {
        return Err("a connection that was reset still waits for something");
    }
    let _ = close(c.client);
    if tcp_info(c.client).is_some() || info(c.client).is_some() {
        return Err("something is known of a connection whose socket is closed");
    }
    Ok(())
}

/// `tcp_get_info`: what a connection counted, and its segment size, stay with the socket when
/// the peer resets it.
fn smoke_tcp_e2e_info_outlives_a_reset() -> TestResult {
    finish(info_stays_after_a_reset())
}
kernel_test_in!("net/tcp_e2e", smoke_tcp_e2e_info_outlives_a_reset);

fn counts_what_passes() -> Result<(), &'static str> {
    use crate::tcp::traffic::info;
    reset();
    let c = open()?;
    settle();
    let rates = [c.client, c.server].map(|id| {
        let seen = info(id)?;
        Some((seen.delivery_rate != 0, seen.is_app_limited))
    });
    if rates != [Some((true, true)), Some((false, true))] {
        return Err("the SYN has no delivery rate, or the SYN-ACK of a listener has one");
    }
    expect(send_errno(c.client, b"count"), Ok(5), "client data")?;
    settle();
    let (Some(client), Some(server)) = (info(c.client), info(c.server)) else {
        return Err("a connection has no counts");
    };
    // The SYN, the ACK of the SYN-ACK and the data. A listener took the SYN and sent the
    // SYN-ACK, which counts for the request.
    if (client.segs_out, client.data_segs_out, client.bytes_sent) != (3, 1, 5) {
        return Err("the sender does not count what it sent");
    }
    if (
        server.data_segs_in,
        server.bytes_received,
        server.bytes_sent,
    ) != (1, 5, 0)
    {
        return Err("the receiver does not count what came in");
    }
    if client.bytes_received != 0 || client.bytes_retrans != 0 || client.min_rtt_us == u32::MAX {
        return Err("the sender counts what did not happen, or has no round trip");
    }
    if client.delivery_rate == 0 || server.waited_us != [0; 3] {
        return Err("the sender has no delivery rate, or the receiver was busy");
    }
    if server.segs_in < 3 || client.segs_in < 2 {
        return Err("segments that came in are missing");
    }
    let _ = (close(c.client), close(c.server));
    Ok(())
}

/// `tcp_get_info`: the segments and bytes that each end of a connection sent and received.
fn smoke_tcp_e2e_info_counts_what_passes() -> TestResult {
    finish(counts_what_passes())
}
kernel_test_in!("net/tcp_e2e", smoke_tcp_e2e_info_counts_what_passes);
