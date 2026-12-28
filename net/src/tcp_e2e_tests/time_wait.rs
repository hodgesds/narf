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
    let counts = || [get(0, Mib::TimeWaited), get(0, Mib::TimeWaitOverflow)];
    let (kept, before) = (INITIAL.tw_count.load(Ordering::Relaxed), counts());
    INITIAL.max_tw_buckets.set(i64::from(kept) + 1);
    // Both ends go to TIME-WAIT, and there is room for one.
    close(c.client).map_err(|_| "client close failed")?;
    close(c.server).map_err(|_| "server close failed")?;
    settle();
    for id in [c.client, c.server] {
        if let Some(arc) = lookup_tcb(id) {
            tick_retransmit(&arc);
        }
    }
    let left = [c.client, c.server].map(state_of);
    let after = counts();
    if left.into_iter().flatten().collect::<Vec<_>>() != [TcpState::TimeWait] {
        return Err("tcp_max_tw_buckets does not bound the connections in TIME-WAIT");
    }
    if after != before.map(|n| n + 1) {
        return Err("TW or TCPTimeWaitOverflow is not counted");
    }
    expire_time_wait();
    if INITIAL.tw_count.load(Ordering::Relaxed) != kept {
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
    if lookup_tcb(c.client).is_some() {
        return Err("TIME-WAIT did not end");
    }
    let mut b = [0u8; 4];
    let read = [(); 2].map(|()| recv_errno(c.client, &mut b));
    tcp_core::release(c.client);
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
