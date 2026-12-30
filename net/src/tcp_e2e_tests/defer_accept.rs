// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `TCP_DEFER_ACCEPT` with a real peer: the connection is half-open until data
//! comes, or until the time that the option gives is over.

use super::*;
use crate::tcp::core::{
    connect_start_in, setsockopt_int, ConnectOptions, RowKind, TCP_DEFER_ACCEPT, TCP_SYNCNT,
};
use crate::tcp::mib::{get, Mib};

/// A listener that holds connections back for `secs` seconds, the client that
/// connected to it, and the connection that waits there.
struct Waiting {
    listener: u32,
    client: u32,
    child: u32,
}

/// Connect to a new listener with `TCP_DEFER_ACCEPT` at `secs`, and deliver all
/// that the two send. No time passes from then on but by [`time_out`]: the SYN-ACK
/// timer of a connection that waits is always the next one.
fn wait_for(secs: i32) -> Result<Waiting, &'static str> {
    FFWD.store(false, Ordering::Release);
    let listener = listen(SERVER_IP, SERVER_PORT, 16).map_err(|_| "listen failed")?;
    setsockopt_int(listener, TCP_DEFER_ACCEPT, secs).map_err(|_| "set defer accept failed")?;
    let client = connect(SERVER_IP, SERVER_PORT).map_err(|_| "connect failed")?;
    while deliver_one() {}
    let child = live_ids()
        .into_iter()
        .find(|&id| __with_tcb(id, |t| t.parent_listener) == Some(Some(listener)))
        .ok_or("the listener has no child")?;
    Ok(Waiting {
        listener,
        client,
        child,
    })
}

/// Let the SYN-ACK timer of `id` expire; the flags of what was sent.
fn time_out(id: u32) -> Result<Vec<u8>, &'static str> {
    clear_log();
    let arc = lookup_tcb(id).ok_or("the half-open child is gone")?;
    arc.lock().retx_deadline_cycles = 1;
    tick_retransmit(&arc);
    Ok(wire_log().iter().map(|seg| seg.flags).collect())
}

/// The answer to the SYN-ACK is counted and dropped, and the connection stays one
/// of the listener's half-open ones, also in the listings, until data comes. What
/// `accept` returns has the data and not the option.
fn waits_for_data() -> Result<(), &'static str> {
    reset();
    let before = get(0, Mib::DeferAcceptDrop);
    let Waiting {
        listener,
        client,
        child,
    } = wait_for(3)?;
    let of_child = || __with_tcb(child, |t| (t.state, t.synack_acked, t.rto_count));
    let of_listener = || __with_tcb(listener, |t| (t.syn_queue_len, t.accept_queue.len()));
    if state_of(client) != Some(TcpState::Established) {
        return Err("setup: the client did not connect");
    }
    if of_child() != Some((TcpState::SynReceived, true, 0)) || of_listener() != Some((1, 0)) {
        return Err("a connection without data is not half-open");
    }
    if get(0, Mib::DeferAcceptDrop) != before + 1 {
        return Err("the ACK held back is missing in TCPDeferAcceptDrop");
    }
    let rows = tcp_core::snapshot();
    let row = rows
        .iter()
        .find(|row| row.id == child)
        .ok_or("the half-open child is not listed")?;
    if (row.kind, row.state_code, row.timer_active) != (RowKind::Request, 3, 1)
        || row.listener != Some(listener)
        || row.timer_expires_ns == 0
    {
        return Err("the half-open child is not listed as one");
    }
    if accept(listener) != Ok(None) {
        return Err("accept returned a connection without data");
    }
    send(client, b"x").map_err(|_| "send failed")?;
    while deliver_one() {}
    if of_child() != Some((TcpState::Established, true, 0)) || of_listener() != Some((0, 1)) {
        return Err("data did not complete the handshake");
    }
    let mut buf = [0; 4];
    if accept(listener) != Ok(Some(child)) || recv(child, &mut buf) != Ok(1) || buf[0] != b'x' {
        return Err("accept did not return the connection with its data");
    }
    if __with_tcb(child, |t| t.defer_accept) != Some(0) {
        return Err("the accepted connection has the option of its listener");
    }
    Ok(())
}
fn smoke_tcp_e2e_defer_accept_waits_for_data() -> TestResult {
    finish(waits_for_data())
}
kernel_test_in!("net/tcp_e2e", smoke_tcp_e2e_defer_accept_waits_for_data);

/// A peer that ends its side without data completes the handshake too.
fn a_fin_is_enough() -> Result<(), &'static str> {
    reset();
    let waiting = wait_for(3)?;
    shutdown(waiting.client, Shutdown::Write).map_err(|_| "shutdown failed")?;
    while deliver_one() {}
    if state_of(waiting.child) != Some(TcpState::CloseWait) {
        return Err("a FIN did not complete the handshake");
    }
    if accept(waiting.listener) != Ok(Some(waiting.child)) {
        return Err("accept did not return the connection that the peer closed");
    }
    Ok(())
}
fn smoke_tcp_e2e_defer_accept_takes_a_fin() -> TestResult {
    finish(a_fin_is_enough())
}
kernel_test_in!("net/tcp_e2e", smoke_tcp_e2e_defer_accept_takes_a_fin);

/// Three seconds are two timeouts of the SYN-ACK. Nothing is sent at the first.
/// The second sends the SYN-ACK once more, and the answer to that completes the
/// handshake without data. `TCP_SYNCNT` of the listener does not cut that short.
fn is_released_in_time() -> Result<(), &'static str> {
    reset();
    let Waiting {
        listener, child, ..
    } = wait_for(3)?;
    setsockopt_int(listener, TCP_SYNCNT, 1).map_err(|_| "set syn count failed")?;
    let resent = || __with_tcb(child, |t| (t.state, t.rto_count, t.total_retrans));
    if !time_out(child)?.is_empty() || resent() != Some((TcpState::SynReceived, 1, 0)) {
        return Err("something was sent while the connection waits for data");
    }
    if __with_tcb(listener, |t| (t.syn_queue_len, t.syn_queue_young)) != Some((1, 0)) {
        return Err("a connection that waits is not an old entry of the SYN queue");
    }
    if time_out(child)? != [FLAG_SYN | FLAG_ACK] || resent() != Some((TcpState::SynReceived, 2, 1))
    {
        return Err("the SYN-ACK was not sent once more at the end");
    }
    if accept(listener) != Ok(None) {
        return Err("accept returned the connection before the peer answered");
    }
    while deliver_one() {}
    if accept(listener) != Ok(Some(child)) || state_of(child) != Some(TcpState::Established) {
        return Err("the last answer did not complete the handshake");
    }
    Ok(())
}
fn smoke_tcp_e2e_defer_accept_ends_with_a_synack() -> TestResult {
    finish(is_released_in_time())
}
kernel_test_in!("net/tcp_e2e", smoke_tcp_e2e_defer_accept_ends_with_a_synack);

/// A connecting socket with the option set leaves the last ACK of the handshake
/// to its first data, or to the delayed-ACK timer. The number of its SYNs is its
/// own.
fn the_client_saves_an_ack() -> Result<(), &'static str> {
    reset();
    let listener = listen(SERVER_IP, SERVER_PORT, 16).map_err(|_| "listen failed")?;
    let options = ConnectOptions {
        syn_retries: 2,
        ..Default::default()
    };
    for data in [true, false] {
        clear_log();
        let client =
            connect_start_in(0, SERVER_IP, SERVER_PORT, options).map_err(|_| "connect failed")?;
        setsockopt_int(client, TCP_DEFER_ACCEPT, 1).map_err(|_| "set defer accept failed")?;
        while deliver_one() {}
        let bare_ack = |seg: &Seg| seg.flags == FLAG_ACK && seg.payload_len == 0;
        if state_of(client) != Some(TcpState::Established) || wire_log().iter().any(bare_ack) {
            return Err("the last ACK of the handshake did not wait");
        }
        if __with_tcb(client, |t| t.syn_retries) != Some(2) {
            return Err("TCP_SYNCNT was not installed before the first SYN");
        }
        if data {
            send(client, b"x").map_err(|_| "send failed")?;
        } else {
            let arc = lookup_tcb(client).ok_or("the client is gone")?;
            arc.lock().delayed_ack_deadline_cycles = 1;
            tick_retransmit(&arc);
        }
        while deliver_one() {}
        let Ok(Some(server)) = accept(listener) else {
            return Err("the handshake did not complete");
        };
        for id in [client, server] {
            tcp_core::remove_tcb(id);
        }
    }
    Ok(())
}
fn smoke_tcp_e2e_defer_accept_saves_the_clients_ack() -> TestResult {
    finish(the_client_saves_an_ack())
}
kernel_test_in!(
    "net/tcp_e2e",
    smoke_tcp_e2e_defer_accept_saves_the_clients_ack
);
