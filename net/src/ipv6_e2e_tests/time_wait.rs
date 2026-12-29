// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! FIN-WAIT-2 and TIME-WAIT without a socket over IPv6.

use super::*;
use crate::pkt_tcp::{FLAG_ACK, FLAG_FIN, FLAG_SYN};
use crate::tcp::core as tcp;
use crate::tcp::state_machine::TcpState;
use crate::tcp::tw;

/// A closed IPv6 connection waits for the peer's FIN without its socket, as an IPv4 one:
/// it is listed in FIN-WAIT-2, answers the FIN, and a new SYN opens the next connection.
fn smoke_v6_closed_connection_waits_without_its_socket() -> TestResult {
    const IFACE: &str = "v6e2e-tw";
    const MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x43];
    const PEER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x99];
    const PREFIX: [u8; 16] = [
        0x20, 0x01, 0x0d, 0xb8, 0, 0x7d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    const PORT: u16 = 51_320;
    const TCP_OFF: usize = ETH_HDR_LEN + IPV6_HDR_LEN;
    let mut local = PREFIX;
    local[15] = 1;
    let mut peer = PREFIX;
    peer[15] = 2;

    reset_v6(IFACE, MAC);
    tcp::__reset_for_test();
    add_onlink_route(IFACE, PREFIX);
    seed_peer(IFACE, peer, PEER_MAC);
    let result = (|| -> Result<(), &'static str> {
        let listener =
            tcp::listen6_in(0, local, TCP6_PORT, 4).map_err(|()| "setup: listen failed")?;
        // What is sent in answer to a segment: flags, sequence and ACK number.
        let answers = |seq, ack, flags| -> Vec<(u8, u32, u32)> {
            let _ = drain_v6();
            let packet = tcp6_packet(peer, local, PORT, seq, ack, flags);
            ipv6_stack::rx_frame(IFACE, &packet);
            let word = |frame: &[u8], at: usize| {
                let bytes = frame.get(TCP_OFF + at..TCP_OFF + at + 4);
                let bytes = bytes.and_then(|bytes| <[u8; 4]>::try_from(bytes).ok());
                bytes.map_or(0, u32::from_be_bytes)
            };
            let sent = drain_v6();
            let of = |frame: &Vec<u8>| {
                let flags = frame.get(TCP_OFF + 13).copied().unwrap_or(0);
                (flags, word(frame, 4), word(frame, 8))
            };
            sent.iter().map(of).collect()
        };
        let [(_, iss, 101)] = answers(100, 0, FLAG_SYN)[..] else {
            return Err("setup: expected one SYN-ACK");
        };
        let _ = answers(101, iss.wrapping_add(1), FLAG_ACK);
        let Ok(Some(id)) = tcp::accept(listener) else {
            return Err("setup: the connection did not open");
        };
        let _ = tcp::close(id);
        let end = iss.wrapping_add(2);
        let silent = answers(101, end, FLAG_ACK).is_empty();
        let listed = |state| {
            let rows = tcp::snapshot6_in(0);
            let row = rows.iter().find(|row| row.remote_port == PORT);
            row.is_some_and(|row| {
                (row.kind, row.state_code, row.remote_addr) == (tcp::RowKind::TimeWait, state, peer)
            })
        };
        if !silent || tcp::lookup_tcb(id).is_some() || !listed(5) {
            return Err("a closed connection in FIN-WAIT-2 has its socket still");
        }
        if answers(101, end, FLAG_ACK | FLAG_FIN) != [(FLAG_ACK, end, 102)] || !listed(6) {
            return Err("the peer's FIN did not lead to TIME-WAIT, or was not acknowledged");
        }
        if !matches!(tw::__of(id), Some((TcpState::TimeWait, 102, _))) {
            return Err("TIME-WAIT does not start behind the FIN");
        }
        let reopened = answers(1_000, 0, FLAG_SYN);
        if reopened != [(FLAG_SYN | FLAG_ACK, end.wrapping_add(65_537), 1_001)]
            || tw::__of(id).is_some()
        {
            return Err("a new SYN did not open the next connection");
        }
        Ok(())
    })();
    tcp::__reset_for_test();
    crate::ipv6::route::remove(&PREFIX, 64, IFACE);
    ndp::neigh_remove(IFACE, &peer);
    iface::unregister(IFACE);
    let _ = drain_v6();
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "net/ipv6_e2e",
    smoke_v6_closed_connection_waits_without_its_socket
);
