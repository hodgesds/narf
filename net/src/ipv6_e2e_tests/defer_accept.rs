// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `TCP_DEFER_ACCEPT` over IPv6.

use super::*;
use crate::pkt_tcp::{FLAG_ACK, FLAG_FIN, FLAG_SYN};
use crate::tcp::core as tcp;

/// A listener holds an IPv6 connection back as an IPv4 one, half-open, until its
/// peer sends something. One that returns a SYN cookie has no place to wait in and
/// opens at once.
fn smoke_v6_defer_accept_waits_for_data() -> TestResult {
    const IFACE: &str = "v6e2e-defer";
    const MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x42];
    const PEER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x99];
    const PREFIX: [u8; 16] = [
        0x20, 0x01, 0x0d, 0xb8, 0, 0x7c, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    const TCP_OFF: usize = ETH_HDR_LEN + IPV6_HDR_LEN;
    let mut local = PREFIX;
    local[15] = 1;
    let mut peer = PREFIX;
    peer[15] = 2;

    reset_v6(IFACE, MAC);
    tcp::__reset_for_test();
    narf_lib::sysctl::ipv4::__reset_for_test();
    add_onlink_route(IFACE, PREFIX);
    seed_peer(IFACE, peer, PEER_MAC);
    let result = (|| -> Result<(), &'static str> {
        let listener =
            tcp::listen6_in(0, local, TCP6_PORT, 4).map_err(|()| "setup: listen failed")?;
        tcp::setsockopt_int(listener, tcp::TCP_DEFER_ACCEPT, 3)
            .map_err(|()| "setup: TCP_DEFER_ACCEPT failed")?;
        let inject = |port, seq, ack, flags| {
            let packet = tcp6_packet(peer, local, port, seq, ack, flags);
            ipv6_stack::rx_frame(IFACE, &packet);
        };
        // The sequence number of the SYN-ACK.
        let synack = |port| {
            let _ = drain_v6();
            inject(port, 100, 0, FLAG_SYN);
            let sent = drain_v6();
            let [frame] = sent.as_slice() else {
                return Err("setup: expected one SYN-ACK");
            };
            let seq = frame
                .get(TCP_OFF + 4..TCP_OFF + 8)
                .and_then(|seq| <[u8; 4]>::try_from(seq).ok())
                .ok_or("setup: the answer is no TCP segment")?;
            Ok(u32::from_be_bytes(seq))
        };
        let half_open = || tcp::__with_tcb(listener, |t| t.syn_queue_len);

        let ack = synack(51_310)?.wrapping_add(1);
        inject(51_310, 101, ack, FLAG_ACK);
        if tcp::accept(listener) != Ok(None) || half_open() != Some(1) {
            return Err("a connection without data is not half-open");
        }
        let listed = tcp::snapshot6_in(0)
            .into_iter()
            .find(|row| row.remote_port == 51_310)
            .map(|row| (row.kind, row.state_code));
        if listed != Some((tcp::RowKind::Request, 3)) {
            return Err("the half-open connection is not listed as one");
        }
        inject(51_310, 101, ack, FLAG_ACK | FLAG_FIN);
        let child = tcp::accept(listener);
        if !matches!(child, Ok(Some(_))) || half_open() != Some(0) {
            return Err("the peer's FIN did not complete the handshake");
        }
        // Before the ACK of the FIN, which waits, gets among the answers below.
        if let Ok(Some(child)) = child {
            tcp::remove_tcb(child);
        }

        narf_lib::sysctl::ipv4::TCP_SYNCOOKIES.store(2, Ordering::Relaxed);
        let ack = synack(51_311)?.wrapping_add(1);
        inject(51_311, 101, ack, FLAG_ACK);
        if !matches!(tcp::accept(listener), Ok(Some(_))) {
            return Err("the connection that a cookie opened was held back");
        }
        Ok(())
    })();
    narf_lib::sysctl::ipv4::__reset_for_test();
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
kernel_test_in!("net/ipv6_e2e", smoke_v6_defer_accept_waits_for_data);
