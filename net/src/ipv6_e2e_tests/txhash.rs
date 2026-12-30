// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: include/net/sock.h (__sk_rethink_txhash_reset_dst),
// include/net/ipv6.h (ip6_make_flowlabel, ip6_ecmp_set_mp_hash), net/ipv4/tcp_input.c
// (tcp_rcv_spurious_retrans) of v7.4.
// Linux kernel credits: see LICENSES.md.

//! The transmit hash of a connection over IPv6: its flow labels and its choice of equal
//! routes.

use super::*;
use crate::ipv6::route::{insert_share_in, Share, PREF_MEDIUM, RTPROT_BOOT};
use crate::netlink_route::{NLM_F_APPEND, NLM_F_CREATE, RTN_UNICAST};
use crate::pkt_tcp::{FLAG_ACK, FLAG_FIN, FLAG_SYN};
use crate::route::TABLE_MAIN;
use crate::tcp::core::{self as tcp, lookup_tcb, remove_tcb};
use crate::tcp::mib::{self, Mib};

const OTHER_ROUTER: [u8; 16] = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
const OTHER_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0xac];

/// The flow label of `frame`.
pub(super) fn label_of(frame: &[u8]) -> u32 {
    let word = frame.get(ETH_HDR_LEN..ETH_HDR_LEN + 4);
    let word = word.and_then(|word| <[u8; 4]>::try_from(word).ok());
    word.map_or(u32::MAX, |word| u32::from_be_bytes(word) & 0x000f_ffff)
}

/// Two routers lead to the host behind them.
fn two_routers(hosts: &Routed) -> Result<(), &'static str> {
    seed_peer(hosts.iface, OTHER_ROUTER, OTHER_MAC);
    for gateway in [Routed::ROUTER, OTHER_ROUTER] {
        let route = crate::ipv6::route::Route {
            prefix: hosts.remote,
            prefix_len: 128,
            gateway: Some(gateway),
            iface: String::from(hosts.iface),
            metric: 100,
            valid_deadline_ns: 0,
            protocol: RTPROT_BOOT,
            pref: PREF_MEDIUM,
        };
        let share = Share {
            kind: RTN_UNICAST,
            weight: 1,
            metrics: Default::default(),
            prefsrc: None,
        };
        let flags = NLM_F_CREATE | NLM_F_APPEND;
        insert_share_in(0, TABLE_MAIN, share, route, flags, true)
            .map_err(|_| "setup: a route was refused")?;
    }
    Ok(())
}

/// The label and the router of each SYN of `id` over `times` timeouts.
fn syns(id: u32, times: usize) -> Result<Vec<(u32, Vec<u8>)>, &'static str> {
    let arc = lookup_tcb(id).ok_or("setup: no connection")?;
    let mut seen = Vec::new();
    for _ in 0..times {
        let mut sent = drain_v6();
        sent.retain(|f| f.get(ETH_HDR_LEN + 6) == Some(&NEXT_HEADER_TCP));
        let [syn] = &sent[..] else {
            return Err("a timeout did not send one SYN");
        };
        let hash = arc.lock().txhash.hash;
        if label_of(syn) != crate::ipv6::flowlabel::of_hash(0, hash) {
            return Err("a SYN does not have the flow label of the transmit hash");
        }
        seen.push((label_of(syn), syn[..6].to_vec()));
        {
            let mut t = arc.lock();
            t.retx_deadline_cycles = 1;
            // It is not given up.
            t.rto_count = 0;
        }
        tcp::tick_retransmit(&arc);
    }
    Ok(seen)
}

fn a_syn_finds_another_way(hosts: &Routed) -> Result<(), &'static str> {
    const TIMES: usize = 40;
    two_routers(hosts)?;
    let before = mib::get(0, Mib::TimeoutRehash);
    let id = tcp::connect6_start_in(0, hosts.remote, TCP6_PORT, Default::default())
        .map_err(|_| "setup: connect failed")?;
    let result = (|| -> Result<(), &'static str> {
        let seen = syns(id, TIMES)?;
        let told = crate::tcp::traffic::info(id).map(|info| info.rehash);
        if told != Some(TIMES as u32) || mib::get(0, Mib::TimeoutRehash) != before + TIMES as u64 {
            return Err("the timeouts that changed the hash are not counted");
        }
        if seen.iter().all(|syn| syn.0 == seen[0].0) {
            return Err("a timeout does not change the flow label");
        }
        if seen.iter().all(|syn| syn.1 == seen[0].1) {
            return Err("the transmit hash does not choose between equal routes");
        }
        // `SO_TXREHASH` 0.
        lookup_tcb(id)
            .ok_or("the connection is gone")?
            .lock()
            .ip
            .txrehash = false;
        let seen = syns(id, 4)?;
        if !seen.iter().all(|syn| *syn == seen[0]) {
            return Err("SO_TXREHASH does not keep the way");
        }
        Ok(())
    })();
    remove_tcb(id);
    result
}

/// `tcp_write_timeout`: over IPv6 a segment that is sent again has another flow label, and
/// takes one of several equal routes anew.
fn smoke_v6_a_timeout_takes_another_way() -> TestResult {
    let hosts = Routed::new("v6e2e-txhash");
    let result = a_syn_finds_another_way(&hosts);
    crate::ipv6::route::remove_in(0, &hosts.remote, 128, hosts.iface);
    crate::ipv6::route::remove_in(0, &hosts.remote, 128, hosts.iface);
    ndp::neigh_remove(hosts.iface, &OTHER_ROUTER);
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("net/ipv6_e2e", smoke_v6_a_timeout_takes_another_way);

fn a_fin_comes_again(hosts: &Routed) -> Result<(), &'static str> {
    const PORT: u16 = 51_321;
    let listener = tcp::listen6_in(0, hosts.local, TCP6_PORT, 4).map_err(|()| "setup: listen")?;
    // The label of the one answer to a segment with the label `label`.
    let answer = |seq, ack, flags, label: u32| {
        let _ = drain_v6();
        let mut packet = tcp6_packet(hosts.remote, hosts.local, PORT, seq, ack, flags);
        packet[..4].copy_from_slice(&(0x6000_0000 | label).to_be_bytes());
        ipv6_stack::rx_frame(hosts.iface, &packet);
        let sent = drain_v6();
        let iss = |f: &Vec<u8>| {
            let at = ETH_HDR_LEN + IPV6_HDR_LEN + 4;
            let bytes = f.get(at..at + 4).and_then(|b| <[u8; 4]>::try_from(b).ok());
            u32::from_be_bytes(bytes.unwrap_or([0; 4]))
        };
        sent.first().map(|f| (label_of(f), iss(f)))
    };
    let (synack, iss) = answer(100, 0, FLAG_SYN, 0).ok_or("no SYN-ACK")?;
    let ack = iss.wrapping_add(1);
    let _ = answer(101, ack, FLAG_ACK, 0);
    let Ok(Some(id)) = tcp::accept(listener) else {
        return Err("setup: the connection did not open");
    };
    let hash = || lookup_tcb(id).map(|arc| arc.lock().txhash.hash);
    let opened = hash().ok_or("the connection is gone")?;
    if synack != crate::ipv6::flowlabel::of_hash(0, opened) {
        return Err("the connection does not have the transmit hash of its SYN-ACK");
    }
    let before = mib::get(0, Mib::DuplicateDataRehash);
    let _ = answer(101, ack, FLAG_ACK | FLAG_FIN, 5);
    if hash() != Some(opened) {
        return Err("a new segment changed the transmit hash");
    }
    let first = answer(101, ack, FLAG_ACK | FLAG_FIN, 5).ok_or("no answer to an old FIN")?;
    let moved = hash().ok_or("the connection is gone")?;
    if moved == opened || first.0 != crate::ipv6::flowlabel::of_hash(0, moved) {
        return Err("the answer to an old segment with a new flow label goes the same way");
    }
    let _ = answer(101, ack, FLAG_ACK | FLAG_FIN, 5);
    if hash() != Some(moved) || mib::get(0, Mib::DuplicateDataRehash) != before + 1 {
        return Err("an old segment with the same flow label changed the way, or is counted");
    }
    Ok(())
}

/// `tcp_rcv_spurious_retrans`: a peer that sends old data again with another flow label did
/// not get our ACKs, so they go another way.
fn smoke_v6_old_data_moves_the_acks() -> TestResult {
    let hosts = Routed::new("v6e2e-old");
    let result = a_fin_comes_again(&hosts);
    tcp::__reset_for_test();
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("net/ipv6_e2e", smoke_v6_old_data_moves_the_acks);
