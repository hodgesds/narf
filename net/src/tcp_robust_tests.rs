// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Kernel tests for the TCP behaviours long, large, paced and lossy streams
//! depend on. Each one pins a bug the net-smoke robustness phases found
//! (`verification/data/musl-demo/netserve_smoke_x86_64.c` §8) to the stack
//! itself, against Linux's behaviour for the same input.
//!
//! The harness is `tcp_timer_e2e_tests`'s: a capture interface, TCBs
//! installed directly in a state, and segments injected through
//! `handle_segment`.

#![allow(dead_code)]

extern crate alloc;

use alloc::collections::BTreeSet;
use alloc::vec;
use alloc::vec::Vec;
use core::net::SocketAddr;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use crate::arp_cache;
use crate::iface;
use crate::local_ports::{self, LocalPorts, PortSet};
use crate::pkt::{ETH_HDR_LEN, IPV4_HDR_LEN};
use crate::pkt_tcp::{ipv4_pseudo_checksum, TcpHeader, FLAG_ACK, FLAG_FIN, FLAG_RST, FLAG_SYN};
use crate::route;
use crate::tcp::core::{
    self as tcp_core, __install_test_tcb, __with_tcb, __with_tcb_mut, close, handle_segment,
    listen, lookup_tcb, queue_ioctl, recv_errno, recv_peek_errno, send, tick_retransmit,
    TcpQueueIoctl,
};
use crate::tcp::mib::{self, Mib};
use crate::tcp::options::{
    encode_data_options, encode_syn_options, OptionsState, ParsedOptions, SynOptionPolicy,
    MAX_TCP_OPTION_SPACE,
};
use crate::tcp::recovery::{CaState, XmitTimer};
use crate::tcp::sack::SackBlock;
use crate::tcp::state_machine::TcpState;
use crate::tcp::tw;
use crate::tcp::window::receive_window;
use alloc::sync::Arc;
use narf_lib::tcb_arena::TcbArc;

mod comp_sack;
mod cork;
mod delack;
mod dual_stack;
mod incoming_cpu;
mod ip_fields;
mod keepalive;
mod lost_route;
mod mss;
mod neighbour;
mod peer_fin;
mod snmp;
mod ts_offset;
mod tw_socks;
mod way;
mod window;

static CAPTURE: IrqSafeSpinLock<Vec<Vec<u8>>> = IrqSafeSpinLock::new(Vec::new());

fn capture_send(frame: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
    CAPTURE.lock().push(frame.to_vec());
    Ok(())
}

fn drain() -> Vec<Vec<u8>> {
    ::core::mem::take(&mut *CAPTURE.lock())
}

/// Fresh stack with one capture interface `name` at `local`/24; the peer is
/// `local` with last octet 2.
fn reset(name: &'static str, local: [u8; 4]) -> [u8; 4] {
    tcp_core::__reset_for_test();
    route::__reset_for_test();
    arp_cache::__reset_for_test();
    crate::ifaddr::__reset_for_test();
    CAPTURE.lock().clear();
    iface::register(name, [0x02, 0, 0, 0, 0, 0x31], capture_send);
    iface::set_default_ipv4(local, local);
    iface::add_addr(name, local, 24);
    let peer = [local[0], local[1], local[2], 2];
    let peer_mac = [0x52, 0x54, 0, 0, 0, 1];
    arp_cache::insert(name, peer, peer_mac);
    peer
}

/// Install an ESTABLISHED TCB `local:lport <-> peer:pport` (snd_una 0x10000,
/// rcv_nxt 0x20000, peer window 65535).
fn established(local: [u8; 4], lport: u16, peer: [u8; 4], pport: u16) -> u32 {
    __install_test_tcb(local, lport, peer, pport, TcpState::Established)
}

/// What is left of such a connection in TIME-WAIT, whose socket is closed. The
/// answer is the id that it had.
fn time_wait(local: [u8; 4], lport: u16, peer: [u8; 4], pport: u16) -> u32 {
    let id = established(local, lport, peer, pport);
    __with_tcb_mut(id, |t| t.orphan = true);
    tw::__start(id);
    id
}

struct Seg<'a> {
    src: [u8; 4],
    dst: [u8; 4],
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    options: Vec<u8>,
    payload: &'a [u8],
}

/// The TCP segment (header + payload) for `handle_segment`.
fn tcp_bytes(s: Seg<'_>) -> Vec<u8> {
    let hdr_len = 20 + s.options.len();
    let mut hdr = TcpHeader {
        src_port: s.sport,
        dst_port: s.dport,
        sequence: s.seq,
        acknowledgement: s.ack,
        header_len: hdr_len as u8,
        flags: s.flags,
        window: s.window,
        checksum: 0,
        urgent_ptr: 0,
        options: s.options.clone(),
    };
    let mut seg = hdr.encode();
    seg.extend_from_slice(s.payload);
    hdr.checksum = ipv4_pseudo_checksum(s.src, s.dst, &seg);
    let mut out = hdr.encode();
    out.extend_from_slice(s.payload);
    out
}

fn inject(s: Seg<'_>) {
    let (src, dst) = (s.src, s.dst);
    handle_segment(src, dst, &tcp_bytes(s));
}

/// NOP NOP TS(tsval, tsecr).
fn ts_option(tsval: u32, tsecr: u32) -> Vec<u8> {
    let mut o = vec![1, 1, 8, 10];
    o.extend_from_slice(&tsval.to_be_bytes());
    o.extend_from_slice(&tsecr.to_be_bytes());
    o
}

const TCP_OFF: usize = ETH_HDR_LEN + IPV4_HDR_LEN;

fn frame_flags(f: &[u8]) -> u8 {
    f.get(TCP_OFF + 13).copied().unwrap_or(0)
}

fn frame_payload_len(f: &[u8]) -> usize {
    if f.len() < TCP_OFF + 20 {
        return 0;
    }
    let ip_total = u16::from_be_bytes([f[ETH_HDR_LEN + 2], f[ETH_HDR_LEN + 3]]) as usize;
    let tcp_hdr = ((f[TCP_OFF + 12] >> 4) as usize) * 4;
    ip_total.saturating_sub(IPV4_HDR_LEN + tcp_hdr)
}

fn frame_ip_len(f: &[u8]) -> usize {
    u16::from_be_bytes([f[ETH_HDR_LEN + 2], f[ETH_HDR_LEN + 3]]) as usize
}

// ── Ephemeral ports ─────────────────────────────────────────────────────

/// Active-open ports come from `ip_local_port_range`, never repeat a tuple
/// still in use (TIME-WAIT included), and run out with EADDRNOTAVAIL instead
/// of wrapping.
fn smoke_connect_ports_stay_in_range_and_unique() -> TestResult {
    let local = [10, 0, 91, 1];
    let peer = reset("tcp-rob-ports", local);
    // The allocator walks the whole range once, never leaves it, never
    // repeats a port still in use, and then reports exhaustion.
    const NS: u64 = 0x7063_6e6e;
    let stored = local_ports::store_range(NS, "40000 40999");
    let ports = LocalPorts::of(NS, 0);
    local_ports::remove_namespace(NS);
    if stored.is_err() {
        return TestResult::Fail("cannot set ip_local_port_range");
    }
    let mut used = BTreeSet::new();
    while let Some(p) = ports.connect_port(0, |p| used.contains(&p)) {
        if !(40000..=40999).contains(&p) {
            return TestResult::Fail("connect port outside ip_local_port_range");
        }
        if !used.insert(p) {
            return TestResult::Fail("connect handed out a port that is still in use");
        }
        if used.len() > 70_000 {
            return TestResult::Fail("the allocator never reported exhaustion");
        }
    }
    if used.len() != 1000 {
        return TestResult::Fail("connect did not use the whole range before EADDRNOTAVAIL");
    }
    // A TIME-WAIT connection holds its tuple, and only that.
    let held = local_ports::range(0).0 + 5;
    let waiting = time_wait(local, held, peer, 80);
    let in_use = |rport, port| tcp_core::__local_port4_in_use_for_test(0, local, peer, rport, port);
    let only_that = in_use(80, held) && !in_use(80, held + 1) && !in_use(81, held);
    let picked = tcp_core::__pick_local_port4_for_test(0, local, peer, 80);
    tw::__end(waiting);
    if !only_that {
        return TestResult::Fail("connect mistook which tuple a TIME-WAIT connection holds");
    }
    match picked {
        Some(p) if p == held => {
            TestResult::Fail("connect reused the tuple of a TIME-WAIT connection")
        }
        Some(_) => TestResult::Pass,
        None => TestResult::Fail("no port for a destination with one tuple in use"),
    }
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_connect_ports_stay_in_range_and_unique
);

/// Each destination walks the port range from a place of its own (RFC 6056
/// §3.3.4): its next port is a few further on, and the ports of other
/// destinations are elsewhere.
fn smoke_connect_ports_are_unrelated_between_destinations() -> TestResult {
    let local = [10, 0, 91, 1];
    let (low, high) = local_ports::range(0);
    let span = i32::from(high - low) + 1;
    let pick = |host: u8, rport| {
        tcp_core::__pick_local_port4_for_test(0, local, [198, 51, 100, host], rport).map(i32::from)
    };
    let Some(first) = pick(1, 443) else {
        return TestResult::Fail("no port for the first destination");
    };
    // The steps in between, at most 16 each, plus room for a destination that
    // shares the first one's table entry.
    let near = |port: i32| (port - first).rem_euclid(span) <= 64;
    let mut close = 0;
    for host in 2..34 {
        let Some(port) = pick(host, 443) else {
            return TestResult::Fail("no port for another destination");
        };
        close += usize::from(near(port));
    }
    if close > 4 {
        return TestResult::Fail("one destination's port tells the ports of the others");
    }
    if !pick(1, 443).is_some_and(near) {
        return TestResult::Fail("a destination did not resume where it left off");
    }
    TestResult::Pass
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_connect_ports_are_unrelated_between_destinations
);

/// `connect()` asks the socket layer which ports are bound and leaves those
/// out, whoever they are bound for, and the port comes from the namespace's
/// `ip_local_port_range`.
fn smoke_connect_leaves_out_bound_ports() -> TestResult {
    let local = [10, 0, 91, 1];
    let peer = reset("tcp-rob-bound", local);
    let connect = |options| {
        tcp_core::connect_start_in(0, peer, 80, options).map(|id| {
            let port = tcp_core::endpoints(id).map(|(_, port, _, _)| port);
            tcp_core::remove_tcb(id);
            port
        })
    };
    fn bound(_: u64) -> PortSet {
        let mut ports = PortSet::default();
        ports.insert(41000);
        ports.insert(41003);
        ports
    }
    let before = local_ports::show_range(0);
    if local_ports::store_range(0, "41000 41003").is_err() {
        return TestResult::Fail("cannot set ip_local_port_range");
    }
    let socket_layer = tcp_core::set_bound_ports(Some(bound));
    let mut ports = Vec::new();
    for _ in 0..8 {
        ports.push(connect(tcp_core::ConnectOptions::default()));
    }
    let none_left = connect(tcp_core::ConnectOptions {
        port_range: 41003 | (41003 << 16),
        ..Default::default()
    });
    tcp_core::set_bound_ports(socket_layer);
    let restored = local_ports::store_range(0, &before);
    if restored.is_err() {
        return TestResult::Fail("cannot restore ip_local_port_range");
    }
    if ports.iter().any(|p| !matches!(p, Ok(Some(41001 | 41002)))) {
        return TestResult::Fail("connect took a bound port or one outside the range");
    }
    if none_left != Err(narf_lib::errno::EADDRNOTAVAIL as i32) {
        return TestResult::Fail("connect without a free port is not EADDRNOTAVAIL");
    }
    TestResult::Pass
}
kernel_test_in!("net/tcp/robust", smoke_connect_leaves_out_bound_ports);

/// A connection from a port that was bound keeps other connections off it,
/// whoever they go to, until nothing is left of it. One from a port that
/// connect() chose does not.
fn smoke_connect_leaves_out_ports_of_bound_connections() -> TestResult {
    use crate::tcp::port_users;
    let local = [10, 0, 91, 1];
    let peer = reset("tcp-rob-inherit", local);
    let connect = |rport, local_port| {
        let options = tcp_core::ConnectOptions {
            local_port,
            port_range: 41010 | (41011 << 16),
            ..Default::default()
        };
        tcp_core::connect_start_in(0, peer, rport, options)
    };
    let port_of = |id| tcp_core::endpoints(id).map(|(_, port, _, _)| port);
    let Ok(bound) = connect(80, 41010) else {
        return TestResult::Fail("connect from a bound port failed");
    };
    let others = [connect(81, 0), connect(82, 0)];
    let ports = others.map(|id| id.ok().and_then(port_of));
    let held = port_users::is_bound(0, 41010) && !port_users::is_bound(0, 41011);
    let mut users = 0;
    let _ = port_users::any(0, 41011, |_| {
        users += 1;
        false
    });
    tcp_core::remove_tcb(bound);
    let freed = !port_users::is_bound(0, 41010);
    for id in others.into_iter().flatten() {
        tcp_core::remove_tcb(id);
    }
    if ports != [Some(41011); 2] {
        return TestResult::Fail("connect took the port of a bound connection");
    }
    if !held || users != 2 {
        return TestResult::Fail("the connections do not have their ports");
    }
    if !freed || port_users::any(0, 41011, |_| true) {
        return TestResult::Fail("a connection that is gone has its port");
    }
    TestResult::Pass
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_connect_leaves_out_ports_of_bound_connections
);

/// `__inet_inherit_port`: a connection that a listener accepted has its port as
/// one that was bound, and shares it with whom the listener does.
fn smoke_accepted_connection_has_the_port_of_its_listener() -> TestResult {
    use crate::tcp::port_users::{self, LocalAddr, PortSharing};
    let local = [10, 0, 90, 1];
    let peer = reset("tcp-rob-share", local);
    let Ok(listener) = listen(local, 7_796, 4) else {
        return TestResult::Fail("setup: listen failed");
    };
    let sharing = PortSharing {
        reuseaddr: true,
        ..PortSharing::default()
    };
    let shared = tcp_core::set_port_sharing(listener, sharing).is_ok();
    let before = port_users::is_bound(0, 7_796);
    inject(syn(local, 7_796, peer, 40_110, 1_000));
    let bound = port_users::is_bound(0, 7_796) && port_users::all_reuse_address(0, 7_796);
    let mut children = Vec::new();
    let _ = port_users::any(0, 7_796, |user| {
        children.push((user.addr, user.sharing));
        false
    });
    tcp_core::remove_tcb(listener);
    if !shared || before || !bound || children != [(LocalAddr::V4(local), sharing)] {
        return TestResult::Fail("a passive connection does not have its listener's port");
    }
    if port_users::is_bound(0, 7_796) || port_users::any(0, 7_796, |_| true) {
        return TestResult::Fail("a connection that ended with its listener has the port");
    }
    TestResult::Pass
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_accepted_connection_has_the_port_of_its_listener
);

/// SO_REUSEADDR of the connections of a port counts as each has it now, and one in
/// TIME-WAIT is one that is waiting, and has its port until that is over.
fn smoke_port_users_follow_their_connections() -> TestResult {
    use crate::tcp::port_users::{self, PortSharing};
    let local = [10, 0, 89, 1];
    let peer = reset("tcp-rob-users", local);
    let ids = [80, 81].map(|rport| established(local, 40_120, peer, rport));
    let set = |id, reuseaddr| {
        let sharing = PortSharing {
            reuseaddr,
            ..PortSharing::default()
        };
        let _ = tcp_core::set_port_sharing(id, sharing);
        port_users::all_reuse_address(0, 40_120)
    };
    let steps = [
        port_users::all_reuse_address(0, 40_120),
        set(ids[0], true),
        set(ids[1], true),
        set(ids[1], true),
        set(ids[0], false),
    ];
    if steps != [false, false, true, true, false] {
        return TestResult::Fail("SO_REUSEADDR of a port is not that of its connections");
    }
    tcp_core::remove_tcb(ids[0]);
    if !port_users::all_reuse_address(0, 40_120) {
        return TestResult::Fail("a connection that is gone keeps others off its port");
    }
    let waiting = || port_users::any(0, 40_120, |user| user.time_wait);
    let before = waiting();
    tw::__start(ids[1]);
    tcp_core::remove_tcb(ids[1]);
    let after = waiting() && port_users::all_reuse_address(0, 40_120);
    tw::__end(ids[1]);
    if before || !after {
        return TestResult::Fail("a connection in TIME-WAIT is not one that waits");
    }
    if port_users::any(0, 40_120, |_| true) {
        return TestResult::Fail("a connection has its port after TIME-WAIT");
    }
    TestResult::Pass
}
kernel_test_in!("net/tcp/robust", smoke_port_users_follow_their_connections);

// ── MSS and options ─────────────────────────────────────────────────────

/// With timestamps negotiated every data segment carries 12 option bytes,
/// so the payload is the peer's MSS minus 12 (Linux `tcp_current_mss`):
/// 1448 for a 1460 MSS. Sending 1460 bytes built 1512-byte IP packets.
fn smoke_send_mss_leaves_room_for_timestamps() -> TestResult {
    let local = [10, 0, 92, 1];
    let peer = reset("tcp-rob-mss", local);
    let id = established(local, 40_001, peer, 80);
    __with_tcb_mut(id, |t| {
        t.opts.timestamps_active = true;
        t.opts.peer_mss = 1460;
        t.cong.cwnd = 1 << 20;
        t.snd_wnd = 1 << 20;
        t.nagle_enabled = false;
    });
    let _ = drain();
    if send(id, &[0x5a; 6000]).is_err() {
        return TestResult::Fail("send failed");
    }
    let frames = drain();
    let data: Vec<&Vec<u8>> = frames.iter().filter(|f| frame_payload_len(f) > 0).collect();
    if data.is_empty() {
        return TestResult::Fail("no data segment sent");
    }
    for f in data {
        if frame_ip_len(f) > 1500 {
            return TestResult::Fail("data segment exceeds the 1500-byte MTU with timestamps");
        }
        if frame_payload_len(f) > 1448 {
            return TestResult::Fail("payload above MSS - 12 with timestamps negotiated");
        }
    }
    TestResult::Pass
}
kernel_test_in!("net/tcp/robust", smoke_send_mss_leaves_room_for_timestamps);

/// Timestamps (12) + SACK must fit the 40-byte option space: at most three
/// SACK blocks beside timestamps (`tcp_established_options`).
fn smoke_sack_blocks_fit_beside_timestamps() -> TestResult {
    let mut st = OptionsState::new();
    st.timestamps_active = true;
    st.sack_active = true;
    let blocks = [
        SackBlock {
            left: 100,
            right: 200,
        },
        SackBlock {
            left: 300,
            right: 400,
        },
        SackBlock {
            left: 500,
            right: 600,
        },
        SackBlock {
            left: 700,
            right: 800,
        },
    ];
    let with_ts = encode_data_options(&st, 1, &blocks);
    if with_ts.len() > MAX_TCP_OPTION_SPACE {
        return TestResult::Fail("timestamps + SACK exceed the 40-byte option space");
    }
    st.timestamps_active = false;
    let without = encode_data_options(&st, 1, &blocks);
    if without.len() > MAX_TCP_OPTION_SPACE || without.len() < 4 + 4 * 8 {
        return TestResult::Fail("four SACK blocks without timestamps");
    }
    TestResult::Pass
}
kernel_test_in!("net/tcp/robust", smoke_sack_blocks_fit_beside_timestamps);

// ── Initial sequence numbers (RFC 6528) ─────────────────────────────────

/// Spin until the 64 ns ISN clock has moved on.
fn isn_clock_tick() {
    let t0 = narf_scheduler::narf_time::monotonic_ns();
    while narf_scheduler::narf_time::monotonic_ns() < t0 + 1_000 {
        ::core::hint::spin_loop();
    }
}

/// `secure_tcp_seq`: one 4-tuple's ISNs increase with time, so a reused
/// tuple's new SYN is past the old connection's sequence space and a peer's
/// TIME-WAIT takes it as a new connection. The old ISN was a multiplicative
/// hash of the clock, below the previous incarnation's about half the time,
/// and such a SYN is dropped as an old duplicate. Distinct tuples (and
/// namespaces) get unrelated offsets.
fn smoke_isn_monotonic_per_tuple() -> TestResult {
    let (a, b) = ([10, 0, 2, 15], [10, 0, 2, 2]);
    let mut prev = tcp_core::__secure_tcp_seq_for_test(0, a, b, 32_819, 17_782);
    for _ in 0..64 {
        isn_clock_tick();
        let next = tcp_core::__secure_tcp_seq_for_test(0, a, b, 32_819, 17_782);
        if (next.wrapping_sub(prev) as i32) <= 0 {
            return TestResult::Fail("an ISN for the same 4-tuple did not increase");
        }
        prev = next;
    }
    let base = tcp_core::__secure_tcp_seq_for_test(0, a, b, 32_819, 17_782);
    let others = [
        tcp_core::__secure_tcp_seq_for_test(0, a, b, 32_820, 17_782),
        tcp_core::__secure_tcp_seq_for_test(0, a, b, 32_819, 17_783),
        tcp_core::__secure_tcp_seq_for_test(0, b, a, 32_819, 17_782),
        tcp_core::__secure_tcp_seq_for_test(1, a, b, 32_819, 17_782),
    ];
    // The clock advances them all alike, so tuples apart by only a few ticks
    // would mean the hash ignored the tuple.
    if others
        .iter()
        .any(|&o| o.wrapping_sub(base).wrapping_add(1 << 20) < 1 << 21)
    {
        return TestResult::Fail("distinct 4-tuples got nearly the same ISN offset");
    }
    let (a6, b6) = (
        [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
    );
    let first = tcp_core::__secure_tcpv6_seq_for_test(a6, b6, 40_000, 443);
    isn_clock_tick();
    let second = tcp_core::__secure_tcpv6_seq_for_test(a6, b6, 40_000, 443);
    if (second.wrapping_sub(first) as i32) <= 0 {
        return TestResult::Fail("an IPv6 ISN for the same 4-tuple did not increase");
    }
    TestResult::Pass
}
kernel_test_in!("net/tcp/robust", smoke_isn_monotonic_per_tuple);

// ── Neighbour resolution never waits (`neigh_output`) ──────────────────

const OUR_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x31];

fn ethertype(f: &[u8]) -> u16 {
    u16::from_be_bytes([f[12], f[13]])
}

fn arp_requests_for(frames: &[Vec<u8>], ip: [u8; 4]) -> usize {
    frames
        .iter()
        .filter(|f| ethertype(f) == 0x0806 && f.get(38..42) == Some(&ip[..]))
        .count()
}

fn tcp_frames(frames: &[Vec<u8>]) -> Vec<&Vec<u8>> {
    frames
        .iter()
        .filter(|f| ethertype(f) == 0x0800 && f.get(ETH_HDR_LEN + 9) == Some(&6))
        .collect()
}

/// `peer` (at `peer_mac`) answers our ARP request on `iface`.
fn arp_reply(iface: &str, local: [u8; 4], peer: [u8; 4], peer_mac: [u8; 6]) {
    let request = crate::pkt::ArpPacket {
        op: crate::pkt::ARP_OP_REQUEST,
        sha: OUR_MAC,
        spa: local,
        tha: [0; 6],
        tpa: peer,
    };
    let mut frame = [0u8; 64];
    let n = crate::pkt::build_arp_reply(&mut frame, peer_mac, peer, &request).unwrap_or(0);
    crate::tcp_stack::handle_arp_on_in(&frame[ETH_HDR_LEN..n], 0, Some(iface));
}

/// An active open to an on-link peer whose MAC is unknown returns at once:
/// the ARP request goes out and the SYN waits on the neighbour (Linux
/// `__neigh_event_send`) — no busy-wait in connect. The ARP reply sends the
/// SYN, addressed to the MAC it taught, and the TCB keeps that MAC.
fn smoke_connect_queues_syn_on_unresolved_neighbour() -> TestResult {
    let local = [10, 0, 99, 1];
    let _ = reset("tcp-rob-neigh", local);
    let peer = [10, 0, 99, 7];
    let peer_mac = [0x52, 0x54, 0, 0, 0, 7];
    let t0 = narf_scheduler::narf_time::monotonic_ns();
    let Ok(id) = tcp_core::connect_start_in(0, peer, 80, tcp_core::ConnectOptions::default())
    else {
        return TestResult::Fail("connect_start_in failed for an on-link peer");
    };
    if narf_scheduler::narf_time::monotonic_ns() - t0 > 200_000_000 {
        return TestResult::Fail("connect_start_in waited on ARP");
    }
    let frames = drain();
    if arp_requests_for(&frames, peer) != 1 || !tcp_frames(&frames).is_empty() {
        return TestResult::Fail("want exactly one ARP request and no SYN before resolution");
    }
    if crate::arp_cache::__pending_count("tcp-rob-neigh", peer) != 1 {
        return TestResult::Fail("the SYN is not queued on the neighbour");
    }
    arp_reply("tcp-rob-neigh", local, peer, peer_mac);
    let frames = drain();
    let syns = tcp_frames(&frames);
    if syns.len() != 1 || frame_flags(syns[0]) & FLAG_SYN == 0 || syns[0][..6] != peer_mac {
        return TestResult::Fail("the ARP reply did not send the SYN to the taught MAC");
    }
    if __with_tcb(id, |t| t.remote_mac) != Some(peer_mac) {
        return TestResult::Fail("the TCB did not keep the resolved MAC");
    }
    if crate::arp_cache::__pending_count("tcp-rob-neigh", peer) != 0 {
        return TestResult::Fail("the neighbour queue was not drained");
    }
    TestResult::Pass
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_connect_queues_syn_on_unresolved_neighbour
);

/// Resolution giving up fails the queued SYN back to its socket as an ICMP
/// host unreachable (`arp_error_report` → `tcp_v4_err`): the connect ends
/// with EHOSTUNREACH once the probes are spent, and every probe was sent.
fn smoke_connect_fails_ehostunreach_when_arp_gives_up() -> TestResult {
    let local = [10, 0, 99, 1];
    let _ = reset("tcp-rob-neigh-fail", local);
    let peer = [10, 0, 99, 8];
    let Ok(id) = tcp_core::connect_start_in(0, peer, 80, tcp_core::ConnectOptions::default())
    else {
        return TestResult::Fail("connect_start_in failed");
    };
    let mut requests = arp_requests_for(&drain(), peer);
    // `connect_status` takes the error (`sock_error`), so keep what it said.
    let mut status = tcp_core::connect_status(id);
    for _ in 0..16 {
        if status != tcp_core::ConnectStatus::InProgress {
            break;
        }
        crate::arp_cache::__force_retrans_due("tcp-rob-neigh-fail", peer);
        crate::tcp_stack::neigh_tick();
        requests += arp_requests_for(&drain(), peer);
        status = tcp_core::connect_status(id);
    }
    if requests != 3 {
        return TestResult::Fail("want mcast_solicit (3) requests before giving up");
    }
    if status != tcp_core::ConnectStatus::Failed(narf_lib::errno::EHOSTUNREACH as i32) {
        return TestResult::Fail("a connect whose neighbour failed must be EHOSTUNREACH");
    }
    if crate::arp_cache::__pending_count("tcp-rob-neigh-fail", peer) != 0 {
        return TestResult::Fail("the failed neighbour kept its queue");
    }
    tcp_core::release(id);
    let Ok(retry) = tcp_core::connect_start_in(0, peer, 80, tcp_core::ConnectOptions::default())
    else {
        return TestResult::Fail("a new connect could not retry the failed neighbour");
    };
    if arp_requests_for(&drain(), peer) != 1 {
        return TestResult::Fail("a new send to a failed neighbour must solicit it again");
    }
    let recovered_mac = [2, 0, 0, 0, 0, 8];
    arp_reply("tcp-rob-neigh-fail", local, peer, recovered_mac);
    if !tcp_frames(&drain())
        .iter()
        .any(|f| frame_flags(f) & FLAG_SYN != 0 && f[..6] == recovered_mac)
    {
        return TestResult::Fail("the recovered neighbour did not release the new SYN");
    }
    tcp_core::release(retry);
    TestResult::Pass
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_connect_fails_ehostunreach_when_arp_gives_up
);

/// The neighbour's resolution timer is a wheel timer (`neigh->timer`): with
/// nobody scanning, the executor round's timer softirq alone re-sends the
/// ARP request after `RETRANS_TIME`; the reply stops the timer.
fn smoke_neigh_timer_retransmits_from_the_wheel() -> TestResult {
    let local = [10, 0, 98, 1];
    let _ = reset("tcp-rob-neigh-wheel", local);
    let peer = [10, 0, 98, 9];
    let peer_mac = [0x02, 0, 0, 0, 0, 0x98];
    let Ok(_) = tcp_core::connect_start_in(0, peer, 80, tcp_core::ConnectOptions::default()) else {
        return TestResult::Fail("connect_start_in failed");
    };
    let mut requests = arp_requests_for(&drain(), peer);
    if crate::tcp_stack::__neigh_timer_pending("tcp-rob-neigh-wheel", peer) != Some(true) {
        return TestResult::Fail("starting resolution did not arm the neighbour timer");
    }
    // Twice RETRANS_TIME, expiring timers only as an executor round does.
    let end = narf_scheduler::narf_time::monotonic_ns() + 2_500_000_000;
    while requests < 2 && narf_scheduler::narf_time::monotonic_ns() < end {
        let _ = narf_scheduler::narf_time::hrtimer::hrtimer_run_softirq();
        requests += arp_requests_for(&drain(), peer);
        ::core::hint::spin_loop();
    }
    if requests < 2 {
        return TestResult::Fail("the neighbour timer did not re-send the ARP request");
    }
    arp_reply("tcp-rob-neigh-wheel", local, peer, peer_mac);
    let _ = drain();
    if crate::tcp_stack::__neigh_timer_pending("tcp-rob-neigh-wheel", peer).is_some() {
        return TestResult::Fail("the ARP reply did not stop the neighbour timer");
    }
    TestResult::Pass
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_neigh_timer_retransmits_from_the_wheel
);

/// A SYN from a peer whose MAC we do not know is answered without waiting in
/// the RX path: the SYN-ACK queues on the neighbour and goes out with the ARP
/// reply. (This used to spin up to 500 ms inside the receive handler.)
fn smoke_passive_synack_queues_on_unresolved_neighbour() -> TestResult {
    let local = [10, 0, 99, 1];
    let _ = reset("tcp-rob-neigh-rx", local);
    let peer = [10, 0, 99, 9];
    let peer_mac = [0x52, 0x54, 0, 0, 0, 9];
    if listen(local, 8080, 16).is_err() {
        return TestResult::Fail("setup: listen failed");
    }
    let t0 = narf_scheduler::narf_time::monotonic_ns();
    inject(Seg {
        src: peer,
        dst: local,
        sport: 40_300,
        dport: 8080,
        seq: 0x1000,
        ack: 0,
        flags: FLAG_SYN,
        window: 65535,
        options: Vec::new(),
        payload: &[],
    });
    if narf_scheduler::narf_time::monotonic_ns() - t0 > 200_000_000 {
        return TestResult::Fail("the RX path waited on ARP for a SYN-ACK");
    }
    let frames = drain();
    if arp_requests_for(&frames, peer) != 1 || !tcp_frames(&frames).is_empty() {
        return TestResult::Fail("want an ARP request and the SYN-ACK held back");
    }
    arp_reply("tcp-rob-neigh-rx", local, peer, peer_mac);
    let frames = drain();
    let out = tcp_frames(&frames);
    if out.len() != 1
        || frame_flags(out[0]) & (FLAG_SYN | FLAG_ACK) != FLAG_SYN | FLAG_ACK
        || out[0][..6] != peer_mac
    {
        return TestResult::Fail("the ARP reply did not send the SYN-ACK");
    }
    TestResult::Pass
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_passive_synack_queues_on_unresolved_neighbour
);

/// Two physical ports advertise the same subnet. ARP learned on the other
/// port must not address a SYN-ACK, even when its global entry is newer.
fn smoke_passive_open_uses_egress_neighbour() -> TestResult {
    let local = [10, 11, 12, 1];
    let peer = [10, 11, 12, 40];
    let _ = reset("ssh-port-a", local);
    let peer_mac = [2, 1, 2, 3, 4, 5];
    iface::register("ssh-port-b", [2, 0, 0, 0, 0, 0x32], capture_send);
    iface::add_addr("ssh-port-b", [10, 11, 12, 3], 24);
    arp_reply("ssh-port-b", [10, 11, 12, 3], peer, [2, 9, 8, 7, 6, 5]);
    let Ok(id) = listen([0; 4], 22, 1) else {
        return TestResult::Fail("listen failed");
    };
    let _ = drain();
    inject(syn(local, 22, peer, 45000, 100));
    let frames = drain();
    if !tcp_frames(&frames).is_empty()
        || arp_requests_for(&frames, peer) != 1
        || arp_cache::__pending_count("ssh-port-a", peer) != 1
    {
        return TestResult::Fail("SYN-ACK used a neighbour from the other device");
    }
    arp_reply("ssh-port-a", local, peer, peer_mac);
    let frames = drain();
    let tcp = tcp_frames(&frames);
    let [reply] = tcp.as_slice() else {
        return TestResult::Fail("expected one SYN-ACK");
    };
    if reply[..6] != peer_mac
        || reply[6..12] != [2, 0, 0, 0, 0, 0x31]
        || frame_flags(reply) != FLAG_SYN | FLAG_ACK
    {
        return TestResult::Fail("wrong SYN-ACK Ethernet addresses or flags");
    }
    let iss = u32::from_be_bytes(reply[TCP_OFF + 4..TCP_OFF + 8].try_into().unwrap());
    inject(Seg {
        flags: FLAG_ACK,
        ack: iss.wrapping_add(1),
        ..syn(local, 22, peer, 45000, 101)
    });
    if !matches!(tcp_core::accept(id), Ok(Some(_))) {
        return TestResult::Fail("SSH peer could not complete handshake");
    }
    TestResult::Pass
}
kernel_test_in!("net/tcp/robust", smoke_passive_open_uses_egress_neighbour);

fn smoke_bound_listeners_reply_and_accept_on_their_device() -> TestResult {
    let local_a = [10, 11, 12, 1];
    let local_b = [10, 11, 12, 3];
    let peer = reset("listen-a", local_a);
    let mac_b = [2, 0, 0, 0, 0, 0x32];
    iface::register("listen-b", mac_b, capture_send);
    iface::add_addr("listen-b", local_b, 24);
    let peer_mac = [2, 1, 2, 3, 4, 5];
    arp_cache::insert("listen-b", peer, peer_mac);
    let a = iface::ifindex_of("listen-a").unwrap();
    let b = iface::ifindex_of("listen-b").unwrap();
    let listen_a = tcp_core::listen_on_in(0, [0; 4], 22, 1, a).unwrap();
    let listen_b = tcp_core::listen_on_in(0, [0; 4], 22, 1, b).unwrap();
    let _ = drain();
    let segment = |seq| syn(local_b, 22, peer, 45000, seq);
    tcp_core::handle_segment_on(0, peer, local_b, &tcp_bytes(segment(100)), b);
    let frames = drain();
    let replies = tcp_frames(&frames);
    let [reply] = replies.as_slice() else {
        return TestResult::Fail("missing bound SYN-ACK");
    };
    if reply[..6] != peer_mac || reply[6..12] != mac_b || frame_flags(reply) != FLAG_SYN | FLAG_ACK
    {
        return TestResult::Fail("bound SYN-ACK left through the wrong device");
    }
    let iss = u32::from_be_bytes(reply[TCP_OFF + 4..TCP_OFF + 8].try_into().unwrap());
    let ack = tcp_bytes(Seg {
        flags: FLAG_ACK,
        ack: iss.wrapping_add(1),
        ..segment(101)
    });
    tcp_core::handle_segment_on(0, peer, local_b, &ack, b);
    let Ok(Some(child)) = tcp_core::accept(listen_b) else {
        return TestResult::Fail("bound listener did not receive the connection");
    };
    if __with_tcb(child, |t| t.oif) != Some(b) || tcp_core::accept(listen_a) != Ok(None) {
        return TestResult::Fail("accepted connection lost its device binding");
    }
    TestResult::Pass
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_bound_listeners_reply_and_accept_on_their_device
);

/// `(sequence, acknowledgement)` of a captured IPv4 TCP frame.
fn frame_seq_ack(f: &[u8]) -> (u32, u32) {
    let word = |at: usize| u32::from_be_bytes([f[at], f[at + 1], f[at + 2], f[at + 3]]);
    (word(TCP_OFF + 4), word(TCP_OFF + 8))
}

/// `tcp_check_req`: a half-open child completes only on the acknowledgement
/// of our initial sequence number plus one. Any other number is reset with
/// `<SEQ=SEG.ACK><CTL=RST>`, a segment outside the advertised window gets an
/// ACK, a RST there is ignored, and after all of them the real peer still
/// completes the handshake, timestamps included.
fn smoke_half_open_child_takes_only_the_exact_ack() -> TestResult {
    const IFACE: &str = "tcp-rob-ack";
    const PORT: u16 = 7_798;
    let local = [10, 0, 119, 1];
    let peer = reset(IFACE, local);
    let Ok(listener) = listen(local, PORT, 4) else {
        return TestResult::Fail("setup: listen failed");
    };
    let _ = drain();
    inject(Seg {
        options: ts_option(1_000, 0),
        ..syn(local, PORT, peer, 45_100, 100)
    });
    let frames = drain();
    let tcp = tcp_frames(&frames);
    let [reply] = tcp.as_slice() else {
        return TestResult::Fail("setup: expected one SYN-ACK");
    };
    let iss = frame_seq_ack(reply).0;

    for off in [0, 2, 3, 0x4000_0000, 0x8000_0000, 0xffff_ffff] {
        let ack = iss.wrapping_add(off);
        inject(Seg {
            flags: FLAG_ACK,
            ack,
            options: ts_option(0x4000_0000, 0),
            payload: b"early",
            ..syn(local, PORT, peer, 45_100, 101)
        });
        if tcp_core::listen_has_pending(listener) {
            return TestResult::Fail("a wrong acknowledgement completed the handshake");
        }
        let frames = drain();
        let tcp = tcp_frames(&frames);
        let [rst] = tcp.as_slice() else {
            return TestResult::Fail("a wrong acknowledgement was not answered with one segment");
        };
        if frame_flags(rst) != FLAG_RST || frame_seq_ack(rst).0 != ack {
            return TestResult::Fail("a wrong acknowledgement was not answered with its reset");
        }
    }

    // The exact number, but far outside the window: an ACK, no connection.
    inject(Seg {
        flags: FLAG_ACK,
        ack: iss.wrapping_add(1),
        ..syn(local, PORT, peer, 45_100, 101 + 0x10_0000)
    });
    let frames = drain();
    let tcp = tcp_frames(&frames);
    let [ack] = tcp.as_slice() else {
        return TestResult::Fail("an out-of-window segment was not answered with one segment");
    };
    if frame_flags(ack) != FLAG_ACK || frame_seq_ack(ack) != (iss.wrapping_add(1), 101) {
        return TestResult::Fail("an out-of-window segment was not answered with our ACK");
    }

    // Resets outside the window.
    inject(Seg {
        flags: FLAG_RST | FLAG_ACK,
        ack: iss.wrapping_add(1),
        ..syn(local, PORT, peer, 45_100, 99)
    });
    inject(Seg {
        flags: FLAG_RST,
        ..syn(local, PORT, peer, 45_100, 101 + 0x10_0000)
    });
    if !tcp_frames(&drain()).is_empty() {
        return TestResult::Fail("a refused reset was answered");
    }
    // The peer's retransmitted SYN.
    inject(Seg {
        options: ts_option(1_000, 0),
        ..syn(local, PORT, peer, 45_100, 100)
    });
    let _ = drain();
    if tcp_core::listen_has_pending(listener)
        || __with_tcb(listener, |t| t.syn_queue_len) != Some(1)
    {
        return TestResult::Fail("a refused reset or a repeated SYN disturbed the half-open child");
    }

    inject(Seg {
        flags: FLAG_ACK,
        ack: iss.wrapping_add(1),
        options: ts_option(1_001, 0),
        payload: b"hi",
        ..syn(local, PORT, peer, 45_100, 101)
    });
    let Ok(Some(child)) = tcp_core::accept(listener) else {
        return TestResult::Fail("the exact acknowledgement did not complete the handshake");
    };
    let mut buf = [0u8; 8];
    if recv_errno(child, &mut buf) != Ok(2) || buf[..2] != *b"hi" {
        return TestResult::Fail("data on the handshake's last ACK was not delivered");
    }
    // `TCP_MSS_DEFAULT`.
    if __with_tcb(child, |t| (t.opts.peer_mss, t.cong.mss)) != Some((536, 536)) {
        return TestResult::Fail("a SYN without an MSS did not stand for 536 bytes");
    }
    tcp_core::remove_tcb(child);
    tcp_core::remove_tcb(listener);
    let _ = drain();
    iface::unregister(IFACE);
    TestResult::Pass
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_half_open_child_takes_only_the_exact_ack
);

/// `tcp_make_synack`: a connection announces no more than the `TCP_MAXSEG` of its
/// listener, which may be as small as 88 (`TCP_MIN_MSS`), and sends no larger
/// segments than the peer announced, down to `tcp_min_snd_mss`.
fn smoke_small_segment_sizes() -> TestResult {
    const PORT: u16 = 40_131;
    let local = [10, 0, 137, 1];
    let peer = reset("tcp-rob-smallmss", local);
    let Ok(listener) = listen(local, PORT, 4) else {
        return TestResult::Fail("setup: listen failed");
    };
    let mut ok = tcp_core::setsockopt_int(listener, tcp_core::TCP_MAXSEG, 100).is_ok();
    inject(Seg {
        options: vec![2, 4, 0, 60],
        ..syn(local, PORT, peer, 45_110, 100)
    });
    let frames = drain();
    let tcp = tcp_frames(&frames);
    ok &=
        matches!(tcp.as_slice(), [answer] if answer[TCP_OFF + 20..TCP_OFF + 24] == [2, 4, 0, 100]);
    if let [answer] = tcp.as_slice() {
        inject(Seg {
            flags: FLAG_ACK,
            ack: frame_seq_ack(answer).0.wrapping_add(1),
            ..syn(local, PORT, peer, 45_110, 101)
        });
    }
    let child = tcp_core::accept(listener).ok().flatten();
    let size = child.and_then(|id| __with_tcb(id, tcp_core::path_mss));
    if let Some(id) = child {
        tcp_core::remove_tcb(id);
    }
    tcp_core::remove_tcb(listener);
    let _ = drain();
    iface::unregister("tcp-rob-smallmss");
    match ok && size == Some(60) {
        true => TestResult::Pass,
        false => TestResult::Fail("the sizes that the two ends asked for do not hold"),
    }
}
kernel_test_in!("net/tcp/robust", smoke_small_segment_sizes);

/// A peer that refuses our SYN-ACK resets it at exactly the sequence number
/// we acknowledged: the half-open child goes and its queue slot is free.
fn smoke_half_open_child_reset_by_its_peer() -> TestResult {
    const IFACE: &str = "tcp-rob-ackrst";
    const PORT: u16 = 7_799;
    let local = [10, 0, 120, 1];
    let peer = reset(IFACE, local);
    let Ok(listener) = listen(local, PORT, 4) else {
        return TestResult::Fail("setup: listen failed");
    };
    inject(syn(local, PORT, peer, 45_101, 100));
    if __with_tcb(listener, |t| t.syn_queue_len) != Some(1) {
        return TestResult::Fail("setup: the SYN left no half-open child");
    }
    inject(Seg {
        flags: FLAG_RST,
        ..syn(local, PORT, peer, 45_101, 101)
    });
    if __with_tcb(listener, |t| t.syn_queue_len) != Some(0) {
        return TestResult::Fail("the peer's reset did not end the half-open child");
    }
    tcp_core::remove_tcb(listener);
    let _ = drain();
    iface::unregister(IFACE);
    TestResult::Pass
}
kernel_test_in!("net/tcp/robust", smoke_half_open_child_reset_by_its_peer);

/// `tcp_check_req`: a reset in the window of a half-open child, but not at exactly
/// the sequence number we acknowledged, is answered with a challenge ACK, with data
/// or without, once per `tcp_invalid_ratelimit`, and changes nothing. At exactly that
/// number it ends the child whatever it acknowledges, and is not answered.
fn smoke_half_open_child_challenges_an_inexact_reset() -> TestResult {
    const IFACE: &str = "tcp-rob-ackrst2";
    const PORT: u16 = 7_809;
    let local = [10, 0, 148, 1];
    let peer = reset(IFACE, local);
    let result = (|| -> Result<(), &'static str> {
        let listener = listen(local, PORT, 4).map_err(|()| "setup: listen failed")?;
        // The flags and numbers of what comes back for one segment.
        let exchange = |seq, ack, flags, payload| {
            let _ = drain();
            inject(Seg {
                flags,
                ack,
                payload,
                ..syn(local, PORT, peer, 45_102, seq)
            });
            let frames = drain();
            let answers = tcp_frames(&frames);
            let answers = answers.iter().map(|f| (frame_flags(f), frame_seq_ack(f)));
            answers.collect::<Vec<_>>()
        };
        let none: &[u8] = &[];
        let [(_, (iss, 101))] = exchange(100, 0, FLAG_SYN, none)[..] else {
            return Err("setup: expected one SYN-ACK");
        };
        let child = tcp_core::snapshot()
            .iter()
            .find(|t| t.remote_port == 45_102)
            .map(|t| t.id)
            .ok_or("setup: no half-open child")?;
        let queued = || __with_tcb(listener, |t| t.syn_queue_len);
        let stats = [Mib::ChallengeAck, Mib::AckSkippedChallenge];
        let challenge = (FLAG_ACK, (iss.wrapping_add(1), 101));
        for (seq, ack, flags, payload) in [
            (102, 0, FLAG_RST, none),
            (10_101, iss.wrapping_add(1), FLAG_RST | FLAG_ACK, none),
            // Its number is before the window, its data reaches into it.
            (99, 0, FLAG_RST, b"data".as_slice()),
        ] {
            let _ = __with_tcb_mut(child, |t| t.last_oow_ack_cycles = 0);
            let mut answers = Vec::new();
            let counts = counted(stats, || {
                answers = exchange(seq, ack, flags, payload);
                answers.extend(exchange(seq, ack, flags, payload));
            });
            if answers != [challenge] || counts != [1, 1] {
                return Err("an inexact reset did not get one challenge ACK in a while");
            }
            if queued() != Some(1) {
                return Err("an inexact reset ended the half-open child");
            }
        }
        let mut answers = Vec::new();
        let counts = counted([Mib::EmbryonicRsts, Mib::ChallengeAck], || {
            answers = exchange(101, iss.wrapping_add(77), FLAG_RST | FLAG_ACK, none);
        });
        if queued() != Some(0) || counts != [1, 0] {
            return Err("a reset at the exact number did not end the half-open child");
        }
        if !answers.is_empty() {
            return Err("a reset that ended the half-open child was answered");
        }
        Ok(())
    })();
    tcp_core::__reset_for_test();
    let _ = drain();
    iface::unregister(IFACE);
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_half_open_child_challenges_an_inexact_reset
);

/// RFC 9293 §3.10.7.3 (`tcp_rcv_synsent_state_process`): while connecting,
/// an acknowledgement of anything but our SYN is reset and changes nothing;
/// the real answer still completes the open, whatever the size of its
/// timestamp. The first wrong acknowledgement brings the next SYN forward.
fn smoke_syn_sent_takes_only_the_answer_to_its_syn() -> TestResult {
    const IFACE: &str = "tcp-rob-synsent";
    const TSVAL: u32 = 0x9000_0000;
    let local = [10, 0, 122, 1];
    let peer = reset(IFACE, local);
    let Ok(id) = tcp_core::connect_start_in(0, peer, 80, tcp_core::ConnectOptions::default())
    else {
        return TestResult::Fail("setup: connect_start_in failed");
    };
    let (lport, iss) = __with_tcb(id, |t| (t.local_port, t.iss)).unwrap_or((0, 0));
    let _ = drain();
    let answer = |flags, ack| Seg {
        flags,
        ack,
        options: ts_option(TSVAL, 0),
        ..syn(local, lport, peer, 80, 500)
    };
    for off in [0u32, 2, 3, 0x4000_0000, 0x8000_0001, 0xffff_ffff] {
        for flags in [FLAG_SYN | FLAG_ACK, FLAG_ACK] {
            let ack = iss.wrapping_add(off);
            inject(answer(flags, ack));
            let frames = drain();
            // The SYN's timer runs meanwhile.
            let mut tcp = tcp_frames(&frames);
            tcp.retain(|f| frame_flags(f) != FLAG_SYN);
            let [rst] = tcp.as_slice() else {
                return TestResult::Fail("a wrong acknowledgement was not answered once");
            };
            let two_ms = narf_scheduler::narf_time::ns_to_cycles(2_000_000);
            let soon = narf_scheduler::narf_time::now_cycles().wrapping_add(two_ms);
            let hurried = __with_tcb(id, |t| t.rto_count > 0 || t.retx_deadline_cycles <= soon);
            if hurried != Some(true) {
                return TestResult::Fail("a wrong acknowledgement did not hurry the next SYN");
            }
            if frame_flags(rst) != FLAG_RST || frame_seq_ack(rst).0 != ack {
                return TestResult::Fail("a wrong acknowledgement was not reset");
            }
            let left = __with_tcb(id, |t| (t.state, t.snd_una, t.opts.ts_recent));
            if left != Some((TcpState::SynSent, iss, 0)) {
                return TestResult::Fail("a wrong acknowledgement changed the connecting socket");
            }
        }
    }
    // The right number without a SYN is nothing to act on.
    inject(answer(FLAG_ACK, iss.wrapping_add(1)));
    let frames = drain();
    if tcp_frames(&frames)
        .iter()
        .any(|f| frame_flags(f) != FLAG_SYN)
        || __with_tcb(id, |t| t.state) != Some(TcpState::SynSent)
    {
        return TestResult::Fail("an ACK without SYN was acted on while connecting");
    }
    inject(answer(FLAG_SYN | FLAG_ACK, iss.wrapping_add(1)));
    let state = __with_tcb(id, |t| (t.state, t.rcv_nxt, t.opts.ts_recent));
    if state != Some((TcpState::Established, 501, TSVAL)) {
        return TestResult::Fail("the answer to our SYN did not complete the open");
    }
    inject(Seg {
        seq: 501,
        options: ts_option(TSVAL + 1, 0),
        payload: b"hi",
        ..answer(FLAG_ACK, iss.wrapping_add(1))
    });
    let mut buf = [0u8; 8];
    if recv_errno(id, &mut buf) != Ok(2) || buf[..2] != *b"hi" {
        return TestResult::Fail("the peer's first data was not delivered");
    }
    tcp_core::remove_tcb(id);
    let _ = drain();
    iface::unregister(IFACE);
    TestResult::Pass
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_syn_sent_takes_only_the_answer_to_its_syn
);

/// How far each of `stats` moves while `run` runs.
fn counted<const N: usize>(stats: [Mib; N], run: impl FnOnce()) -> [u64; N] {
    let before = stats.map(|stat| mib::get(0, stat));
    run();
    let mut grown = stats.map(|stat| mib::get(0, stat));
    for (now, before) in grown.iter_mut().zip(before) {
        *now -= before;
    }
    grown
}

/// The answer to a SYN or SYN-ACK of ours echoes a timestamp one of them
/// carried. While connecting any other echo is reset; a half-open child
/// answers it with an ACK. Neither changes the connection. The window of a
/// SYN-ACK counts as it stands, whatever scale comes with it.
fn smoke_handshake_echoes_must_be_ours() -> TestResult {
    const IFACE: &str = "tcp-rob-echo";
    const PORT: u16 = 7_803;
    let local = [10, 0, 131, 1];
    let peer = reset(IFACE, local);
    let result = (|| -> Result<(), &'static str> {
        let id = tcp_core::connect_start_in(0, peer, 80, tcp_core::ConnectOptions::default())
            .map_err(|_| "setup: connect_start_in failed")?;
        let (lport, iss, sent) = __with_tcb(id, |t| (t.local_port, t.iss, t.syn_tsval))
            .ok_or("setup: the connection is gone")?;
        let (first, _) = sent.ok_or("the SYN's timestamp was not noted")?;
        let answer = |flags, tsecr| {
            inject(Seg {
                flags,
                ack: iss.wrapping_add(1),
                options: ts_option(700, tsecr),
                ..syn(local, lport, peer, 80, 500)
            });
        };
        let _ = drain();
        let refused = counted([Mib::PawsActive], || {
            answer(FLAG_SYN | FLAG_ACK, first.wrapping_sub(1));
            answer(FLAG_RST | FLAG_ACK, first.wrapping_sub(1));
        });
        let frames = drain();
        let resets = tcp_frames(&frames);
        if refused != [2] || resets.len() != 1 || frame_flags(resets[0]) != FLAG_RST {
            return Err("an echo from before our SYN was not reset");
        }
        if __with_tcb(id, |t| t.state) != Some(TcpState::SynSent) {
            return Err("an echo from before our SYN changed the connecting socket");
        }
        inject(Seg {
            flags: FLAG_SYN | FLAG_ACK,
            ack: iss.wrapping_add(1),
            window: 1_000,
            options: encode_syn_options(1_300, 3, 700, first, SynOptionPolicy::ALL),
            ..syn(local, lport, peer, 80, 500)
        });
        let opened = __with_tcb(id, |t| (t.state, t.opts.peer_wscale, t.snd_wnd));
        if opened != Some((TcpState::Established, 3, 1_000)) {
            return Err("the echo of our SYN did not open, or a SYN-ACK's window was scaled");
        }

        let listener = listen(local, PORT, 4).map_err(|()| "setup: listen failed")?;
        let _ = drain();
        inject(Seg {
            options: encode_syn_options(1_300, 3, 2_000, 0, SynOptionPolicy::ALL),
            ..syn(local, PORT, peer, 45_400, 100)
        });
        let frames = drain();
        let synacks = tcp_frames(&frames);
        let [synack] = synacks.as_slice() else {
            return Err("setup: expected one SYN-ACK");
        };
        let iss = frame_seq_ack(synack).0;
        let hdr_len = usize::from(synack[TCP_OFF + 12] >> 4) * 4;
        let offered = ParsedOptions::parse(&synack[TCP_OFF + 20..TCP_OFF + hdr_len]);
        let (tsval, _) = offered.timestamps.ok_or("setup: no timestamp offered")?;
        let last_ack = |tsecr| {
            inject(Seg {
                flags: FLAG_ACK,
                ack: iss.wrapping_add(1),
                options: ts_option(2_001, tsecr),
                ..syn(local, PORT, peer, 45_400, 101)
            });
        };
        let refused = counted([Mib::TsecrRejected], || last_ack(tsval.wrapping_add(1)));
        let frames = drain();
        let answers = tcp_frames(&frames);
        if refused != [1] || answers.len() != 1 || frame_flags(answers[0]) != FLAG_ACK {
            return Err("an echo no SYN-ACK carried was not answered with an ACK");
        }
        if tcp_core::listen_has_pending(listener) {
            return Err("an echo no SYN-ACK carried completed the handshake");
        }
        last_ack(tsval);
        if !tcp_core::listen_has_pending(listener) {
            return Err("the echo of our SYN-ACK did not complete the handshake");
        }
        Ok(())
    })();
    tcp_core::__reset_for_test();
    let _ = drain();
    iface::unregister(IFACE);
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("net/tcp/robust", smoke_handshake_echoes_must_be_ours);

/// `tcp_check_req`: a peer that sends its SYN again has not seen our SYN-ACK
/// and gets the same one again, at most once per `tcp_invalid_ratelimit`.
fn smoke_repeated_syn_gets_its_synack_again() -> TestResult {
    const IFACE: &str = "tcp-rob-resyn";
    const PORT: u16 = 7_804;
    let local = [10, 0, 132, 1];
    let peer = reset(IFACE, local);
    let Ok(listener) = listen(local, PORT, 4) else {
        return TestResult::Fail("setup: listen failed");
    };
    let send_syn = || {
        inject(syn(local, PORT, peer, 45_500, 100));
        let frames = drain();
        let tcp = tcp_frames(&frames);
        let answers = tcp
            .iter()
            .filter(|f| frame_flags(f) == FLAG_SYN | FLAG_ACK)
            .map(|f| frame_seq_ack(f));
        answers.collect::<Vec<_>>()
    };
    let _ = drain();
    let first = send_syn();
    let again = send_syn();
    let mut third = Vec::new();
    let skipped = counted([Mib::AckSkippedSynRecv], || third = send_syn());
    let half_open = __with_tcb(listener, |t| t.syn_queue_len);
    tcp_core::remove_tcb(listener);
    let _ = drain();
    iface::unregister(IFACE);
    if first.len() != 1 || first != again {
        return TestResult::Fail("a repeated SYN did not get the same SYN-ACK");
    }
    if !third.is_empty() || skipped != [1] {
        return TestResult::Fail("the answers to a repeated SYN are not limited");
    }
    if half_open != Some(1) {
        return TestResult::Fail("a repeated SYN took another place in the SYN queue");
    }
    TestResult::Pass
}
kernel_test_in!("net/tcp/robust", smoke_repeated_syn_gets_its_synack_again);

/// `tcp_init_transfer`: a connection starts with 10 segments, and with one if
/// more than one SYN-ACK was resent, a timeout among the reasons, unless the
/// peer echoes the timestamp of the first (`tcp_try_undo_spurious_syn`).
fn smoke_initial_window_after_resent_synacks() -> TestResult {
    const IFACE: &str = "tcp-rob-iw";
    const PORT: u16 = 7_808;
    let local = [10, 0, 142, 1];
    let peer = reset(IFACE, local);
    narf_lib::sysctl::ipv4::__reset_for_test();
    let result = (|| -> Result<(), &'static str> {
        let listener = listen(local, PORT, 4).map_err(|()| "setup: listen failed")?;
        // (repeated SYNs, timeouts, whether the first SYN-ACK is echoed,
        // segments).
        let cases: [(u32, u32, bool, u32); 6] = [
            (0, 0, false, 10),
            (2, 0, false, 10),
            (0, 1, false, 10),
            (0, 2, false, 1),
            (1, 1, false, 1),
            (0, 2, true, 10),
        ];
        for (pport, (repeated, timeouts, echo_first, segs)) in (45_700_u16..).zip(cases) {
            let offer = || {
                inject(Seg {
                    options: encode_syn_options(1_300, 3, 2_000, 0, SynOptionPolicy::ALL),
                    ..syn(local, PORT, peer, pport, 100)
                });
            };
            offer();
            let child = tcp_core::snapshot()
                .iter()
                .find(|t| t.remote_port == pport)
                .map(|t| t.id)
                .ok_or("setup: no half-open child")?;
            // The first SYN-ACK left a while ago.
            let _ = __with_tcb_mut(child, |t| {
                let sent = t.syn_tsval;
                t.syn_tsval = sent.map(|(first, last)| (first.wrapping_sub(100), last));
            });
            for _ in 0..repeated {
                let _ = __with_tcb_mut(child, |t| t.last_oow_ack_cycles = 0);
                offer();
            }
            for _ in 0..timeouts {
                let _ = __with_tcb_mut(child, |t| t.retx_deadline_cycles = 1);
                tick(child);
            }
            let (iss, sent, resent) = __with_tcb(child, |t| (t.iss, t.syn_tsval, t.total_retrans))
                .ok_or("setup: the half-open child is gone")?;
            if resent != repeated + timeouts {
                return Err("setup: the SYN-ACK was not resent as often as asked");
            }
            let (first, last) = sent.ok_or("the SYN-ACK's timestamp was not noted")?;
            inject(Seg {
                flags: FLAG_ACK,
                ack: iss.wrapping_add(1),
                options: ts_option(2_001, if echo_first { first } else { last }),
                ..syn(local, PORT, peer, pport, 101)
            });
            if tcp_core::accept(listener) != Ok(Some(child)) {
                return Err("setup: the handshake did not complete");
            }
            if __with_tcb(child, |t| t.cong.cwnd) != Some(segs) {
                return Err("the connection starts with another window");
            }
            tcp_core::remove_tcb(child);
        }
        Ok(())
    })();
    tcp_core::__reset_for_test();
    let _ = drain();
    iface::unregister(IFACE);
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("net/tcp/robust", smoke_initial_window_after_resent_synacks);

/// `tcp_check_req`, `embryonic_reset`: another SYN in the window of a
/// half-open child, alone or on the ACK that would complete it, is answered
/// with a reset and ends the child. The peer's next SYN opens a new one.
fn smoke_another_syn_ends_a_half_open_child() -> TestResult {
    const IFACE: &str = "tcp-rob-resyn2";
    const PORT: u16 = 7_805;
    let local = [10, 0, 138, 1];
    let peer = reset(IFACE, local);
    let result = (|| -> Result<(), &'static str> {
        let listener = listen(local, PORT, 4).map_err(|()| "setup: listen failed")?;
        let queued = || __with_tcb(listener, |t| t.syn_queue_len);
        // Send one segment; the flags and numbers of its only answer.
        let exchange = |seq, ack, flags| {
            let _ = drain();
            inject(Seg {
                flags,
                ack,
                ..syn(local, PORT, peer, 45_600, seq)
            });
            let frames = drain();
            let tcp = tcp_frames(&frames);
            match tcp.as_slice() {
                [reply] => Some((frame_flags(reply), frame_seq_ack(reply))),
                _ => None,
            }
        };
        for with_ack in [false, true] {
            let Some((_, (iss, _))) = exchange(100, 0, FLAG_SYN) else {
                return Err("setup: a SYN got no answer");
            };
            if queued() != Some(1) {
                return Err("setup: no half-open child");
            }
            let mut answer = None;
            let resets = counted([Mib::EmbryonicRsts], || {
                answer = match with_ack {
                    true => exchange(300, iss.wrapping_add(1), FLAG_SYN | FLAG_ACK),
                    false => exchange(300, 0, FLAG_SYN),
                };
            });
            // `tcp_v4_send_reset`: numbered by the segment it answers.
            let right = match (with_ack, answer) {
                (true, Some((flags, (seq, _)))) => flags == FLAG_RST && seq == iss.wrapping_add(1),
                (false, Some((flags, numbers))) => {
                    flags == FLAG_RST | FLAG_ACK && numbers == (0, 301)
                }
                (_, None) => false,
            };
            if !right || resets != [1] {
                return Err("another SYN on a half-open child was not reset");
            }
            if queued() != Some(0) || tcp_core::listen_has_pending(listener) {
                return Err("a half-open child outlived another SYN of its peer");
            }
        }
        Ok(())
    })();
    tcp_core::__reset_for_test();
    let _ = drain();
    iface::unregister(IFACE);
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("net/tcp/robust", smoke_another_syn_ends_a_half_open_child);

/// `tcp_disordered_ack_check`: of the segments that fail PAWS, a late ACK
/// without data is dropped, a slightly older repetition of the latest ACK is
/// processed, and any other is answered.
fn smoke_paws_failures_are_told_apart() -> TestResult {
    const IFACE: &str = "tcp-rob-pawsack";
    const PORT: u16 = 40_127;
    const RCV: u32 = 0x20000;
    const UNA: u32 = 0x10000;
    const RECENT: u32 = 10_000_000;
    const FAR: u32 = RECENT - 5_000_000;
    let local = [10, 0, 133, 1];
    let peer = reset(IFACE, local);
    let id = established(local, PORT, peer, 80);
    let _ = __with_tcb_mut(id, |t| {
        t.opts.timestamps_active = true;
        t.opts
            .store_ts_recent(RECENT, narf_scheduler::narf_time::now_cycles());
        t.rcv_wup = t.rcv_nxt;
        t.snd_wl1 = RCV;
        t.loss.probes_out = 1;
    });
    let stats = [
        Mib::PawsOldAck,
        Mib::PawsEstab,
        Mib::AckSkippedPaws,
        Mib::SynChallenge,
    ];
    // What it means if the case fails, the segment, its counters, how many
    // answers it gets, and whether it counts as a sign of life.
    let cases = [
        (
            "a late ACK that fails PAWS was not dropped in silence",
            RCV - 10,
            FLAG_ACK,
            FAR,
            "",
            [1, 0, 0, 0],
            0,
            false,
        ),
        (
            "old data that fails PAWS was not refused with an ACK",
            RCV,
            FLAG_ACK,
            FAR,
            "old",
            [0, 1, 0, 0],
            1,
            false,
        ),
        (
            "a stale ACK that fails PAWS was not refused with an ACK",
            RCV,
            FLAG_ACK,
            FAR,
            "",
            [0, 1, 0, 0],
            1,
            false,
        ),
        (
            "a second stale ACK was not held back and counted",
            RCV,
            FLAG_ACK,
            FAR,
            "",
            [0, 1, 1, 0],
            0,
            false,
        ),
        (
            "a SYN that fails PAWS was not judged as a SYN",
            RCV,
            FLAG_SYN,
            FAR,
            "",
            [0, 0, 0, 1],
            0,
            false,
        ),
        (
            "a repetition of the latest ACK was not processed",
            RCV,
            FLAG_ACK,
            RECENT - 20,
            "",
            [0; 4],
            0,
            true,
        ),
    ];
    let mut wrong = None;
    for (what, seq, flags, tsval, payload, want, answers, processed) in cases {
        let _ = drain();
        let got = counted(stats, || {
            inject(Seg {
                flags,
                ack: UNA,
                options: ts_option(tsval, 0),
                payload: payload.as_bytes(),
                ..syn(local, PORT, peer, 80, seq)
            });
        });
        let sent = tcp_frames(&drain()).len();
        let left = __with_tcb(id, |t| {
            (t.loss.probes_out == 0, t.rcv_nxt, t.opts.ts_recent)
        });
        if got != want || sent != answers || left != Some((processed, RCV, RECENT)) {
            wrong = Some(what);
            break;
        }
    }
    tcp_core::remove_tcb(id);
    let _ = drain();
    iface::unregister(IFACE);
    match wrong {
        None => TestResult::Pass,
        Some(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("net/tcp/robust", smoke_paws_failures_are_told_apart);

/// The limits on challenge ACKs are the sysctls' and what they hold back is
/// counted: `tcp_invalid_ratelimit` for a connection,
/// `tcp_challenge_ack_limit` for a namespace, where a number that is not above 0 is
/// next to no limit, as the sum wraps in Linux.
fn smoke_challenge_ack_limits_are_sysctls() -> TestResult {
    use narf_lib::sysctl::{ipv4, tcp};
    const IFACE: &str = "tcp-rob-challenge";
    const PORT: u16 = 40_128;
    let local = [10, 0, 134, 1];
    let peer = reset(IFACE, local);
    ipv4::__reset_for_test();
    let id = established(local, PORT, peer, 80);
    let _ = drain();
    // Two SYNs on the open connection: the counters and the answers.
    let two_syns = || {
        let stats = [
            Mib::SynChallenge,
            Mib::ChallengeAck,
            Mib::AckSkippedChallenge,
        ];
        let _ = __with_tcb_mut(id, |t| t.last_oow_ack_cycles = 0);
        let counts = counted(stats, || {
            inject(syn(local, PORT, peer, 80, 0x20000));
            inject(syn(local, PORT, peer, 80, 0x20000));
        });
        (counts, tcp_frames(&drain()).len())
    };
    let by_default = two_syns();
    tcp::INITIAL.invalid_ratelimit.set(0);
    let each = two_syns();
    // The limit of another namespace is not this one's.
    const OTHER: u64 = 0x7463_7003;
    tcp::init_namespace(OTHER, 0);
    tcp::of(OTHER).challenge_ack_limit.set(1);
    let elsewhere = two_syns();
    tcp::remove_namespace(OTHER);
    // One for a second, in which none was asked for yet.
    let limited = |limit| {
        tcp::INITIAL.challenge_ack_limit.set(limit);
        tcp::INITIAL
            .challenge_second
            .store(u64::MAX, ::core::sync::atomic::Ordering::Relaxed);
        two_syns()
    };
    let (one, negative) = (limited(1), limited(-1));
    ipv4::__reset_for_test();
    tcp_core::remove_tcb(id);
    iface::unregister(IFACE);
    if by_default != ([2, 1, 1], 1) {
        return TestResult::Fail("two challenge ACKs went out within tcp_invalid_ratelimit");
    }
    if each != ([2, 2, 0], 2) || elsewhere != each {
        return TestResult::Fail("tcp_invalid_ratelimit = 0 still holds answers back");
    }
    // The second may end between the two.
    if one != ([2, 1, 0], 1) && one != ([2, 2, 0], 2) {
        return TestResult::Fail("tcp_challenge_ack_limit does not limit a namespace");
    }
    if negative != ([2, 2, 0], 2) {
        return TestResult::Fail("a tcp_challenge_ack_limit below 0 holds answers back");
    }
    TestResult::Pass
}
kernel_test_in!("net/tcp/robust", smoke_challenge_ack_limits_are_sysctls);

/// `tcp_established_options`: when data goes out before the ACK, the D-SACK
/// block rides on its first segment, within the MSS, and on no other.
fn smoke_dsack_goes_out_with_data() -> TestResult {
    const IFACE: &str = "tcp-rob-dsackdata";
    const PORT: u16 = 40_132;
    const RCV: u32 = 0x20000;
    let local = [10, 0, 139, 1];
    let peer = reset(IFACE, local);
    let id = established(local, PORT, peer, 80);
    let block = SackBlock {
        left: RCV - 10,
        right: RCV,
    };
    let _ = __with_tcb_mut(id, |t| {
        t.opts.sack_active = true;
        t.opts.peer_mss = 1_000;
        t.nagle_enabled = false;
        t.sack_book.set_dsack(Some(block));
    });
    let _ = drain();
    let sent = send(id, &[7; 2_500]);
    let frames = drain();
    let left = __with_tcb(id, |t| t.sack_book.dsack());
    tcp_core::remove_tcb(id);
    iface::unregister(IFACE);
    if sent != Ok(2_500) {
        return TestResult::Fail("setup: send failed");
    }
    let blocks: Vec<Vec<SackBlock>> = tcp_frames(&frames)
        .iter()
        .map(|f| {
            let hdr_len = usize::from(f[TCP_OFF + 12] >> 4) * 4;
            let options = ParsedOptions::parse(&f[TCP_OFF + 20..TCP_OFF + hdr_len]);
            options.sack_iter().collect()
        })
        .collect();
    let [first, rest @ ..] = blocks.as_slice() else {
        return TestResult::Fail("setup: no data was sent");
    };
    if *first != [block] || left != Some(None) {
        return TestResult::Fail("the first data segment did not take the D-SACK block along");
    }
    if rest.is_empty() || rest.iter().any(|later| !later.is_empty()) {
        return TestResult::Fail("a D-SACK block was sent more than once");
    }
    let limit = IPV4_HDR_LEN + 20 + 1_000;
    if tcp_frames(&frames).iter().any(|f| frame_ip_len(f) > limit) {
        return TestResult::Fail("a D-SACK block made a segment larger than the MSS");
    }
    TestResult::Pass
}
kernel_test_in!("net/tcp/robust", smoke_dsack_goes_out_with_data);

/// `tcp_enter_quickack_mode`: a peer that sends data again has not had our ACK
/// for it, so the ACKs for its next segments are not delayed.
fn smoke_old_data_brings_quick_acks() -> TestResult {
    const IFACE: &str = "tcp-rob-quickack";
    const PORT: u16 = 40_241;
    let local = [10, 0, 147, 1];
    let peer = reset(IFACE, local);
    let id = established(local, PORT, peer, 80);
    let data = [7u8; 100];
    // How many ACKs go out at once for the peer's 100 bytes from `off` on.
    let arrive = |off: u32| {
        // Less than a full segment by any count.
        let _ = __with_tcb_mut(id, |t| t.rcv_mss_seen = 1_460);
        let _ = drain();
        inject(Seg {
            flags: FLAG_ACK,
            ack: 0x10000,
            payload: &data,
            ..syn(local, PORT, peer, 80, 0x20000 + off)
        });
        let frames = drain();
        tcp_frames(&frames).len()
    };
    let _ = arrive(0);
    let _ = __with_tcb_mut(id, crate::tcp::delack::__in_use);
    let acks = [arrive(100), arrive(100), arrive(200)];
    let left = __with_tcb(id, |t| t.quickack_left);
    tcp_core::remove_tcb(id);
    iface::unregister(IFACE);
    if acks != [0, 1, 1] {
        return TestResult::Fail("wrong ACKs before, for and after data that came again");
    }
    if left != Some(14) {
        return TestResult::Fail("old data did not bring sixteen quick ACKs");
    }
    TestResult::Pass
}
kernel_test_in!("net/tcp/robust", smoke_old_data_brings_quick_acks);

/// `tcp_timewait_state_process`: TIME-WAIT takes a bare ACK at RCV.NXT in
/// silence and answers any other segment but a reset, one without data at most
/// once per `tcp_invalid_ratelimit`.
fn smoke_time_wait_answers_unexpected_segments() -> TestResult {
    const IFACE: &str = "tcp-rob-twack";
    const PORT: u16 = 40_130;
    const RCV: u32 = 0x20000;
    let local = [10, 0, 136, 1];
    let peer = reset(IFACE, local);
    let id = time_wait(local, PORT, peer, 80);
    let _ = drain();
    let mut wrong = false;
    for (seq, flags, answers, skipped) in [
        (RCV + 5, FLAG_RST, 0, 0),
        (RCV, FLAG_ACK, 0, 0),
        (RCV - 5, FLAG_ACK, 1, 0),
        (RCV - 5, FLAG_ACK, 0, 1),
        // A FIN sent again is always acknowledged again.
        (RCV - 1, FLAG_ACK | FLAG_FIN, 1, 0),
        (RCV - 1, FLAG_ACK | FLAG_FIN, 1, 0),
    ] {
        let counts = counted([Mib::AckSkippedTimeWait], || {
            inject(Seg {
                flags,
                ack: 0x10000,
                ..syn(local, PORT, peer, 80, seq)
            });
        });
        wrong |= counts != [skipped] || tcp_frames(&drain()).len() != answers;
    }
    // A reset from before what the peer has sent since does not end it either.
    tw::__stamp(id, 1_000_000);
    let late = counted([Mib::PawsTimewait], || {
        inject(Seg {
            flags: FLAG_RST,
            options: ts_option(10, 0),
            ..syn(local, PORT, peer, 80, RCV)
        });
    });
    wrong |= late != [1] || !tcp_frames(&drain()).is_empty();
    let state = tw::__of(id).map(|(state, ..)| state);
    tw::__end(id);
    iface::unregister(IFACE);
    if wrong {
        return TestResult::Fail("TIME-WAIT did not answer as tcp_timewait_state_process does");
    }
    if state != Some(TcpState::TimeWait) {
        return TestResult::Fail("a segment other than an exact reset ended TIME-WAIT");
    }
    TestResult::Pass
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_time_wait_answers_unexpected_segments
);

/// `tcp_validate_incoming` and the ACK check of `tcp_ack`: on an open
/// connection a segment out of the window, with a SYN, without an ACK, or
/// acknowledging what was never sent delivers no data and leaves `ts_recent`
/// alone. A segment without an acknowledgement is dropped in silence, the others
/// are answered with our current ACK, the RFC 5961 ones at most once per
/// `tcp_invalid_ratelimit`. The peer's next real segment is processed as if none
/// had come.
fn smoke_refused_segment_changes_nothing() -> TestResult {
    const IFACE: &str = "tcp-rob-valid";
    const PORT: u16 = 40_122;
    const RCV: u32 = 0x20000;
    const UNA: u32 = 0x10000;
    let local = [10, 0, 123, 1];
    let peer = reset(IFACE, local);
    let id = established(local, PORT, peer, 80);
    let _ = __with_tcb_mut(id, |t| {
        t.opts.timestamps_active = true;
        t.opts
            .store_ts_recent(1_000, narf_scheduler::narf_time::now_cycles());
        t.rcv_wup = t.rcv_nxt;
    });
    let segment = |seq, ack, flags, tsval, payload| Seg {
        flags,
        ack,
        options: ts_option(tsval, 0),
        payload,
        ..syn(local, PORT, peer, 80, seq)
    };
    let cases = [
        (
            "old data was taken or not answered",
            RCV - 0x1_0000,
            UNA,
            FLAG_ACK,
            1,
        ),
        (
            "data past the window was taken or not answered",
            RCV + 0x100_0000,
            UNA,
            FLAG_ACK,
            1,
        ),
        (
            "an ACK of unsent data was taken or not answered",
            RCV,
            UNA + 1,
            FLAG_ACK,
            1,
        ),
        (
            "a far ACK was taken or not answered",
            RCV,
            UNA + 0x4000_0000,
            FLAG_ACK,
            1,
        ),
        (
            "an ACK from before the start was taken or not answered",
            RCV,
            UNA - 1,
            FLAG_ACK,
            1,
        ),
        ("a SYN was taken or not answered", RCV, 0, FLAG_SYN, 1),
        (
            "a SYN-ACK was taken or not answered",
            RCV,
            UNA,
            FLAG_SYN | FLAG_ACK,
            1,
        ),
        (
            "a segment without an ACK was taken or answered",
            RCV,
            0,
            0,
            0,
        ),
    ];
    for (what, seq, ack, flags, answers) in cases {
        let _ = __with_tcb_mut(id, |t| t.last_oow_ack_cycles = 0);
        let _ = drain();
        // A timestamp far ahead passes PAWS and must still not be taken.
        inject(segment(seq, ack, flags, 1_000 + 0x4000_0000, b"bad"));
        let frames = drain();
        let tcp = tcp_frames(&frames);
        if tcp.len() != answers
            || tcp
                .iter()
                .any(|f| frame_flags(f) != FLAG_ACK || frame_seq_ack(f) != (UNA, RCV))
        {
            return TestResult::Fail(what);
        }
        let left = __with_tcb(id, |t| {
            (
                t.state,
                t.rcv_nxt,
                t.snd_una,
                t.opts.ts_recent,
                t.recv_buf.is_idle(),
            )
        });
        if left != Some((TcpState::Established, RCV, UNA, 1_000, true)) {
            return TestResult::Fail(what);
        }
    }
    // Within the interval a second one goes unanswered.
    let _ = __with_tcb_mut(id, |t| {
        t.last_oow_ack_cycles = narf_scheduler::narf_time::now_cycles().max(1);
    });
    inject(segment(RCV, UNA - 1, FLAG_ACK, 1_000, b"bad"));
    if !tcp_frames(&drain()).is_empty() {
        return TestResult::Fail("challenge ACKs are not rate limited");
    }
    inject(segment(RCV, UNA, FLAG_ACK, 1_001, b"good"));
    let mut buf = [0u8; 8];
    if recv_errno(id, &mut buf) != Ok(4) || buf[..4] != *b"good" {
        return TestResult::Fail("the peer's own segment was not delivered");
    }
    if __with_tcb(id, |t| t.opts.ts_recent) != Some(1_001) {
        return TestResult::Fail("the peer's own segment did not advance ts_recent");
    }
    tcp_core::remove_tcb(id);
    let _ = drain();
    iface::unregister(IFACE);
    TestResult::Pass
}
kernel_test_in!("net/tcp/robust", smoke_refused_segment_changes_nothing);

/// A receive buffer made smaller on a live connection takes back nothing the
/// peer was told it may send: an ACK numbered inside the window advertised
/// before is still processed, one past it is not.
fn smoke_smaller_receive_buffer_keeps_the_advertised_window() -> TestResult {
    const IFACE: &str = "tcp-rob-rcvadv";
    const PORT: u16 = 40_126;
    const RCV: u32 = 0x20000;
    const UNA: u32 = 0x10000;
    let local = [10, 0, 128, 1];
    let peer = reset(IFACE, local);
    let id = established(local, PORT, peer, 80);
    let _ = __with_tcb_mut(id, |t| {
        t.opts.wscale_active = true;
        t.opts.our_wscale = 7;
        t.nagle_enabled = false;
    });
    let segment = |seq, ack, payload| Seg {
        flags: FLAG_ACK,
        ack,
        payload,
        ..syn(local, PORT, peer, 80, seq)
    };
    // Data past a gap is acknowledged at once, which advertises the window: the
    // whole buffer, and the same again when the buffer is smaller.
    inject(segment(RCV + 100, UNA, b"a"));
    let full = __with_tcb(id, |t| t.rcv_wnd).unwrap_or(0);
    if tcp_core::set_buffer_limits(id, None, Some(8_192)).is_err() {
        return TestResult::Fail("setup: SO_RCVBUF was rejected");
    }
    inject(segment(RCV + 200, UNA, b"b"));
    let small = __with_tcb(id, |t| t.rcv_wnd);
    if full <= 200_000 || small != Some(full) {
        return TestResult::Fail("a smaller buffer took back what was offered");
    }
    if send(id, &[7; 100]) != Ok(100) {
        return TestResult::Fail("setup: send failed");
    }
    let una = || __with_tcb(id, |t| t.snd_una);
    inject(segment(RCV + full + 1, UNA + 100, b""));
    if una() != Some(UNA) {
        return TestResult::Fail("an ACK past every advertised window was processed");
    }
    inject(segment(RCV + full, UNA + 100, b""));
    if una() != Some(UNA + 100) {
        return TestResult::Fail("an ACK inside the window advertised before was refused");
    }
    tcp_core::remove_tcb(id);
    let _ = drain();
    iface::unregister(IFACE);
    TestResult::Pass
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_smaller_receive_buffer_keeps_the_advertised_window
);

/// A segment delayed behind newer ACKs still carries good data: its old but
/// plausible acknowledgement number is accepted (RFC 5961 §5.2), without
/// taking its timestamp. One older than anything acknowledged is not.
fn smoke_late_ack_still_delivers_its_data() -> TestResult {
    const IFACE: &str = "tcp-rob-lateack";
    const PORT: u16 = 40_123;
    const RCV: u32 = 0x20000;
    const UNA: u32 = 0x10000;
    let local = [10, 0, 124, 1];
    let peer = reset(IFACE, local);
    let id = established(local, PORT, peer, 80);
    let _ = __with_tcb_mut(id, |t| {
        t.opts.timestamps_active = true;
        t.opts
            .store_ts_recent(1_000, narf_scheduler::narf_time::now_cycles());
        t.rcv_wup = t.rcv_nxt;
        t.nagle_enabled = false;
    });
    if send(id, &[7; 3_000]) != Ok(3_000) {
        return TestResult::Fail("setup: send failed");
    }
    let segment = |seq, ack, tsval, payload| Seg {
        flags: FLAG_ACK,
        ack,
        options: ts_option(tsval, 0),
        payload,
        ..syn(local, PORT, peer, 80, seq)
    };
    inject(segment(RCV, UNA + 3_000, 1_002, b""));
    if __with_tcb(id, |t| (t.snd_una, t.bytes_acked)) != Some((UNA + 3_000, 3_000)) {
        return TestResult::Fail("setup: the data was not acknowledged");
    }
    let _ = drain();
    inject(segment(RCV, UNA - 1, 1_003, b"bad"));
    if __with_tcb(id, |t| (t.rcv_nxt, t.opts.ts_recent)) != Some((RCV, 1_002)) {
        return TestResult::Fail("an ACK older than the connection was accepted");
    }
    inject(segment(RCV, UNA + 1_000, 1_003, b"late"));
    let mut buf = [0u8; 8];
    if recv_errno(id, &mut buf) != Ok(4) || buf[..4] != *b"late" {
        return TestResult::Fail("data with a late acknowledgement was not delivered");
    }
    if __with_tcb(id, |t| (t.snd_una, t.opts.ts_recent)) != Some((UNA + 3_000, 1_002)) {
        return TestResult::Fail("a late acknowledgement moved the sender or ts_recent");
    }
    tcp_core::remove_tcb(id);
    let _ = drain();
    iface::unregister(IFACE);
    TestResult::Pass
}
kernel_test_in!("net/tcp/robust", smoke_late_ack_still_delivers_its_data);

/// A simultaneous open is a connection of ours, not a listener's child: in
/// SYN-RECEIVED only a reset at exactly RCV.NXT ends it.
fn smoke_simultaneous_open_takes_only_the_exact_reset() -> TestResult {
    const IFACE: &str = "tcp-rob-simrst";
    const PORT: u16 = 40_124;
    let local = [10, 0, 125, 1];
    let peer = reset(IFACE, local);
    let id = __install_test_tcb(local, PORT, peer, 80, TcpState::SynSent);
    inject(syn(local, PORT, peer, 80, 500));
    if __with_tcb(id, |t| (t.state, t.rcv_nxt)) != Some((TcpState::SynReceived, 501)) {
        return TestResult::Fail("setup: the crossed SYN did not reach SYN-RECEIVED");
    }
    let _ = drain();
    let rst = |seq| {
        inject(Seg {
            flags: FLAG_RST,
            ..syn(local, PORT, peer, 80, seq)
        });
        tcp_frames(&drain()).len()
    };
    if rst(501 + 0x4000_0000) != 0 || rst(600) != 1 {
        return TestResult::Fail("want an answer to the in-window reset only");
    }
    if __with_tcb(id, |t| t.state) != Some(TcpState::SynReceived) {
        return TestResult::Fail("an inexact reset ended a simultaneous open");
    }
    let _ = rst(501);
    if lookup_tcb(id).is_some() {
        return TestResult::Fail("the exact reset did not end the open");
    }
    tcp_core::release(id);
    let _ = drain();
    iface::unregister(IFACE);
    TestResult::Pass
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_simultaneous_open_takes_only_the_exact_reset
);

/// After a retransmission timeout SND.NXT stays where it is, and so a pure ACK
/// is numbered with the highest sequence number sent (`tcp_acceptable_seq`):
/// the peer may hold everything up to there and refuse an ACK from before it.
fn smoke_ack_after_rto_is_in_the_peers_window() -> TestResult {
    const IFACE: &str = "tcp-rob-ackseq";
    const PORT: u16 = 40_125;
    let local = [10, 0, 126, 1];
    let peer = reset(IFACE, local);
    let id = established(local, PORT, peer, 80);
    let _ = __with_tcb_mut(id, |t| t.nagle_enabled = false);
    if send(id, &[7; 4_000]) != Ok(4_000) {
        return TestResult::Fail("setup: send failed");
    }
    let _ = __with_tcb_mut(id, |t| t.retx_deadline_cycles = 1);
    tick(id);
    if __with_tcb(id, |t| (t.loss.ca_state, t.snd_nxt)) != Some((CaState::Loss, 0x10000 + 4_000)) {
        return TestResult::Fail("setup: want Loss with SND.NXT unchanged");
    }
    // Data past a gap is acknowledged at once: the numbers of those ACKs.
    let ack_seq = |seq, ack, window| -> Vec<u32> {
        let _ = drain();
        inject(Seg {
            flags: FLAG_ACK,
            ack,
            window,
            payload: b"later",
            ..syn(local, PORT, peer, 80, seq)
        });
        tcp_frames(&drain())
            .iter()
            .filter(|f| frame_payload_len(f) == 0)
            .map(|f| frame_seq_ack(f).0)
            .collect()
    };
    if ack_seq(0x20000 + 100, 0x10000, 65535) != [0x10000 + 4_000] {
        return TestResult::Fail("the ACK is not numbered with the highest sequence sent");
    }
    // The peer takes some of it and shrinks its window to end before the
    // rest: then the ACK is numbered with the end of that window.
    if ack_seq(0x20000 + 200, 0x10000 + 1_000, 1_000) != [0x10000 + 2_000] {
        return TestResult::Fail("the ACK is not in the window the peer shrank");
    }
    tcp_core::remove_tcb(id);
    let _ = drain();
    iface::unregister(IFACE);
    TestResult::Pass
}
kernel_test_in!("net/tcp/robust", smoke_ack_after_rto_is_in_the_peers_window);

// ── SYN cookies ─────────────────────────────────────────────────────────

/// With its SYN queue full a listener answers further SYNs with cookies and
/// keeps nothing for them; the ACK that returns one opens the connection with
/// the options the SYN offered, and any other ACK is reset.
fn smoke_syn_cookie_completes_a_handshake() -> TestResult {
    let result = syn_cookie_handshake();
    narf_lib::sysctl::ipv4::__reset_for_test();
    tcp_core::__reset_for_test();
    let _ = drain();
    iface::unregister(COOKIE_IFACE);
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("net/tcp/robust", smoke_syn_cookie_completes_a_handshake);

const COOKIE_IFACE: &str = "tcp-rob-cookie";

fn syn_cookie_handshake() -> Result<(), &'static str> {
    use crate::tcp::mib::get;
    const PORT: u16 = 7_800;
    let local = [10, 0, 127, 1];
    let peer = reset(COOKIE_IFACE, local);
    let listener = listen(local, PORT, 0).map_err(|()| "setup: listen failed")?;
    let counted = || {
        [
            Mib::ReqQFullDoCookies,
            Mib::SyncookiesSent,
            Mib::SyncookiesRecv,
            Mib::SyncookiesFailed,
        ]
        .map(|stat| get(0, stat))
    };
    let before = counted();
    // Send a SYN with options; the reply's sequence number and options.
    let offer = |pport, seq| {
        inject(Seg {
            options: encode_syn_options(1_300, 3, 2_000, 0, SynOptionPolicy::ALL),
            ..syn(local, PORT, peer, pport, seq)
        });
        let frames = drain();
        let tcp = tcp_frames(&frames);
        let [reply] = tcp.as_slice() else {
            return Err("expected one answer to a SYN");
        };
        if frame_flags(reply) != FLAG_SYN | FLAG_ACK || frame_seq_ack(reply).1 != seq + 1 {
            return Err("a SYN was not answered with a SYN-ACK");
        }
        let hdr_len = usize::from(reply[TCP_OFF + 12] >> 4) * 4;
        let opts = ParsedOptions::parse(&reply[TCP_OFF + 20..TCP_OFF + hdr_len]);
        Ok((frame_seq_ack(reply).0, opts))
    };
    let ack_from = |pport, seq, ack, tsecr| Seg {
        flags: FLAG_ACK,
        ack,
        window: 1_000,
        options: ts_option(2_001, tsecr),
        payload: b"hi",
        ..syn(local, PORT, peer, pport, seq)
    };
    let queued = || __with_tcb(listener, |t| t.syn_queue_len);
    let is_reset = |ack: u32| {
        let frames = drain();
        let tcp = tcp_frames(&frames);
        matches!(tcp.as_slice(), [rst]
            if frame_flags(rst) == FLAG_RST && frame_seq_ack(rst).0 == ack)
            && !tcp_core::listen_has_pending(listener)
    };

    offer(45_200, 100)?;
    if queued() != Some(1) {
        return Err("setup: the first SYN is not in the SYN queue");
    }
    let (cookie, opts) = offer(45_201, 700)?;
    let known = |pport| tcp_core::snapshot().iter().any(|t| t.remote_port == pport);
    if queued() != Some(1) || known(45_201) {
        return Err("a listener kept something for a SYN it answered with a cookie");
    }
    let Some((tsval, 2_000)) = opts.timestamps else {
        return Err("the cookie SYN-ACK does not echo the SYN's timestamp");
    };
    if !opts.sack_permitted || opts.wscale.is_none() {
        return Err("the cookie SYN-ACK dropped options a timestamp can carry");
    }

    // Not this cookie, not this peer sequence number, not this port.
    for (pport, seq, ack) in [
        (45_201, 701, cookie.wrapping_add(0x101)),
        (45_201, 701, cookie.wrapping_add(0x4000_0001)),
        (45_201, 701 + 0x100, cookie.wrapping_add(1)),
        (45_202, 701, cookie.wrapping_add(1)),
    ] {
        inject(ack_from(pport, seq, ack, tsval));
        if !is_reset(ack) {
            return Err("an ACK that returns no cookie was not reset");
        }
    }
    // Nothing is acknowledged by a SYN-ACK to a listener, and a SYN with a
    // FIN asks for nothing.
    inject(Seg {
        flags: FLAG_SYN | FLAG_ACK,
        ack: 9,
        ..syn(local, PORT, peer, 45_203, 1)
    });
    if !is_reset(9) {
        return Err("a listener did not reset a SYN-ACK");
    }
    inject(Seg {
        flags: FLAG_SYN | FLAG_FIN,
        ..syn(local, PORT, peer, 45_203, 1)
    });
    if !tcp_frames(&drain()).is_empty() || known(45_203) {
        return Err("a listener answered a SYN with a FIN");
    }

    inject(ack_from(45_201, 701, cookie.wrapping_add(1), tsval));
    let Ok(Some(child)) = tcp_core::accept(listener) else {
        return Err("the returned cookie did not open a connection");
    };
    let settled = __with_tcb(child, |t| {
        (
            t.state,
            (t.snd_una, t.snd_nxt, t.snd_wnd),
            (t.opts.peer_mss, t.opts.peer_wscale),
            t.opts.sack_active && t.opts.timestamps_active && t.opts.wscale_active,
        )
    });
    let next = cookie.wrapping_add(1);
    if settled != Some((TcpState::Established, (next, next, 8_000), (1_300, 3), true)) {
        return Err("a cookie's connection lost what the SYN offered");
    }
    if __with_tcb(child, |t| t.rtt.srtt_ns != 0) != Some(true) {
        return Err("a cookie's connection took no round trip from the echo");
    }
    let mut buf = [0u8; 8];
    if recv_errno(child, &mut buf) != Ok(2) || buf[..2] != *b"hi" {
        return Err("data on the ACK that returned the cookie was not delivered");
    }
    let [full, sent, received, failed] = before;
    if counted() != [full + 1, sent + 1, received + 1, failed + 4] {
        return Err("the TcpExt counters do not match the cookies");
    }
    if queued() != Some(1) {
        return Err("a cookie's connection was charged to the SYN queue");
    }
    // The same ACK again belongs to the connection.
    inject(ack_from(45_201, 701, cookie.wrapping_add(1), tsval));
    if tcp_core::accept(listener) != Ok(None) {
        return Err("a repeated ACK opened a second connection");
    }
    let _ = drain();
    if send(child, b"yo") != Ok(2) {
        return Err("send on a cookie's connection failed");
    }
    let frames = drain();
    if !tcp_frames(&frames)
        .iter()
        .any(|f| frame_payload_len(f) == 2 && frame_seq_ack(f).0 == next)
    {
        return Err("a cookie's connection does not send from its cookie on");
    }

    // The peer's second SYN finds room and leaves a child before the ACK of
    // the first one's cookie arrives: that ACK is no reason to reset the peer.
    let (cookie, opts) = offer(45_206, 800)?;
    let tsval = opts.timestamps.map_or(0, |(tsval, _)| tsval);
    tcp_core::set_backlog(listener, 8);
    let (iss, _) = offer(45_206, 800)?;
    if iss == cookie || queued() != Some(2) {
        return Err("setup: the second SYN is not in the SYN queue");
    }
    inject(ack_from(45_206, 801, cookie.wrapping_add(1), tsval));
    if !tcp_frames(&drain()).is_empty() || queued() != Some(2) {
        return Err("a good cookie was refused because of a half-open child");
    }
    let ack = cookie.wrapping_add(0x101);
    inject(ack_from(45_206, 801, ack, tsval));
    if !is_reset(ack) {
        return Err("a half-open child did not reset an ACK of neither answer");
    }
    tcp_core::set_backlog(listener, 0);

    // Switched off, no cookie is given and none is taken back.
    let (cookie, opts) = offer(45_204, 900)?;
    let tsval = opts.timestamps.map_or(0, |(tsval, _)| tsval);
    narf_lib::sysctl::tcp::INITIAL.syncookies.set(0);
    inject(syn(local, PORT, peer, 45_205, 900));
    if !tcp_frames(&drain()).is_empty() {
        return Err("a SYN past the queue was answered with cookies off");
    }
    let ack = cookie.wrapping_add(1);
    inject(ack_from(45_204, 901, ack, tsval));
    if !is_reset(ack) {
        return Err("a cookie was taken back with cookies off");
    }
    Ok(())
}

/// A listener on any address takes no connection request that was sent to a
/// broadcast or multicast address (`tcp_v4_conn_request`).
fn smoke_broadcast_syn_opens_nothing() -> TestResult {
    const IFACE: &str = "tcp-rob-brdsyn";
    const PORT: u16 = 7_809;
    let local = [10, 0, 142, 1];
    let peer = reset(IFACE, local);
    let Ok(listener) = listen([0; 4], PORT, 4) else {
        return TestResult::Fail("setup: listen failed");
    };
    let answers = [[255; 4], [224, 0, 0, 1], [10, 0, 142, 255], local].map(|dst| {
        inject(syn(dst, PORT, peer, 45_400, 100));
        syn_acks(&drain())
    });
    let queued = __with_tcb(listener, |t| t.syn_queue_len);
    tcp_core::__reset_for_test();
    iface::unregister(IFACE);
    if answers != [0, 0, 0, 1] || queued != Some(1) {
        return TestResult::Fail("a SYN to a broadcast address was answered, or one to us was not");
    }
    TestResult::Pass
}
kernel_test_in!("net/tcp/robust", smoke_broadcast_syn_opens_nothing);

/// `unres_qlen_bytes`: a neighbour holds at most `UNRES_QLEN_BYTES` of queued
/// transmits; past it the oldest are dropped (never called), and the rest
/// run in order when the neighbour resolves.
fn smoke_neigh_queue_drops_oldest_past_unres_qlen_bytes() -> TestResult {
    use ::core::sync::atomic::{AtomicU32, Ordering};
    static SENT: AtomicU32 = AtomicU32::new(0);
    static ORDER_OK: AtomicU32 = AtomicU32::new(1);
    static LAST: AtomicU32 = AtomicU32::new(0);
    let local = [10, 0, 99, 1];
    let _ = reset("tcp-rob-neigh-q", local);
    SENT.store(0, Ordering::SeqCst);
    LAST.store(0, Ordering::SeqCst);
    ORDER_OK.store(1, Ordering::SeqCst);
    let peer = [10, 0, 99, 10];
    let chunk = arp_cache::UNRES_QLEN_BYTES / 4 - crate::raw_sock::SKB_TRUESIZE_OVERHEAD;
    for i in 1..=6u32 {
        crate::tcp_stack::neigh_output_in(
            0,
            peer,
            chunk,
            alloc::boxed::Box::new(move |mac| {
                if mac.is_some() {
                    SENT.fetch_add(1, Ordering::SeqCst);
                    if LAST.swap(i, Ordering::SeqCst) >= i {
                        ORDER_OK.store(0, Ordering::SeqCst);
                    }
                }
            }),
        );
    }
    if crate::arp_cache::__pending_count("tcp-rob-neigh-q", peer) != 4 {
        return TestResult::Fail("the queue did not cap at unres_qlen_bytes");
    }
    arp_reply("tcp-rob-neigh-q", local, peer, [0x52, 0x54, 0, 0, 0, 10]);
    if SENT.load(Ordering::SeqCst) != 4 || ORDER_OK.load(Ordering::SeqCst) != 1 {
        return TestResult::Fail("the four newest transmits must run, in order");
    }
    if LAST.load(Ordering::SeqCst) != 6 {
        return TestResult::Fail("the oldest transmits were not the ones dropped");
    }
    TestResult::Pass
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_neigh_queue_drops_oldest_past_unres_qlen_bytes
);

/// `gc_thresh3`: no more than that many neighbours hold a queue at once. The next
/// one is refused (`neigh_alloc`): it has no queue, table entry or timer, and those
/// that wait go on waiting. A neighbour with many frames costs the others nothing.
fn smoke_neigh_waiting_neighbours_stay_within_gc_thresh3() -> TestResult {
    const NAME: &str = "tcp-rob-neigh-n";
    let _ = reset(NAME, [10, 0, 99, 1]);
    let addr = |i: usize| [10, 98, (i >> 8) as u8, i as u8];
    let send = |i: usize| {
        crate::tcp_stack::neigh_output_on(0, NAME, addr(i), 60, alloc::boxed::Box::new(|_| {}));
    };
    let all = arp_cache::GC_THRESH3 + 8;
    for i in 0..all {
        send(i);
    }
    let waiting = arp_cache::pending_neighbours().len();
    let waits = |i: usize| {
        arp_cache::__pending_count(NAME, addr(i)) == 1
            && arp_cache::entry_state(NAME, addr(i)) == Some(arp_cache::ArpState::Incomplete)
    };
    // Neighbours of other tests can take some of the places.
    let kept = (0..all).take_while(|i| waits(*i)).count();
    let others_refused = (arp_cache::GC_THRESH3..all).all(|i| {
        arp_cache::__pending_count(NAME, addr(i)) == 0
            && arp_cache::entry_state(NAME, addr(i)).is_none()
            && crate::tcp_stack::__neigh_timer_pending(NAME, addr(i)).is_none()
    });
    // One neighbour's flood: small frames are charged for the memory each
    // one takes, and only that neighbour's frames are dropped for it.
    for _ in 0..1000 {
        send(0);
    }
    let busy_frames = arp_cache::__pending_count(NAME, addr(0));
    let others_kept = arp_cache::__pending_count(NAME, addr(1)) == 1;
    iface::unregister(NAME);
    let left = arp_cache::pending_neighbours()
        .iter()
        .any(|(_, name, _)| name == NAME);
    let _ = drain();
    if waiting > arp_cache::GC_THRESH3 {
        return TestResult::Fail("more than gc_thresh3 neighbours hold a queue");
    }
    if kept < 2 {
        return TestResult::Fail("those that wait lost their frames");
    }
    if !others_refused {
        return TestResult::Fail("a neighbour past gc_thresh3 was taken");
    }
    if busy_frames != arp_cache::UNRES_QLEN_BYTES / (60 + crate::raw_sock::SKB_TRUESIZE_OVERHEAD) {
        return TestResult::Fail("small frames are not charged their full size");
    }
    if !others_kept {
        return TestResult::Fail("one neighbour's flood dropped another's frame");
    }
    if left {
        return TestResult::Fail("an unregistered interface kept queued frames");
    }
    TestResult::Pass
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_neigh_waiting_neighbours_stay_within_gc_thresh3
);

// ── TIME-WAIT reuse ─────────────────────────────────────────────────────

/// A bare SYN from `peer:pport` to `local:lport` at `seq`.
fn syn(local: [u8; 4], lport: u16, peer: [u8; 4], pport: u16, seq: u32) -> Seg<'static> {
    Seg {
        src: peer,
        dst: local,
        sport: pport,
        dport: lport,
        seq,
        ack: 0,
        flags: FLAG_SYN,
        window: 65535,
        options: Vec::new(),
        payload: &[],
    }
}

fn syn_acks(frames: &[Vec<u8>]) -> usize {
    frames
        .iter()
        .filter(|f| frame_flags(f) & (FLAG_SYN | FLAG_ACK) == FLAG_SYN | FLAG_ACK)
        .count()
}

/// A new SYN for a 4-tuple in TIME-WAIT reopens it when its sequence number
/// is past RCV.NXT (Linux `tcp_timewait_state_process` → `TCP_TW_SYN`, then
/// `tcp_v4_rcv` hands it to the listener). Under connection churn through a
/// NAT the peer reuses a port while our side still holds it in TIME-WAIT;
/// dropping that SYN hung the new connection. A full SYN queue does not hold
/// it up, and our new sequence numbers start past the old ones.
fn smoke_time_wait_new_syn_reopens() -> TestResult {
    let local = [10, 0, 96, 1];
    let peer = reset("tcp-rob-twsyn", local);
    let Ok(listener) = listen(local, 7_795, 16) else {
        return TestResult::Fail("setup: listen failed");
    };
    __with_tcb_mut(listener, |t| t.syn_queue_len = 100);
    let old = time_wait(local, 7_795, peer, 40_100);
    let (old_nxt, rcv_nxt) = (0x10000u32, 0x20000u32);
    let _ = drain();
    inject(syn(
        local,
        7_795,
        peer,
        40_100,
        rcv_nxt.wrapping_add(100_000),
    ));
    if tw::__of(old).is_some() {
        return TestResult::Fail("a new SYN did not end TIME-WAIT");
    }
    let frames = drain();
    if syn_acks(&frames) != 1 {
        return TestResult::Fail("the listener did not answer the new SYN with a SYN-ACK");
    }
    let new_iss = tcp_frames(&frames).first().map(|f| frame_seq_ack(f).0);
    if new_iss != Some(old_nxt.wrapping_add(65_537)) {
        return TestResult::Fail("the reopened connection does not number from past the old one");
    }
    TestResult::Pass
}
kernel_test_in!("net/tcp/robust", smoke_time_wait_new_syn_reopens);

/// An old duplicate SYN (sequence at or before RCV.NXT, no newer timestamp)
/// leaves TIME-WAIT alone and is only ACKed; so is any SYN when nothing
/// listens on the port.
fn smoke_time_wait_old_syn_ignored() -> TestResult {
    let local = [10, 0, 97, 1];
    let peer = reset("tcp-rob-twold", local);
    if listen(local, 7_796, 16).is_err() {
        return TestResult::Fail("setup: listen failed");
    }
    let old = time_wait(local, 7_796, peer, 40_101);
    let state = |id| tw::__of(id).map(|(state, ..)| state);
    let rcv_nxt = 0x20000u32;
    let _ = drain();
    inject(syn(local, 7_796, peer, 40_101, rcv_nxt.wrapping_sub(1_000)));
    if state(old) != Some(TcpState::TimeWait) {
        return TestResult::Fail("an old duplicate SYN ended TIME-WAIT");
    }
    if syn_acks(&drain()) != 0 {
        return TestResult::Fail("an old duplicate SYN opened a connection");
    }
    // No listener: the TIME-WAIT connection stays, whatever the sequence.
    let alone = time_wait(local, 7_797, peer, 40_102);
    inject(syn(
        local,
        7_797,
        peer,
        40_102,
        rcv_nxt.wrapping_add(100_000),
    ));
    if state(alone) != Some(TcpState::TimeWait) {
        return TestResult::Fail("a SYN with no listener ended TIME-WAIT");
    }
    if syn_acks(&drain()) != 0 {
        return TestResult::Fail("a SYN with no listener opened a connection");
    }
    TestResult::Pass
}
kernel_test_in!("net/tcp/robust", smoke_time_wait_old_syn_ignored);

// ── Keepalive ───────────────────────────────────────────────────────────

/// Arm keepalive (1 s idle / 1 s interval / 3 probes) on `id` and make it
/// look idle for the full window, so the next tick is due.
fn keepalive_idle(id: u32) {
    let _ = __with_tcb_mut(id, |t| {
        t.keepalive_enabled = true;
        t.keepalive_idle_ns = 1_000_000_000;
        t.keepalive_intvl_ns = 1_000_000_000;
        t.keepalive_cnt = 3;
        crate::tcp::keepalive::__quiet_for(t, 10_000_000_000);
    });
}

fn tick(id: u32) {
    if let Some(arc) = lookup_tcb(id) {
        tick_retransmit(&arc);
    }
}

/// An ACK of `id` that waits for data to go along with goes out now.
fn send_owed_ack(id: u32) {
    let _ = __with_tcb_mut(id, |t| {
        t.delayed_ack_deadline_cycles = t.delayed_ack_deadline_cycles.min(1);
    });
    tick(id);
}

/// A keepalive probe the peer answers keeps the connection alive: the bare
/// ACK at SND.UNA clears the probe count and restarts the idle clock (Linux
/// `tcp_ack`: `icsk_probes_out = 0`, `rcv_tstamp`). Only ACKs that advanced
/// SND.UNA used to count, so an idle connection died after `keepcnt`
/// answered probes. Unanswered, it still dies with ETIMEDOUT.
fn smoke_keepalive_answered_probe_keeps_connection() -> TestResult {
    let local = [10, 0, 98, 1];
    let peer = reset("tcp-rob-ka", local);
    let id = established(local, 40_200, peer, 80);
    let (snd_una, rcv_nxt) = __with_tcb(id, |t| (t.snd_una, t.rcv_nxt)).unwrap_or((0, 0));
    for _ in 0..6 {
        keepalive_idle(id);
        let _ = drain();
        tick(id);
        if drain().is_empty() {
            return TestResult::Fail("an idle connection sent no keepalive probe");
        }
        inject(Seg {
            src: peer,
            dst: local,
            sport: 80,
            dport: 40_200,
            seq: rcv_nxt,
            ack: snd_una,
            flags: FLAG_ACK,
            window: 65535,
            options: Vec::new(),
            payload: &[],
        });
        if __with_tcb(id, |t| t.loss.probes_out) != Some(0) {
            return TestResult::Fail(
                "the answer to a keepalive probe did not reset the probe count",
            );
        }
    }
    // Unanswered: three probes, then the connection is dropped.
    for _ in 0..4 {
        keepalive_idle(id);
        tick(id);
    }
    if lookup_tcb(id).is_some() {
        return TestResult::Fail("unanswered keepalive probes never dropped the connection");
    }
    if recv_errno(id, &mut [0u8; 4]) != Err(narf_lib::errno::ETIMEDOUT as i32) {
        return TestResult::Fail("a keepalive timeout must report ETIMEDOUT");
    }
    tcp_core::release(id);
    TestResult::Pass
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_keepalive_answered_probe_keeps_connection
);

// ── Resets (RFC 5961) ───────────────────────────────────────────────────

/// Send all that the receive window has room for, until it is 0.
fn fill_receive_window(id: u32, local: [u8; 4], lport: u16, peer: [u8; 4], pport: u16) {
    let chunk = [0x11u8; 1400];
    let window = || __with_tcb(id, |t| (t.rcv_nxt, receive_window(t))).unwrap_or((0, 0));
    for _ in 0..1_000 {
        let (seq, left) = window();
        if left == 0 {
            break;
        }
        let n = chunk.len().min(left as usize);
        inject(Seg {
            src: peer,
            dst: local,
            sport: pport,
            dport: lport,
            seq,
            ack: 0x10000,
            flags: FLAG_ACK,
            window: 65535,
            options: Vec::new(),
            payload: &chunk[..n],
        });
    }
}

/// A peer's abort at exactly RCV.NXT resets the connection even while our
/// receive window is closed. The old check demanded SEG.SEQ < RCV.NXT +
/// RCV.WND, which no sequence number satisfies when RCV.WND is 0, so a
/// paused reader (a video player between bursts) never saw the reset.
fn smoke_exact_rst_accepted_with_zero_window() -> TestResult {
    let local = [10, 0, 93, 1];
    let peer = reset("tcp-rob-rst0", local);
    let id = established(local, 40_002, peer, 80);
    fill_receive_window(id, local, 40_002, peer, 80);
    if __with_tcb(id, receive_window) != Some(0) {
        return TestResult::Fail("setup: the receive window did not close");
    }
    let (rcv_nxt, queued) =
        __with_tcb(id, |t| (t.rcv_nxt, t.recv_buf.in_order_len())).unwrap_or((0, 0));
    inject(Seg {
        src: peer,
        dst: local,
        sport: 80,
        dport: 40_002,
        seq: rcv_nxt,
        ack: 0,
        flags: FLAG_RST,
        window: 0,
        options: Vec::new(),
        payload: &[],
    });
    if lookup_tcb(id).is_some() {
        return TestResult::Fail("an exact-sequence RST was ignored with a zero window");
    }
    // `tcp_done` keeps the receive queue: the full window is read first.
    let (mut got, mut buf) = (0usize, [0u8; 4096]);
    let end = loop {
        match recv_errno(id, &mut buf) {
            Ok(n) if n > 0 => {
                if buf[..n].iter().any(|&b| b != 0x11) {
                    return TestResult::Fail("unread bytes corrupted by the reset");
                }
                got += n;
            }
            other => break other,
        }
    };
    if queued == 0 || got != queued {
        return TestResult::Fail("the unread window was not readable after the reset");
    }
    if end != Err(narf_lib::errno::ECONNRESET as i32) {
        return TestResult::Fail("the reset was not reported as ECONNRESET");
    }
    tcp_core::release(id);
    TestResult::Pass
}
kernel_test_in!("net/tcp/robust", smoke_exact_rst_accepted_with_zero_window);

/// An RST in the window but not at RCV.NXT draws a challenge ACK and leaves
/// the connection alone (RFC 5961 §3.2); an RST outside the window is
/// dropped without an answer.
fn smoke_inexact_rst_challenged_not_reset() -> TestResult {
    let local = [10, 0, 94, 1];
    let peer = reset("tcp-rob-rst1", local);
    let id = established(local, 40_003, peer, 80);
    let rcv_nxt = __with_tcb(id, |t| t.rcv_nxt).unwrap_or(0);
    let _ = drain();
    let rst = |seq: u32| {
        inject(Seg {
            src: peer,
            dst: local,
            sport: 80,
            dport: 40_003,
            seq,
            ack: 0,
            flags: FLAG_RST,
            window: 0,
            options: Vec::new(),
            payload: &[],
        })
    };
    rst(rcv_nxt.wrapping_add(1000));
    if lookup_tcb(id).is_none() {
        return TestResult::Fail("an in-window but inexact RST reset the connection");
    }
    let sent = drain();
    if !sent
        .iter()
        .any(|f| frame_flags(f) & FLAG_ACK != 0 && frame_flags(f) & FLAG_RST == 0)
    {
        return TestResult::Fail("no challenge ACK for an inexact RST");
    }
    rst(rcv_nxt.wrapping_add(0x4000_0000));
    if lookup_tcb(id).is_none() {
        return TestResult::Fail("an out-of-window RST reset the connection");
    }
    if !drain().is_empty() {
        return TestResult::Fail("an out-of-window RST was answered");
    }
    TestResult::Pass
}
kernel_test_in!("net/tcp/robust", smoke_inexact_rst_challenged_not_reset);

// ── PAWS under reordering ───────────────────────────────────────────────

/// ts_recent moves only on a segment at or left of RCV.WUP (Linux
/// `tcp_replace_ts_recent`). Taking it from an out-of-order segment made
/// PAWS drop the earlier, reordered segment — older TSval — as a stale
/// duplicate.
fn smoke_reordered_segment_survives_paws() -> TestResult {
    let local = [10, 0, 95, 1];
    let peer = reset("tcp-rob-paws", local);
    let id = established(local, 40_004, peer, 80);
    __with_tcb_mut(id, |t| {
        t.opts.timestamps_active = true;
        t.opts.ts_recent = 1000;
        t.rcv_wup = t.rcv_nxt;
    });
    let rcv_nxt = __with_tcb(id, |t| t.rcv_nxt).unwrap_or(0);
    let data = [0x22u8; 1000];
    // Second segment first, sent later by the peer (higher TSval).
    inject(Seg {
        src: peer,
        dst: local,
        sport: 80,
        dport: 40_004,
        seq: rcv_nxt.wrapping_add(1000),
        ack: 0x10000,
        flags: FLAG_ACK,
        window: 65535,
        options: ts_option(1050, 0),
        payload: &data,
    });
    // Then the first one, TSval 1010.
    inject(Seg {
        src: peer,
        dst: local,
        sport: 80,
        dport: 40_004,
        seq: rcv_nxt,
        ack: 0x10000,
        flags: FLAG_ACK,
        window: 65535,
        options: ts_option(1010, 0),
        payload: &data,
    });
    let now = __with_tcb(id, |t| t.rcv_nxt).unwrap_or(0);
    if now != rcv_nxt.wrapping_add(2000) {
        return TestResult::Fail("PAWS dropped a reordered in-window segment");
    }
    TestResult::Pass
}
kernel_test_in!("net/tcp/robust", smoke_reordered_segment_survives_paws);

// ── Close and orphans ──────────────────────────────────────────────────

/// close() with received data still unread resets the connection (Linux
/// `tcp_close`: `data_was_unread` → `tcp_send_active_reset`) instead of
/// sending a FIN the peer would take for a clean end.
fn smoke_close_with_unread_data_resets() -> TestResult {
    let local = [10, 0, 98, 1];
    let peer = reset("tcp-rob-unread", local);
    let id = established(local, 40_007, peer, 80);
    let rcv_nxt = __with_tcb(id, |t| t.rcv_nxt).unwrap_or(0);
    inject(Seg {
        src: peer,
        dst: local,
        sport: 80,
        dport: 40_007,
        seq: rcv_nxt,
        ack: 0x10000,
        flags: FLAG_ACK,
        window: 65535,
        options: Vec::new(),
        payload: &[0x55; 500],
    });
    let _ = drain();
    let _ = close(id);
    let sent = drain();
    if sent.iter().any(|f| frame_flags(f) & FLAG_FIN != 0) {
        return TestResult::Fail("close() with unread data sent a FIN");
    }
    if !sent.iter().any(|f| frame_flags(f) & FLAG_RST != 0) {
        return TestResult::Fail("close() with unread data sent no RST");
    }
    if lookup_tcb(id).is_some() {
        return TestResult::Fail("the reset connection is still in the table");
    }
    TestResult::Pass
}
kernel_test_in!("net/tcp/robust", smoke_close_with_unread_data_resets);

/// SO_LINGER {1, 0}: close aborts with an RST, never a FIN.
fn smoke_zero_linger_close_resets() -> TestResult {
    let local = [10, 0, 99, 1];
    let peer = reset("tcp-rob-linger", local);
    let id = established(local, 40_008, peer, 80);
    let _ = drain();
    let _ = tcp_core::close_linger(id, true);
    let sent = drain();
    if sent.iter().any(|f| frame_flags(f) & FLAG_FIN != 0)
        || !sent.iter().any(|f| frame_flags(f) & FLAG_RST != 0)
    {
        return TestResult::Fail("a zero-linger close did not abort with an RST");
    }
    if lookup_tcb(id).is_some() {
        return TestResult::Fail("the aborted connection is still in the table");
    }
    TestResult::Pass
}
kernel_test_in!("net/tcp/robust", smoke_zero_linger_close_resets);

// ── Queue ioctls and MSG_PEEK ───────────────────────────────────────────

/// SIOCINQ is the readable byte count, SIOCOUTQ the unacknowledged bytes
/// (`write_seq - snd_una`), SIOCOUTQNSD the unsent ones; a listener is
/// EINVAL (Linux `tcp_ioctl`). NARF used to answer 0 for every TCP socket.
fn smoke_queue_ioctls_count_bytes() -> TestResult {
    let local = [10, 0, 100, 1];
    let peer = reset("tcp-rob-ioctl", local);
    let id = established(local, 40_009, peer, 80);
    let rcv_nxt = __with_tcb(id, |t| t.rcv_nxt).unwrap_or(0);
    inject(Seg {
        src: peer,
        dst: local,
        sport: 80,
        dport: 40_009,
        seq: rcv_nxt,
        ack: 0x10000,
        flags: FLAG_ACK,
        window: 65535,
        options: Vec::new(),
        payload: &[0x66; 700],
    });
    if queue_ioctl(id, TcpQueueIoctl::Inq) != Ok(700) {
        return TestResult::Fail("SIOCINQ does not count the queued bytes");
    }
    // The peer's window holds the queue back: nothing goes out.
    __with_tcb_mut(id, |t| t.snd_wnd = 0);
    let _ = send(id, &[0x77; 3000]);
    if queue_ioctl(id, TcpQueueIoctl::Outq) != Ok(3000) {
        return TestResult::Fail("SIOCOUTQ does not count the unacknowledged bytes");
    }
    if queue_ioctl(id, TcpQueueIoctl::OutqNsd) != Ok(3000) {
        return TestResult::Fail("SIOCOUTQNSD does not count the unsent bytes");
    }
    let listener = match tcp_core::listen(local, 40_010, 4) {
        Ok(l) => l,
        Err(()) => return TestResult::Fail("listen failed"),
    };
    if queue_ioctl(listener, TcpQueueIoctl::Inq) != Err(narf_lib::errno::EINVAL as i32) {
        return TestResult::Fail("SIOCINQ on a listener is not EINVAL");
    }
    TestResult::Pass
}
kernel_test_in!("net/tcp/robust", smoke_queue_ioctls_count_bytes);

/// MSG_PEEK copies queued bytes without consuming them.
fn smoke_peek_leaves_data_queued() -> TestResult {
    let local = [10, 0, 101, 1];
    let peer = reset("tcp-rob-peek", local);
    let id = established(local, 40_011, peer, 80);
    let rcv_nxt = __with_tcb(id, |t| t.rcv_nxt).unwrap_or(0);
    let data: Vec<u8> = (0..300u32).map(|i| i as u8).collect();
    inject(Seg {
        src: peer,
        dst: local,
        sport: 80,
        dport: 40_011,
        seq: rcv_nxt,
        ack: 0x10000,
        flags: FLAG_ACK,
        window: 65535,
        options: Vec::new(),
        payload: &data,
    });
    let mut a = [0u8; 100];
    if recv_peek_errno(id, &mut a) != Ok(100) || a[..] != data[..100] {
        return TestResult::Fail("MSG_PEEK did not copy the head of the queue");
    }
    let mut b = [0u8; 300];
    if recv_errno(id, &mut b) != Ok(300) || b[..] != data[..] {
        return TestResult::Fail("MSG_PEEK consumed the bytes it copied");
    }
    TestResult::Pass
}
kernel_test_in!("net/tcp/robust", smoke_peek_leaves_data_queued);

/// A receive buffer full of data past a gap makes room by dropping what lies
/// furthest from the gap, reports none of that as held, takes nothing further
/// out, and counts each step in `TcpExt`.
fn smoke_full_out_of_order_queue_is_pruned() -> TestResult {
    use crate::tcp::mib::get;
    const IFACE: &str = "tcp-rob-prune";
    let local = [10, 0, 130, 1];
    let peer = reset(IFACE, local);
    let id = established(local, 40_014, peer, 80);
    // `sk_rcvbuf` 8192: 14 one-byte pieces of 577 bytes each.
    __with_tcb_mut(id, |t| t.recv_buf.limit = 4_096);
    let rcv_nxt = __with_tcb(id, |t| t.rcv_nxt).unwrap_or(0);
    let piece = |off: u32| {
        inject(Seg {
            src: peer,
            dst: local,
            sport: 80,
            dport: 40_014,
            seq: rcv_nxt.wrapping_add(off),
            ack: 0x10000,
            flags: FLAG_ACK,
            window: 65535,
            options: Vec::new(),
            payload: b"x",
        });
    };
    let counted = || {
        let mem = crate::sk_mem::mib_in(0);
        [
            mem.tcp_prune_called,
            mem.tcp_ofo_pruned,
            mem.tcp_rcv_pruned,
            mem.tcp_ofo_drop,
            get(0, Mib::OfoQueue),
            get(0, Mib::OfoMerge),
        ]
    };
    let before = counted();
    // Ever nearer the gap: the fifteenth takes the place of the first two.
    for k in 0..15 {
        piece(200 - 2 * k);
    }
    // The nearest again, one nearer still, and one beyond all with no room.
    for off in [172, 170, 1_000] {
        piece(off);
    }
    let after = counted();
    let reach = __with_tcb(id, |t| {
        let furthest = t.sack_book.blocks().iter().map(|b| b.right);
        let named = furthest.map(|right| right.wrapping_sub(rcv_nxt)).max();
        (t.recv_buf.ooo_span(), named)
    });
    let _ = drain();
    tcp_core::remove_tcb(id);
    iface::unregister(IFACE);
    let grown: Vec<u64> = after.iter().zip(before).map(|(a, b)| a - b).collect();
    if grown != [2, 1, 1, 1, 17, 1] {
        return TestResult::Fail("the TcpExt counters of the out-of-order queue are wrong");
    }
    if !matches!(reach, Some((197, Some(named))) if named <= 197) {
        return TestResult::Fail("dropped data is held or reported as held");
    }
    TestResult::Pass
}
kernel_test_in!("net/tcp/robust", smoke_full_out_of_order_queue_is_pruned);

/// Pieces past a gap that touch are joined when the receive buffer is full of
/// them, before any is dropped (`tcp_collapse_ofo_queue`).
fn smoke_pieces_that_touch_are_joined_first() -> TestResult {
    use crate::tcp::mib::get;
    const IFACE: &str = "tcp-rob-collapse";
    let local = [10, 0, 146, 1];
    let peer = reset(IFACE, local);
    let id = established(local, 40_017, peer, 80);
    // `sk_rcvbuf` 8192: 14 one-byte pieces of 577 bytes each.
    __with_tcb_mut(id, |t| t.recv_buf.limit = 4_096);
    let rcv_nxt = __with_tcb(id, |t| t.rcv_nxt).unwrap_or(0);
    let counted = || {
        let mem = crate::sk_mem::mib_in(0);
        [
            mem.tcp_prune_called,
            mem.tcp_ofo_pruned,
            mem.tcp_ofo_drop,
            get(0, Mib::RcvCollapsed),
        ]
    };
    let before = counted();
    // Ever nearer the gap, without a gap between them.
    for off in (1..=20).rev() {
        inject(Seg {
            src: peer,
            dst: local,
            sport: 80,
            dport: 40_017,
            seq: rcv_nxt.wrapping_add(off),
            ack: 0x10000,
            flags: FLAG_ACK,
            window: 65535,
            options: Vec::new(),
            payload: b"x",
        });
    }
    let after = counted();
    let held = __with_tcb(id, |t| (t.recv_buf.queued(), t.recv_buf.ooo_span()));
    let _ = drain();
    tcp_core::remove_tcb(id);
    iface::unregister(IFACE);
    let grown: Vec<u64> = after.iter().zip(before).map(|(a, b)| a - b).collect();
    if grown != [1, 0, 0, 13] {
        return TestResult::Fail("the pieces were not joined once, and none dropped");
    }
    if held != Some((20, 21)) {
        return TestResult::Fail("joined pieces are not all held");
    }
    TestResult::Pass
}
kernel_test_in!("net/tcp/robust", smoke_pieces_that_touch_are_joined_first);

/// The peer's FIN is the end of its data: what lies past it is dropped, and
/// neither held nor reported any more (`tcp_fin`).
fn smoke_fin_drops_data_past_it() -> TestResult {
    let local = [10, 0, 143, 1];
    let peer = reset("tcp-rob-finofo", local);
    let id = established(local, 40_016, peer, 80);
    let rcv_nxt = __with_tcb(id, |t| t.rcv_nxt).unwrap_or(0);
    let segment = |off: u32, flags, payload| {
        inject(Seg {
            src: peer,
            dst: local,
            sport: 80,
            dport: 40_016,
            seq: rcv_nxt.wrapping_add(off),
            ack: 0x10000,
            flags,
            window: 65535,
            options: Vec::new(),
            payload,
        });
        let _ = drain();
        __with_tcb(id, |t| {
            let held = (t.recv_buf.queued(), t.sack_book.is_empty(), t.mem.pages());
            (t.state, held)
        })
    };
    let past_gap = segment(100, FLAG_ACK, b"late".as_slice());
    let closed = segment(0, FLAG_ACK | FLAG_FIN, &[]);
    tcp_core::remove_tcb(id);
    if past_gap != Some((TcpState::Established, (4, false, 1))) {
        return TestResult::Fail("setup: data past a gap was not kept");
    }
    if closed != Some((TcpState::CloseWait, (0, true, 0))) {
        return TestResult::Fail("data past the FIN is still held or reported");
    }
    TestResult::Pass
}
kernel_test_in!("net/tcp/robust", smoke_fin_drops_data_past_it);

// ── Wakeups in the half-closed states ───────────────────────────────────

/// Data or a FIN arriving after our own FIN (FIN-WAIT-1 / FIN-WAIT-2) must
/// wake the reader. Only ESTABLISHED used to notify, so a client that shut
/// down its write side and then read the response hung with a full receive
/// queue.
fn smoke_half_closed_receive_wakes_reader() -> TestResult {
    let local = [10, 0, 102, 1];
    let peer = reset("tcp-rob-hc", local);
    for (state, port) in [
        (TcpState::FinWait1, 40_012u16),
        (TcpState::FinWait2, 40_013),
    ] {
        let id = __install_test_tcb(local, port, peer, 80, state);
        let rcv_nxt = __with_tcb(id, |t| t.rcv_nxt).unwrap_or(0);
        let gen = crate::readiness::generation();
        inject(Seg {
            src: peer,
            dst: local,
            sport: 80,
            dport: port,
            seq: rcv_nxt,
            ack: 0x10000,
            flags: FLAG_ACK,
            window: 65535,
            options: Vec::new(),
            payload: &[0x88; 100],
        });
        if crate::readiness::generation() == gen {
            return TestResult::Fail("data in a half-closed state did not wake the reader");
        }
        let gen = crate::readiness::generation();
        inject(Seg {
            src: peer,
            dst: local,
            sport: 80,
            dport: port,
            seq: rcv_nxt.wrapping_add(100),
            ack: 0x10000,
            flags: FLAG_ACK | FLAG_FIN,
            window: 65535,
            options: Vec::new(),
            payload: &[],
        });
        if crate::readiness::generation() == gen {
            return TestResult::Fail(
                "the peer's FIN in a half-closed state did not wake the reader",
            );
        }
    }
    TestResult::Pass
}
kernel_test_in!("net/tcp/robust", smoke_half_closed_receive_wakes_reader);

/// Deliver `segments` in-order 1400-byte data segments and read them all.
fn stream_and_read(id: u32, local: [u8; 4], peer: [u8; 4], port: u16, segments: usize) -> usize {
    let payload = [0x5a; 1400];
    for _ in 0..segments {
        let seq = __with_tcb(id, |t| t.rcv_nxt).unwrap_or(0);
        inject(Seg {
            src: peer,
            dst: local,
            sport: 80,
            dport: port,
            seq,
            ack: 0x10000,
            flags: FLAG_ACK,
            window: 65535,
            options: Vec::new(),
            payload: &payload,
        });
    }
    let mut buf = vec![0u8; segments * payload.len()];
    recv_errno(id, &mut buf).unwrap_or(0)
}

/// Physical I225, browser download at a third of line rate: every
/// connection advertised the fixed 256 KiB receive buffer for its whole
/// life, which bounds a sender at 256 KiB per round trip. Linux
/// `tcp_rcv_space_adjust` grows the buffer while the reader keeps pace, and
/// leaves a buffer the application sized with `SO_RCVBUF` alone.
fn smoke_receive_buffer_autotunes_past_default() -> TestResult {
    use crate::tcp::socket_buf::DEFAULT_RCV_BUF;
    let local = [10, 91, 0, 1];
    let peer = reset("rcvtune0", local);
    let id = established(local, 7_901, peer, 80);
    let _ = __with_tcb_mut(id, |t| {
        t.opts.wscale_active = true;
        t.opts.our_wscale = 7;
    });
    // Less than one advertised window: no receiver RTT sample yet, so the
    // buffer must not move however much was read.
    if stream_and_read(id, local, peer, 7_901, 100) != 140_000 {
        return TestResult::Fail("in-order data was not readable");
    }
    if __with_tcb(id, |t| t.recv_buf.limit) != Some(DEFAULT_RCV_BUF) {
        return TestResult::Fail("receive buffer changed before any RTT sample");
    }
    // A full advertised window has now arrived: that is the RTT sample, and
    // the reader took all of it within the round.
    let _ = drain();
    if stream_and_read(id, local, peer, 7_901, 100) != 140_000 {
        return TestResult::Fail("in-order data was not readable");
    }
    let (limit, sampled) =
        __with_tcb(id, |t| (t.recv_buf.limit, t.rcv_space.rtt_us8 != 0)).unwrap_or((0, false));
    if !sampled {
        return TestResult::Fail("a full window of data produced no receiver RTT sample");
    }
    if limit <= DEFAULT_RCV_BUF {
        return TestResult::Fail("receive buffer did not grow for a reader that kept pace");
    }
    if limit > narf_lib::sysctl::tcp::INITIAL.rmem[2].unsigned() as usize / 2 {
        return TestResult::Fail("receive buffer grew past tcp_rmem[2]");
    }
    // The larger window must reach the peer: the read's window update
    // advertises it (scaled by 2^7).
    let advertised = drain()
        .iter()
        .filter(|f| ethertype(f) == 0x0800 && f.len() >= TCP_OFF + 20)
        .map(|f| u32::from(u16::from_be_bytes([f[TCP_OFF + 14], f[TCP_OFF + 15]])) << 7)
        .max()
        .unwrap_or(0);
    if advertised <= DEFAULT_RCV_BUF as u32 {
        return TestResult::Fail("the grown receive window was never advertised");
    }

    // SO_RCVBUF (SOCK_RCVBUF_LOCK) pins the buffer through the same traffic.
    let locked = established(local, 7_902, peer, 80);
    if tcp_core::set_buffer_limits(locked, None, Some(2 * DEFAULT_RCV_BUF as u32)).is_err() {
        return TestResult::Fail("SO_RCVBUF was rejected");
    }
    for _ in 0..2 {
        let _ = stream_and_read(locked, local, peer, 7_902, 100);
    }
    let (limit, measured) =
        __with_tcb(locked, |t| (t.recv_buf.limit, t.rcv_space.space)).unwrap_or((0, 0));
    if limit != DEFAULT_RCV_BUF {
        return TestResult::Fail("autotuning resized a buffer the application locked");
    }
    if measured == 0 {
        return TestResult::Fail("a locked buffer stopped the consumption measurement");
    }
    TestResult::Pass
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_receive_buffer_autotunes_past_default
);

/// The upload half of the same defect: the 256 KiB send buffer bounds the
/// flight whatever the congestion window. Linux `tcp_sndbuf_expand` gives a
/// writer that filled its buffer room for twice the window, up to
/// `tcp_wmem[2]`, unless `SO_SNDBUF` fixed the size.
fn smoke_send_buffer_expands_with_congestion_window() -> TestResult {
    use crate::tcp::socket_buf::DEFAULT_SND_BUF;
    let local = [10, 92, 0, 1];
    let peer = reset("sndtune0", local);
    let data = vec![0x33u8; DEFAULT_SND_BUF + 4096];
    for (port, lock) in [(7_911u16, false), (7_912, true)] {
        let id = established(local, port, peer, 80);
        if lock && tcp_core::set_buffer_limits(id, Some(DEFAULT_SND_BUF as u32), None).is_err() {
            return TestResult::Fail("SO_SNDBUF was rejected");
        }
        let _ = __with_tcb_mut(id, |t| {
            t.opts.peer_wscale = 7;
            t.snd_wnd = 65_535 << 7;
            t.cong.cwnd = 1 << 20;
        });
        if send(id, &data) != Ok(DEFAULT_SND_BUF) {
            return TestResult::Fail("the writer did not fill the default send buffer");
        }
        let _ = drain();
        // The peer acknowledges part of the flight with its window open.
        let rcv_nxt = __with_tcb(id, |t| t.rcv_nxt).unwrap_or(0);
        inject(Seg {
            src: peer,
            dst: local,
            sport: 80,
            dport: port,
            seq: rcv_nxt,
            ack: 0x10000 + 100_000,
            flags: FLAG_ACK,
            window: 65535,
            options: Vec::new(),
            payload: &[],
        });
        let limit = __with_tcb(id, |t| t.send_buf.limit).unwrap_or(0);
        if lock {
            if limit != DEFAULT_SND_BUF {
                return TestResult::Fail("autotuning resized a send buffer the application locked");
            }
        } else if !(2 << 20..=4_194_304).contains(&limit) {
            return TestResult::Fail(
                "a full send buffer did not expand to twice the congestion window",
            );
        }
        let _ = drain();
    }
    TestResult::Pass
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_send_buffer_expands_with_congestion_window
);

// ── Transmit backpressure (`crate::txq`) ────────────────────────────────

use crate::txq::{TxBackpressure, TxQueue, TxQueueGeometry, TxRefusal};
use alloc::collections::VecDeque;

/// Makes the ordinary transmit hook refuse, as a device with no descriptor
/// left does.
static CAPTURE_REFUSES: ::core::sync::atomic::AtomicBool =
    ::core::sync::atomic::AtomicBool::new(false);

/// A connection to resume from inside the ordinary transmit hook: a sender
/// running before the end of `fire_retransmit`.
static PLAIN_REENTER: ::core::sync::atomic::AtomicU32 = ::core::sync::atomic::AtomicU32::new(0);

fn refusable_send(frame: &[u8], meta: crate::TxMeta) -> Result<(), ()> {
    if CAPTURE_REFUSES.load(::core::sync::atomic::Ordering::SeqCst) {
        return Err(());
    }
    let id = PLAIN_REENTER.swap(0, ::core::sync::atomic::Ordering::SeqCst);
    if id != 0 {
        tcp_core::tx_resume(id);
    }
    capture_send(frame, meta)
}

#[derive(Debug, Default)]
struct FakeRing {
    /// Posted, not yet transmitted.
    held: VecDeque<Vec<u8>>,
    /// The charge that came with each held frame, released with it.
    charges: VecDeque<Option<crate::txq::TxCharge>>,
    /// Transmitted, in order.
    wire: Vec<Vec<u8>>,
}

const FAKE_RING_LEN: u32 = 16;

/// A TCP segment and the addresses it travels between: `(src, dst, bytes)`.
type PeerSegment = ([u8; 4], [u8; 4], Vec<u8>);

/// A one-queue device with a 16-descriptor ring that speaks the transmit
/// driver contract: one descriptor per frame, stop below 2 free, wake at 4.
#[derive(Debug)]
struct FakeNic {
    queue: TcbArc<TxQueue>,
    ring: IrqSafeSpinLock<FakeRing>,
    /// A connection to resume from inside the next transmit, the way an
    /// acknowledgement processed during the send re-enters the sender.
    reenter: ::core::sync::atomic::AtomicU32,
    /// The queue object after a resize; `queue` is then the stale one.
    replacement: IrqSafeSpinLock<Option<TcbArc<TxQueue>>>,
    /// Frames offered, accepted or not.
    offers: ::core::sync::atomic::AtomicU32,
    /// Answer `Busy` without stopping the queue: a driver breaking the
    /// contract, which must still not make the sender spin.
    busy_unstopped: ::core::sync::atomic::AtomicBool,
    /// A segment the peer delivers right after the next accepted frame:
    /// its ACK overtakes the sender's own bookkeeping for that frame.
    on_accept: IrqSafeSpinLock<Option<PeerSegment>>,
    /// Refuse, once, the frame that starts at this sequence number.
    refuse_seq: ::core::sync::atomic::AtomicU32,
    /// A segment `(src, dst, bytes)` the peer delivers during that refusal:
    /// after the device said no, before the sender takes its lock again.
    on_refuse: IrqSafeSpinLock<Option<PeerSegment>>,
}

impl FakeNic {
    fn new() -> TcbArc<Self> {
        TcbArc::new(Self {
            queue: TxQueue::new(TxQueueGeometry {
                ring_len: FAKE_RING_LEN,
                max_frame_descs: 2,
            }),
            ring: IrqSafeSpinLock::new(FakeRing::default()),
            reenter: ::core::sync::atomic::AtomicU32::new(0),
            replacement: IrqSafeSpinLock::new(None),
            offers: ::core::sync::atomic::AtomicU32::new(0),
            busy_unstopped: ::core::sync::atomic::AtomicBool::new(false),
            on_accept: IrqSafeSpinLock::new(None),
            refuse_seq: ::core::sync::atomic::AtomicU32::new(0),
            on_refuse: IrqSafeSpinLock::new(None),
        })
    }
    fn free(ring: &FakeRing) -> u32 {
        FAKE_RING_LEN - 1 - ring.held.len() as u32
    }
    /// The queue object the driver currently uses.
    fn current(&self) -> TcbArc<TxQueue> {
        self.replacement
            .lock()
            .clone()
            .unwrap_or_else(|| self.queue.clone())
    }
    /// `ethtool -G`: a new queue object for the same ring.
    fn replace_queue(&self) -> TcbArc<TxQueue> {
        let queue = TxQueue::new(TxQueueGeometry {
            ring_len: FAKE_RING_LEN,
            max_frame_descs: 2,
        });
        *self.replacement.lock() = Some(queue.clone());
        queue
    }
    fn post(&self, frame: &[u8], charge: Option<crate::txq::TxCharge>) -> Result<(), TxRefusal> {
        self.offers
            .fetch_add(1, ::core::sync::atomic::Ordering::SeqCst);
        if self
            .busy_unstopped
            .load(::core::sync::atomic::Ordering::SeqCst)
        {
            return Err(TxRefusal::Busy);
        }
        let seq = tcp_parts(frame).0;
        if self
            .refuse_seq
            .compare_exchange(
                seq,
                0,
                ::core::sync::atomic::Ordering::SeqCst,
                ::core::sync::atomic::Ordering::SeqCst,
            )
            .is_ok()
        {
            self.current().refused();
            let delivered = self.on_refuse.lock().take();
            if let Some((src, dst, segment)) = delivered {
                handle_segment(src, dst, &segment);
            }
            return Err(TxRefusal::Busy);
        }
        {
            let queue = self.current();
            let mut ring = self.ring.lock();
            if queue.is_stopped() || Self::free(&ring) == 0 {
                queue.refused();
                return Err(TxRefusal::Busy);
            }
            ring.held.push_back(frame.to_vec());
            ring.charges.push_back(charge);
            let free = Self::free(&ring);
            queue.sent(frame.len() as u32, || free);
        }
        let delivered = self.on_accept.lock().take();
        if let Some((src, dst, segment)) = delivered {
            handle_segment(src, dst, &segment);
        }
        let id = self.reenter.swap(0, ::core::sync::atomic::Ordering::SeqCst);
        if id != 0 {
            tcp_core::tx_resume(id);
        }
        Ok(())
    }
    /// The device transmitted up to `n` frames: one reclaim batch.
    fn complete(&self, n: usize) {
        let mut ring = self.ring.lock();
        let mut bytes = 0u64;
        let mut done = 0u32;
        while (done as usize) < n {
            let Some(frame) = ring.held.pop_front() else {
                break;
            };
            bytes += frame.len() as u64;
            ring.wire.push(frame);
            ring.charges.pop_front();
            done += 1;
        }
        let free = Self::free(&ring);
        self.current().completed(done, bytes, free);
    }
    /// A watchdog reset: whatever the ring held is discarded.
    fn reset(&self) -> usize {
        let mut ring = self.ring.lock();
        let lost = ring.held.len();
        ring.held.clear();
        ring.charges.clear();
        self.queue.reset();
        lost
    }
    fn held(&self) -> Vec<Vec<u8>> {
        self.ring.lock().held.iter().cloned().collect()
    }
    fn wire(&self) -> Vec<Vec<u8>> {
        self.ring.lock().wire.clone()
    }
}

impl TxBackpressure for FakeNic {
    fn tx_queue_count(&self) -> u16 {
        1
    }
    fn tx_queue(&self, q: u16) -> Option<TcbArc<TxQueue>> {
        (q == 0).then(|| self.current())
    }
    fn tx_select_queue(&self, _frame: &[u8]) -> u16 {
        0
    }
    fn tx_link_speed_mbps(&self) -> u32 {
        0
    }
    fn try_xmit(
        &self,
        _q: u16,
        frame: crate::Frame,
        _meta: crate::TxMeta,
    ) -> Result<(), TxRefusal> {
        self.post(frame.payload(), None)
    }
    fn try_xmit_copy(
        &self,
        _q: u16,
        frame: &[u8],
        _meta: crate::TxMeta,
        charge: Option<crate::txq::TxCharge>,
    ) -> Result<(), TxRefusal> {
        self.post(frame, charge)
    }
}

/// An established connection whose egress is a [`FakeNic`], with windows
/// wide enough that only the device limits it.
fn backpressure_conn(
    name: &'static str,
    local: [u8; 4],
    port: u16,
) -> (TcbArc<FakeNic>, u32, [u8; 4]) {
    CAPTURE_REFUSES.store(false, ::core::sync::atomic::Ordering::SeqCst);
    tcp_core::__reset_for_test();
    route::__reset_for_test();
    arp_cache::__reset_for_test();
    crate::ifaddr::__reset_for_test();
    iface::register(name, [0x02, 0, 0, 0, 0, 0x32], refusable_send);
    // On a device that is down a refused segment counts as sent.
    iface::set_link_state(name, true);
    CAPTURE.lock().clear();
    iface::set_default_ipv4(local, local);
    iface::add_addr(name, local, 24);
    let peer = [local[0], local[1], local[2], 2];
    let peer_mac = [0x52, 0x54, 0, 0, 0, 1];
    arp_cache::insert(name, peer, peer_mac);
    let nic = FakeNic::new();
    let _ = iface::set_tx_backpressure(name, nic.clone());
    let id = established(local, port, peer, 80);
    let _ = __with_tcb_mut(id, |t| {
        t.opts.peer_wscale = 7;
        t.snd_wnd = 65_535 << 7;
        t.cong.cwnd = 1 << 20;
        t.nagle_enabled = false;
    });
    (nic, id, peer)
}

/// `(sequence, flags, payload)` of a TCP frame.
fn tcp_parts(f: &[u8]) -> (u32, u8, &[u8]) {
    let seq = u32::from_be_bytes([
        f[TCP_OFF + 4],
        f[TCP_OFF + 5],
        f[TCP_OFF + 6],
        f[TCP_OFF + 7],
    ]);
    let hdr = ((f[TCP_OFF + 12] >> 4) as usize) * 4;
    let len = frame_payload_len(f);
    (seq, frame_flags(f), &f[TCP_OFF + hdr..TCP_OFF + hdr + len])
}

/// The byte stream `frames` carry from `first_seq`, or `None` if a byte is
/// missing, repeated or out of order.
fn stream_of(frames: &[Vec<u8>], first_seq: u32) -> Option<Vec<u8>> {
    let mut next = first_seq;
    let mut out = Vec::new();
    for f in frames {
        let (seq, _, payload) = tcp_parts(f);
        if payload.is_empty() {
            continue;
        }
        if seq != next {
            return None;
        }
        out.extend_from_slice(payload);
        next = next.wrapping_add(payload.len() as u32);
    }
    Some(out)
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

/// Complete five frames and run the wake pass until `want` payload bytes are
/// on the wire. False if the connection stalls.
fn drive_to_wire(nic: &FakeNic, want: usize) -> bool {
    for _ in 0..2000 {
        let on_wire: usize = nic.wire().iter().map(|f| frame_payload_len(f)).sum();
        if on_wire >= want {
            return true;
        }
        nic.complete(5);
        nic.queue.run_wakeups();
    }
    false
}

/// The defect: a burst larger than the ring. Every segment the device
/// refuses must stay unsent — not in `snd_nxt`, not in the retransmit queue
/// — and go out, in order, once completions wake the queue.
fn smoke_tx_burst_larger_than_ring_waits_and_arrives_in_order() -> TestResult {
    let (nic, id, _) = backpressure_conn("txbp0", [10, 94, 0, 1], 7_921);
    let data = pattern(120_000);
    if send(id, &data) != Ok(data.len()) {
        return TestResult::Fail("the send buffer did not take the burst");
    }
    let held = nic.held();
    // Stop threshold 2 of 15 usable descriptors: 14 frames, one kept free.
    if held.len() != 14 || !nic.queue.is_stopped() {
        return TestResult::Fail("the ring did not stop one worst-case frame short of full");
    }
    let taken: usize = held.iter().map(|f| frame_payload_len(f)).sum();
    let Some((snd_nxt, retx, waiting)) = __with_tcb(id, |t| {
        (t.snd_nxt, t.retx_queue.len(), t.tx_wait_since_cycles != 0)
    }) else {
        return TestResult::Fail("connection vanished");
    };
    if snd_nxt != 0x10000u32.wrapping_add(taken as u32) {
        return TestResult::Fail("a segment the device refused was accounted as sent");
    }
    if retx != held.len() {
        return TestResult::Fail("a refused segment was put in the retransmit queue");
    }
    if !waiting {
        return TestResult::Fail("the connection is not marked as waiting for its queue");
    }
    // A wake pass with nothing completed resumes nobody.
    nic.queue.run_wakeups();
    if nic.held().len() != held.len() {
        return TestResult::Fail("sent into a stopped queue");
    }
    if !drive_to_wire(&nic, data.len()) {
        return TestResult::Fail("the connection did not resume after completions");
    }
    if stream_of(&nic.wire(), 0x10000).as_deref() != Some(data.as_slice()) {
        return TestResult::Fail("bytes were lost, repeated or reordered across the wait");
    }
    if drain().iter().any(|f| frame_payload_len(f) != 0) {
        return TestResult::Fail("data bypassed the queue through the dropping hook");
    }
    if nic.queue.restarts() == 0 {
        return TestResult::Fail("the ring never pushed back");
    }
    // The sender reads the stopped flag before it builds a frame, so the
    // ring pushes back without a single refused offer.
    if nic.queue.busy() != 0 {
        return TestResult::Fail("frames were built and offered to a stopped queue");
    }
    if __with_tcb(id, |t| t.tx_wait_since_cycles) != Some(0) {
        return TestResult::Fail("still marked waiting after everything was sent");
    }
    TestResult::Pass
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_tx_burst_larger_than_ring_waits_and_arrives_in_order
);

/// The wake pass never runs (a lost wake): the probe timer must resume the
/// connection on its own.
fn smoke_tx_wait_probe_recovers_a_lost_wake() -> TestResult {
    let (nic, id, _) = backpressure_conn("txbp1", [10, 95, 0, 1], 7_922);
    let data = pattern(120_000);
    if send(id, &data) != Ok(data.len()) {
        return TestResult::Fail("the send buffer did not take the burst");
    }
    let stopped_with = nic.held().len();
    // Room again, but nobody runs the wake pass.
    nic.complete(stopped_with);
    if !nic.held().is_empty() {
        return TestResult::Fail("completion alone transmitted");
    }
    let Some(arc) = lookup_tcb(id) else {
        return TestResult::Fail("connection vanished");
    };
    // The wait began longer ago than the probe interval.
    let _ = __with_tcb_mut(id, |t| t.tx_wait_since_cycles = 1);
    tick_retransmit(&arc);
    if nic.held().is_empty() {
        return TestResult::Fail("a lost wake stalled the connection for good");
    }
    if !drive_to_wire(&nic, data.len()) || stream_of(&nic.wire(), 0x10000) != Some(data) {
        return TestResult::Fail("the stream was not completed in order after the probe");
    }
    TestResult::Pass
}
kernel_test_in!("net/tcp/robust", smoke_tx_wait_probe_recovers_a_lost_wake);

/// The device refuses a segment `[H, H + mss)`, and before the sender takes
/// its lock again an ACK for `H + 100` is processed: `snd_nxt` covers the
/// segment while it is offered, so the ACK is in range, whatever the peer
/// means by it. It empties the retransmit queue and stops its timer. The rest
/// of the segment was marked sent, was never transmitted, and nothing covers
/// it: un-sending must hand it back, from `H + 100` on. A timeout went before,
/// whose `high_seq` is `H`.
fn smoke_tx_refusal_with_ack_inside_segment_unsends_the_rest() -> TestResult {
    let local = [10, 100, 0, 1];
    let (nic, id, peer) = backpressure_conn("txbp6", local, 7_927);
    let Some(arc) = lookup_tcb(id) else {
        return TestResult::Fail("connection vanished");
    };
    let mss = __with_tcb(id, tcp_core::send_mss).unwrap_or(0) as usize;
    if mss < 200 {
        return TestResult::Fail("unexpected MSS");
    }
    let iss = 0x10000u32;
    // Two and a half segments go out: H is not on a segment boundary.
    let first = 2 * mss + mss / 2;
    let data = pattern(first + 3 * mss);
    if send(id, &data[..first]) != Ok(first) || nic.held().len() != 3 {
        return TestResult::Fail("the first two and a half segments were not sent");
    }
    let high = iss.wrapping_add(first as u32);
    // A timeout leaves SND.NXT alone. The device still has the head, so that
    // it is not resent.
    let _ = __with_tcb_mut(id, |t| t.retx_deadline_cycles = 1);
    tick_retransmit(&arc);
    if __with_tcb(id, |t| (t.loss.ca_state, t.snd_nxt)) != Some((CaState::Loss, high)) {
        return TestResult::Fail("want Loss with SND.NXT unchanged");
    }
    // The timeout collapsed cwnd to one segment, all of it in flight. Recovery
    // reopens it as ACKs arrive; start from that point, with room to send.
    let _ = __with_tcb_mut(id, |t| t.cong.cwnd = 1 << 20);
    let acked = high.wrapping_add(100);
    nic.refuse_seq
        .store(high, ::core::sync::atomic::Ordering::SeqCst);
    *nic.on_refuse.lock() = Some((
        peer,
        local,
        tcp_bytes(Seg {
            src: peer,
            dst: local,
            sport: 80,
            dport: 7_927,
            seq: 0x20000,
            ack: acked,
            flags: FLAG_ACK,
            window: 65535,
            options: Vec::new(),
            payload: &[],
        }),
    ));
    if send(id, &data[first..]) != Ok(3 * mss) {
        return TestResult::Fail("the send buffer did not take the rest");
    }
    if nic.refuse_seq.load(::core::sync::atomic::Ordering::SeqCst) != 0 {
        return TestResult::Fail("the first new segment was never offered");
    }
    let Some((snd_una, snd_nxt, unsent, marked)) = __with_tcb(id, |t| {
        (
            t.snd_una,
            t.snd_nxt,
            t.send_buf.unsent_len(),
            t.send_buf.inflight_bytes(),
        )
    }) else {
        return TestResult::Fail("connection vanished");
    };
    if snd_una != acked {
        return TestResult::Fail("the ACK was not processed during the refusal");
    }
    if snd_nxt != acked || unsent != 3 * mss - 100 || marked != 0 {
        return TestResult::Fail("bytes stayed marked sent though the device refused them");
    }
    // The wake sends them, in order, with a timer behind them.
    nic.complete(FAKE_RING_LEN as usize);
    nic.queue.run_wakeups();
    nic.complete(FAKE_RING_LEN as usize);
    let mut covered = vec![false; data.len()];
    for f in nic.wire() {
        let (seq, _, payload) = tcp_parts(&f);
        let at = seq.wrapping_sub(iss) as usize;
        for (i, byte) in payload.iter().enumerate() {
            if data.get(at + i) != Some(byte) {
                return TestResult::Fail("a transmitted byte does not match the stream");
            }
            covered[at + i] = true;
        }
    }
    // All but the bytes the ACK took away.
    let missing = covered
        .iter()
        .enumerate()
        .any(|(i, sent)| !sent && !(first..first + 100).contains(&i));
    if missing {
        return TestResult::Fail("part of the stream was never transmitted");
    }
    if __with_tcb(id, |t| {
        t.retx_queue.is_empty() || t.retx_deadline_cycles == 0
    }) != Some(false)
    {
        return TestResult::Fail("the re-sent bytes are covered by no retransmit timer");
    }
    TestResult::Pass
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_tx_refusal_with_ack_inside_segment_unsends_the_rest
);

/// A watchdog reset empties the ring while a connection waits on it. The
/// waiter must be released, and the discarded frames must still be owed:
/// they were sent, so they stay in the retransmit queue for loss recovery.
fn smoke_tx_reset_releases_waiter_and_keeps_lost_frames_owed() -> TestResult {
    let (nic, id, _) = backpressure_conn("txbp2", [10, 96, 0, 1], 7_923);
    if send(id, &pattern(120_000)) != Ok(120_000) {
        return TestResult::Fail("the send buffer did not take the burst");
    }
    let snd_nxt = __with_tcb(id, |t| t.snd_nxt).unwrap_or(0);
    let lost = nic.reset();
    if lost == 0 || nic.queue.is_stopped() {
        return TestResult::Fail("reset left the queue stopped");
    }
    if nic.queue.run_wakeups() != 1 {
        return TestResult::Fail("reset did not release the waiting connection");
    }
    let resumed = nic.held();
    if resumed.is_empty() {
        return TestResult::Fail("the connection did not resume after the reset");
    }
    if tcp_parts(&resumed[0]).0 != snd_nxt {
        return TestResult::Fail("transmission did not resume at the first unsent byte");
    }
    if __with_tcb(id, |t| t.retx_queue.len()) != Some(lost + resumed.len()) {
        return TestResult::Fail("frames lost in the reset are no longer owed for retransmission");
    }
    TestResult::Pass
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_tx_reset_releases_waiter_and_keeps_lost_frames_owed
);

/// A connection torn down while it waits: the wake pass finds no connection
/// and sends nothing.
fn smoke_tx_wake_skips_a_connection_closed_while_waiting() -> TestResult {
    let (nic, id, _) = backpressure_conn("txbp3", [10, 97, 0, 1], 7_924);
    if send(id, &pattern(120_000)) != Ok(120_000) {
        return TestResult::Fail("the send buffer did not take the burst");
    }
    tcp_core::remove_tcb(id);
    nic.complete(nic.held().len());
    if nic.queue.run_wakeups() != 1 {
        return TestResult::Fail("the closed connection was not on the wake list");
    }
    if !nic.held().is_empty() {
        return TestResult::Fail("a closed connection transmitted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_tx_wake_skips_a_connection_closed_while_waiting
);

/// Three things at once: the sender is re-entered from inside the device's
/// transmit (one pumper at a time, or the stream reorders), a pure ACK is
/// owed while the data queue is stopped, and the FIN attaches to a final
/// segment that is refused and re-offered. The ACK waits in the stopped
/// queue's qdisc as in Linux (`__dev_xmit_skb` → `pfifo_fast_enqueue`, never
/// `dev_hard_start_xmit` on a stopped queue) and leaves at the wake
/// (`net_tx_action` → `qdisc_run`): it is neither lost nor sent around the
/// queue through the ordinary hook.
fn smoke_tx_backpressure_keeps_order_acks_flowing_and_one_fin() -> TestResult {
    let local = [10, 98, 0, 1];
    let (nic, id, peer) = backpressure_conn("txbp4", local, 7_925);
    let data = pattern(60_000);
    nic.reenter
        .store(id, ::core::sync::atomic::Ordering::SeqCst);
    if send(id, &data) != Ok(data.len()) {
        return TestResult::Fail("the send buffer did not take the burst");
    }
    if !nic.queue.is_stopped() {
        return TestResult::Fail("the ring did not stop");
    }
    // Two full segments from the peer call for an immediate ACK.
    let _ = drain();
    let queued = nic.queue.qdisc_len();
    for i in 0..2u32 {
        inject(Seg {
            src: peer,
            dst: local,
            sport: 80,
            dport: 7_925,
            seq: 0x20000 + i * 1000,
            ack: 0x10000,
            flags: FLAG_ACK,
            window: 65535,
            options: Vec::new(),
            payload: &[0x41; 1000],
        });
    }
    if drain()
        .iter()
        .any(|f| frame_payload_len(f) == 0 && frame_flags(f) & FLAG_ACK != 0)
    {
        return TestResult::Fail("a pure ACK went around the stopped queue");
    }
    if nic.queue.qdisc_len() <= queued {
        return TestResult::Fail("the pure ACK was not queued in the stopped queue's qdisc");
    }
    // Unread data would turn the close into a reset.
    let mut sink = vec![0u8; 4096];
    let _ = recv_errno(id, &mut sink);
    if close(id).is_err() {
        return TestResult::Fail("close failed");
    }
    if !drive_to_wire(&nic, data.len()) {
        return TestResult::Fail("the connection did not finish sending");
    }
    nic.complete(FAKE_RING_LEN as usize);
    let wire = nic.wire();
    if stream_of(&wire, 0x10000) != Some(data) {
        return TestResult::Fail("re-entrant or re-offered segments broke the stream");
    }
    let fins = wire
        .iter()
        .filter(|f| frame_flags(f) & FLAG_FIN != 0)
        .count();
    let last_has_fin = wire.last().is_some_and(|f| frame_flags(f) & FLAG_FIN != 0);
    if fins != 1 || !last_has_fin {
        return TestResult::Fail("the FIN was not sent exactly once, after the data");
    }
    let acked = (0x20000u32 + 2000).to_be_bytes();
    if !wire.iter().any(|f| {
        frame_payload_len(f) == 0
            && frame_flags(f) & FLAG_ACK != 0
            && f[TCP_OFF + 8..TCP_OFF + 12] == acked
    }) || nic.queue.qdisc_len() != 0
    {
        return TestResult::Fail("the queued ACK did not leave the qdisc at the wake");
    }
    TestResult::Pass
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_tx_backpressure_keeps_order_acks_flowing_and_one_fin
);

/// A pure ACK the device has no descriptor for is not forgotten: it stays
/// owed and the delayed-ACK timer sends it (`__tcp_send_ack`'s fallback).
fn smoke_tx_refused_ack_is_retried_from_delayed_ack_timer() -> TestResult {
    let local = [10, 99, 0, 1];
    let (_nic, id, peer) = backpressure_conn("txbp5", local, 7_926);
    CAPTURE_REFUSES.store(true, ::core::sync::atomic::Ordering::SeqCst);
    for i in 0..2u32 {
        inject(Seg {
            src: peer,
            dst: local,
            sport: 80,
            dport: 7_926,
            seq: 0x20000 + i * 1000,
            ack: 0x10000,
            flags: FLAG_ACK,
            window: 65535,
            options: Vec::new(),
            payload: &[0x42; 1000],
        });
    }
    CAPTURE_REFUSES.store(false, ::core::sync::atomic::Ordering::SeqCst);
    if __with_tcb(id, |t| t.delayed_ack_deadline_cycles) == Some(0) {
        return TestResult::Fail("a refused ACK was dropped with no retry armed");
    }
    let _ = drain();
    let Some(arc) = lookup_tcb(id) else {
        return TestResult::Fail("connection vanished");
    };
    let _ = __with_tcb_mut(id, |t| t.delayed_ack_deadline_cycles = 1);
    tick_retransmit(&arc);
    let acked = drain().iter().any(|f| {
        frame_payload_len(f) == 0
            && frame_flags(f) & FLAG_ACK != 0
            && f[TCP_OFF + 8..TCP_OFF + 12] == (0x20000u32 + 2000).to_be_bytes()
    });
    if !acked {
        return TestResult::Fail("the owed ACK was not sent by the delayed-ACK timer");
    }
    TestResult::Pass
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_tx_refused_ack_is_retried_from_delayed_ack_timer
);

/// A device that takes nothing — stalled, link down, being reset — refuses
/// every RTO retransmission. Linux retries those every
/// TCP_RESOURCE_PROBE_INTERVAL without counting them (`tcp_retransmit_timer`
/// leaves before `icsk_backoff++`). Counting them reset the connection after
/// eight probes, 3.5 s into the stall. Giving up is a matter of time.
fn smoke_tx_refused_rto_retransmission_is_not_an_attempt() -> TestResult {
    let (nic, id, _) = backpressure_conn("txbp7", [10, 101, 0, 1], 7_928);
    let Some(arc) = lookup_tcb(id) else {
        return TestResult::Fail("connection vanished");
    };
    if send(id, &pattern(1000)) != Ok(1000) {
        return TestResult::Fail("the segment was not sent");
    }
    // Nothing is resent while the device still has the original.
    nic.complete(1);
    let before = __with_tcb(id, |t| (t.rtt.rto_ns, t.rtt.backoff_count)).unwrap_or((0, 9));
    CAPTURE_REFUSES.store(true, ::core::sync::atomic::Ordering::SeqCst);
    for _ in 0..20 {
        let _ = __with_tcb_mut(id, |t| t.retx_deadline_cycles = 1);
        tick_retransmit(&arc);
    }
    CAPTURE_REFUSES.store(false, ::core::sync::atomic::Ordering::SeqCst);
    let now = narf_scheduler::narf_time::now_cycles();
    let Some((state, estimator, deadline)) = __with_tcb(id, |t| {
        (
            t.state,
            (t.rtt.rto_ns, t.rtt.backoff_count),
            t.retx_deadline_cycles,
        )
    }) else {
        return TestResult::Fail("refused retransmissions reset the connection");
    };
    if state != TcpState::Established {
        return TestResult::Fail("refused retransmissions closed the connection");
    }
    if estimator != before {
        return TestResult::Fail("a refused retransmission backed the RTO off or was counted");
    }
    let probe = narf_scheduler::narf_time::ns_to_cycles(500_000_000);
    if deadline == 0 || deadline.saturating_sub(now) > probe {
        return TestResult::Fail("the next probe is not within TCP_RESOURCE_PROBE_INTERVAL");
    }
    // Once the device takes it, the retransmission goes out and is counted.
    let _ = drain();
    let _ = __with_tcb_mut(id, |t| t.retx_deadline_cycles = 1);
    tick_retransmit(&arc);
    if !drain().iter().any(|f| frame_payload_len(f) == 1000) {
        return TestResult::Fail("the retransmission was not sent once the device took it");
    }
    if __with_tcb(id, |t| t.rtt.backoff_count) != Some(before.1 + 1) {
        return TestResult::Fail("an accepted retransmission was not counted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_tx_refused_rto_retransmission_is_not_an_attempt
);

// Every write here is acknowledged after one retransmission. Karn's rule
// excludes those ACKs from RTT sampling, but all of them advance SND.UNA.
fn smoke_ack_progress_renews_retransmit_budget() -> TestResult {
    let local = [10, 0, 121, 1];
    let port = 40_121;
    let peer = reset("tcp-rob-progress", local);
    let id = established(local, port, peer, 80);
    let Some(arc) = lookup_tcb(id) else {
        return TestResult::Fail("connection missing");
    };
    for index in 0..20u32 {
        if send(id, &[1]) != Ok(1) {
            return TestResult::Fail("write failed after previous data was acknowledged");
        }
        arc.lock().retx_deadline_cycles = 1;
        tick_retransmit(&arc);
        let next_ack = 0x10000 + index + 1;
        inject(Seg {
            src: peer,
            dst: local,
            sport: 80,
            dport: port,
            seq: 0x20000,
            ack: next_ack,
            flags: FLAG_ACK,
            window: 65535,
            options: Vec::new(),
            payload: &[],
        });
        if __with_tcb(id, |t| (t.state, t.snd_una)) != Some((TcpState::Established, next_ack)) {
            return TestResult::Fail(
                "separate acknowledged writes used up the connection retry budget",
            );
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_ack_progress_renews_retransmit_budget
);

/// The hang this guards against: `ethtool -G/-L` gives the driver new queue
/// objects while a connection stays bound to the old one. If the old flag
/// reads "running" and the new queue refuses, the sender must not re-offer
/// in a loop: it drops the binding, parks, and binds to the new queue when
/// the probe timer resumes it.
fn smoke_tx_sender_parks_and_rebinds_when_its_queue_is_replaced() -> TestResult {
    use ::core::sync::atomic::Ordering;
    let (nic, id, _) = backpressure_conn("txbp8", [10, 102, 0, 1], 7_929);
    let Some(arc) = lookup_tcb(id) else {
        return TestResult::Fail("connection vanished");
    };
    let data = pattern(40_000);
    if send(id, &data[..2000]) != Ok(2000) || nic.held().is_empty() {
        return TestResult::Fail("the first segments were not sent");
    }
    // The resize: a new queue object, stopped, while the old flag is clear.
    let new_queue = nic.replace_queue();
    new_queue.refused();
    nic.offers.store(0, Ordering::SeqCst);
    if send(id, &data[2000..]) != Ok(38_000) {
        return TestResult::Fail("the send buffer did not take the rest");
    }
    if nic.offers.load(Ordering::SeqCst) > 2 {
        return TestResult::Fail("the sender kept re-offering to a queue that refuses");
    }
    let Some((parked, bound)) =
        __with_tcb(id, |t| (t.tx_wait_since_cycles != 0, t.tx_bind.is_some()))
    else {
        return TestResult::Fail("connection vanished");
    };
    if !parked || bound {
        return TestResult::Fail("the sender did not park and drop its stale binding");
    }
    // Room on the new queue; nobody is on its waiter list, so the probe
    // timer is what resumes the connection.
    nic.complete(FAKE_RING_LEN as usize);
    let _ = __with_tcb_mut(id, |t| t.tx_wait_since_cycles = 1);
    tick_retransmit(&arc);
    let rebound = __with_tcb(id, |t| {
        t.tx_bind
            .as_ref()
            .is_some_and(|bind| TcbArc::ptr_eq(bind.account.queue(), &new_queue))
    });
    if rebound != Some(true) || nic.held().is_empty() {
        return TestResult::Fail("the connection did not bind to the new queue and resume");
    }
    for _ in 0..200 {
        nic.complete(5);
        new_queue.run_wakeups();
    }
    if stream_of(&nic.wire(), 0x10000) != Some(data) {
        return TestResult::Fail("the stream did not complete in order on the new queue");
    }
    TestResult::Pass
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_tx_sender_parks_and_rebinds_when_its_queue_is_replaced
);

/// The other half: the connection is waiting on the old queue, whose flag
/// stays "stopped" for ever once the driver has moved to a new object.
fn smoke_tx_waiter_on_a_replaced_queue_is_released_by_the_probe() -> TestResult {
    let (nic, id, _) = backpressure_conn("txbp9", [10, 103, 0, 1], 7_930);
    let Some(arc) = lookup_tcb(id) else {
        return TestResult::Fail("connection vanished");
    };
    let data = pattern(60_000);
    if send(id, &data) != Ok(data.len()) || !nic.queue.is_stopped() {
        return TestResult::Fail("the ring did not stop");
    }
    let new_queue = nic.replace_queue();
    nic.complete(FAKE_RING_LEN as usize);
    if !nic.queue.is_stopped() || !nic.held().is_empty() {
        return TestResult::Fail("test setup: the old queue should stay stopped");
    }
    let _ = __with_tcb_mut(id, |t| t.tx_wait_since_cycles = 1);
    tick_retransmit(&arc);
    if nic.held().is_empty() {
        return TestResult::Fail("a waiter on a replaced queue was never released");
    }
    for _ in 0..200 {
        nic.complete(5);
        new_queue.run_wakeups();
    }
    if stream_of(&nic.wire(), 0x10000) != Some(data) {
        return TestResult::Fail("the stream did not complete in order after the rebind");
    }
    TestResult::Pass
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_tx_waiter_on_a_replaced_queue_is_released_by_the_probe
);

/// The hard bound, whatever the driver does: a device that answers `Busy`
/// without stopping its queue gets two offers per call, then the sender
/// parks for the probe timer.
fn smoke_tx_sender_never_spins_on_a_busy_queue_that_is_not_stopped() -> TestResult {
    use ::core::sync::atomic::Ordering;
    let (nic, id, _) = backpressure_conn("txbp10", [10, 104, 0, 1], 7_931);
    let Some(arc) = lookup_tcb(id) else {
        return TestResult::Fail("connection vanished");
    };
    if send(id, &pattern(1000)) != Ok(1000) {
        return TestResult::Fail("the first segment was not sent");
    }
    nic.busy_unstopped.store(true, Ordering::SeqCst);
    nic.offers.store(0, Ordering::SeqCst);
    if send(id, &pattern(30_000)) != Ok(30_000) {
        return TestResult::Fail("the send buffer did not take the data");
    }
    if nic.offers.load(Ordering::SeqCst) != 2 {
        return TestResult::Fail("the sender did not stop after one re-offer");
    }
    if __with_tcb(id, |t| t.tx_wait_since_cycles != 0) != Some(true) {
        return TestResult::Fail("the sender is not parked for the probe timer");
    }
    // Each probe is again bounded.
    nic.offers.store(0, Ordering::SeqCst);
    let _ = __with_tcb_mut(id, |t| t.tx_wait_since_cycles = 1);
    tick_retransmit(&arc);
    if nic.offers.load(Ordering::SeqCst) > 2 {
        return TestResult::Fail("a probe re-offered without bound");
    }
    nic.busy_unstopped.store(false, Ordering::SeqCst);
    let _ = __with_tcb_mut(id, |t| t.tx_wait_since_cycles = 1);
    tick_retransmit(&arc);
    if nic.held().len() < 2 {
        return TestResult::Fail("the sender did not resume once the device took frames");
    }
    TestResult::Pass
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_tx_sender_never_spins_on_a_busy_queue_that_is_not_stopped
);

/// Frames the driver copies are charged like owned ones, so the
/// per-connection limit holds for them: the connection stops at the limit
/// with ring to spare, and its own completions resume it.
fn smoke_tx_copied_frames_are_charged_and_throttled() -> TestResult {
    let (nic, id, _) = backpressure_conn("txbp11", [10, 105, 0, 1], 7_932);
    narf_lib::sysctl::tcp::INITIAL.limit_output_bytes.set(4000);
    let sent = send(id, &pattern(60_000));
    narf_lib::sysctl::tcp::INITIAL
        .limit_output_bytes
        .set(4 << 20);
    if sent != Ok(60_000) {
        return TestResult::Fail("the send buffer did not take the data");
    }
    let held = nic.held();
    let in_device: usize = held.iter().map(Vec::len).sum();
    let Some((queued, parked)) = __with_tcb(id, |t| {
        (
            t.tx_bind.as_ref().map_or(0, |bind| bind.account.queued()),
            t.tx_wait_since_cycles != 0,
        )
    }) else {
        return TestResult::Fail("connection vanished");
    };
    if queued as usize != in_device || in_device == 0 {
        return TestResult::Fail("copied frames are not charged to their connection");
    }
    if nic.queue.is_stopped() || held.len() >= 14 || in_device <= 4000 || !parked {
        return TestResult::Fail("the per-connection limit did not stop the sender first");
    }
    // Its own completions return the charge and schedule the resume.
    nic.complete(held.len());
    if __with_tcb(id, |t| {
        t.tx_bind.as_ref().map_or(1, |bind| bind.account.queued())
    }) != Some(0)
    {
        return TestResult::Fail("completion did not return the charges");
    }
    if nic.queue.run_wakeups() != 1 || nic.held().is_empty() {
        return TestResult::Fail("completions did not resume the throttled connection");
    }
    // A reset returns what the ring held as well.
    let _ = nic.reset();
    if __with_tcb(id, |t| {
        t.tx_bind.as_ref().map_or(1, |bind| bind.account.queued())
    }) != Some(0)
    {
        return TestResult::Fail("a reset kept the charges of the frames it discarded");
    }
    TestResult::Pass
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_tx_copied_frames_are_charged_and_throttled
);

/// The ACK for a segment can be processed before the sender records the
/// segment for retransmission (the record is made after the device took the
/// frame). That record was then never released: on an idle connection its
/// timer fired with nothing to resend, did not re-arm, fired again on every
/// tick, and the eighth firing reset the connection.
fn smoke_tx_ack_before_record_leaves_no_stale_retransmit_timer() -> TestResult {
    let local = [10, 106, 0, 1];
    let (nic, id, peer) = backpressure_conn("txbp12", local, 7_933);
    let Some(arc) = lookup_tcb(id) else {
        return TestResult::Fail("connection vanished");
    };
    *nic.on_accept.lock() = Some((
        peer,
        local,
        tcp_bytes(Seg {
            src: peer,
            dst: local,
            sport: 80,
            dport: 7_933,
            seq: 0x20000,
            ack: 0x10000 + 300,
            flags: FLAG_ACK,
            window: 65535,
            options: Vec::new(),
            payload: &[],
        }),
    ));
    if send(id, &pattern(300)) != Ok(300) {
        return TestResult::Fail("the segment was not sent");
    }
    if __with_tcb(id, |t| {
        (t.snd_una, t.retx_queue.len(), t.retx_deadline_cycles)
    }) != Some((0x10000 + 300, 0, 0))
    {
        return TestResult::Fail("a segment already acknowledged was recorded for retransmission");
    }
    // A stale record that exists anyway must be discarded, not counted.
    let before = __with_tcb(id, |t| t.rtt.backoff_count).unwrap_or(9);
    let _ = __with_tcb_mut(id, |t| {
        t.retx_queue.push_back(crate::tcp::retransmit::OutSeg {
            seq: 0x10000,
            len: 300,
            sent_at_cycles: 1,
            spread_cycles: 0,
            retransmitted: false,
            lost: false,
            resent: false,
            sacked: false,
            flags: FLAG_ACK,
            delivered: 1,
            segs: 1,
            seglen: 300,
            mark: Default::default(),
        });
    });
    for _ in 0..20 {
        let _ = __with_tcb_mut(id, |t| {
            if !t.retx_queue.is_empty() {
                t.retx_deadline_cycles = 1;
            }
        });
        tick_retransmit(&arc);
    }
    if __with_tcb(id, |t| {
        (
            t.state,
            t.retx_queue.len(),
            t.retx_deadline_cycles,
            t.rtt.backoff_count,
        )
    }) != Some((TcpState::Established, 0, 0, before))
    {
        return TestResult::Fail("a stale retransmit record kept firing or reset the connection");
    }
    TestResult::Pass
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_tx_ack_before_record_leaves_no_stale_retransmit_timer
);

/// `fire_retransmit` sends without the lock, and a sender can run meanwhile.
/// Once the timer moved `snd_nxt` itself, which left the send-buffer offset
/// ahead of it: a range marked sent that nothing ever transmits.
fn smoke_tx_rto_does_not_advance_over_a_sender_that_ran_meanwhile() -> TestResult {
    let (nic, id, _) = backpressure_conn("txbp13", [10, 107, 0, 1], 7_934);
    let Some(arc) = lookup_tcb(id) else {
        return TestResult::Fail("connection vanished");
    };
    if send(id, &pattern(6000)) != Ok(6000) {
        return TestResult::Fail("the data was not sent");
    }
    // Nothing is resent while the device still has the original.
    nic.complete(FAKE_RING_LEN as usize);
    // The sender runs from inside the RTO's own retransmission.
    PLAIN_REENTER.store(id, ::core::sync::atomic::Ordering::SeqCst);
    let _ = __with_tcb_mut(id, |t| t.retx_deadline_cycles = 1);
    tick_retransmit(&arc);
    if PLAIN_REENTER.load(::core::sync::atomic::Ordering::SeqCst) != 0 {
        return TestResult::Fail("the RTO did not retransmit through the ordinary hook");
    }
    let Some((marked, in_flight)) = __with_tcb(id, |t| {
        (
            t.send_buf.inflight_bytes() as u32,
            t.snd_nxt.wrapping_sub(t.snd_una),
        )
    }) else {
        return TestResult::Fail("connection vanished");
    };
    if marked != in_flight || in_flight == 0 {
        return TestResult::Fail("the send-buffer offset and snd_nxt disagree after the RTO");
    }
    TestResult::Pass
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_tx_rto_does_not_advance_over_a_sender_that_ran_meanwhile
);

/// A connection that cannot get its data into the device is counted: every
/// 64 refusals in a row, and every second spent waiting. Sending again
/// clears both.
fn smoke_tx_stuck_sender_is_counted_and_cleared() -> TestResult {
    use crate::txq::stats::{LONG_WAITS, REOFFER_STORMS};
    use ::core::sync::atomic::Ordering;
    let (nic, id, _) = backpressure_conn("txbp14", [10, 108, 0, 1], 7_935);
    let Some(arc) = lookup_tcb(id) else {
        return TestResult::Fail("connection vanished");
    };
    if send(id, &pattern(1000)) != Ok(1000) {
        return TestResult::Fail("the first segment was not sent");
    }
    // Exercise the queue probes without also timing out the unacknowledged segment.
    hold_timer(id);
    nic.busy_unstopped.store(true, Ordering::SeqCst);
    let storms = REOFFER_STORMS.load(Ordering::Relaxed);
    if send(id, &pattern(30_000)) != Ok(30_000) {
        return TestResult::Fail("the send buffer did not take the data");
    }
    for _ in 0..40 {
        let _ = __with_tcb_mut(id, |t| t.tx_wait_since_cycles = 1);
        tick_retransmit(&arc);
    }
    if __with_tcb(id, |t| t.tx_refused_in_row) != Some(82)
        || REOFFER_STORMS.load(Ordering::Relaxed) != storms + 1
    {
        return TestResult::Fail("82 refusals in a row were not counted as a storm");
    }
    // The wait began more than a second ago: counted once, then the second
    // starts over.
    let waits = LONG_WAITS.load(Ordering::Relaxed);
    let _ = __with_tcb_mut(id, |t| {
        t.tx_wait_start_cycles = 1;
        t.tx_wait_since_cycles = 1;
    });
    tick_retransmit(&arc);
    let _ = __with_tcb_mut(id, |t| t.tx_wait_since_cycles = 1);
    tick_retransmit(&arc);
    if LONG_WAITS.load(Ordering::Relaxed) != waits + 1 {
        return TestResult::Fail("a second of waiting was not counted exactly once");
    }
    nic.busy_unstopped.store(false, Ordering::SeqCst);
    let _ = __with_tcb_mut(id, |t| t.tx_wait_since_cycles = 1);
    tick_retransmit(&arc);
    // It sends until the ring stops it, which is an ordinary wait again.
    if __with_tcb(id, |t| t.tx_refused_in_row) != Some(0) || nic.held().is_empty() {
        return TestResult::Fail("sending again did not clear the refusal count");
    }
    if !drive_to_wire(&nic, 31_000) {
        return TestResult::Fail("the connection did not finish sending");
    }
    if __with_tcb(id, |t| (t.tx_wait_start_cycles, t.tx_wait_since_cycles)) != Some((0, 0)) {
        return TestResult::Fail("a connection with nothing left to send is still marked waiting");
    }
    TestResult::Pass
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_tx_stuck_sender_is_counted_and_cleared
);

// ── Receive batches (`iface::rx_batch`) ─────────────────────────────────

/// An Ethernet ARP request from `peer` for `target`.
fn arp_request(peer: [u8; 4], target: [u8; 4]) -> Vec<u8> {
    let mac = [0x52, 0x54, 0, 0, 0, 1];
    let mut f = vec![0u8; 60];
    f[..6].fill(0xff);
    f[6..12].copy_from_slice(&mac);
    f[12..14].copy_from_slice(&[0x08, 0x06]);
    f[14..22].copy_from_slice(&[0, 1, 8, 0, 6, 4, 0, 1]);
    f[22..28].copy_from_slice(&mac);
    f[28..32].copy_from_slice(&peer);
    f[38..42].copy_from_slice(&target);
    f
}

/// A receive poll resolves its interface once: every frame of the batch
/// reaches the stack with the right device, with one registry lookup, and
/// the interface counters are folded in when the batch ends.
fn smoke_rx_batch_resolves_device_once_per_poll() -> TestResult {
    use ::core::sync::atomic::Ordering;
    const FRAMES: u64 = 32;
    let local = [10, 93, 0, 1];
    let peer = reset("rxbatch0", local);
    iface::install_native_rx_handler(crate::tcp_stack::rx_handler_native);
    iface::install_native_rx_resolved_handler(crate::tcp_stack::rx_handler_native_resolved);
    let counters = || {
        iface::lookup("rxbatch0").map_or((0, 0), |dev| (dev.stats.rx_packets, dev.stats.rx_bytes))
    };
    let before = counters();
    let lookups = iface::RX_BATCH_LOOKUPS.load(Ordering::Relaxed);
    {
        let mut batch = iface::rx_batch("rxbatch0");
        for _ in 0..FRAMES {
            batch.receive(&mut arp_request(peer, local), None);
        }
        if counters() != before {
            return TestResult::Fail("interface counters were taken under the lock per frame");
        }
    }
    if iface::RX_BATCH_LOOKUPS.load(Ordering::Relaxed) != lookups + 1 {
        return TestResult::Fail("the batch looked its interface up more than once");
    }
    if counters() != (before.0 + FRAMES, before.1 + FRAMES * 60) {
        return TestResult::Fail("the batch's frames and bytes were not counted when it ended");
    }
    // Each request was answered from this interface: the stack saw the
    // frames with their ingress device.
    let replies = drain()
        .iter()
        .filter(|f| ethertype(f) == 0x0806 && f[20..22] == [0, 2] && f[28..32] == local)
        .count();
    if replies as u64 != FRAMES {
        return TestResult::Fail("a frame of the batch did not reach the stack with its device");
    }
    // An unregistered name still takes the by-name path and counts nothing.
    let mut unknown = iface::rx_batch("rxbatch-missing");
    unknown.receive(&mut arp_request(peer, local), None);
    drop(unknown);
    TestResult::Pass
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_rx_batch_resolves_device_once_per_poll
);

static RX_HANDLE_SEEN: ::core::sync::atomic::AtomicU64 = ::core::sync::atomic::AtomicU64::new(0);

fn rx_handle_count(_dev: &iface::NetIfaceSnapshot, _frame: &mut [u8], _ts: Option<u64>) {
    RX_HANDLE_SEEN.fetch_add(1, ::core::sync::atomic::Ordering::Relaxed);
}

/// A receive path that keeps its interface in an [`iface::RxHandle`] takes
/// no registry lock per batch once it has read the device (Linux NAPI
/// delivers with `skb->dev`, and counts into per-CPU stats that readers
/// sum); it re-reads the device after the registry changes, and the
/// interface's counters still add up.
fn smoke_rx_handle_takes_no_registry_lock_per_batch() -> TestResult {
    use ::core::sync::atomic::Ordering;
    const BATCHES: u64 = 16;
    const FRAMES: u64 = 8;
    let local = [10, 94, 0, 1];
    let peer = reset("rxhandle0", local);
    iface::install_native_rx_resolved_handler(rx_handle_count);
    let counters = || {
        iface::lookup("rxhandle0").map_or((0, 0), |dev| (dev.stats.rx_packets, dev.stats.rx_bytes))
    };
    let before = counters();
    let seen = RX_HANDLE_SEEN.load(Ordering::Relaxed);
    let mut handle = iface::RxHandle::new("rxhandle0");
    // The first batch reads the device.
    drop(handle.batch());
    let locks = iface::registry_locks();
    for _ in 0..BATCHES {
        let mut batch = handle.batch();
        for _ in 0..FRAMES {
            batch.receive(&mut arp_request(peer, local), None);
        }
    }
    let taken = iface::registry_locks() - locks;
    // A registry change is seen by the next batch.
    let resized = iface::set_mtu("rxhandle0", 1400);
    let mtu = handle.batch().mtu();
    iface::install_native_rx_resolved_handler(crate::tcp_stack::rx_handler_native_resolved);
    if taken != 0 {
        return TestResult::Fail("a receive batch took the interface registry lock");
    }
    if RX_HANDLE_SEEN.load(Ordering::Relaxed) - seen != BATCHES * FRAMES {
        return TestResult::Fail("a frame of a batch did not reach the stack with its device");
    }
    if counters()
        != (
            before.0 + BATCHES * FRAMES,
            before.1 + BATCHES * FRAMES * 60,
        )
    {
        return TestResult::Fail("the interface's counters do not add up to the batches' frames");
    }
    if !resized || mtu != Some(1400) {
        return TestResult::Fail("a batch after a registry change used the old device");
    }
    TestResult::Pass
}
kernel_test_in!(
    "net/iface-rx-handle",
    smoke_rx_handle_takes_no_registry_lock_per_batch
);

static UNNAMED_NATIVE: ::core::sync::atomic::AtomicU64 = ::core::sync::atomic::AtomicU64::new(0);
static UNNAMED_RESOLVED: ::core::sync::atomic::AtomicU64 = ::core::sync::atomic::AtomicU64::new(0);

fn unnamed_native(_name: &str, _frame: &mut [u8], _ts: Option<u64>) {
    UNNAMED_NATIVE.fetch_add(1, ::core::sync::atomic::Ordering::Relaxed);
}

fn unnamed_resolved(_dev: &iface::NetIfaceSnapshot, _frame: &mut [u8], _ts: Option<u64>) {
    UNNAMED_RESOLVED.fetch_add(1, ::core::sync::atomic::Ordering::Relaxed);
}

/// A receive batch for a device that has no published name yet delivers
/// nothing. A batch for the published device delivers with that device.
/// Linux has no skb without `skb->dev`, NAPI is enabled only once the
/// netdev is registered, and `publish::deliver_rx` drops the unpublished
/// (empty) name.
///
/// igc spawns its receive pumps while the controller is built, before
/// probe publishes the netdev. Each pump made its `RxHandle` from the
/// driver's name at that moment, the empty string, and kept it. Every
/// frame on the desktop's eth0 then reached the stack with no device: an
/// mDNS datagram's IP_PKTINFO / IPV6_PKTINFO ifindex was 0 while wlan0's
/// copy said 3, and avahi-daemon aborted ("dispatch_packet: Assertion
/// 'iface > 0' failed").
fn smoke_rx_handle_for_an_unpublished_device_delivers_nothing() -> TestResult {
    use ::core::sync::atomic::Ordering;
    let local = [10, 95, 0, 1];
    let peer = reset("rxhandle-pub", local);
    iface::install_native_rx_handler(unnamed_native);
    iface::install_native_rx_resolved_handler(unnamed_resolved);
    let seen = || {
        (
            UNNAMED_NATIVE.load(Ordering::Relaxed),
            UNNAMED_RESOLVED.load(Ordering::Relaxed),
        )
    };
    let start = seen();
    // A pump that made its handle before probe named the device.
    let mut early = iface::RxHandle::new("");
    {
        let mut batch = early.batch();
        batch.receive(&mut arp_request(peer, local), None);
    }
    let unnamed = seen();
    let mut named = iface::RxHandle::new("rxhandle-pub");
    {
        let mut batch = named.batch();
        batch.receive(&mut arp_request(peer, local), None);
    }
    let published = seen();
    iface::install_native_rx_handler(crate::tcp_stack::rx_handler_native);
    iface::install_native_rx_resolved_handler(crate::tcp_stack::rx_handler_native_resolved);
    if unnamed != start {
        return TestResult::Fail(
            "a batch for an unpublished device delivered a frame without a device",
        );
    }
    if published != (unnamed.0, unnamed.1 + 1) {
        return TestResult::Fail(
            "a batch for the published device did not deliver with its device",
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "net/iface-rx-handle-unnamed",
    smoke_rx_handle_for_an_unpublished_device_delivers_nothing
);

/// Zero-copy hook of the `txpool-neigh` interface: a synchronous driver
/// whose transmit completes at once and recycles into the frame's pool.
fn txpool_neigh_send(frame: crate::Frame, _meta: crate::TxMeta) -> Result<(), ()> {
    CAPTURE.lock().push(frame.payload().to_vec());
    let queue = frame.queue();
    let (buf, _len) = frame.into_parts();
    iface::tx_release_on("txpool-neigh", queue, buf);
    Ok(())
}

/// A segment built in a zero-copy pool buffer whose next hop is not yet
/// resolved is copied onto the neighbour's queue (`neigh_output`); the pool
/// buffer must go back to its pool. It was dropped, freeing the buffer and
/// shrinking the queue's pool by one per queued segment for good.
fn smoke_txpool_unresolved_neighbour_returns_pool_buffer() -> TestResult {
    let local = [10, 0, 127, 1];
    let peer = reset("txpool-neigh", local);
    let pool = TcbArc::new(narf_io::pool::DmaPool::new(
        2048,
        narf_lib::id::DomainId::DRIVER_0,
        4,
    ));
    if pool.prefill(4) != 4 {
        return TestResult::Fail("could not prefill the zero-copy pool");
    }
    iface::enable_zero_copy_tx_pools("txpool-neigh", txpool_neigh_send, vec![pool.clone()], 0);
    let id = established(local, 40_100, peer, 80);
    // The connection does not know its next hop's MAC yet.
    let _ = __with_tcb_mut(id, |t| {
        t.remote_mac = [0; 6];
        t.nagle_enabled = false;
    });
    for _ in 0..8 {
        if send(id, &[0x42; 100]).is_err() {
            return TestResult::Fail("send failed");
        }
    }
    let sent = drain()
        .iter()
        .filter(|f| ethertype(f) == 0x0800 && frame_payload_len(f) == 100)
        .count();
    if sent == 0 {
        return TestResult::Fail("no segment reached the wire through the neighbour");
    }
    if pool.available() != 4 {
        return TestResult::Fail("a segment queued on its neighbour kept its pool buffer");
    }
    TestResult::Pass
}
kernel_test_in!(
    "net/txpool-neigh",
    smoke_txpool_unresolved_neighbour_returns_pool_buffer
);

/// A connection with SACK, a 10 ms round trip and no Nagle, as after a
/// handshake with a Linux peer.
fn sack_conn(name: &'static str, local: [u8; 4], port: u16) -> (u32, [u8; 4], usize) {
    let peer = reset(name, local);
    narf_lib::sysctl::ipv4::__reset_for_test();
    let id = established(local, port, peer, 80);
    let _ = __with_tcb_mut(id, |t| {
        t.opts.sack_active = true;
        t.nagle_enabled = false;
        t.cong.cwnd = 1 << 20;
        t.cc = alloc::boxed::Box::new(crate::tcp::congestion::Reno);
        t.rtt.sample(10_000_000);
    });
    let mss = __with_tcb(id, tcp_core::send_mss).unwrap_or(0) as usize;
    (id, peer, mss)
}

/// `(what the transmit timer stands for, milliseconds until it fires)`.
fn xmit_timer(id: u32) -> Option<(XmitTimer, u64)> {
    let now = narf_scheduler::narf_time::now_cycles();
    __with_tcb(id, |t| {
        let left = t.retx_deadline_cycles.saturating_sub(now);
        let ms = narf_scheduler::narf_time::cycles_to_ns(left).div_ceil(1_000_000);
        (t.loss.timer, ms)
    })
}

/// `(sequence number, payload length)` of the data segments sent since the
/// last call.
fn data_sent() -> Vec<(u32, usize)> {
    drain()
        .iter()
        .filter(|f| ethertype(f) == 0x0800 && frame_payload_len(f) > 0)
        .map(|f| (frame_seq_ack(f).0, frame_payload_len(f)))
        .collect()
}

/// A SACK option with one block.
fn sack_option(left: u32, right: u32) -> Vec<u8> {
    let mut o = vec![1, 1, 5, 10];
    o.extend_from_slice(&left.to_be_bytes());
    o.extend_from_slice(&right.to_be_bytes());
    o
}

/// RACK wiring (RFC 8985 §6): with a later segment ACKed/SACKed and
/// the reordering window elapsed, the RACK timer declares the head
/// lost and enters fast recovery — no dupack count, no RTO. The
/// Tail Loss Probe timer (§7) retransmits the tail without entering
/// recovery. Deadlines are forced due; the state is the state
/// `handle_ack`'s RACK advance produces.
fn smoke_rack_timer_and_tlp_probe_retransmit() -> TestResult {
    let (id, _, _) = sack_conn("racktlp", [10, 0, 129, 1], 40_200);
    if send(id, &pattern(3000)) != Ok(3000) {
        return TestResult::Fail("the data was not sent");
    }
    let _ = drain();
    // TLP first: the timer stands for the probe, not in recovery.
    if __with_tcb(id, |t| t.loss.timer) != Some(XmitTimer::LossProbe) {
        return TestResult::Fail("no loss probe was scheduled");
    }
    force_rto(id);
    let probe = __with_tcb(id, |t| {
        (
            t.total_retrans,
            t.loss.tlp_high_seq == Some(t.snd_nxt),
            t.loss.timer,
            t.cong.in_recovery,
        )
    });
    if probe != Some((1, true, XmitTimer::Rto, false)) || data_sent().len() != 1 {
        return TestResult::Fail("TLP probe did not retransmit the tail once");
    }
    // RACK: a segment sent 5 ms ago has arrived at once. The head has been
    // out for 10 ms, which is longer than that and a quarter of the least
    // round trip (10 ms); the others were sent later than that segment.
    let _ = __with_tcb_mut(id, |t| {
        t.loss.timer = XmitTimer::Reo;
        age(t, 1, 5);
        let sent = t.retx_queue.front().map_or(0, |r| r.sent_at_cycles);
        t.rack.advance(sent, t.snd_nxt, 0);
        age(t, 1, 10);
    });
    force_rto(id);
    let rack = __with_tcb(id, |t| (t.total_retrans, t.cong.in_recovery, t.loss.timer));
    if rack != Some((2, true, XmitTimer::Rto)) || data_sent().len() != 1 {
        return TestResult::Fail("RACK timer did not declare the head lost");
    }
    TestResult::Pass
}
kernel_test_in!("net/tcp/robust", smoke_rack_timer_and_tlp_probe_retransmit);

/// One timer (`icsk_pending`): the loss probe replaces the RTO, and after
/// the probe the RTO runs. There is one probe per flight, not two
/// (`tcp_send_loss_probe`: "At most one outstanding TLP").
fn smoke_one_timer_probe_then_rto() -> TestResult {
    let (id, _, _) = sack_conn("tlprto", [10, 0, 129, 1], 40_201);
    if send(id, &pattern(3000)) != Ok(3000) {
        return TestResult::Fail("the data was not sent");
    }
    let _ = drain();
    force_rto(id);
    if __with_tcb(id, |t| (t.total_retrans, t.rto_count, t.loss.timer))
        != Some((1, 0, XmitTimer::Rto))
    {
        return TestResult::Fail("the first expiry did not send a probe alone");
    }
    force_rto(id);
    let rto = __with_tcb(id, |t| {
        (t.total_retrans, t.rto_count, t.loss.ca_state, t.loss.timer)
    });
    if rto != Some((2, 1, CaState::Loss, XmitTimer::Rto)) {
        return TestResult::Fail("the second expiry was not the retransmission timeout");
    }
    TestResult::Pass
}
kernel_test_in!("net/tcp/robust", smoke_one_timer_probe_then_rto);

/// `tcp_schedule_loss_probe`: 2 * SRTT, plus 2 ms, or plus the least RTO
/// for a lone segment; never later than the timeout; only with SACK and
/// `tcp_early_retrans` 3 or 4.
fn smoke_loss_probe_timeout_as_linux() -> TestResult {
    use narf_scheduler::narf_time::{now_cycles, ns_to_cycles};

    let early_retrans = &narf_lib::sysctl::tcp::INITIAL.early_retrans;
    let local = [10, 83, 0, 1];
    let (id, _, mss) = sack_conn("tlppto", local, 40_212);
    // RTO is 10 + 200 ms, the probe of a lone segment 20 + 200: capped.
    let _ = send(id, &pattern(100));
    match xmit_timer(id) {
        Some((XmitTimer::LossProbe, 100..=210)) => {}
        _ => return TestResult::Fail("a lone segment's probe is not capped at the RTO"),
    }
    let _ = send(id, &pattern(2 * mss));
    match xmit_timer(id) {
        Some((XmitTimer::LossProbe, 1..=22)) => {}
        _ => return TestResult::Fail("the probe timeout is not 2 * SRTT + 2 ms"),
    }
    let previous = early_retrans.get();
    early_retrans.set(0);
    let sent = send(id, &pattern(mss));
    early_retrans.set(previous);
    // Replacing the probe restores the oldest segment's deadline. A slow
    // guest may have used all but the one-jiffy minimum during the sends.
    let restored = __with_tcb(id, |t| {
        t.loss.timer == XmitTimer::Rto
            && t.retx_queue.front().is_some_and(|head| {
                let at = head.sent_at_cycles + ns_to_cycles(210_000_000);
                let jiffy = ns_to_cycles(1_000_000);
                (at - jiffy..=at.max(now_cycles()) + jiffy).contains(&t.retx_deadline_cycles)
            })
    });
    if sent != Ok(mss) || restored != Some(true) {
        return TestResult::Fail("tcp_early_retrans = 0 left a loss probe armed");
    }
    TestResult::Pass
}
kernel_test_in!("net/tcp/robust", smoke_loss_probe_timeout_as_linux);

/// `tcp_event_new_data_sent`: only the first segment in flight starts the
/// timeout. Restarted by each one, a steady writer never timed out.
fn smoke_later_segments_do_not_restart_the_rto() -> TestResult {
    let (id, _, mss) = sack_conn("rtorestart", [10, 84, 0, 1], 40_213);
    let _ = __with_tcb_mut(id, |t| t.opts.sack_active = false);
    let _ = send(id, &pattern(mss));
    let first = __with_tcb(id, |t| (t.loss.timer, t.retx_deadline_cycles));
    let _ = send(id, &pattern(mss));
    let second = __with_tcb(id, |t| (t.loss.timer, t.retx_deadline_cycles));
    if first.is_none_or(|(what, at)| what != XmitTimer::Rto || at == 0) || first != second {
        return TestResult::Fail("a later segment restarted the retransmission timeout");
    }
    TestResult::Pass
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_later_segments_do_not_restart_the_rto
);

/// `tcp_send_loss_probe` sends new data when the peer's window takes it,
/// beyond the congestion window and Nagle; else the last segment, and never
/// bytes that were not sent before.
fn smoke_loss_probe_prefers_new_data() -> TestResult {
    let (id, _, mss) = sack_conn("tlpnew", [10, 85, 0, 1], 40_214);
    let start = 0x10000u32;
    let _ = __with_tcb_mut(id, |t| t.cong.cwnd = 2);
    let _ = send(id, &pattern(5 * mss));
    if data_sent().len() != 2 {
        return TestResult::Fail("setup: the congestion window did not hold");
    }
    force_rto(id);
    if data_sent() != [(start + 2 * mss as u32, mss)] {
        return TestResult::Fail("the probe is not the next segment of new data");
    }
    let state = __with_tcb(id, |t| {
        (
            t.total_retrans,
            t.loss.tlp_retrans,
            t.loss.tlp_high_seq,
            t.flightsize,
            t.send_buf.unsent_len(),
        )
    });
    let high = start + 3 * mss as u32;
    if state != Some((0, false, Some(high), 3 * mss as u32, 2 * mss)) {
        return TestResult::Fail("the new data sent as a probe is not accounted as sent");
    }

    // A peer window that ends with the data in flight, and a small write
    // Nagle holds back: the probe is the last segment and nothing more.
    let (id, _, mss) = sack_conn("tlptail", [10, 86, 0, 1], 40_215);
    let _ = __with_tcb_mut(id, |t| {
        t.nagle_enabled = true;
        t.snd_wnd = 2 * mss as u32;
    });
    let _ = send(id, &pattern(2 * mss - 300));
    let _ = send(id, &pattern(100));
    let sent = data_sent();
    let end = sent.last().map(|(seq, len)| seq + *len as u32);
    let _ = __with_tcb_mut(id, |t| t.snd_wnd = end.unwrap_or(0) - start);
    force_rto(id);
    let probe = data_sent();
    if probe.len() != 1 || probe.last().map(|(seq, len)| seq + *len as u32) != end {
        return TestResult::Fail("the probe went past what had been sent");
    }
    if __with_tcb(id, |t| (t.loss.tlp_retrans, Some(t.snd_nxt))) != Some((true, end)) {
        return TestResult::Fail("the probe was not recorded as a retransmission");
    }
    TestResult::Pass
}
kernel_test_in!("net/tcp/robust", smoke_loss_probe_prefers_new_data);

/// `tcp_nagle_test`: the end of the data that fills no segment waits while a short one is
/// on its way (Minshall), not for full ones, and the FIN takes it along at once.
fn smoke_short_end_of_the_data_waits_for_a_short_segment() -> TestResult {
    use crate::tcp::state_machine::Shutdown;
    let (id, _, mss) = sack_conn("tcpnagle", [10, 127, 0, 1], 40_280);
    let _ = __with_tcb_mut(id, |t| t.nagle_enabled = true);
    let _ = drain();
    let mut lengths = Vec::new();
    for len in [2 * mss, 10, mss + 20] {
        let _ = send(id, &pattern(len));
        lengths.extend(data_sent().into_iter().map(|(_, len)| len));
    }
    if lengths != [mss, mss, 10, mss] {
        return TestResult::Fail("Nagle holds back what Linux sends, or sends what it holds");
    }
    let _ = tcp_core::shutdown(id, Shutdown::Write);
    let frames = drain();
    let last: Vec<_> = tcp_frames(&frames)
        .iter()
        .map(|f| (frame_flags(f) & FLAG_FIN, frame_payload_len(f)))
        .collect();
    tcp_core::remove_tcb(id);
    if last != [(FLAG_FIN, 20)] {
        return TestResult::Fail("the FIN waited for an ACK");
    }
    TestResult::Pass
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_short_end_of_the_data_waits_for_a_short_segment
);

/// `tcp_process_tlp_ack`: an ACK past the probed data means the probe
/// repaired a loss, which costs window as any loss does. A D-SACK for the
/// probe means the original had arrived.
fn smoke_repairing_loss_probe_reduces_cwnd() -> TestResult {
    const PORT: u16 = 40_216;
    let local = [10, 87, 0, 1];
    let probed = || {
        let (id, peer, mss) = sack_conn("tlpack", local, PORT);
        let _ = __with_tcb_mut(id, |t| t.cong.cwnd = 20);
        let _ = send(id, &pattern(2 * mss));
        force_rto(id);
        let high = __with_tcb(id, |t| t.snd_nxt).unwrap_or(0);
        (id, peer, mss as u32, high)
    };
    let ack = |peer, ack, options| {
        inject(Seg {
            flags: FLAG_ACK,
            ack,
            options,
            ..syn(local, PORT, peer, 80, 0x20000)
        });
    };
    let (id, peer, _, high) = probed();
    // Up to the probe: it may still have been a duplicate.
    ack(peer, high, Vec::new());
    if __with_tcb(id, |t| (t.loss.tlp_high_seq, t.cong.ssthresh)) != Some((Some(high), u32::MAX)) {
        return TestResult::Fail("the ACK of the probe itself was taken for a loss");
    }
    let _ = send(id, &pattern(100));
    ack(peer, high + 100, Vec::new());
    let Some((pending, state, cwnd)) =
        __with_tcb(id, |t| (t.loss.tlp_high_seq, t.loss.ca_state, t.cong.cwnd))
    else {
        return TestResult::Fail("connection vanished");
    };
    if pending.is_some() || state != CaState::Open || !(9..12).contains(&cwnd) {
        return TestResult::Fail("a probe that repaired a loss did not reduce the window");
    }

    let (id, peer, mss, high) = probed();
    ack(peer, high, sack_option(high - mss, high));
    let _ = send(id, &pattern(100));
    ack(peer, high + 100, Vec::new());
    if __with_tcb(id, |t| (t.loss.tlp_high_seq, t.cong.ssthresh)) != Some((None, u32::MAX)) {
        return TestResult::Fail("a probe the peer reported as a duplicate reduced the window");
    }
    TestResult::Pass
}
kernel_test_in!("net/tcp/robust", smoke_repairing_loss_probe_reduces_cwnd);

/// Seconds before now, as a cycle stamp.
fn seconds_ago(secs: u64) -> u64 {
    narf_scheduler::narf_time::now_cycles().wrapping_sub(narf_scheduler::narf_time::ns_to_cycles(
        secs * 1_000_000_000,
    ))
}

/// The first `records` outstanding segments were sent `ms` ago.
fn age(t: &mut tcp_core::Tcb, records: usize, ms: u64) {
    let gone = narf_scheduler::narf_time::ns_to_cycles(ms * 1_000_000);
    let then = narf_scheduler::narf_time::now_cycles().wrapping_sub(gone);
    for r in t.retx_queue.iter_mut().take(records) {
        r.sent_at_cycles = then;
    }
}

/// Let the retransmission timer of `id` fire now.
fn force_rto(id: u32) {
    let _ = __with_tcb_mut(id, |t| t.retx_deadline_cycles = 1);
    tick(id);
}

/// `tcp_syn_linear_timeouts`: the first four SYN timeouts do not back off
/// and come on top of `TCP_SYNCNT` (`tcp_write_timeout`,
/// `tcp_retransmit_timer`).
fn smoke_syn_timeouts_are_linear_then_back_off() -> TestResult {
    let local = [10, 80, 0, 1];
    let peer = reset("tcp-syn-lin", local);
    narf_lib::sysctl::ipv4::__reset_for_test();
    let options = tcp_core::ConnectOptions {
        syn_retries: 1,
        ..Default::default()
    };
    let Ok(id) = tcp_core::connect_start_in(0, peer, 80, options) else {
        return TestResult::Fail("the SYN was not sent");
    };
    let mut rtos = Vec::new();
    for _ in 0..5 {
        force_rto(id);
        match __with_tcb(id, |t| t.rtt.current_rto() / 1_000_000) {
            Some(ms) => rtos.push(ms),
            None => return TestResult::Fail("the open was given up too early"),
        }
    }
    if rtos != [1_000, 1_000, 1_000, 1_000, 2_000] {
        return TestResult::Fail("SYN timeouts: want four of 1 s, then back-off");
    }
    let syns = tcp_frames(&drain())
        .iter()
        .filter(|f| frame_flags(f) & FLAG_SYN != 0)
        .count();
    if syns != 6 {
        return TestResult::Fail("want one SYN and five retransmissions");
    }
    force_rto(id);
    if lookup_tcb(id).is_some() {
        return TestResult::Fail("the open outlived TCP_SYNCNT plus the linear timeouts");
    }
    if tcp_core::take_sock_error(id) != narf_lib::errno::ETIMEDOUT as i32 {
        return TestResult::Fail("the open did not end with ETIMEDOUT");
    }
    tcp_core::release(id);
    TestResult::Pass
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_syn_timeouts_are_linear_then_back_off
);

/// A connect of the host to itself that the netfilter hooks dropped waits
/// like any other that nobody answers: a socket without TCP_SYNCNT keeps
/// 0, which stands for the sysctl, the SYN is on its timer from the start, and `ETIMEDOUT` ends it.
/// Nothing reaches a device.
fn smoke_unheard_connect_times_out() -> TestResult {
    reset("tcp-unheard", [10, 80, 1, 1]);
    narf_lib::sysctl::ipv4::__reset_for_test();
    let from = SocketAddr::from(([127, 0, 0, 1], 40_211));
    let to = SocketAddr::from(([127, 0, 0, 1], 81));
    let options = tcp_core::ConnectOptions::default();
    let Ok(id) = tcp_core::connect_unheard_in(0, from, to, options) else {
        return TestResult::Fail("the connect was not started");
    };
    let started = __with_tcb(id, |t| {
        (
            t.syn_retries,
            t.snd_nxt.wrapping_sub(t.iss),
            t.flightsize,
            t.retx_queue.len(),
            t.loss.timer == XmitTimer::Rto,
            t.loss.retrans_stamp.is_some(),
        )
    });
    if started != Some((0, 1, 1, 1, true, true)) {
        return TestResult::Fail("the first SYN does not count as sent");
    }
    let _ = __with_tcb_mut(id, |t| t.syn_retries = 1);
    for _ in 0..5 {
        force_rto(id);
        if lookup_tcb(id).is_none() {
            return TestResult::Fail("the connect was given up too early");
        }
    }
    if !tcp_frames(&drain()).is_empty() {
        return TestResult::Fail("a SYN that nobody hears went to a device");
    }
    force_rto(id);
    if lookup_tcb(id).is_some() {
        return TestResult::Fail("the connect outlived its SYN timeouts");
    }
    if tcp_core::take_sock_error(id) != narf_lib::errno::ETIMEDOUT as i32 {
        return TestResult::Fail("the connect did not end with ETIMEDOUT");
    }
    tcp_core::release(id);
    TestResult::Pass
}
kernel_test_in!("net/tcp/robust", smoke_unheard_connect_times_out);

/// A connect within the host whose listener has no room: whoever asked is told of each SYN
/// that is sent again, and the wait ends when the connection was taken or refused.
fn smoke_a_listener_hears_each_syn_again() -> TestResult {
    use crate::tcp::within_host::{connect_finished, connect_refused};
    use core::sync::atomic::{AtomicU32, Ordering};
    static HEARD: AtomicU32 = AtomicU32::new(0);
    fn hear(_: u32) {
        HEARD.fetch_add(1, Ordering::Relaxed);
    }
    reset("tcp-on-syn", [10, 80, 2, 1]);
    HEARD.store(0, Ordering::Relaxed);
    let options = tcp_core::ConnectOptions {
        on_syn: Some(hear),
        ..Default::default()
    };
    for refused in [false, true] {
        let from = SocketAddr::from(([127, 0, 0, 1], 40_212 + u16::from(refused)));
        let to = SocketAddr::from(([127, 0, 0, 1], 82));
        let Ok(id) = tcp_core::connect_unheard_in(0, from, to, options) else {
            return TestResult::Fail("the connect was not started");
        };
        for heard in 1..=2 {
            force_rto(id);
            if HEARD.swap(0, Ordering::Relaxed) != 1 || lookup_tcb(id).is_none() {
                return TestResult::Fail(match heard {
                    1 => "the first SYN that was sent again was not heard once",
                    _ => "the second SYN that was sent again was not heard once",
                });
            }
        }
        let error = if refused {
            connect_refused(id);
            narf_lib::errno::ECONNREFUSED as i32
        } else if connect_finished(id) {
            0
        } else {
            return TestResult::Fail("a connect that waits was not finished");
        };
        if lookup_tcb(id).is_some() || connect_finished(id) {
            return TestResult::Fail("a connect that was answered still waits");
        }
        if tcp_core::take_sock_error(id) != error {
            return TestResult::Fail("the connect ended with another error");
        }
        if HEARD.swap(0, Ordering::Relaxed) != u32::from(refused) {
            return TestResult::Fail("whoever asked was not told that the connect had failed");
        }
        tcp_core::release(id);
    }
    TestResult::Pass
}
kernel_test_in!("net/tcp/robust", smoke_a_listener_hears_each_syn_again);

/// The peer closed its window over data in flight. Its retransmissions are
/// window probes then: they back off, but are not timeouts, and the
/// connection lives while the peer answers (`tcp_retransmit_timer`,
/// `tcp_rtx_probe0_timed_out`).
fn smoke_rto_with_a_closed_window_keeps_probing() -> TestResult {
    const PORT: u16 = 40_210;
    let local = [10, 81, 0, 1];
    let peer = reset("tcp-rtx-wnd0", local);
    let id = established(local, PORT, peer, 80);
    if send(id, &[9; 400]) != Ok(400) {
        return TestResult::Fail("setup: send failed");
    }
    let shut = || {
        inject(Seg {
            flags: FLAG_ACK,
            ack: 0x10000,
            window: 0,
            ..syn(local, PORT, peer, 80, 0x20000)
        });
    };
    shut();
    let _ = drain();
    for _ in 0..20 {
        force_rto(id);
        shut();
    }
    // Longer than `tcp_retries2` allows without an answer.
    let _ = __with_tcb_mut(id, |t| t.loss.retrans_stamp = Some(seconds_ago(1_000)));
    let _ = drain();
    force_rto(id);
    if __with_tcb(id, |t| {
        (t.snd_wnd, t.rto_count, t.rtt.current_rto() / 1_000_000)
    }) != Some((0, 0, 120_000))
    {
        return TestResult::Fail(
            "closed-window probes were counted as timeouts or did not back off",
        );
    }
    if !drain().iter().any(|f| frame_payload_len(f) == 400) {
        return TestResult::Fail("the segment was not resent into the closed window");
    }
    // Silence for more than twice `tcp_rto_max`.
    let _ = __with_tcb_mut(id, |t| t.last_progress_cycles = seconds_ago(241));
    force_rto(id);
    if lookup_tcb(id).is_some() {
        return TestResult::Fail("a peer silent for 240 s kept the connection");
    }
    TestResult::Pass
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_rto_with_a_closed_window_keeps_probing
);

/// A connection no socket owns gets `tcp_orphan_retries` (0 stands for 8:
/// 102.2 s), and none once its timeout reached the maximum
/// (`tcp_orphan_retries`).
fn smoke_orphan_gives_up_sooner() -> TestResult {
    const PORT: u16 = 40_211;
    let local = [10, 82, 0, 1];
    let peer = reset("tcp-orphan-rto", local);
    narf_lib::sysctl::ipv4::__reset_for_test();
    let id = established(local, PORT, peer, 80);
    if send(id, &[9; 400]) != Ok(400) {
        return TestResult::Fail("setup: send failed");
    }
    let _ = __with_tcb_mut(id, |t| t.orphan = true);
    force_rto(id);
    let _ = __with_tcb_mut(id, |t| t.loss.retrans_stamp = Some(seconds_ago(102)));
    force_rto(id);
    if __with_tcb(id, |t| t.rto_count) != Some(2) {
        return TestResult::Fail("the orphan was given up before 102.2 s");
    }
    let _ = __with_tcb_mut(id, |t| t.loss.retrans_stamp = Some(seconds_ago(103)));
    force_rto(id);
    if lookup_tcb(id).is_some() {
        return TestResult::Fail("the orphan outlived tcp_orphan_retries");
    }
    TestResult::Pass
}
kernel_test_in!("net/tcp/robust", smoke_orphan_gives_up_sooner);

/// A connection with five full segments in flight, sent together a round trip
/// of 10 ms ago, and SACK; `(id, MSS)`. Sequence numbers start at 0x10000.
fn five_in_flight(name: &'static str, local: [u8; 4], port: u16) -> (u32, u32) {
    let (id, _, mss) = sack_conn(name, local, port);
    let _ = __with_tcb_mut(id, |t| t.cong.cwnd = 5);
    let _ = send(id, &pattern(5 * mss));
    let _ = drain();
    let _ = __with_tcb_mut(id, |t| age(t, 5, 10));
    hold_timer(id);
    (id, mss as u32)
}

/// Inject the peer's ACK of 0x10000 + `ack`.
fn ack_of(id: u32, ack: u32, options: Vec<u8>) {
    let Some((local, port, peer)) = __with_tcb(id, |t| (t.local_addr, t.local_port, t.remote_addr))
    else {
        return;
    };
    inject(Seg {
        flags: FLAG_ACK,
        ack: 0x10000 + ack,
        options,
        ..syn(local, port, peer, 80, 0x20000)
    });
    hold_timer(id);
}

/// The transmit timer waits for [`force_rto`], however slowly the test runs.
fn hold_timer(id: u32) {
    let _ = __with_tcb_mut(id, |t| {
        if t.retx_deadline_cycles != 0 {
            t.retx_deadline_cycles = u64::MAX / 2;
        }
    });
}

/// `tcpi_ca_state` and the counters of the RTO path: what the timeout
/// resends passes over what the peer SACKed (`tcp_timeout_mark_lost`,
/// `tcp_xmit_retransmit_queue`).
fn smoke_rto_does_not_resend_sacked_data() -> TestResult {
    const PORT: u16 = 40_220;
    let local = [10, 88, 0, 1];
    let (id, mss) = five_in_flight("rtosack", local, PORT);
    let state = |id| tcp_core::tcp_info(id).map(|i| i.ca_state);
    if state(id) != Some(CaState::Open as u8) {
        return TestResult::Fail("not Open while nothing is wrong");
    }
    // The second and third segment arrived.
    ack_of(id, 0, sack_option(0x10000 + mss, 0x10000 + 3 * mss));
    if state(id) != Some(CaState::Disorder as u8) {
        return TestResult::Fail("a SACKed segment did not lead to Disorder");
    }
    let _ = drain();
    let timeouts = mib::get(0, Mib::Timeouts);
    let _ = __with_tcb_mut(id, |t| t.loss.timer = XmitTimer::Rto);
    force_rto(id);
    if data_sent() != [(0x10000, mss as usize)] || state(id) != Some(CaState::Loss as u8) {
        return TestResult::Fail("the timeout did not resend the head alone");
    }
    if mib::get(0, Mib::Timeouts) != timeouts + 1 {
        return TestResult::Fail("TCPTimeouts did not count the timeout");
    }
    // The head arrives. No new data is queued, so F-RTO falls back to
    // resending; the SACKed two are not among it.
    ack_of(id, 3 * mss, Vec::new());
    if data_sent().first() != Some(&(0x10000 + 3 * mss, mss as usize)) {
        return TestResult::Fail("resending did not go on after the SACKed range");
    }
    ack_of(id, 5 * mss, Vec::new());
    if state(id) != Some(CaState::Open as u8) {
        return TestResult::Fail("recovery did not end when all was acknowledged");
    }
    TestResult::Pass
}
kernel_test_in!("net/tcp/robust", smoke_rto_does_not_resend_sacked_data);

/// Resending skips a SACKed range in the middle too.
fn smoke_rto_resends_around_sacked_ranges() -> TestResult {
    const PORT: u16 = 40_221;
    let local = [10, 89, 0, 1];
    let (id, mss) = five_in_flight("gbnsack", local, PORT);
    ack_of(id, 0, sack_option(0x10000 + 2 * mss, 0x10000 + 3 * mss));
    let _ = drain();
    let _ = __with_tcb_mut(id, |t| t.loss.timer = XmitTimer::Rto);
    force_rto(id);
    let _ = __with_tcb_mut(id, |t| {
        t.loss.frto = false;
        t.cong.cwnd = 1 << 20;
    });
    let _ = drain();
    ack_of(id, mss, Vec::new());
    let mut seqs: Vec<u32> = data_sent()
        .iter()
        .map(|(seq, _)| (seq - 0x10000) / mss)
        .collect();
    seqs.dedup();
    if seqs != [1, 3, 4] {
        return TestResult::Fail("want segments 1, 3 and 4 resent, not the SACKed 2");
    }
    TestResult::Pass
}
kernel_test_in!("net/tcp/robust", smoke_rto_resends_around_sacked_ranges);

/// F-RTO (`tcp_process_loss`): after a timeout the first ACK that advances
/// is answered with new data, and an ACK of data that was never resent then
/// shows that the timeout was spurious. The window comes back.
fn smoke_frto_undoes_a_spurious_timeout() -> TestResult {
    const PORT: u16 = 40_222;
    let local = [10, 90, 0, 1];
    let (id, mss) = five_in_flight("frto", local, PORT);
    // More to send, held back by the congestion window.
    let _ = send(id, &pattern(4 * mss as usize));
    let _ = drain();
    let spurious = mib::get(0, Mib::SpuriousRtos);
    let _ = __with_tcb_mut(id, |t| t.loss.timer = XmitTimer::Rto);
    force_rto(id);
    let cut = __with_tcb(id, |t| (t.cong.cwnd, t.cong.ssthresh < 5));
    if cut != Some((1, true)) || data_sent().len() != 1 {
        return TestResult::Fail("setup: the timeout did not reduce the window");
    }
    // The ACK of the first segment: two segments of new data.
    ack_of(id, mss, Vec::new());
    let new = data_sent();
    if new.first() != Some(&(0x10000 + 5 * mss, mss as usize)) || new.len() != 2 {
        return TestResult::Fail("F-RTO did not send two segments of new data");
    }
    // The ACKs of the original flight were only late.
    ack_of(id, 2 * mss, Vec::new());
    let Some((state, cwnd, ssthresh, resends)) = __with_tcb(id, |t| {
        (
            t.loss.ca_state,
            t.cong.cwnd,
            t.cong.ssthresh,
            t.total_retrans,
        )
    }) else {
        return TestResult::Fail("connection vanished");
    };
    if state != CaState::Open || cwnd < 5 || ssthresh != u32::MAX {
        return TestResult::Fail("the spurious timeout was not undone");
    }
    if resends != 1 || data_sent().iter().any(|(seq, _)| *seq < 0x10000 + 5 * mss) {
        return TestResult::Fail("data of the original flight was resent after the undo");
    }
    if mib::get(0, Mib::SpuriousRtos) != spurious + 1 {
        return TestResult::Fail("TCPSpuriousRTOs did not count it");
    }
    TestResult::Pass
}
kernel_test_in!("net/tcp/robust", smoke_frto_undoes_a_spurious_timeout);

/// F-RTO step 3.a: a SACK of the new data instead means the flight is gone.
/// It is resent, and the new data is not. Both new segments are SACKed: one
/// left out would count as lost too, once a retransmission sent after it is
/// acknowledged.
fn smoke_frto_confirms_a_genuine_timeout() -> TestResult {
    const PORT: u16 = 40_223;
    let local = [10, 91, 0, 1];
    let (id, mss) = five_in_flight("frtoreal", local, PORT);
    let _ = send(id, &pattern(4 * mss as usize));
    let _ = __with_tcb_mut(id, |t| t.loss.timer = XmitTimer::Rto);
    force_rto(id);
    ack_of(id, mss, Vec::new());
    let _ = drain();
    ack_of(id, mss, sack_option(0x10000 + 5 * mss, 0x10000 + 7 * mss));
    if __with_tcb(id, |t| (t.loss.ca_state, t.loss.frto)) != Some((CaState::Loss, false)) {
        return TestResult::Fail("a SACK of new data did not confirm the loss");
    }
    if data_sent().first() != Some(&(0x10000 + mss, mss as usize)) {
        return TestResult::Fail("the lost flight was not resent from its start");
    }
    let _ = __with_tcb_mut(id, |t| t.cong.cwnd = 1 << 20);
    ack_of(id, 2 * mss, Vec::new());
    let seqs: Vec<u32> = data_sent()
        .iter()
        .map(|(seq, _)| (seq - 0x10000) / mss)
        .collect();
    if !seqs.contains(&4) || seqs.contains(&5) || seqs.contains(&6) {
        return TestResult::Fail("want the old flight resent and the new data left alone");
    }
    TestResult::Pass
}
kernel_test_in!("net/tcp/robust", smoke_frto_confirms_a_genuine_timeout);

/// A timestamp from before the retransmission (`tcp_packet_delayed`), or a
/// D-SACK for every retransmission (`tcp_try_undo_dsack`), undoes the
/// reduction.
fn smoke_undo_by_timestamp_and_dsack() -> TestResult {
    const PORT: u16 = 40_224;
    let local = [10, 92, 0, 1];
    // Timestamps: the timeout, then an ACK that echoes an older clock.
    let (id, mss) = five_in_flight("undots", local, PORT);
    let _ = __with_tcb_mut(id, |t| {
        t.opts.timestamps_active = true;
        t.loss.timer = XmitTimer::Rto;
    });
    force_rto(id);
    let Some(stamp) = __with_tcb(id, |t| t.loss.retrans_ts) else {
        return TestResult::Fail("connection vanished");
    };
    ack_of(id, 5 * mss, ts_option(1, stamp.wrapping_sub(50)));
    if __with_tcb(id, |t| (t.loss.ca_state, t.cong.ssthresh)) != Some((CaState::Open, u32::MAX)) {
        return TestResult::Fail("an older echoed timestamp did not undo the timeout");
    }

    // D-SACK: three duplicate ACKs from reordering, one retransmission,
    // which the peer then reports as a duplicate.
    let (id, mss) = five_in_flight("undots", local, PORT);
    for i in 2..5 {
        ack_of(id, 0, sack_option(0x10000 + mss, 0x10000 + i * mss));
    }
    let recovery = __with_tcb(id, |t| (t.loss.ca_state, t.total_retrans));
    if recovery != Some((CaState::Recovery, 1)) {
        return TestResult::Fail("setup: three duplicate ACKs did not start recovery");
    }
    ack_of(id, 5 * mss, sack_option(0x10000, 0x10000 + mss));
    let Some((state, cwnd, ssthresh)) =
        __with_tcb(id, |t| (t.loss.ca_state, t.cong.cwnd, t.cong.ssthresh))
    else {
        return TestResult::Fail("connection vanished");
    };
    if state != CaState::Open || cwnd < 5 || ssthresh != u32::MAX {
        return TestResult::Fail("a D-SACK for the only retransmission did not undo recovery");
    }
    TestResult::Pass
}
kernel_test_in!("net/tcp/robust", smoke_undo_by_timestamp_and_dsack);

/// A segment the local queue drops is congestion (`tcp_enter_cwr`): CWR, one
/// reduction however many are dropped, until something sent after it is
/// acknowledged.
fn smoke_local_drop_enters_cwr_once() -> TestResult {
    use ::core::sync::atomic::Ordering;
    const PORT: u16 = 40_225;
    let local = [10, 93, 0, 1];
    let (id, _, mss) = sack_conn("tcpcwr", local, PORT);
    let mss = mss as u32;
    iface::register("tcpcwr", [0x02, 0, 0, 0, 0, 0x31], refusable_send);
    iface::set_link_state("tcpcwr", true);
    CAPTURE.lock().clear();
    let _ = __with_tcb_mut(id, |t| t.cong.cwnd = 20);
    // One segment is in flight when the queue drops the next two.
    let _ = send(id, &pattern(mss as usize));
    CAPTURE_REFUSES.store(true, Ordering::SeqCst);
    let _ = send(id, &pattern(mss as usize));
    let first = __with_tcb(id, |t| (t.loss.ca_state, t.cong.ssthresh));
    let _ = send(id, &pattern(mss as usize));
    CAPTURE_REFUSES.store(false, Ordering::SeqCst);
    let second = __with_tcb(id, |t| (t.loss.ca_state, t.cong.ssthresh));
    if first != Some((CaState::Cwr, 10)) || second != first {
        return TestResult::Fail("local drops: want CWR and a single reduction");
    }
    if tcp_core::tcp_info(id).map(|i| i.ca_state) != Some(2) {
        return TestResult::Fail("tcpi_ca_state does not report CWR");
    }
    hold_timer(id);
    let high = __with_tcb(id, |t| t.loss.high_seq).unwrap_or(0) - 0x10000;
    if high != mss {
        return TestResult::Fail("CWR ends above what was in flight, dropped segments were not");
    }
    let _ = send(id, &pattern(100));
    // Up to what was in flight when it began: still CWR.
    ack_of(id, high, Vec::new());
    if __with_tcb(id, |t| t.loss.ca_state) != Some(CaState::Cwr) {
        return TestResult::Fail("CWR ended at high_seq, not above it");
    }
    let end = __with_tcb(id, |t| t.snd_nxt).unwrap_or(0) - 0x10000;
    ack_of(id, end, Vec::new());
    match __with_tcb(id, |t| (t.loss.ca_state, t.cong.cwnd)) {
        Some((CaState::Open, cwnd)) if (10..12).contains(&cwnd) => TestResult::Pass,
        _ => TestResult::Fail("CWR did not end at the reduced window"),
    }
}
kernel_test_in!("net/tcp/robust", smoke_local_drop_enters_cwr_once);

/// A SACK option with several blocks, the latest first.
fn sack_blocks(blocks: &[(u32, u32)]) -> Vec<u8> {
    let mut o = vec![1, 1, 5, (2 + 8 * blocks.len()) as u8];
    for (left, right) in blocks {
        o.extend_from_slice(&left.to_be_bytes());
        o.extend_from_slice(&right.to_be_bytes());
    }
    o
}

/// Segments of `mss` bytes that a hundred-segment flight resends while the
/// peer SACKs all of it but segments 10 and 50, one ACK per segment. The ACKs
/// carry data if `data`, so that none of them is a duplicate ACK.
fn two_losses_in_a_hundred(name: &'static str, port: u16, data: bool) -> Option<Vec<u32>> {
    let local = [10, 94, 0, 1];
    let (id, peer, _) = sack_conn(name, local, port);
    let _ = __with_tcb_mut(id, |t| {
        t.opts.peer_mss = 536;
        t.cong.mss = 536;
        t.cong.cwnd = 100;
    });
    let mss = __with_tcb(id, tcp_core::send_mss)?;
    if send(id, &pattern(100 * mss as usize)).is_err() || data_sent().len() != 100 {
        return None;
    }
    let _ = __with_tcb_mut(id, |t| age(t, 100, 10));
    hold_timer(id);
    let at = |segment: u32| 0x10000 + segment * mss;
    let mut resent = Vec::new();
    let mut peer_seq = 0x20000;
    for i in (0..100u32).filter(|i| ![10, 50].contains(i)) {
        let (ack, options) = match i {
            0..=9 => (at(i + 1), Vec::new()),
            11..=49 => (at(10), sack_blocks(&[(at(11), at(i + 1))])),
            _ => {
                let blocks = [(at(51), at(i + 1)), (at(11), at(50))];
                (at(10), sack_blocks(&blocks))
            }
        };
        let payload: &[u8] = if data { b"x" } else { &[] };
        inject(Seg {
            flags: FLAG_ACK,
            ack,
            options,
            payload,
            ..syn(local, port, peer, 80, peer_seq)
        });
        peer_seq += payload.len() as u32;
        hold_timer(id);
        resent.extend(data_sent().iter().map(|(seq, _)| (seq - 0x10000) / mss));
    }
    // Both holes are filled: recovery ends.
    inject(Seg {
        flags: FLAG_ACK,
        ack: at(100),
        ..syn(local, port, peer, 80, peer_seq)
    });
    let done = __with_tcb(id, |t| (t.loss.ca_state, t.retx_queue.len()));
    (done == Some((CaState::Open, 0))).then_some(resent)
}

/// `tcp_rack_detect_loss` judges every segment by its own age. Two losses in
/// one window are both resent while the SACKs of that window come in; the
/// second one used to wait for a timer that each SACK started again.
fn smoke_rack_repairs_two_losses_in_one_round_trip() -> TestResult {
    let recoveries = mib::get(0, Mib::SackRecovery);
    let lost_again = mib::get(0, Mib::LostRetransmit);
    if two_losses_in_a_hundred("racktwo", 40_226, false) != Some(vec![10, 50]) {
        return TestResult::Fail("want segments 10 and 50 resent, once each");
    }
    if two_losses_in_a_hundred("racktwo", 40_227, true) != Some(vec![10, 50]) {
        return TestResult::Fail("ACKs that carry data hid the losses");
    }
    if mib::get(0, Mib::SackRecovery) != recoveries + 2 {
        return TestResult::Fail("want one recovery for both losses of a window");
    }
    if mib::get(0, Mib::LostRetransmit) != lost_again {
        return TestResult::Fail("no retransmission was lost");
    }
    TestResult::Pass
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_rack_repairs_two_losses_in_one_round_trip
);

/// The reordering timer (`tcp_rack_mark_lost`): one SACKed segment proves
/// nothing yet, and the wait for the others ends a quarter of the least round
/// trip after the delivered segment's own. Data that arrives late after all is
/// reordering, and three SACKed segments are no proof any more on that
/// connection.
fn smoke_rack_waits_for_reordered_segments() -> TestResult {
    const PORT: u16 = 40_228;
    let local = [10, 95, 0, 1];
    let (id, mss) = five_in_flight("rackreo", local, PORT);
    let peer = __with_tcb(id, |t| t.remote_addr).unwrap_or_default();
    inject(Seg {
        flags: FLAG_ACK,
        ack: 0x10000,
        options: sack_option(0x10000 + mss, 0x10000 + 2 * mss),
        ..syn(local, PORT, peer, 80, 0x20000)
    });
    // 2.5 ms of window and 2 ms of `TCP_TIMEOUT_MIN_US`.
    let timer = xmit_timer(id);
    if !matches!(timer, Some((XmitTimer::Reo, 0..=5))) || !data_sent().is_empty() {
        return TestResult::Fail("want the reordering timer and nothing resent");
    }
    // The head arrives late.
    ack_of(id, 2 * mss, Vec::new());
    let seen = __with_tcb(id, |t| {
        (t.loss.ca_state, t.rack.reord_seen, t.total_retrans)
    });
    if seen != Some((CaState::Open, 1, 0)) {
        return TestResult::Fail("a late segment was not taken for reordering");
    }
    // Four SACKed segments on a connection that has seen reordering.
    let _ = send(id, &pattern(3 * mss as usize));
    let _ = drain();
    let _ = __with_tcb_mut(id, |t| age(t, 6, 10));
    ack_of(
        id,
        2 * mss,
        sack_option(0x10000 + 3 * mss, 0x10000 + 7 * mss),
    );
    if __with_tcb(id, |t| (t.loss.ca_state, t.loss.timer))
        != Some((CaState::Disorder, XmitTimer::Reo))
    {
        return TestResult::Fail("four SACKed segments started recovery despite reordering");
    }
    // The window is over: the timer finds the segment lost.
    let _ = __with_tcb_mut(id, |t| age(t, 1, 100));
    force_rto(id);
    if data_sent().first() != Some(&(0x10000 + 2 * mss, mss as usize))
        || __with_tcb(id, |t| t.loss.ca_state) != Some(CaState::Recovery)
    {
        return TestResult::Fail("the reordering timer did not resend the overdue segment");
    }
    TestResult::Pass
}
kernel_test_in!("net/tcp/robust", smoke_rack_waits_for_reordered_segments);

/// A retransmission that is lost too is found by a segment sent after it
/// (`tcp_mark_skb_lost`), in Loss as well, without waiting for the next
/// timeout.
fn smoke_lost_retransmission_is_resent_in_loss() -> TestResult {
    const PORT: u16 = 40_229;
    let local = [10, 96, 0, 1];
    let (id, mss) = five_in_flight("relost", local, PORT);
    let _ = __with_tcb_mut(id, |t| t.loss.timer = XmitTimer::Rto);
    force_rto(id);
    let _ = __with_tcb_mut(id, |t| {
        t.loss.frto = false;
        t.cong.cwnd = 1 << 20;
    });
    // The head's copy arrives; the other four are resent.
    ack_of(id, mss, Vec::new());
    let _ = drain();
    let lost_again = mib::get(0, Mib::LostRetransmit);
    // Of these the last three arrive, a round trip later.
    let _ = __with_tcb_mut(id, |t| age(t, 4, 20));
    ack_of(id, mss, sack_option(0x10000 + 2 * mss, 0x10000 + 5 * mss));
    if data_sent() != [(0x10000 + mss, mss as usize)] {
        return TestResult::Fail("the retransmission that was lost was not resent");
    }
    if mib::get(0, Mib::LostRetransmit) != lost_again + 1 {
        return TestResult::Fail("TCPLostRetransmit did not count it");
    }
    if __with_tcb(id, |t| t.rto_count) != Some(0) {
        return TestResult::Fail("it took another timeout");
    }
    TestResult::Pass
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_lost_retransmission_is_resent_in_loss
);

/// F-RTO without SACK: each duplicate ACK of the new data takes a segment out
/// of flight (`tcp_add_reno_sack`), so that the lost flight is resent. The new
/// data filled the window before, and nothing more was sent.
fn smoke_frto_without_sack_does_not_stall() -> TestResult {
    const PORT: u16 = 40_230;
    let local = [10, 97, 0, 1];
    let (id, mss) = five_in_flight("frtoreno", local, PORT);
    let _ = __with_tcb_mut(id, |t| t.opts.sack_active = false);
    let _ = send(id, &pattern(4 * mss as usize));
    let _ = drain();
    let _ = __with_tcb_mut(id, |t| t.loss.timer = XmitTimer::Rto);
    force_rto(id);
    let _ = drain();
    ack_of(id, mss, Vec::new());
    if data_sent().first() != Some(&(0x10000 + 5 * mss, mss as usize)) {
        return TestResult::Fail("setup: F-RTO did not send new data");
    }
    ack_of(id, mss, Vec::new());
    ack_of(id, mss, Vec::new());
    let resent = data_sent();
    if resent
        != [
            (0x10000 + mss, mss as usize),
            (0x10000 + 2 * mss, mss as usize),
        ]
    {
        return TestResult::Fail("two duplicate ACKs did not clock out two lost segments");
    }
    if __with_tcb(id, |t| (t.loss.ca_state, t.loss.frto)) != Some((CaState::Loss, false)) {
        return TestResult::Fail("the timeout was not confirmed");
    }
    TestResult::Pass
}
kernel_test_in!("net/tcp/robust", smoke_frto_without_sack_does_not_stall);

/// `tcp_timeout_mark_lost` spares what RACK would still call recent, and a
/// SACKed head means that the receiver dropped what it held.
fn smoke_timeout_marks_as_linux() -> TestResult {
    const PORT: u16 = 40_231;
    let local = [10, 98, 0, 1];
    let marks = |id| {
        __with_tcb(id, |t| {
            t.retx_queue
                .iter()
                .map(|r| (r.lost, r.resent, r.sacked))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default()
    };
    let (id, _) = five_in_flight("rtomark", local, PORT);
    let _ = __with_tcb_mut(id, |t| {
        // The last delivered segment took 10 s; only the first two are older.
        t.rack.rtt_ns = 10_000_000_000;
        age(t, 2, 20_000);
        t.loss.timer = XmitTimer::Rto;
    });
    force_rto(id);
    let fresh = (false, false, false);
    if marks(id)
        != [
            (true, true, false),
            (true, false, false),
            fresh,
            fresh,
            fresh,
        ]
    {
        return TestResult::Fail("want the two old segments lost and the first one resent");
    }

    let (id, mss) = five_in_flight("rtoreneg", local, PORT);
    ack_of(id, 0, sack_option(0x10000 + mss, 0x10000 + 2 * mss));
    let reneged = mib::get(0, Mib::SackReneging);
    // The hole is filled, but the receiver has dropped the next segment.
    ack_of(id, mss, Vec::new());
    let soon = __with_tcb(id, |t| {
        (t.loss.timer, t.retx_queue.front().map(|r| r.sacked))
    });
    if soon != Some((XmitTimer::Rto, Some(true))) {
        return TestResult::Fail("setup: SND.UNA is not at a SACKed segment");
    }
    let _ = drain();
    force_rto(id);
    if data_sent() != [(0x10000 + mss, mss as usize)] || marks(id).iter().any(|m| m.2) {
        return TestResult::Fail("data the receiver dropped still counts as SACKed");
    }
    if mib::get(0, Mib::SackReneging) != reneged + 1 {
        return TestResult::Fail("TCPSACKReneging did not count it");
    }
    TestResult::Pass
}
kernel_test_in!("net/tcp/robust", smoke_timeout_marks_as_linux);

/// A segment the local queue drops was not sent (`tcp_write_xmit` stops at the
/// error): it is in no retransmit queue, and with nothing in flight the probe
/// timer sends it (`tcp_check_probe_timer`, `tcp_write_wakeup`). On a device
/// without a carrier it counts as sent (`noop_qdisc`).
fn smoke_locally_dropped_segment_stays_unsent() -> TestResult {
    use ::core::sync::atomic::Ordering;
    const PORT: u16 = 40_232;
    let local = [10, 99, 0, 1];
    let (id, _, mss) = sack_conn("tcpunsent", local, PORT);
    iface::register("tcpunsent", [0x02, 0, 0, 0, 0, 0x32], refusable_send);
    iface::set_link_state("tcpunsent", true);
    let state = |id| {
        __with_tcb(id, |t| {
            (
                t.snd_nxt - 0x10000,
                t.send_buf.unsent_len(),
                t.retx_queue.len(),
                t.persist_deadline_cycles != 0,
            )
        })
    };
    CAPTURE_REFUSES.store(true, Ordering::SeqCst);
    let _ = send(id, &pattern(2 * mss + 100));
    let dropped = state(id);
    // The probe is dropped as well, and the timer runs on.
    let _ = __with_tcb_mut(id, |t| t.persist_deadline_cycles = 1);
    tick(id);
    let again = state(id);
    CAPTURE_REFUSES.store(false, Ordering::SeqCst);
    if dropped != Some((0, 2 * mss + 100, 0, true)) || again != dropped {
        return TestResult::Fail("a dropped segment was taken for sent, or nothing will send it");
    }
    if __with_tcb(id, |t| (t.loss.probes_out, t.loss.high_seq)) != Some((1, 0x10000)) {
        return TestResult::Fail("want one probe counted and CWR to end with the next ACK");
    }
    let _ = drain();
    let _ = __with_tcb_mut(id, |t| t.persist_deadline_cycles = 1);
    tick(id);
    // One segment, whose ACK brings the others.
    if data_sent() != [(0x10000, mss)] || state(id) != Some((mss as u32, mss + 100, 1, false)) {
        return TestResult::Fail("the probe timer did not send the first segment");
    }
    ack_of(id, mss as u32, Vec::new());
    let sent: usize = data_sent().iter().map(|(_, len)| len).sum();
    if sent != mss + 100 || state(id) != Some(((mss + sent) as u32, 0, 2, false)) {
        return TestResult::Fail("the ACK did not send the rest");
    }

    let (id, _, mss) = sack_conn("tcpnolink", local, PORT + 1);
    iface::register("tcpnolink", [0x02, 0, 0, 0, 0, 0x33], refusable_send);
    // The connection finds its device with the first segment.
    let _ = send(id, &pattern(mss));
    ack_of(id, mss as u32, Vec::new());
    // Its route stays, unlike that out of a device that is set down.
    iface::set_link_metadata("tcpnolink", false, None, None);
    CAPTURE_REFUSES.store(true, Ordering::SeqCst);
    let _ = send(id, &pattern(mss));
    CAPTURE_REFUSES.store(false, Ordering::SeqCst);
    if state(id) != Some((2 * mss as u32, 0, 1, false)) {
        return TestResult::Fail("a segment lost without a carrier does not count as sent");
    }
    TestResult::Pass
}
kernel_test_in!("net/tcp/robust", smoke_locally_dropped_segment_stays_unsent);

/// Past 256 records segments share one (`share_record`), so when exactly an
/// acknowledged one was sent is not known. Its age by the newest segment of
/// the record, almost nothing here, once passed for the round trip: the least
/// round trip collapsed, and a segment that was only late counted as lost.
fn smoke_shared_record_is_no_round_trip() -> TestResult {
    const PORT: u16 = 40_234;
    const SEGMENTS: u32 = 300;
    const RECORDS: usize = 256;
    const RTT_NS: u64 = 10_000_000_000;
    let local = [10, 113, 0, 1];
    let (id, _, _) = sack_conn("tcpshare", local, PORT);
    let _ = __with_tcb_mut(id, |t| {
        t.opts.peer_mss = 536;
        t.cong.mss = 536;
        t.opts.peer_wscale = 7;
        t.snd_wnd = 65_535 << 7;
        // However slowly the test runs, the segments go out close together.
        t.rtt.srtt_ns = 100 * RTT_NS;
        t.rtt.rto_ns = 10 * RTT_NS;
    });
    let mss = __with_tcb(id, tcp_core::send_mss).unwrap_or(1);
    if send(id, &pattern((SEGMENTS * mss) as usize)).is_err()
        || data_sent().len() != SEGMENTS as usize
    {
        return TestResult::Fail("setup: want 300 segments in flight");
    }
    // One round trip ago; the last record was filled from then until now.
    let shared = __with_tcb_mut(id, |t| {
        age(t, RECORDS - 1, RTT_NS / 1_000_000);
        t.rtt.srtt_ns = RTT_NS;
        // The shorter one of the setup is out of the window.
        let now = narf_scheduler::narf_time::monotonic_ns();
        t.rtt.update_min(RTT_NS, 0, now);
        // It has seen reordering: three SACKed segments are no proof.
        t.rack.reord_seen = 1;
        let records = t.retx_queue.len();
        let back = t.retx_queue.back_mut()?;
        back.sent_at_cycles = narf_scheduler::narf_time::now_cycles();
        back.spread_cycles = narf_scheduler::narf_time::ns_to_cycles(RTT_NS);
        Some((records, back.len / mss))
    });
    hold_timer(id);
    if shared.flatten() != Some((RECORDS, SEGMENTS + 1 - RECORDS as u32)) {
        return TestResult::Fail("setup: want the last 45 segments in one record");
    }
    // The last segment with a record of its own is late.
    let late = RECORDS as u32 - 2;
    ack_of(id, late * mss, Vec::new());
    let next = 0x10000 + (late + 1) * mss;
    ack_of(id, late * mss, sack_option(next, next + mss));
    if !data_sent().is_empty() {
        return TestResult::Fail("a late segment was resent as soon as a shared record was SACKed");
    }
    if __with_tcb(id, |t| (t.loss.ca_state, t.loss.timer))
        != Some((CaState::Disorder, XmitTimer::Reo))
    {
        return TestResult::Fail("want the reordering timer to wait for the late segment");
    }
    // It arrives, then the record is acknowledged in parts.
    ack_of(id, (late + 3) * mss, Vec::new());
    let rtt = |id| __with_tcb(id, |t| (t.rtt.min_rtt_ns, t.rtt.srtt_ns));
    let before = rtt(id);
    ack_of(id, (late + 10) * mss, Vec::new());
    if before.map(|(min, _)| min) != Some(RTT_NS) || rtt(id) != before {
        return TestResult::Fail("part of a shared record gave a round trip");
    }
    ack_of(id, SEGMENTS * mss, Vec::new());
    let done = __with_tcb(id, |t| {
        (
            t.loss.ca_state,
            t.retx_queue.len(),
            t.flightsize,
            t.total_retrans,
        )
    });
    match done {
        Some((CaState::Open, 0, 0, 0)) => TestResult::Pass,
        _ => TestResult::Fail("want nothing in flight and nothing resent"),
    }
}
kernel_test_in!("net/tcp/robust", smoke_shared_record_is_no_round_trip);

/// A retransmission marks what it carries (`tcp_retransmit_skb`), except what
/// the peer SACKed: that is neither lost nor resent, or it would count in
/// what is in flight.
fn smoke_retransmission_leaves_sacked_marks_alone() -> TestResult {
    const PORT: u16 = 40_235;
    let local = [10, 114, 0, 1];
    let (id, mss) = five_in_flight("tcpmarks", local, PORT);
    ack_of(id, 0, sack_option(0x10000 + mss, 0x10000 + 2 * mss));
    let marks = __with_tcb_mut(id, |t| {
        crate::tcp::recovery::note_retransmit(t, 0x10000, 0x10000 + 3 * mss, false);
        t.retx_queue
            .iter()
            .map(|r| (r.lost, r.resent, r.retransmitted, r.sacked))
            .collect::<Vec<_>>()
    });
    let (resent, fresh) = ((true, true, true, false), (false, false, false, false));
    let sacked = (false, false, false, true);
    if marks != Some(vec![resent, sacked, resent, fresh, fresh]) {
        return TestResult::Fail("want the SACKed segment left as it was");
    }
    if __with_tcb(id, crate::tcp::recovery::in_flight) != Some(4) {
        return TestResult::Fail("want all but the SACKed segment in flight");
    }
    TestResult::Pass
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_retransmission_leaves_sacked_marks_alone
);

/// `tcp_simple_retransmit`: when the path turns out to take smaller segments,
/// those that are longer are lost and are resent in pieces, a short one is not.
/// The window stays the same number of segments, and no undo goes with it.
fn smoke_smaller_path_mtu_resends_only_what_is_too_long() -> TestResult {
    const PORT: u16 = 40_236;
    const SMALLER: u32 = 1000;
    let local = [10, 114, 0, 1];
    let (id, mss) = five_in_flight("tcpsimple", local, PORT);
    if mss <= SMALLER {
        return TestResult::Fail("setup: the segments are small already");
    }
    let _ = __with_tcb_mut(id, |t| t.cong.cwnd = 6);
    if send(id, &pattern(100)) != Ok(100) || data_sent().len() != 1 {
        return TestResult::Fail("setup: the short segment was not sent");
    }
    let found = __with_tcb_mut(id, |t| {
        t.loss.mtup_mss = SMALLER;
        let resend = crate::tcp::recovery::simple_retransmit(t, SMALLER);
        let lost: Vec<bool> = t.retx_queue.iter().map(|r| r.lost).collect();
        (resend, lost, t.loss.ca_state, t.cong.cwnd)
    });
    let lost = vec![true, true, true, true, true, false];
    if found != Some((true, lost, CaState::Loss, 6)) {
        return TestResult::Fail("want the long segments lost and the window kept");
    }
    // The next ACK has them resent.
    ack_of(
        id,
        0,
        sack_option(0x10000 + 5 * mss, 0x10000 + 5 * mss + 100),
    );
    let sent = data_sent();
    let pieces = [
        (0x10000, SMALLER as usize),
        (0x10000 + SMALLER, (mss - SMALLER) as usize),
    ];
    if !sent.starts_with(&pieces) || sent.iter().any(|&(_, len)| len > SMALLER as usize) {
        return TestResult::Fail("want each long segment resent in two pieces");
    }
    ack_of(id, 5 * mss + 100, Vec::new());
    let done = __with_tcb(id, |t| {
        (
            t.loss.ca_state,
            t.retx_queue.len(),
            t.cong.ssthresh,
            t.rto_count,
        )
    });
    if done != Some((CaState::Open, 0, u32::MAX, 0)) {
        return TestResult::Fail("want the recovery over and the threshold not lowered");
    }
    TestResult::Pass
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_smaller_path_mtu_resends_only_what_is_too_long
);

/// `sk_tx_queue_get`: a connection keeps its transmit queue for
/// `net.core.txq_reselection_ms` and then chooses again, or never with 0. The same choice
/// keeps the account of what is in the queue.
fn smoke_transmit_queue_is_chosen_again() -> TestResult {
    let (_nic, id, _) = backpressure_conn("txbp18", [10, 109, 2, 1], 7_939);
    let chosen = |id| {
        let bind = __with_tcb(id, |t| t.tx_bind.clone()).flatten();
        bind.map(|bind| (bind.chosen_ns, Arc::as_ptr(&bind.account) as usize))
    };
    if send(id, &pattern(100)) != Ok(100) {
        return TestResult::Fail("setup: the data was not sent");
    }
    let Some((first, account)) = chosen(id).filter(|(at, _)| *at != 0) else {
        return TestResult::Fail("setup: the connection is not bound to its queue");
    };
    let sysctls = &narf_lib::sysctl::tcp::INITIAL;
    // The device keeps what it gets, and a short write would wait for that.
    sysctls.autocorking.set(0);
    let after_ms = &sysctls.txq_reselection_ms;
    let before = after_ms.get();
    let long_ago = || {
        __with_tcb_mut(id, |t| {
            if let Some(bind) = t.tx_bind.as_mut() {
                bind.chosen_ns = 1;
            }
        });
    };
    after_ms.set(0);
    long_ago();
    let kept = send(id, &pattern(100)) == Ok(100) && chosen(id) == Some((1, account));
    after_ms.set(1);
    long_ago();
    let sent = send(id, &pattern(100)) == Ok(100);
    let again = chosen(id);
    after_ms.set(before);
    sysctls.autocorking.set(1);
    if !kept {
        return TestResult::Fail("0 does not have a connection keep its queue");
    }
    if !sent || again.is_none_or(|(at, now)| at < first || now != account) {
        return TestResult::Fail("the queue was not chosen again, or lost its account");
    }
    TestResult::Pass
}
kernel_test_in!("net/tcp/robust", smoke_transmit_queue_is_chosen_again);

/// `__sk_dst_reset` forgets the transmit queue along with the route
/// (`sk_tx_queue_clear`): the new route may lead to another device, whose
/// queues have nothing to do with the old one. IPv6 kept it.
fn smoke_ipv6_dst_reset_forgets_the_transmit_queue() -> TestResult {
    use crate::ipv6::{ndp, route as route6};
    const NAME: &str = "txbp15";
    let mut prefix = [0u8; 16];
    prefix[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
    let (mut ours, mut theirs) = (prefix, prefix);
    (ours[15], theirs[15]) = (1, 2);
    let mac = [0x52, 0x54, 0, 0, 0, 2];
    let (_nic, id, _) = backpressure_conn(NAME, [10, 109, 0, 1], 7_936);
    if send(id, &pattern(1000)) != Ok(1000) || __with_tcb(id, |t| t.tx_bind.is_some()) != Some(true)
    {
        return TestResult::Fail("setup: the connection is not bound to its queue");
    }
    route6::add(route6::Route {
        prefix,
        prefix_len: 64,
        gateway: None,
        iface: alloc::string::String::from(NAME),
        metric: 0,
        valid_deadline_ns: 0,
        protocol: route6::RTPROT_KERNEL,
        pref: route6::PREF_MEDIUM,
    });
    ndp::neigh_upsert(ndp::Neigh {
        iface: alloc::string::String::from(NAME),
        ip: theirs,
        mac: Some(mac),
        state: ndp::NeighState::Reachable,
        is_router: false,
        deadline_ns: 0,
    });
    // The timeout looks the route up again.
    let _ = __with_tcb_mut(id, |t| {
        t.is_ipv6 = true;
        t.local_addr6 = ours;
        t.remote_addr6 = theirs;
        t.loss.route_stale = true;
        t.loss.timer = XmitTimer::Rto;
    });
    force_rto(id);
    let after = __with_tcb_mut(id, |t| {
        t.is_ipv6 = false;
        (t.loss.route_stale, t.remote_mac, t.tx_bind.is_none())
    });
    let _ = ndp::neigh_remove(NAME, &theirs);
    let _ = route6::remove(&prefix, 64, NAME);
    if after != Some((false, mac, true)) {
        return TestResult::Fail("the connection is still bound to the queue of its old route");
    }
    TestResult::Pass
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_ipv6_dst_reset_forgets_the_transmit_queue
);

/// The SACK blocks of the first bare ACK in `frames`, counted from 0x20000.
fn sacks_of(frames: &[Vec<u8>]) -> Option<Vec<(u32, u32)>> {
    let ack = frames
        .iter()
        .find(|f| ethertype(f) == 0x0800 && frame_payload_len(f) == 0)?;
    let hdr = ((ack[TCP_OFF + 12] >> 4) as usize) * 4;
    let options = crate::tcp::options::ParsedOptions::parse(&ack[TCP_OFF + 20..TCP_OFF + hdr]);
    let from_start = |seq: u32| seq.wrapping_sub(0x20000);
    let blocks = options.sack_iter();
    Some(
        blocks
            .map(|b| (from_start(b.left), from_start(b.right)))
            .collect(),
    )
}

/// `tcp_dsack_set` and `tcp_options_write`: data that arrives twice is
/// reported in front of the SACK blocks, in one ACK. The report stayed until
/// more data arrived in order, so every ACK in between said that yet another
/// segment had been resent for nothing. And data a closed window made us drop
/// is not SACKed: the sender would not send it again.
fn smoke_dsack_is_sent_once() -> TestResult {
    const PORT: u16 = 40_236;
    let local = [10, 115, 0, 1];
    let (id, peer, _) = sack_conn("tcpdsack", local, PORT);
    let sent = || {
        (
            mib::get(0, Mib::DsackOldSent),
            mib::get(0, Mib::DsackOfoSent),
        )
    };
    let before = sent();
    let data = pattern(400);
    // The ACK that answers the peer's bytes `[from, to)`.
    let arrive = |from: usize, to: usize| {
        let _ = drain();
        inject(Seg {
            flags: FLAG_ACK,
            ack: 0x10000,
            payload: &data[from..to],
            ..syn(local, PORT, peer, 80, 0x20000 + from as u32)
        });
        // If it was delayed, now.
        let _ = __with_tcb_mut(id, |t| t.delayed_ack_deadline_cycles = 1);
        tick(id);
        sacks_of(&drain())
    };
    // From, to, and the blocks of the answer.
    type Step<'a> = (usize, usize, &'a [(u32, u32)]);
    let steps: [Step<'_>; 8] = [
        (0, 100, &[]),
        // All of it again.
        (0, 100, &[(0, 100)]),
        // Behind a hole; the duplicate was reported.
        (200, 300, &[(200, 300)]),
        (200, 300, &[(200, 300), (200, 300)]),
        // Half of it is new.
        (250, 350, &[(250, 300), (200, 350)]),
        (350, 360, &[(200, 360)]),
        // From before the last ACK (`tcp_send_dupack`).
        (0, 50, &[(0, 50), (200, 360)]),
        // The hole is filled, and more than that.
        (100, 260, &[(200, 260)]),
    ];
    for (from, to, want) in steps {
        if arrive(from, to).as_deref() != Some(want) {
            return TestResult::Fail("an ACK carries other blocks than Linux's");
        }
    }
    if sent() != (before.0 + 3, before.1 + 2) {
        return TestResult::Fail("TCPDSACKOldSent and TCPDSACKOfoSent did not count them");
    }
    if __with_tcb(id, |t| t.rcv_nxt) != Some(0x20000 + 360) {
        return TestResult::Fail("the stream was not put together");
    }
    let _ = __with_tcb_mut(id, |t| t.rcv_adv = t.rcv_nxt);
    if arrive(360, 400) != Some(Vec::new()) {
        return TestResult::Fail("data dropped for want of a window was SACKed");
    }
    narf_lib::sysctl::tcp::INITIAL.dsack.set(0);
    let silent = arrive(0, 100);
    narf_lib::sysctl::ipv4::__reset_for_test();
    if silent != Some(Vec::new()) {
        return TestResult::Fail("net.ipv4.tcp_dsack = 0 sent a D-SACK");
    }
    TestResult::Pass
}
kernel_test_in!("net/tcp/robust", smoke_dsack_is_sent_once);

/// Data that fills a gap, or part of one, is acknowledged at once (RFC 5681
/// §4.2, `tcp_data_queue`): the sender is in recovery and waits for it.
fn smoke_filled_gap_is_acknowledged_at_once() -> TestResult {
    const PORT: u16 = 40_237;
    let local = [10, 116, 0, 1];
    let (id, peer, _) = sack_conn("tcpgap", local, PORT);
    let data = pattern(600);
    // What the ACKs that answer the peer's bytes `[from, to)` acknowledge.
    let arrive = |from: usize, to: usize| -> Vec<u32> {
        // Less than a full segment by any count.
        let _ = __with_tcb_mut(id, |t| t.rcv_mss_seen = 1460);
        let _ = drain();
        inject(Seg {
            flags: FLAG_ACK,
            ack: 0x10000,
            payload: &data[from..to],
            ..syn(local, PORT, peer, 80, 0x20000 + from as u32)
        });
        drain()
            .iter()
            .filter(|f| ethertype(f) == 0x0800)
            .map(|f| frame_seq_ack(f).1.wrapping_sub(0x20000))
            .collect()
    };
    let _ = arrive(0, 100);
    let _ = arrive(200, 300);
    let _ = arrive(400, 500);
    if arrive(100, 200) != [300] {
        return TestResult::Fail("the ACK for half of the gap was delayed");
    }
    if arrive(300, 400) != [500] {
        return TestResult::Fail("the ACK for the rest of the gap was delayed");
    }
    let _ = __with_tcb_mut(id, crate::tcp::delack::__in_use);
    if !arrive(500, 600).is_empty() {
        return TestResult::Fail("without a gap the ACK is delayed");
    }
    TestResult::Pass
}
kernel_test_in!("net/tcp/robust", smoke_filled_gap_is_acknowledged_at_once);

/// Both ends close at once while we still have more to send than the
/// congestion window takes. In CLOSING every ACK sends on
/// (`tcp_rcv_state_process` ends in `tcp_data_snd_check` in every state); the
/// rest of the data and the FIN never went out.
fn smoke_closing_sends_the_rest_of_its_data() -> TestResult {
    const PORT: u16 = 40_238;
    let local = [10, 117, 0, 1];
    let (id, peer, mss) = sack_conn("tcpclosing", local, PORT);
    let _ = __with_tcb_mut(id, |t| t.cong.cwnd = 2);
    let _ = send(id, &pattern(5 * mss));
    if close(id).is_err() || data_sent().len() != 2 {
        return TestResult::Fail("setup: want two segments sent and three waiting");
    }
    hold_timer(id);
    inject(Seg {
        flags: FLAG_ACK | FLAG_FIN,
        ack: 0x10000,
        ..syn(local, PORT, peer, 80, 0x20000)
    });
    if __with_tcb(id, |t| t.state) != Some(TcpState::Closing) {
        return TestResult::Fail("setup: a FIN that crosses ours leads to CLOSING");
    }
    let _ = drain();
    // The bytes that the peer's ACK of `acked` bytes makes us send.
    let answer = |acked: usize| -> usize {
        inject(Seg {
            flags: FLAG_ACK,
            ack: 0x10000 + acked as u32,
            ..syn(local, PORT, peer, 80, 0x20001)
        });
        hold_timer(id);
        data_sent().iter().map(|(_, len)| len).sum()
    };
    let mut arrived = 2 * mss;
    for _ in 0..3 {
        arrived += answer(arrived);
    }
    if arrived != 5 * mss {
        return TestResult::Fail("a connection in CLOSING did not send the rest of its data");
    }
    // The FIN is the last thing in the stream.
    let _ = answer(arrived + 1);
    match tw::__of(id) {
        Some((TcpState::TimeWait, ..)) => TestResult::Pass,
        _ => TestResult::Fail("the FIN was not sent, or its ACK did not lead to TIME-WAIT"),
    }
}
kernel_test_in!("net/tcp/robust", smoke_closing_sends_the_rest_of_its_data);

/// `skb_still_in_host_queue`: neither the loss probe nor the timeout resends a
/// segment that the device has not transmitted yet, and the connection goes on
/// by itself when the device is done with it.
fn smoke_segment_still_in_its_device_queue_is_not_resent() -> TestResult {
    let (nic, id, _) = backpressure_conn("txbp16", [10, 110, 0, 1], 7_937);
    let _ = __with_tcb_mut(id, |t| {
        t.opts.sack_active = true;
        t.rtt.sample(10_000_000);
    });
    let early = mib::get(0, Mib::SpuriousRtxHostQueues);
    if send(id, &pattern(1000)) != Ok(1000) || nic.held().len() != 1 {
        return TestResult::Fail("setup: the device does not hold the segment");
    }
    let _ = drain();
    let _ = __with_tcb_mut(id, |t| {
        t.loss.timer = XmitTimer::LossProbe;
        t.retx_deadline_cycles = 1;
    });
    tick(id);
    let probed = __with_tcb(id, |t| {
        (
            t.loss.timer,
            t.retx_deadline_cycles != 0,
            t.loss.tlp_high_seq,
        )
    });
    if !data_sent().is_empty() || probed != Some((XmitTimer::Rto, true, None)) {
        return TestResult::Fail("want the timeout armed instead of a loss probe");
    }
    force_rto(id);
    hold_timer(id);
    let timed_out = __with_tcb(id, |t| {
        (t.loss.ca_state, t.rtt.backoff_count, t.total_retrans)
    });
    if !data_sent().is_empty() || timed_out != Some((CaState::Loss, 1, 0)) {
        return TestResult::Fail("want the timeout to back off without a retransmission");
    }
    if mib::get(0, Mib::SpuriousRtxHostQueues) != early + 2 {
        return TestResult::Fail("TCPSpuriousRtxHostQueues did not count them");
    }
    nic.complete(1);
    nic.queue.run_wakeups();
    if data_sent() != [(0x10000, 1000)] {
        return TestResult::Fail("the lost segment was not resent once the device was done");
    }
    TestResult::Pass
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_segment_still_in_its_device_queue_is_not_resent
);

/// A device that never says that it is done with a segment does not keep the
/// connection from resending it.
fn smoke_segment_long_in_its_device_queue_is_resent() -> TestResult {
    let (nic, id, _) = backpressure_conn("txbp17", [10, 111, 0, 1], 7_938);
    if send(id, &pattern(1000)) != Ok(1000) || nic.held().len() != 1 {
        return TestResult::Fail("setup: the device does not hold the segment");
    }
    let _ = __with_tcb_mut(id, |t| age(t, 1, 2_000));
    let _ = drain();
    force_rto(id);
    if data_sent() != [(0x10000, 1000)] {
        return TestResult::Fail("a segment the device never completed was not resent");
    }
    TestResult::Pass
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_segment_long_in_its_device_queue_is_resent
);

/// How long a connect without an answer lasts. A socket without TCP_SYNCNT
/// has 0 there and takes the sysctl, for which ip-sysctl says 131 seconds.
fn smoke_tcp_syn_timeout_without_syncnt_is_the_sysctls() -> TestResult {
    const SECOND: u64 = 1_000_000_000;
    let limits = [0, 6, 1].map(|retries| {
        crate::tcp::recovery::syn_timeout_ns(retries, &narf_lib::sysctl::tcp::INITIAL)
    });
    if limits != [131 * SECOND, 131 * SECOND, 3 * SECOND] {
        return TestResult::Fail("wrong time until an unanswered connect ends");
    }
    TestResult::Pass
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_tcp_syn_timeout_without_syncnt_is_the_sysctls
);

// ── Memory ──────────────────────────────────────────────────────────────

/// Run `f` with the TCP sockets past `tcp_mem[2]`, or below `tcp_mem[0]`, as it
/// tells the closure that it is given.
fn with_tcp_memory(
    f: impl FnOnce(&dyn Fn(bool)) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    use crate::sk_mem::{SkMem, TCP_MEM};
    use ::core::sync::atomic::Ordering::Relaxed;
    use narf_lib::sysctl::ipv4::TCP_MEM as LIMITS;

    let kept = LIMITS.each_ref().map(|limit| limit.load(Relaxed));
    let set = |limits: [u64; 3]| {
        for (limit, value) in LIMITS.iter().zip(limits) {
            limit.store(value, Relaxed);
        }
    };
    // More pages than a CPU gathers before it counts them.
    let mut others = SkMem::new(&TCP_MEM, 0, narf_memory::SockMemcg::default());
    others.hold_anyway(1024 * narf_memory::PAGE_SIZE as usize);
    let result = f(&|short| set(if short { [1; 3] } else { [i64::MAX as u64; 3] }));
    set(kept);
    result
}

fn check(ok: bool, why: &'static str) -> Result<(), &'static str> {
    if ok {
        Ok(())
    } else {
        Err(why)
    }
}

fn verdict(result: Result<(), &'static str>) -> TestResult {
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}

/// `tcp_sendmsg_locked` past `tcp_mem[2]`: a writer gets `tcp_wmem[0]` queued,
/// then EAGAIN and a time to try again. One with more queued goes on until that
/// is half its buffer, a little at a time. What is acknowledged goes back.
fn send_without_memory(id: u32) -> Result<(), &'static str> {
    use crate::tcp::core::send_errno;
    let pages = || __with_tcb(id, |t| t.mem.pages());
    let eagain = Err(narf_lib::errno::EAGAIN as i32);
    with_tcp_memory(|short| {
        short(true);
        check(
            send_errno(id, &[1; 1000]) == Ok(1000) && pages() == Some(1),
            "a connection with nothing queued got no memory",
        )?;
        check(
            send_errno(id, &[1; 3200]) == Ok(3096)
                && send_errno(id, &[1]) == eagain
                && pages() == Some(1),
            "a send past tcp_mem[2] got more than tcp_wmem[0]",
        )?;
        let waits = __with_tcb(id, |t| {
            (t.user_can_write(), t.mem_wait_deadline_cycles != 0)
        });
        check(
            waits == Some((false, true)),
            "a writer without memory has nothing to wait for",
        )?;
        let again = __with_tcb_mut(id, |t| {
            t.mem_wait_deadline_cycles = 1;
        });
        tick_retransmit(&lookup_tcb(id).ok_or("no connection")?);
        check(
            again.is_some() && __with_tcb(id, |t| t.user_can_write()) == Some(true),
            "a writer does not get to try again",
        )?;
        short(false);
        // The buffer has shrunk as far as it goes.
        __with_tcb_mut(id, |t| t.send_buf.limit = 1 << 20);
        check(
            send_errno(id, &vec![1; 100_000]) == Ok(100_000) && pages() >= Some(24),
            "queued data is not counted",
        )?;
        short(true);
        check(
            send_errno(id, &vec![1; 8000]) == Ok(8000) && send_errno(id, &[1]) == eagain,
            "a send buffer did not shrink to half of what is queued",
        )?;
        __with_tcb_mut(id, |t| {
            let end = t
                .send_buf
                .unacked_head_seq
                .wrapping_add(t.send_buf.len() as u32);
            t.send_buf.ack(end);
            crate::tcp::mem::__settle_for_test(t);
        });
        check(
            pages() == Some(0),
            "a connection holds memory for what was acknowledged",
        )?;
        __with_tcb_mut(id, |t| t.send_buf.limit = 1 << 20);
        check(
            matches!(send_errno(id, &vec![1; 500_000]), Ok(4097..=32_768)),
            "a large send took all its memory past tcp_mem[2]",
        )
    })
}

fn smoke_tcp_send_stops_at_tcp_mem() -> TestResult {
    let local = [10, 0, 98, 1];
    let peer = reset("tcp-rob-wmem", local);
    let id = established(local, 40_011, peer, 80);
    // Nothing leaves, so nothing is acknowledged but by the test.
    __with_tcb_mut(id, |t| t.snd_wnd = 0);
    let result = send_without_memory(id);
    tcp_core::remove_tcb(id);
    verdict(result)
}
kernel_test_in!("net/tcp/robust", smoke_tcp_send_stops_at_tcp_mem);

/// `tcp_data_queue` past `tcp_mem[2]`: a reader without anything to read gets
/// what comes next, but no more; out-of-order data goes first, and what is
/// dropped is not acknowledged.
fn smoke_tcp_receive_stops_at_tcp_mem() -> TestResult {
    let local = [10, 0, 98, 1];
    let peer = reset("tcp-rob-rmem", local);
    let id = established(local, 40_012, peer, 80);
    const LEN: u32 = 5000;
    let data = vec![7u8; LEN as usize];
    let arrive = |at: u32| {
        let base = 0x20000;
        let ack = __with_tcb(id, |t| t.snd_una).unwrap_or(0);
        inject(Seg {
            src: peer,
            dst: local,
            sport: 80,
            dport: 40_012,
            seq: base + at,
            ack,
            flags: FLAG_ACK,
            window: 65535,
            options: Vec::new(),
            payload: &data,
        });
        __with_tcb(id, |t| (t.rcv_nxt - base, t.recv_buf.queued())).unwrap_or((0, 0))
    };
    let before = crate::sk_mem::mib_in(0);
    let result = with_tcp_memory(|short| {
        short(false);
        check(
            arrive(20_000) == (0, LEN as usize),
            "setup: an out-of-order segment was not kept",
        )?;
        short(true);
        check(
            arrive(0) == (LEN, LEN as usize)
                && __with_tcb(id, |t| t.sack_book.is_empty()) == Some(true),
            "out-of-order data did not make room, or is still acknowledged",
        )?;
        let window = || __with_tcb(id, |t| t.rcv_wnd);
        check(
            window() == Some(0),
            "the ACK of a segment without memory left the window open",
        )?;
        // The peer had been offered more before (`tcp_max_receive_window`). The answer
        // has the window that the buffer calls for.
        let mut after = (0, 0);
        let grown = counted([Mib::ZeroWindowDrop], || after = arrive(LEN));
        check(
            grown == [1] && after == (LEN, LEN as usize) && window() > Some(0),
            "the closed window let a segment in, or stayed closed",
        )?;
        check(
            arrive(LEN) == (LEN, LEN as usize) && window() == Some(0),
            "a segment was queued past tcp_mem[2], or left the window open",
        )?;
        let after = crate::sk_mem::mib_in(0);
        check(
            after.tcp_ofo_pruned == before.tcp_ofo_pruned + 1
                && after.tcp_rcvq_drop > before.tcp_rcvq_drop
                && after.tcp_prune_called > before.tcp_prune_called,
            "drops for want of memory are not counted",
        )?;
        let mut buf = vec![0u8; 16 * LEN as usize];
        check(
            recv_errno(id, &mut buf) == Ok(LEN as usize)
                && __with_tcb(id, |t| t.mem.pages()) == Some(0),
            "a connection holds memory for what was read",
        )?;
        check(
            window() > Some(0) && arrive(LEN).0 == 2 * LEN,
            "a drained connection does not go on",
        )
    });
    tcp_core::remove_tcb(id);
    verdict(result)
}
kernel_test_in!("net/tcp/robust", smoke_tcp_receive_stops_at_tcp_mem);

/// `tcp_check_oom` in `tcp_close`: past `tcp_max_orphans` a closed connection is
/// reset instead of being left to finish by itself.
fn smoke_tcp_close_past_max_orphans_resets() -> TestResult {
    use ::core::sync::atomic::Ordering::Relaxed;
    use narf_lib::sysctl::ipv4::TCP_MAX_ORPHANS;
    let local = [10, 0, 98, 1];
    let peer = reset("tcp-rob-orphan", local);
    let before = (crate::sk_mem::mib_in(0), crate::tcp::mem::orphans());
    let sockets = crate::sk_mem::TCP_MEM.sockets();
    let kept = TCP_MAX_ORPHANS.load(Relaxed);

    let left = established(local, 40_013, peer, 80);
    let _ = close(left);
    let left_alone = (lookup_tcb(left).is_some(), crate::tcp::mem::orphans());
    drain();
    TCP_MAX_ORPHANS.store(before.1 as u32 + 1, Relaxed);
    let id = established(local, 40_014, peer, 80);
    let _ = close(id);
    TCP_MAX_ORPHANS.store(kept, Relaxed);
    let reset_sent = tcp_frames(&drain())
        .iter()
        .any(|f| frame_flags(f) & FLAG_RST != 0);
    let gone = lookup_tcb(id).is_none();
    tcp_core::remove_tcb(left);
    let after = crate::sk_mem::mib_in(0);

    verdict((|| {
        check(
            left_alone == (true, before.1 + 1),
            "a closed connection within the limit was not left to finish",
        )?;
        check(
            reset_sent && gone,
            "a closed connection past tcp_max_orphans was not reset",
        )?;
        check(
            after.tcp_abort_on_memory == before.0.tcp_abort_on_memory + 1,
            "TCPAbortOnMemory did not count the reset",
        )?;
        check(
            crate::tcp::mem::orphans() == before.1 && crate::sk_mem::TCP_MEM.sockets() == sockets,
            "connections that are gone are still counted",
        )
    })())
}
kernel_test_in!("net/tcp/robust", smoke_tcp_close_past_max_orphans_resets);
