// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Connection tracking and the filter, driven through the registered hooks.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};
use narf_lib::sysctl::conntrack as sysctl;

use super::conntrack::{self, Conntrack, CtState, TcpCtState};
use super::filter::{nf_table_add_in, nf_table_set_policy_in};
use super::rules::Match;
use super::{namespace, HookPoint, PktCtx, Tuple, Verdict};

const LOCAL: [u8; 4] = [10, 99, 0, 1];
const REMOTE: [u8; 4] = [10, 99, 0, 2];
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const ACK: u8 = 0x10;

/// The default hooks over a namespace of the test's own.
struct Ns(u64);

impl Ns {
    fn new(id: u64) -> Self {
        super::__reset_all_for_test();
        super::filter::init_all_default_hooks();
        namespace::remove(id);
        Self(id)
    }

    fn rule(&self, m: Match, verdict: Verdict) {
        nf_table_add_in(self.0, "filter", "input", m, verdict);
    }

    fn at(&self, hook: HookPoint, packet: &[u8]) -> Verdict {
        let mut packet = packet.to_vec();
        let mut ctx = PktCtx::new_ipv4(hook, "", "", &mut packet).with_net_ns(self.0);
        super::nf_dispatch(&mut ctx)
    }

    /// The verdict on a packet that arrives for this host.
    fn receive(&self, packet: &[u8]) -> Verdict {
        match self.at(HookPoint::PreRouting, packet) {
            Verdict::Accept => self.at(HookPoint::LocalIn, packet),
            verdict => verdict,
        }
    }

    /// The verdict on a packet this host sends.
    fn transmit(&self, packet: &[u8]) -> Verdict {
        match self.at(HookPoint::LocalOut, packet) {
            Verdict::Accept => self.at(HookPoint::PostRouting, packet),
            verdict => verdict,
        }
    }

    /// Flows tracked.
    fn flows(&self) -> usize {
        namespace::lookup(self.0).map_or(0, |ns| ns.conntrack.len())
    }
}

impl Drop for Ns {
    fn drop(&mut self) {
        namespace::remove(self.0);
        super::__reset_all_for_test();
    }
}

fn ipv4(proto: u8, src: [u8; 4], dst: [u8; 4], l4: &[u8]) -> Vec<u8> {
    let mut packet = alloc::vec![0u8; 20];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(20 + l4.len() as u16).to_be_bytes());
    packet[8] = 64;
    packet[9] = proto;
    packet[12..16].copy_from_slice(&src);
    packet[16..20].copy_from_slice(&dst);
    packet.extend_from_slice(l4);
    packet
}

fn tcp(src: ([u8; 4], u16), dst: ([u8; 4], u16), flags: u8) -> Vec<u8> {
    let mut l4 = [0u8; 20];
    l4[..2].copy_from_slice(&src.1.to_be_bytes());
    l4[2..4].copy_from_slice(&dst.1.to_be_bytes());
    l4[12] = 0x50;
    l4[13] = flags;
    ipv4(6, src.0, dst.0, &l4)
}

fn icmp(src: [u8; 4], dst: [u8; 4], kind: u8, id: u16, data: &[u8]) -> Vec<u8> {
    let mut l4 = alloc::vec![kind, 0, 0, 0];
    l4.extend_from_slice(&id.to_be_bytes());
    l4.extend_from_slice(&[0, 0]);
    l4.extend_from_slice(data);
    ipv4(1, src, dst, &l4)
}

fn ct_state(state: CtState) -> Match {
    Match {
        ct_state: Some(state),
        ..Match::any()
    }
}

fn udp_tuple(n: u16) -> Tuple {
    Tuple {
        src_ip: REMOTE,
        dst_ip: LOCAL,
        src_port: n,
        dst_port: 53,
        proto: 17,
    }
}

/// `early_drop`: room for a new flow comes from flows that were never
/// answered or have expired; an assured one is never given up, and with none
/// to give up the new flow is refused.
fn ct_full_table_keeps_assured_flows() -> TestResult {
    let established = |table: &Conntrack, port: u16| {
        let tuple = Tuple {
            src_ip: REMOTE,
            dst_ip: LOCAL,
            src_port: port,
            dst_port: 80,
            proto: 6,
        };
        if let Some(entry) = table.insert_new(tuple, 0) {
            conntrack::tcp_advance(&entry, SYN, false, 1);
            conntrack::tcp_advance(&entry, SYN | ACK, true, 2);
            conntrack::tcp_advance(&entry, ACK, false, 3);
        }
        tuple
    };
    let table = Conntrack::new(16);
    let kept = established(&table, 1);
    for n in 0..200 {
        kt_assert!(table.insert_new(udp_tuple(n), 10 + u64::from(n)).is_some());
        kt_assert!(table.len() <= 16);
    }
    kt_assert!(table.lookup(&kept).is_some_and(|e| e.lock().assured));

    let table = Conntrack::new(4);
    for port in 1..=4 {
        established(&table, port);
    }
    kt_assert!(table.insert_new(udp_tuple(1), 10).is_none());
    kt_assert_eq!(table.len(), 4);
    // The first flow to end makes room.
    let ended = Tuple {
        src_port: 1,
        ..kept
    };
    if let Some(entry) = table.lookup(&ended) {
        conntrack::tcp_advance(&entry, RST, true, 4);
    }
    let later = sysctl::timeout_ns(&sysctl::TCP_SYN_SENT);
    kt_assert!(table.insert_new(udp_tuple(1), later).is_some());
    kt_assert_eq!(table.len(), 4);
    kt_assert!(table.lookup(&ended).is_none());
    TestResult::Pass
}
kernel_test_in!("net/netfilter/conntrack", ct_full_table_keeps_assured_flows);

/// Expired entries go as new flows come, with the table far from full.
fn ct_expired_flows_go_as_new_ones_come() -> TestResult {
    let table = Conntrack::new(4096);
    for n in 0..256 {
        let _ = table.insert_new(udp_tuple(n), 0);
    }
    let later = sysctl::timeout_ns(&sysctl::UDP) + 1;
    for n in 0..64 {
        let _ = table.insert_new(udp_tuple(1000 + n), later);
    }
    kt_assert_eq!(table.len(), 64);
    TestResult::Pass
}
kernel_test_in!(
    "net/netfilter/conntrack",
    ct_expired_flows_go_as_new_ones_come
);

/// `nf_conntrack_net::count` counts IPv4 and IPv6 flows together, and room
/// for one comes from either (`early_drop`).
fn ct_tables_share_the_maximum() -> TestResult {
    let (ipv4, ipv6) = conntrack::tables(4);
    for n in 1..=4u8 {
        let tuple = Tuple {
            src_ip: [n; 16],
            dst_ip: [9; 16],
            src_port: 1,
            dst_port: 53,
            proto: 17,
        };
        kt_assert!(ipv6.insert_new(tuple, u64::from(n)).is_some());
    }
    kt_assert!(ipv4.insert_new(udp_tuple(1), 10).is_none());
    kt_assert!(!ipv4.make_room(10));
    // The first packet of a flow asks both, also one with a new address.
    let room = |now| ipv6.make_room(now);
    kt_assert!(ipv4.insert_with_room(udp_tuple(1), 10, &room).is_some());
    kt_assert!(ipv4.insert_new(udp_tuple(2), 10).is_some());
    kt_assert_eq!((ipv4.len(), ipv6.len()), (1, 3));
    ipv6.clear();
    for n in 3..=5 {
        kt_assert!(ipv4.insert_new(udp_tuple(n), 11).is_some());
    }
    kt_assert_eq!(ipv4.len(), 4);
    TestResult::Pass
}
kernel_test_in!("net/netfilter/conntrack", ct_tables_share_the_maximum);

/// `nf_conntrack_init_start`.
fn ct_table_is_sized_by_ram() -> TestResult {
    const MIB: u64 = 1 << 20;
    for (ram, max) in [
        (64 * MIB, 1024),
        (512 * MIB, 4096),
        (2048 * MIB, 65_536),
        (16384 * MIB, 262_144),
    ] {
        kt_assert_eq!(conntrack::max_for_ram(ram), max);
    }
    TestResult::Pass
}
kernel_test_in!("net/netfilter/conntrack", ct_table_is_sized_by_ram);

/// A sysctl with another value until dropped.
struct Changed(&'static AtomicU32, u32);

impl Changed {
    fn to(key: &'static AtomicU32, value: u32) -> Self {
        Self(key, key.swap(value, Ordering::Relaxed))
    }
}

impl Drop for Changed {
    fn drop(&mut self) {
        self.0.store(self.1, Ordering::Relaxed);
    }
}

/// `nf_conntrack_max`, the timeouts and `nf_conntrack_tcp_loose` are obeyed
/// as they are written.
fn ct_obeys_its_sysctls() -> TestResult {
    const SECOND: u64 = 1_000_000_000;
    let table = Conntrack::new(0);
    let _udp = Changed::to(&sysctl::UDP, 5);
    let _ = table.insert_new(udp_tuple(1), 0);
    let _ = table.insert_new(udp_tuple(2), 4 * SECOND);
    kt_assert_eq!(table.len(), 2);
    let _ = table.insert_new(udp_tuple(3), 6 * SECOND);
    kt_assert_eq!(table.len(), 2);
    kt_assert!(table.lookup(&udp_tuple(1)).is_none());

    let _max = Changed::to(&sysctl::MAX, 3);
    for n in 4..20 {
        let _ = table.insert_new(udp_tuple(n), 6 * SECOND);
        kt_assert!(table.len() <= 3);
    }

    let ns = Ns::new(0x7566_7804);
    ns.rule(ct_state(CtState::Invalid), Verdict::Drop);
    let ack = tcp((REMOTE, 1), (LOCAL, 80), ACK);
    {
        let _loose = Changed::to(&sysctl::TCP_LOOSE, 0);
        kt_assert_eq!(ns.receive(&ack), Verdict::Drop);
    }
    kt_assert_eq!(conntrack::count_in(ns.0), 0);
    kt_assert_eq!(ns.receive(&ack), Verdict::Accept);
    kt_assert_eq!(conntrack::count_in(ns.0), 1);
    TestResult::Pass
}
kernel_test_in!("net/netfilter/conntrack", ct_obeys_its_sysctls);

/// `tcp_conntracks`: the states of a connection from its first packet to its
/// last, each with the timeout of its own.
fn ct_follows_a_connection_to_its_end() -> TestResult {
    const FIN: u8 = 0x01;
    let table = Conntrack::new(4);
    let tuple = Tuple {
        proto: 6,
        ..udp_tuple(1)
    };
    let Some(entry) = table.insert_new(tuple, 0) else {
        return TestResult::Fail("no entry");
    };
    for (flags, is_reply, state, timeout) in [
        (SYN, false, TcpCtState::SynSent, &sysctl::TCP_SYN_SENT),
        (SYN | ACK, true, TcpCtState::SynRecv, &sysctl::TCP_SYN_RECV),
        (
            ACK,
            false,
            TcpCtState::Established,
            &sysctl::TCP_ESTABLISHED,
        ),
        (FIN | ACK, false, TcpCtState::FinWait, &sysctl::TCP_FIN_WAIT),
        (ACK, true, TcpCtState::CloseWait, &sysctl::TCP_CLOSE_WAIT),
        (FIN | ACK, true, TcpCtState::LastAck, &sysctl::TCP_LAST_ACK),
        (ACK, false, TcpCtState::TimeWait, &sysctl::TCP_TIME_WAIT),
        (RST, true, TcpCtState::Close, &sysctl::TCP_CLOSE),
    ] {
        conntrack::tcp_advance(&entry, flags, is_reply, 7);
        let entry = entry.lock();
        kt_assert_eq!(entry.tcp_state, Some(state));
        kt_assert_eq!(entry.expires_at_ns, 7 + sysctl::timeout_ns(timeout));
    }
    TestResult::Pass
}
kernel_test_in!(
    "net/netfilter/conntrack",
    ct_follows_a_connection_to_its_end
);

/// Flows are tracked when a rule reads their state, and then only those
/// whose packets the filters let through.
fn ct_tracks_only_what_is_used_and_accepted() -> TestResult {
    let ns = Ns::new(0x7566_7801);
    let blocked = [10, 99, 0, 66];
    let blocked_rule = Match::from_src_ip(blocked);
    for port in 1..20 {
        kt_assert_eq!(
            ns.receive(&tcp((REMOTE, port), (LOCAL, 80), SYN)),
            Verdict::Accept
        );
    }
    ns.rule(blocked_rule, Verdict::Drop);
    let _ = ns.receive(&tcp((REMOTE, 1), (LOCAL, 80), SYN));
    kt_assert_eq!(ns.flows(), 0);

    ns.rule(ct_state(CtState::Invalid), Verdict::Drop);
    for port in 1..20 {
        kt_assert_eq!(
            ns.receive(&tcp((blocked, port), (LOCAL, 80), SYN)),
            Verdict::Drop
        );
        // Nothing these could belong to.
        kt_assert_eq!(
            ns.receive(&tcp((REMOTE, port), (LOCAL, 80), RST)),
            Verdict::Drop
        );
        kt_assert_eq!(
            ns.receive(&tcp((REMOTE, port), (LOCAL, 80), SYN | ACK)),
            Verdict::Drop
        );
    }
    kt_assert_eq!(ns.flows(), 0);
    kt_assert_eq!(
        ns.receive(&tcp((REMOTE, 1), (LOCAL, 80), SYN)),
        Verdict::Accept
    );
    kt_assert_eq!(ns.flows(), 1);
    TestResult::Pass
}
kernel_test_in!(
    "net/netfilter/conntrack",
    ct_tracks_only_what_is_used_and_accepted
);

/// The usual host firewall: `ct state established,related accept` and
/// `policy drop` on input. The answers to what the host sent come in, and
/// nothing else does.
fn ct_state_firewall_admits_answers_only() -> TestResult {
    let ns = Ns::new(0x7566_7802);
    ns.rule(ct_state(CtState::Established), Verdict::Accept);
    ns.rule(ct_state(CtState::Related), Verdict::Accept);
    nf_table_set_policy_in(ns.0, "filter", "input", Verdict::Drop);
    let (us, server) = ((LOCAL, 40_000), (REMOTE, 80));

    kt_assert_eq!(ns.receive(&tcp(server, us, SYN)), Verdict::Drop);
    kt_assert_eq!(ns.receive(&tcp(server, us, SYN | ACK)), Verdict::Drop);
    let syn = tcp(us, server, SYN);
    kt_assert_eq!(ns.transmit(&syn), Verdict::Accept);
    kt_assert_eq!(ns.receive(&tcp(server, us, SYN | ACK)), Verdict::Accept);
    kt_assert_eq!(ns.transmit(&tcp(us, server, ACK)), Verdict::Accept);
    kt_assert_eq!(ns.receive(&tcp(server, us, ACK)), Verdict::Accept);
    // An error about our packet, and one about a packet never sent.
    let unreachable = icmp(REMOTE, LOCAL, 3, 0, &syn);
    kt_assert_eq!(ns.receive(&unreachable), Verdict::Accept);
    let other = tcp((LOCAL, 40_001), server, SYN);
    kt_assert_eq!(
        ns.receive(&icmp(REMOTE, LOCAL, 3, 0, &other)),
        Verdict::Drop
    );
    // An error goes to the sender of the packet it quotes.
    kt_assert_eq!(
        ns.receive(&icmp(REMOTE, [10, 99, 0, 3], 3, 0, &syn)),
        Verdict::Drop
    );
    // The connection ends; its ports are no way in afterwards.
    kt_assert_eq!(ns.receive(&tcp(server, us, RST | ACK)), Verdict::Accept);
    kt_assert_eq!(ns.receive(&tcp(server, us, SYN)), Verdict::Drop);

    let pong = icmp(REMOTE, LOCAL, 0, 7, &[]);
    kt_assert_eq!(ns.receive(&pong), Verdict::Drop);
    kt_assert_eq!(
        ns.transmit(&icmp(LOCAL, REMOTE, 8, 7, &[])),
        Verdict::Accept
    );
    kt_assert_eq!(ns.receive(&pong), Verdict::Accept);

    // Cut short before its ports, a packet still meets the policy.
    kt_assert_eq!(ns.receive(&ipv4(17, REMOTE, LOCAL, &[0, 1])), Verdict::Drop);
    TestResult::Pass
}
kernel_test_in!(
    "net/netfilter/conntrack",
    ct_state_firewall_admits_answers_only
);

/// `udp_send_skb` over `lo`: a datagram from the host to itself meets the
/// hooks on its way out, where a drop is the sender's error, and on its way
/// in, where it is not.
fn local_udp_meets_the_hooks() -> TestResult {
    use crate::netlink_nft_tests::drop_all;
    use crate::udp_sock::{udp_passes_loopback, UdpError};

    const LOOPBACK: [u8; 4] = [127, 0, 0, 1];
    let expected = [
        (None, Ok(true)),
        (Some(0), Ok(false)),
        (Some(1), Ok(false)),
        (Some(2), Ok(true)),
        (Some(3), Err(UdpError::NotPermitted)),
        (Some(4), Err(UdpError::NotPermitted)),
    ];
    for (hook, seen) in expected {
        let ns = Ns::new(0x7566_7806);
        if let Some(hook) = hook {
            // NFPROTO_IPV4.
            kt_assert!(drop_all(ns.0, 2, hook));
        }
        kt_assert_eq!(
            udp_passes_loopback(ns.0, LOOPBACK, LOOPBACK, 1, 2, 64, 0, b"x"),
            seen
        );
    }
    TestResult::Pass
}
kernel_test_in!("net/netfilter", local_udp_meets_the_hooks);
