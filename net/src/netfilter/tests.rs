// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Connection tracking and the filter, driven through the registered hooks.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};
use narf_lib::sysctl::conntrack as sysctl;

use super::conntrack::tcp::{self, Segment, TcpTrack};
use super::conntrack::{self, Conntrack, CtState};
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

    /// The verdict on `packet` at both of `hooks`, one after the other.
    fn at(&self, hooks: [HookPoint; 2], iface_out: &str, packet: &[u8]) -> Verdict {
        let mut packet = packet.to_vec();
        let mut ct = None;
        for hook in hooks {
            let mut ctx = PktCtx::new_ipv4(hook, "", iface_out, &mut packet)
                .with_net_ns(self.0)
                .with_conntrack(ct);
            let verdict = super::nf_dispatch(&mut ctx);
            if verdict != Verdict::Accept {
                return verdict;
            }
            ct = ctx.ct;
        }
        Verdict::Accept
    }

    /// The verdict on a packet that arrives for this host.
    fn receive(&self, packet: &[u8]) -> Verdict {
        self.at([HookPoint::PreRouting, HookPoint::LocalIn], "", packet)
    }

    /// The verdict on a packet this host sends.
    fn transmit(&self, packet: &[u8]) -> Verdict {
        self.at([HookPoint::LocalOut, HookPoint::PostRouting], "", packet)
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

/// A segment of a connection both sides of which count from 0, and in which
/// nothing but the SYNs was sent before.
fn tcp(src: ([u8; 4], u16), dst: ([u8; 4], u16), flags: u8) -> Vec<u8> {
    let mut l4 = [0u8; 20];
    l4[7] = u8::from(flags & SYN == 0);
    l4[11] = u8::from(flags & ACK != 0);
    l4[14] = 4;
    l4[..2].copy_from_slice(&src.1.to_be_bytes());
    l4[2..4].copy_from_slice(&dst.1.to_be_bytes());
    l4[12] = 0x50;
    l4[13] = flags;
    let sum = crate::pkt_tcp::ipv4_pseudo_checksum(src.0, dst.0, &l4);
    l4[16..18].copy_from_slice(&sum.to_be_bytes());
    ipv4(6, src.0, dst.0, &l4)
}

fn icmp(src: [u8; 4], dst: [u8; 4], kind: u8, id: u16, data: &[u8]) -> Vec<u8> {
    let mut l4 = alloc::vec![kind, 0, 0, 0];
    l4.extend_from_slice(&id.to_be_bytes());
    l4.extend_from_slice(&[0, 0]);
    l4.extend_from_slice(data);
    let sum = crate::pkt::ip_checksum(&l4);
    l4[2..4].copy_from_slice(&sum.to_be_bytes());
    ipv4(1, src, dst, &l4)
}

/// A UDP datagram of `data`, or of a wrong checksum.
fn udp(src: ([u8; 4], u16), dst: ([u8; 4], u16), data: &[u8], good: bool) -> Vec<u8> {
    let mut l4 = Vec::new();
    l4.extend_from_slice(&src.1.to_be_bytes());
    l4.extend_from_slice(&dst.1.to_be_bytes());
    l4.extend_from_slice(&(8 + data.len() as u16).to_be_bytes());
    l4.extend_from_slice(&[0, 0]);
    l4.extend_from_slice(data);
    let sum = crate::pkt_tcp::ipv4_pseudo_checksum_proto(src.0, dst.0, 17, &l4);
    let sum = if good { sum } else { sum ^ 0x0101 };
    l4[6..8].copy_from_slice(&sum.to_be_bytes());
    ipv4(17, src.0, dst.0, &l4)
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
    let note = |table: &Conntrack, tuple: &Tuple, flags: u8, reply: bool, now: u64| {
        let packet = tcp((REMOTE, tuple.src_port), (LOCAL, 80), flags);
        let (Some(flow), Some(segment)) = (table.lookup(tuple), Segment::parse(&packet[20..]))
        else {
            return;
        };
        let mut flow = flow.lock();
        if flow.tcp.is_none() {
            flow.tcp = TcpTrack::new(&segment, true);
        }
        let _ = tcp::packet(&mut flow, &segment, reply, &sysctl::INITIAL, now);
        flow.seen_reply |= reply;
    };
    let established = |table: &Conntrack, port: u16| {
        let tuple = Tuple {
            src_ip: REMOTE,
            dst_ip: LOCAL,
            src_port: port,
            dst_port: 80,
            proto: 6,
        };
        let _ = table.insert_new(tuple, 0);
        note(table, &tuple, SYN, false, 1);
        note(table, &tuple, SYN | ACK, true, 2);
        note(table, &tuple, ACK, false, 3);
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
    note(&table, &ended, RST, true, 4);
    kt_assert!(table.insert_new(udp_tuple(1), 5).is_some());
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
    let later = sysctl::timeout_ns(&sysctl::INITIAL.udp) + 1;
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
    let (ipv4, ipv6) = conntrack::tables(0, 4);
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
pub(super) struct Changed<'a>(&'a AtomicU32, u32);

impl<'a> Changed<'a> {
    pub(super) fn to(key: &'a AtomicU32, value: u32) -> Self {
        Self(key, key.swap(value, Ordering::Relaxed))
    }
}

impl Drop for Changed<'_> {
    fn drop(&mut self) {
        self.0.store(self.1, Ordering::Relaxed);
    }
}

/// `nf_conntrack_max`, the timeouts and `nf_conntrack_tcp_loose` are obeyed
/// as they are written, the last two in their namespace.
fn ct_obeys_its_sysctls() -> TestResult {
    const SECOND: u64 = 1_000_000_000;
    let table = Conntrack::new(0);
    let _udp = Changed::to(&sysctl::INITIAL.udp, 5);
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
    let own = sysctl::of(ns.0);
    {
        let _loose = Changed::to(&own.tcp_loose, 0);
        kt_assert_eq!(ns.receive(&ack), Verdict::Drop);
    }
    kt_assert_eq!(conntrack::count_in(ns.0), 0);
    kt_assert_eq!(ns.receive(&ack), Verdict::Accept);
    kt_assert_eq!(conntrack::count_in(ns.0), 1);
    TestResult::Pass
}
kernel_test_in!("net/netfilter/conntrack", ct_obeys_its_sysctls);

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

/// `tcp_error`, `udp_error`, `nf_conntrack_icmpv4_error`: a received packet
/// whose transport header is no good is invalid. Its checksum counts unless
/// `nf_conntrack_checksum` is off, and only on the way in.
fn ct_malformed_packets_are_invalid() -> TestResult {
    let ns = Ns::new(0x7566_7805);
    ns.rule(ct_state(CtState::Invalid), Verdict::Drop);
    let (us, them) = ((LOCAL, 53), (REMOTE, 5353));
    let wrong = udp(them, us, b"question", false);
    kt_assert_eq!(ns.receive(&wrong), Verdict::Drop);
    let own = sysctl::of(ns.0);
    {
        let _checksum = Changed::to(&own.checksum, 0);
        kt_assert_eq!(ns.receive(&wrong), Verdict::Accept);
    }
    kt_assert_eq!(ns.receive(&wrong), Verdict::Drop);
    let good = udp(them, us, b"question", true);
    kt_assert_eq!(ns.receive(&good), Verdict::Accept);
    // Padding of the link is not the datagram's.
    let mut padded = good.clone();
    padded.extend_from_slice(&[0xAA; 7]);
    kt_assert_eq!(ns.receive(&padded), Verdict::Accept);
    // Longer than the packet that it is in.
    let mut long = good;
    long[25] += 1;
    let _checksum = Changed::to(&own.checksum, 0);
    kt_assert_eq!(ns.receive(&long), Verdict::Drop);

    // SYN with FIN, no flag at all, and a header longer than the segment.
    let server = (LOCAL, 80);
    kt_assert_eq!(
        ns.receive(&tcp((REMOTE, 1), server, SYN | 1)),
        Verdict::Drop
    );
    kt_assert_eq!(ns.receive(&tcp((REMOTE, 2), server, 0)), Verdict::Drop);
    let mut cut = tcp((REMOTE, 3), server, SYN);
    cut[32] = 0x60;
    kt_assert_eq!(ns.receive(&cut), Verdict::Drop);
    kt_assert_eq!(ns.receive(&tcp((REMOTE, 3), server, SYN)), Verdict::Accept);
    // An ICMP type that there is not.
    kt_assert_eq!(ns.receive(&icmp(REMOTE, LOCAL, 19, 1, &[])), Verdict::Drop);
    kt_assert_eq!(ns.receive(&icmp(REMOTE, LOCAL, 8, 1, &[])), Verdict::Accept);
    TestResult::Pass
}
kernel_test_in!("net/netfilter/conntrack", ct_malformed_packets_are_invalid);

/// `init_conntrack`: with no room for its flow, a packet is dropped where it is
/// tracked, ahead of the filters. Those of known flows pass.
fn ct_full_table_drops_before_the_filters() -> TestResult {
    let ns = Ns::new(0x7566_780C);
    ns.rule(ct_state(CtState::Invalid), Verdict::Drop);
    let _max = Changed::to(&sysctl::MAX, 1);
    let (us, them) = ((LOCAL, 22), (REMOTE, 4000));
    kt_assert_eq!(ns.receive(&tcp(them, us, SYN)), Verdict::Accept);
    kt_assert_eq!(ns.transmit(&tcp(us, them, SYN | ACK)), Verdict::Accept);
    kt_assert_eq!(ns.receive(&tcp(them, us, ACK)), Verdict::Accept);
    let mut syn = tcp((REMOTE, 4001), us, SYN);
    let mut ctx = PktCtx::new_ipv4(HookPoint::PreRouting, "", "", &mut syn).with_net_ns(ns.0);
    kt_assert_eq!(super::nf_dispatch(&mut ctx), Verdict::Drop);
    kt_assert_eq!(ns.receive(&tcp(them, us, ACK)), Verdict::Accept);
    kt_assert_eq!(ns.flows(), 1);
    TestResult::Pass
}
kernel_test_in!(
    "net/netfilter/conntrack",
    ct_full_table_drops_before_the_filters
);

/// `nf_ct_resolve_clash`: packets on their way at once that begin one UDP flow
/// all pass, from either side. Of two that were translated in different ways,
/// each gets its answer. A TCP connection begins once.
fn ct_first_packets_at_once_share_a_flow() -> TestResult {
    let ns = Ns::new(0x7566_780D);
    ns.rule(ct_state(CtState::Invalid), Verdict::Drop);
    let tracked = |packet: &[u8]| {
        let mut packet = packet.to_vec();
        let mut ctx =
            PktCtx::new_ipv4(HookPoint::PreRouting, "", "", &mut packet).with_net_ns(ns.0);
        let _ = super::nf_dispatch(&mut ctx);
        ctx.ct.take()
    };
    let arrives = |packet: &[u8], ct: Option<conntrack::CtRef>| {
        let mut packet = packet.to_vec();
        let mut ctx = PktCtx::new_ipv4(HookPoint::LocalIn, "", "", &mut packet)
            .with_net_ns(ns.0)
            .with_conntrack(ct);
        super::nf_dispatch(&mut ctx)
    };
    let (us, them) = ((LOCAL, 53), (REMOTE, 5000));
    let query = udp(them, us, b"?", true);
    let own = udp(us, them, b"!", true);
    let first = tracked(&query);
    let again = tracked(&query);
    let translated = tracked(&query);
    let like_that = tracked(&query);
    let reverse = tracked(&own);
    kt_assert_eq!(arrives(&query, first), Verdict::Accept);
    kt_assert_eq!(arrives(&query, again), Verdict::Accept);
    kt_assert_eq!(arrives(&own, reverse), Verdict::Accept);
    kt_assert_eq!(ns.flows(), 1);

    for ct in [&translated, &like_that] {
        let Some(ct) = ct else {
            return TestResult::Fail("the packet has no flow");
        };
        let (_, mut reply) = ct.tuples();
        reply.dst_port = 6000;
        ct.set_reply(reply);
    }
    kt_assert_eq!(arrives(&query, translated), Verdict::Accept);
    kt_assert_eq!(arrives(&query, like_that), Verdict::Accept);
    kt_assert_eq!(ns.flows(), 2);
    kt_assert_eq!(conntrack::snapshot_in(ns.0).len(), 1);
    // The answer to it is its last packet.
    let answer = tracked(&udp(us, (REMOTE, 6000), b"!", true));
    kt_assert_eq!(answer.map(|ct| ct.state()), Some(CtState::Established));
    kt_assert_eq!(ns.flows(), 1);

    let syn = tcp(them, (LOCAL, 80), SYN);
    let (first, again) = (tracked(&syn), tracked(&syn));
    kt_assert_eq!(arrives(&syn, first), Verdict::Accept);
    kt_assert_eq!(arrives(&syn, again), Verdict::Drop);
    TestResult::Pass
}
kernel_test_in!(
    "net/netfilter/conntrack",
    ct_first_packets_at_once_share_a_flow
);

/// `nf_conntrack_udp_packet`: a UDP flow is a stream, with the longer timeout
/// and never given up, once it goes on for two seconds after an answer.
fn ct_udp_becomes_a_stream() -> TestResult {
    const SECOND: u64 = 1_000_000_000;
    let table = Conntrack::new(4);
    let Some(flow) = table.insert_new(udp_tuple(1), 0) else {
        return TestResult::Fail("no entry");
    };
    let mut flow = flow.lock();
    let idle = |timeout: &AtomicU32| sysctl::timeout_ns(timeout);
    let own = &sysctl::INITIAL;
    flow.udp_packet(own, 9 * SECOND);
    kt_assert_eq!(flow.expires_at_ns, 9 * SECOND + idle(&own.udp));
    kt_assert!(!flow.assured);
    flow.seen_reply = true;
    flow.udp_packet(own, SECOND);
    kt_assert_eq!(flow.expires_at_ns, SECOND + idle(&own.udp));
    kt_assert!(!flow.assured);
    flow.udp_packet(own, 3 * SECOND);
    kt_assert_eq!(flow.expires_at_ns, 3 * SECOND + idle(&own.udp_stream));
    kt_assert!(flow.assured);
    TestResult::Pass
}
kernel_test_in!("net/netfilter/conntrack", ct_udp_becomes_a_stream);

/// `nf_ct_tcp_fixup`: a connection that went on while no rule needed tracking is
/// not held against the windows from before that.
fn ct_connections_outlast_a_rest() -> TestResult {
    let ns = Ns::new(0x7566_7808);
    let invalid = || ct_state(CtState::Invalid);
    ns.rule(invalid(), Verdict::Drop);
    let (us, them) = ((LOCAL, 22), (REMOTE, 4000));
    kt_assert_eq!(ns.receive(&tcp(them, us, SYN)), Verdict::Accept);
    kt_assert_eq!(ns.transmit(&tcp(us, them, SYN | ACK)), Verdict::Accept);
    let ack = tcp(them, us, ACK);
    kt_assert_eq!(ns.receive(&ack), Verdict::Accept);
    // 2^30 further on.
    let mut later = ack.clone();
    later[24] = 0x40;
    later[36..38].fill(0);
    let sum = crate::pkt_tcp::ipv4_pseudo_checksum(them.0, us.0, &later[20..]);
    later[36..38].copy_from_slice(&sum.to_be_bytes());
    kt_assert_eq!(ns.receive(&later), Verdict::Drop);
    let Some(state) = namespace::lookup(ns.0) else {
        return TestResult::Fail("the namespace has no state");
    };
    state.filter.clear();
    kt_assert_eq!(ns.receive(&ack), Verdict::Accept);
    ns.rule(invalid(), Verdict::Drop);
    kt_assert_eq!(ns.receive(&later), Verdict::Accept);
    // And from there the windows count again.
    let mut stray = later;
    stray[24] = 0x70;
    stray[36..38].fill(0);
    let sum = crate::pkt_tcp::ipv4_pseudo_checksum(them.0, us.0, &stray[20..]);
    stray[36..38].copy_from_slice(&sum.to_be_bytes());
    kt_assert_eq!(ns.receive(&stray), Verdict::Drop);
    TestResult::Pass
}
kernel_test_in!("net/netfilter/conntrack", ct_connections_outlast_a_rest);

/// `loopback_xmit` hands on the skb with its flow, so what comes in on
/// loopback is not tracked a second time.
fn ct_loopback_packets_keep_their_flow() -> TestResult {
    let ns = Ns::new(0x7566_7806);
    ns.rule(ct_state(CtState::Invalid), Verdict::Drop);
    let hooks = [HookPoint::LocalOut, HookPoint::PostRouting];
    let syn = tcp((LOCAL, 4000), (LOCAL, 80), SYN);
    kt_assert_eq!(ns.at(hooks, "lo", &syn), Verdict::Accept);
    let answer = tcp((LOCAL, 80), (LOCAL, 4000), SYN | ACK);
    kt_assert_eq!(ns.at(hooks, "lo", &answer), Verdict::Accept);
    let state = |packet: &[u8]| conntrack::looped(ns.0, packet).map(|ct| ct.state());
    kt_assert_eq!(state(&answer), Some(CtState::Established));
    kt_assert_eq!(state(&syn), Some(CtState::New));
    // Each arrives once.
    kt_assert_eq!(state(&syn), None);
    // One that leaves another way does not come back.
    kt_assert_eq!(ns.transmit(&syn), Verdict::Accept);
    kt_assert_eq!(state(&syn), None);
    TestResult::Pass
}
kernel_test_in!(
    "net/netfilter/conntrack",
    ct_loopback_packets_keep_their_flow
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
    // With the ports of the connection but not in its window: at a sequence
    // number far off, and the right one with an ACK of what was never sent.
    for at in [4, 8] {
        let mut stray = tcp(server, us, ACK);
        stray[20 + at] = 0x40;
        stray[36..38].fill(0);
        let sum = crate::pkt_tcp::ipv4_pseudo_checksum(server.0, us.0, &stray[20..]);
        stray[36..38].copy_from_slice(&sum.to_be_bytes());
        kt_assert_eq!(ns.receive(&stray), Verdict::Drop);
    }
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

/// IPv6 connections are held to the same: windows, checksums on the way in, the
/// flow that a packet keeps through loopback, and the namespace's own timeouts.
fn ct_tracks_ipv6_as_ipv4() -> TestResult {
    use crate::pkt_ipv6::pseudo_checksum;

    const US: [u8; 16] = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    const THEM: [u8; 16] = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    let ipv6 = |proto: u8, src: [u8; 16], dst: [u8; 16], l4: &[u8]| {
        let mut packet = alloc::vec![0u8; 40];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&(l4.len() as u16).to_be_bytes());
        (packet[6], packet[7]) = (proto, 64);
        packet[8..24].copy_from_slice(&src);
        packet[24..40].copy_from_slice(&dst);
        packet.extend_from_slice(l4);
        // Behind the port numbers of TCP, and in ICMPv6 behind type and code.
        let at = 40 + if proto == 6 { 16 } else { 2 };
        packet[at..at + 2].fill(0);
        let sum = pseudo_checksum(src, dst, proto, &packet[40..]);
        packet[at..at + 2].copy_from_slice(&sum.to_be_bytes());
        packet
    };
    let segment = |back: bool, seq: u32, flags: u8| {
        let (from, to) = if back { (80, 4000) } else { (4000, 80) };
        let mut l4 = tcp((LOCAL, from), (REMOTE, to), flags)[20..].to_vec();
        l4[4..8].copy_from_slice(&seq.to_be_bytes());
        let (src, dst) = if back { (THEM, US) } else { (US, THEM) };
        ipv6(6, src, dst, &l4)
    };

    let ns = Ns::new(0x7566_7811);
    kt_assert!(crate::netlink_nft_tests::read_state(ns.0));
    let own = sysctl::of(ns.0);
    let _icmpv6 = Changed::to(&own.icmpv6, 7);
    let track = |hook: HookPoint, iface: &str, packet: &[u8]| {
        let mut ctx = PktCtx::new_ipv6_ref(hook, iface, "", packet).with_net_ns(ns.0);
        let _ = conntrack::conntrack_hook(&mut ctx);
        ctx.ct6.map(|ct| ct.state())
    };
    let (pre, out) = (HookPoint::PreRouting, HookPoint::LocalOut);
    kt_assert_eq!(track(out, "", &segment(false, 0, SYN)), Some(CtState::New));
    let mut damaged = segment(true, 0, SYN | ACK);
    damaged[56] ^= 1;
    kt_assert_eq!(track(pre, "eth0", &damaged), None);
    let answer = segment(true, 0, SYN | ACK);
    kt_assert_eq!(track(pre, "eth0", &answer), Some(CtState::Established));
    let ack = segment(false, 1, ACK);
    kt_assert_eq!(track(out, "", &ack), Some(CtState::Established));
    kt_assert_eq!(track(pre, "eth0", &segment(true, 1 << 30, ACK)), None);
    let flows = conntrack::snapshot6_in(ns.0);
    kt_assert_eq!(flows.len(), 1);
    kt_assert_eq!(flows[0].state, "ESTABLISHED");

    let ping = ipv6(58, US, THEM, &[128, 0, 0, 0, 0, 9, 0, 1]);
    kt_assert!(super::ipv6_passes(ns.0, &super::HOOKS_OUT, "", "lo", &ping));
    let looped = conntrack::looped6(ns.0, &ping).map(|ct| ct.state());
    kt_assert_eq!(looped, Some(CtState::New));
    kt_assert!(conntrack::looped6(ns.0, &ping).is_none());
    let flows = conntrack::snapshot6_in(ns.0);
    kt_assert_eq!(flows.len(), 2);
    kt_assert!(flows[1].timeout <= 7);
    kt_assert_eq!(flows[1].state, "");
    TestResult::Pass
}
kernel_test_in!("net/netfilter/conntrack", ct_tracks_ipv6_as_ipv4);

/// The answer to a masqueraded ping goes to the host that asked, with the ICMP
/// header as it was sent; and a packet that is no answer in a flow is not
/// translated back.
fn masquerade_restores_answers_only() -> TestResult {
    const SERVER: [u8; 4] = [198, 51, 100, 1];
    const PUBLIC: [u8; 4] = [203, 0, 113, 7];
    let ns = Ns::new(0x7566_7807);
    super::nat::nat_masquerade_add_in(ns.0, "wan", [10, 99, 0, 0], 24, PUBLIC);
    let through = |hook: HookPoint, out: &str, packet: &mut Vec<u8>| {
        let mut ctx = PktCtx::new_ipv4(hook, "", out, packet).with_net_ns(ns.0);
        super::nf_dispatch(&mut ctx) == Verdict::Accept
    };
    let send = |packet: &mut Vec<u8>| {
        let mut ctx = PktCtx::new_ipv4(HookPoint::PreRouting, "lan", "", packet).with_net_ns(ns.0);
        let accepted = super::nf_dispatch(&mut ctx) == Verdict::Accept;
        let ct = ctx.ct.take();
        let mut ctx = PktCtx::new_ipv4(HookPoint::PostRouting, "lan", "wan", packet)
            .with_net_ns(ns.0)
            .with_conntrack(ct);
        accepted && super::nf_dispatch(&mut ctx) == Verdict::Accept
    };
    let mut ping = icmp(REMOTE, SERVER, 8, 77, b"data");
    let sent = ping.clone();
    kt_assert!(send(&mut ping));
    kt_assert_eq!(&ping[12..16], &PUBLIC[..]);
    kt_assert_eq!(&ping[20..], &sent[20..]);
    let mut pong = icmp(SERVER, PUBLIC, 0, 77, b"data");
    kt_assert!(through(HookPoint::PreRouting, "", &mut pong));
    kt_assert_eq!(&pong[16..20], &REMOTE[..]);

    let mut query = udp((REMOTE, 5000), (SERVER, 53), b"?", true);
    kt_assert!(send(&mut query));
    let port = u16::from_be_bytes([query[20], query[21]]);
    let stranger = [198, 51, 100, 2];
    let mut other = udp((stranger, 53), (PUBLIC, port), b"!", true);
    kt_assert!(through(HookPoint::PreRouting, "", &mut other));
    kt_assert_eq!(&other[16..20], &PUBLIC[..]);
    let mut answer = udp((SERVER, 53), (PUBLIC, port), b"!", true);
    kt_assert!(through(HookPoint::PreRouting, "", &mut answer));
    kt_assert_eq!(&answer[16..20], &REMOTE[..]);
    kt_assert_eq!(&answer[22..24], &5000u16.to_be_bytes()[..]);
    TestResult::Pass
}
kernel_test_in!("net/netfilter/nat", masquerade_restores_answers_only);

/// What a packet that comes in from "lan" leaves to "wan" as.
fn masqueraded(ns: &Ns, packet: Vec<u8>) -> Option<Vec<u8>> {
    leaves_by(ns, "wan", packet)
}

/// What a packet that comes in from "lan" leaves to the device `out` as.
fn leaves_by(ns: &Ns, out: &str, mut packet: Vec<u8>) -> Option<Vec<u8>> {
    let ct = {
        let mut ctx =
            PktCtx::new_ipv4(HookPoint::PreRouting, "lan", "", &mut packet).with_net_ns(ns.0);
        if super::nf_dispatch(&mut ctx) != Verdict::Accept {
            return None;
        }
        ctx.ct
    };
    let accepted = {
        let mut ctx = PktCtx::new_ipv4(HookPoint::PostRouting, "lan", out, &mut packet)
            .with_net_ns(ns.0)
            .with_conntrack(ct);
        super::nf_dispatch(&mut ctx) == Verdict::Accept
    };
    accepted.then_some(packet)
}

/// `nf_nat_oif_changed`: a masqueraded flow ends when its route is by another device,
/// and the next packet begins one with the address of that.
fn masquerade_follows_the_route() -> TestResult {
    const SERVER: [u8; 4] = [198, 51, 100, 1];
    const PUBLIC: [u8; 4] = [203, 0, 113, 7];
    const SPARE: [u8; 4] = [192, 0, 2, 9];
    let ns = Ns::new(0x7566_780F);
    super::nat::nat_masquerade_add_in(ns.0, "wan", [10, 99, 0, 0], 24, PUBLIC);
    super::nat::nat_masquerade_add_in(ns.0, "spare", [10, 99, 0, 0], 24, SPARE);
    let source = |out: &str| {
        let query = udp((REMOTE, 5000), (SERVER, 53), b"?", true);
        leaves_by(&ns, out, query).map(|sent| [sent[12], sent[13], sent[14], sent[15]])
    };
    kt_assert_eq!(source("wan"), Some(PUBLIC));
    kt_assert_eq!(source("wan"), Some(PUBLIC));
    kt_assert_eq!(ns.flows(), 1);
    kt_assert_eq!(source("spare"), None);
    kt_assert_eq!(ns.flows(), 0);
    kt_assert_eq!(source("spare"), Some(SPARE));
    kt_assert_eq!(ns.flows(), 1);
    TestResult::Pass
}
kernel_test_in!("net/netfilter/nat", masquerade_follows_the_route);

/// `get_unique_tuple`: a masqueraded flow has its port, or ICMP identifier,
/// towards its peer for itself as long as it lasts, and no longer.
fn masquerade_port_ends_with_its_flow() -> TestResult {
    const SERVER: [u8; 4] = [198, 51, 100, 1];
    const PUBLIC: [u8; 4] = [203, 0, 113, 7];
    const NEIGHBOUR: [u8; 4] = [10, 99, 0, 3];
    let ns = Ns::new(0x7566_7809);
    super::nat::nat_masquerade_add_in(ns.0, "wan", [10, 99, 0, 0], 24, PUBLIC);
    let arrives = |packet: &mut Vec<u8>| {
        let mut ctx = PktCtx::new_ipv4(HookPoint::PreRouting, "wan", "", packet).with_net_ns(ns.0);
        super::nf_dispatch(&mut ctx) == Verdict::Accept
    };
    let port = |packet: Option<Vec<u8>>| {
        packet.map_or(0, |packet| u16::from_be_bytes([packet[20], packet[21]]))
    };
    let syn = |from: [u8; 4], to: [u8; 4]| masqueraded(&ns, tcp((from, 5000), (to, 80), SYN));
    kt_assert_eq!(port(syn(REMOTE, SERVER)), 5000);
    let other = port(syn(NEIGHBOUR, SERVER));
    kt_assert!(other >= 1024 && other != 5000);
    // To another server too, unless it is taken there, a sender leaves from the
    // same port. The answers of that one cannot be taken for the first's.
    kt_assert_eq!(port(syn(NEIGHBOUR, [198, 51, 100, 2])), other);
    kt_assert_eq!(port(syn(REMOTE, [198, 51, 100, 2])), 5000);
    kt_assert_eq!(ns.flows(), 4);
    // The server refuses the first connection, which ends it.
    let mut refusal = tcp((SERVER, 80), (PUBLIC, 5000), RST | ACK);
    kt_assert!(arrives(&mut refusal));
    kt_assert_eq!(&refusal[16..20], &REMOTE[..]);
    kt_assert_eq!(ns.flows(), 3);
    kt_assert_eq!(port(syn([10, 99, 0, 4], SERVER)), 5000);

    // Two hosts ping with one identifier.
    let ping = |from: [u8; 4]| masqueraded(&ns, icmp(from, SERVER, 8, 7, b"data"));
    let (Some(first), Some(second)) = (ping(REMOTE), ping(NEIGHBOUR)) else {
        return TestResult::Fail("a ping did not get through");
    };
    let id = |packet: &[u8]| u16::from_be_bytes([packet[24], packet[25]]);
    kt_assert_eq!(id(&first), 7);
    kt_assert!(id(&second) != 7);
    kt_assert_eq!(crate::pkt::ip_checksum(&second[20..]), 0);
    let mut pong = icmp(SERVER, PUBLIC, 0, id(&second), b"data");
    kt_assert!(arrives(&mut pong));
    kt_assert_eq!(&pong[16..20], &NEIGHBOUR[..]);
    kt_assert_eq!(id(&pong), 7);
    kt_assert_eq!(crate::pkt::ip_checksum(&pong[20..]), 0);
    TestResult::Pass
}
kernel_test_in!("net/netfilter/nat", masquerade_port_ends_with_its_flow);

/// `nf_nat_used_tuple_harder`: when ports are short, the port of a masqueraded
/// connection that is over is free for one whose sequence numbers are beyond it.
fn masquerade_port_of_an_ended_connection_is_free() -> TestResult {
    const SERVER: [u8; 4] = [198, 51, 100, 1];
    const PUBLIC: [u8; 4] = [203, 0, 113, 7];
    let ns = Ns::new(0x7566_780E);
    super::nat::nat_masquerade_add_in(ns.0, "wan", [10, 99, 0, 0], 24, PUBLIC);
    let tracked = |packet: &[u8]| {
        let mut packet = packet.to_vec();
        let mut ctx =
            PktCtx::new_ipv4(HookPoint::PreRouting, "", "", &mut packet).with_net_ns(ns.0);
        let _ = super::nf_dispatch(&mut ctx);
        ctx.ct.take()
    };
    let (inner, server, outer) = ((REMOTE, 5000), (SERVER, 80), (PUBLIC, 5000));
    kt_assert!(masqueraded(&ns, tcp(inner, server, SYN)).is_some());
    kt_assert!(tracked(&tcp(server, outer, SYN | ACK)).is_some());
    kt_assert!(masqueraded(&ns, tcp(inner, server, ACK)).is_some());

    let again = tcp(([10, 99, 0, 3], 5000), server, SYN);
    // 2^20 further on.
    let mut later = tcp(([10, 99, 0, 4], 5000), server, SYN);
    later[25] = 0x10;
    later[36..38].fill(0);
    let sum = crate::pkt_tcp::ipv4_pseudo_checksum([10, 99, 0, 4], SERVER, &later[20..]);
    later[36..38].copy_from_slice(&sum.to_be_bytes());
    let (Some(again), Some(later)) = (tracked(&again), tracked(&later)) else {
        return TestResult::Fail("a SYN began no flow");
    };
    let reply = Tuple {
        src_ip: SERVER,
        dst_ip: PUBLIC,
        src_port: 80,
        dst_port: 5000,
        proto: 6,
    };
    let now = narf_scheduler::narf_time::monotonic_ns();
    let state = namespace::get(ns.0);
    let table = &state.conntrack;
    kt_assert!(!table.succeed(&reply, &later, now));
    kt_assert!(tracked(&tcp(server, outer, RST | ACK)).is_some());
    kt_assert!(table.is_taken(&reply, &later.tuples().0, now));
    kt_assert!(!table.succeed(&reply, &again, now));
    kt_assert!(table.succeed(&reply, &later, now));
    kt_assert_eq!(ns.flows(), 0);
    TestResult::Pass
}
kernel_test_in!(
    "net/netfilter/nat",
    masquerade_port_of_an_ended_connection_is_free
);

/// `nf_nat_icmp_reply_translation`: an ICMP error about a masqueraded flow goes
/// to the host that sent the packet it quotes, and quotes it as it was sent.
fn masquerade_translates_icmp_errors() -> TestResult {
    const SERVER: [u8; 4] = [198, 51, 100, 1];
    const PUBLIC: [u8; 4] = [203, 0, 113, 7];
    let ns = Ns::new(0x7566_780A);
    super::nat::nat_masquerade_add_in(ns.0, "wan", [10, 99, 0, 0], 24, PUBLIC);
    let sent = udp((REMOTE, 5000), (SERVER, 53), b"?", true);
    let Some(left) = masqueraded(&ns, sent.clone()) else {
        return TestResult::Fail("the query did not get through");
    };
    let arrives = |packet: &mut Vec<u8>| {
        let mut ctx = PktCtx::new_ipv4(HookPoint::PreRouting, "wan", "", packet).with_net_ns(ns.0);
        super::nf_dispatch(&mut ctx)
    };
    // Destination unreachable, says a router on the way.
    let mut error = icmp([198, 51, 100, 254], PUBLIC, 3, 0, &left);
    kt_assert_eq!(arrives(&mut error), Verdict::Accept);
    kt_assert_eq!(&error[16..20], &REMOTE[..]);
    kt_assert_eq!(&error[28..], &sent[..]);
    kt_assert_eq!(crate::pkt::ip_checksum(&error[20..]), 0);
    // A redirect makes no sense on the other side.
    let mut redirect = icmp([198, 51, 100, 254], PUBLIC, 5, 0, &left);
    kt_assert_eq!(arrives(&mut redirect), Verdict::Drop);

    // The inner host's own error about the answer leaves as the router's.
    let answer = udp((SERVER, 53), (PUBLIC, 5000), b"!", true);
    let mut inside = answer.clone();
    kt_assert_eq!(arrives(&mut inside), Verdict::Accept);
    let Some(error) = masqueraded(&ns, icmp(REMOTE, SERVER, 3, 0, &inside)) else {
        return TestResult::Fail("the inner host's error did not get through");
    };
    kt_assert_eq!(&error[12..16], &PUBLIC[..]);
    kt_assert_eq!(&error[28..], &answer[..]);
    kt_assert_eq!(crate::pkt::ip_checksum(&error[20..]), 0);
    TestResult::Pass
}
kernel_test_in!("net/netfilter/nat", masquerade_translates_icmp_errors);

/// `nf_nat_alloc_null_binding`: a connection of this host from the port of a
/// masqueraded one to the same peer gets another port. A checksum that the
/// device will finish stays the sum of the pseudo-header.
fn own_connection_makes_way_for_a_masqueraded_one() -> TestResult {
    const SERVER: [u8; 4] = [198, 51, 100, 1];
    const PUBLIC: [u8; 4] = [203, 0, 113, 7];
    let ns = Ns::new(0x7566_780B);
    super::nat::nat_masquerade_add_in(ns.0, "wan", [10, 99, 0, 0], 24, PUBLIC);
    kt_assert!(masqueraded(&ns, tcp((REMOTE, 5000), (SERVER, 80), SYN)).is_some());
    let mut own = tcp((PUBLIC, 5000), (SERVER, 80), SYN);
    let seed = crate::pkt_tcp::ipv4_tcp_pseudo_seed(PUBLIC, SERVER, 20).to_be_bytes();
    own[36..38].copy_from_slice(&seed);
    let verdict = crate::tcp_stack::nf_tx_filter_csum_in(ns.0, "wan", &mut own, true);
    kt_assert_eq!(verdict, Verdict::Accept);
    kt_assert_eq!(&own[12..16], &PUBLIC[..]);
    kt_assert!(own[20..22] != 5000u16.to_be_bytes());
    kt_assert_eq!(&own[36..38], &seed[..]);
    kt_assert_eq!(ns.flows(), 2);
    TestResult::Pass
}
kernel_test_in!(
    "net/netfilter/nat",
    own_connection_makes_way_for_a_masqueraded_one
);
