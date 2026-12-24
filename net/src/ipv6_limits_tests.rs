// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What the IPv6 layer takes from the network, and how much of it it keeps:
//! neighbour discovery, router advertisements, redirects, path MTUs and
//! fragments.
//!
//! Each smoke registers its own interface and removes it at the end, which
//! takes the interface's addresses, routes and neighbours along; the ones
//! that need none work in a network namespace id nothing else uses.

extern crate alloc;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_scheduler::narf_time::monotonic_ns;

use crate::iface;
use crate::ipv6::addrs::{self, AddrState, Ipv6IfAddr};
use crate::ipv6::exception::{ExceptionTable, MAX_EXCEPTIONS};
use crate::ipv6::ndp::{self, NdRxResult, Neigh, NeighState, RaPrefix, Resolution};
use crate::ipv6::route::{self, NextHop, Route};
use crate::ipv6::slaac::{self, SlaacConfig};
use crate::ipv6_stack::{self, Fragment6, FRAG_REASSEMBLY_TIMEOUT_NS, IPV6_FRAG_HIGH_THRESH};
use crate::pkt_ipv6::{
    neighbor_advertisement, packet_too_big, pseudo_checksum, router_advertisement, Ipv6Header,
    NA_FLAG_OVERRIDE, NA_FLAG_SOLICITED, NEXT_HEADER_FRAGMENT, NEXT_HEADER_HBH, NEXT_HEADER_ICMPV6,
    NEXT_HEADER_TCP, NEXT_HEADER_UDP,
};

type Outcome = Result<(), &'static str>;

const MAC: [u8; 6] = [0x02, 0, 0, 0, 0x6c, 0x01];
const SECOND_NS: u64 = 1_000_000_000;

fn result(outcome: Outcome) -> TestResult {
    match outcome {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}

fn discard(_: &[u8], _: crate::TxMeta) -> Result<(), ()> {
    Ok(())
}

/// Run `body` with a device `name`, which is removed afterwards.
fn with_iface(name: &str, body: impl FnOnce(&str) -> Outcome) -> TestResult {
    iface::register(name, MAC, discard);
    let outcome = body(name);
    iface::unregister(name);
    narf_lib::sysctl::ipv6::forget_device_conf(name);
    result(outcome)
}

/// `fe80::<last>`.
fn link_local(last: u8) -> [u8; 16] {
    let mut a = [0u8; 16];
    a[0] = 0xfe;
    a[1] = 0x80;
    a[15] = last;
    a
}

/// `2001:db8:6c:<net>::<last>`.
fn global(net: u8, last: u8) -> [u8; 16] {
    let mut a = [0u8; 16];
    a[..6].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0x6c]);
    a[7] = net;
    a[15] = last;
    a
}

fn peer_mac(last: u8) -> [u8; 6] {
    [0x02, 0, 0, 0, 0x6c, last]
}

/// A link-layer address option of type `typ`.
fn lladdr(typ: u8, mac: [u8; 6]) -> Vec<u8> {
    let mut opt = alloc::vec![typ, 1];
    opt.extend_from_slice(&mac);
    opt
}

/// An IPv6 packet with one ICMPv6 message.
fn icmp6_packet(src: [u8; 16], dst: [u8; 16], hop_limit: u8, message: &[u8]) -> Vec<u8> {
    let mut message = message.to_vec();
    message[2..4].copy_from_slice(&[0, 0]);
    let sum = pseudo_checksum(src, dst, NEXT_HEADER_ICMPV6, &message);
    message[2..4].copy_from_slice(&sum.to_be_bytes());
    let mut packet = Ipv6Header {
        version: 6,
        payload_length: message.len() as u16,
        next_header: NEXT_HEADER_ICMPV6,
        hop_limit,
        src_ip: src,
        dst_ip: dst,
        ..Default::default()
    }
    .encode()
    .to_vec();
    packet.extend_from_slice(&message);
    packet
}

/// `packet` with a Fragment header although it is whole.
fn as_atomic_fragment(packet: &[u8]) -> Vec<u8> {
    let mut out = packet[..40].to_vec();
    let length = u16::from_be_bytes([packet[4], packet[5]]) + 8;
    out[4..6].copy_from_slice(&length.to_be_bytes());
    out[6] = NEXT_HEADER_FRAGMENT;
    out.extend_from_slice(&[packet[6], 0, 0, 0, 0, 0, 0, 1]);
    out.extend_from_slice(&packet[40..]);
    out
}

/// `packet` with a Hop-by-Hop Options header of padding in front.
fn behind_options(packet: &[u8]) -> Vec<u8> {
    let mut out = packet[..40].to_vec();
    let length = u16::from_be_bytes([packet[4], packet[5]]) + 8;
    out[4..6].copy_from_slice(&length.to_be_bytes());
    out[6] = NEXT_HEADER_HBH;
    out.extend_from_slice(&[packet[6], 0, 1, 4, 0, 0, 0, 0]);
    out.extend_from_slice(&packet[40..]);
    out
}

fn add_address(iface: &str, addr: [u8; 16], state: AddrState) {
    addrs::add(Ipv6IfAddr {
        iface: String::from(iface),
        addr,
        prefix_len: 64,
        state,
        scope: addrs::scope_of(&addr),
        preferred_deadline_ns: u64::MAX,
        valid_deadline_ns: u64::MAX,
        temporary: false,
    });
}

/// A configured route through `gateway`: to every [`global`] address
/// (`prefix_len` 48), which no other smoke's route covers as closely, or to
/// everything (0).
fn add_route(iface: &str, prefix_len: u8, gateway: [u8; 16]) {
    route::add(Route {
        prefix: if prefix_len == 0 {
            [0; 16]
        } else {
            global(0, 0)
        },
        prefix_len,
        gateway: Some(gateway),
        iface: String::from(iface),
        metric: 100,
        valid_deadline_ns: 0,
        protocol: route::RTPROT_BOOT,
        pref: route::PREF_MEDIUM,
    });
}

/// The gateways of the default routes out of `iface`, best first.
fn default_gateways(iface: &str) -> Vec<[u8; 16]> {
    route::list_all()
        .iter()
        .filter(|r| r.iface == iface && r.prefix_len == 0)
        .filter_map(|r| r.gateway)
        .collect()
}

fn gateway_for(dst: [u8; 16]) -> Option<[u8; 16]> {
    match route::lookup(&dst, None) {
        NextHop::Gateway { gateway, .. } => Some(gateway),
        _ => None,
    }
}

fn neigh(iface: &str, ip: [u8; 16], mac: Option<[u8; 6]>, state: NeighState) -> Neigh {
    Neigh {
        iface: String::from(iface),
        ip,
        mac,
        state,
        is_router: false,
        deadline_ns: 0,
    }
}

fn state_of(iface: &str, ip: [u8; 16]) -> Option<(NeighState, Option<[u8; 6]>)> {
    ndp::neigh_list()
        .into_iter()
        .find(|n| n.iface == iface && n.ip == ip)
        .map(|n| (n.state, n.mac))
}

// ── Neighbour discovery ─────────────────────────────────────────────

/// RFC 4861 §7.1, §6.1, §8.1: a message that came through a router, which
/// its hop limit shows, changes nothing; nor does a fragmented one (RFC
/// 6980). The same messages from the link are taken.
fn smoke_v6_nd_only_from_the_link() -> TestResult {
    with_iface("v6lim-hop", |iface| {
        let (us, peer) = (link_local(1), link_local(2));
        add_address(iface, us, AddrState::Preferred);
        ndp::neigh_upsert(neigh(iface, peer, None, NeighState::Incomplete));
        let na = neighbor_advertisement(
            NA_FLAG_SOLICITED | NA_FLAG_OVERRIDE,
            peer,
            &lladdr(2, peer_mac(2)),
        );
        let ra = router_advertisement(64, 0, 1800, 0, 0, &[]);
        let all_nodes = addrs::ALL_NODES_MULTICAST;
        for hop_limit in [0, 64, 254] {
            ipv6_stack::rx_frame(iface, &icmp6_packet(peer, us, hop_limit, &na));
            ipv6_stack::rx_frame(iface, &icmp6_packet(peer, all_nodes, hop_limit, &ra));
        }
        let fragment = as_atomic_fragment(&icmp6_packet(peer, us, 255, &na));
        ipv6_stack::rx_frame(iface, &fragment);
        ipv6_stack::rx_frame(iface, &behind_options(&fragment));
        if ndp::neigh_lookup(iface, &peer).is_some() {
            return Err("an advertisement from off the link, or a fragment, was taken");
        }
        if !default_gateways(iface).is_empty() {
            return Err("a router advertisement from off the link was taken");
        }
        ipv6_stack::rx_frame(iface, &icmp6_packet(peer, us, 255, &na));
        ipv6_stack::rx_frame(iface, &icmp6_packet(peer, all_nodes, 255, &ra));
        if ndp::neigh_lookup(iface, &peer) != Some(peer_mac(2)) {
            return Err("a neighbour's advertisement was not taken");
        }
        if default_gateways(iface) != [peer] {
            return Err("a router's advertisement was not taken");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_limits", smoke_v6_nd_only_from_the_link);

/// `ndisc_recv_na`: an advertisement updates a neighbour we have; it adds
/// none, and replaces a known address only with the Override flag.
fn smoke_v6_na_updates_only_known_neighbours() -> TestResult {
    with_iface("v6lim-na", |iface| {
        let peer = link_local(2);
        let na = |flags, mac| neighbor_advertisement(flags, peer, &lladdr(2, mac));
        if ndp::on_na(iface, &na(NA_FLAG_OVERRIDE, peer_mac(2))) != NdRxResult::Ignored
            || state_of(iface, peer).is_some()
        {
            return Err("an advertisement nobody asked for added a neighbour");
        }
        ndp::neigh_upsert(neigh(iface, peer, None, NeighState::Incomplete));
        let _ = ndp::on_na(iface, &na(NA_FLAG_SOLICITED, peer_mac(2)));
        if state_of(iface, peer) != Some((NeighState::Reachable, Some(peer_mac(2)))) {
            return Err("the answer to a solicitation was not taken");
        }
        let _ = ndp::on_na(iface, &na(NA_FLAG_SOLICITED, peer_mac(3)));
        if state_of(iface, peer) != Some((NeighState::Stale, Some(peer_mac(2)))) {
            return Err("without Override, the known address must stay and be verified");
        }
        let _ = ndp::on_na(iface, &na(NA_FLAG_OVERRIDE, peer_mac(4)));
        if state_of(iface, peer) != Some((NeighState::Stale, Some(peer_mac(4)))) {
            return Err("an advertisement with Override did not replace the address");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_limits", smoke_v6_na_updates_only_known_neighbours);

/// `ndisc_recv_ns`: a neighbour that asks for our address becomes known. An
/// ordinary solicitation for a tentative address is not answered and does not
/// cost us the address; a DAD probe for it does (RFC 4862 §5.4.3).
fn smoke_v6_ns_teaches_the_asker() -> TestResult {
    with_iface("v6lim-ns", |iface| {
        let (us, tentative, peer) = (link_local(1), link_local(7), link_local(2));
        add_address(iface, us, AddrState::Preferred);
        add_address(iface, tentative, AddrState::Tentative);
        let has = |addr| addrs::is_local_on(iface, &addr);
        if ndp::on_ns(iface, peer, None, &ndp::build_ns(tentative, peer_mac(2)))
            != NdRxResult::Ignored
            || state_of(iface, peer).is_some()
        {
            return Err("a solicitation for a tentative address was acted on");
        }
        let group = addrs::solicited_node_multicast(&tentative);
        let ask = icmp6_packet(peer, group, 255, &ndp::build_ns(tentative, peer_mac(2)));
        ipv6_stack::rx_frame(iface, &ask);
        if !has(tentative) {
            return Err("an ordinary solicitation removed a tentative address");
        }
        let probe = ndp::build_dad_ns(tentative);
        ipv6_stack::rx_frame(iface, &icmp6_packet([0; 16], peer, 255, &probe));
        if !has(tentative) {
            return Err("a DAD probe to a unicast address was taken");
        }
        ipv6_stack::rx_frame(iface, &icmp6_packet([0; 16], group, 255, &probe));
        if has(tentative) {
            return Err("another node's DAD probe for our tentative address was ignored");
        }
        if !matches!(
            ndp::on_ns(iface, peer, None, &ndp::build_ns(us, peer_mac(2))),
            NdRxResult::SendBody { .. }
        ) {
            return Err("a solicitation for our address was not answered");
        }
        if state_of(iface, peer) != Some((NeighState::Stale, Some(peer_mac(2)))) {
            return Err("the neighbour that asked was not remembered");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_limits", smoke_v6_ns_teaches_the_asker);

/// `nd_tbl.gc_thresh3`: the table holds no more than that many neighbours,
/// and the namespace that fills it loses its own.
fn smoke_v6_neighbour_table_is_bounded() -> TestResult {
    const CROWDED: u64 = 7_301;
    const QUIET: u64 = 7_302;
    let quiet = global(1, 1);
    ndp::neigh_upsert_in(
        QUIET,
        neigh("v6lim-q", quiet, Some(peer_mac(1)), NeighState::Stale),
    );
    for i in 0..(ndp::GC_THRESH3 as u32 + 64) {
        let mut ip = global(2, 0);
        ip[12..].copy_from_slice(&i.to_be_bytes());
        ndp::neigh_upsert_in(CROWDED, neigh("v6lim-c", ip, None, NeighState::Incomplete));
    }
    let crowded = ndp::neigh_list_in(CROWDED).len();
    let kept = ndp::neigh_lookup_in(QUIET, "v6lim-q", &quiet).is_some();
    let mut last = global(2, 0);
    last[12..].copy_from_slice(&(ndp::GC_THRESH3 as u32 + 63).to_be_bytes());
    let newest = ndp::neigh_list_in(CROWDED).iter().any(|n| n.ip == last);
    ndp::remove_namespace(CROWDED);
    ndp::remove_namespace(QUIET);
    if crowded >= ndp::GC_THRESH3 {
        return TestResult::Fail("the neighbour table grew past gc_thresh3");
    }
    if !kept {
        return TestResult::Fail("one namespace's neighbours pushed out another's");
    }
    if !newest {
        return TestResult::Fail("a full table refused a new neighbour");
    }
    TestResult::Pass
}
kernel_test_in!("net/ipv6_limits", smoke_v6_neighbour_table_is_bounded);

/// `neigh_timer_handler`: a neighbour is asked three times, a second apart,
/// and has failed when it does not answer. One whose address has not been
/// confirmed for its reachable time is asked at that address after five
/// seconds of use.
fn smoke_v6_neighbour_timer() -> TestResult {
    const NS: u64 = 7_303;
    const IFACE: &str = "v6lim-t";
    let (silent, idle) = (global(3, 1), global(3, 2));
    let outcome = (|| {
        if ndp::begin_resolution(NS, IFACE, silent) != Resolution::Started
            || ndp::begin_resolution(NS, IFACE, silent) != Resolution::UnderWay
        {
            return Err("a resolution under way was started again");
        }
        ndp::neigh_upsert_in(NS, neigh(IFACE, idle, Some(peer_mac(2)), NeighState::Stale));
        if ndp::neigh_lookup_in(NS, IFACE, &idle) != Some(peer_mac(2)) {
            return Err("a stale address was not used");
        }
        let start = monotonic_ns() + SECOND_NS;
        let asked = |at: u64, ip: [u8; 16]| {
            let (probes, _, _) = ndp::timer_pass(at);
            probes
                .into_iter()
                .find(|p| p.net_ns_id == NS && p.target == ip)
                .map(|p| p.mac)
        };
        for n in 0..2 {
            if asked(start + n * SECOND_NS, silent) != Some(None) {
                return Err("an unanswered solicitation was not repeated");
            }
        }
        let failed = || {
            ndp::neigh_list_in(NS)
                .iter()
                .any(|n| n.ip == silent && n.state == NeighState::Failed)
        };
        if failed() || asked(start + 2 * SECOND_NS, silent).is_some() || !failed() {
            return Err("a neighbour that does not answer has not failed in time");
        }
        // `ndisc_recv_na`: its answer comes too late, a new question does not.
        let late = neighbor_advertisement(NA_FLAG_SOLICITED, silent, &lladdr(2, peer_mac(3)));
        if ndp::on_na_in(NS, IFACE, &late) != NdRxResult::Ignored || !failed() {
            return Err("an answer after the last question was taken");
        }
        if ndp::begin_resolution(NS, IFACE, silent) != Resolution::Started {
            return Err("a failed neighbour was not asked for again");
        }
        let (_, _, next) = ndp::timer_pass(start + 3 * SECOND_NS);
        if next.is_none_or(|at| at > start + 4 * SECOND_NS) {
            return Err("the timer does not know when the next question is due");
        }
        if asked(start + 5 * SECOND_NS, idle) != Some(Some(peer_mac(2))) {
            return Err("an unconfirmed address in use was not verified");
        }
        Ok(())
    })();
    ndp::remove_namespace(NS);
    result(outcome)
}
kernel_test_in!("net/ipv6_limits", smoke_v6_neighbour_timer);

static UDP6_ERROR: IrqSafeSpinLock<Option<ipv6_stack::Udp6IcmpError>> = IrqSafeSpinLock::new(None);

fn note_udp6_error(error: &ipv6_stack::Udp6IcmpError) {
    *UDP6_ERROR.lock() = Some(error.clone());
}

/// What the timer does for neighbours that do not answer, at three times a
/// second apart.
fn let_neighbours_fail() {
    let start = monotonic_ns() + SECOND_NS;
    for n in 0..3 {
        let (_, failed, _) = ndp::timer_pass(start + n * SECOND_NS);
        for (net_ns_id, iface, ip) in &failed {
            ipv6_stack::neighbor_failed(*net_ns_id, iface, *ip);
        }
        route::neighbours_failed(failed);
    }
}

/// `ndisc_error_report`: a datagram whose neighbour does not answer is
/// reported to its socket as an unreachable address; an ICMPv6 error that
/// quotes one is reported likewise, with Linux's errno.
fn smoke_v6_udp_sender_hears_of_errors() -> TestResult {
    let previous = ipv6_stack::__take_udp6_error_hook_for_test();
    ipv6_stack::install_udp6_error_hook(note_udp6_error);
    let outcome = with_iface("v6lim-err", |iface| {
        let (us, router, dst) = (global(15, 1), link_local(1), global(16, 1));
        add_address(iface, us, AddrState::Preferred);
        add_route(iface, 48, router);
        let sent = ipv6_stack::send_udp(
            0,
            Some(us),
            SENDING_PORT,
            dst,
            53,
            b"question",
            0,
            64,
            0,
            None,
            1,
            false,
            ipv6_stack::Udp6TxOpts::default(),
        );
        if sent.is_err() || state_of(iface, router) != Some((NeighState::Incomplete, None)) {
            return Err("a datagram did not ask for its neighbour");
        }
        *UDP6_ERROR.lock() = None;
        let_neighbours_fail();
        let Some(error) = UDP6_ERROR.lock().take() else {
            return Err("the sender did not hear that the neighbour is silent");
        };
        if (error.icmp_type, error.icmp_code, error.fatal) != (1, 3, false)
            || error.errno != narf_lib::errno::EHOSTUNREACH as i32
            || (error.local_ip, error.local_port) != (us, SENDING_PORT)
            || (error.peer_ip, error.peer_port) != (dst, 53)
            || error.payload != b"question"
        {
            return Err("the error does not say which datagram is lost, or why");
        }
        let mut quoted = Ipv6Header {
            version: 6,
            payload_length: 16,
            next_header: NEXT_HEADER_UDP,
            hop_limit: 60,
            src_ip: us,
            dst_ip: dst,
            ..Default::default()
        }
        .encode()
        .to_vec();
        quoted.extend_from_slice(&SENDING_PORT.to_be_bytes());
        quoted.extend_from_slice(&[0, 53, 0, 16, 0, 0]);
        let refused = crate::pkt_ipv6::destination_unreachable(4, &quoted);
        ipv6_stack::rx_frame(iface, &icmp6_packet(dst, us, 64, &refused));
        match UDP6_ERROR.lock().take() {
            Some(e)
                if e.errno == narf_lib::errno::ECONNREFUSED as i32
                    && e.fatal
                    && e.offender_ip == dst
                    && e.local_port == SENDING_PORT => {}
            _ => return Err("a port unreachable did not reach the sender"),
        }
        Ok(())
    });
    let _ = ipv6_stack::__take_udp6_error_hook_for_test();
    if let Some(hook) = previous {
        ipv6_stack::install_udp6_error_hook(hook);
    }
    outcome
}
kernel_test_in!("net/ipv6_limits", smoke_v6_udp_sender_hears_of_errors);

/// `ndisc_error_report` for an echo request: `ping` reads an address
/// unreachable that quotes it.
fn smoke_v6_ping_hears_of_a_silent_neighbour() -> TestResult {
    use crate::ipv6::icmp6_sock;
    const ID: u16 = 0x6c19;
    let socket = icmp6_sock::open(ID);
    let outcome = with_iface("v6lim-ping", |iface| {
        let (us, silent) = (link_local(9), link_local(10));
        add_address(iface, us, AddrState::Preferred);
        let request = icmp6_sock::build_echo_request(ID, 7, b"ping");
        let _ = ipv6_stack::send_icmp6(iface, us, silent, &request, 64);
        let_neighbours_fail();
        while let Some(message) = icmp6_sock::next_msg(socket) {
            let quoted = message.body.get(8..).unwrap_or_default();
            if (message.typ, message.code, message.src_ip) != (1, 3, us) || quoted.len() != 52 {
                continue;
            }
            // The addresses, then the identifier, sequence number and data.
            if quoted[8..24] != us || quoted[24..40] != silent || quoted[44..] != request[4..] {
                return Err("the error does not quote the echo request");
            }
            return Ok(());
        }
        Err("an echo request to a silent neighbour was lost without a word")
    });
    icmp6_sock::close(socket);
    outcome
}
kernel_test_in!("net/ipv6_limits", smoke_v6_ping_hears_of_a_silent_neighbour);

/// `neigh_forced_gc`: what waits for a neighbour that makes room for another
/// is freed, and its sender is not called in the middle of the other's packet.
fn smoke_v6_neighbour_that_makes_room_drops_its_queue() -> TestResult {
    const CROWDED: u64 = 7_303;
    let told = Arc::new(AtomicU32::new(0));
    let sender = told.clone();
    ipv6_stack::neigh_output6(
        CROWDED,
        "v6lim-r",
        global(19, 1),
        global(19, 2),
        100,
        Box::new(move |_| {
            sender.fetch_add(1, Ordering::Relaxed);
        }),
    );
    let waited = Arc::strong_count(&told) == 2;
    for i in 0..ndp::GC_THRESH3 as u32 {
        let mut ip = global(20, 0);
        ip[12..].copy_from_slice(&i.to_be_bytes());
        ndp::neigh_upsert_in(CROWDED, neigh("v6lim-r", ip, None, NeighState::Incomplete));
    }
    let left = Arc::strong_count(&told) == 1;
    let calls = told.load(Ordering::Relaxed);
    ndp::remove_namespace(CROWDED);
    ipv6_stack::remove_namespace(CROWDED);
    result(match (waited, left, calls) {
        (true, true, 0) => Ok(()),
        (false, ..) => Err("a packet did not wait for its neighbour"),
        (_, false, _) => Err("the queue of a neighbour that made room was kept"),
        _ => Err("the sender of a packet that was dropped was called"),
    })
}
kernel_test_in!(
    "net/ipv6_limits",
    smoke_v6_neighbour_that_makes_room_drops_its_queue
);

/// `tcp_v6_connect`: the SYN waits for a neighbour that is not known yet, and
/// the connection fails if it does not answer. Nothing is asked for to connect
/// to a closed port of this host.
fn smoke_v6_connect_waits_for_the_neighbour() -> TestResult {
    use crate::tcp::core::{self as tcp, ConnectStatus};
    with_iface("v6lim-syn", |iface| {
        let (us, router, dst) = (global(17, 1), link_local(1), global(18, 1));
        add_address(iface, us, AddrState::Preferred);
        add_route(iface, 48, router);
        let connect = || {
            tcp::connect6_start_in(0, dst, 80, tcp::ConnectOptions::default())
                .map_err(|_| "a connect failed before the neighbour could answer")
        };
        let id = connect()?;
        let answer = neighbor_advertisement(
            NA_FLAG_SOLICITED | NA_FLAG_OVERRIDE,
            router,
            &lladdr(2, peer_mac(1)),
        );
        let _ = ndp::on_na(iface, &answer);
        let mac = tcp::__with_tcb(id, |t| t.remote_mac);
        tcp::remove_tcb(id);
        if mac != Some(peer_mac(1)) {
            return Err("the neighbour's answer did not send the SYN");
        }
        ndp::neigh_remove(iface, &router);
        let id = connect()?;
        if tcp::connect_status(id) != ConnectStatus::InProgress {
            return Err("a connect did not wait for its neighbour");
        }
        let_neighbours_fail();
        if tcp::connect_status(id) != ConnectStatus::Failed(narf_lib::errno::EHOSTUNREACH as i32) {
            return Err("a connect through a silent neighbour did not fail");
        }
        tcp::release(id);
        for own in [us, addrs::LOOPBACK] {
            let refused = tcp::connect6_start_in(0, own, 81, tcp::ConnectOptions::default());
            if refused != Err(narf_lib::errno::ECONNREFUSED as i32) {
                return Err("a connect to a closed port of this host was not refused");
            }
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_limits", smoke_v6_connect_waits_for_the_neighbour);

/// `neigh_periodic_work`: idle neighbours are collected, a default router is
/// kept however long nothing has been sent through it.
fn smoke_v6_idle_default_router_is_kept() -> TestResult {
    const NS: u64 = 7_308;
    const IFACE: &str = "v6lim-gc";
    let router = link_local(1);
    let ra = router_advertisement(64, 0, 1800, 0, 0, &lladdr(1, peer_mac(1)));
    let _ = ndp::on_ra_in(NS, IFACE, router, &ra, monotonic_ns());
    for last in 0..200 {
        let ip = global(10, last);
        ndp::neigh_upsert_in(
            NS,
            neigh(IFACE, ip, Some(peer_mac(last)), NeighState::Stale),
        );
    }
    ndp::neigh_upsert_in(NS, neigh(IFACE, global(10, 250), None, NeighState::Failed));
    let _ = ndp::gc_pass(monotonic_ns() + 120 * SECOND_NS);
    let left: Vec<[u8; 16]> = ndp::neigh_list_in(NS).iter().map(|n| n.ip).collect();
    ndp::remove_namespace(NS);
    route::remove_namespace(NS);
    if left.iter().any(|ip| *ip != router) {
        return TestResult::Fail("idle neighbours were kept");
    }
    if left.is_empty() {
        return TestResult::Fail("the default router was collected");
    }
    TestResult::Pass
}
kernel_test_in!("net/ipv6_limits", smoke_v6_idle_default_router_is_kept);

/// A segment from a neighbour we do not know makes us ask for it, with and
/// without a listener, so that its retransmission is answered.
fn smoke_v6_tcp_segment_asks_for_its_sender() -> TestResult {
    const PORT: u16 = 31_607;
    with_iface("v6lim-tcp", |iface| {
        let (us, peer, router) = (global(11, 1), global(12, 1), link_local(1));
        add_address(iface, us, AddrState::Preferred);
        add_route(iface, 48, router);
        let mut syn = Ipv6Header {
            version: 6,
            payload_length: 20,
            next_header: NEXT_HEADER_TCP,
            hop_limit: 64,
            src_ip: peer,
            dst_ip: us,
            ..Default::default()
        }
        .encode()
        .to_vec();
        syn.extend_from_slice(&51_302u16.to_be_bytes());
        syn.extend_from_slice(&PORT.to_be_bytes());
        syn.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 5 << 4, crate::pkt_tcp::FLAG_SYN]);
        syn.extend_from_slice(&[0xff, 0xff, 0, 0, 0, 0]);
        let asked = || {
            // The checksum counts as verified by the device.
            ipv6_stack::rx_frame_csum(iface, &syn, true);
            let state = state_of(iface, router);
            ndp::neigh_remove(iface, &router);
            state == Some((NeighState::Incomplete, None))
        };
        if !asked() {
            return Err("a segment to a closed port did not ask for its sender");
        }
        let Ok(listener) = crate::tcp::core::listen6_in(0, us, PORT, 4) else {
            return Err("setup: listen failed");
        };
        let listening = asked();
        crate::tcp::core::remove_tcb(listener);
        if !listening {
            return Err("a SYN to a listener did not ask for its sender");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_limits", smoke_v6_tcp_segment_asks_for_its_sender);

// ── Redirects ───────────────────────────────────────────────────────

/// A Redirect to `target` for `dst`.
fn redirect(target: [u8; 16], dst: [u8; 16]) -> Vec<u8> {
    let mut body = alloc::vec![137u8, 0, 0, 0, 0, 0, 0, 0];
    body.extend_from_slice(&target);
    body.extend_from_slice(&dst);
    body
}

/// RFC 4861 §8.1: only the first hop of a destination redirects it, to a
/// router on the link or to the destination itself. The redirect concerns
/// that destination alone and ends with the route it was given for.
fn smoke_v6_redirect_only_from_the_first_hop() -> TestResult {
    with_iface("v6lim-rd", |iface| {
        let (router, better, other) = (link_local(1), link_local(2), link_local(3));
        let (dst, elsewhere) = (global(4, 1), global(4, 2));
        add_route(iface, 48, router);
        for (from, target) in [
            (other, better),
            (global(4, 9), better),
            (router, global(4, 9)),
        ] {
            let _ = ndp::on_redirect(iface, from, &redirect(target, dst));
        }
        narf_lib::sysctl::ipv6::set_device(iface, narf_lib::sysctl::ipv6::Key::AcceptRedirects, 0);
        let _ = ndp::on_redirect(iface, router, &redirect(better, dst));
        if gateway_for(dst) != Some(router) {
            return Err("a redirect that is not valid changed the first hop");
        }
        narf_lib::sysctl::ipv6::set_device(iface, narf_lib::sysctl::ipv6::Key::AcceptRedirects, 1);
        let routes = || {
            route::list_all()
                .iter()
                .filter(|r| r.iface == iface)
                .count()
        };
        if ndp::on_redirect(iface, router, &redirect(better, dst)) != NdRxResult::Updated
            || gateway_for(dst) != Some(better)
        {
            return Err("the first hop's redirect was not followed");
        }
        if gateway_for(elsewhere) != Some(router) || routes() != 1 {
            return Err("a redirect changed more than its destination");
        }
        if ndp::on_redirect(iface, router, &redirect(other, dst)) != NdRxResult::Ignored {
            return Err("a router that is the first hop no longer redirected");
        }
        add_route(iface, 48, other);
        if gateway_for(dst) != Some(other) || route::redirects_held_in(0) != 0 {
            return Err("a redirect outlived the route it was given for");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_limits", smoke_v6_redirect_only_from_the_first_hop);

/// Redirects and path MTUs are kept for a fixed number of destinations per
/// namespace; the oldest makes room.
fn smoke_v6_exceptions_are_bounded() -> TestResult {
    let mut table: ExceptionTable<u32> = ExceptionTable::new();
    let dst = |i: u32| {
        let mut a = global(5, 0);
        a[12..].copy_from_slice(&i.to_be_bytes());
        a
    };
    table.insert((2, dst(0)), 7);
    for i in 0..MAX_EXCEPTIONS as u32 {
        table.insert((1, dst(i)), i);
    }
    // Entered again, the first is the newest.
    table.insert((1, dst(0)), 0);
    table.insert((1, dst(u32::MAX)), 9);
    if table.held_in(1) != MAX_EXCEPTIONS || table.held_in(2) != 1 {
        return TestResult::Fail("a namespace holds a wrong number of exceptions");
    }
    if table.get_mut(&(1, dst(1))).is_some()
        || table.get_mut(&(1, dst(0))).is_none()
        || table.get_mut(&(1, dst(u32::MAX))).copied() != Some(9)
    {
        return TestResult::Fail("the oldest exception did not make room");
    }
    table.retain(|(ns, _), _| *ns != 1);
    if table.held_in(1) != 0 || table.get_mut(&(2, dst(0))).copied() != Some(7) {
        return TestResult::Fail("removing one namespace's exceptions removed others");
    }
    TestResult::Pass
}
kernel_test_in!("net/ipv6_limits", smoke_v6_exceptions_are_bounded);

// ── Router advertisements ───────────────────────────────────────────

/// Advertisements add routes beside a configured one, up to a limit per
/// interface, and a lifetime of 0 takes back only what was advertised.
fn smoke_v6_ra_routes_are_bounded() -> TestResult {
    with_iface("v6lim-ra", |iface| {
        let now = monotonic_ns();
        let configured = link_local(0xfe);
        add_route(iface, 0, configured);
        let gateways = || default_gateways(iface);
        let advertise = |router, lifetime_s| {
            let ra = router_advertisement(64, 0, lifetime_s, 0, 0, &[]);
            ndp::on_ra(iface, router, &ra, now)
        };
        for i in 1..=(route::MAX_LEARNED as u8 + 4) {
            let _ = advertise(link_local(i), 1800);
            let _ = advertise(link_local(i), 1800);
        }
        let routers = ndp::routers().iter().filter(|r| r.iface == iface).count();
        if gateways().len() != route::MAX_LEARNED + 1 || routers != route::MAX_LEARNED {
            return Err("an interface did not keep its limit of advertised routers");
        }
        if gateways().first() != Some(&configured) {
            return Err("an advertisement replaced a configured default route");
        }
        let _ = advertise(link_local(1), 0);
        let _ = advertise(configured, 0);
        if gateways().contains(&link_local(1)) || !gateways().contains(&configured) {
            return Err("a lifetime of 0 did not remove just the advertised route");
        }
        let _ = route::age_tick(now + 1801 * SECOND_NS);
        if gateways() != [configured] {
            return Err("advertised routes did not end with their lifetime");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_limits", smoke_v6_ra_routes_are_bounded);

/// RFC 4861 §6.3.6: a default router that does not answer gives way to the
/// next one, and gets its turn again when that one does not answer either. A
/// redirect to a router that does not answer ends.
fn smoke_v6_silent_router_gives_way() -> TestResult {
    const NS: u64 = 7_309;
    const IFACE: &str = "v6lim-rr";
    let (first, second, redirected) = (link_local(1), link_local(2), link_local(3));
    let dst = global(13, 1);
    let first_hop = || match route::lookup_in(NS, &dst, None) {
        NextHop::Gateway { gateway, .. } => Some(gateway),
        _ => None,
    };
    let ra = router_advertisement(64, 0, 1800, 0, 0, &[]);
    let outcome = (|| {
        for router in [first, second] {
            let _ = ndp::on_ra_in(NS, IFACE, router, &ra, monotonic_ns());
        }
        if first_hop() != Some(first) {
            return Err("the router that was learned first is not the first hop");
        }
        let _ = ndp::begin_resolution(NS, IFACE, first);
        let start = monotonic_ns() + SECOND_NS;
        for n in 0..3 {
            if first_hop() != Some(first) {
                return Err("a router gave way before it was asked three times");
            }
            let (_, failed, _) = ndp::timer_pass(start + n * SECOND_NS);
            route::neighbours_failed(failed);
        }
        if first_hop() != Some(second) {
            return Err("a router that does not answer did not give way");
        }
        // Its next advertisement refreshes the route where it stands.
        let _ = ndp::on_ra_in(NS, IFACE, first, &ra, monotonic_ns());
        if first_hop() != Some(second) {
            return Err("an advertisement brought a silent router back to the front");
        }
        let fail =
            |router| route::neighbours_failed(alloc::vec![(NS, String::from(IFACE), router)]);
        if !route::redirect_in(NS, IFACE, second, dst, redirected)
            || first_hop() != Some(redirected)
        {
            return Err("setup: the redirect was not followed");
        }
        fail(redirected);
        if first_hop() != Some(second) || route::redirects_held_in(NS) != 0 {
            return Err("a redirect to a router that does not answer was kept");
        }
        fail(second);
        if first_hop() != Some(first) {
            return Err("the first router did not get its turn again");
        }
        Ok(())
    })();
    ndp::remove_namespace(NS);
    route::remove_namespace(NS);
    result(outcome)
}
kernel_test_in!("net/ipv6_limits", smoke_v6_silent_router_gives_way);

/// RFC 4862 §5.4: an autoconfigured address is asked for on the link once and
/// used a second later when nobody has answered. Another node's probe for it
/// costs us the address, our own that the link returns does not (RFC 7527).
fn smoke_v6_duplicate_address_detection() -> TestResult {
    with_iface("v6lim-dad", |iface| {
        let now = monotonic_ns();
        let cfg = SlaacConfig {
            privacy_extensions: false,
            ..SlaacConfig::default()
        };
        let state = |addr: [u8; 16]| {
            addrs::list_iface(iface)
                .iter()
                .find(|a| a.addr == addr)
                .map(|a| a.state)
        };
        let from_nobody = |target: [u8; 16], message: &[u8]| {
            let group = addrs::solicited_node_multicast(&target);
            ipv6_stack::rx_frame(iface, &icmp6_packet([0; 16], group, 255, message));
        };
        // Take an address from the prefix `net` and return its probe. The
        // stack's own timer may get to it first, so try a few.
        let start = |mut nets: core::ops::Range<u8>| {
            nets.find_map(|net| {
                let pio = RaPrefix {
                    prefix: global(net, 0),
                    prefix_len: 64,
                    on_link: true,
                    autonomous: true,
                    valid_lifetime_s: 86_400,
                    preferred_lifetime_s: 3600,
                };
                let _ = slaac::process_pio(iface, MAC, &pio, cfg, now);
                let (probes, _) = addrs::dad_pass(now);
                probes.into_iter().find(|p| p.iface == iface)
            })
        };
        let Some(probe) = start(14..18) else {
            return Err("a new address was not asked for");
        };
        from_nobody(
            probe.target,
            &ndp::build_dad_ns_nonce(probe.target, probe.nonce),
        );
        if state(probe.target) != Some(AddrState::Tentative) {
            return Err("our own probe ended the detection");
        }
        let (again, _) = addrs::dad_pass(now + SECOND_NS);
        if again.iter().any(|p| p.target == probe.target)
            || state(probe.target) != Some(AddrState::Preferred)
        {
            return Err("an address nobody else has was not taken into use");
        }
        let Some(taken) = start(18..22).map(|p| p.target) else {
            return Err("a second address was not asked for");
        };
        from_nobody(taken, &ndp::build_dad_ns_nonce(taken, [0x5a; 6]));
        let _ = addrs::dad_pass(now + 2 * SECOND_NS);
        if state(taken).is_some() {
            return Err("an address another node asks for was kept");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_limits", smoke_v6_duplicate_address_detection);

/// `max_addresses`: an interface takes that many addresses from
/// advertisements. A repeated one refreshes the addresses it has.
fn smoke_v6_autoconf_is_bounded() -> TestResult {
    with_iface("v6lim-ac", |iface| {
        let now = monotonic_ns();
        let cfg = SlaacConfig::default(); // with temporary addresses
        let pio = |net: u8, valid_lifetime_s: u32| RaPrefix {
            prefix: global(net, 0),
            prefix_len: 64,
            on_link: true,
            autonomous: true,
            valid_lifetime_s,
            preferred_lifetime_s: valid_lifetime_s.min(3600),
        };
        let first = slaac::process_pio(iface, MAC, &pio(1, 86_400), cfg, now);
        let Some(stable) = first.first().map(|a| a.addr) else {
            return Err("an advertised prefix gave no address");
        };
        slaac::dad_passed(iface, &stable);
        for i in 1..5 {
            let _ = slaac::process_pio(iface, MAC, &pio(1, 86_400), cfg, now + i * SECOND_NS);
        }
        let held = addrs::list_iface(iface);
        if held.len() != 2 {
            return Err("a repeated advertisement added addresses");
        }
        if !held
            .iter()
            .any(|a| a.addr == stable && a.state == AddrState::Preferred)
        {
            return Err("a repeated advertisement put an address back to tentative");
        }
        // RFC 4862 §5.5.3 e: two hours stay to an address, whatever is said.
        let _ = slaac::process_pio(iface, MAC, &pio(1, 0), cfg, now);
        let _ = addrs::age_tick(now + 7_199 * SECOND_NS);
        if !addrs::is_local_on(iface, &stable) {
            return Err("an advertisement removed an address at once");
        }
        for net in 2..40 {
            let _ = slaac::process_pio(iface, MAC, &pio(net, 86_400), cfg, now);
        }
        let limit = narf_lib::sysctl::ipv6::max_addresses(iface);
        if addrs::list_iface(iface).len() != limit as usize {
            return Err("an interface did not stop at max_addresses");
        }
        let _ = addrs::age_tick(now + 86_401 * SECOND_NS);
        if !addrs::list_iface(iface).is_empty() {
            return Err("autoconfigured addresses did not end with their lifetime");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_limits", smoke_v6_autoconf_is_bounded);

// ── Fragments ───────────────────────────────────────────────────────

/// The bytes `offset..` of the datagram `id`, more to come or not.
fn fragment_header(id: u32, offset: u16, more: bool) -> [u8; 8] {
    let mut header = [0u8; 8];
    header[0] = NEXT_HEADER_UDP;
    header[2..4].copy_from_slice(&(offset | u16::from(more)).to_be_bytes());
    header[4..].copy_from_slice(&id.to_be_bytes());
    header
}

fn fragment<'a>(net_ns_id: u64, header: &'a [u8], payload: &'a [u8]) -> Fragment6<'a> {
    Fragment6 {
        net_ns_id,
        iface: "v6lim-fr",
        ifindex: 1,
        src: global(7, 1),
        dst: global(7, 2),
        header,
        payload,
        invoking: &[],
        csum_unnecessary: false,
    }
}

/// Fragments of one namespace complete no datagram of another, and those for
/// a link-local address none of another interface. A packet that is whole
/// despite its Fragment header is taken by itself (RFC 6946).
fn smoke_v6_fragments_stay_apart() -> TestResult {
    const ONE: u64 = 7_304;
    const TWO: u64 = 7_305;
    let now = monotonic_ns();
    let put = |f: Fragment6<'_>| ipv6_stack::process_fragment_in(now, f).0;
    let first = fragment_header(1, 0, true);
    let last = fragment_header(1, 8, false);
    let whole = fragment_header(1, 0, false);
    let outcome = (|| {
        if put(fragment(ONE, &first, &[1; 8])).is_some()
            || put(fragment(TWO, &last, &[2; 8])).is_some()
        {
            return Err("fragments of two namespaces made one datagram");
        }
        if put(fragment(ONE, &whole, b"alone")).is_none_or(|(_, body, _)| body != b"alone") {
            return Err("a whole packet with a Fragment header was not taken by itself");
        }
        match put(fragment(ONE, &last, &[3; 8])) {
            Some((NEXT_HEADER_UDP, body, false)) if body[..8] == [1; 8] && body[8..] == [3; 8] => {}
            _ => return Err("a datagram's own fragments did not complete it"),
        }
        let scoped = |header, payload, ifindex| Fragment6 {
            dst: link_local(2),
            ifindex,
            ..fragment(ONE, header, payload)
        };
        if put(scoped(&first, &[1; 8], 1)).is_some() || put(scoped(&last, &[2; 8], 2)).is_some() {
            return Err("link-local fragments of two interfaces made one datagram");
        }
        Ok(())
    })();
    ipv6_stack::remove_namespace_reassemblies(ONE);
    ipv6_stack::remove_namespace_reassemblies(TWO);
    if ipv6_stack::reassembly_usage_in(ONE) != (0, 0) {
        return TestResult::Fail("a namespace's reassemblies outlived it");
    }
    result(outcome)
}
kernel_test_in!("net/ipv6_limits", smoke_v6_fragments_stay_apart);

/// `ip6frag_high_thresh`: a namespace whose reassemblies use that much memory
/// takes no more fragments until some time out; another namespace does.
fn smoke_v6_reassembly_memory_is_bounded() -> TestResult {
    const FULL: u64 = 7_306;
    const OTHER: u64 = 7_307;
    let now = monotonic_ns();
    let payload = alloc::vec![0u8; 60_000];
    let mut id = 0;
    let mut put = |net_ns_id, at| {
        id += 1;
        let header = fragment_header(id, 0, true);
        let _ = ipv6_stack::process_fragment_in(at, fragment(net_ns_id, &header, &payload));
    };
    for _ in 0..100 {
        put(FULL, now);
    }
    let (queues, memory) = ipv6_stack::reassembly_usage_in(FULL);
    put(OTHER, now);
    let other = ipv6_stack::reassembly_usage_in(OTHER).0;
    put(FULL, now + FRAG_REASSEMBLY_TIMEOUT_NS);
    let after = ipv6_stack::reassembly_usage_in(FULL).0;
    ipv6_stack::remove_namespace_reassemblies(FULL);
    ipv6_stack::remove_namespace_reassemblies(OTHER);
    if queues >= 100 || memory > IPV6_FRAG_HIGH_THRESH + 2 * payload.len() {
        return TestResult::Fail("reassembly used more memory than its threshold");
    }
    if queues < 60 {
        return TestResult::Fail("reassembly refused fragments below its threshold");
    }
    if other != 1 {
        return TestResult::Fail("one namespace's fragments used up another's memory");
    }
    if after != 1 {
        return TestResult::Fail("fragments were not taken again after the timeout");
    }
    TestResult::Pass
}
kernel_test_in!("net/ipv6_limits", smoke_v6_reassembly_memory_is_bounded);

// ── Path MTU ────────────────────────────────────────────────────────

const SENDING_PORT: u16 = 31_606;

fn only_the_sending_port(
    _net_ns_id: u64,
    _local_ip: [u8; 16],
    local_port: u16,
    _peer_ip: [u8; 16],
    _peer_port: u16,
    _ifindex: u32,
) -> bool {
    local_port == SENDING_PORT
}

/// `__udp6_lib_err`: a Packet Too Big sets the path MTU of a destination a
/// socket here sends to, and of no other; an MTU below 1280 is not believed
/// (RFC 8201 §4).
fn smoke_v6_path_mtu_only_for_own_traffic() -> TestResult {
    let previous = ipv6_stack::__take_udp6_socket_hook_for_test();
    ipv6_stack::install_udp6_socket_hook(only_the_sending_port);
    let outcome = with_iface("v6lim-mtu", |iface| {
        let (us, router, dst) = (global(8, 1), link_local(1), global(9, 1));
        add_address(iface, us, AddrState::Preferred);
        add_route(iface, 48, router);
        let report = |mtu: u32, sender: [u8; 16], port: u16| {
            let mut sent = Ipv6Header {
                version: 6,
                payload_length: 1460,
                next_header: NEXT_HEADER_UDP,
                hop_limit: 60,
                src_ip: sender,
                dst_ip: dst,
                ..Default::default()
            }
            .encode()
            .to_vec();
            sent.extend_from_slice(&port.to_be_bytes());
            sent.extend_from_slice(&[0, 53, 5, 180, 0, 0]);
            let message = packet_too_big(mtu, &sent);
            ipv6_stack::rx_frame(iface, &icmp6_packet(router, us, 64, &message));
            ipv6_stack::path_mtus_held_in(0)
        };
        let before = ipv6_stack::path_mtus_held_in(0);
        if report(1400, us, SENDING_PORT + 1) != before {
            return Err("a path MTU was taken for traffic no socket sends");
        }
        if report(1400, global(8, 2), SENDING_PORT) != before {
            return Err("a path MTU was taken for another host's traffic");
        }
        if report(1279, us, SENDING_PORT) != before || report(9000, us, SENDING_PORT) != before {
            return Err("an impossible path MTU was taken");
        }
        if report(1400, us, SENDING_PORT) != before + 1 {
            return Err("the path MTU of our own traffic was not taken");
        }
        let send = |len: usize| {
            ipv6_stack::send_udp(
                0,
                Some(us),
                SENDING_PORT,
                dst,
                53,
                &alloc::vec![0u8; len],
                0,
                64,
                0,
                None,
                2,
                true,
                ipv6_stack::Udp6TxOpts::default(),
            )
        };
        if send(1400 - 48 + 1) != Err(ipv6_stack::Udp6SendError::MessageTooLong)
            || send(1400 - 48).is_err()
        {
            return Err("the learned path MTU does not bound a datagram");
        }
        Ok(())
    });
    // The learned entry and the datagram that waits for the router.
    ipv6_stack::remove_namespace(0);
    let _ = ipv6_stack::__take_udp6_socket_hook_for_test();
    if let Some(hook) = previous {
        ipv6_stack::install_udp6_socket_hook(hook);
    }
    outcome
}
kernel_test_in!("net/ipv6_limits", smoke_v6_path_mtu_only_for_own_traffic);
