// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What a host makes of the ICMP messages that it gets (`icmp_rcv` of Linux v7.4): a device
//! in a namespace of its own, with a neighbour that sends them.

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::sysctl::ipv4_net::{self, NetKey};

use crate::pkt::{ip_checksum, ETH_HDR_LEN, IP_PROTO_ICMP, IP_PROTO_UDP};
use crate::{arp_cache, iface};

type Outcome = Result<(), &'static str>;

const MAC: [u8; 6] = [2, 0, 0, 0, 0x84, 1];
const PEER_MAC: [u8; 6] = [2, 0, 0, 0, 0x84, 9];
const OWN: [u8; 4] = [10, 84, 1, 1];
const PEER: [u8; 4] = [10, 84, 1, 9];
const TO_ALL: [u8; 4] = [10, 84, 1, 255];

static SENT: IrqSafeSpinLock<Vec<Vec<u8>>> = IrqSafeSpinLock::new(Vec::new());

fn keep(frame: &[u8], _: crate::TxMeta) -> Result<(), ()> {
    SENT.lock().push(frame.to_vec());
    Ok(())
}

/// The IPv4 packets that left since the last look.
fn sent() -> Vec<Vec<u8>> {
    let mut frames = core::mem::take(&mut *SENT.lock());
    frames.retain(|f| f.len() > ETH_HDR_LEN + 20 && f[12..14] == [8, 0]);
    frames.iter().map(|f| f[ETH_HDR_LEN..].to_vec()).collect()
}

/// The ICMP message that left since the last look, if it is one and whole.
fn answer() -> Option<Vec<u8>> {
    let sent = sent();
    let [packet] = &sent[..] else {
        return None;
    };
    let message = packet.get(usize::from(packet[0] & 0x0f) * 4..)?;
    let sound = packet[9] == IP_PROTO_ICMP && ip_checksum(message) == 0;
    sound.then(|| message.to_vec())
}

/// An ICMP message of `kind` with `code`, the four bytes `rest` and `data`.
fn message(kind: u8, code: u8, rest: [u8; 4], data: &[u8]) -> Vec<u8> {
    let mut message = alloc::vec![kind, code, 0, 0];
    message.extend_from_slice(&rest);
    message.extend_from_slice(data);
    let sum = ip_checksum(&message);
    message[2..4].copy_from_slice(&sum.to_be_bytes());
    message
}

/// The device `name` gets a packet with `options`, whose length is a multiple of four, and
/// `body` of `protocol` from [`PEER`] to `dst`.
fn arrives(name: &str, dst: [u8; 4], protocol: u8, options: &[u8], body: &[u8]) {
    let header = 20 + options.len();
    let mut packet = alloc::vec![0u8; header];
    packet[0] = 0x40 | (header / 4) as u8;
    packet[2..4].copy_from_slice(&((header + body.len()) as u16).to_be_bytes());
    packet[8] = 64;
    packet[9] = protocol;
    packet[12..16].copy_from_slice(&PEER);
    packet[16..20].copy_from_slice(&dst);
    packet[20..].copy_from_slice(options);
    let sum = ip_checksum(&packet);
    packet[10..12].copy_from_slice(&sum.to_be_bytes());
    let mut frame = Vec::new();
    frame.extend_from_slice(&MAC);
    frame.extend_from_slice(&PEER_MAC);
    frame.extend_from_slice(&[8, 0]);
    frame.extend_from_slice(&packet);
    frame.extend_from_slice(body);
    crate::tcp_stack::rx_handler(name, &mut frame);
}

/// Run `body` with a new namespace `net` that has the device `name` with [`OWN`].
fn on_a_host(net: u64, name: &str, body: impl FnOnce() -> Outcome) -> TestResult {
    crate::create_network_namespace(net);
    iface::register(name, MAC, keep);
    iface::set_net_ns(name, net);
    iface::set_link_state(name, true);
    iface::add_addr(name, OWN, 24);
    arp_cache::insert(name, PEER, PEER_MAC);
    crate::icmp_limit::__reset_for_test();
    SENT.lock().clear();
    let outcome = body();
    iface::unregister(name);
    crate::release_network_namespace(net);
    SENT.lock().clear();
    match outcome {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}

/// `icmp_echo`, `icmp_rcv`: the settings of a namespace say which echo requests it answers.
fn answers_go_by_the_keys_of_the_namespace() -> TestResult {
    const NET: u64 = 0x7636_0101;
    const DEV: &str = "icmpans-a";
    on_a_host(NET, DEV, || {
        let answered = |dst| {
            let echo = message(8, 0, [0, 7, 0, 1], b"narf");
            arrives(DEV, dst, IP_PROTO_ICMP, &[], &echo);
            answer() == Some(message(0, 0, [0, 7, 0, 1], b"narf"))
        };
        let host = [
            NetKey::IcmpEchoIgnoreAll,
            NetKey::IcmpEchoIgnoreBroadcasts,
            NetKey::IcmpIgnoreBogusErrorResponses,
        ]
        .map(|key| (key, ipv4_net::get(0, key)));
        if !answered(OWN) || answered(TO_ALL) {
            return Err(
                "by default, an echo request to all has an answer or one to this host none",
            );
        }
        ipv4_net::set(NET, NetKey::IcmpEchoIgnoreBroadcasts, 0);
        if !answered(TO_ALL) {
            return Err("icmp_echo_ignore_broadcasts has no effect");
        }
        ipv4_net::set(NET, NetKey::IcmpEchoIgnoreAll, 1);
        if answered(OWN) || answered(TO_ALL) {
            return Err("icmp_echo_ignore_all has no effect");
        }
        if host.iter().any(|(key, v)| ipv4_net::get(0, *key) != *v) {
            return Err("a namespace has changed the settings of another");
        }
        Ok(())
    })
}
kernel_test_in!("net/icmp", answers_go_by_the_keys_of_the_namespace);

/// `icmp_timestamp`: the answer has the time of the request and two of this host.
fn a_request_for_the_time_is_answered() -> TestResult {
    const DEV: &str = "icmpans-b";
    on_a_host(0x7636_0102, DEV, || {
        let asked = [1, 2, 3, 4];
        let mut times = [0; 12];
        times[..4].copy_from_slice(&asked);
        let request = message(13, 0, [0, 7, 0, 1], &times);
        arrives(DEV, OWN, IP_PROTO_ICMP, &[], &request);
        let Some(answer) = answer() else {
            return Err("a request for the time has no answer");
        };
        if answer.len() != 20 || answer[..2] != [14, 0] || answer[4..8] != [0, 7, 0, 1] {
            return Err("the answer is not one to the request");
        }
        let time = u32::from_be_bytes([answer[12], answer[13], answer[14], answer[15]]);
        if answer[8..12] != asked || answer[12..16] != answer[16..20] || time >= 86_400_000 {
            return Err("the answer has the wrong times");
        }
        arrives(DEV, TO_ALL, IP_PROTO_ICMP, &[], &request);
        arrives(DEV, OWN, IP_PROTO_ICMP, &[], &message(13, 0, [0; 4], &[]));
        if !sent().is_empty() {
            return Err("a request to all or without a time is answered");
        }
        Ok(())
    })
}
kernel_test_in!("net/icmp", a_request_for_the_time_is_answered);

/// `icmp_unreach`: without `icmp_ignore_bogus_error_responses`, an error about a packet to all
/// hosts of a subnet is logged and reaches no socket.
fn an_error_about_a_packet_to_all_is_told() -> TestResult {
    use crate::udp_sock::{udp_bind_in, udp_close, udp_err_recv, SocketAddrV4, UdpOptions};
    const NET: u64 = 0x7636_0103;
    const DEV: &str = "icmpans-c";
    const PORT: u16 = 40_084;
    on_a_host(NET, DEV, || {
        let Ok(socket) = udp_bind_in(NET, SocketAddrV4::new(OWN, PORT), UdpOptions::default())
        else {
            return Err("no socket");
        };
        let heard = || {
            let mut quoted = [0; 28];
            quoted[0] = 0x45;
            quoted[9] = 17;
            quoted[12..16].copy_from_slice(&OWN);
            quoted[16..20].copy_from_slice(&TO_ALL);
            quoted[20..22].copy_from_slice(&PORT.to_be_bytes());
            let error = message(3, 3, [0; 4], &quoted);
            arrives(DEV, OWN, IP_PROTO_ICMP, &[], &error);
            udp_err_recv(&socket).is_some()
        };
        let by_default = heard();
        ipv4_net::set(NET, NetKey::IcmpIgnoreBogusErrorResponses, 0);
        let told = heard();
        udp_close(&socket);
        if !by_default || told {
            return Err("icmp_ignore_bogus_error_responses has no effect");
        }
        Ok(())
    })
}
kernel_test_in!("net/icmp", an_error_about_a_packet_to_all_is_told);

/// `icmp_rcv`, `icmp_out_count`: what comes in and what is sent is counted, by its type too,
/// and what is wrong once more.
fn messages_are_counted_by_their_type() -> TestResult {
    use crate::icmp_mib::snapshot_in;
    const NET: u64 = 0x7636_0104;
    const DEV: &str = "icmpans-d";
    on_a_host(NET, DEV, || {
        let get = |dst, message: &[u8]| arrives(DEV, dst, IP_PROTO_ICMP, &[], message);
        let echo = message(8, 0, [0, 7, 0, 1], b"narf");
        get(OWN, &echo);
        let now = snapshot_in(NET);
        if (now.in_msgs, now.in_errors, now.out_msgs) != (1, 0, 1)
            || now.types != [(8, 1), (0x100, 1)]
        {
            return Err("an echo request and its answer are not counted");
        }
        let mut wrong = echo.clone();
        wrong[2] ^= 1;
        get(OWN, &wrong);
        let now = snapshot_in(NET);
        if (now.in_msgs, now.in_errors, now.in_csum_errors) != (2, 1, 1) || now.types[0].1 != 1 {
            return Err("a wrong checksum is not counted");
        }
        // Too short, to all, of an unknown type, about nothing, and about a socket that is
        // not there. A Router Advertisement is no error.
        let mut quoted = [0; 28];
        quoted[0] = 0x45;
        quoted[9] = 17;
        quoted[12..16].copy_from_slice(&OWN);
        quoted[16..20].copy_from_slice(&PEER);
        quoted[21] = 9;
        for (dst, wrong) in [
            (OWN, &message(8, 0, [0; 4], &[])[..4]),
            (TO_ALL, &echo[..]),
            (OWN, &message(19, 0, [0; 4], &[])[..]),
            (OWN, &message(3, 1, [0; 4], &quoted[..20])[..]),
            (OWN, &message(3, 1, [0; 4], &quoted)[..]),
            (OWN, &message(9, 0, [0; 4], &[])[..]),
        ] {
            get(dst, wrong);
        }
        let now = snapshot_in(NET);
        if (now.in_msgs, now.in_errors, now.in_csum_errors, now.out_msgs) != (8, 6, 1, 1) {
            return Err("messages that are wrong are not counted");
        }
        if now.types != [(3, 2), (8, 2), (9, 1), (19, 1), (0x100, 1)] {
            return Err("messages are not counted by their type");
        }
        if !snapshot_in(NET + 0x1000).types.is_empty() {
            return Err("another namespace counts them too");
        }
        Ok(())
    })
}
kernel_test_in!("net/icmp", messages_are_counted_by_their_type);

/// `ip_options_echo`, `ip_options_build`: the answer has the options of the request, with
/// this host in them, and goes back over the hosts of its source route.
fn an_answer_has_the_options_of_the_question() -> TestResult {
    use narf_lib::sysctl::ipv4_conf::{self as conf, Key, Target};
    const NET: u64 = 0x7636_0105;
    const DEV: &str = "icmpans-e";
    const NEAR: [u8; 4] = [10, 84, 1, 7];
    on_a_host(NET, DEV, || {
        arp_cache::insert(DEV, NEAR, PEER_MAC);
        let ask = |options: &[u8]| {
            let echo = message(8, 0, [0, 7, 0, 1], b"narf");
            arrives(DEV, OWN, IP_PROTO_ICMP, options, &echo);
            sent().pop().unwrap_or_default()
        };
        // A record of the route with room for three hosts, and one of two times.
        let mut options = [0u8; 28];
        options[..3].copy_from_slice(&[7, 15, 4]);
        options[15..19].copy_from_slice(&[68, 12, 5, 0]);
        options[27] = 1;
        let packet = ask(&options);
        if packet.len() != 48 + 12 || packet[0] != 0x4c || ip_checksum(&packet[..48]) != 0 {
            return Err("an answer has no options, or its header is wrong");
        }
        let route = &packet[20..35];
        if route[..3] != [7, 15, 12] || route[3..7] != OWN || route[7..11] != OWN {
            return Err("the route of the request and of the answer is not recorded");
        }
        let times = &packet[35..47];
        let time = |at: usize| u32::from_be_bytes([0, 1, 2, 3].map(|n| times[at + n]));
        if times[..4] != [68, 12, 13, 0] || time(4) == 0 || time(4) > 86_400_000 {
            return Err("the time of the request is not there");
        }
        if time(8) < time(4) && time(8) > 1000 || packet[47] != 0 {
            return Err("the time of the answer is not there");
        }
        // Over PEER, which has sent it, and NEAR to here.
        let _ = conf::write(NET, Target::All, Key::AcceptSourceRoute, 1);
        conf::set_device(DEV, Key::AcceptSourceRoute, 1);
        let mut options = [1u8; 12];
        options[1..4].copy_from_slice(&[131, 11, 12]);
        options[4..8].copy_from_slice(&[10, 84, 1, 8]);
        options[8..12].copy_from_slice(&NEAR);
        let packet = ask(&options);
        if packet.len() != 32 + 12 || packet[16..20] != NEAR || packet[12..16] != OWN {
            return Err("an answer does not go back by the source route");
        }
        if packet[20..23] != [131, 11, 4]
            || packet[23..27] != [10, 84, 1, 8]
            || packet[27..31] != PEER
        {
            return Err("an answer does not have the way back");
        }
        // The first of two mistakes is told of, with the options before it.
        let wrong = [68, 8, 5, 0, 0, 0, 0, 0, 7, 7, 3, 0, 0, 0, 0, 1];
        let packet = ask(&wrong);
        if packet.len() != 28 + 8 + 36 + 12 || packet[28..30] != [12, 0] || packet[32] != 30 {
            return Err("a wrong option is not told of");
        }
        // The record has room for one host and a bit more, which is no room for the second.
        if !ask(&[7, 9, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0]).is_empty() {
            return Err("an answer has options that have no room for this host");
        }
        Ok(())
    })
}
kernel_test_in!("net/icmp", an_answer_has_the_options_of_the_question);

/// `ip_rcv_options`: the sender of a packet with wrong options is told which byte is wrong,
/// but not of one to all, and the host writes its address into a record of the route.
fn wrong_options_are_told_of() -> TestResult {
    const NET: u64 = 0x7636_0108;
    const DEV: &str = "icmpans-h";
    on_a_host(NET, DEV, || {
        // A record of the route whose pointer is inside its own header.
        let wrong = [1, 7, 7, 3, 0, 0, 0, 0];
        arrives(DEV, OWN, 253, &wrong, b"options.");
        let Some(error) = answer() else {
            return Err("nobody is told of wrong options");
        };
        // The third byte of the option, which is behind 20 bytes and one that fills.
        if error[..2] != [12, 0] || error[4..8] != [23, 0, 0, 0] || error[8] != 0x47 {
            return Err("the error does not name the byte that is wrong");
        }
        arrives(DEV, TO_ALL, 253, &wrong, b"options.");
        if answer().is_some() {
            return Err("an error is sent that should not be");
        }
        let mut packet = alloc::vec![0u8; 28];
        packet[0] = 0x47;
        packet[12..16].copy_from_slice(&PEER);
        packet[16..20].copy_from_slice(&OWN);
        packet[20..28].copy_from_slice(&[7, 7, 4, 0, 0, 0, 0, 0]);
        let arrival = crate::ip_srr::Arrival {
            net_ns_id: NET,
            dev: DEV,
            for_us: true,
            mark: 0,
            about: None,
        };
        let taken = crate::ip_srr::receive(&arrival, &mut packet).is_some();
        let [a, b, c, d] = OWN;
        if !taken || packet[20..] != [7, 7, 8, a, b, c, d, 0] || ip_checksum(&packet) != 0 {
            return Err("the host is not in the record of the route");
        }
        Ok(())
    })
}
kernel_test_in!("net/icmp", wrong_options_are_told_of);

/// `ip_protocol_deliver_rcu`: the sender of a packet of a protocol that nobody wants is told
/// so, but not of one to all, and not for IGMP.
fn an_unknown_protocol_is_told_of() -> TestResult {
    const NET: u64 = 0x7636_0106;
    const DEV: &str = "icmpans-f";
    on_a_host(NET, DEV, || {
        let told = |dst, protocol| {
            arrives(DEV, dst, protocol, &[], b"unknown.");
            answer()
        };
        let Some(error) = told(OWN, 253) else {
            return Err("nobody is told of a protocol that is not there");
        };
        if error[..8] != [3, 2, error[2], error[3], 0, 0, 0, 0]
            || error.get(17) != Some(&253)
            || error.len() != 8 + 28
        {
            return Err("the error is not that the protocol is unreachable");
        }
        if told(TO_ALL, 253).is_some() || told(OWN, 2).is_some() {
            return Err("an error is sent that should not be");
        }
        if crate::ip_unknown::count_in(NET) != 2 {
            return Err("packets of an unknown protocol are not counted");
        }
        Ok(())
    })
}
kernel_test_in!("net/icmp", an_unknown_protocol_is_told_of);

/// `udp_rcv`: the sender of a datagram to a port that nobody has is told so, if the datagram is
/// right and was for this host alone. The rest is counted only.
fn a_port_that_nobody_has_is_told_of() -> TestResult {
    const NET: u64 = 0x7636_0107;
    const DEV: &str = "icmpans-g";
    on_a_host(NET, DEV, || {
        // `len` bytes come with a checksum that has the bits `wrong` the other way round.
        let told = |dst, len: usize, wrong: u16| {
            let mut datagram = alloc::vec![0x5a_u8; len];
            datagram[4..6].copy_from_slice(&(len as u16).to_be_bytes());
            datagram[6..8].fill(0);
            let sum =
                crate::pkt_tcp::ipv4_pseudo_checksum_proto(PEER, dst, IP_PROTO_UDP, &datagram);
            datagram[6..8].copy_from_slice(&(sum ^ wrong).to_be_bytes());
            arrives(DEV, dst, IP_PROTO_UDP, &[], &datagram);
            answer()
        };
        let Some(error) = told(OWN, 16, 0) else {
            return Err("nobody is told of a port that nobody has");
        };
        if error[..2] != [3, 3] || error[4..8] != [0; 4] || error.len() != 8 + 20 + 16 {
            return Err("the error is not that the port is unreachable");
        }
        if told(OWN, 16, 4).is_some()
            || told(OWN, 200, 4).is_some()
            || told(TO_ALL, 16, 0).is_some()
        {
            return Err("an error is sent about a wrong datagram, or about one to all");
        }
        let counted = crate::udp_rx::mib_in(NET);
        if (counted.no_ports, counted.ignored_multi) != (1, 1)
            || (counted.in_csum_errors, counted.in_errors) != (2, 2)
        {
            return Err("datagrams that nobody gets are not counted for what they are");
        }
        Ok(())
    })
}
kernel_test_in!("net/icmp", a_port_that_nobody_has_is_told_of);

/// `icmpv4_xrlim_allow`: a sender hears of six such packets at once and of no more until
/// `icmp_ratelimit` has passed, and of all where that is 0.
fn a_sender_hears_of_six_packets_at_once() -> TestResult {
    use narf_lib::sysctl::ipv4_net::{self as sysctl, NetKey};
    const NET: u64 = 0x7636_01f8;
    const DEV: &str = "icmpans-x";
    on_a_host(NET, DEV, || {
        let told = |ms| {
            sysctl::set(NET, NetKey::IcmpRatelimit, ms);
            let told = (0..9).filter(|_| {
                arrives(DEV, OWN, 253, &[], b"unknown.");
                answer().is_some()
            });
            told.count()
        };
        // No time passes for a token of an hour.
        if (told(3_600_000), told(0)) != (6, 9) {
            return Err("a sender does not hear of six packets and no more");
        }
        Ok(())
    })
}
kernel_test_in!("net/icmp", a_sender_hears_of_six_packets_at_once);
