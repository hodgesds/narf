// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv6/ip6_output.c (__ip6_make_skb), net/ipv6/icmp.c
// (icmpv6_echo_reply), net/ipv6/tcp_ipv6.c (tcp_v6_send_reset, tcp_v6_send_synack,
// tcp_v6_syn_recv_sock) of v7.4.
// Linux kernel credits: see LICENSES.md.

//! The flow labels of datagrams, and those that answers have of what they answer.

use narf_lib::sysctl::ipv6_net::{self as net6, NetKey};

use super::txhash::label_of;
use super::*;
use crate::ipv6::flowlabel::Auto;
use crate::ipv6_stack::Udp6TxOpts;
use crate::pkt_tcp::{FLAG_ACK, FLAG_PSH, FLAG_SYN};
use crate::tcp::core as tcp;
use crate::tcp::flow_label::SocketLabel;
use crate::tcp::ip_fields::IpFields;

const ASKED: u32 = 0x1_2345;

fn datagrams(hosts: &Routed) -> Result<(), &'static str> {
    // The label of a datagram to a port.
    let sent = |port: u16, auto_label: Auto| {
        let _ = drain_v6();
        let tx = Udp6TxOpts {
            auto_label,
            ..Default::default()
        };
        let source = Some(hosts.local);
        let _ = ipv6_stack::send_udp(
            0,
            source,
            4_000,
            hosts.remote,
            port,
            b"narf",
            0,
            64,
            0,
            None,
            0,
            false,
            tx,
        );
        drain_v6().first().map_or(u32::MAX, |frame| label_of(frame))
    };
    let first = sent(53, Auto::Host);
    if first == 0 || first == u32::MAX {
        return Err("a datagram that names no flow label has none");
    }
    if sent(53, Auto::Host) != first {
        return Err("two datagrams of one flow have other labels");
    }
    // One of three ports has another label, but for one time in 2^60.
    if [54, 55, 56]
        .iter()
        .all(|port| sent(*port, Auto::Host) == first)
    {
        return Err("every flow has the same label");
    }
    if sent(53, Auto::Socket(false)) != 0 || sent(53, Auto::Never) != 0 {
        return Err("a datagram has a label that its socket does not want");
    }
    Ok(())
}

/// `__ip6_make_skb`: a datagram that names no flow label has that of its flow, unless its
/// socket does not want that.
fn smoke_v6_a_datagram_has_the_label_of_its_flow() -> TestResult {
    let hosts = Routed::new("v6e2e-labels");
    match datagrams(&hosts) {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "net/ipv6_e2e",
    smoke_v6_a_datagram_has_the_label_of_its_flow
);

/// The label of what answers `packet`, given the label [`ASKED`].
fn answer_to(hosts: &Routed, mut packet: Vec<u8>) -> Option<u32> {
    let _ = drain_v6();
    packet[..4].copy_from_slice(&(0x6000_0000 | ASKED).to_be_bytes());
    ipv6_stack::rx_frame(hosts.iface, &packet);
    drain_v6().first().map(|frame| label_of(frame))
}

fn answers(hosts: &Routed) -> Result<(), &'static str> {
    const PORT: u16 = 51_330;
    let reflect = |which: i64| net6::set(0, NetKey::FlowlabelReflect, which);
    let echo = || {
        let request = crate::ipv6::icmp6_sock::build_echo_request(7, 1, b"narf-v6");
        let frame = build_icmpv6_frame([0; 6], [0; 6], hosts.remote, hosts.local, &request);
        answer_to(hosts, frame[ETH_HDR_LEN..].to_vec())
    };
    let segment = |seq, flags| tcp6_packet(hosts.remote, hosts.local, PORT, seq, 1, flags);
    // Nobody listens yet.
    let reset = || answer_to(hosts, segment(1, FLAG_ACK));
    let asked = Some(ASKED);

    let (plain_echo, plain_reset) = (echo(), reset());
    if plain_echo.is_none() || plain_reset.is_none() {
        return Err("setup: no answer");
    }
    if plain_echo == asked || plain_reset == asked {
        return Err("an answer has the label of what it answers unasked");
    }
    if !reflect(2) || reset() != asked || echo() == asked {
        return Err("flowlabel_reflect 2 is not for resets alone");
    }
    if !reflect(4) || echo() != asked || reset() == asked {
        return Err("flowlabel_reflect 4 is not for echo replies alone");
    }

    let listener = tcp::listen6_in(0, hosts.local, TCP6_PORT, 4).map_err(|()| "setup: listen")?;
    tcp::set_ip_fields(
        listener,
        IpFields {
            label: SocketLabel {
                reflects: true,
                ..Default::default()
            },
            ..Default::default()
        },
    );
    let _ = drain_v6();
    let mut syn = segment(100, FLAG_SYN);
    syn[..4].copy_from_slice(&(0x6000_0000 | ASKED).to_be_bytes());
    ipv6_stack::rx_frame(hosts.iface, &syn);
    let sent = drain_v6();
    let synack = sent.first().ok_or("no SYN-ACK")?;
    if label_of(synack) != ASKED {
        return Err("a SYN-ACK does not have the label of the SYN");
    }
    let at = ETH_HDR_LEN + IPV6_HDR_LEN + 4;
    let iss = synack.get(at..at + 4).and_then(|b| b.try_into().ok());
    let ack = u32::from_be_bytes(iss.ok_or("no SYN-ACK")?).wrapping_add(1);
    let from_peer = |seq, flags| tcp6_packet(hosts.remote, hosts.local, PORT, seq, ack, flags);
    let _ = answer_to(hosts, from_peer(101, FLAG_ACK));
    if !matches!(tcp::accept(listener), Ok(Some(_))) {
        return Err("setup: the connection did not open");
    }
    // A segment far outside of the window is answered with an ACK.
    if answer_to(hosts, from_peer(0x4000_0000, FLAG_ACK | FLAG_PSH)) != asked {
        return Err("a connection does not have the label of its peer");
    }
    Ok(())
}

/// `net.ipv6.flowlabel_reflect`: echo replies, resets for no socket, and with the option of
/// the listener the segments of a connection have the flow label of their peer.
fn smoke_v6_answers_reflect_flow_labels() -> TestResult {
    let hosts = Routed::new("v6e2e-reflect");
    let result = answers(&hosts);
    net6::set(0, NetKey::FlowlabelReflect, 0);
    tcp::__reset_for_test();
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("net/ipv6_e2e", smoke_v6_answers_reflect_flow_labels);
