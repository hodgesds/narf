// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Flow labels (include/net/ipv6.h, net/ipv6/ip6_flowlabel.c, tcp_ipv6.c, icmp.c).

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sysctl::ipv6_net::{self as sysctl, NetKey};

use crate::ipv6::flowlabel::{
    list, Auto, Caller, Held, Request, FLAG_REFLECT, MAX_IN_NAMESPACE, STATELESS,
};
use crate::ipv6::icmp_limit;
use crate::ipv6::tx_headers::TxHeaders;
use crate::ipv6_net_tests::{echo, global, icmp_type, packet, sent, with_net};
use crate::ipv6_stack::{self, Udp6TxOpts};
use crate::pkt_tcp::{TcpHeader, FLAG_ACK, FLAG_RST, FLAG_SYN};
use crate::tcp::core as tcp;
use crate::tcp::flow_label::SocketLabel;
use crate::tcp::ip_fields::IpFields;

/// The traffic class and the flow label of a packet.
fn flowinfo(packet: &[u8]) -> u32 {
    let word = packet.first_chunk::<4>();
    word.map_or(0, |word| u32::from_be_bytes(*word) & 0x0fff_ffff)
}

/// `ip6_make_flowlabel`: packets have a label of their flow as `auto_flowlabels` and the
/// socket say, and with `flowlabel_state_ranges` one that no program holds.
fn packets_have_the_label_of_their_flow() -> TestResult {
    const NAME: &str = "v6label-udp";
    with_net(0x7636_0068, &[NAME], |net| {
        // The labels of datagrams of two flows, twice.
        let labels = |auto_label: Auto| {
            for port in [1000, 1001, 1000, 1001] {
                let options = Udp6TxOpts {
                    auto_label,
                    ..Default::default()
                };
                let _ = ipv6_stack::send_udp(
                    net,
                    Some(global(0, 1)),
                    port,
                    global(0, 2),
                    9,
                    b"narf",
                    0,
                    64,
                    0xb8,
                    None,
                    0,
                    false,
                    options,
                );
            }
            sent().iter().map(|p| flowinfo(p)).collect::<Vec<_>>()
        };
        const NONE: u32 = 0xb8 << 20;
        for (mode, auto, labelled) in [
            (1, Auto::Host, true),
            (1, Auto::Socket(false), false),
            (1, Auto::Never, false),
            (2, Auto::Host, false),
            (2, Auto::Socket(true), true),
            (0, Auto::Socket(true), false),
            (3, Auto::Socket(false), true),
        ] {
            sysctl::set(net, NetKey::AutoFlowlabels, mode);
            let labels = labels(auto);
            let [a, b, again_a, again_b] = labels[..] else {
                return Err("a datagram is not sent");
            };
            if (a, b) != (again_a, again_b) || a >> 20 != 0xb8 {
                return Err("packets of a flow have different labels");
            }
            // One in a million flows has the label 0.
            if (a != NONE || b != NONE) != labelled {
                return Err("auto_flowlabels does not say which packets have a label");
            }
        }
        sysctl::set(net, NetKey::FlowlabelStateRanges, 1);
        let labels = labels(Auto::Host);
        if labels.len() != 4 || labels.iter().any(|label| label & STATELESS == 0) {
            return Err("a packet has a label that a program may hold");
        }
        // Neighbour discovery has none.
        let _ = ipv6_stack::send_ns_in(net, NAME, global(0, 1), global(0, 9));
        if !matches!(&sent()[..], [p] if icmp_type(p) == Some(135) && flowinfo(p) == 0) {
            return Err("a solicitation has a flow label");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_flowlabel", packets_have_the_label_of_their_flow);

/// `flowlabel_reflect`: echo replies, resets for no socket and connections have the label of
/// the packet that they answer.
fn answers_have_the_label_of_the_question() -> TestResult {
    const NAME: &str = "v6label-back";
    const ASKED: u32 = 0x0ab1_2345;
    with_net(0x7636_0069, &[NAME], |net| {
        let ours = global(0, 1);
        sysctl::set(net, NetKey::AutoFlowlabels, 0);
        let answers = |mut packet: Vec<u8>| {
            packet[..4].copy_from_slice(&((6 << 28) | ASKED).to_be_bytes());
            icmp_limit::__reset_for_test();
            let _ = ipv6_stack::rx_frame_csum(net, NAME, &packet, true);
            sent()
        };
        let segment = |port: u16, flags: u8| {
            let header = TcpHeader {
                src_port: 40_000,
                dst_port: port,
                sequence: 1,
                acknowledgement: 1,
                header_len: 20,
                flags,
                window: 1000,
                checksum: 0,
                urgent_ptr: 0,
                options: Vec::new(),
            };
            packet(global(0, 2), ours, 6, &header.encode())
        };
        let is = |packets: &[Vec<u8>], flags: u8, label: u32| matches!(packets, [p] if p[53] == flags && flowinfo(p) & 0xf_ffff == label);
        let request = || echo(global(0, 2), ours);
        for (reflect, info) in [(0, ASKED & !0xf_ffff), (4, ASKED)] {
            sysctl::set(net, NetKey::FlowlabelReflect, reflect);
            let replies = answers(request());
            if !matches!(&replies[..], [p] if icmp_type(p) == Some(129) && flowinfo(p) == info) {
                return Err("an echo reply has not the traffic class or label it should");
            }
        }
        for (reflect, label) in [(4, 0), (2, ASKED & 0xf_ffff)] {
            sysctl::set(net, NetKey::FlowlabelReflect, reflect);
            if !is(&answers(segment(80, FLAG_SYN)), FLAG_RST | FLAG_ACK, label) {
                return Err("a reset has not the label it should");
            }
        }
        let Ok(listener) = tcp::listen6_in(net, ours, 81, 4) else {
            return Err("nobody listens");
        };
        if !is(&answers(segment(81, FLAG_SYN)), FLAG_SYN | FLAG_ACK, 0) {
            return Err("a connection has the label of its peer unasked");
        }
        let label = SocketLabel {
            reflects: true,
            ..Default::default()
        };
        let says = IpFields {
            label,
            ..Default::default()
        };
        tcp::set_ip_fields(listener, says);
        let mut second = segment(81, FLAG_SYN);
        // From another port.
        second[41] ^= 1;
        if !is(&answers(second), FLAG_SYN | FLAG_ACK, ASKED & 0xf_ffff) {
            return Err("a connection has not the label of its peer");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_flowlabel", answers_have_the_label_of_the_question);

/// `ipv6_flowlabel_opt`: a socket has a label by itself or with others, as it asks for.
fn labels_are_held_by_sockets() -> TestResult {
    const ANY: u8 = 255;
    const EXCLUSIVE: u8 = 1;
    const PROCESS: u8 = 2;
    const CREATE: u16 = 1;
    const EXCL: u16 = 2;
    with_net(0x7636_006a, &[], |net| {
        let task = |task: u64| Caller {
            task,
            ..Caller::default()
        };
        let (one, two) = (task(1), task(2));
        let (mut a, mut b) = (Held::default(), Held::default());
        let ask = |label: u32, share: u8, flags: u16| Request {
            dst: global(0, 2),
            label,
            share,
            flags,
            expires: 20,
            linger: 10,
            ..Request::default()
        };
        if a.get(net, &ask(5, ANY, 0), &one) != Err(2) {
            return Err("a label that nobody made is had");
        }
        let long = Request {
            linger: 151,
            ..ask(5, ANY, CREATE)
        };
        let nowhere = Request {
            dst: [0; 16],
            ..ask(5, ANY, CREATE)
        };
        if a.get(net, &long, &one) != Err(1)
            || a.get(net, &nowhere, &one) != Err(22)
            || a.get(net, &ask(5, 0, CREATE), &one) != Err(22)
            || a.get(net, &ask(1 << 20, ANY, CREATE), &one) != Err(22)
        {
            return Err("a wrong request is granted");
        }
        if !b.may_use(net, 7) || a.get(net, &ask(5, PROCESS, CREATE), &one) != Ok(5) {
            return Err("a label is not made");
        }
        if !a.may_use(net, 5) || b.may_use(net, 7) || !b.may_use(net, 0) {
            return Err("somebody has a label that is not for all, and others use any");
        }
        if b.get(net, &ask(5, PROCESS, CREATE), &two) != Err(1)
            || b.get(net, &ask(5, ANY, CREATE), &one) != Err(1)
            || b.get(net, &ask(5, PROCESS, CREATE | EXCL), &one) != Err(17)
            || b.get(net, &ask(5, PROCESS, 0), &one) != Ok(5)
        {
            return Err("a label is not shared as it was made");
        }
        if a.get(net, &ask(6, EXCLUSIVE, CREATE), &one) != Ok(6)
            || b.get(net, &ask(6, EXCLUSIVE, CREATE), &one) != Err(1)
        {
            return Err("two have a label that is for one");
        }
        let shown = list(net);
        let [five, six] = &shown[..] else {
            return Err("not every label is listed");
        };
        if (five.label, five.users, five.task) != (5, 2, Some(1))
            || (six.label, six.users, six.linger, six.task) != (6, 1, 10, None)
        {
            return Err("a label is listed wrong");
        }
        let longer = Request {
            expires: 100,
            ..ask(6, 0, 0)
        };
        if b.renew(net, &longer, &two) != Err(3) || a.renew(net, &longer, &one) != Ok(()) {
            return Err("who has not a label renews it");
        }
        if !a.describe(6).is_ok_and(|label| label.expires > 90) || b.describe(6) != Err(2) {
            return Err("a label is not renewed");
        }
        if b.put(5) != Ok(()) || b.put(5) != Err(3) || a.clone().put(5) != Err(3) {
            return Err("a label is not given back once");
        }
        drop(a);
        if list(net).iter().any(|label| label.users != 0) {
            return Err("a socket that is gone has a label");
        }
        sysctl::set(net, NetKey::FlowlabelStateRanges, 1);
        if b.get(net, &ask(STATELESS, ANY, CREATE), &one) != Err(34) {
            return Err("a program has a label that is for packets of nobody");
        }
        match b.get(net, &ask(0, ANY, CREATE), &one) {
            Ok(label) if label != 0 && label & STATELESS == 0 => {}
            _ => return Err("no label is made up"),
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_flowlabel", labels_are_held_by_sockets);

/// `fl_create`, `fl6_merge_options`: a label has the extension headers that it was asked for
/// with, for the socket that has it, and is not for others.
fn a_label_goes_with_its_headers() -> TestResult {
    let header = |byte: u8| Vec::from([0, 0, 1, 4, byte, 0, 0, 0]);
    with_net(0x7636_01f6, &[], |net| {
        let caller = Caller::default();
        let (mut a, b) = (Held::default(), Held::default());
        let ask = |label: u32| Request {
            dst: global(0, 2),
            label,
            share: 255,
            flags: 1,
            ..Request::default()
        };
        let for_destination = TxHeaders {
            dst1: header(1),
            ..Default::default()
        };
        if a.get_with(net, &ask(5), &caller, &for_destination) != Err(22) {
            return Err("a label goes with a header for the destination alone");
        }
        if a.get(net, &ask(5), &caller) != Ok(5) || !b.may_use(net, 7) {
            return Err("a label for all without headers is not had, or keeps others from theirs");
        }
        let own = TxHeaders {
            flow_label: 6,
            hop: header(2),
            dst1: header(1),
            ..Default::default()
        };
        let with = |hop: Vec<u8>| TxHeaders { hop, ..own.clone() };
        if a.merge(5, own.clone()) != with(Vec::new()) {
            return Err("a label without headers leaves a socket its own");
        }
        let its = TxHeaders {
            hop: header(3),
            ..Default::default()
        };
        if a.get_with(net, &ask(6), &caller, &its) != Ok(6) || b.may_use(net, 7) {
            return Err("a label with headers is not had, or is for all");
        }
        if a.merge(6, own.clone()) != with(header(3)) || b.merge(6, own.clone()) != own {
            return Err("a packet has not the headers of its label");
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_flowlabel", a_label_goes_with_its_headers);

/// `mem_check`, `fl_sock_at_lease_limit`: a socket has 32 labels, of which each counts as
/// often as it has asked for it, and a namespace 3072, unless an administrator of the host
/// asks for more. That leaves the labels of other namespaces alone.
fn a_socket_and_a_namespace_have_so_many_labels() -> TestResult {
    const OTHER: u64 = 0x7636_009a;
    let admin = Caller {
        is_host_admin: true,
        ..Caller::default()
    };
    let user = Caller::default();
    let ask = |label: u32| Request {
        dst: global(0, 2),
        label,
        share: 255,
        flags: 1,
        ..Request::default()
    };
    with_net(0x7636_0099, &[], |net| {
        let mut socket = Held::default();
        if (0..32).any(|_| socket.get(net, &ask(1), &user) != Ok(1)) {
            return Err("a socket has not 32 labels");
        }
        if socket.get(net, &ask(1), &user) != Err(105) {
            return Err("a socket has more than 32 labels");
        }
        if !matches!(&list(net)[..], [one] if one.users == 32) {
            return Err("a label that is refused has one more user");
        }
        if socket.put(1) != Ok(()) || socket.get(net, &ask(1), &user) != Ok(1) {
            return Err("a socket that has given a label back has no other one");
        }
        let most = MAX_IN_NAMESPACE as u32;
        let mut many = Held::default();
        if (2..=most).any(|label| many.get(net, &ask(label), &admin) != Ok(label)) {
            return Err("an administrator has not as many labels as wanted");
        }
        let mut next = Held::default();
        if next.get(net, &ask(most + 1), &user) != Err(105)
            || next.get(net, &ask(1), &user) != Ok(1)
        {
            return Err("a namespace has more labels than its share, or shares none");
        }
        if next.get(net, &ask(most + 1), &admin) != Ok(most + 1) {
            return Err("the share of a namespace is one for administrators");
        }
        crate::create_network_namespace(OTHER);
        let elsewhere = Held::default().get(OTHER, &ask(1), &user);
        crate::release_network_namespace(OTHER);
        if elsewhere != Ok(1) {
            return Err("the labels of a namespace are missing in another");
        }
        Ok(())
    })
}
kernel_test_in!(
    "net/ipv6_flowlabel",
    a_socket_and_a_namespace_have_so_many_labels
);

/// `struct in6_flowlabel_req`.
fn requests_have_their_layout() -> TestResult {
    let request = Request {
        dst: global(1, 2),
        label: 0x1_2345,
        action: 1,
        share: 3,
        flags: FLAG_REFLECT,
        expires: 0x0102,
        linger: 0x0304,
    };
    let raw = request.encode();
    if raw[16..22] != [0, 1, 0x23, 0x45, 1, 3] || raw[22..24] != FLAG_REFLECT.to_ne_bytes() {
        return TestResult::Fail("a request has another layout");
    }
    if Request::decode(&raw) != request {
        return TestResult::Fail("a request is not read as it was written");
    }
    TestResult::Pass
}
kernel_test_in!("net/ipv6_flowlabel", requests_have_their_layout);

/// `fl6_sock_lookup`, `ip6_make_flowlabel`: the label that a send names is that of the packet,
/// whatever `auto_flowlabels` says.
fn a_send_may_name_its_label() -> TestResult {
    const NAME: &str = "v6label-own";
    with_net(0x7636_0107, &[NAME], |net| {
        for mode in [0, 1, 3] {
            sysctl::set(net, NetKey::AutoFlowlabels, mode);
            let headers = TxHeaders {
                flow_label: 0x12345,
                ..Default::default()
            };
            let options = Udp6TxOpts::default();
            let (from, to) = (Some(global(0, 1)), global(0, 2));
            let class = 0x20;
            let _ = ipv6_stack::send_udp_tstamped(
                net, from, 1000, to, 9, b"narf", 0, 64, class, None, 0, false, &headers, options,
                None,
            );
            let labels: Vec<u32> = sent().iter().map(|p| flowinfo(p)).collect();
            if labels != [0x0201_2345] {
                return Err("a datagram has not the label that its send names");
            }
        }
        Ok(())
    })
}
kernel_test_in!("net/ipv6_flowlabel", a_send_may_name_its_label);
