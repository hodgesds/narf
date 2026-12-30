// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Wire-format smokes for the rtnetlink dump responder.

use super::*;
extern crate alloc;
use alloc::vec;
use alloc::vec::Vec;

/// Build a dump request: a `struct nlmsghdr` plus a one-byte `struct
/// rtgenmsg` (AF_UNSPEC), padded to NLMSG_ALIGN. Linux's `rtnetlink_rcv_msg`
/// silently ignores a message without even that byte, so a header-only
/// request is not a dump request at all.
fn req(msg_type: u16, seq: u32, pid: u32) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&(NLMSG_HDRLEN as u32 + 1).to_le_bytes());
    b.extend_from_slice(&msg_type.to_le_bytes());
    b.extend_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_le_bytes());
    b.extend_from_slice(&seq.to_le_bytes());
    b.extend_from_slice(&pid.to_le_bytes());
    b.extend_from_slice(&[0, 0, 0, 0]);
    b
}

/// Read the `nlmsghdr` fields off the front of a framed message.
fn hdr_of(msg: &[u8]) -> (u32, u16, u16, u32, u32) {
    let h = parse_hdr(msg).expect("message shorter than a header");
    (h.len, h.msg_type, h.flags, h.seq, h.pid)
}

/// Walk a message's rtattrs (starting after `ifhdr_len` bytes of fixed
/// header) and return the payload of the first attribute of `want_type`.
pub(super) fn find_rtattr(msg: &[u8], ifhdr_len: usize, want_type: u16) -> Option<Vec<u8>> {
    let mut off = NLMSG_HDRLEN + ifhdr_len;
    let end = u32::from_le_bytes([msg[0], msg[1], msg[2], msg[3]]) as usize;
    while off + 4 <= end {
        let rta_len = u16::from_le_bytes([msg[off], msg[off + 1]]) as usize;
        let rta_type = u16::from_le_bytes([msg[off + 2], msg[off + 3]]);
        if rta_len < 4 || off + rta_len > end {
            break;
        }
        if rta_type == want_type {
            return Some(msg[off + 4..off + rta_len].to_vec());
        }
        off += rta_align(rta_len);
    }
    None
}

fn align_helpers_round_to_four() -> narf_kernel_test::TestResult {
    narf_kernel_test::kt_assert_eq!(nlmsg_align(0), 0);
    narf_kernel_test::kt_assert_eq!(nlmsg_align(1), 4);
    narf_kernel_test::kt_assert_eq!(nlmsg_align(4), 4);
    narf_kernel_test::kt_assert_eq!(nlmsg_align(5), 8);
    narf_kernel_test::kt_assert_eq!(rta_align(6), 8);
    // Every framed message length is 4-byte aligned.
    let msgs = build_dump(&req(RTM_GETLINK, 7, 99));
    for m in &msgs {
        narf_kernel_test::kt_assert_eq!(
            m.len() % NLMSG_ALIGNTO,
            0,
            "message not NLMSG_ALIGN-padded"
        );
    }
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!("net/netlink_route", align_helpers_round_to_four);

fn getlink_dump_has_loopback_and_terminates() -> narf_kernel_test::TestResult {
    let msgs = build_dump(&req(RTM_GETLINK, 42, 1234));
    narf_kernel_test::kt_assert!(msgs.len() >= 2, "expected >=1 NEWLINK + a DONE");

    // First message is an RTM_NEWLINK with echoed seq/pid and NLM_F_MULTI.
    let (_len, mtype, flags, seq, pid) = hdr_of(&msgs[0]);
    narf_kernel_test::kt_assert_eq!(mtype, RTM_NEWLINK);
    narf_kernel_test::kt_assert_eq!(seq, 42);
    narf_kernel_test::kt_assert_eq!(pid, 0, "reply sender is the kernel netlink endpoint");
    narf_kernel_test::kt_assert_ne!(
        flags & NLM_F_MULTI,
        0,
        "dump entries must carry NLM_F_MULTI"
    );

    // The loopback entry names itself "lo" via IFLA_IFNAME. ifinfomsg is
    // 16 bytes: family/pad/type(2)/index(4)/flags(4)/change(4).
    let name = find_rtattr(&msgs[0], 16, IFLA_IFNAME).expect("first link has IFLA_IFNAME");
    narf_kernel_test::kt_assert_eq!(&name, b"lo\0", "ifindex-1 link is the loopback");
    narf_kernel_test::kt_assert_eq!(
        find_rtattr(&msgs[0], 16, IFLA_OPERSTATE).as_deref(),
        Some(&[IF_OPER_UP][..])
    );
    narf_kernel_test::kt_assert_eq!(
        find_rtattr(&msgs[0], 16, IFLA_QDISC).as_deref(),
        Some(&b"noqueue\0"[..])
    );
    narf_kernel_test::kt_assert_eq!(
        find_rtattr(&msgs[0], 16, IFLA_STATS64)
            .expect("link has IFLA_STATS64")
            .len(),
        25 * 8
    );

    // Last message is NLMSG_DONE.
    let (_l, dtype, _f, dseq, _p) = hdr_of(msgs.last().unwrap());
    narf_kernel_test::kt_assert_eq!(dtype, NLMSG_DONE);
    narf_kernel_test::kt_assert_eq!(dseq, 42, "DONE echoes the request seq");
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "net/netlink_route",
    getlink_dump_has_loopback_and_terminates
);

/// `rtnl_fill_stats`, `RTEXT_FILTER_NAME_ONLY`: the statistics are there with 32 bits as well,
/// and a reader that wants the names of the devices alone gets nothing else.
fn getlink_has_both_statistics_or_names_alone() -> narf_kernel_test::TestResult {
    let links = |ext_mask: u32| {
        let mut body = vec![0; 16];
        push_rtattr(
            &mut body,
            dump::IFLA_EXT_MASK as u16,
            &ext_mask.to_ne_bytes(),
        );
        build_dump(&frame_message(
            RTM_GETLINK,
            NLM_F_REQUEST | NLM_F_DUMP,
            43,
            0,
            &body,
        ))
    };
    let all = links(0);
    let wide = find_rtattr(&all[0], 16, IFLA_STATS64).expect("link has IFLA_STATS64");
    let narrow = find_rtattr(&all[0], 16, IFLA_STATS).expect("link has IFLA_STATS");
    narf_kernel_test::kt_assert_eq!(narrow.len(), 24 * 4);
    let halves: Vec<u8> = wide
        .chunks_exact(8)
        .take(24)
        .flat_map(|n| (u64::from_ne_bytes(n.try_into().unwrap()) as u32).to_ne_bytes())
        .collect();
    narf_kernel_test::kt_assert_eq!(narrow, halves);
    // SKIP_STATS, NAME_ONLY.
    let brief = links(1 << 3);
    narf_kernel_test::kt_assert!(find_rtattr(&brief[0], 16, IFLA_STATS).is_none());
    let names = links(1 << 8);
    narf_kernel_test::kt_assert_eq!(names.len(), all.len());
    // The header, `struct ifinfomsg`, and `lo` with its end.
    narf_kernel_test::kt_assert_eq!(names[0].len(), NLMSG_HDRLEN + 16 + 8);
    narf_kernel_test::kt_assert_eq!(
        find_rtattr(&names[0], 16, IFLA_IFNAME).as_deref(),
        Some(&b"lo\0"[..])
    );
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "net/netlink_route",
    getlink_has_both_statistics_or_names_alone
);

fn getlink_point_query_returns_one_non_multipart_link() -> narf_kernel_test::TestResult {
    let mut body = vec![0, 0];
    body.extend_from_slice(&0u16.to_ne_bytes());
    body.extend_from_slice(&1i32.to_ne_bytes());
    body.extend_from_slice(&0u32.to_ne_bytes());
    body.extend_from_slice(&0u32.to_ne_bytes());
    let request = frame_message(RTM_GETLINK, NLM_F_REQUEST, 43, 7, &body);
    let replies = build_dump(&request);
    narf_kernel_test::kt_assert_eq!(replies.len(), 1);
    let hdr = parse_hdr(&replies[0]).unwrap();
    narf_kernel_test::kt_assert_eq!(hdr.msg_type, RTM_NEWLINK);
    narf_kernel_test::kt_assert_eq!(hdr.flags & NLM_F_MULTI, 0);
    narf_kernel_test::kt_assert_eq!(
        find_rtattr(&replies[0], 16, IFLA_IFNAME).as_deref(),
        Some(&b"lo\0"[..])
    );

    // Interface index 999 can belong to a real device in the full suite. Prove the
    // queried positive index is absent instead of assuming a fixed value.
    let (links, _) = enumerate();
    let Some(absent) =
        (2..=i32::MAX).find(|index| !links.iter().any(|link| link.ifindex == *index as u32))
    else {
        return narf_kernel_test::TestResult::Fail("no absent positive test ifindex");
    };
    body[4..8].copy_from_slice(&absent.to_ne_bytes());
    let missing = frame_message(RTM_GETLINK, NLM_F_REQUEST, 44, 7, &body);
    let replies = build_dump(&missing);
    narf_kernel_test::kt_assert_eq!(replies.len(), 1);
    narf_kernel_test::kt_assert_eq!(parse_hdr(&replies[0]).unwrap().msg_type, NLMSG_ERROR);
    narf_kernel_test::kt_assert_eq!(
        i32::from_ne_bytes(
            replies[0][NLMSG_HDRLEN..NLMSG_HDRLEN + 4]
                .try_into()
                .unwrap()
        ),
        -ENODEV
    );
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "net/netlink_route",
    getlink_point_query_returns_one_non_multipart_link
);

fn getaddr_dump_is_well_formed() -> narf_kernel_test::TestResult {
    let msgs = build_dump(&req(RTM_GETADDR, 5, 77));
    narf_kernel_test::kt_assert!(msgs.len() >= 2, "expected >=1 NEWADDR + a DONE");

    // First address is loopback 127.0.0.1/8 with an IFA_LOCAL attribute.
    let (_len, mtype, _flags, seq, _pid) = hdr_of(&msgs[0]);
    narf_kernel_test::kt_assert_eq!(mtype, RTM_NEWADDR);
    narf_kernel_test::kt_assert_eq!(seq, 5);
    // ifaddrmsg is 8 bytes: family/prefixlen/flags/scope/index(4).
    narf_kernel_test::kt_assert_eq!(msgs[0][NLMSG_HDRLEN], AF_INET, "ifa_family = AF_INET");
    narf_kernel_test::kt_assert_eq!(msgs[0][NLMSG_HDRLEN + 1], 8, "loopback prefixlen /8");
    let local = find_rtattr(&msgs[0], 8, IFA_LOCAL).expect("addr has IFA_LOCAL");
    narf_kernel_test::kt_assert_eq!(&local, &[127, 0, 0, 1], "first addr is 127.0.0.1");

    let (_l, dtype, _f, _s, _p) = hdr_of(msgs.last().unwrap());
    narf_kernel_test::kt_assert_eq!(dtype, NLMSG_DONE);
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!("net/netlink_route", getaddr_dump_is_well_formed);

fn getaddr_dump_honors_family_and_ignores_legacy_ifindex() -> narf_kernel_test::TestResult {
    let mut body = [0u8; 8];
    body[0] = AF_INET6;
    let ipv6 = frame_message(RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP, 6, 0, &body);
    let replies = build_dump(&ipv6);
    narf_kernel_test::kt_assert!(replies[..replies.len() - 1]
        .iter()
        .all(|m| m[NLMSG_HDRLEN] == AF_INET6));
    narf_kernel_test::kt_assert_eq!(
        parse_hdr(replies.last().unwrap()).unwrap().msg_type,
        NLMSG_DONE
    );

    // `inet_dump_addr` reads ifa_index only under strict checking.
    body[0] = AF_INET;
    body[4..8].copy_from_slice(&999u32.to_ne_bytes());
    let legacy_index = frame_message(RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP, 7, 0, &body);
    let replies = build_dump(&legacy_index);
    narf_kernel_test::kt_assert_eq!(parse_hdr(&replies[0]).unwrap().msg_type, RTM_NEWADDR);
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "net/netlink_route",
    getaddr_dump_honors_family_and_ignores_legacy_ifindex
);

fn getroute_dump_has_loopback_and_terminates() -> narf_kernel_test::TestResult {
    let msgs = build_dump(&req(RTM_GETROUTE, 19, 88));
    narf_kernel_test::kt_assert!(msgs.len() >= 2, "expected >=1 NEWROUTE + a DONE");

    // Other smokes may have configured interfaces and routes before this one
    // runs, so the loopback route is found by content, not position.
    let Some(lo) = msgs.iter().find(|m| {
        m.len() > NLMSG_HDRLEN + 12
            && m[NLMSG_HDRLEN + 4] == crate::route::TABLE_LOCAL as u8
            && find_rtattr(m, 12, RTA_DST).as_deref() == Some(&[127, 0, 0, 0][..])
    }) else {
        return narf_kernel_test::TestResult::Fail("no 127.0.0.0/8 local route in the dump");
    };
    let (_len, mtype, flags, seq, pid) = hdr_of(lo);
    narf_kernel_test::kt_assert_eq!(mtype, RTM_NEWROUTE);
    narf_kernel_test::kt_assert_eq!(flags & NLM_F_MULTI, NLM_F_MULTI);
    narf_kernel_test::kt_assert_eq!(seq, 19);
    narf_kernel_test::kt_assert_eq!(pid, 0);

    // struct rtmsg is 12 bytes. The always-present synthetic loopback route
    // is AF_INET 127.0.0.0/8, local-table, host-scope, with oif=1.
    narf_kernel_test::kt_assert_eq!(lo[NLMSG_HDRLEN], AF_INET);
    narf_kernel_test::kt_assert_eq!(lo[NLMSG_HDRLEN + 1], 8);
    narf_kernel_test::kt_assert_eq!(lo[NLMSG_HDRLEN + 4], crate::route::TABLE_LOCAL as u8);
    narf_kernel_test::kt_assert_eq!(lo[NLMSG_HDRLEN + 6], crate::route::Scope::Host as u8);
    narf_kernel_test::kt_assert_eq!(lo[NLMSG_HDRLEN + 7], RTN_LOCAL);
    narf_kernel_test::kt_assert_eq!(
        find_rtattr(lo, 12, RTA_DST).as_deref(),
        Some(&[127, 0, 0, 0][..])
    );
    narf_kernel_test::kt_assert_eq!(
        find_rtattr(lo, 12, RTA_OIF).as_deref(),
        Some(&1u32.to_le_bytes()[..])
    );
    narf_kernel_test::kt_assert_eq!(
        find_rtattr(lo, 12, RTA_PREFSRC).as_deref(),
        Some(&[127, 0, 0, 1][..])
    );

    let (_l, dtype, _f, dseq, _p) = hdr_of(msgs.last().unwrap());
    narf_kernel_test::kt_assert_eq!(dtype, NLMSG_DONE);
    narf_kernel_test::kt_assert_eq!(dseq, 19);
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "net/netlink_route",
    getroute_dump_has_loopback_and_terminates
);

/// `inet_rtm_getroute` without RTM_F_FIB_MATCH answers with the route the
/// lookup produced (`rt_fill_info`): rtm_dst_len 32, RTM_F_CLONED, protocol
/// RTPROT_UNSPEC, RTA_TABLE, RTA_DST = the queried address, RTA_OIF, the
/// selected source as RTA_PREFSRC and the gateway, which iproute2 prints as
/// `198.18.44.9 via 10.44.3.1 dev A src 10.44.3.165 ... cache`. RTA_OIF in
/// the request is `fl4.flowi4_oif`, so only routes through that device
/// count. NARF ignored RTA_OIF and returned the FIB entry (`ip route get
/// 192.168.1.1 oif wlan0` printed eth0's `192.168.0.0/22` route).
fn getroute_answers_the_cloned_route_and_honours_oif() -> narf_kernel_test::TestResult {
    fn discard(_: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
        Ok(())
    }
    const RTM_F_CLONED: u32 = 0x200;
    const RTM_F_FIB_MATCH: u32 = 0x2000;
    let net = crate::route::Ipv4Net {
        addr: crate::ipv4::Ipv4Addr([198, 18, 44, 0]),
        prefix_len: 24,
    };
    let devices = [
        ("rtnl-get-a0", [10, 44, 3, 165], [10, 44, 3, 1], 100u32),
        ("rtnl-get-b0", [10, 44, 1, 211], [10, 44, 1, 254], 600),
    ];
    for (i, (name, ip, gateway, metric)) in devices.iter().enumerate() {
        crate::iface::register(name, [0x02, 0, 0, 0, 0x44, i as u8], discard);
        crate::iface::set_link_state(name, true);
        crate::iface::set_iface_ipv4_fields(name, *ip, [0; 4]);
        crate::iface::add_addr(name, *ip, 24);
        crate::route::route_add(crate::route::Route {
            net_ns_id: 0,
            dst: net,
            gateway: Some(crate::ipv4::Ipv4Addr(*gateway).into()),
            iface: alloc::string::String::from(*name),
            src_hint: None,
            metric: *metric,
            scope: crate::route::Scope::Universe,
            table: crate::route::TABLE_MAIN,
            protocol: crate::route::RTPROT_KERNEL,
        });
    }
    let index = |name: &str| crate::iface::ifindex_of(name).unwrap();
    let request = |oif: Option<u32>, flags: u32| {
        let mut body = vec![AF_INET, 32, 0, 0, 0, 0, 0, 0];
        body.extend_from_slice(&flags.to_ne_bytes());
        push_rtattr(&mut body, RTA_DST, &[198, 18, 44, 9]);
        if let Some(oif) = oif {
            push_rtattr(&mut body, RTA_OIF, &oif.to_ne_bytes());
        }
        frame_message(RTM_GETROUTE, NLM_F_REQUEST, 64, 8, &body)
    };
    let check = |reply: &[Vec<u8>], (name, ip, gateway, _): (&str, [u8; 4], [u8; 4], u32)| {
        let [msg] = reply else {
            return false;
        };
        let flags = &msg[NLMSG_HDRLEN + 8..NLMSG_HDRLEN + 12];
        let flags = u32::from_ne_bytes(flags.try_into().unwrap());
        hdr_of(msg).1 == RTM_NEWROUTE
            && msg[NLMSG_HDRLEN + 1] == 32
            && msg[NLMSG_HDRLEN + 5] == 0
            && msg[NLMSG_HDRLEN + 7] == RTN_UNICAST
            && flags & RTM_F_CLONED != 0
            && find_rtattr(msg, 12, RTA_DST).as_deref() == Some(&[198, 18, 44, 9][..])
            && find_rtattr(msg, 12, RTA_OIF).as_deref() == Some(&index(name).to_ne_bytes()[..])
            && find_rtattr(msg, 12, RTA_GATEWAY).as_deref() == Some(&gateway[..])
            && find_rtattr(msg, 12, RTA_PREFSRC).as_deref() == Some(&ip[..])
    };
    let plain = build_dump(&request(None, 0));
    let bound = build_dump(&request(Some(index(devices[1].0)), 0));
    let fib = build_dump(&request(None, RTM_F_FIB_MATCH));
    let bound_fib = build_dump(&request(Some(index(devices[1].0)), RTM_F_FIB_MATCH));
    for (name, _, _, _) in devices {
        crate::route::route_delete(net, name, crate::route::TABLE_MAIN);
    }
    if !check(&plain[..], devices[0]) {
        return narf_kernel_test::TestResult::Fail(
            "RTM_GETROUTE did not answer a cloned /32 route",
        );
    }
    if !check(&bound[..], devices[1]) {
        return narf_kernel_test::TestResult::Fail("RTM_GETROUTE ignored RTA_OIF");
    }
    // RTM_F_FIB_MATCH still answers the FIB entry itself.
    narf_kernel_test::kt_assert_eq!(fib.len(), 1);
    narf_kernel_test::kt_assert_eq!(fib[0][NLMSG_HDRLEN + 1], 24);
    for (reply, (name, _, _, metric)) in [(fib, devices[0]), (bound_fib, devices[1])] {
        narf_kernel_test::kt_assert_eq!(reply.len(), 1);
        narf_kernel_test::kt_assert_eq!(hdr_of(&reply[0]).1, RTM_NEWROUTE);
        narf_kernel_test::kt_assert_eq!(
            find_rtattr(&reply[0], 12, RTA_OIF).as_deref(),
            Some(&index(name).to_ne_bytes()[..])
        );
        narf_kernel_test::kt_assert_eq!(
            find_rtattr(&reply[0], 12, RTA_PRIORITY).as_deref(),
            Some(&metric.to_ne_bytes()[..])
        );
    }
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "net/getroute-cloned",
    getroute_answers_the_cloned_route_and_honours_oif
);

fn getroute_point_query_uses_longest_prefix_match() -> narf_kernel_test::TestResult {
    fn discard(_: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
        Ok(())
    }

    let name = "rtnl-route-query0";
    crate::iface::register(name, [0x02, 0, 0, 0, 4, 1], discard);
    let ifindex = crate::iface::ifindex_of(name).unwrap();
    for (network, prefix, gateway) in [
        ([198, 18, 0, 0], 16, [192, 0, 2, 16]),
        ([198, 18, 7, 0], 24, [192, 0, 2, 24]),
    ] {
        crate::route::route_add(crate::route::Route {
            net_ns_id: 0,
            dst: crate::route::Ipv4Net {
                addr: crate::ipv4::Ipv4Addr(network),
                prefix_len: prefix,
            },
            gateway: Some(crate::ipv4::Ipv4Addr(gateway).into()),
            iface: alloc::string::String::from(name),
            src_hint: None,
            metric: 0,
            scope: crate::route::Scope::Universe,
            table: crate::route::TABLE_MAIN,
            protocol: crate::route::RTPROT_KERNEL,
        });
    }

    // `ip route get fibmatch`: RTM_F_FIB_MATCH asks for the FIB entry itself.
    let mut body = vec![AF_INET, 32, 0, 0, crate::route::TABLE_MAIN as u8, 0, 0, 0];
    body.extend_from_slice(&0x2000u32.to_ne_bytes());
    push_rtattr(&mut body, RTA_DST, &[198, 18, 7, 99]);
    let request = frame_message(RTM_GETROUTE, NLM_F_REQUEST, 62, 8, &body);
    let replies = build_dump(&request);
    narf_kernel_test::kt_assert_eq!(replies.len(), 1);
    let hdr = parse_hdr(&replies[0]).unwrap();
    narf_kernel_test::kt_assert_eq!(hdr.msg_type, RTM_NEWROUTE);
    narf_kernel_test::kt_assert_eq!(hdr.flags & NLM_F_MULTI, 0);
    narf_kernel_test::kt_assert_eq!(replies[0][NLMSG_HDRLEN + 1], 24);
    narf_kernel_test::kt_assert_eq!(
        find_rtattr(&replies[0], 12, RTA_DST).as_deref(),
        Some(&[198, 18, 7, 0][..])
    );
    narf_kernel_test::kt_assert_eq!(
        find_rtattr(&replies[0], 12, RTA_GATEWAY).as_deref(),
        Some(&[192, 0, 2, 24][..])
    );
    narf_kernel_test::kt_assert_eq!(
        find_rtattr(&replies[0], 12, RTA_OIF).as_deref(),
        Some(&ifindex.to_ne_bytes()[..])
    );

    crate::route::route_delete(
        crate::route::Ipv4Net {
            addr: crate::ipv4::Ipv4Addr([198, 18, 0, 0]),
            prefix_len: 16,
        },
        name,
        crate::route::TABLE_MAIN,
    );
    crate::route::route_delete(
        crate::route::Ipv4Net {
            addr: crate::ipv4::Ipv4Addr([198, 18, 7, 0]),
            prefix_len: 24,
        },
        name,
        crate::route::TABLE_MAIN,
    );
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "net/netlink_route",
    getroute_point_query_uses_longest_prefix_match
);

fn getroute_dump_honors_table_filter() -> narf_kernel_test::TestResult {
    let mut body = [0u8; 12];
    body[0] = AF_INET;
    body[4] = crate::route::TABLE_MAIN as u8;
    let request = frame_message(RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP, 63, 0, &body);
    // `inet_dump_fib` applies rtm_table only under NETLINK_GET_STRICT_CHK
    // (`ip_valid_fib_dump_req`); a legacy dump ignores it and lets the caller
    // filter, as iproute2 does.
    let replies = build_get_in(0, &request, true, false, None, true);
    narf_kernel_test::kt_assert_eq!(
        parse_hdr(replies.last().unwrap()).unwrap().msg_type,
        NLMSG_DONE
    );
    for reply in &replies[..replies.len() - 1] {
        narf_kernel_test::kt_assert_eq!(parse_hdr(reply).unwrap().msg_type, RTM_NEWROUTE);
        narf_kernel_test::kt_assert_eq!(reply[NLMSG_HDRLEN + 4], crate::route::TABLE_MAIN as u8);
    }
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!("net/netlink_route", getroute_dump_honors_table_filter);

/// `ip route show proto dhcp`: a strict IPv4 dump with `rtm_protocol` set
/// keeps the routes installed with that protocol (`fib_dump_info_fnhe` /
/// `fn_trie_dump_leaf` compare `fa->fa_info->fib_protocol`). NARF compared
/// RTPROT_KERNEL for every route, so the filter matched only kernel routes.
fn getroute_dump_filters_by_the_routes_protocol() -> narf_kernel_test::TestResult {
    fn discard(_: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
        Ok(())
    }
    const RTPROT_DHCP: u8 = 16;
    let name = "rtnl-proto0";
    crate::iface::register(name, [0x02, 0, 0, 0, 0x16, 1], discard);
    let ifindex = crate::iface::ifindex_of(name).unwrap();
    let net = crate::route::Ipv4Net {
        addr: crate::ipv4::Ipv4Addr([198, 18, 16, 0]),
        prefix_len: 24,
    };
    crate::route::route_add(crate::route::Route {
        net_ns_id: 0,
        dst: net,
        gateway: Some(crate::ipv4::Ipv4Addr([192, 0, 2, 16]).into()),
        iface: alloc::string::String::from(name),
        src_hint: None,
        metric: 100,
        scope: crate::route::Scope::Universe,
        table: crate::route::TABLE_MAIN,
        protocol: RTPROT_DHCP,
    });
    let dump = |protocol: u8| {
        let mut body = [0u8; 12];
        body[0] = AF_INET;
        body[5] = protocol;
        let request = frame_message(RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP, 64, 0, &body);
        build_get_in(0, &request, true, false, None, true)
            .into_iter()
            .filter(|m| {
                parse_hdr(m).is_some_and(|h| h.msg_type == RTM_NEWROUTE)
                    && find_rtattr(m, 12, RTA_OIF).as_deref() == Some(&ifindex.to_ne_bytes()[..])
            })
            .count()
    };
    let (dhcp, kernel) = (dump(RTPROT_DHCP), dump(RTPROT_KERNEL));
    crate::route::route_delete(net, name, crate::route::TABLE_MAIN);
    narf_kernel_test::kt_assert_eq!(dhcp, 1);
    narf_kernel_test::kt_assert_eq!(kernel, 0);
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "net/route-proto-filter",
    getroute_dump_filters_by_the_routes_protocol
);

fn newneigh_wire_layout_carries_ipv4_destination_and_mac() -> narf_kernel_test::TestResult {
    let msg = build_newneigh(
        &NeighInfo {
            family: AF_INET,
            dst: &[192, 0, 2, 1],
            mac: Some([0x02, 0, 0, 0, 0, 1]),
            ifindex: 3,
            state: NUD_STALE,
            flags: 0,
            usage: Default::default(),
        },
        31,
        0,
    );
    let (_len, mtype, flags, seq, pid) = hdr_of(&msg);
    narf_kernel_test::kt_assert_eq!(mtype, RTM_NEWNEIGH);
    narf_kernel_test::kt_assert_eq!(flags, NLM_F_MULTI);
    narf_kernel_test::kt_assert_eq!(seq, 31);
    narf_kernel_test::kt_assert_eq!(pid, 0);
    narf_kernel_test::kt_assert_eq!(msg[NLMSG_HDRLEN], AF_INET);
    narf_kernel_test::kt_assert_eq!(
        i32::from_ne_bytes(msg[NLMSG_HDRLEN + 4..NLMSG_HDRLEN + 8].try_into().unwrap()),
        3
    );
    narf_kernel_test::kt_assert_eq!(
        u16::from_ne_bytes(msg[NLMSG_HDRLEN + 8..NLMSG_HDRLEN + 10].try_into().unwrap()),
        NUD_STALE
    );
    narf_kernel_test::kt_assert_eq!(
        find_rtattr(&msg, 12, NDA_DST).as_deref(),
        Some(&[192, 0, 2, 1][..])
    );
    narf_kernel_test::kt_assert_eq!(
        find_rtattr(&msg, 12, NDA_LLADDR).as_deref(),
        Some(&[0x02, 0, 0, 0, 0, 1][..])
    );
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "net/netlink_route",
    newneigh_wire_layout_carries_ipv4_destination_and_mac
);

fn getneigh_dump_terminates() -> narf_kernel_test::TestResult {
    let msgs = build_dump(&req(RTM_GETNEIGH, 44, 12));
    narf_kernel_test::kt_assert_eq!(hdr_of(msgs.last().unwrap()).1, NLMSG_DONE);
    narf_kernel_test::kt_assert!(msgs
        .iter()
        .all(|msg| matches!(hdr_of(msg).1, RTM_NEWNEIGH | NLMSG_DONE)));
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!("net/netlink_route", getneigh_dump_terminates);

/// `inet_fill_ifaddr`: every IPv4 RTM_NEWADDR carries the 32-bit IFA_FLAGS
/// and IFA_CACHEINFO; a static address is IFA_F_PERMANENT with infinite
/// lifetimes. systemd-resolved rejects an address message without IFA_FLAGS.
fn ipv4_address_message_carries_ifa_flags_and_cacheinfo() -> narf_kernel_test::TestResult {
    let addr = AddrInfo {
        ifindex: 1,
        prefix_len: 8,
        addr: [127, 0, 0, 1],
        peer: [127, 0, 0, 1],
        secondary: false,
        given: 0,
        label: "lo".into(),
    };
    let msg = build_newaddr(&addr, 3, 0);
    let flags = find_rtattr(&msg, 8, IFA_FLAGS).expect("IFA_FLAGS present");
    narf_kernel_test::kt_assert_eq!(flags, IFA_F_PERMANENT.to_ne_bytes());
    narf_kernel_test::kt_assert_eq!(u32::from(msg[NLMSG_HDRLEN + 2]), IFA_F_PERMANENT);
    let ci = find_rtattr(&msg, 8, IFA_CACHEINFO).expect("IFA_CACHEINFO present");
    narf_kernel_test::kt_assert_eq!(ci.len(), 16);
    narf_kernel_test::kt_assert_eq!(&ci[0..4], &u32::MAX.to_ne_bytes());
    narf_kernel_test::kt_assert_eq!(&ci[4..8], &u32::MAX.to_ne_bytes());
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "net/netlink_route",
    ipv4_address_message_carries_ifa_flags_and_cacheinfo
);

/// `inet6_fill_ifaddr`: a SLAAC address with finite lifetimes is not
/// IFA_F_PERMANENT and reports its remaining lifetimes.
fn ipv6_address_message_with_lifetimes_is_not_permanent() -> narf_kernel_test::TestResult {
    const SECOND_NS: u64 = 1_000_000_000;
    let now = narf_scheduler::narf_time::monotonic_ns();
    let addr = crate::ipv6::addrs::Ipv6IfAddr {
        iface: "eth0".into(),
        addr: [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
        prefix_len: 64,
        state: crate::ipv6::addrs::AddrState::Tentative,
        scope: crate::ipv6::addrs::AddrScope::Global,
        preferred_deadline_ns: now + 1800 * SECOND_NS,
        valid_deadline_ns: now + 3600 * SECOND_NS,
        temporary: true,
    };
    let msg = build_newaddr_v6(&addr, 2, 1, 0);
    let flags = find_rtattr(&msg, 8, IFA_FLAGS).expect("IFA_FLAGS present");
    let flags = u32::from_ne_bytes(flags[..4].try_into().unwrap());
    narf_kernel_test::kt_assert_eq!(flags, IFA_F_TENTATIVE | IFA_F_TEMPORARY);
    narf_kernel_test::kt_assert_eq!(u32::from(msg[NLMSG_HDRLEN + 2]), flags);
    let ci = find_rtattr(&msg, 8, IFA_CACHEINFO).expect("IFA_CACHEINFO present");
    let seconds = |at: usize| u32::from_ne_bytes(ci[at..at + 4].try_into().unwrap());
    // `ifa_prefered`, `ifa_valid`.
    narf_kernel_test::kt_assert!((1700..=1800).contains(&seconds(0)));
    narf_kernel_test::kt_assert!((3500..=3600).contains(&seconds(4)));
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "net/netlink_route",
    ipv6_address_message_with_lifetimes_is_not_permanent
);

/// A notification echoed from an `RTM_NEWADDR` request without IFA_FLAGS or
/// IFA_CACHEINFO gains both, as `rtmsg_ifa` would have emitted them.
fn address_notification_is_completed_with_flags() -> narf_kernel_test::TestResult {
    let mut body = vec![AF_INET, 24, 0, 0];
    body.extend_from_slice(&2u32.to_ne_bytes());
    push_rtattr(&mut body, IFA_LOCAL, &[10, 0, 0, 2]);
    let mut msg = frame_message(RTM_NEWADDR, 0, 0, 0, &body);
    complete_addr_notification(&mut msg);
    narf_kernel_test::kt_assert_eq!(
        u32::from_ne_bytes(msg[0..4].try_into().unwrap()) as usize,
        msg.len()
    );
    let flags = find_rtattr(&msg, 8, IFA_FLAGS).expect("IFA_FLAGS appended");
    narf_kernel_test::kt_assert_eq!(flags, IFA_F_PERMANENT.to_ne_bytes());
    narf_kernel_test::kt_assert!(find_rtattr(&msg, 8, IFA_CACHEINFO).is_some());
    narf_kernel_test::kt_assert!(find_rtattr(&msg, 8, IFA_LOCAL).is_some());
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "net/netlink_route",
    address_notification_is_completed_with_flags
);

fn ipv6_address_message_uses_linux_ifaddr_layout() -> narf_kernel_test::TestResult {
    let addr = crate::ipv6::addrs::Ipv6IfAddr {
        iface: "eth0".into(),
        addr: [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        prefix_len: 64,
        state: crate::ipv6::addrs::AddrState::Preferred,
        scope: crate::ipv6::addrs::AddrScope::Global,
        preferred_deadline_ns: u64::MAX,
        valid_deadline_ns: u64::MAX,
        temporary: false,
    };
    let msg = build_newaddr_v6(&addr, 7, 46, 0);
    narf_kernel_test::kt_assert_eq!(hdr_of(&msg).1, RTM_NEWADDR);
    narf_kernel_test::kt_assert_eq!(msg[NLMSG_HDRLEN], AF_INET6);
    narf_kernel_test::kt_assert_eq!(msg[NLMSG_HDRLEN + 1], 64);
    narf_kernel_test::kt_assert_eq!(msg[NLMSG_HDRLEN + 2], 0x80);
    narf_kernel_test::kt_assert_eq!(
        u32::from_ne_bytes(msg[NLMSG_HDRLEN + 4..NLMSG_HDRLEN + 8].try_into().unwrap()),
        7
    );
    narf_kernel_test::kt_assert_eq!(
        find_rtattr(&msg, 8, IFA_ADDRESS).as_deref(),
        Some(&addr.addr[..])
    );
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "net/netlink_route",
    ipv6_address_message_uses_linux_ifaddr_layout
);

/// `inet6_fill_ifaddr` → `put_ifaddrmsg(skb, plen, flags, rt_scope(ifa->scope),
/// ifindex)` (`net/ipv6/addrconf.c`): `ifa_scope` is an `RT_SCOPE_*` value,
/// not the `IPV6_ADDR_*` scope bits `/proc/net/if_inet6` prints. `rt_scope()`
/// (`include/net/addrconf.h`) maps IFA_HOST → RT_SCOPE_HOST (254), IFA_LINK →
/// RT_SCOPE_LINK (253), IFA_SITE → RT_SCOPE_SITE (200), anything else →
/// RT_SCOPE_UNIVERSE (0). A ULA (fc00::/7) is global scope
/// (`__ipv6_addr_type`). iproute2 prints 0x20 as "scope 32".
fn ipv6_address_scope_is_an_rt_scope() -> narf_kernel_test::TestResult {
    use crate::ipv6::addrs::{AddrScope, AddrState, Ipv6IfAddr};
    let mk = |addr: [u8; 16], scope: AddrScope| Ipv6IfAddr {
        iface: "eth0".into(),
        addr,
        prefix_len: 64,
        state: AddrState::Preferred,
        scope,
        preferred_deadline_ns: u64::MAX,
        valid_deadline_ns: u64::MAX,
        temporary: false,
    };
    let cases: [([u8; 16], AddrScope, u8); 5] = [
        (
            [
                0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x55, 0x65, 0x7b, 0x7b, 0x9a, 0xbe, 0xb7, 0xb1,
            ],
            AddrScope::LinkLocal,
            253,
        ),
        (
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            AddrScope::Host,
            254,
        ),
        (
            [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            AddrScope::Global,
            0,
        ),
        (
            [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            AddrScope::UniqueLocal,
            0,
        ),
        // fec0::/10 is IPV6_ADDR_SITELOCAL → RT_SCOPE_SITE.
        (
            [0xfe, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            AddrScope::Global,
            200,
        ),
    ];
    for (addr, scope, want) in cases {
        let msg = build_newaddr_v6(&mk(addr, scope), 2, 1, 0);
        narf_kernel_test::kt_assert_eq!(msg[NLMSG_HDRLEN + 3], want);
    }
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!("net/ipv6-ifa-scope", ipv6_address_scope_is_an_rt_scope);

/// `rt6_add_dflt_router` installs an RA's default route with RTPROT_RA,
/// metric `accept_ra_defrtr_metric` (IP6_RT_PRIO_USER, 1024), RTF_EXPIRES
/// and the RA's router preference; `rt6_fill_node` reports `rtm_protocol`
/// as installed, RTA_PREF on every route and the remaining lifetime in
/// RTA_CACHEINFO, so iproute2 prints `proto ra metric 1024 expires ...
/// pref high`. An RTM_NEWROUTE keeps its `rtm_protocol` (NetworkManager
/// installs its RA routes as `proto ra`), and without RTA_PRIORITY gets
/// metric 1024 (`ip6_route_info_create`). NARF reported every IPv6 route as
/// `proto kernel` without a preference or lifetime, and stored metric 0.
fn ipv6_ra_and_requested_routes_keep_protocol_metric_and_pref() -> narf_kernel_test::TestResult {
    fn discard(_: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
        Ok(())
    }
    const RTPROT_RA: u8 = 9;
    const RTA_PREF: u16 = 20;
    const RTA_CACHEINFO: u16 = 12;
    let name = "rtnl-v6-ra0";
    crate::iface::register(name, [0x02, 0, 0, 0, 9, 1], discard);
    let ifindex = crate::iface::ifindex_of(name).unwrap();
    let router = [
        0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x84, 0x43, 0x42, 0xff, 0xfe, 0xa5, 0x25, 0x61,
    ];
    // RA: hop limit 64, router preference high (prf 01), lifetime 1800 s.
    let mut ra = [0u8; 16];
    ra[0] = 134;
    ra[4] = 64;
    ra[5] = 0x08;
    ra[6..8].copy_from_slice(&1800u16.to_be_bytes());
    let now = narf_scheduler::narf_time::monotonic_ns();
    let _ = crate::ipv6::ndp::on_ra_in(0, name, router, &ra, now);

    let cap = narf_capabilities::Cap::<crate::AdminCap, narf_capabilities::Invoke>::bootstrap_with(
        &crate::creator::creator(),
    )
    .expect("creator-gated mint (#1538)");
    let admin = crate::AdminHandle::new(cap, alloc::string::String::from(name));
    let prefix = [0x20, 1, 0x0d, 0xb8, 0, 0x45, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let mut body = vec![
        AF_INET6,
        64,
        0,
        0,
        crate::route::TABLE_MAIN as u8,
        RTPROT_RA,
        0,
        RTN_UNICAST,
    ];
    body.extend_from_slice(&0u32.to_ne_bytes());
    push_rtattr(&mut body, RTA_DST, &prefix);
    push_rtattr(&mut body, RTA_OIF, &ifindex.to_ne_bytes());
    crate::iface::set_link_state(name, true);
    let request = frame_message(
        RTM_NEWROUTE,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        211,
        1,
        &body,
    );
    let added = build_replies_authorized(&request, Some(&admin)).unwrap();
    narf_kernel_test::kt_assert_eq!(
        i32::from_ne_bytes(added[0][NLMSG_HDRLEN..NLMSG_HDRLEN + 4].try_into().unwrap()),
        0
    );

    let mut dump = vec![AF_INET6, 0, 0, 0, 0, 0, 0, 0];
    dump.extend_from_slice(&0u32.to_ne_bytes());
    let msgs = build_dump(&frame_message(
        RTM_GETROUTE,
        NLM_F_REQUEST | NLM_F_DUMP,
        212,
        1,
        &dump,
    ));
    let ours = |m: &&Vec<u8>| {
        hdr_of(m).1 == RTM_NEWROUTE
            && find_rtattr(m, 12, RTA_OIF).as_deref() == Some(&ifindex.to_ne_bytes()[..])
    };
    let default = msgs
        .iter()
        .filter(ours)
        .find(|m| find_rtattr(m, 12, RTA_GATEWAY).as_deref() == Some(&router[..]))
        .cloned();
    let requested = msgs
        .iter()
        .filter(ours)
        .find(|m| find_rtattr(m, 12, RTA_DST).as_deref() == Some(&prefix[..]))
        .cloned();
    crate::ipv6::route::remove(&[0; 16], 0, name);
    crate::ipv6::route::remove(&prefix, 64, name);
    let (Some(default), Some(requested)) = (default, requested) else {
        return narf_kernel_test::TestResult::Fail("RA default or requested route missing");
    };
    let priority = |m: &Vec<u8>| {
        find_rtattr(m, 12, RTA_PRIORITY).map(|v| u32::from_ne_bytes(v[..4].try_into().unwrap()))
    };
    if default[NLMSG_HDRLEN + 5] != RTPROT_RA || priority(&default) != Some(1024) {
        return narf_kernel_test::TestResult::Fail("RA default route is not proto ra metric 1024");
    }
    if find_rtattr(&default, 12, RTA_PREF).as_deref() != Some(&[1][..]) {
        return narf_kernel_test::TestResult::Fail("RA default route lost the router preference");
    }
    let expires = find_rtattr(&default, 12, RTA_CACHEINFO)
        .map(|ci| u32::from_ne_bytes(ci[8..12].try_into().unwrap()));
    if expires.is_none_or(|e| e == 0) {
        return narf_kernel_test::TestResult::Fail("RA default route reports no lifetime");
    }
    if requested[NLMSG_HDRLEN + 5] != RTPROT_RA || priority(&requested) != Some(1024) {
        return narf_kernel_test::TestResult::Fail(
            "RTM_NEWROUTE lost rtm_protocol or the IP6_RT_PRIO_USER default metric",
        );
    }
    if find_rtattr(&requested, 12, RTA_PREF).as_deref() != Some(&[0][..]) {
        return narf_kernel_test::TestResult::Fail("IPv6 route has no RTA_PREF (medium)");
    }
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "net/ipv6-ra-route",
    ipv6_ra_and_requested_routes_keep_protocol_metric_and_pref
);

fn ipv6_route_message_reports_gateway_and_oif() -> narf_kernel_test::TestResult {
    let route = crate::ipv6::route::Route {
        prefix: [0; 16],
        prefix_len: 0,
        gateway: Some([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
        iface: "eth0".into(),
        metric: 100,
        valid_deadline_ns: 0,
        protocol: crate::ipv6::route::RTPROT_KERNEL,
        pref: crate::ipv6::route::PREF_MEDIUM,
    };
    let node = Node6 {
        table: crate::route::TABLE_MAIN,
        kind: RTN_UNICAST,
        rtm_flags: 0,
        metrics: Metrics::default(),
        mtu: None,
        prefsrc: None,
        hops: &[Hop6 {
            route: &route,
            ifindex: 7,
            weight: 1,
            flags: 0,
        }],
        nh: None,
        packets: None,
    };
    let msg = build_route_v6(&node, 47, 0);
    narf_kernel_test::kt_assert_eq!(hdr_of(&msg).1, RTM_NEWROUTE);
    narf_kernel_test::kt_assert_eq!(msg[NLMSG_HDRLEN], AF_INET6);
    narf_kernel_test::kt_assert_eq!(
        find_rtattr(&msg, 12, RTA_OIF).as_deref(),
        Some(&7u32.to_ne_bytes()[..])
    );
    narf_kernel_test::kt_assert_eq!(
        find_rtattr(&msg, 12, RTA_GATEWAY).as_deref(),
        route.gateway.as_ref().map(|gateway| &gateway[..])
    );
    narf_kernel_test::kt_assert!(find_rtattr(&msg, 12, RTA_DST).is_none());
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "net/netlink_route",
    ipv6_route_message_reports_gateway_and_oif
);

/// `rt6_dump_route`: a destination that was redirected is listed as a cloned
/// route, by a strict request only if that asks for RTM_F_CLONED, which then
/// lists nothing else.
fn redirected_ipv6_destination_is_a_cloned_route() -> narf_kernel_test::TestResult {
    use crate::ipv6::route;
    const RTM_F_CLONED: u32 = 0x200;
    fn discard(_: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
        Ok(())
    }
    let name = "rtnl-v6-cache0";
    let router = |last| [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last];
    let prefix = [0x20, 1, 0x0d, 0xb8, 0, 0x46, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let mut dst = prefix;
    dst[15] = 9;
    crate::iface::register(name, [0x02, 0, 0, 0, 9, 2], discard);
    let ifindex = crate::iface::ifindex_of(name).unwrap();
    route::add(route::Route {
        prefix,
        prefix_len: 48,
        gateway: Some(router(1)),
        iface: name.into(),
        metric: 100,
        valid_deadline_ns: 0,
        protocol: route::RTPROT_BOOT,
        pref: route::PREF_MEDIUM,
    });
    let redirected = route::redirect_in(0, name, router(1), dst, router(2));
    // (cloned, prefix length, destination, gateway) of each route by `name`.
    let list = |rtm_flags: u32, strict_check: bool| {
        let mut body = vec![AF_INET6, 0, 0, 0, 0, 0, 0, 0];
        body.extend_from_slice(&rtm_flags.to_ne_bytes());
        let request = frame_message(RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP, 213, 1, &body);
        let options = ReplyOptions {
            strict_check,
            ..ReplyOptions::default()
        };
        build_replies_with_options(&request, None, options)
            .unwrap_or_default()
            .iter()
            .filter(|m| {
                hdr_of(m).1 == RTM_NEWROUTE
                    && find_rtattr(m, 12, RTA_OIF).as_deref() == Some(&ifindex.to_ne_bytes()[..])
            })
            .map(|m| {
                let at = NLMSG_HDRLEN + 8;
                let flags = u32::from_ne_bytes([m[at], m[at + 1], m[at + 2], m[at + 3]]);
                (
                    flags & RTM_F_CLONED != 0,
                    m[NLMSG_HDRLEN + 1],
                    find_rtattr(m, 12, RTA_DST),
                    find_rtattr(m, 12, RTA_GATEWAY),
                )
            })
            .collect::<Vec<_>>()
    };
    let (all, configured, cloned) = (list(0, false), list(0, true), list(RTM_F_CLONED, true));
    crate::iface::unregister(name);
    let parent = (false, 48, Some(prefix.to_vec()), Some(router(1).to_vec()));
    let exception = (true, 128, Some(dst.to_vec()), Some(router(2).to_vec()));
    if !redirected || all != [parent.clone(), exception.clone()] {
        return narf_kernel_test::TestResult::Fail("a redirect is not listed beside its route");
    }
    if configured != [parent] || cloned != [exception] {
        return narf_kernel_test::TestResult::Fail(
            "a strict dump does not keep routes and exceptions apart",
        );
    }
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "net/netlink_route",
    redirected_ipv6_destination_is_a_cloned_route
);

/// `neigh_dump_table` walks the one IPv4 neighbour table the stack resolves
/// with (`arp_tbl`): `ip neigh` lists what `/proc/net/arp` lists, each entry
/// with its NUD state, and NDA_LLADDR only for a valid (`NUD_VALID`) entry
/// (`neigh_fill_info`). NARF dumped a separate table only RTM_NEWNEIGH
/// wrote, so `ip neigh` on the desktop showed no IPv4 neighbour at all.
fn ipv4_neighbor_dump_reports_the_resolver_table() -> narf_kernel_test::TestResult {
    fn discard(_: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
        Ok(())
    }
    let name = "rtnl-neigh-dump0";
    crate::iface::register(name, [0x02, 0, 0, 0, 8, 1], discard);
    let ifindex = crate::iface::ifindex_of(name).unwrap();
    let resolved = [10, 43, 0, 1];
    let mac = [0x86, 0x43, 0x42, 0xa5, 0x25, 0x61];
    let resolving = [10, 43, 0, 125];
    crate::arp_cache::insert(name, resolved, mac);
    crate::arp_cache::mark_incomplete(name, resolving);

    let mut body = vec![AF_INET, 0, 0, 0];
    body.extend_from_slice(&[0u8; 8]);
    let request = frame_message(RTM_GETNEIGH, NLM_F_REQUEST | NLM_F_DUMP, 46, 12, &body);
    let msgs = build_dump(&request);
    let ours: Vec<&Vec<u8>> = msgs
        .iter()
        .filter(|m| {
            hdr_of(m).1 == RTM_NEWNEIGH
                && i32::from_ne_bytes(m[NLMSG_HDRLEN + 4..NLMSG_HDRLEN + 8].try_into().unwrap())
                    == ifindex as i32
        })
        .collect();
    let find = |ip: [u8; 4]| {
        ours.iter()
            .find(|m| find_rtattr(m, 12, NDA_DST).as_deref() == Some(&ip[..]))
            .copied()
    };
    let state = |m: &Vec<u8>| u16::from_ne_bytes([m[NLMSG_HDRLEN + 8], m[NLMSG_HDRLEN + 9]]);
    let Some(complete) = find(resolved) else {
        return narf_kernel_test::TestResult::Fail("resolved ARP entry missing from ip neigh");
    };
    narf_kernel_test::kt_assert_eq!(complete[NLMSG_HDRLEN], AF_INET);
    narf_kernel_test::kt_assert_eq!(state(complete), NUD_REACHABLE);
    narf_kernel_test::kt_assert_eq!(
        find_rtattr(complete, 12, NDA_LLADDR).as_deref(),
        Some(&mac[..])
    );
    let Some(incomplete) = find(resolving) else {
        return narf_kernel_test::TestResult::Fail("resolving ARP entry missing from ip neigh");
    };
    narf_kernel_test::kt_assert_eq!(state(incomplete), NUD_INCOMPLETE);
    narf_kernel_test::kt_assert!(find_rtattr(incomplete, 12, NDA_LLADDR).is_none());
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "net/neigh-dump",
    ipv4_neighbor_dump_reports_the_resolver_table
);

fn getneigh_dump_honors_ifindex_filter() -> narf_kernel_test::TestResult {
    // `neigh_valid_dump_req`: the device filter is NDA_IFINDEX (8), not
    // ndm_ifindex.
    let mut body = vec![0u8; 12];
    push_rtattr(&mut body, 8, &99u32.to_ne_bytes());
    let request = frame_message(RTM_GETNEIGH, NLM_F_REQUEST | NLM_F_DUMP, 45, 12, &body);
    let msgs = build_dump(&request);
    narf_kernel_test::kt_assert_eq!(msgs.len(), 1);
    narf_kernel_test::kt_assert_eq!(hdr_of(&msgs[0]).1, NLMSG_DONE);
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!("net/netlink_route", getneigh_dump_honors_ifindex_filter);

fn getrule_dump_has_linux_default_rules() -> narf_kernel_test::TestResult {
    let msgs = build_dump(&req(RTM_GETRULE, 52, 9));
    narf_kernel_test::kt_assert_eq!(msgs.len(), 6);
    let expected = [
        (AF_INET, crate::route::TABLE_LOCAL, 0u32),
        (AF_INET, crate::route::TABLE_MAIN, 32_766u32),
        (AF_INET, crate::route::TABLE_DEFAULT, 32_767u32),
        (AF_INET6, crate::route::TABLE_LOCAL, 0u32),
        (AF_INET6, crate::route::TABLE_MAIN, 32_766u32),
    ];
    for (msg, (family, table, priority)) in msgs.iter().zip(expected) {
        narf_kernel_test::kt_assert_eq!(hdr_of(msg).1, RTM_NEWRULE);
        narf_kernel_test::kt_assert_eq!(msg[NLMSG_HDRLEN], family);
        narf_kernel_test::kt_assert_eq!(u32::from(msg[NLMSG_HDRLEN + 4]), table);
        narf_kernel_test::kt_assert_eq!(
            find_rtattr(msg, 12, FRA_PRIORITY),
            (priority != 0).then(|| priority.to_ne_bytes().to_vec())
        );
        narf_kernel_test::kt_assert_eq!(
            find_rtattr(msg, 12, FRA_TABLE).as_deref(),
            Some(&table.to_ne_bytes()[..])
        );
    }
    narf_kernel_test::kt_assert_eq!(hdr_of(msgs.last().unwrap()).1, NLMSG_DONE);
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!("net/netlink_route", getrule_dump_has_linux_default_rules);

fn getqdisc_reports_noqueue_for_loopback() -> narf_kernel_test::TestResult {
    // `tc_dump_qdisc` parses a full struct tcmsg; a shorter request is -EINVAL.
    let msgs = build_dump(&frame_message(
        RTM_GETQDISC,
        NLM_F_REQUEST | NLM_F_DUMP,
        61,
        4,
        &[0u8; 20],
    ));
    narf_kernel_test::kt_assert!(msgs.len() >= 2);
    narf_kernel_test::kt_assert_eq!(hdr_of(&msgs[0]).1, RTM_NEWQDISC);
    narf_kernel_test::kt_assert_eq!(
        i32::from_ne_bytes(
            msgs[0][NLMSG_HDRLEN + 4..NLMSG_HDRLEN + 8]
                .try_into()
                .unwrap()
        ),
        1
    );
    narf_kernel_test::kt_assert_eq!(
        find_rtattr(&msgs[0], 20, TCA_KIND).as_deref(),
        Some(&b"noqueue\0"[..])
    );
    narf_kernel_test::kt_assert_eq!(hdr_of(msgs.last().unwrap()).1, NLMSG_DONE);
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!("net/netlink_route", getqdisc_reports_noqueue_for_loopback);

fn getqdisc_dump_is_of_the_device_and_handle_asked_for() -> narf_kernel_test::TestResult {
    // `tc_dump_qdisc` stops at a device other than tcm_ifindex, and
    // `tc_qdisc_dump_ignore` leaves out a qdisc with another handle.
    let dump = |ifindex: i32, handle: u32| {
        let mut body = [0u8; 20];
        body[4..8].copy_from_slice(&ifindex.to_ne_bytes());
        body[8..12].copy_from_slice(&handle.to_ne_bytes());
        build_dump(&frame_message(
            RTM_GETQDISC,
            NLM_F_REQUEST | NLM_F_DUMP,
            62,
            20,
            &body,
        ))
    };
    let of_loopback = dump(1, 0);
    narf_kernel_test::kt_assert_eq!(of_loopback.len(), 2);
    narf_kernel_test::kt_assert_eq!(hdr_of(&of_loopback[0]).1, RTM_NEWQDISC);
    narf_kernel_test::kt_assert_eq!(
        of_loopback[0][NLMSG_HDRLEN + 4..NLMSG_HDRLEN + 8],
        1i32.to_ne_bytes()
    );
    for (ifindex, handle) in [(0x0FFF_FFFF, 0), (1, 0x7777_0000)] {
        let none = dump(ifindex, handle);
        narf_kernel_test::kt_assert_eq!(none.len(), 1);
        narf_kernel_test::kt_assert_eq!(hdr_of(&none[0]).1, NLMSG_DONE);
    }
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "net/netlink_route",
    getqdisc_dump_is_of_the_device_and_handle_asked_for
);

fn absent_optional_collections_return_empty_completed_dumps() -> narf_kernel_test::TestResult {
    // Each request carries its full family header. RTM_GETADDRLABEL is only
    // registered for PF_INET6 and RTM_GETMDB only for PF_BRIDGE.
    // Filters and actions do not exist yet, and nobody made a nexthop object.
    for (msg_type, family, hdrlen) in [
        (RTM_GETTFILTER, 0, 20),
        (RTM_GETACTION, 0, 4),
        (RTM_GETNEXTHOP, 0, 8),
    ] {
        let mut body = vec![0u8; hdrlen];
        body[0] = family;
        let request = frame_message(
            msg_type,
            NLM_F_REQUEST | NLM_F_DUMP,
            msg_type as u32,
            0,
            &body,
        );
        let msgs = build_dump(&request);
        narf_kernel_test::kt_assert_eq!(msgs.len(), 1, "type {msg_type} was not an empty dump");
        let hdr = parse_hdr(&msgs[0]).unwrap();
        narf_kernel_test::kt_assert_eq!(hdr.msg_type, NLMSG_DONE);
        narf_kernel_test::kt_assert_eq!(hdr.seq, msg_type as u32);
    }
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "net/netlink_route",
    absent_optional_collections_return_empty_completed_dumps
);

fn getaddrlabel_reports_the_default_table() -> narf_kernel_test::TestResult {
    // Linux seeds ten defaults (`ip6addrlbl_init_table`).
    let mut body = vec![0u8; 12];
    body[0] = AF_INET6;
    let request = frame_message(RTM_GETADDRLABEL, NLM_F_REQUEST | NLM_F_DUMP, 71, 0, &body);
    let msgs = build_dump(&request);
    narf_kernel_test::kt_assert!(msgs.len() >= 11, "defaults plus DONE: {}", msgs.len());
    narf_kernel_test::kt_assert_eq!(hdr_of(&msgs[0]).1, 72); // RTM_NEWADDRLABEL
    narf_kernel_test::kt_assert_eq!(hdr_of(msgs.last().unwrap()).1, NLMSG_DONE);
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!("net/netlink_route", getaddrlabel_reports_the_default_table);

/// `ipv6_addr_label`: the longest prefix decides, each namespace has a table of its own
/// (RTM_NEWADDRLABEL), which ends with it.
fn an_address_has_the_label_of_its_longest_prefix() -> narf_kernel_test::TestResult {
    const NET: u64 = 0x6e73_616c;
    let address = |text: &str| -> [u8; 16] {
        text.parse::<core::net::Ipv6Addr>()
            .map_or([0; 16], |addr| addr.octets())
    };
    let label_of = |net: u64, addr: &[u8; 16]| addrlabel::label_of(net, addr, 0);
    let labels = [
        ("::1", 0),
        ("2001:db8::1", 1),
        ("2002::1", 2),
        ("::7", 3),
        ("::ffff:10.0.0.1", 4),
        ("fd00::1", 5),
        ("2001::1", 6),
        ("2001:10::1", 7),
        ("fec0::1", 11),
        // `::` has no type of its own, and no more has the entry `::/96`.
        ("::", 3),
    ];
    for (text, label) in labels {
        narf_kernel_test::kt_assert_eq!(label_of(NET, &address(text)), label);
    }
    let own = address("fd00:77::1");
    // `struct ifaddrlblmsg`, IFAL_ADDRESS and IFAL_LABEL.
    let mut body = vec![AF_INET6, 0, 32, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    push_rtattr(&mut body, 1, &address("fd00:77::"));
    push_rtattr(&mut body, 2, &99u32.to_ne_bytes());
    let answer = request_in(NET, 72, NLM_F_CREATE, &body);
    let (there, elsewhere) = (label_of(NET, &own), label_of(0, &own));
    // Those of the defaults that nobody touched are the same in a table of its own.
    let kept = labels.map(|(text, label)| label_of(NET, &address(text)) == label);
    addrlabel::remove_namespace(NET);
    narf_kernel_test::kt_assert_eq!((answer, there, elsewhere), (0, 99, 5));
    narf_kernel_test::kt_assert_eq!(kept, [true; 10]);
    narf_kernel_test::kt_assert_eq!(label_of(NET, &own), 5);
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "net/netlink_route",
    an_address_has_the_label_of_its_longest_prefix
);

fn unsupported_request_yields_eopnotsupp_error() -> narf_kernel_test::TestResult {
    // RTM_GETLINK is 18; use a bogus type the responder doesn't handle.
    let bogus: u16 = 999;
    let msgs = build_dump(&req(bogus, 8, 55));
    narf_kernel_test::kt_assert_eq!(msgs.len(), 1, "error dump is a single message");
    let (_len, mtype, _flags, seq, pid) = hdr_of(&msgs[0]);
    narf_kernel_test::kt_assert_eq!(mtype, NLMSG_ERROR);
    narf_kernel_test::kt_assert_eq!(seq, 8);
    narf_kernel_test::kt_assert_eq!(pid, 0);
    // nlmsgerr.error is the first i32 of the payload: -EOPNOTSUPP.
    let err = i32::from_le_bytes([
        msgs[0][NLMSG_HDRLEN],
        msgs[0][NLMSG_HDRLEN + 1],
        msgs[0][NLMSG_HDRLEN + 2],
        msgs[0][NLMSG_HDRLEN + 3],
    ]);
    narf_kernel_test::kt_assert_eq!(err, -EOPNOTSUPP, "error payload carries -EOPNOTSUPP");
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "net/netlink_route",
    unsupported_request_yields_eopnotsupp_error
);

fn batched_requests_keep_sequence_and_ack_independent() -> narf_kernel_test::TestResult {
    let mut first = req(RTM_GETLINK, 101, 77);
    first[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP | NLM_F_ACK).to_le_bytes());
    let second = req(RTM_GETADDR, 202, 77);
    first.extend_from_slice(&second);

    let replies = build_replies(&first).expect("valid batched datagram");
    narf_kernel_test::kt_assert!(replies.iter().any(|m| {
        let h = parse_hdr(m).unwrap();
        h.msg_type == RTM_NEWLINK && h.seq == 101
    }));
    // A dump that starts is never ACKed, even with NLM_F_ACK
    // (`__netlink_dump_start` returns -EINTR; `netlink_rcv_skb` skips).
    narf_kernel_test::kt_assert!(!replies.iter().any(|m| {
        let h = parse_hdr(m).unwrap();
        h.msg_type == NLMSG_ERROR && h.seq == 101
    }));
    narf_kernel_test::kt_assert!(replies.iter().any(|m| {
        let h = parse_hdr(m).unwrap();
        h.msg_type == RTM_NEWADDR && h.seq == 202
    }));
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "net/netlink_route",
    batched_requests_keep_sequence_and_ack_independent
);

// Linux `netlink_rcv_skb` stops at a header whose nlmsg_len is below
// NLMSG_HDRLEN or past the end of the buffer: no reply, and sendmsg still
// returns the full length (request content never fails the send).
fn malformed_message_length_ends_the_walk_silently() -> narf_kernel_test::TestResult {
    let mut message = req(RTM_GETLINK, 1, 0);
    message[0..4].copy_from_slice(&15u32.to_le_bytes());
    narf_kernel_test::kt_assert_eq!(build_replies(&message).unwrap().len(), 0);

    message[0..4].copy_from_slice(&1024u32.to_le_bytes());
    narf_kernel_test::kt_assert_eq!(build_replies(&message).unwrap().len(), 0);

    // Messages before the malformed one are still processed.
    let mut batch = req(RTM_GETLINK, 2, 0);
    let mut bad = req(RTM_GETLINK, 3, 0);
    bad[0..4].copy_from_slice(&4u32.to_le_bytes());
    batch.extend_from_slice(&bad);
    let replies = build_replies(&batch).unwrap();
    narf_kernel_test::kt_assert!(!replies.is_empty());
    narf_kernel_test::kt_assert!(replies.iter().all(|m| parse_hdr(m).unwrap().seq == 2));
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "net/netlink_route",
    malformed_message_length_ends_the_walk_silently
);

// iproute2 `ip addr` sends its RTM_GETADDR dump in a zero-padded buffer: the
// 24-byte request then 128 zero bytes (a trailing nlmsg_len == 0 header). Linux
// answers the dump and ignores the padding; NARF failed the send with EINVAL
// ("Cannot send dump request: Invalid argument").
fn iproute2_zero_padded_getaddr_dump_is_answered() -> narf_kernel_test::TestResult {
    let body = [0u8; 8]; // struct ifaddrmsg, AF_UNSPEC
    let mut datagram = frame_message(RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP, 9, 0, &body);
    narf_kernel_test::kt_assert_eq!(datagram.len(), 24);
    datagram.resize(152, 0);
    let replies = build_replies(&datagram).unwrap();
    narf_kernel_test::kt_assert_eq!(
        parse_hdr(replies.last().unwrap()).unwrap().msg_type,
        NLMSG_DONE
    );
    narf_kernel_test::kt_assert!(replies.iter().all(|m| parse_hdr(m).unwrap().seq == 9));

    // A trailing fragment shorter than a header is ignored the same way.
    let mut short = frame_message(RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP, 10, 0, &body);
    short.extend_from_slice(&[0u8; 7]);
    let replies = build_replies(&short).unwrap();
    narf_kernel_test::kt_assert_eq!(
        parse_hdr(replies.last().unwrap()).unwrap().msg_type,
        NLMSG_DONE
    );
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "net/netlink_route",
    iproute2_zero_padded_getaddr_dump_is_answered
);

fn delegated_admin_can_set_mtu_but_unprivileged_socket_gets_eperm() -> narf_kernel_test::TestResult
{
    fn discard(_: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
        Ok(())
    }

    let name = "rtnl-admin-test0";
    crate::iface::register(name, [0x02, 0, 0, 0, 1, 1], discard);
    let ifindex = crate::iface::ifindex_of(name).unwrap();

    let mut body = Vec::new();
    body.push(0);
    body.push(0);
    body.extend_from_slice(&0u16.to_ne_bytes());
    body.extend_from_slice(&(ifindex as i32).to_ne_bytes());
    body.extend_from_slice(&0u32.to_ne_bytes());
    body.extend_from_slice(&0u32.to_ne_bytes());
    push_rtattr(&mut body, IFLA_MTU, &9000u32.to_ne_bytes());
    let request = frame_message(RTM_SETLINK, NLM_F_REQUEST | NLM_F_ACK, 99, 42, &body);

    let denied = build_replies(&request).unwrap();
    narf_kernel_test::kt_assert_eq!(
        i32::from_ne_bytes(
            denied[0][NLMSG_HDRLEN..NLMSG_HDRLEN + 4]
                .try_into()
                .unwrap()
        ),
        -EPERM
    );
    let ext_denied = build_replies_with_options(
        &request,
        None,
        ReplyOptions {
            ext_ack: true,
            ..ReplyOptions::default()
        },
    )
    .unwrap();
    // `rtnetlink_rcv_msg` refuses a sender without CAP_NET_ADMIN with a bare
    // -EPERM: no NL_SET_ERR_MSG, so no extended-ACK message and no
    // NLM_F_ACK_TLVS.
    let ext_hdr = parse_hdr(&ext_denied[0]).unwrap();
    narf_kernel_test::kt_assert_eq!(ext_hdr.flags & NLM_F_ACK_TLVS, 0);
    let echoed_len = parse_hdr(&request).unwrap().len as usize;
    narf_kernel_test::kt_assert_eq!(
        find_rtattr(
            &ext_denied[0],
            4 + nlmsg_align(echoed_len),
            NLMSGERR_ATTR_MSG
        ),
        None
    );
    let capped = build_replies_with_options(
        &request,
        None,
        ReplyOptions {
            ext_ack: true,
            cap_ack: true,
            strict_check: false,
            net_admin: false,
            nets: None,
            portid: 0,
            room: None,
        },
    )
    .unwrap();
    let capped_hdr = parse_hdr(&capped[0]).unwrap();
    narf_kernel_test::kt_assert_ne!(capped_hdr.flags & NLM_F_CAPPED, 0);
    narf_kernel_test::kt_assert_eq!(capped_hdr.flags & NLM_F_ACK_TLVS, 0);
    narf_kernel_test::kt_assert_eq!(find_rtattr(&capped[0], 20, NLMSGERR_ATTR_MSG), None);

    let cap = narf_capabilities::Cap::<crate::AdminCap, narf_capabilities::Invoke>::bootstrap_with(
        &crate::creator::creator(),
    )
    .expect("creator-gated mint (#1538)");
    let admin = crate::AdminHandle::new(cap, alloc::string::String::from(name));
    let allowed = build_replies_authorized(&request, Some(&admin)).unwrap();
    narf_kernel_test::kt_assert_eq!(
        i32::from_ne_bytes(
            allowed[0][NLMSG_HDRLEN..NLMSG_HDRLEN + 4]
                .try_into()
                .unwrap()
        ),
        0
    );
    narf_kernel_test::kt_assert_eq!(crate::iface::lookup(name).unwrap().mtu, 9000);
    let notifications = successful_mutation_notifications(&request, &allowed);
    narf_kernel_test::kt_assert_eq!(notifications.len(), 1);
    narf_kernel_test::kt_assert_eq!(notifications[0].0, 1);
    let event = parse_hdr(&notifications[0].1).unwrap();
    narf_kernel_test::kt_assert_eq!(event.msg_type, RTM_NEWLINK);
    narf_kernel_test::kt_assert_eq!(event.flags, 0);
    narf_kernel_test::kt_assert_eq!(event.seq, 0);
    narf_kernel_test::kt_assert_eq!(event.pid, 0);
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "net/netlink_route",
    delegated_admin_can_set_mtu_but_unprivileged_socket_gets_eperm
);

fn setlink_notification_reports_complete_post_mutation_link_state() -> narf_kernel_test::TestResult
{
    fn discard(_: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
        Ok(())
    }

    let name = "rtnl-link-event0";
    crate::iface::register(name, [0x02, 0, 0, 0, 1, 2], discard);
    narf_kernel_test::kt_assert!(crate::iface::set_link_metadata(name, true, None, None));
    let ifindex = crate::iface::ifindex_of(name).unwrap();

    // NetworkManager changes only IFF_UP. The multicast RTM_NEWLINK must be
    // the kernel's full resulting view, not this intentionally sparse request.
    let mut body = vec![0, 0];
    body.extend_from_slice(&0u16.to_ne_bytes());
    body.extend_from_slice(&(ifindex as i32).to_ne_bytes());
    body.extend_from_slice(&IFF_UP.to_ne_bytes());
    body.extend_from_slice(&IFF_UP.to_ne_bytes());
    let request = frame_message(RTM_SETLINK, NLM_F_REQUEST | NLM_F_ACK, 100, 42, &body);

    let cap = narf_capabilities::Cap::<crate::AdminCap, narf_capabilities::Invoke>::bootstrap_with(
        &crate::creator::creator(),
    )
    .expect("creator-gated mint (#1538)");
    let admin = crate::AdminHandle::new(cap, alloc::string::String::from(name));
    let replies = build_replies_authorized(&request, Some(&admin)).unwrap();
    let notifications = successful_mutation_notifications_in(0, &request, &replies);
    narf_kernel_test::kt_assert_eq!(notifications.len(), 1);
    narf_kernel_test::kt_assert_eq!(notifications[0].0, 1);

    let message = &notifications[0].1;
    let event = parse_hdr(message).unwrap();
    narf_kernel_test::kt_assert_eq!(event.msg_type, RTM_NEWLINK);
    narf_kernel_test::kt_assert_eq!(event.flags, 0);
    narf_kernel_test::kt_assert_eq!(event.seq, 0);
    narf_kernel_test::kt_assert_eq!(event.pid, 0);
    let flags = u32::from_ne_bytes(message[24..28].try_into().unwrap());
    narf_kernel_test::kt_assert_eq!(
        flags & (IFF_UP | IFF_RUNNING | IFF_LOWER_UP),
        IFF_UP | IFF_RUNNING | IFF_LOWER_UP
    );
    narf_kernel_test::kt_assert_eq!(
        find_rtattr(message, 16, IFLA_OPERSTATE).as_deref(),
        Some(&[IF_OPER_UP][..])
    );
    narf_kernel_test::kt_assert_eq!(
        find_rtattr(message, 16, IFLA_CARRIER).as_deref(),
        Some(&[1][..])
    );
    narf_kernel_test::kt_assert_eq!(
        find_rtattr(message, 16, IFLA_IFNAME).as_deref(),
        Some(&b"rtnl-link-event0\0"[..])
    );
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "net/netlink_route",
    setlink_notification_reports_complete_post_mutation_link_state
);

fn strict_check_rejects_short_dump_and_accepts_typed_request() -> narf_kernel_test::TestResult {
    // A strict dump's validation error is the NLMSG_DONE payload
    // (`netlink_dump_done`), not an NLMSG_ERROR.
    let short = frame_message(RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP, 120, 0, &[0]);
    let denied = build_replies_with_options(
        &short,
        None,
        ReplyOptions {
            strict_check: true,
            ..ReplyOptions::default()
        },
    )
    .unwrap();
    narf_kernel_test::kt_assert_eq!(parse_hdr(&denied[0]).unwrap().msg_type, NLMSG_DONE);
    narf_kernel_test::kt_assert_eq!(
        i32::from_ne_bytes(
            denied[0][NLMSG_HDRLEN..NLMSG_HDRLEN + 4]
                .try_into()
                .unwrap()
        ),
        -EINVAL
    );

    let body = [AF_INET, 0, 0, 0, 0, 0, 0, 0];
    let typed = frame_message(RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP, 121, 0, &body);
    let allowed = build_replies_with_options(
        &typed,
        None,
        ReplyOptions {
            strict_check: true,
            ..ReplyOptions::default()
        },
    )
    .unwrap();
    narf_kernel_test::kt_assert_eq!(parse_hdr(&allowed[0]).unwrap().msg_type, RTM_NEWADDR);
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "net/netlink_route",
    strict_check_rejects_short_dump_and_accepts_typed_request
);

fn delegated_admin_can_add_and_delete_ipv4_route() -> narf_kernel_test::TestResult {
    fn discard(_: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
        Ok(())
    }

    let name = "rtnl-route-admin0";
    crate::iface::register(name, [0x02, 0, 0, 0, 2, 1], discard);
    crate::iface::set_link_state(name, true);
    let ifindex = crate::iface::ifindex_of(name).unwrap();
    let cap = narf_capabilities::Cap::<crate::AdminCap, narf_capabilities::Invoke>::bootstrap_with(
        &crate::creator::creator(),
    )
    .expect("creator-gated mint (#1538)");
    let admin = crate::AdminHandle::new(cap, alloc::string::String::from(name));

    let route_request = |kind| {
        let mut body = vec![
            AF_INET,
            24,
            0,
            0,
            crate::route::TABLE_MAIN as u8,
            RTPROT_KERNEL,
            crate::route::Scope::Link as u8,
            RTN_UNICAST,
        ];
        body.extend_from_slice(&0u32.to_ne_bytes());
        push_rtattr(&mut body, RTA_DST, &[198, 51, 100, 0]);
        push_rtattr(&mut body, RTA_OIF, &ifindex.to_ne_bytes());
        let flags = NLM_F_REQUEST
            | NLM_F_ACK
            | if kind == RTM_NEWROUTE {
                NLM_F_CREATE | NLM_F_EXCL
            } else {
                0
            };
        frame_message(kind, flags, 105, 1, &body)
    };

    let add = build_replies_authorized(&route_request(RTM_NEWROUTE), Some(&admin)).unwrap();
    narf_kernel_test::kt_assert_eq!(
        i32::from_ne_bytes(add[0][NLMSG_HDRLEN..NLMSG_HDRLEN + 4].try_into().unwrap()),
        0
    );
    narf_kernel_test::kt_assert!(crate::route::route_list().iter().any(|route| {
        route.iface == name && route.dst.addr.0 == [198, 51, 100, 0] && route.dst.prefix_len == 24
    }));
    let duplicate = build_replies_authorized(&route_request(RTM_NEWROUTE), Some(&admin)).unwrap();
    narf_kernel_test::kt_assert_eq!(
        i32::from_ne_bytes(
            duplicate[0][NLMSG_HDRLEN..NLMSG_HDRLEN + 4]
                .try_into()
                .unwrap()
        ),
        -EEXIST
    );

    let delete = build_replies_authorized(&route_request(RTM_DELROUTE), Some(&admin)).unwrap();
    narf_kernel_test::kt_assert_eq!(
        i32::from_ne_bytes(
            delete[0][NLMSG_HDRLEN..NLMSG_HDRLEN + 4]
                .try_into()
                .unwrap()
        ),
        0
    );
    narf_kernel_test::kt_assert!(!crate::route::route_list().iter().any(|route| {
        route.iface == name && route.dst.addr.0 == [198, 51, 100, 0] && route.dst.prefix_len == 24
    }));
    let missing = build_replies_authorized(&route_request(RTM_DELROUTE), Some(&admin)).unwrap();
    narf_kernel_test::kt_assert_eq!(
        i32::from_ne_bytes(
            missing[0][NLMSG_HDRLEN..NLMSG_HDRLEN + 4]
                .try_into()
                .unwrap()
        ),
        // `fib_table_delete` answers a missing route with -ESRCH.
        -ESRCH
    );
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "net/netlink_route",
    delegated_admin_can_add_and_delete_ipv4_route
);

/// NetworkManager adds every IPv4 address with IFA_F_NOPREFIXROUTE (0x200)
/// in IFA_FLAGS and installs the prefix route itself, at the device's route
/// metric (eth0 100, wlan0 600). Linux `fib_add_ifaddr` adds the kernel's
/// metric-0 prefix route only without that flag, and `fib_del_ifaddr`
/// removes only the kernel's own prefix route. NARF ignored the flag: with
/// eth0 and wlan0 in one /22 the desktop had two metric-0 prefix routes, so
/// which device carried LAN traffic was decided by insertion order instead
/// of NM's metrics.
fn ipv4_noprefixroute_address_installs_no_prefix_route() -> narf_kernel_test::TestResult {
    fn discard(_: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
        Ok(())
    }
    const IFA_F_NOPREFIXROUTE: u32 = 0x200;
    let name = "rtnl-v4-nopfx0";
    crate::iface::register(name, [0x02, 0, 0, 0, 7, 1], discard);
    // `fib_add_ifaddr` gives only a device that is up a prefix route.
    crate::iface::set_link_state(name, true);
    let ifindex = crate::iface::ifindex_of(name).unwrap();
    let cap = narf_capabilities::Cap::<crate::AdminCap, narf_capabilities::Invoke>::bootstrap_with(
        &crate::creator::creator(),
    )
    .expect("creator-gated mint (#1538)");
    let admin = crate::AdminHandle::new(cap, alloc::string::String::from(name));
    let addr = [10, 41, 3, 165];
    let net = crate::route::Ipv4Net {
        addr: crate::ipv4::Ipv4Addr([10, 41, 0, 0]),
        prefix_len: 22,
    };
    let addr_request = |kind, flags: Option<u32>| {
        let mut body = vec![AF_INET, 22, 0, 0];
        body.extend_from_slice(&ifindex.to_ne_bytes());
        push_rtattr(&mut body, IFA_LOCAL, &addr);
        push_rtattr(&mut body, IFA_ADDRESS, &addr);
        if let Some(flags) = flags {
            push_rtattr(&mut body, IFA_FLAGS, &flags.to_ne_bytes());
        }
        let nl_flags = NLM_F_REQUEST
            | NLM_F_ACK
            | if kind == RTM_NEWADDR {
                NLM_F_CREATE | NLM_F_REPLACE
            } else {
                0
            };
        frame_message(kind, nl_flags, 207, 1, &body)
    };
    let errno_of = |replies: &Vec<Vec<u8>>| {
        i32::from_ne_bytes(
            replies[0][NLMSG_HDRLEN..NLMSG_HDRLEN + 4]
                .try_into()
                .unwrap(),
        )
    };
    let kernel_prefix_route = || {
        crate::route::route_list().iter().any(|route| {
            route.iface == name
                && route.dst == net
                && route.metric == 0
                && route.protocol == crate::route::RTPROT_KERNEL
        })
    };

    let add = build_replies_authorized(
        &addr_request(RTM_NEWADDR, Some(IFA_F_NOPREFIXROUTE)),
        Some(&admin),
    )
    .unwrap();
    narf_kernel_test::kt_assert_eq!(errno_of(&add), 0);
    narf_kernel_test::kt_assert!(crate::iface::is_local_addr_in(0, addr));
    if kernel_prefix_route() {
        return narf_kernel_test::TestResult::Fail(
            "IFA_F_NOPREFIXROUTE address installed a kernel prefix route",
        );
    }
    // NM's own prefix route at the device metric survives the address's
    // removal: `fib_del_ifaddr` only removes the kernel's.
    crate::route::route_add(crate::route::Route {
        net_ns_id: 0,
        dst: net,
        gateway: None,
        iface: alloc::string::String::from(name),
        src_hint: None,
        metric: 100,
        scope: crate::route::Scope::Link,
        table: crate::route::TABLE_MAIN,
        protocol: 4, // RTPROT_STATIC, as NetworkManager installs it
    });
    let del = build_replies_authorized(&addr_request(RTM_DELADDR, None), Some(&admin)).unwrap();
    narf_kernel_test::kt_assert_eq!(errno_of(&del), 0);
    let nm_route_kept = crate::route::route_list()
        .iter()
        .any(|route| route.iface == name && route.dst == net && route.metric == 100);
    crate::route::route_delete(net, name, crate::route::TABLE_MAIN);
    if !nm_route_kept {
        return narf_kernel_test::TestResult::Fail(
            "deleting the address removed NM's metric-100 prefix route",
        );
    }
    // Without the flag the kernel's prefix route is installed as before.
    let add = build_replies_authorized(&addr_request(RTM_NEWADDR, None), Some(&admin)).unwrap();
    narf_kernel_test::kt_assert_eq!(errno_of(&add), 0);
    narf_kernel_test::kt_assert!(kernel_prefix_route());
    let del = build_replies_authorized(&addr_request(RTM_DELADDR, None), Some(&admin)).unwrap();
    narf_kernel_test::kt_assert_eq!(errno_of(&del), 0);
    narf_kernel_test::kt_assert!(!kernel_prefix_route());
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "net/ifa-noprefixroute",
    ipv4_noprefixroute_address_installs_no_prefix_route
);

fn delegated_admin_can_add_and_delete_ipv6_address_and_route() -> narf_kernel_test::TestResult {
    fn discard(_: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
        Ok(())
    }

    let name = "rtnl-v6-admin0";
    crate::iface::register(name, [0x02, 0, 0, 0, 6, 1], discard);
    let ifindex = crate::iface::ifindex_of(name).unwrap();
    let cap = narf_capabilities::Cap::<crate::AdminCap, narf_capabilities::Invoke>::bootstrap_with(
        &crate::creator::creator(),
    )
    .expect("creator-gated mint (#1538)");
    let admin = crate::AdminHandle::new(cap, alloc::string::String::from(name));
    let addr = [0x20, 1, 0x0d, 0xb8, 0, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let prefix = [0x20, 1, 0x0d, 0xb8, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

    let addr_request = |kind| {
        let mut body = vec![AF_INET6, 64, 0, 0];
        body.extend_from_slice(&ifindex.to_ne_bytes());
        push_rtattr(&mut body, IFA_ADDRESS, &addr);
        let flags = NLM_F_REQUEST
            | NLM_F_ACK
            | if kind == RTM_NEWADDR {
                NLM_F_CREATE | NLM_F_EXCL
            } else {
                0
            };
        frame_message(kind, flags, 205, 1, &body)
    };
    // `inet6_ifa_notify`: the change tells of the address itself.
    static TOLD: narf_lib::sync::IrqSafeSpinLock<Vec<u32>> =
        narf_lib::sync::IrqSafeSpinLock::new(Vec::new());
    fn hear(_net_ns_id: u64, group_mask: u32, message: &[u8]) {
        let addr = find_rtattr(message, 8, IFA_ADDRESS).unwrap_or_default();
        if hdr_of(message).1 == RTM_NEWADDR && addr.starts_with(&[0x20, 1, 0x0d, 0xb8, 0, 6]) {
            TOLD.lock().push(group_mask);
        }
    }
    let prior = install_event_sink(hear);
    let add_addr = build_replies_authorized(&addr_request(RTM_NEWADDR), Some(&admin)).unwrap();
    match prior {
        Some(sink) => {
            install_event_sink(sink);
        }
        None => clear_event_sink(),
    }
    let told = core::mem::take(&mut *TOLD.lock());
    narf_kernel_test::kt_assert_eq!(
        i32::from_ne_bytes(
            add_addr[0][NLMSG_HDRLEN..NLMSG_HDRLEN + 4]
                .try_into()
                .unwrap()
        ),
        0
    );
    narf_kernel_test::kt_assert!(crate::ipv6::addrs::is_local_on(name, &addr));
    let addr_events = successful_mutation_notifications(&addr_request(RTM_NEWADDR), &add_addr);
    narf_kernel_test::kt_assert!(addr_events.is_empty());
    narf_kernel_test::kt_assert_eq!(told, [1u32 << (9 - 1)]);

    crate::iface::set_link_state(name, true);
    let route_request = |kind| {
        let mut body = vec![
            AF_INET6,
            64,
            0,
            0,
            crate::route::TABLE_MAIN as u8,
            RTPROT_KERNEL,
            0,
            RTN_UNICAST,
        ];
        body.extend_from_slice(&0u32.to_ne_bytes());
        push_rtattr(&mut body, RTA_DST, &prefix);
        push_rtattr(&mut body, RTA_OIF, &ifindex.to_ne_bytes());
        let flags = NLM_F_REQUEST
            | NLM_F_ACK
            | if kind == RTM_NEWROUTE {
                NLM_F_CREATE | NLM_F_EXCL
            } else {
                0
            };
        frame_message(kind, flags, 206, 1, &body)
    };
    let request = route_request(RTM_NEWROUTE);
    let options = ReplyOptions::default();
    let (add_route, route_events) =
        build_replies_and_notifications_in(0, &request, Some(&admin), options).unwrap();
    narf_kernel_test::kt_assert_eq!(
        i32::from_ne_bytes(
            add_route[0][NLMSG_HDRLEN..NLMSG_HDRLEN + 4]
                .try_into()
                .unwrap()
        ),
        0
    );
    narf_kernel_test::kt_assert!(crate::ipv6::route::list_all()
        .iter()
        .any(|route| { route.iface == name && route.prefix == prefix && route.prefix_len == 64 }));
    narf_kernel_test::kt_assert_eq!(route_events.len(), 1);
    narf_kernel_test::kt_assert_eq!(route_events[0].0, 1u32 << (11 - 1));

    let del_route = build_replies_authorized(&route_request(RTM_DELROUTE), Some(&admin)).unwrap();
    narf_kernel_test::kt_assert_eq!(
        i32::from_ne_bytes(
            del_route[0][NLMSG_HDRLEN..NLMSG_HDRLEN + 4]
                .try_into()
                .unwrap()
        ),
        0
    );
    let del_addr = build_replies_authorized(&addr_request(RTM_DELADDR), Some(&admin)).unwrap();
    narf_kernel_test::kt_assert_eq!(
        i32::from_ne_bytes(
            del_addr[0][NLMSG_HDRLEN..NLMSG_HDRLEN + 4]
                .try_into()
                .unwrap()
        ),
        0
    );
    narf_kernel_test::kt_assert!(!crate::ipv6::addrs::is_local_on(name, &addr));
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "net/netlink_route",
    delegated_admin_can_add_and_delete_ipv6_address_and_route
);

/// `inet6_ifa_notify`: the event of a new address says that it is tentative
/// still, and another follows when its duplicate address detection ends.
fn ipv6_address_events_follow_duplicate_detection() -> narf_kernel_test::TestResult {
    fn discard(_: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
        Ok(())
    }
    static CAPTURED: narf_lib::sync::IrqSafeSpinLock<Vec<(u32, Vec<u8>)>> =
        narf_lib::sync::IrqSafeSpinLock::new(Vec::new());
    fn capture(_net_ns_id: u64, group_mask: u32, message: &[u8]) {
        CAPTURED.lock().push((group_mask, message.to_vec()));
    }
    const TENTATIVE: u32 = IFA_F_TENTATIVE | IFA_F_PERMANENT;
    const FAILED: u32 = TENTATIVE | 0x08;
    let name = "rtnl-v6-dad0";
    crate::iface::register(name, [0x02, 0, 0, 0, 6, 2], discard);
    let ifindex = crate::iface::ifindex_of(name).unwrap();
    let cap = narf_capabilities::Cap::<crate::AdminCap, narf_capabilities::Invoke>::bootstrap_with(
        &crate::creator::creator(),
    )
    .expect("creator-gated mint (#1538)");
    let admin = crate::AdminHandle::new(cap, alloc::string::String::from(name));
    let addr = [0x20, 1, 0x0d, 0xb8, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let mut body = vec![AF_INET6, 64, 0, 0];
    body.extend_from_slice(&ifindex.to_ne_bytes());
    push_rtattr(&mut body, IFA_ADDRESS, &addr);
    let flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
    let request = frame_message(RTM_NEWADDR, flags, 214, 1, &body);
    CAPTURED.lock().clear();
    let prior = install_event_sink(capture);
    let _ = build_replies_authorized(&request, Some(&admin));
    let added = core::mem::take(&mut *CAPTURED.lock());
    crate::ipv6::slaac::dad_failed(name, &addr);
    match prior {
        Some(sink) => {
            install_event_sink(sink);
        }
        None => clear_event_sink(),
    }
    crate::iface::unregister(name);
    // The IFA_FLAGS of each event about the address.
    let states = |events: &[(u32, Vec<u8>)]| -> Vec<Option<Vec<u8>>> {
        events
            .iter()
            .filter(|(group, m)| {
                *group == 1 << (9 - 1)
                    && hdr_of(m).1 == RTM_NEWADDR
                    && find_rtattr(m, 8, IFA_ADDRESS).as_deref() == Some(&addr[..])
            })
            .map(|(_, m)| find_rtattr(m, 8, IFA_FLAGS))
            .collect()
    };
    let ended = core::mem::take(&mut *CAPTURED.lock());
    if states(&added) != [Some(TENTATIVE.to_ne_bytes().to_vec())] {
        return narf_kernel_test::TestResult::Fail("a new address is not announced as tentative");
    }
    if states(&ended) != [Some(FAILED.to_ne_bytes().to_vec())] {
        return narf_kernel_test::TestResult::Fail("a duplicate address is not announced");
    }
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "net/netlink_route",
    ipv6_address_events_follow_duplicate_detection
);

/// `addrconf_dad_completed`: an autoconfigured address that is used without
/// duplicate address detection is announced too, once. `inet6_rtm_newaddr`
/// takes the lifetimes of IFA_CACHEINFO.
fn ipv6_address_used_at_once_is_announced() -> narf_kernel_test::TestResult {
    use narf_lib::sysctl::ipv6::{all, set_all, set_device, Key};
    static CAPTURED: narf_lib::sync::IrqSafeSpinLock<Vec<Vec<u8>>> =
        narf_lib::sync::IrqSafeSpinLock::new(Vec::new());
    fn discard(_: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
        Ok(())
    }
    fn capture(_net_ns_id: u64, _group_mask: u32, message: &[u8]) {
        CAPTURED.lock().push(message.to_vec());
    }
    let name = "rtnl-v6-dad1";
    let mac = [0x02, 0, 0, 0, 6, 3];
    crate::iface::register(name, mac, discard);
    let accept_all = all(0, Key::AcceptDad);
    set_all(0, Key::AcceptDad, 0);
    set_device(name, Key::AcceptDad, 0);
    let prefix = [0x20, 1, 0x0d, 0xb8, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let pio = crate::ipv6::ndp::RaPrefix {
        prefix,
        prefix_len: 64,
        on_link: true,
        autonomous: true,
        valid_lifetime_s: 86_400,
        preferred_lifetime_s: 3600,
    };
    let cfg = crate::ipv6::slaac::SlaacConfig::default();
    CAPTURED.lock().clear();
    let prior = install_event_sink(capture);
    let now = narf_scheduler::narf_time::monotonic_ns();
    let _ = crate::ipv6::slaac::process_pio(name, mac, &pio, cfg, now);
    for _ in 0..2 {
        let _ = crate::ipv6::addrs::dad_pass(now);
    }
    match prior {
        Some(sink) => {
            install_event_sink(sink);
        }
        None => clear_event_sink(),
    }
    set_all(0, Key::AcceptDad, accept_all);
    let ifindex = crate::iface::ifindex_of(name).unwrap();
    let cap = narf_capabilities::Cap::<crate::AdminCap, narf_capabilities::Invoke>::bootstrap_with(
        &crate::creator::creator(),
    )
    .expect("creator-gated mint (#1538)");
    let admin = crate::AdminHandle::new(cap, alloc::string::String::from(name));
    let lasting = [0x20, 1, 0x0d, 0xb8, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7];
    let ask = |preferred: u32, valid: u32| {
        let mut body = vec![AF_INET6, 64, 0, 0];
        body.extend_from_slice(&ifindex.to_ne_bytes());
        push_rtattr(&mut body, IFA_ADDRESS, &lasting);
        push_rtattr(&mut body, IFA_CACHEINFO, &ifa_cacheinfo(preferred, valid));
        let flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
        let request = frame_message(RTM_NEWADDR, flags, 215, 1, &body);
        let replies = build_replies_authorized(&request, Some(&admin)).unwrap_or_default();
        replies
            .first()
            .and_then(|r| <[u8; 4]>::try_from(r.get(NLMSG_HDRLEN..NLMSG_HDRLEN + 4)?).ok())
            .map(i32::from_ne_bytes)
    };
    let refused = ask(61, 60);
    let taken = ask(30, 60);
    let ends = crate::ipv6::addrs::list_iface(name)
        .iter()
        .find(|a| a.addr == lasting)
        .is_some_and(|a| {
            a.preferred_deadline_ns < a.valid_deadline_ns && a.valid_deadline_ns != u64::MAX
        });
    crate::iface::unregister(name);
    narf_lib::sysctl::ipv6::forget_device_conf(name);
    let announced: Vec<Option<Vec<u8>>> = core::mem::take(&mut *CAPTURED.lock())
        .iter()
        .filter(|m| {
            hdr_of(m).1 == RTM_NEWADDR
                && find_rtattr(m, 8, IFA_ADDRESS).is_some_and(|a| a.starts_with(&prefix[..8]))
        })
        .map(|m| find_rtattr(m, 8, IFA_FLAGS))
        .collect();
    // IFA_F_MANAGETEMPADDR: temporary ones may come with it.
    if announced != [Some(0x100u32.to_ne_bytes().to_vec())] {
        return narf_kernel_test::TestResult::Fail("want one event for an address in use at once");
    }
    if refused != Some(-EINVAL) || taken != Some(0) || !ends {
        return narf_kernel_test::TestResult::Fail("the lifetimes of a new address were not taken");
    }
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!("net/netlink_route", ipv6_address_used_at_once_is_announced);

fn delegated_admin_can_add_and_delete_ipv4_neighbor() -> narf_kernel_test::TestResult {
    fn discard(_: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
        Ok(())
    }

    let name = "rtnl-neigh-admin0";
    crate::iface::register(name, [0x02, 0, 0, 0, 3, 1], discard);
    let ifindex = crate::iface::ifindex_of(name).unwrap();
    let cap = narf_capabilities::Cap::<crate::AdminCap, narf_capabilities::Invoke>::bootstrap_with(
        &crate::creator::creator(),
    )
    .expect("creator-gated mint (#1538)");
    let admin = crate::AdminHandle::new(cap, alloc::string::String::from(name));

    let neighbor_request = |kind| {
        let mut body = vec![AF_INET, 0, 0, 0];
        body.extend_from_slice(&(ifindex as i32).to_ne_bytes());
        body.extend_from_slice(&NUD_REACHABLE.to_ne_bytes());
        body.extend_from_slice(&[0, 0]);
        push_rtattr(&mut body, NDA_DST, &[203, 0, 113, 9]);
        push_rtattr(&mut body, NDA_LLADDR, &[0x02, 0, 0, 0, 3, 9]);
        let flags = NLM_F_REQUEST
            | NLM_F_ACK
            | if kind == RTM_NEWNEIGH {
                NLM_F_CREATE | NLM_F_EXCL
            } else {
                0
            };
        frame_message(kind, flags, 106, 1, &body)
    };

    let add = build_replies_authorized(&neighbor_request(RTM_NEWNEIGH), Some(&admin)).unwrap();
    narf_kernel_test::kt_assert_eq!(
        i32::from_ne_bytes(add[0][NLMSG_HDRLEN..NLMSG_HDRLEN + 4].try_into().unwrap()),
        0
    );
    narf_kernel_test::kt_assert!(crate::arp_cache::snapshot().iter().any(|entry| {
        entry.iface == name && entry.ip == [203, 0, 113, 9] && entry.mac == [0x02, 0, 0, 0, 3, 9]
    }));

    let delete = build_replies_authorized(&neighbor_request(RTM_DELNEIGH), Some(&admin)).unwrap();
    narf_kernel_test::kt_assert_eq!(
        i32::from_ne_bytes(
            delete[0][NLMSG_HDRLEN..NLMSG_HDRLEN + 4]
                .try_into()
                .unwrap()
        ),
        0
    );
    narf_kernel_test::kt_assert!(!crate::arp_cache::snapshot()
        .iter()
        .any(|entry| entry.iface == name && entry.ip == [203, 0, 113, 9]));
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "net/netlink_route",
    delegated_admin_can_add_and_delete_ipv4_neighbor
);

/// `rtnl_newlink_create`: `dev->ifindex = ifm->ifi_index` reaches
/// `register_netdevice` → `dev_index_reserve` (a second device asking for an
/// index in use: the request's device lookup finds it first, -EEXIST under
/// NLM_F_EXCL; an index used elsewhere: -EBUSY). A NETDEV_REGISTER
/// notifier's errno fails the registration and the device goes again
/// (`unregister_netdevice_queue`).
fn newlink_requested_ifindex_and_register_veto() -> narf_kernel_test::TestResult {
    use crate::netdev_notifier as nn;
    fn discard(_: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
        Ok(())
    }
    fn veto(event: u32, info: &nn::NetdevNotifierInfo<'_>) -> i32 {
        if event == nn::NETDEV_REGISTER && info.dev.name == "rtnl-veto0" {
            nn::notifier_from_errno(-95)
        } else {
            nn::NOTIFY_DONE
        }
    }
    static NB: nn::NotifierBlock = nn::NotifierBlock {
        notifier_call: veto,
        priority: 0,
    };
    let real = "rtnl-idx-real0";
    crate::iface::register(real, [0x02, 0, 0, 0, 0x49, 1], discard);
    let real_ifindex = crate::iface::ifindex_of(real).unwrap_or(0);
    let want = 0x6a00_0000 + real_ifindex;
    let newlink = |ifindex: u32, name: &str, vid: u16| -> i32 {
        let mut body = vec![0u8, 0];
        body.extend_from_slice(&0u16.to_ne_bytes());
        body.extend_from_slice(&(ifindex as i32).to_ne_bytes());
        body.extend_from_slice(&0u32.to_ne_bytes());
        body.extend_from_slice(&0u32.to_ne_bytes());
        let mut n = Vec::from(name.as_bytes());
        n.push(0);
        push_rtattr(&mut body, IFLA_IFNAME, &n);
        push_rtattr(&mut body, IFLA_LINK, &real_ifindex.to_ne_bytes());
        let mut data = Vec::new();
        push_rtattr(&mut data, 1, &vid.to_ne_bytes());
        let mut info = Vec::new();
        push_rtattr(&mut info, link_ops::IFLA_INFO_KIND, b"vlan\0");
        push_rtattr(&mut info, link_ops::IFLA_INFO_DATA, &data);
        push_rtattr(&mut body, IFLA_LINKINFO, &info);
        let request = frame_message(
            RTM_NEWLINK,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
            7,
            0,
            &body,
        );
        let options = ReplyOptions {
            net_admin: true,
            ..ReplyOptions::default()
        };
        let replies = build_replies_with_options(&request, None, options).unwrap_or_default();
        replies
            .first()
            .and_then(|r| r.get(NLMSG_HDRLEN..NLMSG_HDRLEN + 4))
            .map_or(i32::MIN, |e| i32::from_ne_bytes(e.try_into().unwrap()))
    };
    let result = (|| {
        if newlink(want, "rtnl-idx-v5", 5) != 0
            || crate::iface::ifindex_of("rtnl-idx-v5") != Some(want)
        {
            return Err("RTM_NEWLINK create ignored the requested ifi_index");
        }
        if newlink(want, "rtnl-idx-v6", 6) != -EEXIST
            || crate::iface::lookup("rtnl-idx-v6").is_some()
        {
            return Err("a second device for an index in use not -EEXIST");
        }
        if crate::iface::try_register("rtnl-idx-dup0", [0x02, 0, 0, 0, 0x49, 2], discard, want)
            != Err(16)
            || crate::iface::lookup("rtnl-idx-dup0").is_some()
        {
            return Err("a registration asking for a used index not -EBUSY");
        }
        nn::register_netdevice_notifier(&NB).map_err(|_| "register notifier")?;
        let vetoed = crate::iface::try_register("rtnl-veto0", [0x02, 0, 0, 0, 0x49, 3], discard, 0);
        let _ = nn::unregister_netdevice_notifier(&NB);
        if vetoed != Err(95) || crate::iface::lookup("rtnl-veto0").is_some() {
            return Err("a NETDEV_REGISTER veto did not fail the registration");
        }
        Ok(())
    })();
    if let Some(del) = link_ops::rtnl_link_ops_get("vlan").and_then(|o| o.dellink) {
        let _ = del("rtnl-idx-v5");
        let _ = del("rtnl-idx-v6");
    }
    crate::iface::unregister(real);
    match result {
        Ok(()) => narf_kernel_test::TestResult::Pass,
        Err(e) => narf_kernel_test::TestResult::Fail(e),
    }
}
narf_kernel_test::kernel_test_in!(
    "net/netlink_route",
    newlink_requested_ifindex_and_register_veto
);

/// Link multicasts are built from the device (`rtmsg_ifinfo`): a device
/// created from its kind's `"vlan%d"` pattern is reported under the name
/// and ifindex it got (`register_netdevice`), a change shows the new state,
/// and `RTM_DELLINK` the deleted device, closed
/// (`unregister_netdevice_many_notify`).
fn link_notifications_carry_the_device_ifinfo() -> narf_kernel_test::TestResult {
    fn discard(_: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
        Ok(())
    }
    let real = "rtnl-ntf-real0";
    crate::iface::register(real, [0x02, 0, 0, 0, 0x4e, 1], discard);
    let real_ifindex = crate::iface::ifindex_of(real).unwrap_or(0);
    let options = ReplyOptions {
        net_admin: true,
        ..ReplyOptions::default()
    };
    let ifinfo = |ifindex: u32, flags: u32, change: u32| {
        let mut body = vec![0u8, 0];
        body.extend_from_slice(&0u16.to_ne_bytes());
        body.extend_from_slice(&(ifindex as i32).to_ne_bytes());
        body.extend_from_slice(&flags.to_ne_bytes());
        body.extend_from_slice(&change.to_ne_bytes());
        body
    };
    let ask = |msg_type: u16, flags: u16, body: &[u8]| {
        let request = frame_message(msg_type, NLM_F_REQUEST | NLM_F_ACK | flags, 3, 0, body);
        build_replies_and_notifications_in(0, &request, None, options).unwrap_or_default()
    };
    // What the listeners of a device that exists hear.
    let hear = |name: &str, msg_type: u16, body: &[u8]| {
        super::link_event_tests::heard(name, || ask(msg_type, 0, body)).1
    };
    let index_of = |m: &[u8]| i32::from_ne_bytes(m[20..24].try_into().unwrap()) as u32;
    let mut created = None;
    let result = (|| {
        let mut body = ifinfo(0, 0, 0);
        push_rtattr(&mut body, IFLA_LINK, &real_ifindex.to_ne_bytes());
        let mut data = Vec::new();
        push_rtattr(&mut data, 1, &9u16.to_ne_bytes());
        let mut info = Vec::new();
        push_rtattr(&mut info, link_ops::IFLA_INFO_KIND, b"vlan\0");
        push_rtattr(&mut info, link_ops::IFLA_INFO_DATA, &data);
        push_rtattr(&mut body, IFLA_LINKINFO, &info);
        let (_, notes) = super::link_event_tests::heard_all(|| {
            ask(RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL, &body)
        });
        // NETDEV_CHANGEUPPER of the device below comes first (`rtnetlink_event`).
        let [below, note] = notes.as_slice() else {
            return Err("create: not a message of the device below and one of the new device");
        };
        if parse_hdr(below).map(|h| h.msg_type) != Some(RTM_NEWLINK)
            || index_of(below) != real_ifindex
        {
            return Err("create: the first message is not that of the device below");
        }
        let name = find_rtattr(note, 16, IFLA_IFNAME)
            .and_then(|n| {
                alloc::string::String::from_utf8(n.split(|b| *b == 0).next()?.to_vec()).ok()
            })
            .ok_or("create: no IFLA_IFNAME")?;
        created = Some(name.clone());
        let ifindex = crate::iface::ifindex_of(&name).ok_or("create: device")?;
        if parse_hdr(note).map(|h| h.msg_type) != Some(RTM_NEWLINK)
            || !name.starts_with("vlan")
            || index_of(note) != ifindex
        {
            return Err("create notification not the new device's ifinfo");
        }
        let mut body = ifinfo(ifindex, 0, 0);
        push_rtattr(&mut body, IFLA_MTU, &1400u32.to_ne_bytes());
        let notes = hear(&name, RTM_SETLINK, &body);
        if notes.len() != 1
            || find_rtattr(&notes[0], 16, IFLA_MTU) != Some(1400u32.to_ne_bytes().to_vec())
        {
            return Err("change notification not the device's new state");
        }
        let notes = hear(&name, RTM_DELLINK, &ifinfo(ifindex, 0, 0));
        let [note] = notes.as_slice() else {
            return Err("delete: not one notification");
        };
        let flags = u32::from_ne_bytes(note[24..28].try_into().unwrap());
        if parse_hdr(note).map(|h| h.msg_type) != Some(RTM_DELLINK)
            || index_of(note) != ifindex
            || find_rtattr(note, 16, IFLA_IFNAME).as_deref()
                != Some(&[name.as_bytes(), &[0]].concat()[..])
            || flags & IFF_UP != 0
            || crate::iface::lookup(&name).is_some()
        {
            return Err("RTM_DELLINK not the deleted device's ifinfo");
        }
        created = None;
        Ok(())
    })();
    if let Some(name) = created {
        if let Some(del) = link_ops::rtnl_link_ops_get("vlan").and_then(|o| o.dellink) {
            let _ = del(&name);
        }
    }
    crate::iface::unregister(real);
    match result {
        Ok(()) => narf_kernel_test::TestResult::Pass,
        Err(e) => narf_kernel_test::TestResult::Fail(e),
    }
}
narf_kernel_test::kernel_test_in!(
    "net/netlink_route",
    link_notifications_carry_the_device_ifinfo
);

/// A driver's carrier change on an up device reaches netlink listeners as
/// an `RTM_NEWLINK` multicast to `RTNLGRP_LINK` in the device's namespace
/// (`netif_state_change` → `rtmsg_ifinfo`), carrying `IFF_LOWER_UP` as the
/// carrier now is. NetworkManager opens a device before its PHY has
/// negotiated and waits for exactly this message; without it the link
/// stays "unavailable" with the cable in. A carrier change on a down
/// device is not announced: Linux reports it when the device opens.
fn carrier_change_multicasts_newlink() -> narf_kernel_test::TestResult {
    fn discard(_: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
        Ok(())
    }
    static CAPTURED: narf_lib::sync::IrqSafeSpinLock<Vec<(u64, u32, Vec<u8>)>> =
        narf_lib::sync::IrqSafeSpinLock::new(Vec::new());
    fn capture(net_ns_id: u64, group_mask: u32, message: &[u8]) {
        CAPTURED
            .lock()
            .push((net_ns_id, group_mask, message.to_vec()));
    }
    let name = "rtnl-car0";
    crate::iface::register(name, [0x02, 0, 0, 0, 0x4f, 1], discard);
    let Some(ifindex) = crate::iface::ifindex_of(name) else {
        return narf_kernel_test::TestResult::Fail("register test device");
    };
    // Only this device's messages: a real NIC may report carrier meanwhile.
    let take = || -> Vec<(u64, u32, Vec<u8>)> {
        core::mem::take(&mut *CAPTURED.lock())
            .into_iter()
            .filter(|(_, group, m)| {
                // RTNLGRP_LINK.
                *group == 1
                    && m.get(20..24)
                        .map(|i| i32::from_ne_bytes(i.try_into().unwrap()) as u32)
                        == Some(ifindex)
            })
            .collect()
    };
    let flags_of = |m: &[u8]| u32::from_ne_bytes(m[24..28].try_into().unwrap());
    CAPTURED.lock().clear();
    let prior = install_event_sink(capture);
    let result = (|| {
        crate::iface::set_link_metadata(
            name,
            true,
            Some(1000),
            Some(crate::iface::LinkDuplex::Full),
        );
        crate::iface::set_link_metadata(name, false, None, None);
        if !take().is_empty() {
            return Err("carrier change on a down device was multicast");
        }
        if !crate::iface::set_link_state(name, true) {
            return Err("open test device");
        }
        let _ = take();
        crate::iface::set_link_metadata(
            name,
            true,
            Some(1000),
            Some(crate::iface::LinkDuplex::Full),
        );
        let events = take();
        let [(ns, group, message)] = events.as_slice() else {
            return Err("carrier on: not exactly one RTM_NEWLINK");
        };
        if *ns != 0
            || *group != 1
            || parse_hdr(message).map(|h| h.msg_type) != Some(RTM_NEWLINK)
            || flags_of(message) & (IFF_UP | IFF_RUNNING | IFF_LOWER_UP)
                != IFF_UP | IFF_RUNNING | IFF_LOWER_UP
        {
            return Err("carrier on: not the device's up ifinfo with IFF_LOWER_UP");
        }
        crate::iface::set_link_metadata(
            name,
            true,
            Some(1000),
            Some(crate::iface::LinkDuplex::Full),
        );
        if !take().is_empty() {
            return Err("an unchanged carrier was multicast");
        }
        crate::iface::set_link_metadata(name, false, None, None);
        // One within a second of another is told of when that second is over.
        crate::iface::linkwatch_run_queue();
        let events = take();
        let [(_, _, message)] = events.as_slice() else {
            return Err("carrier off: not exactly one RTM_NEWLINK");
        };
        if flags_of(message) & IFF_UP == 0 || flags_of(message) & (IFF_RUNNING | IFF_LOWER_UP) != 0
        {
            return Err("carrier off: IFF_LOWER_UP still set");
        }
        Ok(())
    })();
    match prior {
        Some(sink) => {
            install_event_sink(sink);
        }
        None => clear_event_sink(),
    }
    crate::iface::unregister(name);
    match result {
        Ok(()) => narf_kernel_test::TestResult::Pass,
        Err(e) => narf_kernel_test::TestResult::Fail(e),
    }
}
narf_kernel_test::kernel_test_in!("net/netlink_route", carrier_change_multicasts_newlink);

/// A sender that may use the namespaces `Fd(1)` and `Pid(1)` name and not that
/// of `Fd(2)`.
#[derive(Debug)]
struct NamedNets;

const NET_BY_FD: u64 = 0x6e73_6664;
const NET_BY_PID: u64 = 0x6e73_7069;

impl link_ops::LinkNets for NamedNets {
    fn link_net(&self, which: link_ops::NetNsRef) -> Result<link_ops::LinkNet, i32> {
        let (net_ns_id, net_admin) = match which {
            link_ops::NetNsRef::Fd(1) => (NET_BY_FD, true),
            link_ops::NetNsRef::Pid(1) => (NET_BY_PID, true),
            link_ops::NetNsRef::Fd(2) => (NET_BY_PID, false),
            link_ops::NetNsRef::Net(id) => (id, id != NET_BY_PID),
            link_ops::NetNsRef::Fd(_) => return Err(9),
            link_ops::NetNsRef::Pid(_) => return Err(ESRCH),
        };
        Ok(link_ops::LinkNet {
            net_ns_id,
            net_admin,
            hold: alloc::sync::Arc::new(()),
        })
    }
}

/// An `ifinfomsg` for `ifindex` followed by `attrs`.
fn ifinfo_with(ifindex: u32, flags: u32, attrs: &[(u16, &[u8])]) -> Vec<u8> {
    let mut body = vec![0u8; 4];
    body.extend_from_slice(&ifindex.to_ne_bytes());
    body.extend_from_slice(&flags.to_ne_bytes());
    body.extend_from_slice(&flags.to_ne_bytes());
    for (kind, payload) in attrs {
        push_rtattr(&mut body, *kind, payload);
    }
    body
}

/// The errno (0 or negative) that answers one link request.
fn link_request(msg_type: u16, flags: u16, body: &[u8]) -> i32 {
    let request = frame_message(msg_type, NLM_F_REQUEST | NLM_F_ACK | flags, 7, 0, body);
    let options = ReplyOptions {
        net_admin: true,
        nets: Some(&NamedNets),
        ..ReplyOptions::default()
    };
    build_replies_with_options(&request, None, options)
        .unwrap_or_default()
        .first()
        .and_then(|r| r.get(NLMSG_HDRLEN..NLMSG_HDRLEN + 4))
        .map_or(i32::MIN, |e| i32::from_ne_bytes(e.try_into().unwrap()))
}

/// `rtnl_link_get_net_capable`: a new device and its veth peer go to the
/// namespaces that `IFLA_NET_NS_FD` and `IFLA_NET_NS_PID` name, with the
/// attributes `VETH_INFO_PEER` has for the peer; `RTM_SETLINK` moves a device.
/// Every device of a link kind goes with its namespace.
fn link_requests_name_a_network_namespace() -> narf_kernel_test::TestResult {
    const NET_NS_PID: u16 = 19;
    const NET_NS_FD: u16 = 28;
    const LINK_NETNSID: u16 = 37;
    const DEV: &str = "nsveth0";
    const PEER: &str = "nsveth1";
    const MOVED: &str = "nsdummy0";
    const PEER_MAC: [u8; 6] = [0x02, 0, 0, 0, 0x6e, 0x73];
    const ENOTCONN: i32 = 107;
    const CREATE: u16 = NLM_F_CREATE | NLM_F_EXCL;
    let (one, two, three) = (1u32.to_ne_bytes(), 2u32.to_ne_bytes(), 3u32.to_ne_bytes());
    let kind = |kind: &[u8], data: Option<&[u8]>| {
        let mut info = Vec::new();
        push_rtattr(&mut info, link_ops::IFLA_INFO_KIND, kind);
        if let Some(data) = data {
            push_rtattr(&mut info, link_ops::IFLA_INFO_DATA, data);
        }
        info
    };
    let ns_of = |name: &str| crate::iface::lookup(name).map(|dev| dev.net_ns_id);
    let result = (|| {
        crate::create_network_namespace(NET_BY_FD);
        crate::create_network_namespace(NET_BY_PID);
        let with_peer = |flags: u32| {
            let peer = ifinfo_with(
                0,
                flags,
                &[
                    (IFLA_IFNAME, b"nsveth1\0"),
                    (IFLA_ADDRESS, &PEER_MAC),
                    (IFLA_MTU, &1400u32.to_ne_bytes()),
                    (NET_NS_PID, &one),
                ],
            );
            let mut data = Vec::new();
            push_rtattr(&mut data, 1, &peer); // VETH_INFO_PEER
            kind(b"veth\0", Some(&data))
        };
        let (info, up) = (with_peer(0), with_peer(IFF_UP));
        let name: (u16, &[u8]) = (IFLA_IFNAME, b"nsveth0\0");
        let new_by = |info: &[u8], attrs: &[(u16, &[u8])]| {
            let mut all = vec![name, (IFLA_LINKINFO, info)];
            all.extend_from_slice(attrs);
            link_request(RTM_NEWLINK, CREATE, &ifinfo_with(0, 0, &all))
        };
        let new = |attrs: &[(u16, &[u8])]| new_by(&info, attrs);
        if new(&[(NET_NS_FD, &two)]) != -EPERM {
            return Err("a namespace the sender does not administer not -EPERM");
        }
        if new(&[(NET_NS_FD, &three)]) != -9 || new(&[(NET_NS_PID, &two)]) != -ESRCH {
            return Err("an unknown namespace not refused");
        }
        if new(&[(NET_NS_FD, &one), (NET_NS_PID, &one)]) != -EINVAL
            || new(&[(LINK_NETNSID, &one)]) != -EINVAL
        {
            return Err("two namespaces, or an id that names none, not -EINVAL");
        }
        // `veth_open`: the peer is set up before it has the other end.
        if new_by(&up, &[(NET_NS_FD, &one)]) != -ENOTCONN {
            return Err("a peer that is to be up at once not -ENOTCONN");
        }
        if ns_of(DEV).is_some() || ns_of(PEER).is_some() {
            return Err("a refused request made a device");
        }
        if new(&[(NET_NS_FD, &one)]) != 0 {
            return Err("a veth pair in two other namespaces refused");
        }
        let peer = crate::iface::lookup(PEER).ok_or("no peer")?;
        if ns_of(DEV) != Some(NET_BY_FD) || peer.net_ns_id != NET_BY_PID {
            return Err("an end of the pair is not in the namespace named for it");
        }
        if peer.mac != PEER_MAC || peer.mtu != 1400 || peer.link_up {
            return Err("the peer's address or MTU not applied, or it is up");
        }
        if peer.name_assign_type != crate::iface::NET_NAME_USER {
            return Err("the peer's name is not one that user space gave");
        }
        if crate::iface::lookup(DEV).is_none_or(|dev| dev.mtu == 1400 || dev.link_up) {
            return Err("the peer's attributes applied to the device");
        }

        // A device that exists moves.
        let info = kind(b"dummy\0", None);
        let body = ifinfo_with(
            0,
            0,
            &[(IFLA_IFNAME, b"nsdummy0\0"), (IFLA_LINKINFO, &info)],
        );
        if link_request(RTM_NEWLINK, CREATE, &body) != 0 {
            return Err("dummy refused");
        }
        let index = crate::iface::ifindex_of(MOVED).ok_or("no dummy")?;
        let mv = |fd: &[u8]| {
            link_request(
                RTM_SETLINK,
                0,
                &ifinfo_with(index, IFF_UP, &[(NET_NS_FD, fd)]),
            )
        };
        if mv(&two) != -EPERM || ns_of(MOVED) != Some(0) {
            return Err("a move to a namespace of another not refused");
        }
        if mv(&one) != 0
            || !crate::iface::lookup_in(NET_BY_FD, MOVED).is_some_and(|dev| dev.link_up)
        {
            return Err("RTM_SETLINK did not move the device and bring it up there");
        }
        if mv(&one) != -ENODEV {
            return Err("a device of another namespace found");
        }
        let lo = ifinfo_with(1, 0, &[(NET_NS_FD, &one)]);
        if link_request(RTM_SETLINK, 0, &lo) != -EINVAL {
            return Err("lo moved to another namespace");
        }
        let del = ifinfo_with(index, 0, &[(NET_NS_FD, &one)]);
        if link_request(RTM_DELLINK, 0, &del) != -EOPNOTSUPP {
            return Err("RTM_DELLINK took a namespace file");
        }

        crate::release_network_namespace(NET_BY_FD);
        if [DEV, PEER, MOVED]
            .into_iter()
            .any(|dev| ns_of(dev).is_some())
        {
            return Err("a device of a link kind outlived its namespace");
        }
        Ok(())
    })();
    crate::release_network_namespace(NET_BY_FD);
    crate::release_network_namespace(NET_BY_PID);
    if let Some(del) = link_ops::rtnl_link_ops_get("dummy").and_then(|ops| ops.dellink) {
        let _ = del(MOVED);
    }
    match result {
        Ok(()) => narf_kernel_test::TestResult::Pass,
        Err(e) => narf_kernel_test::TestResult::Fail(e),
    }
}
narf_kernel_test::kernel_test_in!("net/netlink_route", link_requests_name_a_network_namespace);

/// `default_device_exit_net`: a device of no link kind returns to the initial
/// namespace when the one it was moved to ends, closed and without the address
/// it had there. `vxlan_exit_rtnl`: a VXLAN device goes with the namespace that
/// it sends in, wherever it is.
fn devices_at_the_end_of_a_network_namespace() -> narf_kernel_test::TestResult {
    fn discard(_: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
        Ok(())
    }
    const NET_NS_FD: u16 = 28;
    const TARGET_NETNSID: u16 = 46;
    const CARD: &str = "nsphys0";
    const TUNNEL: &str = "nsvxlan0";
    const ADDR: [u8; 4] = [10, 77, 3, 9];
    let one = 1u32.to_ne_bytes();
    crate::iface::register(CARD, [0x02, 0, 0, 0, 0x6e, 0x70], discard);
    let result = (|| {
        crate::create_network_namespace(NET_BY_FD);
        let index = crate::iface::ifindex_of(CARD).ok_or("no card")?;
        let del = ifinfo_with(index, 0, &[(TARGET_NETNSID, &one)]);
        if link_request(RTM_DELLINK, 0, &del) != -EINVAL {
            return Err("RTM_DELLINK with an id that names no namespace not -EINVAL");
        }
        let mv = ifinfo_with(index, IFF_UP, &[(NET_NS_FD, &one)]);
        if link_request(RTM_SETLINK, 0, &mv) != 0 {
            return Err("the card did not move");
        }
        crate::iface::add_addr(CARD, ADDR, 24);
        if !crate::iface::is_local_addr_in(NET_BY_FD, ADDR) {
            return Err("the card has no address in its namespace");
        }

        let vxlan = link_ops::rtnl_link_ops_get("vxlan").ok_or("vxlan kind")?;
        let mut data = Vec::new();
        push_rtattr(&mut data, 1, &77u32.to_ne_bytes()); // IFLA_VXLAN_ID
        let req = link_ops::LinkReq {
            ifname: Some(TUNNEL),
            net_ns_id: NET_BY_FD,
            ..link_ops::LinkReq::default()
        };
        (vxlan.newlink)(&req, Some(&data)).map_err(|_| "vxlan newlink")?;
        crate::iface::dev_change_net_namespace(TUNNEL, 0).map_err(|_| "vxlan move")?;

        crate::release_network_namespace(NET_BY_FD);
        let card = crate::iface::lookup_in(0, CARD).ok_or("the card did not come back")?;
        if card.link_up || card.ipv4 != [0; 4] || crate::iface::is_local_addr_in(0, ADDR) {
            return Err("the card came back with its configuration");
        }
        if crate::iface::lookup(TUNNEL).is_some() || (vxlan.owns)(TUNNEL) {
            return Err("a vxlan device outlived the namespace it sends in");
        }
        Ok(())
    })();
    crate::release_network_namespace(NET_BY_FD);
    crate::iface::unregister(CARD);
    if let Some(del) = link_ops::rtnl_link_ops_get("vxlan").and_then(|ops| ops.dellink) {
        let _ = del(TUNNEL);
    }
    match result {
        Ok(()) => narf_kernel_test::TestResult::Pass,
        Err(e) => narf_kernel_test::TestResult::Fail(e),
    }
}
narf_kernel_test::kernel_test_in!(
    "net/netlink_route",
    devices_at_the_end_of_a_network_namespace
);

/// The answer to `request` from a socket of namespace `net_ns_id`.
pub(super) fn request_in(net_ns_id: u64, msg_type: u16, flags: u16, body: &[u8]) -> i32 {
    let request = frame_message(msg_type, NLM_F_REQUEST | NLM_F_ACK | flags, 7, 0, body);
    let options = ReplyOptions {
        net_admin: true,
        ..ReplyOptions::default()
    };
    build_replies_with_options_in(net_ns_id, &request, None, options)
        .unwrap_or_default()
        .first()
        .and_then(|r| r.get(NLMSG_HDRLEN..NLMSG_HDRLEN + 4))
        .map_or(i32::MIN, |e| i32::from_ne_bytes(e.try_into().unwrap()))
}

/// A namespace has its own addresses, routes and rules (`struct net`): the
/// initial one has as many as before, a request finds those of its namespace, and
/// they end with it. So do the settings of a device, whose name starts afresh.
fn a_namespace_keeps_its_configuration_to_itself() -> narf_kernel_test::TestResult {
    const NET: u64 = 0x6e73_6366;
    const DEV: &str = "nsconf0";
    const DST: [u8; 4] = [10, 77, 9, 0];
    const DST6: [u8; 16] = [0x20, 1, 0xd, 0xb8, 0x77, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    use narf_lib::sysctl::ipv4::{
        device_forwarding_value, set_device_forwarding, IP_FORWARD_DEFAULT,
    };
    let make = || {
        let ops = link_ops::rtnl_link_ops_get("dummy").ok_or("dummy kind")?;
        let req = link_ops::LinkReq {
            ifname: Some(DEV),
            net_ns_id: NET,
            ..link_ops::LinkReq::default()
        };
        (ops.newlink)(&req, None).map_err(|_| "dummy newlink")?;
        crate::iface::ifindex_of(DEV).ok_or("no dummy")
    };
    let host = || {
        (
            crate::route::held_in(0),
            crate::ipv6::route::held_in(0),
            crate::ipv6::addrs::held_in(0),
        )
    };
    let result = (|| {
        crate::create_network_namespace(NET);
        let before = host();
        let oif = make()?.to_ne_bytes();
        crate::iface::set_link_state(DEV, true);
        let route = |family: u8, len: u8, dst: &[u8]| {
            let mut body = vec![
                family,
                len,
                0,
                0,
                crate::route::TABLE_MAIN as u8,
                4,
                0,
                1,
                0,
                0,
                0,
                0,
            ];
            push_rtattr(&mut body, RTA_DST, dst);
            push_rtattr(&mut body, RTA_OIF, &oif);
            body
        };
        const CREATE: u16 = NLM_F_CREATE | NLM_F_EXCL;
        for body in [route(AF_INET, 24, &DST), route(AF_INET6, 64, &DST6)] {
            if request_in(NET, RTM_NEWROUTE, CREATE, &body) != 0 {
                return Err("a route in the namespace refused");
            }
            if request_in(NET, RTM_NEWROUTE, CREATE, &body) != -EEXIST {
                return Err("the namespace's own route not found");
            }
        }
        if crate::route::held_in(NET) != 1 || crate::ipv6::route::held_in(NET) != 1 {
            return Err("the namespace has not the two routes");
        }
        if host() != before {
            return Err("the initial namespace got an entry of another one");
        }
        for body in [route(AF_INET, 24, &DST), route(AF_INET6, 64, &DST6)] {
            if request_in(NET, RTM_DELROUTE, 0, &body) != 0 {
                return Err("the namespace's own route not deleted");
            }
        }

        // One entry more than `MAX_CONFIGURED` is ENOBUFS, elsewhere it is not.
        // An address of the namespace's own `lo` counts like any other.
        let on_lo = crate::iface::LoopbackChange::AddIpv4([127, 0, 9, 1], 8, 0);
        if crate::iface::change_namespace_loopback(NET, on_lo) != Ok(true) {
            return Err("no address on the namespace's lo");
        }
        crate::route::fill_rules_for_test(NET, MAX_CONFIGURED - 1);
        let body = route(AF_INET, 24, &DST);
        if request_in(NET, RTM_NEWROUTE, CREATE, &body) != -105 {
            return Err("a route past the limit not -ENOBUFS");
        }

        set_device_forwarding(DEV, true);
        crate::release_network_namespace(NET);
        if crate::route::held_in(NET) != 0 || crate::route::fib_rules_in(NET).len() != 3 {
            return Err("routes or rules outlived their namespace");
        }
        if device_forwarding_value(DEV)
            != IP_FORWARD_DEFAULT.load(core::sync::atomic::Ordering::Relaxed)
        {
            return Err("the settings of a device outlived it");
        }
        Ok(())
    })();
    crate::release_network_namespace(NET);
    match result {
        Ok(()) => narf_kernel_test::TestResult::Pass,
        Err(e) => narf_kernel_test::TestResult::Fail(e),
    }
}
narf_kernel_test::kernel_test_in!(
    "net/netlink_route",
    a_namespace_keeps_its_configuration_to_itself
);

/// `fib_nl_newrule`, `fib_nl_delrule`: a rule without a priority goes ahead of
/// the others and takes none away, several have one priority, and a delete takes
/// the first with all that it names. Table 0 in a route request is main.
fn rule_and_table_requests_do_as_in_linux() -> narf_kernel_test::TestResult {
    const NET: u64 = 0x6e73_7275;
    const DEV: &str = "nsrule0";
    const EXCL: u16 = NLM_F_CREATE | NLM_F_EXCL;
    /// A table whose number needs FRA_TABLE and RTA_TABLE.
    const WIDE: u32 = 51_820;
    let rule = |table: u8, attrs: &[(u16, u32)]| {
        let mut body = vec![AF_INET, 0, 0, 0, table, 0, 0, 1, 0, 0, 0, 0];
        for (kind, value) in attrs {
            push_rtattr(&mut body, *kind, &value.to_ne_bytes());
        }
        body
    };
    let rules = || -> Vec<(u32, u32, u32)> {
        crate::route::fib_rules_in(NET)
            .iter()
            .filter(|r| r.protocol != RTPROT_KERNEL)
            .map(|r| (r.priority, r.mark, r.table))
            .collect()
    };
    let result = (|| {
        crate::create_network_namespace(NET);
        for mark in [1, 2] {
            let body = rule(100, &[(FRA_FWMARK, mark)]);
            if request_in(NET, RTM_NEWRULE, EXCL, &body) != 0 {
                return Err("a rule without a priority was refused");
            }
        }
        if rules() != [(32_764, 2, 100), (32_765, 1, 100)] {
            return Err("a rule without a priority does not go ahead of the others");
        }
        let same = [(FRA_FWMARK, 3), (FRA_PRIORITY, 32_765)];
        let wide = [(FRA_FWMARK, 9), (FRA_PRIORITY, 50), (FRA_TABLE, WIDE)];
        let answers = [
            request_in(NET, RTM_NEWRULE, EXCL, &rule(100, &same)),
            request_in(NET, RTM_NEWRULE, EXCL, &rule(100, &same)),
            request_in(NET, RTM_NEWRULE, EXCL, &rule(101, &same)),
            request_in(NET, RTM_NEWRULE, EXCL, &rule(0, &wide)),
        ];
        if answers != [0, -EEXIST, 0, 0] {
            return Err("several rules of one priority, or the same one twice");
        }
        let answers = [
            request_in(NET, RTM_DELRULE, 0, &rule(0, &[(FRA_FWMARK, 3)])),
            request_in(NET, RTM_DELRULE, 0, &rule(0, &[(FRA_PRIORITY, 7)])),
            request_in(NET, RTM_DELRULE, 0, &rule(0, &[(FRA_PRIORITY, 32_765)])),
        ];
        let left = [(50, 9, WIDE), (32_764, 2, 100), (32_765, 3, 101)];
        if answers != [0, -ENOENT, 0] || rules() != left {
            return Err("a delete takes another rule than the first it names");
        }
        // FRA_L3MDEV, and a source of 24 bits that the request does not give.
        let mut from = rule(100, &[(FRA_FWMARK, 4)]);
        from[2] = 24;
        for body in [rule(100, &[(FRA_FWMARK, 4), (19, 1)]), from] {
            if request_in(NET, RTM_NEWRULE, EXCL, &body) != -EINVAL {
                return Err("a rule for other packets than asked for was added");
            }
        }

        let ops = link_ops::rtnl_link_ops_get("dummy").ok_or("dummy kind")?;
        let req = link_ops::LinkReq {
            ifname: Some(DEV),
            net_ns_id: NET,
            ..link_ops::LinkReq::default()
        };
        (ops.newlink)(&req, None).map_err(|_| "dummy newlink")?;
        let oif = crate::iface::ifindex_of(DEV).ok_or("no dummy")?;
        crate::iface::set_link_state(DEV, true);
        let mut body = vec![AF_INET, 24, 0, 0, 0, 4, 253, 1, 0, 0, 0, 0];
        push_rtattr(&mut body, RTA_DST, &[192, 0, 2, 0]);
        push_rtattr(&mut body, RTA_OIF, &oif.to_ne_bytes());
        if request_in(NET, RTM_NEWROUTE, EXCL, &body) != 0
            || crate::route::snapshot_in(NET).len() != 1
        {
            return Err("a route for table 0 is not in the main table");
        }
        push_rtattr(&mut body, RTA_TABLE, &WIDE.to_ne_bytes());
        let added = request_in(NET, RTM_NEWROUTE, EXCL, &body);
        let told = crate::route::alias_list_in(NET)
            .iter()
            .map(|alias| build_newroute(alias, oif, 0, 0))
            .filter(|m| find_rtattr(m, 12, RTA_TABLE).as_deref() == Some(&WIDE.to_ne_bytes()[..]))
            .map(|m| m[NLMSG_HDRLEN + 4])
            .collect::<Vec<u8>>();
        let to = crate::ipv4::Ipv4Addr([192, 0, 2, 7]);
        let marked = crate::route::Flow4 {
            mark: 9,
            ..crate::route::Flow4::to(NET, to)
        };
        let taken = crate::route::lookup_raw(&marked).map(|alias| alias.route.table);
        let gone = request_in(NET, RTM_DELROUTE, 0, &body);
        if added != 0 || told != [252] || taken != Some(WIDE) || gone != 0 {
            return Err("a route in a table above 255 is not added, told or deleted");
        }
        Ok(())
    })();
    crate::release_network_namespace(NET);
    match result {
        Ok(()) => narf_kernel_test::TestResult::Pass,
        Err(e) => narf_kernel_test::TestResult::Fail(e),
    }
}
narf_kernel_test::kernel_test_in!("net/netlink_route", rule_and_table_requests_do_as_in_linux);

/// `fib_check_nh`, `fib6_nh_init`: the gateway of a new route has to be on the
/// link of a device that is up, which is the route's device when the request
/// names none. A delete that names no device takes the first route it fits.
fn the_gateway_of_a_new_route_is_looked_up() -> narf_kernel_test::TestResult {
    const NET: u64 = 0x6e73_6e68;
    const DEV: &str = "nsnh0";
    const CREATE: u16 = NLM_F_CREATE | NLM_F_EXCL;
    const ONLINK: u32 = 4;
    const ENETDOWN: i32 = 100;
    const EHOSTUNREACH: i32 = 113;
    const NEAR: [u8; 4] = [192, 0, 2, 9];
    const FAR: [u8; 4] = [198, 51, 100, 1];
    let v6 = |net: u8, host: u8| {
        let mut a = [0u8; 16];
        a[..6].copy_from_slice(&[0x20, 1, 0xd, 0xb8, 0, net]);
        a[15] = host;
        a
    };
    let mut router = [0u8; 16];
    router[0] = 0xfe;
    router[1] = 0x80;
    router[15] = 9;
    // A route to 10.0.0.0/8 or 2001:db8:9::/48.
    let body = |family: u8, flags: u32, gateway: Option<&[u8]>, oif: Option<u32>| {
        let (len, dst) = match family {
            AF_INET => (8, vec![10, 0, 0, 0]),
            _ => (48, v6(9, 0).to_vec()),
        };
        let mut body = vec![family, len, 0, 0, crate::route::TABLE_MAIN as u8, 4, 0, 1];
        body.extend_from_slice(&flags.to_ne_bytes());
        push_rtattr(&mut body, RTA_DST, &dst);
        if let Some(gateway) = gateway {
            push_rtattr(&mut body, RTA_GATEWAY, gateway);
        }
        if let Some(oif) = oif {
            push_rtattr(&mut body, RTA_OIF, &oif.to_ne_bytes());
        }
        body
    };
    let add = |body: &[u8]| request_in(NET, RTM_NEWROUTE, CREATE, body);
    let del = |body: &[u8]| request_in(NET, RTM_DELROUTE, 0, body);
    let held = || {
        let v4 = crate::route::route_list_in(NET);
        let v4 = v4.iter().filter(|r| r.dst.prefix_len == 8);
        let v6 = crate::ipv6::route::list_all_in(NET);
        let v6 = v6.iter().filter(|r| r.prefix_len == 48);
        (
            v4.map(|r| r.iface == DEV).collect::<Vec<bool>>(),
            v6.map(|r| r.iface == DEV).collect::<Vec<bool>>(),
        )
    };
    let result = (|| {
        crate::create_network_namespace(NET);
        let ops = link_ops::rtnl_link_ops_get("dummy").ok_or("dummy kind")?;
        let req = link_ops::LinkReq {
            ifname: Some(DEV),
            net_ns_id: NET,
            ..link_ops::LinkReq::default()
        };
        (ops.newlink)(&req, None).map_err(|_| "dummy newlink")?;
        let oif = crate::iface::ifindex_of(DEV);
        let down = [
            add(&body(AF_INET, 0, None, oif)),
            add(&body(AF_INET, ONLINK, Some(&FAR), oif)),
            add(&body(AF_INET6, 0, None, oif)),
        ];
        if down != [-ENETDOWN; 3] {
            return Err("a route out of a device that is down was added");
        }
        crate::iface::set_link_state(DEV, true);
        crate::iface::add_addr(DEV, [192, 0, 2, 1], 24);
        crate::ipv6::route::add_in(
            NET,
            crate::ipv6::route::Route {
                prefix: v6(1, 0),
                prefix_len: 64,
                gateway: None,
                iface: alloc::string::String::from(DEV),
                metric: 256,
                valid_deadline_ns: 0,
                protocol: crate::ipv6::route::RTPROT_KERNEL,
                pref: crate::ipv6::route::PREF_MEDIUM,
            },
        );
        let refused = [
            add(&body(AF_INET, 0, None, None)),
            add(&body(AF_INET, 0, Some(&FAR), None)),
            add(&body(AF_INET, 0, Some(&FAR), oif)),
            add(&body(AF_INET, ONLINK, Some(&FAR), None)),
            add(&body(AF_INET6, 0, None, None)),
            add(&body(AF_INET6, 0, Some(&v6(2, 9)), oif)),
            add(&body(AF_INET6, 0, Some(&router), None)),
        ];
        let errnos = [
            -ENODEV,
            -ENETUNREACH,
            -ENETUNREACH,
            -ENODEV,
            -ENODEV,
            -EHOSTUNREACH,
            -EINVAL,
        ];
        if refused != errnos || held() != (vec![], vec![]) {
            return Err("a next hop that cannot be reached is not refused as in Linux");
        }
        for (family, near) in [(AF_INET, &NEAR[..]), (AF_INET6, &v6(1, 9)[..])] {
            if add(&body(family, 0, Some(near), None)) != 0 {
                return Err("a gateway on the link does not give the device");
            }
        }
        if held() != (vec![true], vec![true]) {
            return Err("the routes are not out of the gateway's device");
        }
        // RTA_MULTIPATH with one `struct rtnexthop`, out of `lo`, which is down in a
        // new namespace and not the device of the route that is there.
        let mut several = body(AF_INET, 0, None, None);
        push_rtattr(&mut several, 9, &[8, 0, 0, 0, 1, 0, 0, 0]);
        let refused = [add(&several), del(&several)];
        if refused != [-ENETDOWN, -ESRCH] || held() != (vec![true], vec![true]) {
            return Err("a request with several next hops was taken for one with none");
        }
        let gone = [
            del(&body(AF_INET, 0, None, None)),
            del(&body(AF_INET6, 0, None, None)),
            del(&body(AF_INET, 0, None, None)),
            del(&body(AF_INET6, 0, None, None)),
        ];
        if gone != [0, 0, -ESRCH, -ESRCH] || held() != (vec![], vec![]) {
            return Err("a delete without a device does not take the route it fits");
        }
        let given = [
            add(&body(AF_INET, ONLINK, Some(&FAR), oif)),
            add(&body(AF_INET6, 0, Some(&router), oif)),
        ];
        if given != [0, 0] {
            return Err("onlink, or a link-local router with its device, was refused");
        }
        let request = body(AF_INET, 0, None, None);
        let request = frame_message(RTM_DELROUTE, NLM_F_REQUEST, 8, 0, &request);
        let options = ReplyOptions {
            net_admin: true,
            ..ReplyOptions::default()
        };
        let told = build_replies_and_notifications_in(NET, &request, None, options);
        let told = told.unwrap_or_default().1;
        let dev = told.first().and_then(|(_, m)| find_rtattr(m, 12, RTA_OIF));
        if told.len() != 1 || dev != oif.map(|oif| oif.to_ne_bytes().to_vec()) {
            return Err("the listeners are not told the device of a deleted route");
        }
        // Where IPv6 is disabled there is neither a route nor an address, also on `lo`.
        for name in [DEV, "lo"] {
            use narf_lib::sysctl::ipv6::{Key, Target};
            let disabled = Target::Device(name);
            crate::ipv6::conf::write(NET, disabled, Key::DisableIpv6, 1).map_err(|_| "no key")?;
        }
        if add(&body(AF_INET6, 0, None, oif)) != -(narf_lib::errno::EACCES as i32) {
            return Err("a device without IPv6 is given a route");
        }
        let config = crate::ipv6::addrs::Ifa6Config::default();
        let given = crate::ipv6::addrs::configure_in(NET, "lo", v6(3, 1), 128, config);
        if given != Err(narf_lib::errno::EACCES as i32) {
            return Err("lo without IPv6 is given an address");
        }
        Ok(())
    })();
    crate::release_network_namespace(NET);
    match result {
        Ok(()) => narf_kernel_test::TestResult::Pass,
        Err(e) => narf_kernel_test::TestResult::Fail(e),
    }
}
narf_kernel_test::kernel_test_in!("net/netlink_route", the_gateway_of_a_new_route_is_looked_up);

/// `fib_add_ifaddr`, `inet_rtm_deladdr`: the connected route of an address with
/// a peer is the one to the peer, which can be a gateway then, and the address is
/// reported and deleted by its peer.
fn an_address_with_a_peer_leads_to_the_peer() -> narf_kernel_test::TestResult {
    const NET: u64 = 0x6e73_7065;
    const DEV: &str = "nspeer0";
    const OWN: [u8; 4] = [192, 0, 2, 2];
    const PEER: [u8; 4] = [198, 51, 100, 1];
    let result = (|| {
        crate::create_network_namespace(NET);
        let ops = link_ops::rtnl_link_ops_get("dummy").ok_or("dummy kind")?;
        let req = link_ops::LinkReq {
            ifname: Some(DEV),
            net_ns_id: NET,
            ..link_ops::LinkReq::default()
        };
        (ops.newlink)(&req, None).map_err(|_| "dummy newlink")?;
        let oif = crate::iface::ifindex_of(DEV).ok_or("no dummy")?;
        let to_peer = || {
            crate::route::route_list_in(NET)
                .iter()
                .filter(|r| r.dst.addr.0 == PEER && r.dst.prefix_len == 32)
                .any(|r| r.src_hint.is_some_and(|src| src.0 == OWN))
        };
        let address = |peer: &[u8; 4]| {
            let mut body = vec![AF_INET, 32, 0, 0];
            body.extend_from_slice(&oif.to_ne_bytes());
            push_rtattr(&mut body, IFA_LOCAL, &OWN);
            push_rtattr(&mut body, IFA_ADDRESS, peer);
            body
        };
        let mut default = vec![AF_INET, 0, 0, 0, crate::route::TABLE_MAIN as u8, 4, 0, 1];
        default.extend_from_slice(&0u32.to_ne_bytes());
        push_rtattr(&mut default, RTA_GATEWAY, &PEER);
        push_rtattr(&mut default, RTA_OIF, &oif.to_ne_bytes());

        crate::iface::set_link_state(DEV, true);
        if request_in(NET, RTM_NEWADDR, NLM_F_CREATE, &address(&PEER)) != 0 || !to_peer() {
            return Err("an address with a peer gave no route to the peer");
        }
        if request_in(NET, RTM_NEWROUTE, NLM_F_CREATE, &default) != 0 {
            return Err("the peer was refused as a gateway");
        }
        let told = enumerate_in(NET).1.iter().any(|addr| {
            let msg = build_newaddr(addr, 0, 0);
            find_rtattr(&msg, 8, IFA_LOCAL).as_deref() == Some(&OWN[..])
                && find_rtattr(&msg, 8, IFA_ADDRESS).as_deref() == Some(&PEER[..])
        });
        if !told {
            return Err("the address is not reported with its peer");
        }
        crate::iface::set_link_state(DEV, false);
        let gone = !to_peer();
        crate::iface::set_link_state(DEV, true);
        if !gone || !to_peer() {
            return Err("the route to the peer did not follow the device");
        }
        let deleted = [
            request_in(NET, RTM_DELADDR, 0, &address(&OWN)),
            request_in(NET, RTM_DELADDR, 0, &address(&PEER)),
        ];
        if deleted != [-EADDRNOTAVAIL, 0] || to_peer() {
            return Err("the address is not deleted by its peer");
        }
        Ok(())
    })();
    crate::release_network_namespace(NET);
    match result {
        Ok(()) => narf_kernel_test::TestResult::Pass,
        Err(e) => narf_kernel_test::TestResult::Fail(e),
    }
}
narf_kernel_test::kernel_test_in!(
    "net/netlink_route",
    an_address_with_a_peer_leads_to_the_peer
);

/// The initial namespace's devices come first in the registry, whatever order
/// they and those of another namespace were made in.
fn devices_of_the_initial_namespace_come_first() -> narf_kernel_test::TestResult {
    fn discard(_: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
        Ok(())
    }
    const NET: u64 = 0x6e73_6f72;
    const FIRST: &str = "nsorder0";
    const HOST: &str = "nsorder1";
    let in_order =
        || crate::iface::snapshot_every_namespace().is_sorted_by_key(|dev| dev.net_ns_id != 0);
    let mac = [0x02, 0, 0, 0, 0x6f, 1];
    crate::iface::register(FIRST, mac, discard);
    let result = (|| {
        use narf_lib::sysctl::ipv4;
        let default = ipv4::RP_FILTER_DEFAULT.load(core::sync::atomic::Ordering::Relaxed);
        ipv4::set_device_rp_filter(FIRST, default ^ 1);
        crate::iface::dev_change_net_namespace(FIRST, NET).map_err(|_| "move")?;
        let moved = in_order();
        if ipv4::device_rp_filter_value(FIRST) != default {
            return Err("a device kept its settings in another namespace");
        }
        crate::iface::register(HOST, mac, discard);
        if !moved || !in_order() {
            return Err("a device of another namespace stands before one of the initial");
        }
        crate::iface::dev_change_net_namespace(FIRST, 0).map_err(|_| "move back")?;
        if !in_order() || crate::iface::lookup_in(0, FIRST).is_none() {
            return Err("a device that came back is out of order");
        }
        Ok(())
    })();
    crate::iface::unregister(FIRST);
    crate::iface::unregister(HOST);
    match result {
        Ok(()) => narf_kernel_test::TestResult::Pass,
        Err(e) => narf_kernel_test::TestResult::Fail(e),
    }
}
narf_kernel_test::kernel_test_in!(
    "net/netlink_route",
    devices_of_the_initial_namespace_come_first
);

/// `do_setlink`: a name with an ifindex is the device's new one, and the change is
/// an `RTM_NEWLINK`; a name without one finds the device. A move to a namespace
/// where the name is taken needs another name.
fn setlink_renames_and_moves_with_a_name() -> narf_kernel_test::TestResult {
    fn discard(_: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
        Ok(())
    }
    static SEEN: narf_lib::sync::IrqSafeSpinLock<Vec<Vec<u8>>> =
        narf_lib::sync::IrqSafeSpinLock::new(Vec::new());
    fn capture(net_ns_id: u64, group_mask: u32, message: &[u8]) {
        if net_ns_id == 0 && group_mask == 1 {
            SEEN.lock().push(message.to_vec());
        }
    }
    const DEV: &str = "nlrename0";
    const NEW: &[u8] = b"nlrename1\0";
    let mac = [0x02, 0, 0, 0, 0x72, 0x31];
    crate::create_network_namespace(NET_BY_FD);
    let prior = install_event_sink(capture);
    crate::iface::register(DEV, mac, discard);
    let index_in = |net: u64, name: &str| {
        crate::iface::dev_get_by_name(net, name).map_or(0, |dev| dev.ifindex)
    };
    let index = index_in(0, DEV);
    let result = (|| {
        SEEN.lock().clear();
        let body = ifinfo_with(index, 0, &[(IFLA_IFNAME, NEW)]);
        let request = frame_message(RTM_SETLINK, NLM_F_REQUEST | NLM_F_ACK, 7, 0, &body);
        let _ = build_replies_with_options(&request, None, ReplyOptions::default());
        if index_in(0, DEV) != index {
            return Err("a rename without CAP_NET_ADMIN");
        }
        if link_request(RTM_SETLINK, 0, &body) != 0 || index_in(0, "nlrename1") != index {
            return Err("IFLA_IFNAME with an ifindex did not rename the device");
        }
        let told = SEEN.lock().iter().any(|message| {
            hdr_of(message).1 == RTM_NEWLINK
                && find_rtattr(message, 16, IFLA_IFNAME).as_deref() == Some(NEW)
        });
        if !told {
            return Err("no RTM_NEWLINK with the new name");
        }
        // A name alone finds the device; an empty one changes nothing.
        let by_name = ifinfo_with(0, 0, &[(IFLA_IFNAME, NEW)]);
        let empty = ifinfo_with(index, 0, &[(IFLA_IFNAME, b"\0")]);
        let old = ifinfo_with(0, 0, &[(IFLA_IFNAME, b"nlrename0\0")]);
        if link_request(RTM_SETLINK, 0, &by_name) != 0
            || link_request(RTM_SETLINK, 0, &empty) != 0
            || index_in(0, "nlrename1") != index
            || link_request(RTM_SETLINK, 0, &old) != -ENODEV
        {
            return Err("a request names a device by its old name");
        }
        // `do_setlink`: the MTU is before the name, and the name before the flags.
        let state = || crate::iface::lookup(DEV).map(|dev| (dev.mtu, dev.link_up));
        let (mtu, small) = (1400u32.to_ne_bytes(), 10u32.to_ne_bytes());
        let bad_name = [(IFLA_IFNAME, &b"a/b\0"[..]), (IFLA_MTU, &mtu[..])];
        let bad_mtu = [(IFLA_IFNAME, &b"nlrename3\0"[..]), (IFLA_MTU, &small[..])];
        if link_request(RTM_SETLINK, 0, &ifinfo_with(index, IFF_UP, &bad_name)) != -EINVAL
            || state() != Some((1400, false))
            || link_request(RTM_SETLINK, 0, &ifinfo_with(index, IFF_UP, &bad_mtu)) != -EINVAL
            || index_in(0, "nlrename1") != index
        {
            return Err("a request's changes were not made in Linux's order");
        }
        // The namespace has a device of the name.
        let fd = 1u32.to_ne_bytes();
        let dummy = [(link_ops::IFLA_LINKINFO, &b"\x0a\0\x01\0dummy\0\0\0"[..])];
        let there = [
            (IFLA_IFNAME, NEW),
            dummy[0],
            (link_ops::IFLA_NET_NS_FD, &fd[..]),
        ];
        let there = ifinfo_with(0, 0, &there);
        if link_request(RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL, &there) != 0 {
            return Err("a name of the initial namespace is taken in another");
        }
        let theirs = index_in(NET_BY_FD, "nlrename1");
        let plain = ifinfo_with(index, 0, &[(link_ops::IFLA_NET_NS_FD, &fd)]);
        if theirs == 0
            || link_request(RTM_SETLINK, 0, &plain) != -EEXIST
            || index_in(0, "nlrename1") != index
        {
            return Err("a move to a namespace with a device of the name not -EEXIST");
        }
        let named = [
            (link_ops::IFLA_NET_NS_FD, &fd[..]),
            (IFLA_IFNAME, &b"nlrename2\0"[..]),
        ];
        let moved = link_request(RTM_SETLINK, 0, &ifinfo_with(index, 0, &named));
        let number = index_in(NET_BY_FD, "nlrename2");
        // It keeps its number unless the other device has that one.
        if moved != 0
            || number == 0
            || number == theirs
            || (number != index && theirs != index)
            || index_in(NET_BY_FD, "nlrename1") != theirs
        {
            return Err("a move with a new name failed");
        }
        Ok(())
    })();
    match prior {
        Some(sink) => {
            install_event_sink(sink);
        }
        None => clear_event_sink(),
    }
    crate::release_network_namespace(NET_BY_FD);
    crate::iface::unregister(DEV);
    match result {
        Ok(()) => narf_kernel_test::TestResult::Pass,
        Err(e) => narf_kernel_test::TestResult::Fail(e),
    }
}
narf_kernel_test::kernel_test_in!("net/netlink_route", setlink_renames_and_moves_with_a_name);
