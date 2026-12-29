// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! IP headers of segments that no program can ask for in few steps: those of
//! TIME-WAIT, and ICMP errors for a connection with a least TTL.

use super::*;
use crate::tcp::ip_fields::IpFields;

const LOCAL: [u8; 4] = [10, 0, 147, 1];
const PORT: u16 = 7_960;
const RCV: u32 = 0x20000;

/// `tcp_v4_timewait_ack`: the ACK that a connection in TIME-WAIT sends for what is out of
/// its window has its type of service, without the ECN bits, and is otherwise one of the namespace's own socket:
/// the default TTL, no number, never fragmented.
fn smoke_tcp_time_wait_ack_header() -> TestResult {
    const IFACE: &str = "tcp-ip-twack";
    let peer = reset(IFACE, LOCAL);
    let id = __install_test_tcb(LOCAL, PORT, peer, 80, TcpState::Established);
    tcp_core::set_ip_fields(
        id,
        IpFields {
            ttl: Some(9),
            tos: 0x4a,
            pmtudisc: crate::ip_output::IP_PMTUDISC_DONT,
            ..IpFields::default()
        },
    );
    tw::__start(id);
    let _ = drain();
    inject(Seg {
        flags: FLAG_ACK,
        ack: 0x10000,
        ..syn(LOCAL, PORT, peer, 80, RCV - 5)
    });
    let frames = drain();
    let answers = tcp_frames(&frames);
    let header = match answers.as_slice() {
        [answer] => answer.get(ETH_HDR_LEN..TCP_OFF).map(<[u8]>::to_vec),
        _ => None,
    };
    tw::__end(id);
    tcp_core::remove_tcb(id);
    iface::unregister(IFACE);
    let Some(header) = header else {
        return TestResult::Fail("TIME-WAIT did not answer an old segment once");
    };
    let ttl = narf_lib::sysctl::ipv4::ip_default_ttl();
    // The type of service, the number, the flags and the TTL.
    if (header[1], &header[4..8], header[8]) != (0x48, &[0, 0, 0x40, 0][..], ttl) {
        return TestResult::Fail("the ACK of TIME-WAIT has another header than Linux's");
    }
    if crate::pkt::ip_checksum(&header) != 0 {
        return TestResult::Fail("the ACK of TIME-WAIT has a wrong IP checksum");
    }
    TestResult::Pass
}
kernel_test_in!("net/tcp/ip_fields", smoke_tcp_time_wait_ack_header);

/// `ip4_min_ttl` in `tcp_v4_err`: a connection with IP_MINTTL believes an ICMP error
/// only if the header that it quotes has at least that TTL left.
fn smoke_tcp_min_ttl_counts_for_icmp_errors() -> TestResult {
    const IFACE: &str = "tcp-ip-icmp";
    let peer = reset(IFACE, LOCAL);
    let id = established(LOCAL, PORT, peer, 80);
    tcp_core::set_ip_fields(
        id,
        IpFields {
            min_ttl: 254,
            ..IpFields::default()
        },
    );
    // Host unreachable, about the segment at SND.UNA.
    let unreachable = |ttl: u8| {
        let mut quoted = vec![0u8; IPV4_HDR_LEN + 8];
        quoted[0] = 0x45;
        quoted[8] = ttl;
        quoted[9] = crate::pkt::IP_PROTO_TCP;
        quoted[12..16].copy_from_slice(&LOCAL);
        quoted[16..20].copy_from_slice(&peer);
        quoted[20..22].copy_from_slice(&PORT.to_be_bytes());
        quoted[22..24].copy_from_slice(&80u16.to_be_bytes());
        quoted[24..28].copy_from_slice(&0x10000u32.to_be_bytes());
        let mut body = vec![3u8, 1, 0, 0, 0, 0, 0, 0];
        body.extend_from_slice(&quoted);
        crate::icmp_sock::deliver_error_in(0, 0, peer, 3, 1, &body);
        __with_tcb(id, |t| t.sk_err_soft).unwrap_or(-1)
    };
    let (far, near) = (unreachable(253), unreachable(254));
    tcp_core::remove_tcb(id);
    iface::unregister(IFACE);
    if far != 0 {
        return TestResult::Fail("an ICMP error about a segment from afar was believed");
    }
    if near != narf_lib::errno::EHOSTUNREACH as i32 {
        return TestResult::Fail("an ICMP error about a segment of the connection was lost");
    }
    TestResult::Pass
}
kernel_test_in!(
    "net/tcp/ip_fields",
    smoke_tcp_min_ttl_counts_for_icmp_errors
);
