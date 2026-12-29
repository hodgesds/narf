// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md (`drivers/net/vxlan/vxlan_core.c`,
// `net/ipv6/ip6_udp_tunnel.c`).

//! Tunnels over IPv6 (`VXLAN_F_IPV6`).

use super::{active, outer_tos, packet_in, VxlanDev, DEVS, HEADER_LEN};
use crate::ipv6::flowlabel;
use crate::ipv6::tx_headers::TxHeaders;
use crate::ipv6_stack::{send_udp_tstamped, Udp6TxOpts};
use crate::pkt::ETHERTYPE_IPV6;

/// `IPV6_ADDR_LINKLOCAL` of an address of one host.
pub(super) fn is_link_local(ip: &[u8; 16]) -> bool {
    ip[0] == 0xfe && ip[1] & 0xc0 == 0x80
}

/// `IPV6_ADDR_LINKLOCAL` of a group.
pub(super) fn is_group_on_link(ip: &[u8; 16]) -> bool {
    ip[0] == 0xff && ip[1] & 0x0f == 2
}

/// `vxlan_xmit_one` for `AF_INET6`: `payload`, the header of the tunnel and the frame, to
/// `end`, from and to `ports`, out of the device `ifindex` if that is not 0.
///
/// The source is the address of the device, or the one that the route gives. A device
/// without a TTL has the hop limit of the route or the device below, and 1 for a group. What does not fit
/// the path is dropped (`ip6_fragment` without `ignore_df`).
pub(super) fn xmit(
    dev: &VxlanDev,
    end: [u8; 16],
    ports: [u16; 2],
    ifindex: u32,
    payload: &[u8],
) -> Result<(), ()> {
    // `vxlan_addr_any`.
    if !dev.is_v6() || end == [0; 16] {
        return Err(());
    }
    let hop_limit = match dev.params.ttl {
        0 if end[0] == 0xff => 1,
        ttl => ttl,
    };
    let frame = &payload[HEADER_LEN..];
    let label = match packet_in(frame) {
        _ if !dev.inherits_label => u32::from_be(dev.label),
        // `ip_tunnel_get_flowlabel`.
        (ETHERTYPE_IPV6, &[_, high, middle, low, ..]) => u32::from_be_bytes([0, high, middle, low]),
        _ => 0,
    };
    let own = dev.local6.filter(|ip| *ip != [0; 16]);
    let options = Udp6TxOpts {
        no_check6_tx: dev.zero_csum6.tx,
        route_src: own.unwrap_or_default(),
        device_hop_limit: hop_limit == 0,
        // `udp_tunnel6_xmit_skb` makes no label.
        auto_label: flowlabel::Auto::Never,
        ..Udp6TxOpts::default()
    };
    let headers = TxHeaders {
        flow_label: label & flowlabel::MASK,
        ..TxHeaders::default()
    };
    let traffic_class = outer_tos(dev.params.tos, frame);
    send_udp_tstamped(
        dev.net_ns_id,
        own,
        ports[0],
        end,
        ports[1],
        payload,
        ifindex,
        hop_limit,
        traffic_class,
        None,
        0,
        true,
        &headers,
        options,
        None,
    )
    .map(|_| ())
    .map_err(|_| ())
}

/// `udp_get_no_check6_rx`: whether a datagram without a checksum is for a port of a device
/// with `IFLA_VXLAN_UDP_ZERO_CSUM6_RX`.
pub(crate) fn takes_zero_checksum(net_ns_id: u64, datagram: &[u8]) -> bool {
    if !active() || datagram.len() < 8 {
        return false;
    }
    let port = u16::from_be_bytes([datagram[2], datagram[3]]);
    DEVS.lock().iter().any(|dev| {
        dev.net_ns_id == net_ns_id
            && dev.zero_csum6.rx
            && dev.is_v6()
            && dev.params.dst_port == port
    })
}

#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use alloc::string::String;
    use alloc::vec::Vec;

    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_lib::sync::IrqSafeSpinLock;

    use super::super::*;
    use crate::ipv6::addrs::{configure_in, Ifa6Config, IFA_F_NODAD};
    use crate::ipv6::ndp::{self, Neigh, NeighState};
    use crate::pkt::ETH_HDR_LEN;

    const NET: u64 = 0x7678_6c01;
    const DEV: &str = "vx6t1";
    const LOWER: &str = "vx6t0";
    const PORT: u16 = 47_892;
    const PEER_MAC: [u8; 6] = [0x02, 0, 0, 0xfc, 0, 2];

    const fn ip(last: u8) -> [u8; 16] {
        [
            0x20, 1, 0x0d, 0xb8, 0, 0x6c, 0, 0, 0, 0, 0, 0, 0, 0, 0, last,
        ]
    }

    static SENT: IrqSafeSpinLock<Vec<Vec<u8>>> = IrqSafeSpinLock::new(Vec::new());

    fn capture(_: u64, frame: &[u8], _: crate::TxMeta) -> Result<(), ()> {
        SENT.lock().push(frame.to_vec());
        Ok(())
    }

    /// The frame of an IPv4 packet with the type of service `tos`.
    fn frame(to: [u8; 6], tos: u8) -> [u8; 60] {
        let mut frame = [0u8; 60];
        frame[..6].copy_from_slice(&to);
        frame[6..12].copy_from_slice(&[0x02, 0, 0, 0xfc, 1, 1]);
        frame[12..16].copy_from_slice(&[0x08, 0, 0x45, tos]);
        frame
    }

    fn newlink(name: &str, attrs: &[(u16, &[u8])]) -> Result<String, i32> {
        let mut data = Vec::new();
        put_attr(&mut data, IFLA_VXLAN_ID, &9u32.to_ne_bytes());
        put_attr(&mut data, IFLA_VXLAN_PORT, &PORT.to_be_bytes());
        for (kind, value) in attrs {
            put_attr(&mut data, *kind, value);
        }
        let req = LinkReq {
            ifname: Some(name),
            net_ns_id: NET,
            ..LinkReq::default()
        };
        vxlan_newlink(&req, Some(&data))
    }

    /// The packet, from its IPv6 header on, that `inner` goes out in.
    fn around(inner: &[u8]) -> Option<Vec<u8>> {
        SENT.lock().clear();
        let id = DEVS.lock().iter().find(|d| d.name == DEV).map(|d| d.id)?;
        vxlan_xmit_ctx(id, inner, crate::TxMeta::plain()).ok()?;
        let sent = core::mem::take(&mut *SENT.lock());
        let is_ours = |f: &Vec<u8>| f[12..14] == [0x86, 0xdd] && f.ends_with(inner);
        let packet = sent.into_iter().find(is_ours)?;
        Some(packet[ETH_HDR_LEN..].to_vec())
    }

    fn check() -> Result<(), &'static str> {
        const TO: [u8; 6] = [0x02, 0, 0, 0xfc, 1, 2];
        const FAR: [u8; 6] = [0x02, 0, 0, 0xfc, 1, 3];
        iface::try_register_with_context(NET, LOWER, [0x02, 0, 0, 0xfc, 0, 1], 0, capture, 0)
            .map_err(|_| "no lower device")?;
        iface::set_link_state(LOWER, true);
        let config = Ifa6Config {
            flags: IFA_F_NODAD,
            ..Ifa6Config::default()
        };
        let _ = configure_in(NET, LOWER, ip(1), 64, config);
        for last in [2, 3] {
            let neigh = Neigh {
                iface: String::from(LOWER),
                ip: ip(last),
                mac: Some(PEER_MAC),
                state: NeighState::Reachable,
                is_router: false,
                deadline_ns: u64::MAX,
            };
            ndp::neigh_upsert_in(NET, neigh);
        }
        let label = 0x0001_2345u32.to_be_bytes();
        let refused = [
            newlink(DEV, &[(IFLA_VXLAN_LABEL, &label)]),
            newlink(
                DEV,
                &[
                    (IFLA_VXLAN_GROUP6, &ip(2)),
                    (IFLA_VXLAN_LOCAL, &[10, 0, 0, 1]),
                ],
            ),
        ];
        if refused != [Err(EINVAL), Err(EINVAL)] {
            return Err("a device has addresses of two families, or a label over IPv4");
        }
        // A group and an address of one link need the device of that link.
        let mut on_link = [0; 16];
        on_link[..2].copy_from_slice(&[0xfe, 0x80]);
        let refused = [
            newlink(DEV, &[(IFLA_VXLAN_GROUP6, &[0xff; 16])]),
            newlink(DEV, &[(IFLA_VXLAN_LOCAL6, &on_link)]),
        ];
        if refused != [Err(EINVAL), Err(EINVAL)] {
            return Err("a group has no device to be sent out of");
        }
        newlink(
            DEV,
            &[
                (IFLA_VXLAN_GROUP6, &ip(2)),
                (IFLA_VXLAN_LABEL, &label),
                (IFLA_VXLAN_TOS, &[1]),
            ],
        )
        .map_err(|_| "no device over IPv6")?;
        if newlink("vx6t2", &[(IFLA_VXLAN_GROUP6, &ip(3))]) != Err(EEXIST) {
            return Err("two devices are to get the same frames");
        }
        let inner = frame(TO, 0xbb);
        let sent = around(&inner).ok_or("a frame does not go out over IPv6")?;
        // Traffic class 0xba and the flow label; hop limit of the device below.
        if sent[..4] != [0x6b, 0xa1, 0x23, 0x45] || sent[6..8] != [17, 64] {
            return Err("the IPv6 header is not that of the device");
        }
        if sent[8..24] != ip(1) || sent[24..40] != ip(2) {
            return Err("the addresses are not those of the route and the other end");
        }
        let udp = &sent[40..];
        if udp[2..4] != PORT.to_be_bytes() || udp[6..8] == [0, 0] {
            return Err("the UDP header is not that of the device");
        }
        if decode_header(&udp[8..]) != Some(9) || super::takes_zero_checksum(NET, udp) {
            return Err("the header of the tunnel is another one");
        }
        // What comes in from the other end is learned with its address.
        let mut reply = udp.to_vec();
        reply[16 + 6..16 + 12].copy_from_slice(&FAR);
        if encap_rcv_v4(NET, [192, 0, 2, 3], [192, 0, 2, 1], &reply, 0)
            || !encap_rcv_v6(NET, ip(3), &reply)
        {
            return Err("a datagram is taken by its family");
        }
        if vxlan_fdb_dump(DEV) != [(FAR, Gateway::V6(ip(3)), false)] {
            return Err("the other end is not learned");
        }
        let sent = around(&frame(FAR, 0)).ok_or("a frame to a learned address is lost")?;
        if sent[24..40] != ip(3) {
            return Err("a frame does not go to the end that was learned");
        }
        if vxlan_fdb_add(DEV, TO, [192, 0, 2, 3]) != Err(EAFNOSUPPORT)
            || vxlan_fdb_add(DEV, TO, Gateway::V6(ip(3))) != Ok(())
        {
            return Err("an entry has an address of the other family");
        }
        let _ = vxlan_dellink(DEV);
        iface::try_set_mtu(LOWER, 1400).map_err(|_| "no MTU for the lower device")?;
        let lower = iface::ifindex_of(LOWER).ok_or("no lower device")?;
        newlink(
            DEV,
            &[
                (IFLA_VXLAN_GROUP6, &ip(2)),
                (IFLA_VXLAN_LOCAL6, &ip(7)),
                (IFLA_VXLAN_LINK, &lower.to_ne_bytes()),
                (IFLA_VXLAN_TTL, &[9]),
                (IFLA_VXLAN_LABEL_POLICY, &1u32.to_ne_bytes()),
                (IFLA_VXLAN_UDP_ZERO_CSUM6_TX, &[1]),
                (IFLA_VXLAN_UDP_ZERO_CSUM6_RX, &[1]),
            ],
        )
        .map_err(|_| "no device without checksums")?;
        if iface::lookup(DEV).is_none_or(|dev| dev.mtu != 1330) {
            return Err("the MTU is not what the device below has room for");
        }
        let sent = around(&inner).ok_or("a frame does not go out without a checksum")?;
        if sent[46..48] != [0, 0] || sent[7] != 9 || sent[8..24] != ip(7) {
            return Err("checksum, hop limit and source are not as they were given");
        }
        if !super::takes_zero_checksum(NET, &sent[40..]) {
            return Err("a datagram without a checksum is refused");
        }
        // IFLA_VXLAN_LABEL_POLICY: the flow label of the packet in the frame.
        // The second time it is behind a VLAN tag.
        for at in [12, 16] {
            let mut inner = frame(TO, 0);
            inner[12..16].copy_from_slice(&[0x81, 0, 0, 5]);
            inner[at..at + 6].copy_from_slice(&[0x86, 0xdd, 0x60, 0x05, 0x43, 0x21]);
            let sent = around(&inner).ok_or("an IPv6 packet does not go out")?;
            if sent[..4] != [0x60, 0x05, 0x43, 0x21] {
                return Err("the flow label is not that of the packet in the frame");
            }
        }
        // The numbers that programs use.
        let numbers = [
            IFLA_VXLAN_UDP_ZERO_CSUM6_TX,
            IFLA_VXLAN_EXTERNAL,
            IFLA_VXLAN_LABEL,
            IFLA_VXLAN_VNIFILTER,
            IFLA_VXLAN_LABEL_POLICY,
        ];
        if numbers != [19, 25, 26, 30, 32] {
            return Err("an attribute has another number than in if_link.h");
        }
        Ok(())
    }

    /// `vxlan_xmit_one` for `AF_INET6`: source, hop limit, traffic class, flow label and UDP
    /// checksum of the packets around frames, and who gets the answers to them.
    fn frames_go_through_a_tunnel_over_ipv6() -> TestResult {
        crate::create_network_namespace(NET);
        let result = check();
        let _ = vxlan_dellink(DEV);
        let _ = vxlan_dellink("vx6t2");
        iface::unregister(LOWER);
        crate::release_network_namespace(NET);
        SENT.lock().clear();
        match result {
            Ok(()) => TestResult::Pass,
            Err(e) => TestResult::Fail(e),
        }
    }
    kernel_test_in!("net/vxlan", frames_go_through_a_tunnel_over_ipv6);
}
