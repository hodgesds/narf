// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The queries that a bridge with `mcast_querier` asks itself: `br_ip4_multicast_alloc_query`,
//! `br_ip6_multicast_alloc_query`, `br_multicast_port_query_queue_work` and
//! `br_multicast_query_queue_work` of v7.4.

use alloc::vec::Vec;

use super::state::Query;
use super::stats::{Kind, Way};
use super::{Address, Mdb};
use crate::bridge::port_usable;
use crate::iface::{self, DevUid, NetIfaceSnapshot};
use crate::pkt::{ETHERTYPE_IPV4, ETHERTYPE_IPV6, ETH_HDR_LEN};

/// `mrt / (HZ / IGMP_TIMER_SCALE)`.
const TENTH_MS: u64 = 100;

/// `igmpv3_exp_field_encode`, `mldv2_mrc`: a number, or from the highest bit on one with an
/// exponent of three bits in front of its lower `bits`, the largest for all that are larger.
fn encoded(value: u64, bits: u32) -> u64 {
    let top = 1 << (bits + 3);
    if value < top {
        return value;
    }
    if value >= ((2 << bits) - 1) << 10 {
        return 2 * top - 1;
    }
    let exponent = u64::BITS - value.leading_zeros() - (bits + 4);
    let mantissa = (value >> (exponent + 3)) & ((1 << bits) - 1);
    top | (u64::from(exponent) << bits) | mantissa
}

/// What follows the group in a query for sources: `suppress`, `qrv`, `qqic` and `nsrcs`, and
/// the sources.
fn push_sources(body: &mut Vec<u8>, query: &Query) {
    let every_s = encoded(query.interval_ms / 1_000, 4) as u8;
    body.extend_from_slice(&[(u8::from(query.suppress) << 3) | 2, every_s]);
    body.extend_from_slice(&(query.sources.len() as u16).to_be_bytes());
    for source in query.sources.iter() {
        body.extend_from_slice(source.bytes());
    }
}

/// The frame of `query` from a bridge with the address `mac`, which has `source`.
pub(super) fn frame(query: &Query, mac: [u8; 6], source: &Address) -> Option<(Vec<u8>, Kind)> {
    let mut frame = alloc::vec![0; ETH_HDR_LEN];
    let mut body = Vec::new();
    match (source, query.to) {
        (Address::V4(source), Address::V4(to)) => {
            let delay = query.delay_ms / TENTH_MS;
            let code = if query.by_source {
                encoded(delay, 4)
            } else {
                delay
            };
            body.extend_from_slice(&[0x11, code as u8, 0, 0]);
            body.extend_from_slice(query.group.bytes());
            if query.by_source {
                push_sources(&mut body, query);
            }
            let sum = crate::pkt::ip_checksum(&body);
            body[2..4].copy_from_slice(&sum.to_be_bytes());
            let to_mac = crate::udp_sock::ip_eth_mc_map(to);
            let _ = crate::pkt::write_eth_header(&mut frame, to_mac, mac, ETHERTYPE_IPV4);
            // Version 4 with one option, Internetwork Control, not to be fragmented, a TTL of
            // 1, and the Router Alert option.
            let mut header = [0u8; 24];
            header[..2].copy_from_slice(&[0x46, 0xc0]);
            header[2..4].copy_from_slice(&((24 + body.len()) as u16).to_be_bytes());
            header[6..10].copy_from_slice(&[0x40, 0, 1, crate::igmp::PROTOCOL]);
            header[12..16].copy_from_slice(source);
            header[16..20].copy_from_slice(&to);
            header[20..].copy_from_slice(&[148, 4, 0, 0]);
            let sum = crate::pkt::ip_checksum(&header);
            header[10..12].copy_from_slice(&sum.to_be_bytes());
            frame.extend_from_slice(&header);
        }
        (Address::V6(source), Address::V6(to)) => {
            let code = if query.by_source {
                encoded(query.delay_ms, 12)
            } else {
                query.delay_ms
            };
            body.extend_from_slice(&[130, 0, 0, 0]);
            body.extend_from_slice(&(code as u16).to_be_bytes());
            body.extend_from_slice(&[0, 0]);
            body.extend_from_slice(query.group.bytes());
            if query.by_source {
                push_sources(&mut body, query);
            }
            let sum = crate::pkt_ipv6::pseudo_checksum(*source, to, 58, &body);
            body[2..4].copy_from_slice(&sum.to_be_bytes());
            let to_mac = [0x33, 0x33, to[12], to[13], to[14], to[15]];
            let _ = crate::pkt::write_eth_header(&mut frame, to_mac, mac, ETHERTYPE_IPV6);
            frame.extend_from_slice(&[0x60, 0, 0, 0]);
            frame.extend_from_slice(&((8 + body.len()) as u16).to_be_bytes());
            // Behind the Hop-by-Hop header with the Router Alert option, a hop limit of 1.
            frame.extend_from_slice(&[0, 1]);
            frame.extend_from_slice(source);
            frame.extend_from_slice(&to);
            frame.extend_from_slice(&[58, 0, 5, 2, 0, 0, 0, 0]);
        }
        _ => return None,
    }
    let kind = Kind::of(matches!(source, Address::V6(_)), &body)?;
    frame.extend_from_slice(&body);
    Some((frame, kind))
}

/// Where a query of `bridge` comes from. For IPv4 that is no address unless
/// `mcast_query_use_ifaddr` is set; without one for IPv6 there is no query.
fn source_of(bridge: &NetIfaceSnapshot, query: &Query, use_ifaddr: bool) -> Option<Address> {
    let net_ns_id = bridge.net_ns_id;
    match query.to {
        Address::V4(_) if use_ifaddr => {
            Some(Address::V4(crate::igmp::select_address(net_ns_id, bridge)))
        }
        Address::V4(_) => Some(Address::V4([0; 4])),
        Address::V6(to) => {
            crate::ipv6::addrs::pick_source_in(net_ns_id, &bridge.name, &to).map(Address::V6)
        }
        Address::Mac(_) => None,
    }
}

/// Send `query` out of its port, or up to `bridge` itself, whose groups count too.
pub(super) fn send(bridge: &NetIfaceSnapshot, mdb: &Mdb, query: &Query) {
    let source = source_of(bridge, query, mdb.settings().use_ifaddr);
    if matches!(query.to, Address::V6(_)) {
        mdb.has_ipv6(source.is_some());
    }
    let Some(source) = source else {
        return;
    };
    let Some((frame, kind)) = frame(query, bridge.mac, &source) else {
        return;
    };
    if frame.len() > bridge.mtu as usize + ETH_HDR_LEN {
        return;
    }
    if query.port == DevUid::NONE {
        mdb.asked_from(source);
        mdb.count(DevUid::NONE, kind, Way::Received);
        crate::softnet::netif_rx(bridge, frame, crate::softnet::Entry::Frame);
        return;
    }
    let port = iface::lookup_uid(query.port).filter(port_usable);
    if let Some(port) = port.filter(|port| frame.len() <= port.mtu as usize + ETH_HDR_LEN) {
        mdb.count(query.port, kind, Way::Sent);
        let info = iface::TxSkbInfo::default();
        let _ = port.xmit_meta_info(&frame, crate::TxMeta::plain(), info);
    }
}
