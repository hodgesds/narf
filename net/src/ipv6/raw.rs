// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv6/raw.c (raw6_local_deliver, ipv6_raw_deliver,
// rawv6_send_hdrinc) of v7.4.
// Linux kernel credits: see LICENSES.md.

//! Packets for AF_INET6 raw sockets of other protocols than ICMPv6, whose sockets are in
//! [`super::icmp6_sock`], and those that a raw socket sends with a header of its own. The
//! sockets are with the socket layer.

use alloc::boxed::Box;
use alloc::string::String;
use core::sync::atomic::{AtomicU64, Ordering};

use narf_lib::sync::OnceLock;

use super::addrs;
use super::route::{self, Flow6, NextHop};
use crate::pkt::{write_eth_header, ETHERTYPE_IPV6, ETH_HDR_LEN};
use crate::pkt_ipv6::IPV6_HDR_LEN;
use crate::{iface, netfilter};

/// `::1`.
const LOOPBACK: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

/// A packet for this host, without its headers.
#[derive(Clone, Copy, Debug)]
pub struct Received<'a> {
    pub net_ns_id: u64,
    pub iface: &'a str,
    pub source: [u8; 16],
    pub destination: [u8; 16],
    pub protocol: u8,
    pub hop_limit: u8,
    pub traffic_class: u8,
    pub body: &'a [u8],
}

/// Gives the packet to the sockets that match it. Whether there was one.
type Hook = fn(&Received<'_>) -> bool;
static HOOK: OnceLock<Hook> = OnceLock::new();

/// A bit for each protocol that a socket was opened for since the boot.
static OPENED: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];

/// There is a raw socket for `protocol`, and `hook` hands packets to the sockets.
pub fn opened(protocol: u8, hook: Hook) {
    let _ = HOOK.set(hook);
    OPENED[usize::from(protocol / 64)].fetch_or(1 << (protocol % 64), Ordering::Release);
}

/// `raw6_local_deliver`.
pub(crate) fn deliver(packet: &Received<'_>) -> bool {
    let word = OPENED[usize::from(packet.protocol / 64)].load(Ordering::Acquire);
    if word & (1 << (packet.protocol % 64)) == 0 {
        return false;
    }
    HOOK.get().is_some_and(|hook| hook(packet))
}

/// Why [`send_whole`] did not send a packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendError {
    /// It is longer than the MTU of the device, which this is.
    TooLong(u32),
    /// It has no room for an IPv6 header.
    TooShort,
    /// There is no way, by the rule that says this errno or for want of a route.
    NoRoute(Option<i32>),
    /// The netfilter hooks dropped it.
    NotPermitted,
}

/// `rawv6_send_hdrinc` (IPV6_HDRINCL): send `packet` as it is, header and all, to `to`, which
/// `flow` leads to, out of the device `out` if there is one. The header need not name `to`.
pub fn send_whole(
    net_ns_id: u64,
    packet: &[u8],
    to: &[u8; 16],
    out: Option<&str>,
    flow: &Flow6<'_>,
) -> Result<(), SendError> {
    let local = *to == LOOPBACK || addrs::is_local_in(net_ns_id, to);
    let (name, next_hop) = match local {
        true => (String::from("lo"), *to),
        false => match route::find_in(net_ns_id, to, out, flow).map_err(SendError::NoRoute)? {
            NextHop::Direct(name) => (name, *to),
            NextHop::Gateway { iface, gateway } => (iface, gateway),
            NextHop::Unreachable => return Err(SendError::NoRoute(None)),
        },
    };
    let dev = iface::lookup_in(net_ns_id, &name).ok_or(SendError::NoRoute(None))?;
    if packet.len() > dev.mtu as usize {
        return Err(SendError::TooLong(dev.mtu));
    }
    if packet.len() < IPV6_HDR_LEN {
        return Err(SendError::TooShort);
    }
    if !netfilter::ipv6_passes(net_ns_id, &netfilter::HOOKS_OUT, "", &name, packet) {
        return Err(SendError::NotPermitted);
    }
    let mut frame = alloc::vec![0; ETH_HDR_LEN + packet.len()];
    let _ = write_eth_header(&mut frame, [0; 6], dev.mac, ETHERTYPE_IPV6);
    frame[ETH_HDR_LEN..].copy_from_slice(packet);
    if local {
        crate::tcp_stack::rx_handler_native_resolved(&dev, &mut frame, None);
        return Ok(());
    }
    if to[0] == 0xff {
        // RFC 2464 §7.
        let mac = [0x33, 0x33, to[12], to[13], to[14], to[15]];
        frame[..6].copy_from_slice(&mac);
        let _ = iface::send_on(&name, &frame);
        return Ok(());
    }
    let source = addrs::pick_source_in(net_ns_id, &name, &next_hop).unwrap_or(flow.src);
    let (egress, len) = (name.clone(), frame.len());
    let cont: crate::arp_cache::NeighCont = Box::new(move |mac| {
        if let Some(mac) = mac {
            frame[..6].copy_from_slice(&mac);
            let _ = iface::send_on(&egress, &frame);
        }
    });
    crate::ipv6_stack::neigh_output6(net_ns_id, &name, source, next_hop, len, cont);
    Ok(())
}
