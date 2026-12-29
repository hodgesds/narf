// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! IPv4 raw ICMP and UDP sockets (Linux net/ipv4/raw.c).

use super::*;
use core::sync::atomic::AtomicU64;
use narf_lib::sync::OnceLock;

const ENETUNREACH: i32 = narf_lib::errno::ENETUNREACH as i32;

/// `raw_v4_input` for an IPv4 packet that came to a device of a namespace: whether a socket
/// wants it.
type RxHook = fn(u64, &str, &crate::pkt::EthHeader, &[u8]) -> bool;
static RX: OnceLock<RxHook> = OnceLock::new();
/// A bit for each protocol that there was a raw socket of: packets of the others cost nothing.
static SOCKETS_OF: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];

/// `ip_call_ra_chain` for an IPv4 packet with a Router Alert that came to a device of a
/// namespace to be passed on: whether a socket of its protocol asks for such ones, and with
/// the packet it gets it.
type AlertHook = fn(u64, &str, u8, Option<&[u8]>) -> bool;
static ALERT: OnceLock<AlertHook> = OnceLock::new();

/// There is a raw socket of `protocol`: `hook` gets the packets of it.
pub fn install_rx_hook(protocol: u8, hook: RxHook) {
    let _ = RX.set(hook);
    let bit = 1 << (protocol % 64);
    SOCKETS_OF[usize::from(protocol / 64)].fetch_or(bit, Ordering::Release);
}

/// `raw_local_deliver`: `ip`, a whole packet for this host, goes to the raw sockets of its
/// protocol. Returns whether there is one that it is for.
pub(crate) fn deliver_rx(ns: u64, device: &str, eth: &crate::pkt::EthHeader, ip: &[u8]) -> bool {
    let Some(protocol) = ip.get(9).copied() else {
        return false;
    };
    let sockets = SOCKETS_OF[usize::from(protocol / 64)].load(Ordering::Acquire);
    sockets & (1 << (protocol % 64)) != 0 && RX.get().is_some_and(|hook| hook(ns, device, eth, ip))
}

/// A raw socket asks for packets with a Router Alert (IP_ROUTER_ALERT): `hook` gets them.
pub fn install_alert_hook(hook: AlertHook) {
    let _ = ALERT.set(hook);
}

/// `ip_call_ra_chain`: `packet`, which has a Router Alert and is to be passed on, goes to the
/// sockets that ask for it, whole. Returns whether there is one: then it is not passed on.
pub(crate) fn on_alert(ns: u64, device: &str, packet: &[u8]) -> bool {
    let (Some(hook), Some(protocol)) = (ALERT.get(), packet.get(9).copied()) else {
        return false;
    };
    if !hook(ns, device, protocol, None) {
        return false;
    }
    if !crate::ip_fragment::is_fragment(packet) {
        return hook(ns, device, protocol, Some(packet));
    }
    let user = crate::ip_fragment::DefragUser::RouterAlert;
    if let Some(whole) = crate::ip_fragment::ip_defrag_user(ns, user, device, packet, false) {
        hook(ns, device, protocol, Some(&whole.packet));
    }
    true
}

/// Transport headers supplied by the caller in the raw IPv4 output path.
#[derive(Clone, Copy, Debug)]
#[repr(u8)]
pub enum Protocol {
    Icmp = IP_PROTO_ICMP,
    Udp = IP_PROTO_UDP,
}

impl Protocol {
    pub fn from_number(number: u32) -> Option<Self> {
        match number {
            n if n == u32::from(IP_PROTO_ICMP) => Some(Self::Icmp),
            n if n == u32::from(IP_PROTO_UDP) => Some(Self::Udp),
            _ => None,
        }
    }
}

/// `raw_v4_match` for an error: whether a raw socket of the namespace and protocol may have
/// sent a packet from the first address to the second one out of the device with the number.
pub type SenderHook = fn(u64, u8, [u8; 4], [u8; 4], u32) -> bool;
static SENDERS: OnceLock<SenderHook> = OnceLock::new();

/// The raw sockets are asked with `hook` from the first one on.
pub fn install_sender_hook(hook: SenderHook) {
    let _ = SENDERS.set(hook);
}

/// Whether a raw socket may have sent the packet whose header `quoted` begins with.
pub(super) fn has_sender(net_ns_id: u64, dif: u32, quoted: &[u8]) -> bool {
    let address = |at: usize| [quoted[at], quoted[at + 1], quoted[at + 2], quoted[at + 3]];
    let hook = SENDERS.get();
    hook.is_some_and(|hook| hook(net_ns_id, quoted[9], address(12), address(16), dif))
}

/// Per-send options from the privileged IPv4 raw socket.
#[derive(Debug)]
pub struct SendOptions {
    pub route: EchoSendOpts,
    pub ttl: u8,
    /// Written to the header; the route goes by `route.route_by.tos`.
    pub tos: u8,
    pub hdrincl: bool,
    pub pmtudisc: i32,
    /// `IP_NODEFRAG`: fragments leave as they are, tracked or not.
    pub nodefrag: bool,
}

pub(crate) fn route(
    ns: u64,
    dst: [u8; 4],
    oif: u32,
    sent: &crate::route::SocketFlow,
) -> Result<iface::Ipv4Egress, i32> {
    if iface::is_local_addr_in(ns, dst) {
        let dev = iface::lookup_in(ns, "lo").ok_or(ENETUNREACH)?;
        if oif != 0 && iface::by_index_in(ns, oif).is_none() {
            return Err(ENETUNREACH);
        }
        return Ok(iface::Ipv4Egress {
            dev,
            nexthop: dst,
            src: if dst[0] == 127 { [127, 0, 0, 1] } else { dst },
        });
    }
    iface::ethernet_route_for(crate::route::Flow4::sent(ns, dst, sent), oif)
}

/// Send the caller's transport header, checksum and payload intact.
/// With IP_HDRINCL the user provides the IP header and options too.
pub fn send(
    protocol: Protocol,
    ns: u64,
    dst: [u8; 4],
    data: &[u8],
    options: SendOptions,
    inet_id: Option<&core::sync::atomic::AtomicU16>,
) -> Result<(), IcmpError2> {
    let total = data.len() + if options.hdrincl { 0 } else { IPV4_HDR_LEN };
    let wire_len = u16::try_from(total).map_err(|_| IcmpError2::MsgTooLong)?;
    let sent = options.route.flow(protocol as u8);
    let route = route(ns, dst, options.route.oif, &sent).map_err(IcmpError2::Route)?;
    let src = options.route.src.unwrap_or(route.src);
    let mtu = crate::ip_output::fragsize(options.pmtudisc, route.dev.mtu);
    if options.hdrincl {
        if total > route.dev.mtu as usize {
            return Err(IcmpError2::LocalMsgSize {
                info: route.dev.mtu,
            });
        }
    } else {
        match crate::ip_output::append_check(options.pmtudisc, mtu, data.len()) {
            Ok(()) => {}
            Err(crate::ip_output::AppendError::NetUnreach) => {
                return Err(IcmpError2::NetworkUnreachable)
            }
            Err(crate::ip_output::AppendError::MsgSize { info }) => {
                return Err(IcmpError2::LocalMsgSize { info })
            }
        }
    }
    let mut frame = alloc::vec![0; ETH_HDR_LEN + total];
    write_eth_header(&mut frame, [0; 6], route.dev.mac, ETHERTYPE_IPV4);
    let ip = &mut frame[ETH_HDR_LEN..];
    if options.hdrincl {
        if data.len() < IPV4_HDR_LEN {
            return Err(IcmpError2::InvalidHeader);
        }
        let ihl = usize::from(data[0] & 15) * 4;
        if data[0] >> 4 != 4 || ihl < IPV4_HDR_LEN || ihl > total || data[9] != protocol as u8 {
            return Err(IcmpError2::InvalidHeader);
        }
        ip.copy_from_slice(data);
        if ip[12..16] == [0; 4] {
            ip[12..16].copy_from_slice(&src);
        }
        ip[2..4].copy_from_slice(&wire_len.to_be_bytes());
        if ip[4..6] == [0; 2] {
            crate::ip_output::select_ident(ns, ip, None, false);
        }
        ip[10..12].fill(0);
        let sum = ip_checksum(&ip[..ihl]);
        ip[10..12].copy_from_slice(&sum.to_be_bytes());
    } else {
        write_ipv4_header(ip, wire_len, protocol as u8, src, dst);
        ip[1] = options.tos;
        ip[8] = options.ttl;
        crate::ip_output::make_header(ns, ip, options.pmtudisc, mtu, inet_id);
        set_ipv4_checksum(ip);
        ip[IPV4_HDR_LEN..].copy_from_slice(data);
    }
    if matches!(protocol, Protocol::Icmp) {
        // `raw_send_hdrinc` counts a message with a whole header, `__ip_make_skb` any.
        let header = if options.hdrincl {
            usize::from(ip[0] & 15) * 4
        } else {
            IPV4_HDR_LEN
        };
        let message = &ip[header..];
        if !options.hdrincl || message.len() >= ICMP_ECHO_HDR_LEN {
            crate::icmp_mib::sent(ns, message.first().copied().unwrap_or(0));
        }
    }
    // `ipv4_conntrack_defrag`: the caller's own fragments are reassembled
    // before they are tracked, and leave as fragments again.
    let mut frag_max_size = 0;
    if options.hdrincl
        && !options.nodefrag
        && crate::ip_fragment::is_fragment(ip)
        && crate::netfilter::conntrack::in_use(ns)
    {
        let user = crate::ip_fragment::DefragUser::ConntrackOut;
        let Some(whole) = crate::ip_fragment::ip_defrag_user(ns, user, "", ip, false) else {
            return Ok(());
        };
        frag_max_size = whole.frag_max_size;
        frame.truncate(ETH_HDR_LEN);
        frame.extend_from_slice(&whole.packet);
    }
    match nf_tx_filter_in(ns, &route.dev.name, &mut frame[ETH_HDR_LEN..]) {
        crate::netfilter::Verdict::Accept => {}
        // `nf_hook_slow`: NF_DROP is -EPERM to the sender.
        crate::netfilter::Verdict::Drop => return Err(IcmpError2::NotPermitted),
        _ => return Ok(()),
    }
    if route.dev.name == "lo" {
        // Re-enter the RX path from process context on this namespace's lo,
        // before lo's xmit path would take its recursion guard. `route.dev`
        // is the namespace's loopback, so the net-ns is preserved.
        crate::tcp_stack::rx_handler_native_resolved(&route.dev, &mut frame, None);
        return Ok(());
    }
    let mac = if crate::iface::is_broadcast_in(ns, dst) {
        Some([0xff; 6])
    } else if crate::ip_local::is_multicast(dst) {
        Some([1, 0, 0x5e, dst[1] & 0x7f, dst[2], dst[3]])
    } else {
        crate::arp_cache::lookup(&route.dev.name, route.nexthop)
    };
    let info = iface::TxSkbInfo {
        priority: options.route.priority,
        rx_queue: None,
        edt_ns: 0,
    };
    let sent = if frag_max_size != 0 {
        let mut pieces = Vec::new();
        let ll = ETH_HDR_LEN;
        crate::ip_output::ip_refragment(ns, &frame, ll, mtu, frag_max_size, |piece| {
            pieces.push(piece.to_vec());
            Ok(())
        })
        .and_then(|()| {
            pieces.into_iter().try_for_each(|piece| {
                let piece = iface::TxBuf::Mem(piece);
                let dev = route.dev.clone();
                finish_output(ns, piece, dev, route.nexthop, mac, mtu, false, info)
            })
        })
    } else {
        finish_output(
            ns,
            iface::TxBuf::Mem(frame),
            route.dev,
            route.nexthop,
            mac,
            mtu,
            !options.hdrincl && crate::ip_output::ip_sk_ignore_df(options.pmtudisc),
            info,
        )
    };
    sent.map_err(|e| match e {
        crate::ip_output::OutputError::MsgSize => IcmpError2::MsgTooLong,
        crate::ip_output::OutputError::Output => IcmpError2::NoInterface,
    })
}
