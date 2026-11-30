//! IPv4 ICMP raw sockets (Linux net/ipv4/raw.c).

use super::*;

type RxHook = fn(u64, &str, &crate::pkt::EthHeader, &[u8]);
static RX_HOOK: IrqSafeSpinLock<Option<RxHook>> = IrqSafeSpinLock::new(None);

/// Register the userspace raw socket fanout. Receivers see the full IPv4
/// datagram after reassembly and LOCAL_IN, before ICMP consumes its header.
pub fn install_rx_hook(hook: RxHook) {
    *RX_HOOK.lock() = Some(hook);
}

pub(crate) fn deliver_rx(ns: u64, device: &str, eth: &crate::pkt::EthHeader, datagram: &[u8]) {
    let hook = *RX_HOOK.lock();
    if let Some(hook) = hook {
        hook(ns, device, eth, datagram);
    }
}

/// Per-send options from the privileged IPv4 ICMP socket.
#[derive(Debug)]
pub struct SendOptions {
    pub route: EchoSendOpts,
    pub ttl: u8,
    pub tos: u8,
    pub hdrincl: bool,
    pub pmtudisc: i32,
}

pub(super) fn route(ns: u64, dst: [u8; 4], oif: u32) -> Option<iface::Ipv4Egress> {
    if iface::is_local_addr_in(ns, dst) {
        let dev = iface::lookup_in(ns, "lo")?;
        if oif != 0 && iface::by_index_in(ns, oif).is_none() {
            return None;
        }
        return Some(iface::Ipv4Egress {
            dev,
            nexthop: dst,
            src: if dst[0] == 127 { [127, 0, 0, 1] } else { dst },
        });
    }
    iface::ethernet_route_in(ns, dst, oif)
}

/// Send the caller's ICMP bytes, including its identifier and checksum.
/// With IP_HDRINCL the user provides the IP header and options too.
pub fn send(
    ns: u64,
    dst: [u8; 4],
    data: &[u8],
    options: SendOptions,
    inet_id: Option<&core::sync::atomic::AtomicU16>,
) -> Result<(), IcmpError2> {
    let total = data.len() + if options.hdrincl { 0 } else { IPV4_HDR_LEN };
    let wire_len = u16::try_from(total).map_err(|_| IcmpError2::MsgTooLong)?;
    let route = route(ns, dst, options.route.oif).ok_or(IcmpError2::NetworkUnreachable)?;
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
        if data[0] >> 4 != 4 || ihl < IPV4_HDR_LEN || ihl > total || data[9] != IP_PROTO_ICMP {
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
        write_ipv4_header(ip, wire_len, IP_PROTO_ICMP, src, dst);
        ip[1] = options.tos;
        ip[8] = options.ttl;
        crate::ip_output::make_header(ns, ip, options.pmtudisc, mtu, inet_id);
        set_ipv4_checksum(ip);
        ip[IPV4_HDR_LEN..].copy_from_slice(data);
    }
    if nf_tx_filter_in(ns, &route.dev.name, ip) != crate::netfilter::Verdict::Accept {
        return Ok(());
    }
    if route.dev.name == "lo" {
        // The reply can immediately enter lo's real xmit path. Enter input
        // from process context here, before that path takes its recursion guard.
        crate::tcp_stack::dispatch_l3(Some("lo"), ns, &frame, false);
        return Ok(());
    }
    let mac = if crate::iface::is_broadcast_in(ns, dst) {
        Some([0xff; 6])
    } else if crate::ip_local::is_multicast(dst) {
        Some([1, 0, 0x5e, dst[1] & 0x7f, dst[2], dst[3]])
    } else {
        crate::arp_cache::lookup(&route.dev.name, route.nexthop)
    };
    finish_output(
        ns,
        iface::TxBuf::Mem(frame),
        route.dev,
        route.nexthop,
        mac,
        mtu,
        !options.hdrincl && crate::ip_output::ip_sk_ignore_df(options.pmtudisc),
    )
    .map_err(|e| match e {
        crate::ip_output::OutputError::MsgSize => IcmpError2::MsgTooLong,
        crate::ip_output::OutputError::Output => IcmpError2::NoInterface,
    })
}
