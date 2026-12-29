// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux IPv4 raw ICMP and UDP send and local input (net/ipv4/raw.c).
use super::*;

use narf_net::ip_options::RxOptions;
use narf_net::pkt::EthHeader;

impl SocketFile {
    pub(super) fn send_raw_ipv4(
        &self,
        protocol: narf_net::icmp_sock::raw::Protocol,
        data: &[u8],
        dst: u32,
        src: u32,
        connected: bool,
    ) -> SocketOpResult {
        use narf_net::icmp_sock::{raw, EchoSendOpts, IcmpError2};
        let priority = self.send_priority();
        let options = {
            let o = self.options.lock();
            raw::SendOptions {
                route: EchoSendOpts {
                    priority,
                    src: (src != 0).then(|| src.to_be_bytes()),
                    oif: if o.bindtodevice_index != 0 {
                        o.bindtodevice_index
                    } else {
                        o.ext.ip_uc_index
                    },
                    route_by: self.route_by(&o),
                    probe: false,
                },
                ttl: o.ip_ttl as u8,
                tos: o.ip_tos as u8,
                hdrincl: o.ext.ip_hdrincl,
                pmtudisc: o.ext.ip_pmtudisc,
                nodefrag: o.ext.ip_nodefrag,
            }
        };
        match raw::send(
            protocol,
            self.net_ns_id(),
            dst.to_be_bytes(),
            data,
            options,
            connected.then_some(&self.inet_id),
        ) {
            Ok(()) => SocketOpResult::Ok(data.len() as u64),
            Err(IcmpError2::LocalMsgSize { info }) => {
                self.ip_local_error(errno::EMSGSIZE as u32, dst, 0, info);
                SocketOpResult::Err(SockError::MsgSize)
            }
            Err(IcmpError2::MsgTooLong | IcmpError2::BufferTooSmall) => {
                SocketOpResult::Err(SockError::MsgSize)
            }
            Err(IcmpError2::InvalidHeader) => SocketOpResult::Err(SockError::InvalidArg),
            Err(IcmpError2::Route(errno)) => SocketOpResult::Err(SockError::from_stack(errno)),
            Err(IcmpError2::NotPermitted) => SocketOpResult::Err(SockError::PermDenied),
            Err(IcmpError2::NetworkUnreachable | IcmpError2::NoInterface) => {
                SocketOpResult::Err(SockError::NetUnreach)
            }
        }
    }
}

/// raw_local_deliver → raw_v4_input. Match every receiver, including the
/// sender on a local route. Remote transmits never enter this input path.
/// Returns whether the packet is for a socket, which may have no room for it.
pub(super) fn deliver(ns: u64, device: &str, eth: &EthHeader, bytes: &[u8]) -> bool {
    receive(ns, device, eth, bytes, false)
}

/// `ip_call_ra_chain`: whether a raw socket of `protocol` asks for the packets with a Router
/// Alert that `device` passes on, and if there is a `packet`, the sockets get it.
pub(super) fn on_alert(ns: u64, device: &str, protocol: u8, packet: Option<&[u8]>) -> bool {
    let Some(packet) = packet else {
        let ifindex = narf_net::iface::ifindex_of(device).unwrap_or(0);
        return proc_sockets::raw_sockets_in(ns, u32::from(protocol)).any(|socket| {
            let opts = socket.options.lock();
            opts.ext.ip_router_alert
                && (opts.bindtodevice_index == 0 || opts.bindtodevice_index == ifindex)
        });
    };
    let eth = EthHeader {
        dst: [0; 6],
        src: [0; 6],
        ethertype: narf_net::pkt::ETHERTYPE_IPV4,
    };
    receive(ns, device, &eth, packet, true)
}

/// The packet `bytes` goes to the raw sockets that it is for, or with `alert` to those that
/// ask for the packets of others with a Router Alert.
fn receive(ns: u64, device: &str, eth: &EthHeader, bytes: &[u8], alert: bool) -> bool {
    let Some((ip, payload)) = narf_net::pkt::parse_ipv4(bytes) else {
        return false;
    };
    let is_icmp = ip.protocol == narf_net::pkt::IP_PROTO_ICMP;
    let mut wanted = false;
    let ifindex = narf_net::iface::ifindex_of(device).unwrap_or(0);
    let src = u32::from_be_bytes(ip.src_ip);
    let dst = u32::from_be_bytes(ip.dst_ip);
    let mut delivered = false;
    // Allocate the contiguous link+IP view only when a socket has a filter.
    let mut filter_packet = None;
    for socket in proc_sockets::raw_sockets_in(ns, u32::from(ip.protocol)) {
        let (limit, filter) = {
            let opts = socket.options.lock();
            if opts.bindtodevice_index != 0 && opts.bindtodevice_index != ifindex {
                continue;
            }
            if alert && !opts.ext.ip_router_alert {
                continue;
            }
            (opts.rcvbuf as usize, opts.sk_filter())
        };
        let mut state = socket.state.lock();
        let SocketState::InetRaw {
            local_addr,
            peer,
            inbox,
            rx_bytes,
            icmp_filter,
            ..
        } = &mut *state
        else {
            continue;
        };
        let for_socket =
            (*local_addr == 0 || *local_addr == dst) && peer.is_none_or(|(peer, _)| peer == src);
        if !alert && !for_socket {
            continue;
        }
        wanted = true;
        // `icmp_filter`: a message without a whole header is for nobody.
        let filtered =
            || payload.len() < 8 || payload[0] < 32 && *icmp_filter & (1u32 << payload[0]) != 0;
        if *rx_bytes >= limit || (is_icmp && !alert && filtered()) {
            continue;
        }
        let kept = if let Some(filter) = filter {
            let Some((frame, dev)) = filter_packet.get_or_insert_with(|| {
                let snapshot = narf_net::iface::lookup_in(ns, device)?;
                let dev = narf_net::raw_sock::NetDev::from_snapshot(&snapshot);
                let mut frame = alloc::vec![0; narf_net::pkt::ETH_HDR_LEN + bytes.len()];
                narf_net::pkt::write_eth_header(&mut frame, eth.dst, eth.src, eth.ethertype);
                frame[narf_net::pkt::ETH_HDR_LEN..].copy_from_slice(bytes);
                Some((frame, dev))
            }) else {
                continue;
            };
            let view = narf_net::cbpf::SkbView {
                frame,
                data_off: narf_net::pkt::ETH_HDR_LEN,
                len: bytes.len(),
                mac_off: 0,
                net_off: narf_net::pkt::ETH_HDR_LEN,
                protocol: eth.ethertype,
                pkt_type: dev.pkt_type(frame),
                ifindex,
                hatype: dev.hatype,
                vlan: None,
                queue_mapping: 0,
                hash: 0,
            };
            let kept = match filter {
                narf_net::raw_sock::SkFilter::Classic(prog) => narf_net::cbpf::run(&prog, &view),
                narf_net::raw_sock::SkFilter::Ebpf(prog) => {
                    prog.run(&narf_net::raw_sock::SkFilterSkb {
                        data: bytes,
                        protocol: view.protocol,
                        pkt_type: view.pkt_type,
                        ifindex,
                    })
                }
            } as usize;
            if kept == 0 {
                continue;
            }
            &bytes[..kept.min(bytes.len())]
        } else {
            bytes
        };
        inbox.push_back(DgramPacket {
            peer_unix: None,
            sender_cred: None,
            peer_addr: src,
            peer_port: 0,
            payload: kept.to_vec(),
            fds: Default::default(),
            _wmem: None,
            inet4_rx: Some(Inet4RxInfo {
                dst,
                dport: 0,
                ifindex,
                spec_dst: dst,
                ttl: bytes[8],
                tos: bytes[1],
                options: RxOptions::new(ip.src_ip, narf_net::ip_options::of(bytes)),
                gso_size: 0,
                tstamp_ns: rx_tstamp_now_ns(),
                hwtstamp_ns: narf_net::sock_tstamp::current_rx_hwtstamp(),
                pkt_len: (narf_net::pkt::ETH_HDR_LEN + bytes.len()) as u32,
            }),
        });
        *rx_bytes += kept.len() + narf_net::raw_sock::SKB_TRUESIZE_OVERHEAD;
        socket.dgram_readiness.set(narf_filesystem::POLL_IN, 0);
        drop(state);
        socket.dgram_readiness.notify(narf_filesystem::POLL_IN);
        delivered = true;
    }
    if delivered {
        narf_net::readiness::notify(0);
    }
    wanted
}
