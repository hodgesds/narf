// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux IPv4 raw send and local input of every protocol (net/ipv4/raw.c).
use super::send_ctl::{HeaderOptions, Ipc4};
use super::*;
use narf_net::icmp_sock::EchoSendOpts;
use narf_net::sock_tstamp::TxReq;

use narf_net::ip_options::RxOptions;
use narf_net::pkt::EthHeader;

/// The packets of `protocol` that are sent as `opts` say.
pub(super) fn flow_of(opts: &EchoSendOpts, protocol: u8) -> narf_net::route::SocketFlow {
    narf_net::route::SocketFlow {
        by: opts.route_by,
        src: opts.src.unwrap_or([0; 4]),
        proto: protocol,
        ..Default::default()
    }
}

impl SocketFile {
    /// What this raw or ping socket, which is bound to `src`, 0 for no address, sends a
    /// message for `dst` with (`raw_sendmsg`, `ping_v4_sendmsg`).
    pub(super) fn raw_send_opts(
        &self,
        ipc: &Ipc4,
        src: u32,
        dst: u32,
        ip_options: Option<HeaderOptions>,
    ) -> EchoSendOpts {
        let own = self.options.lock().ext.priority;
        let priority = self.send_priority4(ipc.tos, own);
        let o = self.options.lock();
        let multicast = sockopt::is_multicast_v4(dst);
        let (group_oif, group_src) = (o.ext.ip_mc_index, o.ext.ip_mc_addr);
        let src = match ipc.source.unwrap_or(src) {
            0 if multicast => group_src,
            src => src,
        };
        let last_oif = if multicast {
            group_oif
        } else {
            o.ext.ip_uc_index
        };
        let oif = [ipc.oif, o.bindtodevice_index, last_oif]
            .into_iter()
            .find(|dev| *dev != 0);
        let socket = self.route_by(&o);
        let ttl = if multicast {
            Some(o.ip_multicast_ttl as u8)
        } else {
            o.ip_ttl
        };
        EchoSendOpts {
            src: (src != 0).then(|| src.to_be_bytes()),
            oif: oif.unwrap_or(0),
            priority,
            route_by: narf_net::route::RouteBy {
                tos: ipc.tos.unwrap_or(socket.tos),
                mark: ipc.mark.unwrap_or(socket.mark),
                ..socket
            },
            ttl: ipc.ttl.or(ttl),
            onlink: o.ext.dontroute || ipc.is_strict(),
            ip_options,
            probe: false,
        }
    }

    pub(super) fn send_raw_ipv4(
        &self,
        protocol: narf_net::icmp_sock::raw::Protocol,
        data: &[u8],
        flags: u32,
        dst: u32,
        src: u32,
        connected: bool,
    ) -> SocketOpResult {
        use narf_net::icmp_sock::{raw, IcmpError2};
        let ipc = match self.ip_cmsg_send(&self.take_send_ip_cmsg().with_flags(flags)) {
            Ok(ipc) => ipc,
            Err(e) => return SocketOpResult::Err(e),
        };
        // `inet_create`.
        let hdrincl = self.options.lock().ext.ip_hdrincl || self.protocol == IPPROTO_RAW;
        // Whoever gives the header gives its options.
        if hdrincl && ipc.options.is_some() {
            return SocketOpResult::Err(SockError::InvalidArg);
        }
        let (dst, ip_options) = match ipc.route_to(dst) {
            Ok(route) => route,
            Err(e) => return SocketOpResult::Err(e),
        };
        let route = self.raw_send_opts(&ipc, src, dst, ip_options);
        let sent_as = flow_of(&route, protocol.number());
        let out = (route.oif, route.onlink);
        let way = || self.confirm4(ipc.way, dst, out, &sent_as);
        if ipc.way.probe {
            return confirm::probed(way(), data.len());
        }
        let options = {
            let o = self.options.lock();
            raw::SendOptions {
                ttl: route.ttl,
                tos: route.route_by.tos,
                route,
                hdrincl,
                flow_protocol: ipc.protocol,
                pmtudisc: o.ext.ip_pmtudisc,
                nodefrag: o.ext.ip_nodefrag,
            }
        };
        // `sock_alloc_send_pskb`.
        if let Some(error) = self.take_pending_error() {
            return SocketOpResult::Err(error);
        }
        // `skb_setup_tx_timestamp`, `ip_append_data`.
        let sockc = self.send_sockc();
        let tstamp = if hdrincl {
            TxReq::sock_tx_timestamp(&self.tstamp, &sockc)
        } else {
            TxReq::ip_append(&self.tstamp, &sockc)
        };
        let sent = raw::send(
            protocol,
            self.net_ns_id(),
            dst.to_be_bytes(),
            data,
            options,
            connected.then_some(&self.inet_id),
            tstamp.clone(),
        );
        if ipc.way.confirm && sent.is_ok() {
            let _ = way();
        }
        // What has no route or is too long takes no key.
        let refused = matches!(
            sent,
            Err(IcmpError2::Route(_)
                | IcmpError2::NetworkUnreachable
                | IcmpError2::LocalMsgSize { .. }
                | IcmpError2::MsgTooLong)
        );
        if let Some(req) = tstamp.filter(|_| refused) {
            req.abort(&sockc);
        }
        match sent {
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

/// `raw_icmp_error`: whether a raw socket may have sent a packet of `protocol` from `own` to
/// `peer`, about which something came in on the device `dif`.
pub(super) fn has_sender(ns: u64, protocol: u8, own: [u8; 4], peer: [u8; 4], dif: u32) -> bool {
    let (own, peer) = (u32::from_be_bytes(own), u32::from_be_bytes(peer));
    proc_sockets::raw_sockets_in(ns, u32::from(protocol)).any(|socket| {
        let bound = socket.options.lock().bindtodevice_index;
        let state = socket.state.lock();
        let SocketState::InetRaw {
            local_addr,
            peer: to,
            ..
        } = &*state
        else {
            return false;
        };
        (bound == 0 || bound == dif)
            && (*local_addr == 0 || *local_addr == own)
            && to.is_none_or(|(to, _)| to == peer)
    })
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
        let (limit, filter, tells_drops) = {
            let opts = socket.options.lock();
            if opts.bindtodevice_index != 0 && opts.bindtodevice_index != ifindex {
                continue;
            }
            if alert && !opts.ext.ip_router_alert {
                continue;
            }
            let limit = opts.rcvbuf as usize;
            (limit, opts.sk_filter(), opts.ext.rxq_ovfl)
        };
        if !sockopt::ip_mc_sf_allow(&socket, dst, src, ifindex) {
            continue;
        }
        let mut state = socket.state.lock();
        let SocketState::InetRaw {
            ref mut local_addr,
            peer,
            inbox,
            ref mut rx_bytes,
            ref mut icmp_filter,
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
        if is_icmp && !alert && filtered() {
            continue;
        }
        if *rx_bytes >= limit {
            socket.count_drop();
            continue;
        }
        // `raw_rcv`.
        if !narf_net::xfrm::raw::lets_in4(&socket.xfrm_weak(), ns, device, bytes) {
            socket.count_drop();
            continue;
        }
        let kept = if let Some(filter) = filter {
            let Some((frame, dev)) = filter_packet.get_or_insert_with(|| {
                let snapshot = narf_net::iface::lookup_in(ns, device)?;
                let dev = narf_net::raw_sock::NetDev::from_snapshot(&snapshot);
                let length = narf_net::pkt::ETH_HDR_LEN + bytes.len();
                let mut frame = Vec::new();
                frame.try_reserve_exact(length).ok()?;
                frame.resize(length, 0);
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
                // Without a link-layer header the packet begins where it would.
                mac_off: if dev.addr_len() == 0 {
                    narf_net::pkt::ETH_HDR_LEN
                } else {
                    0
                },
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
        // `raw_rcv`: dropped where there is no memory for a copy.
        let mut payload = Vec::new();
        if payload.try_reserve_exact(kept.len()).is_err() {
            continue;
        }
        payload.extend_from_slice(kept);
        inbox.push_back(DgramPacket {
            peer_unix: None,
            sender_cred: None,
            peer_addr: src,
            peer_port: 0,
            payload,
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
                frag_max: narf_net::rx_headers::current().frag_max,
                dropcount: if tells_drops { socket.drops() } else { 0 },
            }),
            sum: Default::default(),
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

/// `raw_err`: a redirect about a packet of a raw socket is one about a packet that this host
/// has sent, whatever its protocol is.
fn raw_sockets_are_senders() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    const UDP: u32 = 17;
    let (own, peer) = ([10, 83, 0, 1], [198, 51, 100, 83]);
    let asked = |ns, protocol| has_sender(ns, protocol, own, peer, 1);
    let socket = SocketFile::with_protocol(AF_INET, SOCK_RAW, UDP);
    let ns = socket.net_ns_id();
    let is_one = asked(ns, 17) && !asked(ns, 6) && !asked(ns ^ 0x7636_00c9, 17);
    socket.options.lock().bindtodevice_index = 2;
    let elsewhere = asked(ns, 17);
    drop(socket);
    if !is_one {
        return TestResult::Fail("a raw socket is not the sender of its protocol alone");
    }
    if elsewhere {
        return TestResult::Fail("a socket of another device is the sender");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("userspace/socket-raw", raw_sockets_are_senders);
