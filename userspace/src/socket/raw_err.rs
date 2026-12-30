// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/raw.c (raw_icmp_error, raw_err), net/ipv4/ping.c
// (ping_err), net/ipv6/raw.c (raw6_icmp_error, rawv6_err), net/ipv4/tcp_ipv4.c
// (tcp_v4_err), net/ipv6/tcp_ipv6.c (tcp_v6_err).
// Linux kernel credits: see LICENSES.md.

//! What raw and ping sockets hear of ICMP errors about their packets, and TCP sockets of
//! those that end a handshake.

use core::net::IpAddr;

use narf_net::icmp_err::{ErrorRx, Quoted};
use narf_net::ipv6::echo::supported;
use narf_net::ipv6_stack::icmpv6_err_convert;
use narf_net::udp_sock::icmp_err_convert;

use super::proc_sockets::sockets_in;
use super::*;

/// `ICMP_SOURCE_QUENCH`, `ICMP_REDIRECT`.
const QUENCH_OR_REDIRECT: [u8; 2] = [4, 5];
const EMSGSIZE: i32 = errno::EMSGSIZE as i32;

/// `raw_sk_bound_dev_eq`, where an unknown device is any.
fn on_its_device(bound: u32, arrived: u32) -> bool {
    bound == 0 || arrived == 0 || bound == arrived
}

impl SocketFile {
    /// `datagram_poll`: a pending error, or one in the error queue, is EPOLLERR.
    pub(super) fn poll_error(&self) -> u32 {
        if self.pending_error.lock().is_some() || self.has_inet_err() {
            narf_filesystem::POLL_ERR
        } else {
            0
        }
    }

    /// `sk->sk_err = err; sk_error_report(sk)`.
    pub(super) fn report_error(&self, errno: i32) {
        self.set_pending_error(SockError::Stack(errno));
        // Who polls a ping or a raw ICMPv6 socket waits on the cell of the network stack.
        if self.is_ping() {
            self.ping_socket()
                .readiness()
                .notify(narf_filesystem::POLL_ERR);
        } else if let Some(cell) = self.raw_icmp6_readiness() {
            cell.notify(narf_filesystem::POLL_ERR);
        }
        self.dgram_readiness.notify(narf_filesystem::POLL_ERR);
        narf_net::readiness::notify(0);
    }

    fn raw_icmp6_readiness(&self) -> Option<Arc<narf_lib::readiness::Readiness>> {
        if (self.domain, self.kind) != (AF_INET6, SOCK_RAW) {
            return None;
        }
        let id = match &*self.state.lock() {
            SocketState::Inet6Raw { icmp6_sock_id, .. } => *icmp6_sock_id,
            _ => None,
        };
        id.and_then(narf_net::ipv6::icmp6_sock::readiness)
    }

    /// `ip_icmp_error`: an entry of the error queue that holds what the error quotes
    /// behind the first `headers` bytes, of a packet to the port `port`.
    fn queue_icmp_error(&self, error: &Quoted<'_, [u8; 4]>, errno: i32, headers: usize, port: u16) {
        let payload = error.packet.get(headers..).unwrap_or_default();
        let rx = ErrorRx {
            headers: headers as u16,
            ..error.rx
        };
        let extensions = self.options.lock().ext.ip_recverr_rfc4884;
        self.push_inet_err(ExtSockError {
            errno: errno as u32,
            origin: SO_EE_ORIGIN_ICMP,
            icmp_type: error.icmp_type,
            icmp_code: error.icmp_code,
            info: error.info,
            offender_ip: error.offender,
            name_ip: error.peer,
            name_port: port,
            payload: payload.to_vec(),
            data: if extensions {
                rx.rfc4884(payload)
            } else {
                [0; 4]
            },
            rx,
        });
    }

    /// `ipv6_icmp_error`.
    fn queue_icmp6_error(
        &self,
        error: &Quoted<'_, [u8; 16]>,
        errno: i32,
        headers: usize,
        port: u16,
    ) {
        let payload = error.packet.get(headers..).unwrap_or_default();
        let rx = ErrorRx {
            headers: headers as u16,
            ..error.rx
        };
        let extensions = self.options.lock().ext.ipv6_recverr_rfc4884;
        self.push_err_entry(ErrQueueEntry::Ext6(ExtSockError6 {
            errno: errno as u32,
            origin: SO_EE_ORIGIN_ICMP6,
            icmp_type: error.icmp_type,
            icmp_code: error.icmp_code,
            info: error.info,
            offender_ip: error.offender,
            name_ip: error.peer,
            name_port: port,
            payload: payload.to_vec(),
            data: if extensions {
                rx.rfc4884(payload)
            } else {
                [0; 4]
            },
            rx,
            headers: narf_net::rx_headers::current(),
        }));
    }

    /// `raw_err`. With IP_RECVERR the error is queued; without, only a connected socket
    /// hears of it, and only of a hard one.
    fn raw_err(&self, error: &Quoted<'_, [u8; 4]>, connected: bool) {
        let Some((errno, mut hard)) = icmp_err_convert(error.icmp_type, error.icmp_code) else {
            return;
        };
        if errno == EMSGSIZE {
            hard = self.hears_of_mtu(error.peer, error.info);
        }
        let (recverr, hdrincl) = {
            let options = self.options.lock();
            (options.ext.ip_recverr, options.ext.ip_hdrincl)
        };
        if recverr {
            // Who gives the header gets it back.
            let headers = if hdrincl { 0 } else { error.transport };
            self.queue_icmp_error(error, errno, headers, 0);
        }
        if recverr || connected && hard {
            self.report_error(errno);
        }
    }

    /// `ping_err` over IPv4.
    fn ping_err(&self, error: &Quoted<'_, [u8; 4]>) {
        let converted = icmp_err_convert(error.icmp_type, error.icmp_code);
        // "This is not a real error but ping wants to see it. Report it with some fake
        // errno."
        let (errno, hard) = converted.unwrap_or((errno::EREMOTEIO as i32, false));
        if errno == EMSGSIZE && !self.hears_of_mtu(error.peer, error.info) {
            return;
        }
        let connected = self.ping.lock().peer.is_some();
        if self.options.lock().ext.ip_recverr {
            self.queue_icmp_error(error, errno, error.transport, 0);
        } else if !hard || !connected {
            return;
        }
        self.report_error(errno);
    }

    /// `ping_err` over IPv6.
    fn ping6_err(&self, error: &Quoted<'_, [u8; 16]>) {
        let (errno, hard) = icmpv6_err_convert(error.icmp_type, error.icmp_code);
        let connected = self.ping.lock().peer.is_some();
        if self.options.lock().ipv6_recverr {
            self.queue_icmp6_error(error, errno, error.transport, 0);
        } else if !hard || !connected {
            return;
        }
        self.report_error(errno);
    }

    /// `rawv6_err`.
    fn rawv6_err(&self, error: &Quoted<'_, [u8; 16]>, connected: bool) {
        const PACKET_TOO_BIG: u8 = 2;
        const IPV6_PMTUDISC_DO: u32 = 2;
        let (errno, mut hard) = icmpv6_err_convert(error.icmp_type, error.icmp_code);
        let (recverr, pmtudisc) = {
            let options = self.options.lock();
            (options.ipv6_recverr, options.ipv6_mtu_discover)
        };
        if error.icmp_type == PACKET_TOO_BIG {
            hard = pmtudisc == IPV6_PMTUDISC_DO;
        }
        if recverr {
            self.queue_icmp6_error(error, errno, error.transport, 0);
        }
        if recverr || connected && hard {
            self.report_error(errno);
        }
    }
}

/// The socket of the TCP connection `id` of a namespace, and the port that a segment
/// `quoted` is for.
fn opening(id: u32, namespace: u64, quoted: &[u8]) -> Option<(TcbArc<SocketFile>, u16)> {
    let (_, inode) = crate::handlers::tcb_socket(id)?;
    let mut families = [AF_INET, AF_INET6].into_iter();
    let socket = families.find_map(|family| proc_sockets::tcp_socket(family, inode))?;
    let port = quoted.get(2..4)?;
    let port = u16::from_be_bytes([port[0], port[1]]);
    (socket.net_ns_id() == namespace).then_some((socket, port))
}

/// `tcp_v4_err`: the error queue of a socket has an error about its handshake, also
/// without IP_RECVERR.
pub(super) fn opening4(id: u32, error: &Quoted<'_, [u8; 4]>) {
    let converted = icmp_err_convert(error.icmp_type, error.icmp_code);
    let socket = opening(id, error.net_ns_id, error.body());
    if let (Some((errno, _)), Some((socket, port))) = (converted, socket) {
        socket.queue_icmp_error(error, errno, error.transport, port);
    }
}

/// `tcp_v6_err`.
pub(super) fn opening6(id: u32, error: &Quoted<'_, [u8; 16]>) {
    let (errno, _) = icmpv6_err_convert(error.icmp_type, error.icmp_code);
    if let Some((socket, port)) = opening(id, error.net_ns_id, error.body()) {
        socket.queue_icmp6_error(error, errno, error.transport, port);
    }
}

/// `raw_icmp_error`, and `ping_err` for an Echo Request.
pub(super) fn raw_or_ping4(error: &Quoted<'_, [u8; 4]>) {
    let (local, peer) = (
        u32::from_be_bytes(error.local),
        u32::from_be_bytes(error.peer),
    );
    let ifindex = error.rx.ifindex;
    let news = !QUENCH_OR_REDIRECT.contains(&error.icmp_type);
    for socket in proc_sockets::raw_sockets_in(error.net_ns_id, u32::from(error.protocol)) {
        let bound = socket.options.lock().bindtodevice_index;
        // `raw_v4_match`.
        let (sent, connected) = match &*socket.state.lock() {
            SocketState::InetRaw {
                ref local_addr,
                peer: connected,
                ..
            } => (
                (*local_addr == 0 || *local_addr == local)
                    && connected.is_none_or(|(ip, _)| ip == 0 || ip == peer),
                connected.is_some(),
            ),
            _ => (false, false),
        };
        if news && sent && on_its_device(bound, ifindex) {
            socket.raw_err(error, connected);
        }
    }
    // `ping_supported`.
    let echo = match error.body() {
        [narf_net::pkt::ICMP_ECHO_REQUEST, 0, _, _, high, low, ..] => [*high, *low],
        _ => return,
    };
    if error.protocol != narf_net::pkt::IP_PROTO_ICMP {
        return;
    }
    let identifier = u16::from_be_bytes(echo);
    let from = IpAddr::V4(error.local.into());
    let sender = ping::sender_of(AF_INET, error.net_ns_id, identifier, from, ifindex);
    if let Some(socket) = sender {
        socket.ping_err(error);
    }
}

/// `raw6_icmp_error`, and `ping_err` for an Echo Request.
pub(super) fn raw_or_ping6(error: &Quoted<'_, [u8; 16]>) {
    let raw = sockets_in(
        AF_INET6,
        error.net_ns_id,
        Some(SOCK_RAW),
        Some(u32::from(error.protocol)),
    );
    for socket in raw {
        let bound = socket.options.lock().bindtodevice_index;
        // `raw_v6_match`.
        let (sent, connected) = match &*socket.state.lock() {
            SocketState::Inet6Raw {
                ref local_addr,
                peer,
                ..
            } => (
                (*local_addr == [0; 16] || *local_addr == error.local)
                    && peer.is_none_or(|(ip, _)| ip == error.peer),
                peer.is_some(),
            ),
            _ => (false, false),
        };
        if sent && on_its_device(bound, error.rx.ifindex) {
            socket.rawv6_err(error, connected);
        }
    }
    let identifier = match error.body() {
        [typ, code, _, _, high, low, ..] if supported(*typ, *code) => {
            u16::from_be_bytes([*high, *low])
        }
        _ => return,
    };
    if u32::from(error.protocol) != IPPROTO_ICMPV6 {
        return;
    }
    let from = IpAddr::V6(error.local.into());
    let (ns, ifindex) = (error.net_ns_id, error.rx.ifindex);
    if let Some(socket) = ping::sender_of(AF_INET6, ns, identifier, from, ifindex) {
        socket.ping6_err(error);
    }
}
