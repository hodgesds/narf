// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/netfilter/nf_conntrack_proto.c (getorigdst,
// ipv6_getorigdst), net/ipv4/ip_sockglue.c (ip_getsockopt),
// net/ipv6/ipv6_sockglue.c (ipv6_getsockopt).
// Linux kernel credits: see LICENSES.md.

//! `SO_ORIGINAL_DST` and `IP6T_SO_ORIGINAL_DST`: where the peer of a connection sent
//! its first packet.

use narf_net::netfilter::original_dst::{is_tracked, original_dst, original_dst6, Place};

use super::ping::needs_scope;
use super::*;

/// `SO_ORIGINAL_DST` of `SOL_IP`, and `IP6T_SO_ORIGINAL_DST` of `SOL_IPV6`.
pub const SO_ORIGINAL_DST: u32 = 80;

const SOCKADDR_IN: usize = 16;
const SOCKADDR_IN6: usize = 28;

/// `inet_rcv_saddr` or `inet_daddr` with its port. An IPv6 address is none.
pub(super) fn place4(name: &SockAddr) -> Option<Place<[u8; 4]>> {
    if let Some((ip, port)) = parse_sockaddr_in(name) {
        return Some((ip.to_be_bytes(), port));
    }
    let (ip, port) = place6(name)?;
    Some((inet6_dgram::mapped_v4(&ip)?, port))
}

/// `sk_v6_rcv_saddr` or `sk_v6_daddr` with its port.
pub(super) fn place6(name: &SockAddr) -> Option<Place<[u8; 16]>> {
    if name.family != AF_INET6 {
        return None;
    }
    let port = name.body.get(..2)?.try_into().ok()?;
    let ip = name.body.get(6..22)?.try_into().ok()?;
    Some((ip, u16::from_be_bytes(port)))
}

impl SocketFile {
    /// `nf_getsockopt` for the option [`SO_ORIGINAL_DST`] of `level`, with room for `len`
    /// bytes: the whole `sockaddr`. `None` when the option is not the netfilter's.
    pub(crate) fn original_dst(
        &self,
        level: u32,
        len: usize,
    ) -> Option<Result<Vec<u8>, SockError>> {
        let family = self.family();
        let ipv6 = match level {
            IPPROTO_IP if family == AF_INET => false,
            IPPROTO_IP if family == AF_INET6 && self.kind != SOCK_RAW => false,
            IPPROTO_IPV6 if family == AF_INET6 => true,
            _ => return None,
        };
        let protocol = match self.protocol {
            // `mptcp_getsockopt_v4`, `mptcp_getsockopt_v6`.
            IPPROTO_MPTCP => return Some(Err(SockError::NotSupported)),
            IPPROTO_SCTP => IPPROTO_SCTP,
            IPPROTO_TCP => IPPROTO_TCP,
            _ if self.kind == SOCK_STREAM => IPPROTO_TCP,
            _ => return Some(Err(SockError::NoProtoOpt)),
        };
        let size = if ipv6 { SOCKADDR_IN6 } else { SOCKADDR_IN };
        if len < size {
            return Some(Err(SockError::InvalidArg));
        }
        let found = match ipv6 {
            true => self.original_dst6(protocol as u8),
            false => self.original_dst4(protocol as u8),
        };
        Some(found.ok_or(SockError::NoEntry).map(|name| {
            let mut sockaddr = Vec::with_capacity(size);
            sockaddr.extend_from_slice(&name.family.to_ne_bytes());
            sockaddr.extend_from_slice(&name.body);
            sockaddr.resize(size, 0);
            sockaddr
        }))
    }

    /// The names of both ends, also of a connection that is not established yet.
    pub(super) fn both_ends(&self) -> Option<(SockAddr, SockAddr)> {
        let Some(id) = self.kernel_tcb_id() else {
            return Some((self.local_addr()?, self.peer_addr()?));
        };
        if let Some((local, port, peer, peer_port)) = narf_net::tcp_stack::endpoints6(id) {
            return Some((
                make_sockaddr_in6(local, port),
                make_sockaddr_in6(peer, peer_port),
            ));
        }
        let (local, port, peer, peer_port) = narf_net::tcp_stack::endpoints(id)?;
        Some((
            make_sockaddr_in(u32::from_be_bytes(local), port),
            make_sockaddr_in(u32::from_be_bytes(peer), peer_port),
        ))
    }

    /// Which of its two ends, `local` and `peer`, accepted a connection within the host:
    /// there the first segment went, and nothing translates it on `lo`. `None` for any
    /// other connection. Its handshake alone meets the netfilter hooks, so the table
    /// forgets it while it lasts.
    fn accepting_end<A>(&self, local: A, peer: A) -> Option<A> {
        let within_host = matches!(
            &*self.state.lock(),
            SocketState::InetConnected { .. } | SocketState::Inet6Connected { .. }
        );
        let accepted = self.child_uid.load(Ordering::Acquire) != u32::MAX;
        within_host.then_some(if accepted { local } else { peer })
    }

    /// `getorigdst`, also for the IPv4 connections of an AF_INET6 socket.
    fn original_dst4(&self, protocol: u8) -> Option<SockAddr> {
        let (local, peer) = self.both_ends()?;
        let (local, peer) = (place4(&local)?, place4(&peer)?);
        let net_ns_id = self.net_ns_id();
        let (ip, port) = match self.accepting_end(local, peer) {
            Some(end) => is_tracked(net_ns_id, false).then_some(end)?,
            None => original_dst(net_ns_id, protocol, local, peer)?,
        };
        Some(make_sockaddr_in(u32::from_be_bytes(ip), port))
    }

    /// `ipv6_getorigdst`.
    fn original_dst6(&self, protocol: u8) -> Option<SockAddr> {
        let (local, peer) = self.both_ends()?;
        let (local, peer) = (place6(&local)?, place6(&peer)?);
        let net_ns_id = self.net_ns_id();
        let (ip, port) = match self.accepting_end(local, peer) {
            // One of two v4-mapped addresses has no IPv6 flow.
            Some(end) if inet6_dgram::mapped_v4(&end.0).is_none() => {
                is_tracked(net_ns_id, true).then_some(end)?
            }
            Some(_) => return None,
            None => original_dst6(net_ns_id, protocol, local, peer)?,
        };
        let options = self.options.lock();
        let scope_id = match needs_scope(&ip) {
            true => options.bindtodevice_index,
            false => 0,
        };
        let mut name = make_sockaddr_in6_scoped(ip, port, scope_id);
        name.body[2..6].copy_from_slice(&options.ext.ipv6_flow_label.to_be_bytes());
        Some(name)
    }
}
