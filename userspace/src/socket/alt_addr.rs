// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/sctp/socket.c (sctp_do_bind, sctp_sockaddr_af,
// sctp_verify_addr), net/sctp/ipv6.c, net/sctp/protocol.c, net/mptcp/protocol.c
// (mptcp_bind, mptcp_connect), net/ipv6/af_inet6.c (__inet6_bind), net/ipv6/tcp_ipv6.c
// (tcp_v6_connect).
// Linux kernel credits: see LICENSES.md.

//! The addresses that SCTP, DCCP and MPTCP sockets bind and connect to. Those of an
//! AF_INET6 socket are IPv4 ones too, v4-mapped, unless `IPV6_V6ONLY` says no.

use narf_net::alt_proto::{AltAddr, AltInfo};

use super::*;

/// The address, port and `sin6_scope_id` of a sockaddr.
struct Named {
    addr: AltAddr,
    port: u16,
    scope_id: u32,
}

/// `IS_IPV4_UNUSABLE_ADDRESS`: an address that is no SCTP peer.
fn sctp_unusable(ip: u32) -> bool {
    ip == u32::MAX
        || ip >> 28 == 0xe
        || ip >> 24 == 0
        // 198.18.0.0/15 and 192.88.99.0/24.
        || ip >> 17 == 0xc612_0000 >> 17
        || ip >> 8 == 0xc058_6300 >> 8
}

fn is_v6(addr: AltAddr) -> bool {
    matches!(addr, AltAddr::V6(_))
}

impl SocketFile {
    /// An endpoint of this socket with `info` has a port or a peer.
    fn alt_has_name(info: Option<&AltInfo>) -> bool {
        info.is_some_and(|i| i.bound || i.peer.is_some())
    }

    /// `sctp_sockaddr_af`: an AF_INET6 socket also takes a `sockaddr_in`, but no IPv4
    /// address if it is IPv6-only.
    fn sctp_sockaddr(&self, addr: &SockAddr) -> Result<Named, SockError> {
        let inet6 = self.domain == AF_INET6;
        let named = match addr.family {
            AF_INET6 if inet6 && addr.body.len() >= SOCKADDR_IN6_BODY_LEN => {
                let (ip, port, scope_id) = inet6_sockaddr_scoped(addr)?;
                Named {
                    addr: ip.into(),
                    port,
                    scope_id,
                }
            }
            AF_INET if addr.body.len() >= SOCKADDR_IN_BODY_LEN => {
                let (ip, port) = parse_sockaddr_in(addr).ok_or(SockError::InvalidArg)?;
                Named {
                    addr: ip.into(),
                    port,
                    scope_id: 0,
                }
            }
            _ => return Err(SockError::InvalidArg),
        };
        if inet6 && !is_v6(named.addr) && self.options.lock().ipv6_v6only {
            return Err(SockError::InvalidArg);
        }
        Ok(named)
    }

    /// `ipv6_chk_addr`: whether `ip` is an address of this host, on the device `dev`
    /// unless that is 0.
    fn alt_has_addr6(&self, ip: &[u8; 16], dev: u32) -> bool {
        use narf_net::netlink_route::IFA_F_TENTATIVE;
        if *ip == IN6ADDR_LOOPBACK {
            return self.inet6_local_device(ip, dev).is_some();
        }
        let addrs = narf_net::ipv6::addrs::snapshot_in(self.net_ns_id());
        addrs.iter().any(|a| {
            a.addr == *ip
                && a.ifindex != 0
                && u32::from(a.flags) & IFA_F_TENTATIVE == 0
                && (dev == 0 || a.ifindex == dev)
        })
    }

    /// `bind_verify` of SCTP: `sctp_v4_available`, `sctp_inet6_bind_verify`.
    fn sctp_may_bind(&self, named: &Named) -> bool {
        let (nonlocal, dev) = {
            let o = self.options.lock();
            (o.ip_freebind || o.ext.ip_transparent, o.bindtodevice_index)
        };
        let ip = match named.addr {
            AltAddr::Short(ip) => {
                return ip == 0
                    || nonlocal
                    || narf_net::iface::is_local_addr_in(self.net_ns_id(), ip.to_be_bytes());
            }
            AltAddr::V6(ip) => ip,
        };
        let dev = match (inet6_is_link_local(&ip), named.scope_id) {
            (true, 0) => return false,
            (true, scope_id) => scope_id,
            (false, _) => dev,
        };
        ip == [0; 16]
            || (!sockopt::is_multicast_v6(&ip) && (nonlocal || self.alt_has_addr6(&ip, dev)))
    }

    /// The address and port that `addr` names for a bind of this SCTP, DCCP or MPTCP
    /// socket, whose endpoint has `info`.
    pub(super) fn alt_bind_addr(
        &self,
        addr: &SockAddr,
        info: Option<&AltInfo>,
    ) -> Result<(AltAddr, u32), SockError> {
        if self.protocol == IPPROTO_SCTP {
            if Self::alt_has_name(info) {
                return Err(SockError::InvalidArg);
            }
            let named = self.sctp_sockaddr(addr)?;
            if !self.sctp_may_bind(&named) {
                return Err(SockError::AddrNotAvail);
            }
            if self.port_denied(named.port) {
                return Err(SockError::Access);
            }
            return Ok((named.addr, u32::from(named.port)));
        }
        if self.domain == AF_INET6 {
            let (ip, port, scope_id) = inet6_sockaddr_scoped(addr)?;
            if sockopt::is_multicast_v6(&ip) {
                return Err(SockError::InvalidArg);
            }
            if self.port_denied(port) {
                return Err(SockError::Access);
            }
            if Self::alt_has_name(info) {
                return Err(SockError::InvalidArg);
            }
            self.inet6_bind_address(ip, scope_id)?;
            return Ok((ip.into(), u32::from(port)));
        }
        let (ip, port) = self.alt_sockaddr_in(addr)?;
        if self.port_denied(port) {
            return Err(SockError::Access);
        }
        if !inet4_bindable(self.net_ns_id(), ip, false) {
            return Err(SockError::AddrNotAvail);
        }
        Ok((ip.into(), u32::from(port)))
    }

    /// What the socket of an endpoint that was bound to `addr` has from then on:
    /// `IPV6_V6ONLY` for an IPv6 address other than `::` (`__inet6_bind`), but for SCTP.
    pub(super) fn alt_bound_to(&self, addr: AltAddr) {
        if self.protocol != IPPROTO_SCTP && is_v6(addr) && !addr.is_any() {
            self.options.lock().ipv6_v6only = true;
        }
    }

    fn alt_sockaddr_in(&self, addr: &SockAddr) -> Result<(u32, u16), SockError> {
        if addr.family != AF_INET {
            return Err(SockError::AfNoSupport);
        }
        parse_sockaddr_in(addr).ok_or(SockError::InvalidArg)
    }

    /// The peer that `addr` names for this SCTP, DCCP or MPTCP socket, which is bound to
    /// `own`: a port of an address of this host, `ENETUNREACH` for any other.
    pub(super) fn alt_peer_at(
        &self,
        addr: &SockAddr,
        own: AltAddr,
    ) -> Result<(AltAddr, u32), SockError> {
        // The unspecified address of either family is any address to SCTP alone.
        let sctp = self.protocol == IPPROTO_SCTP;
        let bound = !own.is_any() || (!sctp && self.domain == AF_INET6 && !is_v6(own));
        let (to, port, oif) = if sctp {
            self.sctp_peer(addr)?
        } else if self.domain == AF_INET6 {
            let (ip, port, scope_id) = inet6_sockaddr_scoped(addr)?;
            // Loopback, that of IPv4 for a socket bound to a v4-mapped address.
            let ip = match (ip == [0; 16], bound && !is_v6(own)) {
                (false, _) => ip,
                (true, false) => IN6ADDR_LOOPBACK,
                (true, true) => inet6_dgram::v4_mapped(INADDR_LOOPBACK),
            };
            let oif = self.inet6_connect_device(&ip, scope_id)?;
            (ip.into(), port, oif)
        } else {
            let (ip, port) = self.alt_sockaddr_in(addr)?;
            let ip = if ip == 0 { INADDR_LOOPBACK } else { ip };
            (ip.into(), port, 0)
        };
        if port == 0 {
            return Err(SockError::InvalidArg);
        }
        let local = match to {
            AltAddr::Short(ip) => {
                narf_net::iface::is_local_addr_in(self.net_ns_id(), ip.to_be_bytes())
            }
            AltAddr::V6(ip) => self.inet6_local_device(&ip, oif).is_some(),
        };
        if !local {
            return Err(SockError::NetUnreach);
        }
        if bound && is_v6(own) != is_v6(to) {
            return Err(match sctp {
                // No route goes from there, so nothing answers the INIT.
                true => SockError::from_stack(errno::ETIMEDOUT as i32),
                false => SockError::AfNoSupport,
            });
        }
        Ok((to, u32::from(port)))
    }

    /// `sctp_verify_addr`, and the device by which an address goes there.
    fn sctp_peer(&self, addr: &SockAddr) -> Result<(AltAddr, u16, u32), SockError> {
        let named = self.sctp_sockaddr(addr)?;
        let oif = self.options.lock().bindtodevice_index;
        let usable = match named.addr {
            AltAddr::Short(ip) => !sctp_unusable(ip),
            AltAddr::V6(ip) if inet6_is_link_local(&ip) => {
                named.scope_id != 0
                    && sockopt::ifindex_name(self.net_ns_id(), named.scope_id).is_some()
            }
            AltAddr::V6(ip) => ip != [0; 16] && !sockopt::is_multicast_v6(&ip),
        };
        if !usable {
            return Err(SockError::InvalidArg);
        }
        let oif = match named.addr {
            AltAddr::V6(ip) if inet6_is_link_local(&ip) => named.scope_id,
            _ => oif,
        };
        Ok((named.addr, named.port, oif))
    }

    /// (addr, port) as a socket of this one's family has it.
    pub(super) fn alt_inet_name(&self, addr: AltAddr, port: u32) -> SockAddr {
        let port = port as u16;
        match (self.domain, addr) {
            (AF_INET6, AltAddr::V6(ip)) => self.stream_sockaddr_in6(ip, port),
            (AF_INET6, AltAddr::Short(ip)) => make_sockaddr_in6(inet6_dgram::v4_mapped(ip), port),
            (_, AltAddr::Short(ip)) => make_sockaddr_in(ip, port),
            (_, AltAddr::V6(_)) => make_sockaddr_in(0, port),
        }
    }
}
