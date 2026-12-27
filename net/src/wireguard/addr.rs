// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): drivers/net/wireguard/socket.c,
//   drivers/net/wireguard/peer.h, include/uapi/linux/wireguard.h
// Linux kernel credits: see LICENSES.md.

//! Peer endpoints: the outer UDP address a peer is reached at, and the
//! `sockaddr_in` / `sockaddr_in6` form `WGPEER_A_ENDPOINT` carries.

extern crate alloc;

use alloc::vec::Vec;

/// `AF_INET` / `AF_INET6`.
pub const AF_INET: u16 = 2;
pub const AF_INET6: u16 = 10;

/// An IPv4 or IPv6 address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum IpAddr {
    V4([u8; 4]),
    V6([u8; 16]),
}

impl IpAddr {
    pub fn family(&self) -> u16 {
        match self {
            Self::V4(_) => AF_INET,
            Self::V6(_) => AF_INET6,
        }
    }

    /// An IPv4-mapped IPv6 address as IPv4, anything else as is.
    pub fn unmapped(self) -> Self {
        match self {
            Self::V6(a) if a[..10] == [0; 10] && a[10] == 0xff && a[11] == 0xff => {
                Self::V4([a[12], a[13], a[14], a[15]])
            }
            other => other,
        }
    }
}

/// A peer's endpoint (`struct endpoint`): where its packets come from and
/// go to, and the local source address and interface last used to reach
/// it (cleared when the route may have changed).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub addr: IpAddr,
    pub port: u16,
    /// `sin6_flowinfo` (network order as given).
    pub flowinfo: u32,
    /// `sin6_scope_id`.
    pub scope_id: u32,
    /// The cached local source address.
    pub src: Option<IpAddr>,
    /// The cached egress interface of the source, by its number in the namespace of
    /// the device's socket.
    pub src_ifindex: u32,
}

impl Endpoint {
    pub fn new(addr: IpAddr, port: u16) -> Self {
        Self {
            addr,
            port,
            flowinfo: 0,
            scope_id: 0,
            src: None,
            src_ifindex: 0,
        }
    }

    /// The endpoint as a `sockaddr_in` (16 bytes) or `sockaddr_in6` (28
    /// bytes).
    pub fn to_sockaddr(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self.addr {
            IpAddr::V4(a) => {
                out.extend_from_slice(&AF_INET.to_ne_bytes());
                out.extend_from_slice(&self.port.to_be_bytes());
                out.extend_from_slice(&a);
                out.extend_from_slice(&[0u8; 8]);
            }
            IpAddr::V6(a) => {
                out.extend_from_slice(&AF_INET6.to_ne_bytes());
                out.extend_from_slice(&self.port.to_be_bytes());
                out.extend_from_slice(&self.flowinfo.to_ne_bytes());
                out.extend_from_slice(&a);
                out.extend_from_slice(&self.scope_id.to_ne_bytes());
            }
        }
        out
    }

    /// Parse `WGPEER_A_ENDPOINT`: a `sockaddr_in` of exactly 16 bytes or a
    /// `sockaddr_in6` of exactly 28; anything else is ignored (`None`), as
    /// the netlink handler ignores it.
    pub fn from_sockaddr(raw: &[u8]) -> Option<Self> {
        let family = u16::from_ne_bytes([*raw.first()?, *raw.get(1)?]);
        let port = u16::from_be_bytes([*raw.get(2)?, *raw.get(3)?]);
        match (family, raw.len()) {
            (AF_INET, 16) => Some(Self::new(IpAddr::V4(raw[4..8].try_into().ok()?), port)),
            (AF_INET6, 28) => {
                let mut ep = Self::new(IpAddr::V6(raw[8..24].try_into().ok()?), port);
                ep.flowinfo = u32::from_ne_bytes(raw[4..8].try_into().ok()?);
                ep.scope_id = u32::from_ne_bytes(raw[24..28].try_into().ok()?);
                Some(ep)
            }
            _ => None,
        }
    }

    /// Same remote address and port (what roaming compares).
    pub fn same_remote(&self, other: &Self) -> bool {
        self.addr == other.addr && self.port == other.port
    }
}
