// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv6/raw.c (do_rawv6_setsockopt, do_rawv6_getsockopt,
// rawv6_init_sk, rawv6_push_pending_frames, rawv6_send_hdrinc), net/ipv6/af_inet6.c
// (inet6_create) of v7.4.
// Linux kernel credits: see LICENSES.md.

//! IPV6_CHECKSUM and IPV6_HDRINCL of AF_INET6 raw sockets.
//!
//! With the first the kernel puts the checksum over the message and the pseudo-header at an
//! offset of what the socket sends, and lets nothing in whose checksum is wrong. With the
//! second a message begins with its own IPv6 header and is sent as it is.

use narf_net::ipv6::raw::{send_whole, SendError, Whole};
use narf_net::ipv6::route::Flow6;
use narf_net::pkt_ipv6::pseudo_checksum;
use narf_net::sock_tstamp::TxReq;

use super::send_ctl::Ipc6;
use super::sockopt::ifindex_name;
use super::*;

const IPV6_CHECKSUM: u32 = 7;
const IPV6_HDRINCL: u32 = 36;
/// Mobility headers.
const IPPROTO_MH: u32 = 135;

/// Whether `name` is an option that this module has at the level IPPROTO_IPV6.
pub(super) fn is_one(name: u32) -> bool {
    matches!(name, IPV6_CHECKSUM | IPV6_HDRINCL)
}

/// `csum_ipv6_magic` of `body`, 0 if the checksum in it is right.
pub(super) fn checksum_of(ends: ([u8; 16], [u8; 16]), protocol: u8, body: &[u8]) -> u16 {
    pseudo_checksum(ends.0, ends.1, protocol, body)
}

/// `rawv6_push_pending_frames`: `body` with its checksum at the offset `at`, for which it has
/// room.
pub(super) fn with_checksum(
    ends: ([u8; 16], [u8; 16]),
    protocol: u8,
    at: usize,
    body: &[u8],
) -> Vec<u8> {
    let mut body = body.to_vec();
    body[at..at + 2].fill(0);
    let sum = match checksum_of(ends, protocol, &body) {
        // `CSUM_MANGLED_0`.
        0 if u32::from(protocol) == IPPROTO_UDP => 0xffff,
        sum => sum,
    };
    body[at..at + 2].copy_from_slice(&sum.to_be_bytes());
    body
}

impl SocketFile {
    /// `inet_test_bit(HDRINCL, sk)`: `inet6_create` sets it for IPPROTO_RAW.
    pub(super) fn raw6_includes_header(&self) -> bool {
        let set = self.options.lock().ext.ipv6_hdrincl;
        set.unwrap_or(self.protocol == IPPROTO_RAW)
    }

    /// `raw6_sk(sk)->offset` if there is a checksum.
    pub(super) fn raw6_checksum(&self, options: &SockOptions) -> Option<usize> {
        usize::try_from(self.raw6_offset(options)).ok()
    }

    /// The same as IPV6_CHECKSUM reads it (`rawv6_init_sk`).
    fn raw6_offset(&self, options: &SockOptions) -> i32 {
        options.ext.ipv6_checksum.unwrap_or(match self.protocol {
            IPPROTO_ICMPV6 => 2,
            IPPROTO_MH => 4,
            _ => -1,
        })
    }

    /// `do_rawv6_setsockopt`.
    pub(super) fn raw6_set(&self, level: u32, name: u32, value: &[u8]) -> SocketOpResult {
        let invalid = SocketOpResult::Err(SockError::InvalidArg);
        let Some(value) = value.first_chunk::<4>() else {
            return invalid;
        };
        let value = i32::from_ne_bytes(*value);
        let mut options = self.options.lock();
        match name {
            IPV6_HDRINCL => options.ext.ipv6_hdrincl = Some(value != 0),
            // RFC 3542: not on ICMPv6 sockets, but at the level IPPROTO_RAW. What is
            // positive is even.
            IPV6_CHECKSUM if self.protocol == IPPROTO_ICMPV6 && level == IPPROTO_IPV6 => {
                return invalid;
            }
            IPV6_CHECKSUM if value > 0 && value & 1 != 0 => return invalid,
            IPV6_CHECKSUM => {
                options.ext.ipv6_checksum = Some(value.max(-1));
                drop(options);
                self.icmp6_tell_checks(value >= 0);
            }
            _ => return SocketOpResult::Err(SockError::NoProtoOpt),
        }
        SocketOpResult::Ok(0)
    }

    /// The network stack gives ICMPv6 messages to the sockets, those with a wrong checksum
    /// too unless this one `checks` it.
    fn icmp6_tell_checks(&self, checks: bool) {
        let id = match &*self.state.lock() {
            SocketState::Inet6Raw { icmp6_sock_id, .. } => *icmp6_sock_id,
            _ => None,
        };
        if let Some(id) = id {
            narf_net::ipv6::icmp6_sock::set_checks(id, checks);
        }
    }

    /// `do_rawv6_getsockopt`.
    pub(super) fn raw6_get(&self, name: u32, buf: &mut [u8]) -> SocketOpResult {
        let value = match name {
            IPV6_HDRINCL => i32::from(self.raw6_includes_header()),
            IPV6_CHECKSUM => self.raw6_offset(&self.options.lock()),
            _ => return SocketOpResult::Err(SockError::NoProtoOpt),
        };
        let n = buf.len().min(4);
        buf[..n].copy_from_slice(&value.to_ne_bytes()[..n]);
        SocketOpResult::OptValue { n }
    }

    /// `rawv6_send_hdrinc`: send `packet`, which has its own header, to `dest`.
    #[inline(never)]
    pub(super) fn rawv6_send_hdrinc(
        &self,
        packet: &[u8],
        dest: ([u8; 16], u16, u32),
        source: [u8; 16],
        ipc: &Ipc6,
    ) -> SocketOpResult {
        let ns = self.net_ns_id();
        let edt_ns = match self.take_send_txtime_edt() {
            Ok(edt_ns) => edt_ns,
            Err(error) => return SocketOpResult::Err(error),
        };
        let mut options = self.options.lock().clone();
        ipc.apply(&mut options);
        let to = match dest.0 == [0; 16] {
            true => IN6ADDR_LOOPBACK,
            false => dest.0,
        };
        let last_oif = match sockopt::is_multicast_v6(&to) {
            true => options.ext.ipv6_mcast_oif,
            false => options.ext.ipv6_ucast_oif,
        };
        let oif = [ipc.oif, last_oif].into_iter().find(|dev| *dev != 0);
        let out = oif.and_then(|dev| ifindex_name(ns, dev));
        let flow = Flow6 {
            by: self.route_by6(&options),
            src: ipc.source.unwrap_or(source),
            proto: self.protocol as u8,
            ..Default::default()
        };
        let sockc = self.send_sockc();
        let tstamp = TxReq::ip_append(&self.tstamp, &sockc);
        let whole = Whole {
            loops: options.ext.ipv6_mc_loop,
            info: narf_net::iface::TxSkbInfo {
                priority: self.send_priority(),
                edt_ns,
                ..Default::default()
            },
            tstamp: tstamp.clone(),
        };
        let recverr = options.ipv6_recverr;
        let sent = send_whole(ns, packet, &to, out.as_deref(), &flow, whole);
        // No key for what has no route, or a wrong length.
        use SendError::{NoRoute, TooLong, TooShort};
        if let (Err(NoRoute(_) | TooLong(_) | TooShort), Some(req)) = (&sent, tstamp) {
            req.abort(&sockc);
        }
        match sent {
            Ok(()) => {
                if ipc.way.confirm {
                    let _ = self.confirm6(ipc.way, &to, oif, &flow);
                }
                SocketOpResult::Ok(packet.len() as u64)
            }
            Err(SendError::TooLong(_)) => SocketOpResult::Err(SockError::MsgSize),
            Err(SendError::TooShort) => SocketOpResult::Err(SockError::InvalidArg),
            Err(SendError::NoRoute(errno)) => {
                let errno = errno.unwrap_or(errno::ENETUNREACH as i32);
                SocketOpResult::Err(SockError::from_stack(errno))
            }
            Err(SendError::NotPermitted) => SocketOpResult::Err(SockError::PermDenied),
            Err(SendError::NoRoom) if recverr => SocketOpResult::Err(SockError::NoBufs),
            Err(SendError::NoRoom) => SocketOpResult::Ok(packet.len() as u64),
        }
    }
}
