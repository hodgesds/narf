// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md (`net/ipv4/ip_options.c`).

//! The source route of an IPv4 packet that comes in (IPOPT_LSRR, IPOPT_SSRR): whether the
//! device takes it, and where the packet goes next (`ip_rcv_options`,
//! `ip_options_rcv_srr` and `ip_forward_options` of Linux v7.4).

use narf_lib::sysctl::ipv4_conf::{self as conf, Key};

use crate::ip_forward::{icmp_error_permitted, send_icmp_error, Tell};
use crate::ip_local::{is_multicast, martian};
use crate::ip_options::{self, Compiled};
use crate::ipv4::Ipv4Addr;
use crate::netfilter::conntrack::CtRef;
use crate::netlink_route::RTN_UNICAST;
use crate::pkt_icmp_extra::{build_error, ICMP_PARAMETER_PROBLEM};
use crate::route::{self, Flow4};

/// All options of a header were looked at.
pub(crate) const ALL: usize = 60;

/// What the source route of a packet means for its way.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum SourceRoute {
    /// There is none, or this host is the end of it.
    #[default]
    Nothing,
    /// This host is not on it.
    OfOthers,
    /// `srr_is_hit`: the packet goes to `to`, which is at `slot` of the header, where the
    /// address of this host is recorded. `strict` allows no gateway.
    Onward {
        to: [u8; 4],
        option: usize,
        slot: usize,
        strict: bool,
    },
}

/// Where a packet with options came in.
#[derive(Debug)]
pub(crate) struct Arrival<'a> {
    pub(crate) net_ns_id: u64,
    pub(crate) dev: &'a str,
    /// PACKET_HOST: the frame was for this host alone.
    pub(crate) for_us: bool,
    pub(crate) mark: u32,
    pub(crate) about: Option<&'a CtRef>,
}

fn address(packet: &[u8], at: usize) -> [u8; 4] {
    [packet[at], packet[at + 1], packet[at + 2], packet[at + 3]]
}

/// `fib_compute_spec_dst`: the address of this host that `packet` came to, or for one that is
/// for many hosts or for another the one that this host has for its sender.
fn own_address(arrival: &Arrival<'_>, packet: &[u8]) -> [u8; 4] {
    let (src, dst) = (address(packet, 12), address(packet, 16));
    if crate::iface::is_local_addr_in(arrival.net_ns_id, dst) {
        return dst;
    }
    let to_sender = Flow4::to(arrival.net_ns_id, Ipv4Addr(src));
    let route = route::route_output(&to_sender).ok();
    route
        .map(|route| route.src.0)
        .filter(|own| *own != [0; 4])
        .or_else(|| crate::icmp_ext4::address_for(arrival.dev, Ipv4Addr(src)))
        .unwrap_or_default()
}

/// A Parameter Problem about the byte `pointer` of `packet`, whose header was looked at up to
/// `known`.
fn tell_of(arrival: &Arrival<'_>, packet: &[u8], pointer: u8, known: usize) {
    let header = usize::from(packet[0] & 0x0f) * 4;
    if !arrival.for_us || !icmp_error_permitted(packet, header) {
        return;
    }
    let dst = address(packet, 16);
    // `__icmp_send`: not about what is for many hosts (RTCF_BROADCAST, RTCF_MULTICAST).
    if is_multicast(dst) || crate::iface::is_broadcast_in(arrival.net_ns_id, dst) {
        return;
    }
    let local = crate::iface::is_local_addr_in(arrival.net_ns_id, dst);
    let tell = Tell {
        net_ns_id: arrival.net_ns_id,
        to: Ipv4Addr(address(packet, 12)),
        from: local.then_some(dst),
        iif: Some(arrival.dev),
        mark: arrival.mark,
        about: arrival.about,
        known,
    };
    let rest = u32::from(pointer) << 24;
    send_icmp_error(&tell, build_error(ICMP_PARAMETER_PROBLEM, 0, rest, packet));
}

/// `rt_type`, as far as it counts here.
#[derive(PartialEq, Eq)]
enum Kind {
    Local,
    Unicast,
    Other,
}

/// `ip_route_input`: what a packet like `packet` to `dst` is.
fn kind_of(arrival: &Arrival<'_>, packet: &[u8], dst: [u8; 4]) -> Kind {
    let (net_ns_id, dev) = (arrival.net_ns_id, arrival.dev);
    let mut packet = packet.to_vec();
    packet[16..20].copy_from_slice(&dst);
    let impossible = martian(net_ns_id, dev, address(&packet, 12), dst, packet[9]).is_some()
        || !crate::tcp_stack::reverse_path_ok(net_ns_id, dev, &packet, arrival.mark);
    if impossible || dst[0] & 0xf0 == 0xe0 || crate::iface::is_broadcast_in(net_ns_id, dst) {
        return Kind::Other;
    }
    if crate::iface::is_local_addr_in(net_ns_id, dst) {
        return Kind::Local;
    }
    if !narf_lib::sysctl::ipv4::device_forwarding(dev) {
        return Kind::Other;
    }
    let flow = Flow4::received(net_ns_id, dev, &packet, arrival.mark);
    match route::fib_lookup(&flow) {
        Ok(found) if found.kind == RTN_UNICAST => Kind::Unicast,
        _ => Kind::Other,
    }
}

/// What `ip_rcv_options` makes of a packet.
#[derive(Debug)]
pub(crate) struct Received {
    pub(crate) way: SourceRoute,
    /// The destination that it has now.
    pub(crate) dst: [u8; 4],
    pub(crate) options: Compiled,
}

/// `ip_rcv_options` for `packet`, whose header is whole and has options, and which has a
/// route. They then say that it was here. `None` for a packet that is dropped, of which its
/// sender hears if something is wrong.
#[cold]
#[inline(never)]
pub(crate) fn receive(arrival: &Arrival<'_>, packet: &mut [u8]) -> Option<Received> {
    let header = ip_options::header_len(packet);
    let now = ip_options::current_timestamp();
    let mut looked_at = [0u8; 60];
    looked_at[..header].copy_from_slice(&packet[..header]);
    let own = || own_address(arrival, packet);
    let compiled = ip_options::compile(arrival.net_ns_id, &mut looked_at[..header], now, own);
    packet[..header].copy_from_slice(&looked_at[..header]);
    let options = match compiled {
        Ok(options) => options,
        Err(pointer) => {
            // `ip_rcv_options`.
            crate::ip_mib::count(arrival.net_ns_id, crate::ip_mib::Ip::InHdrErrors);
            stamp(packet, header);
            tell_of(arrival, packet, pointer, usize::from(pointer));
            return None;
        }
    };
    if options.changed {
        stamp(packet, header);
    }
    let (way, dst) = match options.srr {
        Some(srr) => follow(arrival, packet, srr)?,
        None => (SourceRoute::Nothing, address(packet, 16)),
    };
    Some(Received { way, dst, options })
}

/// `ip_send_check`.
fn stamp(packet: &mut [u8], header: usize) {
    packet[10..12].fill(0);
    let sum = crate::pkt::ip_checksum(&packet[..header]);
    packet[10..12].copy_from_slice(&sum.to_be_bytes());
}

/// `ip_options_rcv_srr`: what the source route of `packet`, which is at `at` and may be a
/// strict one, means, and the destination that the packet has now.
fn follow(
    arrival: &Arrival<'_>,
    packet: &[u8],
    (at, strict): (usize, bool),
) -> Option<(SourceRoute, [u8; 4])> {
    let mut dst = address(packet, 16);
    if !conf::everywhere(arrival.dev, Key::AcceptSourceRoute) {
        crate::ip_local::source_route_refused(arrival.dev, address(packet, 12), dst);
        return None;
    }
    if !arrival.for_us {
        return None;
    }
    match kind_of(arrival, packet, dst) {
        Kind::Local => {}
        Kind::Unicast if !strict => return Some((SourceRoute::OfOthers, dst)),
        Kind::Unicast => {
            // A strict one names every hop, and this is none of them.
            tell_of(arrival, packet, 16, ALL);
            return None;
        }
        Kind::Other => return None,
    }
    let space = usize::from(packet[at + 1]);
    let mut pointer = usize::from(packet[at + 2]);
    while pointer <= space {
        if pointer + 3 > space {
            tell_of(arrival, packet, at as u8 + 2, ALL);
            return None;
        }
        let slot = at + pointer - 1;
        let next = address(packet, slot);
        match kind_of(arrival, packet, next) {
            // "Superfast loopback forward".
            Kind::Local => dst = next,
            Kind::Unicast => {
                let onward = SourceRoute::Onward {
                    to: next,
                    option: at,
                    slot,
                    strict,
                };
                return Some((onward, dst));
            }
            Kind::Other => return None,
        }
        pointer += 4;
    }
    Some((SourceRoute::Nothing, dst))
}

/// `ip_forward_options`: `packet`, whose checksum is made anew afterwards, goes to the next
/// address of its source route, and `own` is recorded there.
pub(crate) fn go_on(packet: &mut [u8], way: SourceRoute, own: [u8; 4]) {
    if let SourceRoute::Onward {
        to, option, slot, ..
    } = way
    {
        packet[16..20].copy_from_slice(&to);
        packet[slot..slot + 4].copy_from_slice(&own);
        packet[option + 2] = (slot + 5 - option) as u8;
    }
}
