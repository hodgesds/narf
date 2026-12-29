// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md (`net/ipv4/ip_options.c`).

//! The source route of an IPv4 packet that comes in (IPOPT_LSRR, IPOPT_SSRR): whether the
//! device takes it, and where the packet goes next (`ip_options_compile`, `ip_rcv_options`,
//! `ip_options_rcv_srr` and `ip_forward_options` of Linux v7.4).

use narf_lib::sysctl::ipv4_conf::{self as conf, Key};

use crate::ip_forward::{icmp_error_permitted, send_icmp_error, Tell};
use crate::ip_local::martian;
use crate::ipv4::Ipv4Addr;
use crate::netfilter::conntrack::CtRef;
use crate::netlink_route::RTN_UNICAST;
use crate::pkt_icmp_extra::{build_error, ICMP_PARAMETER_PROBLEM};
use crate::route::{self, Flow4};

const IPOPT_END: u8 = 0;
const IPOPT_NOOP: u8 = 1;
const IPOPT_LSRR: u8 = 131;
const IPOPT_SSRR: u8 = 137;
/// Where the options begin.
const OPTIONS: usize = 20;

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

/// `ip_options_compile`: where the source route is in the header of `packet`, and whether it
/// is a strict one. If the options are wrong, where.
fn find(packet: &[u8]) -> Result<Option<(usize, bool)>, u8> {
    let end = (usize::from(packet[0] & 0x0f) * 4).min(packet.len());
    let mut found = None;
    let mut at = OPTIONS;
    while at < end {
        let kind = packet[at];
        match kind {
            IPOPT_END => break,
            IPOPT_NOOP => {
                at += 1;
                continue;
            }
            _ => {}
        }
        let len = if at + 1 < end {
            usize::from(packet[at + 1])
        } else {
            0
        };
        // The header has 60 bytes at most.
        let pointer = at as u8;
        if len < 2 || at + len > end {
            return Err(pointer);
        }
        if matches!(kind, IPOPT_LSRR | IPOPT_SSRR) {
            if len < 3 {
                return Err(pointer + 1);
            }
            if packet[at + 2] < 4 {
                return Err(pointer + 2);
            }
            if found.is_some() {
                return Err(pointer);
            }
            found = Some((at, kind == IPOPT_SSRR));
        }
        at += len;
    }
    Ok(found)
}

fn address(packet: &[u8], at: usize) -> [u8; 4] {
    [packet[at], packet[at + 1], packet[at + 2], packet[at + 3]]
}

/// A Parameter Problem about the byte `pointer` of `packet`.
fn tell_of(arrival: &Arrival<'_>, packet: &[u8], pointer: u8) {
    let header = usize::from(packet[0] & 0x0f) * 4;
    if !arrival.for_us || !icmp_error_permitted(packet, header) {
        return;
    }
    let dst = address(packet, 16);
    let local = crate::iface::is_local_addr_in(arrival.net_ns_id, dst);
    let tell = Tell {
        net_ns_id: arrival.net_ns_id,
        to: Ipv4Addr(address(packet, 12)),
        from: local.then_some(dst),
        iif: Some(arrival.dev),
        mark: arrival.mark,
        about: arrival.about,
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

/// `ip_rcv_options` for `packet`, whose header is whole and has options, and which has a
/// route. Returns what its source route means and the destination that it has now;
/// `None` for a packet that is dropped, of which its sender hears if something is wrong.
#[cold]
#[inline(never)]
pub(crate) fn receive(arrival: &Arrival<'_>, packet: &[u8]) -> Option<(SourceRoute, [u8; 4])> {
    let mut dst = address(packet, 16);
    let (at, strict) = match find(packet) {
        Ok(None) => return Some((SourceRoute::Nothing, dst)),
        Ok(Some(found)) => found,
        Err(pointer) => {
            tell_of(arrival, packet, pointer);
            return None;
        }
    };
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
            tell_of(arrival, packet, 16);
            return None;
        }
        Kind::Other => return None,
    }
    let space = usize::from(packet[at + 1]);
    let mut pointer = usize::from(packet[at + 2]);
    while pointer <= space {
        if pointer + 3 > space {
            tell_of(arrival, packet, at as u8 + 2);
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
