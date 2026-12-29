// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! IPv4 input routing decision — is this packet for us?
//!
//! Linux makes this call in `ip_rcv_finish()` → `ip_route_input_noref()`
//! (`net/ipv4/route.c`), between PRE_ROUTING and LOCAL_IN. The route lookup
//! classifies the destination as `RTN_LOCAL` (deliver up the stack),
//! `RTN_BROADCAST` / `RTN_MULTICAST` (also delivered locally), or something
//! reachable elsewhere — which is forwarded when `ip_forward` allows it and
//! dropped otherwise. A destination on no local subnet at all is a martian.
//!
//! NARF had no such step: `handle_ipv4` ran PRE_ROUTING and then LOCAL_IN
//! unconditionally, so **every** IPv4 packet that reached the stack was
//! treated as locally addressed regardless of its destination. The socket
//! layer does not recover the check — UDP matches on port, namespace and
//! `SO_BINDTODEVICE` only, never comparing a socket's bound address against
//! the datagram's destination, and a wildcard TCP listener matches any
//! destination by design. So a frame delivered to our MAC carrying someone
//! else's destination address reached local sockets, and ICMP answered echo
//! requests for addresses NARF does not own.
//!
//! NARF has no forwarding plane at all (the netfilter FORWARD chain is
//! registered but never traversed, and nothing decrements TTL or
//! retransmits a received packet), so the forward branch of that decision
//! does not exist here: non-local is simply dropped. That is the correct
//! behaviour for `ip_forward = 0`, which is both the Linux default and the
//! only thing NARF can currently honour.
//!
//! ## Three address sources
//!
//! An address can be recorded in any of three places, and a destination is
//! local if *any* of them claims it:
//!
//! - `iface::NetIfaceEntry.ipv4` — the legacy single address per interface,
//!   set by `set_default_ipv4`.
//! - `ifaddr::iface_addrs()` — the `(addr, prefix_len)` table, which is what
//!   carries secondary addresses and the prefix used for directed broadcast.
//! - `ipv4::lookup_binding()` — the `(addr, netmask, gateway, dns)` binding.
//!
//! Consulting fewer than all three would drop traffic for a genuinely
//! configured address depending on which API configured it.

use core::sync::atomic::{AtomicU64, Ordering};

use crate::iface;
use crate::ifaddr;
use crate::ipv4;

/// 224.0.0.0/4.
#[inline]
pub fn is_multicast(dst: [u8; 4]) -> bool {
    (224..=239).contains(&dst[0])
}

/// 255.255.255.255 — the limited broadcast.
#[inline]
pub fn is_limited_broadcast(dst: [u8; 4]) -> bool {
    dst == [255, 255, 255, 255]
}

/// 127.0.0.0/8.
#[inline]
pub fn is_loopback(dst: [u8; 4]) -> bool {
    dst[0] == 127
}

/// The address for which `ip_route_input_slow` calls a packet martian.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Martian {
    Source,
    Destination,
}

/// Packets dropped for their source (`in_martian_src`), those that `rp_filter`
/// rejects among them.
pub static MARTIAN_SOURCES: AtomicU64 = AtomicU64::new(0);
/// Packets dropped for their destination (`in_martian_dst`).
pub static MARTIAN_DESTINATIONS: AtomicU64 = AtomicU64::new(0);

/// `net_ratelimit_state`: ten messages in five seconds.
static LOG_LIMIT: crate::netfilter::IcmpRateLimit = crate::netfilter::IcmpRateLimit::new(10, 2);

/// `net_ratelimit`: whether the network stack may log one more message now.
pub(crate) fn net_ratelimit() -> bool {
    LOG_LIMIT.try_acquire(narf_scheduler::narf_time::monotonic_ns())
}

/// Whether frames of `iface` have an Ethernet header on the wire
/// (`dev->hard_header_len`). The one that TUN, WireGuard and xfrm devices show
/// the stack is made up.
#[cold]
fn has_link_header(iface: &str) -> bool {
    crate::tun_pi::noarp_ha(iface).is_none()
        && crate::wireguard::device::noarp_ha(iface).is_none()
        && crate::xfrm::dev::noarp_ha(iface).is_none()
}

/// `martian_destination` and `ip_handle_martian_source`: count the packet and,
/// with `log_martians`, log it. For a martian source the link-layer header is
/// the only hint at the sender (RFC 1812 §5.3.8), so it is logged too where the
/// device has one. A packet for a group is dropped without either, as by
/// `ip_mc_validate_source`.
pub(crate) fn handle_martian(
    martian: Martian,
    iface_in: &str,
    eth: &crate::pkt::EthHeader,
    src: [u8; 4],
    dst: [u8; 4],
) {
    use core::fmt::Write as _;
    use core::net::Ipv4Addr;
    use narf_console::PriorityWriter;
    if is_multicast(dst) {
        return;
    }
    let counter = match martian {
        Martian::Source => &MARTIAN_SOURCES,
        Martian::Destination => &MARTIAN_DESTINATIONS,
    };
    counter.fetch_add(1, Ordering::Relaxed);
    if !narf_lib::sysctl::ipv4::log_martians(iface_in) || !net_ratelimit() {
        return;
    }
    let (src, dst) = (Ipv4Addr::from(src), Ipv4Addr::from(dst));
    let dev = iface::ifname_of(iface_in);
    let what = match martian {
        Martian::Source => "source",
        Martian::Destination => "destination",
    };
    let _ = writeln!(
        PriorityWriter::<4>,
        "IPv4: martian {what} (src={src}, dst={dst}, dev={dev})"
    );
    if martian == Martian::Destination || !has_link_header(iface_in) {
        return;
    }
    let (d, s, [hi, lo]) = (eth.dst, eth.src, eth.ethertype.to_be_bytes());
    let _ = writeln!(
        PriorityWriter::<4>,
        "ll header: 00000000: {:02x} {:02x} {:02x} {:02x} {:02x} {:02x} \
         {:02x} {:02x} {:02x} {:02x} {:02x} {:02x} {hi:02x} {lo:02x}",
        d[0], d[1], d[2], d[3], d[4], d[5], s[0], s[1], s[2], s[3], s[4], s[5]
    );
}

/// `ip_rcv_options`: with `log_martians`, log that `dev` takes no packet from `src` to `dst`
/// that has a source route.
pub(crate) fn source_route_refused(dev: &str, src: [u8; 4], dst: [u8; 4]) {
    use core::fmt::Write as _;
    use core::net::Ipv4Addr;
    if !narf_lib::sysctl::ipv4::log_martians(dev) || !net_ratelimit() {
        return;
    }
    let (src, dst) = (Ipv4Addr::from(src), Ipv4Addr::from(dst));
    let _ = writeln!(
        narf_console::PriorityWriter::<6>,
        "IPv4: source route option {src} -> {dst}"
    );
}

/// `icmp_unreach`: log that `from` sent an ICMP error of the type and the code `kind` about a
/// packet to `dst`, which is for all hosts of a subnet, to the device `on` of a namespace.
pub(crate) fn bogus_error(on: (u64, u32), from: [u8; 4], kind: (u8, u8), dst: [u8; 4]) {
    use core::fmt::Write as _;
    use core::net::Ipv4Addr;
    if !net_ratelimit() {
        return;
    }
    let (from, dst) = (Ipv4Addr::from(from), Ipv4Addr::from(dst));
    let dev = iface::name_of_in(on.0, on.1);
    let dev = iface::ifname_of(&dev);
    let _ = writeln!(
        narf_console::PriorityWriter::<4>,
        "IPv4: {from} sent an invalid ICMP type {}, code {} error to a broadcast: {dst} on {dev}",
        kind.0,
        kind.1,
    );
}

/// `__ip_do_redirect`: with `log_martians`, log that a Redirect about a packet from `src` to
/// `dst` is not taken.
pub(crate) fn redirect_ignored(
    said: &crate::route::redirect::Redirect<'_>,
    src: [u8; 4],
    dst: [u8; 4],
) {
    use core::fmt::Write as _;
    use core::net::Ipv4Addr;
    use narf_console::PriorityWriter;
    if !narf_lib::sysctl::ipv4::log_martians(said.dev) || !net_ratelimit() {
        return;
    }
    let [from, gateway, src, dst] = [said.from, said.gateway, src, dst].map(Ipv4Addr::from);
    let dev = iface::ifname_of(said.dev);
    let _ = writeln!(
        PriorityWriter::<6>,
        "IPv4: Redirect from {from} on {dev} about {gateway} ignored\n  \
         Advised path = {src} -> {dst}"
    );
}

/// Whether `ip_route_input_slow` or `ip_mc_validate_source` calls a packet of
/// `protocol` that came in on `iface_in` martian, and for which address. Such
/// a packet is neither delivered nor forwarded:
///
/// * a multicast or limited broadcast source;
/// * 127.0.0.0/8 as source or destination, unless the device has
///   `route_localnet`;
/// * the unspecified source, but to the limited or an unspecified destination
///   (DHCP), to 224.0.0.0/24 and for IGMP;
/// * any other source with the unspecified destination;
/// * a source that is an address of the namespace's own, whatever `rp_filter`
///   says (`fib_validate_source`), unless the device has `accept_local`.
///
/// Linux skips the check for what the host sent itself because that skb
/// already carries a route; here everything the host sends to itself is
/// received on its namespace's `lo`. An unnamed ingress is the primary NIC,
/// never `lo`.
pub(crate) fn martian(
    net_ns_id: u64,
    iface_in: &str,
    src: [u8; 4],
    dst: [u8; 4],
    protocol: u8,
) -> Option<Martian> {
    use narf_lib::sysctl::ipv4::{accept_local, route_localnet};
    const IPPROTO_IGMP: u8 = 2;
    const UNSPECIFIED: [u8; 4] = [0; 4];
    if iface_in == "lo" {
        return None;
    }
    if is_multicast(src) || is_limited_broadcast(src) {
        return Some(Martian::Source);
    }
    if src == UNSPECIFIED {
        let link_local_group = dst[..3] == [224, 0, 0];
        let group = link_local_group || (is_multicast(dst) && protocol == IPPROTO_IGMP);
        let allowed = group || is_limited_broadcast(dst) || dst == UNSPECIFIED;
        return (!allowed).then_some(Martian::Source);
    }
    if dst == UNSPECIFIED {
        return Some(Martian::Destination);
    }
    if (is_loopback(src) || is_loopback(dst)) && !route_localnet(iface_in) {
        return Some(if is_loopback(dst) {
            Martian::Destination
        } else {
            Martian::Source
        });
    }
    let own = iface::is_configured_addr_in(net_ns_id, src) && !accept_local(iface_in);
    own.then_some(Martian::Source)
}

/// The IPv6 counterpart, from `ip6_rcv_core`: a packet with addresses that no
/// other node may have put there. `::1` never appears outside a node (RFC 4291
/// §2.5.3) and neither does a group of interface-local scope (errata 3480), so
/// either is dropped unless it arrived on a loopback device. A multicast source
/// and a group of the reserved scope 0 (§2.7) are dropped on any device, and so
/// is a v4-mapped source, which would reach a dual-stack socket as an IPv4 peer.
#[inline]
pub(crate) fn is_martian6(iface_in: &str, src: &[u8; 16], dst: &[u8; 16]) -> bool {
    use crate::ipv6::addrs::LOOPBACK;
    const V4_MAPPED: [u8; 12] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff];
    let group_scope = (dst[0] == 0xff).then_some(dst[1] & 0x0f);
    let node_local = *src == LOOPBACK || *dst == LOOPBACK || group_scope == Some(1);
    src[..12] == V4_MAPPED
        || src[0] == 0xff
        || group_scope == Some(0)
        || (node_local && iface_in != "lo")
}

/// True iff `dst` is the directed broadcast of `(addr, mask)` — same network,
/// all host bits set. A /31 or /32 has no host bits and so no directed
/// broadcast (RFC 3021).
#[inline]
fn is_directed_broadcast_of(addr: u32, mask: u32, dst: u32) -> bool {
    if mask == u32::MAX || mask == 0xFFFF_FFFE {
        return false;
    }
    (addr & mask) == (dst & mask) && (dst & !mask) == !mask
}

/// True iff `dst` is a directed broadcast of any subnet configured on
/// `iface_name`.
pub fn is_directed_broadcast_on(iface_name: &str, dst: [u8; 4]) -> bool {
    let dst_raw = u32::from_be_bytes(dst);
    if ifaddr::iface_addrs(iface_name).iter().any(|a| {
        is_directed_broadcast_of(
            a.addr.to_u32(),
            ifaddr::prefix_to_mask(a.prefix_len),
            dst_raw,
        )
    }) {
        return true;
    }
    match ipv4::lookup_binding(iface_name) {
        Some(b) => is_directed_broadcast_of(b.addr.to_u32(), b.netmask.to_u32(), dst_raw),
        None => false,
    }
}

/// True iff `dst` is a broadcast or multicast destination as seen by
/// `iface_name` — the reconstruction of Linux's `RTCF_BROADCAST |
/// RTCF_MULTICAST` route flags, which NARF's receive path has no route
/// object to carry.
pub fn is_broadcast_or_multicast_on(iface_name: &str, dst: [u8; 4]) -> bool {
    is_limited_broadcast(dst) || is_multicast(dst) || is_directed_broadcast_on(iface_name, dst)
}

/// The input routing decision: may this destination be delivered locally?
///
/// Mirrors the `RTN_LOCAL` / `RTN_BROADCAST` / `RTN_MULTICAST` outcomes of
/// `ip_route_input_noref()`. Everything else would be forwarded or dropped;
/// with no forwarding plane, NARF drops. The caller has already dropped
/// loopback martians (`martian`), so a 127.0.0.0/8 destination here came
/// through `lo` or a device with `route_localnet`.
pub fn deliver_locally_in(net_ns_id: u64, dst: [u8; 4]) -> bool {
    // Broadcast and multicast are delivered locally in Linux too —
    // `ip_route_input_slow` returns RTN_BROADCAST/RTN_MULTICAST and
    // `ip_local_deliver` still runs. NARF keeps no IPv4 multicast
    // membership table, so it cannot apply `ip_check_mc_rcv`'s group
    // filter and accepts every group, as a host in all-groups promiscuous
    // mode would. Narrowing that needs IGMP membership state first.
    if is_limited_broadcast(dst) || is_multicast(dst) || is_loopback(dst) {
        return true;
    }
    // Only from the unspecified source, which Linux takes for a broadcast
    // (`brd_input`): `martian` has dropped any other.
    if dst == [0, 0, 0, 0] {
        return true;
    }

    let dst_raw = u32::from_be_bytes(dst);
    let mut configured = false;

    for e in iface::snapshot_all_in(net_ns_id) {
        if e.ipv4 != [0, 0, 0, 0] {
            configured = true;
            if e.ipv4 == dst {
                return true;
            }
        }
        for a in ifaddr::iface_addrs(&e.name) {
            configured = true;
            let mask = ifaddr::prefix_to_mask(a.prefix_len);
            if a.addr.to_u32() == dst_raw
                || is_directed_broadcast_of(a.addr.to_u32(), mask, dst_raw)
            {
                return true;
            }
        }
        if let Some(b) = ipv4::lookup_binding(&e.name) {
            if !b.addr.is_unspecified() {
                configured = true;
                if b.addr.to_u32() == dst_raw
                    || is_directed_broadcast_of(b.addr.to_u32(), b.netmask.to_u32(), dst_raw)
                {
                    return true;
                }
            }
        }
    }

    // Nothing in this namespace has an address yet. There is no local/foreign
    // judgement to make, and dropping here would break every path that runs
    // before address assignment. Linux reaches the same outcome from the
    // other side: its DHCP clients sit on AF_PACKET, below the routing
    // decision, so bring-up traffic never depends on this call.
    !configured
}
