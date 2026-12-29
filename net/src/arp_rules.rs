// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What `net.ipv4.conf.{all,<dev>}` says about the ARP messages that a device gets
//! (net/ipv4/arp.c of Linux v7.4): `arp_ignore`, `arp_filter`, `arp_accept`,
//! `drop_gratuitous_arp`, `proxy_arp`, `proxy_arp_pvlan` and `medium_id`.

use narf_lib::sysctl::ipv4_conf::{self as conf, Key};

use crate::ifaddr::iface_addrs;
use crate::ipv4::Ipv4Addr;
use crate::netlink_route::RTN_UNICAST;
use crate::route::{self, Flow4};

/// Whether `dev` drops a message whose sender asks for its own address.
pub(crate) fn drops_gratuitous(dev: &str) -> bool {
    conf::either(dev, Key::DropGratuitousArp)
}

/// Whether the request that `dev` got from `spa` (all zero in a probe) for the address
/// `tpa` of this host is answered.
pub(crate) fn answers(net_ns_id: u64, dev: &str, spa: [u8; 4], tpa: [u8; 4]) -> bool {
    !ignores(net_ns_id, dev, spa, tpa) && (spa == [0; 4] || !filters(net_ns_id, dev, spa, tpa))
}

/// `arp_ignore`.
fn ignores(net_ns_id: u64, dev: &str, spa: [u8; 4], tpa: [u8; 4]) -> bool {
    let (sender, target) = (Ipv4Addr(spa), Ipv4Addr(tpa));
    match conf::larger(dev, Key::ArpIgnore) {
        // Only for the addresses of the device.
        1 => !iface_addrs(dev).iter().any(|a| a.addr == target),
        // And only if the sender is in the subnet of the address.
        2 => {
            let addrs = iface_addrs(dev);
            let together = |a: &crate::ifaddr::IfaceAddr| {
                a.covers(target) && (spa == [0; 4] || a.covers(sender))
            };
            !(addrs.iter().any(|a| a.addr == target) && addrs.iter().any(together))
        }
        // Not for addresses with the scope of the host.
        3 => {
            let of_the_host = tpa[0] == 127 && !narf_lib::sysctl::ipv4::route_localnet("lo");
            of_the_host || !crate::iface::is_configured_addr_in(net_ns_id, tpa)
        }
        8 => true,
        _ => false,
    }
}

/// `arp_filter`: packets from `tpa` to `spa` would not leave by `dev`.
fn filters(net_ns_id: u64, dev: &str, spa: [u8; 4], tpa: [u8; 4]) -> bool {
    if !conf::either(dev, Key::ArpFilter) {
        return false;
    }
    let back = Flow4 {
        src: Ipv4Addr(tpa),
        ..Flow4::to(net_ns_id, Ipv4Addr(spa))
    };
    !route::fib_lookup(&back).is_ok_and(|found| found.route.iface == dev)
}

/// `arp_announce`: whether a request for `target` out of `dev` has the source `source` of the
/// packet that waits for the answer, all zero for none. If not, the best address of the
/// device asks (`inet_select_addr`).
pub(crate) fn announces(net_ns_id: u64, dev: &str, target: [u8; 4], source: [u8; 4]) -> bool {
    if source == [0; 4] || !crate::iface::is_local_addr_in(net_ns_id, source) {
        return false;
    }
    match conf::larger(dev, Key::ArpAnnounce) {
        // Only one that the neighbour can know: an address in a subnet with it.
        1 => {
            let both = |a: &crate::ifaddr::IfaceAddr| {
                a.covers(Ipv4Addr(target)) && a.covers(Ipv4Addr(source))
            };
            iface_addrs(dev).iter().any(both)
        }
        2 => false,
        _ => true,
    }
}

/// `arp_accept`: whether `dev` makes a neighbour of `spa` that nobody asked for.
pub(crate) fn accepts_unasked(dev: &str, spa: [u8; 4]) -> bool {
    match conf::larger(dev, Key::ArpAccept) {
        1 => true,
        2 => iface_addrs(dev).iter().any(|a| a.covers(Ipv4Addr(spa))),
        _ => false,
    }
}

/// `arp_fwd_proxy`, `arp_fwd_pvlan`, `pneigh_lookup`: whether `dev` answers a request of `spa` for `tpa`,
/// which is not an address of this host but one that it forwards to.
pub(crate) fn answers_for_another(net_ns_id: u64, dev: &str, spa: [u8; 4], tpa: [u8; 4]) -> bool {
    let proxy = conf::either(dev, Key::ProxyArp);
    let within = conf::either(dev, Key::ProxyArpPvlan);
    let entered = crate::arp_pneigh::is_entered(net_ns_id, dev, tpa);
    if !(proxy || within || entered)
        || !narf_lib::sysctl::ipv4::device_forwarding(dev)
        || crate::iface::is_broadcast_in(net_ns_id, tpa)
    {
        return false;
    }
    let onward = Flow4 {
        src: Ipv4Addr(spa),
        iif: dev,
        input: true,
        ..Flow4::to(net_ns_id, Ipv4Addr(tpa))
    };
    let Ok(found) = route::fib_lookup(&onward) else {
        return false;
    };
    if found.kind != RTN_UNICAST {
        return false;
    }
    let out = found.route.iface.as_str();
    if out == dev {
        return within && spa != tpa;
    }
    entered || (proxy && other_medium(dev, out))
}

/// `medium_id`: whether `dev` and `out` are not on one medium. 0 is a medium of its own,
/// and -1 has no proxy.
fn other_medium(dev: &str, out: &str) -> bool {
    match conf::device(dev, Key::MediumId) as i32 {
        0 => true,
        -1 => false,
        own => {
            let other = conf::device(out, Key::MediumId) as i32;
            other != own && other != -1
        }
    }
}
