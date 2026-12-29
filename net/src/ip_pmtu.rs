// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/route.c (__ip_rt_update_pmtu, ipv4_mtu,
// update_or_create_fnhe), net/ipv4/icmp.c (icmp_unreach).
// Linux kernel credits: see LICENSES.md.

//! The path MTUs of IPv4 destinations (`struct fib_nh_exception`): what an ICMP error
//! "fragmentation needed" says of the way to one, and for how long that counts.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use narf_lib::errno;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbString;

use crate::ip_output::{IPV4_MIN_MTU, IP_MAX_MTU};
use crate::ip_sysctl::{self, Key};
use crate::ipv4::Ipv4Addr;
use crate::ipv6::exception::ExceptionTable;
use crate::pkt::IP_PROTO_TCP;
use crate::prefix_trie::Prefixes;
use crate::route::metrics::PacketMetrics;
use crate::route::Ipv4Net;
use crate::tcb_map::TcbMap;

const NS_PER_S: u64 = 1_000_000_000;

/// What is known of the way to a destination.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PathMtu {
    pub mtu: u32,
    /// `rt_mtu_locked`: a router said less than `min_pmtu`. Then `mtu` stays, and packets
    /// may be fragmented on their way.
    pub locked: bool,
    pub expires_ns: u64,
}

/// `net.ipv4.route.min_pmtu`, `mtu_expires` and `min_adv_mss` of one namespace.
#[derive(Clone, Copy, Debug)]
struct Limits {
    /// `ip_rt_min_pmtu`.
    least: u32,
    /// `ip_rt_mtu_expires`, in seconds.
    expires_s: u32,
    /// `ip_rt_min_advmss`.
    least_advmss: i32,
}

/// `DEFAULT_MIN_PMTU`, `DEFAULT_MTU_EXPIRES`, `DEFAULT_MIN_ADVMSS`.
const DEFAULT: Limits = Limits {
    least: 512 + 20 + 20,
    expires_s: 10 * 60,
    least_advmss: 256,
};

/// The limits of the namespaces where one was set.
static LIMITS: IrqSafeSpinLock<TcbMap<u64, Limits>> = IrqSafeSpinLock::new(TcbMap::new());

/// By namespace and destination, which the table has as a v4-mapped address.
static TABLE: IrqSafeSpinLock<ExceptionTable<Learned>> =
    IrqSafeSpinLock::new(ExceptionTable::new());

/// What an error said of the way to a destination (`struct fib_nh_exception`).
#[derive(Debug)]
struct Learned {
    way: PathMtu,
    /// The device that the way begins with.
    iface: TcbString,
}

/// How often an error has said something new of the way to any destination, of either
/// version of IP. It never is 0 again after the first, so until then no packet looks.
static GENERATION: AtomicU32 = AtomicU32::new(0);

/// Changes whenever a socket may have to look again for the MTU of its way
/// (`DST_OBSOLETE_KILL` of the routes that sockets hold).
pub(crate) fn generation() -> u32 {
    GENERATION.load(Ordering::Acquire)
}

/// An error has said something new of the way to a destination.
pub(crate) fn changed() {
    let next = |generation: u32| Some(generation.wrapping_add(1).max(1));
    // It always has a next one.
    let _ = GENERATION.fetch_update(Ordering::AcqRel, Ordering::Acquire, next);
}

fn key(net_ns_id: u64, [a, b, c, d]: [u8; 4]) -> (u64, [u8; 16]) {
    let mapped = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a, b, c, d];
    (net_ns_id, mapped)
}

fn limits(net_ns_id: u64) -> Limits {
    LIMITS.lock().get(&net_ns_id).copied().unwrap_or(DEFAULT)
}

/// What an ICMP error said of the way to `destination`, while it lasts.
pub fn known(net_ns_id: u64, destination: [u8; 4]) -> Option<PathMtu> {
    if generation() == 0 {
        return None;
    }
    let key = key(net_ns_id, destination);
    let mut table = TABLE.lock();
    let known = table.get_mut(&key)?.way;
    if narf_scheduler::narf_time::monotonic_ns() < known.expires_ns {
        return Some(known);
    }
    table.remove(&key);
    None
}

/// `dst_mtu` of a route to `destination` that says `route`, whose device has the MTU
/// `device`, and whether it is locked (`ip_dst_mtu_maybe_forward`, `ip_mtu_locked`): what
/// an ICMP error said counts before the route, and that before the device.
pub fn dst_mtu(
    net_ns_id: u64,
    destination: [u8; 4],
    device: u32,
    route: &PacketMetrics,
) -> (u32, bool) {
    let known = known(net_ns_id, destination);
    let locked = route.mtu_locked || known.is_some_and(|known| known.locked);
    let mtu = known.map(|known| known.mtu).or_else(|| route.mtu());
    (mtu_or(mtu, device, locked && route.by_gateway), locked)
}

/// `mtu` of a route, or that of its device. A route through a gateway whose MTU is locked
/// without saying which has 576 at most.
pub(crate) fn mtu_or(mtu: Option<u32>, device: u32, locked: bool) -> u32 {
    let mtu = mtu.unwrap_or(match locked {
        true => device.min(576),
        false => device,
    });
    mtu.min(IP_MAX_MTU)
}

/// `ip_dst_mtu_maybe_forward` for a packet that this host passes on by such a route:
/// "should always honour route mtu", and what an ICMP error said only if the route locks
/// its MTU (`net.ipv4.ip_forward_use_pmtu` is off).
pub(crate) fn forward_mtu(
    net_ns_id: u64,
    destination: [u8; 4],
    device: u32,
    route: &PacketMetrics,
) -> u32 {
    if route.mtu_locked {
        return dst_mtu(net_ns_id, destination, device, route).0;
    }
    mtu_or(route.mtu(), device, false)
}

/// The next `count` destinations in `net_ns_id` whose path MTU is known, behind the place
/// `last` or from the first one on, each with its place.
pub(crate) fn behind(
    net_ns_id: u64,
    last: Option<[u8; 16]>,
    count: usize,
) -> Vec<([u8; 16], [u8; 4], PathMtu)> {
    let now = narf_scheduler::narf_time::monotonic_ns();
    let table = TABLE.lock();
    let known = table.iter_behind(net_ns_id, last);
    known
        .map(|(place, known)| (place, &known.way))
        .filter(|(_, known)| now < known.expires_ns)
        .take(count)
        .map(|(place, known)| {
            let [.., a, b, c, d] = *place;
            (*place, [a, b, c, d], *known)
        })
        .collect()
}

/// The MTU that "fragmentation needed" about a packet of `protocol` tells its sender,
/// where the ICMP header says `reported`. `None` for an error that nobody is told of
/// (`icmp_unreach`, `net.ipv4.ip_no_pmtu_disc`).
pub(crate) fn told(net_ns_id: u64, protocol: u8, reported: u16) -> Option<u32> {
    match ip_sysctl::get(net_ns_id, Key::NoPmtuDisc) {
        0 => Some(u32::from(reported)),
        2 => None,
        // `icmp_tag_validation`: only TCP sees that the packet was its own.
        3 => (protocol == IP_PROTO_TCP).then_some(u32::from(reported)),
        _ => Some(0),
    }
}

/// `__ip_rt_update_pmtu`: a packet to `destination`, which one of this host's sockets
/// sent, was too long for a link of `mtu`.
pub fn update(net_ns_id: u64, destination: [u8; 4], mtu: u32) {
    if crate::iface::is_local_addr_in(net_ns_id, destination) {
        return;
    }
    let flow = crate::route::SocketFlow::default();
    let flow = crate::route::Flow4::sent(net_ns_id, destination, &flow);
    let Ok(route) = crate::iface::ethernet_route_for(flow, 0) else {
        return;
    };
    let before = known(net_ns_id, destination);
    let (old, locked) = dst_mtu(net_ns_id, destination, route.dev.mtu, &route.metrics);
    if old < mtu || locked {
        return;
    }
    let limits = limits(net_ns_id);
    let locked = mtu < limits.least;
    let mtu = if locked { old.min(limits.least) } else { mtu };
    let now = narf_scheduler::narf_time::monotonic_ns();
    let lasts = u64::from(limits.expires_s) * NS_PER_S;
    let fresh = before.is_some_and(|known| known.expires_ns > now.saturating_add(lasts / 2));
    if fresh && !locked && mtu == old {
        return;
    }
    let learned = Learned {
        way: PathMtu {
            mtu,
            locked,
            expires_ns: now.saturating_add(lasts),
        },
        iface: TcbString::copy_from_str(&route.dev.name),
    };
    TABLE.lock().insert(key(net_ns_id, destination), learned);
    changed();
}

/// `fib_nh_common_release`: a route to `net` has gone, or come, so that the ways there are
/// others. Nothing is known of them yet.
pub(crate) fn forget(net_ns_id: u64, net: Ipv4Net) {
    forget_where(|ns, dst, _| ns == net_ns_id && net.contains(Ipv4Addr(dst)));
}

/// The same for the routes to `nets`.
pub(crate) fn forget_within(net_ns_id: u64, nets: &Prefixes) {
    forget_where(|ns, dst, _| ns == net_ns_id && nets.cover(crate::route::key(Ipv4Addr(dst))));
}

/// The same for the ways of any namespace that begin with the device `iface`.
pub(crate) fn forget_device(iface: &str) {
    forget_where(|_, _, known| known.iface.as_str() == iface);
}

fn forget_where(goes: impl Fn(u64, [u8; 4], &Learned) -> bool) {
    if generation() == 0 {
        return;
    }
    TABLE.lock().retain(|(ns, dst), known| {
        let [.., a, b, c, d] = *dst;
        !goes(*ns, [a, b, c, d], known)
    });
}

/// `fib_sync_mtu`, `fnhe_update_pmtu`: the device `iface` has the MTU `new` instead of `old`.
/// The ways that begin with it are no larger, and those that had all of the old one have all
/// of the new one.
pub(crate) fn device_mtu_changed(iface: &str, new: u32, old: u32) {
    if generation() == 0 {
        return;
    }
    TABLE.lock().retain(|_, known| {
        let way = &mut known.way;
        let follows = match way.locked {
            true => new <= way.mtu,
            false => new < way.mtu || old == way.mtu,
        };
        if known.iface.as_str() == iface && follows {
            (way.mtu, way.locked) = (new, false);
        }
        true
    });
}

/// Forget what is known of the way to `destination`.
#[doc(hidden)]
pub fn __forget_for_test(net_ns_id: u64, destination: [u8; 4]) {
    TABLE.lock().remove(&key(net_ns_id, destination));
}

/// What `/proc/sys/net/ipv4/route/min_pmtu` shows.
pub fn show_min_pmtu(net_ns_id: u64) -> String {
    format!("{}\n", limits(net_ns_id).least)
}

/// What `/proc/sys/net/ipv4/route/mtu_expires` shows, in seconds.
pub fn show_mtu_expires(net_ns_id: u64) -> String {
    format!("{}\n", limits(net_ns_id).expires_s)
}

/// What `/proc/sys/net/ipv4/route/min_adv_mss` shows.
pub fn show_min_adv_mss(net_ns_id: u64) -> String {
    format!("{}\n", limits(net_ns_id).least_advmss)
}

/// `ipv4_default_advmss`: the MSS that this host offers over IPv4 for a way with the MTU
/// `mtu`, of which headers take `headers`.
pub(crate) fn default_advmss(net_ns_id: u64, mtu: u32, headers: u32) -> u32 {
    /// `IPV4_MAX_PMTU`.
    const MOST: u32 = 65_535;
    // The setting is compared as an unsigned number.
    let least = limits(net_ns_id).least_advmss as u32;
    mtu.saturating_sub(headers).max(least).min(MOST - headers)
}

fn number(text: &str) -> Result<u32, i32> {
    let value = text.trim().parse::<i32>().ok();
    let value = value.and_then(|value| u32::try_from(value).ok());
    value.ok_or(errno::EINVAL as i32)
}

/// A write to `min_pmtu`: `EINVAL` below the least MTU of IPv4 (`ip_min_valid_pmtu`).
pub fn store_min_pmtu(net_ns_id: u64, text: &str) -> Result<(), i32> {
    let least = number(text)?;
    if least < IPV4_MIN_MTU {
        return Err(errno::EINVAL as i32);
    }
    LIMITS.lock().entry(net_ns_id).or_insert(DEFAULT).least = least;
    Ok(())
}

/// A write to `mtu_expires`.
pub fn store_mtu_expires(net_ns_id: u64, text: &str) -> Result<(), i32> {
    let expires_s = number(text)?;
    LIMITS.lock().entry(net_ns_id).or_insert(DEFAULT).expires_s = expires_s;
    Ok(())
}

/// A write to `min_adv_mss`, any number (`proc_dointvec`).
pub fn store_min_adv_mss(net_ns_id: u64, text: &str) -> Result<(), i32> {
    let least: i32 = text.trim().parse().map_err(|_| errno::EINVAL as i32)?;
    let mut limits = LIMITS.lock();
    limits.entry(net_ns_id).or_insert(DEFAULT).least_advmss = least;
    Ok(())
}

pub(crate) fn remove_namespace(net_ns_id: u64) {
    LIMITS.lock().remove(&net_ns_id);
    TABLE.lock().retain(|(ns, _), _| *ns != net_ns_id);
}

/// The device MTU of the route that packets of `flow` to `destination` take, out of the
/// device `oif` unless that is 0, and `ip6_mtu` of it: the MTU of the way. `None` where
/// there is no way.
pub fn mtus6(
    net_ns_id: u64,
    destination: &[u8; 16],
    oif: u32,
    flow: &crate::ipv6::route::Flow6<'_>,
) -> Option<(u32, u32)> {
    /// `IP6_MAX_MTU`: a header and the most that its length field says.
    const MOST: u32 = 0xFFFF + crate::pkt_ipv6::IPV6_HDR_LEN as u32;
    use crate::ipv6::route::NextHop;
    let local = destination[..15] == [0; 15] && destination[15] == 1
        || crate::ipv6::addrs::is_local_in(net_ns_id, destination);
    let name = if local {
        String::from("lo")
    } else {
        let mut devices = crate::iface::snapshot_all_in(net_ns_id).into_iter();
        let device = devices
            .find(|entry| oif != 0 && crate::iface::ifindex_of(&entry.name) == Some(oif))
            .map(|entry| entry.name);
        if oif != 0 && device.is_none() {
            return None;
        }
        match crate::ipv6::route::find_in(net_ns_id, destination, device.as_deref(), flow) {
            Ok(NextHop::Direct(iface) | NextHop::Gateway { iface, .. }) => iface,
            Ok(NextHop::Unreachable) | Err(_) => return None,
        }
    };
    let device = match crate::iface::lookup_in(net_ns_id, &name) {
        Some(entry) => crate::ipv6::conf::mtu(&entry),
        // A namespace whose `lo` is not registered has one all the same.
        None if local => 64 * 1024,
        None => return None,
    };
    let known =
        crate::ipv6_stack::path_mtu_to(net_ns_id, destination).map(|(mtu, _)| mtu.min(device));
    let route = || match local {
        true => None,
        false => crate::ipv6::route::packet_metrics_in(net_ns_id, destination, &name, flow).mtu(),
    };
    let way = known.or_else(route).unwrap_or(device);
    Some((device, way.min(MOST)))
}
