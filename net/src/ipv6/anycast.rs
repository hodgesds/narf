// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Anycast addresses: several hosts have them, and a packet for one goes to the nearest
//! (net/ipv6/anycast.c of v7.4; RFC 4291 §2.6).
//!
//! A router has that of its subnet by itself, for each of its addresses
//! (`addrconf_join_anycast`), and sockets ask for others (`IPV6_JOIN_ANYCAST`). The host
//! takes packets for them, but the choice of a source never falls on one. Neighbours are
//! told of them in a way that lets every host with the address speak (RFC 4861 §7.2.7):
//! after a random while, and without overriding what another one has said
//! ([`super::pneigh`]).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::{AtomicUsize, Ordering};

use narf_lib::errno::{EADDRNOTAVAIL, EINVAL, ENODEV, ENOENT};
use narf_lib::sysctl::ipv6::{self as sysctl, Key};
use narf_lib::tcb_arena::{TcbString, TcbVec};
use narf_scheduler::narf_time::monotonic_ns;

use super::route::{self, Flow6, NextHop};
use super::{addrs, conf, mcast};
use crate::iface;
use crate::netlink_route::addr_groups::{self, Change, Kind};
use crate::per_net::PerNet;
use crate::tcb_map::TcbMap;

/// `struct ifacaddr6`.
#[derive(Clone, Copy, Debug)]
struct Shared {
    addr: [u8; 16],
    /// How many want it.
    users: u32,
    /// `aca_cstamp`, `aca_tstamp`.
    joined_ns: u64,
}

/// Those of each device, by the kernel's own name for it, the oldest first. No other
/// lock is taken while one of these is held.
static DEVICES: PerNet<TcbMap<TcbString, TcbVec<Shared>>> = PerNet::new(TcbMap::new());

/// How many there are, so that most packets need no look at them.
static HELD: AtomicUsize = AtomicUsize::new(0);

fn entry(ifindex: u32, shared: &Shared) -> addr_groups::Entry {
    addr_groups::Entry {
        ifindex,
        addr: shared.addr,
        cstamp_ns: shared.joined_ns,
        tstamp_ns: shared.joined_ns,
    }
}

/// Whether the device has solicited-node groups (`addrconf_join_solict`).
fn is_asked(name: &str) -> bool {
    name != "lo" && !addrs::asks_nobody(name)
}

/// `__ipv6_dev_ac_inc`: one more wants the device `name` to have `addr`. ENODEV where it
/// has no IPv6.
pub(crate) fn join(net_ns_id: u64, name: &str, addr: &[u8; 16]) -> Result<(), i32> {
    if !conf::is_there(net_ns_id, name) {
        return Err(ENODEV as i32);
    }
    let new = Shared {
        addr: *addr,
        users: 1,
        joined_ns: monotonic_ns(),
    };
    {
        let devices = DEVICES.of_mut(net_ns_id);
        let mut devices = devices.lock();
        let list = devices.entry(TcbString::from(name)).or_default();
        if let Some(known) = list.iter_mut().find(|known| known.addr == *addr) {
            known.users += 1;
            return Ok(());
        }
        list.push(new);
        HELD.fetch_add(1, Ordering::AcqRel);
    }
    // NETDEV_UNREGISTER, which takes them away, comes after the device has left the
    // registry.
    if !conf::is_registered(net_ns_id, name) {
        remove_device(net_ns_id, name);
        return Err(ENODEV as i32);
    }
    if is_asked(name) {
        mcast::solicited(net_ns_id, name, addr, true);
    }
    tell(net_ns_id, name, Change::New, &new);
    Ok(())
}

/// `__ipv6_dev_ac_dec`: one fewer does. ENOENT where the device does not have it.
pub(crate) fn leave(net_ns_id: u64, name: &str, addr: &[u8; 16]) -> Result<(), i32> {
    let gone = {
        let devices = DEVICES.of(net_ns_id);
        let mut devices = devices.lock();
        let list = devices.get_mut(name).ok_or(ENOENT as i32)?;
        let at = list.iter().position(|known| known.addr == *addr);
        let at = at.ok_or(ENOENT as i32)?;
        let known = &mut list.as_mut_slice()[at];
        known.users = known.users.saturating_sub(1);
        if known.users != 0 {
            return Ok(());
        }
        let gone = list.remove(at);
        if list.is_empty() {
            devices.remove(name);
        }
        HELD.fetch_sub(1, Ordering::AcqRel);
        gone
    };
    if is_asked(name) {
        mcast::solicited(net_ns_id, name, addr, false);
    }
    tell(net_ns_id, name, Change::Gone, &gone);
    Ok(())
}

/// `inet6_ifacaddr_notify`.
fn tell(net_ns_id: u64, name: &str, change: Change, shared: &Shared) {
    if let Some(ifindex) = iface::ifindex_of_in(net_ns_id, name) {
        addr_groups::notify(net_ns_id, Kind::Anycast, change, &entry(ifindex, shared));
    }
}

/// `ipv6_ac_destroy_dev`: the device is gone, or has no IPv6 any more. Its groups go
/// with it.
pub(super) fn remove_device(net_ns_id: u64, name: &str) {
    let gone = DEVICES.of(net_ns_id).lock().remove(name);
    HELD.fetch_sub(gone.map_or(0, |list| list.len()), Ordering::AcqRel);
}

pub(super) fn remove_namespace(net_ns_id: u64) {
    let gone = core::mem::take(&mut *DEVICES.of(net_ns_id).lock());
    DEVICES.remove(net_ns_id);
    HELD.fetch_sub(gone.values().map(|list| list.len()).sum(), Ordering::AcqRel);
}

/// Whether any device of any namespace has one.
pub fn is_any_held() -> bool {
    HELD.load(Ordering::Acquire) != 0
}

/// `ipv6_chk_acast_addr`: whether `addr` is an anycast address of the device `name`, or
/// of any of the namespace.
pub(crate) fn is_held(net_ns_id: u64, name: Option<&str>, addr: &[u8; 16]) -> bool {
    if !is_any_held() {
        return false;
    }
    let devices = DEVICES.of(net_ns_id);
    let devices = devices.lock();
    let has = |list: &TcbVec<Shared>| list.iter().any(|known| known.addr == *addr);
    match name {
        Some(name) => devices.get(name).is_some_and(has),
        None => devices.values().any(has),
    }
}

/// `ipv6_chk_acast_addr_src`: whether a packet for `addr` that came in on `name` is for
/// an anycast address of this host. One of the link is only that of its own device.
pub fn is_for(net_ns_id: u64, name: &str, addr: &[u8; 16]) -> bool {
    let of_link = addrs::scope_of(addr) == addrs::AddrScope::LinkLocal;
    is_held(net_ns_id, of_link.then_some(name), addr)
}

/// `ipv6_anycast_destination`: whether more than one host may get what this one sends to
/// `addr`: it is one of its own anycast addresses, or that of the routers of a subnet
/// that it is in.
pub(crate) fn is_shared(net_ns_id: u64, name: &str, addr: &[u8; 16]) -> bool {
    if is_for(net_ns_id, name, addr) {
        return true;
    }
    let of_link = addrs::scope_of(addr) == addrs::AddrScope::LinkLocal;
    let dev = of_link.then_some(name);
    let taken = route::taken_in(net_ns_id, addr, dev, &Flow6::default());
    taken.is_ok_and(|taken| {
        let own = &taken.own;
        own.gateway.is_none() && own.prefix_len < 127 && own.prefix == *addr
    })
}

/// `ipv6_sock_ac_join` before it asks for memory: a socket may ask for `addr`, unless it
/// is a group or an address that this host has for itself.
pub fn may_join(net_ns_id: u64, ifindex: u32, addr: &[u8; 16]) -> Result<(), i32> {
    let name = iface::name_of_in(net_ns_id, ifindex);
    let of_link = matches!(
        addrs::scope_of(addr),
        addrs::AddrScope::LinkLocal | addrs::AddrScope::Host
    );
    let own = if ifindex != 0 && of_link {
        addrs::is_local_on_in(net_ns_id, &name, addr)
    } else {
        addrs::is_local_in(net_ns_id, addr)
    };
    let own = own || addrs::is_loopback_in(net_ns_id, addr);
    if addr[0] == 0xff || own {
        return Err(EINVAL as i32);
    }
    Ok(())
}

/// The rest of it: have the device `ifindex` have `addr`, or with 0 the one that packets
/// for it would leave through. A host takes only addresses of its own subnets, for which
/// no router needs to know of it. Returns the number of the device.
pub fn join_from_socket(net_ns_id: u64, ifindex: u32, addr: &[u8; 16]) -> Result<u32, i32> {
    let name = if ifindex != 0 {
        iface::name_of_in(net_ns_id, ifindex)
    } else {
        match route::lookup_in(net_ns_id, addr, None) {
            NextHop::Direct(iface) | NextHop::Gateway { iface, .. } => iface,
            NextHop::Unreachable if sysctl::all(net_ns_id, Key::Forwarding) == 0 => {
                return Err(EADDRNOTAVAIL as i32);
            }
            // Any will do.
            NextHop::Unreachable => first_up(net_ns_id).ok_or(ENODEV as i32)?,
        }
    };
    let Some(found) = iface::ifindex_of_in(net_ns_id, &name).filter(|_| !name.is_empty()) else {
        return Err(ENODEV as i32);
    };
    if !conf::is_there(net_ns_id, &name) {
        let without = if ifindex != 0 { ENODEV } else { EADDRNOTAVAIL };
        return Err(without as i32);
    }
    // `ipv6_chk_prefix`.
    let in_subnet = addrs::list_iface_in(net_ns_id, &name)
        .iter()
        .any(|own| route::match_prefix(&own.addr, addr, own.prefix_len));
    if !in_subnet && sysctl::device_in(net_ns_id, &name, Key::Forwarding) == 0 {
        return Err(EADDRNOTAVAIL as i32);
    }
    join(net_ns_id, &name, addr)?;
    Ok(found)
}

/// `dev_get_by_flags_rcu`: the first device that is up, but for `lo`.
fn first_up(net_ns_id: u64) -> Option<String> {
    let devices = iface::snapshot_all_in(net_ns_id).into_iter();
    let mut up = devices.filter(|dev| dev.link_up && dev.name != "lo");
    up.next().map(|dev| dev.name)
}

/// `ipv6_dev_ac_dec` for a socket that has joined `addr` on the device `ifindex`, which
/// may be gone.
pub fn leave_from_socket(net_ns_id: u64, ifindex: u32, addr: &[u8; 16]) {
    let _ = leave(net_ns_id, &iface::name_of_in(net_ns_id, ifindex), addr);
}

/// The anycast addresses of the device `name`, the last one first (`idev->ac_list`), each
/// with how many want it.
pub(crate) fn shown(net_ns_id: u64, name: &str, ifindex: u32) -> Vec<(addr_groups::Entry, u32)> {
    let devices = DEVICES.of(net_ns_id);
    let devices = devices.lock();
    let list = devices.get(name).map_or(&[][..], |list| list.as_slice());
    list.iter()
        .rev()
        .map(|shared| (entry(ifindex, shared), shared.users))
        .collect()
}

/// `ac6_seq_show`: `/proc/net/anycast6` of namespace `net_ns_id`.
pub fn render(net_ns_id: u64) -> String {
    let mut out = String::new();
    for (ifindex, name, ifname) in mcast::devices(net_ns_id) {
        for (entry, users) in shown(net_ns_id, &name, ifindex) {
            let _ = writeln!(
                out,
                "{ifindex:<4} {ifname:<15} {} {users:>5}",
                mcast::Pi6(&entry.addr),
            );
        }
    }
    out
}
