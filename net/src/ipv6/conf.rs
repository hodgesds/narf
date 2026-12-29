// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! IPv6 on a device (`struct inet6_dev`, `addrconf_notify`, net/ipv6/addrconf.c of
//! v7.4), and what a write to `net.ipv6.conf.*` does beside the value
//! (`addrconf_sysctl_*`). The values are `narf_lib::sysctl::ipv6`'s.

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_lib::sysctl::ipv6::{self as sysctl, Key, Target};
use narf_lib::sysctl::neigh6::{self, Var};
use narf_lib::tcb_arena::TcbString;
use narf_lib::tcb_map::TcbChunks;
use narf_scheduler::narf_time::monotonic_ns;

use super::{addrs, anycast, ifid, mcast};
use crate::iface::{self, NetIfaceSnapshot};
use crate::netdev_notifier as nn;
use crate::netlink_route::inet6_link;
use crate::netlink_route::netconf::{self, Changed};
use crate::per_net::PerNet;
use crate::tcb_map::TcbMap;

const EINVAL: i32 = narf_lib::errno::EINVAL as i32;
const EACCES: i32 = narf_lib::errno::EACCES as i32;
const ENOENT: i32 = narf_lib::errno::ENOENT as i32;

/// `IPV6_MIN_MTU`: a device that carries less has no IPv6.
const IPV6_MIN_MTU: u32 = 1280;

/// A router solicitation was sent since the device is up.
const IF_RS_SENT: u32 = 0x10;
/// A router advertisement came after that.
const IF_RA_RCVD: u32 = 0x20;
/// What the last advertisement said: addresses, or other things, are DHCPv6's.
const IF_RA_MANAGED: u32 = 0x40;
const IF_RA_OTHERCONF: u32 = 0x80;
/// The device is up, and has had carrier since.
const IF_READY: u32 = 0x8000_0000;

/// `struct inet6_dev`: the state of IPv6 on a device.
#[derive(Clone, Debug)]
pub(crate) struct Idev {
    /// `IF_*`.
    pub(crate) flags: u32,
    /// The identifier that its automatic addresses have, all 0 for none.
    pub(crate) token: [u8; 16],
    /// The MTU that a router advertised, 0 for none.
    pub(crate) ra_mtu: u32,
    /// When the state last changed (`idev->tstamp`).
    pub(crate) tstamp_ns: u64,
    /// How much earlier than `temp_prefered_lft` says its temporary addresses are
    /// deprecated (`desync_factor`), `u32::MAX` until it makes the first.
    pub(crate) desync_s: u32,
    /// Router solicitations sent since the first (`rs_probes`), how long to wait after
    /// the last (`rs_interval`), and when the next one is due, `u64::MAX` for none.
    rs_probes: i32,
    rs_interval_ns: u64,
    rs_next_ns: u64,
    /// Another node has the link-local address that the hardware address makes, and
    /// `accept_dad` is above 1: IPv6 is to end on the device.
    failed: bool,
}

impl Default for Idev {
    fn default() -> Self {
        Self {
            flags: 0,
            token: [0; 16],
            ra_mtu: 0,
            tstamp_ns: 0,
            desync_s: u32::MAX,
            rs_probes: 0,
            rs_interval_ns: 0,
            rs_next_ns: u64::MAX,
            failed: false,
        }
    }
}

/// By the kernel's own name of the device. No other lock is taken while one of these is
/// held.
static IDEVS: PerNet<TcbMap<TcbString, Idev>> = PerNet::new(TcbMap::new());

/// What IPv6 keeps for a namespace from its start: its settings and counters, and those
/// of its `lo`.
pub(crate) const NAMESPACE_MEMORY: usize = sysctl::NAMESPACE_MEMORY + 2 * super::mib::MIB_MEMORY;
/// What it keeps for a device.
pub(crate) const DEVICE_MEMORY: usize =
    size_of::<Idev>() + sysctl::DEVICE_MEMORY + super::mib::MIB_MEMORY + mcast::DEVICE_MEMORY;

/// Whether a device may have an `mtu` below its own (`net.ipv6.conf.<dev>.mtu`).
static MTU_LIMITED: AtomicBool = AtomicBool::new(false);

/// `ip6_mtu` for a route out of `dev`: `idev->cnf.mtu6`, which a router or an
/// administrator may have made smaller than the MTU of the device.
pub fn mtu(dev: &NetIfaceSnapshot) -> u32 {
    if !MTU_LIMITED.load(Ordering::Relaxed) {
        return dev.mtu;
    }
    let limit = sysctl::device_in(dev.net_ns_id, &dev.name, Key::Mtu);
    u32::try_from(limit).map_or(dev.mtu, |limit| limit.max(IPV6_MIN_MTU).min(dev.mtu))
}

/// `ip6_dst_hoplimit`: what packets out of the device start with.
pub(crate) fn hop_limit(net_ns_id: u64, name: &str) -> u8 {
    sysctl::hop_limit(net_ns_id, name)
}

/// Set `mtu6` of the device.
fn limit_mtu(net_ns_id: u64, name: &str, mtu: i32) {
    sysctl::set_device_in(net_ns_id, name, Key::Mtu, mtu);
    MTU_LIMITED.store(true, Ordering::Relaxed);
    iface::mtu_changed();
    super::route::cache_flush(net_ns_id);
}

/// `ndisc_router_discovery`: the device has heard a router, whose M and O flags are the
/// upper two bits of `flags`. Returns whether they are others than before.
pub(super) fn heard_router(net_ns_id: u64, name: &str, flags: u8) -> bool {
    let mut says = 0;
    if flags & 0x80 != 0 {
        says |= IF_RA_MANAGED;
    }
    if flags & 0x40 != 0 {
        says |= IF_RA_OTHERCONF;
    }
    with(net_ns_id, name, |state| {
        let old = state.flags & (IF_RA_MANAGED | IF_RA_OTHERCONF);
        state.flags = (state.flags & !(IF_RA_MANAGED | IF_RA_OTHERCONF)) | says;
        if state.flags & IF_RS_SENT != 0 {
            state.flags |= IF_RA_RCVD;
        }
        old != says
    })
}

/// The Reachable Time and the Retrans Timer of an advertisement in milliseconds, 0 for
/// none. Returns whether it had one that is to be told of.
pub(super) fn set_neighbour_times(
    net_ns_id: u64,
    name: &str,
    reachable_ms: u32,
    retrans_ms: u32,
) -> bool {
    let ms = |ms: u32, least: i32| {
        let said = i32::try_from(ms).unwrap_or(i32::MAX);
        (said != 0).then(|| said.max(least))
    };
    let known = neigh6::get(net_ns_id, name, Var::BaseReachableTime);
    let reachable_ms = ms(reachable_ms, 100).filter(|ms| *ms != known);
    let retrans_ms = ms(retrans_ms, 10);
    if let Some(ms) = retrans_ms {
        neigh6::set(net_ns_id, name, Var::RetransTime, ms);
    }
    if let Some(ms) = reachable_ms {
        neigh6::set(net_ns_id, name, Var::BaseReachableTime, ms);
        neigh6::set(net_ns_id, name, Var::GcStaleTime, ms.saturating_mul(3));
    }
    let changed = reachable_ms.is_some() || retrans_ms.is_some();
    if changed {
        with(net_ns_id, name, |state| state.tstamp_ns = monotonic_ns());
    }
    changed
}

/// `ndisc_ifinfo_sysctl_change`: a file has changed the times of the neighbours of the
/// device `name`.
fn neighbour_times_changed(net_ns_id: u64, name: &str) {
    with(net_ns_id, name, |state| state.tstamp_ns = monotonic_ns());
    inet6_link::notify(net_ns_id, name);
}

/// `ipv6_create_tempaddr`: `desync_factor`, a random time below `max_desync_factor` and
/// `room_ns`, so that not every host changes its addresses at once.
pub(super) fn desync_ns(net_ns_id: u64, name: &str, room_ns: u64) -> u64 {
    let max = sysctl::device_in(net_ns_id, name, Key::MaxDesyncFactor);
    let max = u64::try_from(max).unwrap_or(0).min(room_ns / 1_000_000_000);
    let random = u32::try_from(addrs::random_below(max)).unwrap_or(0);
    let desync_s = with(net_ns_id, name, |state| {
        if u64::from(state.desync_s) > max {
            state.desync_s = random;
        }
        state.desync_s
    });
    u64::from(desync_s) * 1_000_000_000
}

/// The MTU that a router advertised: the device sends no longer packets, if it is one
/// that it can have, and neither do the routes through it. Returns whether it is another
/// than before.
pub(super) fn set_router_mtu(net_ns_id: u64, name: &str, router: [u8; 16], mtu: u32) -> bool {
    let link = iface::lookup_in(net_ns_id, name).map_or(0, |dev| dev.mtu);
    let limit = i32::try_from(mtu).unwrap_or(i32::MAX);
    if (IPV6_MIN_MTU..=link).contains(&mtu) && sysctl::device_in(net_ns_id, name, Key::Mtu) != limit
    {
        limit_mtu(net_ns_id, name, limit);
        super::route::mtu::router_said(net_ns_id, name, router, mtu);
        super::route::mtu::device_changed(net_ns_id, name, mtu, mtu);
    }
    with(net_ns_id, name, |state| {
        core::mem::replace(&mut state.ra_mtu, mtu) != mtu
    })
}

/// The state of the device `name`, as it starts for one that nothing has happened to.
pub(crate) fn get(net_ns_id: u64, name: &str) -> Idev {
    let devices = IDEVS.of(net_ns_id);
    let devices = devices.lock();
    devices.get(name).cloned().unwrap_or_default()
}

/// Change the state of the device `name`. That of one which is not registered is not
/// kept: a packet that is on its way while its device or namespace goes leaves nothing
/// behind.
fn with<R>(net_ns_id: u64, name: &str, change: impl FnOnce(&mut Idev) -> R) -> R {
    {
        let devices = IDEVS.of(net_ns_id);
        let mut devices = devices.lock();
        if let Some(dev) = devices.get_mut(name) {
            return change(dev);
        }
    }
    if !is_registered(net_ns_id, name) {
        return change(&mut Idev::default());
    }
    let result = {
        let devices = IDEVS.of_mut(net_ns_id);
        let mut devices = devices.lock();
        change(devices.entry(TcbString::from(name)).or_default())
    };
    // NETDEV_UNREGISTER, which takes the state away, comes after the device has left
    // the registry.
    if !is_registered(net_ns_id, name) {
        IDEVS.of(net_ns_id).lock().remove(name);
    }
    result
}

/// Whether namespace `net_ns_id` has the device `name`.
pub(super) fn is_registered(net_ns_id: u64, name: &str) -> bool {
    iface::mac_in(net_ns_id, name).is_some()
}

pub(super) fn has_room(dev: &NetIfaceSnapshot) -> bool {
    dev.mtu >= IPV6_MIN_MTU || dev.name == "lo"
}

/// `__in6_dev_get`: whether the device `name` has IPv6.
pub(crate) fn is_there(net_ns_id: u64, name: &str) -> bool {
    iface::lookup_in(net_ns_id, name).is_some_and(|dev| has_room(&dev))
}

/// `addrconf_add_dev`: whether the device may be given an address. One that is not
/// registered has nobody to refuse it.
pub(crate) fn may_have_addresses(net_ns_id: u64, name: &str) -> Result<(), i32> {
    if iface::lookup_in(net_ns_id, name).is_some_and(|dev| !has_room(&dev)) {
        return Err(EINVAL);
    }
    if is_disabled(net_ns_id, name) {
        return Err(EACCES);
    }
    Ok(())
}

/// `idev->cnf.disable_ipv6`: the device, `lo` too, may be given neither an address
/// (`ipv6_add_addr`) nor a route (`fib6_nh_init`).
pub(crate) fn is_disabled(net_ns_id: u64, name: &str) -> bool {
    sysctl::device_in(net_ns_id, name, Key::DisableIpv6) != 0
}

/// Whether there was ever a device whose MTU is too small for IPv6: a packet looks for
/// that of its device only then.
static ANY_SMALL: AtomicBool = AtomicBool::new(false);

/// `ip6_rcv_core`, `ip6_output`: the device takes and sends no IPv6 packets, since IPv6 is
/// disabled on it, or it has none.
pub(crate) fn drops_all(net_ns_id: u64, name: &str) -> bool {
    let has_none = || iface::lookup_in(net_ns_id, name).is_some_and(|dev| !has_room(&dev));
    is_disabled(net_ns_id, name) || (ANY_SMALL.load(Ordering::Acquire) && has_none())
}

pub(crate) fn remove_namespace(net_ns_id: u64) {
    IDEVS.remove(net_ns_id);
    anycast::remove_namespace(net_ns_id);
    mcast::remove_namespace(net_ns_id);
    super::mib::remove_namespace(net_ns_id);
    super::dst_gc::remove_namespace(net_ns_id);
    super::icmp_limit::remove_namespace(net_ns_id);
    super::seg6::remove_namespace(net_ns_id);
    super::ioam6::remove_namespace(net_ns_id);
    super::flowlabel::remove_namespace(net_ns_id);
}

/// `addrconf_init`: from now on writes to the files and what happens to devices come
/// here.
pub fn init() {
    sysctl::install_writer(write);
    narf_lib::sysctl::ipv6_net::install_flusher(super::dst_gc::flush);
    neigh6::install_notifier(neighbour_times_changed);
    let _ = nn::register_netdevice_notifier(&NOTIFIER);
}

static NOTIFIER: nn::NotifierBlock = nn::NotifierBlock {
    notifier_call: netdevice_event,
    // `ipv6_dev_notf`.
    priority: 0,
};

/// `addrconf_notify`. A device that changes its namespace is one that goes and one
/// that comes. When it is set up or down, [`super::addrs`] has been told before.
fn netdevice_event(event: u32, info: &nn::NetdevNotifierInfo<'_>) -> i32 {
    let dev = info.dev;
    let (net_ns_id, name) = (dev.net_ns_id, dev.name.as_str());
    match event {
        nn::NETDEV_REGISTER => device_came(dev),
        nn::NETDEV_UP => {
            came_up(dev);
            tell_link(net_ns_id, name);
        }
        nn::NETDEV_CHANGEADDR => {
            super::ndp::forget_neighbours(net_ns_id, name, true);
            tell_link(net_ns_id, name);
        }
        nn::NETDEV_CHANGE => {
            // `neigh_carrier_down`.
            if dev.no_carrier()
                && sysctl::all(net_ns_id, Key::NdiscEvictNocarrier) != 0
                && sysctl::device_in(net_ns_id, name, Key::NdiscEvictNocarrier) != 0
            {
                super::ndp::forget_neighbours(net_ns_id, name, false);
            }
            if get(net_ns_id, name).flags & IF_READY == 0 {
                came_up(dev);
            } else {
                // It may be on another link now, whose switches do not know its groups.
                if !is_slave(name) && may_send(dev) {
                    mcast::up(net_ns_id, name);
                }
                addrs::dad_run(net_ns_id, name);
            }
        }
        // `ipv6_mc_netdev_event`.
        nn::NETDEV_RESEND_IGMP => mcast::resend(net_ns_id, name),
        nn::NETDEV_CHANGEMTU => mtu_changed(dev, info.old_mtu),
        // `addrconf_sysctl_unregister`, `addrconf_sysctl_register`.
        nn::NETDEV_CHANGENAME if has_room(dev) => {
            netconf::notify_gone(net_ns_id, dev.ifindex);
            let place = netconf::Place::Device(name);
            netconf::notify(net_ns_id, place, Changed::Everything);
        }
        nn::NETDEV_UNREGISTER => {
            anycast::remove_device(net_ns_id, name);
            mcast::remove_device(net_ns_id, name);
            addrs::remove_interface(name);
            forget(dev);
            if has_room(dev) {
                netconf::notify_gone(net_ns_id, dev.ifindex);
            }
        }
        _ => return nn::NOTIFY_DONE,
    }
    nn::NOTIFY_OK
}

/// What IPv6 keeps for the device ends (`in6_dev_put`, `snmp6_unregister_dev`).
fn forget(dev: &NetIfaceSnapshot) {
    IDEVS.of(dev.net_ns_id).lock().remove(dev.name.as_str());
    super::mib::remove_device(dev.net_ns_id, &dev.name);
}

/// `addrconf_notify` for NETDEV_REGISTER.
fn device_came(dev: &NetIfaceSnapshot) {
    // One whose driver registers it up.
    if device_added(dev) && dev.link_up {
        came_up(dev);
    }
}

/// `ipv6_add_dev`: the device is a new one of its namespace. It is down, or its start
/// follows ([`came_up`]). False for one whose MTU is too small, which has no IPv6.
#[inline(never)]
pub(crate) fn device_added(dev: &NetIfaceSnapshot) -> bool {
    let (net_ns_id, name) = (dev.net_ns_id, dev.name.as_str());
    if !has_room(dev) {
        ANY_SMALL.store(true, Ordering::Release);
        iface::family_event(name, true, false);
        return false;
    }
    let mtu = i32::try_from(dev.mtu).unwrap_or(i32::MAX);
    sysctl::set_device_in(net_ns_id, name, Key::Mtu, mtu);
    // `IFF_NOARP`, `ARPHRD_NONE`.
    if addrs::asks_nobody(name) {
        sysctl::set_device_in(net_ns_id, name, Key::AcceptDad, -1);
    }
    if ifid::has_no_address(name) {
        sysctl::set_device_in(net_ns_id, name, Key::UseTempaddr, -1);
    }
    mcast::came(net_ns_id, name);
    netconf::notify(net_ns_id, netconf::Place::Device(name), Changed::Everything);
    true
}

/// `ndisc_netdev_event`: the device is up or has another hardware address, which its
/// neighbours are told of where `ndisc_notify` asks for that.
fn tell_link(net_ns_id: u64, name: &str) {
    if sysctl::is_on(net_ns_id, name, Key::NdiscNotify) {
        crate::ipv6_stack::send_unsolicited_na_in(net_ns_id, name);
    }
}

/// `IFF_NO_ADDRCONF`: the bond has the addresses of its slaves.
fn is_slave(name: &str) -> bool {
    crate::bonding::bond_of_slave(name).is_some()
}

/// `addrconf_link_ready`: the device is up and has carrier, and IPv6 is not disabled on
/// it.
fn may_send(dev: &NetIfaceSnapshot) -> bool {
    dev.link_up && !dev.no_carrier() && !is_disabled(dev.net_ns_id, &dev.name)
}

/// `addrconf_notify` for a device that is up now, or has carrier: it takes the addresses
/// that it makes itself, and duplicate address detection starts for those that wait
/// for it.
#[inline(never)]
fn came_up(dev: &NetIfaceSnapshot) {
    let (net_ns_id, name) = (dev.net_ns_id, dev.name.as_str());
    if is_slave(name) || !has_room(dev) || !may_send(dev) {
        return;
    }
    with(net_ns_id, name, |state| {
        state.flags |= IF_READY;
        state.tstamp_ns = monotonic_ns();
    });
    mcast::up(net_ns_id, name);
    make_addresses(dev);
    addrs::dad_run(net_ns_id, name);
    // It may have changed while the device was down.
    take_mtu(dev);
    inet6_link::notify(net_ns_id, name);
}

/// `addrconf_ifdown` for the state of the device: it is down, or IPv6 is over on it.
pub(super) fn went_down(net_ns_id: u64, name: &str) {
    let devices = IDEVS.of(net_ns_id);
    let mut devices = devices.lock();
    if let Some(state) = devices.get_mut(name) {
        state.flags &= !(IF_RS_SENT | IF_RA_RCVD | IF_READY);
        state.ra_mtu = 0;
        state.rs_next_ns = u64::MAX;
        state.tstamp_ns = monotonic_ns();
    }
}

/// `idev->cnf.mtu6` is the MTU of the device, and the routes through it go by that.
fn take_mtu(dev: &NetIfaceSnapshot) {
    let (net_ns_id, name) = (dev.net_ns_id, dev.name.as_str());
    let before = sysctl::device_in(net_ns_id, name, Key::Mtu);
    let mtu = i32::try_from(dev.mtu).unwrap_or(i32::MAX);
    if before != mtu {
        let before = u32::try_from(before).unwrap_or(0);
        super::route::mtu::device_changed(net_ns_id, name, dev.mtu, before);
    }
    sysctl::set_device_in(net_ns_id, name, Key::Mtu, mtu);
    if before != mtu {
        super::route::cache_flush(net_ns_id);
    }
}

/// `addrconf_notify` for NETDEV_CHANGEMTU: IPv6 is over on a device whose MTU is too
/// small for it, and starts anew where that was so before.
fn mtu_changed(dev: &NetIfaceSnapshot, old: Option<u32>) {
    let (net_ns_id, name) = (dev.net_ns_id, dev.name.as_str());
    let had_room = dev.name == "lo" || old.is_none_or(|old| old >= IPV6_MIN_MTU);
    if !has_room(dev) {
        ANY_SMALL.store(true, Ordering::Release);
        if had_room {
            addrs::device_down(net_ns_id, name);
            addrs::flush(net_ns_id, name);
            anycast::remove_device(net_ns_id, name);
            mcast::remove_device(net_ns_id, name);
            forget(dev);
            iface::family_event(name, true, false);
            netconf::notify_gone(net_ns_id, dev.ifindex);
        }
        return;
    }
    if !had_room {
        // Packets that were dropped have been counted.
        forget(dev);
        iface::family_event(name, true, true);
        device_came(dev);
        return;
    }
    take_mtu(dev);
}

/// `addrconf_init_auto_addrs`, `addrconf_dev_config`: the link-local address of the
/// device as `addr_gen_mode` has it.
#[inline(never)]
fn make_addresses(dev: &NetIfaceSnapshot) {
    let (net_ns_id, name) = (dev.net_ns_id, dev.name.as_str());
    // The types that `addrconf_dev_config` knows: Ethernet, ARCnet, IEEE 1394,
    // InfiniBand, `TUNNEL`, `TUNNEL6`, FDDI, `IP6GRE`, 6LoWPAN and those without
    // an address.
    const RAWIP: u16 = 519;
    let known = matches!(
        dev.hatype(),
        crate::raw_sock::ARPHRD_ETHER
            | 7
            | 24
            | 32
            | RAWIP
            | 768
            | 769
            | 774
            | 823
            | 825
            | crate::iface::ARPHRD_NONE
    );
    if dev.name == "lo" || !known {
        return;
    }
    let mode = sysctl::device_in(net_ns_id, name, Key::AddrGenMode);
    // `wg_open` turns it off, and a device without an address of its own to make one
    // from takes a random one.
    let mode = if crate::wireguard::device::noarp_ha(name).is_some() {
        sysctl::GEN_MODE_NONE
    } else if mode == sysctl::GEN_MODE_EUI64 && ifid::has_no_address(name) {
        sysctl::GEN_MODE_RANDOM
    } else {
        mode
    };
    sysctl::set_device_in(net_ns_id, name, Key::AddrGenMode, mode);
    let mut addr = [0u8; 16];
    addr[..2].copy_from_slice(&[0xfe, 0x80]);
    // `addrconf_addr_gen`.
    match mode {
        _ if is_slave(name) => {}
        sysctl::GEN_MODE_EUI64 if dev.mac != [0; 6] => {
            addr[8..].copy_from_slice(&addrs::ifid_eui48(name, dev.mac));
            addrs::add_link_local(net_ns_id, name, addr, 0);
        }
        sysctl::GEN_MODE_STABLE_PRIVACY | sysctl::GEN_MODE_RANDOM => {
            if mode == sysctl::GEN_MODE_RANDOM {
                let mut secret = [0u8; 16];
                crate::ip_output::get_random_bytes(&mut secret);
                sysctl::init_random_secret(net_ns_id, name, secret);
            }
            if let Some(addr) = ifid::stable(net_ns_id, name, &addr, 0) {
                addrs::add_link_local(net_ns_id, name, addr, addrs::IFA_F_STABLE_PRIVACY);
            }
        }
        _ => {}
    }
}

/// `check_addr_gen_mode`, `check_stable_privacy`: a stable identifier needs a secret.
pub(crate) fn check_gen_mode(net_ns_id: u64, name: &str, mode: i32) -> Result<(), i32> {
    let has_secret = || {
        sysctl::secret(net_ns_id, Some(name)).is_some() || sysctl::secret(net_ns_id, None).is_some()
    };
    match mode {
        sysctl::GEN_MODE_EUI64 | sysctl::GEN_MODE_NONE | sysctl::GEN_MODE_RANDOM => Ok(()),
        sysctl::GEN_MODE_STABLE_PRIVACY if has_secret() => Ok(()),
        _ => Err(EINVAL),
    }
}

/// `inet6_set_iftoken`: the addresses that the device makes from the prefixes of routers
/// end with the last 8 bytes of `token` from now on, all 0 for as before. An error is
/// what the request is refused with.
pub(crate) fn set_token(net_ns_id: u64, name: &str, token: [u8; 16]) -> Result<(), &'static str> {
    if name == "lo" {
        return Err("ipv6: Device is loopback");
    }
    if addrs::asks_nobody(name) {
        return Err("ipv6: Device does not do neighbour discovery");
    }
    if !sysctl::accept_ra(name) {
        return Err("ipv6: Router advertisement is disabled on device");
    }
    if sysctl::device_in(net_ns_id, name, Key::RtrSolicits) == 0 {
        return Err("ipv6: Router solicitation is disabled on device");
    }
    let mut own = [0u8; 16];
    own[8..].copy_from_slice(&token[8..]);
    let ready = with(net_ns_id, name, |state| {
        state.token = own;
        state.flags & IF_READY != 0
    });
    if token != [0; 16] && ready {
        // Ask for the prefixes now, for their addresses.
        solicit(net_ns_id, name);
    }
    addrs::drop_tokenized(net_ns_id, name);
    inet6_link::notify(net_ns_id, name);
    Ok(())
}

/// `n` times a random factor between `low` and `high` thousandths.
fn about(n: u64, low: u64, high: u64) -> u64 {
    let factor = low * 1000 + addrs::random_below((high - low) * 1000 + 1);
    u64::try_from(u128::from(n) * u128::from(factor) / 1_000_000).unwrap_or(u64::MAX)
}

/// A key that is a time in seconds.
fn seconds(net_ns_id: u64, name: &str, key: Key) -> u64 {
    let s = sysctl::device_in(net_ns_id, name, key);
    u64::try_from(s).unwrap_or(0) * 1_000_000_000
}

/// `addrconf_dad_completed` for the first link-local address of the device: it reports
/// its groups, and asks for routers until one answers, less and less often (RFC 7559), as
/// `router_solicitations` and its like say.
pub(super) fn solicit_routers(net_ns_id: u64, name: &str) {
    mcast::first_address(net_ns_id, name);
    if name != "lo"
        && sysctl::accept_ra(name)
        && sysctl::device_in(net_ns_id, name, Key::RtrSolicits) != 0
    {
        solicit(net_ns_id, name);
    }
}

/// `ndisc_send_rs` from a link-local address of the device that is in use, for the first
/// time.
fn solicit(net_ns_id: u64, name: &str) {
    let Some(source) = addrs::link_local_of(net_ns_id, name) else {
        return;
    };
    crate::ipv6_stack::send_router_solicitation(net_ns_id, name, source);
    // `rfc3315_s14_backoff_init`.
    let interval = about(seconds(net_ns_id, name, Key::RtrSolicitInterval), 900, 1100);
    let next = monotonic_ns().saturating_add(interval);
    with(net_ns_id, name, |state| {
        state.flags |= IF_RS_SENT;
        state.rs_probes = 1;
        state.rs_interval_ns = interval;
        state.rs_next_ns = next;
    });
    super::timer::arm_at(next);
}

/// `addrconf_rs_timer`: the next router solicitation of the device is due.
fn solicit_again(net_ns_id: u64, name: &str, now_ns: u64) {
    let limit = sysctl::device_in(net_ns_id, name, Key::RtrSolicits);
    let state = get(net_ns_id, name);
    let wanted = state.flags & (IF_READY | IF_RA_RCVD) == IF_READY
        && sysctl::accept_ra(name)
        && (limit < 0 || state.rs_probes < limit);
    let source = addrs::link_local_of(net_ns_id, name).filter(|_| wanted);
    let Some(source) = source else {
        return;
    };
    crate::ipv6_stack::send_router_solicitation(net_ns_id, name, source);
    let probes = state.rs_probes.saturating_add(1);
    // `rfc3315_s14_backoff_update`.
    let longest = seconds(net_ns_id, name, Key::RtrSolicitMaxInterval);
    let mut interval = about(state.rs_interval_ns, 1900, 2100);
    if interval > longest {
        interval = about(longest, 900, 1100);
    }
    // The wait after the last one is shorter.
    let wait = if probes == limit {
        seconds(net_ns_id, name, Key::RtrSolicitDelay)
    } else {
        interval
    };
    with(net_ns_id, name, |state| {
        state.rs_probes = probes;
        state.rs_interval_ns = interval;
        state.rs_next_ns = now_ns.saturating_add(wait.max(1));
    });
}

/// `addrconf_dad_work` for a duplicate: IPv6 ends on a device whose hardware address
/// another node has too, where `accept_dad` is above 1.
pub(super) fn address_failed(net_ns_id: u64, name: &str, addr: &[u8; 16]) {
    if sysctl::either(net_ns_id, name, Key::AcceptDad) <= 1 || is_disabled(net_ns_id, name) {
        return;
    }
    let mac = iface::lookup_in(net_ns_id, name).map_or([0; 6], |dev| dev.mac);
    let own = addrs::ifid_eui48(name, mac);
    if addr[..8] != [0xfe, 0x80, 0, 0, 0, 0, 0, 0] || addr[8..] != own {
        return;
    }
    // Not in the middle of a received packet.
    with(net_ns_id, name, |state| state.failed = true);
    super::timer::arm_at(0);
}

/// How long the end of IPv6 on a device waits for whoever has the RTNL lock.
const RTNL_RETRY_NS: u64 = 10_000_000;

/// The work of the devices that is due: returns when the next is.
pub(crate) fn timer_pass(now_ns: u64) -> Option<u64> {
    let mut due = TcbChunks::new();
    IDEVS.for_each(|devices| {
        for (name, state) in devices.iter_mut() {
            let failed = core::mem::take(&mut state.failed);
            if failed || state.rs_next_ns <= now_ns {
                state.rs_next_ns = u64::MAX;
                due.push((String::from(name.as_str()), failed));
            }
        }
    });
    for (name, failed) in &due {
        // Only `lo` is the name of more than one device, and it asks for no routers.
        let net_ns_id = addrs::iface_namespace(name);
        if *failed {
            // `addrconf_dad_work` waits for it in a work of its own. This one has the
            // neighbours of every device to ask as well.
            let Some(_rtnl) = crate::rtnl::rtnl_trylock() else {
                with(net_ns_id, name, |state| state.failed = true);
                super::timer::arm_at(now_ns.saturating_add(RTNL_RETRY_NS));
                continue;
            };
            narf_console::klog!("{}: IPv6 being disabled!", iface::ifname_of(name));
            sysctl::set_device_in(net_ns_id, name, Key::DisableIpv6, 1);
            addrs::device_down(net_ns_id, name);
        } else {
            solicit_again(net_ns_id, name, now_ns);
        }
    }
    let mut next = u64::MAX;
    IDEVS.for_each(|devices| {
        for state in devices.values() {
            next = next.min(state.rs_next_ns);
        }
    });
    (next != u64::MAX).then_some(next)
}

/// Set `key` of `target` to `v` in namespace `net_ns_id` as a write to the file does.
pub fn write(net_ns_id: u64, target: Target<'_>, key: Key, v: i32) -> Result<(), i32> {
    // `rtnl_net_trylock`, `restart_syscall`.
    let _rtnl = crate::rtnl::rtnl_lock();
    // The device may have gone, or moved to another namespace, until now.
    if matches!(target, Target::Device(iface) if !sysctl::has_device(net_ns_id, iface)) {
        return Err(ENOENT);
    }
    if let (Key::Mtu, Target::Device(iface)) = (key, target) {
        // `addrconf_sysctl_mtu`.
        let mtu = crate::iface::lookup_in(net_ns_id, iface).map_or(65_536, |dev| dev.mtu);
        if i64::from(v) > i64::from(mtu) {
            return Err(EINVAL);
        }
        limit_mtu(net_ns_id, iface, v);
        return Ok(());
    }
    match key {
        Key::Forwarding => set_forwarding(net_ns_id, target, v),
        Key::DisableIpv6 => set_disabled(net_ns_id, target, v),
        Key::AddrGenMode => set_gen_mode(net_ns_id, target, v)?,
        Key::IgnoreRoutesWithLinkdown => {
            set_told(net_ns_id, target, key, Changed::IgnoreLinkdown, v);
        }
        Key::ForceForwarding => set_force_forwarding(net_ns_id, target, v),
        Key::DisablePolicy => set_disable_policy(net_ns_id, target, v),
        Key::ProxyNdp => set_proxy_ndp(net_ns_id, target, v),
        _ => sysctl::store(net_ns_id, target, key, v),
    }
    Ok(())
}

/// Where a program that listens to `RTNLGRP_IPV6_NETCONF` is told of a change.
fn place(target: Target<'_>) -> netconf::Place<'_> {
    match target {
        Target::All => netconf::Place::All,
        Target::Default => netconf::Place::Default,
        Target::Device(iface) => netconf::Place::Device(iface),
    }
}

/// `addrconf_fixup_linkdown`: a setting that is told of, and that every device takes from
/// `conf.all`. Returns the devices that it changed for.
fn set_told(net_ns_id: u64, target: Target<'_>, key: Key, what: Changed, v: i32) -> Vec<String> {
    let differs = |old: i32| (old != 0) != (v != 0);
    match target {
        Target::All => {
            let default = differs(sysctl::default_value(net_ns_id, key));
            let all = differs(sysctl::all(net_ns_id, key));
            let devices = sysctl::set_all(net_ns_id, key, v);
            if default {
                netconf::notify(net_ns_id, netconf::Place::Default, what);
            }
            for iface in &devices {
                netconf::notify(net_ns_id, netconf::Place::Device(iface), what);
            }
            if all {
                netconf::notify(net_ns_id, netconf::Place::All, what);
            }
            devices
        }
        Target::Default => {
            let changed = differs(sysctl::default_value(net_ns_id, key));
            sysctl::set_default(net_ns_id, key, v);
            if changed {
                netconf::notify(net_ns_id, place(target), what);
            }
            Vec::new()
        }
        Target::Device(iface) => {
            if !differs(sysctl::set_device_in(net_ns_id, iface, key, v)) {
                return Vec::new();
            }
            netconf::notify(net_ns_id, place(target), what);
            alloc::vec![String::from(iface)]
        }
    }
}

/// `addrconf_fixup_forwarding`: a namespace or a device that forwards is a router,
/// which takes its own default routes from nobody (`rt6_purge_dflt_routers`).
fn set_forwarding(net_ns_id: u64, target: Target<'_>, v: i32) {
    // `dev_forward_change`.
    for name in set_told(net_ns_id, target, Key::Forwarding, Changed::Forwarding, v) {
        mcast::routers_changed(net_ns_id, &name, v != 0);
        addrs::join_groups(net_ns_id, &name);
    }
    if v != 0 && target != Target::Default {
        super::ndp::purge_default_routers(net_ns_id);
    }
}

/// `addrconf_sysctl_force_forwarding`: every device takes it from `conf.all`, new ones do
/// not.
fn set_force_forwarding(net_ns_id: u64, target: Target<'_>, v: i32) {
    let what = Changed::ForceForwarding;
    let Target::All = target else {
        set_told(net_ns_id, target, Key::ForceForwarding, what, v);
        return;
    };
    let old = sysctl::all(net_ns_id, Key::ForceForwarding);
    if old == v {
        return;
    }
    let devices = sysctl::set_all(net_ns_id, Key::ForceForwarding, v);
    netconf::notify(net_ns_id, place(target), what);
    for iface in &devices {
        netconf::notify(net_ns_id, netconf::Place::Device(iface), what);
    }
}

/// `addrconf_sysctl_proxy_ndp`.
fn set_proxy_ndp(net_ns_id: u64, target: Target<'_>, v: i32) {
    let old = match target {
        Target::All => sysctl::all(net_ns_id, Key::ProxyNdp),
        Target::Default => sysctl::default_value(net_ns_id, Key::ProxyNdp),
        Target::Device(iface) => sysctl::device_in(net_ns_id, iface, Key::ProxyNdp),
    };
    sysctl::store(net_ns_id, target, Key::ProxyNdp, v);
    if old != v {
        netconf::notify(net_ns_id, place(target), Changed::ProxyNeigh);
    }
}

/// `addrconf_disable_policy`: the addresses that are there follow the value written last,
/// be it for all devices or for their own.
fn set_disable_policy(net_ns_id: u64, target: Target<'_>, v: i32) {
    let (old, iface) = match target {
        Target::All => (sysctl::all(net_ns_id, Key::DisablePolicy), None),
        Target::Default => {
            sysctl::set_default(net_ns_id, Key::DisablePolicy, v);
            return;
        }
        Target::Device(iface) => {
            let old = sysctl::device_in(net_ns_id, iface, Key::DisablePolicy);
            (old, Some(iface))
        }
    };
    if old != v {
        sysctl::store(net_ns_id, target, Key::DisablePolicy, v);
        super::addrs::set_nopolicy(net_ns_id, iface, v != 0);
    }
}

/// `addrconf_disable_ipv6`: a device that IPv6 is disabled on is as one that is down, and
/// is set up again when it is enabled.
fn set_disabled(net_ns_id: u64, target: Target<'_>, v: i32) {
    match target {
        Target::All => {
            for iface in sysctl::set_all(net_ns_id, Key::DisableIpv6, v) {
                disabled_changed(net_ns_id, &iface, v != 0);
            }
        }
        Target::Default => sysctl::set_default(net_ns_id, Key::DisableIpv6, v),
        Target::Device(iface) => {
            let old = sysctl::set_device_in(net_ns_id, iface, Key::DisableIpv6, v);
            if (old != 0) != (v != 0) {
                disabled_changed(net_ns_id, iface, v != 0);
            }
        }
    }
}

/// `dev_disable_change`.
fn disabled_changed(net_ns_id: u64, name: &str, disabled: bool) {
    let Some(dev) = iface::lookup_in(net_ns_id, name) else {
        return;
    };
    if disabled {
        // One that is down may have been given addresses all the same.
        addrs::device_down(net_ns_id, name);
    }
    if !dev.link_up {
        return;
    }
    if !disabled {
        addrs::device_up(net_ns_id, name);
        came_up(&dev);
    }
    if name == "lo" {
        // `init_loopback`.
        addrs::loopback_came_or_went(net_ns_id, !disabled);
    }
}

/// `addrconf_sysctl_addr_gen_mode`: a device whose mode is another now takes a
/// link-local address that is made that way too.
fn set_gen_mode(net_ns_id: u64, target: Target<'_>, v: i32) -> Result<(), i32> {
    let changed = match target {
        Target::All => sysctl::set_all(net_ns_id, Key::AddrGenMode, v),
        Target::Default => {
            sysctl::set_default(net_ns_id, Key::AddrGenMode, v);
            return Ok(());
        }
        Target::Device(iface) => {
            check_gen_mode(net_ns_id, iface, v)?;
            if sysctl::set_device_in(net_ns_id, iface, Key::AddrGenMode, v) == v {
                return Ok(());
            }
            alloc::vec![String::from(iface)]
        }
    };
    for name in &changed {
        let dev = iface::lookup_in(net_ns_id, name);
        if let Some(dev) = dev.filter(|dev| has_room(dev) && !is_disabled(net_ns_id, name)) {
            make_addresses(&dev);
        }
    }
    Ok(())
}
