// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! IPv6 on a device (`struct inet6_dev`, `addrconf_notify`, net/ipv6/addrconf.c of
//! v6.17), and what a write to `net.ipv6.conf.*` does beside the value
//! (`addrconf_sysctl_*`). The values are `narf_lib::sysctl::ipv6`'s.

use alloc::collections::BTreeMap;
use alloc::string::String;

use narf_lib::sysctl::ipv6::{self as sysctl, Key, Target};

use super::{addrs, ifid};
use crate::iface::{self, NetIfaceSnapshot};

use crate::netdev_notifier as nn;
use crate::netlink_route::netconf::{self, Changed};
use crate::per_net::PerNet;

const EINVAL: i32 = narf_lib::errno::EINVAL as i32;
const EACCES: i32 = narf_lib::errno::EACCES as i32;

/// `IPV6_MIN_MTU`: a device that carries less has no IPv6.
const IPV6_MIN_MTU: u32 = 1280;

/// The device is up, and has had carrier since.
const IF_READY: u32 = 0x8000_0000;

/// `struct inet6_dev`: the state of IPv6 on a device.
#[derive(Clone, Debug, Default)]
pub(crate) struct Idev {
    /// `IF_*`.
    pub(crate) flags: u32,
}

/// By the kernel's own name of the device. No other lock is taken while one of these is
/// held.
static IDEVS: PerNet<BTreeMap<String, Idev>> = PerNet::new(BTreeMap::new());

/// The state of the device `name`, as it starts for one that nothing has happened to.
pub(crate) fn get(net_ns_id: u64, name: &str) -> Idev {
    let devices = IDEVS.of(net_ns_id);
    let devices = devices.lock();
    devices.get(name).cloned().unwrap_or_default()
}

/// Change the state of the device `name`.
fn with<R>(net_ns_id: u64, name: &str, change: impl FnOnce(&mut Idev) -> R) -> R {
    let devices = IDEVS.of_mut(net_ns_id);
    let mut devices = devices.lock();
    if let Some(dev) = devices.get_mut(name) {
        return change(dev);
    }
    change(devices.entry(String::from(name)).or_default())
}

fn has_room(dev: &NetIfaceSnapshot) -> bool {
    dev.mtu >= IPV6_MIN_MTU || dev.name == "lo"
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

/// `idev->cnf.disable_ipv6`: the device takes and sends no IPv6 packets.
pub(crate) fn is_disabled(net_ns_id: u64, name: &str) -> bool {
    sysctl::device_in(net_ns_id, name, Key::DisableIpv6) != 0
}

pub(crate) fn remove_namespace(net_ns_id: u64) {
    IDEVS.remove(net_ns_id);
}

/// `addrconf_init`: from now on writes to the files and what happens to devices come
/// here.
pub fn init() {
    sysctl::install_writer(write);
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
        nn::NETDEV_REGISTER => {
            // `ipv6_add_dev`.
            let mtu = i32::try_from(dev.mtu).unwrap_or(i32::MAX);
            sysctl::set_device_in(net_ns_id, name, Key::Mtu, mtu);
            netconf::notify(net_ns_id, netconf::Place::Device(name), Changed::Everything);
            // One whose driver registers it up.
            if dev.link_up {
                came_up(dev);
            }
        }
        nn::NETDEV_UP => came_up(dev),
        nn::NETDEV_CHANGE => {
            if get(net_ns_id, name).flags & IF_READY == 0 {
                came_up(dev);
            } else {
                addrs::dad_run(net_ns_id, name);
            }
        }
        nn::NETDEV_CHANGEMTU => mtu_changed(dev, info.old_mtu),
        nn::NETDEV_UNREGISTER => {
            addrs::remove_interface(name);
            IDEVS.of(net_ns_id).lock().remove(name);
            netconf::notify_gone(net_ns_id, dev.ifindex);
        }
        _ => return nn::NOTIFY_DONE,
    }
    nn::NOTIFY_OK
}

/// `addrconf_notify` for a device that is up now, or has carrier: it takes the addresses
/// that it makes itself, and duplicate address detection starts for those that wait
/// for it.
#[inline(never)]
fn came_up(dev: &NetIfaceSnapshot) {
    let (net_ns_id, name) = (dev.net_ns_id, dev.name.as_str());
    // `IFF_NO_ADDRCONF`: the bond has the addresses of its slaves.
    let slave = crate::bonding::bond_of_slave(name).is_some();
    if !dev.link_up || slave || !has_room(dev) || is_disabled(net_ns_id, name) {
        return;
    }
    // `addrconf_link_ready`.
    if dev.no_carrier() {
        return;
    }
    with(net_ns_id, name, |state| state.flags |= IF_READY);
    make_addresses(dev);
    addrs::dad_run(net_ns_id, name);
    // It may have changed while the device was down.
    let mtu = i32::try_from(dev.mtu).unwrap_or(i32::MAX);
    sysctl::set_device_in(net_ns_id, name, Key::Mtu, mtu);
}

/// `addrconf_ifdown` for the state of the device: it is down, or IPv6 is over on it.
pub(super) fn went_down(net_ns_id: u64, name: &str) {
    let devices = IDEVS.of(net_ns_id);
    if let Some(state) = devices.lock().get_mut(name) {
        state.flags &= !IF_READY;
    }
}

/// `addrconf_notify` for NETDEV_CHANGEMTU: IPv6 is over on a device whose MTU is too
/// small for it, and starts anew where that was so before.
fn mtu_changed(dev: &NetIfaceSnapshot, old: Option<u32>) {
    let (net_ns_id, name) = (dev.net_ns_id, dev.name.as_str());
    if !has_room(dev) {
        addrs::device_down(net_ns_id, name);
        addrs::flush(net_ns_id, name);
        return;
    }
    let mtu = i32::try_from(dev.mtu).unwrap_or(i32::MAX);
    sysctl::set_device_in(net_ns_id, name, Key::Mtu, mtu);
    if old.is_some_and(|old| old < IPV6_MIN_MTU) && dev.link_up {
        came_up(dev);
    }
}

/// `addrconf_init_auto_addrs`, `addrconf_dev_config`: the link-local address of the
/// device as `addr_gen_mode` has it.
#[inline(never)]
fn make_addresses(dev: &NetIfaceSnapshot) {
    let (net_ns_id, name) = (dev.net_ns_id, dev.name.as_str());
    if dev.name == "lo" || dev.hatype() != crate::raw_sock::ARPHRD_ETHER {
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

/// Set `key` of `target` to `v` in namespace `net_ns_id` as a write to the file does.
pub fn write(net_ns_id: u64, target: Target<'_>, key: Key, v: i32) -> Result<(), i32> {
    // `rtnl_net_trylock`, `restart_syscall`.
    let _rtnl = crate::rtnl::rtnl_lock();
    if let (Key::Mtu, Target::Device(iface)) = (key, target) {
        // `addrconf_sysctl_mtu`.
        let mtu = crate::iface::lookup_in(net_ns_id, iface).map_or(65_536, |dev| dev.mtu);
        if i64::from(v) > i64::from(mtu) {
            return Err(EINVAL);
        }
    }
    match key {
        Key::Forwarding => set_forwarding(net_ns_id, target, v),
        Key::DisableIpv6 => set_disabled(net_ns_id, target, v),
        Key::AddrGenMode => set_gen_mode(net_ns_id, target, v)?,
        Key::IgnoreRoutesWithLinkdown => {
            set_told(net_ns_id, target, key, Changed::IgnoreLinkdown, v);
        }
        Key::ForceForwarding => set_told(net_ns_id, target, key, Changed::ForceForwarding, v),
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

/// `addrconf_fixup_linkdown`, `addrconf_sysctl_force_forwarding`: a setting that is
/// told of, and that every device takes from `conf.all`.
fn set_told(net_ns_id: u64, target: Target<'_>, key: Key, what: Changed, v: i32) {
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
        }
        Target::Default => {
            let changed = differs(sysctl::default_value(net_ns_id, key));
            sysctl::set_default(net_ns_id, key, v);
            if changed {
                netconf::notify(net_ns_id, place(target), what);
            }
        }
        Target::Device(iface) => {
            if differs(sysctl::set_device_in(net_ns_id, iface, key, v)) {
                netconf::notify(net_ns_id, place(target), what);
            }
        }
    }
}

/// `addrconf_fixup_forwarding`: a namespace or a device that forwards is a router,
/// which takes its own default routes from nobody (`rt6_purge_dflt_routers`).
fn set_forwarding(net_ns_id: u64, target: Target<'_>, v: i32) {
    set_told(net_ns_id, target, Key::Forwarding, Changed::Forwarding, v);
    if v != 0 && target != Target::Default {
        super::ndp::purge_default_routers(net_ns_id);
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
    use crate::netlink_route::{rtmsg_ifaddr6, RTM_DELADDR, RTM_NEWADDR};
    let Some(dev) = iface::lookup_in(net_ns_id, name).filter(|dev| dev.link_up) else {
        return;
    };
    if disabled {
        addrs::device_down(net_ns_id, name);
    } else {
        addrs::device_up(net_ns_id, name);
        came_up(&dev);
    }
    if name == "lo" {
        // `init_loopback`.
        let kind = if disabled { RTM_DELADDR } else { RTM_NEWADDR };
        rtmsg_ifaddr6(net_ns_id, kind, &addrs::loopback_ifaddr().into());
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
