// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What a write to `net.ipv6.conf.*` does beside the value (`addrconf_sysctl_*`,
//! net/ipv6/addrconf.c of v6.17). The values are `narf_lib::sysctl::ipv6`'s.

use narf_lib::sysctl::ipv6::{self as sysctl, Key, Target};

use crate::netdev_notifier as nn;
use crate::netlink_route::netconf::{self, Changed};

const EINVAL: i32 = narf_lib::errno::EINVAL as i32;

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
        }
        nn::NETDEV_UP | nn::NETDEV_CHANGE => super::addrs::dad_run(net_ns_id, name),
        nn::NETDEV_UNREGISTER => {
            super::addrs::remove_interface(name);
            netconf::notify_gone(net_ns_id, dev.ifindex);
        }
        _ => return nn::NOTIFY_DONE,
    }
    nn::NOTIFY_OK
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
