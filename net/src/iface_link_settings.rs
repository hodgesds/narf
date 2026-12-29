// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ethtool/ioctl.c (netif_get_link_ksettings) and the
// get_link_ksettings of veth, tun, bridge, bonding, vlan, macvlan, ipvlan and vxlan.
// Linux kernel credits: see LICENSES.md.

//! The speed and duplex of a device as its driver tells them
//! (`ethtool_ops->get_link_ksettings`), for the drivers that do.

use super::*;
use crate::netlink_route::link_ops;

#[cfg(any(test, feature = "kernel-test"))]
#[path = "iface_link_settings_tests.rs"]
mod tests;

/// `base.speed` and `base.duplex` of `struct ethtool_link_ksettings`; `None` is
/// `SPEED_UNKNOWN` and `DUPLEX_UNKNOWN`.
pub type LinkSettings = (Option<u32>, Option<LinkDuplex>);

const UNKNOWN: LinkSettings = (None, None);

/// `veth_get_link_ksettings`, `tun_default_link_ksettings`: `SPEED_10000`,
/// `DUPLEX_FULL`.
const MADE_UP: LinkSettings = (Some(10_000), Some(LinkDuplex::Full));

/// How many devices may be stacked (`MAX_NEST_DEV`).
const MAX_NEST_DEV: u8 = 8;

/// `netif_get_link_ksettings` of the device `name`. `None` if its driver has no
/// `get_link_ksettings`, as `lo`, dummy, WireGuard, xfrm, MACsec and wireless devices.
#[must_use]
pub fn link_settings(name: &str) -> Option<LinkSettings> {
    of_nested(name, 0)
}

fn of_nested(name: &str, depth: u8) -> Option<LinkSettings> {
    let dev = Box::new(lookup(name).filter(|_| depth <= MAX_NEST_DEV)?);
    if dev.name == "lo" || is_wireless(name) {
        return None;
    }
    if crate::tun_pi::is_tun(name) {
        return Some(MADE_UP);
    }
    let kept = (dev.speed_mbps, dev.duplex);
    let Some(ops) = link_ops::ops_of(name) else {
        return of_driver(name, kept);
    };
    match ops.kind {
        "veth" => Some(MADE_UP),
        // `bond_ethtool_get_link_ksettings`: the bond keeps what its slaves add up to.
        "bond" => Some(kept),
        "bridge" => Some((of_ports(&dev, depth), None)),
        // `__ethtool_get_link_ksettings` of the device below.
        "vlan" | "macvlan" | "ipvlan" => of_nested(&below(ops, name)?.name, depth + 1),
        "vxlan" => match below(ops, name) {
            Some(lower) => of_nested(&lower.name, depth + 1),
            None => Some(UNKNOWN),
        },
        _ => None,
    }
}

/// The settings of a device that a driver of hardware registered, which has `kept`
/// what the driver told last.
fn of_driver(name: &str, kept: LinkSettings) -> Option<LinkSettings> {
    let told = crate::nic::with_control(name, |driver| driver.link_ksettings());
    if let Ok(told) = told {
        let duplex = told.full_duplex.map(|full| {
            if full {
                LinkDuplex::Full
            } else {
                LinkDuplex::Half
            }
        });
        return Some((told.speed_mbps, duplex));
    }
    let has = driver_info(name).is_some()
        || crate::nic::with_control(name, |driver| driver.settings().map(|_| ())).is_ok();
    has.then_some(kept)
}

/// `dev_get_iflink_dev`.
fn below(ops: &link_ops::RtnlLinkOps, name: &str) -> Option<NetIfaceSnapshot> {
    let net = (ops.get_link_net)(name)?;
    by_index_in(net, (ops.get_iflink)(name)?)
}

/// `br_get_link_ksettings`: the speed of the fastest port that is up.
fn of_ports(bridge: &NetIfaceSnapshot, depth: u8) -> Option<u32> {
    let ports = crate::netdev_adj::netdev_lower_devs(bridge.uid);
    let speeds = ports.into_iter().filter_map(|port| {
        let port = lookup_uid(port).filter(|port| port.link_up && !port.no_carrier())?;
        of_nested(&port.name, depth + 1)?.0
    });
    speeds.max()
}
