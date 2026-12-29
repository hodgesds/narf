// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The multicast group that a VXLAN device sends to: the device that it sends on is in it
//! while it is up (`vxlan_multicast_join`, `vxlan_multicast_leave`,
//! drivers/net/vxlan/vxlan_multicast.c of v7.4), once for all VXLAN devices of a port.

use super::{VxlanDev, DEVS, ENODEV};
use crate::iface;
use crate::igmp;
use crate::ipv6::mcast::{self, Mode};

/// `vxlan_group_used_match`, for devices that share a socket.
fn shares(one: &VxlanDev, other: &VxlanDev) -> bool {
    (one.net_ns_id, one.params.dst_port, one.link)
        == (other.net_ns_id, other.params.dst_port, other.link)
        && (one.remote, one.remote6) == (other.remote, other.remote6)
}

/// `vxlan_addr_multicast`: the group that a device sends to, of either family.
pub(super) fn is_multicast(remote: Option<[u8; 4]>, remote6: Option<[u8; 16]>) -> bool {
    remote.is_some_and(crate::ip_local::is_multicast)
        || remote6.is_some_and(|remote| remote[0] == 0xff)
}

/// Mark the device `name` as running or not. Returns it where the group is to be joined or
/// left then: no other running device is in it for the same socket.
fn switched(name: &str, up: bool) -> Option<VxlanDev> {
    let mut devs = DEVS.lock();
    let dev = devs.iter_mut().find(|dev| dev.name == name)?;
    if core::mem::replace(&mut dev.running, up) == up {
        return None;
    }
    let dev = dev.clone();
    let mut others = devs.iter().filter(|other| other.id != dev.id);
    let used = others.any(|other| other.running && shares(&dev, other));
    (is_multicast(dev.remote, dev.remote6) && !used).then_some(dev)
}

/// `vxlan_igmp_join`: ENODEV where the device to send on is gone.
fn join(dev: &VxlanDev) -> Result<(), i32> {
    let lower = iface::lookup_uid(dev.link).ok_or(ENODEV)?.name;
    match (dev.remote, dev.remote6) {
        (Some(group), _) => igmp::join(dev.net_ns_id, &lower, &group, Mode::Exclude),
        (None, Some(group)) => mcast::join(dev.net_ns_id, &lower, &group, Mode::Exclude),
        (None, None) => Ok(()),
    }
}

/// `vxlan_igmp_leave`. The groups of a device that is gone went with it.
fn leave(dev: &VxlanDev) {
    let Some(lower) = iface::lookup_uid(dev.link).map(|lower| lower.name) else {
        return;
    };
    let _ = match (dev.remote, dev.remote6) {
        (Some(group), _) => igmp::leave(dev.net_ns_id, &lower, &group),
        (None, Some(group)) => mcast::leave(dev.net_ns_id, &lower, &group),
        (None, None) => Ok(()),
    };
}

/// `vxlan_open`, `vxlan_stop`.
pub(super) fn open_stop(name: &str, up: bool) -> Result<(), i32> {
    let switched_to = switched(name, up);
    if !up {
        // What the device has learned goes.
        if let Some((fdb, _)) = super::fdb_of(name) {
            fdb.retain(|entry| entry.is_static, super::gone_from(name));
        }
    }
    let Some(dev) = switched_to else {
        return Ok(());
    };
    if !up {
        leave(&dev);
        return Ok(());
    }
    let joined = join(&dev);
    if joined.is_err() {
        let _ = switched(name, false);
    }
    joined
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::super::{
        put_attr, vxlan_dellink, vxlan_newlink, EINVAL, IFLA_VXLAN_GROUP, IFLA_VXLAN_ID,
        IFLA_VXLAN_LINK,
    };
    use super::*;
    use crate::netlink_route::link_ops::LinkReq;
    use alloc::vec::Vec;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// The device under VXLAN devices is in the group that they send to while one of them
    /// is up, and a group needs a device to be joined on.
    fn a_group_is_joined_while_a_device_is_up() -> TestResult {
        const LOWER: &str = "vxlgrp0";
        const DEVICES: [&str; 2] = ["vxlgrp1", "vxlgrp2"];
        const GROUP: [u8; 4] = [239, 1, 47, 89];
        fn discard(_: &[u8], _: crate::TxMeta) -> Result<(), ()> {
            Ok(())
        }
        let newlink = |name: &str, vni: u32, link: u32| {
            let mut data = Vec::new();
            put_attr(&mut data, IFLA_VXLAN_ID, &vni.to_ne_bytes());
            put_attr(&mut data, IFLA_VXLAN_GROUP, &GROUP);
            if link != 0 {
                put_attr(&mut data, IFLA_VXLAN_LINK, &link.to_ne_bytes());
            }
            let req = LinkReq {
                ifname: Some(name),
                ..LinkReq::default()
            };
            vxlan_newlink(&req, Some(&data)).map(|_| ())
        };
        let run = || -> Result<(), &'static str> {
            iface::register(LOWER, [2, 0, 0, 0, 0x76, 0x67], discard);
            let lower = iface::ifindex_of(LOWER).ok_or("no lower device")?;
            if newlink(DEVICES[0], 471, 0) != Err(EINVAL) {
                return Err("a group without a device to send on is taken");
            }
            for (name, vni) in DEVICES.into_iter().zip(471..) {
                newlink(name, vni, lower).map_err(|_| "could not create a device")?;
            }
            let is_in = || igmp::hears(0, LOWER, &GROUP, &[192, 0, 2, 1]);
            let states = [
                (is_in(), false),
                (
                    iface::try_set_link_state(DEVICES[0], true).is_ok() && is_in(),
                    true,
                ),
                (
                    iface::try_set_link_state(DEVICES[1], true).is_ok() && is_in(),
                    true,
                ),
                (
                    iface::try_set_link_state(DEVICES[0], false).is_ok() && is_in(),
                    true,
                ),
                (vxlan_dellink(DEVICES[1]).is_ok() && is_in(), false),
            ];
            if states.iter().any(|(is, wanted)| is != wanted) {
                return Err("the group is not joined for as long as a device is up");
            }
            Ok(())
        };
        let outcome = run();
        for name in DEVICES {
            let _ = vxlan_dellink(name);
        }
        iface::unregister(LOWER);
        match outcome {
            Ok(()) => TestResult::Pass,
            Err(why) => TestResult::Fail(why),
        }
    }
    kernel_test_in!("net/vxlan", a_group_is_joined_while_a_device_is_up);
}
