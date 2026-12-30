// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Test for which devices have link settings.

use narf_kernel_test::{kernel_test_in, TestResult};

use super::{link_settings, LinkSettings, MADE_UP, UNKNOWN};
use crate::iface::{self, LinkDuplex};
use crate::netlink_route::link_ops::{rtnl_link_ops_get, LinkReq};

const NIC: &str = "lsetnic0";
const PLAIN: &str = "lsetplain0";
const DUMMY: &str = "lsetdummy0";
const VETH: &str = "lsetveth0";
const BRIDGE: &str = "lsetbr0";
const UPPER: &str = "lsetmacv0";

fn discard(_: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
    Ok(())
}

fn add(kind: &str, name: &str, link: Option<u32>) -> Result<(), &'static str> {
    let ops = rtnl_link_ops_get(kind).ok_or("no such kind")?;
    let req = LinkReq {
        ifname: Some(name),
        link,
        ..LinkReq::default()
    };
    (ops.newlink)(&req, None).map_err(|_| "the device was not made")?;
    Ok(())
}

/// `sysfs_get_link_ksettings`: a driver without `get_link_ksettings` (`lo`, dummy, a
/// device without ethtool operations) says nothing, which reads as EINVAL. veth has a
/// made-up speed, a bridge that of its fastest port that is up, and a device on top
/// of another one that of the lower device.
fn smoke_link_settings_are_those_of_the_driver() -> TestResult {
    const GIGABIT: LinkSettings = (Some(1000), Some(LinkDuplex::Full));
    let outcome = (|| {
        iface::register_with_driver(
            NIC,
            [2, 0, 0, 0, 0x4c, 1],
            discard,
            "igc",
            None,
            "0000:7f:00.0".into(),
        );
        iface::register(PLAIN, [2, 0, 0, 0, 0x4c, 2], discard);
        iface::set_link_metadata(NIC, true, Some(1000), Some(LinkDuplex::Full));
        add("dummy", DUMMY, None)?;
        add("veth", VETH, None)?;
        add("bridge", BRIDGE, None)?;
        add("macvlan", UPPER, iface::ifindex_of(NIC))?;
        if link_settings(NIC) != Some(GIGABIT) || link_settings(UPPER) != Some(GIGABIT) {
            return Err("the speed of a network card, or of a device on it, is another one");
        }
        for name in [PLAIN, DUMMY, "lo"] {
            if link_settings(name).is_some() {
                return Err("a driver without link settings tells a speed");
            }
        }
        if link_settings(VETH) != Some(MADE_UP) {
            return Err("veth is not of 10 Gbit/s");
        }
        if link_settings(BRIDGE) != Some(UNKNOWN) {
            return Err("a bridge without ports has a speed");
        }
        crate::bridge::add_port(BRIDGE, VETH).map_err(|_| "no port of the bridge")?;
        if link_settings(BRIDGE) != Some(UNKNOWN) {
            return Err("a port that is down gives a bridge its speed");
        }
        iface::set_link_state(VETH, true);
        iface::set_link_metadata(VETH, true, None, None);
        if link_settings(BRIDGE) != Some((Some(10_000), None)) {
            return Err("a bridge has not the speed of its port");
        }
        Ok(())
    })();
    for (kind, name) in [
        ("macvlan", UPPER),
        ("bridge", BRIDGE),
        ("veth", VETH),
        ("dummy", DUMMY),
    ] {
        let dellink = rtnl_link_ops_get(kind).and_then(|ops| ops.dellink);
        if let Some(dellink) = dellink.filter(|_| iface::lookup(name).is_some()) {
            let _ = dellink(name);
        }
    }
    iface::unregister(PLAIN);
    iface::unregister(NIC);
    match outcome {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("net/iface", smoke_link_settings_are_those_of_the_driver);
