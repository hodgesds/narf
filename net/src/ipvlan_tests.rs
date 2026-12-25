// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Ipvlan devices (`drivers/net/ipvlan/`): what the kind takes and refuses.

#![allow(dead_code)]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::iface;
use crate::ipvlan::{
    self, IFLA_IPVLAN_FLAGS, IFLA_IPVLAN_MODE, IPVLAN_F_PRIVATE, IPVLAN_LINK_OPS, IPVLAN_MODE_L2,
    IPVLAN_MODE_L3,
};
use crate::netlink_route::link_ops::LinkReq;

const LOWER_MAC: [u8; 6] = [0x02, 0, 0, 0, 0x69, 0x10];
const A: &str = "ipvta";
const B: &str = "ipvtb";

fn sink(_cookie: u64, _frame: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
    Ok(())
}

/// A lower device that is up. Every ipvlan device goes when it does.
struct Below(String);

impl Below {
    fn new() -> Self {
        ipvlan::__reset_for_test();
        let name = iface::register_with_context("ipvtl%d", LOWER_MAC, 0, sink);
        iface::set_link_state(&name, true);
        iface::set_link_metadata(&name, true, Some(1000), None);
        Self(name)
    }

    /// `ip link add link <link> name <name> type ipvlan ...`.
    fn add(&self, name: &str, link: &str, data: &[u8]) -> Result<(), i32> {
        let req = LinkReq {
            ifname: Some(name),
            link: iface::ifindex_of(link),
            ..LinkReq::default()
        };
        (IPVLAN_LINK_OPS.validate)(&req, Some(data))?;
        (IPVLAN_LINK_OPS.newlink)(&req, Some(data)).map(drop)
    }
}

impl Drop for Below {
    fn drop(&mut self) {
        ipvlan::__reset_for_test();
        iface::unregister(&self.0);
    }
}

fn data(mode: u16, flags: u16) -> Vec<u8> {
    let mut out = Vec::new();
    crate::macvlan::put(&mut out, IFLA_IPVLAN_MODE, &mode.to_ne_bytes());
    crate::macvlan::put(&mut out, IFLA_IPVLAN_FLAGS, &flags.to_ne_bytes());
    out
}

fn result(run: Result<(), &'static str>) -> TestResult {
    match run {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}

/// `ipvlan_link_new`, `ipvlan_nl_validate` and `ipvlan_nl_changelink`: the
/// devices share the address and the mode, each has a number of its own, and
/// neither a VLAN nor another `rx_handler` goes on one.
fn smoke_ipvlan_kind() -> TestResult {
    let below = Below::new();
    result((|| {
        let l3 = data(IPVLAN_MODE_L3, 0);
        for bad in [data(3, 0), data(IPVLAN_MODE_L2, 3), data(IPVLAN_MODE_L2, 4)] {
            if below.add(A, &below.0, &bad) != Err(22) {
                return Err("a mode or flags that do not exist not -EINVAL");
            }
        }
        if below.add(A, "ipvt-none", &l3) != Err(22) {
            return Err("an ipvlan without a lower device not -EINVAL");
        }
        below.add(A, &below.0, &[]).map_err(|_| "newlink")?;
        if (IPVLAN_LINK_OPS.fill_info)(A) != Some(l3.clone()) {
            return Err("the mode is not l3 by default");
        }
        // On an ipvlan device it means the lower device of that.
        below.add(B, A, &l3).map_err(|_| "newlink on an ipvlan")?;
        let iflink = IPVLAN_LINK_OPS.get_iflink;
        if iflink(B) != iface::ifindex_of(&below.0) {
            return Err("an ipvlan on an ipvlan is not on the lower device");
        }
        let of = |name| iface::lookup(name).ok_or("no ipvlan device");
        let (a, b) = (of(A)?, of(B)?);
        if a.mac != LOWER_MAC || b.mac != LOWER_MAC || a.dev_id == b.dev_id || a.dev_id == 0 {
            return Err("two devices are not told apart by their number");
        }
        let change = IPVLAN_LINK_OPS.changelink.ok_or("changelink")?;
        let private = data(IPVLAN_MODE_L2, IPVLAN_F_PRIVATE);
        change(A, Some(&private)).map_err(|_| "change")?;
        if (IPVLAN_LINK_OPS.fill_info)(B) != Some(private) {
            return Err("the mode is not one for all devices");
        }
        let on = |link: &str| LinkReq {
            ifname: Some("ipvtx"),
            link: iface::ifindex_of(link),
            ..LinkReq::default()
        };
        let macvlan = crate::macvlan::MACVLAN_LINK_OPS.newlink;
        if macvlan(&on(&below.0), None) != Err(16) || macvlan(&on(A), None) != Err(22) {
            return Err("a macvlan beside or on an ipvlan was not refused");
        }
        let mut vid = Vec::new();
        crate::macvlan::put(&mut vid, crate::vlan::IFLA_VLAN_ID, &5u16.to_ne_bytes());
        if (crate::vlan::VLAN_LINK_OPS.newlink)(&on(A), Some(&vid)) != Err(95) {
            return Err("a VLAN on an ipvlan not -EOPNOTSUPP");
        }
        Ok(())
    })())
}
kernel_test_in!("net/ipvlan", smoke_ipvlan_kind);
