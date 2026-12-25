// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Macvlan devices (`drivers/net/macvlan.c`): creation over a
//! lower device through the `macvlan` rtnl kind, mode parsing,
//! deletion, what each mode receives and sends, the address and
//! receive mode on the lower device, and its events.

#![allow(dead_code)]

extern crate alloc;

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::iface;
use crate::macvlan;
use crate::netlink_route::link_ops::{rtnl_link_ops_get, LinkReq};

const LOWER: &str = "mvlt0";
const DEV: &str = "mvlt1";
const MAC: [u8; 6] = [0x02, 0, 0, 0, 0x6d, 0x01];

fn teardown() {
    macvlan::__reset_for_test();
    crate::dummy::__reset_for_test();
    iface::unregister(DEV);
    iface::unregister(LOWER);
}

fn smoke_macvlan_create_xmit_delete() -> TestResult {
    let r = (|| -> Result<(), &'static str> {
        teardown();
        // Lower device: a dummy.
        let dummy_ops = rtnl_link_ops_get("dummy").ok_or("dummy kind")?;
        let lower_req = LinkReq {
            ifname: Some(LOWER),
            ..LinkReq::default()
        };
        (dummy_ops.newlink)(&lower_req, None).map_err(|_| "lower newlink")?;
        let lower = iface::lookup(LOWER).ok_or("lower missing")?;

        let ops = rtnl_link_ops_get("macvlan").ok_or("macvlan kind not registered")?;
        // No lower: -EINVAL.
        let no_lower = LinkReq {
            ifname: Some(DEV),
            ..LinkReq::default()
        };
        if (ops.newlink)(&no_lower, None) != Err(22) {
            return Err("macvlan without lower not -EINVAL");
        }
        // Bad mode: -EINVAL. IFLA_MACVLAN_MODE=1, value 3.
        let mut bad_mode = alloc::vec::Vec::new();
        bad_mode.extend_from_slice(&8u16.to_ne_bytes());
        bad_mode.extend_from_slice(&1u16.to_ne_bytes());
        bad_mode.extend_from_slice(&3u32.to_ne_bytes());
        let req = LinkReq {
            ifname: Some(DEV),
            link: Some(lower.ifindex),
            address: Some(MAC),
            address_raw: Some(&MAC),
            ..LinkReq::default()
        };
        if (ops.validate)(&req, Some(&bad_mode)) != Err(22) {
            return Err("bad macvlan mode not -EINVAL");
        }
        // Bridge mode create.
        let mut data = alloc::vec::Vec::new();
        data.extend_from_slice(&8u16.to_ne_bytes());
        data.extend_from_slice(&1u16.to_ne_bytes());
        data.extend_from_slice(&macvlan::MACVLAN_MODE_BRIDGE.to_ne_bytes());
        (ops.validate)(&req, Some(&data)).map_err(|_| "macvlan validate")?;
        let name = (ops.newlink)(&req, Some(&data)).map_err(|_| "macvlan newlink")?;
        if name != DEV || !macvlan::is_macvlan(DEV) || !(ops.owns)(DEV) {
            return Err("macvlan not owned by its kind");
        }
        if (ops.get_iflink)(DEV) != Some(lower.ifindex) {
            return Err("macvlan iflink wrong");
        }
        let dev = iface::lookup(DEV).ok_or("macvlan missing")?;
        if dev.mac != MAC {
            return Err("macvlan address wrong");
        }
        // fill_info reports bridge mode.
        let info = (ops.fill_info)(DEV).ok_or("macvlan fill_info")?;
        if info.len() != 16
            || u32::from_ne_bytes([info[4], info[5], info[6], info[7]])
                != macvlan::MACVLAN_MODE_BRIDGE
        {
            return Err("macvlan fill_info mode wrong");
        }
        // TX forwards to the lower (dummy sink accepts).
        let mut frame = [0u8; 60];
        frame[6..12].copy_from_slice(&MAC);
        frame[12] = 0x08;
        dev.xmit(&frame).map_err(|_| "macvlan xmit")?;
        // Delete.
        (ops.dellink.ok_or("no dellink")?)(DEV).map_err(|_| "macvlan dellink")?;
        if macvlan::is_macvlan(DEV) || iface::lookup(DEV).is_some() {
            return Err("macvlan survived dellink");
        }
        Ok(())
    })();
    teardown();
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("net/macvlan", smoke_macvlan_create_xmit_delete);

/// `macvlan_common_newlink`: the lower device is one of the request's network
/// namespace and not its `lo`; a macvlan on a macvlan is one on its lower
/// device. A macvlan device goes with its lower device
/// (`macvlan_device_event`) and with its namespace
/// (`default_device_exit_batch`).
fn smoke_macvlan_belongs_to_one_namespace() -> TestResult {
    const NS: u64 = 0x6d76_6c74;
    const INNER: &str = "mvlt2";
    const SECOND: &str = "mvlt3";
    let r = (|| -> Result<(), &'static str> {
        teardown();
        crate::create_network_namespace(NS);
        let dummy = rtnl_link_ops_get("dummy").ok_or("dummy kind")?;
        let ops = rtnl_link_ops_get("macvlan").ok_or("macvlan kind")?;
        let new_dummy = |name, net_ns_id| -> Result<u32, &'static str> {
            let req = LinkReq {
                ifname: Some(name),
                net_ns_id,
                // The two devices have two numbers.
                ifindex: if net_ns_id == 0 { 0 } else { 0x6d76 },
                ..LinkReq::default()
            };
            (dummy.newlink)(&req, None).map_err(|_| "dummy newlink")?;
            iface::ifindex_of(name).ok_or("dummy missing")
        };
        let new_macvlan = |name, link| {
            let req = LinkReq {
                ifname: Some(name),
                link: Some(link),
                net_ns_id: NS,
                ..LinkReq::default()
            };
            (ops.newlink)(&req, None).map(|_| ())
        };
        let outer = new_dummy(LOWER, 0)?;
        let inner = new_dummy(INNER, NS)?;
        if new_macvlan(DEV, outer) != Err(19) {
            return Err("a lower device of another namespace not -ENODEV");
        }
        if new_macvlan(DEV, iface::LOOPBACK_IFINDEX) != Err(22) {
            return Err("a macvlan on lo not -EINVAL");
        }
        if new_macvlan("mvlt/2", inner) != Err(22) {
            return Err("a name with a slash not -EINVAL");
        }
        let too_big = LinkReq {
            ifname: Some(DEV),
            link: Some(inner),
            net_ns_id: NS,
            mtu: Some(iface::lookup(INNER).ok_or("no lower device")?.mtu + 1),
            ..LinkReq::default()
        };
        if (ops.newlink)(&too_big, None).is_ok() {
            return Err("a macvlan with a larger MTU than its lower device");
        }
        if iface::lookup(DEV).is_some() {
            return Err("a refused macvlan was made");
        }
        new_macvlan(DEV, inner).map_err(|_| "macvlan in a namespace")?;
        if iface::lookup_in(NS, DEV).is_none() {
            return Err("macvlan not in the namespace of the request");
        }
        let dev = iface::ifindex_of(DEV).ok_or("macvlan missing")?;
        new_macvlan(SECOND, dev).map_err(|_| "macvlan on a macvlan")?;
        if (ops.get_iflink)(SECOND) != Some(inner) {
            return Err("a macvlan on a macvlan does not use its lower device");
        }
        let gone = |name| !macvlan::is_macvlan(name) && iface::lookup(name).is_none();
        (dummy.dellink.ok_or("dummy dellink")?)(INNER).map_err(|_| "lower dellink")?;
        if !gone(DEV) || !gone(SECOND) {
            return Err("a macvlan outlived its lower device");
        }
        let inner = new_dummy(INNER, NS)?;
        new_macvlan(DEV, inner).map_err(|_| "macvlan on the new lower")?;
        crate::release_network_namespace(NS);
        if !gone(DEV) {
            return Err("a macvlan outlived its namespace");
        }
        Ok(())
    })();
    crate::release_network_namespace(NS);
    teardown();
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("net/macvlan", smoke_macvlan_belongs_to_one_namespace);
