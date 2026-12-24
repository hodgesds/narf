// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Macvlan devices (`drivers/net/macvlan.c`): creation over a
//! lower device through the `macvlan` rtnl kind, mode parsing,
//! TX forwarding, and deletion.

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
        if (ops.validate)(&no_lower, None) != Err(22) {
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
        if info.len() != 8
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
