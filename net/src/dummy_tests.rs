// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Dummy devices (`drivers/net/dummy.c`): creation through the
//! `dummy` rtnl kind, the sink transmit path and its statistics,
//! address validation, and deletion.

#![allow(dead_code)]

extern crate alloc;

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::dummy;
use crate::iface;
use crate::netlink_route::link_ops::{rtnl_link_ops_get, LinkReq};

const DEV: &str = "dummyt0";
const MAC: [u8; 6] = [0x02, 0, 0, 0, 0xd0, 0x01];

fn req(name: Option<&str>) -> LinkReq<'_> {
    LinkReq {
        ifname: name,
        ..LinkReq::default()
    }
}

fn teardown() {
    dummy::__reset_for_test();
    iface::unregister(DEV);
}

fn result(r: Result<(), &'static str>) -> TestResult {
    teardown();
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}

fn smoke_dummy_create_xmit_delete() -> TestResult {
    result((|| {
        teardown();
        let ops = rtnl_link_ops_get("dummy").ok_or("dummy kind not registered")?;
        // A multicast or zero IFLA_ADDRESS is refused
        // (eth_validate_addr); a short one is -EINVAL.
        let bad = LinkReq {
            ifname: Some(DEV),
            address: Some([0x01, 0, 0x5e, 0, 0, 1]),
            address_raw: Some(&[0x01, 0, 0x5e, 0, 0, 1]),
            ..LinkReq::default()
        };
        if (ops.validate)(&bad, None) != Err(99) {
            return Err("multicast dummy address not -EADDRNOTAVAIL");
        }
        let short = LinkReq {
            ifname: Some(DEV),
            address_raw: Some(&[0x02, 0, 0]),
            ..LinkReq::default()
        };
        if (ops.validate)(&short, None) != Err(22) {
            return Err("short dummy address not -EINVAL");
        }
        // Create with an explicit address and MTU.
        let create = LinkReq {
            ifname: Some(DEV),
            address: Some(MAC),
            address_raw: Some(&MAC),
            mtu: Some(9000),
            ..LinkReq::default()
        };
        (ops.validate)(&create, None).map_err(|_| "dummy validate")?;
        let name = (ops.newlink)(&create, None).map_err(|_| "dummy newlink")?;
        if name != DEV || !dummy::is_dummy(DEV) || !(ops.owns)(DEV) {
            return Err("dummy device not owned by its kind");
        }
        let dev = iface::lookup(DEV).ok_or("dummy missing")?;
        if dev.mac != MAC || dev.mtu != 9000 || !dev.carrier {
            return Err("dummy address/MTU/carrier wrong");
        }
        // IFF_BROADCAST | IFF_NOARP.
        if dev.flags() != 0x82 {
            return Err("dummy flags are not those of dummy_setup");
        }
        if dev.addr_assign_type != 3 {
            return Err("explicit dummy address not NET_ADDR_SET");
        }
        if (ops.fill_info)(DEV).is_some() {
            return Err("dummy fill_info invented IFLA_INFO_DATA");
        }
        // Creating it again is -EEXIST.
        if (ops.newlink)(&create, None) != Err(17) {
            return Err("duplicate dummy not -EEXIST");
        }
        // Transmit is a sink: success, counted, nothing received.
        iface::set_link_state(DEV, true);
        let mut frame = alloc::vec![0u8; 60];
        frame[..6].copy_from_slice(&[0x02, 0, 0, 0, 0xd0, 0x09]);
        frame[6..12].copy_from_slice(&MAC);
        frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        let before = iface::lookup(DEV).ok_or("dummy gone")?.stats;
        iface::lookup(DEV)
            .ok_or("dummy gone")?
            .xmit(&frame)
            .map_err(|_| "dummy xmit")?;
        let after = iface::lookup(DEV).ok_or("dummy gone")?.stats;
        if after.tx_packets != before.tx_packets + 1
            || after.tx_bytes != before.tx_bytes + frame.len() as u64
            || after.rx_packets != before.rx_packets
        {
            return Err("dummy xmit not counted as a sink");
        }
        // Delete unregisters it; deleting again is -ENODEV.
        let del = ops.dellink.ok_or("dummy has no dellink")?;
        del(DEV).map_err(|_| "dummy dellink")?;
        if iface::lookup(DEV).is_some() || dummy::is_dummy(DEV) {
            return Err("deleted dummy still present");
        }
        if del(DEV) != Err(19) {
            return Err("re-deleting a dummy not -ENODEV");
        }
        Ok(())
    })())
}
kernel_test_in!("net/dummy", smoke_dummy_create_xmit_delete);

fn smoke_dummy_default_name_and_random_mac() -> TestResult {
    result((|| {
        teardown();
        let ops = rtnl_link_ops_get("dummy").ok_or("dummy kind not registered")?;
        // No name: dummy%d. No address: random locally administered
        // unicast (NET_ADDR_RANDOM), never zero or multicast.
        let name = (ops.newlink)(&req(None), None).map_err(|_| "dummy%d newlink")?;
        let dev = iface::lookup(&name).ok_or("dummy%d missing")?;
        let suffix_ok = name
            .strip_prefix("dummy")
            .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()));
        if !suffix_ok {
            return Err("default dummy name is not dummy%d");
        }
        if dev.mac[0] & 0x03 != 0x02 || dev.mac.iter().all(|b| *b == 0) {
            return Err("generated dummy address not locally administered unicast");
        }
        if dev.addr_assign_type != 1 {
            return Err("generated dummy address not NET_ADDR_RANDOM");
        }
        // A second default device gets its own name and address.
        let name2 = (ops.newlink)(&req(None), None).map_err(|_| "second dummy%d")?;
        let dev2 = iface::lookup(&name2).ok_or("second dummy missing")?;
        if name2 == name || dev2.mac == dev.mac {
            return Err("second dummy reused a name or address");
        }
        let del = ops.dellink.ok_or("dummy has no dellink")?;
        del(&name).map_err(|_| "delete first dummy")?;
        del(&name2).map_err(|_| "delete second dummy")?;
        Ok(())
    })())
}
kernel_test_in!("net/dummy", smoke_dummy_default_name_and_random_mac);

/// `netif_carrier_on` and `netif_carrier_off` count what changes. A dummy has carrier from the
/// start, so a new one shows no change, and its first loss of carrier is the first one.
fn a_new_dummy_counts_no_change_of_its_carrier() -> TestResult {
    result((|| {
        teardown();
        let ops = rtnl_link_ops_get("dummy").ok_or("dummy kind not registered")?;
        (ops.newlink)(&req(Some(DEV)), None).map_err(|_| "dummy newlink")?;
        let counts = || {
            let dev = iface::lookup(DEV)?;
            let changes = (dev.carrier_up_count, dev.carrier_down_count);
            Some((dev.carrier, dev.carrier_changes, changes))
        };
        if counts() != Some((true, 0, (0, 0))) {
            return Err("a new dummy has changes of its carrier");
        }
        // The same again is no change either.
        iface::dev_change_carrier(DEV, true).map_err(|_| "carrier on")?;
        if counts() != Some((true, 0, (0, 0))) {
            return Err("a carrier that was there is counted");
        }
        iface::dev_change_carrier(DEV, false).map_err(|_| "carrier off")?;
        if counts() != Some((false, 1, (0, 1))) {
            return Err("the first loss of carrier is not counted once");
        }
        iface::dev_change_carrier(DEV, true).map_err(|_| "carrier on again")?;
        if counts() != Some((true, 2, (1, 1))) {
            return Err("the return of the carrier is not counted once");
        }
        Ok(())
    })())
}
kernel_test_in!("net/dummy", a_new_dummy_counts_no_change_of_its_carrier);
