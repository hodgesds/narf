// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Veth pairs (`drivers/net/veth.c`): pair creation through the
//! `veth` rtnl kind with a `VETH_INFO_PEER` name, cross-delivery,
//! down-peer drop, and pair deletion from either end (#4078).

#![allow(dead_code)]

extern crate alloc;

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::iface;
use crate::netlink_route::link_ops::{rtnl_link_ops_get, LinkReq};
use crate::veth;

const A: &str = "vetht0";
const B: &str = "vetht1";

fn teardown() {
    veth::__reset_for_test();
    iface::unregister(A);
    iface::unregister(B);
}

/// `IFLA_INFO_DATA` for `peer name B`: VETH_INFO_PEER nested attr
/// holding ifinfomsg (16 zero bytes) + IFLA_IFNAME.
pub(crate) fn peer_data(name: &str) -> Vec<u8> {
    let mut inner = alloc::vec![0u8; 16];
    let name_attr_len = 4 + name.len() + 1;
    inner.extend_from_slice(&(name_attr_len as u16).to_ne_bytes());
    inner.extend_from_slice(&3u16.to_ne_bytes()); // IFLA_IFNAME
    inner.extend_from_slice(name.as_bytes());
    inner.push(0);
    while inner.len() % 4 != 0 {
        inner.push(0);
    }
    let mut data = Vec::new();
    data.extend_from_slice(&((4 + inner.len()) as u16).to_ne_bytes());
    data.extend_from_slice(&1u16.to_ne_bytes()); // VETH_INFO_PEER
    data.extend_from_slice(&inner);
    data
}

fn smoke_veth_pair_create_xmit_delete() -> TestResult {
    let run = (|| -> Result<(), &'static str> {
        teardown();
        let ops = rtnl_link_ops_get("veth").ok_or("veth kind not registered")?;
        let req = LinkReq {
            ifname: Some(A),
            ..LinkReq::default()
        };
        let data = peer_data(B);
        (ops.validate)(&req, Some(&data)).map_err(|_| "veth validate")?;
        let name = (ops.newlink)(&req, Some(&data)).map_err(|_| "veth newlink")?;
        if name != A || !veth::is_veth(A) || !veth::is_veth(B) || !(ops.owns)(B) {
            return Err("veth pair not created/owned");
        }
        if veth::peer_of(A).as_deref() != Some(B) || veth::peer_of(B).as_deref() != Some(A) {
            return Err("veth peer linkage wrong");
        }
        if (ops.get_iflink)(A) != iface::ifindex_of(B) {
            return Err("veth IFLA_LINK is not the peer ifindex");
        }
        // Duplicate creation is -EEXIST.
        if (ops.newlink)(&req, Some(&data)) != Err(17) {
            return Err("duplicate veth not -EEXIST");
        }
        // Cross-delivery: a frame out of A is received on B.
        iface::set_link_state(A, true);
        iface::set_link_state(B, true);
        let mac_a = iface::lookup(A).ok_or("A gone")?.mac;
        let mac_b = iface::lookup(B).ok_or("B gone")?.mac;
        let mut frame = alloc::vec![0u8; 60];
        frame[..6].copy_from_slice(&mac_b);
        frame[6..12].copy_from_slice(&mac_a);
        frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        let before = iface::lookup(B).ok_or("B gone")?.stats;
        iface::lookup(A)
            .ok_or("A gone")?
            .xmit(&frame)
            .map_err(|_| "veth xmit")?;
        let after = iface::lookup(B).ok_or("B gone")?.stats;
        if after.rx_packets != before.rx_packets + 1 {
            return Err("veth frame not received on the peer");
        }
        // Down peer drops.
        iface::set_link_state(B, false);
        iface::lookup(A)
            .ok_or("A gone")?
            .xmit(&frame)
            .map_err(|_| "veth xmit to down peer")?;
        let after_down = iface::lookup(B).ok_or("B gone")?.stats;
        if after_down.rx_packets != after.rx_packets {
            return Err("veth frame delivered to a down peer");
        }
        // Deleting one end deletes both.
        let del = ops.dellink.ok_or("veth has no dellink")?;
        del(B).map_err(|_| "veth dellink")?;
        if iface::lookup(A).is_some() || iface::lookup(B).is_some() || veth::is_veth(A) {
            return Err("pair survived dellink of one end");
        }
        if del(A) != Err(19) {
            return Err("re-deleting a veth end not -ENODEV");
        }
        Ok(())
    })();
    teardown();
    match run {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("net/veth", smoke_veth_pair_create_xmit_delete);

/// `veth_newlink`: without a namespace of its own in `VETH_INFO_PEER` the peer
/// is made in the namespace of the request, as the device itself. The pair
/// works there and goes with the namespace (`default_device_exit_batch`).
fn smoke_veth_peer_is_in_the_namespace() -> TestResult {
    const NS: u64 = 0x7665_7468;
    let run = (|| -> Result<(), &'static str> {
        teardown();
        crate::create_network_namespace(NS);
        let ops = rtnl_link_ops_get("veth").ok_or("veth kind not registered")?;
        let req = LinkReq {
            ifname: Some(A),
            net_ns_id: NS,
            ..LinkReq::default()
        };
        (ops.newlink)(&req, Some(&peer_data(B))).map_err(|_| "veth newlink")?;
        for name in [A, B] {
            if iface::lookup_in(NS, name).is_none() || iface::lookup_in(0, name).is_some() {
                return Err("an end of the pair is not in the namespace of the request");
            }
            iface::set_link_state(name, true);
        }
        let before = iface::lookup(B).ok_or("B gone")?.stats.rx_packets;
        let mut frame = [0u8; 60];
        frame[..6].copy_from_slice(&iface::lookup(B).ok_or("B gone")?.mac);
        frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        iface::lookup(A)
            .ok_or("A gone")?
            .xmit(&frame)
            .map_err(|_| "veth xmit")?;
        if iface::lookup(B).ok_or("B gone")?.stats.rx_packets != before + 1 {
            return Err("frame not received on the peer");
        }
        crate::release_network_namespace(NS);
        for name in [A, B] {
            if veth::is_veth(name) || iface::lookup(name).is_some() {
                return Err("the pair outlived its namespace");
            }
        }
        Ok(())
    })();
    crate::release_network_namespace(NS);
    teardown();
    match run {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("net/veth", smoke_veth_peer_is_in_the_namespace);

/// `veth_newlink`, `veth_open` and `veth_close`: a new pair has no carrier, both ends have it
/// while both are up, and each change counts once for either end.
fn both_ends_of_a_pair_have_carrier_while_both_are_up() -> TestResult {
    type Counts = (bool, u32, (u32, u32));
    let run = (|| -> Result<(), &'static str> {
        teardown();
        let ops = rtnl_link_ops_get("veth").ok_or("veth kind not registered")?;
        let req = LinkReq {
            ifname: Some(A),
            ..LinkReq::default()
        };
        (ops.newlink)(&req, Some(&peer_data(B))).map_err(|_| "veth newlink")?;
        let both = |want: Counts| {
            [A, B].iter().all(|name| {
                iface::lookup(name).is_some_and(|dev| {
                    let changes = (dev.carrier_up_count, dev.carrier_down_count);
                    (dev.carrier, dev.carrier_changes, changes) == want
                })
            })
        };
        if !both((false, 1, (0, 1))) {
            return Err("a new pair has carrier, or did not count the loss of it");
        }
        iface::set_link_state(A, true);
        if !both((false, 1, (0, 1))) {
            return Err("carrier with one end up");
        }
        iface::set_link_state(B, true);
        if !both((true, 2, (1, 1))) {
            return Err("no carrier with both ends up, or not counted once");
        }
        iface::set_link_state(A, false);
        if !both((false, 3, (1, 2))) {
            return Err("carrier with one end down, or its loss not counted once");
        }
        iface::set_link_state(A, true);
        if !both((true, 4, (2, 2))) {
            return Err("the carrier did not come back with the end that was down");
        }
        Ok(())
    })();
    teardown();
    match run {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "net/veth",
    both_ends_of_a_pair_have_carrier_while_both_are_up
);
