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
        if info.len() != 40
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

// ── Frames, addresses and events ────────────────────────────────────

use alloc::string::String;
use alloc::vec::Vec;

use narf_lib::sync::IrqSafeSpinLock;

use crate::raw_sock::{PacketSock, ETH_P_ALL, PACKET_OUTGOING, SOCK_RAW};

const LOWER_MAC: [u8; 6] = [0x02, 0, 0, 0, 0x6d, 0x10];
const MAC_A: [u8; 6] = [0x02, 0, 0, 0, 0x6d, 0x11];
const MAC_B: [u8; 6] = [0x02, 0, 0, 0, 0x6d, 0x12];
const OUTSIDE: [u8; 6] = [0x02, 0, 0, 0, 0x6d, 0x99];
/// A group that is not one of IP, whose devices get every one.
const GROUP: [u8; 6] = [0x01, 0x80, 0xc2, 0, 0, 0x21];
const BROADCAST: [u8; 6] = [0xff; 6];
const A: &str = "mvta";
const B: &str = "mvtb";

static WIRE: IrqSafeSpinLock<Vec<Vec<u8>>> = IrqSafeSpinLock::new(Vec::new());

fn capture(_cookie: u64, frame: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
    WIRE.lock().push(frame.to_vec());
    Ok(())
}

/// The frames that left the lower device since the last call.
fn wire() -> usize {
    core::mem::take(&mut *WIRE.lock()).len()
}

/// A lower device that is up, whose transmit is captured. Every macvlan device
/// goes when it does.
struct Below(String);

impl Below {
    fn new() -> Self {
        macvlan::__reset_for_test();
        macvlan::__hold_broadcasts_for_test(true);
        let name = iface::register_with_context("mvtl%d", LOWER_MAC, 0, capture);
        iface::set_link_state(&name, true);
        iface::set_link_metadata(&name, true, Some(1000), None);
        let _ = wire();
        Self(name)
    }

    fn dev(&self) -> Result<iface::NetIfaceSnapshot, &'static str> {
        iface::lookup(&self.0).ok_or("the lower device is gone")
    }

    /// `frame` arrives from the wire.
    fn receive(&self, frame: &[u8]) -> Result<(), &'static str> {
        self.receive_meta(frame, &crate::RxMeta::default())
    }

    fn receive_meta(&self, frame: &[u8], meta: &crate::RxMeta) -> Result<(), &'static str> {
        self.arrive(frame, meta)?;
        macvlan::__process_broadcasts_for_test();
        Ok(())
    }

    /// `frame` arrives, and what goes to the queue of broadcasts stays there.
    fn arrive(&self, frame: &[u8], meta: &crate::RxMeta) -> Result<(), &'static str> {
        let dev = self.dev()?;
        crate::rx_core::netif_receive_skb_core(
            Some(&dev),
            Some(&dev.name),
            dev.net_ns_id,
            frame,
            meta,
            None,
        );
        Ok(())
    }

    /// `ip link add link <lower> name <name> address <mac> type macvlan ...`.
    fn add(&self, name: &str, mac: [u8; 6], data: &[u8]) -> Result<(), i32> {
        let req = LinkReq {
            ifname: Some(name),
            link: iface::ifindex_of(&self.0),
            address: Some(mac),
            address_raw: Some(&mac),
            ..LinkReq::default()
        };
        (macvlan::MACVLAN_LINK_OPS.validate)(&req, Some(data))?;
        (macvlan::MACVLAN_LINK_OPS.newlink)(&req, Some(data)).map(drop)
    }

    /// Devices `A` and `B` of `mode`, both up.
    fn pair(&self, mode: u32) -> Result<(), &'static str> {
        for (name, mac) in [(A, MAC_A), (B, MAC_B)] {
            self.add(name, mac, &with_mode(mode))
                .map_err(|_| "newlink")?;
            iface::try_set_link_state(name, true).map_err(|_| "open")?;
        }
        let _ = wire();
        Ok(())
    }

    /// Whether the lower device has `addr` on its lists, and how many
    /// references.
    fn references(&self, addr: [u8; 6]) -> u32 {
        let Ok(dev) = self.dev() else {
            return 0;
        };
        let addrs = iface::dev_hw_addrs(dev.net_ns_id, dev.ifindex);
        let found = addrs.iter().find(|a| a.addr == addr);
        found.map_or(0, |a| a.refcount)
    }
}

impl Drop for Below {
    fn drop(&mut self) {
        macvlan::__reset_for_test();
        iface::unregister(&self.0);
        macvlan::__hold_broadcasts_for_test(false);
        let _ = wire();
    }
}

fn attribute(kind: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&((4 + payload.len()) as u16).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(payload);
    out.resize((out.len() + 3) & !3, 0);
    out
}

fn with_mode(mode: u32) -> Vec<u8> {
    attribute(macvlan::IFLA_MACVLAN_MODE, &mode.to_ne_bytes())
}

/// A frame of an experimental ethertype, for no protocol.
fn frame(dst: [u8; 6], src: [u8; 6]) -> [u8; 60] {
    let mut frame = [0u8; 60];
    frame[..6].copy_from_slice(&dst);
    frame[6..12].copy_from_slice(&src);
    frame[12..14].copy_from_slice(&0x88b5u16.to_be_bytes());
    frame
}

/// The frames that `A` and `B` have received.
fn received() -> (u64, u64) {
    let count = |name| iface::lookup(name).map_or(0, |dev| dev.stats.rx_packets);
    (count(A), count(B))
}

/// What `A` and `B` received while `run` ran.
fn during(run: impl FnOnce() -> Result<(), &'static str>) -> Result<(u64, u64), &'static str> {
    let before = received();
    run()?;
    let after = received();
    Ok((after.0 - before.0, after.1 - before.1))
}

fn send(name: &str, frame: &[u8]) -> Result<(), &'static str> {
    let dev = iface::lookup(name).ok_or("no macvlan device")?;
    dev.xmit(frame).map_err(|()| "macvlan transmit")
}

fn result(run: Result<(), &'static str>) -> TestResult {
    match run {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}

/// `macvlan_handle_frame`: a frame for a macvlan device's address is received on
/// that device and as one for this host, with its tag; one for another address
/// is not, and one for a device that is down is freed.
fn smoke_macvlan_receives_what_is_for_its_address() -> TestResult {
    let below = Below::new();
    result((|| {
        below.pair(macvlan::MACVLAN_MODE_PRIVATE)?;
        let index = iface::ifindex_of(A).ok_or("no macvlan device")?;
        let tap = PacketSock::create(0, SOCK_RAW, 0, 212_992);
        let _ = tap.bind(None, index as i32, ETH_P_ALL.to_be());
        let got = during(|| below.receive(&frame(MAC_A, OUTSIDE)));
        let record = core::iter::from_fn(|| tap.recv(false).ok())
            .find(|record| record.pkttype != PACKET_OUTGOING);
        tap.release();
        if got? != (1, 0) {
            return Err("a frame for one macvlan device was not received on it alone");
        }
        let record = record.ok_or("no packet socket on the device got the frame")?;
        if record.pkttype != crate::raw_sock::PACKET_HOST || record.data != frame(MAC_A, OUTSIDE) {
            return Err("the frame is not one for this host, or changed");
        }
        let bytes = iface::lookup(A).ok_or("no macvlan device")?.stats.rx_bytes;
        if bytes != 60 {
            return Err("rx_bytes is not the frame's length");
        }
        if during(|| below.receive(&frame(OUTSIDE, MAC_A)))? != (0, 0) {
            return Err("a frame for another host reached a macvlan device");
        }
        iface::set_link_state(B, false);
        if during(|| below.receive(&frame(MAC_B, OUTSIDE)))? != (0, 0) {
            return Err("a macvlan device that is down received");
        }
        Ok(())
    })())
}
kernel_test_in!(
    "net/macvlan",
    smoke_macvlan_receives_what_is_for_its_address
);

/// `macvlan_queue_xmit` and `macvlan_multicast_rx`: what the devices of one
/// lower device get from each other in each mode.
fn smoke_macvlan_modes_between_two_devices() -> TestResult {
    use macvlan::{MACVLAN_MODE_BRIDGE, MACVLAN_MODE_PRIVATE, MACVLAN_MODE_VEPA};
    // The mode, what a unicast frame and a broadcast from A to B do (A, B, on
    // the wire), and what the devices get when a switch sends A's broadcast back.
    let expected = [
        (MACVLAN_MODE_PRIVATE, (0, 0, 1), (0, 0, 1), (1, 0)),
        (MACVLAN_MODE_VEPA, (0, 0, 1), (0, 0, 1), (0, 1)),
        (MACVLAN_MODE_BRIDGE, (0, 1, 0), (0, 1, 1), (1, 1)),
    ];
    for (mode, unicast, broadcast, back) in expected {
        let below = Below::new();
        let run = (|| {
            below.pair(mode)?;
            let stats = || iface::lookup(A).ok_or("no macvlan device").map(|a| a.stats);
            let before = stats()?;
            for (dst, want) in [(MAC_B, unicast), (BROADCAST, broadcast)] {
                let got = during(|| send(A, &frame(dst, MAC_A)))?;
                if (got.0, got.1, wire()) != want {
                    return Err("a frame between two devices went elsewhere");
                }
            }
            if during(|| below.receive(&frame(BROADCAST, MAC_A)))? != back {
                return Err("a broadcast that came back went elsewhere");
            }
            if during(|| below.receive(&frame(BROADCAST, OUTSIDE)))? != (1, 1) {
                return Err("a broadcast from outside did not reach both");
            }
            let now = stats()?;
            if now.tx_packets != before.tx_packets + 2 || now.tx_bytes != before.tx_bytes + 120 {
                return Err("the sender's statistics are wrong");
            }
            Ok(())
        })();
        if run.is_err() {
            return result(run);
        }
    }
    TestResult::Pass
}
kernel_test_in!("net/macvlan", smoke_macvlan_modes_between_two_devices);

/// `skb_checksum_help` for a receiver on this machine goes by `csum_start`: a VLAN
/// tag in the bytes before the packet changes nothing.
fn smoke_macvlan_completes_a_checksum_behind_a_vlan_tag() -> TestResult {
    let mut plain = frame(MAC_B, MAC_A);
    plain[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    plain[14] = 0x45;
    plain[16..18].copy_from_slice(&46u16.to_be_bytes());
    plain[23] = crate::pkt::IP_PROTO_UDP;
    let meta = crate::TxMeta {
        csum_l4: Some(crate::L4CsumKind::Udp),
        ..crate::TxMeta::plain()
    };
    let done = macvlan::port::completed(&plain, &meta);
    if done.len() != 1 || done[0][..] == plain[..] {
        return TestResult::Fail("the checksum was not completed");
    }
    let tagged = macvlan::port::completed(&crate::vlan_reinsert(&plain, 7), &meta);
    if tagged != [crate::vlan_reinsert(&done[0], 7)] {
        return TestResult::Fail("the checksum behind a VLAN tag was not completed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "net/macvlan",
    smoke_macvlan_completes_a_checksum_behind_a_vlan_tag
);

/// `macvlan_open`, `macvlan_stop`, `macvlan_set_mac_lists` and
/// `macvlan_set_mac_address`: the lower device has a running device's address,
/// flags and groups, and no two of them have one address.
fn smoke_macvlan_address_and_receive_mode_are_on_the_lower_device() -> TestResult {
    let below = Below::new();
    result((|| {
        let mode = with_mode(macvlan::MACVLAN_MODE_BRIDGE);
        below.add(A, LOWER_MAC, &mode).map_err(|_| "newlink")?;
        if iface::try_set_link_state(A, true) != Err(98) {
            return Err("a device with the lower device's address not -EADDRINUSE");
        }
        iface::try_set_mac(A, MAC_A).map_err(|_| "address of a stopped device")?;
        iface::try_set_link_state(A, true).map_err(|_| "open")?;
        if below.references(MAC_A) != 1 {
            return Err("the lower device does not have the address");
        }
        below.add(B, MAC_A, &mode).map_err(|_| "second newlink")?;
        if iface::try_set_link_state(B, true) != Err(98) {
            return Err("a device with another one's address not -EADDRINUSE");
        }
        iface::try_set_mac(B, MAC_B).map_err(|_| "second address")?;
        iface::try_set_link_state(B, true).map_err(|_| "second open")?;
        for busy in [MAC_A, LOWER_MAC] {
            if iface::try_set_mac(B, busy) != Err(98) {
                return Err("an address in use not -EADDRINUSE");
            }
        }
        iface::try_set_mac(B, OUTSIDE).map_err(|_| "address of a running device")?;
        if below.references(OUTSIDE) != 1 || below.references(MAC_B) != 0 {
            return Err("the lower device's list does not follow the address");
        }
        if during(|| below.receive(&frame(OUTSIDE, LOWER_MAC)))? != (0, 1) {
            return Err("a frame for the new address was not received");
        }
        let b = iface::ifindex_of(B).ok_or("no macvlan device")?;
        let lower = below.dev()?.ifindex;
        iface::dev_hw_addr_add(0, b, GROUP, false).map_err(|_| "join")?;
        if below.references(GROUP) != 1 {
            return Err("the lower device did not join the group");
        }
        if during(|| below.receive(&frame(GROUP, LOWER_MAC)))? != (0, 1) {
            return Err("a group's frame did not go to its member alone");
        }
        iface::dev_set_promiscuity(0, b, 1).map_err(|_| "promiscuous")?;
        iface::dev_set_allmulti(0, b, 1).map_err(|_| "allmulti")?;
        if iface::dev_promisc_counts(0, lower) != Some((1, 1)) {
            return Err("the lower device does not have the flags");
        }
        iface::set_link_state(B, false);
        let left = below.references(OUTSIDE) + below.references(GROUP);
        if left != 0 || iface::dev_promisc_counts(0, lower) != Some((0, 0)) {
            return Err("a stopped device left references");
        }
        Ok(())
    })())
}
kernel_test_in!(
    "net/macvlan",
    smoke_macvlan_address_and_receive_mode_are_on_the_lower_device
);

/// `MACVLAN_MODE_PASSTHRU`: one device alone on its lower device, with its
/// address and all its frames. The address it was given goes back when it goes.
fn smoke_macvlan_passthru_shares_the_lower_device() -> TestResult {
    let below = Below::new();
    result((|| {
        let passthru = with_mode(macvlan::MACVLAN_MODE_PASSTHRU);
        let bridge = with_mode(macvlan::MACVLAN_MODE_BRIDGE);
        below.add(A, MAC_A, &passthru).map_err(|_| "newlink")?;
        if below.add(B, MAC_B, &bridge) != Err(22) {
            return Err("a second device beside a passthru one not -EINVAL");
        }
        let mac = |name: &str| iface::lookup(name).map_or([0; 6], |dev| dev.mac);
        if mac(A) != LOWER_MAC {
            return Err("a passthru device has another address than the lower device");
        }
        let change = macvlan::MACVLAN_LINK_OPS.changelink.ok_or("changelink")?;
        if change(A, Some(&bridge)) != Err(22) {
            return Err("a passthru device changed its mode");
        }
        let lower = below.dev()?.ifindex;
        let promiscuity = || iface::dev_promisc_counts(0, lower).map_or(9, |(n, _)| n);
        iface::try_set_link_state(A, true).map_err(|_| "open")?;
        if promiscuity() != 1 || below.references(LOWER_MAC) != 0 {
            return Err("the lower device is not promiscuous");
        }
        let quiet = attribute(
            macvlan::IFLA_MACVLAN_FLAGS,
            &macvlan::MACVLAN_FLAG_NOPROMISC.to_ne_bytes(),
        );
        change(A, Some(&quiet)).map_err(|_| "flags")?;
        if promiscuity() != 0 {
            return Err("MACVLAN_FLAG_NOPROMISC left the lower device promiscuous");
        }
        if during(|| below.receive(&frame(MAC_B, OUTSIDE)))? != (1, 0) {
            return Err("a frame for any address does not reach a passthru device");
        }
        iface::try_set_mac(A, MAC_A).map_err(|_| "address")?;
        if mac(A) != MAC_A || mac(&below.0) != MAC_A {
            return Err("the two devices do not share the address");
        }
        macvlan::__reset_for_test();
        if mac(&below.0) != LOWER_MAC {
            return Err("the lower device did not get its address back");
        }
        below.add(A, MAC_A, &bridge).map_err(|_| "newlink after")?;
        if below.add(B, MAC_B, &passthru) != Err(22) {
            return Err("a passthru device beside another one not -EINVAL");
        }
        Ok(())
    })())
}
kernel_test_in!(
    "net/macvlan",
    smoke_macvlan_passthru_shares_the_lower_device
);

/// `macvlan_device_event`, `macvlan_change_mtu` and `macvlan_port_create`: a
/// macvlan device has at most the lower device's MTU, and its carrier; the lower
/// device has one kind of upper device that takes its frames.
fn smoke_macvlan_follows_the_lower_device() -> TestResult {
    const BRIDGE: &str = "mvtbr";
    let below = Below::new();
    let bridge = rtnl_link_ops_get("bridge");
    let run = (|| {
        below.pair(macvlan::MACVLAN_MODE_VEPA)?;
        let of = |name: &str| iface::lookup(name).ok_or("no macvlan device");
        if of(A)?.mtu != below.dev()?.mtu || !of(A)?.carrier {
            return Err("MTU or carrier is not the lower device's");
        }
        iface::set_mtu(&below.0, 1400);
        if of(A)?.mtu != 1400 {
            return Err("the MTU did not shrink with the lower device's");
        }
        if iface::try_set_mtu(A, 1401) != Err(22) || iface::try_set_mtu(A, 1300).is_err() {
            return Err("a macvlan device's MTU is not bounded by the lower device's");
        }
        if iface::try_set_mtu(A, 67) != Err(22) || iface::try_set_mtu(A, 68).is_err() {
            return Err("a macvlan device's MTU is not at least 68");
        }
        iface::set_link_metadata(&below.0, false, None, None);
        iface::linkwatch_run_queue();
        if of(A)?.carrier {
            return Err("the carrier did not go with the lower device's");
        }
        let bridge = bridge.ok_or("no bridge kind")?;
        let req = LinkReq {
            ifname: Some(BRIDGE),
            ..LinkReq::default()
        };
        (bridge.newlink)(&req, None).map_err(|_| "bridge")?;
        if crate::bridge::add_port(BRIDGE, &below.0) != Err(16) {
            return Err("a lower device as a bridge port not -EBUSY");
        }
        macvlan::__reset_for_test();
        crate::bridge::add_port(BRIDGE, &below.0).map_err(|_| "bridge port")?;
        let mode = with_mode(macvlan::MACVLAN_MODE_BRIDGE);
        if below.add(A, MAC_A, &mode) != Err(16) {
            return Err("a macvlan on a bridge port not -EBUSY");
        }
        Ok(())
    })();
    if let Some(dellink) = bridge.and_then(|ops| ops.dellink) {
        let _ = dellink(BRIDGE);
    }
    drop(below);
    result(run)
}
kernel_test_in!("net/macvlan", smoke_macvlan_follows_the_lower_device);

/// `macvlan_vlan_rx_add_vid` and `macvlan_vlan_rx_kill_vid`: the lower device has
/// the VLAN ids of a macvlan device for as long as that lives.
fn smoke_macvlan_vlan_ids_leave_with_the_device() -> TestResult {
    // `NETIF_F_HW_VLAN_CTAG_FILTER`.
    const FILTER: u64 = 1 << 9;
    const VID: (u16, u16) = (iface::ETH_P_8021Q, 7);
    let below = Below::new();
    let run = (|| {
        iface::vlan_vid_add(&below.0, VID.0, VID.1).map_err(|_| "VLAN id of the lower device")?;
        iface::set_hw_features(&below.0, FILTER, FILTER);
        below
            .add(A, MAC_A, &with_mode(macvlan::MACVLAN_MODE_BRIDGE))
            .map_err(|_| "newlink")?;
        iface::vlan_vid_add(A, VID.0, VID.1).map_err(|_| "VLAN id")?;
        let dellink = macvlan::MACVLAN_LINK_OPS.dellink.ok_or("no dellink")?;
        dellink(A).map_err(|_| "dellink")?;
        // The lower device's own reference is the last one.
        iface::vlan_vid_del(&below.0, VID.0, VID.1).map_err(|_| "the VLAN id is gone")?;
        if iface::vlan_vids(&below.0).contains(&VID) {
            return Err("the lower device kept a VLAN id of a macvlan device that is gone");
        }
        Ok(())
    })();
    drop(below);
    result(run)
}
kernel_test_in!("net/macvlan", smoke_macvlan_vlan_ids_leave_with_the_device);

/// A macvlan device on a VLAN device, and a VLAN device on that: each round of
/// the receive core finds the next device, and the way out is the same.
fn smoke_macvlan_between_vlan_devices() -> TestResult {
    const OUTER: &str = "mvtv1";
    const INNER: &str = "mvtv2";
    let below = Below::new();
    let vlan = |name: &str, link: &str, vid: u16| {
        let req = LinkReq {
            ifname: Some(name),
            link: iface::ifindex_of(link),
            ..LinkReq::default()
        };
        let data = attribute(crate::vlan::IFLA_VLAN_ID, &vid.to_ne_bytes());
        (crate::vlan::VLAN_LINK_OPS.newlink)(&req, Some(&data)).map_err(|_| "vlan newlink")?;
        iface::try_set_link_state(name, true).map_err(|_| "vlan open")
    };
    let run = (|| {
        vlan(OUTER, &below.0, 100)?;
        let req = LinkReq {
            ifname: Some(A),
            link: iface::ifindex_of(OUTER),
            address: Some(MAC_A),
            ..LinkReq::default()
        };
        (macvlan::MACVLAN_LINK_OPS.newlink)(&req, None).map_err(|_| "newlink")?;
        iface::try_set_link_state(A, true).map_err(|_| "open")?;
        vlan(INNER, A, 7)?;
        if below.references(MAC_A) != 1 {
            return Err("the address did not go down through the VLAN device");
        }
        let inner = crate::vlan_reinsert(&frame(MAC_A, OUTSIDE), 7);
        let tagged = crate::vlan_reinsert(&inner, 100);
        below.receive(&tagged)?;
        let count = |name| iface::lookup(name).map_or(0, |dev| dev.stats.rx_packets);
        if (count(OUTER), count(A), count(INNER)) != (1, 1, 1) {
            return Err("the frame did not pass every device once");
        }
        let _ = wire();
        send(INNER, &frame(OUTSIDE, MAC_A))?;
        let sent = core::mem::take(&mut *WIRE.lock());
        let back = crate::vlan_reinsert(&frame(OUTSIDE, MAC_A), 7);
        if sent != [crate::vlan_reinsert(&back, 100)] {
            return Err("the frame did not leave with both tags");
        }
        Ok(())
    })();
    crate::vlan::__reset_for_test();
    drop(below);
    result(run)
}
kernel_test_in!("net/macvlan", smoke_macvlan_between_vlan_devices);

/// The payload of attribute `kind` of what a dump says about `name`.
fn dumped(name: &str, kind: u16) -> Option<Vec<u8>> {
    let info = (macvlan::MACVLAN_LINK_OPS.fill_info)(name)?;
    crate::netlink_route::link_ops::find(&info, kind).map(Vec::from)
}

/// `MACVLAN_MODE_SOURCE`: a device gets what the senders on its list send, to
/// whomever, and the others too unless it has `MACVLAN_FLAG_NODST`. The list is
/// added to, set, emptied and shown.
fn smoke_macvlan_source_mode_goes_by_the_sender() -> TestResult {
    let below = Below::new();
    result((|| {
        let list = |mode: u32, addrs: &[[u8; 6]]| {
            let mut data = attribute(macvlan::IFLA_MACVLAN_MACADDR_MODE, &mode.to_ne_bytes());
            let mut nest = Vec::new();
            for addr in addrs {
                nest.extend(attribute(macvlan::IFLA_MACVLAN_MACADDR, addr));
            }
            data.extend(attribute(macvlan::IFLA_MACVLAN_MACADDR_DATA, &nest));
            data
        };
        let bridge = with_mode(macvlan::MACVLAN_MODE_BRIDGE);
        let mut wrong = bridge.clone();
        wrong.extend(list(macvlan::MACVLAN_MACADDR_SET, &[OUTSIDE]));
        if below.add(A, MAC_A, &wrong) != Err(22) || iface::lookup(A).is_some() {
            return Err("a list for a device of another mode not -EINVAL");
        }
        let mut source = with_mode(macvlan::MACVLAN_MODE_SOURCE);
        source.extend(list(macvlan::MACVLAN_MACADDR_SET, &[OUTSIDE, GROUP]));
        if below.add(A, MAC_A, &source) != Err(99) {
            return Err("a group as a sender not -EADDRNOTAVAIL");
        }
        let mut source = with_mode(macvlan::MACVLAN_MODE_SOURCE);
        source.extend(list(macvlan::MACVLAN_MACADDR_SET, &[OUTSIDE]));
        below.add(A, MAC_A, &source).map_err(|_| "newlink")?;
        below.add(B, MAC_B, &bridge).map_err(|_| "second newlink")?;
        for name in [A, B] {
            iface::try_set_link_state(name, true).map_err(|_| "open")?;
        }
        if dumped(A, macvlan::IFLA_MACVLAN_MACADDR_DATA)
            != Some(attribute(macvlan::IFLA_MACVLAN_MACADDR, &OUTSIDE))
            || dumped(A, macvlan::IFLA_MACVLAN_MACADDR_COUNT) != Some(1u32.to_ne_bytes().to_vec())
        {
            return Err("the dump does not have the list");
        }
        if during(|| below.receive(&frame(MAC_B, OUTSIDE)))? != (1, 1) {
            return Err("a listed sender's frame did not reach both devices");
        }
        if during(|| below.receive(&frame(MAC_A, LOWER_MAC)))? != (0, 0) {
            return Err("a source device received from a sender not on its list");
        }
        let change = macvlan::MACVLAN_LINK_OPS.changelink.ok_or("changelink")?;
        let nodst = attribute(
            macvlan::IFLA_MACVLAN_FLAGS,
            &macvlan::MACVLAN_FLAG_NODST.to_ne_bytes(),
        );
        change(A, Some(&nodst)).map_err(|_| "flags")?;
        if during(|| below.receive(&frame(MAC_B, OUTSIDE)))? != (1, 0) {
            return Err("MACVLAN_FLAG_NODST let the frame go on");
        }
        let add = attribute(
            macvlan::IFLA_MACVLAN_MACADDR_MODE,
            &macvlan::MACVLAN_MACADDR_ADD.to_ne_bytes(),
        );
        if change(A, Some(&add)) != Err(22) {
            return Err("adding no address not -EINVAL");
        }
        change(A, Some(&list(macvlan::MACVLAN_MACADDR_FLUSH, &[]))).map_err(|_| "flush")?;
        if during(|| below.receive(&frame(MAC_B, OUTSIDE)))? != (0, 1) {
            return Err("an empty list still takes frames");
        }
        Ok(())
    })())
}
kernel_test_in!("net/macvlan", smoke_macvlan_source_mode_goes_by_the_sender);

/// `macvlan_broadcast_enqueue`: broadcasts, and frames for groups that more
/// devices joined than `IFLA_MACVLAN_BC_CUTOFF`, wait in a queue as long as the
/// longest that a device asked for (`IFLA_MACVLAN_BC_QUEUE_LEN`).
fn smoke_macvlan_broadcasts_wait_in_a_bounded_queue() -> TestResult {
    let below = Below::new();
    result((|| {
        below.pair(macvlan::MACVLAN_MODE_BRIDGE)?;
        let change = macvlan::MACVLAN_LINK_OPS.changelink.ok_or("changelink")?;
        let length = |n: u32| attribute(macvlan::IFLA_MACVLAN_BC_QUEUE_LEN, &n.to_ne_bytes());
        change(A, Some(&length(1))).map_err(|_| "queue length")?;
        let used = || dumped(A, macvlan::IFLA_MACVLAN_BC_QUEUE_LEN_USED);
        if used() != Some(1000u32.to_ne_bytes().to_vec()) {
            return Err("the longest queue asked for is not used");
        }
        change(B, Some(&length(2))).map_err(|_| "queue length")?;
        if used() != Some(2u32.to_ne_bytes().to_vec()) {
            return Err("the queue did not get shorter");
        }
        let meta = crate::RxMeta::default();
        let dropped = below.dev()?.stats.rx_drop;
        let got = during(|| {
            for _ in 0..3 {
                below.arrive(&frame(BROADCAST, OUTSIDE), &meta)?;
            }
            Ok(())
        })?;
        if got != (0, 0) {
            return Err("a broadcast did not wait");
        }
        if below.dev()?.stats.rx_drop != dropped + 1 {
            return Err("the broadcast that found the queue full is not counted");
        }
        let waiting = || {
            macvlan::__process_broadcasts_for_test();
            Ok(())
        };
        if during(waiting)? != (2, 2) {
            return Err("the broadcasts that waited were not received");
        }
        // One member: direct. Two: more than the cutoff of 1.
        for (name, want) in [(A, (1, 0)), (B, (0, 0))] {
            let index = iface::ifindex_of(name).ok_or("no macvlan device")?;
            iface::dev_hw_addr_add(0, index, GROUP, false).map_err(|_| "join")?;
            if during(|| below.arrive(&frame(GROUP, OUTSIDE), &meta))? != want {
                return Err("a group's frame is not queued by its members");
            }
        }
        macvlan::__process_broadcasts_for_test();
        let never = attribute(macvlan::IFLA_MACVLAN_BC_CUTOFF, &(-1i32).to_ne_bytes());
        change(A, Some(&never)).map_err(|_| "cutoff")?;
        if dumped(B, macvlan::IFLA_MACVLAN_BC_CUTOFF) != Some((-1i32).to_ne_bytes().to_vec()) {
            return Err("the dump does not have the cutoff");
        }
        if during(|| below.arrive(&frame(BROADCAST, OUTSIDE), &meta))? != (1, 1) {
            return Err("a negative cutoff still queues");
        }
        // Only a device that is in a group gets its frames.
        let ip_group = [0x01, 0x00, 0x5e, 0, 0, 0xfb];
        let heard = || during(|| below.arrive(&frame(ip_group, OUTSIDE), &meta));
        if heard()? != (0, 0) {
            return Err("a group that nobody has joined is heard");
        }
        crate::igmp::join(0, A, &[224, 0, 0, 251], crate::igmp::Mode::Exclude)
            .map_err(|_| "no group")?;
        let heard = heard()?;
        let _ = crate::igmp::leave(0, A, &[224, 0, 0, 251]);
        if heard != (1, 0) {
            return Err("not the device alone that has joined a group hears it");
        }
        Ok(())
    })())
}
kernel_test_in!(
    "net/macvlan",
    smoke_macvlan_broadcasts_wait_in_a_bounded_queue
);
