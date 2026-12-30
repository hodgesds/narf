// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Ipvlan devices (`drivers/net/ipvlan/`): what the kind takes and refuses, who
//! gets which packet in each mode, and the events of the lower device.

#![allow(dead_code)]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use crate::iface;
use crate::ipvlan::{
    self, IFLA_IPVLAN_FLAGS, IFLA_IPVLAN_MODE, IPVLAN_F_PRIVATE, IPVLAN_F_VEPA, IPVLAN_LINK_OPS,
    IPVLAN_MODE_L2, IPVLAN_MODE_L3, IPVLAN_MODE_L3S,
};
use crate::netlink_route::link_ops::LinkReq;

const LOWER_MAC: [u8; 6] = [0x02, 0, 0, 0, 0x69, 0x10];
const OUTSIDE: [u8; 6] = [0x02, 0, 0, 0, 0x69, 0x99];
const ELSEWHERE: [u8; 6] = [0x02, 0, 0, 0, 0x69, 0x98];
const BROADCAST: [u8; 6] = [0xff; 6];
const A: &str = "ipvta";
const B: &str = "ipvtb";
const IP_A: [u8; 4] = [192, 0, 2, 1];
const IP_B: [u8; 4] = [192, 0, 2, 2];
const IP_OUTSIDE: [u8; 4] = [192, 0, 2, 99];
const IP_FAR: [u8; 4] = [198, 51, 100, 7];

static WIRE: IrqSafeSpinLock<Vec<Vec<u8>>> = IrqSafeSpinLock::new(Vec::new());

fn capture(_cookie: u64, frame: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
    WIRE.lock().push(frame.to_vec());
    Ok(())
}

/// The frames that left the lower device since the last call.
fn wire() -> Vec<Vec<u8>> {
    core::mem::take(&mut *WIRE.lock())
}

/// A lower device that is up, whose transmit is captured. Every ipvlan device
/// goes when it does.
struct Below(String);

impl Below {
    fn new() -> Self {
        ipvlan::__reset_for_test();
        crate::macvlan::__hold_broadcasts_for_test(true);
        let name = iface::register_with_context("ipvtl%d", LOWER_MAC, 0, capture);
        iface::set_link_state(&name, true);
        iface::set_link_metadata(&name, true, Some(1000), None);
        let _ = wire();
        Self(name)
    }

    /// `frame` arrives from the wire.
    fn receive(&self, frame: &[u8]) -> Result<(), &'static str> {
        let dev = iface::lookup(&self.0).ok_or("the lower device is gone")?;
        crate::rx_core::netif_receive_skb_core(
            Some(&dev),
            Some(&dev.name),
            dev.net_ns_id,
            frame,
            &crate::RxMeta::default(),
            None,
        );
        ipvlan::__process_for_test();
        Ok(())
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

    /// Devices `A` and `B`, both up, with an address each.
    fn pair(&self, mode: u16, flags: u16) -> Result<(), &'static str> {
        for (name, addr) in [(A, IP_A), (B, IP_B)] {
            self.add(name, &self.0, &data(mode, flags))
                .map_err(|_| "newlink")?;
            iface::try_set_link_state(name, true).map_err(|_| "open")?;
            address(name, addr).map_err(|_| "address")?;
        }
        ipvlan::__process_for_test();
        let _ = wire();
        Ok(())
    }
}

impl Drop for Below {
    fn drop(&mut self) {
        ipvlan::__reset_for_test();
        iface::unregister(&self.0);
        crate::macvlan::__hold_broadcasts_for_test(false);
        let _ = wire();
    }
}

fn address(name: &str, addr: [u8; 4]) -> Result<(), crate::AdminError> {
    let admin = crate::stack::kernel_admin(name).ok_or(crate::AdminError::NoIface)?;
    admin.add_ipv4(addr, 24)
}

fn data(mode: u16, flags: u16) -> Vec<u8> {
    let mut out = Vec::new();
    crate::macvlan::put(&mut out, IFLA_IPVLAN_MODE, &mode.to_ne_bytes());
    crate::macvlan::put(&mut out, IFLA_IPVLAN_FLAGS, &flags.to_ne_bytes());
    out
}

/// An IPv4 packet of an experimental protocol. The IP stack drops one that is
/// not `sound`, for its header checksum, after ipvlan has seen the addresses.
fn packet(macs: ([u8; 6], [u8; 6]), src: [u8; 4], dst: [u8; 4], sound: bool) -> [u8; 60] {
    let mut frame = [0u8; 60];
    frame[..6].copy_from_slice(&macs.0);
    frame[6..12].copy_from_slice(&macs.1);
    frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    frame[14] = 0x45;
    frame[16..18].copy_from_slice(&46u16.to_be_bytes());
    frame[22] = 64;
    frame[23] = 253;
    frame[26..30].copy_from_slice(&src);
    frame[30..34].copy_from_slice(&dst);
    let sum = crate::pkt::ip_checksum(&frame[14..34]);
    let sum = if sound { sum } else { !sum };
    frame[24..26].copy_from_slice(&sum.to_be_bytes());
    frame
}

/// A broadcast of an experimental ethertype, for no protocol.
fn broadcast(src: [u8; 6]) -> [u8; 60] {
    let mut frame = [0u8; 60];
    frame[..6].copy_from_slice(&BROADCAST);
    frame[6..12].copy_from_slice(&src);
    frame[12..14].copy_from_slice(&0x88b5u16.to_be_bytes());
    frame
}

/// What `A` and `B` received while `run` ran.
fn during(run: impl FnOnce() -> Result<(), &'static str>) -> Result<(u64, u64), &'static str> {
    let count = |name| iface::lookup(name).map_or(0, |dev| dev.stats.rx_packets);
    let before = (count(A), count(B));
    run()?;
    Ok((count(A) - before.0, count(B) - before.1))
}

/// `frame` leaves `A`. Whether it was taken shows in the statistics.
fn send(frame: &[u8]) -> Result<(), &'static str> {
    let dev = iface::lookup(A).ok_or("no ipvlan device")?;
    let _ = dev.xmit(frame);
    ipvlan::__process_for_test();
    Ok(())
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
        // `ipvlan_open` has the flag by the mode.
        let before = ipvlan::is_noarp(A);
        iface::try_set_link_state(A, true).map_err(|_| "open")?;
        if (IPVLAN_LINK_OPS.fill_info)(A) != Some(l3.clone()) || before || !ipvlan::is_noarp(A) {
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
        if iface::try_set_mac(A, OUTSIDE) != Err(95) {
            return Err("an address of its own not -EOPNOTSUPP");
        }
        let change = IPVLAN_LINK_OPS.changelink.ok_or("changelink")?;
        let private = data(IPVLAN_MODE_L2, IPVLAN_F_PRIVATE);
        change(A, Some(&private)).map_err(|_| "change")?;
        if (IPVLAN_LINK_OPS.fill_info)(B) != Some(private) || ipvlan::is_noarp(B) {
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

/// `ipvlan_xmit_mode_l2`, `ipvlan_handle_mode_l2` and
/// `ipvlan_process_multicast`: a packet goes to the device that has its address,
/// a broadcast to every other one and to the wire.
fn smoke_ipvlan_l2_goes_by_the_ip_address() -> TestResult {
    // The flags, and where a packet from A to B goes: A, B, the wire.
    let expected = [
        (0, (0, 1, 0)),
        (IPVLAN_F_PRIVATE, (0, 0, 0)),
        (IPVLAN_F_VEPA, (0, 0, 1)),
    ];
    let near = (LOWER_MAC, LOWER_MAC);
    let from_outside = (LOWER_MAC, OUTSIDE);
    for (flags, unicast) in expected {
        let below = Below::new();
        let run = (|| {
            below.pair(IPVLAN_MODE_L2, flags)?;
            let got = during(|| send(&packet(near, IP_A, IP_B, false)))?;
            if (got.0, got.1, wire().len()) != unicast {
                return Err("a packet between two devices went elsewhere");
            }
            let got = during(|| send(&broadcast(LOWER_MAC)))?;
            if (got.0, got.1, wire().len()) != (0, 1, 1) {
                return Err("a broadcast did not reach the other device and the wire");
            }
            if during(|| below.receive(&broadcast(OUTSIDE)))? != (1, 1) {
                return Err("a broadcast from outside did not reach both");
            }
            let mut returned = packet(near, IP_A, IP_B, false);
            returned[..6].copy_from_slice(&BROADCAST);
            if during(|| below.receive(&returned))? != (0, 0) {
                return Err("a device's own broadcast was copied again");
            }
            let to = |dst| packet(from_outside, IP_OUTSIDE, dst, false);
            if during(|| below.receive(&to(IP_B)))? != (0, 1)
                || during(|| below.receive(&to(IP_FAR)))? != (0, 0)
            {
                return Err("a packet did not go by its IP address");
            }
            let dropped = || iface::lookup(B).map_or(0, |dev| dev.stats.rx_otherhost_dropped);
            let before = dropped();
            below.receive(&packet((ELSEWHERE, OUTSIDE), IP_OUTSIDE, IP_B, true))?;
            if dropped() != before + 1 {
                return Err("a packet for another station was taken for the device's");
            }
            iface::set_link_state(B, false);
            if during(|| below.receive(&to(IP_B)))? != (0, 0) {
                return Err("a device that is down received");
            }
            Ok(())
        })();
        if run.is_err() {
            return result(run);
        }
    }
    TestResult::Pass
}
kernel_test_in!("net/ipvlan", smoke_ipvlan_l2_goes_by_the_ip_address);

/// `ipvlan_xmit_mode_l3` and `ipvlan_process_outbound`: the lower device's
/// namespace routes what no device here has the address of, and nothing that is a
/// broadcast.
fn smoke_ipvlan_l3_is_routed_by_the_lower_device() -> TestResult {
    let below = Below::new();
    result((|| {
        below.pair(IPVLAN_MODE_L3, 0)?;
        address(&below.0, [198, 51, 100, 1]).map_err(|_| "address of the lower device")?;
        crate::arp_cache::insert(&below.0, IP_FAR, OUTSIDE);
        let _ = wire();
        let near = (LOWER_MAC, LOWER_MAC);
        let got = during(|| send(&packet(near, IP_A, IP_B, false)))?;
        if got != (0, 1) || !wire().is_empty() {
            return Err("a packet between two devices went elsewhere");
        }
        let far = packet(near, IP_A, IP_FAR, true);
        if during(|| send(&far))? != (0, 0) {
            return Err("a packet for another host was received here");
        }
        let sent = wire();
        let mut want = far.to_vec();
        want[..6].copy_from_slice(&OUTSIDE);
        if sent.len() != 1 || sent[0][..34] != want[..34] {
            return Err("the packet did not leave by the lower device's route");
        }
        send(&broadcast(LOWER_MAC))?;
        if !wire().is_empty() {
            return Err("a broadcast left in a routed mode");
        }
        let from_outside = (LOWER_MAC, OUTSIDE);
        let back = packet(from_outside, IP_FAR, IP_A, false);
        if during(|| below.receive(&back))? != (1, 0) {
            return Err("the answer did not reach the sender");
        }
        Ok(())
    })())
}
kernel_test_in!("net/ipvlan", smoke_ipvlan_l3_is_routed_by_the_lower_device);

/// `ipvlan_l3_rcv` and `ipvlan_nf_input`: in mode `l3s` a packet reaches the
/// device by way of the lower device's IP receive path, which drops one whose
/// header is wrong.
fn smoke_ipvlan_l3s_receives_after_the_lower_device() -> TestResult {
    let below = Below::new();
    result((|| {
        below.pair(IPVLAN_MODE_L3S, 0)?;
        let to_a = |sound| packet((LOWER_MAC, OUTSIDE), IP_OUTSIDE, IP_A, sound);
        if during(|| below.receive(&to_a(false)))? != (0, 0) {
            return Err("a packet with a wrong header checksum was received");
        }
        if during(|| below.receive(&to_a(true)))? != (1, 0) {
            return Err("a packet did not reach the device with its address");
        }
        Ok(())
    })())
}
kernel_test_in!(
    "net/ipvlan",
    smoke_ipvlan_l3s_receives_after_the_lower_device
);

/// `ipvlan_process_v6_outbound` and `ipvlan_l3_rcv`: an IPv6 packet of a device
/// in mode `l3s` leaves by the route of the lower device's namespace, and each way
/// it meets the hooks of that namespace.
fn smoke_ipvlan_l3s_ipv6_meets_the_hooks() -> TestResult {
    use crate::ipv6::ndp;
    use crate::netfilter::filter;
    const NFPROTO_INET: u8 = 1;
    let ip = |net: u8, host: u8| {
        let mut addr = [0u8; 16];
        addr[..5].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, net]);
        addr[15] = host;
        addr
    };
    let (own, lower, far) = (ip(1, 1), ip(2, 1), ip(2, 7));
    // Of an experimental protocol.
    let packet = |macs: ([u8; 6], [u8; 6]), src: [u8; 16], dst: [u8; 16]| {
        let mut frame = [0u8; 62];
        frame[..6].copy_from_slice(&macs.0);
        frame[6..12].copy_from_slice(&macs.1);
        frame[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
        frame[14] = 0x60;
        (frame[19], frame[20], frame[21]) = (8, 253, 64);
        frame[22..38].copy_from_slice(&src);
        frame[38..54].copy_from_slice(&dst);
        frame
    };
    let sent = packet((LOWER_MAC, LOWER_MAC), own, far);
    let arriving = packet((LOWER_MAC, OUTSIDE), far, own);
    let below = Below::new();
    crate::netfilter::__reset_all_for_test();
    filter::init_all_default_hooks();
    let run = (|| {
        below.pair(IPVLAN_MODE_L3S, 0)?;
        for (name, addr) in [(A, own), (below.0.as_str(), lower)] {
            let admin = crate::stack::kernel_admin(name).ok_or("no device")?;
            let added = admin.add_ipv6(addr, 64, Default::default());
            added.map_err(|_| "IPv6 address")?;
        }
        ndp::neigh_upsert(ndp::Neigh {
            iface: below.0.clone(),
            ip: far,
            mac: Some(OUTSIDE),
            state: ndp::NeighState::Reachable,
            is_router: false,
            deadline_ns: 0,
        });
        // The hook of a chain that drops everything, and whether a packet still
        // arrives and leaves. Hooks 0, 1, 3 and 4: prerouting, input, output and
        // postrouting.
        for (hook, arrives, leaves) in [
            (None, true, true),
            (Some(0), false, true),
            (Some(1), false, true),
            (Some(3), true, false),
            (Some(4), true, false),
        ] {
            filter::__reset_for_test();
            if hook.is_some_and(|hook| !crate::netlink_nft_tests::drop_all(0, NFPROTO_INET, hook)) {
                return Err("no chain that drops");
            }
            if during(|| below.receive(&arriving))? != (u64::from(arrives), 0) {
                return Err("a packet did not go by the hooks on its way in");
            }
            let _ = wire();
            send(&sent)?;
            let left = wire().iter().any(|frame| frame[..6] == OUTSIDE);
            if left != leaves {
                return Err("a packet did not go by the hooks on its way out");
            }
        }
        Ok(())
    })();
    crate::netfilter::__reset_all_for_test();
    result(run)
}
kernel_test_in!("net/ipvlan", smoke_ipvlan_l3s_ipv6_meets_the_hooks);

/// `ipvlan_addr4_validator_event` and `ipvlan_addr6_validator_event`: no two
/// devices on one lower device have one address.
fn smoke_ipvlan_addresses_are_unique() -> TestResult {
    let below = Below::new();
    result((|| {
        let in_use = Err(crate::AdminError::DeviceError(98));
        below.pair(IPVLAN_MODE_L3, 0)?;
        if address(B, IP_A) != in_use {
            return Err("an IPv4 address of another device not -EADDRINUSE");
        }
        let v6 = |name| {
            let mut addr = [0u8; 16];
            addr[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
            addr[15] = 0x69;
            let admin = crate::stack::kernel_admin(name).ok_or(crate::AdminError::NoIface)?;
            admin.add_ipv6(addr, 64, Default::default())
        };
        if v6(A).is_err() || v6(B) != in_use || v6(A).is_err() {
            return Err("an IPv6 address of another device not -EADDRINUSE");
        }
        // Another lower device's have nothing to do with these.
        address(&below.0, IP_A).map_err(|_| "address of the lower device")
    })())
}
kernel_test_in!("net/ipvlan", smoke_ipvlan_addresses_are_unique);

/// `ipvlan_device_event`: MTU, carrier and address are the lower device's, and
/// the devices go with it.
fn smoke_ipvlan_follows_the_lower_device() -> TestResult {
    let below = Below::new();
    result((|| {
        below.pair(IPVLAN_MODE_L2, 0)?;
        let of = |name| iface::lookup(name).ok_or("no ipvlan device");
        iface::try_set_mtu(&below.0, 1400).map_err(|_| "MTU")?;
        iface::try_set_mac(&below.0, OUTSIDE).map_err(|_| "address")?;
        iface::set_link_metadata(&below.0, false, None, None);
        iface::linkwatch_run_queue();
        for dev in [of(A)?, of(B)?] {
            if dev.mtu != 1400 || dev.mac != OUTSIDE || dev.carrier {
                return Err("a device did not follow its lower device");
            }
        }
        iface::unregister(&below.0);
        if iface::lookup(A).is_some() || iface::lookup(B).is_some() || ipvlan::is_ipvlan(A) {
            return Err("a device outlived its lower device");
        }
        Ok(())
    })())
}
kernel_test_in!("net/ipvlan", smoke_ipvlan_follows_the_lower_device);
