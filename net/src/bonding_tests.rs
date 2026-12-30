// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Bonding devices (`drivers/net/bonding`): creation through the
//! `bond` rtnl kind, enslaving, the options, the datapath modes, the MII
//! monitor with active-backup failover, RX delivery on the bond, and
//! release restoring the slave.
//!
//! The works stay off their timers here ([`setup`]); a test runs the rounds
//! of the monitor itself with [`poll`].

#![allow(dead_code)]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use crate::bonding;
use crate::iface;
use crate::iface::flags::IFF_POINTOPOINT;
use crate::iface::ARPHRD_NONE;
use crate::netlink_route::link_ops::{rtnl_link_ops_get, LinkReq};
use crate::netlink_route::{IFF_BROADCAST, IFF_MULTICAST, IFF_NOARP};
use crate::raw_sock::ARPHRD_ETHER;
use crate::rx_mode::BusyDriver;
use crate::tun_pi::{tun_detach, tun_read, tun_set_iff, TunCaller, IFF_NO_PI, IFF_TUN};

const BOND: &str = "bondt0";
const S0: &str = "bondts0";
const S1: &str = "bondts1";
const MAC0: [u8; 6] = [0x02, 0, 0, 0, 0xb0, 0x01];
const MAC1: [u8; 6] = [0x02, 0, 0, 0, 0xb0, 0x02];
const PEER: [u8; 6] = [0x02, 0, 0, 0, 0xb0, 0x09];

/// The other end of an 802.3ad bond: a second one, cabled S0 to P0 and S1 to
/// P1 by [`lacp_ticks`].
const PEER_BOND: &str = "bondt1";
const P0: &str = "bondtp0";
const P1: &str = "bondtp1";
const PMAC0: [u8; 6] = [0x02, 0, 0, 0, 0xb0, 0x11];
const PMAC1: [u8; 6] = [0x02, 0, 0, 0, 0xb0, 0x12];

type Tx = IrqSafeSpinLock<Vec<Vec<u8>>>;
static TX0: Tx = IrqSafeSpinLock::new(Vec::new());
static TX1: Tx = IrqSafeSpinLock::new(Vec::new());
static PTX0: Tx = IrqSafeSpinLock::new(Vec::new());
static PTX1: Tx = IrqSafeSpinLock::new(Vec::new());

fn capture0(frame: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
    TX0.lock().push(frame.to_vec());
    Ok(())
}
fn capture1(frame: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
    TX1.lock().push(frame.to_vec());
    Ok(())
}
fn peer_capture0(frame: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
    PTX0.lock().push(frame.to_vec());
    Ok(())
}
fn peer_capture1(frame: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
    PTX1.lock().push(frame.to_vec());
    Ok(())
}

fn attr(out: &mut Vec<u8>, kind: u16, payload: &[u8]) {
    let len = 4 + payload.len();
    out.extend_from_slice(&(len as u16).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(payload);
    out.resize(out.len() + ((len + 3) & !3) - len, 0);
}

/// `mode <mode> miimon 100` and more attributes.
fn bond_data_with(mode: u8, more: &[(u16, &[u8])]) -> Vec<u8> {
    let mut data = Vec::new();
    attr(&mut data, bonding::IFLA_BOND_MODE, &[mode]);
    attr(&mut data, bonding::IFLA_BOND_MIIMON, &100u32.to_ne_bytes());
    for (kind, payload) in more {
        attr(&mut data, *kind, payload);
    }
    data
}

fn bond_data(mode: u8) -> Vec<u8> {
    bond_data_with(mode, &[])
}

fn req(name: &str) -> LinkReq<'_> {
    LinkReq {
        ifname: Some(name),
        ..LinkReq::default()
    }
}

/// Two down slaves and a bond of `mode`, nothing enslaved yet.
fn setup(mode: u8) -> Result<(), &'static str> {
    setup_with(mode, &[])
}

fn setup_with(mode: u8, more: &[(u16, &[u8])]) -> Result<(), &'static str> {
    bonding::__set_manual_works_for_test(true);
    bonding::__reset_for_test();
    iface::unregister(BOND);
    iface::unregister(S0);
    iface::unregister(S1);
    TX0.lock().clear();
    TX1.lock().clear();
    iface::register(S0, MAC0, capture0);
    iface::register(S1, MAC1, capture1);
    newlink(&bond_data_with(mode, more)).map_err(|_| "bond newlink")
}

/// `ip link add bondt0 type bond ...`.
fn newlink(data: &[u8]) -> Result<(), i32> {
    newlink_as(BOND, data)
}

fn newlink_as(name: &str, data: &[u8]) -> Result<(), i32> {
    let ops = rtnl_link_ops_get("bond").ok_or(-1)?;
    (ops.validate)(&req(name), Some(data))?;
    (ops.newlink)(&req(name), Some(data)).map(|_| ())
}

/// `ip link add link bondt0 name <name> type vlan id <vid>`.
fn add_vlan(name: &str, vid: u16) -> Result<(), i32> {
    let mut data = Vec::new();
    attr(&mut data, 1, &vid.to_ne_bytes());
    let ops = rtnl_link_ops_get("vlan").ok_or(-1)?;
    let req = LinkReq {
        ifname: Some(name),
        link: iface::ifindex_of(BOND),
        ..LinkReq::default()
    };
    (ops.newlink)(&req, Some(&data)).map(|_| ())
}

fn teardown() {
    bonding::__reset_for_test();
    bonding::__set_manual_works_for_test(false);
    iface::unregister(S0);
    iface::unregister(S1);
    iface::unregister(P0);
    iface::unregister(P1);
}

/// Report carrier, at 1000 Mbit/s full duplex, or its loss.
fn carrier(name: &str, on: bool) {
    let duplex = on.then_some(iface::LinkDuplex::Full);
    iface::set_link_metadata(name, on, on.then_some(1000), duplex);
}

/// A new link of 10 Gbit/s. The bond hears of the speed with the carrier: a
/// link has to go down to change it.
fn faster(name: &str) -> Result<(), &'static str> {
    carrier(name, false);
    poll(1)?;
    iface::set_link_metadata(name, true, Some(10_000), Some(iface::LinkDuplex::Full));
    poll(1)
}

/// `n` rounds of the MII monitor.
fn poll(n: usize) -> Result<(), &'static str> {
    // Held so that no other owner makes the monitor put its round off.
    let _rtnl = crate::rtnl::rtnl_lock();
    for _ in 0..n {
        bonding::__mii_monitor_for_test(BOND).ok_or("the monitor stopped")?;
    }
    Ok(())
}

/// The active slave's name, empty for none.
fn active() -> String {
    bonding::bond_info(BOND)
        .and_then(|(_, _, active, _)| iface::lookup_uid(active))
        .map(|d| d.name)
        .unwrap_or_default()
}

fn expect_active(name: &str, why: &'static str) -> Result<(), &'static str> {
    if active() == name {
        Ok(())
    } else {
        Err(why)
    }
}

/// `echo <value> > /sys/class/net/bondt0/bonding/<attr>`.
fn store(attr: &str, value: &str) -> Result<(), i32> {
    bonding::bonding_sysfs_store(BOND, attr, value.as_bytes())
}

fn show(attr: &str) -> String {
    bonding::bonding_sysfs_show(BOND, attr, true).unwrap_or_default()
}

fn mac_of(name: &str) -> [u8; 6] {
    iface::lookup(name).map(|d| d.mac).unwrap_or_default()
}

/// Enslave both slaves, which opens them, and bring the bond up.
fn enslave_and_up() -> Result<(), &'static str> {
    carrier(S0, true);
    carrier(S1, true);
    bonding::enslave(BOND, S0).map_err(|_| "enslave s0")?;
    bonding::enslave(BOND, S1).map_err(|_| "enslave s1")?;
    if !iface::set_link_state(BOND, true) {
        return Err("bond up");
    }
    Ok(())
}

fn frame(dst: [u8; 6]) -> Vec<u8> {
    let mut f = alloc::vec![0u8; 60];
    f[..6].copy_from_slice(&dst);
    f[6..12].copy_from_slice(&MAC0);
    f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    f
}

fn xmit_bond(dst: [u8; 6]) -> Result<(), &'static str> {
    iface::lookup(BOND)
        .ok_or("bond gone")?
        .xmit(&frame(dst))
        .map_err(|_| "bond xmit")
}

fn result(r: Result<(), &'static str>) -> TestResult {
    teardown();
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}

fn smoke_bond_create_enslave_release() -> TestResult {
    result((|| {
        setup(bonding::BOND_MODE_ACTIVEBACKUP)?;
        // No carrier before the first slave, and a random address
        // (`bond_init`: "Ensure valid dev_addr"; this test used to expect
        // none).
        let dev = iface::lookup(BOND).ok_or("bond missing")?;
        if dev.carrier || dev.mac[0] & 3 != 2 || dev.addr_assign_type != 1 {
            return Err("new bond has carrier or no random address");
        }
        // "Device can not be enslaved while up": -EPERM (this test used to
        // expect -EBUSY).
        iface::set_link_state(S0, true);
        if bonding::enslave(BOND, S0) != Err(1) {
            return Err("enslaving an up slave not -EPERM");
        }
        iface::set_link_state(S0, false);
        if bonding::enslave(BOND, BOND) != Err(1) {
            return Err("enslaving the bond to itself not -EPERM");
        }
        // A smaller slave MTU is replaced by the bond's, restored later.
        iface::try_set_mtu(S1, 1400).map_err(|_| "slave mtu")?;
        enslave_and_up()?;
        // The bond stole the first slave's address; both slaves carry it.
        if iface::lookup(BOND).map(|d| d.mac) != Some(MAC0)
            || iface::lookup(S0).map(|d| d.mac) != Some(MAC0)
            || iface::lookup(S1).map(|d| d.mac) != Some(MAC0)
        {
            return Err("bond/slave addresses not unified on the first slave");
        }
        if !iface::lookup(S0).is_some_and(|d| d.link_up)
            || !iface::lookup(S1).is_some_and(|d| d.link_up)
        {
            return Err("enslaving did not open the slaves");
        }
        if iface::lookup(S1).map(|d| d.mtu) != Some(1500) {
            return Err("slave MTU not raised to the bond MTU");
        }
        if !iface::lookup(BOND).is_some_and(|d| d.carrier) {
            return Err("bond without carrier with usable slaves");
        }
        // Master adjacency is visible to dumps.
        let s0 = iface::lookup(S0).ok_or("s0 gone")?;
        let bond = iface::lookup(BOND).ok_or("bond gone")?;
        if crate::netdev_adj::netdev_master_upper_dev_get(s0.uid) != Some(bond.uid) {
            return Err("slave master adjacency missing");
        }
        if bonding::enslave(BOND, S0) != Err(16) {
            return Err("re-enslaving not -EBUSY");
        }
        // fill_info carries mode/miimon/active slave.
        let ops = rtnl_link_ops_get("bond").ok_or("ops")?;
        let info = (ops.fill_info)(BOND).ok_or("fill_info")?;
        if !info
            .windows(1)
            .any(|w| w == [bonding::BOND_MODE_ACTIVEBACKUP])
        {
            return Err("fill_info lacks the mode");
        }
        // Release closes the slave, restores address and MTU and drops the
        // adjacency.
        bonding::release_slave(BOND, S1).map_err(|_| "release s1")?;
        if iface::lookup(S1).map(|d| (d.mac, d.mtu, d.link_up)) != Some((MAC1, 1400, false)) {
            return Err("released slave not closed with its address and MTU");
        }
        if bonding::release_slave(BOND, S1) != Err(22) {
            return Err("releasing a device that is no slave not -EINVAL");
        }
        let s1 = iface::lookup(S1).ok_or("s1 gone")?;
        if crate::netdev_adj::netdev_master_upper_dev_get(s1.uid).is_some() {
            return Err("released slave still has a master");
        }
        // Without a slave the bond gets a random address again.
        bonding::release_slave(BOND, S0).map_err(|_| "release s0")?;
        let dev = iface::lookup(BOND).ok_or("bond gone")?;
        if dev.carrier || dev.mac == MAC0 || dev.addr_assign_type != 1 {
            return Err("the empty bond kept its last slave's address or carrier");
        }
        Ok(())
    })())
}
kernel_test_in!("net/bonding", smoke_bond_create_enslave_release);

fn smoke_bond_proc_dev_show() -> TestResult {
    result((|| {
        setup(bonding::BOND_MODE_ACTIVEBACKUP)?;
        enslave_and_up()?;
        let text = bonding::proc_dev_show(BOND, true);
        for want in [
            // `bond_info_show_header` prints UTS_RELEASE, not a version of
            // the driver's own, which this test used to expect.
            "Ethernet Channel Bonding Driver: v7.0.0-narf\n",
            "Bonding Mode: fault-tolerance (active-backup)",
            "MII Status: up",
            "MII Polling Interval (ms): 100",
            "Slave Interface: bondts0",
            "Slave Interface: bondts1",
            "Permanent HW addr: 02:00:00:00:b0:01",
        ] {
            if !text.contains(want) {
                return Err("proc bonding show missing a line");
            }
        }
        if !bonding::proc_dev_show("no-such-bond", true).is_empty() {
            return Err("proc bonding show for missing bond not empty");
        }
        Ok(())
    })())
}
kernel_test_in!("net/bonding", smoke_bond_proc_dev_show);

fn smoke_bond_modes_datapath() -> TestResult {
    result((|| {
        // balance-rr alternates slaves.
        setup(bonding::BOND_MODE_ROUNDROBIN)?;
        enslave_and_up()?;
        for _ in 0..4 {
            xmit_bond(PEER)?;
        }
        if TX0.lock().len() != 2 || TX1.lock().len() != 2 {
            return Err("balance-rr did not alternate");
        }
        teardown();

        // broadcast sends on every usable slave.
        setup(bonding::BOND_MODE_BROADCAST)?;
        enslave_and_up()?;
        xmit_bond(PEER)?;
        if TX0.lock().len() != 1 || TX1.lock().len() != 1 {
            return Err("broadcast did not send on both slaves");
        }
        teardown();

        // balance-xor is stable per destination.
        setup(bonding::BOND_MODE_XOR)?;
        enslave_and_up()?;
        for _ in 0..4 {
            xmit_bond(PEER)?;
        }
        let (a, b) = (TX0.lock().len(), TX1.lock().len());
        if a + b != 4 || (a != 0 && b != 0) {
            return Err("balance-xor not stable for one destination");
        }
        Ok(())
    })())
}
kernel_test_in!("net/bonding", smoke_bond_modes_datapath);

fn smoke_bond_active_backup_failover_and_rx() -> TestResult {
    result((|| {
        setup(bonding::BOND_MODE_ACTIVEBACKUP)?;
        enslave_and_up()?;
        crate::tcp_stack::init();
        let (_, _, active, _) = bonding::bond_info(BOND).ok_or("bond_info")?;
        let s0 = iface::uid_of(S0).ok_or("s0 index")?;
        if active != s0 {
            return Err("first slave not active");
        }
        xmit_bond(PEER)?;
        if TX0.lock().len() != 1 || !TX1.lock().is_empty() {
            return Err("active-backup sent on the wrong slave");
        }
        // RX on the active slave is delivered on the bond; RX on the
        // backup stays there (`bond_should_deliver_exact_match`).
        let rx_before = iface::lookup(BOND).map(|d| d.stats.rx_packets).unwrap_or(0);
        let mut f = frame(MAC0);
        let slave = iface::lookup(S0).ok_or("s0 gone")?;
        let r = iface::run_rx_handler(&slave, &mut f, &crate::RxMeta::default(), None);
        if r != iface::RxHandlerResult::Consumed {
            return Err("slave rx_handler did not consume");
        }
        let mut f = frame(MAC0);
        let backup = iface::lookup(S1).ok_or("s1 gone")?;
        let r = iface::run_rx_handler(&backup, &mut f, &crate::RxMeta::default(), None);
        if r != iface::RxHandlerResult::Exact {
            return Err("a frame on the backup is not left to sockets bound to it");
        }
        // Link-local frames, LLDP here, are for the slave's own stack.
        let mut f = frame([0x01, 0x80, 0xc2, 0, 0, 0x0e]);
        let r = iface::run_rx_handler(&backup, &mut f, &crate::RxMeta::default(), None);
        if r != iface::RxHandlerResult::Pass(None) {
            return Err("LLDP on the backup did not stay with the slave");
        }
        let rx_after = iface::lookup(BOND).map(|d| d.stats.rx_packets).unwrap_or(0);
        if rx_after != rx_before + 1 {
            return Err("bond RX count did not take exactly the active slave frame");
        }
        // Carrier loss on the active slave fails over at the next round of
        // the monitor (this test used to expect it at once).
        carrier(S0, false);
        expect_active(S0, "failover without the monitor")?;
        poll(1)?;
        expect_active(S1, "no failover on carrier loss")?;
        if !iface::lookup(BOND).is_some_and(|d| d.carrier) {
            return Err("bond carrier lost while backup usable");
        }
        xmit_bond(PEER)?;
        if TX1.lock().len() != 1 {
            return Err("post-failover frame not on the backup");
        }
        // Both slaves down: no carrier, transmit drops.
        carrier(S1, false);
        poll(1)?;
        if iface::lookup(BOND).is_some_and(|d| d.carrier) {
            return Err("bond carrier with no usable slave");
        }
        if xmit_bond(PEER).is_ok() {
            return Err("transmit with no usable slave succeeded");
        }
        Ok(())
    })())
}
kernel_test_in!("net/bonding", smoke_bond_active_backup_failover_and_rx);

fn smoke_bond_unsupported_mode_refused() -> TestResult {
    result((|| {
        bonding::__set_manual_works_for_test(true);
        bonding::__reset_for_test();
        iface::unregister(BOND);
        // Every mode has a transmit path. The next number is no mode; the
        // option table says so when the bond is made, and the bond goes
        // again.
        for mode in bonding::BOND_MODE_ROUNDROBIN..=bonding::BOND_MODE_ALB {
            newlink(&bond_data(mode)).map_err(|_| "a bonding mode was refused")?;
            bonding::__reset_for_test();
        }
        for mode in [bonding::BOND_MODE_ALB + 1, 9] {
            if newlink(&bond_data(mode)) != Err(22) || iface::lookup(BOND).is_some() {
                return Err("out-of-range mode not -EINVAL, or it left a device");
            }
        }
        // ARP monitoring excludes `miimon` in one request (this test used to
        // expect -EOPNOTSUPP for ARP monitoring alone).
        let arp = |ms: u32| {
            let mut data = Vec::new();
            attr(
                &mut data,
                bonding::IFLA_BOND_ARP_INTERVAL,
                &ms.to_ne_bytes(),
            );
            data
        };
        newlink(&arp(1000)).map_err(|_| "arp_interval was refused")?;
        bonding::__reset_for_test();
        let mut both = bond_data(bonding::BOND_MODE_ACTIVEBACKUP);
        both.extend_from_slice(&arp(1000));
        if newlink(&both) != Err(22) {
            return Err("arp_interval with miimon not -EINVAL");
        }
        // Off is what every bond has.
        newlink(&arp(0)).map_err(|_| "arp_interval 0 was refused")
    })())
}
kernel_test_in!("net/bonding", smoke_bond_unsupported_mode_refused);

/// One rtnetlink request (`RTM_NEWLINK` family) and its ACK errno.
fn rtnl(msg_type: u16, flags: u16, ifindex: u32, attrs: &[(u16, Vec<u8>)]) -> i32 {
    let mut body = alloc::vec![0u8; 16];
    body[4..8].copy_from_slice(&(ifindex as i32).to_ne_bytes());
    for (kind, payload) in attrs {
        attr(&mut body, *kind, payload);
    }
    let mut msg = Vec::new();
    msg.extend_from_slice(&((16 + body.len()) as u32).to_ne_bytes());
    msg.extend_from_slice(&msg_type.to_ne_bytes());
    msg.extend_from_slice(&flags.to_ne_bytes());
    msg.extend_from_slice(&7u32.to_ne_bytes());
    msg.extend_from_slice(&0u32.to_ne_bytes());
    msg.extend_from_slice(&body);
    let options = crate::netlink_route::ReplyOptions {
        net_admin: true,
        ..Default::default()
    };
    let replies =
        crate::netlink_route::build_replies_with_options(&msg, None, options).unwrap_or_default();
    replies
        .first()
        .and_then(|r| r.get(16..20))
        .map_or(i32::MIN, |e| i32::from_ne_bytes(e.try_into().unwrap()))
}

fn smoke_bond_rtnetlink_master() -> TestResult {
    result((|| {
        const OTHER: &str = "bondt1";
        bonding::__set_manual_works_for_test(true);
        bonding::__reset_for_test();
        iface::unregister(BOND);
        iface::unregister(S0);
        iface::unregister(S1);
        iface::register(S0, MAC0, capture0);
        iface::register(S1, MAC1, capture1);
        use crate::netlink_route as rt;
        // ip link add bondt0 type bond mode active-backup miimon 100
        let mut info = Vec::new();
        attr(&mut info, 1, b"bond\0");
        attr(&mut info, 2, &bond_data(bonding::BOND_MODE_ACTIVEBACKUP));
        let mut name = Vec::from(BOND.as_bytes());
        name.push(0);
        let err = rtnl(
            rt::RTM_NEWLINK,
            1 | 4 | 0x400 | 0x200, // REQUEST|ACK|CREATE|EXCL
            0,
            &[(rt::IFLA_IFNAME, name), (rt::IFLA_LINKINFO, info)],
        );
        if err != 0 || !bonding::is_bond_master(BOND) {
            return Err("RTM_NEWLINK type bond did not create the bond");
        }
        let bond_idx = iface::ifindex_of(BOND).ok_or("bond index")?;
        let s0_idx = iface::ifindex_of(S0).ok_or("s0 index")?;
        // ip link set bondts0 master bondt0
        let err = rtnl(
            rt::RTM_NEWLINK,
            1 | 4,
            s0_idx,
            &[(rt::IFLA_MASTER, bond_idx.to_ne_bytes().to_vec())],
        );
        if err != 0 || bonding::bond_of_slave(S0).as_deref() != Some(BOND) {
            return Err("IFLA_MASTER did not enslave");
        }
        // A master that is not a bond is -EOPNOTSUPP, not a silent no-op.
        let s1_idx = iface::ifindex_of(S1).ok_or("s1 index")?;
        let err = rtnl(
            rt::RTM_NEWLINK,
            1 | 4,
            s1_idx,
            &[(rt::IFLA_MASTER, s0_idx.to_ne_bytes().to_vec())],
        );
        if err != -95 {
            return Err("non-bond master not -EOPNOTSUPP");
        }
        // Nor is an index of no device.
        let master = |slave: u32, index: u32| {
            let attrs = [(rt::IFLA_MASTER, index.to_ne_bytes().to_vec())];
            rtnl(rt::RTM_NEWLINK, 1 | 4, slave, &attrs)
        };
        if master(s1_idx, 0x7fff_fff0) != -22 {
            return Err("a master that does not exist not -EINVAL");
        }
        // Another master: the slave leaves the first one (`do_set_master`).
        bonding::masters_store(0, b"+bondt1").map_err(|_| "second bond")?;
        let other_idx = iface::ifindex_of(OTHER).ok_or("second bond index")?;
        if master(s0_idx, other_idx) != 0
            || bonding::bond_of_slave(S0).as_deref() != Some(OTHER)
            || !bonding::bond_info(BOND).is_some_and(|(_, _, _, slaves)| slaves.is_empty())
        {
            return Err("a new master did not take the slave from the old one");
        }
        // A bond can be the slave of another, but not in a circle.
        if master(other_idx, bond_idx) != 0
            || bonding::bond_of_slave(OTHER).as_deref() != Some(BOND)
        {
            return Err("a bond was not enslaved to a bond");
        }
        if bonding::enslave(OTHER, BOND) != Err(16) {
            return Err("bonds enslaved to each other");
        }
        // ip link add bondt2 master bondt0 type bond: made and enslaved, or
        // not made at all.
        let create = |index: u32| {
            let mut info = Vec::new();
            attr(&mut info, 1, b"bond\0");
            let attrs = [
                (rt::IFLA_IFNAME, b"bondt2\0".to_vec()),
                (rt::IFLA_LINKINFO, info),
                (rt::IFLA_MASTER, index.to_ne_bytes().to_vec()),
            ];
            rtnl(rt::RTM_NEWLINK, 1 | 4 | 0x400 | 0x200, 0, &attrs)
        };
        if create(s1_idx) != -95 || iface::lookup("bondt2").is_some() {
            return Err("a device whose master was refused was created");
        }
        if create(bond_idx) != 0 || bonding::bond_of_slave("bondt2").as_deref() != Some(BOND) {
            return Err("a device was not enslaved as it was created");
        }
        // ip link set bondts0 nomaster
        let err = rtnl(
            rt::RTM_NEWLINK,
            1 | 4,
            s0_idx,
            &[(rt::IFLA_MASTER, 0u32.to_ne_bytes().to_vec())],
        );
        if err != 0 || bonding::bond_of_slave(S0).is_some() {
            return Err("nomaster did not release");
        }
        Ok(())
    })())
}
kernel_test_in!("net/bonding", smoke_bond_rtnetlink_master);

/// #4074: `/sys/class/net/bonding_masters` as `bond_sysfs.c` has it:
/// names separated by spaces on one line, nothing without a bond, `+name` /
/// `-name`, -EPERM for anything else (this test used to expect a bare
/// newline and -EINVAL), -EEXIST and -ENODEV; each network namespace has
/// its own list.
fn smoke_bond_masters_sysfs() -> TestResult {
    const OTHER_NS: u64 = 0xb0d1;
    result((|| {
        bonding::__reset_for_test();
        iface::unregister("bondm0");
        iface::unregister("bondm1");
        if !bonding::masters_show(0).is_empty() {
            return Err("masters_show without a bond is not empty");
        }
        bonding::masters_store(0, b"+bondm0\n").map_err(|_| "masters +create")?;
        bonding::masters_store(0, b"+bondm1 ignored\n").map_err(|_| "masters second +create")?;
        if !bonding::is_bond_master("bondm0") || bonding::masters_show(0) != "bondm0 bondm1\n" {
            return Err("created bonds not listed in masters_show");
        }
        if bonding::masters_store(0, b"+bondm0") != Err(17) {
            return Err("duplicate masters create not -EEXIST");
        }
        for bad in [&b"bondm0"[..], b"+", b"-", b"", b"+bad/name"] {
            if bonding::masters_store(0, bad) != Err(1) {
                return Err("malformed masters store not -EPERM");
            }
        }
        if !bonding::masters_show(OTHER_NS).is_empty()
            || bonding::masters_store(OTHER_NS, b"-bondm0") != Err(19)
            || !bonding::is_bond_master("bondm0")
        {
            return Err("another namespace lists or deletes the bond");
        }
        bonding::masters_store(0, b"-bondm0\n").map_err(|_| "masters -destroy")?;
        if bonding::is_bond_master("bondm0") || bonding::masters_show(0) != "bondm1\n" {
            return Err("destroyed bond still listed");
        }
        if bonding::masters_store(0, b"-bondm0") != Err(19) {
            return Err("destroy of absent bond not -ENODEV");
        }
        Ok(())
    })())
}
kernel_test_in!("net/bonding", smoke_bond_masters_sysfs);

/// A tag the receive core split off the bytes stays with the frame: tagged
/// VID 100 on a slave reaches `bondt0.100`, and never counts as untagged
/// traffic of the bond's own stack; an 802.1ad tag keeps its protocol.
fn smoke_bond_tagged_frame_reaches_vlan() -> TestResult {
    static SEEN: IrqSafeSpinLock<Vec<(Option<u16>, [u8; 2])>> = IrqSafeSpinLock::new(Vec::new());
    fn spy(
        _dev: &iface::NetIfaceSnapshot,
        frame: &mut [u8],
        meta: &crate::RxMeta,
        _queue: Option<u16>,
    ) -> iface::RxHandlerResult {
        SEEN.lock().push((meta.vlan_tag, [frame[12], frame[13]]));
        iface::RxHandlerResult::Consumed
    }
    const VLAN: &str = "bondt0.100";
    let r = (|| {
        iface::unregister(VLAN);
        setup(bonding::BOND_MODE_ACTIVEBACKUP)?;
        enslave_and_up()?;
        crate::tcp_stack::init();
        add_vlan(VLAN, 100).map_err(|_| "vlan newlink")?;
        if !iface::set_link_state(VLAN, true) {
            return Err("vlan up");
        }
        let rx = |name: &str| iface::lookup(name).map_or(0, |d| d.stats.rx_packets);
        let before = rx(VLAN);
        let mac = iface::lookup(BOND).ok_or("bond gone")?.mac;
        let mut f = crate::vlan_reinsert(&frame(mac), 100);
        crate::tcp_stack::rx_handler(S0, &mut f);
        if rx(VLAN) != before + 1 {
            return Err("a tagged frame did not reach the VLAN device on the bond");
        }
        // What an rx_handler is given for each kind of tag.
        iface::netdev_rx_handler_unregister(S1);
        iface::netdev_rx_handler_register(S1, spy).map_err(|_| "spy register")?;
        SEEN.lock().clear();
        let mut q = crate::vlan_reinsert(&frame(mac), 7);
        crate::tcp_stack::rx_handler(S1, &mut q);
        let mut ad = crate::vlan_reinsert(&frame(mac), 8);
        ad[12..14].copy_from_slice(&[0x88, 0xa8]);
        crate::tcp_stack::rx_handler(S1, &mut ad);
        let mut plain = frame(mac);
        crate::tcp_stack::rx_handler(S1, &mut plain);
        iface::netdev_rx_handler_unregister(S1);
        let want = alloc::vec![
            (Some(7), [0x08, 0x00]),
            (None, [0x88, 0xa8]),
            (None, [0x08, 0x00])
        ];
        if *SEEN.lock() != want {
            return Err("the rx_handler did not get the tag with its protocol");
        }
        Ok(())
    })();
    iface::unregister(VLAN);
    result(r)
}
kernel_test_in!("net/bonding", smoke_bond_tagged_frame_reaches_vlan);

/// `check_vlan_id` comes before the exact delivery of a backup slave's frame:
/// a socket bound to the slave sees a VLAN id that no device takes as
/// PACKET_OTHERHOST, an untagged and a priority-tagged frame as PACKET_HOST.
fn smoke_bond_backup_slave_socket_packet_type() -> TestResult {
    use crate::raw_sock::{PacketSock, PACKET_HOST, PACKET_OTHERHOST, SOCK_RAW};
    let sock = PacketSock::create(0, SOCK_RAW, 0, 212_992);
    let r = (|| {
        setup(bonding::BOND_MODE_ACTIVEBACKUP)?;
        enslave_and_up()?;
        crate::tcp_stack::init();
        let index = iface::ifindex_of(S1).ok_or("s1 gone")?;
        sock.bind(None, index as i32, 0x0800u16.to_be())
            .map_err(|_| "bind")?;
        let plain = frame(mac_of(S1));
        for (mut f, want) in [
            (plain.clone(), PACKET_HOST),
            (crate::vlan_reinsert(&plain, 200), PACKET_OTHERHOST),
            (crate::vlan_reinsert(&plain, 0), PACKET_HOST),
        ] {
            crate::tcp_stack::rx_handler(S1, &mut f);
            if sock.recv(false).map(|r| r.pkttype) != Ok(want) {
                return Err("wrong packet type on a backup slave");
            }
        }
        Ok(())
    })();
    sock.release();
    result(r)
}
kernel_test_in!("net/bonding", smoke_bond_backup_slave_socket_packet_type);

/// The up and down delays count rounds of the monitor
/// (`bond_miimon_inspect`), rounded down to its interval.
fn smoke_bond_updelay_downdelay() -> TestResult {
    result((|| {
        let more: [(u16, &[u8]); 2] = [
            (bonding::IFLA_BOND_UPDELAY, &250u32.to_ne_bytes()),
            (bonding::IFLA_BOND_DOWNDELAY, &200u32.to_ne_bytes()),
        ];
        setup_with(bonding::BOND_MODE_ACTIVEBACKUP, &more)?;
        if show("updelay") != "200\n" || show("downdelay") != "200\n" {
            return Err("delays not kept in monitor intervals");
        }
        enslave_and_up()?;
        let link = |name: &str| bonding::slave_info(name).map(|(link, ..)| link);
        // With an up delay a new slave goes up only after it, unless there is
        // none in use.
        poll(3)?;
        expect_active(S0, "first slave not active")?;
        if link(S0) != Some(bonding::BOND_LINK_UP) || link(S1) != Some(bonding::BOND_LINK_UP) {
            return Err("slaves not up after the up delay");
        }
        // A link that is back within the down delay changes nothing.
        carrier(S0, false);
        poll(2)?;
        if link(S0) != Some(bonding::BOND_LINK_FAIL) {
            return Err("the slave is not going down");
        }
        carrier(S0, true);
        poll(1)?;
        if bonding::slave_info(S0) != Some((bonding::BOND_LINK_UP, false, false, 0)) {
            return Err("a link back within downdelay counted as a failure");
        }
        carrier(S0, false);
        poll(2)?;
        expect_active(S0, "failover before downdelay")?;
        poll(1)?;
        expect_active(S1, "no failover after downdelay")?;
        if bonding::slave_info(S0) != Some((bonding::BOND_LINK_DOWN, true, true, 1)) {
            return Err("the failed slave is not a down backup with one failure");
        }
        carrier(S0, true);
        poll(2)?;
        if link(S0) != Some(bonding::BOND_LINK_BACK) {
            return Err("the slave came back before updelay");
        }
        poll(1)?;
        if link(S0) != Some(bonding::BOND_LINK_UP) {
            return Err("the slave did not come back after updelay");
        }
        expect_active(S1, "a slave without preference took over")?;
        // "ignoring updelay" with no slave in use.
        carrier(S0, false);
        carrier(S1, false);
        poll(3)?;
        expect_active("", "an active slave without a link")?;
        carrier(S1, true);
        poll(1)?;
        expect_active(S1, "updelay not ignored without an active slave")
    })())
}
kernel_test_in!("net/bonding", smoke_bond_updelay_downdelay);

/// `primary_reselect`: when the primary is back up, it takes over always,
/// only when it is faster, or only when the active slave fails.
fn smoke_bond_primary_reselect() -> TestResult {
    result((|| {
        for policy in ["always", "better", "failure"] {
            setup(bonding::BOND_MODE_ACTIVEBACKUP)?;
            enslave_and_up()?;
            store("primary", S0).map_err(|_| "store primary")?;
            store("primary_reselect", policy).map_err(|_| "store primary_reselect")?;
            carrier(S0, false);
            poll(1)?;
            expect_active(S1, "no failover from the primary")?;
            carrier(S0, true);
            poll(1)?;
            match policy {
                "always" => expect_active(S0, "always: the primary did not take over")?,
                _ => expect_active(S1, "an equal primary took over")?,
            }
            if policy == "better" {
                carrier(S0, false);
                poll(1)?;
                iface::set_link_metadata(S0, true, Some(10_000), Some(iface::LinkDuplex::Full));
                poll(1)?;
                expect_active(S0, "better: the faster primary did not take over")?;
            }
            if policy == "failure" {
                carrier(S1, false);
                poll(1)?;
                expect_active(S0, "failure: no failover to the primary")?;
            }
            teardown();
        }
        // The name is kept until such a slave is enslaved.
        setup(bonding::BOND_MODE_ACTIVEBACKUP)?;
        store("primary", S1).map_err(|_| "store a future primary")?;
        enslave_and_up()?;
        expect_active(S1, "the slave named as primary did not become it")?;
        store("active_slave", S0).map_err(|_| "store active_slave")?;
        expect_active(S0, "active_slave had no effect")?;
        if store("active_slave", "no-such-dev") != Err(19) {
            return Err("an unknown active_slave not -ENODEV");
        }
        Ok(())
    })())
}
kernel_test_in!("net/bonding", smoke_bond_primary_reselect);

/// `bond_slave_netdev_event(NETDEV_CHANGENAME)`: the primary is a name. The slave
/// that loses it is the primary no longer, and the one that gets it is.
fn smoke_bond_primary_follows_the_name() -> TestResult {
    const NAME: &str = "bondtren0";
    let outcome = (|| {
        setup(bonding::BOND_MODE_ACTIVEBACKUP)?;
        enslave_and_up()?;
        store("primary", S0).map_err(|_| "store primary")?;
        expect_active(S0, "the primary is not active")?;
        iface::dev_change_name(0, S0, NAME).map_err(|_| "rename")?;
        iface::dev_change_name(0, S1, S0).map_err(|_| "rename to the primary's name")?;
        // The slaves are named by their keys here: S1 has the name S0 now.
        let active = bonding::bond_info(BOND).map(|(_, _, active, _)| active);
        if active != iface::uid_of(S1) {
            return Err("the slave that got the primary's name is not active");
        }
        iface::dev_change_name(0, S1, S1).map_err(|_| "rename back")?;
        iface::dev_change_name(0, S0, S0).map_err(|_| "rename back")?;
        expect_active(S0, "the slave that got its name back is not active")
    })();
    let _ = iface::dev_change_name(0, S1, S1);
    let _ = iface::dev_change_name(0, S0, S0);
    result(outcome)
}
kernel_test_in!("net/bonding", smoke_bond_primary_follows_the_name);

/// `fail_over_mac` (`bond_do_fail_over_mac`): one address for all, the
/// active slave's, or one that moves with the active slave.
fn smoke_bond_fail_over_mac() -> TestResult {
    result((|| {
        // (policy, S0, S1, bond) before and after S0 fails.
        let cases = [
            (0u8, [MAC0, MAC0, MAC0], [MAC0, MAC0, MAC0]),
            (1, [MAC0, MAC1, MAC0], [MAC0, MAC1, MAC1]),
            (2, [MAC0, MAC1, MAC0], [MAC1, MAC0, MAC0]),
        ];
        for (policy, before, after) in cases {
            let policy = [policy];
            let more: [(u16, &[u8]); 1] = [(bonding::IFLA_BOND_FAIL_OVER_MAC, &policy)];
            setup_with(bonding::BOND_MODE_ACTIVEBACKUP, &more)?;
            enslave_and_up()?;
            let macs = || [mac_of(S0), mac_of(S1), mac_of(BOND)];
            if macs() != before {
                return Err("wrong addresses after enslaving");
            }
            carrier(S0, false);
            poll(1)?;
            if macs() != after {
                return Err("wrong addresses after the failover");
            }
            // "If fail_over_mac is enabled, do nothing and return success."
            iface::try_set_mac(BOND, PEER).map_err(|_| "set the bond's address")?;
            let want = if policy == [0] {
                [PEER, PEER, PEER]
            } else {
                after
            };
            if macs() != want {
                return Err("setting the bond's address did the wrong thing");
            }
            teardown();
        }
        Ok(())
    })())
}
kernel_test_in!("net/bonding", smoke_bond_fail_over_mac);

/// Promiscuity and the address lists of the bond are on the active slave
/// alone, once, and move with it (`bond_hw_addr_swap`).
fn smoke_bond_rx_mode_follows_active_slave() -> TestResult {
    const GROUP: [u8; 6] = [0x01, 0, 0x5e, 1, 2, 3];
    result((|| {
        setup(bonding::BOND_MODE_ACTIVEBACKUP)?;
        enslave_and_up()?;
        let index = iface::ifindex_of(BOND).ok_or("bond index")?;
        // (promiscuous, references on the group address)
        let mode = |name: &str| {
            let dev = iface::lookup(name)?;
            let addrs = iface::dev_hw_addrs(0, dev.ifindex);
            let group = addrs.iter().find(|a| a.addr == GROUP);
            Some((dev.promisc, group.map_or(0, |a| a.refcount)))
        };
        let holds = |name: &str| mode(name) == Some((true, 1));
        let clean = |name: &str| mode(name) == Some((false, 0));
        iface::dev_set_promiscuity(0, index, 1).map_err(|_| "promiscuity")?;
        iface::dev_hw_addr_add(0, index, GROUP, false).map_err(|_| "group address")?;
        if !holds(S0) || !clean(S1) {
            return Err("the bond's receive mode is not on the active slave alone");
        }
        carrier(S0, false);
        poll(1)?;
        if !clean(S0) || !holds(S1) {
            return Err("the receive mode did not move with the active slave");
        }
        bonding::release_slave(BOND, S1).map_err(|_| "release s1")?;
        if !clean(S1) {
            return Err("a released slave kept the bond's receive mode");
        }
        carrier(S0, true);
        poll(1)?;
        if !holds(S0) {
            return Err("the last slave did not get the receive mode");
        }
        iface::dev_set_promiscuity(0, index, -1).map_err(|_| "promiscuity off")?;
        iface::dev_hw_addr_del(0, index, GROUP, false).map_err(|_| "group address off")?;
        if !clean(S0) {
            return Err("the slave kept a mode the bond gave up");
        }
        Ok(())
    })())
}
kernel_test_in!("net/bonding", smoke_bond_rx_mode_follows_active_slave);

/// `bond_opts[]` through sysfs: ranges, names, and the mode and state each
/// option may be set in.
fn smoke_bond_option_errnos() -> TestResult {
    const EINVAL: Result<(), i32> = Err(22);
    const EACCES: Result<(), i32> = Err(13);
    fn check(cases: &[(&'static str, &str, Result<(), i32>)]) -> Result<(), &'static str> {
        for &(attr, value, want) in cases {
            if store(attr, value) != want {
                // The option's name says which one.
                return Err(attr);
            }
        }
        Ok(())
    }
    result((|| {
        // Down, without slaves, balance-rr, no monitor.
        setup(bonding::BOND_MODE_ROUNDROBIN)?;
        store("miimon", "0").map_err(|_| "miimon off")?;
        check(&[
            // Delays need a monitor (-EPERM).
            ("updelay", "100", Err(1)),
            ("downdelay", "100", Err(1)),
            ("peer_notif_delay", "100", Err(1)),
            ("miimon", "2147483648", EINVAL),
            ("miimon", "-1", EINVAL),
            ("miimon", "100\n", Ok(())),
            ("updelay", "2147483648", EINVAL),
            ("updelay", "300", Ok(())),
            ("downdelay", "0", Ok(())),
            ("peer_notif_delay", "300001", EINVAL),
            ("peer_notif_delay", "300000", Ok(())),
            ("packets_per_slave", "65536", EINVAL),
            ("packets_per_slave", "0", Ok(())),
            ("num_grat_arp", "256", EINVAL),
            ("num_unsol_na", "255", Ok(())),
            ("resend_igmp", "256", EINVAL),
            ("resend_igmp", "0", Ok(())),
            ("lp_interval", "0", EINVAL),
            ("lp_interval", "2147483648", EINVAL),
            ("lp_interval", "2147483647", Ok(())),
            ("all_slaves_active", "2", EINVAL),
            ("all_slaves_active", "0", Ok(())),
            ("min_links", "2147483648", EINVAL),
            ("min_links", "1", Ok(())),
            ("use_carrier", "0", EINVAL),
            ("use_carrier", "1", Ok(())),
            ("xmit_hash_policy", "layer3+4", Ok(())),
            ("xmit_hash_policy", "vlan+srcmac\n", Ok(())),
            ("xmit_hash_policy", "6", EINVAL),
            ("primary_reselect", "3", EINVAL),
            ("fail_over_mac", "3", EINVAL),
            ("ad_select", "bandwidth", Ok(())),
            ("ad_select", "none", EINVAL),
            // Options of other modes.
            ("lacp_rate", "fast", EACCES),
            ("lacp_active", "on", EACCES),
            ("tlb_dynamic_lb", "0", EACCES),
            ("ad_actor_sys_prio", "1", EACCES),
            ("ad_user_port_key", "0", EACCES),
            ("primary", "x", EACCES),
            ("active_slave", "x", EACCES),
            // ARP monitoring; the values Linux takes were -EOPNOTSUPP while
            // there was no monitor.
            ("arp_interval", "2147483648", EINVAL),
            ("arp_interval", "0", Ok(())),
            ("arp_validate", "7", EINVAL),
            ("arp_validate", "filter_backup", Ok(())),
            ("arp_all_targets", "all", Ok(())),
            ("arp_ip_target", "+0.0.0.0", EINVAL),
            ("arp_ip_target", "+0.1.2.3", EINVAL),
            ("arp_ip_target", "192.0.2.1", Err(1)),
            ("arp_ip_target", "-192.0.2.1", EINVAL),
            ("arp_ip_target", "+192.0.2.1", Ok(())),
            ("arp_ip_target", "+192.0.2.1", EINVAL),
            ("arp_ip_target", "+192.0.2.2", Ok(())),
            ("arp_ip_target", "-192.0.2.1", Ok(())),
            ("arp_missed_max", "0", EINVAL),
            ("arp_missed_max", "3", Ok(())),
            // Slaves.
            ("slaves", "bondts0", Err(1)),
            ("slaves", "+no-such-dev", Err(19)),
            ("slaves", "-bondts0", EINVAL),
            ("queue_id", "bondts0:1", Err(1)),
            ("mode", "7", EINVAL),
            ("mode", "802.3ad", Ok(())),
        ])?;
        if show("xmit_hash_policy") != "vlan+srcmac 5\n"
            || show("updelay") != "300\n"
            || show("arp_ip_target") != "192.0.2.2\n"
            || show("arp_all_targets") != "all 1\n"
        {
            return Err("a stored option does not read back");
        }
        // 802.3ad, down.
        check(&[
            ("packets_per_slave", "1", EACCES),
            ("arp_interval", "0", EACCES),
            ("lacp_rate", "fast", Ok(())),
            ("lacp_rate", "2", EINVAL),
            ("ad_actor_sys_prio", "0", EINVAL),
            ("ad_actor_sys_prio", "65535", Ok(())),
            // These were -EOPNOTSUPP while the bond did not negotiate.
            ("ad_actor_sys_prio", "1", Ok(())),
            ("ad_user_port_key", "1024", EINVAL),
            ("ad_user_port_key", "1023", Ok(())),
            ("ad_actor_system", "01:00:00:00:00:01", EINVAL),
            ("ad_actor_system", "02:00:00:00:00:01", Ok(())),
            ("lacp_active", "off", Ok(())),
            ("lacp_active", "on", Ok(())),
            ("coupled_control", "off", Ok(())),
            ("lacp_strict", "on", Ok(())),
            ("broadcast_neighbor", "on", Ok(())),
        ])?;
        if show("ad_actor_system") != "02:00:00:00:00:01\n"
            || show("ad_actor_sys_prio") != "1\n"
            || show("ad_user_port_key") != "1023\n"
        {
            return Err("a stored 802.3ad option does not read back");
        }
        // Up, and then with a slave.
        if !iface::set_link_state(BOND, true) {
            return Err("bond up");
        }
        check(&[
            ("lacp_rate", "slow", Err(16)),
            ("ad_select", "stable", Err(16)),
            ("mode", "active-backup", Err(16)),
        ])?;
        iface::set_link_state(BOND, false);
        check(&[
            ("mode", "active-backup", Ok(())),
            ("slaves", "+bondts0\n", Ok(())),
            ("slaves", "+bondts0", Err(16)),
            // -ENOTEMPTY.
            ("mode", "balance-rr", Err(39)),
            ("fail_over_mac", "active", Err(39)),
            ("queue_id", "bondts0:17", Err(1)),
            ("queue_id", "bondts0:2", Ok(())),
        ])?;
        if show("slaves") != "bondts0\n" || show("queue_id") != "bondts0:2\n" {
            return Err("the slave files are wrong");
        }
        check(&[("slaves", "-bondts0", Ok(()))])?;
        // The same table behind netlink, whose policy is -ERANGE for a short
        // attribute.
        let ops = rtnl_link_ops_get("bond").ok_or("ops")?;
        let change = ops.changelink.ok_or("changelink")?;
        let set = |kind: u16, payload: &[u8]| {
            let mut data = Vec::new();
            attr(&mut data, kind, payload);
            change(BOND, Some(&data))
        };
        if set(bonding::IFLA_BOND_MIIMON, &[1, 0]) != Err(34)
            || set(bonding::IFLA_BOND_XMIT_HASH_POLICY, &[6]) != EINVAL
            || set(bonding::IFLA_BOND_AD_LACP_RATE, &[1]) != EACCES
            || set(
                bonding::IFLA_BOND_PEER_NOTIF_DELAY,
                &300_001u32.to_ne_bytes(),
            ) != Err(34)
            || set(bonding::IFLA_BOND_LP_INTERVAL, &5u32.to_ne_bytes()) != Ok(())
            || show("lp_interval") != "5\n"
        {
            return Err("netlink options do not follow the table");
        }
        Ok(())
    })())
}
kernel_test_in!("net/bonding", smoke_bond_option_errnos);

/// Each file of `per_bond_attrs` can be read, for every mode.
fn smoke_bond_sysfs_files() -> TestResult {
    result((|| {
        for mode in bonding::BOND_MODE_ROUNDROBIN..=bonding::BOND_MODE_ALB {
            setup(mode)?;
            enslave_and_up()?;
            if mode == bonding::BOND_MODE_8023AD {
                // Without a partner one port is used alone, from the first
                // tick of the state machines on.
                if show("mii_status") != "down\n" || show("ad_num_ports") != "0\n" {
                    return Err("an 802.3ad bond has carrier without an aggregator");
                }
                bonding::__ad_work_for_test(BOND).ok_or("the state machines stopped")?;
            }
            for &(attr, _) in bonding::BOND_SYSFS_ATTRS {
                if bonding::bonding_sysfs_show(BOND, attr, true).is_none() {
                    return Err(attr);
                }
            }
            if show("slaves") != "bondts0 bondts1\n" || show("mii_status") != "up\n" {
                return Err("slaves or mii_status is wrong");
            }
            // `bonding_slave/` of the second slave.
            let slave = |attr: &str| bonding::bonding_slave_sysfs_show(S1, attr);
            for &attr in bonding::BOND_SLAVE_SYSFS_ATTRS {
                if slave(attr).is_none() {
                    return Err(attr);
                }
            }
            let role = if mode == bonding::BOND_MODE_ACTIVEBACKUP {
                "backup\n"
            } else {
                "active\n"
            };
            if (mode != bonding::BOND_MODE_8023AD && slave("state").as_deref() != Some(role))
                || slave("mii_status").as_deref() != Some("up\n")
                || slave("perm_hwaddr").as_deref() != Some("02:00:00:00:b0:02\n")
            {
                return Err("bonding_slave has a wrong value");
            }
            let no_aggregator = slave("ad_aggregator_id").as_deref() == Some("N/A\n");
            if no_aggregator == (mode == bonding::BOND_MODE_8023AD) {
                return Err("ad_aggregator_id does not follow the mode");
            }
        }
        bonding::release_slave(BOND, S1).map_err(|_| "release")?;
        if bonding::bonding_slave_sysfs_show(S1, "state").is_some() {
            return Err("a released device still has slave files");
        }
        Ok(())
    })())
}
kernel_test_in!("net/bonding", smoke_bond_sysfs_files);

/// `packets_per_slave` frames in a row go through one balance-rr slave.
fn smoke_bond_packets_per_slave() -> TestResult {
    result((|| {
        let two = 2u32.to_ne_bytes();
        let more: [(u16, &[u8]); 1] = [(bonding::IFLA_BOND_PACKETS_PER_SLAVE, &two)];
        setup_with(bonding::BOND_MODE_ROUNDROBIN, &more)?;
        enslave_and_up()?;
        // The counter runs 1, 2, 3, ...: slave 0, 1, 1, 0, 0.
        for want in [(1, 0), (1, 1), (1, 2), (2, 2), (3, 2)] {
            xmit_bond(PEER)?;
            if (TX0.lock().len(), TX1.lock().len()) != want {
                return Err("balance-rr did not keep to packets_per_slave");
            }
        }
        Ok(())
    })())
}
kernel_test_in!("net/bonding", smoke_bond_packets_per_slave);

/// `bond_peer_notify_may_events`: after a failover the bond's address is
/// announced on the new active slave `num_peer_notif` times,
/// `peer_notif_delay` apart, and never on the old one.
fn smoke_bond_failover_announces_address() -> TestResult {
    const ADDR: [u8; 4] = [192, 0, 2, 77];
    fn announced(tx: &IrqSafeSpinLock<Vec<Vec<u8>>>) -> usize {
        // An ARP request whose sender and target are the address.
        tx.lock()
            .iter()
            .filter(|f| {
                f.get(12..14) == Some(&[0x08, 0x06][..])
                    && f.get(20..22) == Some(&[0, 1][..])
                    && f.get(28..32) == Some(&ADDR[..])
                    && f.get(38..42) == Some(&ADDR[..])
            })
            .count()
    }
    let r = (|| {
        let delay = 200u32.to_ne_bytes();
        let more: [(u16, &[u8]); 2] = [
            (bonding::IFLA_BOND_NUM_PEER_NOTIF, &[2]),
            (bonding::IFLA_BOND_PEER_NOTIF_DELAY, &delay),
        ];
        setup_with(bonding::BOND_MODE_ACTIVEBACKUP, &more)?;
        crate::tcp_stack::init();
        enslave_and_up()?;
        iface::add_addr(BOND, ADDR, 24);
        TX0.lock().clear();
        TX1.lock().clear();
        carrier(S0, false);
        for want in [1, 2, 2, 2] {
            poll(1)?;
            if announced(&TX1) != want {
                return Err("wrong number of gratuitous ARPs after the failover");
            }
        }
        if announced(&TX0) != 0 {
            return Err("the failed slave announced the address");
        }
        // The default is one, at once.
        store("peer_notif_delay", "0").map_err(|_| "peer_notif_delay")?;
        store("num_grat_arp", "1").map_err(|_| "num_grat_arp")?;
        carrier(S0, true);
        carrier(S1, false);
        poll(2)?;
        if announced(&TX0) != 1 || announced(&TX1) != 2 {
            return Err("not one gratuitous ARP by default");
        }
        Ok(())
    })();
    iface::del_addr(BOND, ADDR, 24);
    result(r)
}
kernel_test_in!("net/bonding", smoke_bond_failover_announces_address);

/// A bond goes with its works queued, under one name again and again: the
/// works end on their own.
fn smoke_bond_delete_with_works_pending() -> TestResult {
    result((|| {
        setup(bonding::BOND_MODE_ACTIVEBACKUP)?;
        let ops = rtnl_link_ops_get("bond").ok_or("ops")?;
        let dellink = ops.dellink.ok_or("dellink")?;
        dellink(BOND).map_err(|_| "dellink")?;
        bonding::__set_manual_works_for_test(false);
        for round in 0..8 {
            newlink(&bond_data(bonding::BOND_MODE_ACTIVEBACKUP)).map_err(|_| "newlink")?;
            enslave_and_up()?;
            // Closing takes works off their timers; deleting does it too.
            if round % 2 == 0 {
                iface::set_link_state(BOND, false);
                if bonding::__works_pending_for_test(BOND) {
                    return Err("a closed bond has works on their timers");
                }
            }
            dellink(BOND).map_err(|_| "dellink")?;
            if bonding::is_bond_master(BOND) || iface::lookup(BOND).is_some() {
                return Err("the bond is still there");
            }
            if iface::lookup(S0).map(|d| (d.mac, d.link_up)) != Some((MAC0, false)) {
                return Err("a slave was not given back");
            }
        }
        Ok(())
    })())
}
kernel_test_in!("net/bonding", smoke_bond_delete_with_works_pending);

/// The workqueue of a deleted bond serves the next one.
fn smoke_bond_workqueues_are_used_again() -> TestResult {
    result((|| {
        const ROUNDS: usize = 8;
        setup(bonding::BOND_MODE_ACTIVEBACKUP)?;
        bonding::__reset_for_test();
        let before = bonding::__free_workqueues_for_test();
        for _ in 0..ROUNDS {
            newlink(&bond_data(bonding::BOND_MODE_ACTIVEBACKUP)).map_err(|_| "newlink")?;
            bonding::__reset_for_test();
        }
        // A work of an earlier test may give one back meanwhile.
        if before == 0 || bonding::__free_workqueues_for_test() >= before + ROUNDS {
            return Err("every bond made a workqueue of its own");
        }
        Ok(())
    })())
}
kernel_test_in!("net/bonding", smoke_bond_workqueues_are_used_again);

/// A bond stays in its network namespace and goes with it.
fn smoke_bond_namespace() -> TestResult {
    const OTHER_NS: u64 = 0xb0d2;
    crate::create_network_namespace(OTHER_NS);
    let outcome = (|| {
        bonding::__reset_for_test();
        iface::unregister("bondn0");
        bonding::masters_store(OTHER_NS, b"+bondn0").map_err(|_| "create in a namespace")?;
        if iface::lookup("bondn0").map(|d| d.net_ns_id) != Some(OTHER_NS) {
            return Err("the bond is not in its creator's namespace");
        }
        if iface::dev_change_net_namespace("bondn0", 0) != Err(22) {
            return Err("moving a bond to another namespace not -EINVAL");
        }
        crate::netlink_route::link_ops::remove_namespace(OTHER_NS);
        if bonding::is_bond_master("bondn0") || iface::lookup("bondn0").is_some() {
            return Err("the bond outlived its namespace");
        }
        // `ip link add bondn0 netns other type bond`: made there, as it could
        // not move.
        let ops = rtnl_link_ops_get("bond").ok_or("ops")?;
        let elsewhere = LinkReq {
            target_ns: Some(OTHER_NS),
            ..req("bondn0")
        };
        (ops.newlink)(&elsewhere, None).map_err(|_| "newlink for another namespace")?;
        let ns = iface::lookup("bondn0").map(|d| d.net_ns_id);
        crate::netlink_route::link_ops::remove_namespace(OTHER_NS);
        if ns != Some(OTHER_NS) {
            return Err("the bond was not made in the namespace it is for");
        }
        Ok(())
    })();
    crate::release_network_namespace(OTHER_NS);
    result(outcome)
}
kernel_test_in!("net/bonding", smoke_bond_namespace);

/// Take the LACPDUs, or other slow frames, off a capture queue.
fn slow_frames(tx: &Tx) -> Vec<Vec<u8>> {
    let mut frames = core::mem::take(&mut *tx.lock());
    frames.retain(|f| f.get(12..14) == Some(&[0x88, 0x09][..]));
    frames
}

/// A frame comes in on device `name`.
fn receive(name: &str, mut frame: Vec<u8>) -> Result<iface::RxHandlerResult, &'static str> {
    let dev = iface::lookup(name).ok_or("the receiving device is gone")?;
    Ok(iface::run_rx_handler(
        &dev,
        &mut frame,
        &crate::RxMeta::default(),
        None,
    ))
}

/// `n` ticks (100 ms) of the state machines of both ends, what they send
/// going to the other end.
fn lacp_ticks(n: usize) -> Result<(), &'static str> {
    let _rtnl = crate::rtnl::rtnl_lock();
    for _ in 0..n {
        for bond in [BOND, PEER_BOND] {
            bonding::__ad_work_for_test(bond).ok_or("the state machines stopped")?;
        }
        for (tx, to) in [(&TX0, P0), (&TX1, P1), (&PTX0, S0), (&PTX1, S1)] {
            for frame in slow_frames(tx) {
                if receive(to, frame)? != iface::RxHandlerResult::Consumed {
                    return Err("a LACPDU was not consumed");
                }
            }
        }
    }
    Ok(())
}

/// `n` ticks of [`BOND`] alone: its partner is silent.
fn lonely_ticks(n: usize) -> Result<(), &'static str> {
    let _rtnl = crate::rtnl::rtnl_lock();
    for _ in 0..n {
        bonding::__ad_work_for_test(BOND).ok_or("the state machines stopped")?;
    }
    Ok(())
}

/// Two 802.3ad bonds with the same options, cabled to each other and up.
fn setup_lacp(more: &[(u16, &[u8])]) -> Result<(), &'static str> {
    setup_with(bonding::BOND_MODE_8023AD, more)?;
    iface::unregister(P0);
    iface::unregister(P1);
    PTX0.lock().clear();
    PTX1.lock().clear();
    iface::register(P0, PMAC0, peer_capture0);
    iface::register(P1, PMAC1, peer_capture1);
    let data = bond_data_with(bonding::BOND_MODE_8023AD, more);
    newlink_as(PEER_BOND, &data).map_err(|_| "the peer's bond")?;
    enslave_and_up()?;
    for name in [P0, P1] {
        carrier(name, true);
        bonding::enslave(PEER_BOND, name).map_err(|_| "enslave to the peer")?;
    }
    if !iface::set_link_state(PEER_BOND, true) {
        return Err("the peer up");
    }
    Ok(())
}

/// How often `line` stands in `/proc/net/bonding/bondt0`.
fn proc_lines(line: &str) -> usize {
    let text = bonding::proc_dev_show(BOND, true);
    text.lines().filter(|l| l.trim_start() == line).count()
}

/// Two bonds negotiate one aggregator of two ports; each port ends at 0x3d:
/// active, aggregatable, in sync, collecting, distributing.
fn smoke_bond_8023ad_negotiates() -> TestResult {
    result((|| {
        setup_lacp(&[])?;
        lacp_ticks(1)?;
        // No partner yet: one port carries the bond alone.
        if show("ad_num_ports") != "1\n" || show("mii_status") != "up\n" {
            return Err("no port in use before a partner answers");
        }
        TX0.lock().clear();
        TX1.lock().clear();
        let mut first = Vec::new();
        for _ in 0..10 {
            lonely_ticks(1)?;
            first = slow_frames(&TX1);
            if !first.is_empty() {
                break;
            }
        }
        // 14 + 110 bytes to the group, from the slave's own address though
        // it carries the bond's.
        let Some(pdu) = first.first() else {
            return Err("no LACPDU in the first second");
        };
        if pdu.len() != 124
            || pdu[..6] != [0x01, 0x80, 0xc2, 0, 0, 0x02]
            || pdu[6..12] != MAC1
            || pdu[14..18] != [1, 1, 1, 20]
            || pdu[36..38] != [2, 20]
            || pdu[56..58] != [3, 16]
        {
            return Err("the LACPDU does not look like Linux's");
        }
        if mac_of(S1) != MAC0 {
            return Err("the slave does not carry the bond's address");
        }
        let (actor, _) = bonding::lacp_pdu_decode(&pdu[14..]).ok_or("LACPDU decode")?;
        // 1000 Mbit/s full duplex.
        if actor.system != MAC0 || actor.key != 9 || actor.port != 2 || actor.port_priority != 255 {
            return Err("the LACPDU names another port");
        }
        lacp_ticks(80)?;
        if proc_lines("port state: 61") != 4 {
            return Err("the ports and their partners are not all at 0x3d");
        }
        if show("ad_num_ports") != "2\n"
            || show("ad_partner_mac") != "02:00:00:00:b0:11\n"
            || show("ad_actor_key") != "9\n"
            || show("ad_partner_key") != "9\n"
        {
            return Err("the active aggregator is not the one of both ports");
        }
        let used = |name: &str| {
            bonding::slave_info(name).map(|(_, backup, inactive, _)| !backup && !inactive)
        };
        if used(S0) != Some(true) || used(S1) != Some(true) {
            return Err("a distributing port is not in use");
        }
        // The identities are for administrators.
        let text = bonding::proc_dev_show(BOND, false);
        if !text.contains("802.3ad info") || text.contains("details actor lacp pdu") {
            return Err("procfs shows an unprivileged reader too much or too little");
        }
        // ARP goes out on one port, with broadcast_neighbor on both.
        let arps = || {
            let mut f = frame([0xff; 6]);
            f[12..14].copy_from_slice(&[0x08, 0x06]);
            TX0.lock().clear();
            TX1.lock().clear();
            let sent = iface::lookup(BOND).is_some_and(|d| d.xmit(&f).is_ok());
            (sent, TX0.lock().len() + TX1.lock().len())
        };
        if arps() != (true, 1) {
            return Err("ARP was not sent on one port");
        }
        store("broadcast_neighbor", "on").map_err(|_| "broadcast_neighbor")?;
        if arps() != (true, 2) {
            return Err("broadcast_neighbor did not send ARP on both ports");
        }
        // `min_links`, and the port that lost its link.
        store("min_links", "2").map_err(|_| "min_links")?;
        if show("mii_status") != "up\n" {
            return Err("no carrier with min_links ports");
        }
        carrier(S1, false);
        poll(1)?;
        if show("mii_status") != "down\n" || show("ad_num_ports") != "1\n" {
            return Err("carrier with fewer ports than min_links");
        }
        store("min_links", "1").map_err(|_| "min_links")?;
        if show("mii_status") != "up\n" {
            return Err("no carrier with enough ports again");
        }
        // Back, it joins the aggregator again.
        carrier(S1, true);
        poll(1)?;
        lacp_ticks(80)?;
        if show("ad_num_ports") != "2\n" || used(S1) != Some(true) {
            return Err("the port did not come back");
        }
        // A released slave says goodbye: out of sync, not aggregatable.
        TX1.lock().clear();
        bonding::release_slave(BOND, S1).map_err(|_| "release s1")?;
        let last = slow_frames(&TX1).pop().ok_or("no LACPDU on release")?;
        let (actor, _) = bonding::lacp_pdu_decode(&last[14..]).ok_or("LACPDU decode")?;
        if actor.state & 0x3c != 0 {
            return Err("the last LACPDU still aggregates");
        }
        lonely_ticks(1)?;
        if show("ad_num_ports") != "1\n" || show("mii_status") != "up\n" {
            return Err("the port that stays was lost with the released one");
        }
        Ok(())
    })())
}
kernel_test_in!("net/bonding", smoke_bond_8023ad_negotiates);

/// A silent partner times out after 90 s, or 3 s with `lacp_rate` fast; the
/// port then expires, and 3 s later goes back to its defaults.
fn smoke_bond_8023ad_partner_timeout() -> TestResult {
    result((|| {
        // (lacp_rate, port state, ticks within the timeout)
        for (rate, state, within) in [(0u8, "port state: 61", 800), (1, "port state: 63", 10)] {
            let rate = [rate];
            let more: [(u16, &[u8]); 1] = [(bonding::IFLA_BOND_AD_LACP_RATE, &rate)];
            setup_lacp(&more)?;
            lacp_ticks(80)?;
            if proc_lines(state) != 4 {
                return Err("the bonds did not negotiate");
            }
            lonely_ticks(within)?;
            if show("ad_num_ports") != "2\n" || proc_lines(state) != 4 {
                return Err("the partner timed out early");
            }
            // At most 90 s (3 s), then 3 s, since the last LACPDU.
            lonely_ticks(150)?;
            if proc_lines(state) != 0
                || show("ad_num_ports") != "1\n"
                || show("ad_partner_mac") != "00:00:00:00:00:00\n"
            {
                return Err("a silent partner did not time out");
            }
            // The two in contact again.
            lacp_ticks(80)?;
            if proc_lines(state) != 4 {
                return Err("the bonds did not find each other again");
            }
            teardown();
        }
        Ok(())
    })())
}
kernel_test_in!("net/bonding", smoke_bond_8023ad_partner_timeout);

/// `n` ticks of [`BOND`], each slave with a partner of its own that agrees
/// with whatever the port says.
fn ticks_with_partners(n: usize, partners: [[u8; 6]; 2]) -> Result<(), &'static str> {
    for _ in 0..n {
        lonely_ticks(1)?;
        for (tx, name, system) in [(&TX0, S0, partners[0]), (&TX1, S1, partners[1])] {
            for frame in slow_frames(tx) {
                let Some((port, _)) = bonding::lacp_pdu_decode(&frame[14..]) else {
                    return Err("not a LACPDU");
                };
                let partner = bonding::LacpInfo {
                    system_priority: 1,
                    system,
                    key: 5,
                    port_priority: 1,
                    port: port.port,
                    state: 0x3d,
                };
                let mut answer = Vec::from(&[0x01, 0x80, 0xc2, 0, 0, 0x02][..]);
                answer.extend_from_slice(&system);
                answer.extend_from_slice(&[0x88, 0x09]);
                answer.extend_from_slice(&bonding::lacp_pdu_encode(&partner, &port));
                receive(name, answer)?;
            }
        }
    }
    Ok(())
}

/// Ports of different partners make two aggregators, of which one is used;
/// `ad_select` says which.
fn smoke_bond_8023ad_two_aggregators() -> TestResult {
    const A: [u8; 6] = [0x02, 0, 0, 0, 0xb1, 1];
    const B: [u8; 6] = [0x02, 0, 0, 0, 0xb1, 2];
    result((|| {
        let backup = |name: &str| bonding::slave_info(name).map(|(_, backup, ..)| backup);
        setup(bonding::BOND_MODE_8023AD)?;
        enslave_and_up()?;
        ticks_with_partners(60, [A, B])?;
        if show("ad_num_ports") != "1\n" || proc_lines("Aggregator ID: 1") != 2 {
            // One in the master's part, one in the first slave's.
            return Err("not one port in the first aggregator");
        }
        if show("ad_partner_mac") != "02:00:00:00:b1:01\n"
            || (backup(S0), backup(S1)) != (Some(false), Some(true))
        {
            return Err("the first aggregator is not the one in use");
        }
        // On the port that is not in use only link-local frames go on.
        if receive(S1, frame(MAC0))? != iface::RxHandlerResult::Exact {
            return Err("a frame on an inactive port was taken");
        }
        // "stable" changes only when the aggregator loses its last port.
        faster(S1)?;
        ticks_with_partners(60, [A, B])?;
        if backup(S0) != Some(false) {
            return Err("stable left a good aggregator");
        }
        carrier(S0, false);
        poll(1)?;
        ticks_with_partners(60, [A, B])?;
        if show("ad_partner_mac") != "02:00:00:00:b1:02\n" || backup(S1) != Some(false) {
            return Err("no other aggregator after the first lost its port");
        }
        if show("mii_status") != "up\n" {
            return Err("no carrier on the second aggregator");
        }
        carrier(S0, true);
        poll(1)?;
        ticks_with_partners(60, [A, B])?;
        if backup(S0) != Some(true) || backup(S1) != Some(false) {
            return Err("stable went back to the first aggregator");
        }
        teardown();
        // "bandwidth" goes to the faster one as soon as it is there.
        setup_with(
            bonding::BOND_MODE_8023AD,
            &[(bonding::IFLA_BOND_AD_SELECT, &[1])],
        )?;
        enslave_and_up()?;
        ticks_with_partners(60, [A, B])?;
        if backup(S0) != Some(false) {
            return Err("bandwidth: equal aggregators are not left as they are");
        }
        faster(S1)?;
        ticks_with_partners(60, [A, B])?;
        if (backup(S0), backup(S1)) != (Some(true), Some(false)) {
            return Err("bandwidth did not choose the faster aggregator");
        }
        Ok(())
    })())
}
kernel_test_in!("net/bonding", smoke_bond_8023ad_two_aggregators);

/// The actor's identity by option, `lacp_active` off, and the answer to a
/// marker PDU.
fn smoke_bond_8023ad_actor_and_marker() -> TestResult {
    result((|| {
        let system = [0x02, 0, 0, 0, 0xb2, 7];
        let key = 3u16.to_ne_bytes();
        setup_with(
            bonding::BOND_MODE_8023AD,
            &[
                (bonding::IFLA_BOND_AD_USER_PORT_KEY, &key),
                (bonding::IFLA_BOND_AD_ACTOR_SYSTEM, &system),
                (bonding::IFLA_BOND_AD_LACP_ACTIVE, &[0]),
            ],
        )?;
        enslave_and_up()?;
        let sent = || {
            slow_frames(&TX0)
                .pop()
                .and_then(|f| bonding::lacp_pdu_decode(&f[14..]))
                .map(|(actor, _)| actor)
        };
        lonely_ticks(10)?;
        let actor = sent().ok_or("no LACPDU")?;
        // The user's key above that of 1000 Mbit/s full duplex (3 * 64 + 9);
        // not LACP_Activity.
        if actor.system != system || actor.key != 201 || actor.state & 1 != 0 {
            return Err("the LACPDU does not carry the options");
        }
        // Passive, it speaks only when spoken to.
        lonely_ticks(40)?;
        let _ = sent();
        lonely_ticks(400)?;
        if sent().is_some() {
            return Err("a passive port with no partner keeps talking");
        }
        // A changed identity is told at once.
        store("ad_actor_sys_prio", "100").map_err(|_| "ad_actor_sys_prio")?;
        store("ad_actor_system", "00:00:00:00:00:00").map_err(|_| "ad_actor_system")?;
        lonely_ticks(4)?;
        let actor = sent().ok_or("no LACPDU for the new identity")?;
        if actor.system != MAC0 || actor.system_priority != 100 {
            return Err("the LACPDU has the old identity");
        }
        // `ad_marker_info_received`: the same PDU back as a response.
        let mut marker = Vec::from(&[0x01, 0x80, 0xc2, 0, 0, 0x02][..]);
        marker.extend_from_slice(&PEER);
        marker.extend_from_slice(&[0x88, 0x09, 2, 1, 1, 16]);
        marker.resize(124, 0x5a);
        if receive(S1, marker.clone())? != iface::RxHandlerResult::Consumed {
            return Err("a marker PDU was not consumed");
        }
        let mut want = marker.clone();
        want[6..12].copy_from_slice(&MAC1);
        want[16] = 2;
        if slow_frames(&TX1).pop() != Some(want) {
            return Err("the marker was not answered");
        }
        // Another slow protocol, or a short PDU, is not the bond's.
        marker[14] = 3;
        if receive(S1, marker.clone())? == iface::RxHandlerResult::Consumed {
            return Err("an OAM PDU was consumed");
        }
        marker[14] = 1;
        marker.truncate(100);
        if receive(S1, marker)? == iface::RxHandlerResult::Consumed {
            return Err("a short LACPDU was consumed");
        }
        Ok(())
    })())
}
kernel_test_in!("net/bonding", smoke_bond_8023ad_actor_and_marker);

/// The ARP monitor's interval in these tests: far above what a round takes.
const ARP_MS: u64 = 10_000;
const ARP_ADDR: [u8; 4] = [192, 0, 2, 1];
const TARGET: [u8; 4] = [192, 0, 2, 9];
const OTHER_TARGET: [u8; 4] = [192, 0, 2, 10];

/// A bond of `mode` with the address [`ARP_ADDR`] and the ARP monitor, which
/// probes [`TARGET`], both slaves enslaved and up.
fn setup_arp(mode: u8) -> Result<(), &'static str> {
    setup(mode)?;
    crate::tcp_stack::init();
    iface::del_addr(BOND, ARP_ADDR, 24);
    store("arp_interval", "10000").map_err(|_| "arp_interval")?;
    if show("miimon") != "0\n" {
        return Err("arp_interval did not disable miimon");
    }
    store("arp_ip_target", "+192.0.2.9").map_err(|_| "arp_ip_target")?;
    enslave_and_up()?;
    iface::add_addr(BOND, ARP_ADDR, 24);
    TX0.lock().clear();
    TX1.lock().clear();
    Ok(())
}

fn arp_result(r: Result<(), &'static str>) -> TestResult {
    iface::del_addr(BOND, ARP_ADDR, 24);
    result(r)
}

/// One round of the ARP monitor after `ARP_MS`, in which each `(slave,
/// frame)` came in.
fn arp_round(received: &[(&str, &[u8])]) -> Result<(), &'static str> {
    let _rtnl = crate::rtnl::rtnl_lock();
    bonding::__advance_arp_clock_for_test(ARP_MS);
    for &(slave, frame) in received {
        receive(slave, frame.to_vec())?;
    }
    bonding::__arp_monitor_for_test(BOND).ok_or("the ARP monitor stopped")?;
    Ok(())
}

fn arp_rounds(n: usize, received: &[(&str, &[u8])]) -> Result<(), &'static str> {
    for _ in 0..n {
        arp_round(received)?;
    }
    Ok(())
}

/// `sender` answers the bond's request.
fn arp_reply(sender: [u8; 4]) -> Vec<u8> {
    let mut f = alloc::vec![0u8; 60];
    let request = crate::pkt::ArpPacket {
        op: crate::pkt::ARP_OP_REQUEST,
        sha: MAC0,
        spa: ARP_ADDR,
        tha: [0; 6],
        tpa: sender,
    };
    let _ = crate::pkt::build_arp_reply(&mut f, PEER, sender, &request);
    f
}

/// The bond's own request for `target`, as the switch floods it.
fn arp_probe(target: [u8; 4]) -> Vec<u8> {
    let mut f = alloc::vec![0u8; 60];
    let _ = crate::pkt::build_arp_request(&mut f, MAC0, ARP_ADDR, target);
    f
}

/// How many of the captured frames are the bond's request for [`TARGET`].
fn probes(tx: &Tx) -> usize {
    let probe = arp_probe(TARGET);
    let tx = tx.lock();
    tx.iter()
        .filter(|f| f.get(..42) == Some(&probe[..42]))
        .count()
}

fn link_of(name: &str) -> Option<u8> {
    bonding::slave_info(name).map(|(link, ..)| link)
}

/// active-backup with the ARP monitor: probes from the active slave, a
/// failover when it hears nothing for `arp_missed_max` intervals, a search
/// for a slave that works when none does.
fn smoke_bond_arp_monitor_active_backup() -> TestResult {
    arp_result((|| {
        setup_arp(bonding::BOND_MODE_ACTIVEBACKUP)?;
        let reply = arp_reply(TARGET);
        let probe = arp_probe(TARGET);
        let (r, p) = (reply.as_slice(), probe.as_slice());
        arp_rounds(6, &[(S0, r), (S1, p)])?;
        expect_active(S0, "failover while the target answers")?;
        // Requests with the bond's address, from the active slave only.
        if probes(&TX0) != 6 || probes(&TX1) != 0 {
            return Err("not one request per round on the active slave");
        }
        // Two and a half intervals (`arp_missed_max` 2) without a frame.
        arp_rounds(2, &[(S1, p)])?;
        expect_active(S0, "failover before arp_missed_max")?;
        arp_round(&[(S1, p)])?;
        expect_active(S1, "no failover after arp_missed_max")?;
        if bonding::slave_info(S0) != Some((bonding::BOND_LINK_DOWN, true, true, 1)) {
            return Err("the silent slave is not a down backup with one failure");
        }
        if !iface::lookup(BOND).is_some_and(|d| d.carrier) {
            return Err("no carrier with a slave that works");
        }
        // The first one hears something again: up, but not active.
        arp_round(&[(S0, p), (S1, r)])?;
        if link_of(S0) != Some(bonding::BOND_LINK_UP) {
            return Err("a slave that receives did not come up");
        }
        expect_active(S1, "a slave without preference took over")?;
        // Silence on both: they take turns probing.
        arp_rounds(12, &[])?;
        expect_active("", "an active slave that hears nothing")?;
        if iface::lookup(BOND).is_some_and(|d| d.carrier) {
            return Err("carrier without a slave that works");
        }
        TX0.lock().clear();
        TX1.lock().clear();
        arp_rounds(4, &[])?;
        if probes(&TX0) != 2 || probes(&TX1) != 2 {
            return Err("the slaves did not take turns probing");
        }
        // Whichever gets an answer becomes active.
        let prober = if link_of(S0) == Some(bonding::BOND_LINK_BACK) {
            S0
        } else {
            S1
        };
        arp_round(&[(prober, r)])?;
        expect_active(prober, "the slave that got an answer is not active")?;
        if !iface::lookup(BOND).is_some_and(|d| d.carrier) {
            return Err("no carrier after the answer");
        }
        // miimon ends it.
        store("miimon", "100").map_err(|_| "miimon")?;
        if show("arp_interval") != "0\n" || bonding::__arp_monitor_for_test(BOND).is_some() {
            return Err("miimon did not end the ARP monitor");
        }
        Ok(())
    })())
}
kernel_test_in!("net/bonding", smoke_bond_arp_monitor_active_backup);

/// `arp_validate`: only answers of a target count on the active slave, and
/// on a backup the active slave's requests; `arp_all_targets` wants them all.
fn smoke_bond_arp_validate() -> TestResult {
    arp_result((|| {
        let reply = arp_reply(TARGET);
        let other = arp_reply(OTHER_TARGET);
        let probe = arp_probe(TARGET);
        let ip = frame(MAC0);
        let (r, o, p) = (reply.as_slice(), other.as_slice(), probe.as_slice());
        setup_arp(bonding::BOND_MODE_ACTIVEBACKUP)?;
        store("arp_validate", "all").map_err(|_| "arp_validate")?;
        arp_rounds(6, &[(S0, r), (S1, p)])?;
        expect_active(S0, "failover with valid answers")?;
        if link_of(S1) != Some(bonding::BOND_LINK_UP) {
            return Err("the backup did not take the requests it heard");
        }
        // Other traffic, and an answer of no target, count for nothing.
        arp_rounds(3, &[(S0, &ip), (S0, o), (S1, p)])?;
        expect_active(S1, "frames that are not valid kept the slave up")?;

        // The same traffic is enough without validation, and with "filter"
        // the ARP frame in it is.
        for (policy, frames, stays) in [
            ("none", [(S0, ip.as_slice()), (S1, p)], true),
            ("filter", [(S0, o), (S1, p)], true),
            ("filter", [(S0, ip.as_slice()), (S1, p)], false),
        ] {
            setup_arp(bonding::BOND_MODE_ACTIVEBACKUP)?;
            store("arp_validate", policy).map_err(|_| "arp_validate")?;
            arp_rounds(5, &frames)?;
            if (active() == S0) != stays {
                return Err("arp_validate counts the wrong frames");
            }
        }

        // With two targets one is enough, unless all are asked for.
        for (all, stays) in [("any", true), ("all", false)] {
            setup_arp(bonding::BOND_MODE_ACTIVEBACKUP)?;
            store("arp_ip_target", "+192.0.2.10").map_err(|_| "second target")?;
            store("arp_validate", "active").map_err(|_| "arp_validate")?;
            store("arp_all_targets", all).map_err(|_| "arp_all_targets")?;
            arp_rounds(3, &[(S0, r), (S0, o), (S1, p)])?;
            expect_active(S0, "failover while both targets answer")?;
            arp_rounds(4, &[(S0, r), (S1, p)])?;
            if (active() == S0) != stays {
                return Err("arp_all_targets counts the wrong targets");
            }
        }
        Ok(())
    })())
}
kernel_test_in!("net/bonding", smoke_bond_arp_validate);

/// The other modes: every slave probes, and one that hears nothing is left
/// out until it does.
fn smoke_bond_arp_monitor_load_balance() -> TestResult {
    arp_result((|| {
        for mode in [bonding::BOND_MODE_ROUNDROBIN, bonding::BOND_MODE_XOR] {
            setup_arp(mode)?;
            let reply = arp_reply(TARGET);
            let r = reply.as_slice();
            arp_rounds(4, &[(S0, r), (S1, r)])?;
            if probes(&TX0) != 4 || probes(&TX1) != 4 {
                return Err("not one request per round and slave");
            }
            arp_rounds(3, &[(S1, r)])?;
            if bonding::slave_info(S0) != Some((bonding::BOND_LINK_DOWN, true, false, 1))
                || link_of(S1) != Some(bonding::BOND_LINK_UP)
            {
                return Err("the silent slave, and only it, is not down");
            }
            TX0.lock().clear();
            TX1.lock().clear();
            for last in 0..8 {
                let mut dst = PEER;
                dst[5] = last;
                xmit_bond(dst)?;
            }
            let data = |tx: &Tx| {
                let tx = tx.lock();
                tx.iter().filter(|f| f[..5] == PEER[..5]).count()
            };
            if data(&TX0) != 0 || data(&TX1) != 8 {
                return Err("frames went out on the silent slave");
            }
            arp_round(&[(S0, r), (S1, r)])?;
            if link_of(S0) != Some(bonding::BOND_LINK_UP) {
                return Err("the slave did not come back");
            }
        }
        Ok(())
    })())
}
kernel_test_in!("net/bonding", smoke_bond_arp_monitor_load_balance);

/// IPv6 targets: neighbour solicitations to the solicited-node group, which
/// the backup listens to with `arp_validate`, and advertisements in answer.
fn smoke_bond_ns_monitor() -> TestResult {
    const TARGET6: [u8; 16] = [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3];
    const GROUP_MAC: [u8; 6] = [0x33, 0x33, 0xff, 1, 2, 3];
    result((|| {
        setup(bonding::BOND_MODE_ACTIVEBACKUP)?;
        let ops = rtnl_link_ops_get("bond").ok_or("ops")?;
        let change = ops.changelink.ok_or("changelink")?;
        let set_targets = |targets: &[[u8; 16]]| {
            let mut nest = Vec::new();
            for (i, target) in targets.iter().enumerate() {
                attr(&mut nest, i as u16, target);
            }
            let mut data = Vec::new();
            attr(&mut data, bonding::IFLA_BOND_NS_IP6_TARGET, &nest);
            change(BOND, Some(&data))
        };
        let mut loopback = [0u8; 16];
        loopback[15] = 1;
        if set_targets(&[loopback]) != Err(22) || set_targets(&[TARGET6, TARGET6]) != Err(22) {
            return Err("a target that cannot be, or is there, not -EINVAL");
        }
        store("arp_interval", "10000").map_err(|_| "arp_interval")?;
        store("arp_validate", "active").map_err(|_| "arp_validate")?;
        set_targets(&[TARGET6]).map_err(|_| "ns_ip6_target")?;
        enslave_and_up()?;
        let info = (ops.fill_info)(BOND).ok_or("fill_info")?;
        if !info.windows(16).any(|w| w == TARGET6)
            || proc_lines("NS IPv6 target/s (xx::xx form): 2001:db8::1:203") != 1
        {
            return Err("the target is not reported");
        }
        let listens = |name: &str| {
            iface::ifindex_of(name).is_some_and(|index| {
                let addrs = iface::dev_hw_addrs(0, index);
                addrs.iter().any(|a| a.addr == GROUP_MAC)
            })
        };
        if listens(S0) || !listens(S1) {
            return Err("not the backup alone listens for the solicitations");
        }
        // An advertisement of the target to all nodes.
        let mut all_nodes = [0u8; 16];
        (all_nodes[0], all_nodes[1], all_nodes[15]) = (0xff, 2, 1);
        let mut advert = Vec::new();
        crate::ipv6_stack::build_frame(
            &mut advert,
            crate::ipv6_stack::Ipv6FrameSpec {
                src_mac: PEER,
                dst_mac: [0x33, 0x33, 0, 0, 0, 1],
                src_ip: TARGET6,
                dst_ip: all_nodes,
                next_header: 58,
                hop_limit: 255,
                body: &crate::ipv6::ndp::build_unsolicited_na(TARGET6, PEER),
            },
        );
        // The route goes with the bond.
        use crate::ipv6::route;
        route::add(route::Route {
            prefix: TARGET6,
            prefix_len: 64,
            gateway: None,
            iface: String::from(BOND),
            metric: 0,
            valid_deadline_ns: 0,
            protocol: route::RTPROT_KERNEL,
            pref: route::PREF_MEDIUM,
        });
        let ip = frame(MAC0);
        TX0.lock().clear();
        arp_rounds(5, &[(S0, advert.as_slice()), (S1, &ip)])?;
        expect_active(S0, "failover while the target advertises itself")?;
        let sent = core::mem::take(&mut *TX0.lock());
        let is_solicitation = |f: &Vec<u8>| {
            f[..6] == GROUP_MAC
                && f.get(12..14) == Some(&[0x86, 0xdd][..])
                && f.get(54) == Some(&135)
                && f.get(62..78) == Some(&TARGET6[..])
        };
        if sent.iter().filter(|f| is_solicitation(f)).count() != 5 {
            return Err("not one solicitation per round");
        }
        arp_rounds(3, &[(S0, &ip), (S1, &ip)])?;
        expect_active(S1, "no failover without advertisements")?;
        if !listens(S0) || listens(S1) {
            return Err("the solicited-node group did not change slaves");
        }
        store("arp_validate", "none").map_err(|_| "arp_validate off")?;
        if listens(S0) || listens(S1) {
            return Err("a slave listens without arp_validate");
        }
        Ok(())
    })())
}
kernel_test_in!("net/bonding", smoke_bond_ns_monitor);

/// A target behind a VLAN device on the bond is probed with its tag; one
/// behind another device is not probed.
fn smoke_bond_arp_probe_tagged() -> TestResult {
    const VLAN: &str = "bondt0.7";
    const OTHER: &str = "bondto0";
    let r = (|| {
        iface::unregister(VLAN);
        iface::unregister(OTHER);
        setup(bonding::BOND_MODE_ACTIVEBACKUP)?;
        store("arp_interval", "10000").map_err(|_| "arp_interval")?;
        store("arp_ip_target", "+192.0.2.9").map_err(|_| "arp_ip_target")?;
        store("arp_ip_target", "+198.51.100.9").map_err(|_| "arp_ip_target")?;
        enslave_and_up()?;
        let mut data = Vec::new();
        attr(&mut data, 1, &7u16.to_ne_bytes());
        let ops = rtnl_link_ops_get("vlan").ok_or("vlan kind not registered")?;
        let vreq = LinkReq {
            ifname: Some(VLAN),
            link: iface::ifindex_of(BOND),
            ..LinkReq::default()
        };
        (ops.newlink)(&vreq, Some(&data)).map_err(|_| "vlan newlink")?;
        iface::set_link_state(VLAN, true);
        iface::add_addr(VLAN, ARP_ADDR, 24);
        iface::register(OTHER, PMAC0, peer_capture0);
        iface::set_link_state(OTHER, true);
        iface::add_addr(OTHER, [198, 51, 100, 1], 24);
        TX0.lock().clear();
        PTX0.lock().clear();
        arp_round(&[])?;
        let mut sent = core::mem::take(&mut *TX0.lock());
        sent.retain(|f| f.windows(2).skip(12).take(5).any(|ty| ty == [0x08, 0x06]));
        let [probe] = sent.as_slice() else {
            return Err("not one probe");
        };
        if *probe != crate::vlan_reinsert(&arp_probe(TARGET)[..42], 7) {
            return Err("the probe does not have the VLAN's tag and address");
        }
        Ok(())
    })();
    iface::del_addr(VLAN, ARP_ADDR, 24);
    iface::unregister(VLAN);
    iface::del_addr(OTHER, [198, 51, 100, 1], 24);
    iface::unregister(OTHER);
    result(r)
}
kernel_test_in!("net/bonding", smoke_bond_arp_probe_tagged);

/// `n` ticks (100 ms) of the load balancing.
fn alb_ticks(n: usize) -> Result<(), &'static str> {
    let _rtnl = crate::rtnl::rtnl_lock();
    for _ in 0..n {
        bonding::__alb_monitor_for_test(BOND).ok_or("the load balancing stopped")?;
    }
    Ok(())
}

/// Learning packets for `mac` (ETH_P_LOOPBACK) among the captured frames.
fn learning(tx: &Tx, mac: [u8; 6]) -> usize {
    let tx = tx.lock();
    tx.iter()
        .filter(|f| f.len() == 60 && f[12..14] == [0x90, 0] && f[..6] == mac && f[6..12] == mac)
        .count()
}

/// Send `frames` IPv4 frames of 1000 bytes to each of 16 stations. Returns
/// how many stations each slave served; an error when one was served by both
/// or a frame has another source than its slave's address.
fn send_flows(frames: usize) -> Result<(usize, usize), &'static str> {
    let mut served = (0, 0);
    for station in 0..16u8 {
        TX0.lock().clear();
        TX1.lock().clear();
        let mut f = frame([0x02, 0, 0, 0, 0xb3, station]);
        f[14] = 0x45;
        f[23] = 17;
        f[30..34].copy_from_slice(&[198, 51, 100, station]);
        f.resize(1000, 0);
        for _ in 0..frames {
            let sent = iface::lookup(BOND).is_some_and(|d| d.xmit(&f).is_ok());
            if !sent {
                return Err("a frame was not sent");
            }
        }
        for (tx, name) in [(&TX0, S0), (&TX1, S1)] {
            let source = mac_of(name);
            if tx.lock().iter().any(|f| f[6..12] != source) {
                return Err("a frame does not come from its slave's address");
            }
        }
        let count = (TX0.lock().len(), TX1.lock().len());
        match count {
            (n, 0) if n == frames => served.0 += 1,
            (0, n) if n == frames => served.1 += 1,
            _ => return Err("one station was served by two slaves"),
        }
    }
    Ok(served)
}

/// balance-tlb: a station stays on its slave, the load is spread anew every
/// 10 s, and a failover moves the bond's address.
fn smoke_bond_balance_tlb() -> TestResult {
    result((|| {
        setup(bonding::BOND_MODE_TLB)?;
        enslave_and_up()?;
        // `dev->dev_addr`: the active slave has the bond's address, the other
        // one its own.
        if [mac_of(BOND), mac_of(S0), mac_of(S1)] != [MAC0, MAC0, MAC1] {
            return Err("wrong addresses after enslaving");
        }
        // Without a history nothing speaks against the first slave.
        if send_flows(3)? != (16, 0) {
            return Err("new stations did not go to the slave with most room");
        }
        alb_ticks(101)?;
        if send_flows(3)? != (8, 8) {
            return Err("16 equal stations were not spread evenly");
        }
        // Learning packets every second (`lp_interval`).
        TX0.lock().clear();
        TX1.lock().clear();
        alb_ticks(20)?;
        if learning(&TX0, MAC0) != 2 || learning(&TX1, MAC1) != 2 {
            return Err("not one learning packet per second and slave");
        }
        // Broadcasts go through the active slave.
        TX0.lock().clear();
        TX1.lock().clear();
        xmit_bond([0xff; 6])?;
        if TX0.lock().len() != 1 || !TX1.lock().is_empty() {
            return Err("a broadcast did not go through the active slave");
        }
        carrier(S0, false);
        poll(1)?;
        expect_active(S1, "no failover")?;
        if [mac_of(BOND), mac_of(S0), mac_of(S1)] != [MAC0, MAC1, MAC0] {
            return Err("the slaves did not exchange their addresses");
        }
        if learning(&TX1, MAC0) == 0 {
            return Err("the switch was not told where the bond's address is");
        }
        if send_flows(2)? != (0, 16) {
            return Err("stations stayed on the failed slave");
        }
        bonding::release_slave(BOND, S0).map_err(|_| "release s0")?;
        bonding::release_slave(BOND, S1).map_err(|_| "release s1")?;
        if [mac_of(S0), mac_of(S1)] != [MAC0, MAC1] {
            return Err("released slaves did not get their addresses back");
        }
        teardown();

        // Without dynamic balancing the transmit hash chooses, at once.
        setup_with(
            bonding::BOND_MODE_TLB,
            &[(bonding::IFLA_BOND_TLB_DYNAMIC_LB, &[0])],
        )?;
        enslave_and_up()?;
        let (a, b) = send_flows(3)?;
        if a == 0 || b == 0 {
            return Err("the transmit hash used one slave only");
        }
        if bonding::__works_pending_for_test(BOND) {
            return Err("a work is pending though the test runs them");
        }
        Ok(())
    })())
}
kernel_test_in!("net/bonding", smoke_bond_balance_tlb);

/// The address the hardware of [`NotesMac`] was given last.
static HW_MAC: IrqSafeSpinLock<[u8; 6]> = IrqSafeSpinLock::new([0; 6]);

#[derive(Debug)]
struct NotesMac;
impl iface::DeviceControl for NotesMac {
    fn configure(&self, config: &iface::DeviceConfig) -> Result<(), i32> {
        *HW_MAC.lock() = config.mac;
        Ok(())
    }
}

/// balance-tlb gives the hardware of every slave the bond's address, while
/// the device shows its own. A backup slave that is released gives it back.
fn smoke_bond_tlb_release_restores_hardware_address() -> TestResult {
    result((|| {
        setup(bonding::BOND_MODE_TLB)?;
        iface::set_device_control(S1, narf_lib::tcb_arena::TcbArc::new(NotesMac));
        enslave_and_up()?;
        if mac_of(S1) != MAC1 || *HW_MAC.lock() != MAC0 {
            return Err("the backup's hardware does not have the bond's address");
        }
        bonding::release_slave(BOND, S1).map_err(|_| "release s1")?;
        if mac_of(S1) != MAC1 || *HW_MAC.lock() != MAC1 {
            return Err("the hardware of a released slave kept the bond's address");
        }
        Ok(())
    })())
}
kernel_test_in!(
    "net/bonding",
    smoke_bond_tlb_release_restores_hardware_address
);

/// The bond takes the backup's own address: the slaves exchange what they
/// show, and the backup keeps the first slave's address in hardware. Released,
/// it has its own again there too.
fn smoke_bond_tlb_release_of_the_bonds_address() -> TestResult {
    result((|| {
        setup(bonding::BOND_MODE_TLB)?;
        iface::set_device_control(S1, narf_lib::tcb_arena::TcbArc::new(NotesMac));
        enslave_and_up()?;
        iface::try_set_mac(BOND, MAC1).map_err(|_| "set the bond's address")?;
        if [mac_of(BOND), mac_of(S0), mac_of(S1)] != [MAC1, MAC1, MAC0] {
            return Err("the slaves did not exchange their addresses");
        }
        bonding::release_slave(BOND, S1).map_err(|_| "release s1")?;
        if mac_of(S1) != MAC1 || *HW_MAC.lock() != MAC1 {
            return Err("the hardware of the released slave kept another address");
        }
        Ok(())
    })())
}
kernel_test_in!("net/bonding", smoke_bond_tlb_release_of_the_bonds_address);

const CLIENT1: ([u8; 6], [u8; 4]) = ([0x02, 0, 0, 0, 0xb4, 1], [192, 0, 2, 11]);
const CLIENT2: ([u8; 6], [u8; 4]) = ([0x02, 0, 0, 0, 0xb4, 2], [192, 0, 2, 12]);
const CLIENT3: ([u8; 6], [u8; 4]) = ([0x02, 0, 0, 0, 0xb4, 3], [192, 0, 2, 13]);

/// The ARP replies for [`ARP_ADDR`] to `client` among the captured frames
/// that name `mac` and come from it.
fn replies(tx: &Tx, client: ([u8; 6], [u8; 4]), mac: [u8; 6]) -> usize {
    let tx = tx.lock();
    tx.iter()
        .filter(|f| {
            let arp = f.get(14..).and_then(crate::pkt::parse_arp);
            f[..6] == client.0
                && f[6..12] == mac
                && f[12..14] == [0x08, 0x06]
                && arp.is_some_and(|a| a.sha == mac && a.spa == ARP_ADDR && a.tpa == client.1)
        })
        .count()
}

/// balance-alb: the bond's ARP replies hand each client the address of a
/// slave, and clients of a slave that fails are told another one.
fn smoke_bond_balance_alb() -> TestResult {
    fn clear() {
        TX0.lock().clear();
        TX1.lock().clear();
    }
    /// The stack of the bond answers `client`.
    fn answer(client: ([u8; 6], [u8; 4])) -> Result<(), &'static str> {
        let request = crate::pkt::ArpPacket {
            op: crate::pkt::ARP_OP_REQUEST,
            sha: client.0,
            spa: client.1,
            tha: [0; 6],
            tpa: ARP_ADDR,
        };
        let mut f = [0u8; 42];
        let _ = crate::pkt::build_arp_reply(&mut f, MAC0, ARP_ADDR, &request);
        let dev = iface::lookup(BOND).ok_or("bond gone")?;
        dev.xmit(&f).map_err(|_| "ARP reply")
    }
    result((|| {
        setup(bonding::BOND_MODE_ALB)?;
        crate::tcp_stack::init();
        enslave_and_up()?;
        if [mac_of(BOND), mac_of(S0), mac_of(S1)] != [MAC0, MAC0, MAC1] {
            return Err("the slaves do not have addresses of their own");
        }
        clear();
        answer(CLIENT1)?;
        answer(CLIENT2)?;
        if replies(&TX0, CLIENT1, MAC0) != 1 || replies(&TX1, CLIENT2, MAC1) != 1 {
            return Err("two clients were not given two slaves");
        }
        // Told again, twice, at the next tick, and not after that.
        clear();
        alb_ticks(50)?;
        if replies(&TX0, CLIENT1, MAC0) != 2 || replies(&TX1, CLIENT2, MAC1) != 2 {
            return Err("the clients were not updated once");
        }

        // What a client sends to its slave's address is the bond's.
        let slave = iface::lookup(S1).ok_or("s1 gone")?;
        let mut f = frame(MAC1);
        let r = iface::run_rx_handler(&slave, &mut f, &crate::RxMeta::default(), None);
        if r != iface::RxHandlerResult::Consumed || f[..6] != MAC0 {
            return Err("a frame for a slave's address was not taken as the bond's");
        }
        // Nor does the bond touch an ARP message it receives.
        let mut f = alloc::vec![0u8; 60];
        let request = crate::pkt::ArpPacket {
            op: crate::pkt::ARP_OP_REQUEST,
            sha: MAC0,
            spa: ARP_ADDR,
            tha: [0; 6],
            tpa: CLIENT3.1,
        };
        let _ = crate::pkt::build_arp_reply(&mut f, CLIENT3.0, CLIENT3.1, &request);
        let before = f.clone();
        // The bond asks for a third client: the request names the bond's
        // address, and the answer makes it one to be told another.
        let dev = iface::lookup(BOND).ok_or("bond gone")?;
        let _ = crate::pkt::build_arp_request(&mut f, MAC0, ARP_ADDR, CLIENT3.1);
        clear();
        dev.xmit(&f).map_err(|_| "ARP request")?;
        let asked = |tx: &Tx| {
            let tx = tx.lock();
            tx.iter().filter(|sent| sent[14..42] == f[14..42]).count()
        };
        if asked(&TX0) + asked(&TX1) != 1 {
            return Err("the request does not name the bond's address");
        }
        let slave = iface::lookup(S0).ok_or("s0 gone")?;
        let mut f = before.clone();
        iface::run_rx_handler(&slave, &mut f, &crate::RxMeta::default(), None);
        if f != before {
            return Err("a received ARP message was changed");
        }
        clear();
        alb_ticks(50)?;
        if replies(&TX0, CLIENT3, MAC0) + replies(&TX1, CLIENT3, MAC1) != 2 {
            return Err("the client that answered was not told its slave");
        }

        // A slave that fails: its clients are told the other's address, which
        // also takes the frames that still come for the old one.
        clear();
        carrier(S1, false);
        poll(1)?;
        let promisc = || iface::lookup(S0).is_some_and(|d| d.promisc);
        if !promisc() || learning(&TX0, MAC1) == 0 {
            return Err("the active slave does not stand in for the failed one");
        }
        alb_ticks(30)?;
        if replies(&TX0, CLIENT2, MAC0) == 0 {
            return Err("the client of the failed slave was not told");
        }
        alb_ticks(80)?;
        if promisc() {
            return Err("the active slave stays promiscuous");
        }
        // It is back: the clients are spread again.
        carrier(S1, true);
        poll(1)?;
        clear();
        alb_ticks(30)?;
        let on_s1 = [CLIENT1, CLIENT2, CLIENT3].map(|client| replies(&TX1, client, MAC1));
        if on_s1.iter().all(|n| *n == 0) {
            return Err("no client was given the slave that came back");
        }

        // A new address goes to the active slave alone.
        iface::try_set_mac(BOND, PEER).map_err(|_| "set the bond's address")?;
        if [mac_of(BOND), mac_of(S0), mac_of(S1)] != [PEER, PEER, MAC1] {
            return Err("the bond's address did not go to the active slave alone");
        }
        carrier(S0, false);
        poll(1)?;
        if [mac_of(S0), mac_of(S1)] != [MAC1, PEER] {
            return Err("the slaves did not exchange their addresses");
        }
        // The other slave gives the permanent address back.
        bonding::release_slave(BOND, S1).map_err(|_| "release s1")?;
        if mac_of(S1) != MAC1 {
            return Err("a released slave did not get its address back");
        }
        Ok(())
    })())
}
kernel_test_in!("net/bonding", smoke_bond_balance_alb);

/// `bond_alb_clear_vlan`: the clients of a VLAN that is deleted are not told
/// of another slave when theirs fails; those of one that stays are.
fn smoke_bond_alb_forgets_a_vlan() -> TestResult {
    const VLAN: &str = "bondt0.105";
    /// How many tagged updates the client got after its slave failed.
    fn told(delete: bool) -> Result<usize, &'static str> {
        setup(bonding::BOND_MODE_ALB)?;
        crate::tcp_stack::init();
        // The tag stays beside the frame, as with slaves that insert it.
        for name in [S0, S1] {
            let offloads = crate::OffloadCapabilities {
                vlan_insert: true,
                ..crate::OffloadCapabilities::default()
            };
            iface::set_offloads(name, offloads);
        }
        enslave_and_up()?;
        add_vlan(VLAN, 105).map_err(|_| "vlan newlink")?;
        let request = crate::pkt::ArpPacket {
            op: crate::pkt::ARP_OP_REQUEST,
            sha: CLIENT1.0,
            spa: CLIENT1.1,
            tha: [0; 6],
            tpa: ARP_ADDR,
        };
        let mut f = [0u8; 42];
        let _ = crate::pkt::build_arp_reply(&mut f, MAC0, ARP_ADDR, &request);
        let meta = crate::TxMeta {
            vlan_tag: Some(105),
            ..crate::TxMeta::default()
        };
        let dev = iface::lookup(BOND).ok_or("bond gone")?;
        dev.xmit_meta(&f, meta).map_err(|_| "ARP reply")?;
        alb_ticks(50)?;
        if delete {
            let ops = rtnl_link_ops_get("vlan").ok_or("vlan ops")?;
            (ops.dellink.ok_or("vlan dellink")?)(VLAN).map_err(|_| "vlan dellink")?;
        }
        TX0.lock().clear();
        TX1.lock().clear();
        carrier(S0, false);
        poll(1)?;
        alb_ticks(30)?;
        let tx = TX1.lock();
        let tagged = |f: &&Vec<u8>| f[..6] == CLIENT1.0 && f[12..16] == [0x81, 0, 0, 105];
        Ok(tx.iter().filter(tagged).count())
    }
    let r = (|| {
        iface::unregister(VLAN);
        if told(false)? == 0 {
            return Err("the client in a VLAN was not told its new slave");
        }
        iface::unregister(VLAN);
        if told(true)? != 0 {
            return Err("a client in a deleted VLAN is still told");
        }
        Ok(())
    })();
    iface::unregister(VLAN);
    result(r)
}
kernel_test_in!("net/bonding", smoke_bond_alb_forgets_a_vlan);

/// The payload of the first attribute `kind` in `raw`.
fn find_attr(raw: &[u8], kind: u16) -> Option<Vec<u8>> {
    let mut off = 0;
    while off + 4 <= raw.len() {
        let len = usize::from(u16::from_ne_bytes([raw[off], raw[off + 1]]));
        if len < 4 || off + len > raw.len() {
            return None;
        }
        if u16::from_ne_bytes([raw[off + 2], raw[off + 3]]) & 0x3fff == kind {
            return Some(raw[off + 4..off + len].to_vec());
        }
        off += (len + 3) & !3;
    }
    None
}

/// `IFLA_INFO_SLAVE_DATA` of a slave's link message.
fn slave_data(name: &str) -> Result<Vec<u8>, &'static str> {
    use crate::netlink_route::link_ops as ops;
    let ifindex = iface::ifindex_of(name).ok_or("slave index")?;
    let link = ops::fill_link(name, ifindex, (0, 0), true);
    let info = find_attr(&link, ops::IFLA_LINKINFO).ok_or("linkinfo")?;
    if find_attr(&info, ops::IFLA_INFO_SLAVE_KIND).as_deref() != Some(&b"bond\0"[..]) {
        return Err("a slave's link message without IFLA_INFO_SLAVE_KIND");
    }
    find_attr(&info, ops::IFLA_INFO_SLAVE_DATA).ok_or("no IFLA_INFO_SLAVE_DATA")
}

/// `ip link set <name> type bond_slave ...`.
fn set_slave(name: &str, kind: u16, value: &[u8]) -> i32 {
    use crate::netlink_route as rt;
    let mut data = Vec::new();
    attr(&mut data, kind, value);
    let mut info = Vec::new();
    attr(&mut info, rt::link_ops::IFLA_INFO_SLAVE_KIND, b"bond\0");
    attr(&mut info, rt::link_ops::IFLA_INFO_SLAVE_DATA, &data);
    let ifindex = iface::ifindex_of(name).unwrap_or(0);
    rtnl(
        rt::RTM_NEWLINK,
        1 | 4,
        ifindex,
        &[(rt::link_ops::IFLA_LINKINFO, info)],
    )
}

/// A slave's own options and state in its link message, and the flags of a
/// bond and a slave.
fn smoke_bond_slave_netlink() -> TestResult {
    result((|| {
        const PRIO: u16 = bonding::IFLA_BOND_SLAVE_PRIO;
        const QUEUE: u16 = bonding::IFLA_BOND_SLAVE_QUEUE_ID;
        setup(bonding::BOND_MODE_ACTIVEBACKUP)?;
        if set_slave(S1, PRIO, &5i32.to_ne_bytes()) != -95 {
            return Err("slave data for a device without a master not -EOPNOTSUPP");
        }
        enslave_and_up()?;
        expect_active(S0, "the first slave is not active")?;
        // `bond_option_prio_set`: the higher priority takes over at once.
        if set_slave(S1, PRIO, &5i32.to_ne_bytes()) != 0 {
            return Err("prio refused");
        }
        expect_active(S1, "the slave of the higher priority did not take over")?;
        if set_slave(S1, PRIO, &(-1i32).to_ne_bytes()) != 0 {
            return Err("a negative prio refused");
        }
        expect_active(S0, "the slave of the lower priority stayed active")?;
        // With a primary it is only kept.
        store("primary", S0).map_err(|_| "store primary")?;
        if set_slave(S1, PRIO, &9i32.to_ne_bytes()) != 0 {
            return Err("prio refused with a primary");
        }
        expect_active(S0, "a priority overruled the primary")?;
        if set_slave(S1, QUEUE, &3u16.to_ne_bytes()) != 0 {
            return Err("queue_id refused");
        }
        if set_slave(S0, QUEUE, &3u16.to_ne_bytes()) != -1 {
            return Err("a queue_id twice not -EPERM");
        }
        let port_prio = bonding::IFLA_BOND_SLAVE_ACTOR_PORT_PRIO;
        if set_slave(S1, port_prio, &7u16.to_ne_bytes()) != -13 {
            return Err("actor_port_prio in active-backup not -EACCES");
        }
        if set_slave(S1, PRIO, &[9, 0]) != -34 {
            return Err("a short prio not -ERANGE");
        }
        let data = slave_data(S1)?;
        let wanted: [(u16, &[u8]); 6] = [
            (bonding::IFLA_BOND_SLAVE_STATE, &[1]),
            (bonding::IFLA_BOND_SLAVE_MII_STATUS, &[0]),
            (
                bonding::IFLA_BOND_SLAVE_LINK_FAILURE_COUNT,
                &0u32.to_ne_bytes(),
            ),
            (bonding::IFLA_BOND_SLAVE_PERM_HWADDR, &MAC1),
            (QUEUE, &3u16.to_ne_bytes()),
            (PRIO, &9i32.to_ne_bytes()),
        ];
        for (kind, want) in wanted {
            if find_attr(&data, kind).as_deref() != Some(want) {
                return Err("IFLA_INFO_SLAVE_DATA has a wrong value");
            }
        }
        if find_attr(&data, port_prio).is_some() {
            return Err("802.3ad data in active-backup");
        }
        let flags = |name: &str| iface::uid_of(name).map(|uid| bonding::dev_flags(name, uid));
        if flags(BOND) != Some(0x400) || flags(S0) != Some(0x800) {
            return Err("IFF_MASTER or IFF_SLAVE missing");
        }
        teardown();
        setup(bonding::BOND_MODE_8023AD)?;
        enslave_and_up()?;
        lonely_ticks(10)?;
        if set_slave(S0, PRIO, &5i32.to_ne_bytes()) != -13 {
            return Err("prio in 802.3ad not -EACCES");
        }
        if set_slave(S0, port_prio, &7u16.to_ne_bytes()) != 0 {
            return Err("actor_port_prio refused");
        }
        let data = slave_data(S0)?;
        let actor = find_attr(&data, bonding::IFLA_BOND_SLAVE_AD_ACTOR_OPER_PORT_STATE);
        if find_attr(&data, port_prio).as_deref() != Some(&7u16.to_ne_bytes()[..])
            || find_attr(&data, bonding::IFLA_BOND_SLAVE_AD_AGGREGATOR_ID).is_none()
            || actor.is_none_or(|state| state[0] & bonding::LACP_STATE_AGGREGATION == 0)
        {
            return Err("the port's state is not in the slave data");
        }
        // `bond_fill_info`: the actor's settings only for CAP_NET_ADMIN, the
        // aggregator for everyone. Through a dump, as a reader gets it.
        let bond_data = |net_admin: bool| {
            use crate::netlink_route as rt;
            let ifindex = iface::ifindex_of(BOND)?;
            let mut msg = alloc::vec![0u8; 32];
            msg[0] = 32;
            msg[4..6].copy_from_slice(&rt::RTM_GETLINK.to_ne_bytes());
            msg[6] = 1; // NLM_F_REQUEST
            msg[20..24].copy_from_slice(&ifindex.to_ne_bytes());
            let options = rt::ReplyOptions {
                net_admin,
                ..Default::default()
            };
            let link = rt::build_replies_with_options(&msg, None, options).ok()?;
            let info = find_attr(link.first()?.get(32..)?, rt::link_ops::IFLA_LINKINFO)?;
            find_attr(&info, rt::link_ops::IFLA_INFO_DATA)
        };
        for net_admin in [true, false] {
            let data = bond_data(net_admin).ok_or("RTM_GETLINK of the bond")?;
            for (kind, shown) in [
                (bonding::IFLA_BOND_AD_ACTOR_SYS_PRIO, net_admin),
                (bonding::IFLA_BOND_AD_USER_PORT_KEY, net_admin),
                (bonding::IFLA_BOND_AD_ACTOR_SYSTEM, net_admin),
                (bonding::IFLA_BOND_AD_INFO, true),
                (bonding::IFLA_BOND_LACP_STRICT, true),
            ] {
                if find_attr(&data, kind).is_some() != shown {
                    return Err("the actor's settings do not follow CAP_NET_ADMIN");
                }
            }
        }
        // The new priority is told to the partner.
        let _ = slow_frames(&TX0);
        lonely_ticks(4)?;
        let sent = slow_frames(&TX0)
            .pop()
            .and_then(|f| bonding::lacp_pdu_decode(&f[14..]))
            .map(|(actor, _)| actor.port_priority);
        if sent != Some(7) {
            return Err("the LACPDU does not carry actor_port_prio");
        }
        Ok(())
    })())
}
kernel_test_in!("net/bonding", smoke_bond_slave_netlink);

/// `bond_do_ioctl` and `bond_eth_ioctl` below the socket layer.
fn smoke_bond_ioctls() -> TestResult {
    result((|| {
        let change = |cmd: u32, slave: &str| bonding::bond_change_ioctl(BOND, cmd, slave);
        setup(bonding::BOND_MODE_ACTIVEBACKUP)?;
        carrier(S0, true);
        carrier(S1, true);
        for name in [S0, S1] {
            change(bonding::SIOCBONDENSLAVE, name).map_err(|_| "SIOCBONDENSLAVE")?;
        }
        if !iface::set_link_state(BOND, true) {
            return Err("bond up");
        }
        change(bonding::SIOCBONDCHANGEACTIVE, S1).map_err(|_| "SIOCBONDCHANGEACTIVE")?;
        expect_active(S1, "SIOCBONDCHANGEACTIVE had no effect")?;
        if change(bonding::SIOCBONDENSLAVE, S1) != Err(16) {
            return Err("a slave enslaved again not -EBUSY");
        }
        let mut info = [0u8; bonding::IFSLAVE_LEN];
        bonding::bond_slave_info_query(BOND, &mut info).map_err(|_| "slave 0")?;
        // Up, and the backup.
        if &info[4..12] != b"bondts0\0" || info[20] != 0 || info[21] != 1 {
            return Err("struct ifslave of the first slave is wrong");
        }
        info[..4].copy_from_slice(&(-1i32).to_ne_bytes());
        if bonding::bond_slave_info_query(BOND, &mut info) != Err(19) {
            return Err("a negative slave_id not -ENODEV");
        }
        // `struct ifbond`: active-backup, two slaves, miimon 100.
        if bonding::bond_info_query(BOND) != Some([1, 0, 0, 0, 2, 0, 0, 0, 100, 0, 0, 0]) {
            return Err("struct ifbond is wrong");
        }
        // The status register of the bond's PHY follows its carrier.
        let mut mii = [9u8, 0, 1, 0, 0, 0, 0, 0];
        bonding::bond_mii_ioctl(BOND, true, &mut mii);
        if mii != [0, 0, 1, 0, 0, 0, 4, 0] {
            return Err("SIOCGMIIPHY of a bond with carrier");
        }
        carrier(S0, false);
        carrier(S1, false);
        poll(1)?;
        bonding::bond_mii_ioctl(BOND, false, &mut mii);
        if mii[6] != 0 {
            return Err("the link bit without carrier");
        }
        change(bonding::SIOCBONDRELEASE, S1).map_err(|_| "SIOCBONDRELEASE")?;
        if change(bonding::SIOCBONDRELEASE, S1) != Err(22) {
            return Err("a device released twice not -EINVAL");
        }
        // The bond takes the address of any device named.
        change(bonding::SIOCBONDSETHWADDR, S1).map_err(|_| "SIOCBONDSETHWADDR")?;
        if mac_of(BOND) != MAC1 {
            return Err("SIOCBONDSETHWADDR had no effect");
        }
        Ok(())
    })())
}
kernel_test_in!("net/bonding", smoke_bond_ioctls);

/// `RTM_GETSTATS`: the LACP counters of an 802.3ad bond and of its slaves
/// (`ip link xstats type bond`), and the errors of a bad request.
fn smoke_bond_xstats() -> TestResult {
    use crate::netlink_route::{self as rt, stats as st};

    const XSTATS: u32 = 1 << (st::IFLA_STATS_LINK_XSTATS - 1);
    const XSTATS_SLAVE: u32 = 1 << (st::IFLA_STATS_LINK_XSTATS_SLAVE - 1);
    const LINK_64: u32 = 1 << (st::IFLA_STATS_LINK_64 - 1);

    // One request with these flags; its replies.
    fn ask(flags: u16, ifindex: u32, filter: u32) -> Vec<Vec<u8>> {
        let mut msg = alloc::vec![0u8; 28];
        msg[0] = 28;
        msg[4..6].copy_from_slice(&st::RTM_GETSTATS.to_ne_bytes());
        msg[6..8].copy_from_slice(&flags.to_ne_bytes());
        msg[20..24].copy_from_slice(&ifindex.to_ne_bytes());
        msg[24..28].copy_from_slice(&filter.to_ne_bytes());
        rt::build_replies(&msg).unwrap_or_default()
    }

    // `(lacpdu_rx, lacpdu_tx)` in the message of the device `ifindex`.
    fn counters(replies: &[Vec<u8>], ifindex: u32, attr: u16) -> Option<(u64, u64)> {
        let ifindex = ifindex.to_ne_bytes();
        let message = replies
            .iter()
            .find(|m| m.get(20..24) == Some(&ifindex[..]))?;
        let bond = find_attr(&find_attr(message.get(28..)?, attr)?, 2)?;
        let ad = find_attr(&bond, 1)?;
        let counter = |kind: u16| -> Option<u64> {
            Some(u64::from_ne_bytes(find_attr(&ad, kind)?.try_into().ok()?))
        };
        Some((counter(0)?, counter(1)?))
    }

    result((|| {
        setup_lacp(&[])?;
        lacp_ticks(30)?;
        let index = |name: &str| iface::ifindex_of(name).ok_or("a device is gone");
        let (bond, s0, s1) = (index(BOND)?, index(S0)?, index(S1)?);
        let one = ask(1, bond, XSTATS);
        let total = counters(&one, bond, st::IFLA_STATS_LINK_XSTATS).ok_or("no bond xstats")?;
        // A dump has the slaves' too.
        let all = ask(1 | 0x300, 0, XSTATS | XSTATS_SLAVE | LINK_64);
        let slave = |ifindex: u32| counters(&all, ifindex, st::IFLA_STATS_LINK_XSTATS_SLAVE);
        let (a, b) = (slave(s0).ok_or("no s0")?, slave(s1).ok_or("no s1")?);
        if a.0 == 0 || a.1 == 0 || total != (a.0 + b.0, a.1 + b.1) {
            return Err("the bond's LACPDU counters are not the sum of its slaves'");
        }
        if counters(&all, bond, st::IFLA_STATS_LINK_XSTATS_SLAVE).is_some() {
            return Err("a bond without a master has slave statistics");
        }
        // `struct rtnl_link_stats64`.
        let link = ask(1, s0, LINK_64);
        let stats = link.first().and_then(|m| find_attr(m.get(28..)?, 1));
        if stats.map(|s| s.len()) != Some(200) {
            return Err("IFLA_STATS_LINK_64 is not struct rtnl_link_stats64");
        }
        let errno = |replies: Vec<Vec<u8>>| {
            let raw = replies.first()?.get(16..20)?.try_into().ok()?;
            Some(i32::from_ne_bytes(raw))
        };
        if errno(ask(1, 0, XSTATS)) != Some(-22)
            || errno(ask(1, 0x7fff_fff0, XSTATS)) != Some(-19)
            || errno(ask(1, bond, 0)) != Some(-22)
            || errno(ask(1 | 0x300, 0, 0)) != Some(-22)
        {
            return Err("a bad request was not refused");
        }
        Ok(())
    })())
}
kernel_test_in!("net/bonding", smoke_bond_xstats);

/// `rtnetlink_event`: a failover is an `RTM_NEWLINK` with its `IFLA_EVENT` for
/// the bond and for the VLAN device on it; enslaving and releasing
/// (`NETDEV_JOIN`, `NETDEV_RELEASE`) send none of their own.
fn smoke_bond_link_messages() -> TestResult {
    use crate::netdev_notifier as nn;
    use crate::netlink_route::{self, IFLA_EVENT, RTM_NEWLINK};
    const VLAN: &str = "bondt0.101";
    // The device and the event of each message; 0 for none.
    static SEEN: IrqSafeSpinLock<Vec<(&'static str, u8)>> = IrqSafeSpinLock::new(Vec::new());
    fn sink(_net_ns_id: u64, group_mask: u32, message: &[u8]) {
        let kind = u16::from_ne_bytes([message[4], message[5]]);
        let about = |name: &str| {
            message
                .windows(name.len() + 1)
                .any(|w| w[..name.len()] == *name.as_bytes() && w[name.len()] == 0)
        };
        let Some(name) = [VLAN, BOND].into_iter().find(|name| about(name)) else {
            return;
        };
        let mut tail = Vec::new();
        attr(&mut tail, IFLA_EVENT, &0u32.to_ne_bytes());
        let (head, value) = message.split_at(message.len() - 4);
        let mut event = 0;
        if head.ends_with(&tail[..4]) {
            event = value.iter().copied().max().unwrap_or(0);
        }
        if group_mask == 1 && kind == RTM_NEWLINK {
            SEEN.lock().push((name, event));
        }
    }
    let prior = netlink_route::install_event_sink(sink);
    let r = (|| {
        iface::unregister(VLAN);
        setup(bonding::BOND_MODE_ACTIVEBACKUP)?;
        enslave_and_up()?;
        add_vlan(VLAN, 101).map_err(|_| "vlan newlink")?;
        SEEN.lock().clear();
        carrier(S0, false);
        poll(1)?;
        for name in [BOND, VLAN] {
            // IFLA_EVENT_BONDING_FAILOVER.
            if !SEEN.lock().contains(&(name, 3)) {
                return Err("no RTM_NEWLINK for a failover");
            }
        }
        let dev = iface::lookup(BOND).ok_or("bond gone")?;
        SEEN.lock().clear();
        for (event, want) in [
            (nn::NETDEV_JOIN, 0),
            (nn::NETDEV_RELEASE, 0),
            (nn::NETDEV_UP, 0),
            (nn::NETDEV_CHANGEADDR, 1),
        ] {
            netlink_route::rtnetlink_event(event, &dev);
            if SEEN.lock().len() != want {
                return Err("wrong events are RTM_NEWLINK messages");
            }
        }
        Ok(())
    })();
    match prior {
        Some(prior) => {
            netlink_route::install_event_sink(prior);
        }
        None => netlink_route::clear_event_sink(),
    }
    iface::unregister(VLAN);
    result(r)
}
kernel_test_in!("net/bonding", smoke_bond_link_messages);

/// `netdev_is_rx_handler_busy`: a device with a macvlan on it cannot be
/// enslaved, and a slave takes no macvlan.
fn smoke_bond_macvlan_port_is_busy() -> TestResult {
    const MACVLAN: &str = "bondtmv0";
    fn add_macvlan() -> Result<(), i32> {
        let ops = rtnl_link_ops_get("macvlan").ok_or(-1)?;
        let req = LinkReq {
            ifname: Some(MACVLAN),
            link: iface::ifindex_of(S0),
            ..LinkReq::default()
        };
        (ops.newlink)(&req, None).map(|_| ())
    }
    fn del_macvlan() {
        if let Some(dellink) = rtnl_link_ops_get("macvlan").and_then(|ops| ops.dellink) {
            let _ = dellink(MACVLAN);
        }
    }
    del_macvlan();
    let r = (|| {
        setup(bonding::BOND_MODE_ACTIVEBACKUP)?;
        add_macvlan().map_err(|_| "macvlan newlink")?;
        if bonding::enslave(BOND, S0) != Err(16) {
            return Err("enslaving a device with a macvlan not -EBUSY");
        }
        del_macvlan();
        bonding::enslave(BOND, S0).map_err(|_| "enslave s0")?;
        if add_macvlan() != Err(16) {
            return Err("a macvlan on a slave not -EBUSY");
        }
        Ok(())
    })();
    del_macvlan();
    result(r)
}
kernel_test_in!("net/bonding", smoke_bond_macvlan_port_is_busy);

/// `capable(CAP_NET_ADMIN)`: the actor's settings, the keys and the partner
/// of an 802.3ad bond read empty for others; the rest does not.
fn smoke_bond_sysfs_ad_needs_net_admin() -> TestResult {
    result((|| {
        setup(bonding::BOND_MODE_8023AD)?;
        for (attr, admin, other) in [
            ("ad_actor_sys_prio", "65535\n", ""),
            ("ad_actor_system", "00:00:00:00:00:00\n", ""),
            ("ad_user_port_key", "0\n", ""),
            ("ad_actor_key", "0\n", ""),
            ("ad_partner_key", "0\n", ""),
            ("ad_aggregator", "0\n", "0\n"),
            ("ad_num_ports", "0\n", "0\n"),
        ] {
            let read = |net_admin| bonding::bonding_sysfs_show(BOND, attr, net_admin);
            if read(true).as_deref() != Some(admin) || read(false).as_deref() != Some(other) {
                return Err(attr);
            }
        }
        Ok(())
    })())
}
kernel_test_in!("net/bonding", smoke_bond_sysfs_ad_needs_net_admin);

/// `bond_vlan_rx_add_vid` / `bond_vlan_rx_kill_vid`: a VLAN made on the bond
/// after the slaves joined reaches their filters, and a slave gives back what
/// it was given and nothing else.
fn smoke_bond_vlan_ids_follow_to_slaves() -> TestResult {
    use crate::iface::vlan_vids as vids;

    const VLAN: &str = "bondt0.102";
    const VID: (u16, u16) = (0x8100, 102);
    const VID0: (u16, u16) = (0x8100, 0);
    let r = (|| {
        iface::unregister(VLAN);
        setup(bonding::BOND_MODE_ACTIVEBACKUP)?;
        // Somebody else's reference on the same id.
        iface::vlan_vid_add(S0, VID.0, VID.1).map_err(|_| "vid of s0")?;
        enslave_and_up()?;
        // A bond that is up holds id 0, as any device that filters.
        if vids(S1) != [VID0] {
            return Err("id 0 of the bond is not on the slave");
        }
        add_vlan(VLAN, VID.1).map_err(|_| "vlan newlink")?;
        if vids(S1) != [VID0, VID] {
            return Err("a new VLAN's id did not reach the slave");
        }
        bonding::release_slave(BOND, S1).map_err(|_| "release s1")?;
        if !vids(S1).is_empty() {
            return Err("a released slave kept an id of the bond");
        }
        bonding::enslave(BOND, S1).map_err(|_| "enslave s1 again")?;
        if vids(S1) != [VID0, VID] {
            return Err("a new slave did not get the bond's ids");
        }
        let ops = rtnl_link_ops_get("vlan").ok_or("vlan ops")?;
        (ops.dellink.ok_or("vlan dellink")?)(VLAN).map_err(|_| "vlan dellink")?;
        if vids(S1) != [VID0] || vids(S0) != [VID, VID0] {
            return Err("deleting the VLAN took the wrong ids from the slaves");
        }
        bonding::release_slave(BOND, S0).map_err(|_| "release s0")?;
        if vids(S0) != [VID] {
            return Err("the release took a reference the bond did not have");
        }
        Ok(())
    })();
    iface::unregister(VLAN);
    result(r)
}
kernel_test_in!("net/bonding", smoke_bond_vlan_ids_follow_to_slaves);

/// A device that filters VLAN ids and takes none.
#[derive(Debug)]
struct NoVlan;
impl iface::DeviceControl for NoVlan {
    fn configure(&self, _: &iface::DeviceConfig) -> Result<(), i32> {
        Ok(())
    }
    fn nic(&self) -> Option<&dyn crate::nic::NicControl> {
        Some(self)
    }
}
impl crate::nic::NicControl for NoVlan {}

/// An id that one slave refuses is taken back from the others, and the VLAN
/// device is not made.
fn smoke_bond_vlan_id_refused_by_a_slave() -> TestResult {
    const VLAN: &str = "bondt0.103";
    const CTAG_FILTER: u64 = 1 << 9;
    result((|| {
        iface::unregister(VLAN);
        setup(bonding::BOND_MODE_ACTIVEBACKUP)?;
        iface::set_device_control(S1, narf_lib::tcb_arena::TcbArc::new(NoVlan));
        iface::set_hw_features(S1, CTAG_FILTER, CTAG_FILTER);
        bonding::enslave(BOND, S0).map_err(|_| "enslave s0")?;
        bonding::enslave(BOND, S1).map_err(|_| "enslave s1")?;
        if add_vlan(VLAN, 103) != Err(95) || iface::lookup(VLAN).is_some() {
            return Err("a VLAN that a slave refuses was made");
        }
        for name in [BOND, S0, S1] {
            if !iface::vlan_vids(name).is_empty() {
                return Err("an id is left after the refusal");
            }
        }
        Ok(())
    })())
}
kernel_test_in!("net/bonding", smoke_bond_vlan_id_refused_by_a_slave);

/// A receive mode set while somebody else holds rtnl does not wait for it, as
/// it may come from a poll pass that the holder waits for: the bond keeps it
/// and the slave gets it once rtnl is free.
fn smoke_bond_rx_mode_does_not_wait_for_rtnl() -> TestResult {
    const GROUP: [u8; 6] = [0x33, 0x33, 0, 0, 0, 0x78];
    result((|| {
        setup(bonding::BOND_MODE_ACTIVEBACKUP)?;
        enslave_and_up()?;
        let index = iface::ifindex_of(BOND).ok_or("bond gone")?;
        let slave = iface::ifindex_of(S0).ok_or("s0 gone")?;
        let has_group = |ifindex: u32| {
            let addrs = iface::dev_hw_addrs(0, ifindex);
            addrs.iter().any(|a| a.addr == GROUP)
        };
        let other = crate::rtnl::__lock_as_other_for_test().ok_or("rtnl is taken")?;
        let promisc = iface::dev_set_promiscuity(0, index, 1);
        let group = iface::dev_hw_addr_add(0, index, GROUP, false);
        let early = has_group(slave);
        drop(other);
        if promisc.is_err() || group.is_err() {
            return Err("the receive mode was refused while rtnl was taken");
        }
        if early {
            return Err("a slave was changed without rtnl");
        }
        if iface::dev_promisc_counts(0, index) != Some((1, 0)) || !has_group(index) {
            return Err("the bond did not keep its receive mode");
        }
        if !crate::rx_mode::__run_for_test() {
            return Err("the deferred receive mode was not passed on");
        }
        if iface::dev_promisc_counts(0, slave) != Some((1, 0)) || !has_group(slave) {
            return Err("the slave did not get the receive mode");
        }
        Ok(())
    })())
}
kernel_test_in!("net/bonding", smoke_bond_rx_mode_does_not_wait_for_rtnl);

/// How many references device `ifindex` has on `addr`.
fn addr_refs(ifindex: u32, addr: [u8; 6]) -> u32 {
    let addrs = iface::dev_hw_addrs(0, ifindex);
    let entry = addrs.iter().find(|a| a.addr == addr);
    entry.map_or(0, |a| a.refcount)
}

/// A slave's driver during whose first change to an MTU of 1400 the bond
/// joins [`JOINED`].
#[derive(Debug)]
struct JoinsBond(AtomicBool);
const JOINED: [u8; 6] = [0x33, 0x33, 0, 0, 0, 0x7a];
impl iface::DeviceControl for JoinsBond {
    fn configure(&self, config: &iface::DeviceConfig) -> Result<(), i32> {
        if config.mtu == 1400 && !self.0.swap(true, Ordering::Relaxed) {
            let bond = iface::ifindex_of(BOND).ok_or(19)?;
            iface::dev_hw_addr_add(0, bond, JOINED, false)?;
        }
        Ok(())
    }
}

/// An address that the bond joins while its MTU is being changed (a router
/// advertisement comes in meanwhile) is not refused; the slave gets it after.
fn smoke_bond_joins_a_group_during_an_mtu_change() -> TestResult {
    result((|| {
        setup(bonding::BOND_MODE_ACTIVEBACKUP)?;
        let driver = narf_lib::tcb_arena::TcbArc::new(JoinsBond(AtomicBool::new(false)));
        iface::set_device_control(S0, driver.clone());
        enslave_and_up()?;
        let bond = iface::ifindex_of(BOND).ok_or("bond gone")?;
        let slave = iface::ifindex_of(S0).ok_or("s0 gone")?;
        iface::try_set_mtu(BOND, 1400).map_err(|_| "the MTU or the group was refused")?;
        if !driver.0.load(Ordering::Relaxed) {
            return Err("the slave's MTU was not changed");
        }
        if [BOND, S0, S1].map(|n| iface::lookup(n).map(|d| d.mtu)) != [Some(1400); 3] {
            return Err("the MTU is not on the bond and its slaves");
        }
        if addr_refs(bond, JOINED) != 1 {
            return Err("the bond lost the group");
        }
        if !crate::rx_mode::__run_for_test() || addr_refs(slave, JOINED) != 1 {
            return Err("the slave did not get the group");
        }
        iface::dev_hw_addr_del(0, bond, JOINED, false).map_err(|_| "leave")?;
        // The work may have rtnl just now.
        if !crate::rx_mode::__run_for_test() || addr_refs(slave, JOINED) != 0 {
            return Err("the slave kept the group");
        }
        Ok(())
    })())
}
kernel_test_in!("net/bonding", smoke_bond_joins_a_group_during_an_mtu_change);

/// A slave that is in the middle of another change when the bond's receive
/// mode changes gets the change later, and keeps no address that the bond
/// gave up: not after a failover, and not after its release.
fn smoke_bond_busy_slave_gets_the_receive_mode_later() -> TestResult {
    result((|| {
        setup(bonding::BOND_MODE_ACTIVEBACKUP)?;
        let driver = [0, 1].map(|_| narf_lib::tcb_arena::TcbArc::new(BusyDriver::default()));
        iface::set_device_control(S0, driver[0].clone());
        iface::set_device_control(S1, driver[1].clone());
        enslave_and_up()?;
        let index = |name: &str| iface::ifindex_of(name).ok_or("a device is gone");
        let (bond, s0, s1) = (index(BOND)?, index(S0)?, index(S1)?);
        // The slave refused once, and the mode was passed on after that.
        let passed_on = |slave: usize| {
            driver[slave].0.load(Ordering::Relaxed) == 0 && crate::rx_mode::__run_for_test()
        };

        driver[0].0.store(1, Ordering::Relaxed);
        iface::dev_hw_addr_add(0, bond, JOINED, false).map_err(|_| "join")?;
        if !passed_on(0) || addr_refs(s0, JOINED) != 1 {
            return Err("a busy slave did not get the group later");
        }
        driver[0].0.store(1, Ordering::Relaxed);
        iface::dev_hw_addr_del(0, bond, JOINED, false).map_err(|_| "leave")?;
        if !passed_on(0) || addr_refs(s0, JOINED) != 0 {
            return Err("a busy slave kept the group");
        }

        iface::dev_hw_addr_add(0, bond, JOINED, false).map_err(|_| "join again")?;
        if !passed_on(0) || addr_refs(s0, JOINED) != 1 {
            return Err("the slave did not get the group again");
        }
        driver[0].0.store(1, Ordering::Relaxed);
        carrier(S0, false);
        poll(1)?;
        if !passed_on(0) || (addr_refs(s0, JOINED), addr_refs(s1, JOINED)) != (0, 1) {
            return Err("the group did not move with the active slave");
        }

        driver[1].0.store(3, Ordering::Relaxed);
        bonding::release_slave(BOND, S1).map_err(|_| "release s1")?;
        if driver[1].0.load(Ordering::Relaxed) != 0 || addr_refs(s1, JOINED) != 0 {
            return Err("a slave released while busy kept the group");
        }

        driver[0].0.store(2, Ordering::Relaxed);
        iface::try_set_mtu(BOND, 1400).map_err(|_| "an MTU while the slave is busy")?;
        if iface::lookup(S0).map(|d| d.mtu) != Some(1400) {
            return Err("a busy slave did not get the MTU");
        }
        if iface::lookup(S1).map(|d| d.mac) != Some(MAC1) {
            return Err("the released slave did not get its address back");
        }
        Ok(())
    })())
}
kernel_test_in!(
    "net/bonding",
    smoke_bond_busy_slave_gets_the_receive_mode_later
);

fn no_group(_gid: u32) -> bool {
    false
}

/// `ip tuntap add <name> mode tun`, held by a file.
fn tunnel(name: &str) -> Result<u64, &'static str> {
    let caller = TunCaller {
        net_ns_id: 0,
        net_admin: true,
        init_net_admin: true,
        euid: 0,
        in_egroup: &no_group,
        ifindex: 0,
        fasync: None,
    };
    let made = tun_set_iff(name, IFF_TUN | IFF_NO_PI, &caller);
    made.map(|(id, _)| id).map_err(|_| "no tun device")
}

/// The type of the bond, and of its flags those that go with the type.
fn kind() -> (u16, u32) {
    let of_type = IFF_BROADCAST | IFF_MULTICAST | IFF_POINTOPOINT | IFF_NOARP;
    iface::lookup(BOND)
        .map(|d| (d.hatype(), d.flags() & of_type))
        .unwrap_or_default()
}

/// Linux `bond_enslave`: a bond without slaves takes the type of its first one, and all
/// slaves are of one type. A tun device takes no address: active-backup has the bond
/// use the one of the active slave, the other modes do without the device. The bond goes
/// with its last tun device (`bond_release_and_destroy`).
fn smoke_bond_of_tunnels() -> TestResult {
    const T0: &str = "bondtt0";
    const T1: &str = "bondtt1";
    const ETHERNET: (u16, u32) = (ARPHRD_ETHER, IFF_BROADCAST | IFF_MULTICAST);
    const TUNNEL: (u16, u32) = (ARPHRD_NONE, IFF_POINTOPOINT | IFF_NOARP);
    let (Ok(t0), Ok(t1)) = (tunnel(T0), tunnel(T1)) else {
        return TestResult::Fail("no tun device");
    };
    let run = result((|| {
        for (mode, errno) in [
            (bonding::BOND_MODE_ROUNDROBIN, 95),
            (bonding::BOND_MODE_8023AD, 22),
        ] {
            setup(mode)?;
            if bonding::enslave(BOND, T0) != Err(errno) || kind() != ETHERNET {
                return Err("a mode that sets addresses took a tun device");
            }
        }
        setup(bonding::BOND_MODE_ACTIVEBACKUP)?;
        if !iface::set_link_state(BOND, true) {
            return Err("bond up");
        }
        bonding::enslave(BOND, T0).map_err(|_| "enslave a tun device")?;
        if kind() != TUNNEL || show("fail_over_mac") != "active 1\n" {
            return Err("the bond is not of the type of its slave");
        }
        if iface::lookup(BOND).is_none_or(|d| !d.link_up || !d.dev_addr().is_empty()) {
            return Err("the bond did not stay up, or has an address");
        }
        if bonding::enslave(BOND, S0) != Err(22) {
            return Err("an Ethernet device in a bond of tun devices");
        }
        bonding::enslave(BOND, T1).map_err(|_| "enslave another tun device")?;
        expect_active(T0, "the first tun device is not active")?;

        let mut packet = [0u8; 28];
        packet[0] = 0x45;
        packet[3] = 28;
        packet[8..10].copy_from_slice(&[64, 253]);
        packet[20..].copy_from_slice(b"bondtun0");
        let mut frame = alloc::vec![0u8; 12];
        frame.extend_from_slice(&[0x08, 0x00]);
        frame.extend_from_slice(&packet);
        let sent = iface::lookup(BOND).is_some_and(|d| d.xmit(&frame).is_ok());
        let mut got = [0u8; 2048];
        // An IPv6 stack that found the device up may have sent before.
        let mut reads =
            core::iter::from_fn(|| tun_read(t0, &mut got).ok().map(|n| got[..n].to_vec()));
        if !sent || !reads.any(|read| read == packet) {
            return Err("a packet did not leave through the active tun device");
        }

        bonding::release_slave(BOND, T0).map_err(|_| "release a tun device")?;
        bonding::release_slave(BOND, T1).map_err(|_| "release the other tun device")?;
        bonding::enslave(BOND, S0).map_err(|_| "enslave an Ethernet device")?;
        if kind() != ETHERNET || bonding::enslave(BOND, T0) != Err(22) {
            return Err("the bond did not become an Ethernet device again");
        }
        bonding::release_slave(BOND, S0).map_err(|_| "release s0")?;
        bonding::enslave(BOND, T0).map_err(|_| "enslave the tun device again")?;
        tun_detach(t0);
        if iface::lookup(BOND).is_some() {
            return Err("the bond outlived its last tun device");
        }
        Ok(())
    })());
    tun_detach(t0);
    tun_detach(t1);
    run
}
kernel_test_in!("net/bonding", smoke_bond_of_tunnels);

/// Linux `bond_enslave`: a bond that takes the type of its first slave has its unicast and
/// multicast addresses flushed (`dev_uc_flush`, `dev_mc_flush`). A slave of the type that
/// the bond has leaves them.
fn smoke_bond_change_of_type_flushes_addresses() -> TestResult {
    const T0: &str = "bondtt2";
    const GROUP: [u8; 6] = [0x01, 0, 0x5e, 0, 0, 0x42];
    let Ok(t0) = tunnel(T0) else {
        return TestResult::Fail("no tun device");
    };
    let run = result((|| {
        setup(bonding::BOND_MODE_ACTIVEBACKUP)?;
        let bond = iface::lookup(BOND).ok_or("no bond")?;
        let (net_ns, ifindex) = (bond.net_ns_id, bond.ifindex);
        let mine = || {
            iface::dev_hw_addrs(net_ns, ifindex)
                .iter()
                .filter(|held| held.addr == GROUP || held.addr == PEER)
                .count()
        };
        iface::dev_hw_addr_add(net_ns, ifindex, GROUP, false).map_err(|_| "add a group")?;
        iface::dev_hw_addr_add(net_ns, ifindex, PEER, true).map_err(|_| "add an address")?;
        bonding::enslave(BOND, S0).map_err(|_| "enslave an Ethernet device")?;
        bonding::release_slave(BOND, S0).map_err(|_| "release s0")?;
        if mine() != 2 {
            return Err("a slave of the type of the bond took its addresses");
        }
        bonding::enslave(BOND, T0).map_err(|_| "enslave a tun device")?;
        if mine() != 0 {
            return Err("the bond has addresses of the type that it had");
        }
        bonding::release_slave(BOND, T0).map_err(|_| "release the tun device")
    })());
    tun_detach(t0);
    run
}
kernel_test_in!("net/bonding", smoke_bond_change_of_type_flushes_addresses);
