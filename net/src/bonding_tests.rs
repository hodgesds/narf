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
use crate::netlink_route::link_ops::{rtnl_link_ops_get, LinkReq};
use crate::rx_mode::BusyDriver;

const BOND: &str = "bondt0";
const S0: &str = "bondts0";
const S1: &str = "bondts1";
const MAC0: [u8; 6] = [0x02, 0, 0, 0, 0xb0, 0x01];
const MAC1: [u8; 6] = [0x02, 0, 0, 0, 0xb0, 0x02];
const PEER: [u8; 6] = [0x02, 0, 0, 0, 0xb0, 0x09];

static TX0: IrqSafeSpinLock<Vec<Vec<u8>>> = IrqSafeSpinLock::new(Vec::new());
static TX1: IrqSafeSpinLock<Vec<Vec<u8>>> = IrqSafeSpinLock::new(Vec::new());

fn capture0(frame: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
    TX0.lock().push(frame.to_vec());
    Ok(())
}
fn capture1(frame: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
    TX1.lock().push(frame.to_vec());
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
    let ops = rtnl_link_ops_get("bond").ok_or(-1)?;
    (ops.validate)(&req(BOND), Some(data))?;
    (ops.newlink)(&req(BOND), Some(data)).map(|_| ())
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
}

/// Report carrier, at 1000 Mbit/s full duplex, or its loss.
fn carrier(name: &str, on: bool) {
    let duplex = on.then_some(iface::LinkDuplex::Full);
    iface::set_link_metadata(name, on, on.then_some(1000), duplex);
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
        .and_then(|(_, _, active, _)| iface::lookup_ifindex(active))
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
        if crate::netdev_adj::netdev_master_upper_dev_get(s0.ifindex) != Some(bond.ifindex) {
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
        if crate::netdev_adj::netdev_master_upper_dev_get(s1.ifindex).is_some() {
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
        let text = bonding::proc_dev_show(BOND);
        for want in [
            "Ethernet Channel Bonding Driver: v5.4.0",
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
        if !bonding::proc_dev_show("no-such-bond").is_empty() {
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
        let s0 = iface::ifindex_of(S0).ok_or("s0 index")?;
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
        // Every mode has a transmit path (802.3ad sends no LACPDU yet). The
        // next number is no mode; the option table says so when the bond is
        // made, and the bond goes again.
        for mode in bonding::BOND_MODE_ROUNDROBIN..=bonding::BOND_MODE_ALB {
            newlink(&bond_data(mode)).map_err(|_| "a bonding mode was refused")?;
            bonding::__reset_for_test();
        }
        for mode in [bonding::BOND_MODE_ALB + 1, 9] {
            if newlink(&bond_data(mode)) != Err(22) || iface::lookup(BOND).is_some() {
                return Err("out-of-range mode not -EINVAL, or it left a device");
            }
        }
        // ARP monitoring is refused, not stored and ignored; with miimon it
        // is -EINVAL as on Linux.
        let arp = |ms: u32| {
            let mut data = Vec::new();
            attr(
                &mut data,
                bonding::IFLA_BOND_ARP_INTERVAL,
                &ms.to_ne_bytes(),
            );
            data
        };
        if newlink(&arp(1000)) != Err(95) {
            return Err("arp_interval not -EOPNOTSUPP");
        }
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
        if active != iface::ifindex_of(S1) {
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
    const ENOTSUP: Result<(), i32> = Err(95);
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
            // No learning packets, no LACP and no ARP monitor yet: these were
            // stored without effect.
            ("lp_interval", "2147483647", ENOTSUP),
            ("lp_interval", "1", Ok(())),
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
            ("ad_select", "bandwidth", ENOTSUP),
            ("ad_select", "stable", Ok(())),
            ("ad_select", "none", EINVAL),
            // Options of other modes.
            ("lacp_rate", "fast", EACCES),
            ("lacp_active", "on", EACCES),
            ("tlb_dynamic_lb", "0", EACCES),
            ("ad_actor_sys_prio", "1", EACCES),
            ("ad_user_port_key", "0", EACCES),
            ("primary", "x", EACCES),
            ("active_slave", "x", EACCES),
            // ARP monitoring: checked, then refused.
            ("arp_interval", "2147483648", EINVAL),
            ("arp_interval", "100", ENOTSUP),
            ("arp_interval", "0", Ok(())),
            ("arp_validate", "7", EINVAL),
            ("arp_validate", "active", ENOTSUP),
            ("arp_all_targets", "all", ENOTSUP),
            ("arp_ip_target", "+0.0.0.0", EINVAL),
            ("arp_ip_target", "192.0.2.1", Err(1)),
            ("arp_ip_target", "+192.0.2.1", ENOTSUP),
            ("arp_ip_target", "-192.0.2.1", EINVAL),
            ("arp_missed_max", "0", EINVAL),
            ("arp_missed_max", "3", ENOTSUP),
            ("arp_missed_max", "2", Ok(())),
            // Slaves.
            ("slaves", "bondts0", Err(1)),
            ("slaves", "+no-such-dev", Err(19)),
            ("slaves", "-bondts0", EINVAL),
            ("queue_id", "bondts0:1", Err(1)),
            ("mode", "7", EINVAL),
            ("mode", "802.3ad", Ok(())),
        ])?;
        if show("xmit_hash_policy") != "vlan+srcmac 5\n" || show("updelay") != "300\n" {
            return Err("a stored option does not read back");
        }
        // 802.3ad, down.
        check(&[
            ("packets_per_slave", "1", EACCES),
            ("arp_interval", "0", EACCES),
            ("lacp_rate", "fast", ENOTSUP),
            ("lacp_rate", "slow", Ok(())),
            ("lacp_rate", "2", EINVAL),
            ("ad_actor_sys_prio", "0", EINVAL),
            ("ad_actor_sys_prio", "65535", Ok(())),
            ("ad_actor_sys_prio", "1", ENOTSUP),
            ("ad_user_port_key", "1024", EINVAL),
            ("ad_user_port_key", "0", Ok(())),
            ("ad_actor_system", "01:00:00:00:00:01", EINVAL),
            ("ad_actor_system", "02:00:00:00:00:01", ENOTSUP),
            ("lacp_active", "off", ENOTSUP),
            ("lacp_active", "on", Ok(())),
        ])?;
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
            || set(bonding::IFLA_BOND_LP_INTERVAL, &5u32.to_ne_bytes()) != ENOTSUP
            || set(bonding::IFLA_BOND_MIN_LINKS, &5u32.to_ne_bytes()) != Ok(())
            || show("min_links") != "5\n"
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
            for &(attr, _) in bonding::BOND_SYSFS_ATTRS {
                if bonding::bonding_sysfs_show(BOND, attr, true).is_none() {
                    return Err(attr);
                }
            }
            if show("slaves") != "bondts0 bondts1\n" || show("mii_status") != "up\n" {
                return Err("slaves or mii_status is wrong");
            }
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
    result((|| {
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
    })())
}
kernel_test_in!("net/bonding", smoke_bond_namespace);

/// `rtnetlink_event`: a failover is an `RTM_NEWLINK` with its `IFLA_EVENT` for
/// the bond and for the VLAN device on it; enslaving and releasing
/// (`NETDEV_JOIN`, `NETDEV_RELEASE`) send none of their own.
fn smoke_bond_link_messages() -> TestResult {
    use crate::netdev_notifier as nn;
    use crate::netlink_route::{self, IFLA_EVENT, RTM_NEWLINK};
    const VLAN: &str = "bondt0.101";
    // The device and the event of each message; 0 for none.
    static SEEN: IrqSafeSpinLock<Vec<(&'static str, u8)>> = IrqSafeSpinLock::new(Vec::new());
    fn sink(_net_ns_id: u64, _group_mask: u32, message: &[u8]) {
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
        if kind == RTM_NEWLINK {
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
        iface::set_device_control(S1, alloc::sync::Arc::new(NoVlan));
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
        let driver = alloc::sync::Arc::new(JoinsBond(AtomicBool::new(false)));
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
        let driver = [0, 1].map(|_| alloc::sync::Arc::new(BusyDriver::default()));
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
