// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Bonding devices (`drivers/net/bonding`): creation through the
//! `bond` rtnl kind, enslaving, the four datapath modes, active-backup
//! failover on carrier loss, RX delivery on the bond, and release
//! restoring the slave.

#![allow(dead_code)]

extern crate alloc;

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use crate::bonding;
use crate::iface;
use crate::netlink_route::link_ops::{rtnl_link_ops_get, LinkReq};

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

fn bond_data(mode: u8) -> Vec<u8> {
    let mut data = Vec::new();
    attr(&mut data, bonding::IFLA_BOND_MODE, &[mode]);
    attr(&mut data, bonding::IFLA_BOND_MIIMON, &100u32.to_ne_bytes());
    data
}

fn req(name: &str) -> LinkReq<'_> {
    LinkReq {
        ifname: Some(name),
        ..LinkReq::default()
    }
}

/// Two down slaves and a bond of `mode`, nothing enslaved yet.
fn setup(mode: u8) -> Result<(), &'static str> {
    bonding::__reset_for_test();
    iface::unregister(BOND);
    iface::unregister(S0);
    iface::unregister(S1);
    TX0.lock().clear();
    TX1.lock().clear();
    iface::register(S0, MAC0, capture0);
    iface::register(S1, MAC1, capture1);
    let ops = rtnl_link_ops_get("bond").ok_or("bond kind not registered")?;
    (ops.validate)(&req(BOND), Some(&bond_data(mode))).map_err(|_| "bond validate")?;
    (ops.newlink)(&req(BOND), Some(&bond_data(mode))).map_err(|_| "bond newlink")?;
    Ok(())
}

fn teardown() {
    bonding::__reset_for_test();
    iface::unregister(S0);
    iface::unregister(S1);
}

/// Enslave both slaves, bring slaves and bond up with carrier.
fn enslave_and_up() -> Result<(), &'static str> {
    bonding::enslave(BOND, S0).map_err(|_| "enslave s0")?;
    bonding::enslave(BOND, S1).map_err(|_| "enslave s1")?;
    iface::set_link_metadata(S0, true, Some(1000), None);
    iface::set_link_metadata(S1, true, Some(1000), None);
    if !iface::set_link_state(S0, true) || !iface::set_link_state(S1, true) {
        return Err("slave up");
    }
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
        // No carrier and no address before the first slave.
        let dev = iface::lookup(BOND).ok_or("bond missing")?;
        if dev.carrier || dev.mac != [0; 6] {
            return Err("new bond has carrier or an address");
        }
        // An up slave cannot be enslaved.
        iface::set_link_state(S0, true);
        if bonding::enslave(BOND, S0) != Err(16) {
            return Err("enslaving an up slave not -EBUSY");
        }
        iface::set_link_state(S0, false);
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
        // Release restores address and MTU and drops the adjacency.
        bonding::release_slave(BOND, S1).map_err(|_| "release s1")?;
        if iface::lookup(S1).map(|d| (d.mac, d.mtu)) != Some((MAC1, 1400)) {
            return Err("released slave address/MTU not restored");
        }
        let s1 = iface::lookup(S1).ok_or("s1 gone")?;
        if crate::netdev_adj::netdev_master_upper_dev_get(s1.ifindex).is_some() {
            return Err("released slave still has a master");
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
        // backup is dropped.
        let rx_before = iface::lookup(BOND).map(|d| d.stats.rx_packets).unwrap_or(0);
        let mut f = frame(MAC0);
        let slave = iface::lookup(S0).ok_or("s0 gone")?;
        let r = iface::run_rx_handler(&slave, &mut f, &crate::RxMeta::default(), None);
        if r != iface::RxHandlerResult::Consumed {
            return Err("slave rx_handler did not consume");
        }
        let mut f = frame(MAC0);
        let backup = iface::lookup(S1).ok_or("s1 gone")?;
        let _ = iface::run_rx_handler(&backup, &mut f, &crate::RxMeta::default(), None);
        let rx_after = iface::lookup(BOND).map(|d| d.stats.rx_packets).unwrap_or(0);
        if rx_after != rx_before + 1 {
            return Err("bond RX count did not take exactly the active slave frame");
        }
        // Carrier loss on the active slave fails over.
        iface::set_link_metadata(S0, false, None, None);
        let (_, _, active, _) = bonding::bond_info(BOND).ok_or("bond_info")?;
        if active != iface::ifindex_of(S1).unwrap_or(0) {
            return Err("no failover on carrier loss");
        }
        if !iface::lookup(BOND).is_some_and(|d| d.carrier) {
            return Err("bond carrier lost while backup usable");
        }
        xmit_bond(PEER)?;
        if TX1.lock().len() != 1 {
            return Err("post-failover frame not on the backup");
        }
        // Both slaves down: no carrier, transmit drops.
        iface::set_link_metadata(S1, false, None, None);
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
        bonding::__reset_for_test();
        iface::unregister(BOND);
        let ops = rtnl_link_ops_get("bond").ok_or("bond kind not registered")?;
        // Every mode has a transmit path (`bonding.rs`; 802.3ad sends no
        // LACPDU yet). The next number is no mode.
        for mode in bonding::BOND_MODE_ROUNDROBIN..=bonding::BOND_MODE_ALB {
            if (ops.validate)(&req(BOND), Some(&bond_data(mode))) != Ok(()) {
                return Err("a bonding mode was refused");
            }
        }
        for mode in [bonding::BOND_MODE_ALB + 1, 9] {
            if (ops.validate)(&req(BOND), Some(&bond_data(mode))) != Err(22) {
                return Err("out-of-range mode not -EINVAL");
            }
        }
        // ARP monitoring options are refused, not stored and ignored.
        let mut data = Vec::new();
        attr(
            &mut data,
            bonding::IFLA_BOND_ARP_INTERVAL,
            &1000u32.to_ne_bytes(),
        );
        if (ops.validate)(&req(BOND), Some(&data)) != Err(95) {
            return Err("arp_interval not -EOPNOTSUPP");
        }
        // Off is what every bond has.
        let mut data = Vec::new();
        attr(
            &mut data,
            bonding::IFLA_BOND_ARP_INTERVAL,
            &0u32.to_ne_bytes(),
        );
        if (ops.validate)(&req(BOND), Some(&data)) != Ok(()) {
            return Err("arp_interval 0 was refused");
        }
        Ok(())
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
        // ip link add link bondt0 name bondt0.100 type vlan id 100
        let mut data = Vec::new();
        attr(&mut data, 1, &100u16.to_ne_bytes());
        let ops = rtnl_link_ops_get("vlan").ok_or("vlan kind not registered")?;
        let vreq = LinkReq {
            ifname: Some(VLAN),
            link: iface::ifindex_of(BOND),
            ..LinkReq::default()
        };
        (ops.newlink)(&vreq, Some(&data)).map_err(|_| "vlan newlink")?;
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
