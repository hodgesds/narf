// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! VLAN device tests for the wave-5 ports (group `net/vlan`): the VLAN
//! ethtool ops (`vlan_ethtool_ops`) and the GVRP / MVRP applicants
//! (`net/802/garp.c`, `net/802/mrp.c`), the vconfig ioctls
//! (`vlan_ioctl_handler`) and `/proc/net/vlan` (`vlanproc.c`). Expected
//! PDUs and texts are the bytes those Linux functions produce.

#![allow(dead_code)]

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use crate::iface;
use crate::rx_mode::{retry_busy, BusyDriver};
use crate::vlan::{self, garp, mrp};

const REAL_MAC: [u8; 6] = [0x02, 0, 0, 0, 0x7b, 0x01];

static TX: IrqSafeSpinLock<Vec<(u64, Vec<u8>, crate::TxMeta)>> = IrqSafeSpinLock::new(Vec::new());

fn capture(cookie: u64, frame: &[u8], meta: crate::TxMeta) -> Result<(), ()> {
    TX.lock().push((cookie, frame.to_vec(), meta));
    Ok(())
}

static TX_INFO: IrqSafeSpinLock<Vec<(u64, iface::TxSkbInfo)>> = IrqSafeSpinLock::new(Vec::new());

/// The real device's send hook with the skb fields (`iface::set_send_info`).
fn capture_info(
    cookie: u64,
    frame: &[u8],
    meta: crate::TxMeta,
    info: iface::TxSkbInfo,
) -> Result<(), ()> {
    TX_INFO.lock().push((cookie, info));
    capture(cookie, frame, meta)
}

fn sent_info(cookie: u64) -> Vec<iface::TxSkbInfo> {
    let mut g = TX_INFO.lock();
    let (mine, rest): (Vec<_>, Vec<_>) = g.drain(..).partition(|(c, _)| *c == cookie);
    *g = rest;
    mine.into_iter().map(|(_, i)| i).collect()
}

fn sent(cookie: u64) -> Vec<(Vec<u8>, crate::TxMeta)> {
    let mut g = TX.lock();
    let (mine, rest): (Vec<_>, Vec<_>) = g.drain(..).partition(|(c, _, _)| *c == cookie);
    *g = rest;
    mine.into_iter().map(|(_, f, m)| (f, m)).collect()
}

/// A real Ethernet device, up, whose transmit is captured.
struct Real {
    name: String,
    cookie: u64,
}
impl Real {
    fn new(cookie: u64) -> Self {
        let name = iface::register_with_context("vw5r%d", REAL_MAC, cookie, capture);
        iface::set_send_info(&name, cookie, capture_info);
        iface::set_mtu(&name, 1500);
        iface::set_link_state(&name, true);
        iface::set_link_metadata(&name, true, Some(1000), Some(iface::LinkDuplex::Full));
        let _ = sent(cookie);
        let _ = sent_info(cookie);
        Self { name, cookie }
    }
    fn ifindex(&self) -> u32 {
        iface::ifindex_of(&self.name).unwrap_or(0)
    }
    fn uid(&self) -> iface::DevUid {
        iface::uid_of(&self.name).unwrap_or(iface::DevUid::NONE)
    }
}
impl Drop for Real {
    fn drop(&mut self) {
        iface::unregister(&self.name);
        let _ = sent(self.cookie);
    }
}

fn put(body: &mut Vec<u8>, kind: u16, payload: &[u8]) {
    let len = 4 + payload.len();
    body.extend_from_slice(&(len as u16).to_ne_bytes());
    body.extend_from_slice(&kind.to_ne_bytes());
    body.extend_from_slice(payload);
    body.resize(body.len() + ((len + 3) & !3) - len, 0);
}

/// `ip link add link <real> name <name> type vlan id <vid> [flags]`.
fn add_vlan(real: &Real, name: &str, vid: u16, flags: Option<(u32, u32)>) -> Result<String, i32> {
    let mut data = Vec::new();
    put(&mut data, vlan::IFLA_VLAN_ID, &vid.to_ne_bytes());
    if let Some((f, m)) = flags {
        let mut v = Vec::from(f.to_ne_bytes());
        v.extend_from_slice(&m.to_ne_bytes());
        put(&mut data, vlan::IFLA_VLAN_FLAGS, &v);
    }
    let req = crate::netlink_route::link_ops::LinkReq {
        ifname: Some(name),
        link: Some(real.ifindex()),
        ..Default::default()
    };
    (vlan::VLAN_LINK_OPS.validate)(&req, Some(&data))?;
    (vlan::VLAN_LINK_OPS.newlink)(&req, Some(&data))
}

fn del_vlan(name: &str) {
    if let Some(del) = vlan::VLAN_LINK_OPS.dellink {
        let _ = del(name);
    }
}

fn set_up(name: &str) -> bool {
    crate::stack::kernel_admin(name).is_some_and(|a| a.set_link(true).is_ok())
}

/// A real device driver's ethtool ops (`get_link_ksettings`,
/// `get_ts_info`) and `ndo_hwtstamp_get`.
#[derive(Debug)]
struct RealOps;
impl iface::DeviceControl for RealOps {
    fn configure(&self, _: &iface::DeviceConfig) -> Result<(), i32> {
        Ok(())
    }
    fn nic(&self) -> Option<&dyn crate::nic::NicControl> {
        Some(self)
    }
}
impl crate::nic::NicControl for RealOps {
    fn link_ksettings(&self) -> crate::nic::Result<crate::nic::LinkKsettings> {
        Ok(crate::nic::LinkKsettings {
            speed_mbps: Some(2500),
            full_duplex: Some(true),
            autoneg: true,
            ..Default::default()
        })
    }
    fn timestamp_info(&self) -> (u32, u32, u32) {
        (0x5f, 0x3, 0x11)
    }
    fn clock_index(&self) -> i32 {
        3
    }
    fn hwtstamp_get(&self) -> crate::nic::Result<crate::nic::HwTstampConfig> {
        Ok(crate::nic::HwTstampConfig {
            flags: 0,
            tx_type: 1,
            rx_filter: 1,
        })
    }
}

/// `vlan_ethtool_get_link_ksettings` / `vlan_ethtool_get_ts_info` /
/// `vlan_hwtstamp_get` answer with the real device's driver;
/// `vlan_ethtool_get_drvinfo` is "802.1Q VLAN Support" "1.8" with
/// firmware "N/A" and no bus info; ops `vlan_ethtool_ops` lacks are
/// -EOPNOTSUPP.
fn smoke_vlan_ethtool_ops_follow_real_dev() -> TestResult {
    let real = Real::new(0x7b01);
    iface::set_device_control(&real.name, Arc::new(RealOps));
    let r = (|| {
        let v = add_vlan(&real, "vw5e.7", 7, None).map_err(|_| "newlink")?;
        let r = (|| {
            let ks =
                crate::nic::with_control(&v, |d| d.link_ksettings()).map_err(|_| "ksettings")?;
            if ks.speed_mbps != Some(2500) || ks.full_duplex != Some(true) {
                return Err("link ksettings not the real device's");
            }
            let ts = crate::nic::with_control(&v, |d| Ok((d.timestamp_info(), d.clock_index())))
                .map_err(|_| "ts info")?;
            if ts != ((0x5f, 0x3, 0x11), 3) {
                return Err("ts info not the real device's");
            }
            if crate::nic::hwtstamp_get(&v).map(|c| c.tx_type) != Ok(1) {
                return Err("hwtstamp_get not the real device's");
            }
            let info = iface::driver_info(&v).ok_or("no driver info")?;
            if info.0 != "802.1Q VLAN Support"
                || info.1 != Some("1.8")
                || !info.2.is_empty()
                || iface::driver_fw_version(&v).as_deref() != Some("N/A")
            {
                return Err("drvinfo differs");
            }
            if crate::nic::with_control(&v, |d| d.coalesce()).err() != Some(95) {
                return Err("an op vlan_ethtool_ops lacks answered");
            }
            Ok(())
        })();
        del_vlan(&v);
        r
    })();
    drop(real);
    r.map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!("net/vlan", smoke_vlan_ethtool_ops_follow_real_dev);

fn hex(text: &str) -> Vec<u8> {
    let d = |v: u8| {
        if v <= b'9' {
            v - b'0'
        } else {
            (v | 0x20) - b'a' + 10
        }
    };
    text.as_bytes()
        .chunks_exact(2)
        .map(|p| d(p[0]) << 4 | d(p[1]))
        .collect()
}

/// The GVRP and MVRP PDUs of VID 100: `garp_pdu_append_attr` (JoinIn /
/// LeaveEmpty, `[len, event, vid]`, two EndMarks, LLC UI 42 42 03, an
/// 802.3 length) and `mrp_pdu_append_vecattr_event` (version 0, Message
/// type 1 length 2, VectorAttribute of one value, the event times 36, two
/// EndMarks), both to 01:80:c2:00:00:21 from the real device.
fn gvrp(event: &str) -> Vec<u8> {
    let mut f = hex("0180c2000021");
    f.extend_from_slice(&REAL_MAC);
    f.extend_from_slice(&hex("000c424203000101"));
    f.extend_from_slice(&hex(event));
    f.extend_from_slice(&hex("00640000"));
    f
}
fn mvrp(event_byte: &str) -> Vec<u8> {
    let mut f = hex("0180c2000021");
    f.extend_from_slice(&REAL_MAC);
    f.extend_from_slice(&hex("88f5000102000100"));
    f.extend_from_slice(&hex("64"));
    f.extend_from_slice(&hex(event_byte));
    f.extend_from_slice(&hex("00000000"));
    f
}

/// The frames sent to the GVRP / MVRP group address (the stack may send
/// others, IPv6 address configuration, on the VLAN device).
fn group_frames(cookie: u64) -> Vec<Vec<u8>> {
    sent(cookie)
        .into_iter()
        .map(|(f, _)| f)
        .filter(|f| f.get(..6) == Some(&mrp::MRP_MVRP_ADDRESS[..]))
        .collect()
}

/// `register_vlan_dev` starts both applicants (and joins the group
/// address) with the first VLAN device; `vlan_dev_open` with GVRP / MVRP
/// declares the VID (VO → VP on JOIN); a transmit opportunity sends JoinIn
/// (VP → AA); a JoinIn received from a peer moves it on (AA → QA, both
/// tables); deleting the device leaves (AA/QA → LA) and the last device's
/// `uninit_applicant` flushes the Leave (MVRP's LV, event 5 → 0xb4;
/// GVRP's LeaveEmpty) before the group address goes.
fn smoke_vlan_gvrp_mvrp_applicants() -> TestResult {
    garp::__set_timers(false);
    mrp::__set_timers(false);
    let real = Real::new(0x7b02);
    let r = (|| {
        let flags = vlan::VLAN_FLAG_GVRP | vlan::VLAN_FLAG_MVRP;
        let v = add_vlan(&real, "vw5g.100", 100, Some((flags, flags))).map_err(|_| "newlink")?;
        let (ri, uid) = (real.ifindex(), real.uid());
        let group = mrp::MRP_MVRP_ADDRESS;
        let joined = iface::dev_hw_addrs(0, ri)
            .iter()
            .any(|a| a.addr == group && !a.unicast && a.refcount == 2);
        if !garp::has_applicant(uid) || !mrp::has_applicant(uid) || !joined {
            del_vlan(&v);
            return Err("applicants / group address not set up by the first VLAN device");
        }
        let vid = 100u16.to_be_bytes();
        if !set_up(&v)
            || garp::attr_state(uid, &vid, 1) != Some(garp::GARP_APPLICANT_VP)
            || mrp::attr_state(uid, &vid, 1) != Some(mrp::MRP_APPLICANT_VP)
        {
            del_vlan(&v);
            return Err("open did not declare the VID");
        }
        garp::__join_timer_fire(uid);
        mrp::__join_timer_fire(uid);
        let frames = group_frames(real.cookie);
        if frames != [gvrp("0402"), mvrp("24")] {
            del_vlan(&v);
            return Err("JoinIn PDUs differ");
        }
        // A peer's JoinIn for VID 100 (`garp_pdu_rcv`, `mrp_rcv`).
        let snap = iface::lookup(&real.name).ok_or("real")?;
        let mut peer_g = gvrp("0402");
        peer_g[6..12].copy_from_slice(&[2, 0, 0, 0, 0x7b, 9]);
        let skb = crate::rx_core::RxSkb::eth_type_trans(
            &peer_g,
            Some(&snap),
            &crate::RxMeta::default(),
            None,
        );
        vlan::ptype_base_rcv(&snap, &skb);
        let mut peer_m = mvrp("24");
        peer_m[6..12].copy_from_slice(&[2, 0, 0, 0, 0x7b, 9]);
        let skb = crate::rx_core::RxSkb::eth_type_trans(
            &peer_m,
            Some(&snap),
            &crate::RxMeta::default(),
            None,
        );
        vlan::ptype_base_rcv(&snap, &skb);
        if garp::attr_state(uid, &vid, 1) != Some(garp::GARP_APPLICANT_QA)
            || mrp::attr_state(uid, &vid, 1) != Some(mrp::MRP_APPLICANT_QA)
        {
            del_vlan(&v);
            return Err("a received JoinIn did not move AA to QA");
        }
        del_vlan(&v);
        let frames = group_frames(real.cookie);
        if frames != [mvrp("b4"), gvrp("0403")] {
            return Err("Leave PDUs differ");
        }
        if garp::has_applicant(uid)
            || mrp::has_applicant(uid)
            || iface::dev_hw_addrs(0, ri).iter().any(|a| a.addr == group)
        {
            return Err("the last VLAN device left the applicants / group address");
        }
        Ok(())
    })();
    drop(real);
    garp::__set_timers(true);
    mrp::__set_timers(true);
    r.map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!("net/vlan", smoke_vlan_gvrp_mvrp_applicants);

/// `vlan_dev_change_rx_flags`, `vlan_dev_set_rx_mode` and `vlan_dev_uninit`:
/// promiscuity and allmulti reach the real device whether the VLAN device is up
/// or not, its address lists while it is up, and nothing stays when it goes,
/// closed first or not. A real device in the middle of another change loses
/// nothing.
fn smoke_vlan_rx_mode_reaches_real_dev() -> TestResult {
    const GROUP: [u8; 6] = [0x01, 0x80, 0xc2, 0, 0, 0x0e];
    const OWN: [u8; 6] = [0x02, 0, 0, 0, 0x7b, 0x03];
    let real = Real::new(0x7b03);
    let ri = real.ifindex();
    let counts = || iface::dev_promisc_counts(0, ri);
    let listed = |addr: [u8; 6]| iface::dev_hw_addrs(0, ri).iter().any(|a| a.addr == addr);
    let set_down =
        |name: &str| crate::stack::kernel_admin(name).is_some_and(|a| a.set_link(false).is_ok());
    let r = (|| {
        let v = add_vlan(&real, "vw5m.9", 9, None).map_err(|_| "newlink")?;
        let vi = iface::ifindex_of(&v).ok_or("no VLAN device")?;
        iface::try_set_mac(&v, OWN).map_err(|_| "set the address")?;
        // What a bridge does with a port, before `ip link set <port> up`.
        iface::dev_set_allmulti(0, vi, 1).map_err(|_| "allmulti")?;
        iface::dev_set_promiscuity(0, vi, 1).map_err(|_| "promiscuity")?;
        iface::dev_hw_addr_add(0, vi, GROUP, false).map_err(|_| "a group")?;
        if counts() != Some((1, 1)) || listed(GROUP) || listed(OWN) {
            return Err("a VLAN device that is down: want promiscuity and allmulti alone");
        }
        if !set_up(&v) || counts() != Some((1, 1)) || !listed(GROUP) || !listed(OWN) {
            return Err("open did not pass the address lists on");
        }
        if !set_down(&v) || counts() != Some((1, 1)) || listed(GROUP) || listed(OWN) {
            return Err("stop takes the address lists back and nothing else");
        }
        iface::dev_set_promiscuity(0, vi, -1).map_err(|_| "promiscuity off")?;
        if counts() != Some((0, 1)) || !set_up(&v) {
            return Err("promiscuity given back while down stayed on the real device");
        }
        // The real device is busy for one call each.
        let busy = Arc::new(BusyDriver(AtomicU32::new(1)));
        iface::set_device_control(&real.name, busy.clone());
        retry_busy(|| iface::dev_set_promiscuity(0, vi, 1)).map_err(|_| "promiscuity, busy")?;
        if counts() != Some((1, 1)) {
            return Err("a busy real device lost a reference");
        }
        retry_busy(|| iface::dev_hw_addr_del(0, vi, GROUP, false)).map_err(|_| "a group less")?;
        busy.0.store(1, Ordering::Relaxed);
        retry_busy(|| iface::dev_hw_addr_add(0, vi, GROUP, false)).map_err(|_| "a group, busy")?;
        let told = || {
            crate::rx_mode::__run_for_test();
            listed(GROUP).then_some(())
        };
        if crate::rtnl::wait_for(1000, told).is_none() {
            return Err("a busy real device was not told later");
        }
        // `ip link del` of a device that is up and promiscuous.
        busy.0.store(2, Ordering::Relaxed);
        del_vlan(&v);
        if counts() != Some((0, 0)) || listed(GROUP) || listed(OWN) {
            return Err("a deleted VLAN device left something on the real device");
        }
        // The same without `vlan_dellink`.
        let v = add_vlan(&real, "vw5n.10", 10, None).map_err(|_| "second newlink")?;
        let vi = iface::ifindex_of(&v).ok_or("no second VLAN device")?;
        iface::try_set_mac(&v, OWN).map_err(|_| "set the second address")?;
        iface::dev_set_promiscuity(0, vi, 1).map_err(|_| "second promiscuity")?;
        iface::dev_hw_addr_add(0, vi, GROUP, false).map_err(|_| "second group")?;
        if !set_up(&v) || counts() != Some((1, 0)) || !listed(GROUP) || !listed(OWN) {
            return Err("the second VLAN device did not pass its mode on");
        }
        iface::unregister(&v);
        if counts() != Some((0, 0)) || listed(GROUP) || listed(OWN) {
            return Err("an unregistered VLAN device left something on the real device");
        }
        Ok(())
    })();
    drop(real);
    r.map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!("net/vlan", smoke_vlan_rx_mode_reaches_real_dev);

/// `struct vlan_ioctl_args` for `cmd` on `device1`, the union's u32 and
/// `vlan_qos`.
fn args(cmd: i32, dev: &str, u: u32, qos: i16) -> [u8; vlan::VLAN_IOCTL_ARGS_LEN] {
    let mut a = [0u8; vlan::VLAN_IOCTL_ARGS_LEN];
    a[0..4].copy_from_slice(&cmd.to_ne_bytes());
    a[4..4 + dev.len()].copy_from_slice(dev.as_bytes());
    a[28..32].copy_from_slice(&u.to_ne_bytes());
    a[52..54].copy_from_slice(&qos.to_ne_bytes());
    a
}

/// `vlan_ioctl_handler`: ADD names the device by the namespace's name
/// type (default `RAW_PLUS_VID_NO_PAD`: `<real>.<vid>`; `RAW_PLUS_VID`:
/// `<real>.%04d`, `PLUS_VID`: `vlan%04d`, `PLUS_VID_NO_PAD`: `vlan%d`);
/// -ERANGE for VID 4095, -EEXIST twice; GET_VID / GET_REALDEV_NAME copy
/// back; SET_FLAG / SET_*_PRIORITY change the device; -EPERM without
/// CAP_NET_ADMIN (after the device lookup: -ENODEV first); -EINVAL on a
/// device that is not a VLAN and for an unknown name type; GET_*_PRIORITY
/// and unknown commands -EOPNOTSUPP; DEL removes it.
fn smoke_vlan_vconfig_ioctls() -> TestResult {
    let real = Real::new(0x7b03);
    let r = (|| {
        let ns = 0;
        let rn = real.name.clone();
        let call = |a: &mut [u8; 56], admin| vlan::vlan_ioctl_handler(ns, a, admin);
        if call(&mut args(vlan::ADD_VLAN_CMD, "vw5-none", 5, 0), false) != Err(19) {
            return Err("ENODEV must come before EPERM");
        }
        if call(&mut args(vlan::ADD_VLAN_CMD, &rn, 5, 0), false) != Err(1) {
            return Err("ADD without CAP_NET_ADMIN");
        }
        if call(&mut args(vlan::ADD_VLAN_CMD, &rn, 4095, 0), true) != Err(34) {
            return Err("VID 4095 not ERANGE");
        }
        if call(&mut args(vlan::ADD_VLAN_CMD, &rn, 5, 0), true) != Ok(false) {
            return Err("ADD failed");
        }
        let name = alloc::format!("{rn}.5");
        if !vlan::is_vlan_dev(&name) {
            return Err("RAW_PLUS_VID_NO_PAD name");
        }
        if call(&mut args(vlan::ADD_VLAN_CMD, &rn, 5, 0), true) != Err(17) {
            return Err("second ADD not EEXIST");
        }
        let mut a = args(vlan::GET_VLAN_VID_CMD, &name, 0, 0);
        if call(&mut a, false) != Ok(true) || a[28..32] != 5i32.to_ne_bytes() {
            return Err("GET_VLAN_VID_CMD");
        }
        let mut a = args(vlan::GET_VLAN_REALDEV_NAME_CMD, &name, 0, 0);
        if call(&mut a, false) != Ok(true)
            || &a[28..28 + rn.len()] != rn.as_bytes()
            || a[28 + rn.len()] != 0
        {
            return Err("GET_VLAN_REALDEV_NAME_CMD");
        }
        if call(&mut args(vlan::GET_VLAN_VID_CMD, &rn, 0, 0), false) != Err(22) {
            return Err("GET_VLAN_VID_CMD on the real device");
        }
        // REORDER_HDR off: `vlan_dev_change_flags(dev, qos ? flag : 0, flag)`.
        if call(&mut args(vlan::SET_VLAN_FLAG_CMD, &name, 1, 0), true) != Ok(false)
            || vlan::vlan_dev_info(&name).map(|i| i.3 & vlan::VLAN_FLAG_REORDER_HDR) != Some(0)
        {
            return Err("SET_VLAN_FLAG_CMD");
        }
        if call(&mut args(vlan::SET_VLAN_FLAG_CMD, &name, 0x40, 1), true) != Err(22) {
            return Err("unknown flag accepted");
        }
        if call(
            &mut args(vlan::SET_VLAN_EGRESS_PRIORITY_CMD, &name, 3, 5),
            true,
        ) != Ok(false)
            || call(
                &mut args(vlan::SET_VLAN_INGRESS_PRIORITY_CMD, &name, 9, 2),
                true,
            ) != Ok(false)
        {
            return Err("SET_VLAN_*_PRIORITY_CMD");
        }
        let text = vlan::proc_dev_show(&name);
        if !text.contains(" EGRESS priority mappings: 3:5 \n")
            || !text.contains("INGRESS priority mappings: 0:0  1:0  2:9  3:0")
        {
            return Err("priority maps not applied");
        }
        for cmd in [
            vlan::GET_VLAN_INGRESS_PRIORITY_CMD,
            vlan::GET_VLAN_EGRESS_PRIORITY_CMD,
            42,
        ] {
            if call(&mut args(cmd, &name, 0, 0), true) != Err(95) {
                return Err("GET_*_PRIORITY / unknown command not EOPNOTSUPP");
            }
        }
        if call(&mut args(vlan::SET_VLAN_NAME_TYPE_CMD, "", 4, 0), true) != Err(22) {
            return Err("name type 4 accepted");
        }
        let types = [
            (
                vlan::VLAN_NAME_TYPE_RAW_PLUS_VID,
                alloc::format!("{rn}.0006"),
            ),
            (vlan::VLAN_NAME_TYPE_PLUS_VID, String::from("vlan0007")),
            (vlan::VLAN_NAME_TYPE_PLUS_VID_NO_PAD, String::from("vlan8")),
        ];
        let mut made = Vec::new();
        for (i, (t, want)) in types.iter().enumerate() {
            call(&mut args(vlan::SET_VLAN_NAME_TYPE_CMD, "", *t, 0), true)
                .map_err(|_| "name type")?;
            call(&mut args(vlan::ADD_VLAN_CMD, &rn, 6 + i as u32, 0), true).map_err(|_| "ADD")?;
            made.push(want.clone());
        }
        let _ = call(
            &mut args(
                vlan::SET_VLAN_NAME_TYPE_CMD,
                "",
                vlan::VLAN_NAME_TYPE_RAW_PLUS_VID_NO_PAD,
                0,
            ),
            true,
        );
        let named = made.iter().all(|n| vlan::is_vlan_dev(n));
        let config = vlan::proc_config_show(ns);
        for n in made.iter().chain([&name]) {
            let _ = call(&mut args(vlan::DEL_VLAN_CMD, n, 0, 0), true);
        }
        if !named {
            return Err("name types differ");
        }
        let line = alloc::format!("{:<15}| 5  | {rn}\n", name);
        if !config.starts_with(
            "VLAN Dev name\t | VLAN ID\nName-Type: VLAN_NAME_TYPE_RAW_PLUS_VID_NO_PAD\n",
        ) || !config.contains(&line)
        {
            return Err("/proc/net/vlan/config differs");
        }
        if vlan::is_vlan_dev(&name) || made.iter().any(|n| vlan::is_vlan_dev(n)) {
            return Err("DEL_VLAN_CMD left a device");
        }
        Ok(())
    })();
    drop(real);
    r.map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!("net/vlan", smoke_vlan_vconfig_ioctls);

/// `vlandev_seq_show`: the header line (`REORDER_HDR`, `priv_flags`
/// 0x81001), the five `%30s %12llu` counters, the real device, both maps.
fn smoke_vlan_proc_dev_file() -> TestResult {
    let real = Real::new(0x7b04);
    let r = (|| {
        let v = add_vlan(&real, "vw5p.9", 9, None).map_err(|_| "newlink")?;
        let text = vlan::proc_dev_show(&v);
        del_vlan(&v);
        let want = alloc::format!(
            "vw5p.9  VID: 9\t REORDER_HDR: 1  dev->priv_flags: 81001\n\
             {:>30} {:>12}\n{:>30} {:>12}\n{:>30} {:>12}\n\n{:>30} {:>12}\n{:>30} {:>12}\n\
             Device: {}\nINGRESS priority mappings: 0:0  1:0  2:0  3:0  4:0  5:0  6:0 7:0\n \
             EGRESS priority mappings: \n",
            "total frames received",
            0,
            "total bytes received",
            0,
            "Broadcast/Multicast Rcvd",
            0,
            "total frames transmitted",
            0,
            "total bytes transmitted",
            0,
            real.name
        );
        if text != want {
            return Err("/proc/net/vlan/<dev> differs");
        }
        if !vlan::proc_dev_show(&v).is_empty() {
            return Err("a deleted device still renders");
        }
        Ok(())
    })();
    drop(real);
    r.map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!("net/vlan", smoke_vlan_proc_dev_file);

const SRC_IP: [u8; 4] = [10, 0, 124, 1];
const DST_IP: [u8; 4] = [10, 0, 124, 2];

/// A TCP SYN with its full checksum, and the same frame as the stack
/// builds it for checksum offload (the pseudo-header seed in the field).
fn syn_pair() -> (Vec<u8>, Vec<u8>) {
    let full = crate::vlan_tests::syn_to([2, 0, 0, 0, 0x7c, 2], SRC_IP, DST_IP, 40001, 80);
    let mut seeded = full.clone();
    let l4 = crate::pkt::ETH_HDR_LEN + crate::pkt::IPV4_HDR_LEN;
    let seed = crate::pkt_tcp::ipv4_tcp_pseudo_seed(SRC_IP, DST_IP, (full.len() - l4) as u16);
    seeded[l4 + 16..l4 + 18].copy_from_slice(&seed.to_be_bytes());
    (full, seeded)
}

fn offloads(name: &str) -> crate::OffloadCapabilities {
    iface::lookup(name).map(|d| d.offloads).unwrap_or_default()
}

/// `vlan_dev_fix_features` over `vlan_features`: without published
/// `vlan_features` and without tag insertion the VLAN device has no
/// checksum / TSO offload; with them (`NETIF_F_HW_CSUM | TSO | TSO6`) it has
/// the real device's, TSO with `tso_max_size`, never `NETIF_F_RXCSUM` or
/// tag insertion. With CTAG insertion and nothing published an 802.1Q
/// device keeps the real offloads and an 802.1ad one has none.
/// `validate_xmit_skb`: a checksum-offload frame the real device cannot
/// finish on a tagged frame is finished in software (`skb_checksum_help`).
fn smoke_vlan_features_and_sw_fallback() -> TestResult {
    let real = Real::new(0x7b05);
    let full_csum = crate::OffloadCapabilities {
        tx_checksum: true,
        rx_checksum: true,
        max_tso_bytes: 65_536,
        vlan_insert: false,
        ..crate::OffloadCapabilities::NONE
    };
    iface::set_offloads(&real.name, full_csum);
    let r = (|| {
        let v = add_vlan(&real, "vw5f.10", 10, None).map_err(|_| "newlink")?;
        let r = (|| {
            if offloads(&v) != crate::OffloadCapabilities::default() {
                return Err("offloads without vlan_features or tag insertion");
            }
            // The stack asked for checksum offload anyway (the features
            // changed after it built the frame): finished in software.
            let (full, seeded) = syn_pair();
            let dev = iface::lookup(&v).ok_or("vlan dev")?;
            dev.xmit_meta(&seeded, crate::TxMeta::with_csum(crate::L4CsumKind::Tcp))
                .map_err(|_| "xmit")?;
            let tagged = vlan_tag_in(&full, 0x8100, 10);
            let out = sent(real.cookie);
            if out.len() != 1 || out[0].0 != tagged || out[0].1 != crate::TxMeta::plain() {
                return Err("checksum not finished in software before the tag");
            }
            vlan::set_vlan_features(&real.name, vlan::NETIF_F_CSUM_MASK | vlan::NETIF_F_TSO_BOTH);
            let o = offloads(&v);
            if !o.tx_checksum || o.max_tso_bytes != 65_536 || o.rx_checksum || o.vlan_insert {
                return Err("offloads differ from vlan_dev_fix_features");
            }
            // Now the real device takes the in-frame tagged frame with
            // the offload request.
            dev.xmit_meta(&seeded, crate::TxMeta::with_csum(crate::L4CsumKind::Tcp))
                .map_err(|_| "xmit")?;
            let out = sent(real.cookie);
            if out.len() != 1
                || out[0].0 != vlan_tag_in(&seeded, 0x8100, 10)
                || out[0].1.csum_l4 != Some(crate::L4CsumKind::Tcp)
            {
                return Err("tagged frame not handed over with its offload");
            }
            Ok(())
        })();
        del_vlan(&v);
        r
    })();
    let r = r.and_then(|()| {
        // Tag insertion, nothing published.
        let hw = Real::new(0x7b06);
        iface::set_offloads(
            &hw.name,
            crate::OffloadCapabilities {
                vlan_insert: true,
                ..full_csum
            },
        );
        let q = add_vlan(&hw, "vw5f.11", 11, None).map_err(|_| "8021q")?;
        let mut ad_data = Vec::new();
        put(&mut ad_data, vlan::IFLA_VLAN_ID, &12u16.to_ne_bytes());
        put(
            &mut ad_data,
            vlan::IFLA_VLAN_PROTOCOL,
            &vlan::ETH_P_8021AD.to_be_bytes(),
        );
        let req = crate::netlink_route::link_ops::LinkReq {
            ifname: Some("vw5f.12"),
            link: Some(hw.ifindex()),
            ..Default::default()
        };
        let ad = (vlan::VLAN_LINK_OPS.newlink)(&req, Some(&ad_data)).map_err(|_| "8021ad")?;
        let (oq, oad) = (offloads(&q), offloads(&ad));
        del_vlan(&q);
        del_vlan(&ad);
        if !oq.tx_checksum
            || oq.max_tso_bytes != 65_536
            || oad != crate::OffloadCapabilities::default()
        {
            return Err("default vlan_features differ");
        }
        Ok(())
    });
    drop(real);
    r.map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!("net/vlan", smoke_vlan_features_and_sw_fallback);

/// `frame` with a `(tpid, vid)` tag after the MAC addresses.
fn vlan_tag_in(frame: &[u8], tpid: u16, tci: u16) -> Vec<u8> {
    let mut v = Vec::from(&frame[..12]);
    v.extend_from_slice(&tpid.to_be_bytes());
    v.extend_from_slice(&tci.to_be_bytes());
    v.extend_from_slice(&frame[12..]);
    v
}

/// The frames a tap on `ifindex` saw going out.
fn outgoing(tap: &alloc::sync::Arc<crate::raw_sock::PacketSock>) -> Vec<Vec<u8>> {
    let mut seen = Vec::new();
    while let Ok(r) = tap.recv(false) {
        if r.pkttype == crate::raw_sock::PACKET_OUTGOING {
            seen.push(r.data);
        }
    }
    seen
}

/// `vlan_dev_hard_header`: without `REORDER_HDR` the stack's frame on the
/// VLAN device gets the tag in its header (the VID and the egress map's
/// PCP for `skb->priority`), so the device's own tap sees it tagged; on a
/// real device without tag insertion it goes out as it is. With
/// insertion, `vlan_dev_hard_start_xmit` pops the in-band tag into
/// `TxMeta::vlan_tag`. With `REORDER_HDR` the VLAN tap sees the frame
/// untagged.
fn smoke_vlan_hard_header_reorder_hdr_off() -> TestResult {
    use crate::raw_sock::{PacketSock, ETH_P_ALL, SOCK_RAW};
    let real = Real::new(0x7b07);
    let r = (|| {
        let flags = Some((0, vlan::VLAN_FLAG_REORDER_HDR));
        let v = add_vlan(&real, "vw5h.20", 20, flags).map_err(|_| "newlink")?;
        let r = (|| {
            let mut a = args(vlan::SET_VLAN_EGRESS_PRIORITY_CMD, &v, 3, 5);
            vlan::vlan_ioctl_handler(0, &mut a, true).map_err(|_| "egress map")?;
            // The device's tap needs it up: `packet_do_bind` on a down
            // device registers no hook (ENETDOWN), and `__dev_queue_xmit`
            // hands a down device's frames to no tap (`dev_queue_xmit_nit`).
            if !set_up(&v) {
                return Err("VLAN device did not come up");
            }
            let ifindex = iface::ifindex_of(&v).ok_or("ifindex")?;
            let tap = PacketSock::create(0, SOCK_RAW, 0, 212_992);
            let _ = tap.bind(None, ifindex as i32, ETH_P_ALL.to_be());
            let (full, _) = syn_pair();
            let dev = iface::lookup(&v).ok_or("vlan dev")?;
            let info = crate::iface::TxSkbInfo {
                priority: 3,
                rx_queue: None,
                edt_ns: 0,
                ..Default::default()
            };
            dev.xmit_meta_info(&full, crate::TxMeta::plain(), info)
                .map_err(|_| "xmit")?;
            // PCP 5 over VID 20: 0xA014.
            let want = vlan_tag_in(&full, 0x8100, 0xA014);
            let seen = outgoing(&tap);
            let out = sent(real.cookie);
            let ok_sw = seen == [want.clone()] && out.len() == 1 && out[0].0 == want;
            // Tag insertion on the real device: popped into the meta.
            iface::set_offloads(
                &real.name,
                crate::OffloadCapabilities {
                    vlan_insert: true,
                    ..Default::default()
                },
            );
            let dev = iface::lookup(&v).ok_or("vlan dev")?;
            dev.xmit_meta_info(&full, crate::TxMeta::plain(), info)
                .map_err(|_| "xmit")?;
            let seen_hw = outgoing(&tap);
            let out = sent(real.cookie);
            let ok_hw = seen_hw == [want.clone()]
                && out.len() == 1
                && out[0].0 == full
                && out[0].1.vlan_tag == Some(0xA014);
            // REORDER_HDR on again: the VLAN tap sees the frame untagged.
            let mut a = args(vlan::SET_VLAN_FLAG_CMD, &v, vlan::VLAN_FLAG_REORDER_HDR, 1);
            vlan::vlan_ioctl_handler(0, &mut a, true).map_err(|_| "flag")?;
            dev.xmit_meta_info(&full, crate::TxMeta::plain(), Default::default())
                .map_err(|_| "xmit")?;
            let seen_on = outgoing(&tap);
            let out = sent(real.cookie);
            tap.release();
            if !ok_sw {
                return Err("REORDER_HDR off: header not tagged / not sent as built");
            }
            if !ok_hw {
                return Err("REORDER_HDR off: in-band tag not popped into the hardware tag");
            }
            if seen_on != [full.clone()] || out.len() != 1 || out[0].1.vlan_tag != Some(0x0014) {
                return Err("REORDER_HDR on: the VLAN tap did not see the frame untagged");
            }
            Ok(())
        })();
        del_vlan(&v);
        r
    })();
    drop(real);
    r.map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!("net/vlan", smoke_vlan_hard_header_reorder_hdr_off);

/// `RTM_DELLINK` with only `IFLA_GROUP`, sent with CAP_NET_ADMIN: the
/// reply's errno (0 = ACK).
fn group_dellink(group: u32) -> i64 {
    let mut body = alloc::vec![0u8; 16];
    put(
        &mut body,
        crate::netlink_route::IFLA_GROUP,
        &group.to_ne_bytes(),
    );
    let len = 16 + body.len();
    let mut m = Vec::new();
    m.extend_from_slice(&(len as u32).to_ne_bytes());
    m.extend_from_slice(&crate::netlink_route::RTM_DELLINK.to_ne_bytes());
    m.extend_from_slice(&(0x01u16 | 0x04).to_ne_bytes());
    m.extend_from_slice(&9u32.to_ne_bytes());
    m.extend_from_slice(&0u32.to_ne_bytes());
    m.extend_from_slice(&body);
    let options = crate::netlink_route::ReplyOptions {
        net_admin: true,
        ..Default::default()
    };
    let replies =
        crate::netlink_route::build_replies_with_options(&m, None, options).unwrap_or_default();
    match replies.first() {
        Some(r) if r.len() >= 20 => -(i32::from_ne_bytes(r[16..20].try_into().unwrap()) as i64),
        _ => i64::MIN,
    }
}

fn set_group(name: &str, group: u32) {
    let _ = iface::with_features(name, |e| e.netdev_group = group);
}

/// `rtnl_group_dellink`: group 0 is -EPERM, an empty group -ENODEV, a
/// group with a device of no link kind -EOPNOTSUPP with nothing deleted;
/// otherwise every member goes.
fn smoke_rtnl_group_dellink() -> TestResult {
    let real = Real::new(0x7b08);
    let r = (|| {
        let a = add_vlan(&real, "vw5d.30", 30, None).map_err(|_| "vlan 30")?;
        let b = add_vlan(&real, "vw5d.31", 31, None).map_err(|_| "vlan 31")?;
        set_group(&a, 0x5e7);
        set_group(&b, 0x5e7);
        if group_dellink(0) != 1 || group_dellink(0x5e8) != 19 {
            return Err("group 0 / empty group errnos");
        }
        set_group(&real.name, 0x5e7);
        let refused = group_dellink(0x5e7);
        let kept = vlan::is_vlan_dev(&a) && vlan::is_vlan_dev(&b);
        set_group(&real.name, 0);
        if refused != 95 || !kept {
            del_vlan(&a);
            del_vlan(&b);
            return Err("a member without dellink did not refuse the whole group");
        }
        if group_dellink(0x5e7) != 0 || vlan::is_vlan_dev(&a) || vlan::is_vlan_dev(&b) {
            del_vlan(&a);
            del_vlan(&b);
            return Err("the group's devices were not deleted");
        }
        Ok(())
    })();
    drop(real);
    r.map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!("net/vlan", smoke_rtnl_group_dellink);

/// `vlan_dev_hard_start_xmit`: the egress map applies to `skb->priority`
/// (`vlan_dev_get_egress_qos_mask(dev, skb->priority)`), and the priority
/// and recorded queue go on with the frame to the real device.
fn smoke_vlan_egress_map_uses_skb_priority() -> TestResult {
    let real = Real::new(0x7b0a);
    iface::set_offloads(
        &real.name,
        crate::OffloadCapabilities {
            vlan_insert: true,
            ..Default::default()
        },
    );
    let r = (|| {
        let v = add_vlan(&real, "vw5q.50", 50, None).map_err(|_| "newlink")?;
        let r = (|| {
            let mut a = args(vlan::SET_VLAN_EGRESS_PRIORITY_CMD, &v, 3, 5);
            vlan::vlan_ioctl_handler(0, &mut a, true).map_err(|_| "egress map")?;
            let (full, _) = syn_pair();
            let info = iface::TxSkbInfo {
                priority: 3,
                rx_queue: Some(2),
                edt_ns: 0,
                ..Default::default()
            };
            let dev = iface::lookup(&v).ok_or("vlan dev")?;
            dev.xmit_meta_info(&full, crate::TxMeta::plain(), info)
                .map_err(|_| "xmit")?;
            dev.xmit_meta_info(&full, crate::TxMeta::plain(), Default::default())
                .map_err(|_| "xmit")?;
            let out = sent(real.cookie);
            let infos = sent_info(real.cookie);
            // PCP 5 over VID 50 (0xA032) for priority 3, PCP 0 for 0.
            let tags: Vec<Option<u16>> = out.iter().map(|o| o.1.vlan_tag).collect();
            if tags != [Some(0xA032), Some(0x0032)] {
                return Err("the egress map did not follow skb->priority");
            }
            if infos != [info, iface::TxSkbInfo::default()] {
                return Err("skb->priority / the queue did not reach the real device");
            }
            Ok(())
        })();
        del_vlan(&v);
        r
    })();
    drop(real);
    r.map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!("net/vlan", smoke_vlan_egress_map_uses_skb_priority);

/// Namespace moves (`vlan_device_event` "twiddle thumbs on netns device
/// moves"): a VLAN device created through a real device of another
/// namespace lives there; moving the VLAN device keeps it a VLAN device
/// with its `/proc/net/vlan` file back (`__vlan_device_event`); moving the
/// real device leaves its VLAN devices alone.
fn smoke_vlan_netns_moves() -> TestResult {
    const NS: u64 = 0x5e5e_0002;
    let real = Real::new(0x7b09);
    let r = (|| {
        iface::dev_change_net_namespace(&real.name, NS).map_err(|_| "move real")?;
        let mut data = Vec::new();
        put(&mut data, vlan::IFLA_VLAN_ID, &40u16.to_ne_bytes());
        let req = crate::netlink_route::link_ops::LinkReq {
            ifname: Some("vw5n.40"),
            link: Some(real.ifindex()),
            net_ns_id: NS,
            ..Default::default()
        };
        let v = (vlan::VLAN_LINK_OPS.newlink)(&req, Some(&data)).map_err(|_| "newlink in NS")?;
        let r = (|| {
            if iface::lookup(&v).map(|d| d.net_ns_id) != Some(NS) {
                return Err("VLAN device not in its real device's namespace");
            }
            iface::dev_change_net_namespace(&v, 0).map_err(|_| "move vlan")?;
            iface::dev_change_net_namespace(&real.name, 0).map_err(|_| "move real back")?;
            if !vlan::is_vlan_dev(&v) || vlan::proc_dev_show(&v).is_empty() {
                return Err("a moved VLAN device or its real device lost it");
            }
            Ok(())
        })();
        del_vlan(&v);
        r
    })();
    let _ = iface::dev_change_net_namespace(&real.name, 0);
    drop(real);
    r.map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!("net/vlan", smoke_vlan_netns_moves);
