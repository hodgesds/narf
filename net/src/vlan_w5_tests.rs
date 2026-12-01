//! VLAN device tests for the wave-5 ports (group `net/vlan`): the VLAN
//! ethtool ops (`vlan_ethtool_ops`) and the GVRP / MVRP applicants
//! (`net/802/garp.c`, `net/802/mrp.c`). Expected PDUs are the bytes those
//! Linux functions produce.

#![allow(dead_code)]

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use crate::iface;
use crate::vlan::{self, garp, mrp};

const REAL_MAC: [u8; 6] = [0x02, 0, 0, 0, 0x7b, 0x01];

static TX: IrqSafeSpinLock<Vec<(u64, Vec<u8>, crate::TxMeta)>> = IrqSafeSpinLock::new(Vec::new());

fn capture(cookie: u64, frame: &[u8], meta: crate::TxMeta) -> Result<(), ()> {
    TX.lock().push((cookie, frame.to_vec(), meta));
    Ok(())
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
        iface::set_mtu(&name, 1500);
        iface::set_link_state(&name, true);
        iface::set_link_metadata(&name, true, Some(1000), Some(iface::LinkDuplex::Full));
        let _ = sent(cookie);
        Self { name, cookie }
    }
    fn ifindex(&self) -> u32 {
        iface::ifindex_of(&self.name).unwrap_or(0)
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
        let ri = real.ifindex();
        let group = mrp::MRP_MVRP_ADDRESS;
        let joined = iface::dev_hw_addrs(0, ri)
            .iter()
            .any(|a| a.addr == group && !a.unicast && a.refcount == 2);
        if !garp::has_applicant(ri) || !mrp::has_applicant(ri) || !joined {
            del_vlan(&v);
            return Err("applicants / group address not set up by the first VLAN device");
        }
        let vid = 100u16.to_be_bytes();
        if !set_up(&v)
            || garp::attr_state(ri, &vid, 1) != Some(garp::GARP_APPLICANT_VP)
            || mrp::attr_state(ri, &vid, 1) != Some(mrp::MRP_APPLICANT_VP)
        {
            del_vlan(&v);
            return Err("open did not declare the VID");
        }
        garp::__join_timer_fire(ri);
        mrp::__join_timer_fire(ri);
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
        if garp::attr_state(ri, &vid, 1) != Some(garp::GARP_APPLICANT_QA)
            || mrp::attr_state(ri, &vid, 1) != Some(mrp::MRP_APPLICANT_QA)
        {
            del_vlan(&v);
            return Err("a received JoinIn did not move AA to QA");
        }
        del_vlan(&v);
        let frames = group_frames(real.cookie);
        if frames != [mvrp("b4"), gvrp("0403")] {
            return Err("Leave PDUs differ");
        }
        if garp::has_applicant(ri)
            || mrp::has_applicant(ri)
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
