//! VLAN device tests for the wave-5 ports (group `net/vlan`): the VLAN
//! ethtool ops (`vlan_ethtool_ops`).

#![allow(dead_code)]

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use crate::iface;
use crate::vlan;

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
