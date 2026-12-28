// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! The module's control plane over the KABI op channels
//! (`modules/src/kabi_ctl.rs`): ethtool, the `ETHTOOL_GDRVINFO` facts and
//! hwmon, plus `narf_drivers_hwmon` for `aq_drvinfo.c`.
//!
//! Each object the driver hands the stack (an interface's `DeviceControl`
//! with its `NicControl`, a hwmon device) is registered with one op
//! callback and a cookie naming it here; the kernel's adapter turns every
//! trait call into `callback(cookie, op, ..)`, and [`ethtool_op`] /
//! [`hwmon_upcall`] run the driver's own method (`ethtool.rs`,
//! `drvinfo.rs`) on the decoded request. The encoding is the kernel's own
//! source ([`abi`], `modules/src/kabi_ctl_abi.rs`). After each op the
//! module executor runs, so work the op spawned makes progress.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use narf_module_rt::sync::SpinLock;

use super::ffi;
use super::net::narf_net::iface::DeviceControl;
use narf_lib::tcb_arena::{TcbArc, TcbWeak};

/// The type universe [`abi`] encodes (`super::nic`, `super::rss`).
pub(crate) use super::ctl_nic as nic;
pub(crate) use super::net_rss as rss;

/// The control-plane encoding, compiled from the kernel's source.
#[path = "../../../../../../modules/src/kabi_ctl_abi.rs"]
pub(crate) mod abi;

/// An op's reply, or a positive errno.
type OpResult = Result<Vec<u8>, i32>;

static COOKIES: AtomicU64 = AtomicU64::new(1);

/// A fresh object cookie.
pub(crate) fn next_cookie() -> u64 {
    COOKIES.fetch_add(1, Ordering::Relaxed)
}

/// The request bytes the kernel lends.
///
/// # Safety
/// `p` names `len` readable bytes for the upcall.
pub(crate) unsafe fn req_bytes<'a>(p: *const u8, len: usize) -> &'a [u8] {
    if p.is_null() || len == 0 {
        return &[];
    }
    // SAFETY: forwarded from the caller.
    unsafe { core::slice::from_raw_parts(p, len) }
}

/// Run the executor, then hand the kernel `r` (the op channel's reply
/// protocol: `-ENOBUFS` with the needed length when it does not fit).
pub(crate) fn finish(r: OpResult, out: *mut u8, cap: usize, out_len: *mut usize) -> i32 {
    super::rt::run();
    let bytes = match r {
        Ok(b) => b,
        Err(e) => return -e.abs(),
    };
    if out_len.is_null() {
        return abi::EINVAL;
    }
    // SAFETY: the kernel passes a writable length.
    unsafe { out_len.write(bytes.len()) };
    if bytes.len() > cap {
        return abi::ENOBUFS;
    }
    if !bytes.is_empty() {
        if out.is_null() {
            return abi::EINVAL;
        }
        // SAFETY: the kernel lends `cap >= bytes.len()` writable bytes.
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len()) };
    }
    0
}

fn pod<T: abi::Pod>(v: &T) -> OpResult {
    Ok(abi::bytes_of(v).to_vec())
}

fn arg<T: abi::Pod>(req: &[u8]) -> Result<T, i32> {
    abi::read_pod(req).ok_or(22)
}

fn unit(r: nic::Result<()>) -> OpResult {
    r.map(|()| Vec::new())
}

fn u32r(v: u32) -> OpResult {
    pod(&abi::CU32 { v })
}

fn location(req: &[u8]) -> Result<u16, i32> {
    u16::try_from(arg::<abi::CU32>(req)?.v).map_err(|_| 22)
}

// ── ethtool ─────────────────────────────────────────────────────────

struct EthtoolReg {
    cookie: u64,
    dev: u64,
    ifindex: u32,
    ops: TcbArc<dyn DeviceControl>,
}

static ETHTOOL: SpinLock<Vec<EthtoolReg>> = SpinLock::new(Vec::new());

/// `narf_netif_set_ethtool_callback` for an interface whose device control
/// has ethtool ops (`DeviceControl::nic`); called when the driver installs
/// it (`narf_net::iface::set_device_control`).
pub(crate) fn attach_ethtool(dev: u64, ifindex: u32, ops: TcbArc<dyn DeviceControl>) {
    let names = match ops.nic() {
        Some(n) => abi::encode_names(n.priv_flag_names().iter().copied()),
        None => return,
    };
    let cookie = next_cookie();
    ETHTOOL.lock().push(EthtoolReg {
        cookie,
        dev,
        ifindex,
        ops,
    });
    // SAFETY: `ethtool_upcall` is a `CtlFn` in module text, retired with
    // the device context; `names` is live for the call.
    let r = unsafe {
        ffi::narf_netif_set_ethtool_callback(
            dev,
            ifindex,
            abi::CTL_ABI_VERSION,
            ethtool_upcall as usize,
            cookie,
            names.as_ptr(),
            names.len(),
        )
    };
    if r != 0 {
        ETHTOOL.lock().retain(|e| e.cookie != cookie);
    }
}

/// Withdraw an interface's ethtool registration (`unregister_netdev`):
/// the ops object (and the NIC it holds) must not outlive the
/// interface in the registry. Idempotent.
pub(crate) fn detach_ethtool(dev: u64, ifindex: u32) {
    ETHTOOL
        .lock()
        .retain(|e| !(e.dev == dev && e.ifindex == ifindex));
}

/// The ethtool op channel's callback.
extern "C" fn ethtool_upcall(
    cookie: u64,
    op: u32,
    req: *const u8,
    req_len: usize,
    out: *mut u8,
    cap: usize,
    out_len: *mut usize,
) -> i32 {
    let Some(ops) = ETHTOOL
        .lock()
        .iter()
        .find(|e| e.cookie == cookie)
        .map(|e| e.ops.clone())
    else {
        return -19;
    };
    let Some(n) = ops.nic() else {
        return abi::EOPNOTSUPP;
    };
    // SAFETY: the kernel lends `req_len` bytes for the call.
    let req = unsafe { req_bytes(req, req_len) };
    let r = ethtool_op(n, op, req);
    finish(r, out, cap, out_len)
}

/// One `ETH_OP_*` on the driver's `NicControl`.
pub(crate) fn ethtool_op(n: &dyn nic::NicControl, op: u32, req: &[u8]) -> OpResult {
    use abi::*;
    match op {
        ETH_OP_SETTINGS => Ok(encode_settings(&n.settings()?)),
        ETH_OP_SET_SETTINGS => unit(n.set_settings(decode_settings(req).ok_or(22)?)),
        ETH_OP_EEE_STATUS => pod(&CEeeStatus::from_nic(&n.eee_status()?)),
        ETH_OP_STATISTICS => Ok(encode_statistics(&n.statistics()?)),
        ETH_OP_REGISTERS => {
            let mut w = Writer::new();
            w.u32s(&n.registers()?);
            Ok(w.finish())
        }
        ETH_OP_REGISTERS_LEN => u32r(n.registers_len()?),
        ETH_OP_REGISTERS_VERSION => u32r(n.registers_version()),
        ETH_OP_MSGLEVEL => u32r(n.msglevel()?),
        ETH_OP_SET_MSGLEVEL => unit(n.set_msglevel(arg::<CU32>(req)?.v)),
        ETH_OP_PRIV_FLAGS => u32r(n.priv_flags()?),
        ETH_OP_SET_PRIV_FLAGS => unit(n.set_priv_flags(arg::<CU32>(req)?.v)),
        ETH_OP_PRIV_FLAG_NAMES => Ok(encode_names(n.priv_flag_names().iter().copied())),
        ETH_OP_COALESCE_SUPPORTED => {
            let c = n.coalesce_supported();
            pod(&CU32x2 {
                a: u32::from(c.is_some()),
                b: c.unwrap_or(0),
            })
        }
        ETH_OP_COALESCE => pod(&CCoalesce::from_nic(&n.coalesce()?)),
        ETH_OP_SET_COALESCE => unit(n.set_coalesce(arg::<CCoalesce>(req)?.to_nic())),
        ETH_OP_PERMANENT_MAC => pod(&CMac {
            mac: n.permanent_mac()?,
            _pad: [0; 2],
        }),
        ETH_OP_PHY_TUNABLE => u32r(n.phy_tunable(arg::<CU32>(req)?.v)?),
        ETH_OP_SET_PHY_TUNABLE => {
            let c = arg::<CU32x2>(req)?;
            unit(n.set_phy_tunable(c.a, c.b))
        }
        ETH_OP_MODULE_INFO => {
            let m = n.module_info()?;
            pod(&CModuleInfo {
                kind: m.kind,
                eeprom_len: m.eeprom_len,
            })
        }
        ETH_OP_MODULE_EEPROM => {
            let c = arg::<CU32x2>(req)?;
            n.module_eeprom(c.a, c.b)
        }
        ETH_OP_SET_PHYS_ID => {
            let s = phys_id_from_code(arg::<CU32>(req)?.v).ok_or(22)?;
            u32r(n.set_phys_id(s)?)
        }
        ETH_OP_SUPPORTED_LINK_MODES => u32r(n.supported_link_modes()),
        ETH_OP_BOUNDS => pod(&CSettingsBounds::from_nic(&n.bounds())),
        ETH_OP_LINK_KSETTINGS => pod(&CLinkKsettings::from_nic(&n.link_ksettings()?)),
        ETH_OP_SET_LINK_KSETTINGS => {
            unit(n.set_link_ksettings(&arg::<CLinkKsettingsSet>(req)?.to_nic()))
        }
        ETH_OP_WOL => pod(&CWolInfo::from_nic(&n.wol()?)),
        ETH_OP_SET_WOL => unit(n.set_wol(arg::<CWolInfo>(req)?.to_nic())),
        ETH_OP_RINGPARAM => pod(&CRingParamInfo::from_nic(&n.ringparam()?)),
        ETH_OP_SET_RINGPARAM => unit(n.set_ringparam(arg::<CRingParam>(req)?.to_nic())),
        ETH_OP_PAUSEPARAM => pod(&CPause::from_nic(&n.pauseparam()?)),
        ETH_OP_SET_PAUSEPARAM => unit(n.set_pauseparam(arg::<CPause>(req)?.to_nic())),
        ETH_OP_SET_EEE => unit(n.set_eee(arg::<CKeeeSet>(req)?.to_nic())),
        ETH_OP_SET_RXFH => {
            let o = decode_rxfh(req).ok_or(22)?;
            unit(n.set_rxfh(&rxfh_view(&o)))
        }
        ETH_OP_EEE_SUPPORTED => u32r(n.eee_supported()),
        ETH_OP_CHECK_EEE => {
            let c = arg::<CCheckEee>(req)?;
            unit(n.check_eee(c.current != 0, c.enabled != 0, c.tx_lpi != 0, c.timer))
        }
        ETH_OP_RESTART_LINK => unit(n.restart_link()),
        ETH_OP_CLOCK_INDEX => u32r(n.clock_index() as u32),
        ETH_OP_TIMESTAMP_INFO => {
            let (a, b, c) = n.timestamp_info();
            pod(&CU32x3 { a, b, c })
        }
        ETH_OP_HWTSTAMP_GET => pod(&CHwTstampConfig::from_nic(&n.hwtstamp_get()?)),
        ETH_OP_HWTSTAMP_SET => {
            let c = arg::<CHwTstampConfig>(req)?.to_nic();
            pod(&CHwTstampConfig::from_nic(&n.hwtstamp_set(c)?))
        }
        ETH_OP_SETUP_TC_MQPRIO => {
            let mut m = Box::new(arg::<CMqprio>(req)?.to_nic());
            n.setup_tc_mqprio(&mut m)?;
            pod(&*Box::new(CMqprio::from_nic(&m)))
        }
        ETH_OP_FLOW_RULES => Ok(encode_flow_rules(&n.flow_rules()?)),
        ETH_OP_RXNFC_CAPS => pod(&CRxnfcCaps::from_nic(&n.rxnfc_caps())),
        ETH_OP_FLOW_RULE => pod(&CFlowRule::from_nic(&n.flow_rule(location(req)?)?)),
        ETH_OP_INSERT_FLOW_RULE => {
            unit(n.insert_flow_rule(arg::<CFlowRule>(req)?.to_nic().ok_or(22)?))
        }
        ETH_OP_DELETE_FLOW_RULE => unit(n.delete_flow_rule(location(req)?)),
        ETH_OP_FIX_FEATURES => pod(&CU64 {
            v: n.fix_features(arg::<CU64>(req)?.v),
        }),
        ETH_OP_SET_FEATURES => {
            let c = arg::<CU64x2>(req)?;
            unit(n.set_features(c.a, c.b))
        }
        ETH_OP_VLAN_RX_ADD_VID => {
            let c = arg::<CU32x2>(req)?;
            unit(n.vlan_rx_add_vid(c.a as u16, c.b as u16))
        }
        ETH_OP_VLAN_RX_KILL_VID => {
            let c = arg::<CU32x2>(req)?;
            unit(n.vlan_rx_kill_vid(c.a as u16, c.b as u16))
        }
        ETH_OP_DEVICE_PRESENT => u32r(u32::from(n.device_present())),
        _ => Err(95),
    }
}

// ── ETHTOOL_GDRVINFO ────────────────────────────────────────────────

/// `(interface, driver, bus info)` as `set_driver_info` published them, for
/// `netdev_printk`'s prefix.
static DRIVER_INFO: SpinLock<Vec<(String, &'static str, String)>> = SpinLock::new(Vec::new());

/// `netdev_printk`'s prefix: `"{driver} {bus} {name}"` once the driver
/// info is published, else the name (the kernel's `netdev_prefix`).
pub(crate) fn netdev_prefix(name: &str) -> String {
    // `netdev_name` + `netdev_reg_state` before registration.
    if name.is_empty() || name.contains('%') {
        return String::from("(unnamed net_device) (uninitialized)");
    }
    match DRIVER_INFO.lock().iter().find(|(n, ..)| n == name) {
        Some((_, driver, bus)) if !bus.is_empty() => alloc::format!("{driver} {bus} {name}"),
        _ => String::from(name),
    }
}

/// `netdev_info!` / `netdev_err!`: one console line with the netdev
/// prefix (`narf_net::netdev_printk`).
macro_rules! netdev_info {
    ($name:expr, $($arg:tt)*) => {
        $crate::os::module::rt::printk(&alloc::format!(
            "{}: {}\n",
            $crate::os::module::ctl::netdev_prefix($name),
            format_args!($($arg)*)
        ))
    };
}
pub(crate) use netdev_info;
pub(crate) use netdev_info as netdev_err;
pub(crate) use netdev_info as netdev_warn;

/// `narf_net::iface::set_driver_info` (`narf_netif_set_driver_info`).
pub fn set_driver_info(
    name: &str,
    driver: &'static str,
    driver_version: Option<&'static str>,
    bus_info: String,
) {
    {
        let mut g = DRIVER_INFO.lock();
        g.retain(|(n, ..)| n != name);
        g.push((String::from(name), driver, bus_info.clone()));
    }
    let Some((dev, ifindex)) = super::net::narf_net::iface::netif_of(name) else {
        return;
    };
    let mut info = Vec::new();
    for s in [driver, driver_version.unwrap_or(""), &bus_info] {
        info.extend_from_slice(s.as_bytes());
        info.push(0);
    }
    info.pop();
    // SAFETY: `info` is live for the call.
    let _ = unsafe { ffi::narf_netif_set_driver_info(dev, ifindex, info.as_ptr(), info.len()) };
}

/// Withdraw an interface's `ETHTOOL_GDRVINFO` facts
/// (`unregister_netdev`), so a later interface reusing the name does
/// not inherit this device's driver/bus prefix. Idempotent.
pub(crate) fn withdraw_driver_info(name: &str) {
    DRIVER_INFO.lock().retain(|(n, ..)| n != name);
}

/// `narf_net::iface::set_driver_fw_version` (`narf_netif_set_fw_version`).
pub fn set_driver_fw_version(name: &str, fw_version: String) {
    let Some((dev, ifindex)) = super::net::narf_net::iface::netif_of(name) else {
        return;
    };
    // SAFETY: the string is live for the call.
    let _ = unsafe {
        ffi::narf_netif_set_fw_version(dev, ifindex, fw_version.as_ptr(), fw_version.len())
    };
}

// ── hwmon ───────────────────────────────────────────────────────────

/// `narf_drivers_hwmon` for the module build: the device trait and the
/// registry, over `narf_hwmon_register` / `narf_hwmon_unregister`.
pub mod narf_drivers_hwmon {
    use alloc::vec::Vec;

    /// `HwmonDevice` (`struct hwmon_ops` + `hwmon_chip_info`).
    pub trait HwmonDevice: core::fmt::Debug {
        fn name(&self) -> &str;
        fn read_temp(&self, label: &str) -> Option<i32>;
        fn read_fan(&self, label: &str) -> Option<u32>;
        fn read_voltage(&self, label: &str) -> Option<i32>;
        fn set_fan(&self, label: &str, level: u8) -> bool;
        fn temp_label_visible(&self, label: &str) -> bool;
        fn list_labels(&self) -> Vec<&str>;
    }

    /// `narf_drivers_hwmon::registry`.
    pub mod registry {
        use alloc::sync::Arc;
        use alloc::vec::Vec;

        use narf_module_rt::sync::SpinLock;

        use super::super::super::{ffi, rt};
        use super::super::abi;
        use super::HwmonDevice;

        /// `RegisteredSensor`.
        #[derive(Clone, Copy, Debug)]
        pub struct RegisteredSensor {
            pub name: &'static str,
            pub description: &'static str,
            pub bus_loc: &'static str,
        }

        /// The `N` of `hwmon<N>`.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
        pub struct HwmonId(pub u32);

        type Device = Arc<dyn HwmonDevice + Send + Sync>;

        pub(crate) struct Reg {
            pub(crate) cookie: u64,
            pub(crate) dev: u64,
            pub(crate) id: Option<HwmonId>,
            pub(crate) device: Device,
        }

        pub(crate) static HWMON: SpinLock<Vec<Reg>> = SpinLock::new(Vec::new());

        /// `hwmon_device_register_with_info` for the probing function: its
        /// channels (`list_labels` with `temp_label_visible`) are fixed now,
        /// as Linux creates the attributes at registration. A refusal
        /// leaves the device unregistered (`HwmonId(u32::MAX)`).
        pub fn hwmon_device_register_with_info(sensor: RegisteredSensor, dev: Device) -> HwmonId {
            let token = rt::probing_token();
            let labels: Vec<(&str, bool)> = dev
                .list_labels()
                .into_iter()
                .map(|l| (l, dev.temp_label_visible(l)))
                .collect();
            let info = abi::encode_hwmon_info(sensor.name, sensor.description, &labels);
            let cookie = super::super::next_cookie();
            HWMON.lock().push(Reg {
                cookie,
                dev: token,
                id: None,
                device: dev.clone(),
            });
            let mut id = u32::MAX;
            // SAFETY: `hwmon_upcall` is a `CtlFn` in module text, withdrawn
            // with the device context; `info` and `id` are live.
            let r = unsafe {
                ffi::narf_hwmon_register(
                    token,
                    info.as_ptr(),
                    info.len(),
                    abi::CTL_ABI_VERSION,
                    super::super::hwmon_upcall as usize,
                    cookie,
                    &mut id,
                )
            };
            let mut g = HWMON.lock();
            if r != 0 {
                g.retain(|x| x.cookie != cookie);
                return HwmonId(u32::MAX);
            }
            if let Some(x) = g.iter_mut().find(|x| x.cookie == cookie) {
                x.id = Some(HwmonId(id));
            }
            HwmonId(id)
        }

        /// `hwmon_device_unregister`.
        pub fn unregister_device(id: HwmonId) -> bool {
            let reg = {
                let mut g = HWMON.lock();
                let Some(i) = g.iter().position(|x| x.id == Some(id)) else {
                    return false;
                };
                g.swap_remove(i)
            };
            // SAFETY: plain values; the KABI validates the device.
            unsafe { ffi::narf_hwmon_unregister(reg.dev, id.0) == 0 }
        }
    }
}

/// The hwmon op channel's callback: one reading of a registered device.
extern "C" fn hwmon_upcall(
    cookie: u64,
    op: u32,
    req: *const u8,
    req_len: usize,
    out: *mut u8,
    cap: usize,
    out_len: *mut usize,
) -> i32 {
    let Some(dev) = narf_drivers_hwmon::registry::HWMON
        .lock()
        .iter()
        .find(|x| x.cookie == cookie)
        .map(|x| x.device.clone())
    else {
        return -19;
    };
    // SAFETY: the kernel lends `req_len` bytes for the call.
    let req = unsafe { req_bytes(req, req_len) };
    fn label(b: &[u8]) -> Result<&str, i32> {
        core::str::from_utf8(b).map_err(|_| 22)
    }
    let r = (|| -> OpResult {
        use abi::*;
        match op {
            HWMON_OP_READ_TEMP => pod(&CI32Opt::from_opt(dev.read_temp(label(req)?))),
            HWMON_OP_READ_FAN => pod(&CI32Opt::from_opt(
                dev.read_fan(label(req)?).map(|v| v as i32),
            )),
            HWMON_OP_READ_VOLTAGE => pod(&CI32Opt::from_opt(dev.read_voltage(label(req)?))),
            HWMON_OP_SET_FAN => {
                let level = arg::<CU32>(req)?.v;
                let l = label(req.get(4..).unwrap_or(&[]))?;
                u32r(u32::from(dev.set_fan(l, level as u8)))
            }
            HWMON_OP_TEMP_LABEL_VISIBLE => u32r(u32::from(dev.temp_label_visible(label(req)?))),
            HWMON_OP_LIST_LABELS => Ok(encode_names(dev.list_labels().into_iter())),
            _ => Err(95),
        }
    })();
    finish(r, out, cap, out_len)
}
