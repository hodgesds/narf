// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Kernel side of the control-plane exports (`kabi.rs`): ethtool
//! (`narf_netif_set_ethtool_callback`), the `ETHTOOL_GDRVINFO` facts
//! (`narf_netif_set_driver_info`, `narf_netif_set_fw_version`), hwmon
//! (`narf_hwmon_register` / `_unregister`), the PCI shutdown upcall
//! (`narf_pci_register_shutdown`), the function's Devicetree node
//! (`narf_pci_of_node_props`) and its legacy INTx line
//! (`narf_pci_intx_pin`, `_route`, `_bind`, `_unmask`, `_release`).
//!
//! The ethtool and hwmon objects are the kernel traits (`NicControl`,
//! `HwmonDevice`) implemented by an [`OpChannel`]: every method is one call
//! of the module's op callback through the module call gate, encoded by
//! [`abi`] (`kabi_ctl_abi.rs`, which the module compiles too). A method the
//! module does not carry runs the kernel trait's own default on top of the
//! forwarded ones, as it does for a built-in driver.
//!
//! Everything here is keyed by `(owner, dev)`: the device context's
//! retirement ([`retire_token`]) withdraws it, and a channel never calls a
//! module whose device context is gone.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbArc;
use narf_net::{nic, rss};

/// The shared encoding (`modules/src/kabi_ctl_abi.rs`).
#[path = "kabi_ctl_abi.rs"]
pub mod abi;

const ENODEV: i32 = -19;
const EINVAL: i32 = -22;
const ENOENT: i32 = -2;
const ENXIO: i32 = -6;
const EBUSY: i32 = -16;
const EIO: i32 = 5;

// ── the op channel ──────────────────────────────────────────────────

/// One module object's op callback.
#[derive(Debug)]
pub struct OpChannel {
    owner: u64,
    dev: u64,
    callback: abi::CtlFn,
    cookie: u64,
    retired: AtomicBool,
    /// Whether liveness is the bus device context's. A virtual object
    /// (a sound card with no bus function, Linux's platform device)
    /// has no context to consult: its liveness is the registration's
    /// own retired flag, flipped by unregister or the owner's unload
    /// sweep before the module text unmaps.
    bus_bound: bool,
}

impl OpChannel {
    pub(crate) fn new(owner: u64, dev: u64, callback: abi::CtlFn, cookie: u64) -> Self {
        Self {
            owner,
            dev,
            callback,
            cookie,
            retired: AtomicBool::new(false),
            bus_bound: true,
        }
    }

    /// A channel for a virtual object owned by the module itself
    /// (`dev == 0`): no bus context gates its calls.
    pub(crate) fn new_virtual(owner: u64, callback: abi::CtlFn, cookie: u64) -> Self {
        Self {
            owner,
            dev: 0,
            callback,
            cookie,
            retired: AtomicBool::new(false),
            bus_bound: false,
        }
    }

    /// No call reaches the module from now on.
    pub(crate) fn retire(&self) {
        self.retired.store(true, Ordering::Release);
    }

    /// Run op `op` with request `req`: the reply, or a **positive** errno
    /// (`narf_net::nic::Result`'s convention). `ENODEV` once the device
    /// context or the module is gone.
    pub(crate) fn call(&self, op: u32, req: &[u8]) -> Result<Vec<u8>, i32> {
        let mut cap = 512usize;
        for _ in 0..4 {
            if self.retired.load(Ordering::Acquire)
                || (self.bus_bound
                    && !narf_bus::driver_match::module_device_live(self.owner, self.dev))
            {
                return Err(19);
            }
            let mut out = alloc::vec![0u8; cap];
            let mut len = 0usize;
            let (callback, cookie) = (self.callback, self.cookie);
            let (rp, rl, op_ptr) = (req.as_ptr(), req.len(), out.as_mut_ptr());
            let rc = crate::call_in_module_context(self.owner, || {
                callback(cookie, op, rp, rl, op_ptr, cap, &mut len)
            });
            match rc {
                0 if len <= cap => {
                    out.truncate(len);
                    return Ok(out);
                }
                0 => return Err(EIO),
                abi::ENOBUFS if len > cap && len <= abi::CTL_REPLY_MAX => cap = len,
                e if e < 0 => return Err(-e),
                _ => return Err(EIO),
            }
        }
        Err(EIO)
    }

    /// `call` with a record reply.
    pub(crate) fn get<T: abi::Pod>(&self, op: u32, req: &[u8]) -> Result<T, i32> {
        let r = self.call(op, req)?;
        abi::read_pod(&r).ok_or(EIO)
    }
}

/// `&'static` copies of names the kernel keeps by reference (driver names,
/// private-flag names, hwmon labels): each distinct string is leaked once.
fn intern(s: &str) -> &'static str {
    static NAMES: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<&'static str>> =
        IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());
    let mut g = NAMES.lock();
    if let Some(found) = g.iter().copied().find(|n| *n == s) {
        return found;
    }
    let leaked: &'static str = crate::leak_tcb_str(s);
    g.push(leaked);
    leaked
}

/// A module's `&[u8]` argument (`len` bytes at `ptr`), or `None` for a null
/// pointer with a length.
///
/// # Safety
/// `ptr` names `len` readable bytes for the call.
pub(crate) unsafe fn arg_bytes<'a>(ptr: *const u8, len: usize) -> Option<&'a [u8]> {
    if len == 0 {
        return Some(&[]);
    }
    if ptr.is_null() {
        return None;
    }
    // SAFETY: forwarded from the caller.
    Some(unsafe { core::slice::from_raw_parts(ptr, len) })
}

// ── ethtool ─────────────────────────────────────────────────────────

/// A module interface's `NicControl`: each op of [`abi`]'s `ETH_OP_*` set
/// is one call of the module's callback. A failed call (the module is
/// going) answers what the trait's default would.
#[derive(Debug)]
pub struct ModuleNic {
    ch: OpChannel,
    priv_flag_names: &'static [&'static str],
}

impl ModuleNic {
    fn set(&self, op: u32, req: &[u8]) -> nic::Result<()> {
        self.ch.call(op, req).map(|_| ())
    }
    fn u32_op(&self, op: u32) -> nic::Result<u32> {
        self.ch.get::<abi::CU32>(op, &[]).map(|c| c.v)
    }
}

impl nic::NicControl for ModuleNic {
    fn settings(&self) -> nic::Result<nic::Settings> {
        let r = self.ch.call(abi::ETH_OP_SETTINGS, &[])?;
        abi::decode_settings(&r).ok_or(EIO)
    }
    fn set_settings(&self, s: nic::Settings) -> nic::Result<()> {
        self.set(abi::ETH_OP_SET_SETTINGS, &abi::encode_settings(&s))
    }
    fn eee_status(&self) -> nic::Result<nic::EeeStatus> {
        self.ch
            .get::<abi::CEeeStatus>(abi::ETH_OP_EEE_STATUS, &[])
            .map(|c| c.to_nic())
    }
    fn statistics(&self) -> nic::Result<Vec<nic::Statistic>> {
        let r = self.ch.call(abi::ETH_OP_STATISTICS, &[])?;
        abi::decode_statistics(&r).ok_or(EIO)
    }
    fn registers(&self) -> nic::Result<Vec<u32>> {
        let r = self.ch.call(abi::ETH_OP_REGISTERS, &[])?;
        abi::Reader::new(&r).u32s(r.len() / 4).ok_or(EIO)
    }
    fn registers_len(&self) -> nic::Result<u32> {
        self.u32_op(abi::ETH_OP_REGISTERS_LEN)
    }
    fn registers_version(&self) -> u32 {
        self.u32_op(abi::ETH_OP_REGISTERS_VERSION).unwrap_or(1)
    }
    fn msglevel(&self) -> nic::Result<u32> {
        self.u32_op(abi::ETH_OP_MSGLEVEL)
    }
    fn set_msglevel(&self, v: u32) -> nic::Result<()> {
        self.set(abi::ETH_OP_SET_MSGLEVEL, abi::bytes_of(&abi::CU32 { v }))
    }
    fn priv_flags(&self) -> nic::Result<u32> {
        self.u32_op(abi::ETH_OP_PRIV_FLAGS)
    }
    fn set_priv_flags(&self, v: u32) -> nic::Result<()> {
        self.set(abi::ETH_OP_SET_PRIV_FLAGS, abi::bytes_of(&abi::CU32 { v }))
    }
    /// The names the module registered with (they never change).
    fn priv_flag_names(&self) -> &'static [&'static str] {
        self.priv_flag_names
    }
    fn coalesce_supported(&self) -> Option<u32> {
        let c = self
            .ch
            .get::<abi::CU32x2>(abi::ETH_OP_COALESCE_SUPPORTED, &[])
            .ok()?;
        (c.a != 0).then_some(c.b)
    }
    fn coalesce(&self) -> nic::Result<nic::Coalesce> {
        self.ch
            .get::<abi::CCoalesce>(abi::ETH_OP_COALESCE, &[])
            .map(|c| c.to_nic())
    }
    fn set_coalesce(&self, c: nic::Coalesce) -> nic::Result<()> {
        self.set(
            abi::ETH_OP_SET_COALESCE,
            abi::bytes_of(&abi::CCoalesce::from_nic(&c)),
        )
    }
    fn permanent_mac(&self) -> nic::Result<[u8; 6]> {
        self.ch
            .get::<abi::CMac>(abi::ETH_OP_PERMANENT_MAC, &[])
            .map(|c| c.mac)
    }
    fn phy_tunable(&self, id: u32) -> nic::Result<u32> {
        self.ch
            .get::<abi::CU32>(abi::ETH_OP_PHY_TUNABLE, abi::bytes_of(&abi::CU32 { v: id }))
            .map(|c| c.v)
    }
    fn set_phy_tunable(&self, id: u32, value: u32) -> nic::Result<()> {
        self.set(
            abi::ETH_OP_SET_PHY_TUNABLE,
            abi::bytes_of(&abi::CU32x2 { a: id, b: value }),
        )
    }
    fn module_info(&self) -> nic::Result<nic::ModuleInfo> {
        self.ch
            .get::<abi::CModuleInfo>(abi::ETH_OP_MODULE_INFO, &[])
            .map(|c| nic::ModuleInfo {
                kind: c.kind,
                eeprom_len: c.eeprom_len,
            })
    }
    fn module_eeprom(&self, offset: u32, len: u32) -> nic::Result<Vec<u8>> {
        self.ch.call(
            abi::ETH_OP_MODULE_EEPROM,
            abi::bytes_of(&abi::CU32x2 { a: offset, b: len }),
        )
    }
    fn set_phys_id(&self, state: nic::PhysIdState) -> nic::Result<u32> {
        let v = abi::phys_id_code(state);
        self.ch
            .get::<abi::CU32>(abi::ETH_OP_SET_PHYS_ID, abi::bytes_of(&abi::CU32 { v }))
            .map(|c| c.v)
    }
    fn supported_link_modes(&self) -> u32 {
        self.u32_op(abi::ETH_OP_SUPPORTED_LINK_MODES)
            .unwrap_or(0x3f)
    }
    fn bounds(&self) -> nic::SettingsBounds {
        match self.ch.get::<abi::CSettingsBounds>(abi::ETH_OP_BOUNDS, &[]) {
            Ok(c) => c.to_nic(),
            Err(_) => nic::SettingsBounds {
                link_modes: self.supported_link_modes(),
                ..nic::SettingsBounds::igc(4, false)
            },
        }
    }
    fn link_ksettings(&self) -> nic::Result<nic::LinkKsettings> {
        self.ch
            .get::<abi::CLinkKsettings>(abi::ETH_OP_LINK_KSETTINGS, &[])
            .map(|c| c.to_nic())
    }
    fn set_link_ksettings(&self, ks: &nic::LinkKsettingsSet) -> nic::Result<()> {
        self.set(
            abi::ETH_OP_SET_LINK_KSETTINGS,
            abi::bytes_of(&abi::CLinkKsettingsSet::from_nic(ks)),
        )
    }
    fn wol(&self) -> nic::Result<nic::WolInfo> {
        self.ch
            .get::<abi::CWolInfo>(abi::ETH_OP_WOL, &[])
            .map(|c| c.to_nic())
    }
    fn set_wol(&self, wol: nic::WolInfo) -> nic::Result<()> {
        self.set(
            abi::ETH_OP_SET_WOL,
            abi::bytes_of(&abi::CWolInfo::from_nic(&wol)),
        )
    }
    fn ringparam(&self) -> nic::Result<nic::RingParamInfo> {
        self.ch
            .get::<abi::CRingParamInfo>(abi::ETH_OP_RINGPARAM, &[])
            .map(|c| c.to_nic())
    }
    fn set_ringparam(&self, ring: nic::RingParam) -> nic::Result<()> {
        self.set(
            abi::ETH_OP_SET_RINGPARAM,
            abi::bytes_of(&abi::CRingParam::from_nic(&ring)),
        )
    }
    fn pauseparam(&self) -> nic::Result<nic::Pause> {
        self.ch
            .get::<abi::CPause>(abi::ETH_OP_PAUSEPARAM, &[])
            .map(|c| c.to_nic())
    }
    fn set_pauseparam(&self, pause: nic::Pause) -> nic::Result<()> {
        self.set(
            abi::ETH_OP_SET_PAUSEPARAM,
            abi::bytes_of(&abi::CPause::from_nic(&pause)),
        )
    }
    fn set_eee(&self, eee: nic::KeeeSet) -> nic::Result<()> {
        self.set(
            abi::ETH_OP_SET_EEE,
            abi::bytes_of(&abi::CKeeeSet::from_nic(&eee)),
        )
    }
    fn set_rxfh(&self, rxfh: &nic::RxfhSet<'_>) -> nic::Result<()> {
        self.set(abi::ETH_OP_SET_RXFH, &abi::encode_rxfh(rxfh))
    }
    fn eee_supported(&self) -> u32 {
        self.u32_op(abi::ETH_OP_EEE_SUPPORTED).unwrap_or_else(|_| {
            self.supported_link_modes() & (nic::LINK_100_FULL | nic::LINK_1000_FULL)
        })
    }
    fn check_eee(&self, current: bool, enabled: bool, tx_lpi: bool, timer: u32) -> nic::Result<()> {
        let c = abi::CCheckEee {
            timer,
            current: u8::from(current),
            enabled: u8::from(enabled),
            tx_lpi: u8::from(tx_lpi),
            _pad: 0,
        };
        self.set(abi::ETH_OP_CHECK_EEE, abi::bytes_of(&c))
    }
    fn restart_link(&self) -> nic::Result<()> {
        self.set(abi::ETH_OP_RESTART_LINK, &[])
    }
    fn clock_index(&self) -> i32 {
        self.u32_op(abi::ETH_OP_CLOCK_INDEX)
            .map_or(-1, |v| v as i32)
    }
    fn timestamp_info(&self) -> (u32, u32, u32) {
        match self.ch.get::<abi::CU32x3>(abi::ETH_OP_TIMESTAMP_INFO, &[]) {
            Ok(c) => (c.a, c.b, c.c),
            Err(_) => ((1 << 1) | (1 << 3) | (1 << 4), 1, 1),
        }
    }
    fn hwtstamp_get(&self) -> nic::Result<nic::HwTstampConfig> {
        self.ch
            .get::<abi::CHwTstampConfig>(abi::ETH_OP_HWTSTAMP_GET, &[])
            .map(|c| c.to_nic())
    }
    fn hwtstamp_set(&self, c: nic::HwTstampConfig) -> nic::Result<nic::HwTstampConfig> {
        self.ch
            .get::<abi::CHwTstampConfig>(
                abi::ETH_OP_HWTSTAMP_SET,
                abi::bytes_of(&abi::CHwTstampConfig::from_nic(&c)),
            )
            .map(|c| c.to_nic())
    }
    fn setup_tc_mqprio(&self, m: &mut nic::Mqprio) -> nic::Result<()> {
        let req = Box::new(abi::CMqprio::from_nic(m));
        let r = self
            .ch
            .call(abi::ETH_OP_SETUP_TC_MQPRIO, abi::bytes_of(&*req))?;
        let out: Box<abi::CMqprio> = Box::new(abi::read_pod(&r).ok_or(EIO)?);
        *m = out.to_nic();
        Ok(())
    }
    fn flow_rules(&self) -> nic::Result<Vec<nic::FlowRule>> {
        let r = self.ch.call(abi::ETH_OP_FLOW_RULES, &[])?;
        abi::decode_flow_rules(&r).ok_or(EIO)
    }
    fn rxnfc_caps(&self) -> nic::RxnfcCaps {
        self.ch
            .get::<abi::CRxnfcCaps>(abi::ETH_OP_RXNFC_CAPS, &[])
            .map_or(nic::RxnfcCaps::IGC, |c| c.to_nic())
    }
    fn flow_rule(&self, location: u16) -> nic::Result<nic::FlowRule> {
        let r = self.ch.call(
            abi::ETH_OP_FLOW_RULE,
            abi::bytes_of(&abi::CU32 {
                v: u32::from(location),
            }),
        )?;
        abi::read_pod::<abi::CFlowRule>(&r)
            .and_then(|c| c.to_nic())
            .ok_or(EIO)
    }
    fn insert_flow_rule(&self, rule: nic::FlowRule) -> nic::Result<()> {
        self.set(
            abi::ETH_OP_INSERT_FLOW_RULE,
            abi::bytes_of(&abi::CFlowRule::from_nic(&rule)),
        )
    }
    fn delete_flow_rule(&self, location: u16) -> nic::Result<()> {
        self.set(
            abi::ETH_OP_DELETE_FLOW_RULE,
            abi::bytes_of(&abi::CU32 {
                v: u32::from(location),
            }),
        )
    }
    fn fix_features(&self, features: u64) -> u64 {
        self.ch
            .get::<abi::CU64>(
                abi::ETH_OP_FIX_FEATURES,
                abi::bytes_of(&abi::CU64 { v: features }),
            )
            .map_or(features, |c| c.v)
    }
    fn set_features(&self, features: u64, changed: u64) -> nic::Result<()> {
        self.set(
            abi::ETH_OP_SET_FEATURES,
            abi::bytes_of(&abi::CU64x2 {
                a: features,
                b: changed,
            }),
        )
    }
    fn vlan_rx_add_vid(&self, proto: u16, vid: u16) -> nic::Result<()> {
        self.set(
            abi::ETH_OP_VLAN_RX_ADD_VID,
            abi::bytes_of(&abi::CU32x2 {
                a: u32::from(proto),
                b: u32::from(vid),
            }),
        )
    }
    fn vlan_rx_kill_vid(&self, proto: u16, vid: u16) -> nic::Result<()> {
        self.set(
            abi::ETH_OP_VLAN_RX_KILL_VID,
            abi::bytes_of(&abi::CU32x2 {
                a: u32::from(proto),
                b: u32::from(vid),
            }),
        )
    }
    /// A module that cannot answer is not present.
    fn device_present(&self) -> bool {
        self.u32_op(abi::ETH_OP_DEVICE_PRESENT)
            .is_ok_and(|v| v != 0)
    }
}

/// The `DeviceControl` a module interface carries: its configuration
/// callback (`narf_netif_set_config_callback`) and its ethtool ops.
#[derive(Debug)]
struct NicDeviceControl {
    config: Option<TcbArc<dyn narf_net::iface::DeviceControl>>,
    nic: Arc<ModuleNic>,
}

impl narf_net::iface::DeviceControl for NicDeviceControl {
    fn configure(&self, config: &narf_net::iface::DeviceConfig) -> Result<(), i32> {
        match &self.config {
            Some(c) => c.configure(config),
            None => Err(95),
        }
    }
    fn nic(&self) -> Option<&dyn nic::NicControl> {
        Some(&*self.nic)
    }
}

/// One module interface's control state.
struct IfaceCtl {
    owner: u64,
    dev: u64,
    ifindex: u32,
    config: Option<TcbArc<dyn narf_net::iface::DeviceControl>>,
    nic: Option<Arc<ModuleNic>>,
}

static IFACE_CTL: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<IfaceCtl>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// Install the interface's `DeviceControl` from its two halves.
fn publish(
    name: &str,
    config: Option<TcbArc<dyn narf_net::iface::DeviceControl>>,
    nic: Option<Arc<ModuleNic>>,
) -> bool {
    let ops: TcbArc<dyn narf_net::iface::DeviceControl> = match (config, nic) {
        (config, Some(nic)) => TcbArc::new(NicDeviceControl { config, nic }),
        (Some(config), None) => config,
        (None, None) => return true,
    };
    narf_net::iface::set_device_control(name, ops)
}

/// `kabi_net::set_config_callback`'s install: the configuration half, kept
/// beside an ethtool half registered before or after it.
pub(crate) fn install_config(
    owner: u64,
    dev: u64,
    ifindex: u32,
    name: &str,
    config: TcbArc<dyn narf_net::iface::DeviceControl>,
) -> bool {
    let nic = {
        let mut g = IFACE_CTL.lock();
        match g
            .iter_mut()
            .find(|c| c.owner == owner && c.dev == dev && c.ifindex == ifindex)
        {
            Some(c) => {
                c.config = Some(config.clone());
                c.nic.clone()
            }
            None => {
                g.push(IfaceCtl {
                    owner,
                    dev,
                    ifindex,
                    config: Some(config.clone()),
                    nic: None,
                });
                None
            }
        }
    };
    publish(name, Some(config), nic)
}

/// `narf_netif_set_ethtool_callback`: the interface's `ethtool_ops` (and the
/// ndo hooks NARF routes through `NicControl`) become `callback`'s ops;
/// `priv_names` are its `ETH_SS_PRIV_FLAGS` strings ([`abi::encode_names`]).
pub(crate) fn set_ethtool_callback(
    owner: u64,
    dev: u64,
    ifindex: u32,
    version: u32,
    callback: abi::CtlFn,
    cookie: u64,
    priv_names: &[u8],
) -> i32 {
    if version != abi::CTL_ABI_VERSION {
        return abi::EPROTO;
    }
    let name = match crate::kabi_net::netif_name(owner, dev, ifindex) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let names: narf_lib::tcb_arena::TcbVec<&'static str> = abi::decode_names(priv_names)
        .iter()
        .map(|n| intern(n))
        .collect();
    let nic = Arc::new(ModuleNic {
        ch: OpChannel::new(owner, dev, callback, cookie),
        priv_flag_names: crate::leak_tcb_slice(names),
    });
    let config = {
        let mut g = IFACE_CTL.lock();
        match g
            .iter_mut()
            .find(|c| c.owner == owner && c.dev == dev && c.ifindex == ifindex)
        {
            Some(c) => {
                if let Some(old) = c.nic.replace(nic.clone()) {
                    old.ch.retire();
                }
                c.config.clone()
            }
            None => {
                g.push(IfaceCtl {
                    owner,
                    dev,
                    ifindex,
                    config: None,
                    nic: Some(nic.clone()),
                });
                None
            }
        }
    };
    if publish(&name, config, Some(nic)) {
        0
    } else {
        ENODEV
    }
}

/// `narf_netif_set_driver_info`: `info` is `driver\0version\0bus_info`
/// (an empty version is none), what `ETHTOOL_GDRVINFO` reports.
pub(crate) fn set_driver_info(owner: u64, dev: u64, ifindex: u32, info: &[u8]) -> i32 {
    let name = match crate::kabi_net::netif_name(owner, dev, ifindex) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let mut parts = info.split(|&c| c == 0);
    let mut field = || core::str::from_utf8(parts.next().unwrap_or(&[])).ok();
    let (Some(driver), Some(version), Some(bus_info)) = (field(), field(), field()) else {
        return EINVAL;
    };
    if driver.is_empty() {
        return EINVAL;
    }
    let version = (!version.is_empty()).then(|| intern(version));
    narf_net::iface::set_driver_info(&name, intern(driver), version, String::from(bus_info));
    0
}

/// `narf_netif_set_fw_version`: `ETHTOOL_GDRVINFO`'s `fw_version`.
pub(crate) fn set_fw_version(owner: u64, dev: u64, ifindex: u32, fw: &[u8]) -> i32 {
    let name = match crate::kabi_net::netif_name(owner, dev, ifindex) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let Ok(fw) = core::str::from_utf8(fw) else {
        return EINVAL;
    };
    narf_net::iface::set_driver_fw_version(&name, String::from(fw));
    0
}

// ── hwmon ───────────────────────────────────────────────────────────

/// A module's hwmon device (`hwmon_device_register_with_info` with the
/// module's `hwmon_ops`). Its channels and their visibility are fixed at
/// registration, as Linux creates a hwmon device's attributes once
/// (`hwmon_genattrs` runs `is_visible` at register time); the readings
/// are calls of the module's callback.
#[derive(Debug)]
struct ModuleHwmon {
    name: narf_lib::tcb_arena::TcbString,
    labels: narf_lib::tcb_arena::TcbVec<(&'static str, bool)>,
    ch: OpChannel,
}

impl ModuleHwmon {
    fn read(&self, op: u32, label: &str) -> Option<i32> {
        self.ch
            .get::<abi::CI32Opt>(op, label.as_bytes())
            .ok()?
            .to_opt()
    }
}

impl narf_drivers_hwmon::HwmonDevice for ModuleHwmon {
    fn name(&self) -> &str {
        &self.name
    }
    fn read_temp(&self, label: &str) -> Option<i32> {
        self.read(abi::HWMON_OP_READ_TEMP, label)
    }
    fn read_fan(&self, label: &str) -> Option<u32> {
        self.read(abi::HWMON_OP_READ_FAN, label).map(|v| v as u32)
    }
    fn read_voltage(&self, label: &str) -> Option<i32> {
        self.read(abi::HWMON_OP_READ_VOLTAGE, label)
    }
    fn set_fan(&self, label: &str, level: u8) -> bool {
        let mut w = abi::Writer::new();
        w.pod(&abi::CU32 {
            v: u32::from(level),
        })
        .bytes(label.as_bytes());
        self.ch
            .get::<abi::CU32>(abi::HWMON_OP_SET_FAN, &w.buf)
            .is_ok_and(|c| c.v != 0)
    }
    fn temp_label_visible(&self, label: &str) -> bool {
        self.labels.iter().any(|(l, v)| *l == label && *v)
    }
    fn list_labels(&self) -> Vec<&str> {
        self.labels.iter().map(|(l, _)| *l).collect()
    }
}

struct HwmonReg {
    owner: u64,
    dev: u64,
    id: narf_drivers_hwmon::registry::HwmonId,
    device: Arc<ModuleHwmon>,
}

static HWMON: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<HwmonReg>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// `narf_hwmon_register`: `hwmon_device_register_with_info(dev, name, ..)`
/// with the module's ops and channels ([`abi::decode_hwmon_info`]); the
/// hwmon id (`hwmon<N>`).
pub(crate) fn hwmon_register(
    owner: u64,
    dev: u64,
    info: &[u8],
    version: u32,
    callback: abi::CtlFn,
    cookie: u64,
) -> Result<u32, i32> {
    if version != abi::CTL_ABI_VERSION {
        return Err(abi::EPROTO);
    }
    let info = abi::decode_hwmon_info(info).ok_or(EINVAL)?;
    if info.name.is_empty() {
        return Err(EINVAL);
    }
    if !narf_bus::driver_match::module_device_live(owner, dev) {
        return Err(ENODEV);
    }
    let device = narf_lib::sync::shared_arc(ModuleHwmon {
        name: narf_lib::tcb_arena::TcbString::copy_from_str(&info.name),
        labels: info.labels.iter().map(|(l, v)| (intern(l), *v)).collect(),
        ch: OpChannel::new(owner, dev, callback, cookie),
    });
    let id = narf_drivers_hwmon::registry::hwmon_device_register_with_info(
        narf_drivers_hwmon::registry::RegisteredSensor {
            name: intern(&info.name),
            description: intern(&info.description),
            bus_loc: "",
        },
        device.clone(),
    );
    HWMON.lock().push(HwmonReg {
        owner,
        dev,
        id,
        device,
    });
    Ok(id.0)
}

/// `narf_hwmon_unregister` (`hwmon_device_unregister`).
pub(crate) fn hwmon_unregister(owner: u64, dev: u64, id: u32) -> i32 {
    let reg = {
        let mut g = HWMON.lock();
        let Some(i) = g
            .iter()
            .position(|r| r.owner == owner && r.dev == dev && r.id.0 == id)
        else {
            return ENOENT;
        };
        g.swap_remove(i)
    };
    reg.device.ch.retire();
    narf_drivers_hwmon::registry::unregister_device(reg.id);
    0
}

// ── PCI shutdown ────────────────────────────────────────────────────

/// `narf_pci_register_shutdown`'s callback: `state` is
/// [`SHUTDOWN_RESTART`] or [`SHUTDOWN_POWER_OFF`] (Linux `system_state`).
pub type ModuleShutdownFn = extern "C" fn(cookie: u64, state: u32) -> i32;

pub const SHUTDOWN_RESTART: u32 = 0;
pub const SHUTDOWN_POWER_OFF: u32 = 1;

struct ShutdownReg {
    owner: u64,
    dev: u64,
    callback: ModuleShutdownFn,
    cookie: u64,
}

static SHUTDOWN: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<ShutdownReg>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// `pci_driver.shutdown` for the module's function (`narf_bus`'s
/// `device_shutdown` walk runs it in reverse probe order).
pub(crate) fn pci_register_shutdown(
    owner: u64,
    dev: u64,
    callback: ModuleShutdownFn,
    cookie: u64,
) -> i32 {
    if !narf_bus::driver_match::module_device_live(owner, dev) {
        return ENODEV;
    }
    let mut g = SHUTDOWN.lock();
    g.retain(|r| !(r.owner == owner && r.dev == dev));
    g.push(ShutdownReg {
        owner,
        dev,
        callback,
        cookie,
    });
    0
}

/// The bus's module shutdown hook (`set_module_shutdown_hook`): `true`
/// when the module had a shutdown callback for the function.
pub(crate) fn module_shutdown(owner: u64, token: u64, state: narf_bus::SystemState) -> bool {
    let Some((callback, cookie)) = SHUTDOWN
        .lock()
        .iter()
        .find(|r| r.owner == owner && r.dev == token)
        .map(|r| (r.callback, r.cookie))
    else {
        return false;
    };
    let state = match state {
        narf_bus::SystemState::Restart => SHUTDOWN_RESTART,
        narf_bus::SystemState::PowerOff => SHUTDOWN_POWER_OFF,
    };
    let _ = crate::call_in_module_context(owner, || callback(cookie, state));
    true
}

// ── PCI remove ──────────────────────────────────────────────────────

/// `narf_pci_register_remove`'s callback (`pci_driver.remove`).
pub type ModuleRemoveFn = extern "C" fn(cookie: u64) -> i32;

struct RemoveReg {
    owner: u64,
    dev: u64,
    callback: ModuleRemoveFn,
    cookie: u64,
}

static REMOVE: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<RemoveReg>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// `pci_driver.remove` for the module's function: Linux `pci_device_remove`
/// runs it when the function is unbound while the module stays (hot
/// removal, `narf_bus::driver_match::detach`). A second call replaces it.
pub(crate) fn pci_register_remove(
    owner: u64,
    dev: u64,
    callback: ModuleRemoveFn,
    cookie: u64,
) -> i32 {
    if !narf_bus::driver_match::module_device_live(owner, dev) {
        return ENODEV;
    }
    let mut g = REMOVE.lock();
    g.retain(|r| !(r.owner == owner && r.dev == dev));
    g.push(RemoveReg {
        owner,
        dev,
        callback,
        cookie,
    });
    0
}

/// The bus's module remove hook (`set_module_remove_hook`): the module's
/// remove callback for the function, run once (the registration is taken,
/// as a device is removed once); `true` when there was one.
pub(crate) fn module_remove(owner: u64, token: u64) -> bool {
    let reg = {
        let mut g = REMOVE.lock();
        g.iter()
            .position(|r| r.owner == owner && r.dev == token)
            .map(|i| g.swap_remove(i))
    };
    let Some(r) = reg else {
        return false;
    };
    let _ = crate::call_in_module_context(owner, || (r.callback)(r.cookie));
    true
}

// ── Devicetree node ─────────────────────────────────────────────────

/// `narf_pci_of_node_props`: the properties of the function's Devicetree
/// node (`pdev->dev.of_node`, found as Linux's `pci_set_of_node` does), as
/// records: [`abi::CU32x2`] (name length, value length), the name, the
/// value. `-ENODEV` without a Devicetree or a node.
pub(crate) fn pci_of_node_props(owner: u64, dev: u64) -> Result<Vec<u8>, i32> {
    const MAX_DTB_SIZE: usize = 2 * 1024 * 1024;
    let (device, _) = narf_bus::driver_match::module_pci_device(owner, dev).ok_or(ENODEV)?;
    let narf_bus::BusKind::Pcie { addr, .. } = device.kind else {
        return Err(ENODEV);
    };
    let devfns = narf_bus::pci::devfn_path(&device).ok_or(ENODEV)?;
    let phys = narf_bus::boot_dtb().ok_or(ENODEV)?;
    // SAFETY: the boot path reserved the firmware DTB in RAM covered by the
    // kernel direct map; `discover` validates the header and bounds every
    // slice by the blob's own `totalsize` (capped here).
    let blob =
        unsafe { narf_firmware_fdt::discover(phys.raw() as usize, MAX_DTB_SIZE) }.ok_or(ENODEV)?;
    let mut w = abi::Writer::new();
    let found = narf_firmware_fdt::for_pci_function(blob, addr.segment, &devfns, |_, props, _| {
        for (name, value) in props {
            w.pod(&abi::CU32x2 {
                a: name.len() as u32,
                b: value.len() as u32,
            })
            .bytes(name.as_bytes())
            .bytes(value);
        }
    });
    if found {
        Ok(w.finish())
    } else {
        Err(ENODEV)
    }
}

/// `of_get_mac_address_nvmem` for the function's Devicetree node: the
/// node's `mac-address` NVMEM cell (`narf_bus::of_net`). `-ENODEV` without
/// a Devicetree or node, else that function's negative errno.
pub(crate) fn pci_of_mac_nvmem(owner: u64, dev: u64) -> Result<[u8; 6], i32> {
    const MAX_DTB_SIZE: usize = 2 * 1024 * 1024;
    let (device, _) = narf_bus::driver_match::module_pci_device(owner, dev).ok_or(ENODEV)?;
    let narf_bus::BusKind::Pcie { addr, .. } = device.kind else {
        return Err(ENODEV);
    };
    let devfns = narf_bus::pci::devfn_path(&device).ok_or(ENODEV)?;
    let phys = narf_bus::boot_dtb().ok_or(ENODEV)?;
    // SAFETY: as in `pci_of_node_props`.
    let blob =
        unsafe { narf_firmware_fdt::discover(phys.raw() as usize, MAX_DTB_SIZE) }.ok_or(ENODEV)?;
    let mut out = Err(ENODEV);
    narf_firmware_fdt::for_pci_function(blob, addr.segment, &devfns, |_, props, _| {
        out = narf_bus::of_net::of_get_mac_address_nvmem(blob, props).map_err(|e| -e);
    });
    out
}

// ── legacy INTx ─────────────────────────────────────────────────────

/// `narf_pci_intx_route`'s flags.
pub const INTX_LEVEL: u32 = 1 << 0;
pub const INTX_ACTIVE_LOW: u32 = 1 << 1;
/// The line is a GIC SPI (aarch64), else an IOAPIC GSI.
pub const INTX_GIC: u32 = 1 << 2;

/// `PCI_INTERRUPT_PIN` of the module's function (0 = none, 1..=4 INTA..D).
pub(crate) fn intx_pin(owner: u64, dev: u64) -> Result<u8, i32> {
    let (device, cap) = narf_bus::driver_match::module_pci_device(owner, dev).ok_or(ENODEV)?;
    narf_bus::pci::read_intx_pin(&cap, &device).map_err(|_| ENODEV)
}

/// The function's routed INTx (`pdev->irq`): the GSI through the `_PRT`
/// (x86_64, `acpi_pci_irq_lookup`) or the GIC SPI through the host
/// bridge's `interrupt-map` (aarch64, `of_irq_parse_and_map_pci`), with
/// [`INTX_LEVEL`] / [`INTX_ACTIVE_LOW`] / [`INTX_GIC`]. `-ENOENT` without
/// a pin, `-ENXIO` without a route.
#[cfg(target_arch = "x86_64")]
pub(crate) fn intx_route(owner: u64, dev: u64) -> Result<(u32, u32), i32> {
    let (device, cap) = narf_bus::driver_match::module_pci_device(owner, dev).ok_or(ENODEV)?;
    let pin = narf_bus::pci::read_intx_pin(&cap, &device).map_err(|_| ENODEV)?;
    if pin == 0 || pin > 4 {
        return Err(ENOENT);
    }
    let irq = narf_power::pci_acpi::acpi_pci_irq_lookup(&cap, device, pin).ok_or(ENXIO)?;
    let flags = (u32::from(irq.level) * INTX_LEVEL) | (u32::from(irq.active_low) * INTX_ACTIVE_LOW);
    Ok((irq.gsi, flags))
}

#[cfg(target_arch = "aarch64")]
pub(crate) fn intx_route(owner: u64, dev: u64) -> Result<(u32, u32), i32> {
    const MAX_DTB_SIZE: usize = 2 * 1024 * 1024;
    let (device, cap) = narf_bus::driver_match::module_pci_device(owner, dev).ok_or(ENODEV)?;
    let mut pin = narf_bus::pci::read_intx_pin(&cap, &device).map_err(|_| ENODEV)?;
    if pin == 0 || pin > 4 {
        return Err(ENOENT);
    }
    // `pci_swizzle_interrupt_pin` at every bridge up to the root bus.
    let mut d = device;
    while let Some(bridge) = narf_bus::pci::upstream_bridge(&d) {
        let narf_bus::BusKind::Pcie { addr, .. } = d.kind else {
            return Err(ENXIO);
        };
        pin = ((pin - 1 + addr.device) % 4) + 1;
        d = bridge;
    }
    let narf_bus::BusKind::Pcie { addr, .. } = d.kind else {
        return Err(ENXIO);
    };
    let phys = narf_bus::boot_dtb().ok_or(ENXIO)?;
    // SAFETY: as in `pci_of_node_props`.
    let blob =
        unsafe { narf_firmware_fdt::discover(phys.raw() as usize, MAX_DTB_SIZE) }.ok_or(ENXIO)?;
    let devfn = (addr.device << 3) | addr.function;
    let irq =
        narf_interrupts::of_irq::pci_intx(blob, addr.segment, addr.bus, devfn, pin).ok_or(ENXIO)?;
    if !narf_interrupts::of_irq::is_gic(blob, irq.controller) {
        return Err(ENXIO);
    }
    let (intid, level) = narf_interrupts::of_irq::gic_spi(&irq).ok_or(ENXIO)?;
    Ok((intid, INTX_GIC | (u32::from(level) * INTX_LEVEL)))
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub(crate) fn intx_route(_owner: u64, _dev: u64) -> Result<(u32, u32), i32> {
    Err(ENXIO)
}

struct IntxReg {
    owner: u64,
    dev: u64,
    id: u64,
    line: narf_interrupts::oneshot::Line,
}

static INTX: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<IntxReg>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());
static INTX_IDS: AtomicU64 = AtomicU64::new(1);

fn intx_live(id: u64) -> bool {
    INTX.lock().iter().any(|r| r.id == id)
}

/// `request_threaded_irq(pdev->irq, NULL, handler, IRQF_ONESHOT)`: bind the
/// function's routed INTx as a masked oneshot line (its hard half masks the
/// line; [`intx_unmask`] re-enables it once the handler cleared the
/// source) and run `callback(cookie)` in task context after each delivery,
/// as a claimed MSI-X vector's `narf_irq_set_handler` callback runs. The
/// kernel vector. `-EBUSY` when the line is shared or already bound.
pub(crate) fn intx_bind(
    owner: u64,
    dev: u64,
    callback: narf_bus::ModuleCallbackFn,
    cookie: u64,
) -> Result<u16, i32> {
    if INTX.lock().iter().any(|r| r.owner == owner && r.dev == dev) {
        return Err(EBUSY);
    }
    let (line_no, flags) = intx_route(owner, dev)?;
    if flags & INTX_LEVEL == 0 {
        // A oneshot line is level-triggered: an edge is dropped while masked.
        return Err(ENXIO);
    }
    // The task below waits for the vector's fire count, so there is nothing
    // to notify and no domain for the hard half to reach.
    let notify: Arc<dyn Fn() + Send + Sync> = Arc::new(|| {});
    let domain = narf_lib::id::DomainId::FRAME;
    // SAFETY: the interrupt controllers are initialised before any module
    // loads, and the module exclusively owns the function whose INTx routes
    // to `line_no` (its live device context, checked by `intx_route`).
    let line = unsafe {
        if flags & INTX_GIC != 0 {
            narf_interrupts::oneshot::Line::bind_spi_trigger(
                line_no,
                true,
                "module-intx",
                domain,
                notify,
            )
        } else {
            narf_interrupts::oneshot::Line::bind_exclusive_polarity(
                line_no,
                flags & INTX_ACTIVE_LOW != 0,
                "module-intx",
                domain,
                notify,
            )
        }
    }
    .map_err(|e| match e {
        narf_interrupts::oneshot::Error::Shared => EBUSY,
        _ => ENXIO,
    })?;
    let vector = line.vector();
    let id = INTX_IDS.fetch_add(1, Ordering::Relaxed);
    INTX.lock().push(IntxReg {
        owner,
        dev,
        id,
        line,
    });
    let turn = narf_bus::driver_match::module_upcall_turn(owner);
    // The line is still masked, so no delivery is behind this.
    let mut observed = narf_interrupts::fire_count(vector);
    let task = async move {
        loop {
            if !intx_live(id) {
                return;
            }
            if narf_interrupts::fire_count(vector) != observed {
                let upcall = turn.lock().await;
                // Released while this waited for its turn.
                if !intx_live(id) {
                    return;
                }
                observed = narf_interrupts::fire_count(vector);
                let rc = crate::call_in_module_context(owner, || callback(cookie));
                drop(upcall);
                if rc != 0 {
                    return;
                }
                continue;
            }
            // As `module_irq_set_handler`: the timeout bounds teardown
            // latency; an IRQ racing the sample is seen by the next one.
            let _ = narf_interrupts::wait_for_irq_until(vector, narf_time::Deadline::after_ms(10))
                .await;
        }
    };
    // As that callback, not before the initcalls are done.
    narf_scheduler::run_after_initcalls(move || {
        narf_interrupts::irq_thread::spawn_irq_thread(vector, task);
    });
    Ok(u16::from(vector))
}

/// Re-enable the masked line after the handler ran.
pub(crate) fn intx_unmask(owner: u64, dev: u64) -> i32 {
    match INTX
        .lock()
        .iter()
        .find(|r| r.owner == owner && r.dev == dev)
    {
        Some(r) => {
            r.line.unmask();
            0
        }
        None => ENOENT,
    }
}

/// `irq_set_irq_wake(pdev->irq, on)` (`enable_irq_wake` /
/// `disable_irq_wake`) for the bound INTx line (`oneshot::Line::set_wake`,
/// one wake user per line): an armed line stays unmasked across the
/// system-PM owner's suspend window, and its delivery there is a system
/// wakeup. `-ENOENT` without a bound line, `-ENXIO` when the interrupt
/// controller cannot route a wake (no `irq_set_wake`), `-EINVAL` for a
/// vector that is no wake source.
pub(crate) fn intx_set_wake(owner: u64, dev: u64, on: bool) -> i32 {
    let g = INTX.lock();
    let Some(r) = g.iter().find(|r| r.owner == owner && r.dev == dev) else {
        return ENOENT;
    };
    match r.line.set_wake(on) {
        Ok(()) => 0,
        Err(narf_interrupts::wake::WakeError::Unsupported) => ENXIO,
        Err(_) => EINVAL,
    }
}

/// `free_irq` + `pci_free_irq_vectors` for the INTx line: masked, handler
/// removed, vector freed (`Line`'s drop).
pub(crate) fn intx_release(owner: u64, dev: u64) -> i32 {
    let reg = {
        let mut g = INTX.lock();
        let Some(i) = g.iter().position(|r| r.owner == owner && r.dev == dev) else {
            return ENOENT;
        };
        g.swap_remove(i)
    };
    drop(reg);
    0
}

// ── retirement ──────────────────────────────────────────────────────

/// A retired device context: its ethtool ops, hwmon devices, shutdown
/// callback and INTx line go with it.
pub(crate) fn retire_token(owner: u64, token: u64) {
    let ifaces: Vec<IfaceCtl> = {
        let mut g = IFACE_CTL.lock();
        let mut out = Vec::new();
        let mut i = 0;
        while i < g.len() {
            if g[i].owner == owner && g[i].dev == token {
                out.push(g.swap_remove(i));
            } else {
                i += 1;
            }
        }
        out
    };
    for c in ifaces {
        if let Some(n) = c.nic {
            n.ch.retire();
        }
    }
    let hwmon: Vec<HwmonReg> = {
        let mut g = HWMON.lock();
        let mut out = Vec::new();
        let mut i = 0;
        while i < g.len() {
            if g[i].owner == owner && g[i].dev == token {
                out.push(g.swap_remove(i));
            } else {
                i += 1;
            }
        }
        out
    };
    for r in hwmon {
        r.device.ch.retire();
        narf_drivers_hwmon::registry::unregister_device(r.id);
    }
    SHUTDOWN
        .lock()
        .retain(|r| !(r.owner == owner && r.dev == token));
    REMOVE
        .lock()
        .retain(|r| !(r.owner == owner && r.dev == token));
    let _ = intx_release(owner, token);
}

// ── In-kernel smokes ────────────────────────────────────────────────

use narf_kernel_test::{kernel_test_in, TestResult};

/// A fixture callback's reply (the op channel's protocol).
pub(crate) fn test_reply(bytes: &[u8], out: *mut u8, cap: usize, out_len: *mut usize) -> i32 {
    // SAFETY: the kernel passes a writable length and `cap` writable bytes.
    unsafe {
        out_len.write(bytes.len());
        if bytes.len() > cap {
            return abi::ENOBUFS;
        }
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len());
    }
    0
}

/// The records round-trip: settings with key and table, 125-bit link-mode
/// masks across all four words, an IPv6 flow rule, statistics, an RSS set,
/// hwmon and PHC descriptions.
fn smoke_kabi_ctl_records_round_trip() -> TestResult {
    let settings = nic::Settings {
        rx_entries: 2048,
        tx_entries: 1024,
        channels: 4,
        coalesce_us: 256,
        rss: rss::RssConfig {
            key: (0..40).collect(),
            indirection: (0..64).map(|i| (i % 4) as u8).collect(),
        },
        link: nic::LinkSettings {
            advertised: nic::LINK_10000_FULL | nic::LINK_5000_FULL,
            autoneg: true,
            speed_mbps: 10000,
            full_duplex: true,
        },
        pause: nic::Pause {
            autoneg: false,
            rx: true,
            tx: false,
        },
        eee: true,
        wake: 0x20,
    };
    let ks = nic::LinkKsettings {
        supported: (1 << 124) | (1 << 48) | (1 << 47) | (1 << 12) | 1,
        advertising: 1 << 100,
        lp_advertising: 1 << 64,
        port: nic::PORT_FIBRE,
        autoneg: true,
        speed_mbps: Some(5000),
        full_duplex: None,
        lanes: 2,
    };
    // A netlink LINKMODES_SET request: masks in all four words and its
    // `ksettings->lanes`.
    let ks_set = nic::LinkKsettingsSet {
        speed: 50000,
        duplex: nic::DUPLEX_FULL,
        autoneg: nic::AUTONEG_ENABLE,
        supported: 1 << 100,
        advertising: (1 << 100) | 1,
        lp_advertising: 1 << 64,
        lanes: 4,
        ..Default::default()
    };
    let ip6 = nic::Ip6Header {
        src: [0xfe; 16],
        dst: [1; 16],
        src_port: 319,
        dst_port: 320,
        l4_4_bytes: [1, 2, 3, 4],
        tclass: 7,
        l4_proto: 17,
    };
    let rule = nic::FlowRule {
        location: 9,
        queue: 3,
        vlan_tci: Some(0x2064),
        user_data: Some([9; 8]),
        spec: Some(nic::FlowSpec {
            flow_type: nic::UDP_V6_FLOW | nic::FLOW_EXT,
            value: nic::FlowHeader::Ip6(ip6),
            mask: nic::FlowHeader::Ip6(nic::Ip6Header::default()),
            ext: nic::FlowExtFields {
                vlan_tci: 0x2064,
                ..Default::default()
            },
            ext_mask: nic::FlowExtFields::default(),
        }),
        drop: true,
        ..Default::default()
    };
    let stats = alloc::vec![
        nic::Statistic {
            name: String::from("InPackets"),
            value: u64::MAX,
        },
        nic::Statistic {
            name: String::from("Queue[3] OutErrors"),
            value: 7,
        },
    ];
    let indir = [1u32, 0, 3, 2];
    let key = [0x6d; 40];
    let rxfh = abi::decode_rxfh(&abi::encode_rxfh(&nic::RxfhSet {
        indir: Some(&indir),
        key: Some(&key),
        hfunc: nic::ETH_RSS_HASH_TOP,
        input_xfrm: nic::RXH_XFRM_NO_CHANGE,
    }));
    let hw = abi::decode_hwmon_info(&abi::encode_hwmon_info(
        "eth9",
        "AQC113",
        &[("PHY Temperature", true), ("MAC Temperature", false)],
    ));
    let checks = [
        abi::decode_settings(&abi::encode_settings(&settings)).as_ref() == Some(&settings),
        abi::CLinkKsettings::from_nic(&ks).to_nic() == ks,
        abi::CLinkKsettingsSet::from_nic(&ks_set).to_nic() == ks_set,
        abi::CFlowRule::from_nic(&rule).to_nic().as_ref() == Some(&rule),
        abi::decode_flow_rules(&abi::encode_flow_rules(&[
            rule.clone(),
            nic::FlowRule::default(),
        ]))
        .is_some_and(|r| r.len() == 2 && r[0] == rule),
        abi::decode_statistics(&abi::encode_statistics(&stats)).as_ref() == Some(&stats),
        rxfh.as_ref().is_some_and(|o| {
            o.0.as_deref() == Some(&indir[..]) && o.1.as_deref() == Some(&key[..]) && o.2 == 1
        }),
        hw.is_some_and(|h| {
            h.name == "eth9"
                && h.labels.len() == 2
                && h.labels[0] == (String::from("PHY Temperature"), true)
                && !h.labels[1].1
        }),
        abi::mask_from_words(abi::mask_words(u128::MAX)) == u128::MAX,
        abi::decode_names(&abi::encode_names(["a", "bb"].into_iter())) == ["a", "bb"],
        // A short record is refused, not read past.
        abi::decode_settings(&[0u8; 8]).is_none(),
        abi::read_pod::<abi::CFlowRule>(&[0u8; 100]).is_none(),
    ];
    if let Some(i) = checks.iter().position(|ok| !ok) {
        narf_console::write_str(&alloc::format!("kabi-ctl: record check {i} failed\n"));
        return TestResult::Fail("control-plane record did not round-trip");
    }
    TestResult::Pass
}
kernel_test_in!("modules/kabi", smoke_kabi_ctl_records_round_trip);

static ETH_MSGLEVEL: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// A module's ethtool callback, as a driver's dispatcher answers.
extern "C" fn fixture_ethtool(
    cookie: u64,
    op: u32,
    req: *const u8,
    req_len: usize,
    out: *mut u8,
    cap: usize,
    out_len: *mut usize,
) -> i32 {
    if cookie != 0x51 {
        return -19;
    }
    // SAFETY: the kernel lends `req_len` bytes.
    let req = unsafe { arg_bytes(req, req_len) }.unwrap_or(&[]);
    let r = match op {
        abi::ETH_OP_PERMANENT_MAC => abi::bytes_of(&abi::CMac {
            mac: [2, 0, 0, 0, 0x51, 1],
            _pad: [0; 2],
        })
        .to_vec(),
        abi::ETH_OP_STATISTICS => {
            // Past the first 512-byte reply buffer: the kernel retries.
            let stats: Vec<nic::Statistic> = (0..40)
                .map(|i| nic::Statistic {
                    name: alloc::format!("Queue[{i}] InJumboPackets"),
                    value: i,
                })
                .collect();
            abi::encode_statistics(&stats)
        }
        abi::ETH_OP_SET_MSGLEVEL => match abi::read_pod::<abi::CU32>(req) {
            Some(c) if c.v == 7 => return -22,
            Some(c) => {
                ETH_MSGLEVEL.store(c.v, Ordering::SeqCst);
                Vec::new()
            }
            None => return -22,
        },
        abi::ETH_OP_MSGLEVEL => abi::bytes_of(&abi::CU32 {
            v: ETH_MSGLEVEL.load(Ordering::SeqCst),
        })
        .to_vec(),
        abi::ETH_OP_LINK_KSETTINGS => {
            abi::bytes_of(&abi::CLinkKsettings::from_nic(&nic::LinkKsettings {
                supported: (1 << 48) | (1 << 47),
                advertising: 1 << 48,
                ..Default::default()
            }))
            .to_vec()
        }
        _ => return abi::EOPNOTSUPP,
    };
    test_reply(&r, out, cap, out_len)
}

/// `narf_netif_set_ethtool_callback`: the interface's `nic()` answers
/// through the module's callback (a reply past the first buffer included,
/// errors as positive errnos), keeps working beside a configuration
/// callback installed after it, and stops at device teardown.
fn smoke_kabi_ctl_ethtool_channel() -> TestResult {
    const OWNER: u64 = crate::symbols::KERNEL_MODULE_ID.0;
    const TOKEN: u64 = 0xffff_ff51;
    extern "C" fn config(_: u64, _: *const u8, _: u32, _: u32, _: *const u8, _: usize) -> i32 {
        0
    }
    let Some((name, ifindex)) = narf_bus::driver_match::__install_module_netif_for_test(
        OWNER,
        TOKEN,
        [2, 0, 0, 0, 0x51, 1],
    ) else {
        return TestResult::Fail("netif fixture unavailable");
    };
    let names = abi::encode_names(["a", "bb"].into_iter());
    let first = [
        set_ethtool_callback(
            OWNER,
            TOKEN,
            ifindex,
            abi::CTL_ABI_VERSION + 1,
            fixture_ethtool,
            0x51,
            &names,
        ) == abi::EPROTO,
        set_ethtool_callback(
            OWNER + 1,
            TOKEN,
            ifindex,
            abi::CTL_ABI_VERSION,
            fixture_ethtool,
            0x51,
            &names,
        ) == ENODEV,
        set_ethtool_callback(
            OWNER,
            TOKEN,
            ifindex,
            abi::CTL_ABI_VERSION,
            fixture_ethtool,
            0x51,
            &names,
        ) == 0,
    ];
    let ops = narf_net::iface::device_control(&name);
    let checks = match ops.as_ref().and_then(|o| o.nic()) {
        None => alloc::vec![false],
        Some(n) => alloc::vec![
            n.permanent_mac() == Ok([2, 0, 0, 0, 0x51, 1]),
            n.statistics().is_ok_and(|s| s.len() == 40
                && s[39].name == "Queue[39] InJumboPackets"
                && s[39].value == 39),
            n.set_msglevel(7) == Err(22),
            n.set_msglevel(3) == Ok(()),
            n.msglevel() == Ok(3),
            n.link_ksettings()
                .is_ok_and(|k| k.supported == (1 << 48) | (1 << 47)),
            n.priv_flag_names() == ["a", "bb"],
            n.coalesce() == Err(95),
            // An op the module does not carry runs the trait's default.
            n.channels() == Err(95),
        ],
    };
    // A configuration callback installed afterwards keeps the ethtool ops.
    let after_config = crate::kabi_net::set_config_callback(OWNER, TOKEN, ifindex, config, 1) == 0
        && narf_net::iface::device_control(&name)
            .and_then(|o| o.nic().map(|n| n.permanent_mac().is_ok()))
            .unwrap_or(false);
    narf_bus::driver_match::__remove_module_device_for_test(TOKEN);
    retire_token(OWNER, TOKEN);
    let gone = ops
        .as_ref()
        .and_then(|o| o.nic())
        .is_some_and(|n| n.permanent_mac() == Err(19));
    let all: Vec<bool> = first
        .iter()
        .chain(checks.iter())
        .copied()
        .chain([after_config, gone])
        .collect();
    if let Some(i) = all.iter().position(|ok| !ok) {
        narf_console::write_str(&alloc::format!("kabi-ctl: ethtool check {i} failed\n"));
        return TestResult::Fail("module ethtool ops did not cross the KABI");
    }
    TestResult::Pass
}
kernel_test_in!("modules/kabi", smoke_kabi_ctl_ethtool_channel);

/// `narf_hwmon_register`'s device reads through the module and keeps its
/// registration-time channels.
fn smoke_kabi_ctl_hwmon_channel() -> TestResult {
    const OWNER: u64 = crate::symbols::KERNEL_MODULE_ID.0;
    const TOKEN: u64 = 0xffff_ff52;
    extern "C" fn hwmon(
        _cookie: u64,
        op: u32,
        req: *const u8,
        req_len: usize,
        out: *mut u8,
        cap: usize,
        out_len: *mut usize,
    ) -> i32 {
        // SAFETY: the kernel lends `req_len` bytes.
        let label = unsafe { arg_bytes(req, req_len) }.unwrap_or(&[]);
        match op {
            abi::HWMON_OP_READ_TEMP => {
                let v = (label == b"PHY Temperature").then_some(42_000);
                test_reply(abi::bytes_of(&abi::CI32Opt::from_opt(v)), out, cap, out_len)
            }
            _ => abi::EOPNOTSUPP,
        }
    }
    if narf_bus::driver_match::__install_module_netif_for_test(OWNER, TOKEN, [2, 0, 0, 0, 0x52, 1])
        .is_none()
    {
        return TestResult::Fail("device fixture unavailable");
    }
    let info = abi::encode_hwmon_info(
        "eth-kt52",
        "fixture",
        &[("PHY Temperature", true), ("MAC Temperature", true)],
    );
    let id = hwmon_register(OWNER, TOKEN, &info, abi::CTL_ABI_VERSION, hwmon, 1);
    let dev = id.ok().and_then(|id| {
        narf_drivers_hwmon::registry::devices_with_ids()
            .into_iter()
            .find(|(i, _)| i.0 == id)
            .map(|(_, d)| d)
    });
    let reads = dev.as_ref().is_some_and(|d| {
        d.name() == "eth-kt52"
            && d.read_temp("PHY Temperature") == Some(42_000)
            && d.read_temp("MAC Temperature").is_none()
            && d.list_labels() == ["PHY Temperature", "MAC Temperature"]
            && d.temp_label_visible("MAC Temperature")
    });
    let checks = [
        hwmon_register(OWNER, TOKEN, &info, abi::CTL_ABI_VERSION + 1, hwmon, 1) == Err(abi::EPROTO),
        hwmon_register(OWNER, TOKEN, &info[..6], abi::CTL_ABI_VERSION, hwmon, 1) == Err(EINVAL),
        hwmon_register(OWNER + 1, TOKEN, &info, abi::CTL_ABI_VERSION, hwmon, 1) == Err(ENODEV),
        reads,
        id.is_ok_and(|id| hwmon_unregister(OWNER, TOKEN, id) == 0),
        id.is_ok_and(|id| hwmon_unregister(OWNER, TOKEN, id) == ENOENT),
    ];
    narf_bus::driver_match::__remove_module_device_for_test(TOKEN);
    retire_token(OWNER, TOKEN);
    if let Some(i) = checks.iter().position(|ok| !ok) {
        narf_console::write_str(&alloc::format!("kabi-ctl: hwmon check {i} failed\n"));
        return TestResult::Fail("module hwmon device did not cross the KABI");
    }
    TestResult::Pass
}
kernel_test_in!("modules/kabi", smoke_kabi_ctl_hwmon_channel);

static SHUTDOWN_SEEN: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(u32::MAX);

/// `narf_pci_register_shutdown` runs for its own function only and goes
/// with the device context; the Devicetree and INTx queries refuse a
/// function that is not PCIe.
fn smoke_kabi_ctl_pci_platform() -> TestResult {
    const OWNER: u64 = crate::symbols::KERNEL_MODULE_ID.0;
    const TOKEN: u64 = 0xffff_ff55;
    extern "C" fn shutdown(cookie: u64, state: u32) -> i32 {
        SHUTDOWN_SEEN.store(state | ((cookie as u32) << 8), Ordering::SeqCst);
        0
    }
    if narf_bus::driver_match::__install_module_netif_for_test(OWNER, TOKEN, [2, 0, 0, 0, 0x55, 1])
        .is_none()
    {
        return TestResult::Fail("device fixture unavailable");
    }
    let checks = [
        pci_register_shutdown(OWNER + 1, TOKEN, shutdown, 3) == ENODEV,
        pci_register_shutdown(OWNER, TOKEN, shutdown, 3) == 0,
        !module_shutdown(OWNER, TOKEN + 1, narf_bus::SystemState::PowerOff),
        module_shutdown(OWNER, TOKEN, narf_bus::SystemState::PowerOff)
            && SHUTDOWN_SEEN.load(Ordering::SeqCst) == ((3 << 8) | SHUTDOWN_POWER_OFF),
        // The fixture is an MMIO function: no PCI node, pin or route.
        pci_of_node_props(OWNER, TOKEN) == Err(ENODEV),
        pci_of_mac_nvmem(OWNER, TOKEN) == Err(ENODEV),
        intx_route(OWNER, TOKEN).is_err(),
        intx_unmask(OWNER, TOKEN) == ENOENT,
        intx_release(OWNER, TOKEN) == ENOENT,
    ];
    narf_bus::driver_match::__remove_module_device_for_test(TOKEN);
    retire_token(OWNER, TOKEN);
    let withdrawn = !module_shutdown(OWNER, TOKEN, narf_bus::SystemState::Restart);
    if let Some(i) = checks.iter().position(|ok| !ok) {
        narf_console::write_str(&alloc::format!("kabi-ctl: platform check {i} failed\n"));
        return TestResult::Fail("module shutdown / Devicetree / INTx export misbehaved");
    }
    if !withdrawn {
        return TestResult::Fail("shutdown callback outlived its device context");
    }
    TestResult::Pass
}
kernel_test_in!("modules/kabi", smoke_kabi_ctl_pci_platform);

static REMOVE_SEEN: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// `narf_pci_register_remove` (Linux `pci_driver.remove`, run by
/// `pci_device_remove`): only the function's owner registers it, the
/// bus hook runs it once for that function with its cookie, and a
/// registration goes with the device context.
fn smoke_kabi_ctl_pci_remove_upcall() -> TestResult {
    const OWNER: u64 = crate::symbols::KERNEL_MODULE_ID.0;
    const TOKEN: u64 = 0xffff_ff57;
    extern "C" fn remove(cookie: u64) -> i32 {
        REMOVE_SEEN.fetch_add(cookie, Ordering::SeqCst);
        0
    }
    REMOVE_SEEN.store(0, Ordering::SeqCst);
    if narf_bus::driver_match::__install_module_netif_for_test(OWNER, TOKEN, [2, 0, 0, 0, 0x57, 1])
        .is_none()
    {
        return TestResult::Fail("device fixture unavailable");
    }
    let checks = [
        pci_register_remove(OWNER + 1, TOKEN, remove, 5) == ENODEV,
        pci_register_remove(OWNER, TOKEN, remove, 5) == 0,
        !module_remove(OWNER, TOKEN + 1),
        !module_remove(OWNER + 1, TOKEN),
        module_remove(OWNER, TOKEN) && REMOVE_SEEN.load(Ordering::SeqCst) == 5,
        // No INTx line on the MMIO fixture: nothing to arm.
        intx_set_wake(OWNER, TOKEN, true) == ENOENT,
        intx_set_wake(OWNER, TOKEN, false) == ENOENT,
        // Removed once: the registration is gone.
        !module_remove(OWNER, TOKEN) && REMOVE_SEEN.load(Ordering::SeqCst) == 5,
        pci_register_remove(OWNER, TOKEN, remove, 7) == 0,
    ];
    narf_bus::driver_match::__remove_module_device_for_test(TOKEN);
    retire_token(OWNER, TOKEN);
    let withdrawn = !module_remove(OWNER, TOKEN) && REMOVE_SEEN.load(Ordering::SeqCst) == 5;
    if let Some(i) = checks.iter().position(|ok| !ok) {
        narf_console::write_str(&alloc::format!("kabi-ctl: remove check {i} failed\n"));
        return TestResult::Fail("module PCI remove upcall misbehaved");
    }
    if !withdrawn {
        return TestResult::Fail("remove callback outlived its device context");
    }
    TestResult::Pass
}
kernel_test_in!("modules/kabi", smoke_kabi_ctl_pci_remove_upcall);

/// Module unload admission with generation identity: a live reference count
/// or bound devices refuse with EBUSY semantics, a stale generation never
/// unloads its successor, and a module already retiring reports that state
/// instead of double-freeing.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModuleUnloadGateInput {
    /// refcount.
    pub refcount: u32,
    /// bound devices.
    pub bound_devices: u32,
    /// generation current.
    pub generation_current: bool,
    /// retiring.
    pub retiring: bool,
}

/// Outcome of the unload admission gate decision core.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModuleUnloadGateDecision {
    /// Unload.
    Unload,
    /// AlreadyRetiring.
    AlreadyRetiring,
    /// RefuseBusy.
    RefuseBusy,
    /// RefuseBound.
    RefuseBound,
    /// RefuseStale.
    RefuseStale,
}

/// Decide the module unload gate outcome. Rules are ordered: the first
/// matching guard wins, so refusal and deferral states take precedence over
/// the admitting outcome.
#[allow(dead_code)]
pub fn decide_module_unload_gate(input: ModuleUnloadGateInput) -> ModuleUnloadGateDecision {
    if !input.generation_current {
        return ModuleUnloadGateDecision::RefuseStale;
    }
    if input.retiring {
        return ModuleUnloadGateDecision::AlreadyRetiring;
    }
    if input.refcount > 0 {
        return ModuleUnloadGateDecision::RefuseBusy;
    }
    if input.bound_devices > 0 {
        return ModuleUnloadGateDecision::RefuseBound;
    }
    ModuleUnloadGateDecision::Unload
}

/// Stable numeric code for logging and fixture comparison.
#[allow(dead_code)]
pub fn module_unload_gate_decision_code(decision: ModuleUnloadGateDecision) -> u32 {
    match decision {
        ModuleUnloadGateDecision::Unload => 0,
        ModuleUnloadGateDecision::AlreadyRetiring => 1,
        ModuleUnloadGateDecision::RefuseBusy => 2,
        ModuleUnloadGateDecision::RefuseBound => 3,
        ModuleUnloadGateDecision::RefuseStale => 4,
    }
}

/// Whether the decision refuses the request outright.
#[allow(dead_code)]
pub fn module_unload_gate_is_refusal(decision: ModuleUnloadGateDecision) -> bool {
    matches!(
        decision,
        ModuleUnloadGateDecision::RefuseBusy
            | ModuleUnloadGateDecision::RefuseBound
            | ModuleUnloadGateDecision::RefuseStale
    )
}

#[cfg(feature = "kernel-test")]
mod module_unload_gate_wave3700_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_module_unload_gate_wave3700() -> TestResult {
        if decide_module_unload_gate(ModuleUnloadGateInput {
            refcount: 0,
            bound_devices: 0,
            generation_current: false,
            retiring: false,
        }) != ModuleUnloadGateDecision::RefuseStale
        {
            return TestResult::Fail("module-unload-gate decision wrong");
        }
        if decide_module_unload_gate(ModuleUnloadGateInput {
            refcount: 0,
            bound_devices: 0,
            generation_current: true,
            retiring: true,
        }) != ModuleUnloadGateDecision::AlreadyRetiring
        {
            return TestResult::Fail("module-unload-gate decision wrong");
        }
        if decide_module_unload_gate(ModuleUnloadGateInput {
            refcount: 1,
            bound_devices: 0,
            generation_current: true,
            retiring: false,
        }) != ModuleUnloadGateDecision::RefuseBusy
        {
            return TestResult::Fail("module-unload-gate decision wrong");
        }
        if decide_module_unload_gate(ModuleUnloadGateInput {
            refcount: 0,
            bound_devices: 2,
            generation_current: true,
            retiring: false,
        }) != ModuleUnloadGateDecision::RefuseBound
        {
            return TestResult::Fail("module-unload-gate decision wrong");
        }
        if decide_module_unload_gate(ModuleUnloadGateInput {
            refcount: 0,
            bound_devices: 0,
            generation_current: true,
            retiring: false,
        }) != ModuleUnloadGateDecision::Unload
        {
            return TestResult::Fail("module-unload-gate decision wrong");
        }
        if module_unload_gate_decision_code(ModuleUnloadGateDecision::Unload) != 0 {
            return TestResult::Fail("module-unload-gate decision code wrong");
        }
        if !module_unload_gate_is_refusal(ModuleUnloadGateDecision::RefuseBusy) {
            return TestResult::Fail("module-unload-gate refusal class wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("modules/src", smoke_module_unload_gate_wave3700);
}
