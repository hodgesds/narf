// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Kernel side of the module netdev, CPU and PCI PM exports (`kabi.rs`:
//! `narf_netif_name`, `narf_netif_rx_meta`, `narf_netif_set_link_info`,
//! `narf_netif_set_offloads`, `narf_netif_set_hw_features`,
//! `narf_netif_set_admin`, `narf_netif_set_tx_meta_callback`,
//! `narf_netif_set_config_callback`,
//! `narf_cpu_count`, `narf_current_cpu`, `narf_pci_pm_register`,
//! `narf_pci_pm_op`, `narf_pci_pm_unregister`).
//!
//! Every netdev export names the interface by `(dev, ifindex)`; the kernel
//! resolves it to the module-owned registration
//! (`narf_bus::driver_match::module_netif_name`) after checking the device
//! authority is live, so a module can only describe its own interface. The
//! values cross as flat integers (layouts in `MODULE_AUTHORING.md`).

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbArc;

use narf_lib::sync::IrqSafeSpinLock;

/// `-ENODEV` / `-EINVAL` / `-EOPNOTSUPP`.
const ENODEV: i32 = -19;
const EINVAL: i32 = -22;
const EOPNOTSUPP: i32 = -95;

/// The live interface name of `(owner, dev, ifindex)`.
pub(crate) fn netif_name(owner: u64, dev: u64, ifindex: u32) -> Result<String, i32> {
    if !narf_bus::driver_match::module_device_live(owner, dev) {
        return Err(ENODEV);
    }
    narf_bus::driver_match::module_netif_name(owner, dev, ifindex).ok_or(EINVAL)
}

// ── RX metadata ─────────────────────────────────────────────────────

/// `narf_netif_rx_meta`'s `vlan` word: bit 16 = a stripped tag, low 16 bits
/// its TCI.
pub const RX_VLAN_PRESENT: u32 = 1 << 16;
/// `csum` word: bit 0 `csum_l3`, bit 1 `csum_l4`, bits 4..7 the
/// `CHECKSUM_UNNECESSARY` level + 1 (0 = `CHECKSUM_NONE`), bits 16..31
/// `gro_segs`.
pub const RX_CSUM_L3: u32 = 1 << 0;
pub const RX_CSUM_L4: u32 = 1 << 1;
/// No RX queue / no timestamp.
pub const RX_NO_QUEUE: u32 = u32::MAX;
pub const RX_NO_TIMESTAMP: u64 = u64::MAX;

/// The `RxMeta` the flat arguments describe; `EINVAL` for an unknown hash
/// type or level.
pub(crate) fn rx_meta(
    vlan: u32,
    csum: u32,
    hash: u32,
    hash_type: u32,
    timestamp_ns: u64,
) -> Result<narf_net::RxMeta, i32> {
    let rx_hash_type = match hash_type {
        0 => narf_net::RxHashType::None,
        1 => narf_net::RxHashType::L2,
        2 => narf_net::RxHashType::L3,
        3 => narf_net::RxHashType::L4,
        _ => return Err(EINVAL),
    };
    let level = (csum >> 4) & 0xF;
    let csum_level = match level {
        0 => None,
        l if l - 1 <= u32::from(narf_net::SKB_MAX_CSUM_LEVEL) => Some((l - 1) as u8),
        _ => return Err(EINVAL),
    };
    Ok(narf_net::RxMeta {
        timestamp_ns: (timestamp_ns != RX_NO_TIMESTAMP).then_some(timestamp_ns),
        csum_l3: csum & RX_CSUM_L3 != 0,
        csum_l4: csum & RX_CSUM_L4 != 0,
        vlan_tag: (vlan & RX_VLAN_PRESENT != 0).then_some(vlan as u16),
        gro_segs: (csum >> 16) as u16,
        gro_size: 0,
        rx_hash: hash,
        rx_hash_type,
        csum_level,
    })
}

/// Deliver one frame with its skb fields (`napi_gro_receive` after the
/// driver set the tag, checksum verdict, hash, timestamp and
/// `skb_record_rx_queue`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn netif_rx_meta(
    owner: u64,
    dev: u64,
    ifindex: u32,
    frame: &mut [u8],
    queue: u32,
    vlan: u32,
    csum: u32,
    hash: u32,
    hash_type: u32,
    timestamp_ns: u64,
) -> i32 {
    let name = match netif_name(owner, dev, ifindex) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let meta = match rx_meta(vlan, csum, hash, hash_type, timestamp_ns) {
        Ok(m) => m,
        Err(e) => return e,
    };
    let queue = match queue {
        RX_NO_QUEUE => None,
        q => match u16::try_from(q) {
            Ok(q) => Some(q),
            Err(_) => return EINVAL,
        },
    };
    narf_net::iface::on_rx_frame_meta(&name, frame, &meta, queue);
    0
}

// ── link, offloads, features, admin state ───────────────────────────

/// Publish carrier with speed (Mbit/s, 0 = unknown) and duplex (0 unknown,
/// 1 half, 2 full): `netif_carrier_on` with the `ethtool` link facts.
pub(crate) fn set_link_info(
    owner: u64,
    dev: u64,
    ifindex: u32,
    carrier: u32,
    speed_mbps: u32,
    duplex: u32,
) -> i32 {
    if carrier > 1 || duplex > 2 {
        return EINVAL;
    }
    let name = match netif_name(owner, dev, ifindex) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let duplex = match duplex {
        1 => Some(narf_net::iface::LinkDuplex::Half),
        2 => Some(narf_net::iface::LinkDuplex::Full),
        _ => None,
    };
    let speed = (speed_mbps != 0).then_some(speed_mbps);
    if narf_net::iface::set_link_metadata(&name, carrier != 0, speed, duplex) {
        0
    } else {
        ENODEV
    }
}

/// `narf_netif_set_offloads` flags: TX checksum, RX checksum, VLAN tag
/// insertion.
pub const OFFLOAD_TX_CSUM: u32 = 1 << 0;
pub const OFFLOAD_RX_CSUM: u32 = 1 << 1;
pub const OFFLOAD_VLAN_INSERT: u32 = 1 << 2;

/// The frame-contract offloads (`OffloadCapabilities`). TX offloads need a
/// transmit callback that receives them (`narf_netif_set_tx_meta_callback`
/// first); otherwise only RX checksum can be advertised (`-EOPNOTSUPP`).
pub(crate) fn set_offloads(
    owner: u64,
    dev: u64,
    ifindex: u32,
    flags: u32,
    max_tso_bytes: u32,
) -> i32 {
    if flags & !(OFFLOAD_TX_CSUM | OFFLOAD_RX_CSUM | OFFLOAD_VLAN_INSERT) != 0 {
        return EINVAL;
    }
    let name = match netif_name(owner, dev, ifindex) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let tx = flags & (OFFLOAD_TX_CSUM | OFFLOAD_VLAN_INSERT) != 0 || max_tso_bytes != 0;
    if tx && !narf_bus::driver_match::module_netif_tx_meta(owner, dev, ifindex) {
        return EOPNOTSUPP;
    }
    narf_net::iface::set_offloads(
        &name,
        narf_net::OffloadCapabilities {
            tx_checksum: flags & OFFLOAD_TX_CSUM != 0,
            rx_checksum: flags & OFFLOAD_RX_CSUM != 0,
            max_tso_bytes,
            vlan_insert: flags & OFFLOAD_VLAN_INSERT != 0,
            ..narf_net::OffloadCapabilities::NONE
        },
    );
    0
}

/// The driver's own feature bits (`dev->hw_features` / `->features`
/// outside the frame contract), for `ethtool -k`.
pub(crate) fn set_hw_features(
    owner: u64,
    dev: u64,
    ifindex: u32,
    hw_features: u64,
    features: u64,
) -> i32 {
    let name = match netif_name(owner, dev, ifindex) {
        Ok(n) => n,
        Err(e) => return e,
    };
    if narf_net::iface::set_hw_features(&name, hw_features, features) {
        0
    } else {
        ENODEV
    }
}

/// `IFF_UP` from the driver (`dev_open` / `dev_close` from inside it, a
/// failed open going back down).
pub(crate) fn set_admin(owner: u64, dev: u64, ifindex: u32, up: u32) -> i32 {
    if up > 1 {
        return EINVAL;
    }
    let name = match netif_name(owner, dev, ifindex) {
        Ok(n) => n,
        Err(e) => return e,
    };
    if narf_net::iface::set_link_state(&name, up != 0) {
        0
    } else {
        ENODEV
    }
}

// ── device configuration from the stack ─────────────────────────────

/// `narf_netif_set_config_callback`'s callback: the address, MTU, rx-mode
/// flags ([`CONFIG_PROMISC`], [`CONFIG_ALLMULTI`]) and the `n` address
/// records (8 bytes each: MAC, 1 = unicast / 0 = multicast, pad) the stack
/// wants. 0 or a negative errno.
pub type ModuleConfigFn = extern "C" fn(
    cookie: u64,
    mac: *const u8,
    mtu: u32,
    flags: u32,
    addrs: *const u8,
    n: usize,
) -> i32;

pub const CONFIG_PROMISC: u32 = 1 << 0;
pub const CONFIG_ALLMULTI: u32 = 1 << 1;
/// Bytes per address record.
pub const CONFIG_ADDR_LEN: usize = 8;

/// The module's `ndo_set_mac_address` / `ndo_change_mtu` /
/// `ndo_set_rx_mode` as the interface's `DeviceControl`.
#[derive(Debug)]
struct ModuleDeviceControl {
    owner: u64,
    callback: ModuleConfigFn,
    cookie: u64,
}

impl narf_net::iface::DeviceControl for ModuleDeviceControl {
    fn configure(&self, config: &narf_net::iface::DeviceConfig) -> Result<(), i32> {
        let mut addrs = Vec::with_capacity(config.addresses.len() * CONFIG_ADDR_LEN);
        for a in &config.addresses {
            addrs.extend_from_slice(&a.addr);
            addrs.push(u8::from(a.unicast));
            addrs.push(0);
        }
        let flags = (u32::from(config.promiscuous) * CONFIG_PROMISC)
            | (u32::from(config.all_multicast) * CONFIG_ALLMULTI);
        let (callback, cookie, mac, mtu) = (self.callback, self.cookie, config.mac, config.mtu);
        let n = config.addresses.len();
        let rc = crate::call_in_module_context(self.owner, || {
            callback(cookie, mac.as_ptr(), mtu, flags, addrs.as_ptr(), n)
        });
        if rc == 0 {
            Ok(())
        } else {
            Err(rc.saturating_neg())
        }
    }
}

/// Install the module's configuration callback as the interface's
/// `DeviceControl` (`nic()` is the module's ethtool ops once
/// `narf_netif_set_ethtool_callback` gave it some).
pub(crate) fn set_config_callback(
    owner: u64,
    dev: u64,
    ifindex: u32,
    callback: ModuleConfigFn,
    cookie: u64,
) -> i32 {
    let name = match netif_name(owner, dev, ifindex) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let ops = TcbArc::new(ModuleDeviceControl {
        owner,
        callback,
        cookie,
    });
    // Kept beside the interface's ethtool ops (`kabi_ctl`), whichever
    // came first.
    if crate::kabi_ctl::install_config(owner, dev, ifindex, &name, ops) {
        0
    } else {
        ENODEV
    }
}

// ── PCI power management ────────────────────────────────────────────

/// `narf_pci_pm_register`'s callback: `phase` is one of the `PM_*` codes;
/// 0 = success, `-EBUSY` = busy, anything else a driver error.
pub type ModulePmFn = extern "C" fn(cookie: u64, phase: u32) -> i32;

/// `dev_pm_ops` phases the callback receives.
pub const PM_SUSPEND: u32 = 1;
pub const PM_RESUME: u32 = 2;
pub const PM_FREEZE: u32 = 3;
pub const PM_THAW: u32 = 4;
pub const PM_POWEROFF: u32 = 5;
pub const PM_RESTORE: u32 = 6;

/// `narf_pci_pm_op` operations on the function's PCI PM state.
pub const PM_OP_SET_POWER_STATE: u32 = 1;
pub const PM_OP_RESTORE_STATE: u32 = 2;
pub const PM_OP_WAKE_FROM_D3: u32 = 3;
pub const PM_OP_SET_WAKEUP_ENABLE: u32 = 4;
pub const PM_OP_SAVE_STATE: u32 = 5;

struct ModulePm {
    owner: u64,
    token: u64,
    name: narf_lib::tcb_arena::TcbString,
    pci: Arc<narf_power::pci_pm::PciDevPm>,
}

static MODULE_PM: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<ModulePm>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// The module's `dev_pm_ops` behind the PCI bus PM layer.
#[derive(Debug)]
struct ModulePmOps {
    owner: u64,
    callback: ModulePmFn,
    cookie: u64,
}

impl ModulePmOps {
    fn call(&self, phase: u32) -> Result<(), narf_power::device_pm::DevicePmError> {
        let (callback, cookie) = (self.callback, self.cookie);
        match crate::call_in_module_context(self.owner, || callback(cookie, phase)) {
            0 => Ok(()),
            -16 => Err(narf_power::device_pm::DevicePmError::Busy),
            _ => Err(narf_power::device_pm::DevicePmError::DriverError),
        }
    }
}

impl narf_power::device_pm::DevicePmOps for ModulePmOps {
    fn suspend(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        self.call(PM_SUSPEND)
    }
    fn resume(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        self.call(PM_RESUME)
    }
    fn freeze(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        self.call(PM_FREEZE)
    }
    fn thaw(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        self.call(PM_THAW)
    }
    fn poweroff(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        self.call(PM_POWEROFF)
    }
    fn restore(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        self.call(PM_RESTORE)
    }
}

/// Register the module's `dev_pm_ops` for its PCI function, behind the PCI
/// bus PM layer (`pci_pm_init` state, `pci_save_state` before suspend):
/// `narf_power::pci_pm::register_pci_driver_pm` under the interface's name
/// (`ifindex`), or `pci-pm-<token>` with `ifindex == 0`. `-EBUSY` when the
/// device already registered.
pub(crate) fn pm_register(
    owner: u64,
    dev: u64,
    ifindex: u32,
    callback: ModulePmFn,
    cookie: u64,
) -> i32 {
    let Some((device, cap)) = narf_bus::driver_match::module_pci_device(owner, dev) else {
        return ENODEV;
    };
    let name = if ifindex == 0 {
        alloc::format!("pci-pm-{dev:x}")
    } else {
        match netif_name(owner, dev, ifindex) {
            Ok(n) => n,
            Err(e) => return e,
        }
    };
    let mut g = MODULE_PM.lock();
    if g.iter().any(|p| p.owner == owner && p.token == dev) {
        return -16;
    }
    let pci = narf_power::pci_pm::PciDevPm::new(cap, device);
    g.push(ModulePm {
        owner,
        token: dev,
        name: narf_lib::tcb_arena::TcbString::copy_from_str(&name),
        pci: pci.clone(),
    });
    drop(g);
    let _ = narf_power::pci_pm::register_pci_driver_pm(
        &name,
        pci,
        TcbArc::new(ModulePmOps {
            owner,
            callback,
            cookie,
        }),
    );
    0
}

fn pm_entry(owner: u64, dev: u64) -> Option<(Arc<narf_power::pci_pm::PciDevPm>, String)> {
    MODULE_PM
        .lock()
        .iter()
        .find(|p| p.owner == owner && p.token == dev)
        .map(|p| (p.pci.clone(), String::from(p.name.as_str())))
}

/// One PCI PM operation on the registered function: `pci_set_power_state`
/// (`arg` 0 = D0 .. 3 = D3hot, 4 = D3cold), `pci_restore_state`,
/// `pci_wake_from_d3(arg)`, `pci_save_state`; `device_set_wakeup_enable(arg)`
/// on any bound function. Returns the PCI core's result.
pub(crate) fn pm_op(owner: u64, dev: u64, op: u32, arg: u32) -> i32 {
    // `device_set_wakeup_enable` is a device property, not a `dev_pm_ops`
    // phase: a driver with no PCI PM callbacks (iwlwifi's `.set_wakeup`)
    // needs it too, so it takes only the module's bound function.
    if op == PM_OP_SET_WAKEUP_ENABLE {
        if arg > 1 {
            return EINVAL;
        }
        let Some((device, cap)) = narf_bus::driver_match::module_pci_device(owner, dev) else {
            return ENODEV;
        };
        return match narf_bus::wakeup::device_set_wakeup_enable(&cap, &device, arg != 0) {
            Ok(()) => 0,
            Err(narf_bus::wakeup::WakeupError::NotCapable) => EINVAL,
            Err(narf_bus::wakeup::WakeupError::Exists) => -17,
            Err(narf_bus::wakeup::WakeupError::AuthorityRevoked) => -1,
        };
    }
    let Some((pci, _)) = pm_entry(owner, dev) else {
        return ENODEV;
    };
    match op {
        PM_OP_SET_POWER_STATE => {
            let state = match arg {
                0 => narf_power::pci_pm::PciState::D0,
                1 => narf_power::pci_pm::PciState::D1,
                2 => narf_power::pci_pm::PciState::D2,
                3 => narf_power::pci_pm::PciState::D3Hot,
                4 => narf_power::pci_pm::PciState::D3Cold,
                _ => return EINVAL,
            };
            pci.pci_set_power_state(state)
        }
        PM_OP_RESTORE_STATE => {
            pci.pci_restore_state();
            0
        }
        PM_OP_WAKE_FROM_D3 if arg <= 1 => pci.pci_wake_from_d3(arg != 0),
        PM_OP_SAVE_STATE => pci.pci_save_state(),
        _ => EINVAL,
    }
}

/// Withdraw the module's `dev_pm_ops` for `dev`.
pub(crate) fn pm_unregister(owner: u64, dev: u64) -> i32 {
    let entry = {
        let mut g = MODULE_PM.lock();
        let Some(i) = g.iter().position(|p| p.owner == owner && p.token == dev) else {
            return ENODEV;
        };
        g.swap_remove(i)
    };
    narf_power::device_pm::unregister_device_pm(&entry.name);
    0
}

/// A retired device context (failed probe, unload): its PM registration
/// goes with it, so system PM never calls into unmapped module text.
pub(crate) fn retire_token(owner: u64, token: u64) {
    let _ = pm_unregister(owner, token);
}

// ── In-kernel smokes ────────────────────────────────────────────────

use narf_kernel_test::{kernel_test_in, TestResult};

/// The flat `narf_netif_rx_meta` words decode to the skb fields the
/// driver set, and out-of-range values are refused.
fn smoke_kabi_net_rx_meta_decodes_flat_fields() -> TestResult {
    let csum = RX_CSUM_L3 | RX_CSUM_L4 | (2 << 4) | (3 << 16);
    let Ok(m) = rx_meta(RX_VLAN_PRESENT | 0x2064, csum, 0xdead_beef, 3, 123) else {
        return TestResult::Fail("valid RX metadata refused");
    };
    let expected = narf_net::RxMeta {
        timestamp_ns: Some(123),
        csum_l3: true,
        csum_l4: true,
        vlan_tag: Some(0x2064),
        gro_segs: 3,
        gro_size: 0,
        rx_hash: 0xdead_beef,
        rx_hash_type: narf_net::RxHashType::L4,
        csum_level: Some(1),
    };
    if m != expected {
        return TestResult::Fail("RX metadata decoded wrong");
    }
    let Ok(plain) = rx_meta(0x1234, 0, 0, 0, RX_NO_TIMESTAMP) else {
        return TestResult::Fail("plain RX metadata refused");
    };
    if plain != narf_net::RxMeta::default() {
        return TestResult::Fail("a TCI without bit 16, or no timestamp, leaked into RxMeta");
    }
    // Hash type 4 does not exist; level 4 is past SKB_MAX_CSUM_LEVEL (3).
    if rx_meta(0, 0, 0, 4, 0) != Err(EINVAL) || rx_meta(0, 5 << 4, 0, 0, 0) != Err(EINVAL) {
        return TestResult::Fail("out-of-range hash type or checksum level accepted");
    }
    TestResult::Pass
}
kernel_test_in!("modules/kabi", smoke_kabi_net_rx_meta_decodes_flat_fields);

/// The netdev exports act only on the caller's own device and interface;
/// TX offloads need the meta-aware transmit callback.
///
/// The fixture device belongs to the kernel's own id: the configuration
/// callback is reached through the module call gate, which enters a
/// callback only for a live module or calls the kernel's straight through.
/// An unregistered owner id would be refused there (`-ENODEV`), so the
/// stack's dispatch could never reach the callback. The foreign-owner
/// checks use `OWNER + 1`, which owns no device context.
fn smoke_kabi_net_exports_check_owner_and_tx_meta() -> TestResult {
    const OWNER: u64 = crate::symbols::KERNEL_MODULE_ID.0;
    const TOKEN: u64 = 0xffff_ff21;
    extern "C" fn tx_meta(_dev: u64, _frame: *const u8, _len: usize, _meta: u64) -> i32 {
        0
    }
    static SEEN: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    /// Records cookie, MTU, flags and the first record's kind; refuses an
    /// MTU of 9000 with `-EINVAL`.
    extern "C" fn config(
        cookie: u64,
        mac: *const u8,
        mtu: u32,
        flags: u32,
        addrs: *const u8,
        n: usize,
    ) -> i32 {
        if mtu == 9000 {
            return -22;
        }
        // SAFETY: the kernel lends six MAC bytes and `n` records.
        let (m0, unicast) = unsafe { (*mac, if n > 0 { *addrs.add(6) } else { 2 }) };
        let v = cookie
            | (u64::from(mtu) << 8)
            | (u64::from(flags) << 32)
            | (u64::from(unicast) << 40)
            | (u64::from(m0) << 48);
        SEEN.store(v, core::sync::atomic::Ordering::SeqCst);
        0
    }
    // The stack's DeviceControl dispatch: a configure of the module's
    // interface reaches the callback with the flat values.
    fn configure_through_stack(name: &str) -> bool {
        let ok_cfg = narf_net::iface::DeviceConfig {
            mac: [2, 0, 0, 0, 0x20, 1],
            mtu: 1500,
            promiscuous: false,
            all_multicast: true,
            addresses: alloc::vec![narf_net::iface::HwAddr {
                addr: [0x33, 0x33, 0, 0, 0, 1],
                unicast: false,
                refcount: 1,
            }],
        };
        let Some(ops) = narf_net::iface::device_control(name) else {
            return false;
        };
        let first = ops.configure(&ok_cfg).is_ok()
            && SEEN.load(core::sync::atomic::Ordering::SeqCst)
                == 7 | (1500 << 8) | (u64::from(CONFIG_ALLMULTI) << 32) | (2u64 << 48);
        let refused = ops.configure(&narf_net::iface::DeviceConfig {
            mtu: 9000,
            ..ok_cfg
        }) == Err(22);
        first && refused && ops.nic().is_none()
    }
    let Some((name, ifindex)) = narf_bus::driver_match::__install_module_netif_for_test(
        OWNER,
        TOKEN,
        [2, 0, 0, 0, 0x20, 1],
    ) else {
        return TestResult::Fail("netif fixture unavailable");
    };
    let results = [
        netif_name(OWNER, TOKEN, ifindex).as_deref() == Ok(name.as_str()),
        netif_name(OWNER + 1, TOKEN, ifindex) == Err(ENODEV),
        netif_name(OWNER, TOKEN, ifindex + 1) == Err(EINVAL),
        set_link_info(OWNER + 1, TOKEN, ifindex, 1, 1000, 2) == ENODEV,
        set_link_info(OWNER, TOKEN, ifindex, 1, 1000, 3) == EINVAL,
        set_link_info(OWNER, TOKEN, ifindex, 1, 10000, 2) == 0,
        set_link_info(OWNER, TOKEN, ifindex, 0, 0, 0) == 0,
        // RX checksum is always advertisable; TX offloads are not yet.
        set_offloads(OWNER, TOKEN, ifindex, OFFLOAD_RX_CSUM, 0) == 0,
        set_offloads(OWNER, TOKEN, ifindex, OFFLOAD_TX_CSUM, 0) == EOPNOTSUPP,
        set_offloads(OWNER, TOKEN, ifindex, 0, 65536) == EOPNOTSUPP,
        set_offloads(OWNER, TOKEN, ifindex, 1 << 3, 0) == EINVAL,
        narf_bus::driver_match::module_netif_set_tx_meta_callback(
            OWNER + 1,
            TOKEN,
            ifindex,
            tx_meta,
        ) == ENODEV,
        narf_bus::driver_match::module_netif_set_tx_meta_callback(
            OWNER,
            TOKEN,
            ifindex + 1,
            tx_meta,
        ) == EINVAL,
        narf_bus::driver_match::module_netif_set_tx_meta_callback(OWNER, TOKEN, ifindex, tx_meta)
            == 0,
        narf_bus::driver_match::module_netif_tx_meta(OWNER, TOKEN, ifindex),
        set_offloads(
            OWNER,
            TOKEN,
            ifindex,
            OFFLOAD_TX_CSUM | OFFLOAD_RX_CSUM | OFFLOAD_VLAN_INSERT,
            65536,
        ) == 0,
        set_hw_features(OWNER + 1, TOKEN, ifindex, 1, 1) == ENODEV,
        set_admin(OWNER, TOKEN, ifindex, 2) == EINVAL,
        set_config_callback(OWNER + 1, TOKEN, ifindex, config, 7) == ENODEV,
        set_config_callback(OWNER, TOKEN, ifindex, config, 7) == 0,
        configure_through_stack(&name),
        pm_op(OWNER, TOKEN, PM_OP_SAVE_STATE, 0) == ENODEV,
        pm_unregister(OWNER, TOKEN) == ENODEV,
    ];
    narf_bus::driver_match::__remove_module_device_for_test(TOKEN);
    if let Some(i) = results.iter().position(|ok| !ok) {
        narf_console::write_str(&alloc::format!("kabi-net: check {i} failed\n"));
        return TestResult::Fail("module netdev export did not enforce owner / contract");
    }
    TestResult::Pass
}
kernel_test_in!(
    "modules/kabi",
    smoke_kabi_net_exports_check_owner_and_tx_meta
);

/// `narf_bus::pack_module_tx_meta`'s documented layout.
fn smoke_kabi_net_tx_meta_layout() -> TestResult {
    let meta = narf_net::TxMeta {
        csum_l4: Some(narf_net::L4CsumKind::Udp),
        tso_mss: Some(1448),
        vlan_tag: Some(0xe00a),
        more: true,
        xfrm: None,
        tunnel: None,
        csum_valid: false,
    };
    let packed = narf_bus::driver_match::pack_module_tx_meta(&meta);
    let expected = 2 | (1 << 2) | (1448u64 << 16) | (1 << 32) | (0xe00au64 << 48);
    if packed != expected
        || narf_bus::driver_match::pack_module_tx_meta(&narf_net::TxMeta::plain()) != 0
    {
        return TestResult::Fail("module TX meta layout drifted");
    }
    TestResult::Pass
}
kernel_test_in!("modules/kabi", smoke_kabi_net_tx_meta_layout);
