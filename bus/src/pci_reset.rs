// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! PCI function reset: the ordered reset-method list (`reset_method`) and
//! `pci_reset_function` (`reset`).
//!
//! Linux: `pci_reset_fn_methods[]`, `pci_init_reset_methods`,
//! `__pci_reset_function_locked`, `pci_reset_function`,
//! `pci_dev_save_and_disable` / `pci_dev_restore`, `pcie_reset_flr` /
//! `pcie_flr`, `pci_af_flr`, `pci_pm_reset`, `pci_parent_bus_reset`,
//! `pci_reset_secondary_bus`, `pci_dev_wait`, `pci_save_state` /
//! `pci_restore_config_space` (`drivers/pci/pci.c`), `pci_dev_acpi_reset`
//! (`drivers/pci/pci-acpi.c`), `reset_store` / `reset_method_show` /
//! `reset_method_store` (`drivers/pci/pci-sysfs.c`).
//!
//! A bound driver takes part through `reset_prepare` / `reset_done` hooks
//! registered under its match name ([`register_reset_hooks`]). A bound
//! built-in driver without them keeps its device: a reset under a driver
//! that cannot re-initialise would leave it driving dead state, so the
//! reset answers `-EBUSY` (Linux warns "resetting" and proceeds).
//! LINUX-GAP: `reset_prepare` may refuse (an `Err` ends the reset with
//! that error before the device is touched), where Linux's is void and
//! the driver cancels whatever it has in flight: NARF's drivers refuse
//! rather than reset under DMA they could not stop.

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use narf_capabilities::{Cap, Grant, Write};
use narf_lib::sync::IrqSafeSpinLock;

use crate::addr::BusAddr;
use crate::device::BusDevice;
use crate::pci_cfg::{self, exp};
use crate::pci_driver_core::PciOpError;
use crate::registry::{BusDeviceCap, BusRegistryCap};

/// `pci_reset_fn_methods[]` names, indexed by method number (0 = end of
/// list). `PCI_NUM_RESET_METHODS` is the table length.
pub const METHOD_NAMES: [&str; 8] = [
    "",
    "device_specific",
    "acpi",
    "flr",
    "af_flr",
    "pm",
    "bus",
    "cxl_bus",
];
const NUM_METHODS: usize = METHOD_NAMES.len();
const M_DEVICE_SPECIFIC: u8 = 1;
const M_ACPI: u8 = 2;
const M_FLR: u8 = 3;
const M_AF_FLR: u8 = 4;
const M_PM: u8 = 5;
const M_BUS: u8 = 6;
const M_CXL_BUS: u8 = 7;

/// `PCIE_RESET_READY_POLL_MS`.
pub(crate) const RESET_READY_POLL_MS: u64 = 60_000;

/// ACPI `_RST` for a function's companion: `probe` asks whether the
/// method exists (`Ok` = yes, `Err(NotSupported)` = `-ENOTTY`); otherwise
/// it is evaluated (`Err(Io)` when the evaluation fails).
pub type AcpiResetHook = fn(device: &BusDevice, probe: bool) -> Result<(), PciOpError>;

static ACPI_RESET: IrqSafeSpinLock<Option<AcpiResetHook>> = IrqSafeSpinLock::new(None);

/// Bumped when the ACPI provider arrives: Linux knows a function's
/// companion when it adds the function, NARF only once the platform
/// delegates its power authority, so lists probed before then are
/// probed again (once) with the `acpi` method in view.
static ACPI_GEN: AtomicU32 = AtomicU32::new(0);

/// Install the ACPI `_RST` provider (the power crate's namespace).
pub fn set_acpi_reset_hook(hook: AcpiResetHook) {
    *ACPI_RESET.lock() = Some(hook);
    ACPI_GEN.fetch_add(1, Ordering::AcqRel);
}

/// A driver's `pci_error_handlers::reset_prepare`: quiesce and drop
/// hardware state, with the function's authority. `Err` keeps the device
/// (the reset answers that error and touches nothing).
pub type ResetPrepareHook =
    fn(device: BusDevice, cap: &Cap<BusDeviceCap, Write>) -> Result<(), PciOpError>;

/// A driver's `pci_error_handlers::reset_done`: re-initialise after the
/// reset (and the config-space restore).
pub type ResetDoneHook = fn(device: BusDevice, cap: &Cap<BusDeviceCap, Write>);

static HOOKS: IrqSafeSpinLock<
    narf_lib::tcb_arena::TcbVec<(&'static str, ResetPrepareHook, ResetDoneHook)>,
> = IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// Register driver `name`'s `reset_prepare` (quiesce, drop hardware
/// state) and `reset_done` (re-initialise) callbacks.
pub fn register_reset_hooks(name: &'static str, prepare: ResetPrepareHook, done: ResetDoneHook) {
    let mut g = HOOKS.lock();
    g.retain(|e| e.0 != name);
    g.push((name, prepare, done));
}

fn hooks_of(name: &str) -> Option<(ResetPrepareHook, ResetDoneHook)> {
    HOOKS
        .lock()
        .iter()
        .find(|e| e.0 == name)
        .map(|e| (e.1, e.2))
}

/// Per-function reset state (`pdev->reset_methods`, `pdev->reset_fn`).
#[derive(Copy, Clone, Debug)]
struct Methods {
    addr: BusAddr,
    /// The ordered method list.
    list: [u8; NUM_METHODS],
    /// A method was found when the function was probed
    /// (`pci_reset_supported` at device add).
    at_add: bool,
    /// The list was written through `reset_method`.
    user: bool,
    /// [`ACPI_GEN`] when probed.
    acpi_gen: u32,
}

/// Filled by [`probe_methods`] once per function (and once more when the
/// ACPI provider arrives). Probing only reads capabilities: no method
/// runs, nothing is written.
static METHODS: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<Methods>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

pub(crate) fn sleep_ms(ms: u64) {
    let _ = narf_scheduler::responsive_spin_until(|| false, narf_time::Deadline::after_ms(ms));
}

/// `pci_wait_for_pending`: up to four reads 0 / 100 / 200 / 400 ms apart
/// until `mask` clears.
fn wait_for_pending(device: &BusDevice, pos: u64, mask: u16) -> bool {
    for i in 0..4u32 {
        if i > 0 {
            sleep_ms((1u64 << (i - 1)) * 100);
        }
        match pci_cfg::read16(device, pos) {
            Some(v) if v != u16::MAX && v & mask == 0 => return true,
            Some(_) => {}
            None => return false,
        }
    }
    false
}

/// `pci_dev_wait`: poll until the function answers config reads with
/// something other than Request Retry Status (Vendor ID 0x0001) or an
/// error response (all ones), doubling the delay from 1 ms up to
/// `timeout_ms`. `-ENOTTY` when it never does.
pub(crate) fn dev_wait(device: &BusDevice, timeout_ms: u64) -> Result<(), PciOpError> {
    let mut delay = 1u64;
    loop {
        let id = pci_cfg::read32(device, 0x00).ok_or(PciOpError::NotSupported)?;
        let command = pci_cfg::read32(device, 0x04).ok_or(PciOpError::NotSupported)?;
        if id & 0xffff != 0x0001 && id != u32::MAX && command != u32::MAX {
            return Ok(());
        }
        if delay > timeout_ms {
            return Err(PciOpError::NotSupported);
        }
        sleep_ms(delay);
        delay *= 2;
    }
}

/// `PCI_STATUS_IMM_READY`: the function is ready immediately after reset.
fn imm_ready(device: &BusDevice) -> bool {
    pci_cfg::read16(device, 0x06).is_some_and(|s| s != u16::MAX && s & 0x0001 != 0)
}

/// `pcie_reset_flr`.
pub(crate) fn reset_flr(device: &BusDevice, probe: bool) -> Result<(), PciOpError> {
    let devcap = pci_cfg::pcie_read32(device, exp::DEVCAP).ok_or(PciOpError::NotSupported)?;
    if devcap & exp::DEVCAP_FLR == 0 {
        return Err(PciOpError::NotSupported);
    }
    if probe {
        return Ok(());
    }
    // pcie_flr
    let cap = pci_cfg::pcie_cap(device).ok_or(PciOpError::NotSupported)?;
    let _ = wait_for_pending(device, cap + exp::DEVSTA, exp::DEVSTA_TRPND);
    let devctl = pci_cfg::read16(device, cap + exp::DEVCTL).ok_or(PciOpError::NotSupported)?;
    pci_cfg::write16(device, cap + exp::DEVCTL, devctl | exp::DEVCTL_BCR_FLR);
    if imm_ready(device) {
        return Ok(());
    }
    // PCIe r4.0 §6.6.2: the function may discard requests for 100 ms.
    sleep_ms(100);
    dev_wait(device, RESET_READY_POLL_MS)
}

/// `pci_af_flr`: the Advanced Features capability's FLR.
fn reset_af_flr(device: &BusDevice, probe: bool) -> Result<(), PciOpError> {
    const AF_CAP: u64 = 3;
    const AF_CAP_TP: u8 = 0x01;
    const AF_CAP_FLR: u8 = 0x02;
    const AF_CTRL: u64 = 4;
    const AF_CTRL_FLR: u8 = 0x01;
    let pos = pci_cfg::find_cap(device, pci_cfg::CAP_ID_AF).ok_or(PciOpError::NotSupported)?;
    let cap = pci_cfg::read8(device, pos + AF_CAP).ok_or(PciOpError::NotSupported)?;
    if cap & AF_CAP_TP == 0 || cap & AF_CAP_FLR == 0 {
        return Err(PciOpError::NotSupported);
    }
    if probe {
        return Ok(());
    }
    // Wait for Transactions Pending (AF Status bit 0, the high byte of
    // the 16-bit Control/Status word) to clear.
    let _ = wait_for_pending(device, pos + AF_CTRL, 0x01 << 8);
    pci_cfg::write8(device, pos + AF_CTRL, AF_CTRL_FLR);
    if imm_ready(device) {
        return Ok(());
    }
    sleep_ms(100);
    dev_wait(device, RESET_READY_POLL_MS)
}

/// `pci_pm_reset`: D0 → D3hot → D0 for a function whose PMCSR does not
/// advertise No_Soft_Reset.
fn reset_pm(device: &BusDevice, probe: bool) -> Result<(), PciOpError> {
    const NO_SOFT_RESET: u16 = 0x0008;
    let pm = pci_cfg::find_cap(device, pci_cfg::CAP_ID_PM).ok_or(PciOpError::NotSupported)?;
    let csr = pci_cfg::read16(device, pm + 4).ok_or(PciOpError::NotSupported)?;
    if csr == u16::MAX || csr & NO_SOFT_RESET != 0 {
        return Err(PciOpError::NotSupported);
    }
    if probe {
        return Ok(());
    }
    if csr & 3 != 0 {
        return Err(PciOpError::Invalid);
    }
    pci_cfg::write16(device, pm + 4, (csr & !3) | 3);
    sleep_ms(crate::pci::PM_D3HOT_DELAY_MS);
    pci_cfg::write16(device, pm + 4, csr & !3);
    sleep_ms(crate::pci::PM_D3HOT_DELAY_MS);
    dev_wait(device, RESET_READY_POLL_MS)
}

/// `pci_parent_bus_reset` (`pci_reset_bus_function` without a hotplug
/// slot reset): a secondary bus reset of the upstream bridge, only for a
/// non-bridge function alone on its bus and not marked
/// `PCI_DEV_FLAGS_NO_BUS_RESET`.
fn reset_bus(device: &BusDevice, probe: bool) -> Result<(), PciOpError> {
    if pci_cfg::is_bridge(device) || crate::pci_reset_quirks::no_bus_reset(device) {
        return Err(PciOpError::NotSupported);
    }
    let addr = pci_cfg::pcie_addr(device).ok_or(PciOpError::NotSupported)?;
    let bridge = crate::pci::upstream_bridge(device).ok_or(PciOpError::NotSupported)?;
    let alone = crate::registry::devices().into_iter().all(|d| {
        pci_cfg::pcie_addr(&d)
            .is_none_or(|a| a == addr || a.segment != addr.segment || a.bus != addr.bus)
    });
    if !alone {
        return Err(PciOpError::NotSupported);
    }
    if probe {
        return Ok(());
    }
    secondary_bus_reset(&bridge)?;
    // pci_bridge_wait_for_secondary_bus: 100 ms before the first config
    // request, then the device's own readiness.
    sleep_ms(100);
    dev_wait(device, RESET_READY_POLL_MS - 100)
}

/// `pci_reset_secondary_bus`: pulse the bridge's Secondary Bus Reset.
pub(crate) fn secondary_bus_reset(bridge: &BusDevice) -> Result<(), PciOpError> {
    const BRIDGE_CONTROL: u64 = 0x3e;
    const BRIDGE_CTL_BUS_RESET: u16 = 0x0040;
    let ctrl = pci_cfg::read16(bridge, BRIDGE_CONTROL).ok_or(PciOpError::NotSupported)?;
    pci_cfg::write16(bridge, BRIDGE_CONTROL, ctrl | BRIDGE_CTL_BUS_RESET);
    // PCI r3.0 §7.6.4.2: Trst of at least 1 ms, doubled.
    sleep_ms(2);
    pci_cfg::write16(bridge, BRIDGE_CONTROL, ctrl & !BRIDGE_CTL_BUS_RESET);
    Ok(())
}

/// One method, probed or performed. `-ENOTTY` = not applicable.
fn run_method(device: &BusDevice, m: u8, probe: bool) -> Result<(), PciOpError> {
    match m {
        M_DEVICE_SPECIFIC => crate::pci_reset_quirks::dev_specific_reset(device, probe),
        // LINUX-GAP: no CXL support, so no CXL port whose bus reset this
        // could be; it probes as not applicable.
        M_CXL_BUS => Err(PciOpError::NotSupported),
        M_ACPI => {
            let hook = *ACPI_RESET.lock();
            match hook {
                Some(hook) => hook(device, probe),
                None => Err(PciOpError::NotSupported),
            }
        }
        M_FLR => reset_flr(device, probe),
        M_AF_FLR => reset_af_flr(device, probe),
        M_PM => reset_pm(device, probe),
        M_BUS => reset_bus(device, probe),
        _ => Err(PciOpError::NotSupported),
    }
}

/// `pci_init_reset_methods`: every method whose probe succeeds, in table
/// order; a probe failing with anything but `-ENOTTY` ends the list.
fn probe_methods(device: &BusDevice) -> [u8; NUM_METHODS] {
    let mut list = [0u8; NUM_METHODS];
    let mut i = 0;
    for m in 1..NUM_METHODS as u8 {
        match run_method(device, m, true) {
            Ok(()) => {
                list[i] = m;
                i += 1;
            }
            Err(PciOpError::NotSupported) => {}
            Err(_) => break,
        }
    }
    list
}

/// The function's reset state, probed on first use (`pci_init_reset_methods`).
fn entry(device: &BusDevice) -> Methods {
    let gen = ACPI_GEN.load(Ordering::Acquire);
    if let Some(e) = METHODS.lock().iter().find(|e| e.addr == device.addr) {
        if e.acpi_gen == gen {
            return *e;
        }
    }
    // Probed with no lock held: the ACPI provider looks up the namespace.
    let list = probe_methods(device);
    let mut g = METHODS.lock();
    match g.iter_mut().find(|e| e.addr == device.addr) {
        Some(e) => {
            if e.acpi_gen != gen {
                if !e.user {
                    e.list = list;
                }
                e.at_add = list[0] != 0;
                e.acpi_gen = gen;
            }
            *e
        }
        None => {
            let e = Methods {
                addr: device.addr,
                list,
                at_add: list[0] != 0,
                user: false,
                acpi_gen: gen,
            };
            g.push(e);
            e
        }
    }
}

fn methods(device: &BusDevice) -> [u8; NUM_METHODS] {
    entry(device).list
}

fn set_methods(device: &BusDevice, list: [u8; NUM_METHODS], user: bool) {
    let _ = entry(device);
    if let Some(e) = METHODS.lock().iter_mut().find(|e| e.addr == device.addr) {
        e.list = list;
        e.user = user;
    }
}

/// Whether the function had a reset method when it was added
/// (`pci_reset_supported` when `pci_dev_reset_attr_is_visible` ran), the
/// visibility of `reset` and `reset_method`. Probed once per function.
pub fn reset_supported_at_add(device: &BusDevice) -> bool {
    entry(device).at_add
}

/// `reset_method_show`: the method names space-separated plus a newline,
/// or nothing when every method is disabled.
pub fn reset_method_show(device: &BusDevice) -> String {
    let mut out = String::new();
    for &m in methods(device).iter().take_while(|&&m| m != 0) {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(METHOD_NAMES[usize::from(m)]);
    }
    if !out.is_empty() {
        out.push('\n');
    }
    out
}

/// `sysfs_streq`.
fn streq(a: &str, b: &str) -> bool {
    a.strip_suffix('\n').unwrap_or(a) == b
}

/// `reset_method_store`: `""` disables every method, `"default"`
/// re-probes, otherwise a space-separated list of applicable method names
/// in priority order (an unknown or inapplicable name is `-EINVAL` and
/// leaves the list unchanged).
pub fn reset_method_store(device: &BusDevice, buf: &[u8]) -> Result<(), PciOpError> {
    let text = core::str::from_utf8(buf).map_err(|_| PciOpError::Invalid)?;
    let text = text.split('\0').next().unwrap_or("");
    if streq(text, "") {
        let mut list = methods(device);
        list[0] = 0;
        set_methods(device, list, true);
        return Ok(());
    }
    if streq(text, "default") {
        set_methods(device, probe_methods(device), false);
        return Ok(());
    }
    let mut list = [0u8; NUM_METHODS];
    let mut n = 0;
    for name in text.split(' ') {
        if streq(name, "") {
            continue;
        }
        let name = name.trim();
        let m = (1..NUM_METHODS)
            .find(|&m| streq(name, METHOD_NAMES[m]))
            .ok_or(PciOpError::Invalid)? as u8;
        if run_method(device, m, true).is_err() {
            return Err(PciOpError::Invalid);
        }
        if n == NUM_METHODS - 1 {
            return Err(PciOpError::Invalid);
        }
        list[n] = m;
        n += 1;
    }
    set_methods(device, list, true);
    Ok(())
}

/// `pci_save_state` subset: the 64-byte header and the PCI Express
/// control registers.
// LINUX-GAP: extended-capability state (AER masks, ACS, LTR, ATS/PRI/
// PASID, VC, DPC, PTM, resizable BAR, SR-IOV) is not saved or restored.
struct SavedState {
    header: [u32; 16],
    pcie: Vec<(u64, u16)>,
}

const PCIE_SAVED: [u64; 7] = [
    exp::DEVCTL,
    exp::LNKCTL,
    exp::SLTCTL,
    exp::RTCTL,
    exp::DEVCTL2,
    exp::LNKCTL2,
    exp::SLTCTL2,
];

fn save_state(device: &BusDevice) -> SavedState {
    let mut header = [0u32; 16];
    for (i, dw) in header.iter_mut().enumerate() {
        *dw = pci_cfg::read32(device, 4 * i as u64).unwrap_or(u32::MAX);
    }
    let pcie = PCIE_SAVED
        .iter()
        .filter_map(|&reg| pci_cfg::pcie_read16(device, reg).map(|v| (reg, v)))
        .collect();
    SavedState { header, pcie }
}

/// `pci_restore_config_space_range`: highest dword first, writing only
/// the dwords that changed.
fn restore_range(device: &BusDevice, saved: &[u32; 16], start: usize, end: usize, force: bool) {
    for i in (start..=end).rev() {
        let off = 4 * i as u64;
        let cur = pci_cfg::read32(device, off);
        if !force && cur == Some(saved[i]) {
            continue;
        }
        pci_cfg::write32(device, off, saved[i]);
    }
}

fn restore_state(device: &BusDevice, saved: &SavedState) {
    for &(reg, v) in &saved.pcie {
        pci_cfg::pcie_write16(device, reg, v);
    }
    match saved.header[3] >> 16 & 0x7f {
        0 => {
            restore_range(device, &saved.header, 10, 15, false);
            // BARs before the Command register.
            restore_range(device, &saved.header, 4, 9, false);
            restore_range(device, &saved.header, 0, 3, false);
        }
        1 => {
            restore_range(device, &saved.header, 12, 15, false);
            restore_range(device, &saved.header, 9, 11, true);
            restore_range(device, &saved.header, 0, 8, false);
        }
        _ => restore_range(device, &saved.header, 0, 15, false),
    }
}

/// The bound driver's `reset_prepare` / `reset_done`: `None` for an
/// unbound function, `-EBUSY` for a bound driver without them.
pub(crate) fn driver_hooks(
    device: &BusDevice,
) -> Result<Option<(ResetPrepareHook, ResetDoneHook)>, PciOpError> {
    match crate::pci_driver_core::bound_driver(device.addr) {
        Some(name) => Ok(Some(hooks_of(name).ok_or(PciOpError::Busy)?)),
        None => Ok(None),
    }
}

/// What `pci_dev_save_and_disable` keeps for `pci_dev_restore`.
pub(crate) struct Saved {
    state: SavedState,
    msi: Option<crate::msi::SavedMsi>,
    msix: Option<crate::msix::SavedMsix>,
}

/// `pci_dev_save_and_disable` after `reset_prepare`: D0 first (PM
/// registers default to D0 after reset), then the snapshot, then
/// Command = INTx-disable.
pub(crate) fn save_and_disable(device: &BusDevice, cap: &Cap<BusDeviceCap, Write>) -> Saved {
    if let Some(pm) = pci_cfg::find_cap(device, pci_cfg::CAP_ID_PM) {
        if let Some(csr) = pci_cfg::read16(device, pm + 4) {
            if csr != u16::MAX && csr & 3 != 0 {
                pci_cfg::write16(device, pm + 4, csr & !3);
                sleep_ms(crate::pci::PM_D3HOT_DELAY_MS);
            }
        }
    }
    let state = save_state(device);
    let msi = crate::msi::save_msi(cap, device).ok();
    let msix = crate::msix::save_msix(cap, device).ok().flatten();
    pci_cfg::write16(device, 0x04, crate::pci::cmd::INTX_DISABLE);
    Saved { state, msi, msix }
}

/// `pci_dev_restore` before `reset_done`: header, PCIe controls, MSI /
/// MSI-X.
pub(crate) fn restore(device: &BusDevice, cap: &Cap<BusDeviceCap, Write>, saved: &Saved) {
    restore_state(device, &saved.state);
    if let Some(msi) = saved.msi.as_ref() {
        let _ = crate::msi::restore_msi(cap, device, msi);
    }
    if let Some(msix) = saved.msix.as_ref() {
        let _ = crate::msix::restore_msix(cap, device, msix);
    }
}

/// `pci_reset_function`: lock the function (and its upstream bridge),
/// `reset_prepare`, save and disable (Command = INTx-disable), run the
/// first method that applies, restore (header, PCIe controls, MSI /
/// MSI-X), `reset_done`. `-ENOTTY` without an enabled method.
pub fn reset_function(
    authority: &Cap<BusRegistryCap, Grant>,
    device: &BusDevice,
) -> Result<(), PciOpError> {
    if methods(device)[0] == 0 {
        return Err(PciOpError::NotSupported);
    }
    let bridge_lock = match crate::pci::upstream_bridge(device) {
        Some(bridge) => Some(crate::pci_driver_core::device_lock(bridge.addr)?),
        None => None,
    };
    let _lock = crate::pci_driver_core::device_lock(device.addr)?;
    let hooks = driver_hooks(device)?;
    let (_, cap) = crate::registry::claim_device_cap(authority, device.addr)
        .map_err(|_| PciOpError::NoDevice)?;
    if let Some((prepare, _)) = hooks {
        prepare(*device, &cap)?;
    }
    let saved = save_and_disable(device, &cap);

    let mut rc = Err(PciOpError::NotSupported);
    for &m in methods(device).iter().take_while(|&&m| m != 0) {
        rc = run_method(device, m, false);
        match rc {
            Ok(()) => break,
            Err(PciOpError::NotSupported) => continue,
            Err(_) => break,
        }
    }

    restore(device, &cap, &saved);
    if let Some((_, done)) = hooks {
        done(*device, &cap);
    }
    drop(bridge_lock);
    rc
}

/// `reset_store`: only `1` (`kstrtoul` base 0) resets.
pub fn reset_store(
    authority: &Cap<BusRegistryCap, Grant>,
    device: &BusDevice,
    value: u64,
) -> Result<(), PciOpError> {
    if value != 1 {
        return Err(PciOpError::Invalid);
    }
    reset_function(authority, device)
}

/// Drop the method list of a removed function.
pub(crate) fn forget(addr: BusAddr) {
    METHODS.lock().retain(|e| e.addr != addr);
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn fixture(dev: u8) -> BusDevice {
        let addr = crate::addr::PcieAddr::new(0x7f46, 0, dev, 0);
        BusDevice {
            addr: BusAddr::Pcie(addr),
            id: crate::device::DeviceId {
                vendor: 0x1b36,
                device: 0x0005,
                class: 0x00ff00,
                subsystem_vendor: 0,
                subsystem_id: 0,
            },
            kind: crate::BusKind::Pcie {
                addr,
                // Unmapped: every config read is absent.
                cfg_phys: narf_memory::PhysAddr::new(0),
            },
        }
    }

    static CALLS: AtomicU32 = AtomicU32::new(0);

    fn counting(_: &BusDevice, probe: bool) -> Result<(), PciOpError> {
        CALLS.fetch_add(1, Ordering::Relaxed);
        if probe {
            Ok(())
        } else {
            Err(PciOpError::Io)
        }
    }

    /// Reset methods are probed once per function (by reading: the probe
    /// never runs a method) and once more when the ACPI provider arrives;
    /// a `reset_method` write survives that re-probe.
    fn smoke_pci_reset_methods_probed_once() -> TestResult {
        let saved = *ACPI_RESET.lock();
        set_acpi_reset_hook(counting);
        CALLS.store(0, Ordering::Relaxed);
        let d = fixture(2);
        let r = (|| {
            for _ in 0..3 {
                if !reset_supported_at_add(&d) || reset_method_show(&d) != "acpi\n" {
                    return Err("the acpi method must be listed");
                }
            }
            if CALLS.load(Ordering::Relaxed) != 1 {
                return Err("methods probed more than once");
            }
            reset_method_store(&d, b"\n").map_err(|_| "disable failed")?;
            set_acpi_reset_hook(counting);
            if !reset_supported_at_add(&d) || CALLS.load(Ordering::Relaxed) != 2 {
                return Err("a new ACPI provider must re-probe once");
            }
            if !reset_method_show(&d).is_empty() {
                return Err("the re-probe overwrote a reset_method write");
            }
            Ok(())
        })();
        forget(d.addr);
        *ACPI_RESET.lock() = saved;
        ACPI_GEN.fetch_add(1, Ordering::AcqRel);
        match r {
            Ok(()) => TestResult::Pass,
            Err(e) => TestResult::Fail(e),
        }
    }
    kernel_test_in!("bus/pci_sysfs", smoke_pci_reset_methods_probed_once);
}
