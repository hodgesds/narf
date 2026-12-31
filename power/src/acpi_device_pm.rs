// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! ACPI device power management: the parts of Linux `drivers/acpi/power.c`
//! (power resources), `drivers/acpi/device_pm.c` (D-states, wakeup
//! enable), `drivers/acpi/wakeup.c` (wake GPE masks), `drivers/acpi/scan.c`
//! (`acpi_bus_get_power_flags`, `acpi_bus_get_wakeup_device_flags`) and
//! `drivers/acpi/sleep.c` (`acpi_target_system_state`, `acpi_sleep_prepare`,
//! `acpi_power_off_prepare`, `acpi_power_off`) that the PCI platform layer
//! ([`crate::pci_acpi`]) builds on.
//!
//! An [`AcpiPm`] owns the `struct acpi_device` PM state (`power.*`,
//! `wakeup.*`) of every namespace device it has been asked about, and the
//! reference-counted `struct acpi_power_resource`s they share, over an
//! [`AcpiFirmware`]: [`Firmware`] (the AML namespace and the FADT GPE
//! blocks, [`AcpiPm::firmware`]) or a test model. A device is scanned the
//! first time it is looked up, as `acpi_add_single_object` scans it at
//! enumeration: `_PS0`/`_PR0` make it power-manageable, `_PRW` gives its
//! wake GPE, deepest sleep state and wake power resources, and `_DSW` /
//! `_PSW` is run once with "disable".
//!
//! Return values are Linux's: 0 or a negative errno.
//!
//! Two devices that share a power resource change its count and run its `_ON`
//! and `_OFF` one after the other, under a mutex of the resource (Linux
//! `resource_lock`). So nobody sees a resource as on whose `_ON` still runs, and
//! no `_OFF` follows the `_ON` of another device. Another mutex is around the
//! preparation of a wakeup device (`acpi_device_lock`, `acpi_wakeup_lock`), and
//! one around the scan of a device (`acpi_scan_lock`). A lock is taken in the
//! order scan, wakeup, resource, one resource at a time. The spinlocks here
//! only guard the lists and are never held over a method. A mutex that is not
//! free for a minute is `-EBUSY`; Linux waits without a limit.
//!
//! A `_PRW` whose first element is a package names a GPE block device
//! (`wakeup.gpe_device`); as in Linux 7.4, where `acpi_install_gpe_block`
//! has no caller, no ACPI0006 block is ever installed, so ACPICA's
//! `acpi_ev_get_gpe_event_info` finds none and such a device is not
//! wake-capable (its `_PRW` resources and `_DSW` are still handled).
//!
//! A device's `_PR0` resources carry its dependents
//! ([`AcpiPm::acpi_device_power_add_dependent`]): turning a resource with
//! more than one dependent on asks each of them to runtime-resume
//! (`pm_request_resume`). [`AcpiPm::acpi_turn_off_unused_power_resources`]
//! turns off every resource that is on with no reference; it needs every
//! namespace device's references counted, so it acts only after
//! [`AcpiPm::acpi_bus_scan`] scanned the whole namespace (Linux's
//! `acpi_scan_init`, which NARF's on-demand scan does not run at boot), and
//! then also from [`acpi_pm_end`]. PM QoS `NO_POWER_OFF` and the device's
//! wake IRQ come in through [`AcpiPm::acpi_pm_device_sleep_state_qos`]. Not
//! modelled: `_IRC` / `_DSC` and the `dmi_leave_unused_power_resources_on`
//! quirk table (no DMI matching). The ACPI device's own
//! `device_may_wakeup(&adev->dev)` is false (no ACPI-device sysfs), so
//! [`AcpiPm::acpi_enable_wakeup_devices`] only sets the wake masks of devices
//! whose wakeup power a driver prepared, as Linux does for PCI companions.

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{AtomicU8, Ordering};

use narf_aml::sleep_mutex::SleepMutex;
use narf_aml::Value;
use narf_lib::sync::{IrqSafeSpinLock, OnceLock};
use narf_lib::tcb_arena::TcbArc;
use narf_lib::tcb_arena::{TcbString, TcbVec};

/// ACPI system states (`ACPI_STATE_S0` …).
pub const ACPI_STATE_S0: u8 = 0;
pub const ACPI_STATE_S3: u8 = 3;
pub const ACPI_STATE_S4: u8 = 4;
pub const ACPI_STATE_S5: u8 = 5;
/// ACPI device states (`ACPI_STATE_D0` … `ACPI_STATE_D3_COLD`).
pub const ACPI_STATE_D0: u8 = 0;
pub const ACPI_STATE_D1: u8 = 1;
pub const ACPI_STATE_D2: u8 = 2;
pub const ACPI_STATE_D3_HOT: u8 = 3;
pub const ACPI_STATE_D3_COLD: u8 = 4;
/// `ACPI_STATE_UNKNOWN` (0xff) and `ACPI_D_STATE_INVALID` (D3cold + 1).
pub const ACPI_STATE_UNKNOWN: u8 = 0xff;
pub const ACPI_D_STATE_INVALID: u8 = ACPI_STATE_D3_COLD + 1;
/// `_SST` indicators (ACPI 6.5 §7.3.2: `ACPI_SST_*`).
const ACPI_SST_INDICATOR_OFF: u64 = 0;
const ACPI_SST_WORKING: u64 = 1;
const ACPI_SST_SLEEPING: u64 = 3;
const ACPI_SST_SLEEP_CONTEXT: u64 = 4;

const EIO: i32 = 5;
const ENXIO: i32 = 6;
const EBUSY: i32 = 16;
const ENODEV: i32 = 19;
const EINVAL: i32 = 22;
const ENODATA: i32 = 61;

/// `ACPI_POWER_RESOURCE_STATE_*`.
const RES_OFF: u8 = 0;
const RES_ON: u8 = 1;

/// The firmware an [`AcpiPm`] drives. Paths are absolute namespace paths.
pub trait AcpiFirmware: Send + Sync {
    /// Every device path in the namespace (for [`crate::pci_acpi`]'s
    /// companion lookup).
    fn devices(&self) -> Vec<String>;
    /// `acpi_has_method` / object presence.
    fn exists(&self, path: &str) -> bool;
    /// `acpi_evaluate_object(path)` with no arguments: `Ok(None)` for
    /// `AE_NOT_FOUND`, `Err(())` for a failed evaluation.
    fn evaluate(&self, path: &str) -> Result<Option<Value>, ()>;
    /// Run method `path` with `args`: `Ok(false)` for `AE_NOT_FOUND`.
    fn execute(&self, path: &str, args: &[Value]) -> Result<bool, ()>;
    /// `acpi_evaluate_dsm(device, guid, revision, function, NULL)`; `None`
    /// without the method, or when it fails.
    fn evaluate_dsm(
        &self,
        _device: &str,
        _guid: [u8; 16],
        _revision: u64,
        _function: u64,
    ) -> Option<Value> {
        None
    }
    /// `PowerResource(…, SystemLevel, ResourceOrder)` of `path`; `None`
    /// when `path` is not a power resource.
    fn power_resource(&self, path: &str) -> Option<(u8, u16)>;
    /// `acpi_setup_gpe_for_wake`: whether the GPE exists.
    fn setup_gpe_for_wake(&self, gpe: u32) -> bool;
    /// `acpi_setup_gpe_for_wake(dev, gpe_device, gpe)` for a GPE of a GPE
    /// block device. ACPICA looks up the block attached to `gpe_device`
    /// (`acpi_ev_get_gpe_event_info`); only `acpi_install_gpe_block`
    /// attaches one and Linux has no caller of it, so the default is
    /// `AE_BAD_PARAMETER` (false).
    fn setup_block_gpe_for_wake(&self, _gpe_device: &str, _gpe: u32) -> bool {
        false
    }
    /// `acpi_enable_gpe` (one runtime reference).
    fn enable_gpe(&self, gpe: u32) -> bool;
    /// `acpi_disable_gpe`.
    fn disable_gpe(&self, gpe: u32);
    /// `acpi_set_gpe_wake_mask`.
    fn set_gpe_wake_mask(&self, gpe: u32, enable: bool);
    /// `acpi_disable_all_gpes`.
    fn disable_all_gpes(&self);
}

/// [`AcpiFirmware`] over the parsed AML namespace (strict evaluator) and
/// the FADT GPE blocks (`narf_acpi::gpe_wake`).
#[derive(Debug, Default)]
pub struct Firmware;

impl AcpiFirmware for Firmware {
    fn devices(&self) -> Vec<String> {
        narf_aml::list_all_device_paths()
    }
    fn exists(&self, path: &str) -> bool {
        narf_aml::find_node(path).is_some()
    }
    fn evaluate(&self, path: &str) -> Result<Option<Value>, ()> {
        if narf_aml::find_node(path).is_none() {
            return Ok(None);
        }
        narf_aml::eval::strict::evaluate_object(path, &[])
            .map(Some)
            .map_err(|_| ())
    }
    fn execute(&self, path: &str, args: &[Value]) -> Result<bool, ()> {
        if narf_aml::find_node(path).is_none() {
            return Ok(false);
        }
        narf_aml::eval::strict::evaluate_method(path, args)
            .map(|_| true)
            .map_err(|_| ())
    }
    fn evaluate_dsm(
        &self,
        device: &str,
        guid: [u8; 16],
        revision: u64,
        function: u64,
    ) -> Option<Value> {
        narf_aml::find_node(&alloc::format!("{device}._DSM"))?;
        let none = Value::Package(narf_aml::shared_vec());
        narf_aml::eval::evaluate_dsm(device, guid, revision, function, none).ok()
    }
    fn power_resource(&self, path: &str) -> Option<(u8, u16)> {
        narf_aml::power_resource_info(path)
    }
    fn setup_gpe_for_wake(&self, gpe: u32) -> bool {
        narf_acpi::gpe_wake::acpi_mark_gpe_for_wake(gpe).is_ok()
    }
    fn enable_gpe(&self, gpe: u32) -> bool {
        narf_acpi::gpe_wake::acpi_enable_gpe(gpe).is_ok()
    }
    fn disable_gpe(&self, gpe: u32) {
        let _ = narf_acpi::gpe_wake::acpi_disable_gpe(gpe);
    }
    fn set_gpe_wake_mask(&self, gpe: u32, enable: bool) {
        let _ = narf_acpi::gpe_wake::acpi_set_gpe_wake_mask(gpe, enable);
    }
    fn disable_all_gpes(&self) {
        narf_acpi::gpe_wake::disable_all_gpes();
    }
}

/// `struct acpi_device_power_state`.
#[derive(Clone, Debug, Default)]
struct PowerState {
    valid: bool,
    explicit_set: bool,
    /// `_PRx` power resources, in resource order.
    resources: TcbVec<TcbString>,
}

/// `struct acpi_device_wakeup` (`flags.valid`, `gpe_number`,
/// `sleep_state`, `resources`, `prepare_count`, `enable_count`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceWakeup {
    pub valid: bool,
    /// `gpe_device`: the GPE block device a package `_PRW` names (`None`:
    /// the FADT GPE blocks).
    pub gpe_device: Option<String>,
    pub gpe: u32,
    pub sleep_state: u8,
    pub resources: Vec<String>,
    pub prepare_count: u32,
    pub enable_count: u32,
}

#[derive(Clone, Debug)]
struct DevState {
    /// `None`: no `_PRW`, or it could not be extracted.
    wakeup: Option<DeviceWakeup>,
    /// `flags.power_manageable`.
    manageable: bool,
    /// `power.flags.explicit_get` (`_PSC`), `.dsw_present`,
    /// `.power_resources`.
    explicit_get: bool,
    dsw_present: bool,
    power_resources: bool,
    states: [PowerState; 5],
    /// `power.state`.
    state: u8,
}

/// `adev->wakeup.context.func` (`struct acpi_device_wakeup_context`): what
/// a wake notify runs for the physical device (PCI: `pci_acpi_wake_dev`).
pub type WakeNotify = Arc<dyn Fn() + Send + Sync>;

/// One `struct acpi_device`'s PM state.
pub struct AcpiDevice {
    path: TcbString,
    state: IrqSafeSpinLock<DevState>,
    /// `wakeup.flags.notifier_present` + `wakeup.context.func`
    /// (`acpi_add_pm_notifier`).
    notifier: IrqSafeSpinLock<Option<WakeNotify>>,
}

impl fmt::Debug for AcpiDevice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcpiDevice")
            .field("path", &self.path)
            .field("power_state", &self.power_state())
            .finish_non_exhaustive()
    }
}

impl AcpiDevice {
    /// The namespace path (`acpi_device_handle`).
    pub fn path(&self) -> &str {
        &self.path
    }
    /// `acpi_device_can_wakeup(adev)`: `wakeup.flags.valid`.
    pub fn can_wakeup(&self) -> bool {
        self.state.lock().wakeup.as_ref().is_some_and(|w| w.valid)
    }
    /// `acpi_device_power_manageable(adev)`.
    pub fn power_manageable(&self) -> bool {
        self.state.lock().manageable
    }
    /// `adev->power.state`.
    pub fn power_state(&self) -> u8 {
        self.state.lock().state
    }
    /// `adev->power.flags.dsw_present`.
    pub fn dsw_present(&self) -> bool {
        self.state.lock().dsw_present
    }
    /// `adev->power.states[state].flags.valid`.
    pub fn state_valid(&self, state: u8) -> bool {
        self.state
            .lock()
            .states
            .get(usize::from(state))
            .is_some_and(|s| s.valid)
    }
    /// A copy of `adev->wakeup` (`None` without a usable `_PRW`).
    pub fn wakeup(&self) -> Option<DeviceWakeup> {
        self.state.lock().wakeup.clone()
    }
    fn invalidate_wakeup(&self) {
        if let Some(w) = self.state.lock().wakeup.as_mut() {
            w.valid = false;
        }
    }
    fn method(&self, name: &str) -> String {
        format!("{}.{name}", self.path)
    }
}

/// `struct acpi_power_resource` (`system_level`, `order`, `ref_count`,
/// `state`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PowerResource {
    pub path: String,
    pub system_level: u8,
    pub order: u16,
    pub ref_count: u32,
    /// `ACPI_POWER_RESOURCE_STATE_OFF` (0), `_ON` (1) or unknown (0xff).
    pub state: u8,
}

impl PowerResource {
    /// On, and nobody needs it.
    fn is_unused(&self) -> bool {
        self.ref_count == 0 && self.state == RES_ON
    }
}

/// A [`PowerResource`] and its `resource_lock`.
struct Resource {
    info: PowerResource,
    lock: Arc<SleepMutex>,
}

/// `pm_request_resume(dep->dev)` of one power-resource dependent.
pub type DependentResume = Arc<dyn Fn() + Send + Sync>;

/// `struct acpi_power_dependent_device`: the dependent (`key`, the
/// device's identity) of one resource (`path`).
struct Dependent {
    resource: TcbString,
    key: u64,
    resume: DependentResume,
}

/// The ACPI PM state of one firmware namespace.
pub struct AcpiPm {
    fw: Arc<dyn AcpiFirmware>,
    devices: IrqSafeSpinLock<TcbVec<TcbArc<AcpiDevice>>>,
    resources: IrqSafeSpinLock<TcbVec<Resource>>,
    /// `acpi_scan_lock`, for [`AcpiPm::device`].
    scan_lock: SleepMutex,
    /// `acpi_wakeup_lock` and `acpi_device_lock`: the prepare and enable counts
    /// of the wakeup devices and what is done for them.
    wakeup_lock: SleepMutex,
    /// Every resource's `dependents` list, in add order.
    dependents: IrqSafeSpinLock<TcbVec<Dependent>>,
    /// [`AcpiPm::acpi_bus_scan`] has scanned the whole namespace.
    scanned_all: core::sync::atomic::AtomicBool,
}

impl fmt::Debug for AcpiPm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcpiPm")
            .field("devices", &self.devices.lock().len())
            .field("resources", &self.resources.lock().len())
            .finish_non_exhaustive()
    }
}

/// `acpi_target_sleep_state` (`drivers/acpi/sleep.c`): S0 except between a
/// platform sleep transition's begin and end.
static TARGET_SLEEP_STATE: AtomicU8 = AtomicU8::new(ACPI_STATE_S0);

/// `acpi_target_system_state()`.
pub fn acpi_target_system_state() -> u8 {
    TARGET_SLEEP_STATE.load(Ordering::Acquire)
}

/// `acpi_dev_suspend(dev, false)` for the platform device whose companion is
/// `path`: put it into the deepest state that the sleep allows. 0, or a
/// negative errno; 0 for a device whose power ACPI does not control.
pub fn acpi_dev_suspend(path: &str) -> i32 {
    let pm = AcpiPm::firmware();
    let Some(device) = pm.device(path).filter(|d| d.power_manageable()) else {
        return 0;
    };
    match pm.acpi_dev_pm_get_state(&device, false, acpi_target_system_state()) {
        Ok((_, deepest)) => pm.acpi_device_set_power(&device, deepest),
        Err(error) => error,
    }
}

/// `acpi_dev_resume`: the counterpart of [`acpi_dev_suspend`].
pub fn acpi_dev_resume(path: &str) -> i32 {
    let pm = AcpiPm::firmware();
    pm.device(path)
        .filter(|d| d.power_manageable())
        .map_or(0, |device| pm.acpi_device_set_power(&device, ACPI_STATE_D0))
}

/// `acpi_pm_start(acpi_state)` / `acpi_hibernation_begin`: the platform
/// transition to `state` has begun.
pub fn acpi_pm_start(state: u8) {
    TARGET_SLEEP_STATE.store(state, Ordering::Release);
}

/// `acpi_pm_end`: the transition is over (or failed): unused power
/// resources are turned off (`acpi_turn_off_unused_power_resources`, once
/// the namespace was fully scanned) and the target is S0 again.
pub fn acpi_pm_end() {
    if let Some(pm) = FIRMWARE.get() {
        pm.acpi_turn_off_unused_power_resources();
    }
    TARGET_SLEEP_STATE.store(ACPI_STATE_S0, Ordering::Release);
}

/// A platform sleep transition's target, from `begin` until it is dropped
/// (`acpi_pm_start` … `acpi_pm_end`).
#[derive(Debug)]
#[must_use]
pub struct AcpiPmTransition(());

impl AcpiPmTransition {
    /// `acpi_suspend_begin` / `acpi_hibernation_begin`: `state` becomes
    /// [`acpi_target_system_state`].
    pub fn begin(state: u8) -> Self {
        acpi_pm_start(state);
        Self(())
    }
}

impl Drop for AcpiPmTransition {
    fn drop(&mut self) {
        acpi_pm_end();
    }
}

static FIRMWARE: OnceLock<Arc<AcpiPm>> = OnceLock::new();

fn sst_value(sleep_state: u8) -> u64 {
    match sleep_state {
        ACPI_STATE_S0 => ACPI_SST_WORKING,
        1..=3 => ACPI_SST_SLEEPING,
        ACPI_STATE_S4 => ACPI_SST_SLEEP_CONTEXT,
        _ => ACPI_SST_INDICATOR_OFF,
    }
}

impl AcpiPm {
    pub fn new(fw: Arc<dyn AcpiFirmware>) -> Self {
        Self {
            fw,
            devices: IrqSafeSpinLock::new(TcbVec::new()),
            resources: IrqSafeSpinLock::new(TcbVec::new()),
            scan_lock: SleepMutex::new(),
            wakeup_lock: SleepMutex::new(),
            dependents: IrqSafeSpinLock::new(TcbVec::new()),
            scanned_all: core::sync::atomic::AtomicBool::new(false),
        }
    }

    /// The machine's ACPI PM state over [`Firmware`].
    pub fn firmware() -> Arc<AcpiPm> {
        FIRMWARE
            .get_or_init(|| Arc::new(AcpiPm::new(Arc::new(Firmware))))
            .clone()
    }

    pub fn fw(&self) -> &Arc<dyn AcpiFirmware> {
        &self.fw
    }

    /// The device at `path` (`acpi_fetch_acpi_dev`), scanned on first use
    /// (`acpi_add_single_object`); `None` when the namespace has no such
    /// object.
    pub fn device(&self, path: &str) -> Option<TcbArc<AcpiDevice>> {
        if let Some(d) = self.devices.lock().iter().find(|d| d.path.as_str() == path) {
            return Some(d.clone());
        }
        if !self.fw.exists(path) {
            return None;
        }
        // One scan at a time: a second one of the same device would take its
        // references to the power resources twice.
        let _scan = self.scan_lock.lock().ok()?;
        if let Some(d) = self.devices.lock().iter().find(|d| d.path.as_str() == path) {
            return Some(d.clone());
        }
        let dev = TcbArc::new(self.scan(path));
        // acpi_bus_attach: `power_manageable = states[D0].valid`, then
        // acpi_bus_init_power (a failure drops ACPI PM for the device).
        let _ = self.acpi_bus_init_power(&dev);
        let mut devices = self.devices.lock();
        if let Some(d) = devices.iter().find(|d| d.path.as_str() == path) {
            return Some(d.clone());
        }
        devices.push(dev.clone());
        Some(dev)
    }

    /// Snapshot of a power resource's state (tests, diagnostics).
    pub fn resource(&self, path: &str) -> Option<PowerResource> {
        self.resources
            .lock()
            .iter()
            .find(|r| r.info.path == path)
            .map(|r| r.info.clone())
    }

    /// `acpi_add_single_object`'s PM part: `acpi_bus_get_power_flags` then
    /// `acpi_bus_get_wakeup_device_flags`.
    fn scan(&self, path: &str) -> AcpiDevice {
        let state = DevState {
            wakeup: None,
            manageable: false,
            explicit_get: false,
            dsw_present: false,
            power_resources: false,
            states: Default::default(),
            state: ACPI_STATE_UNKNOWN,
        };
        let dev = AcpiDevice {
            path: TcbString::copy_from_str(path),
            state: IrqSafeSpinLock::new(state),
            notifier: IrqSafeSpinLock::new(None),
        };
        self.acpi_bus_get_power_flags(&dev);
        self.acpi_bus_get_wakeup_device_flags(&dev);
        dev
    }

    /// `acpi_bus_get_power_flags`.
    fn acpi_bus_get_power_flags(&self, dev: &AcpiDevice) {
        // Presence of _PS0|_PR0 indicates 'power manageable'.
        if !self.fw.exists(&dev.method("_PS0")) && !self.fw.exists(&dev.method("_PR0")) {
            return;
        }
        let explicit_get = self.fw.exists(&dev.method("_PSC"));
        let dsw_present = self.fw.exists(&dev.method("_DSW"));
        let mut states: [PowerState; 5] = Default::default();
        // acpi_bus_init_power_state for D0..D3hot.
        for (i, ps) in states.iter_mut().enumerate().take(4) {
            if let Ok(Some(Value::Package(items))) =
                self.fw.evaluate(&dev.method(&format!("_PR{i}")))
            {
                if !items.is_empty() {
                    if let Ok(list) = self.acpi_extract_power_resources(&items, 0) {
                        ps.resources = list.iter().map(|p| TcbString::copy_from_str(p)).collect();
                    }
                }
            }
            ps.explicit_set = self.fw.exists(&dev.method(&format!("_PS{i}")));
            ps.valid = !ps.resources.is_empty() || ps.explicit_set;
        }
        states[usize::from(ACPI_STATE_D0)].valid = true;
        states[usize::from(ACPI_STATE_D3_HOT)].valid = true;
        // Power resources only when the D0 list is populated; D3cold when
        // the D3hot list is too.
        let mut power_resources = false;
        if !states[0].resources.is_empty() {
            power_resources = true;
            if !states[usize::from(ACPI_STATE_D3_HOT)].resources.is_empty() {
                states[usize::from(ACPI_STATE_D3_COLD)].valid = true;
            }
        }
        let mut s = dev.state.lock();
        s.manageable = true;
        s.explicit_get = explicit_get;
        s.dsw_present = dsw_present;
        s.power_resources = power_resources;
        s.states = states;
        s.state = ACPI_STATE_UNKNOWN;
    }

    /// `acpi_bus_get_wakeup_device_flags`: `_PRW` extraction
    /// (`acpi_bus_extract_wakeup_device_power_package`), the wake GPE
    /// (`acpi_wakeup_gpe_init`), then `_DSW`/`_PSW` "disable".
    fn acpi_bus_get_wakeup_device_flags(&self, dev: &AcpiDevice) {
        if !self.fw.exists(&dev.method("_PRW")) {
            return;
        }
        let Some(mut wakeup) = self.extract_wakeup_package(dev) else {
            return;
        };
        // acpi_wakeup_gpe_init: lid and sleep buttons never wake from S5.
        if wakeup.sleep_state == ACPI_STATE_S5 && self.is_button(dev) {
            wakeup.sleep_state = ACPI_STATE_S4;
        }
        wakeup.valid = match wakeup.gpe_device.as_deref() {
            None => self.fw.setup_gpe_for_wake(wakeup.gpe),
            Some(block) => self.fw.setup_block_gpe_for_wake(block, wakeup.gpe),
        };
        wakeup.prepare_count = 0;
        dev.state.lock().wakeup = Some(wakeup);
        let _ = self.acpi_device_sleep_wake(dev, 0, 0, 0);
    }

    fn is_button(&self, dev: &AcpiDevice) -> bool {
        let id = |v: &Value| match v {
            Value::String(s) => matches!(s.as_str(), "PNP0C0D" | "PNP0C0E"),
            Value::Integer(i) if *i <= u64::from(u32::MAX) => matches!(
                narf_aml::eisa_id_from_u32(*i as u32).as_str(),
                "PNP0C0D" | "PNP0C0E"
            ),
            _ => false,
        };
        matches!(self.fw.evaluate(&dev.method("_HID")), Ok(Some(ref v)) if id(v))
    }

    /// `acpi_bus_extract_wakeup_device_power_package`.
    fn extract_wakeup_package(&self, dev: &AcpiDevice) -> Option<DeviceWakeup> {
        let Ok(Some(Value::Package(items))) = self.fw.evaluate(&dev.method("_PRW")) else {
            return None;
        };
        if items.len() < 2 {
            return None;
        }
        // A package names a GPE block device and the GPE index in it
        // (`<reference, integer>`, at least two elements); an integer is a
        // GPE of the FADT blocks.
        let (gpe_device, gpe) = match &items[0] {
            Value::Package(block) => {
                if block.len() < 2 {
                    return None;
                }
                let (Value::String(device), Value::Integer(gpe)) = (&block[0], &block[1]) else {
                    return None;
                };
                (Some(device.to_string()), *gpe as u32)
            }
            Value::Integer(gpe) => (None, *gpe as u32),
            _ => return None,
        };
        let Value::Integer(sleep_state) = items[1] else {
            return None;
        };
        let resources = self.acpi_extract_power_resources(&items, 2).ok()?;
        let mut wakeup = DeviceWakeup {
            valid: false,
            gpe_device,
            gpe,
            sleep_state: u8::try_from(sleep_state).unwrap_or(u8::MAX),
            resources,
            prepare_count: 0,
            enable_count: 0,
        };
        if !wakeup.resources.is_empty() {
            let level = self.acpi_power_wakeup_list_init(&wakeup.resources);
            if level < wakeup.sleep_state {
                // "Overriding _PRW sleep state by S%d from power resources"
                wakeup.sleep_state = level;
            }
        }
        Some(wakeup)
    }

    /// `acpi_extract_power_resources(package, start, list)`: every element
    /// from `start` must reference a power resource; duplicates are
    /// skipped; the list is kept in resource order
    /// (`acpi_power_resources_list_add`). `-ENODATA` for a non-reference,
    /// `-ENODEV` for one that names no power resource.
    fn acpi_extract_power_resources(
        &self,
        items: &[Value],
        start: usize,
    ) -> Result<Vec<String>, i32> {
        let mut list: Vec<(u16, String)> = Vec::new();
        for item in items.iter().skip(start) {
            let Value::String(path) = item else {
                return Err(-ENODATA);
            };
            let Some((level, order)) = self.fw.power_resource(path) else {
                return Err(-ENODEV);
            };
            if list.iter().any(|(_, p)| p == path) {
                continue;
            }
            self.acpi_add_power_resource(path, level, order);
            let at = list
                .iter()
                .position(|(o, _)| *o > order)
                .unwrap_or(list.len());
            list.insert(at, (order, path.to_string()));
        }
        Ok(list.into_iter().map(|(_, p)| p).collect())
    }

    /// `acpi_add_power_resource`: registered once; its state is read from
    /// `_STA`, or the resource is turned on if that fails.
    fn acpi_add_power_resource(&self, path: &str, system_level: u8, order: u16) {
        if self.resources.lock().iter().any(|r| r.info.path == path) {
            return;
        }
        let state = match self.get_sta(path) {
            Ok(on) => u8::from(on),
            Err(_) => {
                if self.fw.execute(&format!("{path}._ON"), &[]) == Ok(true) {
                    RES_ON
                } else {
                    ACPI_STATE_UNKNOWN
                }
            }
        };
        let mut resources = self.resources.lock();
        if resources.iter().any(|r| r.info.path == path) {
            return;
        }
        resources.push(Resource {
            info: PowerResource {
                path: String::from(path),
                system_level,
                order,
                ref_count: 0,
                state,
            },
            lock: Arc::new(SleepMutex::new()),
        });
    }

    /// `__get_state`: `_STA` bit 0.
    fn get_sta(&self, path: &str) -> Result<bool, i32> {
        match self.fw.evaluate(&format!("{path}._STA")) {
            Ok(Some(Value::Integer(sta))) => Ok(sta & 1 != 0),
            _ => Err(-ENODEV),
        }
    }

    /// The `resource_lock` of `path`: `-ENODEV` when it is no known resource.
    fn resource_lock(&self, path: &str) -> Result<Arc<SleepMutex>, i32> {
        self.resources
            .lock()
            .iter()
            .find(|r| r.info.path == path)
            .map(|r| r.lock.clone())
            .ok_or(-ENODEV)
    }

    /// `acpi_power_get_state`: the cached state, `_STA` when unknown. Under the
    /// resource's lock.
    fn acpi_power_get_state(&self, path: &str) -> Result<bool, i32> {
        let cached = self
            .resources
            .lock()
            .iter()
            .find(|r| r.info.path == path)
            .map(|r| r.info.state);
        match cached {
            Some(RES_ON) => Ok(true),
            Some(RES_OFF) => Ok(false),
            _ => {
                let on = self.get_sta(path)?;
                self.set_resource(path, |r| r.state = u8::from(on));
                Ok(on)
            }
        }
    }

    fn set_resource<R>(&self, path: &str, f: impl FnOnce(&mut PowerResource) -> R) -> Option<R> {
        self.resources
            .lock()
            .iter_mut()
            .find(|r| r.info.path == path)
            .map(|r| f(&mut r.info))
    }

    /// `acpi_power_wakeup_list_init`: an unreferenced resource that is on
    /// is turned off; the lowest system level of the list is returned.
    fn acpi_power_wakeup_list_init<S: core::ops::Deref<Target = str>>(&self, list: &[S]) -> u8 {
        let mut system_level = 5;
        for path in list {
            let Ok(lock) = self.resource_lock(path) else {
                continue;
            };
            // "Make sure that the power resource state and its reference
            // counter value are consistent with each other."
            let held = lock.lock();
            let refs = self.set_resource(path, |r| (r.ref_count, r.system_level));
            let Some((refs, level)) = refs else {
                continue;
            };
            if held.is_err() {
                system_level = system_level.min(level);
                continue;
            }
            if refs == 0 && self.acpi_power_get_state(path) == Ok(true) {
                let _ = self.__acpi_power_off(path);
            }
            system_level = system_level.min(level);
        }
        system_level
    }

    /// `__acpi_power_on`: `_ON`, state on, or unknown and `-ENODEV`. With
    /// more than one dependent, each is asked to runtime-resume so its
    /// driver can re-initialize the hardware that just got power back.
    fn __acpi_power_on(&self, path: &str) -> i32 {
        if self.fw.execute(&format!("{path}._ON"), &[]) != Ok(true) {
            self.set_resource(path, |r| r.state = ACPI_STATE_UNKNOWN);
            return -ENODEV;
        }
        self.set_resource(path, |r| r.state = RES_ON);
        let resumes: Vec<DependentResume> = self
            .dependents
            .lock()
            .iter()
            .filter(|d| d.resource.as_str() == path)
            .map(|d| d.resume.clone())
            .collect();
        if resumes.len() > 1 {
            for resume in resumes {
                resume();
            }
        }
        0
    }

    /// `acpi_device_power_add_dependent(adev, dev)`: `key` (the dependent
    /// device) joins the dependents of every `_PR0` resource of a
    /// power-manageable `adev`, once each; nothing without `_PR0`. 0.
    pub fn acpi_device_power_add_dependent(
        &self,
        adev: &AcpiDevice,
        key: u64,
        resume: DependentResume,
    ) -> i32 {
        let (manageable, list) = {
            let s = adev.state.lock();
            (
                s.manageable,
                s.states[usize::from(ACPI_STATE_D0)].resources.clone(),
            )
        };
        if !manageable {
            return 0;
        }
        let mut deps = self.dependents.lock();
        for path in list {
            if deps
                .iter()
                .any(|d| d.resource.as_str() == path.as_str() && d.key == key)
            {
                continue;
            }
            deps.push(Dependent {
                resource: path,
                key,
                resume: resume.clone(),
            });
        }
        0
    }

    /// `acpi_device_power_remove_dependent(adev, dev)`.
    pub fn acpi_device_power_remove_dependent(&self, adev: &AcpiDevice, key: u64) {
        let (manageable, list) = {
            let s = adev.state.lock();
            (
                s.manageable,
                s.states[usize::from(ACPI_STATE_D0)].resources.clone(),
            )
        };
        if !manageable {
            return;
        }
        self.dependents
            .lock()
            .retain(|d| !(d.key == key && list.iter().any(|p| p.as_str() == d.resource.as_str())));
    }

    /// The dependents of resource `path` (diagnostics, tests).
    pub fn dependent_count(&self, path: &str) -> usize {
        self.dependents
            .lock()
            .iter()
            .filter(|d| d.resource.as_str() == path)
            .count()
    }

    /// `acpi_turn_off_unused_power_resources`: in reverse registration
    /// order, every resource that is on with no reference is turned off
    /// (`__acpi_power_off`). Only once [`Self::acpi_bus_scan`] counted every
    /// device's references; before that a resource of a device not yet
    /// scanned would look unused.
    pub fn acpi_turn_off_unused_power_resources(&self) {
        if !self.scanned_all.load(Ordering::Acquire) {
            return;
        }
        let unused: Vec<String> = self
            .resources
            .lock()
            .iter()
            .rev()
            .filter(|r| r.info.is_unused())
            .map(|r| r.info.path.clone())
            .collect();
        for path in unused {
            let Ok(lock) = self.resource_lock(&path) else {
                continue;
            };
            let Ok(_held) = lock.lock() else {
                continue;
            };
            if self.set_resource(&path, |r| r.is_unused()) == Some(true) {
                let _ = self.__acpi_power_off(&path);
            }
        }
    }

    /// `acpi_bus_scan(ACPI_ROOT_OBJECT)`'s PM part for every namespace
    /// device (`acpi_add_single_object` + `acpi_bus_init_power`), then, as
    /// `acpi_scan_init` ends, `acpi_turn_off_unused_power_resources`.
    pub fn acpi_bus_scan(&self) {
        for path in self.fw.devices() {
            let _ = self.device(&path);
        }
        self.scanned_all.store(true, Ordering::Release);
        self.acpi_turn_off_unused_power_resources();
    }

    /// `__acpi_power_off`: `_OFF`, state off, or unknown and `-ENODEV`.
    fn __acpi_power_off(&self, path: &str) -> i32 {
        if self.fw.execute(&format!("{path}._OFF"), &[]) != Ok(true) {
            self.set_resource(path, |r| r.state = ACPI_STATE_UNKNOWN);
            return -ENODEV;
        }
        self.set_resource(path, |r| r.state = RES_OFF);
        0
    }

    /// `acpi_power_on`: one more reference; the first runs `_ON`, and the next
    /// one waits for that.
    fn acpi_power_on(&self, path: &str) -> i32 {
        let lock = match self.resource_lock(path) {
            Ok(lock) => lock,
            Err(error) => return error,
        };
        let Ok(_held) = lock.lock() else {
            return -EBUSY;
        };
        let first = self.set_resource(path, |r| {
            r.ref_count += 1;
            r.ref_count == 1
        });
        match first {
            None => -ENODEV,
            Some(false) => 0,
            Some(true) => {
                let result = self.__acpi_power_on(path);
                if result != 0 {
                    self.set_resource(path, |r| r.ref_count -= 1);
                }
                result
            }
        }
    }

    /// `acpi_power_off`: one reference less; the last runs `_OFF`, and who
    /// needs the resource again waits for that.
    fn acpi_power_off(&self, path: &str) -> i32 {
        let lock = match self.resource_lock(path) {
            Ok(lock) => lock,
            Err(error) => return error,
        };
        let Ok(_held) = lock.lock() else {
            return -EBUSY;
        };
        let last = self.set_resource(path, |r| {
            if r.ref_count == 0 {
                return None;
            }
            r.ref_count -= 1;
            Some(r.ref_count == 0)
        });
        match last {
            None => -ENODEV,
            Some(None) | Some(Some(false)) => 0,
            Some(Some(true)) => {
                let result = self.__acpi_power_off(path);
                if result != 0 {
                    self.set_resource(path, |r| r.ref_count += 1);
                }
                result
            }
        }
    }

    /// `acpi_power_on_list`: in order; on failure the ones already on are
    /// turned off again, in reverse.
    fn acpi_power_on_list<S: core::ops::Deref<Target = str>>(&self, list: &[S]) -> i32 {
        for (i, path) in list.iter().enumerate() {
            let result = self.acpi_power_on(path);
            if result != 0 {
                for done in list[..i].iter().rev() {
                    let _ = self.acpi_power_off(done);
                }
                return result;
            }
        }
        0
    }

    /// `acpi_power_off_list`: in reverse order; on failure the ones already
    /// off are turned on again.
    fn acpi_power_off_list<S: core::ops::Deref<Target = str>>(&self, list: &[S]) -> i32 {
        for (i, path) in list.iter().enumerate().rev() {
            let result = self.acpi_power_off(path);
            if result != 0 {
                for done in &list[i + 1..] {
                    let _ = self.acpi_power_on(done);
                }
                return result;
            }
        }
        0
    }

    /// `acpi_power_get_list_state`: on iff every resource is on.
    fn acpi_power_get_list_state<S: core::ops::Deref<Target = str>>(
        &self,
        list: &[S],
    ) -> Result<bool, i32> {
        for path in list {
            let lock = self.resource_lock(path)?;
            let _held = lock.lock().map_err(|_| -EBUSY)?;
            if !self.acpi_power_get_state(path)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    // ── device_pm.c / power.c: D-states ───────────────────────────────

    /// `acpi_power_get_inferred_state`: the first D-state whose resources
    /// are all on, else D3cold (when valid) or D3hot.
    fn acpi_power_get_inferred_state(&self, dev: &AcpiDevice) -> Result<u8, i32> {
        let s = dev.state.lock().clone();
        for i in ACPI_STATE_D0..=ACPI_STATE_D3_HOT {
            let list = &s.states[usize::from(i)].resources;
            if list.is_empty() {
                continue;
            }
            if self.acpi_power_get_list_state(list)? {
                return Ok(i);
            }
        }
        Ok(if s.states[usize::from(ACPI_STATE_D3_COLD)].valid {
            ACPI_STATE_D3_COLD
        } else {
            ACPI_STATE_D3_HOT
        })
    }

    /// `acpi_dev_pm_explicit_get`: `_PSC`.
    fn acpi_dev_pm_explicit_get(&self, dev: &AcpiDevice) -> Result<u8, i32> {
        match self.fw.evaluate(&dev.method("_PSC")) {
            Ok(Some(Value::Integer(psc))) if psc <= u64::from(ACPI_STATE_D3_COLD) => Ok(psc as u8),
            _ => Err(-ENODEV),
        }
    }

    /// `acpi_dev_parent(adev)`'s power state, D0 without a parent device.
    fn parent_state(&self, dev: &AcpiDevice) -> Option<u8> {
        let (parent, _) = dev.path.rsplit_once('.')?;
        if parent.is_empty() || parent == "\\" || parent == "\\_SB" {
            return None;
        }
        self.device(parent).map(|p| p.power_state())
    }

    /// `acpi_device_get_power`.
    pub fn acpi_device_get_power(&self, dev: &AcpiDevice) -> Result<u8, i32> {
        let (manageable, power_resources, explicit_get) = {
            let s = dev.state.lock();
            (s.manageable, s.power_resources, s.explicit_get)
        };
        if !manageable {
            return Ok(self.parent_state(dev).unwrap_or(ACPI_STATE_D0));
        }
        let mut result = ACPI_STATE_UNKNOWN;
        if power_resources {
            result = self.acpi_power_get_inferred_state(dev)?;
        }
        if explicit_get {
            let psc = self.acpi_dev_pm_explicit_get(dev)?;
            // Shared power resources may infer a shallower state than the
            // device's own; pre-ACPI 4.0 firmware has no D3cold.
            if result != ACPI_STATE_UNKNOWN && psc > result && psc < ACPI_STATE_D3_COLD {
                result = psc;
            } else if result == ACPI_STATE_UNKNOWN {
                result = if psc > ACPI_STATE_D2 {
                    ACPI_STATE_D3_HOT
                } else {
                    psc
                };
            }
        }
        Ok(result)
    }

    /// `acpi_dev_pm_explicit_set`: `_PSx` when the state has one.
    fn acpi_dev_pm_explicit_set(&self, dev: &AcpiDevice, state: u8) -> i32 {
        let explicit = dev.state.lock().states[usize::from(state)].explicit_set;
        if explicit
            && self
                .fw
                .execute(&dev.method(&format!("_PS{state}")), &[])
                .is_err()
        {
            return -ENODEV;
        }
        0
    }

    /// `acpi_power_transition`: reference the target state's resources,
    /// then drop the current state's.
    fn acpi_power_transition(&self, dev: &AcpiDevice, state: u8) -> i32 {
        if state > ACPI_STATE_D3_COLD {
            return -EINVAL;
        }
        let s = dev.state.lock().clone();
        if s.state == state || !s.manageable {
            return 0;
        }
        if s.state > ACPI_STATE_D3_COLD {
            return -ENODEV;
        }
        let mut result = 0;
        if state < ACPI_STATE_D3_COLD {
            result = self.acpi_power_on_list(&s.states[usize::from(state)].resources);
        }
        if result == 0 && s.state < ACPI_STATE_D3_COLD {
            let _ = self.acpi_power_off_list(&s.states[usize::from(s.state)].resources);
        }
        dev.state.lock().state = if result != 0 {
            ACPI_STATE_UNKNOWN
        } else {
            state
        };
        result
    }

    /// `acpi_device_set_power`.
    pub fn acpi_device_set_power(&self, dev: &AcpiDevice, state: u8) -> i32 {
        let s = dev.state.lock().clone();
        if !s.manageable || state > ACPI_STATE_D3_COLD {
            return -EINVAL;
        }
        let mut target_state = state;
        let mut state = state;
        if state > ACPI_STATE_D0 && state == s.state {
            return 0;
        }
        if state == ACPI_STATE_D3_COLD {
            // _PS3 first, then drop the power resources.
            state = ACPI_STATE_D3_HOT;
            if !s.states[usize::from(ACPI_STATE_D3_COLD)].valid {
                target_state = state;
            }
        } else if !s.states[usize::from(state)].valid {
            return -ENODEV;
        }
        if let Some(parent) = self.parent_state(dev) {
            if parent <= ACPI_STATE_D3_COLD && state < parent {
                return -ENODEV;
            }
        }
        let mut result;
        if state > ACPI_STATE_D0 {
            if s.state <= ACPI_STATE_D3_COLD && state < s.state {
                return -ENODEV;
            }
            result = 0;
            // D3hot -> D3cold: _PS3 has run already.
            if s.state < ACPI_STATE_D3_HOT || s.state > ACPI_STATE_D3_COLD {
                result = self.acpi_dev_pm_explicit_set(dev, state);
            }
            if result == 0 && s.power_resources {
                result = self.acpi_power_transition(dev, target_state);
            }
        } else {
            let cur_state = s.state;
            if s.power_resources {
                result = self.acpi_power_transition(dev, ACPI_STATE_D0);
                if result != 0 {
                    return result;
                }
            }
            if cur_state == ACPI_STATE_D0 {
                if !s.explicit_get {
                    return 0;
                }
                // _PS0 only if _PSC says the firmware moved the device.
                match self.acpi_dev_pm_explicit_get(dev) {
                    Ok(psc) if psc != ACPI_STATE_D0 => {}
                    _ => return 0,
                }
            }
            result = self.acpi_dev_pm_explicit_set(dev, ACPI_STATE_D0);
        }
        if result == 0 {
            dev.state.lock().state = target_state;
        }
        result
    }

    /// `acpi_device_fix_up_power`: a device without `_PSC` and power resources counts
    /// as being in D0. Run its `_PS0`, for a firmware that left it off.
    pub fn acpi_device_fix_up_power(&self, dev: &AcpiDevice) -> i32 {
        let s = dev.state.lock().clone();
        if s.power_resources || s.explicit_get || s.state != ACPI_STATE_D0 {
            return 0;
        }
        self.acpi_dev_pm_explicit_set(dev, ACPI_STATE_D0)
    }

    /// `acpi_device_init_power`.
    fn acpi_device_init_power(&self, dev: &AcpiDevice) -> i32 {
        let mut state = match self.acpi_device_get_power(dev) {
            Ok(state) => state,
            Err(e) => return e,
        };
        let power_resources = dev.state.lock().power_resources;
        if state < ACPI_STATE_D3_COLD && power_resources {
            // Reference count the power resources.
            let list = dev.state.lock().states[usize::from(state)]
                .resources
                .clone();
            let result = self.acpi_power_on_list(&list);
            if result != 0 {
                return result;
            }
            if state == ACPI_STATE_D0 {
                let result = self.acpi_dev_pm_explicit_set(dev, state);
                if result != 0 {
                    return result;
                }
            }
        } else if state == ACPI_STATE_UNKNOWN {
            // No power resources and no _PSC: assume what the BIOS left, D0.
            state = ACPI_STATE_D0;
        }
        dev.state.lock().state = state;
        0
    }

    /// `acpi_bus_init_power`: once; a device that is absent or whose state
    /// cannot be read loses ACPI PM.
    pub fn acpi_bus_init_power(&self, dev: &AcpiDevice) -> i32 {
        if dev.power_state() != ACPI_STATE_UNKNOWN {
            return 0;
        }
        let present = match self.fw.evaluate(&dev.method("_STA")) {
            Ok(None) => true,
            Ok(Some(Value::Integer(sta))) => sta & 1 != 0,
            _ => false,
        };
        let result = if present {
            self.acpi_device_init_power(dev)
        } else {
            -ENXIO
        };
        if result != 0 {
            let mut s = dev.state.lock();
            s.manageable = false;
            s.state = ACPI_D_STATE_INVALID;
        }
        result
    }

    /// `acpi_device_update_power(adev, NULL)`.
    pub fn acpi_device_update_power(&self, dev: &AcpiDevice) -> i32 {
        if dev.power_state() == ACPI_STATE_UNKNOWN {
            return self.acpi_bus_init_power(dev);
        }
        let mut state = match self.acpi_device_get_power(dev) {
            Ok(state) => state,
            Err(e) => return e,
        };
        let s = dev.state.lock().clone();
        if state == ACPI_STATE_UNKNOWN {
            state = ACPI_STATE_D0;
            let result = self.acpi_device_set_power(dev, state);
            if result != 0 {
                return result;
            }
        } else if s.power_resources {
            // Reference count the resources of the state found.
            let result = self.acpi_power_transition(dev, state);
            if result != 0 {
                return result;
            }
        }
        dev.state.lock().state = state;
        0
    }

    /// `acpi_dev_power_state_for_wake(adev)`: the deepest state from which the
    /// device can wake the running system (`_S0W`). `None` without an answer
    /// (`ACPI_STATE_UNKNOWN`).
    pub fn acpi_dev_power_state_for_wake(&self, dev: &AcpiDevice) -> Option<u8> {
        match self.fw.evaluate(&dev.method("_S0W")) {
            Ok(Some(Value::Integer(state))) => u8::try_from(state).ok(),
            _ => None,
        }
    }

    /// `acpi_dev_pm_get_state(dev, adev, target_state, &d_min, &d_max)`:
    /// `may_wakeup` is `device_may_wakeup(dev)` of the physical device and
    /// `wake_irq` whether it has a wake IRQ (`dev->power.wakeirq`), which
    /// at S0 makes `_S0W` decide even without a `_PRW` GPE.
    pub fn acpi_dev_pm_get_state(
        &self,
        dev: &AcpiDevice,
        may_wakeup: bool,
        target_state: u8,
    ) -> Result<(u8, u8), i32> {
        self.acpi_dev_pm_get_state_irq(dev, may_wakeup, false, target_state)
    }

    /// [`Self::acpi_dev_pm_get_state`] with the device's wake IRQ.
    pub fn acpi_dev_pm_get_state_irq(
        &self,
        dev: &AcpiDevice,
        may_wakeup: bool,
        wake_irq: bool,
        target_state: u8,
    ) -> Result<(u8, u8), i32> {
        let mut d_min = ACPI_STATE_D0;
        let mut d_max = ACPI_STATE_D3_COLD;
        let mut has_sxd = false;
        let wakeup_info = dev.wakeup();
        let valid = |state: u8| dev.state_valid(state);
        let wakeup;
        if target_state > ACPI_STATE_S0 {
            let mut ret = u64::from(d_min);
            match self.fw.evaluate(&dev.method(&format!("_S{target_state}D"))) {
                Ok(None) => {}
                Ok(Some(Value::Integer(v))) => {
                    ret = v;
                    has_sxd = true;
                }
                _ => return Err(-ENODATA),
            }
            if ret > u64::from(ACPI_STATE_D3_COLD) {
                return Err(-ENODATA);
            }
            let mut ret = ret as u8;
            // Legacy firmware returns 3 for both D3hot and D3cold.
            if !valid(ret) {
                if ret == ACPI_STATE_D3_HOT {
                    ret = ACPI_STATE_D3_COLD;
                } else {
                    return Err(-ENODATA);
                }
            }
            d_min = ret;
            wakeup = may_wakeup
                && wakeup_info
                    .as_ref()
                    .is_some_and(|w| w.valid && w.sleep_state >= target_state);
        } else if may_wakeup && wake_irq {
            // ExclusiveAndWake / SharedAndWake IRQs are managed by the PM
            // core (dev_pm_set_wake_irq); _S0W gives their wake D-state.
            wakeup = true;
        } else {
            wakeup = wakeup_info.as_ref().is_some_and(|w| w.valid);
        }
        if wakeup {
            match self.fw.evaluate(&dev.method(&format!("_S{target_state}W"))) {
                Ok(None) => {
                    // No _SxW: never deeper than _SxD.
                    if has_sxd && target_state > ACPI_STATE_S0 {
                        d_max = d_min;
                    }
                }
                Ok(Some(Value::Integer(v))) if v <= u64::from(ACPI_STATE_D3_COLD) => {
                    let mut ret = v as u8;
                    if !valid(ret) {
                        ret = ACPI_STATE_D3_COLD;
                    }
                    d_max = ret.max(d_min);
                }
                _ => return Err(-ENODATA),
            }
        }
        Ok((d_min, d_max))
    }

    /// `acpi_pm_device_sleep_state(dev, NULL, d_max_in)` for the system's
    /// [`acpi_target_system_state`]: the deepest valid state up to
    /// `d_max_in`, or a negative errno.
    pub fn acpi_pm_device_sleep_state(
        &self,
        dev: &AcpiDevice,
        may_wakeup: bool,
        d_max_in: u8,
    ) -> i32 {
        self.acpi_pm_device_sleep_state_qos(dev, may_wakeup, false, false, d_max_in)
    }

    /// [`Self::acpi_pm_device_sleep_state`] with the physical device's wake
    /// IRQ and PM QoS: `no_power_off` (`dev_pm_qos_flags(dev,
    /// PM_QOS_FLAG_NO_POWER_OFF) == PM_QOS_FLAGS_ALL`) caps a `d_max_in`
    /// deeper than D2 at D2.
    pub fn acpi_pm_device_sleep_state_qos(
        &self,
        dev: &AcpiDevice,
        may_wakeup: bool,
        wake_irq: bool,
        no_power_off: bool,
        d_max_in: u8,
    ) -> i32 {
        if d_max_in > ACPI_STATE_D3_COLD {
            return -EINVAL;
        }
        let d_max_in = if d_max_in > ACPI_STATE_D2 && no_power_off {
            ACPI_STATE_D2
        } else {
            d_max_in
        };
        let (d_min, mut d_max) = match self.acpi_dev_pm_get_state_irq(
            dev,
            may_wakeup,
            wake_irq,
            acpi_target_system_state(),
        ) {
            Ok(range) => range,
            Err(e) => return e,
        };
        if d_max_in < d_min {
            return -EINVAL;
        }
        if d_max > d_max_in {
            d_max = d_max_in;
            while d_max > d_min {
                if dev.state_valid(d_max) {
                    break;
                }
                d_max -= 1;
            }
        }
        i32::from(d_max)
    }

    // ── power.c / device_pm.c: wakeup ─────────────────────────────────

    /// `acpi_device_sleep_wake(dev, enable, sleep_state, dev_state)`:
    /// `_DSW`, else `_PSW`, else nothing; a failure clears
    /// `wakeup.flags.valid` and is `-ENODEV`.
    pub fn acpi_device_sleep_wake(
        &self,
        dev: &AcpiDevice,
        enable: u8,
        sleep_state: u8,
        dev_state: u8,
    ) -> i32 {
        let args = [
            Value::Integer(u64::from(enable)),
            Value::Integer(u64::from(sleep_state)),
            Value::Integer(u64::from(dev_state)),
        ];
        match self.fw.execute(&dev.method("_DSW"), &args) {
            Ok(true) => return 0,
            Ok(false) => {}
            Err(()) => {
                dev.invalidate_wakeup();
                return -ENODEV;
            }
        }
        if self
            .fw
            .execute(&dev.method("_PSW"), &[Value::Integer(u64::from(enable))])
            .is_err()
        {
            dev.invalidate_wakeup();
            return -ENODEV;
        }
        0
    }

    /// `acpi_enable_wakeup_device_power(dev, sleep_state)`: the first
    /// preparation turns the wake power resources on and runs
    /// `_DSW(1, sleep_state, 3)`.
    pub fn acpi_enable_wakeup_device_power(&self, dev: &AcpiDevice, sleep_state: u8) -> i32 {
        let Ok(_wakeup) = self.wakeup_lock.lock() else {
            return -EBUSY;
        };
        let resources = {
            let mut s = dev.state.lock();
            let Some(w) = s.wakeup.as_mut().filter(|w| w.valid) else {
                return -EINVAL;
            };
            w.prepare_count += 1;
            if w.prepare_count > 1 {
                return 0;
            }
            w.resources.clone()
        };
        let err = self.acpi_power_on_list(&resources);
        if err != 0 {
            dev.invalidate_wakeup();
            return err;
        }
        // 3: the device may be put into any power state afterwards.
        let err = self.acpi_device_sleep_wake(dev, 1, sleep_state, 3);
        if err != 0 {
            let _ = self.acpi_power_off_list(&resources);
            if let Some(w) = dev.state.lock().wakeup.as_mut() {
                w.prepare_count = 0;
            }
        }
        err
    }

    /// `acpi_disable_wakeup_device_power(dev)`: the last undo runs
    /// `_DSW(0, 0, 0)` and turns every wake resource off.
    pub fn acpi_disable_wakeup_device_power(&self, dev: &AcpiDevice) -> i32 {
        let Ok(_wakeup) = self.wakeup_lock.lock() else {
            return -EBUSY;
        };
        let resources = {
            let mut s = dev.state.lock();
            let Some(w) = s.wakeup.as_mut().filter(|w| w.valid) else {
                return -EINVAL;
            };
            if w.prepare_count == 0 {
                return 0;
            }
            w.prepare_count -= 1;
            if w.prepare_count > 0 {
                return 0;
            }
            w.resources.clone()
        };
        let mut err = self.acpi_device_sleep_wake(dev, 0, 0, 0);
        if err != 0 {
            return err;
        }
        for path in &resources {
            let ret = self.acpi_power_off(path);
            if ret != 0 && err == 0 {
                err = ret;
            }
        }
        if err != 0 {
            dev.invalidate_wakeup();
        }
        err
    }

    /// `__acpi_device_wakeup_enable(adev, target_state)`.
    pub fn acpi_device_wakeup_enable(&self, dev: &AcpiDevice, target_state: u8) -> i32 {
        let Ok(_wakeup) = self.wakeup_lock.lock() else {
            return -EBUSY;
        };
        let enabled = dev.wakeup().map_or(0, |w| w.enable_count);
        // Re-run the preparation in case it depends on subordinate devices.
        if enabled > 0 {
            let _ = self.acpi_disable_wakeup_device_power(dev);
        }
        let error = self.acpi_enable_wakeup_device_power(dev, target_state);
        // A GPE block device's GPE is never installed (see the module doc).
        let Some(gpe) = dev
            .wakeup()
            .filter(|w| w.gpe_device.is_none())
            .map(|w| w.gpe)
        else {
            return error;
        };
        if error != 0 {
            if enabled > 0 {
                self.fw.disable_gpe(gpe);
                if let Some(w) = dev.state.lock().wakeup.as_mut() {
                    w.enable_count = 0;
                }
            }
            return error;
        }
        if enabled == 0 && !self.fw.enable_gpe(gpe) {
            let _ = self.acpi_disable_wakeup_device_power(dev);
            return -EIO;
        }
        if let Some(w) = dev.state.lock().wakeup.as_mut() {
            w.enable_count = w.enable_count.saturating_add(1);
        }
        0
    }

    /// `acpi_device_wakeup_disable(adev)`.
    pub fn acpi_device_wakeup_disable(&self, dev: &AcpiDevice) {
        let Ok(_wakeup) = self.wakeup_lock.lock() else {
            return;
        };
        let Some(w) = dev.wakeup() else {
            return;
        };
        if w.enable_count == 0 {
            return;
        }
        self.fw.disable_gpe(w.gpe);
        let _ = self.acpi_disable_wakeup_device_power(dev);
        if let Some(w) = dev.state.lock().wakeup.as_mut() {
            w.enable_count = w.enable_count.saturating_sub(1);
        }
    }

    /// `acpi_pm_set_device_wakeup(dev, enable)` for the device's ACPI
    /// companion (`None`: `-ENODEV`).
    pub fn acpi_pm_set_device_wakeup(&self, dev: Option<&AcpiDevice>, enable: bool) -> i32 {
        let Some(dev) = dev else {
            return -ENODEV;
        };
        if !dev.can_wakeup() {
            return -EINVAL;
        }
        if !enable {
            self.acpi_device_wakeup_disable(dev);
            return 0;
        }
        self.acpi_device_wakeup_enable(dev, acpi_target_system_state())
    }

    // ── device_pm.c: wake notifications ───────────────────────────────

    /// Whether this is the machine's namespace ([`Self::firmware`]), whose
    /// devices' notifications come from the AML interpreter.
    fn is_firmware(&self) -> bool {
        FIRMWARE.get().is_some_and(|f| core::ptr::eq(self, &**f))
    }

    /// `acpi_add_pm_notifier(adev, dev, func)`: the device's system notify
    /// handler (`acpi_install_notify_handler(.., acpi_pm_notify_handler)`,
    /// an AML `Notify` handler for the firmware's namespace) with `func` as
    /// its wakeup context. `-EEXIST`-free: a second call replaces `func`
    /// and keeps the one handler.
    pub fn acpi_add_pm_notifier(&self, adev: &AcpiDevice, func: WakeNotify) {
        let fresh = adev.notifier.lock().replace(func).is_none();
        if fresh && self.is_firmware() {
            narf_aml::sync::register_notify_handler(adev.path(), acpi_pm_notify_handler);
        }
    }

    /// `acpi_remove_pm_notifier(adev)`.
    pub fn acpi_remove_pm_notifier(&self, adev: &AcpiDevice) {
        if adev.notifier.lock().take().is_some() && self.is_firmware() {
            let _ = narf_aml::sync::unregister_notify_handler(adev.path(), acpi_pm_notify_handler);
        }
    }

    /// `acpi_pm_notify_handler(handle, val)` for the device at `path`:
    /// only `ACPI_NOTIFY_DEVICE_WAKE` (2), and only with a notifier, runs
    /// the wakeup context. (`pm_wakeup_ws_event(adev->wakeup.ws, ..)` has
    /// no target: NARF keeps no wakeup source for ACPI devices.) Returns
    /// whether a context ran.
    pub fn acpi_pm_notify(&self, path: &str, value: u64) -> bool {
        if value != ACPI_NOTIFY_DEVICE_WAKE {
            return false;
        }
        let Some(adev) = self
            .devices
            .lock()
            .iter()
            .find(|d| d.path.as_str() == path)
            .cloned()
        else {
            return false;
        };
        let func = adev.notifier.lock().clone();
        match func {
            Some(func) => {
                func();
                true
            }
            None => false,
        }
    }

    /// ACPICA's implicit notify for `gpe` (`ACPI_GPE_DISPATCH_NOTIFY`,
    /// set up by `acpi_setup_gpe_for_wake` for a GPE without a `_Lxx` /
    /// `_Exx` method): `ACPI_NOTIFY_DEVICE_WAKE` to every device on the
    /// GPE's notify list, i.e. every scanned device whose valid `_PRW`
    /// names this FADT GPE (`acpi_ev_asynch_execute_gpe_method`). Returns
    /// whether the GPE has such devices (ACPICA disables a GPE that has
    /// neither a method nor a notify list).
    pub fn acpi_ev_implicit_notify(&self, gpe: u32) -> bool {
        let targets: Vec<String> = self
            .devices
            .lock()
            .iter()
            .filter(|d| {
                d.wakeup()
                    .is_some_and(|w| w.valid && w.gpe_device.is_none() && w.gpe == gpe)
            })
            .map(|d| String::from(d.path.as_str()))
            .collect();
        for path in &targets {
            if self.is_firmware() {
                // The OS notify handlers (acpi_pm_notify_handler among them).
                narf_aml::sync::dispatch_notify(path, ACPI_NOTIFY_DEVICE_WAKE);
            } else {
                self.acpi_pm_notify(path, ACPI_NOTIFY_DEVICE_WAKE);
            }
        }
        !targets.is_empty()
    }

    /// Whether the GPE has a notify list: a scanned device whose valid
    /// `_PRW` names this FADT GPE (`acpi_setup_gpe_for_wake` sets ACPICA's
    /// `ACPI_GPE_DISPATCH_NOTIFY`).
    pub fn gpe_has_notify(&self, gpe: u32) -> bool {
        self.devices.lock().iter().any(|d| {
            d.wakeup()
                .is_some_and(|w| w.valid && w.gpe_device.is_none() && w.gpe == gpe)
        })
    }

    // ── wakeup.c / sleep.c ────────────────────────────────────────────

    fn wakeup_devices(&self, sleep_state: u8) -> Vec<(TcbArc<AcpiDevice>, u32)> {
        let devices: Vec<TcbArc<AcpiDevice>> = self.devices.lock().iter().cloned().collect();
        devices
            .into_iter()
            .filter_map(|d| {
                let w = d.wakeup()?;
                (w.valid
                    && w.gpe_device.is_none()
                    && sleep_state <= w.sleep_state
                    && w.prepare_count > 0)
                    .then_some((d, w.gpe))
            })
            .collect()
    }

    /// `acpi_enable_wakeup_devices(sleep_state)`: the wake mask bit of
    /// every device whose wakeup power is prepared and that can wake from
    /// `sleep_state`.
    pub fn acpi_enable_wakeup_devices(&self, sleep_state: u8) {
        for (_, gpe) in self.wakeup_devices(sleep_state) {
            self.fw.set_gpe_wake_mask(gpe, true);
        }
    }

    /// `acpi_disable_wakeup_devices(sleep_state)`.
    pub fn acpi_disable_wakeup_devices(&self, sleep_state: u8) {
        for (_, gpe) in self.wakeup_devices(sleep_state) {
            self.fw.set_gpe_wake_mask(gpe, false);
        }
    }

    /// `acpi_enter_sleep_state_prep(sleep_state)`: `\_PTS(state)` (absence
    /// is fine), then `\_SST(indicator)`.
    pub fn acpi_enter_sleep_state_prep(&self, sleep_state: u8) -> i32 {
        if self
            .fw
            .execute("\\_PTS", &[Value::Integer(u64::from(sleep_state))])
            .is_err()
        {
            return -EIO;
        }
        let _ = self
            .fw
            .execute("\\_SST", &[Value::Integer(sst_value(sleep_state))]);
        0
    }

    /// `acpi_sleep_prepare(acpi_state)`: wake devices armed for the state,
    /// then `_PTS` / `_SST`. (The S3 waking vector stays with
    /// [`crate::suspend`].)
    pub fn acpi_sleep_prepare(&self, sleep_state: u8) -> i32 {
        self.acpi_enable_wakeup_devices(sleep_state);
        self.acpi_enter_sleep_state_prep(sleep_state)
    }

    /// `acpi_power_off_prepare`: `acpi_sleep_prepare(ACPI_STATE_S5)`, then
    /// `acpi_disable_all_gpes()` (only the wake mask comes back, in
    /// [`acpi_power_off`]).
    pub fn acpi_power_off_prepare(&self) {
        let _ = self.acpi_sleep_prepare(ACPI_STATE_S5);
        self.fw.disable_all_gpes();
    }
}

/// `ACPI_NOTIFY_DEVICE_WAKE`.
pub const ACPI_NOTIFY_DEVICE_WAKE: u64 = 2;

/// `acpi_pm_notify_handler` as the AML `Notify` handler of the firmware
/// namespace's devices.
fn acpi_pm_notify_handler(target: &str, value: u64) {
    if let Some(pm) = FIRMWARE.get() {
        pm.acpi_pm_notify(target, value);
    }
}

/// The machine namespace's ACPI device at `path` if it has been scanned
/// already (no scan is started; `None` before [`AcpiPm::firmware`] exists).
pub fn cached_firmware_device(path: &str) -> Option<TcbArc<AcpiDevice>> {
    FIRMWARE
        .get()?
        .devices
        .lock()
        .iter()
        .find(|d| d.path.as_str() == path)
        .cloned()
}

/// Drop the machine namespace's cached ACPI device at `path` (fixtures
/// whose scoped namespace ends).
#[doc(hidden)]
pub fn __test_forget_firmware_device(path: &str) {
    if let Some(pm) = FIRMWARE.get() {
        pm.devices.lock().retain(|d| d.path.as_str() != path);
    }
}

/// ACPICA's implicit notify for an SCI's GPE without a `_Lxx` / `_Exx`
/// method (the platform's GPE dispatch calls this): see
/// [`AcpiPm::acpi_ev_implicit_notify`]. `false` before any ACPI device was
/// scanned.
pub fn acpi_ev_implicit_notify(gpe: u32) -> bool {
    FIRMWARE
        .get()
        .is_some_and(|pm| pm.acpi_ev_implicit_notify(gpe))
}

/// [`AcpiPm::gpe_has_notify`] for the firmware's devices; `false` before
/// any ACPI device was scanned.
pub fn gpe_has_notify(gpe: u32) -> bool {
    FIRMWARE.get().is_some_and(|pm| pm.gpe_has_notify(gpe))
}

/// `acpi_power_off`: `acpi_enter_sleep_state(ACPI_STATE_S5)` with the
/// `\_S5` sleep types (`acpi_hw_legacy_sleep`: GPEs off, status cleared,
/// wake GPEs on, then SLP_TYP and SLP_EN). Returns only if the platform did
/// not power off.
///
/// # Safety
/// [`AcpiPm::acpi_power_off_prepare`] ran; nothing that must survive is
/// left unsaved.
#[cfg(target_arch = "x86_64")]
pub unsafe fn acpi_power_off(slp_typ_a: u8, slp_typ_b: u8) {
    // SAFETY: `local_irq_disable()`; the transition never returns to
    // code that expects them back on, and forwarded caller contract.
    unsafe {
        narf_arch::disable_interrupts();
        narf_acpi::acpi_hw_legacy_sleep(slp_typ_a, slp_typ_b);
    }
}

#[path = "acpi_device_pm_tests.rs"]
pub(crate) mod tests;
