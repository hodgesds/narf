// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The ACPI platform of a PCI function: Linux `drivers/pci/pci-acpi.c`
//! `acpi_pci_wakeup` (with `acpi_pci_propagate_wakeup`),
//! `acpi_pci_power_manageable`, `acpi_pci_set_power_state`,
//! `acpi_pci_get_power_state`, `acpi_pci_refresh_power_state`,
//! `acpi_pci_choose_state` and the wake half of `pci_acpi_setup`, as the
//! [`PciPlatformWake`] behind [`crate::pci_pm::PciDevPm`]
//! (`platform_pci_*` in `drivers/pci/pci.c`).
//!
//! The function's ACPI companion (`ACPI_COMPANION(&pdev->dev)`,
//! `acpi_pci_find_companion`) and those of its upstream bridges and host
//! bridge are matched once, from the real PCI topology against the exact
//! namespace (`_SEG`/`_BBN` of a PNP0A03/PNP0A08 root, then `_ADR` per hop,
//! [`crate::pci_wake::match_namespace`]). Every firmware call runs under
//! the platform's delegated Power grant ([`crate::pci_wake`]); without it,
//! or without an ACPI root for the function, there is no ACPI platform and
//! the PCI layer behaves as Linux does with `acpi_pci_disabled`.

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::{TcbString, TcbVec};

use narf_aml::Value;
use narf_bus::{BusDevice, BusDeviceCap};
use narf_capabilities::{Cap, Grant, Write};

use crate::acpi_device_pm::{
    AcpiDevice, AcpiFirmware, AcpiPm, ACPI_STATE_D0, ACPI_STATE_D1, ACPI_STATE_D2,
    ACPI_STATE_D3_COLD, ACPI_STATE_D3_HOT, ACPI_STATE_S0, ACPI_STATE_UNKNOWN,
};
use crate::pci_pm::{FirmwareDelays, PciPlatformWake, PciState};
use crate::pci_sysfs_acpi::PCI_ACPI_DSM_GUID;
use crate::pci_wake::{self, Namespace, PowerOp, Topology, WakeError};
use crate::Power;
use narf_lib::tcb_arena::{TcbArc, TcbWeak};

const ENODEV: i32 = 19;
const EPERM: i32 = 1;
/// `ACPI_ADR_SPACE_PCI_CONFIG`, `ACPI_REG_DISCONNECT` / `ACPI_REG_CONNECT`.
const ACPI_ADR_SPACE_PCI_CONFIG: u64 = 2;

/// [`pci_wake::Namespace`] over an [`AcpiFirmware`].
struct FwNamespace<'a>(&'a dyn AcpiFirmware);

impl Namespace for FwNamespace<'_> {
    fn devices(&self) -> Vec<String> {
        self.0.devices()
    }
    fn exists(&self, path: &str) -> bool {
        self.0.exists(path)
    }
    fn object(&self, path: &str) -> Result<Option<Value>, WakeError> {
        self.0.evaluate(path).map_err(|_| WakeError::Firmware)
    }
    fn execute(&self, path: &str, args: &[Value]) -> Result<bool, WakeError> {
        self.0.execute(path, args).map_err(|_| WakeError::Firmware)
    }
}

/// One PCI function's ACPI platform.
pub struct AcpiPciPlatform {
    pm: Arc<AcpiPm>,
    platform: Cap<Power, Grant>,
    device: BusDevice,
    /// `ACPI_COMPANION(&pdev->dev)`.
    companion: Option<TcbArc<AcpiDevice>>,
    /// The companions `acpi_pci_propagate_wakeup` walks: the upstream
    /// bridges' (nearest first), then the host bridge's.
    upstream: TcbVec<TcbArc<AcpiDevice>>,
    /// `pci_acpi_optimize_delay`, read once.
    delays: FirmwareDelays,
}

/// `pci_acpi_optimize_delay` for the companion at `path`, below the host bridge
/// at `root`.
fn optimize_delay(fw: &dyn AcpiFirmware, root: &str, path: &str) -> FirmwareDelays {
    /// `DSM_PCI_POWER_ON_RESET_DELAY`, `DSM_PCI_DEVICE_READINESS_DURATIONS`.
    const RESET_DELAY: u64 = 8;
    const READINESS: u64 = 9;
    /// `PCI_PM_D3COLD_WAIT`, `PCI_PM_D3HOT_WAIT`.
    const D3COLD_WAIT_MS: u64 = 100;
    const D3HOT_WAIT_MS: u64 = 10;
    let dsm = |device, function| fw.evaluate_dsm(device, PCI_ACPI_DSM_GUID, 3, function);
    let mut delays = FirmwareDelays::default();
    // `ignore_reset_delay`: the firmware waited for every function itself.
    if matches!(dsm(root, RESET_DELAY), Some(Value::Integer(1))) {
        delays.d3cold_ms = Some(0);
    }
    if let Some(Value::Package(durations)) = dsm(path, READINESS) {
        if let [reset, _, _, d3hot, _] = durations.as_slice() {
            // In microseconds, and only where that is less than the default.
            let less = |value: &Value, default| match value {
                Value::Integer(us) => Some(us / 1_000).filter(|ms| *ms < default),
                _ => None,
            };
            delays.d3cold_ms = less(reset, D3COLD_WAIT_MS).or(delays.d3cold_ms);
            delays.d3hot_ms = less(d3hot, D3HOT_WAIT_MS);
        }
    }
    delays
}

impl fmt::Debug for AcpiPciPlatform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcpiPciPlatform")
            .field("device", &self.device)
            .field("companion", &self.companion.as_ref().map(|c| c.path()))
            .field(
                "upstream",
                &self.upstream.iter().map(|c| c.path()).collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

impl AcpiPciPlatform {
    /// The function's ACPI platform over the machine's firmware
    /// ([`AcpiPm::firmware`]): `None` without the delegated Power grant or
    /// an ACPI root bridge for its segment and root bus.
    pub fn new(endpoint: &Cap<BusDeviceCap, Write>, device: BusDevice) -> Option<TcbArc<Self>> {
        let platform = pci_wake::delegated_authority().ok()?;
        let (segment, root_bus, hops) = endpoint.invoke(Topology(&device)).ok()?.ok()?;
        Self::with_pm(
            AcpiPm::firmware(),
            platform,
            device,
            segment,
            root_bus,
            &hops,
        )
    }

    /// [`Self::new`] over an explicit [`AcpiPm`] and topology (`hops`: the
    /// devfn of every PCI hop from the root bus, the function last).
    pub fn with_pm(
        pm: Arc<AcpiPm>,
        platform: Cap<Power, Grant>,
        device: BusDevice,
        segment: u16,
        root_bus: u8,
        hops: &[u8],
    ) -> Option<TcbArc<Self>> {
        let matched = platform
            .invoke(PowerOp(|| {
                pci_wake::match_namespace(&FwNamespace(pm.fw().as_ref()), segment, root_bus, hops)
            }))
            .ok()?
            .ok()?;
        let root = matched.chain.first()?.clone();
        let companion = platform
            .invoke(PowerOp(|| {
                matched
                    .exact_endpoint
                    .as_deref()
                    .and_then(|path| pm.device(path))
            }))
            .ok()?;
        let bridges = if matched.exact_endpoint.is_some() {
            &matched.chain[1..matched.chain.len() - 1]
        } else {
            &matched.chain[1..]
        };
        let upstream = platform
            .invoke(PowerOp(|| {
                bridges
                    .iter()
                    .rev()
                    .chain(core::iter::once(&root))
                    .filter_map(|path| pm.device(path))
                    .collect::<Vec<_>>()
            }))
            .ok()?;
        let delays = matched
            .exact_endpoint
            .as_deref()
            .and_then(|path| {
                platform
                    .invoke(PowerOp(|| optimize_delay(pm.fw().as_ref(), &root, path)))
                    .ok()
            })
            .unwrap_or_default();
        Some(TcbArc::new(Self {
            pm,
            platform,
            device,
            companion,
            upstream: upstream.into_iter().collect(),
            delays,
        }))
    }

    /// `ACPI_COMPANION(&pdev->dev)`.
    pub fn companion(&self) -> Option<&TcbArc<AcpiDevice>> {
        self.companion.as_ref()
    }

    pub fn device(&self) -> &BusDevice {
        &self.device
    }

    fn with_power<R>(&self, fail: R, f: impl FnOnce() -> R) -> R {
        self.platform.invoke(PowerOp(f)).unwrap_or(fail)
    }

    /// `acpi_pci_config_space_access(dev, enable)`: `_REG(PCI_Config,
    /// connect / disconnect)`; a failure is only logged in Linux.
    fn config_space_access(&self, dev: &AcpiDevice, enable: bool) {
        let path = alloc::format!("{}._REG", dev.path());
        let _ = self.pm.fw().execute(
            &path,
            &[
                Value::Integer(ACPI_ADR_SPACE_PCI_CONFIG),
                Value::Integer(u64::from(enable)),
            ],
        );
    }

    /// Whether property `wanted` in the `_DSD` of `device` is 1.
    fn property_is_one(&self, device: &AcpiDevice, wanted: &str) -> bool {
        let dsd = self
            .pm
            .fw()
            .evaluate(&alloc::format!("{}._DSD", device.path()))
            .ok()
            .flatten();
        dsd.is_some_and(|dsd| {
            narf_aml::serial_bus::dsd_device_properties(&dsd)
                .iter()
                .any(|(name, value)| name == wanted && matches!(value, Value::Integer(1)))
        })
    }

    /// `acpi_pci_propagate_wakeup(dev->bus, enable)`: the nearest upstream
    /// bridge whose companion can wake, else the host bridge's; 0 when
    /// none can.
    fn acpi_pci_propagate_wakeup(&self, enable: bool) -> i32 {
        for adev in &self.upstream {
            if adev.can_wakeup() {
                return self.pm.acpi_pm_set_device_wakeup(Some(adev), enable);
            }
        }
        0
    }
}

fn pci_to_acpi(state: PciState) -> Option<u8> {
    Some(match state {
        PciState::D0 => ACPI_STATE_D0,
        PciState::D1 => ACPI_STATE_D1,
        PciState::D2 => ACPI_STATE_D2,
        PciState::D3Hot => ACPI_STATE_D3_HOT,
        PciState::D3Cold => ACPI_STATE_D3_COLD,
        PciState::Unknown => return None,
    })
}

fn acpi_to_pci(state: u8) -> PciState {
    match state {
        ACPI_STATE_D0 => PciState::D0,
        ACPI_STATE_D1 => PciState::D1,
        ACPI_STATE_D2 => PciState::D2,
        ACPI_STATE_D3_HOT => PciState::D3Hot,
        ACPI_STATE_D3_COLD => PciState::D3Cold,
        _ => PciState::Unknown,
    }
}

impl PciPlatformWake for AcpiPciPlatform {
    /// `acpi_pci_wakeup(dev, enable)`.
    fn set_wakeup(&self, enable: bool) -> i32 {
        self.with_power(-EPERM, || match self.companion.as_ref() {
            Some(adev) if adev.can_wakeup() => {
                self.pm.acpi_pm_set_device_wakeup(Some(adev), enable)
            }
            _ => self.acpi_pci_propagate_wakeup(enable),
        })
    }

    /// `pci_acpi_setup`: `adev->wakeup.flags.valid`.
    fn wakeup_valid(&self) -> bool {
        self.companion.as_ref().is_some_and(|c| c.can_wakeup())
    }

    /// `acpi_pci_power_manageable`.
    fn power_manageable(&self) -> bool {
        self.companion
            .as_ref()
            .is_some_and(|c| c.power_manageable())
    }

    /// `acpi_pci_set_power_state`: `-ENODEV` without a companion or with
    /// `_EJ0`; D3cold disconnects PCI config space from AML first, D0
    /// connects it again after.
    fn set_power_state(&self, state: PciState) -> i32 {
        let Some(adev) = self.companion.as_ref() else {
            return -ENODEV;
        };
        self.with_power(-EPERM, || {
            if self.pm.fw().exists(&alloc::format!("{}._EJ0", adev.path())) {
                return -ENODEV;
            }
            let Some(acpi) = pci_to_acpi(state) else {
                return -22;
            };
            if state == PciState::D3Cold {
                // PM_QOS_FLAG_NO_POWER_OFF: -EBUSY.
                if narf_bus::pm_qos::no_power_off(&self.device) {
                    return -16;
                }
                self.config_space_access(adev, false);
            }
            let error = self.pm.acpi_device_set_power(adev, acpi);
            if error != 0 {
                return error;
            }
            if state == PciState::D0 {
                self.config_space_access(adev, true);
            }
            0
        })
    }

    /// `acpi_pci_get_power_state`.
    fn get_power_state(&self) -> PciState {
        match self.companion.as_ref() {
            Some(adev) if adev.power_manageable() => match adev.power_state() {
                ACPI_STATE_UNKNOWN => PciState::Unknown,
                state => acpi_to_pci(state),
            },
            _ => PciState::Unknown,
        }
    }

    /// `acpi_pci_refresh_power_state`.
    fn refresh_power_state(&self) {
        if let Some(adev) = self.companion.as_ref().filter(|c| c.power_manageable()) {
            self.with_power((), || {
                let _ = self.pm.acpi_device_update_power(adev);
            });
        }
    }

    /// `acpi_device_power_add_dependent(adev, dev)` of `pci_acpi_setup`,
    /// which runs it only for a companion whose wakeup is valid.
    fn power_add_dependent(&self, key: u64, resume: crate::acpi_device_pm::DependentResume) {
        if let Some(adev) = self.companion.as_ref().filter(|c| c.can_wakeup()) {
            self.with_power((), || {
                let _ = self.pm.acpi_device_power_add_dependent(adev, key, resume);
            });
        }
    }

    /// `acpi_device_power_remove_dependent(adev, dev)`.
    fn power_remove_dependent(&self, key: u64) {
        if let Some(adev) = self.companion.as_ref() {
            self.with_power((), || self.pm.acpi_device_power_remove_dependent(adev, key));
        }
    }

    /// `pci_acpi_add_pm_notifier`: the companion's wake notify runs `func`.
    fn add_pm_notifier(&self, func: crate::acpi_device_pm::WakeNotify) {
        if let Some(adev) = self.companion.as_ref() {
            self.with_power((), || self.pm.acpi_add_pm_notifier(adev, func));
        }
    }

    /// `pci_acpi_remove_pm_notifier`.
    fn remove_pm_notifier(&self) {
        if let Some(adev) = self.companion.as_ref() {
            self.with_power((), || self.pm.acpi_remove_pm_notifier(adev));
        }
    }

    /// `acpi_pci_bridge_d3`.
    fn bridge_d3(&self) -> bool {
        self.with_power(false, || {
            let shallow = |adev: &AcpiDevice| {
                self.pm
                    .acpi_dev_power_state_for_wake(adev)
                    .is_some_and(|state| state <= ACPI_STATE_D2)
            };
            if let Some(adev) = self.companion.as_deref() {
                // With `_S0W`, that object decides.
                if shallow(adev) {
                    return false;
                }
                if adev.power_manageable() {
                    return true;
                }
            }
            // `pcie_find_root_port`: the last bridge below the host bridge,
            // or the port itself.
            let bridges = &self.upstream[..self.upstream.len().saturating_sub(1)];
            let root = match bridges.last() {
                Some(root) if shallow(root) => return false,
                Some(root) => root,
                None => match self.companion.as_ref() {
                    Some(adev) => adev,
                    None => return false,
                },
            };
            // Without a wakeup GPE it cannot report a card from D3.
            root.can_wakeup() && self.property_is_one(root, "HotPlugSupportInD3")
        })
    }

    fn delays(&self) -> FirmwareDelays {
        self.delays
    }

    fn storage_d3(&self) -> bool {
        self.with_power(false, || {
            self.companion
                .as_ref()
                .is_some_and(|adev| self.property_is_one(adev, "StorageD3Enable"))
        })
    }

    /// `acpi_pci_need_resume`.
    fn need_resume(&self, bridge: bool, may_wakeup: bool) -> bool {
        let asleep = crate::acpi_device_pm::acpi_target_system_state() != ACPI_STATE_S0;
        // Firmware may be confused by a bridge that sleeps before S3.
        if bridge && asleep {
            return true;
        }
        let Some(adev) = self.companion.as_ref().filter(|c| c.power_manageable()) else {
            return false;
        };
        if let Some(wakeup) = adev.wakeup() {
            if may_wakeup != (wakeup.prepare_count != 0) {
                return true;
            }
        }
        asleep && adev.dsw_present()
    }

    fn d3cold_supported(&self) -> bool {
        self.pr3_present() == Some(true) && !narf_bus::pm_qos::no_power_off(&self.device)
    }

    fn pr3_present(&self) -> Option<bool> {
        Some(
            self.companion
                .as_ref()
                .is_some_and(|c| c.power_manageable() && c.state_valid(ACPI_STATE_D3_COLD)),
        )
    }

    /// `acpi_pci_choose_state`: the deepest state ACPI allows for the
    /// system's target state, up to D3cold when it is allowed; `None` is
    /// `PCI_POWER_ERROR`.
    fn choose_state(&self, may_wakeup: bool, d3cold_allowed: bool) -> Option<PciState> {
        let adev = self.companion.as_ref()?;
        let d_max = if d3cold_allowed {
            ACPI_STATE_D3_COLD
        } else {
            ACPI_STATE_D3_HOT
        };
        let wake_irq = narf_bus::wakeup::device_wake_irq(&self.device).is_some();
        let no_power_off = narf_bus::pm_qos::no_power_off(&self.device);
        let state = self.with_power(-ENODEV, || {
            self.pm
                .acpi_pm_device_sleep_state_qos(adev, may_wakeup, wake_irq, no_power_off, d_max)
        });
        u8::try_from(state)
            .ok()
            .map(acpi_to_pci)
            .filter(|s| *s != PciState::Unknown)
    }
}

// ── Functions probed before the platform's Power grant ───────────────

/// The ACPI platform of a function whose driver probed before the platform
/// delegated its Power grant (platform composition installs it at
/// `Stage::Late`, after device probe; Linux sets the companion up at device
/// add). It resolves when the grant is installed ([`resolve_pending`], run
/// by `pci_wake::install_authority`) or at its first use after that, and
/// then runs `pci_acpi_setup`'s wake half; until then it behaves as no
/// ACPI platform.
pub struct DeferredAcpiPciPlatform {
    cap: Cap<BusDeviceCap, Write>,
    device: BusDevice,
    /// `None` until resolved; then the platform, if the firmware has one.
    resolved: IrqSafeSpinLock<Option<Option<TcbArc<AcpiPciPlatform>>>>,
    /// `pci_acpi_setup`'s power-resource dependent, added at resolution.
    dependent: IrqSafeSpinLock<Option<(u64, crate::acpi_device_pm::DependentResume)>>,
    /// `pci_acpi_setup`'s PM notifier, added at resolution.
    notifier: IrqSafeSpinLock<Option<crate::acpi_device_pm::WakeNotify>>,
}

impl fmt::Debug for DeferredAcpiPciPlatform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeferredAcpiPciPlatform")
            .field("device", &self.device)
            .field("resolved", &self.resolved.lock().is_some())
            .finish_non_exhaustive()
    }
}

static PENDING: IrqSafeSpinLock<TcbVec<TcbWeak<DeferredAcpiPciPlatform>>> =
    IrqSafeSpinLock::new(TcbVec::new());

impl DeferredAcpiPciPlatform {
    pub fn new(cap: Cap<BusDeviceCap, Write>, device: BusDevice) -> TcbArc<Self> {
        let me = TcbArc::new(Self {
            cap,
            device,
            resolved: IrqSafeSpinLock::new(None),
            dependent: IrqSafeSpinLock::new(None),
            notifier: IrqSafeSpinLock::new(None),
        });
        if pci_wake::delegated_authority().is_ok() {
            let _ = me.resolve();
        } else {
            let mut pending = PENDING.lock();
            pending.retain(|p| p.strong_count() > 0);
            pending.push(TcbArc::downgrade(&me));
        }
        me
    }

    /// Whether the platform has been resolved (with or without a
    /// companion).
    pub fn resolved(&self) -> bool {
        self.resolved.lock().is_some()
    }

    fn get(&self) -> Option<TcbArc<AcpiPciPlatform>> {
        if let Some(p) = self.resolved.lock().as_ref() {
            return p.clone();
        }
        self.resolve()
    }

    fn resolve(&self) -> Option<TcbArc<AcpiPciPlatform>> {
        if pci_wake::delegated_authority().is_err() {
            return None;
        }
        let platform = AcpiPciPlatform::new(&self.cap, self.device);
        {
            let mut resolved = self.resolved.lock();
            if let Some(existing) = resolved.as_ref() {
                return existing.clone();
            }
            *resolved = Some(platform.clone());
        }
        // pci_acpi_setup: the PM notifier for any companion; a companion
        // that can wake makes the function wakeup-capable, and its wakeup
        // starts disabled.
        let notifier = self.notifier.lock().clone();
        if let (Some(p), Some(func)) = (platform.as_ref(), notifier) {
            p.add_pm_notifier(func);
        }
        if let Some(p) = platform.as_ref().filter(|p| p.wakeup_valid()) {
            let _ = narf_bus::wakeup::device_set_wakeup_capable(&self.cap, &self.device, true);
            p.set_wakeup(false);
            let dependent = self.dependent.lock().clone();
            if let Some((key, resume)) = dependent {
                p.power_add_dependent(key, resume);
            }
        }
        platform
    }
}

/// Resolve every function that probed before the Power grant (called once
/// the grant is installed).
pub fn resolve_pending() {
    let pending = core::mem::take(&mut *PENDING.lock());
    for p in pending.iter().filter_map(TcbWeak::upgrade) {
        let _ = p.get();
    }
}

/// Functions still waiting for the Power grant.
pub fn pending_count() -> usize {
    PENDING
        .lock()
        .iter()
        .filter(|p| p.strong_count() > 0)
        .count()
}

impl PciPlatformWake for DeferredAcpiPciPlatform {
    fn set_wakeup(&self, enable: bool) -> i32 {
        self.get().map_or(0, |p| p.set_wakeup(enable))
    }
    fn wakeup_valid(&self) -> bool {
        self.get().is_some_and(|p| p.wakeup_valid())
    }
    fn power_manageable(&self) -> bool {
        self.get().is_some_and(|p| p.power_manageable())
    }
    fn set_power_state(&self, state: PciState) -> i32 {
        self.get().map_or(-ENODEV, |p| p.set_power_state(state))
    }
    fn get_power_state(&self) -> PciState {
        self.get()
            .map_or(PciState::Unknown, |p| p.get_power_state())
    }
    fn refresh_power_state(&self) {
        if let Some(p) = self.get() {
            p.refresh_power_state();
        }
    }
    fn choose_state(&self, may_wakeup: bool, d3cold_allowed: bool) -> Option<PciState> {
        self.get()
            .and_then(|p| p.choose_state(may_wakeup, d3cold_allowed))
    }
    fn d3cold_supported(&self) -> bool {
        self.get().is_some_and(|p| p.d3cold_supported())
    }
    fn bridge_d3(&self) -> bool {
        self.get().is_some_and(|p| p.bridge_d3())
    }
    fn need_resume(&self, bridge: bool, may_wakeup: bool) -> bool {
        self.get()
            .is_some_and(|p| p.need_resume(bridge, may_wakeup))
    }
    fn delays(&self) -> FirmwareDelays {
        self.get().map(|p| p.delays()).unwrap_or_default()
    }
    fn storage_d3(&self) -> bool {
        self.get().is_some_and(|p| p.storage_d3())
    }
    fn pr3_present(&self) -> Option<bool> {
        if pci_wake::delegated_authority().is_err() {
            return None;
        }
        Some(self.get().is_some_and(|p| p.pr3_present() == Some(true)))
    }
    /// Kept for the resolution, or added now when already resolved.
    fn power_add_dependent(&self, key: u64, resume: crate::acpi_device_pm::DependentResume) {
        *self.dependent.lock() = Some((key, resume.clone()));
        let resolved = self.resolved.lock().clone();
        if let Some(Some(p)) = resolved {
            p.power_add_dependent(key, resume);
        }
    }
    fn power_remove_dependent(&self, key: u64) {
        *self.dependent.lock() = None;
        let resolved = self.resolved.lock().clone();
        if let Some(Some(p)) = resolved {
            p.power_remove_dependent(key);
        }
    }
    fn add_pm_notifier(&self, func: crate::acpi_device_pm::WakeNotify) {
        *self.notifier.lock() = Some(func.clone());
        let resolved = self.resolved.lock().clone();
        if let Some(Some(p)) = resolved {
            p.add_pm_notifier(func);
        }
    }
    fn remove_pm_notifier(&self) {
        *self.notifier.lock() = None;
        let resolved = self.resolved.lock().clone();
        if let Some(Some(p)) = resolved {
            p.remove_pm_notifier();
        }
    }
}

// ── drivers/acpi/pci_irq.c ─────────────────────────────────────────

/// The legacy interrupt a PCI pin is routed to (`acpi_pci_irq_enable`'s
/// `gsi`, `triggering`, `polarity`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PciIrq {
    pub gsi: u32,
    /// `ACPI_LEVEL_SENSITIVE`.
    pub level: bool,
    /// `ACPI_ACTIVE_LOW`.
    pub active_low: bool,
}

/// One `_PRT` row (`struct acpi_prt_entry`): slot, 0-based pin, and the
/// source: a fixed GSI or a link device's path.
struct PrtRow {
    slot: u32,
    pin: u8,
    link: Option<String>,
    index: u32,
}

/// `acpi_pci_irq_add_prt`'s rows of `owner._PRT` (absent or malformed:
/// none).
fn prt_rows(ns: &impl Namespace, owner: &str) -> Vec<PrtRow> {
    let Ok(Some(Value::Package(rows))) = ns.object(&alloc::format!("{owner}._PRT")) else {
        return Vec::new();
    };
    rows.iter()
        .filter_map(|row| {
            let Value::Package(f) = row else {
                return None;
            };
            let [Value::Integer(address), Value::Integer(pin), source, Value::Integer(index)] =
                f.as_slice()
            else {
                return None;
            };
            let link = match source {
                Value::Integer(0) => None,
                Value::String(path) => Some(path.to_string()),
                _ => return None,
            };
            Some(PrtRow {
                slot: ((address >> 16) & 0xffff) as u32,
                pin: u8::try_from(*pin).ok()?,
                link,
                index: u32::try_from(*index).ok()?,
            })
        })
        .collect()
}

// ── drivers/acpi/pci_link.c ────────────────────────────────────────

/// `PIRQ_PENALTY_*`.
const PIRQ_PENALTY_PCI_POSSIBLE: u32 = 16 * 16;
const PIRQ_PENALTY_PCI_USING: u32 = 16 * 16 * 16;
const PIRQ_PENALTY_ISA_TYPICAL: u32 = 16 * 16 * 16 * 16;
const PIRQ_PENALTY_ISA_USED: u32 = 16 * 16 * 16 * 16 * 16;
const PIRQ_PENALTY_ISA_ALWAYS: u32 = 16 * 16 * 16 * 16 * 16 * 16;
/// `acpi_isa_irq_penalty[]`'s initial values (IRQ 0..15).
const ISA_PENALTY: [u32; 16] = [
    PIRQ_PENALTY_ISA_ALWAYS,
    PIRQ_PENALTY_ISA_ALWAYS,
    PIRQ_PENALTY_ISA_ALWAYS,
    PIRQ_PENALTY_ISA_TYPICAL,
    PIRQ_PENALTY_ISA_TYPICAL,
    PIRQ_PENALTY_ISA_TYPICAL,
    PIRQ_PENALTY_ISA_TYPICAL,
    PIRQ_PENALTY_ISA_TYPICAL,
    PIRQ_PENALTY_ISA_TYPICAL,
    0,
    0,
    0,
    PIRQ_PENALTY_ISA_USED,
    PIRQ_PENALTY_ISA_USED,
    PIRQ_PENALTY_ISA_USED,
    PIRQ_PENALTY_ISA_USED,
];

/// `struct acpi_pci_link`'s IRQ state.
#[derive(Clone, Debug)]
struct Link {
    path: TcbString,
    /// `irq.possible` (`_PRS`), in firmware order.
    possible: TcbVec<u32>,
    /// `irq.active` (0: none).
    active: u32,
    /// `irq.resource_type`: an Extended IRQ descriptor (else a small IRQ).
    extended: bool,
    /// `irq.triggering` / `irq.polarity` from `_PRS`.
    level: bool,
    active_low: bool,
    initialized: bool,
}

/// `acpi_link_list` and `acpi_isa_irq_penalty[]`.
struct Links {
    links: TcbVec<Link>,
    isa_penalty: [u32; 16],
}

static LINKS: IrqSafeSpinLock<Links> = IrqSafeSpinLock::new(Links {
    links: TcbVec::new(),
    isa_penalty: ISA_PENALTY,
});

impl Links {
    /// `acpi_irq_pci_sharing_penalty(irq)`.
    fn sharing_penalty(&self, irq: u32) -> u32 {
        let mut penalty = 0;
        for link in &self.links {
            if link.active != 0 && link.active == irq {
                penalty += PIRQ_PENALTY_PCI_USING;
            }
            for &p in &link.possible {
                if p == irq {
                    penalty += PIRQ_PENALTY_PCI_POSSIBLE / link.possible.len() as u32;
                }
            }
        }
        penalty
    }

    /// `acpi_irq_get_penalty(irq)` (the SCI's own penalty is 0 for a
    /// level, active-low SCI, which is the common case).
    fn penalty(&self, irq: u32) -> u32 {
        match self.isa_penalty.get(irq as usize) {
            Some(&p) => p,
            None => self.sharing_penalty(irq),
        }
    }
}

/// The IRQs one resource template offers (`acpi_pci_link_check_possible`:
/// the first IRQ or Extended IRQ descriptor) with its sense and type.
fn link_possible(
    items: &[narf_aml::resource::ResourceItem],
) -> Option<(Vec<u32>, bool, bool, bool)> {
    items.iter().find_map(|item| match item {
        narf_aml::resource::ResourceItem::Irq { mask, flags } => {
            // Without the information byte: edge, active high.
            let level = flags.is_some_and(|f| f & 0x01 == 0);
            let active_low = flags.is_some_and(|f| f & 0x08 != 0);
            let irqs = (0..16)
                .filter(|i| mask & (1 << i) != 0)
                .collect::<Vec<u32>>();
            Some((irqs, false, level, active_low))
        }
        narf_aml::resource::ResourceItem::ExtendedIrq { flags, gsis } => {
            Some((gsis.to_vec(), true, flags & 0x02 == 0, flags & 0x04 != 0))
        }
        _ => None,
    })
}

/// `acpi_pci_link_set(link, irq)`'s `_SRS` buffer: one IRQ (with
/// information byte) or Extended IRQ descriptor for `irq` with the link's
/// sense, shared when level-triggered, then an End Tag.
fn link_srs_buffer(link: &Link, irq: u32) -> Vec<u8> {
    let mut buf = Vec::new();
    if link.extended {
        // Large item 0x09, length 6: flags (consumer, HE, LL, shared),
        // table length 1, the interrupt.
        let flags = 0x01
            | if link.level { 0 } else { 0x02 }
            | if link.active_low { 0x04 } else { 0 }
            | if link.level { 0x08 } else { 0 };
        buf.extend_from_slice(&[0x89, 6, 0, flags, 1]);
        buf.extend_from_slice(&irq.to_le_bytes());
    } else {
        // Small item IRQ with information byte (0x23): mask, then
        // HE (bit 0), LL (bit 3), shared (bit 4).
        let mask = 1u16.checked_shl(irq).unwrap_or(0);
        let info = if link.level { 0 } else { 0x01 }
            | if link.active_low { 0x08 } else { 0 }
            | if link.level { 0x10 } else { 0 };
        buf.extend_from_slice(&[0x23, mask as u8, (mask >> 8) as u8, info]);
    }
    // End Tag with a zero checksum (ACPICA accepts 0 as "no checksum").
    buf.extend_from_slice(&[0x79, 0]);
    buf
}

/// The current IRQ of a link (`acpi_pci_link_get_current`): 0 for none.
fn link_current(ns: &impl Namespace, path: &str) -> u32 {
    link_irq(ns, path).map_or(0, |irq| irq.gsi)
}

/// `acpi_pci_link_allocate(link)` for the link at `path` (added to
/// `acpi_link_list` from its `_PRS` the first time): a current IRQ not in
/// `_PRS` is forgotten; the current one, else the last possible, is the
/// start, and (`acpi_irq_balance`, the IOAPIC default) the possible IRQ
/// with the lowest penalty, searched from the end, wins; one with
/// `PIRQ_PENALTY_ISA_ALWAYS` is `-ENODEV`. `acpi_pci_link_set` then runs
/// `_SRS` and reads `_CRS` back, trusting the IRQ it set when the firmware
/// reports another. Returns the link's IRQ with its `_PRS` sense.
fn acpi_pci_link_allocate(ns: &impl Namespace, path: &str) -> Option<PciIrq> {
    let mut links = LINKS.lock();
    if !links.links.iter().any(|l| l.path.as_str() == path) {
        // acpi_pci_link_add: _PRS, then _CRS.
        let Ok(Some(Value::Buffer(prs))) = ns.object(&alloc::format!("{path}._PRS")) else {
            return None;
        };
        let items = narf_aml::resource::decode_resource_template(&prs).ok()?;
        let (possible, extended, level, active_low) = link_possible(&items)?;
        if possible.is_empty() {
            return None;
        }
        let active = link_current(ns, path);
        links.links.push(Link {
            path: TcbString::copy_from_str(path),
            possible: possible.into_iter().collect(),
            active,
            extended,
            level,
            active_low,
            initialized: false,
        });
    }
    let i = links.links.iter().position(|l| l.path.as_str() == path)?;
    let link = links.links[i].clone();
    let sense = |irq: u32| PciIrq {
        gsi: irq,
        level: link.level,
        active_low: link.active_low,
    };
    if link.initialized {
        return (link.active != 0).then(|| sense(link.active));
    }
    let mut active = link.active;
    if !link.possible.contains(&active) {
        active = 0;
    }
    let mut irq = if active != 0 {
        active
    } else {
        *link.possible.last()?
    };
    for &p in link.possible.iter().rev() {
        if links.penalty(irq) > links.penalty(p) {
            irq = p;
        }
    }
    if links.penalty(irq) >= PIRQ_PENALTY_ISA_ALWAYS {
        return None;
    }
    // acpi_pci_link_set: _SRS, _STA, _CRS read back.
    let buffer = link_srs_buffer(&link, irq);
    drop(links);
    if ns.execute(
        &alloc::format!("{path}._SRS"),
        &[Value::Buffer(narf_aml::shared_bytes(&buffer))],
    ) != Ok(true)
    {
        return None;
    }
    // "BIOS reported IRQ %d, using IRQ %d": the IRQ set wins.
    let _ = link_current(ns, path);
    let mut links = LINKS.lock();
    let l = links.links.iter_mut().find(|l| l.path.as_str() == path)?;
    l.active = irq;
    l.initialized = true;
    if (irq as usize) < 16 {
        links.isa_penalty[irq as usize] += PIRQ_PENALTY_PCI_USING;
    }
    Some(sense(irq))
}

/// Forget every link (fixtures whose namespace ends).
#[doc(hidden)]
pub fn __test_reset_links() {
    let mut links = LINKS.lock();
    links.links.clear();
    links.isa_penalty = ISA_PENALTY;
}

/// `acpi_pci_link_get_current` (`_CRS` of the link device): the current
/// IRQ and its sense (`acpi_pci_link_check_current`); a link without one
/// is allocated from `_PRS` with `_SRS` ([`acpi_pci_link_allocate`]).
fn link_irq_or_allocate(ns: &impl Namespace, link: &str) -> Option<PciIrq> {
    link_irq(ns, link).or_else(|| acpi_pci_link_allocate(ns, link))
}

/// `acpi_pci_link_get_current` (`_CRS` of the link device): the current
/// IRQ and its sense (`acpi_pci_link_check_current`).
fn link_irq(ns: &impl Namespace, link: &str) -> Option<PciIrq> {
    let Ok(Some(Value::Buffer(crs))) = ns.object(&alloc::format!("{link}._CRS")) else {
        return None;
    };
    let items = narf_aml::resource::decode_resource_template(&crs).ok()?;
    items.into_iter().find_map(|item| match item {
        narf_aml::resource::ResourceItem::Irq { mask, flags } if mask != 0 => Some(PciIrq {
            gsi: mask.trailing_zeros(),
            // Without the information byte: edge, active high.
            level: flags.is_some_and(|f| f & 0x01 == 0),
            active_low: flags.is_some_and(|f| f & 0x08 != 0),
        }),
        narf_aml::resource::ResourceItem::ExtendedIrq { flags, gsis } => {
            gsis.first().filter(|g| **g != 0).map(|&gsi| PciIrq {
                gsi,
                level: flags & 0x02 == 0,
                active_low: flags & 0x04 != 0,
            })
        }
        _ => None,
    })
}

/// `acpi_pci_irq_lookup(dev, pin)` + `acpi_pci_irq_enable`'s GSI for the
/// function reached by `hops` (root-bus devfn first): the `_PRT` of the bus
/// the function sits on (its upstream bridge's companion, the host bridge's
/// for the root bus), else, swizzled (`pci_swizzle_interrupt_pin`) at each
/// bridge, the parent bus's. A fixed entry is level / active-low; a link
/// device's comes from its current `_CRS`.
pub(crate) fn irq_lookup(
    ns: &impl Namespace,
    segment: u16,
    root_bus: u8,
    hops: &[u8],
    pin: u8,
) -> Option<PciIrq> {
    if !(1..=4).contains(&pin) || hops.is_empty() {
        return None;
    }
    let matched = pci_wake::match_namespace(ns, segment, root_bus, hops).ok()?;
    let mut pin = pin - 1;
    for k in (0..hops.len()).rev() {
        let slot = hops[k] >> 3;
        if let Some(owner) = matched.chain.get(k) {
            let rows = prt_rows(ns, owner);
            if let Some(row) = rows
                .into_iter()
                .find(|r| r.slot == u32::from(slot) && r.pin == pin)
            {
                return match row.link {
                    None => Some(PciIrq {
                        gsi: row.index,
                        level: true,
                        active_low: true,
                    }),
                    Some(link) => link_irq_or_allocate(ns, &link),
                };
            }
        }
        pin = (pin + slot) % 4;
    }
    None
}

/// `acpi_pci_irq_enable`'s lookup for a bound function's INTx `pin`
/// (1..=4) over the machine's namespace.
pub fn acpi_pci_irq_lookup(
    endpoint: &Cap<BusDeviceCap, Write>,
    device: BusDevice,
    pin: u8,
) -> Option<PciIrq> {
    let (segment, root_bus, hops) = endpoint.invoke(Topology(&device)).ok()?.ok()?;
    irq_lookup(&pci_wake::Aml, segment, root_bus, &hops, pin)
}

#[path = "pci_acpi_tests.rs"]
mod tests;
