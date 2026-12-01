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

use narf_aml::Value;
use narf_bus::{BusDevice, BusDeviceCap};
use narf_capabilities::{Cap, Grant, Write};

use crate::acpi_device_pm::{
    AcpiDevice, AcpiFirmware, AcpiPm, ACPI_STATE_D0, ACPI_STATE_D1, ACPI_STATE_D2,
    ACPI_STATE_D3_COLD, ACPI_STATE_D3_HOT, ACPI_STATE_UNKNOWN,
};
use crate::pci_pm::{PciPlatformWake, PciState};
use crate::pci_wake::{self, Namespace, PowerOp, Topology, WakeError};
use crate::Power;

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
}

/// One PCI function's ACPI platform.
pub struct AcpiPciPlatform {
    pm: Arc<AcpiPm>,
    platform: Cap<Power, Grant>,
    device: BusDevice,
    /// `ACPI_COMPANION(&pdev->dev)`.
    companion: Option<Arc<AcpiDevice>>,
    /// The companions `acpi_pci_propagate_wakeup` walks: the upstream
    /// bridges' (nearest first), then the host bridge's.
    upstream: Vec<Arc<AcpiDevice>>,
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
    pub fn new(endpoint: &Cap<BusDeviceCap, Write>, device: BusDevice) -> Option<Arc<Self>> {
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
    ) -> Option<Arc<Self>> {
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
        Some(Arc::new(Self {
            pm,
            platform,
            device,
            companion,
            upstream,
        }))
    }

    /// `ACPI_COMPANION(&pdev->dev)`.
    pub fn companion(&self) -> Option<&Arc<AcpiDevice>> {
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
        let state = self.with_power(-ENODEV, || {
            self.pm.acpi_pm_device_sleep_state(adev, may_wakeup, d_max)
        });
        u8::try_from(state)
            .ok()
            .map(acpi_to_pci)
            .filter(|s| *s != PciState::Unknown)
    }
}

#[path = "pci_acpi_tests.rs"]
mod tests;
