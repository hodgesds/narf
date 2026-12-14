// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Runtime D3cold admission for a GT owner.
//!
//! MIT Linux b90c984d615e:
//!
//! - `xe_pm.c::xe_pm_pci_d3cold_capable`: `pcie_find_root_port` must find a
//!   root port, which must signal PME from D3cold (`pci_pme_capable(root,
//!   PCI_D3cold)`) and have ACPI `_PR3` power resources
//!   (`pci.c::pci_pr3_present`: an ACPI companion with power resources and a
//!   `_PR3` method). A root-complex integrated endpoint has no root port.
//! - `xe_pm.c::xe_pm_d3cold_allowed_toggle` (the runtime-idle callback):
//!   allowed only while capable and the VRAM in use, summed per region in
//!   whole MiB rounded up, is below `vram_threshold`
//!   (`DEFAULT_VRAM_THRESHOLD`, 300 MiB, or 0 for BMG on NUC13RNG).
//! - `xe_pci.c::xe_pci_runtime_suspend`: D3cold only when allowed, after
//!   `xe_pm_runtime_suspend` evicted all VRAM (`xe_bo_evict_all`) and
//!   suspended each GT with the system-suspend path; resume restores pinned
//!   objects early, runs the full display/GT restore and late BO restore.
//!
//! The owner parks to D3cold only when [`allowed`] admits it: the root
//! port's PME-from-D3cold is read through the bus fabric authority
//! (`narf_bus::pci::root_port_pme_d3cold`), the root port's `_PR3` and
//! the endpoint companion's power-removal route through the ACPI
//! platform layer (`narf_power::pci_acpi`), and VRAM is evicted first
//! (`xe_bo_evict_all` + pinned backup, as system suspend does). Any
//! missing piece is an honest D3hot park, reported by [`evaluate`].
//! The common discrete topology whose `_PR3` sits only on the root
//! port still parks at D3hot: removing power there is the bridge's
//! runtime suspend in Linux, and NARF's bridge runtime-PM nodes are
//! forbidden (unbound bridges), so no proven route exists yet.

use narf_bus::BusDevice;

/// `DEFAULT_VRAM_THRESHOLD` (xe_pm.h), in MiB.
pub(crate) const DEFAULT_VRAM_THRESHOLD_MB: u32 = 300;

/// `xe->d3cold.vram_threshold`: 300 MiB, or 0 on Battlemage in the
/// NUC13RNG (the DMI product-name quirk; a zero threshold never
/// allows D3cold). The GPU crate has no DMI source yet, so production
/// passes `None` and the quirk is fixture-pinned only.
pub(crate) fn threshold_mb(battlemage: bool, dmi_product_name: Option<&str>) -> u32 {
    if battlemage && dmi_product_name == Some("NUC13RNG") {
        0
    } else {
        DEFAULT_VRAM_THRESHOLD_MB
    }
}

/// A D3cold input this kernel cannot provide.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Missing {
    /// The root port's PM capability could not be read.
    RootPortPme,
    /// The root port's ACPI companion is unresolved (no Power grant yet).
    Pr3,
    /// No proven power-removal route on the endpoint companion.
    PlatformPower,
}

/// Why runtime D3cold is not used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// No root port above the function (a root-complex integrated endpoint).
    NoRootPort,
    /// The root port cannot signal PME from D3cold.
    NoRootPortPme,
    /// The root port has no `_PR3` power resources.
    NoPr3,
    /// An input this kernel cannot provide.
    Unavailable(Missing),
    /// VRAM in use is at or above the threshold.
    VramInUse { used_mb: u64, threshold_mb: u32 },
}

/// The capability inputs. `None` means the input cannot be determined.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Facts {
    pub root_port: bool,
    pub root_port_pme_d3cold: Option<bool>,
    pub pr3: Option<bool>,
    pub platform_power: bool,
}

/// `xe_pm_pci_d3cold_capable`, plus the power provider the PCI layer needs.
pub(crate) fn capable(facts: Facts) -> Result<(), Refusal> {
    if !facts.root_port {
        return Err(Refusal::NoRootPort);
    }
    match facts.root_port_pme_d3cold {
        None => return Err(Refusal::Unavailable(Missing::RootPortPme)),
        Some(false) => return Err(Refusal::NoRootPortPme),
        Some(true) => {}
    }
    match facts.pr3 {
        None => return Err(Refusal::Unavailable(Missing::Pr3)),
        Some(false) => return Err(Refusal::NoPr3),
        Some(true) => {}
    }
    if !facts.platform_power {
        return Err(Refusal::Unavailable(Missing::PlatformPower));
    }
    Ok(())
}

/// `xe_pm_d3cold_allowed_toggle` for one capability result.
pub(crate) fn allowed(
    capable: Result<(), Refusal>,
    vram_used_bytes: u64,
    threshold_mb: u32,
) -> Result<(), Refusal> {
    capable?;
    let used_mb = vram_used_bytes.div_ceil(1024 * 1024);
    if used_mb < u64::from(threshold_mb) {
        Ok(())
    } else {
        Err(Refusal::VramInUse {
            used_mb,
            threshold_mb,
        })
    }
}

/// Production facts for `device`: the root port above it and its
/// PME-from-D3cold from the bus fabric, the root port's `_PR3`
/// (`pr3`, `None` while its ACPI companion is unresolved) and whether
/// the endpoint companion proves a power-removal route
/// (`platform_power`) from the owner's platform providers.
pub(crate) fn facts_for(device: &BusDevice, pr3: Option<bool>, platform_power: bool) -> Facts {
    Facts {
        root_port: narf_bus::pci::root_port(device).is_some(),
        root_port_pme_d3cold: narf_bus::pci::root_port_pme_d3cold(device),
        pr3,
        platform_power,
    }
}

/// The production D3cold capability decision for `device`.
pub(crate) fn evaluate(
    device: &BusDevice,
    pr3: Option<bool>,
    platform_power: bool,
) -> Result<(), Refusal> {
    capable(facts_for(device, pr3, platform_power))
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    const READY: Facts = Facts {
        root_port: true,
        root_port_pme_d3cold: Some(true),
        pr3: Some(true),
        platform_power: true,
    };

    fn smoke_d3cold_capability_refusals_follow_xe_pm_order() -> TestResult {
        assert_eq!(capable(READY), Ok(()));
        assert_eq!(
            capable(Facts {
                root_port: false,
                ..READY
            }),
            Err(Refusal::NoRootPort),
            "an integrated endpoint has no root port"
        );
        assert_eq!(
            capable(Facts {
                root_port_pme_d3cold: Some(false),
                pr3: None,
                ..READY
            }),
            Err(Refusal::NoRootPortPme),
            "PME is checked before _PR3"
        );
        assert_eq!(
            capable(Facts {
                root_port_pme_d3cold: None,
                ..READY
            }),
            Err(Refusal::Unavailable(Missing::RootPortPme))
        );
        assert_eq!(
            capable(Facts {
                pr3: Some(false),
                ..READY
            }),
            Err(Refusal::NoPr3)
        );
        assert_eq!(
            capable(Facts {
                platform_power: false,
                ..READY
            }),
            Err(Refusal::Unavailable(Missing::PlatformPower))
        );
        // An unresolved root-port companion is unavailable, not absent.
        assert_eq!(
            capable(Facts {
                pr3: None,
                platform_power: false,
                ..READY
            }),
            Err(Refusal::Unavailable(Missing::Pr3))
        );
        let unavailable = Facts {
            root_port: true,
            root_port_pme_d3cold: None,
            pr3: None,
            platform_power: false,
        };
        assert_eq!(
            capable(unavailable),
            Err(Refusal::Unavailable(Missing::RootPortPme))
        );
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_power",
        smoke_d3cold_capability_refusals_follow_xe_pm_order
    );

    fn smoke_d3cold_vram_threshold_rounds_up_and_refuses_at_limit() -> TestResult {
        const MIB: u64 = 1024 * 1024;
        let threshold = DEFAULT_VRAM_THRESHOLD_MB;
        assert_eq!(allowed(Ok(()), 0, threshold), Ok(()));
        assert_eq!(allowed(Ok(()), 299 * MIB, threshold), Ok(()));
        // DIV_ROUND_UP: one byte past 299 MiB counts as 300 MiB.
        assert_eq!(
            allowed(Ok(()), 299 * MIB + 1, threshold),
            Err(Refusal::VramInUse {
                used_mb: 300,
                threshold_mb: 300
            })
        );
        assert_eq!(
            allowed(Ok(()), 300 * MIB, threshold),
            Err(Refusal::VramInUse {
                used_mb: 300,
                threshold_mb: 300
            })
        );
        // A zero threshold (the BMG NUC13RNG quirk) never allows D3cold.
        assert_eq!(
            allowed(Ok(()), 0, 0),
            Err(Refusal::VramInUse {
                used_mb: 0,
                threshold_mb: 0
            })
        );
        // The BMG NUC13RNG DMI quirk zeroes the threshold; other BMG
        // and non-BMG parts keep the default.
        assert_eq!(threshold_mb(true, Some("NUC13RNG")), 0);
        assert_eq!(
            threshold_mb(true, Some("NUC13RNGi")),
            DEFAULT_VRAM_THRESHOLD_MB
        );
        assert_eq!(threshold_mb(true, None), DEFAULT_VRAM_THRESHOLD_MB);
        assert_eq!(
            threshold_mb(false, Some("NUC13RNG")),
            DEFAULT_VRAM_THRESHOLD_MB
        );
        // Not capable: the capability refusal wins over any VRAM state.
        assert_eq!(
            allowed(Err(Refusal::NoRootPort), 0, threshold),
            Err(Refusal::NoRootPort)
        );
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel_gpu_power",
        smoke_d3cold_vram_threshold_rounds_up_and_refuses_at_limit
    );
}
