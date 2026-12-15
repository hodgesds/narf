// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Alder Lake functions with no NARF driver yet: admission + refusal.
//!
//! Census slice A of #3828 (tip `bcb1acd1`): the U15 host/DRAM
//! controller (`8086:4601`, claimed by `edac::igen6`), UHD GT1
//! (`8086:46a3`/`46b3`, claimed by the Intel GPU driver) and PMT
//! (`8086:467d`, claimed discovery-only by `intel_vsec`) already
//! bind. Three functions on the same machine claimed nothing and
//! fell through the probe walk unnamed:
//!
//! - `8086:464f` — 12th Gen Core Gaussian & Neural Accelerator
//!   (class `08:80`), pci.ids name. Linux hardware probes show no
//!   driver bound to this ID; NARF has no GNA driver at all (the
//!   `accel` crate's Intel NPU is the later VPU, a different part).
//! - `8086:51ef` — Alder Lake PCH Shared SRAM (class `05:00`),
//!   pci.ids name. No Linux driver binds it in probes either; it
//!   is firmware-owned SRAM, not a host-usable memory window.
//! - `8086:5182` — Alder Lake PCH eSPI Controller (class `06:01`,
//!   ISA bridge), pci.ids name. Linux binds this family through
//!   `lpc_ich` (GPIO / LPC decode); NARF has no LPC/eSPI driver,
//!   so EC and legacy decode behind it are unreachable for now.
//!
//! This module claims exactly those three IDs so a boot transcript
//! names them, then refuses the bind: `probe` touches no config
//! space, BAR or MMIO, sets no command bits, and returns
//! `ProbeError::Other` with the reason. The device stays unbound —
//! the honest state — instead of being silently skipped or, worse,
//! recorded as bound by a driver that does nothing. A real driver
//! for any of the three replaces its entry here.

use narf_bus::{BusDevice, BusDeviceCap, ProbeError};
use narf_capabilities::{Cap, Write};

/// Intel.
pub const ADMISSION_VENDOR: u16 = 0x8086;
/// 12th Gen Core Gaussian & Neural Accelerator (GNA), pci.ids.
pub const DEV_GNA_ADL: u16 = 0x464F;
/// Alder Lake PCH Shared SRAM, pci.ids.
pub const DEV_SHARED_SRAM_ADL: u16 = 0x51EF;
/// Alder Lake PCH eSPI Controller, pci.ids.
pub const DEV_ESPI_ADL: u16 = 0x5182;

/// One admitted-but-unimplemented function.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Admission {
    /// PCI device ID.
    pub device: u16,
    /// pci.ids name, for the boot transcript.
    pub name: &'static str,
    /// Why the bind is refused, surfaced in the probe log.
    pub refusal: &'static str,
}

/// Every function this module admits and refuses.
pub const ADMISSIONS: &[Admission] = &[
    Admission {
        device: DEV_GNA_ADL,
        name: "12th Gen Core Gaussian & Neural Accelerator",
        refusal: "intel_adl_admission: GNA identified, no GNA driver in tree (#3828)",
    },
    Admission {
        device: DEV_SHARED_SRAM_ADL,
        name: "Alder Lake PCH Shared SRAM",
        refusal:
            "intel_adl_admission: Shared SRAM identified, firmware-owned, no host driver (#3828)",
    },
    Admission {
        device: DEV_ESPI_ADL,
        name: "Alder Lake PCH eSPI Controller",
        refusal: "intel_adl_admission: eSPI identified, no LPC/eSPI driver in tree (#3828)",
    },
];

/// The admission entry for `did`, if this module claims it.
pub fn admission_for(did: u16) -> Option<&'static Admission> {
    ADMISSIONS.iter().find(|a| a.device == did)
}

/// Probe entry — installed via `bus::register_pci_driver`.
///
/// Identification only: no config, BAR or MMIO access, and the bind
/// is always refused so nothing records these as driven.
pub fn probe(device: BusDevice, _cap: Cap<BusDeviceCap, Write>) -> Result<(), ProbeError> {
    if device.id.vendor != ADMISSION_VENDOR {
        return Err(ProbeError::NotForThisDriver);
    }
    let Some(admission) = admission_for(device.id.device) else {
        return Err(ProbeError::NotForThisDriver);
    };
    {
        use core::fmt::Write as _;
        let _ = writeln!(
            narf_console::Writer,
            "  intel_adl_admission: {:04x}:{:04x} {} — identified, not driven",
            device.id.vendor,
            device.id.device,
            admission.name,
        );
    }
    Err(ProbeError::Other(admission.refusal))
}

/// Register one exact match per admitted device ID.
pub fn register_pci_driver() {
    for admission in ADMISSIONS {
        narf_bus::register_pci_driver(narf_bus::PciMatch {
            name: "intel_adl_admission",
            kind: narf_bus::MatchKind::VendorDevice {
                vendor: ADMISSION_VENDOR,
                device: admission.device,
            },
            probe,
        });
    }
}
