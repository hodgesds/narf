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
//!   ISA bridge), pci.ids name. Correction to the census note:
//!   Linux does **not** bind this ID — `drivers/mfd/lpc_ich.c`'s
//!   `lpc_ich_ids[]` ends at Lewisburg (`0xa1c1`–`0xa243`), and
//!   `lspci -k` on Alder Lake machines shows no kernel driver for
//!   `5182` (GPIO is ACPI/pinctrl, watchdog is WDAT). Unbound is
//!   Linux parity here, not a gap. What `lpc_ich` would have
//!   decoded — the ACPI I/O base and its GPE/SMI/PMC/TCO windows
//!   — is still useful to ACPI/iTCO consumers, so probe decodes
//!   it read-only ([`decode_acpi_bases`]) and records it, without
//!   binding or writing anything.
//!
//! This module claims exactly those three IDs so a boot transcript
//! names them, then refuses the bind: `probe` writes no config
//! space, BAR or MMIO, sets no command bits, and returns
//! `ProbeError::NotDriven` with the reason. (The eSPI entry reads two
//! config dwords for the decode above; reads only.) The device
//! stays unbound — the honest, Linux-parity state — instead of
//! being silently skipped or, worse, recorded as bound by a
//! driver that does nothing. A real driver for any of the three
//! replaces its entry here.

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
        refusal:
            "intel_adl_admission: eSPI identified, unbound as in Linux (lpc_ich does not claim 5182) (#3828)",
    },
];

/// The admission entry for `did`, if this module claims it.
pub fn admission_for(did: u16) -> Option<&'static Admission> {
    ADMISSIONS.iter().find(|a| a.device == did)
}

// ── eSPI ACPI-base decode (Linux lpc_ich register layout) ────────
//
// Offsets from `drivers/mfd/lpc_ich.c`: ACPIBASE 0x40,
// ACPICTRL_PMCBASE 0x44, and the I/O windows at ACPIBASE+0x08
// (PMC), +0x28 (GPE0), +0x30 (SMI), +0x60 (TCO). The base itself
// is `config & 0x0000ff80` (lpc_ich_init_gpio / _init_wdt).
// Decode only: no ACPI-space enable write (lpc_ich writes
// ACPICTRL bit 7 / PMC bit 1 on chipsets it binds; firmware has
// already configured this function, and Linux leaves it alone).

/// `ACPIBASE` config offset.
pub const ACPIBASE_CFG: u16 = 0x40;
/// `ACPICTRL_PMCBASE` config offset.
pub const ACPICTRL_PMCBASE_CFG: u16 = 0x44;

/// Decoded ACPI I/O windows behind the eSPI function.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct AcpiBases {
    /// ACPI I/O base (`ACPIBASE & 0xff80`); 0 = uninitialized.
    pub pmbase: u16,
    /// Raw ACPICTRL/PMC-base dword at 0x44, recorded verbatim.
    pub acpi_ctrl_pmcbase_raw: u32,
}

impl AcpiBases {
    /// PMC window (`ACPIBASE_PMC_OFF` 0x08..=0x0c).
    pub fn pmc(&self) -> Option<u16> {
        self.window(0x08)
    }
    /// GPE0 window (`ACPIBASE_GPE_OFF` 0x28..=0x2f).
    pub fn gpe0(&self) -> Option<u16> {
        self.window(0x28)
    }
    /// SMI window (`ACPIBASE_SMI_OFF` 0x30..=0x33).
    pub fn smi(&self) -> Option<u16> {
        self.window(0x30)
    }
    /// TCO window (`ACPIBASE_TCO_OFF` 0x60..=0x7f).
    pub fn tco(&self) -> Option<u16> {
        self.window(0x60)
    }
    fn window(&self, off: u16) -> Option<u16> {
        if self.pmbase == 0 {
            None
        } else {
            Some(self.pmbase + off)
        }
    }
}

/// Pure decode of the two config dwords. `None` if the ACPI
/// base reads all-ones (function not responding).
pub fn decode_acpi_bases(acpibase_cfg: u32, acpi_ctrl_pmcbase_cfg: u32) -> Option<AcpiBases> {
    if acpibase_cfg == u32::MAX {
        return None;
    }
    Some(AcpiBases {
        pmbase: (acpibase_cfg & 0x0000_ff80) as u16,
        acpi_ctrl_pmcbase_raw: acpi_ctrl_pmcbase_cfg,
    })
}

static ESPI_ACPI_BASES: narf_lib::sync::IrqSafeSpinLock<Option<AcpiBases>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);

/// ACPI bases decoded at eSPI probe, for ACPI/iTCO consumers.
pub fn espi_acpi_bases() -> Option<AcpiBases> {
    *ESPI_ACPI_BASES.lock()
}

/// Probe entry — installed via `bus::register_pci_driver`.
///
/// Identification only: no config, BAR or MMIO writes, and the
/// bind is always refused so nothing records these as driven.
/// The eSPI entry additionally reads ACPIBASE/ACPICTRL and
/// records the decoded ACPI windows.
pub fn probe(device: BusDevice, cap: Cap<BusDeviceCap, Write>) -> Result<(), ProbeError> {
    if device.id.vendor != ADMISSION_VENDOR {
        return Err(ProbeError::NotForThisDriver);
    }
    let Some(admission) = admission_for(device.id.device) else {
        return Err(ProbeError::NotForThisDriver);
    };
    if device.id.device == DEV_ESPI_ADL {
        let acpibase =
            narf_bus::pci::read_config32(&cap, &device, ACPIBASE_CFG).unwrap_or(u32::MAX);
        let ctrl =
            narf_bus::pci::read_config32(&cap, &device, ACPICTRL_PMCBASE_CFG).unwrap_or(u32::MAX);
        if let Some(bases) = decode_acpi_bases(acpibase, ctrl) {
            {
                use core::fmt::Write as _;
                let _ = writeln!(
                    narf_console::Writer,
                    "  intel_adl_admission: eSPI ACPI pmbase={:#06x} gpe0={:?} tco={:?}",
                    bases.pmbase,
                    bases.gpe0(),
                    bases.tco(),
                );
            }
            *ESPI_ACPI_BASES.lock() = Some(bases);
        }
    }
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
    Err(ProbeError::NotDriven(admission.refusal))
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
