// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! Native BIOS platform acquisition (`bios::Platform`). ACPI objects and the
//! Intel Wi-Fi `_DSM` run through the delegated Power owner's exact-endpoint
//! facade, never under the radio PCI grant alone; UEFI variables come from
//! the EFI runtime GetVariable service; SMBIOS feeds Linux's DMI lists.
use super::bios::{self, Guid, Method, Platform, Profile};
use super::mld_power::{InputStatus, Inputs};
use alloc::vec::Vec;
use narf_aml::Value;
use narf_bus::{BusDevice, BusDeviceCap};
use narf_capabilities::{Cap, Write};
use narf_efi::runtime::EfiGuid;
use narf_power::pci_firmware::{MetadataError, PciDsm, PciMetadata, PciMetadataKey};

fn error(error: MetadataError) -> InputStatus {
    match error {
        MetadataError::Authority => InputStatus::Authority,
        MetadataError::Unavailable => InputStatus::Unavailable,
        MetadataError::Ambiguous => InputStatus::Ambiguous,
        MetadataError::Firmware => InputStatus::Firmware,
    }
}

/// SMBIOS system and board vendors for `iwl_is_{ppag,tas}_approved`.
pub(super) fn dmi() -> bios::Dmi {
    use narf_firmware_smbios::{SmbiosBaseboard, SmbiosSystem};
    let mut systems = [SmbiosSystem::ZERO; 2];
    let mut boards = [SmbiosBaseboard::ZERO; 2];
    if narf_firmware_smbios::copy_system(&mut systems) != 1 {
        return bios::Dmi::default();
    }
    let board = if narf_firmware_smbios::copy_baseboard(&mut boards) == 1 {
        &boards[0].manufacturer[..]
    } else {
        &[]
    };
    bios::dmi(&systems[0].manufacturer, board)
}

fn key(method: Method) -> PciMetadataKey {
    match method {
        Method::Wrds => PciMetadataKey::Wrds,
        Method::Ewrd => PciMetadataKey::Ewrd,
        Method::Wgds => PciMetadataKey::Wgds,
        Method::Ppag => PciMetadataKey::Ppag,
        Method::Wtas => PciMetadataKey::Wtas,
        Method::Wrdd => PciMetadataKey::Wrdd,
        Method::Splc => PciMetadataKey::Splc,
        Method::Eckv => PciMetadataKey::Eckv,
        Method::Wbem => PciMetadataKey::Wbem,
        Method::Dsbr => PciMetadataKey::Dsbr,
        Method::Glai => PciMetadataKey::Glai,
        Method::Wpfc => PciMetadataKey::Wpfc,
    }
}

struct Native {
    metadata: Result<PciMetadata, InputStatus>,
}

impl Platform for Native {
    fn acpi(&mut self, method: Method) -> Result<Option<Value>, InputStatus> {
        let metadata = self.metadata.as_ref().map_err(|e| *e)?;
        metadata.object(key(method)).map_err(error)
    }
    fn dsm(&mut self, function: u8) -> Result<Option<Value>, InputStatus> {
        let metadata = self.metadata.as_ref().map_err(|e| *e)?;
        metadata.dsm(PciDsm::IntelWifi, function).map_err(error)
    }
    fn uefi(&mut self, name: &'static str, guid: Guid) -> Option<Vec<u8>> {
        let guid = match guid {
            Guid::Wifi => EfiGuid::new(
                0x92da_af2f,
                0xc02b,
                0x455b,
                [0xb2, 0xec, 0xf5, 0xa3, 0x59, 0x4f, 0x4a, 0xea],
            ),
            Guid::WifiBt => EfiGuid::new(
                0xe65d_8884,
                0xd4af,
                0x4b20,
                [0x8d, 0x03, 0x77, 0x2e, 0xcc, 0x3d, 0xa5, 0x31],
            ),
        };
        // SAFETY: EFI runtime services stay installed for the kernel's life
        // and this runs in driver task context, never in an interrupt
        // handler, which is `get_variable`'s contract (as btintel-pcie).
        let data = unsafe { narf_efi::runtime::get_variable(name, &guid) }.ok()?;
        // iwl_uefi_get_variable: a zero-size variable is an error.
        (!data.is_empty()).then_some(data)
    }
}

/// Acquire every BIOS table for `profile` (Linux `iwl_m{ld,vm}_get_bios_tables`
/// and the later per-command reads). A failed endpoint discovery reports
/// that fact for each profile table; UEFI-only tables are still read.
// Out of line: the BIOS table set is a ~550-byte local that would sit in
// the async boot chain's poll frame (build/frame-budget.txt).
#[inline(never)]
pub(super) fn read_for(
    device: BusDevice,
    pci: &Cap<BusDeviceCap, Write>,
    mut profile: Profile,
) -> Inputs {
    profile.dmi = dmi();
    let mut platform = Native {
        metadata: PciMetadata::discover(pci, device).map_err(error),
    };
    let mut input = bios::acquire(&mut platform, profile);
    if let Err(reason) = platform.metadata {
        input.status = [reason; 4];
    }
    bios::log(&input);
    input
}

/// `iwl_bios_get_pwr_limit` at the exact endpoint (0 when unavailable,
/// as Linux initializes `dflt_pwr_limit`).
pub(super) fn pwr_limit_for(device: BusDevice, pci: &Cap<BusDeviceCap, Write>) -> u64 {
    let mut platform = Native {
        metadata: PciMetadata::discover(pci, device).map_err(error),
    };
    bios::pwr_limit(&mut platform)
}

/// The BIOS boot configuration at the exact endpoint (all-default when
/// unavailable).
#[inline(never)]
pub(super) fn boot_config_for(
    device: BusDevice,
    pci: &Cap<BusDeviceCap, Write>,
    profile: Profile,
) -> bios::BootConfig {
    let mut platform = Native {
        metadata: PciMetadata::discover(pci, device).map_err(error),
    };
    bios::boot_config(&mut platform, profile)
}

/// ECKV at the exact endpoint (`iwl_bios_get_eckv`; false when unavailable).
pub(super) fn ext_clock_valid_for(device: BusDevice, pci: &Cap<BusDeviceCap, Write>) -> bool {
    let mut platform = Native {
        metadata: PciMetadata::discover(pci, device).map_err(error),
    };
    bios::eckv_valid(&mut platform)
}

/// The MLD (Bz/Sc) profile with Linux's WGDS read (the existing fixture
/// entry point).
pub(super) fn read(device: BusDevice, pci: &Cap<BusDeviceCap, Write>) -> Inputs {
    read_for(
        device,
        pci,
        Profile {
            mld: true,
            ax210: true,
            bz: true,
            integrated: false,
            geo_support: true,
            dmi: bios::Dmi::default(),
        },
    )
}
