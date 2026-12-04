// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! BIOS acquisition through the bound module device's fixed firmware KABI.
use super::bios::{self, Guid, Method, Platform, Profile};
use super::bios_abi as abi;
use super::mld_power::{InputStatus, Inputs};
use super::module::kernel::{
    narf_aml::Value,
    narf_bus::{BusDevice, BusDeviceCap},
    narf_capabilities::{Cap, Write},
};
use alloc::vec::Vec;

unsafe extern "C" {
    fn narf_pci_firmware_query(
        dev: u64,
        source: u32,
        key: u32,
        out: *mut u8,
        out_len: usize,
        out_needed: *mut usize,
    ) -> i32;
}

fn status(errno: i32) -> InputStatus {
    match errno {
        -1 | -13 => InputStatus::Authority,
        -76 => InputStatus::Ambiguous,
        -19 => InputStatus::Unavailable,
        _ => InputStatus::Firmware,
    }
}

fn key(method: Method) -> u32 {
    match method {
        Method::Wrds => 1,
        Method::Ewrd => 2,
        Method::Wgds => 3,
        Method::Ppag => 4,
        Method::Wtas => 5,
        Method::Wrdd => 6,
        Method::Splc => 7,
        Method::Eckv => 8,
        Method::Wbem => 9,
        Method::Dsbr => 10,
        Method::Glai => 11,
        Method::Wpfc => 12,
    }
}

struct Module {
    dev: u64,
}

impl Module {
    fn new(pci: &Cap<BusDeviceCap, Write>) -> Self {
        Self {
            dev: pci.device_token(),
        }
    }

    fn query(&self, source: u32, key: u32) -> Result<Option<Vec<u8>>, InputStatus> {
        abi::fetch(source, |out, len, needed| {
            // SAFETY: fetch owns the full bounded writable buffer and a
            // separate needed local. BIOS acquisition runs in driver task
            // context without an IRQ lock, like the built-in adapter.
            unsafe { narf_pci_firmware_query(self.dev, source, key, out, len, needed) }
        })
        .map_err(status)
    }

    fn value(&self, source: u32, key: u32) -> Result<Option<Value>, InputStatus> {
        self.query(source, key)?
            .map(|bytes| abi::decode(&bytes).map_err(|_| InputStatus::Firmware))
            .transpose()
    }
}

impl Platform for Module {
    fn acpi(&mut self, method: Method) -> Result<Option<Value>, InputStatus> {
        self.value(abi::ACPI, key(method))
    }
    fn dsm(&mut self, function: u8) -> Result<Option<Value>, InputStatus> {
        self.value(abi::DSM_INTEL_WIFI, u32::from(function))
    }
    fn uefi(&mut self, name: &'static str, guid: Guid) -> Option<Vec<u8>> {
        let guid = match guid {
            Guid::Wifi => abi::Guid::Wifi,
            Guid::WifiBt => abi::Guid::WifiBt,
        };
        let key = abi::VARIABLES
            .iter()
            .position(|entry| *entry == (name, guid))? as u32
            + 1;
        // Linux treats optional EFI read failures as an unavailable source;
        // ACPI authority/firmware errors above remain distinct statuses.
        self.query(abi::UEFI, key).ok()?
    }
}

fn dmi() -> bios::Dmi {
    use super::module::kernel::narf_firmware_smbios::{
        self as smbios, SmbiosBaseboard, SmbiosSystem,
    };
    let mut systems = [SmbiosSystem::ZERO; 2];
    let mut boards = [SmbiosBaseboard::ZERO; 2];
    if smbios::copy_system(&mut systems) != 1 {
        return bios::Dmi::default();
    }
    let board = if smbios::copy_baseboard(&mut boards) == 1 {
        &boards[0].manufacturer[..]
    } else {
        &[]
    };
    bios::dmi(&systems[0].manufacturer, board)
}

#[inline(never)]
pub(super) fn read_for(
    _device: BusDevice,
    pci: &Cap<BusDeviceCap, Write>,
    mut profile: Profile,
) -> Inputs {
    profile.dmi = dmi();
    let input = bios::acquire(&mut Module::new(pci), profile);
    bios::log(&input);
    input
}

pub(super) fn pwr_limit_for(_device: BusDevice, pci: &Cap<BusDeviceCap, Write>) -> u64 {
    bios::pwr_limit(&mut Module::new(pci))
}

#[inline(never)]
pub(super) fn boot_config_for(
    _device: BusDevice,
    pci: &Cap<BusDeviceCap, Write>,
    profile: Profile,
) -> bios::BootConfig {
    bios::boot_config(&mut Module::new(pci), profile)
}

pub(super) fn ext_clock_valid_for(_device: BusDevice, pci: &Cap<BusDeviceCap, Write>) -> bool {
    bios::eckv_valid(&mut Module::new(pci))
}
