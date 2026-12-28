// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux source for this file: drivers/pci/pci.c (GPL-2.0):
// pci_bridge_d3_possible, bridge_d3_denylist, pcie_port_pm_setup.
// Linux kernel credits: see LICENSES.md.

//! Whether a PCIe port may enter D3 at all: Linux `pci_bridge_d3_possible`.
//!
//! Ports of machines from 2015 or later may, on x86. A hot-plug port may only
//! when the firmware says that it still sees its slot from there, because
//! vendors did not test the native way. `pcie_port_pm=off` and
//! `pcie_port_pm=force` on the kernel command line decide for all.

use alloc::string::String;

use narf_bus::pci_state::PortPower;

/// `pci_bridge_d3_disable`, `pci_bridge_d3_force`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Forced {
    Off,
    On,
}

/// The machine's part of the answer.
#[derive(Clone, Debug, Default)]
struct Machine {
    /// `dmi_get_bios_year`, 0 when unknown.
    bios_year: u32,
    board_vendor: String,
    board_name: String,
    board_version: String,
}

/// `bridge_d3_denylist`: a root port of these boards does not come back, or
/// their firmware is confused by it. A field left empty matches everything.
const DENIED: [(&str, &str, &str); 3] = [
    ("Gigabyte Technology Co., Ltd.", "X299 DESIGNARE EX-CF", ""),
    ("Elo Touch Solutions", "Geminilake", "Continental Z2"),
    ("Hewlett-Packard", "1972", "95.33"),
];

/// A string of the firmware, without the padding.
pub(crate) fn text(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).trim().into()
}

/// The year of `mm/dd/yyyy`, or of `mm/dd/yy` in the 1990s.
fn year(date: &str) -> u32 {
    let year = date
        .rsplit('/')
        .next()
        .and_then(|y| y.parse().ok())
        .unwrap_or(0);
    match year {
        0 => 0,
        96..=99 => 1900 + year,
        1..=95 => 2000 + year,
        _ => year,
    }
}

impl Machine {
    fn read() -> Self {
        let mut bios = [narf_firmware_smbios::SmbiosBios::ZERO];
        let mut board = [narf_firmware_smbios::SmbiosBaseboard::ZERO];
        let mut machine = Self::default();
        if narf_firmware_smbios::copy_bios(&mut bios) > 0 {
            machine.bios_year = year(&text(&bios[0].release_date));
        }
        if narf_firmware_smbios::copy_baseboard(&mut board) > 0 {
            machine.board_vendor = text(&board[0].manufacturer);
            machine.board_name = text(&board[0].product);
            machine.board_version = text(&board[0].version);
        }
        machine
    }

    fn denied(&self) -> bool {
        DENIED.iter().any(|(vendor, name, version)| {
            self.board_vendor.contains(vendor)
                && self.board_name.contains(name)
                && self.board_version.contains(version)
        })
    }
}

/// `pcie_port_pm=`.
fn forced() -> Option<Forced> {
    narf_boot::args()
        .values("pcie_port_pm")
        .last()
        .and_then(|value| match value {
            "off" => Some(Forced::Off),
            "force" => Some(Forced::On),
            _ => None,
        })
}

/// `pci_bridge_d3_possible`. `platform` is `platform_pci_bridge_d3`, which
/// only answers for a hot-plug port.
fn decide(port: &PortPower, platform: bool, forced: Option<Forced>, machine: &Machine) -> bool {
    let x86 = cfg!(target_arch = "x86_64");
    if !port.port || forced == Some(Forced::Off) || (port.hotplug && !port.native_hotplug) {
        return false;
    }
    if forced == Some(Forced::On) || port.thunderbolt || (port.hotplug && platform) {
        return true;
    }
    !(x86 && (port.hotplug || machine.denied() || machine.bios_year < 2015))
}

/// Whether the port may enter D3 on this machine.
pub(crate) fn possible(port: &PortPower, platform: bool) -> bool {
    port.port && decide(port, platform, forced(), &Machine::read())
}

#[cfg(feature = "kernel-test")]
mod tests {
    use narf_kernel_test::{kernel_test_in, kt_assert_eq, TestResult};

    use super::*;

    fn bridge_d3_follows_port_and_machine() -> TestResult {
        let port = PortPower {
            port: true,
            ..PortPower::default()
        };
        let slot = PortPower {
            hotplug: true,
            native_hotplug: true,
            ..port
        };
        let new = Machine {
            bios_year: 2024,
            ..Machine::default()
        };
        let old = Machine {
            bios_year: 2012,
            ..Machine::default()
        };
        let x86 = cfg!(target_arch = "x86_64");
        kt_assert_eq!(decide(&port, false, None, &new), true);
        kt_assert_eq!(decide(&port, false, None, &old), !x86);
        kt_assert_eq!(decide(&port, false, Some(Forced::On), &old), true);
        kt_assert_eq!(decide(&port, false, Some(Forced::Off), &new), false);
        kt_assert_eq!(decide(&PortPower::default(), true, None, &new), false);
        // A slot needs the firmware's word on x86.
        kt_assert_eq!(decide(&slot, false, None, &new), !x86);
        kt_assert_eq!(decide(&slot, true, None, &new), true);
        let foreign = PortPower {
            native_hotplug: false,
            ..slot
        };
        kt_assert_eq!(decide(&foreign, true, None, &new), false);
        let thunderbolt = PortPower {
            thunderbolt: true,
            ..slot
        };
        kt_assert_eq!(decide(&thunderbolt, false, None, &old), true);
        let denied = Machine {
            board_vendor: String::from("Hewlett-Packard"),
            board_name: String::from("1972"),
            board_version: String::from("95.33"),
            ..new
        };
        kt_assert_eq!(decide(&port, false, None, &denied), !x86);
        kt_assert_eq!(year("06/21/2024"), 2024);
        kt_assert_eq!(year("12/01/99"), 1999);
        kt_assert_eq!(year(""), 0);
        TestResult::Pass
    }
    kernel_test_in!("power/pci_pm", bridge_d3_follows_port_and_machine);
}
