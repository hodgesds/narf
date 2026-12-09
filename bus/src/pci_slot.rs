// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Physical PCI slots (`/sys/bus/pci/slots/<name>/`).
//!
//! Linux: `pci_create_slot` / `make_slot_name` and the `address`,
//! `max_bus_speed`, `cur_bus_speed` attributes (`drivers/pci/slot.c`);
//! the slot a PCIe hotplug port registers (`pciehp` `init_slot`: named by
//! the Physical Slot Number of Slot Capabilities, slot number 0 on the
//! port's secondary bus).
//!
//! A slot exists for every Root or Downstream Port with Slot Implemented
//! and Hot-Plug Capable set.
// LINUX-GAP: NARF runs no pciehp/acpiphp driver, so slots carry no
// hotplug-core attributes (`power`, `attention`, `latch`, `adapter`),
// and slots that only ACPI `_SUN` describes (the `pci_slot` driver) are
// not registered.

use alloc::string::String;
use alloc::vec::Vec;

use crate::device::BusDevice;
use crate::pci_cfg::{self, exp, port_type};

/// One registered slot.
#[derive(Clone, Debug)]
pub struct PciSlot {
    /// Directory name (`pci_slot_name`).
    pub name: String,
    pub segment: u16,
    /// The slot's bus (the port's secondary bus).
    pub bus: u8,
    /// Device number on that bus; 0xff = the whole bus.
    pub number: u8,
    /// The port whose link feeds the slot (`slot->bus->self`).
    pub port: BusDevice,
}

/// Every slot, in bus order, with `make_slot_name`'s `-N` suffix on a
/// repeated Physical Slot Number.
pub fn slots() -> Vec<PciSlot> {
    let mut out: Vec<PciSlot> = Vec::new();
    for d in crate::registry::devices() {
        let Some(addr) = pci_cfg::pcie_addr(&d) else {
            continue;
        };
        if !matches!(
            pci_cfg::pcie_type(&d),
            Some(port_type::ROOT_PORT | port_type::DOWNSTREAM)
        ) {
            continue;
        }
        let Some(cap) = pci_cfg::pcie_cap(&d) else {
            continue;
        };
        let flags = pci_cfg::read16(&d, cap + exp::FLAGS).unwrap_or(0);
        if flags == u16::MAX || flags & exp::FLAGS_SLOT == 0 {
            continue;
        }
        let Some(sltcap) = pci_cfg::pcie_read32(&d, exp::SLTCAP) else {
            continue;
        };
        if sltcap & exp::SLTCAP_HPC == 0 {
            continue;
        }
        let Some((secondary, _)) = crate::pci::bridge_bus_range(&d) else {
            continue;
        };
        let psn = (sltcap & exp::SLTCAP_PSN) >> 19;
        let base = alloc::format!("{psn}");
        let mut name = base.clone();
        let mut dup = 1;
        while out.iter().any(|s| s.name == name) {
            name = alloc::format!("{base}-{dup}");
            dup += 1;
        }
        out.push(PciSlot {
            name,
            segment: addr.segment,
            bus: secondary,
            number: 0,
            port: d,
        });
    }
    out
}

impl PciSlot {
    /// `address_read_file`.
    pub fn address(&self) -> String {
        if self.number == 0xff {
            alloc::format!("{:04x}:{:02x}\n", self.segment, self.bus)
        } else {
            alloc::format!(
                "{:04x}:{:02x}:{:02x}\n",
                self.segment,
                self.bus,
                self.number
            )
        }
    }

    /// `max_speed_read_file`: `pci_speed_string(slot->bus->max_bus_speed)`.
    pub fn max_bus_speed(&self) -> String {
        let (max, _) = crate::pci_link::bus_speeds(&self.port);
        alloc::format!("{}\n", crate::pci_link::speed_string(max))
    }

    /// `cur_speed_read_file`: `pci_speed_string(slot->bus->cur_bus_speed)`.
    pub fn cur_bus_speed(&self) -> String {
        let (_, cur) = crate::pci_link::bus_speeds(&self.port);
        alloc::format!("{}\n", crate::pci_link::speed_string(cur))
    }
}
