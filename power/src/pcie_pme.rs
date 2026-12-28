// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for this file, v7.4:
// - drivers/pci/pcie/pme.c (GPL-2.0): pcie_pme_handle_request,
//   pcie_pme_from_pci_bridge, pcie_pme_walk_bus.
// Linux kernel credits: see LICENSES.md.

//! Which function sent a PME message.
//!
//! The port has the requester ID of the message ([`narf_bus::pcie_pme`]). That is
//! the function itself, or a bridge that speaks for a conventional PCI function:
//! the root port, or function 0 on the secondary bus of a PCIe to PCI bridge. The
//! PME status of the function decides, and it is resumed.

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_bus::pcie_pme::{source_kind, PmeSource};
use narf_bus::{BusDevice, BusKind};

use crate::pci_pm::PciDevPm;

/// A function of the segment of the port.
struct Function {
    pm: Arc<PciDevPm>,
    bus: u8,
    devfn: u8,
    source: PmeSource,
    /// The buses below it.
    below: Option<(u8, u8)>,
}

impl Function {
    fn new(pm: Arc<PciDevPm>) -> Option<Self> {
        let source = source_kind(pm.device());
        let below = narf_bus::pci::bridge_bus_range(pm.device());
        Self::with(pm, source, below)
    }

    fn with(pm: Arc<PciDevPm>, source: PmeSource, below: Option<(u8, u8)>) -> Option<Self> {
        let BusKind::Pcie { addr, .. } = pm.device().kind else {
            return None;
        };
        Some(Self {
            pm,
            bus: addr.bus,
            devfn: addr.device << 3 | addr.function,
            source,
            below,
        })
    }
}

/// `pcie_pme_walk_bus`: the conventional PCI functions on these buses that assert
/// PME#. Every one of them is resumed.
fn walk(functions: &[Function], (first, last): (u8, u8)) -> bool {
    functions
        .iter()
        .filter(|f| f.source == PmeSource::Pci && (first..=last).contains(&f.bus))
        .fold(false, |found, f| f.pm.pme_signalled() || found)
}

/// `pcie_pme_from_pci_bridge`: a PCIe to PCI bridge above `bus` sent the message.
fn from_pci_bridge(functions: &[Function], bus: u8) -> bool {
    functions
        .iter()
        .filter(|f| f.source == PmeSource::PcieToPciBridge)
        .filter_map(|f| f.below)
        .find(|(secondary, _)| *secondary == bus)
        .is_some_and(|below| walk(functions, below))
}

/// `pcie_pme_handle_request` for a message that came to the port at `port`, bus
/// and devfn. `false` for a message that nobody sent.
fn find_source(functions: &[Function], port: (u8, u8), id: u16) -> bool {
    let (bus, devfn) = ((id >> 8) as u8, id as u8);
    let sender = functions.iter().find(|f| (f.bus, f.devfn) == (bus, devfn));
    if port == (bus, devfn) {
        let Some(port) = sender else {
            return false;
        };
        port.pm.stop_pme_poll();
        if port.pm.pci_check_pme_status() {
            port.pm.pm_request_resume();
            return true;
        }
        // It speaks for a function below it.
        return port.below.is_some_and(|below| walk(functions, below));
    }
    if devfn == 0 && from_pci_bridge(functions, bus) {
        return true;
    }
    match sender {
        Some(function) => function.pm.pme_signalled(),
        // The bridge may have used a device number that is not zero.
        None => devfn != 0 && from_pci_bridge(functions, bus),
    }
}

/// Answer the message with the requester ID `id` that came to `port`.
pub(crate) fn handle_request(port: &BusDevice, id: u16) {
    let BusKind::Pcie { addr, .. } = port.kind else {
        return;
    };
    let functions: Vec<_> = PciDevPm::in_segment(addr.segment)
        .into_iter()
        .filter_map(Function::new)
        .collect();
    if !find_source(&functions, (addr.bus, addr.device << 3 | addr.function), id) {
        use core::fmt::Write as _;
        let _ = writeln!(
            narf_console::Writer,
            "pcieport {}: PME: Spurious native interrupt!",
            narf_bus::pci_name(addr)
        );
    }
}

#[cfg(feature = "kernel-test")]
#[path = "pcie_pme_tests.rs"]
mod tests;
