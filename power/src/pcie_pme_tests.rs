// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Who sent a PME message, among models of functions.

use core::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_bus::pci::PciError;
use narf_bus::{BusAddr, BusDeviceCap, DeviceId, PcieAddr};
use narf_capabilities::{Cap, Write};
use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;
use crate::pci_pm::PciSleepIo;

const SEGMENT: u16 = 0x7f54;
/// `PCI_PM_CTRL_PME_ENABLE`, `PCI_PM_CTRL_PME_STATUS`.
const ENABLE: u16 = 1 << 8;
const STATUS: u16 = 1 << 15;

/// A PM capability with PME from every state.
struct Model(AtomicU16);

impl PciSleepIo for Model {
    fn pmc(&self) -> Option<u16> {
        Some(0xf803)
    }
    fn read_pmcsr(&self) -> u16 {
        self.0.load(Ordering::Acquire)
    }
    fn write_pmcsr(&self, pmcsr: u16) {
        // PME_Status is cleared by a one.
        let status = self.read_pmcsr() & STATUS & !pmcsr;
        self.0.store(pmcsr & !STATUS | status, Ordering::Release);
    }
    fn save_state(&self) -> Result<(), PciError> {
        Ok(())
    }
    fn restore_state(&self) -> Result<(), PciError> {
        Ok(())
    }
    fn delay_us(&self, _us: u64) {}
}

/// A function and the count of its resume requests.
struct Node {
    function: Function,
    model: TcbArc<Model>,
    resumed: Arc<AtomicUsize>,
}

fn node(bus: u8, device: u8, source: PmeSource, below: Option<(u8, u8)>) -> Option<Node> {
    let addr = PcieAddr::new(SEGMENT, bus, device, 0);
    let device = BusDevice {
        addr: BusAddr::Pcie(addr),
        id: DeviceId {
            vendor: 0x1d6a,
            device: 0x04c0,
            class: 0x02_00_00,
            subsystem_vendor: 0,
            subsystem_id: 0,
        },
        kind: BusKind::Pcie {
            addr,
            cfg_phys: narf_memory::PhysAddr::new(0),
        },
    };
    let cap = Cap::<BusDeviceCap, Write>::bootstrap_with(&crate::creator::creator()).ok()?;
    let model = TcbArc::new(Model(AtomicU16::new(0)));
    let pm = PciDevPm::with_io(cap, device, model.clone(), None, below.is_none());
    let resumed = Arc::new(AtomicUsize::new(0));
    let count = resumed.clone();
    pm.set_resume_request(Some(TcbArc::new(move || {
        count.fetch_add(1, Ordering::AcqRel);
    })));
    Some(Node {
        function: Function::with(pm, source, below)?,
        model,
        resumed,
    })
}

/// A root port 00:01.0. Below it are a function 01:00.0 and a PCIe to PCI bridge
/// 01:02.0, with two functions on bus 2.
fn smoke_power_pcie_pme_finds_the_source() -> TestResult {
    let port = (0, 1 << 3);
    let nodes = [
        node(0, 1, PmeSource::Pcie, Some((1, 2))),
        node(1, 0, PmeSource::Pcie, None),
        node(1, 2, PmeSource::PcieToPciBridge, Some((2, 2))),
        node(2, 3, PmeSource::Pci, None),
        node(2, 4, PmeSource::Pci, None),
    ];
    let mut parts = Vec::new();
    let mut functions = Vec::new();
    for node in nodes {
        let Some(node) = node else {
            return TestResult::Fail("a function without PM state");
        };
        parts.push((node.model, node.resumed));
        functions.push(node.function);
    }
    // Each case: the requester ID, who has its PME status set, whether a source is
    // found, and who is resumed.
    let cases: [(u16, &[usize], bool, &str); 8] = [
        (0x0100, &[1], true, "the function itself"),
        (0x0100, &[], false, "a function that did not send it"),
        (0x0008, &[0], true, "the port itself"),
        (0x0008, &[3, 4], true, "the port for two PCI functions"),
        (0x0200, &[4], true, "the bridge for a PCI function"),
        (0x0238, &[3], true, "the bridge with another device number"),
        (0x0238, &[], false, "a device number that does not exist"),
        (0x0500, &[1], false, "a bus that does not exist"),
    ];
    for (id, senders, found, what) in cases {
        for (index, (model, resumed)) in parts.iter().enumerate() {
            let sent = if senders.contains(&index) { STATUS } else { 0 };
            model.0.store(ENABLE | sent, Ordering::Release);
            resumed.store(0, Ordering::Release);
        }
        if find_source(&functions, port, id) != found {
            return TestResult::Fail(what);
        }
        for (index, (model, resumed)) in parts.iter().enumerate() {
            let woken = found && senders.contains(&index);
            if resumed.load(Ordering::Acquire) != usize::from(woken) {
                return TestResult::Fail(what);
            }
            // PME goes off with its status, so that it does not flood the port.
            if woken && model.read_pmcsr() & (ENABLE | STATUS) != 0 {
                return TestResult::Fail("a source that was found still sends PME");
            }
        }
    }
    if let Ok(cap) = Cap::<BusDeviceCap, Write>::bootstrap_with(&crate::creator::creator()) {
        for function in &functions {
            let _ = narf_bus::wakeup::device_init_wakeup(&cap, function.pm.device(), false);
        }
    }
    TestResult::Pass
}
kernel_test_in!("power/pci_pm", smoke_power_pcie_pme_finds_the_source);
