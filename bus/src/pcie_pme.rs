// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for this file, v7.4:
// - drivers/pci/pcie/pme.c (GPL-2.0): the PME service of root ports and event
//   collectors.
// - drivers/pci/pcie/rcec.c (GPL-2.0): pcie_walk_rcec.
// Linux kernel credits: see LICENSES.md.

//! The native PME service of a root port or a Root Complex Event Collector.
//!
//! A PCIe function that wants to be woken sends a PME message. The root port
//! above it keeps the message in Root Status and raises an interrupt, if the
//! firmware left PME to the system (`_OSC`, [`crate::pci_osc`]). The interrupt
//! handler turns the interrupt off. A task then takes each message, has the
//! function found and resumed, and turns the interrupt on again.
//!
//! Who sent the message is known by its requester ID. The state of the function
//! is kept in `narf_power`, which sets [`set_request_handler`].
//!
//! In a sleep the interrupt of a port wakes the system if the port or a function
//! below it may do that. It is off otherwise.

extern crate alloc;

use alloc::vec::Vec;

use narf_capabilities::{Cap, Write};
use narf_interrupts::dispatch::IrqStatus;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbVec;

use crate::device::{BusDevice, BusKind};
use crate::pci::pme::armed_by_driver;
use crate::pci_cfg::{self, exp, port_type};
use crate::registry::BusDeviceCap;
use crate::wakeup::{device_may_wakeup, device_set_wakeup_capable};
use crate::{BusAddr, PcieAddr};

/// `PCI_EXP_RTCTL_PMEIE`.
const RTCTL_PMEIE: u16 = 0x0008;
/// `PCI_EXP_RTSTA_PME_RQ_ID`, `PCI_EXP_RTSTA_PME`, `PCI_EXP_RTSTA_PENDING`.
const RTSTA_REQUESTER: u32 = 0x0000_ffff;
const RTSTA_PME: u32 = 0x0001_0000;
const RTSTA_PENDING: u32 = 0x0002_0000;

/// `PCI_EXT_CAP_ID_RCEC` with its registers.
const EXT_RCEC: u16 = 0x07;
const RCEC_BITMAP: u64 = 4;
const RCEC_BUSN: u64 = 8;
/// `PCI_RCEC_BUSN_REG_VER`.
const RCEC_BUSN_VERSION: u32 = 2;

/// How long a port may say that another message is pending without showing it.
/// Linux waits for as long as the port says so.
const PENDING_MS: u64 = 1_000;

/// The root registers of a port.
trait Root {
    /// Root Status.
    fn status(&self) -> u32;
    /// `pcie_clear_root_pme_status`.
    fn clear_status(&self);
    /// `pcie_pme_interrupt_enable`.
    fn enable_interrupt(&self, on: bool);
}

impl Root for BusDevice {
    fn status(&self) -> u32 {
        pci_cfg::pcie_read32(self, exp::RTSTA).unwrap_or(u32::MAX)
    }
    fn clear_status(&self) {
        if let Some(cap) = pci_cfg::pcie_cap(self) {
            pci_cfg::write32(self, cap + exp::RTSTA, RTSTA_PME);
        }
    }
    fn enable_interrupt(&self, on: bool) {
        if let Some(control) = pci_cfg::pcie_read16(self, exp::RTCTL) {
            let control = if on {
                control | RTCTL_PMEIE
            } else {
                control & !RTCTL_PMEIE
            };
            pci_cfg::pcie_write16(self, exp::RTCTL, control);
        }
    }
}

/// What the task does next.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Step {
    /// A message of the function with this requester ID.
    Request(u16),
    /// Another message is on its way.
    Pending,
    Done,
}

/// `struct pcie_pme_service_data`.
#[derive(Copy, Clone, Debug, Default)]
struct State {
    /// Keep the interrupt off.
    noirq: bool,
    /// The interrupt wakes the system (`enable_irq_wake`).
    wake: bool,
}

impl State {
    /// `pcie_pme_irq`: whether there is work.
    fn interrupt(&self, root: &impl Root) -> bool {
        let status = root.status();
        if status == u32::MAX || status & RTSTA_PME == 0 {
            return false;
        }
        root.enable_interrupt(false);
        true
    }

    /// One round of `pcie_pme_work_fn`. With `give_up` it no longer waits for a
    /// pending message.
    fn next(&self, root: &impl Root, give_up: bool) -> Step {
        if self.noirq {
            return Step::Done;
        }
        let status = root.status();
        if status != u32::MAX {
            if status & RTSTA_PME != 0 {
                // It is set again if another message is pending.
                root.clear_status();
                return Step::Request((status & RTSTA_REQUESTER) as u16);
            }
            if status & RTSTA_PENDING != 0 && !give_up {
                return Step::Pending;
            }
        }
        root.enable_interrupt(true);
        Step::Done
    }

    /// `pcie_pme_disable_interrupt`.
    fn disable(&mut self, root: &impl Root) {
        root.enable_interrupt(false);
        root.clear_status();
        self.noirq = true;
    }

    /// `pcie_pme_resume`. Returns whether the interrupt was one that wakes the
    /// system.
    fn resume(&mut self, root: &impl Root) -> bool {
        if self.noirq {
            root.clear_status();
            root.enable_interrupt(true);
            self.noirq = false;
        }
        core::mem::take(&mut self.wake)
    }
}

/// A port with the service.
#[derive(Copy, Clone, Debug)]
struct Port {
    device: BusDevice,
    vector: u8,
    state: State,
}

static PORTS: IrqSafeSpinLock<TcbVec<Port>> = IrqSafeSpinLock::new(TcbVec::new());

/// `pcie_pme_handle_request`: find the function behind a requester ID below the
/// port, and resume it.
pub type RequestHandler = fn(&BusDevice, u16);

static REQUEST_HANDLER: IrqSafeSpinLock<Option<RequestHandler>> = IrqSafeSpinLock::new(None);

/// Set who answers a PME.
pub fn set_request_handler(handler: RequestHandler) {
    *REQUEST_HANDLER.lock() = Some(handler);
}

/// How a function takes part in PME.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PmeSource {
    /// It asserts PME#, and has no requester ID of its own.
    Pci,
    Pcie,
    /// A PCIe to PCI bridge, which sends the message for the functions below it.
    PcieToPciBridge,
}

/// How `device` takes part in PME (`pci_is_pcie`, `pci_pcie_type`).
pub fn source_kind(device: &BusDevice) -> PmeSource {
    match pci_cfg::pcie_type(device) {
        None => PmeSource::Pci,
        Some(port_type::PCI_BRIDGE) => PmeSource::PcieToPciBridge,
        Some(_) => PmeSource::Pcie,
    }
}

/// Names a port to its interrupt handler.
pub(crate) fn cookie(addr: BusAddr) -> u64 {
    match addr {
        BusAddr::Pcie(a) => {
            u64::from(a.segment) << 16
                | u64::from(a.bus) << 8
                | u64::from(a.device) << 3
                | u64::from(a.function)
        }
        BusAddr::Mmio(_) => u64::MAX,
    }
}

/// Run `f` for the port, if it has the service.
fn with_port<R>(port: u64, f: impl FnOnce(&mut Port) -> R) -> Option<R> {
    PORTS
        .lock()
        .iter_mut()
        .find(|p| cookie(p.device.addr) == port)
        .map(f)
}

/// `pcie_pme_irq`.
fn interrupt(port: u64) -> IrqStatus {
    if with_port(port, |p| p.state.interrupt(&p.device)) != Some(true) {
        return IrqStatus::None;
    }
    narf_scheduler::spawn(work(port));
    IrqStatus::Handled
}

/// `pcie_pme_work_fn`.
async fn work(port: u64) {
    let mut deadline = narf_time::Deadline::after_ms(PENDING_MS);
    loop {
        let give_up = deadline.expired();
        let next = with_port(port, |p| (p.device, p.state.next(&p.device, give_up)));
        match next {
            Some((device, Step::Request(id))) => {
                request(&device, id);
                deadline = narf_time::Deadline::after_ms(PENDING_MS);
            }
            Some((_, Step::Pending)) => {}
            Some((_, Step::Done)) | None => return,
        }
        narf_scheduler::yield_now().await;
    }
}

fn request(port: &BusDevice, id: u16) {
    let handler = *REQUEST_HANDLER.lock();
    if let Some(handle) = handler {
        handle(port, id);
    }
}

/// Whether a port of this type has the service.
pub(crate) const fn has_service(ty: u8) -> bool {
    matches!(ty, port_type::ROOT_PORT | port_type::RC_EC)
}

/// `get_port_device_capability`: the firmware may have left the interrupt on.
pub(crate) fn quiet(port: &BusDevice) {
    port.enable_interrupt(false);
    port.clear_status();
}

/// `pcie_pme_probe`, for a port whose interrupt is `vector`.
pub(crate) fn probe(cap: &Cap<BusDeviceCap, Write>, port: &BusDevice, vector: u8) {
    quiet(port);
    let id = cookie(port.addr);
    PORTS.lock().push(Port {
        device: *port,
        vector,
        state: State::default(),
    });
    // FRAME: as the other port services.
    narf_interrupts::IrqAction {
        name: "PCIe PME",
        cookie: id,
        handler: interrupt,
        domain: narf_lib::id::DomainId::FRAME,
    }
    .install(vector);
    // pcie_pme_mark_devices.
    let _ = device_set_wakeup_capable(cap, port, true);
    for device in sources(port) {
        let _ = device_set_wakeup_capable(cap, &device, true);
    }
    with_port(id, |p| p.device.enable_interrupt(true));
}

fn address(device: &BusDevice) -> Option<PcieAddr> {
    match device.kind {
        BusKind::Pcie { addr, .. } => Some(addr),
        _ => None,
    }
}

/// The functions whose PME comes through `port`: those below a root port, or the
/// integrated endpoints of an event collector.
fn sources(port: &BusDevice) -> Vec<BusDevice> {
    let Some(me) = address(port) else {
        return Vec::new();
    };
    if pci_cfg::pcie_type(port) != Some(port_type::RC_EC) {
        return below(port);
    }
    let Some(collector) = Collector::read(port) else {
        return Vec::new();
    };
    let mut devices = crate::registry::devices();
    devices.retain(|d| {
        address(d).is_some_and(|a| a.segment == me.segment && collector.covers(a.bus, a.device))
            && pci_cfg::pcie_type(d) == Some(port_type::RC_END)
    });
    devices
}

/// The functions below a bridge.
fn below(port: &BusDevice) -> Vec<BusDevice> {
    let (Some(me), Some((secondary, subordinate))) =
        (address(port), crate::pci::bridge_bus_range(port))
    else {
        return Vec::new();
    };
    let mut devices = crate::registry::devices();
    devices.retain(|d| {
        address(d).is_some_and(|a| {
            a.segment == me.segment && a != me && (secondary..=subordinate).contains(&a.bus)
        })
    });
    devices
}

/// `struct rcec_ea`: the integrated endpoints of an event collector.
#[derive(Copy, Clone, Debug)]
struct Collector {
    bus: u8,
    /// The device numbers on its own bus.
    bitmap: u32,
    /// The other buses, all of whose endpoints belong to it.
    buses: Option<(u8, u8)>,
}

impl Collector {
    /// `pci_rcec_init`.
    fn read(device: &BusDevice) -> Option<Self> {
        let pos = pci_cfg::find_ext_cap(device, EXT_RCEC)?;
        let header = pci_cfg::read32(device, pos)?;
        let bitmap = pci_cfg::read32(device, pos + RCEC_BITMAP)?;
        let numbers = (header >> 16 & 0xf >= RCEC_BUSN_VERSION)
            .then(|| pci_cfg::read32(device, pos + RCEC_BUSN))
            .flatten();
        Some(Self::new(address(device)?.bus, bitmap, numbers))
    }

    fn new(bus: u8, bitmap: u32, numbers: Option<u32>) -> Self {
        Self {
            bus,
            bitmap,
            buses: numbers.map(|n| ((n >> 8) as u8, (n >> 16) as u8)),
        }
    }

    /// `rcec_assoc_rciep` in `walk_rcec`.
    fn covers(&self, bus: u8, device: u8) -> bool {
        if bus == self.bus {
            return self.bitmap >> (device & 31) & 1 != 0;
        }
        self.buses
            .is_some_and(|(next, last)| (next..=last).contains(&bus))
    }
}

/// `pcie_pme_suspend`.
pub(crate) fn suspend(addr: BusAddr) {
    let id = cookie(addr);
    let Some((device, vector, wake)) = with_port(id, |p| (p.device, p.vector, p.state.wake)) else {
        return;
    };
    if wake {
        return;
    }
    // pcie_pme_check_wakeup. A driver that armed PME itself did so for the sleep.
    let wakes = device_may_wakeup(&device)
        || below(&device)
            .iter()
            .any(|d| device_may_wakeup(d) || armed_by_driver(d));
    if wakes && narf_interrupts::wake::enable_irq_wake(vector).is_ok() {
        with_port(id, |p| p.state.wake = true);
        return;
    }
    with_port(id, |p| p.state.disable(&p.device));
    narf_interrupts::dispatch::synchronize_irq(vector);
}

/// `pcie_pme_resume`.
pub(crate) fn resume(addr: BusAddr) {
    let id = cookie(addr);
    if let Some((vector, true)) = with_port(id, |p| (p.vector, p.state.resume(&p.device))) {
        let _ = narf_interrupts::wake::disable_irq_wake(vector);
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "pcie_pme_tests.rs"]
mod tests;
