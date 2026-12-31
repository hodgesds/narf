// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for this file:
// - drivers/pci/pci-driver.c (GPL-2.0): pci_dev_pm_ops for every function,
//   with and without PM callbacks of a driver.
// - drivers/pci/pcie/portdrv.c (GPL-2.0): pcie_portdrv_pm_ops.
// Linux kernel credits: see LICENSES.md.

//! The PCI bus's part of a system sleep, for every function.
//!
//! Linux wraps each driver's callbacks in the bus's. Here the bus has a
//! registration of its own for each function in [`crate::device_pm`], in front
//! of all others, and the driver's registration is its child. The order comes
//! out the same: in each phase of a suspend the driver goes first and the
//! function after it, and in each phase of a resume the function goes first. A
//! port comes after everything below it, and before it on the way up.
//!
//! What the function does depends on who drives it ([`Kind`]):
//!
//! - A PCIe port ([`Kind::Port`]) quiets its services, saves its state and
//!   enters D3 when `bridge_d3` allows it.
//! - The function of a driver with a registration ([`Kind::Driver`]) has its
//!   state saved and enters the state `pci_target_state` picks, with wake
//!   armed. A driver that saves the state itself keeps the function, and so
//!   does one that puts it into a low-power state.
//! - A function without a driver, or whose driver has no registration
//!   ([`Kind::Bare`]), stays in D0, as in Linux. It is saved and restored, and
//!   may not master the bus, whatever its driver left on. Only where the
//!   driver has callbacks in Linux that it lacks here ([`needs_callbacks`]) and
//!   bus mastering is on, the function is left alone: nobody stopped its
//!   transfers.
//! - A display function with a driver ([`Kind::Left`]) is its driver's
//!   business, and so is one that its driver put to sleep before the bus ever
//!   saw it. Its ports stay in D0 while it does.
//!
//! A driver that uses [`crate::pci_pm::PciSystemPm`] has all this already, and
//! gets no second one.
//!
//! [`attach`] looks at the machine anew before each sleep.

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_bus::pci_fixup::Pass;
use narf_bus::{BusAddr, BusDevice, BusDeviceCap, BusKind, PcieAddr};
use narf_capabilities::{Cap, Write};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::{TcbArc, TcbVec};

use crate::device_pm::{self, DevicePmError, DevicePmOps};
use crate::pci_pm::{PciDevPm, PciState};

type PmResult = Result<(), DevicePmError>;

/// `PCI_BASE_CLASS_DISPLAY`.
const CLASS_DISPLAY: u32 = 0x03;

/// Who has the power of a function.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Kind {
    Port,
    Driver,
    Bare,
    Left,
    /// The driver brings the layer: no registration here.
    Layered,
}

/// Whether a driver without a registration should have one. The Linux drivers
/// of these cards have no PM callbacks either, so the bus stops their functions
/// (`pci_pm_default_suspend`) and that is all.
fn needs_callbacks(driver: &str) -> bool {
    !matches!(driver, "cxgb4" | "enic")
}

/// One PCI function in the fan-out.
struct FunctionPm {
    pci: Arc<PciDevPm>,
    kind: Kind,
    /// It is bound to a driver.
    driven: bool,
    /// Its driver should have callbacks, and has none.
    unprepared: bool,
    /// Another owner has the function in this transition: a driver that left
    /// it in a low-power state, or one that may still use it.
    hands_off: AtomicBool,
}

impl fmt::Debug for FunctionPm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FunctionPm")
            .field("pci", &self.pci)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl FunctionPm {
    /// `driver` is the name of the driver that the function is bound to.
    fn new(pci: Arc<PciDevPm>, kind: Kind, driver: Option<&str>) -> Self {
        Self {
            pci,
            kind,
            driven: driver.is_some(),
            unprepared: driver.is_some_and(needs_callbacks),
            hands_off: AtomicBool::new(false),
        }
    }

    fn addr(&self) -> BusAddr {
        self.pci.device().addr
    }

    fn hands_off(&self) -> bool {
        self.hands_off.load(Ordering::Acquire)
    }

    /// The driver's callback, for the phase whose job is to stop the device.
    fn quiesce(&self) {
        match self.kind {
            Kind::Port => narf_bus::pcie_port::suspend_services(self.addr()),
            Kind::Bare if self.unprepared && self.pci.is_bus_master() => {
                self.hands_off.store(true, Ordering::Release);
            }
            Kind::Bare => self.pci.pci_pm_default_suspend(),
            _ => {}
        }
    }

    /// The driver's callback, for the phase whose job is to start it again.
    fn restart(&self) {
        match self.kind {
            Kind::Port => narf_bus::pcie_port::resume_services(self.addr()),
            Kind::Bare => self.pci.pci_pm_reenable_device(),
            _ => {}
        }
    }

    /// `pciehp_resume_noirq`, where another card has to be kept from the
    /// drivers of the old one.
    fn restart_noirq(&self) {
        if self.kind == Kind::Port && !narf_bus::pcie_port::resume_noirq_services(self.addr()) {
            self.pci
                .below()
                .iter()
                .for_each(|function| function.set_disconnected());
        }
    }

    /// The last phase of a suspend, with `sleep` for a function that the bus
    /// has the power of.
    fn enter_sleep(&self, sleep: impl FnOnce(&PciDevPm)) {
        self.pci.refresh_current_state();
        // Without a registration the driver may still have another hook that
        // ran earlier, like `driver_pm`.
        let has_driver = self.kind == Kind::Driver || (self.kind == Kind::Bare && self.driven);
        if has_driver && self.pci.driver_left_low_power() {
            self.hands_off.store(true, Ordering::Release);
        }
        if !self.hands_off() {
            sleep(&self.pci);
        } else if self.pci.current_state() == PciState::D0 {
            self.pci.stays_in_d0();
        }
    }
}

impl DevicePmOps for FunctionPm {
    /// Before the driver's callbacks, which may save the state.
    fn prepare(&self) -> Result<bool, DevicePmError> {
        self.hands_off.store(false, Ordering::Release);
        self.pci.begin_sleep();
        Ok(false)
    }
    fn suspend(&self) -> PmResult {
        self.quiesce();
        if !self.hands_off() {
            self.pci.suspend_ptm();
        }
        Ok(())
    }
    fn suspend_late(&self) -> PmResult {
        self.pci.bus_suspend_late();
        Ok(())
    }
    fn suspend_noirq(&self) -> PmResult {
        self.enter_sleep(|pci| {
            if self.kind == Kind::Bare {
                pci.bus_freeze_noirq();
            } else {
                pci.bus_suspend_noirq();
            }
        });
        Ok(())
    }
    fn resume_noirq(&self) -> PmResult {
        if self.hands_off() {
            self.pci.fixup(Pass::ResumeEarly);
        } else {
            self.pci.bus_resume_noirq();
            self.restart_noirq();
        }
        Ok(())
    }
    fn resume(&self) -> PmResult {
        if self.hands_off() {
            self.pci.fixup(Pass::Resume);
        } else {
            self.pci.bus_resume();
            self.restart();
        }
        Ok(())
    }
    fn freeze(&self) -> PmResult {
        self.quiesce();
        Ok(())
    }
    fn freeze_late(&self) -> PmResult {
        Ok(())
    }
    fn freeze_noirq(&self) -> PmResult {
        self.enter_sleep(PciDevPm::bus_freeze_noirq);
        Ok(())
    }
    fn thaw_noirq(&self) -> PmResult {
        if !self.hands_off() {
            self.pci.bus_thaw_noirq();
        }
        Ok(())
    }
    fn thaw(&self) -> PmResult {
        if !self.hands_off() {
            self.restart();
        }
        Ok(())
    }
    fn poweroff(&self) -> PmResult {
        self.quiesce();
        Ok(())
    }
    fn poweroff_noirq(&self) -> PmResult {
        self.enter_sleep(|pci| {
            // `pci_pm_poweroff_noirq` does nothing without callbacks.
            if self.kind != Kind::Bare {
                pci.bus_poweroff_noirq();
            }
        });
        Ok(())
    }
    fn restore_noirq(&self) -> PmResult {
        if self.hands_off() {
            self.pci.fixup(Pass::ResumeEarly);
        } else {
            self.pci.bus_restore_noirq();
            self.restart_noirq();
        }
        Ok(())
    }
    fn restore(&self) -> PmResult {
        if self.hands_off() {
            self.pci.fixup(Pass::Resume);
        } else {
            self.pci.bus_restore();
            self.restart();
        }
        Ok(())
    }
}

/// Whether the function is below D0. Without the capability there is only D0.
fn asleep(cap: &Cap<BusDeviceCap, Write>, device: &BusDevice) -> bool {
    use narf_bus::pci::{power_state, PciPowerState};
    power_state(cap, device).is_ok_and(|state| state != Some(PciPowerState::D0))
}

/// A function that is its driver's business. Its ports have to know whether it
/// still runs, and it gets the fixups of the resume.
#[derive(Debug)]
struct LeftAlone {
    cap: Cap<BusDeviceCap, Write>,
    device: BusDevice,
}

impl LeftAlone {
    fn tell_the_port(&self) -> PmResult {
        if !asleep(&self.cap, &self.device) {
            crate::pci_pm::keep_port_in_d0(&self.device);
        }
        Ok(())
    }
}

impl DevicePmOps for LeftAlone {
    fn suspend(&self) -> PmResult {
        Ok(())
    }
    fn suspend_noirq(&self) -> PmResult {
        self.tell_the_port()
    }
    fn resume_noirq(&self) -> PmResult {
        narf_bus::pci_fixup::run(Pass::ResumeEarly, &self.device);
        Ok(())
    }
    fn resume(&self) -> PmResult {
        narf_bus::pci_fixup::run(Pass::Resume, &self.device);
        Ok(())
    }
}

/// The state of every function, so that it lives as long as the function.
static FUNCTIONS: IrqSafeSpinLock<TcbVec<Arc<PciDevPm>>> = IrqSafeSpinLock::new(TcbVec::new());

/// The boot has come far enough for the sleep of the bus. Fixtures that own
/// the registry of `device_pm` turn it off.
static STARTED: AtomicBool = AtomicBool::new(false);

fn authority() -> Cap<BusDeviceCap, Write> {
    Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)")
}

/// Set the power state of every function up (`pci_pm_init`, `pci_acpi_setup`),
/// once the drivers are bound and the firmware's power methods may run.
pub fn start() {
    STARTED.store(true, Ordering::Release);
    attach();
    narf_bus::pcie_pme::set_request_handler(crate::pcie_pme::handle_request);
}

/// Turn the bus's part on or off for a fixture; returns what it was.
pub(crate) fn set_started(on: bool) -> bool {
    STARTED.swap(on, Ordering::AcqRel)
}

/// Who has the power of a function: one of the port driver (`port`), or of this
/// `class`. `owners` says for each registration of its driver whether that
/// brings the bus layer; `driven` whether it is bound to a driver.
fn kind_of(port: bool, class: u32, owners: &[bool], driven: bool) -> Kind {
    if port {
        Kind::Port
    } else if owners.contains(&true) {
        Kind::Layered
    } else if class >> 16 == CLASS_DISPLAY && (driven || !owners.is_empty()) {
        Kind::Left
    } else if owners.is_empty() {
        Kind::Bare
    } else {
        Kind::Driver
    }
}

/// Give every function its registration, before the devices suspend. Drivers,
/// cards and wakeup settings may have changed since the last sleep.
pub(crate) fn attach() {
    if !STARTED.load(Ordering::Acquire) {
        return;
    }
    let cap = authority();
    let bound = narf_bus::driver_match::bound_devices();
    let ports = !narf_bus::pci_osc::ports_disabled();
    let mut devices: Vec<(PcieAddr, BusDevice)> = narf_bus::registry::devices()
        .into_iter()
        .filter_map(|device| match device.kind {
            BusKind::Pcie { addr, .. } => Some((addr, device)),
            _ => None,
        })
        .collect();
    // A port has a lower bus number than everything below it.
    devices.sort_by_key(|(a, _)| (a.segment, a.bus, a.device, a.function));
    let functions: Vec<_> = devices
        .into_iter()
        .map(|(addr, device)| {
            let driver = bound
                .iter()
                .find(|(d, _)| d.addr == device.addr)
                .map(|&(_, name)| name);
            let driven = driver.is_some();
            let port = ports && narf_bus::pci_state::is_port_function(&device);
            let owners = device_pm::owners(device.addr);
            let kind = match kind_of(port, device.id.class, &owners, driven) {
                // Its driver put it to sleep before the bus ever saw it, and
                // setting it up here would wake it.
                Kind::Bare
                    if driven && PciDevPm::find(&device).is_none() && asleep(&cap, &device) =>
                {
                    Kind::Left
                }
                kind => kind,
            };
            let pci = (kind != Kind::Left).then(|| PciDevPm::of(cap, device));
            (addr, device, kind, driver, pci)
        })
        .collect();
    let states = || functions.iter().filter_map(|(.., pci)| pci.as_ref());
    for pci in states() {
        pci.refresh_d3_possible();
    }
    // `pci_bridge_d3_update`, from the bottom up.
    states().rev().for_each(|pci| pci.update_bridge_d3());
    let kept: TcbVec<_> = states().cloned().collect();
    // The last holder of a function that is gone; dropped outside the lock.
    let gone = core::mem::replace(&mut *FUNCTIONS.lock(), kept);
    drop(gone);
    let entries = functions
        .into_iter()
        .filter(|(_, _, kind, ..)| *kind != Kind::Layered)
        .map(|(addr, device, kind, driver, pci)| {
            let ops: TcbArc<dyn DevicePmOps> = match pci {
                Some(pci) => TcbArc::new(FunctionPm::new(pci, kind, driver)),
                None => TcbArc::new(LeftAlone { cap, device }),
            };
            (narf_bus::pci_name(addr), device.addr, ops)
        })
        .collect();
    device_pm::set_bus_entries(entries);
}

#[cfg(feature = "kernel-test")]
#[path = "pci_bus_pm_tests.rs"]
mod tests;
