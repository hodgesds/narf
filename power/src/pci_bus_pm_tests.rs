// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What each kind of PCI function does in a sleep, against a model of its
//! Command and PMCSR registers, and the order of the bus and the driver.

use core::sync::atomic::AtomicU32;
use narf_lib::tcb_arena::TcbArc;

use narf_bus::pci::PciError;
use narf_bus::pci_state::PortPower;
use narf_bus::DeviceId;
use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

use super::*;
use crate::pci_pm::PciSleepIo;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Op {
    Save,
    Restore,
    PowerState(u16),
    Disable,
    Reenable,
    Named(&'static str),
}

type Log = Arc<IrqSafeSpinLock<Vec<Op>>>;

fn taken(log: &Log) -> Vec<Op> {
    core::mem::take(&mut *log.lock())
}

/// A function with a PM capability that keeps its state in D3hot and signals
/// no PME.
struct Model {
    pmcsr: IrqSafeSpinLock<u16>,
    command: AtomicU32,
    log: Log,
}

impl PciSleepIo for Model {
    fn pmc(&self) -> Option<u16> {
        Some(3)
    }
    fn read_pmcsr(&self) -> u16 {
        *self.pmcsr.lock()
    }
    fn write_pmcsr(&self, pmcsr: u16) {
        *self.pmcsr.lock() = pmcsr;
        self.log.lock().push(Op::PowerState(pmcsr & 3));
    }
    fn save_state(&self) -> Result<(), PciError> {
        self.log.lock().push(Op::Save);
        Ok(())
    }
    fn restore_state(&self) -> Result<(), PciError> {
        self.log.lock().push(Op::Restore);
        Ok(())
    }
    fn delay_us(&self, _us: u64) {}
    fn read_command(&self) -> u32 {
        self.command.load(Ordering::Acquire)
    }
    fn disable_enabled_device(&self) {
        self.log.lock().push(Op::Disable);
    }
    fn reenable_device(&self) {
        self.log.lock().push(Op::Reenable);
    }
    fn port_power(&self) -> PortPower {
        // The one kind of port that may enter D3 on every machine.
        PortPower {
            port: true,
            thunderbolt: true,
            ..PortPower::default()
        }
    }
}

struct Fixture {
    model: TcbArc<Model>,
    log: Log,
    node: TcbArc<FunctionPm>,
}

fn address(slot: u8) -> PcieAddr {
    PcieAddr::new(0x7f53, 4, slot, 0)
}

fn fixture(slot: u8, kind: Kind, driven: bool, command: u16) -> Fixture {
    fixture_of(slot, kind, driven.then_some("driver"), command)
}

fn fixture_of(slot: u8, kind: Kind, driver: Option<&str>, command: u16) -> Fixture {
    let addr = address(slot);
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
    let log: Log = Arc::new(IrqSafeSpinLock::new(Vec::new()));
    let model = TcbArc::new(Model {
        // No_Soft_Reset.
        pmcsr: IrqSafeSpinLock::new(0x0008),
        command: AtomicU32::new(u32::from(command)),
        log: log.clone(),
    });
    let io: TcbArc<dyn PciSleepIo> = model.clone();
    let pci = PciDevPm::with_io(authority(), device, io, None, kind != Kind::Port);
    let node = TcbArc::new(FunctionPm::new(pci, kind, driver));
    let _ = taken(&log);
    Fixture { model, log, node }
}

impl Fixture {
    /// The node's half of a suspend, with `driver` in the place of the
    /// driver's `.suspend`.
    fn suspend(&self, driver: impl FnOnce(&Self)) -> Vec<Op> {
        let _ = self.node.prepare();
        driver(self);
        let _ = self.node.suspend();
        let _ = self.node.suspend_late();
        let _ = self.node.suspend_noirq();
        taken(&self.log)
    }

    fn resume(&self) -> Vec<Op> {
        let _ = self.node.resume_noirq();
        let _ = self.node.resume_early();
        let _ = self.node.resume();
        taken(&self.log)
    }

    fn state(&self) -> u16 {
        *self.model.pmcsr.lock() & 3
    }
}

/// `pci_pm_suspend_noirq` and `pci_pm_resume_noirq` for a driver whose
/// callbacks know nothing of the PCI layer.
fn smoke_pci_bus_pm_driver_function_sleeps_in_d3() -> TestResult {
    let f = fixture(1, Kind::Driver, true, 0x0006);
    kt_assert_eq!(f.suspend(|_| {}), [Op::Save, Op::PowerState(3)]);
    kt_assert_eq!(f.resume(), [Op::PowerState(0), Op::Restore]);
    // PMSG_FREEZE and PMSG_THAW: saved, but still in D0.
    let _ = f.node.prepare();
    let _ = f.node.freeze();
    let _ = f.node.freeze_noirq();
    kt_assert_eq!(taken(&f.log), [Op::Save]);
    let _ = f.node.thaw_noirq();
    let _ = f.node.thaw();
    kt_assert_eq!(taken(&f.log), [Op::Restore]);
    TestResult::Pass
}
kernel_test_in!(
    "power/pci_bus_pm",
    smoke_pci_bus_pm_driver_function_sleeps_in_d3
);

/// A driver that saves the state or changes the power state itself keeps the
/// function, whatever it did in the sleep before.
fn smoke_pci_bus_pm_driver_may_keep_the_function() -> TestResult {
    let f = fixture(2, Kind::Driver, true, 0x0006);
    let saved = f.suspend(|f| {
        let _ = f.node.pci.pci_save_state();
    });
    kt_assert_eq!(saved, [Op::Save]);
    kt_assert_eq!(f.state(), 0);
    kt_assert!(f.node.pci.skip_bus_pm());
    kt_assert_eq!(f.resume(), [Op::Restore]);

    let low = f.suspend(|f| *f.model.pmcsr.lock() = 0x000b);
    kt_assert!(low.is_empty());
    kt_assert!(f.resume().is_empty());
    *f.model.pmcsr.lock() = 0x0008;

    kt_assert_eq!(f.suspend(|_| {}), [Op::Save, Op::PowerState(3)]);
    kt_assert_eq!(f.resume(), [Op::PowerState(0), Op::Restore]);
    TestResult::Pass
}
kernel_test_in!(
    "power/pci_bus_pm",
    smoke_pci_bus_pm_driver_may_keep_the_function
);

/// Without PM callbacks the function stays in D0 without bus mastering, also
/// with a driver that has none in Linux. One whose driver lacks them here and
/// still masters the bus is left alone, and its port must not enter D3 above
/// it.
fn smoke_pci_bus_pm_bare_function_stays_in_d0() -> TestResult {
    let f = fixture(3, Kind::Bare, false, 0x0006);
    kt_assert_eq!(f.suspend(|_| {}), [Op::Disable, Op::Save]);
    kt_assert_eq!(f.state(), 0);
    kt_assert_eq!(f.resume(), [Op::Restore, Op::Reenable]);

    let plain = fixture_of(8, Kind::Bare, Some("cxgb4"), 0x0006);
    kt_assert_eq!(plain.suspend(|_| {}), [Op::Disable, Op::Save]);
    kt_assert_eq!(plain.resume(), [Op::Restore, Op::Reenable]);

    let busy = fixture(4, Kind::Bare, true, 0x0006);
    kt_assert!(busy.suspend(|_| {}).is_empty());
    kt_assert!(busy.node.pci.skip_bus_pm());
    kt_assert!(busy.resume().is_empty());

    let idle = fixture(5, Kind::Bare, true, 0x0002);
    kt_assert_eq!(idle.suspend(|_| {}), [Op::Disable, Op::Save]);
    kt_assert_eq!(idle.resume(), [Op::Restore, Op::Reenable]);

    // `driver_pm` put it into D3hot before the phases, and takes it out after.
    let low = |f: &Fixture| *f.model.pmcsr.lock() = 0x000b;
    kt_assert_eq!(idle.suspend(low), [Op::Disable]);
    kt_assert_eq!(idle.state(), 3);
    kt_assert!(idle.resume().is_empty());
    kt_assert_eq!(idle.state(), 3);
    TestResult::Pass
}
kernel_test_in!(
    "power/pci_bus_pm",
    smoke_pci_bus_pm_bare_function_stays_in_d0
);

/// A port enters D3 with `bridge_d3`, unless something below it stays in D0.
fn smoke_pci_bus_pm_port_follows_bridge_d3() -> TestResult {
    let f = fixture(6, Kind::Port, true, 0x0006);
    kt_assert_eq!(f.suspend(|_| {}), [Op::Save]);
    kt_assert_eq!(f.resume(), [Op::Restore]);
    // As on a command line without `pcie_port_pm=off`.
    f.node.pci.refresh_d3_possible();
    f.node.pci.update_bridge_d3();
    if !f.node.pci.pci_power_manageable() {
        return TestResult::Skip("pcie_port_pm=off");
    }
    kt_assert_eq!(f.suspend(|_| {}), [Op::Save, Op::PowerState(3)]);
    kt_assert_eq!(f.resume(), [Op::PowerState(0), Op::Restore]);
    // The function below suspends first and stays in D0.
    kt_assert_eq!(f.suspend(|f| f.node.pci.stays_in_d0()), [Op::Save]);
    kt_assert_eq!(f.resume(), [Op::Restore]);
    TestResult::Pass
}
kernel_test_in!("power/pci_bus_pm", smoke_pci_bus_pm_port_follows_bridge_d3);

fn smoke_pci_bus_pm_kinds() -> TestResult {
    const NVME: u32 = 0x01_08_02;
    const VGA: u32 = 0x03_00_00;
    kt_assert_eq!(kind_of(true, 0x06_04_00, &[], true), Kind::Port);
    kt_assert_eq!(kind_of(false, NVME, &[false], true), Kind::Driver);
    kt_assert_eq!(kind_of(false, NVME, &[false, true], true), Kind::Layered);
    kt_assert_eq!(kind_of(false, NVME, &[], true), Kind::Bare);
    kt_assert_eq!(kind_of(false, NVME, &[], false), Kind::Bare);
    kt_assert_eq!(kind_of(false, VGA, &[false], true), Kind::Left);
    kt_assert_eq!(kind_of(false, VGA, &[], true), Kind::Left);
    kt_assert_eq!(kind_of(false, VGA, &[], false), Kind::Bare);
    TestResult::Pass
}
kernel_test_in!("power/pci_bus_pm", smoke_pci_bus_pm_kinds);

/// A driver's callbacks, by phase.
struct Driver(Log);

impl DevicePmOps for Driver {
    fn suspend(&self) -> PmResult {
        self.0.lock().push(Op::Named("suspend"));
        Ok(())
    }
    fn suspend_noirq(&self) -> PmResult {
        self.0.lock().push(Op::Named("suspend_noirq"));
        Ok(())
    }
    fn resume_noirq(&self) -> PmResult {
        self.0.lock().push(Op::Named("resume_noirq"));
        Ok(())
    }
    fn resume(&self) -> PmResult {
        self.0.lock().push(Op::Named("resume"));
        Ok(())
    }
}

/// The driver finds its function in D0 in each of its callbacks, although it
/// registered long before the bus did.
fn smoke_pci_bus_pm_driver_runs_inside_the_bus() -> TestResult {
    let _isolated = device_pm::__test_isolate_registry();
    let f = fixture(7, Kind::Driver, true, 0x0006);
    let addr = BusAddr::Pcie(address(7));
    device_pm::register_device_pm_ops("driver", TcbArc::new(Driver(f.log.clone())));
    device_pm::device_pm_add_device("driver", addr);
    kt_assert_eq!(device_pm::owners(addr), [false]);
    // Twice, as for two sleeps in a row.
    for _ in 0..2 {
        let node: TcbArc<dyn DevicePmOps> = f.node.clone();
        device_pm::set_bus_entries(alloc::vec![(narf_bus::pci_name(address(7)), addr, node)]);
        kt_assert_eq!(device_pm::owners(addr), [false]);
        kt_assert!(device_pm::suspend_all_devices().ok());
        kt_assert_eq!(
            taken(&f.log),
            [
                Op::Named("suspend"),
                Op::Named("suspend_noirq"),
                Op::Save,
                Op::PowerState(3),
            ]
        );
        kt_assert!(device_pm::resume_all_devices().ok());
        kt_assert_eq!(
            taken(&f.log),
            [
                Op::PowerState(0),
                Op::Restore,
                Op::Named("resume_noirq"),
                Op::Named("resume"),
            ]
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "power/pci_bus_pm",
    smoke_pci_bus_pm_driver_runs_inside_the_bus
);
