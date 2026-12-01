//! ACPI platform of a PCI function (`power/acpi`): companion matching,
//! `acpi_pci_wakeup` / `acpi_pci_propagate_wakeup` and the PCI PM layer's
//! `platform_pci_set_wakeup` / `pci_acpi_setup`, against a firmware model.
//! Expected calls are Linux's (`drivers/pci/pci-acpi.c`,
//! `drivers/acpi/device_pm.c`).

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_aml::Value;
use narf_bus::pci::PciError;
use narf_bus::{BusAddr, BusDevice, BusDeviceCap, BusKind, DeviceId, PcieAddr};
use narf_capabilities::{Cap, Write};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::AcpiPciPlatform;
use crate::acpi_device_pm::tests::{exec, int, pkg, Call, Model, Obj};
use crate::acpi_device_pm::AcpiPm;
use crate::pci_pm::{PciDevPm, PciPlatformWake, PciSleepIo};

fn device(bus: u8, slot: u8) -> BusDevice {
    let addr = PcieAddr::new(0x7f52, bus, slot, 0);
    BusDevice {
        addr: BusAddr::Pcie(addr),
        id: DeviceId {
            vendor: 0x1d6a,
            device: 0x04c0,
            class: 0x020000,
            subsystem_vendor: 0,
            subsystem_id: 0,
        },
        kind: BusKind::Pcie {
            addr,
            cfg_phys: narf_memory::PhysAddr::new(0),
        },
    }
}

/// `\_SB.PCI0` (PNP0A08, segment 0, bus 0) with root port RP01 at 1c.0
/// (`_PRW` GPE 9 to S4, `_DSW`), optionally an endpoint companion PXSX
/// at 00.0 (`_PRW` GPE 0x69 to S3, `_DSW`).
fn namespace(endpoint: bool) -> Arc<Model> {
    let mut objects = alloc::vec![
        ("\\_SB.PCI0", Obj::Device),
        (
            "\\_SB.PCI0._HID",
            Obj::Value(Value::String("PNP0A08".into()))
        ),
        ("\\_SB.PCI0.RP01", Obj::Device),
        ("\\_SB.PCI0.RP01._ADR", int(0x001c_0000)),
        (
            "\\_SB.PCI0.RP01._PRW",
            pkg(&[Value::Integer(9), Value::Integer(4)])
        ),
        ("\\_SB.PCI0.RP01._DSW", Obj::Method),
    ];
    if endpoint {
        objects.extend([
            ("\\_SB.PCI0.RP01.PXSX", Obj::Device),
            ("\\_SB.PCI0.RP01.PXSX._ADR", int(0)),
            (
                "\\_SB.PCI0.RP01.PXSX._PRW",
                pkg(&[Value::Integer(0x69), Value::Integer(3)]),
            ),
            ("\\_SB.PCI0.RP01.PXSX._DSW", Obj::Method),
        ]);
    }
    Model::new(&objects, &[])
}

fn platform(model: &Arc<Model>, slot: u8) -> Option<Arc<AcpiPciPlatform>> {
    let pm = Arc::new(AcpiPm::new(model.clone()));
    // Root port 00:1c.0, the function 01:00.0 behind it.
    AcpiPciPlatform::with_pm(
        pm,
        crate::bootstrap_power_authority(),
        device(1, slot),
        0,
        0,
        &[0x1c << 3, slot << 3],
    )
}

fn smoke_power_acpi_pci_wakeup_propagates_to_the_root_port() -> TestResult {
    let model = namespace(false);
    let Some(p) = platform(&model, 0) else {
        return TestResult::Fail("no ACPI platform for a function under PCI0");
    };
    // No endpoint companion: acpi_pci_propagate_wakeup reaches RP01.
    if p.companion().is_some() || p.wakeup_valid() {
        return TestResult::Fail("the endpoint must have no companion");
    }
    let _ = model.taken();
    if p.set_wakeup(true) != 0
        || model.taken() != [exec("\\_SB.PCI0.RP01._DSW", &[1, 0, 3]), Call::GpeOn(9)]
        || p.set_wakeup(false) != 0
        || model.taken() != [Call::GpeOff(9), exec("\\_SB.PCI0.RP01._DSW", &[0, 0, 0])]
    {
        return TestResult::Fail("propagated wakeup differs from acpi_pci_wakeup");
    }
    // Not power-manageable: the PCI defaults hold.
    if p.power_manageable()
        || p.set_power_state(crate::pci_pm::PciState::D3Cold) != -19
        || p.choose_state(true, true).is_some()
    {
        return TestResult::Fail("a function without a companion is not power-manageable");
    }
    // A function outside every ACPI root has no platform at all.
    let pm = Arc::new(AcpiPm::new(model.clone()));
    if AcpiPciPlatform::with_pm(
        pm,
        crate::bootstrap_power_authority(),
        device(1, 0),
        1,
        0,
        &[0],
    )
    .is_some()
    {
        return TestResult::Fail("segment 1 has no PNP0A08 root here");
    }
    TestResult::Pass
}
kernel_test_in!(
    "power/acpi",
    smoke_power_acpi_pci_wakeup_propagates_to_the_root_port
);

/// PMCSR model: PME from D0 and D3hot, function in D0.
struct Io(IrqSafeSpinLock<u16>, Arc<IrqSafeSpinLock<Vec<u16>>>);
impl PciSleepIo for Io {
    fn pmc(&self) -> Option<u16> {
        Some(0b01001 << 11 | 3)
    }
    fn read_pmcsr(&self) -> u16 {
        *self.0.lock()
    }
    fn write_pmcsr(&self, v: u16) {
        *self.0.lock() = v & !0x8000;
        self.1.lock().push(v);
    }
    fn save_state(&self) -> Result<(), PciError> {
        Ok(())
    }
    fn restore_state(&self) -> Result<(), PciError> {
        Ok(())
    }
    fn delay_us(&self, _: u64) {}
}

fn smoke_power_acpi_pci_endpoint_companion_arms_its_own_gpe() -> TestResult {
    let model = namespace(true);
    let Some(p) = platform(&model, 0) else {
        return TestResult::Fail("no ACPI platform");
    };
    if p.companion().map(|c| c.path()) != Some("\\_SB.PCI0.RP01.PXSX") || !p.wakeup_valid() {
        return TestResult::Fail("companion matching differs from acpi_pci_find_companion");
    }
    let _ = model.taken();
    // PciDevPm: pci_pm_init then pci_acpi_setup (wakeup-capable, wake
    // disabled: enable_count 0, so no firmware call).
    let cap = Cap::<BusDeviceCap, Write>::bootstrap();
    let writes = Arc::new(IrqSafeSpinLock::new(Vec::new()));
    let io: Arc<dyn PciSleepIo> = Arc::new(Io(IrqSafeSpinLock::new(0), writes.clone()));
    let dev = PciDevPm::with_io(cap, *p.device(), io, Some(p.clone()), true);
    let r = (|| {
        if !narf_bus::wakeup::device_can_wakeup(dev.device()) || !model.taken().is_empty() {
            return Err("pci_acpi_setup differs from Linux");
        }
        narf_bus::wakeup::device_set_wakeup_enable(&cap, dev.device(), true)
            .map_err(|_| "wakeup enable refused")?;
        writes.lock().clear();
        // __pci_enable_wake: PME first, then platform_pci_set_wakeup.
        if dev.pci_wake_from_d3(true) != 0
            || *writes.lock() != [0x8100]
            || model.taken()
                != [
                    exec("\\_SB.PCI0.RP01.PXSX._DSW", &[1, 0, 3]),
                    Call::GpeOn(0x69),
                ]
        {
            return Err("pci_enable_wake must arm PME, then the companion's GPE");
        }
        // Disable: the platform first, then PME off.
        writes.lock().clear();
        if dev.pci_wake_from_d3(false) != 0
            || model.taken()
                != [
                    Call::GpeOff(0x69),
                    exec("\\_SB.PCI0.RP01.PXSX._DSW", &[0, 0, 0]),
                ]
            || *writes.lock() != [0x8000]
        {
            return Err("pci_enable_wake(false) differs from Linux");
        }
        Ok(())
    })();
    let _ = narf_bus::wakeup::device_init_wakeup(&cap, dev.device(), false);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "power/acpi",
    smoke_power_acpi_pci_endpoint_companion_arms_its_own_gpe
);
