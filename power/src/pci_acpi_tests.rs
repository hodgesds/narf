// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! ACPI platform of a PCI function (`power/acpi`): companion matching,
//! `acpi_pci_wakeup` / `acpi_pci_propagate_wakeup` and the PCI PM layer's
//! `platform_pci_set_wakeup` / `pci_acpi_setup`, against a firmware model.
//! Expected calls are Linux's (`drivers/pci/pci-acpi.c`,
//! `drivers/acpi/device_pm.c`).

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbArc;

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
            Obj::Value(Value::String(narf_aml::SharedString::from("PNP0A08")))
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

fn platform(model: &Arc<Model>, slot: u8) -> Option<TcbArc<AcpiPciPlatform>> {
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
    let cap = Cap::<BusDeviceCap, Write>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    let writes = Arc::new(IrqSafeSpinLock::new(Vec::new()));
    let io: TcbArc<dyn PciSleepIo> = TcbArc::new(Io(IrqSafeSpinLock::new(0), writes.clone()));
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

/// D3cold through the platform: `pci_target_state` asks
/// `acpi_pci_choose_state` (`_S3D` = 3, `_S3W` = 4 with wakeup: D3cold),
/// `pci_prepare_to_sleep` arms PME and the companion's GPE, then
/// `__pci_set_power_state(D3cold)`: D3hot through PMCSR, then
/// `acpi_pci_set_power_state` (`_REG` disconnect, `_PS3`, the D0 power
/// resource off). D0 comes back through `pci_power_up`: the platform first
/// (resource on, `_PS0`, `_REG` connect), then PMCSR.
fn smoke_power_acpi_pci_d3cold_through_the_platform() -> TestResult {
    use crate::acpi_device_pm::tests::{path, Target};
    use crate::pci_pm::PciState;
    let model = namespace(true);
    for (p, o) in [
        (
            "\\_SB.PCI0.RP01.PXSX._PR0",
            pkg(&[path("\\_SB.PCI0.RP01.PXP")]),
        ),
        (
            "\\_SB.PCI0.RP01.PXSX._PR3",
            pkg(&[path("\\_SB.PCI0.RP01.PXP")]),
        ),
        ("\\_SB.PCI0.RP01.PXSX._PS0", Obj::Method),
        ("\\_SB.PCI0.RP01.PXSX._PS3", Obj::Method),
        ("\\_SB.PCI0.RP01.PXSX._S3D", int(3)),
        ("\\_SB.PCI0.RP01.PXSX._S3W", int(4)),
        ("\\_SB.PCI0.RP01.PXSX._REG", Obj::Method),
        ("\\_SB.PCI0.RP01.PXP._STA", int(1)),
        ("\\_SB.PCI0.RP01.PXP._ON", Obj::Method),
        ("\\_SB.PCI0.RP01.PXP._OFF", Obj::Method),
    ] {
        model.set(p, o);
    }
    let model = {
        let objects = model.objects.lock().clone();
        Arc::new(Model {
            objects: IrqSafeSpinLock::new(objects),
            resources: alloc::vec![(alloc::string::String::from("\\_SB.PCI0.RP01.PXP"), 0, 0)],
            log: IrqSafeSpinLock::new(Vec::new()),
        })
    };
    let Some(p) = platform(&model, 0) else {
        return TestResult::Fail("no ACPI platform");
    };
    if !p.power_manageable() {
        return TestResult::Fail("_PS0 / _PR0 make the companion power-manageable");
    }
    let cap = Cap::<BusDeviceCap, Write>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    let writes = Arc::new(IrqSafeSpinLock::new(Vec::new()));
    // PME from D0, D3hot and D3cold.
    struct Pme(IrqSafeSpinLock<u16>, Arc<IrqSafeSpinLock<Vec<u16>>>);
    impl PciSleepIo for Pme {
        fn pmc(&self) -> Option<u16> {
            Some(0b11001 << 11 | 3)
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
    let io: TcbArc<dyn PciSleepIo> = TcbArc::new(Pme(IrqSafeSpinLock::new(0), writes.clone()));
    let dev = PciDevPm::with_io(cap, *p.device(), io, Some(p.clone()), true);
    let _target = Target;
    crate::acpi_device_pm::acpi_pm_start(crate::acpi_device_pm::ACPI_STATE_S3);
    let r = (|| {
        narf_bus::wakeup::device_set_wakeup_enable(&cap, dev.device(), true)
            .map_err(|_| "wakeup enable refused")?;
        if dev.pci_target_state(true) != PciState::D3Cold {
            return Err("_S3D 3 / _S3W 4 with wakeup must choose D3cold");
        }
        dev.set_d3cold_allowed(false);
        let hot = dev.pci_target_state(true);
        dev.set_d3cold_allowed(true);
        if hot != PciState::D3Hot {
            return Err("d3cold_allowed off must cap the choice at D3hot");
        }
        let _ = model.taken();
        writes.lock().clear();
        if dev.pci_prepare_to_sleep() != 0
            || dev.current_state() != PciState::D3Cold
            || *writes.lock() != [0x8100, 0x0103]
            || model.taken()
                != [
                    exec("\\_SB.PCI0.RP01.PXSX._DSW", &[1, 3, 3]),
                    Call::GpeOn(0x69),
                    exec("\\_SB.PCI0.RP01.PXSX._REG", &[2, 0]),
                    exec("\\_SB.PCI0.RP01.PXSX._PS3", &[]),
                    exec("\\_SB.PCI0.RP01.PXP._OFF", &[]),
                ]
        {
            return Err("D3cold entry differs from pci_prepare_to_sleep + __pci_set_power_state");
        }
        writes.lock().clear();
        if dev.pci_set_power_state(PciState::D0) != 0
            || dev.current_state() != PciState::D0
            || model.taken()
                != [
                    exec("\\_SB.PCI0.RP01.PXP._ON", &[]),
                    exec("\\_SB.PCI0.RP01.PXSX._PS0", &[]),
                    exec("\\_SB.PCI0.RP01.PXSX._REG", &[2, 1]),
                ]
            || *writes.lock() != [0x0000]
        {
            return Err("D0 from D3cold differs from pci_power_up");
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
    smoke_power_acpi_pci_d3cold_through_the_platform
);

/// `acpi_pci_irq_lookup`: the function's own bus `_PRT`, then the
/// swizzled pin at each bridge (`pci_swizzle_interrupt_pin`), fixed GSIs
/// (level, active low) and a link device's current `_CRS`.
fn smoke_power_acpi_pci_irq_lookup_walks_bridges_and_links() -> TestResult {
    use super::{irq_lookup, FwNamespace, PciIrq};
    let prt = |rows: &[(u64, u64, Value, u64)]| {
        pkg(&rows
            .iter()
            .map(|(a, p, s, i)| {
                Value::Package(narf_aml::shared_vec_of([
                    Value::Integer(*a),
                    Value::Integer(*p),
                    s.clone(),
                    Value::Integer(*i),
                ]))
            })
            .collect::<Vec<_>>())
    };
    let link = |p: &str| Value::String(p.into());
    let model = Model::new(
        &[
            ("\\_SB.PCI0", Obj::Device),
            (
                "\\_SB.PCI0._HID",
                Obj::Value(Value::String(narf_aml::SharedString::from("PNP0A08"))),
            ),
            (
                "\\_SB.PCI0._PRT",
                prt(&[
                    (0x0001_ffff, 0, Value::Integer(0), 16),
                    (0x001c_ffff, 1, link("\\_SB.LNKB"), 0),
                ]),
            ),
            ("\\_SB.PCI0.RP01", Obj::Device),
            ("\\_SB.PCI0.RP01._ADR", int(0x001c_0000)),
            (
                "\\_SB.PCI0.RP01._PRT",
                prt(&[(0x0000_ffff, 0, Value::Integer(0), 40)]),
            ),
            ("\\_SB.LNKB", Obj::Device),
            (
                "\\_SB.LNKB._CRS",
                // ExtendedInterrupt (ResourceConsumer, Level, ActiveHigh) {17}
                Obj::Value(Value::Buffer(narf_aml::shared_vec_of([
                    0x89, 0x06, 0x00, 0x01, 0x01, 0x11, 0x00, 0x00, 0x00, 0x79, 0x00,
                ]))),
            ),
        ],
        &[],
    );
    let ns = FwNamespace(model.as_ref());
    let low = |gsi| {
        Some(PciIrq {
            gsi,
            level: true,
            active_low: true,
        })
    };
    if irq_lookup(&ns, 0, 0, &[0x01 << 3], 1) != low(16) {
        return TestResult::Fail("a root-bus slot must use the host bridge's _PRT");
    }
    if irq_lookup(&ns, 0, 0, &[0x1c << 3, 0], 1) != low(40) {
        return TestResult::Fail("a function behind RP01 must use RP01's _PRT");
    }
    // INTB of 01:00.0 has no RP01 row: swizzled to RP01's INTB on the root
    // bus, a link device with a level, active-high current IRQ 17.
    if irq_lookup(&ns, 0, 0, &[0x1c << 3, 0], 2)
        != Some(PciIrq {
            gsi: 17,
            level: true,
            active_low: false,
        })
    {
        return TestResult::Fail("the bridge swizzle or the link _CRS differs from Linux");
    }
    if irq_lookup(&ns, 0, 0, &[0x1c << 3, 0], 3).is_some()
        || irq_lookup(&ns, 0, 0, &[0x08], 5).is_some()
    {
        return TestResult::Fail("an unrouted pin must not resolve");
    }
    TestResult::Pass
}
kernel_test_in!(
    "power/acpi",
    smoke_power_acpi_pci_irq_lookup_walks_bridges_and_links
);

/// A function probed before the platform delegated its Power grant has no
/// ACPI platform yet: it behaves as `acpi_pci_disabled` and waits for the
/// grant (`resolve_pending`).
fn smoke_power_acpi_pci_platform_waits_for_the_power_grant() -> TestResult {
    use super::{pending_count, DeferredAcpiPciPlatform};
    use crate::pci_pm::PciState;
    let saved = crate::pci_wake::AUTHORITY.lock().take();
    let before = pending_count();
    let p = DeferredAcpiPciPlatform::new(
        Cap::<BusDeviceCap, Write>::bootstrap_with(&crate::creator::creator())
            .expect("creator-gated mint (#1538)"),
        device(9, 0),
    );
    let r = if p.resolved()
        || pending_count() != before + 1
        || p.set_wakeup(true) != 0
        || p.wakeup_valid()
        || p.power_manageable()
        || p.get_power_state() != PciState::Unknown
        || p.set_power_state(PciState::D3Cold) != -19
    {
        Err("a function without the grant must have no ACPI platform yet")
    } else {
        Ok(())
    };
    drop(p);
    *crate::pci_wake::AUTHORITY.lock() = saved;
    if pending_count() != before {
        return TestResult::Fail("a dropped function must leave the pending list");
    }
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "power/acpi",
    smoke_power_acpi_pci_platform_waits_for_the_power_grant
);

/// `acpi_pci_link_allocate` for link devices without a current IRQ: the
/// last `_PRS` IRQ unless another has a lower penalty (`acpi_irq_balance`),
/// `_SRS` with a descriptor of the `_PRS` type and sense (shared when
/// level), and the allocation kept for the next lookup.
fn smoke_power_acpi_pci_link_allocate_from_prs() -> TestResult {
    use super::{irq_lookup, FwNamespace, PciIrq};
    super::__test_reset_links();
    let prt = |rows: &[(u64, u64, &str)]| {
        pkg(&rows
            .iter()
            .map(|(a, p, l)| {
                Value::Package(narf_aml::shared_vec_of([
                    Value::Integer(*a),
                    Value::Integer(*p),
                    Value::String(narf_aml::SharedString::from(*l)),
                    Value::Integer(0),
                ]))
            })
            .collect::<Vec<_>>())
    };
    let buf = |b: &[u8]| Obj::Value(Value::Buffer(narf_aml::shared_bytes(b)));
    let model = Model::new(
        &[
            ("\\_SB.PCI0", Obj::Device),
            (
                "\\_SB.PCI0._HID",
                Obj::Value(Value::String(narf_aml::SharedString::from("PNP0A08"))),
            ),
            (
                "\\_SB.PCI0._PRT",
                prt(&[
                    (0x0001_ffff, 0, "\\_SB.LNKA"),
                    (0x0002_ffff, 0, "\\_SB.LNKC"),
                ]),
            ),
            ("\\_SB.LNKA", Obj::Device),
            // No current IRQ.
            (
                "\\_SB.LNKA._CRS",
                buf(&[0x89, 6, 0, 0x0d, 1, 0, 0, 0, 0, 0x79, 0]),
            ),
            // ExtendedInterrupt (Consumer, Level, ActiveLow, Shared) {20, 21, 22}
            (
                "\\_SB.LNKA._PRS",
                buf(&[
                    0x89, 14, 0, 0x0d, 3, 20, 0, 0, 0, 21, 0, 0, 0, 22, 0, 0, 0, 0x79, 0,
                ]),
            ),
            ("\\_SB.LNKA._SRS", Obj::Method),
            ("\\_SB.LNKC", Obj::Device),
            ("\\_SB.LNKC._CRS", buf(&[0x23, 0, 0, 0x18, 0x79, 0])),
            // IRQ (Level, ActiveLow, Shared) {3, 4, 5, 9, 10, 11}
            ("\\_SB.LNKC._PRS", buf(&[0x23, 0x38, 0x0e, 0x18, 0x79, 0])),
            ("\\_SB.LNKC._SRS", Obj::Method),
        ],
        &[],
    );
    let ns = FwNamespace(model.as_ref());
    let level_low = |gsi| {
        Some(PciIrq {
            gsi,
            level: true,
            active_low: true,
        })
    };
    let r = (|| {
        if irq_lookup(&ns, 0, 0, &[0x01 << 3], 1) != level_low(22) {
            return Err("the last _PRS IRQ of an unused GSI range must be chosen");
        }
        let srs = model
            .taken()
            .iter()
            .filter(|c| matches!(c, Call::Exec(p, _) if p == "\\_SB.LNKA._SRS"))
            .count();
        if srs != 1 {
            return Err("acpi_pci_link_set must run _SRS once");
        }
        // Initialized: the same IRQ, no second _SRS.
        if irq_lookup(&ns, 0, 0, &[0x01 << 3], 1) != level_low(22) || !model.taken().is_empty() {
            return Err("an allocated link keeps its IRQ");
        }
        // ISA IRQs: 11, 10 and 9 carry no penalty, 3..5 are ISA_TYPICAL.
        if irq_lookup(&ns, 0, 0, &[0x02 << 3], 1) != level_low(11) {
            return Err("acpi_isa_irq_penalty must steer to IRQ 11");
        }
        let srs_buf = super::link_srs_buffer(
            &super::Link {
                path: "\\_SB.LNKC".into(),
                possible: alloc::vec![3, 4, 5, 9, 10, 11].into(),
                active: 0,
                extended: false,
                level: true,
                active_low: true,
                initialized: false,
            },
            11,
        );
        if srs_buf != [0x23, 0x00, 0x08, 0x18, 0x79, 0] {
            return Err("the _SRS IRQ descriptor differs from acpi_pci_link_set");
        }
        Ok(())
    })();
    super::__test_reset_links();
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("power/acpi", smoke_power_acpi_pci_link_allocate_from_prs);

/// `_DSD` with property `name` = 1 in the package of `uuid`.
fn dsd(uuid: [u8; 16], name: &str) -> Obj {
    let property = Value::Package(narf_aml::shared_vec_of([
        Value::String(narf_aml::SharedString::from(name)),
        Value::Integer(1),
    ]));
    pkg(&[
        Value::Buffer(narf_aml::shared_bytes(&uuid)),
        Value::Package(narf_aml::shared_vec_of([property])),
    ])
}

/// `acpi_pci_bridge_d3` for root port RP01, which has a wakeup GPE: the
/// firmware's word on hot-plug in D3, its power methods, and `_S0W`.
fn smoke_power_acpi_pci_bridge_d3() -> TestResult {
    // 6211e2c0-58a3-4af3-90e1-927a4e0c55a4.
    const HOTPLUG_IN_D3: [u8; 16] = [
        0xc0, 0xe2, 0x11, 0x62, 0xa3, 0x58, 0xf3, 0x4a, 0x90, 0xe1, 0x92, 0x7a, 0x4e, 0x0c, 0x55,
        0xa4,
    ];
    let bridge_d3 = |extra: &[(&'static str, Obj)]| {
        let model = namespace(false);
        for (path, object) in extra {
            model.set(path, object.clone());
        }
        AcpiPciPlatform::with_pm(
            Arc::new(AcpiPm::new(model)),
            crate::bootstrap_power_authority(),
            device(0, 0x1c),
            0,
            0,
            &[0x1c << 3],
        )
        .map(|p| p.bridge_d3())
    };
    let dsd = (
        "\\_SB.PCI0.RP01._DSD",
        dsd(HOTPLUG_IN_D3, "HotPlugSupportInD3"),
    );
    let ps0 = ("\\_SB.PCI0.RP01._PS0", Obj::Method);
    for (extra, want) in [
        (alloc::vec![], false),
        (alloc::vec![dsd.clone()], true),
        (alloc::vec![ps0.clone()], true),
        (
            alloc::vec![dsd.clone(), ("\\_SB.PCI0.RP01._S0W", int(3))],
            true,
        ),
        (alloc::vec![dsd, ("\\_SB.PCI0.RP01._S0W", int(2))], false),
        (alloc::vec![ps0, ("\\_SB.PCI0.RP01._S0W", int(0))], false),
    ] {
        if bridge_d3(&extra) != Some(want) {
            return TestResult::Fail("the port's D3 differs from acpi_pci_bridge_d3");
        }
    }
    TestResult::Pass
}
kernel_test_in!("power/acpi", smoke_power_acpi_pci_bridge_d3);

/// `StorageD3Enable`, and `acpi_pci_need_resume` for a function that is
/// suspended at run time with its wakeup off.
fn smoke_power_acpi_pci_storage_d3_and_need_resume() -> TestResult {
    use crate::acpi_device_pm::tests::Target;
    // 5025030f-842f-4ab4-a561-99a5189762d0.
    const NEEDS_D3: [u8; 16] = [
        0x0f, 0x03, 0x25, 0x50, 0x2f, 0x84, 0xb4, 0x4a, 0xa5, 0x61, 0x99, 0xa5, 0x18, 0x97, 0x62,
        0xd0,
    ];
    let Some(plain) = platform(&namespace(true), 0) else {
        return TestResult::Fail("no ACPI platform");
    };
    let model = namespace(true);
    model.set(
        "\\_SB.PCI0.RP01.PXSX._DSD",
        dsd(NEEDS_D3, "StorageD3Enable"),
    );
    model.set("\\_SB.PCI0.RP01.PXSX._PS0", Obj::Method);
    let Some(p) = platform(&model, 0) else {
        return TestResult::Fail("no ACPI platform");
    };
    if plain.storage_d3() || !p.storage_d3() {
        return TestResult::Fail("StorageD3Enable was misread");
    }
    // Suspend-to-idle: only a wakeup setting that does not fit.
    if plain.need_resume(false, true) || p.need_resume(false, false) || !p.need_resume(false, true)
    {
        return TestResult::Fail("need_resume at S0 differs from acpi_pci_need_resume");
    }
    let _target = Target;
    crate::acpi_device_pm::acpi_pm_start(crate::acpi_device_pm::ACPI_STATE_S3);
    // The device has `_DSW`, and firmware expects bridges in D0.
    if !p.need_resume(false, false)
        || !plain.need_resume(true, false)
        || plain.need_resume(false, false)
    {
        return TestResult::Fail("need_resume at S3 differs from acpi_pci_need_resume");
    }
    TestResult::Pass
}
kernel_test_in!(
    "power/acpi",
    smoke_power_acpi_pci_storage_d3_and_need_resume
);

/// `pci_acpi_optimize_delay`: the host bridge's word on the reset, and the
/// durations of the function itself, which win and only ever shorten.
fn smoke_power_acpi_pci_delays() -> TestResult {
    use crate::pci_pm::FirmwareDelays;
    let delays = |extra: &[(&'static str, Obj)]| {
        let model = namespace(true);
        for (path, object) in extra {
            model.set(path, object.clone());
        }
        platform(&model, 0).map(|p| p.delays())
    };
    let durations = |values: [u64; 5]| {
        (
            "\\_SB.PCI0.RP01.PXSX._DSM#9",
            pkg(&values.map(Value::Integer)),
        )
    };
    let reset = ("\\_SB.PCI0._DSM#8", int(1));
    for (extra, d3hot_ms, d3cold_ms) in [
        (alloc::vec![], None, None),
        (alloc::vec![reset.clone()], None, Some(0)),
        (
            alloc::vec![durations([50_000, 0, 0, 3_999, 0])],
            Some(3),
            Some(50),
        ),
        (
            alloc::vec![reset, durations([250_000, 0, 0, 10_000, 0])],
            None,
            Some(0),
        ),
    ] {
        let want = FirmwareDelays {
            d3hot_ms,
            d3cold_ms,
        };
        if delays(&extra) != Some(want) {
            return TestResult::Fail("the delays differ from pci_acpi_optimize_delay");
        }
    }
    TestResult::Pass
}
kernel_test_in!("power/acpi", smoke_power_acpi_pci_delays);
