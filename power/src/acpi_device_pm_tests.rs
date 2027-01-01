// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! ACPI device PM (`power/acpi`): power-resource reference counting,
//! `_DSW` / `_PSW`, wakeup enable / disable, D-state transitions,
//! `acpi_dev_pm_get_state` and `acpi_power_off_prepare`, against a
//! firmware model. Expected call sequences are Linux's
//! (`drivers/acpi/power.c`, `device_pm.c`, `wakeup.c`, `sleep.c`).

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_aml::Value;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::*;
use narf_lib::tcb_arena::TcbArc;

/// A firmware call the model saw.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Call {
    Exec(String, Vec<u64>),
    GpeOn(u32),
    GpeOff(u32),
    Mask(u32, bool),
    DisableAll,
}

#[derive(Clone, Debug)]
pub(crate) enum Obj {
    Device,
    Value(Value),
    Method,
    Fails,
}

/// Namespace + GPE model. `X._ON` / `X._OFF` set `X._STA` to 1 / 0.
pub(crate) struct Model {
    pub objects: IrqSafeSpinLock<Vec<(String, Obj)>>,
    pub resources: Vec<(String, u8, u16)>,
    pub log: IrqSafeSpinLock<Vec<Call>>,
}

impl Model {
    pub fn new(objects: &[(&str, Obj)], resources: &[(&str, u8, u16)]) -> Arc<Self> {
        Arc::new(Self {
            objects: IrqSafeSpinLock::new(
                objects
                    .iter()
                    .map(|(p, o)| (String::from(*p), o.clone()))
                    .collect(),
            ),
            resources: resources
                .iter()
                .map(|(p, l, o)| (String::from(*p), *l, *o))
                .collect(),
            log: IrqSafeSpinLock::new(Vec::new()),
        })
    }
    pub fn taken(&self) -> Vec<Call> {
        core::mem::take(&mut *self.log.lock())
    }
    fn get(&self, path: &str) -> Option<Obj> {
        self.objects
            .lock()
            .iter()
            .find(|(p, _)| p == path)
            .map(|(_, o)| o.clone())
    }
    pub fn set(&self, path: &str, obj: Obj) {
        let mut objects = self.objects.lock();
        match objects.iter_mut().find(|(p, _)| p == path) {
            Some(slot) => slot.1 = obj,
            None => objects.push((String::from(path), obj)),
        }
    }
}

pub(crate) fn exec(path: &str, args: &[u64]) -> Call {
    Call::Exec(String::from(path), args.to_vec())
}

impl AcpiFirmware for Model {
    fn devices(&self) -> Vec<String> {
        self.objects
            .lock()
            .iter()
            .filter(|(_, o)| matches!(o, Obj::Device))
            .map(|(p, _)| p.clone())
            .collect()
    }
    fn exists(&self, path: &str) -> bool {
        self.get(path).is_some()
    }
    fn evaluate(&self, path: &str) -> Result<Option<Value>, ()> {
        match self.get(path) {
            None => Ok(None),
            Some(Obj::Value(v)) => Ok(Some(v)),
            Some(_) => Err(()),
        }
    }
    fn execute(&self, path: &str, args: &[Value]) -> Result<bool, ()> {
        let obj = self.get(path);
        if obj.is_none() {
            return Ok(false);
        }
        self.log.lock().push(Call::Exec(
            String::from(path),
            args.iter().map(Value::as_integer).collect(),
        ));
        if matches!(obj, Some(Obj::Fails)) {
            return Err(());
        }
        if let Some(res) = path.strip_suffix("._ON") {
            self.set(&alloc::format!("{res}._STA"), Obj::Value(Value::Integer(1)));
        } else if let Some(res) = path.strip_suffix("._OFF") {
            self.set(&alloc::format!("{res}._STA"), Obj::Value(Value::Integer(0)));
        }
        Ok(true)
    }
    /// The object at `X._DSM#function`.
    fn evaluate_dsm(
        &self,
        device: &str,
        _guid: [u8; 16],
        revision: u64,
        function: u64,
    ) -> Option<Value> {
        match self.get(&alloc::format!("{device}._DSM#{function}")) {
            Some(Obj::Value(v)) if revision == 3 => Some(v),
            _ => None,
        }
    }
    fn power_resource(&self, path: &str) -> Option<(u8, u16)> {
        self.resources
            .iter()
            .find(|(p, _, _)| p == path)
            .map(|(_, l, o)| (*l, *o))
    }
    fn setup_gpe_for_wake(&self, gpe: u32) -> bool {
        gpe < 128
    }
    fn enable_gpe(&self, gpe: u32) -> bool {
        self.log.lock().push(Call::GpeOn(gpe));
        true
    }
    fn disable_gpe(&self, gpe: u32) {
        self.log.lock().push(Call::GpeOff(gpe));
    }
    fn set_gpe_wake_mask(&self, gpe: u32, enable: bool) {
        self.log.lock().push(Call::Mask(gpe, enable));
    }
    fn disable_all_gpes(&self) {
        self.log.lock().push(Call::DisableAll);
    }
}

pub(crate) fn int(v: u64) -> Obj {
    Obj::Value(Value::Integer(v))
}
pub(crate) fn pkg(items: &[Value]) -> Obj {
    Obj::Value(Value::Package(narf_aml::shared_vec_of(
        items.iter().cloned(),
    )))
}
pub(crate) fn path(p: &str) -> Value {
    Value::String(narf_aml::SharedString::from(p))
}

/// Restores `acpi_target_system_state` after a test changed it.
pub(crate) struct Target;
impl Drop for Target {
    fn drop(&mut self) {
        acpi_pm_end();
    }
}

const RP: &str = "\\_SB.PCI0.RP01";

fn smoke_power_acpi_wakeup_power_resources_and_gpe() -> TestResult {
    // _PRW = { GPE 0x0d, S4, \_SB.PR01 }; PR01 is off, system level 4.
    let model = Model::new(
        &[
            (RP, Obj::Device),
            (
                "\\_SB.PCI0.RP01._PRW",
                pkg(&[Value::Integer(0x0d), Value::Integer(4), path("\\_SB.PR01")]),
            ),
            ("\\_SB.PCI0.RP01._DSW", Obj::Method),
            ("\\_SB.PR01._STA", int(0)),
            ("\\_SB.PR01._ON", Obj::Method),
            ("\\_SB.PR01._OFF", Obj::Method),
        ],
        &[("\\_SB.PR01", 4, 0)],
    );
    let pm = AcpiPm::new(model.clone());
    let Some(dev) = pm.device(RP) else {
        return TestResult::Fail("device lookup failed");
    };
    // acpi_bus_get_wakeup_device_flags ends with _DSW(0, 0, 0).
    if model.taken() != [exec("\\_SB.PCI0.RP01._DSW", &[0, 0, 0])] {
        return TestResult::Fail("scan must run _DSW(0,0,0) once");
    }
    let w = dev.wakeup().unwrap_or_default();
    if !w.valid || w.gpe != 0x0d || w.sleep_state != 4 || w.resources != ["\\_SB.PR01"] {
        return TestResult::Fail("_PRW extraction differs from Linux");
    }
    let _target = Target;
    acpi_pm_start(ACPI_STATE_S3);
    // __acpi_device_wakeup_enable(adev, S3): resources on, _DSW(1, 3, 3),
    // then the GPE.
    if pm.acpi_pm_set_device_wakeup(Some(&dev), true) != 0
        || model.taken()
            != [
                exec("\\_SB.PR01._ON", &[]),
                exec("\\_SB.PCI0.RP01._DSW", &[1, 3, 3]),
                Call::GpeOn(0x0d),
            ]
    {
        return TestResult::Fail("wakeup enable order differs from Linux");
    }
    // A second enable re-prepares the wake power; the GPE keeps its one
    // reference and enable_count becomes 2.
    if pm.acpi_pm_set_device_wakeup(Some(&dev), true) != 0
        || model.taken()
            != [
                exec("\\_SB.PCI0.RP01._DSW", &[0, 0, 0]),
                exec("\\_SB.PR01._OFF", &[]),
                exec("\\_SB.PR01._ON", &[]),
                exec("\\_SB.PCI0.RP01._DSW", &[1, 3, 3]),
            ]
        || dev.wakeup().map(|w| w.enable_count) != Some(2)
    {
        return TestResult::Fail("re-enable differs from __acpi_device_wakeup_enable");
    }
    // acpi_device_wakeup_disable: GPE off, then the last preparation goes.
    if pm.acpi_pm_set_device_wakeup(Some(&dev), false) != 0
        || model.taken()
            != [
                Call::GpeOff(0x0d),
                exec("\\_SB.PCI0.RP01._DSW", &[0, 0, 0]),
                exec("\\_SB.PR01._OFF", &[]),
            ]
    {
        return TestResult::Fail("wakeup disable differs from Linux");
    }
    // enable_count 1 left: Linux disables the GPE again, nothing prepared.
    if pm.acpi_pm_set_device_wakeup(Some(&dev), false) != 0
        || model.taken() != [Call::GpeOff(0x0d)]
        || pm.acpi_pm_set_device_wakeup(Some(&dev), false) != 0
        || !model.taken().is_empty()
    {
        return TestResult::Fail("enable_count accounting differs from Linux");
    }
    if pm.acpi_pm_set_device_wakeup(None, true) != -19 {
        return TestResult::Fail("no companion must be -ENODEV");
    }
    TestResult::Pass
}
kernel_test_in!(
    "power/acpi",
    smoke_power_acpi_wakeup_power_resources_and_gpe
);

fn smoke_power_acpi_dsw_failure_and_psw_fallback() -> TestResult {
    let model = Model::new(
        &[
            (RP, Obj::Device),
            (
                "\\_SB.PCI0.RP01._PRW",
                pkg(&[Value::Integer(9), Value::Integer(3)]),
            ),
            ("\\_SB.PCI0.RP01._PSW", Obj::Method),
        ],
        &[],
    );
    let pm = AcpiPm::new(model.clone());
    let Some(dev) = pm.device(RP) else {
        return TestResult::Fail("device lookup failed");
    };
    // No _DSW: _PSW(0) at scan, _PSW(1) when enabling.
    if model.taken() != [exec("\\_SB.PCI0.RP01._PSW", &[0])]
        || pm.acpi_pm_set_device_wakeup(Some(&dev), true) != 0
        || model.taken() != [exec("\\_SB.PCI0.RP01._PSW", &[1]), Call::GpeOn(9)]
    {
        return TestResult::Fail("_PSW fallback differs from acpi_device_sleep_wake");
    }
    pm.acpi_device_wakeup_disable(&dev);
    let _ = model.taken();
    // A failing _PSW clears wakeup.flags.valid: -ENODEV, then -EINVAL.
    model.set("\\_SB.PCI0.RP01._PSW", Obj::Fails);
    if pm.acpi_pm_set_device_wakeup(Some(&dev), true) != -19
        || dev.can_wakeup()
        || pm.acpi_pm_set_device_wakeup(Some(&dev), true) != -22
    {
        return TestResult::Fail("a failed _PSW must invalidate the wakeup");
    }
    // A _PRW naming a non-power-resource fails extraction: no wakeup.
    let bad = Model::new(
        &[
            (RP, Obj::Device),
            (
                "\\_SB.PCI0.RP01._PRW",
                pkg(&[Value::Integer(9), Value::Integer(3), Value::Integer(7)]),
            ),
        ],
        &[],
    );
    let pm = AcpiPm::new(bad);
    if pm.device(RP).is_none_or(|d| d.wakeup().is_some()) {
        return TestResult::Fail("a non-reference _PRW element must be -ENODATA");
    }
    TestResult::Pass
}
kernel_test_in!("power/acpi", smoke_power_acpi_dsw_failure_and_psw_fallback);

const EP: &str = "\\_SB.PCI0.RP01.PXSX";

fn d3cold_model() -> Arc<Model> {
    Model::new(
        &[
            (RP, Obj::Device),
            (EP, Obj::Device),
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
            (
                "\\_SB.PCI0.RP01.PXSX._PRW",
                pkg(&[Value::Integer(0x69), Value::Integer(4)]),
            ),
            ("\\_SB.PCI0.RP01.PXP._STA", int(1)),
            ("\\_SB.PCI0.RP01.PXP._ON", Obj::Method),
            ("\\_SB.PCI0.RP01.PXP._OFF", Obj::Method),
        ],
        &[("\\_SB.PCI0.RP01.PXP", 0, 0)],
    )
}

fn smoke_power_acpi_device_set_power_d3cold() -> TestResult {
    let model = d3cold_model();
    let pm = AcpiPm::new(model.clone());
    let Some(dev) = pm.device(EP) else {
        return TestResult::Fail("device lookup failed");
    };
    // acpi_bus_get_power_flags: D0, D3hot, D3cold (_PR0 and _PR3 lists).
    // acpi_bus_init_power: PXP is on, so D0; its reference is taken (_ON)
    // and _PS0 runs.
    if !dev.power_manageable()
        || !dev.state_valid(ACPI_STATE_D3_COLD)
        || dev.state_valid(ACPI_STATE_D1)
        || dev.power_state() != ACPI_STATE_D0
        || model.taken()
            != [
                exec("\\_SB.PCI0.RP01.PXP._ON", &[]),
                exec("\\_SB.PCI0.RP01.PXSX._PS0", &[]),
            ]
        || pm.resource("\\_SB.PCI0.RP01.PXP").map(|r| r.ref_count) != Some(1)
    {
        return TestResult::Fail("power flags / initial state differ from Linux");
    }
    // D3cold: _PS3, then the D0 resources dropped (_OFF).
    if pm.acpi_device_set_power(&dev, ACPI_STATE_D3_COLD) != 0
        || dev.power_state() != ACPI_STATE_D3_COLD
        || model.taken()
            != [
                exec("\\_SB.PCI0.RP01.PXSX._PS3", &[]),
                exec("\\_SB.PCI0.RP01.PXP._OFF", &[]),
            ]
    {
        return TestResult::Fail("D3cold entry differs from acpi_device_set_power");
    }
    // D3cold -> D3hot is "Cannot transition"; D0: resources first, then
    // _PS0.
    if pm.acpi_device_set_power(&dev, ACPI_STATE_D3_HOT) != -19
        || pm.acpi_device_set_power(&dev, ACPI_STATE_D0) != 0
        || model.taken()
            != [
                exec("\\_SB.PCI0.RP01.PXP._ON", &[]),
                exec("\\_SB.PCI0.RP01.PXSX._PS0", &[]),
            ]
        || dev.power_state() != ACPI_STATE_D0
    {
        return TestResult::Fail("D0 exit differs from acpi_device_set_power");
    }
    // acpi_dev_pm_get_state for S3 with wakeup: _S3D = 3, _S3W = 4.
    let _target = Target;
    acpi_pm_start(ACPI_STATE_S3);
    if pm.acpi_dev_pm_get_state(&dev, true, ACPI_STATE_S3) != Ok((3, 4))
        || pm.acpi_pm_device_sleep_state(&dev, true, ACPI_STATE_D3_COLD) != 4
        || pm.acpi_pm_device_sleep_state(&dev, true, ACPI_STATE_D3_HOT) != 3
        // Without wakeup _SxW is not consulted: D3cold is the floor.
        || pm.acpi_dev_pm_get_state(&dev, false, ACPI_STATE_S3) != Ok((3, 4))
        || pm.acpi_pm_device_sleep_state(&dev, true, ACPI_STATE_D2) != -22
    {
        return TestResult::Fail("acpi_dev_pm_get_state differs from Linux");
    }
    // _S0W absent at S0 with a valid _PRW: D0..D3cold.
    acpi_pm_end();
    if pm.acpi_dev_pm_get_state(&dev, true, ACPI_STATE_S0) != Ok((0, 4)) {
        return TestResult::Fail("S0 range differs from Linux");
    }
    TestResult::Pass
}
kernel_test_in!("power/acpi", smoke_power_acpi_device_set_power_d3cold);

fn smoke_power_acpi_power_off_prepare_sets_wake_mask_then_disables_gpes() -> TestResult {
    let model = Model::new(
        &[
            (RP, Obj::Device),
            (
                "\\_SB.PCI0.RP01._PRW",
                pkg(&[Value::Integer(9), Value::Integer(5)]),
            ),
            ("\\_SB.PCI0.RP02", Obj::Device),
            (
                "\\_SB.PCI0.RP02._PRW",
                pkg(&[Value::Integer(10), Value::Integer(4)]),
            ),
            ("\\_PTS", Obj::Method),
            ("\\_SST", Obj::Method),
        ],
        &[],
    );
    let pm = AcpiPm::new(model.clone());
    let (Some(rp1), Some(rp2)) = (pm.device(RP), pm.device("\\_SB.PCI0.RP02")) else {
        return TestResult::Fail("device lookup failed");
    };
    // Both prepared for wake (pci_wake_from_d3 in their drivers' shutdown).
    if pm.acpi_pm_set_device_wakeup(Some(&rp1), true) != 0
        || pm.acpi_pm_set_device_wakeup(Some(&rp2), true) != 0
    {
        return TestResult::Fail("wakeup enable failed");
    }
    let _ = model.taken();
    // acpi_power_off_prepare: acpi_enable_wakeup_devices(S5) only marks a
    // device whose _PRW reaches S5, then _PTS(5), _SST(off), and every
    // GPE disabled.
    pm.acpi_power_off_prepare();
    if model.taken()
        != [
            Call::Mask(9, true),
            exec("\\_PTS", &[5]),
            exec("\\_SST", &[0]),
            Call::DisableAll,
        ]
    {
        return TestResult::Fail("acpi_power_off_prepare differs from Linux");
    }
    // S4 reaches both; S3 _SST is "sleeping".
    pm.acpi_sleep_prepare(ACPI_STATE_S4);
    if model.taken()
        != [
            Call::Mask(9, true),
            Call::Mask(10, true),
            exec("\\_PTS", &[4]),
            exec("\\_SST", &[4]),
        ]
    {
        return TestResult::Fail("acpi_sleep_prepare(S4) differs from Linux");
    }
    pm.acpi_disable_wakeup_devices(ACPI_STATE_S4);
    if model.taken() != [Call::Mask(9, false), Call::Mask(10, false)] {
        return TestResult::Fail("acpi_disable_wakeup_devices differs from Linux");
    }
    TestResult::Pass
}
kernel_test_in!(
    "power/acpi",
    smoke_power_acpi_power_off_prepare_sets_wake_mask_then_disables_gpes
);

/// A `_PRW` whose first element is `{GPE block device, index}`
/// (`acpi_bus_extract_wakeup_device_power_package`): the wakeup is
/// extracted (block device, index, sleep state, resources — the on but
/// unreferenced resource is turned off by `acpi_power_wakeup_list_init`)
/// and `_DSW(0, 0, 0)` runs, but `acpi_setup_gpe_for_wake` finds no block
/// installed on the device (`acpi_ev_get_gpe_event_info`), so the device
/// cannot wake and nothing reaches the FADT GPE of the same number.
fn smoke_power_acpi_prw_gpe_block_device_is_not_wake_capable() -> TestResult {
    let model = Model::new(
        &[
            (RP, Obj::Device),
            (
                "\\_SB.PCI0.RP01._PRW",
                pkg(&[
                    Value::Package(narf_aml::shared_vec_of([
                        path("\\_SB.GPE1"),
                        Value::Integer(5),
                    ])),
                    Value::Integer(3),
                    path("\\_SB.PR01"),
                ]),
            ),
            ("\\_SB.PCI0.RP01._DSW", Obj::Method),
            ("\\_SB.PR01._STA", int(1)),
            ("\\_SB.PR01._ON", Obj::Method),
            ("\\_SB.PR01._OFF", Obj::Method),
        ],
        &[("\\_SB.PR01", 3, 0)],
    );
    let pm = AcpiPm::new(model.clone());
    let Some(dev) = pm.device(RP) else {
        return TestResult::Fail("device lookup failed");
    };
    if model.taken()
        != [
            exec("\\_SB.PR01._OFF", &[]),
            exec("\\_SB.PCI0.RP01._DSW", &[0, 0, 0]),
        ]
    {
        return TestResult::Fail("a block-device _PRW still inits resources and runs _DSW");
    }
    let Some(w) = dev.wakeup() else {
        return TestResult::Fail("a block-device _PRW must be extracted");
    };
    if w.valid
        || w.gpe_device.as_deref() != Some("\\_SB.GPE1")
        || w.gpe != 5
        || w.sleep_state != 3
        || w.resources != ["\\_SB.PR01"]
        || dev.can_wakeup()
    {
        return TestResult::Fail("block-device _PRW extraction differs from Linux");
    }
    let _target = Target;
    acpi_pm_start(ACPI_STATE_S3);
    if pm.acpi_pm_set_device_wakeup(Some(&dev), true) != -22 || !model.taken().is_empty() {
        return TestResult::Fail("a device that cannot wake refuses wakeup (-EINVAL)");
    }
    pm.acpi_enable_wakeup_devices(ACPI_STATE_S3);
    if !model.taken().is_empty() {
        return TestResult::Fail("no wake mask for a GPE block device's GPE");
    }
    // A malformed block reference is not extracted at all.
    let bad = Model::new(
        &[
            (RP, Obj::Device),
            (
                "\\_SB.PCI0.RP01._PRW",
                pkg(&[
                    Value::Package(narf_aml::shared_vec_of([path("\\_SB.GPE1")])),
                    Value::Integer(3),
                ]),
            ),
        ],
        &[],
    );
    let pm = AcpiPm::new(bad);
    if pm.device(RP).and_then(|d| d.wakeup()).is_some() {
        return TestResult::Fail("a one-element GPE block package is invalid");
    }
    TestResult::Pass
}
kernel_test_in!(
    "power/acpi",
    smoke_power_acpi_prw_gpe_block_device_is_not_wake_capable
);

/// Power-resource dependents (`acpi_device_power_add_dependent`,
/// `__acpi_power_on`'s `pm_request_resume` of every dependent when there
/// is more than one) and `acpi_turn_off_unused_power_resources`, which acts
/// only once the whole namespace has been scanned (`acpi_scan_init`).
fn smoke_power_acpi_power_resource_dependents_and_unused() -> TestResult {
    use core::sync::atomic::{AtomicU32, Ordering};
    static A: AtomicU32 = AtomicU32::new(0);
    static B: AtomicU32 = AtomicU32::new(0);
    A.store(0, Ordering::Release);
    B.store(0, Ordering::Release);
    let pr01 = || pkg(&[path("\\_SB.PR01")]);
    let model = Model::new(
        &[
            ("\\_SB.DEVA", Obj::Device),
            ("\\_SB.DEVA._PR0", pr01()),
            ("\\_SB.DEVB", Obj::Device),
            ("\\_SB.DEVB._PR0", pr01()),
            ("\\_SB.DEVC", Obj::Device),
            ("\\_SB.DEVC._PR0", pr01()),
            ("\\_SB.DEVC._PR3", pkg(&[path("\\_SB.PR02")])),
            ("\\_SB.PR01._STA", int(1)),
            ("\\_SB.PR01._ON", Obj::Method),
            ("\\_SB.PR01._OFF", Obj::Method),
            ("\\_SB.PR02._STA", int(1)),
            ("\\_SB.PR02._ON", Obj::Method),
            ("\\_SB.PR02._OFF", Obj::Method),
        ],
        &[("\\_SB.PR01", 0, 0), ("\\_SB.PR02", 0, 1)],
    );
    let pm = AcpiPm::new(model.clone());
    let (Some(a), Some(b), Some(c)) = (
        pm.device("\\_SB.DEVA"),
        pm.device("\\_SB.DEVB"),
        pm.device("\\_SB.DEVC"),
    ) else {
        return TestResult::Fail("device lookup failed");
    };
    let _ = model.taken();
    // Dependents of _PR0's resources, each once.
    pm.acpi_device_power_add_dependent(
        &a,
        1,
        Arc::new(|| {
            A.fetch_add(1, Ordering::AcqRel);
        }),
    );
    pm.acpi_device_power_add_dependent(
        &b,
        2,
        Arc::new(|| {
            B.fetch_add(1, Ordering::AcqRel);
        }),
    );
    pm.acpi_device_power_add_dependent(&b, 2, Arc::new(|| {}));
    if pm.dependent_count("\\_SB.PR01") != 2 || pm.dependent_count("\\_SB.PR02") != 0 {
        return TestResult::Fail("dependents join every _PR0 resource once");
    }
    // PR02 is on with no reference, but not every device is scanned yet.
    pm.acpi_turn_off_unused_power_resources();
    if !model.taken().is_empty() {
        return TestResult::Fail("unused resources stay on until the namespace is scanned");
    }
    pm.acpi_bus_scan();
    if model.taken() != [exec("\\_SB.PR02._OFF", &[])]
        || pm.resource("\\_SB.PR01").map(|r| r.ref_count) != Some(3)
    {
        return TestResult::Fail("acpi_turn_off_unused_power_resources differs from Linux");
    }
    // All three leave D0: PR01 goes off with its last reference.
    for d in [&a, &b, &c] {
        if pm.acpi_device_set_power(d, ACPI_STATE_D3_HOT) != 0 {
            return TestResult::Fail("D3hot transition failed");
        }
    }
    let _ = model.taken();
    // PR01 back on: two dependents, so both are asked to resume.
    if pm.acpi_device_set_power(&a, ACPI_STATE_D0) != 0
        || A.load(Ordering::Acquire) != 1
        || B.load(Ordering::Acquire) != 1
    {
        return TestResult::Fail("__acpi_power_on must pm_request_resume every dependent");
    }
    // With a single dependent left, turning on resumes nobody.
    pm.acpi_device_power_remove_dependent(&b, 2);
    if pm.acpi_device_set_power(&a, ACPI_STATE_D3_HOT) != 0
        || pm.acpi_device_set_power(&a, ACPI_STATE_D0) != 0
        || A.load(Ordering::Acquire) != 1
        || pm.dependent_count("\\_SB.PR01") != 1
    {
        return TestResult::Fail("a singular dependent list resumes nobody");
    }
    TestResult::Pass
}
kernel_test_in!(
    "power/acpi",
    smoke_power_acpi_power_resource_dependents_and_unused
);

/// `acpi_dev_pm_get_state` at S0 with a wake IRQ (`dev->power.wakeirq`:
/// `_S0W` decides without a `_PRW` GPE) and `acpi_pm_device_sleep_state`'s
/// PM QoS `NO_POWER_OFF` cap at D2.
fn smoke_power_acpi_wake_irq_and_no_power_off() -> TestResult {
    let model = Model::new(
        &[
            ("\\_SB.I2C0.TPD0", Obj::Device),
            ("\\_SB.I2C0.TPD0._PS0", Obj::Method),
            ("\\_SB.I2C0.TPD0._PS3", Obj::Method),
            ("\\_SB.I2C0.TPD0._S0W", int(3)),
        ],
        &[],
    );
    let pm = AcpiPm::new(model);
    let Some(dev) = pm.device("\\_SB.I2C0.TPD0") else {
        return TestResult::Fail("device lookup failed");
    };
    let _target = Target;
    acpi_pm_end();
    // No _PRW and no wake IRQ: nothing to wake with, D3cold is the limit.
    if pm.acpi_dev_pm_get_state_irq(&dev, true, false, ACPI_STATE_S0) != Ok((0, 4)) {
        return TestResult::Fail("without a wake source _S0W is not consulted");
    }
    // A wake IRQ of a device that may wake: _S0W (D3hot) is the deepest.
    if pm.acpi_dev_pm_get_state_irq(&dev, true, true, ACPI_STATE_S0) != Ok((0, 3))
        || pm.acpi_dev_pm_get_state_irq(&dev, false, true, ACPI_STATE_S0) != Ok((0, 4))
    {
        return TestResult::Fail("a wake IRQ makes _S0W decide when the device may wake");
    }
    if pm.acpi_pm_device_sleep_state_qos(&dev, true, true, false, ACPI_STATE_D3_COLD) != 3 {
        return TestResult::Fail("acpi_pm_device_sleep_state with a wake IRQ differs");
    }
    // PM_QOS_FLAG_NO_POWER_OFF: d_max_in becomes D2; with no D1/D2 the
    // walk down ends at d_min.
    if pm.acpi_pm_device_sleep_state_qos(&dev, true, true, true, ACPI_STATE_D3_COLD) != 0
        || pm.acpi_pm_device_sleep_state_qos(&dev, true, true, true, ACPI_STATE_D1) != 0
    {
        return TestResult::Fail("NO_POWER_OFF must cap d_max_in at D2");
    }
    TestResult::Pass
}
kernel_test_in!("power/acpi", smoke_power_acpi_wake_irq_and_no_power_off);

/// `acpi_add_pm_notifier` + `acpi_pm_notify_handler` (only
/// `ACPI_NOTIFY_DEVICE_WAKE` runs the context) and ACPICA's implicit notify
/// of a GPE without a method to every device whose `_PRW` names it.
fn smoke_power_acpi_wake_notify_and_implicit_notify() -> TestResult {
    use core::sync::atomic::{AtomicU32, Ordering};
    static RAN: AtomicU32 = AtomicU32::new(0);
    RAN.store(0, Ordering::Release);
    let model = Model::new(
        &[
            (RP, Obj::Device),
            (
                "\\_SB.PCI0.RP01._PRW",
                pkg(&[Value::Integer(0x0d), Value::Integer(4)]),
            ),
        ],
        &[],
    );
    let pm = AcpiPm::new(model);
    let Some(dev) = pm.device(RP) else {
        return TestResult::Fail("device lookup failed");
    };
    if pm.acpi_pm_notify(RP, ACPI_NOTIFY_DEVICE_WAKE) {
        return TestResult::Fail("no notifier, no wakeup context");
    }
    pm.acpi_add_pm_notifier(
        &dev,
        Arc::new(|| {
            RAN.fetch_add(1, Ordering::AcqRel);
        }),
    );
    if pm.acpi_pm_notify(RP, 0x80) || RAN.load(Ordering::Acquire) != 0 {
        return TestResult::Fail("only ACPI_NOTIFY_DEVICE_WAKE runs the context");
    }
    if !pm.acpi_pm_notify(RP, ACPI_NOTIFY_DEVICE_WAKE) || RAN.load(Ordering::Acquire) != 1 {
        return TestResult::Fail("a wake notify runs the context");
    }
    if !pm.acpi_ev_implicit_notify(0x0d)
        || RAN.load(Ordering::Acquire) != 2
        || pm.acpi_ev_implicit_notify(0x0e)
    {
        return TestResult::Fail("implicit notify reaches the GPE's _PRW devices only");
    }
    pm.acpi_remove_pm_notifier(&dev);
    if pm.acpi_pm_notify(RP, ACPI_NOTIFY_DEVICE_WAKE) || RAN.load(Ordering::Acquire) != 2 {
        return TestResult::Fail("acpi_remove_pm_notifier must drop the context");
    }
    TestResult::Pass
}
kernel_test_in!(
    "power/acpi",
    smoke_power_acpi_wake_notify_and_implicit_notify
);

/// [`Model`] whose `_OFF` does not end before it is told to.
struct SlowOff {
    model: Arc<Model>,
    hold: core::sync::atomic::AtomicBool,
}

impl AcpiFirmware for SlowOff {
    fn devices(&self) -> Vec<String> {
        self.model.devices()
    }
    fn exists(&self, path: &str) -> bool {
        self.model.exists(path)
    }
    fn evaluate(&self, path: &str) -> Result<Option<Value>, ()> {
        self.model.evaluate(path)
    }
    fn execute(&self, path: &str, args: &[Value]) -> Result<bool, ()> {
        if path.ends_with("._OFF") {
            while self.hold.load(Ordering::Acquire) && narf_scheduler::cooperative_yield() {
                core::hint::spin_loop();
            }
        }
        self.model.execute(path, args)
    }
    fn power_resource(&self, path: &str) -> Option<(u8, u16)> {
        self.model.power_resource(path)
    }
    fn setup_gpe_for_wake(&self, gpe: u32) -> bool {
        self.model.setup_gpe_for_wake(gpe)
    }
    fn enable_gpe(&self, gpe: u32) -> bool {
        self.model.enable_gpe(gpe)
    }
    fn disable_gpe(&self, gpe: u32) {
        self.model.disable_gpe(gpe);
    }
    fn set_gpe_wake_mask(&self, gpe: u32, enable: bool) {
        self.model.set_gpe_wake_mask(gpe, enable);
    }
    fn disable_all_gpes(&self) {
        self.model.disable_all_gpes();
    }
}

/// Two devices share a power resource. While one runs the `_OFF` of the last
/// reference, the other wants it back: it waits, and its `_ON` comes last
/// (`resource_lock`).
fn smoke_power_acpi_shared_resource_on_waits_for_off() -> TestResult {
    use core::sync::atomic::{AtomicBool, AtomicI32};

    const A: &str = "\\_SB.DEVA";
    const B: &str = "\\_SB.DEVB";
    const RES: &str = "\\_SB.PR01";
    const PENDING: i32 = i32::MIN;

    if narf_lib::percpu::current_cpu() != 0
        || narf_scheduler::current_task_id() != narf_scheduler::TaskId::NONE
    {
        return TestResult::Skip("must run on the boot CPU outside any task");
    }
    let model = Model::new(
        &[
            (A, Obj::Device),
            ("\\_SB.DEVA._PR0", pkg(&[path(RES)])),
            (B, Obj::Device),
            ("\\_SB.DEVB._PR0", pkg(&[path(RES)])),
            ("\\_SB.PR01._STA", int(1)),
            ("\\_SB.PR01._ON", Obj::Method),
            ("\\_SB.PR01._OFF", Obj::Method),
        ],
        &[(RES, 0, 0)],
    );
    let slow = Arc::new(SlowOff {
        model: model.clone(),
        hold: AtomicBool::new(true),
    });
    let pm = Arc::new(AcpiPm::new(slow.clone()));
    let (Some(a), Some(b)) = (pm.device(A), pm.device(B)) else {
        return TestResult::Fail("device lookup failed");
    };
    if pm.acpi_device_set_power(&b, ACPI_STATE_D3_HOT) != 0
        || pm.resource(RES).map(|r| r.ref_count) != Some(1)
    {
        return TestResult::Fail("one of two references was not dropped");
    }
    let _ = model.taken();

    let spawn = |dev: TcbArc<AcpiDevice>, state: u8| {
        let result = Arc::new(AtomicI32::new(PENDING));
        let (pm, out) = (pm.clone(), result.clone());
        narf_scheduler::spawn_stackful(async move {
            // The harness masks interrupts; a kernel task runs with them on.
            // SAFETY: a task on its own stack holding no lock. The switch back
            // to the harness restores the harness's own mask.
            unsafe { narf_arch::enable_interrupts() };
            out.store(pm.acpi_device_set_power(&dev, state), Ordering::Release);
        });
        result
    };
    let poll = |done: &dyn Fn() -> bool| {
        for _ in 0..64 {
            if done() {
                break;
            }
            narf_scheduler::poll_one_round();
        }
        done()
    };
    let off = spawn(a.clone(), ACPI_STATE_D3_HOT);
    let in_off = poll(&|| pm.resource(RES).map(|r| r.ref_count) == Some(0));
    let on = spawn(b.clone(), ACPI_STATE_D0);
    let early = poll(&|| on.load(Ordering::Acquire) != PENDING);
    let early_calls = model.taken();
    slow.hold.store(false, Ordering::Release);
    let finished =
        poll(&|| off.load(Ordering::Acquire) != PENDING && on.load(Ordering::Acquire) != PENDING);

    if !in_off {
        return TestResult::Fail("the last reference did not start _OFF");
    }
    if early || !early_calls.is_empty() {
        return TestResult::Fail("a device was on while the _OFF of its power resource ran");
    }
    if !finished || off.load(Ordering::Acquire) != 0 || on.load(Ordering::Acquire) != 0 {
        return TestResult::Fail("a power transition failed or did not end");
    }
    if model.taken() != [exec("\\_SB.PR01._OFF", &[]), exec("\\_SB.PR01._ON", &[])] {
        return TestResult::Fail("_ON did not come after _OFF");
    }
    match pm.resource(RES) {
        Some(r) if r.ref_count == 1 && r.state == RES_ON => TestResult::Pass,
        _ => TestResult::Fail("the power resource of a device in D0 is not on"),
    }
}
kernel_test_in!(
    "power/acpi",
    smoke_power_acpi_shared_resource_on_waits_for_off
);
