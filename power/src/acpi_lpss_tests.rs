// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The power domain of an LPSS device against a model of its registers and of its
//! ACPI methods.

use super::*;
use crate::acpi_device_pm::tests::{exec, Model, Obj};
use crate::acpi_device_pm::AcpiPm;
use crate::runtime_pm::{ManualEnv, RpmStatus};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbArc;

pub(crate) const DEV: &str = "\\_SB.URT1";
const PS0: &str = "\\_SB.URT1._PS0";
const PS3: &str = "\\_SB.URT1._PS3";

/// The first 4 KiB of a device, in memory.
pub(crate) struct Memory(Box<[AtomicU32]>);

impl Memory {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self((0..1024).map(|_| AtomicU32::new(0)).collect()))
    }
    /// What a loss of power does.
    pub(crate) fn forget(&self) {
        for register in &self.0 {
            register.store(0, Ordering::Relaxed);
        }
    }
    /// The memory itself, for a driver that reads bytes.
    pub(crate) fn base(&self) -> u64 {
        self.0.as_ptr() as u64
    }
}

impl Registers for Memory {
    fn read32(&self, offset: u64) -> u32 {
        self.0[offset as usize / 4].load(Ordering::Relaxed)
    }
    fn write32(&self, offset: u64, value: u32) {
        self.0[offset as usize / 4].store(value, Ordering::Relaxed);
    }
}

/// A device with `_PS0` and `_PS3`, in its domain.
pub(crate) fn domain(hid: &str, memory: &Arc<Memory>) -> (Arc<Model>, PowerDomain) {
    let objects = [(DEV, Obj::Device), (PS0, Obj::Method), (PS3, Obj::Method)];
    let model = Model::new(&objects, &[]);
    let acpi = AcpiCompanion::with_pm(Arc::new(AcpiPm::new(model.clone())), DEV);
    let registers: Arc<dyn Registers> = memory.clone();
    let description = Description {
        // Not the DMA controllers of the machine that runs the test.
        lpss: false,
        ..Description::of(hid)
    };
    (model, PowerDomain::new(acpi, description, &registers))
}

/// A driver that writes down what it is asked and whether its device had power.
struct Recorder {
    memory: Arc<Memory>,
    calls: IrqSafeSpinLock<Vec<(&'static str, bool)>>,
}

impl Recorder {
    fn note(&self, call: &'static str) {
        let powered = self.memory.read32(0x808) != 0;
        self.calls.lock().push((call, powered));
    }
    fn taken(&self) -> Vec<(&'static str, bool)> {
        core::mem::take(&mut *self.calls.lock())
    }
}

impl PlatformDriver for Recorder {
    fn suspend(&self) -> Result<(), DevicePmError> {
        self.note("suspend");
        Ok(())
    }
    fn resume(&self) -> Result<(), DevicePmError> {
        self.note("resume");
        Ok(())
    }
    fn runtime_suspend(&self) {
        self.note("runtime_suspend");
    }
    fn runtime_resume(&self) {
        self.note("runtime_resume");
    }
}

/// `acpi_lpss_save_ctx`, `acpi_lpss_restore_ctx` and the resets of both kinds of
/// LPSS.
fn smoke_acpi_lpss_keeps_the_private_registers() -> TestResult {
    let memory = Memory::new();
    let (model, atom) = domain("80860F0A", &memory);
    memory.write32(0x804, 1 << 4);
    if atom.activate(0) != Ok(()) || memory.read32(0x804) != 0b1_0011 {
        return TestResult::Fail("the device stayed in reset");
    }
    memory.write32(0x808, 0x1234);
    memory.write32(0x820, 0x5678);
    let _ = model.taken();
    if atom.suspend(true) != Ok(()) || model.taken() != [exec(PS3, &[])] {
        return TestResult::Fail("the device kept its power");
    }
    memory.forget();
    if atom.resume() != Ok(()) || model.taken() != [exec(PS0, &[])] {
        return TestResult::Fail("the device got no power");
    }
    if [0x804, 0x808, 0x820].map(|r| memory.read32(r)) != [0b1_0011, 0x1234, 0x5678] {
        return TestResult::Fail("the private registers did not come back");
    }

    let memory = Memory::new();
    let (_, skylake) = domain("INT3448", &memory);
    if skylake.activate(0x1_fe03_0000) != Ok(())
        || [0x204, 0x240, 0x244].map(|r| memory.read32(r)) != [0b111, 0xfe03_0000, 1]
    {
        return TestResult::Fail("not set up as intel_lpss_init_dev does");
    }
    memory.write32(0x2fc, 7);
    let _ = skylake.suspend(false);
    memory.forget();
    let _ = skylake.resume();
    if [0x204, 0x240, 0x2fc].map(|r| memory.read32(r)) != [0b111, 0xfe03_0000, 7] {
        return TestResult::Fail("not restored as intel_lpss_resume does");
    }
    TestResult::Pass
}
kernel_test_in!(
    "power/acpi_lpss",
    smoke_acpi_lpss_keeps_the_private_registers
);

/// `acpi_lpss_pm_domain`: the driver's callbacks run with the power on. A device
/// that nobody uses sleeps, and a sleep of the system leaves it alone.
fn smoke_acpi_lpss_calls_the_driver_with_power() -> TestResult {
    let memory = Memory::new();
    // LPSS_GENERAL: what the recorder takes for power.
    memory.write32(0x808, 1);
    let driver = TcbArc::new(Recorder {
        memory: memory.clone(),
        calls: IrqSafeSpinLock::new(Vec::new()),
    });
    let (model, domain) = domain("8086228A", &memory);
    let env = ManualEnv::new();
    let pm = PlatformPm::new("smoke-acpi-lpss", driver.clone(), domain, env.clone());
    let _ = pm.domain.acpi.device();
    let _ = model.taken();

    // In use.
    pm.get();
    if pm.prepare().is_err() || pm.runtime_suspended() {
        return TestResult::Fail("a device in use counts as asleep");
    }
    let down = pm.suspend().is_ok() && pm.suspend_late().is_ok();
    if !down || model.taken() != [exec(PS3, &[])] {
        return TestResult::Fail("the device did not go to sleep");
    }
    memory.forget();
    let up = pm.resume_early().is_ok() && pm.resume().is_ok();
    pm.complete();
    if !up
        || model.taken() != [exec(PS0, &[])]
        || driver.taken() != [("suspend", true), ("resume", true)]
    {
        return TestResult::Fail("the callbacks differ from Linux");
    }

    // Nobody uses it any more.
    pm.put();
    block_on_spin(env.run_pending());
    if pm.runtime.status() != RpmStatus::Suspended
        || driver.taken() != [("runtime_suspend", true)]
        || model.taken() != [exec(PS3, &[])]
    {
        return TestResult::Fail("an unused device goes on");
    }
    if pm.prepare() != Ok(true) || !pm.runtime_suspended() {
        return TestResult::Fail("the system would wake it to put it to sleep");
    }
    pm.complete();
    memory.forget();
    pm.get();
    if driver.taken() != [("runtime_resume", true)] || model.taken() != [exec(PS0, &[])] {
        return TestResult::Fail("the next user finds it asleep");
    }
    TestResult::Pass
}
kernel_test_in!(
    "power/acpi_lpss",
    smoke_acpi_lpss_calls_the_driver_with_power
);
