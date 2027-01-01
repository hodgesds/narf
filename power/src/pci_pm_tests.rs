// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! PCI system-sleep bus layer (`power/pci_pm`): the register traffic of
//! `pci_pm_suspend(_noirq)` / `pci_pm_resume(_noirq)`, freeze / thaw,
//! `pci_prepare_to_sleep`, `pci_enable_wake` and `pci_target_state`,
//! against a PMCSR model. Expected words are Linux's (`drivers/pci/pci.c`,
//! `drivers/pci/pci-driver.c`, `include/uapi/linux/pci_regs.h`).

extern crate alloc;
use narf_lib::tcb_arena::TcbArc;

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU8, Ordering};

use narf_bus::pci::PciError;
use narf_bus::{BusAddr, BusDevice, BusDeviceCap, BusKind, DeviceId, PcieAddr};
use narf_capabilities::{Cap, Write};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::{PciDevPm, PciPlatformWake, PciSleepIo, PciState, PciSystemPm};
use crate::device_pm::{DevicePmError, DevicePmOps};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Op {
    Write(u16),
    Save,
    Restore,
    Delay(u64),
    Platform(bool),
    Driver(&'static str),
}

type Log = Arc<IrqSafeSpinLock<Vec<Op>>>;

fn taken(log: &Log) -> Vec<Op> {
    core::mem::take(&mut *log.lock())
}

/// PMCSR with a read-only No_Soft_Reset bit and a W1C PME_Status.
struct Model {
    pmc: Option<u16>,
    pmcsr: IrqSafeSpinLock<u16>,
    log: Log,
}

impl PciSleepIo for Model {
    fn pmc(&self) -> Option<u16> {
        self.pmc
    }
    fn read_pmcsr(&self) -> u16 {
        *self.pmcsr.lock()
    }
    fn write_pmcsr(&self, v: u16) {
        let mut reg = self.pmcsr.lock();
        let status = *reg & 0x8000 & !(v & 0x8000);
        *reg = (v & !0x8008) | (*reg & 0x0008) | status;
        drop(reg);
        self.log.lock().push(Op::Write(v));
    }
    fn save_state(&self) -> Result<(), PciError> {
        self.log.lock().push(Op::Save);
        Ok(())
    }
    fn restore_state(&self) -> Result<(), PciError> {
        self.log.lock().push(Op::Restore);
        Ok(())
    }
    fn delay_us(&self, us: u64) {
        self.log.lock().push(Op::Delay(us));
    }
}

struct Platform(Log);
impl PciPlatformWake for Platform {
    fn set_wakeup(&self, enable: bool) -> i32 {
        self.0.lock().push(Op::Platform(enable));
        0
    }
}

const OK: u8 = 0;
const BUSY: u8 = 1;
const SAVES: u8 = 2;

/// A driver's `dev_pm_ops`; [`SAVES`] runs `pci_save_state` in `.suspend`.
struct Driver {
    log: Log,
    mode: AtomicU8,
    pci: IrqSafeSpinLock<Option<Arc<PciDevPm>>>,
}

impl Driver {
    fn call(&self, name: &'static str) -> Result<(), DevicePmError> {
        self.log.lock().push(Op::Driver(name));
        match self.mode.load(Ordering::Acquire) {
            BUSY => Err(DevicePmError::Busy),
            SAVES => {
                let pci = self.pci.lock().clone();
                if let Some(pci) = pci {
                    pci.pci_save_state();
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
}

impl DevicePmOps for Driver {
    fn suspend(&self) -> Result<(), DevicePmError> {
        self.call("suspend")
    }
    fn resume(&self) -> Result<(), DevicePmError> {
        self.call("resume")
    }
    fn freeze(&self) -> Result<(), DevicePmError> {
        self.call("freeze")
    }
    fn thaw(&self) -> Result<(), DevicePmError> {
        self.call("thaw")
    }
    fn poweroff(&self) -> Result<(), DevicePmError> {
        self.call("poweroff")
    }
    fn restore(&self) -> Result<(), DevicePmError> {
        self.call("restore")
    }
}

fn device(slot: u8) -> BusDevice {
    let addr = PcieAddr::new(0x7f51, 3, slot, 0);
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

struct Fixture {
    cap: Cap<BusDeviceCap, Write>,
    log: Log,
    model: TcbArc<Model>,
    pci: Arc<PciDevPm>,
    driver: TcbArc<Driver>,
    layer: PciSystemPm,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = narf_bus::wakeup::device_init_wakeup(&self.cap, self.pci.device(), false);
    }
}

/// One device's three phases in the PM core's order (`dpm_suspend`,
/// `dpm_suspend_late`, `dpm_suspend_noirq`; resume `dpm_resume_noirq`,
/// `dpm_resume_early`, `dpm_resume`): a failing phase ends the sequence.
fn suspend3(l: &PciSystemPm) -> Result<(), DevicePmError> {
    l.suspend()?;
    l.suspend_late()?;
    l.suspend_noirq()
}
fn resume3(l: &PciSystemPm) -> Result<(), DevicePmError> {
    l.resume_noirq()?;
    l.resume_early()?;
    l.resume()
}
fn freeze3(l: &PciSystemPm) -> Result<(), DevicePmError> {
    l.freeze()?;
    l.freeze_late()?;
    l.freeze_noirq()
}
fn thaw3(l: &PciSystemPm) -> Result<(), DevicePmError> {
    l.thaw_noirq()?;
    l.thaw_early()?;
    l.thaw()
}
fn poweroff3(l: &PciSystemPm) -> Result<(), DevicePmError> {
    l.poweroff()?;
    l.poweroff_late()?;
    l.poweroff_noirq()
}
fn restore3(l: &PciSystemPm) -> Result<(), DevicePmError> {
    l.restore_noirq()?;
    l.restore_early()?;
    l.restore()
}

/// PM capability version 3 with `pme_support`, PMCSR `pmcsr`.
fn fixture(slot: u8, pmc: Option<u16>, pmcsr: u16, platform: bool) -> Fixture {
    fixture_with_log(
        slot,
        pmc,
        pmcsr,
        platform,
        Arc::new(IrqSafeSpinLock::new(Vec::new())),
    )
}

fn fixture_with_log(slot: u8, pmc: Option<u16>, pmcsr: u16, platform: bool, log: Log) -> Fixture {
    let cap = Cap::<BusDeviceCap, Write>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    let model = TcbArc::new(Model {
        pmc,
        pmcsr: IrqSafeSpinLock::new(pmcsr),
        log: log.clone(),
    });
    let platform: Option<TcbArc<dyn PciPlatformWake>> = if platform {
        Some(TcbArc::new(Platform(log.clone())))
    } else {
        None
    };
    let io: TcbArc<dyn PciSleepIo> = model.clone();
    let pci = PciDevPm::with_io(cap, device(slot), io, platform, true);
    let driver = TcbArc::new(Driver {
        log: log.clone(),
        mode: AtomicU8::new(OK),
        pci: IrqSafeSpinLock::new(Some(pci.clone())),
    });
    let ops: TcbArc<dyn DevicePmOps> = driver.clone();
    let layer = PciSystemPm::new(pci.clone(), ops);
    Fixture {
        cap,
        log,
        model,
        pci,
        driver,
        layer,
    }
}

/// PMC: version 3, PME_Support `pme` (bit0 = D0 … bit4 = D3cold).
const fn pmc(pme: u16) -> u16 {
    pme << 11 | 3
}

fn smoke_power_pci_pm_suspend_resume_without_wake() -> TestResult {
    // PME from D0 and D3hot (PMC 0x4803), function in D0.
    let f = fixture(1, Some(pmc(0b01001)), 0x0000, true);
    // pci_pm_init: wakeup-capable, pci_pme_active(false) = 0x8000.
    if taken(&f.log) != [Op::Write(0x8000)]
        || !narf_bus::wakeup::device_can_wakeup(f.pci.device())
        || f.pci.device_may_wakeup()
        || f.pci.current_state() != PciState::D0
    {
        return TestResult::Fail("pci_pm_init's wake half differs from Linux");
    }
    // pci_pm_suspend + _noirq: driver, pci_save_state, pci_prepare_to_sleep
    // with no wakeup (target D3hot, wake already off), D3hot + 10 ms.
    if suspend3(&f.layer).is_err()
        || taken(&f.log)
            != [
                Op::Driver("suspend"),
                Op::Save,
                Op::Write(0x0003),
                Op::Delay(10_000),
            ]
        || f.pci.current_state() != PciState::D3Hot
        || !f.pci.state_saved()
    {
        return TestResult::Fail("suspend without wakeup differs from pci_pm_suspend_noirq");
    }
    // pci_pm_resume_noirq: pci_power_up (PMCSR 0 + 10 ms), restore,
    // pci_pme_restore (PME off, status acked); pci_pm_resume: driver.
    if resume3(&f.layer).is_err()
        || taken(&f.log)
            != [
                Op::Write(0x0000),
                Op::Delay(10_000),
                Op::Restore,
                Op::Write(0x8000),
                Op::Driver("resume"),
            ]
        || f.pci.current_state() != PciState::D0
        || f.pci.state_saved()
    {
        return TestResult::Fail("resume differs from pci_pm_resume_noirq + pci_pm_resume");
    }
    TestResult::Pass
}
kernel_test_in!("power", smoke_power_pci_pm_suspend_resume_without_wake);

fn smoke_power_pci_pm_suspend_resume_with_wake() -> TestResult {
    let f = fixture(2, Some(pmc(0b01001)), 0x0000, true);
    let _ = taken(&f.log);
    if narf_bus::wakeup::device_set_wakeup_enable(&f.cap, f.pci.device(), true).is_err() {
        return TestResult::Fail("device_set_wakeup_enable refused a PME-capable function");
    }
    // pci_prepare_to_sleep with wakeup: target D3hot (deepest PME state),
    // pci_enable_wake: PME on (0x8100) then the platform; D3hot keeps PME_En.
    if suspend3(&f.layer).is_err()
        || taken(&f.log)
            != [
                Op::Driver("suspend"),
                Op::Save,
                Op::Write(0x8100),
                Op::Platform(true),
                Op::Write(0x0103),
                Op::Delay(10_000),
            ]
        || !f.pci.wakeup_prepared()
    {
        return TestResult::Fail("suspend with wakeup differs from pci_prepare_to_sleep");
    }
    // Resume: power up, restore, pci_pme_restore keeps PME_En (0x0100),
    // then pci_pm_default_resume's pci_enable_wake(D0, false): platform
    // first, then PME off.
    if resume3(&f.layer).is_err()
        || taken(&f.log)
            != [
                Op::Write(0x0000),
                Op::Delay(10_000),
                Op::Restore,
                Op::Write(0x0100),
                Op::Platform(false),
                Op::Write(0x8000),
                Op::Driver("resume"),
            ]
        || f.pci.wakeup_prepared()
    {
        return TestResult::Fail("resume with wakeup differs from Linux");
    }
    TestResult::Pass
}
kernel_test_in!("power", smoke_power_pci_pm_suspend_resume_with_wake);

fn smoke_power_pci_pm_freeze_thaw_driver_save_and_errors() -> TestResult {
    let f = fixture(3, Some(pmc(0b01001)), 0x0000, false);
    let _ = taken(&f.log);
    // pci_pm_freeze + _noirq: save, no D-state change.
    if freeze3(&f.layer).is_err()
        || taken(&f.log) != [Op::Driver("freeze"), Op::Save]
        || f.pci.current_state() != PciState::Unknown
    {
        return TestResult::Fail("freeze differs from pci_pm_freeze_noirq");
    }
    // pci_pm_thaw_noirq: already D0, restore; then the driver.
    if thaw3(&f.layer).is_err()
        || taken(&f.log) != [Op::Restore, Op::Driver("thaw")]
        || f.pci.current_state() != PciState::D0
    {
        return TestResult::Fail("thaw differs from pci_pm_thaw_noirq");
    }
    // A driver that saved the state itself keeps the function in D0.
    f.driver.mode.store(SAVES, Ordering::Release);
    if suspend3(&f.layer).is_err()
        || taken(&f.log) != [Op::Driver("suspend"), Op::Save]
        || f.pci.current_state() != PciState::Unknown
    {
        return TestResult::Fail("a driver-saved function must skip pci_prepare_to_sleep");
    }
    let _ = resume3(&f.layer);
    let _ = taken(&f.log);
    // A failing driver callback stops the bus layer.
    f.driver.mode.store(BUSY, Ordering::Release);
    if suspend3(&f.layer) != Err(DevicePmError::Busy)
        || taken(&f.log) != [Op::Driver("suspend")]
        || poweroff3(&f.layer) != Err(DevicePmError::Busy)
        || taken(&f.log) != [Op::Driver("poweroff")]
    {
        return TestResult::Fail("a driver error must skip the noirq phase");
    }
    f.driver.mode.store(OK, Ordering::Release);
    // pci_pm_poweroff + _noirq: as suspend_noirq without the unknown state.
    if poweroff3(&f.layer).is_err()
        || taken(&f.log)
            != [
                Op::Driver("poweroff"),
                Op::Save,
                Op::Write(0x0003),
                Op::Delay(10_000),
            ]
        || f.pci.current_state() != PciState::D3Hot
    {
        return TestResult::Fail("poweroff differs from pci_pm_poweroff_noirq");
    }
    if restore3(&f.layer).is_err()
        || taken(&f.log)
            != [
                Op::Write(0x0000),
                Op::Delay(10_000),
                Op::Restore,
                Op::Write(0x8000),
                Op::Driver("restore"),
            ]
    {
        return TestResult::Fail("restore differs from pci_pm_restore_noirq + pci_pm_restore");
    }
    TestResult::Pass
}
kernel_test_in!(
    "power",
    smoke_power_pci_pm_freeze_thaw_driver_save_and_errors
);

fn smoke_power_pci_wake_from_d3_and_target_state() -> TestResult {
    // PME from D0, D3hot and D3cold.
    let f = fixture(4, Some(pmc(0b11001)), 0x0000, false);
    let _ = taken(&f.log);
    // pci_enable_wake without device_may_wakeup: -EINVAL, nothing written.
    if f.pci.pci_wake_from_d3(true) != -22 || !taken(&f.log).is_empty() {
        return TestResult::Fail("pci_wake_from_d3 without may_wakeup must be -EINVAL");
    }
    // pci_wake_from_d3(false) while wake is not prepared: nothing to undo.
    if f.pci.pci_wake_from_d3(false) != 0 || !taken(&f.log).is_empty() {
        return TestResult::Fail("disabling unprepared wake must not touch PMCSR");
    }
    let _ = narf_bus::wakeup::device_set_wakeup_enable(&f.cap, f.pci.device(), true);
    if f.pci.pci_wake_from_d3(true) != 0
        || taken(&f.log) != [Op::Write(0x8100)]
        || !f.pci.wakeup_prepared()
    {
        return TestResult::Fail("pci_wake_from_d3(true) must arm PME");
    }
    if f.pci.pci_wake_from_d3(true) != 0 || !taken(&f.log).is_empty() {
        return TestResult::Fail("arming twice must be a no-op");
    }
    // D3hot then: pci_set_power_state keeps PME_En.
    if f.pci.pci_set_power_state(PciState::D3Hot) != 0
        || taken(&f.log) != [Op::Write(0x0103), Op::Delay(10_000)]
        || f.model.read_pmcsr() != 0x0103
    {
        return TestResult::Fail("D3hot entry must preserve PME_En");
    }
    // Only deeper from a low-power state; D1 is not advertised.
    if f.pci.pci_set_power_state(PciState::D1) != -22 {
        return TestResult::Fail("D3hot -> D1 must be -EINVAL");
    }
    if f.pci.pci_set_power_state(PciState::D0) != 0
        || taken(&f.log) != [Op::Write(0x0000), Op::Delay(10_000)]
        || f.pci.pci_set_power_state(PciState::D1) != -5
    {
        return TestResult::Fail("D0 entry or the D1 refusal differs from Linux");
    }
    if f.pci.pci_wake_from_d3(false) != 0 || taken(&f.log) != [Op::Write(0x8000)] {
        return TestResult::Fail("pci_wake_from_d3(false) must turn PME off");
    }
    // pci_target_state.
    let cases: [(Option<u16>, bool, PciState); 7] = [
        (None, true, PciState::D0),
        (Some(pmc(0b11001)), false, PciState::D3Hot),
        (Some(pmc(0b11001)), true, PciState::D3Hot),
        (Some(pmc(0b00011)), true, PciState::D1),
        (Some(pmc(0b00101)), true, PciState::D2),
        (Some(pmc(0b00001)), true, PciState::D0),
        (Some(pmc(0b10000)), true, PciState::D3Hot),
    ];
    for (i, (pmc, wakeup, want)) in cases.into_iter().enumerate() {
        let t = fixture(10 + i as u8, pmc, 0x0000, false);
        if t.pci.pci_target_state(wakeup) != want {
            return TestResult::Fail("pci_target_state differs from Linux");
        }
    }
    // PME only from D0: __pci_enable_wake's ret = 1 becomes the platform's
    // 0, so wake counts as prepared with nothing armed.
    let d0 = fixture(20, Some(pmc(0b00001)), 0x0000, false);
    let _ = taken(&d0.log);
    let _ = narf_bus::wakeup::device_set_wakeup_enable(&d0.cap, d0.pci.device(), true);
    if d0.pci.pci_wake_from_d3(true) != 0 || !taken(&d0.log).is_empty() || !d0.pci.wakeup_prepared()
    {
        return TestResult::Fail("wake from a D0-only PME source differs from Linux");
    }
    TestResult::Pass
}
kernel_test_in!("power", smoke_power_pci_wake_from_d3_and_target_state);

fn smoke_power_pci_pm_without_pm_capability() -> TestResult {
    let f = fixture(5, None, 0x0000, false);
    if !taken(&f.log).is_empty()
        || f.pci.current_state() != PciState::D0
        || narf_bus::wakeup::device_can_wakeup(f.pci.device())
    {
        return TestResult::Fail("a function without PM must stay in D0, not wakeup-capable");
    }
    // pci_target_state is D0, so the function stays where it is.
    if suspend3(&f.layer).is_err()
        || taken(&f.log) != [Op::Driver("suspend"), Op::Save]
        || resume3(&f.layer).is_err()
        || taken(&f.log) != [Op::Restore, Op::Driver("resume")]
        || f.pci.current_state() != PciState::D0
    {
        return TestResult::Fail("a function without PM differs from Linux");
    }
    if f.pci.pci_set_power_state(PciState::D3Hot) != -5 || f.pci.current_state() != PciState::D0 {
        return TestResult::Fail("D3hot without PM must be -EIO and stay D0");
    }
    TestResult::Pass
}
kernel_test_in!("power", smoke_power_pci_pm_without_pm_capability);

fn smoke_power_pci_pm_every_suspend_before_any_noirq() -> TestResult {
    // Two functions behind the PCI bus layer in the device_pm registry:
    // Linux's dpm_suspend runs both drivers' .suspend before
    // dpm_suspend_noirq saves either function or moves it to D3hot, and
    // dpm_resume_noirq powers both up before either driver's .resume.
    let log: Log = Arc::new(IrqSafeSpinLock::new(Vec::new()));
    let a = fixture_with_log(30, Some(pmc(0b01001)), 0x0000, false, log.clone());
    let b = fixture_with_log(31, Some(pmc(0b01001)), 0x0000, false, log.clone());
    let _isolated = crate::device_pm::__test_isolate_registry();
    for (name, f) in [("pci-a", &a), ("pci-b", &b)] {
        let ops: TcbArc<dyn DevicePmOps> = f.driver.clone();
        crate::device_pm::register_device_pm_ops(
            name,
            TcbArc::new(PciSystemPm::new(f.pci.clone(), ops)),
        );
    }
    let _ = taken(&log);
    if !crate::device_pm::suspend_all_devices().ok()
        || taken(&log)
            != [
                Op::Driver("suspend"),
                Op::Driver("suspend"),
                Op::Save,
                Op::Write(0x0003),
                Op::Delay(10_000),
                Op::Save,
                Op::Write(0x0003),
                Op::Delay(10_000),
            ]
    {
        return TestResult::Fail("dpm_suspend must finish before dpm_suspend_noirq");
    }
    if !crate::device_pm::resume_all_devices().ok()
        || taken(&log)
            != [
                Op::Write(0x0000),
                Op::Delay(10_000),
                Op::Restore,
                Op::Write(0x8000),
                Op::Write(0x0000),
                Op::Delay(10_000),
                Op::Restore,
                Op::Write(0x8000),
                Op::Driver("resume"),
                Op::Driver("resume"),
            ]
        || a.pci.current_state() != PciState::D0
        || b.pci.current_state() != PciState::D0
    {
        return TestResult::Fail("dpm_resume_noirq must finish before dpm_resume");
    }
    TestResult::Pass
}
kernel_test_in!("power", smoke_power_pci_pm_every_suspend_before_any_noirq);

fn smoke_power_pci_pme_poll_list_scan() -> TestResult {
    use core::sync::atomic::AtomicU32;
    // pci_pm_init sets pme_poll for a PME-capable function; pci_pme_active
    // puts it on pci_pme_list, and pci_pme_list_scan checks a
    // runtime-suspended one: pci_check_pme_status (PME_Status acked, PME_En
    // off), pci_wakeup_event, pm_request_resume.
    super::__test_hold_pme_work(true);
    let f = fixture(32, Some(pmc(0b01001)), 0x0000, false);
    static RESUMES: AtomicU32 = AtomicU32::new(0);
    RESUMES.store(0, Ordering::Release);
    f.pci.set_resume_request(Some(TcbArc::new(|| {
        RESUMES.fetch_add(1, Ordering::AcqRel);
    })));
    let r = (|| {
        if !f.pci.pme_poll() || f.pci.on_pme_list() {
            return Err("pci_pm_init must set pme_poll with PME off");
        }
        let _ = narf_bus::wakeup::device_set_wakeup_enable(&f.cap, f.pci.device(), true);
        let _ = taken(&f.log);
        f.pci.pci_pme_active(true);
        if !f.pci.on_pme_list() || taken(&f.log) != [Op::Write(0x8100)] {
            return Err("pci_pme_active(true) must add the function to the poll list");
        }
        // A PME latched in D3hot, the function runtime-active: not checked.
        *f.model.pmcsr.lock() = 0x8103;
        if !super::pci_pme_list_scan() || !taken(&f.log).is_empty() {
            return Err("a runtime-active function must not be polled");
        }
        f.pci.set_runtime_suspended(true);
        let _ = super::pci_pme_list_scan();
        let events = narf_bus::wakeup::wakeup_stats(f.pci.device()).map(|s| s.event_count);
        if taken(&f.log) != [Op::Write(0x8003)]
            || RESUMES.load(Ordering::Acquire) != 1
            || events != Some(1)
        {
            return Err("pci_pme_wakeup differs from Linux");
        }
        // Nothing pending now: no event, no write.
        let _ = super::pci_pme_list_scan();
        if !taken(&f.log).is_empty() || RESUMES.load(Ordering::Acquire) != 1 {
            return Err("a clear PME_Status must not wake");
        }
        f.pci.pci_pme_active(false);
        if f.pci.on_pme_list() {
            return Err("pci_pme_active(false) must leave the poll list");
        }
        // pme_poll reset (a working PME interrupt): the scan drops it.
        f.pci.pci_pme_active(true);
        f.pci.pci_pme_wakeup(true);
        let _ = super::pci_pme_list_scan();
        if f.pci.on_pme_list() || f.pci.pme_poll() {
            return Err("pci_pme_wakeup(dev, true) must end polling");
        }
        Ok(())
    })();
    f.pci.set_resume_request(None);
    super::__test_hold_pme_work(false);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("power", smoke_power_pci_pme_poll_list_scan);

/// `pci_acpi_wake_dev` (the ACPI wake notify's context for a PCI
/// function): PME polling ends, a latched PME_Status is cleared with
/// PME_En (`pci_check_pme_status`), then `pci_wakeup_event` and
/// `pm_request_resume`; in D3cold only the event and the resume.
fn smoke_power_pci_acpi_wake_dev() -> TestResult {
    use core::sync::atomic::AtomicU32;
    super::__test_hold_pme_work(true);
    let f = fixture(33, Some(pmc(0b01001)), 0x0000, false);
    static RESUMES: AtomicU32 = AtomicU32::new(0);
    RESUMES.store(0, Ordering::Release);
    f.pci.set_resume_request(Some(TcbArc::new(|| {
        RESUMES.fetch_add(1, Ordering::AcqRel);
    })));
    let r = (|| {
        let _ = narf_bus::wakeup::device_set_wakeup_enable(&f.cap, f.pci.device(), true);
        f.pci.pci_pme_active(true);
        let _ = taken(&f.log);
        *f.model.pmcsr.lock() = 0x8103;
        f.pci.pci_acpi_wake_dev();
        let events = narf_bus::wakeup::wakeup_stats(f.pci.device()).map(|s| s.event_count);
        if f.pci.pme_poll()
            || taken(&f.log) != [Op::Write(0x8003)]
            || RESUMES.load(Ordering::Acquire) != 1
            || events != Some(1)
        {
            return Err("pci_acpi_wake_dev differs from Linux");
        }
        // Nothing latched: still a wakeup event and a resume request.
        f.pci.pci_acpi_wake_dev();
        if !taken(&f.log).is_empty() || RESUMES.load(Ordering::Acquire) != 2 {
            return Err("a wake notify without PME_Status still requests resume");
        }
        Ok(())
    })();
    f.pci.pci_pme_active(false);
    f.pci.set_resume_request(None);
    let _ = narf_bus::wakeup::device_set_wakeup_enable(&f.cap, f.pci.device(), false);
    super::__test_hold_pme_work(false);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("power", smoke_power_pci_acpi_wake_dev);

/// `pci_dev_wait` after a D3hot exit without No_Soft_Reset (the Command
/// register polled with 1, 2, 4 … ms sleeps), `PCI_DEV_FLAGS_NO_D3`, and
/// `pci_no_d1d2` making `__pci_set_power_state` ignore D1 / D2.
fn smoke_power_pci_dev_wait_no_d3_and_no_d1d2() -> TestResult {
    use core::sync::atomic::AtomicU32;
    struct Slow {
        pmcsr: IrqSafeSpinLock<u16>,
        not_ready: AtomicU32,
        log: Log,
    }
    impl PciSleepIo for Slow {
        fn pmc(&self) -> Option<u16> {
            // PMv3 with D1 and D2 support, PME from D3hot.
            Some(pmc(0b01000) | 1 << 9 | 1 << 10)
        }
        fn read_pmcsr(&self) -> u16 {
            *self.pmcsr.lock()
        }
        fn write_pmcsr(&self, v: u16) {
            *self.pmcsr.lock() = v & 0x7fff;
            self.log.lock().push(Op::Write(v));
        }
        fn save_state(&self) -> Result<(), PciError> {
            Ok(())
        }
        fn restore_state(&self) -> Result<(), PciError> {
            Ok(())
        }
        fn delay_us(&self, us: u64) {
            self.log.lock().push(Op::Delay(us));
        }
        fn read_command(&self) -> u32 {
            let left = self.not_ready.load(Ordering::Acquire);
            if left == 0 {
                return 0x0010_0006;
            }
            self.not_ready.store(left - 1, Ordering::Release);
            u32::MAX
        }
    }
    let log: Log = Arc::new(IrqSafeSpinLock::new(Vec::new()));
    let slow = TcbArc::new(Slow {
        pmcsr: IrqSafeSpinLock::new(0x0000),
        not_ready: AtomicU32::new(0),
        log: log.clone(),
    });
    let io: TcbArc<dyn PciSleepIo> = slow.clone();
    let cap = Cap::<BusDeviceCap, Write>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    let pci = PciDevPm::with_io(cap, device(40), io, None, true);
    let _ = taken(&log);
    // D3hot, then back to D0: No_Soft_Reset is clear, the function answers
    // after two all-ones reads.
    if pci.pci_set_power_state(PciState::D3Hot) != 0 || pci.current_state() != PciState::D3Hot {
        return TestResult::Fail("D3hot transition failed");
    }
    let _ = taken(&log);
    slow.not_ready.store(2, Ordering::Release);
    if pci.pci_set_power_state(PciState::D0) != 0
        || taken(&log)
            != [
                Op::Write(0),
                Op::Delay(super::PCI_PM_D3HOT_WAIT_US),
                Op::Delay(1000),
                Op::Delay(2000),
            ]
        || pci.current_state() != PciState::D0
    {
        return TestResult::Fail("pci_power_up must pci_dev_wait after D3hot->D0uninitialized");
    }
    // PCI_DEV_FLAGS_NO_D3: a D3 request does nothing.
    pci.set_no_d3(true);
    if pci.pci_set_power_state(PciState::D3Hot) != 0
        || !taken(&log).is_empty()
        || pci.current_state() != PciState::D0
    {
        return TestResult::Fail("PCI_DEV_FLAGS_NO_D3 must keep the function out of D3");
    }
    pci.set_no_d3(false);
    // pci_no_d1d2: D1 / D2 are ignored, D1 works without it.
    pci.set_no_d1d2(true);
    if pci.pci_set_power_state(PciState::D1) != 0 || !taken(&log).is_empty() {
        return TestResult::Fail("pci_no_d1d2 must make D1 a no-op");
    }
    pci.set_no_d1d2(false);
    if pci.pci_set_power_state(PciState::D1) != 0 || pci.current_state() != PciState::D1 {
        return TestResult::Fail("D1 without the quirk");
    }
    TestResult::Pass
}
kernel_test_in!("power", smoke_power_pci_dev_wait_no_d3_and_no_d1d2);

// ---- AsyncPreparedPm (wifi bus-PM wiring, #3627) ----

/// A power-manageable platform: D3cold when allowed, else D3hot; records
/// wake and power transitions in the shared log. The bool is the ACPI
/// companion's wake validity (`_PRW`/`_DSW` route present).
struct PlatformPm(Log, bool);
impl PciPlatformWake for PlatformPm {
    fn set_wakeup(&self, enable: bool) -> i32 {
        self.0.lock().push(Op::Platform(enable));
        0
    }
    fn wakeup_valid(&self) -> bool {
        self.1
    }
    fn power_manageable(&self) -> bool {
        true
    }
    fn set_power_state(&self, state: PciState) -> i32 {
        self.0.lock().push(Op::Driver(match state {
            PciState::D0 => "platform-d0",
            PciState::D3Hot => "platform-d3hot",
            PciState::D3Cold => "platform-d3cold",
            _ => "platform-other",
        }));
        0
    }
    fn choose_state(&self, _may_wakeup: bool, d3cold_allowed: bool) -> Option<PciState> {
        Some(if d3cold_allowed {
            PciState::D3Cold
        } else {
            PciState::D3Hot
        })
    }
}

struct ShimFixture {
    cap: Cap<BusDeviceCap, Write>,
    log: Log,
    model: TcbArc<Model>,
    pci: Arc<PciDevPm>,
    layer: PciSystemPm,
    wow: Arc<core::sync::atomic::AtomicBool>,
}
impl Drop for ShimFixture {
    fn drop(&mut self) {
        let _ = narf_bus::wakeup::device_init_wakeup(&self.cap, self.pci.device(), false);
    }
}

/// A probed function: `pci_pm_init` leaves it in D0 with PME off, so a test
/// of a function that left D0 later sets PMCSR on the result.
fn shim_fixture(slot: u8, pme: u16, wake_valid: bool) -> ShimFixture {
    let cap = Cap::<BusDeviceCap, Write>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    let log: Log = Arc::new(IrqSafeSpinLock::new(Vec::new()));
    let model = TcbArc::new(Model {
        pmc: Some(pmc(pme)),
        pmcsr: IrqSafeSpinLock::new(0),
        log: log.clone(),
    });
    let io: TcbArc<dyn PciSleepIo> = model.clone();
    let platform: Option<TcbArc<dyn PciPlatformWake>> =
        Some(TcbArc::new(PlatformPm(log.clone(), wake_valid)));
    let pci = PciDevPm::with_io(cap, device(slot), io, platform, true);
    let wow = Arc::new(core::sync::atomic::AtomicBool::new(false));
    let wow_read = wow.clone();
    let shim = TcbArc::new(super::AsyncPreparedPm {
        cap,
        device: *pci.device(),
        pci: pci.clone(),
        wow_armed: TcbArc::new(move || wow_read.load(Ordering::Acquire)),
        sync: None,
        wake_owned: core::sync::atomic::AtomicBool::new(false),
    });
    let layer = PciSystemPm::new_async_prepared(pci.clone(), shim);
    let _ = taken(&log);
    ShimFixture {
        cap,
        log,
        model,
        pci,
        layer,
        wow,
    }
}

fn smoke_power_pci_pm_async_prepared_wow_arms_pme_d3cold_when_wake_supported() -> TestResult {
    // PME from D3hot and D3cold, valid ACPI wake route: WoW may D3cold.
    let f = shim_fixture(51, 0b11000, true);
    f.wow.store(true, Ordering::Release);
    if !f.layer.may_wakeup() || suspend3(&f.layer).is_err() {
        return TestResult::Fail("WoW-armed async-prepared suspend failed");
    }
    let log = taken(&f.log);
    // Save before the native D3hot entry; PME_En set; platform wake armed
    // once; then the platform transition removes main power (D3cold).
    let save = log.iter().position(|op| *op == Op::Save);
    let d3 = log.iter().position(|op| *op == Op::Write(0x0103));
    if save.is_none()
        || d3.is_none()
        || save > d3
        || log.iter().filter(|op| **op == Op::Platform(true)).count() != 1
        || !log.contains(&Op::Driver("platform-d3cold"))
        || *f.model.pmcsr.lock() & 0x0103 != 0x0103
        || !f.pci.device_may_wakeup()
    {
        return TestResult::Fail("WoW suspend must save, arm PME/_DSW and may enter D3cold");
    }
    if resume3(&f.layer).is_err() {
        return TestResult::Fail("WoW resume failed");
    }
    let log = taken(&f.log);
    if !log.contains(&Op::Restore)
        || *f.model.pmcsr.lock() & 0x0103 != 0
        || f.pci.current_state() != PciState::D0
        || f.pci.device_may_wakeup()
    {
        return TestResult::Fail("resume must restore D0/config and drop shim-owned wakeup");
    }
    TestResult::Pass
}
kernel_test_in!(
    "power",
    smoke_power_pci_pm_async_prepared_wow_arms_pme_d3cold_when_wake_supported
);

fn smoke_power_pci_pm_async_prepared_cold_no_pme_platform_d3cold() -> TestResult {
    let f = shim_fixture(52, 0b11000, true);
    if f.layer.may_wakeup() || suspend3(&f.layer).is_err() {
        return TestResult::Fail("cold async-prepared suspend failed");
    }
    let log = taken(&f.log);
    if log.contains(&Op::Platform(true))
        || *f.model.pmcsr.lock() & 0x0100 != 0
        || !log.contains(&Op::Driver("platform-d3cold"))
        || f.pci.device_may_wakeup()
    {
        return TestResult::Fail("cold suspend must not arm PME/_DSW and may enter D3cold");
    }
    if resume3(&f.layer).is_err() || f.pci.current_state() != PciState::D0 {
        return TestResult::Fail("cold resume must return to D0");
    }
    TestResult::Pass
}
kernel_test_in!(
    "power",
    smoke_power_pci_pm_async_prepared_cold_no_pme_platform_d3cold
);

fn smoke_power_pci_pm_async_prepared_self_d3hot_reconciles() -> TestResult {
    // mt76/rtw WoW: the async phase already armed PME and entered D3hot.
    let f = shim_fixture(53, 0b11000, true);
    *f.model.pmcsr.lock() = 0x0103;
    f.wow.store(true, Ordering::Release);
    if suspend3(&f.layer).is_err() {
        return TestResult::Fail("self-D3hot suspend failed");
    }
    let log = taken(&f.log);
    // The bus layer still saves and arms the platform route once, but does
    // not re-enter D3hot (no D3hot transition delay) or drop PME_En; wake
    // from D3cold is supported here, so it deepens to platform D3cold.
    if !log.contains(&Op::Save)
        || log.iter().filter(|op| **op == Op::Platform(true)).count() != 1
        || !log.contains(&Op::Driver("platform-d3cold"))
        || log.contains(&Op::Delay(super::PCI_PM_D3HOT_WAIT_US))
        || *f.model.pmcsr.lock() & 0x0103 != 0x0103
    {
        return TestResult::Fail("self-D3hot WoW must reconcile without re-entry");
    }
    if resume3(&f.layer).is_err() || f.pci.current_state() != PciState::D0 {
        return TestResult::Fail("self-D3hot resume must return to D0");
    }
    TestResult::Pass
}
kernel_test_in!(
    "power",
    smoke_power_pci_pm_async_prepared_self_d3hot_reconciles
);

fn smoke_power_pci_pm_async_prepared_wow_d3hot_when_wake_from_d3cold_unsupported() -> TestResult {
    // Either missing half caps WoW at D3hot: no PME from D3cold
    // (pme_support D3hot only), or no valid ACPI wake route.
    for (slot, pme, wake_valid) in [(54, 0b01000, true), (55, 0b11000, false)] {
        let f = shim_fixture(slot, pme, wake_valid);
        f.wow.store(true, Ordering::Release);
        if suspend3(&f.layer).is_err() {
            return TestResult::Fail("WoW fallback suspend failed");
        }
        let log = taken(&f.log);
        if log.contains(&Op::Driver("platform-d3cold"))
            || !log.contains(&Op::Driver("platform-d3hot"))
            || log.iter().filter(|op| **op == Op::Platform(true)).count() != 1
            || *f.model.pmcsr.lock() & 0x0103 != 0x0103
            || f.pci.current_state() != PciState::D3Hot
        {
            return TestResult::Fail("WoW without D3cold wake must cap at D3hot");
        }
        if resume3(&f.layer).is_err() || f.pci.current_state() != PciState::D0 {
            return TestResult::Fail("WoW fallback resume must return to D0");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "power",
    smoke_power_pci_pm_async_prepared_wow_d3hot_when_wake_from_d3cold_unsupported
);

/// A driver with `LATE_SYSTEM_SLEEP_PM_OPS`.
struct LateDriver(Log);

impl DevicePmOps for LateDriver {
    fn suspend(&self) -> Result<(), DevicePmError> {
        Ok(())
    }
    fn resume(&self) -> Result<(), DevicePmError> {
        Ok(())
    }
    fn suspend_late(&self) -> Result<(), DevicePmError> {
        self.0.lock().push(Op::Driver("late"));
        Ok(())
    }
    fn resume_early(&self) -> Result<(), DevicePmError> {
        self.0.lock().push(Op::Driver("early"));
        Ok(())
    }
}

/// The late and early callbacks of a driver run in every transition, also where
/// the PCI bus has none.
fn smoke_power_pci_pm_late_callbacks_of_the_driver() -> TestResult {
    type Phases = fn(&PciSystemPm) -> Result<(), DevicePmError>;
    let f = fixture(56, Some(pmc(0b01001)), 0x0000, false);
    let layer = PciSystemPm::new(f.pci.clone(), TcbArc::new(LateDriver(f.log.clone())));
    let transitions: [(Phases, Phases); 3] =
        [(suspend3, resume3), (freeze3, thaw3), (poweroff3, restore3)];
    let driver_ops = |ran: Result<(), DevicePmError>| {
        let ops = taken(&f.log).into_iter();
        let ops: Vec<Op> = ops.filter(|op| matches!(op, Op::Driver(_))).collect();
        ran.map(|()| ops)
    };
    for (down, up) in transitions {
        if driver_ops(down(&layer)) != Ok(alloc::vec![Op::Driver("late")]) {
            return TestResult::Fail("the late callback of the driver");
        }
        if driver_ops(up(&layer)) != Ok(alloc::vec![Op::Driver("early")]) {
            return TestResult::Fail("the early callback of the driver");
        }
    }
    TestResult::Pass
}
kernel_test_in!("power", smoke_power_pci_pm_late_callbacks_of_the_driver);
