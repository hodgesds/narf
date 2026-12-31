// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The bus that the PSP shares, over models of the PSP and of the controller.

use super::*;
use crate::amd_fch::AmdFchI2c;
use crate::dw_model::{DwModel, VirtualTarget};
use crate::dw_pm::{DwPm, Power};
use crate::{I2cBus, I2cError, I2cOp};
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::PhysAddr;
use narf_power::device_pm::DevicePmOps;
use narf_scheduler::block_on_spin;

const ADDR: u8 = 0x2c;
const READY: u32 = 1 << 31;
const RECOVERY: u32 = 1 << 30;
const MAILBOX: [u32; 3] = [0x10570, 0x10574, 0x10578];
const BUTTON: u32 = 0x10a24;
const DOORBELL: u32 = 0x10a40;

#[derive(Default)]
struct State {
    /// The command, the address of the request, and the doorbell command.
    regs: [u32; 4],
    /// The type of each request that came.
    seen: Vec<u32>,
    /// The status of the next answers; then 0.
    answers: VecDeque<u32>,
    wrong: bool,
}

/// The registers of a PSP that answers at once.
#[derive(Clone)]
struct Model(Arc<IrqSafeSpinLock<State>>);

impl Model {
    fn new(answers: &[u32]) -> Self {
        Self(Arc::new(IrqSafeSpinLock::new(State {
            regs: [READY, 0, 0, READY],
            answers: answers.iter().copied().collect(),
            ..State::default()
        })))
    }
    fn seen(&self) -> Vec<u32> {
        core::mem::take(&mut self.0.lock().seen)
    }
    fn wrong(&self) -> bool {
        self.0.lock().wrong
    }
}

impl PspMmio for Model {
    fn read(&mut self, offset: u32) -> u32 {
        let state = self.0.lock();
        match MAILBOX.iter().position(|reg| *reg == offset) {
            Some(i) => state.regs[i],
            None if offset == DOORBELL => state.regs[3],
            None => 0,
        }
    }
    fn write(&mut self, offset: u32, value: u32) {
        let mut state = self.0.lock();
        if offset == DOORBELL {
            state.regs[3] = value;
            return;
        }
        if offset == BUTTON {
            let request = state.regs[3];
            let status = state.answers.pop_front().unwrap_or(0);
            state.wrong |= value != 1;
            state.seen.push(request);
            state.regs[3] = READY | status;
            return;
        }
        let Some(i) = MAILBOX.iter().position(|reg| *reg == offset) else {
            state.wrong = true;
            return;
        };
        state.regs[i] = value;
        if i != 0 {
            return;
        }
        let status = state.answers.pop_front().unwrap_or(0);
        let phys = (u64::from(state.regs[2]) << 32) | u64::from(state.regs[1]);
        let request = PhysAddr::new(phys).kernel_mut_ptr::<u32>();
        // SAFETY: the driver put the address of its own page there, which holds
        // the three words of the request.
        let words = unsafe { request.cast::<[u32; 3]>().read_volatile() };
        // SAFETY: as above.
        unsafe { request.add(1).write_volatile(status) };
        state.wrong |= value != 0x0064_0000 || words[0] != 12;
        state.seen.push(words[2]);
        state.regs[0] = READY;
    }
}

const ACQUIRE: u32 = 0;
const RELEASE: u32 = 1;

struct Rig {
    psp: Model,
    dw: DwModel,
    bus: Arc<AmdFchI2c<DwModel>>,
    arbitration: Arc<Arbitration>,
}

impl Rig {
    fn new(doorbell: bool, answers: &[u32]) -> Result<Self, &'static str> {
        let dw = DwModel::new();
        dw.attach(VirtualTarget::new(ADDR, 1));
        let name = "smoke-amdpsp".to_string();
        let mut bus = AmdFchI2c::with_regs(name, PhysAddr::new(0), 1024, None, dw.clone());
        bus.enable().map_err(|_| "enable failed on the DW model")?;
        let psp = Model::new(answers);
        let link = Link {
            access: AsyncMutex::new(PlatformAccess::new(psp.clone(), !doorbell)),
            doorbell,
        };
        let arbitration = bus.share_for_test(|bus| Arbitration::new(Box::new(link), "smoke", bus));
        Ok(Self {
            psp,
            dw,
            bus: Arc::new(bus),
            arbitration,
        })
    }

    /// Write `value` to register 0x10 of the target, and see it there.
    fn store(&self, value: u8) -> Result<(), &'static str> {
        block_on_spin(self.bus.transfer(ADDR, &mut [I2cOp::Write(&[0x10, value])]))
            .map_err(|_| "a transfer failed")?;
        if self.dw.target_reg(ADDR, 0x10) != value {
            return Err("a transfer did not reach the device");
        }
        Ok(())
    }
}

fn verdict(result: Result<(), &'static str>) -> TestResult {
    match result {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}

/// A series of transfers asks the PSP once, by mailbox or by doorbell, and asks
/// again while the PSP uses the bus. The bus goes back when its time is over.
fn smoke_amdpsp_transfers_share_the_bus() -> TestResult {
    verdict([false, true].into_iter().try_for_each(|doorbell| {
        let rig = Rig::new(doorbell, &[1, 1])?;
        rig.store(1)?;
        rig.store(2)?;
        // A delayed release may have come by now on a slow machine.
        let seen = rig.psp.seen();
        if !seen.starts_with(&[ACQUIRE; 3]) || seen.get(3) == Some(&ACQUIRE) {
            return Err("the bus was not asked for until the PSP gave it");
        }
        block_on_spin(rig.arbitration.clone().release_later());
        let released: Vec<u32> = seen[3..].iter().chain(&rig.psp.seen()).copied().collect();
        if released != [RELEASE] {
            return Err("the bus did not go back once");
        }
        rig.store(3)?;
        if rig.psp.seen().first() != Some(&ACQUIRE) {
            return Err("the bus was not asked for again");
        }
        if rig.psp.wrong() {
            return Err("a register or a request is not that of Linux");
        }
        Ok(())
    }))
}
kernel_test_in!("drivers-i2c", smoke_amdpsp_transfers_share_the_bus);

/// A PSP that refuses the request is not asked again, and the bus works.
fn smoke_amdpsp_failure_leaves_the_bus_to_the_cpu() -> TestResult {
    verdict([false, true].into_iter().try_for_each(|doorbell| {
        let rig = Rig::new(doorbell, &[3])?;
        rig.store(1)?;
        rig.store(2)?;
        block_on_spin(rig.arbitration.release());
        if rig.psp.seen() != [ACQUIRE] {
            return Err("a PSP that failed was asked again");
        }
        Ok(())
    }))
}
kernel_test_in!(
    "drivers-i2c",
    smoke_amdpsp_failure_leaves_the_bus_to_the_cpu
);

/// The PSP has the bus in the sleep of the system, and nobody asks it for
/// anything then.
fn smoke_amdpsp_sleep_gives_the_bus_back() -> TestResult {
    verdict((|| {
        let rig = Rig::new(false, &[])?;
        let pm = DwPm {
            controller: rig.bus.clone(),
            power: Power::default(),
            smart_suspend: true,
            direct_complete: false,
            noirq: false,
        };
        rig.store(1)?;
        pm.suspend_late().map_err(|_| "the suspend failed")?;
        // The time of the transfer may have been over already.
        let seen = rig.psp.seen();
        if seen != [ACQUIRE, RELEASE] && seen != [ACQUIRE, RELEASE, ACQUIRE, RELEASE] {
            return Err("the PSP did not get the bus back for the sleep");
        }
        let mut write = [I2cOp::Write(&[0x10, 2])];
        let refused = block_on_spin(rig.bus.transfer(ADDR, &mut write));
        if refused != Err(I2cError::Suspended) || !rig.psp.seen().is_empty() {
            return Err("a transfer in the sleep asked the PSP");
        }
        pm.resume_early().map_err(|_| "the resume failed")?;
        if rig.psp.seen() != [ACQUIRE, RELEASE] {
            return Err("the resume did not ask for the bus and give it back");
        }
        rig.store(3)
    })())
}
kernel_test_in!("drivers-i2c", smoke_amdpsp_sleep_gives_the_bus_back);

/// `psp_send_platform_access_msg`: a mailbox in recovery takes no request, and a
/// PSP without a mailbox has none.
fn smoke_psp_mailbox_in_recovery_is_busy() -> TestResult {
    let model = Model::new(&[]);
    model.0.lock().regs[0] = READY | RECOVERY;
    let mut request = [12, 0, 0];
    let recovery = PlatformAccess::new(model.clone(), true).send_message(0x64, &mut request);
    let none = PlatformAccess::new(model.clone(), false).send_message(0x64, &mut request);
    if recovery != Err(PlatformAccessError::Busy) || none != Err(PlatformAccessError::NoDevice) {
        return TestResult::Fail("the mailbox took a request");
    }
    if !model.seen().is_empty() {
        return TestResult::Fail("the request reached the PSP");
    }
    TestResult::Pass
}
kernel_test_in!("drivers-i2c", smoke_psp_mailbox_in_recovery_is_busy);

/// A PSP that says yes to everything.
struct Willing;
impl Psp for Willing {
    fn request(&self, _request: Request) -> Result<(), PlatformAccessError> {
        Ok(())
    }
}

/// `i2c_dw_amdpsp_probe_lock_support`: without a PSP the controller has to wait,
/// and takes nothing. Only one controller gets the PSP.
fn smoke_amdpsp_probe_waits_for_the_psp() -> TestResult {
    let managed = AtomicBool::new(false);
    let bus = Arc::new(AsyncMutex::new(()));
    let probe = |psp: Option<Box<dyn Psp>>| manage(&managed, || psp, "smoke", &bus).map(|_| ());
    if probe(None) != Err(NotShared::NoPsp) || managed.load(Ordering::Acquire) {
        return TestResult::Fail("a controller went on without its PSP");
    }
    if probe(Some(Box::new(Willing))) != Ok(()) {
        return TestResult::Fail("a second probe did not find the PSP");
    }
    if probe(Some(Box::new(Willing))) != Err(NotShared::Taken) {
        return TestResult::Fail("two controllers share their bus with the PSP");
    }
    TestResult::Pass
}
kernel_test_in!("drivers-i2c", smoke_amdpsp_probe_waits_for_the_psp);
