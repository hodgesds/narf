// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! System sleep and shutdown for module-owned devices.
//!
//! A built-in driver takes part in system PM by registering an
//! [`narf_power::system_pm::AsyncSystemPm`] object (the interrupt-driven
//! half of Linux's `struct dev_pm_ops` `.suspend` / `.resume`) and in
//! reboot / power-off with [`narf_power::system::register_shutdown_hook`]
//! (Linux `struct pci_driver::shutdown`). Neither crosses the KABI: a trait
//! object is `repr(Rust)` and a shutdown hook is a no-argument kernel
//! function. `narf_register_device_pm` therefore takes one C callback per
//! module device, and this module adapts it to both registries.
//!
//! The callback is `extern "C" fn(cookie: u64, event: u32, arg: u32) -> i32`
//! and is always entered through the module call gate, in task context:
//!
//! | event | when | `arg` | return |
//! |---|---|---|---|
//! | [`event::SUSPEND`] | async system-PM prepare, before the synchronous device fan-out gates interrupts | [`target`] code | 0 done, [`IN_PROGRESS`] call again, or a negative errno |
//! | [`event::RESUME`] | async system-PM resume, after the synchronous fan-out restored the transport | 0, or [`WAS_RESET`] | as SUSPEND |
//! | [`event::SHUTDOWN`] | reboot / power-off, after the persistent-log flush | 0 | ignored |
//!
//! A module's suspend work is asynchronous (firmware exchanges, MHI state
//! changes) and runs on the module's own executor, so SUSPEND and RESUME
//! are polled: the first call starts the work, and the kernel calls again
//! about every millisecond while the callback returns [`IN_PROGRESS`].
//! Between calls the device's interrupt and poller upcalls keep running,
//! because async preparation happens before the synchronous fan-out gates
//! interrupts. SHUTDOWN is synchronous and bounded: the system is otherwise
//! idle, so the module drives its own executor until its device is quiet.
//!
//! The kernel bounds each SUSPEND or RESUME at [`PHASE_BUDGET_MS`]. That is
//! Linux's `CONFIG_DPM_WATCHDOG_TIMEOUT` default (kernel/power/Kconfig).
//! Linux panics when its watchdog fires. NARF fails the phase instead, so
//! a stuck module aborts the suspend rather than hanging the machine.
//!
//! The disks that the device registered (`narf_blk_register`) take no request
//! from before SUSPEND until after RESUME, and none runs when SUSPEND comes.
//! Hibernation is the exception, because it writes its image in between.
//!
//! RESUME's `arg` is [`WAS_RESET`] when the device of a USB driver with
//! [`narf_bus::module_usb::DRIVER_RESET_RESUME`] was reset over the sleep. Its
//! address, configuration and endpoints are set up again by then, and the rest
//! of its state is gone. If the callback cannot go on with it and fails, the
//! device is unbound and probed again. A device with `USB_QUIRK_RESET_RESUME`
//! that runtime PM had suspended gets the same RESUME before the next request
//! to its disk ([`resume_after_reset`]).
//!
//! The PCI function of such a driver gets the bus's part of the sleep
//! (`narf_power::pci_bus_pm`), as every driver with PM callbacks does in
//! Linux: after SUSPEND it is saved and enters D3, unless the driver left it
//! in a low-power state itself, and before RESUME it is back in D0 with its
//! configuration, MSI and MSI-X.
//!
//! A registration lives as long as the device context. When the context is
//! retired (unplug, declined reprobe, unload), the entry goes inert: a
//! later system transition skips it, and a reload's registration replaces
//! it under the same name.

extern crate alloc;

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbArc;
use narf_power::device_pm::{DevicePmError, DevicePmOps};
use narf_power::system_pm::{AsyncSystemPm, SystemPmFuture, SystemSleepState};

/// The module's device PM callback.
pub type ModulePmFn = extern "C" fn(cookie: u64, event: u32, arg: u32) -> i32;

/// Callback events.
pub mod event {
    /// Prepare for system sleep; `arg` is a [`super::target`] code.
    pub const SUSPEND: u32 = 1;
    /// Undo a completed SUSPEND.
    pub const RESUME: u32 = 2;
    /// Reboot or power-off: put the device in reset (Linux `.shutdown`).
    pub const SHUTDOWN: u32 = 3;
}

/// SUSPEND's `arg`: the transition the coordinator is entering
/// ([`SystemSleepState`]; ACPI numbering, as `_DSW` uses it).
pub mod target {
    /// Suspend-to-idle.
    pub const S0_IDLE: u32 = 0;
    /// Suspend-to-RAM.
    pub const S3: u32 = 3;
    /// Hibernation.
    pub const S4: u32 = 4;
}

/// RESUME's `arg` for a USB device that was reset over the sleep.
pub const WAS_RESET: u32 = 1;

/// SUSPEND / RESUME return: started or still running; call again.
pub const IN_PROGRESS: i32 = 1;

/// Upper bound on one SUSPEND or RESUME (Linux `DPM_WATCHDOG_TIMEOUT`
/// default, 120 s).
pub const PHASE_BUDGET_MS: u64 = 120_000;

const EINVAL: i32 = -22;
const ENODEV: i32 = -19;
const EBUSY: i32 = -16;
const EAGAIN: i32 = -11;
const ETIMEDOUT: i32 = -110;

/// The [`target`] code for a coordinator target. `None` for S5: soft
/// power-off is not a sleep target. Linux's `kernel_power_off` runs
/// `device_shutdown` (this KABI's [`event::SHUTDOWN`]), never the sleep
/// callbacks, and no NARF coordinator prepares asynchronous system PM for S5
/// (`narf_power::system_pm::SystemSleepState::S5`).
pub fn target_code(state: SystemSleepState) -> Option<u32> {
    match state {
        SystemSleepState::S0Idle => Some(target::S0_IDLE),
        SystemSleepState::S3 => Some(target::S3),
        SystemSleepState::S4 => Some(target::S4),
        SystemSleepState::S5 => None,
    }
}

/// One module device's registration.
pub struct ModuleDevicePm {
    owner: u64,
    token: u64,
    callback: ModulePmFn,
    cookie: u64,
    retired: AtomicBool,
    /// RESUME runs.
    resuming: AtomicBool,
}

impl core::fmt::Debug for ModuleDevicePm {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ModuleDevicePm")
            .field("owner", &self.owner)
            .field("token", &self.token)
            .field("retired", &self.retired.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

/// How a phase ended, before it is mapped to a [`DevicePmError`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PhaseEnd {
    /// The callback returned 0, or the registration is inert.
    Done,
    /// The callback returned this negative errno.
    Failed(i32),
    /// [`PHASE_BUDGET_MS`] passed with the callback still in progress.
    TimedOut,
}

impl ModuleDevicePm {
    /// A registration for `(owner, token)`. Publication into the system
    /// registries is separate ([`publish`]) so tests can drive the object
    /// without making it part of real transitions.
    pub fn new(owner: u64, token: u64, callback: ModulePmFn, cookie: u64) -> TcbArc<Self> {
        TcbArc::new(Self {
            owner,
            token,
            callback,
            cookie,
            retired: AtomicBool::new(false),
            resuming: AtomicBool::new(false),
        })
    }

    /// The device context is gone: every later call is skipped.
    pub fn retire(&self) {
        self.retired.store(true, Ordering::Release);
    }

    pub fn is_retired(&self) -> bool {
        self.retired.load(Ordering::Acquire)
    }

    fn call(&self, ev: u32, arg: u32) -> i32 {
        let (callback, cookie) = (self.callback, self.cookie);
        crate::call_in_module_context(self.owner, || callback(cookie, ev, arg))
    }

    /// Run one SUSPEND or RESUME to its end, polling the callback while it
    /// reports [`IN_PROGRESS`]. A module that is no longer Live (the gate
    /// refuses with `-ENODEV`) is being unloaded and has nothing left to
    /// suspend or resume.
    pub async fn run_phase(&self, ev: u32, arg: u32, budget_ms: u64) -> PhaseEnd {
        let deadline =
            narf_time::monotonic_ns().saturating_add(budget_ms.saturating_mul(1_000_000));
        loop {
            if self.is_retired() {
                return PhaseEnd::Done;
            }
            match self.call(ev, arg) {
                0 | ENODEV => return PhaseEnd::Done,
                IN_PROGRESS => {}
                rc if rc < 0 => return PhaseEnd::Failed(rc),
                // Positive values other than IN_PROGRESS are not part of the
                // contract; a module that returns one is broken.
                _ => return PhaseEnd::Failed(EINVAL),
            }
            if narf_time::monotonic_ns() >= deadline {
                return PhaseEnd::TimedOut;
            }
            narf_time::sleep_ms(1).await;
        }
    }

    /// SHUTDOWN, once. The module bounds its own work.
    pub fn shutdown(&self) {
        if !self.is_retired() {
            let _ = self.call(event::SHUTDOWN, 0);
        }
    }

    fn name(&self) -> String {
        format!("module-pm:{:#x}", self.token)
    }
}

/// A SUSPEND end as the coordinator's error: the retryable errnos the
/// built-in drivers map to `Busy` (`-EBUSY`, `-EAGAIN`, `-ETIMEDOUT`) and a
/// timeout abort the transition as busy; anything else is a driver error.
pub fn suspend_result(end: PhaseEnd) -> Result<(), DevicePmError> {
    match end {
        PhaseEnd::Done => Ok(()),
        PhaseEnd::Failed(EBUSY | EAGAIN | ETIMEDOUT) | PhaseEnd::TimedOut => {
            Err(DevicePmError::Busy)
        }
        PhaseEnd::Failed(_) => Err(DevicePmError::DriverError),
    }
}

/// A RESUME end as the coordinator's error.
pub fn resume_result(end: PhaseEnd) -> Result<(), DevicePmError> {
    match end {
        PhaseEnd::Done => Ok(()),
        PhaseEnd::Failed(_) | PhaseEnd::TimedOut => Err(DevicePmError::DriverError),
    }
}

fn warn(entry: &ModuleDevicePm, what: &str, end: PhaseEnd) {
    if end != PhaseEnd::Done {
        let _ = writeln!(
            narf_console::Writer,
            "  modules: device {:#x} (module {}) {what} failed: {:?}",
            entry.token,
            entry.owner,
            end
        );
    }
}

impl AsyncSystemPm for ModuleDevicePm {
    fn prepare_suspend<'a>(&'a self) -> SystemPmFuture<'a> {
        self.prepare_suspend_target(SystemSleepState::S3)
    }

    fn prepare_suspend_target<'a>(&'a self, state: SystemSleepState) -> SystemPmFuture<'a> {
        Box::pin(async move {
            // S5 is not a sleep target: refuse before the module sees it.
            let Some(code) = target_code(state) else {
                return Err(DevicePmError::NotImplemented);
            };
            let holds = matches!(state, SystemSleepState::S0Idle | SystemSleepState::S3);
            if holds && !crate::module_block::hold_token(self.owner, self.token).await {
                return Err(DevicePmError::Busy);
            }
            let end = self.run_phase(event::SUSPEND, code, PHASE_BUDGET_MS).await;
            warn(self, "suspend", end);
            let result = suspend_result(end);
            if result.is_err() {
                crate::module_block::release_token(self.owner, self.token);
            }
            result
        })
    }

    fn resume_from_suspend<'a>(&'a self) -> SystemPmFuture<'a> {
        Box::pin(async move {
            let reset = narf_bus::module_usb::take_reset(self.owner, self.token);
            let arg = if reset { WAS_RESET } else { 0 };
            self.resuming.store(true, Ordering::Release);
            let end = self.run_phase(event::RESUME, arg, PHASE_BUDGET_MS).await;
            self.resuming.store(false, Ordering::Release);
            warn(self, "resume", end);
            if reset && end != PhaseEnd::Done {
                narf_bus::module_usb::rebind(self.owner, self.token);
            }
            crate::module_block::release_token(self.owner, self.token);
            resume_result(end)
        })
    }
}

/// The module's place among the device phases. Its callback has done the work
/// before them; the bus acts on the PCI function that this stands for.
#[derive(Debug)]
struct Quiesced;

impl DevicePmOps for Quiesced {
    fn suspend(&self) -> Result<(), DevicePmError> {
        Ok(())
    }
    fn resume(&self) -> Result<(), DevicePmError> {
        Ok(())
    }
}

/// Have the bus put the function at `addr` to sleep after `entry` SUSPENDs.
fn give_to_the_bus(entry: &ModuleDevicePm, addr: narf_bus::BusAddr) {
    let name = entry.name();
    narf_power::device_pm::register_device_pm_ops(&name, narf_lib::sync::shared_arc(Quiesced));
    narf_power::device_pm::device_pm_add_device(&name, addr);
}

/// Live registrations, in registration order (shutdown runs them reversed,
/// like the kernel's own hooks).
static ENTRIES: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<TcbArc<ModuleDevicePm>>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// The kernel shutdown hook that fans SHUTDOWN out to module devices.
fn shutdown_all() {
    let entries = ENTRIES.lock().clone();
    for entry in entries.iter().rev() {
        entry.shutdown();
    }
}

/// Publish a registration: system PM by name (a reload replaces the
/// retired entry of the same device), the shutdown fan-out, and the one
/// kernel shutdown hook that drives it. `-EBUSY` when the device already
/// has a live registration.
pub fn publish(entry: TcbArc<ModuleDevicePm>) -> i32 {
    {
        let mut entries = ENTRIES.lock();
        if entries
            .iter()
            .any(|e| e.token == entry.token && !e.is_retired())
        {
            return EBUSY;
        }
        entries.retain(|e| e.token != entry.token);
        entries.push(entry.clone());
    }
    narf_power::system::register_shutdown_hook("module-devices", shutdown_all);
    let ops: TcbArc<dyn AsyncSystemPm> = entry.clone();
    narf_power::system_pm::register_async_system_pm(&entry.name(), ops);
    0
}

/// `narf_register_device_pm`: validate and publish.
pub fn register(owner: u64, token: u64, callback: usize, cookie: u64) -> i32 {
    if callback == 0 {
        return EINVAL;
    }
    // A PCI/MMIO device context, or a USB one (a `.ko` USB driver parks
    // its function across system sleep the same way).
    if !narf_bus::module_device_live(owner, token)
        && !narf_bus::module_usb::context_live(owner, token)
    {
        return ENODEV;
    }
    // SAFETY: the module promises a `ModulePmFn` address in its own text,
    // mapped until its device context is retired (which retires the entry
    // before unload unmaps the text).
    let callback: ModulePmFn = unsafe { core::mem::transmute(callback) };
    let entry = ModuleDevicePm::new(owner, token, callback, cookie);
    let published = publish(entry.clone());
    if published == 0 {
        if let Some((device, _)) = narf_bus::driver_match::module_pci_device(owner, token) {
            give_to_the_bus(&entry, device.addr);
        }
    }
    published
}

/// A module device context was retired: its registration goes inert.
pub fn retire_token(owner: u64, token: u64) {
    let retired = {
        let mut entries = ENTRIES.lock();
        let at = entries
            .iter()
            .position(|e| e.owner == owner && e.token == token);
        at.map(|i| entries.remove(i))
    };
    if let Some(entry) = retired {
        entry.retire();
        narf_power::device_pm::unregister_device_pm(&entry.name());
    }
}

/// The RESUME of a USB device that was reset when runtime PM woke it, for a
/// caller that cannot await. False if the driver cannot go on; it is bound anew
/// then.
pub fn resume_after_reset(owner: u64, token: u64) -> bool {
    let entry = {
        let entries = ENTRIES.lock();
        entries
            .iter()
            .find(|e| e.owner == owner && e.token == token)
            .cloned()
    };
    let end = entry.map_or(PhaseEnd::Failed(ENODEV), |entry| {
        let phase = entry.run_phase(event::RESUME, WAS_RESET, PHASE_BUDGET_MS);
        let end = narf_scheduler::block_on_spin(phase);
        warn(&entry, "resume", end);
        end
    });
    if end != PhaseEnd::Done {
        narf_bus::module_usb::rebind(owner, token);
    }
    end == PhaseEnd::Done
}

/// Whether the RESUME of the module's device runs now.
pub fn resuming(owner: u64, token: u64) -> bool {
    let entries = ENTRIES.lock();
    let mut own = entries
        .iter()
        .filter(|e| e.owner == owner && e.token == token);
    own.any(|e| e.resuming.load(Ordering::Acquire))
}

/// Live registrations (diagnostics and tests).
pub fn registered_count() -> usize {
    ENTRIES.lock().iter().filter(|e| !e.is_retired()).count()
}

mod tests {
    //! The adapter against a kernel-resident callback (the kernel owner
    //! bypasses the gate's module lookup, so no `.ko` is needed) and the
    //! export's refusals. Expected values come from the contract above and
    //! from the built-in mapping in `ath11k`'s `AsyncSystemPm` (EBUSY /
    //! ETIMEDOUT → Busy, else DriverError).
    use super::*;
    use core::sync::atomic::{AtomicU32, Ordering};
    use narf_kernel_test::{kernel_test_in, TestResult};

    static CALLS: AtomicU32 = AtomicU32::new(0);
    static LAST: AtomicU32 = AtomicU32::new(0);
    /// What the callback returns after `PENDING` in-progress calls.
    static RESULT: core::sync::atomic::AtomicI32 = core::sync::atomic::AtomicI32::new(0);
    static PENDING: AtomicU32 = AtomicU32::new(0);

    extern "C" fn callback(cookie: u64, ev: u32, arg: u32) -> i32 {
        let n = CALLS.fetch_add(1, Ordering::AcqRel);
        LAST.store(
            (ev << 16) | arg | ((cookie as u32 & 0xff) << 24),
            Ordering::Release,
        );
        if n < PENDING.load(Ordering::Acquire) {
            IN_PROGRESS
        } else {
            RESULT.load(Ordering::Acquire)
        }
    }

    fn reset(pending: u32, result: i32) {
        CALLS.store(0, Ordering::Release);
        LAST.store(0, Ordering::Release);
        PENDING.store(pending, Ordering::Release);
        RESULT.store(result, Ordering::Release);
    }

    fn entry(token: u64) -> TcbArc<ModuleDevicePm> {
        ModuleDevicePm::new(crate::symbols::KERNEL_MODULE_ID.0, token, callback, 0x5a)
    }

    fn phase(e: &ModuleDevicePm, ev: u32, arg: u32, budget_ms: u64) -> PhaseEnd {
        narf_scheduler::block_on_spin(e.run_phase(ev, arg, budget_ms))
    }

    fn smoke_kabi_device_pm_phase_polls_until_done() -> TestResult {
        let e = entry(0x7e57_0001);
        // Two in-progress answers, then done: three calls, S3's ACPI code.
        reset(2, 0);
        let end = phase(&e, event::SUSPEND, target::S3, 1_000);
        if end != PhaseEnd::Done || CALLS.load(Ordering::Acquire) != 3 {
            return TestResult::Fail("suspend not polled until the callback finished");
        }
        if LAST.load(Ordering::Acquire) != (0x5a << 24) | (event::SUSPEND << 16) | 3 {
            return TestResult::Fail("callback missed its cookie, event or S3 target");
        }
        // s2idle is target 0 and S4 is 4 (ACPI _DSW numbering).
        if target_code(SystemSleepState::S0Idle) != Some(0)
            || target_code(SystemSleepState::S3) != Some(3)
            || target_code(SystemSleepState::S4) != Some(4)
        {
            return TestResult::Fail("target codes are not the ACPI sleep-state numbers");
        }
        // S5 (soft power-off) is SHUTDOWN's business, never a SUSPEND target.
        if target_code(SystemSleepState::S5).is_some() {
            return TestResult::Fail("S5 must not map to a SUSPEND target");
        }
        // Resume carries no argument.
        reset(0, 0);
        if phase(&e, event::RESUME, 0, 1_000) != PhaseEnd::Done
            || LAST.load(Ordering::Acquire) != (0x5a << 24) | (event::RESUME << 16)
        {
            return TestResult::Fail("resume not delivered once with arg 0");
        }
        TestResult::Pass
    }
    kernel_test_in!("modules/kabi", smoke_kabi_device_pm_phase_polls_until_done);

    fn smoke_kabi_device_pm_errors_and_budget() -> TestResult {
        let e = entry(0x7e57_0002);
        // Retryable suspend errnos abort as Busy; others are driver errors.
        for (rc, want) in [
            (-16, Err(DevicePmError::Busy)),
            (-11, Err(DevicePmError::Busy)),
            (-110, Err(DevicePmError::Busy)),
            (-5, Err(DevicePmError::DriverError)),
        ] {
            reset(0, rc);
            if suspend_result(phase(&e, event::SUSPEND, 3, 1_000)) != want {
                return TestResult::Fail("suspend errno mapped wrongly");
            }
        }
        // Any failed resume is a driver error, -EBUSY included.
        reset(0, -16);
        if resume_result(phase(&e, event::RESUME, 0, 1_000)) != Err(DevicePmError::DriverError) {
            return TestResult::Fail("failed resume not a driver error");
        }
        // A positive value other than IN_PROGRESS breaks the contract.
        reset(0, 2);
        if phase(&e, event::SUSPEND, 3, 1_000) != PhaseEnd::Failed(-22) {
            return TestResult::Fail("out-of-contract return accepted");
        }
        // A callback that never finishes runs out of budget, as busy.
        reset(u32::MAX, 0);
        let end = phase(&e, event::SUSPEND, 3, 0);
        if end != PhaseEnd::TimedOut || suspend_result(end) != Err(DevicePmError::Busy) {
            return TestResult::Fail("endless suspend not bounded");
        }
        // The gate's -ENODEV (module unloading) ends the phase cleanly.
        reset(0, -19);
        if phase(&e, event::SUSPEND, 3, 1_000) != PhaseEnd::Done {
            return TestResult::Fail("unloading module failed the transition");
        }
        TestResult::Pass
    }
    kernel_test_in!("modules/kabi", smoke_kabi_device_pm_errors_and_budget);

    fn smoke_kabi_device_pm_retire_and_publish() -> TestResult {
        const TOKEN: u64 = 0x7e57_0003;
        let e = entry(TOKEN);
        // Shutdown is delivered once, synchronously.
        reset(0, 0);
        e.shutdown();
        if CALLS.load(Ordering::Acquire) != 1
            || LAST.load(Ordering::Acquire) != (0x5a << 24) | (event::SHUTDOWN << 16)
        {
            return TestResult::Fail("shutdown not delivered once");
        }
        // One live registration per device.
        let before = registered_count();
        if publish(e.clone()) != 0 || registered_count() != before + 1 {
            return TestResult::Fail("first registration refused");
        }
        if publish(entry(TOKEN)) != -16 {
            return TestResult::Fail("second live registration accepted");
        }
        // Retiring the context makes it inert and frees the slot.
        retire_token(crate::symbols::KERNEL_MODULE_ID.0, TOKEN);
        if !e.is_retired() || registered_count() != before {
            return TestResult::Fail("retired registration still live");
        }
        reset(0, 0);
        e.shutdown();
        let suspended = phase(&e, event::SUSPEND, 3, 1_000);
        if CALLS.load(Ordering::Acquire) != 0 || suspended != PhaseEnd::Done {
            return TestResult::Fail("retired registration still called");
        }
        // A reload re-registers the same device.
        let again = entry(TOKEN);
        if publish(again.clone()) != 0 {
            return TestResult::Fail("re-registration after retirement refused");
        }
        // Its PCI function takes part in the device phases until it retires.
        let addr = narf_bus::BusAddr::Pcie(narf_bus::PcieAddr::new(0x7f54, 1, 0, 0));
        let among_the_devices = || {
            narf_power::device_pm::registered_devices()
                .iter()
                .any(|d| d.name == again.name())
        };
        give_to_the_bus(&again, addr);
        if !among_the_devices() {
            return TestResult::Fail("the function is not among the devices");
        }
        retire_token(crate::symbols::KERNEL_MODULE_ID.0, TOKEN);
        if among_the_devices() {
            return TestResult::Fail("a retired function is still among the devices");
        }
        TestResult::Pass
    }
    kernel_test_in!("modules/kabi", smoke_kabi_device_pm_retire_and_publish);

    /// Whether the disks of the device were held in the last SUSPEND.
    static HELD: AtomicBool = AtomicBool::new(false);
    const DISK_TOKEN: u64 = 0x7e57_0005;

    fn disks_held() -> bool {
        crate::module_block::__held_for_test(crate::symbols::KERNEL_MODULE_ID.0, DISK_TOKEN)
    }

    extern "C" fn disk_callback(cookie: u64, ev: u32, arg: u32) -> i32 {
        HELD.store(disks_held(), Ordering::Release);
        callback(cookie, ev, arg)
    }

    extern "C" fn no_request(_: u64, _: u64, _: u32, _: u64, _: u32) -> i32 {
        0
    }

    /// The disks of a device take no request from before SUSPEND until after
    /// RESUME, except for hibernation. A SUSPEND that fails gives them back.
    fn smoke_kabi_device_pm_holds_its_disks() -> TestResult {
        let owner = crate::symbols::KERNEL_MODULE_ID.0;
        let spec = crate::module_block::DiskSpec {
            lba_size: 512,
            capacity: 8,
            max_blocks: 8,
            flags: 0,
            request: no_request,
            cookie: 0,
        };
        if crate::module_block::register_unchecked(owner, DISK_TOKEN, b"mblkp0", spec) != 0 {
            return TestResult::Fail("could not register the test disk");
        }
        let e = ModuleDevicePm::new(owner, DISK_TOKEN, disk_callback, 0x5a);
        let prepare =
            |state| narf_scheduler::block_on_spin(e.prepare_suspend_target(state)).is_ok();
        let resume = || narf_scheduler::block_on_spin(e.resume_from_suspend()).is_ok();
        // The callback's answer to SUSPEND, whether the disk is held in it and
        // whether it is held after it.
        let cases = [
            (SystemSleepState::S0Idle, 0, true, true),
            (SystemSleepState::S3, 0, true, true),
            (SystemSleepState::S3, -5, true, false),
            (SystemSleepState::S4, 0, false, false),
        ];
        let mut failed = None;
        for (state, answer, during, after) in cases {
            reset(1, answer);
            let prepared = prepare(state);
            if prepared != (answer == 0)
                || HELD.load(Ordering::Acquire) != during
                || disks_held() != after
            {
                failed = Some("a suspend did not hold the disks as it should");
            }
            if prepared {
                reset(1, 0);
                if !resume() || HELD.load(Ordering::Acquire) != during || disks_held() {
                    failed = Some("a disk was released too early or not at all");
                }
            }
        }
        crate::module_block::retire_token(owner, DISK_TOKEN);
        match failed {
            Some(why) => TestResult::Fail(why),
            None => TestResult::Pass,
        }
    }
    kernel_test_in!("modules/kabi", smoke_kabi_device_pm_holds_its_disks);

    fn smoke_kabi_device_pm_export_refusals() -> TestResult {
        // SAFETY: invalid inputs; nothing is called or dereferenced.
        let null = unsafe { crate::kabi::narf_register_device_pm(0x7e57_0004, 0, 0) };
        // SAFETY: a valid callback address for a token with no context.
        let orphan =
            unsafe { crate::kabi::narf_register_device_pm(0x7e57_0004, callback as usize, 0) };
        if null != -22 {
            return TestResult::Fail("null callback not -EINVAL");
        }
        if orphan != -19 {
            return TestResult::Fail("device with no context not -ENODEV");
        }
        TestResult::Pass
    }
    kernel_test_in!("modules/kabi", smoke_kabi_device_pm_export_refusals);
}
