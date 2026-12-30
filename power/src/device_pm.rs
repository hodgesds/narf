// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Device power-management registry.
//!
//! Drivers register a `(name, suspend_fn, resume_fn)` triple at
//! probe time. The S3 phase machinery fans out:
//!
//! - **`suspend_all_devices`** — Linux `dpm_suspend_start` +
//!   `dpm_suspend_end`: every registered `suspend` in **reverse**
//!   registration order (`dpm_suspend`), then every `suspend_late`
//!   (`dpm_suspend_late`), then every `suspend_noirq`
//!   (`dpm_suspend_noirq`). Reverse so dependents (e.g. a USB hub driver)
//!   quiesce before the controller they depend on (xHCI). This matches
//!   Linux's device-tree teardown order.
//!
//! - **`resume_all_devices`** — `dpm_resume_start` + `dpm_resume_end`:
//!   every `resume_noirq` (`dpm_resume_noirq`), then every `resume_early`
//!   (`dpm_resume_early`), then every `resume` (`dpm_resume`), each in
//!   **forward** registration order. Controllers come up before the
//!   devices that hang off them. Then every `complete` (`dpm_complete`),
//!   in reverse order, for every registered device.
//!
//! The hibernation fan-outs have the same three phases (freeze /
//! freeze_late / freeze_noirq, thaw_noirq / thaw_early / thaw, poweroff /
//! poweroff_late / poweroff_noirq, restore_noirq / restore_early /
//! restore).
//!
//! As in Linux (`drivers/base/power/main.c`), `dpm_suspend` stops at the
//! first device whose `suspend` fails (`device_suspend` sets `async_error`,
//! which breaks the loop): the devices after it are never called, the late
//! and noirq passes do not run, and the failing device is the report's last
//! outcome (what `dpm_save_failed_dev` records). Only a device whose
//! callback ran and succeeded is suspended (`power.is_suspended`), and
//! `dpm_resume` resumes only those (`device_resume`), parents first: a
//! device whose suspend failed is never resumed, so its driver undoes its
//! own failed suspend, as its Linux driver does. Likewise a device's late /
//! noirq resume callback runs only if its late / noirq suspend callback ran
//! and succeeded (`is_late_suspended`, `is_noirq_suspended`); a failing late
//! / noirq phase stops at that device and resumes the devices it already did
//! (`dpm_suspend_late`'s `dpm_resume_early`, `dpm_suspend_noirq`'s
//! `dpm_resume_noirq`), as `PMSG_RECOVER` for a freeze (`resume_event`).
//! Every resume fan-out ends with the `complete` of every device the
//! transition prepared (`dpm_complete`). Before the suspend pass,
//! `dpm_prepare` runs each device's `prepare`, parents first: a device
//! that asks for direct-complete, is runtime-suspended and may not wake
//! the system is left runtime-suspended across a sleep transition —
//! its suspend, late, noirq and matching resume callbacks are skipped
//! and only its `complete` runs, as Linux's `power.direct_complete`
//! does. A device that does not direct-complete clears the flag on its
//! superiors, so a bridge never skips while a child suspends. A wakeup
//! pending before a device's `suspend` or
//! `suspend_late` stops the pass there too (`device_suspend`'s and
//! `device_suspend_late`'s `pm_wakeup_pending()`, `-EBUSY`), with no device at
//! fault ([`FanoutReport::wakeup_pending`]).
//!
//! A callback that fails is named on the console (`pm_dev_err`:
//! `nvme0: PM: failed to resume async: error -5`), as well as in the report
//! and in `suspend_stats`. The coordinators go on after a failed resume, so
//! that line is what tells which device did not come back.
//!
//! Each handler is a `fn() -> Result<(), DeviceSuspendError>`.
//! Handlers must not schedule or sleep on the scheduler.
//!
//! ## Asynchronous suspend and resume
//!
//! With `/sys/power/pm_async` at 1 (the default, `pm_async_enabled`),
//! the devices whose `power.async_suspend` is set run the suspend, late,
//! noirq and matching resume phases concurrently (`dpm_async_fn`), each
//! after the devices it depends on ([`dpm_async`]). The calling CPU
//! still runs every sync device, in list order. An async device's
//! callbacks may run on another online CPU, in a helper task. `complete`
//! stays in order. With `pm_async` at 0, or with no async device
//! registered, every pass runs in registration order as described above.
//!
//! A registration made from a [`narf_bus::driver_match::probe_all`] probe
//! belongs to the device being probed (`narf_bus::device_link::
//! probing_device`); [`device_pm_add_device`] names one explicitly. The
//! first registration of a device is that device's own. Its place in the
//! device tree is the PCI bridge above it, plus its device links. A later
//! registration of the same device is a child of the first, like the
//! class devices a Linux probe creates. In front of it, a PCI function has a
//! registration of the bus itself ([`crate::pci_bus_pm`]), whose child the
//! driver's is. `power.async_suspend` of a PCI
//! function starts set, as `pci_pm_init` sets it, unless a PCI fixup
//! clears it. `power/async` of the function changes it. A second
//! registration of a device, and one without a device, are sync unless
//! [`set_device_pm_async`] says otherwise; that also needs the named parent
//! of [`set_device_pm_parent`].

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::{TcbArc, TcbString, TcbVec};

/// Suspend / resume handler signature. Driver-supplied,
/// no-arg, no-state — handlers reach into their own per-device
/// statics for the work.
pub type PmFn = fn() -> Result<(), DeviceSuspendError>;

/// Trait variant of the per-device suspend/resume hooks. Drivers
/// whose suspend/resume needs to carry per-device state (saved
/// PCI config, MMIO snapshot, controller-specific shadow regs)
/// implement this and register via [`register_device_pm_ops`].
///
/// The trait mirrors Linux's `struct dev_pm_ops`: `.suspend` and `.resume`
/// for S3 and s2idle (`drivers/base/power/main.c::dpm_suspend_start`), and
/// hibernation's `.freeze`, `.thaw`, `.poweroff` and `.restore`. Those four
/// default as `SET_SYSTEM_SLEEP_PM_OPS` sets them: freeze and poweroff are
/// the suspend, thaw and restore the resume.
///
/// Object-safe: `TcbArc<dyn DevicePmOps>` is what the registry holds.
/// Handlers run on the boot CPU with interrupts gated — they MUST
/// NOT schedule, sleep on the scheduler, or call back into power.
pub trait DevicePmOps: Send + Sync {
    /// The protection domain of the driver's state, which the core enters
    /// around every callback ([`DomainId::FRAME`]: none). Asked once, when
    /// the callbacks are registered.
    fn domain(&self) -> DomainId {
        DomainId::FRAME
    }
    /// `.prepare` (`dpm_prepare`): run parents first, before any
    /// `suspend`. `Ok(true)` asks the core for direct-complete — leave
    /// this device runtime-suspended across the sleep transition,
    /// skipping its suspend and resume callbacks and running only
    /// `complete`, which then owns re-enabling runtime PM or requesting
    /// a runtime resume as Linux's `.complete` does. The core grants it
    /// only on a sleep transition (never freeze or hibernation), only
    /// while [`runtime_suspended`](Self::runtime_suspended) holds, and
    /// never for a device that [`may_wakeup`](Self::may_wakeup), whose
    /// wake configuration must not be left at its runtime setting. A
    /// failure stops the transition before any device suspends; the
    /// devices already prepared still get their `complete`.
    fn prepare(&self) -> Result<bool, DevicePmError> {
        Ok(false)
    }
    /// `pm_runtime_suspended(dev)`: the direct-complete gate the core
    /// checks itself, as `device_prepare` does.
    fn runtime_suspended(&self) -> bool {
        false
    }
    /// The callbacks bring the PCI bus layer with them, or the driver keeps
    /// the power of its function to itself: [`crate::pci_bus_pm`] adds none.
    fn handles_pci_power(&self) -> bool {
        false
    }
    /// `device_may_wakeup(dev)`: a wakeup-enabled device never
    /// direct-completes, so its system-sleep wake configuration is
    /// always programmed by its suspend callbacks.
    fn may_wakeup(&self) -> bool {
        false
    }
    /// Quiesce the device. Called in reverse-registration order
    /// during S3 entry. A failure stops the pass at this device
    /// (`dpm_suspend`) and the device is not resumed afterwards, so a
    /// failing suspend leaves its device as its Linux driver does.
    fn suspend(&self) -> Result<(), DevicePmError>;
    /// Re-arm the device. Called in forward-registration order
    /// from the wake continuation, for a device whose suspend
    /// succeeded (`device_resume`'s `power.is_suspended`).
    fn resume(&self) -> Result<(), DevicePmError>;
    /// `PMSG_FREEZE`: quiesce before the hibernation snapshot. Reverse order.
    fn freeze(&self) -> Result<(), DevicePmError> {
        self.suspend()
    }
    /// `PMSG_THAW`: after the snapshot, so the image can be written, or
    /// after a failed one ([`hibernate_is_recovering`]). Forward order.
    fn thaw(&self) -> Result<(), DevicePmError> {
        self.resume()
    }
    /// `PMSG_HIBERNATE`: before the platform's S4 entry. Reverse order.
    fn poweroff(&self) -> Result<(), DevicePmError> {
        self.suspend()
    }
    /// `PMSG_RESTORE`: in the restored image. Forward order.
    fn restore(&self) -> Result<(), DevicePmError> {
        self.resume()
    }
    /// `.suspend_late` (`dpm_suspend_late`): after every device's
    /// `suspend`, reverse order.
    fn suspend_late(&self) -> Result<(), DevicePmError> {
        Ok(())
    }
    /// `.suspend_noirq` (`dpm_suspend_noirq`): after every device's
    /// `suspend_late`, reverse order.
    fn suspend_noirq(&self) -> Result<(), DevicePmError> {
        Ok(())
    }
    /// `.resume_noirq` (`dpm_resume_noirq`): before any `resume_early`,
    /// forward order.
    fn resume_noirq(&self) -> Result<(), DevicePmError> {
        Ok(())
    }
    /// `.resume_early` (`dpm_resume_early`): before any `resume`.
    fn resume_early(&self) -> Result<(), DevicePmError> {
        Ok(())
    }
    /// `.freeze_late`; `SET_LATE_SYSTEM_SLEEP_PM_OPS` sets it to
    /// `suspend_late`, as the defaults below follow.
    fn freeze_late(&self) -> Result<(), DevicePmError> {
        self.suspend_late()
    }
    /// `.freeze_noirq` (`SET_NOIRQ_SYSTEM_SLEEP_PM_OPS`: `suspend_noirq`).
    fn freeze_noirq(&self) -> Result<(), DevicePmError> {
        self.suspend_noirq()
    }
    /// `.thaw_noirq` (`resume_noirq`).
    fn thaw_noirq(&self) -> Result<(), DevicePmError> {
        self.resume_noirq()
    }
    /// `.thaw_early` (`resume_early`).
    fn thaw_early(&self) -> Result<(), DevicePmError> {
        self.resume_early()
    }
    /// `.poweroff_late` (`suspend_late`).
    fn poweroff_late(&self) -> Result<(), DevicePmError> {
        self.suspend_late()
    }
    /// `.poweroff_noirq` (`suspend_noirq`).
    fn poweroff_noirq(&self) -> Result<(), DevicePmError> {
        self.suspend_noirq()
    }
    /// `.restore_noirq` (`resume_noirq`).
    fn restore_noirq(&self) -> Result<(), DevicePmError> {
        self.resume_noirq()
    }
    /// `.restore_early` (`resume_early`).
    fn restore_early(&self) -> Result<(), DevicePmError> {
        self.resume_early()
    }
    /// `.complete` (`dpm_complete` -> `device_complete`): the end of every
    /// transition, after its resume pass, for every device the
    /// transition prepared — direct-complete devices included, devices
    /// after a failing `prepare` excluded — in reverse registration
    /// order. It cannot fail.
    fn complete(&self) {}
}
/// The hibernation callbacks of a function-pointer registration
/// ([`register_device_pm_hibernation`]); without them, a
/// [`register_device_pm`] entry's freeze and poweroff run its suspend and
/// its thaw and restore run its resume.
#[derive(Clone, Copy, Debug)]
pub struct HibernationFns {
    pub freeze: PmFn,
    pub thaw: PmFn,
    pub poweroff: PmFn,
    pub restore: PmFn,
}
/// Which `dev_pm_ops` callback a fan-out runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Suspend,
    Resume,
    Freeze,
    Thaw,
    Poweroff,
    Restore,
    SuspendLate,
    SuspendNoirq,
    ResumeNoirq,
    ResumeEarly,
    FreezeLate,
    FreezeNoirq,
    ThawNoirq,
    ThawEarly,
    PoweroffLate,
    PoweroffNoirq,
    RestoreNoirq,
    RestoreEarly,
}

impl Phase {
    /// The callback's Linux name, for `pm_print_times` /
    /// `pm_debug_messages` lines.
    fn label(self) -> &'static str {
        match self {
            Phase::Suspend => "suspend",
            Phase::Resume => "resume",
            Phase::Freeze => "freeze",
            Phase::Thaw => "thaw",
            Phase::Poweroff => "poweroff",
            Phase::Restore => "restore",
            Phase::SuspendLate => "suspend_late",
            Phase::SuspendNoirq => "suspend_noirq",
            Phase::ResumeNoirq => "resume_noirq",
            Phase::ResumeEarly => "resume_early",
            Phase::FreezeLate => "freeze_late",
            Phase::FreezeNoirq => "freeze_noirq",
            Phase::ThawNoirq => "thaw_noirq",
            Phase::ThawEarly => "thaw_early",
            Phase::PoweroffLate => "poweroff_late",
            Phase::PoweroffNoirq => "poweroff_noirq",
            Phase::RestoreNoirq => "restore_noirq",
            Phase::RestoreEarly => "restore_early",
        }
    }

    /// `pm_verb(state.event)` and the phase, as `pm_dev_err` names them.
    fn verb(self) -> (&'static str, &'static str) {
        match self {
            Phase::Suspend => ("suspend", ""),
            Phase::SuspendLate => ("suspend", " late"),
            Phase::SuspendNoirq => ("suspend", " noirq"),
            Phase::Resume => ("resume", ""),
            Phase::ResumeEarly => ("resume", " early"),
            Phase::ResumeNoirq => ("resume", " noirq"),
            Phase::Freeze => ("freeze", ""),
            Phase::FreezeLate => ("freeze", " late"),
            Phase::FreezeNoirq => ("freeze", " noirq"),
            Phase::Thaw => ("thaw", ""),
            Phase::ThawEarly => ("thaw", " early"),
            Phase::ThawNoirq => ("thaw", " noirq"),
            Phase::Poweroff => ("hibernate", ""),
            Phase::PoweroffLate => ("hibernate", " late"),
            Phase::PoweroffNoirq => ("hibernate", " noirq"),
            Phase::Restore => ("restore", ""),
            Phase::RestoreEarly => ("restore", " early"),
            Phase::RestoreNoirq => ("restore", " noirq"),
        }
    }
}

/// `pm_dev_err`: name a device whose callback failed, and the errno. `name`
/// takes the place of `dev_err`'s device prefix. `KERN_ERR`.
pub(crate) fn pm_dev_err(name: &str, verb: &str, info: &str, error: DeviceSuspendError) {
    narf_console::write_str_level(
        3,
        &alloc::format!(
            "{name}: PM: failed to {verb}{info}: error {}\n",
            error.errno()
        ),
    );
}

/// [`pm_dev_err`] for `phase`'s callback of `entry`.
fn callback_failed(entry: &DevicePmEntry, phase: Phase, is_async: bool, error: DeviceSuspendError) {
    let (verb, info) = phase.verb();
    let info = alloc::format!("{}{info}", if is_async { " async" } else { "" });
    pm_dev_err(&entry.name, verb, &info, error);
}

/// The tasks that run a device transition now. A list, since the helpers of
/// an async phase run callbacks beside the coordinator.
static TRANSITION_TASKS: IrqSafeSpinLock<TcbVec<narf_scheduler::TaskId>> =
    IrqSafeSpinLock::new(TcbVec::new());

/// Marks the current task as one that runs a device transition, until it is
/// dropped: the coordinator from the first suspend callback to the last
/// resume one, and whoever runs a callback while it runs. The devices resume
/// only when these tasks go on, so none of them may wait for a request to a
/// suspended device ([`in_transition`]).
#[derive(Debug)]
#[must_use = "the task counts only while this lives"]
pub struct TransitionTask(narf_scheduler::TaskId);

/// The task that asks. A stackful task can be moved between the lookup of its
/// CPU and the read of that CPU's current task, and would take another task's
/// id for its own.
fn this_task() -> narf_scheduler::TaskId {
    let _stay = narf_scheduler::stackful::preempt_disable();
    narf_scheduler::current_task_id()
}

impl TransitionTask {
    pub fn enter() -> Self {
        let task = this_task();
        TRANSITION_TASKS.lock().push(task);
        Self(task)
    }
}

impl Drop for TransitionTask {
    fn drop(&mut self) {
        let mut tasks = TRANSITION_TASKS.lock();
        if let Some(at) = tasks.iter().rposition(|task| *task == self.0) {
            tasks.remove(at);
        }
    }
}

/// Whether the current task runs a device transition ([`TransitionTask`]). A
/// driver that holds requests back while its device is suspended fails such
/// a task's request instead.
pub fn in_transition() -> bool {
    let task = this_task();
    TRANSITION_TASKS.lock().contains(&task)
}

/// The three phases of one transition (`pm_message_t`): the suspend side
/// (normal, late, noirq) and the resume side (noirq, early, normal).
#[derive(Clone, Copy, Debug)]
struct Transition {
    suspend: [Phase; 3],
    resume: [Phase; 3],
}

/// `PMSG_SUSPEND` / `PMSG_RESUME`.
const SLEEP: Transition = Transition {
    suspend: [Phase::Suspend, Phase::SuspendLate, Phase::SuspendNoirq],
    resume: [Phase::ResumeNoirq, Phase::ResumeEarly, Phase::Resume],
};
/// `PMSG_FREEZE` / `PMSG_THAW` (`PMSG_RECOVER`).
const FREEZE: Transition = Transition {
    suspend: [Phase::Freeze, Phase::FreezeLate, Phase::FreezeNoirq],
    resume: [Phase::ThawNoirq, Phase::ThawEarly, Phase::Thaw],
};
/// `PMSG_HIBERNATE` / `PMSG_RESTORE`.
const HIBERNATE: Transition = Transition {
    suspend: [Phase::Poweroff, Phase::PoweroffLate, Phase::PoweroffNoirq],
    resume: [Phase::RestoreNoirq, Phase::RestoreEarly, Phase::Restore],
};

/// `dev->power.is_late_suspended` / `is_noirq_suspended` /
/// `is_suspended`.
const LATE: u8 = 1 << 0;
const NOIRQ: u8 = 1 << 1;
const SUSPENDED: u8 = 1 << 2;
/// `dpm_prepared_list` membership: `prepare` ran and succeeded.
const PREPARED: u8 = 1 << 3;
/// `power.direct_complete`: left runtime-suspended across the sleep.
const DIRECT: u8 = 1 << 4;

/// Error variants returned from a `DevicePmOps` callback. Alias
/// of [`DeviceSuspendError`] kept distinct so trait impls don't
/// have to import the suspend-fan-out type when only registering
/// device PM. They're identical at the wire level.
pub type DevicePmError = DeviceSuspendError;

/// Where a registration sits in the device tree.
#[derive(Clone, Debug, Default)]
struct Topology {
    /// The bus devices the callbacks act for.
    devices: TcbVec<narf_bus::BusAddr>,
    /// A registration named as this one's parent.
    parent: Option<TcbString>,
    /// [`set_device_pm_async`] for a registration without a bus device.
    async_opt_in: bool,
    /// The bus's own registration of a function ([`set_bus_entries`]).
    bus: bool,
}

/// One driver's suspend/resume handlers. Either the fn-pointer
/// pair OR the trait object is populated; the fan-out picks
/// whichever is present (trait wins if both are set — should
/// never happen in practice because `register_device_pm` and
/// `register_device_pm_ops` are dispatched on `name`).
#[derive(Clone)]
pub struct DevicePmEntry {
    pub name: String,
    pub suspend: PmFn,
    pub resume: PmFn,
    /// Trait-object form. When present, takes precedence over
    /// the fn-pointer fields above.
    pub ops: Option<TcbArc<dyn DevicePmOps>>,
    /// The fn-pointer form's hibernation callbacks, if it has its own.
    pub hibernation: Option<HibernationFns>,
    /// Entered around every callback: [`DevicePmOps::domain`], or what
    /// [`register_device_pm_in_domain`] was given.
    domain: DomainId,
    /// `dev->power.is_suspended` / `is_late_suspended` /
    /// `is_noirq_suspended`, shared by every snapshot of this
    /// registration.
    phases: Arc<core::sync::atomic::AtomicU8>,
    /// Its devices, named parent and async setting; kept when the name
    /// registers again.
    topo: Topology,
}
impl DevicePmEntry {
    /// A registration, whose name and flags are shared memory whichever
    /// domain registers: the fan-out, sysfs and another registration read
    /// them.
    fn new(name: &str, domain: DomainId, suspend: PmFn, resume: PmFn) -> Self {
        narf_lib::sync::with_shared_alloc(|| Self {
            name: String::from(name),
            suspend,
            resume,
            ops: None,
            hibernation: None,
            domain,
            phases: Default::default(),
            topo: Topology::default(),
        })
    }
    /// One callback, timed when `pm_print_times` is on
    /// (`dpm_show_time`) and announced when `pm_debug_messages` is.
    fn run(&self, phase: Phase) -> Result<(), DeviceSuspendError> {
        if crate::pm_debug::debug_messages() {
            narf_console::write_str(&alloc::format!("PM: {} {} ...\n", phase.label(), self.name));
        }
        crate::pm_trace::device_begin(&self.name, phase.label());
        let _transition = TransitionTask::enter();
        let start = narf_time::wall::monotonic_ns();
        let result = self.run_inner(phase);
        crate::pm_trace::device_done(phase.label(), result.map_or_else(|e| e.errno(), |()| 0));
        crate::pm_debug::show_device_time(
            &self.name,
            phase.label(),
            narf_time::wall::monotonic_ns().saturating_sub(start),
        );
        result
    }

    fn run_inner(&self, phase: Phase) -> Result<(), DeviceSuspendError> {
        let _scope = crate::callback::scope(self.domain);
        if let Some(ops) = self.ops.as_ref() {
            return match phase {
                Phase::Suspend => ops.suspend(),
                Phase::Resume => ops.resume(),
                Phase::Freeze => ops.freeze(),
                Phase::Thaw => ops.thaw(),
                Phase::Poweroff => ops.poweroff(),
                Phase::Restore => ops.restore(),
                Phase::SuspendLate => ops.suspend_late(),
                Phase::SuspendNoirq => ops.suspend_noirq(),
                Phase::ResumeNoirq => ops.resume_noirq(),
                Phase::ResumeEarly => ops.resume_early(),
                Phase::FreezeLate => ops.freeze_late(),
                Phase::FreezeNoirq => ops.freeze_noirq(),
                Phase::ThawNoirq => ops.thaw_noirq(),
                Phase::ThawEarly => ops.thaw_early(),
                Phase::PoweroffLate => ops.poweroff_late(),
                Phase::PoweroffNoirq => ops.poweroff_noirq(),
                Phase::RestoreNoirq => ops.restore_noirq(),
                Phase::RestoreEarly => ops.restore_early(),
            };
        }
        let h = self.hibernation;
        match phase {
            Phase::Suspend => (self.suspend)(),
            Phase::Resume => (self.resume)(),
            Phase::Freeze => h.map_or(self.suspend, |h| h.freeze)(),
            Phase::Thaw => h.map_or(self.resume, |h| h.thaw)(),
            Phase::Poweroff => h.map_or(self.suspend, |h| h.poweroff)(),
            Phase::Restore => h.map_or(self.resume, |h| h.restore)(),
            // A fn-pointer registration has no late / noirq callbacks.
            _ => Ok(()),
        }
    }
    /// `device_complete`: a fn-pointer registration has no `.complete`.
    fn complete(&self) {
        let _scope = crate::callback::scope(self.domain);
        if let Some(ops) = self.ops.as_ref() {
            ops.complete();
        }
    }
    /// `device_prepare`: a fn-pointer registration has no `.prepare`
    /// and never direct-completes.
    fn prepare(&self) -> Result<bool, DeviceSuspendError> {
        let _scope = crate::callback::scope(self.domain);
        match self.ops.as_ref() {
            Some(ops) => ops.prepare(),
            None => Ok(false),
        }
    }
    fn runtime_suspended(&self) -> bool {
        let _scope = crate::callback::scope(self.domain);
        self.ops.as_ref().is_some_and(|ops| ops.runtime_suspended())
    }
    fn may_wakeup(&self) -> bool {
        let _scope = crate::callback::scope(self.domain);
        self.ops.as_ref().is_some_and(|ops| ops.may_wakeup())
    }
    fn flags(&self) -> u8 {
        self.phases.load(core::sync::atomic::Ordering::Acquire)
    }
    fn set(&self, bit: u8, on: bool) {
        if on {
            self.phases
                .fetch_or(bit, core::sync::atomic::Ordering::AcqRel);
        } else {
            self.phases
                .fetch_and(!bit, core::sync::atomic::Ordering::AcqRel);
        }
    }
}

impl fmt::Debug for DevicePmEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DevicePmEntry")
            .field("name", &self.name)
            .field("has_ops", &self.ops.is_some())
            .finish_non_exhaustive()
    }
}

/// What can go wrong inside a per-device suspend/resume callback.
/// The first one a suspend pass meets stops that pass (`dpm_suspend`);
/// a resume pass reports them and goes on (`dpm_resume`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DeviceSuspendError {
    /// Handler returned an error specific to its driver, e.g. `xhci`
    /// (HCHalted did not follow the Run/Stop clear: Linux
    /// `xhci_suspend`'s `-ETIMEDOUT`).
    DriverError,
    /// Device is in a state that doesn't allow suspending right now
    /// (active uninterruptible transfer, firmware mid-load, etc.).
    /// The system suspend orchestrator must abort and resume devices when
    /// any callback returns Busy (for example an active DMUB transaction).
    Busy,
    /// Driver cannot quiesce for system suspend. The orchestrator must abort
    /// rather than powering down an active device.
    NotImplemented,
}

impl DeviceSuspendError {
    /// The (negative) errno a driver's callback returns for it in Linux.
    pub fn errno(self) -> i32 {
        match self {
            // -EIO
            DeviceSuspendError::DriverError => -5,
            // -EBUSY
            DeviceSuspendError::Busy => -16,
            // -EOPNOTSUPP
            DeviceSuspendError::NotImplemented => -95,
        }
    }
}

static REGISTRY: IrqSafeSpinLock<TcbVec<DevicePmEntry>> = IrqSafeSpinLock::new(TcbVec::new());

/// Register a driver's suspend/resume callbacks. Idempotent on
/// `name` — re-registering replaces the prior entry so a driver
/// can re-probe itself without doubling its registry footprint.
/// Registration order matters: earlier = closer-to-bus-root.
/// Suspend runs in reverse; resume in forward order.
pub fn register_device_pm(name: &str, suspend: PmFn, resume: PmFn) {
    register_device_pm_in_domain(name, DomainId::FRAME, suspend, resume);
}
/// [`register_device_pm`] for a driver whose state is the memory of `domain`:
/// both callbacks run there.
pub fn register_device_pm_in_domain(name: &str, domain: DomainId, suspend: PmFn, resume: PmFn) {
    register_entry(DevicePmEntry::new(name, domain, suspend, resume));
}
/// [`register_device_pm_in_domain`] with the driver's own hibernation
/// callbacks (a driver whose thaw must not resume, as amdgpu's does not).
pub fn register_device_pm_hibernation(
    name: &str,
    domain: DomainId,
    suspend: PmFn,
    resume: PmFn,
    hibernation: HibernationFns,
) {
    let mut entry = DevicePmEntry::new(name, domain, suspend, resume);
    entry.hibernation = Some(hibernation);
    register_entry(entry);
}
/// Add or replace `entry`. A replaced registration keeps its topology; a
/// registration made in a probe also acts for the probed device.
fn register_entry(mut entry: DevicePmEntry) {
    let probing = narf_bus::device_link::probing_device();
    let mut g = REGISTRY.lock();
    let slot = g.iter().position(|e| e.name == entry.name);
    if let Some(i) = slot {
        entry.topo = core::mem::take(&mut g[i].topo);
    }
    if let Some(addr) = probing {
        if !entry.topo.devices.contains(&addr) {
            entry.topo.devices.push(addr);
        }
    }
    match slot {
        Some(i) => g[i] = entry,
        None => g.push(entry),
    }
}

/// Register a driver via the [`DevicePmOps`] trait object. Used
/// when the driver needs to carry per-device state across
/// suspend/resume (e.g. a saved PCI config snapshot, an MMIO
/// shadow, a controller queue depth). Idempotent on `name`.
///
/// The trait object is stored as `TcbArc<dyn DevicePmOps>`; the
/// fan-out clones a fresh `Arc` before invoking the callback so
/// the registry lock isn't held across the device call.
///
/// The fan-out clones and drops `ops` under its own rights, so a driver that
/// registers from its own domain builds it with
/// `narf_lib::sync::shared_arc`.
pub fn register_device_pm_ops(name: &str, ops: TcbArc<dyn DevicePmOps>) {
    narf_memory::debug_assert_shared(&*ops);
    // Stub fn-pointers that should never be called — the trait
    // takes precedence in the fan-out.
    fn unreachable_suspend() -> Result<(), DeviceSuspendError> {
        Err(DeviceSuspendError::DriverError)
    }
    fn unreachable_resume() -> Result<(), DeviceSuspendError> {
        Err(DeviceSuspendError::DriverError)
    }
    let mut entry = DevicePmEntry::new(name, ops.domain(), unreachable_suspend, unreachable_resume);
    entry.ops = Some(ops);
    register_entry(entry);
}

/// Replace the bus's own registrations, one for each function: its name, its
/// address and its callbacks, ports before what is below them. They go in front
/// of all others, so that a driver, whose registration is a child of its
/// function's, suspends before it and resumes after it.
pub(crate) fn set_bus_entries(entries: Vec<(String, narf_bus::BusAddr, TcbArc<dyn DevicePmOps>)>) {
    fn unreachable() -> Result<(), DeviceSuspendError> {
        Err(DeviceSuspendError::DriverError)
    }
    let mut all: TcbVec<DevicePmEntry> = entries
        .into_iter()
        .map(|(name, addr, ops)| DevicePmEntry {
            name,
            suspend: unreachable,
            resume: unreachable,
            domain: ops.domain(),
            ops: Some(ops),
            hibernation: None,
            phases: Default::default(),
            topo: Topology {
                devices: [addr].into(),
                bus: true,
                ..Topology::default()
            },
        })
        .collect();
    let mut old = TcbVec::new();
    let mut registry = REGISTRY.lock();
    for entry in core::mem::take(&mut *registry) {
        if entry.topo.bus {
            old.push(entry);
        } else {
            all.push(entry);
        }
    }
    *registry = all;
    drop(registry);
    // Their callbacks may hold the last reference to a function.
    drop(old);
}

/// Whether each registration of a driver for the bus device `addr` handles the
/// power of its PCI function itself.
pub(crate) fn owners(addr: narf_bus::BusAddr) -> Vec<bool> {
    REGISTRY
        .lock()
        .iter()
        .filter(|e| !e.topo.bus && e.topo.devices.contains(&addr))
        .map(|e| e.ops.as_ref().is_some_and(|ops| ops.handles_pci_power()))
        .collect()
}

/// Apply `f` to the registration `name`; `false` when there is none.
fn with_topology(name: &str, f: impl FnOnce(&mut Topology)) -> bool {
    match REGISTRY.lock().iter_mut().find(|e| e.name == name) {
        Some(entry) => {
            f(&mut entry.topo);
            true
        }
        None => false,
    }
}

/// Make registration `name` act for the bus device `addr` too, for a
/// driver that registers outside its probe. `false` without such a
/// registration.
pub fn device_pm_add_device(name: &str, addr: narf_bus::BusAddr) -> bool {
    with_topology(name, |t| {
        if !t.devices.contains(&addr) {
            t.devices.push(addr);
        }
    })
}

/// Name registration `parent` as the parent of registration `name`
/// (`dev->parent`): `name` suspends before it and resumes after it. For a
/// registration whose device is not a bus device NARF enumerates, such as a
/// USB function whose parent is its host controller's registration.
pub fn set_device_pm_parent(name: &str, parent: &str) -> bool {
    let parent = TcbString::copy_from_str(parent);
    with_topology(name, |t| t.parent = Some(parent))
}

/// `device_enable_async_suspend` / `device_disable_async_suspend` for a
/// registration without a bus device. It takes effect only with a parent
/// from [`set_device_pm_parent`], since an async device needs a known place.
pub fn set_device_pm_async(name: &str, enable: bool) -> bool {
    with_topology(name, |t| t.async_opt_in = enable)
}

/// `power.async_suspend` changes made through `power/async`.
static ASYNC_SUSPEND: IrqSafeSpinLock<TcbVec<(narf_bus::BusAddr, bool)>> =
    IrqSafeSpinLock::new(TcbVec::new());

/// `device_async_suspend_enabled(dev)` for a bus device: what
/// `power/async` last set, else the bus default. PCI functions start async
/// (`pci_pm_init` calls `device_enable_async_suspend`) unless a fixup
/// cleared it (`quirk_jmicron_async_suspend`); other devices do not.
pub fn device_async_suspend_enabled(addr: narf_bus::BusAddr) -> bool {
    if let Some(&(_, on)) = ASYNC_SUSPEND.lock().iter().find(|(a, _)| *a == addr) {
        return on;
    }
    matches!(addr, narf_bus::BusAddr::Pcie(_))
        && !narf_bus::device_link::async_suspend_quirked(addr)
}

/// `device_enable_async_suspend` (`enable`) or
/// `device_disable_async_suspend` for a bus device.
pub fn device_set_async_suspend(addr: narf_bus::BusAddr, enable: bool) {
    let mut table = ASYNC_SUSPEND.lock();
    table.retain(|(a, _)| *a != addr);
    table.push((addr, enable));
}

#[doc(hidden)]
pub fn __forget_async_suspend_for_test(addr: narf_bus::BusAddr) {
    ASYNC_SUSPEND.lock().retain(|(a, _)| *a != addr);
}

/// Snapshot of the registry — primarily for diagnostics / the
/// boot log.
pub fn registered_devices() -> Vec<DevicePmEntry> {
    REGISTRY.lock().iter().cloned().collect()
}

/// Withdraw a detached device; release the driver's Arc outside the registry lock.
pub fn unregister_device_pm(name: &str) -> bool {
    let removed = {
        let mut registry = REGISTRY.lock();
        registry
            .iter()
            .position(|e| e.name == name)
            .map(|i| registry.remove(i))
    };
    removed.is_some()
}

/// Number of registered devices.
pub fn device_count() -> usize {
    REGISTRY.lock().len()
}

/// One device's outcome from a fan-out pass. Aggregated into
/// [`FanoutReport`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceFanoutOutcome {
    pub name: String,
    pub result: Result<(), DeviceSuspendError>,
}

/// Result of a suspend or resume fan-out — per-device outcomes
/// plus a count of failures so the caller can decide whether to
/// abort the surrounding phase machinery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FanoutReport {
    pub outcomes: Vec<DeviceFanoutOutcome>,
    pub failure_count: usize,
    /// A wakeup event ended the suspend (`-EBUSY`).
    pub wakeup_pending: bool,
}

impl FanoutReport {
    pub fn ok(&self) -> bool {
        self.failure_count == 0 && !self.wakeup_pending
    }
}

/// `dpm_suspend_start(PMSG_SUSPEND)` + `dpm_suspend_end(PMSG_SUSPEND)`:
/// every `suspend` in **reverse** registration order, then every
/// `suspend_late`, then every `suspend_noirq`. A failing `suspend` stops
/// the pass at that device and skips the late and noirq passes, as
/// Linux's `dpm_suspend_start` error does; the caller's
/// [`resume_all_devices`] (`dpm_resume_end`) then resumes the devices
/// that did suspend.
pub fn suspend_all_devices() -> FanoutReport {
    suspend_transition(SLEEP, true)
}
/// `dpm_suspend_start(PMSG_SUSPEND)` alone: every `suspend`, and no late or
/// noirq phase. `pm_test` `devices` ends there, before the platform has any part
/// in the sleep. [`resume_all_devices`] resumes the devices.
pub(crate) fn suspend_devices_start() -> FanoutReport {
    suspend_transition(SLEEP, false)
}
/// `dpm_suspend(PMSG_FREEZE)` + `dpm_suspend_end(PMSG_FREEZE)` before the
/// hibernation snapshot, in reverse registration order.
pub fn freeze_all_devices() -> FanoutReport {
    suspend_transition(FREEZE, true)
}
/// `dpm_resume_start(PMSG_THAW)` + `dpm_resume(PMSG_THAW)` +
/// `dpm_complete(PMSG_THAW)` after the snapshot, or after a failed image
/// with [`set_hibernate_recovering`] set, in forward order.
pub fn thaw_all_devices() -> FanoutReport {
    resume_transition(FREEZE)
}
/// `dpm_suspend_start(PMSG_HIBERNATE)` + `dpm_suspend_end` before the
/// platform's S4 entry, in reverse order.
pub fn poweroff_all_devices() -> FanoutReport {
    suspend_transition(HIBERNATE, true)
}
/// `dpm_resume_start(PMSG_RESTORE)` + `dpm_resume_end(PMSG_RESTORE)` in the
/// restored image, in forward order.
pub fn restore_all_devices() -> FanoutReport {
    resume_transition(HIBERNATE)
}

/// The platform's part of a sleep transition, between the devices' late and
/// noirq phases (`suspend_enter`).
#[derive(Clone, Copy, Debug)]
pub(crate) struct PlatformNoirq {
    /// `platform_suspend_prepare_late`, then `suspend_device_irqs`.
    pub prepare: fn(),
    /// `resume_device_irqs`, then `platform_resume_early`.
    pub restore: fn(),
}

/// The one of the transition in progress, and whether it was prepared.
static PLATFORM_NOIRQ: IrqSafeSpinLock<(Option<PlatformNoirq>, bool)> =
    IrqSafeSpinLock::new((None, false));

/// Set the platform's part for the sleep transition that begins, or none for
/// the next ones. The passes run it at its place and undo it exactly when they
/// got that far.
pub(crate) fn set_platform_noirq(platform: Option<PlatformNoirq>) {
    *PLATFORM_NOIRQ.lock() = (platform, false);
}

fn platform_prepare_noirq() {
    let prepare = {
        let mut platform = PLATFORM_NOIRQ.lock();
        platform.1 = true;
        platform.0.map(|p| p.prepare)
    };
    if let Some(prepare) = prepare {
        prepare();
    }
}

fn platform_restore_noirq() {
    let restore = {
        let mut platform = PLATFORM_NOIRQ.lock();
        core::mem::take(&mut platform.1)
            .then_some(platform.0.map(|p| p.restore))
            .flatten()
    };
    if let Some(restore) = restore {
        restore();
    }
}

/// Record `result` for `entry`: the first error of any phase is the
/// device's outcome.
fn note(report: &mut FanoutReport, entry: &DevicePmEntry, result: Result<(), DeviceSuspendError>) {
    if let Some(o) = report.outcomes.iter_mut().find(|o| o.name == entry.name) {
        if o.result.is_ok() && result.is_err() {
            o.result = result;
            report.failure_count += 1;
        }
        return;
    }
    if result.is_err() {
        report.failure_count += 1;
    }
    report.outcomes.push(DeviceFanoutOutcome {
        name: entry.name.clone(),
        result,
    });
}

/// `dpm_resume_noirq` / `dpm_resume_early` / `dpm_resume` for the devices
/// whose matching suspend phase completed: forward order, flag cleared
/// before the callback (`device_resume`), errors reported but not stopping
/// the pass.
fn resume_flagged(snap: &[DevicePmEntry], phase: Phase, bit: u8, report: &mut FanoutReport) {
    let mut failed = false;
    for entry in snap.iter().filter(|e| e.flags() & bit != 0) {
        entry.set(bit, false);
        let result = entry.run(phase);
        note(report, entry, result);
        if let Err(error) = result {
            crate::suspend_stats::dpm_save_failed_dev(&entry.name);
            callback_failed(entry, phase, false, error);
            failed = true;
        }
    }
    if failed {
        crate::suspend_stats::dpm_save_failed_step(stat_step(bit, false));
    }
}

/// The `suspend_stats` step of the fan-out phase whose flag is `bit`.
fn stat_step(bit: u8, suspend: bool) -> crate::suspend_stats::SuspendStep {
    use crate::suspend_stats::SuspendStep;
    match (bit, suspend) {
        (NOIRQ, true) => SuspendStep::SuspendNoirq,
        (LATE, true) => SuspendStep::SuspendLate,
        (_, true) => SuspendStep::Suspend,
        (NOIRQ, false) => SuspendStep::ResumeNoirq,
        (LATE, false) => SuspendStep::ResumeEarly,
        (_, false) => SuspendStep::Resume,
    }
}

/// `dpm_suspend_late` / `dpm_suspend_noirq`: reverse order over the devices
/// that `eligible` admits, stopping at the first failure. `true` when every
/// device succeeded.
fn suspend_phase(
    snap: &[DevicePmEntry],
    phase: Phase,
    bit: u8,
    eligible: u8,
    report: &mut FanoutReport,
) -> bool {
    for entry in snap.iter().rev() {
        if eligible != 0 && entry.flags() & eligible == 0 {
            continue;
        }
        if bit == LATE && wakeup_pending(report, bit) {
            return false;
        }
        let result = entry.run(phase);
        if let Err(error) = result {
            note(report, entry, result);
            crate::suspend_stats::dpm_save_failed_dev(&entry.name);
            crate::suspend_stats::dpm_save_failed_step(stat_step(bit, true));
            callback_failed(entry, phase, false, error);
            return false;
        }
        entry.set(bit, true);
    }
    true
}

/// `device_suspend`'s `pm_wakeup_pending()` check before the device's callback,
/// in the phase whose flag is `bit`.
fn wakeup_pending(report: &mut FanoutReport, bit: u8) -> bool {
    if !narf_bus::wakeup_count::pm_wakeup_pending() {
        return false;
    }
    report.wakeup_pending = true;
    crate::suspend_stats::dpm_save_failed_step(stat_step(bit, true));
    true
}

/// `dpm_prepare`: every device's `prepare`, parents and suppliers
/// first (the `dpm_list` order [`dpm_async::build`] computes), stopping
/// at the first failure — the devices after it are not prepared and get
/// no `complete`. A successful prepare marks the device prepared; the
/// direct-complete request is granted only on a sleep transition for a
/// runtime-suspended device that may not wake the system, and a device
/// that does not direct-complete clears the flag on its superiors
/// (`dpm_clear_superiors_direct_complete`), so a bridge never skips
/// while a child suspends. `false` when a prepare failed.
fn prepare_transition(snap: &[DevicePmEntry], t: Transition, report: &mut FanoutReport) -> bool {
    let graph = dpm_async::build(snap);
    let sleep = t.suspend[0] == Phase::Suspend;
    for (i, entry) in graph.entries.iter().enumerate() {
        match entry.prepare() {
            Ok(requested) => {
                entry.set(PREPARED, true);
                let direct = sleep && requested && entry.runtime_suspended() && !entry.may_wakeup();
                entry.set(DIRECT, direct);
                if !direct {
                    for &j in &graph.superiors[i] {
                        graph.entries[j].set(DIRECT, false);
                    }
                }
            }
            Err(result) => {
                note(report, entry, Err(result));
                crate::suspend_stats::dpm_save_failed_dev(&entry.name);
                narf_console::write_str(&alloc::format!(
                    "{}: PM: not prepared for power transition: code {}\n",
                    entry.name,
                    result.errno()
                ));
                return false;
            }
        }
    }
    true
}

/// `dpm_complete`: the `complete` of every prepared device, children
/// first, clearing the prepared and direct-complete flags so a second
/// resume pass completes nothing.
fn complete_prepared(snap: &[DevicePmEntry]) {
    for entry in snap.iter().rev() {
        if entry.flags() & PREPARED != 0 {
            entry.complete();
            entry.set(PREPARED | DIRECT, false);
        }
    }
}

/// `is_async`: the trace knows one device at a time.
fn async_allowed() -> bool {
    crate::pm_sync::pm_async_enabled() != 0 && !crate::pm_trace::enabled()
}

/// The suspend side of `t`: `dpm_suspend_start`, and with `end` also
/// `dpm_suspend_end`.
fn suspend_transition(t: Transition, end: bool) -> FanoutReport {
    if async_allowed() {
        if let Some(report) = dpm_async::suspend_transition(t, end) {
            return report;
        }
    }
    let snap = REGISTRY.lock().clone();
    let mut report = FanoutReport {
        outcomes: Vec::with_capacity(snap.len()),
        failure_count: 0,
        wakeup_pending: false,
    };
    // A stale flag from an earlier transition that was never resumed is
    // cleared: every device starts this one from dpm_list.
    for entry in snap.iter() {
        entry.set(SUSPENDED | LATE | NOIRQ | PREPARED | DIRECT, false);
    }
    // dpm_prepare, parents first; a failure suspends nothing.
    if !prepare_transition(&snap, t, &mut report) {
        return report;
    }
    // dpm_suspend: children first (dpm_prepared_list.prev), stopping at the
    // first failure; the failing device is the report's last outcome
    // (dpm_save_failed_dev). Only a device whose callback succeeded is
    // power.is_suspended, so dpm_resume never resumes the failing one, nor
    // the devices after it, whose callbacks never ran.
    for entry in snap.iter().rev() {
        // power.direct_complete: left runtime-suspended, no callbacks
        // until complete.
        if entry.flags() & DIRECT != 0 {
            continue;
        }
        if wakeup_pending(&mut report, SUSPENDED) {
            return report;
        }
        let result = entry.run(t.suspend[0]);
        note(&mut report, entry, result);
        if let Err(error) = result {
            crate::suspend_stats::dpm_save_failed_dev(&entry.name);
            crate::suspend_stats::dpm_save_failed_step(stat_step(SUSPENDED, true));
            callback_failed(entry, t.suspend[0], false, error);
            return report;
        }
        entry.set(SUSPENDED, true);
    }
    if !end {
        return report;
    }
    // The late / noirq unwind is dpm_resume_early / dpm_resume_noirq with
    // resume_event(state): PMSG_RECOVER for PMSG_FREEZE, so
    // pm_hibernate_is_recovering() reads true while it runs.
    let unwind = |f: &dyn Fn(&mut FanoutReport), report: &mut FanoutReport| {
        let freeze = t.suspend[0] == Phase::Freeze;
        let was = hibernate_is_recovering();
        if freeze {
            set_hibernate_recovering(true);
        }
        f(report);
        if freeze {
            set_hibernate_recovering(was);
        }
    };
    // dpm_suspend_late, then dpm_suspend_noirq. A failing late phase
    // resumes the late-suspended devices (dpm_resume_early); a failing noirq
    // phase resumes the noirq-suspended (dpm_resume_noirq), then the late
    // ones.
    if !suspend_phase(&snap, t.suspend[1], LATE, SUSPENDED, &mut report) {
        unwind(
            &|report| resume_flagged(&snap, t.resume[1], LATE, report),
            &mut report,
        );
        return report;
    }
    // dpm_suspend_noirq: device_wakeup_arm_wake_irqs first; its unwind,
    // dpm_resume_noirq, disarms them after the noirq resumes.
    narf_bus::wakeup::device_wakeup_arm_wake_irqs();
    platform_prepare_noirq();
    narf_bus::wakeup::device_wakeup_enable_wake_irqs();
    if !suspend_phase(&snap, t.suspend[2], NOIRQ, LATE, &mut report) {
        unwind(
            &|report| {
                resume_flagged(&snap, t.resume[0], NOIRQ, report);
                platform_restore_noirq();
                narf_bus::wakeup::device_wakeup_disarm_wake_irqs();
                resume_flagged(&snap, t.resume[1], LATE, report);
            },
            &mut report,
        );
        return report;
    }
    report
}

fn resume_transition(t: Transition) -> FanoutReport {
    if async_allowed() {
        if let Some(report) = dpm_async::resume_transition(t) {
            return report;
        }
    }
    let snap = REGISTRY.lock().clone();
    let mut report = FanoutReport {
        outcomes: Vec::with_capacity(snap.len()),
        failure_count: 0,
        wakeup_pending: false,
    };
    // dpm_resume_start: dpm_resume_noirq (then device_wakeup_disarm_wake_irqs),
    // then dpm_resume_early.
    resume_flagged(&snap, t.resume[0], NOIRQ, &mut report);
    platform_restore_noirq();
    narf_bus::wakeup::device_wakeup_disarm_wake_irqs();
    resume_flagged(&snap, t.resume[1], LATE, &mut report);
    // dpm_resume: the devices whose suspend succeeded (device_resume's
    // power.is_suspended), parents first.
    resume_flagged(&snap, t.resume[2], SUSPENDED, &mut report);
    // dpm_complete: every prepared device, children first.
    complete_prepared(&snap);
    report
}

/// `pm_hibernate_is_recovering`: a thaw after the snapshot or the image
/// write failed, so the devices must come back for the running system.
static RECOVERING: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub fn set_hibernate_recovering(recovering: bool) {
    RECOVERING.store(recovering, core::sync::atomic::Ordering::Release);
}
pub fn hibernate_is_recovering() -> bool {
    RECOVERING.load(core::sync::atomic::Ordering::Acquire)
}

/// `dpm_resume_start(PMSG_RESUME)` + `dpm_resume_end(PMSG_RESUME)`: every
/// `resume_noirq` (of the devices whose `suspend_noirq` ran), then every
/// `resume_early` (whose `suspend_late` ran), then every `resume` (whose
/// `suspend` ran and succeeded), each in **forward** registration order,
/// then every prepared device's `complete` in reverse order
/// (`dpm_complete`). A direct-complete device runs only its `complete`.
pub fn resume_all_devices() -> FanoutReport {
    resume_transition(SLEEP)
}

#[doc(hidden)]
pub fn __reset_for_test() {
    narf_bus::wakeup_count::pm_wakeup_clear();
    crate::pci_bus_pm::set_started(false);
    REGISTRY.lock().clear();
}

#[path = "dpm_async.rs"]
mod dpm_async;

#[cfg(feature = "kernel-test")]
#[path = "dpm_async_tests.rs"]
mod dpm_async_tests;

/// Temporarily isolate a synchronous smoke from probe-owned PM registrations.
/// Restores the original entries, their order and retained operations on every
/// return path. Fixtures must keep the guard alive for their whole fan-out.
#[doc(hidden)]
pub fn __test_isolate_registry() -> TestRegistryGuard {
    // An alarm of an earlier smoke must not end this one's suspend.
    narf_bus::wakeup_count::pm_wakeup_clear();
    let bus = crate::pci_bus_pm::set_started(false);
    TestRegistryGuard(core::mem::take(&mut *REGISTRY.lock()), bus)
}

#[doc(hidden)]
#[derive(Debug)]
#[must_use]
pub struct TestRegistryGuard(TcbVec<DevicePmEntry>, bool);

impl Drop for TestRegistryGuard {
    fn drop(&mut self) {
        let fixtures = core::mem::replace(&mut *REGISTRY.lock(), core::mem::take(&mut self.0));
        crate::pci_bus_pm::set_started(self.1);
        // Test operations may have a re-entrant Drop, just like real drivers.
        drop(fixtures);
    }
}

/// Linux `dpm_suspend` → `dpm_suspend_late` → `dpm_suspend_noirq` and
/// `dpm_resume_noirq` → `dpm_resume_early` → `dpm_resume` across two
/// devices, the noirq unwind of a failing `suspend_noirq`, and the late /
/// noirq resume running only for devices whose matching suspend ran.
fn smoke_device_pm_phases_run_across_all_devices() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    type Log = Arc<IrqSafeSpinLock<Vec<(&'static str, &'static str)>>>;
    struct Dev {
        name: &'static str,
        log: Log,
        fail_noirq: bool,
    }
    impl Dev {
        fn note(&self, phase: &'static str) -> Result<(), DevicePmError> {
            self.log.lock().push((self.name, phase));
            Ok(())
        }
    }
    impl DevicePmOps for Dev {
        fn suspend(&self) -> Result<(), DevicePmError> {
            self.note("suspend")
        }
        fn resume(&self) -> Result<(), DevicePmError> {
            self.note("resume")
        }
        fn suspend_late(&self) -> Result<(), DevicePmError> {
            self.note("suspend_late")
        }
        fn suspend_noirq(&self) -> Result<(), DevicePmError> {
            self.note("suspend_noirq")?;
            if self.fail_noirq {
                return Err(DevicePmError::Busy);
            }
            Ok(())
        }
        fn resume_noirq(&self) -> Result<(), DevicePmError> {
            self.note("resume_noirq")
        }
        fn resume_early(&self) -> Result<(), DevicePmError> {
            self.note("resume_early")
        }
    }
    let _isolated = __test_isolate_registry();
    let log: Log = Arc::new(IrqSafeSpinLock::new(Vec::new()));
    let dev = |name, fail_noirq| {
        TcbArc::new(Dev {
            name,
            log: log.clone(),
            fail_noirq,
        })
    };
    register_device_pm_ops("parent", dev("parent", false));
    register_device_pm_ops("child", dev("child", false));
    if !suspend_all_devices().ok()
        || core::mem::take(&mut *log.lock())
            != [
                ("child", "suspend"),
                ("parent", "suspend"),
                ("child", "suspend_late"),
                ("parent", "suspend_late"),
                ("child", "suspend_noirq"),
                ("parent", "suspend_noirq"),
            ]
    {
        return TestResult::Fail("suspend phases differ from dpm_suspend_start/end");
    }
    if !resume_all_devices().ok()
        || core::mem::take(&mut *log.lock())
            != [
                ("parent", "resume_noirq"),
                ("child", "resume_noirq"),
                ("parent", "resume_early"),
                ("child", "resume_early"),
                ("parent", "resume"),
                ("child", "resume"),
            ]
    {
        return TestResult::Fail("resume phases differ from dpm_resume_start/end");
    }
    // The parent's suspend_noirq fails: dpm_suspend_noirq resumes the
    // child's noirq, then dpm_suspend_end resumes both early phases.
    register_device_pm_ops("parent", dev("parent", true));
    let report = suspend_all_devices();
    if report.failure_count != 1
        || report
            .outcomes
            .iter()
            .find(|o| o.name == "parent")
            .map(|o| o.result)
            != Some(Err(DevicePmError::Busy))
        || core::mem::take(&mut *log.lock())
            != [
                ("child", "suspend"),
                ("parent", "suspend"),
                ("child", "suspend_late"),
                ("parent", "suspend_late"),
                ("child", "suspend_noirq"),
                ("parent", "suspend_noirq"),
                ("child", "resume_noirq"),
                ("parent", "resume_early"),
                ("child", "resume_early"),
            ]
    {
        return TestResult::Fail("a failing suspend_noirq must unwind as dpm_suspend_end does");
    }
    // The caller's dpm_resume_end: nothing late or noirq is left.
    if !resume_all_devices().ok()
        || core::mem::take(&mut *log.lock()) != [("parent", "resume"), ("child", "resume")]
    {
        return TestResult::Fail("after the unwind only the normal resume may run");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("power", smoke_device_pm_phases_run_across_all_devices);

/// Linux `dpm_suspend`: the pass stops at the first failing device, the
/// devices after it are never called, `dpm_suspend_late` /
/// `dpm_suspend_noirq` do not run, and `dpm_resume` resumes only the devices
/// whose suspend succeeded (`device_resume`'s `power.is_suspended`), never
/// the failing one; `dpm_complete` then reaches every prepared device,
/// children first. The same holds for the hibernation freeze / thaw and poweroff /
/// restore passes.
fn smoke_device_pm_suspend_stops_at_first_failure() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    type Log = Arc<IrqSafeSpinLock<Vec<(&'static str, &'static str)>>>;
    struct Dev {
        name: &'static str,
        log: Log,
        fail: bool,
    }
    impl Dev {
        fn note(&self, phase: &'static str) -> Result<(), DevicePmError> {
            self.log.lock().push((self.name, phase));
            Ok(())
        }
        fn quiesce(&self, phase: &'static str) -> Result<(), DevicePmError> {
            self.note(phase)?;
            if self.fail {
                return Err(DevicePmError::Busy);
            }
            Ok(())
        }
    }
    impl DevicePmOps for Dev {
        fn suspend(&self) -> Result<(), DevicePmError> {
            self.quiesce("suspend")
        }
        fn resume(&self) -> Result<(), DevicePmError> {
            self.note("resume")
        }
        fn freeze(&self) -> Result<(), DevicePmError> {
            self.quiesce("freeze")
        }
        fn thaw(&self) -> Result<(), DevicePmError> {
            self.note("thaw")
        }
        fn poweroff(&self) -> Result<(), DevicePmError> {
            self.quiesce("poweroff")
        }
        fn restore(&self) -> Result<(), DevicePmError> {
            self.note("restore")
        }
        fn suspend_late(&self) -> Result<(), DevicePmError> {
            self.note("late")
        }
        fn suspend_noirq(&self) -> Result<(), DevicePmError> {
            self.note("noirq")
        }
        fn resume_noirq(&self) -> Result<(), DevicePmError> {
            self.note("resume_noirq")
        }
        fn resume_early(&self) -> Result<(), DevicePmError> {
            self.note("resume_early")
        }
        fn complete(&self) {
            let _ = self.note("complete");
        }
    }
    let _isolated = __test_isolate_registry();
    let log: Log = Arc::new(IrqSafeSpinLock::new(Vec::new()));
    for (name, fail) in [("first", false), ("failing", true), ("last", false)] {
        register_device_pm_ops(
            name,
            TcbArc::new(Dev {
                name,
                log: log.clone(),
                fail,
            }),
        );
    }
    let completes = [
        ("last", "complete"),
        ("failing", "complete"),
        ("first", "complete"),
    ];
    type Fanout = fn() -> FanoutReport;
    let passes: [(Fanout, Fanout, &'static str, &'static str); 3] = [
        (suspend_all_devices, resume_all_devices, "suspend", "resume"),
        (freeze_all_devices, thaw_all_devices, "freeze", "thaw"),
        (
            poweroff_all_devices,
            restore_all_devices,
            "poweroff",
            "restore",
        ),
    ];
    for (suspend, resume, down, up) in passes {
        let report = suspend();
        let outcomes: Vec<(&str, Result<(), DevicePmError>)> = report
            .outcomes
            .iter()
            .map(|o| (o.name.as_str(), o.result))
            .collect();
        if report.failure_count != 1
            || outcomes != [("last", Ok(())), ("failing", Err(DevicePmError::Busy))]
        {
            return TestResult::Fail("dpm_suspend must stop at the failing device");
        }
        if core::mem::take(&mut *log.lock()) != [("last", down), ("failing", down)] {
            return TestResult::Fail("no device after the failing one, and no late or noirq pass");
        }
        let report = resume();
        if !report.ok() || report.outcomes.len() != 1 || report.outcomes[0].name != "last" {
            return TestResult::Fail("dpm_resume must resume only the suspended device");
        }
        let mut expect = alloc::vec![("last", up)];
        expect.extend(completes);
        if core::mem::take(&mut *log.lock()) != expect {
            return TestResult::Fail("resume the suspended device, then complete every device");
        }
        // Nothing is left suspended or prepared: another resume pass
        // runs no callback at all (dpm_complete reached the prepared
        // devices once).
        let _ = resume();
        if !core::mem::take(&mut *log.lock()).is_empty() {
            return TestResult::Fail("a second resume pass must find nothing suspended");
        }
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("power", smoke_device_pm_suspend_stops_at_first_failure);

/// `dpm_suspend_late(PMSG_FREEZE)`'s unwind is `dpm_resume_early` with
/// `resume_event(PMSG_FREEZE)`, `PMSG_RECOVER`: `pm_hibernate_is_recovering`
/// reads true while its `thaw_early` callbacks run and false afterwards.
/// The caller's `dpm_resume(PMSG_RECOVER)` (`hibernation_snapshot`) then
/// thaws every device whose freeze succeeded.
fn smoke_device_pm_freeze_unwind_recovers() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    type Log = Arc<IrqSafeSpinLock<Vec<(&'static str, &'static str, bool)>>>;
    struct Dev {
        name: &'static str,
        log: Log,
        fail_late: bool,
    }
    impl Dev {
        fn note(&self, phase: &'static str) -> Result<(), DevicePmError> {
            self.log
                .lock()
                .push((self.name, phase, hibernate_is_recovering()));
            Ok(())
        }
    }
    impl DevicePmOps for Dev {
        fn suspend(&self) -> Result<(), DevicePmError> {
            Ok(())
        }
        fn resume(&self) -> Result<(), DevicePmError> {
            self.note("thaw")
        }
        fn freeze_late(&self) -> Result<(), DevicePmError> {
            if self.fail_late {
                return Err(DevicePmError::Busy);
            }
            Ok(())
        }
        fn thaw_early(&self) -> Result<(), DevicePmError> {
            self.note("thaw_early")
        }
    }
    /// Leaves the recovering flag clear on every return path.
    struct Recovering;
    impl Drop for Recovering {
        fn drop(&mut self) {
            set_hibernate_recovering(false);
        }
    }
    let _isolated = __test_isolate_registry();
    let _recovering = Recovering;
    set_hibernate_recovering(false);
    let log: Log = Arc::new(IrqSafeSpinLock::new(Vec::new()));
    for (name, fail_late) in [("parent", true), ("child", false)] {
        register_device_pm_ops(
            name,
            TcbArc::new(Dev {
                name,
                log: log.clone(),
                fail_late,
            }),
        );
    }
    let report = freeze_all_devices();
    if report.failure_count != 1
        || hibernate_is_recovering()
        || core::mem::take(&mut *log.lock()) != [("child", "thaw_early", true)]
    {
        return TestResult::Fail("the freeze_late unwind must thaw_early as PMSG_RECOVER");
    }
    set_hibernate_recovering(true);
    let report = thaw_all_devices();
    set_hibernate_recovering(false);
    if !report.ok()
        || core::mem::take(&mut *log.lock()) != [("parent", "thaw", true), ("child", "thaw", true)]
    {
        return TestResult::Fail("dpm_resume(PMSG_RECOVER) must thaw every frozen device");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("power", smoke_device_pm_freeze_unwind_recovers);

fn smoke_device_pm_unregister_drops_outside_registry_lock() -> narf_kernel_test::TestResult {
    use core::sync::atomic::{AtomicBool, Ordering};
    static DROPPED: AtomicBool = AtomicBool::new(false);
    #[derive(Debug)]
    struct Model;
    impl DevicePmOps for Model {
        fn suspend(&self) -> Result<(), DevicePmError> {
            Ok(())
        }
        fn resume(&self) -> Result<(), DevicePmError> {
            Ok(())
        }
    }
    impl Drop for Model {
        fn drop(&mut self) {
            let _ = device_count();
            DROPPED.store(true, Ordering::Release);
        }
    }
    DROPPED.store(false, Ordering::Release);
    register_device_pm_ops("test-igc-detach", TcbArc::new(Model));
    if !unregister_device_pm("test-igc-detach")
        || !DROPPED.load(Ordering::Acquire)
        || unregister_device_pm("test-igc-detach")
    {
        return narf_kernel_test::TestResult::Fail("PM withdrawal lifetime failed");
    }
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "power",
    smoke_device_pm_unregister_drops_outside_registry_lock
);

/// Linux `dpm_prepare` / `power.direct_complete`: a runtime-suspended
/// device that asks in `prepare` and may not wake the system runs no
/// suspend or resume callback across sleep, only `complete`; an active
/// device asking, and a wakeup-enabled device asking, suspend normally;
/// a child that suspends clears its superior's direct-complete, so the
/// bridge suspends too. Freeze never direct-completes. A failing
/// `prepare` suspends nothing, prepares nothing after it, and only the
/// devices prepared before it complete.
fn smoke_device_pm_prepare_direct_complete() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    type Log = Arc<IrqSafeSpinLock<Vec<(&'static str, &'static str)>>>;
    struct Dev {
        name: &'static str,
        log: Log,
        direct: bool,
        runtime_suspended: bool,
        may_wakeup: bool,
        fail_prepare: bool,
    }
    impl Dev {
        fn note(&self, phase: &'static str) -> Result<(), DevicePmError> {
            self.log.lock().push((self.name, phase));
            Ok(())
        }
    }
    impl DevicePmOps for Dev {
        fn prepare(&self) -> Result<bool, DevicePmError> {
            self.note("prepare")?;
            if self.fail_prepare {
                return Err(DevicePmError::Busy);
            }
            Ok(self.direct)
        }
        fn runtime_suspended(&self) -> bool {
            self.runtime_suspended
        }
        fn may_wakeup(&self) -> bool {
            self.may_wakeup
        }
        fn suspend(&self) -> Result<(), DevicePmError> {
            self.note("suspend")
        }
        fn resume(&self) -> Result<(), DevicePmError> {
            self.note("resume")
        }
        fn suspend_late(&self) -> Result<(), DevicePmError> {
            self.note("suspend_late")
        }
        fn suspend_noirq(&self) -> Result<(), DevicePmError> {
            self.note("suspend_noirq")
        }
        fn resume_noirq(&self) -> Result<(), DevicePmError> {
            self.note("resume_noirq")
        }
        fn resume_early(&self) -> Result<(), DevicePmError> {
            self.note("resume_early")
        }
        fn complete(&self) {
            let _ = self.note("complete");
        }
    }
    let _isolated = __test_isolate_registry();
    let log: Log = Arc::new(IrqSafeSpinLock::new(Vec::new()));
    let dev = |name, direct, runtime_suspended, may_wakeup| {
        TcbArc::new(Dev {
            name,
            log: log.clone(),
            direct,
            runtime_suspended,
            may_wakeup,
            fail_prepare: false,
        })
    };
    // bridge and gpu could both direct-complete; active asks while not
    // runtime-suspended; wake asks while wakeup-enabled. Registration
    // order is parents first; gpu's parent is bridge.
    register_device_pm_ops("bridge", dev("bridge", true, true, false));
    register_device_pm_ops("gpu", dev("gpu", true, true, false));
    register_device_pm_ops("active", dev("active", true, false, false));
    register_device_pm_ops("wake", dev("wake", true, true, true));
    if !set_device_pm_parent("gpu", "bridge") {
        return TestResult::Fail("gpu parent registration missing");
    }
    if !suspend_all_devices().ok()
        || core::mem::take(&mut *log.lock())
            != [
                ("bridge", "prepare"),
                ("gpu", "prepare"),
                ("active", "prepare"),
                ("wake", "prepare"),
                ("wake", "suspend"),
                ("active", "suspend"),
                ("wake", "suspend_late"),
                ("active", "suspend_late"),
                ("wake", "suspend_noirq"),
                ("active", "suspend_noirq"),
            ]
    {
        return TestResult::Fail("direct-complete devices must skip every suspend phase");
    }
    if !resume_all_devices().ok()
        || core::mem::take(&mut *log.lock())
            != [
                ("active", "resume_noirq"),
                ("wake", "resume_noirq"),
                ("active", "resume_early"),
                ("wake", "resume_early"),
                ("active", "resume"),
                ("wake", "resume"),
                ("wake", "complete"),
                ("active", "complete"),
                ("gpu", "complete"),
                ("bridge", "complete"),
            ]
    {
        return TestResult::Fail("direct-complete devices must run only complete");
    }
    // A child that suspends clears its superior: gpu stops asking, so
    // bridge suspends and resumes with it.
    register_device_pm_ops("gpu", dev("gpu", false, true, false));
    if !set_device_pm_parent("gpu", "bridge") || !suspend_all_devices().ok() {
        return TestResult::Fail("superior-clearing suspend failed");
    }
    let suspended = core::mem::take(&mut *log.lock());
    if !suspended.contains(&("bridge", "suspend")) || !suspended.contains(&("gpu", "suspend")) {
        return TestResult::Fail("a suspending child must clear its superior's direct-complete");
    }
    if !resume_all_devices().ok() {
        return TestResult::Fail("superior-clearing resume failed");
    }
    let _ = core::mem::take(&mut *log.lock());
    // Freeze is not a sleep transition: nothing direct-completes, every
    // device freezes (freeze defaults to suspend here) and thaws.
    register_device_pm_ops("gpu", dev("gpu", true, true, false));
    if !set_device_pm_parent("gpu", "bridge") || !freeze_all_devices().ok() {
        return TestResult::Fail("freeze failed");
    }
    let frozen = core::mem::take(&mut *log.lock());
    for name in ["bridge", "gpu", "active", "wake"] {
        if !frozen.contains(&(name, "suspend")) {
            return TestResult::Fail("freeze must not direct-complete any device");
        }
    }
    if !thaw_all_devices().ok() {
        return TestResult::Fail("thaw failed");
    }
    let _ = core::mem::take(&mut *log.lock());
    // A failing prepare: nothing suspends, nothing after it prepares,
    // and only the device prepared before it completes.
    let _isolated = __test_isolate_registry();
    register_device_pm_ops("ok", dev("ok", false, false, false));
    register_device_pm_ops(
        "failing",
        TcbArc::new(Dev {
            name: "failing",
            log: log.clone(),
            direct: false,
            runtime_suspended: false,
            may_wakeup: false,
            fail_prepare: true,
        }),
    );
    register_device_pm_ops("later", dev("later", false, false, false));
    let report = suspend_all_devices();
    if report.failure_count != 1
        || core::mem::take(&mut *log.lock()) != [("ok", "prepare"), ("failing", "prepare")]
    {
        return TestResult::Fail("a failing prepare must stop dpm_prepare");
    }
    if !resume_all_devices().ok() || core::mem::take(&mut *log.lock()) != [("ok", "complete")] {
        return TestResult::Fail("only devices prepared before the failure complete");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("power", smoke_device_pm_prepare_direct_complete);

/// `pm_dev_err`: a device whose resume fails is named with its errno, in the
/// in-order pass and in the async one, and the devices after it resume.
fn smoke_device_pm_logs_a_failed_resume() -> narf_kernel_test::TestResult {
    use narf_console::klog;
    use narf_kernel_test::TestResult;
    fn ok() -> Result<(), DevicePmError> {
        Ok(())
    }
    fn fails() -> Result<(), DevicePmError> {
        Err(DevicePmError::DriverError)
    }
    fn contains(text: &[u8], line: &str) -> bool {
        text.windows(line.len()).any(|w| w == line.as_bytes())
    }
    let _isolated = __test_isolate_registry();
    let was = crate::pm_sync::__pm_async_raw();
    crate::pm_sync::set_pm_async(1);
    register_device_pm("pm-log-parent", ok, fails);
    register_device_pm("pm-log-child", ok, fails);
    let since = klog::next_seq();
    let suspended = suspend_all_devices().ok();
    let quiet = !contains(&klog::text_since(since), "PM: failed to");
    let report = resume_all_devices();
    let text = klog::text_since(since);
    set_device_pm_parent("pm-log-child", "pm-log-parent");
    set_device_pm_async("pm-log-child", true);
    let since = klog::next_seq();
    let _ = suspend_all_devices();
    let _ = resume_all_devices();
    let async_text = klog::text_since(since);
    crate::pm_sync::__set_pm_async_raw(was);
    if !suspended || !quiet || report.failure_count != 2 {
        return TestResult::Fail("two failing resumes were not reported");
    }
    if !contains(&text, "pm-log-parent: PM: failed to resume: error -5\n")
        || !contains(&text, "pm-log-child: PM: failed to resume: error -5\n")
    {
        return TestResult::Fail("a failed resume was not logged as pm_dev_err does");
    }
    if !contains(
        &async_text,
        "pm-log-child: PM: failed to resume async: error -5\n",
    ) {
        return TestResult::Fail("a failed async resume was not logged");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("power", smoke_device_pm_logs_a_failed_resume);

/// The callbacks of a driver run, and its object is dropped, in the domain
/// that it declares, whoever starts the transition.
#[cfg(feature = "kernel-test")]
fn smoke_device_pm_callbacks_run_in_their_domain() -> narf_kernel_test::TestResult {
    use core::sync::atomic::{AtomicU8, Ordering};
    use narf_kernel_test::TestResult;
    use narf_scheduler::domain_scope::BuiltinDomainScope;

    static SUSPENDED_IN: AtomicU8 = AtomicU8::new(0);
    static DROPPED_IN: AtomicU8 = AtomicU8::new(0);
    const DRIVER: DomainId = DomainId::DRIVER_3;
    struct Dev;
    impl DevicePmOps for Dev {
        fn domain(&self) -> DomainId {
            DRIVER
        }
        fn suspend(&self) -> Result<(), DevicePmError> {
            SUSPENDED_IN.store(narf_arch::current_domain_byte(), Ordering::Release);
            Ok(())
        }
        fn resume(&self) -> Result<(), DevicePmError> {
            Ok(())
        }
    }
    impl Drop for Dev {
        fn drop(&mut self) {
            DROPPED_IN.store(narf_arch::current_domain_byte(), Ordering::Release);
        }
    }
    SUSPENDED_IN.store(0, Ordering::Release);
    DROPPED_IN.store(0, Ordering::Release);
    let _isolated = __test_isolate_registry();
    let _caller = BuiltinDomainScope::enter(DomainId::USERSPACE_K);
    {
        let _driver = BuiltinDomainScope::enter(DRIVER);
        register_device_pm_ops("in-domain", TcbArc::new(Dev));
    }
    let suspended = suspend_all_devices().ok();
    let resumed = resume_all_devices().ok();
    unregister_device_pm("in-domain");
    if !suspended || !resumed {
        return TestResult::Fail("the transition failed");
    }
    if SUSPENDED_IN.load(Ordering::Acquire) != DRIVER.raw() {
        return TestResult::Fail("a suspend callback ran with its caller's rights");
    }
    if DROPPED_IN.load(Ordering::Acquire) != DRIVER.raw() {
        return TestResult::Fail("a driver's callbacks were dropped with the caller's rights");
    }
    TestResult::Pass
}
#[cfg(feature = "kernel-test")]
narf_kernel_test::kernel_test_in!("power", smoke_device_pm_callbacks_run_in_their_domain);
