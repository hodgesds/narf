// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Suspend-to-idle (s2idle / "freeze") — the firmware-free system
//! sleep state.
//!
//! Linux ref: `kernel/power/suspend.c` (`suspend_devices_and_enter`
//! with `PM_SUSPEND_TO_IDLE`), `Documentation/admin-guide/pm/
//! sleep-states.rst`: s2idle quiesces devices exactly like S3 but
//! then parks the CPUs in their deepest *idle* state instead of
//! asking the platform firmware to cut power. Wake is an ordinary
//! enabled interrupt.
//!
//! # Why this exists alongside S3
//!
//! Stage-5 AMD laptops (Renoir / Phoenix) are the target where this
//! matters: S3 support varies by OEM firmware — several vendors ship
//! s2idle-only firmware with no usable `\_S3_` at all — so the
//! fallback sleep state cannot depend on anything ACPI. s2idle needs
//! no `\_S3_` package, no FADT PM1 block, and no AML evaluation on
//! the entry path.
//!
//! # What is shared with S3, and what deliberately is not
//!
//! Shared, by construction (same functions, not copies):
//!
//! - the one global transition claim and phase observable
//!   ([`crate::suspend`]) — an S3 request and an s2idle request can
//!   never interleave;
//! - the synchronous `device_pm` fan-out and its abort/rollback
//!   shape, the async [`crate::system_pm`] bracket for
//!   interrupt-driven firmware, and the framebuffer blank hooks;
//! - the production-gating posture: a test back-door arm plus a
//!   cap-gated production opt-in with a boot-cmdline token.
//!
//! Different, and why:
//!
//! - **No CPU context save / no resume trampoline / no setjmp.**
//!   The CPU never loses power, so execution never leaves
//!   [`suspend_to_idle`]'s stack frame; "resume" is the park loop
//!   falling through. S3's `s3_resume` machinery exists only
//!   because firmware restarts the CPU at a waking vector.
//! - **No TSC snapshot.** The TSC keeps counting in idle states;
//!   the backwards-jump problem is S3-specific (silicon that stops
//!   or resets the TSC across power loss).
//! - **No `\_PTS`, no FACS waking vector, no PM1 write.** There is
//!   no firmware sleep transition to prepare or trigger — that
//!   absence is the point of the state.
//! - **Wake is an interrupt, not a vector return.** From the devices'
//!   noirq suspend to their noirq resume no device interrupt runs a
//!   handler, and every line armed with `enable_irq_wake` ends the sleep
//!   (`narf_interrupts::wake`). What arrived meanwhile is delivered then.
//!   The ACPI SCI is one of the armed lines, so the power
//!   button, the lid, the embedded controller and the RTC's alarm all
//!   come through it.
//! - **The platform decides whether to wake.** An SCI is often no reason
//!   to: the embedded controller reports the battery, the charger and
//!   temperatures as well. The loop ([`s2idle_loop`]) asks the platform's
//!   `wake` ([`S2idleOps`]) before each halt. That handles the event in
//!   the loop itself, since no task runs here, and says whether to go
//!   back to sleep.
//! - **A hard wakeup event is kept.** A device's `pm_wakeup_hard_event` at
//!   any time since the suspend began ends the sleep
//!   ([`narf_bus::wakeup_count::pm_wakeup_pending`]): an RTC alarm
//!   that goes off while the devices suspend must not be slept
//!   through.
//!
//! The order is Linux's `suspend_enter`: the devices' late suspend, the
//! platform's `prepare`, their noirq suspend, the LPS0 entry, the `platform`
//! test level, the loop, and all of it back in reverse. In the loop every CPU
//! stays online and waits in its deepest idle state, with its timer stopped
//! (the child module `cpus`). Only the CPU that runs the suspend does anything
//! between two waits.
//!
//! Platform scope: that wake model is x86_64's. No aarch64 wake line
//! exists, so [`s2idle_supported`] reports the state unavailable there
//! until one does (#868). The shared park machinery is arch-neutral and
//! stays exercised on aarch64 by the bounded test entry; no production
//! park is offered there.
//!
//! Task freezing: [`suspend_to_idle_async`], the entry behind
//! `/sys/power/state`, freezes the tasks first, as the S3 one does
//! (`suspend::suspend_frozen`). The synchronous [`suspend_to_idle`] cannot
//! wait for them and goes through the `FreezingUserspace` /
//! `ThawingUserspace` phases only.

extern crate alloc;

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};

use narf_capabilities::{Cap, NoopOp};
use narf_lib::sync::IrqSafeSpinLock;

use crate::suspend::{self, SuspendError, SuspendPhase};
use crate::Power;

// ── Support query ───────────────────────────────────────────────────

/// Whether suspend-to-idle is available on this platform.
///
/// Unlike [`suspend::s3_supported`] there is no firmware contract
/// to probe, but a park primitive alone does not make a sleep
/// state: something must be able to end it. x86_64 has the ACPI SCI and
/// the driver lines armed with `enable_irq_wake`. aarch64 has no line that
/// a driver arms and that reaches the park yet, so an unbounded park there
/// would be a one-way door (#868). Failing closed here makes every surface
/// agree: `/sys/power/state` neither lists nor accepts `freeze`
/// on aarch64, and [`suspend_to_idle`] refuses with
/// `NotImplemented` even when armed.
///
/// This is what the platform could do. Whether the state can be entered
/// now is [`s2idle_available`].
pub fn s2idle_supported() -> bool {
    cfg!(target_arch = "x86_64")
}

/// Whether suspend-to-idle can be entered now: the platform supports it and
/// the park is armed, or a `pm_test` level is set, for a run that ends before
/// the park. Every entry refuses the state while it is `false`, before a
/// task or a device is touched.
///
/// LINUX-GAP: Linux always offers `freeze`, and `mem` with it
/// (`pm_states_init`: "always present in /sys/power/state"). NARF hides them
/// until a suspend can complete, so that nothing starts one that must fail.
pub fn s2idle_available() -> bool {
    s2idle_supported() && (s2idle_armed() || crate::pm_debug::testing())
}

// ── Production gate ─────────────────────────────────────────────────
//
// Mirrors the S3 gate in `suspend.rs` one-for-one: a kernel-test
// back-door arm for harness use, plus a production opt-in that a
// user flips only after the park/wake chain has been validated on
// their hardware. Default: off — the state is then not available, and a
// request is refused at once with `NotImplemented`, exactly like an
// unarmed S3 request.

static S2IDLE_TEST_ARMED: AtomicBool = AtomicBool::new(false);

/// Arm the park loop for the kernel-test harness. Test-only, like
/// `suspend::__test_arm_real_sleep`.
#[doc(hidden)]
pub fn __test_arm_s2idle() {
    S2IDLE_TEST_ARMED.store(true, Ordering::Release);
}

static PRODUCTION_S2IDLE_ENABLED: AtomicBool = AtomicBool::new(false);

/// Userspace opt-in: enable the production s2idle path after
/// on-silicon validation has confirmed wake works on this box.
/// Returns the previous value so callers can detect double-arms.
///
/// Cap-gated on the same `Cap<Power, Invoke>` that drives the
/// suspend entries, mirroring `suspend::enable_production_s3`.
pub fn enable_production_s2idle(
    cap: &Cap<Power, narf_capabilities::Invoke>,
) -> Result<bool, SuspendError> {
    cap.invoke(NoopOp)?;
    let prev = PRODUCTION_S2IDLE_ENABLED.swap(true, Ordering::AcqRel);
    Ok(prev)
}

/// Userspace turn-off. Symmetric with [`enable_production_s2idle`].
pub fn disable_production_s2idle(
    cap: &Cap<Power, narf_capabilities::Invoke>,
) -> Result<bool, SuspendError> {
    cap.invoke(NoopOp)?;
    let prev = PRODUCTION_S2IDLE_ENABLED.swap(false, Ordering::AcqRel);
    Ok(prev)
}

/// Query whether the production s2idle gate is open. Lock-free read.
pub fn production_s2idle_enabled() -> bool {
    PRODUCTION_S2IDLE_ENABLED.load(Ordering::Acquire)
}

/// Boot-time flip from the kernel cmdline: the bare word
/// `S2IDLE_VALIDATED` — the analogue of S3's `S3_VALIDATED`. The
/// `sleep-state-gates` initcall calls it with the kernel command line. No
/// cap-check because it runs in the boot-time TCB before user authorities
/// exist.
pub fn boot_apply_s2idle_validated_flag(boot_cmdline: &str) -> bool {
    if narf_boot::KernelCmdline::new(boot_cmdline).has_flag("S2IDLE_VALIDATED") {
        PRODUCTION_S2IDLE_ENABLED.store(true, Ordering::Release);
        true
    } else {
        false
    }
}

/// Either the test back-door or the production opt-in authorises
/// the actual park. Same two-route rule as the S3 PM1 write.
fn s2idle_armed() -> bool {
    S2IDLE_TEST_ARMED.load(Ordering::Acquire) || PRODUCTION_S2IDLE_ENABLED.load(Ordering::Acquire)
}

// ── Platform operations ─────────────────────────────────────────────

/// `struct platform_s2idle_ops`, the steps that are not the LPS0 device's
/// ([`crate::lps0`]). `begin` and `end` only hold the ACPI scan lock in Linux;
/// NARF's namespace has no hotplug to keep out.
#[derive(Clone, Copy, Debug)]
pub struct S2idleOps {
    /// After the devices' late suspend.
    pub prepare: fn(),
    /// Before each halt: whether to end the sleep. It handles what the
    /// interrupt was about, with interrupts enabled.
    pub wake: fn() -> bool,
    /// Undoes `prepare`, after the devices' noirq resume.
    pub restore: fn(),
}

/// `s2idle_ops`.
static OPS: IrqSafeSpinLock<Option<S2idleOps>> = IrqSafeSpinLock::new(None);
/// [`OPS`] for the bounded test entry, which must not reach the platform.
static TEST_OPS: IrqSafeSpinLock<Option<S2idleOps>> = IrqSafeSpinLock::new(None);
/// The operations of the transition in progress.
static ACTIVE_OPS: IrqSafeSpinLock<Option<S2idleOps>> = IrqSafeSpinLock::new(None);

/// `s2idle_set_ops`.
pub fn s2idle_set_ops(ops: S2idleOps) {
    *OPS.lock() = Some(ops);
}

/// The operations [`__test_suspend_to_idle_bounded`] uses; none by default.
#[doc(hidden)]
pub fn __test_set_ops(ops: Option<S2idleOps>) {
    *TEST_OPS.lock() = ops;
}

fn active_ops() -> Option<S2idleOps> {
    *ACTIVE_OPS.lock()
}

/// `platform_suspend_prepare_late` and `suspend_device_irqs`.
fn platform_prepare() {
    crate::pm_trace::s2idle("s2idle platform prepare");
    if let Some(ops) = active_ops() {
        (ops.prepare)();
    }
    narf_interrupts::wake::suspend_device_irqs();
}

/// `resume_device_irqs` and `platform_resume_early`.
fn platform_restore() {
    crate::pm_trace::s2idle("s2idle platform restore");
    narf_interrupts::wake::resume_device_irqs();
    if let Some(ops) = active_ops() {
        (ops.restore)();
    }
}

// ── Waking the parked CPU ───────────────────────────────────────────

/// `enum s2idle_states`.
const STATE_NONE: u8 = 0;
const STATE_ENTER: u8 = 1;
const STATE_WAKE: u8 = 2;
/// `s2idle_state`.
static STATE: AtomicU8 = AtomicU8::new(STATE_NONE);

/// The parked CPU and one, 0 while none is parked.
static PARKED_CPU: AtomicU32 = AtomicU32::new(0);

/// `s2idle_wake`: have the parked CPU look for what woke it. The interrupt that
/// brought the event ends only the wait of the CPU it arrived at.
fn s2idle_wake() {
    // Pairs with the fence in `s2idle_enter`: that sees the event, or this
    // sees its state.
    core::sync::atomic::fence(Ordering::SeqCst);
    if STATE
        .compare_exchange(STATE_ENTER, STATE_WAKE, Ordering::SeqCst, Ordering::SeqCst)
        .is_ok()
    {
        kick_parked_cpu();
    }
}

/// `swake_up_one(&s2idle_wait_head)`. There is no production park on other
/// platforms (#868), and the model of one does not halt.
fn kick_parked_cpu() {
    #[cfg(target_arch = "x86_64")]
    if let Some(cpu) = PARKED_CPU.load(Ordering::SeqCst).checked_sub(1) {
        let cpu = cpu as usize;
        if cpu != narf_lib::percpu::current_cpu() {
            narf_interrupts::x86_64::apic::send_fixed_ipi_cpu(cpu, narf_interrupts::VECTOR_RESCHED);
        }
    }
}

/// Whether a wakeup event ends the suspend (`pm_wakeup_pending`), or an armed
/// PCI wake route saw its event.
pub fn wake_event_pending() -> bool {
    narf_bus::wakeup_count::pm_wakeup_pending() || crate::pci_wake::wake_event_pending()
}

// ── Park statistics ─────────────────────────────────────────────────

/// How a park loop exited.
#[repr(u8)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum ParkExit {
    /// No park happened (unarmed / unsupported / aborted earlier).
    #[default]
    NotParked = 0,
    /// A wakeup ended the park; the resume sequence ran.
    WakeEvent = 1,
    /// The bounded test entry exhausted its halt budget with no
    /// wake event — the "stays parked" observation. Production
    /// parks are unbounded and never produce this.
    BoundExhausted = 2,
}

/// Diagnostic counters for the s2idle path.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct S2idleStats {
    /// `suspend_to_idle*` calls that passed the capability check.
    pub attempts: u64,
    /// Parks actually entered (armed + supported).
    pub parks: u64,
    /// Parks that a wakeup ended.
    pub wakes: u64,
    /// Exit reason of the most recent park (or `NotParked`).
    pub last_exit: ParkExit,
}

static STAT_ATTEMPTS: AtomicU64 = AtomicU64::new(0);
static STAT_PARKS: AtomicU64 = AtomicU64::new(0);
static STAT_WAKES: AtomicU64 = AtomicU64::new(0);
static STAT_LAST_EXIT: AtomicU8 = AtomicU8::new(ParkExit::NotParked as u8);

/// Snapshot the s2idle diagnostic counters.
pub fn stats() -> S2idleStats {
    let last_exit = match STAT_LAST_EXIT.load(Ordering::Acquire) {
        1 => ParkExit::WakeEvent,
        2 => ParkExit::BoundExhausted,
        _ => ParkExit::NotParked,
    };
    S2idleStats {
        attempts: STAT_ATTEMPTS.load(Ordering::Acquire),
        parks: STAT_PARKS.load(Ordering::Acquire),
        wakes: STAT_WAKES.load(Ordering::Acquire),
        last_exit,
    }
}

// ── Park-step hook (test seam) ──────────────────────────────────────
//
// The park loop calls this once per iteration before halting. In
// production it stays unset and costs one atomic load. Tests use it
// to model a wake source firing *while* the CPU is parked — the one
// interleaving a synchronous kernel test cannot otherwise produce.

static PARK_STEP_HOOK: AtomicUsize = AtomicUsize::new(0);

#[doc(hidden)]
pub fn __test_set_park_step_hook(hook: Option<fn()>) {
    PARK_STEP_HOOK.store(hook.map(|f| f as usize).unwrap_or(0), Ordering::Release);
}

fn invoke_park_step_hook() {
    let h = PARK_STEP_HOOK.load(Ordering::Acquire);
    if h != 0 {
        // SAFETY: the slot only ever holds a `fn()` stored by
        // `__test_set_park_step_hook`.
        let f: fn() = unsafe { core::mem::transmute(h) };
        f();
    }
}

/// Reset all s2idle module state. Test-only; pair with
/// `suspend::__test_reset()` (which owns the shared phase) and
/// a scoped `device_pm::__test_isolate_registry()` guard.
#[doc(hidden)]
pub fn __test_reset() {
    S2IDLE_TEST_ARMED.store(false, Ordering::Release);
    PRODUCTION_S2IDLE_ENABLED.store(false, Ordering::Release);
    *TEST_OPS.lock() = None;
    STAT_ATTEMPTS.store(0, Ordering::Release);
    STAT_PARKS.store(0, Ordering::Release);
    STAT_WAKES.store(0, Ordering::Release);
    STAT_LAST_EXIT.store(ParkExit::NotParked as u8, Ordering::Release);
    PARK_STEP_HOOK.store(0, Ordering::Release);
}

// ── Entry points ────────────────────────────────────────────────────

/// Request a system-wide suspend-to-idle through the synchronous
/// device-PM surface — the s2idle twin of [`suspend::suspend`].
///
/// Unarmed or unsupported ([`s2idle_available`]), it returns
/// `NotImplemented` and touches nothing, as it does with `UnsupportedTest`
/// for the `pm_test` levels it has no step for. Otherwise it walks the shared
/// phase progression, quiesces devices, masks non-wake IRQs, and parks in
/// the wait-for-wake loop until an event wakes the system, then runs
/// the resume fan-out and returns `Ok(())`.
///
/// Drivers with interrupt-driven firmware exchanges must use
/// [`suspend_to_idle_async`] instead, for the same reason as on the
/// S3 side.
pub fn suspend_to_idle(cap: &Cap<Power, narf_capabilities::Invoke>) -> Result<(), SuspendError> {
    let result = (|| {
        cap.invoke(NoopOp)?;
        check_available()?;
        suspend::claim_suspend_transition()?;
        s2idle_after_claim(cap, None).0
    })();
    // pm_suspend: dpm_save_errno(error).
    crate::suspend_stats::record_suspend(result);
    if result.is_ok() {
        crate::autosleep::on_resume();
    }
    result
}

/// `enter_state`'s checks, before the transition is claimed, after NARF's own
/// ([`s2idle_available`]).
fn check_available() -> Result<(), SuspendError> {
    if !s2idle_available() {
        return Err(SuspendError::NotImplemented);
    }
    check_test_level()
}

/// `enter_state`: `if (pm_test_level != TEST_NONE && pm_test_level <=
/// TEST_CPUS) return -EAGAIN`. Suspend-to-idle has no step after the platform
/// one that these levels could test.
pub(crate) fn check_test_level() -> Result<(), SuspendError> {
    use crate::pm_debug::PmTestLevel;
    if !matches!(
        crate::pm_debug::test_level(),
        PmTestLevel::Processors | PmTestLevel::Core
    ) {
        return Ok(());
    }
    // KERN_WARNING.
    narf_console::write_str_level(
        4,
        "PM: Unsupported test mode for suspend to idle, please choose none/freezer/devices/platform.\n",
    );
    Err(SuspendError::UnsupportedTest)
}

/// The asynchronous-preparation variant: runs the
/// [`crate::system_pm`] prepare bracket before the synchronous
/// fan-out, mirroring [`suspend::suspend_async`] step for step.
pub async fn suspend_to_idle_async(
    cap: &Cap<Power, narf_capabilities::Invoke>,
) -> Result<(), SuspendError> {
    let result = suspend_to_idle_async_entry(cap).await;
    // pm_suspend: dpm_save_errno(error).
    crate::suspend_stats::record_suspend(result);
    result
}

async fn suspend_to_idle_async_entry(
    cap: &Cap<Power, narf_capabilities::Invoke>,
) -> Result<(), SuspendError> {
    cap.invoke(NoopOp)?;
    check_available()?;
    suspend::claim_suspend_transition()?;
    // enter_state: `sync_on_suspend` (after `s2idle_begin`, before the
    // prepare), as for S3.
    if crate::pm_sync::sync_on_suspend_enabled()
        && crate::pm_sync::pm_sleep_fs_sync().await.is_err()
    {
        suspend::set_phase(SuspendPhase::Idle);
        return Err(SuspendError::Aborted);
    }

    suspend::suspend_frozen(crate::system_pm::SystemSleepState::S0Idle, || {
        s2idle_after_claim(cap, None).0
    })
    .await
}

/// Bounded test entry: identical to [`suspend_to_idle`] except the
/// park gives up after `max_halts` halts with no wake event and
/// reports [`ParkExit::BoundExhausted`], so a harness can prove the
/// CPU stays parked when no wake source fires. It also models the
/// park where [`s2idle_supported`] is `false` (aarch64, #868), so
/// the shared machinery stays exercised there — a model, not a
/// production path: its success on such a platform is not evidence
/// a production park exists. Production code must use the
/// unbounded entries — a real park has no timeout, and the
/// unbounded entries refuse with `NotImplemented` wherever
/// `s2idle_supported()` is `false`.
#[doc(hidden)]
pub fn __test_suspend_to_idle_bounded(
    cap: &Cap<Power, narf_capabilities::Invoke>,
    max_halts: u64,
) -> (Result<(), SuspendError>, ParkExit) {
    let claimed = (|| -> Result<(), SuspendError> {
        cap.invoke(NoopOp)?;
        suspend::claim_suspend_transition()
    })();
    match claimed {
        Ok(()) => s2idle_after_claim(cap, Some(max_halts)),
        Err(e) => (Err(e), ParkExit::NotParked),
    }
}

/// `suspend_devices_and_enter(PM_SUSPEND_TO_IDLE)` for a caller that
/// already holds the sleep transition (hibernation's `HIBERNATION_SUSPEND`
/// power-down): the production park, no bound.
pub(crate) fn s2idle_devices_and_enter_claimed(
    cap: &Cap<Power, narf_capabilities::Invoke>,
) -> Result<(), SuspendError> {
    s2idle_after_claim(cap, None).0
}

/// The phase walk after the caller has claimed the transition
/// (`suspend_devices_and_enter`), which it releases on every edge.
/// `max_halts` is `None` in production (park until a wakeup).
fn s2idle_after_claim(
    cap: &Cap<Power, narf_capabilities::Invoke>,
    max_halts: Option<u64>,
) -> (Result<(), SuspendError>, ParkExit) {
    // Re-check the epoch: the async entry may have awaited long
    // enough for a revocation after claiming. Same guard, same
    // position as the S3 core.
    if let Err(error) = cap.invoke(NoopOp) {
        suspend::set_phase(SuspendPhase::Idle);
        return (Err(error.into()), ParkExit::NotParked);
    }
    if crate::suspend_stats::wakeup_pending_abort() {
        suspend::set_phase(SuspendPhase::Idle);
        return (Err(SuspendError::Aborted), ParkExit::NotParked);
    }
    STAT_ATTEMPTS.fetch_add(1, Ordering::Relaxed);
    let _transition = crate::device_pm::TransitionTask::enter();
    let ops = if max_halts.is_some() { &TEST_OPS } else { &OPS };
    let ops = *ops.lock();
    *ACTIVE_OPS.lock() = ops;
    // `platform_suspend_begin`.
    crate::lps0::begin();
    suspend::set_no_platform(true);
    crate::device_pm::set_platform_noirq(Some(crate::device_pm::PlatformNoirq {
        prepare: platform_prepare,
        restore: platform_restore,
    }));
    let result = s2idle_devices(max_halts);
    crate::device_pm::set_platform_noirq(None);
    suspend::set_no_platform(false);
    *ACTIVE_OPS.lock() = None;
    suspend::set_phase(SuspendPhase::Idle);
    result
}

/// Suspend the devices, run [`s2idle_platform`], and resume them.
fn s2idle_devices(max_halts: Option<u64>) -> (Result<(), SuspendError>, ParkExit) {
    suspend::set_phase(SuspendPhase::QuiescingDrivers);
    // Same abort contract as S3: dpm_suspend_start stops at the first
    // device that fails, so nothing parks with an outstanding DMA/mailbox
    // transaction; dpm_resume_end resumes the devices that did suspend and
    // the caller can retry later.
    crate::pci_bus_pm::attach();
    let devices_test = crate::pm_debug::test_level() == crate::pm_debug::PmTestLevel::Devices;
    let suspended = if devices_test {
        crate::device_pm::suspend_devices_start().ok()
    } else {
        crate::device_pm::suspend_all_devices().ok()
    };
    let result = if !suspended {
        (Err(SuspendError::Aborted), ParkExit::NotParked)
    } else if devices_test {
        crate::pm_debug::suspend_test(crate::pm_debug::PmTestLevel::Devices);
        (Ok(()), ParkExit::NotParked)
    } else {
        suspend::invoke_fb_suspend();
        let result = s2idle_platform(max_halts);
        suspend::set_phase(SuspendPhase::ResumingDrivers);
        let _ = crate::device_pm::resume_all_devices();
        suspend::invoke_fb_resume();
        suspend::set_phase(SuspendPhase::ThawingUserspace);
        return result;
    };
    suspend::set_phase(SuspendPhase::ResumingDrivers);
    let _ = crate::device_pm::resume_all_devices();
    result
}

/// `suspend_enter` from `platform_suspend_prepare_noirq` to
/// `platform_resume_noirq`: the devices are suspended.
fn s2idle_platform(max_halts: Option<u64>) -> (Result<(), SuspendError>, ParkExit) {
    // `acpi_s2idle_prepare_late_lps0`: screen off, LPS0 entry, then the
    // registered handlers' prepare (the AMD PMC's S0i3 OS hint).
    crate::pm_trace::s2idle("s2idle LPS0 entry");
    crate::lps0::prepare_late();
    // Suspend-to-idle has no syscore phase: the CPU, its interrupts and its
    // clock stay.
    let result = if crate::pm_debug::suspend_test(crate::pm_debug::PmTestLevel::Platform) {
        (Ok(()), ParkExit::NotParked)
    } else {
        crate::pm_trace::s2idle("s2idle CPUs off");
        // Their tasks stop; the CPUs themselves stay online.
        if crate::nonboot_cpu::disable_nonboot_cpus(false).is_err() {
            (Err(SuspendError::Aborted), ParkExit::NotParked)
        } else {
            let result = s2idle_park(max_halts);
            crate::pm_trace::s2idle("s2idle CPUs on");
            crate::nonboot_cpu::enable_nonboot_cpus();
            result
        }
    };
    // `acpi_s2idle_restore_early_lps0`: the handlers' restore, LPS0 exit
    // and screen on, before any device resumes.
    crate::pm_trace::s2idle("s2idle LPS0 exit");
    crate::lps0::restore_early();
    result
}

/// The loop, on the one CPU that still runs a task, and what surrounds it.
fn s2idle_park(max_halts: Option<u64>) -> (Result<(), SuspendError>, ParkExit) {
    // The bounded test entry models the park even where production
    // s2idle is not offered (aarch64, #868), so the shared machinery
    // stays exercised there; production entries (`max_halts` is
    // `None`) additionally require `s2idle_supported()` and fail
    // closed wherever it is false. The entries refuse an unavailable
    // state, so otherwise this is a gate that closed meanwhile, or
    // hibernation's `suspend` mode under a `pm_test` level.
    if !s2idle_armed() || !(s2idle_supported() || max_halts.is_some()) {
        return (Err(SuspendError::NotImplemented), ParkExit::NotParked);
    }
    // A task that was stopped inside an AML method may hold a mutex that the
    // loop needs, and cannot give it back.
    if narf_aml::sync::evaluating() {
        return (Err(SuspendError::Aborted), ParkExit::NotParked);
    }
    suspend::set_phase(SuspendPhase::SyncingCache);
    suspend::set_phase(SuspendPhase::SavingCpuState);
    suspend::set_phase(SuspendPhase::PlatformOff);
    STAT_PARKS.fetch_add(1, Ordering::Relaxed);
    let exit = s2idle_loop(max_halts);
    STAT_LAST_EXIT.store(exit as u8, Ordering::Release);
    if exit == ParkExit::WakeEvent {
        STAT_WAKES.fetch_add(1, Ordering::Relaxed);
    }
    suspend::set_phase(SuspendPhase::RestoringCpuState);
    (Ok(()), exit)
}

/// `s2idle_loop`: ask the platform whether to wake, then wait until something
/// wants it asked again. `max_halts` bounds the test entry.
///
/// Everything but the wait runs with interrupts enabled and the clocks going,
/// as in Linux: the platform evaluates AML, which waits for the embedded
/// controller and for `Sleep`. No other task runs. Such a wait may therefore not
/// switch to one, whose devices are asleep.
fn s2idle_loop(max_halts: Option<u64>) -> ParkExit {
    let _stay = narf_scheduler::preempt_disable();
    let _no_nesting = narf_scheduler::sleep_pumps::block_nested();
    narf_bus::wakeup_count::set_s2idle_wake(s2idle_wake);
    cpus::begin();
    crate::pm_debug::debug_log("PM: suspend-to-idle\n");
    let mut halts: u64 = 0;
    loop {
        // Wakeups during the noirq suspend of devices may be spurious, so the
        // platform is asked before the first halt too.
        crate::pm_trace::s2idle("s2idle wakeup check");
        let platform_wakes = match active_ops() {
            Some(ops) => (ops.wake)(),
            None => narf_bus::wakeup_count::pm_wakeup_pending(),
        };
        if platform_wakes || crate::pci_wake::wake_event_pending() {
            crate::pm_debug::debug_log("PM: resume from suspend-to-idle\n");
            cpus::touched();
            return ParkExit::WakeEvent;
        }
        if max_halts.is_some_and(|max| halts >= max) {
            return ParkExit::BoundExhausted;
        }
        crate::lps0::check();
        invoke_park_step_hook();
        crate::pm_trace::s2idle("s2idle halt");
        s2idle_enter(max_halts.is_none());
        cpus::touched();
        halts += 1;
    }
}

/// `s2idle_enter`: this CPU and all the others wait until [`s2idle_wake`],
/// unless a wakeup is pending already. An interrupt that wakes nothing ends the
/// wait of its CPU ([`cpus::idle_call`]), but not this one.
///
/// The clocks stand still once every CPU waits in a state for it:
/// CLOCK_MONOTONIC stops, and the time asleep goes into CLOCK_BOOTTIME and
/// CLOCK_REALTIME. The timers that count in it are off, so none wakes a CPU for
/// nothing. If only one CPU has no such state, all of them run on.
///
/// A bounded test does not `wait`: nothing in the kernel-test boot promises an
/// interrupt that would end it.
fn s2idle_enter(wait: bool) {
    let enabled = narf_arch::interrupts_enabled();
    // SAFETY: task context that holds no lock; the state is put back below. A
    // wakeup that arrives between the check and the wait is an interrupt that
    // is pending then, which ends the wait at once.
    unsafe { narf_arch::disable_interrupts() };
    PARKED_CPU.store(narf_lib::percpu::current_cpu() as u32 + 1, Ordering::SeqCst);
    STATE.store(STATE_ENTER, Ordering::SeqCst);
    // Pairs with the fence in `s2idle_wake`.
    core::sync::atomic::fence(Ordering::SeqCst);
    if !wake_event_pending() {
        // "Push all the CPUs into the idle loop."
        cpus::wake_up_all_idle_cpus();
        if wait {
            while STATE.load(Ordering::SeqCst) != STATE_WAKE {
                // `ct_cpuidle_enter`: with the clocks running, no grace period
                // may be seen to wait for a CPU that is idle.
                narf_rcu::reenter_idle();
                cpus::idle_call();
                narf_rcu::exit_idle();
                // SAFETY: as above. The interrupt that ended the wait is served
                // here, with the clocks running.
                unsafe {
                    narf_arch::enable_interrupts();
                    // One more instruction with them enabled.
                    core::hint::spin_loop();
                    narf_arch::disable_interrupts();
                }
                cpus::touched();
            }
            // `tick_nohz_idle_exit`, if a wait stopped the tick.
            narf_time::clockevent::restart_local_tick();
        } else {
            cpus::model_idle_call();
        }
        STATE.store(STATE_NONE, Ordering::SeqCst);
        // "Kick all CPUs to ensure that they resume their timers and restore
        // consistent system state."
        cpus::wake_up_all_idle_cpus();
    }
    STATE.store(STATE_NONE, Ordering::SeqCst);
    PARKED_CPU.store(0, Ordering::SeqCst);
    if enabled {
        // SAFETY: the caller's state.
        unsafe { narf_arch::enable_interrupts() };
    }
}

/// `idle_should_enter_s2idle`: whether an idle CPU enters suspend-to-idle now.
#[cfg(target_arch = "x86_64")]
fn entered() -> bool {
    STATE.load(Ordering::SeqCst) == STATE_ENTER
}

#[cfg(all(feature = "kernel-test", target_arch = "x86_64"))]
fn __test_set_entered(on: bool) {
    let state = if on { STATE_ENTER } else { STATE_NONE };
    STATE.store(state, Ordering::SeqCst);
}

/// Whether this sleep is one in which the hardware can reach its deepest state:
/// every CPU has a deep idle state, and graphics has given up the display engine
/// ([`suspend::set_display_engine_off`]).
pub fn can_reach_deepest_state() -> bool {
    cpus::all_have_a_deep_state() && suspend::display_engine_off()
}

#[path = "s2idle_cpus.rs"]
mod cpus;

#[cfg(feature = "kernel-test")]
#[path = "s2idle_tests.rs"]
mod tests;
