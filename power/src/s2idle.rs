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
//! - **Wake is a latched event, not a vector return.** Wake sources
//!   surface as ordinary interrupts on this platform; their
//!   handlers call [`note_wake_event`] and the park loop observes
//!   the latch. Under the park's IRQ mask only handlers that can
//!   still run can latch, so the deliverable wake set is exactly
//!   the SCI-funneled sources — the fixed power/sleep buttons, the
//!   RTC's alarm and the EC/lid GPEs. (A discrete RTC IRQ has its
//!   own vector, which the mask leaves masked, so it cannot wake a
//!   park.) The mask snapshot and its allowlist are the S3 entry's
//!   too, where they let an event end the suspend up to the last
//!   moment. Here the CPU stays powered, so the SCI handler *is*
//!   the wake path (see [`wake_irq_allowlist`]).
//! - **A hard wakeup event is kept.** The park starts with a clean
//!   latch, but a device's `pm_wakeup_hard_event` at any time since
//!   the suspend began ends it
//!   ([`narf_bus::wakeup_count::pm_wakeup_pending`]): an RTC alarm
//!   that goes off while the devices suspend must not be slept
//!   through.
//!
//! Platform scope: that wake model is x86_64's. An aarch64 park
//! would mask every SPI and — the latch's only setters being IRQ
//! handlers — could never observe a wake event, so
//! [`s2idle_supported`] reports the state unavailable there until
//! an aarch64 wake source exists (#868). The shared park
//! machinery is arch-neutral and stays exercised on aarch64 by
//! the bounded test entry; no production park is offered there.
//!
//! Task freezing: [`suspend_to_idle_async`], the entry behind
//! `/sys/power/state`, freezes the tasks first, as the S3 one does
//! (`suspend::suspend_frozen`). The synchronous [`suspend_to_idle`] cannot
//! wait for them and goes through the `FreezingUserspace` /
//! `ThawingUserspace` phases only.

extern crate alloc;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};

use narf_capabilities::{Cap, NoopOp};

use crate::suspend::{self, SuspendError, SuspendPhase};
use crate::Power;

#[cfg(all(feature = "wake-test", target_arch = "x86_64"))]
#[path = "wake_test_latch.rs"]
pub(crate) mod wake_test_latch;

// ── Support query ───────────────────────────────────────────────────

/// Whether suspend-to-idle is available on this platform.
///
/// Unlike [`suspend::s3_supported`] there is no firmware contract
/// to probe, but a park primitive alone does not make a sleep
/// state. s2idle needs two things, and both must hold:
///
/// - a wait-for-interrupt park primitive
///   (`narf_arch::idle_halt_then_disable`) — both shipped
///   architectures provide one; and
/// - at least one wake source whose interrupt can still be
///   delivered under the park's IRQ mask, so a handler can call
///   [`note_wake_event`]. x86_64 has one today: the ACPI SCI,
///   whose installed vector [`wake_irq_allowlist`] exempts from
///   the mask. aarch64 has none yet: its allowlist is empty, so
///   the park snapshot masks every SPI (INTID 32..=255), the
///   latch's only setters are IRQ handlers, and a production
///   (unbounded) park could never observe a wake event — a
///   one-way door, not a sleep state. (The unmasked PPIs, e.g.
///   the timer, still wake each WFI; the loop would re-check an
///   unsettable latch and re-halt forever.)
///
/// So this returns `true` on x86_64 only, until an aarch64 wake
/// source (an allowlist entry plus a handler that latches) lands
/// — tracked in #868. Failing closed here makes every surface
/// agree: `/sys/power/state` neither lists nor accepts `freeze`
/// on aarch64, and [`suspend_to_idle`] refuses with
/// `NotImplemented` even when armed. This stays a query function
/// — rather than callers assuming `true` — so the predicate
/// narrows or widens in exactly one place.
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

// ── Wake-event latch ────────────────────────────────────────────────

/// A platform wake source, as surfaced by the drivers that already
/// deliver these events as ordinary interrupts (ACPI fixed buttons,
/// the EC/lid path in `drivers/platform`).
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum WakeSource {
    PowerButton = 1,
    SleepButton = 2,
    Lid = 3,
    EmbeddedController = 4,
    /// RTC alarm. Deliverable during a park only as the ACPI RTC fixed
    /// event, i.e. funnelled through the SCI; a discrete RTC IRQ vector
    /// is masked while parked.
    RtcAlarm = 5,
    /// Injected by the kernel-test harness.
    TestInjected = 6,
    /// Any other enabled wake-capable interrupt.
    Other = 7,
}

static WAKE_LATCH: AtomicBool = AtomicBool::new(false);
static LAST_WAKE_SOURCE: AtomicU8 = AtomicU8::new(0);

/// Record a wake event. Called from wake-source interrupt handlers
/// (and by tests modelling one). Atomics only — IRQ-safe, never
/// blocks, never touches the phase machine: the parked task
/// observes the latch and runs the resume sequence itself.
pub fn note_wake_event(source: WakeSource) {
    LAST_WAKE_SOURCE.store(source as u8, Ordering::Release);
    WAKE_LATCH.store(true, Ordering::SeqCst);
    s2idle_wake();
}

/// The parked CPU and one, 0 while none is parked.
static PARKED_CPU: AtomicU32 = AtomicU32::new(0);

/// `s2idle_wake`: have the parked CPU look for what woke it. The interrupt that
/// brought the event ends only the halt of the CPU it arrived at.
#[cfg(target_arch = "x86_64")]
fn s2idle_wake() {
    // Pairs with the fence in `park`: the parked CPU sees the event, or this
    // sees the parked CPU.
    core::sync::atomic::fence(Ordering::SeqCst);
    let Some(cpu) = PARKED_CPU.load(Ordering::SeqCst).checked_sub(1) else {
        return;
    };
    let cpu = cpu as usize;
    if cpu != narf_lib::percpu::current_cpu() {
        // The park masks the vector's handler, not the interrupt.
        narf_interrupts::x86_64::apic::send_fixed_ipi_cpu(cpu, narf_interrupts::VECTOR_RESCHED);
    }
}

/// There is no production park here (#868), and the model of one does not halt.
#[cfg(not(target_arch = "x86_64"))]
fn s2idle_wake() {}

/// Whether a wake event is latched and not yet consumed by a park, or a wakeup
/// event ends the suspend (`acpi_s2idle_wake`'s `pm_wakeup_pending`).
pub fn wake_event_pending() -> bool {
    WAKE_LATCH.load(Ordering::Acquire)
        || narf_bus::wakeup_count::pm_wakeup_pending()
        || crate::pci_wake::wake_event_pending()
        || narf_interrupts::wake::wakeup_pending()
}

/// The most recent source passed to [`note_wake_event`], if any.
pub fn last_wake_source() -> Option<WakeSource> {
    match LAST_WAKE_SOURCE.load(Ordering::Acquire) {
        1 => Some(WakeSource::PowerButton),
        2 => Some(WakeSource::SleepButton),
        3 => Some(WakeSource::Lid),
        4 => Some(WakeSource::EmbeddedController),
        5 => Some(WakeSource::RtcAlarm),
        6 => Some(WakeSource::TestInjected),
        7 => Some(WakeSource::Other),
        _ => None,
    }
}

/// IRQ vectors that must stay unmasked across the park, and up to the
/// sleep for S3, so a wake event can actually fire: the driver lines
/// armed for wake, and the vector the platform installed the ACPI SCI
/// handler on — the fixed power/sleep buttons, the RTC's alarm and the
/// EC/lid GPEs all funnel through the SCI on the Stage-5 laptops.
///
/// The vector is read from `narf_acpi`'s install record, never
/// derived from the FADT: the install path
/// (`drivers/platform/src/ec.rs::init_sci`) remaps `SCI_INT`
/// through the MADT override table and installs `dispatch_sci` at
/// a dynamically allocated vector, so `32 + sci_int` names some
/// other vector entirely — exempting it would keep an unrelated
/// vector live while the real SCI stays masked and no wake source
/// can ever fire. With no install recorded there is no SCI handler
/// to exempt, so the list is empty rather than a FADT-derived
/// guess; the park then relies on the latch alone, which a test or
/// a future non-ACPI source can still set.
pub fn wake_irq_allowlist() -> Vec<u8> {
    // Driver lines armed with `enable_irq_wake` (Linux keeps
    // `IRQD_WAKEUP_ARMED` lines enabled across `suspend_device_irqs`).
    #[allow(unused_mut)]
    let mut v = narf_interrupts::wake::armed_vectors();
    #[cfg(target_arch = "x86_64")]
    if let Some(vector) = narf_acpi::sci_vector() {
        if !v.contains(&vector) {
            v.push(vector);
        }
    }
    v
}

// ── Park statistics ─────────────────────────────────────────────────

/// How a park loop exited.
#[repr(u8)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum ParkExit {
    /// No park happened (unarmed / unsupported / aborted earlier).
    #[default]
    NotParked = 0,
    /// A wake event was latched; the resume sequence ran.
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
    /// Parks that exited via a latched wake event.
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
    WAKE_LATCH.store(false, Ordering::Release);
    LAST_WAKE_SOURCE.store(0, Ordering::Release);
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
/// the wait-for-wake loop until a wake event is latched, then runs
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

/// The phase walk after the caller has claimed the transition.
/// Mirrors `suspend::suspend_after_claim` up to the platform step;
/// `max_halts` is `None` in production (park until a wake event).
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
    suspend::set_phase(SuspendPhase::QuiescingDrivers);
    // Same abort contract as S3: dpm_suspend_start stops at the first
    // device that fails, so nothing parks with an outstanding DMA/mailbox
    // transaction; dpm_resume_end resumes the devices that did suspend and
    // the caller can retry later.
    if !crate::device_pm::suspend_all_devices().ok() {
        suspend::set_phase(SuspendPhase::ResumingDrivers);
        let _ = crate::device_pm::resume_all_devices();
        suspend::set_phase(SuspendPhase::Idle);
        return (Err(SuspendError::Aborted), ParkExit::NotParked);
    }
    // pm_test, as in the S3 core: devices suspended (or the platform
    // prepare done), wait, resume, report success without parking.
    if crate::pm_debug::suspend_test(crate::pm_debug::PmTestLevel::Devices) {
        suspend::set_phase(SuspendPhase::ResumingDrivers);
        let _ = crate::device_pm::resume_all_devices();
        suspend::set_phase(SuspendPhase::Idle);
        return (Ok(()), ParkExit::NotParked);
    }
    suspend::invoke_fb_suspend();
    if crate::pm_debug::suspend_test(crate::pm_debug::PmTestLevel::Platform) {
        suspend::set_phase(SuspendPhase::ResumingDrivers);
        let _ = crate::device_pm::resume_all_devices();
        suspend::invoke_fb_resume();
        suspend::set_phase(SuspendPhase::Idle);
        return (Ok(()), ParkExit::NotParked);
    }
    if crate::nonboot_cpu::disable_nonboot_cpus(false).is_err() {
        suspend::set_phase(SuspendPhase::ResumingDrivers);
        let _ = crate::device_pm::resume_all_devices();
        suspend::invoke_fb_resume();
        suspend::set_phase(SuspendPhase::Idle);
        return (Err(SuspendError::Aborted), ParkExit::NotParked);
    }
    // Syscore phase (#4086), same position as the S3 core.
    if crate::syscore::syscore_suspend().is_err() {
        crate::nonboot_cpu::enable_nonboot_cpus();
        suspend::set_phase(SuspendPhase::ResumingDrivers);
        let _ = crate::device_pm::resume_all_devices();
        suspend::invoke_fb_resume();
        suspend::set_phase(SuspendPhase::Idle);
        return (Err(SuspendError::Aborted), ParkExit::NotParked);
    }
    suspend::set_phase(SuspendPhase::SyncingCache);
    suspend::set_phase(SuspendPhase::SavingCpuState);
    suspend::set_phase(SuspendPhase::PlatformOff);

    // The bounded test entry models the park even where production
    // s2idle is not offered (aarch64, #868), so the shared machinery
    // stays exercised there; production entries (`max_halts` is
    // `None`) additionally require `s2idle_supported()` and fail
    // closed wherever it is false.
    let may_park = s2idle_armed() && (s2idle_supported() || max_halts.is_some());
    if !may_park {
        // The entries refuse an unavailable state, so this is a gate that
        // closed meanwhile, or hibernation's `suspend` mode under a `pm_test`
        // level. Undo everything without parking, as the S3 core does.
        suspend::set_phase(SuspendPhase::RestoringCpuState);
        crate::syscore::syscore_resume();
        crate::nonboot_cpu::enable_nonboot_cpus();
        suspend::set_phase(SuspendPhase::ResumingDrivers);
        let _ = crate::device_pm::resume_all_devices();
        suspend::invoke_fb_resume();
        suspend::set_phase(SuspendPhase::ThawingUserspace);
        suspend::set_phase(SuspendPhase::Idle);
        return (Err(SuspendError::NotImplemented), ParkExit::NotParked);
    }

    // ── The platform step: park ─────────────────────────────────
    //
    // Everything S3 does at this point is absent on purpose (see
    // the module docs): no context save, no TSC snapshot, no \_PTS,
    // no FACS vector, no PM1 write. What remains is the IRQ mask
    // snapshot — non-wake vectors must not fire into quiesced
    // drivers — and the park itself.
    // `acpi_s2idle_prepare_late_lps0`: screen off, LPS0 entry and the
    // registered handlers' prepare (the AMD PMC's S0i3 OS hint).
    crate::lps0::prepare_late();
    let allowlist = wake_irq_allowlist();
    let _ = suspend::snapshot_and_mask_irqs(&allowlist);
    // Consume any latch set before the park, immediately before
    // the loop so the loop's first check is authoritative. This is
    // deliberate, not racy tidiness: the event that *requested*
    // this sleep (a sleep-button press routed through the policy
    // service) must not instantly end it, and ACPI wake sources
    // stay asserted in the PM status registers until serviced. A leased
    // device GPE already serviced by the SCI instead stays in the power
    // wake owner's retained evidence, which wake_event_pending also checks
    // until terminal route cleanup; this clear cannot erase that event. Nor
    // does it erase a hard wakeup event, such as the RTC's alarm.
    WAKE_LATCH.store(false, Ordering::Release);
    // Armed driver lines latch a wakeup only inside this window
    // (Linux `suspend_device_irqs` .. `resume_device_irqs`).
    narf_interrupts::wake::set_suspend_window(true);
    STAT_PARKS.fetch_add(1, Ordering::Relaxed);
    // `timekeeping_suspend` / `timekeeping_resume`: CLOCK_MONOTONIC stops
    // for the park and the time asleep is injected into CLOCK_BOOTTIME and
    // CLOCK_REALTIME (`offs_boot`), as Linux does around s2idle.
    narf_time::timekeeping_suspend();
    let exit = park(max_halts);
    let _slept_ns = narf_time::timekeeping_resume();
    narf_interrupts::wake::set_suspend_window(false);
    STAT_LAST_EXIT.store(exit as u8, Ordering::Release);
    if exit == ParkExit::WakeEvent {
        STAT_WAKES.fetch_add(1, Ordering::Relaxed);
    }
    WAKE_LATCH.store(false, Ordering::Release);
    // `acpi_s2idle_restore_early_lps0`: the handlers' restore, LPS0 exit
    // and screen on, before any device resumes.
    crate::lps0::restore_early();

    suspend::set_phase(SuspendPhase::RestoringCpuState);
    crate::syscore::syscore_resume();
    crate::nonboot_cpu::enable_nonboot_cpus();
    suspend::set_phase(SuspendPhase::ResumingDrivers);
    let _ = crate::device_pm::resume_all_devices();
    suspend::invoke_fb_resume();
    suspend::restore_irq_masks();
    suspend::set_phase(SuspendPhase::ThawingUserspace);
    suspend::set_phase(SuspendPhase::Idle);
    (Ok(()), exit)
}

/// Park the boot CPU until the wake latch is set (or, for the
/// bounded test entry, the halt budget runs out).
///
/// Race-free wait shape from the arch layer: interrupts are
/// disabled around the condition check and
/// `narf_arch::idle_halt_then_disable` performs the atomic
/// enable-halt-disable, so a wake interrupt that lands between the
/// latch check and the halt is delivered inside the halt and cannot
/// be slept through. Wake handlers run during that window and set
/// the latch; the loop re-checks it with interrupts disabled again.
fn park(max_halts: Option<u64>) -> ParkExit {
    let mut halts: u64 = 0;
    // SAFETY: task context on the executor's worker (the same
    // context the S3 core's interrupt-gated fan-out runs in). IRQs
    // are re-enabled before returning; the disabled window covers
    // only this loop, and every iteration either halts inside
    // `idle_halt_then_disable` (which transiently enables IRQs so
    // the wake IRQ can be delivered) or spins on an atomic.
    unsafe { narf_arch::disable_interrupts() };
    narf_bus::wakeup_count::set_s2idle_wake(s2idle_wake);
    PARKED_CPU.store(narf_lib::percpu::current_cpu() as u32 + 1, Ordering::SeqCst);
    // Pairs with the fence in `s2idle_wake`.
    core::sync::atomic::fence(Ordering::SeqCst);
    let exit = loop {
        if wake_event_pending() {
            break ParkExit::WakeEvent;
        }
        if let Some(max) = max_halts {
            if halts >= max {
                break ParkExit::BoundExhausted;
            }
        }
        // `s2idle_loop`: the platform's check before each idle entry. It
        // runs the LPS0 handlers with interrupts enabled, as Linux does, and
        // returns with them masked; the latch re-check below sees any wake
        // they let in.
        crate::lps0::check();
        invoke_park_step_hook();
        // The step hook models a wake source firing while parked;
        // give its latch the same immediate re-check a delivered
        // IRQ's handler would get after the halt returns.
        if wake_event_pending() {
            break ParkExit::WakeEvent;
        }
        if max_halts.is_some() {
            // Bounded test model: the wait between iterations must
            // be one that always returns. A bare halt sleeps until
            // an interrupt is *delivered*, and nothing in the
            // kernel-test boot guarantees delivery — that path arms
            // no periodic clockevent (it never reaches
            // `select_primary`), so a halt can sleep past the
            // harness's idle-kill in a quiet stretch even though
            // nothing is wedged (PR #877's first CI run hung exactly
            // here). Production parks are not exposed this way:
            // there the wake event is itself an IRQ, so the
            // delivery that latches the wake is the delivery that
            // returns the halt. The model's budget counts
            // iterations, so a bounded spin stands in for the halt;
            // the latch checks, hook interleaving, and phase
            // observations the fixtures pin are unchanged.
            for _ in 0..1024 {
                core::hint::spin_loop();
            }
        } else {
            // SAFETY: IRQs are disabled on entry (this function
            // disabled them, and the primitive returns with them
            // disabled) — exactly the primitive's documented
            // precondition.
            unsafe { narf_arch::idle_halt_then_disable() };
        }
        halts += 1;
    };
    PARKED_CPU.store(0, Ordering::SeqCst);
    // SAFETY: restores the caller's interrupt state; the park is
    // entered from task context with IRQs enabled.
    unsafe { narf_arch::enable_interrupts() };
    exit
}
