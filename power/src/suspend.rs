// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Suspend-to-RAM / resume — Stage-4 structural shape.
//!
//! # PCIe device save/restore
//!
//! PCIe endpoints lose their BAR programming + Command register
//! state across S3 / D3hot — firmware brings the link back up in
//! a clean state but the OS-set BARs are gone. Drivers integrate
//! via the [`crate::device_pm::DevicePmOps`] trait, holding their
//! per-device [`narf_bus::pci::SavedPciConfig`] snapshot inside
//! the trait impl. On suspend: call `bus::pci::save_config(cap,
//! dev)` and stash the result; on resume: pass the stashed snapshot
//! back via `bus::pci::restore_config`. Order matters — the cfg
//! restore writes BARs first, then the Command register last so
//! the device doesn't decode MMIO before its BARs are programmed.
//!
//! Spec: `power/specification/spec.md` (Stage-4 suspend-to-RAM
//! (S3 / PSCI)). System-wide suspend follows a fixed phase order:
//!
//!   1. Freeze userspace + quiesce every driver
//!      (`DevicePm::runtime_suspend` fan-out).
//!   2. Sync the unified page cache to storage.
//!   3. Save per-CPU state (scheduler / arch domain state / RCU
//!      queues).
//!   4. Invoke the platform's suspend primitive — ACPI S3 on x86_64
//!      via the `\_PTS(3)` AML method + PM1 SLP_TYP/SLP_EN write,
//!      or `PSCI SYSTEM_SUSPEND` on aarch64.
//!   5. On resume: re-establish paging, restore per-CPU state,
//!      resume drivers, unfreeze userspace.
//!
//! What's wired today (x86_64): `\_S3_` discovery, `\_PTS(3)`
//! evaluation, and the PM1 SLP_TYP|SLP_EN write that puts the chipset
//! to sleep. The CPU resume trampoline + FACS firmware-waking-vector
//! installation are still TODO — without a trampoline the system
//! enters S3 but does not return, so `suspend(cap)` keeps refusing
//! the actual sleep transition unless `__test_arm_real_sleep()` has
//! been called (kernel-test harness only).

use core::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};

use narf_capabilities::{Cap, CapError, NoopOp};

use crate::Power;

/// Phases the suspend/resume pipeline passes through.
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SuspendPhase {
    Idle = 0,
    FreezingUserspace = 1,
    QuiescingDrivers = 2,
    SyncingCache = 3,
    SavingCpuState = 4,
    PlatformOff = 5,
    RestoringCpuState = 6,
    ResumingDrivers = 7,
    ThawingUserspace = 8,
}

/// Errors from the suspend surface.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SuspendError {
    /// Cap epoch check failed — caller's authority was revoked.
    AuthorityRevoked,
    /// Platform doesn't support S3 (no `\_S3_`, no usable PM1A_CNT),
    /// or the system is in test-mode and the real PM1 write is
    /// gated off pending bring-up validation. Today's production
    /// boots return this until [`__test_arm_real_sleep`] is flipped.
    NotImplemented,
    /// A suspend transition is already in progress on this CPU.
    AlreadySuspending,
    /// Suspend-to-idle under a `pm_test` level it has no step for
    /// (`processors`, `core`). Nothing was touched.
    UnsupportedTest,
    /// Pre-PM1 setup failed — usually a missing FACS or an
    /// unresolved virt→phys translation for the trampoline. The
    /// chipset has not been touched; resume fan-out has already
    /// run.
    Aborted,
}

impl From<CapError> for SuspendError {
    fn from(_: CapError) -> Self {
        SuspendError::AuthorityRevoked
    }
}

/// Current phase. `u8`-backed atomic so subscribers can read it
/// from a signal handler / interrupt without grabbing a lock.
static PHASE: AtomicU8 = AtomicU8::new(SuspendPhase::Idle as u8);

/// Claim the one global suspend transition before either the asynchronous
/// firmware phase or synchronous device-PM phase begins.
///
/// `pub(crate)`: suspend-to-idle ([`crate::s2idle`]) is a second
/// platform-off flavour of the *same* transition — it shares this
/// claim and the phase observable below so an S3 request and an
/// s2idle request can never interleave their fan-outs.
pub(crate) fn claim_suspend_transition() -> Result<(), SuspendError> {
    PHASE
        .compare_exchange(
            SuspendPhase::Idle as u8,
            SuspendPhase::FreezingUserspace as u8,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        // Linux clears it where it freezes the tasks, which the synchronous
        // entries do not.
        .map(|_| narf_bus::wakeup_count::pm_wakeup_clear())
        .map_err(|_| SuspendError::AlreadySuspending)
}

/// Request a system-wide suspend through the synchronous device-PM surface.
///
/// Drivers with firmware exchanges that require interrupts (for example
/// ath11k WoWLAN) must use [`suspend_async`] instead. This entry cannot
/// wait for a filesystem, so it skips `sync_on_suspend`'s sync, which
/// [`suspend_async`] runs.  This compatibility
/// entry point deliberately retains the original no-await contract for
/// callers that only own [`crate::device_pm::DevicePmOps`] callbacks.
///
/// Where S3 cannot be entered ([`s3_available`]) this returns
/// `NotImplemented` and touches nothing. Otherwise it walks the phase
/// progression through to `PlatformOff`, then writes the FACS waking
/// vector and issues the PM1 sleep transition.
///
/// Returns `Ok(())` only after a full suspend → resume cycle on
/// platforms with armed S3.
pub fn suspend(cap: &Cap<Power, narf_capabilities::Invoke>) -> Result<(), SuspendError> {
    let result = (|| {
        cap.invoke(NoopOp)?;
        check_available()?;
        claim_suspend_transition()?;
        suspend_after_claim(cap)
    })();
    // pm_suspend: dpm_save_errno(error).
    crate::suspend_stats::record_suspend(result);
    result
}

/// `enter_state`: `if (!valid_state(state)) return -EINVAL`, before the
/// transition is claimed.
fn check_available() -> Result<(), SuspendError> {
    if s3_available() {
        Ok(())
    } else {
        Err(SuspendError::NotImplemented)
    }
}

/// Request system suspend with the asynchronous pre/post phase required by
/// interrupt-driven device firmware.  Preparation runs while device IRQs
/// are still usable; the existing synchronous device-PM fan-out then handles
/// PCI/platform state; paired asynchronous resume runs only after that
/// fan-out has restored the transport.
pub async fn suspend_async(
    cap: &Cap<Power, narf_capabilities::Invoke>,
) -> Result<(), SuspendError> {
    let result = suspend_async_entry(cap).await;
    // pm_suspend: dpm_save_errno(error).
    crate::suspend_stats::record_suspend(result);
    result
}

async fn suspend_async_entry(
    cap: &Cap<Power, narf_capabilities::Invoke>,
) -> Result<(), SuspendError> {
    cap.invoke(NoopOp)?;
    check_available()?;
    claim_suspend_transition()?;
    // enter_state: `if (sync_on_suspend_enabled) pm_sleep_fs_sync()`, whose
    // -EBUSY (a wakeup event during the sync) ends the attempt.
    if crate::pm_sync::sync_on_suspend_enabled()
        && crate::pm_sync::pm_sleep_fs_sync().await.is_err()
    {
        PHASE.store(SuspendPhase::Idle as u8, Ordering::Release);
        return Err(SuspendError::Aborted);
    }

    // `suspend_after_claim` re-checks the epoch after the asynchronous waits,
    // and returns the phase to Idle on every error edge.
    suspend_frozen(crate::system_pm::SystemSleepState::S3, || {
        suspend_after_claim(cap)
    })
    .await
}

/// The kernel threads a system sleep stops before the tasks are frozen and
/// starts again after they are thawed: Linux's PM notifiers on
/// `PM_SUSPEND_PREPARE` / `PM_HIBERNATION_PREPARE` / `PM_RESTORE_PREPARE` and,
/// when this drops, on the matching `PM_POST_*`. The one subscriber is the hwrng
/// feeder (`hwrng_pm_notifier`, drivers/char/hw_random/core.c).
pub(crate) struct SleepNotifiers;

impl SleepNotifiers {
    pub(crate) async fn prepare() -> Self {
        // Before the first await: a caller dropped in it gets the undo.
        let notified = Self;
        narf_crypto::hwrng::pm_suspend_prepare().await;
        notified
    }

    /// [`Self::prepare`] for `software_resume`, an initcall.
    pub(crate) fn prepare_sync() -> Self {
        narf_crypto::hwrng::pm_suspend_prepare_sync();
        Self
    }
}

impl Drop for SleepNotifiers {
    fn drop(&mut self) {
        narf_crypto::hwrng::pm_post_suspend();
    }
}

/// `suspend_prepare` to `suspend_finish` around `enter`, the part that takes the
/// devices and the platform down: freeze the tasks, prepare the firmware that
/// needs interrupts, and undo both. The caller has claimed the transition, and
/// `enter` leaves the phase at `Idle` on every edge, as this does.
///
/// The order is hibernation's: the freezable workqueues freeze only once the
/// preparation, which may queue work, is done.
pub(crate) async fn suspend_frozen(
    state: crate::system_pm::SystemSleepState,
    enter: impl FnOnce() -> Result<(), SuspendError>,
) -> Result<(), SuspendError> {
    use crate::suspend_stats::{self, SuspendStep};
    // `pm_notifier_call_chain_robust(PM_SUSPEND_PREPARE, PM_POST_SUSPEND)`;
    // the end follows the thaw on every way out, as in `suspend_finish`.
    let _notified = SleepNotifiers::prepare().await;
    // A failed freeze has thawed what it froze.
    if crate::freezer::freeze_processes().await.is_err() {
        suspend_stats::dpm_save_failed_step(SuspendStep::Freeze);
        set_phase(SuspendPhase::Idle);
        return Err(SuspendError::Aborted);
    }
    // suspend_prepare: `if (suspend_test(TEST_FREEZER)) goto Finish`
    // — thaw and report success, nothing else ran.
    if crate::pm_debug::suspend_test(crate::pm_debug::PmTestLevel::Freezer) {
        set_phase(SuspendPhase::ThawingUserspace);
        crate::freezer::thaw_processes();
        set_phase(SuspendPhase::Idle);
        return Ok(());
    }
    let transition = crate::system_pm::prepare_async_system_pm_for(state).await;
    let result = if !transition.succeeded() {
        suspend_stats::prepare_failed(&transition);
        Err(SuspendError::Aborted)
    } else if crate::freezer::freeze_kernel_threads().await.is_err() {
        suspend_stats::dpm_save_failed_step(SuspendStep::Freeze);
        Err(SuspendError::Aborted)
    } else {
        let result = enter();
        crate::freezer::thaw_kernel_threads();
        // `enter` has released the claim.
        let _ = transition.resume().await;
        crate::freezer::thaw_processes();
        return result;
    };
    // A failing hook owns its own rollback; unwind every preceding successful
    // one in forward-registration order before allowing a retry. No synchronous
    // driver has been quiesced at this point.
    let _ = transition.resume().await;
    set_phase(SuspendPhase::ResumingDrivers);
    set_phase(SuspendPhase::ThawingUserspace);
    crate::freezer::thaw_processes();
    set_phase(SuspendPhase::Idle);
    result
}

/// `suspend_devices_and_enter(PM_SUSPEND_MEM)` for a caller that already
/// holds the sleep transition: hibernation's `power_down` in
/// `HIBERNATION_SUSPEND` mode, with the image on disk. Leaves the phase at
/// `Idle`, as the S3 core does on every edge.
pub(crate) fn suspend_devices_and_enter_claimed(
    cap: &Cap<Power, narf_capabilities::Invoke>,
) -> Result<(), SuspendError> {
    suspend_after_claim(cap)
}

/// The original interrupt-gated platform/device phase after the caller has
/// claimed [`PHASE`].  Both public entry points reach this function; keeping
/// the claim outside it prevents another synchronous caller from racing an
/// asynchronous firmware prepare.
fn suspend_after_claim(cap: &Cap<Power, narf_capabilities::Invoke>) -> Result<(), SuspendError> {
    if let Err(error) = cap.invoke(NoopOp) {
        // `suspend_async` may have awaited long enough for a revocation after
        // it claimed the transition.  This is still before any device-PM
        // callback, so release the phase directly.
        PHASE.store(SuspendPhase::Idle as u8, Ordering::Release);
        return Err(error.into());
    }
    if crate::suspend_stats::wakeup_pending_abort() {
        PHASE.store(SuspendPhase::Idle as u8, Ordering::Release);
        return Err(SuspendError::Aborted);
    }
    let _transition = crate::device_pm::TransitionTask::enter();
    // acpi_suspend_begin: ACPI S3 is the target while the devices suspend
    // (PCI chooses D-states and arms wake for it) until acpi_pm_end.
    #[cfg(target_arch = "x86_64")]
    let _acpi =
        crate::acpi_device_pm::AcpiPmTransition::begin(crate::acpi_device_pm::ACPI_STATE_S3);
    PHASE.store(SuspendPhase::QuiescingDrivers as u8, Ordering::Release);
    // suspend_devices_and_enter: dpm_suspend_start stops at the first device
    // that fails (an outstanding DMA/mailbox transaction never powers off);
    // Recover_platform -> Resume_devices' dpm_resume_end then resumes the
    // devices that did suspend before returning to the caller, who can retry
    // later.
    if !crate::device_pm::suspend_all_devices().ok() {
        PHASE.store(SuspendPhase::ResumingDrivers as u8, Ordering::Release);
        let _ = crate::device_pm::resume_all_devices();
        PHASE.store(SuspendPhase::Idle as u8, Ordering::Release);
        return Err(SuspendError::Aborted);
    }
    // suspend_devices_and_enter: `if (suspend_test(TEST_DEVICES))
    // goto Resume_devices` — devices suspended, wait, resume them,
    // report success.
    if crate::pm_debug::suspend_test(crate::pm_debug::PmTestLevel::Devices) {
        PHASE.store(SuspendPhase::ResumingDrivers as u8, Ordering::Release);
        let _ = crate::device_pm::resume_all_devices();
        PHASE.store(SuspendPhase::Idle as u8, Ordering::Release);
        return Ok(());
    }
    // Blank the framebuffer + park the console hook so the FB
    // driver can repaint cleanly on resume.
    invoke_fb_suspend();
    // `if (suspend_test(TEST_PLATFORM)) goto Finish`: the platform
    // prepare above (ACPI transition begun, framebuffer blanked)
    // ran; the platform-off step does not.
    if crate::pm_debug::suspend_test(crate::pm_debug::PmTestLevel::Platform) {
        PHASE.store(SuspendPhase::ResumingDrivers as u8, Ordering::Release);
        let _ = crate::device_pm::resume_all_devices();
        invoke_fb_resume();
        PHASE.store(SuspendPhase::Idle as u8, Ordering::Release);
        return Ok(());
    }
    // Nonboot-CPU phase (#4086): Linux disable_nonboot_cpus()
    // before syscore; pm_test processors aborts after it.
    if crate::nonboot_cpu::disable_nonboot_cpus(true).is_err() {
        PHASE.store(SuspendPhase::ResumingDrivers as u8, Ordering::Release);
        let _ = crate::device_pm::resume_all_devices();
        invoke_fb_resume();
        PHASE.store(SuspendPhase::Idle as u8, Ordering::Release);
        return Err(SuspendError::Aborted);
    }
    if crate::pm_debug::suspend_test(crate::pm_debug::PmTestLevel::Processors) {
        crate::nonboot_cpu::enable_nonboot_cpus();
        PHASE.store(SuspendPhase::ResumingDrivers as u8, Ordering::Release);
        let _ = crate::device_pm::resume_all_devices();
        invoke_fb_resume();
        PHASE.store(SuspendPhase::Idle as u8, Ordering::Release);
        return Ok(());
    }
    // Syscore phase (#4086): after devices + platform prepare,
    // before platform-off — Linux `syscore_suspend()` in
    // `suspend_devices_and_enter`. A failing op has already
    // rolled syscore back; unwind devices and abort.
    if crate::syscore::syscore_suspend().is_err() {
        crate::nonboot_cpu::enable_nonboot_cpus();
        PHASE.store(SuspendPhase::ResumingDrivers as u8, Ordering::Release);
        let _ = crate::device_pm::resume_all_devices();
        invoke_fb_resume();
        PHASE.store(SuspendPhase::Idle as u8, Ordering::Release);
        return Err(SuspendError::Aborted);
    }
    // `if (suspend_test(TEST_CORE)) goto Resume_devices`:
    // syscore suspended, wait, resume syscore then devices.
    if crate::pm_debug::suspend_test(crate::pm_debug::PmTestLevel::Core) {
        crate::syscore::syscore_resume();
        crate::nonboot_cpu::enable_nonboot_cpus();
        PHASE.store(SuspendPhase::ResumingDrivers as u8, Ordering::Release);
        let _ = crate::device_pm::resume_all_devices();
        invoke_fb_resume();
        PHASE.store(SuspendPhase::Idle as u8, Ordering::Release);
        return Ok(());
    }
    PHASE.store(SuspendPhase::SyncingCache as u8, Ordering::Release);
    PHASE.store(SuspendPhase::SavingCpuState as u8, Ordering::Release);
    PHASE.store(SuspendPhase::PlatformOff as u8, Ordering::Release);

    // Real platform suspend, when armed and supported. The
    // arm_s3_resume() path saves CPU state, programs the FACS
    // waking vector, fans out device suspend, and writes PM1
    // SLP_TYP|SLP_EN. It only returns when the wake trampoline +
    // longjmp bring control back here.
    //
    // Two routes both gate the PM1 write:
    //   - `REAL_SLEEP_ARMED` — kernel-test harness back-door.
    //   - `PRODUCTION_S3_ENABLED` — user opt-in after on-silicon
    //     validation (either via `enable_production_s3()` or
    //     via the `S3_VALIDATED` boot-cmdline token).
    //
    // Either flag set authorises entering arm_s3_resume(); the
    // inner check inside arm_s3_resume() then validates the
    // dynamic side (resume vectors resolved, FACS armable).
    #[cfg(target_arch = "x86_64")]
    {
        if s3_supported() && s3_armed() {
            match enter_s3_prepared(cap) {
                Ok(()) => {
                    crate::syscore::syscore_resume();
                    crate::nonboot_cpu::enable_nonboot_cpus();
                    PHASE.store(SuspendPhase::ResumingDrivers as u8, Ordering::Release);
                    let _ = crate::device_pm::resume_all_devices();
                    invoke_fb_resume();
                    restore_irq_masks();
                    PHASE.store(SuspendPhase::ThawingUserspace as u8, Ordering::Release);
                    PHASE.store(SuspendPhase::Idle as u8, Ordering::Release);
                    return Ok(());
                }
                Err(e) => {
                    // arm_s3_resume failed before PM1 — fall through
                    // to the ping-pong unwind so phase observers see
                    // a clean return-to-Idle.
                    PHASE.store(SuspendPhase::RestoringCpuState as u8, Ordering::Release);
                    crate::syscore::syscore_resume();
                    crate::nonboot_cpu::enable_nonboot_cpus();
                    PHASE.store(SuspendPhase::ResumingDrivers as u8, Ordering::Release);
                    let _ = crate::device_pm::resume_all_devices();
                    invoke_fb_resume();
                    restore_irq_masks();
                    PHASE.store(SuspendPhase::ThawingUserspace as u8, Ordering::Release);
                    PHASE.store(SuspendPhase::Idle as u8, Ordering::Release);
                    return Err(e);
                }
            }
        }
    }

    // The entries refuse an unavailable state, so this is a `pm_test` level
    // that has no test point on this path, or a gate that closed meanwhile.
    // Undo everything without sleeping.
    PHASE.store(SuspendPhase::RestoringCpuState as u8, Ordering::Release);
    crate::syscore::syscore_resume();
    crate::nonboot_cpu::enable_nonboot_cpus();
    PHASE.store(SuspendPhase::ResumingDrivers as u8, Ordering::Release);
    let _resume_report = crate::device_pm::resume_all_devices();
    invoke_fb_resume();
    PHASE.store(SuspendPhase::ThawingUserspace as u8, Ordering::Release);
    PHASE.store(SuspendPhase::Idle as u8, Ordering::Release);
    Err(SuspendError::NotImplemented)
}

/// Store the current phase. `pub(crate)` for the same reason as
/// [`claim_suspend_transition`]: the s2idle path walks the identical
/// phase progression and must publish to the same observable.
pub(crate) fn set_phase(phase: SuspendPhase) {
    PHASE.store(phase as u8, Ordering::Release);
}

/// Snapshot the current phase.
#[inline]
pub fn current_phase() -> SuspendPhase {
    let v = PHASE.load(Ordering::Acquire);
    // Safety: we only ever store valid discriminants.
    // SAFETY: Valid memory or trusted environment
    unsafe { core::mem::transmute(v) }
}

/// Test helper.
#[doc(hidden)]
pub fn __test_reset() {
    PHASE.store(SuspendPhase::Idle as u8, Ordering::Release);
    REAL_SLEEP_ARMED.store(false, Ordering::Release);
    PRODUCTION_S3_ENABLED.store(false, Ordering::Release);
}

// ── ACPI S3 platform primitive (x86_64) ─────────────────────────────

/// SLP_TYP values for `\_S3_`. ACPI returns a 4-element Package whose
/// elements 0 and 1 are `SLP_TYPa` and `SLP_TYPb`.
#[derive(Copy, Clone, Debug, Default)]
pub struct S3SlpTyp {
    pub slp_typ_a: u8,
    pub slp_typ_b: u8,
}

/// Look up the `\_S3_` named object in the AML namespace and decode
/// the first two integers as `(SLP_TYPa, SLP_TYPb)`. Returns `None`
/// when the namespace lacks `\_S3_` (platform doesn't support S3).
pub fn s3_slp_typ() -> Option<S3SlpTyp> {
    sleep_slp_typ("\\_S3_")
}

/// `acpi_get_sleep_type_data(ACPI_STATE_S0)`: `\_S0_`'s SLP_TYPa / b
/// (`acpi_gbl_sleep_type_a_s0`), `None` without it.
pub fn s0_slp_typ() -> Option<S3SlpTyp> {
    sleep_slp_typ("\\_S0_")
}

fn sleep_slp_typ(name: &str) -> Option<S3SlpTyp> {
    // `\_Sx_` is a Name(Package(...)), not a Method, so
    // `evaluate_method` won't find it. Read it via the namespace
    // node value when the AML walker decoded it as a flat Package;
    // otherwise re-evaluate the body via the eval entry point.
    let node = narf_aml::find_node(name)?;
    if let Some(narf_aml::NameValue::Unparsed { offset, length }) = node.value {
        // Re-walk the package bytes via the evaluator.
        let mut buf = alloc::vec![0u8; length];
        let copied = narf_aml::copy_aml_bytes(offset, &mut buf);
        if copied < length {
            return None;
        }
        // Lean on the eval crate's Package decoder by wrapping the
        // bytes as a method body and asking it to evaluate. That
        // requires a synthetic method node — the simpler path here
        // is to parse the package by hand: PackageOp byte (0x12),
        // PkgLength, NumElements, then each element as a small
        // integer.
        return parse_s3_package(&buf);
    }
    None
}

fn parse_s3_package(buf: &[u8]) -> Option<S3SlpTyp> {
    // PackageOp = 0x12. Some firmwares wrap the package directly;
    // the AML walker stored the bytes starting at the body, so the
    // first byte may be PackageOp or already past it.
    if buf.is_empty() {
        return None;
    }
    let mut idx = 0;
    if buf[idx] == 0x12 {
        idx += 1;
    }
    // PkgLength: first byte's high two bits encode (followCount).
    if idx >= buf.len() {
        return None;
    }
    let lead = buf[idx];
    let follow = (lead >> 6) as usize;
    let len_bytes = 1 + follow;
    if idx + len_bytes > buf.len() {
        return None;
    }
    idx += len_bytes;
    // NumElements (1 byte).
    if idx >= buf.len() {
        return None;
    }
    let n = buf[idx];
    if n < 2 {
        return None;
    }
    idx += 1;
    // Element 0 + 1 — small integers encoded as ZeroOp / OneOp /
    // ByteOp(0x0A) byte / ones-op. Decode the two simplest forms.
    let read_int = |buf: &[u8], i: &mut usize| -> Option<u8> {
        if *i >= buf.len() {
            return None;
        }
        let op = buf[*i];
        *i += 1;
        match op {
            0x00 => Some(0),    // ZeroOp
            0x01 => Some(1),    // OneOp
            0xFF => Some(0xFF), // OnesOp (treat as 7)
            0x0A => {
                // ByteOp
                if *i >= buf.len() {
                    return None;
                }
                let v = buf[*i];
                *i += 1;
                Some(v)
            }
            _ if op < 0x10 => Some(op), // Some firmwares emit raw 0..=7 inline
            _ => None,
        }
    };
    let a = read_int(buf, &mut idx)?;
    let b = read_int(buf, &mut idx)?;
    Some(S3SlpTyp {
        slp_typ_a: a & 0x7,
        slp_typ_b: b & 0x7,
    })
}

/// Whether S3 is supported on this platform: `\_S3_` parses cleanly
/// and the FADT exposes a usable PM1A_CNT_BLK.
pub fn s3_supported() -> bool {
    if s3_slp_typ().is_none() {
        return false;
    }
    #[cfg(target_arch = "x86_64")]
    {
        narf_acpi::fadt_pm()
            .map(|p| p.pm1a_cnt != 0)
            .unwrap_or(false)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

/// Either the test back-door or the production opt-in authorises the PM1
/// sleep write.
fn s3_armed() -> bool {
    REAL_SLEEP_ARMED.load(Ordering::Acquire) || PRODUCTION_S3_ENABLED.load(Ordering::Acquire)
}

/// Whether S3 can be entered now (Linux `suspend_ops->valid(PM_SUSPEND_MEM)`,
/// `acpi_suspend_state_valid`): the platform supports it and the sleep write
/// is armed, or a `pm_test` level is set, whose run ends before that write.
/// Every entry refuses the state while it is `false`, before a task or a
/// device is touched.
pub fn s3_available() -> bool {
    s3_supported() && (s3_armed() || crate::pm_debug::testing())
}

/// Set when the kernel-test harness has decided it's safe to run the
/// PM1 sleep write (the test will reset CPU state before observing
/// post-suspend behaviour, or it's running under a hypervisor whose
/// "S3" is a no-op). Production callers leave this at `false`.
static REAL_SLEEP_ARMED: AtomicBool = AtomicBool::new(false);

/// Arm the real PM1 sleep-write path. **Test/TCB-only** — production
/// paths should evolve through `suspend()` once the resume trampoline
/// lands, not flip this directly.
#[doc(hidden)]
pub fn __test_arm_real_sleep() {
    REAL_SLEEP_ARMED.store(true, Ordering::Release);
}

// ── Production S3 opt-in gate ───────────────────────────────────────
//
// `__test_arm_real_sleep` is the test-harness back-door — it goes
// straight to PM1 SLP_EN, which is the dangerous path until the
// resume trampoline has been validated on real silicon. To let
// userspace turn S3 on after they've manually verified the resume
// chain works on their box, we expose a separate
// `enable_production_s3()` gate. It does NOT flip the same flag
// the test harness uses; it sets `PRODUCTION_S3_ENABLED`, which
// the production suspend() path checks as a *separate* condition
// from REAL_SLEEP_ARMED.
//
// Default: off. Userspace opt-in only after on-silicon validation.
// There's also an env / cmdline path: a `S3_VALIDATED` boot
// argument flips it at init time. Either route enables the
// production code path; both can co-exist.

static PRODUCTION_S3_ENABLED: AtomicBool = AtomicBool::new(false);

/// Userspace opt-in: enable the production S3 path after on-
/// silicon validation has confirmed the resume trampoline works.
/// Returns the previous value so callers can detect double-arms.
///
/// Cap-gated on the same `Cap<Power, narf_capabilities::Invoke>`
/// that drives the `suspend()` entry point. Revoking the cap will
/// not auto-disable — call [`disable_production_s3`] explicitly.
pub fn enable_production_s3(
    cap: &Cap<Power, narf_capabilities::Invoke>,
) -> Result<bool, SuspendError> {
    cap.invoke(NoopOp)?;
    let prev = PRODUCTION_S3_ENABLED.swap(true, Ordering::AcqRel);
    Ok(prev)
}

/// Userspace turn-off. Symmetric with [`enable_production_s3`].
pub fn disable_production_s3(
    cap: &Cap<Power, narf_capabilities::Invoke>,
) -> Result<bool, SuspendError> {
    cap.invoke(NoopOp)?;
    let prev = PRODUCTION_S3_ENABLED.swap(false, Ordering::AcqRel);
    Ok(prev)
}

/// Query whether the production S3 gate is open. Lock-free read.
pub fn production_s3_enabled() -> bool {
    PRODUCTION_S3_ENABLED.load(Ordering::Acquire)
}

/// Boot-time flip from the kernel cmdline: the bare word
/// `S3_VALIDATED`. The `sleep-state-gates` initcall calls this with
/// the kernel command line. No cap-check because it runs in the
/// boot-time TCB before user authorities exist.
pub fn boot_apply_s3_validated_flag(boot_cmdline: &str) -> bool {
    if narf_boot::KernelCmdline::new(boot_cmdline).has_flag("S3_VALIDATED") {
        PRODUCTION_S3_ENABLED.store(true, Ordering::Release);
        true
    } else {
        false
    }
}

#[doc(hidden)]
pub fn __test_reset_production_s3() {
    PRODUCTION_S3_ENABLED.store(false, Ordering::Release);
}

// ── Console / FB blank hook ─────────────────────────────────────────
//
// On S3 entry the framebuffer driver must blank its scanout +
// detach the kernel console from the FB hook so a post-resume
// repaint can come from the saved framebuffer rather than half-
// painted glyphs left over from pre-suspend prints. Mirrors
// Linux's `drivers/video/fbdev/core/fbcon.c::fbcon_suspend` shape
// where the FB driver registers a per-class suspend/resume pair
// against the PM subsystem.
//
// `power/` itself can't reach into the FB — it would create a
// circular dep (graphics already depends on power for the runtime
// PM trait). Instead we expose two hook slots the graphics
// subsystem registers at boot.

use core::sync::atomic::AtomicUsize;

static FB_SUSPEND_HOOK: AtomicUsize = AtomicUsize::new(0);
static FB_RESUME_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Type of the FB suspend / resume hook the graphics layer
/// installs. No args, no errors — the FB driver does its own
/// internal state-machine and either succeeds or logs.
pub type FbPmHook = extern "C" fn();

/// Install the FB suspend + resume hook pair. Idempotent.
/// Graphics-layer boot calls this after `set_fb_hook` succeeds.
pub fn set_fb_pm_hooks(suspend: FbPmHook, resume: FbPmHook) {
    FB_SUSPEND_HOOK.store(suspend as usize, Ordering::Release);
    FB_RESUME_HOOK.store(resume as usize, Ordering::Release);
}

/// Run the FB suspend hook if installed. Called by the suspend
/// phase machinery after device fan-out but before the PM1 write.
pub fn invoke_fb_suspend() {
    let h = FB_SUSPEND_HOOK.load(Ordering::Acquire);
    if h != 0 {
        // SAFETY: hook was a valid `extern "C" fn` when registered.
        let f: FbPmHook = unsafe { core::mem::transmute(h) };
        f();
    }
}

/// Run the FB resume hook if installed. Called by the resume
/// fan-out after device_pm::resume_all_devices().
pub fn invoke_fb_resume() {
    let h = FB_RESUME_HOOK.load(Ordering::Acquire);
    if h != 0 {
        // SAFETY: hook was a valid `extern "C" fn` when registered.
        let f: FbPmHook = unsafe { core::mem::transmute(h) };
        f();
    }
}

/// Whether the FB hook pair is installed. Diagnostic.
pub fn fb_pm_hooks_installed() -> bool {
    FB_SUSPEND_HOOK.load(Ordering::Acquire) != 0 && FB_RESUME_HOOK.load(Ordering::Acquire) != 0
}

#[doc(hidden)]
pub fn __test_reset_fb_pm_hooks() {
    FB_SUSPEND_HOOK.store(0, Ordering::Release);
    FB_RESUME_HOOK.store(0, Ordering::Release);
}

/// Test helper: parse a `\_S3_` package body. Used by the smoke test
/// to exercise the package-byte decoder without a live AML namespace.
#[doc(hidden)]
pub fn __test_parse_s3(buf: &[u8]) -> Option<S3SlpTyp> {
    parse_s3_package(buf)
}

/// Compatibility entry point for the complete suspend/resume orchestrator.
/// Uses the same capability, driver-quiesce and platform validation as `suspend`.
#[cfg(target_arch = "x86_64")]
pub fn arm_s3_resume(cap: &Cap<Power, narf_capabilities::Invoke>) -> Result<(), SuspendError> {
    suspend(cap)
}

/// Copy the real-mode S3 wake stub to phys 0x8000 and patch its
/// parameter block with the live PML4 phys and `s3_wake_entry`'s
/// kernel virtual address, for firmware that implements only the
/// legacy 32-bit `FirmwareWakingVector`.
///
/// Refuses (`SuspendError::Aborted`, before touching memory) when
/// the PML4 is at or above 4 GiB: the stub loads CR3 with a 32-bit
/// `mov`, which zero-extends, so a PML4 above 4 GiB is
/// unrepresentable on the 32-bit path. The caller then refuses to
/// sleep rather than arming a vector that cannot wake.
///
/// The copy overwrites the AP trampoline blob at 0x8000, which is
/// dead after bring-up. The stub's own GDT is self-contained, and
/// `s3_wake_entry` reloads the kernel GDT on entry, so no GDT
/// state survives the copy.
#[cfg(target_arch = "x86_64")]
pub(crate) fn install_real_mode_wake_stub(
    pml4_phys: u64,
    wake_entry_virt: u64,
) -> Result<(), SuspendError> {
    use narf_arch::x86_64::s3_resume;
    // 4 GiB rule: the stub's 32-bit `mov cr3, eax` zero-extends.
    if pml4_phys >= (1 << 32) {
        return Err(SuspendError::Aborted);
    }
    let blob = s3_resume::real_mode_wake_stub();
    if blob.len() as u64 > s3_resume::REAL_MODE_WAKE_STUB_MAX_LEN {
        return Err(SuspendError::Aborted);
    }
    let cr3_off = s3_resume::real_mode_wake_stub_param_cr3_offset();
    let entry_off = s3_resume::real_mode_wake_stub_param_entry_offset();
    if cr3_off + 8 > blob.len() || entry_off + 8 > blob.len() {
        return Err(SuspendError::Aborted);
    }
    // SAFETY: the stub window at 0x8000 is the AP trampoline page,
    // dead after bring-up; the suspend path owns it for the sleep.
    // The copy is byte-exact from the linked blob, and the two
    // parameter writes land inside the blob (checked above).
    // SAFETY: Valid memory or trusted environment
    unsafe {
        let dst =
            narf_memory::PhysAddr::new(s3_resume::REAL_MODE_WAKE_STUB_PHYS).kernel_mut_ptr::<u8>();
        core::ptr::copy_nonoverlapping(blob.as_ptr(), dst, blob.len());
        let cr3_p =
            narf_memory::PhysAddr::new(s3_resume::REAL_MODE_WAKE_STUB_PHYS + cr3_off as u64)
                .kernel_mut_ptr::<u64>();
        cr3_p.write_unaligned(pml4_phys);
        let entry_p =
            narf_memory::PhysAddr::new(s3_resume::REAL_MODE_WAKE_STUB_PHYS + entry_off as u64)
                .kernel_mut_ptr::<u64>();
        entry_p.write_unaligned(wake_entry_virt);
    }
    Ok(())
}

/// The IOAPIC entries [`enter_s3_prepared`] saved (`ioapic_suspend`).
#[cfg(target_arch = "x86_64")]
static S3_IOAPIC: narf_lib::sync::IrqSafeSpinLock<
    narf_lib::tcb_arena::TcbVec<narf_acpi::ioapic::SavedEntry>,
> = narf_lib::sync::IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// `ioapic_resume`: the sleep lost the redirection tables; write back what
/// [`enter_s3_prepared`] saved. Runs in the wake continuation, on the only
/// CPU, with interrupts off.
#[cfg(target_arch = "x86_64")]
pub(crate) fn restore_ioapic() {
    let saved = core::mem::take(&mut *S3_IOAPIC.lock());
    // SAFETY: the IOAPICs this kernel saved, interrupts off.
    unsafe { narf_acpi::ioapic::restore_all(&saved) };
}

/// Called only after the outer orchestrator successfully quiesced all drivers.
#[cfg(target_arch = "x86_64")]
fn enter_s3_prepared(cap: &Cap<Power, narf_capabilities::Invoke>) -> Result<(), SuspendError> {
    cap.invoke(NoopOp)?;
    let slp = s3_slp_typ().ok_or(SuspendError::NotImplemented)?;
    // `ioapic_suspend`, before the vectors below are masked: 8 IOAPICs of up
    // to 256 pins.
    let mut ioapic = alloc::vec::Vec::with_capacity(8 * 256);
    // SAFETY: the IOAPICs this kernel mapped are live.
    unsafe { narf_acpi::ioapic::save_all(&mut ioapic) };
    *S3_IOAPIC.lock() = ioapic.into_iter().collect();
    // Snapshot CPU state.
    // SAFETY: caller is on the boot CPU with interrupts gated as
    // part of the suspend phase machinery.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        narf_arch::x86_64::s3_resume::save_resume_context();
        // Save the LAPIC LVTs / TPR / SVR / timer state so the
        // resume hook can restore them before drivers start
        // expecting timer ticks.
        narf_arch::x86_64::s3_resume::save_lapic_state();
    }
    // Stamp the pre-suspend TSC so the resume hook can detect a
    // backwards jump and propagate to the timekeeping subsystem.
    snapshot_tsc_pre_suspend();
    // Snapshot every IRQ vector's pre-suspend mask state and mask all but
    // the wake sources (`suspend_device_irqs`, which leaves the SCI on): the
    // firmware wakes the machine once it sleeps, but an event before that,
    // such as the RTC's alarm, must still end the suspend.
    let _ = snapshot_and_mask_irqs(&crate::s2idle::wake_irq_allowlist());
    // setjmp the caller. On wake we'll re-enter via longjmp with
    // S3_RESUMED_SENTINEL.
    let mut jmp_snapshot = narf_arch::x86_64::setjmp::JmpBuf::default();
    // SAFETY: jmp_snapshot lives on this stack frame through the
    // PM1 write + the wake path's longjmp.
    // SAFETY: Valid memory or trusted environment
    let r = unsafe { narf_arch::x86_64::setjmp::setjmp(&mut jmp_snapshot as *mut _) };
    if r == narf_arch::x86_64::s3_resume::S3_RESUMED_SENTINEL {
        narf_scheduler::cache_allocation::cpu_state_lost();
        // We came back via the wake trampoline (only possible past the
        // production / test gate below, which is the only way to sleep).
        // acpi_suspend_enter: acpi_leave_sleep_state_prep; then
        // acpi_pm_finish: acpi_disable_wakeup_devices and
        // acpi_leave_sleep_state.
        acpi_leave_sleep_state_s3();
        // Device fan-out already ran in the continuation; just unwind.
        PHASE.store(SuspendPhase::ThawingUserspace as u8, Ordering::Release);
        PHASE.store(SuspendPhase::Idle as u8, Ordering::Release);
        return Ok(());
    }
    // Stash the JmpBuf where the wake continuation can find it.
    *narf_arch::x86_64::s3_resume::S3_CALLER_JMP.lock() = jmp_snapshot;
    // Resolve virt→phys via the active page tables. Both the
    // trampoline entry AND the ResumeContext static need their
    // phys addresses because firmware's CR3 (on wake) doesn't
    // have the kernel high-half mapping.
    //
    // CR3's low 12 bits encode flags / PCID; mask them off to get
    // the PML4 phys.
    // SAFETY: we're on the boot CPU at CPL=0; reading CR3 is
    // unconditionally legal.
    // SAFETY: Valid memory or trusted environment
    let cr3 = unsafe { narf_arch::x86_64::cr::read_cr3() } & !0xFFFu64;
    let pml4_phys = narf_memory::PhysAddr::new(cr3);
    let entry_virt = narf_arch::x86_64::s3_resume::s3_wake_entry as usize as u64;
    let ctx_virt = narf_arch::x86_64::s3_resume::resume_context_static_addr() as u64;
    // SAFETY: `pml4_phys` is the active CR3 we just read on the boot
    // CPU, so its PML4 page is identity-reachable as `translate`
    // requires; `entry_virt` is a kernel function address.
    // SAFETY: Valid memory or trusted environment
    let entry_phys = match unsafe {
        narf_memory::x86_64::paging::translate(pml4_phys, narf_memory::VirtAddr::new(entry_virt))
    } {
        Some(p) => p.raw() | (entry_virt & 0xFFF),
        None => return Err(SuspendError::Aborted),
    };
    // SAFETY: same active CR3 PML4 (identity-reachable per `translate`);
    // `ctx_virt` is the kernel-resident `ResumeContext` static address.
    // SAFETY: Valid memory or trusted environment
    let ctx_phys = match unsafe {
        narf_memory::x86_64::paging::translate(pml4_phys, narf_memory::VirtAddr::new(ctx_virt))
    } {
        Some(p) => p.raw() | (ctx_virt & 0xFFF),
        None => return Err(SuspendError::Aborted),
    };
    // Stash the ctx phys so the trampoline's RIP-relative lookup
    // can find ResumeContext post-CR3-restore. (Pre-CR3 the
    // trampoline's RIP-relative access to RESUME_CONTEXT_PHYS
    // itself relies on firmware's identity-mapping of low 4 GiB,
    // which OVMF + modern AMI BIOS preserve across S3.)
    narf_arch::x86_64::s3_resume::set_resume_context_phys(ctx_phys);
    // SAFETY: trampoline is a `naked extern "C" fn`; its phys is
    // stable for the kernel lifetime, and the firmware
    // identity-maps that page through the wake handoff.
    // SAFETY: Valid memory or trusted environment
    if unsafe { narf_acpi::arm_s3_waking_vector(entry_phys) }.is_err() {
        // Either the FACS hasn't been parsed (no `\_S3_` chain on
        // this platform), or the firmware does not advertise the
        // ACPI 4.0 64-bit wake environment
        // (`FACS.Flags.64BIT_WAKE_SUPPORTED_F`). Fall back to the
        // legacy 32-bit `FirmwareWakingVector`: install the
        // real-mode stub at phys 0x8000 and arm that slot instead.
        // `arm_s3_waking_vector` validates before writing, so a
        // failed 64-bit arm leaves the FACS clean for this one.
        // Either arm failing means we cannot wake — refuse to
        // sleep.
        install_real_mode_wake_stub(cr3, entry_virt)?;
        // SAFETY: `REAL_MODE_WAKE_STUB_PHYS` (0x8000) is below 1 MiB
        // and the stub was just installed there by
        // `install_real_mode_wake_stub` above; the arm validates the
        // parsed FACS and refuses with `FacsNotParsed` before writing.
        // SAFETY: Valid memory or trusted environment
        if unsafe {
            narf_acpi::arm_s3_waking_vector_real_mode(
                narf_arch::x86_64::s3_resume::REAL_MODE_WAKE_STUB_PHYS,
            )
        }
        .is_err()
        {
            return Err(SuspendError::Aborted);
        }
    }
    // The outer orchestrator already suspended the devices exactly once.
    PHASE.store(SuspendPhase::PlatformOff as u8, Ordering::Release);
    // `\_PTS(3)` — platform-specific quiesce AML.
    let _ = narf_aml::eval::evaluate_method("\\_PTS", &[narf_aml::Value::Integer(3)]);
    // Refuse the real PM1 write unless explicitly armed. Until
    // we've validated the trampoline on real silicon, this
    // returns NotImplemented rather than putting the box into a
    // state it can't recover from. Either the test back-door
    // (REAL_SLEEP_ARMED) or the production opt-in
    // (PRODUCTION_S3_ENABLED) authorises the PM1 write.
    if !s3_armed() {
        return Err(SuspendError::NotImplemented);
    }
    // Past the gate: Linux's acpi_sleep_prepare(S3) finishes
    // (acpi_enable_wakeup_devices: the wake mask of every prepared wake
    // device that reaches S3; \_SST(sleeping)), then
    // acpi_enter_sleep_state(S3) → acpi_hw_legacy_sleep: WAK_STS and all
    // status cleared, every GPE disabled, only the wake GPEs enabled, then
    // SLP_TYP and SLP_TYP | SLP_EN as two writes.
    let pm = crate::acpi_device_pm::AcpiPm::firmware();
    pm.acpi_enable_wakeup_devices(crate::acpi_device_pm::ACPI_STATE_S3);
    let _ = narf_aml::eval::evaluate_method("\\_SST", &[narf_aml::Value::Integer(3)]);
    // suspend_enter's last `pm_wakeup_pending`: entering the state clears the
    // event that would wake the machine.
    if narf_bus::wakeup_count::pm_wakeup_pending() {
        acpi_leave_sleep_state_s3();
        return Err(SuspendError::Aborted);
    }
    // `timekeeping_suspend`. Linux has it in the syscore suspend, before
    // acpi_suspend_enter; the AML above may sleep, which needs the clock.
    // The wake continuation (`s3_resume_hook_entry`) resumes it.
    crate::sleep_clock::timekeeping_suspend();
    // SAFETY: acpi_hw_legacy_sleep doesn't return on success — the CPU
    // stops fetching when SLP_EN latches; the wake path longjmps above.
    unsafe {
        narf_acpi::acpi_hw_legacy_sleep(slp.slp_typ_a, slp.slp_typ_b);
    }
    // The platform did not sleep, so the counter measures the time.
    let _ = narf_time::timekeeping_resume();
    // Reached only when the platform did not sleep: back to the runtime
    // GPE set (acpi_leave_sleep_state's restore) and no wake masks.
    acpi_leave_sleep_state_s3();
    Err(SuspendError::NotImplemented)
}

/// `acpi_leave_sleep_state_prep(ACPI_STATE_S3)` (`acpi_hw_legacy_wake_prep`:
/// SLP_TYP back to `\_S0_`), then `acpi_pm_finish`'s
/// `acpi_disable_wakeup_devices(ACPI_STATE_S3)` and
/// `acpi_leave_sleep_state(ACPI_STATE_S3)` (`acpi_hw_legacy_wake`:
/// `\_SST(waking)`, all GPEs off then the runtime ones on, `\_WAK(3)`,
/// WAK_STS cleared, the power and sleep buttons enabled, `\_SST(working)`).
/// Runs only after an S3 entry past the production / test gate.
#[cfg(target_arch = "x86_64")]
fn acpi_leave_sleep_state_s3() {
    let s0 = s0_slp_typ().map(|t| (t.slp_typ_a, t.slp_typ_b));
    // SAFETY: the wake path of the S3 state this kernel entered.
    unsafe { narf_acpi::acpi_hw_legacy_wake_prep(s0) };
    let pm = crate::acpi_device_pm::AcpiPm::firmware();
    pm.acpi_disable_wakeup_devices(crate::acpi_device_pm::ACPI_STATE_S3);
    // ACPI_SST_WAKING (2).
    let _ = narf_aml::eval::evaluate_method("\\_SST", &[narf_aml::Value::Integer(2)]);
    narf_acpi::acpi_hw_legacy_wake_restore_gpes();
    let _ = narf_aml::eval::evaluate_method("\\_WAK", &[narf_aml::Value::Integer(3)]);
    narf_acpi::acpi_hw_legacy_wake_fixed_events();
    // ACPI_SST_WORKING (1).
    let _ = narf_aml::eval::evaluate_method("\\_SST", &[narf_aml::Value::Integer(1)]);
}

/// Request S3 through the full suspend/resume pipeline, including driver
/// quiescing. Returns NotImplemented unless supported and explicitly armed.
pub fn s3_enter(cap: &Cap<Power, narf_capabilities::Invoke>) -> Result<(), SuspendError> {
    let result = suspend(cap);
    if result.is_ok() {
        crate::autosleep::on_resume();
    }
    result
}

// ── IRQ-source mask snapshot ────────────────────────────────────────
//
// On S3 entry every IRQ vector except wake-sources must be soft-
// masked so a spurious controller IRQ between PM1 SLP_EN latch and
// the actual sleep entry doesn't wake the system. On resume we
// restore each vector's prior mask state from the snapshot.
//
// Wake-sources are identified by `PMC.WAKE_STS` on AMD SoCs (the
// platform tells the OS which lines latched during sleep); on
// Intel they live in GPE blocks. We don't poll them here — the
// platform driver does — but we keep them unmasked through the
// snapshot/restore so when wake fires the LAPIC routes them to
// dispatch.
//
// Reference: Linux `kernel/irq/pm.c::suspend_device_irqs`.

/// Snapshot of the soft-mask state of every IRQ vector. Packed as
/// 4 × 64-bit words covering vectors 0..=255. Vectors 0..=31 are
/// CPU exceptions; we still snapshot them for parity but they're
/// never soft-maskable on real silicon (the kernel doesn't disable
/// exception delivery).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct IrqMaskSnapshot {
    pub words: [u64; 4],
}

impl IrqMaskSnapshot {
    /// True if vector `v` was masked at snapshot time.
    pub fn is_masked(&self, v: u8) -> bool {
        let (w, b) = ((v >> 6) as usize, v & 63);
        (self.words[w] >> b) & 1 == 1
    }

    /// Set the mask bit for vector `v`.
    pub fn set(&mut self, v: u8, masked: bool) {
        let (w, b) = ((v >> 6) as usize, v & 63);
        if masked {
            self.words[w] |= 1u64 << b;
        } else {
            self.words[w] &= !(1u64 << b);
        }
    }
}

/// Stored across suspend → resume so the resume-fan-out can put
/// each vector back into its pre-suspend mask state.
static IRQ_MASK_SAVED: [AtomicU64; 4] = [
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
];
static IRQ_MASK_HAS_SNAPSHOT: AtomicBool = AtomicBool::new(false);

/// Walk the IRQ dispatch table, snapshot every vector's mask state,
/// and soft-mask every vector outside the wake-source allowlist.
/// Returns the encoded snapshot for diagnostic / smoke use; the
/// kernel also stashes a copy in static storage for the resume
/// path to consume.
///
/// `wake_sources` is the set of vectors that must stay unmasked
/// across suspend (PMC wake lines, RTC alarm, lid switch). Empty
/// means "mask everything except non-maskable exceptions".
pub fn snapshot_and_mask_irqs(wake_sources: &[u8]) -> IrqMaskSnapshot {
    let mut snap = IrqMaskSnapshot::default();
    // Vectors 32..=255 are IRQs (vectors 0..=31 are CPU
    // exceptions — not soft-maskable).
    for v in 32u8..=255u8 {
        if narf_interrupts::is_masked(v) {
            snap.set(v, true);
        }
        if !wake_sources.contains(&v) {
            narf_interrupts::disable_irq(v);
        }
    }
    // Stash for the resume fan-out.
    for (i, w) in snap.words.iter().enumerate() {
        IRQ_MASK_SAVED[i].store(*w, Ordering::Release);
    }
    IRQ_MASK_HAS_SNAPSHOT.store(true, Ordering::Release);
    snap
}

/// Restore every vector's mask state from the snapshot taken by
/// [`snapshot_and_mask_irqs`]. Called from the resume fan-out
/// (post wake trampoline, post device_pm::resume_all_devices).
/// No-op if no snapshot is recorded.
pub fn restore_irq_masks() {
    if !IRQ_MASK_HAS_SNAPSHOT.load(Ordering::Acquire) {
        return;
    }
    let snap = IrqMaskSnapshot {
        words: [
            IRQ_MASK_SAVED[0].load(Ordering::Acquire),
            IRQ_MASK_SAVED[1].load(Ordering::Acquire),
            IRQ_MASK_SAVED[2].load(Ordering::Acquire),
            IRQ_MASK_SAVED[3].load(Ordering::Acquire),
        ],
    };
    for v in 32u8..=255u8 {
        if snap.is_masked(v) {
            narf_interrupts::disable_irq(v);
        } else {
            narf_interrupts::enable_irq(v);
        }
    }
    IRQ_MASK_HAS_SNAPSHOT.store(false, Ordering::Release);
}

#[doc(hidden)]
pub fn __test_reset_irq_snapshot() {
    for w in IRQ_MASK_SAVED.iter() {
        w.store(0, Ordering::Release);
    }
    IRQ_MASK_HAS_SNAPSHOT.store(false, Ordering::Release);
}

// ── TSC handling across S3 ──────────────────────────────────────────
//
// On most x86 silicon the TSC stops counting in S3 and resets on
// wake. Reads taken before suspend will be larger than reads taken
// after — that's a "backwards jump" relative to the kernel's wall-
// clock view. Linux marks the post-resume wall clock backwards-
// jump as expected (`clocksource_resume` + `tk_setup_internals`);
// we do the same here.
//
// The TSC re-calibration is the timekeeping subsystem's job
// (`narf_time::calibrate_clocks_with_source` via HPET cross-check);
// this module only records the pre-suspend TSC reading and
// exposes a "did we jump back?" predicate for diagnostics.

#[cfg(target_arch = "x86_64")]
static TSC_PRE_SUSPEND: AtomicU64 = AtomicU64::new(0);
#[cfg(target_arch = "x86_64")]
static TSC_BACKWARD_JUMP_DETECTED: AtomicBool = AtomicBool::new(false);

/// Snapshot the TSC just before SLP_EN latches. Stored for the
/// resume path to compare against — if the post-resume TSC is
/// less than the pre-suspend value, we record a backwards jump
/// (expected; not an error).
#[cfg(target_arch = "x86_64")]
pub fn snapshot_tsc_pre_suspend() {
    let v = narf_arch::x86_64::tsc::rdtsc();
    TSC_PRE_SUSPEND.store(v, Ordering::Release);
}

/// Compare the post-resume TSC against the pre-suspend snapshot.
/// Returns `true` if the TSC went backwards (typical S3 wake on
/// silicon that resets the TSC across sleep). Calling without a
/// prior snapshot returns `false`.
#[cfg(target_arch = "x86_64")]
pub fn check_tsc_post_resume() -> bool {
    let pre = TSC_PRE_SUSPEND.load(Ordering::Acquire);
    if pre == 0 {
        return false;
    }
    let now = narf_arch::x86_64::tsc::rdtsc();
    let jumped_back = now < pre;
    TSC_BACKWARD_JUMP_DETECTED.store(jumped_back, Ordering::Release);
    jumped_back
}

/// Whether the most recent resume detected a TSC backwards jump.
/// Diagnostic accessor for the boot log / a future
/// `/proc/suspend-stats` surface.
#[cfg(target_arch = "x86_64")]
pub fn tsc_backward_jump_detected() -> bool {
    TSC_BACKWARD_JUMP_DETECTED.load(Ordering::Acquire)
}

#[cfg(target_arch = "x86_64")]
#[doc(hidden)]
pub fn __test_reset_tsc_snapshot() {
    TSC_PRE_SUSPEND.store(0, Ordering::Release);
    TSC_BACKWARD_JUMP_DETECTED.store(false, Ordering::Release);
}

/// Test-only: inject a synthetic pre-suspend TSC value so the
/// backwards-jump detector can be exercised without an actual
/// sleep cycle. Production callers use [`snapshot_tsc_pre_suspend`].
#[cfg(target_arch = "x86_64")]
#[doc(hidden)]
pub fn __test_inject_pre_suspend_tsc(value: u64) {
    TSC_PRE_SUSPEND.store(value, Ordering::Release);
}
