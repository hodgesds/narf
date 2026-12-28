// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Hibernation (S4): Linux's `kernel/power/hibernate.c`. The plan of work
//! is `power/research/s4-hibernation-plan.md`. The key custody, the sealed
//! image format and the resume pipeline live in [`crate::suspend_service`].
//!
//! [`hibernate`] is Linux's `hibernate()`:
//! 1. Prepare the image file.
//! 2. Freeze the tasks; prepare the async system PM bracket for S4; freeze
//!    the kernel work.
//! 3. Preallocate the snapshot; run the devices' freeze callbacks.
//! 4. With interrupts off, capture the CPU state and take the snapshot.
//! 5. Thaw the devices to write the image, sealed under a TPM-enrolled
//!    slot. The TPM is one of those devices: it is suspended for the
//!    snapshot and again on the way down, whichever way that is.
//! 6. Run the devices' poweroff callbacks and power down; or, by
//!    `/sys/power/disk`, suspend with the image on disk (`suspend`, with the
//!    async bracket prepared again for that state),
//!    or read the image back and restore it at once (`test_resume`).
//!
//! The restored image comes back through step 4. It runs the restore
//! callbacks and thaws everything, and its caller sees `Ok(())`.
//!
//! [`software_resume`] is Linux's `software_resume`, a late initcall here
//! too, through the normal block and TPM drivers. It follows
//! `narf.resume=<device> narf.resume_offset=<block>` to the image and
//! verifies it whole. It then refuses a changed memory map, stages the
//! pages in frames the image does not use, quiesces the devices and jumps.
//! A refused or failed image boots on normally.
//!
//! Both run on the boot CPU and stop the others first. Each is parked
//! between polls with its queue intact and stopped (INIT), and restarted
//! afterwards, in the restored image or after a failure.

pub mod arch;
pub mod e2e;
pub mod image_file;
pub mod payload;
pub mod restore;
pub mod snapshot;

use alloc::string::String;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_capabilities::{Cap, Invoke, NoopOp};

use crate::device_pm;
use crate::freezer::{self, FreezeError};
use crate::suspend::{self, SuspendPhase};
use crate::suspend_service::{
    attempt_resume, AnchorError, BlockStore, ConsolePrompt, HwKeyEntropy, ImageStore,
    KeyCustodyAnchor, PolicyLevel, RecordedPolicy, ResumeRefusal, ServiceError, SuspendService,
    TpmAnchor, VerifiedResume,
};
use crate::system_pm::{self, SystemSleepState};
use crate::Power;

use self::arch::{ArchError, ArchRecord, Captured};
use self::image_file::{ExtentStore, ImageFileError, Locator, BLOCK};
use self::payload::{PayloadHeader, PayloadSource};
use self::restore::RestoreError;
use self::snapshot::SnapshotError;

/// The image file when `narf.hibernate_file=` names none.
pub const DEFAULT_IMAGE_PATH: &str = "/hibernate.img";

/// Room in the image file beyond the payload: the sealed header and
/// manifest, the hook region, and what the system allocates before the
/// snapshot.
const IMAGE_SLACK: u64 = 64 << 20;

/// The image file's path: `narf.hibernate_file=`, else [`DEFAULT_IMAGE_PATH`].
pub fn image_path() -> String {
    String::from(
        narf_boot::args()
            .value("narf.hibernate_file")
            .unwrap_or(DEFAULT_IMAGE_PATH),
    )
}

/// Set while a hibernation holds the CPU context, so the S3 wake
/// continuation, which the restore reuses, skips S3's device resume: the
/// restored [`hibernate`] runs the restore callbacks itself.
static RESTORING: AtomicBool = AtomicBool::new(false);

/// The image's protection: `narf.hibernate_policy=off` opts out of the TPM
/// seal. The key of such an image is public: its checks find damage, not a
/// forgery, and whoever can read or write the disk can read or replace the
/// image, as with a default Linux image. The default is TPM sealing. The
/// resuming boot must opt in too, or an unsealed image is refused.
pub fn policy() -> PolicyLevel {
    match narf_boot::args().value("narf.hibernate_policy") {
        Some("off") => PolicyLevel::Off,
        _ => PolicyLevel::Tpm,
    }
}

/// `hibernation_available`: whether `disk` is offered. This arch can
/// restore an image, and a TPM can wrap its key slot unless the policy
/// opted out.
pub fn available() -> bool {
    arch::SUPPORTED && (policy() == PolicyLevel::Off || TpmAnchor::production().is_some())
}

/// Whether the S3 wake path is resuming a hibernation image.
pub fn restoring_image() -> bool {
    RESTORING.load(Ordering::Acquire)
}

/// Why a hibernation did not happen. The system is running again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HibernateError {
    AuthorityRevoked,
    /// Another sleep transition is in progress.
    Busy,
    /// A wakeup event arrived while the filesystems were synced
    /// (`pm_sleep_fs_sync`'s `-EBUSY`).
    WakeupPending,
    /// Not running on the boot CPU, which the restore resumes on.
    NotBootCpu,
    /// This secondary CPU would not park between polls.
    SecondaryCpus(u32),
    /// Secondary CPUs are online and nothing can stop them.
    NoCpuHotplug,
    /// A firmware method that another task runs did not end.
    FirmwareBusy,
    /// No TPM for the image's key slot.
    NoTpm,
    ImageFile(ImageFileError),
    Freeze(FreezeError),
    /// A device's prepare, freeze or poweroff callback failed.
    Devices,
    Snapshot(SnapshotError),
    Arch(ArchError),
    Seal(ServiceError),
    /// `test_resume`: the image was written but reading it back and
    /// restoring it did not happen.
    TestResume(ResumeSkip),
}

/// A sleep claim released on every path out.
struct Claim;
impl Drop for Claim {
    fn drop(&mut self) {
        suspend::set_phase(SuspendPhase::Idle);
    }
}

/// `hibernate()`: snapshot the system into the image file and power down.
/// Returns `Ok(())` in the image, restored, and `Err` when the
/// hibernation stopped short with the system running.
pub async fn hibernate(cap: &Cap<Power, Invoke>) -> Result<(), HibernateError> {
    cap.invoke(NoopOp)
        .map_err(|_| HibernateError::AuthorityRevoked)?;
    if !arch::SUPPORTED {
        return Err(HibernateError::Arch(ArchError::NotImplemented));
    }
    // The restore resumes the saved context on the boot CPU, so the
    // snapshot must be taken there (Linux migrates to it).
    if narf_lib::percpu::current_cpu() != 0 {
        return Err(HibernateError::NotBootCpu);
    }
    let level = policy();
    let tpm = match level {
        PolicyLevel::Off => None,
        _ => Some(TpmAnchor::production().ok_or(HibernateError::NoTpm)?),
    };
    suspend::claim_suspend_transition().map_err(|_| HibernateError::Busy)?;
    let _claim = Claim;

    // Size the file for what is in use now, with room to grow.
    let ranges = narf_memory::frame::saveable_ram_ranges();
    let mut in_use = 0u64;
    for &(start, end) in &ranges {
        narf_memory::frame::for_each_saveable_frame(start, end, |_| in_use += 1);
    }
    let image_len = payload::payload_len(in_use + in_use / 4 + 4096) + IMAGE_SLACK;
    let file = image_file::prepare(&image_path(), image_len)
        .await
        .map_err(HibernateError::ImageFile)?;
    // The file is this hibernation's now. An image it still held must not
    // come back if this one stops before it writes its own. (Linux takes no
    // swap file that still holds one: its signature is not a swap file's.)
    unmark(&file.store(), None).map_err(HibernateError::Seal)?;
    // `hibernate()`: `PM_HIBERNATION_PREPARE` before the sync, and
    // `PM_POST_HIBERNATION` after the thaw, in the restored image too.
    let _notified = suspend::SleepNotifiers::prepare().await;
    // `pm_sleep_fs_sync()`, unconditionally for hibernation (Linux does
    // not consult `sync_on_suspend` here), the image file's own metadata
    // included.
    crate::pm_sync::pm_sleep_fs_sync()
        .await
        .map_err(|()| HibernateError::WakeupPending)?;

    freezer::freeze_processes()
        .await
        .map_err(HibernateError::Freeze)?;
    // `hibernation_snapshot` freezes them before it prepares any device, which
    // may take down the bus of a disk that writeback writes to.
    if let Err(e) = freezer::freeze_kernel_threads().await {
        freezer::thaw_processes();
        return Err(HibernateError::Freeze(e));
    }
    let mut hooks = Some(system_pm::prepare_async_system_pm_for(SystemSleepState::S4).await);
    let result = if hooks.as_ref().is_some_and(|hooks| hooks.succeeded()) {
        match freezer::wait_for_aml().await {
            Ok(()) => {
                let ended = snapshot_and_write(&file, tpm.as_ref());
                match ended {
                    Ok(Snapshotted::Restored) => Ok(()),
                    Ok(Snapshotted::Written(secondary)) => {
                        // `create_image` brought the other CPUs back after
                        // the snapshot. NARF keeps them stopped for the
                        // write, so they come back here.
                        secondary.restart();
                        let enter = || suspend_devices(cap);
                        match suspend_after_image(&mut hooks, mem_sleep_target(), enter).await {
                            // `goto exit`: `swsusp_unmark`, `discard_image`.
                            Ok(()) => Ok(()),
                            Err(e) => power_down_instead(e),
                        }
                    }
                    Err(e) => Err(e),
                }
            }
            Err(e) => Err(HibernateError::Freeze(e)),
        }
    } else {
        Err(HibernateError::Devices)
    };
    if let Some(hooks) = hooks {
        let _ = hooks.resume().await;
    }
    // The image has done its job, or the system goes on without it: no boot may
    // restore it any more. Only now, because the resume of the hooks may have
    // brought back the bus of its disk, and before any task changes a file.
    discard_image(&file, tpm.as_ref()).await;
    freezer::thaw_kernel_threads();
    freezer::thaw_processes();
    result
}

/// How long the disk of the image may take to come back after its bus was
/// reset.
const DISK_BACK_MS: u64 = 10_000;

/// [`unmark`] at the end of a hibernation, also on a disk that its bus found
/// again as a new one.
pub(crate) async fn discard_image(file: &image_file::ImageFile, tpm: Option<&TpmAnchor>) {
    if unmark(&file.store(), tpm).is_ok() {
        return;
    }
    let deadline = narf_time::Deadline::after_ms(DISK_BACK_MS);
    loop {
        // The TPM's counter was asked above.
        let found = file.find_again();
        if found.is_some_and(|store| unmark(&store, None).is_ok()) {
            return;
        }
        if deadline.expired() {
            break;
        }
        narf_time::sleep_ms(100).await;
    }
    narf_console::write_str("  hibernate: the image could not be erased; do not resume from it\n");
}

/// `swsusp_unmark`: no boot restores the image in `store` from here on. Its
/// header is erased and, where `tpm` numbers the images, the counter moves
/// on first, so that no copy of the image is the newest any more. Neither
/// step waits for the other to succeed.
#[inline(never)]
pub(crate) fn unmark(store: &dyn ImageStore, tpm: Option<&TpmAnchor>) -> Result<(), ServiceError> {
    let advanced = tpm.map(|tpm| tpm.advance_epoch());
    store.write_all(0, &[0u8; BLOCK as usize])?;
    store.flush()?;
    match advanced {
        Some(Err(e)) => Err(e.into()),
        _ => Ok(()),
    }
}

/// Where [`snapshot_and_write`] ended.
#[derive(Debug)]
enum Snapshotted {
    /// In the restored image, with every CPU back.
    Restored,
    /// In `HIBERNATION_SUSPEND` mode, with the image on disk and these CPUs
    /// stopped. The caller suspends the machine.
    Written(Secondary),
}

/// `hibernation_snapshot` + `swsusp_write` + `power_down`. Returns with the
/// devices running again: in the restored image, for the suspend of
/// `HIBERNATION_SUSPEND`, or when the hibernation failed (`Err`).
fn snapshot_and_write(
    file: &image_file::ImageFile,
    tpm: Option<&TpmAnchor>,
) -> Result<Snapshotted, HibernateError> {
    let mut prealloc = snapshot::preallocate().map_err(HibernateError::Snapshot)?;
    let _transition = device_pm::TransitionTask::enter();
    // `platform_begin` (`acpi_hibernation_begin`): with the ACPI platform
    // ops (HIBERNATION_PLATFORM), S4 is the ACPI target from the freeze
    // until `platform_end` after the thaw.
    let mode = crate::system::current_hibernation_mode();
    let platform = mode == crate::system::HibernationMode::Platform;
    let acpi = platform.then(|| {
        crate::acpi_device_pm::AcpiPmTransition::begin(crate::acpi_device_pm::ACPI_STATE_S4)
    });
    crate::pci_bus_pm::attach();
    if !device_pm::freeze_all_devices().ok() {
        device_pm::set_hibernate_recovering(true);
        let _ = device_pm::thaw_all_devices();
        device_pm::set_hibernate_recovering(false);
        return Err(HibernateError::Devices);
    }
    // `pm_sleep_disable_secondary_cpus`.
    let secondary = match Secondary::stop() {
        Ok(s) => s,
        Err(e) => {
            recover();
            return Err(e);
        }
    };
    // `ioapic_suspend`: the restored image must route as it did, not as the
    // boot kernel programmed. Reserved now; filled with interrupts off.
    #[cfg(target_arch = "x86_64")]
    let mut ioapic = alloc::vec::Vec::with_capacity(8 * 256);
    // The image is to have no event on this CPU's counters either: they hold
    // nothing of it when it comes back.
    let boot_cpu = narf_lib::percpu::current_cpu();
    narf_lib::perf::cpu_down(boot_cpu, false);
    let irqs = narf_arch::interrupts_enabled();
    RESTORING.store(true, Ordering::Release);
    // SAFETY: interrupts go off on the only CPU, the devices are frozen,
    // and this frame stays live until the capture returns.
    let captured = unsafe {
        narf_arch::disable_interrupts();
        // `timekeeping_suspend`, with the RTC for the sleep length: a
        // restored image's counter starts again from power-on.
        crate::sleep_clock::timekeeping_suspend();
        #[cfg(target_arch = "x86_64")]
        narf_acpi::ioapic::save_all(&mut ioapic);
        arch::capture(|record| (prealloc.take(), record))
    };
    RESTORING.store(false, Ordering::Release);
    if matches!(captured, Ok(Captured::Restored)) {
        // The remapping units still point at the restoring kernel's
        // tables: aim them at this kernel's, intact in the image, before
        // any IOAPIC entry or device message that names them (Linux
        // `irq_remapping_reenable` from the syscore resume).
        #[cfg(target_arch = "x86_64")]
        if narf_interrupts::x86_64::remap::resume().is_err() {
            narf_console::write_str("  hibernate: interrupt remapping did not come back\n");
        }
        // `ioapic_resume`, interrupts still off.
        #[cfg(target_arch = "x86_64")]
        // SAFETY: the IOAPICs this kernel saved, interrupts off.
        unsafe {
            narf_acpi::ioapic::restore_all(&ioapic);
        }
        crate::sleep_clock::timekeeping_resume_after_reset();
        // The HPET as the restoring kernel left it is not this kernel's.
        #[cfg(target_arch = "x86_64")]
        narf_interrupts::x86_64::timer_pump::resume();
    } else {
        let _ = narf_time::timekeeping_resume();
    }
    if irqs {
        // SAFETY: restores the state masked above.
        unsafe { narf_arch::enable_interrupts() };
    }
    narf_lib::perf::cpu_up(boot_cpu);
    let (taken, record) = match captured {
        Ok(Captured::Restored) => {
            narf_console::write_str("  hibernate: restored, back in the image\n");
            // The image, back. `prealloc` still names the copy frames this
            // kernel allocated before the snapshot; dropping it frees them.
            drop(prealloc);
            secondary.restart();
            let _ = device_pm::restore_all_devices();
            return Ok(Snapshotted::Restored);
        }
        Ok(Captured::Snapshot(snapshot)) => snapshot,
        Err(e) => {
            secondary.restart();
            recover();
            return Err(HibernateError::Arch(e));
        }
    };
    if let Err(e) = taken {
        secondary.restart();
        recover();
        return Err(HibernateError::Snapshot(e));
    }
    prealloc.release_spare();
    // Thaw for the write. amdgpu and the like stay frozen while not
    // recovering, as Linux's thaw leaves them.
    let _ = device_pm::thaw_all_devices();
    // `platform_end`: the image is written with the target back at S0.
    drop(acpi);
    // The image is written on the boot CPU alone; the others stay stopped
    // until the power-down. A failed write is Linux `hibernate()`'s
    // `swsusp_write` error: no `power_down`, and no device callback either;
    // the devices stay as the thaw for the write left them (amdgpu's thaw,
    // for one, does not resume a normal hibernation's GPU).
    if let Err(e) = write_image(file, tpm, &prealloc, &record) {
        // Linux marks the swap only after a write without an error. Here
        // `discard_image` erases the mark.
        drop(prealloc);
        secondary.restart();
        return Err(e);
    }
    drop(prealloc);
    match mode {
        // hibernate(): `snapshot_test` instead of `power_down()`.
        crate::system::HibernationMode::TestResume => test_resume(file, secondary),
        crate::system::HibernationMode::Suspend => Ok(Snapshotted::Written(secondary)),
        _ => power_down(mode, Some(secondary)),
    }
}

/// `power_down()` for a suspend after the image that failed:
/// `hibernation_mode = hibernation_ops ? PLATFORM : SHUTDOWN`, which stays the
/// mode, and on to the power-down with the valid image on disk.
fn power_down_instead(error: suspend::SuspendError) -> Result<(), HibernateError> {
    let mode = if crate::system::hibernation_platform_available() {
        crate::system::HibernationMode::Platform
    } else {
        crate::system::HibernationMode::Shutdown
    };
    let _ = crate::system::set_hibernation_mode(mode);
    narf_console::write_str(&alloc::format!(
        "  hibernate: suspend after the image failed ({error:?}); powering down ({})\n",
        mode.label()
    ));
    // The power-down expects the boot CPU alone. Without a way to stop the
    // others it still powers down (`kernel_power_off` takes them down itself).
    power_down(mode, Secondary::stop().ok())
}

/// `power_down()` with the image on disk. Returns only when a device rolls the
/// hibernation back, with `secondary` running again. The caller names what it
/// would have returned otherwise.
fn power_down<T>(
    mode: crate::system::HibernationMode,
    secondary: Option<Secondary>,
) -> Result<T, HibernateError> {
    let _transition = device_pm::TransitionTask::enter();
    // HIBERNATION_SHUTDOWN is `kernel_power_off`: the thawed
    // devices get their shutdown callbacks (`device_shutdown`), never
    // their poweroff ones. HIBERNATION_PLATFORM's `hibernation_platform_enter`
    // runs `dpm_suspend_start(PMSG_HIBERNATE)` + `dpm_suspend_end` first; on
    // a failure it goes to `Resume_devices`, `dpm_resume_end(PMSG_RESTORE)`,
    // which restores the devices that did power off (the failing one and
    // those never reached stay as the thaw left them). `power_down` then
    // rolls the hibernation back on `-EBUSY` (`goto exit`: `swsusp_unmark`,
    // the image must not be restored later, see `discard_image`) and otherwise
    // falls through to the shutdown power-off, since the image on disk is
    // valid.
    if crate::system::hibernation_runs_poweroff(mode) {
        // hibernation_platform_enter: `hibernation_ops->begin` again.
        let _acpi =
            crate::acpi_device_pm::AcpiPmTransition::begin(crate::acpi_device_pm::ACPI_STATE_S4);
        crate::pci_bus_pm::attach();
        let report = device_pm::poweroff_all_devices();
        if !report.ok() {
            let _ = device_pm::restore_all_devices();
            let busy = Err(device_pm::DeviceSuspendError::Busy);
            if report.wakeup_pending || report.outcomes.iter().any(|o| o.result == busy) {
                if let Some(secondary) = secondary {
                    secondary.restart();
                }
                return Err(HibernateError::Devices);
            }
            crate::system::hibernation_power_down(crate::system::HibernationMode::Shutdown)
        }
    }
    crate::system::hibernation_power_down(mode)
}

/// The state that `HIBERNATION_SUSPEND` enters (`mem_sleep_current`), or
/// `None` when the platform does not offer it (`sleep_state_supported`).
fn mem_sleep_target() -> Option<SystemSleepState> {
    let state = crate::mem_sleep::current();
    state.supported().then_some(match state {
        crate::mem_sleep::MemSleep::S2idle => SystemSleepState::S0Idle,
        crate::mem_sleep::MemSleep::Deep => SystemSleepState::S3,
    })
}

/// `power_down()`'s `HIBERNATION_SUSPEND` arm:
/// `suspend_devices_and_enter(mem_sleep_current)`, `-ENOSYS`
/// (`NotImplemented`) without a `target`. Runs inside the hibernation's claim
/// on the sleep transition with the tasks still frozen, as Linux's does.
///
/// The devices run again after the thaw, but `hooks`, the asynchronous half of
/// the drivers, are prepared for S4. They resume, and prepare for `target`
/// around `enter`. After a success none is left prepared. After a failure they
/// are prepared for S4 again, for the power-down.
async fn suspend_after_image(
    hooks: &mut Option<system_pm::AsyncSystemPmTransition>,
    target: Option<SystemSleepState>,
    enter: impl FnOnce() -> Result<(), suspend::SuspendError>,
) -> Result<(), suspend::SuspendError> {
    let target = target.ok_or(suspend::SuspendError::NotImplemented)?;
    if let Some(s4) = hooks.take() {
        let _ = s4.resume().await;
    }
    let sleep = system_pm::prepare_async_system_pm_for(target).await;
    let result = if !sleep.succeeded() {
        crate::suspend_stats::prepare_failed(&sleep);
        Err(suspend::SuspendError::Aborted)
    } else if freezer::wait_for_aml().await.is_err() {
        // As in `suspend::suspend_frozen`.
        crate::suspend_stats::dpm_save_failed_step(crate::suspend_stats::SuspendStep::Freeze);
        Err(suspend::SuspendError::Aborted)
    } else {
        enter()
    };
    let _ = sleep.resume().await;
    if result.is_err() {
        *hooks = Some(system_pm::prepare_async_system_pm_for(SystemSleepState::S4).await);
    }
    result
}

/// The synchronous part of [`suspend_after_image`].
fn suspend_devices(cap: &Cap<Power, Invoke>) -> Result<(), suspend::SuspendError> {
    let result = match crate::mem_sleep::current() {
        crate::mem_sleep::MemSleep::S2idle => crate::s2idle::s2idle_devices_and_enter_claimed(cap),
        crate::mem_sleep::MemSleep::Deep => crate::suspend::suspend_devices_and_enter_claimed(cap),
    };
    // The suspend cores end at Idle; the hibernation still holds the
    // transition until its claim drops.
    suspend::set_phase(SuspendPhase::FreezingUserspace);
    result
}

/// `hibernate()`'s `snapshot_test` (`HIBERNATION_TEST_RESUME`):
/// `swsusp_check(false)` + `load_image_and_restore()` — the image just
/// written is read back, verified and restored in this kernel, without a
/// power-off. The restored image comes back through [`snapshot_and_write`]'s
/// `Captured::Restored` arm, which restarts the CPUs `secondary` names and
/// restores the devices. This returns only when the restore did not happen,
/// with the devices running again.
fn test_resume(
    file: &image_file::ImageFile,
    secondary: Secondary,
) -> Result<Snapshotted, HibernateError> {
    let skip = resume_from(&file.device, file.resume_offset(), true);
    narf_console::write_str(&alloc::format!(
        "  hibernate: test_resume did not restore the image: {skip:?}\n"
    ));
    secondary.restart();
    Err(HibernateError::TestResume(skip))
}

/// The secondary CPUs a hibernation or a resume stopped
/// (`freeze_secondary_cpus`). Each is parked between polls with its run
/// queue intact, then stopped (INIT on x86_64). [`Self::restart`] starts
/// them again; their executors pick their queues back up.
#[derive(Debug)]
struct Secondary {
    cpus: alloc::vec::Vec<u32>,
}

impl Secondary {
    /// No CPU is stopped under a task that sleeps in a firmware method, which
    /// the device callbacks and the power-down of this CPU could wait for.
    fn stop() -> Result<Self, HibernateError> {
        crate::nonboot_cpu::stop_firmware_methods().map_err(|_| HibernateError::FirmwareBusy)?;
        let stopped = Self::stop_cpus();
        match stopped {
            Ok(_) => narf_aml::sync::cpus_are_parked(),
            Err(_) => narf_aml::sync::allow_evaluations(),
        }
        stopped
    }

    fn stop_cpus() -> Result<Self, HibernateError> {
        use narf_scheduler::cpu_lifecycle::{self, CpuLifecycle};
        let me = narf_lib::percpu::current_cpu() as u32;
        let cap: Cap<CpuLifecycle, Invoke> =
            Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
        let mut cpus = alloc::vec::Vec::new();
        for cpu in 0..narf_lib::percpu::MAX_CPUS as u32 {
            if cpu == me || !narf_lib::smp::is_online(cpu) {
                continue;
            }
            if cpu_lifecycle::cpu_park(narf_scheduler::CpuId(cpu), &cap).is_err() {
                for &p in &cpus {
                    let _ = cpu_lifecycle::cpu_unpark(narf_scheduler::CpuId(p), &cap);
                }
                return Err(HibernateError::SecondaryCpus(cpu));
            }
            cpus.push(cpu);
        }
        for (k, &cpu) in cpus.iter().enumerate() {
            // `take_cpu_down` → `fixup_irqs`: the device interrupts the CPU
            // takes move to the CPUs that stay (managed ones whose whole
            // mask goes away shut down), then `mdelay(1)` lets the ones
            // already in flight land. The parked CPU still services them.
            irq_migrate_off(cpu);
            // `perf_event_exit_cpu`: the CPU's events end.
            narf_lib::perf::cpu_down(cpu as usize, true);
            // SAFETY: parked above, between polls.
            if !unsafe { cpu_lifecycle::stop_parked(narf_scheduler::CpuId(cpu)) } {
                // No way to stop them on this machine: only the first can
                // fail this way, so every CPU is merely parked.
                debug_assert_eq!(k, 0);
                narf_lib::perf::cpu_up(cpu as usize);
                let _ = narf_interrupts::affinity::irq_affinity_online_cpu(cpu as usize);
                for &p in &cpus {
                    let _ = cpu_lifecycle::cpu_unpark(narf_scheduler::CpuId(p), &cap);
                }
                return Err(HibernateError::NoCpuHotplug);
            }
        }
        Ok(Self { cpus })
    }

    fn restart(self) {
        for &cpu in &self.cpus {
            narf_console::write_str(&alloc::format!("  hibernate: restarting CPU {cpu}\n"));
            // SAFETY: stopped by `stop`, here or in the kernel this image
            // was taken from.
            if !unsafe { narf_scheduler::cpu_lifecycle::restart_parked(narf_scheduler::CpuId(cpu)) }
            {
                narf_console::write_str(&alloc::format!(
                    "  hibernate: CPU {cpu} did not come back online\n"
                ));
                continue;
            }
            // `irq_affinity_online_cpu`: managed interrupts of the CPU start
            // again.
            let _ = narf_interrupts::affinity::irq_affinity_online_cpu(cpu as usize);
        }
        // Stopped by `stop`, here or in the kernel this image was taken from.
        narf_aml::sync::allow_evaluations();
    }
}

/// `fixup_irqs` for `cpu`, which is about to stop: migrate its device
/// interrupts off ([`narf_interrupts::affinity::irq_migrate_all_off_cpu`])
/// and wait 1 ms for the ones already in flight (`mdelay(1)`).
fn irq_migrate_off(cpu: u32) {
    let _ = narf_interrupts::affinity::irq_migrate_all_off_cpu(cpu as usize);
    narf_time::busy_wait_cycles(narf_time::ns_to_cycles(1_000_000));
}

/// Thaw after a failed snapshot: every device resumes (`pm_hibernate_is_recovering`).
fn recover() {
    device_pm::set_hibernate_recovering(true);
    let _ = device_pm::thaw_all_devices();
    device_pm::set_hibernate_recovering(false);
}

/// The epoch every image says that was sealed before the TPM's counter
/// numbered them. No image gets this number and none that has it restores,
/// so a counter that has just started vouches for none of those.
const UNCOUNTED_EPOCH: u64 = 1;

/// The epoch to seal the next image in: the TPM's counter, moved on. The
/// image's keys are derived from it, and [`may_restore`] takes the newest
/// image only.
pub(crate) fn image_epoch(tpm: &TpmAnchor) -> Result<u64, ServiceError> {
    let advance = || -> Result<u64, ServiceError> {
        tpm.advance_epoch()?
            .ok_or(ServiceError::Anchor(AnchorError::Failed))
    };
    let epoch = advance()?;
    if epoch == UNCOUNTED_EPOCH {
        return advance();
    }
    Ok(epoch)
}

/// `swsusp_write`: seal the payload into the image file, under a fresh
/// slot the TPM wraps, or under the OFF policy without one.
fn write_image(
    file: &image_file::ImageFile,
    tpm: Option<&TpmAnchor>,
    prealloc: &snapshot::Prealloc,
    record: &ArchRecord,
) -> Result<(), HibernateError> {
    let snapshot = prealloc.snapshot();
    let mut header = PayloadHeader::for_running_kernel(snapshot.len() as u64);
    header.arch = record.encode();
    let source = PayloadSource::new(&header, snapshot);
    let mut service = SuspendService::new(HwKeyEntropy);
    let level = match tpm {
        Some(tpm) => {
            let epoch = image_epoch(tpm).map_err(HibernateError::Seal)?;
            service
                .create_epoch_at(epoch)
                .map_err(HibernateError::Seal)?;
            service.enroll(tpm).map_err(HibernateError::Seal)?;
            PolicyLevel::Tpm
        }
        None => {
            narf_console::write_str(&alloc::format!(
                "  hibernate: narf.hibernate_policy=off: {}\n",
                crate::suspend_service::OFF_POLICY_WARNING
            ));
            PolicyLevel::Off
        }
    };
    let policy = RecordedPolicy {
        level,
        policy_epoch: 0,
    };
    let mut store = file.store();
    service
        .seal_source_registered(&mut store, policy, &source)
        .map_err(HibernateError::Seal)?;
    store.flush().map_err(HibernateError::Seal)?;
    narf_console::write_str(&alloc::format!(
        "  hibernate: image of {} pages written; resume with narf.resume={} narf.resume_offset={}\n",
        snapshot.len(),
        file.device,
        file.resume_offset()
    ));
    Ok(())
}

/// Why [`software_resume`] booted on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResumeSkip {
    /// No `narf.resume=`.
    NotConfigured,
    NotBootCpu,
    /// A secondary CPU would not stop (its number, or `u32::MAX` when none
    /// can be stopped on this machine).
    SecondaryCpus(u32),
    NoDevice(String),
    /// The locator block holds no image file.
    NoImage,
    Refused(ResumeRefusal),
    Payload(RestoreError),
    /// The RAM layout differs from the image's.
    MemoryMapChanged,
    /// An unsealed (OFF-policy) image, and this boot did not opt in.
    OffPolicyRefused,
    /// A sealed image older than the last one this machine sealed or
    /// restored, by the TPM's counter.
    Stale,
    Arch(ArchError),
    Devices,
    Store,
}

/// `software_resume`: restore the image `narf.resume=` names, if any. It
/// returns only when the boot goes on without one.
pub fn software_resume() -> ResumeSkip {
    let args = narf_boot::args();
    let Some(device) = args.value("narf.resume") else {
        return ResumeSkip::NotConfigured;
    };
    let offset: u64 = args.parse_value("narf.resume_offset").unwrap_or(0);
    // `PM_RESTORE_PREPARE`, and `PM_POST_RESTORE` when the boot goes on.
    let _notified = suspend::SleepNotifiers::prepare_sync();
    let skip = resume_from(device, offset, false);
    narf_console::write_str(&alloc::format!("  hibernate: no resume: {skip:?}\n"));
    skip
}

/// Whether this boot may restore the verified `image`: an unsealed one only
/// when its own command line opts in, a sealed one only while the counter of
/// `tpm` shows the epoch it was sealed in.
pub(crate) fn may_restore(
    image: VerifiedResume,
    tpm: Option<&TpmAnchor>,
) -> Result<VerifiedResume, ResumeSkip> {
    if image.policy().level == PolicyLevel::Off {
        return match policy() {
            PolicyLevel::Off => Ok(image),
            _ => Err(ResumeSkip::OffPolicyRefused),
        };
    }
    match tpm.and_then(|tpm| tpm.epoch()) {
        Some(epoch) if epoch == image.sms_epoch() && epoch != UNCOUNTED_EPOCH => Ok(image),
        Some(_) => Err(ResumeSkip::Stale),
        // The counter does not answer: nothing says the image is the newest.
        None => Err(ResumeSkip::Refused(ResumeRefusal::Service(
            AnchorError::Unavailable.into(),
        ))),
    }
}

/// `load_image_and_restore` from `device` at block `offset`. `live` is the
/// `test_resume` case: this kernel wrote the image, its secondary CPUs are
/// already stopped and the hibernation restarts them.
fn resume_from(device: &str, offset: u64, live: bool) -> ResumeSkip {
    if !arch::SUPPORTED {
        return ResumeSkip::Arch(ArchError::NotImplemented);
    }
    if narf_lib::percpu::current_cpu() != 0 {
        return ResumeSkip::NotBootCpu;
    }
    let name = device.strip_prefix("/dev/").unwrap_or(device);
    let Some(dev) = narf_block::registry::find_block_device(name) else {
        return ResumeSkip::NoDevice(String::from(device));
    };
    let whole = BlockStore::new(dev);
    let mut block = alloc::vec![0u8; BLOCK as usize];
    if whole.read_exact(offset * BLOCK, &mut block).is_err() {
        return ResumeSkip::Store;
    }
    let Ok(locator) = Locator::decode(&block) else {
        return ResumeSkip::NoImage;
    };
    let store = ExtentStore::new(whole, locator);
    let tpm = TpmAnchor::production();
    let anchors: alloc::vec::Vec<&dyn KeyCustodyAnchor> =
        tpm.iter().map(|t| t as &dyn KeyCustodyAnchor).collect();
    let verified = match attempt_resume(&store, &anchors, &mut ConsolePrompt) {
        Err(ResumeRefusal::NoImage) => return ResumeSkip::NoImage,
        result => result
            .map_err(ResumeSkip::Refused)
            .and_then(|image| may_restore(image, tpm.as_ref())),
    };
    // `swsusp_check` resets the signature before `swsusp_read` loads the
    // image, and so does this, once the image is verified: whether this boot restores the image, refuses it
    // or dies on the way, the system goes on and the image must not come
    // back later over what changed since. The TPM does not number an
    // unsealed image this boot asked for.
    let unsealed = matches!(&verified, Ok(image) if image.policy().level == PolicyLevel::Off);
    let unmarked = unmark(&store, tpm.as_ref().filter(|_| !unsealed));
    let verified = match verified {
        Ok(image) => image,
        Err(skip) => return skip,
    };
    if let Err(e) = unmarked {
        return ResumeSkip::Refused(ResumeRefusal::Service(e));
    }
    let (header, mut loader) = match restore::load_payload(&verified, &store) {
        Ok(loaded) => loaded,
        Err(e) => return ResumeSkip::Payload(e),
    };
    narf_console::write_str(&alloc::format!(
        "  hibernate: staged {} image pages\n",
        loader.loaded()
    ));
    let ranges = narf_memory::frame::saveable_ram_ranges();
    if header.ram_hash != payload::ram_layout_hash(&ranges) {
        loader.abandon();
        return ResumeSkip::MemoryMapChanged;
    }
    let record = match ArchRecord::decode(&header.arch) {
        Ok(r) => r,
        Err(e) => {
            loader.abandon();
            return ResumeSkip::Arch(e);
        }
    };
    // `resume_target_kernel`: quiesce, interrupts off, jump.
    let _transition = device_pm::TransitionTask::enter();
    crate::pci_bus_pm::attach();
    if !device_pm::freeze_all_devices().ok() {
        recover();
        loader.abandon();
        return ResumeSkip::Devices;
    }
    // The boot kernel's own secondary CPUs must not run while the image
    // overwrites the memory their code is in.
    let stopped = if live {
        Ok(Secondary {
            cpus: alloc::vec::Vec::new(),
        })
    } else {
        Secondary::stop()
    };
    let secondary = match stopped {
        Ok(s) => s,
        Err(e) => {
            recover();
            loader.abandon();
            return ResumeSkip::SecondaryCpus(match e {
                HibernateError::SecondaryCpus(cpu) => cpu,
                _ => u32::MAX,
            });
        }
    };
    narf_console::write_str(&alloc::format!(
        "  hibernate: devices quiesced, {} secondary CPU(s) stopped; entering the image at {:#x}\n",
        secondary.cpus.len(),
        record.entry
    ));
    // No counter of this kernel runs on in the image.
    let boot_cpu = narf_lib::percpu::current_cpu();
    narf_lib::perf::cpu_down(boot_cpu, false);
    let irqs = narf_arch::interrupts_enabled();
    let first_pb = loader.first_pb();
    // `lapic_suspend` in `syscore_suspend`: the IOAPICs masked, then
    // remapping off, because the copy overwrites this kernel's remapping
    // tables while the units would still read them. The image turns
    // remapping back on over its own tables and restores its own IOAPIC
    // entries. Reserved now; filled with interrupts off.
    #[cfg(target_arch = "x86_64")]
    let mut ioapic = alloc::vec::Vec::with_capacity(8 * 256);
    // SAFETY: the only CPU, devices quiesced, interrupts going off; the
    // loader names every image page with a copy in a frame no pair writes,
    // and hands out only such frames. The IOAPICs this kernel mapped are
    // live.
    let jumped = unsafe {
        narf_arch::disable_interrupts();
        #[cfg(target_arch = "x86_64")]
        {
            narf_acpi::ioapic::save_all(&mut ioapic);
            narf_acpi::ioapic::mask_all();
            narf_interrupts::x86_64::remap::disable();
        }
        arch::restore(&record, &ranges, first_pb, &mut loader)
    };
    let Err(e) = jumped;
    // Still this kernel: remapping and the IOAPIC routes back as they were.
    #[cfg(target_arch = "x86_64")]
    {
        if narf_interrupts::x86_64::remap::resume().is_err() {
            narf_console::write_str("  hibernate: interrupt remapping did not come back\n");
        }
        // SAFETY: the IOAPICs saved above, interrupts still off.
        unsafe { narf_acpi::ioapic::restore_all(&ioapic) };
    }
    if irqs {
        // SAFETY: restores the state masked above.
        unsafe { narf_arch::enable_interrupts() };
    }
    narf_lib::perf::cpu_up(boot_cpu);
    secondary.restart();
    recover();
    loader.abandon();
    ResumeSkip::Arch(e)
}

#[cfg(feature = "kernel-test")]
mod hybrid_tests;
