// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/ath/ath10k/. See LICENSES.md.

//! PCI identification and retained asynchronous DMA-backed BMI bootstrap.
//! Probe disables inherited bus mastering, validates the per-chip BAR
//! windows and wakes the target. The boot task owns reset/CE7 target
//! configuration, CE0/CE1 BMI and calibrated firmware/BDF/OTP preparation.
//! Retained runtime CEs and HTC are activated only after calibrated image
//! preparation. WMI/HTT initialization and interface registration remain open.

#![allow(dead_code)]

#[cfg(feature = "builtin")]
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ath10k::platform::pci::{BusDevice, BusDeviceCap, MmioRegion};
use crate::ath10k::platform::pci::{Cap, Write};
use crate::ath10k::platform::time::Deadline;
use crate::ath10k::platform::IrqSafeSpinLock;

#[cfg(feature = "module")]
use super::iface_module::retire as retire_host;
#[cfg(feature = "module")]
use super::iface_module::wait_publish;
/// Retire the published station of one radio generation before recovery.
#[cfg(feature = "builtin")]
use super::interface::retire as retire_host;
/// Station publication after the radio is up: the kernel netdev built in,
/// the KABI netdev and `WIFI` wiphy in the module.
#[cfg(feature = "builtin")]
use super::interface::wait_publish;

use super::hw::*;

/// Retained PCI identity and the asynchronous boot transport's result.
pub struct Ath10kDevice {
    address: crate::ath10k::platform::pci::BusAddr,
    /// BAR0 MMIO window.
    pub mmio_bar0: MmioRegion,
    /// Decoded hardware family.
    pub hw_rev: HwRev,
    /// Raw 32-bit `SOC_CHIP_ID` register value.
    pub chip_id_raw: u32,
    /// Decoded chip-id-rev (the 4-bit field at bits [11:8]).
    pub chip_id_rev: u32,
    /// PCI device id we matched on.
    pub device_id: u16,
    /// PCI vendor id we matched on.
    pub vendor_id: u16,
    /// Published only after a real DMA-backed BMI target-info response.
    pub target_info: Option<super::bmi::TargetInfo>,
    /// Last boot failure; identification alone never implies a live WLAN.
    pub boot_error: Option<super::bmi::BmiError>,
    /// ROM-side calibrated image download; firmware is not yet activated.
    pub firmware_prepared: Option<FirmwarePrepared>,
    /// Firmware/profile/BDF/OTP failure after a successful BMI identity.
    pub firmware_error: Option<super::firmware::Error>,
    /// Real HTC endpoint negotiation, never station/interface admission.
    pub htc_ready: Option<HtcReady>,
    /// Runtime transport or HTC failure after ROM preparation.
    pub runtime_error: Option<super::control::Error>,
    /// Correlated service-ready/INIT/READY completed, with retained host DMA.
    pub wmi_ready: Option<super::wmi_boot::Ready>,
    pub wmi_error: Option<super::wmi_boot::Error>,
    /// Negotiated HTT with retained RX/fragment memory; station still closed.
    pub htt_ready: Option<super::htt_runtime::Ready>,
    pub htt_error: Option<super::htt_runtime::Error>,
    /// Real retained vdev/passive channel setup; no station or carrier.
    pub scan_ready: Option<super::wmi_runtime::ScanReady>,
    pub scan_error: Option<super::wmi_runtime::Error>,
    /// Native vdev START and peer-map prerequisites, never association or link.
    pub station_prepared: Option<super::wmi_runtime::PeerPrepared>,
    pub station_error: Option<super::wmi_runtime::Error>,
}

#[derive(Clone, Copy, Debug)]
pub struct FirmwarePrepared {
    pub directory: &'static str,
    pub api: u8,
    pub wmi_operations: u32,
    pub htt_operations: u32,
}

#[derive(Clone, Copy, Debug)]
pub struct HtcReady {
    pub wmi_endpoint: u8,
    pub htt_endpoint: u8,
    pub credit_size: u16,
}

impl core::fmt::Debug for Ath10kDevice {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Ath10kDevice")
            .field("hw_rev", &self.hw_rev)
            .field("chip_id_raw", &format_args!("{:#010x}", self.chip_id_raw))
            .field("chip_id_rev", &self.chip_id_rev)
            .field("vendor_id", &format_args!("{:#06x}", self.vendor_id))
            .field("device_id", &format_args!("{:#06x}", self.device_id))
            .finish_non_exhaustive()
    }
}

/// Errors raised by the Stage 0 bring-up path.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ProbeError {
    /// `map_bar(device, 0)` failed. Most likely the BAR isn't
    /// implemented at all (wrong device) or the cap-list claim raced
    /// another driver.
    Bar0MapFailed,
    /// `SOC_CHIP_ID` read returned the all-FF "device gone" sentinel
    /// — the part isn't really there.
    DeviceGone,
    /// Global-reset never released within the deadline.
    ResetTimeout,
    /// The PCI ID matches AR9462, which is ath9k's territory; ath10k
    /// shouldn't bind it. Surfaced explicitly rather than silently
    /// succeeding so the probe trace shows what happened.
    LegacyChipRejected,
    /// The mapped BAR cannot cover this family's register windows.
    BadBar,
    /// The target's PCI-local RTC did not reach its awake state.
    WakeTimeout,
}

/// All-FF sentinel for a 32-bit MMIO read on absent silicon.
const READ_GONE_U32: u32 = 0xFFFF_FFFF;

/// Single-instance live device. Same shape as `rtw88` — laptops only
/// ship one ath10k radio, so single-instance is fine for now.
static CONTROLLER: IrqSafeSpinLock<Option<Ath10kDevice>> = IrqSafeSpinLock::new(None);

// The boot session retains its PCI authority, awake target and all DMA
// allocations. Future firmware/runtime work takes this async mutex, never
// an IRQ-disabling controller guard, while awaiting CE completions.
struct BootSession {
    bmi: super::bmi::Bmi<super::boot::PciBoot>,
    image: super::firmware::Image,
    profile: super::profile::Profile,
}
struct RuntimeSession {
    htc: super::control::Session<super::boot::PciBoot>,
    image: super::firmware::Image,
    profile: super::profile::Profile,
}
struct WmiSession {
    wmi: super::wmi_boot::Runtime<super::boot::PciBoot>,
    image: super::firmware::Image,
    profile: super::profile::Profile,
}
struct HttSession {
    htt: super::htt_runtime::Runtime<super::boot::PciBoot>,
    image: super::firmware::Image,
    profile: super::profile::Profile,
}
type RadioMutex = crate::ath10k::platform::Mutex<super::wmi_runtime::Radio<super::boot::PciBoot>>;
struct RadioSession {
    quarantine: alloc::sync::Arc<core::sync::atomic::AtomicBool>,
    radio: alloc::sync::Arc<RadioMutex>,
    image: super::firmware::Image,
    profile: super::profile::Profile,
}
enum DriverSession {
    Boot(BootSession),
    Runtime(RuntimeSession),
    Wmi(WmiSession),
    Htt(HttSession),
    Radio(alloc::boxed::Box<RadioSession>),
}
static SESSION: crate::ath10k::platform::Mutex<Option<DriverSession>> =
    crate::ath10k::platform::Mutex::new(None);
static RECOVERY_BUDGET: IrqSafeSpinLock<super::restart::Budget> =
    IrqSafeSpinLock::new(super::restart::Budget::new());

fn live_radio(
    session: &mut Option<DriverSession>,
) -> Result<&mut RadioSession, super::wmi_runtime::Error> {
    match session {
        Some(DriverSession::Radio(owner))
            if !owner.quarantine.load(core::sync::atomic::Ordering::Acquire) =>
        {
            Ok(owner)
        }
        _ => Err(super::wmi_runtime::Error::Failed),
    }
}

pub(in crate::ath10k) async fn retire_radio<'a, T>(
    radio: &'a alloc::sync::Arc<crate::ath10k::platform::Mutex<super::wmi_runtime::Radio<T>>>,
    quarantine: &core::sync::atomic::AtomicBool,
    retire_host: impl Fn(),
) -> crate::ath10k::platform::MutexGuard<'a, super::wmi_runtime::Radio<T>>
where
    T: super::control::Hif + super::wmi_boot::HostMemory + super::htt_runtime::HttMemory,
{
    // Quarantine survives cancellation while a current controller owns Radio.
    quarantine.store(true, core::sync::atomic::Ordering::Release);
    retire_host();
    let mut radio = radio.lock().await;
    radio.fail_station_data();
    // A previous wait_publish may have held Radio and published after our first
    // lookup. This lookup under its lock fences that final old publication.
    retire_host();
    radio
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryError {
    Busy,
    Exhausted,
    Transport(super::bmi::BmiError),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoveryScheduled {
    pub attempt: u8,
}

static RESTART: super::restart::Gate = super::restart::Gate::new();
static LAST_RECOVERY: IrqSafeSpinLock<Option<super::restart::Outcome>> = IrqSafeSpinLock::new(None);

type RecoveryRequest = super::restart::Scope<RadioMutex>;
static GENERATION: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);
static PENDING_RECOVERY: IrqSafeSpinLock<super::restart::Requests<RadioMutex>> =
    IrqSafeSpinLock::new(super::restart::Requests::new());

fn queue_recovery(request: RecoveryRequest, crash: bool) {
    let mut pending = PENDING_RECOVERY.lock();
    let discarded = pending.enqueue(request);
    let start = if crash {
        RESTART.request()
    } else {
        RESTART.request_non_crash()
    };
    drop(pending);
    // A last retired Arc can own DMA; never run its Drop under this IRQ lock.
    drop(discarded);
    if !start {
        return;
    }
    // Dyn heap future (#4035): the recovery loop state machine was
    // built by value in this frame and inlined supervise_scoped.
    crate::ath10k::platform::spawn(crate::ath10k::platform::future_heap::build(|| async {
        loop {
            let request = {
                let mut pending = PENDING_RECOVERY.lock();
                match pending.take() {
                    Some(request) => request,
                    None => {
                        // Complete under the queue lock: an arrival either
                        // stays in this worker or starts its own successor.
                        RESTART.complete();
                        break;
                    }
                }
            };
            let delay = super::restart::BUSY_DELAY_MS * 1_000_000;
            if request.owner.is_some() {
                // A disconnect closes the station before it takes the radio.
                // Let it get there, so that its frames go out first.
                crate::ath10k::platform::time::sleep_ns(delay).await;
            }
            let outcome = crate::ath10k::platform::future_heap::build(|| {
                super::restart::supervise_scoped(
                    || recover_scoped(&request),
                    || crate::ath10k::platform::time::sleep_ns(delay),
                    super::restart::BUSY_RETRIES,
                )
            })
            .await;
            let _ = writeln!(
                crate::ath10k::platform::Console,
                "  ath10k: automatic recovery {:?}",
                outcome
            );
            *LAST_RECOVERY.lock() = Some(outcome);
        }
    }));
}

/// Firmware crash notification keeps its Linux crash-counter meaning while
/// automatic recovery is bound to the reporting physical generation.
pub(in crate::ath10k) fn firmware_crashed() {
    queue_recovery(
        RecoveryRequest {
            generation: GENERATION.load(core::sync::atomic::Ordering::Acquire),
            owner: None,
        },
        true,
    );
}

/// The registered native worker calls this once its station is closed for good
/// or retained scan cleanup fails.
/// It creates no new firmware/board grant: only the existing PCI owner may
/// silence that exact physical generation and arrange a fresh-ROM attempt.
pub(in crate::ath10k) fn scan_cleanup_failed(radio: alloc::sync::Arc<RadioMutex>) {
    queue_recovery(
        RecoveryRequest {
            generation: GENERATION.load(core::sync::atomic::Ordering::Acquire),
            owner: Some(radio),
        },
        false,
    );
}

/// Declared before SESSION/Radio guards, so cancellation drops those guards
/// before queueing physical recovery. Immediate denied preflight disarms it.
#[cfg(feature = "builtin")]
struct DiagnosticScan {
    request: Option<RecoveryRequest>,
}
#[cfg(feature = "builtin")]
impl DiagnosticScan {
    fn new(radio: alloc::sync::Arc<RadioMutex>) -> Self {
        Self {
            request: Some(RecoveryRequest {
                generation: GENERATION.load(core::sync::atomic::Ordering::Acquire),
                owner: Some(radio),
            }),
        }
    }
    fn finish(&mut self, pending: bool) {
        if !pending {
            self.request = None;
        }
    }
}
#[cfg(feature = "builtin")]
impl Drop for DiagnosticScan {
    fn drop(&mut self) {
        if let Some(request) = self.request.take() {
            queue_recovery(request, false);
        }
    }
}

/// Firmware crashes observed this boot (`fw_crash_counter`).
pub fn firmware_crash_count() -> u32 {
    RESTART.crashes()
}

/// Outcome of the most recent automatic recovery, if any.
pub fn last_automatic_recovery() -> Option<super::restart::Outcome> {
    *LAST_RECOVERY.lock()
}

/// Schedule fresh chip reset, authenticated ROM provisioning and a new runtime
/// interface. `restart::Budget` bounds boots in a row that publish no station
/// and, for the whole kernel boot, generations whose DMA stays pinned.
/// Success reports scheduling, not readiness, RF quiescence or DMA reclamation.
pub async fn recover() -> Result<RecoveryScheduled, RecoveryError> {
    recover_inner(None).await?.ok_or(RecoveryError::Busy)
}

async fn recover_scoped(
    request: &RecoveryRequest,
) -> Result<Option<RecoveryScheduled>, RecoveryError> {
    recover_inner(Some(request)).await
}

async fn recover_inner(
    request: Option<&RecoveryRequest>,
) -> Result<Option<RecoveryScheduled>, RecoveryError> {
    let mut session = SESSION.lock().await;
    if request.is_some_and(|request| {
        request.generation != GENERATION.load(core::sync::atomic::Ordering::Acquire)
    }) {
        // Fresh boot can leave SESSION empty temporarily. An obsolete request
        // must not spend Busy retries waiting for that successor to appear.
        return Ok(None);
    }
    let owner = session.as_mut().ok_or(RecoveryError::Busy)?;
    if let Some(request) = request {
        let radio = match owner {
            DriverSession::Radio(owner) => Some(&owner.radio),
            _ => None,
        };
        if !request.matches(
            GENERATION.load(core::sync::atomic::Ordering::Acquire),
            radio,
        ) {
            return Ok(None);
        }
    }
    let attempt = RECOVERY_BUDGET.lock().begin();
    // A spent fresh-boot budget cannot skip the current owner's independent
    // physical silencing attempt after an autonomous scan cleanup failure.
    if attempt.is_none() && request.is_none() {
        return Err(RecoveryError::Exhausted);
    }
    let restart = if request.is_some() {
        retire_owner_physically(owner).await
    } else {
        retire_owner(owner).await
    }
    .map_err(RecoveryError::Transport)?;
    RECOVERY_BUDGET.lock().retired(restart.reclaimable);
    *session = None;
    let revision = clear_generation().ok_or(RecoveryError::Busy)?;
    let Some(attempt) = attempt else {
        return Err(RecoveryError::Exhausted);
    };
    crate::ath10k::platform::spawn(crate::ath10k::platform::future_heap::build(move || {
        boot_task(
            restart.device,
            restart.cap,
            restart.mmio,
            restart.hardware,
            revision,
        )
    }));
    Ok(Some(RecoveryScheduled { attempt }))
}

async fn retire_owner_physically(
    owner: &mut DriverSession,
) -> Result<super::boot::Restart, super::bmi::BmiError> {
    match owner {
        DriverSession::Boot(owner) => owner.bmi.transport.retire_after_failed_scan().await,
        DriverSession::Runtime(owner) => owner.htc.transport.retire_after_failed_scan().await,
        DriverSession::Wmi(owner) => owner.wmi.htc.transport.retire_after_failed_scan().await,
        DriverSession::Htt(owner) => owner.htt.wmi.htc.transport.retire_after_failed_scan().await,
        DriverSession::Radio(owner) => {
            let mut radio = retire_radio(&owner.radio, &owner.quarantine, || {
                retire_host(&owner.radio)
            })
            .await;
            radio.htt.wmi.htc.transport.retire_after_failed_scan().await
        }
    }
}

/// Retire whichever generation the session holds (host interface first for
/// a radio), with the DMA-stop proof of `boot/recovery.rs`.
async fn retire_owner(
    owner: &mut DriverSession,
) -> Result<super::boot::Restart, super::bmi::BmiError> {
    match owner {
        DriverSession::Boot(owner) => owner.bmi.transport.retire_for_restart(),
        DriverSession::Runtime(owner) => owner.htc.transport.retire_for_restart(),
        DriverSession::Wmi(owner) => owner.wmi.htc.transport.retire_for_restart(),
        DriverSession::Htt(owner) => owner.htt.wmi.htc.transport.retire_for_restart(),
        DriverSession::Radio(owner) => {
            let mut radio = retire_radio(&owner.radio, &owner.quarantine, || {
                retire_host(&owner.radio);
            })
            .await;
            radio.htt.wmi.htc.transport.retire_for_restart()
        }
    }
}

static PARKED: IrqSafeSpinLock<Option<(super::boot::Restart, u32)>> = IrqSafeSpinLock::new(None);
static SUSPEND_PINNED: IrqSafeSpinLock<u8> = IrqSafeSpinLock::new(0);

/// System suspend without WoWLAN (`pm.rs`): retire the live generation and
/// park the function identity for [`resume`]. A refusal leaves it usable.
/// Both builds run this: built in through the async system-PM registry,
/// in ath10k.ko through `narf_register_device_pm` (`pci_kabi.rs`). The
/// module build carries no WoWLAN, so its suspend is always this cold
/// path and no wake source is armed.
pub async fn suspend() -> Result<(), super::pm::SuspendError> {
    suspend_inner(true).await
}

/// Target-aware [`suspend`]: S4 freeze (and S5) refuse WoWLAN and take
/// the cold retire/park path; s2idle/S3 are unchanged.
#[cfg(feature = "builtin")]
pub async fn suspend_target(
    target: narf_power::system_pm::SystemSleepState,
) -> Result<(), super::pm::SuspendError> {
    suspend_inner(target.wowlan_allowed()).await
}

/// Shared suspend body. The module build has no `narf_power` and no
/// WoWLAN, so it reaches only the cold retire/park path below; the
/// WoWLAN attempt is built-in only.
async fn suspend_inner(_wow_allowed: bool) -> Result<(), super::pm::SuspendError> {
    let mut session = SESSION.lock().await;
    let facts = super::pm::Facts {
        device: CONTROLLER.lock().is_some(),
        session: session.is_some(),
        restarting: RESTART.restarting(),
        pinned: *SUSPEND_PINNED.lock(),
    };
    if super::pm::plan(facts)? == super::pm::Plan::Nothing {
        return Ok(());
    }
    let owner = session.as_mut().ok_or(super::pm::SuspendError::Busy)?;
    #[cfg(feature = "builtin")]
    if let DriverSession::Radio(radio) = owner {
        // mac80211 with a WoWLAN configuration calls `ath10k_wow_op_suspend`
        // first; its failure ("return 1") falls back to the stop below.
        // Freeze never arms WoWLAN: cold retire only.
        if _wow_allowed {
            if let Some(device) = super::interface::active_for(&radio.radio) {
                if let Ok(Some((arming, holder))) = device.wow_suspend() {
                    crate::ath10k::platform::spawn(holder);
                    if let Ok(armed) = arming.armed().await {
                        *WOW.lock() = Some(armed);
                        let _ = writeln!(
                            crate::ath10k::platform::Console,
                            "  ath10k: suspended (WoWLAN armed)"
                        );
                        return Ok(());
                    }
                }
            }
        }
    }
    let parked = retire_owner(owner)
        .await
        .map_err(super::pm::SuspendError::Failed)?;
    *session = None;
    if !parked.reclaimable {
        *SUSPEND_PINNED.lock() += 1;
    }
    let revision = clear_generation().ok_or(super::pm::SuspendError::Busy)?;
    *PARKED.lock() = Some((parked, revision));
    let _ = writeln!(
        crate::ath10k::platform::Console,
        "  ath10k: suspended (generation retired)"
    );
    Ok(())
}

#[cfg(feature = "builtin")]
type WowSuspended = super::interface::wowlan::Suspended<super::boot::PciBoot>;
/// A WoW-armed generation (`wow.c`); exclusive with [`PARKED`].
#[cfg(feature = "builtin")]
static WOW: IrqSafeSpinLock<Option<WowSuspended>> = IrqSafeSpinLock::new(None);
#[cfg(feature = "builtin")]
static LAST_WAKE: IrqSafeSpinLock<Option<super::wmi_runtime::wow::WakeReport>> =
    IrqSafeSpinLock::new(None);

/// The firmware wake report of the last WoWLAN resume (`None` when that
/// resume never received `WOW_WAKEUP_HOST`); the cfg80211 form was
/// already reported to userspace at resume.
#[cfg(feature = "builtin")]
pub fn last_wowlan_wakeup() -> Option<super::wmi_runtime::wow::WakeReport> {
    LAST_WAKE.lock().clone()
}

/// System resume: `ath10k_wow_op_resume` for a WoW-armed generation, else
/// the ordinary [`resume`]. A failed WoW resume, or a wake whose reason
/// lost the association, retires that generation and boots a fresh one
/// (Linux RESTARTING -> `ieee80211_reconfig`), outside the recovery budget.
#[cfg(feature = "builtin")]
pub async fn resume_async() -> bool {
    let Some(armed) = WOW.lock().take() else {
        return resume();
    };
    let mut session = SESSION.lock().await;
    let device = armed.device().clone();
    let result = armed.resume().await;
    *LAST_WAKE.lock() = device.wowlan_wakeup();
    if result.is_ok() {
        let _ = writeln!(
            crate::ath10k::platform::Console,
            "  ath10k: resumed from WoWLAN"
        );
        return true;
    }
    let Some(owner) = session.as_mut() else {
        return false;
    };
    let Ok(parked) = retire_owner(owner).await else {
        return false;
    };
    *session = None;
    if !parked.reclaimable {
        *SUSPEND_PINNED.lock() += 1;
    }
    let Some(revision) = clear_generation() else {
        return false;
    };
    drop(session);
    restart_parked(parked, revision);
    true
}

/// `ath10k_pci_resume` + `ath10k_start`: clear config 0x41 and schedule a
/// fresh-ROM boot of the parked function. `false` when nothing was parked.
pub fn resume() -> bool {
    let Some((parked, revision)) = PARKED.lock().take() else {
        return false;
    };
    restart_parked(parked, revision);
    true
}

fn restart_parked(parked: super::boot::Restart, revision: u32) {
    let (cap, device) = (parked.cap, parked.device);
    let read = crate::ath10k::platform::pci::invoke(&cap, || {
        crate::ath10k::platform::pci::read_config32(&cap, &device, 0x40)
    });
    if let Ok(Ok(value)) = read {
        if let Some(cleared) = super::pm::retry_timeout(value) {
            let _ = crate::ath10k::platform::pci::invoke(&cap, || {
                crate::ath10k::platform::pci::write_config32(&cap, &device, 0x40, cleared)
            });
        }
    }
    crate::ath10k::platform::spawn(crate::ath10k::platform::future_heap::build(move || {
        boot_task(
            parked.device,
            parked.cap,
            parked.mmio,
            parked.hardware,
            revision,
        )
    }));
}

/// Clear per-generation controller facts; returns the chip revision.
fn clear_generation() -> Option<u32> {
    GENERATION
        .fetch_update(
            core::sync::atomic::Ordering::AcqRel,
            core::sync::atomic::Ordering::Acquire,
            |old| old.checked_add(1),
        )
        .ok()?;
    let mut controller = CONTROLLER.lock();
    let controller = controller.as_mut()?;
    controller.target_info = None;
    controller.boot_error = None;
    controller.firmware_prepared = None;
    controller.firmware_error = None;
    controller.htc_ready = None;
    controller.runtime_error = None;
    controller.wmi_ready = None;
    controller.wmi_error = None;
    controller.htt_ready = None;
    controller.htt_error = None;
    controller.scan_ready = None;
    controller.scan_error = None;
    controller.station_prepared = None;
    controller.station_error = None;
    Some(controller.chip_id_rev)
}

async fn activate_runtime(
    mut boot: BootSession,
    hardware: HwRev,
) -> (DriverSession, Result<HtcReady, super::control::Error>) {
    let handoff = async {
        boot.bmi.transport.prepare_hif()?;
        crate::ath10k::platform::future_heap::build(|| boot.bmi.done()).await
    }
    .await;
    if let Err(error) = handoff {
        return (DriverSession::Boot(boot), Err(error.into()));
    }
    let mut runtime = RuntimeSession {
        htc: super::control::Session::new(boot.bmi.transport, hardware),
        image: boot.image,
        profile: boot.profile,
    };
    let ready = crate::ath10k::platform::future_heap::build(|| runtime.htc.start())
        .await
        .map(|()| HtcReady {
            wmi_endpoint: runtime.htc.wmi,
            htt_endpoint: runtime.htc.htt,
            credit_size: runtime.htc.credit_size,
        });
    (DriverSession::Runtime(runtime), ready)
}

async fn initialize_wmi(
    owner: DriverSession,
    hardware: HwRev,
) -> (
    DriverSession,
    Result<super::wmi_boot::Ready, super::wmi_boot::Error>,
) {
    let DriverSession::Runtime(runtime) = owner else {
        return (owner, Err(super::wmi_boot::Error::Failed));
    };
    let dialect = match super::wmi_boot::Dialect::from_version(runtime.image.wmi) {
        Ok(dialect) => dialect,
        Err(error) => return (DriverSession::Runtime(runtime), Err(error)),
    };
    let mut owner = WmiSession {
        wmi: super::wmi_boot::Runtime::new(runtime.htc, dialect, hardware, runtime.image.features),
        image: runtime.image,
        profile: runtime.profile,
    };
    let result = crate::ath10k::platform::future_heap::build(|| owner.wmi.start()).await;
    (DriverSession::Wmi(owner), result)
}

/// PCI driver match registration. One entry per supported device id,
/// each with a unique `name` so the bus registry doesn't collapse them.
#[cfg(feature = "builtin")]
pub fn register_pci_driver() {
    for &(vendor, device) in ALL_PCI_MATCHES {
        narf_bus::register_pci_driver(narf_bus::PciMatch {
            name: name_for(vendor, device),
            kind: narf_bus::MatchKind::VendorDevice { vendor, device },
            probe,
        });
    }
}

async fn initialize_htt(
    owner: DriverSession,
    hardware: HwRev,
) -> (
    DriverSession,
    Result<super::htt_runtime::Ready, super::htt_runtime::Error>,
) {
    let DriverSession::Wmi(wmi) = owner else {
        return (owner, Err(super::htt_runtime::Error::Failed));
    };
    let config = match super::htt_runtime::Config::new(
        hardware,
        wmi.image.wmi,
        wmi.image.htt,
        wmi.image.features,
    ) {
        Ok(config) => config,
        Err(error) => return (DriverSession::Wmi(wmi), Err(error)),
    };
    let mut runtime = HttSession {
        htt: super::htt_runtime::Runtime::new(wmi.wmi, config),
        image: wmi.image,
        profile: wmi.profile,
    };
    let ready = crate::ath10k::platform::future_heap::build(|| runtime.htt.start()).await;
    (DriverSession::Htt(runtime), ready)
}

// Build the radio in its permanent owner before polling the start. Keep
// the by-value radio, the mutex that receives it and the session in
// separate frames.
#[inline(never)]
fn share_radio(
    radio: super::wmi_runtime::Radio<super::boot::PciBoot>,
) -> alloc::sync::Arc<RadioMutex> {
    alloc::sync::Arc::new(crate::ath10k::platform::Mutex::new(radio))
}

#[inline(never)]
fn new_radio(
    htt: super::htt_runtime::Runtime<super::boot::PciBoot>,
    dialect: super::wmi_boot::Dialect,
    features: u64,
) -> alloc::sync::Arc<RadioMutex> {
    // Linux's default `cryptmode=0` (ATH10K_CRYPT_MODE_HW): station
    // PTK/GTK are offloaded once the firmware confirms them. Under RAW decap
    // software CCMP/BIP stays the per-frame fallback; native-WiFi decap (TLV
    // firmware without RAW_MODE_SUPPORT) has no software data crypto.
    let mut radio = super::wmi_runtime::Radio::new(htt, dialect, features);
    radio.set_hardware_keys(true);
    share_radio(radio)
}

#[inline(never)]
fn radio_session(
    htt: HttSession,
    dialect: super::wmi_boot::Dialect,
) -> alloc::boxed::Box<RadioSession> {
    alloc::boxed::Box::new(RadioSession {
        quarantine: alloc::sync::Arc::new(core::sync::atomic::AtomicBool::new(false)),
        radio: new_radio(htt.htt, dialect, htt.image.features),
        image: htt.image,
        profile: htt.profile,
    })
}

async fn initialize_radio(
    owner: DriverSession,
) -> (
    DriverSession,
    Result<super::wmi_runtime::ScanReady, super::wmi_runtime::Error>,
) {
    let DriverSession::Htt(htt) = owner else {
        return (owner, Err(super::wmi_runtime::Error::Failed));
    };
    let dialect = match super::wmi_boot::Dialect::from_version(htt.image.wmi) {
        Ok(dialect) => dialect,
        Err(error) => {
            return (
                DriverSession::Htt(htt),
                Err(super::wmi_runtime::Error::Wmi(error)),
            )
        }
    };
    let owner = radio_session(htt, dialect);
    // The owner is private until startup returns, so this async mutex
    // cannot contend with scans or recovery.
    let result = {
        let mut radio = owner.radio.lock().await;
        crate::ath10k::platform::future_heap::build(|| radio.start_from_hardware()).await
    };
    (DriverSession::Radio(owner), result)
}

/// Receive-only native scan over the retained HTC/WMI/HTT owner. The caller
/// supplies centre frequencies in MHz from the configured hardware channels.
/// This diagnostic API grants neither station TX nor interface registration.
/// Dropping this future closes further operations until a full owned reset.
#[cfg(feature = "builtin")]
pub async fn scan_passive(
    frequencies: &[u16],
) -> Result<super::wmi_runtime::ScanReport, super::wmi_runtime::Error> {
    let mut cleanup;
    let mut session = SESSION.lock().await;
    let owner = live_radio(&mut session)?;
    let mut radio = owner.radio.lock().await;
    cleanup = DiagnosticScan::new(owner.radio.clone());
    let result = radio.passive_scan(frequencies).await;
    if let Err(error) = &result {
        if let Some(controller) = CONTROLLER.lock().as_mut() {
            controller.scan_error = Some(*error);
        }
    }
    cleanup.finish(result.is_err() && radio.failed_scan_pending());
    drop(radio);
    drop(session);
    drop(cleanup);
    result
}

/// Probe up to sixteen explicit SSIDs (including an empty wildcard) on the
/// initial 2.4-GHz legacy profile. Authenticated current host policy and the
/// immutable factory CTL constrain every probe; prepared peers stay exclusive.
/// Cancellation/failure closes the retained owner until verified full reset.
#[cfg(feature = "builtin")]
pub async fn scan_active(
    frequencies: &[u16],
    ssids: &[Vec<u8>],
) -> Result<super::wmi_runtime::ScanReport, super::wmi_runtime::Error> {
    scan_active_with_ies(frequencies, ssids, &[]).await
}

/// Active scan with up to 256 bytes of complete caller probe IEs. Firmware
/// generates SSID/rates; those elements cannot be duplicated by the caller.
/// Probe content changes neither channel/power permission nor station admission.
#[cfg(feature = "builtin")]
pub async fn scan_active_with_ies(
    frequencies: &[u16],
    ssids: &[Vec<u8>],
    extra_ies: &[u8],
) -> Result<super::wmi_runtime::ScanReport, super::wmi_runtime::Error> {
    use super::wmi_runtime::Error;
    super::wmi_runtime::validate_probe_ies(extra_ies)?;
    let domain = crate::ath10k::platform::reg::ensure_domain().map_err(|_| Error::Unsupported)?;
    let mut cleanup;
    let mut session = SESSION.lock().await;
    let owner = live_radio(&mut session)?;
    let mut radio = owner.radio.lock().await;
    let plan = radio
        .prepare_active_scan(frequencies, ssids, &domain)?
        .with_extra_ies(extra_ies)?;
    cleanup = DiagnosticScan::new(owner.radio.clone());
    let result = radio
        .active_scan(plan, || {
            crate::ath10k::platform::reg::get_domain().ok_or(Error::Unsupported)
        })
        .await;
    if let Err(error) = &result {
        if let Some(controller) = CONTROLLER.lock().as_mut() {
            controller.scan_error = Some(*error);
        }
    }
    cleanup.finish(result.is_err() && radio.failed_scan_pending());
    drop(radio);
    drop(session);
    drop(cleanup);
    result
}

/// Prepare the selected legacy/HT20/qualified HT40 context for a BSS from
/// a completed native scan, constrained by the installed authenticated host
/// regulatory policy and immutable EEPROM CTL. This sends no MLME/data frame,
/// installs no keys and publishes no interface or carrier. Ambiguous firmware
/// progress or cancellation retains the nested DMA owner until full reset.
#[cfg(feature = "builtin")]
pub async fn prepare_station(
    bssid: [u8; 6],
    frequency: u16,
) -> Result<super::wmi_runtime::PeerPrepared, super::wmi_runtime::Error> {
    let domain = crate::ath10k::platform::reg::ensure_domain()
        .map_err(|_| super::wmi_runtime::Error::Unsupported)?;
    let mut session = SESSION.lock().await;
    let owner = live_radio(&mut session)?;
    let quarantine = owner.quarantine.clone();
    let mut radio = owner.radio.lock().await;
    let permission = radio.station_permission(&domain, bssid, frequency)?;
    let validate = || current_station(&permission, &quarantine);
    let result = radio
        .prepare_station_checked(&domain, bssid, frequency, &validate)
        .await;
    if result.is_err() {
        radio.fail_station_data();
    }
    if let Some(controller) = CONTROLLER.lock().as_mut() {
        controller.station_prepared = radio.prepared_peer();
        if let Err(error) = &result {
            controller.station_error = Some(*error);
        }
    }
    result
}

/// Exchange the initial Open-System Authentication, then Association Request,
/// over the retained native firmware/CE owner. The peer must already have been
/// prepared from a completed scan under installed host policy. Returns the
/// matching raw peer response; no firmware association, keys, NIC or controlled
/// port is claimed by this transport prerequisite. Cancellation retains DMA
/// and closes the radio until full reset.
#[cfg(feature = "builtin")]
pub async fn exchange_initial_management(
    frame: &[u8],
) -> Result<alloc::vec::Vec<u8>, super::wmi_runtime::Error> {
    let domain = crate::ath10k::platform::reg::ensure_domain()
        .map_err(|_| super::wmi_runtime::Error::Unsupported)?;
    let mut session = SESSION.lock().await;
    let owner = live_radio(&mut session)?;
    let quarantine = owner.quarantine.clone();
    let mut radio = owner.radio.lock().await;
    let permission = radio.retained_station_permission()?;
    let validate = || current_station(&permission, &quarantine);
    let result = super::wmi_runtime::checked_policy(
        radio.exchange_initial_management(&domain, frame),
        &validate,
    )
    .await;
    if result.is_err() {
        radio.fail_station_data();
    }
    if let Some(controller) = CONTROLLER.lock().as_mut() {
        controller.station_prepared = radio.prepared_peer();
        if let Err(error) = &result {
            controller.station_error = Some(*error);
        }
    }
    result
}

/// Exchange checked legacy Open/WPA2 association and submit native peer/vdev
/// state on the already prepared physical peer. No key, port or NIC is granted.
#[cfg(feature = "builtin")]
pub async fn associate_station(
    ssid: &[u8],
    security: narf_wireless::association::SecurityMode,
    sme_ies: &[u8],
) -> Result<super::wmi_runtime::StationAssociated, super::wmi_runtime::Error> {
    let domain = crate::ath10k::platform::reg::ensure_domain()
        .map_err(|_| super::wmi_runtime::Error::Unsupported)?;
    let mut session = SESSION.lock().await;
    let owner = live_radio(&mut session)?;
    let quarantine = owner.quarantine.clone();
    let mut radio = owner.radio.lock().await;
    let permission = radio.retained_station_permission()?;
    let validate = || current_station(&permission, &quarantine);
    let result = radio
        .associate_station_checked(&domain, ssid, security, sme_ies, &validate)
        .await;
    if result.is_err() {
        radio.fail_station_data();
    }
    if let Some(controller) = CONTROLLER.lock().as_mut() {
        controller.station_prepared = radio.prepared_peer();
        if let Err(error) = &result {
            controller.station_error = Some(*error);
        }
    }
    result
}

/// Retire the current peer and stop its station vdev with native firmware
/// correlation. The registered Device then sees its station closed, and its
/// worker opens the radio and joins a network it retained again.
#[cfg(feature = "builtin")]
pub async fn disconnect_station(
) -> Result<super::wmi_runtime::StationDisconnected, super::wmi_runtime::Error> {
    let mut session = SESSION.lock().await;
    let owner = live_radio(&mut session)?;
    let mut radio = owner.radio.lock().await;
    let result = radio.disconnect_station().await;
    if let Some(controller) = CONTROLLER.lock().as_mut() {
        controller.station_prepared = radio.prepared_peer();
        if let Err(error) = &result {
            controller.station_error = Some(*error);
        }
    }
    result
}

/// Start retained Open/software-CCMP data after checked native association.
/// This grants no netdev; the caller must keep polling the retained owner.
#[cfg(feature = "builtin")]
pub async fn start_station_data(
    pmk: Option<&[u8; 32]>,
) -> Result<super::wmi_runtime::StationLink, super::wmi_runtime::Error> {
    let domain = crate::ath10k::platform::reg::ensure_domain()
        .map_err(|_| super::wmi_runtime::Error::Unsupported)?;
    let mut session = SESSION.lock().await;
    let owner = live_radio(&mut session)?;
    let mut radio = owner.radio.lock().await;
    let permission = radio.retained_station_permission()?;
    let quarantine = owner.quarantine.clone();
    let validate = || current_station(&permission, &quarantine);
    radio
        .start_data_with_nonce_checked(
            &domain,
            pmk,
            || {
                let mut bytes = [0; 32];
                narf_crypto::try_fill_random_bytes(&mut bytes)
                    .ok()
                    .map(|()| bytes)
            },
            &validate,
        )
        .await
}

/// Submit native RTS/CTS intent only after draining the actual current packet
/// owner. Success is CE submission/current-prefix proof, not a firmware/RF ACK.
#[cfg(feature = "builtin")]
pub async fn set_station_protection(
    request: super::wmi_runtime::StationProtection,
) -> Result<super::wmi_runtime::StationProtection, super::wmi_runtime::Error> {
    let mut session = SESSION.lock().await;
    let owner = live_radio(&mut session)?;
    let quarantine = owner.quarantine.clone();
    let mut radio = owner.radio.lock().await;
    radio
        .set_station_protection(request, || {
            if quarantine.load(core::sync::atomic::Ordering::Acquire) {
                return Err(super::wmi_runtime::Error::Failed);
            }
            crate::ath10k::platform::reg::ensure_domain()
                .map_err(|_| super::wmi_runtime::Error::Unsupported)
        })
        .await
}

/// Submit Ethernet through the same retained RAW-mode data owner. The ID is
/// an HTT publication identity, never a fabricated firmware delivery receipt.
#[cfg(feature = "builtin")]
pub async fn transmit_ethernet(bytes: &[u8]) -> Result<u16, super::wmi_runtime::Error> {
    let domain = crate::ath10k::platform::reg::ensure_domain()
        .map_err(|_| super::wmi_runtime::Error::Unsupported)?;
    let mut session = SESSION.lock().await;
    let owner = live_radio(&mut session)?;
    let quarantine = owner.quarantine.clone();
    let mut radio = owner.radio.lock().await;
    let permission = radio.retained_station_permission()?;
    let validate = || current_station(&permission, &quarantine);
    let result =
        super::wmi_runtime::checked_policy(radio.transmit_ethernet(&domain, bytes), &validate)
            .await;
    if result.is_err() {
        radio.fail_station_data();
    }
    result
}

/// Drive actual peer/completion/RAW RX and return admitted Ethernet only after
/// receive quiescence. This API is async; it is not a synchronous netdev hook.
#[cfg(feature = "builtin")]
pub async fn poll_ethernet(
) -> Result<alloc::vec::Vec<alloc::vec::Vec<u8>>, super::wmi_runtime::Error> {
    let domain = crate::ath10k::platform::reg::ensure_domain()
        .map_err(|_| super::wmi_runtime::Error::Unsupported)?;
    let mut session = SESSION.lock().await;
    let owner = live_radio(&mut session)?;
    let quarantine = owner.quarantine.clone();
    let mut radio = owner.radio.lock().await;
    let permission = radio.retained_station_permission()?;
    let validate = || current_station(&permission, &quarantine);
    let result = super::wmi_runtime::checked_policy(radio.poll_ethernet(&domain), &validate).await;
    if result.is_err() {
        radio.fail_station_data();
    }
    result
}

#[cfg(feature = "builtin")]
fn current_station(
    permission: &super::regulatory::Permission,
    quarantine: &core::sync::atomic::AtomicBool,
) -> Result<(), super::wmi_runtime::Error> {
    if quarantine.load(core::sync::atomic::Ordering::Acquire) {
        return Err(super::wmi_runtime::Error::Failed);
    }
    let domain = crate::ath10k::platform::reg::ensure_domain()
        .map_err(|_| super::wmi_runtime::Error::Unsupported)?;
    permission.check(&domain)
}

/// Human-readable driver name keyed on the matched `(vendor, device)`.
/// Used as `PciMatch.name` + `BoundDriver.name`. Must be a `'static`
/// string — the bus registry stores it by reference.
pub const fn name_for(vendor: u16, device: u16) -> &'static str {
    match (vendor, device) {
        (ATHEROS_VENDOR, QCA988X_DEVICE_ID) => "ath10k-qca988x",
        (UBNT_VENDOR, QCA988X_UBNT_DEVICE_ID) => "ath10k-qca988x-ubnt",
        (ATHEROS_VENDOR, QCA9887_DEVICE_ID) => "ath10k-qca9887",
        (ATHEROS_VENDOR, QCA6174_DEVICE_ID) => "ath10k-qca6174",
        (ATHEROS_VENDOR, QCA6164_DEVICE_ID) => "ath10k-qca6164",
        (ATHEROS_VENDOR, QCA99X0_DEVICE_ID) => "ath10k-qca99x0",
        (ATHEROS_VENDOR, QCA9888_DEVICE_ID) => "ath10k-qca9888",
        (ATHEROS_VENDOR, QCA9984_DEVICE_ID) => "ath10k-qca9984",
        (ATHEROS_VENDOR, QCA9377_DEVICE_ID) => "ath10k-qca9377",
        (ATHEROS_VENDOR, AR9462_DEVICE_ID) => "ath10k-ar9462-reject",
        _ => "ath10k",
    }
}

/// Probe entry called by `narf-bus::driver_match` when a matching
/// `(vendor, device)` pair surfaces.
#[cfg(feature = "builtin")]
pub fn probe(device: BusDevice, cap: Cap<BusDeviceCap, Write>) -> Result<(), narf_bus::ProbeError> {
    // Resolve hw_rev from the PCI ID first so we can refuse AR9462
    // before doing any MMIO.
    let hw_rev = match HwRev::from_pci_id(device.id.vendor, device.id.device) {
        Some(HwRev::Ar9462Legacy) => {
            let _ = writeln!(
                crate::ath10k::platform::Console,
                "  ath10k: AR9462 (168c:0034) is ath9k territory, skipping"
            );
            return Err(narf_bus::ProbeError::NotForThisDriver);
        }
        Some(r) => r,
        None => return Err(narf_bus::ProbeError::NotForThisDriver),
    };

    // Verify inherited DMA is parked before any MMIO. An additional
    // matched radio is parked with memory decode off, never reported bound.
    let owner = CONTROLLER
        .lock()
        .as_ref()
        .map(|controller| controller.address);
    let occupied = owner.is_some();
    narf_drivers_wireless_ath_core::qualcomm_pci::park(&device, &cap, false, owner)?;
    if occupied {
        return Err(narf_bus::ProbeError::Other(
            "ath10k singleton already owns another radio",
        ));
    }

    // SAFETY: bus dispatch hands us exclusive BusDeviceCap authority
    // for this device's cfg + BARs for the lifetime of this call.
    // SAFETY: Valid MMIO bounds or trusted driver environment
    let result = unsafe { bring_up(&device, &cap, hw_rev) };
    let dev = match result {
        Ok(d) => d,
        Err(e) => {
            let _ = writeln!(
                crate::ath10k::platform::Console,
                "  ath10k: bring_up failed for {} ({:04x}:{:04x}): {:?}",
                hw_rev.short_name(),
                device.id.vendor,
                device.id.device,
                e,
            );
            return Err(narf_bus::ProbeError::BadDevice);
        }
    };

    // Log the bind. Mirrors iwlwifi's preamble — single-line summary
    // so dmesg stays readable.
    let _ = writeln!(
        crate::ath10k::platform::Console,
        "  ath10k: probed {} ({:04x}:{:04x}, chip_id={:#010x} rev={})",
        hw_rev.short_name(),
        dev.vendor_id,
        dev.device_id,
        dev.chip_id_raw,
        dev.chip_id_rev,
    );
    // Exact profile selection needs the asynchronous BMI target version.
    let _ = writeln!(
        crate::ath10k::platform::Console,
        "  ath10k:   firmware required at /firmware/ath10k/{}/",
        hw_rev.short_name(),
    );

    let mmio = dev.mmio_bar0;
    let revision = dev.chip_id_rev;
    let vid = dev.vendor_id;
    let did = dev.device_id;
    *CONTROLLER.lock() = Some(dev);

    narf_drivers::record_bound(narf_drivers::BoundDriver {
        name: alloc::string::String::from(name_for(vid, did)),
        kind: narf_drivers::BoundKind::Net,
        pci_vid: Some(vid),
        pci_did: Some(did),
        domain: narf_drivers::BoundKind::Net.default_domain(),
    });

    // PCI bus PM: firmware suspend/resume already ran in the async
    // phase; the shim arms PME/_DSW only for a WoW-armed generation.
    narf_power::pci_pm::register_async_prepared_pci_pm(
        "ath10k-pci-pm",
        cap,
        device,
        narf_lib::tcb_arena::TcbArc::new(|| WOW.lock().is_some()),
    );
    crate::ath10k::platform::spawn(crate::ath10k::platform::future_heap::build(move || {
        boot_task(device, cap, mmio, hw_rev, revision)
    }));

    Ok(())
}

/// Map and wake the device and read the fuse-backed chip identity.
/// No reset or DMA starts until the asynchronous boot owner takes over.
///
/// # Safety
/// Caller owns the device's BARs exclusively.
#[cfg(feature = "builtin")]
pub unsafe fn bring_up(
    device: &BusDevice,
    cap: &Cap<BusDeviceCap, Write>,
    hw_rev: HwRev,
) -> Result<Ath10kDevice, ProbeError> {
    crate::ath10k::platform::pci::invoke(cap, || {
        // SAFETY: forwarded exclusive BAR/config ownership. The actual
        // mapping, wake and identity accesses stay inside this invocation.
        unsafe { bring_up_live(device, cap, hw_rev) }
    })
    .map_err(|_| ProbeError::DeviceGone)?
}

#[cfg(feature = "builtin")]
unsafe fn bring_up_live(
    device: &BusDevice,
    cap: &Cap<BusDeviceCap, Write>,
    hw_rev: HwRev,
) -> Result<Ath10kDevice, ProbeError> {
    // SAFETY: caller-asserted BAR exclusivity.
    let mmio_bar0 = narf_drivers_wireless_ath_core::qualcomm_pci::map_bar_control(device, cap, 0)
        .map_err(|_| ProbeError::Bar0MapFailed)?;
    // SAFETY: forwarded; the BAR was just mapped for this function.
    unsafe {
        identify(
            mmio_bar0,
            device.addr,
            device.id.vendor,
            device.id.device,
            hw_rev,
        )
    }
}

/// Wake the target through mapped BAR0 and read its fuse-backed chip
/// identity (both builds: the module maps BAR0 through the KABI).
///
/// # Safety
/// Caller owns the device's BARs exclusively; `mmio_bar0` is its BAR0.
pub(super) unsafe fn identify(
    mmio_bar0: MmioRegion,
    address: crate::ath10k::platform::pci::BusAddr,
    vendor_id: u16,
    device_id: u16,
    hw_rev: HwRev,
) -> Result<Ath10kDevice, ProbeError> {
    let registers = hw_rev.registers().ok_or(ProbeError::LegacyChipRejected)?;
    let required = (registers.pcie_local + 12)
        .max(registers.chip_id + 4)
        .max(registers.soc_core + 24)
        .max(registers.ce_base(registers.ce_count - 1).unwrap() + 0x54);
    if mmio_bar0.len < required {
        return Err(ProbeError::BadBar);
    }
    // Force the target awake before accessing the RTC/CE windows. The
    // register offsets are relative to the per-chip PCI-local window.
    // SAFETY: probe owns the BAR and the bounds above cover this wake register.
    unsafe {
        mmio_bar0.write32(registers.pcie_local + PCIE_SOC_WAKE_ADDRESS, 1);
    }
    let on = if hw_rev == HwRev::Qca99x0 { 7 } else { 3 };
    let mut gone = false;
    let awake = crate::ath10k::platform::responsive_spin_until(
        || {
            // SAFETY: the BAR bounds above cover PCI-local RTC state.
            let state = unsafe { mmio_bar0.read32(registers.pcie_local + RTC_STATE_ADDRESS) };
            if state == u32::MAX {
                gone = true;
                return true;
            }
            state & RTC_STATE_V_MASK == on
        },
        Deadline::after_ms(30),
    );
    if gone {
        return Err(ProbeError::DeviceGone);
    }
    if !awake {
        return Err(ProbeError::WakeTimeout);
    }

    // Presence test — the first read of any BAR0
    // register returns all-FF if the device dropped off the link.
    // `SOC_CHIP_ID` is always present; pick it.
    let chip_id_off = soc_chip_id_address(hw_rev);
    // SAFETY: the selected full BAR-relative offset was checked above.
    let pre_reset_chip_id = unsafe { mmio_bar0.read32(chip_id_off) };
    if pre_reset_chip_id == READ_GONE_U32 {
        return Err(ProbeError::DeviceGone);
    }

    // Re-read the fuse-backed value for the operator-visible log.
    // SAFETY: same.
    let chip_id_raw = unsafe { mmio_bar0.read32(chip_id_off) };
    if chip_id_raw == READ_GONE_U32 {
        return Err(ProbeError::DeviceGone);
    }
    let rev = chip_id_rev(chip_id_raw);

    Ok(Ath10kDevice {
        address,
        mmio_bar0,
        hw_rev,
        chip_id_raw,
        chip_id_rev: rev,
        vendor_id,
        device_id,
        target_info: None,
        boot_error: None,
        firmware_prepared: None,
        firmware_error: None,
        htc_ready: None,
        runtime_error: None,
        wmi_ready: None,
        wmi_error: None,
        htt_ready: None,
        htt_error: None,
        scan_ready: None,
        scan_error: None,
        station_prepared: None,
        station_error: None,
    })
}

/// BMI bootstrap stage of [`boot_task`], split out so its future can be
/// heap-built and type-erased instead of inlining into the boot task.
async fn bmi_bootstrap(
    device: BusDevice,
    cap: Cap<BusDeviceCap, Write>,
    mmio: MmioRegion,
    hw: HwRev,
    revision: u32,
) -> Result<
    (
        super::bmi::Bmi<super::boot::PciBoot>,
        super::bmi::TargetInfo,
    ),
    super::bmi::BmiError,
> {
    let mut transport = super::boot::PciBoot::new(device, cap, mmio, hw)?;
    crate::ath10k::platform::future_heap::build(|| transport.power_up(revision)).await?;
    let mut bmi = super::bmi::Bmi::new(transport);
    let info = crate::ath10k::platform::future_heap::build(|| bmi.target_info()).await?;
    Ok((bmi, info))
}

/// Firmware preparation stage of [`boot_task`] (see [`bmi_bootstrap`]).
async fn prepare_boot(
    device: BusDevice,
    info: super::bmi::TargetInfo,
    mut bmi: super::bmi::Bmi<super::boot::PciBoot>,
) -> Result<(BootSession, FirmwarePrepared), super::firmware::Error> {
    let profile = super::profile::Profile::select(device.id.device, info.version)
        .ok_or(super::firmware::Error::Unsupported)?;
    let mut files =
        crate::ath10k::platform::future_heap::build(super::firmware::RegistryFiles::wait_authority)
            .await?;
    bmi.transport.bind_sources(files.source());
    let image = crate::ath10k::platform::future_heap::build(|| {
        super::firmware::Image::wait_load(&mut files, profile)
    })
    .await?;
    let identity = super::firmware::Identity {
        vendor: device.id.vendor,
        device: device.id.device,
        subsystem_vendor: device.id.subsystem_vendor,
        subsystem_device: device.id.subsystem_id,
    };
    // Linux `ath10k_core_check_smbios` then `ath10k_core_check_dt`,
    // whose variant (when present) replaces the SMBIOS one. The
    // function's DT/NVMEM calibration sources are read once here.
    let sources = super::firmware::Platform::for_device(&device);
    let variant = sources
        .variant
        .clone()
        .unwrap_or_else(|| crate::ath10k::platform::check_smbios().bdf_ext);
    let variant =
        core::str::from_utf8(&variant).map_err(|_| super::firmware::Error::Unsupported)?;
    let address = match device.addr {
        crate::ath10k::platform::pci::BusAddr::Pcie(address) => address,
        _ => return Err(super::firmware::Error::Unsupported),
    };
    crate::ath10k::platform::future_heap::build(|| {
        super::firmware::prepare_for_address(
            &mut bmi,
            &mut files,
            profile,
            identity,
            variant,
            &image,
            Some(address),
            &sources,
        )
    })
    .await?;
    files.seal()?;
    let status = FirmwarePrepared {
        directory: profile.directory,
        api: image.api,
        wmi_operations: image.wmi,
        htt_operations: image.htt,
    };
    let boot = BootSession {
        bmi,
        image,
        profile,
    };
    Ok((boot, status))
}

pub(super) async fn boot_task(
    device: BusDevice,
    cap: Cap<BusDeviceCap, Write>,
    mmio: MmioRegion,
    hw: HwRev,
    revision: u32,
) {
    // Dyn heap futures per stage (#4035): awaiting the stages directly
    // inlined every sub-poll into this closure (35 KiB frame).
    let result = crate::ath10k::platform::future_heap::build(move || {
        bmi_bootstrap(device, cap, mmio, hw, revision)
    })
    .await;
    match result {
        Ok((bmi, info)) => {
            if let Some(controller) = CONTROLLER.lock().as_mut() {
                controller.target_info = Some(info);
            }
            let prepared = crate::ath10k::platform::future_heap::build(move || {
                prepare_boot(device, info, bmi)
            })
            .await;
            match prepared {
                Ok((boot, status)) => {
                    if let Some(controller) = CONTROLLER.lock().as_mut() {
                        controller.firmware_prepared = Some(status);
                    }
                    let _ = writeln!(
                        crate::ath10k::platform::Console,
                        "  ath10k: {} api {} WMI {} HTT {} calibrated image downloaded",
                        status.directory,
                        status.api,
                        status.wmi_operations,
                        status.htt_operations
                    );
                    let (owner, ready) = crate::ath10k::platform::future_heap::build(move || {
                        activate_runtime(boot, hw)
                    })
                    .await;
                    match ready {
                        Ok(ready) => {
                            if let Some(controller) = CONTROLLER.lock().as_mut() {
                                controller.htc_ready = Some(ready);
                            }
                            let _ = writeln!(
                                crate::ath10k::platform::Console,
                                "  ath10k: HTC WMI endpoint {} HTT endpoint {} ready",
                                ready.wmi_endpoint,
                                ready.htt_endpoint
                            );
                            let (owner, result) =
                                crate::ath10k::platform::future_heap::build(move || {
                                    initialize_wmi(owner, hw)
                                })
                                .await;
                            match result {
                                Ok(ready) => {
                                    if let Some(controller) = CONTROLLER.lock().as_mut() {
                                        controller.wmi_ready = Some(ready);
                                    }
                                    let (owner, result) =
                                        crate::ath10k::platform::future_heap::build(move || {
                                            initialize_htt(owner, hw)
                                        })
                                        .await;
                                    match result {
                                        Ok(ready) => {
                                            if let Some(controller) = CONTROLLER.lock().as_mut() {
                                                controller.htt_ready = Some(ready);
                                            }
                                            let _=writeln!(crate::ath10k::platform::Console,"  ath10k: HTT {}.{} with retained packet DMA; station registration pending",ready.major,ready.minor);
                                            let (owner, result) =
                                                crate::ath10k::platform::future_heap::build(
                                                    move || initialize_radio(owner),
                                                )
                                                .await;
                                            let radio = match (&owner, &result) {
                                                (DriverSession::Radio(radio), Ok(_)) => Some((
                                                    radio.radio.clone(),
                                                    radio.quarantine.clone(),
                                                )),
                                                _ => None,
                                            };
                                            // Publish stage facts before exposing the owner to
                                            // recover(); an old task must not overwrite a new
                                            // generation's cleared diagnostics after retirement.
                                            if let Some(controller) = CONTROLLER.lock().as_mut() {
                                                match &result {
                                                    Ok(ready) => {
                                                        controller.scan_ready = Some(*ready)
                                                    }
                                                    Err(error) => {
                                                        controller.scan_error = Some(*error)
                                                    }
                                                }
                                            }
                                            *SESSION.lock().await = Some(owner);
                                            match result {
                                                Ok(ready) => {
                                                    let _=writeln!(crate::ath10k::platform::Console,"  ath10k: retained passive scan vdev with {} receive-only channels; station closed",ready.channels);
                                                    if let Some((radio, quarantine)) = radio {
                                                        match crate::ath10k::platform::future_heap::build(move || {
                                                            wait_publish(radio, quarantine)
                                                        })
                                                        .await
                                                        {
                                                            Ok(_) => {
                                                                RECOVERY_BUDGET.lock().published();
                                                                let _ = writeln!(crate::ath10k::platform::Console,"  ath10k: retained legacy RAW station interface registered, carrier closed");
                                                            }
                                                            Err(error) => {
                                                                let _ = writeln!(crate::ath10k::platform::Console,"  ath10k: station interface admission: {:?}",error);
                                                            }
                                                        }
                                                    }
                                                }
                                                Err(error) => {
                                                    let _=writeln!(crate::ath10k::platform::Console,"  ath10k: retained passive scan setup failed: {:?}",error);
                                                }
                                            }
                                        }
                                        Err(error) => {
                                            if let Some(controller) = CONTROLLER.lock().as_mut() {
                                                controller.htt_error = Some(error);
                                            }
                                            *SESSION.lock().await = Some(owner);
                                            let _ = writeln!(
                                                crate::ath10k::platform::Console,
                                                "  ath10k: retained HTT setup failed: {:?}",
                                                error
                                            );
                                        }
                                    }
                                }
                                Err(error) => {
                                    if let Some(controller) = CONTROLLER.lock().as_mut() {
                                        controller.wmi_error = Some(error);
                                    }
                                    *SESSION.lock().await = Some(owner);
                                    let _ = writeln!(
                                        crate::ath10k::platform::Console,
                                        "  ath10k: retained WMI initialization failed: {:?}",
                                        error
                                    );
                                }
                            }
                        }
                        Err(error) => {
                            if let Some(controller) = CONTROLLER.lock().as_mut() {
                                controller.runtime_error = Some(error);
                            }
                            *SESSION.lock().await = Some(owner);
                            let _ = writeln!(
                                crate::ath10k::platform::Console,
                                "  ath10k: retained runtime activation failed: {:?}",
                                error
                            );
                        }
                    }
                }
                Err(error) => {
                    if let Some(controller) = CONTROLLER.lock().as_mut() {
                        controller.firmware_error = Some(error.clone());
                    }
                    let _ = writeln!(
                        crate::ath10k::platform::Console,
                        "  ath10k: firmware/BDF/OTP preparation failed: {:?}",
                        error
                    );
                }
            }
        }
        Err(error) => {
            if let Some(controller) = CONTROLLER.lock().as_mut() {
                controller.boot_error = Some(error);
            }
            let _ = writeln!(
                crate::ath10k::platform::Console,
                "  ath10k: BMI bootstrap failed: {:?}",
                error
            );
        }
    }
}

/// The module probe's bind (`pci_kabi.rs`): the single-instance slot the
/// built-in probe fills, refused when another radio already holds it.
#[cfg(feature = "module")]
pub(super) fn bind_controller(device: Ath10kDevice) -> bool {
    let mut controller = CONTROLLER.lock();
    if controller.is_some() {
        return false;
    }
    *controller = Some(device);
    true
}

/// Test helper — `true` if the static slot has a bound device.
pub fn is_probed() -> bool {
    CONTROLLER.lock().is_some()
}

/// Borrow the bound controller. Returns `None` if probe hasn't run.
pub fn with_controller<R>(f: impl FnOnce(&Ath10kDevice) -> R) -> Option<R> {
    CONTROLLER.lock().as_ref().map(f)
}

/// Test-only reset of the bound slot.
#[cfg(any(test, feature = "kernel-test"))]
pub fn __reset_for_test() {
    *CONTROLLER.lock() = None;
}
