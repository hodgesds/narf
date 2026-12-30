// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! PCI bus layer of system sleep: Linux `drivers/pci/pci-driver.c`
//! `pci_pm_{suspend,suspend_noirq,resume_noirq,resume}`,
//! `pci_pm_{freeze,freeze_noirq,thaw_noirq,thaw}` and
//! `pci_pm_{poweroff,poweroff_noirq,restore_noirq,restore}`, with the
//! `drivers/pci/pci.c` helpers they call: `pci_save_state` /
//! `pci_restore_state`, `pci_set_power_state`, `pci_prepare_to_sleep`
//! (`pci_target_state` + `pci_enable_wake`), `pci_wake_from_d3`,
//! `pci_pme_active` and `pci_pme_restore`.
//!
//! [`PciDevPm`] is the PM state Linux keeps in `struct pci_dev`
//! (`pm_cap`, `pme_support`, `current_state`, `state_saved`,
//! `wakeup_prepared`, `skip_bus_pm`, `saved_config_space`), built at probe
//! with the wake half of `pci_pm_init`. Drivers call its Linux-named helpers
//! (atlantic's `atl_resume_common` runs `pci_set_power_state(D0)` +
//! `pci_restore_state`, `aq_pci_shutdown` runs `pci_wake_from_d3`).
//!
//! [`PciSystemPm`] wraps a driver's [`DevicePmOps`] the way `pci_bus_type.pm`
//! wraps `dev_pm_ops`; [`register_pci_driver_pm`] puts it in the
//! [`crate::device_pm`] registry, whose fan-out runs every device's normal
//! callback, then every device's late one, then every device's noirq one
//! (Linux `dpm_suspend` / `dpm_suspend_late` / `dpm_suspend_noirq`), and the
//! reverse on resume.
//!
//! Platform power states come from the [`PciPlatformWake`] (ACPI:
//! [`crate::pci_acpi::AcpiPciPlatform`]): `pci_target_state` asks
//! `platform_pci_choose_state` for a power-manageable function, D3cold is
//! D3hot through PMCSR then `pci_platform_power_transition(D3cold)`
//! (`_PS3`, the D0 power resources dropped), and `pci_power_up` /
//! `pci_update_current_state` consult the platform first. The PME poll
//! list (`pci_pme_list_scan`) runs every `PME_TIMEOUT` while a function
//! with `pme_poll` has PME enabled.
//!
//! A runtime-PM owner ([`crate::runtime_pm_pci::link_pci_dev_pm`]) makes
//! `pm_runtime_suspended` and `pm_request_resume` real and arms PME for
//! runtime wake (`pci_dev_run_wake`, `pci_finish_runtime_suspend`).
//!
//! Every `PciDevPm` is known by address, so the `bus->self` walks work for
//! functions that have one: `pci_no_d1d2` (own or parent bridge quirk,
//! [`PciDevPm::set_no_d1d2`]), `PCI_DEV_FLAGS_NO_D3`
//! ([`PciDevPm::set_no_d3`]), a function left in D0 setting its parent
//! bridge's `skip_bus_pm`, and a bridge's D3cold putting every function
//! below it in D3cold (`__pci_bus_set_current_state`). A D3hot exit without
//! No_Soft_Reset waits for the function (`pci_dev_wait`, the Command
//! register path).
//!
//! Not modelled, each a no-op here: runtime-PM interplay in the sleep
//! callbacks (`pm_runtime_resume`, smart-suspend, direct-complete: the
//! `device_pm` fan-out has no prepare / complete phase), PTM, legacy PCI
//! PM, the poll list's bridge `pm_runtime_get_if_active`, Configuration
//! RRS Software Visibility and link retraining in `pci_dev_wait`,
//! `pci_restore_bars` (the saved header carries the BARs), and the PCIe /
//! PCI-X parts of `pci_save_state`. `pm_suspend_no_platform()` is taken as
//! false.

extern crate alloc;

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_bus::msi::SavedMsi;
use narf_bus::msix::SavedMsix;
use narf_bus::pci::{PciError, SavedPciConfig};
use narf_bus::{BusDevice, BusDeviceCap};
use narf_capabilities::{Cap, Write};
use narf_lib::shared_alloc::SharedAllocScope;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::{TcbArc, TcbVec};

use crate::device_pm::{DevicePmError, DevicePmOps, HibernationFns, PmFn};
use narf_lib::tcb_arena::TcbWeak;

/// `-EIO`, `-ENODEV`, `-EINVAL`.
const EIO: i32 = 5;
const ENOTTY: i32 = 25;
const ENODEV: i32 = 19;
const EINVAL: i32 = 22;

/// PMCSR bits (`include/uapi/linux/pci_regs.h`).
const PCI_PM_CTRL_STATE_MASK: u16 = 0x0003;
const PCI_PM_CTRL_NO_SOFT_RESET: u16 = 0x0008;
const PCI_PM_CTRL_PME_ENABLE: u16 = 0x0100;
const PCI_PM_CTRL_PME_STATUS: u16 = 0x8000;
/// `PCI_PM_D3HOT_WAIT` (`dev->d3hot_delay`), `PCI_PM_D2_DELAY`.
pub const PCI_PM_D3HOT_WAIT_US: u64 = 10_000;
pub const PCI_PM_D2_DELAY_US: u64 = 200;

/// Linux `pci_power_t`, in its order (`PCI_D0` = 0 … `PCI_UNKNOWN` = 5).
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum PciState {
    D0 = 0,
    D1 = 1,
    D2 = 2,
    D3Hot = 3,
    D3Cold = 4,
    Unknown = 5,
}

impl PciState {
    /// PMCSR PowerState field.
    const fn from_pmcsr(pmcsr: u16) -> Self {
        match pmcsr & PCI_PM_CTRL_STATE_MASK {
            0 => PciState::D0,
            1 => PciState::D1,
            2 => PciState::D2,
            _ => PciState::D3Hot,
        }
    }
}

/// Configuration-space access the layer needs. [`EcamSleepIo`] is the
/// hardware implementation; tests provide models.
pub trait PciSleepIo: Send + Sync {
    /// PMC, `None` without a usable PM capability (`!dev->pm_cap`).
    fn pmc(&self) -> Option<u16>;
    /// PMCSR; `u16::MAX` when the function does not respond.
    fn read_pmcsr(&self) -> u16;
    fn write_pmcsr(&self, pmcsr: u16);
    /// `pci_save_state`'s register snapshot.
    fn save_state(&self) -> Result<(), PciError>;
    /// `pci_restore_state`'s register writes; a no-op before any save.
    fn restore_state(&self) -> Result<(), PciError>;
    /// The PCI PM transition delays. Sleep callbacks run with interrupts
    /// gated, so this is a bounded wait, never a scheduler sleep.
    fn delay_us(&self, us: u64);
    /// The Command register (`pci_dev_wait` polls it until it is not
    /// all-ones, `PCI_POSSIBLE_ERROR`). Models answer "ready".
    fn read_command(&self) -> u32 {
        0
    }
}

/// The platform half of PCI PM: Linux's `platform_pci_*` wrappers in
/// `drivers/pci/pci.c`, backed by ACPI (`drivers/pci/pci-acpi.c`,
/// [`crate::pci_acpi::AcpiPciPlatform`]). Without one the layer behaves as
/// Linux does with `acpi_pci_disabled` (or no ACPI companion): wake setup
/// succeeds, nothing is power-manageable, and the defaults below hold.
pub trait PciPlatformWake: Send + Sync {
    /// `platform_pci_set_wakeup` (`acpi_pci_wakeup`: `_PRW` GPE, `_DSW`,
    /// wake power resources). 0 or a negative errno.
    fn set_wakeup(&self, enable: bool) -> i32;
    /// `pci_acpi_setup`'s wake half: the companion's
    /// `adev->wakeup.flags.valid`, which makes the function wakeup-capable.
    fn wakeup_valid(&self) -> bool {
        false
    }
    /// `platform_pci_power_manageable` (`acpi_pci_power_manageable`).
    fn power_manageable(&self) -> bool {
        false
    }
    /// `platform_pci_set_power_state` (`acpi_pci_set_power_state`): 0 or a
    /// negative errno; `-ENODEV` without a companion.
    fn set_power_state(&self, _state: PciState) -> i32 {
        -ENODEV
    }
    /// `platform_pci_get_power_state` (`acpi_pci_get_power_state`).
    fn get_power_state(&self) -> PciState {
        PciState::Unknown
    }
    /// `platform_pci_refresh_power_state`.
    fn refresh_power_state(&self) {}
    /// `platform_pci_choose_state` (`acpi_pci_choose_state`) for a device
    /// that may wake (`device_may_wakeup`) and may enter D3cold
    /// (`d3cold_allowed && !no_d3cold`); `None` is `PCI_POWER_ERROR`.
    fn choose_state(&self, _may_wakeup: bool, _d3cold_allowed: bool) -> Option<PciState> {
        None
    }
    /// The companion can remove power for D3cold: power-manageable with
    /// `_PR0` and `_PR3` power resources (the D3cold state is valid)
    /// and no PM QoS `NO_POWER_OFF`. Stricter than
    /// `platform_pci_choose_state`, which may name D3cold and let
    /// `acpi_device_set_power` silently stop at D3hot; a runtime-PM
    /// platform provider selects D3cold only on this proven route.
    fn d3cold_supported(&self) -> bool {
        false
    }
    /// `pci_pr3_present`: `Some(true)` when the companion is
    /// power-manageable with `_PR3` power resources, `Some(false)`
    /// when the platform resolved and it is not, `None` while the
    /// platform is unresolved (no Power grant yet).
    fn pr3_present(&self) -> Option<bool> {
        None
    }
    /// `pci_acpi_setup`'s `acpi_device_power_add_dependent(adev, dev)`:
    /// for a companion that can wake, the function (`key`) becomes a
    /// dependent of its `_PR0` power resources, so `resume`
    /// (`pm_request_resume`) runs when a shared one turns back on.
    fn power_add_dependent(&self, _key: u64, _resume: crate::acpi_device_pm::DependentResume) {}
    /// `pci_acpi_cleanup`'s `acpi_device_power_remove_dependent`.
    fn power_remove_dependent(&self, _key: u64) {}
    /// `pci_acpi_add_pm_notifier(adev, pci_dev)` (`acpi_add_pm_notifier(adev,
    /// &pci_dev->dev, pci_acpi_wake_dev)`): `func` runs when the companion
    /// gets a wake notification.
    fn add_pm_notifier(&self, _func: crate::acpi_device_pm::WakeNotify) {}
    /// `pci_acpi_remove_pm_notifier(adev)`.
    fn remove_pm_notifier(&self) {}
}

/// ECAM-backed [`PciSleepIo`]: PMC/PMCSR through `narf_bus::pci::pme`, the
/// type-0 header of `narf_bus::pci::save_config`, an enabled MSI
/// capability (`narf_bus::msi::save_msi`) and enabled MSI-X with its table
/// (`narf_bus::msix::save_msix`).
pub struct EcamSleepIo {
    cap: Cap<BusDeviceCap, Write>,
    device: BusDevice,
    saved: IrqSafeSpinLock<Option<SavedState>>,
}

#[derive(Clone)]
struct SavedState {
    header: SavedPciConfig,
    msi: Option<SavedMsi>,
    msix: Option<SavedMsix>,
}

impl fmt::Debug for EcamSleepIo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EcamSleepIo")
            .field("device", &self.device)
            .finish_non_exhaustive()
    }
}

impl EcamSleepIo {
    pub fn new(cap: Cap<BusDeviceCap, Write>, device: BusDevice) -> Self {
        Self {
            cap,
            device,
            saved: IrqSafeSpinLock::new(None),
        }
    }
}

impl PciSleepIo for EcamSleepIo {
    fn pmc(&self) -> Option<u16> {
        // No PM capability, an unsupported PM version, or a function that
        // does not respond (`registers` refuses an all-ones PMCSR).
        narf_bus::pci::pme::registers(&self.cap, &self.device)
            .ok()
            .map(|pm| pm.pmc)
    }
    fn read_pmcsr(&self) -> u16 {
        narf_bus::pci::pme::registers(&self.cap, &self.device)
            .map(|pm| pm.pmcsr)
            .unwrap_or(u16::MAX)
    }
    fn write_pmcsr(&self, pmcsr: u16) {
        let _ = narf_bus::pci::pme::write_pmcsr(&self.cap, &self.device, pmcsr);
    }
    fn save_state(&self) -> Result<(), PciError> {
        let header = narf_bus::pci::save_config(&self.cap, &self.device)?;
        let msi = narf_bus::msi::save_msi(&self.cap, &self.device)
            .ok()
            .filter(SavedMsi::enabled);
        // The MSI-X table as Linux's MSI descriptors cache it.
        let msix = narf_bus::msix::save_msix(&self.cap, &self.device)
            .ok()
            .flatten();
        *self.saved.lock() = Some(SavedState { header, msi, msix });
        Ok(())
    }
    fn restore_state(&self) -> Result<(), PciError> {
        let saved = self.saved.lock().clone();
        let Some(saved) = saved else {
            return Ok(());
        };
        narf_bus::pci::restore_config(&self.cap, &self.device, &saved.header)?;
        // pci_restore_msi_state: __pci_restore_msi_state then
        // __pci_restore_msix_state, each only when it was enabled.
        if let Some(msi) = saved.msi {
            let _ = narf_bus::msi::restore_msi(&self.cap, &self.device, &msi);
        }
        if let Some(msix) = saved.msix {
            let _ = narf_bus::msix::restore_msix(&self.cap, &self.device, &msix);
        }
        Ok(())
    }
    fn delay_us(&self, us: u64) {
        let deadline = narf_time::Deadline::after_ms(us.div_ceil(1000));
        let _ = narf_scheduler::responsive_spin_until(|| false, deadline);
    }
    fn read_command(&self) -> u32 {
        narf_bus::pci::read_config32(&self.cap, &self.device, 0x04).unwrap_or(u32::MAX)
    }
}

/// `PCIE_RESET_READY_POLL_MS`: how long `pci_dev_wait` waits for a function
/// to answer config requests after a reset.
pub const PCIE_RESET_READY_POLL_MS: u64 = 60_000;

/// Every `PciDevPm`, for the `bus->self` / subordinate-bus walks
/// (`pci_no_d1d2`, `skip_bus_pm`, `__pci_bus_set_current_state`).
static PCI_DEVS: IrqSafeSpinLock<TcbVec<Weak<PciDevPm>>> = IrqSafeSpinLock::new(TcbVec::new());

/// The `PciDevPm` of `device`, if one exists.
fn pci_dev_of(device: &BusDevice) -> Option<Arc<PciDevPm>> {
    PCI_DEVS
        .lock()
        .iter()
        .filter_map(Weak::upgrade)
        .find(|d| d.device.addr == device.addr)
}

/// `PME_TIMEOUT`: how long between PME checks (ms).
pub const PME_TIMEOUT_MS: u64 = 1000;

/// `pci_pme_list`: the functions whose PME is polled.
static PME_LIST: IrqSafeSpinLock<TcbVec<Weak<PciDevPm>>> = IrqSafeSpinLock::new(TcbVec::new());
/// `pci_pme_work` is queued.
static PME_WORK_QUEUED: AtomicBool = AtomicBool::new(false);
/// Fixtures hold the poll work so it cannot race their own scan.
static PME_WORK_HELD: AtomicBool = AtomicBool::new(false);

/// `queue_delayed_work(system_freezable_wq, &pci_pme_work, PME_TIMEOUT)`:
/// one task rescans every `PME_TIMEOUT` while the list is not empty.
fn queue_pme_scan() {
    if PME_WORK_QUEUED.swap(true, Ordering::AcqRel) {
        return;
    }
    narf_scheduler::spawn(async {
        loop {
            narf_time::sleep_ms(PME_TIMEOUT_MS).await;
            if PME_WORK_HELD.load(Ordering::Acquire) {
                continue;
            }
            if !pci_pme_list_scan() {
                PME_WORK_QUEUED.store(false, Ordering::Release);
                // A function that joined after the last scan saw the work
                // still queued; requeue for it.
                if !PME_LIST.lock().is_empty() {
                    queue_pme_scan();
                }
                return;
            }
        }
    });
}

/// `pci_pme_list_scan`: every listed function with `pme_poll` that is
/// runtime-suspended outside D3cold is checked (`pci_pme_wakeup`); one
/// whose `pme_poll` was cleared, or that is gone, leaves the list. Returns
/// whether the list still has entries (the work is requeued).
pub fn pci_pme_list_scan() -> bool {
    let entries = {
        let mut list = PME_LIST.lock();
        list.retain(|d| d.upgrade().is_some_and(|d| d.pme_poll()));
        list.iter().filter_map(Weak::upgrade).collect::<Vec<_>>()
    };
    for dev in &entries {
        // The device should be suspended, but its config space must be
        // accessible: not D3cold.
        if dev.pm_runtime_suspended() && dev.current_state() != PciState::D3Cold {
            dev.pci_pme_wakeup(false);
        }
    }
    !PME_LIST.lock().is_empty()
}

/// Number of functions on the PME poll list.
pub fn pme_list_len() -> usize {
    PME_LIST
        .lock()
        .iter()
        .filter(|d| d.strong_count() > 0)
        .count()
}

/// Hold (or release) the poll work while a fixture drives
/// [`pci_pme_list_scan`] itself.
#[doc(hidden)]
pub fn __test_hold_pme_work(hold: bool) {
    PME_WORK_HELD.store(hold, Ordering::Release);
}

#[derive(Copy, Clone, Debug)]
struct Caps {
    pme_support: u8,
    d1: bool,
    d2: bool,
}

/// The PM part of Linux `struct pci_dev` plus the helpers of
/// `drivers/pci/pci.c` that work on it. Return values follow Linux: 0, a
/// positive "not done" (`__pci_enable_wake`'s 1) or a negative errno.
pub struct PciDevPm {
    /// This device, for the PME poll list.
    me: Weak<PciDevPm>,
    cap: Cap<BusDeviceCap, Write>,
    device: BusDevice,
    io: TcbArc<dyn PciSleepIo>,
    platform: Option<TcbArc<dyn PciPlatformWake>>,
    /// `pm_cap` / `pme_support` / `d1_support` / `d2_support`.
    caps: Option<Caps>,
    /// `pci_power_manageable`: a function without a subordinate bus (a
    /// type-0 header); NARF has no `bridge_d3`.
    power_manageable: bool,
    state_saved: AtomicBool,
    wakeup_prepared: AtomicBool,
    skip_bus_pm: AtomicBool,
    current: IrqSafeSpinLock<PciState>,
    /// `pme_poll`: PME is polled (`pci_pme_list_scan`) while enabled.
    pme_poll: AtomicBool,
    /// `no_d1d2` (a quirk: D1 / D2 must not be used).
    no_d1d2: AtomicBool,
    /// `dev_flags & PCI_DEV_FLAGS_NO_D3` (a quirk: never D3).
    no_d3: AtomicBool,
    /// `d3cold_allowed` (sysfs `d3cold_allowed`, default on).
    d3cold_allowed: AtomicBool,
    /// `pm_runtime_suspended(&dev->dev)`, as a fixture reports it.
    runtime_suspended: AtomicBool,
    /// The runtime-PM owner (`dev->power` of a function whose PCI runtime
    /// PM layer is linked, [`crate::runtime_pm_pci::link_pci_dev_pm`]).
    runtime: IrqSafeSpinLock<Option<TcbWeak<crate::runtime_pm::RuntimePmDevice>>>,
    /// `pm_request_resume(&dev->dev)` for a PME the poll list found.
    resume_request: IrqSafeSpinLock<Option<TcbArc<dyn Fn() + Send + Sync>>>,
}

impl fmt::Debug for PciDevPm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PciDevPm")
            .field("device", &self.device)
            .field("current", &self.current_state())
            .field("state_saved", &self.state_saved())
            .field("wakeup_prepared", &self.wakeup_prepared())
            .finish_non_exhaustive()
    }
}

impl PciDevPm {
    /// The function's PM state over ECAM, initialised as `pci_pm_init` and
    /// `pci_acpi_setup` do, with its ACPI platform when the firmware has
    /// one for it ([`crate::pci_acpi::DeferredAcpiPciPlatform`]: resolved
    /// now, or once the platform's Power grant is installed).
    pub fn new(cap: Cap<BusDeviceCap, Write>, device: BusDevice) -> Arc<Self> {
        let _shared = SharedAllocScope::enter();
        let io: TcbArc<dyn PciSleepIo> = TcbArc::new(EcamSleepIo::new(cap, device));
        let bridge = narf_bus::pci::bridge_bus_range(&device).is_some();
        let platform: TcbArc<dyn PciPlatformWake> =
            crate::pci_acpi::DeferredAcpiPciPlatform::new(cap, device);
        Self::with_io(cap, device, io, Some(platform), !bridge)
    }

    /// [`Self::new`] over an explicit [`PciSleepIo`] and platform wake
    /// (models, or a platform that owns an ACPI wake route).
    pub fn with_io(
        cap: Cap<BusDeviceCap, Write>,
        device: BusDevice,
        io: TcbArc<dyn PciSleepIo>,
        platform: Option<TcbArc<dyn PciPlatformWake>>,
        power_manageable: bool,
    ) -> Arc<Self> {
        // The transitions, the PME poll, the ACPI notifiers and sysfs use the
        // function, each in its own protection domain.
        let _shared = SharedAllocScope::enter();
        // pci_pm_init: D1 / D2 support only without pci_no_d1d2 (here the
        // parent bridge's; the function's own quirk is set afterwards and
        // then gates the transitions).
        let no_d1d2 = narf_bus::pci::upstream_bridge(&device)
            .and_then(|b| pci_dev_of(&b))
            .is_some_and(|b| b.no_d1d2.load(Ordering::Acquire));
        let caps = io.pmc().filter(|pmc| pmc & 7 <= 3).map(|pmc| Caps {
            pme_support: ((pmc >> 11) & 0x1f) as u8,
            d1: !no_d1d2 && pmc & (1 << 9) != 0,
            d2: !no_d1d2 && pmc & (1 << 10) != 0,
        });
        let dev = Arc::new_cyclic(|me| Self {
            me: me.clone(),
            cap,
            device,
            io,
            platform,
            caps,
            power_manageable,
            state_saved: AtomicBool::new(false),
            wakeup_prepared: AtomicBool::new(false),
            skip_bus_pm: AtomicBool::new(false),
            current: IrqSafeSpinLock::new(PciState::Unknown),
            pme_poll: AtomicBool::new(false),
            no_d1d2: AtomicBool::new(false),
            no_d3: AtomicBool::new(false),
            d3cold_allowed: AtomicBool::new(true),
            runtime_suspended: AtomicBool::new(false),
            runtime: IrqSafeSpinLock::new(None),
            resume_request: IrqSafeSpinLock::new(None),
        });
        {
            let mut devs = PCI_DEVS.lock();
            devs.retain(|d| d.strong_count() > 0);
            devs.push(Arc::downgrade(&dev));
        }
        dev.pci_pm_init();
        dev.pci_acpi_setup();
        dev
    }

    /// `pci_upstream_bridge(dev)`'s `PciDevPm` (`dev->bus->self`).
    fn upstream(&self) -> Option<Arc<PciDevPm>> {
        narf_bus::pci::upstream_bridge(&self.device).and_then(|b| pci_dev_of(&b))
    }

    /// `pci_no_d1d2(dev)`: the function's or its parent bridge's `no_d1d2`.
    pub fn pci_no_d1d2(&self) -> bool {
        self.no_d1d2.load(Ordering::Acquire)
            || self
                .upstream()
                .is_some_and(|b| b.no_d1d2.load(Ordering::Acquire))
    }

    /// Quirk: `dev->no_d1d2 = 1` (`quirk_no_pm_reset`-style fixups run before
    /// `pci_pm_init`; later it only affects transitions and the children).
    pub fn set_no_d1d2(&self, on: bool) {
        self.no_d1d2.store(on, Ordering::Release);
    }

    /// Quirk: `dev->dev_flags |= PCI_DEV_FLAGS_NO_D3`.
    pub fn set_no_d3(&self, on: bool) {
        self.no_d3.store(on, Ordering::Release);
    }

    /// `dev->skip_bus_pm`.
    pub fn skip_bus_pm(&self) -> bool {
        self.skip_bus_pm.load(Ordering::Acquire)
    }

    /// `pci_dev_wait(dev, reset_type, timeout)` without Configuration RRS
    /// Software Visibility: the Command register is read until it is not
    /// all-ones, sleeping 1, 2, 4 … ms; `-ENOTTY` once the delay passed
    /// `timeout_ms`.
    pub fn pci_dev_wait(&self, timeout_ms: u64) -> i32 {
        let mut delay = 1u64;
        loop {
            if self.io.read_command() != u32::MAX {
                return 0;
            }
            if delay > timeout_ms {
                return -ENOTTY;
            }
            self.io.delay_us(delay * 1000);
            delay *= 2;
        }
    }

    /// `pci_acpi_setup`'s wake half (after `pci_pm_init`, at device add):
    /// a companion that can wake makes the function wakeup-capable, and
    /// its wakeup is disabled (`acpi_pci_wakeup(pci_dev, false)`).
    fn pci_acpi_setup(&self) {
        let Some(platform) = self.platform.as_ref() else {
            return;
        };
        // pci_acpi_add_pm_notifier: pci_acpi_wake_dev on a wake notify.
        let me = self.me.clone();
        platform.add_pm_notifier(Arc::new(move || {
            if let Some(dev) = me.upgrade() {
                dev.pci_acpi_wake_dev();
            }
        }));
        // acpi_device_power_add_dependent: the platform adds it once its
        // companion is known to wake (a deferred platform when it resolves).
        let me = self.me.clone();
        platform.power_add_dependent(
            self.dependent_key(),
            Arc::new(move || {
                if let Some(dev) = me.upgrade() {
                    dev.pm_request_resume();
                }
            }),
        );
        if !platform.wakeup_valid() {
            return;
        }
        let _ = narf_bus::wakeup::device_set_wakeup_capable(&self.cap, &self.device, true);
        platform.set_wakeup(false);
    }

    /// `pci_acpi_wake_dev(context)`: the companion got a wake notification
    /// (its `_PRW` GPE fired, or AML did `Notify(dev, 2)`). PME polling is
    /// no longer needed; a function in D3cold only reports the wakeup and
    /// asks to resume; otherwise a set PME_Status is cleared first
    /// (`pci_check_pme_status`). Then `pci_wakeup_event` (`pm_wakeup_event(
    /// dev, 100)`) and `pm_request_resume`. (`pci_pme_wakeup_bus` of a
    /// bridge's subordinate bus has nothing to walk: NARF keeps no bus tree
    /// of `PciDevPm`s.)
    pub fn pci_acpi_wake_dev(&self) {
        self.pme_poll.store(false, Ordering::Release);
        if self.current_state() == PciState::D3Cold {
            narf_bus::wakeup::pm_wakeup_event(&self.device, 100);
            self.pm_request_resume();
            return;
        }
        if self.pme_support() != 0 {
            let _ = self.pci_check_pme_status();
        }
        narf_bus::wakeup::pm_wakeup_event(&self.device, 100);
        self.pm_request_resume();
    }

    /// This function's identity as a power-resource dependent.
    fn dependent_key(&self) -> u64 {
        Weak::as_ptr(&self.me) as u64
    }

    /// `pm_request_resume(&dev->dev)`: the runtime-PM owner's resume
    /// request ([`Self::set_resume_request`]), nothing without one.
    pub fn pm_request_resume(&self) {
        let request = self.resume_request.lock().clone();
        if let Some(request) = request {
            request();
        }
    }

    /// `pci_pm_init` after the capability walk: a PME-capable function
    /// becomes wakeup-capable with PME off; then the function is powered
    /// up if it is not in D0 (`pci_set_full_power_state`) and its state
    /// read back (`pci_update_current_state(dev, PCI_D0)`).
    fn pci_pm_init(&self) {
        self.wakeup_prepared.store(false, Ordering::Release);

        if self.caps.is_some_and(|c| c.pme_support != 0) {
            self.pme_poll.store(true, Ordering::Release);
            let _ = narf_bus::wakeup::device_set_wakeup_capable(&self.cap, &self.device, true);
            self.pci_pme_active(false);
        }
        self.pci_update_current_state(PciState::Unknown);
        if self.current_state() == PciState::D0 {
            // No need for a full power-up, just sync the platform state.
            self.platform_pci_set_power_state(PciState::D0);
        } else {
            let _ = self.pci_set_full_power_state();
        }
        self.pci_update_current_state(PciState::D0);
    }

    pub fn device(&self) -> &BusDevice {
        &self.device
    }
    /// `dev->current_state`.
    pub fn current_state(&self) -> PciState {
        *self.current.lock()
    }
    fn set_current(&self, state: PciState) {
        *self.current.lock() = state;
    }
    /// `dev->state_saved`.
    pub fn state_saved(&self) -> bool {
        self.state_saved.load(Ordering::Acquire)
    }
    /// `dev->wakeup_prepared`.
    pub fn wakeup_prepared(&self) -> bool {
        self.wakeup_prepared.load(Ordering::Acquire)
    }
    /// `dev->pme_support` (bit0 = D0 … bit4 = D3cold); 0 without `pm_cap`.
    pub fn pme_support(&self) -> u8 {
        self.caps.map_or(0, |c| c.pme_support)
    }
    /// `device_may_wakeup(&dev->dev)`.
    pub fn device_may_wakeup(&self) -> bool {
        narf_bus::wakeup::device_may_wakeup(&self.device)
    }

    /// `pci_save_state`: snapshot the registers, `state_saved` set.
    pub fn pci_save_state(&self) -> i32 {
        let r = self.io.save_state();
        self.state_saved.store(true, Ordering::Release);
        if r.is_err() {
            -EIO
        } else {
            0
        }
    }

    /// `pci_restore_state`: write the last snapshot back (none before the
    /// first save), `state_saved` cleared.
    pub fn pci_restore_state(&self) {
        let _ = self.io.restore_state();
        self.state_saved.store(false, Ordering::Release);
    }

    /// `pci_update_current_state(dev, state)`: PMCSR's PowerState (D3cold
    /// for an all-ones read), or `state` without a PM capability.
    pub fn pci_update_current_state(&self, state: PciState) {
        if self.platform_pci_get_power_state() == PciState::D3Cold {
            self.set_current(PciState::D3Cold);
        } else if self.caps.is_some() {
            let pmcsr = self.io.read_pmcsr();
            if pmcsr == u16::MAX {
                self.set_current(PciState::D3Cold);
                return;
            }
            self.set_current(PciState::from_pmcsr(pmcsr));
        } else {
            self.set_current(state);
        }
    }

    /// `pci_pme_capable(dev, state)`.
    pub fn pci_pme_capable(&self, state: PciState) -> bool {
        self.caps
            .is_some_and(|c| c.pme_support & (1 << state as u8) != 0)
    }

    /// `__pci_pme_active(dev, enable)`.
    fn __pci_pme_active(&self, enable: bool) {
        if self.pme_support() == 0 {
            return;
        }
        let mut pmcsr = self.io.read_pmcsr();
        pmcsr |= PCI_PM_CTRL_PME_STATUS | PCI_PM_CTRL_PME_ENABLE;
        if !enable {
            pmcsr &= !PCI_PM_CTRL_PME_ENABLE;
        }
        self.io.write_pmcsr(pmcsr);
    }

    /// `pci_pme_active(dev, enable)`: `__pci_pme_active`, then a function
    /// with `pme_poll` joins (or leaves) the PME poll list; the first entry
    /// queues `pci_pme_list_scan` after `PME_TIMEOUT`.
    pub fn pci_pme_active(&self, enable: bool) {
        self.__pci_pme_active(enable);
        if !self.pme_poll.load(Ordering::Acquire) {
            return;
        }
        let mut list = PME_LIST.lock();
        list.retain(|d| d.strong_count() > 0 && !Weak::ptr_eq(d, &self.me));
        if enable {
            list.push(self.me.clone());
            if list.len() == 1 {
                drop(list);
                queue_pme_scan();
            }
        }
    }

    /// `dev->pme_poll`.
    pub fn pme_poll(&self) -> bool {
        self.pme_poll.load(Ordering::Acquire)
    }

    /// Whether the function is on the PME poll list.
    pub fn on_pme_list(&self) -> bool {
        PME_LIST.lock().iter().any(|d| Weak::ptr_eq(d, &self.me))
    }

    /// `pm_runtime_suspended(&dev->dev)` as the runtime-PM owner sees it
    /// (the poll list only checks runtime-suspended functions).
    pub fn set_runtime_suspended(&self, suspended: bool) {
        self.runtime_suspended.store(suspended, Ordering::Release);
    }

    /// The function's `pm_request_resume` for a PME found by polling.
    pub fn set_resume_request(&self, request: Option<TcbArc<dyn Fn() + Send + Sync>>) {
        if let Some(request) = &request {
            narf_memory::debug_assert_shared(&**request);
        }
        *self.resume_request.lock() = request;
    }

    /// Link (or unlink) the function's runtime-PM owner: its status is
    /// `pm_runtime_suspended` from now on, and `pm_request_resume` queues
    /// its resume (`RuntimePmDevice::request_resume`).
    pub fn set_runtime_pm(&self, rpm: Option<&TcbArc<crate::runtime_pm::RuntimePmDevice>>) {
        *self.runtime.lock() = rpm.map(TcbArc::downgrade);
        let request: Option<TcbArc<dyn Fn() + Send + Sync>> = rpm.map(|rpm| {
            let rpm = TcbArc::downgrade(rpm);
            TcbArc::new(move || {
                if let Some(rpm) = rpm.upgrade() {
                    let _ = rpm.request_resume();
                }
            }) as TcbArc<dyn Fn() + Send + Sync>
        });
        *self.resume_request.lock() = request;
    }

    /// `pm_runtime_suspended(&dev->dev)`: the linked runtime-PM owner's
    /// status is `RPM_SUSPENDED`, else what a fixture set.
    pub fn pm_runtime_suspended(&self) -> bool {
        let rpm = self.runtime.lock().as_ref().and_then(TcbWeak::upgrade);
        match rpm {
            Some(rpm) => rpm.status() == crate::runtime_pm::RpmStatus::Suspended,
            None => self.runtime_suspended.load(Ordering::Acquire),
        }
    }

    /// `pci_dev_run_wake(dev)`: PME can signal runtime wakeup from the
    /// runtime target state, and the function or a bridge above it can
    /// wake (`device_can_wakeup`).
    pub fn pci_dev_run_wake(&self) -> bool {
        if self.pme_support() == 0 {
            return false;
        }
        // PME-capable in principle, but not from the target power state.
        if !self.pci_pme_capable(self.pci_target_state(true)) {
            return false;
        }
        if narf_bus::wakeup::device_can_wakeup(&self.device) {
            return true;
        }
        let mut dev = self.device;
        while let Some(bridge) = narf_bus::pci::upstream_bridge(&dev) {
            if narf_bus::wakeup::device_can_wakeup(&bridge) {
                return true;
            }
            dev = bridge;
        }
        false
    }

    /// `pci_finish_runtime_suspend`'s wake half, before the function goes
    /// to `target`: `__pci_enable_wake(dev, target, pci_dev_run_wake(dev))`,
    /// which puts a polled function on the PME poll list.
    pub fn pci_runtime_suspend_wake(&self, target: PciState) {
        let run_wake = self.pci_dev_run_wake();
        let _ = self.enable_wake(target, run_wake);
    }

    /// `pci_pm_runtime_resume`'s `__pci_enable_wake(pci_dev, PCI_D0, false)`
    /// (also `pci_finish_runtime_suspend`'s undo when the transition fails).
    pub fn pci_runtime_resume_wake(&self) {
        let _ = self.enable_wake(PciState::D0, false);
    }

    /// The runtime PCI layer moved the function to `state`
    /// (`dev->current_state`).
    pub fn note_runtime_state(&self, state: PciState) {
        self.set_current(state);
    }

    /// `pci_check_pme_status`: a set PME_Status is cleared and PME_En turned
    /// off; true when both were set.
    pub fn pci_check_pme_status(&self) -> bool {
        if self.caps.is_none() {
            return false;
        }
        let mut pmcsr = self.io.read_pmcsr();
        if pmcsr & PCI_PM_CTRL_PME_STATUS == 0 {
            return false;
        }
        let mut ret = false;
        // Clear PME status; disable PME to avoid an interrupt flood.
        pmcsr |= PCI_PM_CTRL_PME_STATUS;
        if pmcsr & PCI_PM_CTRL_PME_ENABLE != 0 {
            pmcsr &= !PCI_PM_CTRL_PME_ENABLE;
            ret = true;
        }
        self.io.write_pmcsr(pmcsr);
        ret
    }

    /// `pci_pme_wakeup(dev, pme_poll_reset)`: a PME found is a wakeup event
    /// (`pci_wakeup_event`: `pm_wakeup_event(&dev->dev, 100)`) and a resume
    /// request.
    pub fn pci_pme_wakeup(&self, pme_poll_reset: bool) {
        if pme_poll_reset {
            self.pme_poll.store(false, Ordering::Release);
        }
        if self.pci_check_pme_status() {
            narf_bus::wakeup::pm_wakeup_event(&self.device, 100);
            self.pm_request_resume();
        }
    }

    /// `pci_pme_restore`: PME_En as `wakeup_prepared` says; PME_Status
    /// acknowledged only when wakeup is not prepared.
    pub fn pci_pme_restore(&self) {
        if self.pme_support() == 0 {
            return;
        }
        let mut pmcsr = self.io.read_pmcsr();
        if self.wakeup_prepared() {
            pmcsr |= PCI_PM_CTRL_PME_ENABLE;
            pmcsr &= !PCI_PM_CTRL_PME_STATUS;
        } else {
            pmcsr &= !PCI_PM_CTRL_PME_ENABLE;
            pmcsr |= PCI_PM_CTRL_PME_STATUS;
        }
        self.io.write_pmcsr(pmcsr);
    }

    /// `platform_pci_power_manageable`.
    fn platform_pci_power_manageable(&self) -> bool {
        self.platform.as_ref().is_some_and(|p| p.power_manageable())
    }

    /// `platform_pci_set_power_state`: `-ENODEV` without a platform.
    fn platform_pci_set_power_state(&self, state: PciState) -> i32 {
        self.platform
            .as_ref()
            .map_or(-ENODEV, |p| p.set_power_state(state))
    }

    /// `platform_pci_get_power_state`.
    fn platform_pci_get_power_state(&self) -> PciState {
        self.platform
            .as_ref()
            .map_or(PciState::Unknown, |p| p.get_power_state())
    }

    /// `pci_platform_power_transition(dev, state)`: the platform's
    /// transition, then the state read back; a failure leaves a function
    /// without a PM capability in D0.
    pub fn pci_platform_power_transition(&self, state: PciState) -> i32 {
        let error = self.platform_pci_set_power_state(state);
        if error == 0 {
            self.pci_update_current_state(state);
        } else if self.caps.is_none() {
            self.set_current(PciState::D0);
        }
        error
    }

    /// `pci_refresh_power_state`: the platform's view refreshed, then the
    /// current state read again.
    pub fn pci_refresh_power_state(&self) {
        if let Some(p) = self.platform.as_ref() {
            p.refresh_power_state();
        }
        self.pci_update_current_state(self.current_state());
    }

    /// `dev->d3cold_allowed` (sysfs `d3cold_allowed`).
    pub fn set_d3cold_allowed(&self, allowed: bool) {
        self.d3cold_allowed.store(allowed, Ordering::Release);
    }

    /// Wake can be signalled from D3cold: the function asserts PME from
    /// D3cold (`pme_support` bit4) and the platform companion carries a
    /// valid wake route (`adev->wakeup.flags.valid`, `_PRW`/`_DSW`), so
    /// arming wake and then removing main power still wakes the system.
    /// Either half missing means D3cold would swallow the wake event.
    pub fn wake_from_d3cold_supported(&self) -> bool {
        self.pci_pme_capable(PciState::D3Cold)
            && self.platform.as_ref().is_some_and(|p| p.wakeup_valid())
    }

    /// `platform_pci_set_wakeup`.
    fn platform_pci_set_wakeup(&self, enable: bool) -> i32 {
        self.platform.as_ref().map_or(0, |p| p.set_wakeup(enable))
    }

    /// `__pci_enable_wake`.
    fn enable_wake(&self, state: PciState, enable: bool) -> i32 {
        if !self.power_manageable {
            return 0;
        }
        // Don't do the same thing twice in a row for one device.
        if enable == self.wakeup_prepared() {
            return 0;
        }
        if enable {
            let mut ret = 0;
            // PME from D3cold counts too: the hierarchy above may take
            // the device there.
            if self.pci_pme_capable(state) || self.pci_pme_capable(PciState::D3Cold) {
                self.pci_pme_active(true);
            } else {
                ret = 1;
            }
            let error = self.platform_pci_set_wakeup(true);
            if ret != 0 {
                ret = error;
            }
            if ret == 0 {
                self.wakeup_prepared.store(true, Ordering::Release);
            }
            ret
        } else {
            self.platform_pci_set_wakeup(false);
            self.pci_pme_active(false);
            self.wakeup_prepared.store(false, Ordering::Release);
            0
        }
    }

    /// `pci_enable_wake(dev, state, enable)`: `-EINVAL` to enable a
    /// device that may not wake the system.
    pub fn pci_enable_wake(&self, state: PciState, enable: bool) -> i32 {
        if enable && !self.device_may_wakeup() {
            return -EINVAL;
        }
        self.enable_wake(state, enable)
    }

    /// `pci_wake_from_d3(dev, enable)`: D3cold when the function can
    /// signal PME from it, else D3hot.
    pub fn pci_wake_from_d3(&self, enable: bool) -> i32 {
        let state = if self.pci_pme_capable(PciState::D3Cold) {
            PciState::D3Cold
        } else {
            PciState::D3Hot
        };
        self.pci_enable_wake(state, enable)
    }

    /// `pci_target_state(dev, wakeup)`: the platform's choice for a
    /// power-manageable function (`PCI_POWER_ERROR` / unknown is D3hot);
    /// otherwise D3cold stays, no PM capability is D0, a waking device takes
    /// the deepest state it can signal PME from (D0 when only D0 can), else
    /// D3hot.
    pub fn pci_target_state(&self, wakeup: bool) -> PciState {
        if self.platform_pci_power_manageable() {
            // Call the platform to find the target state for the device.
            let d3cold = self.d3cold_allowed.load(Ordering::Acquire);
            return match self
                .platform
                .as_ref()
                .and_then(|p| p.choose_state(self.device_may_wakeup(), d3cold))
            {
                None | Some(PciState::Unknown) => PciState::D3Hot,
                Some(PciState::D1 | PciState::D2) if self.pci_no_d1d2() => PciState::D3Hot,
                Some(state) => state,
            };
        }
        if self.current_state() == PciState::D3Cold {
            return PciState::D3Cold;
        }
        let Some(caps) = self.caps else {
            return PciState::D0;
        };
        if wakeup && caps.pme_support != 0 {
            let mut state = PciState::D3Hot as u8;
            while state != 0 && caps.pme_support & (1 << state) == 0 {
                state -= 1;
            }
            match state {
                1 => return PciState::D1,
                2 => return PciState::D2,
                3 => return PciState::D3Hot,
                _ if caps.pme_support & 1 != 0 => return PciState::D0,
                _ => {}
            }
        }
        PciState::D3Hot
    }

    /// `pci_prepare_to_sleep`: wake set up for the target state, then the
    /// state entered; wake undone if that fails.
    pub fn pci_prepare_to_sleep(&self) -> i32 {
        let wakeup = self.device_may_wakeup();
        let target = self.pci_target_state(wakeup);
        self.pci_enable_wake(target, wakeup);
        let error = self.pci_set_power_state(target);
        if error != 0 {
            self.pci_enable_wake(target, false);
        }
        error
    }

    /// `pci_power_up`: PMCSR forced to 0 (D0, PME_En off) from a low-power
    /// state with the transition delay. 1 when the D3hot exit reset the
    /// function (no No_Soft_Reset), 0, or `-EIO`.
    fn pci_power_up(&self) -> i32 {
        // The platform makes sure main power is on (and completes its own
        // delays when it leaves the device in D0).
        self.platform_pci_set_power_state(PciState::D0);
        if self.caps.is_none() {
            let state = self.platform_pci_get_power_state();
            self.set_current(if state == PciState::Unknown {
                PciState::D0
            } else {
                state
            });
            return -EIO;
        }
        let pmcsr = self.io.read_pmcsr();
        if pmcsr == u16::MAX {
            self.set_current(PciState::D3Cold);
            return -EIO;
        }
        let state = PciState::from_pmcsr(pmcsr);
        let need_restore = (state == PciState::D3Hot || self.current_state() >= PciState::D3Hot)
            && pmcsr & PCI_PM_CTRL_NO_SOFT_RESET == 0;
        if state != PciState::D0 {
            self.io.write_pmcsr(0);
            match state {
                PciState::D3Hot => {
                    self.io.delay_us(PCI_PM_D3HOT_WAIT_US);
                    // D3hot -> D0uninitialized: the function reset itself
                    // and may need more time to answer config requests.
                    if pmcsr & PCI_PM_CTRL_NO_SOFT_RESET == 0
                        && self.pci_dev_wait(PCIE_RESET_READY_POLL_MS) != 0
                    {
                        self.set_current(PciState::D3Cold);
                        return -EIO;
                    }
                }
                PciState::D2 => self.io.delay_us(PCI_PM_D2_DELAY_US),
                _ => {}
            }
        }
        self.set_current(PciState::D0);
        i32::from(need_restore)
    }

    /// `pci_set_full_power_state`.
    fn pci_set_full_power_state(&self) -> i32 {
        let ret = self.pci_power_up();
        if ret < 0 {
            return if self.current_state() == PciState::D0 {
                0
            } else {
                ret
            };
        }
        let pmcsr = self.io.read_pmcsr();
        self.set_current(PciState::from_pmcsr(pmcsr));
        0
    }

    /// `pci_set_low_power_state`: only deeper from a low-power state, D1 /
    /// D2 only when supported; the PMCSR as read with the new PowerState,
    /// the delay, then the state read back.
    fn pci_set_low_power_state(&self, state: PciState) -> i32 {
        let Some(caps) = self.caps else {
            return -EIO;
        };
        let current = self.current_state();
        if current <= PciState::D3Cold && current > state {
            return -EINVAL;
        }
        if (state == PciState::D1 && !caps.d1) || (state == PciState::D2 && !caps.d2) {
            return -EIO;
        }
        if current == state {
            return 0;
        }
        let pmcsr = self.io.read_pmcsr();
        if pmcsr == u16::MAX {
            self.set_current(PciState::D3Cold);
            return -EIO;
        }
        self.io
            .write_pmcsr((pmcsr & !PCI_PM_CTRL_STATE_MASK) | state as u16);
        match state {
            PciState::D3Hot => self.io.delay_us(PCI_PM_D3HOT_WAIT_US),
            PciState::D2 => self.io.delay_us(PCI_PM_D2_DELAY_US),
            _ => {}
        }
        let pmcsr = self.io.read_pmcsr();
        self.set_current(PciState::from_pmcsr(pmcsr));
        0
    }

    /// `pci_set_power_state(dev, state)` (`__pci_set_power_state`): D3cold
    /// is D3hot through PMCSR, then `pci_platform_power_transition(D3cold)`;
    /// any other low-power state is PMCSR, then the platform's transition.
    /// A failed platform transition returns the native result (and leaves a
    /// function without a PM capability in D0); a successful one is 0.
    pub fn pci_set_power_state(&self, state: PciState) -> i32 {
        let state = state.min(PciState::D3Cold);
        // The device or its parent bridge does not support PCI PM D1 / D2:
        // anything but D0 is ignored.
        if matches!(state, PciState::D1 | PciState::D2) && self.pci_no_d1d2() {
            return 0;
        }
        if self.current_state() == state {
            return 0;
        }
        if state == PciState::D0 {
            return self.pci_set_full_power_state();
        }
        // Quirked not to be put into D3 (PCI_DEV_FLAGS_NO_D3).
        if state >= PciState::D3Hot && self.no_d3.load(Ordering::Acquire) {
            return 0;
        }
        let native = if state == PciState::D3Cold {
            PciState::D3Hot
        } else {
            state
        };
        let error = self.pci_set_low_power_state(native);
        if self.pci_platform_power_transition(state) != 0 {
            return error;
        }
        // Powering off a bridge may power off the whole hierarchy
        // (__pci_bus_set_current_state(dev->subordinate, PCI_D3cold)).
        if state == PciState::D3Cold && self.current_state() == PciState::D3Cold {
            self.pci_bus_set_current_state(PciState::D3Cold);
        }
        0
    }

    /// `__pci_bus_set_current_state(dev->subordinate, state)`: every
    /// function below this bridge (its secondary through subordinate buses)
    /// takes `state`.
    fn pci_bus_set_current_state(&self, state: PciState) {
        let Some((secondary, subordinate)) = narf_bus::pci::bridge_bus_range(&self.device) else {
            return;
        };
        let narf_bus::BusKind::Pcie { addr: me, .. } = self.device.kind else {
            return;
        };
        let devs: Vec<Arc<PciDevPm>> = PCI_DEVS.lock().iter().filter_map(Weak::upgrade).collect();
        for d in devs {
            let narf_bus::BusKind::Pcie { addr, .. } = d.device.kind else {
                continue;
            };
            if addr.segment == me.segment && (secondary..=subordinate).contains(&addr.bus) {
                d.set_current(state);
            }
        }
    }

    /// `pci_pm_power_up_and_verify_state`.
    pub fn pci_pm_power_up_and_verify_state(&self) {
        let _ = self.pci_power_up();
        self.pci_update_current_state(PciState::D0);
    }

    /// `pci_pm_default_resume_early`.
    fn pci_pm_default_resume_early(&self) {
        self.pci_pm_power_up_and_verify_state();
        self.pci_restore_state();
        self.pci_pme_restore();
    }

    /// `pci_pm_default_resume`: wake disabled again.
    fn pci_pm_default_resume(&self) {
        self.pci_enable_wake(PciState::D0, false);
    }

    /// `pci_restore_standard_config`.
    fn pci_restore_standard_config(&self) -> i32 {
        self.pci_update_current_state(PciState::Unknown);
        if self.current_state() != PciState::D0 {
            let error = self.pci_set_power_state(PciState::D0);
            if error != 0 {
                return error;
            }
        }
        self.pci_restore_state();
        self.pci_pme_restore();
        0
    }

    /// `pci_pm_set_unknown_state`.
    fn pci_pm_set_unknown_state(&self) {
        let mut current = self.current.lock();
        if *current == PciState::D0 {
            *current = PciState::Unknown;
        }
    }

    /// `pci_pm_suspend_noirq_common`: save the state unless the driver did,
    /// and prepare the function for sleep. A function left in D0 skips bus
    /// PM; the skip only ends the callback for a platform-less s2idle,
    /// which is never assumed here.
    fn pci_pm_suspend_noirq_common(&self) -> bool {
        if !self.state_saved() {
            self.pci_save_state();
            if !self.skip_bus_pm.load(Ordering::Acquire) && self.power_manageable {
                self.pci_prepare_to_sleep();
            }
        }
        if self.current_state() == PciState::D0 {
            self.skip_bus_pm.store(true, Ordering::Release);
            // PCI PM r1.2 table 6-1: a bridge must stay in D0 while any
            // device below it is in D0, so the parent skips bus PM too.
            if let Some(bridge) = self.upstream() {
                bridge.skip_bus_pm.store(true, Ordering::Release);
            }
        }
        false
    }
}

/// Linux `pci_bus_type.pm` around one driver's `dev_pm_ops`.
pub struct PciSystemPm {
    pci: Arc<PciDevPm>,
    driver: TcbArc<dyn DevicePmOps>,
    /// The driver prepared in the async phase ([`AsyncPreparedPm`]) and
    /// may have left the function in a low-power state of its own; the
    /// bus layer still owns PME/_DSW and the target D-state, so the
    /// Linux "state not saved" skip does not apply.
    async_prepared: bool,
}

impl fmt::Debug for PciSystemPm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PciSystemPm")
            .field("pci", &self.pci)
            .finish_non_exhaustive()
    }
}

impl PciSystemPm {
    pub fn new(pci: Arc<PciDevPm>, driver: TcbArc<dyn DevicePmOps>) -> Self {
        Self {
            pci,
            driver,
            async_prepared: false,
        }
    }
    pub fn new_async_prepared(pci: Arc<PciDevPm>, driver: TcbArc<dyn DevicePmOps>) -> Self {
        Self {
            pci,
            driver,
            async_prepared: true,
        }
    }
    pub fn pci(&self) -> &Arc<PciDevPm> {
        &self.pci
    }

    /// One callback of the driver, in the driver's domain; the bus layer's
    /// own work keeps the caller's rights.
    fn with_driver<R>(&self, call: impl FnOnce(&dyn DevicePmOps) -> R) -> R {
        let _scope = crate::callback::scope(self.driver.domain());
        call(&*self.driver)
    }

    /// The driver's noirq callback returned with the state unsaved and the
    /// function in a low-power state of its own choosing: Linux warns ("State
    /// of device not saved") and skips the bus layer (`goto Fixup`).
    fn driver_left_low_power(&self) -> bool {
        !self.async_prepared
            && !self.pci.state_saved()
            && !matches!(self.pci.current_state(), PciState::D0 | PciState::Unknown)
    }
}

type PmResult = Result<(), DevicePmError>;

/// Linux `pci_dev_pm_ops`. The PM core runs every device's normal callback,
/// then every device's late one, then every device's noirq one
/// ([`crate::device_pm`]); resume runs noirq, early, normal. `pci_dev_pm_ops`
/// has no `freeze_late`, `thaw_early` or `restore_early`, so those phases
/// call nothing, the driver's included.
impl DevicePmOps for PciSystemPm {
    /// `pci_pm_prepare`'s generic half (`pm_generic_prepare`): the
    /// driver's `.prepare` decides direct-complete; the core then
    /// applies its runtime-suspended and may-wakeup gates below.
    fn prepare(&self) -> Result<bool, DevicePmError> {
        self.with_driver(|driver| driver.prepare())
    }
    /// `pm_runtime_suspended(&dev->dev)`, as the runtime-PM owner
    /// linked by `runtime_pm_pci::link_pci_dev_pm` reports it.
    fn runtime_suspended(&self) -> bool {
        self.pci.pm_runtime_suspended()
    }
    /// `device_may_wakeup(&dev->dev)`.
    fn may_wakeup(&self) -> bool {
        self.pci.device_may_wakeup() || self.with_driver(|driver| driver.may_wakeup())
    }
    /// `pci_pm_suspend`: `skip_bus_pm` cleared, `state_saved` cleared (the
    /// device is runtime-resumed first in Linux), then the driver's
    /// `.suspend`.
    fn suspend(&self) -> PmResult {
        self.pci.skip_bus_pm.store(false, Ordering::Release);
        self.pci.state_saved.store(false, Ordering::Release);
        self.with_driver(|driver| driver.suspend())
    }
    /// `pci_pm_suspend_late` (`pm_generic_suspend_late`).
    fn suspend_late(&self) -> PmResult {
        self.with_driver(|driver| driver.suspend_late())
    }
    /// `pci_pm_suspend_noirq`: the driver's `.suspend_noirq`, then
    /// `pci_pm_suspend_noirq_common` (`pci_save_state` unless the driver
    /// saved, `pci_prepare_to_sleep`) and the state marked unknown.
    fn suspend_noirq(&self) -> PmResult {
        self.with_driver(|driver| driver.suspend_noirq())?;
        if self.driver_left_low_power() || self.pci.pci_pm_suspend_noirq_common() {
            return Ok(());
        }
        self.pci.pci_pm_set_unknown_state();
        Ok(())
    }
    /// `pci_pm_resume_noirq`: `pci_pm_default_resume_early` (D0, restore,
    /// `pci_pme_restore`), then the driver's `.resume_noirq`.
    fn resume_noirq(&self) -> PmResult {
        self.pci.pci_pm_default_resume_early();
        self.with_driver(|driver| driver.resume_noirq())
    }
    /// `pci_pm_resume_early` (`pm_generic_resume_early`).
    fn resume_early(&self) -> PmResult {
        self.with_driver(|driver| driver.resume_early())
    }
    /// `pci_pm_resume`: the standard config again if it is still saved (the
    /// suspend error path), `pci_pm_default_resume` (wake off), then the
    /// driver's `.resume`.
    fn resume(&self) -> PmResult {
        let pci = &self.pci;
        if pci.state_saved() {
            pci.pci_restore_standard_config();
        }
        pci.pci_pm_default_resume();
        self.with_driver(|driver| driver.resume())
    }
    /// `pci_pm_complete`'s `pm_generic_complete`: the driver's
    /// `.complete`. Its `pci_dev_complete_resume` and the runtime-resume
    /// of a function firmware left in reset-power-on are not modelled.
    fn complete(&self) {
        self.with_driver(|driver| driver.complete());
    }
    /// `pci_pm_freeze`: `state_saved` cleared, the driver's `.freeze`.
    fn freeze(&self) -> PmResult {
        self.pci.state_saved.store(false, Ordering::Release);
        self.with_driver(|driver| driver.freeze())
    }
    /// No `pci_pm_freeze_late`.
    fn freeze_late(&self) -> PmResult {
        Ok(())
    }
    /// `pci_pm_freeze_noirq`: the driver's `.freeze_noirq`, save unless the
    /// driver did, state unknown; no D-state change.
    fn freeze_noirq(&self) -> PmResult {
        self.with_driver(|driver| driver.freeze_noirq())?;
        if !self.pci.state_saved() {
            self.pci.pci_save_state();
        }
        self.pci.pci_pm_set_unknown_state();
        Ok(())
    }
    /// `pci_pm_thaw_noirq`: D0 and restore, then the driver's `.thaw_noirq`.
    fn thaw_noirq(&self) -> PmResult {
        self.pci.pci_pm_power_up_and_verify_state();
        self.pci.pci_restore_state();
        self.with_driver(|driver| driver.thaw_noirq())
    }
    /// No `pci_pm_thaw_early`.
    fn thaw_early(&self) -> PmResult {
        Ok(())
    }
    /// `pci_pm_thaw`: the driver's `.thaw`.
    fn thaw(&self) -> PmResult {
        self.with_driver(|driver| driver.thaw())
    }
    /// `pci_pm_poweroff`: as `pci_pm_suspend`, with the driver's
    /// `.poweroff`.
    fn poweroff(&self) -> PmResult {
        self.pci.skip_bus_pm.store(false, Ordering::Release);
        self.pci.state_saved.store(false, Ordering::Release);
        self.with_driver(|driver| driver.poweroff())
    }
    /// `pci_pm_poweroff_late` (`pm_generic_poweroff_late`).
    fn poweroff_late(&self) -> PmResult {
        self.with_driver(|driver| driver.poweroff_late())
    }
    /// `pci_pm_poweroff_noirq`: as `pci_pm_suspend_noirq`, without marking
    /// the state unknown.
    fn poweroff_noirq(&self) -> PmResult {
        self.with_driver(|driver| driver.poweroff_noirq())?;
        if !self.driver_left_low_power() {
            let _ = self.pci.pci_pm_suspend_noirq_common();
        }
        Ok(())
    }
    /// `pci_pm_restore_noirq`: `pci_pm_default_resume_early`, then the
    /// driver's `.restore_noirq`.
    fn restore_noirq(&self) -> PmResult {
        self.pci.pci_pm_default_resume_early();
        self.with_driver(|driver| driver.restore_noirq())
    }
    /// No `pci_pm_restore_early`.
    fn restore_early(&self) -> PmResult {
        Ok(())
    }
    /// `pci_pm_restore`: the standard config if still saved, wake off, then
    /// the driver's `.restore`.
    fn restore(&self) -> PmResult {
        let pci = &self.pci;
        if pci.state_saved() {
            pci.pci_restore_standard_config();
        }
        pci.pci_pm_default_resume();
        self.with_driver(|driver| driver.restore())
    }
}

/// Driver callbacks for a function whose firmware quiesce already ran in
/// the asynchronous system-PM phase ([`crate::system_pm::AsyncSystemPm`]:
/// prepare before the interrupt-gated fan-out, resume after it), or, for
/// the synchronous form, in the fan-out itself. The shim never re-stops
/// firmware: `.suspend` only reconciles wake ownership with the WoW state
/// the async phase left behind, so the noirq bus layer
/// (`pci_pm_suspend_noirq_common` -> `pci_prepare_to_sleep`) arms PME and
/// the platform wake route (`_DSW`/GPE) exactly when WoW is armed, and
/// enters the target D-state either way. `.resume` runs after
/// `pci_pm_resume_noirq` restored D0 and config, before the async resume.
///
/// D3cold policy (Daniel, 2026-12-13): a WoW-armed function may enter
/// D3cold where wake from D3cold is supported
/// ([`PciDevPm::wake_from_d3cold_supported`]: PME from D3cold plus a
/// valid ACPI `_DSW` wake route); where it is not, the transition is
/// capped at D3hot (`d3cold_allowed` off) so WoW is never armed into a
/// state that cannot wake. A cold suspend keeps the platform default.
pub struct AsyncPreparedPm {
    cap: Cap<BusDeviceCap, Write>,
    device: BusDevice,
    pci: Arc<PciDevPm>,
    wow_armed: TcbArc<dyn Fn() -> bool + Send + Sync>,
    sync: Option<(PmFn, PmFn, Option<HibernationFns>)>,
    /// This shim attached the wakeup source (a driver that already ran
    /// `device_set_wakeup_enable` itself, iwlwifi's `.set_wakeup`, keeps
    /// ownership and the shim must not clear it on resume).
    wake_owned: AtomicBool,
}

impl fmt::Debug for AsyncPreparedPm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AsyncPreparedPm")
            .field("device", &self.device)
            .finish_non_exhaustive()
    }
}

impl AsyncPreparedPm {
    fn suspend_inner(
        &self,
        wake: bool,
        hibernation: Option<fn(&HibernationFns) -> PmFn>,
    ) -> PmResult {
        if let Some((suspend, _, hib)) = self.sync {
            let f = match (hibernation, hib) {
                (Some(pick), Some(h)) => pick(&h),
                _ => suspend,
            };
            f()?;
        }
        let wow = wake && (self.wow_armed)();
        self.pci
            .set_d3cold_allowed(!wow || self.pci.wake_from_d3cold_supported());
        // The async phase may already have entered D3hot itself (mt76 /
        // rtw WoW); refresh `current_state` from PMCSR so the noirq
        // `pci_prepare_to_sleep` arms PME/_DSW without re-entering D3.
        self.pci.pci_update_current_state(PciState::Unknown);
        let owned = wow
            && !narf_bus::wakeup::device_may_wakeup(&self.device)
            && narf_bus::wakeup::device_set_wakeup_enable(&self.cap, &self.device, true).is_ok();
        self.wake_owned.store(owned, Ordering::Release);
        Ok(())
    }
    fn resume_inner(&self, hibernation: Option<fn(&HibernationFns) -> PmFn>) -> PmResult {
        let result = match self.sync {
            Some((_, resume, hib)) => match (hibernation, hib) {
                (Some(pick), Some(h)) => pick(&h)(),
                _ => resume(),
            },
            None => Ok(()),
        };
        if self.wake_owned.swap(false, Ordering::AcqRel) {
            let _ = narf_bus::wakeup::device_set_wakeup_enable(&self.cap, &self.device, false);
        }
        result
    }
}

impl DevicePmOps for AsyncPreparedPm {
    fn may_wakeup(&self) -> bool {
        (self.wow_armed)()
    }
    fn suspend(&self) -> PmResult {
        self.suspend_inner(true, None)
    }
    fn resume(&self) -> PmResult {
        self.resume_inner(None)
    }
    /// Freeze never arms WoW (Linux hibernation freeze): quiesce only,
    /// through the driver's freeze callback where it registered one
    /// ([`register_sync_pci_pm_hibernation`]).
    fn freeze(&self) -> PmResult {
        self.suspend_inner(false, Some(|h| h.freeze))
    }
    fn thaw(&self) -> PmResult {
        self.resume_inner(Some(|h| h.thaw))
    }
    fn poweroff(&self) -> PmResult {
        self.suspend_inner(true, Some(|h| h.poweroff))
    }
    fn restore(&self) -> PmResult {
        self.resume_inner(Some(|h| h.restore))
    }
}

/// Register the PCI bus PM layer for a wifi function whose firmware
/// suspend/resume runs in the async phase. `wow_armed` is read in the
/// synchronous fan-out, after async prepare completed, so it reports the
/// state firmware was actually left in. Withdraw with
/// [`crate::device_pm::unregister_device_pm`].
pub fn register_async_prepared_pci_pm(
    name: &str,
    cap: Cap<BusDeviceCap, Write>,
    device: BusDevice,
    wow_armed: TcbArc<dyn Fn() -> bool + Send + Sync>,
) -> TcbArc<PciSystemPm> {
    register_prepared_pci_pm(name, cap, device, wow_armed, None)
}

/// [`register_async_prepared_pci_pm`] for a driver whose quiesce is itself
/// synchronous (ath9k): `suspend` runs first inside the fan-out, then wake
/// ownership is reconciled from `wow_armed`; `resume` runs after the noirq
/// D0/config restore.
pub fn register_sync_pci_pm(
    name: &str,
    cap: Cap<BusDeviceCap, Write>,
    device: BusDevice,
    suspend: PmFn,
    resume: PmFn,
    wow_armed: TcbArc<dyn Fn() -> bool + Send + Sync>,
) -> TcbArc<PciSystemPm> {
    register_prepared_pci_pm(name, cap, device, wow_armed, Some((suspend, resume, None)))
}

/// [`register_sync_pci_pm`] with the driver's own hibernation callbacks
/// ([`crate::device_pm::register_device_pm_hibernation`]): freeze and
/// poweroff run `hibernation.freeze` / `.poweroff` instead of `suspend`
/// (a driver whose freeze must refuse WoW and suspend cold), thaw and
/// restore run `.thaw` / `.restore` instead of `resume`.
pub fn register_sync_pci_pm_hibernation(
    name: &str,
    cap: Cap<BusDeviceCap, Write>,
    device: BusDevice,
    suspend: PmFn,
    resume: PmFn,
    hibernation: HibernationFns,
    wow_armed: TcbArc<dyn Fn() -> bool + Send + Sync>,
) -> TcbArc<PciSystemPm> {
    register_prepared_pci_pm(
        name,
        cap,
        device,
        wow_armed,
        Some((suspend, resume, Some(hibernation))),
    )
}

fn register_prepared_pci_pm(
    name: &str,
    cap: Cap<BusDeviceCap, Write>,
    device: BusDevice,
    wow_armed: TcbArc<dyn Fn() -> bool + Send + Sync>,
    sync: Option<(PmFn, PmFn, Option<HibernationFns>)>,
) -> TcbArc<PciSystemPm> {
    let pci = PciDevPm::new(cap, device);
    // The fan-out holds and calls them under its own rights.
    let shim = TcbArc::new(AsyncPreparedPm {
        cap,
        device,
        pci: pci.clone(),
        wow_armed,
        sync,
        wake_owned: AtomicBool::new(false),
    });
    let layer = TcbArc::new(PciSystemPm::new_async_prepared(pci, shim));
    crate::device_pm::register_device_pm_ops(name, layer.clone());
    layer
}

/// `pci_driver.driver.pm`: register `driver`'s callbacks behind the PCI
/// bus layer for `pci` under `name` in [`crate::device_pm`] (idempotent on
/// `name`, withdrawn with [`crate::device_pm::unregister_device_pm`]).
pub fn register_pci_driver_pm(
    name: &str,
    pci: Arc<PciDevPm>,
    driver: TcbArc<dyn DevicePmOps>,
) -> TcbArc<PciSystemPm> {
    let layer = TcbArc::new(PciSystemPm::new(pci, driver));
    crate::device_pm::register_device_pm_ops(name, layer.clone());
    layer
}

#[path = "pci_pm_tests.rs"]
mod tests;
