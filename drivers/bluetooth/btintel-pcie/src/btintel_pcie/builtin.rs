// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2024 Intel Corporation
// Copyright (C) 2015 Intel Corporation
// Linux sources for portions of this file:
// - drivers/bluetooth/btintel_pcie.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/bluetooth/btintel_pcie.c
//   Original authors: Intel Corporation
// - drivers/bluetooth/btintel_pcie.h (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/bluetooth/btintel_pcie.h
//   Original authors: Intel Corporation
// - drivers/bluetooth/btintel.h (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/bluetooth/btintel.h
//   Original authors: Intel Corporation
// Modified for NARF. Built-in integration moved 2026-12-13.

//! Built-in PCI registration, firmware supervision and system PM.

use super::*;
use core::sync::atomic::{AtomicBool, Ordering};
use narf_lib::sync::IrqSafeSpinLock;

// ── System suspend/resume (#1576) ───────────────────────────────────

/// The power-state seam of a PCIe controller.
///
/// Split out so the suspend/resume handshake can be exercised
/// without a controller: everything the device-PM ops do is a
/// decision about a `BOOT_STAGE` word and a D-state write, and none
/// of it needs DMA — the same split as `rings::RxQueues`, whose
/// demultiplexing is testable without hardware. `BtIntelPcie` is
/// the production implementation; fixtures script the `BOOT_STAGE`
/// transitions the firmware's D3 sleep state produces.
pub(crate) trait PciePowerRegs: Send + Sync + core::fmt::Debug {
    /// Write the host-side D-state (`POWER_STATE_D0` /
    /// `POWER_STATE_D3_HOT`) to `IPC_SLEEP_CTL`.
    fn write_power_state(&self, state: u32);
    /// Current `BOOT_STAGE`.
    fn boot_stage(&self) -> u32;
    /// Re-arm the DMA rings after a D3→D0 transition.
    fn rearm_rx(&self);
}

impl PciePowerRegs for BtIntelPcie {
    fn write_power_state(&self, state: u32) {
        self.set_power_state(state);
    }

    fn boot_stage(&self) -> u32 {
        self.current_boot_stage()
    }

    fn rearm_rx(&self) {
        // SAFETY: `self.mmio` is this device's mapped CSR window.
        unsafe { self.rings.rearm_rx(&self.mmio) };
    }
}

/// The PCI function of the probed controller.
static FUNCTION: IrqSafeSpinLock<Option<narf_bus::BusAddr>> = IrqSafeSpinLock::new(None);

/// Sticky flag: the controller came back from suspend in its ROM
/// bootloader, so the operational firmware is gone (power cut).
/// Set by the resume path; cleared by a successful `load_firmware`.
/// While set, suspend skips the D3 handshake (nothing to quiesce)
/// and resume stays parked — the reload follow-up owns recovery.
static FIRMWARE_LOST: AtomicBool = AtomicBool::new(false);

/// `true` when the controller lost its firmware across a suspend
/// (power cut) and is waiting for a reload.
pub(crate) fn firmware_lost() -> bool {
    FIRMWARE_LOST.load(Ordering::Acquire)
}

/// Device-PM ops for one bound PCIe Bluetooth controller (#1576).
///
/// Suspend parks the HCI pump (flag stores only — the handler runs
/// on the boot CPU with interrupts gated, so no scheduling) and
/// then asks the firmware for its D3 sleep state via
/// `IPC_SLEEP_CTL`; resume writes D0 back, waits for the firmware
/// to leave D3, re-arms the DMA rings, and unparks the pump. The
/// HCI index is resolved lazily by transport identity: the ops are
/// registered at firmware-load time, before `bring_up_all` has run
/// the mandatory HCI bring-up that assigns the index.
///
/// Firmware is NOT re-downloaded on resume: Linux's GP0 D3→D0 path
/// only re-arms RX — the operational image stays resident across
/// the firmware's own D3 sleep state. What the firmware does NOT
/// survive is a power cut (PCI D3cold / platform power-off in S3):
/// then the controller comes back in its ROM bootloader and the
/// resume below detects it (`BOOT_STAGE` without `OPFW`), records
/// [`firmware_lost`], and leaves the pump parked. Re-downloading
/// firmware needs the firmware registry and long spin waits, which
/// cannot run inside a device-PM handler — the reload runs in
/// [`maybe_reload_firmware`] from the supervisor task (#1660).
#[derive(Debug)]
pub(crate) struct BtIntelPciePm {
    regs: alloc::sync::Arc<dyn PciePowerRegs>,
    transport: alloc::sync::Arc<dyn narf_bluetooth::transport::HciTransport>,
}

impl BtIntelPciePm {
    /// Build the ops for a controller whose firmware is running.
    pub(crate) fn new(
        regs: alloc::sync::Arc<dyn PciePowerRegs>,
        transport: alloc::sync::Arc<dyn narf_bluetooth::transport::HciTransport>,
    ) -> Self {
        Self { regs, transport }
    }
}

impl narf_power::device_pm::DevicePmOps for BtIntelPciePm {
    fn suspend(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        use core::fmt::Write as _;
        use narf_power::device_pm::DeviceSuspendError as PmErr;
        // A controller that already lost its firmware (power cut on
        // an earlier cycle) has no DMA left to quiesce and no D3
        // handshake to ack: park the pump and report success so a
        // dead controller cannot veto every later suspend.
        if firmware_lost() {
            if let Some(index) = narf_bluetooth::controller::index_of_transport(&self.transport) {
                narf_bluetooth::pm::suspend_controller(index);
            }
            return Ok(());
        }
        // Park first: the pump must not issue HCI into a device
        // that is about to sleep.
        let index = narf_bluetooth::controller::index_of_transport(&self.transport);
        if let Some(index) = index {
            narf_bluetooth::pm::suspend_controller(index);
        } else {
            let _ = writeln!(
                narf_console::Writer,
                "  btintel-pcie: suspend with no HCI index (bring-up not run); park skipped, D3 still requested",
            );
        }
        self.regs.write_power_state(POWER_STATE_D3_HOT);
        let ready = responsive_spin_until(
            || is_d3_ready(self.regs.boot_stage()),
            Deadline::after_ms(D3_TRANSITION_TIMEOUT_MS),
        );
        if !ready {
            // Linux `btintel_pcie_suspend_late` returns
            // `btintel_pcie_set_dxstate`'s -EBUSY with the D3 request
            // written and nothing undone, and the PM core does not resume
            // a device whose suspend failed (`device_resume` checks
            // `power.is_suspended`). The HCI side comes back through
            // `hci_suspend_notifier`'s PM_POST_SUSPEND (`hci_resume_dev`),
            // which runs whatever the suspend's outcome; the park is that
            // `hci_suspend_dev`, so it is undone here.
            let _ = writeln!(
                narf_console::Writer,
                "  btintel-pcie: D3 not acknowledged within {} ms; suspend aborted, pump unparked",
                D3_TRANSITION_TIMEOUT_MS,
            );
            if let Some(index) = index {
                narf_bluetooth::pm::resume_controller(index);
            }
            return Err(PmErr::Busy);
        }
        Ok(())
    }

    fn resume(&self) -> Result<(), narf_power::device_pm::DevicePmError> {
        use core::fmt::Write as _;
        use narf_power::device_pm::DeviceSuspendError as PmErr;
        self.regs.write_power_state(POWER_STATE_D0);
        let back = responsive_spin_until(
            || !is_d3_ready(self.regs.boot_stage()),
            Deadline::after_ms(D3_TRANSITION_TIMEOUT_MS),
        );
        if !back {
            let _ = writeln!(
                narf_console::Writer,
                "  btintel-pcie: D0 not acknowledged within {} ms; controller stays parked",
                D3_TRANSITION_TIMEOUT_MS,
            );
            return Err(PmErr::DriverError);
        }
        // The firmware's D3 sleep state keeps the operational image
        // resident; a power cut does not. A controller back in its
        // ROM bootloader needs a full firmware download, which
        // cannot run here — record the loss, stay parked, and let
        // the reload supervisor (#1660) recover it.
        let stage = self.regs.boot_stage();
        if !is_opfw(stage) {
            FIRMWARE_LOST.store(true, Ordering::Release);
            let _ = writeln!(
                narf_console::Writer,
                "  btintel-pcie: firmware lost across suspend (BOOT_STAGE {:#010x}); controller stays parked until firmware is reloaded",
                stage,
            );
            return Err(PmErr::DriverError);
        }
        // Re-arm before unparking: the pump must not transmit
        // before the device has RX buffers again.
        self.regs.rearm_rx();
        if let Some(index) = narf_bluetooth::controller::index_of_transport(&self.transport) {
            narf_bluetooth::pm::resume_controller(index);
        }
        Ok(())
    }
}

// ── Post-resume firmware reload (#1660) ─────────────────────────────

/// Poll interval (ms) for the firmware-reload supervisor.
///
/// Not a spec value: a power-cut loss is rare and a reload takes
/// milliseconds of device time once started, so a one-second
/// observation cadence bounds the post-resume outage at ~1 s
/// without a permanently spinning watcher.
pub const FIRMWARE_RELOAD_POLL_MS: u64 = 1_000;

/// One reload attempt's outcome, for the supervisor and the smokes.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ReloadOutcome {
    /// No firmware loss is recorded; nothing to do.
    NotNeeded,
    /// The firmware was re-downloaded and the pump unparked.
    Reloaded,
    /// The reload failed; `firmware_lost` stays set and the
    /// supervisor retries on its next tick.
    Failed,
}

/// Why one `fw::setup` run failed.
#[derive(Debug)]
pub(crate) enum FirmwareLoadError {
    /// No trusted loader authority (or its derivation failed), so
    /// the firmware registry cannot be read.
    NoAuthority,
    /// `fw::setup` itself failed.
    Fw(fw::FwError),
}

/// Run the firmware download once: derive the registry authority
/// and run [`fw::setup`]. Shared by the boot-time `load_firmware`
/// and the post-resume reload, so both paths download the same
/// image the same way.
fn download_firmware(
    controller: &alloc::sync::Arc<BtIntelPcie>,
) -> Result<fw::IntelVersionTlv, FirmwareLoadError> {
    let Some(write_auth) = narf_firmware::trusted_loader_authority() else {
        return Err(FirmwareLoadError::NoAuthority);
    };
    let auth = write_auth
        .derive()
        .map_err(|_| FirmwareLoadError::NoAuthority)?;
    fw::setup(controller, &auth).map_err(FirmwareLoadError::Fw)
}

/// The device-side half of a firmware reload, split out so the
/// orchestration in [`maybe_reload_firmware_with`] can be exercised
/// without a controller: the production implementation re-runs the
/// `enable_bt` register sequence and `fw::setup`; fixtures record
/// the calls and return a canned version. Same seam shape as
/// [`PciePowerRegs`].
pub(crate) trait PcieFwReload: Send + Sync + core::fmt::Debug {
    /// Re-establish the MAC/ring state and re-download operational
    /// firmware. Returns the version `fw::setup` left running.
    fn reload_device(&self) -> Result<fw::IntelVersionTlv, ReloadDeviceError>;
}

/// Why the device-side half of a reload failed.
#[derive(Debug)]
pub(crate) enum ReloadDeviceError {
    /// The `enable_bt` re-run failed (device never reached ROM,
    /// MAC access lost, ...).
    EnableFailed(BtPcieError),
    /// The firmware download failed.
    DownloadFailed(FirmwareLoadError),
}

/// Production [`PcieFwReload`]: the probed controller.
#[derive(Debug)]
struct RealReloader {
    controller: alloc::sync::Arc<BtIntelPcie>,
}

impl PcieFwReload for RealReloader {
    fn reload_device(&self) -> Result<fw::IntelVersionTlv, ReloadDeviceError> {
        // SAFETY: `controller.mmio` is this device's mapped CSR window.
        unsafe { self.controller.re_enable_bt() }.map_err(ReloadDeviceError::EnableFailed)?;
        let ver = download_firmware(&self.controller).map_err(ReloadDeviceError::DownloadFailed)?;
        // Operational firmware is running again — the transport is
        // already registered from the first load (a no-op on reload
        // through the `REGISTERED` guard), but the invariant
        // "OP ⟹ transport registered" belongs in one place.
        if ver.img_type == fw::IMG_OP {
            register_transport(&self.controller);
        }
        Ok(ver)
    }
}

/// Run one firmware-reload attempt if a power cut was recorded.
///
/// The production entry: resolves the controller and transport
/// recorded at firmware-load time and delegates to
/// [`maybe_reload_firmware_with`]. Returns [`ReloadOutcome::NotNeeded`]
/// when no controller or transport exists — a loss cannot be
/// recorded without them, so there is nothing to repair.
pub(crate) fn maybe_reload_firmware() -> ReloadOutcome {
    let Some(controller) = CONTROLLER.lock().clone() else {
        return ReloadOutcome::NotNeeded;
    };
    let Some(transport) = TRANSPORT.lock().clone() else {
        return ReloadOutcome::NotNeeded;
    };
    maybe_reload_firmware_with(&transport, &RealReloader { controller })
}

/// One reload attempt, given the transport whose pump must come back
/// and the device-side reload step.
///
/// The order is load-bearing: the HCI index is resolved before the
/// device is touched, so a controller with no pump to unpark fails
/// without a wasted download and the supervisor retries; the loss
/// flag is cleared only once operational firmware is confirmed
/// running, so any failure leaves the controller parked and the
/// flag set for the next attempt. The transport itself survives the
/// power cut (same `Arc`, already registered) and keeps its HCI
/// index — `register_ready_transport` must NOT be re-run.
pub(crate) fn maybe_reload_firmware_with(
    transport: &alloc::sync::Arc<dyn narf_bluetooth::transport::HciTransport>,
    reloader: &dyn PcieFwReload,
) -> ReloadOutcome {
    use core::fmt::Write as _;
    if !firmware_lost() {
        return ReloadOutcome::NotNeeded;
    }
    let Some(index) = narf_bluetooth::controller::index_of_transport(transport) else {
        let _ = writeln!(
            narf_console::Writer,
            "  btintel-pcie: firmware lost but no HCI index; reload deferred",
        );
        return ReloadOutcome::Failed;
    };
    match reloader.reload_device() {
        Ok(ver) if ver.img_type == fw::IMG_OP => {}
        Ok(ver) => {
            let _ = writeln!(
                narf_console::Writer,
                "  btintel-pcie: reload landed img-type {:#04x}, not operational; staying parked",
                ver.img_type,
            );
            return ReloadOutcome::Failed;
        }
        Err(ReloadDeviceError::EnableFailed(e)) => {
            let _ = writeln!(
                narf_console::Writer,
                "  btintel-pcie: firmware reload failed: enable_bt failed: {:?}; staying parked",
                e,
            );
            return ReloadOutcome::Failed;
        }
        Err(ReloadDeviceError::DownloadFailed(e)) => {
            let _ = writeln!(
                narf_console::Writer,
                "  btintel-pcie: firmware reload failed: download failed: {:?}; staying parked",
                e,
            );
            return ReloadOutcome::Failed;
        }
    }
    FIRMWARE_LOST.store(false, Ordering::Release);
    narf_bluetooth::pm::resume_controller(index);
    let _ = writeln!(
        narf_console::Writer,
        "  btintel-pcie: firmware reloaded after power cut; controller serving again",
    );
    ReloadOutcome::Reloaded
}

/// The firmware-reload supervisor (#1660).
///
/// A power cut across suspend can only be repaired from task
/// context — the device-PM resume handler runs on the boot CPU
/// with interrupts gated, so it records `firmware_lost` and stays
/// parked. This task observes the flag once a second and runs
/// [`maybe_reload_firmware`]. It covers every resume path (S3,
/// s2idle, rollback) because they all funnel through the same
/// resume handler that sets the flag — no per-path hook is needed,
/// and no power-crate resume-completion callback either.
async fn firmware_reload_supervisor() {
    loop {
        narf_time::sleep_ms(FIRMWARE_RELOAD_POLL_MS).await;
        let _ = maybe_reload_firmware();
    }
}

static RELOAD_SUPERVISOR_SPAWNED: AtomicBool = AtomicBool::new(false);

/// Spawn the reload supervisor once. Called from
/// `register_transport`, where the transport and the device-PM ops
/// become live — exactly the point from which a resume can record
/// a loss for the supervisor to repair. Spawned from the
/// `Stage::Late` firmware initcall, where driver spawns are
/// allowed.
fn spawn_firmware_reload_supervisor() {
    if RELOAD_SUPERVISOR_SPAWNED.swap(true, Ordering::AcqRel) {
        return;
    }
    narf_scheduler::spawn(firmware_reload_supervisor());
}

// ── Driver-match registration ───────────────────────────────────────

static CONTROLLER: IrqSafeSpinLock<Option<alloc::sync::Arc<BtIntelPcie>>> =
    IrqSafeSpinLock::new(None);

/// The registered HCI transport, for the reload path's index lookup.
/// Set in `register_transport` next to the device-PM ops; the
/// transport survives a power cut (same `Arc`), so the reload
/// unparks the pump through it instead of re-registering.
static TRANSPORT: IrqSafeSpinLock<
    Option<alloc::sync::Arc<dyn narf_bluetooth::transport::HciTransport>>,
> = IrqSafeSpinLock::new(None);

/// Probe entry — installed via `bus::register_pci_driver`.
pub fn probe(device: BusDevice, cap: Cap<BusDeviceCap, Write>) -> Result<(), narf_bus::ProbeError> {
    if device.id.vendor != BT_VENDOR || !is_supported_device(device.id.device) {
        return Err(narf_bus::ProbeError::NotForThisDriver);
    }
    if CONTROLLER.lock().is_some() {
        return Ok(());
    }
    // BUS_MASTER is set even though this stage issues no DMA: the
    // reset sequence asks the device to *stop* mastering and waits
    // for BUS_MASTER_STS, which only means something if mastering was
    // enabled to begin with.
    // Attach the requester before enabling DMA; bring-up negotiates
    // the hardware mask and retains the same default domain.
    narf_bus::pci::prepare_memory_probe(&cap, &device)
        .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    narf_bus::dma::configure(&device).map_err(|_| narf_bus::ProbeError::BadDevice)?;
    narf_bus::pci::set_command(
        &cap,
        &device,
        narf_bus::pci::cmd::MEM_SPACE
            | narf_bus::pci::cmd::BUS_MASTER
            | narf_bus::pci::cmd::INTX_DISABLE,
    )
    .map_err(|_| narf_bus::ProbeError::BadDevice)?;

    // SAFETY: probe owns the device's cfg space + BARs for the
    // duration of this call.
    let dev = match unsafe { BtIntelPcie::bring_up(&device, &cap) } {
        Ok(d) => d,
        Err(e) => {
            use core::fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "  btintel-pcie: bring-up failed on {:04x}: {:?}",
                device.id.device,
                e,
            );
            return Err(narf_bus::ProbeError::BadDevice);
        }
    };

    {
        use core::fmt::Write as _;
        let _ = writeln!(
            narf_console::Writer,
            "  btintel-pcie: {} CNVi={} step {} (raw {:#010x}) CNVr={:#05x} step {} boot-stage={}",
            name_for(dev.device_id),
            cnvi_name(dev.cnvi_top_type()),
            dev.cnvi_step(),
            dev.cnvi,
            dev.cnvr_top_type(),
            dev.cnvr_step(),
            boot_stage_flags(dev.current_boot_stage()),
        );
    }

    narf_drivers::record_bound(narf_drivers::BoundDriver {
        name: alloc::string::String::from("btintel-pcie"),
        kind: narf_drivers::BoundKind::Other,
        pci_vid: Some(device.id.vendor),
        pci_did: Some(device.id.device),
        domain: narf_drivers::BoundKind::Other.default_domain(),
    });

    *CONTROLLER.lock() = Some(alloc::sync::Arc::new(dev));
    *FUNCTION.lock() = Some(device.addr);
    Ok(())
}

/// Download operational firmware into the probed controller.
///
/// Runs from a `Stage::Late` initcall rather than from `probe`: the
/// PCI probe pass is `Stage::Device`, and the firmware registry is
/// not populated until the `Stage::Late` initramfs and rootfs scans
/// have run. Probing brings the transport up; this makes the
/// controller usable.
pub fn load_firmware() {
    use core::fmt::Write as _;

    // The controller is reached through an `Arc` clone so the
    // registry lock is not held across the download, which spins for
    // as long as the controller takes to verify and boot an image.
    let controller = CONTROLLER.lock().clone();
    let Some(controller) = controller else {
        return;
    };

    match download_firmware(&controller) {
        Ok(ver) => {
            let _ = writeln!(
                narf_console::Writer,
                "  btintel-pcie: firmware {} running (img-type {:#04x}, build {}-{}.{})",
                if ver.fw_id.is_empty() {
                    "?"
                } else {
                    &ver.fw_id
                },
                ver.img_type,
                ver.min_fw_build_nn,
                ver.min_fw_build_cw,
                ver.min_fw_build_yy,
            );
            // Only an operational image can answer the HCI core's
            // bring-up. Registering a transport onto a controller
            // still sitting in its bootloader or intermediate loader
            // would hand the stack something that times out on Read
            // Local Version, which is worse than no transport: the
            // failure would look like a broken HCI core rather than
            // an unfinished firmware load.
            if ver.img_type == fw::IMG_OP {
                // Operational firmware is running again — clear any
                // firmware-loss recorded by an earlier suspend cycle
                // (the reload follow-up re-runs this path).
                FIRMWARE_LOST.store(false, Ordering::Release);
                register_transport(&controller);
            } else {
                let _ = writeln!(
                    narf_console::Writer,
                    "  btintel-pcie: img-type {:#04x} is not operational; no HCI transport registered",
                    ver.img_type,
                );
            }
        }
        Err(FirmwareLoadError::NoAuthority) => {
            let _ = writeln!(
                narf_console::Writer,
                "  btintel-pcie: no firmware authority; controller left in its ROM bootloader",
            );
        }
        Err(FirmwareLoadError::Fw(e)) => {
            let _ = writeln!(
                narf_console::Writer,
                "  btintel-pcie: firmware download failed: {:?}",
                e,
            );
        }
    }
}

/// Publish this controller to the Bluetooth core as an HCI transport.
///
/// Idempotent: the initcall that calls this runs once, but the flag
/// keeps a re-probe or a test-driven second pass from installing a
/// duplicate transport for the same controller.
///
/// Also registers the device-PM ops (#1576): the suspend/resume
/// pair lives next to the transport because both are keyed off the
/// same controller, and the ops resolve the HCI index lazily by
/// transport identity — the index only exists once `bring_up_all`
/// has run the mandatory HCI bring-up over this transport.
fn register_transport(controller: &alloc::sync::Arc<BtIntelPcie>) {
    use core::fmt::Write as _;
    use core::sync::atomic::AtomicBool;

    static REGISTERED: AtomicBool = AtomicBool::new(false);
    if REGISTERED.swap(true, Ordering::AcqRel) {
        return;
    }

    let t: alloc::sync::Arc<dyn narf_bluetooth::transport::HciTransport> =
        alloc::sync::Arc::new(transport::BtIntelPcieTransport::new(controller.clone()));
    narf_bluetooth::transport::register(t.clone());
    // Keep the transport for the post-resume reload (#1660): the
    // reload resolves the HCI index through it to unpark the pump.
    *TRANSPORT.lock() = Some(t.clone());
    narf_power::device_pm::register_device_pm_ops(
        "btintel-pcie",
        narf_lib::tcb_arena::TcbArc::new(BtIntelPciePm::new(controller.clone(), t)),
    );
    // This runs outside the probe: say whose registration it is, so that the
    // bus puts the function into D3 after the firmware sleeps.
    let function = *FUNCTION.lock();
    if let Some(addr) = function {
        narf_power::device_pm::device_pm_add_device("btintel-pcie", addr);
    }
    spawn_firmware_reload_supervisor();
    let _ = writeln!(
        narf_console::Writer,
        "  btintel-pcie: HCI transport registered ({} total)",
        narf_bluetooth::transport::transport_count(),
    );
}

/// Register the PCIe Bluetooth driver — one match entry per device ID.
pub fn register_pci_driver() {
    for did in SUPPORTED_DEVICE_IDS.iter().copied() {
        narf_bus::register_pci_driver(narf_bus::PciMatch {
            name: name_for(did),
            kind: narf_bus::MatchKind::VendorDevice {
                vendor: BT_VENDOR,
                device: did,
            },
            probe,
        });
    }
}

/// `true` once a controller has been brought up.
pub fn is_probed() -> bool {
    CONTROLLER.lock().is_some()
}

/// Run `f` against the probed controller, if any.
pub fn with_controller<R>(f: impl FnOnce(&BtIntelPcie) -> R) -> Option<R> {
    // Cloned out: `f` may wait for the device, which nobody may do under the
    // lock.
    let a = CONTROLLER.lock().clone();
    a.map(|a| f(&a))
}

#[doc(hidden)]
/// Test-only: forget the probed controller so a smoke can assert
/// end-state.
pub fn __reset_for_test() {
    *CONTROLLER.lock() = None;
    *TRANSPORT.lock() = None;
    FIRMWARE_LOST.store(false, Ordering::Release);
    RELOAD_SUPERVISOR_SPAWNED.store(false, Ordering::Release);
}
