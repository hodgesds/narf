// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md#linux-kernel-credits.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! One task and one control channel per PCI NHI function.
use super::{
    control::Control,
    nhi::{reset_host_router, HostReset, Nhi, OwnedRegs},
    ring::{Error, IoOp, Ring},
};
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt::Write as _;
use narf_bus::{BusDevice, BusDeviceCap};
use narf_capabilities::{Cap, Write};
use narf_lib::shared_alloc::SharedAllocFuture;
use narf_lib::sync::SharedRegistryLock;

struct Pending {
    device: BusDevice,
    cap: Cap<BusDeviceCap, Write>,
    nhi: Nhi,
}
static PENDING: SharedRegistryLock<Vec<Pending>> = SharedRegistryLock::new(Vec::new());
pub(crate) fn retain(device: BusDevice, cap: Cap<BusDeviceCap, Write>, nhi: Nhi) {
    PENDING.lock().push(Pending { device, cap, nhi });
}
pub(crate) fn start() -> narf_init::InitResult {
    let pending = core::mem::take(&mut *PENDING.lock());
    if pending.is_empty() {
        return narf_init::InitResult::NotPresent;
    }
    // Legacy ICM gate (see `super::icm`): on firmware-CM hosts the
    // fabric already has a connection manager, and starting ring 0
    // would fight it for the routers. Classify every controller
    // from its firmware status before any native-CM act — including
    // the `_OSC` request below, which is not made at all when no
    // controller is native. Standing down is a first-class
    // outcome, logged and recorded per domain, not an error.
    let mut native = Vec::new();
    for (domain, pending) in pending.into_iter().enumerate() {
        let verdict = super::icm::detect(&pending.cap, &pending.nhi);
        super::icm::record(domain as u32, verdict);
        match verdict.mode {
            super::icm::CmMode::Native => native.push((domain, pending)),
            super::icm::CmMode::FirmwareManaged => {
                let _ = writeln!(
                    narf_console::Writer,
                    "usb4: domain {domain} is firmware-managed (legacy ICM, FW_STS={:#010x}); \
                     native CM standing down",
                    verdict.fw_sts.unwrap_or(0),
                );
            }
            mode => {
                let _ = writeln!(
                    narf_console::Writer,
                    "usb4: domain {domain} firmware state {mode:?} (FW_STS={:#010x}); \
                     native CM standing down",
                    verdict.fw_sts.unwrap_or(0),
                );
            }
        }
    }
    if native.is_empty() {
        let _ = writeln!(
            narf_console::Writer,
            "usb4: no natively managed controllers; native CM not started"
        );
        return narf_init::InitResult::NotPresent;
    }
    let Some(control) = super::firmware::native_control() else {
        let _ = writeln!(
            narf_console::Writer,
            "usb4: firmware did not grant native USB4 control"
        );
        return narf_init::InitResult::NotPresent;
    };
    // Name the per-protocol grant explicitly: a protocol firmware
    // did not grant is never programmed, and the boot log is where
    // that state is visible instead of being inferred later from
    // missing tunnels.
    let _ = writeln!(
        narf_console::Writer,
        "usb4: firmware granted native control: USB3 {}, DisplayPort {}, PCIe {}, XDomain {}",
        if control & super::firmware::CONTROL_USB3 != 0 {
            "yes"
        } else {
            "no"
        },
        if control & super::firmware::CONTROL_DP != 0 {
            "yes"
        } else {
            "no"
        },
        if control & super::firmware::CONTROL_PCIE != 0 {
            "yes"
        } else {
            "no"
        },
        if control & super::firmware::CONTROL_XDOMAIN != 0 {
            "yes"
        } else {
            "no"
        },
    );
    // Join the device-PM fan-out with the state-checked handlers in
    // `pm.rs`: system sleep is refused only when a fault left path
    // writes unrolled-back — an idle or stopped CM never vetoes
    // suspend (#1028), and live tunnels come up again on resume.
    super::pm::register();
    narf_power::system_pm::register_async_system_pm(
        super::pm::PM_NAME,
        narf_lib::tcb_arena::TcbArc::new(super::sleep::CmSleep),
    );
    for (domain, pending) in native {
        // The registration acts for this function, so the PCI bus puts it
        // into D3 in a system sleep.
        super::firmware::retain_host(pending.device);
        narf_power::device_pm::device_pm_add_device(super::pm::PM_NAME, pending.device.addr);
        // `nhi_probe` ends with `device_wakeup_enable`. The function may
        // have no wakeup, which is no fault there either.
        let _ = narf_bus::wakeup::device_wakeup_enable(&pending.cap, &pending.device);
        let attached = super::sleep::Attached::new(domain as u32);
        // Declared HOST (#4011 S4): the per-NHI connection-manager
        // task owns the control ring (HOST-labelled DMA) and only
        // programs router/tunnel config through it; downstream
        // PCIe/USB/DP devices bind in their own families, and
        // tbnet payload staging labels DRIVER_0 at its own seam.
        // What it finds is shared memory: the routers and tunnels are
        // read by sysfs and the sleep hooks, the peers by the network.
        narf_scheduler::spawn_in_domain(
            SharedAllocFuture::new(super::sleep::run(
                domain as u32,
                Box::pin(async move {
                    // Dropped last, when the controller has been shut down.
                    let _attached = attached;
                    let Pending { device, cap, nhi } = pending;
                    let Ok(dma) = narf_bus::dma::configure_masked(&device, u64::MAX) else {
                        return;
                    };
                    // SAFETY: probe owns this PCI function; platform granted native CM.
                    let mut ring = match unsafe {
                        Ring::new_for(dma, nhi.bar0, nhi.hop_count, device.id.vendor == 0x8086)
                    } {
                        Ok(r) => r,
                        Err(e) => {
                            let _ = writeln!(
                                narf_console::Writer,
                                "usb4: domain {domain} ring allocation: {e:?}"
                            );
                            return;
                        }
                    };
                    ring.bind_authority(cap);
                    // Native-CM controllers only: firmware-managed fabrics were
                    // stood down above and are never reset or started.
                    let started =
                        bring_up(&mut Controller::new(&mut ring, &device, &cap, nhi.bar0)).await;
                    let msix = matches!(started, Ok(Started { irq: Ok(()), .. }));
                    match started {
                        Ok(started) => {
                            match started.reset {
                                HostReset::Done => {
                                    let _ = writeln!(
                                        narf_console::Writer,
                                        "usb4: domain {domain} host router reset successful"
                                    );
                                }
                                HostReset::Timeout => {
                                    let _ = writeln!(
                                        narf_console::Writer,
                                        "usb4: domain {domain} timeout resetting host router"
                                    );
                                }
                                HostReset::NotSupported | HostReset::Failed(_) => {}
                            }
                            if let Err(e) = started.irq {
                                let _ = writeln!(
                            narf_console::Writer,
                            "usb4: domain {domain} MSI-X unavailable ({e:?}), using timed polling"
                        );
                            }
                        }
                        Err(StartError::OldRingsRunning) => {
                            let _ = writeln!(
                                narf_console::Writer,
                                "usb4: domain {domain} did not stop its old rings"
                            );
                            return;
                        }
                        Err(StartError::Quarantined) => {
                            // Bus mastering could not be revoked: keep the DMA
                            // memory (and the IRQ route) owned forever.
                            core::mem::forget(ring);
                            let _ = writeln!(
                                narf_console::Writer,
                                "usb4: domain {domain} bring-up failed; DMA quarantined"
                            );
                            return;
                        }
                        Err(e) => {
                            let _ = writeln!(
                                narf_console::Writer,
                                "usb4: domain {domain} bring-up failed: {e:?}"
                            );
                            return;
                        }
                    }
                    let mut ctl = Control::new(ring);
                    let mut recovery = ResumeHardware {
                        device: &device,
                        cap: &cap,
                        bar: nhi.bar0,
                    };
                    let result =
                        super::topology::run(domain as u32, control, &mut ctl, &mut recovery).await;
                    // Stop interrupt generation even if subsequent capability-checked
                    // PCI bus-master revocation fails and DMA must stay quarantined;
                    // revoke bus mastering before dropping DMA memory on every exit.
                    let disabled = shut_down(
                        &mut Controller::new(&mut ctl.ring, &device, &cap, nhi.bar0),
                        msix,
                    );
                    if !disabled {
                        core::mem::forget(ctl);
                    }
                    let _ = writeln!(
                        narf_console::Writer,
                        "usb4: domain {domain} stopped: {result:?}"
                    );
                }),
            )),
            narf_lib::id::DomainId::HOST,
        );
    }
    narf_init::InitResult::Ok
}

/// The controller operations of a native-CM bring-up. Production drives
/// the owned NHI ([`Controller`]); the tests record the order.
#[allow(async_fn_in_trait)]
pub(crate) trait Hardware {
    /// Stop rings a previous owner left enabled; `false` if they would
    /// not stop.
    fn stop_rings(&mut self) -> bool;
    /// Linux `nhi_reset` (USB4 v2 hosts only).
    async fn reset_host(&mut self) -> HostReset;
    /// Linux `nhi_disable_interrupts`: mask every ring interrupt and
    /// clear the latched status.
    fn disable_interrupts(&mut self) -> Result<(), Error>;
    /// MSI-X for ring zero. Not fatal: the CM polls without it.
    fn install_irq(&mut self) -> Result<(), Error>;
    /// The PCI Command INTx Disable bit, cleared (`enabled`) or set —
    /// Linux `pci_intx_for_msi`.
    fn set_intx(&mut self, enabled: bool) -> Result<(), Error>;
    /// Memory space + bus master (`pci_set_master`).
    fn enable_bus_master(&mut self) -> Result<(), Error>;
    /// Start ring zero (TX + RX), posting the RX descriptors.
    fn start_rings(&mut self) -> Result<(), Error>;
    /// Revoke bus mastering.
    fn disable_bus_master(&mut self) -> Result<(), Error>;
}

/// A successful bring-up, with the outcomes the worker logs.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Started {
    pub reset: HostReset,
    pub irq: Result<(), Error>,
}

/// Why a bring-up stopped short.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum StartError {
    /// The rings a previous owner left enabled would not stop.
    OldRingsRunning,
    /// A host-router reset register access failed.
    Reset(Error),
    /// The ring interrupts could not be masked and cleared.
    Interrupts(Error),
    /// Bus mastering could not be enabled; no ring was started.
    BusMaster(Error),
    /// Ring zero could not be started; bus mastering was revoked.
    Rings(Error),
    /// Ring zero could not be started and bus mastering could not be
    /// revoked: the DMA memory must stay owned (quarantined).
    Quarantined,
}

/// Bring one natively managed NHI up to a running ring zero, in Linux's
/// order: `nhi_probe` resets a v2 host router (`nhi.c:1377`), masks and
/// clears the ring interrupts and sets up MSI-X (`nhi_init_msi`,
/// `nhi.c:1379`, which starts with `nhi_disable_interrupts` "in case
/// someone left them on", `nhi.c:1271`) and enables bus mastering
/// (`pci_set_master`, `nhi.c:1389`) before `tb_domain_add` starts the
/// control rings (`domain.c:448` -> `tb_ctl_start`, `ctl.c:730-740`). No
/// ring runs before the function may master the bus: until then it can
/// neither fetch the RX descriptors posted at start nor signal MSI-X.
pub(crate) async fn bring_up(hw: &mut impl Hardware) -> Result<Started, StartError> {
    if !hw.stop_rings() {
        return Err(StartError::OldRingsRunning);
    }
    let reset = hw.reset_host().await;
    if let HostReset::Failed(e) = reset {
        return Err(StartError::Reset(e));
    }
    if let Err(e) = hw.disable_interrupts() {
        return Err(StartError::Interrupts(e));
    }
    let irq = hw.install_irq();
    if irq.is_ok() {
        // Linux `msix_capability_init` disables INTx once the MSI-X
        // vectors are set up (drivers/pci/msi/msi.c:745). Its result
        // is not checked there either (`pci_intx` returns nothing).
        let _ = hw.set_intx(false);
    }
    if let Err(e) = hw.enable_bus_master() {
        return Err(StartError::BusMaster(e));
    }
    if let Err(e) = hw.start_rings() {
        return Err(match hw.disable_bus_master() {
            Ok(()) => StartError::Rings(e),
            Err(_) => StartError::Quarantined,
        });
    }
    Ok(Started { reset, irq })
}

/// Release a controller whose CM has exited, in Linux's remove order:
/// stop the control rings (`tb_ctl_stop`; NARF's ring stop also turns
/// MSI-X off), mask and clear the ring interrupts (`nhi_shutdown` ->
/// `nhi_disable_interrupts`), give INTx back once MSI-X is off when
/// bring-up took it (`pci_msix_shutdown`, drivers/pci/msi/msi.c:905-906),
/// then revoke bus mastering. Returns whether bus mastering was revoked;
/// when it was not, the caller must keep the DMA memory owned.
pub(crate) fn shut_down(hw: &mut impl Hardware, msix: bool) -> bool {
    // Interrupt generation stops even when the capability-checked steps
    // that follow fail.
    let _ = hw.stop_rings();
    let _ = hw.disable_interrupts();
    if msix {
        let _ = hw.set_intx(true);
    }
    hw.disable_bus_master().is_ok()
}

/// The owned NHI: ring zero, its PCI function and the bus capability.
struct Controller<'a> {
    ring: &'a mut Ring,
    device: &'a BusDevice,
    cap: &'a Cap<BusDeviceCap, Write>,
    bar: narf_bus::MmioRegion,
}

impl<'a> Controller<'a> {
    pub(crate) fn new(
        ring: &'a mut Ring,
        device: &'a BusDevice,
        cap: &'a Cap<BusDeviceCap, Write>,
        bar: narf_bus::MmioRegion,
    ) -> Self {
        Self {
            ring,
            device,
            cap,
            bar,
        }
    }
}

/// The production resume recovery (#2033): the PCI handles of the
/// NHI the CM task owns. The ring is not held here — it lives in the
/// `Control` the recovery is called with, and is reborrowed for the
/// one `bring_up` call, so no second owner of ring zero exists.
pub(crate) struct ResumeHardware<'a> {
    device: &'a BusDevice,
    cap: &'a Cap<BusDeviceCap, Write>,
    bar: narf_bus::MmioRegion,
}

impl super::topology::ResumeRecovery<Ring> for ResumeHardware<'_> {
    async fn recover(&mut self, ctl: &mut Control<Ring>) -> Result<(), Error> {
        bring_up(&mut Controller::new(
            &mut ctl.ring,
            self.device,
            self.cap,
            self.bar,
        ))
        .await
        .map_err(|e| match e {
            StartError::Reset(e)
            | StartError::Interrupts(e)
            | StartError::BusMaster(e)
            | StartError::Rings(e) => e,
            StartError::OldRingsRunning | StartError::Quarantined => Error::Failed,
        })
        .map(|_| ())
    }
    fn quiet(&mut self, ctl: &mut Control<Ring>) -> bool {
        let msix = ctl.ring.has_irq();
        shut_down(
            &mut Controller::new(&mut ctl.ring, self.device, self.cap, self.bar),
            msix,
        )
    }
}

impl Hardware for Controller<'_> {
    fn stop_rings(&mut self) -> bool {
        self.ring.stop()
    }
    async fn reset_host(&mut self) -> HostReset {
        reset_host_router(&OwnedRegs {
            bar: self.bar,
            cap: self.cap,
        })
        .await
    }
    fn disable_interrupts(&mut self) -> Result<(), Error> {
        let ring = &*self.ring;
        self.cap
            .invoke(IoOp(|| ring.disable_interrupts()))
            .map_err(|_| Error::Failed)
    }
    fn install_irq(&mut self) -> Result<(), Error> {
        let (ring, device, cap) = (&mut *self.ring, self.device, self.cap);
        cap.invoke(IoOp(|| ring.install_irq(device, cap)))
            .unwrap_or(Err(Error::Failed))
    }
    fn set_intx(&mut self, enabled: bool) -> Result<(), Error> {
        let disable = narf_bus::pci::cmd::INTX_DISABLE;
        if enabled {
            narf_bus::pci::clear_command(self.cap, self.device, disable).map(|_| ())
        } else {
            narf_bus::pci::set_command(self.cap, self.device, disable).map(|_| ())
        }
        .map_err(|_| Error::Failed)
    }
    fn enable_bus_master(&mut self) -> Result<(), Error> {
        narf_bus::pci::set_command(
            self.cap,
            self.device,
            narf_bus::pci::cmd::MEM_SPACE | narf_bus::pci::cmd::BUS_MASTER,
        )
        .map(|_| ())
        .map_err(|_| Error::Failed)
    }
    fn start_rings(&mut self) -> Result<(), Error> {
        let ring = &mut *self.ring;
        self.cap
            .invoke(IoOp(|| ring.start()))
            .map_err(|_| Error::Failed)
    }
    fn disable_bus_master(&mut self) -> Result<(), Error> {
        narf_bus::pci::clear_command(self.cap, self.device, narf_bus::pci::cmd::BUS_MASTER)
            .map(|_| ())
            .map_err(|_| Error::Failed)
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// Records every bring-up step; `fail` names the step that errors.
    #[derive(Default)]
    struct Recorder {
        log: Vec<&'static str>,
        fail: Vec<&'static str>,
    }
    impl Recorder {
        fn step(&mut self, name: &'static str) -> Result<(), Error> {
            self.log.push(name);
            if self.fail.contains(&name) {
                Err(Error::Failed)
            } else {
                Ok(())
            }
        }
    }
    impl Hardware for Recorder {
        fn stop_rings(&mut self) -> bool {
            self.step("stop").is_ok()
        }
        async fn reset_host(&mut self) -> HostReset {
            match self.step("reset") {
                Ok(()) => HostReset::NotSupported,
                Err(e) => HostReset::Failed(e),
            }
        }
        fn disable_interrupts(&mut self) -> Result<(), Error> {
            self.step("ints-off")
        }
        fn install_irq(&mut self) -> Result<(), Error> {
            self.step("irq")
        }
        fn set_intx(&mut self, enabled: bool) -> Result<(), Error> {
            self.step(if enabled { "intx-on" } else { "intx-off" })
        }
        fn enable_bus_master(&mut self) -> Result<(), Error> {
            self.step("bus-master")
        }
        fn start_rings(&mut self) -> Result<(), Error> {
            self.step("start")
        }
        fn disable_bus_master(&mut self) -> Result<(), Error> {
            self.step("bus-master-off")
        }
    }
    fn run(fail: &[&'static str]) -> (Result<Started, StartError>, Vec<&'static str>) {
        let mut hw = Recorder {
            log: Vec::new(),
            fail: fail.to_vec(),
        };
        let result = narf_scheduler::block_on_spin(bring_up(&mut hw));
        (result, hw.log)
    }

    /// Linux order (`nhi.c:1377-1389`, then `domain.c:448` ->
    /// `tb_ctl_start`): reset, interrupts masked and cleared, MSI-X,
    /// bus master, and only then the rings.
    fn usb4_bring_up_masters_bus_before_rings() -> TestResult {
        let (result, log) = run(&[]);
        if log
            != [
                "stop",
                "reset",
                "ints-off",
                "irq",
                "intx-off",
                "bus-master",
                "start",
            ]
        {
            return TestResult::Fail("bring-up order differs from Linux nhi_probe");
        }
        if result
            != Ok(Started {
                reset: HostReset::NotSupported,
                irq: Ok(()),
            })
        {
            return TestResult::Fail("clean bring-up not reported as started");
        }
        // MSI-X is optional: the CM falls back to timed polling, and
        // INTx is only taken when MSI-X is set up (msi.c:745).
        let (result, log) = run(&["irq"]);
        if !matches!(result, Ok(Started { irq: Err(_), .. }))
            || log != ["stop", "reset", "ints-off", "irq", "bus-master", "start"]
        {
            return TestResult::Fail("missing MSI-X stopped the bring-up or touched INTx");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/thunderbolt/runtime",
        usb4_bring_up_masters_bus_before_rings
    );

    /// Negative paths: no ring starts without bus mastering; a ring
    /// that fails to start has bus mastering revoked, or the DMA is
    /// quarantined when revocation fails; old rings that will not stop
    /// and a failed reset access stop everything after them.
    fn usb4_bring_up_failures_never_leave_rings_running() -> TestResult {
        let (result, log) = run(&["bus-master"]);
        if result != Err(StartError::BusMaster(Error::Failed)) || log.contains(&"start") {
            return TestResult::Fail("ring started without bus mastering");
        }
        let (result, log) = run(&["start"]);
        if result != Err(StartError::Rings(Error::Failed)) || log.last() != Some(&"bus-master-off")
        {
            return TestResult::Fail("failed ring start left bus mastering on");
        }
        let (result, _) = run(&["start", "bus-master-off"]);
        if result != Err(StartError::Quarantined) {
            return TestResult::Fail("unrevocable bus master not quarantined");
        }
        let (result, log) = run(&["stop"]);
        if result != Err(StartError::OldRingsRunning) || log != ["stop"] {
            return TestResult::Fail("running old rings did not stop the bring-up");
        }
        let (result, log) = run(&["reset"]);
        if result != Err(StartError::Reset(Error::Failed)) || log != ["stop", "reset"] {
            return TestResult::Fail("failed reset access did not stop the bring-up");
        }
        let (result, log) = run(&["ints-off"]);
        if result != Err(StartError::Interrupts(Error::Failed))
            || log != ["stop", "reset", "ints-off"]
        {
            return TestResult::Fail("uncleared interrupts did not stop the bring-up");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/thunderbolt/runtime",
        usb4_bring_up_failures_never_leave_rings_running
    );

    /// Teardown in Linux's remove order (`tb_ctl_stop`, then
    /// `nhi_shutdown` -> `nhi_disable_interrupts`, INTx given back by
    /// `pci_msix_shutdown` when MSI-X was on (msi.c:905-906), then bus
    /// mastering off). Interrupts are masked even when bus mastering cannot be
    /// revoked, and that failure is reported so the DMA stays owned.
    fn usb4_shut_down_masks_interrupts_then_revokes_bus_master() -> TestResult {
        let mut hw = Recorder::default();
        if !shut_down(&mut hw, true) || hw.log != ["stop", "ints-off", "intx-on", "bus-master-off"]
        {
            return TestResult::Fail("teardown order differs from Linux remove");
        }
        // A polled controller never had INTx taken: not touched.
        let mut hw = Recorder::default();
        if !shut_down(&mut hw, false) || hw.log != ["stop", "ints-off", "bus-master-off"] {
            return TestResult::Fail("polled teardown touched INTx");
        }
        let mut hw = Recorder {
            log: Vec::new(),
            fail: alloc::vec!["stop", "bus-master-off"],
        };
        if shut_down(&mut hw, true) || hw.log != ["stop", "ints-off", "intx-on", "bus-master-off"] {
            return TestResult::Fail("failed revocation not reported, or interrupts left on");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/thunderbolt/runtime",
        usb4_shut_down_masks_interrupts_then_revokes_bus_master
    );
}
