// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The power of the DesignWare controllers, at run time and in a sleep of the
//! system: `i2c_dw_dev_pm_ops` (Linux v7.4
//! `drivers/i2c/busses/i2c-designware-common.c`), with what the ACPI PM domain
//! does around it for a platform device (`acpi_subsys_*`,
//! `drivers/acpi/device_pm.c`).
//!
//! **Run time.** A transfer holds a reference ([`active`]). One second after the
//! last one the controller stops, and its ACPI device goes into the deepest
//! state. The next transfer starts it again. A transfer takes the reference
//! before the bus, and the runtime callbacks take the bus, so neither waits for
//! the other in a circle. A controller that the P-Unit shares goes on, as the
//! probe keeps a reference.
//!
//! **Sleep.** The devices on the bus still use it in their own suspend. So a
//! controller stops in the late phase, and runs again in the early one, before
//! their resume. A transfer in between fails ([`I2cError::Suspended`]). A
//! controller that is runtime-suspended already stays so if its ACPI state fits
//! the sleep. On Bay Trail and Cherry Trail the firmware uses the bus until the
//! interrupts are off, to turn other devices off and on. There the controller
//! stops and runs again in that phase (`resume_from_noirq` in
//! `drivers/acpi/x86/lpss.c`).

use alloc::boxed::Box;
use alloc::format;
use alloc::sync::{Arc, Weak};
use core::sync::atomic::{AtomicBool, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_filesystem::sysfs::get_or_create_child;
use narf_lib::mutex::{Mutex as AsyncMutex, MutexGuard};
use narf_lib::sync::OnceLock;
use narf_power::acpi_pm_domain::{AcpiCompanion, Wake};
use narf_power::device_pm::{DevicePmError, DevicePmOps};
use narf_power::iosf_mbi::{PmicAccess, PmicBus};
use narf_power::lpss_iosf;
use narf_power::runtime_pm::{
    active_auto, RpmActiveRef, RpmEnv, RpmError, RpmFuture, RpmStatus, RuntimePmDevice,
    RuntimePmOps,
};
use narf_power::runtime_pm_sysfs::{populate_group, CoreRpm, RuntimePmSysfs};
use narf_power::system_pm::{register_async_system_pm, AsyncSystemPm, SystemPmFuture};
use narf_scheduler::{block_on_spin, responsive_spin_until};
use narf_time::Deadline;

use crate::amdpsp::Arbitration;
use crate::dw::DwRegs;
use crate::I2cError;

/// `pm_runtime_set_autosuspend_delay` of `dw_i2c_plat_probe`.
pub(crate) const AUTOSUSPEND_DELAY_MS: i32 = 1000;

const IC_INTR_MASK: u64 = 0x30;
const IC_RAW_INTR_STAT: u64 = 0x34;
const IC_CLR_INTR: u64 = 0x40;
const IC_ENABLE: u64 = 0x6c;
const IC_STATUS: u64 = 0x70;
const IC_ENABLE_STATUS: u64 = 0x9c;
const ENABLE_ENABLE: u32 = 1 << 0; // linux: DW_IC_ENABLE_ENABLE
const ENABLE_ABORT: u32 = 1 << 1; // linux: DW_IC_ENABLE_ABORT
const INTR_MST_ON_HOLD: u32 = 1 << 13; // linux: DW_IC_INTR_MST_ON_HOLD
const STATUS_HOLD_TX_EMPTY: u32 = 1 << 7; // linux: DW_IC_STATUS_MASTER_HOLD_TX_FIFO_EMPTY

/// How long a transfer in progress may keep the bus. Its own waits end sooner on
/// a device that answers.
const TRANSFER_MS: u64 = 100;

/// `i2c_mark_adapter_suspended`: the adapter's `I2C_ALF_IS_SUSPENDED` and
/// `I2C_ALF_SUSPEND_REPORTED`.
#[derive(Debug)]
pub(crate) struct AdapterSleep {
    suspended: AtomicBool,
    reported: AtomicBool,
}

impl AdapterSleep {
    pub(crate) const fn new() -> Self {
        Self {
            suspended: AtomicBool::new(false),
            reported: AtomicBool::new(false),
        }
    }

    /// `__i2c_check_suspended`, by the holder of the bus.
    pub(crate) fn check(&self, name: &str) -> Result<(), I2cError> {
        use core::fmt::Write as _;
        if !self.suspended.load(Ordering::Acquire) {
            return Ok(());
        }
        if !self.reported.swap(true, Ordering::Relaxed) {
            let _ = writeln!(narf_console::Writer, "i2c {name}: Transfer while suspended");
        }
        Err(I2cError::Suspended)
    }

    pub(crate) fn mark(&self, suspended: bool) {
        self.suspended.store(suspended, Ordering::Release);
    }
}

/// The bus, once the transfer in progress is over.
pub(crate) fn hold_bus(mutex: &AsyncMutex<()>) -> Option<MutexGuard<'_, ()>> {
    let mut bus = None;
    responsive_spin_until(
        || {
            bus = mutex.try_lock();
            bus.is_some()
        },
        Deadline::after_ms(TRANSFER_MS),
    );
    bus
}

/// Who uses the bus of a controller besides the CPU.
pub(crate) enum Sharer<'a> {
    /// `i2c-designware-amdpsp.c`.
    Psp(&'a Arbitration),
    /// `i2c-designware-baytrail.c`.
    Punit(&'a Arc<PmicBus>),
}

/// Keep the P-Unit off the bus until the result is dropped.
pub(crate) async fn block_punit(bus: &Arc<PmicBus>) -> Result<PmicAccess, I2cError> {
    bus.block().await.map_err(|_| I2cError::Timeout)
}

/// A driver of a DesignWare controller, for [`DwPm`].
pub(crate) trait DwSleep: Send + Sync {
    /// The mutex that a transfer holds.
    fn bus(&self) -> &AsyncMutex<()>;
    fn sleep(&self) -> &AdapterSleep;
    /// The runtime power management, once the probe has set it up.
    fn runtime(&self) -> &OnceLock<TcbArc<RuntimePmDevice>>;
    fn sharer(&self) -> Option<Sharer<'_>> {
        None
    }
    /// Stop the controller, by the holder of the bus. One that the P-Unit shares
    /// goes on (`shared_with_punit`).
    fn stop(&self);
    /// `i2c_dw_init`: program the controller, which may have lost its registers.
    /// An error when it does not answer.
    fn start(&self) -> Result<(), I2cError>;
}

/// `i2c_dw_acquire_lock`, `step` and `i2c_dw_release_lock`, by the holder of the
/// bus. The waits have a limit. Without the lock there is no `step`.
pub(crate) async fn with_lock<C: DwSleep, T: Send>(
    controller: &C,
    step: impl FnOnce() -> T + Send,
) -> Result<T, I2cError> {
    match controller.sharer() {
        None => Ok(step()),
        Some(Sharer::Psp(psp)) => {
            psp.take().await;
            let result = step();
            psp.release().await;
            Ok(result)
        }
        Some(Sharer::Punit(bus)) => {
            let _access = block_punit(bus).await?;
            Ok(step())
        }
    }
}

/// `i2c_dw_runtime_suspend`, by the holder of the bus.
async fn stop<C: DwSleep>(controller: &C) {
    if matches!(controller.sharer(), Some(Sharer::Punit(_))) {
        controller.stop();
    } else {
        let _ = with_lock(controller, || controller.stop()).await;
    }
}

/// `i2c_dw_runtime_resume`, by the holder of the bus.
async fn start<C: DwSleep>(controller: &C) -> Result<(), I2cError> {
    with_lock(controller, || controller.start()).await?
}

/// How long a controller may take to answer after it was powered on. Linux waits
/// for all of it on an LPSS (`acpi_lpss_d3_to_d0_delay`).
const D3_TO_D0_MS: u64 = 10;

/// Wait for a controller that was just powered on. `probe` asks it for its type.
pub(crate) fn wait_powered(probe: impl Fn() -> Result<(), I2cError>) -> Result<(), I2cError> {
    if responsive_spin_until(|| probe().is_ok(), Deadline::after_ms(D3_TO_D0_MS)) {
        Ok(())
    } else {
        Err(I2cError::BadHardware)
    }
}

/// `PM_RUNTIME_ACQUIRE_AUTOSUSPEND`: the controller runs until the result is
/// dropped. Taken before the bus (see above). Linux fails such a transfer with
/// `-ENXIO`.
pub(crate) async fn active<C: DwSleep>(controller: &C) -> Result<Option<RpmActiveRef>, I2cError> {
    let Some(rpm) = controller.runtime().get() else {
        return Ok(None);
    };
    let (active, result) = active_auto(rpm).await;
    result
        .map(|_| Some(active))
        .map_err(|_| I2cError::BadHardware)
}

/// `i2c_dw_disable`: end what holds the bus, turn the controller off and leave no
/// interrupt pending. Each wait has a limit.
pub(crate) fn disable<R: DwRegs>(regs: &R) {
    // SAFETY: fixed registers of the controller's window; the caller holds the
    // bus.
    let read = |off: u64| unsafe { regs.read32(off) };
    // SAFETY: as above.
    let write = |off: u64, value: u32| unsafe { regs.write32(off, value) };
    if read(IC_RAW_INTR_STAT) & INTR_MST_ON_HOLD != 0 || read(IC_STATUS) & STATUS_HOLD_TX_EMPTY != 0
    {
        write(IC_ENABLE, ENABLE_ENABLE);
        // Ten periods at 400 kHz, before the bit counts as set.
        responsive_spin_until(|| false, Deadline::after_us(25));
        write(IC_ENABLE, ENABLE_ENABLE | ENABLE_ABORT);
        responsive_spin_until(
            || read(IC_ENABLE) & ENABLE_ABORT == 0,
            Deadline::after_us(100),
        );
    }
    write(IC_ENABLE, 0);
    responsive_spin_until(|| read(IC_ENABLE_STATUS) & 1 == 0, Deadline::after_ms(25));
    write(IC_INTR_MASK, 0);
    let _ = read(IC_CLR_INTR);
}

/// The ACPI device of a controller, if it has one. It never wakes the system.
#[derive(Clone, Debug, Default)]
pub(crate) struct Power {
    pub(crate) acpi: Option<AcpiCompanion>,
    /// It belongs to an LPSS that `drivers/acpi/x86/lpss.c` drives, whose DMA
    /// controllers follow the other devices.
    pub(crate) lpss: bool,
}

impl Power {
    pub(crate) fn acpi(path: &str) -> Self {
        Self {
            acpi: Some(AcpiCompanion::new(path)),
            lpss: false,
        }
    }

    /// `acpi_dev_suspend`. With `wakeup` the device may signal that it wants to run
    /// again.
    fn down(&self, wakeup: bool) -> bool {
        let done = self
            .acpi
            .as_ref()
            .is_none_or(|acpi| acpi.suspend(wakeup, Wake::default()).is_ok());
        if self.lpss {
            lpss_iosf::enter_d3_state();
        }
        done
    }

    /// `acpi_dev_resume`. A failure shows in [`DwSleep::start`].
    pub(crate) fn up(&self) {
        if self.lpss {
            lpss_iosf::exit_d3_state();
        }
        if let Some(acpi) = &self.acpi {
            let _ = acpi.resume();
        }
    }

    /// `acpi_dev_needs_resume` for a device that is runtime-suspended.
    fn needs_resume(&self) -> bool {
        self.acpi
            .as_ref()
            .is_none_or(|acpi| acpi.needs_resume(Wake::default()))
    }

    /// `acpi_dev_pm_attach`: a wake signal of the ACPI device resumes `rpm`.
    fn attach(&self, rpm: &TcbArc<RuntimePmDevice>) {
        let Some(acpi) = &self.acpi else {
            return;
        };
        let rpm = TcbArc::downgrade(rpm);
        acpi.attach(Some(Arc::new(move || {
            if let Some(rpm) = rpm.upgrade() {
                let _ = rpm.request_resume();
            }
        })));
    }
}

/// `i2c_dw_runtime_suspend` and `_resume` in `acpi_subsys_runtime_suspend` and
/// `_resume`.
struct RuntimeOps<C> {
    controller: Weak<C>,
    power: Power,
}

impl<C: DwSleep + 'static> RuntimePmOps for RuntimeOps<C> {
    fn runtime_suspend(&self) -> RpmFuture<'_> {
        Box::pin(async move {
            let controller = self.controller.upgrade().ok_or(RpmError::Failed)?;
            let _bus = controller.bus().lock().await;
            stop(&*controller).await;
            if self.power.down(true) {
                return Ok(());
            }
            // The core has the controller as running from here on.
            self.power.up();
            let _ = start(&*controller).await;
            Err(RpmError::Again)
        })
    }
    fn runtime_resume(&self) -> RpmFuture<'_> {
        Box::pin(async move {
            let controller = self.controller.upgrade().ok_or(RpmError::Failed)?;
            let _bus = controller.bus().lock().await;
            self.power.up();
            // The next transfer tries again.
            start(&*controller).await.map_err(|_| RpmError::Again)
        })
    }
}

/// The runtime callbacks of `controller`.
pub(crate) fn runtime_ops<C: DwSleep + 'static>(
    controller: &Arc<C>,
    power: Power,
) -> TcbArc<dyn RuntimePmOps> {
    TcbArc::new(RuntimeOps {
        controller: Arc::downgrade(controller),
        power,
    })
}

/// `pm_runtime_use_autosuspend`, and the transfers of `controller` hold `rpm` from
/// now on. For the probe, which holds a reference.
pub(crate) fn use_autosuspend<C: DwSleep>(controller: &C, rpm: &TcbArc<RuntimePmDevice>) {
    rpm.set_autosuspend_delay_nowait(AUTOSUSPEND_DELAY_MS);
    block_on_spin(rpm.use_autosuspend(true));
    let _ = controller.runtime().set(rpm.clone());
}

/// The runtime power management of a platform device, as `dw_i2c_plat_probe` sets
/// it up. The caller has a reference, which it puts once the adapter is there.
pub(crate) fn enable_runtime<C: DwSleep + 'static>(
    name: &str,
    controller: &Arc<C>,
    power: &Power,
    env: TcbArc<dyn RpmEnv>,
) -> TcbArc<RuntimePmDevice> {
    let ops = runtime_ops(controller, power.clone());
    let rpm = RuntimePmDevice::new(name, Some(ops), None, env);
    rpm.get_noresume();
    use_autosuspend(&**controller, &rpm);
    power.attach(&rpm);
    let _ = rpm.set_active();
    rpm.enable();
    rpm
}

/// `power/` of the platform device at `parent` below `/sys/devices`.
pub(crate) fn publish_runtime(parent: Option<&str>, rpm: &TcbArc<RuntimePmDevice>) {
    // A PCI function has its own.
    let Some(node) = parent
        .filter(|path| !path.starts_with("pci"))
        .and_then(crate::adapter_parent::devices_node)
    else {
        return;
    };
    let device = rpm.clone();
    let owner = move || -> Arc<dyn RuntimePmSysfs> {
        Arc::new(CoreRpm {
            device: device.clone(),
            driver_policy: false,
        })
    };
    populate_group(&get_or_create_child(&node, "power"), Arc::new(owner));
}

/// The sleep callbacks of a controller.
pub(crate) struct DwPm<C> {
    pub(crate) controller: Arc<C>,
    pub(crate) power: Power,
    /// `DPM_FLAG_SMART_SUSPEND`: it may stay runtime-suspended in a sleep.
    pub(crate) smart_suspend: bool,
    /// What `i2c_dw_prepare` returns: nothing uses the controller in the suspend
    /// and resume of other devices.
    pub(crate) direct_complete: bool,
    /// `resume_from_noirq`: it runs until the interrupts are off.
    pub(crate) noirq: bool,
}

impl<C: DwSleep + 'static> DwPm<C> {
    /// Register the callbacks for the phase in which tasks still run.
    pub(crate) fn register_async(this: &TcbArc<Self>, name: &str) {
        register_async_system_pm(&format!("i2c-designware {name}"), this.clone());
    }
}

impl<C: DwSleep> DwPm<C> {
    fn runtime(&self) -> Option<&TcbArc<RuntimePmDevice>> {
        self.controller.runtime().get()
    }

    /// `i2c_dw_suspend`.
    fn stop(&self) -> Result<(), DevicePmError> {
        let _bus = hold_bus(self.controller.bus()).ok_or(DevicePmError::Busy)?;
        self.controller.sleep().mark(true);
        block_on_spin(stop(&*self.controller));
        Ok(())
    }

    /// `i2c_dw_resume`. A controller that does not answer stays marked as
    /// suspended, so that transfers fail at once.
    fn start(&self) -> Result<(), DevicePmError> {
        // No transfer runs now, and none can start.
        let _bus = hold_bus(self.controller.bus());
        block_on_spin(start(&*self.controller)).map_err(|_| DevicePmError::DriverError)?;
        self.controller.sleep().mark(false);
        Ok(())
    }

    /// `pm_runtime_resume`, where the task of a transition in progress may not run
    /// any more.
    fn runtime_resume(&self) -> Result<(), DevicePmError> {
        let Some(rpm) = self.runtime() else {
            return Ok(());
        };
        let settled = || matches!(rpm.status(), RpmStatus::Active | RpmStatus::Suspended);
        if !responsive_spin_until(settled, Deadline::after_ms(TRANSFER_MS)) {
            return Err(DevicePmError::Busy);
        }
        let _ = block_on_spin(rpm.resume());
        Ok(())
    }

    /// `pm_runtime_disable`. False if the controller stays suspended
    /// (`dev_pm_skip_suspend`).
    fn runtime_disable(&self) -> bool {
        let Some(rpm) = self.runtime() else {
            return true;
        };
        block_on_spin(rpm.disable());
        rpm.status() != RpmStatus::Suspended
    }

    fn runtime_enable(&self) {
        if let Some(rpm) = self.runtime() {
            rpm.enable();
        }
    }

    /// The late phase. The core does not resume a device whose suspend failed.
    fn suspend_with(&self, power_down: bool) -> Result<(), DevicePmError> {
        if !self.runtime_disable() {
            return Ok(());
        }
        let result = self.stop_and_power_down(power_down);
        if result.is_err() {
            self.runtime_enable();
        }
        result
    }

    /// Stop the controller, or leave it running and return an error.
    fn stop_and_power_down(&self, power_down: bool) -> Result<(), DevicePmError> {
        self.stop()?;
        if power_down && !self.power.down(false) {
            self.power.up();
            let _ = self.start();
            return Err(DevicePmError::DriverError);
        }
        Ok(())
    }

    /// Run the controller again. With `device_resume_noirq`, which has a device
    /// that stayed suspended resumed like the others.
    fn power_up_and_start(&self) -> Result<(), DevicePmError> {
        self.power.up();
        self.start()?;
        if let Some(rpm) = self.runtime() {
            let _ = rpm.set_active();
        }
        Ok(())
    }
}

impl<C: DwSleep> DevicePmOps for DwPm<C> {
    /// With `device_prepare`, which keeps the controller from a runtime suspend.
    fn prepare(&self) -> Result<bool, DevicePmError> {
        if let Some(rpm) = self.runtime() {
            rpm.get_noresume();
        }
        Ok(self.direct_complete)
    }
    fn runtime_suspended(&self) -> bool {
        self.runtime().is_some_and(|rpm| rpm.suspended())
    }
    /// `acpi_subsys_suspend`.
    fn suspend(&self) -> Result<(), DevicePmError> {
        if self.smart_suspend && self.runtime_suspended() && !self.power.needs_resume() {
            return Ok(());
        }
        self.runtime_resume()
    }
    fn resume(&self) -> Result<(), DevicePmError> {
        Ok(())
    }
    fn suspend_late(&self) -> Result<(), DevicePmError> {
        if self.noirq {
            self.runtime_disable();
            return Ok(());
        }
        self.suspend_with(true)
    }
    /// `acpi_lpss_suspend_noirq`.
    fn suspend_noirq(&self) -> Result<(), DevicePmError> {
        let suspended = |rpm: &TcbArc<RuntimePmDevice>| rpm.status() == RpmStatus::Suspended;
        if !self.noirq || self.runtime().is_some_and(suspended) {
            return Ok(());
        }
        self.stop_and_power_down(true)
    }
    /// `acpi_lpss_resume_noirq`.
    fn resume_noirq(&self) -> Result<(), DevicePmError> {
        if self.noirq {
            self.power_up_and_start()?;
        }
        Ok(())
    }
    fn resume_early(&self) -> Result<(), DevicePmError> {
        let result = if self.noirq {
            Ok(())
        } else {
            self.power_up_and_start()
        };
        self.runtime_enable();
        result
    }
    /// `acpi_subsys_freeze`: the image has the controller as running.
    fn freeze(&self) -> Result<(), DevicePmError> {
        self.runtime_resume()
    }
    /// The image is written with the power on.
    fn freeze_late(&self) -> Result<(), DevicePmError> {
        self.suspend_with(false)
    }
    fn freeze_noirq(&self) -> Result<(), DevicePmError> {
        Ok(())
    }
    fn thaw_noirq(&self) -> Result<(), DevicePmError> {
        Ok(())
    }
    fn thaw_early(&self) -> Result<(), DevicePmError> {
        let result = self.power_up_and_start();
        self.runtime_enable();
        result
    }
    /// With `device_complete`.
    fn complete(&self) {
        if let Some(rpm) = self.runtime() {
            let _ = rpm.put();
        }
    }
}

/// Before the phases above, while the task of a runtime transition still runs.
impl<C: DwSleep> AsyncSystemPm for DwPm<C> {
    /// `pm_runtime_barrier` of `device_suspend`.
    fn prepare_suspend<'a>(&'a self) -> SystemPmFuture<'a> {
        Box::pin(async move {
            if let Some(rpm) = self.runtime() {
                rpm.get_noresume();
                rpm.barrier().await;
                if !self.smart_suspend {
                    let _ = rpm.resume().await;
                }
            }
            Ok(())
        })
    }
    fn resume_from_suspend<'a>(&'a self) -> SystemPmFuture<'a> {
        Box::pin(async move {
            if let Some(rpm) = self.runtime() {
                let _ = rpm.put();
            }
            Ok(())
        })
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "dw_pm_tests.rs"]
mod tests;
