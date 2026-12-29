// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Runtime and system PM for a PCI driver that owns its hardware/PCI ordering.
//! The async system phase drains runtime transitions before gating IRQs; saved
//! firmware and DMA state remain driver-owned. Endpoint PME is polled during
//! runtime idle; system WoL additionally requires a verified ACPI wake route.
use crate::{
    device_pm::DevicePmError,
    pci_wake::{PciWake, SleepState},
    runtime_pm::{RpmError, RpmFuture, RpmStatus, RuntimePmDevice, RuntimePmOps, SchedulerEnv},
    system_pm::{AsyncSystemPm, SystemPmFuture},
};
use alloc::{
    boxed::Box,
};
use core::sync::atomic::{AtomicBool, Ordering};
use narf_bus::{BusDevice, BusDeviceCap};
use narf_capabilities::{Cap, Write};
use narf_lib::sync::{IrqSafeSpinLock, SharedRegistryLock};
use narf_lib::tcb_arena::{TcbString, TcbVec};
use narf_lib::tcb_arena::{TcbArc, TcbWeak};

/// Driver event ABI shared by built-in and module NICs. 0: may autosuspend
/// (0=yes,-16=busy); 1: resume; 2: pending PME (0/1); 3: configured WAKE_*;
/// 0x100|WAKE_*: suspend, plus bit16 when platform owns PME. Suspend failure
/// must roll back to active or leave DMA disabled and report a hard error.
pub trait DriverPowerOps: Send + Sync {
    fn power_event(&self, event: u32) -> i32;
    fn live(&self) -> bool {
        true
    }
}
pub struct DriverPm {
    name: TcbString,
    cap: Cap<BusDeviceCap, Write>,
    device: BusDevice,
    ops: TcbArc<dyn DriverPowerOps>,
    pub runtime: TcbArc<RuntimePmDevice>,
    system: AtomicBool,
    /// The idle poll is asking the driver. It looks at `system` after it set
    /// this, and `prepare` waits for it after it set `system`, so the poll
    /// never reaches a device that system sleep is putting down.
    polling: AtomicBool,
    retired: AtomicBool,
    wake: IrqSafeSpinLock<Option<PciWake>>,
}
impl core::fmt::Debug for DriverPm {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DriverPm")
            .field("name", &self.name)
            .field("runtime", &self.runtime)
            .finish_non_exhaustive()
    }
}
// prepare awaits only the idle poll and runtime.disable. Cancellation while
// waiting for the poll or an in-flight transition must release the system
// gate (disable has not yet taken its reference). After that await hardware operations are synchronous.
struct Preparing<'a>(&'a AtomicBool, bool);
impl Drop for Preparing<'_> {
    fn drop(&mut self) {
        if self.1 {
            self.0.store(false, Ordering::Release);
        }
    }
}
struct Runtime(TcbWeak<DriverPm>);
fn rpm(rc: i32) -> Result<(), RpmError> {
    match rc {
        0 => Ok(()),
        -11 | -16 => Err(RpmError::Busy),
        _ => Err(RpmError::Failed),
    }
}
impl RuntimePmOps for Runtime {
    fn runtime_idle(&self) -> RpmFuture<'_> {
        Box::pin(async {
            let pm = self.0.upgrade().ok_or(RpmError::Failed)?;
            if pm.system.load(Ordering::Acquire) || !pm.live() || pm.wake.lock().is_some() {
                return Err(RpmError::Busy);
            }
            rpm(pm.ops.power_event(0))
        })
    }
    fn runtime_suspend(&self) -> RpmFuture<'_> {
        Box::pin(async {
            let pm = self.0.upgrade().ok_or(RpmError::Failed)?;
            if pm.system.load(Ordering::Acquire) || !pm.live() || pm.wake.lock().is_some() {
                return Err(RpmError::Busy);
            }
            rpm(pm.ops.power_event(0))?;
            rpm(pm.ops.power_event(0x101)) // Linux temporary WAKE_PHY.
        })
    }
    fn runtime_resume(&self) -> RpmFuture<'_> {
        Box::pin(async {
            let pm = self.0.upgrade().ok_or(RpmError::Failed)?;
            if !pm.live() {
                return Err(RpmError::Failed);
            }
            rpm(pm.ops.power_event(1))
        })
    }
}
impl DriverPm {
    /// Synchronous device-control access. Our callbacks finish in one poll;
    /// an in-flight transition returns EBUSY instead of nesting the executor.
    /// Take the usage reference before resuming and release it on every exit.
    pub fn access<T>(&self, f: impl FnOnce() -> Result<T, i32>) -> Result<T, i32> {
        use core::task::{Context, Poll, Waker};
        if self.system.load(Ordering::Acquire) || !self.live() {
            return Err(16);
        }
        self.runtime.get_noresume();
        let result = (|| {
            let mut resume = self.runtime.rpm_resume(crate::runtime_pm::RpmFlags::NOWAIT);
            match resume
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
            {
                Poll::Ready(Ok(_)) => {}
                Poll::Ready(Err(RpmError::Busy | RpmError::Again | RpmError::InProgress)) => {
                    return Err(16)
                }
                Poll::Ready(Err(_)) => return Err(5),
                Poll::Pending => return Err(16),
            }
            if self.system.load(Ordering::Acquire) || !self.live() {
                return Err(16);
            }
            f()
        })();
        self.runtime.mark_last_busy();
        let _ = self.runtime.put_autosuspend();
        result
    }
    fn live(&self) -> bool {
        !self.retired.load(Ordering::Acquire) && self.ops.live()
    }
    /// One look at whether the device is idle, or signaled a PME while it was
    /// suspended. Not during system sleep, see `polling`.
    fn poll_idle(&self) {
        self.polling.store(true, Ordering::SeqCst);
        if !self.system.load(Ordering::SeqCst) {
            if self.runtime.suspended() {
                if self.ops.power_event(2) != 0 {
                    let _ = self.runtime.request_resume();
                }
            } else if self.ops.power_event(0) == 0 {
                let _ = self.runtime.request_idle();
            } else {
                self.runtime.mark_last_busy();
            }
        }
        self.polling.store(false, Ordering::SeqCst);
    }
    fn release_wake(&self) -> Result<(), DevicePmError> {
        let wake = self.wake.lock().take();
        if let Some(mut wake) = wake {
            if wake.disarm().is_err() {
                *self.wake.lock() = Some(wake);
                return Err(DevicePmError::DriverError);
            }
        }
        Ok(())
    }
    /// Configure Linux WAKE_* flags through either built-in or module owner.
    /// The runtime reference powers the endpoint before touching its registers.
    pub async fn set_wol(&self, flags: u8) -> Result<(), RpmError> {
        if flags & !0x2f != 0 || self.system.load(Ordering::Acquire) || !self.live() {
            return Err(RpmError::Busy);
        }
        self.runtime.resume_and_get().await?;
        let result = if self.system.load(Ordering::Acquire) {
            Err(RpmError::Busy)
        } else {
            rpm(self.ops.power_event(0x200 | u32::from(flags)))
        };
        let _ = self.runtime.put_autosuspend();
        result
    }
    /// Stop all future entry before removing a module context. Existing
    /// upcalls are still pinned by the module lifecycle gate.
    pub fn retire(&self) {
        self.retired.store(true, Ordering::Release);
        crate::system_pm::unregister_async_system_pm(self.name.as_str());
        let wake = self.wake.lock().take();
        if let Some(mut wake) = wake {
            if wake.disarm().is_err() {
                wake.quarantine();
            }
        }
    }
    async fn prepare(&self, target: SleepState) -> Result<(), DevicePmError> {
        if self.system.swap(true, Ordering::SeqCst) {
            return Err(DevicePmError::DriverError);
        }
        let mut preparing = Preparing(&self.system, true);
        while self.polling.load(Ordering::SeqCst) {
            narf_time::sleep_ms(1).await;
        }
        self.runtime.disable().await;
        let result = (|| {
            if !self.live() {
                return Err(DevicePmError::DriverError);
            }
            if self.runtime.status() == RpmStatus::Suspended && self.ops.power_event(1) != 0 {
                return Err(DevicePmError::DriverError);
            }
            self.runtime
                .set_active()
                .map_err(|_| DevicePmError::DriverError)?;
            // Never overwrite an earlier partial wake owner after a failed
            // disarm. Retry terminal cleanup in D0 before acquiring a route.
            self.release_wake()?;
            let wol = self.ops.power_event(3);
            if wol < 0 || wol & !0x2f != 0 {
                return Err(DevicePmError::DriverError);
            }
            if wol != 0 {
                let mut wake = PciWake::discover(&self.cap, self.device)
                    .map_err(|_| DevicePmError::DriverError)?;
                let result = wake.arm(target, narf_bus::pci::pme::WakeState::D3Hot);
                // Preserve even partially acquired ownership until disarm succeeds.
                *self.wake.lock() = Some(wake);
                result.map_err(|_| DevicePmError::DriverError)?;
            }
            if self
                .ops
                .power_event(0x100 | wol as u32 | if wol != 0 { 0x10000 } else { 0 })
                != 0
            {
                return Err(DevicePmError::DriverError);
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = self.release_wake();
            self.runtime.enable();
        } else {
            preparing.1 = false;
        }
        result
    }
}
impl AsyncSystemPm for DriverPm {
    fn prepare_suspend(&self) -> SystemPmFuture<'_> {
        Box::pin(self.prepare(SleepState::S0Idle))
    }
    fn prepare_suspend_target(&self, target: SleepState) -> SystemPmFuture<'_> {
        Box::pin(self.prepare(target))
    }
    fn resume_from_suspend(&self) -> SystemPmFuture<'_> {
        Box::pin(async {
            if !self.system.load(Ordering::Acquire) {
                return Ok(());
            }
            let resumed = self.live() && self.ops.power_event(1) == 0;
            let wake = self.release_wake();
            if resumed {
                let _ = self.runtime.set_active();
            } else {
                let _ = self.runtime.set_suspended();
            }
            self.runtime.mark_last_busy();
            self.runtime.enable();
            self.system.store(false, Ordering::Release);
            if resumed {
                wake
            } else {
                Err(DevicePmError::DriverError)
            }
        })
    }
}
static DEVICES: SharedRegistryLock<TcbVec<TcbArc<DriverPm>>> = SharedRegistryLock::new(TcbVec::new());
pub fn unregister(pm: &TcbArc<DriverPm>) {
    pm.retire();
    DEVICES.lock().retain(|entry| !TcbArc::ptr_eq(entry, pm));
}
pub fn lookup(name: &str) -> Option<TcbArc<DriverPm>> {
    DEVICES
        .lock()
        .iter()
        .find(|p| p.name.as_str() == name)
        .cloned()
}
pub fn register(
    name: &str,
    cap: Cap<BusDeviceCap, Write>,
    device: BusDevice,
    ops: TcbArc<dyn DriverPowerOps>,
) -> TcbArc<DriverPm> {
    narf_memory::debug_assert_shared(&*ops);
    let pm = {
        // The transitions, sysfs and the idle poll reach it, each in its own
        // protection domain.
        let _shared = narf_lib::shared_alloc::SharedAllocScope::enter();
        create(name, cap, device, ops, TcbArc::new(SchedulerEnv))
    };
    DEVICES.lock().push(pm.clone());
    crate::runtime_pm_sysfs::register(device.addr, &pm.runtime);
    crate::system_pm::register_async_system_pm(name, pm.clone());
    let weak = TcbArc::downgrade(&pm);
    narf_scheduler::spawn(async move {
        if let Some(pm) = weak.upgrade() {
            pm.runtime.set_autosuspend_delay(10_000).await;
            pm.runtime.use_autosuspend(true).await;
        }
        loop {
            let Some(pm) = weak.upgrade() else {
                return;
            };
            if !pm.live() {
                return;
            }
            pm.poll_idle();
            drop(pm);
            narf_time::SleepUntil::new(narf_time::Deadline::after_ms(100).as_instant()).await;
        }
    });
    pm
}

fn create(
    name: &str,
    cap: Cap<BusDeviceCap, Write>,
    device: BusDevice,
    ops: TcbArc<dyn DriverPowerOps>,
    env: TcbArc<dyn crate::runtime_pm::RpmEnv>,
) -> TcbArc<DriverPm> {
    let parent = narf_bus::pci::upstream_bridge(&device)
        .and_then(|b| crate::runtime_pm_pci::bridge_node(&b, &env));
    let pm = TcbArc::new_cyclic(|weak| DriverPm {
        name: TcbString::copy_from_str(name),
        cap,
        device,
        ops,
        runtime: RuntimePmDevice::new(name, Some(TcbArc::new(Runtime(weak.clone()))), parent, env),
        system: AtomicBool::new(false),
        polling: AtomicBool::new(false),
        retired: AtomicBool::new(false),
        wake: IrqSafeSpinLock::new(None),
    });
    let _ = pm.runtime.set_active();
    pm.runtime.enable();
    pm
}
#[path = "driver_pm_tests.rs"]
mod tests;
