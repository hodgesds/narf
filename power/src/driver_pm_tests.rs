// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use alloc::vec::Vec;
use core::sync::atomic::AtomicU32;
use narf_bus::{BusAddr, BusKind, DeviceId};
use narf_kernel_test::{kernel_test_in, kt_assert_eq, TestResult};
struct Hardware {
    idle: AtomicBool,
    asleep: AtomicBool,
    fail: AtomicBool,
    events: IrqSafeSpinLock<Vec<u32>>,
    wol: AtomicU32,
}
impl DriverPowerOps for Hardware {
    fn power_event(&self, event: u32) -> i32 {
        self.events.lock().push(event);
        match event {
            0 => {
                if self.idle.load(Ordering::Relaxed) {
                    0
                } else {
                    -16
                }
            }
            1 => {
                self.asleep.store(false, Ordering::Relaxed);
                0
            }
            2 => 0,
            3 => self.wol.load(Ordering::Relaxed) as i32,
            e if e & !0x3f == 0x200 => {
                self.wol.store(e & 0x3f, Ordering::Relaxed);
                0
            }
            _ if event & 0x100 != 0 => {
                if self.fail.load(Ordering::Relaxed) {
                    return -5;
                }
                self.asleep.store(true, Ordering::Relaxed);
                0
            }
            _ => -22,
        }
    }
}
fn driver_pm_runtime_system_and_retirement() -> TestResult {
    use crate::runtime_pm::{ManualEnv, RpmOk};
    let env = ManualEnv::new();
    let hw = narf_lib::tcb_arena::TcbArc::new(Hardware {
        idle: AtomicBool::new(false),
        asleep: AtomicBool::new(false),
        fail: AtomicBool::new(false),
        events: IrqSafeSpinLock::new(Vec::new()),
        wol: AtomicU32::new(0),
    });
    // No MMIO is exercised by this driver-callback fixture. PCI restore has
    // separate native ECAM tests; wake-route admission is tested in pci_wake.
    let phys = narf_memory::PhysAddr::new(0);
    let device = BusDevice {
        addr: BusAddr::Mmio(phys),
        id: DeviceId {
            vendor: 0,
            device: 0,
            class: 0,
            subsystem_vendor: 0,
            subsystem_id: 0,
        },
        kind: BusKind::VirtioMmio {
            base: phys,
            len: 4096,
            device_id: 1,
        },
    };
    let pm = create(
        "pm-nic-fixture",
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)"),
        device,
        hw.clone(),
        env.clone(),
    );
    narf_scheduler::block_on_spin(async {
        pm.runtime.set_autosuspend_delay(10_000).await;
        pm.runtime.use_autosuspend(true).await;
        kt_assert_eq!(pm.runtime.idle().await, Err(RpmError::Busy));
        hw.idle.store(true, Ordering::Relaxed);
        pm.runtime.mark_last_busy();
        let _ = pm.runtime.idle().await;
        env.advance_ms(9999);
        env.run_pending().await;
        kt_assert_eq!(hw.asleep.load(Ordering::Relaxed), false);
        env.advance_ms(1);
        env.run_pending().await;
        kt_assert_eq!(pm.runtime.status(), RpmStatus::Suspended);
        kt_assert_eq!(hw.asleep.load(Ordering::Relaxed), true);
        kt_assert_eq!(pm.access(|| Ok(7)), Ok(7));
        kt_assert_eq!(hw.asleep.load(Ordering::Relaxed), false);
        kt_assert_eq!(pm.runtime.state().usage_count, 0);
        kt_assert_eq!(pm.access::<()>(|| Err(22)), Err(22));
        kt_assert_eq!(pm.runtime.state().usage_count, 0);
        // Re-enter D3 so system prepare still covers runtime-to-system handoff.
        kt_assert_eq!(pm.runtime.suspend().await, Ok(RpmOk::Done));
        // System sleep starting from runtime D3 must first resume, then use
        // configured system WoL instead of temporary WAKE_PHY.
        kt_assert_eq!(pm.prepare(SleepState::S3).await, Ok(()));
        kt_assert_eq!(pm.runtime.state().disable_depth, 1);
        kt_assert_eq!(hw.events.lock().last().copied(), Some(0x100));
        kt_assert_eq!(pm.resume_from_suspend().await, Ok(()));
        kt_assert_eq!(pm.runtime.state().disable_depth, 0);
        kt_assert_eq!(pm.runtime.status(), RpmStatus::Active);
        kt_assert_eq!(hw.asleep.load(Ordering::Relaxed), false);
        // A failed prepare must release the runtime disable reference so
        // later sleep/resume remains usable.
        hw.fail.store(true, Ordering::Relaxed);
        kt_assert_eq!(
            pm.prepare(SleepState::S0Idle).await,
            Err(DevicePmError::DriverError)
        );
        kt_assert_eq!(pm.runtime.state().disable_depth, 0);
        kt_assert_eq!(pm.system.load(Ordering::Relaxed), false);
        hw.fail.store(false, Ordering::Relaxed);
        kt_assert_eq!(pm.prepare(SleepState::S4).await, Ok(()));
        kt_assert_eq!(pm.resume_from_suspend().await, Ok(()));
        // The idle poll runs on another CPU: prepare waits for the look that
        // is under way, and a look that starts later leaves the device alone.
        pm.polling.store(true, Ordering::SeqCst);
        let count = hw.events.lock().len();
        {
            let mut prepare = Box::pin(pm.prepare(SleepState::S3));
            let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
            let mut result = core::future::Future::poll(prepare.as_mut(), &mut cx);
            kt_assert_eq!(result.is_pending(), true);
            kt_assert_eq!(hw.events.lock().len(), count);
            pm.polling.store(false, Ordering::SeqCst);
            let deadline = narf_time::Deadline::after_ms(1_000);
            while result.is_pending() && !deadline.expired() {
                core::hint::spin_loop();
                result = core::future::Future::poll(prepare.as_mut(), &mut cx);
            }
            kt_assert_eq!(result, core::task::Poll::Ready(Ok(())));
        }
        let count = hw.events.lock().len();
        pm.poll_idle();
        kt_assert_eq!(hw.events.lock().len(), count);
        kt_assert_eq!(pm.resume_from_suspend().await, Ok(()));
        hw.idle.store(false, Ordering::Relaxed);
        pm.poll_idle();
        kt_assert_eq!(hw.events.lock().last().copied(), Some(0));
        kt_assert_eq!(pm.set_wol(0x20).await, Ok(()));
        kt_assert_eq!(hw.wol.load(Ordering::Relaxed), 0x20);
        // Retirement stops both PM entry paths without invoking module code.
        pm.retire();
        let count = hw.events.lock().len();
        kt_assert_eq!(pm.runtime.suspend().await, Err(RpmError::Busy));
        kt_assert_eq!(hw.events.lock().len(), count);
        kt_assert_eq!(pm.runtime.resume().await, Ok(RpmOk::Already));
        TestResult::Pass
    })
}
kernel_test_in!("power/driver-pm", driver_pm_runtime_system_and_retirement);
