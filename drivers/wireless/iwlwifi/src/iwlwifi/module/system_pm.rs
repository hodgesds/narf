// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! System sleep, module build (`SystemPm` in `device.rs` / `mvm_device.rs`
//! built in).
//!
//! Built in, each radio registers a `narf_power::system_pm::AsyncSystemPm`
//! object. A module registers one polled C callback per device instead
//! (`narf_register_device_pm`, `modules/src/module_pm.rs`): the first
//! SUSPEND or RESUME call starts the radio's work on the module executor
//! and returns `IN_PROGRESS`; the kernel calls again about every
//! millisecond (the device's poller and vector upcalls keep running) until
//! the work's result comes back.
//!
//! The work is the built-in non-WoWLAN path, as Linux runs it when no
//! WoWLAN configuration is set: mac80211's quiesce leaves the BSS (cfg80211
//! reports the locally generated disconnect), then `iwl_mld_mac80211_stop`
//! / `iwl_mvm_mac_stop` stops the transport; resume restarts the firmware
//! through the radio's recovery owner (`ieee80211_reconfig`) and the
//! station starts unassociated.
//!
//! SHUTDOWN does nothing: Linux's `iwl_pci_driver` has no `.shutdown`, and
//! neither has the built-in driver.
use super::kernel::narf_lib::sync::IrqSafeSpinLock;

mod ffi {
    unsafe extern "C" {
        pub fn narf_register_device_pm(dev: u64, callback: usize, cookie: u64) -> i32;
    }
}

/// `module_pm::event`.
const SUSPEND: u32 = 1;
const RESUME: u32 = 2;
const SHUTDOWN: u32 = 3;
/// `module_pm::IN_PROGRESS`.
const IN_PROGRESS: i32 = 1;
const EBUSY: i32 = -16;
const EINVAL: i32 = -22;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Idle,
    Running(u32),
    Done(u32, i32),
}

static PHASE: IrqSafeSpinLock<Phase> = IrqSafeSpinLock::new(Phase::Idle);

/// Register the device's PM callback (after the poller, before the radio
/// boots: a suspend that arrives before the radio exists finds nothing to
/// do, as Linux's op-mode-less transport does).
pub(super) fn register(dev: u64) -> bool {
    // SAFETY: `callback` is a valid extern "C" fn in this image; the kernel
    // makes the registration inert when the device context retires.
    unsafe { ffi::narf_register_device_pm(dev, callback as usize, 0) == 0 }
}

/// One polled phase (`ath11k::ko_policy::PolledPm`'s contract): start it
/// once, then report `IN_PROGRESS` until it finished.
fn poll(event: u32) -> i32 {
    {
        let mut phase = PHASE.lock();
        match *phase {
            Phase::Idle => *phase = Phase::Running(event),
            Phase::Running(running) if running == event => return IN_PROGRESS,
            Phase::Done(done, rc) if done == event => {
                *phase = Phase::Idle;
                return rc;
            }
            _ => return EBUSY,
        }
    }
    let spawned = super::EXEC.spawn(async move {
        let rc = if event == SUSPEND {
            suspend().await
        } else {
            resume().await
        };
        let mut phase = PHASE.lock();
        if *phase == Phase::Running(event) {
            *phase = Phase::Done(event, rc);
        }
    });
    if spawned.is_err() {
        *PHASE.lock() = Phase::Idle;
        return EBUSY;
    }
    let _ = super::EXEC.run();
    let mut phase = PHASE.lock();
    match *phase {
        Phase::Done(done, rc) if done == event => {
            *phase = Phase::Idle;
            rc
        }
        _ => IN_PROGRESS,
    }
}

extern "C" fn callback(_cookie: u64, event: u32, _target: u32) -> i32 {
    match event {
        SUSPEND | RESUME => poll(event),
        SHUTDOWN => 0,
        _ => EINVAL,
    }
}

/// The bound radio's suspend: 0 or a negative errno (`-EBUSY` retryable).
async fn suspend() -> i32 {
    if let Some(rc) = super::netdev::system_suspend().await {
        return rc;
    }
    super::mvm_netdev::system_suspend().await.unwrap_or(0)
}

async fn resume() -> i32 {
    if let Some(rc) = super::netdev::system_resume().await {
        return rc;
    }
    super::mvm_netdev::system_resume().await.unwrap_or(0)
}
