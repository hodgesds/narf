// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The `alarmtimer` platform device — Linux `kernel/time/alarmtimer.c`'s
//! suspend half.
//!
//! An RTC that can wake the machine brings the device with it
//! (`alarmtimer_rtc_add_device`). When the system suspends, the device has the
//! RTC wake it for the first alarm timer ([`narf_time::alarmtimer`]), and
//! refuses the suspend if that is less than 2 s away. The refusal is a wakeup
//! event of the device's own source, so that whoever asked for the suspend
//! keeps off it long enough for the alarm to be handled.

use narf_lib::tcb_arena::TcbArc;

use narf_bus::wakeup::{self, WakeupDevice};
use narf_filesystem::rtc_class;

use crate::device_pm::{self, DevicePmError, DevicePmOps, DeviceSuspendError};

/// `dev_name`: `platform_device_register_data(…, "alarmtimer",
/// PLATFORM_DEVID_AUTO, …)`'s first.
pub const DEVICE: &str = "alarmtimer.0.auto";

const NSEC_PER_SEC: i64 = 1_000_000_000;
const MSEC_PER_SEC: u32 = 1_000;

/// `alarmtimer_driver`.
#[derive(Debug)]
struct AlarmTimer;

impl DevicePmOps for AlarmTimer {
    /// `alarmtimer_suspend`.
    fn suspend(&self) -> Result<(), DevicePmError> {
        let soonest = narf_time::alarmtimer::take_soonest();
        if !rtc_class::alarmtimer_rtcdev() {
            return Ok(());
        }
        let Some(min) = soonest else {
            return Ok(());
        };
        let device = WakeupDevice::Platform(DEVICE);
        if min < 2 * NSEC_PER_SEC {
            wakeup::pm_wakeup_event(device, 2 * MSEC_PER_SEC);
            return Err(DeviceSuspendError::Busy);
        }
        rtc_class::alarmtimer_start(min as u64).map_err(|_| {
            wakeup::pm_wakeup_event(device, MSEC_PER_SEC);
            DeviceSuspendError::DriverError
        })
    }

    /// `alarmtimer_resume`.
    fn resume(&self) -> Result<(), DevicePmError> {
        rtc_class::alarmtimer_cancel();
        Ok(())
    }

    // `alarmtimer_pm_ops` has the two above and no more: a hibernated machine
    // does not wake for an alarm.
    fn freeze(&self) -> Result<(), DevicePmError> {
        Ok(())
    }
    fn thaw(&self) -> Result<(), DevicePmError> {
        Ok(())
    }
    fn poweroff(&self) -> Result<(), DevicePmError> {
        Ok(())
    }
    fn restore(&self) -> Result<(), DevicePmError> {
        Ok(())
    }
}

/// `alarmtimer_rtc_add_device`, for an RTC driver that has just registered:
/// create the device if the RTC can wake the machine and there is none yet.
pub fn rtc_add_device() -> bool {
    if !rtc_class::alarmtimer_rtcdev() || wakeup::platform_device_init_wakeup(DEVICE).is_err() {
        return false;
    }
    device_pm::register_device_pm_ops(DEVICE, TcbArc::new(AlarmTimer));
    narf_filesystem::sysfs::add_alarmtimer_device(DEVICE);
    true
}

#[cfg(feature = "kernel-test")]
#[path = "alarmtimer_tests.rs"]
mod tests;
