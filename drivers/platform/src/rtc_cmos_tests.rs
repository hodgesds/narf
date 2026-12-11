// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The CMOS alarm: `cmos_validate_alarm`'s reach for each FADT layout,
//! the register image, and QEMU's MC146818 programmed and expiring.

use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;

/// 2027-01-31 08:00:00 UTC: next month is shorter, so the day clamps.
const JAN31: i64 = 1_801_382_400;

fn smoke_rtc_cmos_validate_alarm_reach() -> TestResult {
    // Hour/minute/second only: up to one day.
    if validate_alarm(0, 0, JAN31, JAN31 + 86_399).is_err()
        || validate_alarm(0, 0, JAN31, JAN31 + 86_400) != Err(EINVAL)
    {
        return TestResult::Fail("one-day reach without the day alarm");
    }
    // Day alarm: up to (not including) the same day next month, clamped
    // to 2027-02-28 08:00:00.
    let feb28 = JAN31 + 28 * 86_400;
    if validate_alarm(0x0d, 0, JAN31, feb28 - 1).is_err()
        || validate_alarm(0x0d, 0, JAN31, feb28) != Err(EINVAL)
    {
        return TestResult::Fail("one-month reach with the day alarm");
    }
    // Day + month alarm: up to the same day next year.
    let next_year = JAN31 + 365 * 86_400;
    if validate_alarm(0x0d, 0x0e, JAN31, next_year - 1).is_err()
        || validate_alarm(0x0d, 0x0e, JAN31, next_year) != Err(EINVAL)
    {
        return TestResult::Fail("one-year reach with the month alarm");
    }
    // December rolls into January of the next year.
    let dec15 = 1_797_292_800; // 2026-12-15 00:00:00
    let jan15 = dec15 + 31 * 86_400;
    if validate_alarm(0x0d, 0, dec15, jan15 - 1).is_err()
        || validate_alarm(0x0d, 0, dec15, jan15) != Err(EINVAL)
    {
        return TestResult::Fail("December day alarm does not reach mid-January");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/rtc_cmos",
    smoke_rtc_cmos_validate_alarm_reach
);

fn smoke_rtc_cmos_alarm_image_and_fadt() -> TestResult {
    let regs = alarm_regs(JAN31 + 3600 + 2 * 60 + 3);
    let want = cmos::AlarmRegs {
        second: Some(3),
        minute: Some(2),
        hour: Some(9),
        mday: Some(31),
        month: Some(1),
    };
    if regs != want {
        return TestResult::Fail("alarm registers for 2027-01-31 09:02:03");
    }
    if CmosRtc::from_fadt(0, 0x0e, 0x32).mon_alrm != 0
        || CmosRtc::from_fadt(0x0d, 0x0e, 0x32)
            != (CmosRtc {
                day_alrm: 0x0d,
                mon_alrm: 0x0e,
                century: 0x32,
                acpi_alarm: true,
            })
    {
        return TestResult::Fail("FADT alarm indexes (bogus month alarm kept)");
    }
    let rtc = CmosRtc::default();
    if rtc.driver_name() != "rtc_cmos" || rtc.default_irq_freq() != 1024 {
        return TestResult::Fail("rtc-cmos identity");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/rtc_cmos",
    smoke_rtc_cmos_alarm_image_and_fadt
);

/// QEMU's MC146818: the alarm written reads back, and its flag rises in
/// Status C when the time comes (AIE stays off, so no interrupt).
fn smoke_rtc_cmos_qemu_alarm_expires() -> TestResult {
    let Some(fadt) = narf_acpi::fadt_pm() else {
        return TestResult::Skip("no FADT");
    };
    if fadt.no_cmos_rtc {
        return TestResult::Skip("FADT: no CMOS RTC");
    }
    let rtc = CmosRtc {
        acpi_alarm: false,
        ..CmosRtc::from_fadt(fadt.day_alarm, fadt.month_alarm, fadt.century)
    };
    let Ok(cmos_now) = rtc.read_time() else {
        return TestResult::Skip("CMOS RTC does not answer");
    };
    // Two seconds out, so the update ending now cannot match it.
    let target = cmos_now + 2;
    {
        let _g = CMOS_LOCK.lock();
        // SAFETY: CMOS_LOCK serialises the index/data ports.
        unsafe { cmos::ack_irq_flags() };
    }
    if rtc.set_alarm(target, cmos_now, false).is_err() {
        return TestResult::Fail("set_alarm two seconds out");
    }
    let back = {
        let _g = CMOS_LOCK.lock();
        // SAFETY: as above.
        unsafe { cmos::read_alarm(rtc.day_alrm, rtc.mon_alrm) }
    };
    let want = alarm_regs(target);
    let day_ok = rtc.day_alrm == 0 || back.mday == want.mday;
    let mon_ok = rtc.day_alrm == 0 || rtc.mon_alrm == 0 || back.month == want.month;
    if (back.hour, back.minute, back.second) != (want.hour, want.minute, want.second)
        || !day_ok
        || !mon_ok
    {
        return TestResult::Fail("alarm registers did not read back");
    }
    // Poll Status C for AF for up to four seconds. A test-only wait: the
    // driver itself never polls.
    let deadline = narf_time::monotonic_ns() + 4_000_000_000;
    let mut fired = false;
    while narf_time::monotonic_ns() < deadline {
        let flags = {
            let _g = CMOS_LOCK.lock();
            // SAFETY: as above.
            unsafe { cmos::ack_irq_flags() }
        };
        if flags & RTC_AIE != 0 {
            fired = true;
            break;
        }
        core::hint::spin_loop();
    }
    let _ = rtc.alarm_irq_enable(false);
    if !fired {
        return TestResult::Fail("RTC_AF never set at the alarm time");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/rtc_cmos",
    smoke_rtc_cmos_qemu_alarm_expires
);

/// Boot registered the CMOS alarm with the class core (x86 with an FADT).
fn smoke_rtc_cmos_registered_with_class() -> TestResult {
    match narf_acpi::fadt_pm() {
        Some(f) if !f.no_cmos_rtc => {}
        _ => return TestResult::Skip("no CMOS RTC per the FADT"),
    }
    if !rtc_class::has_alarm() {
        return TestResult::Skip("rtc-cmos initcall has not run");
    }
    if rtc_class::name_show() != "rtc_cmos rtc_cmos\n" {
        return TestResult::Fail("rtc0 name is not \"rtc_cmos rtc_cmos\"");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/rtc_cmos",
    smoke_rtc_cmos_registered_with_class
);

/// `cmos_suspend` and `cmos_resume` on QEMU's MC146818: a suspended system keeps
/// the alarm interrupt, unless the device may not wake it, and gets back the
/// alarm it had if the firmware changed it.
fn smoke_rtc_cmos_suspend_resume() -> TestResult {
    let Some(fadt) = narf_acpi::fadt_pm() else {
        return TestResult::Skip("no FADT");
    };
    let device = WakeupDevice::Platform(DEVICE);
    if fadt.no_cmos_rtc || !wakeup::device_may_wakeup(device) {
        return TestResult::Skip("no CMOS RTC that may wake the system");
    }
    let rtc = CmosRtc {
        acpi_alarm: false,
        ..CmosRtc::from_fadt(fadt.day_alarm, fadt.month_alarm, fadt.century)
    };
    let Ok(now) = rtc.read_time() else {
        return TestResult::Skip("CMOS RTC does not answer");
    };
    let alarm = || {
        let _g = CMOS_LOCK.lock();
        // SAFETY: CMOS_LOCK serialises the index/data ports.
        unsafe { cmos::read_alarm(rtc.day_alrm, rtc.mon_alrm) }
    };
    let enabled = || {
        let _g = CMOS_LOCK.lock();
        // SAFETY: as above.
        unsafe { cmos::irq_enables() & RTC_AIE != 0 }
    };
    let r = (|| {
        rtc.set_alarm(now + 3600, now, true)
            .map_err(|_| "set_alarm an hour out")?;
        let set = alarm();
        if rtc.suspend().is_err() || !enabled() {
            return Err("suspend turned off the alarm that wakes the system");
        }
        {
            let _g = CMOS_LOCK.lock();
            // The firmware sets an alarm of its own.
            // SAFETY: as above.
            let _ = unsafe {
                cmos::write_alarm(&alarm_regs(now + 60), rtc.day_alrm, rtc.mon_alrm, false)
            };
        }
        if alarm() == set || rtc.resume().is_err() || alarm() != set || !enabled() {
            return Err("resume did not put the alarm back");
        }
        wakeup::wakeup_store(device, b"disabled").map_err(|_| "power/wakeup")?;
        if rtc.suspend().is_err() || enabled() {
            return Err("suspend left on the alarm of a device that may not wake");
        }
        if rtc.resume().is_err() || !enabled() || alarm() != set {
            return Err("resume did not turn the alarm back on");
        }
        Ok(())
    })();
    let _ = wakeup::wakeup_store(device, b"enabled");
    CMOS_LOCK.lock().suspend_ctrl = None;
    let _ = rtc.alarm_irq_enable(false);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("drivers/platform/rtc_cmos", smoke_rtc_cmos_suspend_resume);

/// The ACPI RTC event ends a suspend in progress from the interrupt handler
/// itself, unless the device may not wake the system.
fn smoke_rtc_cmos_event_ends_a_suspend() -> TestResult {
    use narf_bus::wakeup_count::{pm_wakeup_clear, pm_wakeup_pending};
    let device = WakeupDevice::Platform(DEVICE);
    if !BOUND.load(Ordering::Acquire) || !wakeup::device_may_wakeup(device) {
        return TestResult::Skip("no CMOS RTC that may wake the system");
    }
    if wakeup::events_check_enabled() {
        return TestResult::Skip("a suspend is being prepared");
    }
    let saved = wakeup::__test_swap_class_hook(None);
    pm_wakeup_clear();
    let before = pm_wakeup_pending();
    rtc_handler();
    let ended = pm_wakeup_pending() && s2idle::last_wake_source() == Some(WakeSource::RtcAlarm);
    pm_wakeup_clear();
    let off = wakeup::wakeup_store(device, b"disabled").is_ok();
    rtc_handler();
    let ignored = !pm_wakeup_pending();
    let _ = wakeup::wakeup_store(device, b"enabled");
    wakeup::__test_swap_class_hook(saved);
    if before || !ended {
        return TestResult::Fail("the alarm did not end the suspend");
    }
    if !off || !ignored {
        return TestResult::Fail("the alarm of a device that may not wake ended the suspend");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/rtc_cmos",
    smoke_rtc_cmos_event_ends_a_suspend
);

/// `cmos_set_time`'s range (`rtc_valid_range`): ERANGE past 2099 with a
/// FADT century byte, past 2069 without one (the two-digit year would
/// read back a century early), and before the epoch. The range check
/// runs before any port access, so this needs no hardware.
fn smoke_rtc_cmos_set_time_range() -> TestResult {
    // 2070-01-01 and 2100-01-01 UTC.
    const Y2070: i64 = 3_155_760_000;
    const Y2100: i64 = 4_102_444_800;
    let with_century = CmosRtc {
        century: 0x32,
        ..CmosRtc::default()
    };
    let without = CmosRtc::default();
    if RtcHardware::set_time(&without, Y2070) != Err(ERANGE)
        || RtcHardware::set_time(&with_century, Y2100) != Err(ERANGE)
        || RtcHardware::set_time(&with_century, -1) != Err(ERANGE)
    {
        return TestResult::Fail("out-of-range cmos set_time is not ERANGE");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/rtc_cmos", smoke_rtc_cmos_set_time_range);

/// QEMU's MC146818: `cmos_set_time` an hour ahead reads back an hour
/// ahead through `cmos_read_time`, then the original time is restored.
fn smoke_rtc_cmos_qemu_set_time_round_trip() -> TestResult {
    let Some(fadt) = narf_acpi::fadt_pm() else {
        return TestResult::Skip("no FADT");
    };
    if fadt.no_cmos_rtc {
        return TestResult::Skip("FADT: no CMOS RTC");
    }
    let rtc = CmosRtc {
        acpi_alarm: false,
        ..CmosRtc::from_fadt(fadt.day_alarm, fadt.month_alarm, fadt.century)
    };
    let Ok(cmos_now) = rtc.read_time() else {
        return TestResult::Skip("CMOS RTC does not answer");
    };
    let target = cmos_now + 3600;
    let set = RtcHardware::set_time(&rtc, target);
    let back = RtcHardware::read_time(&rtc);
    // Restore before judging, so a failure does not leave the RTC an
    // hour ahead for the smokes after this one.
    let _ = RtcHardware::set_time(&rtc, cmos_now);
    if set.is_err() {
        return TestResult::Fail("cmos set_time an hour ahead");
    }
    match back {
        Ok(t) if (target..=target + 2).contains(&t) => TestResult::Pass,
        _ => TestResult::Fail("cmos read_time after set_time is not the set time"),
    }
}
kernel_test_in!(
    "drivers/platform/rtc_cmos",
    smoke_rtc_cmos_qemu_set_time_round_trip
);
