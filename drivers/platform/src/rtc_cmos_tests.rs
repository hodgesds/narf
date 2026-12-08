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
