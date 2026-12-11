// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `rtc_hctosys`: set the system clock from rtc0 when its driver binds,
//! and remember whether that worked, for `/sys/class/rtc/rtc0/hctosys`.
//!
//! Port of Linux drivers/rtc/class.c `rtc_hctosys` and `rtc_hctosys_ret`
//! as built with `CONFIG_RTC_HCTOSYS_DEVICE="rtc0"`, and the test in
//! drivers/rtc/sysfs.c `hctosys_show`. The driver behind rtc0 (rtc-cmos on
//! x86_64, rtc-pl031 on aarch64) calls [`rtc_hctosys`] with its own
//! reading of the clock once it has registered, where Linux's
//! `__devm_rtc_register_device` does.
//!
//! The x86_64 boot path also sets the wall clock from CMOS, earlier and
//! without a driver; that is Linux's `read_persistent_clock64` in
//! `timekeeping_init`, and in Linux too it does not set `hctosys`.
//!
//! The class core's `rtc_suspend` / `rtc_resume`, which add a sleep's length to
//! the system clock, have no counterpart because nothing would use them
//! (`timekeeping_rtc_skipsuspend`): x86_64 has a persistent clock, which
//! `narf_power::sleep_clock` reads, and the aarch64 counter runs on in the one
//! sleep state there is.

use core::fmt::Write as _;
use core::sync::atomic::{AtomicI32, Ordering};

/// `CONFIG_RTC_HCTOSYS_DEVICE`.
pub const HCTOSYS_DEVICE: &str = "rtc0";

const ENODEV: i32 = 19;
const EINVAL: i32 = 22;
const NSEC_PER_SEC: i64 = 1_000_000_000;
/// `TIME_SETTOD_SEC_MAX`: `KTIME_SEC_MAX` less `TIME_UPTIME_SEC_MAX`
/// (30 years).
const TIME_SETTOD_SEC_MAX: i64 = i64::MAX / NSEC_PER_SEC - 30 * 365 * 86_400;

/// `rtc_hctosys_ret`: 0 once rtc0's time set the system clock, else the
/// negative errno of the attempt (`-ENODEV` before any).
static RTC_HCTOSYS_RET: AtomicI32 = AtomicI32::new(-ENODEV);

/// `rtc_hctosys` for rtc0. `read` is the driver's reading of its clock in
/// seconds since the epoch, or a positive errno. A valid time sets the
/// system clock to the middle of that second (`tv_nsec = NSEC_PER_SEC >>
/// 1`, the RTC having truncated it). `dev` is the parent device's
/// `<driver> <name>`, the log prefix `dev_info(rtc->dev.parent, ..)`
/// gives. Returns the recorded result.
pub fn rtc_hctosys(dev: &str, read: Result<i64, i32>) -> i32 {
    let ret = match valid_time(read) {
        Err(e) => {
            let _ = writeln!(
                narf_console::Writer,
                "{dev}: hctosys: unable to read the hardware clock"
            );
            -e
        }
        Ok(secs) => {
            let err = do_settimeofday(secs, NSEC_PER_SEC >> 1);
            let mut date = [0u8; 19];
            let _ = writeln!(
                narf_console::Writer,
                "{dev}: setting system clock to {} UTC ({secs})",
                format_ptr(secs, &mut date)
            );
            err
        }
    };
    RTC_HCTOSYS_RET.store(ret, Ordering::Release);
    ret
}

/// `hctosys_show` for the RTC class device `name`: `1` when it is
/// [`HCTOSYS_DEVICE`] and its time set the system clock, `0` otherwise.
pub fn hctosys_show(name: &str) -> &'static str {
    show(RTC_HCTOSYS_RET.load(Ordering::Acquire), name)
}

fn show(ret: i32, name: &str) -> &'static str {
    if ret == 0 && name == HCTOSYS_DEVICE {
        "1\n"
    } else {
        "0\n"
    }
}

/// `rtc_read_time`'s `rtc_valid_tm`: nothing before 1970 is a time.
fn valid_time(read: Result<i64, i32>) -> Result<i64, i32> {
    match read {
        Ok(secs) if secs < 0 => Err(EINVAL),
        other => other,
    }
}

/// `do_settimeofday64`: `-EINVAL` past `TIME_SETTOD_SEC_MAX`, else the
/// wall clock (CLOCK_MONOTONIC plus the offset) reads `secs.nsec` now.
fn do_settimeofday(secs: i64, nsec: i64) -> i32 {
    if !(0..TIME_SETTOD_SEC_MAX).contains(&secs) || !(0..NSEC_PER_SEC).contains(&nsec) {
        return -EINVAL;
    }
    let target = i128::from(secs) * i128::from(NSEC_PER_SEC) + i128::from(nsec);
    let mono = i128::from(crate::monotonic_ns());
    // In range: `target` is below `i64::MAX` and `mono` is not negative.
    crate::wall::set_wall_offset_uncapped((target - mono) as i64);
    0
}

/// `%ptR`: `YYYY-MM-DDTHH:MM:SS` for `secs` (not negative) in UTC.
fn format_ptr(secs: i64, buf: &mut [u8; 19]) -> &str {
    let (days, sod) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Civil date from a day count (days since 0000-03-01 in 400-year eras).
    let z = days + 719_468;
    let (era, doe) = (z.div_euclid(146_097), z.rem_euclid(146_097));
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = (yoe + era * 400 + i64::from(month <= 2)).clamp(0, 9_999);
    let fields = [
        (0, 4, year),
        (5, 2, month),
        (8, 2, day),
        (11, 2, sod / 3_600),
        (14, 2, sod / 60 % 60),
        (17, 2, sod % 60),
    ];
    *buf = *b"0000-00-00T00:00:00";
    for (at, width, mut v) in fields {
        for i in (at..at + width).rev() {
            buf[i] = b'0' + (v % 10) as u8;
            v /= 10;
        }
    }
    core::str::from_utf8(buf).unwrap_or("")
}

#[path = "hctosys_tests.rs"]
mod tests;
