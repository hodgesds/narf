// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/sys/module/uvcvideo/parameters/` of the built-in camera driver
//! (`drivers/media/usb/uvc/uvc_driver.c` of Linux v7.4), all `0644`:
//!
//! - `clock`: which clock of the host stamps a frame, `CLOCK_MONOTONIC` or
//!   `CLOCK_REALTIME`;
//! - `hwtimestamps`: a frame has the time that the camera's own clock says;
//! - `nodrop`: a damaged frame is delivered, and says so;
//! - `allow_privacy_override`: applications may use the controls that could turn
//!   off what shows that the camera is on;
//! - `quirks`: what to take for known of every camera that is bound from then
//!   on, unless it is `u32::MAX`.
//!
//! The loadable driver declares the same ones.

use alloc::format;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use narf_drivers_video::uvc::decode::{parse_clock, HW_TIMESTAMPS, NO_DROP, REAL_TIME};
use narf_drivers_video::uvc::quirks::{Known, SHIFTED_FORMAT};
use narf_drivers_video::v4l2_ioctl::parameter;
use narf_filesystem::sysfs::{
    add_builtin_param_rw, param_bool_text, param_set_bool, param_set_ulong,
};
use narf_filesystem::FsError;

static ALLOW_PRIVACY_OVERRIDE: AtomicBool = AtomicBool::new(false);
static QUIRKS: AtomicU32 = AtomicU32::new(u32::MAX);

/// What is known of a camera, with the quirks that the parameter `quirks` of
/// whichever driver there is puts in place (`uvc_probe`).
pub(crate) fn with_forced_quirks(mut known: Known) -> Known {
    let forced = parameter("quirks").and_then(|text| text.trim_end().parse::<u32>().ok());
    if let Some(forced) = forced.filter(|forced| *forced != u32::MAX) {
        // This one is no quirk for Linux.
        known.quirks = (known.quirks & SHIFTED_FORMAT) | (forced & !SHIFTED_FORMAT);
    }
    known
}

fn flag_text(flag: &AtomicBool) -> alloc::string::String {
    format!("{}\n", u32::from(flag.load(Ordering::Relaxed)))
}

/// Publish the parameters. The command line's values (`uvcvideo.clock=...`)
/// apply from then on.
pub(crate) fn register() {
    add_builtin_param_rw(
        "uvcvideo",
        "clock",
        0o644,
        || match REAL_TIME.load(Ordering::Relaxed) {
            true => "CLOCK_REALTIME\n".into(),
            false => "CLOCK_MONOTONIC\n".into(),
        },
        |buf| {
            let name = core::str::from_utf8(buf).map_err(|_| FsError::InvalidData)?;
            let real = parse_clock(name.trim_end()).ok_or(FsError::InvalidData)?;
            REAL_TIME.store(real, Ordering::Relaxed);
            Ok(())
        },
    );
    add_builtin_param_rw(
        "uvcvideo",
        "hwtimestamps",
        0o644,
        || flag_text(&HW_TIMESTAMPS),
        |buf| {
            HW_TIMESTAMPS.store(param_set_ulong(buf)? != 0, Ordering::Relaxed);
            Ok(())
        },
    );
    add_builtin_param_rw(
        "uvcvideo",
        "nodrop",
        0o644,
        || flag_text(&NO_DROP),
        |buf| {
            NO_DROP.store(param_set_bool(buf)?, Ordering::Relaxed);
            Ok(())
        },
    );
    add_builtin_param_rw(
        "uvcvideo",
        "allow_privacy_override",
        0o644,
        || param_bool_text(ALLOW_PRIVACY_OVERRIDE.load(Ordering::Relaxed)),
        |buf| {
            ALLOW_PRIVACY_OVERRIDE.store(param_set_bool(buf)?, Ordering::Relaxed);
            Ok(())
        },
    );
    add_builtin_param_rw(
        "uvcvideo",
        "quirks",
        0o644,
        || format!("{}\n", QUIRKS.load(Ordering::Relaxed)),
        |buf| {
            let quirks = u32::try_from(param_set_ulong(buf)?);
            QUIRKS.store(quirks.map_err(|_| FsError::OutOfRange)?, Ordering::Relaxed);
            Ok(())
        },
    );
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// Each parameter can be read and written, and has Linux's default.
    fn smoke_uvc_params() -> TestResult {
        register();
        let Some(params) = narf_filesystem::sysfs::find_module_kobject("uvcvideo")
            .and_then(|kobject| kobject.get_child("parameters"))
        else {
            return TestResult::Fail("no /sys/module/uvcvideo/parameters");
        };
        let flags = [&REAL_TIME, &HW_TIMESTAMPS, &NO_DROP];
        let was = flags.map(|flag| flag.load(Ordering::Relaxed));
        let mut wrong = false;
        for (name, value, shown) in [
            ("clock", "realtime\n", "CLOCK_REALTIME\n"),
            ("clock", "CLOCK_MONOTONIC\n", "CLOCK_MONOTONIC\n"),
            ("hwtimestamps", "1\n", "1\n"),
            ("nodrop", "0\n", "0\n"),
        ] {
            wrong |= params.attr_store(name, value.as_bytes()) != Some(Ok(()))
                || params.attr_show(name).as_deref() != Some(shown);
        }
        wrong |= params.attr_store("clock", b"boottime\n") != Some(Err(FsError::InvalidData));
        for (flag, was) in flags.iter().zip(was) {
            flag.store(was, Ordering::Relaxed);
        }
        if wrong {
            return TestResult::Fail("a parameter does not keep what is written to it");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/uvc", smoke_uvc_params);

    /// The controls that show that a camera is on are for applications only with
    /// `allow_privacy_override`, and `quirks` takes the place of what is known.
    fn smoke_uvc_params_open_privacy_and_force_quirks() -> TestResult {
        use narf_drivers_video::v4l2_ioctl::is_refused;
        // UVC_GUID_LOGITECH_PERIPHERAL
        const LOGITECH: [u8; 16] = [
            0x21, 0x2d, 0xe5, 0xff, 0x30, 0x80, 0x2c, 0x4e, 0x82, 0xd9, 0xf5, 0x87, 0xd0, 0x05,
            0x40, 0xbd,
        ];
        register();
        let Some(params) = narf_filesystem::sysfs::find_module_kobject("uvcvideo")
            .and_then(|kobject| kobject.get_child("parameters"))
        else {
            return TestResult::Fail("no /sys/module/uvcvideo/parameters");
        };
        let (allowed, quirks) = (
            ALLOW_PRIVACY_OVERRIDE.swap(false, Ordering::Relaxed),
            QUIRKS.swap(u32::MAX, Ordering::Relaxed),
        );
        let known = Known {
            quirks: SHIFTED_FORMAT | 2,
            version: 0x0110,
        };
        let closed = is_refused(&LOGITECH, 9) && !is_refused(&LOGITECH, 8);
        let kept = with_forced_quirks(known) == known;
        let stored = params.attr_store("allow_privacy_override", b"Y\n") == Some(Ok(()))
            && params.attr_store("quirks", b"0x80\n") == Some(Ok(()))
            && params.attr_show("quirks").as_deref() == Some("128\n");
        let open = !is_refused(&LOGITECH, 9);
        let forced = with_forced_quirks(known);
        ALLOW_PRIVACY_OVERRIDE.store(allowed, Ordering::Relaxed);
        QUIRKS.store(quirks, Ordering::Relaxed);
        if !closed || !stored || !open {
            return TestResult::Fail("only the parameter opens the privacy controls");
        }
        if !kept || forced.quirks != SHIFTED_FORMAT | 0x80 || forced.version != 0x0110 {
            return TestResult::Fail("the parameter must take the place of the quirks alone");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/uvc",
        smoke_uvc_params_open_privacy_and_force_quirks
    );
}
