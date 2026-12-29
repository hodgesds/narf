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
//!   on, unless it is `u32::MAX`;
//! - `timeout`: how many milliseconds a camera has to answer what it would stream
//!   (PROBE and COMMIT), 0 for no limit;
//! - `trace`: which steps the log is told of (`narf_drivers_video::trace`).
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
static TIMEOUT: AtomicU32 = AtomicU32::new(STREAMING_TIMEOUT_MS);
static TRACE: AtomicU32 = AtomicU32::new(0);

/// `UVC_CTRL_CONTROL_TIMEOUT` and `UVC_CTRL_STREAMING_TIMEOUT`
pub(crate) const CONTROL_TIMEOUT_MS: u32 = 5_000;
const STREAMING_TIMEOUT_MS: u32 = 5_000;

/// How many milliseconds a camera has to answer a class request for `unit`, 0 for no limit.
/// Unit 0 is a VideoStreaming interface, for whose controls the parameter `timeout` of
/// whichever driver there is holds (`uvc_timeout_param`).
pub(crate) fn request_timeout(unit: u16) -> u32 {
    if unit != 0 {
        return CONTROL_TIMEOUT_MS;
    }
    let chosen = parameter("timeout").and_then(|text| text.trim_end().parse().ok());
    chosen.unwrap_or(STREAMING_TIMEOUT_MS)
}

/// Whether the parameter `trace` of the built-in driver has `flag`. A capture asks for
/// every packet.
pub(crate) fn traces(flag: narf_drivers_video::trace::Flag) -> bool {
    TRACE.load(Ordering::Relaxed) & flag as u32 != 0
}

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

/// Publish the parameters, and the place for what the streams come to
/// (`uvc_debugfs_init`). The command line's values (`uvcvideo.clock=...`)
/// apply from then on.
pub(crate) fn register() {
    let _ = narf_drivers_video::stream_stats::directory();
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
    add_builtin_param_rw(
        "uvcvideo",
        "timeout",
        0o644,
        || format!("{}\n", TIMEOUT.load(Ordering::Relaxed)),
        |buf| {
            let timeout = u32::try_from(param_set_ulong(buf)?);
            TIMEOUT.store(timeout.map_err(|_| FsError::OutOfRange)?, Ordering::Relaxed);
            Ok(())
        },
    );
    add_builtin_param_rw(
        "uvcvideo",
        "trace",
        0o644,
        || format!("{}\n", TRACE.load(Ordering::Relaxed)),
        |buf| {
            let trace = u32::try_from(param_set_ulong(buf)?);
            TRACE.store(trace.map_err(|_| FsError::OutOfRange)?, Ordering::Relaxed);
            Ok(())
        },
    );
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use alloc::vec::Vec;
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

    /// `uvc_timeout_param`: how long PROBE and COMMIT may take is a parameter, and the
    /// requests for controls have five seconds.
    fn smoke_uvc_timeout_is_a_choice() -> TestResult {
        register();
        let Some(params) = narf_filesystem::sysfs::find_module_kobject("uvcvideo")
            .and_then(|kobject| kobject.get_child("parameters"))
        else {
            return TestResult::Fail("no /sys/module/uvcvideo/parameters");
        };
        let was = TIMEOUT.swap(STREAMING_TIMEOUT_MS, Ordering::Relaxed);
        let usual = (request_timeout(0), request_timeout(2));
        let mut chosen = Vec::new();
        for text in ["700\n", "0\n", "4294967296\n"] {
            let stored = params.attr_store("timeout", text.as_bytes()) == Some(Ok(()));
            chosen.push((stored, request_timeout(0), request_timeout(2)));
        }
        TIMEOUT.store(was, Ordering::Relaxed);
        if usual != (5_000, 5_000) {
            return TestResult::Fail("each request has five seconds by default");
        }
        if chosen != [(true, 700, 5_000), (true, 0, 5_000), (false, 0, 5_000)] {
            return TestResult::Fail("the parameter holds for the settings of a stream alone");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/uvc", smoke_uvc_timeout_is_a_choice);

    /// `uvc_dbg_param`: the log is told of the steps that the parameter names, and of
    /// none by default.
    fn smoke_uvc_trace_tells_what_is_chosen() -> TestResult {
        use crate::uvc_status::tell;
        register();
        let Some(params) = narf_filesystem::sysfs::find_module_kobject("uvcvideo")
            .and_then(|kobject| kobject.get_child("parameters"))
        else {
            return TestResult::Fail("no /sys/module/uvcvideo/parameters");
        };
        let was = TRACE.swap(0, Ordering::Relaxed);
        let default = params.attr_show("trace");
        // Interface numbers that no camera has say which of these the log has.
        tell(&[2, 0xE1, 0, 1]);
        let others = params.attr_store("trace", b"0x1ff\n");
        tell(&[2, 0xE2, 0, 1]);
        let status = params.attr_store("trace", b"512\n");
        tell(&[2, 0xE3, 0, 1]);
        tell(&[1, 0xE4, 0, 7, 1, 0]);
        TRACE.store(was, Ordering::Relaxed);
        let log = narf_console::klog::snapshot();
        let has = |line: &str| {
            let line = line.as_bytes();
            log.windows(line.len()).any(|part| part == line)
        };
        if default.as_deref() != Some("0\n") || (others, status) != (Some(Ok(())), Some(Ok(()))) {
            return TestResult::Fail("the parameter does not keep what is written to it");
        }
        if has("Button (intf 225)") || has("Button (intf 226)") {
            return TestResult::Fail("the log was told of a step that was not chosen");
        }
        if !has("uvcvideo: Button (intf 227) pressed len 4")
            || !has("uvcvideo: Control 228/7 info change len 6")
        {
            return TestResult::Fail("the log was not told of an event");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/uvc", smoke_uvc_trace_tells_what_is_chosen);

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
