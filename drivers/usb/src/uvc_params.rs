// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/sys/module/uvcvideo/parameters/` of the built-in camera driver
//! (`drivers/media/usb/uvc/uvc_driver.c` of Linux v7.4), all `0644`:
//!
//! - `clock`: which clock of the host stamps a frame, `CLOCK_MONOTONIC` or
//!   `CLOCK_REALTIME`;
//! - `hwtimestamps`: a frame has the time that the camera's own clock says;
//! - `nodrop`: a damaged frame is delivered, and says so.
//!
//! The loadable driver declares the same ones.

use alloc::format;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_drivers_video::uvc::decode::{parse_clock, HW_TIMESTAMPS, NO_DROP, REAL_TIME};
use narf_filesystem::sysfs::{add_builtin_param_rw, param_set_bool, param_set_ulong};
use narf_filesystem::FsError;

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
}
