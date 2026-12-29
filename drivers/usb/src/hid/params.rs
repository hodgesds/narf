// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The parameters of the modules `hid` and `usbhid` (Linux
//! `drivers/hid/hid-core.c` and `drivers/hid/usbhid/hid-core.c`):
//!
//! - `hid.ignore_special_drivers`: devices get no corrected descriptor and
//!   none of the keys of their own driver;
//! - `usbhid.quirks=0xVID:0xPID:0xQUIRKS,...`: the `HID_QUIRK_*` flags of up
//!   to four devices, from the command line;
//! - `usbhid.mousepoll`, `usbhid.jspoll`, `usbhid.kbpoll`: how often mice,
//!   joysticks and keyboards are asked, for devices found from then on.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use narf_filesystem::sysfs::{
    add_builtin_param_rw, param_bool_text, param_set_bool, param_set_ulong,
};
use narf_filesystem::FsError;
use narf_hid::quirks;
use narf_lib::sync::SharedRegistryLock;

use crate::xhci::PortSpeed;

static MOUSE: AtomicU32 = AtomicU32::new(0);
static JOYSTICK: AtomicU32 = AtomicU32::new(0);
static KEYBOARD: AtomicU32 = AtomicU32::new(0);

/// The `usbhid.quirks` strings, as given.
static QUIRKS: SharedRegistryLock<String> = SharedRegistryLock::new(String::new());

/// One `0xVID:0xPID:0xQUIRKS` (`hid_quirks_init`).
fn parse_quirk(text: &str) -> Option<(u16, u16, u32)> {
    let mut parts = text.trim().splitn(3, ':').map(|part| {
        let digits = part.strip_prefix("0x")?;
        // `kstrtou32` would take a sign.
        let hex = digits.bytes().all(|b| b.is_ascii_hexdigit());
        hex.then(|| u32::from_str_radix(digits, 16).ok()).flatten()
    });
    let vendor = u16::try_from(parts.next()??).ok()?;
    let product = u16::try_from(parts.next()??).ok()?;
    let flags = parts.next()??;
    Some((vendor, product, flags))
}

/// `module_param_array_named(quirks, ..., 0444)`: only the command line sets
/// it, once.
fn set_quirks(value: &[u8]) -> Result<(), FsError> {
    let text = core::str::from_utf8(value).map_err(|_| FsError::InvalidData)?;
    let mut kept = QUIRKS.lock();
    if !kept.is_empty() {
        return Err(FsError::PermissionDenied);
    }
    // More than there is room for: `param_array` refuses all of it.
    if text.split(',').count() > quirks::MAX_BOOT_QUIRKS {
        return Err(FsError::InvalidData);
    }
    let list: Vec<(u16, u16, u32)> = text.split(',').filter_map(parse_quirk).collect();
    quirks::set_dynamic(&list);
    *kept = String::from(text);
    Ok(())
}

fn poll_param(name: &'static str, value: &'static AtomicU32) {
    add_builtin_param_rw(
        "usbhid",
        name,
        0o644,
        move || format!("{}\n", value.load(Ordering::Relaxed)),
        move |buf| {
            let new = u32::try_from(param_set_ulong(buf)?).map_err(|_| FsError::InvalidData)?;
            value.store(new, Ordering::Relaxed);
            Ok(())
        },
    );
}

/// `/sys/module/{hid,usbhid}/parameters/`. Registered before the controllers
/// probe, so the command line covers the first devices.
pub fn register_module_params() {
    add_builtin_param_rw(
        "hid",
        "ignore_special_drivers",
        0o600,
        || param_bool_text(quirks::ignore_special_drivers()),
        |buf| {
            quirks::set_ignore_special_drivers(param_set_bool(buf)?);
            Ok(())
        },
    );
    add_builtin_param_rw(
        "usbhid",
        "quirks",
        0o444,
        || format!("{}\n", *QUIRKS.lock()),
        set_quirks,
    );
    poll_param("mousepoll", &MOUSE);
    poll_param("jspoll", &JOYSTICK);
    poll_param("kbpoll", &KEYBOARD);
}

/// The interval of an interrupt endpoint of a device whose first application
/// is `application` (`usbhid_start`), always one that `speed` has.
/// `full_speed` is for a high-speed device whose descriptor has a full-speed
/// interval.
pub fn interval(
    declared: u8,
    speed: PortSpeed,
    full_speed: bool,
    application: Option<(u16, u16)>,
) -> u8 {
    let asked = match application {
        Some((0x01, 0x02)) => MOUSE.load(Ordering::Relaxed),
        Some((0x01, 0x04)) => JOYSTICK.load(Ordering::Relaxed),
        Some((0x01, 0x06)) => KEYBOARD.load(Ordering::Relaxed),
        _ => 0,
    };
    let in_frames = matches!(speed, PortSpeed::Full | PortSpeed::Low);
    adjusted(
        declared,
        in_frames,
        full_speed && speed == PortSpeed::High,
        asked,
    )
}

/// An interval counts frames, or else it is an exponent of 2, from 1 to 16.
fn adjusted(declared: u8, in_frames: bool, full_speed: bool, asked: u32) -> u8 {
    let longest = if in_frames { u8::MAX } else { 16 };
    if asked > 0 {
        return u8::try_from(asked).unwrap_or(u8::MAX).min(longest);
    }
    match declared {
        // `usb_parse_endpoint`: "Use 10 or 8 ms if no proper value can be
        // guessed", and "Many device manufacturers are using full-speed
        // bInterval values in high-speed interrupt endpoint descriptors."
        0 if in_frames => 10,
        0 => 7,
        _ if full_speed || declared > longest => {
            // fls(bInterval * 8)
            (u32::BITS - (u32::from(declared) * 8).leading_zeros()) as u8
        }
        _ => declared,
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_usbhid_params() -> TestResult {
        let taken = [
            ("0x046d:0xc52b:0x4", Some((0x046d, 0xc52b, 4))),
            ("0x1:0x2:0x20000000", Some((1, 2, 0x2000_0000))),
            ("046d:0xc52b:0x4", None),
            ("0x046d:0xc52b", None),
            ("0x1046d:0xc52b:0x4", None),
            ("0x+1:0x2:0x4", None),
            ("", None),
        ];
        if taken.iter().any(|(text, want)| parse_quirk(text) != *want) {
            return TestResult::Fail("a quirk is vendor, product and flags with 0x in front");
        }
        let cases = [
            // Declared, in frames, a full-speed one, asked for.
            ((10, true, false, 0), 10),
            ((10, true, false, 2), 2),
            ((10, true, false, 1000), 255),
            ((0, true, false, 0), 10),
            ((4, false, false, 0), 4),
            ((4, false, false, 1000), 16),
            ((32, false, false, 0), 9),
            ((0, false, false, 0), 7),
            ((1, false, true, 0), 4),
            ((16, false, true, 0), 8),
        ];
        for ((declared, in_frames, full_speed, asked), want) in cases {
            if adjusted(declared, in_frames, full_speed, asked) != want {
                return TestResult::Fail("the polling interval differs from usbhid_start's");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/hid/params", smoke_usbhid_params);
}
