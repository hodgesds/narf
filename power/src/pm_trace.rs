// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2006 Linus Torvalds
// Linux sources for portions of this file:
// - drivers/base/power/trace.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/base/power/trace.c
//   Original author: Linus Torvalds
// Modified for NARF.

//! `pm_trace`: a trace of a suspend that survives a hard reset, for a machine
//! that hangs in one and shows nothing.
//!
//! The one thing that keeps its value across a reset and the firmware's start
//! is the real-time clock's time. With `/sys/power/pm_trace` at 1, each step of
//! a suspend writes a hash of the step and of the device into it, as a date and
//! a time of day (`set_magic_time`). The next boot reads it, prints the
//! `Magic number` and which steps and devices have those hashes, and
//! `/sys/power/pm_trace_dev_match` lists the devices. The clock runs on from the
//! hang, so that boot has to come within three minutes.
//!
//! The clock is wrong afterwards and has to be set. Until the suspend ends the
//! RTC is no clock ([`rtc_valid`]): no time is read from it and no alarm set.
//!
//! It is off by default, and does nothing on a machine without a CMOS RTC.
//!
//! The steps are Linux's, before and after each callback of a device, and in
//! addition those of suspend-to-idle that belong to no device.

use alloc::format;
use alloc::string::String;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use narf_lib::sync::{IrqSafeSpinLock, OnceLock};

/// How many values the user part, the step and the device can take.
const USERHASH: u32 = 16;
const FILEHASH: u32 = 997;
const DEVHASH: u32 = 1009;
const DEVSEED: u32 = 7919;

/// The time of day and date that carry a trace: what the RTC holds, with the
/// year as 1900 to 1999.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MagicTime {
    pub year: u16,
    /// 1 to 12.
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
}

impl MagicTime {
    /// `set_magic_time`'s encoding. Three numbers in their ranges fit.
    fn encode(user: u32, step: u32, device: u32) -> Self {
        let mut n = user + USERHASH * (step + FILEHASH * device);
        let mut take = |range: u32| {
            let digit = n % range;
            n /= range;
            digit as u8
        };
        Self {
            year: 1900 + u16::from(take(100)),
            month: take(12) + 1,
            day: take(28) + 1,
            hour: take(24),
            minute: take(20) * 3,
        }
    }

    /// `read_magic_time`. The RTC does not keep the century, so only the last
    /// two digits of the year count.
    fn decode(&self) -> u32 {
        let mut value = u32::from(self.minute / 3);
        value = value * 24 + u32::from(self.hour);
        value = value * 28 + u32::from(self.day.saturating_sub(1));
        value = value * 12 + u32::from(self.month.saturating_sub(1));
        value * 100 + u32::from(self.year % 100)
    }
}

/// The user part, the step and the device in a decoded value.
fn split(value: u32) -> (u32, u32, u32) {
    let rest = value / USERHASH;
    (value % USERHASH, rest % FILEHASH, rest / FILEHASH)
}

/// The sdbm hash with a seed and a range.
fn hash_string(seed: u32, data: &str, range: u32) -> u32 {
    data.bytes().fold(seed, |hash, c| {
        (hash << 16)
            .wrapping_add(hash << 6)
            .wrapping_sub(hash)
            .wrapping_add(u32::from(c))
    }) % range
}

fn device_hash(name: &str) -> u32 {
    hash_string(DEVSEED, name, DEVHASH)
}

/// A place that leaves a trace, by its line below as Linux has it by the line
/// of its `TRACE_SUSPEND` or `TRACE_RESUME`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Step {
    line: u32,
    name: &'static str,
    done: bool,
}

const FILE: &str = "power/src/pm_trace.rs";

macro_rules! begin {
    ($name:literal) => {
        Step {
            line: line!(),
            name: $name,
            done: false,
        }
    };
}
macro_rules! done {
    ($name:literal) => {
        Step {
            line: line!(),
            name: $name,
            done: true,
        }
    };
}

/// `__tracedata_start` to `__tracedata_end`. One line for each.
#[rustfmt::skip]
static STEPS: [Step; 44] = [
    begin!("suspend"),
    done!("suspend"),
    begin!("suspend_late"),
    done!("suspend_late"),
    begin!("suspend_noirq"),
    done!("suspend_noirq"),
    begin!("resume_noirq"),
    done!("resume_noirq"),
    begin!("resume_early"),
    done!("resume_early"),
    begin!("resume"),
    done!("resume"),
    begin!("freeze"),
    done!("freeze"),
    begin!("freeze_late"),
    done!("freeze_late"),
    begin!("freeze_noirq"),
    done!("freeze_noirq"),
    begin!("thaw_noirq"),
    done!("thaw_noirq"),
    begin!("thaw_early"),
    done!("thaw_early"),
    begin!("thaw"),
    done!("thaw"),
    begin!("poweroff"),
    done!("poweroff"),
    begin!("poweroff_late"),
    done!("poweroff_late"),
    begin!("poweroff_noirq"),
    done!("poweroff_noirq"),
    begin!("restore_noirq"),
    done!("restore_noirq"),
    begin!("restore_early"),
    done!("restore_early"),
    begin!("restore"),
    done!("restore"),
    // Suspend-to-idle, between the devices' suspend and resume.
    begin!("s2idle platform prepare"),
    begin!("s2idle LPS0 entry"),
    begin!("s2idle CPUs off"),
    begin!("s2idle wakeup check"),
    begin!("s2idle halt"),
    begin!("s2idle CPUs on"),
    begin!("s2idle LPS0 exit"),
    begin!("s2idle platform restore"),
];

impl Step {
    fn hash(&self) -> u32 {
        hash_string(self.line, FILE, FILEHASH)
    }

    fn find(name: &str, done: bool) -> Option<&'static Step> {
        STEPS.iter().find(|s| s.name == name && s.done == done)
    }
}

/// `pm_trace_enabled`.
static ENABLED: AtomicBool = AtomicBool::new(false);
/// `pm_trace_rtc_abused`: the RTC holds a trace.
static ABUSED: AtomicBool = AtomicBool::new(false);
/// `dev_hash_value`: the device last seen.
static DEVICE: AtomicU32 = AtomicU32::new(0);
/// `hash_value_early_read`.
static EARLY: OnceLock<u32> = OnceLock::new();
/// What writes the CMOS RTC, once its driver is there.
static WRITER: IrqSafeSpinLock<Option<fn(&MagicTime)>> = IrqSafeSpinLock::new(None);

/// `pm_trace_is_enabled`. The devices then suspend one after the other.
pub fn enabled() -> bool {
    ENABLED.load(Ordering::Acquire)
}

/// `pm_trace_store`.
pub fn set_enabled(on: bool) {
    ENABLED.store(on, Ordering::Release);
    if on {
        narf_console::write_str_level(
            4,
            "PM: Enabling pm_trace changes system date and time during resume.\n\
             PM: Correct system time has to be restored manually after resume.\n",
        );
    }
}

/// `pm_trace_rtc_valid`: whether the RTC still holds the time.
pub fn rtc_valid() -> bool {
    !ABUSED.load(Ordering::Acquire)
}

/// `generate_pm_trace`: leave a trace of `step`.
fn write(step: &Step, user: u32) {
    let Some(writer) = *WRITER.lock() else {
        return;
    };
    ABUSED.store(true, Ordering::Release);
    writer(&MagicTime::encode(
        user % USERHASH,
        step.hash(),
        DEVICE.load(Ordering::Acquire),
    ));
}

/// `TRACE_DEVICE(dev)` and `TRACE_SUSPEND(0)` or `TRACE_RESUME(0)`, before a
/// device's callback `phase`.
pub(crate) fn device_begin(device: &str, phase: &str) {
    if enabled() {
        DEVICE.store(device_hash(device), Ordering::Release);
        if let Some(step) = Step::find(phase, false) {
            write(step, 0);
        }
    }
}

/// `TRACE_SUSPEND(error)` or `TRACE_RESUME(error)`, after it. `error` is a
/// negative errno or 0.
pub(crate) fn device_done(phase: &str, error: i32) {
    if enabled() {
        if let Some(step) = Step::find(phase, true) {
            write(step, error as u32);
        }
    }
}

/// A step of suspend-to-idle itself. The device stays the last one.
pub(crate) fn s2idle(step: &str) {
    if enabled() {
        if let Some(step) = Step::find(step, false) {
            write(step, 0);
        }
    }
}

/// `pm_trace_notify` for `PM_POST_SUSPEND` and `PM_POST_HIBERNATION`.
pub(crate) fn post_suspend() {
    if ABUSED.swap(false, Ordering::AcqRel) {
        narf_console::write_str_level(
            4,
            "PM: Possible incorrect RTC due to pm_trace, please use 'ntpdate' or 'rdate' to reset it.\n",
        );
    }
}

/// `early_resume_init`, by the CMOS RTC's driver: `time` is what the clock held
/// at boot, and `write` sets it.
pub fn init(time: &MagicTime, write: fn(&MagicTime)) {
    narf_console::write_str_level(
        6,
        &format!(
            "PM: RTC time: {:02}:{:02}, date: {:04}-{:02}-{:02}\n",
            time.hour, time.minute, time.year, time.month, time.day
        ),
    );
    let _ = EARLY.set(time.decode());
    *WRITER.lock() = Some(write);
}

/// `late_resume_init`: the magic number, and what matches it.
pub(crate) fn report() {
    let Some(&value) = EARLY.get() else {
        return;
    };
    let (user, step, device) = split(value);
    let info = |line: &str| narf_console::write_str_level(6, line);
    info(&format!("PM:   Magic number: {user}:{step}:{device}\n"));
    // show_file_hash. The name of the step is NARF's addition.
    for step in STEPS.iter().filter(|s| s.hash() == step) {
        let end = if step.done { ", done" } else { "" };
        info(&format!(
            "PM:   hash matches {FILE}:{} ({}{end})\n",
            step.line, step.name
        ));
    }
    // show_dev_hash.
    for name in matching_devices(device) {
        info(&format!("{name}: hash matches\n"));
    }
}

/// The devices with this hash, the last of `dpm_list` first.
fn matching_devices(hash: u32) -> impl Iterator<Item = String> {
    crate::device_pm::registered_devices()
        .into_iter()
        .rev()
        .map(|entry| entry.name)
        .filter(move |name| device_hash(name) == hash)
}

/// `show_trace_dev_match`: "It's possible that multiple devices will match the
/// hash and we can't tell which is the culprit, so it's best to output them
/// all."
pub fn dev_match() -> String {
    let Some(&value) = EARLY.get() else {
        return String::new();
    };
    matching_devices(split(value).2)
        .map(|name| name + "\n")
        .collect()
}

#[doc(hidden)]
pub fn __reset_for_test() {
    ENABLED.store(false, Ordering::Release);
}

#[cfg(feature = "kernel-test")]
#[path = "pm_trace_tests.rs"]
mod tests;
