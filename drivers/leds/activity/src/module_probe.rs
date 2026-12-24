// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Loadable `activity` trigger frontend (module build only).
//!
//! Registers the trigger with its `invert` attribute through
//! `narf_led_register_trigger_attrs` and samples CPU idle time through
//! `narf_led_activity`.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::activity;

unsafe extern "C" {
    fn narf_led_register_trigger_attrs(
        name: *const u8,
        name_len: usize,
        attrs: *const u8,
        attrs_len: usize,
        compute: usize,
        validate: usize,
        cookie: u64,
    ) -> i32;
    fn narf_led_unregister_trigger(name: *const u8, name_len: usize) -> i32;
    fn narf_led_trigger_param(
        led: u64,
        attr: *const u8,
        attr_len: usize,
        out: *mut u8,
        cap: usize,
        out_len: *mut usize,
    ) -> i32;
    fn narf_led_activity(source: u32, index: u32) -> u64;
}

/// Copy LED `led`'s `attr` into `buf`, returning the UTF-8 value or
/// `None` when unset, too long or not UTF-8.
#[allow(dead_code)]
fn param<'a>(led: u64, attr: &[u8], buf: &'a mut [u8]) -> Option<&'a str> {
    let mut len = 0usize;
    // SAFETY: `attr` and `buf` are live slices of the stated lengths;
    // `len` is a writable local.
    let rc = unsafe {
        narf_led_trigger_param(
            led,
            attr.as_ptr(),
            attr.len(),
            buf.as_mut_ptr(),
            buf.len(),
            &mut len,
        )
    };
    if rc != 0 {
        return None;
    }
    core::str::from_utf8(buf.get(..len)?).ok()
}

/// One `narf_led_activity` counter.
fn activity(source: u32, index: u32) -> u64 {
    // SAFETY: takes no pointers.
    unsafe { narf_led_activity(source, index) }
}

/// The attribute bytes as text, for a validator.
///
/// # Safety
/// Both pointers must name live bytes of the stated lengths (the core
/// passes `&str` bytes).
unsafe fn attr_value<'a>(
    attr: *const u8,
    attr_len: usize,
    value: *const u8,
    value_len: usize,
) -> (&'a [u8], Option<&'a str>) {
    // SAFETY: per the function contract.
    let (attr, value) = unsafe {
        (
            core::slice::from_raw_parts(attr, attr_len),
            core::slice::from_raw_parts(value, value_len),
        )
    };
    (attr, core::str::from_utf8(value).ok())
}

/// Register trigger `name` with `attrs` (module init).
fn register_one(name: &[u8], attrs: &[u8], compute: usize, validate: usize, cookie: u64) -> i32 {
    // SAFETY: the name and attribute bytes outlive the call (the core
    // copies them); the callbacks stay mapped while registered (unload
    // removes them first).
    unsafe {
        narf_led_register_trigger_attrs(
            name.as_ptr(),
            name.len(),
            attrs.as_ptr(),
            attrs.len(),
            compute,
            validate,
            cookie,
        )
    }
}

/// Unregister trigger `name` (module exit).
fn unregister_one(name: &[u8]) {
    // SAFETY: the name bytes are live for the call.
    let _ = unsafe { narf_led_unregister_trigger(name.as_ptr(), name.len()) };
}

/// `narf_led_activity` sources (`modules/src/kabi_platform.rs`).
#[allow(dead_code)]
mod src {
    pub const POSSIBLE_CPUS: u32 = 0;
    pub const CPU_ONLINE: u32 = 1;
    pub const CPU_IDLE_NS: u32 = 2;
    pub const NOW_NS: u32 = 3;
    pub const INPUT_EVENTS: u32 = 4;
    pub const BACKLIGHT: u32 = 5;
}

/// Trigger name in the LED core's registry (Linux: `activity`).
const TRIGGER_NAME: &[u8] = b"activity";

/// The trigger's attribute and its Linux default.
const ATTRS: &[u8] = b"invert=0";

/// Resample at most this often; the engine calls `compute` once per
/// LED per 100 ms tick.
const SAMPLE_NS: u64 = 50_000_000;

/// When usage was last sampled (monotonic ns), the online CPUs' idle
/// sum then, and the usage it gave.
static LAST_NOW: AtomicU64 = AtomicU64::new(0);
static LAST_IDLE: AtomicU64 = AtomicU64::new(0);
static LAST_ONLINE: AtomicU32 = AtomicU32::new(0);
static USAGE: AtomicU32 = AtomicU32::new(0);

/// Idle-ns sum and count of the online CPUs.
fn idle_sum() -> (u64, u32) {
    let possible = activity(src::POSSIBLE_CPUS, 0).min(4096) as u32;
    let mut sum = 0u64;
    let mut online = 0u32;
    for cpu in 0..possible.max(1) {
        if activity(src::CPU_ONLINE, cpu) == 1 {
            sum = sum.wrapping_add(activity(src::CPU_IDLE_NS, cpu));
            online += 1;
        }
    }
    (sum, online.max(1))
}

/// Usage now, resampling when the last sample is stale.
fn usage() -> (u32, u32) {
    let now = activity(src::NOW_NS, 0);
    let last = LAST_NOW.load(Ordering::Acquire);
    if now.saturating_sub(last) >= SAMPLE_NS {
        let (idle, online) = idle_sum();
        let prev_idle = LAST_IDLE.swap(idle, Ordering::AcqRel);
        let prev_online = LAST_ONLINE.swap(online, Ordering::AcqRel);
        LAST_NOW.store(now, Ordering::Release);
        // A CPU coming or going between samples makes the idle sums
        // incomparable: keep the previous usage for one sample.
        if last != 0 && prev_online == online {
            let pct = activity::usage_percent(idle.wrapping_sub(prev_idle), now - last, online);
            USAGE.store(pct, Ordering::Release);
        }
    }
    (
        USAGE.load(Ordering::Acquire),
        LAST_ONLINE.load(Ordering::Acquire).max(1),
    )
}

/// Trigger compute: the activity blink for `elapsed_ms`.
extern "C" fn compute(_cookie: u64, led: u64, max: u32, elapsed_ms: u32) -> u32 {
    let mut buf = [0u8; 24];
    let invert = param(led, b"invert", &mut buf)
        .and_then(activity::parse_flag)
        .unwrap_or(false);
    let (pct, cpus) = usage();
    activity::level(pct, cpus, invert, max, elapsed_ms)
}

/// Attribute validator: `invert` takes an unsigned number (`-EINVAL`
/// otherwise, as Linux's store).
extern "C" fn validate(
    _cookie: u64,
    attr: *const u8,
    attr_len: usize,
    value: *const u8,
    value_len: usize,
) -> i32 {
    // SAFETY: the core passes live `&str` bytes for both.
    let (attr, value) = unsafe { attr_value(attr, attr_len, value, value_len) };
    match (attr, value.and_then(activity::parse_flag)) {
        (b"invert", Some(_)) => 0,
        _ => -22,
    }
}

/// Register the trigger (module init).
pub fn register() {
    let _ = register_one(TRIGGER_NAME, ATTRS, compute as usize, validate as usize, 0);
}

/// Unregister the trigger (module exit); the loader backstop reverts
/// any LED still using it.
pub fn exit() {
    unregister_one(TRIGGER_NAME);
}
