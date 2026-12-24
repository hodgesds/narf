// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Loadable `input-events` trigger frontend (module build only).
//!
//! Registers the trigger with its `led_off_delay_ms` attribute through
//! `narf_led_register_trigger_attrs` and watches the input-event
//! counter through `narf_led_activity`.

use core::sync::atomic::{AtomicU64, Ordering};

use crate::input_events;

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

/// Trigger name in the LED core's registry (Linux: `input-events`).
const TRIGGER_NAME: &[u8] = b"input-events";

/// The trigger's attribute and Linux's default.
const ATTRS: &[u8] = b"led_off_delay_ms=5000";

/// No input seen since load.
const NEVER: u64 = u64::MAX;

/// The input counter when last looked at, and when it last moved.
static LAST_COUNT: AtomicU64 = AtomicU64::new(0);
static LAST_EVENT_NS: AtomicU64 = AtomicU64::new(NEVER);

/// Trigger compute: lit until the input has been quiet for the delay.
extern "C" fn compute(_cookie: u64, led: u64, max: u32, _elapsed_ms: u32) -> u32 {
    let now = activity(src::NOW_NS, 0);
    let count = activity(src::INPUT_EVENTS, 0);
    if LAST_COUNT.swap(count, Ordering::AcqRel) != count {
        LAST_EVENT_NS.store(now, Ordering::Release);
    }
    let mut buf = [0u8; 24];
    let delay = param(led, b"led_off_delay_ms", &mut buf)
        .and_then(input_events::parse_delay)
        .unwrap_or(input_events::DEFAULT_OFF_DELAY_MS);
    let last = match LAST_EVENT_NS.load(Ordering::Acquire) {
        NEVER => None,
        t => Some(t),
    };
    if input_events::lit(last, now, delay) {
        max
    } else {
        0
    }
}

/// Attribute validator: `led_off_delay_ms` takes a millisecond count
/// (`-EINVAL` otherwise).
extern "C" fn validate(
    _cookie: u64,
    attr: *const u8,
    attr_len: usize,
    value: *const u8,
    value_len: usize,
) -> i32 {
    // SAFETY: the core passes live `&str` bytes for both.
    let (attr, value) = unsafe { attr_value(attr, attr_len, value, value_len) };
    match (attr, value.and_then(input_events::parse_delay)) {
        (b"led_off_delay_ms", Some(_)) => 0,
        _ => -22,
    }
}

/// Register the trigger (module init). Input before the load does not
/// light the LED.
pub fn register() {
    LAST_COUNT.store(activity(src::INPUT_EVENTS, 0), Ordering::Release);
    LAST_EVENT_NS.store(NEVER, Ordering::Release);
    let _ = register_one(TRIGGER_NAME, ATTRS, compute as usize, validate as usize, 0);
}

/// Unregister the trigger (module exit); the loader backstop reverts
/// any LED still using it.
pub fn exit() {
    unregister_one(TRIGGER_NAME);
}
