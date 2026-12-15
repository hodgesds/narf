// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Loadable `transient` trigger frontend (module build only).
//!
//! Registers the trigger with its `activate`, `duration` and `state`
//! attributes through `narf_led_register_trigger_attrs`; `compute`
//! reads them back with `narf_led_trigger_param`.

use crate::transient;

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
}

/// Trigger name in the LED core's registry (Linux: `transient`).
const TRIGGER_NAME: &[u8] = b"transient";

/// The trigger's attributes and their Linux defaults.
const ATTRS: &[u8] = b"activate=0\nduration=0\nstate=0";

/// Copy LED `led`'s `attr` into `buf`, returning the UTF-8 value or
/// `None` when unset, too long or not UTF-8.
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

/// Trigger compute: the pulse level at `elapsed_ms`.
extern "C" fn compute(_cookie: u64, led: u64, max: u32, elapsed_ms: u32) -> u32 {
    let mut buf = [0u8; 16];
    let activate = param(led, b"activate", &mut buf)
        .and_then(transient::parse_bool)
        .unwrap_or(false);
    let state = param(led, b"state", &mut buf)
        .and_then(transient::parse_bool)
        .unwrap_or(false);
    let duration = param(led, b"duration", &mut buf)
        .and_then(transient::parse_duration)
        .unwrap_or(0);
    transient::brightness(activate, state, duration, max, elapsed_ms)
}

/// Attribute validator: `activate`/`state` take `0`/`1`, `duration`
/// a millisecond count (`-EINVAL` otherwise, as Linux's stores).
extern "C" fn validate(
    _cookie: u64,
    attr: *const u8,
    attr_len: usize,
    value: *const u8,
    value_len: usize,
) -> i32 {
    // SAFETY: the core passes live `&str` bytes for both.
    let (attr, value) = unsafe {
        (
            core::slice::from_raw_parts(attr, attr_len),
            core::slice::from_raw_parts(value, value_len),
        )
    };
    let Ok(value) = core::str::from_utf8(value) else {
        return -22;
    };
    let ok = match attr {
        b"activate" | b"state" => transient::parse_bool(value).is_some(),
        b"duration" => transient::parse_duration(value).is_some(),
        _ => false,
    };
    if ok {
        0
    } else {
        -22
    }
}

/// Register the trigger (module init).
pub fn register() {
    // SAFETY: the name and attribute bytes are static; the callbacks
    // stay mapped while registered (unload removes them first).
    let _ = unsafe {
        narf_led_register_trigger_attrs(
            TRIGGER_NAME.as_ptr(),
            TRIGGER_NAME.len(),
            ATTRS.as_ptr(),
            ATTRS.len(),
            compute as usize,
            validate as usize,
            0,
        )
    };
}

/// Unregister the trigger (module exit); the loader backstop reverts
/// any LED still using it.
pub fn exit() {
    // SAFETY: the name bytes are static.
    let _ = unsafe { narf_led_unregister_trigger(TRIGGER_NAME.as_ptr(), TRIGGER_NAME.len()) };
}
