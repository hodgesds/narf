// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! Loadable frontend for `ledtrig-narf` (module build only).
//!
//! Registers the five triggers through
//! `narf_led_register_trigger_attrs`, each with its own cookie, and
//! reads a LED's attribute values back with `narf_led_trigger_param`.

use crate::patterns::{self, *};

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

const BREATHE: u64 = 0;
const CANDLE: u64 = 1;
const MORSE: u64 = 2;
const POMODORO: u64 = 3;
const LIGHTHOUSE: u64 = 4;

/// (cookie, trigger name, attributes with defaults).
const TRIGGERS: [(u64, &[u8], &[u8]); 5] = [
    (BREATHE, b"breathe", b"period=4000"),
    (CANDLE, b"candle", b"depth=35"),
    (MORSE, b"morse", b"message=SOS\nunit=200"),
    (POMODORO, b"pomodoro", b"minutes=25"),
    (LIGHTHOUSE, b"lighthouse", b"period=5000"),
];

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

/// A LED's numeric attribute, or `default` when unset or out of range.
fn num(led: u64, attr: &[u8], lo: u32, hi: u32, default: u32) -> u32 {
    let mut buf = [0u8; 16];
    param(led, attr, &mut buf)
        .and_then(|v| parse_in(v, lo, hi))
        .unwrap_or(default)
}

/// Shared compute callback; the cookie says which trigger.
extern "C" fn compute(cookie: u64, led: u64, max: u32, elapsed_ms: u32) -> u32 {
    match cookie {
        BREATHE => {
            let period = num(led, b"period", PERIOD_MIN_MS, PERIOD_MAX_MS, 4000);
            patterns::breathe(period, max, elapsed_ms)
        }
        CANDLE => {
            let depth = num(led, b"depth", 0, DEPTH_MAX, 35);
            patterns::candle(depth, led, max, elapsed_ms)
        }
        MORSE => {
            let unit = num(led, b"unit", UNIT_MIN_MS, UNIT_MAX_MS, 200);
            let mut buf = [0u8; MORSE_MAX_LEN + 1];
            let msg = param(led, b"message", &mut buf)
                .filter(|m| valid_morse(m))
                .unwrap_or("SOS");
            patterns::morse(msg, unit, max, elapsed_ms)
        }
        POMODORO => {
            let minutes = num(led, b"minutes", 1, MINUTES_MAX, 25);
            patterns::pomodoro(minutes, max, elapsed_ms)
        }
        LIGHTHOUSE => {
            let period = num(led, b"period", PERIOD_MIN_MS, PERIOD_MAX_MS, 5000);
            patterns::lighthouse(period, max, elapsed_ms)
        }
        _ => 0,
    }
}

/// Shared attribute validator: refuse out-of-range values with
/// `-EINVAL`.
extern "C" fn validate(
    cookie: u64,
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
    let ok = match (cookie, attr) {
        (BREATHE | LIGHTHOUSE, b"period") => {
            parse_in(value, PERIOD_MIN_MS, PERIOD_MAX_MS).is_some()
        }
        (CANDLE, b"depth") => parse_in(value, 0, DEPTH_MAX).is_some(),
        (MORSE, b"message") => valid_morse(value),
        (MORSE, b"unit") => parse_in(value, UNIT_MIN_MS, UNIT_MAX_MS).is_some(),
        (POMODORO, b"minutes") => parse_in(value, 1, MINUTES_MAX).is_some(),
        _ => false,
    };
    if ok {
        0
    } else {
        -22
    }
}

/// Register all five triggers (module init). A name already taken is
/// skipped; the others still register.
pub fn register() {
    for (cookie, name, attrs) in TRIGGERS {
        // SAFETY: name and attribute bytes are static; the callbacks
        // stay mapped while registered (unload removes them first).
        let _ = unsafe {
            narf_led_register_trigger_attrs(
                name.as_ptr(),
                name.len(),
                attrs.as_ptr(),
                attrs.len(),
                compute as usize,
                validate as usize,
                cookie,
            )
        };
    }
}

/// Unregister the triggers (module exit). A trigger still on a LED is
/// refused with `-EBUSY`; the loader backstop then reverts those LEDs
/// to no trigger, so unload never strands a LED.
pub fn exit() {
    for (_, name, _) in TRIGGERS {
        // SAFETY: the name bytes are static.
        let _ = unsafe { narf_led_unregister_trigger(name.as_ptr(), name.len()) };
    }
}
