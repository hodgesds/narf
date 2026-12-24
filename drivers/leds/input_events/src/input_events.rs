// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `input-events` maths, shared by the module and the smokes.

/// Linux's default `led_off_delay_ms`.
pub const DEFAULT_OFF_DELAY_MS: u64 = 5000;

/// Whether the LED is lit at `now_ns`, given the time of the last
/// input event (`None` before any) and the off delay.
#[must_use]
pub fn lit(last_event_ns: Option<u64>, now_ns: u64, off_delay_ms: u64) -> bool {
    last_event_ns.is_some_and(|t| now_ns.saturating_sub(t) < off_delay_ms.saturating_mul(1_000_000))
}

/// Parse `led_off_delay_ms` (Linux takes an `unsigned long`).
#[must_use]
pub fn parse_delay(s: &str) -> Option<u64> {
    s.trim().parse::<u64>().ok()
}
