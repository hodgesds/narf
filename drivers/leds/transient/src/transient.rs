// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The transient level maths (pure, testable in both builds).
//!
//! Linux ref: `drivers/leds/trigger/ledtrig-transient.c` —
//! `transient_activate_store` sets `state` and arms a timer for
//! `duration`; `transient_timer_function` sets `restore_state`, the
//! opposite of `state`.

/// Parse a `0`/`1` attribute (`activate`, `state`).
pub fn parse_bool(s: &str) -> Option<bool> {
    match s.trim() {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    }
}

/// Parse `duration` (milliseconds).
pub fn parse_duration(s: &str) -> Option<u32> {
    s.trim().parse::<u32>().ok()
}

/// The LED level `elapsed_ms` after the last attribute write.
/// Inactive → dark; active → `state` for `duration_ms`, then its
/// opposite.
pub fn brightness(activate: bool, state: bool, duration_ms: u32, max: u32, elapsed_ms: u32) -> u32 {
    if !activate {
        return 0;
    }
    let on = if elapsed_ms < duration_ms {
        state
    } else {
        !state
    };
    if on {
        max
    } else {
        0
    }
}

#[cfg(test)]
mod unit {
    use super::*;

    #[test]
    fn pulse_then_restore() {
        assert_eq!(brightness(true, true, 300, 255, 0), 255);
        assert_eq!(brightness(true, true, 300, 255, 299), 255);
        assert_eq!(brightness(true, true, 300, 255, 300), 0);
        assert_eq!(brightness(true, false, 300, 1, 100), 0);
        assert_eq!(brightness(true, false, 300, 1, 400), 1);
        assert_eq!(brightness(false, true, 300, 255, 0), 0);
        assert_eq!(parse_bool("1\n"), Some(true));
        assert_eq!(parse_bool("2"), None);
        assert_eq!(parse_duration("1500"), Some(1500));
        assert_eq!(parse_duration("-1"), None);
    }
}
