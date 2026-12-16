// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `leds-pwm` duty maths.

use crate::desc::DefaultState;

/// `led_pwm_set`: `duty = period * level / max`, inverted for an
/// `active-low` LED. A level above `max` is treated as `max`.
pub fn duty_ns(period_ns: u64, level: u32, max: u32, active_low: bool) -> u64 {
    let max = max.max(1);
    let duty = period_ns.saturating_mul(level.min(max) as u64) / max as u64;
    if active_low {
        period_ns - duty
    } else {
        duty
    }
}

/// The level `default-state` applies after registration, or `None` for
/// `keep` (`led_pwm_add`).
pub fn initial_level(state: DefaultState, max: u32) -> Option<u32> {
    match state {
        DefaultState::Off => Some(0),
        DefaultState::On => Some(max),
        DefaultState::Keep => None,
    }
}
