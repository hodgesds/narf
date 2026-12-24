// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The firmware LED descriptor `narf_led_fw_describe` hands a driver:
//! `key=value` lines (`name`, `default-state`, optional `trigger`,
//! `active-low`, `max-brightness`, and `period-ns` for a PWM LED).

/// `default-state` (Linux `LEDS_DEFSTATE_*`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DefaultState {
    Off,
    On,
    Keep,
}

/// One parsed descriptor; the strings borrow the descriptor text.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Desc<'a> {
    pub name: &'a str,
    pub trigger: &'a str,
    pub default_state: DefaultState,
    pub active_low: bool,
    pub max_brightness: u32,
    pub period_ns: u64,
}

impl<'a> Desc<'a> {
    /// Parse descriptor `text`. `None` when the name is missing or a
    /// known key carries a malformed value; unknown keys are skipped so
    /// the kernel can add keys without breaking an older driver.
    pub fn parse(text: &'a str) -> Option<Self> {
        let mut d = Desc {
            name: "",
            trigger: "",
            default_state: DefaultState::Off,
            active_low: false,
            max_brightness: 1,
            period_ns: 0,
        };
        for line in text.lines() {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            match key {
                "name" => d.name = value,
                "trigger" => d.trigger = value,
                "default-state" => {
                    d.default_state = match value {
                        "off" => DefaultState::Off,
                        "on" => DefaultState::On,
                        "keep" => DefaultState::Keep,
                        _ => return None,
                    }
                }
                "active-low" => {
                    d.active_low = match value {
                        "0" => false,
                        "1" => true,
                        _ => return None,
                    }
                }
                "max-brightness" => d.max_brightness = value.parse().ok()?,
                "period-ns" => d.period_ns = value.parse().ok()?,
                _ => {}
            }
        }
        (!d.name.is_empty() && d.max_brightness != 0).then_some(d)
    }
}
