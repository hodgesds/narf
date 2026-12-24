// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! RMI gpio_data platform configuration (Refs #2780).
//!
//! The platform-data surface landed for sensor/F01 properties;
//! `gpio_data` remains: buttonpad, trackstick, and
//! disable-button configuration that platform data carries
//! for devices whose buttons are wired through GPIO-adjacent
//! function state rather than the standard F30 report. Linux
//! `rmi_2d_sensor` / F30 config consume `gpio_data` to decide
//! which buttons exist, whether the pad is a clickpad, and
//! whether the trackstick buttons are disabled because the
//! stick is not populated on this model.
//!
//! This module validates and resolves gpio_data against the
//! functions actually present: configuration for absent
//! hardware is dropped (not an error — one platform table
//! serves several models), but contradictory configuration
//! for present hardware is a probe refusal.

/// Raw gpio_data from platform data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GpioData {
    /// Pad is a buttonpad/clickpad (integrated buttons).
    pub buttonpad: bool,
    /// Trackstick present per platform data.
    pub trackstick: bool,
    /// Disable the pad's own buttons (external buttons only).
    pub disable_buttons: bool,
    /// Number of discrete buttons wired (0 = use function
    /// default).
    pub button_count: u8,
}

/// Functions actually present on the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresentFunctions {
    /// F30 button function present.
    pub has_f30: bool,
    /// F03 passthrough (trackstick) present.
    pub has_f03: bool,
    /// F11/F12 2D sensor present.
    pub has_sensor: bool,
}

/// Resolved button configuration for probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedButtons {
    /// Report as clickpad (BTN_LEFT from pad press).
    pub clickpad: bool,
    /// Trackstick buttons routed via F03/F30 split.
    pub trackstick_buttons: bool,
    /// Discrete button count to advertise.
    pub button_count: u8,
    /// Pad buttons disabled entirely.
    pub buttons_disabled: bool,
}

/// Why gpio_data was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GpioDataError {
    /// Buttonpad and disable-buttons both set: the pad cannot
    /// be both the button and have no buttons.
    ButtonpadAndDisabled,
    /// Button count beyond what F30 reports.
    TooManyButtons {
        /// Count requested.
        count: u8,
    },
    /// No sensor function: button configuration has nothing
    /// to attach to.
    NoSensor,
}

/// Maximum buttons F30 reports.
pub const F30_MAX_BUTTONS: u8 = 8;
/// Default button count when platform data does not say.
pub const DEFAULT_BUTTON_COUNT: u8 = 2;

/// Resolve gpio_data against present functions.
pub fn resolve_gpio_data(
    data: GpioData,
    present: PresentFunctions,
) -> Result<ResolvedButtons, GpioDataError> {
    if !present.has_sensor {
        return Err(GpioDataError::NoSensor);
    }
    if data.buttonpad && data.disable_buttons {
        return Err(GpioDataError::ButtonpadAndDisabled);
    }
    if data.button_count > F30_MAX_BUTTONS {
        return Err(GpioDataError::TooManyButtons {
            count: data.button_count,
        });
    }
    Ok(ResolvedButtons {
        clickpad: data.buttonpad,
        // Trackstick routing only when both platform data and
        // the F03 function agree the stick exists.
        trackstick_buttons: data.trackstick && present.has_f03,
        button_count: if data.disable_buttons {
            0
        } else if data.button_count == 0 {
            DEFAULT_BUTTON_COUNT
        } else {
            data.button_count
        },
        buttons_disabled: data.disable_buttons,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data() -> GpioData {
        GpioData {
            buttonpad: true,
            trackstick: true,
            disable_buttons: false,
            button_count: 0,
        }
    }

    fn present() -> PresentFunctions {
        PresentFunctions {
            has_f30: true,
            has_f03: true,
            has_sensor: true,
        }
    }

    #[test]
    fn full_config_resolves() {
        let resolved = resolve_gpio_data(data(), present()).unwrap();
        assert!(resolved.clickpad);
        assert!(resolved.trackstick_buttons);
        assert_eq!(resolved.button_count, DEFAULT_BUTTON_COUNT);
        assert!(!resolved.buttons_disabled);
    }

    #[test]
    fn trackstick_dropped_when_f03_absent() {
        let mut p = present();
        p.has_f03 = false;
        let resolved = resolve_gpio_data(data(), p).unwrap();
        assert!(!resolved.trackstick_buttons);
        assert!(resolved.clickpad);
    }

    #[test]
    fn contradictions_refused() {
        let mut d = data();
        d.disable_buttons = true;
        assert_eq!(
            resolve_gpio_data(d, present()),
            Err(GpioDataError::ButtonpadAndDisabled)
        );
        let mut d = data();
        d.button_count = 99;
        assert_eq!(
            resolve_gpio_data(d, present()),
            Err(GpioDataError::TooManyButtons { count: 99 })
        );
        let mut p = present();
        p.has_sensor = false;
        assert_eq!(resolve_gpio_data(data(), p), Err(GpioDataError::NoSensor));
    }

    #[test]
    fn disabled_buttons_advertise_zero() {
        let mut d = data();
        d.buttonpad = false;
        d.disable_buttons = true;
        d.button_count = 3;
        let resolved = resolve_gpio_data(d, present()).unwrap();
        assert_eq!(resolved.button_count, 0);
        assert!(resolved.buttons_disabled);
    }

    #[test]
    fn explicit_button_count_stands() {
        let mut d = data();
        d.button_count = 3;
        assert_eq!(resolve_gpio_data(d, present()).unwrap().button_count, 3);
    }
}
