// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! RMI F03 passthrough / trackstick button routing (Refs #2783).
//!
//! Devices exposing F03 carry a serio passthrough port — usually
//! a trackstick — whose buttons do not arrive in the F03 data
//! report at all: they ride in the F30 button report, bits 3..6,
//! and Linux `rmi_f03_overwrite_button` / `rmi_f03_commit_buttons`
//! splice them into the trackstick's PS/2 packet stream while
//! `rmi_f03_attention` drains passthrough RX bytes to the serio
//! port. NARF has no F03 code, so trackstick buttons on such
//! devices are lost entirely.
//!
//! This module is the routing decision, pure: given the F30
//! button byte, the platform `gpio_data` buttonpad/trackstick
//! configuration, and the passthrough byte stream state, it
//! decides which buttons belong to the touchpad, which to the
//! trackstick, and when passthrough bytes may be delivered.
//! The serio-port wiring slice consumes these decisions; the
//! bit ownership rules — the part that silently eats clicks
//! when wrong — are pinned here.

/// F30 button bits owned by the trackstick when F03 is present
/// (Linux: F30 buttons 3..6 route to the passthrough device).
pub const F03_TRACKSTICK_BUTTON_MASK: u8 = 0b0111_1000;
/// F30 button bits that always belong to the touchpad itself.
pub const F03_TOUCHPAD_BUTTON_MASK: u8 = 0b0000_0111;

/// Platform configuration for the F03/F30 button split
/// (`gpio_data` in Linux platform data).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct F03Config {
    /// F03 function present on this device.
    pub has_f03: bool,
    /// The passthrough device is a trackstick whose buttons
    /// ride F30 bits 3..6. When false, F03 is a plain serio
    /// passthrough and all F30 buttons stay with the touchpad.
    pub trackstick_buttons: bool,
    /// Touchpad is a buttonpad (integrated buttons): the
    /// touchpad's own buttons report as BTN_LEFT via the pad,
    /// which changes how bit 0 is committed.
    pub buttonpad: bool,
}

/// Button state after routing one F30 report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoutedButtons {
    /// Buttons committed to the touchpad device.
    pub touchpad: u8,
    /// Buttons committed to the trackstick device, already
    /// shifted down so bit 0 is the trackstick's left button.
    pub trackstick: u8,
    /// Whether the touchpad button state changed vs the
    /// previously committed state (evdev frame needed).
    pub touchpad_changed: bool,
    /// Whether the trackstick button state changed.
    pub trackstick_changed: bool,
}

/// Stateful router: remembers committed button state per device
/// so unchanged reports produce no evdev frames, and a device
/// that disappears mid-press gets its buttons released rather
/// than stuck.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct F03Router {
    config: F03Config,
    committed_touchpad: u8,
    committed_trackstick: u8,
    passthrough_open: bool,
}

impl F03Router {
    /// New router for `config`; passthrough starts closed
    /// (Linux drains pending RX on open, so bytes arriving
    /// before open are dropped, not queued).
    pub const fn new(config: F03Config) -> Self {
        Self {
            config,
            committed_touchpad: 0,
            committed_trackstick: 0,
            passthrough_open: false,
        }
    }

    /// Open the passthrough port. Returns how many stale RX
    /// bytes the caller must drain-and-drop first (Linux
    /// `rmi_f03_config` drains pending RX on open).
    pub fn open_passthrough(&mut self, pending_rx: usize) -> usize {
        self.passthrough_open = true;
        pending_rx
    }

    /// Close the passthrough port, releasing any trackstick
    /// buttons still committed so they cannot stick.
    pub fn close_passthrough(&mut self) -> RoutedButtons {
        self.passthrough_open = false;
        let released = self.committed_trackstick != 0;
        self.committed_trackstick = 0;
        RoutedButtons {
            touchpad: self.committed_touchpad,
            trackstick: 0,
            touchpad_changed: false,
            trackstick_changed: released,
        }
    }

    /// Whether passthrough RX bytes may be delivered to the
    /// serio consumer right now.
    pub const fn passthrough_deliverable(&self) -> bool {
        self.config.has_f03 && self.passthrough_open
    }

    /// Route one F30 button byte.
    ///
    /// Without F03, or with F03 but no trackstick buttons, the
    /// whole byte belongs to the touchpad. With trackstick
    /// buttons, bits 3..6 move to the trackstick (shifted to
    /// bit 0) and bits 0..2 stay; bit 7 is reserved and is
    /// dropped on both sides rather than inventing a button.
    pub fn route(&mut self, f30_buttons: u8) -> RoutedButtons {
        let (touchpad, trackstick) = if self.config.has_f03 && self.config.trackstick_buttons {
            (
                f30_buttons & F03_TOUCHPAD_BUTTON_MASK,
                (f30_buttons & F03_TRACKSTICK_BUTTON_MASK) >> 3,
            )
        } else {
            (f30_buttons & 0x7f, 0)
        };
        let routed = RoutedButtons {
            touchpad,
            trackstick,
            touchpad_changed: touchpad != self.committed_touchpad,
            trackstick_changed: trackstick != self.committed_trackstick,
        };
        self.committed_touchpad = touchpad;
        self.committed_trackstick = trackstick;
        routed
    }

    /// Whether the touchpad's bit 0 commits as an integrated
    /// buttonpad click rather than a discrete button.
    pub const fn buttonpad_click(&self, routed: &RoutedButtons) -> bool {
        self.config.buttonpad && routed.touchpad & 0x01 != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(has_f03: bool, trackstick: bool) -> F03Config {
        F03Config {
            has_f03,
            trackstick_buttons: trackstick,
            buttonpad: false,
        }
    }

    #[test]
    fn trackstick_bits_move_and_shift() {
        let mut router = F03Router::new(config(true, true));
        // Touchpad bit0 + trackstick bits 3 and 5.
        let routed = router.route(0b0010_1001);
        assert_eq!(routed.touchpad, 0b001);
        assert_eq!(routed.trackstick, 0b0101);
        assert!(routed.touchpad_changed && routed.trackstick_changed);
    }

    #[test]
    fn unchanged_report_produces_no_frame() {
        let mut router = F03Router::new(config(true, true));
        router.route(0b0000_1000);
        let routed = router.route(0b0000_1000);
        assert!(!routed.touchpad_changed && !routed.trackstick_changed);
    }

    #[test]
    fn without_trackstick_all_buttons_stay() {
        let mut router = F03Router::new(config(true, false));
        let routed = router.route(0b0111_1111);
        assert_eq!(routed.touchpad, 0b0111_1111);
        assert_eq!(routed.trackstick, 0);
        let mut router = F03Router::new(config(false, true));
        let routed = router.route(0b0011_0000);
        assert_eq!(routed.touchpad, 0b0011_0000);
        assert_eq!(routed.trackstick, 0);
    }

    #[test]
    fn reserved_bit7_dropped_both_sides() {
        let mut router = F03Router::new(config(true, true));
        let routed = router.route(0x80);
        assert_eq!(routed.touchpad, 0);
        assert_eq!(routed.trackstick, 0);
    }

    #[test]
    fn passthrough_open_drains_and_close_releases() {
        let mut router = F03Router::new(config(true, true));
        assert!(!router.passthrough_deliverable());
        assert_eq!(router.open_passthrough(7), 7);
        assert!(router.passthrough_deliverable());
        router.route(0b0000_1000);
        let released = router.close_passthrough();
        assert!(released.trackstick_changed);
        assert_eq!(released.trackstick, 0);
        assert!(!router.passthrough_deliverable());
    }

    #[test]
    fn buttonpad_click_decision() {
        let mut cfg = config(true, true);
        cfg.buttonpad = true;
        let mut router = F03Router::new(cfg);
        let routed = router.route(0b0000_0001);
        assert!(router.buttonpad_click(&routed));
        let routed = router.route(0b0000_0010);
        assert!(!router.buttonpad_click(&routed));
    }
}
