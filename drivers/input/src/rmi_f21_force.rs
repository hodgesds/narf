// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! RMI F21 force-click decode with hysteresis (Refs #2783).
//!
//! F21 is the force sensor under a clickpad: Linux `rmi_f21.c`
//! probes the function, sets the force-click capability, and
//! its attention handler reports a key when the measured force
//! crosses the click threshold. NARF has no F21 handling, so
//! force-click pads either never click or click through some
//! other path with no force semantics at all.
//!
//! A bare threshold compare chatters: force hovering at the
//! threshold toggles the key every scan. This module is the
//! decode + decision: it unpacks the F21 data report (force
//! value plus status bits), applies press/release hysteresis
//! around the configured threshold, debounces single-scan
//! spikes, and emits key edges only. The attention-handler
//! wiring slice feeds it reports and commits the edges to
//! evdev; the threshold arithmetic — the part users feel as
//! double-clicks — is pinned here.

/// F21 status bit: force data valid this scan.
pub const F21_STATUS_VALID: u8 = 1 << 0;
/// F21 status bit: sensor saturated (force at or above the
/// measurable ceiling; treat as maximum force, not as zero).
pub const F21_STATUS_SATURATED: u8 = 1 << 1;
/// F21 status bit: baseline calibration in progress; force
/// readings are not yet trustworthy.
pub const F21_STATUS_CALIBRATING: u8 = 1 << 2;

/// One decoded F21 data report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct F21Report {
    /// Raw force value, 12-bit range `0..=4095`.
    pub force: u16,
    /// Status bits as reported.
    pub status: u8,
}

/// Decode an F21 data report: little-endian 12-bit force in the
/// first two bytes, status in the third. Short reports are
/// rejected rather than zero-padded — a padded zero reads as
/// "force released" and would drop a held click.
pub fn decode_f21_report(bytes: &[u8]) -> Option<F21Report> {
    if bytes.len() < 3 {
        return None;
    }
    let force = u16::from_le_bytes([bytes[0], bytes[1]]) & 0x0fff;
    Some(F21Report {
        force,
        status: bytes[2],
    })
}

/// Force-click tuning from platform data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct F21Config {
    /// Force at or above which a press registers.
    pub press_threshold: u16,
    /// Force at or below which a press releases. Must be below
    /// `press_threshold`; the gap is the hysteresis band.
    pub release_threshold: u16,
    /// Consecutive scans above threshold required to press
    /// (spike rejection). 1 disables debouncing.
    pub press_scans: u8,
}

impl F21Config {
    /// Default tuning: press at half scale, release at 3/8
    /// scale, two-scan debounce.
    pub const DEFAULT: Self = Self {
        press_threshold: 2048,
        release_threshold: 1536,
        press_scans: 2,
    };

    /// Whether the tuning is usable: thresholds ordered, inside
    /// the 12-bit range, debounce at least one scan.
    pub const fn is_valid(&self) -> bool {
        self.release_threshold < self.press_threshold
            && self.press_threshold <= 0x0fff
            && self.press_scans >= 1
    }
}

/// Key edge emitted by the decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForceEdge {
    /// No state change this scan.
    None,
    /// Force-click pressed.
    Pressed,
    /// Force-click released.
    Released,
}

/// Stateful force-click decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct F21ForceClick {
    config: F21Config,
    pressed: bool,
    above_scans: u8,
}

impl F21ForceClick {
    /// New decision in the released state. Invalid tuning falls
    /// back to [`F21Config::DEFAULT`] rather than leaving the
    /// pad clickless or permanently pressed.
    pub fn new(config: F21Config) -> Self {
        Self {
            config: if config.is_valid() {
                config
            } else {
                F21Config::DEFAULT
            },
            pressed: false,
            above_scans: 0,
        }
    }

    /// Whether the click is currently held.
    pub const fn is_pressed(&self) -> bool {
        self.pressed
    }

    /// Feed one decoded report, returning the key edge.
    ///
    /// Invalid or calibrating scans hold the current state:
    /// dropping a held click because one scan was unusable is
    /// worse than holding it one scan longer. Saturated scans
    /// count as maximum force.
    pub fn feed(&mut self, report: F21Report) -> ForceEdge {
        if report.status & F21_STATUS_VALID == 0 || report.status & F21_STATUS_CALIBRATING != 0 {
            return ForceEdge::None;
        }
        let force = if report.status & F21_STATUS_SATURATED != 0 {
            0x0fff
        } else {
            report.force.min(0x0fff)
        };
        if self.pressed {
            if force <= self.config.release_threshold {
                self.pressed = false;
                self.above_scans = 0;
                return ForceEdge::Released;
            }
            return ForceEdge::None;
        }
        if force >= self.config.press_threshold {
            self.above_scans = self.above_scans.saturating_add(1);
            if self.above_scans >= self.config.press_scans {
                self.pressed = true;
                self.above_scans = 0;
                return ForceEdge::Pressed;
            }
        } else {
            self.above_scans = 0;
        }
        ForceEdge::None
    }

    /// Force-release (suspend, unbind): returns the edge the
    /// caller must commit so the key cannot stick.
    pub fn force_release(&mut self) -> ForceEdge {
        self.above_scans = 0;
        if self.pressed {
            self.pressed = false;
            ForceEdge::Released
        } else {
            ForceEdge::None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(force: u16) -> F21Report {
        F21Report {
            force,
            status: F21_STATUS_VALID,
        }
    }

    #[test]
    fn decode_masks_to_12_bits_and_rejects_short() {
        let decoded = decode_f21_report(&[0xff, 0xff, F21_STATUS_VALID]).unwrap();
        assert_eq!(decoded.force, 0x0fff);
        assert_eq!(decode_f21_report(&[0x01, 0x02]), None);
        let decoded = decode_f21_report(&[0x00, 0x08, 0x01, 0x99]).unwrap();
        assert_eq!(decoded.force, 0x800);
    }

    #[test]
    fn press_needs_debounce_scans() {
        let mut click = F21ForceClick::new(F21Config::DEFAULT);
        assert_eq!(click.feed(report(3000)), ForceEdge::None);
        assert_eq!(click.feed(report(3000)), ForceEdge::Pressed);
        assert!(click.is_pressed());
    }

    #[test]
    fn single_spike_does_not_press() {
        let mut click = F21ForceClick::new(F21Config::DEFAULT);
        assert_eq!(click.feed(report(4095)), ForceEdge::None);
        assert_eq!(click.feed(report(0)), ForceEdge::None);
        assert_eq!(click.feed(report(4095)), ForceEdge::None);
        assert!(!click.is_pressed());
    }

    #[test]
    fn hysteresis_band_holds_press() {
        let mut click = F21ForceClick::new(F21Config::DEFAULT);
        click.feed(report(3000));
        click.feed(report(3000));
        // Inside the band (1536 < force < 2048): hold.
        assert_eq!(click.feed(report(1800)), ForceEdge::None);
        assert!(click.is_pressed());
        assert_eq!(click.feed(report(1536)), ForceEdge::Released);
    }

    #[test]
    fn invalid_and_calibrating_scans_hold_state() {
        let mut click = F21ForceClick::new(F21Config::DEFAULT);
        click.feed(report(3000));
        click.feed(report(3000));
        let invalid = F21Report {
            force: 0,
            status: 0,
        };
        assert_eq!(click.feed(invalid), ForceEdge::None);
        assert!(click.is_pressed());
        let calibrating = F21Report {
            force: 0,
            status: F21_STATUS_VALID | F21_STATUS_CALIBRATING,
        };
        assert_eq!(click.feed(calibrating), ForceEdge::None);
        assert!(click.is_pressed());
    }

    #[test]
    fn saturation_counts_as_max_force() {
        let mut config = F21Config::DEFAULT;
        config.press_scans = 1;
        let mut click = F21ForceClick::new(config);
        let saturated = F21Report {
            force: 0,
            status: F21_STATUS_VALID | F21_STATUS_SATURATED,
        };
        assert_eq!(click.feed(saturated), ForceEdge::Pressed);
    }

    #[test]
    fn invalid_config_falls_back_and_force_release() {
        let bad = F21Config {
            press_threshold: 100,
            release_threshold: 200,
            press_scans: 0,
        };
        assert!(!bad.is_valid());
        let mut click = F21ForceClick::new(bad);
        click.feed(report(3000));
        click.feed(report(3000));
        assert!(click.is_pressed());
        assert_eq!(click.force_release(), ForceEdge::Released);
        assert_eq!(click.force_release(), ForceEdge::None);
    }
}
