// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! HID multitouch BTN_TOOL finger-count decision (Refs #2808).
//!
//! Reporting gaps in hid-mt include BTN_TOOL: evdev consumers
//! (libinput tap-to-click, clickfinger) key off BTN_TOOL_FINGER
//! / DOUBLETAP / TRIPLETAP / QUADTAP / QUINTTAP to know how
//! many fingers are on the pad, and the transitions must be
//! exact — exactly one of the count buttons is down at a time,
//! and moving 1->2 fingers releases FINGER and presses
//! DOUBLETAP in the same frame. NARF reports none of them.
//!
//! This module is the decision: given the live finger count
//! per frame (palms and pens excluded — they have their own
//! BTN_TOOL bits), it renders the button state and the edges
//! to commit. Counts above five saturate at QUINTTAP, matching
//! Linux `input_mt_report_finger_count`. The evdev wiring slice
//! commits the edges inside the frame-sync boundary.

/// Finger-count button reported to evdev.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FingerCountButton {
    /// BTN_TOOL_FINGER (1 finger).
    Finger,
    /// BTN_TOOL_DOUBLETAP (2).
    Doubletap,
    /// BTN_TOOL_TRIPLETAP (3).
    Tripletap,
    /// BTN_TOOL_QUADTAP (4).
    Quadtap,
    /// BTN_TOOL_QUINTTAP (5 or more).
    Quinttap,
}

impl FingerCountButton {
    /// Button for a live finger count; `None` for zero.
    pub const fn for_count(count: u32) -> Option<Self> {
        match count {
            0 => None,
            1 => Some(Self::Finger),
            2 => Some(Self::Doubletap),
            3 => Some(Self::Tripletap),
            4 => Some(Self::Quadtap),
            _ => Some(Self::Quinttap),
        }
    }

    /// evdev key code (linux/input-event-codes.h).
    pub const fn evdev_code(self) -> u16 {
        match self {
            Self::Finger => 0x145,
            Self::Doubletap => 0x14d,
            Self::Tripletap => 0x14e,
            Self::Quadtap => 0x14f,
            Self::Quinttap => 0x150,
        }
    }
}

/// Edges to commit for one frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BtnToolCommit {
    /// Button to release, if the count changed away from it.
    pub release: Option<FingerCountButton>,
    /// Button to press, if the count changed to it.
    pub press: Option<FingerCountButton>,
    /// Button down after this frame.
    pub down: Option<FingerCountButton>,
}

impl BtnToolCommit {
    /// Whether this frame changes any BTN_TOOL state.
    pub const fn changed(&self) -> bool {
        self.release.is_some() || self.press.is_some()
    }
}

/// Stateful BTN_TOOL decision across frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BtnToolState {
    down: Option<FingerCountButton>,
    /// Highest simultaneous finger count seen (diagnostic for
    /// tap-to-click tuning).
    pub peak_fingers: u32,
}

impl BtnToolState {
    /// New state, no fingers down.
    pub const fn new() -> Self {
        Self {
            down: None,
            peak_fingers: 0,
        }
    }

    /// Button currently committed as down.
    pub const fn down(&self) -> Option<FingerCountButton> {
        self.down
    }

    /// Commit one frame's live finger count.
    ///
    /// `fingers` counts finger-tool contacts only; the caller
    /// excludes palms/pens (their BTN_TOOL bits are separate).
    /// Same-count frames commit nothing.
    pub fn commit(&mut self, fingers: u32) -> BtnToolCommit {
        if fingers > self.peak_fingers {
            self.peak_fingers = fingers;
        }
        let target = FingerCountButton::for_count(fingers);
        if target == self.down {
            return BtnToolCommit {
                release: None,
                press: None,
                down: self.down,
            };
        }
        let commit = BtnToolCommit {
            release: self.down,
            press: target,
            down: target,
        };
        self.down = target;
        commit
    }

    /// Release all (suspend, transport error, unbind).
    pub fn release_all(&mut self) -> BtnToolCommit {
        self.commit(0)
    }
}

impl Default for BtnToolState {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn count_to_button_mapping_saturates() {
        assert_eq!(FingerCountButton::for_count(0), None);
        assert_eq!(
            FingerCountButton::for_count(1),
            Some(FingerCountButton::Finger)
        );
        assert_eq!(
            FingerCountButton::for_count(2),
            Some(FingerCountButton::Doubletap)
        );
        assert_eq!(
            FingerCountButton::for_count(5),
            Some(FingerCountButton::Quinttap)
        );
        assert_eq!(
            FingerCountButton::for_count(10),
            Some(FingerCountButton::Quinttap)
        );
    }

    #[test]
    fn transitions_release_old_press_new_same_frame() {
        let mut state = BtnToolState::new();
        let commit = state.commit(1);
        assert_eq!(commit.press, Some(FingerCountButton::Finger));
        assert_eq!(commit.release, None);
        let commit = state.commit(2);
        assert_eq!(commit.release, Some(FingerCountButton::Finger));
        assert_eq!(commit.press, Some(FingerCountButton::Doubletap));
        assert!(commit.changed());
        assert_eq!(state.down(), Some(FingerCountButton::Doubletap));
    }

    #[test]
    fn same_count_commits_nothing() {
        let mut state = BtnToolState::new();
        state.commit(3);
        let commit = state.commit(3);
        assert!(!commit.changed());
        assert_eq!(commit.down, Some(FingerCountButton::Tripletap));
        // 6 and 7 fingers are both QUINTTAP: no churn.
        state.commit(6);
        assert!(!state.commit(7).changed());
    }

    #[test]
    fn release_all_and_peak_tracking() {
        let mut state = BtnToolState::default();
        state.commit(4);
        assert_eq!(state.peak_fingers, 4);
        let commit = state.release_all();
        assert_eq!(commit.release, Some(FingerCountButton::Quadtap));
        assert_eq!(commit.press, None);
        assert_eq!(state.down(), None);
        assert!(!state.release_all().changed());
    }

    #[test]
    fn evdev_codes_match_linux() {
        assert_eq!(FingerCountButton::Finger.evdev_code(), 0x145);
        assert_eq!(FingerCountButton::Doubletap.evdev_code(), 0x14d);
        assert_eq!(FingerCountButton::Quinttap.evdev_code(), 0x150);
    }
}
