// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! HID multitouch two-stage pending-palm release (Refs #2807).
//!
//! When a contact is classified palm mid-touch, Linux does
//! not release it instantly: the slot enters a pending state
//! and is released on the next frame boundary if it is still
//! a palm, giving the classifier one frame to change its mind
//! and giving userspace a clean release frame instead of a
//! contact vanishing inside the frame that classified it.
//! The pending-palm slot mask transition is in flight
//! separately; this module is the release timing decision
//! that consumes the mask: which pending slots release this
//! frame, which stay pending, and which are reprieved.
//!
//! Pure over slot masks; the report wiring slice commits the
//! releases inside the frame-sync boundary.

/// Maximum slots tracked.
pub const MAX_PALM_SLOTS: usize = 16;
/// Frames a palm classification must persist before release.
/// One frame of grace, matching the Linux pending behaviour.
pub const PALM_PENDING_FRAMES: u8 = 1;

/// Per-slot pending-palm state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingPalmState {
    /// Frames each slot has been continuously palm-classified
    /// while down; 0 = not pending.
    pending_frames: [u8; MAX_PALM_SLOTS],
}

impl PendingPalmState {
    /// New state, nothing pending.
    pub const fn new() -> Self {
        Self {
            pending_frames: [0; MAX_PALM_SLOTS],
        }
    }

    /// Mask of slots currently pending release.
    pub fn pending_mask(&self) -> u32 {
        let mut mask = 0u32;
        for (slot, frames) in self.pending_frames.iter().enumerate() {
            if *frames > 0 {
                mask |= 1u32 << slot;
            }
        }
        mask
    }

    /// Advance one frame.
    ///
    /// `down_mask`: slots with a contact down this frame.
    /// `palm_mask`: slots classified palm this frame.
    /// Returns the mask of slots to release *this* frame:
    /// slots that were already pending and are still palm
    /// (or have vanished — a pending slot whose contact
    /// lifted releases immediately, it does not linger).
    /// Slots newly classified palm become pending and release
    /// next frame if still palm; slots reprieved (down, no
    /// longer palm) clear their pending state.
    pub fn advance_frame(&mut self, down_mask: u32, palm_mask: u32) -> u32 {
        let mut release = 0u32;
        for slot in 0..MAX_PALM_SLOTS {
            let bit = 1u32 << slot;
            let down = down_mask & bit != 0;
            let palm = palm_mask & bit != 0;
            if self.pending_frames[slot] > 0 {
                if !down || palm {
                    // Persisted (or vanished): release now.
                    if self.pending_frames[slot] > PALM_PENDING_FRAMES || !down {
                        release |= bit;
                        self.pending_frames[slot] = 0;
                        continue;
                    }
                    self.pending_frames[slot] += 1;
                    if self.pending_frames[slot] > PALM_PENDING_FRAMES {
                        release |= bit;
                        self.pending_frames[slot] = 0;
                    }
                } else {
                    // Reprieved: down and no longer palm.
                    self.pending_frames[slot] = 0;
                }
            } else if down && palm {
                self.pending_frames[slot] = 1;
            }
        }
        release
    }

    /// Release everything pending (suspend/transport error):
    /// returns the mask to release.
    pub fn release_all(&mut self) -> u32 {
        let mask = self.pending_mask();
        self.pending_frames = [0; MAX_PALM_SLOTS];
        mask
    }
}

impl Default for PendingPalmState {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn palm_releases_on_following_frame() {
        let mut state = PendingPalmState::new();
        // Frame 1: slot 0 classified palm: pending, no release.
        assert_eq!(state.advance_frame(0b1, 0b1), 0);
        assert_eq!(state.pending_mask(), 0b1);
        // Frame 2: still palm: release.
        assert_eq!(state.advance_frame(0b1, 0b1), 0b1);
        assert_eq!(state.pending_mask(), 0);
    }

    #[test]
    fn reprieved_contact_stays() {
        let mut state = PendingPalmState::default();
        state.advance_frame(0b1, 0b1);
        // Frame 2: confident again: reprieved, no release.
        assert_eq!(state.advance_frame(0b1, 0), 0);
        assert_eq!(state.pending_mask(), 0);
        // And it does not release later either.
        assert_eq!(state.advance_frame(0b1, 0), 0);
    }

    #[test]
    fn vanished_pending_contact_releases_immediately() {
        let mut state = PendingPalmState::new();
        state.advance_frame(0b11, 0b10);
        // Slot 1 lifted while pending.
        assert_eq!(state.advance_frame(0b01, 0), 0b10);
    }

    #[test]
    fn independent_slots() {
        let mut state = PendingPalmState::new();
        state.advance_frame(0b111, 0b101);
        // Slots 0 and 2 pending; slot 0 reprieved, slot 2 persists.
        assert_eq!(state.advance_frame(0b111, 0b100), 0b100);
        assert_eq!(state.pending_mask(), 0);
    }

    #[test]
    fn release_all_clears_pending() {
        let mut state = PendingPalmState::new();
        state.advance_frame(0b101, 0b101);
        assert_eq!(state.release_all(), 0b101);
        assert_eq!(state.pending_mask(), 0);
        assert_eq!(state.release_all(), 0);
    }
}
