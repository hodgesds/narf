// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! I2C-HID pump pause/resume generation fence (Refs #2817).
//!
//! Pausing the pump for suspend is not enough: a transfer that
//! was in flight when suspend began can complete after resume
//! and deliver a pre-suspend report against post-resume state —
//! a finger that was lifted during sleep reappears, or a stale
//! frame overwrites the fresh sync. The standard cure is a
//! generation fence: every pump cycle carries the generation
//! it started in, suspend/resume advances the generation, and
//! completions from an older generation are dropped and
//! counted instead of delivered.
//!
//! This module is that fence, pure: the pump state machine
//! (running / paused / draining), generation issuance, and the
//! completion admission decision. The pump wiring slice stamps
//! transfers with [`PumpFence::stamp`] and checks completions
//! with [`PumpFence::admit`].

/// Pump lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PumpState {
    /// Accepting and delivering reports.
    Running,
    /// Suspend quiesce in progress: no new transfers, draining
    /// in-flight ones.
    Draining,
    /// Suspended: pump fully paused.
    Paused,
}

/// What a completion may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompletionAdmission {
    /// Current generation, pump running: deliver the report.
    Deliver,
    /// Stale generation (started before suspend/resume): drop
    /// and count; never deliver against new state.
    DropStale,
    /// Pump is draining/paused: drop; the report predates the
    /// suspend boundary even if its generation matches.
    DropPaused,
}

/// Generation fence + pump state for one device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PumpFence {
    state: PumpState,
    generation: u32,
    in_flight: u32,
    /// Completions dropped as stale (diagnostic).
    pub dropped_stale: u32,
    /// Completions dropped while paused (diagnostic).
    pub dropped_paused: u32,
}

impl PumpFence {
    /// New fence: running, generation 0.
    pub const fn new() -> Self {
        Self {
            state: PumpState::Running,
            generation: 0,
            in_flight: 0,
            dropped_stale: 0,
            dropped_paused: 0,
        }
    }

    /// Current state.
    pub const fn state(&self) -> PumpState {
        self.state
    }

    /// Current generation.
    pub const fn generation(&self) -> u32 {
        self.generation
    }

    /// Transfers currently in flight.
    pub const fn in_flight(&self) -> u32 {
        self.in_flight
    }

    /// Stamp a new transfer with the current generation.
    /// `None` when the pump is not running — starting a
    /// transfer while draining/paused is exactly the race the
    /// fence exists to prevent.
    pub fn stamp(&mut self) -> Option<u32> {
        if self.state != PumpState::Running {
            return None;
        }
        self.in_flight = self.in_flight.saturating_add(1);
        Some(self.generation)
    }

    /// Begin suspend quiesce: running -> draining. Returns
    /// false when not running (double-suspend is a caller bug,
    /// reported rather than silently absorbed).
    pub fn begin_drain(&mut self) -> bool {
        if self.state != PumpState::Running {
            return false;
        }
        self.state = PumpState::Draining;
        true
    }

    /// Finish quiesce: draining -> paused, advancing the
    /// generation so every pre-suspend stamp is stale from
    /// here on, including ones still in flight.
    pub fn finish_pause(&mut self) -> bool {
        if self.state != PumpState::Draining {
            return false;
        }
        self.state = PumpState::Paused;
        self.generation = self.generation.wrapping_add(1);
        true
    }

    /// Resume: paused -> running in the new generation.
    /// In-flight stragglers from before suspend remain fenced
    /// by their old stamp.
    pub fn resume(&mut self) -> bool {
        if self.state != PumpState::Paused {
            return false;
        }
        self.state = PumpState::Running;
        true
    }

    /// Admit or drop a completion stamped `stamp`.
    pub fn admit(&mut self, stamp: u32) -> CompletionAdmission {
        self.in_flight = self.in_flight.saturating_sub(1);
        if stamp != self.generation {
            self.dropped_stale = self.dropped_stale.saturating_add(1);
            return CompletionAdmission::DropStale;
        }
        if self.state != PumpState::Running {
            self.dropped_paused = self.dropped_paused.saturating_add(1);
            return CompletionAdmission::DropPaused;
        }
        CompletionAdmission::Deliver
    }

    /// Whether the drain is complete (nothing in flight).
    pub const fn drained(&self) -> bool {
        self.in_flight == 0
    }
}

impl Default for PumpFence {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn running_pump_stamps_and_delivers() {
        let mut fence = PumpFence::new();
        let stamp = fence.stamp().unwrap();
        assert_eq!(fence.in_flight(), 1);
        assert_eq!(fence.admit(stamp), CompletionAdmission::Deliver);
        assert!(fence.drained());
    }

    #[test]
    fn suspend_cycle_fences_stragglers() {
        let mut fence = PumpFence::new();
        let stale = fence.stamp().unwrap();
        assert!(fence.begin_drain());
        // No new transfers while draining.
        assert_eq!(fence.stamp(), None);
        assert!(fence.finish_pause());
        assert_eq!(fence.generation(), 1);
        assert!(fence.resume());
        // The pre-suspend completion arrives after resume.
        assert_eq!(fence.admit(stale), CompletionAdmission::DropStale);
        assert_eq!(fence.dropped_stale, 1);
        // Fresh transfers deliver normally.
        let fresh = fence.stamp().unwrap();
        assert_eq!(fence.admit(fresh), CompletionAdmission::Deliver);
    }

    #[test]
    fn completion_while_paused_dropped() {
        let mut fence = PumpFence::new();
        assert!(fence.begin_drain());
        assert!(fence.finish_pause());
        // Stamp from the new generation cannot exist yet, but a
        // forged/current stamp while paused still drops.
        assert_eq!(
            fence.admit(fence.generation()),
            CompletionAdmission::DropPaused
        );
        assert_eq!(fence.dropped_paused, 1);
    }

    #[test]
    fn lifecycle_transitions_are_checked() {
        let mut fence = PumpFence::default();
        assert_eq!(fence.state(), PumpState::Running);
        assert!(!fence.finish_pause());
        assert!(!fence.resume());
        assert!(fence.begin_drain());
        assert!(!fence.begin_drain());
        assert!(fence.finish_pause());
        assert!(!fence.begin_drain());
        assert!(fence.resume());
        assert_eq!(fence.state(), PumpState::Running);
    }

    #[test]
    fn generation_wraps_without_panicking() {
        let mut fence = PumpFence::new();
        fence.generation = u32::MAX;
        fence.begin_drain();
        fence.finish_pause();
        assert_eq!(fence.generation(), 0);
    }
}
