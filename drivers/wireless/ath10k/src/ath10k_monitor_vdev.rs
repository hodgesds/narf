// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! ath10k monitor vdev lifecycle state machine (Refs #2981).
//!
//! The monitor vdev create/delete WMI builders exist; the
//! lifecycle around them does not. A monitor vdev has a strict
//! ordering against the station vdev sharing the radio: the
//! monitor vdev may only start when the channel context is
//! compatible, deleting it while capture is draining loses
//! frames silently, and a firmware restart invalidates every
//! vdev ID — recreating with a stale ID is how monitor mode
//! wedges the radio. Linux ath10k tracks vdev state through
//! start/stop/delete with firmware-restart recovery.
//!
//! This module is that lifecycle, pure: states, legal
//! transitions, and the obligations each transition carries
//! (drain capture, release channel context, re-create after
//! restart). The WMI wiring slice executes transitions; it
//! cannot invent an illegal one.

/// Monitor vdev lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MonitorVdevState {
    /// No monitor vdev exists.
    Absent,
    /// Create issued, awaiting firmware confirmation.
    Creating,
    /// Created but not started (channel not yet bound).
    Created,
    /// Started: capturing on the bound channel.
    Started,
    /// Stop issued, draining capture queue.
    Stopping,
    /// Delete issued, awaiting confirmation.
    Deleting,
    /// Firmware restarted: vdev ID invalid, must re-create.
    Invalidated,
}

/// Events driving the lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MonitorVdevEvent {
    /// Request monitor vdev creation.
    Create,
    /// Firmware confirmed creation.
    CreateConfirmed,
    /// Bind channel and start capture.
    Start,
    /// Request stop (leave monitor mode / channel change).
    Stop,
    /// Capture queue drained after stop.
    Drained,
    /// Request deletion.
    Delete,
    /// Firmware confirmed deletion.
    DeleteConfirmed,
    /// Firmware restarted; all vdev IDs invalid.
    FirmwareRestart,
    /// Creation/start failed in firmware.
    Failed,
}

/// Obligations a transition carries for the wiring slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransitionObligations {
    /// Issue WMI vdev create.
    pub issue_create: bool,
    /// Issue WMI vdev start (channel bind).
    pub issue_start: bool,
    /// Issue WMI vdev stop.
    pub issue_stop: bool,
    /// Issue WMI vdev delete.
    pub issue_delete: bool,
    /// Drain the capture queue before proceeding.
    pub drain_capture: bool,
    /// Release the channel context reference.
    pub release_channel_ctx: bool,
}

impl TransitionObligations {
    /// No obligations.
    pub const NONE: Self = Self {
        issue_create: false,
        issue_start: false,
        issue_stop: false,
        issue_delete: false,
        drain_capture: false,
        release_channel_ctx: false,
    };
}

/// Why a transition was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VdevTransitionError {
    /// Event not legal in the current state.
    IllegalTransition {
        /// State the vdev was in.
        state: MonitorVdevState,
        /// Event attempted.
        event: MonitorVdevEvent,
    },
}

/// The lifecycle machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MonitorVdev {
    state: MonitorVdevState,
    /// Firmware vdev ID, valid in Created/Started/Stopping.
    vdev_id: Option<u8>,
    /// Restarts survived (diagnostic).
    pub restarts: u32,
}

impl MonitorVdev {
    /// New machine: no vdev.
    pub const fn new() -> Self {
        Self {
            state: MonitorVdevState::Absent,
            vdev_id: None,
            restarts: 0,
        }
    }

    /// Current state.
    pub const fn state(&self) -> MonitorVdevState {
        self.state
    }

    /// Firmware vdev ID when one is valid.
    pub const fn vdev_id(&self) -> Option<u8> {
        self.vdev_id
    }

    /// Whether capture may be delivered right now.
    pub const fn capturing(&self) -> bool {
        matches!(self.state, MonitorVdevState::Started)
    }

    /// Apply one event. `assigned_id` is the firmware vdev ID
    /// on CreateConfirmed; ignored otherwise.
    pub fn apply(
        &mut self,
        event: MonitorVdevEvent,
        assigned_id: Option<u8>,
    ) -> Result<TransitionObligations, VdevTransitionError> {
        use MonitorVdevEvent as E;
        use MonitorVdevState as S;
        let illegal = Err(VdevTransitionError::IllegalTransition {
            state: self.state,
            event,
        });
        let mut obligations = TransitionObligations::NONE;
        match (self.state, event) {
            (S::Absent, E::Create) | (S::Invalidated, E::Create) => {
                self.state = S::Creating;
                obligations.issue_create = true;
            }
            (S::Creating, E::CreateConfirmed) => {
                self.state = S::Created;
                self.vdev_id = assigned_id;
            }
            (S::Creating, E::Failed) => {
                self.state = S::Absent;
                self.vdev_id = None;
            }
            (S::Created, E::Start) => {
                self.state = S::Started;
                obligations.issue_start = true;
            }
            (S::Created, E::Delete) => {
                self.state = S::Deleting;
                obligations.issue_delete = true;
            }
            (S::Started, E::Stop) => {
                self.state = S::Stopping;
                obligations.issue_stop = true;
                obligations.drain_capture = true;
            }
            (S::Stopping, E::Drained) => {
                self.state = S::Created;
                obligations.release_channel_ctx = true;
            }
            (S::Deleting, E::DeleteConfirmed) => {
                self.state = S::Absent;
                self.vdev_id = None;
            }
            (S::Deleting, E::Failed) => {
                // Delete failed: vdev may still exist in
                // firmware; return to Created so a retry is
                // possible instead of leaking the ID.
                self.state = S::Created;
            }
            (_, E::FirmwareRestart) => {
                if self.state != S::Absent {
                    self.state = S::Invalidated;
                    self.vdev_id = None;
                    self.restarts = self.restarts.saturating_add(1);
                    obligations.release_channel_ctx = true;
                }
            }
            _ => return illegal,
        }
        Ok(obligations)
    }
}

impl Default for MonitorVdev {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn started() -> MonitorVdev {
        let mut vdev = MonitorVdev::new();
        vdev.apply(MonitorVdevEvent::Create, None).unwrap();
        vdev.apply(MonitorVdevEvent::CreateConfirmed, Some(3))
            .unwrap();
        vdev.apply(MonitorVdevEvent::Start, None).unwrap();
        vdev
    }

    #[test]
    fn happy_lifecycle() {
        let mut vdev = started();
        assert!(vdev.capturing());
        assert_eq!(vdev.vdev_id(), Some(3));
        let obligations = vdev.apply(MonitorVdevEvent::Stop, None).unwrap();
        assert!(obligations.issue_stop && obligations.drain_capture);
        let obligations = vdev.apply(MonitorVdevEvent::Drained, None).unwrap();
        assert!(obligations.release_channel_ctx);
        assert_eq!(vdev.state(), MonitorVdevState::Created);
        vdev.apply(MonitorVdevEvent::Delete, None).unwrap();
        vdev.apply(MonitorVdevEvent::DeleteConfirmed, None).unwrap();
        assert_eq!(vdev.state(), MonitorVdevState::Absent);
        assert_eq!(vdev.vdev_id(), None);
    }

    #[test]
    fn illegal_transitions_refused() {
        let mut vdev = MonitorVdev::default();
        assert!(matches!(
            vdev.apply(MonitorVdevEvent::Start, None),
            Err(VdevTransitionError::IllegalTransition { .. })
        ));
        let mut vdev = started();
        // Delete while started: must stop first.
        assert!(vdev.apply(MonitorVdevEvent::Delete, None).is_err());
        assert!(vdev.capturing());
    }

    #[test]
    fn firmware_restart_invalidates_and_recreate_works() {
        let mut vdev = started();
        let obligations = vdev.apply(MonitorVdevEvent::FirmwareRestart, None).unwrap();
        assert!(obligations.release_channel_ctx);
        assert_eq!(vdev.state(), MonitorVdevState::Invalidated);
        assert_eq!(vdev.vdev_id(), None);
        assert_eq!(vdev.restarts, 1);
        vdev.apply(MonitorVdevEvent::Create, None).unwrap();
        vdev.apply(MonitorVdevEvent::CreateConfirmed, Some(4))
            .unwrap();
        assert_eq!(vdev.vdev_id(), Some(4));
    }

    #[test]
    fn restart_with_no_vdev_is_noop() {
        let mut vdev = MonitorVdev::new();
        let obligations = vdev.apply(MonitorVdevEvent::FirmwareRestart, None).unwrap();
        assert_eq!(obligations, TransitionObligations::NONE);
        assert_eq!(vdev.state(), MonitorVdevState::Absent);
    }

    #[test]
    fn failed_create_and_delete_recover() {
        let mut vdev = MonitorVdev::new();
        vdev.apply(MonitorVdevEvent::Create, None).unwrap();
        vdev.apply(MonitorVdevEvent::Failed, None).unwrap();
        assert_eq!(vdev.state(), MonitorVdevState::Absent);
        let mut vdev = started();
        vdev.apply(MonitorVdevEvent::Stop, None).unwrap();
        vdev.apply(MonitorVdevEvent::Drained, None).unwrap();
        vdev.apply(MonitorVdevEvent::Delete, None).unwrap();
        vdev.apply(MonitorVdevEvent::Failed, None).unwrap();
        assert_eq!(vdev.state(), MonitorVdevState::Created);
        assert_eq!(vdev.vdev_id(), Some(3));
    }
}
