// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! HID multitouch transport-error state recovery (Refs #2806).
//!
//! When the transport errors or the controller recovers, the
//! hid-mt driver drops state silently: slots that were live
//! stay live in evdev forever (stuck fingers), or vanish
//! without release frames, and the next real frame is applied
//! on top of a slot table that no longer matches the device.
//! Linux HID core resets the device and the MT layer re-syncs
//! from a clean slate.
//!
//! This module is the recovery decision: given what failed and
//! what was live, it renders the exact teardown — which slots
//! to release, whether buttons and tool state must be
//! committed as released, whether the device needs a reset
//! before the pump restarts, and how many consecutive failures
//! turn a recoverable error into an unbind. Pure, so the
//! stuck-finger cases are pinned in tests.

/// What went wrong at the transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransportFault {
    /// Single report failed to decode; transport healthy.
    BadReport,
    /// Transfer error (timeout/stall); endpoint may recover.
    TransferError,
    /// Device reset itself (firmware watchdog, brown-out).
    DeviceReset,
    /// Controller recovery epoch changed; binding is stale.
    ControllerRecovery,
    /// Device disconnected.
    Disconnect,
}

/// Live state at the moment of the fault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiveState {
    /// Bitmask of live slots (bit n = slot n down).
    pub live_slots: u32,
    /// Buttons currently committed as pressed.
    pub buttons: u8,
    /// Tool (finger/pen/palm) currently committed.
    pub tool_down: bool,
}

/// The rendered recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryPlan {
    /// Slots to commit as released, as a bitmask.
    pub release_slots: u32,
    /// Commit all buttons released.
    pub release_buttons: bool,
    /// Commit tool-up.
    pub release_tool: bool,
    /// Reset the device before restarting the pump.
    pub reset_device: bool,
    /// Restart the pump after recovery.
    pub restart_pump: bool,
    /// Unbind entirely; no restart.
    pub unbind: bool,
}

/// Consecutive transfer errors tolerated before unbind.
pub const MAX_CONSECUTIVE_TRANSFER_ERRORS: u32 = 8;

/// Stateful recovery policy: counts consecutive transfer
/// errors so a flapping endpoint eventually unbinds instead
/// of resetting forever.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransportRecovery {
    consecutive_transfer_errors: u32,
    /// Total faults seen (diagnostic).
    pub total_faults: u32,
}

impl TransportRecovery {
    /// New policy, no faults recorded.
    pub const fn new() -> Self {
        Self {
            consecutive_transfer_errors: 0,
            total_faults: 0,
        }
    }

    /// A clean frame arrived: the error streak ends.
    pub fn on_clean_frame(&mut self) {
        self.consecutive_transfer_errors = 0;
    }

    /// Decide recovery for `fault` against `live` state.
    ///
    /// Invariants:
    /// - every fault that invalidates device state releases
    ///   exactly the live slots, buttons, and tool — nothing
    ///   sticks, nothing phantom-releases;
    /// - a bad report alone changes nothing (the next frame
    ///   re-syncs); it is counted, not acted on;
    /// - disconnect and controller recovery unbind;
    /// - transfer errors reset-and-restart until the streak
    ///   budget is exhausted, then unbind.
    pub fn on_fault(&mut self, fault: TransportFault, live: LiveState) -> RecoveryPlan {
        self.total_faults = self.total_faults.saturating_add(1);
        let release_all = RecoveryPlan {
            release_slots: live.live_slots,
            release_buttons: live.buttons != 0,
            release_tool: live.tool_down,
            reset_device: false,
            restart_pump: false,
            unbind: false,
        };
        match fault {
            TransportFault::BadReport => RecoveryPlan {
                release_slots: 0,
                release_buttons: false,
                release_tool: false,
                reset_device: false,
                restart_pump: true,
                unbind: false,
            },
            TransportFault::DeviceReset => RecoveryPlan {
                reset_device: true,
                restart_pump: true,
                ..release_all
            },
            TransportFault::TransferError => {
                self.consecutive_transfer_errors =
                    self.consecutive_transfer_errors.saturating_add(1);
                if self.consecutive_transfer_errors > MAX_CONSECUTIVE_TRANSFER_ERRORS {
                    RecoveryPlan {
                        unbind: true,
                        ..release_all
                    }
                } else {
                    RecoveryPlan {
                        reset_device: true,
                        restart_pump: true,
                        ..release_all
                    }
                }
            }
            TransportFault::ControllerRecovery | TransportFault::Disconnect => RecoveryPlan {
                unbind: true,
                ..release_all
            },
        }
    }
}

impl Default for TransportRecovery {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn live() -> LiveState {
        LiveState {
            live_slots: 0b101,
            buttons: 0x01,
            tool_down: true,
        }
    }

    #[test]
    fn bad_report_changes_nothing_but_counts() {
        let mut recovery = TransportRecovery::new();
        let plan = recovery.on_fault(TransportFault::BadReport, live());
        assert_eq!(plan.release_slots, 0);
        assert!(!plan.release_buttons && !plan.release_tool);
        assert!(plan.restart_pump && !plan.unbind && !plan.reset_device);
        assert_eq!(recovery.total_faults, 1);
    }

    #[test]
    fn device_reset_releases_exactly_what_was_live() {
        let mut recovery = TransportRecovery::new();
        let plan = recovery.on_fault(TransportFault::DeviceReset, live());
        assert_eq!(plan.release_slots, 0b101);
        assert!(plan.release_buttons && plan.release_tool);
        assert!(plan.reset_device && plan.restart_pump && !plan.unbind);
    }

    #[test]
    fn nothing_live_nothing_released() {
        let mut recovery = TransportRecovery::new();
        let idle = LiveState {
            live_slots: 0,
            buttons: 0,
            tool_down: false,
        };
        let plan = recovery.on_fault(TransportFault::DeviceReset, idle);
        assert_eq!(plan.release_slots, 0);
        assert!(!plan.release_buttons && !plan.release_tool);
    }

    #[test]
    fn transfer_error_streak_eventually_unbinds() {
        let mut recovery = TransportRecovery::new();
        for _ in 0..MAX_CONSECUTIVE_TRANSFER_ERRORS {
            let plan = recovery.on_fault(TransportFault::TransferError, live());
            assert!(plan.restart_pump && !plan.unbind);
        }
        let plan = recovery.on_fault(TransportFault::TransferError, live());
        assert!(plan.unbind && !plan.restart_pump);
        assert_eq!(plan.release_slots, 0b101);
    }

    #[test]
    fn clean_frame_resets_streak() {
        let mut recovery = TransportRecovery::new();
        for _ in 0..MAX_CONSECUTIVE_TRANSFER_ERRORS {
            recovery.on_fault(TransportFault::TransferError, live());
        }
        recovery.on_clean_frame();
        let plan = recovery.on_fault(TransportFault::TransferError, live());
        assert!(plan.restart_pump && !plan.unbind);
    }

    #[test]
    fn disconnect_and_controller_recovery_unbind_with_release() {
        for fault in [
            TransportFault::Disconnect,
            TransportFault::ControllerRecovery,
        ] {
            let mut recovery = TransportRecovery::default();
            let plan = recovery.on_fault(fault, live());
            assert!(plan.unbind && !plan.restart_pump);
            assert_eq!(plan.release_slots, 0b101);
            assert!(plan.release_buttons && plan.release_tool);
        }
    }
}
