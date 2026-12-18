// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! rtw88 monitor-mode set_iftype transition (Refs #2979).
//!
//! The capture gate and mode advertisement landed; the
//! set_iftype wiring remains: actually transitioning the
//! interface into and out of monitor mode. That transition is
//! not a flag flip — the station must disassociate, the RX
//! filter must open to all frames on the channel, the MAC
//! filter must be bypassed, and leaving monitor mode must
//! restore exactly the filter state station mode had, or the
//! interface comes back deaf or promiscuous. Linux rtw88
//! `rtw_set_iftype` sequences all of it.
//!
//! This module renders the transition as a checked step list
//! for both directions, with the saved-state record the exit
//! path needs. The netdev wiring slice executes the steps;
//! the ordering and the restore-exactly rules live here.

/// Interface type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IfType {
    /// Managed station.
    Station,
    /// Access point.
    Ap,
    /// Monitor capture.
    Monitor,
    /// P2P client/GO (treated as station-family here).
    P2p,
}

/// One transition step, in execution order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MonitorStep {
    /// Stop TX queues so no station frame leaves mid-transition.
    StopTxQueues,
    /// Disassociate from the current BSS (station -> monitor).
    Disassociate,
    /// Save the current RX filter configuration for restore.
    SaveRxFilter,
    /// Open the RX filter: accept all frames on-channel,
    /// including FCS-error frames flagged for capture.
    OpenRxFilter,
    /// Bypass the MAC address filter (promiscuous receive).
    BypassMacFilter,
    /// Restore the saved RX filter configuration.
    RestoreRxFilter,
    /// Re-enable the MAC address filter.
    RestoreMacFilter,
    /// Restart TX queues.
    StartTxQueues,
    /// Mark the interface type changed for the stack.
    PublishIfType {
        /// New type.
        iftype: IfType,
    },
}

/// State saved on monitor entry, consumed on exit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MonitorSavedState {
    /// Type to return to on exit.
    pub previous_iftype: IfType,
    /// RX filter word as found.
    pub rx_filter: u32,
    /// Whether the station was associated on entry (exit does
    /// not auto-reassociate; the stack decides).
    pub was_associated: bool,
}

/// Why a transition was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MonitorTransitionError {
    /// Already in the requested type.
    AlreadyInType,
    /// AP -> monitor directly is refused; the AP must stop
    /// first (beacons/clients), as in Linux.
    ApMustStopFirst,
    /// Exit requested with no saved state (never entered).
    NoSavedState,
}

/// A rendered transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MonitorTransition {
    steps: [Option<MonitorStep>; 8],
    len: usize,
}

impl MonitorTransition {
    /// Steps in execution order.
    pub fn steps(&self) -> impl Iterator<Item = MonitorStep> + '_ {
        self.steps[..self.len].iter().filter_map(|s| *s)
    }

    /// Number of steps.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether the transition is empty (never when rendered).
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

fn render(steps: &[MonitorStep]) -> MonitorTransition {
    let mut out = [None; 8];
    for (i, step) in steps.iter().enumerate() {
        out[i] = Some(*step);
    }
    MonitorTransition {
        steps: out,
        len: steps.len(),
    }
}

/// Plan entering monitor mode from `current`.
pub fn plan_enter_monitor(
    current: IfType,
    associated: bool,
    rx_filter: u32,
) -> Result<(MonitorTransition, MonitorSavedState), MonitorTransitionError> {
    match current {
        IfType::Monitor => Err(MonitorTransitionError::AlreadyInType),
        IfType::Ap => Err(MonitorTransitionError::ApMustStopFirst),
        IfType::Station | IfType::P2p => {
            let mut steps = [None; 8];
            let mut len = 0usize;
            let mut push = |step: MonitorStep| {
                steps[len] = Some(step);
                len += 1;
            };
            push(MonitorStep::StopTxQueues);
            if associated {
                push(MonitorStep::Disassociate);
            }
            push(MonitorStep::SaveRxFilter);
            push(MonitorStep::OpenRxFilter);
            push(MonitorStep::BypassMacFilter);
            push(MonitorStep::PublishIfType {
                iftype: IfType::Monitor,
            });
            push(MonitorStep::StartTxQueues);
            Ok((
                MonitorTransition { steps, len },
                MonitorSavedState {
                    previous_iftype: current,
                    rx_filter,
                    was_associated: associated,
                },
            ))
        }
    }
}

/// Plan leaving monitor mode, restoring the saved state
/// exactly. Reassociation is deliberately not a step: the
/// stack re-runs its connection logic on the restored type.
pub fn plan_exit_monitor(
    saved: Option<MonitorSavedState>,
) -> Result<MonitorTransition, MonitorTransitionError> {
    let saved = saved.ok_or(MonitorTransitionError::NoSavedState)?;
    Ok(render(&[
        MonitorStep::StopTxQueues,
        MonitorStep::RestoreRxFilter,
        MonitorStep::RestoreMacFilter,
        MonitorStep::PublishIfType {
            iftype: saved.previous_iftype,
        },
        MonitorStep::StartTxQueues,
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enter_from_associated_station_disassociates_first() {
        let (transition, saved) = plan_enter_monitor(IfType::Station, true, 0x1234).unwrap();
        let steps: alloc::vec::Vec<_> = transition.steps().collect();
        assert_eq!(steps[0], MonitorStep::StopTxQueues);
        assert_eq!(steps[1], MonitorStep::Disassociate);
        assert!(steps.contains(&MonitorStep::OpenRxFilter));
        assert!(steps.contains(&MonitorStep::BypassMacFilter));
        assert_eq!(saved.previous_iftype, IfType::Station);
        assert_eq!(saved.rx_filter, 0x1234);
        assert!(saved.was_associated);
        assert!(!transition.is_empty());
    }

    #[test]
    fn enter_unassociated_skips_disassociate() {
        let (transition, _) = plan_enter_monitor(IfType::Station, false, 0).unwrap();
        assert!(!transition.steps().any(|s| s == MonitorStep::Disassociate));
    }

    #[test]
    fn ap_and_already_monitor_refused() {
        assert_eq!(
            plan_enter_monitor(IfType::Ap, false, 0),
            Err(MonitorTransitionError::ApMustStopFirst)
        );
        assert_eq!(
            plan_enter_monitor(IfType::Monitor, false, 0),
            Err(MonitorTransitionError::AlreadyInType)
        );
    }

    #[test]
    fn exit_restores_exactly_and_publishes_previous_type() {
        let (_, saved) = plan_enter_monitor(IfType::P2p, false, 0x99).unwrap();
        let transition = plan_exit_monitor(Some(saved)).unwrap();
        let steps: alloc::vec::Vec<_> = transition.steps().collect();
        assert_eq!(
            steps,
            alloc::vec![
                MonitorStep::StopTxQueues,
                MonitorStep::RestoreRxFilter,
                MonitorStep::RestoreMacFilter,
                MonitorStep::PublishIfType {
                    iftype: IfType::P2p
                },
                MonitorStep::StartTxQueues,
            ]
        );
        assert_eq!(
            plan_exit_monitor(None),
            Err(MonitorTransitionError::NoSavedState)
        );
    }
}
