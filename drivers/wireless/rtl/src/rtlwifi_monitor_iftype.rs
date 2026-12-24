// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! rtlwifi monitor-mode set_iftype transition (Refs #2980).
//!
//! The rtlwifi capture gate with generation fence landed; the
//! set_iftype transition remains. rtlwifi hardware differs
//! from rtw88 here: the RX filter is a register pair
//! (RCR + RXFLTMAP), monitor mode needs the accept-all bits
//! plus the FCS/ICV error-accept bits for capture, and the
//! chip family matters — some rtlwifi parts cannot receive
//! frames with bad FCS at all, so advertising errored-frame
//! capture on them would lie to userspace. Linux rtlwifi
//! `rtl_op_set_iftype` sequences filter save/open/restore per
//! family.
//!
//! This module renders the transition and the capability
//! truth per chip family. The netdev wiring slice executes
//! the register writes; the filter arithmetic lives here.

/// rtlwifi chip families with differing monitor capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RtlwifiFamily {
    /// RTL8192C/8188C class.
    Rtl8192c,
    /// RTL8192D class (dual-band).
    Rtl8192d,
    /// RTL8192E/8723B class.
    Rtl8192e,
    /// RTL8723A class.
    Rtl8723a,
    /// RTL8821/8812 class.
    Rtl8821,
}

impl RtlwifiFamily {
    /// Whether the family can deliver FCS-error frames to
    /// monitor capture.
    pub const fn can_capture_bad_fcs(self) -> bool {
        match self {
            Self::Rtl8192c | Self::Rtl8723a => false,
            Self::Rtl8192d | Self::Rtl8192e | Self::Rtl8821 => true,
        }
    }

    /// Whether the family supports monitor mode at all.
    pub const fn supports_monitor(self) -> bool {
        true
    }
}

/// RX filter register pair (RCR + RXFLTMAP abstracted).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RxFilter {
    /// Receive configuration register value.
    pub rcr: u32,
    /// RX filter map value.
    pub rxfltmap: u16,
}

/// RCR bit: accept all frames (promiscuous).
pub const RCR_ACCEPT_ALL: u32 = 1 << 0;
/// RCR bit: accept frames with CRC error.
pub const RCR_ACCEPT_CRC_ERROR: u32 = 1 << 1;
/// RCR bit: accept frames with ICV error.
pub const RCR_ACCEPT_ICV_ERROR: u32 = 1 << 2;
/// RCR bit: accept multicast.
pub const RCR_ACCEPT_MULTICAST: u32 = 1 << 3;
/// RCR bit: accept broadcast.
pub const RCR_ACCEPT_BROADCAST: u32 = 1 << 4;
/// RXFLTMAP value accepting every frame type/subtype.
pub const RXFLTMAP_ACCEPT_ALL: u16 = 0xffff;

/// Monitor filter for a family: accept-all always; error
/// acceptance only where the silicon can actually deliver
/// errored frames.
pub const fn monitor_filter(family: RtlwifiFamily, want_errored: bool) -> RxFilter {
    let mut rcr = RCR_ACCEPT_ALL | RCR_ACCEPT_MULTICAST | RCR_ACCEPT_BROADCAST;
    if want_errored && family.can_capture_bad_fcs() {
        rcr |= RCR_ACCEPT_CRC_ERROR | RCR_ACCEPT_ICV_ERROR;
    }
    RxFilter {
        rcr,
        rxfltmap: RXFLTMAP_ACCEPT_ALL,
    }
}

/// One transition step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RtlMonitorStep {
    /// Stop TX queues.
    StopTxQueues,
    /// Disassociate if associated.
    Disassociate,
    /// Save the current RX filter pair.
    SaveFilter,
    /// Program the monitor RX filter.
    ProgramMonitorFilter {
        /// Filter to program.
        filter: RxFilter,
    },
    /// Restore the saved RX filter pair.
    RestoreFilter,
    /// Publish the interface type change.
    PublishMonitor {
        /// Entering (true) or leaving (false) monitor mode.
        entering: bool,
    },
    /// Restart TX queues.
    StartTxQueues,
}

/// Saved state for monitor exit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RtlMonitorSaved {
    /// Filter pair as found.
    pub filter: RxFilter,
    /// Whether errored-frame capture was actually enabled
    /// (family capability applied).
    pub errored_capture: bool,
}

/// Why a transition was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RtlMonitorError {
    /// Family does not support monitor mode.
    Unsupported,
    /// Already in monitor mode.
    AlreadyMonitor,
    /// Exit without saved state.
    NoSavedState,
}

/// A rendered transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RtlMonitorTransition {
    steps: [Option<RtlMonitorStep>; 7],
    len: usize,
}

impl RtlMonitorTransition {
    /// Steps in execution order.
    pub fn steps(&self) -> impl Iterator<Item = RtlMonitorStep> + '_ {
        self.steps[..self.len].iter().filter_map(|s| *s)
    }

    /// Number of steps.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether empty (never when rendered).
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

fn render(steps: &[RtlMonitorStep]) -> RtlMonitorTransition {
    let mut out = [None; 7];
    for (i, step) in steps.iter().enumerate() {
        out[i] = Some(*step);
    }
    RtlMonitorTransition {
        steps: out,
        len: steps.len(),
    }
}

/// Plan entering monitor mode.
pub fn plan_enter_monitor(
    family: RtlwifiFamily,
    already_monitor: bool,
    associated: bool,
    current_filter: RxFilter,
    want_errored: bool,
) -> Result<(RtlMonitorTransition, RtlMonitorSaved), RtlMonitorError> {
    if !family.supports_monitor() {
        return Err(RtlMonitorError::Unsupported);
    }
    if already_monitor {
        return Err(RtlMonitorError::AlreadyMonitor);
    }
    let filter = monitor_filter(family, want_errored);
    let mut steps = [None; 7];
    let mut len = 0usize;
    let mut push = |step: RtlMonitorStep| {
        steps[len] = Some(step);
        len += 1;
    };
    push(RtlMonitorStep::StopTxQueues);
    if associated {
        push(RtlMonitorStep::Disassociate);
    }
    push(RtlMonitorStep::SaveFilter);
    push(RtlMonitorStep::ProgramMonitorFilter { filter });
    push(RtlMonitorStep::PublishMonitor { entering: true });
    push(RtlMonitorStep::StartTxQueues);
    Ok((
        RtlMonitorTransition { steps, len },
        RtlMonitorSaved {
            filter: current_filter,
            errored_capture: want_errored && family.can_capture_bad_fcs(),
        },
    ))
}

/// Plan leaving monitor mode, restoring the saved filter.
pub fn plan_exit_monitor(
    saved: Option<RtlMonitorSaved>,
) -> Result<RtlMonitorTransition, RtlMonitorError> {
    saved.ok_or(RtlMonitorError::NoSavedState)?;
    Ok(render(&[
        RtlMonitorStep::StopTxQueues,
        RtlMonitorStep::RestoreFilter,
        RtlMonitorStep::PublishMonitor { entering: false },
        RtlMonitorStep::StartTxQueues,
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filter() -> RxFilter {
        RxFilter {
            rcr: RCR_ACCEPT_MULTICAST | RCR_ACCEPT_BROADCAST,
            rxfltmap: 0x00ff,
        }
    }

    #[test]
    fn monitor_filter_opens_accept_all() {
        let f = monitor_filter(RtlwifiFamily::Rtl8192e, false);
        assert!(f.rcr & RCR_ACCEPT_ALL != 0);
        assert_eq!(f.rxfltmap, RXFLTMAP_ACCEPT_ALL);
        assert!(f.rcr & RCR_ACCEPT_CRC_ERROR == 0);
    }

    #[test]
    fn errored_capture_only_where_silicon_can() {
        let capable = monitor_filter(RtlwifiFamily::Rtl8821, true);
        assert!(capable.rcr & RCR_ACCEPT_CRC_ERROR != 0);
        assert!(capable.rcr & RCR_ACCEPT_ICV_ERROR != 0);
        let incapable = monitor_filter(RtlwifiFamily::Rtl8192c, true);
        assert!(incapable.rcr & RCR_ACCEPT_CRC_ERROR == 0);
    }

    #[test]
    fn enter_and_exit_sequence() {
        let (transition, saved) =
            plan_enter_monitor(RtlwifiFamily::Rtl8192d, false, true, filter(), true).unwrap();
        let steps: alloc::vec::Vec<_> = transition.steps().collect();
        assert_eq!(steps[0], RtlMonitorStep::StopTxQueues);
        assert_eq!(steps[1], RtlMonitorStep::Disassociate);
        assert!(saved.errored_capture);
        assert_eq!(saved.filter, filter());
        assert!(!transition.is_empty());
        let exit = plan_exit_monitor(Some(saved)).unwrap();
        assert!(exit.steps().any(|s| s == RtlMonitorStep::RestoreFilter));
    }

    #[test]
    fn refusals() {
        assert_eq!(
            plan_enter_monitor(RtlwifiFamily::Rtl8821, true, false, filter(), false),
            Err(RtlMonitorError::AlreadyMonitor)
        );
        assert_eq!(plan_exit_monitor(None), Err(RtlMonitorError::NoSavedState));
    }

    #[test]
    fn incapable_family_reports_no_errored_capture() {
        let (_, saved) =
            plan_enter_monitor(RtlwifiFamily::Rtl8723a, false, false, filter(), true).unwrap();
        assert!(!saved.errored_capture);
    }
}
