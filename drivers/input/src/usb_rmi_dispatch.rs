// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! USB-RMI report-ID dispatch decision (Refs #2795).
//!
//! The USB pump passes every interrupt-IN report to the ATTN
//! decoder with no `data[0]` switch: read-data responses
//! (`0x0B`) are decided by the ATTN decoder, a device that fell
//! back to boot-mouse mode (`0x01`) just fails decode and stays
//! there, and stray reports are indistinguishable from real
//! ones. Linux `rmi_raw_event` dispatches on report ID —
//! `0x0B` to the pending-read path (dropped when no read is
//! pending), `0x0C` to ATTN, default consumed — and
//! `rmi_event` schedules the reset work that re-issues
//! `set_mode(RMI_MODE_ATTN_REPORTS)` when a mouse-application
//! report shows the device left RMI mode.
//!
//! This module is that dispatch, pure and total over report
//! IDs, including the two guards Linux gets from its core: a
//! read-data response is only meaningful against an outstanding
//! read, and mouse-mode recovery is rate-limited so a device
//! streaming mouse reports does not schedule a reset storm.
//! The pump wiring slice matches on the returned action.

/// Report ID: boot-mouse report — the device left RMI mode.
pub const USB_RMI_REPORT_MOUSE: u8 = 0x01;
/// Report ID: read-data response to a pending register read.
pub const USB_RMI_REPORT_READ_DATA: u8 = 0x0b;
/// Report ID: attention report carrying function data.
pub const USB_RMI_REPORT_ATTN: u8 = 0x0c;

/// What the pump must do with one interrupt-IN report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DispatchAction {
    /// Hand the payload (after the report-ID byte) to the ATTN
    /// decoder.
    Attn,
    /// Complete the pending register read with this payload.
    CompleteRead,
    /// Read-data response with no read pending: drop it and
    /// count it — a stray response means the device and host
    /// disagree about the read state machine.
    DropStrayReadData,
    /// Mouse-mode report: schedule ATTN-mode restoration
    /// (`set_mode(RMI_MODE_ATTN_REPORTS)`), rate-limited by
    /// [`MouseRecoveryGate`].
    ScheduleAttnRestore,
    /// Mouse-mode report while a restore is already scheduled
    /// or cooling down: consume silently.
    ConsumeMouseReport,
    /// Unknown report ID: consume (Linux returns 1 = consumed)
    /// and count, never feed to a decoder.
    ConsumeUnknown {
        /// The unrecognised report ID.
        id: u8,
    },
    /// Zero-length report: nothing to dispatch.
    DropEmpty,
}

/// Rate limiter for mouse-mode recovery. One restore may be
/// scheduled per cooldown window; reports arriving while a
/// restore is pending or cooling down are consumed. The gate
/// re-arms when the restore completes and a fresh ATTN report
/// proves the device is back in RMI mode — or when the
/// cooldown expires without proof, so a failed restore retries
/// instead of giving up forever.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MouseRecoveryGate {
    restore_pending: bool,
    cooldown_until_ms: u64,
    /// Restores scheduled over the device lifetime (diagnostic).
    pub scheduled: u32,
    /// Mouse reports consumed without scheduling (diagnostic).
    pub consumed: u32,
}

/// Cooldown between ATTN-restore attempts.
pub const ATTN_RESTORE_COOLDOWN_MS: u64 = 500;

impl MouseRecoveryGate {
    /// New gate, armed.
    pub const fn new() -> Self {
        Self {
            restore_pending: false,
            cooldown_until_ms: 0,
            scheduled: 0,
            consumed: 0,
        }
    }

    /// A mouse report arrived at `now_ms`: decide whether to
    /// schedule a restore.
    pub fn on_mouse_report(&mut self, now_ms: u64) -> DispatchAction {
        if self.restore_pending || now_ms < self.cooldown_until_ms {
            self.consumed = self.consumed.saturating_add(1);
            return DispatchAction::ConsumeMouseReport;
        }
        self.restore_pending = true;
        self.cooldown_until_ms = now_ms.saturating_add(ATTN_RESTORE_COOLDOWN_MS);
        self.scheduled = self.scheduled.saturating_add(1);
        DispatchAction::ScheduleAttnRestore
    }

    /// The scheduled restore finished (successfully or not).
    /// The cooldown still applies, so a device that immediately
    /// falls back to mouse mode cannot storm.
    pub fn restore_finished(&mut self) {
        self.restore_pending = false;
    }

    /// An ATTN report arrived: the device is provably back in
    /// RMI mode, so the gate fully re-arms.
    pub fn on_attn_report(&mut self) {
        self.restore_pending = false;
        self.cooldown_until_ms = 0;
    }
}

impl Default for MouseRecoveryGate {
    fn default() -> Self {
        Self::new()
    }
}

/// Dispatch one report. `read_pending` is whether a register
/// read is outstanding; `now_ms` drives the recovery gate.
pub fn dispatch_report(
    report: &[u8],
    read_pending: bool,
    gate: &mut MouseRecoveryGate,
    now_ms: u64,
) -> DispatchAction {
    let Some(&id) = report.first() else {
        return DispatchAction::DropEmpty;
    };
    match id {
        USB_RMI_REPORT_ATTN => {
            gate.on_attn_report();
            DispatchAction::Attn
        }
        USB_RMI_REPORT_READ_DATA => {
            if read_pending {
                DispatchAction::CompleteRead
            } else {
                DispatchAction::DropStrayReadData
            }
        }
        USB_RMI_REPORT_MOUSE => gate.on_mouse_report(now_ms),
        other => DispatchAction::ConsumeUnknown { id: other },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attn_and_read_data_dispatch() {
        let mut gate = MouseRecoveryGate::new();
        assert_eq!(
            dispatch_report(&[0x0c, 1, 2], false, &mut gate, 0),
            DispatchAction::Attn
        );
        assert_eq!(
            dispatch_report(&[0x0b, 1], true, &mut gate, 0),
            DispatchAction::CompleteRead
        );
        assert_eq!(
            dispatch_report(&[0x0b, 1], false, &mut gate, 0),
            DispatchAction::DropStrayReadData
        );
    }

    #[test]
    fn empty_and_unknown_consumed() {
        let mut gate = MouseRecoveryGate::new();
        assert_eq!(
            dispatch_report(&[], false, &mut gate, 0),
            DispatchAction::DropEmpty
        );
        assert_eq!(
            dispatch_report(&[0x7f, 1], false, &mut gate, 0),
            DispatchAction::ConsumeUnknown { id: 0x7f }
        );
    }

    #[test]
    fn mouse_report_schedules_once_then_cools_down() {
        let mut gate = MouseRecoveryGate::new();
        assert_eq!(
            dispatch_report(&[0x01, 0, 0], false, &mut gate, 1_000),
            DispatchAction::ScheduleAttnRestore
        );
        // Pending: further mouse reports consumed.
        assert_eq!(
            dispatch_report(&[0x01, 0, 0], false, &mut gate, 1_100),
            DispatchAction::ConsumeMouseReport
        );
        gate.restore_finished();
        // Cooling down until 1500.
        assert_eq!(
            dispatch_report(&[0x01, 0, 0], false, &mut gate, 1_499),
            DispatchAction::ConsumeMouseReport
        );
        // Cooldown expired with no ATTN proof: retry allowed.
        assert_eq!(
            dispatch_report(&[0x01, 0, 0], false, &mut gate, 1_500),
            DispatchAction::ScheduleAttnRestore
        );
        assert_eq!(gate.scheduled, 2);
        assert_eq!(gate.consumed, 2);
    }

    #[test]
    fn attn_report_rearms_gate_immediately() {
        let mut gate = MouseRecoveryGate::new();
        dispatch_report(&[0x01], false, &mut gate, 0);
        gate.restore_finished();
        dispatch_report(&[0x0c], false, &mut gate, 10);
        assert_eq!(
            dispatch_report(&[0x01], false, &mut gate, 20),
            DispatchAction::ScheduleAttnRestore
        );
    }

    #[test]
    fn default_gate_is_armed() {
        let mut gate = MouseRecoveryGate::default();
        assert_eq!(gate.on_mouse_report(0), DispatchAction::ScheduleAttnRestore);
    }
}
