// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! rtl8192de LPS wake-reason accounting (Refs #2988).
//!
//! When the radio wakes from LPS sleep, *why* it woke decides
//! what happens next: a DTIM beacon with buffered traffic
//! means stay awake and drain; a DTIM without traffic means
//! re-sleep immediately; a beacon miss means the association
//! may be dying and LPS must back off; a TX request means the
//! stack wants the radio now. Linux rtlwifi tracks this in
//! the LPS state machine (`ps_work` / `ps_rfon_wq`); NARF has
//! no counterpart, so wake handling would be guesswork.
//!
//! This module is the wake decision + accounting, pure: wake
//! reason in, next action out, with the beacon-miss backoff
//! ladder that keeps a dying association from sleep-cycling
//! itself off the AP.

/// Why the radio woke.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WakeReason {
    /// Wake timer fired for the DTIM beacon.
    DtimTimer,
    /// Beacon received with TIM indicating buffered traffic.
    TimBuffered,
    /// Beacon expected but missed.
    BeaconMiss,
    /// Stack queued TX while asleep.
    TxRequest,
    /// Scan / roam requested.
    ScanRequest,
    /// Association lost while asleep.
    Disassociated,
}

/// What to do after waking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WakeAction {
    /// Stay awake: buffered traffic or TX to drain.
    StayAwake,
    /// Re-enter sleep immediately (DTIM, nothing buffered).
    Resleep,
    /// Stay awake and disable LPS until the association is
    /// healthy again (beacon-miss backoff exhausted).
    StayAwakeDisableLps,
    /// LPS is over: association gone, full wake.
    FullWake,
}

/// Consecutive beacon misses tolerated before LPS disables.
pub const MAX_BEACON_MISSES: u32 = 3;
/// Clean DTIM cycles required to re-enable LPS after backoff.
pub const CLEAN_CYCLES_TO_REENABLE: u32 = 10;

/// LPS wake accounting state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LpsWakeAccounting {
    consecutive_misses: u32,
    lps_disabled: bool,
    clean_cycles: u32,
    /// Total wakes by reason class (diagnostic).
    pub wakes_dtim: u32,
    /// Wakes for buffered traffic.
    pub wakes_buffered: u32,
    /// Wakes for TX/scan.
    pub wakes_tx: u32,
    /// Beacon misses total.
    pub beacon_misses: u32,
}

impl LpsWakeAccounting {
    /// New accounting, LPS enabled.
    pub const fn new() -> Self {
        Self {
            consecutive_misses: 0,
            lps_disabled: false,
            clean_cycles: 0,
            wakes_dtim: 0,
            wakes_buffered: 0,
            wakes_tx: 0,
            beacon_misses: 0,
        }
    }

    /// Whether LPS is currently disabled by backoff.
    pub const fn lps_disabled(&self) -> bool {
        self.lps_disabled
    }

    /// Decide the action for one wake.
    pub fn on_wake(&mut self, reason: WakeReason) -> WakeAction {
        match reason {
            WakeReason::DtimTimer => {
                self.wakes_dtim = self.wakes_dtim.saturating_add(1);
                self.consecutive_misses = 0;
                if self.lps_disabled {
                    self.clean_cycles = self.clean_cycles.saturating_add(1);
                    if self.clean_cycles >= CLEAN_CYCLES_TO_REENABLE {
                        self.lps_disabled = false;
                        self.clean_cycles = 0;
                    }
                    return WakeAction::StayAwake;
                }
                WakeAction::Resleep
            }
            WakeReason::TimBuffered => {
                self.wakes_buffered = self.wakes_buffered.saturating_add(1);
                self.consecutive_misses = 0;
                WakeAction::StayAwake
            }
            WakeReason::BeaconMiss => {
                self.beacon_misses = self.beacon_misses.saturating_add(1);
                self.consecutive_misses = self.consecutive_misses.saturating_add(1);
                self.clean_cycles = 0;
                if self.consecutive_misses >= MAX_BEACON_MISSES {
                    self.lps_disabled = true;
                    WakeAction::StayAwakeDisableLps
                } else {
                    // One miss: stay awake for the next beacon
                    // rather than sleeping through a second.
                    WakeAction::StayAwake
                }
            }
            WakeReason::TxRequest | WakeReason::ScanRequest => {
                self.wakes_tx = self.wakes_tx.saturating_add(1);
                WakeAction::StayAwake
            }
            WakeReason::Disassociated => {
                self.lps_disabled = false;
                self.consecutive_misses = 0;
                self.clean_cycles = 0;
                WakeAction::FullWake
            }
        }
    }

    /// Whether LPS sleep may be entered now (backoff applied).
    pub const fn sleep_allowed(&self) -> bool {
        !self.lps_disabled
    }
}

impl Default for LpsWakeAccounting {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dtim_without_traffic_resleeps() {
        let mut accounting = LpsWakeAccounting::new();
        assert_eq!(
            accounting.on_wake(WakeReason::DtimTimer),
            WakeAction::Resleep
        );
        assert_eq!(accounting.wakes_dtim, 1);
        assert!(accounting.sleep_allowed());
    }

    #[test]
    fn buffered_and_tx_stay_awake() {
        let mut accounting = LpsWakeAccounting::default();
        assert_eq!(
            accounting.on_wake(WakeReason::TimBuffered),
            WakeAction::StayAwake
        );
        assert_eq!(
            accounting.on_wake(WakeReason::TxRequest),
            WakeAction::StayAwake
        );
        assert_eq!(
            accounting.on_wake(WakeReason::ScanRequest),
            WakeAction::StayAwake
        );
    }

    #[test]
    fn beacon_miss_ladder_disables_lps() {
        let mut accounting = LpsWakeAccounting::new();
        assert_eq!(
            accounting.on_wake(WakeReason::BeaconMiss),
            WakeAction::StayAwake
        );
        assert_eq!(
            accounting.on_wake(WakeReason::BeaconMiss),
            WakeAction::StayAwake
        );
        assert_eq!(
            accounting.on_wake(WakeReason::BeaconMiss),
            WakeAction::StayAwakeDisableLps
        );
        assert!(accounting.lps_disabled());
        assert!(!accounting.sleep_allowed());
        assert_eq!(accounting.beacon_misses, 3);
    }

    #[test]
    fn clean_cycles_reenable_after_backoff() {
        let mut accounting = LpsWakeAccounting::new();
        for _ in 0..MAX_BEACON_MISSES {
            accounting.on_wake(WakeReason::BeaconMiss);
        }
        assert!(accounting.lps_disabled());
        for _ in 0..CLEAN_CYCLES_TO_REENABLE {
            assert_eq!(
                accounting.on_wake(WakeReason::DtimTimer),
                WakeAction::StayAwake
            );
        }
        assert!(!accounting.lps_disabled());
        assert_eq!(
            accounting.on_wake(WakeReason::DtimTimer),
            WakeAction::Resleep
        );
    }

    #[test]
    fn miss_streak_resets_on_good_beacon() {
        let mut accounting = LpsWakeAccounting::new();
        accounting.on_wake(WakeReason::BeaconMiss);
        accounting.on_wake(WakeReason::BeaconMiss);
        accounting.on_wake(WakeReason::DtimTimer);
        assert_eq!(
            accounting.on_wake(WakeReason::BeaconMiss),
            WakeAction::StayAwake
        );
        assert!(!accounting.lps_disabled());
    }

    #[test]
    fn disassociation_full_wake_and_reset() {
        let mut accounting = LpsWakeAccounting::new();
        for _ in 0..MAX_BEACON_MISSES {
            accounting.on_wake(WakeReason::BeaconMiss);
        }
        assert_eq!(
            accounting.on_wake(WakeReason::Disassociated),
            WakeAction::FullWake
        );
        assert!(!accounting.lps_disabled());
    }
}
