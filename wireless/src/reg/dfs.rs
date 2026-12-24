// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Shared DFS CAC/NOP channel state (cfg80211/mac80211
//! `ieee80211_channel::dfs_state`, net/wireless/reg.c + chan.c,
//! net/mac80211/cfg.c `ieee80211_dfs_cac_timer_work` /
//! `ieee80211_dfs_nop_finished_work`).
//!
//! Sequence (b) of #4071: the CAC timeout plumbing landed with
//! `RegRule::dfs_cac_ms`; this is the driver-neutral state machine
//! every family shares instead of ath11k's private copy. It is pure
//! logic over a caller-supplied monotonic millisecond clock — no
//! timers, no nl80211 events, and it grants nothing by itself:
//! a channel starts `Available` (radar channel, CAC not done) and
//! only a completed CAC makes it `Usable` for AP/host TX. Radar
//! detection from any state moves it to `Nop` for the
//! non-occupancy period, after which it returns to `Available`
//! and needs a fresh CAC. Per-family radar-detect/AP wiring
//! (sequence (c)) consumes this; until a family wires it, that
//! family stays fail-closed exactly as today.

use alloc::vec::Vec;

/// cfg80211 CAC floor: `dfs_cac_ms` defaults to 60 s
/// (`IEEE80211_DFS_MIN_CAC_TIME_MS` via reg.c `handle_channel`).
pub const CAC_FLOOR_MS: u32 = 60_000;
/// ETSI weather-radar band (5590-5650 MHz) CAC: 600 s
/// (`ETSI_WEATHER_RADAR_BAND_CAC_TIMEOUT`).
pub const ETSI_WEATHER_CAC_MS: u32 = 600_000;
/// Non-occupancy period after radar detection: 30 minutes
/// (mac80211 `IEEE80211_DFS_NOP_TIME_MS`).
pub const NOP_MS: u64 = 30 * 60 * 1_000;

/// The CAC a channel must run: the regdb rule's `dfs_cac_ms`
/// (0 = unstated) raised to the 60 s floor, or the 600 s ETSI
/// weather-band value when the channel is in that band under ETSI.
pub fn cac_timeout_ms(rule_dfs_cac_ms: u32, etsi_weather_band: bool) -> u32 {
    let floor = if etsi_weather_band {
        ETSI_WEATHER_CAC_MS
    } else {
        CAC_FLOOR_MS
    };
    rule_dfs_cac_ms.max(floor)
}

/// One radar channel's DFS state. Deadlines are monotonic
/// milliseconds on the caller's clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DfsChannelState {
    /// `NL80211_DFS_AVAILABLE`: radar channel, CAC not completed.
    /// AP/host TX is not permitted.
    Available,
    /// CAC running until the deadline; radar detection during CAC
    /// aborts to `Nop` like any other state.
    CacRunning { deadline_ms: u64 },
    /// `NL80211_DFS_USABLE`: CAC completed, no radar since.
    Usable,
    /// `NL80211_DFS_UNAVAILABLE`: radar detected; no operation
    /// until the NOP deadline, then back to `Available`.
    Nop { deadline_ms: u64 },
}

/// Per-channel DFS state machine. Fail-closed by construction:
/// `new()` is `Available`, never `Usable`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DfsChannel {
    state: DfsChannelState,
}

impl Default for DfsChannel {
    fn default() -> Self {
        Self::new()
    }
}

impl DfsChannel {
    pub const fn new() -> Self {
        Self {
            state: DfsChannelState::Available,
        }
    }

    /// Current state after applying deadline transitions at
    /// `now_ms` (CAC expiry -> `Usable`, NOP expiry ->
    /// `Available`).
    pub fn state(&mut self, now_ms: u64) -> DfsChannelState {
        self.poll(now_ms);
        self.state
    }

    /// Apply deadline transitions. Returns true when the state
    /// changed (the caller then owes an nl80211 DFS event).
    pub fn poll(&mut self, now_ms: u64) -> bool {
        match self.state {
            DfsChannelState::CacRunning { deadline_ms } if now_ms >= deadline_ms => {
                self.state = DfsChannelState::Usable;
                true
            }
            DfsChannelState::Nop { deadline_ms } if now_ms >= deadline_ms => {
                self.state = DfsChannelState::Available;
                true
            }
            _ => false,
        }
    }

    /// Whether AP/host TX may operate on this channel now.
    pub fn is_usable(&mut self, now_ms: u64) -> bool {
        self.state(now_ms) == DfsChannelState::Usable
    }

    /// Start CAC. Only from `Available` (including a NOP that has
    /// just expired); a zero timeout is raised to the CAC floor so
    /// a caller that forgot `cac_timeout_ms` still cannot skip the
    /// check. Returns false when CAC may not start.
    pub fn start_cac(&mut self, now_ms: u64, cac_ms: u32) -> bool {
        self.poll(now_ms);
        if self.state != DfsChannelState::Available {
            return false;
        }
        let cac_ms = cac_ms.max(CAC_FLOOR_MS);
        self.state = DfsChannelState::CacRunning {
            deadline_ms: now_ms.saturating_add(u64::from(cac_ms)),
        };
        true
    }

    /// Radar detected: enter NOP for 30 minutes from any state
    /// (mac80211 moves the channel to UNAVAILABLE and schedules
    /// `dfs_nop_timer`). A repeat detection restarts the NOP.
    pub fn radar_detected(&mut self, now_ms: u64) {
        self.state = DfsChannelState::Nop {
            deadline_ms: now_ms.saturating_add(NOP_MS),
        };
    }
}

/// DFS state for every radar channel a device knows, keyed by
/// center frequency (MHz). Channels are created `Available` on
/// first mention — mentioning a channel never makes it usable.
#[derive(Clone, Debug, Default)]
pub struct DfsTable {
    channels: Vec<(u32, DfsChannel)>,
}

impl DfsTable {
    pub const fn new() -> Self {
        Self {
            channels: Vec::new(),
        }
    }

    fn entry(&mut self, center_mhz: u32) -> &mut DfsChannel {
        if let Some(i) = self.channels.iter().position(|(f, _)| *f == center_mhz) {
            return &mut self.channels[i].1;
        }
        self.channels.push((center_mhz, DfsChannel::new()));
        let last = self.channels.len() - 1;
        &mut self.channels[last].1
    }

    /// State of one channel (created `Available` if unseen).
    pub fn state(&mut self, center_mhz: u32, now_ms: u64) -> DfsChannelState {
        self.entry(center_mhz).state(now_ms)
    }

    /// Whether the channel may carry AP/host TX now.
    pub fn is_usable(&mut self, center_mhz: u32, now_ms: u64) -> bool {
        self.entry(center_mhz).is_usable(now_ms)
    }

    /// Start CAC on one channel; see `DfsChannel::start_cac`.
    pub fn start_cac(&mut self, center_mhz: u32, now_ms: u64, cac_ms: u32) -> bool {
        self.entry(center_mhz).start_cac(now_ms, cac_ms)
    }

    /// Radar detected on the span `center_mhz ± width_mhz/2`:
    /// every known channel whose center falls in the span enters
    /// NOP, and the center channel is recorded even if unseen, so
    /// a later CAC attempt on it is refused until NOP expiry.
    /// Returns how many channels entered NOP.
    pub fn radar_detected(&mut self, center_mhz: u32, width_mhz: u32, now_ms: u64) -> usize {
        let half = width_mhz / 2;
        let low = center_mhz.saturating_sub(half);
        let high = center_mhz.saturating_add(half);
        // Record the center first so it is always in the span set.
        self.entry(center_mhz);
        let mut hit = 0;
        for (freq, channel) in &mut self.channels {
            if *freq >= low && *freq <= high {
                channel.radar_detected(now_ms);
                hit += 1;
            }
        }
        hit
    }

    /// Apply deadline transitions everywhere; returns how many
    /// channels changed state (each owes an nl80211 DFS event).
    pub fn poll(&mut self, now_ms: u64) -> usize {
        let mut changed = 0;
        for (_, channel) in &mut self.channels {
            if channel.poll(now_ms) {
                changed += 1;
            }
        }
        changed
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_dfs_cac_nop_state_machine() -> TestResult {
        // CAC timeout: floor, rule value, ETSI weather band.
        if cac_timeout_ms(0, false) != CAC_FLOOR_MS
            || cac_timeout_ms(120_000, false) != 120_000
            || cac_timeout_ms(0, true) != ETSI_WEATHER_CAC_MS
            || cac_timeout_ms(30_000, true) != ETSI_WEATHER_CAC_MS
        {
            return TestResult::Fail("cac_timeout_ms floor/rule/weather mismatch");
        }

        let mut ch = DfsChannel::new();
        // Fail-closed: a fresh channel is Available, never usable.
        if ch.is_usable(0) || ch.state(0) != DfsChannelState::Available {
            return TestResult::Fail("fresh DFS channel must be Available");
        }
        // CAC runs the full timeout (zero raised to the floor).
        if !ch.start_cac(1_000, 0) {
            return TestResult::Fail("CAC must start from Available");
        }
        if ch.start_cac(2_000, CAC_FLOOR_MS) {
            return TestResult::Fail("second CAC start must be refused");
        }
        if ch.is_usable(1_000 + u64::from(CAC_FLOOR_MS) - 1) {
            return TestResult::Fail("channel usable before CAC deadline");
        }
        if !ch.is_usable(1_000 + u64::from(CAC_FLOOR_MS)) {
            return TestResult::Fail("channel not usable after CAC deadline");
        }
        // Radar on a usable channel: 30-minute NOP, then Available
        // (fresh CAC required, not straight back to usable).
        let t = 1_000 + u64::from(CAC_FLOOR_MS);
        ch.radar_detected(t);
        if ch.is_usable(t + NOP_MS - 1) {
            return TestResult::Fail("channel usable during NOP");
        }
        if ch.start_cac(t + NOP_MS - 1, CAC_FLOOR_MS) {
            return TestResult::Fail("CAC started during NOP");
        }
        if ch.state(t + NOP_MS) != DfsChannelState::Available {
            return TestResult::Fail("NOP expiry must return to Available");
        }
        // Radar during CAC also aborts to NOP.
        if !ch.start_cac(t + NOP_MS, CAC_FLOOR_MS) {
            return TestResult::Fail("CAC must restart after NOP expiry");
        }
        ch.radar_detected(t + NOP_MS + 1);
        if !matches!(ch.state(t + NOP_MS + 2), DfsChannelState::Nop { .. }) {
            return TestResult::Fail("radar during CAC must enter NOP");
        }

        // Table: radar span hits overlapping centers only, and an
        // unseen center is recorded so its CAC is refused.
        let mut table = DfsTable::new();
        if !table.start_cac(5500, 0, CAC_FLOOR_MS) || !table.start_cac(5600, 0, CAC_FLOOR_MS) {
            return TestResult::Fail("table CAC start failed");
        }
        if table.poll(u64::from(CAC_FLOOR_MS)) != 2 {
            return TestResult::Fail("table poll must expire both CACs");
        }
        // 80 MHz span at 5530 covers 5500 but not 5600.
        if table.radar_detected(5530, 80, u64::from(CAC_FLOOR_MS)) != 2 {
            return TestResult::Fail("radar span must hit 5500 and record 5530");
        }
        if table.is_usable(5500, u64::from(CAC_FLOOR_MS)) {
            return TestResult::Fail("5500 usable after radar in span");
        }
        if !table.is_usable(5600, u64::from(CAC_FLOOR_MS)) {
            return TestResult::Fail("5600 must stay usable outside radar span");
        }
        if table.start_cac(5530, u64::from(CAC_FLOOR_MS), CAC_FLOOR_MS) {
            return TestResult::Fail("recorded radar center must refuse CAC during NOP");
        }
        TestResult::Pass
    }
    kernel_test_in!("wireless/reg", smoke_dfs_cac_nop_state_machine);
}

impl DfsChannel {
    /// Milliseconds until this channel leaves its current
    /// timed state (CAC -> usable, NOP -> available), for
    /// nl80211 DFS state reporting and AP-start deferral
    /// (#4071). `None` in the untimed states; `Some(0)` once
    /// the deadline has passed but before `poll` runs, so a
    /// caller never reports a negative or wrapped remainder.
    pub fn remaining_ms(&self, now_ms: u64) -> Option<u64> {
        match self.state {
            DfsChannelState::CacRunning { deadline_ms } | DfsChannelState::Nop { deadline_ms } => {
                Some(deadline_ms.saturating_sub(now_ms))
            }
            DfsChannelState::Available | DfsChannelState::Usable => None,
        }
    }
}

#[cfg(test)]
mod w2l5_dfs_remaining_tests {
    use super::*;

    #[test]
    fn remaining_counts_down_and_clamps() {
        let mut ch = DfsChannel::new();
        assert_eq!(ch.remaining_ms(0), None);
        assert!(ch.start_cac(1_000, CAC_FLOOR_MS));
        assert_eq!(ch.remaining_ms(1_000), Some(u64::from(CAC_FLOOR_MS)));
        assert_eq!(ch.remaining_ms(31_000), Some(30_000));
        assert_eq!(ch.remaining_ms(u64::MAX), Some(0));
        ch.radar_detected(2_000);
        assert_eq!(ch.remaining_ms(2_000), Some(NOP_MS));
    }
}
