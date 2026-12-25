// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
//! RTL8922A periodic thermal-stat / thermal-protect loop (issue #1904,
//! thermal half).
//!
//! Linux `rtw89_phy_stat_track` (`phy.c:6269`, current master) runs in
//! the 2 s `rtw89_track_work` and does, in order: thermal update, vcore
//! protect, thermal protect, RSSI update, stat update. This module is
//! the thermal half for 8922A only:
//!
//! - `rtw89_phy_stat_thermal_update` (`phy.c:5831`): per-path
//!   `rtw89_chip_get_thermal` → `ewma_thermal_add` → `last_thermal_max`.
//! - `rtw89_phy_thermal_protect` (`phy.c:5806`): level state machine
//!   against `hal->thermal_prot_th` (step up when `th_max > th`, step
//!   down when `th_max < th - 2`, clamp `0..=LV_MAX`); its only action
//!   is `rtw89_fw_h2c_tx_duty(rtwdev, lv)` — a firmware H2C command,
//!   not a TX-power re-program.
//! - `rtw89_fw_h2c_tx_duty` (`fw.c:5746`): `H2C_CAT_MAC` /
//!   `H2C_CL_MAC_FW_OFLD` / `H2C_FUNC_TX_DUTY` (0x18, `fw.h:4851`);
//!   `w0` = pause/active intervals (`active = 100 - lv * 5`,
//!   `pause = 100 - active`); `w1` STOP bit when `lv == 0` or
//!   `lv > LV_MAX`.
//!
//! Deliberately NOT here (scope-out, see the #1904 survey):
//! - any periodic TSSI/IQK/DPK rerun (`rtw8922a_rfk_track` is an empty
//!   stub upstream, `rtw8922a.c:2425-2427`; #1944 holds);
//! - vcore protect (`phy.c:5780`): the BE implementation
//!   `rtw89_mac_set_vcore_cfg_be` (`mac_be.c:2669`) returns early
//!   unless `chip_id == RTL8922D` — 8922A never takes it;
//! - TX-power re-programming (Linux protect never does it);
//! - RSSI/stat updates (separate `stat_track` pieces).
//!
//! Thresholds: `rtw8922a_chip_info.thermal_th = {0xad, 0xb4}`
//! (`rtw8922a.c:3239`); Linux picks `[1]` (0xb4, 120 °C) under the
//! `RTW89_QUIRK_THERMAL_PROT_120C` quirk, `[0]` (0xad, 110 °C) under
//! the 110 °C quirk, else 0 (protect off, `core.c` thermal-protect
//! setup). In-tree that quirk read is
//! `be_qualification::thermal_threshold` (0xb4 for the Dell 0xa891
//! device, else 0); the threshold is a `ThermalStat` input so the
//! owner, not this module, owns the quirk decision.
//!
//! The one-shot read is the existing `phy_operating_be::source_thermal`
//! (`rtw8922a_get_thermal`, `rtw8922a.c:2657`: RR_TM trigger 1/0/1,
//! 200 µs delay, read + trim, clamp 0..255; the in-tree typed
//! `DisabledByProfile` fallback when the threshold is 0 instead of a
//! live sample). The 2 s period is the existing `track::PERIOD_MS`.
use super::{
    fwcmd_8922a::H2cCmd,
    h2c::{H2C_CAT_MAC, H2C_CL_MAC_FW_OFLD, H2C_FUNC_TX_DUTY},
    phy_operating_be::{self, Thermal},
    rfk,
};

/// `RTW89_THERMAL_PROT_LV_MAX` (`core.h:6489`).
pub(super) const LV_MAX: u8 = 5;
/// `RTW89_THERMAL_PROT_STEP` (`core.h:6490`): −5% TX duty per level.
pub(super) const STEP: u8 = 5;
/// `rtw8922a_chip_info.thermal_th[0]` (`rtw8922a.c:3239`): 110 °C.
pub(super) const THERMAL_TH_110C: u8 = 0xad;
/// `rtw8922a_chip_info.thermal_th[1]` (`rtw8922a.c:3239`): 120 °C.
pub(super) const THERMAL_TH_120C: u8 = 0xb4;
/// Length of the TX-duty H2C body: `struct rtw89_h2c_tx_duty` = w0 +
/// w1 (`fw.h:4370`).
pub(super) const TX_DUTY_LEN: usize = 8;

/// TX-duty H2C identity: `H2C_CAT_MAC` / `H2C_CL_MAC_FW_OFLD` /
/// `H2C_FUNC_TX_DUTY` (`fw.c:5746`), no ACK
/// (`rtw89_h2c_pkt_set_hdr(..., 0, 0, len)`).
pub(super) const CMD_TX_DUTY: H2cCmd = H2cCmd {
    cat: H2C_CAT_MAC,
    class: H2C_CL_MAC_FW_OFLD,
    func: H2C_FUNC_TX_DUTY,
};

/// `DECLARE_EWMA(thermal, 4, 4)` (`phy.c` `ewma_thermal_add` /
/// `ewma_thermal_read`): zero samples are unavailable and never
/// replace an already sampled mean; the mean persists across ticks.
/// Same arithmetic as `rf_tracking::Thermal` (8852B DPK), which is
/// the same Linux EWMA — the shape, not its DPK use.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Ewma(u32);
impl Ewma {
    pub(super) fn add(&mut self, sample: u8) {
        if sample == 0 {
            return;
        }
        let scaled = u32::from(sample) << 4;
        self.0 = if self.0 == 0 {
            scaled
        } else {
            ((self.0 << 2) - self.0 + scaled) >> 2
        };
    }
    pub(super) fn read(self) -> u8 {
        (self.0 >> 4) as u8
    }
}

/// `rtw89_fw_h2c_tx_duty` body (`fw.c:5746-5770`, `struct
/// rtw89_h2c_tx_duty`, `fw.h:4370`): w0 = pause[15:0] |
/// active[31:16] (`RTW89_H2C_TX_DUTY_W0_PAUSE_INTVL_MASK`
/// GENMASK(15, 0), `RTW89_H2C_TX_DUTY_W0_TX_INTVL_MASK`
/// GENMASK(31, 16)); w1 = STOP bit 0
/// (`RTW89_H2C_TX_DUTY_W1_STOP`) when `lv == 0` or `lv > LV_MAX`
/// (w0 stays zero — the body is memset, as in Linux).
/// Infallible like Linux: an out-of-range level encodes STOP,
/// never a refused build.
pub(super) fn tx_duty(level: u8) -> [u8; TX_DUTY_LEN] {
    let mut body = [0u8; TX_DUTY_LEN];
    if level == 0 || level > LV_MAX {
        body[4..8].copy_from_slice(&1u32.to_le_bytes());
        return body;
    }
    let active = 100 - u32::from(level) * u32::from(STEP);
    let pause = 100 - active;
    body[0..4].copy_from_slice(&(pause | active << 16).to_le_bytes());
    body
}

/// `rtw89_phy_stat` thermal subset + `hal->thermal_prot_lv` for one
/// 8922A device (`core.h:6527-6529`): per-path EWMA averages,
/// `last_thermal_max`, and the protect level. The 2 s cadence is the
/// caller's: `tick` is a no-op (no read, no H2C) before `next_ms`.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct ThermalStat {
    threshold: u8,
    average: [Ewma; 2],
    last_max: u8,
    level: u8,
    next_ms: u64,
}
impl ThermalStat {
    pub(super) fn new(threshold: u8) -> Self {
        Self {
            threshold,
            ..Self::default()
        }
    }
    pub(super) fn threshold(&self) -> u8 {
        self.threshold
    }
    pub(super) fn average(&self, path: usize) -> u8 {
        self.average[path].read()
    }
    pub(super) fn last_max(&self) -> u8 {
        self.last_max
    }
    pub(super) fn level(&self) -> u8 {
        self.level
    }
    pub(super) fn due(&self, now_ms: u64) -> bool {
        now_ms >= self.next_ms
    }

    /// `rtw89_phy_stat_thermal_update` (`phy.c:5831`): per-path
    /// one-shot reads; a zero read adds no EWMA sample (`if (th)`),
    /// but still participates in the raw max; a disabled-profile
    /// path contributes no sample and no max (in-tree
    /// `DisabledByProfile` is not a live 80 °C read — protect is
    /// off at threshold 0, so the max is unobserved there).
    /// `last_thermal_max` is the RAW max across paths, not the
    /// EWMA — the protect machine below reads it, exactly as in
    /// Linux.
    pub(super) fn update(&mut self, samples: [Thermal; 2]) {
        let mut max = 0u8;
        for (path, sample) in samples.into_iter().enumerate() {
            if let Thermal::Measured(value) = sample {
                if value != 0 {
                    self.average[path].add(value);
                }
                max = max.max(value);
            }
        }
        self.last_max = max;
    }

    /// `rtw89_phy_thermal_protect` (`phy.c:5806`) without
    /// committing: the level the next tick would move to, or `None`
    /// when the level is unchanged. No threshold means no
    /// protection (`if (!hal->thermal_prot_th) return`). Step up
    /// one level when `th_max > th`, step down one when
    /// `th_max < th - 2`, clamp `0..=LV_MAX`.
    pub(super) fn protect_next(&self) -> Option<u8> {
        if self.threshold == 0 {
            return None;
        }
        if self.last_max > self.threshold && self.level < LV_MAX {
            Some(self.level + 1)
        } else if self.last_max < self.threshold.saturating_sub(2) && self.level > 0 {
            Some(self.level - 1)
        } else {
            None
        }
    }

    /// `rtw89_phy_thermal_protect` (`phy.c:5806`): commit the step
    /// `protect_next` computed. Returns the new level only when it
    /// changed — an unchanged level sends no H2C.
    pub(super) fn protect(&mut self) -> Option<u8> {
        let next = self.protect_next()?;
        self.level = next;
        Some(next)
    }

    /// One `rtw89_phy_stat_track` thermal half-period
    /// (`phy.c:6269` thermal steps, `rtw89_track_work` 2 s):
    /// per-path thermal update, then thermal protect, sending the
    /// TX-duty H2C only when the level changed. Returns the new
    /// level when a duty command was sent, else `None` (not due,
    /// disabled, or level unchanged). The level step commits only
    /// after the H2C send succeeds, so a failed send retries the
    /// same step next period instead of losing it.
    pub(super) async fn tick(
        &mut self,
        io: &mut impl Io,
        now_ms: u64,
    ) -> Result<Option<u8>, rfk::Error> {
        if !self.due(now_ms) {
            return Ok(None);
        }
        self.next_ms = now_ms.saturating_add(super::track::PERIOD_MS);
        let mut samples = [Thermal::DisabledByProfile; 2];
        for (path, sample) in samples.iter_mut().enumerate() {
            *sample = io.thermal(path as u8).await?;
        }
        self.update(samples);
        let Some(level) = self.protect_next() else {
            return Ok(None);
        };
        io.tx_duty(&tx_duty(level)).await?;
        self.level = level;
        Ok(Some(level))
    }
}

/// Periodic caller owner for the 8922A thermal half: Linux
/// `rtw89_track_work` (`core.c`) is a delayed work queued at
/// `rtw89_core_start`, cancelled at stop, rescheduled every
/// `RTW89_TRACK_WORK_PERIOD` (2 s, `track::PERIOD_MS`), and skipped
/// while scanning (`rtw89_track_work` early-returns on
/// `rtw89_is_scanning`). `ThermalStat::tick` already owns the
/// cadence gate; this owner adds the queue/cancel/scan state the
/// BE station loop drives, so the loop only supplies the retained
/// radio `Port`, the clock, and its scanning flag. The TSSI half
/// is deliberately absent: `rtw8922a_rfk_track` is an empty stub
/// upstream, so there is no periodic TSSI program to call.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct TrackWork {
    stat: ThermalStat,
    queued: bool,
}
impl TrackWork {
    pub(super) fn new(threshold: u8) -> Self {
        Self {
            stat: ThermalStat::new(threshold),
            queued: false,
        }
    }
    /// Queue the delayed work (`queue_delayed_work` at core
    /// start). Idempotent: queueing a queued work is a no-op, as
    /// in Linux.
    pub(super) fn start(&mut self) {
        self.queued = true;
    }
    /// Cancel the delayed work (`cancel_delayed_work_sync` at
    /// stop): no further tick runs until `start` queues it again.
    /// Thermal state (EWMA, protect level) persists, matching
    /// Linux keeping `phy_stat` across a stop/start.
    pub(super) fn stop(&mut self) {
        self.queued = false;
    }
    pub(super) fn queued(&self) -> bool {
        self.queued
    }
    pub(super) fn stat(&self) -> &ThermalStat {
        &self.stat
    }
    /// Whether `run` would tick at `now_ms`: queued, not scanning,
    /// and the 2 s period elapsed.
    pub(super) fn due(&self, now_ms: u64, scanning: bool) -> bool {
        self.queued && !scanning && self.stat.due(now_ms)
    }
    /// One track-work invocation: skipped (no read, no H2C, no
    /// cadence consumed) when not queued or while scanning, so a
    /// scan ending after the period still ticks immediately;
    /// otherwise one thermal half-period via `ThermalStat::tick`.
    pub(super) async fn run(
        &mut self,
        io: &mut impl Io,
        now_ms: u64,
        scanning: bool,
    ) -> Result<Option<u8>, rfk::Error> {
        if !self.queued || scanning {
            return Ok(None);
        }
        self.stat.tick(io, now_ms).await
    }
}

/// The two effects one thermal tick needs from the native radio
/// owner: the one-shot per-path thermal read
/// (`phy_operating_be::Interface::thermal`) and the TX-duty H2C
/// send (`rfk::Interface::h2c`, CAT_MAC / FW_OFLD / TX_DUTY).
/// The native radio `Port` implements this; test fakes implement
/// just these two methods instead of both full interfaces.
pub(super) trait Io {
    async fn thermal(&mut self, path: u8) -> Result<Thermal, rfk::Error>;
    async fn tx_duty(&mut self, body: &[u8; TX_DUTY_LEN]) -> Result<(), rfk::Error>;
}

/// `Io` over the native radio `Port`: thermal reads go through the
/// BE radio IO port's `thermal()`; the TX-duty body goes through
/// the sealed `rfk::Interface::h2c` allowlist (CAT_MAC /
/// CL_MAC_FW_OFLD / H2C_FUNC_TX_DUTY, no C2H report expected).
impl Io for super::native_radio_be_io::Port<'_> {
    async fn thermal(&mut self, path: u8) -> Result<Thermal, rfk::Error> {
        <Self as phy_operating_be::Interface>::thermal(self, path).await
    }
    async fn tx_duty(&mut self, body: &[u8; TX_DUTY_LEN]) -> Result<(), rfk::Error> {
        <Self as rfk::Interface>::h2c(
            self,
            CMD_TX_DUTY.cat,
            CMD_TX_DUTY.class,
            CMD_TX_DUTY.func,
            body,
        )
        .await
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "thermal_be_tests.rs"]
mod tests;
