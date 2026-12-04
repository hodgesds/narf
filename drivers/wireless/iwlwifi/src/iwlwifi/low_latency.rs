// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Traffic-driven low-latency mode (B13) for one station MAC: mvm/utils.c
//! TCM (`iwl_mvm_rx_handle_tcm` / `iwl_mvm_tx_pkt_queued` counting,
//! `iwl_mvm_calc_tcm_stats`, `iwl_mvm_tcm_iter`, `iwl_mvm_update_low_latency`,
//! `iwl_mvm_send_low_latency_cmd`) and mld/low_latency.c
//! (`iwl_mld_low_latency_update_counters`, `iwl_mld_calc_low_latency`,
//! `iwl_mld_vif_update_low_latency`, `iwl_mld_send_low_latency_cmd`).
//!
//! More than 100 VO/VI packets inside the 10 s window turn low latency on
//! at the next 500 ms evaluation; it turns off only when a window ends
//! below the threshold. mvm counts unicast data RX from the AP and every
//! queued data TX by access category; mld counts unicast QoS data RX
//! only. Every claimed firmware has `IWL_UCODE_TLV_CAPA_DYNAMIC_QUOTA`, so
//! mvm sends `LOW_LATENCY_CMD` and needs no TIME_QUOTA update.

/// fw/api/mac-cfg.h MAC_CONF_GROUP `LOW_LATENCY_CMD`.
pub(super) const LOW_LATENCY_CMD: (u8, u8) = (3, 3);
/// fw/file.h `IWL_UCODE_TLV_CAPA_DYNAMIC_QUOTA`.
pub(super) const CAPA_DYNAMIC_QUOTA: u32 = 44;

/// `IWL_MVM_TCM_LOWLAT_ENABLE_THRESH` / `MLD_LL_ENABLE_THRESH`.
const ENABLE_THRESH: u32 = 100;
/// `MVM_TCM_PERIOD_MSEC` / `MLD_LL_WK_INTERVAL_MSEC`.
const PERIOD_MS: u64 = 500;
/// `MVM_LL_PERIOD` / `MLD_LL_ACTIVE_WK_PERIOD` (10 s).
const WINDOW_MS: u64 = 10_000;

/// mac80211 `ieee802_1d_to_ac` for a QoS TID: VO or VI.
pub(super) fn tid_is_vo_vi(tid: u8) -> bool {
    matches!(tid & 7, 4..=7)
}

/// The QoS TID of a received/transmitted 802.11 data header, `None` for
/// non-QoS data (mvm counts it as BE).
pub(super) fn qos_tid(frame: &[u8]) -> Option<u8> {
    let fc = *frame.first()?;
    // Data type with the QoS subtype bit.
    if fc & 0x0c != 0x08 || fc & 0x80 == 0 {
        return None;
    }
    let to_from = frame.get(1)? & 3;
    let offset = if to_from == 3 { 30 } else { 24 };
    frame.get(offset).map(|qos| qos & 15)
}

/// `LOW_LATENCY_CMD` (`struct iwl_mac_low_latency_cmd`).
pub(super) fn command(mac_id: u32, low_latency: bool) -> [u8; 8] {
    let mut out = [0; 8];
    out[..4].copy_from_slice(&mac_id.to_le_bytes());
    if low_latency {
        // "currently we don't care about the direction".
        out[4] = 1;
        out[5] = 1;
    }
    out
}

/// Which op-mode's counting and window rules apply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum OpMode {
    Mvm,
    Mld,
}

/// One MAC's traffic-driven low-latency state.
#[derive(Clone, Copy, Debug)]
pub(super) struct Detector {
    op: OpMode,
    /// VO/VI packets since the window started.
    vo_vi: u32,
    /// mvm `tcm.ll_ts` (window start) / mld `window_start[mac]` (set by
    /// the first VO/VI packet).
    window_start: Option<u64>,
    /// Last evaluation (`tcm.ts` / `low_latency.timestamp`).
    last_eval: u64,
    /// A counted packet arrived since (it schedules the work).
    since_eval: bool,
    /// `LOW_LATENCY_TRAFFIC` cause (the TCM result).
    traffic: bool,
    /// The firmware's accepted state (`None` before the first command).
    applied: Option<bool>,
    /// `LOW_LATENCY_CMD` is sent at all (mvm: DYNAMIC_QUOTA).
    command: bool,
}

impl Detector {
    pub(super) fn new(op: OpMode, command: bool, now_ms: u64) -> Self {
        Self {
            op,
            vo_vi: 0,
            window_start: (op == OpMode::Mvm).then_some(now_ms),
            last_eval: now_ms,
            since_eval: false,
            traffic: false,
            applied: Some(false),
            command,
        }
    }

    /// One unicast data frame from the AP (`qos` its TID, if QoS).
    pub(super) fn count_rx(&mut self, tid: Option<u8>, now_ms: u64) {
        // mld counts QoS data only; mvm counts non-QoS as BE: neither VO/VI.
        self.count(tid.is_some_and(tid_is_vo_vi), now_ms);
    }

    /// One queued data frame (mvm only: `iwl_mvm_tx_pkt_queued`).
    pub(super) fn count_tx(&mut self, tid: Option<u8>, now_ms: u64) {
        if self.op == OpMode::Mvm {
            self.count(tid.is_some_and(tid_is_vo_vi), now_ms);
        }
    }

    fn count(&mut self, vo_vi: bool, now_ms: u64) {
        if !vo_vi {
            return;
        }
        self.vo_vi = self.vo_vi.saturating_add(1);
        self.since_eval = true;
        if self.window_start.is_none() {
            self.window_start = Some(now_ms.max(1));
        }
    }

    /// Whether the periodic evaluation is due: traffic re-arms it after
    /// 500 ms; an active low latency is re-evaluated when its window ends.
    pub(super) fn due(&self, now_ms: u64) -> bool {
        let traffic = self.since_eval && now_ms > self.last_eval + PERIOD_MS;
        let expiring = self.traffic
            && self
                .window_start
                .is_some_and(|start| now_ms > start + WINDOW_MS);
        traffic || expiring
    }

    /// The periodic evaluation when it is due. mvm `iwl_mvm_tcm_work` and
    /// mld `iwl_mld_low_latency_wk` are host bookkeeping: only a changed
    /// state reaches firmware ([`Self::pending`]), so the receive/transmit
    /// path runs this in place instead of scheduling firmware work.
    pub(super) fn tick(&mut self, now_ms: u64) {
        if self.due(now_ms) {
            self.evaluate(now_ms);
        }
    }

    /// `iwl_mvm_calc_tcm_stats` / `iwl_mld_calc_low_latency` for this MAC.
    pub(super) fn evaluate(&mut self, now_ms: u64) {
        self.last_eval = now_ms;
        self.since_eval = false;
        let Some(start) = self.window_start else {
            return;
        };
        let expired = now_ms > start + WINDOW_MS;
        let total = self.vo_vi;
        if expired {
            self.window_start = Some(now_ms);
            self.vo_vi = 0;
        }
        if total > ENABLE_THRESH {
            self.traffic = true;
        } else if expired {
            self.traffic = false;
        }
    }

    /// `iwl_*_vif_low_latency`: the vif's current low-latency state.
    pub(super) fn low_latency(&self) -> bool {
        self.traffic
    }

    /// The `LOW_LATENCY_CMD` body the firmware still needs.
    pub(super) fn pending(&self) -> Option<bool> {
        (self.command && self.applied != Some(self.traffic)).then_some(self.traffic)
    }

    /// The command's receipt. mld reverts the cause on failure
    /// (`iwl_mld_vif_update_low_latency`); mvm only logs it.
    pub(super) fn complete(&mut self, state: bool, accepted: bool) {
        if accepted {
            self.applied = Some(state);
        } else if self.op == OpMode::Mld {
            self.traffic = self.applied.unwrap_or(false);
        } else {
            self.applied = Some(state);
        }
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "low_latency_tests.rs"]
mod tests;
