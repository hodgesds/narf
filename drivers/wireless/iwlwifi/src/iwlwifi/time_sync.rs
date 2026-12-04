// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Hardware timestamps of Timing Measurement and FTM frames (Linux
//! mvm/time-sync.c, mld/time_sync.c; `set_hw_timestamp`):
//! WNM_80211V_TIMING_MEASUREMENT_CONFIG_CMD (DATA_PATH_GROUP 0x4,
//! `iwl_time_sync_cfg_cmd` v1) names the one peer; a received TM/FTM frame
//! from it is held until WNM_80211V_TIMING_MEASUREMENT_NOTIFICATION
//! (LEGACY_GROUP 0x67, `iwl_time_msmt_notify`) carries its t2 (RX) and t3
//! (ACK TX) times, and a transmitted one's status waits for
//! ..._CONFIRM_NOTIFICATION (0x68, `iwl_time_msmt_cfm_notify`) with t1 (TX)
//! and t4 (ACK RX). Times are GP2 in 10 ns units; the device converts them
//! with its PHC (`iwl_mvm_ptp_get_adj_time`, ptp.rs).
// The module build carries no time sync.
#![cfg_attr(not(feature = "builtin"), allow(dead_code))]
use super::station_frames::Received;
use alloc::collections::VecDeque;
#[cfg(feature = "builtin")]
use narf_lib::sync::IrqSafeSpinLock;

/// `WIDE_ID(DATA_PATH_GROUP, WNM_80211V_TIMING_MEASUREMENT_CONFIG_CMD)`.
pub(super) const CONFIG_GROUP: u8 = 5;
pub(super) const CONFIG_COMMAND: u8 = 4;
/// LEGACY_GROUP notifications.
pub(super) const MEASUREMENT: u8 = 0x67;
pub(super) const CONFIRM: u8 = 0x68;
/// `IWL_TIME_SYNC_PROTOCOL_TM` | `IWL_TIME_SYNC_PROTOCOL_FTM`.
pub(super) const PROTOCOLS: u32 = 0b11;
/// `IWL_UCODE_TLV_CAPA_TIME_SYNC_BOTH_FTM_TM`.
pub(super) const CAPA_TIME_SYNC_BOTH_FTM_TM: u32 = 108;
/// `sizeof(struct iwl_time_msmt_notify)` (with its 132-octet PTP context)
/// and `sizeof(struct iwl_time_msmt_cfm_notify)`: the RX handlers' minimum.
const MEASUREMENT_LEN: usize = 196;
const CONFIRM_LEN: usize = 36;
/// cfg80211 errnos of `iwl_mvm_time_sync_config` / `iwl_mvm_set_hw_timestamp`.
pub(super) const EOPNOTSUPP: i32 = 95;
pub(super) const ENOBUFS: i32 = 105;
/// The bound on how long a transmitted frame's status waits for its
/// confirmation (the firmware sends it on the peer's ACK).
pub(super) const CONFIRM_WAIT_MS: u64 = 100;

/// `iwl_time_sync_cfg_cmd` (VER_1): protocols, peer, two reserved octets.
pub(super) fn config_command(peer: [u8; 6], protocols: u32) -> [u8; 12] {
    let mut out = [0; 12];
    out[..4].copy_from_slice(&protocols.to_le_bytes());
    out[4..10].copy_from_slice(&peer);
    out
}

/// The dialog token of a Timing Measurement frame
/// (`ieee80211_is_timing_measurement`: WNM-Unprotected action 1, at least
/// `IEEE80211_MIN_ACTION_SIZE(wnm_timing_msr)`) or of an FTM frame
/// (`ieee80211_is_ftm`: Public action 33, `MIN_ACTION_SIZE(ftm)`).
pub(super) fn measurement_token(frame: &[u8]) -> Option<u8> {
    if frame.first() != Some(&0xd0) {
        return None;
    }
    match (frame.get(24), frame.get(25)) {
        (Some(11), Some(1)) if frame.len() >= 38 => Some(frame[26]),
        (Some(4), Some(33)) if frame.len() >= 44 => Some(frame[26]),
        _ => None,
    }
}

/// A notification's peer, dialog token and its two GP2 times (10 ns).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Times {
    pub peer: [u8; 6],
    pub token: u32,
    pub first: u64,
    pub second: u64,
}

fn word(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}
fn wide(bytes: &[u8], high: usize) -> u64 {
    (u64::from(word(bytes, high)) << 32) | u64::from(word(bytes, high + 4))
}

/// `iwl_time_msmt_notify`: t2 (RX) and t3 (ACK TX) of a received frame.
pub(super) fn parse_measurement(payload: &[u8]) -> Option<Times> {
    (payload.len() >= MEASUREMENT_LEN).then(|| Times {
        peer: payload[..6].try_into().unwrap(),
        token: word(payload, 8),
        first: wide(payload, 40),
        second: wide(payload, 52),
    })
}

/// `iwl_time_msmt_cfm_notify`: t1 (TX) and t4 (ACK RX) of a sent frame.
pub(super) fn parse_confirm(payload: &[u8]) -> Option<Times> {
    (payload.len() >= CONFIRM_LEN).then(|| Times {
        peer: payload[..6].try_into().unwrap(),
        token: word(payload, 8),
        first: wide(payload, 12),
        second: wide(payload, 24),
    })
}

/// `iwl_mvm_is_skb_match`: the frame's SA or DA is the peer and its dialog
/// token is the notification's.
pub(super) fn matches(frame: &[u8], times: &Times) -> bool {
    frame.len() >= 22
        && (frame[10..16] == times.peer || frame[4..10] == times.peer)
        && measurement_token(frame).is_some_and(|token| u32::from(token) == times.token)
}

/// `time_sync.frame_list`: received frames held for their notification.
#[derive(Default)]
pub(super) struct Held {
    frames: VecDeque<Received>,
}
impl Held {
    /// The firmware notifies frames in order; few are ever outstanding.
    const DEPTH: usize = 4;
    pub fn hold(&mut self, frame: Received) {
        if self.frames.len() == Self::DEPTH {
            self.frames.pop_front();
        }
        self.frames.push_back(frame);
    }
    /// `iwl_mvm_time_sync_find_skb`: frames ahead of the match got no
    /// notification and are dropped.
    pub fn release(&mut self, times: &Times) -> Option<Received> {
        while let Some(mut frame) = self.frames.pop_front() {
            if matches(&frame.frame, times) {
                frame.times = Some((times.first, times.second));
                return Some(frame);
            }
        }
        None
    }
    pub fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }
    pub fn clear(&mut self) {
        self.frames.clear();
    }
}

/// The device's configuration (`set_hw_timestamp`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Config {
    pub peer: [u8; 6],
    pub protocols: u32,
    /// The command still has to reach the current firmware.
    pub pending: bool,
}

#[cfg(feature = "builtin")]
pub(super) struct Host {
    config: IrqSafeSpinLock<Config>,
    /// The last FRAME's cookie with its PHC TX and ACK times (ns), for its
    /// FRAME_TX_STATUS (`cfg80211_mgmt_tx_status_ext`).
    stamp: IrqSafeSpinLock<Option<(u64, u64, u64)>>,
}
#[cfg(feature = "builtin")]
impl Default for Host {
    fn default() -> Self {
        Self {
            config: IrqSafeSpinLock::new(Config::default()),
            stamp: IrqSafeSpinLock::new(None),
        }
    }
}
#[cfg(feature = "builtin")]
impl Host {
    pub fn stamp(&self, cookie: u64, tx_ns: u64, ack_ns: u64) {
        *self.stamp.lock() = Some((cookie, tx_ns, ack_ns));
    }
    pub fn take_stamp(&self, cookie: u64) -> Option<(u64, u64)> {
        let mut stamp = self.stamp.lock();
        match *stamp {
            Some((recorded, tx, ack)) if recorded == cookie => {
                *stamp = None;
                Some((tx, ack))
            }
            _ => None,
        }
    }
    /// `iwl_mvm_set_hw_timestamp` + `iwl_mvm_time_sync_config`'s checks: a
    /// peer is required (-EOPNOTSUPP) and the firmware keeps one; another
    /// while active is -ENOBUFS. Returns the configuration to send.
    pub fn check(&self, peer: Option<[u8; 6]>, enable: bool) -> Result<Config, i32> {
        let peer = peer.ok_or(EOPNOTSUPP)?;
        let config = self.config.lock();
        if config.protocols != 0 && config.peer != peer {
            return Err(ENOBUFS);
        }
        Ok(Config {
            peer,
            protocols: if enable { PROTOCOLS } else { 0 },
            pending: false,
        })
    }
    /// The firmware accepted `config` (`time_sync.active = protocols != 0`).
    pub fn store(&self, config: Config) {
        *self.config.lock() = Config {
            pending: false,
            ..config
        };
    }
    /// The peer whose TM/FTM frames are timestamped (`time_sync.active`).
    pub fn peer(&self) -> Option<[u8; 6]> {
        let config = self.config.lock();
        (config.protocols != 0).then_some(config.peer)
    }
    /// The firmware restarted: an active configuration is resent
    /// (mvm/fw.c, mld/fw.c `in_hw_restart`).
    pub fn lost(&self) {
        let mut config = self.config.lock();
        if config.protocols != 0 {
            config.pending = true;
        }
    }
    /// The configuration a restarted firmware still lacks.
    pub fn pending(&self) -> Option<Config> {
        let config = self.config.lock();
        config.pending.then_some(*config)
    }
    /// `pending` reached the firmware; a later `store` keeps its own.
    pub fn resent(&self, sent: Config) {
        let mut config = self.config.lock();
        if config.peer == sent.peer && config.protocols == sent.protocols {
            config.pending = false;
        }
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "time_sync_tests.rs"]
mod tests;
