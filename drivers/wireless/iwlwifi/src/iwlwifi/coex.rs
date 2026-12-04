// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! BT coexistence runtime (B20): Linux mvm/coex.c (AX200/AX201 and AX210,
//! which mvm drives) and mld/coex.c (Bz/Sc), fw/api/coex.h layouts.
//!
//! - `BT_CONFIG` at firmware start (`iwl_m{vm,ld}_send_bt_init_conf`): mvm
//!   enables SYNC2SCO, MPLUT behind `BT_MPLUT_SUPPORT` and HIGH_BAND_RET;
//!   mld always MPLUT and HIGH_BAND_RET. Sending it forgets the last BT
//!   notification and channel-inhibition command.
//! - mvm consumes `BT_PROFILE_NOTIFICATION` (`struct
//!   iwl_bt_coex_prof_old_notif`) and re-evaluates every station link on it
//!   and on a vif change (`iwl_mvm_bt_coex_notif_handle`): the
//!   `IWL_MVM_SMPS_REQ_BT_COEX` request from the BT activity grading, and
//!   before AX210 the reduced TX power toward the AP
//!   (`BT_COEX_UPDATE_REDUCED_TXP`, with beacon-RSSI hysteresis) and the
//!   channel inhibition of the 2.4GHz channel contexts (`BT_COEX_CI`).
//! - mld consumes `BT_COEX_GROUP` `PROFILE_NOTIF` v1: an all-zero body means
//!   BT is off (`bt_is_active`), the input of EMLSR link grading and exit.
// iwlwifi.ko runs the notification intake and init configuration only.
#![cfg_attr(not(feature = "builtin"), allow(dead_code))]
use super::smps::Mode;

/// `BT_CONFIG`, `BT_COEX_UPDATE_REDUCED_TXP`, `BT_COEX_CI`: legacy ids,
/// sent in `LONG_GROUP` (`DEF_ID`).
pub(in crate::iwlwifi) const BT_CONFIG: (u8, u8) = (1, 0x9b);
pub(in crate::iwlwifi) const BT_COEX_UPDATE_REDUCED_TXP: (u8, u8) = (1, 0x5c);
pub(in crate::iwlwifi) const BT_COEX_CI: (u8, u8) = (1, 0x5d);
/// `BT_PROFILE_NOTIFICATION` (legacy group).
pub(in crate::iwlwifi) const BT_PROFILE_NOTIFICATION: (u8, u8) = (0, 0xce);
/// `WIDE_ID(BT_COEX_GROUP, PROFILE_NOTIF)`.
pub(in crate::iwlwifi) const PROFILE_NOTIF: (u8, u8) = (9, 0xff);

/// `IWL_UCODE_TLV_CAPA_COEX_SCHEMA_2`, `IWL_UCODE_TLV_CAPA_BT_MPLUT_SUPPORT`.
pub(in crate::iwlwifi) const CAPA_COEX_SCHEMA_2: usize = 45;
pub(in crate::iwlwifi) const CAPA_BT_MPLUT_SUPPORT: usize = 67;

/// `enum iwl_bt_coex_mode` / `enum iwl_bt_coex_enabled_modules`.
const BT_COEX_NW: u32 = 1;
const MPLUT_ENABLED: u32 = 1 << 0;
const SYNC2SCO_ENABLED: u32 = 1 << 2;
const HIGH_BAND_RET: u32 = 1 << 4;

/// `enum iwl_bt_activity_grading`.
#[allow(dead_code)] // the whole firmware enum
pub(in crate::iwlwifi) mod grading {
    pub const BT_OFF: u32 = 0;
    pub const BT_ON_NO_CONNECTION: u32 = 1;
    pub const BT_LOW_TRAFFIC: u32 = 2;
    pub const BT_HIGH_TRAFFIC: u32 = 3;
    pub const BT_VERY_HIGH_TRAFFIC: u32 = 4;
}

/// `enum iwl_bt_coex_lut_type`.
#[allow(dead_code)] // the whole firmware enum
pub(in crate::iwlwifi) mod lut {
    pub const TIGHT: u32 = 0;
    pub const LOOSE: u32 = 1;
    pub const TX_DIS: u32 = 2;
    pub const INVALID: u32 = 0xff;
}

/// `BT_REDUCED_TX_POWER_BIT`.
const REDUCED_TX_POWER_BIT: u32 = 1 << 7;
/// `IWL_MVM_BT_COEX_EN_RED_TXP_THRESH` / `_DIS_RED_TXP_THRESH` (dBm, negated).
pub(in crate::iwlwifi) const EN_RED_TXP_THRESH: i32 = 62;
pub(in crate::iwlwifi) const DIS_RED_TXP_THRESH: i32 = 65;

/// Which Linux op-mode drives the radio, and whether it is older than
/// AX210 (`device_family < IWL_DEVICE_FAMILY_AX210`: reduced TX power and
/// channel inhibition exist only there).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(in crate::iwlwifi) enum Family {
    /// AX200/AX201 (mvm, 22000 family).
    #[default]
    Mvm22000,
    /// AX210/AX211/AX411 (mvm).
    MvmAx210,
    /// Bz/Sc (mld).
    Mld,
}

impl Family {
    fn mvm(self) -> bool {
        self != Family::Mld
    }
    fn pre_ax210(self) -> bool {
        self == Family::Mvm22000
    }
}

/// `struct iwl_bt_coex_cmd` (BT_COEX_CMD_API_S_VER_6) of
/// `iwl_mvm_send_bt_init_conf` / `iwl_mld_send_bt_init_conf`. mvm's
/// debugfs `bt_force_ant` modes are not offered.
pub(in crate::iwlwifi) fn init_conf(family: Family, mplut_capa: bool) -> [u8; 8] {
    let modules = if family.mvm() {
        // IWL_MVM_BT_COEX_SYNC2SCO and IWL_MVM_BT_COEX_MPLUT are 1.
        SYNC2SCO_ENABLED | if mplut_capa { MPLUT_ENABLED } else { 0 } | HIGH_BAND_RET
    } else {
        MPLUT_ENABLED | HIGH_BAND_RET
    };
    let mut body = [0; 8];
    body[..4].copy_from_slice(&BT_COEX_NW.to_le_bytes());
    body[4..].copy_from_slice(&modules.to_le_bytes());
    body
}

/// The fields mvm reads from `struct iwl_bt_coex_prof_old_notif`
/// (BT_COEX_PROFILE_NTFY_API_S_VER_4/5, 40 bytes). All zero is mvm's
/// cleared `last_bt_notif`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(in crate::iwlwifi) struct Profile {
    pub primary_ch_lut: u32,
    pub secondary_ch_lut: u32,
    pub bt_activity_grading: u32,
    /// RRC enabled, one bit per PHY (`ttc_status` only feeds mvm's driver
    /// rate scaling, rs.c, which these firmware-TLC families do not run).
    pub rrc_status: u8,
}

const OLD_NOTIF_LEN: usize = 40;
/// `struct iwl_bt_coex_profile_notif` v1.
const PROFILE_NOTIF_LEN: usize = 12;

impl Profile {
    /// The `RX_HANDLER` minimum size is the whole structure.
    pub(in crate::iwlwifi) fn parse(payload: &[u8]) -> Option<Self> {
        if payload.len() < OLD_NOTIF_LEN {
            return None;
        }
        let word = |at: usize| u32::from_le_bytes(payload[at..at + 4].try_into().unwrap());
        Some(Self {
            primary_ch_lut: word(24),
            secondary_ch_lut: word(28),
            bt_activity_grading: word(32),
            rrc_status: payload[37],
        })
    }
    fn phy_bit(status: u8, phy_id: u8) -> bool {
        phy_id < 8 && status & (1 << phy_id) != 0
    }
}

/// mld `iwl_mld_handle_bt_coex_notif`: whether BT is active (any nonzero
/// byte). `None` when the body is shorter than v1 (`iwl_mld_notif_is_valid`).
pub(in crate::iwlwifi) fn mld_bt_active(payload: &[u8]) -> Option<bool> {
    let body = payload.get(..PROFILE_NOTIF_LEN)?;
    Some(body.iter().any(|&byte| byte != 0))
}

/// `struct iwl_bt_coex_ci_cmd` (BT_CI_MSG_API_S_VER_2, packed 24 bytes).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(in crate::iwlwifi) struct Ci {
    pub primary_ci: u64,
    pub primary_phy: u32,
    pub secondary_ci: u64,
    pub secondary_phy: u32,
}

impl Ci {
    pub(in crate::iwlwifi) fn encode(&self) -> [u8; 24] {
        let mut body = [0; 24];
        body[..8].copy_from_slice(&self.primary_ci.to_le_bytes());
        body[8..12].copy_from_slice(&self.primary_phy.to_le_bytes());
        body[12..20].copy_from_slice(&self.secondary_ci.to_le_bytes());
        body[20..].copy_from_slice(&self.secondary_phy.to_le_bytes());
        body
    }
}

/// mvm/coex.c `iwl_ci_mask`: per 2.4GHz channel, 20MHz / 40MHz below /
/// 40MHz above.
const CI_MASK: [[u64; 3]; 15] = [
    [0, 0, 0],
    [0x0000001FFF, 0x0, 0x00007FFFFF],
    [0x000000FFFF, 0x0, 0x0003FFFFFF],
    [0x000003FFFC, 0x0, 0x000FFFFFFC],
    [0x00001FFFE0, 0x0, 0x007FFFFFE0],
    [0x00007FFF80, 0x00007FFFFF, 0x01FFFFFF80],
    [0x0003FFFC00, 0x0003FFFFFF, 0x0FFFFFFC00],
    [0x000FFFF000, 0x000FFFFFFC, 0x3FFFFFF000],
    [0x007FFF8000, 0x007FFFFFE0, 0xFFFFFF8000],
    [0x01FFFE0000, 0x01FFFFFF80, 0xFFFFFE0000],
    [0x0FFFF00000, 0x0FFFFFFC00, 0x0],
    [0x3FFFC00000, 0x3FFFFFF000, 0x0],
    [0xFFFE000000, 0xFFFFFF8000, 0x0],
    [0xFFF8000000, 0xFFFFFE0000, 0x0],
    [0xFE00000000, 0x0, 0x0],
];

/// One station link's channel context and association, the inputs of
/// `iwl_mvm_bt_notif_per_link`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(in crate::iwlwifi) struct Link {
    /// Firmware station id of the AP (`link_info->ap_sta_id`).
    pub sta_id: u8,
    /// PHY context id of the link's channel context.
    pub phy_id: u8,
    /// The channel context is on 2.4GHz (`def.chan->band`).
    pub two_ghz: bool,
    /// Control channel number (`chan->hw_value`).
    pub channel: u8,
    /// Channel-context width (MHz) and, at 40MHz or wider, its center
    /// channel number (`def.center_freq1`).
    pub width_mhz: u32,
    pub center: u8,
    /// `vif->cfg.assoc`.
    pub associated: bool,
}

impl Link {
    /// `iwl_ci_mask[chan->hw_value][ci_bw_idx]`.
    fn ci_mask(&self) -> u64 {
        let index = if self.width_mhz < 40 {
            0
        } else if self.center > self.channel {
            2
        } else {
            1
        };
        CI_MASK
            .get(usize::from(self.channel))
            .map_or(0, |row| row[index])
    }
}

/// `iwl_mvm_bt_notif_per_link`'s SMPS request for a station link
/// (`IWL_MVM_SMPS_REQ_BT_COEX`): STATIC from the static grading (VERY_HIGH
/// with `COEX_SCHEMA_2`, else HIGH), DYNAMIC from LOW, relaxed to AUTOMATIC
/// off 2.4GHz, before association and when RRC is on for the PHY.
pub(in crate::iwlwifi) fn smps(profile: &Profile, schema2: bool, link: &Link) -> Mode {
    if !link.two_ghz {
        return Mode::Automatic;
    }
    let static_grading = if schema2 {
        grading::BT_VERY_HIGH_TRAFFIC
    } else {
        grading::BT_HIGH_TRAFFIC
    };
    let activity = profile.bt_activity_grading;
    let mode = if activity >= static_grading {
        Mode::Static
    } else if activity >= grading::BT_LOW_TRAFFIC {
        Mode::Dynamic
    } else {
        Mode::Automatic
    };
    if !link.associated || Profile::phy_bit(profile.rrc_status, link.phy_id) {
        return Mode::Automatic;
    }
    mode
}

/// `iwl_get_coex_type`: the LUT firmware uses for the link's PHY, by the
/// last channel-inhibition command (a cleared one names PHY 0 primary).
pub(in crate::iwlwifi) fn coex_type(profile: &Profile, last_ci: &Ci, link: &Link) -> u32 {
    if !link.two_ghz {
        return lut::INVALID;
    }
    let phy = u32::from(link.phy_id);
    if last_ci.primary_phy == phy {
        profile.primary_ch_lut
    } else if last_ci.secondary_phy == phy {
        profile.secondary_ch_lut
    } else {
        lut::TX_DIS
    }
}

/// The reduced-TX-power state of the station toward its AP before AX210
/// (`mvmsta->bt_reduced_txpower`) and the beacon-RSSI events that move it
/// (`link_info->bf_data` `ave_beacon_signal`, `last_bt_coex_event`,
/// `bt_coex_{min,max}_thold`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(in crate::iwlwifi) struct ReducedTxp {
    /// The state firmware was last given.
    pub enabled: bool,
    /// A state to send (`iwl_mvm_bt_coex_reduced_txp`).
    pub pending: Option<bool>,
    pub ave_beacon_signal: i32,
    last_event: i32,
    min_thold: i32,
    max_thold: i32,
}

impl ReducedTxp {
    /// `iwl_mvm_bt_coex_reduced_txp`: nothing to do when unchanged.
    fn set(&mut self, enable: bool) {
        let target = self.pending.unwrap_or(self.enabled);
        if target != enable {
            self.pending = (enable != self.enabled).then_some(enable);
        }
    }
    /// `iwl_mvm_bt_coex_enable_rssi_event`.
    fn rssi_events(&mut self, enable: bool, rssi: i32) {
        self.last_event = rssi;
        self.max_thold = if enable { -EN_RED_TXP_THRESH } else { 0 };
        self.min_thold = if enable { -DIS_RED_TXP_THRESH } else { 0 };
    }
    /// The command was sent.
    pub(in crate::iwlwifi) fn sent(&mut self, enable: bool) {
        self.enabled = enable;
        if self.pending == Some(enable) {
            self.pending = None;
        }
    }
    /// `BT_COEX_UPDATE_REDUCED_TXP` body for `sta_id`.
    pub(in crate::iwlwifi) fn command(sta_id: u8, enable: bool) -> [u8; 4] {
        let value = u32::from(sta_id) | if enable { REDUCED_TX_POWER_BIT } else { 0 };
        value.to_le_bytes()
    }

    /// The reduced-TX-power part of `iwl_mvm_bt_notif_per_link`.
    fn notif(&mut self, profile: &Profile, last_ci: &Ci, link: &Link) {
        if !link.two_ghz {
            self.set(false);
            self.rssi_events(false, 0);
            return;
        }
        if coex_type(profile, last_ci, link) == lut::LOOSE
            || profile.bt_activity_grading == grading::BT_OFF
            || !link.associated
        {
            self.set(false);
            self.rssi_events(false, 0);
            return;
        }
        let ave = if self.ave_beacon_signal == 0 {
            -100
        } else {
            self.ave_beacon_signal
        };
        if ave > -EN_RED_TXP_THRESH {
            self.set(true);
        } else if ave < -DIS_RED_TXP_THRESH {
            self.set(false);
        }
        self.rssi_events(true, ave);
    }

    /// mvm/rx.c `iwl_mvm_update_link_sig` (BT coex part) for an averaged
    /// beacon signal, then `iwl_mvm_bt_rssi_event`.
    pub(in crate::iwlwifi) fn signal(
        &mut self,
        sig: i32,
        profile: &Profile,
        last_ci: &Ci,
        link: &Link,
    ) {
        if sig == 0 {
            return;
        }
        self.ave_beacon_signal = sig;
        if self.min_thold == self.max_thold {
            return;
        }
        let last = self.last_event;
        let high = if sig > self.max_thold && (last <= self.min_thold || last == 0) {
            true
        } else if sig < self.min_thold && (last >= self.max_thold || last == 0) {
            false
        } else {
            return;
        };
        self.last_event = sig;
        if profile.bt_activity_grading == grading::BT_OFF {
            return;
        }
        let enable = high && coex_type(profile, last_ci, link) != lut::LOOSE;
        self.set(enable);
    }
}

/// The device's coexistence state (mvm `last_bt_notif`, `last_bt_ci_cmd`;
/// mld `bt_is_active`) and, before AX210, the one station link's
/// reduced TX power.
#[derive(Clone, Debug, Default)]
pub(in crate::iwlwifi) struct Device {
    pub family: Family,
    pub schema2: bool,
    pub profile: Profile,
    pub bt_active: bool,
    pub last_ci: Ci,
    /// A channel-inhibition command that differs from `last_ci`.
    pub pending_ci: Option<Ci>,
    /// The station link last evaluated, and its reduced TX power.
    pub station: Option<Link>,
    pub txp: ReducedTxp,
}

impl Device {
    pub(in crate::iwlwifi) fn new(family: Family, schema2: bool) -> Self {
        Self {
            family,
            schema2,
            ..Self::default()
        }
    }

    /// `BT_CONFIG` sent: `last_bt_notif` and `last_bt_ci_cmd` cleared
    /// (mld's `bt_is_active` is cleared on restart).
    pub(in crate::iwlwifi) fn init_conf(&mut self) {
        self.profile = Profile::default();
        self.bt_active = false;
        self.last_ci = Ci::default();
        self.pending_ci = None;
    }

    /// `iwl_mvm_rx_bt_coex_old_notif` -> `iwl_mvm_bt_coex_notif_handle`.
    pub(in crate::iwlwifi) fn old_notif(&mut self, profile: Profile) {
        self.profile = profile;
        self.handle();
    }

    /// `iwl_mld_handle_bt_coex_notif`. `true` on a change
    /// (`iwl_mld_emlsr_check_bt`).
    pub(in crate::iwlwifi) fn mld_notif(&mut self, active: bool) -> bool {
        core::mem::replace(&mut self.bt_active, active) != active
    }

    /// `iwl_mvm_bt_coex_vif_change` for a changed station link. A station
    /// that left keeps the last channel inhibition until the next
    /// notification, as Linux does after `unassign_vif_chanctx`.
    pub(in crate::iwlwifi) fn station(&mut self, link: Option<Link>) {
        if link == self.station {
            return;
        }
        let new_station = match (self.station, link) {
            (Some(old), Some(new)) => old.sta_id != new.sta_id || old.associated != new.associated,
            _ => true,
        };
        self.station = link;
        if new_station {
            // BSS_CHANGED_ASSOC resets ave_beacon_signal; a new station
            // starts without reduced TX power.
            self.txp = ReducedTxp::default();
        }
        if link.is_some() {
            self.handle();
        }
    }

    /// `iwl_mvm_bt_coex_notif_handle` over the one station link.
    fn handle(&mut self) {
        if !self.family.mvm() || !self.family.pre_ax210() {
            return;
        }
        let mut primary = None;
        if let Some(link) = self.station {
            self.txp.notif(&self.profile, &self.last_ci, &link);
            if link.two_ghz {
                primary = Some(link);
            }
        }
        // One station vif: it is primary whether or not it is low latency,
        // and iwl_mvm_bt_coex_tcm_based_ci has no secondary to swap with.
        let ci = primary.map_or(Ci::default(), |link| Ci {
            primary_ci: link.ci_mask(),
            primary_phy: u32::from(link.phy_id),
            ..Ci::default()
        });
        self.pending_ci = (ci != self.last_ci).then_some(ci);
    }

    /// mvm/rx.c `iwl_mvm_update_link_sig` for the station link.
    pub(in crate::iwlwifi) fn signal(&mut self, sig: i32) {
        if !self.family.pre_ax210() {
            return;
        }
        if let Some(link) = self.station {
            self.txp.signal(sig, &self.profile, &self.last_ci, &link);
        }
    }

    /// The BT_COEX_CI command was sent (`memcpy(&mvm->last_bt_ci_cmd)`, even
    /// when firmware refused it).
    pub(in crate::iwlwifi) fn ci_sent(&mut self, ci: Ci) {
        self.last_ci = ci;
        if self.pending_ci == Some(ci) {
            self.pending_ci = None;
        }
    }

    /// The station link's `IWL_MVM_SMPS_REQ_BT_COEX` request (mvm only).
    pub(in crate::iwlwifi) fn smps(&self, link: &Link) -> Mode {
        if !self.family.mvm() {
            return Mode::Automatic;
        }
        smps(&self.profile, self.schema2, link)
    }

    /// A command is waiting for the runtime command slot.
    pub(in crate::iwlwifi) fn pending(&self) -> bool {
        self.pending_ci.is_some() || self.station.is_some() && self.txp.pending.is_some()
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "coex_tests.rs"]
mod tests;
