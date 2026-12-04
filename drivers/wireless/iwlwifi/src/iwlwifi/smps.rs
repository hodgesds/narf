// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Station spatial-multiplexing power save toward the AP (B10).
//!
//! mvm without RLC offload (`RLC_CONFIG_CMD` < v3, every AX200/AX201/AX210
//! image NARF claims) sets `NL80211_FEATURE_STATIC_SMPS |
//! NL80211_FEATURE_DYNAMIC_SMPS`, so mac80211 owns the station's SMPS mode:
//! `req_smps` starts AUTOMATIC, which resolves to DYNAMIC while power save
//! is on and OFF otherwise (cfg.c `__ieee80211_request_smps_mgd`, mlme.c
//! association). The (re)association request's HT SM Power Save field
//! carries the mode; later changes go out as HT SM Power Save action frames
//! (ht.c `ieee80211_send_smps_action`) and take effect on their ACK
//! (status.c `ieee80211_handle_smps_status`). The channel context's RX
//! chains follow (chan.c `ieee80211_recalc_smps_chanctx`) and reach firmware
//! as RLC v2 chain info (mvm/phy-ctxt.c `iwl_mvm_phy_ctxt_set_rxchain`).
//! Driver requesters (BT coex, thermal, P2P protection, firmware dual-chain)
//! are aggregated as mvm/utils.c `iwl_mvm_update_smps`.
//!
//! mld (Bz/Sc) has no driver SMPS: firmware does it under
//! `POWER_FLAGS_ENABLE_SMPS` (ps.rs) and the HT field stays "disabled".
use super::ps::PowerScheme;

/// `enum ieee80211_smps_mode`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(in crate::iwlwifi) enum Mode {
    #[default]
    Automatic,
    Off,
    Static,
    Dynamic,
}

impl Mode {
    /// HT Capabilities Info SM Power Save bits (`WLAN_HT_CAP_SM_PS_*`
    /// shifted by `IEEE80211_HT_CAP_SM_PS_SHIFT`).
    pub(in crate::iwlwifi) fn ht_cap_bits(self) -> u16 {
        match self {
            Mode::Static => 0,
            Mode::Dynamic => 1 << 2,
            Mode::Off | Mode::Automatic => 3 << 2,
        }
    }
    /// `WLAN_HT_SMPS_CONTROL_*` of the SM Power Save action frame.
    fn control(self) -> u8 {
        match self {
            Mode::Static => 1,
            Mode::Dynamic => 3,
            Mode::Off | Mode::Automatic => 0,
        }
    }
}

/// `enum iwl_mvm_smps_type_request`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::iwlwifi) enum Requester {
    BtCoex = 0,
    Thermal = 1,
    Protection = 2,
    Firmware = 3,
}

/// `WLAN_CATEGORY_HT`, `WLAN_HT_ACTION_SMPS`.
const CATEGORY_HT: u8 = 7;
const ACTION_SMPS: u8 = 1;

/// `PHY_RX_CHAIN_VALID_POS`, `PHY_RX_CHAIN_CNT_POS`,
/// `PHY_RX_CHAIN_MIMO_CNT_POS`.
const RX_CHAIN_VALID_POS: u32 = 1;
const RX_CHAIN_CNT_POS: u32 = 10;
const RX_CHAIN_MIMO_CNT_POS: u32 = 12;

/// `iwl_mvm_phy_ctxt_set_rxchain` without debugfs: idle = static,
/// active = dynamic, and both chains when only one is active and RX
/// diversity is allowed.
pub(in crate::iwlwifi) fn rx_chain_info(
    valid_rx_ant: u32,
    chains_static: u8,
    chains_dynamic: u8,
    diversity: bool,
) -> u32 {
    let (mut idle, mut active) = (u32::from(chains_static), u32::from(chains_dynamic));
    if active == 1 && diversity {
        idle = 2;
        active = 2;
    }
    (valid_rx_ant << RX_CHAIN_VALID_POS)
        | (idle << RX_CHAIN_CNT_POS)
        | (active << RX_CHAIN_MIMO_CNT_POS)
}

/// mvm/utils.c `iwl_mvm_rx_diversity_allowed` for these families
/// (`rx_with_siso_diversity` is never set): only in CAM, with more than one
/// valid RX antenna and no driver STATIC/DYNAMIC request.
pub(in crate::iwlwifi) fn diversity_allowed(
    scheme: PowerScheme,
    valid_rx_ant: u32,
    driver_requested: bool,
) -> bool {
    scheme == PowerScheme::Cam && valid_rx_ant.count_ones() > 1 && !driver_requested
}

/// `struct iwl_rlc_config_cmd` v2 for `phy_id` (phy-ctxt.c
/// `iwl_mvm_phy_send_rlc`).
pub(in crate::iwlwifi) fn rlc_command(phy_id: u32, rx_chain_info: u32) -> [u8; 32] {
    let mut body = [0; 32];
    body[..4].copy_from_slice(&phy_id.to_le_bytes());
    body[4..8].copy_from_slice(&rx_chain_info.to_le_bytes());
    body
}

/// mvm sets the SMPS driver features unless RLC is offloaded (`RLC_CONFIG_CMD`
/// v3+, mvm.h `iwl_mvm_has_rlc_offload`).
pub(in crate::iwlwifi) fn mvm_feature(rlc_version: Option<u8>) -> bool {
    rlc_version.is_none_or(|version| version < 3)
}

/// mlme.c `ieee80211_add_ht_ie` with the link's SMPS mode: rewrite the SM
/// Power Save field of the HT Capabilities element in an element list.
pub(in crate::iwlwifi) fn set_ht_sm_power_save(ies: &mut [u8], mode: Mode) {
    let mut at = 0;
    while at + 2 <= ies.len() {
        let len = usize::from(ies[at + 1]);
        if at + 2 + len > ies.len() {
            return;
        }
        if ies[at] == 45 && len >= 2 {
            let cap = u16::from_le_bytes([ies[at + 2], ies[at + 3]]);
            let cap = (cap & !(3 << 2)) | mode.ht_cap_bits();
            ies[at + 2..at + 4].copy_from_slice(&cap.to_le_bytes());
            return;
        }
        at += 2 + len;
    }
}

fn elements(ies: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    let mut rest = ies;
    core::iter::from_fn(move || {
        let (&id, tail) = rest.split_first()?;
        let (&len, tail) = tail.split_first()?;
        let body = tail.get(..usize::from(len))?;
        rest = &tail[usize::from(len)..];
        Some((id, body))
    })
}

/// The association's PHY mode (`link->u.mgd.conn.mode`).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(in crate::iwlwifi) enum ConnMode {
    Legacy,
    Ht,
    Vht,
    He,
}

/// mlme.c `ieee80211_max_rx_chains` over the AP's elements, limited to the
/// local RX chains (`link->needed_rx_chains`).
pub(in crate::iwlwifi) fn needed_rx_chains(ies: &[u8], mode: ConnMode, local_rx_chains: u8) -> u8 {
    let mut chains = 1u8;
    if mode >= ConnMode::Ht {
        if let Some((_, ht)) = elements(ies).find(|(id, body)| *id == 45 && body.len() >= 26) {
            // ieee80211_mcs_to_chains: rx_mask bytes 3..6 of the MCS set.
            chains = if ht[6] != 0 {
                4
            } else if ht[5] != 0 {
                3
            } else if ht[4] != 0 {
                2
            } else {
                1
            };
        }
    }
    if mode >= ConnMode::Vht {
        if let Some((_, vht)) = elements(ies).find(|(id, body)| *id == 191 && body.len() >= 12) {
            let tx_mcs_map = u16::from_le_bytes([vht[8], vht[9]]);
            let nss = (1..=8u8)
                .rev()
                .find(|nss| (tx_mcs_map >> (2 * (nss - 1))) & 3 != 3)
                .unwrap_or(0);
            chains = chains.max(nss);
        }
    }
    if mode >= ConnMode::He {
        if let Some((_, he)) =
            elements(ies).find(|(id, body)| *id == 255 && body.first() == Some(&35))
        {
            // ext id, 6 MAC + 11 PHY capability bytes, then MCS/NSS sets.
            let cap = &he[1..];
            if cap.len() >= 17 {
                let phy0 = cap[6];
                let size =
                    4 + if phy0 & 0x08 != 0 { 4 } else { 0 } + if phy0 & 0x10 != 0 { 4 } else { 0 };
                if cap.len() >= 17 + size {
                    let top = |map: u16| {
                        (0..8u8)
                            .rev()
                            .find(|i| (map >> (2 * i)) & 3 != 3)
                            .map(|i| i + 1)
                    };
                    if let Some(n) = top(u16::from_le_bytes([cap[19], cap[20]])) {
                        chains = chains.max(n);
                    }
                    if phy0 & 0x08 != 0 {
                        if let Some(n) = top(u16::from_le_bytes([cap[23], cap[24]])) {
                            chains = chains.max(n);
                        }
                    }
                }
            }
        }
    }
    chains.min(local_rx_chains.max(1))
}

/// One station link's SMPS state: the driver requests, mac80211's
/// `req_smps` / `smps_mode` and the channel context's RX chains.
#[derive(Clone, Debug)]
pub(in crate::iwlwifi) struct Smps {
    /// `NL80211_FEATURE_DYNAMIC_SMPS` (mvm without RLC offload).
    feature: bool,
    valid_rx_ant: u32,
    scheme: PowerScheme,
    /// mvm `link->smps_requests[]`.
    requests: [Mode; 4],
    /// mac80211 `link->u.mgd.driver_smps_mode`.
    driver_mode: Mode,
    /// mac80211 `link->u.mgd.req_smps`.
    req: Mode,
    /// mac80211 `link->smps_mode` (changed by an ACKed action frame).
    mode: Mode,
    /// `sdata->u.mgd.powersave`.
    powersave: bool,
    tdls: bool,
    associated: bool,
    /// The association is HT or better (`chanreq.oper.width !=
    /// NL80211_CHAN_WIDTH_20_NOHT`).
    ht: bool,
    needed_rx_chains: u8,
    /// An SM Power Save action frame mac80211 must transmit.
    action: Option<Mode>,
}

impl Smps {
    pub(in crate::iwlwifi) fn new(
        feature: bool,
        valid_rx_ant: u32,
        scheme: PowerScheme,
        powersave: bool,
    ) -> Self {
        let req = if feature { Mode::Automatic } else { Mode::Off };
        Self {
            feature,
            valid_rx_ant,
            scheme,
            requests: [Mode::Automatic; 4],
            driver_mode: Mode::Automatic,
            req,
            mode: Mode::Off,
            powersave,
            tdls: false,
            associated: false,
            ht: false,
            needed_rx_chains: 1,
            action: None,
        }
    }

    fn resolve(&self, req: Mode, tdls: bool) -> Mode {
        match req {
            Mode::Automatic if tdls || !self.powersave => Mode::Off,
            Mode::Automatic => Mode::Dynamic,
            other => other,
        }
    }

    /// The mode the next (re)association request carries (mlme.c
    /// `ieee80211_mgd_assoc` link setup) and its HT SM Power Save bits.
    pub(in crate::iwlwifi) fn association_mode(&self) -> Mode {
        self.resolve(self.req, false)
    }

    /// The association completed with `needed_rx_chains` (mlme.c
    /// `ieee80211_max_rx_chains`); `ht` is an HT-or-better connection.
    pub(in crate::iwlwifi) fn associate(&mut self, ht: bool, needed_rx_chains: u8) {
        self.mode = self.association_mode();
        self.associated = true;
        self.ht = ht;
        self.needed_rx_chains = needed_rx_chains.max(1);
        self.action = None;
    }

    pub(in crate::iwlwifi) fn disassociate(&mut self) {
        self.associated = false;
        self.action = None;
    }

    /// cfg.c `__ieee80211_request_smps_mgd`.
    fn request_mgd(&mut self, req: Mode) {
        let old = self.req;
        self.req = req;
        if old == req && req != Mode::Automatic {
            return;
        }
        if !self.associated || !self.ht {
            return;
        }
        self.action = Some(self.resolve(req, self.tdls));
    }

    /// mac80211 `ieee80211_recalc_smps` (cfg.c): an AUTOMATIC request
    /// resolves to OFF while a TDLS peer exists.
    pub(in crate::iwlwifi) fn set_tdls(&mut self, tdls: bool) {
        if self.tdls != tdls {
            self.tdls = tdls;
            self.request_mgd(self.req);
        }
    }

    /// `ieee80211_set_power_mgmt`: re-request the current mode so AUTOMATIC
    /// follows power save.
    pub(in crate::iwlwifi) fn set_powersave(&mut self, enabled: bool) {
        if enabled == self.powersave {
            return;
        }
        self.powersave = enabled;
        self.request_mgd(self.req);
    }

    /// mvm `iwl_mvm_update_smps` from one requester, then
    /// `ieee80211_request_smps` with the aggregated mode.
    pub(in crate::iwlwifi) fn request(&mut self, requester: Requester, mode: Mode) {
        if self.valid_rx_ant.count_ones() == 1 || !self.feature {
            return;
        }
        self.requests[requester as usize] = mode;
        let aggregated = if self.requests.contains(&Mode::Static) {
            Mode::Static
        } else if self.requests.contains(&Mode::Dynamic) {
            Mode::Dynamic
        } else {
            Mode::Automatic
        };
        if aggregated == self.driver_mode {
            return;
        }
        self.driver_mode = aggregated;
        self.request_mgd(aggregated);
    }

    /// The pending SM Power Save action body (category, action, control).
    pub(in crate::iwlwifi) fn action(&self) -> Option<[u8; 3]> {
        self.action
            .map(|mode| [CATEGORY_HT, ACTION_SMPS, mode.control()])
    }

    /// The action frame's TX status; only an ACK changes `smps_mode`.
    pub(in crate::iwlwifi) fn action_complete(&mut self, acked: bool) {
        if let Some(mode) = self.action.take() {
            if acked && self.associated {
                self.mode = mode;
            }
        }
    }

    pub(in crate::iwlwifi) fn mode(&self) -> Mode {
        self.mode
    }

    /// `ieee80211_recalc_smps_chanctx` for this station's channel context.
    pub(in crate::iwlwifi) fn chains(&self) -> (u8, u8) {
        if !self.associated {
            return (1, 1);
        }
        let needed = self.needed_rx_chains;
        match self.mode {
            Mode::Static => (1, 1),
            Mode::Dynamic => (1, needed),
            Mode::Off | Mode::Automatic => (needed, needed),
        }
    }

    /// The RLC v2 chain info the PHY context needs now.
    pub(in crate::iwlwifi) fn rx_chain_info(&self) -> u32 {
        let (chains_static, chains_dynamic) = self.chains();
        let requested = self
            .requests
            .iter()
            .any(|mode| matches!(mode, Mode::Static | Mode::Dynamic));
        rx_chain_info(
            self.valid_rx_ant,
            chains_static,
            chains_dynamic,
            diversity_allowed(self.scheme, self.valid_rx_ant, requested),
        )
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "smps_tests.rs"]
mod tests;
