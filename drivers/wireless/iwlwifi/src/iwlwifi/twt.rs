// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! HE station TWT policy (B12): the MAC_CONFIG client `data_policy` TWT
//! bits (fw/api/mac.h `iwl_mac_data_policy`), as mvm/mac-ctxt.c
//! `iwl_mvm_mac_ctxt_cmd_sta_get_twt_policy` (mvm/mld-mac.c, HE only) and
//! mld/iface.c `iwl_mld_fill_mac_cmd_sta` (per HE link) compute them from
//! mac80211's `bss_conf.twt_{requester,protected,broadcast}`.
//!
//! iwlwifi's station HE capabilities (iwl-nvm-parse.c `iwl_iftype_cap`)
//! set neither HE MAC CAP0 TWT_REQ nor CAP2 BCAST_TWT, so mac80211
//! (mlme.c `ieee80211_twt_req_supported` / `ieee80211_twt_bcast_support`)
//! never sets `twt_requester` or `twt_broadcast`: `TWT_SUPPORTED` and
//! `BROADCAST_TWT_SUPPORTED` are never sent. `twt_protected` only needs
//! the AP's RSNXE Protected TWT Operations bit in the association response
//! and `NL80211_EXT_FEATURE_PROTECTED_TWT`, which both op-modes set with
//! `IWL_UCODE_TLV_CAPA_PROTECTED_TWT`.

/// `IWL_UCODE_TLV_CAPA_PROTECTED_TWT`.
pub(super) const CAPA_PROTECTED_TWT: usize = 56;
/// fw/api/mac.h `PROTECTED_TWT_SUPPORTED`.
pub(super) const PROTECTED_TWT_SUPPORTED: u16 = 1 << 3;
/// MAC_CONFIG `client.data_policy` (le16) offset in the 52-byte command.
pub(super) const DATA_POLICY_OFFSET: usize = 44;

/// `WLAN_RSNX_CAPA_PROTECTED_TWT` in the first RSNXE octet (element 244).
fn rsnx_protected_twt(ies: &[u8]) -> bool {
    let mut rest = ies;
    while let [id, len, tail @ ..] = rest {
        let Some(body) = tail.get(..usize::from(*len)) else {
            return false;
        };
        if *id == 244 {
            return body.first().is_some_and(|b| b & 0x10 != 0);
        }
        rest = &tail[body.len()..];
    }
    false
}

/// The TWT `data_policy` bits for an association: `response_ies` are the
/// association response elements (mlme.c `ieee80211_assoc_config_link`),
/// `protected_twt` the firmware capability, `he` whether the link is HE.
pub(super) fn data_policy(response_ies: &[u8], protected_twt: bool, he: bool) -> u16 {
    if he && protected_twt && rsnx_protected_twt(response_ies) {
        PROTECTED_TWT_SUPPORTED
    } else {
        0
    }
}

/// Apply `policy` to a MAC_CONFIG body.
pub(super) fn apply(mac: &mut [u8; 52], policy: u16) {
    let at = DATA_POLICY_OFFSET;
    let value = u16::from_le_bytes([mac[at], mac[at + 1]]) | policy;
    mac[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "twt_tests.rs"]
mod tests;
