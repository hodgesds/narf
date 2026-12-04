// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! The association the FTM initiator (ftm_initiator.rs) names in
//! TOF_RANGE_REQ_CMD: `vif->cfg.assoc`, `bss_conf.bssid`, `mvmvif->id`
//! and the AP station (`iwl_mvm_ftm_cmd_common`, `iwl_mvm_ftm_set_sta`).
use super::super::ftm_initiator::Association;
use super::*;

impl Connection {
    /// An authorized single-link non-P2P association: MAC 0 and the AP
    /// station 0 of the Gen3 station owner, `sta->mfp` from the
    /// negotiated PMF. `None` while the association is still forming.
    pub(in crate::iwlwifi) fn ftm_association(&self) -> Option<Association> {
        (self.mld.is_none() && self.client.is_none() && self.authorized).then_some(Association {
            bssid: self.beacon.bssid,
            mac_id: 0,
            ap_sta_id: 0,
            mfp: self.pmf_negotiated,
        })
    }
}
