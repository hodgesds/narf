// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! Negotiated TID-to-link mapping (TTLM) for the native Sc/Bz station
//! MLD, as Linux mac80211 runs it for iwl mld (`IWL_MLD_CAPA_OPS`).
//!
//! Linux sources: `net/mac80211/mlme.c` `ieee80211_req_neg_ttlm`,
//! `ieee80211_send_neg_ttlm_req`, `ieee80211_neg_ttlm_add_suggested_map`,
//! `ieee80211_parse_neg_ttlm`, `ieee80211_process_neg_ttlm_req`,
//! `ieee80211_send_neg_ttlm_res`, `ieee80211_process_neg_ttlm_res`,
//! `ieee80211_process_ttlm_teardown`, `ieee80211_apply_neg_ttlm`,
//! `ieee80211_ttlm_set_links` and `ieee80211_neg_ttlm_timeout_work`;
//! `net/mac80211/rx.c` `ieee80211_rx_h_action` (Protected EHT lengths);
//! `drivers/net/wireless/intel/iwlwifi/mld/mac80211.c`
//! `iwl_mld_can_neg_ttlm` and `IWL_MLD_CAPA_OPS`.
//!
//! The rules mac80211 applies, mirrored here:
//! - A negotiated TTLM element carries no switch time or expected
//!   duration (`ieee80211_parse_neg_ttlm` refuses them): a mapping is in
//!   effect as soon as it is applied.
//! - A station request (`set_ttlm`) needs the AP MLD's MLD Capabilities
//!   and Operations TTLM-negotiation field, maps inside the valid links
//!   and the driver's `can_neg_ttlm`; the mapping is applied before the
//!   request is sent, and a 200 ms response timeout disconnects. A
//!   response with the current dialog token cancels the timeout; any
//!   status but SUCCESS disconnects.
//! - An AP request is parsed (one BOTH element, or a DOWN and an UP
//!   element), checked against the valid links and `can_neg_ttlm`,
//!   applied when accepted, and always answered: SUCCESS, or
//!   DENIED_TID_TO_LINK_MAPPING (133). iwl mld never suggests a map.
//! - Applying a mapping suspends the valid, non-dormant links outside it
//!   (they become dormant); a teardown from the AP releases the
//!   suspended links. Any later negotiated or advertised switch first
//!   discards a negotiated mapping in effect (`ieee80211_ttlm_set_links`).
//! - iwl mld accepts only one link set for every TID and both
//!   directions; nothing is configured in firmware for it
//!   (`iwl_mld_vif_cfg_changed` ignores BSS_CHANGED_MLD_TTLM): the
//!   mapping acts through the active and dormant links.
//!
//! Linux has no caller of `ieee80211_send_teardown_neg_ttlm` (a driver
//! export iwlwifi does not use), so the station never sends a teardown.

use super::sc_emlsr::{
    TtlmState, TTLM_DEF_LINK_MAP, TTLM_DIRECTION_BOTH, TTLM_EXPECTED_DUR_PRESENT, TTLM_EXT_ID,
    TTLM_LINK_MAP_SIZE, TTLM_SWITCH_TIME_PRESENT,
};
use alloc::vec::Vec;

/// `WLAN_CATEGORY_PROTECTED_EHT` (include/linux/ieee80211.h).
pub(super) const PROT_EHT_CATEGORY: u8 = 37;

/// `enum ieee80211_protected_eht_actioncode` (ieee80211-eht.h).
pub(super) const PROT_EHT_TTLM_REQUEST: u8 = 0;
pub(super) const PROT_EHT_TTLM_RESPONSE: u8 = 1;
pub(super) const PROT_EHT_TTLM_TEARDOWN: u8 = 2;

/// `IEEE80211_MLD_CAP_OP_TID_TO_LINK_MAP_NEG_SUPP` (mask) and the SAME
/// value in that field (ieee80211-eht.h): iwl mld's IWL_MLD_CAPA_OPS
/// claims SAME (one mapping for both directions).
pub(super) const MLD_CAP_OP_TTLM_NEG_SUPP: u16 = 0x0060;
pub(super) const MLD_CAP_OP_TTLM_NEG_SAME: u16 = 0x0020;

/// `IEEE80211_TTLM_DIRECTION_DOWN/UP` (BOTH is shared with sc_emlsr).
const TTLM_DIRECTION_DOWN: u8 = 0;
const TTLM_DIRECTION_UP: u8 = 1;

/// `WLAN_STATUS_DENIED_TID_TO_LINK_MAPPING` and
/// `WLAN_STATUS_PREF_TID_TO_LINK_MAPPING_SUGGESTED`.
pub(super) const STATUS_DENIED_TID_TO_LINK_MAPPING: u16 = 133;
pub(super) const STATUS_PREF_TID_TO_LINK_MAPPING_SUGGESTED: u16 = 134;

/// mlme.c `IEEE80211_NEG_TTLM_REQ_TIMEOUT` (HZ / 5).
pub(super) const NEG_TTLM_REQ_TIMEOUT_MS: u64 = 200;

/// `IEEE80211_MIN_ACTION_SIZE` of each Protected EHT TTLM action, as
/// action-body lengths (category onwards): `ttlm_req` (token),
/// `ttlm_res` (token, status) and `ttlm_tear_down` (none).
const MIN_TTLM_REQUEST: usize = 3;
const MIN_TTLM_RESPONSE: usize = 5;
const MIN_TTLM_TEARDOWN: usize = 2;

/// `struct ieee80211_neg_ttlm` (without `valid`, which is `Option`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct NegTtlm {
    pub downlink: [u16; 8],
    pub uplink: [u16; 8],
}

impl NegTtlm {
    fn union(&self) -> u16 {
        self.downlink
            .iter()
            .chain(self.uplink.iter())
            .fold(0, |map, link| map | link)
    }
}

/// `enum ieee80211_neg_ttlm_res`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum NegRes {
    Accept,
    Reject,
    SuggestPreferred,
}

/// mld/mac80211.c `iwl_mld_can_neg_ttlm`: every TID mapped to the same
/// link set, identically in both directions.
pub(super) fn can_neg_ttlm(neg: &NegTtlm) -> NegRes {
    let map = neg.downlink[0];
    if (0..8).any(|tid| neg.downlink[tid] != neg.uplink[tid] || neg.uplink[tid] != map) {
        return NegRes::Reject;
    }
    NegRes::Accept
}

/// rx.c `ieee80211_rx_h_action` for WLAN_CATEGORY_PROTECTED_EHT on a
/// station: whether an action body (category onwards) is a TTLM action
/// of at least its minimum size. A shorter one is dropped as invalid.
pub(super) fn ttlm_action_admitted(body: &[u8]) -> bool {
    match (body.first(), body.get(1)) {
        (Some(&PROT_EHT_CATEGORY), Some(&PROT_EHT_TTLM_REQUEST)) => body.len() >= MIN_TTLM_REQUEST,
        (Some(&PROT_EHT_CATEGORY), Some(&PROT_EHT_TTLM_RESPONSE)) => {
            body.len() >= MIN_TTLM_RESPONSE
        }
        (Some(&PROT_EHT_CATEGORY), Some(&PROT_EHT_TTLM_TEARDOWN)) => {
            body.len() >= MIN_TTLM_TEARDOWN
        }
        _ => false,
    }
}

/// parse.c: at most two size-valid TID-to-link mapping elements (ext id
/// 109) of an element stream, each as its body after the extension id.
fn ttlm_elements(ies: &[u8]) -> Vec<&[u8]> {
    let mut found = Vec::new();
    let mut rest = ies;
    while rest.len() >= 2 {
        let len = usize::from(rest[1]);
        let Some(body) = rest.get(2..2 + len) else {
            break;
        };
        if rest[0] == 255
            && body.first() == Some(&TTLM_EXT_ID)
            && super::sc_emlsr::ttlm_size_ok(&body[1..])
            && found.len() < 2
        {
            found.push(&body[1..]);
        }
        rest = &rest[2 + len..];
    }
    found
}

/// mlme.c `ieee80211_parse_neg_ttlm` over one size-valid element body
/// (control byte first): returns the element's direction and fills its
/// TIDs of `neg` (an absent TID maps no link).
pub(super) fn parse_neg_ttlm(data: &[u8], valid: u16, neg: &mut NegTtlm) -> Result<u8, ()> {
    let control = *data.first().ok_or(())?;
    // No mapping switch time or expected duration in negotiated TTLM.
    if control & (TTLM_SWITCH_TIME_PRESENT | TTLM_EXPECTED_DUR_PRESENT) != 0 {
        return Err(());
    }
    if control & TTLM_DEF_LINK_MAP != 0 {
        neg.downlink = [valid; 8];
        neg.uplink = [valid; 8];
        return Ok(TTLM_DIRECTION_BOTH);
    }
    let direction = control & 3;
    if !matches!(
        direction,
        TTLM_DIRECTION_DOWN | TTLM_DIRECTION_UP | TTLM_DIRECTION_BOTH
    ) {
        return Err(());
    }
    let presence = *data.get(1).ok_or(())?;
    let size = if control & TTLM_LINK_MAP_SIZE != 0 {
        1
    } else {
        2
    };
    let mut pos = 2;
    for tid in 0..8 {
        let map = if presence & (1 << tid) != 0 {
            let map = match size {
                1 => u16::from(*data.get(pos).ok_or(())?),
                _ => u16::from_le_bytes([*data.get(pos).ok_or(())?, *data.get(pos + 1).ok_or(())?]),
            };
            if map == 0 {
                return Err(());
            }
            pos += size;
            map
        } else {
            0
        };
        match direction {
            TTLM_DIRECTION_BOTH => {
                neg.downlink[tid] = map;
                neg.uplink[tid] = map;
            }
            TTLM_DIRECTION_DOWN => neg.downlink[tid] = map,
            _ => neg.uplink[tid] = map,
        }
    }
    Ok(direction)
}

/// mlme.c `ieee80211_neg_ttlm_add_suggested_map`: one BOTH element when
/// both directions agree, else a DOWN then an UP element; two-octet link
/// maps for every TID that maps a link.
pub(super) fn add_suggested_map(out: &mut Vec<u8>, neg: &NegTtlm) {
    let both = neg.downlink == neg.uplink;
    let directions: &[u8] = if both {
        &[TTLM_DIRECTION_BOTH]
    } else {
        &[TTLM_DIRECTION_DOWN, TTLM_DIRECTION_UP]
    };
    for &direction in directions {
        let maps = if direction == TTLM_DIRECTION_UP {
            &neg.uplink
        } else {
            &neg.downlink
        };
        let start = out.len();
        out.extend_from_slice(&[255, 0, TTLM_EXT_ID, direction, 0]);
        let mut presence = 0u8;
        for (tid, map) in maps.iter().enumerate() {
            if *map == 0 {
                continue;
            }
            presence |= 1 << tid;
            out.extend_from_slice(&map.to_le_bytes());
        }
        out[start + 1] = (out.len() - start - 2) as u8;
        out[start + 4] = presence;
    }
}

/// mlme.c `ieee80211_send_neg_ttlm_req` action body (no 802.11 header).
pub(super) fn build_request(token: u8, neg: &NegTtlm) -> Vec<u8> {
    let mut body = alloc::vec![PROT_EHT_CATEGORY, PROT_EHT_TTLM_REQUEST, token];
    add_suggested_map(&mut body, neg);
    body
}

/// mlme.c `ieee80211_send_neg_ttlm_res` action body: the status, and the
/// suggested map only for SUGGEST_PREFERRED.
pub(super) fn build_response(res: NegRes, token: u8, neg: &NegTtlm) -> Vec<u8> {
    let status = match res {
        NegRes::Accept => 0,
        NegRes::Reject => STATUS_DENIED_TID_TO_LINK_MAPPING,
        NegRes::SuggestPreferred => STATUS_PREF_TID_TO_LINK_MAPPING_SUGGESTED,
    };
    let mut body = alloc::vec![PROT_EHT_CATEGORY, PROT_EHT_TTLM_RESPONSE, token];
    body.extend_from_slice(&status.to_le_bytes());
    if res == NegRes::SuggestPreferred {
        add_suggested_map(&mut body, neg);
    }
    body
}

/// What processing an action or request asks the connection to do. An
/// `Err(())` from the engine is `__ieee80211_disconnect`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Effects {
    /// An action body to transmit to the AP MLD (protected).
    pub transmit: Option<Vec<u8>>,
    /// A new active-link set for `ieee80211_set_active_links`.
    pub active: Option<u16>,
    /// The mapping could not be applied: disconnect (after `transmit`).
    pub disconnect: bool,
}

/// Negotiated TTLM state of one MLD association: `vif->neg_ttlm`,
/// `vif->suspended_links`, `ifmgd->dialog_token_alloc`, the response
/// timeout and the AP MLD's MLD Capabilities and Operations
/// (`vif->cfg.mld_capa_op`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct NegotiatedTtlm {
    current: Option<NegTtlm>,
    suspended: u16,
    dialog_token_alloc: u8,
    response_deadline_ms: Option<u64>,
    ap_mld_capa_op: u16,
    /// `ifmgd->removed_links` and its work (sc_ml_reconf.rs), kept with
    /// the other per-association MLO link state.
    pub(super) removal: super::sc_ml_reconf::ApRemoval,
}

impl NegotiatedTtlm {
    /// `ieee80211_assoc_success`: `vif->cfg.mld_capa_op` from the AP MLD's
    /// response Basic Multi-Link element.
    pub(super) fn associated(&mut self, ap_mld_capa_op: u16) {
        *self = Self {
            ap_mld_capa_op,
            ..Self::default()
        };
    }

    /// The mapping in effect (`vif->neg_ttlm.valid`).
    pub(super) fn current(&self) -> Option<NegTtlm> {
        self.current
    }

    /// `vif->suspended_links`.
    pub(super) fn suspended(&self) -> u16 {
        self.suspended
    }

    /// Whether the AP MLD advertised TTLM negotiation.
    pub(super) fn ap_negotiates(&self) -> bool {
        self.ap_mld_capa_op & MLD_CAP_OP_TTLM_NEG_SUPP != 0
    }

    /// Whether the response timeout has expired.
    pub(super) fn timed_out(&self, now_ms: u64) -> bool {
        self.response_deadline_ms.is_some_and(|at| now_ms >= at)
    }

    /// The deadline, for the maintenance wakeup.
    pub(super) fn response_deadline(&self) -> Option<u64> {
        self.response_deadline_ms
    }

    /// The synchronous checks of `ieee80211_req_neg_ttlm`: the AP MLD
    /// negotiates TTLM, every map is inside the valid links and the
    /// driver accepts it. `Err` is -EINVAL.
    pub(super) fn check_request(
        ap_negotiates: bool,
        dlink: &[u16; 8],
        ulink: &[u16; 8],
        valid: u16,
    ) -> Result<NegTtlm, ()> {
        if !ap_negotiates {
            return Err(());
        }
        if dlink
            .iter()
            .chain(ulink.iter())
            .any(|map| map & !valid != 0)
        {
            return Err(());
        }
        let neg = NegTtlm {
            downlink: *dlink,
            uplink: *ulink,
        };
        if can_neg_ttlm(&neg) != NegRes::Accept {
            return Err(());
        }
        Ok(neg)
    }

    /// mlme.c `ieee80211_ttlm_set_links` over the association's link
    /// state: `active` is the usable set, `current` the active links.
    /// Returns the active-link request, or `Err` (disconnect) when no
    /// link would be usable.
    pub(super) fn ttlm_set_links(
        &mut self,
        adv: &mut TtlmState,
        active: u16,
        dormant: u16,
        suspended: u16,
        valid: u16,
        current: u16,
    ) -> Result<Option<u16>, ()> {
        if active == 0 {
            return Err(());
        }
        // A negotiated mapping in effect is discarded by the new one.
        if self.current.take().is_some() {
            self.suspended = 0;
        }
        let mut request = None;
        if current != active {
            let mut keep = active & current;
            if keep == 0 {
                let usable = valid & !dormant;
                if usable == 0 {
                    return Err(());
                }
                keep = 1 << usable.trailing_zeros();
            }
            if keep != current {
                request = Some(keep);
            }
        }
        adv.dormant = dormant;
        self.suspended = suspended;
        Ok(request)
    }

    /// mlme.c `ieee80211_apply_neg_ttlm`.
    fn apply(
        &mut self,
        adv: &mut TtlmState,
        neg: NegTtlm,
        valid: u16,
        current: u16,
    ) -> Result<Option<u16>, ()> {
        let map = neg.union();
        // Unset the links a negotiated mapping in effect suspended.
        if self.current.is_some() {
            adv.dormant &= !self.suspended;
        }
        let new_active = map & valid & !adv.dormant;
        let new_suspended = !map & valid & !adv.dormant;
        let new_dormant = adv.dormant | new_suspended;
        let request =
            self.ttlm_set_links(adv, new_active, new_dormant, new_suspended, valid, current)?;
        self.current = Some(neg);
        Ok(request)
    }

    /// mlme.c `ieee80211_req_neg_ttlm` after its checks: apply the mapping,
    /// allocate a dialog token, send the request and arm the response
    /// timeout. A mapping that leaves no usable link disconnects instead.
    pub(super) fn request(
        &mut self,
        adv: &mut TtlmState,
        neg: NegTtlm,
        valid: u16,
        current: u16,
        now_ms: u64,
    ) -> Effects {
        let Ok(active) = self.apply(adv, neg, valid, current) else {
            return Effects {
                disconnect: true,
                ..Effects::default()
            };
        };
        self.dialog_token_alloc = self.dialog_token_alloc.wrapping_add(1);
        self.response_deadline_ms = Some(now_ms + NEG_TTLM_REQ_TIMEOUT_MS);
        Effects {
            transmit: Some(build_request(self.dialog_token_alloc, &neg)),
            active,
            disconnect: false,
        }
    }

    /// mlme.c `ieee80211_process_neg_ttlm_req` for an admitted request
    /// body (category onwards): always answered.
    pub(super) fn process_request(
        &mut self,
        body: &[u8],
        adv: &mut TtlmState,
        valid: u16,
        current: u16,
    ) -> Effects {
        let token = body[2];
        let mut neg = NegTtlm::default();
        let res = Self::parse_request(&body[MIN_TTLM_REQUEST..], valid, &mut neg);
        let mut effects = Effects::default();
        if res == NegRes::Accept {
            match self.apply(adv, neg, valid, current) {
                Ok(active) => effects.active = active,
                Err(()) => effects.disconnect = true,
            }
        }
        effects.transmit = Some(build_response(res, token, &neg));
        effects
    }

    fn parse_request(ies: &[u8], valid: u16, neg: &mut NegTtlm) -> NegRes {
        let elements = ttlm_elements(ies);
        let mut directions = [0u8; 2];
        for (i, element) in elements.iter().enumerate() {
            match parse_neg_ttlm(element, valid, neg) {
                Ok(direction) if direction != TTLM_DIRECTION_BOTH || elements.len() == 1 => {
                    directions[i] = direction;
                }
                _ => return NegRes::Reject,
            }
        }
        if elements.is_empty() || (elements.len() == 2 && directions[0] == directions[1]) {
            return NegRes::Reject;
        }
        if (0..8).any(|tid| neg.downlink[tid] & !valid != 0 || neg.uplink[tid] & !valid != 0) {
            return NegRes::Reject;
        }
        can_neg_ttlm(neg)
    }

    /// mlme.c `ieee80211_process_neg_ttlm_res`: a response with the current
    /// dialog token cancels the timeout; a failure status disconnects
    /// (`Err`). Another token is ignored.
    pub(super) fn process_response(&mut self, body: &[u8]) -> Result<(), ()> {
        if body[2] != self.dialog_token_alloc {
            return Ok(());
        }
        self.response_deadline_ms = None;
        if u16::from_le_bytes([body[3], body[4]]) != 0 {
            return Err(());
        }
        Ok(())
    }

    /// mlme.c `ieee80211_process_ttlm_teardown`: back to the default
    /// mapping, releasing the suspended links.
    pub(super) fn process_teardown(&mut self, adv: &mut TtlmState) {
        if self.current.take().is_none() {
            return;
        }
        adv.dormant &= !self.suspended;
        self.suspended = 0;
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "sc_ttlm_neg_tests.rs"]
mod tests;
