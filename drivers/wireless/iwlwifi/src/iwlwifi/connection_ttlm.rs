// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! Negotiated TID-to-link mapping transport for the native MLD station
//! owned by [`Connection`] (sc_ttlm_neg.rs): Protected EHT Action frames
//! from the AP MLD admitted as rx.c `ieee80211_rx_h_action` does, handled
//! in the maintenance action loop as mlme.c `ieee80211_sta_rx_queued_mgmt`
//! does (TTLM request/response/teardown), the station's own request from
//! nl80211 SET_TID_TO_LINK_MAPPING (`ieee80211_req_neg_ttlm`) and the
//! 200 ms response timeout (`ieee80211_neg_ttlm_timeout_work`).
//!
//! Frames go out as protected unicast action frames through the same
//! management path as the SA Query and Block Ack responses; a mapping's
//! link changes are applied by `service_active_links`.
use super::super::sc_ttlm_neg::{self, Effects, NegotiatedTtlm};
use super::*;

/// `Device::set_ttlm` snapshot bits (`Connection::ttlm_view`).
pub(in crate::iwlwifi) const TTLM_VIEW_MLD: u32 = 1 << 31;
pub(in crate::iwlwifi) const TTLM_VIEW_AP_NEGOTIATES: u32 = 1 << 30;

impl Connection {
    /// The valid links (association link included) and the active links,
    /// for an MLD association.
    fn ttlm_links(&self) -> Option<(u16, u16)> {
        let mld = self.mld.as_ref()?;
        let valid = self.mld_valid_links() | 1 << mld.association().spec_link;
        Some((valid, self.mld_active_links()))
    }

    /// rx.c `ieee80211_rx_h_action`, WLAN_CATEGORY_PROTECTED_EHT on a
    /// station: an MLD association queues an authenticated TTLM action of
    /// its minimum size for the action loop; a short one is dropped. Any
    /// Protected EHT action is consumed here.
    pub(super) fn queue_prot_eht(&mut self, body: &[u8]) -> bool {
        if body.first() != Some(&sc_ttlm_neg::PROT_EHT_CATEGORY) {
            return false;
        }
        if self.mld.is_some() && sc_ttlm_neg::ttlm_action_admitted(body) && self.actions.len() < 16
        {
            self.actions.push_back(body.to_vec());
        }
        true
    }

    /// mlme.c `ieee80211_sta_rx_queued_mgmt` for a queued Protected EHT
    /// TTLM action.
    pub(super) async fn service_prot_eht(
        &mut self,
        hw: &mut Hardware,
        body: &[u8],
    ) -> Result<(), &'static str> {
        let Some((valid, current)) = self.ttlm_links() else {
            return Ok(());
        };
        let effects = match body[1] {
            sc_ttlm_neg::PROT_EHT_TTLM_REQUEST => {
                self.neg_ttlm
                    .process_request(body, &mut self.ttlm, valid, current)
            }
            sc_ttlm_neg::PROT_EHT_TTLM_RESPONSE => {
                if self.neg_ttlm.process_response(body).is_err() {
                    self.authorized = false;
                    return Err("AP MLD refused the negotiated TID-to-link mapping");
                }
                return Ok(());
            }
            sc_ttlm_neg::PROT_EHT_TTLM_TEARDOWN => {
                self.neg_ttlm.process_teardown(&mut self.ttlm);
                return Ok(());
            }
            _ => return Ok(()),
        };
        self.apply_ttlm_effects(hw, effects).await
    }

    /// Send the action frame, then disconnect or request the new active
    /// links (`ieee80211_set_active_links`, applied by maintenance).
    async fn apply_ttlm_effects(
        &mut self,
        hw: &mut Hardware,
        effects: Effects,
    ) -> Result<(), &'static str> {
        if let Some(body) = effects.transmit {
            self.service_power(hw).await?;
            let frame = self.management(0xd0, &body);
            hw.transmit(self.management_queue, &frame, 24, self.rate())
                .await?;
        }
        if effects.disconnect {
            self.authorized = false;
            return Err("negotiated TID-to-link mapping leaves no usable link");
        }
        if effects.active.is_some() {
            self.active_request = effects.active;
        }
        Ok(())
    }

    /// `ieee80211_req_neg_ttlm` from nl80211 SET_TID_TO_LINK_MAPPING. The
    /// device checked the request against the published view; a request
    /// the association no longer admits is dropped.
    pub(in crate::iwlwifi) async fn request_neg_ttlm(
        &mut self,
        hw: &mut Hardware,
        params: narf_wireless::TtlmParams,
    ) -> Result<(), &'static str> {
        let Some((valid, current)) = self.ttlm_links() else {
            return Ok(());
        };
        if !self.authorized {
            return Ok(());
        }
        let Ok(neg) = NegotiatedTtlm::check_request(
            self.neg_ttlm.ap_negotiates(),
            &params.dlink,
            &params.ulink,
            valid,
        ) else {
            return Ok(());
        };
        let effects = self
            .neg_ttlm
            .request(&mut self.ttlm, neg, valid, current, now_ms());
        self.apply_ttlm_effects(hw, effects).await
    }

    /// `ieee80211_neg_ttlm_timeout_work`: no response from the AP MLD.
    pub(super) fn check_neg_ttlm_timeout(&mut self) -> Result<(), &'static str> {
        if self.neg_ttlm.timed_out(now_ms()) {
            self.authorized = false;
            return Err("no negotiated TTLM response from AP MLD");
        }
        Ok(())
    }

    /// The negotiated response timeout or an advertised switch is due.
    pub(super) fn ttlm_maintenance_due(&self) -> bool {
        let now = now_ms();
        self.mld.is_some()
            && (self.neg_ttlm.timed_out(now)
                || self.ttlm.switch_at_ms.is_some_and(|at| now >= at)
                || self.neg_ttlm.removal.due(now).is_some())
    }

    /// The facts `Device::set_ttlm` checks synchronously
    /// (`ieee80211_req_neg_ttlm`'s -EINVAL cases): an authorized MLD
    /// association, the AP MLD's TTLM negotiation support and the valid
    /// links.
    pub(in crate::iwlwifi) fn ttlm_view(&self) -> u32 {
        let Some((valid, _)) = self.ttlm_links().filter(|_| self.authorized) else {
            return 0;
        };
        let mut view = TTLM_VIEW_MLD | u32::from(valid);
        if self.neg_ttlm.ap_negotiates() {
            view |= TTLM_VIEW_AP_NEGOTIATES;
        }
        view
    }
}
