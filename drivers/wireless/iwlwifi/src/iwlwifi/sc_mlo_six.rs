// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! 6 GHz further links of the native Sc/Bz MLD station (B27). mac80211
//! mlme.c `ieee80211_mgd_assoc` requests every affiliated link the AP MLD
//! offers, 6 GHz included (`ieee80211_determine_our_sta_mode` per link), and
//! `ieee80211_assoc_config_link` configures an accepted 6 GHz link from its
//! per-STA profile as it configures a 6 GHz association link. iwl mld then
//! activates it like any further link; a station sends
//! AP_TX_POWER_CONSTRAINTS_CMD for a 6 GHz link after activating it
//! (mac80211.c `iwl_mld_assign_vif_chanctx`, power.c
//! `iwl_mld_send_ap_tx_power_constraint_cmd`).
use super::*;
use narf_wireless::association::six_ghz::SixGhzLocal;

/// The local PHY a further-link candidate is requested with.
#[derive(Clone, Debug)]
pub(in crate::iwlwifi) enum FurtherPhy {
    /// 2.4/5 GHz HT/VHT/HE/EHT.
    Phy(super::super::ht_vht::Local),
    /// 6 GHz HE/EHT, selected as for a 6 GHz association link.
    Six(SixGhzLocal),
}

impl Admission<'_> {
    /// The local PHY to request `beacon`'s link with, if it can be
    /// admitted natively: `local_for` on 2.4/5 GHz, `six_for` on 6 GHz.
    pub fn further_phy(
        &self,
        hw: &Hardware,
        beacon: &Beacon,
        own_link: [u8; 6],
        h2e: bool,
    ) -> Option<FurtherPhy> {
        if beacon.band != super::super::native_band::Band::Six {
            return self.local_for(beacon).map(FurtherPhy::Phy);
        }
        self.six_for(hw, beacon, own_link, h2e)
            .map(|(local, _)| FurtherPhy::Six(local))
    }

    /// A 6 GHz link admitted from its own beacon exactly as
    /// `six_ghz_station::prepare` admits a 6 GHz association link (HE/EHT
    /// span, host/NVM/MCC rule, AP power type and TPE), with the firmware
    /// contract the 6 GHz association link requires (band in RX, native
    /// HE, AP_TX_POWER_CONSTRAINTS_CMD v1). NARF requests 6 GHz only for
    /// an SAE hash-to-element association, the only 6 GHz SAE mode.
    #[inline(never)]
    fn six_for(
        &self,
        hw: &Hardware,
        beacon: &Beacon,
        own_link: [u8; 6],
        h2e: bool,
    ) -> Option<(SixGhzLocal, Arc<super::super::six_ghz_station::Profile>)> {
        if !h2e
            || !hw.band_in_rx_supported()
            || !super::super::sc_he::native_supported(hw)
            || hw.version(4, 0xc).map(|v| v.0) != Some(1)
        {
            return None;
        }
        let profile = super::super::six_ghz_station::prepare_link(
            beacon,
            own_link,
            self.local,
            self.domain,
            self.permissions,
        )
        .ok()?;
        let local = profile.request_local(self.domain, self.permissions).ok()?;
        Some((local, profile))
    }

    /// An accepted 6 GHz further link's native facts, as
    /// `Connection::complete_association` refines a 6 GHz association
    /// link: the per-STA response view confirms WMM and refines the HE/EHT
    /// span (`six_ghz_station::Profile::refine`), then the HE/EHT profiles,
    /// the HE 6 GHz PHY, the MCC-limited QoS and the span's power follow.
    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    pub(super) fn accept_six(
        &self,
        hw: &Hardware,
        beacon: &Beacon,
        link: &MldLink,
        h2e: bool,
        aid: u16,
        tx_chains: u32,
        pmf: bool,
    ) -> Result<ValidLink, &'static str> {
        let (_, original) = self
            .six_for(hw, beacon, link.context().own_link(), h2e)
            .ok_or("native MLD 6GHz further link not admitted")?;
        link.six_ghz()
            .ok_or("native MLD 6GHz further link has no 6GHz plan")?;
        let view = link
            .response_elements()
            .ok_or("native MLD further link has no accepted response")?;
        super::super::qos::Parameters::parse(&beacon.information_elements)?
            .ok_or("native MLD further link lacks WMM")?;
        let qos = super::super::qos::Parameters::parse(view)?
            .ok_or("6GHz further link response did not confirm WMM")?;
        let six = original.refine(view, self.domain, self.permissions)?;
        let static_smps = six.plan.peer_capability().sm_ps() == 0
            || original.original().peer_capability().sm_ps() == 0;
        let he = super::super::sc_he::Profile::new(
            *six.plan.he(),
            view,
            static_smps,
            super::super::sc_he::rates_version(hw).ok_or("MLD HE rate ABI changed")?,
        )?
        .bound_original(original.original().he())?;
        let eht = super::super::sc_eht::Profile::new_six(
            *six.plan
                .eht()
                .ok_or("native MLD 6GHz further link omitted EHT")?,
            original
                .original()
                .eht()
                .ok_or("native MLD 6GHz further link EHT offer absent")?,
            &he,
            static_smps,
        )?;
        // The beacon-time HE 6 GHz PHY bounds the response's aggregation,
        // MPDU spacing and SMPS promises, as for the association link.
        let announced = super::super::ht_vht::Negotiated::he_six(
            beacon.channel,
            original.plan.peer_capability(),
        );
        let mut phy =
            super::super::ht_vht::Negotiated::he_six(beacon.channel, six.plan.peer_capability());
        phy.ampdu_exp = phy.ampdu_exp.min(announced.ampdu_exp);
        phy.density = phy.density.max(announced.density);
        phy.dynamic_smps |= announced.dynamic_smps;
        phy.width = six.span.width;
        phy.center = six.span.center;
        if !self.permissions.widths.permits(phy.width) {
            return Err("native MLD 6GHz further link exceeds MCC width capability");
        }
        let qos = self
            .permissions
            .limit_qos_band(
                self.domain,
                beacon.band,
                beacon.channel,
                phy.width,
                phy.center,
                Some(qos),
            )
            .ok_or("native MLD 6GHz further link response did not confirm WMM")?;
        let max_power = six
            .rule(self.domain, Some(self.permissions))
            .filter(|rule| rule.allows_6ghz_client(six.power_type()))
            .map(|rule| rule.max_power_dbm)
            .ok_or("native MLD 6GHz further link power prohibited")?;
        let rates =
            super::super::rates::Rates::parse_six_eht(&beacon.information_elements, true, true)?;
        Ok(ValidLink {
            context: *link.context(),
            beacon: beacon.clone(),
            aid,
            tx_chains,
            pmf,
            phy,
            he: Some(he),
            eht: Some(eht),
            rates,
            qos: Some(qos),
            max_power,
            keys: None,
            group_replay: Default::default(),
            mfp: narf_wireless::mfp::BipKeyStore::new(),
            active: None,
            six: Some(six),
        })
    }
}

impl ValidLink {
    /// The term link.c `iwl_mld_get_link_grade` adds to this link's
    /// nonzero beacon RSSI (`six_ghz_grade::rssi_adjust`); zero off 6 GHz.
    pub fn grade_adjust(&self) -> i32 {
        self.six.as_ref().map_or(0, |six| six.grade_adjust())
    }
}
