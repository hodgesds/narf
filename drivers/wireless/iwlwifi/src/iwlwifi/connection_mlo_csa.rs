// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! MLO channel-switch following for the native Sc/Bz station MLD. mac80211
//! follows a CSA per link (mlme.c `ieee80211_sta_process_chanswitch` with
//! the link's own `link->u.mgd.csa` state) and iwl mld adds the EMLSR
//! handling (mld/mac80211.c `iwl_mld_pre_channel_switch`):
//!
//! - Sources: every 2.4/5 GHz valid link's own beacon
//!   (`ieee80211_rx_mgmt_beacon`), its per-STA profile in another active
//!   link's beacon (`ieee80211_mgd_check_cross_link_csa`,
//!   `IEEE80211_CSA_SOURCE_OTHER_LINK`) and action frames on the link that
//!   received them.
//! - EMLSR: a starting switch exits EMLSR (`IWL_MLD_EMLSR_EXIT_CSA`),
//!   keeping the primary link, or the other link when the primary switches
//!   with quiet. The switching link records `silent_deactivation =
//!   block_tx`, so its deactivating LINK MODIFY sets `block_tx`
//!   (link.c `iwl_mld_change_link_in_fw`).
//! - Selection: a link with `csa_active` is not allowed in an EMLSR pair
//!   (mlo.c `iwl_mld_emlsr_disallowed_with_link`, `link_csa_active`).
//! - An active link switches when CHANNEL_SWITCH_START_NOTIF names its FW
//!   link (`ieee80211_chswitch_done` -> `iwl_mld_switch_vif_chanctx`, same
//!   PHY id) and finishes on its first beacon on the new channel.
//! - An inactive link takes the new chandef at its switch time
//!   (`ieee80211_csa_switch_work`, `link->u.mgd.csa.time`); an announcement
//!   that vanished from its profile is aborted when the RNR shows the link
//!   on another channel (`ieee80211_sta_other_link_csa_disappeared`).
//!
//! 6 GHz links are not followed (as the single-link 6 GHz owner).
use super::super::{csa, native_band::Band, sc_emlsr, sc_mlo};
use super::channel_switch::{CsaLink, LinkFacts, SwitchEvent};
use super::*;

/// `ieee80211_sta_other_link_csa_disappeared` over the reporting beacon:
/// `Some(true)` keeps the switch (the RNR reports `link` on the target's
/// channel, or the beacon has no Basic MLE: mac80211 returns), `Some(false)`
/// aborts it (another channel), `None` disconnects (no valid RNR entry).
pub(super) fn rnr_still_switching(
    reporting: Option<&[u8]>,
    link: u8,
    target: Option<csa::Target>,
) -> Option<bool> {
    let (Some(ies), Some(target)) = (reporting, target) else {
        return Some(true);
    };
    let Ok(mle) = narf_wireless::association::mlo::BasicMultiLink::from_ies(ies) else {
        return Some(true);
    };
    let (band, channel) = csa::rnr_link_channel(ies, mle.mld_id(), link)?;
    let target_band = if target.oper.primary <= 14 { 0 } else { 1 };
    Some(band == target_band && channel == target.oper.primary)
}

impl Connection {
    /// The CSA link of spec link `spec`.
    pub(super) fn csa_link_of(&self, spec: u8) -> CsaLink {
        match &self.mld {
            Some(mld) if mld.association().spec_link != spec => CsaLink::Further(spec),
            _ => CsaLink::Association,
        }
    }

    /// The link that received `mpdu` (iwl mld `iwl_mld_rx_fill_status`).
    pub(super) fn csa_receiving_link(&self, mpdu: &scan_api::Mpdu<'_>) -> CsaLink {
        match self.mld.as_ref().and_then(|mld| mld.receiving_link(mpdu)) {
            Some(spec) => self.csa_link_of(spec),
            None => CsaLink::Association,
        }
    }

    /// A further 2.4/5 GHz valid link's facts for `csa_link_process`.
    pub(super) fn further_csa_facts(&self, spec: u8) -> Option<LinkFacts> {
        let valid = self
            .mld_links
            .iter()
            .find(|valid| valid.link_id() == spec)?;
        if valid.beacon.band == Band::Six {
            return None;
        }
        let phy = valid.negotiated_phy();
        Some(LinkFacts {
            current: valid.chandef(),
            two_ghz: valid.beacon.band == Band::Two,
            mode: match phy.mode {
                0 => csa::Mode::Legacy,
                1 => csa::Mode::Ht,
                _ => csa::Mode::Vht,
            },
            width: phy.width,
            active: valid.active.is_some(),
            interval: valid.beacon.interval,
            spec: Some(spec),
        })
    }

    /// One beacon received on active link `receiving` of an MLD
    /// association: that link's own CSA (a further link; the association
    /// link's beacon goes through `channel_switch_beacon`), then every
    /// other valid link's per-STA profile (`ieee80211_mgd_check_cross_link_csa`;
    /// no profile is "no CSA").
    pub(super) fn mlo_csa_beacon(&mut self, receiving: u8, ies: &[u8]) -> Result<(), &'static str> {
        let Some(mld) = &self.mld else {
            return Ok(());
        };
        if self.csa.is_none() {
            return Ok(());
        }
        let association = mld.association().spec_link;
        if receiving != association {
            self.csa_link_process(
                CsaLink::Further(receiving),
                csa::Source::Beacon,
                csa::announcement(ies, None),
                Some(ies),
                Some(ies),
            )?;
        }
        let links: Vec<u8> = core::iter::once(association)
            .chain(self.mld_links.iter().map(|valid| valid.link_id()))
            .filter(|&link| link != receiving)
            .collect();
        for link in links {
            let profile = narf_wireless::association::mlo::basic_profile_elements(ies, link);
            let announcement = profile
                .as_deref()
                .and_then(|elements| csa::announcement(elements, None));
            self.csa_link_process(
                self.csa_link_of(link),
                csa::Source::OtherLink,
                announcement,
                None,
                Some(ies),
            )?;
        }
        Ok(())
    }

    /// mld/mac80211.c `iwl_mld_pre_channel_switch` for spec link `link`:
    /// in EMLSR, stay on the primary link unless it is the one switching
    /// with quiet, remember the silent deactivation and exit EMLSR
    /// (`IWL_MLD_EMLSR_EXIT_CSA`).
    pub(super) fn mlo_pre_channel_switch(&mut self, link: u8, block_tx: bool) {
        if !self.emlsr.emlsr_active() {
            return;
        }
        let primary = self.emlsr.primary_link();
        // iwl_mld_get_other_link.
        let other = self.mld_active_links() & !(1u16 << primary);
        let selected = if link == primary && block_tx && other != 0 {
            other.trailing_zeros() as u8
        } else {
            primary
        };
        let csa_link = self.csa_link_of(link);
        if let Some(switch) = self.csa.as_mut() {
            switch.state(csa_link).silent = block_tx;
        }
        if let Some(set) = self.emlsr.exit(sc_emlsr::exit::CSA, selected, now_ms()) {
            self.active_request = Some(set);
        }
    }

    /// The silent deactivation flag of `spec`, consumed by its deactivating
    /// LINK MODIFY (link.c `iwl_mld_change_link_in_fw`).
    pub(super) fn take_silent_deactivation(&mut self, spec: u8) -> bool {
        let link = self.csa_link_of(spec);
        self.csa
            .as_mut()
            .is_some_and(|switch| core::mem::take(&mut switch.state(link).silent))
    }

    /// Whether an MLD link's switch needs the maintenance worker: an active
    /// further link the firmware started switching, or an inactive link
    /// whose switch time passed.
    pub(super) fn mlo_channel_switch_due(&self, now: u64) -> bool {
        let (Some(mld), Some(switch)) = (&self.mld, &self.csa) else {
            return false;
        };
        let association = switch.state_of(CsaLink::Association).is_some_and(|state| {
            !mld.association_active() && state.station.active() && now >= state.time_ms
        });
        association
            || switch.further.iter().any(|(id, state)| {
                match self.mld_links.iter().find(|valid| valid.link_id() == *id) {
                    Some(valid) if valid.active.is_some() => state.station.switching(),
                    Some(_) => state.station.active() && now >= state.time_ms,
                    None => false,
                }
            })
    }

    /// The MLD part of the channel-switch maintenance step.
    pub(super) async fn service_mlo_channel_switch(
        &mut self,
        hw: &mut Hardware,
    ) -> Result<(), &'static str> {
        let Some(mld) = self.mld.clone() else {
            return Ok(());
        };
        let now = now_ms();
        let valid: Vec<u8> = self.mld_links.iter().map(|valid| valid.link_id()).collect();
        let Some(switch) = self.csa.as_mut() else {
            return Ok(());
        };
        // A link that left the valid links (AP removal) drops its state.
        switch.further.retain(|(id, _)| valid.contains(id));
        let association_due = switch
            .state_of(CsaLink::Association)
            .is_some_and(|state| state.station.active() && now >= state.time_ms);
        if association_due && !mld.association_active() {
            if let Err(reason) = self.switch_inactive_association(hw) {
                self.authorized = false;
                return Err(reason);
            }
        }
        let mut work = Vec::new();
        if let Some(switch) = self.csa.as_ref() {
            for (id, state) in &switch.further {
                let Some(valid) = self.mld_links.iter().find(|valid| valid.link_id() == *id) else {
                    continue;
                };
                if valid.active.is_some() {
                    if state.station.switching() {
                        work.push((*id, true));
                    }
                } else if state.station.active() && now >= state.time_ms {
                    work.push((*id, false));
                }
            }
        }
        for (link, active) in work {
            let result = if active {
                self.switch_active_further(hw, link).await
            } else {
                self.switch_inactive_further(hw, link)
            };
            if let Err(reason) = result {
                self.authorized = false;
                return Err(reason);
            }
        }
        Ok(())
    }

    /// The switching further link's target and old-channel elements.
    fn further_switch_target(&self, link: u8) -> Result<(csa::Target, Vec<u8>), &'static str> {
        let state = self
            .csa
            .as_ref()
            .and_then(|switch| switch.state_of(CsaLink::Further(link)))
            .ok_or("no MLD link channel switch")?;
        Ok((
            state
                .station
                .target()
                .ok_or("no MLD link channel switch target")?,
            state.ies.clone(),
        ))
    }

    /// The host/firmware power of a switch target span under the current
    /// policy (`cfg80211_chandef_usable`).
    fn target_span_power(
        &self,
        hw: &Hardware,
        oper: csa::Chandef,
    ) -> Result<Option<i8>, &'static str> {
        let domain = hw.current_policy_domain()?;
        Ok(self
            .regulatory
            .span_power(&domain, oper.primary, oper.width, oper.center))
    }

    fn valid_index(&self, link: u8) -> Result<usize, &'static str> {
        self.mld_links
            .iter()
            .position(|valid| valid.link_id() == link)
            .ok_or("MLD channel switch names an unknown link")
    }

    /// `ieee80211_csa_switch_work` for an inactive further link: take the
    /// new chandef, report it and clear `csa_active`. No firmware command
    /// (the link has no channel context).
    fn switch_inactive_further(&mut self, hw: &Hardware, link: u8) -> Result<(), &'static str> {
        let (target, ies) = self.further_switch_target(link)?;
        let host = self.target_span_power(hw, target.oper)?;
        let index = self.valid_index(link)?;
        self.mld_links[index].switch_channel(self.local_phy, &ies, target.oper, host)?;
        if let Some(switch) = self.csa.as_mut() {
            let state = switch.state(CsaLink::Further(link));
            state.station.reset();
            state.silent = false;
            switch.push_event(SwitchEvent::done(target.oper, Some(link)));
        }
        Ok(())
    }

    /// The firmware started an active further link's switch
    /// (`ieee80211_chswitch_done` -> `ieee80211_link_use_reserved_context`
    /// -> `iwl_mld_switch_vif_chanctx` SWAP): move the link's PHY context to
    /// the target with its own facts, then wait for its first beacon.
    async fn switch_active_further(
        &mut self,
        hw: &mut Hardware,
        link: u8,
    ) -> Result<(), &'static str> {
        let binding = self.mld.clone().ok_or("no native MLD association")?;
        let (target, ies) = self.further_switch_target(link)?;
        let index = self.valid_index(link)?;
        let (owner, phy_id) = self.mld_links[index]
            .active
            .ok_or("native MLD link is not active")?;
        let old = self.mld_links[index].further_link(hw, owner, phy_id)?;
        let host = self.target_span_power(hw, target.oper)?;
        let width = self.mld_links[index].negotiated_phy().width;
        self.mld_links[index].switch_channel(self.local_phy, &ies, target.oper, host)?;
        let valid = &self.mld_links[index];
        let owner = sc_mlo::LinkOwner {
            channel: valid.channel(),
            ..owner
        };
        let new = valid.further_link(hw, owner, phy_id)?;
        let mut tlc = valid.tlc(hw, owner.station)?;
        let switched = valid.negotiated_phy().width;
        if valid.he().is_some() && switched != width {
            // As the association link: no 160 MHz MCS maps below 160 MHz.
            tlc[8] = tlc[8].min(switched);
            if tlc[8] < 3 {
                for stream in 0..2 {
                    tlc[20 + stream * 12..28 + stream * 12].fill(0);
                }
            }
        }
        sc_mlo::switch_link_channel(hw, &old, &new, &tlc).await?;
        let next = binding.with_link_channel(link, owner.channel);
        hw.install_mld_link(next.clone())?;
        self.mld = Some(next);
        self.mld_links[index].active = Some((owner, phy_id));
        self.last_beacon = narf_time::now_cycles();
        if let Some(switch) = self.csa.as_mut() {
            switch.state(CsaLink::Further(link)).station.switched();
        }
        Ok(())
    }
}
