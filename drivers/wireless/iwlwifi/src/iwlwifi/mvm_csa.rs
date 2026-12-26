// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Gen2 (AX200/AX201, API77 mvm with the MLD MAC/LINK API) station
//! channel-switch following for the prepared data owner (csa.rs).
//!
//! cc-a0-77 advertises `CHANNEL_SWITCH_ERROR_NOTIF`, so mvm takes the
//! firmware-timed new flow (mac80211.c `iwl_mvm_pre_channel_switch` only
//! records `csa_blocks_tx` and sets `ps_disabled`; `iwl_mvm_channel_switch`
//! is a dummy op; `channel_switch_rx_beacon` / `abort_channel_switch`
//! return early). mac-ctxt.c `iwl_mvm_channel_switch_start_notif` (v1
//! `id_and_color`, MAC 0) runs `iwl_mvm_csa_client_absent` (ADD_STA
//! DISABLE_TX: no NO_HOST_DISABLE_TX API) and `ieee80211_chswitch_done`,
//! whose chanctx switch is `iwl_mvm_mld_switch_vif_chanctx` in
//! SWAP_CONTEXTS order: link deactivate, PHY 0 removed and re-added on the
//! new chandef (RLC v2), TX power for the new channel, link bound and
//! activated (rates), TLC on a width change, MAC power. The first beacon on
//! the new channel is `iwl_mvm_post_channel_switch`: DISABLE_TX cleared,
//! MAC_CONFIG modify, `ps_disabled` cleared. 2.4/5 GHz only; P2P-client
//! owners keep the reassociation rule.
use super::super::csa;
use super::phy::{Profile, Span};
use super::Owner;
#[cfg(feature = "module")]
use crate::iwlwifi::module::kernel::*;
use alloc::{boxed::Box, vec::Vec};
use narf_wireless::association::phy::ApElements;
use narf_wireless::reg::RegulatoryDomain;

type SwitchEvent = super::super::connection::channel_switch::SwitchEvent;

/// One association's channel-switch owner (boxed in the data owner).
#[derive(Debug)]
pub(super) struct Switch {
    station: csa::Station,
    /// The association's negotiated PHY (`None`: legacy / no WMM) and its
    /// width, mac80211's `conn->bw_limit`: a switch narrows to it and may
    /// widen again up to it.
    base: Option<Profile>,
    limit: u8,
    /// The AP's elements on the old channel when the switch was announced.
    ies: Vec<u8>,
    /// `CHANNEL_SWITCH_START_NOTIF` version (below 3: `id_and_color`).
    start_version: u8,
    /// Work for the maintenance operation.
    pre: bool,
    post: bool,
    cancel: Option<u32>,
    /// `iwl_mvm_csa_client_absent` sent: host TX waits until the post.
    absent: bool,
    started: Option<csa::Target>,
    done: Option<csa::Chandef>,
}

/// The csa width code (20=0 .. 160=3) of a negotiated profile.
fn profile_width(profile: &Profile) -> u8 {
    if profile.width160 {
        3
    } else if profile.width80 {
        2
    } else {
        u8::from(profile.width40)
    }
}

/// The PHY-context span of a chandef (`None` for 20 MHz).
pub(super) fn span_of(chandef: csa::Chandef) -> Option<Span> {
    (chandef.width != 0).then_some(Span {
        center: chandef.center,
        width: chandef.width,
    })
}

fn mode(base: Option<&Profile>) -> csa::Mode {
    match base {
        Some(p) if p.vht || p.he.is_some() => csa::Mode::Vht,
        Some(p) if p.ht => csa::Mode::Ht,
        _ => csa::Mode::Legacy,
    }
}

/// The negotiated profile on `oper` (no wider than the association): the
/// width flags follow the chandef, the HT/VHT operation the AP's elements
/// re-encoded for its new channel. Capabilities (SGI, MCS, coding) stay,
/// as mac80211 keeps the link station's capabilities across a switch.
pub(super) fn switched_profile(
    base: &Profile,
    oper: csa::Chandef,
    ies: &[u8],
) -> Result<Profile, &'static str> {
    let mut profile = *base;
    profile.width40 = base.width40 && oper.width >= 1;
    profile.width80 = base.width80 && oper.width >= 2;
    profile.width160 = base.width160 && oper.width >= 3;
    if !base.ht {
        return Ok(profile);
    }
    let ap = ApElements::parse(ies).map_err(|_| "MVM malformed channel-switch operation")?;
    profile.operation = ap
        .ht_operation()
        .ok_or("MVM channel switch lacks the AP's HT operation")?;
    if profile.vht {
        profile.vht_operation = ap
            .vht_operation()
            .ok_or("MVM channel switch lacks the AP's VHT operation")?;
    }
    Ok(profile)
}

/// mac80211 `ieee80211_chandef_ht_oper` / `ieee80211_chandef_vht_oper`:
/// the AP's chandef from its HT and (5 GHz) VHT operation.
pub(super) fn operation_chandef(
    ht: [u8; 22],
    vht: Option<[u8; 5]>,
    two_ghz: bool,
) -> Option<csa::Chandef> {
    let primary = ht[0];
    let forty = if ht[1] & 4 != 0 && matches!(ht[1] & 3, 1 | 3) {
        csa::Chandef::forty(primary, ht[1] & 3)?
    } else {
        csa::Chandef::twenty(primary)?
    };
    match vht {
        Some([width @ 1..=3, ccfs0, ccfs1, ..]) if !two_ghz && forty.width == 1 => {
            csa::wide_chandef(primary, [width, ccfs0, ccfs1])
        }
        _ => Some(forty),
    }
}

/// The first beacon on the new channel: the profile takes the AP's real
/// HT/VHT operation there when it describes the programmed `oper` (no
/// wider than `limit`) with the HT protection the link carries; otherwise
/// the AP's profile changed (`ieee80211_config_bw` would reconfigure).
pub(super) fn adopted_profile(
    profile: &Profile,
    ies: &[u8],
    oper: csa::Chandef,
    limit: u8,
) -> Result<Profile, &'static str> {
    if !profile.ht {
        return Ok(*profile);
    }
    const CHANGED: &str = "MVM current AP changed retained WMM/HT profile";
    let ap = ApElements::parse(ies).map_err(|_| CHANGED)?;
    let ht = ap.ht_operation().ok_or(CHANGED)?;
    let vht = ap.vht_operation();
    let chandef =
        operation_chandef(ht, vht.filter(|_| profile.vht), oper.primary <= 14).ok_or(CHANGED)?;
    let protection = if matches!(ht[2] & 3, 1 | 3) { 6 } else { 0 };
    if chandef.limited(limit) != oper || protection != profile.protection {
        return Err(CHANGED);
    }
    let mut adopted = *profile;
    adopted.operation = ht;
    if adopted.vht {
        adopted.vht_operation = vht.ok_or(CHANGED)?;
    }
    Ok(adopted)
}

impl Owner {
    fn switch_ref(&self) -> Option<&Switch> {
        self.power
            .prepared
            .as_ref()?
            .mlme
            .data
            .as_ref()?
            .csa
            .as_deref()
    }
    fn switch_mut(&mut self) -> Option<&mut Switch> {
        self.power
            .prepared
            .as_mut()?
            .mlme
            .data
            .as_mut()?
            .csa
            .as_deref_mut()
    }
    fn switch_data(&self) -> Option<&super::data::Prepared> {
        self.power.prepared.as_ref()?.mlme.data.as_ref()
    }

    /// The channel-switch owner for a new data association: the new flow
    /// only (CHANNEL_SWITCH_ERROR_NOTIF advertised), never a P2P client.
    pub(super) fn channel_switch_station(&self) -> Option<Box<Switch>> {
        if self.hardware.p2p_client_native().is_some()
            || self
                .hardware
                .version(csa::ERROR_NOTIF.0, csa::ERROR_NOTIF.1)
                .is_none_or(|v| v.1 == 0)
        {
            return None;
        }
        let base = self.power.phy.negotiated;
        Some(Box::new(Switch {
            station: csa::Station::default(),
            limit: base.as_ref().map_or(0, profile_width),
            base,
            ies: Vec::new(),
            start_version: self
                .hardware
                .version(csa::START_NOTIF.0, csa::START_NOTIF.1)
                .map_or(0, |v| v.1),
            pre: false,
            post: false,
            cancel: None,
            absent: false,
            started: None,
            done: None,
        }))
    }

    /// The association's current chandef.
    fn switch_current(&self) -> Option<csa::Chandef> {
        let primary = self.switch_data()?.status.channel;
        match self.power.phy.span() {
            None => csa::Chandef::twenty(primary),
            Some(span) => Some(csa::Chandef {
                primary,
                width: span.width,
                center: span.center,
            }),
        }
    }

    /// `cfg80211_chandef_usable` as this owner can use a channel: the NVM
    /// PHY profile and the current firmware/host transmit permission (the
    /// Gen2 power stage has no DFS or NO_IR relaxation).
    fn switch_usable(
        &self,
        parsed: &Result<Option<csa::Target>, &'static str>,
        domain: &RegulatoryDomain,
    ) -> bool {
        let Ok(Some(target)) = parsed else {
            return true;
        };
        let span = span_of(target.oper);
        self.nvm.as_ref().is_some_and(|nvm| {
            self.channel
                .command(1, target.oper.primary, span, nvm)
                .is_ok()
        }) && self
            .channel_power(domain, target.oper.primary, span)
            .is_ok()
    }

    /// One parsed announcement through the mac80211 state machine.
    fn switch_process(
        &mut self,
        source: csa::Source,
        announcement: Option<csa::Announcement>,
        ies: Option<&[u8]>,
        domain: &RegulatoryDomain,
    ) -> Result<(), &'static str> {
        let Some(current) = self.switch_current() else {
            return Ok(());
        };
        let Some(switch) = self.switch_ref() else {
            return Ok(());
        };
        let parsed = csa::parse(
            announcement,
            current.primary <= 14,
            mode(switch.base.as_ref()),
            switch.limit,
        );
        let limit = switch.limit;
        let usable = self.switch_usable(&parsed, domain);
        let switch = self.switch_mut().ok_or("MVM channel switch owner lost")?;
        let mut event = switch.station.process(source, parsed, current, |_| usable);
        let posted = event == csa::Event::PostBeacon;
        if posted {
            // ieee80211_chswitch_post_beacon -> drv_post_channel_switch,
            // then the same elements again (a CSA still present is new).
            switch.post = true;
            switch.done = Some(current);
            event = match switch.station.process(source, parsed, current, |_| usable) {
                csa::Event::PostBeacon | csa::Event::None => csa::Event::None,
                other => other,
            };
        }
        let start = match event {
            csa::Event::Start(target) => {
                switch.pre = true;
                switch.started = Some(target);
                true
            }
            // mvm's abort returns early in the new flow: no command, and
            // ps_disabled stays as Linux leaves it.
            // Disappeared is OTHER_LINK only (MLD), never a Gen2 source.
            csa::Event::Abort
            | csa::Event::None
            | csa::Event::PostBeacon
            | csa::Event::Disappeared => false,
            csa::Event::Disconnect(reason) => return Err(reason),
        };
        if start {
            let snapshot = match ies {
                Some(ies) => ies.to_vec(),
                None => {
                    let bssid = self.switch_data().map(|d| d.status.bssid);
                    self.beacons
                        .iter()
                        .find(|b| Some(b.bssid) == bssid && b.channel == current.primary)
                        .map(|b| b.information_elements.clone())
                        .unwrap_or_default()
                }
            };
            if let Some(switch) = self.switch_mut() {
                switch.ies = snapshot;
            }
        }
        if let (true, Some(ies)) = (posted, ies) {
            if let Some(profile) = self.power.phy.negotiated {
                self.power.phy.negotiated = Some(adopted_profile(&profile, ies, current, limit)?);
            }
        }
        Ok(())
    }

    /// One beacon from the current AP. Returns true while a switch is
    /// announced or in progress: the old channel's operation is then not
    /// compared with the retained profile.
    pub(super) fn channel_switch_beacon(
        &mut self,
        ies: &[u8],
        domain: &RegulatoryDomain,
    ) -> Result<bool, &'static str> {
        if self.switch_ref().is_none() {
            return Ok(false);
        }
        self.switch_process(
            csa::Source::Beacon,
            csa::announcement(ies, None),
            Some(ies),
            domain,
        )?;
        Ok(self
            .switch_ref()
            .is_some_and(|s| s.station.active() && !s.station.waiting_beacon()))
    }

    /// A unicast action frame from the AP: spectrum-management CSA
    /// (robust), public ECSA (never protected) or protected-dual ECSA.
    /// Under PMF a robust frame counts only when firmware decrypted it with
    /// the station key and its PN advances (mac80211
    /// `ieee80211_drop_unencrypted_mgmt`). Returns true when consumed.
    pub(super) fn channel_switch_action(
        &mut self,
        mpdu: &super::super::scan_api::Mpdu<'_>,
        local: [u8; 6],
        domain: &RegulatoryDomain,
    ) -> Result<bool, &'static str> {
        let Some(data) = self.switch_data().filter(|d| d.csa.is_some()) else {
            return Ok(false);
        };
        let (bssid, channel, pmf) = (data.status.bssid, data.status.channel, data.status.pmf);
        let f = mpdu.frame;
        if mpdu.channel != channel
            || f.len() < 24
            || f[0] != 0xd0
            || f[1] & 0x87 != 0
            || f[22] & 15 != 0
            || mpdu.amsdu
            || f[4..10] != local
            || f[10..16] != bssid
            || f[16..22] != bssid
        {
            return Ok(false);
        }
        let protected = f[1] & 0x40 != 0;
        let (body, pn) = if protected {
            // CCMP header: PN0 PN1 rsvd (ExtIV|KeyID0) PN2..PN5.
            let Some(iv) = f.get(24..32).filter(|iv| iv[3] == 0x20) else {
                return Ok(false);
            };
            if !pmf || !super::pmf::decrypted_station0(mpdu.status) {
                return Ok(false);
            }
            let pn = u64::from_le_bytes([iv[0], iv[1], iv[4], iv[5], iv[6], iv[7], 0, 0]);
            (mpdu.body(24, 8), Some(pn))
        } else {
            (mpdu.body(24, 0), None)
        };
        let Some(body) = body else {
            return Ok(false);
        };
        // A robust spectrum-management action must be protected under PMF.
        if !protected && pmf && body.first() == Some(&0) {
            return Ok(false);
        }
        let Some((source, announcement)) = csa::action(body, protected) else {
            return Ok(false);
        };
        if let Some(pn) = pn {
            let data = self
                .power
                .prepared
                .as_mut()
                .and_then(|p| p.mlme.data.as_mut())
                .ok_or("MVM channel switch data owner lost")?;
            if pn <= data.pmf.mgmt_pn {
                return Ok(true);
            }
            data.pmf.mgmt_pn = pn;
        }
        self.switch_process(source, announcement, None, domain)?;
        Ok(true)
    }

    /// `CHANNEL_SWITCH_START_NOTIF` / `CHANNEL_SWITCH_ERROR_NOTIF` for the
    /// station MAC (firmware MAC 0).
    pub(super) fn channel_switch_notifications(&mut self) -> Result<(), &'static str> {
        while let Some(index) = self.hardware.notifications.iter().position(|p| {
            p.receive_queue == 0
                && [csa::START_NOTIF, csa::ERROR_NOTIF].contains(&(p.header.group_id, p.header.cmd))
        }) {
            let packet = self.hardware.notifications.remove(index).unwrap();
            let Some(switch) = self.switch_mut() else {
                continue;
            };
            if (packet.header.group_id, packet.header.cmd) == csa::START_NOTIF {
                if csa::start_notif_id(&packet.payload, switch.start_version) != Some(0) {
                    continue;
                }
                if !switch.station.firmware_started() {
                    // A switch mac80211 does not know (or ignored).
                    switch.cancel = Some(0);
                }
            } else if csa::error_disconnects(&packet.payload) == Some(0) {
                return Err("firmware reports a failed channel switch");
            }
        }
        Ok(())
    }

    /// mac80211 stops the vif queues for a quiet CSA (mvm sets no
    /// HANDLES_QUIET_CSA without an MLO wiphy); host TX also waits while
    /// the AP station is DISABLE_TX for the switch.
    pub(in crate::iwlwifi) fn station_tx_blocked(&self) -> bool {
        self.switch_ref()
            .is_some_and(|s| s.station.blocked_tx || s.absent)
    }

    pub(super) fn channel_switch_pending(&self) -> bool {
        self.switch_ref()
            .is_some_and(|s| s.pre || s.post || s.cancel.is_some() || s.station.switching())
    }

    /// The next `cfg80211_ch_switch_started_notify` /
    /// `cfg80211_ch_switch_notify` event.
    pub(in crate::iwlwifi) fn station_take_channel_switch_event(&mut self) -> Option<SwitchEvent> {
        let switch = self.switch_mut()?;
        if let Some(target) = switch.started.take() {
            return Some(SwitchEvent {
                chandef: target.oper.nl80211(),
                count: target.count,
                block_tx: target.block_tx,
                started: true,
                link_id: None,
            });
        }
        switch.done.take().map(|chandef| SwitchEvent {
            chandef: chandef.nl80211(),
            count: 0,
            block_tx: false,
            started: false,
            link_id: None,
        })
    }

    /// The maintenance operation's channel-switch step.
    pub(super) async fn service_channel_switch(
        &mut self,
        policy: &mut (impl FnMut() -> Result<RegulatoryDomain, &'static str> + Send),
    ) -> Result<(), &'static str> {
        if self.phase != super::Phase::DataPrepared || !self.channel_switch_pending() {
            return Ok(());
        }
        match self.service_channel_switch_inner(policy).await {
            Ok(()) => Ok(()),
            Err(error) => self.data_failed(error),
        }
    }

    async fn service_channel_switch_inner(
        &mut self,
        policy: &mut (impl FnMut() -> Result<RegulatoryDomain, &'static str> + Send),
    ) -> Result<(), &'static str> {
        if let Some(id) = self.switch_mut().and_then(|s| s.cancel.take()) {
            // iwl_mvm_cancel_channel_switch: CMD_ASYNC, a failure is only
            // logged.
            let _ = self
                .hardware
                .command(
                    csa::CANCEL_CMD.0,
                    csa::CANCEL_CMD.1,
                    &csa::cancel_command(id),
                )
                .await;
        }
        if self
            .switch_mut()
            .is_some_and(|s| core::mem::take(&mut s.pre))
        {
            // iwl_mvm_pre_channel_switch: ps_disabled, iwl_mvm_power_update_ps.
            self.power_save_channel_switch(Some(true), false);
        }
        if self.switch_ref().is_some_and(|s| s.station.switching()) {
            let port_open = self.switch_data().is_some_and(|d| d.port_open);
            if port_open && self.switch_ref().is_some_and(|s| !s.absent) {
                // iwl_mvm_csa_client_absent -> iwl_mvm_sta_modify_disable_tx.
                self.switch_disable_tx(true, policy).await?;
            }
            if let Some(switch) = self.switch_mut() {
                switch.absent = true;
            }
            self.switch_channel(policy).await?;
        }
        if self
            .switch_mut()
            .is_some_and(|s| core::mem::take(&mut s.post))
        {
            // iwl_mvm_post_channel_switch: DISABLE_TX cleared (only an open
            // port was ever enabled), iwl_mvm_mld_mac_ctxt_changed,
            // ps_disabled = false.
            if self.switch_data().is_some_and(|d| d.port_open) {
                self.switch_disable_tx(false, policy).await?;
            }
            if let Some(switch) = self.switch_mut() {
                switch.absent = false;
            }
            let local = self.mac.ok_or("MVM channel switch MAC missing")?;
            let aid = self
                .switch_data()
                .ok_or("MVM channel switch data owner lost")?
                .status
                .aid;
            let he = self
                .power
                .phy
                .negotiated
                .filter(|p| p.he.is_some())
                .map(|p| p.twt_policy);
            let mac = super::assoc::station_mac(local, aid, he);
            self.check_link_power(&policy()?)?;
            if !self
                .qualified_link_command(3, 8, &mac, policy)
                .await?
                .is_empty()
            {
                return Err("MVM post-switch MAC receipt invalid");
            }
            self.power_save_channel_switch(Some(false), false);
        }
        Ok(())
    }

    /// ADD_STA STA_MODE_MODIFY of STA_FLG_DISABLE_TX for the AP station.
    async fn switch_disable_tx(
        &mut self,
        disable: bool,
        policy: &mut (impl FnMut() -> Result<RegulatoryDomain, &'static str> + Send),
    ) -> Result<(), &'static str> {
        self.check_link_power(&policy()?)?;
        let reply = self
            .qualified_link_command(1, 0x18, &super::auth::disable_tx(disable), policy)
            .await?;
        if reply.len() != 4 || u32::from_le_bytes(reply[..4].try_into().unwrap()) & 255 != 1 {
            return Err("MVM channel-switch AP station modify failed");
        }
        Ok(())
    }

    /// `ieee80211_csa_switch_work` -> `ieee80211_link_use_reserved_context`
    /// -> `iwl_mvm_mld_switch_vif_chanctx` (SWAP_CONTEXTS on PHY 0).
    async fn switch_channel(
        &mut self,
        policy: &mut (impl FnMut() -> Result<RegulatoryDomain, &'static str> + Send),
    ) -> Result<(), &'static str> {
        let (target, base) = {
            let switch = self.switch_ref().ok_or("no MVM channel switch owner")?;
            (
                switch
                    .station
                    .target()
                    .ok_or("no MVM channel switch target")?,
                switch.base,
            )
        };
        let oper = target.oper;
        let span = span_of(oper);
        let local = self.mac.ok_or("MVM channel switch MAC missing")?;
        let status = self
            .switch_data()
            .ok_or("MVM channel switch data owner lost")?
            .status;
        let old = self
            .channel
            .current
            .ok_or("MVM channel switch PHY missing")?;
        let nvm = self.nvm.as_ref().ok_or("MVM channel switch NVM missing")?;
        let remove = self.channel.command(3, old, self.channel.span, nvm)?;
        let add = self.channel.command(1, oper.primary, span, nvm)?;
        let rlc = self.channel.rlc_command(nvm);
        let tx_chains = nvm.tx_chains;
        let profile = match base {
            Some(base) => {
                let ies = self
                    .switch_ref()
                    .map(|s| csa::retarget_operation(&s.ies, target.ap))
                    .unwrap_or_default();
                Some(switched_profile(&base, oper, &ies)?)
            }
            None => None,
        };
        let width_changed = profile.as_ref().map(profile_width)
            != self.power.phy.negotiated.as_ref().map(profile_width);
        let rates = {
            let beacon = self
                .beacons
                .iter()
                .find(|b| b.bssid == status.bssid && b.channel == status.channel)
                .ok_or("MVM channel switch BSS missing")?;
            super::link::response_rates_for(
                &beacon.information_elements,
                oper.primary,
                u8::from(self.power.phy.offered.is_some()),
            )?
        };
        // __iwl_mvm_mld_unassign_vif_chanctx(switching):
        // LINK_CONTEXT_MODIFY_ACTIVE, inactive.
        let reply = self
            .hardware
            .command_with_header_version(3, 9, &super::link::command(local, None), 0)
            .await?;
        if !reply.payload.is_empty() {
            return Err("MVM channel switch link deactivation receipt invalid");
        }
        // iwl_mvm_remove_chanctx / iwl_mvm_add_chanctx: PHY 0 moves.
        self.hardware.command(1, 8, &remove).await?;
        self.hardware.command(1, 8, &add).await?;
        if let Some(rlc) = rlc {
            self.hardware
                .command_with_header_version(5, 8, &rlc, 2)
                .await?;
        }
        self.rebind_switch(oper, span, profile, rates)?;
        // BSS_CHANGED_TXPOWER -> iwl_mvm_set_tx_power on the new channel,
        // from the station's §3.11 source.
        let applied = self.current_power(&policy()?)?;
        let link_power = self
            .power
            .prepared
            .as_ref()
            .ok_or("MVM channel switch power owner lost")?
            .link_command(applied);
        let reply = self.hardware.command(1, 0x9f, &link_power).await?;
        if !reply.payload.is_empty() {
            return Err("MVM channel switch link power receipt invalid");
        }
        if let Some(prepared) = self.power.prepared.as_mut() {
            prepared.ap_acknowledge(applied);
        }
        // __iwl_mvm_mld_assign_vif_chanctx: the PHY id first, then
        // LINK_CONTEXT_MODIFY_ACTIVE | LINK_CONTEXT_MODIFY_RATES_INFO.
        let active = super::link::ActiveLinkStatus {
            bssid: status.bssid,
            channel: oper.primary,
            cck_response_rates: rates.0,
            ofdm_response_rates: rates.1,
        };
        for body in [
            super::channel::inactive_binding(local, true),
            super::link::command(local, Some(active)),
        ] {
            self.check_link_power(&policy()?)?;
            if !self
                .qualified_link_command(3, 9, &body, policy)
                .await?
                .is_empty()
            {
                return Err("MVM channel switch link receipt invalid");
            }
        }
        // link_sta_rc_update(IEEE80211_RC_BW_CHANGED) -> rs_fw_rate_init.
        if let Some(profile) = profile.filter(|_| width_changed) {
            let chains = if profile.tx_stbc || profile.multiple_tx_streams() {
                tx_chains as u8
            } else {
                (tx_chains & tx_chains.wrapping_neg()) as u8
            };
            let tlc = profile.tlc(
                self.hardware.version(5, 15).ok_or("MVM TLC API absent")?.0,
                status.supported_rates,
                chains,
            )?;
            self.check_link_power(&policy()?)?;
            if !self
                .qualified_link_command(5, 15, &tlc, policy)
                .await?
                .is_empty()
            {
                return Err("MVM channel switch TLC receipt invalid");
            }
        }
        // iwl_mvm_power_update_mac after the assignment; RLC follows SMPS.
        self.power_save_channel_switch(None, true);
        if let Some(switch) = self.switch_mut() {
            switch.station.switched();
        }
        Ok(())
    }

    /// Move every channel-bound record of the association to `oper`.
    fn rebind_switch(
        &mut self,
        oper: csa::Chandef,
        span: Option<Span>,
        profile: Option<Profile>,
        (cck, ofdm): (u8, u8),
    ) -> Result<(), &'static str> {
        let primary = oper.primary;
        self.channel.current = Some(primary);
        self.channel.span = span;
        let phy = &mut self.power.phy;
        phy.primary = primary;
        phy.secondary = (oper.width >= 1)
            .then(|| (2 * u16::from(oper.limited(1).center)).checked_sub(u16::from(primary)))
            .flatten()
            .and_then(|s| u8::try_from(s).ok());
        phy.vht_center = (oper.width >= 2).then(|| oper.limited(2).center);
        phy.vht160_center = (oper.width >= 3).then_some(oper.center);
        if profile.is_some() {
            phy.negotiated = profile;
        }
        let prepared = self
            .power
            .prepared
            .as_mut()
            .ok_or("MVM channel switch power owner lost")?;
        prepared.rebind_channel(primary, span);
        if let Some(active) = prepared.active_link.as_mut() {
            active.channel = primary;
            active.cck_response_rates = cck;
            active.ofdm_response_rates = ofdm;
        }
        if let Some(status) = prepared.mlme.prepared.as_mut() {
            status.channel = primary;
        }
        let data = prepared
            .mlme
            .data
            .as_mut()
            .ok_or("MVM channel switch data owner lost")?;
        let (bssid, old) = (data.status.bssid, data.status.channel);
        data.status.channel = primary;
        data.last_peer = narf_time::now_cycles();
        if let Some(peer) = self.peer.as_mut() {
            peer.channel = primary;
        }
        for beacon in self
            .beacons
            .iter_mut()
            .filter(|b| b.bssid == bssid && b.channel == old)
        {
            beacon.channel = primary;
        }
        Ok(())
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "mvm_csa_tests.rs"]
mod tests;
