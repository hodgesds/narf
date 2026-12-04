// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Gen3 (AX210 mvm MLD-API / Bz-Sc mld) station channel-switch following
//! for the association owned by [`Connection`] (csa.rs).
//!
//! mac80211 keeps CHANCTX_STA_CSA switching inside the association; the
//! driver's `channel_switch` op is the firmware-timed "new flow" and
//! `CHANNEL_SWITCH_START_NOTIF` is `ieee80211_chswitch_done(true)`. The
//! switch then reassigns the link to the new channel context
//! (`iwl_mvm_mld_switch_vif_chanctx` / `iwl_mld_switch_vif_chanctx`,
//! SWAP_CONTEXTS: the station keeps PHY context 0): deactivate the link,
//! remove and re-add the PHY context, bind and activate the link, update
//! the rate scaling width. The first beacon on the new channel is
//! `ieee80211_chswitch_post_beacon` / `post_channel_switch`.
//!
//! In an Sc/Bz MLD association the owner follows every 2.4/5 GHz link
//! (connection_mlo_csa.rs): each link keeps its own [`LinkState`], the
//! firmware's notifications name the switching link by firmware link id,
//! and an inactive link switches in software at its switch time.
use super::super::csa;
use super::*;

/// The association's retained command bodies a switch re-sends.
#[derive(Debug)]
struct Bodies {
    phy: [u8; 32],
    link: [u8; 208],
    mac: [u8; 52],
    tlc: [u8; 44],
}

/// One link's channel-switch state: mac80211 `link->conf->csa_active`
/// and `u.mgd.csa` ([`csa::Station`]), `u.mgd.csa.time`, iwl mld
/// `mld_link->silent_deactivation`, and the AP's elements on the old
/// channel (the post-switch PHY is derived from them).
#[derive(Debug, Default)]
pub(super) struct LinkState {
    pub station: csa::Station,
    pub time_ms: u64,
    pub silent: bool,
    pub ies: Vec<u8>,
}

/// The link of the association a channel switch concerns: the association
/// link (whose facts live in [`Connection`]) or a further valid link of an
/// MLD association, by spec link id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CsaLink {
    Association,
    Further(u8),
}

/// The facts [`Connection::csa_link_process`] parses a link's elements
/// against.
#[derive(Clone, Copy, Debug)]
pub(super) struct LinkFacts {
    pub current: csa::Chandef,
    pub two_ghz: bool,
    pub mode: csa::Mode,
    pub width: u8,
    /// `ieee80211_vif_link_active`.
    pub active: bool,
    pub interval: u16,
    /// The spec link id of an MLD association's link (nl80211 MLO_LINK_ID).
    pub spec: Option<u8>,
}

/// One association's channel-switch owner (boxed in [`Connection`]).
#[derive(Debug)]
pub(in crate::iwlwifi) struct Switch {
    link: LinkState,
    bodies: Bodies,
    /// mvm with the MLD API (AX210): `ps_disabled` across the switch and
    /// `iwl_mvm_mld_mac_ctxt_changed` at post; mld (Bz/Sc) has neither.
    mvm: bool,
    /// `CHANNEL_SWITCH_START_NOTIF` version (v3: link id).
    start_version: u8,
    /// Work for the maintenance worker.
    pre: bool,
    post: bool,
    cancel: Option<u32>,
    /// Further valid links of an MLD association, by spec link id.
    pub(super) further: Vec<(u8, LinkState)>,
    /// nl80211 events: started (`cfg80211_ch_switch_started_notify`) and
    /// done (`cfg80211_ch_switch_notify`), in order.
    events: VecDeque<SwitchEvent>,
}

impl Switch {
    /// The state of `link`, created on first use for a further link.
    pub(super) fn state(&mut self, link: CsaLink) -> &mut LinkState {
        match link {
            CsaLink::Association => &mut self.link,
            CsaLink::Further(id) => {
                let at = match self.further.iter().position(|(link, _)| *link == id) {
                    Some(at) => at,
                    None => {
                        self.further.push((id, LinkState::default()));
                        self.further.len() - 1
                    }
                };
                &mut self.further[at].1
            }
        }
    }
    /// The state of `link` if it has one.
    pub(super) fn state_of(&self, link: CsaLink) -> Option<&LinkState> {
        match link {
            CsaLink::Association => Some(&self.link),
            CsaLink::Further(id) => self
                .further
                .iter()
                .find(|(link, _)| *link == id)
                .map(|(_, state)| state),
        }
    }
    pub(super) fn push_event(&mut self, event: SwitchEvent) {
        if self.events.len() < 16 {
            self.events.push_back(event);
        }
    }
}

/// A channel-switch nl80211 event for the device to publish.
#[derive(Clone, Copy, Debug)]
pub(in crate::iwlwifi) struct SwitchEvent {
    pub chandef: (u32, u32, u32),
    pub count: u8,
    pub block_tx: bool,
    pub started: bool,
    /// `NL80211_ATTR_MLO_LINK_ID` for an MLD association.
    pub link_id: Option<u8>,
}

impl SwitchEvent {
    pub(super) fn started(target: csa::Target, link_id: Option<u8>) -> Self {
        Self {
            chandef: target.oper.nl80211(),
            count: target.count,
            block_tx: target.block_tx,
            started: true,
            link_id,
        }
    }
    pub(super) fn done(chandef: csa::Chandef, link_id: Option<u8>) -> Self {
        Self {
            chandef: chandef.nl80211(),
            count: 0,
            block_tx: false,
            started: false,
            link_id,
        }
    }
}

/// The association link's post-switch facts and bodies
/// ([`Connection::association_retarget`]).
struct Retarget {
    oper: csa::Chandef,
    program: super::super::mld_policy::Program,
    power: i8,
    phy: super::super::ht_vht::Negotiated,
    /// PHY_CONTEXT ADD for the new channel (PHY 0).
    add: [u8; 32],
    link: [u8; 208],
    tlc: [u8; 44],
    tlc_changed: bool,
}

impl Connection {
    /// The connection's channel and width as a csa chandef.
    fn csa_current(&self) -> csa::Chandef {
        csa::Chandef {
            primary: self.beacon.channel,
            width: self.phy.width,
            center: self.phy.center,
        }
    }

    fn csa_mode(&self) -> csa::Mode {
        match self.phy.mode {
            0 => csa::Mode::Legacy,
            1 => csa::Mode::Ht,
            _ => csa::Mode::Vht,
        }
    }

    /// Install the switch owner at the end of a 2.4/5 GHz station
    /// association (single-link, or an Sc/Bz MLD association whose
    /// association link is on 2.4/5 GHz). 6 GHz and P2P-client owners keep
    /// their existing "PHY changed: reassociate" rule.
    pub(super) fn start_channel_switch(
        &mut self,
        hw: &Hardware,
        phy: [u8; 32],
        link: [u8; 208],
        mac: [u8; 52],
        tlc: [u8; 44],
    ) {
        if self.six.is_some() || self.client.is_some() {
            return;
        }
        let start_version = hw
            .version(csa::START_NOTIF.0, csa::START_NOTIF.1)
            .map_or(0, |v| v.1);
        self.csa = Some(Box::new(Switch {
            link: LinkState::default(),
            bodies: Bodies {
                phy,
                link,
                mac,
                tlc,
            },
            mvm: hw.is_mvm89(),
            start_version,
            pre: false,
            post: false,
            cancel: None,
            further: Vec::new(),
            events: VecDeque::new(),
        }));
    }

    /// The association link's facts for [`Self::csa_link_process`].
    fn association_csa_facts(&self) -> LinkFacts {
        LinkFacts {
            current: self.csa_current(),
            two_ghz: self.beacon.band == super::super::native_band::Band::Two,
            mode: self.csa_mode(),
            width: self.phy.width,
            active: self.mld.as_ref().is_none_or(|mld| mld.association_active()),
            interval: self.beacon.interval,
            spec: self.mld.as_ref().map(|mld| mld.association().spec_link),
        }
    }

    /// Run one set of CSA elements for `link` through the mac80211 state
    /// machine (mlme.c `ieee80211_sta_process_chanswitch`). `ies` are the
    /// link's own elements when they came from its beacon; `reporting` is
    /// the received beacon (its RNR decides a disappeared announcement).
    pub(super) fn csa_link_process(
        &mut self,
        link: CsaLink,
        source: csa::Source,
        announcement: Option<csa::Announcement>,
        ies: Option<&[u8]>,
        reporting: Option<&[u8]>,
    ) -> Result<(), &'static str> {
        let facts = match link {
            CsaLink::Association => Some(self.association_csa_facts()),
            CsaLink::Further(id) => self.further_csa_facts(id),
        };
        let Some(facts) = facts else {
            return Ok(());
        };
        let parsed = csa::parse(announcement, facts.two_ghz, facts.mode, facts.width);
        let fallback: &[u8] = match link {
            CsaLink::Association => &self.beacon.information_elements,
            CsaLink::Further(id) => self
                .mld_links
                .iter()
                .find(|valid| valid.link_id() == id)
                .map_or(&[][..], |valid| &valid.beacon.information_elements),
        };
        let Some(switch) = self.csa.as_mut() else {
            return Ok(());
        };
        let (current, active) = (facts.current, facts.active);
        let mut event =
            switch
                .state(link)
                .station
                .process_link(source, parsed, current, |_| true, active);
        if event == csa::Event::PostBeacon {
            // ieee80211_chswitch_post_beacon -> drv_post_channel_switch
            // (mld WARNs on a silent deactivation still pending), then the
            // same elements again (a CSA still present is new).
            if link == CsaLink::Association {
                switch.post = true;
            }
            switch.push_event(SwitchEvent::done(current, facts.spec));
            let state = switch.state(link);
            state.silent = false;
            event = match state
                .station
                .process_link(source, parsed, current, |_| true, active)
            {
                csa::Event::PostBeacon | csa::Event::None => csa::Event::None,
                other => other,
            };
        }
        let mut pre_switch = None;
        match event {
            csa::Event::Start(target) => {
                let state = switch.state(link);
                state.time_ms = now_ms() + csa::switch_delay_ms(target.count, facts.interval);
                if let Some(ies) = ies {
                    state.ies = ies.to_vec();
                } else if state.ies.is_empty() {
                    state.ies = fallback.to_vec();
                }
                if link == CsaLink::Association {
                    switch.pre = true;
                }
                switch.push_event(SwitchEvent::started(target, facts.spec));
                pre_switch = Some(target.block_tx);
            }
            // mvm's abort returns early in the new flow and mld only clears
            // its EMLSR silent deactivation: no firmware command.
            csa::Event::Abort => switch.state(link).silent = false,
            csa::Event::None | csa::Event::PostBeacon => {}
            csa::Event::Disappeared => {
                let target = switch.state(link).station.target();
                let spec = facts.spec.unwrap_or(0);
                match super::mlo_csa::rnr_still_switching(reporting, spec, target) {
                    Some(true) => {}
                    Some(false) => {
                        let state = switch.state(link);
                        state.station.abort_switch();
                        state.silent = false;
                    }
                    None => {
                        self.authorized = false;
                        return Err("no valid RNR channel for a link's channel switch");
                    }
                }
            }
            csa::Event::Disconnect(reason) => {
                self.authorized = false;
                return Err(reason);
            }
        }
        if let (Some(block_tx), Some(spec)) = (pre_switch, facts.spec) {
            self.mlo_pre_channel_switch(spec, block_tx);
        }
        Ok(())
    }

    /// One association-link beacon. Returns true while a switch is
    /// announced or in progress: the old channel's operation is then not
    /// compared with the programmed PHY.
    pub(super) fn channel_switch_beacon(&mut self, ies: &[u8]) -> Result<bool, &'static str> {
        if self.csa.is_none() {
            return Ok(false);
        }
        self.csa_link_process(
            CsaLink::Association,
            csa::Source::Beacon,
            csa::announcement(ies, None),
            Some(ies),
            Some(ies),
        )?;
        Ok(self.csa.as_ref().is_some_and(|switch| {
            switch.link.station.active() && !switch.link.station.waiting_beacon()
        }))
    }

    /// A unicast action frame body from the AP: spectrum-management CSA
    /// (robust) or the public / protected-dual ECSA, for the link that
    /// received it (`mpdu`; mlme.c `ieee80211_sta_rx_queued_mgmt` uses the
    /// RX link). Returns true when it was a channel-switch action.
    pub(super) fn channel_switch_action(
        &mut self,
        mpdu: &scan_api::Mpdu<'_>,
        body: &[u8],
        protected: bool,
    ) -> Result<bool, &'static str> {
        if self.csa.is_none() {
            return Ok(false);
        }
        let Some((source, announcement)) = csa::action(body, protected) else {
            return Ok(false);
        };
        let link = self.csa_receiving_link(mpdu);
        self.csa_link_process(link, source, announcement, None, None)?;
        Ok(true)
    }

    /// `CHANNEL_SWITCH_START_NOTIF` / `CHANNEL_SWITCH_ERROR_NOTIF` for the
    /// association (firmware MAC/link 0).
    pub(super) fn channel_switch_notification(
        &mut self,
        packet: &super::super::runtime::Packet,
    ) -> Result<(), &'static str> {
        let Some(version) = self.csa.as_ref().map(|switch| switch.start_version) else {
            return Ok(());
        };
        let key = (packet.header.group_id, packet.header.cmd);
        if key == csa::START_NOTIF {
            let Some(id) = csa::start_notif_id(&packet.payload, version) else {
                return Ok(());
            };
            // iwl_mld_fw_id_to_link_conf: the link owning this FW link.
            let Some(link) = self.csa_fw_link(id) else {
                return Ok(());
            };
            let Some(switch) = self.csa.as_mut() else {
                return Ok(());
            };
            if !switch.state(link).station.firmware_started() {
                // Unexpected switch or one mac80211 ignored (same channel).
                switch.cancel = Some(id);
            }
        } else if key == csa::ERROR_NOTIF
            && csa::error_disconnects(&packet.payload)
                .is_some_and(|id| self.csa_fw_link(id).is_some())
        {
            self.authorized = false;
            return Err("firmware reports a failed channel switch");
        }
        Ok(())
    }

    /// The association's link owning firmware link `id`: FW link 0 of a
    /// single-link association, else the MLD owner of that FW link.
    fn csa_fw_link(&self, id: u32) -> Option<CsaLink> {
        let Some(mld) = &self.mld else {
            return (id == 0).then_some(CsaLink::Association);
        };
        let spec = self.spec_of_fw_link(id)?;
        Some(if spec == mld.association().spec_link {
            CsaLink::Association
        } else {
            CsaLink::Further(spec)
        })
    }

    /// Quiet CSA: mac80211 stops the vif queues unless the driver sets
    /// HANDLES_QUIET_CSA (mld always does; mvm only on an MLO wiphy).
    pub(in crate::iwlwifi) fn channel_switch_blocks_tx(&self) -> bool {
        self.csa
            .as_ref()
            .is_some_and(|switch| switch.mvm && switch.link.station.blocked_tx)
    }

    pub(super) fn channel_switch_pending(&self) -> bool {
        self.csa.as_ref().is_some_and(|switch| {
            switch.pre || switch.post || switch.cancel.is_some() || switch.link.station.switching()
        }) || self.mlo_channel_switch_due(now_ms())
    }

    /// Whether `spec` has a channel switch announced or in progress
    /// (`link->conf->csa_active`, an EMLSR link-selection input).
    pub(super) fn link_csa_active(&self, spec: u8) -> bool {
        let link = match &self.mld {
            Some(mld) if mld.association().spec_link != spec => CsaLink::Further(spec),
            _ => CsaLink::Association,
        };
        self.csa
            .as_ref()
            .and_then(|switch| switch.state_of(link))
            .is_some_and(|state| state.station.active())
    }

    /// The next channel-switch nl80211 event.
    pub(in crate::iwlwifi) fn take_channel_switch_event(&mut self) -> Option<SwitchEvent> {
        self.csa.as_mut()?.events.pop_front()
    }

    /// The maintenance worker's channel-switch step.
    pub(super) async fn service_channel_switch(
        &mut self,
        hw: &mut Hardware,
    ) -> Result<(), &'static str> {
        let Some(switch) = self.csa.as_mut() else {
            return Ok(());
        };
        if let Some(id) = switch.cancel.take() {
            // mld sends it synchronously, mvm asynchronously; a failure is
            // only logged by both.
            let _ = hw
                .command(
                    csa::CANCEL_CMD.0,
                    csa::CANCEL_CMD.1,
                    &csa::cancel_command(id),
                )
                .await;
        }
        let Some(switch) = self.csa.as_mut() else {
            return Ok(());
        };
        if core::mem::take(&mut switch.pre) && switch.mvm {
            // iwl_mvm_pre_channel_switch: ps_disabled, iwl_mvm_power_update_ps.
            self.power_save_channel_switch(Some(true), false);
        }
        // An MLD association link the EMLSR exit deactivated meanwhile
        // switches in software (connection_mlo_csa.rs).
        let association_active = self.mld.as_ref().is_none_or(|mld| mld.association_active());
        let switching = self
            .csa
            .as_ref()
            .is_some_and(|s| s.link.station.switching());
        if switching && association_active {
            if let Err(reason) = self.switch_channel(hw).await {
                self.authorized = false;
                return Err(reason);
            }
        }
        if self.mld.is_some() {
            crate::future_heap::build(|| self.service_mlo_channel_switch(hw)).await?;
        }
        let Some(switch) = self.csa.as_mut() else {
            return Ok(());
        };
        if core::mem::take(&mut switch.post) && switch.mvm {
            // iwl_mvm_post_channel_switch: (NO_HOST_DISABLE_TX: no STA
            // command) iwl_mvm_mld_mac_ctxt_changed, ps_disabled = false.
            let mac = switch.bodies.mac;
            hw.command(3, 8, &mac).await?;
            self.power_save_channel_switch(Some(false), false);
        }
        Ok(())
    }

    /// The association link's facts and bodies on its switch target:
    /// `cfg80211_chandef_usable` under the current policy with the new
    /// span's power, the PHY derived from the AP's old-channel elements
    /// retargeted to the new chandef, PHY 0's ADD body, the bound link and
    /// the TLC width (`link_sta_rc_update(IEEE80211_RC_BW_CHANGED)`).
    #[inline(never)]
    fn association_retarget(&self, hw: &Hardware) -> Result<Retarget, &'static str> {
        let switch = self.csa.as_ref().ok_or("no channel switch owner")?;
        let target = switch
            .link
            .station
            .target()
            .ok_or("no channel switch target")?;
        let oper = target.oper;
        let domain = hw.current_policy_domain()?;
        let (program, power) = self.regulatory.switched(
            &domain,
            oper.primary,
            oper.width,
            oper.center,
            self.ap_power_limit,
        )?;
        let phy = self
            .phy
            .switched(self.local_phy, &switch.link.ies, oper, self.qos.is_some())?;
        let channel = super::super::native_band::Channel {
            band: self.beacon.band,
            number: oper.primary,
        };
        let mut add = station_api::phy_channel(1, channel);
        phy.apply_phy(&mut add, oper.primary);
        let (mut link, mut tlc) = (switch.bodies.link, switch.bodies.tlc);
        phy.apply_link(&mut link);
        put32(&mut link, 12, 0);
        let tlc_changed = phy.width != self.phy.width || phy.mcs != self.phy.mcs;
        if tlc_changed {
            if self.he.is_some() {
                tlc[8] = tlc[8].min(phy.width);
                if tlc[8] < 3 {
                    // No 160/320 MCS maps below 160 MHz.
                    for stream in 0..2 {
                        tlc[20 + stream * 12..28 + stream * 12].fill(0);
                    }
                }
            } else {
                phy.apply_tlc(&mut tlc);
            }
        }
        Ok(Retarget {
            oper,
            program,
            power,
            phy,
            add,
            link,
            tlc,
            tlc_changed,
        })
    }

    /// Adopt the association link's post-switch facts: its PHY, channel and
    /// policy program, the retained switch and (MLD) association-link
    /// bodies, and the MLD binding's channel for that link.
    #[inline(never)]
    fn commit_association_retarget(
        &mut self,
        hw: &mut Hardware,
        next: Retarget,
    ) -> Result<(), &'static str> {
        let mut stored = next.add;
        put32(&mut stored, 4, 2);
        self.phy = next.phy;
        self.beacon.channel = next.oper.primary;
        self.regulatory = next.program;
        if let Some(switch) = self.csa.as_mut() {
            switch.bodies.phy = stored;
            switch.bodies.link = next.link;
            switch.bodies.tlc = next.tlc;
        }
        if let Some(bodies) = self.mld_association.as_mut() {
            bodies.phy = next.add;
            bodies.link = next.link;
            bodies.tlc = next.tlc;
        }
        if let Some(mld) = &self.mld {
            let channel = super::super::native_band::Channel {
                band: self.beacon.band,
                number: next.oper.primary,
            };
            let binding = mld.with_link_channel(mld.association().spec_link, channel);
            hw.install_mld_link(binding.clone())?;
            self.mld = Some(binding);
        }
        Ok(())
    }

    /// An inactive MLD association link's switch time passed (mlme.c
    /// `ieee80211_csa_switch_work` for a link that is not active): adopt
    /// the target without firmware commands, report it and clear
    /// `csa_active`.
    pub(super) fn switch_inactive_association(
        &mut self,
        hw: &mut Hardware,
    ) -> Result<(), &'static str> {
        let next = self.association_retarget(hw)?;
        let oper = next.oper;
        self.commit_association_retarget(hw, next)?;
        let spec = self.mld.as_ref().map(|mld| mld.association().spec_link);
        if let Some(switch) = self.csa.as_mut() {
            switch.link.station.reset();
            switch.link.silent = false;
            switch.push_event(SwitchEvent::done(oper, spec));
        }
        Ok(())
    }

    /// `ieee80211_csa_switch_work` -> `ieee80211_link_use_reserved_context`
    /// -> `switch_vif_chanctx` (SWAP_CONTEXTS on PHY 0).
    async fn switch_channel(&mut self, hw: &mut Hardware) -> Result<(), &'static str> {
        let next = self.association_retarget(hw)?;
        let old_phy = self
            .csa
            .as_ref()
            .ok_or("no channel switch owner")?
            .bodies
            .phy;
        let mut inactive = self
            .csa
            .as_ref()
            .ok_or("no channel switch owner")?
            .bodies
            .link;
        // Unassign: LINK_CONTEXT_MODIFY_ACTIVE with active = 0.
        put32(&mut inactive, 24, 1);
        put32(&mut inactive, 28, 0);
        hw.command(3, 9, &inactive).await?;
        // Remove the old channel context, add the new one.
        let mut remove = old_phy;
        put32(&mut remove, 4, 3);
        hw.station_phy(&remove, self.beacon.channel).await?;
        hw.station_phy(&next.add, next.oper.primary).await?;
        // Host/AP power for the new channel before the link is active.
        let command = station_api::tx_power(
            hw.version(1, 0x9f).ok_or("missing TX power command")?.0,
            next.power,
        )?;
        hw.command(1, 0x9f, &command).await?;
        // Assign: bind the inactive link to PHY 0, then activate it.
        let mut link = next.link;
        put32(&mut link, 28, 0);
        hw.command(3, 9, &link).await?;
        put32(&mut link, 28, 1);
        hw.command(3, 9, &link).await?;
        if next.tlc_changed {
            hw.station_tlc(&next.tlc).await?;
        }
        self.commit_association_retarget(hw, next)?;
        self.last_beacon = narf_time::now_cycles();
        if let Some(switch) = self.csa.as_mut() {
            switch.link.station.switched();
        }
        // __iwl_mvm_mld_assign_vif_chanctx: iwl_mvm_power_update_mac.
        self.power_save_channel_switch(None, true);
        Ok(())
    }
}
