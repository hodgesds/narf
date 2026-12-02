// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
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

/// One association's channel-switch owner (boxed in [`Connection`]).
#[derive(Debug)]
pub(in crate::iwlwifi) struct Switch {
    station: csa::Station,
    bodies: Bodies,
    /// The AP's last elements on the old channel (post-switch PHY).
    ies: Vec<u8>,
    /// mvm with the MLD API (AX210): `ps_disabled` across the switch and
    /// `iwl_mvm_mld_mac_ctxt_changed` at post; mld (Bz/Sc) has neither.
    mvm: bool,
    /// `CHANNEL_SWITCH_START_NOTIF` version (v3: link id).
    start_version: u8,
    /// Work for the maintenance worker.
    pre: bool,
    post: bool,
    cancel: Option<u32>,
    /// nl80211 events: started (`cfg80211_ch_switch_started_notify`) and
    /// done (`cfg80211_ch_switch_notify`).
    started: Option<csa::Target>,
    done: Option<csa::Chandef>,
}

/// A channel-switch nl80211 event for the device to publish.
#[derive(Clone, Copy, Debug)]
pub(in crate::iwlwifi) struct SwitchEvent {
    pub chandef: (u32, u32, u32),
    pub count: u8,
    pub block_tx: bool,
    pub started: bool,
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

    /// Install the switch owner at the end of a 2.4/5 GHz single-link
    /// station association. 6 GHz, MLO and P2P-client owners keep their
    /// existing "PHY changed: reassociate" rule.
    pub(super) fn start_channel_switch(
        &mut self,
        hw: &Hardware,
        phy: [u8; 32],
        link: [u8; 208],
        mac: [u8; 52],
        tlc: [u8; 44],
    ) {
        if self.mld.is_some() || self.six.is_some() || self.client.is_some() {
            return;
        }
        let start_version = hw
            .version(csa::START_NOTIF.0, csa::START_NOTIF.1)
            .map_or(0, |v| v.1);
        self.csa = Some(Box::new(Switch {
            station: csa::Station::default(),
            bodies: Bodies {
                phy,
                link,
                mac,
                tlc,
            },
            ies: Vec::new(),
            mvm: hw.is_mvm89(),
            start_version,
            pre: false,
            post: false,
            cancel: None,
            started: None,
            done: None,
        }));
    }

    /// Run one set of CSA elements through the mac80211 state machine.
    fn channel_switch_process(
        &mut self,
        source: csa::Source,
        announcement: Option<csa::Announcement>,
        ies: Option<&[u8]>,
    ) -> Result<(), &'static str> {
        let current = self.csa_current();
        let parsed = csa::parse(
            announcement,
            self.beacon.band == super::super::native_band::Band::Two,
            self.csa_mode(),
            self.phy.width,
        );
        let Some(switch) = self.csa.as_mut() else {
            return Ok(());
        };
        let mut event = switch.station.process(source, parsed, current, |_| true);
        if event == csa::Event::PostBeacon {
            // ieee80211_chswitch_post_beacon -> drv_post_channel_switch,
            // then the same elements again (a CSA still present is new).
            switch.post = true;
            switch.done = Some(current);
            event = match switch.station.process(source, parsed, current, |_| true) {
                csa::Event::PostBeacon | csa::Event::None => csa::Event::None,
                other => other,
            };
        }
        match event {
            csa::Event::Start(target) => {
                switch.pre = true;
                switch.started = Some(target);
                if let Some(ies) = ies {
                    switch.ies = ies.to_vec();
                } else if switch.ies.is_empty() {
                    switch.ies = self.beacon.information_elements.clone();
                }
            }
            // mvm's abort returns early in the new flow and mld only clears
            // its EMLSR silent deactivation: no firmware command.
            csa::Event::Abort | csa::Event::None | csa::Event::PostBeacon => {}
            csa::Event::Disconnect(reason) => {
                self.authorized = false;
                return Err(reason);
            }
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
        self.channel_switch_process(csa::Source::Beacon, csa::announcement(ies, None), Some(ies))?;
        Ok(self
            .csa
            .as_ref()
            .is_some_and(|switch| switch.station.active() && !switch.station.waiting_beacon()))
    }

    /// A unicast action frame body from the AP: spectrum-management CSA
    /// (robust) or the public / protected-dual ECSA. Returns true when it
    /// was a channel-switch action.
    pub(super) fn channel_switch_action(
        &mut self,
        body: &[u8],
        protected: bool,
    ) -> Result<bool, &'static str> {
        if self.csa.is_none() {
            return Ok(false);
        }
        let Some((source, announcement)) = csa::action(body, protected) else {
            return Ok(false);
        };
        self.channel_switch_process(source, announcement, None)?;
        Ok(true)
    }

    /// `CHANNEL_SWITCH_START_NOTIF` / `CHANNEL_SWITCH_ERROR_NOTIF` for the
    /// association (firmware MAC/link 0).
    pub(super) fn channel_switch_notification(
        &mut self,
        packet: &super::super::runtime::Packet,
    ) -> Result<(), &'static str> {
        let Some(switch) = self.csa.as_mut() else {
            return Ok(());
        };
        let key = (packet.header.group_id, packet.header.cmd);
        if key == csa::START_NOTIF {
            let Some(id) = csa::start_notif_id(&packet.payload, switch.start_version) else {
                return Ok(());
            };
            if id != 0 {
                return Ok(());
            }
            if !switch.station.firmware_started() {
                // Unexpected switch or one mac80211 ignored (same channel).
                switch.cancel = Some(id);
            }
        } else if key == csa::ERROR_NOTIF {
            if csa::error_disconnects(&packet.payload) == Some(0) {
                self.authorized = false;
                return Err("firmware reports a failed channel switch");
            }
        }
        Ok(())
    }

    /// Quiet CSA: mac80211 stops the vif queues unless the driver sets
    /// HANDLES_QUIET_CSA (mld always does; mvm only on an MLO wiphy).
    pub(in crate::iwlwifi) fn channel_switch_blocks_tx(&self) -> bool {
        self.csa
            .as_ref()
            .is_some_and(|switch| switch.mvm && switch.station.blocked_tx)
    }

    pub(super) fn channel_switch_pending(&self) -> bool {
        self.csa.as_ref().is_some_and(|switch| {
            switch.pre || switch.post || switch.cancel.is_some() || switch.station.switching()
        })
    }

    /// The next channel-switch nl80211 event.
    pub(in crate::iwlwifi) fn take_channel_switch_event(&mut self) -> Option<SwitchEvent> {
        let switch = self.csa.as_mut()?;
        if let Some(target) = switch.started.take() {
            return Some(SwitchEvent {
                chandef: target.oper.nl80211(),
                count: target.count,
                block_tx: target.block_tx,
                started: true,
            });
        }
        switch.done.take().map(|chandef| SwitchEvent {
            chandef: chandef.nl80211(),
            count: 0,
            block_tx: false,
            started: false,
        })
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
        let switching = self.csa.as_ref().is_some_and(|s| s.station.switching());
        if switching {
            if let Err(reason) = self.switch_channel(hw).await {
                self.authorized = false;
                return Err(reason);
            }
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

    /// `ieee80211_csa_switch_work` -> `ieee80211_link_use_reserved_context`
    /// -> `switch_vif_chanctx` (SWAP_CONTEXTS on PHY 0).
    async fn switch_channel(&mut self, hw: &mut Hardware) -> Result<(), &'static str> {
        let (target, ies) = {
            let switch = self.csa.as_ref().ok_or("no channel switch owner")?;
            (
                switch.station.target().ok_or("no channel switch target")?,
                switch.ies.clone(),
            )
        };
        let oper = target.oper;
        // cfg80211_chandef_usable under the current regulatory policy.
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
            .switched(self.local_phy, &ies, oper, self.qos.is_some())?;
        let channel = super::super::native_band::Channel {
            band: self.beacon.band,
            number: oper.primary,
        };
        let bodies = &self.csa.as_ref().ok_or("no channel switch owner")?.bodies;
        let (old_phy, mut link, mut tlc) = (bodies.phy, bodies.link, bodies.tlc);
        // Unassign: LINK_CONTEXT_MODIFY_ACTIVE with active = 0.
        let mut inactive = link;
        put32(&mut inactive, 24, 1);
        put32(&mut inactive, 28, 0);
        hw.command(3, 9, &inactive).await?;
        // Remove the old channel context, add the new one.
        let mut remove = old_phy;
        put32(&mut remove, 4, 3);
        hw.station_phy(&remove, self.beacon.channel).await?;
        let mut add = station_api::phy_channel(1, channel);
        phy.apply_phy(&mut add, oper.primary);
        hw.station_phy(&add, oper.primary).await?;
        // Host/AP power for the new channel before the link is active.
        let command = station_api::tx_power(
            hw.version(1, 0x9f).ok_or("missing TX power command")?.0,
            power,
        )?;
        hw.command(1, 0x9f, &command).await?;
        // Assign: bind the inactive link to PHY 0, then activate it.
        phy.apply_link(&mut link);
        put32(&mut link, 12, 0);
        let mut binding = link;
        put32(&mut binding, 28, 0);
        hw.command(3, 9, &binding).await?;
        put32(&mut link, 28, 1);
        hw.command(3, 9, &link).await?;
        // link_sta_rc_update(IEEE80211_RC_BW_CHANGED): the TLC width.
        if phy.width != self.phy.width || phy.mcs != self.phy.mcs {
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
            hw.station_tlc(&tlc).await?;
        }
        let mut stored = add;
        put32(&mut stored, 4, 2);
        self.phy = phy;
        self.beacon.channel = oper.primary;
        self.regulatory = program;
        self.last_beacon = narf_time::now_cycles();
        if let Some(switch) = self.csa.as_mut() {
            switch.bodies.phy = stored;
            switch.bodies.link = link;
            switch.bodies.tlc = tlc;
            switch.station.switched();
        }
        // __iwl_mvm_mld_assign_vif_chanctx: iwl_mvm_power_update_mac.
        self.power_save_channel_switch(None, true);
        Ok(())
    }
}
