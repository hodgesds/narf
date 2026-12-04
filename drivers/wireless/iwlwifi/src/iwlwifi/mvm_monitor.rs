// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! API77 (AX200/AX201) NL80211_IFTYPE_MONITOR listener on the retained MVM
//! owner. The API77 tables speak the MLD-API MAC/LINK commands with the
//! legacy station and PHY commands, so this follows Linux mvm/mld-mac80211.c
//! `iwl_mvm_mld_mac_add_interface` (MAC_CONFIG FW_MAC_TYPE_LISTENER, mvm/
//! mld-mac.c `iwl_mvm_mld_mac_ctxt_cmd_listener`) and
//! `__iwl_mvm_mld_assign_vif_chanctx` (PHY_CONTEXT, link activation and the
//! sniffer station), with the sniffer station sent as mvm/sta.c
//! `iwl_mvm_add_snif_sta` → `iwl_mvm_add_int_sta_common` (ADD_STA v12) and
//! its TID-8 queue (`iwl_mvm_tvqm_enable_txq`). Injection (mvm/tx.c
//! `iwl_mvm_tx_skb_non_sta` → `snif_queue`) needs the monitor emission
//! program and the monitor MAC's link power (`iwl_mvm_set_tx_power`).
//! Teardown is the AP owner's bounded transport stop.
use super::super::mld_policy::{self, Authority, Program};
use super::super::{
    boot_context::put16,
    monitor_wire::{self, Plan},
    native_band, station_api,
};
use super::{ap_power, phy::Span, power::TxPowerSource, Owner, Phase};

/// `mvm->snif_sta.sta_id`: a monitor owner holds no other station.
pub(in crate::iwlwifi) const SNIF_STA: u8 = 0;

/// ADD_STA v12 (`iwl_mvm_add_sta_cmd`) for the sniffer station:
/// STA_MODE_ADD, MAC 0 color 0, no address, `IWL_STA_GENERAL_PURPOSE`
/// (STATION_TYPE_BCAST_MGMT) and every TID TX-disabled; the new TX API
/// carries no `tfd_queue_msk`.
pub(in crate::iwlwifi) fn snif_station(id: u8) -> [u8; 48] {
    let mut body = [0; 48];
    put16(&mut body, 2, u16::MAX);
    body[16] = id;
    body[35] = 1;
    body
}

/// The PHY span `iwl_mvm_phy_ctxt_cmd_data` encodes for a monitor plan.
pub(in crate::iwlwifi) fn span(plan: &Plan) -> Option<Span> {
    if plan.width == 0 {
        return None;
    }
    let base = match plan.primary.band {
        native_band::Band::Two => 2407,
        native_band::Band::Five => 5000,
        native_band::Band::Six => return None,
    };
    let primary = i64::from(plan.primary.frequency());
    // iwl_mvm_get_ctrl_pos inverse: (|offset| - 10) / 20 in bits 0..1 and
    // OFFS_EXT (bit 3), ABOVE (bit 2) when the primary lies above center.
    let pos = plan.ctrl_pos;
    let magnitude = i64::from((pos & 3) | ((pos >> 1) & 4)) * 20 + 10;
    let offset = if pos & 4 != 0 { magnitude } else { -magnitude };
    let center = u8::try_from((primary - offset - base) / 5).ok()?;
    Some(Span {
        center,
        width: plan.width,
    })
}

impl Owner {
    /// The listener's firmware consumers: the validated legacy station/PHY
    /// ABI tuple (`ap_gen2_wire::Adapter`, incl. STA_TYPE and ADD_STA v12),
    /// DQA queue allocation v3 and rate format v2 RX metadata.
    pub(in crate::iwlwifi) fn monitor_capable(&self) -> bool {
        self.hardware.gen2_listener_abi()
            && self.hardware.version(5, 0x17).map(|v| v.0) == Some(3)
            && self.channel.monitor_supported()
            && super::super::sc_he::mvm_rates_version(&self.hardware) == Some(2)
    }

    /// The RX rate format the capture decoder applies.
    pub(in crate::iwlwifi) fn monitor_rates(&self) -> Option<u8> {
        super::super::sc_he::mvm_rates_version(&self.hardware)
    }

    /// MAC (LISTENER) → link → PHY (+RLC v2) → link activation → sniffer
    /// station → its TID-8 queue, each with its native receipt, then, given
    /// a power `source`, the injection emission program. Returns the queue
    /// and whether injection is permitted. A failure leaves the owner failed
    /// for the transport stop.
    pub(in crate::iwlwifi) async fn monitor_start(
        &mut self,
        plan: Plan,
        source: Option<TxPowerSource>,
        policy: &mld_policy::Source,
    ) -> Result<(u16, bool), &'static str> {
        if self.phase != Phase::Configured
            || self.hardware.is_failed()
            || !self.monitor_capable()
            || self.peer.is_some()
            || self.management_queue.is_some()
            || self.power.prepared.is_some()
            || self.channel.current.is_some()
            || plan.primary.band == native_band::Band::Six
        {
            return Err("MVM monitor requires its original idle owner");
        }
        let own = self.mac.ok_or("MVM monitor identity unavailable")?;
        let nvm = self.nvm.as_ref().ok_or("MVM monitor NVM unavailable")?;
        let span = span(&plan);
        if span.is_some_and(|s| s.control_position(plan.primary.number) != plan.ctrl_pos) {
            return Err("MVM monitor control position inconsistent");
        }
        let (phy, rlc) = self
            .channel
            .monitor_commands(plan.primary.number, span, nvm)?;
        self.validate_scan_profile()?;
        self.phase = Phase::PreparingMonitor;
        let result = async {
            let queue = self.monitor_start_inner(plan, span, own, &phy, rlc).await?;
            let injecting = match source {
                Some(source) => {
                    crate::future_heap::build(|| {
                        self.monitor_emission(&plan, span, own, source, policy)
                    })
                    .await?
                }
                None => false,
            };
            self.hardware.source_fence()?.invoke(|| Ok(()))?;
            Ok((queue, injecting))
        }
        .await;
        match result {
            Ok(started) => {
                self.phase = Phase::MonitorActive;
                Ok(started)
            }
            Err(error) => {
                self.station_fail();
                Err(error)
            }
        }
    }

    async fn monitor_start_inner(
        &mut self,
        plan: Plan,
        span: Option<Span>,
        own: [u8; 6],
        phy: &[u8],
        rlc: Option<[u8; 32]>,
    ) -> Result<u16, &'static str> {
        // A receive-only owner holds no emission program.
        self.hardware.clear_rf_policy();
        // Inactive MAC/link/DQA/awake setup and the current MCC receipt.
        crate::future_heap::build(|| self.prepare_scan()).await?;
        self.monitor_channel_permitted(plan.primary.number, span)?;
        self.hardware.prepare_receive_queues().await?;
        let primary = plan.primary;
        // Replace the ordinary inactive default, never relabel a station.
        context(
            self,
            3,
            9,
            &station_api::link(3, own, false, primary.number, 0, 1),
        )
        .await?;
        context(self, 3, 8, &station_api::mac(3, own, None)).await?;
        context(self, 3, 8, &monitor_wire::mac(1, own, false, false)).await?;
        context(
            self,
            3,
            9,
            &station_api::link_channel(1, own, false, primary, 0, 1),
        )
        .await?;
        if !self.hardware.command(1, 8, phy).await?.payload.is_empty() {
            return Err("MVM monitor PHY receipt payload unexpected");
        }
        if let Some(rlc) = rlc {
            // phy-ctxt.c: iwl_cmd_id(RLC_CONFIG_CMD, DATA_PATH_GROUP, 2).
            self.hardware
                .command_with_header_version(5, 8, &rlc, 2)
                .await?;
        }
        context(
            self,
            3,
            9,
            &station_api::link_channel(2, own, true, primary, 0, 1),
        )
        .await?;
        let receipt = self
            .hardware
            .command(1, 0x18, &snif_station(SNIF_STA))
            .await?;
        // iwl_mvm_send_cmd_pdu_status: ADD_STA_SUCCESS in the low byte.
        if receipt.payload.len() != 4 || receipt.payload[0] != 1 {
            return Err("MVM monitor ADD_STA lacks native success status");
        }
        self.hardware.allocate_tx(SNIF_STA, monitor_wire::TID).await
    }

    /// Injection's emission program. mac80211 `ieee80211_monitor_start_xmit`
    /// transmits only where `cfg80211_reg_can_beacon` holds for the monitor
    /// chandef: every subchannel needs host initiation without DFS and the
    /// firmware MCC VALID/ACTIVE/20MHz flags without RADAR (as the API77 AP
    /// program requires on its channel). The program is then installed on
    /// the primary and the monitor MAC's link power is programmed as
    /// mac80211's BSS_CHANGED_TXPOWER does on chanctx assignment
    /// (mvm/mld-mac80211.c `iwl_mvm_mld_link_info_changed` →
    /// `iwl_mvm_set_tx_power`; a signed tag11 program also sends its SAR).
    /// `Ok(false)` leaves the listener receive-only.
    async fn monitor_emission(
        &mut self,
        plan: &Plan,
        span: Option<Span>,
        own: [u8; 6],
        source: TxPowerSource,
        policy: &mld_policy::Source,
    ) -> Result<bool, &'static str> {
        let Ok(domain) = policy.snapshot() else {
            return Ok(false);
        };
        let channels = plan.subchannels();
        let primary = plan.primary.number;
        if channels.is_empty()
            || channels
                .iter()
                .any(|&c| super::super::connection::host_channel_power(&domain, c, true).is_none())
        {
            return Ok(false);
        }
        let Ok(power) = ap_power::Plan::new_monitor(source, own, primary, span, &domain) else {
            return Ok(false);
        };
        let power = alloc::boxed::Box::new(power);
        let transaction = policy
            .transaction(&domain)?
            .with_mvm_monitor(power.fence.clone())?;
        self.hardware
            .install_rf_policy(Authority::Transaction(transaction))?;
        let (mcc, ibss) = self.monitor_mcc().await?;
        let required = 1 | 8 | 256 | if ibss { 2 } else { 0 };
        for &channel in &channels {
            let flags = station_api::channel_index(channel)
                .and_then(|index| mcc.channels.get(index).copied())
                .unwrap_or(0);
            if flags & required != required || flags & 16 != 0 {
                self.hardware.clear_rf_policy();
                return Ok(false);
            }
        }
        let validity = self.hardware.rf_policy_validity()?;
        let program =
            Program::new_mvm_monitor(&domain, mcc, primary, power.fence.clone(), ibss, validity)?;
        self.hardware
            .install_rf_policy(Authority::Station(policy.bind(program.clone())?))?;
        // The acknowledged power owner's cap and ceiling live in the fence
        // the program retains, as for the P2P DEVICE program.
        let _ = power.apply(&mut self.hardware).await?;
        program.emission_ready()?;
        Ok(true)
    }

    /// The current firmware MCC for an initiating program, as the AP owner
    /// queries it: the LAR MCC_UPDATE reply, or the non-LAR NVM map (whose
    /// channels then also need NVM_CHANNEL_IBSS). The IBSS owner shares it.
    pub(super) async fn monitor_mcc(
        &mut self,
    ) -> Result<(super::super::mld_regulatory::Mcc, bool), &'static str> {
        if let Some((version, query)) = self.mcc_request()? {
            let reply =
                crate::future_heap::build(|| self.hardware.command(1, 0xc8, &query)).await?;
            return Ok((
                super::super::mld_regulatory::Mcc::parse_mvm(version, &reply.payload)?,
                false,
            ));
        }
        Ok((
            super::super::mld_regulatory::Mcc {
                country: *b"00",
                channels: self
                    .power
                    .nvm_permissions
                    .as_ref()
                    .ok_or("MVM monitor nonLAR NVM permissions absent")?
                    .clone()
                    .into(),
                etsi_5ghz: false,
                he_allowed: false,
                eht_allowed: false,
                widths: super::super::gen3_wire::Widths {
                    forty: false,
                    eighty: false,
                    one_sixty: false,
                    three_twenty: false,
                },
            },
            true,
        ))
    }

    /// The signed tag11 request for this owner's monitor injection program.
    pub(in crate::iwlwifi) fn monitor_power_request(
        &mut self,
    ) -> Result<super::power::PowerRequest, &'static str> {
        if !self.monitor_capable() {
            return Err("MVM monitor injection lacks its listener ABI");
        }
        self.transmit_power_request_for(super::power::Emission::MonitorInject)
    }

    /// `cfg80211_chandef_usable` against the current firmware profile: every
    /// 20MHz subchannel valid in the MCC (or non-LAR NVM) map, and the
    /// NVM_CHANNEL_40/80/160MHZ flag for a wide span.
    fn monitor_channel_permitted(
        &self,
        primary: u8,
        span: Option<Span>,
    ) -> Result<(), &'static str> {
        let permissions = self
            .scan
            .permissions
            .as_ref()
            .or(self.power.nvm_permissions.as_ref())
            .ok_or("MVM monitor has no firmware channel profile")?;
        let (channels, required) = match span {
            None => (alloc::vec![primary], 1),
            Some(span) => (
                span.channels().ok_or("MVM monitor span malformed")?,
                1 | (1u32 << (8 + span.width)),
            ),
        };
        for channel in channels {
            let index = station_api::channel_index(channel).ok_or("MVM monitor channel invalid")?;
            if permissions
                .get(index)
                .is_none_or(|flags| flags & required != required)
            {
                return Err("MVM monitor channel absent from firmware profile");
            }
        }
        Ok(())
    }

    /// The bounded transport stop that retires every listener context, as
    /// the AP owner's `ap_stop` does.
    /// The running listener's transport, for the netdev's capture pass
    /// (`ap_hardware` built in, which the module build does not carry).
    pub(in crate::iwlwifi) fn monitor_hardware(&mut self) -> &mut super::super::runtime::Hardware {
        &mut self.hardware
    }

    pub(in crate::iwlwifi) async fn monitor_stop(&mut self) -> Result<(), &'static str> {
        self.hardware.clear_rf_policy();
        self.station_fail();
        self.suspend_transport().await
    }
}

async fn context(owner: &mut Owner, group: u8, id: u8, body: &[u8]) -> Result<(), &'static str> {
    if !owner
        .hardware
        .command(group, id, body)
        .await?
        .payload
        .is_empty()
    {
        return Err("MVM monitor native context receipt payload unexpected");
    }
    Ok(())
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "mvm_monitor_tests.rs"]
mod tests;
