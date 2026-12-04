// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! TDLS peers of the Gen3 station connection (AX210 mvm API89 MLD-API and
//! Bz/Sc mld): the data-path hooks (tx.c `ieee80211_lookup_ra_sta` /
//! `ieee80211_build_hdr` for a TDLS peer, rx.c no-DS data) and the
//! firmware peer lifecycle the worker applies in mac80211's order
//! (mld/mac80211.c `iwl_mld_move_sta_state_up/_down` with `sta->tdls`,
//! mld/sta.c `iwl_mld_add_sta` / `iwl_mld_remove_sta`, mld/key.c,
//! `iwl_mld_mac80211_mgd_protect_tdls_discover`). The state lives in its
//! own boxed owner (`Connection::tdls`); the connection only routes.
// The module build drives no TDLS peers (built-in only).
#![cfg_attr(not(feature = "builtin"), allow(dead_code))]
#[cfg(feature = "builtin")]
use super::super::tdls::{Action, Links};
use super::*;

impl Connection {
    /// The BSSID while TDLS can run: an authorized single-link non-P2P
    /// association (mld refuses TDLS on a P2P vif and with more than one
    /// PHY; NARF does not run TDLS beside MLO links).
    pub(in crate::iwlwifi) fn tdls_bssid(&self) -> Option<[u8; 6]> {
        (self.mld.is_none() && self.client.is_none() && self.authorized)
            .then_some(self.beacon.bssid)
    }

    /// The station link facts the TDLS frame builder reads.
    pub(in crate::iwlwifi) fn tdls_local(&self) -> Option<narf_wireless::tdls::Local> {
        self.tdls_bssid()?;
        let channel = u32::from(self.beacon.channel);
        let to_mhz = |channel: u32| match self.beacon.band {
            super::super::native_band::Band::Two if channel == 14 => 2484,
            super::super::native_band::Band::Two => 2407 + 5 * channel,
            super::super::native_band::Band::Six => 5950 + 5 * channel,
            _ => 5000 + 5 * channel,
        };
        let frequency_mhz = to_mhz(channel);
        let width = match self.phy.width {
            0 if self.phy.mode == 0 => 0,
            0 => 1,
            1 => 2,
            2 => 3,
            _ => 5,
        };
        let center = if self.phy.width == 0 {
            frequency_mhz
        } else {
            to_mhz(u32::from(self.phy.center))
        };
        Some(narf_wireless::tdls::Local {
            own: self.local,
            bssid: self.beacon.bssid,
            frequency_mhz,
            rates: super::super::tdls::band_rates(frequency_mhz),
            channels: super::super::tdls::active_channels(frequency_mhz),
            oper_class: narf_wireless::tdls::operating_class(width, center, frequency_mhz),
            wmm: true,
            edca: super::super::tdls::edca(self.qos.as_ref()),
        })
    }

    /// `ieee80211_lookup_ra_sta` for one Ethernet frame: `Some(true)` when
    /// a TDLS peer consumed it (sent directly or dropped while its link is
    /// in setup), `Some(false)` when the peer's queue is full, `None` for
    /// the AP path.
    pub(super) fn tdls_enqueue(
        &mut self,
        hw: &mut Hardware,
        ethernet: &[u8],
        ac: Option<usize>,
        assist: u32,
    ) -> Result<Option<bool>, &'static str> {
        let Some(links) = self.tdls.as_mut() else {
            return Ok(None);
        };
        let Some(route) = links.route(ethernet) else {
            return Ok(None);
        };
        let Some(index) = route else {
            return Ok(Some(true));
        };
        let tid = ac.map(|ac| super::super::qos::TIDS[ac.min(3)]);
        let Some((queue, frame, header)) =
            links.direct_frame(index, self.beacon.bssid, ethernet, self.qos.as_ref(), tid)
        else {
            return Ok(Some(true));
        };
        if !hw.transmit_space(queue)? {
            return Ok(Some(false));
        }
        hw.enqueue_transmit_assisted(queue, &frame, header, None, assist)?;
        Ok(Some(true))
    }

    /// No-DS data from a TDLS peer: `Some` when the frame is a TDLS
    /// peer's (delivered as Ethernet, or dropped).
    pub(super) fn tdls_receive(
        &mut self,
        mpdu: &scan_api::Mpdu<'_>,
        queue: usize,
    ) -> Option<Option<Vec<u8>>> {
        let links = self.tdls.as_mut()?;
        let received = links.receive(mpdu, self.local, self.beacon.bssid, queue)?;
        Some(received.filter(|_| self.authorized))
    }

    /// A TDLS frame through the station data path: a data frame takes the
    /// direct path or the AP path by its route, a discovery response goes
    /// to an existing peer's VO queue. Like mvm/mld (a station vif has no
    /// queue for a frame without a station), a discovery response to a
    /// non-peer is dropped.
    async fn tdls_transmit(
        &mut self,
        hw: &mut Hardware,
        frame: narf_wireless::tdls::Frame,
    ) -> Result<(), &'static str> {
        match frame {
            narf_wireless::tdls::Frame::Data { ethernet, tid, .. } => {
                let ac = super::super::qos::TIDS.iter().position(|t| {
                    // ieee80211_downgrade_queue maps the TDLS priority's AC.
                    *t == match tid {
                        1 | 2 => 1,
                        0 | 3 => 0,
                        4 | 5 => 4,
                        _ => 6,
                    }
                });
                // A direct frame whose peer queue is full is dropped, as
                // a failed TDLS frame is (wpa_supplicant retries setup).
                if self.tdls_enqueue(hw, &ethernet, ac, 0)?.is_some() {
                    return Ok(());
                }
                if !self.authorized {
                    return Ok(());
                }
                let Some(protected) = self.tx_protection(&ethernet, false) else {
                    return Ok(());
                };
                self.service_power(hw).await?;
                let (queue, frame, header) = self.ethernet_frame(&ethernet, protected, ac)?;
                self.sequence = self.sequence.wrapping_add(1);
                match hw.transmit(queue, &frame, header, None).await {
                    Err(super::super::runtime::TX_FAILED) => Ok(()),
                    result => result,
                }
            }
            narf_wireless::tdls::Frame::Management(mut frame) => {
                let Some(links) = self.tdls.as_mut() else {
                    return Ok(());
                };
                let Some(index) = frame
                    .get(4..10)
                    .and_then(|peer| links.find(peer.try_into().ok()?))
                else {
                    return Ok(());
                };
                let queue = links.links[index].queues[3];
                let sequence = self.sequence;
                self.sequence = self.sequence.wrapping_add(1);
                frame[22..24].copy_from_slice(&((sequence & 0xfff) << 4).to_le_bytes());
                match hw.transmit(queue, &frame, 24, self.rate()).await {
                    Err(super::super::runtime::TX_FAILED) => Ok(()),
                    result => result,
                }
            }
        }
    }

    /// TDLS peers present: mvm `iwl_mvm_power_set_pm` / mld
    /// `iwl_mld_update_mac_power` drop PM, mac80211 turns SMPS off.
    fn tdls_power(&mut self) {
        let present = self
            .tdls
            .as_ref()
            .is_some_and(|links| !links.links.is_empty());
        self.set_power_tdls(present);
    }

    /// Apply the interface's TDLS actions in order with firmware receipts.
    #[cfg(feature = "builtin")]
    pub(in crate::iwlwifi) async fn service_tdls(
        &mut self,
        hw: &mut Hardware,
        actions: Vec<Action>,
        chains: u32,
    ) -> Result<(), &'static str> {
        for action in actions {
            match action {
                Action::Add { mac, wme } => {
                    let links = self.tdls.get_or_insert_with(|| Box::new(Links::new()));
                    if links.find(mac).is_some() {
                        continue;
                    }
                    let id = links.free_id().ok_or("TDLS station table full")?;
                    hw.ap_peer(&super::super::tdls::station_config(id, mac, wme, None))
                        .await?;
                    let mut queues = [0; 4];
                    for (i, &tid) in super::super::qos::TIDS.iter().enumerate() {
                        queues[i] = hw.allocate_tx(id, tid).await?;
                    }
                    if let Some(links) = self.tdls.as_mut() {
                        links.insert(mac, id, queues, wme);
                    }
                    self.tdls_power();
                }
                Action::Authorize {
                    mac,
                    wme,
                    aid,
                    rates,
                } => {
                    let Some(index) = self.tdls.as_ref().and_then(|links| links.find(mac)) else {
                        continue;
                    };
                    let id = self.tdls.as_ref().unwrap().links[index].id;
                    hw.ap_peer(&super::super::tdls::station_config(id, mac, wme, Some(aid)))
                        .await?;
                    // A TDLS peer has no basic rates toward us: only the
                    // common bitrates matter (`rate_control_rate_init`).
                    let rates: Vec<u8> = rates.iter().map(|rate| rate & 0x7f).collect();
                    let mut ies = Vec::with_capacity(rates.len() + 4);
                    let (head, tail) = rates.split_at(rates.len().min(8));
                    ies.extend_from_slice(&[1, head.len() as u8]);
                    ies.extend_from_slice(head);
                    if !tail.is_empty() {
                        ies.extend_from_slice(&[50, tail.len() as u8]);
                        ies.extend_from_slice(tail);
                    }
                    let Ok(peer_rates) =
                        super::super::rates::Rates::parse(&ies, self.beacon.channel)
                    else {
                        // No common legacy rate: the link cannot be used.
                        self.remove_tdls_peer(hw, mac).await?;
                        continue;
                    };
                    let mut tlc = peer_rates.tlc(6, chains & 3)?;
                    put32(&mut tlc, 0, 1u32 << id);
                    hw.ap_tlc(&tlc, id).await?;
                    if let Some(link) = self.tdls.as_mut().and_then(|l| l.links.get_mut(index)) {
                        link.authorized = true;
                        link.wme = wme;
                    }
                }
                Action::Key { mac, key } => {
                    let Some(index) = self.tdls.as_ref().and_then(|links| links.find(mac)) else {
                        continue;
                    };
                    let id = self.tdls.as_ref().unwrap().links[index].id;
                    let params = key.params();
                    let cipher = super::super::external_sme::suite_type(params.cipher)
                        .ok_or("TDLS TPK cipher")?;
                    let tpk = security::Key::new(cipher, &params.key).ok_or("TDLS TPK")?;
                    let rx_pn = super::super::external_sme::rx_pn(&params.seq)?;
                    if let Some(old) = self.tdls.as_ref().unwrap().links[index].key {
                        remove_key(hw, 1 << id, 0, false, false, &old).await?;
                    }
                    install_key(hw, 1 << id, 0, false, false, &tpk, rx_pn).await?;
                    if let Some(links) = self.tdls.as_mut() {
                        links.set_key(index, Some(tpk));
                    }
                }
                Action::DelKey { mac } => {
                    let Some(index) = self.tdls.as_ref().and_then(|links| links.find(mac)) else {
                        continue;
                    };
                    let link = &self.tdls.as_ref().unwrap().links[index];
                    if let Some(old) = link.key {
                        remove_key(hw, 1 << link.id, 0, false, false, &old).await?;
                    }
                    if let Some(links) = self.tdls.as_mut() {
                        links.set_key(index, None);
                    }
                }
                Action::Link { mac, enabled } => {
                    if let Some(link) = self
                        .tdls
                        .as_mut()
                        .and_then(|links| links.links.iter_mut().find(|link| link.mac == mac))
                    {
                        link.enabled = enabled;
                    }
                }
                Action::Remove(mac) => self.remove_tdls_peer(hw, mac).await?,
                Action::Transmit(frame) => self.tdls_transmit(hw, frame).await?,
                Action::Protect => {
                    let body = super::super::tdls::discovery_protection(
                        self.beacon.dtim,
                        self.beacon.interval,
                    );
                    if !hw.command(3, 5, &body).await?.payload.is_empty() {
                        return Err("unexpected TDLS session-protection receipt");
                    }
                }
            }
        }
        Ok(())
    }

    /// `sta_state` -> NOTEXIST for one TDLS peer: its key, queued frames,
    /// queues and firmware station.
    #[cfg(feature = "builtin")]
    async fn remove_tdls_peer(
        &mut self,
        hw: &mut Hardware,
        mac: [u8; 6],
    ) -> Result<(), &'static str> {
        let Some(index) = self.tdls.as_ref().and_then(|links| links.find(mac)) else {
            return Ok(());
        };
        let link = self.tdls.as_mut().unwrap().links.remove(index);
        if let Some(key) = link.key {
            remove_key(hw, 1 << link.id, 0, false, false, &key).await?;
        }
        hw.ap_flush_station(link.id).await?;
        for (i, &queue) in link.queues.iter().enumerate() {
            hw.remove_tx(queue, link.id, super::super::qos::TIDS[i])
                .await?;
        }
        hw.ap_remove_peer(link.id).await?;
        self.tdls_power();
        Ok(())
    }

    /// Disassociation removes every TDLS peer before the AP station.
    #[cfg(feature = "builtin")]
    pub(super) async fn remove_tdls_peers(
        &mut self,
        hw: &mut Hardware,
    ) -> Result<(), &'static str> {
        while let Some(mac) = self
            .tdls
            .as_ref()
            .and_then(|links| links.links.first().map(|link| link.mac))
        {
            self.remove_tdls_peer(hw, mac).await?;
        }
        Ok(())
    }
}
