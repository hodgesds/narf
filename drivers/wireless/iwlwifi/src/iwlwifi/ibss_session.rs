// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! IBSS (NL80211_IFTYPE_ADHOC) firmware owner on the MLD-API command set
//! the retained AP owner speaks (Sc/Bz MLD, API89 mvm MLD-API). Linux
//! mld/iface.c (`FW_MAC_TYPE_IBSS`, `iwl_mld_fill_mac_cmd_ibss`),
//! mld/link.c (`ibss_bssid_addr`), mld/ap.c (`iwl_mld_start_ap_ibss`),
//! mld/sta.c (`iwl_mld_add_bcast_sta` at the BSSID, `iwl_mld_add_mcast_sta`,
//! peer `iwl_mld_add_sta`), mld/tx.c (`iwl_mld_get_tx_queue_id` for ADHOC),
//! mld/notif.c / mvm/mac-ctxt.c (`ibss_manager` from BEACON_NOTIFICATION)
//! and mvm/mld-mac.c (`iwl_mvm_mld_mac_ctxt_cmd_ibss`). mac80211 ibss.c
//! behaviour (beacon/probe response, peers, merge, expiry) comes from
//! `narf_wireless::ibss`. Teardown is the device's ordinary bounded
//! transport stop, as for the retained AP and monitor owners.
use super::{
    ap_session::command,
    boot_context::{put16, put32},
    native_band::{Band, Channel},
    rates::Rates,
    runtime::{Hardware, Packet},
    station_api,
};
use alloc::{collections::VecDeque, vec::Vec};
use narf_wireless::ibss::{self, Bss, Frame, IbssParams};

/// `FW_MAC_TYPE_IBSS` (fw/api/mac.h).
pub(super) const FW_MAC_TYPE_IBSS: u32 = 4;
/// MAC_CFG_FILTER_ACCEPT_GRP | ACCEPT_BEACON | ACCEPT_PROBE_REQ.
pub(super) const FILTER: u32 = 4 | 8 | 0x20;
const MCAST: u8 = 0;
const BCAST: u8 = 1;
const FIRST_PEER: u8 = 2;
/// Firmware peer stations this owner allocates (the AP owner's bound);
/// mac80211's own table limit is `IEEE80211_IBSS_MAX_STA_ENTRIES`.
pub(super) const MAX_PEERS: usize = 8;
/// `BEACON_NOTIFICATION` (legacy group).
const BEACON_NOTIFICATION: u8 = 0x90;
/// LINK_CONFIG `ibss_bssid_addr` (fw/api/mac-cfg.h).
const LINK_IBSS_BSSID: usize = 168;

/// The command consumers this owner drives are exactly the AP owner's.
pub(super) fn supported(hw: &Hardware) -> bool {
    super::ap_session::supported(hw)
}

/// MAC_CONFIG_CMD for the IBSS MAC (`iwl_mld_mac_cmd_fill_common` + the
/// ADHOC filter). HE/EHT stay clear: this owner beacons legacy 20 MHz.
pub(super) fn mac(action: u32, own: [u8; 6]) -> [u8; 52] {
    let mut body = station_api::mac(action, own, None);
    put32(&mut body, 8, FW_MAC_TYPE_IBSS);
    put32(&mut body, 20, FILTER);
    body
}

/// LINK_CONFIG for the IBSS link: the IBSS BSSID, the BSS basic rates,
/// long slot on 2.4 GHz and short slot on 5 GHz
/// (`__ieee80211_sta_join_ibss`), long preamble (`ieee80211_reset_erp_info`)
/// and the non-QoS default EDCA of `ieee80211_set_wmm_default(.., false)`
/// (CWmin 15, CWmax 1023, AIFSN 2, no TXOP; `qos_flags` 0).
pub(super) fn link(
    action: u32,
    own: [u8; 6],
    active: bool,
    channel: Channel,
    bss: &Bss,
    rates: &Rates,
) -> [u8; 208] {
    let mut body = station_api::link_channel(action, own, active, channel, bss.beacon_interval, 1);
    if action != 3 {
        rates.apply(&mut body);
        put32(&mut body, 44, 0);
        put32(&mut body, 48, u32::from(channel.band != Band::Two));
        for ac in 0..5 {
            body[60 + 8 * ac + 4] = 2;
        }
    }
    body[LINK_IBSS_BSSID..LINK_IBSS_BSSID + 6].copy_from_slice(&bss.bssid);
    body
}

/// BEACON_TEMPLATE_CMD v10..=15 for an IBSS beacon
/// (`iwl_mld_fill_beacon_template_cmd`): byte count, the lowest basic rate
/// with IWL_MAC_BEACON_CCK, link 0; TIM/BTWT/CSA offsets stay 0 (only an
/// AP sets TIM, and this template carries no channel switch).
pub(super) fn beacon_command(
    version: u8,
    beacon: &[u8],
    rates: &Rates,
) -> Result<Vec<u8>, &'static str> {
    if !matches!(version, 10..=15) || beacon.len() > 2048 {
        return Err("unsupported IBSS beacon template");
    }
    let mut body = alloc::vec![0; 32 + beacon.len()];
    put16(&mut body, 0, beacon.len() as u16);
    let rate = rates.management_rate(1);
    let code = if rate & 0x100 != 0 {
        rate & 7
    } else {
        (rate & 3) | (1 << 5)
    };
    put16(&mut body, 2, code as u16);
    body[32..].copy_from_slice(beacon);
    Ok(body)
}

/// Internal station: STATION_TYPE_MCAST at 03:00:00:00:00:00 or
/// STATION_TYPE_BCAST_MGMT at the IBSS BSSID (`iwl_mld_add_bcast_sta`).
pub(super) fn internal(station: u8, kind: u32, bssid: [u8; 6]) -> [u8; 104] {
    let mut body = super::ap_wire::internal(station, kind);
    if kind == 1 {
        body[8..14].copy_from_slice(&bssid);
        body[16..22].copy_from_slice(&bssid);
    }
    body
}

/// STA_CONFIG for an IBSS peer (`iwl_mld_add_sta`): STATION_TYPE_PEER on
/// link 0, AID 0, no MFP; a WMM peer gets the 128-frame SP length and no
/// U-APSD ACs (mac80211 IBSS peers never negotiate U-APSD).
pub(super) fn peer(id: u8, mac: [u8; 6], wme: bool) -> [u8; 104] {
    let mut body = station_api::peer(mac);
    put32(&mut body, 0, u32::from(id));
    if wme {
        put32(&mut body, 64, 128);
    }
    body
}

/// Legacy bitrate (100 kbps) of a rate_n_flags v2/v3 CCK/OFDM rate.
fn legacy_rate(rate_n_flags: u32) -> Option<u16> {
    const CCK: [u16; 4] = [10, 20, 55, 110];
    const OFDM: [u16; 8] = [60, 90, 120, 180, 240, 360, 480, 540];
    match (rate_n_flags >> 8) & 7 {
        0 => Some(CCK[(rate_n_flags & 3) as usize]),
        1 => Some(OFDM[(rate_n_flags & 7) as usize]),
        _ => None,
    }
}

/// `rx_status->mactime` (mld/rx.c, mvm/rxmq.c): `tsf_on_air_rise` of the
/// v3 (DW14/15) or v1 (DW12/13) descriptor unless
/// `IWL_RX_MPDU_PHY_TSF_OVERLOAD`.
fn rx_tsf(payload: &[u8], v3: bool) -> Option<u64> {
    let phy_info = u16::from_le_bytes(payload.get(5..7)?.try_into().ok()?);
    if phy_info & (1 << 8) != 0 {
        return None;
    }
    let at = if v3 { 48 } else { 40 };
    Some(u64::from_le_bytes(
        payload.get(at..at + 8)?.try_into().ok()?,
    ))
}

pub(super) struct Peer {
    pub(super) mac: [u8; 6],
    pub(super) id: u8,
    /// BK/BE/VI/VO queues (`super::qos::TIDS`).
    pub(super) queues: [u16; 4],
    pub(super) wme: bool,
    pub(super) last_rx_ms: u64,
}

/// An `ieee80211_ibss_rx_no_sta` / `ieee80211_ibss_add_sta` request the
/// maintenance worker completes with firmware receipts.
struct Candidate {
    mac: [u8; 6],
    rates: Vec<u8>,
    wme: bool,
}

/// What the pump publishes after releasing State.
pub(super) enum Event {
    /// `cfg80211_ibss_joined`.
    Joined([u8; 6]),
    /// `cfg80211_new_sta` / `cfg80211_del_sta`.
    Station([u8; 6], bool),
}

pub(super) struct Session {
    pub(super) params: IbssParams,
    pub(super) bss: Bss,
    pub(super) channel: Channel,
    pub(super) rates: Rates,
    pub(super) presp: Vec<u8>,
    pub(super) own: [u8; 6],
    chains: u32,
    mcast: u16,
    bcast: u16,
    pub(super) peers: Vec<Peer>,
    candidates: VecDeque<Candidate>,
    /// Peers that deauthenticated us (`sta_info_destroy_addr`).
    leaving: Vec<[u8; 6]>,
    probes: VecDeque<Vec<u8>>,
    pub(super) events: VecDeque<Event>,
    /// A heard IBSS that `ieee80211_rx_bss_info` decided to merge into.
    pub(super) merge: Option<Frame>,
    /// `mvm->ibss_manager` / `mld->ibss_manager` (tx_last_beacon).
    pub(super) manager: bool,
    short_beacon_notif: bool,
    sequence: u16,
    epoch: u64,
    last_expiry_ms: u64,
    rates_version: Option<u8>,
    pub(super) program: super::mld_policy::Program,
}

impl Session {
    /// The `__ieee80211_sta_join_ibss` -> `drv_join_ibss` conversation on
    /// the MLD-API owners: the emission program (`cfg80211_reg_can_beacon`
    /// plus the firmware MCC), then [`Self::start_native`].
    #[allow(clippy::too_many_arguments)]
    pub async fn start(
        hw: &mut Hardware,
        params: IbssParams,
        bss: Bss,
        own: [u8; 6],
        chains: u32,
        policy: &super::mld_policy::Source,
        short_beacon_notif: bool,
        now_ms: u64,
    ) -> Result<Self, &'static str> {
        if !supported(hw) {
            return Err("native IBSS command consumer unsupported");
        }
        let number =
            ibss::channel_number(bss.frequency_mhz).ok_or("IBSS frequency has no channel")?;
        let program = emission(hw, number, policy).await?;
        Self::start_native(
            hw,
            params,
            bss,
            own,
            chains,
            program,
            None,
            short_beacon_notif,
            now_ms,
        )
        .await
    }

    /// MAC (IBSS) -> link -> PHY -> [API77 role power] -> link activation
    /// -> TX power -> beacon template -> multicast and broadcast stations
    /// with their queues, each with its firmware receipt, under an
    /// installed emission `program`. The API77 owner passes its
    /// role-qualified `power` plan (§3.11), applied before the link
    /// activates as `iwl_mvm_set_tx_power` does at chanctx assignment; the
    /// MLD-API owners pass none and send the program's TX power after it.
    /// A failure leaves the caller's transport stop to retire partial
    /// contexts.
    #[allow(clippy::too_many_arguments)]
    pub async fn start_native(
        hw: &mut Hardware,
        params: IbssParams,
        bss: Bss,
        own: [u8; 6],
        chains: u32,
        program: super::mld_policy::Program,
        power: Option<alloc::boxed::Box<super::mvm_boot::ApPowerPlan>>,
        short_beacon_notif: bool,
        now_ms: u64,
    ) -> Result<Self, &'static str> {
        if hw.ap_legacy_selected() != power.is_some() || !supported(hw) && power.is_none() {
            return Err("IBSS native adapter lacks its exact role power owner");
        }
        let number =
            ibss::channel_number(bss.frequency_mhz).ok_or("IBSS frequency has no channel")?;
        let channel = Channel::legacy(number)
            .filter(|c| c.frequency() == bss.frequency_mhz && c.band != Band::Six)
            .ok_or("IBSS channel is not a native legacy channel")?;
        if program.primary != number {
            return Err("IBSS emission program names another channel");
        }
        let presp =
            ibss::build_presp(own, &params.ssid, &bss, &params.ie).ok_or("IBSS presp invalid")?;
        let mut ies = alloc::vec![1u8, 0];
        for (id, body) in super::ap_wire::elements_iter(&presp[36..])? {
            if matches!(id, 1 | 50) {
                ies.extend_from_slice(body);
            }
        }
        ies[1] = (ies.len() - 2) as u8;
        let rates = Rates::parse(&ies, number)?;
        hw.source_fence()?.invoke(|| Ok(()))?;
        let epoch = hw.close_receive_epoch()?;
        hw.prepare_receive_queues().await?;
        // Replace the ordinary inactive default, never relabel a station.
        command(hw, 3, 9, &station_api::link(3, own, false, number, 0, 1)).await?;
        command(hw, 3, 8, &station_api::mac(3, own, None)).await?;
        command(hw, 3, 8, &mac(1, own)).await?;
        command(hw, 3, 9, &link(1, own, false, channel, &bss, &rates)).await?;
        hw.ap_phy(&station_api::phy_channel(1, channel)).await?;
        let qualified = power.is_some();
        if let Some(power) = power {
            // The acknowledged power owner's cap and ceiling live in the
            // fence the program retains (as for the API77 monitor program).
            let _ = power.apply(hw).await?;
        }
        program.emission_ready()?;
        command(hw, 3, 9, &link(2, own, true, channel, &bss, &rates)).await?;
        if !qualified {
            hw.ensure_platform_power().await?;
            let power = station_api::tx_power(
                hw.command_version(1, 0x9f)
                    .ok_or("IBSS native TX power ABI absent")?,
                program.power(),
            )?;
            command(hw, 1, 0x9f, &power).await?;
        }
        let template = beacon_command(
            hw.command_version(1, 0x91)
                .ok_or("IBSS beacon template ABI absent")?,
            &ibss::beacon_from_presp(&presp),
            &rates,
        )?;
        command(hw, 1, 0x91, &template).await?;
        hw.ibss_peer(&internal(MCAST, 2, bss.bssid)).await?;
        let mcast = hw.allocate_tx(MCAST, 0).await?;
        hw.ibss_peer(&internal(BCAST, 1, bss.bssid)).await?;
        let bcast = hw.allocate_tx(BCAST, 15).await?;
        // Open the receive generation only after the all-owned prefix.
        let _ = hw.synchronize_receive_epoch().await?;
        hw.commit_receive_epoch(epoch)?;
        hw.source_fence()?.invoke(|| Ok(()))?;
        // The API77 TX_CMD v9 tables carry mvm's `fw_rates_ver`.
        let rates_version = if hw.ap_legacy_selected() {
            super::sc_he::mvm_rates_version(hw)
        } else {
            super::sc_he::rates_version(hw)
        };
        let mut events = VecDeque::new();
        events.push_back(Event::Joined(bss.bssid));
        Ok(Self {
            params,
            bss,
            channel,
            rates,
            presp,
            own,
            chains,
            mcast,
            bcast,
            peers: Vec::new(),
            candidates: VecDeque::new(),
            leaving: Vec::new(),
            probes: VecDeque::new(),
            events,
            merge: None,
            manager: false,
            short_beacon_notif,
            sequence: 0,
            epoch,
            last_expiry_ms: now_ms,
            rates_version,
            program,
        })
    }

    fn peer_index(&self, mac: [u8; 6]) -> Option<usize> {
        self.peers.iter().position(|p| p.mac == mac)
    }

    /// `ieee80211_ibss_rx_no_sta` / `ieee80211_update_sta_info`: queue a
    /// station for the worker, bounded by the firmware peer table.
    fn want_peer(&mut self, mac: [u8; 6], advertised: &[u8], wme: bool) {
        if self.peer_index(mac).is_some()
            || self.candidates.iter().any(|c| c.mac == mac)
            || self.peers.len() + self.candidates.len() >= MAX_PEERS
            || mac[0] & 1 != 0
            || mac == self.own
            || mac == self.bss.bssid
        {
            return;
        }
        self.candidates.push_back(Candidate {
            mac,
            rates: ibss::peer_rates(self.bss.frequency_mhz, advertised),
            wme,
        });
    }

    /// Queue a station heard outside the receive path (the merge target).
    pub fn admit(&mut self, mac: [u8; 6], advertised: &[u8], wme: bool) {
        self.want_peer(mac, advertised, wme);
    }

    /// One copied firmware packet. Returns an Ethernet frame for the stack
    /// when it carries DATA for this IBSS (`ieee80211_accept_frame`).
    pub fn receive(&mut self, packet: &Packet, hw: &Hardware, now_ms: u64) -> Option<Vec<u8>> {
        if packet.header.group_id == 0 && packet.header.cmd == BEACON_NOTIFICATION {
            // BEACON_NTFY_API_S_VER_6 (status, tsf, ibss_mgr_status, gp2)
            // or VER_5 behind the 44-octet iwl_tx_resp.
            let offset = if self.short_beacon_notif { 12 } else { 52 };
            if let Some(word) = packet.payload.get(offset..offset + 4) {
                self.manager = u32::from_le_bytes(word.try_into().unwrap()) != 0;
            }
            return None;
        }
        if packet.header.group_id != 0
            || packet.header.cmd != 0xc1
            || packet.receive_epoch != Some(self.epoch)
            || packet.receive_queue >= hw.receive_queue_count()
        {
            return None;
        }
        let mpdu = hw.ap_mpdu(&packet.payload)?;
        if super::native_band::Channel::received(
            mpdu.channel,
            mpdu.raw_band,
            hw.band_in_rx_supported(),
        ) != Some(self.channel)
            || hw.uses_mld_station_protocol() && mpdu.raw_fw_link != 0
        {
            return None;
        }
        let f = mpdu.frame;
        if f.len() < 24 || f[0] & 3 != 0 || f[1] & 3 != 0 || f[1] & 0x40 != 0 {
            return None;
        }
        let source: [u8; 6] = f[10..16].try_into().unwrap();
        let bssid: [u8; 6] = f[16..22].try_into().unwrap();
        if source == self.own || source == self.bss.bssid || source[0] & 1 != 0 || source == [0; 6]
        {
            return None;
        }
        if let Some(index) = self.peer_index(source) {
            if mpdu.status & 4 == 0 || (mpdu.status >> 24) & 31 == u32::from(self.peers[index].id) {
                self.peers[index].last_rx_ms = now_ms;
            }
        }
        if f[0] & 0x0c == 0 {
            let rx_tsf = rx_tsf(&packet.payload, !hw.ap_legacy_selected())
                .zip(
                    legacy_rate(mpdu.rate_n_flags)
                        .filter(|_| matches!(self.rates_version, Some(2 | 3))),
                )
                .and_then(|(tsf, rate)| {
                    ibss::rx_timestamp(tsf, self.bss.frequency_mhz, false, rate, 24)
                });
            self.management(f, source, rx_tsf, now_ms);
            return None;
        }
        if f[0] & 0x0c != 8
            || bssid != self.bss.bssid && bssid != [0xff; 6]
            || f[4] & 1 == 0 && f[4..10] != self.own
            || mpdu.amsdu
        {
            return None;
        }
        // ieee80211_accept_frame: a frame from an unknown IBSS member is
        // still accepted, and the station is added (rx_no_sta).
        if self.peer_index(source).is_none() {
            let rate = legacy_rate(mpdu.rate_n_flags)
                .map(|r| alloc::vec![r.div_ceil(5) as u8])
                .unwrap_or_default();
            self.want_peer(source, &rate, false);
        }
        let header = if f[0] & 0x80 != 0 {
            if f.len() < 26 || f[24] & 0x80 != 0 {
                return None;
            }
            26
        } else {
            24
        };
        if f[0] & 0x70 != 0 {
            return None; // Null/QoS-Null carry no MSDU.
        }
        let body = mpdu
            .body(header, 0)
            .filter(|b| b.len() >= 8 && b.len() <= 1508 && b[..6] == [0xaa, 0xaa, 3, 0, 0, 0])?;
        if u16::from_be_bytes([body[6], body[7]]) < 0x600 {
            return None;
        }
        let mut ethernet = Vec::with_capacity(body.len() + 6);
        ethernet.extend_from_slice(&f[4..10]);
        ethernet.extend_from_slice(&source);
        ethernet.extend_from_slice(&body[6..]);
        Some(ethernet)
    }

    /// `ieee80211_ibss_rx_queued_mgmt`.
    fn management(&mut self, f: &[u8], source: [u8; 6], rx_tsf: Option<u64>, now: u64) {
        match f[0] {
            0x40 => {
                if let Some(reply) = ibss::probe_reply(
                    &self.presp,
                    self.bss.bssid,
                    &self.params.ssid,
                    f,
                    self.manager,
                ) {
                    if self.probes.len() < 8 {
                        self.probes.push_back(reply);
                    }
                }
            }
            0x50 | 0x80 => {
                let Some(heard) = Frame::parse(f) else {
                    return;
                };
                // ieee80211_update_sta_info for our BSSID.
                if heard.bssid == self.bss.bssid && heard.capability & ibss::CAPABILITY_IBSS != 0 {
                    if let Some(index) = self.peer_index(source) {
                        self.peers[index].last_rx_ms = now;
                    } else if !heard.rates.is_empty() {
                        self.want_peer(source, &heard.rates, heard.wmm);
                    }
                    return;
                }
                if let Some(rx_tsf) = rx_tsf {
                    if self.merge.is_none()
                        && ibss::merge_wanted(
                            &self.params,
                            &self.bss,
                            &heard,
                            self.bss.frequency_mhz,
                            rx_tsf,
                        )
                    {
                        self.merge = Some(heard);
                    }
                }
            }
            // ieee80211_rx_mgmt_auth_ibss: answer Open System seq 1.
            0xb0 if f.len() >= 30
                && f[16..22] == self.bss.bssid
                && f[4..10] == self.own
                && f[24..28] == [0, 0, 1, 0] =>
            {
                if self.probes.len() < 8 {
                    let mut auth = alloc::vec![0xb0, 0, 0, 0];
                    auth.extend_from_slice(&source);
                    auth.extend_from_slice(&self.own);
                    auth.extend_from_slice(&self.bss.bssid);
                    auth.extend_from_slice(&[0, 0, 0, 0, 2, 0, 0, 0]);
                    self.probes.push_back(auth);
                }
            }
            // ieee80211_rx_mgmt_deauth_ibss: sta_info_destroy_addr.
            0xc0 if f[16..22] == self.bss.bssid
                && f[4..10] == self.own
                && self.peer_index(source).is_some()
                && !self.leaving.contains(&source) =>
            {
                self.leaving.push(source);
            }
            _ => {}
        }
    }

    /// Whether the maintenance worker has native work: a station to add,
    /// an inactive peer to expire, or a merge.
    pub fn maintenance_pending(&self, now_ms: u64) -> bool {
        !self.candidates.is_empty()
            || !self.leaving.is_empty()
            || self.merge.is_some()
            || now_ms.saturating_sub(self.last_expiry_ms) >= 1000
                && self.peers.iter().any(|p| expired(p, now_ms))
    }

    /// Add queued stations and expire inactive ones
    /// (`ieee80211_ibss_finish_sta`, `ieee80211_ibss_sta_expire`).
    pub async fn maintain(&mut self, hw: &mut Hardware, now_ms: u64) -> Result<(), &'static str> {
        while let Some(candidate) = self.candidates.pop_front() {
            if self.peer_index(candidate.mac).is_some() {
                continue;
            }
            self.add_peer(hw, candidate, now_ms).await?;
        }
        while let Some(mac) = self.leaving.pop() {
            if let Some(index) = self.peer_index(mac) {
                self.remove_peer(hw, index).await?;
            }
        }
        if now_ms.saturating_sub(self.last_expiry_ms) >= 1000 {
            self.last_expiry_ms = now_ms;
            while let Some(index) = self.peers.iter().position(|p| expired(p, now_ms)) {
                let mac = self.peers[index].mac;
                self.deauthenticate(hw, mac)?;
                self.remove_peer(hw, index).await?;
            }
        }
        Ok(())
    }

    async fn add_peer(
        &mut self,
        hw: &mut Hardware,
        candidate: Candidate,
        now_ms: u64,
    ) -> Result<(), &'static str> {
        let id = (FIRST_PEER..FIRST_PEER + MAX_PEERS as u8)
            .find(|id| !self.peers.iter().any(|p| p.id == *id))
            .ok_or("IBSS station table full")?;
        let mut ies = alloc::vec![1u8, candidate.rates.len() as u8];
        ies.extend_from_slice(&candidate.rates);
        let mut rates = Rates::parse(&ies, self.channel.number)?;
        rates.supported &= self.rates.supported;
        rates.basic = self.rates.basic & rates.supported;
        if rates.basic == 0 {
            rates.basic = rates.supported & rates.supported.wrapping_neg();
        }
        let mut tlc = rates.tlc(6, self.chains)?;
        put32(&mut tlc, 0, 1u32 << id);
        hw.ibss_peer(&peer(id, candidate.mac, candidate.wme))
            .await?;
        let mut queues = [0; 4];
        for (i, &tid) in super::qos::TIDS.iter().enumerate() {
            queues[i] = hw.allocate_tx(id, tid).await?;
        }
        hw.ap_tlc(&tlc, id).await?;
        self.peers.push(Peer {
            mac: candidate.mac,
            id,
            queues,
            wme: candidate.wme,
            last_rx_ms: now_ms,
        });
        self.events.push_back(Event::Station(candidate.mac, true));
        Ok(())
    }

    async fn remove_peer(&mut self, hw: &mut Hardware, index: usize) -> Result<(), &'static str> {
        let peer = &self.peers[index];
        hw.ap_flush_station(peer.id).await?;
        for (i, &queue) in peer.queues.iter().enumerate() {
            hw.remove_tx(queue, peer.id, super::qos::TIDS[i]).await?;
        }
        hw.ap_remove_peer(peer.id).await?;
        let mac = peer.mac;
        self.peers.remove(index);
        self.events.push_back(Event::Station(mac, false));
        Ok(())
    }

    /// `ieee80211_send_deauth_disassoc(.., WLAN_REASON_DEAUTH_LEAVING)`
    /// before an inactive station is destroyed.
    fn deauthenticate(&mut self, hw: &mut Hardware, peer: [u8; 6]) -> Result<(), &'static str> {
        let mut frame = alloc::vec![0xc0, 0, 0, 0];
        frame.extend_from_slice(&peer);
        frame.extend_from_slice(&self.own);
        frame.extend_from_slice(&self.bss.bssid);
        frame.extend_from_slice(&[0, 0, 3, 0]);
        self.send_management(hw, &mut frame).map(|_| ())
    }

    fn send_management(
        &mut self,
        hw: &mut Hardware,
        frame: &mut [u8],
    ) -> Result<bool, &'static str> {
        if !hw.transmit_space(self.bcast)? {
            return Ok(false);
        }
        put16(frame, 22, (self.sequence & 4095) << 4);
        let rate = self
            .rates
            .management_rate(self.chains & self.chains.wrapping_neg());
        hw.enqueue_transmit_ap(self.bcast, frame, 24, Some(rate), false, 0)?;
        self.sequence = self.sequence.wrapping_add(1);
        Ok(true)
    }

    /// Probe responses and authentication replies built during receive.
    pub fn drain_management(&mut self, hw: &mut Hardware) -> Result<bool, &'static str> {
        let mut progress = false;
        while let Some(mut frame) = self.probes.pop_front() {
            if !self.send_management(hw, &mut frame)? {
                self.probes.push_front(frame);
                break;
            }
            progress = true;
        }
        Ok(progress)
    }

    /// One Ethernet frame from the netdev (`ieee80211_subif_start_xmit` for
    /// ADHOC): DA/SA/BSSID addressing with no DS bits, QoS data on the
    /// peer's AC queue for a WMM peer, group frames on the multicast queue
    /// and frames for unknown members on the broadcast-management queue
    /// (`iwl_mld_get_tx_queue_id`). Returns false while the queue is full.
    pub fn try_enqueue(
        &mut self,
        hw: &mut Hardware,
        ethernet: &[u8],
        category: usize,
        assist: u32,
    ) -> Result<bool, &'static str> {
        if !(14..=1514).contains(&ethernet.len())
            || ethernet[6] & 1 != 0
            || ethernet[6..12] == [0; 6]
            || u16::from_be_bytes([ethernet[12], ethernet[13]]) < 0x600
        {
            return Ok(true); // Discard an unpublishable ordinary-ring frame.
        }
        let destination: [u8; 6] = ethernet[..6].try_into().unwrap();
        let peer = self.peer_index(destination).map(|i| &self.peers[i]);
        let (queue, tid, rate) = if destination[0] & 1 != 0 {
            let rate = self
                .rates
                .management_rate(self.chains & self.chains.wrapping_neg());
            (self.mcast, None, Some(rate))
        } else if let Some(peer) = peer {
            let ac = if peer.wme { category.min(3) } else { 1 };
            (
                peer.queues[ac],
                peer.wme.then_some(super::qos::TIDS[ac]),
                None,
            )
        } else {
            let rate = self
                .rates
                .management_rate(self.chains & self.chains.wrapping_neg());
            (self.bcast, None, Some(rate))
        };
        if !hw.transmit_space(queue)? {
            return Ok(false);
        }
        let mut frame = alloc::vec![0u8; 24];
        frame[0] = 8;
        frame[4..10].copy_from_slice(&destination);
        frame[10..16].copy_from_slice(&self.own);
        frame[16..22].copy_from_slice(&self.bss.bssid);
        put16(&mut frame, 22, (self.sequence & 4095) << 4);
        let header = if let Some(tid) = tid {
            frame[0] = 0x88;
            frame.extend_from_slice(&[tid, 0]);
            26
        } else {
            24
        };
        frame.extend_from_slice(&[0xaa, 0xaa, 3, 0, 0, 0]);
        frame.extend_from_slice(&ethernet[12..]);
        hw.enqueue_transmit_ap(queue, &frame, header, rate, false, assist)?;
        self.sequence = self.sequence.wrapping_add(1);
        Ok(true)
    }
}

/// A scan-cache record as the IBSS selection rules read it.
pub(super) fn cached_frame(beacon: &super::connection::Beacon) -> Frame {
    let mut rates = Vec::new();
    let mut wmm = false;
    let mut ds_channel = None;
    let mut ies = beacon.information_elements.as_slice();
    while ies.len() >= 2 && ies.len() >= 2 + usize::from(ies[1]) {
        let body = &ies[2..2 + usize::from(ies[1])];
        match ies[0] {
            1 | 50 => rates.extend_from_slice(body),
            3 if body.len() == 1 => ds_channel = Some(body[0]),
            221 if body.len() >= 5 && body[..4] == [0, 0x50, 0xf2, 2] && body[4] <= 1 => wmm = true,
            _ => {}
        }
        ies = &ies[2 + usize::from(ies[1])..];
    }
    Frame {
        source: beacon.bssid,
        bssid: beacon.bssid,
        timestamp: 0,
        beacon_interval: beacon.interval,
        capability: beacon.capabilities,
        ssid: beacon.ssid.clone(),
        rates,
        wmm,
        ds_channel,
    }
}

fn expired(peer: &Peer, now_ms: u64) -> bool {
    now_ms.saturating_sub(peer.last_rx_ms) > ibss::INACTIVITY_LIMIT_MS
}

/// The IBSS emission program: `cfg80211_reg_can_beacon` for the 20 MHz
/// channel against the signed host policy, then the firmware MCC
/// ACTIVE/non-radar permission, as the AP owner requires before beaconing.
async fn emission(
    hw: &mut Hardware,
    channel: u8,
    policy: &super::mld_policy::Source,
) -> Result<super::mld_policy::Program, &'static str> {
    let domain = policy.snapshot()?;
    if super::connection::host_channel_power(&domain, channel, true).is_none() {
        return Err("IBSS signed host policy forbids beaconing");
    }
    hw.clear_rf_policy();
    hw.install_rf_policy(super::mld_policy::Authority::Transaction(
        policy.transaction(&domain)?,
    ))?;
    let mcc =
        crate::future_heap::build(|| super::connection::regulatory_channels_in_domain(hw, &domain))
            .await?;
    let power = super::connection::channel_power(&domain, channel, &mcc.channels, true)
        .ok_or("IBSS native MCC/host ACTIVE/non-radar permission absent")?;
    let program = super::mld_policy::Program::new(
        &domain,
        mcc,
        channel,
        0,
        channel,
        power,
        None,
        hw.rf_policy_validity()?,
    )?
    .with_ap()?;
    hw.install_rf_policy(super::mld_policy::Authority::Station(
        policy.bind(program.clone())?,
    ))?;
    Ok(program)
}

#[cfg(feature = "kernel-test")]
#[path = "ibss_session_tests.rs"]
mod tests;
