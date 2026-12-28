// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! TDLS peers of the API77 (AX200/AX201) station owner (B3). mac80211's
//! rules and frames come from `narf_wireless::tdls` through the shared
//! `tdls::Control` the netdev answers nl80211 with; this file applies the
//! ordered actions the way mvm does for a `sta->tdls` station:
//! mvm/mac80211.c `iwl_mvm_mac_sta_state_common` (NOTEXIST -> NONE refuses
//! past `IWL_TDLS_STA_COUNT`, then `iwl_mvm_recalc_tdls_state`), mvm/sta.c
//! `iwl_mvm_add_sta` (`IWL_STA_TDLS_LINK`), `iwl_mvm_sta_send_to_fw`
//! (assoc_id once authorized, UAPSD/SP for a WMM peer),
//! `iwl_mvm_tvqm_enable_txq`, `iwl_mvm_send_sta_key` (the TPK as ADD_STA_KEY
//! for the peer's station id), `iwl_mvm_rm_sta` (flush, queues, REMOVE_STA),
//! mvm/tdls.c `iwl_mvm_tdls_config` (TDLS_CONFIG_CMD when
//! `IWL_UCODE_TLV_CAPA_TDLS_CHANNEL_SWITCH`) and
//! `iwl_mvm_mac_mgd_protect_tdls_discover`, and mvm/power.c (no PM while a
//! TDLS station exists). The firmware peers live in the data owner and go
//! with the association. Every native command runs under the station's
//! applied link power, like the rest of the data path.
use super::super::{
    boot_context::{put16, put32},
    scan_api, security,
    tdls::{self, Action, Links},
};
use super::{Owner, Phase};
use alloc::{boxed::Box, vec::Vec};
use core::{
    future::{poll_fn, Future},
    pin::pin,
    task::Poll,
};
use narf_wireless::reg::RegulatoryDomain;
use zeroize::Zeroizing;

const ADD_STA: u8 = 0x18;
const REMOVE_STA: u8 = 0x19;
const ADD_STA_KEY: u8 = 0x17;
/// `TDLS_CONFIG_CMD` (fw/api/commands.h).
const TDLS_CONFIG: u8 = 0xa7;
/// `IWL_STA_TDLS_LINK` (fw/api/sta.h `enum iwl_sta_type`).
pub(super) const STA_TDLS_LINK: u8 = 3;
/// `IWL_MVM_TDLS_FW_TID` (mvm/mvm.h).
const FW_TID: u8 = 4;
/// ADD_STA_KEY `key_offset` of a TPK: mvm allocates TPKs from the same
/// 16-entry `fw_key_table` as the station's own keys (offsets 0..=3 here).
const KEY_OFFSET: u8 = 8;
/// `IWL_UCODE_TLV_CAPA_TDLS_SUPPORT`, `_TDLS_CHANNEL_SWITCH` and
/// `_SESSION_PROT_CMD` (fw/file.h).
const CAPA_TDLS: usize = 6;
const CAPA_TDLS_CHANNEL_SWITCH: usize = 13;
const CAPA_SESSION_PROT_CMD: usize = 54;
/// `SESSION_PROTECTION_NOTIF` (MAC_CONF_GROUP).
const SESSION_PROTECTION_NOTIF: (u8, u8) = (3, 0xfb);
/// `TIME_EVENT_CMD` (LONG_GROUP) and `TIME_EVENT_NOTIFICATION`
/// (LEGACY_GROUP), fw/api/time-event.h.
const TIME_EVENT_CMD: u8 = 0x29;
const TIME_EVENT_NOTIFICATION: (u8, u8) = (0, 0x2a);
/// `iwl_mvm_protect_session`'s `max_delay` (TU) for TDLS discovery.
const TIME_EVENT_MAX_DELAY_TU: u32 = 100;

/// The association's firmware TDLS peers (boxed in the data owner).
pub(in crate::iwlwifi) struct Peers {
    links: Links,
    /// `IWL_UCODE_TLV_CAPA_TDLS_CHANNEL_SWITCH`: TDLS_CONFIG_CMD follows
    /// each peer add/remove (`iwl_mvm_recalc_tdls_state`).
    config: bool,
    /// `IWL_UCODE_TLV_CAPA_SESSION_PROT_CMD`.
    session_protection: bool,
    /// A discovery protection was requested: its notifications are ours.
    protecting: bool,
    /// The firmware-assigned discovery time event, when session protection
    /// is unavailable. Other MACs' time-event notifications are not ours.
    time_event: Option<u32>,
}

/// `struct iwl_time_event_cmd` (VER_2) of `iwl_mvm_protect_session` on
/// MAC 0 color 0: FW_CTXT_ACTION_ADD, TE_BSS_STA_AGGRESSIVE_ASSOC, apply
/// now, `max_delay` 100 TU, interval 1, `duration` TU, one repeat, no
/// fragments, policy START/END notifications | START_IMMEDIATELY.
pub(super) fn time_event(duration_tu: u32) -> [u8; 36] {
    let mut body = [0u8; 36];
    let mut put = |at: usize, value: u32| body[at..at + 4].copy_from_slice(&value.to_le_bytes());
    put(4, 1);
    put(16, TIME_EVENT_MAX_DELAY_TU);
    put(24, 1);
    put(28, duration_tu);
    body[32] = 1;
    body[34..36].copy_from_slice(&0x0803u16.to_le_bytes());
    body
}

/// An accepted ADD response for MAC 0 and TE_BSS_STA_AGGRESSIVE_ASSOC.
fn time_event_uid(body: &[u8]) -> Option<u32> {
    if body.len() != 16
        || u32::from_le_bytes(body[..4].try_into().ok()?) & 1 == 0
        || body[4..8] != [0; 4]
        || body[12..16] != [0; 4]
    {
        return None;
    }
    Some(u32::from_le_bytes(body[8..12].try_into().ok()?))
}

/// Exact notification size, assigned UID and MAC/color ownership.
fn time_event_notification(body: &[u8], uid: u32) -> bool {
    body.len() == 24 && body[8..12] == uid.to_le_bytes() && body[12..16] == [0; 4]
}

/// ADD_STA v12 (`struct iwl_mvm_add_sta_cmd`) for a TDLS peer: MAC 0
/// color 0, all aggregation TIDs disabled, legacy SISO 20 MHz
/// (`STA_FLG_FAT_EN_MSK | STA_FLG_MIMO_EN_MSK | STA_FLG_RTS_MIMO_PROT` in
/// the mask, no flags), `IWL_STA_TDLS_LINK`, `assoc_id` once authorized
/// and, for a WMM peer, `STA_MODIFY_UAPSD_ACS` with SP 128 and no ACs.
pub(super) fn station(id: u8, mac: [u8; 6], wme: bool, aid: Option<u16>) -> [u8; 48] {
    let mut body = [0; 48];
    body[0] = u8::from(aid.is_some());
    put16(&mut body, 2, u16::MAX);
    body[8..14].copy_from_slice(&mac);
    body[16] = id;
    put32(&mut body, 24, (3 << 26) | (3 << 28) | (1 << 17));
    body[35] = STA_TDLS_LINK;
    put16(&mut body, 36, aid.unwrap_or(0));
    if wme {
        body[17] = 1 << 2;
        body[46] = 128;
    }
    body
}

/// The TPK as ADD_STA_KEY v2/v3 (`iwl_mvm_send_sta_key`): station `id`,
/// key index 0, `STA_KEY_FLG_WEP_KEY_MAP` with the cipher, the key, the RX
/// PN (six most-significant-first octets; v2 leaves a hole at 2/3) and TX
/// PN 0. The removal (`__iwl_mvm_remove_sta_key`) is `STA_KEY_NOT_VALID`
/// with NO_ENC.
pub(super) fn tpk_command(
    id: u8,
    key: &security::Key,
    rx_pn: u64,
    api: u8,
    remove: bool,
) -> Result<Zeroizing<[u8; 76]>, &'static str> {
    use narf_wireless::rsn::*;
    let cipher = match key.cipher() {
        CIPHER_CCMP_128 => 2,
        CIPHER_GCMP_128 => 5,
        CIPHER_GCMP_256 => 5 | 1 << 12,
        _ => return Err("MVM TDLS TPK cipher not installed by ADD_STA_KEY"),
    };
    if !matches!(api, 2 | 3) {
        return Err("MVM TDLS ADD_STA_KEY API unsupported");
    }
    let mut bytes = Zeroizing::new([0; 76]);
    bytes[0] = id;
    bytes[1] = KEY_OFFSET + (id - tdls::FIRST_STATION);
    put16(&mut bytes[..], 2, 8 | if remove { 1 << 11 } else { cipher });
    if !remove {
        bytes[4..36].copy_from_slice(key.field());
        let pn = rx_pn.to_be_bytes();
        bytes[36..38].copy_from_slice(&pn[2..4]);
        let tail = if api == 2 { 40 } else { 38 };
        bytes[tail..tail + 4].copy_from_slice(&pn[4..]);
    }
    Ok(bytes)
}

/// TDLS_CONFIG_CMD (`struct iwl_tdls_config_cmd`, VER_1, 100 octets):
/// MAC 0, the peer count, `IWL_MVM_TDLS_FW_TID` toward the AP and each
/// peer (SSN 0), `is_initiator`, and an empty PTI template.
pub(super) fn config_command(peers: &[(u8, bool)]) -> [u8; 100] {
    let mut body = [0; 100];
    body[4] = peers.len().min(tdls::MAX_PEERS) as u8;
    body[5] = FW_TID;
    for (i, &(id, initiator)) in peers.iter().take(tdls::MAX_PEERS).enumerate() {
        let at = 8 + 8 * i;
        body[at] = id;
        body[at + 1] = FW_TID;
        put32(&mut body, at + 4, u32::from(initiator));
    }
    body
}

/// A legacy bitrate list (500 kbps) as the TLC `non_ht_rates` bitmap
/// (CCK 1/2/5.5/11 in bits 0..=3, OFDM 6..54 in bits 4..=11) the band
/// admits (`rs_fw_set_supp_rates`).
pub(super) fn rate_bitmap(rates: &[u8], channel: u8) -> u16 {
    const LEGACY: [u8; 12] = [2, 4, 11, 22, 12, 18, 24, 36, 48, 72, 96, 108];
    let allowed = if channel == 14 {
        0xf
    } else if channel <= 13 {
        0xfff
    } else {
        0xff0
    };
    rates
        .iter()
        .filter_map(|rate| LEGACY.iter().position(|r| *r == rate & 0x7f))
        .fold(0u16, |bits, index| bits | 1 << index)
        & allowed
}

fn status(reply: &[u8]) -> Result<(), &'static str> {
    // iwl_mvm_send_cmd_pdu_status: ADD_STA_SUCCESS in the low byte.
    if reply.len() != 4 || u32::from_le_bytes(reply.try_into().unwrap()) & 0xff != 1 {
        return Err("MVM TDLS station/key status rejected");
    }
    Ok(())
}

fn to_mhz(channel: u32) -> u32 {
    match channel {
        14 => 2484,
        1..=13 => 2407 + 5 * channel,
        _ => 5000 + 5 * channel,
    }
}

impl Owner {
    /// mvm sets `WIPHY_FLAG_SUPPORTS_TDLS` with `IWL_UCODE_TLV_CAPA_TDLS_SUPPORT`;
    /// this owner also needs the exact station, queue, flush, TLC and key
    /// commands it sends for a peer.
    pub(in crate::iwlwifi) fn station_tdls_capable(&self) -> bool {
        let key = match self.hardware.version(1, ADD_STA_KEY).map(|v| v.0) {
            None | Some(99) => 2,
            Some(version) => version,
        };
        super::super::parse_ucode(&self.firmware).is_ok_and(|p| p.api.has_capability(CAPA_TDLS))
            && self.hardware.version(1, ADD_STA) == Some((12, 2))
            && self.hardware.version(1, REMOVE_STA) == Some((2, 0))
            && self.hardware.version(5, 0x17) == Some((3, 2))
            && self.hardware.command_version(1, 0x1e) == Some(2)
            && matches!(self.hardware.version(5, 0xf).map(|v| v.0), Some(3 | 4))
            && matches!(key, 2 | 3)
            && matches!(
                self.hardware.version(1, TDLS_CONFIG).map(|v| v.0),
                None | Some(1 | 99)
            )
    }

    fn tdls_peers(&self) -> Option<&Peers> {
        self.power
            .prepared
            .as_ref()?
            .mlme
            .data
            .as_ref()?
            .tdls
            .as_deref()
    }

    fn tdls_peers_mut(&mut self) -> Option<&mut Peers> {
        self.power
            .prepared
            .as_mut()?
            .mlme
            .data
            .as_mut()?
            .tdls
            .as_deref_mut()
    }

    /// Discovery precedes NEW_STATION, so protection must not depend on
    /// already having installed a TDLS peer.
    fn ensure_tdls_peers(&mut self) -> Result<(), &'static str> {
        if self.tdls_peers().is_none() {
            let parsed = super::super::parse_ucode(&self.firmware)
                .map_err(|_| "invalid retained MVM firmware")?;
            let peers = Box::new(Peers {
                links: Links::new(),
                config: parsed.api.has_capability(CAPA_TDLS_CHANNEL_SWITCH),
                session_protection: parsed.api.has_capability(CAPA_SESSION_PROT_CMD),
                protecting: false,
                time_event: None,
            });
            self.power
                .prepared
                .as_mut()
                .and_then(|p| p.mlme.data.as_mut())
                .ok_or("MVM TDLS data owner absent")?
                .tdls = Some(peers);
        }
        Ok(())
    }

    /// The BSSID while TDLS can run: the data owner's open port on a
    /// non-P2P association (mvm refuses a TDLS station on a P2P vif).
    pub(in crate::iwlwifi) fn station_tdls_bssid(&self) -> Option<[u8; 6]> {
        if self.hardware.p2p_client_native().is_some() || self.hardware.is_failed() {
            return None;
        }
        let data = self.power.prepared.as_ref()?.mlme.data.as_ref()?;
        data.port_open.then_some(data.status.bssid)
    }

    /// The station link facts the TDLS frame builder reads.
    pub(in crate::iwlwifi) fn station_tdls_local(&self) -> Option<narf_wireless::tdls::Local> {
        let bssid = self.station_tdls_bssid()?;
        let own = self.mac?;
        let data = self.power.prepared.as_ref()?.mlme.data.as_ref()?;
        let channel = u32::from(data.status.channel);
        let frequency_mhz = to_mhz(channel);
        let phy = self.power.phy.negotiated.as_ref();
        let primary = u32::from(self.power.phy.primary);
        let (width, center) = match phy {
            Some(p) if p.width160 => (5, self.power.phy.vht160_center.map(u32::from).map(to_mhz)),
            Some(p) if p.width80 => (3, self.power.phy.vht_center.map(u32::from).map(to_mhz)),
            Some(p) if p.width40 => (
                2,
                self.power
                    .phy
                    .secondary
                    .map(|s| to_mhz((primary + u32::from(s)) / 2)),
            ),
            Some(p) if p.ht => (1, Some(frequency_mhz)),
            _ => (0, Some(frequency_mhz)),
        };
        let center = center.unwrap_or(frequency_mhz);
        let edca = match phy {
            Some(p) => p.wmm.ac.map(|ac| narf_wireless::tdls::Edca {
                aifsn: ac.aifsn,
                acm: ac.admission_control,
                cw_min: ac.cw_min(),
                cw_max: ac.cw_max(),
                txop: ac.txop,
            }),
            None => tdls::edca(None),
        };
        Some(narf_wireless::tdls::Local {
            own,
            bssid,
            frequency_mhz,
            rates: tdls::band_rates(frequency_mhz),
            channels: tdls::active_channels(frequency_mhz),
            oper_class: narf_wireless::tdls::operating_class(width, center, frequency_mhz),
            wmm: true,
            edca,
        })
    }

    /// A TDLS station exists (mvm `iwl_mvm_tdls_sta_count`).
    pub(in crate::iwlwifi) fn station_tdls_present(&self) -> bool {
        self.tdls_peers()
            .is_some_and(|peers| !peers.links.links.is_empty())
    }

    /// `ieee80211_lookup_ra_sta` found a TDLS peer for this frame (sent
    /// directly, or dropped while its link is in setup): it never joins an
    /// AP-path batch.
    pub(in crate::iwlwifi) fn station_tdls_routed(&self, ethernet: &[u8]) -> bool {
        self.tdls_peers()
            .is_some_and(|peers| peers.links.route(ethernet).is_some())
    }

    /// The direct path of one Ethernet frame (tx.c `ieee80211_build_hdr`
    /// for a TDLS peer): `Ok(true)` when a TDLS peer consumed it.
    pub(super) async fn tdls_transmit(
        &mut self,
        ethernet: &[u8],
        bssid: [u8; 6],
        assist: u32,
        policy: &mut (impl FnMut() -> Result<RegulatoryDomain, &'static str> + Send),
    ) -> Result<bool, &'static str> {
        let qos = self
            .power
            .phy
            .negotiated
            .is_some()
            .then(super::super::qos::Parameters::default);
        let Some(peers) = self.tdls_peers_mut() else {
            return Ok(false);
        };
        let Some(route) = peers.links.route(ethernet) else {
            return Ok(false);
        };
        let Some(index) = route else {
            return Ok(true);
        };
        let Some((queue, frame, header)) =
            peers
                .links
                .direct_frame(index, bssid, ethernet, qos.as_ref(), None)
        else {
            return Ok(true);
        };
        self.tdls_send(queue, &frame, header, None, assist, policy)
            .await?;
        Ok(true)
    }

    /// One direct frame on a peer queue under the applied link power. A
    /// frame the peer did not acknowledge is dropped, as mac80211 reports
    /// a failed TDLS frame (wpa_supplicant retries the setup).
    async fn tdls_send(
        &mut self,
        queue: u16,
        frame: &[u8],
        header: usize,
        rate: Option<u32>,
        assist: u32,
        policy: &mut (impl FnMut() -> Result<RegulatoryDomain, &'static str> + Send),
    ) -> Result<(), &'static str> {
        self.fresh_data_policy(policy).await?;
        let result = {
            let power = self
                .power
                .prepared
                .as_ref()
                .ok_or("MVM TDLS link qualification absent")?;
            let mut tx = pin!(self
                .hardware
                .transmit_assisted(queue, frame, header, rate, assist));
            poll_fn(|cx| {
                if let Err(error) = policy().and_then(|p| power.check_applied(&p)) {
                    return Poll::Ready(Err(error));
                }
                tx.as_mut().poll(cx)
            })
            .await
        };
        match result {
            Ok(()) | Err(super::super::runtime::TX_FAILED) => {}
            Err(error) => return Err(error),
        }
        self.check_link_power(&policy()?)
    }

    /// No-DS data from a TDLS peer (rx.c): `Some` when the frame is a TDLS
    /// peer's, delivered as Ethernet or dropped.
    pub(super) fn tdls_receive(
        &mut self,
        mpdu: &scan_api::Mpdu<'_>,
        local: [u8; 6],
        bssid: [u8; 6],
        queue: u8,
    ) -> Option<Option<Vec<u8>>> {
        self.tdls_peers_mut()?
            .links
            .receive(mpdu, local, bssid, usize::from(queue))
    }

    /// The discovery protection's session notifications.
    pub(super) fn tdls_notifications(&mut self) {
        if !self.tdls_peers().is_some_and(|peers| peers.protecting) {
            return;
        }
        let mut event = self.tdls_peers().and_then(|peers| peers.time_event);
        self.hardware.notifications.retain(|p| {
            let kind = (p.header.group_id, p.header.cmd);
            if kind == SESSION_PROTECTION_NOTIF {
                return false;
            }
            if kind == TIME_EVENT_NOTIFICATION
                && event.is_some_and(|uid| time_event_notification(&p.payload, uid))
            {
                // HOST_EVENT_END or failure retires this event only.
                if p.payload[16] & 2 != 0 || p.payload[20..24] == [0; 4] {
                    event = None;
                }
                return false;
            }
            true
        });
        if let Some(peers) = self.tdls_peers_mut() {
            peers.time_event = event;
        }
    }

    /// Apply the netdev's TDLS actions in mac80211's order. Any native
    /// failure fails the data owner, as every other data-path command does.
    pub(in crate::iwlwifi) async fn station_tdls(
        &mut self,
        actions: Vec<Action>,
        control: &tdls::Control,
        mut policy: impl FnMut() -> Result<RegulatoryDomain, &'static str> + Send,
    ) -> Result<(), &'static str> {
        if self.phase != Phase::DataPrepared || self.station_tdls_bssid().is_none() {
            // The association went away; Control::sync drops the peers.
            return Ok(());
        }
        let mut result = Ok(());
        for action in actions {
            // Each action's native conversation in its own allocation.
            result =
                crate::future_heap::build(|| self.tdls_action(action, control, &mut policy)).await;
            if result.is_err() {
                break;
            }
        }
        match result {
            Ok(()) => Ok(()),
            Err(error) => self.data_failed(error),
        }
    }

    async fn tdls_action(
        &mut self,
        action: Action,
        control: &tdls::Control,
        policy: &mut (impl FnMut() -> Result<RegulatoryDomain, &'static str> + Send),
    ) -> Result<(), &'static str> {
        match action {
            Action::Add { mac, wme } => self.tdls_add(mac, wme, control, policy).await,
            Action::Authorize {
                mac,
                wme,
                aid,
                rates,
            } => self.tdls_authorize(mac, wme, aid, &rates, policy).await,
            Action::Key { mac, key } => {
                let params = key.params();
                let cipher = super::super::external_sme::suite_type(params.cipher)
                    .ok_or("MVM TDLS TPK cipher")?;
                let tpk = security::Key::new(cipher, &params.key).ok_or("MVM TDLS TPK")?;
                let rx_pn = super::super::external_sme::rx_pn(&params.seq)?;
                self.tdls_key(mac, Some((tpk, rx_pn)), policy).await
            }
            Action::DelKey { mac } => self.tdls_key(mac, None, policy).await,
            Action::Link { mac, enabled } => {
                if let Some(link) = self
                    .tdls_peers_mut()
                    .and_then(|peers| peers.links.links.iter_mut().find(|link| link.mac == mac))
                {
                    link.enabled = enabled;
                }
                Ok(())
            }
            Action::Remove(mac) => {
                self.tdls_remove(mac).await?;
                self.tdls_config(control, policy).await
            }
            Action::Transmit(frame) => self.tdls_frame(frame, policy).await,
            Action::Protect => self.tdls_protect(policy).await,
        }
    }

    /// `sta_state` NOTEXIST -> NONE: ADD_STA, the four AC queues, then
    /// `iwl_mvm_recalc_tdls_state`.
    async fn tdls_add(
        &mut self,
        mac: [u8; 6],
        wme: bool,
        control: &tdls::Control,
        policy: &mut (impl FnMut() -> Result<RegulatoryDomain, &'static str> + Send),
    ) -> Result<(), &'static str> {
        self.ensure_tdls_peers()?;
        let peers = self.tdls_peers().ok_or("MVM TDLS peers absent")?;
        if peers.links.find(mac).is_some() {
            return Ok(());
        }
        let id = peers.links.free_id().ok_or("MVM TDLS station table full")?;
        let reply = self
            .qualified_link_command(1, ADD_STA, &station(id, mac, wme, None), policy)
            .await?;
        status(&reply)?;
        let mut queues = [0; 4];
        for (i, &tid) in super::super::qos::TIDS.iter().enumerate() {
            queues[i] = {
                let power = self.power.prepared.as_ref().unwrap();
                let mut allocation = pin!(self.hardware.allocate_tx(id, tid));
                poll_fn(|cx| {
                    if let Err(error) = policy().and_then(|p| power.check_applied(&p)) {
                        return Poll::Ready(Err(error));
                    }
                    allocation.as_mut().poll(cx)
                })
                .await?
            };
            self.check_link_power(&policy()?)?;
        }
        if let Some(peers) = self.tdls_peers_mut() {
            peers.links.insert(mac, id, queues, wme);
        }
        self.tdls_config(control, policy).await
    }

    /// `sta_state` -> AUTHORIZED: ADD_STA update with the AID and the TLC
    /// of the peer's legacy rates (a TDLS peer has no basic rates).
    async fn tdls_authorize(
        &mut self,
        mac: [u8; 6],
        wme: bool,
        aid: u16,
        rates: &[u8],
        policy: &mut (impl FnMut() -> Result<RegulatoryDomain, &'static str> + Send),
    ) -> Result<(), &'static str> {
        let Some((index, id)) = self.tdls_peers().and_then(|peers| {
            let index = peers.links.find(mac)?;
            Some((index, peers.links.links[index].id))
        }) else {
            return Ok(());
        };
        let channel = self
            .power
            .prepared
            .as_ref()
            .and_then(|p| p.mlme.data.as_ref())
            .ok_or("MVM TDLS data owner absent")?
            .status
            .channel;
        let bitmap = rate_bitmap(rates, channel);
        if bitmap == 0 {
            // No common legacy rate: the link cannot be used.
            return self.tdls_remove(mac).await;
        }
        let reply = self
            .qualified_link_command(1, ADD_STA, &station(id, mac, wme, Some(aid)), policy)
            .await?;
        status(&reply)?;
        let chains = self.nvm.as_ref().ok_or("MVM TDLS NVM absent")?.tx_chains;
        let mut tlc = super::data::tlc(
            self.hardware.version(5, 0xf).ok_or("MVM TLC API absent")?.0,
            bitmap,
            (chains & chains.wrapping_neg()) as u8,
        )?;
        tlc[0] = id;
        if !self
            .qualified_link_command(5, 0xf, &tlc, policy)
            .await?
            .is_empty()
        {
            return Err("MVM TDLS TLC receipt unexpected");
        }
        if let Some(link) = self
            .tdls_peers_mut()
            .and_then(|peers| peers.links.links.get_mut(index))
        {
            link.authorized = true;
            link.wme = wme;
        }
        Ok(())
    }

    /// `set_key` for the TPK: the old key's removal, then the new one.
    async fn tdls_key(
        &mut self,
        mac: [u8; 6],
        key: Option<(security::Key, u64)>,
        policy: &mut (impl FnMut() -> Result<RegulatoryDomain, &'static str> + Send),
    ) -> Result<(), &'static str> {
        let Some((index, id, old)) = self.tdls_peers().and_then(|peers| {
            let index = peers.links.find(mac)?;
            let link = &peers.links.links[index];
            Some((index, link.id, link.key))
        }) else {
            return Ok(());
        };
        let api = match self.hardware.version(1, ADD_STA_KEY).map(|v| v.0) {
            None | Some(99) => 2,
            Some(version) => version,
        };
        if let Some(old) = old {
            let body = tpk_command(id, &old, 0, api, true)?;
            status(
                &self
                    .qualified_link_command(1, ADD_STA_KEY, &body[..], policy)
                    .await?,
            )?;
        }
        if let Some((tpk, rx_pn)) = key {
            let body = tpk_command(id, &tpk, rx_pn, api, false)?;
            status(
                &self
                    .qualified_link_command(1, ADD_STA_KEY, &body[..], policy)
                    .await?,
            )?;
        }
        if let Some(peers) = self.tdls_peers_mut() {
            peers.links.set_key(index, key.map(|(tpk, _)| tpk));
        }
        Ok(())
    }

    /// TDLS_CONFIG_CMD with every current peer, when the firmware has the
    /// TDLS channel-switch capability (`iwl_mvm_tdls_config`); its
    /// `iwl_tdls_config_res` is not used.
    async fn tdls_config(
        &mut self,
        control: &tdls::Control,
        policy: &mut (impl FnMut() -> Result<RegulatoryDomain, &'static str> + Send),
    ) -> Result<(), &'static str> {
        let Some(peers) = self.tdls_peers().filter(|peers| peers.config) else {
            return Ok(());
        };
        let stations: Vec<(u8, bool)> = peers
            .links
            .links
            .iter()
            .map(|link| (link.id, control.peer_initiator(link.mac)))
            .collect();
        self.qualified_link_command(1, TDLS_CONFIG, &config_command(&stations), policy)
            .await?;
        Ok(())
    }

    /// `mgd_protect_tdls_discover`: SESSION_PROTECTION_CMD for
    /// `2 * dtim_period * beacon_int` (`MSEC_TO_TU`) so the direct discovery
    /// response can be heard; without `IWL_UCODE_TLV_CAPA_SESSION_PROT_CMD`
    /// the time event of `iwl_mvm_protect_session`.
    async fn tdls_protect(
        &mut self,
        policy: &mut (impl FnMut() -> Result<RegulatoryDomain, &'static str> + Send),
    ) -> Result<(), &'static str> {
        self.ensure_tdls_peers()?;
        let Some(session) = self.tdls_peers().map(|peers| peers.session_protection) else {
            return Ok(());
        };
        if !session {
            return self.tdls_protect_time_event(policy).await;
        }
        if !matches!(self.hardware.version(3, 5).map(|v| v.0), None | Some(1 | 2)) {
            return Ok(());
        }
        let bssid = self
            .station_tdls_bssid()
            .ok_or("MVM TDLS association absent")?;
        let (dtim, interval) = self
            .beacons
            .iter()
            .find(|beacon| beacon.bssid == bssid)
            .map(|beacon| (beacon.dtim, beacon.interval))
            .ok_or("MVM TDLS BSS absent")?;
        let body = tdls::discovery_protection(dtim, interval);
        if !self
            .qualified_link_command(3, 5, &body, policy)
            .await?
            .is_empty()
        {
            return Err("MVM TDLS session-protection receipt unexpected");
        }
        if let Some(peers) = self.tdls_peers_mut() {
            peers.protecting = true;
        }
        Ok(())
    }

    /// `iwl_mvm_protect_session(mvm, vif, duration, duration, 100, true)`:
    /// TIME_EVENT_CMD (MAC_TIME_EVENT_CMD_API_S_VER_2) adding a
    /// `TE_BSS_STA_AGGRESSIVE_ASSOC` event for the raw TU duration, then the
    /// wait for its start notification within `max_delay`. A refused event
    /// or a late start is only logged by mvm; discovery goes on.
    async fn tdls_protect_time_event(
        &mut self,
        policy: &mut (impl FnMut() -> Result<RegulatoryDomain, &'static str> + Send),
    ) -> Result<(), &'static str> {
        if !matches!(
            self.hardware.version(1, TIME_EVENT_CMD).map(|v| v.0),
            None | Some(2)
        ) {
            return Ok(());
        }
        let bssid = self
            .station_tdls_bssid()
            .ok_or("MVM TDLS association absent")?;
        let (dtim, interval) = self
            .beacons
            .iter()
            .find(|beacon| beacon.bssid == bssid)
            .map(|beacon| (beacon.dtim, beacon.interval))
            .ok_or("MVM TDLS BSS absent")?;
        let duration = 2 * u32::from(dtim.max(1)) * u32::from(interval);
        self.tdls_notifications();
        self.remove_tdls_time_event().await?;
        let reply = self
            .qualified_link_command(1, TIME_EVENT_CMD, &time_event(duration), policy)
            .await?;
        let Some(uid) = time_event_uid(&reply) else {
            return Ok(());
        };
        if let Some(peers) = self.tdls_peers_mut() {
            peers.protecting = true;
            peers.time_event = Some(uid);
        }
        let wait_ms = (u64::from(TIME_EVENT_MAX_DELAY_TU) * 1024).div_ceil(1000);
        let deadline = narf_time::Deadline::after_ms(wait_ms);
        loop {
            let activity = self.hardware.activity();
            self.check_link_power(&policy()?)?;
            self.hardware.poll()?;
            if self.hardware.notifications.iter().any(|p| {
                (p.header.group_id, p.header.cmd) == TIME_EVENT_NOTIFICATION
                    && time_event_notification(&p.payload, uid)
            }) {
                self.tdls_notifications();
                return Ok(());
            }
            if deadline.expired() {
                return Ok(());
            }
            activity.await;
        }
    }

    /// Cancel an old discovery event before replacement or disassociation.
    /// Keep its UID until the remove command has completed.
    async fn remove_tdls_time_event(&mut self) -> Result<(), &'static str> {
        let Some(uid) = self.tdls_peers().and_then(|peers| peers.time_event) else {
            return Ok(());
        };
        let mut body = [0u8; 36];
        put32(&mut body, 4, 2); // FW_CTXT_ACTION_REMOVE
        put32(&mut body, 8, uid);
        self.hardware.command(1, TIME_EVENT_CMD, &body).await?;
        if let Some(peers) = self.tdls_peers_mut() {
            peers.time_event = None;
        }
        Ok(())
    }

    /// A TDLS frame: data takes the direct path or the AP path by its
    /// route; a discovery response goes to an existing peer's VO queue at
    /// the BSS management rate (a station vif has no queue for a frame
    /// without a station, so one to a non-peer is dropped).
    async fn tdls_frame(
        &mut self,
        frame: narf_wireless::tdls::Frame,
        policy: &mut (impl FnMut() -> Result<RegulatoryDomain, &'static str> + Send),
    ) -> Result<(), &'static str> {
        let bssid = self
            .station_tdls_bssid()
            .ok_or("MVM TDLS association absent")?;
        match frame {
            narf_wireless::tdls::Frame::Data { ethernet, .. } => {
                if self.tdls_transmit(&ethernet, bssid, 0, policy).await? {
                    return Ok(());
                }
                self.transmit_data_assisted(&ethernet, 0, &mut *policy)
                    .await
            }
            narf_wireless::tdls::Frame::Management(mut frame) => {
                let Some(queue) = frame.get(4..10).and_then(|peer| {
                    let peers = self.tdls_peers()?;
                    let index = peers.links.find(peer.try_into().ok()?)?;
                    Some(peers.links.links[index].queues[3])
                }) else {
                    return Ok(());
                };
                let (ies, channel) = {
                    let data = self
                        .power
                        .prepared
                        .as_ref()
                        .and_then(|p| p.mlme.data.as_ref())
                        .ok_or("MVM TDLS data owner absent")?;
                    let channel = data.status.channel;
                    let beacon = self
                        .beacons
                        .iter()
                        .find(|b| b.bssid == bssid && b.channel == channel)
                        .ok_or("MVM TDLS BSS absent")?;
                    (beacon.information_elements.clone(), channel)
                };
                let rate = self.authentication_rate(&ies, channel)?;
                let data = self
                    .power
                    .prepared
                    .as_mut()
                    .and_then(|p| p.mlme.data.as_mut())
                    .ok_or("MVM TDLS data owner absent")?;
                let sequence = data.sequence;
                data.sequence = data.sequence.wrapping_add(1) & 0xfff;
                frame[22..24].copy_from_slice(&(sequence << 4).to_le_bytes());
                self.tdls_send(queue, &frame, 24, Some(rate), 0, policy)
                    .await
            }
        }
    }

    /// `sta_state` -> NOTEXIST for one peer: its key, queued frames,
    /// queues and firmware station (`iwl_mvm_rm_sta`). Non-emitting
    /// cleanup: no transmit qualification is needed.
    async fn tdls_remove(&mut self, mac: [u8; 6]) -> Result<(), &'static str> {
        let Some(link) = self.tdls_peers_mut().and_then(|peers| {
            let index = peers.links.find(mac)?;
            Some(peers.links.links.remove(index))
        }) else {
            return Ok(());
        };
        if let Some(key) = link.key {
            let api = match self.hardware.version(1, ADD_STA_KEY).map(|v| v.0) {
                None | Some(99) => 2,
                Some(version) => version,
            };
            let body = tpk_command(link.id, &key, 0, api, true)?;
            status(
                &self
                    .hardware
                    .command(1, ADD_STA_KEY, &body[..])
                    .await?
                    .payload,
            )?;
        }
        self.hardware.ap_flush_station(link.id).await?;
        for (i, &queue) in link.queues.iter().enumerate() {
            self.hardware
                .remove_tx(queue, link.id, super::super::qos::TIDS[i])
                .await?;
        }
        if !self
            .hardware
            .command(1, REMOVE_STA, &u32::from(link.id).to_le_bytes())
            .await?
            .payload
            .is_empty()
        {
            return Err("MVM TDLS REMOVE_STA receipt unexpected");
        }
        Ok(())
    }

    /// Disassociation removes every TDLS peer before the AP station.
    pub(super) async fn remove_tdls_peers(&mut self) -> Result<(), &'static str> {
        self.remove_tdls_time_event().await?;
        while let Some(mac) = self
            .tdls_peers()
            .and_then(|peers| peers.links.links.first().map(|link| link.mac))
        {
            self.tdls_remove(mac).await?;
        }
        Ok(())
    }
}

#[cfg(feature = "kernel-test")]
#[path = "mvm_tdls_tests.rs"]
mod tests;
