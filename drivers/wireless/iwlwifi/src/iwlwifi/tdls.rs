// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! TDLS peers of the station interface (B3). mac80211 tdls.c, cfg.c and
//! the TDLS cases of tx.c/rx.c come from `narf_wireless::tdls`; this file
//! holds what the Intel drivers add: the synchronous admission the
//! interface answers nl80211 with (mac80211's state under the wiphy
//! lock), the ordered actions the station worker applies with firmware
//! receipts, and the firmware peer owner of the data path.
//!
//! Linux: mld/mac80211.c `iwl_mld_move_sta_state_up/_down` for a TDLS
//! station (`IWL_TDLS_STA_COUNT`, power update on the first/last peer,
//! `iwl_mld_mac80211_mgd_protect_tdls_discover`), mvm/mac80211.c
//! `iwl_mvm_mac_sta_state` and mvm/tdls.c (`iwl_mvm_tdls_sta_count`,
//! `iwl_mvm_recalc_tdls_state`,
//! `iwl_mvm_mac_mgd_protect_tdls_discover`).
// The module build has no TDLS owner (Gen3 TDLS is built-in only).
#![cfg_attr(not(feature = "builtin"), allow(dead_code))]
#[cfg(feature = "module")]
use crate::iwlwifi::module::kernel::*;
use alloc::{collections::VecDeque, vec::Vec};
use narf_lib::sync::IrqSafeSpinLock;
use narf_wireless::tdls::{self, Frame, Local, OperOutcome, Peers, Request};
use narf_wireless::OwnedKey;

/// `IWL_TDLS_STA_COUNT` (mvm/mvm.h, mld/mld.h).
pub(in crate::iwlwifi) const MAX_PEERS: usize = 4;
/// Firmware station ids of TDLS peers: after the AP station (0), below
/// the last id, which the Intel P2P/ROC owners reserve as auxiliary.
pub(in crate::iwlwifi) const FIRST_STATION: u8 = 1;
const ACTION_BOUND: usize = 32;

/// One ordered step for the station worker (mac80211's driver callbacks
/// in the order mac80211 issues them).
pub(in crate::iwlwifi) enum Action {
    /// `sta_state` NOTEXIST -> NONE: add the firmware station.
    Add { mac: [u8; 6], wme: bool },
    /// `sta_state` NONE -> AUTHORIZED: station update and rates.
    Authorize {
        mac: [u8; 6],
        wme: bool,
        aid: u16,
        rates: Vec<u8>,
    },
    /// `set_key(SET_KEY)` for the peer's TPK.
    Key { mac: [u8; 6], key: OwnedKey },
    /// `set_key(DISABLE_KEY)`.
    DelKey { mac: [u8; 6] },
    /// ENABLE_LINK sets `WLAN_STA_TDLS_PEER_AUTH`; a teardown clears it
    /// after its own (direct) frame.
    Link { mac: [u8; 6], enabled: bool },
    /// `sta_state` -> NOTEXIST.
    Remove([u8; 6]),
    /// A TDLS frame for the data path.
    Transmit(Frame),
    /// `mgd_protect_tdls_discover`.
    Protect,
}

struct Inner {
    peers: Peers,
    /// The station link facts while associated (`u.mgd.associated`).
    local: Option<Local>,
    actions: VecDeque<Action>,
    /// Peers with an installed TPK (`ieee80211_del_key` -ENOENT).
    keys: Vec<[u8; 6]>,
}

/// The interface-side TDLS state (boxed on the device).
pub(in crate::iwlwifi) struct Control {
    inner: IrqSafeSpinLock<Inner>,
}

impl Default for Control {
    fn default() -> Self {
        Self::new()
    }
}

impl Control {
    pub const fn new() -> Self {
        Self {
            inner: IrqSafeSpinLock::new(Inner {
                peers: Peers::new(),
                local: None,
                actions: VecDeque::new(),
                keys: Vec::new(),
            }),
        }
    }

    /// The station worker's view of the association: `bssid` while the
    /// connection is authorized and TDLS-capable, `local` built only when
    /// it changes. A new or ended association drops every peer and queued
    /// action (mac80211 `sta_info_flush` on disassociation; the firmware
    /// peers go with the connection that owned them).
    pub fn sync(&self, bssid: Option<[u8; 6]>, local: impl FnOnce() -> Local) {
        let mut inner = self.inner.lock();
        if inner.local.as_ref().map(|local| local.bssid) == bssid {
            return;
        }
        inner.peers.clear();
        inner.actions.clear();
        inner.keys.clear();
        inner.local = bssid.map(|_| local());
    }

    pub fn pending(&self) -> bool {
        !self.inner.lock().actions.is_empty()
    }

    /// `sta->sta.tdls_initiator`: the peer initiated the setup (the
    /// `is_initiator` of mvm's TDLS_CONFIG_CMD station info).
    pub fn peer_initiator(&self, mac: [u8; 6]) -> bool {
        self.inner
            .lock()
            .peers
            .get(mac)
            .is_some_and(|peer| peer.peer_initiator)
    }

    pub fn take(&self, limit: usize) -> Vec<Action> {
        let mut inner = self.inner.lock();
        let count = inner.actions.len().min(limit);
        inner.actions.drain(..count).collect()
    }

    /// `ieee80211_tdls_peer_del_work`.
    pub fn expire(&self, now_ms: u64) {
        let mut inner = self.inner.lock();
        if let Some(peer) = inner.peers.expire(now_ms) {
            inner.keys.retain(|mac| *mac != peer.mac);
            inner.actions.push_back(Action::Remove(peer.mac));
        }
    }

    fn push(inner: &mut Inner, action: Action) -> Result<(), i32> {
        if inner.actions.len() >= ACTION_BOUND {
            return Err(tdls::EBUSY);
        }
        inner.actions.push_back(action);
        Ok(())
    }

    /// One nl80211 request, answered synchronously as mac80211 does.
    /// `ciphers` are the RSN suite types the firmware installs.
    pub fn request(&self, request: Request, now_ms: u64, ciphers: &[u8]) -> Result<(), i32> {
        let mut guard = self.inner.lock();
        let inner = &mut *guard;
        let associated = inner.local.is_some();
        if inner.actions.len() >= ACTION_BOUND {
            return Err(tdls::EBUSY);
        }
        match request {
            Request::Mgmt(mgmt) => {
                let Some(local) = inner.local.as_ref() else {
                    return Err(tdls::EINVAL);
                };
                let transmit = inner.peers.mgmt(local, &mgmt, true, false, now_ms)?;
                if transmit.protect_discovery {
                    Self::push(inner, Action::Protect)?;
                }
                Self::push(inner, Action::Transmit(transmit.frame))?;
                if transmit.link_cleared {
                    let action = Action::Link {
                        mac: mgmt.peer,
                        enabled: false,
                    };
                    Self::push(inner, action)?;
                }
                Ok(())
            }
            Request::Oper(mac, oper) => match inner.peers.oper(mac, oper, associated, false)? {
                OperOutcome::Enabled(mac) => Self::push(inner, Action::Link { mac, enabled: true }),
                OperOutcome::Removed(peer) => {
                    inner.keys.retain(|key| *key != peer.mac);
                    Self::push(inner, Action::Remove(peer.mac))
                }
            },
            Request::AddPeer(config) => {
                let own = inner.local.as_ref().map_or([0; 6], |local| local.own);
                inner.peers.add(&config, own, associated, MAX_PEERS)?;
                let action = Action::Add {
                    mac: config.mac,
                    wme: config.wme == Some(true),
                };
                Self::push(inner, action)
            }
            Request::ChangePeer(config) => {
                let change = inner.peers.change(&config)?;
                if !change.authorized {
                    return Ok(());
                }
                let peer = inner.peers.get(config.mac).ok_or(tdls::ENOENT)?;
                let action = Action::Authorize {
                    mac: peer.mac,
                    wme: peer.wme,
                    aid: peer.aid,
                    rates: peer.rates.clone(),
                };
                Self::push(inner, action)
            }
            Request::AddKey(key) => {
                let peer = key.peer.ok_or(tdls::EINVAL)?;
                if inner.peers.get(peer).is_none() {
                    // sta_info_get_bss
                    return Err(tdls::ENOENT);
                }
                let cipher = super::external_sme::suite_type(key.cipher)
                    .filter(|cipher| ciphers.contains(cipher))
                    .ok_or(tdls::EOPNOTSUPP)?;
                if key.idx != 0
                    || narf_wireless::rsn::mgmt_cipher_key_len(cipher).is_some()
                    || super::security::Key::new(cipher, &key.key).is_none()
                    || super::external_sme::rx_pn(&key.seq).is_err()
                {
                    return Err(tdls::EINVAL);
                }
                let key = OwnedKey::new(key);
                Self::push(inner, Action::Key { mac: peer, key })?;
                if !inner.keys.contains(&peer) {
                    inner.keys.push(peer);
                }
                Ok(())
            }
            Request::DelKey { peer, idx } => {
                if idx != 0 || !inner.keys.contains(&peer) {
                    return Err(tdls::ENOENT);
                }
                Self::push(inner, Action::DelKey { mac: peer })?;
                inner.keys.retain(|key| *key != peer);
                Ok(())
            }
        }
    }
}

/// The interface checks before the TDLS state (mac80211 tdls.c: a
/// station vif; mld/mvm `sta_state`: a TDLS peer on a P2P vif is -EBUSY).
pub(in crate::iwlwifi) fn admit(capable: bool, iftype: u32, request: &Request) -> Result<(), i32> {
    if !capable {
        return Err(tdls::EOPNOTSUPP);
    }
    match iftype {
        2 => Ok(()),
        8 if matches!(request, Request::AddPeer(_)) => Err(tdls::EBUSY),
        _ => Err(tdls::EINVAL),
    }
}

/// The non-QoS EDCA mac80211 programs for a BSS without WMM
/// (`ieee80211_set_wmm_default`, `enable_qos` false): AIFSN 2, CWmin 15,
/// CWmax 1023, no TXOP on every AC.
const NON_QOS: tdls::Edca = tdls::Edca {
    aifsn: 2,
    acm: false,
    cw_min: 15,
    cw_max: 1023,
    txop: 0,
};

/// The BSS EDCA in WMM ACI order (BE, BK, VI, VO) from the firmware-order
/// (BK, BE, VI, VO) negotiated parameters; TXOP in 32 us units.
pub(in crate::iwlwifi) fn edca(qos: Option<&super::qos::Parameters>) -> [tdls::Edca; 4] {
    let Some(qos) = qos else {
        return [NON_QOS; 4];
    };
    [1, 0, 2, 3].map(|index| {
        let ac = qos.ac[index];
        tdls::Edca {
            aifsn: ac.aifs,
            acm: ac.admission,
            cw_min: ac.cw_min,
            cw_max: ac.cw_max,
            txop: ac.txop_us / 32,
        }
    })
}

/// The band's legacy bitrates (500 kbps units), sband order.
pub(in crate::iwlwifi) fn band_rates(frequency_mhz: u32) -> Vec<u8> {
    let ofdm = [12u8, 18, 24, 36, 48, 72, 96, 108];
    let mut rates = Vec::new();
    if frequency_mhz < 3000 {
        rates.extend_from_slice(&[2, 4, 11, 22]);
    }
    rates.extend_from_slice(&ofdm);
    rates
}

/// The 20 MHz channels of `ieee80211_tdls_add_supp_channels` this device
/// may be active on: covered by the regulatory domain and neither RADAR
/// nor NO_IR (`cfg80211_reg_can_beacon_relax`), plus the BSS channel the
/// station already operates on.
pub(in crate::iwlwifi) fn active_channels(bss_mhz: u32) -> Vec<u32> {
    #[cfg(feature = "builtin")]
    let domain = narf_wireless::reg::db::snapshot();
    #[cfg(not(feature = "builtin"))]
    let domain: Option<alloc::sync::Arc<narf_wireless::reg::RegulatoryDomain>> = None;
    let mut channels: Vec<u32> = (0..13)
        .map(|i| 2412 + 5 * i)
        .chain((0..42).map(|i| 5000 + 20 * i))
        .filter(|frequency| {
            *frequency == bss_mhz
                || domain.as_ref().is_some_and(|domain| {
                    narf_wireless::reg::witness::may_probe(domain, *frequency as u16)
                })
        })
        .collect();
    channels.dedup();
    channels
}

/// One firmware TDLS peer (`iwl_mld_sta` / `iwl_mvm_sta` with `sta->tdls`).
pub(in crate::iwlwifi) struct Link {
    pub mac: [u8; 6],
    pub id: u8,
    /// BK/BE/VI/VO queues (`super::qos::TIDS`).
    pub queues: [u16; 4],
    pub wme: bool,
    pub authorized: bool,
    /// `WLAN_STA_TDLS_PEER_AUTH`.
    pub enabled: bool,
    pub key: Option<super::security::Key>,
    /// Pairwise receive PN per TID (16 = non-QoS), per RX queue.
    replay: Vec<[u64; 17]>,
    sequence: u16,
}

/// The connection's TDLS firmware peers (boxed in the connection).
pub(in crate::iwlwifi) struct Links {
    pub links: Vec<Link>,
}

impl Default for Links {
    fn default() -> Self {
        Self::new()
    }
}

impl Links {
    pub fn new() -> Self {
        Self { links: Vec::new() }
    }

    pub fn find(&self, mac: [u8; 6]) -> Option<usize> {
        self.links.iter().position(|link| link.mac == mac)
    }

    pub fn free_id(&self) -> Option<u8> {
        (FIRST_STATION..FIRST_STATION + MAX_PEERS as u8)
            .find(|id| !self.links.iter().any(|link| link.id == *id))
    }

    pub fn insert(&mut self, mac: [u8; 6], id: u8, queues: [u16; 4], wme: bool) {
        self.links.push(Link {
            mac,
            id,
            queues,
            wme,
            authorized: false,
            enabled: false,
            key: None,
            replay: Vec::new(),
            sequence: 0,
        });
    }

    /// `ieee80211_lookup_ra_sta` against the firmware peers: `Some(index)`
    /// for a direct frame, `Some(None)` to drop a non-setup frame to a peer
    /// in setup, `None` for the AP path.
    pub fn route(&self, ethernet: &[u8]) -> Option<Option<usize>> {
        let da: [u8; 6] = ethernet.get(..6)?.try_into().ok()?;
        let index = self.find(da)?;
        if self.links[index].enabled {
            Some(Some(index))
        } else if tdls::is_setup(ethernet) {
            None
        } else {
            Some(None)
        }
    }

    /// The direct data frame (tx.c `ieee80211_build_hdr`, TDLS peer: DA SA
    /// BSSID, no DS bits) for link `index`: QoS data on the peer's AC queue
    /// for a WMM peer of a QoS BSS, protected once the TPK is installed.
    /// Returns (queue, frame, header length).
    pub fn direct_frame(
        &mut self,
        index: usize,
        bssid: [u8; 6],
        ethernet: &[u8],
        qos: Option<&super::qos::Parameters>,
        requested_tid: Option<u8>,
    ) -> Option<(u16, Vec<u8>, usize)> {
        let link = self.links.get_mut(index)?;
        if !(14..=1514).contains(&ethernet.len())
            || u16::from_be_bytes([ethernet[12], ethernet[13]]) < 0x600
        {
            return None;
        }
        let qos_tid = match (qos, link.wme) {
            (Some(params), true) => Some(match requested_tid {
                Some(tid) => tid & 7,
                None => super::qos::TIDS[params.classify(ethernet)?],
            }),
            _ => None,
        };
        let mut frame = alloc::vec![0x08, 0, 0, 0];
        if link.key.is_some() {
            frame[1] |= 0x40;
        }
        frame.extend_from_slice(&ethernet[..6]);
        frame.extend_from_slice(&ethernet[6..12]);
        frame.extend_from_slice(&bssid);
        frame.extend_from_slice(&((link.sequence & 0xfff) << 4).to_le_bytes());
        link.sequence = link.sequence.wrapping_add(1);
        let (ac, header) = match qos_tid {
            Some(tid) => {
                frame[0] |= 0x80;
                frame.extend_from_slice(&[tid, 0]);
                (
                    super::qos::TIDS.iter().position(|t| *t == tid).unwrap_or(1),
                    26,
                )
            }
            None => (1, 24),
        };
        frame.extend_from_slice(&[0xaa, 0xaa, 3, 0, 0, 0]);
        frame.extend_from_slice(&ethernet[12..]);
        Some((link.queues[ac], frame, header))
    }

    /// rx.c for a TDLS peer: unicast no-DS data to us from an authorized
    /// peer of our BSS (DA = addr1, SA = addr2), firmware-decrypted with
    /// the peer's TPK and PN-checked per TID and RX queue. A-MSDU, null,
    /// fragmented and EAPOL-less plaintext on a keyed link are dropped.
    pub fn receive(
        &mut self,
        mpdu: &super::scan_api::Mpdu<'_>,
        local: [u8; 6],
        bssid: [u8; 6],
        queue: usize,
    ) -> Option<Option<Vec<u8>>> {
        let frame = mpdu.frame;
        if frame.len() < 24 || frame[0] & 0x0c != 0x08 || frame[1] & 3 != 0 {
            return None;
        }
        let addr2: [u8; 6] = frame[10..16].try_into().ok()?;
        let index = self.find(addr2)?;
        // From here the frame is the TDLS peer's: claim it either way.
        let link = &mut self.links[index];
        if !link.authorized
            || frame[4..10] != local
            || frame[16..22] != bssid
            || frame[0] & 0x40 != 0
            || frame[1] & 0x04 != 0
            || frame[22] & 0x0f != 0
            || mpdu.amsdu
        {
            return Some(None);
        }
        let qos = frame[0] & 0x80 != 0;
        let tid = if qos {
            usize::from(*frame.get(24)? & 0x0f).min(15)
        } else {
            16
        };
        if qos && frame.get(24).is_some_and(|control| control & 0x80 != 0) {
            return Some(None);
        }
        let header = if qos { 26 } else { 24 };
        let encrypted = frame[1] & 0x40 != 0;
        let body = if encrypted {
            if link.key.is_none() || !super::sc_security::rx_decrypted(mpdu.status & 0x740) {
                return Some(None);
            }
            let iv: &[u8; 8] = frame.get(header..header + 8)?.try_into().ok()?;
            let Ok((pn, 0)) = narf_wireless::ccmp::decode_ccmp_header(iv) else {
                return Some(None);
            };
            if link.replay.len() <= queue {
                link.replay.resize(queue + 1, [0; 17]);
            }
            if pn <= link.replay[queue][tid] {
                return Some(None);
            }
            link.replay[queue][tid] = pn;
            mpdu.body(header, 8)?
        } else {
            if link.key.is_some() {
                return Some(None);
            }
            mpdu.body(header, 0)?
        };
        if body.len() < 8 || body[..6] != [0xaa, 0xaa, 3, 0, 0, 0] {
            return Some(None);
        }
        let mut ethernet = Vec::with_capacity(body.len() + 6);
        ethernet.extend_from_slice(&frame[4..10]);
        ethernet.extend_from_slice(&frame[10..16]);
        ethernet.extend_from_slice(&body[6..]);
        Some(Some(ethernet))
    }

    /// A new TPK restarts the receive PN floors.
    pub fn set_key(&mut self, index: usize, key: Option<super::security::Key>) {
        if let Some(link) = self.links.get_mut(index) {
            link.key = key;
            link.replay.clear();
        }
    }
}

/// STA_CONFIG for a TDLS peer (mld/sta.c `iwl_mld_add_modify_sta_cmd`):
/// STATION_TYPE_PEER on the station's link 0; `mfp` set until the peer
/// is authorized, `assoc_id` from ASSOC on; a WMM peer gets the 128-frame
/// SP length and no U-APSD ACs.
pub(in crate::iwlwifi) fn station_config(
    id: u8,
    mac: [u8; 6],
    wme: bool,
    authorized: Option<u16>,
) -> [u8; 104] {
    let mut body = super::station_api::peer(mac);
    put32(&mut body, 0, u32::from(id));
    match authorized {
        Some(aid) => put32(&mut body, 28, u32::from(aid)),
        None => put32(&mut body, 36, 1),
    }
    if wme {
        put32(&mut body, 64, 128);
    }
    body
}

/// SESSION_PROTECTION_CMD (MAC_CONF_GROUP 0x5) for the station's link/MAC
/// 0 with `SESSION_PROTECT_CONF_ASSOC` so the direct TDLS discovery response
/// can be heard (`iwl_mld_mac80211_mgd_protect_tdls_discover`,
/// `iwl_mvm_mac_mgd_protect_tdls_discover`). Both pass
/// `2 * dtim_period * beacon_int` as the duration that
/// `iwl_mld_schedule_session_protection` /
/// `iwl_mvm_schedule_session_protection` convert with `MSEC_TO_TU`.
pub(in crate::iwlwifi) fn discovery_protection(dtim: u8, beacon_int: u16) -> [u8; 24] {
    let mut body = [0; 24];
    put32(&mut body, 4, 1);
    let duration = 2 * u32::from(dtim.max(1)) * u32::from(beacon_int);
    put32(&mut body, 12, duration * 1000 / 1024);
    body
}

fn put32(body: &mut [u8], at: usize, value: u32) {
    body[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "tdls_tests.rs"]
mod tests;
