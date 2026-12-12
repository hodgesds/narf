// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! External-supplicant station mode (`SecurityConfig::External`).
//!
//! Linux iwlwifi runs no supplicant of its own: mac80211 associates with the
//! supplicant's elements (`ieee80211_mgd_assoc` copies `req->ie`, whose RSNE
//! names the pairwise/group/management suites and AKM), hands the control
//! port protocol to userspace (`ieee80211_frame_allowed`,
//! `ieee80211_deliver_skb_to_local_stack`), installs every key from
//! `NL80211_CMD_NEW_KEY` through `drv_set_key` (mld/key.c `iwl_mld_add_key`,
//! mvm/mac80211.c `__iwl_mvm_mac_set_key`) and opens the controlled port on
//! `NL80211_CMD_SET_STATION` AUTHORIZED (`sta_info_move_state`). Without
//! `NL80211_ATTR_CONTROL_PORT` the AP is authorized at association
//! (mlme.c `ieee80211_assoc_success`).
//!
//! This module owns what the native owners share: the CONNECT request's
//! security elements, the controlled-port RX/TX rules, the synchronous
//! admission of key/port/control-port requests (the errors mac80211 returns
//! before `drv_set_key`) and their ordered queue. The native owner applies
//! the queue on its own task, in request order, so data never leaves an
//! authorized port before the keys requested ahead of it are installed.
#[cfg(feature = "module")]
use crate::iwlwifi::module::kernel::*;
use alloc::{collections::VecDeque, vec::Vec};
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use narf_lib::sync::IrqSafeSpinLock;
use narf_wireless::{
    rsn::{Ciphers, RsnIe, RSN_CAP_MFP_CAPABLE, RSN_OUI},
    ControlPort, ExternalSecurity, KeyParams, OwnedKey, ETH_P_PREAUTH,
};
use zeroize::Zeroizing;

pub(in crate::iwlwifi) const EINVAL: i32 = 22;
pub(in crate::iwlwifi) const ENOENT: i32 = 2;
pub(in crate::iwlwifi) const EOPNOTSUPP: i32 = narf_wireless::EOPNOTSUPP;
pub(in crate::iwlwifi) const EBUSY: i32 = 16;

/// `pae_group_addr` (rx.c `ieee80211_frame_allowed`).
const PAE_GROUP: [u8; 6] = [0x01, 0x80, 0xc2, 0x00, 0x00, 0x03];
/// Received control-port frames waiting for the owner task.
const RX_BOUND: usize = 16;
/// Requests admitted but not yet applied (one association's worth: PTK,
/// GTK, IGTK, authorization and the 4-way/group-handshake EAPOL frames).
const REQUEST_BOUND: usize = 32;

/// What a CONNECT naming an external supplicant asked for.
#[derive(Clone, Debug)]
pub struct Join {
    pub security: ExternalSecurity,
    /// The supplicant's RSNE body: transmitted as given. `None` for a WPA
    /// (vendor element, kept in `elements`) or WEP association.
    pub rsne: Option<Vec<u8>>,
    /// The supplicant's RSNXE body, if any.
    pub rsnxe: Option<Vec<u8>>,
    /// The supplicant's remaining association elements (MDE, FTE, OWE DH,
    /// Extended Capabilities, vendor elements, ...), excluding those the
    /// native owner builds from its own PHY/QoS/MLO state.
    pub elements: Vec<u8>,
    /// The pairwise, group and group-management suites the RSNE (or WPA
    /// element) names (`cfg80211_crypto_settings` ciphers_pairwise[0] /
    /// cipher_group / the BIP suite, BIP-CMAC-128 when omitted). A WEP
    /// association (Privacy without either element) is WEP-40 here; its
    /// keys' own lengths pick WEP-40 or WEP-104. `None` is an
    /// unprotected external association (WPS enrollee): no ciphers at
    /// all, never WEP by default.
    pub ciphers: Option<Ciphers>,
}

/// An RSNE's single pairwise suite and its group suite, with TKIP (and a
/// WEP group) admitted, which `Ciphers::of_station` (the in-driver
/// handshake's choice) leaves out.
fn rsn_ciphers(rsn: &RsnIe) -> Option<Ciphers> {
    use narf_wireless::rsn::{data_cipher_key_len, mgmt_cipher_key_len, CIPHER_BIP_CMAC_128};
    let [pairwise] = rsn.pairwise_ciphers.as_slice() else {
        return None;
    };
    let standard =
        |suite: narf_wireless::rsn::Suite| (suite.oui == RSN_OUI).then_some(suite.suite_type);
    let data = |cipher: u8| {
        data_cipher_key_len(cipher).is_some() || super::security::legacy_cipher(cipher)
    };
    let ciphers = Ciphers {
        pairwise: standard(*pairwise).filter(|c| data(*c) && !super::security::wep_cipher(*c))?,
        group: standard(rsn.group_cipher).filter(|c| data(*c))?,
        group_mgmt: match rsn.group_management_cipher {
            Some(suite) => standard(suite)?,
            None => CIPHER_BIP_CMAC_128,
        },
    };
    mgmt_cipher_key_len(ciphers.group_mgmt).map(|_| ciphers)
}

/// A WPA element's single pairwise cipher and its group cipher
/// (`wpa_parse_wpa_ie_wpa`), as RSN suite types.
fn wpa_ciphers(body: &[u8]) -> Option<Ciphers> {
    let wpa = narf_wireless::eapol::suites::parse_wpa_ie(body)?;
    let [pairwise] = wpa.pairwise.as_slice() else {
        return None;
    };
    Some(Ciphers {
        pairwise: pairwise.rsn_suite_type(),
        group: wpa.group?.rsn_suite_type(),
        group_mgmt: narf_wireless::rsn::CIPHER_BIP_CMAC_128,
    })
}

/// Elements the native association owner emits itself: SSID, rates, HT,
/// VHT, operating-mode notification, WMM information, HE/HE-6GHz/EHT
/// capabilities and the Basic Multi-Link element. mac80211 likewise builds
/// these from its own state and drops the supplicant's copies.
fn driver_owned(id: u8, body: &[u8]) -> bool {
    match id {
        0 | 1 | 50 | 45 | 191 | 199 => true,
        221 => body.starts_with(&[0x00, 0x50, 0xf2, 2]),
        255 => matches!(body.first(), Some(35 | 59 | 107 | 108)),
        _ => false,
    }
}

impl Join {
    /// Parse the CONNECT elements. `data` and `mgmt` are the RSN suite types
    /// this firmware installs; nl80211 already restricted the CONNECT
    /// ciphers to the wiphy's list (`nl80211_crypto_settings`), so a miss
    /// here is a firmware-capability mismatch.
    pub fn new(
        security: ExternalSecurity,
        ie: &[u8],
        data: &[u8],
        mgmt: &[u8],
    ) -> Result<Self, &'static str> {
        let (mut rsne, mut rsnxe, mut elements) = (None, None, Vec::new());
        let mut wpa = None;
        let mut rest = ie;
        while !rest.is_empty() {
            let [id, len, tail @ ..] = rest else {
                return Err("truncated CONNECT element");
            };
            let body = tail
                .get(..usize::from(*len))
                .ok_or("truncated CONNECT element")?;
            match *id {
                48 if rsne.is_none() => rsne = Some(body.to_vec()),
                244 if rsnxe.is_none() => rsnxe = Some(body.to_vec()),
                48 | 244 => return Err("duplicate CONNECT RSNE/RSNXE"),
                // WPA1 (TKIP): sent as given among the elements.
                221 if body.starts_with(&[0x00, 0x50, 0xf2, 1]) => {
                    if wpa.is_some() {
                        return Err("duplicate CONNECT WPA element");
                    }
                    wpa = Some(wpa_ciphers(body).ok_or("invalid CONNECT WPA element")?);
                    elements.extend_from_slice(&rest[..2 + body.len()]);
                }
                id if driver_owned(id, body) => {}
                _ => elements.extend_from_slice(&rest[..2 + body.len()]),
            }
            rest = &tail[body.len()..];
        }
        let (ciphers, mfpc) = security_ciphers(rsne.as_deref(), wpa, security.privacy)?;
        if security.use_mfp && !mfpc {
            return Err("MFP required with an RSNE that is not MFP capable");
        }
        if ciphers.is_some_and(|ciphers| !installable(ciphers, mfpc, data, mgmt)) {
            return Err("CONNECT RSNE cipher not installed by this firmware");
        }
        Ok(Self {
            security,
            rsne,
            rsnxe,
            elements,
            ciphers,
        })
    }

    /// The pairwise cipher is TKIP or WEP: mac80211 associates without
    /// HT/VHT/HE/EHT ("disabling HT/VHT/HE due to WEP/TKIP use",
    /// `ieee80211_mgd_assoc`).
    pub fn legacy(&self) -> bool {
        self.ciphers
            .is_some_and(|ciphers| super::security::legacy_cipher(ciphers.pairwise))
    }
}

/// The suites of the request's RSNE body (TKIP admitted), else its WPA
/// element's, else WEP for Privacy alone; and whether the RSNE is MFP
/// capable.
fn security_ciphers(
    rsne: Option<&[u8]>,
    wpa: Option<Ciphers>,
    privacy: bool,
) -> Result<(Option<Ciphers>, bool), &'static str> {
    Ok(match (rsne, wpa) {
        (Some(rsne), _) => {
            let rsn = RsnIe::decode_body(rsne).ok_or("invalid CONNECT RSNE")?;
            let ciphers = rsn_ciphers(&rsn).ok_or("CONNECT RSNE names no cipher set")?;
            (
                Some(ciphers),
                rsn.rsn_capabilities & RSN_CAP_MFP_CAPABLE != 0,
            )
        }
        (None, Some(ciphers)) => (Some(ciphers), false),
        // WEP: NL80211_ATTR_PRIVACY without a security element
        // (wpa_supplicant's static or IEEE 802.1X dynamic WEP).
        (None, None) if privacy => {
            let wep = narf_wireless::rsn::CIPHER_WEP40;
            (
                Some(Ciphers {
                    pairwise: wep,
                    group: wep,
                    group_mgmt: narf_wireless::rsn::CIPHER_BIP_CMAC_128,
                }),
                false,
            )
        }
        // Unprotected external association (WPS enrollee): the WPS
        // element and the control port, no ciphers.
        (None, None) => (None, false),
    })
}

/// The firmware installs these suites (`data`/`mgmt`: RSN suite types);
/// WEP-104 keys share a WEP-40 association.
fn installable(ciphers: Ciphers, mfpc: bool, data: &[u8], mgmt: &[u8]) -> bool {
    let installs = |cipher: u8| {
        data.contains(&cipher)
            || super::security::wep_cipher(cipher)
                && data.contains(&narf_wireless::rsn::CIPHER_WEP104)
    };
    installs(ciphers.pairwise)
        && installs(ciphers.group)
        && (!mfpc || mgmt.contains(&ciphers.group_mgmt))
}

/// The suites of an external supplicant's association elements (the
/// Gen2 shared plan's `JoinOptions::ciphers`), checked against the
/// firmware's lists like [`Join::new`].
pub fn station_ciphers(
    privacy: bool,
    use_mfp: bool,
    ie: &[u8],
    data: &[u8],
    mgmt: &[u8],
) -> Result<Option<Ciphers>, &'static str> {
    let (mut rsne, mut wpa) = (None, None);
    let mut rest = ie;
    while let [id, len, tail @ ..] = rest {
        let body = tail.get(..usize::from(*len)).ok_or("truncated element")?;
        match *id {
            48 if rsne.is_none() => rsne = Some(body),
            221 if wpa.is_none() && body.starts_with(&[0x00, 0x50, 0xf2, 1]) => {
                wpa = Some(wpa_ciphers(body).ok_or("invalid WPA element")?)
            }
            _ => {}
        }
        rest = &tail[body.len()..];
    }
    let (ciphers, mfpc) = security_ciphers(rsne, wpa, privacy)?;
    if use_mfp && !mfpc || ciphers.is_some_and(|ciphers| !installable(ciphers, mfpc, data, mgmt)) {
        return Err("external cipher not installed by this firmware");
    }
    Ok(ciphers)
}

/// The userspace elements of an unprotected association (`assoc_data->ie`
/// without a supplicant RSNE): the request's elements less those the native
/// owner builds itself. Security elements need the external path.
pub fn user_elements(ie: &[u8]) -> Result<Vec<u8>, &'static str> {
    let mut elements = Vec::new();
    let mut rest = ie;
    while !rest.is_empty() {
        let [id, len, tail @ ..] = rest else {
            return Err("truncated ASSOCIATE element");
        };
        let body = tail
            .get(..usize::from(*len))
            .ok_or("truncated ASSOCIATE element")?;
        match *id {
            48 | 244 => return Err("ASSOCIATE security element outside the external path"),
            221 if body.starts_with(&[0x00, 0x50, 0xf2, 1]) => {
                return Err("WPA (non-RSN) association unsupported")
            }
            id if driver_owned(id, body) => {}
            _ => elements.extend_from_slice(&rest[..2 + body.len()]),
        }
        rest = &tail[body.len()..];
    }
    Ok(elements)
}

/// A received control-port frame for the interface owner.
#[derive(Debug, PartialEq, Eq)]
pub(in crate::iwlwifi) struct ControlRx {
    /// The 802.3 frame (destination, source, EtherType, PDU).
    pub ethernet: Vec<u8>,
    /// `!(status->flag & RX_FLAG_DECRYPTED)`.
    pub unencrypted: bool,
    /// `control_port_over_nl80211`: NL80211_CMD_CONTROL_PORT_FRAME rather
    /// than the netdev.
    pub to_owner: bool,
}

/// The controlled port of one external-supplicant association.
#[derive(Debug)]
pub(in crate::iwlwifi) struct Port {
    pub control: ControlPort,
    /// `WLAN_STA_AUTHORIZED`.
    pub open: bool,
    rx: VecDeque<ControlRx>,
    /// `default_unicast_key` (`set_default_key`): the WEP key index a frame
    /// without a pairwise key is protected with.
    pub default_key: Option<u8>,
    /// The host encrypts WEP (mld) and keeps `local->wep_iv`.
    pub host_wep: bool,
    wep_iv: Option<u32>,
}

impl Port {
    pub fn new(security: &ExternalSecurity) -> Self {
        Self {
            control: security.control_port,
            open: !security.control_port.enabled,
            rx: VecDeque::new(),
            default_key: None,
            host_wep: false,
            wep_iv: None,
        }
    }

    /// `ieee80211_wep_get_iv` for the next host-encrypted frame; the
    /// counter starts random (`local->wep_iv = get_random_u32()`).
    pub fn next_wep_iv(&mut self, key_len: usize) -> [u8; 3] {
        let state = self.wep_iv.get_or_insert_with(|| {
            super::security::fresh_nonce()
                .map(|n| u32::from_le_bytes([n[0], n[1], n[2], n[3]]))
                .unwrap_or(0)
        });
        super::frame_api::legacy::next_wep_iv(state, key_len)
    }

    /// `ieee80211_frame_allowed` then `ieee80211_deliver_skb_to_local_stack`
    /// for one received 802.3 frame. The control port protocol to this
    /// station or the PAE group address passes a closed port; everything
    /// else needs an authorized one. Returns the frame for the ordinary data
    /// path, or `None` when it was retained for [`Self::take_rx`] or dropped.
    pub fn receive(
        &mut self,
        local: [u8; 6],
        ethernet: Vec<u8>,
        encrypted: bool,
    ) -> Option<Vec<u8>> {
        let proto = u16::from_be_bytes([*ethernet.get(12)?, *ethernet.get(13)?]);
        let control = proto == self.control.ethertype;
        if control {
            if ethernet[..6] != local && ethernet[..6] != PAE_GROUP {
                return None;
            }
        } else if !self.open {
            return None;
        }
        let to_owner = self.control.over_nl80211
            && (control || proto == ETH_P_PREAUTH && !self.control.no_preauth);
        if !control && !to_owner {
            return Some(ethernet);
        }
        if self.rx.len() < RX_BOUND {
            self.rx.push_back(ControlRx {
                ethernet,
                unencrypted: !encrypted,
                to_owner,
            });
        }
        None
    }

    /// Received control-port frames, in order.
    pub fn take_rx(&mut self) -> Vec<ControlRx> {
        self.rx.drain(..).collect()
    }

    /// tx.c `ieee80211_build_hdr` and
    /// `ieee80211_tx_h_check_control_port_protocol`: `None` drops a frame
    /// while the port is closed (only the control port protocol from this
    /// station's own address leaves); otherwise whether it is protected —
    /// with the pairwise key, except the control port protocol under
    /// `control_port_no_encrypt` or a request's `no_encrypt`.
    pub fn transmit(
        &self,
        local: [u8; 6],
        ethernet: &[u8],
        pairwise_key: bool,
        no_encrypt: bool,
    ) -> Option<bool> {
        let proto = u16::from_be_bytes([*ethernet.get(12)?, *ethernet.get(13)?]);
        let control = proto == self.control.ethertype;
        if !(self.open || control && ethernet.get(6..12) == Some(&local)) {
            return None;
        }
        Some(pairwise_key && !no_encrypt && !(control && self.control.no_encrypt))
    }
}

/// One admitted request, applied by the native owner in order.
pub(in crate::iwlwifi) enum Request {
    AddKey(OwnedKey),
    DelKey {
        idx: u8,
        pairwise: bool,
    },
    Authorize(bool),
    /// `set_default_key`: the default (WEP) data key index.
    DefaultKey {
        idx: u8,
        unicast: bool,
        multicast: bool,
    },
    /// An 802.3 control-port frame and its nl80211 TX-status cookie.
    Transmit {
        ethernet: Zeroizing<Vec<u8>>,
        no_encrypt: bool,
        cookie: Option<u64>,
    },
}

impl core::fmt::Debug for Request {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Request::AddKey(key) => f
                .debug_struct("AddKey")
                .field("idx", &key.params().idx)
                .field("pairwise", &key.params().pairwise)
                .finish_non_exhaustive(),
            Request::DelKey { idx, pairwise } => f
                .debug_struct("DelKey")
                .field("idx", idx)
                .field("pairwise", pairwise)
                .finish(),
            Request::Authorize(on) => f.debug_tuple("Authorize").field(on).finish(),
            Request::DefaultKey { idx, .. } => f
                .debug_struct("DefaultKey")
                .field("idx", idx)
                .finish_non_exhaustive(),
            Request::Transmit { cookie, .. } => f
                .debug_struct("Transmit")
                .field("cookie", cookie)
                .finish_non_exhaustive(),
        }
    }
}

/// The installed-key slot a key occupies: 0 pairwise, 1..=3 GTK, 4..=5
/// IGTK, 6 the WEP default key 0 (a group key at index 0).
fn slot(idx: u8, pairwise: bool, cipher: u8) -> Option<usize> {
    match (pairwise, idx) {
        (true, 0) => Some(0),
        (false, 0) if super::security::wep_cipher(cipher) => Some(6),
        (false, 1..=5) => Some(usize::from(idx)),
        _ => None,
    }
}

/// [`slot`] for a removal, which names no cipher: group index 0 can only be
/// a WEP key.
fn removal_slot(idx: u8, pairwise: bool) -> Option<usize> {
    match (pairwise, idx) {
        (false, 0) => Some(6),
        _ => slot(idx, pairwise, 0),
    }
}

/// The standard suite type of an nl80211 cipher selector.
pub(in crate::iwlwifi) fn suite_type(cipher: u32) -> Option<u8> {
    (cipher >> 8 == u32::from_be_bytes([0, RSN_OUI[0], RSN_OUI[1], RSN_OUI[2]]))
        .then_some(cipher as u8)
}

/// The receive PN of a key's 6-octet little-endian RSC.
pub(in crate::iwlwifi) fn rx_pn(seq: &[u8]) -> Result<u64, &'static str> {
    if seq.len() > 6 {
        return Err("key RSC longer than 48 bits");
    }
    Ok(seq
        .iter()
        .rev()
        .fold(0u64, |pn, &byte| (pn << 8) | u64::from(byte)))
}

/// Synchronous admission and the ordered queue of one station interface.
/// `port` packs the configured control port (`ethertype | flags`) while an
/// external association is current, 0 otherwise; `peer` the AP's address
/// (bit 63 set while current).
pub(in crate::iwlwifi) struct Requests {
    port: AtomicU32,
    peer: AtomicU64,
    keys: IrqSafeSpinLock<[bool; 7]>,
    queue: IrqSafeSpinLock<VecDeque<Request>>,
}

const PORT_CURRENT: u32 = 1 << 16;
const PORT_ENABLED: u32 = 1 << 17;

impl Default for Requests {
    fn default() -> Self {
        Self::new()
    }
}

impl Requests {
    pub const fn new() -> Self {
        Self {
            port: AtomicU32::new(0),
            peer: AtomicU64::new(0),
            keys: IrqSafeSpinLock::new([false; 7]),
            queue: IrqSafeSpinLock::new(VecDeque::new()),
        }
    }

    /// An external association to `ap` completed with this control port.
    pub fn begin(&self, ap: [u8; 6], port: &ControlPort) {
        self.end();
        let mut packed = 1u64 << 63;
        for (i, byte) in ap.iter().enumerate() {
            packed |= u64::from(*byte) << (8 * i);
        }
        self.peer.store(packed, Ordering::Release);
        self.port.store(
            u32::from(port.ethertype) | PORT_CURRENT | if port.enabled { PORT_ENABLED } else { 0 },
            Ordering::Release,
        );
    }

    /// The association ended (disconnect, failure, a new CONNECT): every
    /// queued request belonged to it and is dropped (keys zeroize).
    pub fn end(&self) {
        self.port.store(0, Ordering::Release);
        self.peer.store(0, Ordering::Release);
        *self.keys.lock() = [false; 7];
        self.queue.lock().clear();
    }

    pub fn current(&self) -> bool {
        self.port.load(Ordering::Acquire) & PORT_CURRENT != 0
    }

    /// The configured control port protocol of the current association.
    pub fn control_protocol(&self) -> Option<u16> {
        let port = self.port.load(Ordering::Acquire);
        (port & PORT_CURRENT != 0).then_some(port as u16)
    }

    fn ap(&self) -> Option<[u8; 6]> {
        let packed = self.peer.load(Ordering::Acquire);
        (packed & (1 << 63) != 0).then(|| core::array::from_fn(|i| (packed >> (8 * i)) as u8))
    }

    pub fn pending(&self) -> bool {
        !self.queue.lock().is_empty()
    }

    /// Up to `limit` requests, oldest first.
    pub fn take(&self, limit: usize) -> Vec<Request> {
        let mut queue = self.queue.lock();
        let count = queue.len().min(limit);
        queue.drain(..count).collect()
    }

    fn push(&self, request: Request) -> Result<(), i32> {
        let mut queue = self.queue.lock();
        if queue.len() >= REQUEST_BOUND {
            return Err(EBUSY);
        }
        queue.push_back(request);
        Ok(())
    }

    /// `ieee80211_add_key`: a pairwise key names the AP (`sta_info_get_bss`,
    /// -ENOENT otherwise); `ciphers` are the RSN suite types this firmware
    /// installs (`drv_set_key` -EOPNOTSUPP for another suite, which mvm/mld
    /// report for ciphers they do not list).
    pub fn add_key(&self, key: KeyParams, ciphers: &[u8]) -> Result<(), i32> {
        let ap = self.ap().ok_or(ENOENT)?;
        if key.pairwise && key.peer != Some(ap) || key.peer.is_some_and(|peer| peer != ap) {
            return Err(ENOENT);
        }
        let cipher = suite_type(key.cipher)
            .filter(|cipher| ciphers.contains(cipher))
            .ok_or(EOPNOTSUPP)?;
        let bip = narf_wireless::rsn::mgmt_cipher_key_len(cipher).is_some();
        let index = slot(key.idx, key.pairwise, cipher).ok_or(EINVAL)?;
        if bip != (4..=5).contains(&index)
            || super::security::Key::new(cipher, &key.key).is_none()
            || rx_pn(&key.seq).is_err()
        {
            return Err(EINVAL);
        }
        self.push(Request::AddKey(OwnedKey::new(key)))?;
        self.keys.lock()[index] = true;
        Ok(())
    }

    /// `ieee80211_del_key`: -ENOENT when no such key is installed.
    pub fn del_key(&self, idx: u8, pairwise: bool, peer: Option<[u8; 6]>) -> Result<(), i32> {
        let ap = self.ap().ok_or(ENOENT)?;
        if pairwise && peer != Some(ap) || peer.is_some_and(|peer| peer != ap) {
            return Err(ENOENT);
        }
        let index = removal_slot(idx, pairwise).ok_or(ENOENT)?;
        if !self.keys.lock()[index] {
            return Err(ENOENT);
        }
        self.push(Request::DelKey { idx, pairwise })?;
        self.keys.lock()[index] = false;
        Ok(())
    }

    /// `ieee80211_config_default_key`: mac80211 records the index even
    /// without a key there (TX then has no default key). Only the current
    /// association's owner keeps it.
    pub fn default_key(&self, idx: u8, unicast: bool, multicast: bool) -> Result<(), i32> {
        if !self.current() {
            return Ok(());
        }
        self.push(Request::DefaultKey {
            idx,
            unicast,
            multicast,
        })
    }

    /// `ieee80211_change_station` AUTHORIZED for the AP's entry.
    pub fn authorize(&self, peer: [u8; 6], authorized: bool) -> Result<(), i32> {
        match self.ap() {
            Some(ap) if ap == peer => self.push(Request::Authorize(authorized)),
            Some(_) => Err(ENOENT),
            None => Err(EINVAL),
        }
    }

    /// `ieee80211_tx_control_port`: only the configured control port
    /// protocol or pre-authentication (-EINVAL otherwise).
    pub fn transmit(
        &self,
        local: [u8; 6],
        dest: [u8; 6],
        proto: u16,
        pdu: Vec<u8>,
        no_encrypt: bool,
        cookie: Option<u64>,
    ) -> Result<(), i32> {
        let port = self.port.load(Ordering::Acquire);
        if port & PORT_CURRENT == 0 || proto != port as u16 && proto != ETH_P_PREAUTH {
            return Err(EINVAL);
        }
        let mut ethernet = Zeroizing::new(Vec::with_capacity(14 + pdu.len()));
        ethernet.extend_from_slice(&dest);
        ethernet.extend_from_slice(&local);
        ethernet.extend_from_slice(&proto.to_be_bytes());
        ethernet.extend_from_slice(&pdu);
        drop(Zeroizing::new(pdu));
        self.push(Request::Transmit {
            ethernet,
            no_encrypt,
            cookie,
        })
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "external_sme_tests.rs"]
mod tests;
