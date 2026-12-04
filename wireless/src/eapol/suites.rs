// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The protocol and cipher parameters of an RSN / WPA supplicant
//! association (`sm->proto`, `sm->pairwise_cipher`, `sm->group_cipher`,
//! `sm->ap_wpa_ie`) and the rules that depend on them: the
//! EAPOL-Key descriptor-version table of `wpa_sm_rx_eapol`, Key Descriptor
//! Version 1 (HMAC-MD5 MIC, RC4 Key Data), the WPA1 vendor element
//! (`wpa_gen_wpa_ie_wpa` / `wpa_parse_wpa_ie_wpa`), the WPA1 Group Key
//! Handshake (`wpa_supplicant_process_1_of_2_wpa`), the EAPOL-Key Request
//! of a Michael MIC failure report (`wpa_sm_key_request`) and the TKIP
//! Michael key order of a supplicant (`wpa_derive_ptk` /
//! `wpa_supplicant_install_gtk`: "Supplicant: swap tx/rx Mic keys").
//! hostap `src/rsn_supp/wpa.c`, `src/common/wpa_common.c`; IEEE
//! 802.11-2020 §12.7.2 (EAPOL-Key frames), §12.5.2 (TKIP), §12.7.1.3
//! (PTK layout), Table 12-8 (cipher suite key lengths).

use alloc::vec::Vec;

use super::rsna::{Front, KeyMgmt};
use super::{
    FourWayState, GroupKeyError, GroupKeyFail, GroupKeyM1, Gtk, KeyFrame, Supplicant,
    KEY_DESCRIPTOR_RSN, KEY_DESCRIPTOR_WPA_LEGACY, KI_ERROR, KI_KEY_INDEX_MASK, KI_KEY_MIC,
    KI_KEY_TYPE_PAIRWISE, KI_REQUEST, KI_SECURE, KI_VERSION_AES_128_CMAC, KI_VERSION_HMAC_MD5_RC4,
    KI_VERSION_HMAC_SHA1_AES, WPA_GTK_MAX_LEN,
};

/// `WPA_OUI` (00-50-F2), the Microsoft OUI of the WPA1 vendor element
/// and its cipher / AKM selectors.
pub const WPA_OUI: [u8; 3] = [0x00, 0x50, 0xF2];
/// `WPA_OUI_TYPE` 00-50-F2:1 and `WPA_VERSION`.
pub const WPA_OUI_TYPE: u8 = 1;
pub const WPA_VERSION: u16 = 1;
/// `WPA_AUTH_KEY_MGMT_PSK_OVER_802_1X` (00-50-F2:2).
pub const WPA_AKM_PSK: u8 = 2;
/// `WLAN_REASON_MICHAEL_MIC_FAILURE`.
pub const WLAN_REASON_MICHAEL_MIC_FAILURE: u16 = 14;
/// `WPA_TKIP_COUNTERMEASURES_INTERVAL` (s): two Michael MIC failures
/// within this window start countermeasures, which then last as long.
pub const TKIP_COUNTERMEASURES_INTERVAL_S: u64 = 60;

/// `WPA_PROTO_RSN` (RSN element, Key Descriptor Type 2) or `WPA_PROTO_WPA`
/// (WPA1 vendor element, Key Descriptor Type 254).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proto {
    Rsn,
    Wpa,
}

impl Proto {
    /// The EAPOL-Key Descriptor Type of the protocol's frames
    /// (`EAPOL_KEY_TYPE_RSN` / `EAPOL_KEY_TYPE_WPA`).
    pub const fn descriptor_type(self) -> u8 {
        match self {
            Proto::Rsn => KEY_DESCRIPTOR_RSN,
            Proto::Wpa => KEY_DESCRIPTOR_WPA_LEGACY,
        }
    }
}

/// The data ciphers a WPA/RSN station negotiates (`WPA_CIPHER_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cipher {
    Tkip,
    Ccmp,
    Gcmp,
    Ccmp256,
    Gcmp256,
}

impl Cipher {
    /// `wpa_cipher_key_len`: TKIP's 16-octet key plus two eight-octet
    /// Michael keys; the 128- / 256-bit CCMP and GCMP keys.
    pub const fn key_len(self) -> usize {
        match self {
            Cipher::Ccmp | Cipher::Gcmp => 16,
            Cipher::Tkip | Cipher::Ccmp256 | Cipher::Gcmp256 => 32,
        }
    }

    /// `wpa_cipher_rsc_len`: a 48-bit TSC / PN for all of these.
    pub const fn rsc_len(self) -> usize {
        6
    }

    /// The RSN suite type (00-0F-AC:`n`, IEEE 802.11-2020 Table 9-180).
    pub const fn rsn_suite_type(self) -> u8 {
        match self {
            Cipher::Tkip => 2,
            Cipher::Ccmp => 4,
            Cipher::Gcmp => 8,
            Cipher::Gcmp256 => 9,
            Cipher::Ccmp256 => 10,
        }
    }

    /// From an RSN suite type.
    pub const fn from_rsn_suite_type(t: u8) -> Option<Self> {
        match t {
            2 => Some(Cipher::Tkip),
            4 => Some(Cipher::Ccmp),
            8 => Some(Cipher::Gcmp),
            9 => Some(Cipher::Gcmp256),
            10 => Some(Cipher::Ccmp256),
            _ => None,
        }
    }

    /// The WPA1 selector type (00-50-F2:`n`, `wpa_cipher_to_suite(WPA_PROTO_WPA, …)`):
    /// only TKIP (2) and CCMP (4) exist there.
    pub const fn wpa_suite_type(self) -> Option<u8> {
        match self {
            Cipher::Tkip => Some(2),
            Cipher::Ccmp => Some(4),
            _ => None,
        }
    }

    /// From a WPA1 selector type.
    pub const fn from_wpa_suite_type(t: u8) -> Option<Self> {
        match t {
            2 => Some(Cipher::Tkip),
            4 => Some(Cipher::Ccmp),
            _ => None,
        }
    }

    /// cfg80211's `WLAN_CIPHER_SUITE_*` (00-0F-AC:n as a u32).
    pub const fn suite(self) -> u32 {
        0x000f_ac00 | self.rsn_suite_type() as u32
    }

    /// `wpa_pick_pairwise_cipher`'s order: CCMP-256, GCMP-256, CCMP,
    /// GCMP, TKIP.
    pub const PAIRWISE_PREFERENCE: [Cipher; 5] = [
        Cipher::Ccmp256,
        Cipher::Gcmp256,
        Cipher::Ccmp,
        Cipher::Gcmp,
        Cipher::Tkip,
    ];
}

/// `wpa_pick_pairwise_cipher(ciphers, 0)` over the ciphers the station
/// supports.
pub fn pick_pairwise_cipher(offered: &[Cipher]) -> Option<Cipher> {
    Cipher::PAIRWISE_PREFERENCE
        .into_iter()
        .find(|c| offered.contains(c))
}

/// The protocol / cipher parameters of one association. The default is
/// RSN with CCMP-128 pairwise and group, the only combination the
/// supplicant had before these became parameters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Suites {
    pub proto: Proto,
    pub pairwise: Cipher,
    pub group: Cipher,
    /// The AP's WPA1 element from its Beacon / Probe Response
    /// (`sm->ap_wpa_ie`, whole element), checked against message 3/4.
    /// An AP may advertise both WPA and RSN; wpa_supplicant keeps both.
    pub ap_wpa_ie: Option<Vec<u8>>,
}

impl Default for Suites {
    fn default() -> Self {
        Self {
            proto: Proto::Rsn,
            pairwise: Cipher::Ccmp,
            group: Cipher::Ccmp,
            ap_wpa_ie: None,
        }
    }
}

/// `wpa_sm_rx_eapol`'s Key Descriptor Version checks:
///
/// - any version but 1 / 2 / 3 needs an AKM-defined suite, and an
///   AKM-defined suite needs version 0;
/// - the SHA-256 AKMs (PSK-SHA256) need 3 ("AP did not use the negotiated
///   AES-128-CMAC");
/// - CCMP-128 pairwise needs 2, except a group-key frame when the group
///   cipher is not CCMP-128 ("Backwards compatibility: allow invalid
///   version for non-CCMP group keys") and version 3 ("Interoperability
///   workaround: allow incorrect (should have been HMAC-SHA1), but
///   stronger (is AES-128-CMAC)");
/// - GCMP-128 pairwise needs 2.
///
/// Version 1 (HMAC-MD5 / RC4) is what an authenticator uses with a TKIP
/// pairwise cipher (hostapd `__wpa_send_eapol`); the 256-bit ciphers have
/// no rule of their own there.
pub fn key_ver_allowed_for(
    km: KeyMgmt,
    pairwise: Cipher,
    group: Cipher,
    key_info: u16,
    ver: u16,
) -> bool {
    if ver != KI_VERSION_HMAC_MD5_RC4
        && ver != KI_VERSION_AES_128_CMAC
        && ver != KI_VERSION_HMAC_SHA1_AES
        && !km.akm_defined()
    {
        return false;
    }
    if km.akm_defined() {
        return ver == super::KI_VERSION_AKM_DEFINED;
    }
    if km.sha256() {
        return ver == KI_VERSION_AES_128_CMAC;
    }
    if pairwise == Cipher::Ccmp && ver != KI_VERSION_HMAC_SHA1_AES {
        return (group != Cipher::Ccmp && key_info & KI_KEY_TYPE_PAIRWISE == 0)
            || ver == KI_VERSION_AES_128_CMAC;
    }
    if pairwise == Cipher::Gcmp && ver != KI_VERSION_HMAC_SHA1_AES {
        return false;
    }
    true
}

/// The Key Descriptor Version an authenticator sends (hostapd
/// `__wpa_send_eapol`): 0 for an AKM-defined suite, 3 for the SHA-256
/// AKMs, 2 for any pairwise cipher but TKIP, 1 for TKIP. wpa_supplicant's
/// `wpa_sm_key_request` picks its Request's version the same way.
pub const fn authenticator_key_version(km: KeyMgmt, pairwise: Cipher) -> u16 {
    if km.akm_defined() {
        super::KI_VERSION_AKM_DEFINED
    } else if km.sha256() {
        KI_VERSION_AES_128_CMAC
    } else if !matches!(pairwise, Cipher::Tkip) {
        KI_VERSION_HMAC_SHA1_AES
    } else {
        KI_VERSION_HMAC_MD5_RC4
    }
}

/// Key Descriptor Version 1's Key Data decryption
/// (`wpa_supplicant_decrypt_key_data` / `_process_1_of_2_wpa`): RC4 keyed
/// with `EAPOL-Key IV || KEK` (a 16-octet KEK), the first 256 keystream
/// octets discarded. `false` when the KEK is not 16 octets.
pub fn rc4_key_data(key_iv: &[u8], kek: &[u8], data: &mut [u8]) -> bool {
    if key_iv.len() != 16 || kek.len() != 16 {
        return false;
    }
    let mut ek = zeroize::Zeroizing::new([0u8; 32]);
    ek[..16].copy_from_slice(key_iv);
    ek[16..].copy_from_slice(kek);
    narf_crypto::rc4::rc4_skip(&ek[..], 256, data)
}

/// A supplicant's TKIP key in driver order: the 802.11 PTK / GTK layout
/// is `TK || Authenticator Tx MIC key || Authenticator Rx MIC key`
/// (IEEE 802.11-2020 §12.7.1.3), but a driver (nl80211
/// `NL80211_TKIP_DATA_OFFSET_TX_MIC_KEY` = 16) wants its own transmit key
/// at 16, so wpa_supplicant swaps the two Michael keys of the PTK
/// (`wpa_derive_ptk`) and of every GTK (`wpa_supplicant_install_gtk`).
/// Any other length is returned unchanged.
pub fn tkip_supplicant_key(key: &[u8]) -> zeroize::Zeroizing<Vec<u8>> {
    let mut out = zeroize::Zeroizing::new(key.to_vec());
    if key.len() == 32 {
        out[16..24].copy_from_slice(&key[24..32]);
        out[24..32].copy_from_slice(&key[16..24]);
    }
    out
}

/// A parsed WPA1 vendor element (`struct wpa_ie_data` for
/// `WPA_PROTO_WPA`): unknown selectors are kept out of the lists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WpaIe {
    pub group: Option<Cipher>,
    pub pairwise: Vec<Cipher>,
    /// AKM selector types under 00-50-F2.
    pub akms: Vec<u8>,
}

/// `wpa_parse_wpa_ie_wpa` on a WPA element's data (after the element ID
/// and length: `00 50 F2 01`, version, …). Omitted trailing fields take
/// the defaults (TKIP group and pairwise, 802.1X AKM). `None` for a
/// malformed element or an unknown version.
pub fn parse_wpa_ie(data: &[u8]) -> Option<WpaIe> {
    if data.len() < 6 || data[..3] != WPA_OUI || data[3] != WPA_OUI_TYPE {
        return None;
    }
    if u16::from_le_bytes([data[4], data[5]]) != WPA_VERSION {
        return None;
    }
    let sel = |s: &[u8]| (s[..3] == WPA_OUI).then_some(s[3]);
    let mut ie = WpaIe {
        group: Some(Cipher::Tkip),
        pairwise: alloc::vec![Cipher::Tkip],
        akms: alloc::vec![1],
    };
    let mut pos = &data[6..];
    if pos.len() >= 4 {
        ie.group = sel(&pos[..4]).and_then(Cipher::from_wpa_suite_type);
        pos = &pos[4..];
    } else if !pos.is_empty() {
        return None;
    }
    if pos.len() >= 2 {
        let count = u16::from_le_bytes([pos[0], pos[1]]) as usize;
        pos = &pos[2..];
        if count == 0 || count > pos.len() / 4 {
            return None;
        }
        ie.pairwise = pos[..count * 4]
            .chunks_exact(4)
            .filter_map(|s| sel(s).and_then(Cipher::from_wpa_suite_type))
            .collect();
        pos = &pos[count * 4..];
    } else if pos.len() == 1 {
        return None;
    }
    if pos.len() >= 2 {
        let count = u16::from_le_bytes([pos[0], pos[1]]) as usize;
        pos = &pos[2..];
        if count == 0 || count > pos.len() / 4 {
            return None;
        }
        ie.akms = pos[..count * 4].chunks_exact(4).filter_map(sel).collect();
    } else if pos.len() == 1 {
        return None;
    }
    Some(ie)
}

/// `wpa_gen_wpa_ie_wpa` for WPA-PSK: the whole element, version 1, the
/// group cipher, one pairwise cipher, AKM 00-50-F2:2, no capabilities.
/// `None` when a cipher has no WPA1 selector.
pub fn wpa_ie(pairwise: Cipher, group: Cipher) -> Option<Vec<u8>> {
    let (p, g) = (pairwise.wpa_suite_type()?, group.wpa_suite_type()?);
    let mut v = alloc::vec![0xDD, 22];
    v.extend_from_slice(&WPA_OUI);
    v.push(WPA_OUI_TYPE);
    v.extend_from_slice(&WPA_VERSION.to_le_bytes());
    v.extend_from_slice(&WPA_OUI);
    v.push(g);
    v.extend_from_slice(&[1, 0]);
    v.extend_from_slice(&WPA_OUI);
    v.push(p);
    v.extend_from_slice(&[1, 0]);
    v.extend_from_slice(&WPA_OUI);
    v.push(WPA_AKM_PSK);
    Some(v)
}

impl Supplicant {
    /// Set the association's protocol and ciphers (`wpa_sm_set_param(
    /// WPA_PARAM_PROTO / _PAIRWISE / _GROUP)`, `wpa_sm_set_ap_wpa_ie`)
    /// before the first EAPOL-Key frame. The [`super::RsnaParams`] key
    /// lengths must be `pairwise.key_len()` / `group.key_len()`.
    pub fn with_suites(mut self, suites: Suites) -> Self {
        self.suites = suites;
        self
    }

    /// The association's protocol and ciphers.
    pub fn suites(&self) -> &Suites {
        &self.suites
    }

    /// wpa_supplicant `wpa_sm_key_request(sm, error, pairwise)`: an
    /// EAPOL-Key Request (Request | Secure | Key MIC, Error for a Michael
    /// MIC failure report, Key Type for the pairwise key), Key Length 0,
    /// the request replay counter (then incremented), MIC with the KCK.
    /// `None` without a PTK ("No PTK derived yet - cannot calculate MIC
    /// for key request").
    pub fn key_request(&mut self, error: bool, pairwise: bool) -> Option<Vec<u8>> {
        let kck = self.ptk.as_ref()?.kck.clone();
        let ver = authenticator_key_version(self.key_mgmt, self.suites.pairwise);
        let mut k = KeyFrame::empty(self.key_mgmt.mic_len());
        k.descriptor_type = self.suites.proto.descriptor_type();
        k.key_information = KI_REQUEST
            | ver
            | KI_SECURE
            | KI_KEY_MIC
            | if error { KI_ERROR } else { 0 }
            | if pairwise { KI_KEY_TYPE_PAIRWISE } else { 0 };
        k.key_length = 0;
        k.replay_counter = self.request_counter;
        self.request_counter = self.request_counter.wrapping_add(1);
        Some(self.build_reply(k, ver, &kck))
    }

    /// `wpa_supplicant_process_1_of_2_wpa` + `wpa_supplicant_send_2_of_2`
    /// for a WPA1 association (`f` passed [`Self::front`], MIC verified;
    /// WPA1 Key Data is not decrypted there): the GTK is the whole Key
    /// Data, its length the Key Length field, its index Key Information
    /// bits 5:4; RC4 (version 1) or AES key unwrap (version 2) with the
    /// KEK. Message 2/2 copies Key Length (WPA1 only) and the key index.
    pub(super) fn process_1_of_2_wpa(
        &mut self,
        f: &Front,
        group_key_len: usize,
    ) -> Result<GroupKeyM1, GroupKeyError> {
        use GroupKeyError::Fail;
        if self.state != FourWayState::PtkDone {
            return Err(Fail(GroupKeyFail::Before4Way));
        }
        let body = 4;
        let gtk_len = u16::from_be_bytes([f.tmp[body + 3], f.tmp[body + 4]]) as usize;
        let mut maxkeylen = f.key_data.len();
        if f.ver == KI_VERSION_HMAC_SHA1_AES {
            // "WPA: Too short maxkeylen"
            maxkeylen = maxkeylen
                .checked_sub(8)
                .ok_or(Fail(GroupKeyFail::KeyData))?;
        }
        // wpa_supplicant_check_group_cipher
        if gtk_len > maxkeylen || gtk_len != group_key_len || maxkeylen < group_key_len {
            return Err(Fail(GroupKeyFail::GtkCipherLength));
        }
        let ptk = self.ptk.as_ref().ok_or(Fail(GroupKeyFail::KeyData))?;
        let gtk = match f.ver {
            KI_VERSION_HMAC_MD5_RC4 => {
                // "WPA: RC4 key data too long"
                if f.key_data.len() > WPA_GTK_MAX_LEN {
                    return Err(Fail(GroupKeyFail::GtkKdeLength));
                }
                let mut d = zeroize::Zeroizing::new(f.key_data.clone());
                if !rc4_key_data(&f.tmp[body + 45..body + 61], &ptk.kek, &mut d) {
                    return Err(Fail(GroupKeyFail::KeyData));
                }
                d[..gtk_len].to_vec()
            }
            KI_VERSION_HMAC_SHA1_AES => {
                // "WPA: Unsupported AES-WRAP len" / "AES-WRAP key data too long"
                if maxkeylen % 8 != 0 || maxkeylen > WPA_GTK_MAX_LEN {
                    return Err(Fail(GroupKeyFail::GtkKdeLength));
                }
                let kek: &[u8; 16] = ptk
                    .kek
                    .as_slice()
                    .try_into()
                    .map_err(|_| Fail(GroupKeyFail::KeyData))?;
                // "AES unwrap failed - could not decrypt GTK"
                let d = narf_crypto::aes_kw::aes_unwrap(kek, &f.key_data)
                    .ok_or(Fail(GroupKeyFail::KeyData))?;
                d[..gtk_len].to_vec()
            }
            // "WPA: Unsupported key_info type"
            _ => return Err(Fail(GroupKeyFail::KeyData)),
        };
        let mut rsc = [0u8; 8];
        rsc.copy_from_slice(&f.tmp[body + 61..body + 69]);
        let new_gtk = Gtk {
            key_id: ((f.key_info & KI_KEY_INDEX_MASK) >> 4) as u8,
            // wpa_supplicant_gtk_tx_bit_workaround: pairwise keys in use.
            tx: false,
            key: gtk,
            rsc,
        };
        let gtk = (self.gtk.as_deref() != Some(&new_gtk.key[..])).then_some(new_gtk);
        // wpa_supplicant_send_2_of_2
        let mut reply = KeyFrame::empty(self.key_mgmt.mic_len());
        reply.descriptor_type = KEY_DESCRIPTOR_WPA_LEGACY;
        reply.key_information = (f.key_info & KI_KEY_INDEX_MASK) | f.ver | KI_SECURE | KI_KEY_MIC;
        reply.key_length = gtk_len as u16;
        reply.replay_counter = f.replay_counter;
        let kck = ptk.kck.clone();
        let reply = self.build_reply(reply, f.ver, &kck);
        Ok(GroupKeyM1 {
            gtk,
            igtk: None,
            reply,
        })
    }
}
